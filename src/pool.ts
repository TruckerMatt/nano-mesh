import { createHash, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import WebSocket from "ws";
import { parseDifficultyHex, POW_THRESHOLD_DEV, POW_THRESHOLD_SEND, validateNanoWork } from "./pow";
import { isAllowedRpcAction, processBlockHash, QUORUM_RPC_ACTIONS, readRpcReply, repliesConflict, type RpcReply } from "./rpc-policy";
import {
  HEX_16_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  type WorkerCapability,
  type WorkerInfo,
} from "./types";

const MAX_CONNECTIONS = 128;
const MAX_CONNECTIONS_PER_IP = 16;
const MAX_SOCKET_BUFFERED_BYTES = 512 * 1024;
const BAN_DURATION_MS = 5 * 60_000;
const JOB_TIMEOUT_MS = 12_000;
const WS_RATE_LIMIT_PER_SEC = 40;
const MAX_WS_ERRORS = 10;
/** Verified jobs before an address counts as established. */
const PROBATION_JOBS = 20;
const MAX_REMEMBERED_ADDRESSES = 4096;
/** Penalties. Each applies only when the worker itself is proven wrong or others did better. */
const PENALTY_FALSE = 25;
const PENALTY_OUTLIER = 10;
const PENALTY_FAILED = 2;

function sha256(s: string): Buffer {
  return createHash("sha256").update(s).digest();
}

interface PendingJob {
  workerId: string;
  resolve: (data: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  startedAtMs: number;
}

interface WorkerSocketRecord extends WorkerInfo {
  ws: WebSocket;
  ip: string;
}

interface AddressRecord {
  reputation: number;
  /** Jobs over all connections whose result was proven: valid work, or an agreed answer. */
  completed: number;
}

export interface MeshWorkerPoolOptions {
  workerAuthToken?: string;
  minDifficulty?: bigint;
  maxDifficulty?: bigint;
  /** Default: true. */
  strictQuorum?: boolean;
  allowSameIpQuorum?: boolean;
  /** Verified jobs an address did before this process started (from the ledger). */
  priorJobs?: (address: string) => number;
}

export class MeshWorkerPool {
  private readonly authTokenHash?: Buffer;
  private readonly minDifficulty: bigint;
  private readonly maxDifficulty: bigint;
  private readonly strictQuorum: boolean;
  private readonly allowSameIpQuorum: boolean;
  private readonly workers = new Map<string, WorkerSocketRecord>();
  private readonly pendingJobs = new Map<string, PendingJob>();
  private readonly connectionsByIp = new Map<string, number>();
  private openSockets = 0;
  private readonly records = new Map<string, AddressRecord>();
  private readonly priorJobs: (address: string) => number;
  private readonly bannedAddresses = new Map<string, number>();
  private readonly bannedIps = new Map<string, number>();
  private closed = false;

  constructor(options: MeshWorkerPoolOptions = {}) {
    if (options.workerAuthToken && options.workerAuthToken.trim().length > 0) {
      this.authTokenHash = sha256(options.workerAuthToken.trim());
    }
    this.minDifficulty = options.minDifficulty ?? POW_THRESHOLD_DEV;
    this.maxDifficulty = options.maxDifficulty ?? POW_THRESHOLD_SEND;
    if (this.minDifficulty > this.maxDifficulty) {
      throw new Error("minDifficulty must be <= maxDifficulty");
    }
    this.strictQuorum = options.strictQuorum !== false;
    this.allowSameIpQuorum = options.allowSameIpQuorum === true;
    this.priorJobs = options.priorJobs ?? (() => 0);
  }

  public listWorkers(): WorkerInfo[] {
    return Array.from(this.workers.values()).map((w) => ({
      id: w.id,
      payoutAddress: w.payoutAddress,
      capabilities: [...w.capabilities],
      reputation: w.reputation,
      ewmaLatencyMs: Math.round(w.ewmaLatencyMs),
      inFlight: w.inFlight,
      maxConcurrency: w.maxConcurrency,
      connectedAt: w.connectedAt,
      jobsCompleted: w.jobsCompleted,
      jobsFailed: w.jobsFailed,
    }));
  }

  private pruneBans(now = Date.now()): void {
    for (const [k, exp] of this.bannedAddresses.entries()) {
      if (exp <= now) this.bannedAddresses.delete(k);
    }
    for (const [k, exp] of this.bannedIps.entries()) {
      if (exp <= now) this.bannedIps.delete(k);
    }
  }

  public canAcceptConnection(ip: string): boolean {
    if (this.closed) return false;
    this.pruneBans();
    if (!this.allowSameIpQuorum) {
      const ipBan = this.bannedIps.get(ip);
      if (ipBan && ipBan > Date.now()) return false;
    }
    if (this.openSockets >= MAX_CONNECTIONS) return false;
    return (this.connectionsByIp.get(ip) ?? 0) < MAX_CONNECTIONS_PER_IP;
  }

  private sendJson(ws: WebSocket, obj: unknown): boolean {
    if (ws.readyState !== WebSocket.OPEN || ws.bufferedAmount > MAX_SOCKET_BUFFERED_BYTES) {
      return false;
    }
    try {
      ws.send(JSON.stringify(obj), (err) => {
        if (err) {
          try {
            ws.terminate();
          } catch {
            // Ignore
          }
        }
      });
      return true;
    } catch {
      return false;
    }
  }

  private record(address: string): AddressRecord {
    let rec = this.records.get(address);
    if (!rec) {
      rec = { reputation: 100, completed: this.priorJobs(address) };
      if (this.records.size >= MAX_REMEMBERED_ADDRESSES) {
        const oldest = this.records.keys().next().value;
        if (oldest !== undefined) this.records.delete(oldest);
      }
      this.records.set(address, rec);
    }
    return rec;
  }

  private isEstablished(worker: WorkerSocketRecord): boolean {
    return this.record(worker.payoutAddress).completed >= PROBATION_JOBS;
  }

  private penalize(worker: WorkerSocketRecord, penalty: number): void {
    worker.reputation = Math.max(0, worker.reputation - penalty);
    worker.jobsFailed++;
    this.record(worker.payoutAddress).reputation = worker.reputation;
    if (worker.reputation <= 0) {
      const until = Date.now() + BAN_DURATION_MS;
      this.bannedAddresses.set(worker.payoutAddress, until);
      if (!this.allowSameIpQuorum) {
        this.bannedIps.set(worker.ip, until);
      }
      // After the ban it starts over, whatever it did before.
      this.records.set(worker.payoutAddress, { reputation: 100, completed: 0 });
      this.sendJson(worker.ws, { type: "error", message: "Disconnected due to low reputation" });
      try {
        worker.ws.close(1008, "Low reputation");
      } catch {
        // Ignore
      }
    }
  }

  /** `verified`: the result was proven. Only that makes an address established. */
  private reward(worker: WorkerSocketRecord, latencyMs: number, verified: boolean): void {
    worker.reputation = Math.min(100, worker.reputation + 1);
    worker.jobsCompleted++;
    const rec = this.record(worker.payoutAddress);
    rec.reputation = worker.reputation;
    if (verified) rec.completed++;
    worker.ewmaLatencyMs =
      worker.jobsCompleted === 1
        ? latencyMs
        : worker.ewmaLatencyMs * 0.75 + latencyMs * 0.25;
  }

  public attachSocket(ws: WebSocket, ip: string): void {
    if (this.closed) {
      ws.close();
      return;
    }
    this.openSockets++;
    connectionsInc(this.connectionsByIp, ip);
    let workerId: string | null = null;
    let tokens = WS_RATE_LIMIT_PER_SEC;
    let lastRefillMs = Date.now();
    let errorCount = 0;

    const regTimer = setTimeout(() => {
      if (!workerId) {
        try {
          ws.close(1008, "Registration timeout");
        } catch {
          // Ignore
        }
      }
    }, 10_000);
    regTimer.unref?.();

    const bumpError = (message: string) => {
      errorCount++;
      this.sendJson(ws, { type: "error", message });
      if (errorCount >= MAX_WS_ERRORS) {
        try {
          ws.close(1008, "Too many protocol errors");
        } catch {
          // Ignore
        }
      }
    };

    ws.on("message", (data, isBinary) => {
      if (ws.readyState !== WebSocket.OPEN) return;
      const now = Date.now();
      const elapsedSec = Math.max(0, (now - lastRefillMs) / 1000);
      if (elapsedSec > 0) {
        tokens = Math.min(WS_RATE_LIMIT_PER_SEC, tokens + elapsedSec * WS_RATE_LIMIT_PER_SEC);
        lastRefillMs = now;
      }
      if (tokens < 1) {
        bumpError("Rate limit exceeded");
        return;
      }
      tokens -= 1;

      if (isBinary) {
        bumpError("Text JSON frames only");
        return;
      }
      let msg: unknown;
      try {
        msg = JSON.parse(typeof data === "string" ? data : data.toString("utf8"));
      } catch {
        bumpError("Invalid JSON");
        return;
      }
      if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
        bumpError("Expected JSON object");
        return;
      }
      const obj = msg as {
        action?: unknown;
        type?: unknown;
        payoutAddress?: unknown;
        capabilities?: unknown;
        token?: unknown;
        maxConcurrency?: unknown;
        jobId?: unknown;
        ok?: unknown;
        result?: unknown;
        error?: unknown;
      };

      if (obj.action === "ping") {
        this.sendJson(ws, { type: "pong" });
        return;
      }

      if (obj.action === "register" && !workerId) {
        this.pruneBans(now);
        if (this.authTokenHash) {
          if (
            typeof obj.token !== "string" ||
            !timingSafeEqual(sha256(obj.token.trim()), this.authTokenHash)
          ) {
            this.sendJson(ws, { type: "error", message: "Invalid worker auth token" });
            ws.close(1008, "Unauthorized");
            return;
          }
        }
        if (typeof obj.payoutAddress !== "string" || !isValidNanoAddress(obj.payoutAddress)) {
          this.sendJson(ws, { type: "error", message: "Valid payoutAddress is required" });
          ws.close(1008, "Invalid address");
          return;
        }
        const payoutAddress = normalizeNanoAddress(obj.payoutAddress);
        const bannedUntil = this.bannedAddresses.get(payoutAddress);
        if (bannedUntil && bannedUntil > now) {
          this.sendJson(ws, { type: "error", message: "Worker address temporarily banned" });
          ws.close(1008, "Banned");
          return;
        }
        if (!this.allowSameIpQuorum) {
          const ipBan = this.bannedIps.get(ip);
          if (ipBan && ipBan > now) {
            this.sendJson(ws, { type: "error", message: "Worker IP temporarily banned" });
            ws.close(1008, "Banned");
            return;
          }
        }

        if (!Array.isArray(obj.capabilities) || obj.capabilities.length === 0) {
          this.sendJson(ws, { type: "error", message: "capabilities array required" });
          ws.close(1008, "Invalid capabilities");
          return;
        }
        const caps = Array.from(
          new Set(
            obj.capabilities.filter(
              (c): c is WorkerCapability => c === "work" || c === "rpc"
            )
          )
        );
        if (caps.length === 0) {
          this.sendJson(ws, { type: "error", message: "At least one capability ('work' or 'rpc') required" });
          ws.close(1008, "Invalid capabilities");
          return;
        }
        const maxConc =
          typeof obj.maxConcurrency === "number" && Number.isInteger(obj.maxConcurrency)
            ? Math.max(1, Math.min(32, obj.maxConcurrency))
            : 4;

        // Preserve prior reputation across reconnects so lying workers cannot reset score.
        const startingRep = this.record(payoutAddress).reputation;
        workerId = `wrk_${randomBytes(6).toString("hex")}`;
        clearTimeout(regTimer);
        this.workers.set(workerId, {
          id: workerId,
          payoutAddress,
          capabilities: caps,
          reputation: startingRep,
          ewmaLatencyMs: 500,
          inFlight: 0,
          maxConcurrency: maxConc,
          connectedAt: Math.floor(now / 1000),
          jobsCompleted: 0,
          jobsFailed: 0,
          ws,
          ip,
        });
        this.sendJson(ws, { type: "registered", workerId, capabilities: caps, reputation: startingRep });
        return;
      }

      if (obj.type === "job_result" && typeof obj.jobId === "string" && workerId) {
        const pending = this.pendingJobs.get(obj.jobId);
        if (!pending || pending.workerId !== workerId) return;
        this.pendingJobs.delete(obj.jobId);
        clearTimeout(pending.timer);
        const w = this.workers.get(workerId);
        // Whether a failure counts against the worker depends on how the others did.
        if (w) w.inFlight = Math.max(0, w.inFlight - 1);
        if (obj.ok === true && obj.result && typeof obj.result === "object" && !Array.isArray(obj.result)) {
          pending.resolve(obj.result as Record<string, unknown>);
        } else {
          pending.reject(
            new Error(typeof obj.error === "string" ? obj.error : "Worker job failed")
          );
        }
      }
    });

    ws.on("close", () => {
      clearTimeout(regTimer);
      this.openSockets = Math.max(0, this.openSockets - 1);
      connectionsDec(this.connectionsByIp, ip);
      if (workerId) {
        this.workers.delete(workerId);
        for (const [jid, pj] of this.pendingJobs.entries()) {
          if (pj.workerId === workerId) {
            this.pendingJobs.delete(jid);
            clearTimeout(pj.timer);
            pj.reject(new Error("Worker disconnected"));
          }
        }
      }
    });

    ws.on("error", () => {});
  }

  private selectWorkers(cap: WorkerCapability, excludeIds: Set<string>, limit?: number): WorkerSocketRecord[] {
    const eligible = Array.from(this.workers.values()).filter(
      (w) =>
        !excludeIds.has(w.id) &&
        w.ws.readyState === WebSocket.OPEN &&
        w.capabilities.includes(cap) &&
        w.inFlight < w.maxConcurrency &&
        w.reputation > 0
    );
    eligible.sort((a, b) => {
      const scoreA = a.reputation * 10 - a.ewmaLatencyMs * 0.05 - a.inFlight * 25;
      const scoreB = b.reputation * 10 - b.ewmaLatencyMs * 0.05 - b.inFlight * 25;
      return scoreB - scoreA;
    });
    return limit !== undefined ? eligible.slice(0, limit) : eligible;
  }

  /** Eligible RPC workers in random order, favouring a high reputation. */
  private shuffledRpcWorkers(): WorkerSocketRecord[] {
    return this.selectWorkers("rpc", new Set())
      .map((worker) => ({
        worker,
        key: Math.pow((randomInt(0, 2 ** 32) + 1) / (2 ** 32 + 1), 100 / worker.reputation),
      }))
      .sort((a, b) => b.key - a.key)
      .map((x) => x.worker);
  }

  /**
   * Picks independent workers (distinct address and, normally, distinct IP) at random, so
   * nobody can arrange to answer a given call. Established workers go first; one place goes
   * to a newcomer, which has to earn its record next to them.
   */
  private pickQuorum(quorum: number): WorkerSocketRecord[] {
    const size = Math.max(quorum, 3);
    const all = this.shuffledRpcWorkers();
    const established = all.filter((w) => this.isEstablished(w));
    const newcomers = all.filter((w) => !this.isEstablished(w));
    const picked: WorkerSocketRecord[] = [];
    const take = (from: WorkerSocketRecord[], upTo: number) => {
      for (const c of from) {
        if (picked.length >= upTo) return;
        const clash = picked.some(
          (p) => p.payoutAddress === c.payoutAddress || (!this.allowSameIpQuorum && p.ip === c.ip)
        );
        if (!clash) picked.push(c);
      }
    };
    take(established, newcomers.length > 0 ? Math.max(quorum, size - 1) : size);
    take(newcomers, size);
    take(established, size);
    return picked;
  }

  private sendJob(
    worker: WorkerSocketRecord,
    payload: Record<string, unknown>,
    timeoutMs = JOB_TIMEOUT_MS
  ): Promise<{ data: Record<string, unknown>; latencyMs: number }> {
    const jobId = `job_${randomBytes(8).toString("hex")}`;
    const startedAtMs = Date.now();
    worker.inFlight++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!this.pendingJobs.delete(jobId)) return;
        worker.inFlight = Math.max(0, worker.inFlight - 1);
        reject(new Error("Worker job timed out"));
      }, timeoutMs);
      timer.unref?.();

      this.pendingJobs.set(jobId, {
        workerId: worker.id,
        startedAtMs,
        timer,
        resolve: (data) => resolve({ data, latencyMs: Math.max(1, Date.now() - startedAtMs) }),
        reject,
      });

      if (!this.sendJson(worker.ws, { type: "job", jobId, ...payload })) {
        this.pendingJobs.delete(jobId);
        clearTimeout(timer);
        worker.inFlight = Math.max(0, worker.inFlight - 1);
        reject(new Error("Failed to dispatch job to worker"));
      }
    });
  }

  public validateRequestedDifficulty(diffHex: string | undefined): bigint {
    if (diffHex === undefined) return this.maxDifficulty;
    const threshold = parseDifficultyHex(diffHex);
    if (threshold < this.minDifficulty || threshold > this.maxDifficulty) {
      throw new Error(
        `Requested difficulty out of allowed range [${this.minDifficulty.toString(16).padStart(16, "0")}, ${this.maxDifficulty.toString(16).padStart(16, "0")}]`
      );
    }
    return threshold;
  }

  /**
   * Dispatches a PoW job and cryptographically verifies the returned nonce locally
   * BEFORE returning it (strict verify-before-pay!).
   */
  public async dispatchWork(params: {
    hash: string;
    difficulty?: string;
    timeoutMs?: number;
  }): Promise<{ work: string; difficulty: string; workerAddress: string }> {
    const threshold = this.validateRequestedDifficulty(params.difficulty);
    const diffHex = threshold.toString(16).padStart(16, "0");
    const tried = new Set<string>();
    const failed: WorkerSocketRecord[] = [];
    let lastError = "No available PoW workers";

    for (let attempt = 0; attempt < 3; attempt++) {
      const [worker] = this.selectWorkers("work", tried, 1);
      if (!worker) break;
      tried.add(worker.id);
      try {
        const { data, latencyMs } = await this.sendJob(
          worker,
          { kind: "work", hash: params.hash.toUpperCase(), difficulty: diffHex },
          params.timeoutMs ?? JOB_TIMEOUT_MS
        );
        const work = typeof data.work === "string" ? data.work.toLowerCase() : "";
        if (!HEX_16_RE.test(work)) {
          this.penalize(worker, 30);
          lastError = "Worker returned malformed work nonce";
          continue;
        }
        const check = validateNanoWork(params.hash, work, threshold);
        if (!check.valid) {
          this.penalize(worker, 35);
          lastError = "Worker returned insufficient PoW difficulty";
          continue;
        }
        this.reward(worker, latencyMs, true);
        for (const f of failed) this.penalize(f, PENALTY_FAILED);
        return { work, difficulty: check.difficultyHex, workerAddress: worker.payoutAddress };
      } catch (err) {
        failed.push(worker);
        lastError = err instanceof Error ? err.message : "PoW job failed";
      }
    }
    throw new Error(lastError);
  }

  /**
   * Dispatches an allowlisted RPC query. Quorum actions go to several independent workers and
   * are answered only when enough of them give the same answer, "not found" included.
   */
  public async dispatchRpc(params: {
    body: Record<string, unknown>;
    quorum?: number;
    timeoutMs?: number;
  }): Promise<{ data: Record<string, unknown>; workerAddresses: string[]; quorumVerified: boolean }> {
    const { body, timeoutMs } = params;
    const action = body.action;
    if (!isAllowedRpcAction(action)) {
      throw new Error(`RPC action "${String(action)}" is not permitted`);
    }
    if (action === "work_generate") {
      throw new Error("Use dispatchWork() for work_generate jobs");
    }

    const quorum = params.quorum ?? 2;
    if (QUORUM_RPC_ACTIONS.has(action) && quorum > 1) {
      const picked = this.pickQuorum(quorum);
      if (picked.length >= quorum) return this.askQuorum(action, body, quorum, picked, timeoutMs);
      if (this.strictQuorum) {
        throw new Error(`Insufficient distinct RPC workers for quorum (${picked.length}/${quorum})`);
      }
    }

    // One worker, with failover. Its answer is checked for shape and local hashes only.
    let lastError = "No available RPC workers";
    const failed: WorkerSocketRecord[] = [];
    for (const worker of this.shuffledRpcWorkers().slice(0, 3)) {
      let res;
      try {
        res = await this.sendJob(worker, { kind: "rpc", body }, timeoutMs);
      } catch (err) {
        failed.push(worker);
        lastError = err instanceof Error ? err.message : "RPC worker failed";
        continue;
      }
      const reply = readRpcReply(body, res.data);
      if (reply.kind !== "answer") {
        failed.push(worker);
        lastError = reply.kind === "failed" ? reply.message : "Worker returned an invalid RPC reply";
        continue;
      }
      this.reward(worker, res.latencyMs, false);
      for (const f of failed) this.penalize(f, PENALTY_FAILED);
      return { data: reply.data, workerAddresses: [worker.payoutAddress], quorumVerified: false };
    }
    throw new Error(lastError);
  }

  /**
   * Answers as soon as enough workers agree, and judges the others once they replied too. The
   * workers that agreed by then share the pay, so a slow one delays nobody.
   */
  private askQuorum(
    action: string,
    body: Record<string, unknown>,
    quorum: number,
    picked: WorkerSocketRecord[],
    timeoutMs?: number
  ): Promise<{ data: Record<string, unknown>; workerAddresses: string[]; quorumVerified: boolean }> {
    interface Vote {
      worker: WorkerSocketRecord;
      latencyMs: number;
      reply: RpcReply;
    }
    const votes: Vote[] = [];
    // Newcomers cannot outvote the established workers that were asked.
    const needEstablished = picked.some((w) => this.isEstablished(w));
    // Every worker broadcasts the same block, so all but the first may hear "Old block".
    const isOldBlock = (r: RpcReply) => action === "process" && r.kind === "answer" && /^error:old block/.test(r.digest);
    const findWinners = (isLast: boolean): Vote[] | undefined => {
      const groups = new Map<string, Vote[]>();
      const accepted = votes.find((v) => v.reply.kind === "answer" && !v.reply.isError)?.reply;
      for (const v of votes) {
        if (v.reply.kind !== "answer") continue;
        const reply = accepted?.kind === "answer" && isOldBlock(v.reply) ? accepted : v.reply;
        // Another worker may still get the block accepted.
        if (action === "process" && reply.isError && !isLast) continue;
        groups.set(reply.digest, [...(groups.get(reply.digest) ?? []), v]);
      }
      return [...groups.values()]
        .filter((g) => g.length >= quorum && (!needEstablished || g.some((v) => this.isEstablished(v.worker))))
        .sort((a, b) => b.length - a.length)[0];
    };

    return new Promise((resolve, reject) => {
      let winner: RpcReply | undefined;
      const judge = (): void => {
        for (const { worker, latencyMs, reply } of votes) {
          const agrees = reply.kind === "answer" && winner?.kind === "answer" && reply.digest === winner.digest;
          if (agrees || (isOldBlock(reply) && winner?.kind === "answer" && !winner.isError)) {
            this.reward(worker, latencyMs, true);
          } else if (reply.kind === "invalid") this.penalize(worker, PENALTY_FALSE);
          else if (reply.kind === "failed") this.penalize(worker, PENALTY_FAILED);
          else if (repliesConflict(reply, winner!)) this.penalize(worker, PENALTY_OUTLIER);
        }
      };
      const onVote = (vote: Vote): void => {
        votes.push(vote);
        const isLast = votes.length === picked.length;
        if (!winner) {
          const winners = findWinners(isLast);
          if (winners) {
            winner = (winners.find((v) => !isOldBlock(v.reply)) ?? winners[0]).reply;
            resolve({
              data: (winner as RpcReply & { kind: "answer" }).data,
              workerAddresses: winners.map((v) => v.worker.payoutAddress),
              quorumVerified: true,
            });
          } else if (isLast) {
            reject(
              new Error(
                action === "process"
                  ? `Workers did not agree on the result. The block may have been broadcast: look up ${processBlockHash(body)} before creating another one`
                  : "RPC quorum consensus not reached across independent workers"
              )
            );
          }
        }
        if (isLast && winner && !this.closed) judge();
      };
      for (const worker of picked) {
        this.sendJob(worker, { kind: "rpc", body }, timeoutMs).then(
          (res) => onVote({ worker, latencyMs: res.latencyMs, reply: readRpcReply(body, res.data) }),
          (err) =>
            onVote({
              worker,
              latencyMs: 0,
              reply: { kind: "failed", message: err instanceof Error ? err.message : "RPC worker failed" },
            })
        );
      }
    });
  }

  public close(): void {
    this.closed = true;
    for (const [jid, pj] of this.pendingJobs.entries()) {
      clearTimeout(pj.timer);
      pj.reject(new Error("Mesh router shutting down"));
      this.pendingJobs.delete(jid);
    }
    for (const w of this.workers.values()) {
      try {
        w.ws.terminate();
      } catch {
        // Ignore
      }
    }
    this.workers.clear();
  }
}

function connectionsInc(map: Map<string, number>, ip: string): void {
  map.set(ip, (map.get(ip) ?? 0) + 1);
}

function connectionsDec(map: Map<string, number>, ip: string): void {
  const next = (map.get(ip) ?? 1) - 1;
  if (next <= 0) map.delete(ip);
  else map.set(ip, next);
}
