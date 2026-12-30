import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import WebSocket from "ws";
import { parseDifficultyHex, POW_THRESHOLD_DEV, POW_THRESHOLD_SEND, validateNanoWork } from "./pow";
import { canonicalizeRpcResult, isAllowedRpcAction, QUORUM_RPC_ACTIONS } from "./rpc-policy";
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

export interface MeshWorkerPoolOptions {
  workerAuthToken?: string;
  minDifficulty?: bigint;
  maxDifficulty?: bigint;
  strictQuorum?: boolean;
  allowSameIpQuorum?: boolean;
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
  private readonly reputationByAddress = new Map<string, number>();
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
    this.strictQuorum = options.strictQuorum === true;
    this.allowSameIpQuorum = options.allowSameIpQuorum === true;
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

  private penalize(worker: WorkerSocketRecord, penalty: number): void {
    worker.reputation = Math.max(0, worker.reputation - penalty);
    worker.jobsFailed++;
    if (this.reputationByAddress.size > 4096) {
      const oldest = this.reputationByAddress.keys().next().value;
      if (oldest !== undefined) this.reputationByAddress.delete(oldest);
    }
    this.reputationByAddress.set(worker.payoutAddress, worker.reputation);
    if (worker.reputation <= 0) {
      const until = Date.now() + BAN_DURATION_MS;
      this.bannedAddresses.set(worker.payoutAddress, until);
      if (!this.allowSameIpQuorum) {
        this.bannedIps.set(worker.ip, until);
      }
      this.reputationByAddress.delete(worker.payoutAddress);
      this.sendJson(worker.ws, { type: "error", message: "Disconnected due to low reputation" });
      try {
        worker.ws.close(1008, "Low reputation");
      } catch {
        // Ignore
      }
    }
  }

  private reward(worker: WorkerSocketRecord, latencyMs: number): void {
    worker.reputation = Math.min(100, worker.reputation + 1);
    worker.jobsCompleted++;
    this.reputationByAddress.set(worker.payoutAddress, worker.reputation);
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
        const startingRep = this.reputationByAddress.get(payoutAddress) ?? 100;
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
        if (w) w.inFlight = Math.max(0, w.inFlight - 1);
        if (obj.ok === true && obj.result && typeof obj.result === "object" && !Array.isArray(obj.result)) {
          pending.resolve(obj.result as Record<string, unknown>);
        } else {
          if (w) this.penalize(w, 2);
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
        this.penalize(worker, 5);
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
        this.reward(worker, latencyMs);
        return { work, difficulty: check.difficultyHex, workerAddress: worker.payoutAddress };
      } catch (err) {
        lastError = err instanceof Error ? err.message : "PoW job failed";
      }
    }
    throw new Error(lastError);
  }

  /**
   * Dispatches an allowlisted RPC query. Never credits workers for error responses.
   * For consensus-critical reads, cross-checks independent workers (distinct payoutAddress
   * AND distinct IP unless allowSameIpQuorum is enabled for local tests).
   */
  public async dispatchRpc(params: {
    body: Record<string, unknown>;
    quorum?: number;
    timeoutMs?: number;
  }): Promise<{ data: Record<string, unknown>; workerAddresses: string[]; quorumVerified: boolean }> {
    const action = params.body.action;
    if (!isAllowedRpcAction(action)) {
      throw new Error(`RPC action "${String(action)}" is not permitted`);
    }
    if (action === "work_generate") {
      throw new Error("Use dispatchWork() for work_generate jobs");
    }

    const desiredQuorum = params.quorum ?? 2;
    const isCritical = QUORUM_RPC_ACTIONS.has(action) && desiredQuorum > 1;

    if (isCritical) {
      const candidates = this.selectWorkers("rpc", new Set());
      const distinct: WorkerSocketRecord[] = [];
      const seenAddrs = new Set<string>();
      const seenIps = new Set<string>();
      for (const c of candidates) {
        if (seenAddrs.has(c.payoutAddress)) continue;
        if (!this.allowSameIpQuorum && seenIps.has(c.ip)) continue;
        seenAddrs.add(c.payoutAddress);
        seenIps.add(c.ip);
        distinct.push(c);
        if (distinct.length >= Math.max(desiredQuorum, 3)) break;
      }

      if (distinct.length >= desiredQuorum) {
        const settled = await Promise.allSettled(
          distinct.map(async (w) => {
            const res = await this.sendJob(w, { kind: "rpc", body: params.body }, params.timeoutMs);
            const digest = canonicalizeRpcResult(action, res.data);
            return { worker: w, data: res.data, latencyMs: res.latencyMs, digest };
          })
        );
        const validResponses = settled
          .filter(
            (
              r
            ): r is PromiseFulfilledResult<{
              worker: WorkerSocketRecord;
              data: Record<string, unknown>;
              latencyMs: number;
              digest: string;
            }> => {
              if (r.status === "fulfilled" && r.value.digest === null) {
                this.penalize(r.value.worker, 10);
                return false;
              }
              return r.status === "fulfilled" && r.value.digest !== null;
            }
          )
          .map((r) => r.value);

        const groups = new Map<string, typeof validResponses>();
        for (const item of validResponses) {
          const arr = groups.get(item.digest) ?? [];
          arr.push(item);
          groups.set(item.digest, arr);
        }

        let winningGroup: typeof validResponses | undefined;
        for (const g of groups.values()) {
          if (!winningGroup || g.length > winningGroup.length) winningGroup = g;
        }

        if (winningGroup && winningGroup.length >= desiredQuorum) {
          const winnerIds = new Set(winningGroup.map((x) => x.worker.id));
          for (const item of validResponses) {
            if (winnerIds.has(item.worker.id)) {
              this.reward(item.worker, item.latencyMs);
            } else {
              this.penalize(item.worker, 25);
            }
          }
          return {
            data: winningGroup[0].data,
            workerAddresses: winningGroup.map((x) => x.worker.payoutAddress),
            quorumVerified: true,
          };
        }
        throw new Error("RPC quorum consensus not reached across independent workers");
      }

      if (this.strictQuorum) {
        throw new Error(`Insufficient distinct RPC workers for quorum (${distinct.length}/${desiredQuorum})`);
      }
    }

    // Single-worker fallback with failover; never reward RPC error responses.
    const tried = new Set<string>();
    let lastError = "No available RPC workers";
    for (let attempt = 0; attempt < 3; attempt++) {
      const [worker] = this.selectWorkers("rpc", tried, 1);
      if (!worker) break;
      tried.add(worker.id);
      try {
        const { data, latencyMs } = await this.sendJob(
          worker,
          { kind: "rpc", body: params.body },
          params.timeoutMs
        );
        if (data.error !== undefined && data.error !== null) {
          lastError = typeof data.error === "string" ? data.error : "Worker returned error";
          continue;
        }
        if (QUORUM_RPC_ACTIONS.has(action) && canonicalizeRpcResult(action, data) === null) {
          this.penalize(worker, 15);
          lastError = "Worker returned incomplete RPC payload";
          continue;
        }
        this.reward(worker, latencyMs);
        return { data, workerAddresses: [worker.payoutAddress], quorumVerified: false };
      } catch (err) {
        lastError = err instanceof Error ? err.message : "RPC worker failed";
      }
    }
    throw new Error(lastError);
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
