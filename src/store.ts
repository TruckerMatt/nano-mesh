import { randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import {
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  UINT_RE,
  type PrepaidSessionRecord,
  type SerializedMeshState,
  type WorkerLedgerEntry,
} from "./types";

const MAX_CLAIMED_HASHES = 500_000;
const SESSION_ID_RE = /^ses_[0-9a-f]{20}$/;

export class MeshLedgerStore {
  private readonly stateFile?: string;
  private readonly claimedTxHashes = new Set<string>();
  private readonly sessions = new Map<string, PrepaidSessionRecord>();
  private readonly workers = new Map<string, WorkerLedgerEntry>();
  private readonly locks = new Map<string, Promise<unknown>>();
  public totalJobsCompleted = 0;
  public totalPaidRaw = "0";

  constructor(options: { stateFile?: string } = {}) {
    this.stateFile = options.stateFile;
    this.load();
  }

  private load(): void {
    if (!this.stateFile) return;
    let st;
    try {
      st = lstatSync(this.stateFile);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      throw err;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error("Refusing to load symlinked or non-file nano-mesh state file");
    }
    const raw = readFileSync(this.stateFile, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid nano-mesh state file");
    }
    const data = parsed as Partial<SerializedMeshState>;
    if (
      data.version !== 1 ||
      !Array.isArray(data.claimedTxHashes) ||
      !Array.isArray(data.sessions) ||
      !Array.isArray(data.workers) ||
      typeof data.totalJobsCompleted !== "number" ||
      !Number.isInteger(data.totalJobsCompleted) ||
      data.totalJobsCompleted < 0 ||
      typeof data.totalPaidRaw !== "string" ||
      !UINT_RE.test(data.totalPaidRaw)
    ) {
      throw new Error("Unsupported or corrupted nano-mesh state file");
    }

    for (const h of data.claimedTxHashes) {
      if (typeof h !== "string" || !HEX_64_RE.test(h)) {
        throw new Error("Invalid txHash in claimedTxHashes");
      }
      this.claimedTxHashes.add(h.toUpperCase());
    }

    for (const s of data.sessions) {
      if (
        !s ||
        typeof s !== "object" ||
        typeof s.sessionId !== "string" ||
        !SESSION_ID_RE.test(s.sessionId) ||
        typeof s.balanceRaw !== "string" ||
        !UINT_RE.test(s.balanceRaw) ||
        typeof s.createdAt !== "number" ||
        !Number.isFinite(s.createdAt) ||
        typeof s.updatedAt !== "number" ||
        !Number.isFinite(s.updatedAt)
      ) {
        throw new Error("Invalid session record in nano-mesh state file");
      }
      if (this.sessions.has(s.sessionId)) {
        throw new Error(`Duplicate sessionId in state file: ${s.sessionId}`);
      }
      this.sessions.set(s.sessionId, { ...s });
    }

    for (const w of data.workers) {
      if (
        !w ||
        typeof w !== "object" ||
        typeof w.address !== "string" ||
        !isValidNanoAddress(w.address) ||
        typeof w.owedRaw !== "string" ||
        !UINT_RE.test(w.owedRaw) ||
        typeof w.paidTotalRaw !== "string" ||
        !UINT_RE.test(w.paidTotalRaw) ||
        typeof w.jobsCompleted !== "number" ||
        !Number.isInteger(w.jobsCompleted) ||
        w.jobsCompleted < 0
      ) {
        throw new Error("Invalid worker ledger entry in nano-mesh state file");
      }
      if (w.pendingPayout !== undefined) {
        const p = w.pendingPayout;
        if (
          !p ||
          typeof p !== "object" ||
          typeof p.id !== "string" ||
          typeof p.amountRaw !== "string" ||
          !UINT_RE.test(p.amountRaw) ||
          typeof p.ts !== "number" ||
          !Number.isFinite(p.ts)
        ) {
          throw new Error("Invalid pendingPayout in nano-mesh state file");
        }
      }
      const norm = normalizeNanoAddress(w.address);
      if (this.workers.has(norm)) {
        throw new Error(`Duplicate worker address in state file: ${norm}`);
      }
      this.workers.set(norm, {
        ...w,
        address: norm,
        ...(w.pendingPayout ? { pendingPayout: { ...w.pendingPayout } } : {}),
      });
    }

    this.totalJobsCompleted = data.totalJobsCompleted;
    this.totalPaidRaw = data.totalPaidRaw;
  }

  public save(): void {
    if (!this.stateFile) return;
    mkdirSync(dirname(this.stateFile), { recursive: true, mode: 0o700 });
    const payload: SerializedMeshState = {
      version: 1,
      claimedTxHashes: Array.from(this.claimedTxHashes),
      sessions: Array.from(this.sessions.values()),
      workers: Array.from(this.workers.values()),
      totalJobsCompleted: this.totalJobsCompleted,
      totalPaidRaw: this.totalPaidRaw,
    };
    const tmp = `${this.stateFile}.tmp-${randomBytes(8).toString("hex")}`;
    let fd: number | undefined;
    try {
      fd = openSync(tmp, "wx", 0o600);
      writeFileSync(fd, JSON.stringify(payload), { encoding: "utf8" });
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      renameSync(tmp, this.stateFile);
    } catch (err) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close error
        }
      }
      try {
        unlinkSync(tmp);
      } catch {
        // Ignore cleanup error
      }
      throw err;
    }
  }

  public withLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(key) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    const chain = next.catch(() => {});
    this.locks.set(key, chain);
    return next.finally(() => {
      if (this.locks.get(key) === chain) {
        this.locks.delete(key);
      }
    });
  }

  public hasClaimedTx(txHash: string): boolean {
    return this.claimedTxHashes.has(txHash.toUpperCase());
  }

  public claimTxAndCreditSession(params: {
    txHash: string;
    sessionId: string;
    amountRaw: bigint;
    nowSec: number;
  }): PrepaidSessionRecord {
    const key = params.txHash.toUpperCase();
    if (!HEX_64_RE.test(key)) throw new Error("Invalid txHash");
    if (!SESSION_ID_RE.test(params.sessionId)) throw new Error("Invalid sessionId");
    if (params.amountRaw <= 0n) throw new Error("amountRaw must be positive");
    if (this.claimedTxHashes.has(key)) throw new Error("Payment txHash already redeemed");
    if (this.claimedTxHashes.size >= MAX_CLAIMED_HASHES) {
      throw new Error("Replay index capacity reached");
    }

    const prevSession = this.sessions.get(params.sessionId);
    const prevCopy = prevSession ? { ...prevSession } : undefined;
    const nextBalance = BigInt(prevSession?.balanceRaw ?? "0") + params.amountRaw;
    const updated: PrepaidSessionRecord = {
      sessionId: params.sessionId,
      balanceRaw: nextBalance.toString(),
      createdAt: prevSession?.createdAt ?? params.nowSec,
      updatedAt: params.nowSec,
    };

    this.claimedTxHashes.add(key);
    this.sessions.set(params.sessionId, updated);
    try {
      this.save();
    } catch (err) {
      this.claimedTxHashes.delete(key);
      if (prevCopy) this.sessions.set(params.sessionId, prevCopy);
      else this.sessions.delete(params.sessionId);
      throw err;
    }
    return updated;
  }

  public claimTxDirect(txHash: string): void {
    const key = txHash.toUpperCase();
    if (!HEX_64_RE.test(key)) throw new Error("Invalid txHash");
    if (this.claimedTxHashes.has(key)) throw new Error("Payment txHash already redeemed");
    if (this.claimedTxHashes.size >= MAX_CLAIMED_HASHES) {
      throw new Error("Replay index capacity reached");
    }
    this.claimedTxHashes.add(key);
    try {
      this.save();
    } catch (err) {
      this.claimedTxHashes.delete(key);
      throw err;
    }
  }

  public getSession(sessionId: string): PrepaidSessionRecord | undefined {
    return this.sessions.get(sessionId);
  }

  public debitSession(sessionId: string, amountRaw: bigint, nowSec: number): boolean {
    if (amountRaw < 0n) throw new Error("debit amount must be non-negative");
    const rec = this.sessions.get(sessionId);
    if (!rec) return false;
    const bal = BigInt(rec.balanceRaw);
    if (bal < amountRaw) return false;
    const prev = { ...rec };
    this.sessions.set(sessionId, {
      ...rec,
      balanceRaw: (bal - amountRaw).toString(),
      updatedAt: nowSec,
    });
    try {
      this.save();
    } catch (err) {
      this.sessions.set(sessionId, prev);
      throw err;
    }
    return true;
  }

  public refundSession(sessionId: string, amountRaw: bigint, nowSec: number): void {
    if (amountRaw <= 0n) return;
    const rec = this.sessions.get(sessionId);
    if (!rec) return;
    const prev = { ...rec };
    this.sessions.set(sessionId, {
      ...rec,
      balanceRaw: (BigInt(rec.balanceRaw) + amountRaw).toString(),
      updatedAt: nowSec,
    });
    try {
      this.save();
    } catch (err) {
      this.sessions.set(sessionId, prev);
      throw err;
    }
  }

  public getWorker(address: string): WorkerLedgerEntry | undefined {
    if (!isValidNanoAddress(address)) return undefined;
    return this.workers.get(normalizeNanoAddress(address));
  }

  public listWorkers(): WorkerLedgerEntry[] {
    return Array.from(this.workers.values()).map((w) => ({
      ...w,
      ...(w.pendingPayout ? { pendingPayout: { ...w.pendingPayout } } : {}),
    }));
  }

  public creditWorker(address: string, amountRaw: bigint): void {
    this.creditWorkersBatch([{ address, amountRaw }]);
  }

  public creditWorkersBatch(credits: Array<{ address: string; amountRaw: bigint }>): void {
    if (credits.length === 0) return;
    // Validate all entries BEFORE mutating in-memory state.
    const normalizedCredits: Array<{ address: string; amountRaw: bigint }> = [];
    for (const c of credits) {
      if (!isValidNanoAddress(c.address)) {
        throw new Error(`Invalid worker payout address: ${c.address}`);
      }
      if (c.amountRaw < 0n) {
        throw new Error("Worker credit must be non-negative");
      }
      normalizedCredits.push({ address: normalizeNanoAddress(c.address), amountRaw: c.amountRaw });
    }

    const prevMap = new Map<string, WorkerLedgerEntry | undefined>();
    const prevJobs = this.totalJobsCompleted;

    for (const c of normalizedCredits) {
      if (!prevMap.has(c.address)) {
        const cur = this.workers.get(c.address);
        prevMap.set(c.address, cur ? { ...cur } : undefined);
      }
      const prev = this.workers.get(c.address);
      this.workers.set(c.address, {
        address: c.address,
        owedRaw: (BigInt(prev?.owedRaw ?? "0") + c.amountRaw).toString(),
        paidTotalRaw: prev?.paidTotalRaw ?? "0",
        jobsCompleted: (prev?.jobsCompleted ?? 0) + 1,
        ...(prev?.pendingPayout ? { pendingPayout: { ...prev.pendingPayout } } : {}),
      });
    }
    this.totalJobsCompleted++;

    try {
      this.save();
    } catch (err) {
      for (const [norm, prev] of prevMap.entries()) {
        if (prev) this.workers.set(norm, prev);
        else this.workers.delete(norm);
      }
      this.totalJobsCompleted = prevJobs;
      throw err;
    }
  }

  public reservePayout(address: string, minPayoutRaw: bigint, nowSec: number): { id: string; amountRaw: bigint } | null {
    const norm = normalizeNanoAddress(address);
    const entry = this.workers.get(norm);
    if (!entry || entry.pendingPayout) return null;
    const owed = BigInt(entry.owedRaw);
    if (owed < minPayoutRaw || owed <= 0n) return null;

    const prevCopy = { ...entry };
    const id = `pay_${randomBytes(8).toString("hex")}`;
    this.workers.set(norm, {
      ...entry,
      owedRaw: "0",
      pendingPayout: { id, amountRaw: owed.toString(), ts: nowSec },
    });
    try {
      this.save();
    } catch (err) {
      this.workers.set(norm, prevCopy);
      throw err;
    }
    return { id, amountRaw: owed };
  }

  public commitPayout(address: string, payoutId: string): void {
    const norm = normalizeNanoAddress(address);
    const entry = this.workers.get(norm);
    if (!entry || entry.pendingPayout?.id !== payoutId) return;
    const prevCopy = { ...entry, pendingPayout: { ...entry.pendingPayout } };
    const prevTotalPaid = this.totalPaidRaw;
    const paidAmt = BigInt(entry.pendingPayout.amountRaw);
    this.workers.set(norm, {
      ...entry,
      paidTotalRaw: (BigInt(entry.paidTotalRaw) + paidAmt).toString(),
      pendingPayout: undefined,
    });
    this.totalPaidRaw = (BigInt(this.totalPaidRaw) + paidAmt).toString();
    try {
      this.save();
    } catch (err) {
      this.workers.set(norm, prevCopy);
      this.totalPaidRaw = prevTotalPaid;
      throw err;
    }
  }

  public releasePayout(address: string, payoutId: string): void {
    const norm = normalizeNanoAddress(address);
    const entry = this.workers.get(norm);
    if (!entry || entry.pendingPayout?.id !== payoutId) return;
    const prevCopy = { ...entry, pendingPayout: { ...entry.pendingPayout } };
    const amt = BigInt(entry.pendingPayout.amountRaw);
    this.workers.set(norm, {
      ...entry,
      owedRaw: (BigInt(entry.owedRaw) + amt).toString(),
      pendingPayout: undefined,
    });
    try {
      this.save();
    } catch (err) {
      this.workers.set(norm, prevCopy);
      throw err;
    }
  }
}
