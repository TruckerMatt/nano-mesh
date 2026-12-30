import { randomBytes } from "node:crypto";
import {
  closeSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { computeStateBlockHash } from "./blake2b";
import {
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  UINT_RE,
  type PrepaidSessionRecord,
  type PreparedPayout,
  type ReleasedPayoutRecord,
  type SerializedMeshState,
  type SignedStateBlock,
  type WorkerLedgerEntry,
} from "./types";

/** A payment can be claimed this long after its challenge expired. */
export const CLAIM_WINDOW_SEC = 30 * 86_400;
/**
 * By then every token for the payment has expired. Its hash is kept for good, because a payment
 * must never be credited twice; only the time and session go, which leaves about 70 bytes.
 */
const FORGET_CLAIM_DETAILS_AFTER_SEC = 2 * CLAIM_WINDOW_SEC;
const FORGET_SESSIONS_AFTER_SEC = 30 * 86_400;
/** What is left of a one-off payment after its call: worth nothing, but one record each. */
const DUST_RAW = 10n ** 15n;
const MIN_COMPACT_BYTES = 1024 * 1024;
const SESSION_ID_RE = /^ses_[0-9a-f]{20}$/;

interface TxClaim {
  at: number;
  sessionId: string | null;
}

/** One journal line: the records a change touched, with their new values. */
interface JournalEntry {
  claims?: Array<[string, number, string | null]>;
  sessions?: PrepaidSessionRecord[];
  workers?: WorkerLedgerEntry[];
  payoutChain?: { last?: SignedStateBlock; released: ReleasedPayoutRecord[] };
  settled?: string;
  jobs: number;
  paid: string;
}

function assertSignedBlock(b: unknown): asserts b is SignedStateBlock {
  const r = b as Record<string, unknown> | null;
  if (
    !r ||
    typeof r !== "object" ||
    r.type !== "state" ||
    typeof r.balance !== "string" ||
    !UINT_RE.test(r.balance) ||
    !["account", "previous", "representative", "link", "signature", "work"].every((k) => typeof r[k] === "string")
  ) {
    throw new Error("Invalid payout block in nano-mesh state file");
  }
}

/**
 * The ledger. `stateFile` holds a snapshot; each change is appended to `stateFile.journal`,
 * so its cost does not grow with the ledger. The journal is folded in now and then.
 */
export class MeshLedgerStore {
  private readonly stateFile?: string;
  private readonly journalFile?: string;
  private readonly nowSeconds: () => number;
  private readonly claims = new Map<string, TxClaim>();
  private readonly sessions = new Map<string, PrepaidSessionRecord>();
  private readonly workers = new Map<string, WorkerLedgerEntry>();
  private readonly locks = new Map<string, Promise<unknown>>();
  private released: ReleasedPayoutRecord[] = [];
  private lastBlock?: SignedStateBlock;
  /**
   * Hash of every payout counted as paid; never forgotten. Equal payouts signed on the same
   * previous block have the same hash, and only one payment is made for one hash.
   */
  private readonly settled = new Set<string>();
  /** Set while the snapshot on disk can be continued by appending to the journal. */
  private journalId?: string;
  private journalBytes = 0;
  private snapshotBytes = 0;
  private closed = false;
  private readonly beforeWrite?: () => void;
  /** Newest time in the ledger. Old records are dropped relative to it, not to the system clock. */
  private newest = 0;
  public totalJobsCompleted = 0;
  public totalPaidRaw = "0";

  /** `beforeWrite` may throw to stop a write, e.g. when the ledger's lock was lost. */
  constructor(options: { stateFile?: string; nowSeconds?: () => number; beforeWrite?: () => void } = {}) {
    this.beforeWrite = options.beforeWrite;
    this.stateFile = options.stateFile;
    this.journalFile = options.stateFile ? `${options.stateFile}.journal` : undefined;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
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

    const details = Array.isArray(data.claimDetails) ? data.claimDetails : [];
    data.claimedTxHashes.forEach((h, i) => this.loadClaim(h, details[i]?.[0], details[i]?.[1]));
    for (const s of data.sessions) {
      if (this.sessions.has(s?.sessionId)) {
        throw new Error(`Duplicate sessionId in state file: ${s.sessionId}`);
      }
      this.loadSession(s);
    }
    for (const w of data.workers) {
      if (typeof w?.address === "string" && this.workers.has(normalizeNanoAddress(w.address))) {
        throw new Error(`Duplicate worker address in state file: ${w.address}`);
      }
      this.loadWorker(w);
    }
    this.loadPayoutChain(data.lastPayoutBlock, data.releasedPayouts ?? []);
    if (data.settledPayouts !== undefined && !Array.isArray(data.settledPayouts)) {
      throw new Error("Invalid settledPayouts in nano-mesh state file");
    }
    for (const hash of data.settledPayouts ?? []) this.loadSettled(hash);
    this.totalJobsCompleted = data.totalJobsCompleted;
    this.totalPaidRaw = data.totalPaidRaw;
    this.snapshotBytes = raw.length;
    if (typeof data.journalId === "string") this.replayJournal(data.journalId);
  }

  private replayJournal(journalId: string): void {
    let text: string;
    try {
      const st = lstatSync(this.journalFile!);
      if (!st.isFile()) throw new Error("Refusing to load symlinked or non-file nano-mesh journal");
      text = readFileSync(this.journalFile!, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      this.journalId = journalId;
      return;
    }
    const lines = text.split("\n");
    // A crash can cut the last line short. That change was never reported as saved.
    const torn = lines.pop() !== "";
    if (lines.length > 0) {
      const header = JSON.parse(lines[0]) as { journalId?: unknown };
      // A journal of an earlier snapshot is already part of this one.
      if (header.journalId !== journalId) return;
    }
    for (const line of lines.slice(1)) {
      const e = JSON.parse(line) as JournalEntry;
      for (const [hash, at, sessionId] of e.claims ?? []) this.loadClaim(hash, at, sessionId);
      for (const s of e.sessions ?? []) this.loadSession(s);
      for (const w of e.workers ?? []) this.loadWorker(w);
      if (e.payoutChain) this.loadPayoutChain(e.payoutChain.last, e.payoutChain.released);
      if (e.settled !== undefined) this.loadSettled(e.settled);
      if (!Number.isInteger(e.jobs) || !UINT_RE.test(e.paid)) throw new Error("Corrupted nano-mesh journal");
      this.totalJobsCompleted = e.jobs;
      this.totalPaidRaw = e.paid;
    }
    // Without a journalId the next change writes a new snapshot instead of appending.
    if (!torn) {
      this.journalId = journalId;
      this.journalBytes = Buffer.byteLength(text, "utf8");
    }
  }

  private loadClaim(hash: unknown, at: unknown, sessionId: unknown): void {
    if (typeof hash !== "string" || !HEX_64_RE.test(hash)) {
      throw new Error("Invalid txHash in claimedTxHashes");
    }
    this.setClaim(hash.toUpperCase(), {
      at: typeof at === "number" && Number.isFinite(at) ? at : 0,
      sessionId: typeof sessionId === "string" ? sessionId : null,
    });
  }

  private loadSettled(hash: unknown): void {
    if (typeof hash !== "string" || !HEX_64_RE.test(hash)) {
      throw new Error("Invalid settledPayouts in nano-mesh state file");
    }
    this.settled.add(hash.toUpperCase());
  }

  private loadPayoutChain(last: unknown, released: unknown): void {
    if (last !== undefined) assertSignedBlock(last);
    if (
      !Array.isArray(released) ||
      !released.every(
        (r) => r && isValidNanoAddress(r.address) && UINT_RE.test(r.amountRaw) && HEX_64_RE.test(r.txHash)
      )
    ) {
      throw new Error("Invalid releasedPayouts in nano-mesh state file");
    }
    this.lastBlock = last;
    this.released = released;
  }

  private loadSession(s: PrepaidSessionRecord): void {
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
      !Number.isFinite(s.updatedAt) ||
      (s.tokenVersion !== undefined && !Number.isInteger(s.tokenVersion))
    ) {
      throw new Error("Invalid session record in nano-mesh state file");
    }
    this.setSession({ ...s });
  }

  private loadWorker(w: WorkerLedgerEntry): void {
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
      w.jobsCompleted < 0 ||
      (w.verifiedJobs !== undefined && (!Number.isInteger(w.verifiedJobs) || w.verifiedJobs < 0))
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
      if (p.block !== undefined) assertSignedBlock(p.block);
    }
    const norm = normalizeNanoAddress(w.address);
    this.workers.set(norm, {
      ...w,
      address: norm,
      ...(w.pendingPayout ? { pendingPayout: { ...w.pendingPayout } } : {}),
    });
  }

  /** Writes a full snapshot and starts a new journal. */
  public save(): void {
    if (!this.stateFile) return;
    // Another router may own the file by now.
    if (this.closed) throw new Error("The ledger is closed");
    this.beforeWrite?.();
    this.forgetOldRecords();
    mkdirSync(dirname(this.stateFile), { recursive: true, mode: 0o700 });
    const journalId = randomBytes(8).toString("hex");
    // Claims with details first, so that the list of details can end early.
    const claims = [...this.claims].sort((a, b) => Number(b[1].at > 0) - Number(a[1].at > 0));
    const payload: SerializedMeshState = {
      version: 1,
      claimedTxHashes: claims.map(([hash]) => hash),
      claimDetails: claims.filter(([, c]) => c.at > 0).map(([, c]) => [c.at, c.sessionId]),
      sessions: Array.from(this.sessions.values()),
      workers: Array.from(this.workers.values()),
      totalJobsCompleted: this.totalJobsCompleted,
      totalPaidRaw: this.totalPaidRaw,
      journalId,
      ...(this.lastBlock ? { lastPayoutBlock: this.lastBlock } : {}),
      releasedPayouts: this.released,
      settledPayouts: [...this.settled],
    };
    const text = JSON.stringify(payload);
    const tmp = `${this.stateFile}.tmp-${randomBytes(8).toString("hex")}`;
    let fd: number | undefined;
    try {
      fd = openSync(tmp, "wx", 0o600);
      writeFileSync(fd, text, { encoding: "utf8" });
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
    this.journalId = journalId;
    this.journalBytes = 0;
    this.snapshotBytes = text.length;
    try {
      unlinkSync(this.journalFile!);
    } catch {
      // None yet. A leftover one carries another journalId, so it is ignored and replaced.
    }
  }

  private setClaim(hash: string, claim: TxClaim): void {
    this.claims.set(hash, claim);
    this.newest = Math.max(this.newest, claim.at);
  }

  private setSession(s: PrepaidSessionRecord): void {
    this.sessions.set(s.sessionId, s);
    this.newest = Math.max(this.newest, s.updatedAt);
  }

  private forgetOldRecords(): void {
    const now = this.newest;
    for (const c of this.claims.values()) {
      if (c.at > 0 && now - c.at > FORGET_CLAIM_DETAILS_AFTER_SEC) Object.assign(c, { at: 0, sessionId: null });
    }
    for (const [id, s] of this.sessions) {
      if (now - s.updatedAt > FORGET_SESSIONS_AFTER_SEC && BigInt(s.balanceRaw) <= DUST_RAW) {
        this.sessions.delete(id);
      }
    }
  }

  /** Saves one change. When it throws, nothing was saved and the caller undoes the change. */
  private persist(changed: Omit<JournalEntry, "jobs" | "paid">): void {
    if (!this.stateFile) return;
    if (this.closed) throw new Error("The ledger is closed");
    this.beforeWrite?.();
    if (!this.journalId || this.journalBytes > Math.max(MIN_COMPACT_BYTES, this.snapshotBytes)) {
      this.save();
      return;
    }
    const entry: JournalEntry = { ...changed, jobs: this.totalJobsCompleted, paid: this.totalPaidRaw };
    const header = this.journalBytes === 0 ? `${JSON.stringify({ journalId: this.journalId })}\n` : "";
    const text = `${header}${JSON.stringify(entry)}\n`;
    const fd = openSync(this.journalFile!, this.journalBytes === 0 ? "w" : "a", 0o600);
    try {
      const before = fstatSync(fd).size;
      try {
        writeFileSync(fd, text, { encoding: "utf8" });
        fsyncSync(fd);
      } catch (err) {
        // Continue with a fresh snapshot, whatever is left of this line.
        this.journalId = undefined;
        ftruncateSync(fd, before);
        throw err;
      }
      this.journalBytes = before + Buffer.byteLength(text, "utf8");
    } finally {
      closeSync(fd);
    }
  }

  /** Folds the journal into the snapshot, which is all that version 0.1.0 reads, and stops writing. */
  public close(): void {
    try {
      if (!this.closed && this.journalBytes > 0) this.save();
    } finally {
      this.closed = true;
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
    return this.claims.has(txHash.toUpperCase());
  }

  /** The session a payment was credited to, or null when it is unknown. */
  public claimedBySession(txHash: string): string | null {
    return this.claims.get(txHash.toUpperCase())?.sessionId ?? null;
  }

  public claimTxAndCreditSession(params: {
    txHash: string;
    sessionId: string;
    amountRaw: bigint;
    nowSec: number;
    /** Token version to use when the session does not exist (any more). */
    tokenVersion?: number;
  }): PrepaidSessionRecord {
    const key = params.txHash.toUpperCase();
    if (!HEX_64_RE.test(key)) throw new Error("Invalid txHash");
    if (!SESSION_ID_RE.test(params.sessionId)) throw new Error("Invalid sessionId");
    if (params.amountRaw <= 0n) throw new Error("amountRaw must be positive");
    if (this.claims.has(key)) throw new Error("Payment txHash already redeemed");

    const prevSession = this.sessions.get(params.sessionId);
    const prevCopy = prevSession ? { ...prevSession } : undefined;
    const nextBalance = BigInt(prevSession?.balanceRaw ?? "0") + params.amountRaw;
    const updated: PrepaidSessionRecord = {
      sessionId: params.sessionId,
      balanceRaw: nextBalance.toString(),
      createdAt: prevSession?.createdAt ?? params.nowSec,
      updatedAt: params.nowSec,
      ...(prevSession?.tokenVersion ?? params.tokenVersion
        ? { tokenVersion: prevSession?.tokenVersion ?? params.tokenVersion }
        : {}),
    };
    const claim: TxClaim = { at: params.nowSec, sessionId: params.sessionId };

    this.setClaim(key, claim);
    this.setSession(updated);
    try {
      this.persist({ claims: [[key, claim.at, claim.sessionId]], sessions: [updated] });
    } catch (err) {
      this.claims.delete(key);
      if (prevCopy) this.sessions.set(params.sessionId, prevCopy);
      else this.sessions.delete(params.sessionId);
      throw err;
    }
    return updated;
  }

  public claimTxDirect(txHash: string): void {
    const key = txHash.toUpperCase();
    if (!HEX_64_RE.test(key)) throw new Error("Invalid txHash");
    if (this.claims.has(key)) throw new Error("Payment txHash already redeemed");
    const at = this.nowSeconds();
    this.setClaim(key, { at, sessionId: null });
    try {
      this.persist({ claims: [[key, at, null]] });
    } catch (err) {
      this.claims.delete(key);
      throw err;
    }
  }

  public getSession(sessionId: string): PrepaidSessionRecord | undefined {
    return this.sessions.get(sessionId);
  }

  /** Revokes every token issued for the session so far. Returns the new token version. */
  public rotateSession(sessionId: string, nowSec: number): number {
    const rec = this.sessions.get(sessionId);
    if (!rec) throw new Error("Session not found");
    const next = { ...rec, updatedAt: nowSec, tokenVersion: (rec.tokenVersion ?? 0) + 1 };
    this.setSession(next);
    try {
      this.persist({ sessions: [next] });
    } catch (err) {
      this.sessions.set(sessionId, rec);
      throw err;
    }
    return next.tokenVersion;
  }

  public debitSession(sessionId: string, amountRaw: bigint, nowSec: number): boolean {
    if (amountRaw < 0n) throw new Error("debit amount must be non-negative");
    const rec = this.sessions.get(sessionId);
    if (!rec) return false;
    const bal = BigInt(rec.balanceRaw);
    if (bal < amountRaw) return false;
    const prev = { ...rec };
    this.setSession({
      ...rec,
      balanceRaw: (bal - amountRaw).toString(),
      updatedAt: nowSec,
    });
    try {
      this.persist({ sessions: [this.sessions.get(sessionId)!] });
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
    this.setSession({
      ...rec,
      balanceRaw: (BigInt(rec.balanceRaw) + amountRaw).toString(),
      updatedAt: nowSec,
    });
    try {
      this.persist({ sessions: [this.sessions.get(sessionId)!] });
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

  /** `verified`: the result was proven, by valid work or by a quorum. */
  public creditWorkersBatch(credits: Array<{ address: string; amountRaw: bigint }>, verified = false): void {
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
        verifiedJobs: (prev?.verifiedJobs ?? 0) + (verified ? 1 : 0),
        ...(prev?.pendingPayout ? { pendingPayout: { ...prev.pendingPayout } } : {}),
      });
    }
    this.totalJobsCompleted++;

    try {
      this.persist({ workers: Array.from(prevMap.keys(), (a) => this.workers.get(a)!) });
    } catch (err) {
      for (const [norm, prev] of prevMap.entries()) {
        if (prev) this.workers.set(norm, prev);
        else this.workers.delete(norm);
      }
      this.totalJobsCompleted = prevJobs;
      throw err;
    }
  }

  /** Our newest signed block, so the next one builds on it even when a node lags behind. */
  public get lastPayoutBlock(): SignedStateBlock | undefined {
    return this.lastBlock;
  }

  /** True when a block with this hash already paid something, or is about to. */
  public isPayoutHashUsed(hash: string): boolean {
    const upper = hash.toUpperCase();
    return (
      this.settled.has(upper) ||
      (this.lastBlock !== undefined && computeStateBlockHash(this.lastBlock) === upper) ||
      [...this.workers.values()].some((w) => w.pendingPayout?.txHash?.toUpperCase() === upper)
    );
  }

  /** Changes one worker's entry together with the payout chain, in one write. */
  private updatePayout(
    entry: WorkerLedgerEntry | undefined,
    chain: { last?: SignedStateBlock; released: ReleasedPayoutRecord[] } | undefined,
    paidRaw = 0n,
    settledHash?: string
  ): void {
    if (settledHash && this.settled.has(settledHash)) {
      throw new Error(`Block ${settledHash} already paid another payout`);
    }
    const prev = entry && this.workers.get(entry.address);
    const before = { last: this.lastBlock, released: this.released, paid: this.totalPaidRaw };
    if (entry) this.workers.set(entry.address, entry);
    if (chain) {
      this.lastBlock = chain.last;
      this.released = chain.released;
    }
    if (settledHash) this.settled.add(settledHash);
    this.totalPaidRaw = (BigInt(this.totalPaidRaw) + paidRaw).toString();
    try {
      this.persist({
        ...(entry ? { workers: [entry] } : {}),
        ...(chain ? { payoutChain: chain } : {}),
        ...(settledHash ? { settled: settledHash } : {}),
      });
    } catch (err) {
      if (settledHash) this.settled.delete(settledHash);
      if (prev) this.workers.set(prev.address, prev);
      this.lastBlock = before.last;
      this.released = before.released;
      this.totalPaidRaw = before.paid;
      throw err;
    }
  }

  public reservePayout(
    address: string,
    minPayoutRaw: bigint,
    nowSec: number
  ): { id: string; amountRaw: bigint } | null {
    const entry = this.workers.get(normalizeNanoAddress(address));
    if (!entry || entry.pendingPayout) return null;
    const owed = BigInt(entry.owedRaw);
    if (owed < minPayoutRaw || owed <= 0n) return null;
    const id = `pay_${randomBytes(8).toString("hex")}`;
    this.updatePayout(
      { ...entry, owedRaw: "0", pendingPayout: { id, amountRaw: owed.toString(), ts: nowSec } },
      undefined
    );
    return { id, amountRaw: owed };
  }

  /** Saves a signed payout before its first broadcast. */
  public reservePreparedPayout(
    address: string,
    amountRaw: bigint,
    nowSec: number,
    prepared: PreparedPayout
  ): string {
    const entry = this.workers.get(normalizeNanoAddress(address));
    if (!entry || entry.pendingPayout || BigInt(entry.owedRaw) < amountRaw) {
      throw new Error("The worker's balance changed while the payout was prepared");
    }
    const id = `pay_${randomBytes(8).toString("hex")}`;
    this.updatePayout(
      {
        ...entry,
        owedRaw: (BigInt(entry.owedRaw) - amountRaw).toString(),
        pendingPayout: {
          id,
          amountRaw: amountRaw.toString(),
          ts: nowSec,
          txHash: prepared.hash,
          block: prepared.block,
        },
      },
      undefined
    );
    return id;
  }

  /** Saves the block that is to replace a payout of version 0.1.0 before its first broadcast. */
  public attachPayoutBlock(address: string, payoutId: string, prepared: PreparedPayout): void {
    const entry = this.workers.get(normalizeNanoAddress(address));
    if (!entry?.pendingPayout || entry.pendingPayout.id !== payoutId) throw new Error("The payout is not open any more");
    this.updatePayout(
      {
        ...entry,
        pendingPayout: { ...entry.pendingPayout, txHash: prepared.hash, block: prepared.block, legacy: true },
      },
      undefined
    );
  }

  /**
   * Counts a payout as paid. `foundHash` names its block when none was saved before. Throws if
   * that block already paid another payout.
   */
  public commitPayout(address: string, payoutId: string, signed?: SignedStateBlock, foundHash?: string): void {
    const entry = this.workers.get(normalizeNanoAddress(address));
    if (!entry || entry.pendingPayout?.id !== payoutId) return;
    const amount = BigInt(entry.pendingPayout.amountRaw);
    const hash = entry.pendingPayout.txHash ?? foundHash;
    this.updatePayout(
      {
        ...entry,
        paidTotalRaw: (BigInt(entry.paidTotalRaw) + amount).toString(),
        pendingPayout: undefined,
      },
      // A new block on our chain shuts out everything that was released before it.
      signed ? { last: signed, released: [] } : undefined,
      amount,
      hash && HEX_64_RE.test(hash) ? hash.toUpperCase() : undefined
    );
  }

  /** Makes the amount owed again. `txHash` names the signed block that was not accepted. */
  public releasePayout(address: string, payoutId: string, txHash?: string, byOperator = false): void {
    const entry = this.workers.get(normalizeNanoAddress(address));
    if (!entry || entry.pendingPayout?.id !== payoutId) return;
    const { amountRaw, legacy } = entry.pendingPayout;
    if (legacy && !byOperator) {
      // Still unknown whether 0.1.0 paid it, so the ledger has to be searched again.
      const { txHash: _hash, block: _block, legacy: _legacy, ...open } = entry.pendingPayout;
      this.updatePayout({ ...entry, pendingPayout: open }, undefined);
      return;
    }
    const released = this.released.filter((r) => r.txHash !== txHash);
    if (txHash) released.push({ address: entry.address, amountRaw, txHash });
    this.updatePayout(
      {
        ...entry,
        owedRaw: (BigInt(entry.owedRaw) + BigInt(amountRaw)).toString(),
        pendingPayout: undefined,
      },
      txHash ? { last: this.lastBlock, released } : undefined
    );
  }

  /** Forgets which block of ours is the newest, so that the nodes' word is taken for it. */
  public forgetLastPayoutBlock(): void {
    this.updatePayout(undefined, { last: undefined, released: this.released });
  }

  /** Records a confirmed receive block of ours as the newest one. */
  public setLastPayoutBlock(signed: SignedStateBlock): void {
    this.updatePayout(undefined, { last: signed, released: [] });
  }

  /**
   * `hash` turned out to be on our chain. If it is a payout that was released earlier, counts
   * it as paid and returns true.
   */
  public reviveReleasedPayout(hash: string): boolean {
    const found = this.released.find((r) => r.txHash === hash.toUpperCase());
    if (!found) return false;
    const entry = this.workers.get(found.address);
    if (!entry || this.settled.has(found.txHash.toUpperCase())) return false;
    const amount = BigInt(found.amountRaw);
    const owed = BigInt(entry.owedRaw);
    this.updatePayout(
      {
        ...entry,
        owedRaw: (owed > amount ? owed - amount : 0n).toString(),
        paidTotalRaw: (BigInt(entry.paidTotalRaw) + amount).toString(),
      },
      { last: this.lastBlock, released: [] },
      amount,
      found.txHash.toUpperCase()
    );
    return true;
  }
}
