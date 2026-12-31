import { tools } from "./nano-web";

export const RAW_PER_XNO = 10n ** 30n;
const XNO_DECIMAL_RE = /^\d{1,12}(?:\.\d{1,30})?$/;
export const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
export const HEX_128_RE = /^[0-9a-fA-F]{128}$/;
export const HEX_16_RE = /^[0-9a-fA-F]{16}$/;
export const UINT_RE = /^\d{1,39}$/;

export function xnoToRaw(xno: string): bigint {
  const trimmed = xno.trim();
  if (!XNO_DECIMAL_RE.test(trimmed)) {
    throw new Error(`Invalid XNO decimal amount: "${xno}"`);
  }
  const [whole, frac = ""] = trimmed.split(".");
  return BigInt(whole) * RAW_PER_XNO + BigInt(frac.padEnd(30, "0"));
}

export function rawToXno(raw: bigint | string): string {
  const val = typeof raw === "bigint" ? raw : BigInt(raw);
  if (val < 0n) return `-${rawToXno(-val)}`;
  const whole = val / RAW_PER_XNO;
  const frac = (val % RAW_PER_XNO).toString().padStart(30, "0").replace(/0+$/, "");
  return frac.length > 0 ? `${whole}.${frac}` : whole.toString();
}

export function isValidNanoAddress(address: string): boolean {
  return typeof address === "string" && tools.validateAddress(address);
}

export function normalizeNanoAddress(address: string): string {
  if (address.startsWith("xrb_")) {
    return `nano_${address.slice(4)}`;
  }
  return address;
}

/** Largest node reply a worker may forward, and the frame size the router accepts for it. */
export const MAX_WORKER_REPLY_BYTES = 1024 * 1024;
export const MAX_WORKER_FRAME_BYTES = MAX_WORKER_REPLY_BYTES + 64 * 1024;

export type WorkerCapability = "work" | "rpc";

export interface WorkerInfo {
  id: string;
  payoutAddress: string;
  capabilities: WorkerCapability[];
  reputation: number;
  ewmaLatencyMs: number;
  inFlight: number;
  maxConcurrency: number;
  connectedAt: number;
  jobsCompleted: number;
  jobsFailed: number;
}

export interface SignedStateBlock {
  type: "state";
  account: string;
  previous: string;
  representative: string;
  balance: string;
  link: string;
  signature: string;
  work: string;
}

export interface PendingPayoutRecord {
  id: string;
  amountRaw: string;
  ts: number;
  /** Hash of `block`; both are saved before the first broadcast. */
  txHash?: string;
  block?: SignedStateBlock;
  /** Left open by version 0.1.0 without its hash, so the ledger has to be searched for it. */
  legacy?: boolean;
}

/** A signed payout that nodes refused. It may only be replaced on the same previous block. */
export interface ReleasedPayoutRecord {
  address: string;
  amountRaw: string;
  txHash: string;
}

export interface WorkerLedgerEntry {
  address: string;
  owedRaw: string;
  paidTotalRaw: string;
  jobsCompleted: number;
  /** Jobs whose result was proven: valid work, or an answer a quorum agreed on. */
  verifiedJobs?: number;
  pendingPayout?: PendingPayoutRecord;
}

export interface PrepaidSessionRecord {
  sessionId: string;
  balanceRaw: string;
  createdAt: number;
  updatedAt: number;
  /** Raised to revoke every token issued before (absent = 0). */
  tokenVersion?: number;
}

export interface SerializedMeshState {
  version: 1;
  claimedTxHashes: string[];
  sessions: PrepaidSessionRecord[];
  workers: WorkerLedgerEntry[];
  totalJobsCompleted: number;
  totalPaidRaw: string;
  /** [claimed at, session credited] for each entry of claimedTxHashes. Absent in 0.1.0 files. */
  claimDetails?: Array<[number, string | null]>;
  /** Identifies the journal file that continues this snapshot. */
  journalId?: string;
  lastPayoutBlock?: SignedStateBlock;
  releasedPayouts?: ReleasedPayoutRecord[];
  /** Hashes of all payouts ever counted as paid. Absent in files of older versions. */
  settledPayouts?: string[];
}

export interface MeshPayoutSigner {
  readonly address: string;
  send(params: { to: string; amountRaw: bigint }): Promise<{
    hash: string;
    amountRaw: string;
    amountXno: string;
    to: string;
  }>;
}

export interface PreparedPayout {
  hash: string;
  block: SignedStateBlock;
}

/** The confirmed state of the payout account that the next block is built on. */
export interface PayoutChainHead {
  frontier: string;
  balanceRaw: bigint;
  representative: string;
  /** Hashes of the blocks after our last known one, newest first. */
  passed: string[];
}

export interface PayoutSearchState {
  /** Newest block examined, and where to go on downwards. */
  top?: string;
  next?: string;
  examined: number;
}

/** A signer whose blocks can be saved before they are broadcast, so no crash can pay twice. */
export interface DurablePayoutSigner extends MeshPayoutSigner {
  /** Null when the account is not opened. Throws when nodes do not agree on a chain with `last`. */
  chainHead(last?: SignedStateBlock): Promise<PayoutChainHead | null>;
  /** Signs a payout on top of `head` without broadcasting it. */
  prepare(params: { to: string; amountRaw: bigint; head: PayoutChainHead | null }): Promise<PreparedPayout>;
  broadcast(prepared: PreparedPayout): Promise<{ outcome: "accepted" | "rejected" | "unknown"; error: string }>;
  /** included: confirmed. replaced: another block took its place. open: nothing did yet. */
  chainStatus(prepared: PreparedPayout): Promise<"included" | "replaced" | "open" | "unknown">;
  /**
   * Continues the search of the account's own chain for a payout whose hash was never saved.
   * absent: it is not on the chain up to `state.top`. unclear: a person has to look.
   */
  searchPayment(
    params: { to: string; amountRaw: bigint; sinceSec: number },
    state: PayoutSearchState
  ): Promise<{ result: "found" | "absent" | "more" | "unclear"; hash?: string }>;
  /** Receives confirmed incoming funds of at least `minRaw` each and returns the amount received. */
  receivePending(params: {
    last?: SignedStateBlock;
    minRaw: bigint;
    onHead: (head: PayoutChainHead) => void;
    onReceived: (signed: SignedStateBlock) => void;
  }): Promise<bigint>;
}

export interface MeshRouterOptions {
  /** Router Nano receiving address for Nano402 client payments. */
  payTo: string;
  /** HMAC secret (min 16 chars) for prepaid session & top-up intent tokens. */
  sessionSecret: string;
  /** Upstream Nano RPC URL(s) used by the router to verify client payments. */
  verifyRpcUrl: string;
  /** Optional payout signer enabling automatic feeless worker payouts. */
  payoutSigner?: MeshPayoutSigner;
  /** Optional shared token required for workers to register. */
  workerAuthToken?: string;
  /** Price per work_generate call in XNO (default: "0.00005"). */
  workPriceXno?: string;
  /** Price per RPC call in XNO (default: "0.00001"). */
  rpcPriceXno?: string;
  /** Worker revenue share in basis points (default: 9000 = 90%). */
  workerShareBps?: number;
  /** Minimum owed balance before triggering auto-payout (default: "0.001"). */
  minPayoutXno?: string;
  /** Quorum count for critical RPC queries (block_info, account_info, account_balance, etc.). Default: 2. */
  rpcQuorum?: number;
  /** Refuse quorum actions (503) while too few distinct workers are online. Default: true. */
  strictQuorum?: boolean;
  /** Allow multiple workers from the same IP in a single quorum (local testing ONLY). Default: false. */
  allowSameIpQuorum?: boolean;
  /** Minimum allowed PoW difficulty hex (16-hex, default: "fff0000000000000"). */
  minDifficulty?: string;
  /** Maximum allowed PoW difficulty hex (16-hex, default: "fffffff800000000"). */
  maxDifficulty?: string;
  /** @deprecated Payment amounts are always derived from hash-verified blocks; this is ignored. */
  verifyPreviousBalance?: boolean;
  /** Distinct verifyRpcUrl nodes that must confirm a client payment (default: 2, or 1 with one URL). */
  verifyRpcQuorum?: number;
  /**
   * IPs or CIDR ranges of reverse proxies whose X-Forwarded-For header is believed.
   * The header is ignored on connections from anywhere else. Default: none.
   */
  trustedProxies?: string[];
  /** Paid /rpc calls allowed per session, and per client IP, in 10 seconds. Default: 200. */
  rpcRateMax?: number;
  /** Allow unauthenticated /rpc requests (local dev/testing). Default: false. */
  freeMode?: boolean;
  /** Path to atomic 0600 JSON ledger state file. */
  stateFile?: string;
  /** Bind host (default: 127.0.0.1). */
  host?: string;
  /** Bind port (default: 4060; 0 for ephemeral). */
  port?: number;
  /** Explicit CORS origin. */
  corsOrigin?: string;
  /** Custom fetch implementation for testing. */
  fetchImpl?: typeof fetch;
  /** Called when another router took over the ledger; this one then stops by itself. */
  onLedgerLost?: () => void;
  /** Custom clock (unix seconds) for testing. */
  nowSeconds?: () => number;
}

export interface MeshWorkerOptions {
  /** Router WebSocket URL (ws:// or wss://, e.g. ws://127.0.0.1:4060/ws/worker). */
  routerUrl: string;
  /** Nano address to receive instant feeless worker payouts. */
  payoutAddress: string;
  /** Capabilities advertised to the router ("work", "rpc"). */
  capabilities: WorkerCapability[];
  /** Optional GPU nano-work-server URL for work_generate jobs. */
  workUrl?: string;
  /** Allow CPU fallback work generation (suitable for dev threshold / testing). */
  cpuWorkFallback?: boolean;
  /** Optional local Nano node JSON-RPC URL for RPC jobs. */
  nodeRpcUrl?: string;
  /** Optional worker registration auth token. */
  authToken?: string;
  /** Max concurrent jobs accepted from the router (default: 4). */
  maxConcurrency?: number;
  /** Request timeout in ms for local work/node RPC (default: 8000). */
  timeoutMs?: number;
  /** Custom fetch implementation for testing. */
  fetchImpl?: typeof fetch;
}
