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

export interface PendingPayoutRecord {
  id: string;
  amountRaw: string;
  ts: number;
  txHash?: string;
}

export interface WorkerLedgerEntry {
  address: string;
  owedRaw: string;
  paidTotalRaw: string;
  jobsCompleted: number;
  pendingPayout?: PendingPayoutRecord;
}

export interface PrepaidSessionRecord {
  sessionId: string;
  balanceRaw: string;
  createdAt: number;
  updatedAt: number;
}

export interface SerializedMeshState {
  version: 1;
  claimedTxHashes: string[];
  sessions: PrepaidSessionRecord[];
  workers: WorkerLedgerEntry[];
  totalJobsCompleted: number;
  totalPaidRaw: string;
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
  /** Require full quorum strictly (fail 503 if too few distinct workers online). Default: false. */
  strictQuorum?: boolean;
  /** Allow multiple workers from the same IP in a single quorum (local testing ONLY). Default: false. */
  allowSameIpQuorum?: boolean;
  /** Minimum allowed PoW difficulty hex (16-hex, default: "fff0000000000000"). */
  minDifficulty?: string;
  /** Maximum allowed PoW difficulty hex (16-hex, default: "fffffff800000000"). */
  maxDifficulty?: string;
  /** Verify client payment send amount against previous block balance delta. Default: false. */
  verifyPreviousBalance?: boolean;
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
