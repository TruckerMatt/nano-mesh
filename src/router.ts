import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { WebSocketServer } from "ws";
import { clientIpReader } from "./client-ip";
import { lockStateFile } from "./lock";
import { tools } from "./nano-web";
import { MeshPayoutEngine } from "./payout";
import { MeshWorkerPool } from "./pool";
import {
  parseDifficultyHex,
  POW_THRESHOLD_DEV,
  POW_THRESHOLD_RECEIVE,
  POW_THRESHOLD_SEND,
  validateNanoWork,
} from "./pow";
import { isAllowedRpcAction, sanitizeRpcRequest } from "./rpc-policy";
import { CLAIM_WINDOW_SEC, MeshLedgerStore } from "./store";
import {
  HEX_128_RE,
  HEX_64_RE,
  isValidNanoAddress,
  MAX_WORKER_FRAME_BYTES,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  xnoToRaw,
  type MeshRouterOptions,
  type PrepaidSessionRecord,
} from "./types";
import { VerifiedRpc, type IncomingPayment } from "./verified-rpc";

const MAX_BODY_BYTES = 64 * 1024;
// Tokens carry their expiry only, so these also date them. Keep them as they are.
const TOPUP_INTENT_TTL_SEC = 600;
const CHALLENGE_TTL_SEC = 180;
/** Node clocks may be this far behind ours. */
const CLOCK_SLACK_SEC = 30;
const HTTP_RATE_MAX = 30;
const HTTP_RATE_WINDOW_MS = 10_000;
/** A failed call is refunded, so it uses up this many calls of the rate limit instead. */
const FAILED_CALL_WEIGHT = 5;
/** A session token stops working when its session has not been used for this long. */
const SESSION_IDLE_SEC = 365 * 86_400;
/** Range of the random part of every requested amount: 0.000000000000001 XNO. */
const AMOUNT_OFFSET_RANGE = 10n ** 15n;
const CLOSE_TIMEOUT_MS = 15_000;

export interface MeshRouterInstance {
  readonly host: string;
  readonly port: number;
  readonly url: string;
  readonly wsUrl: string;
  readonly store: MeshLedgerStore;
  readonly pool: MeshWorkerPool;
  close(): Promise<void>;
}

function formatHostForUrl(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function isValidHostHeader(req: IncomingMessage): boolean {
  if (typeof req.headers.host !== "string" || !req.headers.host.trim()) return false;
  try {
    return isLoopbackHostname(new URL(`http://${req.headers.host}`).hostname);
  } catch {
    return false;
  }
}

function isValidOriginHeaderForLoopback(req: IncomingMessage, corsOrigin?: string): boolean {
  const origin = req.headers.origin;
  if (origin === undefined) return true;
  // The operator allowed this origin explicitly.
  if (corsOrigin && (corsOrigin === "*" || origin === corsOrigin)) return true;
  if (typeof origin !== "string" || !origin.trim()) return false;
  try {
    return isLoopbackHostname(new URL(origin).hostname);
  } catch {
    return false;
  }
}

function isJsonContentType(header: string | undefined): boolean {
  if (typeof header !== "string") return false;
  return header.split(";")[0].trim().toLowerCase() === "application/json";
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  setSecurityHeaders(res);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

function signToken(secret: string, domain: string, payload: unknown): string {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = createHmac("sha256", secret).update(`${domain}:${encoded}`).digest("base64url");
  return `${encoded}.${sig}`;
}

function verifyToken<T>(secret: string, domain: string, token: string): T | null {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;
  const expected = createHmac("sha256", secret).update(`${domain}:${encoded}`).digest("base64url");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    return JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as T;
  } catch {
    return null;
  }
}

/** Adds 1 to 10^15 raw, so no two requests ask for the same amount and none can be guessed. */
function uniqueAmount(baseRaw: bigint): bigint {
  return baseRaw + (BigInt(`0x${randomBytes(16).toString("hex")}`) % AMOUNT_OFFSET_RANGE) + 1n;
}

/**
 * The text a payer signs with the sending account's key to claim a payment of another amount.
 * `token` is the top-up intent or the payment challenge.
 */
export function paymentClaimMessage(txHash: string, token: string): string {
  return `nano-mesh claim ${txHash.toUpperCase()} for ${token}`;
}

function readJsonBody(
  req: IncomingMessage,
  maxBytes = MAX_BODY_BYTES
): Promise<{ ok: true; data: unknown } | { ok: false; status: number; error: string }> {
  return new Promise((resolve) => {
    const cl = Number(req.headers["content-length"] ?? "0");
    if (Number.isFinite(cl) && cl > maxBytes) {
      resolve({ ok: false, status: 413, error: "Payload too large" });
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        req.pause();
        resolve({ ok: false, status: 413, error: "Payload too large" });
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      const text = Buffer.concat(chunks).toString("utf8");
      if (!text.trim()) {
        resolve({ ok: true, data: {} });
        return;
      }
      try {
        resolve({ ok: true, data: JSON.parse(text) });
      } catch {
        resolve({ ok: false, status: 400, error: "Invalid JSON body" });
      }
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      resolve({ ok: false, status: 400, error: "Request stream error" });
    });
    req.on("close", () => {
      if (settled) return;
      settled = true;
      resolve({ ok: false, status: 400, error: "Request closed prematurely" });
    });
  });
}

/** Whoever can sign with the sending account's key made the payment, whatever its amount. */
function signedBySender(payment: IncomingPayment, token: string, signature: string | undefined): boolean {
  if (!signature) return false;
  try {
    return tools.verify(payment.senderKey, signature, paymentClaimMessage(payment.hash, token));
  } catch {
    return false;
  }
}

export async function createMeshRouter(
  options: MeshRouterOptions
): Promise<MeshRouterInstance> {
  if (!isValidNanoAddress(options.payTo)) {
    throw new Error(`Invalid payTo address: ${options.payTo}`);
  }
  const payTo = normalizeNanoAddress(options.payTo);
  if (!options.sessionSecret || options.sessionSecret.trim().length < 16) {
    throw new Error("sessionSecret must be at least 16 non-whitespace characters");
  }
  const verifyRpc = new VerifiedRpc({
    urls: options.verifyRpcUrl,
    quorum: options.verifyRpcQuorum,
    fetchImpl: options.fetchImpl,
  });
  const clientIpOf = clientIpReader(options.trustedProxies);
  const strictQuorum = options.strictQuorum !== false;
  const rpcRateMax = options.rpcRateMax ?? 200;
  if (!Number.isInteger(rpcRateMax) || rpcRateMax < 1) {
    throw new Error("rpcRateMax must be a positive integer");
  }

  const workPriceRaw = xnoToRaw(options.workPriceXno ?? "0.00005");
  const rpcPriceRaw = xnoToRaw(options.rpcPriceXno ?? "0.00001");
  const minPayoutRaw = xnoToRaw(options.minPayoutXno ?? "0.001");
  const workerShareBps = options.workerShareBps ?? 9000;
  if (!Number.isInteger(workerShareBps) || workerShareBps < 0 || workerShareBps > 10_000) {
    throw new Error("workerShareBps must be an integer between 0 and 10000");
  }
  const rpcQuorum = Math.max(1, Math.min(5, Math.floor(options.rpcQuorum ?? 2)));
  const freeMode = options.freeMode === true;
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4060;
  const boundToLoopback = isLoopbackHostname(host);
  const urlHost = formatHostForUrl(host);
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const minDifficulty = options.minDifficulty
    ? parseDifficultyHex(options.minDifficulty)
    : POW_THRESHOLD_DEV;
  const maxDifficulty = options.maxDifficulty
    ? parseDifficultyHex(options.maxDifficulty)
    : POW_THRESHOLD_SEND;

  if (minDifficulty > maxDifficulty) throw new Error("minDifficulty must be <= maxDifficulty");

  let ledgerLost = false;
  let instance: MeshRouterInstance | undefined;
  const lock = options.stateFile
    ? lockStateFile(options.stateFile, () => {
        ledgerLost = true;
        console.error("[nano-mesh] Another router took over the state file; stopping");
        void Promise.resolve(instance?.close())
          .catch(() => {})
          .finally(() => options.onLedgerLost?.());
      })
    : undefined;
  let store: MeshLedgerStore;
  try {
    store = new MeshLedgerStore({ stateFile: options.stateFile, nowSeconds, beforeWrite: lock?.assertHeld });
  } catch (err) {
    lock?.release();
    throw err;
  }
  const pool = new MeshWorkerPool({
    workerAuthToken: options.workerAuthToken,
    minDifficulty,
    maxDifficulty,
    strictQuorum,
    allowSameIpQuorum: options.allowSameIpQuorum,
    priorJobs: (address) => store.getWorker(address)?.verifiedJobs ?? 0,
  });
  const payoutEngine = new MeshPayoutEngine({
    store,
    signer: options.payoutSigner,
    minPayoutRaw,
    // Every real payment is at least the price of a call.
    minReceiveRaw: workPriceRaw < rpcPriceRaw ? workPriceRaw : rpcPriceRaw,
    nowSeconds,
    onEvent: (msg) => console.log(`[nano-mesh payout] ${msg}`),
  });

  let actualPort = port;
  const httpRateByIp = new Map<string, { start: number; count: number }>();

  const checkHttpRate = (ip: string): boolean => {
    const now = Date.now();
    if (httpRateByIp.size > 1024) {
      for (const [k, v] of httpRateByIp.entries()) {
        if (now - v.start >= HTTP_RATE_WINDOW_MS) httpRateByIp.delete(k);
      }
      if (httpRateByIp.size > 4096) httpRateByIp.clear();
    }
    const rec = httpRateByIp.get(ip);
    if (!rec || now - rec.start >= HTTP_RATE_WINDOW_MS) {
      httpRateByIp.set(ip, { start: now, count: 1 });
      return true;
    }
    rec.count++;
    return rec.count <= HTTP_RATE_MAX;
  };

  const rpcRate = new Map<string, { start: number; used: number }>();
  const useRpcRate = (key: string, weight: number): boolean => {
    const now = Date.now();
    if (rpcRate.size > 4096) {
      for (const [k, v] of rpcRate) if (now - v.start >= HTTP_RATE_WINDOW_MS) rpcRate.delete(k);
    }
    let rec = rpcRate.get(key);
    if (!rec || now - rec.start >= HTTP_RATE_WINDOW_MS) rpcRate.set(key, (rec = { start: now, used: 0 }));
    rec.used += weight;
    return rec.used <= rpcRateMax;
  };

  const sessionTokenFor = (ses: PrepaidSessionRecord): string =>
    signToken(options.sessionSecret, "session", { sessionId: ses.sessionId, v: ses.tokenVersion ?? 0 });

  /** The session behind a token, unless the token was revoked or the session left idle too long. */
  const readSession = (token: string): PrepaidSessionRecord | null => {
    const t = verifyToken<{ sessionId?: unknown; v?: unknown }>(options.sessionSecret, "session", token);
    const ses = typeof t?.sessionId === "string" ? store.getSession(t.sessionId) : undefined;
    if (!ses || (t!.v ?? 0) !== (ses.tokenVersion ?? 0)) return null;
    return nowSeconds() - ses.updatedAt > SESSION_IDLE_SEC ? null : ses;
  };

  const payoutsQueued = new Set<string>();
  const requestPayout = (address: string): void => {
    const entry = store.getWorker(address);
    if (!entry || payoutsQueued.has(address) || BigInt(entry.owedRaw) < minPayoutRaw) return;
    payoutsQueued.add(address);
    void payoutEngine
      .maybePayout(address)
      .catch((err) => console.error(`[nano-mesh payout] ${err instanceof Error ? err.message : String(err)}`))
      .finally(() => payoutsQueued.delete(address));
  };

  /**
   * Whether a payment was made after `issuedAt`. Without this, the signature of its sender could
   * turn any earlier payment to this address into credit. The time a node reports is its own
   * word, so at least two must give one, and the earliest counts.
   */
  const isPaidSince = async (txHash: string, issuedAt: number): Promise<boolean> => {
    const times = await verifyRpc.seenTimes(txHash);
    return times.length >= Math.max(2, verifyRpc.quorum) && Math.min(...times) >= issuedAt - CLOCK_SLACK_SEC;
  };
  const TOO_OLD =
    "The payment is older than this token, or fewer than two RPC nodes know when it was made, so its signature cannot be accepted";

  const creditWorkersForJob = (workerAddresses: string[], priceRaw: bigint, verified: boolean) => {
    if (priceRaw <= 0n || workerAddresses.length === 0) return;
    const totalShare = (priceRaw * BigInt(workerShareBps)) / 10_000n;
    const perWorker = totalShare / BigInt(workerAddresses.length);
    const remainder = totalShare - perWorker * BigInt(workerAddresses.length);
    const credits = workerAddresses.map((address, i) => ({
      address,
      amountRaw: perWorker + (i === 0 ? remainder : 0n),
    }));
    // Atomic single-write batch credit across all quorum winners.
    store.creditWorkersBatch(credits, verified);
    for (const addr of workerAddresses) {
      requestPayout(normalizeNanoAddress(addr));
    }
  };

  const handleHttp = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    setSecurityHeaders(res);
    if (boundToLoopback && (!isValidHostHeader(req) || !isValidOriginHeaderForLoopback(req, options.corsOrigin))) {
      sendJson(res, 403, { error: "Invalid Host or Origin header (loopback protection)" });
      return;
    }

    if (options.corsOrigin) {
      res.setHeader("Access-Control-Allow-Origin", options.corsOrigin);
      if (options.corsOrigin !== "*") res.setHeader("Vary", "Origin");
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, X-Nano402-Session, X-Nano402-Proof, X-Nano402-Challenge-Token, X-Nano402-Sender-Signature"
      );
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      res.setHeader(
        "Access-Control-Expose-Headers",
        "X-Nano402-Challenge, PAYMENT-REQUIRED, X-Nano-Mesh-Quorum-Verified, X-Nano402-Session"
      );
    }

    const method = (req.method ?? "GET").toUpperCase();
    const rawUrl = req.url ?? "/";
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
      sendJson(res, 400, { error: "Invalid request URL" });
      return;
    }
    let url: URL;
    try {
      url = new URL(rawUrl, `http://${urlHost}:${actualPort}`);
    } catch {
      sendJson(res, 400, { error: "Invalid request URL" });
      return;
    }

    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (method === "GET" && url.pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "nano-mesh-router",
        connectedWorkers: pool.listWorkers().length,
        freeMode,
        payoutsEnabled: Boolean(options.payoutSigner),
      });
      return;
    }

    if (method === "GET" && url.pathname === "/api/mesh/stats") {
      const workers = pool.listWorkers();
      sendJson(res, 200, {
        payTo,
        pricing: {
          workXno: rawToXno(workPriceRaw),
          rpcXno: rawToXno(rpcPriceRaw),
          workerShareBps,
          minPayoutXno: rawToXno(minPayoutRaw),
        },
        rpcQuorum,
        strictQuorum,
        totalJobsCompleted: store.totalJobsCompleted,
        totalPaidXno: rawToXno(store.totalPaidRaw),
        connectedWorkers: workers.length,
        workers,
      });
      return;
    }

    if (method === "GET" && url.pathname === "/api/sessions/balance") {
      const token =
        typeof req.headers["x-nano402-session"] === "string"
          ? req.headers["x-nano402-session"]
          : "";
      const ses = readSession(token);
      if (!ses) {
        sendJson(res, 401, { error: "Invalid, revoked or expired session token" });
        return;
      }
      sendJson(res, 200, {
        sessionId: ses.sessionId,
        balanceRaw: ses.balanceRaw,
        balanceXno: rawToXno(ses.balanceRaw),
      });
      return;
    }

    const clientIp = clientIpOf(req);

    if (method === "POST" && url.pathname === "/api/sessions/rotate") {
      if (!checkHttpRate(clientIp)) {
        sendJson(res, 429, { error: "Rate limit exceeded" });
        return;
      }
      const header = req.headers["x-nano402-session"];
      const ses = readSession(typeof header === "string" ? header.trim() : "");
      if (!ses) {
        sendJson(res, 401, { error: "Invalid, revoked or expired session token" });
        return;
      }
      store.rotateSession(ses.sessionId, nowSeconds());
      sendJson(res, 200, { ok: true, sessionToken: sessionTokenFor(store.getSession(ses.sessionId)!) });
      return;
    }

    if (method === "POST" && url.pathname === "/api/sessions/topup/intent") {
      if (!isJsonContentType(req.headers["content-type"])) {
        sendJson(res, 415, { error: "Content-Type must be application/json" });
        return;
      }
      if (!checkHttpRate(clientIp)) {
        sendJson(res, 429, { error: "Rate limit exceeded" });
        return;
      }
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const b =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as { amountXno?: unknown; sessionToken?: unknown })
          : {};
      if (typeof b.amountXno !== "string") {
        sendJson(res, 400, { error: "amountXno (decimal string) is required" });
        return;
      }
      let baseRaw: bigint;
      try {
        baseRaw = xnoToRaw(b.amountXno);
      } catch {
        sendJson(res, 400, { error: "Invalid amountXno" });
        return;
      }
      if (baseRaw <= 0n) {
        sendJson(res, 400, { error: "amountXno must be positive" });
        return;
      }
      let sessionId = `ses_${randomBytes(10).toString("hex")}`;
      let tokenVersion = 0;
      if (b.sessionToken !== undefined) {
        if (typeof b.sessionToken !== "string" || !b.sessionToken.trim()) {
          sendJson(res, 401, { error: "Invalid sessionToken" });
          return;
        }
        const existing = readSession(b.sessionToken.trim());
        if (!existing) {
          sendJson(res, 401, { error: "Invalid, revoked or expired sessionToken" });
          return;
        }
        sessionId = existing.sessionId;
        tokenVersion = existing.tokenVersion ?? 0;
      }
      const exactAmountRaw = uniqueAmount(baseRaw);
      const expiresAt = nowSeconds() + TOPUP_INTENT_TTL_SEC;
      const intentToken = signToken(options.sessionSecret, "intent", {
        sessionId,
        v: tokenVersion,
        payTo,
        amountRaw: exactAmountRaw.toString(),
        expiresAt,
      });
      sendJson(res, 200, {
        intentToken,
        payTo,
        amountRaw: exactAmountRaw.toString(),
        amountXno: rawToXno(exactAmountRaw),
        expiresAt,
      });
      return;
    }

    if (method === "POST" && url.pathname === "/api/sessions/topup/verify") {
      if (!isJsonContentType(req.headers["content-type"])) {
        sendJson(res, 415, { error: "Content-Type must be application/json" });
        return;
      }
      if (!checkHttpRate(clientIp)) {
        sendJson(res, 429, { error: "Rate limit exceeded" });
        return;
      }
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const b =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as { intentToken?: unknown; txHash?: unknown; senderSignature?: unknown })
          : {};
      if (typeof b.intentToken !== "string" || typeof b.txHash !== "string" || !HEX_64_RE.test(b.txHash)) {
        sendJson(res, 400, { error: "intentToken and 64-hex txHash are required" });
        return;
      }
      const senderSignature = b.senderSignature;
      if (senderSignature !== undefined && !(typeof senderSignature === "string" && HEX_128_RE.test(senderSignature))) {
        sendJson(res, 400, { error: "senderSignature must be 128 hex characters" });
        return;
      }
      const intent = verifyToken<{
        sessionId?: unknown;
        v?: unknown;
        payTo?: unknown;
        amountRaw?: unknown;
        expiresAt?: unknown;
      }>(options.sessionSecret, "intent", b.intentToken);
      if (
        !intent ||
        typeof intent.sessionId !== "string" ||
        intent.payTo !== payTo ||
        typeof intent.amountRaw !== "string" ||
        !UINT_RE.test(intent.amountRaw) ||
        typeof intent.expiresAt !== "number" ||
        !Number.isFinite(intent.expiresAt)
      ) {
        sendJson(res, 400, { error: "Invalid top-up intent token" });
        return;
      }
      // The amount belongs to this token alone, so a late payment is still this client's money.
      if (nowSeconds() >= intent.expiresAt + CLAIM_WINDOW_SEC) {
        sendJson(res, 400, { error: "Top-up intent token has expired" });
        return;
      }
      const txKey = b.txHash.toUpperCase();
      const intentToken = b.intentToken;
      const amountRaw = BigInt(intent.amountRaw);
      const tokenVersion = typeof intent.v === "number" ? intent.v : 0;
      const known = store.getSession(intent.sessionId);
      // An intent from before a token was revoked must not lead back into that session.
      const revoked = known !== undefined && (known.tokenVersion ?? 0) !== tokenVersion;
      const sessionId = revoked ? `ses_${randomBytes(10).toString("hex")}` : intent.sessionId;
      const outcome = await store.withLock(`tx:${txKey}`, async () => {
        if (store.hasClaimedTx(txKey)) {
          // The reply to an earlier attempt may have been lost.
          return !revoked && known && store.claimedBySession(txKey) === sessionId ? known : "REPLAY";
        }
        const payment = await verifyRpc.verifyIncoming(txKey, payTo);
        if (!payment) return "UNVERIFIED";
        if (payment.amountRaw !== amountRaw) {
          if (!signedBySender(payment, intentToken, senderSignature)) return payment;
          if (!(await isPaidSince(txKey, (intent.expiresAt as number) - TOPUP_INTENT_TTL_SEC))) return "TOO_OLD";
        }
        return store.claimTxAndCreditSession({
          txHash: txKey,
          sessionId,
          amountRaw: payment.amountRaw,
          nowSec: nowSeconds(),
          tokenVersion,
        });
      });
      if (outcome === "REPLAY") {
        sendJson(res, 409, { error: "txHash already redeemed" });
      } else if (outcome === "UNVERIFIED") {
        sendJson(res, 402, {
          error: "Confirmed Nano send payment not verified. If you have paid, try again shortly instead of paying again",
        });
      } else if (outcome === "TOO_OLD") {
        sendJson(res, 402, { error: TOO_OLD });
      } else if ("senderKey" in outcome) {
        sendJson(res, 402, {
          error: "The payment has another amount than this intent asked for. To claim it, sign claimMessage with the sending account's key and send the signature as senderSignature",
          paidRaw: outcome.amountRaw.toString(),
          expectedRaw: amountRaw.toString(),
          claimMessage: paymentClaimMessage(txKey, intentToken),
        });
      } else {
        sendJson(res, 200, {
          ok: true,
          sessionToken: sessionTokenFor(outcome),
          sessionId: outcome.sessionId,
          balanceRaw: outcome.balanceRaw,
          balanceXno: rawToXno(outcome.balanceRaw),
        });
      }
      return;
    }

    if (method === "POST" && url.pathname === "/rpc") {
      if (!isJsonContentType(req.headers["content-type"])) {
        sendJson(res, 415, { error: "Content-Type must be application/json" });
        return;
      }
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const requested =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as Record<string, unknown>)
          : null;
      const action = requested?.action;
      if (!requested || !isAllowedRpcAction(action)) {
        sendJson(res, 403, { error: `RPC action "${String(action)}" is not permitted on mesh` });
        return;
      }

      // Validate the request BEFORE debiting a session or claiming a direct 402 proof.
      const isWork = action === "work_generate";
      let body: Record<string, unknown>;
      let validatedDifficulty: string | undefined;
      try {
        body = sanitizeRpcRequest(requested);
        if (isWork && body.difficulty !== undefined) {
          if (typeof body.difficulty !== "string") throw new Error("difficulty must be a 16-hex string");
          validatedDifficulty = pool.validateRequestedDifficulty(body.difficulty).toString(16).padStart(16, "0");
        }
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid request" });
        return;
      }

      const priceRaw = isWork ? workPriceRaw : rpcPriceRaw;
      let debitedSessionId: string | undefined;
      let directProofSessionToken: string | undefined;
      const rateKeys = [`ip:${clientIp}`];

      if (!freeMode) {
        const sessionToken =
          typeof req.headers["x-nano402-session"] === "string"
            ? req.headers["x-nano402-session"].trim()
            : "";
        const proofHash =
          typeof req.headers["x-nano402-proof"] === "string"
            ? req.headers["x-nano402-proof"].trim()
            : "";
        const challengeToken =
          typeof req.headers["x-nano402-challenge-token"] === "string"
            ? req.headers["x-nano402-challenge-token"].trim()
            : "";

        if (sessionToken) {
          const ses = readSession(sessionToken);
          if (ses) rateKeys.push(`ses:${ses.sessionId}`);
          if (!rateKeys.every((k) => useRpcRate(k, 1))) {
            sendJson(res, 429, { error: "Rate limit exceeded" });
            return;
          }
          if (!ses || !store.debitSession(ses.sessionId, priceRaw, nowSeconds())) {
            sendJson(res, 402, {
              error: ses ? "Insufficient prepaid session balance" : "Invalid, revoked or expired session token",
            });
            return;
          }
          debitedSessionId = ses.sessionId;
        } else if (proofHash && challengeToken) {
          if (!checkHttpRate(clientIp)) {
            sendJson(res, 429, { error: "Rate limit exceeded" });
            return;
          }
          const ch = verifyToken<{
            payTo?: unknown;
            amountRaw?: unknown;
            action?: unknown;
            expiresAt?: unknown;
          }>(options.sessionSecret, "challenge", challengeToken);
          if (
            !ch ||
            ch.payTo !== payTo ||
            ch.action !== action ||
            typeof ch.amountRaw !== "string" ||
            !UINT_RE.test(ch.amountRaw) ||
            typeof ch.expiresAt !== "number" ||
            !Number.isFinite(ch.expiresAt)
          ) {
            sendJson(res, 402, { error: "Invalid payment challenge token" });
            return;
          }
          if (nowSeconds() >= ch.expiresAt + CLAIM_WINDOW_SEC) {
            sendJson(res, 402, { error: "Payment challenge expired" });
            return;
          }
          if (!HEX_64_RE.test(proofHash)) {
            sendJson(res, 400, { error: "Invalid proof txHash" });
            return;
          }
          const txKey = proofHash.toUpperCase();
          // One session per challenge holds the payment, so a refund or a retry finds it again.
          const directSessionId = `ses_${createHmac("sha256", options.sessionSecret)
            .update(`direct:${challengeToken}`)
            .digest("hex")
            .slice(0, 20)}`;
          const amountRaw = BigInt(ch.amountRaw);
          const issuedAt = ch.expiresAt - CHALLENGE_TTL_SEC;
          const signature = req.headers["x-nano402-sender-signature"];
          if (signature !== undefined && !(typeof signature === "string" && HEX_128_RE.test(signature))) {
            sendJson(res, 400, { error: "X-Nano402-Sender-Signature must be 128 hex characters" });
            return;
          }
          const problem = await store.withLock(`tx:${txKey}`, async () => {
            if (store.hasClaimedTx(txKey)) {
              return store.claimedBySession(txKey) === directSessionId ? null : "REPLAY";
            }
            const payment = await verifyRpc.verifyIncoming(txKey, payTo);
            if (!payment) return "UNVERIFIED";
            if (payment.amountRaw !== amountRaw) {
              if (!signedBySender(payment, challengeToken, signature)) return payment;
              if (!(await isPaidSince(txKey, issuedAt))) return "TOO_OLD";
            }
            store.claimTxAndCreditSession({
              txHash: txKey,
              sessionId: directSessionId,
              amountRaw: payment.amountRaw,
              nowSec: nowSeconds(),
            });
            return null;
          });
          if (problem === "REPLAY") {
            sendJson(res, 409, { error: "Payment proof already used" });
            return;
          }
          if (problem === "UNVERIFIED") {
            sendJson(res, 402, {
              error: "Payment proof not verified. If you have paid, try again shortly instead of paying again",
            });
            return;
          }
          if (problem === "TOO_OLD") {
            sendJson(res, 402, { error: TOO_OLD });
            return;
          }
          if (problem) {
            sendJson(res, 402, {
              error:
                "The payment has another amount than this challenge asked for. To use it, sign claimMessage with the sending account's key and repeat the call with the signature as X-Nano402-Sender-Signature",
              paidRaw: problem.amountRaw.toString(),
              expectedRaw: amountRaw.toString(),
              claimMessage: paymentClaimMessage(txKey, challengeToken),
            });
            return;
          }
          const ses = store.getSession(directSessionId);
          if (!ses || (ses.tokenVersion ?? 0) !== 0) {
            sendJson(res, 409, { error: "Payment proof already used" });
            return;
          }
          directProofSessionToken = sessionTokenFor(ses);
          res.setHeader("X-Nano402-Session", directProofSessionToken);
          if (!store.debitSession(directSessionId, priceRaw, nowSeconds())) {
            // Used up by an earlier call, or the price went up since the challenge.
            sendJson(res, 409, {
              error: "Payment proof already used, or below the current price. What is left is in this session",
              sessionToken: directProofSessionToken,
              balanceRaw: ses.balanceRaw,
            });
            return;
          }
          debitedSessionId = directSessionId;
        } else {
          const expiresAt = nowSeconds() + CHALLENGE_TTL_SEC;
          // Unique per challenge, so nobody else can present this client's payment as theirs.
          const amountRaw = uniqueAmount(priceRaw);
          const token = signToken(options.sessionSecret, "challenge", {
            payTo,
            amountRaw: amountRaw.toString(),
            action,
            expiresAt,
          });
          const x402 = {
            x402Version: 2,
            accepts: [
              {
                scheme: "exact",
                network: "nano:mainnet",
                amount: amountRaw.toString(),
                asset: "XNO",
                payTo,
                maxTimeoutSeconds: CHALLENGE_TTL_SEC,
                extra: { action, challengeToken: token },
              },
            ],
          };
          const headerVal = Buffer.from(JSON.stringify(x402), "utf8").toString("base64");
          setSecurityHeaders(res);
          res.writeHead(402, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Nano402-Challenge": token,
            "PAYMENT-REQUIRED": headerVal,
          });
          res.end(
            JSON.stringify({
              error: "Payment Required",
              payTo,
              amountRaw: amountRaw.toString(),
              amountXno: rawToXno(amountRaw),
              challengeToken: token,
              topupIntentUrl: "/api/sessions/topup/intent",
            })
          );
          return;
        }
      }

      if (action === "work_validate") {
        // The router can check this itself, so there is nothing to trust a worker with.
        const hash = body.hash as string;
        const threshold = parseDifficultyHex((body.difficulty as string | undefined) ?? POW_THRESHOLD_SEND.toString(16).padStart(16, "0"));
        const check = validateNanoWork(hash, body.work as string, threshold);
        const flag = (ok: boolean) => (ok ? "1" : "0");
        sendJson(res, 200, {
          ...(body.difficulty !== undefined ? { valid: flag(check.valid) } : {}),
          valid_all: flag(validateNanoWork(hash, body.work as string, POW_THRESHOLD_SEND).valid),
          valid_receive: flag(validateNanoWork(hash, body.work as string, POW_THRESHOLD_RECEIVE).valid),
          difficulty: check.difficultyHex,
        });
        return;
      }

      // Dispatch job to healthy worker(s); only credit workers on verified success.
      let result: { workerAddresses: string[]; reply: Record<string, unknown>; quorumVerified?: boolean };
      try {
        if (isWork) {
          const hash = body.hash as string;
          const done = await pool.dispatchWork({ hash, difficulty: validatedDifficulty });
          result = {
            workerAddresses: [done.workerAddress],
            reply: { work: done.work, difficulty: done.difficulty, hash: hash.toUpperCase() },
          };
        } else {
          const done = await pool.dispatchRpc({ body, quorum: rpcQuorum });
          result = { workerAddresses: done.workerAddresses, reply: done.data, quorumVerified: done.quorumVerified };
        }
      } catch (err) {
        for (const k of rateKeys) useRpcRate(k, FAILED_CALL_WEIGHT);
        if (debitedSessionId) store.refundSession(debitedSessionId, priceRaw, nowSeconds());
        sendJson(res, 503, {
          error: err instanceof Error ? err.message : "No healthy mesh workers available",
          ...(directProofSessionToken ? { refundSessionToken: directProofSessionToken } : {}),
        });
        return;
      }
      try {
        creditWorkersForJob(result.workerAddresses, freeMode ? 0n : priceRaw, isWork || result.quorumVerified === true);
      } catch (err) {
        // The client has paid and gets the answer either way.
        console.error(`[nano-mesh] Could not credit workers: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (result.quorumVerified !== undefined) {
        res.setHeader("X-Nano-Mesh-Quorum-Verified", result.quorumVerified ? "true" : "false");
      }
      sendJson(res, 200, result.reply);
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  };

  const server = http.createServer((req, res) => {
    void handleHttp(req, res).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: "Internal server error" });
      }
    });
  });
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_WORKER_FRAME_BYTES,
  });

  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => {});
    const rawUrl = req.url ?? "/";
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
      socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    if (boundToLoopback && (!isValidHostHeader(req) || !isValidOriginHeaderForLoopback(req, options.corsOrigin))) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const path = rawUrl.split("?")[0];
    if (path !== "/ws/worker") {
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const ip = clientIpOf(req);
    if (!pool.canAcceptConnection(ip)) {
      socket.write("HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      pool.attachSocket(ws, ip);
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", (err) => {
      lock?.release();
      reject(err);
    });
    server.listen(port, host, () => {
      server.removeAllListeners("error");
      resolve();
    });
  });

  actualPort = (server.address() as AddressInfo).port;
  // Finishes payouts an earlier run left open, and receives what was paid to the payout account.
  payoutEngine.start();
  const displayHost = host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host;
  const hostPart = formatHostForUrl(displayHost);
  const httpBase = `http://${hostPart}:${actualPort}`;

  const close = async (): Promise<void> => {
    pool.close();
    // A payout in progress is saved, so it is safe to leave it to the next start.
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      payoutEngine.close(),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, CLOSE_TIMEOUT_MS);
      }),
    ]);
    clearTimeout(timer);
    await new Promise<void>((resolve) => wss.close(() => resolve()));
    server.closeIdleConnections?.();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    try {
      store.close();
    } catch (err) {
      // The new owner of the file has everything that was saved.
      if (!ledgerLost) throw err;
    } finally {
      lock?.release();
    }
  };
  let closing: Promise<void> | undefined;
  instance = {
    host,
    port: actualPort,
    url: httpBase,
    wsUrl: `ws://${hostPart}:${actualPort}/ws/worker`,
    store,
    pool,
    close: () => (closing ??= close()),
  };
  if (ledgerLost) void instance.close().catch(() => {});
  return instance;
}
