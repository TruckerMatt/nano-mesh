import { createHmac, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { WebSocketServer } from "ws";
import { computeStateBlockHash, publicKeyToNanoAddress } from "./blake2b";
import { MeshPayoutEngine } from "./payout";
import { MeshWorkerPool } from "./pool";
import { parseDifficultyHex, POW_THRESHOLD_DEV, POW_THRESHOLD_SEND } from "./pow";
import { isAllowedRpcAction } from "./rpc-policy";
import { MeshLedgerStore } from "./store";
import {
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  xnoToRaw,
  type MeshRouterOptions,
} from "./types";

const MAX_BODY_BYTES = 64 * 1024;
const MAX_WS_PAYLOAD_BYTES = 256 * 1024;
const MAX_RPC_RESPONSE_BYTES = 1024 * 1024;
const TOPUP_INTENT_TTL_SEC = 600;
const CHALLENGE_TTL_SEC = 180;
const HTTP_RATE_MAX = 30;
const HTTP_RATE_WINDOW_MS = 10_000;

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

function isValidOriginHeaderForLoopback(req: IncomingMessage): boolean {
  const origin = req.headers.origin;
  if (origin === undefined) return true;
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

async function readJsonWithLimit(res: Response, maxBytes: number): Promise<unknown> {
  const cl = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(cl) && cl > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new Error("RPC response exceeded size limit");
  }
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error("RPC response exceeded size limit");
    }
    return JSON.parse(text);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error("RPC response exceeded size limit");
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(buf));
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
  const verifyRpcUrls = options.verifyRpcUrl.split(",").map((s) => s.trim()).filter(Boolean);
  if (verifyRpcUrls.length === 0) {
    throw new Error("At least one verifyRpcUrl is required");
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
  const fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const minDifficulty = options.minDifficulty
    ? parseDifficultyHex(options.minDifficulty)
    : POW_THRESHOLD_DEV;
  const maxDifficulty = options.maxDifficulty
    ? parseDifficultyHex(options.maxDifficulty)
    : POW_THRESHOLD_SEND;

  const store = new MeshLedgerStore({ stateFile: options.stateFile });
  const pool = new MeshWorkerPool({
    workerAuthToken: options.workerAuthToken,
    minDifficulty,
    maxDifficulty,
    strictQuorum: options.strictQuorum,
    allowSameIpQuorum: options.allowSameIpQuorum,
  });
  const payoutEngine = new MeshPayoutEngine({
    store,
    signer: options.payoutSigner,
    minPayoutRaw,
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

  const verifyConfirmedPayment = async (
    txHash: string,
    expectedAmountRaw: bigint
  ): Promise<boolean> => {
    if (!HEX_64_RE.test(txHash)) return false;
    const upper = txHash.toUpperCase();
    for (const url of verifyRpcUrls) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      try {
        const res = await fetchImpl(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "block_info", json_block: "true", hash: upper }),
          redirect: "error",
          signal: controller.signal,
        });
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          continue;
        }
        const info = (await readJsonWithLimit(res, MAX_RPC_RESPONSE_BYTES)) as Record<string, unknown>;
        if (!info || typeof info !== "object" || (info.error !== undefined && info.error !== null)) continue;
        if (info.confirmed !== "true" && info.confirmed !== true) continue;
        if (info.subtype !== "send") continue;
        const contents = info.contents as Record<string, unknown> | undefined;
        if (
          !contents ||
          contents.type !== "state" ||
          typeof contents.account !== "string" ||
          typeof contents.previous !== "string" ||
          typeof contents.representative !== "string" ||
          typeof contents.balance !== "string" ||
          !UINT_RE.test(contents.balance) ||
          typeof contents.link !== "string" ||
          !HEX_64_RE.test(contents.link)
        ) {
          continue;
        }
        const computed = computeStateBlockHash({
          account: contents.account,
          previous: contents.previous,
          representative: contents.representative,
          balance: contents.balance,
          link: contents.link,
        });
        if (!computed || computed !== upper) continue;
        const dest = normalizeNanoAddress(publicKeyToNanoAddress(contents.link));
        if (dest !== payTo) return false;
        if (typeof info.amount !== "string" || !UINT_RE.test(info.amount)) continue;
        const amountRaw = BigInt(info.amount);
        if (amountRaw !== expectedAmountRaw) continue;

        if (options.verifyPreviousBalance) {
          // A Nano send block can never have an all-zero previous hash.
          if (contents.previous === "0".repeat(64)) continue;
          const prevRes = await fetchImpl(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              action: "block_info",
              json_block: "true",
              hash: contents.previous.toUpperCase(),
            }),
            redirect: "error",
            signal: controller.signal,
          });
          if (!prevRes.ok) {
            await prevRes.body?.cancel().catch(() => {});
            continue;
          }
          const prevInfo = (await readJsonWithLimit(prevRes, MAX_RPC_RESPONSE_BYTES)) as Record<string, unknown>;
          if (!prevInfo || typeof prevInfo !== "object" || (prevInfo.error !== undefined && prevInfo.error !== null)) {
            continue;
          }
          const prevContents = prevInfo.contents as Record<string, unknown> | undefined;
          if (
            !prevContents ||
            prevContents.type !== "state" ||
            typeof prevContents.account !== "string" ||
            typeof prevContents.previous !== "string" ||
            typeof prevContents.representative !== "string" ||
            typeof prevContents.balance !== "string" ||
            !UINT_RE.test(prevContents.balance) ||
            typeof prevContents.link !== "string" ||
            normalizeNanoAddress(prevContents.account) !== normalizeNanoAddress(contents.account)
          ) {
            continue;
          }
          const prevComputed = computeStateBlockHash({
            account: prevContents.account,
            previous: prevContents.previous,
            representative: prevContents.representative,
            balance: prevContents.balance,
            link: prevContents.link,
          });
          if (prevComputed !== contents.previous.toUpperCase()) continue;
          if (BigInt(prevContents.balance) - BigInt(contents.balance) !== amountRaw) return false;
        }
        return true;
      } catch {
        // Try next RPC URL
      } finally {
        clearTimeout(timer);
      }
    }
    return false;
  };

  const creditWorkersForJob = (workerAddresses: string[], priceRaw: bigint) => {
    if (priceRaw <= 0n || workerAddresses.length === 0) return;
    const totalShare = (priceRaw * BigInt(workerShareBps)) / 10_000n;
    const perWorker = totalShare / BigInt(workerAddresses.length);
    const remainder = totalShare - perWorker * BigInt(workerAddresses.length);
    const credits = workerAddresses.map((address, i) => ({
      address,
      amountRaw: perWorker + (i === 0 ? remainder : 0n),
    }));
    // Atomic single-write batch credit across all quorum winners.
    store.creditWorkersBatch(credits);
    for (const addr of workerAddresses) {
      void payoutEngine.maybePayout(addr).catch(() => {});
    }
  };

  const handleHttp = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    setSecurityHeaders(res);
    if (boundToLoopback && (!isValidHostHeader(req) || !isValidOriginHeaderForLoopback(req))) {
      sendJson(res, 403, { error: "Invalid Host or Origin header (loopback protection)" });
      return;
    }

    if (options.corsOrigin) {
      res.setHeader("Access-Control-Allow-Origin", options.corsOrigin);
      if (options.corsOrigin !== "*") res.setHeader("Vary", "Origin");
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, X-Nano402-Session, X-Nano402-Proof, X-Nano402-Challenge-Token"
      );
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      res.setHeader(
        "Access-Control-Expose-Headers",
        "X-Nano402-Challenge, PAYMENT-REQUIRED, X-Nano-Mesh-Quorum-Verified"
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
        strictQuorum: options.strictQuorum === true,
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
      const parsed = verifyToken<{ sessionId?: unknown }>(options.sessionSecret, "session", token);
      if (!parsed || typeof parsed.sessionId !== "string") {
        sendJson(res, 401, { error: "Invalid session token" });
        return;
      }
      const ses = store.getSession(parsed.sessionId);
      if (!ses) {
        sendJson(res, 404, { error: "Session not found" });
        return;
      }
      sendJson(res, 200, {
        sessionId: ses.sessionId,
        balanceRaw: ses.balanceRaw,
        balanceXno: rawToXno(ses.balanceRaw),
      });
      return;
    }

    const clientIp = req.socket.remoteAddress ?? "unknown";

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
      if (b.sessionToken !== undefined) {
        if (typeof b.sessionToken !== "string" || !b.sessionToken.trim()) {
          sendJson(res, 401, { error: "Invalid sessionToken" });
          return;
        }
        const existing = verifyToken<{ sessionId?: unknown }>(
          options.sessionSecret,
          "session",
          b.sessionToken.trim()
        );
        if (!existing || typeof existing.sessionId !== "string") {
          sendJson(res, 401, { error: "Invalid sessionToken" });
          return;
        }
        sessionId = existing.sessionId;
      }
      // Random micro-raw offset (1..999,999 raw) to avoid wraparound collisions.
      const exactAmountRaw = baseRaw + BigInt(randomInt(1, 1_000_000));
      const expiresAt = nowSeconds() + TOPUP_INTENT_TTL_SEC;
      const intentToken = signToken(options.sessionSecret, "intent", {
        sessionId,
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
          ? (parsed.data as { intentToken?: unknown; txHash?: unknown })
          : {};
      if (typeof b.intentToken !== "string" || typeof b.txHash !== "string" || !HEX_64_RE.test(b.txHash)) {
        sendJson(res, 400, { error: "intentToken and 64-hex txHash are required" });
        return;
      }
      const intent = verifyToken<{
        sessionId?: unknown;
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
      if (nowSeconds() >= intent.expiresAt) {
        sendJson(res, 400, { error: "Top-up intent token has expired" });
        return;
      }
      const txKey = b.txHash.toUpperCase();
      try {
        const result = await store.withLock(`tx:${txKey}`, async () => {
          if (store.hasClaimedTx(txKey)) throw new Error("REPLAY");
          const ok = await verifyConfirmedPayment(txKey, BigInt(intent.amountRaw as string));
          if (!ok) throw new Error("UNVERIFIED");
          return store.claimTxAndCreditSession({
            txHash: txKey,
            sessionId: intent.sessionId as string,
            amountRaw: BigInt(intent.amountRaw as string),
            nowSec: nowSeconds(),
          });
        });
        const sessionToken = signToken(options.sessionSecret, "session", {
          sessionId: result.sessionId,
        });
        sendJson(res, 200, {
          ok: true,
          sessionToken,
          sessionId: result.sessionId,
          balanceRaw: result.balanceRaw,
          balanceXno: rawToXno(result.balanceRaw),
        });
      } catch (err) {
        const code = err instanceof Error ? err.message : "";
        if (code === "REPLAY") sendJson(res, 409, { error: "txHash already redeemed" });
        else if (code === "UNVERIFIED") sendJson(res, 402, { error: "Confirmed Nano send payment not verified" });
        else sendJson(res, 500, { error: "Failed to verify top-up" });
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
      const body =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as Record<string, unknown>)
          : null;
      const action = body?.action;
      if (!body || !isAllowedRpcAction(action)) {
        sendJson(res, 403, { error: `RPC action "${String(action)}" is not permitted on mesh` });
        return;
      }

      // Validate work_generate parameters BEFORE debiting session or claiming direct 402 proof!
      const isWork = action === "work_generate";
      let validatedDifficulty: string | undefined;
      if (isWork) {
        if (typeof body.hash !== "string" || !HEX_64_RE.test(body.hash)) {
          sendJson(res, 400, { error: "work_generate requires 64-hex 'hash'" });
          return;
        }
        if (body.difficulty !== undefined) {
          if (typeof body.difficulty !== "string") {
            sendJson(res, 400, { error: "difficulty must be a 16-hex string" });
            return;
          }
          try {
            validatedDifficulty = pool.validateRequestedDifficulty(body.difficulty).toString(16).padStart(16, "0");
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid difficulty" });
            return;
          }
        }
      }

      const priceRaw = isWork ? workPriceRaw : rpcPriceRaw;
      let debitedSessionId: string | undefined;
      let directProofSessionToken: string | undefined;
      let directProofHasChange = false;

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
          const ses = verifyToken<{ sessionId?: unknown }>(
            options.sessionSecret,
            "session",
            sessionToken
          );
          if (!ses || typeof ses.sessionId !== "string" || !store.debitSession(ses.sessionId, priceRaw, nowSeconds())) {
            sendJson(res, 402, { error: "Insufficient prepaid session balance" });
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
            BigInt(ch.amountRaw) < priceRaw ||
            typeof ch.expiresAt !== "number" ||
            !Number.isFinite(ch.expiresAt)
          ) {
            sendJson(res, 402, { error: "Invalid payment challenge token" });
            return;
          }
          if (nowSeconds() >= ch.expiresAt) {
            sendJson(res, 402, { error: "Payment challenge expired" });
            return;
          }
          if (!HEX_64_RE.test(proofHash)) {
            sendJson(res, 400, { error: "Invalid proof txHash" });
            return;
          }
          const txKey = proofHash.toUpperCase();
          const refundSesId = `ses_${randomBytes(10).toString("hex")}`;
          const paidRaw = BigInt(ch.amountRaw as string);
          let claimed = false;
          try {
            await store.withLock(`tx:${txKey}`, async () => {
              if (store.hasClaimedTx(txKey)) throw new Error("REPLAY");
              const ok = await verifyConfirmedPayment(txKey, paidRaw);
              if (!ok) throw new Error("UNVERIFIED");
              // Credit a temporary session and debit immediately so failures/change return a usable token!
              store.claimTxAndCreditSession({
                txHash: txKey,
                sessionId: refundSesId,
                amountRaw: paidRaw,
                nowSec: nowSeconds(),
              });
              claimed = true;
              store.debitSession(refundSesId, priceRaw, nowSeconds());
              debitedSessionId = refundSesId;
              directProofSessionToken = signToken(options.sessionSecret, "session", {
                sessionId: refundSesId,
              });
              directProofHasChange = paidRaw > priceRaw;
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : "";
            if (claimed) {
              sendJson(res, 500, { error: "Internal error debiting verified payment" });
              return;
            }
            sendJson(
              res,
              msg === "REPLAY" ? 409 : 402,
              { error: msg === "REPLAY" ? "Payment proof already used" : "Payment proof not verified" }
            );
            return;
          }
        } else {
          const expiresAt = nowSeconds() + CHALLENGE_TTL_SEC;
          const token = signToken(options.sessionSecret, "challenge", {
            payTo,
            amountRaw: priceRaw.toString(),
            action,
            expiresAt,
          });
          const x402 = {
            x402Version: 2,
            accepts: [
              {
                scheme: "exact",
                network: "nano:mainnet",
                amount: priceRaw.toString(),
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
              amountRaw: priceRaw.toString(),
              amountXno: rawToXno(priceRaw),
              challengeToken: token,
              topupIntentUrl: "/api/sessions/topup/intent",
            })
          );
          return;
        }
      }

      // Dispatch job to healthy worker(s); only credit workers on verified success.
      let dispatchedOk = false;
      try {
        if (isWork) {
          const hash = body.hash as string;
          const result = await pool.dispatchWork({ hash, difficulty: validatedDifficulty });
          dispatchedOk = true;
          creditWorkersForJob([result.workerAddress], freeMode ? 0n : priceRaw);
          if (directProofHasChange && directProofSessionToken) {
            res.setHeader("X-Nano402-Session", directProofSessionToken);
          }
          sendJson(res, 200, {
            work: result.work,
            difficulty: result.difficulty,
            hash: hash.toUpperCase(),
          });
          return;
        }

        const result = await pool.dispatchRpc({ body, quorum: rpcQuorum });
        dispatchedOk = true;
        creditWorkersForJob(result.workerAddresses, freeMode ? 0n : priceRaw);
        res.setHeader("X-Nano-Mesh-Quorum-Verified", result.quorumVerified ? "true" : "false");
        if (directProofHasChange && directProofSessionToken) {
          res.setHeader("X-Nano402-Session", directProofSessionToken);
        }
        sendJson(res, 200, result.data);
      } catch (err) {
        if (!dispatchedOk && debitedSessionId) {
          store.refundSession(debitedSessionId, priceRaw, nowSeconds());
        }
        if (directProofSessionToken) {
          res.setHeader("X-Nano402-Session", directProofSessionToken);
        }
        sendJson(res, 503, {
          error: err instanceof Error ? err.message : "No healthy mesh workers available",
          ...(directProofSessionToken ? { refundSessionToken: directProofSessionToken } : {}),
        });
      }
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
    maxPayload: MAX_WS_PAYLOAD_BYTES,
  });

  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => {});
    const rawUrl = req.url ?? "/";
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
      socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    if (boundToLoopback && (!isValidHostHeader(req) || !isValidOriginHeaderForLoopback(req))) {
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
    const ip = req.socket.remoteAddress ?? "unknown";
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
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  actualPort = (server.address() as AddressInfo).port;
  const displayHost = host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host;
  const hostPart = formatHostForUrl(displayHost);
  const httpBase = `http://${hostPart}:${actualPort}`;

  return {
    host,
    port: actualPort,
    url: httpBase,
    wsUrl: `ws://${hostPart}:${actualPort}/ws/worker`,
    store,
    pool,
    close: async () => {
      pool.close();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
