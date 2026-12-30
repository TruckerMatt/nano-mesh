import WebSocket from "ws";
import { generateLocalWork, parseDifficultyHex, POW_THRESHOLD_DEV, POW_THRESHOLD_SEND, validateNanoWork } from "./pow";
import { isAllowedRpcAction } from "./rpc-policy";
import {
  HEX_16_RE,
  HEX_64_RE,
  isValidNanoAddress,
  MAX_WORKER_REPLY_BYTES,
  normalizeNanoAddress,
  type MeshWorkerOptions,
} from "./types";

const MAX_WS_PAYLOAD_BYTES = 256 * 1024;
const MAX_RPC_RESPONSE_BYTES = MAX_WORKER_REPLY_BYTES;
const MAX_WS_BUFFERED_BYTES = 8 * 1024 * 1024;

function assertValidWsUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid mesh router URL");
  }
  if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
    throw new Error("Mesh router URL must use wss:// or ws://");
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error("Mesh router URL must not contain credentials or fragments");
  }
  return parsed.toString();
}

function assertValidHttpUrl(rawUrl: string, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`${label} URL must use https:// or http://`);
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error(`${label} URL must not contain credentials or fragments`);
  }
  return parsed.toString();
}

async function postJsonBounded(
  fetchImpl: typeof fetch,
  url: string,
  body: Record<string, unknown>,
  timeoutMs: number
): Promise<Record<string, unknown>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      redirect: "error",
      signal: controller.signal,
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`HTTP ${res.status}`);
    }
    const cl = Number(res.headers.get("content-length") ?? "0");
    if (Number.isFinite(cl) && cl > MAX_RPC_RESPONSE_BYTES) {
      await res.body?.cancel().catch(() => {});
      throw new Error("Upstream response exceeded size limit");
    }
    let text: string;
    if (!res.body) {
      text = await res.text();
      if (Buffer.byteLength(text, "utf8") > MAX_RPC_RESPONSE_BYTES) {
        throw new Error("Upstream response exceeded size limit");
      }
    } else {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_RPC_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw new Error("Upstream response exceeded size limit");
        }
        chunks.push(value);
      }
      const buf = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        buf.set(c, offset);
        offset += c.byteLength;
      }
      text = new TextDecoder().decode(buf);
    }
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Upstream returned non-object JSON");
    }
    return parsed as Record<string, unknown>;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Lightweight Nano Mesh Worker Agent.
 * Contributes GPU/CPU PoW (`work_generate`) and/or Nano node RPC capacity over WebSocket,
 * earning instant feeless XNO payouts to `payoutAddress`.
 */
export class MeshWorkerAgent {
  private readonly routerUrl: string;
  public readonly payoutAddress: string;
  private readonly capabilities: MeshWorkerOptions["capabilities"];
  private readonly workUrl?: string;
  private readonly cpuWorkFallback: boolean;
  private readonly nodeRpcUrl?: string;
  private readonly authToken?: string;
  private readonly maxConcurrency: number;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private ws: WebSocket | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectDelay = 1000;
  private inFlight = 0;
  private started = false;
  private closed = false;

  constructor(options: MeshWorkerOptions) {
    this.routerUrl = assertValidWsUrl(options.routerUrl);
    if (!isValidNanoAddress(options.payoutAddress)) {
      throw new Error(`Invalid payoutAddress: ${options.payoutAddress}`);
    }
    this.payoutAddress = normalizeNanoAddress(options.payoutAddress);
    if (!Array.isArray(options.capabilities) || options.capabilities.length === 0) {
      throw new Error("At least one capability ('work' or 'rpc') is required");
    }
    if (!options.capabilities.every((c) => c === "work" || c === "rpc")) {
      throw new Error("Capabilities must contain only 'work' and/or 'rpc'");
    }
    this.capabilities = Array.from(new Set(options.capabilities));
    this.workUrl = options.workUrl ? assertValidHttpUrl(options.workUrl, "workUrl") : undefined;
    this.cpuWorkFallback = options.cpuWorkFallback === true;
    this.nodeRpcUrl = options.nodeRpcUrl
      ? assertValidHttpUrl(options.nodeRpcUrl, "nodeRpcUrl")
      : undefined;
    if (this.capabilities.includes("work") && !this.workUrl && !this.cpuWorkFallback) {
      throw new Error("'work' capability requires --work-url or --cpu-work");
    }
    if (this.capabilities.includes("rpc") && !this.nodeRpcUrl) {
      throw new Error("'rpc' capability requires --node-rpc");
    }
    this.authToken = options.authToken;
    this.maxConcurrency = Math.max(1, Math.min(32, Math.floor(options.maxConcurrency ?? 4)));
    const timeout = options.timeoutMs ?? 8000;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new Error("timeoutMs must be a positive finite number");
    }
    this.timeoutMs = timeout;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
  }

  public start(): void {
    if (this.closed || this.started) return;
    this.started = true;
    this.connect();
  }

  private connect(): void {
    if (this.closed) return;
    const ws = new WebSocket(this.routerUrl, { maxPayload: MAX_WS_PAYLOAD_BYTES });
    this.ws = ws;

    ws.on("open", () => {
      if (this.closed || this.ws !== ws) {
        ws.close();
        return;
      }
      try {
        ws.send(
          JSON.stringify({
            action: "register",
            payoutAddress: this.payoutAddress,
            capabilities: this.capabilities,
            maxConcurrency: this.maxConcurrency,
            ...(this.authToken ? { token: this.authToken } : {}),
          })
        );
      } catch {
        // close event reconnects
      }
    });

    ws.on("message", (data, isBinary) => {
      if (this.closed || this.ws !== ws || isBinary) return;
      let msg: unknown;
      try {
        msg = JSON.parse(typeof data === "string" ? data : data.toString("utf8"));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;
      const obj = msg as {
        type?: unknown;
        jobId?: unknown;
        kind?: unknown;
        hash?: unknown;
        difficulty?: unknown;
        body?: unknown;
        message?: unknown;
      };
      if (obj.type === "registered") {
        // Only reset exponential backoff AFTER registration succeeds (avoids auth/ban reconnect storms).
        this.reconnectDelay = 1000;
        return;
      }
      if (obj.type === "error" && typeof obj.message === "string") {
        console.warn(`[nano-mesh worker] Router error: ${obj.message}`);
        return;
      }
      if (obj.type === "job" && typeof obj.jobId === "string") {
        void this.handleJob(ws, obj);
      }
    });

    ws.on("close", () => {
      if (this.ws !== ws) return;
      this.ws = null;
      this.scheduleReconnect();
    });

    ws.on("error", () => {});
  }

  private scheduleReconnect(): void {
    if (this.closed || this.reconnectTimer) return;
    const delay = this.reconnectDelay;
    this.reconnectDelay = Math.min(30_000, this.reconnectDelay * 2);
    // Keeps the process alive: nothing else does while there is no connection.
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }

  private reply(ws: WebSocket, obj: unknown): void {
    if (this.closed || ws.readyState !== WebSocket.OPEN || ws.bufferedAmount > MAX_WS_BUFFERED_BYTES) {
      return;
    }
    try {
      ws.send(JSON.stringify(obj));
    } catch {
      // Ignore
    }
  }

  private async handleJob(
    ws: WebSocket,
    job: { jobId?: unknown; kind?: unknown; hash?: unknown; difficulty?: unknown; body?: unknown }
  ): Promise<void> {
    const jobId = String(job.jobId);
    if (this.inFlight >= this.maxConcurrency) {
      this.reply(ws, { type: "job_result", jobId, ok: false, error: "Worker at max concurrency" });
      return;
    }
    this.inFlight++;
    try {
      if (job.kind === "work") {
        if (!this.capabilities.includes("work")) throw new Error("work capability disabled");
        if (typeof job.hash !== "string" || !HEX_64_RE.test(job.hash)) {
          throw new Error("Invalid work root hash");
        }
        if (
          job.difficulty !== undefined &&
          (typeof job.difficulty !== "string" || !HEX_16_RE.test(job.difficulty))
        ) {
          throw new Error("Invalid work difficulty hex");
        }
        const threshold =
          typeof job.difficulty === "string"
            ? parseDifficultyHex(job.difficulty)
            : POW_THRESHOLD_SEND;
        const diffHex = threshold.toString(16).padStart(16, "0");

        let work: string | undefined;
        if (this.workUrl) {
          const data = await postJsonBounded(
            this.fetchImpl,
            this.workUrl,
            { action: "work_generate", hash: job.hash.toUpperCase(), difficulty: diffHex },
            this.timeoutMs
          );
          if (typeof data.work === "string" && HEX_16_RE.test(data.work)) {
            work = data.work.toLowerCase();
          }
        }
        if (!work && this.cpuWorkFallback) {
          if (threshold > POW_THRESHOLD_DEV) {
            throw new Error("CPU fallback PoW refused for difficulty above dev threshold");
          }
          work = generateLocalWork(job.hash, threshold).work;
        }
        if (!work || !validateNanoWork(job.hash, work, threshold).valid) {
          throw new Error("Unable to generate valid PoW nonce");
        }
        this.reply(ws, { type: "job_result", jobId, ok: true, result: { work, difficulty: diffHex } });
        return;
      }

      if (job.kind === "rpc") {
        if (!this.capabilities.includes("rpc") || !this.nodeRpcUrl) {
          throw new Error("rpc capability disabled");
        }
        if (!job.body || typeof job.body !== "object" || Array.isArray(job.body)) {
          throw new Error("Invalid RPC body");
        }
        const body = job.body as Record<string, unknown>;
        if (!isAllowedRpcAction(body.action) || body.action === "work_generate") {
          throw new Error(`Disallowed RPC action: ${String(body.action)}`);
        }
        const data = await postJsonBounded(this.fetchImpl, this.nodeRpcUrl, body, this.timeoutMs);
        // A larger frame would make the router drop the connection.
        if (Buffer.byteLength(JSON.stringify(data), "utf8") > MAX_WORKER_REPLY_BYTES) {
          throw new Error("Node reply exceeds the size limit");
        }
        this.reply(ws, { type: "job_result", jobId, ok: true, result: data });
        return;
      }

      throw new Error("Unknown job kind");
    } catch (err) {
      this.reply(ws, {
        type: "job_result",
        jobId,
        ok: false,
        error: err instanceof Error ? err.message : "Worker execution failed",
      });
    } finally {
      this.inFlight = Math.max(0, this.inFlight - 1);
    }
  }

  public close(): void {
    this.closed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.ws) {
      try {
        this.ws.terminate();
      } catch {
        // Ignore
      }
      this.ws = null;
    }
  }
}
