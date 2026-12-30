import {
  addressKey,
  isDefiniteRejection,
  LegacyBlockError,
  verifyStateBlockInfo,
  ZERO_HASH,
  type BroadcastOutcome,
  type VerifiedStateBlock,
} from "./state-block";
import { HEX_64_RE, type SignedStateBlock } from "./types";

const MAX_RPC_RESPONSE_BYTES = 1024 * 1024;

type RpcReply = Record<string, unknown>;

async function readJsonWithLimit(res: Response, maxBytes: number): Promise<unknown> {
  const cl = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(cl) && cl > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new Error("RPC response exceeded size limit");
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (res.body) {
    const reader = res.body.getReader();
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
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

export interface IncomingPayment {
  hash: string;
  /** Upper-case hex public key of the sender. */
  senderKey: string;
  amountRaw: bigint;
  /** Unix seconds at which a node first saw the block; undefined when no node says. */
  seenAt?: number;
}

export interface VerifiedRpcOptions {
  urls: string;
  /** Distinct nodes that must confirm an incoming payment (default: 2, or 1 with one URL). */
  quorum?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/**
 * Nano RPC client that trusts no single node. Block data counts only when the block's hash,
 * recomputed here, proves it; "confirmed" counts only when `quorum` nodes say so.
 */
export class VerifiedRpc {
  public readonly urls: string[];
  public readonly quorum: number;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: VerifiedRpcOptions) {
    this.urls = [...new Set(options.urls.split(",").map((s) => s.trim()).filter(Boolean))];
    if (this.urls.length === 0) throw new Error("At least one Nano RPC URL is required");
    const quorum = options.quorum ?? Math.min(2, this.urls.length);
    if (!Number.isInteger(quorum) || quorum < 1 || quorum > this.urls.length) {
      throw new Error("RPC quorum must be between 1 and the number of distinct RPC URLs");
    }
    this.quorum = quorum;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.timeoutMs = options.timeoutMs ?? 8000;
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0) {
      throw new Error("rpcTimeoutMs must be positive");
    }
  }

  /** One POST to one node. Throws on network errors, non-2xx replies and non-object JSON. */
  public async call(url: string, body: Record<string, unknown>): Promise<RpcReply> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        redirect: "error",
        signal: controller.signal,
      });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`RPC HTTP ${res.status}`);
      }
      const parsed = await readJsonWithLimit(res, MAX_RPC_RESPONSE_BYTES);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("RPC returned non-object JSON");
      }
      return parsed as RpcReply;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Asks each node in turn until `read` accepts a reply. */
  public async firstValid<T>(read: (url: string) => Promise<T>, urls = this.urls): Promise<T> {
    let lastError: unknown;
    for (const url of urls) {
      try {
        return await read(url);
      } catch (err) {
        lastError = err;
      }
    }
    throw lastError instanceof Error ? lastError : new Error("RPC request failed");
  }

  private blockInfo(url: string, hash: string): Promise<RpcReply> {
    return this.call(url, { action: "block_info", json_block: "true", hash });
  }

  public getBlock(hash: string): Promise<VerifiedStateBlock> {
    return this.firstValid(async (url) => verifyStateBlockInfo(await this.blockInfo(url, hash), hash));
  }

  /** Also returns when this node first saw the block, which the hash does not cover. */
  public getBlockWithTime(hash: string): Promise<{ block: VerifiedStateBlock; seenAt: number }> {
    return this.firstValid(async (url) => {
      const info = await this.blockInfo(url, hash);
      return { block: verifyStateBlockInfo(info, hash), seenAt: Number(info.local_timestamp) || 0 };
    });
  }

  /** The account's last block, proven by hash, or null when the account is not opened yet. */
  public async getFrontier(address: string): Promise<VerifiedStateBlock | null> {
    const key = addressKey(address);
    return this.firstValid(async (url) => {
      const info = await this.call(url, { action: "account_info", account: address });
      if (typeof info.error === "string") {
        if (/account not found/i.test(info.error)) return null;
        throw new Error(`account_info failed: ${info.error}`);
      }
      if (typeof info.frontier !== "string" || !HEX_64_RE.test(info.frontier)) {
        throw new Error("account_info returned no valid frontier");
      }
      const block = verifyStateBlockInfo(await this.blockInfo(url, info.frontier), info.frontier);
      if (block.accountKey !== key) {
        throw new Error("account_info returned the frontier of another account");
      }
      return block;
    });
  }

  /** False means every node answered that it does not know the block. */
  public async blockExists(hash: string): Promise<boolean | "unknown"> {
    let missing = 0;
    for (const url of this.urls) {
      try {
        const info = await this.blockInfo(url, hash);
        if (typeof info.error === "string") {
          if (/block not found/i.test(info.error)) missing++;
          continue;
        }
        verifyStateBlockInfo(info, hash);
        return true;
      } catch {
        // Try the next node
      }
    }
    return missing === this.urls.length ? false : "unknown";
  }

  /**
   * Sends one signed block to every node. Only a refusal by all of them counts as rejected;
   * a lost reply or "Old block" is looked up by the locally computed hash first.
   */
  public async broadcast(
    block: SignedStateBlock,
    hash: string,
    subtype: "send" | "receive" | "open"
  ): Promise<{ outcome: BroadcastOutcome; error: string }> {
    let refusals = 0;
    let accepted = false;
    let error = "no RPC node answered";
    for (const url of this.urls) {
      try {
        const reply = await this.call(url, { action: "process", json_block: "true", subtype, block });
        if (typeof reply.hash === "string" && reply.hash.toUpperCase() === hash) {
          accepted = true;
          continue;
        }
        error = typeof reply.error === "string" ? reply.error : "unexpected process reply";
        if (typeof reply.error === "string" && isDefiniteRejection(reply.error)) refusals++;
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      }
    }
    if (accepted || (await this.blockExists(hash)) === true) return { outcome: "accepted", error: "" };
    return { outcome: refusals === this.urls.length ? "rejected" : "unknown", error };
  }

  public listReceivable(address: string, count: number): Promise<string[]> {
    return this.firstValid(async (url) => {
      const data = await this.call(url, {
        action: "receivable",
        account: address,
        count,
        source: "true",
        include_only_confirmed: "true",
      });
      if (typeof data.error === "string") {
        if (/account not found/i.test(data.error)) return [];
        throw new Error(`receivable failed: ${data.error}`);
      }
      if (data.blocks === "") return [];
      if (!data.blocks || typeof data.blocks !== "object") {
        throw new Error("receivable returned no block list");
      }
      const hashes = Array.isArray(data.blocks) ? data.blocks : Object.keys(data.blocks);
      if (!hashes.every((h) => typeof h === "string" && HEX_64_RE.test(h))) {
        throw new Error("receivable returned a malformed block list");
      }
      return (hashes as string[]).map((h) => h.toUpperCase());
    });
  }

  /**
   * Confirms a payment to `address` on `quorum` nodes. Recipient, sender and amount come from
   * hash-verified blocks. Returns null when it is not (yet) proven.
   */
  public async verifyIncoming(hash: string, address: string): Promise<IncomingPayment | null> {
    if (!HEX_64_RE.test(hash)) return null;
    const upper = hash.toUpperCase();
    const key = addressKey(address);
    let senderKey = "";
    let amountRaw: bigint | undefined;
    let seenAt: number | undefined;
    let confirmations = 0;
    const legacyVotes = new Map<string, number>();
    for (const url of this.urls) {
      try {
        const info = await this.blockInfo(url, upper);
        const block = verifyStateBlockInfo(info, upper);
        if (block.link !== key || block.previous === ZERO_HASH) return null;
        if (info.confirmed !== true && info.confirmed !== "true") continue;
        senderKey = block.accountKey;
        confirmations++;
        const seen = Number(info.local_timestamp);
        if (Number.isSafeInteger(seen) && seen > 0) seenAt = Math.min(seenAt ?? seen, seen);
        if (amountRaw === undefined) {
          try {
            const prev = verifyStateBlockInfo(await this.blockInfo(url, block.previous), block.previous);
            if (prev.accountKey !== block.accountKey || prev.balanceRaw <= block.balanceRaw) return null;
            amountRaw = prev.balanceRaw - block.balanceRaw;
          } catch (err) {
            if (!(err instanceof LegacyBlockError)) throw err;
            // The sender's previous block predates state blocks, so the amount cannot be derived
            // from hashes; the nodes must agree on it instead.
            if (
              info.subtype === "send" &&
              typeof info.amount === "string" &&
              /^[1-9]\d{0,38}$/.test(info.amount)
            ) {
              legacyVotes.set(info.amount, (legacyVotes.get(info.amount) ?? 0) + 1);
            }
          }
        }
        if (confirmations >= this.quorum && amountRaw !== undefined) break;
      } catch {
        // Try the next node
      }
    }
    if (amountRaw === undefined) {
      const agreed = [...legacyVotes].find(([, votes]) => votes >= this.quorum);
      if (agreed) amountRaw = BigInt(agreed[0]);
    }
    if (amountRaw === undefined || confirmations < this.quorum) return null;
    return { hash: upper, senderKey, amountRaw, ...(seenAt !== undefined ? { seenAt } : {}) };
  }
}
