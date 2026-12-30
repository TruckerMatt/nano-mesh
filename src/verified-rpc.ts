import {
  addressKey,
  assertGenuine,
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
}

export interface VerifiedRpcOptions {
  urls: string;
  /** Distinct nodes that must confirm an incoming payment (default: 2, or 1 with one URL). */
  quorum?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  /** Pause between looks for the confirmation of a block just sent (default: 500 ms). */
  confirmPollMs?: number;
  /** Epoch link -> public key of its signer. Only needed for networks other than the live one. */
  epochSigners?: Readonly<Record<string, string>>;
}

const CONFIRM_POLLS = 10;

/** One entry per node: https://x and https://x/ are the same one. */
export function distinctUrls(urls: string): string[] {
  const seen = new Map<string, string>();
  for (const url of urls.split(",").map((s) => s.trim()).filter(Boolean)) {
    let key = url;
    try {
      const u = new URL(url);
      key = `${u.protocol}//${u.host.replace(/\.(?=:|$)/, "")}${u.pathname.replace(/\/+$/, "")}${u.search}`;
    } catch {
      // Fails when it is called
    }
    if (!seen.has(key)) seen.set(key, url);
  }
  return [...seen.values()];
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
  private readonly confirmPollMs: number;
  private readonly epochSigners?: Readonly<Record<string, string>>;

  constructor(options: VerifiedRpcOptions) {
    this.urls = distinctUrls(options.urls);
    if (this.urls.length === 0) throw new Error("At least one Nano RPC URL is required");
    const quorum = options.quorum ?? Math.min(2, this.urls.length);
    if (!Number.isInteger(quorum) || quorum < 1 || quorum > this.urls.length) {
      throw new Error("RPC quorum must be between 1 and the number of distinct RPC URLs");
    }
    this.quorum = quorum;
    this.confirmPollMs = options.confirmPollMs ?? 500;
    this.epochSigners = options.epochSigners;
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

  /** Throws unless the block's account signed it, or it is a genuine epoch block. */
  public assertGenuine(block: VerifiedStateBlock): Promise<void> {
    return assertGenuine(block, (hash) => this.getGenuineBlock(hash), this.epochSigners);
  }

  /** The signature is not part of the hash, so a node may add a wrong one: then ask the next. */
  private getGenuineBlock(hash: string): Promise<VerifiedStateBlock> {
    return this.firstValid(async (url) => {
      const block = verifyStateBlockInfo(await this.blockInfo(url, hash), hash);
      await this.assertGenuine(block);
      return block;
    });
  }

  /**
   * Asks all nodes at once and returns the first answer that `quorum` of them give, so a slow
   * or lying node neither decides nor delays the result.
   */
  private agreed<T>(what: string, read: (url: string) => Promise<T>, keyOf: (value: T) => string): Promise<T> {
    return new Promise((resolve, reject) => {
      const votes = new Map<string, number>();
      let open = this.urls.length;
      let reason = "";
      for (const url of this.urls) {
        read(url)
          .then(
            (value) => {
              const key = keyOf(value);
              votes.set(key, (votes.get(key) ?? 0) + 1);
              if (votes.get(key)! >= this.quorum) resolve(value);
            },
            (err) => {
              reason = ` (${err instanceof Error ? err.message : String(err)})`;
            }
          )
          .finally(() => {
            if (--open === 0) reject(new Error(`Fewer than ${this.quorum} RPC nodes agree on ${what}${reason}`));
          });
      }
    });
  }

  /**
   * The account's last block as `quorum` nodes confirm it, or null when they agree that the
   * account is not opened. Its hash, signature and owner are checked here.
   */
  public getFrontier(address: string): Promise<VerifiedStateBlock | null> {
    const key = addressKey(address);
    return this.agreed(
      `the last block of ${address}`,
      async (url) => {
        const info = await this.call(url, { action: "account_info", account: address });
        if (typeof info.error === "string") {
          if (/account not found/i.test(info.error)) return null;
          throw new Error(`account_info failed: ${info.error}`);
        }
        if (typeof info.frontier !== "string" || !HEX_64_RE.test(info.frontier)) {
          throw new Error("account_info returned no valid frontier");
        }
        const reply = await this.blockInfo(url, info.frontier);
        const block = verifyStateBlockInfo(reply, info.frontier);
        if (block.accountKey !== key) {
          throw new Error("account_info returned the frontier of another account");
        }
        if (reply.confirmed !== true && reply.confirmed !== "true") {
          throw new Error("the last block is not confirmed yet");
        }
        await this.assertGenuine(block);
        return block;
      },
      (block) => block?.hash ?? "unopened"
    );
  }

  /** How many nodes have the block, and how many of them confirm it. Stops at a quorum. */
  public holders(hash: string): Promise<{ held: number; confirmed: number }> {
    return new Promise((resolve) => {
      let held = 0;
      let confirmed = 0;
      let open = this.urls.length;
      for (const url of this.urls) {
        this.blockInfo(url, hash)
          .then((info) => {
            verifyStateBlockInfo(info, hash);
            held++;
            if (info.confirmed === true || info.confirmed === "true") confirmed++;
          })
          .catch(() => {})
          .finally(() => {
            if (--open === 0 || confirmed >= this.quorum) resolve({ held, confirmed });
          });
      }
    });
  }

  /**
   * Sends one signed block to every node. "accepted" means `quorum` nodes confirm it.
   * "rejected" means a quorum refused it for good and at most the other nodes claim to have it;
   * the same block may still turn up later. Anything else is "unknown".
   */
  public async broadcast(
    block: SignedStateBlock,
    hash: string,
    subtype: "send" | "receive" | "open"
  ): Promise<{ outcome: BroadcastOutcome; error: string }> {
    let refusals = 0;
    let taken = 0;
    let error = "no RPC node answered";
    await new Promise<void>((resolve) => {
      let open = this.urls.length;
      for (const url of this.urls) {
        this.call(url, { action: "process", json_block: "true", subtype, block })
          .then(
            (reply) => {
              if (typeof reply.hash === "string" && reply.hash.toUpperCase() === hash) {
                taken++;
                return;
              }
              const text = typeof reply.error === "string" ? reply.error : "unexpected process reply";
              if (/^old block/i.test(text)) taken++;
              else error = text;
              if (typeof reply.error === "string" && isDefiniteRejection(text)) refusals++;
            },
            (err) => {
              error = err instanceof Error ? err.message : String(err);
            }
          )
          .finally(() => {
            if (--open === 0 || taken >= this.quorum) resolve();
          });
      }
    });
    let seen = await this.holders(hash);
    // One node that claims to have a refused block must not hold it open for ever.
    const isRejected = () => refusals >= this.quorum && seen.held <= this.urls.length - this.quorum;
    for (let i = 0; i < CONFIRM_POLLS && seen.held > 0 && !isRejected() && seen.confirmed < this.quorum; i++) {
      await new Promise((resolve) => setTimeout(resolve, this.confirmPollMs));
      seen = await this.holders(hash);
    }
    if (seen.confirmed >= this.quorum) return { outcome: "accepted", error: "" };
    if (seen.held > 0) error = `only ${seen.confirmed} of ${this.quorum} needed nodes confirm it (${error})`;
    return { outcome: isRejected() ? "rejected" : "unknown", error };
  }

  /**
   * When each node that has the block first saw it, in Unix seconds; 0 when it does not say.
   * A node that was synchronised later reports a later time than the real one.
   */
  public async seenTimes(hash: string): Promise<number[]> {
    const times = await Promise.all(
      this.urls.map(async (url) => {
        try {
          const info = await this.blockInfo(url, hash);
          verifyStateBlockInfo(info, hash);
          const t = Number(info.local_timestamp);
          return Number.isSafeInteger(t) && t > 0 ? t : 0;
        } catch {
          return null;
        }
      })
    );
    return times.filter((t): t is number => t !== null);
  }

  /** Receivable blocks that `quorum` nodes list, so one node cannot keep us busy with false ones. */
  public async listReceivable(address: string, count: number, minRaw = 1n): Promise<string[]> {
    const lists = await Promise.allSettled(
      this.urls.map(async (url) => {
        const data = await this.call(url, {
          action: "receivable",
          account: address,
          count,
          threshold: minRaw.toString(),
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
        return (hashes as string[]).slice(0, count).map((h) => h.toUpperCase());
      })
    );
    const votes = new Map<string, number>();
    let answers = 0;
    for (const l of lists) {
      if (l.status !== "fulfilled") continue;
      answers++;
      for (const h of new Set(l.value)) votes.set(h, (votes.get(h) ?? 0) + 1);
    }
    if (answers < this.quorum) {
      throw (lists.find((l) => l.status === "rejected") as PromiseRejectedResult).reason;
    }
    return [...votes].filter(([, n]) => n >= this.quorum).map(([h]) => h);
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
    let confirmations = 0;
    const legacyVotes = new Map<string, number>();
    for (const url of this.urls) {
      try {
        const info = await this.blockInfo(url, upper);
        const block = verifyStateBlockInfo(info, upper);
        if (block.link !== key || block.previous === ZERO_HASH) return null;
        await this.assertGenuine(block);
        if (info.confirmed !== true && info.confirmed !== "true") continue;
        senderKey = block.accountKey;
        confirmations++;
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
    return { hash: upper, senderKey, amountRaw };
  }
}
