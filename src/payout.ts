import { computeStateBlockHash, publicKeyToNanoAddress } from "./blake2b";
import { block, tools, wallet } from "./nano-web";
import { generateLocalWork, POW_THRESHOLD_DEV, validateNanoWork } from "./pow";
import type { MeshLedgerStore } from "./store";
import {
  HEX_128_RE,
  HEX_16_RE,
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  type MeshPayoutSigner,
} from "./types";

const MAX_RPC_RESPONSE_BYTES = 1024 * 1024;
const RETRIABLE_RPC_RE =
  /rate.?limit|too many|disabled|not allowed|not supported|unavailable|timeout|timed out|overloaded|connection error/i;

export class AmbiguousBroadcastError extends Error {
  public readonly blockHash?: string;
  constructor(message: string, blockHash?: string) {
    super(message);
    this.blockHash = blockHash;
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

export interface NanoRpcPayoutSignerOptions {
  seed?: string;
  privateKey?: string;
  address?: string;
  accountIndex?: number;
  rpcUrl: string;
  workUrl?: string;
  devPow?: boolean;
  fetchImpl?: typeof fetch;
  rpcTimeoutMs?: number;
}

export class NanoRpcPayoutSigner implements MeshPayoutSigner {
  readonly #privateKey: string;
  public readonly address: string;
  public readonly accountIndex: number;
  private readonly rpcUrls: string[];
  private readonly workUrls: string[];
  private readonly devPow: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly rpcTimeoutMs: number;
  private sendQueue: Promise<unknown> = Promise.resolve();

  constructor(options: NanoRpcPayoutSignerOptions) {
    if (Boolean(options.seed) === Boolean(options.privateKey)) {
      throw new Error("Provide exactly one of 'seed' or 'privateKey'");
    }
    this.accountIndex = options.accountIndex ?? 0;
    if (!Number.isInteger(this.accountIndex) || this.accountIndex < 0 || this.accountIndex > 2_147_483_647) {
      throw new Error("Invalid accountIndex");
    }

    if (options.privateKey) {
      const clean = options.privateKey.trim();
      if (!HEX_64_RE.test(clean)) {
        throw new Error("privateKey must be a 64-character hex string");
      }
      if (!options.address || !isValidNanoAddress(options.address)) {
        throw new Error("Valid 'address' is required when using 'privateKey'");
      }
      const normAddr = normalizeNanoAddress(options.address);
      this.#privateKey = clean.toUpperCase();
      const pubKey = tools.addressToPublicKey(normAddr);
      const probe = "nano-mesh-keycheck";
      if (!tools.verify(pubKey, tools.sign(this.#privateKey, probe), probe)) {
        throw new Error("privateKey does not match the provided Nano address");
      }
      this.address = normAddr;
    } else {
      const clean = options.seed!.trim();
      let derived;
      if (HEX_128_RE.test(clean)) {
        derived = wallet.accounts(clean.toUpperCase(), this.accountIndex, this.accountIndex)[0];
      } else if (HEX_64_RE.test(clean)) {
        derived = wallet.legacyAccounts(clean.toUpperCase(), this.accountIndex, this.accountIndex)[0];
      } else {
        throw new Error("seed must be a 64-hex legacy seed or 128-hex BIP39 seed");
      }
      this.#privateKey = derived.privateKey.toUpperCase();
      this.address = normalizeNanoAddress(derived.address);
    }

    this.rpcUrls = options.rpcUrl.split(",").map((s) => s.trim()).filter(Boolean);
    if (this.rpcUrls.length === 0) throw new Error("At least one Nano RPC URL is required");
    this.workUrls = (options.workUrl ?? options.rpcUrl).split(",").map((s) => s.trim()).filter(Boolean);
    this.devPow = options.devPow === true;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    const timeout = options.rpcTimeoutMs ?? 8000;
    if (!Number.isFinite(timeout) || timeout <= 0) throw new Error("rpcTimeoutMs must be positive");
    this.rpcTimeoutMs = timeout;
  }

  public toJSON() {
    return { address: this.address, accountIndex: this.accountIndex };
  }

  private async postRpc(
    urls: string[],
    body: Record<string, unknown>,
    preferredUrl?: string
  ): Promise<{ url: string; data: Record<string, unknown> }> {
    const ordered = preferredUrl ? [preferredUrl, ...urls.filter((u) => u !== preferredUrl)] : urls;
    let lastError = "RPC request failed";
    for (let i = 0; i < ordered.length; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.rpcTimeoutMs);
      try {
        const res = await this.fetchImpl(ordered[i], {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          redirect: "error",
          signal: controller.signal,
        });
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          lastError = `RPC HTTP ${res.status}`;
          continue;
        }
        const parsed = await readJsonWithLimit(res, MAX_RPC_RESPONSE_BYTES);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          lastError = "RPC returned non-object JSON";
          continue;
        }
        const record = parsed as Record<string, unknown>;
        if (typeof record.error === "string" && i < ordered.length - 1 && RETRIABLE_RPC_RE.test(record.error)) {
          lastError = record.error;
          continue;
        }
        return { url: ordered[i], data: record };
      } catch (err) {
        lastError = err instanceof Error ? err.message : "RPC network error";
      } finally {
        clearTimeout(timer);
      }
    }
    throw new Error(lastError);
  }

  private async verifyBlockOnChain(
    expectedHash: string,
    expectedTo: string,
    expectedAmountRaw: bigint,
    preferredUrl?: string
  ): Promise<boolean> {
    const ordered = preferredUrl
      ? [preferredUrl, ...this.rpcUrls.filter((u) => u !== preferredUrl)]
      : this.rpcUrls;
    for (const url of ordered) {
      try {
        const { data } = await this.postRpc(
          [url],
          { action: "block_info", json_block: "true", hash: expectedHash }
        );
        if (typeof data.error === "string") continue;
        if (data.confirmed !== "true" && data.confirmed !== true) continue;
        if (data.subtype !== "send") continue;
        const contents = data.contents as Record<string, unknown> | undefined;
        if (
          !contents ||
          contents.type !== "state" ||
          typeof contents.account !== "string" ||
          typeof contents.previous !== "string" ||
          typeof contents.representative !== "string" ||
          typeof contents.balance !== "string" ||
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
        if (!computed || computed !== expectedHash) continue;
        if (normalizeNanoAddress(contents.account) !== this.address) continue;
        if (normalizeNanoAddress(publicKeyToNanoAddress(contents.link)) !== expectedTo) continue;
        if (typeof data.amount !== "string" || !UINT_RE.test(data.amount)) continue;
        if (BigInt(data.amount) !== expectedAmountRaw) continue;
        return true;
      } catch {
        // Check next node
      }
    }
    return false;
  }

  private async getWork(rootHex: string): Promise<string> {
    try {
      const { data } = await this.postRpc(this.workUrls, { action: "work_generate", hash: rootHex });
      if (
        typeof data.work === "string" &&
        HEX_16_RE.test(data.work) &&
        validateNanoWork(rootHex, data.work, this.devPow ? POW_THRESHOLD_DEV : 0xfffffff800000000n).valid
      ) {
        return data.work.toLowerCase();
      }
    } catch (err) {
      if (!this.devPow) throw err;
    }
    if (this.devPow) return generateLocalWork(rootHex, POW_THRESHOLD_DEV).work;
    throw new Error("work_generate failed or returned insufficient difficulty");
  }

  public send(params: { to: string; amountRaw: bigint }) {
    const run = async () => {
      if (!isValidNanoAddress(params.to)) throw new Error("Invalid recipient Nano address");
      if (params.amountRaw <= 0n) throw new Error("Payout amount must be positive");
      const dest = normalizeNanoAddress(params.to);
      const { url, data: info } = await this.postRpc(this.rpcUrls, {
        action: "account_info",
        account: this.address,
        representative: "true",
      });
      if (typeof info.error === "string") throw new Error(info.error);
      const frontier = typeof info.frontier === "string" ? info.frontier.toUpperCase() : "";
      if (!HEX_64_RE.test(frontier)) throw new Error("Invalid payout account frontier");
      if (typeof info.balance !== "string" || !UINT_RE.test(info.balance)) {
        throw new Error("Invalid payout account balance");
      }
      if (typeof info.representative !== "string" || !isValidNanoAddress(info.representative)) {
        throw new Error("Invalid payout account representative");
      }
      const balanceRaw = BigInt(info.balance);
      if (balanceRaw < params.amountRaw) throw new Error("Insufficient payout balance");
      const work = await this.getWork(frontier);
      const signed = block.send(
        {
          walletBalanceRaw: balanceRaw.toString(),
          fromAddress: this.address,
          toAddress: dest,
          representativeAddress: normalizeNanoAddress(info.representative),
          frontier,
          amountRaw: params.amountRaw.toString(),
          work,
        },
        this.#privateKey
      );
      const expectedHash = computeStateBlockHash(signed);
      if (!expectedHash) throw new Error("Failed to hash payout block");

      let proc: Record<string, unknown>;
      try {
        const res = await this.postRpc(
          this.rpcUrls,
          { action: "process", json_block: "true", subtype: "send", block: signed },
          url
        );
        proc = res.data;
      } catch (err) {
        if (await this.verifyBlockOnChain(expectedHash, dest, params.amountRaw, url)) {
          return { hash: expectedHash, amountRaw: params.amountRaw.toString(), amountXno: rawToXno(params.amountRaw), to: dest };
        }
        throw new AmbiguousBroadcastError(
          err instanceof Error ? err.message : "Payout broadcast ambiguous",
          expectedHash
        );
      }

      if (typeof proc.hash === "string" && HEX_64_RE.test(proc.hash)) {
        if (proc.hash.toUpperCase() !== expectedHash) {
          throw new AmbiguousBroadcastError("Returned hash mismatched signed payout block", expectedHash);
        }
        return { hash: expectedHash, amountRaw: params.amountRaw.toString(), amountXno: rawToXno(params.amountRaw), to: dest };
      }

      const errMsg = typeof proc.error === "string" ? proc.error : "Unknown RPC process error";
      if (await this.verifyBlockOnChain(expectedHash, dest, params.amountRaw, url)) {
        return { hash: expectedHash, amountRaw: params.amountRaw.toString(), amountXno: rawToXno(params.amountRaw), to: dest };
      }
      if (/bad signature|bad work|insufficient|unreceivable|negative|invalid block|not found/i.test(errMsg)) {
        throw new Error(`Payout rejected: ${errMsg}`);
      }
      throw new AmbiguousBroadcastError(`Payout outcome ambiguous: ${errMsg}`, expectedHash);
    };

    const next = this.sendQueue.then(run, run);
    this.sendQueue = next.catch(() => {});
    return next;
  }
}

export class MeshPayoutEngine {
  private readonly store: MeshLedgerStore;
  private readonly signer?: MeshPayoutSigner;
  private readonly minPayoutRaw: bigint;
  private readonly nowSeconds: () => number;
  private readonly onEvent?: (msg: string) => void;

  constructor(options: {
    store: MeshLedgerStore;
    signer?: MeshPayoutSigner;
    minPayoutRaw: bigint;
    nowSeconds?: () => number;
    onEvent?: (msg: string) => void;
  }) {
    this.store = options.store;
    this.signer = options.signer;
    this.minPayoutRaw = options.minPayoutRaw;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.onEvent = options.onEvent;
  }

  public async maybePayout(address: string): Promise<{ paid: boolean; hash?: string; amountRaw?: string }> {
    if (!this.signer) return { paid: false };
    const norm = normalizeNanoAddress(address);
    return this.store.withLock(`payout:${norm}`, async () => {
      const reserved = this.store.reservePayout(norm, this.minPayoutRaw, this.nowSeconds());
      if (!reserved) return { paid: false };

      let res;
      try {
        res = await this.signer!.send({ to: norm, amountRaw: reserved.amountRaw });
      } catch (err) {
        if (err instanceof AmbiguousBroadcastError) {
          this.onEvent?.(`Ambiguous payout held pending for ${norm}: ${err.message}`);
          return { paid: false };
        }
        this.store.releasePayout(norm, reserved.id);
        this.onEvent?.(`Payout failed (released) for ${norm}: ${err instanceof Error ? err.message : String(err)}`);
        return { paid: false };
      }

      this.store.commitPayout(norm, reserved.id);
      this.onEvent?.(`Paid ${res.amountXno} XNO -> ${norm} (${res.hash})`);
      return { paid: true, hash: res.hash, amountRaw: res.amountRaw };
    });
  }
}
