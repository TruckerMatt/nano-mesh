import { computeStateBlockHash } from "./blake2b";
import { block, tools, wallet } from "./nano-web";
import { generateLocalWork, POW_THRESHOLD_DEV, POW_THRESHOLD_RECEIVE, POW_THRESHOLD_SEND, validateNanoWork } from "./pow";
import { addressKey, ZERO_HASH, type BroadcastOutcome } from "./state-block";
import type { MeshLedgerStore } from "./store";
import {
  HEX_128_RE,
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  type DurablePayoutSigner,
  type MeshPayoutSigner,
  type PreparedPayout,
  type SignedStateBlock,
} from "./types";
import { VerifiedRpc } from "./verified-rpc";

/** How many of our own blocks to walk back when looking for a payout. */
const MAX_CHAIN_WALK = 1000;
const RETRY_INTERVAL_MS = 30_000;

export class AmbiguousBroadcastError extends Error {
  public readonly blockHash?: string;
  constructor(message: string, blockHash?: string) {
    super(message);
    this.blockHash = blockHash;
  }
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
  /** Distinct RPC nodes that must confirm an incoming payment (default: 2, or 1 with one URL). */
  rpcQuorum?: number;
}

function hashOf(signed: SignedStateBlock): string {
  const hash = computeStateBlockHash(signed);
  if (!hash) throw new Error("Failed to hash signed block");
  return hash;
}

/** Signs payouts with a local key, only on top of balances proven by hash-verified blocks. */
export class NanoRpcPayoutSigner implements DurablePayoutSigner {
  readonly #privateKey: string;
  public readonly address: string;
  public readonly accountIndex: number;
  private readonly rpc: VerifiedRpc;
  private readonly workUrls: string[];
  private readonly devPow: boolean;
  private sendQueue: Promise<unknown> = Promise.resolve();
  private lastSent?: SignedStateBlock;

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

    this.rpc = new VerifiedRpc({
      urls: options.rpcUrl,
      quorum: options.rpcQuorum,
      fetchImpl: options.fetchImpl,
      timeoutMs: options.rpcTimeoutMs,
    });
    this.workUrls = (options.workUrl ?? options.rpcUrl).split(",").map((s) => s.trim()).filter(Boolean);
    this.devPow = options.devPow === true;
  }

  public toJSON() {
    return { address: this.address, accountIndex: this.accountIndex };
  }

  private async getWork(rootHex: string, mainnetThreshold: bigint): Promise<string> {
    const threshold = this.devPow ? POW_THRESHOLD_DEV : mainnetThreshold;
    try {
      return await this.rpc.firstValid(async (url) => {
        const data = await this.rpc.call(url, { action: "work_generate", hash: rootHex });
        if (typeof data.work !== "string" || !validateNanoWork(rootHex, data.work, threshold).valid) {
          throw new Error("work_generate failed or returned insufficient difficulty");
        }
        return data.work.toLowerCase();
      }, this.workUrls);
    } catch (err) {
      if (!this.devPow) throw err;
      return generateLocalWork(rootHex, POW_THRESHOLD_DEV).work;
    }
  }

  /**
   * The state to build the next block on. It comes from a hash-verified block, or from our own
   * last block when the node has not caught up with it yet.
   */
  private async chainHead(last?: SignedStateBlock): Promise<{
    frontier: string;
    balanceRaw: bigint;
    representative: string;
  } | null> {
    const head = await this.rpc.getFrontier(this.address);
    if (last && head?.hash !== hashOf(last) && (head?.hash ?? ZERO_HASH) === last.previous.toUpperCase()) {
      const before = head?.balanceRaw ?? 0n;
      const subtype = !head ? "open" : BigInt(last.balance) < before ? "send" : "receive";
      const { outcome, error } = await this.rpc.broadcast(last, hashOf(last), subtype);
      if (outcome !== "accepted") {
        throw new Error(`The previous block is not on the ledger yet (${error}); not signing another one`);
      }
      return { frontier: hashOf(last), balanceRaw: BigInt(last.balance), representative: last.representative };
    }
    return head
      ? { frontier: head.hash, balanceRaw: head.balanceRaw, representative: head.representative }
      : null;
  }

  public async prepare(params: {
    to: string;
    amountRaw: bigint;
    last?: SignedStateBlock;
  }): Promise<PreparedPayout> {
    if (!isValidNanoAddress(params.to)) throw new Error("Invalid recipient Nano address");
    if (params.amountRaw <= 0n) throw new Error("Payout amount must be positive");
    const head = await this.chainHead(params.last);
    if (!head) throw new Error("Payout account is not opened: it has no received funds yet");
    if (head.balanceRaw < params.amountRaw) throw new Error("Insufficient payout balance");
    const work = await this.getWork(head.frontier, POW_THRESHOLD_SEND);
    const signed = block.send(
      {
        walletBalanceRaw: head.balanceRaw.toString(),
        fromAddress: this.address,
        toAddress: normalizeNanoAddress(params.to),
        representativeAddress: normalizeNanoAddress(head.representative),
        frontier: head.frontier,
        amountRaw: params.amountRaw.toString(),
        work,
      },
      this.#privateKey
    ) as SignedStateBlock;
    if (
      BigInt(signed.balance) !== head.balanceRaw - params.amountRaw ||
      signed.link.toUpperCase() !== addressKey(params.to)
    ) {
      throw new Error("Refusing to send a payout block with an unexpected amount or recipient");
    }
    return { hash: hashOf(signed), block: signed };
  }

  public broadcast(prepared: PreparedPayout): Promise<{ outcome: BroadcastOutcome; error: string }> {
    return this.rpc.broadcast(prepared.block, prepared.hash, "send");
  }

  public async chainStatus(prepared: PreparedPayout): Promise<"included" | "replaced" | "open" | "unknown"> {
    if ((await this.rpc.blockExists(prepared.hash)) === true) return "included";
    const previous = prepared.block.previous.toUpperCase();
    let cursor = await this.rpc.getFrontier(this.address);
    if (cursor?.hash === previous) return "open";
    for (let i = 0; cursor && i < MAX_CHAIN_WALK; i++) {
      if (cursor.hash === prepared.hash) return "included";
      if (cursor.previous === prepared.hash) return "included";
      // Another block already follows the same previous block, so ours can never be added.
      if (cursor.previous === previous) return "replaced";
      if (cursor.previous === ZERO_HASH) return "unknown";
      cursor = await this.rpc.getBlock(cursor.previous);
    }
    return "unknown";
  }

  public async findPayment(params: {
    to: string;
    amountRaw: bigint;
    sinceSec: number;
  }): Promise<string | null> {
    const heads = new Map<string, number>();
    for (const url of this.rpc.urls) {
      try {
        const info = await this.rpc.call(url, { action: "account_info", account: this.address });
        if (typeof info.frontier === "string") {
          const hash = info.frontier.toUpperCase();
          heads.set(hash, (heads.get(hash) ?? 0) + 1);
        }
      } catch {
        // Fewer votes
      }
    }
    const start = [...heads].find(([, votes]) => votes >= this.rpc.quorum)?.[0];
    if (!start) throw new Error("RPC nodes do not agree on the payout account's last block");
    const toKey = addressKey(params.to);
    let cursor = await this.rpc.getBlockWithTime(start);
    if (cursor.block.accountKey !== addressKey(this.address)) {
      throw new Error("RPC nodes returned another account's block");
    }
    for (let i = 0; i < MAX_CHAIN_WALK; i++) {
      const { block: cur, seenAt } = cursor;
      if (seenAt > 0 && seenAt < params.sinceSec - 300) return null;
      if (cur.previous === ZERO_HASH) return null;
      const prev = await this.rpc.getBlockWithTime(cur.previous);
      if (cur.link === toKey && prev.block.balanceRaw - cur.balanceRaw === params.amountRaw) return cur.hash;
      cursor = prev;
    }
    throw new Error(`No match in the last ${MAX_CHAIN_WALK} blocks of the payout account`);
  }

  public async receivePending(
    last: SignedStateBlock | undefined,
    onSigned: (signed: SignedStateBlock) => void
  ): Promise<bigint> {
    const listed = await this.rpc.listReceivable(this.address, 20);
    let received = 0n;
    let previous = last;
    for (const hash of listed) {
      const payment = await this.rpc.verifyIncoming(hash, this.address);
      if (!payment) continue;
      const head = (await this.chainHead(previous)) ?? {
        frontier: ZERO_HASH,
        balanceRaw: 0n,
        representative: this.address,
      };
      const root = head.frontier === ZERO_HASH ? addressKey(this.address)! : head.frontier;
      const work = await this.getWork(root, POW_THRESHOLD_RECEIVE);
      const signed = block.receive(
        {
          walletBalanceRaw: head.balanceRaw.toString(),
          toAddress: this.address,
          representativeAddress: normalizeNanoAddress(head.representative),
          frontier: head.frontier,
          transactionHash: hash,
          amountRaw: payment.amountRaw.toString(),
          work,
        },
        this.#privateKey
      ) as SignedStateBlock;
      if (BigInt(signed.balance) !== head.balanceRaw + payment.amountRaw) {
        throw new Error("Refusing to send a receive block with an unexpected balance");
      }
      const { outcome, error } = await this.rpc.broadcast(signed, hashOf(signed), "receive");
      if (outcome !== "accepted") throw new Error(`Receiving ${hash} failed (${outcome}): ${error}`);
      onSigned(signed);
      previous = signed;
      received += payment.amountRaw;
    }
    return received;
  }

  /**
   * Prepares and broadcasts in one step, without saving anything in between. MeshPayoutEngine
   * does not use this; it saves the signed block first.
   */
  public send(params: { to: string; amountRaw: bigint }) {
    const run = async () => {
      const prepared = await this.prepare({ ...params, last: this.lastSent });
      const { outcome, error } = await this.broadcast(prepared);
      if (outcome === "rejected") throw new Error(`Payout rejected: ${error}`);
      if (outcome === "unknown") {
        throw new AmbiguousBroadcastError(`Payout outcome ambiguous: ${error}`, prepared.hash);
      }
      this.lastSent = prepared.block;
      return {
        hash: prepared.hash,
        amountRaw: params.amountRaw.toString(),
        amountXno: rawToXno(params.amountRaw),
        to: normalizeNanoAddress(params.to),
      };
    };
    const next = this.sendQueue.then(run, run);
    this.sendQueue = next.catch(() => {});
    return next;
  }
}

function isDurable(signer: MeshPayoutSigner): signer is DurablePayoutSigner {
  return "prepare" in signer && typeof (signer as DurablePayoutSigner).prepare === "function";
}

/**
 * Pays workers from one account, one block at a time. A signed payout is saved before it is
 * broadcast. Its amount is owed again only once the chain proves that block can never confirm,
 * or once every node refused it and nothing follows its previous block yet, so any replacement
 * excludes the original.
 */
export class MeshPayoutEngine {
  private readonly store: MeshLedgerStore;
  private readonly signer?: MeshPayoutSigner;
  private readonly minPayoutRaw: bigint;
  private readonly nowSeconds: () => number;
  private readonly onEvent?: (msg: string) => void;
  private timer: ReturnType<typeof setInterval> | null = null;
  private pass: Promise<void> | null = null;
  private closed = false;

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

  /** Settles what an earlier run left behind, then keeps retrying in the background. */
  public start(intervalMs = RETRY_INTERVAL_MS): void {
    if (!this.signer || this.timer || this.closed) return;
    const run = () => void this.reconcile().catch((err) => this.report("Payout check failed", err));
    this.timer = setInterval(run, intervalMs);
    this.timer.unref?.();
    run();
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    // Waits for the payout in progress, so its result is saved.
    await this.exclusive(async () => {});
  }

  private report(what: string, err: unknown): void {
    this.onEvent?.(`${what}: ${err instanceof Error ? err.message : String(err)}`);
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.withLock("payout-chain", fn);
  }

  /** Settles open payouts, receives incoming funds, then pays everyone above the minimum. */
  public reconcile(): Promise<void> {
    if (!this.signer || this.closed) return Promise.resolve();
    this.pass ??= this.runPass().finally(() => {
      this.pass = null;
    });
    return this.pass;
  }

  private async runPass(): Promise<void> {
    const signer = this.signer!;
    if (isDurable(signer)) {
      await this.exclusive(async () => {
        if (this.closed || !(await this.settleOpenPayouts(signer))) return;
        try {
          const received = await signer.receivePending(this.store.lastPayoutBlock, (signed) =>
            this.store.setLastPayoutBlock(signed)
          );
          if (received > 0n) this.onEvent?.(`Received ${rawToXno(received)} XNO into the payout account`);
        } catch (err) {
          this.report("Receiving funds failed", err);
        }
      });
    }
    for (const w of this.store.listWorkers()) {
      if (this.closed) return;
      if (!w.pendingPayout && BigInt(w.owedRaw) >= this.minPayoutRaw) await this.maybePayout(w.address);
    }
  }

  /** Returns false while a signed payout is unresolved: signing another block could conflict. */
  private async settleOpenPayouts(signer: DurablePayoutSigner): Promise<boolean> {
    for (const w of this.store.listWorkers()) {
      const p = w.pendingPayout;
      if (!p) continue;
      try {
        if (!p.block || !p.txHash) {
          // Saved by version 0.1.0, which did not keep the block. Look for it on our own chain.
          const found = await signer.findPayment({
            to: w.address,
            amountRaw: BigInt(p.amountRaw),
            sinceSec: p.ts,
          });
          if (found) this.store.commitPayout(w.address, p.id);
          else this.store.releasePayout(w.address, p.id);
          this.onEvent?.(
            found
              ? `Earlier payout to ${w.address} found on the ledger (${found})`
              : `Earlier payout to ${w.address} never reached the ledger; the amount is owed again`
          );
          continue;
        }
        if (!(await this.settle(signer, w.address, p.id, { hash: p.txHash, block: p.block }))) return false;
      } catch (err) {
        this.report(`Payout to ${w.address} is still unresolved`, err);
        return false;
      }
    }
    return true;
  }

  /** Brings one saved payout to an end. Returns false while its fate is unknown. */
  private async settle(
    signer: DurablePayoutSigner,
    address: string,
    payoutId: string,
    prepared: PreparedPayout,
    isNew = false
  ): Promise<boolean> {
    let status = isNew ? ("open" as const) : await signer.chainStatus(prepared);
    if (status === "open" || status === "unknown") {
      const { outcome, error } = await signer.broadcast(prepared);
      if (outcome === "accepted") status = "included";
      else {
        status = await signer.chainStatus(prepared);
        if (status === "unknown" || (status === "open" && outcome !== "rejected")) {
          this.onEvent?.(
            `Payout ${prepared.hash} to ${address} has an unknown status (${error}); the same block will be sent again`
          );
          return false;
        }
        this.onEvent?.(`Payout ${prepared.hash} to ${address} was not accepted: ${error}`);
      }
    }
    if (status === "included") {
      this.store.commitPayout(address, payoutId, prepared.block);
      return true;
    }
    // The next block we sign either sits on the same previous block, which shuts this one out
    // for good, or sits on this one, in which case the store counts it as paid after all.
    this.store.releasePayout(address, payoutId, prepared.hash);
    return true;
  }

  public async maybePayout(address: string): Promise<{ paid: boolean; hash?: string; amountRaw?: string }> {
    const signer = this.signer;
    if (!signer || this.closed) return { paid: false };
    const norm = normalizeNanoAddress(address);
    return this.exclusive(async () => {
      if (this.closed) return { paid: false };
      return isDurable(signer) ? this.payDurably(signer, norm) : this.payOnce(signer, norm);
    });
  }

  private async payDurably(signer: DurablePayoutSigner, address: string) {
    const owed = BigInt(this.store.getWorker(address)?.owedRaw ?? "0");
    const hasOpen = this.store.listWorkers().some((w) => w.pendingPayout);
    if (!hasOpen && (owed < this.minPayoutRaw || owed <= 0n)) return { paid: false };
    if (!(await this.settleOpenPayouts(signer))) return { paid: false };

    const amountRaw = BigInt(this.store.getWorker(address)?.owedRaw ?? "0");
    if (amountRaw < this.minPayoutRaw || amountRaw <= 0n) return { paid: false };
    let prepared: PreparedPayout;
    try {
      prepared = await signer.prepare({ to: address, amountRaw, last: this.store.lastPayoutBlock });
    } catch (err) {
      // Nothing was signed, so the amount simply stays owed.
      this.report(`Payout to ${address} not started`, err);
      return { paid: false };
    }
    if (this.store.reviveReleasedPayout(prepared.block.previous)) {
      // A block that every node claimed to refuse is on the ledger after all: count it as paid
      // and drop the new block, which was never broadcast.
      this.onEvent?.(`Payout ${prepared.block.previous} was accepted after all`);
      return { paid: false };
    }
    const id = this.store.reservePreparedPayout(address, amountRaw, this.nowSeconds(), prepared);
    try {
      await this.settle(signer, address, id, prepared, true);
    } catch (err) {
      this.report(`Payout ${prepared.hash} to ${address} is unresolved`, err);
      return { paid: false };
    }
    if (this.store.lastPayoutBlock?.signature !== prepared.block.signature) return { paid: false };
    this.onEvent?.(`Paid ${rawToXno(amountRaw)} XNO -> ${address} (${prepared.hash})`);
    return { paid: true, hash: prepared.hash, amountRaw: amountRaw.toString() };
  }

  /** For custom signers that only offer `send`. */
  private async payOnce(signer: MeshPayoutSigner, address: string) {
    const reserved = this.store.reservePayout(address, this.minPayoutRaw, this.nowSeconds());
    if (!reserved) return { paid: false };
    let res;
    try {
      res = await signer.send({ to: address, amountRaw: reserved.amountRaw });
    } catch (err) {
      if (err instanceof AmbiguousBroadcastError) {
        this.report(`Ambiguous payout held pending for ${address}`, err);
        return { paid: false };
      }
      this.store.releasePayout(address, reserved.id);
      this.report(`Payout failed (released) for ${address}`, err);
      return { paid: false };
    }
    this.store.commitPayout(address, reserved.id);
    this.onEvent?.(`Paid ${res.amountXno} XNO -> ${address} (${res.hash})`);
    return { paid: true, hash: res.hash, amountRaw: res.amountRaw };
  }
}
