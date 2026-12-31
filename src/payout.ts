import { computeStateBlockHash } from "./blake2b";
import { block, tools, wallet } from "./nano-web";
import { generateLocalWork, POW_THRESHOLD_DEV, POW_THRESHOLD_RECEIVE, POW_THRESHOLD_SEND, validateNanoWork } from "./pow";
import { addressKey, LegacyBlockError, ZERO_HASH, type BroadcastOutcome } from "./state-block";
import type { MeshLedgerStore } from "./store";
import {
  HEX_128_RE,
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  type DurablePayoutSigner,
  type MeshPayoutSigner,
  type PayoutChainHead,
  type PayoutSearchState,
  type PreparedPayout,
  type SignedStateBlock,
} from "./types";
import { VerifiedRpc } from "./verified-rpc";

/** How many blocks after our last known one to accept, and to search in one go. */
const MAX_CHAIN_WALK = 1000;
/** Bounds for one round of receiving, so that nobody can hold up payouts with many small sends. */
const MAX_RECEIVES = 10;
const RECEIVE_BUDGET_MS = 20_000;
/** Smallest amount worth receiving: 0.000001 XNO. */
const MIN_RECEIVE_RAW = 10n ** 24n;
/** Node clocks may be this far off when a payout is dated. */
const CLOCK_SLACK_SEC = 300;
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
  /**
   * Distinct RPC nodes that must agree on the payout account's last block and confirm every
   * payment in or out (default: 2, or 1 with one URL).
   */
  rpcQuorum?: number;
  /** Pause between looks for the confirmation of a block just sent (default: 500 ms). */
  confirmPollMs?: number;
  /** Epoch signers of a network other than the live one. */
  epochSigners?: Readonly<Record<string, string>>;
  /** Blocks examined per round when looking for a payout of version 0.1.0 (default: 1000). */
  searchBlocks?: number;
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
  private readonly searchBlocks: number;
  private sendQueue: Promise<unknown> = Promise.resolve();
  private lastSent?: SignedStateBlock;
  /** Blocks from `send` that were accepted or may still be. */
  private readonly sentHashes = new Set<string>();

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
      confirmPollMs: options.confirmPollMs,
      epochSigners: options.epochSigners,
    });
    this.searchBlocks = options.searchBlocks ?? MAX_CHAIN_WALK;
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
   * The state to build the next block on: a genuine block that a quorum of nodes confirms as the
   * last one, and that is our own last block or follows it. Nodes that lag behind by that one
   * block get it again. Anything else is refused, because a payout on it could never confirm.
   */
  public async chainHead(last?: SignedStateBlock): Promise<PayoutChainHead | null> {
    const head = await this.rpc.getFrontier(this.address);
    const asHead = (b: { balanceRaw: bigint; representative: string }, frontier: string, passed: string[]) => ({
      frontier,
      balanceRaw: b.balanceRaw,
      // An account opened by an epoch block has no representative.
      representative: addressKey(b.representative) === ZERO_HASH ? this.address : b.representative,
      passed,
    });
    if (!last) {
      // Blocks that were released before the first one confirmed can only be near the top.
      const passed: string[] = [];
      for (let cursor = head; cursor && passed.length < 20; ) {
        passed.push(cursor.hash);
        if (cursor.previous === ZERO_HASH) break;
        try {
          cursor = await this.rpc.getBlock(cursor.previous);
        } catch (err) {
          if (err instanceof LegacyBlockError) break;
          throw err;
        }
      }
      return head && asHead(head, head.hash, passed);
    }
    const lastHash = hashOf(last);
    if ((head?.hash ?? ZERO_HASH) === last.previous.toUpperCase()) {
      const balanceRaw = BigInt(last.balance);
      const subtype = !head ? "open" : balanceRaw < head.balanceRaw ? "send" : "receive";
      const { outcome, error } = await this.rpc.broadcast(last, lastHash, subtype);
      if (outcome !== "accepted") {
        throw new Error(`Our last block ${lastHash} is not confirmed any more (${error}); not signing another one`);
      }
      return asHead({ balanceRaw, representative: last.representative }, lastHash, []);
    }
    const passed: string[] = [];
    let cursor = head;
    while (cursor && cursor.hash !== lastHash && cursor.previous !== ZERO_HASH && passed.length < MAX_CHAIN_WALK) {
      passed.push(cursor.hash);
      cursor = await this.rpc.getBlock(cursor.previous);
    }
    if (!head || cursor?.hash !== lastHash) {
      throw new Error(
        `The nodes' chain of ${this.address} does not contain our last block ${lastHash}; not signing. ` +
          "If this lasts, see 'nano-mesh payouts --help'"
      );
    }
    return asHead(head, head.hash, passed);
  }

  public async prepare(params: {
    to: string;
    amountRaw: bigint;
    head: PayoutChainHead | null;
  }): Promise<PreparedPayout> {
    const { head } = params;
    if (!isValidNanoAddress(params.to)) throw new Error("Invalid recipient Nano address");
    if (params.amountRaw <= 0n) throw new Error("Payout amount must be positive");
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
    if ((await this.rpc.holders(prepared.hash)).confirmed >= this.rpc.quorum) return "included";
    const previous = prepared.block.previous.toUpperCase();
    let cursor = await this.rpc.getFrontier(this.address);
    if ((cursor?.hash ?? ZERO_HASH) === previous) return "open";
    for (let i = 0; cursor && i < MAX_CHAIN_WALK; i++) {
      // The block these nodes confirm follows ours, so ours is confirmed as well.
      if (cursor.hash === prepared.hash) return "included";
      // Another confirmed block follows the same previous block, so ours can never be added.
      if (cursor.previous === previous) return "replaced";
      if (cursor.previous === ZERO_HASH) return "unknown";
      cursor = await this.rpc.getBlock(cursor.previous);
    }
    return "unknown";
  }

  /**
   * One step of the search. Blocks are immutable and named by hash, so any node can supply
   * them. Their dates are not, so a date counts only when a quorum of nodes puts it on the
   * same side.
   */
  public async searchPayment(
    params: { to: string; amountRaw: bigint; sinceSec: number },
    state: PayoutSearchState
  ): Promise<{ result: "found" | "absent" | "more" | "unclear"; hash?: string }> {
    const toKey = addressKey(params.to);
    const start = await this.rpc.getFrontier(this.address);
    if (!start) return { result: "absent" };
    const isDated = async (hash: string, test: (t: number) => boolean) =>
      (await this.rpc.seenTimes(hash)).filter((t) => t > 0 && test(t)).length >= this.rpc.quorum;

    type Step = { result: "found" | "unclear" | "end"; hash?: string } | { next: string };
    const examine = async (hash: string): Promise<Step> => {
      const cur = await this.rpc.getBlock(hash);
      if (cur.previous === ZERO_HASH) return { result: "end" };
      let prev;
      try {
        prev = await this.rpc.getBlock(cur.previous);
      } catch (err) {
        // Version 0.1.0 could only pay with state blocks, so it is not further down.
        if (err instanceof LegacyBlockError) return { result: "end" };
        throw err;
      }
      const isMatch = cur.link === toKey && prev.balanceRaw - cur.balanceRaw === params.amountRaw;
      if (isMatch && (await isDated(hash, (t) => t >= params.sinceSec))) return { result: "found", hash };
      if (isMatch || state.examined % 25 === 0) {
        if (await isDated(hash, (t) => t < params.sinceSec - CLOCK_SLACK_SEC)) return { result: "end" };
        // An equal payout dated just before this one: maybe it, maybe an earlier one.
        if (isMatch) return { result: "unclear", hash };
      }
      return { next: cur.previous };
    };

    // First whatever was added on top since the last round, then further down.
    if (state.top && state.top !== start.hash) {
      let hash = start.hash;
      for (let i = 0; hash !== state.top; i++) {
        const step = i < this.searchBlocks ? await examine(hash) : { result: "end" as const };
        if ("next" in step) {
          hash = step.next;
          continue;
        }
        if (step.result !== "end") return { result: step.result, hash: step.hash };
        // Too much is new: search again from the top.
        state.top = undefined;
        break;
      }
    }
    if (!state.top) {
      state.next = start.hash;
      state.examined = 0;
    }
    state.top = start.hash;
    for (let i = 0; state.next !== undefined; i++) {
      if (i >= this.searchBlocks) return { result: "more" };
      const step = await examine(state.next);
      state.examined++;
      if ("next" in step) state.next = step.next;
      else if (step.result === "end") state.next = undefined;
      else return { result: step.result, hash: step.hash };
    }
    return { result: "absent" };
  }

  public async receivePending(params: {
    last?: SignedStateBlock;
    minRaw: bigint;
    onHead: (head: PayoutChainHead) => void;
    onReceived: (signed: SignedStateBlock) => void;
  }): Promise<bigint> {
    const stopAt = Date.now() + RECEIVE_BUDGET_MS;
    const listed = await this.rpc.listReceivable(this.address, 4 * MAX_RECEIVES, params.minRaw);
    let received = 0n;
    let count = 0;
    let last = params.last;
    for (const hash of listed) {
      if (count >= MAX_RECEIVES || Date.now() > stopAt) break;
      const payment = await this.rpc.verifyIncoming(hash, this.address);
      if (!payment || payment.amountRaw < params.minRaw) continue;
      const known = await this.chainHead(last);
      if (known) params.onHead(known);
      const head = known ?? { frontier: ZERO_HASH, balanceRaw: 0n, representative: this.address };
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
      count++;
      if (outcome === "rejected") continue; // Already received, for instance
      if (outcome !== "accepted") throw new Error(`Receiving ${hash} is not confirmed: ${error}`);
      params.onReceived(signed);
      last = signed;
      received += payment.amountRaw;
    }
    return received;
  }

  /**
   * Prepares and broadcasts in one step, without saving anything in between. MeshPayoutEngine
   * does not use this; it saves the signed block first. Throws without sending when the block
   * would be the same as an earlier one, which happens when an equal payment is made while the
   * first is unresolved or the node lags behind: one block pays only once.
   */
  public send(params: { to: string; amountRaw: bigint }) {
    const run = async () => {
      const prepared = await this.prepare({ ...params, head: await this.chainHead(this.lastSent) });
      if (this.sentHashes.has(prepared.hash) || (await this.chainStatus(prepared)) !== "open") {
        throw new Error(`Payout not sent: block ${prepared.hash} belongs to an earlier one`);
      }
      this.sentHashes.add(prepared.hash);
      const { outcome, error } = await this.broadcast(prepared);
      if (outcome === "rejected") {
        this.sentHashes.delete(prepared.hash);
        throw new Error(`Payout rejected: ${error}`);
      }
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
 * broadcast, and booked as paid once a quorum of nodes confirms it.
 *
 * Why an amount that is owed again cannot be paid twice: it becomes owed again only when
 * another confirmed block took the place of the signed one, or when a quorum refused it. In the second case it might still turn up. But the next block is signed on a
 * confirmed head that contains our last confirmed block. That head is either the same previous
 * block, so that only one of the two can ever confirm, or it has the old block below it, and
 * then `adopt` books the old one as paid before anything is signed.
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
  private readonly minReceiveRaw: bigint;
  private readonly searches = new Map<string, PayoutSearchState>();
  private readonly reported = new Set<string>();

  constructor(options: {
    store: MeshLedgerStore;
    signer?: MeshPayoutSigner;
    minPayoutRaw: bigint;
    /** Smaller incoming amounts stay receivable (default and minimum: 0.000001 XNO). */
    minReceiveRaw?: bigint;
    nowSeconds?: () => number;
    onEvent?: (msg: string) => void;
  }) {
    const minReceive = options.minReceiveRaw ?? 0n;
    this.minReceiveRaw = minReceive > MIN_RECEIVE_RAW ? minReceive : MIN_RECEIVE_RAW;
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
      const isClear = await this.exclusive(async () => {
        if (this.closed || !(await this.settleOpenPayouts(signer))) return false;
        try {
          const received = await signer.receivePending({
            last: this.store.lastPayoutBlock,
            minRaw: this.minReceiveRaw,
            onHead: (head) => this.adopt(head),
            onReceived: (signed) => this.store.setLastPayoutBlock(signed),
          });
          if (received > 0n) this.onEvent?.(`Received ${rawToXno(received)} XNO into the payout account`);
        } catch (err) {
          this.report("Receiving funds failed", err);
        }
        return true;
      });
      if (!isClear) return;
    }
    for (const w of this.store.listWorkers()) {
      if (this.closed) return;
      if (!w.pendingPayout && BigInt(w.owedRaw) >= this.minPayoutRaw) await this.maybePayout(w.address);
    }
    if (isDurable(signer)) await this.settleLegacyPayouts(signer);
  }

  /** Books released payouts that turned up on the chain after all. */
  private adopt(head: PayoutChainHead): void {
    for (const hash of head.passed) {
      if (this.store.reviveReleasedPayout(hash)) this.onEvent?.(`Payout ${hash} was confirmed after all`);
    }
  }

  /** Returns false while a signed payout is unresolved: signing another block could conflict. */
  private async settleOpenPayouts(signer: DurablePayoutSigner): Promise<boolean> {
    for (const w of this.store.listWorkers()) {
      const p = w.pendingPayout;
      // Without a signed block of ours in between, others can be paid.
      if (!p?.block || !p.txHash) continue;
      try {
        if (!(await this.settle(signer, w.address, p.id, { hash: p.txHash, block: p.block }))) return false;
      } catch (err) {
        this.report(`Payout to ${w.address} is still unresolved`, err);
        return false;
      }
    }
    return true;
  }

  /**
   * Payouts that version 0.1.0 left open without their hash. Searching our chain takes several
   * rounds if it is long, and holds up nobody else. When the payout is not there, it is signed
   * anew directly on the last block searched: whatever 0.1.0 signed was built on that block or
   * an older one, so it is shut out as soon as the new block confirms.
   */
  private async settleLegacyPayouts(signer: DurablePayoutSigner): Promise<void> {
    for (const w of this.store.listWorkers()) {
      const p = w.pendingPayout;
      if (!p || p.block || this.closed) continue;
      const amountRaw = BigInt(p.amountRaw);
      const search = this.searches.get(p.id) ?? { examined: 0 };
      this.searches.set(p.id, search);
      try {
        const { result, hash } = await signer.searchPayment({ to: w.address, amountRaw, sinceSec: p.ts }, search);
        if (result === "more") continue;
        if (result === "unclear") {
          if (!this.reported.has(p.id)) {
            this.reported.add(p.id);
            this.onEvent?.(
              `Payout of ${rawToXno(amountRaw)} XNO to ${w.address} may be ${hash}, or that may be an earlier one. ` +
                "Look it up and decide with 'nano-mesh payouts'"
            );
          }
          continue;
        }
        await this.exclusive(async () => {
          if (this.closed || this.store.getWorker(w.address)?.pendingPayout?.id !== p.id) return;
          if (result === "found") {
            this.store.commitPayout(w.address, p.id, undefined, hash);
            this.onEvent?.(`Earlier payout to ${w.address} found on the ledger (${hash})`);
            return;
          }
          if (!(await this.settleOpenPayouts(signer))) return;
          const head = await signer.chainHead(this.store.lastPayoutBlock);
          if (!head || head.frontier !== search.top) return; // Search the new blocks first
          this.adopt(head);
          const prepared = await signer.prepare({ to: w.address, amountRaw, head });
          if (!(await this.isNewPayment(signer, w.address, prepared))) return;
          this.store.attachPayoutBlock(w.address, p.id, prepared);
          this.onEvent?.(`Earlier payout to ${w.address} never reached the ledger; paying it now`);
          await this.settle(signer, w.address, p.id, prepared, true);
        });
      } catch (err) {
        this.report(`Earlier payout to ${w.address} is still unresolved`, err);
      }
    }
  }

  /**
   * False when a block just signed is one that already exists. The hash covers the previous
   * block, the recipient and the amount, so an equal payout signed on an outdated last block
   * gets the hash of the earlier one: sending it pays nothing, yet it would look confirmed. The
   * amount stays owed and is tried again on the next pass.
   */
  private async isNewPayment(signer: DurablePayoutSigner, address: string, prepared: PreparedPayout): Promise<boolean> {
    // Our own records cover payouts of this version, the nodes those of earlier ones.
    if (!this.store.isPayoutHashUsed(prepared.hash) && (await signer.chainStatus(prepared)) === "open") return true;
    this.onEvent?.(
      `Payout to ${address} postponed: block ${prepared.hash} belongs to an earlier one, or the nodes lag behind`
    );
    return false;
  }

  /** Brings one saved payout to an end. Returns false while its fate is unknown. */
  private async settle(
    signer: DurablePayoutSigner,
    address: string,
    payoutId: string,
    prepared: PreparedPayout,
    isNew = false
  ): Promise<boolean> {
    // Sending the identical block again is harmless, so do it even when nodes disagree.
    let status = isNew ? ("open" as const) : await signer.chainStatus(prepared).catch(() => "unknown" as const);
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
    const hasOpen = this.store.listWorkers().some((w) => w.pendingPayout?.block);
    if (!hasOpen && (owed < this.minPayoutRaw || owed <= 0n)) return { paid: false };
    if (!(await this.settleOpenPayouts(signer))) return { paid: false };

    const entry = this.store.getWorker(address);
    if (!entry || entry.pendingPayout) return { paid: false };
    const amountRaw = BigInt(entry.owedRaw);
    if (amountRaw < this.minPayoutRaw || amountRaw <= 0n) return { paid: false };
    let prepared: PreparedPayout;
    try {
      const head = await signer.chainHead(this.store.lastPayoutBlock);
      if (head) this.adopt(head);
      // Booking an older payout may have changed what is owed.
      if (this.store.getWorker(address)?.owedRaw !== amountRaw.toString()) return { paid: false };
      prepared = await signer.prepare({ to: address, amountRaw, head });
      if (!(await this.isNewPayment(signer, address, prepared))) return { paid: false };
    } catch (err) {
      // Nothing was saved or broadcast, so the amount simply stays owed.
      this.report(`Payout to ${address} not started`, err);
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
    if (this.store.isPayoutHashUsed(res.hash)) {
      this.store.releasePayout(address, reserved.id);
      this.onEvent?.(`Payout to ${address} stays owed: the signer returned ${res.hash}, which paid an earlier one`);
      return { paid: false };
    }
    this.store.commitPayout(address, reserved.id, undefined, res.hash);
    this.onEvent?.(`Paid ${res.amountXno} XNO -> ${address} (${res.hash})`);
    return { paid: true, hash: res.hash, amountRaw: res.amountRaw };
  }
}
