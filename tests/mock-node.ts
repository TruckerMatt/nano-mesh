// Small honest Nano node for tests: real signatures, real block hashes, real chain rules.
import { computeStateBlockHash } from "../src/blake2b";
import { block, tools, wallet } from "../src/nano-web";
import { generateLocalWork } from "../src/pow";

const ZERO = "0".repeat(64);
const WORK = "0".repeat(15) + "1";
type Json = Record<string, any>;
interface Stored {
  contents: Json;
  subtype: "send" | "receive";
  amount: bigint;
  confirmed: boolean;
  timestamp: number;
}

export class MockNode {
  readonly blocks = new Map<string, Stored>();
  readonly accounts = new Map<string, { frontier: string; balance: bigint; representative: string }>();
  readonly receivables = new Map<string, Map<string, bigint>>();
  readonly calls: Json[] = [];
  readonly processed: Json[] = [];
  now = 1_750_000_000;
  private customers = 0;

  private key(address: string): string {
    return tools.addressToPublicKey(address).toUpperCase();
  }

  private store(contents: Json, subtype: Stored["subtype"], amount: bigint, confirmed = true): string {
    const hash = computeStateBlockHash(contents as any)!;
    this.blocks.set(hash, { contents, subtype, amount, confirmed, timestamp: this.now });
    return hash;
  }

  /** A new customer account that holds `amount` and sends all of it to `to`. */
  pay(to: string, amount: bigint, opts: { confirmed?: boolean; at?: number; legacyPrevious?: boolean } = {}): string {
    const seed = (0xabc000 + ++this.customers).toString(16).padStart(64, "0");
    const customer = wallet.legacyAccounts(seed, 0, 0)[0];
    const open = block.receive(
      {
        walletBalanceRaw: "0",
        toAddress: customer.address,
        representativeAddress: customer.address,
        frontier: ZERO,
        transactionHash: seed.toUpperCase(),
        amountRaw: amount.toString(),
        work: WORK,
      },
      customer.privateKey
    );
    let previous = this.store(open, "receive", amount);
    if (opts.legacyPrevious) {
      previous = "E".repeat(56) + this.customers.toString(16).padStart(8, "0").toUpperCase();
      this.blocks.set(previous, {
        contents: { type: "receive", previous: ZERO, source: ZERO, signature: "", work: WORK },
        subtype: "receive", amount, confirmed: true, timestamp: this.now,
      });
    }
    const send = block.send(
      {
        walletBalanceRaw: amount.toString(),
        fromAddress: customer.address,
        toAddress: to,
        representativeAddress: customer.address,
        frontier: previous,
        amountRaw: amount.toString(),
        work: WORK,
      },
      customer.privateKey
    );
    const hash = this.store(send, "send", amount, opts.confirmed ?? true);
    if (opts.at !== undefined) this.blocks.get(hash)!.timestamp = opts.at;
    this.addReceivable(to, hash, amount);
    return hash;
  }

  addReceivable(to: string, hash: string, amount: bigint): void {
    const key = this.key(to);
    if (!this.receivables.has(key)) this.receivables.set(key, new Map());
    this.receivables.get(key)!.set(hash, amount);
  }

  received(address: string): bigint {
    let total = 0n;
    for (const amount of this.receivables.get(this.key(address))?.values() ?? []) total += amount;
    return total;
  }

  private process(b: Json): Json {
    const hash = computeStateBlockHash(b as any);
    if (!hash) return { error: "Invalid block" };
    if (this.blocks.has(hash)) return { error: "Old block" };
    const key = this.key(b.account);
    if (!tools.verifyBlock(key, b as any)) return { error: "Bad signature" };
    const acct = this.accounts.get(key);
    const previous = acct?.frontier ?? ZERO;
    if (b.previous !== previous) return { error: this.blocks.has(b.previous) || b.previous === ZERO ? "Fork" : "Gap previous block" };
    const before = acct?.balance ?? 0n;
    const after = BigInt(b.balance);
    if (after < before) {
      this.store(b, "send", before - after);
      this.addReceivable(tools.publicKeyToAddress(b.link), hash, before - after);
    } else {
      const amount = this.receivables.get(key)?.get(b.link);
      if (amount === undefined) return { error: this.blocks.has(b.link) ? "Unreceivable" : "Gap source block" };
      if (after - before !== amount) return { error: "Balance and amount delta do not match" };
      this.receivables.get(key)!.delete(b.link);
      this.store(b, "receive", amount);
    }
    this.accounts.set(key, { frontier: hash, balance: after, representative: b.representative });
    this.processed.push(b);
    return { hash };
  }

  handle(body: Json): Json {
    this.calls.push(body);
    switch (body.action) {
      case "account_info": {
        const a = this.accounts.get(this.key(body.account));
        return a
          ? { frontier: a.frontier, balance: a.balance.toString(), representative: a.representative }
          : { error: "Account not found" };
      }
      case "receivable": {
        const items = [...(this.receivables.get(this.key(body.account)) ?? [])];
        if (items.length === 0) return { blocks: "" };
        return { blocks: Object.fromEntries(items.map(([h, amount]) => [h, { amount: amount.toString(), source: "" }])) };
      }
      case "block_info": {
        const b = this.blocks.get(String(body.hash).toUpperCase());
        if (!b) return { error: "Block not found" };
        return {
          block_account: b.contents.account ?? "",
          amount: b.amount.toString(),
          balance: b.contents.balance ?? "",
          local_timestamp: String(b.timestamp),
          confirmed: String(b.confirmed),
          subtype: b.subtype,
          contents: b.contents,
        };
      }
      case "work_generate":
        return { work: generateLocalWork(body.hash).work };
      case "process":
        return this.process(body.block);
      default:
        return { error: "Unknown command" };
    }
  }

  /** fetch() for this node. `tamper` may return a Response, a replacement body, or undefined. */
  fetch(tamper?: (body: Json, url: string) => Json | Response | undefined | Promise<Json | Response | undefined>): typeof fetch {
    return async (input, init) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as Json;
      const changed = await tamper?.(body, String(input));
      if (changed instanceof Response) return changed;
      return Response.json(changed ?? this.handle(body));
    };
  }
}
