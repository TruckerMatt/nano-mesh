// Tests for what an independent review found after the audit fixes. Each fails on the code
// before unless noted. Three nodes (a, b, c) share one honest ledger; `tamper` makes them lie.
import { existsSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { describe, expect, it } from "vitest";
import { computeStateBlockHash } from "../src/blake2b";
import { lockStateFile } from "../src/lock";
import { block, tools, wallet } from "../src/nano-web";
import { managePayouts } from "../src/payout-admin";
import { EPOCH_SIGNERS } from "../src/state-block";
import { MeshLedgerStore } from "../src/store";
import { xnoToRaw } from "../src/types";
import { VerifiedRpc } from "../src/verified-rpc";
import { MeshWorkerAgent } from "../src/worker";
import {
  ACCOUNT, acct, addWorker, balanceOf, cleanups, engineFor, HASH, HOT, NOW, paidTo, PAYOUT, PAYOUT_SEED, payoutSetup,
  post, reputations, rpc, startRouter, tempFile, until, WORKER, type Json,
} from "./helpers";
import { MockNode } from "./mock-node";

const ABC = "https://a.local,https://b.local,https://c.local";
const isA = (url: string) => url.includes("a.local");
const DAY = 86_400;
const AMOUNT = xnoToRaw("0.5");
const PAYOUT_KEY = wallet.legacyAccounts(PAYOUT_SEED, 0, 0)[0].privateKey;
const ZERO = "0".repeat(64);
/** Key of MockNode's n-th customer. */
const customerKey = (n: number) => wallet.legacyAccounts((0xabc000 + n).toString(16).padStart(64, "0"), 0, 0)[0].privateKey;
const chainOf = (node: MockNode) => [...node.accounts.values()][0];
const infoOf = (contents: Json) => ({ block_account: contents.account, confirmed: "true", local_timestamp: String(NOW), contents });
const owing = (address = WORKER, amount = AMOUNT, stateFile?: string) => {
  const store = new MeshLedgerStore({ stateFile });
  store.creditWorker(address, amount);
  return store;
};

/** A block of the payout account that its key never signed. */
const invented = (node: MockNode) => ({
  type: "state", account: PAYOUT, previous: chainOf(node).frontier, representative: PAYOUT, balance: xnoToRaw("900").toString(),
  link: HASH, signature: "AB".repeat(64), work: "0".repeat(16),
});

describe("Payment claims", () => {
  const setup = async (opts: Json = {}, tamper?: Parameters<MockNode["fetch"]>[0]) => {
    const node = new MockNode();
    const clock = { now: NOW };
    const router = await startRouter(
      { verifyRpcUrl: ABC, nowSeconds: () => clock.now, fetchImpl: node.fetch(tamper), ...opts }, node);
    const claim = async (txHash: string, customer: number) => {
      const intent = (await post(router, "/api/sessions/topup/intent", { amountXno: "1" })).body;
      const ask = (senderSignature?: string) =>
        post(router, "/api/sessions/topup/verify", { intentToken: intent.intentToken, txHash, senderSignature });
      const first = await ask();
      return first.body.claimMessage ? ask(tools.sign(customerKey(customer), first.body.claimMessage)) : first;
    };
    return { node, clock, router, claim };
  };

  it("credits one payment once, however long ago that was", async () => {
    const { node, clock, router, claim } = await setup({ stateFile: tempFile() });
    const txHash = node.pay(HOT, xnoToRaw("100"));
    expect((await claim(txHash, 1)).status).toBe(200);
    for (const days of [61, 122, 183]) {
      clock.now = NOW + days * DAY;
      // Others keep paying, and the ledger is compacted.
      node.now = clock.now;
      expect((await claim(node.pay(HOT, xnoToRaw("2")), 1 + days / 61)).status).toBe(200);
      router.store.save();
      expect((await claim(txHash, 1)).status).toBe(409);
    }
  });

  it("refuses the sender's signature for payments older than the token, or of unknown age", async () => {
    const { node, claim } = await setup();
    const refused = async (at: number) => {
      const res = await claim(node.pay(HOT, xnoToRaw("50"), { at }), ++customers);
      expect([res.status, res.body.error]).toEqual([402, expect.stringContaining("older than this token")]);
    };
    let customers = 0;
    await refused(NOW - 900 * DAY);
    await refused(NOW - 120);
    await refused(0);
  });

  it("does not take one node's word for the time of a payment", async () => {
    const lie = (b: Json, url: string, node: MockNode, at: string) =>
      b.action === "block_info" && isA(url) ? { ...node.handle(b), local_timestamp: at } : undefined;
    const first: Awaited<ReturnType<typeof setup>> = await setup({}, (b, url) => lie(b, url, first.node, String(NOW)));
    expect((await claim900(first)).status).toBe(402);
    // The other two are down, so only the liar's time is left.
    const second: Awaited<ReturnType<typeof setup>> = await setup({ verifyRpcQuorum: 1 }, (b, url) =>
      isA(url) ? lie(b, url, second.node, String(NOW)) : new Response("", { status: 503 }));
    expect((await claim900(second)).status).toBe(402);
    function claim900({ node, claim }: Awaited<ReturnType<typeof setup>>) {
      return claim(node.pay(HOT, xnoToRaw("50"), { at: NOW - 900 * DAY }), 1);
    }
  });

  it("lets the sender use a direct payment of another amount", async () => {
    const { node, router } = await setup({ allowSameIpQuorum: true });
    for (const id of [1, 2]) await addWorker(router, id, () => ({ balance: "5" }));
    const call = { action: "account_balance", account: ACCOUNT };
    const { challengeToken } = (await rpc(router, call)).body;
    const proof = node.pay(HOT, xnoToRaw("0.4"));
    const headers = { "X-Nano402-Proof": proof, "X-Nano402-Challenge-Token": challengeToken };
    const refused = await rpc(router, call, headers);
    expect(refused.status).toBe(402);
    const signature = (key: string) => ({ "X-Nano402-Sender-Signature": tools.sign(key, refused.body.claimMessage) });
    expect((await rpc(router, call, { ...headers, ...signature(acct(5).privateKey) })).status).toBe(402);
    const ok = await rpc(router, call, { ...headers, ...signature(customerKey(1)) });
    expect(ok.status).toBe(200);
    expect(await balanceOf(router, ok.headers.get("x-nano402-session")!)).toBe(xnoToRaw("0.4") - xnoToRaw("0.001"));
  });
});

describe("The payout account's last block", () => {
  const invent = (node: MockNode) => {
    const contents = invented(node);
    return { contents, hash: computeStateBlockHash(contents)! };
  };

  it("is not invented by one of three nodes", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const fake = invent(node);
    const store = owing();
    const engine = engineFor(store, signer((b, url) => {
      if (!isA(url)) return undefined;
      if (b.action === "account_info") return { frontier: fake.hash, balance: fake.contents.balance, representative: PAYOUT };
      if (b.action === "block_info" && b.hash === fake.hash) return infoOf(fake.contents);
      if (b.action === "process") return { hash: computeStateBlockHash(b.block)! };
      return undefined;
    }));
    expect((await engine.maybePayout(WORKER)).paid).toBe(true);
    expect(paidTo(node)).toBe(AMOUNT);
  });

  it("is refused without its owner's signature, whoever vouches for it", async () => {
    const { node, signer } = await payoutSetup("5");
    const fake = invent(node);
    const store = owing();
    const engine = engineFor(store, signer((b) =>
      b.action === "account_info" ? { frontier: fake.hash } : b.hash === fake.hash ? infoOf(fake.contents) : undefined));
    await engine.maybePayout(WORKER);
    expect(node.calls.filter((c) => c.action === "process")).toHaveLength(1); // The one of the setup
    expect(store.getWorker(WORKER)).toMatchObject({ owedRaw: AMOUNT.toString() });
    expect(store.getWorker(WORKER)?.pendingPayout).toBeUndefined();
  });

  const EPOCH_LINK = Buffer.from("epoch v2 block").toString("hex").toUpperCase().padEnd(64, "0");
  const epochKey = acct(0xe9);
  const epochSigners = { [EPOCH_LINK]: tools.addressToPublicKey(epochKey.address).toUpperCase() };
  /** Puts an epoch block signed by `key` on top of the payout account's chain. */
  const upgrade = (node: MockNode, key: string, balance = chainOf(node).balance) => {
    const head = chainOf(node);
    // The library signs with whatever key it gets, and a receive block can carry any link.
    const contents: Json = block.receive(
      {
        walletBalanceRaw: balance.toString(), toAddress: PAYOUT, representativeAddress: head.representative,
        frontier: head.frontier, transactionHash: EPOCH_LINK, amountRaw: "0", work: "0".repeat(16),
      },
      key
    );
    const hash = computeStateBlockHash(contents as any)!;
    node.blocks.set(hash, { contents, subtype: "receive", amount: 0n, confirmed: true, timestamp: NOW });
    Object.assign(head, { frontier: hash, balance });
    return hash;
  };

  // Worked before, when no signature was checked.
  it("may be a genuine epoch block, which the account did not sign", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const opened = chainOf(node).frontier;
    upgrade(node, epochKey.privateKey);
    const store = owing();
    // The hash does not cover the signature, so one node may spoil the one of the block below.
    const spoil = (b: Json, url: string) =>
      isA(url) && b.hash === opened ? { ...node.handle(b), contents: { ...node.handle(b).contents, signature: "00".repeat(64) } } : undefined;
    expect((await engineFor(store, signer(spoil, { epochSigners })).maybePayout(WORKER)).paid).toBe(true);
    expect(paidTo(node)).toBe(AMOUNT);
  });

  it("may not be an epoch block of another signer or with another balance", async () => {
    for (const [key, balance] of [[acct(0xbad).privateKey, undefined], [epochKey.privateKey, xnoToRaw("900")]] as const) {
      const { node, signer } = await payoutSetup("5", ABC);
      upgrade(node, key, balance);
      const store = owing();
      expect((await engineFor(store, signer(undefined, { epochSigners })).maybePayout(WORKER)).paid).toBe(false);
      expect(store.getWorker(WORKER)?.pendingPayout).toBeUndefined();
    }
  });

  it("knows the live network's epoch signers", () => {
    const addresses = Object.values(EPOCH_SIGNERS).map((k) => tools.publicKeyToAddress(k));
    expect(addresses).toEqual([
      "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
      "nano_3qb6o6i1tkzr6jwr5s7eehfxwg9x6eemitdinbpi7u8bjjwsgqfj4wzser3x",
    ]);
    expect(Object.keys(EPOCH_SIGNERS).map((l) => Buffer.from(l, "hex").toString().replace(/\0+$/, ""))).toEqual([
      "epoch v1 block", "epoch v2 block",
    ]);
  });

  it("must have our own last block in its chain", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const store = owing();
    const engine = engineFor(store, signer());
    expect((await engine.maybePayout(WORKER)).paid).toBe(true);
    // All nodes now show another history of the account.
    const other = await payoutSetup("4", ABC);
    Object.assign(node, { blocks: other.node.blocks, accounts: other.node.accounts });
    store.creditWorker(WORKER, AMOUNT);
    expect((await engine.maybePayout(WORKER)).paid).toBe(false);
    expect(store.getWorker(WORKER)?.pendingPayout).toBeUndefined();
    // The operator's way out
    store.forgetLastPayoutBlock();
    expect((await engine.maybePayout(WORKER)).paid).toBe(true);
  });
});

describe("The result of a payout", () => {
  it("is not decided by one node that claims to have accepted it", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const store = new MeshLedgerStore();
    let lying = true;
    const lies = new Map<string, Json>();
    const engine = engineFor(store, signer((b, url) => {
      if (!lying) return undefined;
      if (isA(url) && b.action === "process") {
        lies.set(computeStateBlockHash(b.block)!, b.block);
        return { hash: computeStateBlockHash(b.block)! };
      }
      if (isA(url) && lies.has(b.hash)) return infoOf(lies.get(b.hash)!);
      return b.action === "process" ? { error: "Fork" } : undefined;
    }));
    for (const id of [3, 4, 5, 6]) {
      store.creditWorker(acct(id).address, AMOUNT);
      await engine.maybePayout(acct(id).address);
    }
    expect(store.totalPaidRaw).toBe("0");
    lying = false;
    for (let i = 0; i < 2; i++) await engine.reconcile();
    for (const id of [3, 4, 5, 6]) {
      expect(paidTo(node, acct(id).address)).toBe(AMOUNT);
      expect(store.getWorker(acct(id).address)).toMatchObject({ owedRaw: "0", paidTotalRaw: AMOUNT.toString() });
    }
  });

  // Untested before; the rule itself is older.
  it("is open while one node refuses and the others are silent", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const store = owing();
    let broken = true;
    const engine = engineFor(store, signer((b, url) => {
      if (!broken || b.action !== "process") return undefined;
      return isA(url) ? { error: "Fork" } : new Response("", { status: 503 });
    }));
    await engine.maybePayout(WORKER);
    const pending = store.getWorker(WORKER)?.pendingPayout;
    expect(pending?.txHash).toMatch(/^[0-9A-F]{64}$/);
    broken = false;
    await engine.maybePayout(WORKER);
    expect(node.processed.at(-1)!.signature).toBe(pending!.block!.signature);
    expect(paidTo(node)).toBe(AMOUNT);
  });

  // New rule: the code before waited for the refusal of every node.
  it("does not stay open for ever because one node claims to have a refused block", async () => {
    const { signer } = await payoutSetup("5", ABC);
    const store = owing();
    let mine: Json | undefined;
    const engine = engineFor(store, signer((b, url) => {
      if (b.action === "process") return (mine = b.block), isA(url) ? { hash: computeStateBlockHash(b.block)! } : { error: "Fork" };
      return isA(url) && mine && b.hash === computeStateBlockHash(mine as any) ? { ...infoOf(mine), confirmed: "false" } : undefined;
    }));
    await engine.maybePayout(WORKER);
    expect(store.getWorker(WORKER)?.pendingPayout).toBeUndefined();
    expect(store.getWorker(WORKER)?.owedRaw).toBe(AMOUNT.toString());
  });

  // Worked before.
  it("arrives although one node is dead", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const store = owing();
    const engine = engineFor(store, signer((_b, url) => (isA(url) ? new Response("", { status: 500 }) : undefined)));
    expect((await engine.maybePayout(WORKER)).paid).toBe(true);
    expect(paidTo(node)).toBe(AMOUNT);
  });

  it("is right whatever one node says, while another one drops replies", async () => {
    let state = Number(process.env.FUZZ_SEED ?? 1);
    const random = (n: number) => (state = (state * 48271) % 2147483647) % n;
    for (let round = 0; round < Number(process.env.FUZZ_ROUNDS ?? 6); round++) {
      const { node, signer } = await payoutSetup("5", ABC);
      const seen: Json[] = [];
      let dropping = true;
      const lie = (b: Json): Json | Response | undefined => {
        const real = node.handle({ ...b, action: b.action === "process" ? "none" : b.action });
        const made = seen[random(seen.length || 1)];
        switch (b.action) {
          case "process":
            seen.push(b.block);
            return [{ hash: computeStateBlockHash(b.block)! }, { error: "Fork" }, { error: "Old block" }, { error: "Gap previous block" }, node.handle(b)][random(5)];
          case "account_info": {
            const fake = invented(node);
            if (random(3) === 0) seen.push(fake);
            const own = made && computeStateBlockHash(made as any)!;
            return [real, { error: "Account not found" }, { frontier: own ?? HASH }, { frontier: chainOf(node).frontier, balance: "1" }][random(4)];
          }
          case "block_info": {
            const claimed = seen.find((x) => computeStateBlockHash(x as any) === b.hash);
            const flags = { confirmed: String(random(2) === 0), local_timestamp: String(random(3) * NOW) };
            if (random(4) === 0) return { error: "Block not found" };
            if (claimed) return { ...infoOf(claimed), ...flags };
            return real.error ? real : { ...real, ...flags, contents: random(3) ? real.contents : { ...real.contents, signature: "0".repeat(128) } };
          }
          case "receivable":
            return { blocks: { [HASH]: { amount: "9".repeat(30), source: "" } } };
          default:
            return random(2) ? new Response("", { status: 500 }) : undefined;
        }
      };
      const stateFile = tempFile();
      const newEngine = () => {
        const store = new MeshLedgerStore({ stateFile });
        return { store, engine: engineFor(store, signer((b, url) => {
          if (isA(url)) return lie(b);
          return dropping && url.includes("b.local") && random(6) === 0 ? new Response("", { status: 503 }) : undefined;
        })) };
      };
      let { store, engine } = newEngine();
      let owed = 0n;
      for (let i = 0; i < 6; i++) {
        const to = acct(1 + random(3)).address;
        store.creditWorker(to, AMOUNT);
        owed += AMOUNT;
        if (random(2)) node.pay(PAYOUT, xnoToRaw("0.1"));
        await engine.maybePayout(to);
        if (random(3) === 0) await engine.reconcile();
        if (random(3) === 0) ({ store, engine } = newEngine()); // A restart
      }
      // The liar goes on; only the honest node is back.
      dropping = false;
      for (let i = 0; i < 4; i++) await engine.reconcile();
      let onLedger = 0n;
      for (const id of [1, 2, 3]) {
        const w = store.getWorker(acct(id).address);
        expect([w?.owedRaw ?? "0", w?.pendingPayout, w?.paidTotalRaw ?? "0"]).toEqual(["0", undefined, paidTo(node, acct(id).address).toString()]);
        onLedger += paidTo(node, acct(id).address);
      }
      expect(onLedger).toBe(owed);
    }
  }, 60_000);

  it("can be decided by the operator, only with --confirm and while the router is stopped", async () => {
    const { signer } = await payoutSetup("5", ABC);
    const stateFile = tempFile();
    const store = owing(WORKER, AMOUNT, stateFile);
    await engineFor(store, signer((b) => (b.action === "process" ? new Response("", { status: 503 }) : undefined))).maybePayout(WORKER);
    const pending = store.getWorker(WORKER)!.pendingPayout!;
    const load = () => new MeshLedgerStore({ stateFile });

    const lock = lockStateFile(stateFile);
    expect(() => managePayouts({ stateFile })).toThrow(/in use/);
    lock.release();
    expect(managePayouts({ stateFile }).join()).toContain(pending.txHash);
    expect(managePayouts({ stateFile, worker: WORKER, mark: "unpaid" }).join("\n")).toMatch(/PAID TWICE[^]*Nothing changed/);
    expect(load().getWorker(WORKER)?.pendingPayout?.id).toBe(pending.id);
    managePayouts({ stateFile, worker: WORKER, mark: "unpaid", confirm: true });
    expect(load().getWorker(WORKER)?.owedRaw).toBe(AMOUNT.toString());
    expect(load().getWorker(WORKER)?.pendingPayout).toBeUndefined();
    expect(() => managePayouts({ stateFile, worker: WORKER, mark: "paid" })).toThrow(/No open payout/);
    expect(existsSync(`${stateFile}.lock`)).toBe(false);
  });
});

// Two payouts of the same amount to the same worker, signed on the same previous block, are one
// and the same block. It must never count for both.
describe("Equal payouts to one worker", () => {
  /** Answers as a node that has not seen the newest block `hash` of the payout account yet. */
  const lagging = (node: MockNode, previous: string) => (b: Json) =>
    b.action === "account_info" ? { frontier: previous, balance: "0", representative: PAYOUT } : undefined;
  const paidRaw = (store: MeshLedgerStore) => BigInt(store.getWorker(WORKER)!.paidTotalRaw);
  const owedRaw = (store: MeshLedgerStore) => BigInt(store.getWorker(WORKER)!.owedRaw);

  // Worked before for payouts of this version: the open one blocks the next.
  it("wait for each other while the first has an unknown outcome, also across restarts", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const stateFile = tempFile();
    let store = owing(WORKER, AMOUNT, stateFile);
    const drop = (b: Json) => (b.action === "process" ? new Response("", { status: 504 }) : undefined);
    await engineFor(store, signer(drop)).maybePayout(WORKER);
    const first = store.getWorker(WORKER)!.pendingPayout!.txHash!;
    store.creditWorker(WORKER, AMOUNT);
    await engineFor(store, signer(drop)).maybePayout(WORKER);
    store.close();
    store = new MeshLedgerStore({ stateFile });
    expect(store.getWorker(WORKER)!.pendingPayout!.txHash).toBe(first);
    await engineFor(store, signer()).reconcile();
    expect([paidTo(node), paidRaw(store), owedRaw(store)]).toEqual([2n * AMOUNT, 2n * AMOUNT, 0n]);
  });

  it("are both made when the operator settled the first one", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const stateFile = tempFile();
    let store = owing(WORKER, AMOUNT, stateFile);
    let lost: Json | undefined;
    await engineFor(store, signer((b) => {
      if (b.action === "process") lost = b.block;
      return b.action === "process" ? new Response("", { status: 504 }) : undefined;
    })).maybePayout(WORKER);
    store.close();
    managePayouts({ stateFile, worker: WORKER, mark: "paid", confirm: true });

    store = new MeshLedgerStore({ stateFile });
    store.creditWorker(WORKER, AMOUNT);
    const engine = engineFor(store, signer());
    await engine.reconcile();
    // Would be the block that the operator counted as paid already.
    expect([paidTo(node), paidRaw(store), owedRaw(store)]).toEqual([0n, AMOUNT, AMOUNT]);
    expect(node.handle({ action: "process", block: lost }).hash).toBeTruthy();
    await engine.reconcile();
    expect([paidTo(node), paidRaw(store), owedRaw(store)]).toEqual([2n * AMOUNT, 2n * AMOUNT, 0n]);
  });

  for (const how of ["version 0.1.0", "a compacted ledger without a last block"]) {
    it(`are both made when the node lags one block behind after an upgrade from ${how}`, async () => {
      const { node, signer } = await payoutSetup("5");
      const previous = chainOf(node).frontier;
      const stateFile = tempFile();
      if (how === "version 0.1.0") {
        await signer().send({ to: WORKER, amountRaw: AMOUNT });
        writeFileSync(stateFile, JSON.stringify({
          version: 1, claimedTxHashes: [], sessions: [], totalJobsCompleted: 1, totalPaidRaw: AMOUNT.toString(),
          workers: [{ address: WORKER, owedRaw: "0", paidTotalRaw: AMOUNT.toString(), jobsCompleted: 1 }],
        }));
      } else {
        const before = owing(WORKER, AMOUNT, stateFile);
        await engineFor(before, signer()).maybePayout(WORKER);
        before.forgetLastPayoutBlock();
        before.save();
        before.close();
      }
      const store = new MeshLedgerStore({ stateFile });
      store.creditWorker(WORKER, AMOUNT);
      node.calls.length = 0;
      await engineFor(store, signer(lagging(node, previous))).maybePayout(WORKER);
      expect(node.calls.filter((c) => c.action === "process")).toEqual([]);
      expect([paidRaw(store), owedRaw(store)]).toEqual([AMOUNT, AMOUNT]);
      expect(store.getWorker(WORKER)!.pendingPayout).toBeUndefined();
      await engineFor(store, signer()).maybePayout(WORKER);
      expect([paidTo(node), paidRaw(store), owedRaw(store)]).toEqual([2n * AMOUNT, 2n * AMOUNT, 0n]);
    });
  }

  // Worked before: the next payout is built on our own last block whatever the node says.
  it("are both made when the node lags one block behind", async () => {
    const { node, signer } = await payoutSetup("5");
    const previous = chainOf(node).frontier;
    const store = owing();
    await engineFor(store, signer()).maybePayout(WORKER);
    store.creditWorker(WORKER, AMOUNT);
    await engineFor(store, signer(lagging(node, previous))).maybePayout(WORKER);
    await engineFor(store, signer()).maybePayout(WORKER);
    expect([paidTo(node), paidRaw(store), owedRaw(store)]).toEqual([2n * AMOUNT, 2n * AMOUNT, 0n]);
  });

  it("are not both reported as sent by send() or a custom signer", async () => {
    const { node, signer } = await payoutSetup("5");
    let down = true;
    const s = signer((b) => (down && b.action === "process" ? new Response("", { status: 504 }) : undefined));
    await expect(s.send({ to: WORKER, amountRaw: AMOUNT })).rejects.toThrow(/ambiguous/);
    down = false;
    await expect(s.send({ to: WORKER, amountRaw: AMOUNT })).rejects.toThrow(/belongs to an earlier one/);
    expect(paidTo(node)).toBe(0n);

    const store = owing();
    const same = { address: PAYOUT, send: async () => ({ hash: HASH, amountRaw: "", amountXno: "", to: WORKER }) };
    const engine = engineFor(store, same as any);
    expect((await engine.maybePayout(WORKER)).paid).toBe(true);
    store.creditWorker(WORKER, AMOUNT);
    expect((await engine.maybePayout(WORKER)).paid).toBe(false);
    expect([paidRaw(store), owedRaw(store)]).toEqual([AMOUNT, AMOUNT]);
  });
});

describe("Payouts that version 0.1.0 left open", () => {
  const legacyState = (stateFile: string, ts = NOW) => {
    writeFileSync(stateFile, JSON.stringify({
      version: 1, claimedTxHashes: [], sessions: [], totalJobsCompleted: 1, totalPaidRaw: "0",
      workers: [
        { address: WORKER, owedRaw: "0", paidTotalRaw: "0", jobsCompleted: 1, pendingPayout: { id: "pay_1", amountRaw: AMOUNT.toString(), ts } },
        { address: acct(2).address, owedRaw: AMOUNT.toString(), paidTotalRaw: "0", jobsCompleted: 1 },
      ],
    }));
    return new MeshLedgerStore({ stateFile });
  };

  for (const reached of [true, false]) {
    it(`hold up nobody on a long chain, and are ${reached ? "found" : "paid once"}`, async () => {
      const { node, signer } = await payoutSetup("5", ABC);
      if (reached) await signer().send({ to: WORKER, amountRaw: AMOUNT });
      const head = chainOf(node);
      // Changes of representative. Only the last one needs a signature here.
      for (let i = 0; i < 1100; i++) {
        const contents: Json = {
          type: "state", account: PAYOUT, previous: head.frontier, representative: acct(i % 7).address, balance: head.balance.toString(),
          link: ZERO, work: "0".repeat(16), signature: "",
        };
        if (i === 1099) {
          contents.signature = block.representative(
            { walletBalanceRaw: contents.balance, address: PAYOUT, representativeAddress: contents.representative, frontier: contents.previous, work: contents.work },
            PAYOUT_KEY
          ).signature;
        }
        const hash = computeStateBlockHash(contents as any)!;
        node.blocks.set(hash, { contents, subtype: "send", amount: 0n, confirmed: true, timestamp: NOW });
        Object.assign(head, { frontier: hash, representative: contents.representative });
      }
      const store = legacyState(tempFile());
      const engine = engineFor(store, signer());
      await engine.reconcile();
      expect(paidTo(node, acct(2).address)).toBe(AMOUNT);
      for (let i = 0; i < 4; i++) await engine.reconcile();
      expect(paidTo(node)).toBe(AMOUNT);
      expect(store.getWorker(WORKER)).toMatchObject({ owedRaw: "0", paidTotalRaw: AMOUNT.toString() });
      expect(store.getWorker(WORKER)?.pendingPayout).toBeUndefined();
    });
  }

  it("are not taken for an equal payout made shortly before", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    node.now = NOW - 100;
    await signer().send({ to: WORKER, amountRaw: AMOUNT });
    node.now = NOW;
    const stateFile = tempFile();
    const store = legacyState(stateFile);
    await engineFor(store, signer()).reconcile();
    expect(store.getWorker(WORKER)?.paidTotalRaw).toBe("0");
    expect(store.getWorker(WORKER)?.pendingPayout?.id).toBe("pay_1");
    // Others are paid, and the operator can decide.
    expect(paidTo(node, acct(2).address)).toBe(AMOUNT);
    managePayouts({ stateFile, worker: WORKER, mark: "paid", confirm: true });
    expect(new MeshLedgerStore({ stateFile }).getWorker(WORKER)?.paidTotalRaw).toBe(AMOUNT.toString());
  });
});

describe("Receiving into the payout account", () => {
  it("leaves dust alone and takes few payments at a time", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    for (let i = 0; i < 15; i++) node.pay(PAYOUT, 1n);
    for (let i = 0; i < 12; i++) node.pay(PAYOUT, xnoToRaw("0.01"));
    const engine = engineFor(new MeshLedgerStore(), signer());
    const before = node.processed.length;
    await engine.reconcile();
    expect(node.processed.length - before).toBe(10);
    await engine.reconcile();
    await engine.reconcile();
    expect(node.processed.length - before).toBe(12);
    expect(chainOf(node).balance).toBe(xnoToRaw("5.12"));
  });

  it("ignores payments that only one node lists", async () => {
    const { node, signer } = await payoutSetup("5", ABC);
    const old = chainOf(node);
    const source = node.processed[0].link as string;
    const engine = engineFor(new MeshLedgerStore(), signer((b, url) =>
      b.action === "receivable" && isA(url) ? { blocks: { [source]: { amount: xnoToRaw("5").toString(), source: "" } } } : undefined));
    await engine.reconcile();
    expect(node.calls.filter((c) => c.action === "work_generate")).toHaveLength(0);
    expect(chainOf(node)).toBe(old);
  });
});

describe("Worker answers", () => {
  const call = { action: "account_balance", account: ACCOUNT };
  const established = (ids: number[]) => {
    const stateFile = tempFile();
    const seeded = new MeshLedgerStore({ stateFile });
    for (let i = 0; i < 20; i++) seeded.creditWorkersBatch(ids.map((id) => ({ address: acct(id).address, amountRaw: 0n })), true);
    seeded.close();
    return stateFile;
  };

  it("do not count towards a record unless they were proven", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true, stateFile: established([3, 4, 5]) });
    const fake = (b: Json) => (b.action === "block_count" ? { count: "1", unchecked: "0" } : { balance: "666" });
    for (const id of [1, 2]) await addWorker(router, id, fake);
    for (let i = 0; i < 90; i++) expect((await rpc(router, { action: "block_count" })).status).toBe(200);
    for (const id of [3, 4, 5]) await addWorker(router, id, () => ({ balance: "5" }));
    for (let i = 0; i < 40; i++) {
      const res = await rpc(router, call);
      if (res.status === 200) expect(res.body.balance).toBe("5");
    }
    const honest = router.pool.listWorkers().filter((w) => [3, 4, 5].some((id) => acct(id).address === w.payoutAddress));
    expect(honest.map((w) => w.reputation)).toEqual([100, 100, 100]);
  }, 60_000);

  // Untested before; the rule itself is older.
  it("of two agreeing newcomers do not beat the one established worker", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true, stateFile: established([1]) });
    await addWorker(router, 1, () => ({ balance: "5" }));
    for (const id of [2, 3]) await addWorker(router, id, () => ({ balance: "666" }));
    for (let i = 0; i < 5; i++) expect((await rpc(router, call)).status).toBe(503);
    expect(reputations(router)).toEqual([100, 100, 100]);
  });

  it("may lack an optional field without a penalty, but not contradict the others", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    const info = { frontier: HASH, balance: "5", account_version: "2" };
    for (const id of [1, 2]) await addWorker(router, id, () => info);
    let third: Json = { frontier: HASH, balance: "5" };
    await addWorker(router, 3, () => third);
    const ask = async () => {
      expect((await rpc(router, { action: "account_info", account: ACCOUNT })).status).toBe(200);
      await until(() => router.pool.listWorkers().every((w) => w.inFlight === 0), "all replies");
    };
    for (let i = 0; i < 5; i++) await ask();
    expect(reputations(router)).toEqual([100, 100, 100]);
    third = { ...info, balance: "6" };
    await ask();
    expect(Math.min(...reputations(router))).toBe(90);
  });

  it("are used as soon as enough agree", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    for (const id of [1, 2]) await addWorker(router, id, () => ({ balance: "5" }));
    const silent = await addWorker(router, 3, () => ({}));
    silent.removeAllListeners("message");
    const start = Date.now();
    expect((await rpc(router, call)).body.balance).toBe("5");
    expect(Date.now() - start).toBeLessThan(3000);
  });
});

it("keeps a worker process alive to reconnect", async () => {
  const router = await startRouter();
  const agent = new MeshWorkerAgent({ routerUrl: router.wsUrl, payoutAddress: WORKER, capabilities: ["work"], cpuWorkFallback: true });
  agent.start();
  cleanups.push(() => agent.close());
  await until(() => router.pool.listWorkers().length === 1, "registration");
  await router.close();
  await until(() => (agent as any).reconnectTimer !== null, "reconnect timer");
  expect((agent as any).reconnectTimer.hasRef()).toBe(true);
});

describe("The state file's lock", () => {
  it("is noticed when lost: nothing more is written, and the router stops", async () => {
    const stateFile = tempFile();
    let lost = false;
    const router = await startRouter({ stateFile, onLedgerLost: () => (lost = true) });
    for (const h of [HASH, "34".repeat(32)]) router.store.claimTxDirect(h);
    writeFileSync(`${stateFile}.lock`, JSON.stringify({ pid: 1, host: "other", token: "x" }));
    const before = readFileSync(`${stateFile}.journal`, "utf8");
    expect(() => router.store.claimTxDirect("12".repeat(32))).toThrow(/took over/);
    await until(() => lost, "stop");
    await expect(fetch(`${router.url}/health`)).rejects.toThrow();
    expect(readFileSync(`${stateFile}.journal`, "utf8")).toBe(before);
    expect(readFileSync(`${stateFile}.lock`, "utf8")).toContain("other");
  });

  it("is taken over by one process at a time, and never from a live one", () => {
    const stateFile = tempFile();
    const lockFile = `${stateFile}.lock`;
    const old = new Date(Date.now() - 120_000);
    const leave = (owner: Json) => (writeFileSync(lockFile, JSON.stringify(owner)), utimesSync(lockFile, old, old));
    // The parent process is alive, but its heartbeat stopped.
    leave({ pid: process.ppid, host: hostname(), token: "x" });
    expect(() => lockStateFile(stateFile)).toThrow(/in use/);
    leave({ pid: 1, host: "crashed-elsewhere", token: "x" });
    writeFileSync(`${lockFile}.takeover`, "another process");
    expect(() => lockStateFile(stateFile)).toThrow(/in use/);
    utimesSync(`${lockFile}.takeover`, old, old);
    expect(() => lockStateFile(stateFile)).toThrow(/in use/); // Clears the leftover
    lockStateFile(stateFile).release();
    expect(existsSync(lockFile)).toBe(false);
  });
});

it("counts one node once, however its URL is written", () => {
  expect(() => new VerifiedRpc({ urls: "https://x.local,https://X.local/", quorum: 2 })).toThrow(/distinct/);
  expect(new VerifiedRpc({ urls: "https://x.local/a,https://x.local/b" }).quorum).toBe(2);
});
