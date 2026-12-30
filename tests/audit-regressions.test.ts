// Tests for the audit findings. Each fails on version 0.1.0 unless noted.
import { appendFileSync, existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { describe, expect, it, vi } from "vitest";
import WebSocket from "ws";
import { computeStateBlockHash } from "../src/blake2b";
import { block, tools, wallet } from "../src/nano-web";
import { NanoRpcPayoutSigner } from "../src/payout";
import { MeshLedgerStore } from "../src/store";
import { xnoToRaw } from "../src/types";
import { MeshWorkerAgent } from "../src/worker";
import {
  ACCOUNT, acct, addWorker, balanceOf, cleanups, engineFor, HASH, HOT, NOW, paidTo, PAYOUT, PAYOUT_SEED, payoutSetup,
  post, reputations, rpc, startRouter, tempFile, topUp, until, WORKER, type Json,
} from "./helpers";
import { MockNode } from "./mock-node";

describe("H1: workers behind a reverse proxy", () => {
  const viaProxy = (ip: string) => ({ "X-Forwarded-For": ip });

  it("counts forwarded addresses from a trusted proxy as separate workers", async () => {
    const router = await startRouter({ freeMode: true, trustedProxies: ["127.0.0.1"] });
    for (const id of [1, 2]) await addWorker(router, id, () => ({ balance: "5", receivable: "0" }), viaProxy(`198.51.100.${id}`));
    const res = await rpc(router, { action: "account_balance", account: ACCOUNT });
    expect(res.status).toBe(200);
    expect(res.headers.get("x-nano-mesh-quorum-verified")).toBe("true");
  });

  it("ignores forwarded addresses from anyone else, and the part a client wrote itself", async () => {
    const spoofed = await startRouter({ freeMode: true });
    for (const id of [1, 2]) await addWorker(spoofed, id, () => ({ balance: "5" }), viaProxy(`198.51.100.${id}`));
    expect((await rpc(spoofed, { action: "account_balance", account: ACCOUNT })).status).toBe(503);

    const proxied = await startRouter({ freeMode: true, trustedProxies: ["127.0.0.0/8"] });
    for (const id of [1, 2]) await addWorker(proxied, id, () => ({ balance: "5" }), viaProxy(`10.0.0.${id}, 198.51.100.9`));
    expect((await rpc(proxied, { action: "account_balance", account: ACCOUNT })).status).toBe(503);
  });

  it("refuses to answer without a full quorum by default, and refunds the call", async () => {
    const node = new MockNode();
    const router = await startRouter({}, node);
    const token = await topUp(router, node);
    await addWorker(router, 1, () => ({ balance: "999" }));
    const before = await balanceOf(router, token);
    const res = await rpc(router, { action: "account_balance", account: ACCOUNT }, { "X-Nano402-Session": token });
    expect(res.status).toBe(503);
    expect(await balanceOf(router, token)).toBe(before);
  });

  it("bans the offender's address, not everyone behind the proxy", async () => {
    const router = await startRouter({ freeMode: true, trustedProxies: ["127.0.0.1"] });
    for (const id of [1, 2]) await addWorker(router, id, () => ({ balance: "5" }), viaProxy(`198.51.100.${id}`));
    const liar = await addWorker(router, 3, () => ({ balance: "6" }), viaProxy("198.51.100.3"));
    for (let i = 0; i < 40 && liar.readyState === WebSocket.OPEN; i++) {
      await rpc(router, { action: "account_balance", account: ACCOUNT });
    }
    await until(() => router.pool.listWorkers().length === 2, "ban of the liar");
    await addWorker(router, 4, () => ({ balance: "5" }), viaProxy("198.51.100.4"));
    await expect(addWorker(router, 5, () => ({}), viaProxy("198.51.100.3"))).rejects.toThrow(/refused/);
  });
});

describe("H2 and H3: clients cannot get honest workers thrown out", () => {
  it("treats matching 'not found' replies and legacy blocks as answers", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    const legacy = {
      block_account: ACCOUNT, amount: "1", balance: "1", confirmed: "true", subtype: "send",
      contents: { type: "send", previous: HASH, destination: ACCOUNT, balance: "0F", signature: "AA", work: "bb" },
    };
    for (const id of [1, 2]) {
      await addWorker(router, id, (b) => (b.action === "block_info" ? legacy : { error: "Account not found" }));
    }
    for (let i = 0; i < 11; i++) {
      const res = await rpc(router, { action: "account_info", account: ACCOUNT });
      expect([res.status, res.body]).toEqual([200, { error: "Account not found" }]);
    }
    const res = await rpc(router, { action: "block_info", hash: HASH, json_block: "true" });
    expect(res.status).toBe(200);
    expect(res.body.contents.type).toBe("send");
    expect(reputations(router)).toEqual([100, 100]);
  });

  it("keeps workers whose node fails on the client's request", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    for (const id of [1, 2]) await addWorker(router, id, () => ({ error: "Internal server error in RPC" }));
    for (let i = 0; i < 12; i++) expect((await rpc(router, { action: "account_balance", account: ACCOUNT })).status).toBe(503);
    expect(reputations(router)).toEqual([100, 100]);
  });

  it("carries large replies without disconnecting the worker", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    const history = Array.from({ length: 500 }, (_, i) => ({
      type: "receive", account: ACCOUNT, amount: "1", height: String(i), hash: HASH, representative: "x".repeat(150),
      link: HASH, previous: HASH, signature: HASH + HASH, work: "0".repeat(16), confirmed: "true",
    }));
    for (const id of [1, 2]) {
      const agent = new MeshWorkerAgent({
        routerUrl: router.wsUrl, payoutAddress: acct(id).address, capabilities: ["rpc"], nodeRpcUrl: "https://n.local",
        fetchImpl: async () => Response.json({ account: ACCOUNT, history }),
      });
      agent.start();
      cleanups.push(() => agent.close());
    }
    await until(() => router.pool.listWorkers().length === 2, "agents");
    const res = await rpc(router, { action: "account_history", account: ACCOUNT, count: "500", raw: "true" });
    expect(res.status).toBe(200);
    expect(JSON.stringify(res.body).length).toBeGreaterThan(256 * 1024);
    expect(router.pool.listWorkers().length).toBe(2);
  });

  it("refuses oversized requests before charging, and limits failing calls", async () => {
    const node = new MockNode();
    const router = await startRouter({ rpcRateMax: 20 }, node);
    const token = await topUp(router, node);
    const before = await balanceOf(router, token);
    const headers = { "X-Nano402-Session": token };
    expect((await rpc(router, { action: "account_history", account: ACCOUNT, count: "1000000" }, headers)).status).toBe(400);
    expect(await balanceOf(router, token)).toBe(before);
    const statuses: number[] = [];
    for (let i = 0; i < 8; i++) statuses.push((await rpc(router, { action: "block_count" }, headers)).status);
    expect(statuses.filter((s) => s === 503).length).toBeLessThan(5);
    expect(statuses.at(-1)).toBe(429);
  });
});

describe("H5, H7 and H10: what workers may put into an answer", () => {
  it("returns only fields the workers agreed on", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    const info = { frontier: HASH, balance: "5", block_count: "3" };
    for (const id of [1, 2]) await addWorker(router, id, () => ({ ...info, note: `send to ${id}`, modified_timestamp: String(id) }));
    const res = await rpc(router, { action: "account_info", account: ACCOUNT, include_confirmed: "true" });
    expect(res.body).toEqual(info);
  });

  it("lets a forged optional field win no vote", async () => {
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    const info = { frontier: HASH, balance: "5", confirmed_balance: "5" };
    await addWorker(router, 1, () => ({ ...info, confirmed_balance: "5000" }));
    for (const id of [2, 3]) await addWorker(router, id, () => info);
    for (let i = 0; i < 5; i++) {
      const res = await rpc(router, { action: "account_info", account: ACCOUNT, include_confirmed: "true" });
      expect(res.body.confirmed_balance).toBe("5");
    }
  });

  it("does not let new addresses outvote established workers", async () => {
    const stateFile = tempFile();
    const seeded = new MeshLedgerStore({ stateFile });
    for (let i = 0; i < 20; i++) for (const id of [1, 2, 3]) seeded.creditWorkersBatch([{ address: acct(id).address, amountRaw: 0n }], true);
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true, stateFile });
    for (const id of [10, 11, 12, 13]) await addWorker(router, id, () => ({ balance: "666" }));
    for (const id of [1, 2, 3]) await addWorker(router, id, () => ({ balance: "5" }));
    for (let i = 0; i < 15; i++) {
      expect((await rpc(router, { action: "account_balance", account: ACCOUNT })).body.balance).toBe("5");
    }
  });

  it("rejects a block that does not hash to the requested hash, whoever vouches for it", async () => {
    const node = new MockNode();
    const hash = node.pay(ACCOUNT, 500n);
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    let forge = true;
    for (const id of [1, 2, 3]) {
      await addWorker(router, id, (b) => {
        const real = node.handle(b);
        return forge ? { ...real, contents: { ...real.contents, balance: "123" } } : real;
      });
    }
    expect((await rpc(router, { action: "block_info", hash, json_block: "true" })).status).toBe(503);
    forge = false;
    expect((await rpc(router, { action: "block_info", hash, json_block: "true" })).status).toBe(200);
  });

  it("does not pay for garbage on actions without a quorum", async () => {
    const node = new MockNode();
    const router = await startRouter({}, node);
    const token = await topUp(router, node);
    await addWorker(router, 1, () => ({ hello: "world" }));
    expect((await rpc(router, { action: "block_count" }, { "X-Nano402-Session": token })).status).toBe(503);
    expect(BigInt(router.store.getWorker(acct(1).address)?.owedRaw ?? "0")).toBe(0n);
  });

  it("cross-checks receivable and process", async () => {
    const { node } = await payoutSetup();
    const router = await startRouter({ freeMode: true, allowSameIpQuorum: true });
    let fake = true;
    await addWorker(router, 1, (b) => (fake ? { blocks: { [HASH]: "999" }, hash: HASH } : node.handle(b)));
    await addWorker(router, 2, (b) => node.handle(b));
    expect((await rpc(router, { action: "receivable", account: ACCOUNT })).status).toBe(503);
    const signed = block.send(
      {
        walletBalanceRaw: xnoToRaw("5").toString(), fromAddress: PAYOUT, toAddress: ACCOUNT, representativeAddress: PAYOUT,
        frontier: [...node.accounts.values()][0].frontier, amountRaw: "7", work: "0".repeat(16),
      },
      wallet.legacyAccounts(PAYOUT_SEED, 0, 0)[0].privateKey
    );
    const lied = await rpc(router, { action: "process", json_block: "true", subtype: "send", block: signed });
    expect(lied.status).toBe(503);
    expect(lied.body.error).toContain(computeStateBlockHash(signed)!);

    fake = false;
    const second = { ...signed };
    node.blocks.clear();
    node.accounts.clear();
    const fresh = await payoutSetup();
    Object.assign(node, { blocks: fresh.node.blocks, accounts: fresh.node.accounts });
    // One worker is told "Old block" because the other one was first.
    second.previous = [...fresh.node.accounts.values()][0].frontier;
    const res = await rpc(router, { action: "process", json_block: "true", subtype: "send", block: second });
    expect([res.status, res.body.hash]).toEqual([200, computeStateBlockHash(second)]);
  });
});

describe("H6 and H11: payments belong to the client who made them", () => {
  it("asks each client for another amount, so a seen payment cannot be presented by others", async () => {
    const node = new MockNode();
    const router = await startRouter({ allowSameIpQuorum: true }, node);
    for (const id of [1, 2]) await addWorker(router, id, () => ({ balance: "5" }));
    const call = { action: "account_balance", account: ACCOUNT };
    const victim = (await rpc(router, call)).body;
    const thief = (await rpc(router, call)).body;
    expect(victim.amountRaw).not.toBe(thief.amountRaw);
    const proof = node.pay(HOT, BigInt(victim.amountRaw));
    const use = (challengeToken: string) =>
      rpc(router, call, { "X-Nano402-Proof": proof, "X-Nano402-Challenge-Token": challengeToken });
    expect((await use(thief.challengeToken)).status).toBe(402);
    expect((await use(victim.challengeToken)).status).toBe(200);
    expect((await use(victim.challengeToken)).status).toBe(409);
  });

  it("credits a payment that arrives after the challenge expired, once, even when the reply is lost", async () => {
    let now = NOW;
    const node = new MockNode();
    const router = await startRouter({ nowSeconds: () => now }, node);
    const intent = (await post(router, "/api/sessions/topup/intent", { amountXno: "1" })).body;
    now += 3600;
    const claim = { intentToken: intent.intentToken, txHash: node.pay(HOT, BigInt(intent.amountRaw)) };
    const first = await post(router, "/api/sessions/topup/verify", claim);
    const again = await post(router, "/api/sessions/topup/verify", claim);
    expect([first.status, again.status]).toEqual([200, 200]);
    expect(await balanceOf(router, again.body.sessionToken)).toBe(BigInt(intent.amountRaw));
  });

  it("credits a wrong amount to whoever proves to be the sender", async () => {
    const node = new MockNode();
    const router = await startRouter({ verifyRpcUrl: "https://a.local,https://b.local", nowSeconds: () => NOW }, node);
    const intent = (await post(router, "/api/sessions/topup/intent", { amountXno: "1" })).body;
    const txHash = node.pay(HOT, xnoToRaw("0.4"));
    const verify = (senderSignature?: string) =>
      post(router, "/api/sessions/topup/verify", { intentToken: intent.intentToken, txHash, senderSignature });
    const refused = await verify();
    expect(refused.status).toBe(402);
    expect(refused.body.paidRaw).toBe(xnoToRaw("0.4").toString());
    // MockNode's first customer
    const sender = wallet.legacyAccounts((0xabc001).toString(16).padStart(64, "0"), 0, 0)[0];
    expect((await verify(tools.sign(acct(5).privateKey, refused.body.claimMessage))).status).toBe(402);
    const ok = await verify(tools.sign(sender.privateKey, refused.body.claimMessage));
    expect([ok.status, ok.body.balanceRaw]).toEqual([200, xnoToRaw("0.4").toString()]);
  });
});

describe("H4, H8 and H9: payouts", () => {
  const AMOUNT = xnoToRaw("0.5");

  it("sends only the amount owed when the node lies about the balance", async () => {
    const { node, signer } = await payoutSetup();
    const store = new MeshLedgerStore();
    store.creditWorker(WORKER, AMOUNT);
    // With a balance of just 0.5 the signed block would hand the worker all 5 XNO.
    await engineFor(store, signer((b) => (b.action === "account_info" ? { ...node.handle(b), balance: AMOUNT.toString() } : undefined))).maybePayout(WORKER);
    expect(paidTo(node)).toBe(AMOUNT);
  });

  it("refuses to sign when the block contents do not match the frontier", async () => {
    const { node, signer } = await payoutSetup();
    const store = new MeshLedgerStore();
    store.creditWorker(WORKER, AMOUNT);
    const lie = signer((b) => {
      const real = node.handle(b);
      if (b.action === "account_info") return { ...real, balance: AMOUNT.toString() };
      return b.action === "block_info" ? { ...real, contents: { ...real.contents, balance: AMOUNT.toString() } } : real;
    });
    expect((await engineFor(store, lie).maybePayout(WORKER)).paid).toBe(false);
    expect(paidTo(node)).toBe(0n);
    expect(store.getWorker(WORKER)?.owedRaw).toBe(AMOUNT.toString());
  });

  it("settles a payout whose reply was lost, and pays once", async () => {
    const { node, signer } = await payoutSetup();
    const store = new MeshLedgerStore({ stateFile: tempFile() });
    store.creditWorker(WORKER, AMOUNT);
    let down = false;
    const engine = engineFor(store, signer((b) => {
      if (b.action === "process") (node.handle(b), (down = true));
      return down ? new Response("bad gateway", { status: 502 }) : undefined;
    }));
    expect((await engine.maybePayout(WORKER)).paid).toBe(false);
    expect(store.getWorker(WORKER)?.pendingPayout).toBeDefined();
    // A new process, with the node back up
    const restarted = new MeshLedgerStore({ stateFile: (store as any).stateFile });
    await engineFor(restarted, signer()).maybePayout(WORKER);
    expect(paidTo(node)).toBe(AMOUNT);
    expect(restarted.getWorker(WORKER)).toMatchObject({ owedRaw: "0", paidTotalRaw: AMOUNT.toString() });
    expect(restarted.getWorker(WORKER)?.pendingPayout).toBeUndefined();
  });

  it("saves the signed block before broadcasting and sends the same one after a crash", async () => {
    const { node, signer } = await payoutSetup();
    const stateFile = tempFile();
    const store = new MeshLedgerStore({ stateFile });
    store.creditWorker(WORKER, AMOUNT);
    let saved: Json | undefined;
    await engineFor(store, signer((b) => {
      if (b.action !== "process") return undefined;
      saved ??= new MeshLedgerStore({ stateFile }).getWorker(WORKER)?.pendingPayout;
      return new Response("", { status: 503 }); // never reached the network
    })).maybePayout(WORKER);
    expect(saved?.txHash).toMatch(/^[0-9A-F]{64}$/);

    const router = await startRouter({ stateFile, payoutSigner: signer(), nowSeconds: () => NOW }, node);
    await until(() => paidTo(node) > 0n, "payout after restart");
    await until(() => !router.store.getWorker(WORKER)?.pendingPayout, "commit");
    expect(node.processed.at(-1)!.signature).toBe(saved!.block.signature);
    expect(paidTo(node)).toBe(AMOUNT);
  });

  it("does not pay again when a second node answers with an error for a block the first one took", async () => {
    const { node, signer } = await payoutSetup("5", "https://a.local,https://b.local");
    const store = new MeshLedgerStore();
    store.creditWorker(WORKER, AMOUNT);
    let aDown = false;
    const engine = engineFor(store, signer((b, url) => {
      if (url.includes("b.local")) {
        if (b.action === "process") return { error: "Method not found" };
        if (b.action === "block_info" && aDown) return { error: "Block not found" };
        return undefined;
      }
      if (b.action === "process") (node.handle(b), (aDown = true));
      return aDown ? new Response("", { status: 504 }) : undefined;
    }));
    await engine.maybePayout(WORKER);
    aDown = false;
    await engine.maybePayout(WORKER);
    expect(paidTo(node)).toBe(AMOUNT);
  });

  // Guards the new release logic; the old code never got this far.
  it("counts a refused payout as paid when it turns up on the ledger after all", async () => {
    const { node, signer } = await payoutSetup();
    const store = new MeshLedgerStore();
    store.creditWorker(WORKER, AMOUNT);
    let lying = true;
    let hidden = "";
    const before = [...node.accounts.values()][0].frontier;
    const engine = engineFor(store, signer((b) => {
      if (!lying) return undefined;
      if (b.action === "process") return ((hidden = node.handle(b).hash ?? hidden), { error: "Fork" });
      if (b.action === "block_info" && b.hash === hidden) return { error: "Block not found" };
      return b.action === "account_info" ? { frontier: before } : undefined;
    }));
    await engine.maybePayout(WORKER);
    expect(store.getWorker(WORKER)?.owedRaw).toBe(AMOUNT.toString());
    expect(paidTo(node)).toBe(AMOUNT);
    lying = false;
    for (let i = 0; i < 3; i++) await engine.maybePayout(WORKER);
    expect(paidTo(node)).toBe(AMOUNT);
    expect(store.getWorker(WORKER)).toMatchObject({ owedRaw: "0", paidTotalRaw: AMOUNT.toString() });
  });

  it("settles payouts that version 0.1.0 left open without a hash", async () => {
    const { node, signer } = await payoutSetup();
    await signer().send({ to: WORKER, amountRaw: AMOUNT });
    const other = acct(2).address;
    const stateFile = tempFile();
    const entry = (address: string) => ({
      address, owedRaw: "0", paidTotalRaw: "0", jobsCompleted: 1,
      pendingPayout: { id: "pay_1", amountRaw: AMOUNT.toString(), ts: NOW },
    });
    writeFileSync(stateFile, JSON.stringify({
      version: 1, claimedTxHashes: [HASH], sessions: [], workers: [entry(WORKER), entry(other)],
      totalJobsCompleted: 2, totalPaidRaw: "0",
    }));
    const router = await startRouter({ stateFile, payoutSigner: signer(), nowSeconds: () => NOW }, node);
    expect(router.store.hasClaimedTx(HASH)).toBe(true);
    await until(() => router.store.totalPaidRaw === (2n * AMOUNT).toString(), "both settled");
    expect([paidTo(node), paidTo(node, other)]).toEqual([AMOUNT, AMOUNT]);
  });
});

describe("Low findings", () => {
  it("receives client payments into the payout account and pays workers from them", async () => {
    const node = new MockNode();
    node.pay(PAYOUT, xnoToRaw("2"));
    const signer = new NanoRpcPayoutSigner({ seed: PAYOUT_SEED, rpcUrl: "https://a.local", devPow: true, fetchImpl: node.fetch() });
    const stateFile = tempFile();
    new MeshLedgerStore({ stateFile }).creditWorker(WORKER, xnoToRaw("0.5"));
    const router = await startRouter({ payTo: PAYOUT, payoutSigner: signer, stateFile }, node);
    await until(() => paidTo(node) === xnoToRaw("0.5"), "payout from received funds");
    await until(() => router.store.totalPaidRaw === xnoToRaw("0.5").toString(), "commit");
  });

  it("takes the amount from the ledger and needs two nodes to confirm", async () => {
    const node = new MockNode();
    const attempt = async (tamper: Parameters<MockNode["fetch"]>[0], pay: (amount: bigint) => string) => {
      const router = await startRouter({ verifyRpcUrl: "https://a.local,https://b.local", fetchImpl: node.fetch(tamper) }, node);
      const intent = (await post(router, "/api/sessions/topup/intent", { amountXno: "1" })).body;
      asked = intent.amountRaw;
      return (await post(router, "/api/sessions/topup/verify", { intentToken: intent.intentToken, txHash: pay(BigInt(asked)) })).status;
    };
    let asked = "0";
    const lies = (field: Json) => (b: Json) => (b.action === "block_info" ? { ...node.handle(b), ...field } : undefined);
    expect(await attempt((b) => lies({ amount: asked })(b), () => node.pay(HOT, 1n))).toBe(402);
    expect(await attempt((b, url) => (url.includes("a.local") ? lies({ confirmed: "true" })(b) : undefined), (a) => node.pay(HOT, a, { confirmed: false }))).toBe(402);
    expect(await attempt(undefined, (a) => node.pay(HOT, a))).toBe(200);
  });

  it("appends changes instead of rewriting the ledger, and survives a cut-off last line", () => {
    const stateFile = tempFile();
    const store = new MeshLedgerStore({ stateFile, nowSeconds: () => NOW });
    for (let i = 0; i < 200; i++) store.claimTxDirect(i.toString(16).padStart(64, "0"));
    const sessionId = `ses_${"a".repeat(20)}`;
    store.claimTxAndCreditSession({ txHash: HASH, sessionId, amountRaw: 1000n, nowSec: NOW });
    const { size, mtimeMs } = statSync(stateFile);
    for (let i = 0; i < 20; i++) store.debitSession(sessionId, 1n, NOW);
    expect([statSync(stateFile).size, statSync(stateFile).mtimeMs]).toEqual([size, mtimeMs]);
    appendFileSync(`${stateFile}.journal`, '{"sessions":[{"sess');
    const reloaded = new MeshLedgerStore({ stateFile });
    expect(reloaded.getSession(sessionId)?.balanceRaw).toBe("980");
    expect(reloaded.hasClaimedTx("0".repeat(64))).toBe(true);
    reloaded.debitSession(sessionId, 1n, NOW);
    reloaded.close();
    expect(existsSync(`${stateFile}.journal`)).toBe(false);
    expect(JSON.parse(readFileSync(stateFile, "utf8")).sessions[0].balanceRaw).toBe("979");
  });

  it("never forgets a payment hash, only when and by whom it was claimed", () => {
    const stateFile = tempFile();
    const store = new MeshLedgerStore({ stateFile });
    const claim = (h: string, nowSec: number) =>
      store.claimTxAndCreditSession({ txHash: h.repeat(64), sessionId: `ses_${h.repeat(20)}`, amountRaw: 10n ** 20n, nowSec });
    claim("a", NOW);
    claim("b", NOW + 59 * 86_400);
    store.save();
    expect(store.hasClaimedTx("a".repeat(64))).toBe(true);
    claim("c", NOW + 61 * 86_400);
    store.save();
    const reloaded = new MeshLedgerStore({ stateFile });
    const hashes = ["a", "b", "c"].map((h) => h.repeat(64));
    expect(hashes.map((h) => reloaded.hasClaimedTx(h))).toEqual([true, true, true]);
    expect(hashes.map((h) => reloaded.claimedBySession(h) !== null)).toEqual([false, true, true]);
    expect(store.getSession(`ses_${"a".repeat(20)}`)).toBeDefined();
  });

  it("accepts the configured CORS origin on a loopback bind, and no other", async () => {
    const router = await startRouter({ corsOrigin: "https://app.example.com" });
    const from = async (Origin: string) => (await fetch(`${router.url}/health`, { headers: { Origin } })).status;
    expect(await from("https://app.example.com")).toBe(200);
    expect(await from("https://evil.example.com")).toBe(403);
    const status = await new Promise((resolve) =>
      http.get({ port: router.port, host: "127.0.0.1", path: "/health", headers: { Host: "evil.example.com" } }, (r) => (r.resume(), resolve(r.statusCode)))
    );
    expect(status).toBe(403);
  });

  it("can revoke session tokens, and drops idle ones", async () => {
    let now = NOW;
    const node = new MockNode();
    const router = await startRouter({ nowSeconds: () => now }, node);
    const old = await topUp(router, node);
    const rotated = await post(router, "/api/sessions/rotate", {}, { "X-Nano402-Session": old });
    expect(rotated.status).toBe(200);
    const status = async (token: string) =>
      (await fetch(`${router.url}/api/sessions/balance`, { headers: { "X-Nano402-Session": token } })).status;
    expect([await status(old), await status(rotated.body.sessionToken)]).toEqual([401, 200]);
    now += 366 * 86_400;
    expect(await status(rotated.body.sessionToken)).toBe(401);
  });

  it("waits for a payout in progress when closing", async () => {
    const stateFile = tempFile();
    const node = new MockNode();
    let finish = () => {};
    const send = vi.fn(async (p: { to: string; amountRaw: bigint }) => {
      await new Promise<void>((resolve) => (finish = resolve));
      return { hash: HASH, amountRaw: String(p.amountRaw), amountXno: "", to: p.to };
    });
    const router = await startRouter(
      { stateFile, payoutSigner: { address: PAYOUT, send }, minPayoutXno: "0.0001", allowSameIpQuorum: true }, node);
    const token = await topUp(router, node);
    for (const id of [1, 2]) await addWorker(router, id, () => ({ balance: "5" }));
    await rpc(router, { action: "account_balance", account: ACCOUNT }, { "X-Nano402-Session": token });
    await until(() => send.mock.calls.length > 0, "payout");
    const closing = router.close();
    setTimeout(() => finish(), 50);
    await closing;
    const paid = new MeshLedgerStore({ stateFile }).listWorkers().filter((w) => w.paidTotalRaw !== "0");
    expect(paid).toHaveLength(1);
    expect(paid[0].pendingPayout).toBeUndefined();
  });

  it("does not start twice on one ledger", async () => {
    const stateFile = tempFile();
    const first = await startRouter({ stateFile });
    await expect(startRouter({ stateFile })).rejects.toThrow(/in use/);
    await first.close();
    await startRouter({ stateFile });
  });
});
