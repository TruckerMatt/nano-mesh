// Shared by the regression tests.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect } from "vitest";
import WebSocket from "ws";
import { block, wallet } from "../src/nano-web";
import { MeshPayoutEngine, NanoRpcPayoutSigner } from "../src/payout";
import { createMeshRouter, type MeshRouterInstance } from "../src/router";
import { MeshLedgerStore } from "../src/store";
import { xnoToRaw, type MeshRouterOptions } from "../src/types";
import { MockNode } from "./mock-node";

export type Json = Record<string, any>;
export const SECRET = "mesh_test_hmac_secret_0123456789abcdef";
export const PAYOUT_SEED = "9".repeat(64);
export const PAYOUT = wallet.legacyAccounts(PAYOUT_SEED, 0, 0)[0].address;
export const HOT = wallet.legacyAccounts("8".repeat(64), 0, 0)[0].address;
export const acct = (n: number) => wallet.legacyAccounts(n.toString(16).padStart(64, "0"), 0, 0)[0];
export const ACCOUNT = acct(0x77).address;
export const HASH = "AB".repeat(32);
export const NOW = 1_750_000_000;

export const cleanups: Array<() => unknown> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

export function tempFile(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano-mesh-audit-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "mesh.mesh-state.json");
}

export async function until(ok: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 300; i++) {
    if (ok()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`Timed out: ${what}`);
}

export async function startRouter(options: Partial<MeshRouterOptions> = {}, node = new MockNode()): Promise<MeshRouterInstance> {
  const router = await createMeshRouter({
    payTo: HOT,
    sessionSecret: SECRET,
    verifyRpcUrl: "https://a.local",
    rpcPriceXno: "0.001",
    workPriceXno: "0.001",
    fetchImpl: node.fetch(),
    port: 0,
    ...options,
  });
  let closed = false;
  const close = router.close.bind(router);
  router.close = async () => {
    if (!closed) await ((closed = true), close());
  };
  cleanups.push(() => router.close());
  return router;
}

/** A worker that answers every RPC job with `reply`. */
export async function addWorker(
  router: MeshRouterInstance,
  id: number,
  reply: (body: Json) => Json,
  headers: Record<string, string> = {}
): Promise<WebSocket> {
  const before = router.pool.listWorkers().length;
  const ws = new WebSocket(router.wsUrl, { headers });
  ws.on("error", () => {});
  cleanups.push(() => ws.terminate());
  await new Promise<void>((resolve, reject) => {
    ws.once("open", resolve);
    ws.once("unexpected-response", () => reject(new Error("connection refused")));
  });
  ws.on("message", (buf) => {
    const m = JSON.parse(buf.toString()) as Json;
    if (m.type === "job") ws.send(JSON.stringify({ type: "job_result", jobId: m.jobId, ok: true, result: reply(m.body) }));
  });
  ws.send(JSON.stringify({ action: "register", payoutAddress: acct(id).address, capabilities: ["rpc"], maxConcurrency: 32 }));
  await until(() => router.pool.listWorkers().length > before, "registration");
  return ws;
}

export async function post(router: MeshRouterInstance, path: string, body: unknown, headers: Record<string, string> = {}) {
  const res = await fetch(`${router.url}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  return { status: res.status, headers: res.headers, body: (await res.json()) as Json };
}

export async function topUp(router: MeshRouterInstance, node: MockNode, amountXno = "1"): Promise<string> {
  const intent = (await post(router, "/api/sessions/topup/intent", { amountXno })).body;
  const txHash = node.pay(HOT, BigInt(intent.amountRaw));
  const done = await post(router, "/api/sessions/topup/verify", { intentToken: intent.intentToken, txHash });
  expect(done.status).toBe(200);
  return done.body.sessionToken;
}

export const rpc = (router: MeshRouterInstance, body: Json, headers: Record<string, string> = {}) =>
  post(router, "/rpc", body, headers);
export const balanceOf = async (router: MeshRouterInstance, token: string): Promise<bigint> => {
  const res = await fetch(`${router.url}/api/sessions/balance`, { headers: { "X-Nano402-Session": token } });
  return BigInt(((await res.json()) as Json).balanceRaw);
};
export const reputations = (router: MeshRouterInstance) => router.pool.listWorkers().map((w) => w.reputation);

/** A node whose payout account holds `xno`, and a signer for it. */
export async function payoutSetup(xno = "5", urls = "https://a.local") {
  const node = new MockNode();
  node.pay(PAYOUT, xnoToRaw(xno));
  const source = [...node.receivables.values()][0].keys().next().value!;
  const opened = block.receive(
    {
      walletBalanceRaw: "0",
      toAddress: PAYOUT,
      representativeAddress: PAYOUT,
      frontier: "0".repeat(64),
      transactionHash: source,
      amountRaw: xnoToRaw(xno).toString(),
      work: "0".repeat(16),
    },
    wallet.legacyAccounts(PAYOUT_SEED, 0, 0)[0].privateKey
  );
  expect(node.handle({ action: "process", block: opened }).hash).toBeTruthy();
  const signer = (tamper?: Parameters<MockNode["fetch"]>[0], options: Json = {}) =>
    new NanoRpcPayoutSigner({
      seed: PAYOUT_SEED, rpcUrl: urls, devPow: true, fetchImpl: node.fetch(tamper), confirmPollMs: 1, ...options,
    });
  return { node, signer };
}
export const WORKER = acct(1).address;
export const engineFor = (store: MeshLedgerStore, signer: NanoRpcPayoutSigner) => {
  const engine = new MeshPayoutEngine({ store, signer, minPayoutRaw: 1n, nowSeconds: () => NOW });
  cleanups.push(() => engine.close?.());
  return engine;
};
export const paidTo = (node: MockNode, address = WORKER) => node.received(address);
