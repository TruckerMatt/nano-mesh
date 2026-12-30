import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { computeStateBlockHash } from "../src/blake2b";
import { block, wallet } from "../src/nano-web";
import { POW_THRESHOLD_DEV, validateNanoWork } from "../src/pow";
import { createMeshRouter, type MeshRouterInstance } from "../src/router";
import { xnoToRaw } from "../src/types";
import { MeshWorkerAgent } from "../src/worker";

const ROUTER_ADDR = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const CLIENT_SEED = "0000000000000000000000000000000000000000000000000000000000000033";
const WORKER_1 = wallet.legacyAccounts("1".repeat(64), 0, 0)[0].address;
const WORKER_2 = wallet.legacyAccounts("2".repeat(64), 0, 0)[0].address;
const WORKER_3 = wallet.legacyAccounts("3".repeat(64), 0, 0)[0].address;
const SESSION_SECRET = "mesh_test_hmac_secret_0123456789abcdef";

let router: MeshRouterInstance | null = null;
const agents: MeshWorkerAgent[] = [];

afterEach(async () => {
  while (agents.length > 0) agents.pop()!.close();
  if (router) {
    await router.close();
    router = null;
  }
});

describe("Nano Mesh E2E (Nano402 Billing + Verify-Before-Pay PoW + RPC Quorum + Payouts)", () => {
  it("rejects bad PoW workers, catches lying RPC worker via quorum, settles prepaid sessions, and auto-pays workers", async () => {
    const clientAcct = wallet.legacyAccounts(CLIENT_SEED, 0, 0)[0];
    let topupBlock: { hash: string; signed: unknown; amountRaw: bigint } | null = null;
    const workerPayouts: Array<{ to: string; amountRaw: bigint }> = [];

    router = await createMeshRouter({
      payTo: ROUTER_ADDR,
      sessionSecret: SESSION_SECRET,
      verifyRpcUrl: "https://mock-verify.local",
      workPriceXno: "0.001",
      rpcPriceXno: "0.001",
      workerShareBps: 9000,
      minPayoutXno: "0.0005",
      rpcQuorum: 2,
      allowSameIpQuorum: true,
      payoutSigner: {
        address: ROUTER_ADDR,
        send: async ({ to, amountRaw }) => {
          workerPayouts.push({ to, amountRaw });
          return {
            hash: "f".repeat(64),
            amountRaw: amountRaw.toString(),
            amountXno: "0.0009",
            to,
          };
        },
      },
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as { hash?: string };
        if (topupBlock && body.hash === topupBlock.hash) {
          return Response.json({
            confirmed: "true",
            subtype: "send",
            amount: topupBlock.amountRaw.toString(),
            contents: topupBlock.signed,
          });
        }
        return Response.json({ error: "Block not found" });
      },
      port: 0,
    });

    // 1. Security checks: disallowed RPC -> 403, text/plain CSRF -> 415, bad Host -> 403, unpaid /rpc -> 402
    expect(
      (
        await fetch(`${router.url}/rpc`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "wallet_create" }),
        })
      ).status
    ).toBe(403);

    expect(
      (
        await fetch(`${router.url}/rpc`, {
          method: "POST",
          headers: { "Content-Type": "text/plain" },
          body: JSON.stringify({ action: "account_balance", account: ROUTER_ADDR }),
        })
      ).status
    ).toBe(415);

    const unpaid = await fetch(`${router.url}/rpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "account_balance", account: ROUTER_ADDR }),
    });
    expect(unpaid.status).toBe(402);
    expect(unpaid.headers.get("payment-required")).toBeTruthy();

    const badHost = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        { hostname: "127.0.0.1", port: router!.port, path: "/health", headers: { Host: "evil.example.com" } },
        (res) => resolve(res.statusCode ?? 0)
      );
      req.on("error", reject);
      req.end();
    });
    expect(badHost).toBe(403);

    // 2. 2-step prepaid session top-up
    const intentRes = await fetch(`${router.url}/api/sessions/topup/intent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ amountXno: "0.01" }),
    });
    const intent = (await intentRes.json()) as { intentToken: string; amountRaw: string };
    const signedSend = block.send(
      {
        walletBalanceRaw: xnoToRaw("1.0").toString(),
        fromAddress: clientAcct.address,
        toAddress: ROUTER_ADDR,
        representativeAddress: clientAcct.address,
        frontier: "3".repeat(64),
        amountRaw: intent.amountRaw,
        work: "0123456789abcdef",
      },
      clientAcct.privateKey
    );
    topupBlock = {
      hash: computeStateBlockHash(signedSend)!,
      signed: signedSend,
      amountRaw: BigInt(intent.amountRaw),
    };
    const verifyRes = await fetch(`${router.url}/api/sessions/topup/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ intentToken: intent.intentToken, txHash: topupBlock.hash }),
    });
    expect(verifyRes.status).toBe(200);
    const { sessionToken } = (await verifyRes.json()) as { sessionToken: string };

    // 3. Connect 1 honest CPU PoW + RPC worker (WORKER_1), 1 honest RPC worker (WORKER_2), and 1 lying worker (WORKER_3)
    const honest1 = new MeshWorkerAgent({
      routerUrl: router.wsUrl,
      payoutAddress: WORKER_1,
      capabilities: ["work", "rpc"],
      cpuWorkFallback: true,
      nodeRpcUrl: "https://node1.local",
      fetchImpl: async () => Response.json({ balance: "12345", receivable: "0", local_timestamp: "100" }),
    });
    const honest2 = new MeshWorkerAgent({
      routerUrl: router.wsUrl,
      payoutAddress: WORKER_2,
      capabilities: ["rpc"],
      nodeRpcUrl: "https://node2.local",
      fetchImpl: async () => Response.json({ balance: "12345", receivable: "0", local_timestamp: "999" }),
    });
    // Lying worker returns fake balance for RPC & garbage nonce for work!
    const liarWs = new WebSocket(router.wsUrl);
    await new Promise<void>((resolve) => liarWs.once("open", resolve));
    liarWs.send(JSON.stringify({ action: "register", payoutAddress: WORKER_3, capabilities: ["work", "rpc"] }));
    liarWs.on("message", (buf) => {
      const m = JSON.parse(buf.toString("utf8")) as { type?: string; jobId?: string; kind?: string };
      if (m.type === "job" && m.jobId) {
        if (m.kind === "work") {
          liarWs.send(JSON.stringify({ type: "job_result", jobId: m.jobId, ok: true, result: { work: "0000000000000000" } }));
        } else {
          liarWs.send(JSON.stringify({ type: "job_result", jobId: m.jobId, ok: true, result: { balance: "999999999", receivable: "0" } }));
        }
      }
    });

    honest1.start();
    honest2.start();
    agents.push(honest1, honest2);
    await new Promise((r) => setTimeout(r, 120));

    // 4. Out-of-bounds difficulty returns 400 BEFORE debiting session
    expect(
      (
        await fetch(`${router.url}/rpc`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Nano402-Session": sessionToken },
          body: JSON.stringify({ action: "work_generate", hash: "a".repeat(64), difficulty: "0000000000000001" }),
        })
      ).status
    ).toBe(400);
    expect(
      (
        await fetch(`${router.url}/rpc`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Nano402-Session": sessionToken },
          body: JSON.stringify({ action: "work_generate", hash: "a".repeat(64), difficulty: "ffffffffffffffff" }),
        })
      ).status
    ).toBe(400);

    // 4b. Paid work_generate (verify-before-pay rejects liar if picked and returns verified PoW from WORKER_1!)
    const rootHash = "a".repeat(64);
    const workRes = await fetch(`${router.url}/rpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nano402-Session": sessionToken },
      body: JSON.stringify({
        action: "work_generate",
        hash: rootHash,
        difficulty: POW_THRESHOLD_DEV.toString(16).padStart(16, "0"),
      }),
    });
    expect(workRes.status).toBe(200);
    const workJson = (await workRes.json()) as { work: string };
    expect(validateNanoWork(rootHash, workJson.work, POW_THRESHOLD_DEV).valid).toBe(true);

    // 5. Paid consensus-critical account_balance -> quorum picks honest 12345 & penalizes liar WORKER_3!
    const rpcRes = await fetch(`${router.url}/rpc`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nano402-Session": sessionToken },
      body: JSON.stringify({ action: "account_balance", account: ROUTER_ADDR }),
    });
    expect(rpcRes.status).toBe(200);
    expect(rpcRes.headers.get("x-nano-mesh-quorum-verified")).toBe("true");
    expect(((await rpcRes.json()) as { balance: string }).balance).toBe("12345");

    await new Promise((r) => setTimeout(r, 80));
    const liarInfo = router.pool.listWorkers().find((w) => w.payoutAddress === WORKER_3);
    expect(liarInfo && liarInfo.reputation < 100).toBe(true);

    // Confirm WORKER_1 received automatic feeless payout (>= 0.0005 XNO)
    expect(workerPayouts.some((p) => p.to === WORKER_1)).toBe(true);
    liarWs.close();
  });
});
