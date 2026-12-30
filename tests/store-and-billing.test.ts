import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AmbiguousBroadcastError, MeshPayoutEngine } from "../src/payout";
import { MeshLedgerStore } from "../src/store";
import { xnoToRaw } from "../src/types";

const WORKER_ADDR = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("MeshLedgerStore & MeshPayoutEngine", () => {
  it("persists sessions, replay hashes, and worker payouts atomically; holds ambiguous payouts pending", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nano-mesh-store-"));
    tempDirs.push(dir);
    const stateFile = join(dir, "mesh.mesh-state.json");

    const store = new MeshLedgerStore({ stateFile });
    const sesId = `ses_${"a".repeat(20)}`;
    const txHash = "1".repeat(64);
    store.claimTxAndCreditSession({
      txHash,
      sessionId: sesId,
      amountRaw: xnoToRaw("0.01"),
      nowSec: 1_750_000_000,
    });

    // Replay rejected
    expect(() =>
      store.claimTxAndCreditSession({
        txHash,
        sessionId: sesId,
        amountRaw: xnoToRaw("0.01"),
        nowSec: 1_750_000_000,
      })
    ).toThrow(/already redeemed/i);

    expect(store.debitSession(sesId, xnoToRaw("0.004"), 1_750_000_001)).toBe(true);
    expect(store.getSession(sesId)?.balanceRaw).toBe(xnoToRaw("0.006").toString());

    // Credit worker above minPayout; ambiguous broadcast MUST keep pendingPayout held
    store.creditWorker(WORKER_ADDR, xnoToRaw("0.002"));
    let mode: "ambiguous" | "ok" = "ambiguous";
    const engine = new MeshPayoutEngine({
      store,
      minPayoutRaw: xnoToRaw("0.001"),
      signer: {
        address: WORKER_ADDR,
        send: async () => {
          if (mode === "ambiguous") throw new AmbiguousBroadcastError("socket hang up");
          return {
            hash: "2".repeat(64),
            amountRaw: xnoToRaw("0.002").toString(),
            amountXno: "0.002",
            to: WORKER_ADDR,
          };
        },
      },
    });

    const amb = await engine.maybePayout(WORKER_ADDR);
    expect(amb.paid).toBe(false);
    expect(store.getWorker(WORKER_ADDR)?.pendingPayout).toBeDefined();

    // Subsequent call sees pendingPayout and refuses to double-pay
    mode = "ok";
    const blocked = await engine.maybePayout(WORKER_ADDR);
    expect(blocked.paid).toBe(false);

    // Release pendingPayout explicitly -> next call pays and commits
    const pid = store.getWorker(WORKER_ADDR)!.pendingPayout!.id;
    store.releasePayout(WORKER_ADDR, pid);
    const paid = await engine.maybePayout(WORKER_ADDR);
    expect(paid.paid).toBe(true);
    expect(store.getWorker(WORKER_ADDR)?.paidTotalRaw).toBe(xnoToRaw("0.002").toString());

    // Reload from disk preserves everything
    const reloaded = new MeshLedgerStore({ stateFile });
    expect(reloaded.hasClaimedTx(txHash)).toBe(true);
    expect(reloaded.getWorker(WORKER_ADDR)?.paidTotalRaw).toBe(xnoToRaw("0.002").toString());
  });
});
