import { lockStateFile } from "./lock";
import { MeshLedgerStore } from "./store";
import { normalizeNanoAddress, rawToXno } from "./types";

export interface ManagePayoutsOptions {
  stateFile: string;
  worker?: string;
  mark?: "paid" | "unpaid";
  forgetLastBlock?: boolean;
  /** Without it, nothing is changed. */
  confirm?: boolean;
}

/**
 * For payouts the router cannot settle by itself. Lists what is open, or lets the operator
 * decide one case. Returns the lines to print.
 */
export function managePayouts(options: ManagePayoutsOptions): string[] {
  if (Boolean(options.worker) !== Boolean(options.mark)) throw new Error("--worker and --mark go together");
  if (options.mark && options.forgetLastBlock) throw new Error("Use --mark or --forget-last-block, not both");
  // Fails while the router runs: it must not change under its feet.
  const lock = lockStateFile(options.stateFile);
  try {
    const store = new MeshLedgerStore({ stateFile: options.stateFile, beforeWrite: lock.assertHeld });
    const lines: string[] = [];
    const change = (what: string, warning: string, apply: () => void) => {
      lines.push(warning);
      if (options.confirm) {
        apply();
        store.close();
        lines.push(`Done: ${what}.`);
      } else {
        lines.push(`Nothing changed. Add --confirm for: ${what}.`);
      }
    };

    if (options.mark) {
      const address = normalizeNanoAddress(options.worker!);
      const pending = store.getWorker(address)?.pendingPayout;
      if (!pending) throw new Error(`No open payout to ${address}`);
      const amount = `${rawToXno(pending.amountRaw)} XNO`;
      const block = pending.txHash ? `block ${pending.txHash}` : "no block hash was saved; check the payout account's history";
      if (options.mark === "paid") {
        change(
          `${amount} to ${address} counts as paid`,
          `WARNING: if this payout is not confirmed on the ledger (${block}), the worker loses ${amount}.`,
          () => store.commitPayout(address, pending.id)
        );
      } else {
        change(
          `${amount} is owed to ${address} again`,
          `WARNING: THE WORKER IS PAID TWICE if this payout is confirmed on the ledger, or still will be (${block}). ` +
            "The router will send the amount again at its next start. Check with several block explorers first.",
          () => store.releasePayout(address, pending.id, pending.txHash, true)
        );
      }
      return lines;
    }

    if (options.forgetLastBlock) {
      if (!store.lastPayoutBlock) throw new Error("No last block is saved");
      change(
        "the router builds on whatever block the RPC nodes agree on next",
        "WARNING: only do this when several block explorers show a confirmed chain of the payout account without the block " +
          "listed here as the last one. Otherwise a payout in that block, already counted as paid or owed again, may be lost or PAID TWICE.",
        () => store.forgetLastPayoutBlock()
      );
      return lines;
    }

    for (const w of store.listWorkers()) {
      const p = w.pendingPayout;
      if (!p) continue;
      lines.push(
        `${w.address}: ${rawToXno(p.amountRaw)} XNO open since ${new Date(p.ts * 1000).toISOString()}, ` +
          (p.txHash ? `block ${p.txHash}` : "no block hash (left by version 0.1.0 or a custom signer)")
      );
    }
    if (lines.length === 0) lines.push("No open payouts.");
    const last = store.lastPayoutBlock;
    if (last) lines.push(`Last block of ${last.account}: previous ${last.previous}, balance ${rawToXno(last.balance)} XNO`);
    return lines;
  } finally {
    lock.release();
  }
}
