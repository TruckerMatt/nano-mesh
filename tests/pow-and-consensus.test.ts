import { describe, expect, it } from "vitest";
import {
  generateLocalWork,
  POW_THRESHOLD_DEV,
  POW_THRESHOLD_SEND,
  validateNanoWork,
} from "../src/pow";
import { canonicalizeRpcResult, isAllowedRpcAction } from "../src/rpc-policy";

// Official Nano Genesis block public key & PoW nonce (epoch 1/2 threshold check)
const GENESIS_PUBKEY = "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA";
const GENESIS_WORK = "62f05417dd3fb691";

describe("Nano BLAKE2b-64 PoW & RPC Consensus Policy", () => {
  it("validates the official Nano genesis PoW vector and generated local dev PoW", () => {
    const gen = validateNanoWork(GENESIS_PUBKEY, GENESIS_WORK, 0xffffffc000000000n);
    expect(gen.valid).toBe(true);

    // Wrong root fails
    expect(validateNanoWork("0".repeat(64), GENESIS_WORK, POW_THRESHOLD_SEND).valid).toBe(false);

    // Local dev PoW passes validation
    const generated = generateLocalWork("a".repeat(64), POW_THRESHOLD_DEV);
    expect(validateNanoWork("a".repeat(64), generated.work, POW_THRESHOLD_DEV).valid).toBe(true);
    expect(validateNanoWork("a".repeat(64), "0000000000000000", POW_THRESHOLD_DEV).valid).toBe(false);
  });

  it("enforces strict public RPC allowlist and canonicalizes quorum responses", () => {
    expect(isAllowedRpcAction("account_info")).toBe(true);
    expect(isAllowedRpcAction("work_generate")).toBe(true);
    expect(isAllowedRpcAction("process")).toBe(true);
    expect(isAllowedRpcAction("wallet_create")).toBe(false);
    expect(isAllowedRpcAction("key_expand")).toBe(false);
    expect(isAllowedRpcAction("stop")).toBe(false);

    // Node-local metadata like local_timestamp must not break consensus quorum
    const a = canonicalizeRpcResult("block_info", {
      block_account: "nano_1",
      amount: "100",
      balance: "50",
      confirmed: "true",
      subtype: "send",
      local_timestamp: "1000",
      contents: { type: "state", account: "nano_1", signature: "abc", link: "def" },
    });
    const b = canonicalizeRpcResult("block_info", {
      block_account: "nano_1",
      amount: "100",
      balance: "50",
      confirmed: "true",
      subtype: "send",
      local_timestamp: "9999",
      contents: JSON.stringify({ type: "state", account: "nano_1", signature: "ABC", link: "DEF" }),
    });
    expect(a).toBe(b);
    // Error payloads & empty/incomplete maps MUST return null so they never form a quorum or earn payouts
    expect(canonicalizeRpcResult("account_balance", { error: "boom" })).toBeNull();
    expect(canonicalizeRpcResult("block_info", {})).toBeNull();
    expect(canonicalizeRpcResult("block_info", { contents: {} })).toBeNull();
    expect(canonicalizeRpcResult("blocks_info", { blocks: {} })).toBeNull();
    expect(canonicalizeRpcResult("accounts_balances", { balances: { nano_1: { error: "bad" } } })).toBeNull();
  });
});
