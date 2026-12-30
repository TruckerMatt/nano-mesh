// Local verification of block data returned by an untrusted Nano RPC node.
// Nothing a node says about a block is used unless the block's own hash proves it.

import { computeStateBlockHash, nanoAddressToPublicKey, bytesToHex } from "./blake2b";

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const UINT_RE = /^\d+$/;
export const ZERO_HASH = "0".repeat(64);

export class BlockVerificationError extends Error {}

/** The block exists but is not a state block, so its balance cannot be proven locally. */
export class LegacyBlockError extends BlockVerificationError {}

export interface VerifiedStateBlock {
  hash: string;
  account: string;
  /** Upper-case hex public key of `account`. */
  accountKey: string;
  previous: string;
  representative: string;
  balanceRaw: bigint;
  link: string;
  signature?: string;
}

/** Upper-case hex public key of a nano_ or xrb_ address, or null when it is invalid. */
export function addressKey(address: unknown): string | null {
  if (typeof address !== "string") return null;
  const key = nanoAddressToPublicKey(address);
  return key ? bytesToHex(key, true) : null;
}

/**
 * Checks a `block_info` reply (json_block true) by recomputing the state block hash
 * locally. Only fields covered by that hash are returned.
 */
export function verifyStateBlockInfo(
  info: Record<string, unknown>,
  expectedHash: string
): VerifiedStateBlock {
  if (!HEX_64_RE.test(expectedHash)) {
    throw new BlockVerificationError("Invalid block hash");
  }
  const hash = expectedHash.toUpperCase();
  if (typeof info.error === "string") {
    throw new BlockVerificationError(`block_info for ${hash} failed: ${info.error}`);
  }
  let contents: unknown = info.contents;
  if (typeof contents === "string") {
    try {
      contents = JSON.parse(contents);
    } catch {
      contents = null;
    }
  }
  if (!contents || typeof contents !== "object" || Array.isArray(contents)) {
    throw new BlockVerificationError(`block_info for ${hash} has no block contents`);
  }
  const c = contents as Record<string, unknown>;
  if (c.type !== "state") {
    throw new LegacyBlockError(`Block ${hash} is not a state block and cannot be verified`);
  }
  const { account, previous, representative, balance, link } = c;
  if (
    typeof account !== "string" ||
    typeof previous !== "string" ||
    typeof representative !== "string" ||
    typeof balance !== "string" ||
    typeof link !== "string" ||
    !HEX_64_RE.test(previous) ||
    !HEX_64_RE.test(link) ||
    !UINT_RE.test(balance)
  ) {
    throw new BlockVerificationError(`Block ${hash} is malformed`);
  }
  const accountKey = addressKey(account);
  if (
    !accountKey ||
    computeStateBlockHash({ account, previous, representative, balance, link }) !== hash
  ) {
    throw new BlockVerificationError(`Block contents do not match hash ${hash}`);
  }
  return {
    hash,
    account,
    accountKey,
    previous: previous.toUpperCase(),
    representative,
    balanceRaw: BigInt(balance),
    link: link.toUpperCase(),
    ...(typeof c.signature === "string" ? { signature: c.signature } : {}),
  };
}

export type BroadcastOutcome = "accepted" | "rejected" | "unknown";

const DEFINITE_REJECTION_RE =
  /^(fork|gap previous block|gap source block|unreceivable|bad signature|negative spend|balance and amount delta do not match|block work is less than threshold|block work is invalid|block position|opened burn account|representative mismatch|invalid .*)\.?$/i;

/**
 * True only for node errors that mean "this exact block was examined and refused".
 * "Old block", proxy errors and anything unrecognised are not a refusal.
 */
export function isDefiniteRejection(error: string): boolean {
  return DEFINITE_REJECTION_RE.test(error.trim());
}
