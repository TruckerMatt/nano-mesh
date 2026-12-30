// Local verification of block data returned by an untrusted Nano RPC node.
// Nothing a node says about a block is used unless the block's own hash proves it.

import { computeStateBlockHash, nanoAddressToPublicKey, bytesToHex } from "./blake2b";
import { tools } from "./nano-web";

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

/**
 * Epoch blocks upgrade an account without its owner: the link names the epoch and the epoch's
 * own key signs. These are the live network's links ("epoch v1 block", "epoch v2 block",
 * zero-padded) and signers (the genesis account, and
 * nano_3qb6o6i1tkzr6jwr5s7eehfxwg9x6eemitdinbpi7u8bjjwsgqfj4wzser3x).
 */
export const EPOCH_SIGNERS: Readonly<Record<string, string>> = {
  [Buffer.from("epoch v1 block").toString("hex").toUpperCase().padEnd(64, "0")]:
    "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
  [Buffer.from("epoch v2 block").toString("hex").toUpperCase().padEnd(64, "0")]:
    "DD24A9200D4BF8247981E4AC63DBDE38FD2319386970A26D02ECC98C79975DB1",
};

function isSignedBy(block: VerifiedStateBlock, publicKey: string): boolean {
  if (!block.signature || !/^[0-9a-fA-F]{128}$/.test(block.signature)) return false;
  try {
    return tools.verifyBlock(publicKey, {
      type: "state",
      account: block.account.replace(/^xrb_/, "nano_"),
      previous: block.previous,
      representative: block.representative.replace(/^xrb_/, "nano_"),
      balance: block.balanceRaw.toString(),
      link: block.link,
      signature: block.signature,
      work: "",
    } as unknown as Parameters<typeof tools.verifyBlock>[1]);
  } catch {
    return false;
  }
}

/**
 * Throws unless the account's owner signed the block, or it is a genuine epoch block: signed
 * by the epoch's key and changing neither balance nor representative of the previous block,
 * which `loadGenuine` has to check in the same way. A matching hash alone proves nothing, since
 * anyone can hash an invented block.
 */
export async function assertGenuine(
  block: VerifiedStateBlock,
  loadGenuine: (hash: string) => Promise<VerifiedStateBlock>,
  epochSigners: Readonly<Record<string, string>> = EPOCH_SIGNERS
): Promise<void> {
  if (isSignedBy(block, block.accountKey)) return;
  const signer = epochSigners[block.link];
  if (!signer || !isSignedBy(block, signer)) {
    throw new BlockVerificationError(`Block ${block.hash} is not signed by its account`);
  }
  if (block.previous === ZERO_HASH) {
    if (block.balanceRaw !== 0n) throw new BlockVerificationError(`Epoch block ${block.hash} opens with a balance`);
    return;
  }
  const prev = await loadGenuine(block.previous);
  if (
    prev.accountKey !== block.accountKey ||
    prev.balanceRaw !== block.balanceRaw ||
    addressKey(prev.representative) !== addressKey(block.representative)
  ) {
    throw new BlockVerificationError(`Epoch block ${block.hash} changes the account`);
  }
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
