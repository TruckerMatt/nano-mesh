import { randomBytes } from "node:crypto";
import { blake2b, bytesToHex, hexToBytes } from "./blake2b";
import { HEX_16_RE, HEX_64_RE } from "./types";

/** Official Nano mainnet send/change/open PoW threshold (epoch 2). */
export const POW_THRESHOLD_SEND = 0xfffffff800000000n;
/** Official Nano mainnet receive PoW threshold (epoch 2). */
export const POW_THRESHOLD_RECEIVE = 0xfffffe0000000000n;
/** Local devnet / test threshold (~16x lighter for fast CI). */
export const POW_THRESHOLD_DEV = 0xfff0000000000000n;

function bytesToLeUint64(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = 7; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

export function parseDifficultyHex(hex: string): bigint {
  if (!HEX_16_RE.test(hex)) {
    throw new Error(`Invalid 16-hex PoW difficulty: "${hex}"`);
  }
  return BigInt(`0x${hex.toLowerCase()}`);
}

/**
 * Computes Nano's official BLAKE2b-64 PoW difficulty for (rootHex, workHex).
 * Spec: digest = blake2b-8(reverse(workBytes) || rootBytes); difficulty = uint64_le(digest).
 */
export function computeWorkDifficulty(rootHex: string, workHex: string): bigint {
  if (!HEX_64_RE.test(rootHex)) {
    throw new Error("PoW rootHex must be a 64-character hex string");
  }
  if (!HEX_16_RE.test(workHex)) {
    throw new Error("PoW workHex must be a 16-character hex string");
  }
  const workBytes = hexToBytes(workHex);
  const rootBytes = hexToBytes(rootHex);
  const input = new Uint8Array(40);
  for (let i = 0; i < 8; i++) {
    input[i] = workBytes[7 - i];
  }
  input.set(rootBytes, 8);
  return bytesToLeUint64(blake2b(input, 8));
}

export function validateNanoWork(
  rootHex: string,
  workHex: string,
  threshold: bigint = POW_THRESHOLD_SEND
): { valid: boolean; difficulty: bigint; difficultyHex: string } {
  if (!HEX_64_RE.test(rootHex) || !HEX_16_RE.test(workHex)) {
    return { valid: false, difficulty: 0n, difficultyHex: "0000000000000000" };
  }
  const difficulty = computeWorkDifficulty(rootHex, workHex);
  return {
    valid: difficulty >= threshold,
    difficulty,
    difficultyHex: difficulty.toString(16).padStart(16, "0"),
  };
}

/**
 * Generates valid Nano PoW nonce on CPU (intended for devnet/testing or light thresholds).
 */
export function generateLocalWork(
  rootHex: string,
  threshold: bigint = POW_THRESHOLD_DEV,
  maxIterations = 500_000
): { work: string; difficulty: string } {
  if (!HEX_64_RE.test(rootHex)) {
    throw new Error("PoW rootHex must be a 64-character hex string");
  }
  const input = new Uint8Array(40);
  input.set(randomBytes(8), 0);
  input.set(hexToBytes(rootHex), 8);
  for (let iter = 0; iter < maxIterations; iter++) {
    const digest = blake2b(input, 8);
    const diff = bytesToLeUint64(digest);
    if (diff >= threshold) {
      const workBytes = new Uint8Array(8);
      for (let i = 0; i < 8; i++) workBytes[i] = input[7 - i];
      return {
        work: bytesToHex(workBytes, false),
        difficulty: diff.toString(16).padStart(16, "0"),
      };
    }
    for (let i = 0; i < 8; i++) {
      input[i] = (input[i] + 1) & 0xff;
      if (input[i] !== 0) break;
    }
  }
  throw new Error("Local PoW generation exceeded iteration limit");
}
