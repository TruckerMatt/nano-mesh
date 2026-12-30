import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { dirname, resolve } from "node:path";

const HEARTBEAT_MS = 10_000;
const STALE_MS = 60_000;
const heldHere = new Set<string>();

function isStale(lockPath: string): boolean {
  let owner: { pid?: unknown; host?: unknown };
  try {
    if (Date.now() - statSync(lockPath).mtimeMs > STALE_MS) return true;
    owner = JSON.parse(readFileSync(lockPath, "utf8")) as typeof owner;
  } catch (err) {
    // Released in the meantime, or half-written by another process (treat as held).
    return (err as NodeJS.ErrnoException).code === "ENOENT";
  }
  if (owner.host !== hostname() || typeof owner.pid !== "number") return false;
  if (owner.pid === process.pid) return !heldHere.has(lockPath);
  try {
    process.kill(owner.pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ESRCH";
  }
}

/**
 * Takes `<stateFile>.lock` so two routers cannot pay the same workers twice.
 * Returns the release function. A lock left by a crash is taken over.
 */
export function lockStateFile(stateFile: string): () => void {
  const lockPath = `${resolve(stateFile)}.lock`;
  mkdirSync(dirname(lockPath), { recursive: true });
  const content = JSON.stringify({ pid: process.pid, host: hostname(), token: randomUUID() });
  for (let attempt = 0; ; attempt++) {
    try {
      writeFileSync(lockPath, content, { flag: "wx", mode: 0o600 });
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      if (attempt >= 3 || !isStale(lockPath)) {
        throw new Error(
          `State file is in use by another router (${lockPath}). Stop it first; a lock left by a crash on another host expires after ${STALE_MS / 1000} seconds.`
        );
      }
      try {
        unlinkSync(lockPath);
      } catch {
        // Someone else removed it
      }
    }
  }
  heldHere.add(lockPath);
  const timer = setInterval(() => {
    try {
      const now = new Date();
      utimesSync(lockPath, now, now);
    } catch {
      // Lock file removed by hand; nothing useful to do
    }
  }, HEARTBEAT_MS);
  timer.unref?.();
  return () => {
    clearInterval(timer);
    heldHere.delete(lockPath);
    try {
      if (readFileSync(lockPath, "utf8") === content) unlinkSync(lockPath);
    } catch {
      // Already gone
    }
  };
}
