import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { hostname, uptime } from "node:os";
import { dirname, resolve } from "node:path";

const HEARTBEAT_MS = 10_000;
const STALE_MS = 60_000;
const heldHere = new Set<string>();

export interface StateFileLock {
  /** Throws once the lock belongs to somebody else. Call it before every write. */
  assertHeld(): void;
  release(): void;
}

function isStale(lockPath: string): boolean {
  let owner: { pid?: unknown; host?: unknown };
  let mtimeMs: number;
  try {
    mtimeMs = statSync(lockPath).mtimeMs;
    owner = JSON.parse(readFileSync(lockPath, "utf8")) as typeof owner;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return true;
    // Half-written: by another process right now, or by one that crashed long ago.
    try {
      return Date.now() - statSync(lockPath).mtimeMs > STALE_MS;
    } catch {
      return false;
    }
  }
  // On another host only the heartbeat tells whether the owner is alive.
  if (owner.host !== hostname() || typeof owner.pid !== "number") return Date.now() - mtimeMs > STALE_MS;
  if (owner.pid === process.pid) return !heldHere.has(lockPath);
  // Written before this computer started, so the process number means nothing any more.
  if (mtimeMs < Date.now() - uptime() * 1000 - STALE_MS) return true;
  try {
    // A live owner keeps the lock even when it was suspended for a while.
    process.kill(owner.pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ESRCH";
  }
}

function tryCreate(path: string, content: string): boolean {
  try {
    writeFileSync(path, content, { flag: "wx", mode: 0o600 });
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw err;
  }
}

function tryUnlink(path: string): void {
  try {
    unlinkSync(path);
  } catch {
    // Already gone
  }
}

/** Replaces a stale lock. Only one process at a time may, or two could remove each other's lock. */
function takeOver(lockPath: string, content: string): boolean {
  const guard = `${lockPath}.takeover`;
  if (!tryCreate(guard, content)) {
    try {
      if (Date.now() - statSync(guard).mtimeMs > STALE_MS) tryUnlink(guard); // For the next attempt
    } catch {
      // Finished in the meantime
    }
    return false;
  }
  try {
    if (!isStale(lockPath)) return false;
    tryUnlink(lockPath);
    return tryCreate(lockPath, content);
  } finally {
    tryUnlink(guard);
  }
}

/**
 * Takes `<stateFile>.lock` so two processes cannot use one ledger. A lock left by a crash is
 * taken over. `onLost` is called when somebody else took it, e.g. while this host was suspended.
 */
export function lockStateFile(
  stateFile: string,
  onLost?: () => void,
  heartbeatMs = HEARTBEAT_MS
): StateFileLock {
  const lockPath = `${resolve(stateFile)}.lock`;
  mkdirSync(dirname(lockPath), { recursive: true });
  const content = JSON.stringify({ pid: process.pid, host: hostname(), token: randomUUID() });
  if (!tryCreate(lockPath, content) && !(isStale(lockPath) && takeOver(lockPath, content))) {
    throw new Error(
      `State file is in use by another process (${lockPath}). Stop it first. A lock left by a crash on another host expires after ${STALE_MS / 1000} seconds; delete the lock file yourself only if you are sure that nothing uses the state file.`
    );
  }
  heldHere.add(lockPath);
  let lost = false;
  const assertHeld = () => {
    if (!lost) {
      let now: string | undefined;
      try {
        now = readFileSync(lockPath, "utf8");
      } catch (err) {
        // Gone means that somebody took it, and perhaps finished already.
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      }
      if (now === content) return;
      lost = true;
      clearInterval(timer);
      heldHere.delete(lockPath);
      onLost?.();
    }
    throw new Error("Another process took over the state file");
  };
  const timer = setInterval(() => {
    try {
      assertHeld();
      const now = new Date();
      utimesSync(lockPath, now, now);
    } catch {
      // Reported by onLost, or a passing file error
    }
  }, heartbeatMs);
  timer.unref?.();
  return {
    assertHeld,
    release: () => {
      clearInterval(timer);
      if (lost) return;
      lost = true;
      heldHere.delete(lockPath);
      try {
        if (readFileSync(lockPath, "utf8") === content) unlinkSync(lockPath);
      } catch {
        // Already gone
      }
    },
  };
}
