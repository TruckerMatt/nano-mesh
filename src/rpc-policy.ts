import { computeStateBlockHash } from "./blake2b";
import { tools } from "./nano-web";
import { addressKey, isDefiniteRejection } from "./state-block";
import { HEX_16_RE, HEX_64_RE, isValidNanoAddress, UINT_RE } from "./types";

/**
 * Strict allowlist of safe public Nano JSON-RPC actions permitted through the mesh.
 * All wallet/admin/node-control actions (wallet_create, key_expand, stop, etc.) are blocked.
 */
export const ALLOWED_RPC_ACTIONS = new Set<string>([
  "version",
  "block_count",
  "block_info",
  "blocks_info",
  "account_info",
  "account_balance",
  "account_history",
  "receivable",
  "accounts_receivable",
  "accounts_balances",
  "process",
  "work_validate",
  "work_generate",
]);

/**
 * Actions the router asks several independent workers and answers only when enough of them agree.
 * `version` and `block_count` differ between honest nodes, so they are only checked for shape.
 */
export const QUORUM_RPC_ACTIONS = new Set<string>([
  "block_info",
  "blocks_info",
  "account_info",
  "account_balance",
  "account_history",
  "accounts_balances",
  "receivable",
  "accounts_receivable",
  "process",
]);

export function isAllowedRpcAction(action: unknown): action is string {
  return typeof action === "string" && ALLOWED_RPC_ACTIONS.has(action);
}

type Json = Record<string, unknown>;

/** Parameters forwarded to workers. Anything else a client sends is dropped. */
const REQUEST_FIELDS: Record<string, string[]> = {
  version: [],
  block_count: ["include_cemented"],
  block_info: ["hash", "json_block", "include_linked_account"],
  blocks_info: ["hashes", "json_block", "receivable", "pending", "source", "receive_hash", "include_not_found"],
  account_info: ["account", "representative", "weight", "receivable", "pending", "include_confirmed"],
  account_balance: ["account", "include_only_confirmed"],
  account_history: ["account", "count", "raw", "head", "offset", "reverse", "account_filter"],
  receivable: [
    "account", "count", "threshold", "source", "include_active", "min_version", "sorting",
    "include_only_confirmed", "offset",
  ],
  accounts_receivable: [
    "accounts", "count", "threshold", "source", "include_active", "sorting", "include_only_confirmed",
  ],
  accounts_balances: ["accounts", "include_only_confirmed"],
  process: ["subtype", "block", "json_block"],
  work_validate: ["work", "hash", "difficulty"],
  work_generate: ["hash", "difficulty"],
};

/** Bounds that keep every honest reply below the frame limit. */
const MAX_LIST = 100;
const MAX_HISTORY = 500;
const MAX_RECEIVABLE = 1000;

function countOf(value: unknown, max: number, name: string): string {
  if (value === undefined) return String(max);
  const n = typeof value === "number" || typeof value === "string" ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < 1 || n > max) throw new Error(`${name} must be between 1 and ${max}`);
  return String(n);
}

function isTrue(v: unknown): boolean {
  return v === true || v === "true" || v === "1";
}

/** Accepts a state block as an object or as the JSON string the node API also takes. */
function readBlock(raw: unknown): Json | null {
  const b = parseBlockContents(raw);
  return b && b.type === "state" ? b : null;
}

function hashOf(contents: Json): string | null {
  const { account, previous, representative, balance, link } = contents;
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
    return null;
  }
  return computeStateBlockHash({ account, previous, representative, balance, link });
}

/** Hash of the state block in a `process` request. */
export function processBlockHash(body: Json): string | null {
  const block = readBlock(body.block);
  return block && hashOf(block);
}

/**
 * Checks a client request before anything is charged, so a client can neither make honest
 * workers fail nor ask for replies too large to forward. Throws a message for the client.
 */
export function sanitizeRpcRequest(body: Json): Json {
  const action = body.action;
  if (!isAllowedRpcAction(action)) throw new Error("RPC action is not permitted");
  const out: Json = { action };
  for (const f of REQUEST_FIELDS[action]) if (body[f] !== undefined) out[f] = body[f];

  const list = (name: string, ok: (v: string) => boolean) => {
    const v = out[name];
    if (!Array.isArray(v) || v.length < 1 || v.length > MAX_LIST || !v.every((x) => typeof x === "string" && ok(x))) {
      throw new Error(`${action} requires '${name}': 1 to ${MAX_LIST} valid entries`);
    }
  };
  const isHash = (v: unknown): v is string => typeof v === "string" && HEX_64_RE.test(v);
  if (REQUEST_FIELDS[action].includes("account") && !(typeof out.account === "string" && isValidNanoAddress(out.account))) {
    throw new Error(`${action} requires a valid 'account'`);
  }
  if (REQUEST_FIELDS[action].includes("accounts")) list("accounts", isValidNanoAddress);
  if (action === "blocks_info") list("hashes", (v) => HEX_64_RE.test(v));
  if ((action === "block_info" || action === "work_validate" || action === "work_generate") && !isHash(out.hash)) {
    throw new Error(`${action} requires 64-hex 'hash'`);
  }
  if (out.head !== undefined && !isHash(out.head)) throw new Error("head must be a 64-hex hash");
  for (const f of ["threshold", "offset"]) {
    if (out[f] !== undefined && !UINT_RE.test(String(out[f]))) throw new Error(`${f} must be a whole number`);
  }
  if (action === "work_validate") {
    if (typeof out.work !== "string" || !HEX_16_RE.test(out.work)) throw new Error("work_validate requires 16-hex 'work'");
    if (out.difficulty !== undefined && !(typeof out.difficulty === "string" && HEX_16_RE.test(out.difficulty))) {
      throw new Error("difficulty must be a 16-hex string");
    }
  }
  if (action === "account_history") out.count = countOf(out.count, MAX_HISTORY, "count");
  if (action === "receivable") out.count = countOf(out.count, MAX_RECEIVABLE, "count");
  if (action === "accounts_receivable") {
    const perAccount = Math.floor(MAX_RECEIVABLE / (out.accounts as string[]).length);
    out.count = countOf(out.count, perAccount, "count (for this many accounts)");
  }
  if (action === "process") {
    const block = readBlock(out.block);
    const key = block && addressKey(block.account);
    if (!block || !key || !hashOf(block)) throw new Error("process requires a complete state block in 'block'");
    let signed = false;
    try {
      signed = tools.verifyBlock(key, block as unknown as Parameters<typeof tools.verifyBlock>[1]);
    } catch {
      // Malformed signature
    }
    if (!signed) throw new Error("The block in 'block' is not validly signed");
    out.block = block;
    out.json_block = "true";
  }
  return out;
}

export type RpcReply =
  /** `data` holds only what `digest` covers. */
  | { kind: "answer"; digest: string; data: Json; isError: boolean; compare?: unknown }
  /** The node could not answer; this says nothing about the ledger. */
  | { kind: "failed"; message: string }
  /** Not a reply an honest node gives. */
  | { kind: "invalid" };

const LOOKUP_ERROR_RE = /^(account not found|block not found|source account not found|bad .{1,40}|invalid .{1,40})\.?$/i;

class InvalidReply extends Error {}

const invalid = (): never => {
  throw new InvalidReply();
};
const uint = (v: unknown): string => (typeof v === "string" && UINT_RE.test(v) ? v : invalid());
const hex = (v: unknown): string => (typeof v === "string" && HEX_64_RE.test(v) ? v.toUpperCase() : invalid());
const text = (v: unknown): string => (typeof v === "string" && v.length <= 200 ? v : invalid());
const flag = (v: unknown): string => String(v ?? "");
const upper = (v: unknown): string => text(v).toUpperCase();
const lower = (v: unknown): string => text(v).toLowerCase();

type Fields = Record<string, (v: unknown) => unknown>;

/** Copies the known fields that are present. Fields differing by nature between nodes are left out. */
function pick(data: Json, fields: Fields): Json {
  const out: Json = {};
  for (const [name, read] of Object.entries(fields)) {
    if (data[name] !== undefined && data[name] !== null) out[name] = read(data[name]);
  }
  return out;
}

/** Nodes name the same amount `receivable`, `pending` or both. */
function withReceivable(data: Json, out: Json): Json {
  const v = data.receivable ?? data.pending;
  return v === undefined ? out : { ...out, receivable: uint(v), pending: uint(v) };
}

function object(v: unknown): Json {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : invalid();
}

function sortedEntries(o: Json): Array<[string, unknown]> {
  return Object.entries(o).sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

function parseBlockContents(raw: unknown): Json | null {
  if (typeof raw === "string") {
    try {
      raw = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  return raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Json) : null;
}

const CONTENT_FIELDS: Fields = {
  type: text,
  account: text,
  previous: upper,
  representative: text,
  balance: text,
  link: upper,
  link_as_account: text,
  source: upper,
  destination: text,
  signature: upper,
  work: lower,
};
const BLOCK_TYPES = new Set(["state", "send", "receive", "open", "change"]);

function readBlockInfo(raw: unknown, hash: string | undefined, asJson: boolean): Json {
  const data = object(raw);
  const contents = pick(parseBlockContents(data.contents) ?? invalid(), CONTENT_FIELDS);
  if (!BLOCK_TYPES.has(contents.type as string) || contents.signature === undefined) invalid();
  if (contents.type === "state" && (contents.account === undefined || contents.link === undefined)) invalid();
  // Blocks from before state blocks are accepted, but only the other workers vouch for them.
  if (hash && contents.type === "state" && hashOf(contents) !== hash.toUpperCase()) invalid();
  return {
    ...pick(data, {
      block_account: text,
      amount: uint,
      balance: uint,
      height: uint,
      successor: hex,
      confirmed: flag,
      subtype: text,
      receivable: uint,
      pending: uint,
      source_account: text,
      receive_hash: hex,
      linked_account: text,
    }),
    contents: asJson ? contents : JSON.stringify(contents),
  };
}

/** Receivable blocks of one account: "", a list of hashes, or a map from hash to amount. */
function readReceivable(raw: unknown): { data: unknown; digest: unknown } {
  if (raw === "" || (Array.isArray(raw) && raw.length === 0)) return { data: "", digest: "" };
  if (Array.isArray(raw)) {
    const data = raw.map(hex);
    return { data, digest: [...data].sort() };
  }
  const entries = Object.entries(object(raw)).map(([h, v]): [string, unknown] => [
    hex(h),
    typeof v === "string" ? uint(v) : pick(object(v), { amount: uint, source: text, min_version: text }),
  ]);
  const data = Object.fromEntries(entries);
  return { data: entries.length ? data : "", digest: entries.length ? sortedEntries(data) : "" };
}

function subsetOf(asked: unknown, got: string[], norm: (s: string) => string): void {
  if (!Array.isArray(asked)) return;
  const set = new Set(asked.map((a) => norm(String(a))));
  if (!got.every((g) => set.has(norm(g)))) invalid();
}
const sameAddress = (a: string): string => addressKey(a) ?? a;

function readAnswer(body: Json, data: Json): { data: Json; digest?: unknown } {
  const asJson = isTrue(body.json_block);
  switch (body.action) {
    case "account_balance":
      return { data: withReceivable(data, { balance: uint(data.balance) }) };
    case "account_info":
      return {
        data: withReceivable(data, {
          frontier: hex(data.frontier),
          balance: uint(data.balance),
          ...pick(data, {
            open_block: hex,
            representative_block: hex,
            block_count: uint,
            account_version: uint,
            confirmation_height: uint,
            confirmation_height_frontier: hex,
            representative: text,
            weight: uint,
            confirmed_balance: uint,
            confirmed_height: uint,
            confirmed_frontier: hex,
            confirmed_representative: text,
            confirmed_receivable: uint,
            confirmed_pending: uint,
          }),
        }),
      };
    case "block_info":
      return { data: readBlockInfo(data, body.hash as string | undefined, asJson) };
    case "blocks_info": {
      const blocks = sortedEntries(data.blocks === "" ? {} : object(data.blocks)).map(
        ([h, v]): [string, Json] => [h.toUpperCase(), readBlockInfo(v, HEX_64_RE.test(h) ? h : invalid(), asJson)]
      );
      const missing = Array.isArray(data.blocks_not_found) ? data.blocks_not_found.map(hex).sort() : [];
      if (blocks.length + missing.length === 0) invalid();
      subsetOf(body.hashes, [...blocks.map(([h]) => h), ...missing], (h) => h.toUpperCase());
      return {
        data: { blocks: Object.fromEntries(blocks), ...(missing.length ? { blocks_not_found: missing } : {}) },
      };
    }
    case "accounts_balances": {
      const balances = sortedEntries(object(data.balances)).map(([a, v]): [string, Json] => {
        const rec = object(v);
        if (typeof rec.error === "string" && LOOKUP_ERROR_RE.test(rec.error)) return [a, { error: rec.error }];
        return [a, withReceivable(rec, { balance: uint(rec.balance) })];
      });
      if (balances.length === 0) invalid();
      subsetOf(body.accounts, balances.map(([a]) => a), sameAddress);
      return { data: { balances: Object.fromEntries(balances) } };
    }
    case "account_history": {
      if (data.history !== "" && !Array.isArray(data.history)) invalid();
      const history = ((data.history || []) as unknown[]).map((h) =>
        pick(object(h), {
          type: text, subtype: text, account: text, amount: uint, height: uint, hash: hex, confirmed: flag,
          representative: text, link: upper, balance: text, previous: hex, opened: text, source: hex,
          destination: text, work: lower, signature: upper,
        })
      );
      if (history.length > MAX_HISTORY) invalid();
      return { data: { ...pick(data, { account: text, previous: hex, next: hex }), history } };
    }
    case "receivable": {
      const r = readReceivable(data.blocks);
      return { data: { blocks: r.data }, digest: isTrue(body.sorting) ? undefined : r.digest };
    }
    case "accounts_receivable": {
      const per = sortedEntries(data.blocks === "" ? {} : object(data.blocks)).map(
        ([a, v]) => [a, readReceivable(v)] as const
      );
      subsetOf(body.accounts, per.map(([a]) => a), sameAddress);
      return {
        data: { blocks: per.length ? Object.fromEntries(per.map(([a, r]) => [a, r.data])) : "" },
        digest: isTrue(body.sorting) ? undefined : per.map(([a, r]) => [a, r.digest]),
      };
    }
    case "process": {
      const hash = processBlockHash(body);
      if (!hash || hex(data.hash) !== hash) invalid();
      return { data: { hash } };
    }
    case "block_count":
      return {
        data: { count: uint(data.count), unchecked: uint(data.unchecked), ...pick(data, { cemented: uint }) },
      };
    case "version":
      return {
        data: {
          node_vendor: text(data.node_vendor),
          ...pick(data, {
            rpc_version: text, store_version: text, protocol_version: text, store_vendor: text,
            network: text, network_identifier: text, build_info: text,
          }),
        },
      };
    default:
      return invalid();
  }
}

/**
 * Reads a worker's reply to `body`. Ledger answers such as "Account not found" are answers
 * like any other; only fields that are part of the digest are handed on.
 */
export function readRpcReply(body: Json, data: Json): RpcReply {
  if (data.error !== undefined && data.error !== null) {
    if (typeof data.error !== "string" || data.error.length > 200) return { kind: "invalid" };
    const error = data.error.trim();
    const known =
      body.action === "process"
        ? isDefiniteRejection(error) || /^old block\.?$/i.test(error)
        : LOOKUP_ERROR_RE.test(error);
    return known
      ? { kind: "answer", digest: `error:${error.toLowerCase()}`, data: { error }, isError: true }
      : { kind: "failed", message: error };
  }
  try {
    const { data: known, digest } = readAnswer(body, data);
    const compare = digest ?? known;
    return { kind: "answer", digest: JSON.stringify(compare), data: known, isError: false, compare };
  } catch (err) {
    if (err instanceof InvalidReply) return { kind: "invalid" };
    throw err;
  }
}

/** Maps whose keys are part of the answer; elsewhere a missing key is an unsupported field. */
const KEYED_BY_LEDGER = new Set(["blocks", "balances"]);

function conflicts(a: unknown, b: unknown, name = ""): boolean {
  if (name === "contents") [a, b] = [parseBlockContents(a), parseBlockContents(b)];
  if (Array.isArray(a) && Array.isArray(b)) {
    const other = b;
    return a.length !== b.length || a.some((x, i) => conflicts(x, other[i]));
  }
  if (a && b && typeof a === "object" && typeof b === "object" && !Array.isArray(a) && !Array.isArray(b)) {
    const [x, y] = [a as Json, b as Json];
    if (KEYED_BY_LEDGER.has(name) && Object.keys(x).sort().join() !== Object.keys(y).sort().join()) return true;
    return Object.keys(x).some((k) => k in y && conflicts(x[k], y[k], k));
  }
  return a !== b;
}

/** Whether two answers contradict each other, rather than one just lacking optional fields. */
export function repliesConflict(a: RpcReply, b: RpcReply): boolean {
  if (a.kind !== "answer" || b.kind !== "answer") return true;
  if (a.isError || b.isError) return a.digest !== b.digest;
  return conflicts(a.compare, b.compare);
}

/** The digest of a successful reply, or null for errors and malformed replies. */
export function canonicalizeRpcResult(action: string, data: Record<string, unknown>): string | null {
  const reply = readRpcReply({ action }, data);
  return reply.kind === "answer" && !reply.isError ? reply.digest : null;
}
