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
 * Consensus-critical read actions where the router cross-checks multiple independent workers.
 */
export const QUORUM_RPC_ACTIONS = new Set<string>([
  "block_info",
  "blocks_info",
  "account_info",
  "account_balance",
  "accounts_balances",
]);

export function isAllowedRpcAction(action: unknown): action is string {
  return typeof action === "string" && ALLOWED_RPC_ACTIONS.has(action);
}

function parseBlockContents(raw: unknown): Record<string, unknown> | null {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  if (typeof raw === "string") {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  }
  return null;
}

function canonicalizeBlockInfo(data: Record<string, unknown>): Record<string, unknown> | null {
  if (data.error !== undefined && data.error !== null) return null;
  const contents = parseBlockContents(data.contents);
  if (
    !contents ||
    contents.type !== "state" ||
    typeof contents.account !== "string" ||
    typeof contents.signature !== "string" ||
    typeof contents.link !== "string"
  ) {
    return null;
  }
  return {
    block_account: data.block_account ?? null,
    amount: data.amount ?? null,
    balance: data.balance ?? null,
    confirmed: String(data.confirmed ?? ""),
    subtype: data.subtype ?? null,
    type: contents.type,
    account: contents.account,
    previous: typeof contents.previous === "string" ? contents.previous.toUpperCase() : null,
    representative: contents.representative ?? null,
    contents_balance: contents.balance ?? null,
    link: contents.link.toUpperCase(),
    link_as_account: contents.link_as_account ?? null,
    work: typeof contents.work === "string" ? contents.work.toLowerCase() : null,
    signature: contents.signature.toUpperCase(),
  };
}

/**
 * Returns null if the RPC response is an error or missing consensus-critical fields
 * so error/empty payloads can NEVER win a majority quorum or earn worker payouts.
 */
export function canonicalizeRpcResult(action: string, data: Record<string, unknown>): string | null {
  if (data.error !== undefined && data.error !== null) {
    return null;
  }
  if (action === "account_balance") {
    if (typeof data.balance !== "string") return null;
    return JSON.stringify({
      balance: data.balance,
      receivable: data.receivable ?? data.pending ?? null,
    });
  }
  if (action === "account_info") {
    if (typeof data.frontier !== "string" || typeof data.balance !== "string") return null;
    return JSON.stringify({
      frontier: data.frontier.toUpperCase(),
      open_block: typeof data.open_block === "string" ? data.open_block.toUpperCase() : null,
      balance: data.balance,
      receivable: data.receivable ?? data.pending ?? null,
      representative: data.representative ?? null,
      representative_block:
        typeof data.representative_block === "string" ? data.representative_block.toUpperCase() : null,
      confirmation_height: data.confirmation_height ?? null,
      confirmation_height_frontier:
        typeof data.confirmation_height_frontier === "string"
          ? data.confirmation_height_frontier.toUpperCase()
          : null,
      block_count: data.block_count ?? null,
      weight: data.weight ?? null,
    });
  }
  if (action === "block_info") {
    const canon = canonicalizeBlockInfo(data);
    return canon ? JSON.stringify(canon) : null;
  }
  if (action === "blocks_info") {
    const obj = data.blocks;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
    const entries = Object.entries(obj as Record<string, unknown>).sort((a, b) =>
      a[0].toUpperCase().localeCompare(b[0].toUpperCase())
    );
    if (entries.length === 0) return null;
    const normalized: Array<[string, Record<string, unknown>]> = [];
    for (const [k, v] of entries) {
      if (!v || typeof v !== "object" || Array.isArray(v)) return null;
      const canon = canonicalizeBlockInfo(v as Record<string, unknown>);
      if (!canon) return null;
      normalized.push([k.toUpperCase(), canon]);
    }
    return JSON.stringify(normalized);
  }
  if (action === "accounts_balances") {
    const obj = data.balances;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
    const entries = Object.entries(obj as Record<string, unknown>).sort((a, b) =>
      a[0].localeCompare(b[0])
    );
    if (entries.length === 0) return null;
    const normalized: Array<[string, Record<string, unknown>]> = [];
    for (const [k, v] of entries) {
      if (!v || typeof v !== "object" || Array.isArray(v)) return null;
      const rec = v as Record<string, unknown>;
      if (rec.error !== undefined && rec.error !== null) return null;
      if (typeof rec.balance !== "string") return null;
      normalized.push([k, { balance: rec.balance, receivable: rec.receivable ?? rec.pending ?? null }]);
    }
    return JSON.stringify(normalized);
  }
  return JSON.stringify(data);
}
