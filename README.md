# `nano-mesh` — Self-Sustaining `Nano402` GPU PoW & RPC Mesh

Decentralized, feeless **Nano JSON-RPC & GPU Proof-of-Work (`work_generate`) marketplace** powered by **`Nano402` (`x402` v2)** pay-per-call and prepaid session metering.

Because Nano has zero transaction fees, public RPC nodes hit `429` rate limits and public `work_generate` is mostly dead. `nano-mesh` lets anyone with a spare GPU or Nano node sell capacity for fractions of a cent per call—with **verify-before-pay** BLAKE2b-64 PoW validation and **multi-worker majority quorum** for consensus-critical RPC reads.

## Architecture

- **Router (`nano-mesh router`)**:
  - Exposes standard `POST /rpc` gated by `Nano402` (`402 Payment Required` / `PAYMENT-REQUIRED` `x402` v2 or prepaid `X-Nano402-Session`).
  - Strict public RPC allowlist (blocks `wallet_*`, `key_*`, `stop`, etc.).
  - **Verify-before-pay PoW:** Validates every returned nonce locally via official BLAKE2b-64 difficulty math before returning it or crediting the worker.
  - **RPC quorum:** Every call about accounts or blocks goes to several workers with distinct addresses and IPs, and is answered as soon as `--quorum` of them agree ("Account not found" included). The reply holds only the fields they agreed on. See [Trust limits](#trust-limits).
  - **Automatic feeless payouts:** Accumulates worker owed balances (default 90% share) and sends them once `--min-payout` is reached. Each signed block is saved before it is broadcast.
  - **Self-sustaining:** When clients pay the payout account itself (the default when a payout seed is set), the router receives those payments and pays workers from them.
- **Worker Agent (`nano-mesh worker`)**:
  - Connects over `ws://`/`wss://` (`/ws/worker`), registers payout address and capabilities (`work`, `rpc`), and bridges local GPU `nano-work-server` / CPU fallback / local Nano node RPC.

## Quickstart

```bash
npm install
npm run build

# 1. Start a local mesh router (use wss:// + TLS reverse proxy in production)
NANO_MESH_SESSION_SECRET="replace-with-32-byte-random-secret" \
node dist/cli.js router \
  --pay-to nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d \
  --state-file ./mesh.mesh-state.json \
  --port 4060

# 2. Connect a worker contributing GPU PoW and/or node RPC
node dist/cli.js worker \
  --router ws://127.0.0.1:4060/ws/worker \
  --payout nano_... \
  --caps work,rpc \
  --work-url http://127.0.0.1:7000 \
  --node-rpc http://127.0.0.1:7076
```

## Running a router

**Behind a reverse proxy.** Pass `--trusted-proxy <ip or cidr,...>`, or all workers and clients share the proxy's IP: no quorum, one rate limit, and one ban for everybody. `X-Forwarded-For` is believed only on connections from those addresses. While the router listens on loopback, the proxy must send `Host: localhost`.

**Quorum.** With `--strict-quorum on` (the default), a call that needs a quorum gets a refunded `503` while too few distinct workers are online. With `off`, one worker answers and the reply carries `X-Nano-Mesh-Quorum-Verified: false`. `version` and `block_count` differ between honest nodes, so they always come from one worker. `work_validate` is answered by the router itself.

**Requests.** Only documented parameters are forwarded. Limits: `account_history` 500 entries, `receivable` 1000, lists of accounts or hashes 100. Node-local times (`local_timestamp`, `modified_timestamp`) are left out of quorum replies. If workers disagree about `process`, the block may still have been broadcast: look up its hash before you create another one.

**Paying.** The amount in every `402` and top-up intent is unique; send exactly `amountRaw`.

- `/api/sessions/topup/verify` and direct proofs accept a payment up to 30 days after the challenge expired, and may be repeated when a reply was lost.
- If you sent another amount than an intent or challenge asked for, repeat the call with the same token. The `402` contains a `claimMessage`: sign it with the sending account's key (`tools.sign` in `nanocurrency-web`) and send the result as `senderSignature` (top-up) or in the `X-Nano402-Sender-Signature` header (direct proof).
- Such a signature is refused for payments made before the token was issued, or when fewer than two `--verify-rpc` nodes know when the payment was made. With a single URL it therefore never works. Payments that cannot be claimed have to be refunded by the operator.
- A payment is credited once. Its hash is kept for good (about 70 bytes each).
- `POST /api/sessions/rotate` with `X-Nano402-Session` returns a new token and revokes all older ones. A session unused for 365 days no longer accepts its token.

**Client payments** count once `--verify-rpc-quorum` nodes (default 2) confirm them. The amount comes from the blocks themselves, not from what a node reports.

**Payouts.** The next payout is built only on a block that `--verify-rpc-quorum` nodes confirm as the payout account's last one, that the account itself signed (or that is a genuine epoch upgrade), and that follows the router's own last block. A payout counts as paid once that many nodes confirm it. While its outcome is unknown, the identical block is sent again every 30 seconds and later payouts wait. An amount becomes owed again only when another confirmed block took its place or a quorum refused it, and the new block then shuts the old one out. Use the payout account for nothing else while the router runs.

Two equal payouts to one worker that are signed on the same previous block are the same block and move money once. The ledger therefore keeps the hash of every payout it counted as paid. If a newly signed block turns out to exist already, because the nodes lag behind, it is not sent: the amount stays owed and is tried again on the next pass.

Incoming payments to the payout account are received ten at a time, if they are worth at least the cheapest call (and 0.000001 XNO).

**Stuck payouts.** `nano-mesh payouts --state-file <path>` lists open payouts. Stop the router first. In three cases only you can decide:

- *A payout left open by 0.1.0 "may be" a certain block.* An equal payout was made within five minutes before it, or the nodes disagree about its date. Compare the account's history with what you know, then use `--worker <addr> --mark paid` or `--mark unpaid`.
- *A custom `payoutSigner` that only implements `send` threw an `AmbiguousBroadcastError`.* Same.
- *"The nodes' chain does not contain our last block" for hours.* If several block explorers agree with the nodes, use `--forget-last-block`.

**`--mark unpaid` pays the worker twice if the first payout is on the ledger after all.** Without `--confirm`, the command only prints what it would do.

**State file.** Changes are appended to `<state-file>.journal` and folded into the state file now and then, and on a clean shutdown. Back up both. A `.lock` file keeps a second router off the same ledger. A router that finds its lock taken over (after its host was suspended, for example) writes nothing more and stops. Files are created with mode `0600`, which Windows ignores.

## Trust limits

- **Anyone can register as a worker, so someone with enough addresses and IPs can still forge answers.** Workers are picked at random, new addresses cannot outvote those with 20 or more proven jobs (valid PoW, or answers a quorum agreed on), and state blocks must match their hash. But an attacker can do honest work first, and a mesh without established workers has nothing to compare against. Balances, `confirmed` flags, histories and blocks from before state blocks rest on the workers' word alone. For real value, set `NANO_MESH_WORKER_TOKEN` so only workers you know can join, raise `--quorum`, or check against your own node.
- With one `--verify-rpc` URL, that node alone decides whether a client has paid.
- With three URLs, one lying or dead node can neither fake, hide, stop nor repeat a payment. The exception is a claim by signature: a node that reports a false early date gets it refused. Two that lie together can. With two URLs, one dead node stops claims and payouts until it is back.
- Nodes report themselves when they first saw a block. A node that was set up again later reports a later time.
- The payout account's last block must be a state block, or an epoch upgrade of one. If its history ends in an older block type, send any amount from it first.
- A `503` for a quorum call can be caused by one established worker that is the only one online.
- Only workers whose agreeing answer arrives before the quorum is reached share the fee of a quorum call. A slower correct answer keeps its reputation but earns nothing.
- PoW for payouts comes from the `--verify-rpc` nodes unless `--dev-pow` is set.

## Upgrading from 0.1.0

- Existing state files load. Payouts left pending are looked up on the ledger, over several rounds if the account has a long history, and then settled or paid. They hold up nobody else. Before going back to 0.1.0, stop the router cleanly.
- If a payout was left pending, put an RPC node that responds first in `--verify-rpc`. The search asks nodes in order, so a first node that hangs can delay receiving funds into the payout account for hours.
- Workers start again as newcomers, because 0.1.0 did not record which jobs were proven.
- Strict quorum is now on. A mesh with a single RPC worker needs `--strict-quorum off` or `--quorum 1`.
- `verifyPreviousBalance` is ignored: amounts are always checked against the ledger.
- Clients must send the exact `amountRaw` of the `402`, not the list price.

## Development

```bash
npm run build
npm run typecheck
npm test
```

## License

MIT © 2026 TruckerMatt
