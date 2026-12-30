# `nano-mesh` — Self-Sustaining `Nano402` GPU PoW & RPC Mesh

Decentralized, feeless **Nano JSON-RPC & GPU Proof-of-Work (`work_generate`) marketplace** powered by **`Nano402` (`x402` v2)** pay-per-call and prepaid session metering.

Because Nano has zero transaction fees, public RPC nodes hit `429` rate limits and public `work_generate` is mostly dead. `nano-mesh` lets anyone with a spare GPU or Nano node sell capacity for fractions of a cent per call—with **verify-before-pay** BLAKE2b-64 PoW validation and **multi-worker majority quorum** for consensus-critical RPC reads.

## Architecture

- **Router (`nano-mesh router`)**:
  - Exposes standard `POST /rpc` gated by `Nano402` (`402 Payment Required` / `PAYMENT-REQUIRED` `x402` v2 or prepaid `X-Nano402-Session`).
  - Strict public RPC allowlist (blocks `wallet_*`, `key_*`, `stop`, etc.).
  - **Verify-before-pay PoW:** Validates every returned nonce locally via official BLAKE2b-64 difficulty math before returning it or crediting the worker.
  - **Sybil-resistant RPC quorum:** Cross-checks `block_info`, `account_info`, and `account_balance` across distinct workers (by `payoutAddress`), penalizing dissenting outliers.
  - **Automatic feeless payouts:** Accumulates worker owed balances (default 90% share) and triggers serialized Nano sends once `minPayoutXno` is reached (holding ambiguous broadcasts pending to avoid double-pay).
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

## Development

```bash
npm run build
npm run typecheck
npm test
```

## License

MIT © 2026 TruckerMatt
