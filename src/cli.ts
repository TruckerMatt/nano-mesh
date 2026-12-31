import { existsSync } from "node:fs";
import { NanoRpcPayoutSigner } from "./payout";
import { parseDifficultyHex, POW_THRESHOLD_SEND, validateNanoWork } from "./pow";
import { managePayouts } from "./payout-admin";
import { createMeshRouter } from "./router";
import { type WorkerCapability } from "./types";
import { MeshWorkerAgent } from "./worker";

const VERSION = "0.1.0";
const DEFAULT_RPC_URL =
  "https://rainstorm.city/api,https://app.natrium.io/api,https://rpc.nano.to";

function printHelp(): void {
  console.log(`
nano-mesh v${VERSION} — Self-Sustaining Nano402 GPU PoW & RPC Mesh

SUBCOMMANDS:
  router                        Run the Nano402-monetized PoW & RPC mesh router
  worker                        Connect a GPU/CPU PoW or Nano node RPC worker
  payouts --state-file <path>   List payouts the router could not settle, or decide one (see below)
  validate-work --hash <h> --work <w> [--difficulty <d>]  Verify Nano PoW locally

ENV VARS (immediately scrubbed from process.env on startup):
  NANO_MESH_SESSION_SECRET      HMAC secret (min 16 chars) for router sessions/challenges
  NANO_MESH_PAYOUT_SEED         Optional 64/128-hex seed for automatic feeless worker payouts
  NANO_MESH_WORKER_TOKEN        Optional shared token for worker registration auth

ROUTER OPTIONS:
  --pay-to <nano_addr>          Receiving address (default: the payout account, if a payout seed is set)
  --verify-rpc <urls>           Comma-separated RPC URL(s) to verify client payments
  --verify-rpc-quorum <n>       RPC nodes that must confirm a payment or payout (default: 2, or 1 with one URL)
  --work-price <xno>            Price per work_generate call (default: 0.00005)
  --rpc-price <xno>             Price per RPC call (default: 0.00001)
  --worker-share-bps <0..10000> Worker revenue share in bps (default: 9000 = 90%)
  --min-payout <xno>            Auto-payout threshold per worker (default: 0.001)
  --quorum <1..5>               Consensus quorum for critical reads (default: 2)
  --strict-quorum <on|off>      Refuse critical calls without a full quorum (default: on)
  --trusted-proxy <ip,cidr>     Reverse proxies whose X-Forwarded-For is believed (default: none)
  --rpc-rate <n>                Paid calls per session and per IP in 10 seconds (default: 200)
  --free                        Disable Nano402 payment checks (local dev only)
  --dev-pow                     Use local dev PoW for payouts (nano-devnet)
  --state-file <path>           Atomic 0600 JSON ledger file
  --host <addr>                 Bind host (default: 127.0.0.1)
  --port <n>                    Bind port (default: 4060)
  --cors <origin>               Explicit CORS origin

WORKER OPTIONS:
  --router <ws://...>           Router WebSocket URL (e.g. ws://127.0.0.1:4060/ws/worker)
  --payout <nano_addr>          Your Nano address for feeless payouts
  --caps <work,rpc>             Capabilities (default: work)
  --work-url <url>              Local GPU nano-work-server URL
  --cpu-work                    Enable CPU fallback PoW (dev/light thresholds)
  --node-rpc <url>              Local Nano node RPC URL (for rpc capability)
  --concurrency <n>             Max concurrent jobs (default: 4)

PAYOUTS OPTIONS (stop the router first; nothing changes without --confirm):
  --worker <addr> --mark paid   The open payout to this worker is on the ledger
  --worker <addr> --mark unpaid Owe it again. PAYS TWICE if it is on the ledger after all
  --forget-last-block           Take the nodes' word for the payout account's last block. Only when
                                the router keeps reporting that their chain lacks its last block
  --confirm                     Make the change

  -v, --version                 Show version
  -h, --help                    Show this help
`);
}

function parseFlag(argv: string[], i: number): { key: string; val: string; nextIdx: number } {
  const raw = argv[i];
  const eq = raw.indexOf("=");
  if (eq >= 0) {
    const key = raw.slice(0, eq);
    const val = raw.slice(eq + 1);
    if (!val) throw new Error(`Missing value for ${key}`);
    return { key, val, nextIdx: i };
  }
  const val = argv[i + 1];
  if (val === undefined || val === "" || val.startsWith("--")) {
    throw new Error(`Missing value for ${raw}`);
  }
  return { key: raw, val, nextIdx: i + 1 };
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

async function main() {
  const sessionSecret = process.env.NANO_MESH_SESSION_SECRET;
  const payoutSeed = process.env.NANO_MESH_PAYOUT_SEED;
  const workerToken = process.env.NANO_MESH_WORKER_TOKEN;
  delete process.env.NANO_MESH_SESSION_SECRET;
  delete process.env.NANO_MESH_PAYOUT_SEED;
  delete process.env.NANO_MESH_WORKER_TOKEN;

  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help") {
    printHelp();
    return;
  }
  if (argv[0] === "-v" || argv[0] === "--version") {
    console.log(VERSION);
    return;
  }

  const cmd = argv[0];
  let payTo: string | undefined;
  let verifyRpcUrl = DEFAULT_RPC_URL;
  let workPriceXno = "0.00005";
  let rpcPriceXno = "0.00001";
  let workerShareBps = 9000;
  let minPayoutXno = "0.001";
  let rpcQuorum = 2;
  let strictQuorum = true;
  let trustedProxies: string[] = [];
  let verifyRpcQuorum: number | undefined;
  let rpcRateMax: number | undefined;
  let freeMode = false;
  let devPow = false;
  let stateFile: string | undefined;
  let host = "127.0.0.1";
  let port = 4060;
  let corsOrigin: string | undefined;

  let routerUrl: string | undefined;
  let payoutAddress: string | undefined;
  let caps: WorkerCapability[] = ["work"];
  let workUrl: string | undefined;
  let cpuWorkFallback = false;
  let nodeRpcUrl: string | undefined;
  let maxConcurrency = 4;

  let worker: string | undefined;
  let mark: "paid" | "unpaid" | undefined;
  let forgetLastBlock = false;
  let confirm = false;

  let hash: string | undefined;
  let work: string | undefined;
  let difficulty: string | undefined;

  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return;
    }
    if (arg === "--free") {
      freeMode = true;
      continue;
    }
    if (arg === "--forget-last-block") {
      forgetLastBlock = true;
      continue;
    }
    if (arg === "--confirm") {
      confirm = true;
      continue;
    }
    if (arg === "--dev-pow") {
      devPow = true;
      continue;
    }
    if (arg === "--cpu-work") {
      cpuWorkFallback = true;
      continue;
    }
    const { key, val, nextIdx } = parseFlag(argv, i);
    i = nextIdx;
    switch (key) {
      case "--pay-to":
        payTo = val;
        break;
      case "--verify-rpc":
        verifyRpcUrl = val;
        break;
      case "--work-price":
        workPriceXno = val;
        break;
      case "--rpc-price":
        rpcPriceXno = val;
        break;
      case "--worker-share-bps":
        if (!/^\d+$/.test(val) || Number(val) > 10_000) throw new Error("--worker-share-bps must be 0..10000");
        workerShareBps = Number(val);
        break;
      case "--min-payout":
        minPayoutXno = val;
        break;
      case "--quorum":
        if (!/^\d+$/.test(val) || Number(val) < 1 || Number(val) > 5) throw new Error("--quorum must be 1..5");
        rpcQuorum = Number(val);
        break;
      case "--strict-quorum":
        if (val !== "on" && val !== "off") throw new Error("--strict-quorum must be 'on' or 'off'");
        strictQuorum = val === "on";
        break;
      case "--trusted-proxy":
        trustedProxies = val.split(",").map((s) => s.trim()).filter(Boolean);
        break;
      case "--verify-rpc-quorum":
        if (!/^[1-9]\d?$/.test(val)) throw new Error("--verify-rpc-quorum must be a positive number");
        verifyRpcQuorum = Number(val);
        break;
      case "--rpc-rate":
        if (!/^[1-9]\d{0,6}$/.test(val)) throw new Error("--rpc-rate must be a positive number");
        rpcRateMax = Number(val);
        break;
      case "--state-file":
        stateFile = val;
        break;
      case "--host":
        host = val;
        break;
      case "--port":
        if (!/^\d+$/.test(val) || Number(val) > 65535) throw new Error("--port must be 0..65535");
        port = Number(val);
        break;
      case "--cors":
        if (val === "*") {
          corsOrigin = "*";
        } else {
          const parsed = new URL(val);
          if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
            throw new Error("--cors must use http:// or https://");
          }
          if (parsed.username || parsed.password || parsed.search || parsed.hash || (parsed.pathname !== "/" && parsed.pathname !== "")) {
            throw new Error("--cors must be an exact origin");
          }
          corsOrigin = parsed.origin;
        }
        break;
      case "--router":
        routerUrl = val;
        break;
      case "--payout":
        payoutAddress = val;
        break;
      case "--caps": {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0 || !list.every((c) => c === "work" || c === "rpc")) {
          throw new Error("--caps must be a comma-separated list of 'work' and/or 'rpc'");
        }
        caps = list as WorkerCapability[];
        break;
      }
      case "--work-url":
        workUrl = val;
        break;
      case "--node-rpc":
        nodeRpcUrl = val;
        break;
      case "--concurrency":
        if (!/^\d+$/.test(val) || Number(val) < 1 || Number(val) > 32) {
          throw new Error("--concurrency must be 1..32");
        }
        maxConcurrency = Number(val);
        break;
      case "--worker":
        worker = val;
        break;
      case "--mark":
        if (val !== "paid" && val !== "unpaid") throw new Error("--mark must be 'paid' or 'unpaid'");
        mark = val;
        break;
      case "--hash":
        hash = val;
        break;
      case "--work":
        work = val;
        break;
      case "--difficulty":
        difficulty = val;
        break;
      default:
        throw new Error(`Unknown option: ${key}`);
    }
  }

  if (cmd === "validate-work") {
    if (!hash || !work) throw new Error("--hash and --work are required");
    const threshold = difficulty ? parseDifficultyHex(difficulty) : POW_THRESHOLD_SEND;
    console.log(JSON.stringify(validateNanoWork(hash, work, threshold), (_, v) => (typeof v === "bigint" ? v.toString() : v), 2));
    return;
  }

  if (cmd === "payouts") {
    if (!stateFile) throw new Error("--state-file is required for 'payouts'");
    if (!existsSync(stateFile)) throw new Error(`No state file at ${stateFile}`);
    for (const line of managePayouts({ stateFile, worker, mark, forgetLastBlock, confirm })) console.log(line);
    return;
  }

  if (cmd === "router") {
    if (!sessionSecret) throw new Error("Missing NANO_MESH_SESSION_SECRET environment variable");
    if (freeMode && !isLoopbackHost(host)) {
      throw new Error("--free mode is restricted to loopback hosts (127.0.0.1 / ::1 / localhost)");
    }
    if (corsOrigin === "*") {
      console.warn('[nano-mesh router] Warning: --cors "*" allows any origin to call the router.');
    }
    const payoutSigner = payoutSeed
      ? new NanoRpcPayoutSigner({ seed: payoutSeed, rpcUrl: verifyRpcUrl, rpcQuorum: verifyRpcQuorum, devPow })
      : undefined;
    payTo ??= payoutSigner?.address;
    if (!payTo) throw new Error("--pay-to <nano_addr> is required for 'router' without a payout seed");
    if (payoutSigner && payTo.replace(/^xrb_/, "nano_") !== payoutSigner.address) {
      console.warn(
        `[nano-mesh router] Warning: clients pay ${payTo}, but workers are paid from ${payoutSigner.address}. Move funds there yourself, or leave out --pay-to.`
      );
    }
    const router = await createMeshRouter({
      payTo,
      sessionSecret,
      verifyRpcUrl,
      payoutSigner,
      workerAuthToken: workerToken,
      workPriceXno,
      rpcPriceXno,
      workerShareBps,
      minPayoutXno,
      rpcQuorum,
      strictQuorum,
      trustedProxies,
      verifyRpcQuorum,
      rpcRateMax,
      freeMode,
      stateFile,
      host,
      port,
      corsOrigin,
      onLedgerLost: () => process.exit(1),
    });
    console.log(`[nano-mesh router] HTTP: ${router.url}`);
    console.log(`[nano-mesh router] Worker WS: ${router.wsUrl}`);
    if (!isLoopbackHost(host)) {
      console.warn(`[nano-mesh router] Warning: bound to non-loopback host "${host}" over HTTP/ws:// — terminate TLS in a reverse proxy.`);
    }
    let closing = false;
    const shutdown = async () => {
      if (closing) return;
      closing = true;
      let exitCode = 0;
      try {
        await router.close();
      } catch (err) {
        console.error(`[nano-mesh] Shutdown error: ${err instanceof Error ? err.message : String(err)}`);
        exitCode = 1;
      } finally {
        process.exit(exitCode);
      }
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }

  if (cmd === "worker") {
    if (!routerUrl || !payoutAddress) throw new Error("--router and --payout are required for 'worker'");
    try {
      const parsed = new URL(routerUrl);
      if (parsed.protocol === "ws:" && !isLoopbackHost(parsed.hostname)) {
        console.warn(`[nano-mesh worker] Warning: connecting to "${parsed.hostname}" over plaintext ws:// — use wss:// in production.`);
      }
    } catch {
      // Validated by MeshWorkerAgent
    }
    const agent = new MeshWorkerAgent({
      routerUrl,
      payoutAddress,
      capabilities: caps,
      workUrl,
      cpuWorkFallback,
      nodeRpcUrl,
      authToken: workerToken,
      maxConcurrency,
    });
    agent.start();
    console.log(`[nano-mesh worker] Starting worker (${caps.join(",")}) -> payout ${agent.payoutAddress}`);
    let closing = false;
    const shutdown = () => {
      if (closing) return;
      closing = true;
      agent.close();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  throw new Error(`Unknown subcommand: ${cmd}`);
}

main().catch((err) => {
  console.error(`[nano-mesh] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
