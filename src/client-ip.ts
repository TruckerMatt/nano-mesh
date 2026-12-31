import type { IncomingMessage } from "node:http";
import { BlockList, isIP } from "node:net";

function plainIp(raw: string): string {
  const ip = raw.trim().replace(/^\[(.*)\](?::\d+)?$/, "$1").replace(/%.*$/, "").toLowerCase();
  return /^::ffff:\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip.slice(7) : ip;
}

/** An IPv6 customer usually holds a whole /64, so that is what counts as one source. */
function sourceKey(ip: string): string {
  if (isIP(ip) !== 6 || ip === "::1") return ip;
  const [head, tail = ""] = ip.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = ip.includes("::")
    ? [...left, ...Array<string>(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
    : left;
  return `${groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":")}::/64`;
}

/**
 * Returns a function that names the source of a request. X-Forwarded-For counts only when the
 * connection comes from one of `trustedProxies`, and only up to the last untrusted hop:
 * everything left of that was written by the client itself.
 */
export function clientIpReader(trustedProxies: string[] = []): (req: IncomingMessage) => string {
  const trusted = new BlockList();
  for (const entry of trustedProxies) {
    const [ip, bits, extra] = entry.trim().split("/");
    const addr = plainIp(ip);
    const version = isIP(addr);
    const max = version === 6 ? 128 : 32;
    const prefix = bits === undefined ? max : /^\d+$/.test(bits) ? Number(bits) : NaN;
    if (!version || extra !== undefined || !(prefix >= 0 && prefix <= max)) {
      throw new Error(`Invalid trusted proxy "${entry}": use an IP address or CIDR range`);
    }
    trusted.addSubnet(addr, prefix, version === 6 ? "ipv6" : "ipv4");
  }
  const isTrusted = (ip: string) => trusted.check(ip, isIP(ip) === 6 ? "ipv6" : "ipv4");

  return (req) => {
    let ip = plainIp(req.socket.remoteAddress ?? "");
    if (!isIP(ip)) return "unknown";
    const header = req.headers["x-forwarded-for"];
    const hops = (Array.isArray(header) ? header.join(",") : header ?? "").split(",").map(plainIp);
    while (isTrusted(ip) && hops.length > 0) {
      const next = hops.pop()!;
      if (!isIP(next)) break;
      ip = next;
    }
    return sourceKey(ip);
  };
}
