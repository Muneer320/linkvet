import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";

import { errorMessage } from "./errors.js";

const blocked = new BlockList();
blocked.addSubnet("0.0.0.0", 8, "ipv4");
blocked.addSubnet("10.0.0.0", 8, "ipv4");
blocked.addSubnet("100.64.0.0", 10, "ipv4");
blocked.addSubnet("127.0.0.0", 8, "ipv4");
blocked.addSubnet("169.254.0.0", 16, "ipv4");
blocked.addSubnet("172.16.0.0", 12, "ipv4");
blocked.addSubnet("192.0.0.0", 24, "ipv4");
blocked.addSubnet("192.0.2.0", 24, "ipv4");
blocked.addSubnet("192.168.0.0", 16, "ipv4");
blocked.addSubnet("198.18.0.0", 15, "ipv4");
blocked.addSubnet("198.51.100.0", 24, "ipv4");
blocked.addSubnet("203.0.113.0", 24, "ipv4");
blocked.addSubnet("224.0.0.0", 4, "ipv4");
blocked.addAddress("::", "ipv6");
blocked.addAddress("::1", "ipv6");
blocked.addSubnet("fc00::", 7, "ipv6");
blocked.addSubnet("fe80::", 10, "ipv6");

export function isPrivateAddress(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower.startsWith("::ffff:")) return isPrivateAddress(lower.slice("::ffff:".length));
  const family = isIP(ip);
  if (family === 4) return blocked.check(ip, "ipv4");
  if (family === 6) return blocked.check(ip, "ipv6");
  return true;
}

export async function defaultResolveHost(hostname: string): Promise<string[]> {
  const host = hostname.replace(/^\[|\]$/g, "");
  if (isIP(host)) return [host];
  const records = await lookup(host, { all: true, verbatim: true });
  return records.map((record) => record.address);
}

export type HostStatus =
  | { ok: true; addresses: string[] }
  | { ok: false; reason: string; privateHost: boolean };

export async function publicHostStatus(
  hostname: string,
  resolveHost: (hostname: string) => Promise<string[]>,
): Promise<HostStatus> {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host) return { ok: false, reason: "URL has no host", privateHost: true };
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host === "metadata.google.internal" ||
    host === "metadata.internal"
  ) {
    return { ok: false, reason: `${host} is not a public host`, privateHost: true };
  }
  let addresses: string[];
  try {
    addresses = await resolveHost(host);
  } catch (err) {
    return { ok: false, reason: `Could not resolve ${host}: ${errorMessage(err)}`, privateHost: false };
  }
  if (addresses.length === 0) return { ok: false, reason: `No addresses for ${host}`, privateHost: false };
  const bad = addresses.filter((address) => isPrivateAddress(address));
  if (bad.length > 0) {
    return {
      ok: false,
      reason: `${host} resolves to a non-public address (${bad.join(", ")})`,
      privateHost: true,
    };
  }
  return { ok: true, addresses };
}
