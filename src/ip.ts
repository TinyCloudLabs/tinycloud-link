/**
 * Pure TypeScript private IPv4/IPv6 classification (zero Node builtins).
 * Validates RFC 1918, RFC 6598 (100.64.0.0/10), loopback, link-local,
 * RFC 4193 ULA (fc00::/7), fe80::/10, and IPv4-embedded IPv6 forms
 * (::ffff:, NAT64 64:ff9b::/96, 6to4 2002::/16).
 */
export function isPrivateAddress(address: string): boolean {
  if (typeof address !== "string" || address.length === 0) return false;
  if (address.includes(":")) return isPrivateIPv6(address);
  return parseIPv4(address) !== null && isPrivateIPv4(address);
}

function parseIPv4(address: string): number[] | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

function isPrivateIPv4(address: string): boolean {
  const octets = parseIPv4(address);
  if (!octets) return false;
  const [a, b] = octets;
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (RFC 6598)
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  return false;
}

function isPrivateIPv6(address: string): boolean {
  const groups = expandIPv6(address);
  if (!groups) return false;

  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true; // ::1 loopback
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    return isPrivateIPv4(embeddedIPv4(groups[6], groups[7]));
  }
  if (
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups.slice(2, 6).every((g) => g === 0)
  ) {
    return isPrivateIPv4(embeddedIPv4(groups[6], groups[7]));
  }
  if (groups[0] === 0x2002) {
    return isPrivateIPv4(embeddedIPv4(groups[1], groups[2]));
  }
  if ((groups[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((groups[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 RFC 4193 ULA
  return false;
}

function expandIPv6(address: string): number[] | null {
  if (/[^0-9a-fA-F:.]/.test(address)) return null;
  let addr = address.toLowerCase();

  const v4Match = addr.match(/^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4Match) {
    const octets = parseIPv4(v4Match[2]);
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${v4Match[1]}${hi}:${lo}`;
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 0 : head.length !== 8) return null;
  const parts = halves.length === 2 ? [...head, ...Array<string>(missing).fill("0"), ...tail] : head;

  const groups: number[] = [];
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    groups.push(Number.parseInt(part, 16));
  }
  return groups.length === 8 ? groups : null;
}

function embeddedIPv4(hi: number, lo: number): string {
  return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
}
