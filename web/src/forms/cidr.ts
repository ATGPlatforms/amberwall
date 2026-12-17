// A four-function IPv4 helper, just enough for NetworkForm to repeat
// intent.Validate's own subnet rules at the field instead of after a round
// trip to the server (the server stays authoritative — this only saves a
// household member from typing a whole subnet, saving, and being told no).
// Deliberately not a dependency: web/package.json declares three runtime
// packages, and none of the ip/cidr packages on npm is worth a fourth for
// twenty lines of arithmetic.
//
// IPv4 only, on purpose. Every address these forms edit — a network's
// subnet, its gateway, its DHCP range — is IPv4 in intent's own schema
// (internal/intent/doc.go); the IPv6 the WAN form offers is a pair of
// on/off switches with no address to check.

// parseAddress returns the address as an unsigned 32-bit number, or null if
// it is not a dotted-quad IPv4 address. Leading zeros are refused rather
// than guessed at: "010" is 8 to inet_aton and 10 to a person, and RouterOS
// would not accept it either.
export function parseAddress(s: string): number | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    if (p.length > 1 && p[0] === "0") return null;
    const b = parseInt(p, 10);
    if (b > 255) return null;
    n = n * 256 + b;
  }
  return n;
}

// parseSubnet returns the *masked* network and its prefix length, matching
// netip.Prefix.Masked() on the server: 192.168.88.7/24 and 192.168.88.0/24
// describe the same network, and the validator compares against the masked
// form of both.
export function parseSubnet(s: string): { network: number; bits: number } | null {
  const slash = s.indexOf("/");
  if (slash < 0) return null;
  const addr = parseAddress(s.slice(0, slash));
  const bitsText = s.slice(slash + 1);
  // Same rule as the octets: no leading zeros, so /08 is refused rather than
  // read as /8.
  if (addr === null || !/^(0|[1-9]\d?)$/.test(bitsText)) return null;
  const bits = parseInt(bitsText, 10);
  if (bits > 32) return null;
  // >>> 0 keeps the mask unsigned; a 0-bit prefix has no mask at all
  // (1 << 32 is 1 in JavaScript's 32-bit shift, not 0).
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { network: (addr & mask) >>> 0, bits };
}

// inSubnet answers intent.Validate's "%s is not inside %s" question. An
// address or subnet that does not parse is never "inside" anything — the
// caller reports the unparseable value itself, so a false here never hides
// a problem.
export function inSubnet(addr: string, subnet: string): boolean {
  const a = parseAddress(addr);
  const p = parseSubnet(subnet);
  if (a === null || p === null) return false;
  const mask = p.bits === 0 ? 0 : (0xffffffff << (32 - p.bits)) >>> 0;
  return ((a & mask) >>> 0) === p.network;
}

// isEndOf answers the server's reserved-address question
// (internal/intent's address.go): is addr the first or the last address of
// subnet, which nothing on a network can use? Decided on the masked network,
// as inSubnet is. An address or subnet that does not parse is neither.
export function isEndOf(addr: string, subnet: string): boolean {
  const p = parseSubnet(subnet);
  if (p === null) return false;
  const a = parseAddress(addr);
  const last = p.network + 2 ** (32 - p.bits) - 1;
  return a === p.network || a === last;
}

// isBefore compares two addresses as numbers, never as text: "192.168.88.9"
// sorts after "192.168.88.10" as a string and before it as an address.
export function isBefore(a: string, b: string): boolean {
  const x = parseAddress(a);
  const y = parseAddress(b);
  if (x === null || y === null) return false;
  return x < y;
}

// inRange is the DHCP range's own containment test (inclusive at both ends),
// used for intent.Validate's "gateway must be outside the DHCP range".
export function inRange(addr: string, start: string, end: string): boolean {
  const a = parseAddress(addr);
  const s = parseAddress(start);
  const e = parseAddress(end);
  if (a === null || s === null || e === null) return false;
  return a >= s && a <= e;
}
