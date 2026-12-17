import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  asStr, findByKey, isArr, isMap, parseYamlDocument, stringifyYaml,
  type YNode,
} from "./yamlLite";

// process.cwd() is web/ under every invocation this task specifies (`npm
// --prefix web run test`, and `cd web && npx vitest run ...`), so this is
// more robust here than resolving import.meta.url, which Vite's transform
// does not always leave as a plain file:// URL under Vitest.
const fixtureText = readFileSync(join(process.cwd(), "src/testdata/defaults-hap-ax3.yaml"), "utf8");

test("parses both the flow style Takeover.test.tsx's fixtures use and finds an item by its key", () => {
  const yamlText = `schemaVersion: 2
router: {profile: hap-ax3, identity: amberwall-router, timezone: Europe/London}
wifi:
  ssids:
    - {key: home, name: Amberwall, passphrase: abc, security: wpa2-wpa3, network: main, bands: ["2g","5g"]}
    - {key: guest, name: Amberwall Guest, passphrase: def, security: wpa2, network: guest, bands: ["2g","5g"]}
`;
  const doc = parseYamlDocument(yamlText);
  expect(doc.get("schemaVersion")).toBe(2);
  const wifi = doc.get("wifi");
  const ssids = isMap(wifi) ? wifi.get("ssids") : undefined;
  const home = findByKey(ssids, "home");
  expect(home && asStr(home.get("name"))).toBe("Amberwall");
  expect(home && isArr(home.get("bands")) && (home.get("bands") as YNode[])).toEqual(["2g", "5g"]);
});

test("a block mapping value containing its own colon-space is not mistaken for a nested key", () => {
  // R17: the "Known limits" comment used to (wrongly) call this out as a
  // limitation. It parses correctly because only the *first* ": " on a line
  // is ever treated as the key/value separator.
  const doc = parseYamlDocument("note: hello: world\nother: 1\n");
  expect(doc.get("note")).toBe("hello: world");
  expect(doc.get("other")).toBe(1);
});

test("a double-quoted flow value honours a backslash-quote and a backslash-backslash escape", () => {
  const value = 'say "hi" \\ ok'; // the real, unescaped value: say "hi" \ ok
  const yamlText = `a: {b: ${JSON.stringify(value)}, c: 2}`;
  const doc = parseYamlDocument(yamlText);
  const a = doc.get("a");
  expect(isMap(a) ? a.get("b") : undefined).toBe(value);
  expect(isMap(a) ? a.get("c") : undefined).toBe(2);
});

test("a single-quoted flow value honours a doubled '' as one embedded quote", () => {
  const yamlText = "a: {b: 'it''s ok', c: 2}";
  const doc = parseYamlDocument(yamlText);
  const a = doc.get("a");
  expect(isMap(a) ? a.get("b") : undefined).toBe("it's ok");
  expect(isMap(a) ? a.get("c") : undefined).toBe(2);
});

test("an unterminated flow mapping throws instead of spinning forever", () => {
  expect(() => parseYamlDocument("a: {b: 1")).toThrow();
});

test("an unterminated flow sequence throws instead of spinning forever", () => {
  expect(() => parseYamlDocument("a: [1, 2")).toThrow();
});

test("an unterminated double-quoted string throws instead of spinning forever", () => {
  expect(() => parseYamlDocument('a: {b: "unterminated}')).toThrow();
});

// R17/Important 5: a real intent.Defaults(...).YAML() dump (see
// web/src/testdata/defaults-hap-ax3.yaml's own header for exactly how it was
// generated), with the two generated passphrases replaced by fixed words so
// the fixture is deterministic. This is the shape the wizard actually
// receives in production — block style throughout, "- key: value" list
// items, quoted "off" security-service values, an empty ports: [] on the
// guest network, and nested radios/dns/vpn/security maps this screen never
// edits — not the compact flow-style fixture the other test above uses.
test("a real intent.Defaults(...).YAML() document round-trips: editing one SSID name leaves every other field exactly as it was", () => {
  const tree = parseYamlDocument(fixtureText);

  const wifi = tree.get("wifi");
  const ssids = isMap(wifi) ? wifi.get("ssids") : undefined;
  const home = findByKey(ssids, "home");
  if (!home) throw new Error("fixture missing the home SSID");
  home.set("name", "The Smiths");

  const out = stringifyYaml(tree) + "\n";
  const reparsed = parseYamlDocument(out);

  // The edited field changed...
  const wifi2 = reparsed.get("wifi");
  const ssids2 = isMap(wifi2) ? wifi2.get("ssids") : undefined;
  const home2 = findByKey(ssids2, "home");
  expect(home2 && asStr(home2.get("name"))).toBe("The Smiths");
  expect(home2 && asStr(home2.get("passphrase"))).toBe("correct-horse-battery-staple-01");

  // ...and everything this screen never touches survived untouched.
  expect(reparsed.get("schemaVersion")).toBe(3);

  // The country and the time zone are the household's to choose
  // (launch-safety spec T9), so Defaults leaves both empty, and an empty
  // string comes back an empty string, never a missing key or a null.
  const router = reparsed.get("router");
  expect(isMap(router) && router.get("timezone")).toBe("");
  const wan = reparsed.get("wan");
  expect(isMap(wan) && asStr(wan.get("type"))).toBe("dhcp");
  const ipv6 = isMap(wan) ? wan.get("ipv6") : undefined;
  // IPv6 starts off, with prefix delegation ticked for when it is turned on
  // (launch-safety spec T10). A missing map or key reads undefined, never false.
  expect(isMap(ipv6) ? ipv6.get("enabled") : undefined).toBe(false);
  expect(isMap(ipv6) && ipv6.get("prefixDelegation")).toBe(true);

  const networks = reparsed.get("networks");
  const main = findByKey(networks, "main");
  const guest = findByKey(networks, "guest");
  expect(main && main.get("vlan")).toBe(1);
  expect(guest && guest.get("vlan")).toBe(20);
  expect(main && isArr(main.get("ports")) && (main.get("ports") as YNode[]).length).toBe(4);
  expect(main && (main.get("ports") as YNode[])).toEqual(["ether2", "ether3", "ether4", "ether5"]);
  // The guest network's empty ports: [] — a flow-style empty array on the
  // same line as the key — must round-trip as an empty array, not vanish or
  // turn into null.
  expect(guest && isArr(guest.get("ports")) && (guest.get("ports") as YNode[]).length).toBe(0);
  expect(guest && asStr(guest.get("subnet"))).toBe("192.168.20.0/24");

  const radios = isMap(wifi2) ? wifi2.get("radios") : undefined;
  const band2g = isMap(radios) ? radios.get("2g") : undefined;
  const band5g = isMap(radios) ? radios.get("5g") : undefined;
  expect(isMap(band2g) && asStr(band2g.get("channelWidth"))).toBe("20/40mhz");
  expect(isMap(band5g) && asStr(band5g.get("channelWidth"))).toBe("20/40/80mhz");
  expect(isMap(band2g) && band2g.get("country")).toBe("");
  expect(isMap(band5g) && band5g.get("country")).toBe("");

  const guestSsid = findByKey(ssids2, "guest");
  expect(guestSsid && asStr(guestSsid.get("name"))).toBe("Amberwall Guest");
  expect(guestSsid && isArr(guestSsid.get("bands")) && (guestSsid.get("bands") as YNode[])).toEqual(["2g", "5g"]);
  expect(guestSsid && guestSsid.get("clientIsolation")).toBe(true);

  const dns = reparsed.get("dns");
  const upstream = isMap(dns) ? dns.get("upstream") : undefined;
  // Lookups start plain, to Quad9's two addresses, and name no provider
  // (launch-safety spec T10).
  expect(isMap(upstream) && asStr(upstream.get("mode"))).toBe("plain");
  expect(isMap(upstream) && upstream.get("servers")).toEqual(["9.9.9.9", "149.112.112.112"]);
  expect(isMap(upstream) ? upstream.has("provider") : undefined).toBe(false);
  expect(isMap(dns) && isArr(dns.get("adlists")) && (dns.get("adlists") as YNode[]).length).toBe(0);

  const protect = reparsed.get("protect");
  expect(isMap(protect) && protect.get("portScanDetection")).toBe(true);
  // D3: a new document ships with the three default threat feeds on, in
  // catalogue order. This fixture is a real intent.Defaults(...).YAML() dump,
  // so it is what the wizard actually receives.
  expect(isMap(protect) && isArr(protect.get("threatFeeds")) && (protect.get("threatFeeds") as YNode[]).length).toBe(3);

  const vpn = reparsed.get("vpn");
  const wireguard = isMap(vpn) ? vpn.get("wireguard") : undefined;
  expect(isMap(wireguard) && wireguard.get("listenPort")).toBe(13231);
  expect(isMap(wireguard) && asStr(wireguard.get("subnet"))).toBe("10.44.0.0/24");
  // privateKey: "" — an explicit empty double-quoted string, not null.
  expect(isMap(wireguard) && wireguard.get("privateKey")).toBe("");

  const security = reparsed.get("security");
  const services = isMap(security) ? security.get("services") : undefined;
  // The values go.yaml.in/yaml/v3 quotes ("off", read as a YAML 1.1 boolean if
  // it were bare) must survive as the *string* "off", never as false.
  expect(isMap(services) && services.get("www")).toBe("off");
  expect(isMap(services) && services.get("api")).toBe("off");
  expect(isMap(services) && services.get("ftp")).toBe("off");
  expect(isMap(services) && services.get("telnet")).toBe("off");
  expect(isMap(services) && services.get("apiSsl")).toBe("off");
  // ...and the values it leaves bare ("lan") survive as plain strings too.
  expect(isMap(services) && services.get("ssh")).toBe("lan");
  expect(isMap(services) && services.get("winbox")).toBe("lan");
  expect(isMap(services) && services.get("wwwSsl")).toBe("lan");
  expect(isMap(security) && security.get("managementFromWan")).toBe(false);
  expect(isMap(security) && asStr(security.get("neighborDiscovery"))).toBe("lan");
});
