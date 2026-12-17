import { placeOf } from "./attention";

// Spec §2.5: "Each sentence says where the setting is changed. Fields with no
// screen, such as the identity, management sources and local records, say
// 'in the configuration file'." The card reads the place from the shape of
// the problem's path, so these rows include the paths the later rules raise
// (the time zone and country; the radio's width, channel and power; the
// addresses; the names and websites; the web addresses, the remote-access
// address and the lease time), written by hand, and a rule added later needs
// no change here.
const FILE = "Change it in the configuration file.";
const NETWORK = "Change it on the Network page.";
const INTERNET = "Change it on the Network page, under Internet connection.";
const RADIO_2G = "Change it on the Network page, under 2.4 GHz radio.";
const RADIO_5G = "Change it on the Network page, under 5 GHz radio.";
const PROTECT = "Change it on the Protect page.";
const RULES = "Change it on the Rules page.";
const DEVICES = "Change it on the Devices page.";
const REMOTE = "Change it on the Remote access page.";

test.each([
  // Fields no screen edits.
  ["the time zone: only setting up a router chooses one", "router.timezone", FILE],
  ["the router's name", "router.identity", FILE],
  ["a management source", "security.managementSources[10.0.0.0/8]", FILE],
  ["a local record, whose key has dots in it", "dns.localRecords[nas.home].name", FILE],
  ["a group's name: the Devices page never renames a group", "groups[kids].name", FILE],
  ["the Internet port, which the router's model fixes", "wan.interface", FILE],
  ["a fixed address's DNS server, which no card asks for, named by its value", "wan.static.dns[1.1.1.1]", FILE],
  ["the remote-access range", "vpn.wireguard.subnet", FILE],
  ["a remote-access device's address", "vpn.wireguard.peers[ajays-phone].address", FILE],
  ["a section no screen knows", "schemaVersion", FILE],
  // The Network page, and the card on it where the card is known.
  ["a radio's country", "wifi.radios[2g].country", RADIO_2G],
  ["a radio's width", "wifi.radios[5g].channelWidth", RADIO_5G],
  ["a radio's channel", "wifi.radios[2g].channel", RADIO_2G],
  ["a radio's transmit power", "wifi.radios[5g].txPower", RADIO_5G],
  ["a Wi-Fi password", "wifi.ssids[home].passphrase", NETWORK],
  ["a network's range", "networks[guest].subnet", NETWORK],
  ["a network's lease time", "networks[guest].dhcp.leaseTime", NETWORK],
  ["a network with no key, named by its place", "networks[#1].dhcp.rangeStart", NETWORK],
  ["the static address", "wan.static.address", INTERNET],
  ["the static gateway", "wan.static.gateway", INTERNET],
  ["the PPPoE user name", "wan.pppoe.username", INTERNET],
  // The other pages.
  ["an upstream DNS server", "dns.upstream.servers[9.9.9.9]", PROTECT],
  ["the encrypted-lookups address", "dns.upstream.url", PROTECT],
  ["a blocklist's address", "dns.adlists[my-list].url", PROTECT],
  ["a blocked website", "dns.blockedDomains[example.com].domain", PROTECT],
  ["a threat list", "protect.threatFeeds[spamhaus-drop].key", PROTECT],
  ["a rule's address", "rules[block-nas].target.value", RULES],
  ["a rule's website", "rules[no-tiktok-kids].target.value", RULES],
  ["a device's fixed address, which no page changes", "devices[kids-ipad].reservedIp", FILE],
  ["a device's note", "devices[old-tv].notes", DEVICES],
  ["a device's bedtime", "devices[kids-ipad].schedule[mon-fri]", DEVICES],
  ["the address devices reach home at", "vpn.wireguard.endpoint.host", REMOTE],
])("%s: %s", (_why, path, place) => {
  expect(placeOf(path)).toBe(place);
});

// A section's name is a whole key: the next character ends it (".") or opens
// a key ("["), so a name that only starts with one is not in it.
test("a path is in a section only when the section's name is a whole key", () => {
  expect(placeOf("dnsServers")).toBe(FILE);
  expect(placeOf("wanted.thing")).toBe(FILE);
  expect(placeOf("devicesList[0]")).toBe(FILE);
});
