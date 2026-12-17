import { bandLabel } from "./forms/RadioForm";

// Where the household changes a setting that needs attention (spec §2.5):
// "Each sentence says where the setting is changed. Fields with no screen,
// such as the identity, management sources and local records, say 'in the
// configuration file'."

const FILE = "Change it in the configuration file.";

// The places, by the section a path starts with, in the order they are
// asked: each field no screen edits comes before the section around it. A
// path names every key on the way to its field (devices[old-tv].notes), so
// the section is enough, and a rule added later is placed with no change
// here.
const PLACES: [section: string, place: string][] = [
  // The router's name and time zone: only setting up a router chooses them.
  ["router", FILE],
  ["security", FILE],
  // A group is named when it is made, and no page renames one.
  ["groups", FILE],
  ["dns.localRecords", FILE],
  // The Internet port is the router model's own.
  ["wan.interface", FILE],
  // No card asks for a fixed address's DNS servers: nothing gives them to
  // the router.
  ["wan.static.dns", FILE],
  ["wan", "Change it on the Network page, under Internet connection."],
  ["networks", "Change it on the Network page."],
  ["wifi", "Change it on the Network page."],
  ["dns", "Change it on the Protect page."],
  ["protect", "Change it on the Protect page."],
  ["rules", "Change it on the Rules page."],
  ["devices", "Change it on the Devices page."],
  // The address devices reach home at is the one remote-access setting a
  // page asks for; the range, the keys and the devices' addresses are
  // Amberwall's own choices.
  ["vpn.wireguard.endpoint", "Change it on the Remote access page."],
  ["vpn", FILE],
];

// A radio's settings are on its own card, which the Network page heads with
// its band.
const RADIO = /^wifi\.radios\[([^\]]+)\]/;

// A device's fixed address is Amberwall's own choice: no page changes it.
const FIXED = /^devices\[[^\]]+\]\.reservedIp$/;

// under reports whether path is in section: the section's name is a whole
// key, so the character after it ends the key (".") or opens one ("[").
function under(path: string, section: string): boolean {
  if (!path.startsWith(section)) return false;
  const next = path.charAt(section.length);
  return next === "" || next === "." || next === "[";
}

// placeOf is the sentence that says where the setting at path is changed.
export function placeOf(path: string): string {
  const radio = RADIO.exec(path);
  if (radio) return `Change it on the Network page, under ${bandLabel(radio[1])} radio.`;
  if (FIXED.test(path)) return FILE;
  return PLACES.find(([section]) => under(path, section))?.[1] ?? FILE;
}