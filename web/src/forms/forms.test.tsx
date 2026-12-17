import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import type { IntentChoices } from "../api";
import { inSubnet, isBefore, isEndOf, parseAddress, parseSubnet } from "./cidr";
import { same } from "./dirty";
import { NetworkForm, problems, type NetworkFormValue, type PortChoice } from "./NetworkForm";
import { RadioForm, type RadioFormValue } from "./RadioForm";
import { SSIDForm, type SSIDFormValue } from "./SSIDForm";
import { WanForm, type WanFormValue } from "./WanForm";

describe("WanForm", () => {
  test("the port is read-only and the fields follow the connection type", async () => {
    const v: WanFormValue = { iface: "ether1", type: "dhcp", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    render(<WanForm value={v} onSave={async () => {}} />);
    expect(screen.getByText("ether1")).toBeInTheDocument();
    expect(screen.queryByLabelText("Address")).not.toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("How the router gets its internet address"), "static");
    expect(screen.getByLabelText("Address")).toBeInTheDocument();
    expect(screen.getByLabelText("Gateway")).toBeInTheDocument();
    // Nothing gives a fixed address's DNS servers to the router, so the card
    // no longer asks for them (M5c spec §2.4).
    expect(screen.queryByLabelText("DNS servers")).not.toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("How the router gets its internet address"), "pppoe");
    expect(screen.getByLabelText("Username")).toBeInTheDocument();
    // The PPPoE password is write-only: never echoed back after save.
    const pw = screen.getByLabelText("New password") as HTMLInputElement;
    expect(pw.value).toBe("");
    expect(pw.placeholder).toMatch(/leave blank to keep/);
  });

  // The PPPoE password is not the Amberwall account's secret: new-password
  // keeps the browser from filling the saved Amberwall credential into it
  // (Safari ignores "off" on password fields) or saving this one over it.
  test("the PPPoE password is offered as a new secret, never the Amberwall one", async () => {
    const v: WanFormValue = { iface: "ether1", type: "pppoe", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    render(<WanForm value={v} onSave={async () => {}} />);
    expect(screen.getByLabelText("New password")).toHaveAttribute("autocomplete", "new-password");
  });

  // The PPPoE username is ISP-issued — often "user@isp", copied off a paper
  // letter onto a phone — and must match the ISP's records exactly.
  test("the PPPoE username opts out of the keyboard's rewriting", async () => {
    const v: WanFormValue = { iface: "ether1", type: "pppoe", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    render(<WanForm value={v} onSave={async () => {}} />);
    const user = screen.getByLabelText("Username");
    expect(user).toHaveAttribute("autocapitalize", "none");
    expect(user).toHaveAttribute("autocorrect", "off");
    expect(user).toHaveAttribute("spellcheck", "false");
  });

  test("Save stays disabled until something differs", async () => {
    const v: WanFormValue = { iface: "ether1", type: "dhcp", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    render(<WanForm value={v} onSave={async () => {}} />);
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(screen.getByLabelText("Use IPv6"));
    expect(save).not.toHaveAttribute("aria-disabled");
  });

  // Fix wave round 3: inputMode is chosen from the field's FULL accepted
  // grammar, never from one example value. The gateway is a bare dotted
  // quad, so the decimal pad genuinely helps. The static WAN address is a
  // CIDR (netip.ParsePrefix needs the "/") — the decimal pad offers digits
  // and one separator and no "/", so it carries no inputMode at all: the
  // default keyboard is the only one with every character the value needs.
  // Absence is the assertion because jsdom has no keyboard — the comment at
  // the attribute is the durable half.
  test("the gateway gets the decimal pad; the CIDR address keeps the full keyboard", async () => {
    const v: WanFormValue = { iface: "ether1", type: "static", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    render(<WanForm value={v} onSave={async () => {}} />);
    expect(screen.getByLabelText("Gateway")).toHaveAttribute("inputmode", "decimal");
    expect(screen.getByLabelText("Address")).not.toHaveAttribute("inputmode");
  });

  test("embedded reports changes up and shows no Save at all", async () => {
    const seen: WanFormValue[] = [];
    const v: WanFormValue = { iface: "ether1", type: "dhcp", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    render(<WanForm value={v} embedded onChange={(x) => seen.push(x)} />);
    expect(screen.queryByRole("button", { name: "Save" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("Use IPv6"));
    expect(seen.at(-1)!.ipv6).toBe(false);
  });

  // Launch-safety spec T10: pausing a device, the rules, keeping lookups on
  // the router and the threat lists work on IPv4 only, so the card says so
  // where IPv6 is turned on, and only while it is: on the Network screen,
  // and in the wizard, which embeds the same card.
  const IPV6_WARNING = "Some of Amberwall's controls work on IPv4 only: pausing a device, device and group rules, " +
    "keeping lookups on the router, and the threat lists. Over IPv6, a device can get around them.";

  test("Use IPv6, ticked, says which controls a device can get around over IPv6", async () => {
    const v: WanFormValue = { iface: "ether1", type: "dhcp", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: false, prefixDelegation: true };
    const { unmount } = render(<WanForm value={v} onSave={async () => {}} />);
    expect(screen.queryByText(IPV6_WARNING)).not.toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("Use IPv6"));
    expect(screen.getByText(IPV6_WARNING)).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("Use IPv6"));
    expect(screen.queryByText(IPV6_WARNING)).not.toBeInTheDocument();
    unmount();
    render(<WanForm value={{ ...v, ipv6: true }} embedded onChange={() => {}} />);
    expect(screen.getByText(IPV6_WARNING)).toBeInTheDocument();
  });
});

describe("NetworkForm", () => {
  const mainValue: NetworkFormValue = { key: "main", name: "Home", kind: "main",
    subnet: "192.168.88.0/24", gateway: "192.168.88.1", rangeStart: "192.168.88.100",
    rangeEnd: "192.168.88.254", leaseTime: "1d", ports: ["ether2", "ether3"], mdnsRelay: false };
  const guestValue: NetworkFormValue = { key: "guest", name: "Guests", kind: "guest",
    subnet: "192.168.20.0/24", gateway: "192.168.20.1", rangeStart: "192.168.20.100",
    rangeEnd: "192.168.20.254", leaseTime: "4h", ports: [], mdnsRelay: false };

  test("ports are checkboxes, one network each, and the internet port is never offered", async () => {
    const ports: PortChoice[] = [
      { name: "ether2", takenBy: "" }, { name: "ether3", takenBy: "Home" }, { name: "ether4", takenBy: "" }];
    render(<NetworkForm value={guestValue} ports={ports} onSave={async () => {}} />);
    expect(screen.queryByLabelText("ether1")).not.toBeInTheDocument();
    // A port another network already has is shown, disabled, and says so.
    const taken = screen.getByLabelText(/ether3/) as HTMLInputElement;
    expect(taken).toBeDisabled();
    expect(screen.getByText(/ether3 is on Home/)).toBeInTheDocument();
  });

  // Fix round 1, minor 7: the same rule as the bands below — and a port this
  // network already holds is never disabled by its own name.
  test("a port ticked off and on again is not a change", async () => {
    const ports: PortChoice[] = [
      { name: "ether2", takenBy: "Home" }, { name: "ether3", takenBy: "Home" }, { name: "ether4", takenBy: "" }];
    render(<NetworkForm value={{ ...mainValue, ports: ["ether3", "ether2"] }} ports={ports} onSave={async () => {}} />);
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(screen.getByLabelText("ether3"));
    expect(save).not.toHaveAttribute("aria-disabled");
    await userEvent.click(screen.getByLabelText("ether3"));
    expect(save).toHaveAttribute("aria-disabled", "true");
  });

  test("the DHCP range and the gateway are checked against the subnet before anything is sent", async () => {
    render(<NetworkForm value={mainValue} ports={[]} onSave={async () => { throw new Error("must not send"); }} />);
    const start = screen.getByLabelText("First address to hand out");
    await userEvent.clear(start);
    await userEvent.type(start, "10.0.0.5");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/inside 192.168.88.0\/24/);
  });

  // The server's reserved-address rules, at the field: nothing on a network
  // can use its first or last address, and a network holds at least 4
  // addresses (a /30). A network too small for that is refused for its size
  // alone, as the server refuses it.
  test("a gateway or an end of the range on the subnet's first or last address is refused at the field", () => {
    const tail = ": nothing on a network can use its first or last address.";
    const cases: [string, Partial<NetworkFormValue>, string[]][] = [
      ["a gateway on the first address", { gateway: "192.168.20.0" }, [`The gateway can't be 192.168.20.0${tail}`]],
      ["a gateway on the last address", { gateway: "192.168.20.255" }, [`The gateway can't be 192.168.20.255${tail}`]],
      ["handing out from the first address",
        { gateway: "192.168.20.254", rangeStart: "192.168.20.0", rangeEnd: "192.168.20.10" },
        [`The first address to hand out can't be 192.168.20.0${tail}`]],
      ["handing out up to the last address", { rangeEnd: "192.168.20.255" },
        [`The last address to hand out can't be 192.168.20.255${tail}`]],
      ["a subnet of 2 addresses (/31)",
        { subnet: "192.168.20.0/31", gateway: "192.168.20.0", rangeStart: "192.168.20.1", rangeEnd: "192.168.20.1" },
        ["The subnet must hold at least 4 addresses (a /30), like 192.168.88.0/24."]],
      ["a subnet of 4 addresses (/30)",
        { subnet: "192.168.20.0/30", gateway: "192.168.20.1", rangeStart: "192.168.20.2", rangeEnd: "192.168.20.2" }, []],
      ["the last addresses but one", { gateway: "192.168.20.254", rangeStart: "192.168.20.1", rangeEnd: "192.168.20.253" }, []],
    ];
    for (const [name, change, want] of cases) {
      expect(problems({ ...guestValue, ...change }, []), name).toEqual(want);
    }
  });

  test("a gateway on the subnet's first address is refused before anything is sent", async () => {
    const onSave = vi.fn(async () => {});
    render(<NetworkForm value={guestValue} ports={[]} onSave={onSave} />);
    const gateway = screen.getByLabelText("Gateway");
    await userEvent.clear(gateway);
    await userEvent.type(gateway, "192.168.20.0");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The gateway can't be 192.168.20.0: nothing on a network can use its first or last address.");
    expect(onSave).not.toHaveBeenCalled();
  });

  // A reserved address or a small subnet the network was saved with doesn't
  // stop a change beside it, as the server saves that change; one a change
  // brings in is refused. The take-over passes no saved network, so it
  // refuses every one, and so does a saved network whose subnet can't be
  // read.
  test("a reserved address the network was saved with is kept, and one a change brings in is refused", () => {
    const tail = ": nothing on a network can use its first or last address.";
    const saved = { ...guestValue, gateway: "192.168.20.0", rangeEnd: "192.168.20.255" };
    const small = { ...guestValue, subnet: "192.168.20.0/31", gateway: "192.168.20.0", rangeStart: "192.168.20.1",
      rangeEnd: "192.168.20.1" };
    const cases: [string, NetworkFormValue, NetworkFormValue | undefined, string[]][] = [
      ["renamed, beside a saved gateway and range end", { ...saved, name: "Visitors" }, saved, []],
      ["renamed, beside a saved subnet of 2 addresses", { ...small, name: "Visitors" }, small, []],
      ["a smaller subnet whose first address is still the saved gateway",
        { ...saved, subnet: "192.168.20.0/25", rangeEnd: "192.168.20.126" }, saved, []],
      ["the saved gateway moved to the last address",
        { ...saved, gateway: "192.168.20.255", rangeEnd: "192.168.20.254" }, saved,
        [`The gateway can't be 192.168.20.255${tail}`]],
      ["a smaller subnet that puts a saved gateway on its first address",
        { ...guestValue, subnet: "192.168.20.128/25", gateway: "192.168.20.128", rangeStart: "192.168.20.130" },
        { ...guestValue, gateway: "192.168.20.128", rangeStart: "192.168.20.130" },
        [`The gateway can't be 192.168.20.128${tail}`]],
      ["a saved subnet of 2 addresses moved to another",
        { ...small, subnet: "192.168.20.4/31", gateway: "192.168.20.4", rangeStart: "192.168.20.5", rangeEnd: "192.168.20.5" },
        small, ["The subnet must hold at least 4 addresses (a /30), like 192.168.88.0/24."]],
      ["a saved subnet of 2 addresses widened, its gateway now the first address",
        { ...small, subnet: "192.168.20.0/24", rangeStart: "192.168.20.100", rangeEnd: "192.168.20.254" }, small,
        [`The gateway can't be 192.168.20.0${tail}`]],
      ["no saved network, as in the take-over", saved, undefined,
        [`The gateway can't be 192.168.20.0${tail}`, `The last address to hand out can't be 192.168.20.255${tail}`]],
      ["a saved subnet that can't be read", saved, { ...saved, subnet: "192.168.20.0" },
        [`The gateway can't be 192.168.20.0${tail}`, `The last address to hand out can't be 192.168.20.255${tail}`]],
    ];
    for (const [name, v, was, want] of cases) {
      expect(problems(v, [], v.name, was), name).toEqual(want);
    }
  });

  test("a network saved with its gateway on its first address still takes a new name", async () => {
    const onSave = vi.fn(async () => {});
    render(<NetworkForm value={{ ...guestValue, gateway: "192.168.20.0" }} ports={[]} onSave={onSave} />);
    const name = screen.getByLabelText("Network name");
    await userEvent.clear(name);
    await userEvent.type(name, "Visitors");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSave).toHaveBeenCalled());
  });

  // Fix wave round 3: the gateway and the DHCP range are bare dotted quads,
  // so they take the decimal pad. The subnet is a CIDR — parseSubnet needs
  // the "/" — and the decimal pad has no slash, so it keeps the default
  // keyboard. Absence is the assertion because jsdom has no keyboard — the
  // comment at the attribute is the durable half.
  test("gateway and range get the decimal pad; the subnet keeps the full keyboard", () => {
    render(<NetworkForm value={mainValue} ports={[]} onSave={async () => {}} />);
    expect(screen.getByLabelText("Subnet")).not.toHaveAttribute("inputmode");
    for (const label of ["Gateway", "First address to hand out", "Last address to hand out"]) {
      expect(screen.getByLabelText(label)).toHaveAttribute("inputmode", "decimal");
    }
  });

  // A refusal about the subnet, which the wizard places here from Continue:
  // said under the field, after any warning, and part of its description.
  test("NetworkForm says a subnet refusal under the field", () => {
    const warning = "The computer running Amberwall is on this network now, at 192.168.88.20.";
    const refused = "Your other router already uses 192.168.88.0/24, so this router's networks can't use it too.";
    const { unmount } = render(<NetworkForm value={mainValue} ports={[]} embedded subnetWarning={warning}
      subnetProblem={refused} />);
    const subnet = screen.getByLabelText("Subnet");
    expect(screen.getByRole("alert")).toHaveTextContent(refused);
    expect(subnet).toHaveAttribute("aria-invalid", "true");
    expect(subnet).toHaveAttribute("aria-describedby", "nw-main-subnet-warning nw-main-subnet-problem");
    expect(subnet).toHaveAccessibleDescription(`${warning} ${refused}`);
    unmount();
    render(<NetworkForm value={mainValue} ports={[]} embedded subnetWarning={warning} />);
    expect(screen.getByLabelText("Subnet")).not.toHaveAttribute("aria-invalid");
    expect(screen.getByLabelText("Subnet")).toHaveAttribute("aria-describedby", "nw-main-subnet-warning");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

// CHOICES is GET /intent/choices cut short (M5c spec §2.8, PW-51): the
// countries, each band's channel centres and widths, and the channels a
// country adds (A3). The real lists hold 196 countries, 13 and 25 channels,
// 2 and 3 widths, and the United Kingdom's two extra 5 GHz channels. It
// holds the widths a country allows on a channel that can't take all of its
// band's too: the United Kingdom's on its top three, as the real list does.
const CHOICES: IntentChoices = {
  timeZones: ["Europe/London", "UTC"],
  countries: ["India", "United Kingdom"],
  channels: { "2g": [2412, 2437, 2462], "5g": [5180, 5200, 5745] },
  widths: { "2g": ["20mhz", "20/40mhz"], "5g": ["20mhz", "20/40mhz", "20/40/80mhz"] },
  extraChannels: { "United Kingdom": { "5g": [5845, 5865] } },
  channelWidths: { "United Kingdom": { "5g": {
    "5825": ["20mhz", "20/40mhz"], "5845": ["20mhz", "20/40mhz"], "5865": ["20mhz"] } } },
};

// optionsOf is what a select offers, in order, in the words it shows.
const optionsOf = (select: HTMLElement) => within(select).getAllByRole("option").map((o) => o.textContent);

describe("RadioForm", () => {
  const value: RadioFormValue = { band: "5g", enabled: true, channelWidth: "20/40/80mhz",
    channel: "auto", txPower: "auto", country: "United Kingdom" };

  // M5c spec §2.8: the channel is chosen, never typed: automatic, or one of
  // the band's channel centres as the server lists them, named in MHz, which
  // is what the document holds. A radio in the United Kingdom is offered its
  // two extra 5 GHz channels after them (A3).
  test("the channel is automatic or one of the band's channels, in MHz", async () => {
    const sent: RadioFormValue[] = [];
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async (v) => { sent.push(v); }} />);
    const channel = screen.getByLabelText("Channel");
    expect(channel).toHaveDisplayValue("Automatic");
    expect(optionsOf(channel)).toEqual(["Automatic", "5180 MHz", "5200 MHz", "5745 MHz", "5845 MHz", "5865 MHz"]);
    await userEvent.selectOptions(channel, "5200 MHz");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].channel).toBe("5200");
  });

  // A3: the extra channels are the country's, so the list follows the
  // country the card shows, before anything is saved. (The 2.4 GHz rows
  // below are a United Kingdom radio's too, and have none.)
  test("a radio in another country is offered no extra channel", async () => {
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    await userEvent.selectOptions(screen.getByLabelText("Country for the 5 GHz radio"), "India");
    expect(optionsOf(screen.getByLabelText("Channel"))).toEqual(["Automatic", "5180 MHz", "5200 MHz", "5745 MHz"]);
  });

  // A radio already on an extra channel keeps it when its country changes,
  // on show as any stored value the list lacks is: the card changes nothing
  // the household did not touch, and the server's refusal names the new
  // country's channels (internal/intent's radio_test.go).
  test("a radio on an extra channel keeps it on show when its country changes", async () => {
    render(<RadioForm value={{ ...value, channel: "5845" }} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    const channel = screen.getByLabelText("Channel");
    expect(channel).toHaveDisplayValue("5845 MHz");
    await userEvent.selectOptions(screen.getByLabelText("Country for the 5 GHz radio"), "India");
    expect(channel).toHaveDisplayValue("5845 MHz");
    expect(optionsOf(channel)).toEqual(["Automatic", "5180 MHz", "5200 MHz", "5745 MHz", "5845 MHz"]);
  });

  // A stored value the list lacks stays on show (M5c spec §2.8), as what the
  // radio is set to rather than the list's first entry. 2484 MHz is the 2.4
  // GHz band's channel 14, which the rules do not accept; "6" is a channel
  // number an older card let a household type, and is not 6 MHz.
  test.each([
    ["2484", "2484 MHz"],
    ["6", "6"],
  ])("a stored channel the list lacks stays on show: %s", (stored, shown) => {
    render(<RadioForm value={{ ...value, band: "2g", channelWidth: "20mhz", channel: stored }}
      ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    const channel = screen.getByLabelText("Channel");
    expect(channel).toHaveDisplayValue(shown);
    expect(optionsOf(channel)).toEqual(["Automatic", "2412 MHz", "2437 MHz", "2462 MHz", shown]);
  });

  // A blank channel or power is automatic, as the renderer reads it (Task
  // 3). The wizard reads the file as it is, so its cards meet blanks.
  test("a blank channel and a blank power show as automatic", () => {
    render(<RadioForm embedded value={{ ...value, channel: "", txPower: "" }} ssidsOnBand={[]} choices={CHOICES} />);
    expect(screen.getByLabelText("Channel")).toHaveDisplayValue("Automatic");
    expect(screen.getByLabelText("Transmit power")).toHaveDisplayValue("Automatic");
    expect(screen.queryByLabelText("Power in dBm")).not.toBeInTheDocument();
  });

  // M5c spec §2.3 and §2.8: a width is never blank, so the list has no blank
  // entry, and on an automatic channel the widths are the band's, the
  // server's own.
  test("the width is one of the band's widths, with no blank choice", () => {
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    const width = screen.getByLabelText("Channel width");
    expect(width).toHaveDisplayValue("20/40/80 MHz");
    expect(optionsOf(width)).toEqual(["20 MHz", "20/40 MHz", "20/40/80 MHz"]);
  });

  // The rules refuse a radio with no width, but a document from before them
  // can hold one. No width is chosen for the household: the select says so,
  // and "Not chosen yet" cannot be chosen back.
  test("a radio with no width says none is chosen yet", () => {
    render(<RadioForm value={{ ...value, channelWidth: "" }} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    const width = screen.getByLabelText("Channel width");
    expect(width).toHaveDisplayValue("Not chosen yet");
    expect(within(width).getByRole("option", { name: "Not chosen yet" })).toBeDisabled();
    expect(optionsOf(width)).toEqual(["Not chosen yet", "20 MHz", "20/40 MHz", "20/40/80 MHz"]);
  });

  // The widths are the ones the radio runs on its channel: on a channel its
  // country limits, only the country's for that channel, and otherwise the
  // band's. In the United Kingdom the hAP ax3 runs 5845 MHz at 20 or 20/40
  // MHz and 5865 MHz at 20 MHz alone. An automatic channel, and a radio in
  // another country, take every width.
  test.each([
    ["United Kingdom", "5865", ["20 MHz"]],
    ["United Kingdom", "5845", ["20 MHz", "20/40 MHz"]],
    ["United Kingdom", "5745", ["20 MHz", "20/40 MHz", "20/40/80 MHz"]],
    ["United Kingdom", "auto", ["20 MHz", "20/40 MHz", "20/40/80 MHz"]],
    ["India", "5865", ["20 MHz", "20/40 MHz", "20/40/80 MHz"]],
  ])("in %s on %s, the width offers what the radio runs there", (country, channel, widths) => {
    render(<RadioForm value={{ ...value, country, channel, channelWidth: "20mhz" }} ssidsOnBand={[]} choices={CHOICES}
      onSave={async () => {}} />);
    expect(optionsOf(screen.getByLabelText("Channel width"))).toEqual(widths);
  });

  // A width the radio ran before the channel changed, and can't run on the
  // new one, is dropped rather than sent for the server to refuse: the
  // select says none is chosen yet, and nothing is chosen for the
  // household. A width the new channel runs is kept.
  test("a width the new channel can't run is dropped, and one it runs is kept", async () => {
    const sent: RadioFormValue[] = [];
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async (v) => { sent.push(v); }} />);
    const width = screen.getByLabelText("Channel width");
    await userEvent.selectOptions(screen.getByLabelText("Channel"), "5865 MHz");
    expect(width).toHaveDisplayValue("Not chosen yet");
    expect(optionsOf(width)).toEqual(["Not chosen yet", "20 MHz"]);
    await userEvent.selectOptions(width, "20 MHz");
    await userEvent.selectOptions(screen.getByLabelText("Channel"), "5845 MHz");
    expect(width).toHaveDisplayValue("20 MHz");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ channel: "5845", channelWidth: "20mhz" });
  });

  // The country decides which channels are limited, so a width the radio's
  // channel can't run in the newly chosen country is dropped the same way.
  test("a width the channel can't run in the new country is dropped", async () => {
    render(<RadioForm value={{ ...value, country: "India", channel: "5825" }} ssidsOnBand={[]} choices={CHOICES}
      onSave={async () => {}} />);
    const width = screen.getByLabelText("Channel width");
    expect(width).toHaveDisplayValue("20/40/80 MHz");
    await userEvent.selectOptions(screen.getByLabelText("Country for the 5 GHz radio"), "United Kingdom");
    expect(width).toHaveDisplayValue("Not chosen yet");
    expect(optionsOf(width)).toEqual(["Not chosen yet", "20 MHz", "20/40 MHz"]);
  });

  // Only a width the move takes away is dropped: one the list never had
  // stays on show, as any stored value does.
  test("a stored width the list lacks stays on show when the channel changes", async () => {
    render(<RadioForm value={{ ...value, channelWidth: "20/40/80/160mhz" }} ssidsOnBand={[]} choices={CHOICES}
      onSave={async () => {}} />);
    await userEvent.selectOptions(screen.getByLabelText("Channel"), "5865 MHz");
    expect(screen.getByLabelText("Channel width")).toHaveDisplayValue("20/40/80/160 MHz");
  });

  // A width saved before the country's limits, which the old channel can't
  // run either, is dropped as well when the new channel can't run it.
  test("a stored width the old channel couldn't run is dropped when the new one can't run it", async () => {
    render(<RadioForm value={{ ...value, channel: "5865" }} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    await userEvent.selectOptions(screen.getByLabelText("Channel"), "5845 MHz");
    expect(screen.getByLabelText("Channel width")).toHaveDisplayValue("Not chosen yet");
  });

  // With no lists the card knows no channel's widths, so it drops none.
  test("with no lists, a change of channel keeps the width", async () => {
    render(<RadioForm value={{ ...value, channel: "5200" }} ssidsOnBand={[]} choices={null} onSave={async () => {}} />);
    await userEvent.selectOptions(screen.getByLabelText("Channel"), "Automatic");
    expect(screen.getByLabelText("Channel")).toHaveDisplayValue("Automatic");
    expect(screen.getByLabelText("Channel width")).toHaveDisplayValue("20/40/80 MHz");
  });

  test("a stored width the list lacks stays on show", () => {
    render(<RadioForm value={{ ...value, channelWidth: "20/40/80/160mhz" }} ssidsOnBand={[]} choices={CHOICES}
      onSave={async () => {}} />);
    const width = screen.getByLabelText("Channel width");
    expect(width).toHaveDisplayValue("20/40/80/160 MHz");
    expect(optionsOf(width)).toEqual(["20 MHz", "20/40 MHz", "20/40/80 MHz", "20/40/80/160 MHz"]);
  });

  // M5c spec §2.8: the power is "Automatic" or a whole number of dBm from 0
  // to 40. The rule allows no sign, fraction or leading zero (§2.3), so the
  // number pad has every key it needs, and the range is said beside the
  // field. jsdom has no keyboard, so the attribute is the assertion.
  test("the power is automatic or a number from 0 to 40, on the number pad", async () => {
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    const power = screen.getByLabelText("Transmit power");
    expect(power).toHaveDisplayValue("Automatic");
    expect(optionsOf(power)).toEqual(["Automatic", "One I choose"]);
    expect(screen.queryByLabelText("Power in dBm")).not.toBeInTheDocument();
    await userEvent.selectOptions(power, "One I choose");
    const dbm = screen.getByLabelText("Power in dBm");
    expect(dbm).toHaveAttribute("inputmode", "numeric");
    expect(dbm).toHaveAccessibleDescription("0 to 40");
  });

  test("a stored power shows as one chosen, with its number", () => {
    render(<RadioForm value={{ ...value, txPower: "17" }} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    expect(screen.getByLabelText("Transmit power")).toHaveDisplayValue("One I choose");
    expect(screen.getByLabelText("Power in dBm")).toHaveValue("17");
  });

  // Fix round 1, minor 8: the card must never claim a fixed value the router
  // will not get. "One I choose" with nothing typed is automatic, and once it
  // is saved the card says Automatic again.
  test("choosing a power and typing none saves automatic, and says so", async () => {
    const sent: RadioFormValue[] = [];
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async (v) => { sent.push(v); }} />);
    await userEvent.selectOptions(screen.getByLabelText("Transmit power"), "One I choose");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].txPower).toBe("auto");
    expect(sent[0].channel).toBe("auto");
    await waitFor(() => expect(screen.getByLabelText("Transmit power")).toHaveDisplayValue("Automatic"));
    expect(screen.queryByLabelText("Power in dBm")).not.toBeInTheDocument();
  });

  // M5c spec §2.8: the country is chosen from the router's own names, never
  // typed, so no keyboard setting is left to get it wrong (N13). A router has
  // one country, and the card says so beside it.
  test("the country is chosen from the router's list, and the card says it is every radio's", () => {
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    const country = screen.getByLabelText("Country for the 5 GHz radio");
    expect(country.tagName).toBe("SELECT");
    expect(country).toHaveDisplayValue("United Kingdom");
    expect(optionsOf(country)).toEqual(["India", "United Kingdom"]);
    expect(country).toHaveAccessibleDescription(
      "A router has one country, so changing it here changes it for every radio.");
  });

  // "UK 5.8 fixed" is on the router's list and not offered (D2): a radio
  // already set to it keeps it on show.
  test("a stored country the list lacks stays on show", () => {
    render(<RadioForm value={{ ...value, country: "UK 5.8 fixed" }} ssidsOnBand={[]} choices={CHOICES}
      onSave={async () => {}} />);
    const country = screen.getByLabelText("Country for the 5 GHz radio");
    expect(country).toHaveDisplayValue("UK 5.8 fixed");
    expect(optionsOf(country)).toEqual(["India", "United Kingdom", "UK 5.8 fixed"]);
  });

  // Until the lists arrive, and when they could not be read, each select
  // holds only what the radio has: nothing is chosen for the household.
  test("with no lists, each select holds only what the radio has", () => {
    render(<RadioForm value={{ ...value, channel: "5200" }} ssidsOnBand={[]} choices={null} onSave={async () => {}} />);
    expect(optionsOf(screen.getByLabelText("Channel width"))).toEqual(["20/40/80 MHz"]);
    expect(optionsOf(screen.getByLabelText("Channel"))).toEqual(["Automatic", "5200 MHz"]);
    expect(screen.getByLabelText("Channel")).toHaveDisplayValue("5200 MHz");
    expect(optionsOf(screen.getByLabelText("Country for the 5 GHz radio"))).toEqual(["United Kingdom"]);
  });

  // A router has one country (M5c spec §2.8), so another radio's save can
  // change this card's. The card follows the router's country and keeps its
  // own edits, and a country it only followed is no change of its own.
  test("the card follows the router's country and keeps its own edits", async () => {
    const { rerender } = render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    const save = screen.getByRole("button", { name: "Save" });
    rerender(<RadioForm value={{ ...value, country: "India" }} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    expect(screen.getByLabelText("Country for the 5 GHz radio")).toHaveDisplayValue("India");
    expect(save).toHaveAttribute("aria-disabled", "true");
    await userEvent.selectOptions(screen.getByLabelText("Channel width"), "20 MHz");
    rerender(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    expect(screen.getByLabelText("Country for the 5 GHz radio")).toHaveDisplayValue("United Kingdom");
    expect(screen.getByLabelText("Channel width")).toHaveDisplayValue("20 MHz");
    expect(save).not.toHaveAttribute("aria-disabled");
  });

  test("switching a band off warns that its Wi-Fi networks go with it", async () => {
    render(<RadioForm value={value} ssidsOnBand={["MyHome", "MyHome-Guest"]} choices={CHOICES} onSave={async () => {}} />);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("This radio is on"));
    const warning = screen.getByRole("alert");
    expect(warning).toHaveTextContent("MyHome");
    expect(warning).toHaveTextContent("MyHome-Guest");
    expect(warning).toHaveTextContent(/will stop working on 5 GHz/);
    // It is a warning, not a block: turning a band off is a legitimate thing
    // to want, and the predictor is what refuses the dangerous version.
    expect(screen.getByRole("button", { name: "Save" })).not.toHaveAttribute("aria-disabled");
  });

  test("the band is named in words, never as an enum", () => {
    render(<RadioForm value={value} ssidsOnBand={[]} choices={CHOICES} onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "5 GHz radio" })).toBeInTheDocument();
    expect(screen.queryByText("5g")).not.toBeInTheDocument();
  });
});

describe("SSIDForm", () => {
  const homeValue: SSIDFormValue = { key: "home", name: "MyHome", passphrase: "", security: "wpa2-wpa3",
    bands: ["2g", "5g"], hidden: false, clientIsolation: false, enabled: true, guest: false };
  const guestValue: SSIDFormValue = { ...homeValue, key: "guest", name: "MyHome-Guest",
    security: "wpa2", clientIsolation: true, guest: true };

  test("the password is write-only and validated before it is sent", async () => {
    const sent: SSIDFormValue[] = [];
    render(<SSIDForm value={homeValue} onSave={async (v) => { sent.push(v); }} />);
    const pw = screen.getByLabelText("New Wi-Fi password") as HTMLInputElement;
    // Never echoed back after a save: the server does not return it either.
    expect(pw.value).toBe("");
    expect(pw.placeholder).toMatch(/leave blank to keep/);
    await userEvent.type(pw, "short");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("8 to 63 characters");
    expect(sent).toHaveLength(0);
    await userEvent.clear(pw);
    await userEvent.type(pw, "a-long-enough-password");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].passphrase).toBe("a-long-enough-password");
    // And it is cleared from the page the moment it has been sent.
    await waitFor(() => expect(pw.value).toBe(""));
  });

  // Same rule as every write-only secret in the app: the Wi-Fi passphrase is
  // not the Amberwall account's, so the browser must neither fill the saved
  // Amberwall credential into it nor save this one over it.
  test("the Wi-Fi password is offered as a new secret, never the Amberwall one", async () => {
    render(<SSIDForm value={homeValue} onSave={async () => {}} />);
    expect(screen.getByLabelText("New Wi-Fi password")).toHaveAttribute("autocomplete", "new-password");
  });

  // The Wi-Fi name is typed again, character for character, on every device
  // that joins the network: like the passphrases on the take-over network
  // step, it must not be left to the platform keyboard's capitalisation and
  // autocorrect. (This form's passphrase field is type="password", which
  // already suppresses both, and needs nothing.)
  test("the Wi-Fi name opts out of the keyboard's rewriting", async () => {
    render(<SSIDForm value={homeValue} onSave={async () => {}} />);
    const name = screen.getByLabelText("Wi-Fi network name");
    expect(name).toHaveAttribute("autocapitalize", "none");
    expect(name).toHaveAttribute("autocorrect", "off");
    expect(name).toHaveAttribute("spellcheck", "false");
  });

  test("only a guest network can be switched off", () => {
    const { unmount } = render(<SSIDForm value={homeValue} onSave={async () => {}} />);
    expect(screen.queryByLabelText(/is on/)).not.toBeInTheDocument();
    unmount();
    render(<SSIDForm value={guestValue} onSave={async () => {}} />);
    expect(screen.getByLabelText("Guest Wi-Fi is on")).toBeChecked();
  });

  // B10: JSX drops the whitespace between an element and text on the next
  // line, so this switch rendered glued to its own label. The space is a
  // rendered-DOM fact, so it is asserted on the label's textContent, not on
  // the source.
  test("the guest switch and its label are separated by a space", () => {
    render(<SSIDForm value={guestValue} onSave={async () => {}} />);
    const input = screen.getByLabelText("Guest Wi-Fi is on");
    expect(input.closest("label")?.textContent).toMatch(/^\s/);
  });

  // Ruling R33: a screen showing several of these cards at once has several
  // "Share" buttons, and a button named only "Share" says nothing about which
  // network it shares — sighted or not. The word on it stays "Share"; the
  // name it carries is the network's own.
  test("Share is offered when the caller supplies it, named after this network", async () => {
    const onShare = vi.fn();
    render(<SSIDForm value={homeValue} onSave={async () => {}} onShare={onShare} />);
    const share = screen.getByRole("button", { name: "Share MyHome" });
    expect(share).toHaveTextContent("Share");
    await userEvent.click(share);
    expect(onShare).toHaveBeenCalled();
    // The name it carries is the saved one, not whatever is half-typed into
    // the field: what a reveal hands out is the network the router is
    // broadcasting, and the code it draws is captioned with that same name.
    await userEvent.type(screen.getByLabelText("Wi-Fi network name"), " 2");
    expect(screen.getByRole("button", { name: "Share MyHome" })).toBeInTheDocument();
  });

  test("with no onShare there is no Share button", () => {
    render(<SSIDForm value={homeValue} onSave={async () => {}} />);
    expect(screen.queryByRole("button", { name: /^Share/ })).not.toBeInTheDocument();
  });

  // The drawn code belongs inside the card it was drawn for, for the same
  // reason (ruling R33): a QR code floating beside four cards joins nobody
  // knows which network.
  test("the caller can put the drawn code inside this card", () => {
    render(
      <SSIDForm value={homeValue} onSave={async () => {}}>
        <img alt="Scan this to join MyHome" src="data:," />
      </SSIDForm>,
    );
    expect(screen.getByAltText("Scan this to join MyHome").closest("form")).toBeInTheDocument();
  });

  // Fix round 1, Important 2 (ruling R32): a caller that has not read the
  // hidden and client-isolation settings must be able to leave them out
  // rather than show its own guess at them.
  test("a caller that has not read the advanced switches can leave them out", () => {
    const { unmount } = render(<SSIDForm value={homeValue} onSave={async () => {}} />);
    expect(screen.getByLabelText("Keep this network's name off the air")).toBeInTheDocument();
    unmount();
    render(<SSIDForm value={homeValue} advanced={false} onSave={async () => {}} />);
    expect(screen.queryByLabelText("Keep this network's name off the air")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Keep devices on this network from seeing each other")).not.toBeInTheDocument();
    // What the caller did read stays: the summary carries both of these.
    expect(screen.getByLabelText("Security")).toBeInTheDocument();
    expect(screen.getByLabelText("5 GHz")).toBeInTheDocument();
  });

  // M5c spec §2.4: the name's rule counts bytes, as the server's does, and
  // says so in the server's words. "Café ☕" is 6 characters and 9 bytes, so
  // four of them are 24 characters, which a count of characters let through,
  // and 36 bytes, more than the 32 a Wi-Fi name may have.
  test("the name is counted in bytes, as the router counts it", async () => {
    const sent: SSIDFormValue[] = [];
    render(<SSIDForm value={homeValue} onSave={async (v) => { sent.push(v); }} />);
    const name = screen.getByLabelText("Wi-Fi network name");
    const save = screen.getByRole("button", { name: "Save" });
    await userEvent.clear(name);
    await userEvent.type(name, "Café ☕".repeat(4));
    await userEvent.click(save);
    expect((await screen.findByRole("alert")).textContent).toBe(
      "A Wi-Fi name must be 1 to 32 bytes, and 'Café ☕Café ☕Café ☕Café ☕' is 36. " +
        "Letters and digits take 1 byte each; accented letters, other alphabets and emoji take 2 to 4.",
    );
    // One byte over is over; 32 exactly is a name.
    await userEvent.clear(name);
    await userEvent.type(name, "Café ☕Café ☕Café ☕Home!!");
    await userEvent.click(save);
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("'Café ☕Café ☕Café ☕Home!!' is 33."));
    expect(sent).toHaveLength(0);
    await userEvent.clear(name);
    await userEvent.type(name, "Café ☕Café ☕Café ☕Home!");
    await userEvent.click(save);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].name).toBe("Café ☕Café ☕Café ☕Home!");
  });

  test("a network with no name is refused before it is sent", async () => {
    const sent: SSIDFormValue[] = [];
    render(<SSIDForm value={homeValue} onSave={async (v) => { sent.push(v); }} />);
    await userEvent.clear(screen.getByLabelText("Wi-Fi network name"));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("alert")).textContent).toBe("A Wi-Fi network needs a name.");
    expect(sent).toHaveLength(0);
  });

  // Fix round 1, minor 7: ticking a box off and on again is not a change, and
  // must not leave the document's own order rewritten either.
  test("a band ticked off and on again is not a change", async () => {
    const unsorted: SSIDFormValue = { ...homeValue, bands: ["5g", "2g"] };
    render(<SSIDForm value={unsorted} onSave={async () => {}} />);
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(screen.getByLabelText("2.4 GHz"));
    expect(save).not.toHaveAttribute("aria-disabled");
    await userEvent.click(screen.getByLabelText("2.4 GHz"));
    expect(save).toHaveAttribute("aria-disabled", "true");
  });
});

// same() decides every Save button in web/src/forms/, so it gets its own
// cases rather than only being exercised through four forms at once.
describe("same", () => {
  test("arrays differ when their order does", () => {
    expect(same(["2g", "5g"], ["2g", "5g"])).toBe(true);
    expect(same(["2g", "5g"], ["5g", "2g"])).toBe(false);
    expect(same(["2g"], ["2g", "5g"])).toBe(false);
    expect(same([], [])).toBe(true);
  });

  test("objects are compared all the way down", () => {
    expect(same({ a: { b: ["x"] } }, { a: { b: ["x"] } })).toBe(true);
    expect(same({ a: { b: ["x"] } }, { a: { b: ["y"] } })).toBe(false);
    expect(same({ a: 1 }, { a: 1, b: 2 })).toBe(false);
    // Same size, different keys: a missing key is not an undefined one.
    expect(same({ a: 1 }, { b: 1 })).toBe(false);
  });

  test("an array is never the same as an object, empty or not", () => {
    expect(same([], {})).toBe(false);
    expect(same({}, [])).toBe(false);
    expect(same(null, {})).toBe(false);
    expect(same("2g", ["2g"])).toBe(false);
  });
});

// The IPv4 helper NetworkForm's own checks are built on. It exists so the
// form can repeat intent.Validate's subnet rules at the field instead of
// after a round trip; these are its own unit cases, since the form tests
// above only ever reach one of them.
describe("cidr", () => {
  test("an address parses only when it is four bytes of decimal", () => {
    expect(parseAddress("192.168.88.1")).not.toBeNull();
    expect(parseAddress("0.0.0.0")).not.toBeNull();
    expect(parseAddress("255.255.255.255")).not.toBeNull();
    expect(parseAddress("192.168.88.256")).toBeNull();
    expect(parseAddress("192.168.88")).toBeNull();
    expect(parseAddress("192.168.88.1/24")).toBeNull();
    expect(parseAddress("192.168.88.01")).toBeNull(); // no leading zeros: 010 is not 10
    expect(parseAddress("")).toBeNull();
    expect(parseAddress("fe80::1")).toBeNull();
  });

  test("a subnet needs an address and a prefix length in range", () => {
    expect(parseSubnet("192.168.88.0/24")).not.toBeNull();
    expect(parseSubnet("10.0.0.0/8")).not.toBeNull();
    expect(parseSubnet("192.168.88.0/33")).toBeNull();
    expect(parseSubnet("192.168.88.0/-1")).toBeNull();
    expect(parseSubnet("192.168.88.0/08")).toBeNull(); // no leading zeros, as in the octets
    expect(parseSubnet("192.168.88.0/0")).not.toBeNull();
    expect(parseSubnet("192.168.88.0")).toBeNull();
    expect(parseSubnet("192.168.88.0/")).toBeNull();
  });

  test("membership is decided on the masked network, not the typed address", () => {
    // 192.168.88.7/24 still describes the 192.168.88.0/24 network, exactly as
    // netip.Prefix.Masked() does on the server.
    expect(inSubnet("192.168.88.200", "192.168.88.7/24")).toBe(true);
    expect(inSubnet("192.168.88.0", "192.168.88.0/24")).toBe(true);
    expect(inSubnet("192.168.89.1", "192.168.88.0/24")).toBe(false);
    expect(inSubnet("10.0.0.5", "192.168.88.0/24")).toBe(false);
    expect(inSubnet("192.168.88.1", "nonsense")).toBe(false);
    expect(inSubnet("nonsense", "192.168.88.0/24")).toBe(false);
    // A /32 contains only itself; a /0 contains everything.
    expect(inSubnet("192.168.88.1", "192.168.88.1/32")).toBe(true);
    expect(inSubnet("192.168.88.2", "192.168.88.1/32")).toBe(false);
    expect(inSubnet("8.8.8.8", "0.0.0.0/0")).toBe(true);
  });

  test("an end of a subnet is its first or its last address, on the masked network", () => {
    expect(isEndOf("192.168.20.0", "192.168.20.0/24")).toBe(true);
    expect(isEndOf("192.168.20.255", "192.168.20.0/24")).toBe(true);
    expect(isEndOf("192.168.20.1", "192.168.20.0/24")).toBe(false);
    expect(isEndOf("192.168.20.254", "192.168.20.0/24")).toBe(false);
    expect(isEndOf("192.168.20.255", "192.168.20.7/24")).toBe(true);
    expect(isEndOf("192.168.20.3", "192.168.20.0/30")).toBe(true);
    expect(isEndOf("192.168.21.0", "192.168.20.0/24")).toBe(false);
    expect(isEndOf("0.0.0.0", "0.0.0.0/0")).toBe(true);
    expect(isEndOf("255.255.255.255", "0.0.0.0/0")).toBe(true);
    expect(isEndOf("nonsense", "192.168.20.0/24")).toBe(false);
    expect(isEndOf("192.168.20.0", "nonsense")).toBe(false);
  });

  test("ordering compares the whole address, not its text", () => {
    expect(isBefore("192.168.88.9", "192.168.88.10")).toBe(true);
    expect(isBefore("192.168.88.10", "192.168.88.9")).toBe(false);
    expect(isBefore("192.168.88.1", "192.168.88.1")).toBe(false);
    expect(isBefore("10.0.0.5", "192.168.88.1")).toBe(true);
    expect(isBefore("nonsense", "192.168.88.1")).toBe(false);
  });
});

// ── F14e: heading levels ─────────────────────────────────────────────────────
//
// These four cards are shared by two parents at different depths: the Network
// screen nests them under the shell's app-bar h1 (so its sections start at
// h2), while the take-over wizard nests them under its own step headings and
// keeps the default. The default is h3 — the wizard's shape, pinned by the
// wizard's own test — and headingLevel is the prop that lets the Network
// screen lift them to h2 without touching the wizard.
describe("shared card headings", () => {
  test("WanForm's heading is h3 by default and h2 when asked", () => {
    const v: WanFormValue = { iface: "ether1", type: "dhcp", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    const { unmount } = render(<WanForm value={v} onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "Internet connection" }).tagName).toBe("H3");
    unmount();
    render(<WanForm value={v} headingLevel="h2" onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "Internet connection" }).tagName).toBe("H2");
  });

  test("NetworkForm's heading is h3 by default and h2 when asked", () => {
    const v: NetworkFormValue = { key: "main", name: "Home", kind: "main",
      subnet: "192.168.88.0/24", gateway: "192.168.88.1", rangeStart: "192.168.88.100",
      rangeEnd: "192.168.88.254", leaseTime: "1d", ports: [], mdnsRelay: false };
    const { unmount } = render(<NetworkForm value={v} ports={[]} onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "Home" }).tagName).toBe("H3");
    unmount();
    render(<NetworkForm value={v} ports={[]} headingLevel="h2" onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "Home" }).tagName).toBe("H2");
  });

  test("RadioForm's heading is h3 by default and h2 when asked", () => {
    const v: RadioFormValue = { band: "5g", enabled: true, channelWidth: "20/40/80mhz",
      channel: "auto", txPower: "auto", country: "United Kingdom" };
    const { unmount } = render(<RadioForm value={v} ssidsOnBand={[]} choices={null} onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "5 GHz radio" }).tagName).toBe("H3");
    unmount();
    render(<RadioForm value={v} ssidsOnBand={[]} choices={null} headingLevel="h2" onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "5 GHz radio" }).tagName).toBe("H2");
  });

  test("SSIDForm's heading is h3 by default and h2 when asked", () => {
    const v: SSIDFormValue = { key: "home", name: "MyHome", passphrase: "", security: "wpa2-wpa3",
      bands: ["2g", "5g"], hidden: false, clientIsolation: false, enabled: true, guest: false };
    const { unmount } = render(<SSIDForm value={v} onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "MyHome" }).tagName).toBe("H3");
    unmount();
    render(<SSIDForm value={v} headingLevel="h2" onSave={async () => {}} />);
    expect(screen.getByRole("heading", { name: "MyHome" }).tagName).toBe("H2");
  });
});

// ── Follow-up 14: one voice when the network is down ─────────────────────────
//
// Each card's save catch used to answer a network failure with the browser's
// own words — "Load failed" on Safari, "Failed to fetch" on Chrome. Every
// other surface in the app says the household sentence from errMsg(); the
// cards say it too now.
describe("a save that cannot reach the server", () => {
  // Safari's wording, which is what a dead network really throws. A plain
  // Error would take the same path, but the old code's failure was specific
  // to showing this raw message.
  const NET_DOWN = new TypeError("Load failed");
  const HOUSEHOLD = "Amberwall can't be reached from this browser";

  test("WanForm says the household sentence", async () => {
    const v: WanFormValue = { iface: "ether1", type: "dhcp", address: "", gateway: "",
      pppoeUser: "", pppoePassword: "", ipv6: true, prefixDelegation: true };
    render(<WanForm value={v} onSave={async () => { throw NET_DOWN; }} />);
    await userEvent.click(screen.getByLabelText("Use IPv6"));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(HOUSEHOLD);
  });

  test("NetworkForm says the household sentence", async () => {
    const v: NetworkFormValue = { key: "main", name: "Home", kind: "main",
      subnet: "192.168.88.0/24", gateway: "192.168.88.1", rangeStart: "192.168.88.100",
      rangeEnd: "192.168.88.254", leaseTime: "1d", ports: [], mdnsRelay: false };
    render(<NetworkForm value={v} ports={[]} onSave={async () => { throw NET_DOWN; }} />);
    const lease = screen.getByLabelText("How long a device keeps its address");
    await userEvent.clear(lease);
    await userEvent.type(lease, "4h");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(HOUSEHOLD);
  });

  test("RadioForm says the household sentence", async () => {
    const v: RadioFormValue = { band: "5g", enabled: true, channelWidth: "20/40/80mhz",
      channel: "auto", txPower: "auto", country: "United Kingdom" };
    render(<RadioForm value={v} ssidsOnBand={[]} choices={CHOICES} onSave={async () => { throw NET_DOWN; }} />);
    await userEvent.selectOptions(screen.getByLabelText("Channel"), "5180 MHz");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(HOUSEHOLD);
  });

  test("SSIDForm says the household sentence", async () => {
    const v: SSIDFormValue = { key: "home", name: "MyHome", passphrase: "", security: "wpa2-wpa3",
      bands: ["2g", "5g"], hidden: false, clientIsolation: false, enabled: true, guest: false };
    render(<SSIDForm value={v} onSave={async () => { throw NET_DOWN; }} />);
    await userEvent.type(screen.getByLabelText("Wi-Fi network name"), "2");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(HOUSEHOLD);
  });
});
