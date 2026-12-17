import { useState } from "react";
import type { IntentChoices } from "../api";
import { Button } from "../components/Button";
import { errMsg } from "../errMsg";
import { Choices } from "./Choices";
import { useDirty } from "./dirty";

export type RadioFormValue = {
  band: string;
  enabled: boolean;
  channelWidth: string;
  channel: string;
  txPower: string;
  country: string;
};

// bandLabel is the only name a band ever has on screen: "2g" and "5g" are
// what intent's schema calls them, but a person picks their network by the
// number printed on their phone (master §10 — no enums in the copy).
// SSIDForm imports it too, so the two cards never disagree about what a
// band is called.
export function bandLabel(band: string): string {
  if (band === "2g") return "2.4 GHz";
  if (band === "5g") return "5 GHz";
  return band;
}

// widthLabel turns RouterOS's own channel-width spelling ("20/40/80mhz")
// into the one on a router's box. A stored width the list lacks is spelt the
// same way, so a radio already set to it still shows what it is set to.
function widthLabel(w: string): string {
  return w.replace(/mhz$/i, " MHz");
}

// widthsOn is the widths the server accepts for a radio on band in country
// on channel: the country's own for that channel when it limits them
// (channelWidths), and otherwise the band's. An automatic channel is never
// limited.
function widthsOn(choices: IntentChoices, band: string, country: string, channel: string): string[] {
  return choices.channelWidths[country]?.[band]?.[channel] ?? choices.widths[band] ?? [];
}

// channelLabel names a channel the way the list does: automatic, or the
// centre of the channel in MHz, which is what the document holds. A stored
// channel that is not a frequency is shown exactly as it is: "6" is the
// channel number an older card let a household type for 2437 MHz, and
// calling it "6 MHz" would say something the radio is not set to.
function channelLabel(c: string): string {
  if (c === "auto") return "Automatic";
  return /^[1-9][0-9]{3,}$/.test(c) ? `${c} MHz` : c;
}

// RadioForm edits spec §7's per-band radio card. `ssidsOnBand` is what the
// caller knows and this card does not: the Wi-Fi networks that go off the
// air with this radio. `choices` is the caller's read of GET /intent/choices
// (M5c spec §2.8): the countries, channels and widths the selects offer, and
// the channels a country adds (A3), all of them ones the server accepts for
// the card's country. On a channel that can't take all of its band's widths,
// it holds the ones the country allows there, and the width select offers
// only those. Until it arrives, and if it failed, it is
// null, and each select holds only what the radio has. headingLevel is F14e —
// h3 by default for the wizard, which nests this card under its own step
// headings; the Network screen passes h2. (Task 11)
export function RadioForm({
  value,
  ssidsOnBand,
  choices,
  onChange,
  onSave,
  embedded,
  headingLevel = "h3",
}: {
  value: RadioFormValue;
  ssidsOnBand: string[];
  choices: IntentChoices | null;
  onChange?: (v: RadioFormValue) => void;
  onSave?: (v: RadioFormValue) => Promise<void>;
  embedded?: boolean;
  headingLevel?: "h2" | "h3";
}) {
  const [own, setOwn, dirty] = useDirty(value);
  const v = embedded ? value : own;
  const set = (next: RadioFormValue) => {
    if (!embedded) setOwn(next);
    onChange?.(next);
  };
  // move is set for a new channel or country. A width of the band's that the
  // radio can't run after the move is dropped, so the card never sends one
  // the server refuses: the select says "Not chosen yet" until one is chosen.
  // That holds for one the old channel couldn't run either, as a width saved
  // before the country's limits. A width the band's list never had is the
  // household's own, and stays on show.
  const move = (next: RadioFormValue) => {
    const lost = choices !== null
      && (choices.widths[v.band] ?? []).includes(v.channelWidth)
      && !widthsOn(choices, next.band, next.country, next.channel).includes(next.channelWidth);
    set(lost ? { ...next, channelWidth: "" } : next);
  };
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const id = (field: string) => `rd-${value.band}-${field}`;

  // A router has one country (M5c spec §2.8): the server writes the country
  // sent for one radio to every radio, so another radio's card can change
  // this one's. When the router's country moves under this card, its copy
  // follows, so the card never shows, or sends back, a country the router no
  // longer has.
  const [countryWas, setCountryWas] = useState(value.country);
  if (value.country !== countryWas) {
    setCountryWas(value.country);
    setOwn({ ...own, country: value.country });
  }
  // A blank channel or power is automatic, as the renderer reads it: the
  // server's views say "auto" for it, and the wizard reads the file as it is.
  const channel = v.channel === "" ? "auto" : v.channel;
  // The power's mode is the card's own to hold. Choosing "One I choose"
  // empties the power to show the field to type it into, and an empty power
  // is automatic, so the value alone cannot say which was chosen.
  const [typingPower, setTypingPower] = useState(false);
  const powerMode = (v.txPower === "auto" || v.txPower === "") && !typingPower ? "auto" : "fixed";
  // Turning a radio off takes its Wi-Fi networks with it. That is a
  // legitimate thing to want, so this warns rather than blocks, and names
  // only the networks the caller passes: the ones switched on. The review
  // warns about it again, and refuses it only when it knows the Amberwall
  // computer is connected over one of those networks on this radio; when
  // it cannot tell, it warns and never refuses (M5c spec §4.3-§4.4). The
  // baseline is the radio's state when the card was first shown, not the
  // current `value`: embedded, the parent has already stored the change by
  // the time this renders, so comparing against the live prop would never
  // see one.
  const [wasOn] = useState(value.enabled);
  const goingOff = wasOn && !v.enabled && ssidsOnBand.length > 0;

  const Heading = headingLevel;
  const body = (
    <>
      <Heading>{bandLabel(v.band)} radio</Heading>
      <label htmlFor={id("on")}>
        <input
          id={id("on")}
          type="checkbox"
          checked={v.enabled}
          onChange={(e) => set({ ...v, enabled: e.target.checked })}
        />{" "}
        This radio is on
      </label>
      {goingOff && (
        <p className="err" role="alert">
          {ssidsOnBand.join(" and ")} will stop working on {bandLabel(v.band)}.
        </p>
      )}
      <label htmlFor={id("width")}>Channel width</label>
      {/* The widths the radio runs on its channel, as the server lists them:
          the band's, or on a channel the card's country limits, the
          country's for it. No blank one: a radio with no width yet shows
          "Not chosen yet", which cannot be chosen back. */}
      <select
        id={id("width")}
        value={v.channelWidth}
        onChange={(e) => set({ ...v, channelWidth: e.target.value })}
      >
        <Choices list={choices ? widthsOn(choices, v.band, v.country, v.channel) : []} stored={v.channelWidth}
          label={widthLabel} />
      </select>
      <label htmlFor={id("channel")}>Channel</label>
      {/* Automatic, or one of the band's channel centres, as the server
          lists them, then the ones the card's country adds (A3): the
          country is the card's own, so the list follows its select. */}
      <select id={id("channel")} value={channel} onChange={(e) => move({ ...v, channel: e.target.value })}>
        <Choices
          list={["auto", ...[...(choices?.channels[v.band] ?? []),
            ...(choices?.extraChannels[v.country]?.[v.band] ?? [])].map(String)]}
          stored={channel}
          label={channelLabel}
        />
      </select>
      <label htmlFor={id("power")}>Transmit power</label>
      <select
        id={id("power")}
        value={powerMode}
        onChange={(e) => {
          const fixed = e.target.value === "fixed";
          setTypingPower(fixed);
          set({ ...v, txPower: fixed ? "" : "auto" });
        }}
      >
        <option value="auto">Automatic</option>
        <option value="fixed">One I choose</option>
      </select>
      {powerMode === "fixed" && (
        <>
          <label htmlFor={id("dbm")}>Power in dBm</label>
          {/* A whole number from 0 to 40, with no sign and no point (M5c spec
              §2.3), so the number pad has every key it needs. */}
          <input
            id={id("dbm")}
            value={v.txPower === "auto" ? "" : v.txPower}
            placeholder="20"
            inputMode="numeric"
            aria-describedby={id("dbm-range")}
            onChange={(e) => set({ ...v, txPower: e.target.value })}
          />
          <p id={id("dbm-range")} className="muted">0 to 40</p>
        </>
      )}
      {/* Named per band: the wizard shows one of these cards per radio, and
          a page with three fields all labelled "Country" tells a screen
          reader nothing about which is which. */}
      <label htmlFor={id("country")}>Country for the {bandLabel(v.band)} radio</label>
      {/* The router's own country names (M5c spec §2.8), which are also the
          keys into the 5 GHz low-power ranges. One for the whole router: the
          server writes the country sent for one radio to every radio, and
          the wizard's cards change each other's, so the card says so. */}
      <select
        id={id("country")}
        value={v.country}
        aria-describedby={id("country-note")}
        onChange={(e) => move({ ...v, country: e.target.value })}
      >
        <Choices list={choices?.countries ?? []} stored={v.country} />
      </select>
      <p id={id("country-note")} className="muted">
        A router has one country, so changing it here changes it for every radio.
      </p>
      {!embedded && (
        <Button type="submit" variant="primary" disabled={busy || !dirty}>
          Save
        </Button>
      )}
      {err && (
        <p className="err" role="alert">
          {err}
        </p>
      )}
    </>
  );

  if (embedded) return <div className="card stack">{body}</div>;
  return (
    <form
      className="card stack"
      onSubmit={async (e) => {
        e.preventDefault();
        setErr("");
        setBusy(true);
        // A blank is automatic, and goes as "auto": "One I choose" with no
        // power typed is automatic, and the card must never claim a fixed
        // value the router will not get.
        const out = { ...v, channel: v.channel || "auto", txPower: v.txPower || "auto" };
        try {
          await onSave?.(out);
          setOwn(out);
          setTypingPower(false);
        } catch (ex) {
          setErr(errMsg(ex));
        } finally {
          setBusy(false);
        }
      }}
    >
      {body}
    </form>
  );
}
