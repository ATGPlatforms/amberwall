package routeros

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// The six commands GetFactsSSH runs, in the order it runs them. They are the
// menus master §7.1 step 1 names, spelled as the console takes them: the three
// settings menus in detail form and the three lists in terse form, which is
// one row per line and therefore parseable.
const (
	resourcePrintCmd    = "/system/resource/print"
	routerboardPrintCmd = "/system/routerboard/print"
	deviceModePrintCmd  = "/system/device-mode/print"
	packagePrintCmd     = "/system/package/print terse"
	interfacePrintCmd   = "/interface/print terse"
	radioPrintCmd       = "/interface/wifi/radio/print terse"
)

// TerseFlags is the key ParseTerse files a row's flag column under. RouterOS
// property names are lower-case letters, digits, dots and dashes, so a leading
// underscore cannot collide with one. A disabled row carries an X in it
// (testdata/facts-ssh/chr-managed holds the admin row a take-over disabled).
const TerseFlags = "_flags"

// ConsoleName is the file name a console command's captured answer carries
// under testdata/facts-ssh: the leading slash dropped, then "/" and " "
// turned into "-". consoleFixture reads its captures by it, and so does every
// other reader of the facts-ssh fixtures — one definition, so a capture's
// name and the command it answers cannot drift apart.
func ConsoleName(cmd string) string {
	return strings.NewReplacer("/", "-", " ", "-").Replace(strings.TrimPrefix(cmd, "/"))
}

// missingMenuMarkers are what the RouterOS console prints when a command names
// a menu the device does not have — a CHR asked for /system/routerboard, a
// router without the wifi package asked for /interface/wifi/radio. It prints
// them to stdout with a *zero* exit status, like every other console error, so
// the text is the only signal there is.
//
// "syntax error" is the surprising one and the important one: RouterOS 7.24.1
// answers `/system/routerboard/print` on a CHR with "syntax error (line 1
// column 20)" — column 20 being where "routerboard" starts — where the same
// menu over REST answers a 400 with "no such command or directory". Captured
// from the CI rig's own CHR into testdata/facts-ssh/chr. Reading it as data
// rather than as a refusal is how a router that will not list its interfaces
// would come back as a router with no interfaces.
var missingMenuMarkers = []string{
	"no such command or directory",
	"no such command prefix",
	"bad command name",
	"expected end of command",
	"syntax error",
}

// isMissingMenu reports whether console output is the router saying it has no
// such menu. It is the SSH counterpart of IsNotFound, which reads the same
// answer off a REST status code.
//
// A marker must sit at the *start* of a trimmed line, exactly the rule
// scriptError applies in ssh.go and for exactly the same reason: these are the
// console's whole first line when it refuses, but they are also ordinary words
// that a dump can carry inside a value somebody chose — an interface commented
// "bad command name", a DNS entry named after an error. Scanning the whole
// dump for them would fail a preflight on a router that answered perfectly,
// and would silently drop the facts of an optional menu.
func isMissingMenu(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		for _, marker := range missingMenuMarkers {
			if strings.HasPrefix(line, marker) {
				return true
			}
		}
	}
	return false
}

// readPrint runs one read-only print command and reports ok=false, with no
// error, when the router answered that it has no such menu. Every read here
// goes through ExecRaw rather than Exec: a print dump legitimately contains
// the words Exec's script-error scan looks for (an interface commented "no
// such item", a package called "invalid value"), and a dump is not a script.
//
// What the router printed decides, not the exit status. RouterOS 7.24.1 prints
// its refusal to stdout and exits 0 (confirmed on the CI rig's CHR), and
// ExecRaw hands back what was printed either way — so the text is read first,
// and a transport failure with nothing to read is the only thing that becomes
// an error here.
// The order of the two checks below is deliberate, so it is stated rather than
// left to be inferred: a failure with nothing printed is a failure, because
// there is no router answer there to interpret as anything. Only once
// something was printed does what it says decide, and a marker wins over a
// non-zero status — that is the whole finding this function exists for.
func readPrint(ctx context.Context, s *SSH, cmd string) (string, bool, error) {
	out, err := s.ExecRaw(ctx, cmd)
	if err != nil && strings.TrimSpace(out) == "" {
		return "", false, err
	}
	if isMissingMenu(out) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return out, true, nil
}

// GetFactsSSH reads the same Facts GetFacts reads over REST, but over an
// already-authenticated SSH session, using the console's own print output.
// It is what the take-over wizard uses on a router Amberwall has never
// connected to, which serves no REST (spec §4 step 1, master §7.1 step 1).
//
// The menus a device may genuinely lack — the routerboard of a CHR, the radios
// of a router with no wifi package — are tolerated exactly as GetFacts
// tolerates a 404 on them. /system/resource is not one of those: it carries
// the board name and the version every blocker is decided on, so a router that
// will not answer it is an error rather than a set of empty facts.
func GetFactsSSH(ctx context.Context, s *SSH) (*Facts, error) {
	out, err := mustPrint(ctx, s, resourcePrintCmd)
	if err != nil {
		return nil, err
	}
	r := parseDetail(out)
	f := &Facts{Uptime: r["uptime"], Architecture: r["architecture-name"], BoardName: r["board-name"]}
	f.Version, f.Channel = splitVersion(r["version"])
	f.CPUCount, _ = strconv.Atoi(r["cpu-count"])
	f.TotalMemory, f.FreeMemory = parseSize(r["total-memory"]), parseSize(r["free-memory"])

	if out, ok, err := readPrint(ctx, s, routerboardPrintCmd); err != nil {
		return nil, err
	} else if ok { // a CHR has no routerboard
		rb := parseDetail(out)
		f.Model, f.Serial = rb["model"], rb["serial-number"]
	}
	if out, ok, err := readPrint(ctx, s, deviceModePrintCmd); err != nil {
		return nil, err
	} else if ok {
		dm := parseDetail(out)
		f.DeviceMode, f.DeviceModeFlagged = dm["mode"], isYes(dm["flagged"])
	}
	if out, err = mustPrint(ctx, s, packagePrintCmd); err != nil {
		return nil, err
	}
	for _, row := range ParseTerse(out) {
		f.Packages = append(f.Packages, row["name"])
	}
	if out, err = mustPrint(ctx, s, interfacePrintCmd); err != nil {
		return nil, err
	}
	f.Interfaces = append(f.Interfaces, InterfacesFromTerse(out)...)
	// NewWifi, in any package order (Any MikroTik spec D4).
	if f.NewWifi() {
		// A device with the driver installed but no radio menu is a device
		// with no radios, which is what GetFacts makes of a 404 here too.
		out, _, err := readPrint(ctx, s, radioPrintCmd)
		if err != nil {
			return nil, err
		}
		for _, row := range ParseTerse(out) {
			// Name is read for the same reason GetFacts reads it: neither
			// channel actually sends one for a radio, and the two readers have
			// to describe the same router the same way.
			f.Radios = append(f.Radios, Radio{
				Name: row["name"], Interface: row["interface"], Bands: strings.Split(row["bands"], ",")})
		}
	}
	return f, nil
}

// InterfacesFromTerse is the interface rows of a `/interface/print terse`
// answer. Terse output carries no running= or disabled= property: both live
// in the flag column, R for running and X for disabled (S, a bridge port, is
// not one of them). Confirmed against the bench hAP ax3's own output in
// testdata/facts-ssh/hap-ax3.
func InterfacesFromTerse(out string) []Interface {
	var ifs []Interface
	for _, row := range ParseTerse(out) {
		ifs = append(ifs, Interface{
			Name: row["name"], Type: row["type"], MAC: row["mac-address"],
			Running:     strings.Contains(row[TerseFlags], "R"),
			Disabled:    strings.Contains(row[TerseFlags], "X"),
			DefaultName: row["default-name"],
		})
	}
	return ifs
}

// mustPrint is readPrint for a menu every RouterOS device has. A router that
// answers one of those with "no such menu" is not a router with nothing in it,
// it is a router Amberwall could not read — and saying so is the difference
// between a blocker the user can act on and a preflight that blames their
// hardware for a broken connection.
func mustPrint(ctx context.Context, s *SSH, cmd string) (string, error) {
	out, ok, err := readPrint(ctx, s, cmd)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("routeros: %s: this router has no such menu", cmd)
	}
	return out, nil
}

// isYes reads a RouterOS boolean. The console prints yes/no where REST answers
// true/false, and both spellings turn up in captured output.
func isYes(v string) bool { return v == "yes" || v == "true" }

// terseKey matches the start of one "key=" pair in terse output: at the start
// of the row's pairs, or after a space. A property name may begin with a digit
// (2g-channels=, 5g-channels=), so the first character is not restricted to a
// letter.
var terseKey = regexp.MustCompile(`(^|\s)([A-Za-z0-9][A-Za-z0-9._-]*)=`)

// ParseTerse turns one "print terse" output into one map per row: the leading
// index is dropped, the flag column is filed under TerseFlags, key=value pairs
// are split on the first "=", and a value with spaces is taken whole up to the
// next " key=" (RouterOS does not quote them: "current-country=United Kingdom
// current-channels=..." is one real row from the bench ax3).
//
// Some menus print their rows without the index at all — /ip route print
// terse among them (RC-37). A line with no leading index is a row when it
// begins with a flag token, letters only, and carries at least one key= pair;
// a flag legend ("Flags: D - dynamic") and a console error ("syntax error
// (line 1 column 20)", "no such command prefix") have neither, and stay
// non-rows.
//
// A line that is neither — a blank line, a legend, a console error — is not a
// row and is skipped. The one thing this cannot get right is a value that
// itself contains " word=", which RouterOS gives no way to tell from the next
// property; no property Amberwall reads can hold one.
//
// The take-over reads its own menus with it too: where Amberwall's computer
// is, and whether admin is disabled (launch-safety spec T0 and T1).
func ParseTerse(out string) []map[string]string {
	var rows []map[string]string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		digits := 0
		for digits < len(line) && line[digits] >= '0' && line[digits] <= '9' {
			digits++
		}
		if digits == 0 && !indexlessRow(line) {
			continue
		}
		rest, flags := line[digits:], ""
		// Whatever stands between the index and the first key=value pair is
		// the flag column, however many columns wide the menu prints it.
		for {
			rest = strings.TrimLeft(rest, " ")
			token, _, _ := strings.Cut(rest, " ")
			if token == "" || strings.Contains(token, "=") {
				break
			}
			flags, rest = flags+token, rest[len(token):]
		}
		row := map[string]string{TerseFlags: flags}
		keys := terseKey.FindAllStringSubmatchIndex(rest, -1)
		for i, k := range keys {
			end := len(rest)
			if i+1 < len(keys) {
				end = keys[i+1][0] // the space before the next key, not the key
			}
			row[rest[k[4]:k[5]]] = strings.TrimSpace(rest[k[1]:end])
		}
		rows = append(rows, row)
	}
	return rows
}

// indexlessRow reports whether a line with no leading index is one of the
// index-less rows some menus print: it must begin with a flag token, letters
// only, and carry at least one key= pair. A legend's "Flags:" holds a colon,
// and a console error carries no key=, so neither is taken for a row.
func indexlessRow(line string) bool {
	token, _, _ := strings.Cut(line, " ")
	if token == "" {
		return false
	}
	for _, r := range token {
		if r < 'A' || r > 'z' || r > 'Z' && r < 'a' {
			return false
		}
	}
	return terseKey.MatchString(line)
}

// parseDetail turns a "print" (detail, aligned "key: value") output into one
// map: keys are trimmed of their column padding. A line that is not a bare
// "key: value" — a blank one, a legend, the numbered row of a multi-item menu
// — is skipped, which is why this is only used on the settings menus that
// print exactly one item.
func parseDetail(out string) map[string]string {
	row := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		key = strings.TrimSpace(key)
		if !ok || key == "" || strings.ContainsAny(key, " \t") {
			continue
		}
		row[key] = strings.TrimSpace(value)
	}
	return row
}

// sizeUnits are the binary suffixes the console prints sizes with.
var sizeUnits = map[string]int64{"": 1, "b": 1, "kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30, "tib": 1 << 40}

// parseSize turns a console size such as "1024.0MiB" into bytes, so that
// Facts.TotalMemory means the same thing whichever channel filled it: REST
// answers a plain byte count, the console rounds to one decimal and appends a
// unit. Anything it cannot read is 0, matching what GetFacts does with a
// total-memory REST would not parse.
func parseSize(s string) int64 {
	s = strings.TrimSpace(s)
	digits := 0
	for digits < len(s) && (s[digits] >= '0' && s[digits] <= '9' || s[digits] == '.') {
		digits++
	}
	n, err := strconv.ParseFloat(s[:digits], 64)
	if err != nil {
		return 0
	}
	unit, ok := sizeUnits[strings.ToLower(s[digits:])]
	if !ok {
		return 0
	}
	return int64(math.Round(n * float64(unit)))
}
