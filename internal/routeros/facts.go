package routeros

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// Interface is one row of /interface.
type Interface struct {
	Name, Type, MAC   string
	Running, Disabled bool
	// DefaultName is the name the router gave the interface itself (ether2,
	// for a port someone renamed "tv"), and empty for one it did not, such as
	// a bridge. Both readers fill it, from default-name on their own channel.
	DefaultName string
}

// Radio is one row of /interface/wifi/radio (wifi-qcom devices only).
type Radio struct {
	Name, Interface string
	Bands           []string
}

// Facts is what Amberwall needs to know about a router before rendering anything.
type Facts struct {
	BoardName, Model, Serial, Architecture, Version, Channel string
	CPUCount                                                 int
	TotalMemory, FreeMemory                                  int64
	Uptime                                                   string
	DeviceMode                                               string
	DeviceModeFlagged                                        bool
	Packages                                                 []string
	Interfaces                                               []Interface
	Radios                                                   []Radio
}

// WifiDriver reports which wireless package is installed.
func (f *Facts) WifiDriver() string {
	for _, p := range f.Packages {
		switch p {
		case "wifi-qcom", "wifi-qcom-ac", "wireless":
			return p
		}
	}
	return ""
}

// NewWifi reports whether the newer Wi-Fi package is installed — either one,
// in any order (Any MikroTik spec D4). The radio read is gated on this, not
// on WifiDriver, because a router whose package list spells wireless first
// answered first-match and read no radios at all. WifiDriver stays for the
// CLI's diagnostic print (cmd/amberwalld/router.go).
func (f *Facts) NewWifi() bool {
	for _, p := range f.Packages {
		if p == "wifi-qcom" || p == "wifi-qcom-ac" {
			return true
		}
	}
	return false
}

// splitVersion turns "7.24.1 (stable)" into ("7.24.1", "stable").
func splitVersion(s string) (version, channel string) {
	version, rest, _ := strings.Cut(strings.TrimSpace(s), " ")
	channel = strings.Trim(rest, "() ")
	return version, channel
}

// leadingInt parses the leading run of ASCII digits in s, or 0 if there is
// none, e.g. leadingInt("25rc1") == 25. Version components can carry a
// release-candidate suffix (e.g. "7.25rc1"), so trimming from the right (as a
// plain digit-suffix trim would) leaves "25rc1" untouched and Atoi fails
// silently; taking the leading digit run instead handles that shape.
func leadingInt(s string) int {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(s[:end])
	return n
}

// VersionAtLeast reports whether Version is major.minor.patch or newer, as
// CompareVersions reads the two.
func (f *Facts) VersionAtLeast(major, minor, patch int) bool {
	want := strconv.Itoa(major) + "." + strconv.Itoa(minor) + "." + strconv.Itoa(patch)
	return CompareVersions(f.Version, want) >= 0
}

func first(objs []Object) Object {
	if len(objs) == 0 {
		return Object{}
	}
	return objs[0]
}

// IsNotFound reports whether err means "this menu does not exist on this
// router". Most absent menus answer 404, but CHR answers system/routerboard —
// there is no physical routerboard on a VM — with 400 and a "no such command or
// directory" detail instead (confirmed against RouterOS 7.24.1 CHR); both count.
func IsNotFound(err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	if e.Status == 404 {
		return true
	}
	return e.Status == 400 && strings.Contains(e.Detail, "no such command or directory")
}

// IsUnauthorized reports whether err is the router's 401: its web service
// refused the user name and password.
func IsUnauthorized(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == 401
}

func isNotFound(err error) bool { return IsNotFound(err) }

// GetFacts reads identity, resources, device-mode, packages, interfaces and radios.
func GetFacts(ctx context.Context, c Client) (*Facts, error) {
	res, err := c.Print(ctx, "system/resource", nil)
	if err != nil {
		return nil, err
	}
	r := first(res)
	f := &Facts{Uptime: r["uptime"], Architecture: r["architecture-name"], BoardName: r["board-name"]}
	f.Version, f.Channel = splitVersion(r["version"])
	f.CPUCount, _ = strconv.Atoi(r["cpu-count"])
	f.TotalMemory, _ = strconv.ParseInt(r["total-memory"], 10, 64)
	f.FreeMemory, _ = strconv.ParseInt(r["free-memory"], 10, 64)

	if rb, err := c.Print(ctx, "system/routerboard", nil); err == nil {
		f.Model = first(rb)["model"]
		f.Serial = first(rb)["serial-number"]
	} else if !isNotFound(err) { // CHR has no routerboard
		return nil, err
	}
	if dm, err := c.Print(ctx, "system/device-mode", nil); err == nil {
		f.DeviceMode = first(dm)["mode"]
		f.DeviceModeFlagged = first(dm)["flagged"] == "true"
	} else if !isNotFound(err) {
		return nil, err
	}
	pkgs, err := c.Print(ctx, "system/package", &PrintOptions{PropList: []string{"name"}})
	if err != nil {
		return nil, err
	}
	for _, p := range pkgs {
		f.Packages = append(f.Packages, p["name"])
	}
	ifs, err := c.Print(ctx, "interface", &PrintOptions{PropList: []string{"name", "type", "mac-address", "running", "disabled", "default-name"}})
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		f.Interfaces = append(f.Interfaces, Interface{Name: i["name"], Type: i["type"], MAC: i["mac-address"], Running: i["running"] == "true", Disabled: i["disabled"] == "true", DefaultName: i["default-name"]})
	}
	if f.NewWifi() {
		radios, err := c.Print(ctx, "interface/wifi/radio", nil)
		if err != nil && !isNotFound(err) {
			return nil, err
		}
		for _, r := range radios {
			f.Radios = append(f.Radios, Radio{Name: r["name"], Interface: r["interface"], Bands: strings.Split(r["bands"], ",")})
		}
	}
	return f, nil
}
