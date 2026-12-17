package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

const (
	// ImportAbove is where the sync stops adding rows one REST call at a time
	// and uploads a script instead (spec §5, deviation §15.4 from master
	// §6.4's 500). It is a constant the bench may move: 200 REST calls at the
	// ~180 ms an operation M2a measured is about thirty-six seconds, and an
	// upload plus an /import is a few seconds whatever the row count — so the
	// crossover is somewhere well below this, and the bench day is what finds
	// it.
	ImportAbove = 200
	// ListTimeout is spec §5's one week. Every row is dynamic with this
	// timeout, so sixty thousand rows never enter the router's configuration
	// store, its exports, its backups or its boot (deviation §15.1); the cost
	// is a re-sync after every reboot and expiry after a week of host outage,
	// which the card's own sync age makes visible.
	ListTimeout = "1w"
)

// ListSyncBound is the whole sync's deadline. Twice ApplyBound, because a
// first sync of five feeds is five uploads and five imports; a var only so a
// test can shrink it.
var ListSyncBound = 20 * time.Minute

// ErrListsSyncing is what an apply pressed during a sync gets. The API maps
// it to 409 with "Amberwall is updating the router's lists, try again in a
// minute" (spec §5, §10).
var ErrListsSyncing = errors.New("reconcile: Amberwall is updating the router's lists")

// ListState is one owned list as the Protect card reads it (spec §10).
type ListState struct {
	Menu     string    `json:"menu"`
	List     string    `json:"list"`
	Wanted   int       `json:"wanted"`
	Present  int       `json:"present"`
	LastSync time.Time `json:"lastSync"`
	LastOK   time.Time `json:"lastOk"`
	Method   string    `json:"method"`
	Error    string    `json:"error"`
}

// ListSyncConfig wires the sync. Client and SSH are the Manager's own two
// seams, passed through rather than stored a second time (decision P31): a
// re-pin or a reconnect rebuilds the client behind them, and a sync holding a
// client value would go on using a connection pinned to a certificate the
// router has stopped serving.
type ListSyncConfig struct {
	Store  *store.Store
	Client func() (routeros.Client, error)
	SSH    func(ctx context.Context) (*routeros.SSH, error)
	Now    func() time.Time
}

// ListSync owns every row in aw-doh-resolvers and in any aw-threat-* list, on
// both address-list menus (spec §5). Rows carry no comment: the whole list is
// the unit and it is identified by list=, the second confirmed exception to
// the comment=aw:<section>:<key> convention after Kid-Control.
type ListSync struct {
	cfg ListSyncConfig

	mu       sync.Mutex
	assembly *feeds.Assembly
}

// NewListSync builds the sync. It performs no I/O.
func NewListSync(cfg ListSyncConfig) *ListSync {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &ListSync{cfg: cfg}
}

// SetAssembly hands the sync what the router's lists should hold. Called from
// the feeds service's AfterCycle hook at the end of every cycle.
func (s *ListSync) SetAssembly(a *feeds.Assembly) {
	s.mu.Lock()
	s.assembly = a
	s.mu.Unlock()
}

// Assembly is the latest one, or nil before the first cycle.
func (s *ListSync) Assembly() *feeds.Assembly {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assembly
}

// States is every list's stored row, for the Protect view.
func (s *ListSync) States(ctx context.Context) ([]ListState, error) {
	rows, err := s.cfg.Store.RouterLists.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ListState, 0, len(rows))
	for _, r := range rows {
		out = append(out, ListState{Menu: r.Menu, List: r.List, Wanted: r.Wanted, Present: r.Present,
			LastSync: r.LastSync, LastOK: r.LastOK, Method: r.Method, Error: r.Error})
	}
	return out, nil
}

// liveRow is one row the router reports in an owned list.
type liveRow struct {
	id      string
	dynamic bool
}

// canonicalAddress puts both sides of the delta in one form (decision P22):
// a bare address becomes a /32 or a /128, a prefix is masked, and RouterOS's
// own start-end range form is converted back when the range is exactly one
// prefix (feeds.LastAddrOf is that walk; there is one of it, in the package
// that also reads the range form off a feed). Anything it cannot read comes
// back unchanged — an address the sync cannot parse is one it must not
// silently rewrite, and the delta will simply want to remove it.
func canonicalAddress(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Zone() == "" {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	if loS, hiS, ok := strings.Cut(s, "-"); ok {
		lo, err1 := netip.ParseAddr(strings.TrimSpace(loS))
		hi, err2 := netip.ParseAddr(strings.TrimSpace(hiS))
		if err1 == nil && err2 == nil && lo.Is4() == hi.Is4() && lo.Zone() == "" && hi.Zone() == "" {
			for bits := lo.BitLen(); bits >= 0; bits-- {
				p := netip.PrefixFrom(lo, bits).Masked()
				if p.Addr() == lo && feeds.LastAddrOf(p) == hi {
					return p.String()
				}
			}
		}
	}
	return s
}

// BuildListScript is spec §5 step 4's script, exactly one line per row:
//
//	:do { /ip/firewall/address-list add list=<name> address=<prefix> timeout=1w } on-error={}
//
// The :do … on-error wrapper is what makes a row that already exists a no-op
// rather than the line that aborts the whole import (spike S3: /import stops
// at the first error). An empty list produces an empty script and the caller
// never uploads it.
func BuildListScript(menu, name string, rows []string) []byte {
	if len(rows) == 0 {
		return nil
	}
	var b strings.Builder
	for _, row := range rows {
		fmt.Fprintf(&b, ":do { %s add list=%s address=%s timeout=%s } on-error={}\n",
			menu, name, row, ListTimeout)
	}
	return []byte(b.String())
}

// listFileName is the script's name in the router's file store.
func listFileName(name string) string { return "aw-lists-" + name + ".rsc" }

// Sync converges every owned list, in Assembly order (spec §5). A list that
// fails records its own sentence and the next list still gets its turn; only
// a failure that stops everything — no REST client at all — is returned, and
// it is recorded on every list first, so the card says why rather than going
// quiet.
func (s *ListSync) Sync(ctx context.Context, progress func(Progress)) error {
	a := s.Assembly()
	if a == nil {
		// Nothing has been assembled yet: the first cycle has not run. There
		// is nothing to converge towards, and emptying every list because of
		// that would be the worst possible reading of "no data".
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, ListSyncBound)
	defer cancel()
	now := s.cfg.Now()

	c, cerr := s.cfg.Client()
	if cerr != nil {
		for _, list := range a.Lists {
			_ = s.cfg.Store.RouterLists.Upsert(ctx, store.RouterListRow{
				Menu: list.Menu, List: list.Name, Wanted: len(list.Rows),
				LastSync: now, Method: "none", Error: "the router could not be reached"})
		}
		return cerr
	}

	// One SSH connection for the whole sync, opened on first use and closed
	// at the end: seven lists would otherwise be up to fourteen handshakes
	// against a router that has just answered seven prints.
	var conn *routeros.SSH
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	ssh := func() (*routeros.SSH, error) {
		if conn != nil {
			return conn, nil
		}
		if s.cfg.SSH == nil {
			return nil, errors.New("no SSH connection to the router is configured")
		}
		got, err := s.cfg.SSH(ctx)
		if err != nil {
			return nil, err
		}
		conn = got
		return conn, nil
	}

	for i, list := range a.Lists {
		if progress != nil {
			progress(Progress{Phase: "lists", Message: "updating the router's lists",
				Index: i + 1, Total: len(a.Lists)})
		}
		start := time.Now()
		method, present, err := s.syncOne(ctx, c, ssh, list)
		row := store.RouterListRow{Menu: list.Menu, List: list.Name,
			Wanted: len(list.Rows), Present: present, LastSync: now, Method: method}
		if err != nil {
			row.Error = listErrorSentence(err)
			slog.Warn("a router list could not be updated", "list", list.Name, "reason", row.Error)
		} else {
			row.LastOK = now
		}
		// D3 (bench finding 14): the sync pushes thousands of rows into the
		// router's lists and left the log empty. A list whose rows it added to
		// or removed from says so; "none" is a list it left exactly as it
		// found it, which is not a change to the router and says nothing.
		if err == nil && method != "none" {
			slog.Info("a router list was updated", "list", list.Name, "rows", present,
				"method", method, "duration", time.Since(start).Round(time.Millisecond))
		}
		if uerr := s.cfg.Store.RouterLists.Upsert(ctx, row); uerr != nil {
			return uerr
		}
	}
	return nil
}

// listErrorSentence is what a household reads on the card. A RouterOS console
// error carries the router's own words, which are the useful half; everything
// else is a transport problem and says so without an address in it.
//
// The output is taken as its LAST non-empty line and clipped to
// maxListErrorChars (decision P3 as amended). /import prints a line or two of
// its own before it prints the failure, and the Threats card has one line to
// say it in — so all of the output would be a paragraph on a card, and on a
// build chattier than the one this was measured against it could be a
// screenful. An output with nothing in it at all still gets a sentence,
// because a blank error on a failing row is the same as no error at all.
const maxListErrorChars = 200

func listErrorSentence(err error) string {
	var se *routeros.ScriptError
	if !errors.As(err, &se) {
		return err.Error()
	}
	last := ""
	for _, line := range strings.Split(se.Output, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			last = s
		}
	}
	if last == "" {
		return "the router refused the import"
	}
	if len(last) > maxListErrorChars {
		last = last[:maxListErrorChars]
	}
	return last
}

// syncOne converges one list and reports how it did it and what is there
// afterwards.
func (s *ListSync) syncOne(ctx context.Context, c routeros.Client,
	ssh func() (*routeros.SSH, error), list feeds.RouterList) (method string, present int, err error) {

	path := strings.TrimPrefix(list.Menu, "/")
	live, err := s.read(ctx, c, path, list.Name)
	if err != nil {
		return "none", 0, err
	}

	wanted := make(map[string]bool, len(list.Rows))
	order := make([]string, 0, len(list.Rows))
	for _, row := range list.Rows {
		a := canonicalAddress(row)
		if a == "" || wanted[a] {
			continue
		}
		wanted[a] = true
		order = append(order, a)
	}

	// Step 2. A wanted address keeps its first DYNAMIC row; every other row
	// for it goes — a duplicate, or a permanent M3a row, which is a remove
	// and an add so that it comes back dynamic (spec §5).
	var removes []string
	keep := map[string]bool{}
	for addr, rows := range live {
		for _, r := range rows {
			if wanted[addr] && r.dynamic && !keep[addr] {
				keep[addr] = true
				continue
			}
			removes = append(removes, r.id)
		}
	}
	var adds []string
	for _, addr := range order {
		if !keep[addr] {
			adds = append(adds, addr)
		}
	}

	// Step 3, as decision P49 amends it: below ImportAbove the removes go by
	// .id over REST, exactly as spec §5 writes them. At or above it the whole
	// list goes in ONE console command and every wanted row becomes an add —
	// fifteen thousand REST removes at the ~180 ms an operation M2a measured
	// is forty-five minutes, past ListSyncBound, and a household switching a
	// feed off would watch it fail.
	method = "none"
	cleared := false
	switch {
	case len(removes) == 0:
	case len(removes) < ImportAbove:
		method = "rest"
		for _, id := range removes {
			if rerr := c.Remove(ctx, path, id); rerr != nil {
				present, _ = s.count(ctx, c, path, list.Name)
				return method, present, rerr
			}
		}
	default:
		method = "import" // a console command ran
		cleared = true
		if rerr := s.removeAll(ctx, ssh, list.Menu, list.Name); rerr != nil {
			present, _ = s.count(ctx, c, path, list.Name)
			return method, present, rerr
		}
		// Nothing is on the router now, so everything wanted is an add. The
		// list is unprotected for the seconds until the import lands, which
		// is the same window the import path already has and which the
		// card's own sync line describes.
		adds = append(adds[:0:0], order...)
	}

	// Step 4: adds over REST below the threshold, as a script at or above it.
	// "Under ImportAbove" is spec §5 step 4's own word, so exactly two
	// hundred adds go as a script and a hundred and ninety-nine do not.
	switch {
	case len(adds) == 0:
	case len(adds) < ImportAbove:
		if !cleared {
			method = "rest"
		}
		for _, addr := range adds {
			if _, aerr := c.Add(ctx, path, map[string]string{
				"list": list.Name, "address": addr, "timeout": ListTimeout}); aerr != nil {
				// The honest count of what did land, the same way the import
				// path answers it: some of these adds succeeded.
				present, _ = s.count(ctx, c, path, list.Name)
				return method, present, aerr
			}
		}
	default:
		method = "import"
		if ierr := s.importRows(ctx, ssh, list.Menu, list.Name, adds); ierr != nil {
			// Whatever landed stays; the next delta converges (spec §12).
			present, _ = s.count(ctx, c, path, list.Name)
			return method, present, ierr
		}
	}

	// Step 5: one command refreshes every row's timeout, on every sync —
	// including one that changed nothing (P5). That is what makes the week a
	// rolling week rather than a countdown from the last edit.
	if rerr := s.refreshTimeout(ctx, ssh, list.Menu, list.Name); rerr != nil {
		present, _ = s.count(ctx, c, path, list.Name)
		return method, present, rerr
	}

	// Step 6's honest count. A sync that wrote nothing already knows it
	// (decision P23), so a no-op sync stays at one print per list.
	if method == "none" {
		return method, len(keep), nil
	}
	present, err = s.count(ctx, c, path, list.Name)
	return method, present, err
}

// read is spec §5 step 1: one filtered print per list. A menu the device does
// not have — /ipv6 on a build without it — is an empty list, not an error.
func (s *ListSync) read(ctx context.Context, c routeros.Client, path, name string) (map[string][]liveRow, error) {
	rows, err := c.Print(ctx, path, &routeros.PrintOptions{
		PropList: []string{".id", "address", "dynamic"},
		Query:    []string{"list=" + name}})
	if err != nil {
		if routeros.IsNotFound(err) {
			return map[string][]liveRow{}, nil
		}
		return nil, err
	}
	out := make(map[string][]liveRow, len(rows))
	for _, r := range rows {
		addr := canonicalAddress(r["address"])
		if addr == "" {
			continue
		}
		// RouterOS reports a flag as "true" over REST and "yes" over the
		// console; both are read, for the same reason live.go normalises them.
		dyn := r["dynamic"] == "true" || r["dynamic"] == "yes"
		out[addr] = append(out[addr], liveRow{id: r[".id"], dynamic: dyn})
	}
	return out, nil
}

// count re-reads how many rows the list holds. Only ever called when the sync
// wrote something (decision P23), and with the smallest proplist RouterOS
// will answer: after an import that failed midway this is the only honest
// number there is.
func (s *ListSync) count(ctx context.Context, c routeros.Client, path, name string) (int, error) {
	rows, err := c.Print(ctx, path, &routeros.PrintOptions{
		PropList: []string{".id"}, Query: []string{"list=" + name}})
	if err != nil {
		if routeros.IsNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	return len(rows), nil
}

// importRows is spec §5 step 4's script path (decision P3): upload, import,
// remove the file whatever happened.
func (s *ListSync) importRows(ctx context.Context, ssh func() (*routeros.SSH, error),
	menu, name string, rows []string) error {
	conn, err := ssh()
	if err != nil {
		return err
	}
	file := listFileName(name)
	if err := conn.Upload(ctx, file, BuildListScript(menu, name, rows)); err != nil {
		return err
	}
	// Exec, not ExecRaw: RouterOS prints a console error and exits ZERO
	// (routeros.ScriptError, spike S3), so the exit status proves nothing and
	// the output is the only error channel there is.
	//
	// No verbose=yes (decision P3 as amended). It echoes every line of the
	// script back over this session, so a sixty-thousand-row import would be
	// megabytes of console output for nothing and a failure's own message
	// would carry all of it onto the Threats card. scriptError's markers are
	// printed either way, so the plain form loses no error signal; Task 18's
	// 250-row import is what proves that against real RouterOS.
	_, runErr := conn.Exec(ctx, "/import file-name="+file)
	// Whatever the import's outcome. A sixty-thousand-line file left in the
	// router's file store is the household's flash, and its own failure is
	// not worth losing a successful import over.
	if _, rmErr := conn.Exec(ctx, "/file remove "+file); rmErr != nil {
		slog.Warn("the list script could not be removed from the router", "file", file, "err", rmErr)
	}
	return runErr
}

// removeAll empties one list in a single console command (decision P49). The
// menu is the list's own, so the IPv6 resolver list is cleared on
// /ipv6/firewall/address-list and never on the IPv4 one — a [find] with no
// list= would take every row on the router, which is why the query is part of
// the command rather than something the caller trims afterwards.
func (s *ListSync) removeAll(ctx context.Context, ssh func() (*routeros.SSH, error), menu, name string) error {
	conn, err := ssh()
	if err != nil {
		return err
	}
	_, err = conn.Exec(ctx, fmt.Sprintf("%s remove [find list=%s]", menu, name))
	return err
}

// refreshTimeout is spec §5 step 5: every row's week starts again, in one
// command, whether or not this sync changed anything.
func (s *ListSync) refreshTimeout(ctx context.Context, ssh func() (*routeros.SSH, error), menu, name string) error {
	conn, err := ssh()
	if err != nil {
		return err
	}
	_, err = conn.Exec(ctx, fmt.Sprintf("%s set [find list=%s] timeout=%s", menu, name, ListTimeout))
	return err
}
