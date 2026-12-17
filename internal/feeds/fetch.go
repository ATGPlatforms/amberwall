package feeds

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// FetchTimeout bounds one list (spec §4). The fetcher is serial, so this
	// is also the longest a single bad host can hold the cycle up.
	FetchTimeout = 60 * time.Second
	// MaxBodyBytes is the per-list size cap. The largest shipped list is
	// about 2.4 MB; 32 MiB is generous and still bounded.
	MaxBodyBytes = 32 << 20
)

// ErrNotAResolverList is a resolver source that answered with no addresses at
// all. Its own sentence, rather than ErrNotABlocklist's, because it is shown
// under the "Block encrypted DNS to other providers" switch, where the word
// "blocklist" would mean the wrong thing.
var ErrNotAResolverList = errors.New("that address does not answer with a list of resolver addresses")

// ErrResolverListTooSmall is a resolver source that parsed to fewer than
// MinResolverEntries addresses (decision 7, 2026-09-08). A handful of
// addresses is a truncated or partial answer, not the world's resolvers
// disappearing — and accepting it would replace the file the router is using
// and let the next apply delete the rest of aw-doh-resolvers while the row
// still read as a clean fetch.
var ErrResolverListTooSmall = errors.New("that address answered with fewer than ten resolver addresses")

// ErrResolverListShrank is a resolver source whose count fell below a tenth
// of the last successful one (decision 7). The floor above catches a body
// that is nearly empty; this catches the 250-address source that comes back
// with twenty, which is the same failure one order of magnitude up.
var ErrResolverListShrank = errors.New("that address answered with far fewer resolver addresses than last time")

// ErrResolverListTooLarge is a resolver source that kept more than
// MaxResolverEntries addresses (launch-safety spec S3). Like the two refusals
// above it, it leaves the file the router is already using where it is. The
// number is written as the Protect screen writes a count.
var ErrResolverListTooLarge = errors.New("that address answered with more than 20,000 resolver addresses")

// ErrNotAnAddressList is a threat feed that answered with no address at all,
// or with a web page (D10). Its own sentence, because "blocklist" means a
// list of names elsewhere on the Protect screen and this is a list of
// addresses.
var ErrNotAnAddressList = errors.New("that address does not answer with a list of addresses")

// ErrAddressListShrank is a threat feed whose count fell below a tenth of the
// last successful one — and only when that last count was at least a thousand
// (D10). Feodo publishes five addresses and DShield twenty, so a floor like
// the resolver sources' MinResolverEntries would refuse two real feeds on
// every fetch; the shrink guard is therefore the only size guard a threat
// feed gets, and it is deliberately switched off for the small ones.
var ErrAddressListShrank = errors.New("that address answered with far fewer addresses than last time")

// shrinkGuardFloor is D10's "only when the previous count was a thousand or
// more". Below it a halving is noise: DShield's twenty is literally the top
// twenty subnets of the last three days, and a quiet week is not a broken
// feed.
const shrinkGuardFloor = 1000

// ErrBadFeedKey is a key that cannot safely become a file name under Dir.
// Every key that reaches the fetcher is a catalogue key or a custom key
// intent.Validate has already matched against KeyPattern (decision P16), so
// this is defence in depth — but this is the one place a key becomes a path,
// and a key carrying a separator would write outside <data>/feeds (ruling R5).
var ErrBadFeedKey = errors.New("a list key cannot be empty or contain a path separator")

// ErrInsecureURL is a list address that is not https. Every address that
// reaches the fetcher is a catalogue address or one intent.Validate has
// already required https of, so this is defence in depth — but this is the one
// place a URL becomes an outbound request from the host, which is the same
// argument ruling R5 made for safeKey.
var ErrInsecureURL = errors.New("a list address must be https")

// FailureSentence is the reason a failing list shows on the Protect screen
// (spec §12: "Failing since <when>: <reason>."). The transport hands back
// *url.Error values — Get "https://…?token=…": dial tcp …: connect: connection
// refused — which are unactionable to read, and which would put the whole
// address, query string and all, into the database. The shapes that are
// already sentences (a status code, a body that is not a list) are kept
// exactly as they are.
func FailureSentence(err error) string {
	if err == nil {
		return ""
	}
	var timeout interface{ Timeout() bool }
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "the address did not answer in time"
	case errors.Is(err, context.Canceled):
		return "the fetch was stopped before it finished"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "nothing answered at that address"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "that address could not be found"
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "that address's certificate could not be verified"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		// Anything else the transport says is about the address rather than
		// about this list, and it must not arrive carrying the address.
		return "that address could not be reached"
	}
	return err.Error()
}

// isHTTPS is the one scheme the fetcher will make a request on.
func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.EqualFold(u.Scheme, "https")
}

// safeKey reports whether key may become part of a file name under Dir.
func safeKey(key string) bool { return key != "" && !strings.ContainsAny(key, `/\`) }

// Row is one list to fetch: what it is, where it lives and what the last
// successful fetch was told to send back next time.
type Row struct {
	Key          string
	Kind         Kind
	URL          string
	ETag         string
	LastModified string
	// PrevEntries is what the last successful fetch of this list wrote, or 0
	// when there has not been one (or when the file it wrote has since gone).
	// The resolver sources use it for decision 7's drop rule and the threat
	// feeds for D10's; an adlist ignores it, because ParseList's own ten-name
	// floor is the check that shape of body gets.
	PrevEntries int
}

// Result is one fetch's outcome. Err set means nothing was written and the
// previous copy on disk is still the one in use.
type Result struct {
	NotModified  bool
	Entries      int
	Format       string
	ETag         string
	LastModified string
	Err          error
}

// Fetcher fetches one list at a time into Dir. Client is exported so a test
// can shrink the timeout; production never replaces it.
type Fetcher struct {
	Client *http.Client
	Dir    string

	// allowPlainHTTP lets this package's own tests point the fetcher at an
	// httptest server. It is unexported, so nothing outside package feeds can
	// open it, and production never does: every address is https, and the
	// guard in Fetch is what keeps it that way.
	allowPlainHTTP bool
}

// NewFetcher builds a fetcher over <data>/feeds.
func NewFetcher(dir string) *Fetcher {
	return &Fetcher{Client: &http.Client{Timeout: FetchTimeout}, Dir: dir}
}

// Path is where a list's names live. A refused key (ruling R5) has no path at
// all: Path is used inline — os.Remove(f.Path(key)) — so it cannot return an
// error, and "" makes every filesystem call fail without touching a file.
// Fetch and Load, which can return one, return ErrBadFeedKey.
func (f *Fetcher) Path(key string) string {
	if !safeKey(key) {
		return ""
	}
	return filepath.Join(f.Dir, key+".txt")
}

// Load reads a list's names back. A missing file is not an error: it means
// this list has never fetched, or its file was removed, and the next fetch
// recreates it (spec §7).
func (f *Fetcher) Load(key string) ([]string, error) {
	if !safeKey(key) {
		return nil, ErrBadFeedKey
	}
	body, err := os.ReadFile(f.Path(key))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

// Fetch gets one list, parses it, and — only on success — replaces the copy
// on disk. Every failure path leaves the previous copy exactly where it was.
func (f *Fetcher) Fetch(ctx context.Context, row Row) Result {
	if !safeKey(row.Key) {
		return Result{Err: ErrBadFeedKey}
	}
	if !f.allowPlainHTTP && !isHTTPS(row.URL) {
		return Result{Err: ErrInsecureURL}
	}
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, row.URL, nil)
	if err != nil {
		return Result{Err: err}
	}
	// Both validators, because the shipped sources send both and a server
	// that honours either saves the whole body.
	if row.ETag != "" {
		req.Header.Set("If-None-Match", row.ETag)
	}
	if row.LastModified != "" {
		req.Header.Set("If-Modified-Since", row.LastModified)
	}
	req.Header.Set("Accept", "text/plain, */*")
	req.Header.Set("User-Agent", "amberwall")
	resp, err := f.Client.Do(req)
	if err != nil {
		return Result{Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	// A body that is closed before it reaches EOF costs the connection: the
	// transport cannot return it to its idle pool, so the next of the six-odd
	// lists a cycle fetches from the same host dials again (the M3a ledger,
	// Task 5). Neither branch below wants the body, so both read it to the end
	// and throw it away — bounded, because an error page is not something to
	// read to any length a hostile host chooses. A 304 carries no body at all,
	// so there this copies nothing and is belt and braces.
	drain := func() { _, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) }
	if resp.StatusCode == http.StatusNotModified {
		drain()
		return Result{NotModified: true, ETag: row.ETag, LastModified: row.LastModified}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		drain()
		return Result{Err: fmt.Errorf("the address answered %s", resp.Status)}
	}
	// One byte past the cap is enough to know it was exceeded, and reading
	// only that much means a hostile or misconfigured host can never make
	// this allocate more than the cap.
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return Result{Err: err}
	}
	if len(body) > MaxBodyBytes {
		return Result{Err: fmt.Errorf("the list is larger than %d MiB", MaxBodyBytes>>20)}
	}

	var lines []string
	res := Result{ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}
	switch row.Kind {
	case KindAdlist:
		names, format, perr := ParseList(body)
		if perr != nil {
			return Result{Err: perr}
		}
		lines, res.Format = names, format

	case KindThreat:
		prefixes, perr := ParseThreatList(row.Key, body)
		if perr != nil {
			return Result{Err: perr}
		}
		// The strip list runs here, before the write, so the file on disk
		// never holds 10.0.0.0/8 and the stored count is the honest number of
		// rows that could ever reach the router (decision P34). Assemble
		// applies it again — it is pure and idempotent — so a build that
		// changes the list takes effect at the next cycle rather than waiting
		// for every feed to be re-fetched.
		prefixes = StripAll(prefixes)
		// D10, both halves, before the write: the file the router is already
		// using is the one that stays.
		if len(prefixes) == 0 {
			return Result{Err: ErrNotAnAddressList}
		}
		if row.PrevEntries >= shrinkGuardFloor && len(prefixes)*10 < row.PrevEntries {
			return Result{Err: ErrAddressListShrank}
		}
		lines = make([]string, 0, len(prefixes))
		for _, p := range prefixes {
			lines = append(lines, p.String())
		}
		res.Format = "prefixes"
		if row.Key == "dshield" {
			res.Format = "dshield"
		}

	default:
		// The whole list, well-known providers first: the rows are synced in
		// bulk now rather than rendered one REST call at a time (spec §4, D4),
		// so the cap that used to keep the first 250 is gone. The ordering
		// stays, because it is what the file's own order means and what makes
		// a truncated read obvious.
		//
		// The rule that reads these rows has no port and no protocol, so only
		// single public addresses are kept (launch-safety spec S3). The rows
		// left out are counted in one line per fetch, not one line each.
		var dropped int
		lines, dropped = resolverRows(ParseAddresses(body, 0))
		if dropped > 0 {
			slog.Warn("the DoH resolver list had rows that are not single public addresses; they were left out",
				"list", row.Key, "dropped", dropped)
		}
		// Decision 7 and S3: every refusal happens before the write below, so
		// the file the router is already using is the one that stays.
		switch {
		case len(lines) == 0:
			return Result{Err: ErrNotAResolverList}
		case len(lines) < MinResolverEntries:
			return Result{Err: ErrResolverListTooSmall}
		case len(lines) > MaxResolverEntries:
			return Result{Err: ErrResolverListTooLarge}
		// A tenth is the boundary and it belongs to the accepting side: 25
		// after 250 is kept, 20 is refused. Multiplying rather than dividing
		// keeps the comparison exact at every count.
		case row.PrevEntries > 0 && len(lines)*10 < row.PrevEntries:
			return Result{Err: ErrResolverListShrank}
		}
		res.Format = "addresses"
	}
	if err := f.write(row.Key, lines); err != nil {
		return Result{Err: err}
	}
	res.Entries = len(lines)
	return res
}

// write replaces the file atomically: a temp file in the same directory (so
// the rename cannot cross a filesystem), then a rename. The matcher reads
// these files while the fetcher writes them, and a half-written list would
// otherwise be a half-protected household.
func (f *Fetcher) write(key string, lines []string) error {
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(f.Dir, "."+key+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() // a no-op once the rename succeeded
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	w := strings.Join(lines, "\n") + "\n"
	if _, err := tmp.WriteString(w); err != nil {
		_ = tmp.Close()
		return err
	}
	// Durable, not merely atomic: the rename makes the directory entry appear
	// all at once, but on a power loss the renamed file's own data may not
	// have reached the disk — leaving a truncated list whose row still claims
	// N entries. Once per list per six hours, this costs nothing.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, f.Path(key)); err != nil {
		return err
	}
	// And the directory entry itself, so the rename survives too. A failure
	// here is not worth losing a fetched list over — the file is in place and
	// readable — so it is noted rather than returned.
	d, err := os.Open(f.Dir)
	if err != nil {
		slog.Debug("the feeds directory could not be opened to be synced", "err", err)
		return nil
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		slog.Debug("the feeds directory could not be synced", "err", err)
	}
	return nil
}
