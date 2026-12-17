package feeds

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// tenNames is the smallest body ParseList accepts, so a test that is about
// the transport does not also have to be about the parser.
func tenNames() string {
	var b strings.Builder
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		b.WriteString("0.0.0.0 " + n + ".example\n")
	}
	return b.String()
}

// testFetcher is a fetcher a test may point at an httptest server: Fetch
// refuses a plain-HTTP address (ErrInsecureURL), and the seam that lets these
// tests use one is unexported, so only this package can open it.
func testFetcher(dir string) *Fetcher {
	f := NewFetcher(dir)
	f.allowPlainHTTP = true
	return f
}

func TestFetchWritesTheListAndRemembersItsValidators(t *testing.T) {
	var requests int
	var gotETag, gotSince string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		gotETag, gotSince = r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since")
		if gotETag == "\"v1\"" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", "\"v1\"")
		w.Header().Set("Last-Modified", "Sun, 07 Sep 2026 08:09:00 GMT")
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	f := testFetcher(dir)
	res := f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: srv.URL})
	if res.Err != nil {
		t.Fatalf("Fetch: %v", res.Err)
	}
	if res.Entries != 10 || res.Format != "hosts" || res.ETag != "\"v1\"" ||
		res.LastModified != "Sun, 07 Sep 2026 08:09:00 GMT" {
		t.Fatalf("result = %+v", res)
	}
	names, err := f.Load("list")
	if err != nil || len(names) != 10 || names[0] != "a.example" {
		t.Fatalf("Load = %v %v", names, err)
	}
	// 0600, because a household's blocklist choices are its own business and
	// the data directory is shared with nothing.
	info, err := os.Stat(f.Path("list"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v %v", info.Mode().Perm(), err)
	}
	// Written by rename, so no half-written file is ever left behind for the
	// matcher to read.
	entries, _ := os.ReadDir(filepath.Dir(f.Path("list")))
	if len(entries) != 1 {
		t.Fatalf("the feeds directory holds %d files, want just the list", len(entries))
	}

	// The second fetch carries both validators and takes the 304 path.
	res = f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: srv.URL,
		ETag: res.ETag, LastModified: res.LastModified})
	if res.Err != nil || !res.NotModified {
		t.Fatalf("second fetch = %+v", res)
	}
	if gotETag != "\"v1\"" || gotSince != "Sun, 07 Sep 2026 08:09:00 GMT" {
		t.Fatalf("validators sent = %q %q", gotETag, gotSince)
	}
	if requests != 2 {
		t.Fatalf("requests = %d", requests)
	}
	if names, _ := f.Load("list"); len(names) != 10 {
		t.Fatal("a 304 must leave the copy on disk exactly as it was")
	}
}

// Every way a fetch can go wrong keeps the previous copy, because that copy
// is what the router is already using and what the matcher explains the log
// with (spec §12).
func TestFetchFailuresKeepThePreviousCopy(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
		is      error
	}{
		{"a server error", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}, "502", nil},
		{"a web page instead of a list", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<html><body>Sign in to continue</body></html>"))
		}, "", ErrNotABlocklist},
		{"a list with almost nothing in it", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("0.0.0.0 only.example\n"))
		}, "", ErrNotABlocklist},
		{"a body past the size cap", func(w http.ResponseWriter, _ *http.Request) {
			chunk := strings.Repeat("0.0.0.0 padding.example\n", 4096) // 96 KiB
			for written := 0; written <= MaxBodyBytes; written += len(chunk) {
				if _, err := w.Write([]byte(chunk)); err != nil {
					return
				}
			}
		}, "larger than", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			f := testFetcher(dir)
			good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tenNames()))
			}))
			defer good.Close()
			if res := f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: good.URL}); res.Err != nil {
				t.Fatal(res.Err)
			}
			bad := httptest.NewServer(c.handler)
			defer bad.Close()
			res := f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: bad.URL})
			if res.Err == nil {
				t.Fatalf("%s was accepted", c.name)
			}
			if c.is != nil && !errors.Is(res.Err, c.is) {
				t.Fatalf("err = %v, want %v", res.Err, c.is)
			}
			if c.wantErr != "" && !strings.Contains(res.Err.Error(), c.wantErr) {
				t.Fatalf("err = %v, want it to mention %q", res.Err, c.wantErr)
			}
			if names, err := f.Load("list"); err != nil || len(names) != 10 {
				t.Fatalf("the previous copy was lost: %v %v", names, err)
			}
		})
	}
}

func TestFetchTimesOut(t *testing.T) {
	blocked := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		<-blocked
	}))
	t.Cleanup(func() { close(blocked); srv.Close() })
	f := testFetcher(t.TempDir())
	// The production timeout is 60 s (spec §4); the seam is the client, so a
	// test can prove the behaviour in milliseconds.
	f.Client = &http.Client{Timeout: 50 * time.Millisecond}
	res := f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: srv.URL})
	if res.Err == nil {
		t.Fatal("a hung server must be a failure, not a wait forever")
	}
	if _, err := os.Stat(f.Path("list")); !os.IsNotExist(err) {
		t.Fatal("a list that never arrived must not leave a file behind")
	}
}

func TestAResolverSourceIsKeptWholeWithTheWellKnownFirst(t *testing.T) {
	// The cap is gone (spec §4): the rows are uploaded in bulk now. The
	// ordering is not — a household still gets Cloudflare, Quad9, AdGuard and
	// Mullvad at the top of its own file, which is what makes a truncated
	// read obvious to a reader.
	var b strings.Builder
	b.WriteString("94.140.14.14   # dns.adguard.com\n")
	for i := range 300 {
		fmt.Fprintf(&b, "198.51.%d.%d   # someone.example\n", i/256, i%256)
	}
	b.WriteString("1.1.1.1   # one.one.one.one, cloudflare-dns.com\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(b.String()))
	}))
	t.Cleanup(srv.Close)
	f := testFetcher(t.TempDir())
	res := f.Fetch(context.Background(), Row{Key: "doh-resolvers-v4", Kind: KindResolversV4, URL: srv.URL})
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if res.Entries != 302 {
		t.Fatalf("entries = %d, want all 302", res.Entries)
	}
	got, err := f.Load("doh-resolvers-v4")
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != "94.140.14.14" || got[1] != "1.1.1.1" {
		t.Fatalf("the well-known providers are not first: %v", got[:3])
	}
}

func TestFetchRefusesAResolverFileWithNoAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("# nothing but a header\n"))
	}))
	t.Cleanup(srv.Close)
	f := testFetcher(t.TempDir())
	res := f.Fetch(context.Background(), Row{Key: "doh-resolvers-v6", Kind: KindResolversV6, URL: srv.URL})
	if !errors.Is(res.Err, ErrNotAResolverList) {
		t.Fatalf("err = %v, want ErrNotAResolverList", res.Err)
	}
}

// badResolverRows is six rows a third-party resolver file could carry, none
// of them a single public address (launch-safety spec S3).
const badResolverRows = "0.0.0.0/0\n10.0.0.0/8\n1.1.1.0/24\n192.168.1.1\nfe80::1%eth0\n::/0\n"

// TestFetchKeepsOnlySinglePublicResolverAddresses is launch-safety spec S3.
// The rule that reads this list has no port and no protocol, so one bad row,
// such as 0.0.0.0/0, dropped every new connection the LAN made while "Block
// DNS bypass" was on. Only a public address is kept, bare or as a /32 or
// /128, and it is written exactly as the source wrote it.
func TestFetchKeepsOnlySinglePublicResolverAddresses(t *testing.T) {
	good := []string{
		"1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "94.140.14.14", "94.140.15.15",
		"194.242.2.2", "8.8.8.8", "8.8.4.4/32", "208.67.222.222", "208.67.220.220", "185.228.168.9",
	}
	srv := bodyServer(t, badResolverRows+strings.Join(good, "\n")+"\n")
	f := testFetcher(t.TempDir())
	res := f.Fetch(context.Background(), Row{Key: "doh-resolvers-v4", Kind: KindResolversV4, URL: srv.URL})
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	got, err := f.Load("doh-resolvers-v4")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != strings.Join(good, ",") {
		t.Fatalf("the file holds %v, want the 12 good addresses alone, as written: %v", got, good)
	}
	if res.Entries != len(good) {
		t.Fatalf("entries = %d, want %d", res.Entries, len(good))
	}
}

// One line per fetch, however many rows were left out, and none for a clean
// file (launch-safety spec S3).
func TestAResolverFetchLogsOneLineForTheRowsItLeftOut(t *testing.T) {
	logs := captureLogs(t)
	f := testFetcher(t.TempDir())
	res := f.Fetch(context.Background(), Row{Key: "doh-resolvers-v4", Kind: KindResolversV4,
		URL: bodyServer(t, badResolverRows+addressBody(12)).URL})
	want := `level=WARN msg="the DoH resolver list had rows that are not single public addresses; they were left out" list=doh-resolvers-v4 dropped=6`
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 || !strings.Contains(logs.String(), want+"\n") {
		t.Fatalf("%d WARN lines, want one ending %q:\n%s", n, want, logs.String())
	}
	if res.Err != nil || res.Entries != 12 {
		t.Fatalf("fetch = %+v, want the 12 good addresses written", res)
	}
	res = f.Fetch(context.Background(), Row{Key: "doh-resolvers-v4", Kind: KindResolversV4,
		URL: bodyServer(t, addressBody(12)).URL})
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d WARN lines after a clean file, want still one:\n%s", n, logs.String())
	}
}

func TestLoadOfAMissingFileIsEmptyNotAnError(t *testing.T) {
	// The file can be missing for good reasons: a fresh install, or a
	// household that cleared its data directory. The next fetch recreates it
	// (spec §7), and until then the matcher simply has nothing from this list.
	f := NewFetcher(t.TempDir())
	names, err := f.Load("never-fetched")
	if err != nil || len(names) != 0 {
		t.Fatalf("Load = %v %v", names, err)
	}
}

// This is the one place a list key becomes a path, so it is the one place the
// key is checked (ruling R5). Every key that gets here is a catalogue key or
// a custom key intent.Validate has already matched against KeyPattern
// (decision P16), so this is defence in depth — but a key with a separator in
// it would write outside <data>/feeds, and depth is cheap.
func TestFetchRefusesAKeyThatCouldEscapeTheFeedsDirectory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)
	for _, key := range []string{"", "../escape", "a/b", `a\b`, "/etc/amberwall"} {
		t.Run(key, func(t *testing.T) {
			f := testFetcher(t.TempDir())
			if res := f.Fetch(context.Background(), Row{Key: key, Kind: KindAdlist, URL: srv.URL}); !errors.Is(res.Err, ErrBadFeedKey) {
				t.Errorf("Fetch = %+v, want ErrBadFeedKey", res)
			}
			if _, err := f.Load(key); !errors.Is(err, ErrBadFeedKey) {
				t.Errorf("Load = %v, want ErrBadFeedKey", err)
			}
			// Path cannot return an error — callers use it inline, as
			// os.Remove(f.Path(key)) — so a refused key has no path at all,
			// and every filesystem call on "" fails without touching a file.
			if p := f.Path(key); p != "" {
				t.Errorf("Path = %q, want no path at all", p)
			}
			if entries, err := os.ReadDir(f.Dir); err != nil || len(entries) != 0 {
				t.Errorf("the feeds directory holds %d files: %v", len(entries), err)
			}
		})
	}

	// A good key still works, or the guard would be indistinguishable from a
	// fetcher that refuses everything.
	f := testFetcher(t.TempDir())
	if res := f.Fetch(context.Background(), Row{Key: "my-own-list", Kind: KindAdlist, URL: srv.URL}); res.Err != nil {
		t.Fatalf("a valid key = %v", res.Err)
	}
}

// The Protect screen puts this straight into spec §12's sentence, so every
// way the transport can fail has to arrive as words a household can act on —
// and the address, which on a custom list can carry a token in its query
// string, never reaches the row.
func TestFailureSentenceIsWordsAndNeverTheAddress(t *testing.T) {
	const addr = "https://lists.example/l.txt?token=s3cret"
	wrap := func(err error) error { return &url.Error{Op: "Get", URL: addr, Err: err} }
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"a host that never answered", wrap(context.DeadlineExceeded), "the address did not answer in time"},
		{"a name that does not resolve", wrap(&net.DNSError{Err: "no such host", Name: "lists.example", IsNotFound: true}), "that address could not be found"},
		{"a refused connection", wrap(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), "nothing answered at that address"},
		{"a certificate that does not check out", wrap(&tls.CertificateVerificationError{Err: errors.New("x509: certificate signed by unknown authority")}), "that address's certificate could not be verified"},
		{"anything else the transport says", wrap(errors.New("http2: server sent GOAWAY")), "that address could not be reached"},
		// The shapes that are already sentences are left exactly as they are.
		{"a status code", errors.New("the address answered 502 Bad Gateway"), "the address answered 502 Bad Gateway"},
		{"a body that is not a list", ErrNotABlocklist, ErrNotABlocklist.Error()},
		{"nothing wrong at all", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := FailureSentence(c.err)
			if got != c.want {
				t.Fatalf("FailureSentence = %q, want %q", got, c.want)
			}
			if strings.Contains(got, "s3cret") || strings.Contains(got, "lists.example") {
				t.Fatalf("the sentence carries the address: %q", got)
			}
		})
	}
}

// intent.Validate already requires https:// on every address (decision P16),
// but this is the one place a URL becomes an outbound request from the host —
// the same argument that put safeKey here (ruling R5).
func TestFetchRefusesAnAddressThatIsNotHTTPS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir()) // production's fetcher: no plain-HTTP seam
	for _, raw := range []string{srv.URL, "ftp://lists.example/l.txt", "file:///etc/passwd", "lists.example/l.txt"} {
		res := f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: raw})
		if !errors.Is(res.Err, ErrInsecureURL) {
			t.Errorf("Fetch(%q) = %+v, want ErrInsecureURL", raw, res)
		}
	}
	if _, err := os.Stat(f.Path("list")); !os.IsNotExist(err) {
		t.Fatal("a refused address must not leave a file behind")
	}
}

// addressBody is n distinct addresses, none of them well known, so a test
// about how many came back is only about how many came back. They are
// public, because a resolver file keeps nothing else (launch-safety spec S3).
func addressBody(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "198.51.%d.%d # nobody.example\n", i/254, i%254+1)
	}
	return b.String()
}

// Decision 7 (2026-09-08): a resolver source that answers with almost nothing
// has been truncated, not emptied of the world's resolvers. Before this, only
// a body with no addresses at all was refused, so three addresses replaced the
// 250-address file and the next apply deleted the rest of aw-doh-resolvers
// while the row still read as a clean fetch.
func TestFetchRefusesAResolverSourceThatShrankToAlmostNothing(t *testing.T) {
	const seeded = 30 // the "last good file" every refusal has to leave alone
	cases := []struct {
		name    string
		seed    bool
		count   int
		prev    int
		wantErr error
	}{
		{"nine addresses is under the floor", true, 9, 0, ErrResolverListTooSmall},
		{"ten addresses is the floor itself", true, 10, 0, nil},
		{"a fifth of last time's count", true, 20, 250, ErrResolverListShrank},
		{"a tenth of last time's count is still enough", true, 25, 250, nil},
		{"a first fetch is never a drop", true, 10, 0, nil},
		{"no addresses at all is still its own refusal", true, 0, 250, ErrNotAResolverList},
		{"a refusal with no previous file leaves none behind", false, 9, 0, ErrResolverListTooSmall},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			const key = "doh-resolvers-v4"
			f := testFetcher(t.TempDir())
			if c.seed {
				good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write([]byte(addressBody(seeded)))
				}))
				defer good.Close()
				if res := f.Fetch(context.Background(), Row{Key: key, Kind: KindResolversV4, URL: good.URL}); res.Err != nil {
					t.Fatalf("seeding the last good file: %v", res.Err)
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(addressBody(c.count)))
			}))
			defer srv.Close()
			res := f.Fetch(context.Background(), Row{Key: key, Kind: KindResolversV4,
				URL: srv.URL, PrevEntries: c.prev})
			if c.wantErr == nil {
				if res.Err != nil {
					t.Fatalf("%d addresses after %d were refused: %v", c.count, c.prev, res.Err)
				}
				if res.Entries != c.count {
					t.Fatalf("entries = %d, want %d", res.Entries, c.count)
				}
				if got, err := f.Load(key); err != nil || len(got) != c.count {
					t.Fatalf("the file holds %d addresses: %v", len(got), err)
				}
				return
			}
			if !errors.Is(res.Err, c.wantErr) {
				t.Fatalf("err = %v, want %v", res.Err, c.wantErr)
			}
			if res.Entries != 0 {
				t.Fatalf("a refusal reported %d entries", res.Entries)
			}
			if !c.seed {
				if _, err := os.Stat(f.Path(key)); !os.IsNotExist(err) {
					t.Fatalf("a refused first fetch left a file behind: %v", err)
				}
				return
			}
			// The whole point of the refusal: the file the router is already
			// using is still the one on disk.
			if got, err := f.Load(key); err != nil || len(got) != seeded {
				t.Fatalf("the last good file was lost: %d addresses, %v", len(got), err)
			}
		})
	}
}

// Launch-safety spec S3: a resolver source that keeps more than 20 000
// addresses is refused whole, in either family, and the file the router is
// already using stays. The ceiling counts what is kept, so the rows left out
// for not being single public addresses do not count towards it.
func TestFetchRefusesAResolverSourceOverTheCeiling(t *testing.T) {
	const seeded = 30
	v6Body := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "2001:db8::%x\n", i+1)
		}
		return b.String()
	}
	cases := []struct {
		name    string
		kind    Kind
		body    string
		wantErr error
	}{
		{"25 000 IPv4 addresses", KindResolversV4, addressBody(25000), ErrResolverListTooLarge},
		{"25 000 IPv6 addresses", KindResolversV6, v6Body(25000), ErrResolverListTooLarge},
		{"one over the ceiling", KindResolversV4, addressBody(MaxResolverEntries + 1), ErrResolverListTooLarge},
		{"the ceiling itself", KindResolversV4, addressBody(MaxResolverEntries), nil},
		{"rows left out do not count", KindResolversV4, badResolverRows + addressBody(MaxResolverEntries), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key, seed := "doh-resolvers-v4", addressBody(seeded)
			if c.kind == KindResolversV6 {
				key, seed = "doh-resolvers-v6", v6Body(seeded)
			}
			f := testFetcher(t.TempDir())
			if res := f.Fetch(context.Background(), Row{Key: key, Kind: c.kind, URL: bodyServer(t, seed).URL}); res.Err != nil {
				t.Fatalf("seeding the last good file: %v", res.Err)
			}
			res := f.Fetch(context.Background(), Row{Key: key, Kind: c.kind,
				URL: bodyServer(t, c.body).URL, PrevEntries: seeded})
			got, err := f.Load(key)
			if err != nil {
				t.Fatal(err)
			}
			if c.wantErr == nil {
				if res.Err != nil || res.Entries != MaxResolverEntries || len(got) != MaxResolverEntries {
					t.Fatalf("fetch = %v with %d entries and %d rows on disk, want all %d kept",
						res.Err, res.Entries, len(got), MaxResolverEntries)
				}
				return
			}
			if !errors.Is(res.Err, c.wantErr) {
				t.Fatalf("err = %v, want %v", res.Err, c.wantErr)
			}
			// The whole point of the refusal: the file the router is already
			// using is still the one on disk.
			if res.Entries != 0 || len(got) != seeded {
				t.Fatalf("the refusal reported %d entries and left %d rows on disk, want 0 and the last good file's %d",
					res.Entries, len(got), seeded)
			}
		})
	}
}

// The three refusals are shown under "Block encrypted DNS to other providers"
// (spec §12), so they are household words and they reach the row unchanged.
func TestTheResolverRefusalsAreSentences(t *testing.T) {
	for _, err := range []error{ErrResolverListTooSmall, ErrResolverListShrank, ErrResolverListTooLarge} {
		if got := FailureSentence(err); got != err.Error() {
			t.Errorf("FailureSentence(%v) = %q", err, got)
		}
		if strings.Contains(err.Error(), "feeds:") || strings.Contains(err.Error(), "MinResolver") ||
			strings.Contains(err.Error(), "MaxResolver") {
			t.Errorf("%q does not read like a sentence a household was told", err)
		}
	}
	if MinResolverEntries != 10 {
		t.Fatalf("MinResolverEntries = %d, want 10 (decision 7)", MinResolverEntries)
	}
	// The sentence names the ceiling, so the two may not drift apart.
	if MaxResolverEntries != 20000 || ErrResolverListTooLarge.Error() != "that address answered with more than 20,000 resolver addresses" {
		t.Fatalf("MaxResolverEntries = %d and the sentence is %q, want 20000 and the sentence that names it (launch-safety spec S3)",
			MaxResolverEntries, ErrResolverListTooLarge)
	}
}

// Neither rule reaches an adlist: a list keeps ParseList's own ten-name floor
// and its HTML refusal, and a curated list that prunes itself hard is not a
// household's problem to read about.
func TestTheResolverRulesDoNotReachAnAdlist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)
	f := testFetcher(t.TempDir())
	res := f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: srv.URL, PrevEntries: 250})
	if res.Err != nil || res.Entries != 10 {
		t.Fatalf("an adlist of ten names after 250 = %+v", res)
	}
}

// bodyServer answers every request with body: the one thing the threat-feed
// cases need of a server, where the adlist and resolver cases spell the
// handler out. Lifetime stays the test's, exactly as it is there — two of
// the cases below close a server mid-test to prove what a refused fetch
// leaves behind.
func bodyServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchAThreatFeed(t *testing.T) {
	dir := t.TempDir()
	body := "# a header\n1.2.3.0/24\n5.6.7.8\n10.0.0.0/8\n2001:db8::/32\n"
	srv := bodyServer(t, body)
	f := testFetcher(dir)
	defer srv.Close()

	res := f.Fetch(context.Background(), Row{Key: "feodo", Kind: KindThreat, URL: srv.URL})
	if res.Err != nil {
		t.Fatalf("Fetch: %v", res.Err)
	}
	// Three parsed, one stripped (10.0.0.0/8), one dropped as IPv6.
	if res.Entries != 2 {
		t.Fatalf("entries = %d, want 2", res.Entries)
	}
	got, err := f.Load("feodo")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "1.2.3.0/24,5.6.7.8/32" {
		t.Fatalf("the file holds %v, want canonical prefixes with the private space stripped", got)
	}
}

func TestAThreatFeedThatParsesToNothingIsRefusedAndTheFileStays(t *testing.T) {
	dir := t.TempDir()
	srv := bodyServer(t, "1.2.3.4\n5.6.7.8\n")
	f := testFetcher(dir)
	defer srv.Close()
	if res := f.Fetch(context.Background(), Row{Key: "feodo", Kind: KindThreat, URL: srv.URL}); res.Err != nil {
		t.Fatal(res.Err)
	}
	srv.Close()

	// Now the same source answers with a web page, and with nothing but
	// stripped space. Both are ErrNotAnAddressList, and neither touches the
	// file the router is using (spec §12).
	for _, body := range []string{"<html><body>rate limited</body></html>", "10.0.0.0/8\n192.168.0.0/16\n"} {
		srv2 := bodyServer(t, body)
		f2 := testFetcher(dir)
		res := f2.Fetch(context.Background(), Row{Key: "feodo", Kind: KindThreat, URL: srv2.URL})
		if !errors.Is(res.Err, ErrNotAnAddressList) {
			t.Fatalf("Fetch(%q) = %v, want ErrNotAnAddressList", body, res.Err)
		}
		srv2.Close()
	}
	got, _ := f.Load("feodo")
	if strings.Join(got, ",") != "1.2.3.4/32,5.6.7.8/32" {
		t.Fatalf("the previous copy did not survive a refused fetch: %v", got)
	}
}

func TestTheThreatShrinkGuardOnlyAppliesFromAThousandUp(t *testing.T) {
	dir := t.TempDir()
	// nAddresses is n distinct /32s, one a line: 10.0.0.0/8 is stripped, so
	// the addresses come out of a range that is not.
	nAddresses := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "45.%d.%d.1\n", i/256, i%256)
		}
		return b.String()
	}
	cases := []struct {
		name string
		body string
		prev int
		want error
	}{
		// D10, and the reason it exists: Feodo publishes five addresses and
		// DShield twenty, so a guard that fired below a thousand would refuse
		// two real feeds every six hours.
		{"a tiny feed halving is not a failure", nAddresses(2), 20, nil},
		{"999 is below the floor, whatever the drop", nAddresses(2), 999, nil},
		// A thousand down to two is a tenth of a tenth.
		{"a thousand down to two is refused", nAddresses(2), 1000, ErrAddressListShrank},
		// The boundary belongs to the accepting side: 100 after 1000 is
		// exactly a tenth and is kept; 99 is not and is refused.
		{"exactly a tenth is kept", nAddresses(100), 1000, nil},
		{"one below a tenth is refused", nAddresses(99), 1000, ErrAddressListShrank},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := bodyServer(t, c.body)
			f := testFetcher(dir)
			defer srv.Close()
			res := f.Fetch(context.Background(), Row{Key: "feodo", Kind: KindThreat,
				URL: srv.URL, PrevEntries: c.prev})
			if !errors.Is(res.Err, c.want) {
				t.Fatalf("Fetch(prev=%d) = %v, want %v", c.prev, res.Err, c.want)
			}
		})
	}
}

// TestFetchDrainsABoundedErrorBodyBeforeClosing pins the M3a ledger's Task 5
// note: the 304 and error branches closed the response body without reading it,
// and a body that is not read to EOF costs the connection — the transport
// cannot return it to its idle pool, so the next of the six-odd lists a cycle
// fetches from the same host dials again.
//
// What is asserted is the read, not the reuse. Reuse is not observable for a
// body this size: Go's transport drains up to maxPostCloseReadBytes (256 KiB,
// inside a 50 ms deadline) of an abandoned body itself, so an undrained
// connection is only lost past that, and there the fetcher's own 64 KiB drain
// leaves a leftover big enough that the transport's deadline decides the
// outcome — which a loaded -race suite loses (measured: three connections for
// five fetches under make test). The bytes read are the same behaviour with no
// deadline in it: none at all before this fix, the whole page or the drain's
// bound after it.
//
// The 304 branch is drained too but is not pinned here: the server strips a
// 304's body and the transport hands the client http.NoBody, so there is
// nothing to count.
func TestFetchDrainsABoundedErrorBodyBeforeClosing(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		// Longer than the drain, so the read stops at its bound rather than at
		// the end of the page.
		{"a page longer than the drain", strings.Repeat("the gateway is unhappy\n", 4096), 64 << 10},
		// Shorter, so the read runs to EOF: an error page this size is read
		// whole and thrown away.
		{"a page shorter than the drain", strings.Repeat("the gateway is unhappy\n", 64), 23 * 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)

			counter := &bodyCounter{rt: http.DefaultTransport}
			f := testFetcher(t.TempDir())
			f.Client.Transport = counter

			res := f.Fetch(context.Background(), Row{Key: "list", Kind: KindAdlist, URL: srv.URL})
			if res.Err == nil {
				t.Fatalf("fetch = %+v, want the error branch", res)
			}
			if counter.read != tc.want {
				t.Fatalf("Fetch read %d of the page's %d bytes before closing it, want %d", counter.read, len(tc.body), tc.want)
			}
		})
	}
}

// bodyCounter is a real transport with a counter over its response bodies: the
// fetcher's own reads are what the drain is, and they are the one part of it a
// test can hold still.
type bodyCounter struct {
	rt   http.RoundTripper
	read int
}

func (c *bodyCounter) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	resp.Body = &countingBody{ReadCloser: resp.Body, n: &c.read}
	return resp, nil
}

// countingBody counts what is read through it. Only the fetch reads through
// this wrapper — the transport's own post-close drain works on the body
// underneath, which is why the count needs no locking.
type countingBody struct {
	io.ReadCloser
	n *int
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	*b.n += n
	return n, err
}
