package routeros

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

func TestBootstrapIssuesIdempotentCommands(t *testing.T) {
	srv := sshtest.Start(t, "adminpw")
	var got []string
	srv.Exec = func(cmd string) (string, int) { got = append(got, cmd); return "", 0 }
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "admin", Password: "adminpw", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var uploaded string
	s.upload = func(_ context.Context, _ *SSH, name string, data []byte) error {
		uploaded = name + ":" + string(data)
		return nil
	}
	res, err := Bootstrap(context.Background(), s, BootstrapOptions{CertName: "aw-rest", CommonName: "home-router", PublicKey: "ssh-ed25519 AAAATEST amberwall", PublicKeyFile: "amberwall.pub"})
	if err != nil {
		t.Fatal(err)
	}
	if res.User != "amberwall" || len(res.Password) != 32 || res.CertName != "aw-rest" {
		t.Errorf("result = %+v", res)
	}
	joined := strings.Join(got, "\n")
	for _, want := range []string{
		`:if ([:len [/certificate find name=aw-rest private-key=yes]] = 0) do={ /certificate remove [find name=aw-rest]; /certificate add name=aw-rest common-name=home-router days-valid=3650 key-size=2048 key-usage=key-cert-sign,digital-signature,key-encipherment,tls-server; /certificate sign aw-rest; :delay 3s }`,
		"/ip/service set www-ssl certificate=aw-rest disabled=no",
		`:if ([:len [/user find name=amberwall]] = 0) do={ /user add name=amberwall group=full password="` + res.Password + `" } else={ /user set amberwall group=full password="` + res.Password + `" }`,
		"/user/ssh-keys import public-key-file=amberwall.pub user=amberwall",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing command:\n  %s\nin:\n%s", want, joined)
		}
	}
	if len(res.Commands) != len(got) {
		t.Errorf("Commands has %d entries, executed %d", len(res.Commands), len(got))
	}
	if uploaded != "amberwall.pub:ssh-ed25519 AAAATEST amberwall\n" {
		t.Errorf("uploaded = %q", uploaded)
	}
}

func TestBootstrapStopsOnError(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "/certificate") {
			return "failure: not enough permissions\r\n", 1
		}
		return "", 0
	}
	s, _ := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "admin", Password: "pw", HostKeyFingerprint: srv.HostKeyFingerprint})
	defer func() { _ = s.Close() }()
	s.upload = func(context.Context, *SSH, string, []byte) error { return nil }
	if _, err := Bootstrap(context.Background(), s, BootstrapOptions{PublicKey: "ssh-ed25519 AAAA x"}); err == nil || !strings.Contains(err.Error(), "not enough permissions") {
		t.Errorf("expected propagated error, got %v", err)
	}
}

func TestBootstrapErrorsNeverContainThePassword(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "/user add") {
			return "failure: password too weak\r\n", 1
		}
		return "", 0
	}
	s, _ := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "admin", Password: "pw", HostKeyFingerprint: srv.HostKeyFingerprint})
	defer func() { _ = s.Close() }()
	s.upload = func(context.Context, *SSH, string, []byte) error { return nil }
	const password = "S3cret-Pa55word"
	_, err := Bootstrap(context.Background(), s, BootstrapOptions{PublicKey: "ssh-ed25519 AAAA x", Password: password})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), password) || strings.Contains(err.Error(), Quote(password)) {
		t.Errorf("error leaks the password: %v", err)
	}
	if !strings.Contains(err.Error(), "password too weak") {
		t.Errorf("error missing router message: %v", err)
	}
	if !strings.Contains(err.Error(), "amberwall user") {
		t.Errorf("error missing step label: %v", err)
	}
}

func TestGeneratePassword(t *testing.T) {
	a, _ := GeneratePassword()
	b, _ := GeneratePassword()
	if len(a) != 32 || a == b || strings.ContainsAny(a, "+/=") {
		t.Errorf("bad passwords %q %q", a, b)
	}
}

func TestBootstrapReplacesItsOwnKeyAndLeavesOthersAlone(t *testing.T) {
	var cmds []string
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(cmd string) (string, int) {
		cmds = append(cmds, cmd)
		return "", 0
	}
	s := dial(t, srv)
	if _, err := Bootstrap(context.Background(), s, BootstrapOptions{
		PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA ajay@laptop\n"}); err != nil {
		t.Fatal(err)
	}
	remove, importIdx := -1, -1
	for i, c := range cmds {
		if strings.Contains(c, "/user/ssh-keys remove") {
			remove = i
		}
		if strings.Contains(c, "/user/ssh-keys import") {
			importIdx = i
		}
	}
	if remove == -1 {
		t.Fatalf("no key removal was issued: %v", cmds)
	}
	if remove > importIdx {
		t.Error("the old key must be removed before the new one is imported, or the removal takes the new one too")
	}
	want := `/user/ssh-keys remove [find user=amberwall info=amberwall]`
	if cmds[remove] != want {
		t.Errorf("removal = %q, want %q", cmds[remove], want)
	}
	// The uploaded key carries the fixed comment, so RouterOS records
	// info=amberwall and the removal above can find it next time.
	pub, ok := srv.File("amberwall.pub")
	if !ok {
		t.Fatal("the public key was not uploaded")
	}
	if !strings.HasSuffix(strings.TrimSpace(string(pub)), " "+SSHKeyComment) {
		t.Errorf("uploaded key = %q, want it to end in the fixed comment %q", pub, SSHKeyComment)
	}
}

func TestNormalizeKeyComment(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"ssh-ed25519 AAAA ajay@laptop", "ssh-ed25519 AAAA amberwall"},
		{"ssh-ed25519 AAAA", "ssh-ed25519 AAAA amberwall"},
		{"ssh-ed25519 AAAA amberwall\n", "ssh-ed25519 AAAA amberwall"},
		{"  ssh-ed25519 AAAA a comment with spaces  ", "ssh-ed25519 AAAA amberwall"},
	} {
		if got := NormalizeKeyComment(tc.in); got != tc.want {
			t.Errorf("NormalizeKeyComment(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// A malformed key is passed through untouched rather than mangled: a
	// bootstrap that fails with RouterOS's own message is better than one that
	// silently uploads something different from what the caller supplied.
	if got := NormalizeKeyComment("not-a-key"); got != "not-a-key" {
		t.Errorf("NormalizeKeyComment(%q) = %q", "not-a-key", got)
	}
}

// TestSSHKeyCommentMatchesTheRenderer pins the one duplication the import
// rules force. routeros cannot import render either, so this asserts against
// the rendered golden rather than the constant.
func TestSSHKeyCommentMatchesTheRenderer(t *testing.T) {
	golden, err := os.ReadFile("../render/testdata/golden/hap-ax3-home.rsc")
	if err != nil {
		t.Fatal(err)
	}
	want := "/user/ssh-keys remove [find user=amberwall info=" + SSHKeyComment + "]"
	if !strings.Contains(string(golden), want) {
		t.Fatalf("the take-over script no longer contains %q", want)
	}
}
