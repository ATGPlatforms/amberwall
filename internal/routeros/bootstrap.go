package routeros

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// BootstrapOptions configures Bootstrap.
type BootstrapOptions struct {
	CertName      string // default aw-rest
	CommonName    string // default amberwall
	PublicKey     string // contents of the ed25519 public key file
	PublicKeyFile string // file name on the router, default amberwall.pub
	Password      string // password for the amberwall user; generated when empty
}

// BootstrapResult reports what Bootstrap did.
type BootstrapResult struct {
	User, Password, CertName string
	Commands                 []string
}

// GeneratePassword returns 32 URL-safe random characters.
func GeneratePassword() (string, error) {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

// Quote wraps a value in RouterOS double quotes, whatever it holds, and
// escapes the three characters RouterOS reads inside them: \, " and $. It is
// the quoting for a value spliced into a console command: Bootstrap's
// password, and the take-over's typed admin user (M5c spec §2.4). The
// router's SSH console drops every byte outside ASCII, so a value reaches the
// router unchanged only when it is ASCII: "Küche" arrives as "Kche". The
// renderer's forceQuote is the same rule, written twice because render
// cannot import this package (master §4.3). A change to one is a change to
// both: cmd/amberwalld's TestRenderAndRouterOSEscapeValuesAlike fails until
// both are made.
func Quote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(v) + `"`
}

// SSHKeyComment is the comment Amberwall puts on its own public key. RouterOS
// takes no name argument on /user/ssh-keys import — it records the trailing
// comment from the .pub file as the key's info= (confirmed on the bench, spike
// S2) — so a fixed comment is the only handle a later bootstrap has for
// replacing the key it wrote last time instead of adding another beside it.
const SSHKeyComment = "amberwall"

// ServiceUser is the router account Amberwall makes for itself, and signs in
// as from then on.
const ServiceUser = "amberwall"

// DefaultCertName is the certificate www-ssl serves unless the router's
// settings name another: the one Bootstrap makes, and the name a router is
// adopted and rendered under when none is given. render.Params repeats it as
// a literal, because render is kept pure and does not import this package.
const DefaultCertName = "aw-rest"

// NormalizeKeyComment rewrites an authorized-keys line's trailing comment to
// SSHKeyComment. Anything that does not look like "<type> <base64> [comment]"
// is returned untouched: failing with RouterOS's own message beats uploading
// something the caller did not supply.
func NormalizeKeyComment(pub string) string {
	fields := strings.Fields(strings.TrimSpace(pub))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "ssh-") {
		return pub
	}
	return fields[0] + " " + fields[1] + " " + SSHKeyComment
}

// Bootstrap prepares an existing router for REST management without changing
// anything else: a self-signed certificate on www-ssl, the amberwall user (a
// member of RouterOS's own built-in "full" group - see the amberwall user step
// below) and its SSH key. Every command is idempotent.
func Bootstrap(ctx context.Context, s *SSH, opts BootstrapOptions) (*BootstrapResult, error) {
	if opts.CertName == "" {
		opts.CertName = DefaultCertName
	}
	if opts.CommonName == "" {
		opts.CommonName = "amberwall"
	}
	if opts.PublicKeyFile == "" {
		opts.PublicKeyFile = "amberwall.pub"
	}
	if opts.PublicKey == "" {
		return nil, fmt.Errorf("routeros: bootstrap needs a public key")
	}
	if opts.Password == "" {
		pw, err := GeneratePassword()
		if err != nil {
			return nil, err
		}
		opts.Password = pw
	}
	if err := s.Upload(ctx, opts.PublicKeyFile, []byte(NormalizeKeyComment(opts.PublicKey)+"\n")); err != nil {
		return nil, fmt.Errorf("routeros: upload public key: %w", err)
	}
	pw := Quote(opts.Password)
	// RouterOS 7 self-signs only certificates that carry key-cert-sign ("CA not
	// found" otherwise), and a failed sign leaves a key-less template behind, so
	// the guard tests for the private key and clears any template first.
	steps := []struct{ label, cmd string }{
		{"certificate", fmt.Sprintf(`:if ([:len [/certificate find name=%s private-key=yes]] = 0) do={ /certificate remove [find name=%s]; /certificate add name=%s common-name=%s days-valid=3650 key-size=2048 key-usage=key-cert-sign,digital-signature,key-encipherment,tls-server; /certificate sign %s; :delay 3s }`,
			opts.CertName, opts.CertName, opts.CertName, opts.CommonName, opts.CertName)},
		{"www-ssl", fmt.Sprintf("/ip/service set www-ssl certificate=%s disabled=no", opts.CertName)},
		// amberwall is a member of RouterOS's own built-in "full" group, not a
		// distinctly-named custom group: confirmed on the bench (Task 19 spike S3,
		// third apply, then the owner's own live experiment - /user set amberwall
		// group=full followed by /user set admin disabled=yes succeeded) that
		// RouterOS's refusal to disable the last full-access user is decided by
		// literal membership of the built-in "full" group, not by policy content -
		// a custom group with a byte-for-byte identical policy list still didn't
		// count.
		{"amberwall user", fmt.Sprintf(`:if ([:len [/user find name=amberwall]] = 0) do={ /user add name=amberwall group=full password=%s } else={ /user set amberwall group=full password=%s }`, pw, pw)},
		// Remove only the key this code wrote last time, matched by the
		// comment RouterOS recorded as info=. Keys with any other comment
		// belong to a person and are never touched — silently deleting
		// somebody's own access would be worse than the accumulation this
		// fixes. An empty [find] is a documented no-op on this build.
		//
		// Remove then import, in that order, which leaves a window with no
		// amberwall key on the router at all if the import that follows
		// fails. That is accepted rather than worked around: Bootstrap is
		// idempotent and is run again, this whole sequence runs over a
		// password session that does not depend on the key, and the other
		// order would need a second pass to tell the key just imported from
		// the one being replaced — both carry the same info= comment.
		{"old ssh key", "/user/ssh-keys remove [find user=amberwall info=" + SSHKeyComment + "]"},
		{"ssh key", fmt.Sprintf("/user/ssh-keys import public-key-file=%s user=amberwall", opts.PublicKeyFile)},
	}
	// redact strips the amberwall password, in both its raw and RouterOS-quoted forms, from a
	// router-reported error before it can reach logs or an operator's terminal: the router
	// often echoes the failing command back verbatim, and that command carries the password.
	redact := strings.NewReplacer(opts.Password, "[redacted]", pw, "[redacted]").Replace
	res := &BootstrapResult{User: ServiceUser, Password: opts.Password, CertName: opts.CertName}
	for _, st := range steps {
		if _, err := s.Exec(ctx, st.cmd); err != nil {
			return nil, fmt.Errorf("routeros: bootstrap step %s failed: %s", st.label, redact(err.Error()))
		}
		res.Commands = append(res.Commands, st.cmd)
	}
	return res, nil
}
