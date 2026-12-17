package routeros

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// testKeyPEM returns a fresh ed25519 private key in the PEM form of the
// stored router.ssh_key, for a key-only sign-in like routerManager.dialSSH's.
func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "amberwall")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

// silentListener accepts TCP connections and never speaks SSH on them.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			if _, err := ln.Accept(); err != nil {
				return
			}
		}
	}()
	return ln.Addr().String()
}

func wantSSHFailure(t *testing.T, err error, want SSHFailure) {
	t.Helper()
	if err == nil {
		t.Fatalf("DialSSH succeeded, want it to fail as %q", want)
	}
	if got := ClassifySSHError(err); got != want {
		t.Errorf("ClassifySSHError(%v) = %q, want %q", err, got, want)
	}
}

// TestSSHRefusedKeyIsAuthRefused: the router shows the pinned host key, then
// refuses Amberwall's key. DialSSH tells that apart by its own flag, set once
// the host key is accepted, and never by reading x/crypto's text (spec §3.1).
func TestSSHRefusedKeyIsAuthRefused(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	srv.RejectKeys = true
	_, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall",
		PrivateKey: testKeyPEM(t), HostKeyFingerprint: srv.HostKeyFingerprint, Timeout: 5 * time.Second})
	var refused *AuthRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("err = %v (%T), want a *AuthRefusedError inside it", err, err)
	}
	if got := ClassifySSHError(err); got != SSHFailureAuthRefused {
		t.Errorf("ClassifySSHError(%v) = %q, want %q", err, got, SSHFailureAuthRefused)
	}
	// The dial had no password, so none can have gone unasked for.
	if refused.PasswordNotOffered {
		t.Errorf("PasswordNotOffered = true for a dial with no password")
	}
	// The words stay x/crypto's own: internal/takeover's authRefused reads them.
	if !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("err = %q, want x/crypto's words kept", err)
	}
}

// TestSSHUnreachableIsClassified: nothing answering, and an answer that
// stops, both read as unreachable. The last case stalls after the host key
// was accepted: a network error there is still unreachable, never a refused
// key.
func TestSSHUnreachableIsClassified(t *testing.T) {
	t.Run("nothing listens", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		_, err = DialSSH(context.Background(), SSHConfig{Host: addr, User: "amberwall",
			PrivateKey: testKeyPEM(t), Timeout: 2 * time.Second})
		wantSSHFailure(t, err, SSHFailureUnreachable)
	})
	t.Run("the handshake never starts", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, err := DialSSH(ctx, SSHConfig{Host: silentListener(t), User: "amberwall", PrivateKey: testKeyPEM(t)})
		wantSSHFailure(t, err, SSHFailureUnreachable)
	})
	t.Run("sign-in stalls after the host key is accepted", func(t *testing.T) {
		srv := sshtest.Start(t, "secret")
		stall := make(chan struct{})
		defer close(stall)
		srv.KeyStall = stall
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, err := DialSSH(ctx, SSHConfig{Host: srv.Addr, User: "amberwall",
			PrivateKey: testKeyPEM(t), HostKeyFingerprint: srv.HostKeyFingerprint})
		wantSSHFailure(t, err, SSHFailureUnreachable)
	})
}

// TestSSHAHangUpBeforeTheHostKeyIsNotARefusal: a peer that hangs up before
// it shows a host key never saw Amberwall's key, so it did not refuse it.
// Its error is not a network error either: only the flag keeps it from
// reading as a refused key.
func TestSSHAHangUpBeforeTheHostKeyIsNotARefusal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Read the client's version line first, so that nothing unread
			// turns the close into a reset, then hang up without a word.
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_ = conn.Close()
		}
	}()
	_, err = DialSSH(context.Background(), SSHConfig{Host: ln.Addr().String(), User: "amberwall",
		PrivateKey: testKeyPEM(t), Timeout: 2 * time.Second})
	wantSSHFailure(t, err, SSHFailureOther)
}

// TestClassifySSHErrorReadsDeadlines: the spec's "a timeout or
// os.ErrDeadlineExceeded" also holds bare, outside a *net.OpError.
func TestClassifySSHErrorReadsDeadlines(t *testing.T) {
	for _, err := range []error{
		os.ErrDeadlineExceeded,
		fmt.Errorf("ssh: handshake failed: %w", os.ErrDeadlineExceeded),
		fmt.Errorf("ssh: handshake failed: %w", context.DeadlineExceeded),
	} {
		if got := ClassifySSHError(err); got != SSHFailureUnreachable {
			t.Errorf("ClassifySSHError(%v) = %q, want %q", err, got, SSHFailureUnreachable)
		}
	}
}
