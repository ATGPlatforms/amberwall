// Package sshtest runs a minimal SSH server for routeros tests. It supports
// password auth and public-key auth, "exec" requests answered by Server.Exec,
// and interactive "shell" sessions with a PTY handled by Server.Shell.
package sshtest

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Server is a minimal in-process SSH server for routeros tests. Exec answers
// "exec" requests; Shell, if set, handles interactive "shell" sessions. Files
// uploaded with "scp -t <name>" are kept and returned by File; SetFile seeds a
// file served back over "scp -f <name>", RemoveFile takes one away again; as
// on RouterOS, an scp command with any other flag makes the exec request
// itself fail.
//
// Either password or public-key auth is accepted. Any key is accepted, and
// the last one offered is recorded in OfferedKey: whether a real router would
// take a given key is RouterOS's business, and this server exists so the
// client's own key path executes rather than being stubbed out. RejectKeys
// refuses every key instead, as a router that no longer accepts Amberwall's
// key does; KeyStall holds a key sign-in unanswered, as a router that stops
// answering after its host key was accepted does. Every password sign-in is
// recorded too, by its login name and never its password, accepted or
// refused, and PasswordAttempts returns them: a test can show that no
// password was offered at all.
//
// A "shell" (PTY) request is only accepted from a connection whose username
// ends in "+ct", mirroring real RouterOS: logging in as the plain user and
// requesting a vt100 PTY makes RouterOS 7.24.1's console query terminal
// capabilities that go unanswered and it never proceeds
// (internal/routeros/safemode.go dials a second, "+ct"-suffixed connection to
// avoid that). "exec" requests accept the plain user, unchanged. ExecUser and
// ShellUser record the last authenticated username seen on each kind of
// session so tests can assert which connection each request went out on.
type Server struct {
	Addr               string
	HostKeyFingerprint string
	Exec               func(cmd string) (string, int)
	Shell              func(in io.Reader, out io.Writer)
	SCPError           string        // when set, every scp transfer is rejected with this message
	SCPRefuseFile      string        // when set alongside SCPError, only a transfer to/from this name is rejected
	SCPStall           chan struct{} // when non-nil, a source transfer blocks on it before the header
	SCPNoExitStatus    bool          // when true, a source transfer closes the channel without sending "exit-status"
	ExecNoExitStatus   bool          // when true, an exec session closes the channel without sending "exit-status", as a router rebooting under the command does
	RejectKeys         bool          // when true, every public key is refused; OfferedKey still records it
	KeyStall           chan struct{} // when non-nil, a public-key sign-in blocks on it before it is answered
	ExecUser           string
	ShellUser          string
	// OfferedKey is the last public key a client authenticated with, in
	// authorized-keys form. Empty until one does.
	OfferedKey string

	listener net.Listener
	mu       sync.Mutex
	files    map[string][]byte
	commands []string
	// passwordUsers is OfferedKey's counterpart for passwords: the login
	// name of every password sign-in, in order. A slice the server's own
	// goroutines append to, so it is read through PasswordAttempts.
	passwordUsers []string
	// keyOnly is SetKeyOnly's switch, read as each connection begins.
	keyOnly bool
}

// Start listens on 127.0.0.1 and serves until the test ends.
func Start(t testing.TB, password string) *Server {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(signer.PublicKey().Marshal())
	s := &Server{HostKeyFingerprint: hex.EncodeToString(sum[:]), Exec: func(string) (string, int) { return "", 0 }, files: map[string][]byte{}}
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		s.mu.Lock()
		s.passwordUsers = append(s.passwordUsers, meta.User())
		s.mu.Unlock()
		if string(pw) != password {
			return nil, fmt.Errorf("bad password")
		}
		return nil, nil
	}}
	// Any key is accepted, and recorded, unless RejectKeys is set. Tests
	// assert *which* key was offered, through OfferedKey; see the type
	// comment for why the fake enforces no authorisation of its own.
	cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		s.mu.Lock()
		s.OfferedKey = string(ssh.MarshalAuthorizedKey(key))
		reject, stall := s.RejectKeys, s.KeyStall
		s.mu.Unlock()
		if stall != nil {
			<-stall
		}
		if reject {
			return nil, fmt.Errorf("key refused")
		}
		return nil, nil
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.listener, s.Addr = ln, ln.Addr().String()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(conn, cfg)
		}
	}()
	return s
}

func (s *Server) handle(conn net.Conn, cfg *ssh.ServerConfig) {
	s.mu.Lock()
	keyOnly := s.keyOnly
	s.mu.Unlock()
	if keyOnly {
		// A server lists the methods it has a callback for.
		c := *cfg
		c.PasswordCallback = nil
		cfg = &c
	}
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sconn.Close() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go s.session(ch, creqs, sconn.User())
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request, user string) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "pty-req", "env":
			_ = req.Reply(true, nil)
		case "exec":
			s.mu.Lock()
			s.ExecUser = user
			s.mu.Unlock()
			var payload struct{ Cmd string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			s.mu.Lock()
			s.commands = append(s.commands, payload.Cmd)
			s.mu.Unlock()
			if strings.HasPrefix(payload.Cmd, "scp ") {
				s.scp(ch, req, payload.Cmd)
				return
			}
			_ = req.Reply(true, nil)
			out, status := s.Exec(payload.Cmd)
			io.WriteString(ch, out)
			if !s.ExecNoExitStatus {
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
			}
			return
		case "shell":
			if !strings.HasSuffix(user, "+ct") {
				_ = req.Reply(false, nil)
				return
			}
			s.mu.Lock()
			s.ShellUser = user
			s.mu.Unlock()
			_ = req.Reply(true, nil)
			if s.Shell != nil {
				s.Shell(ch, ch)
			}
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// scp is RouterOS 7.14's SCP as observed: only "scp -t <name>" (sink, upload)
// and "scp -f <name>" (source, download) are accepted, with an optional "p"
// in the flag; any other flag — go-scp's "-qt" included — fails the exec
// request outright.
func (s *Server) scp(ch ssh.Channel, req *ssh.Request, cmd string) {
	f := strings.Fields(cmd)
	if len(f) != 3 {
		_ = req.Reply(false, nil)
		return
	}
	switch f[1] {
	case "-t", "-pt":
		s.scpSink(ch, req, f[2])
	case "-f", "-pf":
		s.scpSource(ch, req, f[2])
	default:
		_ = req.Reply(false, nil)
	}
}

// scpSink is the sink arm of scp (upload): the file is stored under target,
// the name given on the command line, not the one in the protocol header.
func (s *Server) scpSink(ch ssh.Channel, req *ssh.Request, target string) {
	_ = req.Reply(true, nil)
	status := 1
	defer func() {
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
	}()
	r := bufio.NewReader(ch)
	_, _ = ch.Write([]byte{0})
	header, err := r.ReadString('\n')
	if err != nil {
		return
	}
	var mode, name string
	var size int
	if _, err := fmt.Sscanf(header, "C%s %d %s", &mode, &size, &name); err != nil {
		_, _ = ch.Write([]byte("\x02scp: bad header\n"))
		return
	}
	if msg := s.refusalFor(target); msg != "" {
		_, _ = ch.Write([]byte("\x02" + msg + "\n"))
		return
	}
	_, _ = ch.Write([]byte{0})
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return
	}
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return
	}
	s.mu.Lock()
	s.files[strings.Trim(target, `"`)] = data
	s.mu.Unlock()
	_, _ = ch.Write([]byte{0})
	status = 0
}

// scpSource is the mirror of scpSink: wait for the sink's ready ack, send the
// C header, the payload and the trailing zero, then wait for the final ack.
// If SCPNoExitStatus is set, the session ends by closing the channel with no
// "exit-status" request at all, so a test can drive the client's Download
// through the one code path where the transfer itself fully succeeded but the
// SSH library's Session.Wait still reports a (harmless) *ssh.ExitMissingError.
func (s *Server) scpSource(ch ssh.Channel, req *ssh.Request, name string) {
	_ = req.Reply(true, nil)
	status := 1
	defer func() {
		if s.SCPNoExitStatus {
			return
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
	}()
	r := bufio.NewReader(ch)
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return
	}
	if s.SCPStall != nil {
		<-s.SCPStall
	}
	s.mu.Lock()
	data, ok := s.files[strings.Trim(name, `"`)]
	s.mu.Unlock()
	if msg := s.refusalFor(name); msg != "" {
		_, _ = ch.Write([]byte("\x02" + msg + "\n"))
		return
	}
	if !ok {
		_, _ = ch.Write([]byte("\x02scp: " + name + ": No such file or directory\n"))
		return
	}
	if _, err := fmt.Fprintf(ch, "C0644 %d %s\n", len(data), name); err != nil {
		return
	}
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return
	}
	if _, err := ch.Write(data); err != nil {
		return
	}
	if _, err := ch.Write([]byte{0}); err != nil {
		return
	}
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return
	}
	status = 0
}

// refusalFor reports the message a scp transfer to or from name should be
// rejected with, or "" to let it through. SCPRefuseFile, when set, narrows
// SCPError to just that one name — every other transfer in the same session
// goes through normally — so a test can make one specific upload in a
// sequence fail without also failing the ones before it. SCPRefuseFile left
// empty keeps the older, blanket behaviour: SCPError alone rejects every
// transfer.
func (s *Server) refusalFor(name string) string {
	s.mu.Lock()
	errMsg, only := s.SCPError, s.SCPRefuseFile
	s.mu.Unlock()
	if errMsg == "" {
		return ""
	}
	if only != "" && strings.Trim(name, `"`) != only {
		return ""
	}
	return errMsg
}

// File returns a file received over scp.
func (s *Server) File(name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.files[name]
	return b, ok
}

// SetFile seeds a file the server will serve over "scp -f". Upload
// (Server.scp's sink arm) writes into the same map, so a test can round-trip.
func (s *Server) SetFile(name string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		s.files = map[string][]byte{}
	}
	s.files[name] = data
}

// Close stops accepting connections and drops the listener, so a client that
// dials afterwards sees exactly what a rebooting router looks like from the
// other end: the connection refused. Start already closes the listener when the
// test ends, and closing twice is harmless.
func (s *Server) Close() { _ = s.listener.Close() }

// Commands returns every exec request the server has been asked for, in order,
// scp transfers included. It is a copy under the server's own lock, so a test
// may read it while a session is still running.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// PasswordAttempts returns the login name of every password sign-in a client
// has tried, accepted or refused, in order. The passwords themselves are not
// kept. Like Commands it is a copy under the server's own lock, so a test may
// read it while a session is still running.
func (s *Server) PasswordAttempts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.passwordUsers...)
}

// SetKeyOnly makes the server ask for no password from the next connection
// on, as RouterOS does for an account that holds a key: it lists only
// publickey. It is set under the server's own lock, because a connection
// reads it before anything orders that read after a test's write.
func (s *Server) SetKeyOnly(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyOnly = on
}

// RemoveFile deletes a file from the store, the way "/file remove" does on the
// router. An Exec handler modelling that command calls it so a test asserting
// what a job left behind is asserting about a file store that can actually
// lose a file.
func (s *Server) RemoveFile(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.files, name)
}
