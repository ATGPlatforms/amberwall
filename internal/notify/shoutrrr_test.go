package notify

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestShoutrrrSenderDeliversToAWebhook(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	url := "generic+" + srv.URL + "/hook?template=json"
	s := NewShoutrrrSender()
	err := s.Send(context.Background(), url, Message{AlarmType: "test", Title: "Amberwall test", Body: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-got:
		if !strings.Contains(body, "hello") {
			t.Fatalf("webhook body = %q", body)
		}
	default:
		t.Fatal("webhook never called")
	}
}

// closedAddr binds a listener and immediately frees it, returning an
// address guaranteed to refuse the next connection attempt — a fast,
// deterministic stand-in for "the webhook host is unreachable" that needs
// no network access.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// I2 (whole-branch review): a failing send must never hand the channel's
// secret URL (host or token) back to the caller — shoutrrr's transport
// error embeds the full request URL verbatim.
func TestRouterTestSanitizesChannelURLFromError(t *testing.T) {
	addr := closedAddr(t)
	token := "SECRETTOKEN123"
	chURL := "generic+http://" + addr + "/hook?token=" + token + "&template=json"
	r := NewRouter(NewShoutrrrSender())
	err := r.Test(context.Background(), Channel{ID: 1, Name: "phone", URL: chURL})
	if err == nil {
		t.Fatal("want an error dialing a closed port")
	}
	msg := err.Error()
	if strings.Contains(msg, token) {
		t.Fatalf("Test error leaked the token: %q", msg)
	}
	if strings.Contains(msg, addr) {
		t.Fatalf("Test error leaked the host: %q", msg)
	}
	if strings.Contains(msg, chURL) {
		t.Fatalf("Test error leaked the full channel URL: %q", msg)
	}
}

// Same guarantee on the Dispatch path (real alarm delivery), which wraps
// the send error with the channel name — that wrapping must not reintroduce
// the URL.
func TestRouterDispatchSanitizesChannelURLFromError(t *testing.T) {
	addr := closedAddr(t)
	token := "SECRETTOKEN456"
	chURL := "generic+http://" + addr + "/hook?token=" + token + "&template=json"
	r := NewRouter(NewShoutrrrSender())
	r.SetChannels([]Channel{{ID: 1, Name: "phone", URL: chURL}})
	errs := r.Dispatch(context.Background(), Message{AlarmType: "new_device", Title: "t"})
	if len(errs) != 1 {
		t.Fatalf("errs = %v, want exactly 1", errs)
	}
	msg := errs[0].Error()
	if strings.Contains(msg, token) || strings.Contains(msg, addr) || strings.Contains(msg, chURL) {
		t.Fatalf("Dispatch error leaked the channel URL: %q", msg)
	}
}

// I7 (whole-branch review): shoutrrr's generic service has no HTTP timeout
// of its own, so Send must honour ctx itself rather than block until the
// server responds (or never does).
func TestShoutrrrSenderHonoursContextDeadline(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		<-block // never respond on its own
	}))
	defer srv.Close()
	defer close(block) // unblock the handler so Close() above doesn't hang (LIFO: runs first)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	s := NewShoutrrrSender()
	start := time.Now()
	err := s.Send(ctx, "generic+"+srv.URL+"/hook?template=json", Message{AlarmType: "test", Title: "t"})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Send took %v to return, want it bounded by the 200ms context deadline", elapsed)
	}
}

// TestShoutrrrSenderGivesUpOnAServerThatNeverAnswers is launch-safety spec
// S2: shoutrrr's generic webhook sent with a client that had no timeout, and
// Send bounded only its own wait, so a host that never answers kept a
// goroutine and a connection for every push. The client now ends the request
// itself, so Send returns long before the caller's deadline, and nothing is
// left running.
func TestShoutrrrSenderGivesUpOnAServerThatNeverAnswers(t *testing.T) {
	defer func(d time.Duration) { sendTimeout = d }(sendTimeout)
	sendTimeout = 300 * time.Millisecond
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// Read the whole body first: only then does the server watch for
		// the client going, and end r's context when it does.
		_, _ = io.Copy(io.Discard, r.Body)
		select { // never answers; the handler ends when the client goes
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release) // LIFO: runs before Close, so Close never waits on the handler
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	err := NewShoutrrrSender().Send(ctx, "generic+"+srv.URL+"/hook?template=json", Message{AlarmType: "test", Title: "t"})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Send to a server that never answers returned no error")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Send took %v, want about the client's %v, well inside the caller's 10s", elapsed, sendTimeout)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("%d goroutines 5s after Send returned, want %d at most: the request is still running", n, before)
	}
}
