package webproxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCarrierEcho exercises every carrier mode end to end against the local
// TLS relay: dial, write, read the echo, close, transport close.
func TestCarrierEcho(t *testing.T) {
	for _, mode := range []string{carrierHTTPS, carrierHTTPSLanes, carrierWebSocket, carrierWebSocketLanes} {
		t.Run(mode, func(t *testing.T) {
			r := newRelay(t, mode, "html")
			tr := r.transport()
			defer func() { _ = tr.Close() }()

			payload := []byte("hello web proxy")
			got, err := waitForEcho(t, tr, payload, 10*time.Second)
			if err != nil {
				t.Fatalf("echo: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
		})
	}
}

// TestCarrierEchoRecoveryProfile repeats the echo against the Telemt
// recovery-JSON discovery profile.
func TestCarrierEchoRecoveryProfile(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "recovery")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	payload := []byte("telemt profile")
	got, err := waitForEcho(t, tr, payload, 10*time.Second)
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, want %q", string(payload), string(got))
	}
}

// TestCarrierBasePath runs the full flow against a base-path deployment.
func TestCarrierBasePath(t *testing.T) {
	for _, mode := range []string{carrierHTTPS, carrierHTTPSLanes, carrierWebSocket, carrierWebSocketLanes} {
		t.Run(mode, func(t *testing.T) {
			r := newRelay(t, mode, "html")
			r.basePath = "telegram/web"
			tr := r.transport()
			defer func() { _ = tr.Close() }()

			got, err := waitForEcho(t, tr, []byte("path"), 10*time.Second)
			if err != nil {
				t.Fatalf("echo: %v", err)
			}
			if string(got) != "path" {
				t.Fatalf("echo = %q", got)
			}
		})
	}
}

// TestCarrierMultipleStreams checks that several logical connections share
// one parent session and progress independently.
func TestCarrierMultipleStreams(t *testing.T) {
	for _, mode := range []string{carrierHTTPS, carrierHTTPSLanes, carrierWebSocket, carrierWebSocketLanes} {
		t.Run(mode, func(t *testing.T) {
			r := newRelay(t, mode, "html")
			tr := r.transport()
			defer func() { _ = tr.Close() }()

			const n = 4
			var wg sync.WaitGroup
			errs := make(chan error, n)
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					payload := []byte(strings.Repeat("a", 100+i))
					conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
					if err != nil {
						errs <- err
						return
					}
					defer func() { _ = conn.Close() }()
					_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
					if _, err := conn.Write(payload); err != nil {
						errs <- err
						return
					}
					got := make([]byte, len(payload))
					if _, err := io.ReadFull(conn, got); err != nil {
						errs <- err
						return
					}
					if !bytes.Equal(got, payload) {
						errs <- io.ErrUnexpectedEOF
					}
				}(i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}

			// One parent session for all streams.
			if len(r.requestsFor(http.MethodPost, "/api/v1/session")) != 1 {
				t.Fatal("expected exactly one session creation for concurrent streams")
			}
		})
	}
}

// TestCarrierCreateRetryDroppedResponse verifies byte-identical session
// creation retry after a lost response.
func TestCarrierCreateRetryDroppedResponse(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.dropCreateOnce = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	if _, err := waitForEcho(t, tr, []byte("retry"), 15*time.Second); err != nil {
		t.Fatalf("echo: %v", err)
	}
	r.mu.Lock()
	bodies := append([]string(nil), r.seenCreateBodies...)
	r.mu.Unlock()
	if len(bodies) < 2 {
		t.Fatalf("expected the creation request to be retried, saw %d", len(bodies))
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatal("creation retry was not byte-identical")
		}
	}
}

// TestCarrierPingPong verifies session-level PING handling on stream zero
// through the down channel.
func TestCarrierPingPong(t *testing.T) {
	for _, mode := range []string{carrierHTTPS, carrierHTTPSLanes, carrierWebSocket} {
		t.Run(mode, func(t *testing.T) {
			r := newRelay(t, mode, "html")
			r.pingOnDown = true
			tr := r.transport()
			defer func() { _ = tr.Close() }()

			if _, err := waitForEcho(t, tr, []byte("p"), 10*time.Second); err != nil {
				t.Fatalf("echo: %v", err)
			}
			// The PONG must reach the relay through the up channel.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				r.mu.Lock()
				ponged := false
				for _, req := range r.requests {
					_ = req
				}
				// Detect via session applyClientFrames side effect: reuse requests log of up bodies.
				ponged = r.pongSeen
				r.mu.Unlock()
				if ponged {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatal("PONG was never delivered")
		})
	}
}

// TestCarrierRedirectRejected: bridge documents must not redirect.
func TestCarrierRedirectRejected(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.redirectBridge = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	_, err := waitForEcho(t, tr, []byte("x"), 5*time.Second)
	if err == nil {
		t.Fatal("redirected bridge document was accepted")
	}
	if Stage(err) != stageDiscovery {
		t.Fatalf("stage = %q, want discovery; err %v", Stage(err), err)
	}
}

// TestCarrierOversizedBridgeRejected bounds discovery memory.
func TestCarrierOversizedBridgeRejected(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.oversizeBridge = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	_, err := waitForEcho(t, tr, []byte("x"), 5*time.Second)
	if err == nil {
		t.Fatal("oversized bridge document was accepted")
	}
}

// TestCarrierInvalidTLS verifies that an untrusted relay certificate fails
// discovery with a network/TLS error.
func TestCarrierInvalidTLS(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	// A client that routes to this relay but trusts a different CA.
	foreign := newTestCA(t)
	tr, err := NewTransport(r.link(""), Options{Client: r.clientWithCA(foreign)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	_, err = waitForEcho(t, tr, []byte("x"), 5*time.Second)
	if err == nil {
		t.Fatal("untrusted TLS certificate was accepted")
	}
	if s := Stage(err); s != stageNetwork && s != stageDiscovery {
		t.Fatalf("stage = %q, err %v", s, err)
	}
	if strings.Contains(err.Error(), "bridge=") {
		t.Fatalf("error leaks the capability query: %v", err)
	}
}

// TestCarrierNoCookiesOrQueryOnCarrier asserts the hardened request shape.
func TestCarrierNoCookiesOrQueryOnCarrier(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	if _, err := waitForEcho(t, tr, []byte("x"), 10*time.Second); err != nil {
		t.Fatalf("echo: %v", err)
	}
	for _, req := range r.requests {
		if req.query != "" && !strings.HasPrefix(req.path, r.base()) {
			t.Fatalf("carrier request carried a query: %s?%s", req.path, req.query)
		}
		if req.header.Get("Cookie") != "" {
			t.Fatal("carrier request carried cookies")
		}
	}
}

// TestCarrierWrongAckFailsSession: an ack that does not match the sent
// sequence is a protocol violation.
func TestCarrierWrongAckFailsSession(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.wrongAckOnce = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, werr := conn.Write([]byte("x"))
	if werr != nil {
		t.Fatalf("write: %v", werr)
	}
	// The next read must fail once the session dies on the wrong ack.
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("session survived a wrong uplink ack")
	}
}

// TestCarrierWrongCursorFailsSession mirrors the ack test for the downlink.
func TestCarrierWrongCursorFailsSession(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.wrongCursorOnce = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Either the first read fails with the cursor violation or the data is
	// delivered first and every later read fails; both prove detection.
	deadline := time.Now().Add(10 * time.Second)
	failed := false
	for time.Now().Before(deadline) {
		if _, err := conn.Read(make([]byte, 8)); err != nil {
			failed = true
			break
		}
	}
	if !failed {
		t.Fatal("session survived a wrong downlink cursor")
	}
	if !tr.isDeadForTest() {
		t.Fatal("session generation did not fail on protocol violation")
	}
}

// TestCarrierCleanupDeletesSession: transport close sends the authenticated
// DELETE exactly once.
func TestCarrierCleanupDeletesSession(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	if _, err := waitForEcho(t, tr, []byte("x"), 10*time.Second); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if n := len(r.requestsFor(http.MethodDelete, r.base()+"api/v1/session")); n != 1 {
		t.Fatalf("session DELETE count = %d, want 1", n)
	}
}

// TestCarrierSharedWSLossFailsStreams: a lost multiplexed WebSocket is a
// parent failure; a later dial opens a fresh session.
func TestCarrierSharedWSLossFailsStreams(t *testing.T) {
	r := newRelay(t, carrierWebSocket, "html")
	r.killSharedWS = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	if _, err := waitForEcho(t, tr, []byte("one"), 10*time.Second); err != nil {
		t.Fatalf("first echo: %v", err)
	}
	// The socket dies after the first downlink batch.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if tr.isDeadForTest() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !tr.isDeadForTest() {
		t.Fatal("session did not fail after websocket loss")
	}
	// A new dial creates a fresh session generation.
	if _, err := waitForEcho(t, tr, []byte("two"), 15*time.Second); err != nil {
		t.Fatalf("second echo after recovery: %v", err)
	}
	if n := len(r.requestsFor(http.MethodPost, "/api/v1/session")); n < 2 {
		t.Fatalf("session creations = %d, want >= 2", n)
	}
}
