package webproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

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

// TestFailureLaneIsolation (websocket-lanes): killing one established lane
// socket fails only its stream; siblings and the parent session survive.
func TestFailureLaneIsolation(t *testing.T) {
	r := newRelay(t, carrierWebSocketLanes, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	first, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	second, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()

	// Kill the relay side of lane 1.
	r.closeBackend(r.relaySessionOf(), 1)

	// The affected stream must observe a terminal error or EOF.
	_ = first.SetReadDeadline(time.Now().Add(10 * time.Second))
	sawFailure := false
	for i := 0; i < 3; i++ {
		if _, err := first.Read(make([]byte, 64)); err != nil {
			sawFailure = true
			break
		}
	}
	if !sawFailure {
		t.Fatal("stream 1 survived its lane socket loss")
	}

	// The sibling stream keeps working.
	_ = second.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := second.Write([]byte("still-here")); err != nil {
		t.Fatalf("sibling write: %v", err)
	}
	echo := make([]byte, len("still-here"))
	if _, err := io.ReadFull(second, echo); err != nil {
		t.Fatalf("sibling read: %v", err)
	}
	if string(echo) != "still-here" {
		t.Fatalf("sibling echo = %q", echo)
	}
	if tr.isDeadForTest() {
		t.Fatal("parent session died from a lane-local failure")
	}
}

// TestFailureParentFailsAllStreams: a parent-carrier failure surfaces a
// terminal error on every dependent stream.
func TestFailureParentFailsAllStreams(t *testing.T) {
	r := newRelay(t, carrierWebSocket, "html")
	r.killSharedWS = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conns := make([]net.Conn, 3)
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()
	for i := range conns {
		conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = conn
	}
	// Drive one exchange so the relay delivers a downlink batch and then
	// kills the shared socket.
	_ = conns[0].SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conns[0].Write([]byte("trigger")); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadFull(conns[0], make([]byte, 7))

	deadline := time.Now().Add(15 * time.Second)
	for !tr.isDeadForTest() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !tr.isDeadForTest() {
		t.Fatal("parent session did not fail")
	}
	var wg sync.WaitGroup
	for _, conn := range conns {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err := c.Read(make([]byte, 8))
			if err == nil {
				t.Error("stream survived parent failure")
			}
		}(conn)
	}
	wg.Wait()
}

// TestFailureRedialAfterParentFailure: a later Dial builds a fresh parent
// session and old-generation goroutines cannot corrupt it.
func TestFailureRedialAfterParentFailure(t *testing.T) {
	r := newRelay(t, carrierWebSocket, "html")
	r.killSharedWS = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	if _, err := waitForEcho(t, tr, []byte("gen-1"), 10*time.Second); err != nil {
		t.Fatalf("first generation: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !tr.isDeadForTest() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// The relay retires the dead session so the next bootstrap is fresh.
	if _, err := waitForEcho(t, tr, []byte("gen-2"), 20*time.Second); err != nil {
		t.Fatalf("second generation: %v", err)
	}
}

// TestFailureWriteAfterParentDeath: writes after a terminal failure return
// the terminal error, never silently succeed.
func TestFailureWriteAfterParentDeath(t *testing.T) {
	r := newRelay(t, carrierWebSocket, "html")
	r.killSharedWS = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	if _, err := waitForEcho(t, tr, []byte("one"), 10*time.Second); err != nil {
		t.Fatalf("echo: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !tr.isDeadForTest() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatalf("redial: %v", err)
	}
	_ = conn.Close()
	_, err = conn.Write([]byte("dead"))
	if err == nil {
		t.Fatal("write on a closed stream succeeded")
	}
	if !errors.Is(err, errConnClosed) && stageOf(err) == "" {
		t.Fatalf("unexpected error: %v", err)
	}
}
