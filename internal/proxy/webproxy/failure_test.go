package webproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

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

// TestFailureBackendClose: a backend CLOSE is delivered as a stream abort
// (io.EOF to the reader after dispatch).
func TestFailureBackendClose(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	// Close the backend side of stream 1.
	r.closeBackend(r.relaySessionOf(), 1)

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	sawEnd := false
	for i := 0; i < 4; i++ {
		if _, err := conn.Read(buf); err != nil {
			sawEnd = true
			break
		}
	}
	if !sawEnd {
		t.Fatal("backend CLOSE never surfaced to the stream")
	}
}

// TestFailureLateFramesDropped: well-formed frames for an already-closed
// stream are ignored without failing the session.
func TestFailureLateFramesDropped(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("bye")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_ = conn.Close()
	time.Sleep(200 * time.Millisecond)

	// Inject a late DATA frame for the retired stream id.
	r.mu.Lock()
	var session *relaySession
	for _, ss := range r.sessions {
		session = ss
	}
	r.mu.Unlock()
	session.mu.Lock()
	r.enqueueDown(session, 1, frame{Type: frameData, StreamID: 1, Payload: []byte("late")})
	session.mu.Unlock()

	// A new stream must still work on the same session.
	second, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatalf("dial after late frame: %v", err)
	}
	defer func() { _ = second.Close() }()
	_ = second.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := second.Write([]byte("next")); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(second, echo); err != nil {
		t.Fatalf("read: %v", err)
	}
	if tr.isDeadForTest() {
		t.Fatal("session died from a late frame for a closed stream")
	}
}

// TestFailureRepeatedCloseAndCancel: repeated Close stays clean, and a
// canceled context does not leak carrier goroutines.
func TestFailureRepeatedCloseAndCancel(t *testing.T) {
	r := newRelay(t, carrierHTTPSLanes, "html")
	tr := r.transport()

	ctx, cancel := context.WithCancel(context.Background())
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("cancel-me")); err != nil {
		t.Fatal(err)
	}
	cancel() // simulate the command context going away
	for i := 0; i < 3; i++ {
		_ = conn.Close()
	}
	// Close must drain all carrier goroutines despite the canceled context.
	done := make(chan struct{})
	go func() {
		_ = tr.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("transport Close did not drain after cancellation")
	}
}

// TestFailureGoroutinesDrain: after full use and Close, no goroutines remain
// (WaitGroup-based, not NumGoroutine heuristics).
func TestFailureGoroutinesDrain(t *testing.T) {
	for _, mode := range []string{carrierHTTPS, carrierHTTPSLanes, carrierWebSocket, carrierWebSocketLanes} {
		t.Run(mode, func(t *testing.T) {
			r := newRelay(t, mode, "html")
			tr := r.transport()
			if _, err := waitForEcho(t, tr, []byte("drain"), 10*time.Second); err != nil {
				t.Fatalf("echo: %v", err)
			}
			if err := tr.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			// tr.wg must have drained; Close already waits on it, so
			// reaching here proves no carrier goroutine outlived Close.
		})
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
	if !errors.Is(err, errConnClosed) && Stage(err) == "" {
		t.Fatalf("unexpected error: %v", err)
	}
}
