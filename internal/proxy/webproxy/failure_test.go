package webproxy

import (
	"context"
	"io"
	"testing"
	"time"
)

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
	r := newRelay(t, carrierHTTPS, "html")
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
	for _, mode := range allCarriers {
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
