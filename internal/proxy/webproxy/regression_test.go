package webproxy

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCloseDuringBootstrap: Close racing an in-flight bootstrap must return
// promptly, leave no carrier goroutine behind and delete any session the
// bootstrap managed to create.
func TestCloseDuringBootstrap(t *testing.T) {
	// Slow discovery: the bootstrap is aborted mid-flight.
	t.Run("aborted discovery", func(t *testing.T) {
		r := newRelay(t, carrierHTTPS, "html")
		r.bridgeDelay = 300 * time.Millisecond
		tr := r.transport()
		dialErr := make(chan error, 1)
		go func() {
			conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
			if err == nil {
				_ = conn.Close()
			}
			dialErr <- err
		}()
		time.Sleep(20 * time.Millisecond)
		if err := closeWithin(t, tr, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := <-dialErr; err == nil {
			t.Fatal("dial succeeded on a closing transport")
		}
		assertDrained(t, "webproxy.(*httpsShared)")
		assertSessionsDeleted(t, r)
	})

	// Every interleaving of a fast bootstrap and Close.
	t.Run("race", func(t *testing.T) {
		for i := 0; i < 40; i++ {
			r := newRelay(t, carrierHTTPS, "html")
			tr := r.transport()
			dialErr := make(chan error, 1)
			go func() {
				conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
				if err == nil {
					_ = conn.Close()
				}
				dialErr <- err
			}()
			time.Sleep(time.Duration(i%4) * 500 * time.Microsecond)
			if err := closeWithin(t, tr, 3*time.Second); err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			<-dialErr
			assertDrained(t, "webproxy.(*httpsShared)")
			assertSessionsDeleted(t, r)
		}
	})
}

func (e testError) Error() string { return string(e) }

// TestDownlinkErrorStatusIsCarrierFailure: an HTTP error on a downlink poll
// is a carrier failure that names the status, not a cursor protocol error.
func TestDownlinkErrorStatusIsCarrierFailure(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.downStatusOnce = http.StatusNotFound
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = conn.Read(make([]byte, 16))
	if err == nil {
		t.Fatal("the stream survived a failing downlink poll")
	}
	if stageOf(err) != stageCarrier {
		t.Fatalf("stage = %q, want %q; error: %v", stageOf(err), stageCarrier, err)
	}
	if !strings.Contains(err.Error(), "404") {
		t.Fatalf("the status is missing from the error: %v", err)
	}
}

// TestWindowCoalescesUnderStalledUplink covers three properties at once:
// Read returns credit without blocking even when nothing can be sent; the
// returned credit is exactly the number of consumed bytes, whatever the read
// pattern; and the credit of a stream waits in a single WINDOW frame instead
// of piling up one frame per read.
func TestWindowCoalescesUnderStalledUplink(t *testing.T) {
	const wave = 50
	r := newRelay(t, carrierHTTPS, "html")
	r.stallUplinkAfterFirst = true
	r.pushOnOpen = wave
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// Odd-sized reads so that frames are consumed through several Reads.
	// Draining the queue returns the credit; with the uplink stalled it ends
	// up held at the relay. The dispatcher delivers frames one by one, so
	// the reader may drain the queue before the whole wave arrived and the
	// credit may leave in more than one WINDOW: only the total is exact.
	buf := make([]byte, 100)
	readN(t, conn, buf, wave*1024)
	stalled := uint32(0)
	waitForCondition(t, 5*time.Second, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		stalled = creditOf(r.stalledUpFrames, 1)
		return stalled > 0
	})
	if stalled > wave*1024 || stalled%1024 != 0 {
		t.Fatalf("credit returned for the first wave = %d, want a nonzero multiple of 1024 up to %d", stalled, wave*1024)
	}

	// A second wave is read while the uplink stays stalled: every Read must
	// return promptly and all credit must park in one queued WINDOW.
	session := r.relaySessionOf()
	r.pushData(session, 1, wave)
	start := time.Now()
	readN(t, conn, buf, wave*1024)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("reads stalled behind the uplink: %v", elapsed)
	}

	tr.mu.Lock()
	live := tr.session
	tr.mu.Unlock()
	q := live.impl.(*httpsShared).queue
	q.mu.Lock()
	windows, closeFrames := 0, 0
	var credit uint32
	for _, f := range q.frames {
		switch {
		case f.Type == frameWindow && f.StreamID == 1:
			windows++
			credit, _ = windowDelta(f.Payload)
		case f.Type == frameClose && f.StreamID == 1:
			closeFrames++
		}
	}
	q.mu.Unlock()
	wantQueued := 2*wave*1024 - stalled
	if windows != 1 || credit != wantQueued {
		t.Fatalf("queued WINDOW frames = %d with credit %d, want 1 with %d (the credit not yet stalled at the relay)", windows, credit, wantQueued)
	}

	// CLOSE must not wait for the stalled uplink either.
	_ = conn.SetDeadline(time.Time{})
	if err := closeWithin(t, conn, time.Second); err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	closeFrames = 0
	for _, f := range q.frames {
		if f.Type == frameClose && f.StreamID == 1 {
			closeFrames++
		}
	}
	q.mu.Unlock()
	if closeFrames != 1 {
		t.Fatalf("queued CLOSE frames = %d, want 1", closeFrames)
	}
}

// TestControlHeadroomAdmitsWorstCase: with the data partition saturated, the
// reserved headroom still admits one OPEN, one CLOSE and one coalesced
// WINDOW for every stream the session bound allows.
func TestControlHeadroomAdmitsWorstCase(t *testing.T) {
	q := newFrameQueue(globalQueueBytes, globalQueueItems, globalControlBytes, globalControlItems)
	data := frame{Type: frameData, StreamID: 1, Payload: bytes.Repeat([]byte{1}, 64<<10)}
	for q.trySend(data, false) { // saturate the data partition
	}
	for id := uint32(1); id <= maxSessionStreams; id++ {
		if !q.sendControl(frame{Type: frameOpen, StreamID: id}) ||
			!q.addWindow(id, 4096) ||
			!q.sendControl(frame{Type: frameClose, StreamID: id}) {
			t.Fatalf("control for stream %d rejected under a saturated data queue", id)
		}
	}
	if !q.addWindow(1, 1) {
		t.Fatal("a coalesced WINDOW needs no extra admission")
	}

	// A second WINDOW for the same stream is never queued.
	small := newFrameQueue(laneQueueBytes, laneQueueItems, laneControlBytes, laneControlItems)
	for i := 0; i < 1000; i++ {
		if !small.addWindow(7, 1) {
			t.Fatal("WINDOW rejected")
		}
	}
	small.mu.Lock()
	defer small.mu.Unlock()
	windows := 0
	for _, f := range small.frames {
		if f.Type == frameWindow {
			windows++
		}
	}
	if windows != 1 {
		t.Fatalf("queued WINDOW frames = %d, want 1", windows)
	}
}

// TestConcurrentDialSingleBootstrap: concurrent first dials share one
// bootstrap and one session.
func TestConcurrentDialSingleBootstrap(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.bridgeDelay = 100 * time.Millisecond
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	const dials = 12
	var wg sync.WaitGroup
	errs := make(chan error, dials)
	for i := 0; i < dials; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
			if err != nil {
				errs <- err
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n := len(r.requestsFor(http.MethodGet, r.base())); n != 1 {
		t.Fatalf("bridge document fetched %d times, want 1", n)
	}
	if n := len(r.requestsFor(http.MethodPost, r.base()+"api/v1/session")); n != 1 {
		t.Fatalf("sessions created %d times, want 1", n)
	}
}
