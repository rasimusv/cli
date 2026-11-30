package webproxy

// Tests specific to the lanes carriers against the fake relay.

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestLoadControlProgressDuringBackpressure: while one stream saturates its
// credit, another stream and session control (CLOSE) still make progress.
func TestLoadControlProgressDuringBackpressure(t *testing.T) {
	r := newRelay(t, carrierHTTPSLanes, "html")
	r.holdWindow = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Stream A: exhausts its credit and blocks.
	blocked, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocked.Close() }()
	go func() {
		_, _ = blocked.Write(bytes.Repeat([]byte("B"), initialStreamWindow+dataChunk))
	}()
	time.Sleep(200 * time.Millisecond)

	// Stream B: small interactive exchange must still complete.
	second, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	_ = second.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := second.Write([]byte("ping")); err != nil {
		t.Fatalf("control-isolated write: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(second, echo); err != nil {
		t.Fatalf("control-isolated read: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}

	// CLOSE on the blocked stream must not hang despite full queues.
	done := make(chan struct{})
	go func() {
		_ = blocked.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("CLOSE starved behind saturated data queues")
	}
}

// TestLoadManyStreams drives a burst of concurrent streams.
func TestLoadManyStreams(t *testing.T) {
	r := newRelay(t, carrierHTTPSLanes, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	const streams = 16
	var wg sync.WaitGroup
	errCh := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
			if err != nil {
				errCh <- err
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			payload := bytes.Repeat([]byte{byte('0' + i)}, 16*1024)
			if _, err := conn.Write(payload); err != nil {
				errCh <- err
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- io.ErrUnexpectedEOF
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestLanesPollAfterOpen: the mock relay answers a lane poll that precedes
// the lane's OPEN with 404, exactly like tproxy-server's PollLane. The client
// must start polling a lane only after its OPEN was acknowledged.
func TestLanesPollAfterOpen(t *testing.T) {
	r := newRelay(t, carrierHTTPSLanes, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	for i := 0; i < 8; i++ {
		if _, err := waitForEcho(t, tr, []byte("x"), 10*time.Second); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
	// The relay records requests on arrival, so their order is the wire order.
	r.mu.Lock()
	requests := append([]relayRequest(nil), r.requests...)
	r.mu.Unlock()
	opened := map[string]bool{}
	for _, req := range requests {
		if req.method != http.MethodPost {
			continue
		}
		lane := req.header.Get("X-Lane-ID")
		switch req.path {
		case r.base() + "api/v1/up":
			opened[lane] = true
		case r.base() + "api/v1/down":
			if lane != "0" && !opened[lane] {
				t.Fatalf("lane %s was polled before its OPEN was sent", lane)
			}
		}
	}
}

// TestNoGoroutineLeakPerClosedStream: a retired lane must not keep its
// loops alive until the session ends, whether the stream was closed locally
// or by the relay.
func TestNoGoroutineLeakPerClosedStream(t *testing.T) {
	const streams = 25
	cases := []struct {
		mode, loop  string
		relayClosed bool
	}{
		{carrierHTTPSLanes, "webproxy.(*httpsLanes).upLoop", false},
		{carrierHTTPSLanes, "webproxy.(*httpsLanes).upLoop", true},
		{carrierHTTPSLanes, "webproxy.(*httpsLanes).pollLoop", false},
		{carrierWebSocketLanes, "webproxy.(*wsLanes).laneWriteLoop", false},
		{carrierWebSocketLanes, "webproxy.(*wsLanes).laneWriteLoop", true},
		{carrierWebSocketLanes, "webproxy.(*wsLanes).laneReadLoop", true},
	}
	for _, tc := range cases {
		name := tc.mode + "/" + strings.TrimPrefix(tc.loop, "webproxy.(*") + "/relay-closed=" + strconv.FormatBool(tc.relayClosed)
		t.Run(name, func(t *testing.T) {
			r := newRelay(t, tc.mode, "html")
			tr := r.transport()
			defer func() { _ = tr.Close() }()
			// https-lanes keeps lane zero (session control) for the life of
			// the session; its loops are the expected survivors.
			idle := 0
			if tc.mode == carrierHTTPSLanes {
				idle = 1
			}

			conns := make([]net.Conn, streams)
			for i := range conns {
				conn, err := tr.DialContext(context.Background(), "tcp", "relay.test:443")
				if err != nil {
					t.Fatal(err)
				}
				conns[i] = conn
			}
			if tc.relayClosed {
				time.Sleep(200 * time.Millisecond) // let the lanes establish
				for i := 1; i <= streams; i++ {
					r.closeBackend(r.relaySessionOf(), uint32(i))
				}
				time.Sleep(300 * time.Millisecond) // let CLOSE reach the streams
			}
			for _, conn := range conns {
				_ = conn.Close() // what gotd does once a stream ends
			}

			// A lane's poll loop starts only once its first uplink batch is
			// acknowledged, so loops may still be appearing right after the
			// closes: wait for the count to settle, not merely to drop.
			if tc.mode == carrierHTTPSLanes {
				waitForCondition(t, 5*time.Second, func() bool {
					session := r.relaySessionOf()
					session.mu.Lock()
					defer session.mu.Unlock()
					for id := uint32(1); id <= streams; id++ {
						if lane := session.lanes[id]; lane == nil || !lane.closed {
							return false
						}
					}
					return true
				})
			}
			settleAt(t, tc.loop, idle)
		})
	}
}

// TestLanesCloseDuringBootstrapRace: the lanes carrier starts loops per
// lane, so Close racing a bootstrap must drain all of them as well.
func TestLanesCloseDuringBootstrapRace(t *testing.T) {
	for i := 0; i < 30; i++ {
		r := newRelay(t, carrierHTTPSLanes, "html")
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
		assertDrained(t, "webproxy.(*httpsLanes)")
		assertSessionsDeleted(t, r)
	}
}
