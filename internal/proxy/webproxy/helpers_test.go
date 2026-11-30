package webproxy

import (
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

// isDeadForTest reports whether the transport has no live session
// generation.
func (t *Transport) isDeadForTest() bool {
	t.mu.Lock()
	s := t.session
	t.mu.Unlock()
	return s == nil || s.isDead()
}

// goroutinesNamed counts live goroutines whose stack contains needle.
func goroutinesNamed(needle string) int {
	buf := make([]byte, 1<<22)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), needle)
}

// closeWithin closes c and fails the computation if Close does not return
// within d.
func closeWithin(t *testing.T, c interface{ Close() error }, d time.Duration) error {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = c.Close()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-time.After(d):
		return testError("Close did not return within " + d.String())
	}
}

type testError string

// assertDrained fails if any goroutine of the named carrier loop is alive.
func assertDrained(t *testing.T, needle string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if goroutinesNamed(needle) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("carrier goroutines %q outlive Close", needle)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertSessionsDeleted fails if the relay holds a session the client never
// deleted. A session whose creation response was lost is the one exception:
// the client never learned its token.
func assertSessionsDeleted(t *testing.T, r *relay) {
	t.Helper()
	creates := len(r.requestsFor(http.MethodPost, r.base()+"api/v1/session"))
	deletes := len(r.requestsFor(http.MethodDelete, r.base()+"api/v1/session"))
	if deletes > creates {
		t.Fatalf("session deleted %d times but created %d times", deletes, creates)
	}
	if creates-deletes > 1 {
		t.Fatalf("%d sessions were created but never deleted", creates-deletes)
	}
}

// creditOf sums the WINDOW deltas the relay received for a stream.
func creditOf(frames []frame, streamID uint32) uint32 {
	var total uint32
	for _, f := range frames {
		if f.Type == frameWindow && f.StreamID == streamID {
			d, _ := windowDelta(f.Payload)
			total += d
		}
	}
	return total
}

func readN(t *testing.T, conn net.Conn, buf []byte, total int) {
	t.Helper()
	got := 0
	for got < total {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read at %d/%d: %v", got, total, err)
		}
		got += n
	}
}

// settleAt waits until exactly want goroutines named needle are alive and
// the count stays there for a quiet period.
func settleAt(t *testing.T, needle string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	quietStart := time.Time{}
	for {
		n := goroutinesNamed(needle)
		switch {
		case n == want && quietStart.IsZero():
			quietStart = time.Now()
		case n != want:
			quietStart = time.Time{}
		case time.Since(quietStart) >= 300*time.Millisecond:
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d %s goroutines remain, want exactly %d", n, needle, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitForCondition(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within " + d.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
