package webproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// errNetTimeout accepts any error implementing net.Error.
func isNetTimeout(err error) bool {
	var ne net.Error
	return err != nil && errAs(err, &ne) && ne.Timeout()
}

func errAs(err error, target any) bool {
	switch t := target.(type) {
	case *net.Error:
		if e, ok := err.(net.Error); ok {
			*t = e
			return true
		}
	}
	type as interface{ As(any) bool }
	if a, ok := err.(as); ok {
		return a.As(target)
	}
	return false
}

// TestConnPartialIO: Read and Write must report exact progress.
func TestConnPartialIO(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	payload := bytes.Repeat([]byte("z"), 200_000)
	go func() {
		buf := make([]byte, 7) // tiny reads force partial frame consumption
		var got int
		for got < len(payload) {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			got += n
		}
	}()
	written := 0
	for written < len(payload) {
		chunk := 3333
		if remaining := len(payload) - written; remaining < chunk {
			chunk = remaining
		}
		n, err := conn.Write(payload[written : written+chunk])
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		if n <= 0 || n > chunk {
			t.Fatalf("write progress = %d", n)
		}
		written += n
	}
}

// TestConnDeadlines exercises set/change/lift while blocked, and net.Error
// timeout semantics.
func TestConnDeadlines(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	// holdWindow: the relay grants no credit, so the second 4 MiB+ write
	// blocks on exhausted send credit.
	r.holdWindow = true
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Read deadline on an empty stream.
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = conn.Read(make([]byte, 16))
	if !isNetTimeout(err) {
		t.Fatalf("read err = %v, want timeout", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout fired after %v", elapsed)
	}

	// Extending the deadline while blocked must take effect.
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	}()
	_, err = conn.Read(make([]byte, 16))
	if !isNetTimeout(err) {
		t.Fatalf("read err = %v, want timeout after extension", err)
	}

	// Lifting the deadline keeps the conn usable.
	_ = conn.SetReadDeadline(time.Time{})
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatalf("write after deadline lift: %v", err)
	}
}

// TestConnCloseUnblocksReadWriter: Close must release blocked readers and
// writers and be idempotent.
func TestConnCloseUnblocksReadWriter(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}

	readerDone := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 16))
		readerDone <- err
	}()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	for i := 0; i < 3; i++ {
		if err := conn.Close(); err != nil {
			t.Fatalf("close #%d: %v", i, err)
		}
	}
	select {
	case err := <-readerDone:
		if err == nil {
			t.Fatal("blocked reader returned no error on Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock the reader")
	}
}

// TestConnWriteBoundaryOnTimeout: after a partial-accept timeout the caller
// must never be able to double-send accepted bytes.
func TestConnWriteBoundaryOnTimeout(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.holdWindow = true // no credit comes back
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// First window is 4 MiB; a larger write blocks mid-way.
	big := bytes.Repeat([]byte("w"), initialStreamWindow+dataChunk)
	_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	n, err := conn.Write(big)
	if err == nil {
		t.Fatalf("expected timeout, wrote all %d bytes", n)
	}
	if !isNetTimeout(err) {
		t.Fatalf("err = %v, want timeout", err)
	}
	if n <= 0 || n > initialStreamWindow {
		t.Fatalf("accepted prefix = %d, want within (0, window]", n)
	}

	// The remainder was never accepted: a bounded retry must report its own
	// partial progress without exceeding the total credit. No byte may be
	// accepted twice, so the sum stays within the window.
	_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	n2, err2 := conn.Write(big[n:])
	if err2 == nil {
		n2 = len(big) - n
	} else if !isNetTimeout(err2) {
		t.Fatalf("remainder err = %v, want timeout", err2)
	}
	if n+n2 > initialStreamWindow {
		t.Fatalf("accepted %d bytes, exceeding the %d window", n+n2, initialStreamWindow)
	}
	_ = conn.Close()
}

// TestConnConcurrentIO races parallel readers/writers on one stream.
func TestConnConcurrentIO(t *testing.T) {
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
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	const writers = 4
	payload := bytes.Repeat([]byte("c"), 4096)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := conn.Write(payload); err != nil {
				t.Errorf("concurrent write: %v", err)
			}
		}()
	}
	wg.Wait()

	got := make([]byte, writers*len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	// The echo is a permutation-free byte count check.
	if bytes.Count(got, []byte("c")) != writers*len(payload) {
		t.Fatal("echo lost bytes under concurrent writes")
	}
}

// TestConnSyntheticAddresses: addresses must not carry secret material.
func TestConnSyntheticAddresses(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	local, remote := conn.LocalAddr().String(), conn.RemoteAddr().String()
	for _, forbidden := range []string{r.secretHex, tr.Endpoint().Capability, "Bearer"} {
		if bytes.Contains([]byte(local+remote), []byte(forbidden)) {
			t.Fatalf("address leaks credential material: %q / %q", local, remote)
		}
	}
	if conn.RemoteAddr().Network() != "webproxy" {
		t.Fatalf("network = %q", conn.RemoteAddr().Network())
	}
}

// TestConnCloseUnblocksBlockedWriter: a writer parked on exhausted credit
// must return once the stream is closed, without waiting for its deadline.
func TestConnCloseUnblocksBlockedWriter(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	r.holdWindow = true // no credit ever comes back
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := conn.Write(bytes.Repeat([]byte("B"), 2*initialStreamWindow))
		done <- err
	}()
	// Let the writer spend the initial window and park on credit.
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("the writer returned before Close: %v", err)
	default:
	}
	if err := closeWithin(t, conn, time.Second); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the blocked writer returned no error on Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not unblock the writer")
	}
}
