package webproxy

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"
)

// TestLoadBeyondCreditWindow pushes more than the 4 MiB initial window
// through the echo path, proving credit is returned on consumption and the
// stream makes progress instead of deadlocking.
func TestLoadBeyondCreditWindow(t *testing.T) {
	for _, mode := range allCarriers {
		t.Run(mode, func(t *testing.T) {
			r := newRelay(t, mode, "html")
			tr := r.transport()
			defer func() { _ = tr.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

			const total = initialStreamWindow + 5*dataChunk // beyond one window
			chunk := bytes.Repeat([]byte("L"), dataChunk)

			done := make(chan int, 1)
			go func() {
				got := 0
				buf := make([]byte, 32*1024)
				for got < total {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					got += n
				}
				done <- got
			}()

			written := 0
			for written < total {
				n, err := conn.Write(chunk)
				if err != nil {
					t.Fatalf("write at %d: %v", written, err)
				}
				written += n
			}
			select {
			case got := <-done:
				if got != total {
					t.Fatalf("echoed %d bytes, want %d", got, total)
				}
			case <-time.After(60 * time.Second):
				t.Fatal("echo did not drain within the window budget")
			}
		})
	}
}

// TestLoadSlowConsumerBoundedQueues: a reader that stops consuming must not
// make the writer exceed the bounded queue, and WINDOW credit must only
// return after actual consumption.
func TestLoadSlowConsumerBoundedQueues(t *testing.T) {
	r := newRelay(t, carrierHTTPS, "html")
	tr := r.transport()
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Reader consumes exactly one small prefix, then stops.
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("prime")); err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 5)
	if _, err := io.ReadFull(conn, first); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	// The writer keeps producing. The relay echoes until its send credit is
	// spent, then applies backpressure (503) exactly like the reference
	// relay, so the accepted amount is bounded by the protocol: the relay
	// receive window, the client queue and the batch in flight.
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	written := 0
	for {
		n, err := conn.Write(bytes.Repeat([]byte("S"), dataChunk))
		written += n
		if err != nil {
			break
		}
	}
	bound := globalQueueBytes + initialStreamWindow + carrierBatchTarget
	if written > bound {
		t.Fatalf("writer pushed %d bytes against a %d byte protocol bound", written, bound)
	}
	if written <= initialStreamWindow {
		t.Fatalf("writer pushed only %d bytes: the relay window was not exercised", written)
	}
	// Control delivery must not be starved by the saturated data queue.
	if err := closeWithin(t, conn, time.Second); err != nil {
		t.Fatal(err)
	}
}
