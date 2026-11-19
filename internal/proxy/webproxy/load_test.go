package webproxy

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"
)

// TestLoadBeyondCreditWindow pushes more than the 4 MiB initial window
// through the echo path, proving credit is returned on consumption and the
// stream makes progress instead of deadlocking.
func TestLoadBeyondCreditWindow(t *testing.T) {
	for _, mode := range []string{carrierHTTPS, carrierHTTPSLanes, carrierWebSocket, carrierWebSocketLanes} {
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

	// Writer keeps producing with a bounded deadline; the accepted amount
	// must stay bounded by credit + queue limits.
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	written := 0
	for {
		n, err := conn.Write(bytes.Repeat([]byte("S"), dataChunk))
		written += n
		if err != nil {
			break
		}
	}
	if written > globalQueueBytes {
		t.Fatalf("writer pushed %d bytes against a %d bound", written, globalQueueBytes)
	}
}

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
