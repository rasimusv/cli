package webproxy

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// errTimeout satisfies net.Error and matches os.ErrDeadlineExceeded, the
// convention net.Conn implementations use for deadline expiry.
type timeoutError struct{}

func (timeoutError) Error() string        { return "webproxy: i/o timeout" }
func (timeoutError) Timeout() bool        { return true }
func (timeoutError) Temporary() bool      { return true }
func (timeoutError) Is(target error) bool { return target == os.ErrDeadlineExceeded }

// errConnClosed is returned by I/O on a stream closed locally or by the peer.
var errConnClosed = &stagedError{stage: stageClosed, detail: "stream connection closed"}

// streamDeadline is a resettable deadline: SetDeadline may be called while
// readers or writers are blocked on the previous expiry channel.
type streamDeadline struct {
	mu    sync.Mutex
	timer *time.Timer
	ch    chan struct{}
}

func (d *streamDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if !t.IsZero() {
		d.ch = make(chan struct{})
		expire := d.ch
		d.timer = time.AfterFunc(time.Until(t), func() { close(expire) })
	} else {
		d.ch = nil
	}
}

func (d *streamDeadline) channel() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ch
}

// webAddrNetwork is the synthetic network name of stream addresses.
const webAddrNetwork = "webproxy"

// addr is a synthetic stream address. It never contains the proxy secret,
// capability or bearer.
type addr struct {
	network string
	host    string
	id      uint32
}

func (a addr) Network() string { return a.network }

func (a addr) String() string {
	if a.id == 0 {
		return "webproxy://" + a.host
	}
	return "webproxy://" + a.host + "/stream-" + itoa(a.id)
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// streamConn implements net.Conn for one logical WEB stream.
//
// Write boundary contract: Write returns only after every reported byte has
// been accepted into the bounded carrier queue (subject to flow-control
// credit), or after a deadline with n set to the accepted prefix. Accepted
// bytes are delivered exactly once by the carrier; a timeout therefore never
// leaves a batch in flight that the caller could retransmit undetected.
type streamConn struct {
	sess *parentSession
	id   uint32

	// writeMu serializes concurrent Write calls so their bytes stay ordered.
	writeMu sync.Mutex

	mu           sync.Mutex
	recvQueue    [][]byte
	sendCredit   uint64
	windowReturn uint32 // consumed bytes not yet granted back as WINDOW
	eof          bool   // remote CLOSE received: abort, drop queued DATA
	err          error  // terminal error (parent failure, protocol error)
	localClosed  bool

	state broadcast // readability, credit, close and failure changes

	readDeadline  streamDeadline
	writeDeadline streamDeadline

	closeOnce sync.Once
}

var _ net.Conn = (*streamConn)(nil)

func newStreamConn(sess *parentSession, id uint32) *streamConn {
	return &streamConn{sess: sess, id: id, sendCredit: initialStreamWindow}
}

func (c *streamConn) LocalAddr() net.Addr {
	return addr{network: webAddrNetwork, host: c.sess.tr.ep.Host}
}

func (c *streamConn) RemoteAddr() net.Addr {
	return addr{network: webAddrNetwork, host: c.sess.tr.ep.Host, id: c.id}
}

// deliver appends relay DATA to the receive queue and wakes the reader.
func (c *streamConn) deliver(payload []byte) {
	buf := make([]byte, len(payload))
	copy(buf, payload)
	c.mu.Lock()
	c.recvQueue = append(c.recvQueue, buf)
	c.mu.Unlock()
	c.state.signal()
}

// grantCredit applies a relay WINDOW delta and wakes a blocked writer.
func (c *streamConn) grantCredit(delta uint32) {
	c.mu.Lock()
	c.sendCredit += uint64(delta)
	c.mu.Unlock()
	c.state.signal()
}

// remoteClosed applies a relay CLOSE: abort semantics, queued DATA is dropped.
func (c *streamConn) remoteClosed() {
	c.mu.Lock()
	c.eof = true
	c.recvQueue = nil
	c.mu.Unlock()
	c.state.signal()
}

// parentFailed applies a terminal parent/carrier failure.
func (c *streamConn) parentFailed(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
	c.state.signal()
}

// Read implements net.Conn. Data already delivered is returned before an
// error or EOF; WINDOW credit is returned as frames are consumed.
func (c *streamConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		c.mu.Lock()
		closed := c.localClosed || c.eof || c.err != nil
		c.mu.Unlock()
		if closed {
			return 0, errConnClosed
		}
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.recvQueue) > 0 {
			head := c.recvQueue[0]
			n := copy(p, head)
			if n == len(head) {
				c.recvQueue = c.recvQueue[1:]
			} else {
				c.recvQueue[0] = head[n:]
			}
			// Credit is per consumed byte, not per frame: a frame drained
			// through several Reads must be returned in full.
			c.windowReturn += uint32(n) // #nosec G115 // bounded by len(p)
			grant := uint32(0)
			if len(c.recvQueue) == 0 {
				// The consumer caught up: return everything it consumed so
				// the relay never stalls on credit the client still holds.
				// While data remains buffered the credit keeps accumulating,
				// which batches WINDOW updates for busy readers.
				grant = c.windowReturn
				c.windowReturn = 0
			}
			c.mu.Unlock()
			if grant > 0 {
				c.sess.returnWindow(c.id, grant)
			}
			return n, nil
		}
		if c.eof {
			c.mu.Unlock()
			return 0, io.EOF
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return 0, err
		}
		if c.localClosed {
			c.mu.Unlock()
			return 0, errConnClosed
		}
		wait := c.state.wait()
		dl := c.readDeadline.channel()
		c.mu.Unlock()

		select {
		case <-wait:
		case <-dl:
			return 0, timeoutError{}
		}
	}
}

// Write implements net.Conn; see the streamConn contract note.
func (c *streamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	written := 0
	for written < len(p) {
		c.mu.Lock()
		if c.localClosed {
			c.mu.Unlock()
			return written, errConnClosed
		}
		if c.eof {
			c.mu.Unlock()
			return written, errConnClosed
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return written, err
		}
		credit := c.sendCredit
		if credit == 0 {
			wait := c.state.wait()
			dl := c.writeDeadline.channel()
			c.mu.Unlock()
			select {
			case <-wait:
			case <-dl:
				return written, timeoutError{}
			}
			continue
		}
		n := uint64(len(p) - written)
		if n > credit {
			n = credit
		}
		if n > dataChunk {
			n = dataChunk
		}
		// Reserve credit first so concurrent paths cannot oversend; the
		// reservation is always paired with exactly one queued frame below
		// or discarded on terminal failure.
		c.sendCredit -= n
		c.mu.Unlock()

		chunk := p[written : written+int(n)]
		// The deadline getter is re-evaluated on every wait so a
		// SetWriteDeadline during a blocked write takes effect immediately.
		deadline := func() <-chan struct{} { return c.writeDeadline.channel() }
		if err := c.enqueueData(chunk, deadline); err != nil {
			if errors.Is(err, errSessionDead) || c.sess.isDead() {
				c.mu.Lock()
				e := c.err
				if e == nil {
					e = err
				}
				c.mu.Unlock()
				return written, e
			}
			return written, err
		}
		written += int(n)
	}
	return written, nil
}

// enqueueData waits for carrier queue space and queues one DATA frame. It
// wakes on a queue release, on any state change of the stream (so Close and
// a terminal failure unblock it) and on the write deadline, which is re-read
// between waits.
func (c *streamConn) enqueueData(chunk []byte, deadline func() <-chan struct{}) error {
	f := frame{Type: frameData, StreamID: c.id, Payload: chunk}
	for {
		wait, err := c.sess.trySendData(f)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errQueueFull) {
			return err
		}
		c.mu.Lock()
		if err := c.terminalError(); err != nil {
			c.mu.Unlock()
			c.releaseCredit(len(chunk))
			return err
		}
		stateChanged := c.state.wait()
		c.mu.Unlock()
		select {
		case <-wait:
		case <-stateChanged:
		case <-deadline():
			// The chunk was not accepted; give the reservation back so the
			// window is not permanently leaked.
			c.releaseCredit(len(chunk))
			return timeoutError{}
		}
	}
}

// terminalError returns the error that ends I/O on the stream, if any. The
// caller holds c.mu.
func (c *streamConn) terminalError() error {
	if c.localClosed || c.eof {
		return errConnClosed
	}
	return c.err
}

// releaseCredit returns a reservation made by Write for a chunk that was
// not queued.
func (c *streamConn) releaseCredit(n int) {
	c.mu.Lock()
	c.sendCredit += uint64(n) // #nosec G115 // n is the length of a chunk reserved from sendCredit
	c.mu.Unlock()
}

// SetDeadline sets the read and write deadlines.
func (c *streamConn) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	c.writeDeadline.set(t)
	c.state.signal()
	return nil
}

// SetReadDeadline sets the read deadline; it may change or be lifted while a
// Read is blocked.
func (c *streamConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	c.state.signal()
	return nil
}

// SetWriteDeadline sets the write deadline; it may change or be lifted while
// a Write is blocked.
func (c *streamConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.set(t)
	c.state.signal()
	return nil
}

// Close aborts the stream: it sends CLOSE, drops queued receive data and
// unblocks readers and writers. Idempotent.
func (c *streamConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.localClosed = true
		c.recvQueue = nil
		c.mu.Unlock()
		c.state.signal()

		c.sess.closeStream(c)
	})
	return nil
}
