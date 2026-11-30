package webproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"sync"
	"time"
)

// Queue and retry budgets, mirroring the reference bridge page limits.
const (
	// globalQueueBytes/globalQueueItems bound the total client uplink
	// accounting (queued plus carrier-buffered frames).
	globalQueueBytes = 32 << 20
	globalQueueItems = 16384
	// laneQueueBytes/laneQueueItems bound one lane in the lanes modes.
	laneQueueBytes = 8 << 20
	laneQueueItems = 1024
	// maxSessionStreams bounds the live streams of one session. It exists to
	// make control admission non-blocking by construction: a stream holds at
	// most one coalesced WINDOW, one CLOSE and one transient OPEN in the
	// queue, so 3*maxSessionStreams control items may be queued at once,
	// well inside the reserves below.
	maxSessionStreams = 1024
	// Control headroom: data frames may not spend it, so a saturated data
	// queue can never starve WINDOW, CLOSE or PONG delivery.
	globalControlBytes = 256 << 10
	globalControlItems = 8448
	laneControlBytes   = 16 << 10
	laneControlItems   = 64
	// initialStreamWindow is the per-stream credit both directions start with.
	initialStreamWindow = 4 << 20
	// dataChunk is the recommended maximum client DATA frame payload, matching
	// the relay's DATA chunk size.
	dataChunk = 64 << 10
	// defaultBatchBytes is the default carrier body target; deployments may
	// tune it up to the configured HTTP body limit.
	defaultBatchBytes = 2 << 20
	// carrierRequestTimeout bounds one carrier HTTP attempt (the reference
	// bridge uses 90 s per fetch, which covers the 25 s long poll).
	carrierRequestTimeout = 90 * time.Second
	// carrierRetryBudget bounds the retries of one carrier HTTP operation
	// with identical bytes before it fails the session.
	carrierRetryBudget = 90 * time.Second
	// carrierMaxAttempts bounds non-503 retries of one carrier operation.
	carrierMaxAttempts = 9
	// cleanupTimeout bounds best-effort session deletion on transport close.
	cleanupTimeout = 3 * time.Second
	// carrierBatchTarget is the default carrier body target; batches are
	// also bounded by the shared batchFrames frame limit.
	carrierBatchTarget = defaultBatchBytes
	// maxCarrierBodyBytes is the hard client-side bound on one carrier
	// response body.
	maxCarrierBodyBytes = 8 << 20
)

// errQueueFull reports bounded-queue rejection; callers wait and retry.
var errQueueFull = errors.New("webproxy: carrier queue is full")

// errControlFull reports that a control frame did not fit the reserved
// headroom. The stream bound makes this unreachable for a conforming relay;
// it fails the session instead of blocking a Read or Close.
var errControlFull = errors.New("webproxy: control headroom exhausted")

// broadcast is a reusable close-channel used to wake waiters.
type broadcast struct {
	mu sync.Mutex
	ch chan struct{}
}

func (b *broadcast) wait() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.channel()
}

func (b *broadcast) channel() chan struct{} {
	if b.ch == nil {
		b.ch = make(chan struct{})
	}
	return b.ch
}

func (b *broadcast) signal() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch != nil {
		close(b.ch)
		b.ch = nil
	}
}

// carrier is the per-session carrier implementation. All methods must be
// safe for concurrent use; loops are started by start after the session is
// authenticated.
type carrier interface {
	// sendControl enqueues a control-class frame (OPEN, CLOSE for a stream,
	// PONG for the session) without blocking. It returns the session's
	// terminal error or errControlFull; control for a retired lane is
	// dropped.
	sendControl(f frame) error
	// returnWindow returns receive credit for a stream without blocking.
	returnWindow(id, delta uint32) error
	// trySendData attempts a non-blocking data-frame enqueue. When the
	// queue is bounded it returns errQueueFull and the channel signaled on
	// the next release; registration happens under the queue lock, so the
	// release can never be missed. A dead session yields its terminal error.
	trySendData(f frame) (wait <-chan struct{}, err error)
	// start launches the carrier loops (downlink polling or sockets).
	start()
	// close stops the carrier with a sanitized terminal error and wakes all
	// queue waiters.
	close(err error)
	// deleteSession performs a best-effort authenticated session DELETE.
	deleteSession(ctx context.Context)
}

// Transport is the owner of the WEB transport lifetime for one proxy link.
// It lazily creates a parent carrier session on first use, shares it across
// all logical connections, replaces it after a terminal failure, and must be
// closed by the caller once the Telegram client stops.
type Transport struct {
	ep     Endpoint
	client carrierClient

	mu      sync.Mutex
	session *parentSession
	// creating is non-nil while a session bootstrap is in flight; concurrent
	// first dials wait on it instead of racing parallel bootstraps.
	creating chan struct{}
	closed   bool

	// lifetime ends when the transport closes; it aborts any in-flight
	// bootstrap I/O.
	lifetime       context.Context
	lifetimeCancel context.CancelFunc

	wg sync.WaitGroup
}

// NewTransport parses a web proxy link and prepares a transport. No network
// activity happens until the first Dial.
func NewTransport(link string, opts Options) (*Transport, error) {
	ep, err := ParseLink(link)
	if err != nil {
		return nil, err
	}
	o := opts.withDefaults()
	lifetime, cancel := context.WithCancel(context.Background())
	return &Transport{ep: ep, client: o, lifetime: lifetime, lifetimeCancel: cancel}, nil
}

// Endpoint returns the canonical endpoint. It contains no secret material.
func (t *Transport) Endpoint() Endpoint { return t.ep }

// DialContext implements the gotd dial hook: it opens one logical stream
// mapped to one net.Conn inside the shared parent session. The network and
// addr arguments are ignored for dialing; the carrier speaks HTTPS/WSS to
// the proxy origin itself, and addr carries the proxy identifier only.
func (t *Transport) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	for {
		s, err := t.getOrCreateSession(ctx)
		if err != nil {
			return nil, err
		}
		conn, err := s.openStream()
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, errSessionDead) {
			// The session died between lookup and open; loop to create a
			// fresh generation.
			continue
		}
		return nil, err
	}
}

// getOrCreateSession returns the live parent session, bootstrapping one under
// a singleflight so concurrent first dials cannot stamp parallel bootstrap
// requests.
func (t *Transport) getOrCreateSession(ctx context.Context) (*parentSession, error) {
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, ErrClosed
		}
		if s := t.session; s != nil && !s.isDead() {
			t.mu.Unlock()
			return s, nil
		}
		if t.creating != nil {
			wait := t.creating
			t.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, &stagedError{stage: stageContextual, detail: "session bootstrap", err: ctx.Err()}
			}
			continue
		}
		t.creating = make(chan struct{})
		t.mu.Unlock()

		s, err := t.bootstrapSession(ctx)

		t.mu.Lock()
		done := t.creating
		t.creating = nil
		if err == nil && !t.closed {
			t.session = s
			t.mu.Unlock()
			close(done)
			return s, nil
		}
		closed := t.closed
		t.mu.Unlock()
		// A session created after (or racing) Close belongs to nobody: its
		// creator tears it down, so no carrier goroutine or server-side
		// session outlives the transport.
		if err == nil && closed {
			s.shutdown()
			err = ErrClosed
		}
		close(done)
		if err != nil {
			return nil, err
		}
	}
}

// bootstrapSession performs discovery and session creation, aborted when the
// transport closes.
func (t *Transport) bootstrapSession(ctx context.Context) (*parentSession, error) {
	bctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.lifetime, cancel)
	defer func() {
		stop()
		cancel()
	}()

	d, err := discover(bctx, t.client.http, t.ep)
	if err != nil {
		return nil, err
	}
	return createSession(bctx, t, d)
}

// dropSession detaches a failed session from the transport.
func (t *Transport) dropSession(s *parentSession) {
	t.mu.Lock()
	if t.session == s {
		t.session = nil
	}
	t.mu.Unlock()
}

// Close terminates the transport: it aborts any in-flight bootstrap, deletes
// the live parent session best-effort with a short bounded context
// (independent of any canceled command context), fails every stream and waits
// for carrier goroutines. It is idempotent; its error never masks a command
// error.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	s := t.session
	t.session = nil
	creating := t.creating
	t.mu.Unlock()

	// The bootstrap owner finishes its attempt (its I/O is aborted above)
	// and tears down whatever it created before announcing completion.
	t.lifetimeCancel()
	if creating != nil {
		<-creating
	}
	if s != nil {
		s.shutdown()
	}
	t.wg.Wait()
	return nil
}

// parentSession is one authenticated carrier session generation. A failed
// session never recovers; the transport creates a fresh one on the next dial.
type parentSession struct {
	tr    *Transport
	token string
	mode  string
	impl  carrier

	// ctx ends with the session; control sends bound to it.
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	streams map[uint32]*streamConn
	deadErr error
	nextID  uint32
}

var errSessionDead = &stagedError{stage: stageCarrier, detail: "session is dead"}

func (s *parentSession) isDead() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deadErr != nil
}

func (s *parentSession) deadError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deadErr
}

// fail marks the session terminally failed with a sanitized error, closes the
// carrier and wakes every stream. It is idempotent.
func (s *parentSession) fail(err error) {
	if err == nil {
		err = &stagedError{stage: stageCarrier, detail: "carrier failed"}
	}
	s.mu.Lock()
	if s.deadErr != nil {
		s.mu.Unlock()
		return
	}
	s.deadErr = err
	streams := make([]*streamConn, 0, len(s.streams))
	for _, c := range s.streams {
		streams = append(streams, c)
	}
	s.mu.Unlock()

	s.cancel()
	s.impl.close(err)
	for _, c := range streams {
		c.parentFailed(err)
	}
	s.tr.dropSession(s)
	s.tr.wg.Done() // matches the Add in createSession
}

// shutdown closes the session on transport Close: best-effort authenticated
// DELETE with a short bounded context, then terminal failure. The cleanup
// error is discarded by design so it cannot mask the command error.
func (s *parentSession) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	s.impl.deleteSession(ctx)
	s.fail(&stagedError{stage: stageClosed, detail: "transport closed"})
}

// openStream allocates a never-reused stream id and returns its net.Conn.
func (s *parentSession) openStream() (*streamConn, error) {
	s.mu.Lock()
	switch {
	case s.deadErr != nil:
		s.mu.Unlock()
		return nil, errSessionDead
	case s.nextID >= maxStreamID:
		s.mu.Unlock()
		s.fail(&stagedError{stage: stageProtocol, detail: "stream id space exhausted"})
		return nil, errSessionDead
	case len(s.streams) >= maxSessionStreams:
		s.mu.Unlock()
		return nil, &stagedError{stage: stageSession, detail: "stream limit reached"}
	}
	s.nextID++
	id := s.nextID
	c := newStreamConn(s, id)
	s.streams[id] = c
	s.mu.Unlock()

	// OPEN precedes any DATA for this stream and never waits behind data.
	if err := s.impl.sendControl(frame{Type: frameOpen, StreamID: id}); err != nil {
		s.removeStream(id)
		c.parentFailed(err)
		if errors.Is(err, errControlFull) {
			s.fail(&stagedError{stage: stageProtocol, detail: errControlFull.Error()})
		}
		return nil, err
	}
	return c, nil
}

// removeStream unregisters a closed stream.
func (s *parentSession) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

// dispatch validates and applies a relay→client frame batch. Well-formed
// late frames for unknown or closed streams are dropped, mirroring the relay
// tombstone behavior; malformed frames fail the session.
func (s *parentSession) dispatch(frames []frame) {
	for _, f := range frames {
		if err := validateRelayFrame(f); err != nil {
			s.fail(&stagedError{stage: stageProtocol, detail: err.Error()})
			return
		}
		switch f.Type {
		case frameData:
			if c := s.streamLookup(f.StreamID); c != nil {
				c.deliver(f.Payload)
			}
		case frameWindow:
			if c := s.streamLookup(f.StreamID); c != nil {
				delta, _ := windowDelta(f.Payload)
				c.grantCredit(delta)
			}
		case frameClose:
			if c := s.streamLookup(f.StreamID); c != nil {
				c.remoteClosed()
			}
		case framePing:
			if err := s.impl.sendControl(frame{Type: framePong, StreamID: 0, Payload: f.Payload}); errors.Is(err, errControlFull) {
				s.fail(&stagedError{stage: stageProtocol, detail: errControlFull.Error()})
				return
			}
		case frameBye:
			s.fail(&stagedError{stage: stageCarrier, detail: "relay closed the session"})
			return
		case frameWelcome:
			s.fail(&stagedError{stage: stageProtocol, detail: "unexpected WELCOME inside session"})
			return
		default:
			s.fail(&stagedError{stage: stageProtocol,
				detail: "unexpected session-level frame " + f.Type.String()})
			return
		}
	}
}

func (s *parentSession) streamLookup(id uint32) *streamConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

// returnWindow grants consumed-byte credit back to the relay. Called from
// Read after bytes were actually consumed, never on enqueue. It never
// blocks: while the uplink is stalled the credit waits in the coalesced
// WINDOW frame of the stream.
func (s *parentSession) returnWindow(id, delta uint32) {
	if err := s.impl.returnWindow(id, delta); errors.Is(err, errControlFull) {
		s.fail(&stagedError{stage: stageProtocol, detail: errControlFull.Error()})
	}
}

// closeStream is called by streamConn.Close: it queues the stream CLOSE
// without blocking and unregisters the stream.
func (s *parentSession) closeStream(c *streamConn) {
	if err := s.impl.sendControl(frame{Type: frameClose, StreamID: c.id}); errors.Is(err, errControlFull) {
		s.fail(&stagedError{stage: stageProtocol, detail: errControlFull.Error()})
	}
	s.removeStream(c.id)
}

// trySendData attempts a non-blocking data enqueue for a stream.
func (s *parentSession) trySendData(f frame) (wait <-chan struct{}, err error) {
	return s.impl.trySendData(f)
}

// frameQueue is a bounded queue of client→relay frames with byte and item
// accounting and reserved control headroom. trySend never blocks; callers
// wait on space and re-check.
type frameQueue struct {
	mu     sync.Mutex
	frames []frame

	bytes, items int

	limitBytes, limitItems                   int
	controlReserveBytes, controlReserveItems int

	space broadcast
	dead  bool
}

func newFrameQueue(limitBytes, limitItems, ctrlBytes, ctrlItems int) *frameQueue {
	return &frameQueue{
		limitBytes: limitBytes, limitItems: limitItems,
		controlReserveBytes: ctrlBytes, controlReserveItems: ctrlItems,
	}
}

func frameSize(f frame) int { return frameHeaderSize + len(f.Payload) }

// fits reports whether f fits the accounting. Control frames may spend the
// reserved headroom; data frames may not.
func (q *frameQueue) fits(f frame, control bool) bool {
	size := frameSize(f)
	if control {
		return q.bytes+size <= q.limitBytes && q.items < q.limitItems
	}
	return q.bytes+size <= q.limitBytes-q.controlReserveBytes &&
		q.items < q.limitItems-q.controlReserveItems
}

// append adds f to the queue. The caller holds q.mu and has checked fits.
func (q *frameQueue) append(f frame) {
	q.frames = append(q.frames, f)
	q.bytes += frameSize(f)
	q.items++
	// Wake both waiting producers (space may matter to them) and carrier
	// drain loops parked on an empty queue.
	q.space.signal()
}

// trySend appends f without blocking if the accounting allows it.
func (q *frameQueue) trySend(f frame, control bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.dead || !q.fits(f, control) {
		return false
	}
	q.append(f)
	return true
}

// trySendOrWait is trySend that, when f does not fit, returns the channel
// signaled on the next release. The check and the registration share one
// lock, so a release can never be missed.
func (q *frameQueue) trySendOrWait(f frame, control bool) (ok bool, wait <-chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.dead {
		return false, nil
	}
	if !q.fits(f, control) {
		return false, q.space.channel()
	}
	q.append(f)
	return true, nil
}

// sendControl enqueues a control-class frame without blocking, spending the
// reserved headroom if needed.
func (q *frameQueue) sendControl(f frame) bool { return q.trySend(f, true) }

// addWindow returns receive credit without blocking. A WINDOW already queued
// for the same stream is bumped in place, so a stream holds at most one
// WINDOW while the uplink is stalled and no credit is lost.
func (q *frameQueue) addWindow(streamID, delta uint32) bool {
	q.mu.Lock()
	coalesced := !q.dead && q.bumpWindow(streamID, delta)
	q.mu.Unlock()
	if coalesced {
		return true
	}
	return q.sendControl(windowFrame(streamID, delta))
}

// bumpWindow adds delta to the WINDOW frame queued for streamID, if any.
// The caller holds q.mu.
func (q *frameQueue) bumpWindow(streamID, delta uint32) bool {
	for i := len(q.frames) - 1; i >= 0; i-- {
		f := q.frames[i]
		if f.Type != frameWindow || f.StreamID != streamID {
			continue
		}
		old, _ := windowDelta(f.Payload)
		sum := uint64(old) + uint64(delta)
		if sum > math.MaxUint32 {
			sum = math.MaxUint32
		}
		binary.BigEndian.PutUint32(f.Payload, uint32(sum)) // #nosec G115 // clamped to MaxUint32 above
		return true
	}
	return false
}

// takeOrRegister pops the next batch, bounded by the carrier batch target
// and the batch frame limit. When nothing is queued it returns an empty
// batch and the channel signaled on the next change instead; dead is true
// for an aborted queue. Popping and registering share one lock, so a
// producer can never be missed between the two.
func (q *frameQueue) takeOrRegister() (batch []frame, batchBytes, items int, wait <-chan struct{}, dead bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.dead {
		return nil, 0, 0, nil, true
	}
	for len(q.frames) > 0 {
		f := q.frames[0]
		size := frameSize(f)
		if len(batch) > 0 && (batchBytes+size > carrierBatchTarget || len(batch) >= maxBatchFrames) {
			break
		}
		q.frames = q.frames[1:]
		batch = append(batch, f)
		batchBytes += size
		items++
	}
	if len(batch) == 0 {
		return nil, 0, 0, q.space.channel(), false
	}
	q.space.signal() // a waiting producer may fit now
	return batch, batchBytes, items, nil, false
}

// release returns accounting charged for delivered frames.
func (q *frameQueue) release(bytes, items int) {
	q.mu.Lock()
	q.bytes -= bytes
	q.items -= items
	q.mu.Unlock()
	if bytes != 0 || items != 0 {
		q.space.signal()
	}
}

// abort marks the queue dead and wakes all waiters.
func (q *frameQueue) abort() {
	q.mu.Lock()
	q.dead = true
	q.mu.Unlock()
	q.space.signal()
}

// isAborted reports whether abort was called.
func (q *frameQueue) isAborted() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dead
}
