package webproxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// Carrier mode names from the WEB proxy protocol.
const (
	carrierHTTPS          = "https"
	carrierHTTPSLanes     = "https-lanes"
	carrierWebSocket      = "websocket"
	carrierWebSocketLanes = "websocket-lanes"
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
	// Control headroom: a slow consumer must never starve WINDOW, CLOSE or
	// PONG delivery. The reserves exceed the worst control burst of the
	// bounded stream count.
	globalControlBytes = 256 << 10
	globalControlItems = 8448
	laneControlBytes   = 16 << 10
	laneControlItems   = 64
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

// Repeated sanitized error details.
const (
	detailControlSend = "control send"
)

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
	// sendControl enqueues a control-class frame (OPEN, WINDOW, CLOSE for a
	// stream, PONG for the session), waiting for reserved headroom.
	sendControl(ctx context.Context, f frame) error
	// trySendData attempts a non-blocking data-frame enqueue, returning
	// errQueueFull when bounded or a terminal error when the session died.
	trySendData(f frame) error
	// spaceWait returns channels signaled when queue space may have been
	// released for the stream (lane-level and global; either may be nil).
	spaceWait(streamID uint32) (<-chan struct{}, <-chan struct{})
	// start launches the carrier loops (downlink polling or sockets).
	start()
	// close stops the carrier with a sanitized terminal error and wakes all
	// queue waiters.
	close(err error)
	// deleteSession performs a best-effort authenticated session DELETE.
	deleteSession(ctx context.Context)
	// closeStream enqueues the stream CLOSE and releases per-stream carrier
	// state.
	closeStream(c *streamConn)
}

// Transport is the owner of the WEB transport lifetime for one proxy link.
// It lazily creates a parent carrier session on first use, shares it across
// all logical connections, replaces it after a terminal failure, and must be
// closed by the caller once the Telegram client stops.
type Transport struct {
	ep     endpoint
	client carrierClient

	mu      sync.Mutex
	session *parentSession
	// creating is non-nil while a session bootstrap is in flight; concurrent
	// first dials wait on it instead of racing parallel bootstraps.
	creating chan struct{}
	closed   bool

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
	return &Transport{ep: ep, client: o}, nil
}

// Endpoint returns the canonical endpoint. It contains no secret material.
func (t *Transport) Endpoint() endpoint { return t.ep }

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
		conn, err := s.openStream(ctx)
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
		}
		t.mu.Unlock()
		close(done)
		if err != nil {
			return nil, err
		}
	}
}

// bootstrapSession performs discovery and session creation.
func (t *Transport) bootstrapSession(ctx context.Context) (*parentSession, error) {
	d, err := discover(ctx, t.client.http, t.ep)
	if err != nil {
		return nil, err
	}
	return createSession(ctx, t, d)
}

// isDeadForTest reports whether the current session generation has failed.
// It exists for tests only.
func (t *Transport) isDeadForTest() bool {
	t.mu.Lock()
	s := t.session
	t.mu.Unlock()
	return s == nil || s.isDead()
}

// dropSession detaches a failed session from the transport.
func (t *Transport) dropSession(s *parentSession) {
	t.mu.Lock()
	if t.session == s {
		t.session = nil
	}
	t.mu.Unlock()
}

// Close terminates the transport: it deletes the live parent session
// best-effort with a short bounded context (independent of any canceled
// command context), fails every stream and waits for carrier goroutines.
// It is idempotent; its error never masks a command error.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	s := t.session
	t.session = nil
	t.mu.Unlock()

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
func (s *parentSession) openStream(ctx context.Context) (*streamConn, error) {
	s.mu.Lock()
	if s.deadErr != nil {
		s.mu.Unlock()
		return nil, errSessionDead
	}
	if s.nextID >= maxStreamID {
		s.mu.Unlock()
		s.fail(&stagedError{stage: stageProtocol, detail: "stream id space exhausted"})
		return nil, errSessionDead
	}
	s.nextID++
	id := s.nextID
	c := newStreamConn(s, id)
	s.streams[id] = c
	s.mu.Unlock()

	// OPEN precedes any DATA for this stream and travels control-class so a
	// saturated data queue cannot reorder it.
	if err := s.impl.sendControl(ctx, frame{Type: frameOpen, StreamID: id}); err != nil {
		s.removeStream(id)
		c.parentFailed(err)
		if s.isDead() {
			return nil, errSessionDead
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
			_ = s.impl.sendControl(s.ctx, frame{Type: framePong, StreamID: 0, Payload: f.Payload})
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
// Read after bytes were actually consumed, never on enqueue.
func (s *parentSession) returnWindow(id, delta uint32) {
	_ = s.impl.sendControl(s.ctx, windowFrame(id, delta))
}

// closeStream is called by streamConn.Close.
func (s *parentSession) closeStream(c *streamConn) {
	s.impl.closeStream(c)
	s.removeStream(c.id)
}

// trySendData attempts a non-blocking data enqueue for a stream.
func (s *parentSession) trySendData(f frame) error { return s.impl.trySendData(f) }

// spaceWait returns the queue-space channels (lane-level and global) for a
// stream; either may be nil.
func (s *parentSession) spaceWait(streamID uint32) (lane, global <-chan struct{}) {
	return s.impl.spaceWait(streamID)
}

// usage is global byte/item accounting shared by all lanes of one session.
type usage struct {
	mu           sync.Mutex
	bytes, items int

	space broadcast
}

// tryCharge reserves accounting for one frame. Control frames may spend the
// global control reserve; data frames may not.
func (u *usage) tryCharge(frameBytes int, control bool) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	limitBytes, limitItems := globalQueueBytes-globalControlBytes, globalQueueItems-globalControlItems
	if control {
		limitBytes, limitItems = globalQueueBytes, globalQueueItems
	}
	if u.bytes+frameBytes > limitBytes || u.items+1 > limitItems {
		return false
	}
	u.bytes += frameBytes
	u.items++
	return true
}

func (u *usage) release(bytes, items int) {
	u.mu.Lock()
	u.bytes -= bytes
	u.items -= items
	u.mu.Unlock()
	if bytes != 0 || items != 0 {
		u.space.signal()
	}
}

func (u *usage) wait() <-chan struct{} { return u.space.wait() }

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

// trySend appends f if the accounting allows it. Control frames may spend
// the reserved headroom; data frames may not.
func (q *frameQueue) trySend(f frame, control bool) bool {
	size := frameSize(f)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.dead {
		return false
	}
	if control {
		if q.bytes+size > q.limitBytes || q.items+1 > q.limitItems {
			return false
		}
	} else {
		if q.bytes+size > q.limitBytes-q.controlReserveBytes ||
			q.items+1 > q.limitItems-q.controlReserveItems {
			return false
		}
	}
	q.frames = append(q.frames, f)
	q.bytes += size
	q.items++
	// Wake both waiting producers (space may matter to them) and carrier
	// drain loops parked on an empty queue.
	q.space.signal()
	return true
}

// take pops a prefix of frames bounded by the carrier batch target and the
// batch frame limit.
func (q *frameQueue) take() (batch []frame, batchBytes, items int) {
	q.mu.Lock()
	defer q.mu.Unlock()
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
	if len(batch) > 0 {
		q.space.signal()
	}
	return batch, batchBytes, items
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

// wait returns the space-change channel.
func (q *frameQueue) wait() <-chan struct{} { return q.space.wait() }

// laneSet is the shared per-stream lane machinery of the two lanes carriers:
// lane registry with tombstones, bounded queues, global accounting and
// control/data admission. startLane launches the carrier-specific loops for
// a newly created lane.
type laneSet struct {
	s         *parentSession
	global    *usage
	mu        sync.Mutex
	lanes     map[uint32]*lane
	dead      map[uint32]bool
	startLane func(l *lane)
}

// lane is one logical lane: a stream id with its bounded queue.
type lane struct {
	id    uint32
	queue *frameQueue
}

func newLaneSet(s *parentSession, startLane func(l *lane)) *laneSet {
	return &laneSet{
		s: s, global: &usage{},
		lanes: map[uint32]*lane{}, dead: map[uint32]bool{},
		startLane: startLane,
	}
}

// lane returns the lane for a stream id, creating it on first use. Lane zero
// (session control) uses a small control-only queue.
func (h *laneSet) lane(id uint32) *lane {
	h.mu.Lock()
	if l, ok := h.lanes[id]; ok {
		h.mu.Unlock()
		return l
	}
	limitBytes, limitItems, ctrlBytes, ctrlItems := laneQueueBytes, laneQueueItems, laneControlBytes, laneControlItems
	if id == 0 {
		limitBytes, limitItems, ctrlBytes, ctrlItems = laneControlBytes, laneControlItems, 0, 0
	}
	l := &lane{id: id, queue: newFrameQueue(limitBytes, limitItems, ctrlBytes, ctrlItems)}
	h.lanes[id] = l
	h.mu.Unlock()
	h.startLane(l)
	return l
}

func (h *laneSet) tombstoned(id uint32) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dead[id]
}

// finishLane permanently retires a lane and aborts its queue waiters.
func (h *laneSet) finishLane(id uint32) *lane {
	h.mu.Lock()
	l, ok := h.lanes[id]
	if ok {
		delete(h.lanes, id)
	}
	h.dead[id] = true
	h.mu.Unlock()
	if l != nil {
		l.queue.abort()
	}
	return l
}

func (h *laneSet) each(fn func(l *lane)) {
	h.mu.Lock()
	lanes := make([]*lane, 0, len(h.lanes))
	for _, l := range h.lanes {
		lanes = append(lanes, l)
	}
	h.mu.Unlock()
	for _, l := range lanes {
		fn(l)
	}
}

// sendControl enqueues a control-class frame for a stream lane (stream zero
// maps to the control lane where one exists).
func (h *laneSet) sendControl(ctx context.Context, f frame) error {
	if h.tombstoned(f.StreamID) {
		return nil // late control for a finished lane
	}
	l := h.lane(f.StreamID)
	size := frameSize(f)
	for {
		if err := h.s.deadError(); err != nil {
			return err
		}
		if !h.global.tryCharge(size, true) {
			select {
			case <-h.global.wait():
			case <-h.s.ctx.Done():
				return h.s.deadError()
			case <-ctx.Done():
				return &stagedError{stage: stageContextual, detail: detailControlSend, err: ctx.Err()}
			}
			continue
		}
		if l.queue.trySend(f, true) {
			return nil
		}
		h.global.release(size, 1)
		select {
		case <-l.queue.wait():
		case <-h.global.wait():
		case <-h.s.ctx.Done():
			return h.s.deadError()
		case <-ctx.Done():
			return &stagedError{stage: stageContextual, detail: detailControlSend, err: ctx.Err()}
		}
	}
}

// trySendData attempts a non-blocking data enqueue for a stream lane.
func (h *laneSet) trySendData(f frame) error {
	if err := h.s.deadError(); err != nil {
		return err
	}
	if err := validateClientFrame(f); err != nil {
		return &stagedError{stage: stageProtocol, detail: err.Error()}
	}
	if h.tombstoned(f.StreamID) {
		return &stagedError{stage: stageProtocol, detail: "closed lane was reused"}
	}
	l := h.lane(f.StreamID)
	size := frameSize(f)
	if !h.global.tryCharge(size, false) || !l.queue.trySend(f, false) {
		h.global.release(size, 1)
		return errQueueFull
	}
	return nil
}

// spaceWait returns the lane and global space channels for a stream.
func (h *laneSet) spaceWait(id uint32) (lane, global <-chan struct{}) {
	return h.lane(id).queue.wait(), h.global.wait()
}
