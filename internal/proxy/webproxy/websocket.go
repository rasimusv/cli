package webproxy

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/coder/websocket"
)

// wsURL rewrites the https base to wss and appends the WebSocket path.
func wsURL(base string) string {
	return "wss" + base[len("https"):] + "api/v1/ws"
}

// dialWebSocket dials with the exact required subprotocol and verifies the
// echo. The subprotocol carries the session bearer and is never logged.
func (t *Transport) dialWebSocket(ctx context.Context, subprotocol string) (*websocket.Conn, error) {
	conn, resp, err := websocket.Dial(ctx, wsURL(t.ep.BaseURL), &websocket.DialOptions{
		// Upgrades always go over HTTP/1.1; see websocketClient.
		HTTPClient:   t.client.wsHTTP,
		Subprotocols: []string{subprotocol},
	})
	if err != nil {
		return nil, sanitizeHTTPError(err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if conn.Subprotocol() != subprotocol {
		_ = conn.CloseNow()
		return nil, &stagedError{stage: stageCarrier, detail: "websocket subprotocol was not echoed"}
	}
	conn.SetReadLimit(maxCarrierBodyBytes)
	return conn, nil
}

// wsShared implements the multiplexed WebSocket carrier ("websocket" mode):
// one ordered socket for all streams; ordering replaces the HTTP sequence
// and cursor headers. A socket loss fails the whole parent session.
type wsShared struct {
	s     *parentSession
	queue *frameQueue
}

func newWSShared(s *parentSession) *wsShared {
	return &wsShared{s: s, queue: newFrameQueue(globalQueueBytes, globalQueueItems, globalControlBytes, globalControlItems)}
}

func (w *wsShared) sendControl(f frame) error {
	if err := w.s.deadError(); err != nil {
		return err
	}
	if !w.queue.sendControl(f) {
		if w.queue.isAborted() {
			return w.s.deadError()
		}
		return errControlFull
	}
	return nil
}

func (w *wsShared) returnWindow(id, delta uint32) error {
	if w.s.deadError() != nil {
		return nil
	}
	if !w.queue.addWindow(id, delta) {
		return errControlFull
	}
	return nil
}

func (w *wsShared) trySendData(f frame) (wait <-chan struct{}, err error) {
	if err := w.s.deadError(); err != nil {
		return nil, err
	}
	if err := validateClientFrame(f); err != nil {
		return nil, &stagedError{stage: stageProtocol, detail: err.Error()}
	}
	if ok, wait := w.queue.trySendOrWait(f, false); !ok {
		return wait, errQueueFull
	}
	return nil, nil
}

func (w *wsShared) start() {
	w.s.tr.wg.Add(1)
	go w.run()
}

func (w *wsShared) run() {
	defer w.s.tr.wg.Done()
	dialCtx, cancel := context.WithTimeout(w.s.ctx, w.s.tr.client.requestTimeout)
	conn, err := w.s.tr.dialWebSocket(dialCtx, "tproxy-v1."+w.s.token)
	cancel()
	if err != nil {
		w.s.fail(err)
		return
	}
	w.s.tr.wg.Add(2)
	go w.writeLoop(conn)
	go w.readLoop(conn)
}

func (w *wsShared) close(error) { w.queue.abort() }

func (w *wsShared) deleteSession(ctx context.Context) { w.s.deleteSessionNow(ctx) }

func (w *wsShared) writeLoop(conn *websocket.Conn) {
	defer w.s.tr.wg.Done()
	for {
		batch, batchBytes, items, wait, dead := w.queue.takeOrRegister()
		if dead {
			return
		}
		if len(batch) == 0 {
			select {
			case <-wait:
			case <-w.s.ctx.Done():
				return
			}
			continue
		}
		body := encodeBatch(batch)
		if err := conn.Write(w.s.ctx, websocket.MessageBinary, body); err != nil {
			w.queue.release(batchBytes, items)
			w.s.fail(sanitizeWSWriteError(err))
			return
		}
		w.queue.release(batchBytes, items)
	}
}

func (w *wsShared) readLoop(conn *websocket.Conn) {
	defer w.s.tr.wg.Done()
	for {
		typ, data, err := conn.Read(w.s.ctx)
		if err != nil {
			w.s.fail(sanitizeWSReadError(err))
			return
		}
		if typ != websocket.MessageBinary || len(data) == 0 {
			w.s.fail(&stagedError{stage: stageProtocol, detail: "non-binary websocket carrier message"})
			return
		}
		frames, err := parseFrames(data)
		if err != nil {
			w.s.fail(&stagedError{stage: stageProtocol, detail: "websocket carrier batch is malformed"})
			return
		}
		w.s.dispatch(frames)
		if w.s.isDead() {
			return
		}
	}
}

func sanitizeWSWriteError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &stagedError{stage: stageContextual, detail: "websocket write", err: err}
	}
	return &stagedError{stage: stageCarrier, detail: "websocket write failed", err: err}
}

func sanitizeWSReadError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &stagedError{stage: stageContextual, detail: "websocket read", err: err}
	}
	if websocket.CloseStatus(err) != -1 {
		return &stagedError{stage: stageCarrier, detail: "websocket closed by relay"}
	}
	return &stagedError{stage: stageCarrier, detail: "websocket read failed", err: err}
}

// wsLanes implements the stream-aware WebSocket carrier ("websocket-lanes"):
// one socket per nonzero stream, first message beginning with OPEN, every
// frame on the socket carrying the selected stream id. Failure to establish
// a lane fails the parent; failure of an established lane fails only its
// stream. There is no lane-zero socket: HELLO/WELCOME travel over HTTPS and
// RFC 6455 ping/pong provides liveness.
type wsLanes struct {
	s *parentSession
	*laneSet
	// sockets tracks established lane sockets by stream id.
	sockets *socketMap
}

// wsLane is the per-socket state attached to one lane dial.
type wsLane struct {
	id    uint32
	queue *frameQueue
	// established is set once the upgrade completes; before that a socket
	// failure is parent-carrier failure, after it a lane-local one.
	established atomic.Bool
}

func newWSLanes(s *parentSession) *wsLanes {
	w := &wsLanes{s: s, sockets: &socketMap{m: map[uint32]*websocket.Conn{}}}
	w.laneSet = newLaneSet(s, func(l *lane) {
		s.tr.wg.Add(1)
		go w.dialLane(&wsLane{id: l.id, queue: l.queue})
	})
	return w
}

func (w *wsLanes) dialLane(l *wsLane) {
	defer w.s.tr.wg.Done()
	subprotocol := "tproxy-lane-v1." + w.s.token + "." + strconv.FormatUint(uint64(l.id), 10)
	dialCtx, cancel := context.WithTimeout(w.s.ctx, w.s.tr.client.requestTimeout)
	conn, err := w.s.tr.dialWebSocket(dialCtx, subprotocol)
	cancel()
	if err != nil {
		// Failure to establish a new lane is parent-carrier failure.
		w.retire(l.id)
		w.s.fail(err)
		return
	}
	w.sockets.put(l.id, conn)
	l.established.Store(true)

	w.s.tr.wg.Add(2)
	go w.laneWriteLoop(l, conn)
	go w.laneReadLoop(l, conn)
}

// sendControl overrides the lane set for stream zero: no lane-zero socket
// exists in this mode, so session PONGs have no carrier and are dropped.
func (w *wsLanes) sendControl(f frame) error {
	if f.StreamID == 0 {
		return nil
	}
	return w.laneSet.sendControl(f)
}

// returnWindow likewise has no lane-zero carrier in this mode.
func (w *wsLanes) returnWindow(id, delta uint32) error {
	if id == 0 {
		return nil
	}
	return w.laneSet.returnWindow(id, delta)
}

// retire permanently finishes a lane and forgets its socket, so both of its
// loops exit instead of idling until the session ends.
func (w *wsLanes) retire(id uint32) {
	w.finishLane(id)
	w.sockets.delete(id)
}

func (w *wsLanes) start() {}

func (w *wsLanes) close(error) {
	w.each(func(l *lane) { l.queue.abort() })
	for _, conn := range w.sockets.snapshot() {
		_ = conn.CloseNow()
	}
}

func (w *wsLanes) deleteSession(ctx context.Context) { w.s.deleteSessionNow(ctx) }

// socketMap is the id → established-socket registry of a wsLanes carrier.
type socketMap struct {
	mu sync.Mutex
	m  map[uint32]*websocket.Conn
}

func (s *socketMap) put(id uint32, conn *websocket.Conn) {
	s.mu.Lock()
	s.m[id] = conn
	s.mu.Unlock()
}

func (s *socketMap) get(id uint32) *websocket.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[id]
}

func (s *socketMap) delete(id uint32) {
	s.mu.Lock()
	delete(s.m, id)
	s.mu.Unlock()
}

func (s *socketMap) snapshot() []*websocket.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*websocket.Conn, 0, len(s.m))
	for _, conn := range s.m {
		out = append(out, conn)
	}
	return out
}

// laneWriteLoop drains one lane socket in order; the first message always
// begins with OPEN because OPEN is enqueued before any DATA.
func (w *wsLanes) laneWriteLoop(l *wsLane, conn *websocket.Conn) {
	defer w.s.tr.wg.Done()
	for {
		batch, batchBytes, items, wait, dead := l.queue.takeOrRegister()
		if dead {
			return
		}
		if len(batch) == 0 {
			select {
			case <-wait:
			case <-w.s.ctx.Done():
				return
			}
			continue
		}
		closing := false
		for _, f := range batch {
			if f.Type == frameClose {
				closing = true
			}
		}
		body := encodeBatch(batch)
		if err := conn.Write(w.s.ctx, websocket.MessageBinary, body); err != nil {
			l.queue.release(batchBytes, items)
			w.global.release(batchBytes, items)
			w.laneSocketFailed(l, sanitizeWSWriteError(err))
			return
		}
		l.queue.release(batchBytes, items)
		w.global.release(batchBytes, items)
		if closing {
			// CLOSE completes the lane shutdown; close the socket.
			w.retire(l.id)
			_ = conn.Close(websocket.StatusNormalClosure, "")
			return
		}
	}
}

func (w *wsLanes) laneReadLoop(l *wsLane, conn *websocket.Conn) {
	defer w.s.tr.wg.Done()
	for {
		typ, data, err := conn.Read(w.s.ctx)
		if err != nil {
			w.laneSocketFailed(l, sanitizeWSReadError(err))
			return
		}
		if typ != websocket.MessageBinary || len(data) == 0 {
			w.s.fail(&stagedError{stage: stageProtocol, detail: "non-binary lane websocket message"})
			return
		}
		frames, err := parseFrames(data)
		if err != nil {
			w.s.fail(&stagedError{stage: stageProtocol, detail: "lane websocket batch is malformed"})
			return
		}
		closedSeen := false
		for _, f := range frames {
			if f.StreamID != l.id {
				// Invalid relay message on a lane socket is parent failure.
				w.s.fail(&stagedError{stage: stageProtocol, detail: "cross-lane frame on lane websocket"})
				return
			}
			if f.Type == frameClose {
				closedSeen = true
			}
		}
		w.s.dispatch(frames)
		if closedSeen {
			// CLOSE is an abort: retire the lane and drop anything pending.
			w.retire(l.id)
			_ = conn.CloseNow()
			return
		}
	}
}

// laneSocketFailed applies an established-lane socket failure: only this
// lane's stream fails; siblings and the parent session stay alive.
func (w *wsLanes) laneSocketFailed(l *wsLane, err error) {
	if conn := w.sockets.get(l.id); conn != nil {
		_ = conn.CloseNow()
	}
	w.retire(l.id)
	if c := w.s.streamLookup(l.id); c != nil {
		c.parentFailed(err)
	}
}
