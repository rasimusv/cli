package webproxy

import "sync"

// This file holds the machinery shared by the two lanes carriers
// (https-lanes and websocket-lanes): global uplink accounting and the
// per-stream lane registry.

// usage is global byte/item accounting shared by all lanes of one session.
type usage struct {
	mu           sync.Mutex
	bytes, items int

	space broadcast
}

// tryCharge reserves accounting for one frame. Control frames may spend the
// global control reserve; data frames may not.
func (u *usage) tryCharge(frameBytes int, control bool) bool {
	ok, _ := u.tryChargeOrWait(frameBytes, control)
	return ok
}

// tryChargeOrWait is tryCharge that, when the accounting is exhausted,
// returns the channel signaled on the next release. The check and the
// registration share one lock, so a release can never be missed.
func (u *usage) tryChargeOrWait(frameBytes int, control bool) (ok bool, wait <-chan struct{}) {
	u.mu.Lock()
	defer u.mu.Unlock()
	limitBytes, limitItems := globalQueueBytes-globalControlBytes, globalQueueItems-globalControlItems
	if control {
		limitBytes, limitItems = globalQueueBytes, globalQueueItems
	}
	if u.bytes+frameBytes > limitBytes || u.items+1 > limitItems {
		return false, u.space.channel()
	}
	u.bytes += frameBytes
	u.items++
	return true, nil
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
	// pollOnce starts the lane's downlink poll once, after its first
	// acknowledged uplink batch (https-lanes only; see newHTTPSLanes).
	pollOnce sync.Once
}

func newLaneSet(s *parentSession, startLane func(l *lane)) *laneSet {
	return &laneSet{
		s: s, global: &usage{},
		lanes: map[uint32]*lane{}, dead: map[uint32]bool{},
		startLane: startLane,
	}
}

// lane returns the lane for a stream id, creating it on first use, or false
// for a retired stream id. The lookup, the tombstone check and the creation
// are atomic, so a retired id is never revived. Lane zero (session control)
// uses a small control-only queue.
func (h *laneSet) lane(id uint32) (*lane, bool) {
	h.mu.Lock()
	if h.dead[id] {
		h.mu.Unlock()
		return nil, false
	}
	if l, ok := h.lanes[id]; ok {
		h.mu.Unlock()
		return l, true
	}
	limitBytes, limitItems, ctrlBytes, ctrlItems := laneQueueBytes, laneQueueItems, laneControlBytes, laneControlItems
	if id == 0 {
		limitBytes, limitItems, ctrlBytes, ctrlItems = laneControlBytes, laneControlItems, 0, 0
	}
	l := &lane{id: id, queue: newFrameQueue(limitBytes, limitItems, ctrlBytes, ctrlItems)}
	h.lanes[id] = l
	h.mu.Unlock()
	h.startLane(l)
	return l, true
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

// sendControl enqueues a control-class frame for a stream lane without
// blocking. Control for a retired lane is dropped.
func (h *laneSet) sendControl(f frame) error {
	if err := h.s.deadError(); err != nil {
		return err
	}
	l, ok := h.lane(f.StreamID)
	if !ok {
		return nil
	}
	size := frameSize(f)
	if !h.global.tryCharge(size, true) {
		return errControlFull
	}
	if !l.queue.sendControl(f) {
		h.global.release(size, 1)
		if l.queue.isAborted() {
			return nil // the lane was retired in between
		}
		return errControlFull
	}
	return nil
}

// returnWindow returns receive credit for a stream lane without blocking.
func (h *laneSet) returnWindow(id, delta uint32) error {
	if err := h.s.deadError(); err != nil {
		return nil
	}
	l, ok := h.lane(id)
	if !ok {
		return nil
	}
	const size = frameHeaderSize + 4
	if !h.global.tryCharge(size, true) {
		return errControlFull
	}
	if !l.queue.addWindow(id, delta) {
		h.global.release(size, 1)
		if l.queue.isAborted() {
			return nil
		}
		return errControlFull
	}
	return nil
}

// trySendData attempts a non-blocking data enqueue for a stream lane.
func (h *laneSet) trySendData(f frame) (wait <-chan struct{}, err error) {
	if err := h.s.deadError(); err != nil {
		return nil, err
	}
	if err := validateClientFrame(f); err != nil {
		return nil, &stagedError{stage: stageProtocol, detail: err.Error()}
	}
	l, ok := h.lane(f.StreamID)
	if !ok {
		return nil, &stagedError{stage: stageProtocol, detail: "closed lane was reused"}
	}
	size := frameSize(f)
	if ok, wait := h.global.tryChargeOrWait(size, false); !ok {
		return wait, errQueueFull
	}
	if ok, wait := l.queue.trySendOrWait(f, false); !ok {
		h.global.release(size, 1)
		return wait, errQueueFull
	}
	return nil, nil
}
