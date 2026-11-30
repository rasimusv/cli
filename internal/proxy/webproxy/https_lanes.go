package webproxy

import (
	"context"
	"net/http"
	"strconv"
)

// httpsLanes implements the stream-aware HTTPS carrier ("https-lanes"): one
// independent lane per logical stream, lane zero carrying session PONG
// traffic, each lane with its own sequence, cursor, byte-identical retry
// state and at most one active request per direction.
type httpsLanes struct {
	s *parentSession
	*laneSet
}

func newHTTPSLanes(s *parentSession) *httpsLanes {
	h := &httpsLanes{s: s}
	h.laneSet = newLaneSet(s, func(l *lane) {
		s.tr.wg.Add(1)
		go h.upLoop(l)
	})
	return h
}

// startPoll begins the downlink poll of a lane exactly once. A stream lane
// is polled only after its first uplink batch, the OPEN, was acknowledged:
// the reference relay rejects a poll for a lane that has not opened yet,
// while the OPEN itself may still be queued client-side.
func (h *httpsLanes) startPoll(l *lane) {
	l.pollOnce.Do(func() {
		h.s.tr.wg.Add(1)
		go h.pollLoop(l)
	})
}

func (h *httpsLanes) start() {
	// Lane zero exists on the relay from session creation and carries
	// session-level PONG traffic.
	if l, ok := h.lane(0); ok {
		h.startPoll(l)
	}
}

func (h *httpsLanes) close(error) {
	h.each(func(l *lane) { l.queue.abort() })
}

func (h *httpsLanes) deleteSession(ctx context.Context) { h.s.deleteSessionNow(ctx) }

func (h *httpsLanes) upLoop(l *lane) {
	defer h.s.tr.wg.Done()
	seq := uint64(0)
	for {
		batch, batchBytes, items, wait, dead := l.queue.takeOrRegister()
		if dead {
			return
		}
		if len(batch) == 0 {
			select {
			case <-wait:
			case <-h.s.ctx.Done():
				return
			}
			continue
		}
		seq++
		body := encodeBatch(batch)
		resp, err := h.s.tr.carrierDo(h.s.ctx, carrierRequest{
			op:     "lane uplink",
			method: http.MethodPost,
			path:   "api/v1/up",
			bearer: h.s.token,
			body:   body,
			header: map[string]string{
				"X-Up-Seq":  strconv.FormatUint(seq, 10),
				"X-Lane-ID": strconv.FormatUint(uint64(l.id), 10),
			},
		})
		if err != nil {
			h.s.fail(err)
			return
		}
		if resp.status != http.StatusNoContent {
			h.s.fail(statusErr(stageCarrier, "lane uplink", resp.status))
			return
		}
		if resp.header.Get("X-Up-Ack") != strconv.FormatUint(seq, 10) {
			h.s.fail(&stagedError{stage: stageProtocol, detail: "lane uplink acknowledgment does not match the sequence"})
			return
		}
		l.queue.release(batchBytes, items)
		h.global.release(batchBytes, items)
		if h.s.ctx.Err() == nil {
			h.startPoll(l)
		}
	}
}

func (h *httpsLanes) pollLoop(l *lane) {
	defer h.s.tr.wg.Done()
	cursor := uint64(0)
	for {
		resp, err := h.s.tr.carrierDo(h.s.ctx, carrierRequest{
			op:     "lane downlink poll",
			method: http.MethodPost,
			path:   "api/v1/down",
			bearer: h.s.token,
			header: map[string]string{
				"X-Down-Cursor": strconv.FormatUint(cursor, 10),
				"X-Lane-ID":     strconv.FormatUint(uint64(l.id), 10),
			},
		})
		if err != nil {
			h.s.fail(err)
			return
		}
		// The status decides first: an error response carries no cursor.
		switch resp.status {
		case http.StatusNoContent, http.StatusOK:
		default:
			h.s.fail(statusErr(stageCarrier, "lane downlink poll", resp.status))
			return
		}
		next, err := parseUintHeader(resp.header.Get("X-Down-Cursor"))
		if err != nil {
			h.s.fail(&stagedError{stage: stageProtocol, detail: "lane downlink response has a malformed cursor"})
			return
		}
		if resp.status == http.StatusNoContent {
			if resp.header.Get("X-Lane-Closed") == "1" {
				h.finishLane(l.id)
				return
			}
			if next != cursor {
				h.s.fail(&stagedError{stage: stageProtocol, detail: "empty lane poll advanced the cursor"})
				return
			}
			continue
		}
		if next != cursor+1 {
			h.s.fail(&stagedError{stage: stageProtocol, detail: "lane cursor did not advance by one"})
			return
		}
		frames, err := parseFrames(resp.body)
		if err != nil {
			h.s.fail(&stagedError{stage: stageProtocol, detail: "lane downlink batch is malformed"})
			return
		}
		for _, f := range frames {
			if f.StreamID != l.id {
				h.s.fail(&stagedError{stage: stageProtocol, detail: "cross-lane frame in lane downlink"})
				return
			}
		}
		h.s.dispatch(frames)
		if h.s.isDead() {
			return
		}
		cursor = next
	}
}
