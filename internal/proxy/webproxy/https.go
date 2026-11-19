package webproxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand" // #nosec G404 // retry backoff jitter only, not cryptographic
	"net/http"
	"strconv"
	"time"
)

// carrierRequest describes one carrier HTTP operation. op is used in
// sanitized errors only.
type carrierRequest struct {
	op     string
	method string
	path   string // relative to the endpoint base, e.g. "api/v1/up"
	bearer string
	// body is nil for bodyless requests (no Content-Type is sent); non-nil
	// bodies are sent as application/octet-stream.
	body   []byte
	header map[string]string
}

// response describes a completed carrier HTTP exchange.
type carrierResponse struct {
	status int
	header http.Header
	body   []byte
}

// once performs one HTTP attempt with the per-attempt timeout.
func (t *Transport) carrierOnce(ctx context.Context, req carrierRequest) (carrierResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, t.client.requestTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, req.method, t.ep.BaseURL+req.path, http.NoBody)
	if err != nil {
		return carrierResponse{}, &stagedError{stage: stageNetwork, detail: req.op, err: err}
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.bearer)
	if req.body != nil {
		httpReq.Header.Set("Content-Type", "application/octet-stream")
		httpReq.Body = io.NopCloser(bytes.NewReader(req.body))
		httpReq.ContentLength = int64(len(req.body))
	}
	httpReq.Header.Set("Origin", "https://"+t.ep.Host)
	httpReq.Header.Set("Cache-Control", "no-store")
	for k, v := range req.header {
		httpReq.Header.Set(k, v)
	}

	resp, err := t.client.http.Do(httpReq)
	if err != nil {
		return carrierResponse{}, sanitizeHTTPError(err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	// Bound response bodies well above the carrier batch target: the
	// default is 2 MiB, but deployments may tune it up to their HTTP body
	// limit, so the hard read bound leaves generous headroom while keeping
	// memory bounded.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCarrierBodyBytes))
	if err != nil {
		return carrierResponse{}, sanitizeHTTPError(err)
	}
	return carrierResponse{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// carrierDo performs a carrier HTTP operation with identical-bytes retries:
// network failures and 408/429/502/504 responses are retried with bounded
// attempts and backoff; 503 honors Retry-After without a fixed count inside
// the absolute budget. A non-retryable response is returned to the caller for
// endpoint-specific validation.
func (t *Transport) carrierDo(ctx context.Context, req carrierRequest) (carrierResponse, error) {
	deadline := time.Now().Add(t.client.retryBudget)
	attempt := 0
	delay := 250 * time.Millisecond
	for {
		resp, err := t.carrierOnce(ctx, req)
		if err == nil {
			if resp.status != http.StatusServiceUnavailable {
				return resp, nil
			}
			// 503: Retry-After hint, byte-identical retry, no fixed count.
			if err := ctx.Err(); err != nil {
				return carrierResponse{}, &stagedError{stage: stageContextual, detail: req.op, err: err}
			}
			if time.Now().After(deadline) {
				return carrierResponse{}, &stagedError{stage: stageCarrier,
					detail: req.op + " retry budget exhausted"}
			}
			pause(t.retryAfter(resp.header), nil)
			continue
		}
		attempt++
		if attempt >= carrierMaxAttempts || time.Now().After(deadline) {
			return carrierResponse{}, &stagedError{stage: stageCarrier,
				detail: fmt.Sprintf("%s failed after %d attempts", req.op, attempt), err: err}
		}
		jitter := time.Duration(rand.Int63n(int64(delay/4) + 1)) // #nosec G404 // backoff jitter only
		pause(delay+jitter, ctx)
		delay *= 2
		if delay > 5*time.Second {
			delay = 5 * time.Second
		}
	}
}

func pause(d time.Duration, ctx context.Context) {
	if d <= 0 {
		d = time.Millisecond
	}
	if ctx == nil {
		time.Sleep(d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (t *Transport) retryAfter(header http.Header) time.Duration {
	v := header.Get("Retry-After")
	if v == "" {
		return time.Second
	}
	if secs, err := strconv.ParseFloat(v, 64); err == nil && secs >= 0 {
		d := time.Duration(secs * float64(time.Second))
		if d > 30*time.Second {
			d = 30 * time.Second
		}
		return d
	}
	if when, err := http.ParseTime(v); err == nil {
		if d := time.Until(when); d > 0 {
			if d > 30*time.Second {
				d = 30 * time.Second
			}
			return d
		}
		return 0
	}
	return time.Second
}

// createSession performs discovery-authenticated session creation: the HELLO
// exchange over HTTPS that all four carrier modes share.
func createSession(ctx context.Context, tr *Transport, d discovered) (*parentSession, error) {
	resp, err := tr.carrierDo(ctx, carrierRequest{
		op:     "session create",
		method: http.MethodPost,
		path:   "api/v1/session",
		bearer: d.Bootstrap,
		body:   appendFrame(nil, helloFrame()),
	})
	if err != nil {
		if Stage(err) == stageCarrier {
			return nil, &stagedError{stage: stageSession, detail: "session create failed", err: err}
		}
		return nil, err
	}
	if resp.status != http.StatusOK {
		return nil, statusErr(stageSession, "session create", resp.status)
	}
	token := resp.header.Get("X-Session-Token")
	mode := resp.header.Get("X-Carrier-Mode")
	cursor := resp.header.Get("X-Down-Cursor")
	if !validTokenShape(token) {
		return nil, &stagedError{stage: stageSession, detail: "session response lacks a valid session token"}
	}
	switch mode {
	case carrierHTTPS, carrierHTTPSLanes, carrierWebSocket, carrierWebSocketLanes:
	default:
		return nil, &stagedError{stage: stageProfile,
			detail: "session response carries unsupported carrier mode " + strconv.Quote(mode)}
	}
	if cursor != "0" {
		return nil, &stagedError{stage: stageProtocol, detail: "session response has a nonzero down cursor"}
	}
	if len(resp.body) > 64 {
		return nil, &stagedError{stage: stageProtocol, detail: "session response body exceeds the HELLO bound"}
	}
	welcome, err := parseSingleFrame(resp.body)
	if err != nil || welcome.Type != frameWelcome || welcome.StreamID != 0 || len(welcome.Payload) != 0 {
		return nil, &stagedError{stage: stageProtocol, detail: "session response is not one WELCOME frame"}
	}

	s := &parentSession{tr: tr, token: token, mode: mode, streams: map[uint32]*streamConn{}}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	switch mode {
	case carrierHTTPS:
		s.impl = newHTTPSShared(s)
	case carrierHTTPSLanes:
		s.impl = newHTTPSLanes(s)
	case carrierWebSocket:
		s.impl = newWSShared(s)
	default:
		s.impl = newWSLanes(s)
	}
	// The WaitGroup entry is released exactly once by parentSession.fail,
	// which every terminal path funnels through.
	tr.wg.Add(1)
	s.impl.start()
	return s, nil
}

// deleteSession performs the best-effort authenticated DELETE used on
// transport close. Single attempt: cleanup is bounded, never retried.
func (s *parentSession) deleteSessionNow(ctx context.Context) {
	if s.token == "" {
		return
	}
	_, _ = s.tr.carrierOnce(ctx, carrierRequest{
		op:     "session delete",
		method: http.MethodDelete,
		path:   "api/v1/session",
		bearer: s.token,
	})
}

// httpsShared implements the serialized HTTPS carrier ("https" mode): one
// bounded uplink queue with X-Up-Seq stop-and-wait and one newest-wins
// long-poll downlink with an X-Down-Cursor acknowledgment.
type httpsShared struct {
	s     *parentSession
	queue *frameQueue
}

func newHTTPSShared(s *parentSession) *httpsShared {
	return &httpsShared{s: s, queue: newFrameQueue(globalQueueBytes, globalQueueItems, globalControlBytes, globalControlItems)}
}

func (h *httpsShared) sendControl(ctx context.Context, f frame) error {
	for {
		if err := h.s.deadError(); err != nil {
			return err
		}
		if h.queue.trySend(f, true) {
			return nil
		}
		select {
		case <-h.queue.wait():
		case <-h.s.ctx.Done():
			return h.s.deadError()
		case <-ctx.Done():
			return &stagedError{stage: stageContextual, detail: "control send", err: ctx.Err()}
		}
	}
}

func (h *httpsShared) trySendData(f frame) error {
	if err := h.s.deadError(); err != nil {
		return err
	}
	if err := validateClientFrame(f); err != nil {
		return &stagedError{stage: stageProtocol, detail: err.Error()}
	}
	if !h.queue.trySend(f, false) {
		return errQueueFull
	}
	return nil
}

func (h *httpsShared) spaceWait(uint32) (lane, global <-chan struct{}) {
	return h.queue.wait(), nil
}

func (h *httpsShared) start() {
	h.s.tr.wg.Add(2)
	go h.upLoop()
	go h.downLoop()
}

func (h *httpsShared) close(error) { h.queue.abort() }

func (h *httpsShared) deleteSession(ctx context.Context) { h.s.deleteSessionNow(ctx) }

func (h *httpsShared) closeStream(c *streamConn) {
	_ = h.sendControl(h.s.ctx, frame{Type: frameClose, StreamID: c.id})
}

func (h *httpsShared) upLoop() {
	defer h.s.tr.wg.Done()
	seq := uint64(0)
	for {
		batch, batchBytes, items := h.queue.take()
		if len(batch) == 0 {
			select {
			case <-h.queue.wait():
			case <-h.s.ctx.Done():
				return
			}
			continue
		}
		seq++
		body := encodeBatch(batch)
		resp, err := h.s.tr.carrierDo(h.s.ctx, carrierRequest{
			op:     "uplink",
			method: http.MethodPost,
			path:   "api/v1/up",
			bearer: h.s.token,
			body:   body,
			header: map[string]string{"X-Up-Seq": strconv.FormatUint(seq, 10)},
		})
		if err != nil {
			h.s.fail(err)
			return
		}
		if resp.status != http.StatusNoContent {
			h.s.fail(statusErr(stageCarrier, "uplink", resp.status))
			return
		}
		if resp.header.Get("X-Up-Ack") != strconv.FormatUint(seq, 10) {
			h.s.fail(&stagedError{stage: stageProtocol, detail: "uplink acknowledgment does not match the sequence"})
			return
		}
		h.queue.release(batchBytes, items)
	}
}

func (h *httpsShared) downLoop() {
	defer h.s.tr.wg.Done()
	cursor := uint64(0)
	for {
		resp, err := h.s.tr.carrierDo(h.s.ctx, carrierRequest{
			op:     "downlink poll",
			method: http.MethodPost,
			path:   "api/v1/down",
			bearer: h.s.token,
			header: map[string]string{"X-Down-Cursor": strconv.FormatUint(cursor, 10)},
		})
		if err != nil {
			h.s.fail(err)
			return
		}
		next, err := parseUintHeader(resp.header.Get("X-Down-Cursor"))
		if err != nil {
			h.s.fail(&stagedError{stage: stageProtocol, detail: "downlink response has a malformed cursor"})
			return
		}
		switch resp.status {
		case http.StatusNoContent:
			if next != cursor {
				h.s.fail(&stagedError{stage: stageProtocol, detail: "empty downlink poll advanced the cursor"})
				return
			}
		case http.StatusOK:
			if next != cursor+1 {
				h.s.fail(&stagedError{stage: stageProtocol, detail: "downlink cursor did not advance by one"})
				return
			}
			frames, err := parseFrames(resp.body)
			if err != nil {
				h.s.fail(&stagedError{stage: stageProtocol, detail: "downlink batch is malformed"})
				return
			}
			h.s.dispatch(frames)
			if h.s.isDead() {
				return
			}
			cursor = next
		default:
			h.s.fail(statusErr(stageCarrier, "downlink poll", resp.status))
			return
		}
	}
}

func parseUintHeader(v string) (uint64, error) {
	if v == "" {
		return 0, fmt.Errorf("missing header")
	}
	n, err := strconv.ParseUint(v, 10, 63)
	if err != nil || strconv.FormatUint(n, 10) != v {
		return 0, fmt.Errorf("noncanonical integer header")
	}
	return n, nil
}

func encodeBatch(batch []frame) []byte {
	var body []byte
	for _, f := range batch {
		body = appendFrame(body, f)
	}
	return body
}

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
		s.tr.wg.Add(2)
		go h.upLoop(l)
		go h.pollLoop(l)
	})
	return h
}

func (h *httpsLanes) start() {
	// Lane zero carries session-level PONG traffic.
	_ = h.lane(0)
}

func (h *httpsLanes) close(error) {
	h.each(func(l *lane) { l.queue.abort() })
}

func (h *httpsLanes) deleteSession(ctx context.Context) { h.s.deleteSessionNow(ctx) }

func (h *httpsLanes) closeStream(c *streamConn) {
	_ = h.sendControl(h.s.ctx, frame{Type: frameClose, StreamID: c.id})
}

func (h *httpsLanes) upLoop(l *lane) {
	defer h.s.tr.wg.Done()
	seq := uint64(0)
	for {
		batch, batchBytes, items := l.queue.take()
		if len(batch) == 0 {
			select {
			case <-l.queue.wait():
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
		next, err := parseUintHeader(resp.header.Get("X-Down-Cursor"))
		if err != nil {
			h.s.fail(&stagedError{stage: stageProtocol, detail: "lane downlink response has a malformed cursor"})
			return
		}
		switch resp.status {
		case http.StatusNoContent:
			if resp.header.Get("X-Lane-Closed") == "1" {
				h.finishLane(l.id)
				return
			}
			if next != cursor {
				h.s.fail(&stagedError{stage: stageProtocol, detail: "empty lane poll advanced the cursor"})
				return
			}
		case http.StatusOK:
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
		default:
			h.s.fail(statusErr(stageCarrier, "lane downlink poll", resp.status))
			return
		}
	}
}
