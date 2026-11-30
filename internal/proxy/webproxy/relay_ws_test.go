package webproxy

// The WebSocket part of the fake relay.

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

var _ = registerRelayWS((*relay).serveWS)

func (r *relay) serveWS(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet || req.Header.Get("Authorization") != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	protocols := headerTokensForTest(req.Header, "Sec-WebSocket-Protocol")
	if len(protocols) != 1 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	p := protocols[0]
	var token string
	var laneID uint32
	lanes := false
	if strings.HasPrefix(p, "tproxy-v1.") {
		token = strings.TrimPrefix(p, "tproxy-v1.")
	} else if strings.HasPrefix(p, "tproxy-lane-v1.") {
		lanes = true
		rest := strings.TrimPrefix(p, "tproxy-lane-v1.")
		parts := strings.Split(rest, ".")
		if len(parts) != 2 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		token = parts[0]
		v, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil || v == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		laneID = uint32(v)
	} else {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s := r.session(token)
	if s == nil || (lanes && s.mode != carrierWebSocketLanes) || (!lanes && s.mode != carrierWebSocket) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if lanes {
		s.mu.Lock()
		if st := s.streams[laneID]; st == nil {
			st = &relayStream{id: laneID,
				receiveWindow: initialStreamWindow, sendCredit: initialStreamWindow,
				creditCh: make(chan struct{}, 1)}
			s.streams[laneID] = st
			go r.echoLoop(s, st)
		}
		s.mu.Unlock()
	}
	conn, err := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{p}})
	if err != nil {
		return
	}
	conn.SetReadLimit(defaultBatchBytes + (64 << 10))
	go r.wsUpLoop(s, conn, laneID, lanes)
	if !lanes {
		if r.pingOnDown {
			r.maybePing(s)
		}
		go r.wsDownLoop(s, conn)
	} else {
		go r.laneWSDownLoop(s, conn, laneID)
	}
}

func (r *relay) wsUpLoop(s *relaySession, conn *websocket.Conn, laneID uint32, lanes bool) {
	for {
		typ, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			return
		}
		frames, err := parseFrames(data)
		if err != nil {
			return
		}
		for _, f := range frames {
			if lanes && f.StreamID != laneID {
				return
			}
		}
		r.applyClientFrames(s, frames)
		if lanes {
			for _, f := range frames {
				if f.Type == frameClose {
					_ = conn.Close(websocket.StatusNormalClosure, "")
					return
				}
			}
		}
	}
}

// wsDownLoop multiplexes the shared session queue onto one socket.
func (r *relay) wsDownLoop(s *relaySession, conn *websocket.Conn) {
	var pending []frame
	for {
		s.mu.Lock()
		for len(s.queue) == 0 && !s.deleted {
			s.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			s.mu.Lock()
		}
		if s.deleted {
			s.mu.Unlock()
			_ = conn.CloseNow()
			return
		}
		pending = append(pending, takeDownBatch(&s.queue)...)
		s.mu.Unlock()

		var body []byte
		for _, f := range pending {
			body = appendFrame(body, f)
		}
		pending = pending[:0]
		if err := conn.Write(context.Background(), websocket.MessageBinary, body); err != nil {
			return
		}
		if r.killSharedWS {
			_ = conn.CloseNow()
			return
		}
	}
}

// laneWSDownLoop delivers one lane's queue to its socket.
func (r *relay) laneWSDownLoop(s *relaySession, conn *websocket.Conn, laneID uint32) {
	for {
		s.mu.Lock()
		lane := s.lanes[laneID]
		if lane == nil {
			lane = &relayLane{id: laneID}
			s.lanes[laneID] = lane
		}
		for len(lane.queue) == 0 && !lane.closed && !s.deleted {
			s.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			s.mu.Lock()
		}
		if s.deleted {
			s.mu.Unlock()
			_ = conn.CloseNow()
			return
		}
		batch := takeDownBatch(&lane.queue)
		closed := lane.closed
		s.mu.Unlock()

		var body []byte
		for _, f := range batch {
			body = appendFrame(body, f)
		}
		if len(body) != 0 {
			if err := conn.Write(context.Background(), websocket.MessageBinary, body); err != nil {
				return
			}
		}
		if closed && len(batch) == 0 {
			_ = conn.Close(websocket.StatusNormalClosure, "")
			return
		}
	}
}

// headerTokensForTest splits a repeated-or-comma header into tokens, like
// the server-side websocket.Subprotocols helper.
func headerTokensForTest(h http.Header, key string) []string {
	var out []string
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}
