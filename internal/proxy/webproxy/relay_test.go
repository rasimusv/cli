package webproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// testCA issues the certificate used by the local TLS relay. The client
// verifies TLS through Options.Client injection of this CA pool; production
// verification is never disabled.
type testCA struct {
	pool *x509.CertPool
	cert tls.Certificate
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "webproxy-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &testCA{pool: pool, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

func (ca *testCA) serverCert(t *testing.T, names []string) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var caCert *x509.Certificate
	caCert, err = x509.ParseCertificate(ca.cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     names,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, &key.PublicKey, ca.cert.PrivateKey.(*rsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// relayRequest records the observable shape of one carrier request.
type relayRequest struct {
	method  string
	path    string
	query   string
	header  http.Header
	bodyLen int
}

// relayStream is one logical stream inside the relay, with a pipe-backed
// backend for echo or scripted close.
type relayStream struct {
	id             uint32
	closedByClient bool
	closedByRemote bool
	// receiveWindow is the relay-side credit for client→relay DATA.
	receiveWindow int
	// sendCredit is the client-granted credit for relay→client DATA.
	sendCredit int
	pendingUp  []byte
	creditCh   chan struct{}
}

func (st *relayStream) wakeCredit() {
	select {
	case st.creditCh <- struct{}{}:
	default:
	}
}

// relayLane carries the per-lane HTTP sequencing state (https-lanes).
type relayLane struct {
	id            uint32
	upSeq         uint64
	lastUpBody    string
	downCursor    uint64
	unacked       []byte
	unackedBase   uint64
	unackedFrames []frame
	queue         []frame // pending down frames
	closed        bool    // stream CLOSE seen and queue drained
	created       bool    // OPEN seen
}

// relaySession is one authenticated carrier session in the test relay.
type relaySession struct {
	token   string
	mode    string
	mu      sync.Mutex
	streams map[uint32]*relayStream
	lanes   map[uint32]*relayLane

	// shared https mode state
	upSeq         uint64
	lastUpBody    string
	downCursor    uint64
	unacked       []byte
	unackedFrames []frame
	unackedBase   uint64
	queue         []frame

	deleted bool
	wsReady chan *websocket.Conn // websocket mode
	wsErr   error
}

// relay is a minimal, protocol-conformant local relay modeled on the pinned
// tproxy-server behavior for the surface this client exercises.
type relay struct {
	t          *testing.T
	ca         *testCA
	server     *httptest.Server
	addr       string // 127.0.0.1:port
	host       string // canonical hostname the link uses
	basePath   string
	mode       string
	profile    string // "html" or "recovery"
	capability string
	secretHex  string

	mu         sync.Mutex
	bootstraps map[string]bool
	sessions   map[string]*relaySession
	requests   []relayRequest
	deleted    int
	pingQueued bool

	// failure-injection knobs
	pongSeen          bool
	redirectBridge    bool
	oversizeBridge    bool
	dropCreateOnce    bool
	wrongAckOnce      bool
	wrongCursorOnce   bool
	holdWindow        bool
	killSharedWS      bool
	skipCookies404    bool
	seenCreateBodies  []string
	lateFrameStreamID uint32
	pingOnDown        bool
}

func newRelay(t *testing.T, mode, profile string) *relay {
	t.Helper()
	const secret = "000102030405060708090a0b0c0d0e0f"
	r := &relay{
		t: t, ca: newTestCA(t), host: "relay.test", mode: mode, profile: profile,
		secretHex:  secret,
		bootstraps: map[string]bool{},
		sessions:   map[string]*relaySession{},
	}
	r.capability = "" // computed lazily to follow basePath

	tlsCert := r.ca.serverCert(t, []string{r.host})
	r.server = httptest.NewUnstartedServer(http.HandlerFunc(r.serve))
	r.server.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	r.server.StartTLS()
	r.addr = r.server.Listener.Addr().String()
	t.Cleanup(r.server.Close)
	return r
}

func endpointFor(t *testing.T, host, path, secretHex string) endpoint {
	t.Helper()
	marked := ""
	if path != "" {
		raw := append([]byte{0x70}, secretBytes(t, secretHex)...)
		marked = base64.RawURLEncoding.EncodeToString(raw)
	} else {
		marked = secretHex
	}
	link := "tg://webproxy?server=" + host + "&secret=" + marked
	if path != "" {
		link = "tg://webproxy?server=" + host + "%2F" + path + "&secret=" + marked
	}
	ep, err := ParseLink(link)
	if err != nil {
		t.Fatalf("endpointFor: %v", err)
	}
	return ep
}

func secretBytes(t *testing.T, hexStr string) []byte {
	t.Helper()
	_, secret, err := parseSecret(hexStr)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// client builds an Options.Client that verifies TLS against the test CA and
// routes the canonical relay host to the local listener.
func (r *relay) client() *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			d := net.Dialer{}
			conn, err := d.DialContext(ctx, network, r.addr)
			if err != nil {
				return nil, err
			}
			return tls.Client(conn, &tls.Config{
				ServerName: host,
				RootCAs:    r.ca.pool,
				NextProtos: []string{"http/1.1"},
			}), nil
		},
	}
	return &http.Client{Transport: tr}
}

func (r *relay) link(basePath string) string {
	if basePath == "" {
		return "tg://webproxy?server=" + r.host + "&secret=" + r.secretHex
	}
	marked := base64.RawURLEncoding.EncodeToString(append([]byte{0x70}, secretBytes(r.t, r.secretHex)...))
	return "tg://webproxy?server=" + r.host + "%2F" + basePath + "&secret=" + marked
}

// transport builds a wired transport for this relay.
func (r *relay) transport() *Transport {
	tr, err := NewTransport(r.link(r.basePath), Options{Client: r.client()})
	if err != nil {
		r.t.Fatal(err)
	}
	return tr
}

func (r *relay) record(req *http.Request, bodyLen int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, relayRequest{
		method: req.Method, path: req.URL.Path, query: req.URL.RawQuery,
		header: req.Header.Clone(), bodyLen: bodyLen,
	})
}

func (r *relay) requestsFor(method, path string) []relayRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []relayRequest
	for _, q := range r.requests {
		if q.method == method && q.path == path {
			out = append(out, q)
		}
	}
	return out
}

func (r *relay) newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (r *relay) expectedCapability() string {
	if r.capability != "" {
		return r.capability
	}
	return endpointFor(r.t, r.host, r.basePath, r.secretHex).Capability
}

func (r *relay) base() string {
	if r.basePath == "" {
		return "/"
	}
	return "/" + r.basePath + "/"
}

func (r *relay) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(req.Body, 8<<20))
	r.record(req, len(body))

	if req.URL.RawQuery != "" && !strings.HasPrefix(req.URL.Path, r.base()) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if req.URL.Path == r.base() && req.Method == http.MethodGet {
		r.serveBridge(w, req)
		return
	}
	if !strings.HasPrefix(req.URL.Path, r.base()+"api/v1/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	suffix := strings.TrimPrefix(req.URL.Path, r.base()+"api/v1/")
	if req.URL.RawQuery != "" || len(req.Header.Values("Authorization")) > 1 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !r.skipCookies404 && req.Header.Get("Cookie") != "" && suffix != "ws" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch suffix {
	case "session":
		r.serveSession(w, req, body)
	case "up":
		r.serveUp(w, req, body)
	case "down":
		r.serveDown(w, req)
	case "ws":
		r.serveWS(w, req)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// maybePing enqueues one session PING on stream zero through the mode's
// real down path.
func (r *relay) maybePing(s *relaySession) {
	r.mu.Lock()
	already := r.pingQueued
	r.pingQueued = true
	r.mu.Unlock()
	if already {
		return
	}
	s.mu.Lock()
	r.enqueueDown(s, 0, frame{Type: framePing, Payload: []byte("tick")})
	s.mu.Unlock()
}

func (r *relay) serveBridge(w http.ResponseWriter, req *http.Request) {
	if req.URL.Query().Get("bridge") != r.expectedCapability() {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.redirectBridge {
		w.Header().Set("Location", "https://example.org/")
		w.WriteHeader(http.StatusFound)
		return
	}
	if r.oversizeBridge {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(bytes.Repeat([]byte("x"), maxBridgeBody+1))
		return
	}
	bootstrap := r.newToken()
	r.mu.Lock()
	r.bootstraps[bootstrap] = true
	r.mu.Unlock()

	if r.profile == "recovery" {
		w.Header().Set("Content-Type", recoveryMediaType)
		fmt.Fprintf(w, `{"v":1,"bootstrap":%q,"limits":{"carrier_batch_bytes":2097152,`+
			`"pending_bytes_per_session":33554432,"pending_items_per_session":16384,"max_streams_per_session":64},`+
			`"timeouts":{"long_poll_secs":25,"bridge_request_secs":90,"bridge_retry_secs":90,`+
			`"bridge_recovery_secs":15,"websocket_open_secs":10,"reconnect_grace_secs":5},`+
			`"negotiation":{"enabled":false,"candidate_count":1,"deadlines_secs":[3,5,8,12],"carrier_probe_coalesce_ms":0}}`, bootstrap)
		return
	}
	// The pinned tproxy-server bridge page declaration.
	page := `<!doctype html><html><body><script nonce="n">
const relayBase="https:\/\/` + r.host + strings.ReplaceAll(r.base(), "/", `\/`) + `",bootstrap=` +
		strconv.Quote(bootstrap) + `,carrierMode=` + strconv.Quote(r.mode) + `;
</script></body></html>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(page))
}

func (r *relay) serveSession(w http.ResponseWriter, req *http.Request, body []byte) {
	auth := req.Header.Get("Authorization")
	token := strings.TrimPrefix(auth, "Bearer ")

	if req.Method == http.MethodDelete {
		r.mu.Lock()
		s := r.sessions[token]
		if s != nil {
			s.mu.Lock()
			s.deleted = true
			s.mu.Unlock()
			delete(r.sessions, token)
			r.deleted++
		}
		r.mu.Unlock()
		if s == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if req.Method != http.MethodPost || parseContentType(req.Header.Get("Content-Type")) != "application/octet-stream" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	r.mu.Lock()
	valid := r.bootstraps[token]
	r.mu.Unlock()
	if !valid {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if len(body) > 64 || validateHello(body) != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	r.mu.Lock()
	r.seenCreateBodies = append(r.seenCreateBodies, fmt.Sprintf("%x", body))
	drop := r.dropCreateOnce
	r.dropCreateOnce = false
	r.mu.Unlock()
	if drop {
		// Simulate a lost response: the client must retry byte-identically.
		hj, ok := w.(http.Hijacker)
		if ok {
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
		}
		return
	}
	// Bootstrap is consumed on successful creation.
	r.mu.Lock()
	delete(r.bootstraps, token)
	r.mu.Unlock()

	s := &relaySession{token: r.newToken(), mode: r.mode,
		streams: map[uint32]*relayStream{}, lanes: map[uint32]*relayLane{}, wsReady: make(chan *websocket.Conn, 1)}
	r.mu.Lock()
	r.sessions[s.token] = s
	r.mu.Unlock()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Session-Token", s.token)
	w.Header().Set("X-Carrier-Mode", r.mode)
	w.Header().Set("X-Down-Cursor", "0")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(appendFrame(nil, frame{Type: frameWelcome}))
}

func (r *relay) session(token string) *relaySession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[token]
}

// applyClientFrames runs the relay-side semantics for one uplink batch.
func (r *relay) applyClientFrames(s *relaySession, frames []frame) {
	for _, f := range frames {
		if err := validateClientFrame(f); err != nil {
			continue // the real relay 404s the batch; tests avoid this path
		}
		switch f.Type {
		case frameOpen:
			s.mu.Lock()
			st := s.streams[f.StreamID]
			if st == nil {
				st = &relayStream{id: f.StreamID,
					receiveWindow: initialStreamWindow, sendCredit: initialStreamWindow,
					creditCh: make(chan struct{}, 1)}
				s.streams[f.StreamID] = st
				if s.mode == carrierHTTPSLanes {
					if s.lanes[f.StreamID] == nil {
						s.lanes[f.StreamID] = &relayLane{id: f.StreamID}
					}
					s.lanes[f.StreamID].created = true
				}
				go r.echoLoop(s, st)
			}
			s.mu.Unlock()
		case frameData:
			s.mu.Lock()
			st := s.streams[f.StreamID]
			if st != nil && !st.closedByClient && !st.closedByRemote {
				if len(f.Payload) > st.receiveWindow {
					s.mu.Unlock()
					continue // over-window data is a protocol failure
				}
				st.receiveWindow -= len(f.Payload)
				st.pendingUp = append(st.pendingUp, f.Payload...)
				st.wakeCredit()
			}
			s.mu.Unlock()
		case frameWindow:
			s.mu.Lock()
			if st := s.streams[f.StreamID]; st != nil {
				delta, _ := windowDelta(f.Payload)
				st.sendCredit += int(delta)
				st.wakeCredit()
			}
			s.mu.Unlock()
		case frameClose:
			s.mu.Lock()
			if st := s.streams[f.StreamID]; st != nil {
				st.closedByClient = true
				st.pendingUp = nil
			}
			if s.mode == carrierHTTPSLanes || s.mode == carrierWebSocketLanes {
				if l := s.lanes[f.StreamID]; l != nil {
					l.closed = true
				}
			}
			s.mu.Unlock()
		case framePong:
			r.mu.Lock()
			r.pongSeen = true
			r.mu.Unlock()
		}
	}
}

// echoLoop drains admitted client DATA back to the downlink queue under the
// client-granted send credit, restoring the relay receive window and granting
// credit as bytes are consumed by the "backend socket".
func (r *relay) echoLoop(s *relaySession, st *relayStream) {
	for {
		s.mu.Lock()
		closed := st.closedByClient || st.closedByRemote
		credit := st.sendCredit
		pending := len(st.pendingUp)
		s.mu.Unlock()
		if closed {
			return
		}
		if pending == 0 || credit == 0 {
			select {
			case <-st.creditCh:
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		n := dataChunk
		if n > credit {
			n = credit
		}
		if n > pending {
			n = pending
		}
		s.mu.Lock()
		chunk := append([]byte(nil), st.pendingUp[:n]...)
		st.pendingUp = st.pendingUp[n:]
		st.sendCredit -= n
		if !r.holdWindow {
			st.receiveWindow += n
			r.enqueueDown(s, st.id, windowFrame(st.id, uint32(n)))
		}
		r.enqueueDown(s, st.id, frame{Type: frameData, StreamID: st.id, Payload: chunk})
		s.mu.Unlock()
	}
}

// enqueueDown appends a relay→client frame to the session (or lane) queue.
func (r *relay) enqueueDown(s *relaySession, streamID uint32, f frame) {
	if s.mode == carrierHTTPSLanes || s.mode == carrierWebSocketLanes {
		lane := s.lanes[streamID]
		if lane == nil {
			lane = &relayLane{id: streamID}
			s.lanes[streamID] = lane
		}
		lane.queue = append(lane.queue, f)
		return
	}
	s.queue = append(s.queue, f)
}

func (r *relay) serveUp(w http.ResponseWriter, req *http.Request, body []byte) {
	if req.Method != http.MethodPost || parseContentType(req.Header.Get("Content-Type")) != "application/octet-stream" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	sequence, err := parseUintHeader(req.Header.Get("X-Up-Seq"))
	if err != nil || sequence == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s := r.session(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
	if s == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	laneID := uint32(0)
	hasLane := false
	if s.mode == carrierHTTPSLanes {
		v, err := parseUintHeader(req.Header.Get("X-Lane-ID"))
		if err != nil || v > maxStreamID {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		laneID, hasLane = uint32(v), true
	} else if req.Header.Get("X-Lane-ID") != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	frames, err := parseFrames(body)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if hasLane {
		for _, f := range frames {
			if f.StreamID != laneID {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
	}

	s.mu.Lock()
	if hasLane {
		lane := s.lanes[laneID]
		if lane == nil {
			lane = &relayLane{id: laneID}
			s.lanes[laneID] = lane
		}
		if lane.closed && len(frames) > 0 {
			// Late frames for a closed lane are acknowledged and ignored.
			w.Header().Set("X-Up-Ack", strconv.FormatUint(sequence, 10))
			w.WriteHeader(http.StatusNoContent)
			s.mu.Unlock()
			return
		}
		if sequence == lane.upSeq+1 {
			lane.upSeq = sequence
			lane.lastUpBody = fmt.Sprintf("%x", body)
		} else if sequence == lane.upSeq && lane.lastUpBody == fmt.Sprintf("%x", body) {
			// byte-identical retry
		} else {
			s.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
	} else {
		if sequence == s.upSeq+1 {
			s.upSeq = sequence
			s.lastUpBody = fmt.Sprintf("%x", body)
		} else if sequence == s.upSeq && s.lastUpBody == fmt.Sprintf("%x", body) {
			// byte-identical retry
		} else {
			s.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}
	s.mu.Unlock()

	r.applyClientFrames(s, frames)

	r.mu.Lock()
	wrong := r.wrongAckOnce
	r.wrongAckOnce = false
	r.mu.Unlock()
	ack := sequence
	if wrong {
		ack = sequence + 1
	}
	w.Header().Set("X-Up-Ack", strconv.FormatUint(ack, 10))
	w.WriteHeader(http.StatusNoContent)
}

func (r *relay) serveDown(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	cursor, err := parseUintHeader(req.Header.Get("X-Down-Cursor"))
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s := r.session(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
	if s == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	laneID := uint32(0)
	hasLane := false
	if s.mode == carrierHTTPSLanes {
		v, err := parseUintHeader(req.Header.Get("X-Lane-ID"))
		if err != nil || v > maxStreamID {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		laneID, hasLane = uint32(v), true
	} else if req.Header.Get("X-Lane-ID") != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	var deliver []frame
	next := cursor
	laneClosed := false

	s.mu.Lock()
	if r.pingOnDown && (!hasLane || laneID == 0) {
		s.mu.Unlock()
		r.maybePing(s)
		s.mu.Lock()
	}
	if hasLane {
		lane := s.lanes[laneID]
		if lane == nil {
			lane = &relayLane{id: laneID}
			s.lanes[laneID] = lane
		}
		if len(lane.unacked) != 0 {
			switch {
			case cursor == lane.unackedBase:
				deliver = lane.unackedFrames
				next = lane.downCursor
			case cursor != lane.downCursor:
				s.mu.Unlock()
				w.WriteHeader(http.StatusNotFound)
				return
			default:
				lane.unacked = nil
				lane.unackedFrames = nil
			}
		} else if cursor != lane.downCursor {
			s.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if deliver == nil && len(lane.queue) != 0 {
			batch := takeDownBatch(&lane.queue)
			var body []byte
			for _, f := range batch {
				body = appendFrame(body, f)
			}
			lane.downCursor++
			lane.unackedBase = cursor
			lane.unacked = body
			lane.unackedFrames = batch
			deliver = batch
			next = lane.downCursor
		}
		if lane.closed && len(lane.queue) == 0 && lane.unacked == nil {
			laneClosed = true
		}
	} else {
		if len(s.unacked) != 0 {
			switch {
			case cursor == s.unackedBase:
				deliver = s.unackedFrames
				next = s.downCursor
			case cursor != s.downCursor:
				s.mu.Unlock()
				w.WriteHeader(http.StatusNotFound)
				return
			default:
				s.unacked = nil
				s.unackedFrames = nil
			}
		} else if cursor != s.downCursor {
			s.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if deliver == nil && len(s.queue) != 0 {
			batch := takeDownBatch(&s.queue)
			var body []byte
			for _, f := range batch {
				body = appendFrame(body, f)
			}
			s.downCursor++
			s.unackedBase = cursor
			s.unacked = body
			s.unackedFrames = batch
			deliver = batch
			next = s.downCursor
		}
	}
	s.mu.Unlock()

	if deliver == nil && !laneClosed {
		// Park a short long poll.
		select {
		case <-req.Context().Done():
			return
		case <-time.After(50 * time.Millisecond):
			w.Header().Set("X-Down-Cursor", strconv.FormatUint(cursor, 10))
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	r.mu.Lock()
	wrong := r.wrongCursorOnce
	r.wrongCursorOnce = false
	r.mu.Unlock()

	w.Header().Set("X-Down-Cursor", strconv.FormatUint(next, 10))
	if laneClosed {
		w.Header().Set("X-Lane-Closed", "1")
	}
	if deliver == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if wrong {
		w.Header().Set("X-Down-Cursor", strconv.FormatUint(next+5, 10))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	var body []byte
	for _, f := range deliver {
		body = appendFrame(body, f)
	}
	_, _ = w.Write(body)
}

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

// clientWithCA routes to this relay but verifies TLS against a foreign CA
// pool, proving verification is active.
func (r *relay) clientWithCA(ca *testCA) *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{}
			conn, err := d.DialContext(ctx, network, r.addr)
			if err != nil {
				return nil, err
			}
			return tls.Client(conn, &tls.Config{
				ServerName: r.host,
				RootCAs:    ca.pool,
				NextProtos: []string{"http/1.1"},
			}), nil
		},
	}
	return &http.Client{Transport: tr}
}

// waitForEcho dials a stream through tr, writes payload, and returns the
// echoed bytes.
func waitForEcho(t *testing.T, tr *Transport, payload []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", "relay.test:443")
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return nil, err
	}
	return got, nil
}

func bigEndianU32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

// closeBackend simulates a backend socket loss for one stream: the relay
// aborts the stream with CLOSE and drops pending data.
func (r *relay) closeBackend(session *relaySession, id uint32) {
	session.mu.Lock()
	if st := session.streams[id]; st != nil && !st.closedByClient {
		st.closedByRemote = true
		st.pendingUp = nil
		r.enqueueDown(session, id, frame{Type: frameClose, StreamID: id})
		if session.mode == carrierHTTPSLanes || session.mode == carrierWebSocketLanes {
			if l := session.lanes[id]; l != nil {
				l.closed = true
			}
		}
	}
	session.mu.Unlock()
}

// relaySessionOf returns the single live session, if any.
func (r *relay) relaySessionOf() *relaySession {
	r.mu.Lock()
	defer r.mu.Unlock()
	var s *relaySession
	for _, ss := range r.sessions {
		s = ss
	}
	return s
}

// takeDownBatch pops a relay-bounded prefix (default batch target, frame
// limit) from a downlink queue, like the server's takeDownBatchLocked.
func takeDownBatch(queue *[]frame) []frame {
	var batch []frame
	total := 0
	q := *queue
	for len(q) > 0 {
		f := q[0]
		size := frameSize(f)
		if len(batch) > 0 && (total+size > defaultBatchBytes || len(batch) >= maxBatchFrames) {
			break
		}
		q = q[1:]
		batch = append(batch, f)
		total += size
	}
	*queue = q
	return batch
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
