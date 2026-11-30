package webproxy

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// Independent wire vectors, hand-encoded from the frame grammar
// `type:u8 | stream_id:u24 | payload_length:u32 | payload` (big-endian), not
// round-tripped through appendFrame.
var frameVectors = []struct {
	name  string
	hex   string
	frame frame
}{
	{
		"OPEN stream 7",
		"0100000700000000",
		frame{Type: frameOpen, StreamID: 7},
	},
	{
		"DATA stream 0x010203 payload ab",
		"02010203000000026162",
		frame{Type: frameData, StreamID: 0x010203, Payload: []byte("ab")},
	},
	{
		"CLOSE stream 1",
		"0300000100000000",
		frame{Type: frameClose, StreamID: 1},
	},
	{
		"WINDOW stream 5 delta 0x1000",
		"040000050000000400001000",
		frame{Type: frameWindow, StreamID: 5, Payload: []byte{0x00, 0x00, 0x10, 0x00}},
	},
	{
		"PING stream 0 echo xyz",
		"050000000000000378797a",
		frame{Type: framePing, Payload: []byte("xyz")},
	},
	{
		"PONG stream 0 echo xyz",
		"060000000000000378797a",
		frame{Type: framePong, Payload: []byte("xyz")},
	},
	{
		"HELLO",
		"100000000000000101",
		frame{Type: frameHello, Payload: []byte{1}},
	},
	{
		"WELCOME",
		"1100000000000000",
		frame{Type: frameWelcome},
	},
	{
		"BYE with reason",
		"1f00000000000003627965",
		frame{Type: frameBye, Payload: []byte("bye")},
	},
	{
		"DATA max stream id",
		"02ffffff000000026161",
		frame{Type: frameData, StreamID: 0xffffff, Payload: []byte("aa")},
	},
}

func hexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad test vector hex: %v", err)
	}
	return b
}

func TestParseFramesVectors(t *testing.T) {
	for _, tc := range frameVectors {
		t.Run(tc.name, func(t *testing.T) {
			frames, err := parseFrames(hexBytes(t, tc.hex))
			if err != nil {
				t.Fatalf("parseFrames: %v", err)
			}
			if len(frames) != 1 {
				t.Fatalf("got %d frames, want 1", len(frames))
			}
			f := frames[0]
			if f.Type != tc.frame.Type || f.StreamID != tc.frame.StreamID ||
				!bytes.Equal(f.Payload, tc.frame.Payload) {
				t.Fatalf("frame = %+v, want %+v", f, tc.frame)
			}
		})
	}
}

func TestParseFramesBatch(t *testing.T) {
	// Two concatenated independent vectors.
	in := hexBytes(t, "0100000700000000"+"02000007000000026162")
	frames, err := parseFrames(in)
	if err != nil {
		t.Fatalf("parseFrames: %v", err)
	}
	if len(frames) != 2 || frames[0].Type != frameOpen || frames[1].Type != frameData ||
		frames[1].StreamID != 7 || string(frames[1].Payload) != "ab" {
		t.Fatalf("batch decoded wrong: %+v", frames)
	}
}

func TestAppendFrameVectors(t *testing.T) {
	for _, tc := range frameVectors {
		t.Run(tc.name, func(t *testing.T) {
			got := appendFrame(nil, tc.frame)
			if !bytes.Equal(got, hexBytes(t, tc.hex)) {
				t.Fatalf("appendFrame = %x, want %s", got, tc.hex)
			}
		})
	}
}

func TestParseFramesRejects(t *testing.T) {
	tests := []struct {
		name string
		hex  string
	}{
		{"empty", ""},
		{"truncated header", "0100"},
		{"header only", "01000007"},
		{"truncated payload", "020000070000000261"},
		{"declared overflow", "02000007ffffffff00"},
		{"payload exceeds max", "02000007" + "00100001" + strings.Repeat("61", 0x100001)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseFrames(hexBytes(t, tc.hex)); err == nil {
				t.Fatal("parseFrames accepted malformed batch")
			}
		})
	}
}

func TestParseFramesTooManyFrames(t *testing.T) {
	var body []byte
	for i := 0; i < maxBatchFrames+1; i++ {
		body = appendFrame(body, frame{Type: frameData, StreamID: 1, Payload: []byte("x")})
	}
	if _, err := parseFrames(body); err == nil {
		t.Fatal("parseFrames accepted a batch above the frame limit")
	}
}

func TestValidateClientFrame(t *testing.T) {
	tests := []struct {
		name  string
		frame frame
		ok    bool
	}{
		{"open ok", frame{Type: frameOpen, StreamID: 1}, true},
		{"open with payload", frame{Type: frameOpen, StreamID: 1, Payload: []byte("x")}, false},
		{"data ok", frame{Type: frameData, StreamID: 1, Payload: []byte("x")}, true},
		{"data empty", frame{Type: frameData, StreamID: 1}, false},
		{"close ok", frame{Type: frameClose, StreamID: 1}, true},
		{"window ok", frame{Type: frameWindow, StreamID: 1, Payload: []byte{0, 0, 0, 1}}, true},
		{"window zero delta", frame{Type: frameWindow, StreamID: 1, Payload: []byte{0, 0, 0, 0}}, false},
		{"window short payload", frame{Type: frameWindow, StreamID: 1, Payload: []byte{0, 0, 1}}, false},
		{"pong ok", frame{Type: framePong, Payload: []byte("t")}, true},
		{"pong too long", frame{Type: framePong, Payload: bytes.Repeat([]byte{1}, 65)}, false},
		{"data on stream zero", frame{Type: frameData, Payload: []byte("x")}, false},
		{"hello client frame", frame{Type: frameHello, Payload: []byte{1}}, false},
		{"ping client frame", frame{Type: framePing, Payload: []byte("x")}, false},
		{"welcome client frame", frame{Type: frameWelcome, StreamID: 1}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateClientFrame(tc.frame)
			if tc.ok && err != nil {
				t.Fatalf("rejected valid frame: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("accepted invalid frame")
			}
		})
	}
}

func TestValidateRelayFrame(t *testing.T) {
	tests := []struct {
		name  string
		frame frame
		ok    bool
	}{
		{"ping ok", frame{Type: framePing, Payload: []byte("t")}, true},
		{"welcome ok", frame{Type: frameWelcome}, true},
		{"bye ok", frame{Type: frameBye, Payload: []byte("r")}, true},
		{"pong from relay", frame{Type: framePong, Payload: []byte("t")}, false},
		{"hello from relay", frame{Type: frameHello, Payload: []byte{1}}, false},
		{"data ok", frame{Type: frameData, StreamID: 2, Payload: []byte("x")}, true},
		{"window ok", frame{Type: frameWindow, StreamID: 2, Payload: []byte{0, 0, 0, 2}}, true},
		{"close with payload", frame{Type: frameClose, StreamID: 2, Payload: []byte("x")}, false},
		{"open from relay", frame{Type: frameOpen, StreamID: 2}, false},
		{"data empty", frame{Type: frameData, StreamID: 2}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateRelayFrame(tc.frame)
			if tc.ok && err != nil {
				t.Fatalf("rejected valid frame: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("accepted invalid frame")
			}
		})
	}
}

// TestWindowFrameVector: windowFrame must produce the hand-encoded WINDOW
// vector, so the builder and the parser are checked against an independent
// reference rather than against each other.
func TestWindowFrameVector(t *testing.T) {
	got := appendFrame(nil, windowFrame(5, 0x1000))
	if !bytes.Equal(got, hexBytes(t, "040000050000000400001000")) {
		t.Fatalf("windowFrame encoded to %x", got)
	}
}

func TestValidateHelloAndWindow(t *testing.T) {
	if err := validateHello(appendFrame(nil, helloFrame())); err != nil {
		t.Fatalf("valid HELLO rejected: %v", err)
	}
	if err := validateHello([]byte{0x11, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("WELCOME accepted as HELLO")
	}
	if _, err := windowDelta([]byte{0, 0, 1}); err == nil {
		t.Fatal("short WINDOW payload accepted")
	}
	if d, err := windowDelta([]byte{0, 0, 0, 7}); err != nil || d != 7 {
		t.Fatalf("windowDelta = %d, %v", d, err)
	}
}

func FuzzParseFrames(f *testing.F) {
	for _, tc := range frameVectors {
		if b, err := hex.DecodeString(tc.hex); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte{0x02, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		frames, err := parseFrames(data)
		if err != nil {
			return
		}
		// Parsed batches must re-encode to the exact input.
		var out []byte
		for _, fr := range frames {
			out = appendFrame(out, fr)
		}
		if !bytes.Equal(out, data) {
			t.Fatalf("re-encode mismatch: in %x out %x", data, out)
		}
		for _, fr := range frames {
			if fr.StreamID > maxStreamID {
				t.Fatalf("stream id out of range: %d", fr.StreamID)
			}
			if len(fr.Payload) > maxPayload {
				t.Fatalf("payload above limit: %d", len(fr.Payload))
			}
		}
	})
}
