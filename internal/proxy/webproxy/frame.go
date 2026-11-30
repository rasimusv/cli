package webproxy

import (
	"encoding/binary"
	"fmt"
)

// Shared-frame wire format per the WEB proxy protocol v1:
//
//	type:u8 | stream_id:u24 | payload_length:u32 | payload
//
// All integers are unsigned and big-endian. A carrier body is a batch of
// complete frames; batches are bounded by maxBatchBytes and maxBatchFrames.
const (
	// frameHeaderSize is the size of the fixed frame header.
	frameHeaderSize = 8
	// maxPayload is the maximum frame payload.
	maxPayload = 1 << 20
	// initialStreamWindow is the per-stream credit both directions start with.
	initialStreamWindow = 4 << 20
	// dataChunk is the recommended maximum client DATA frame payload, matching
	// the relay's DATA chunk size.
	dataChunk = 64 << 10
	// maxStreamID is the largest 24-bit stream id.
	maxStreamID = 0xffffff
	// maxBatchFrames is the maximum number of frames in one carrier body.
	maxBatchFrames = 4096
	// defaultBatchBytes is the default carrier body target; deployments may
	// tune it up to the configured HTTP body limit.
	defaultBatchBytes = 2 << 20
	// maxPongPayload bounds the echo token carried by PING/PONG on stream zero.
	maxPongPayload = 64
)

// frameType is a shared frame type byte.
type frameType byte

// Shared frame types. Direction and stream constraints are validated by
// validateRelayFrame (relay→client) and validateClientFrame (client→relay).
const (
	frameOpen    frameType = 0x01
	frameData    frameType = 0x02
	frameClose   frameType = 0x03
	frameWindow  frameType = 0x04
	framePing    frameType = 0x05
	framePong    frameType = 0x06
	frameHello   frameType = 0x10
	frameWelcome frameType = 0x11
	frameBye     frameType = 0x1f
)

func (t frameType) String() string {
	switch t {
	case frameOpen:
		return "OPEN"
	case frameData:
		return "DATA"
	case frameClose:
		return "CLOSE"
	case frameWindow:
		return "WINDOW"
	case framePing:
		return "PING"
	case framePong:
		return "PONG"
	case frameHello:
		return "HELLO"
	case frameWelcome:
		return "WELCOME"
	case frameBye:
		return "BYE"
	default:
		return fmt.Sprintf("frame(%#x)", byte(t))
	}
}

// frame is one decoded shared frame. Payload aliases the input buffer.
type frame struct {
	Type     frameType
	StreamID uint32
	Payload  []byte
}

// appendFrame encodes f onto dst and returns the extended slice.
func appendFrame(dst []byte, f frame) []byte {
	if f.StreamID > maxStreamID {
		panic("webproxy: stream id exceeds 24 bits")
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(f.Type)<<24|f.StreamID)
	dst = append(dst, head[:]...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(f.Payload))) // #nosec G115 // bounded by maxPayload
	return append(dst, f.Payload...)
}

// windowDelta decodes a nonzero WINDOW payload delta.
func windowDelta(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, fmt.Errorf("WINDOW payload must be four bytes")
	}
	value := binary.BigEndian.Uint32(payload)
	if value == 0 {
		return 0, fmt.Errorf("WINDOW delta must be nonzero")
	}
	return value, nil
}

// windowFrame builds a WINDOW frame for the given credit delta.
func windowFrame(streamID, delta uint32) frame {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, delta)
	return frame{Type: frameWindow, StreamID: streamID, Payload: payload}
}

// parseFrames splits a complete carrier body into frames. It returns an error
// for empty, truncated, oversized or too numerous batches.
func parseFrames(body []byte) ([]frame, error) {
	var frames []frame
	for len(body) != 0 {
		if len(frames) == maxBatchFrames {
			return nil, fmt.Errorf("frame batch contains too many frames")
		}
		if len(body) < frameHeaderSize {
			return nil, fmt.Errorf("truncated frame header")
		}
		length := uint64(binary.BigEndian.Uint32(body[4:8]))
		if length > maxPayload {
			return nil, fmt.Errorf("frame payload exceeds limit")
		}
		full := frameHeaderSize + int(length)
		if full > len(body) {
			return nil, fmt.Errorf("truncated frame payload")
		}
		frames = append(frames, frame{
			Type:     frameType(body[0]),
			StreamID: uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3]),
			Payload:  body[frameHeaderSize:full],
		})
		body = body[full:]
	}
	if len(frames) == 0 {
		return nil, fmt.Errorf("empty frame batch")
	}
	return frames, nil
}

// parseSingleFrame parses exactly one frame and returns it.
func parseSingleFrame(body []byte) (frame, error) {
	frames, err := parseFrames(body)
	if err != nil {
		return frame{}, err
	}
	if len(frames) != 1 {
		return frame{}, fmt.Errorf("expected exactly one frame, got %d", len(frames))
	}
	return frames[0], nil
}

// helloFrame returns the HELLO frame sent with session creation.
func helloFrame() frame {
	return frame{Type: frameHello, StreamID: 0, Payload: []byte{1}}
}

// validateHello checks a session-creation request body.
func validateHello(body []byte) error {
	f, err := parseSingleFrame(body)
	if err != nil {
		return err
	}
	if f.Type != frameHello || f.StreamID != 0 || len(f.Payload) != 1 || f.Payload[0] != 1 {
		return fmt.Errorf("invalid HELLO frame")
	}
	return nil
}

// validateClientFrame validates the client→relay shape of f, mirroring the
// relay-side check. It does not check flow-control accounting.
func validateClientFrame(f frame) error {
	if f.StreamID > maxStreamID {
		return fmt.Errorf("stream id exceeds 24 bits")
	}
	if f.StreamID == 0 {
		if f.Type != framePong || len(f.Payload) > maxPongPayload {
			return fmt.Errorf("frame %s is invalid on stream zero", f.Type)
		}
		return nil
	}
	switch f.Type {
	case frameOpen, frameClose:
		if len(f.Payload) != 0 {
			return fmt.Errorf("frame %s requires an empty payload", f.Type)
		}
	case frameData:
		if len(f.Payload) == 0 {
			return fmt.Errorf("DATA payload must be nonempty")
		}
	case frameWindow:
		if _, err := windowDelta(f.Payload); err != nil {
			return err
		}
	default:
		return fmt.Errorf("frame %s is invalid client-to-relay", f.Type)
	}
	return nil
}

// validateRelayFrame validates the relay→client shape of f. Anything the v1
// relay never sends to a client (HELLO, PONG, client-only misuse) is a
// protocol violation.
func validateRelayFrame(f frame) error {
	if f.StreamID > maxStreamID {
		return fmt.Errorf("stream id exceeds 24 bits")
	}
	if f.StreamID == 0 {
		switch f.Type {
		case framePing:
			if len(f.Payload) > maxPongPayload {
				return fmt.Errorf("PING payload exceeds echo token limit")
			}
		case frameWelcome:
			if len(f.Payload) != 0 {
				return fmt.Errorf("WELCOME payload must be empty")
			}
		case frameBye:
			// Optional bounded reason; the payload size limit applies.
			if len(f.Payload) > maxPayload {
				return fmt.Errorf("BYE payload exceeds limit")
			}
		default:
			return fmt.Errorf("frame %s is invalid on stream zero", f.Type)
		}
		return nil
	}
	switch f.Type {
	case frameData:
		if len(f.Payload) == 0 {
			return fmt.Errorf("DATA payload must be nonempty")
		}
	case frameClose:
		if len(f.Payload) != 0 {
			return fmt.Errorf("CLOSE requires an empty payload")
		}
	case frameWindow:
		if _, err := windowDelta(f.Payload); err != nil {
			return err
		}
	default:
		return fmt.Errorf("frame %s is invalid relay-to-client", f.Type)
	}
	return nil
}
