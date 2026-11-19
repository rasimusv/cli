package webproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
)

// Server compatibility profiles. Discovery extracts the bootstrap token from
// the bridge document using one of these pinned, documented formats; it never
// executes JavaScript and never guesses tokens out of arbitrary text:
//
//   - ProfileTProxyServer: the bridge page of telegramdesktop/tproxy-server
//     (pinned revision c8adb8b) embeds the declaration
//     `const relayBase=<json>,bootstrap=<json>,carrierMode=<json>;` where each
//     value is a JSON string literal. The relayBase value must equal the
//     canonical endpoint base; a mismatched origin is rejected.
//   - ProfileTelemt: telemt (pinned revision dac7aee) serves a recovery
//     representation for `Accept: application/vnd.telemt.web-recovery+json`
//     with Content-Type of the same value: a bounded JSON document
//     {"v":1,"bootstrap":"...",...}. Only v and bootstrap are consumed; the
//     advertised limits/timeouts/negotiation settings are not trusted and
//     negotiation extensions (PUT, conveyor, auto-carriers) are not enabled.
type Profile string

const (
	ProfileTProxyServer Profile = "tproxy-server"
	ProfileTelemt       Profile = "telemt"
)

// recoveryMediaType is the Telemt recovery representation media type.
const recoveryMediaType = "application/vnd.telemt.web-recovery+json"

// Discovery limits: the bridge document is fetched and parsed under hard
// bounds so a hostile or broken origin cannot exhaust memory.
const (
	maxBridgeBody = 256 << 10
	// maxRecoveryBody bounds the Telemt recovery document (server spec: 1024).
	maxRecoveryBody = 2 << 10
)

// discovered is the result of bridge discovery.
type discovered struct {
	Profile    Profile
	Bootstrap  string
	CarrierAdv string // advisory carrier mode from the page; session response decides
}

// tokenPattern chars for 32-byte opaque tokens in canonical unpadded base64url.
const tokenLen = 43

func validTokenShape(v string) bool {
	if len(v) != tokenLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !isTokenByte(v[i]) {
			return false
		}
	}
	return true
}

// isTokenByte reports whether c belongs to the canonical unpadded base64url
// alphabet used by opaque tokens.
func isTokenByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// discover fetches the bridge document and extracts a bootstrap token.
//
// The client does not inherit HTTP_PROXY/HTTPS_PROXY environment variables:
// routing the web proxy carrier through another proxy is a deployment
// decision; see the package documentation.
func discover(ctx context.Context, client *http.Client, ep endpoint) (discovered, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.BaseURL, http.NoBody)
	if err != nil {
		return discovered{}, &stagedError{stage: stageDiscovery, detail: "build request", err: err}
	}
	q := req.URL.Query()
	q.Set("bridge", ep.Capability)
	req.URL.RawQuery = q.Encode()
	req.Header.Set("Accept", recoveryMediaType)
	req.Header.Set("Cache-Control", "no-store")

	resp, err := client.Do(req)
	if err != nil {
		return discovered{}, sanitizeHTTPError(err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return discovered{}, statusErr(stageDiscovery, "bridge document", resp.StatusCode)
	}
	if resp.TLS == nil {
		return discovered{}, &stagedError{stage: stageDiscovery, detail: "bridge document was not served over TLS"}
	}

	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
	switch mediaType {
	case recoveryMediaType:
		return parseRecoveryDocument(resp.Body)
	case "text/html":
		return parseBridgePage(resp.Body, ep)
	default:
		return discovered{}, ErrUnsupportedBridgeFormat
	}
}

// parseRecoveryDocument parses the Telemt recovery JSON profile.
func parseRecoveryDocument(body io.Reader) (discovered, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxRecoveryBody+1))
	if err != nil {
		return discovered{}, sanitizeHTTPError(err)
	}
	if len(data) > maxRecoveryBody {
		return discovered{}, &stagedError{stage: stageDiscovery, detail: "recovery document exceeds size bound"}
	}
	var doc struct {
		V         int    `json:"v"`
		Bootstrap string `json:"bootstrap"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	if doc.V != 1 || !validTokenShape(doc.Bootstrap) {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	return discovered{Profile: ProfileTelemt, Bootstrap: doc.Bootstrap}, nil
}

// parseBridgePage parses the tproxy-server bridge page profile. The parser
// accepts only the exact pinned declaration shape; any deviation is an
// unsupported bridge format.
func parseBridgePage(body io.Reader, ep endpoint) (discovered, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxBridgeBody+1))
	if err != nil {
		return discovered{}, sanitizeHTTPError(err)
	}
	if len(data) > maxBridgeBody {
		return discovered{}, &stagedError{stage: stageDiscovery, detail: "bridge document exceeds size bound"}
	}

	const decl = "const relayBase="
	page := string(data)
	at := strings.Index(page, decl)
	if at < 0 {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	rest := page[at+len(decl):]
	relayBase, rest, err := parseJSONString(rest)
	if err != nil {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	if !strings.HasPrefix(rest, ",bootstrap=") {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	bootstrap, rest, err := parseJSONString(rest[len(",bootstrap="):])
	if err != nil {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	if !strings.HasPrefix(rest, ",carrierMode=") {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	carrierMode, rest, err := parseJSONString(rest[len(",carrierMode="):])
	if err != nil {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	if !strings.HasPrefix(rest, ";") {
		return discovered{}, ErrUnsupportedBridgeFormat
	}

	if relayBase != ep.BaseURL {
		return discovered{}, &stagedError{stage: stageDiscovery,
			detail: "bridge document advertises a different origin or base path"}
	}
	if !validTokenShape(bootstrap) {
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	switch carrierMode {
	case "", carrierHTTPS, carrierHTTPSLanes, carrierWebSocket, carrierWebSocketLanes:
	default:
		return discovered{}, ErrUnsupportedBridgeFormat
	}
	return discovered{
		Profile:    ProfileTProxyServer,
		Bootstrap:  bootstrap,
		CarrierAdv: carrierMode,
	}, nil
}

// parseJSONString decodes one JSON string literal from the head of s and
// returns its value and the remaining input. It rejects any non-string token.
func parseJSONString(s string) (value, rest string, err error) {
	if !strings.HasPrefix(s, `"`) {
		return "", "", fmt.Errorf("not a JSON string")
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 >= len(s) {
				return "", "", fmt.Errorf("truncated escape")
			}
			i++
		case '"':
			var out string
			if err := json.Unmarshal([]byte(s[:i+1]), &out); err != nil {
				return "", "", err
			}
			return out, s[i+1:], nil
		}
	}
	return "", "", fmt.Errorf("unterminated string")
}

// parseContentType extracts the lowercased media type from a Content-Type
// header value; exported for the test relay.
func parseContentType(v string) string {
	mediaType, _, err := mime.ParseMediaType(v)
	if err != nil {
		return ""
	}
	return strings.ToLower(mediaType)
}
