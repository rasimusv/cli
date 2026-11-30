package webproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Web proxy link syntax, per the pinned protocol documents:
//
//	tg://webproxy?server=HOST[&port implicitly 443]&secret=SECRET
//	https://t.me/webproxy?server=...&secret=...
//
// HOST is either a canonical hostname (root deployment) or
// "host/base-path" carried percent-encoded in the single server parameter
// (base-path deployment). SECRET is a hex or base64url MTProxy secret,
// optionally in the 0x70-marked form required by base-path links.
//
// Parsing decisions kept deliberately strict and documented here:
//
//   - The server parameter is decoded exactly once, then validated against
//     canonical alphabets. Percent-escapes inside the base-path portion are
//     only admissible for the "/" separator (%2F, %2f); every other escape in
//     that portion is rejected, so a decoded value can never smuggle
//     characters outside the path alphabet. Escapes in the host portion are
//     admissible only when they decode to non-ASCII bytes (IDNA hostnames);
//     ASCII hostname characters must appear literally.
//   - Userinfo, fragments, query values on the tg:// prefix, unexpected ports
//     and dot segments are rejected.
//   - Unknown query parameters are ignored (forward compatibility, matching
//     Telegram clients); duplicate server or secret parameters are rejected.
//   - The 0xEE FakeTLS secret type is rejected: WEB mode supports plain and
//     dd secrets only.
const (
	// bridgeContextV1 is the frozen root capability domain-separation label.
	bridgeContextV1 = "tdesktop-web-proxy-bridge-v1"
	// bridgeContextV2 is the base-path capability domain-separation label.
	bridgeContextV2 = "tdesktop-web-proxy-bridge-v2"
	// markedSecretPrefix marks a base-path link secret (see BASE_PATH.md).
	markedSecretPrefix = 0x70
	// paddedSecretPrefix is the dd (random padding) MTProxy secret marker.
	paddedSecretPrefix = 0xdd
	// fakeTLSSecretPrefix is the ee (FakeTLS) MTProxy secret marker, rejected.
	fakeTLSSecretPrefix = 0xee
	// webPort is the only port WEB proxies are served on.
	webPort = 443
	// maxBasePathBytes is the maximum total base path length.
	maxBasePathBytes = 128
)

// endpoint is the canonical, validated form of a web proxy link.
type Endpoint struct {
	// Host is the canonical lowercase IDNA (punycode) hostname.
	Host string
	// BasePath is the canonical base path ("" for root deployments), stored
	// without leading or trailing slashes. Case-sensitive.
	BasePath string
	// Secret is the MTProxy secret bytes, retaining the leading dd byte in
	// padded mode.
	Secret []byte
	// Padded reports dd (random padding) secret mode.
	Padded bool
	// Capability is the derived 43-character bridge capability.
	Capability string
	// BaseURL is "https://Host/" or "https://Host/BasePath/".
	BaseURL string
	// Addr is the proxy identifier used for the gotd resolver address.
	Addr string
}

// Repeated sanitized link-error details.
const (
	detailParseLink   = "parse link url"
	detailServerParam = "server parameter"
	detailSecretParam = "secret parameter"
)

// ParseLink validates a tg://webproxy or https://t.me/webproxy link and
// derives the canonical endpoint. It performs no network activity.
func ParseLink(raw string) (Endpoint, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailParseLink, err: err}
	}
	if u.User != nil || u.ForceQuery {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailParseLink, err: fmt.Errorf("userinfo and forced query are not allowed")}
	}
	if u.Fragment != "" {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailParseLink, err: fmt.Errorf("fragment is not allowed")}
	}

	const schemeHost = "webproxy"
	switch strings.ToLower(u.Scheme) {
	case "tg", "mtproxy":
		// url.Parse stores "webproxy" of tg://webproxy?... in Host; the
		// opaque form covers tg:webproxy?... spellings.
		if u.Opaque != schemeHost && u.Host != schemeHost {
			return Endpoint{}, &stagedError{stage: stageLink, detail: detailParseLink,
				err: fmt.Errorf("expected tg://webproxy link")}
		}
	case "https":
		if !strings.EqualFold(u.Hostname(), "t.me") || u.EscapedPath() != "/"+schemeHost || u.Port() != "" {
			return Endpoint{}, &stagedError{stage: stageLink, detail: detailParseLink,
				err: fmt.Errorf("expected https://t.me/webproxy link")}
		}
	default:
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailParseLink,
			err: fmt.Errorf("unsupported scheme %q for web proxy", u.Scheme)}
	}

	server, err := rawQueryParam(u.RawQuery, "server")
	if err != nil {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailServerParam, err: err}
	}
	secretRaw, err := rawQueryParam(u.RawQuery, "secret")
	if err != nil {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailSecretParam, err: err}
	}
	// Some clients render the implicit port explicitly; any other value is
	// a link this transport cannot serve.
	if port, ok, err := optionalQueryParam(u.RawQuery, "port"); err != nil || (ok && port != "443") {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailParseLink,
			err: fmt.Errorf("unsupported port parameter (web proxies are served on %d)", webPort)}
	}

	ep, err := parseServer(server)
	if err != nil {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailServerParam, err: err}
	}
	marked, secret, err := parseSecret(secretRaw)
	if err != nil {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailSecretParam, err: err}
	}
	if ep.BasePath != "" && !marked {
		return Endpoint{}, &stagedError{stage: stageLink, detail: detailSecretParam,
			err: fmt.Errorf("a link with a base path must use the marked secret form")}
	}

	ep.Secret = secret
	ep.Padded = len(secret) == 17 && secret[0] == paddedSecretPrefix
	ep.Capability = deriveCapability(ep.Host, ep.BasePath, secret)
	ep.BaseURL = "https://" + ep.Host + "/"
	if ep.BasePath != "" {
		ep.BaseURL = "https://" + ep.Host + "/" + ep.BasePath + "/"
	}
	ep.Addr = ep.Host + ":" + strconv.Itoa(webPort)
	return ep, nil
}

// rawQueryParam returns the still percent-encoded value of key from a raw
// query string. Duplicate or bare occurrences of a known key are errors;
// unknown keys are ignored by the caller.
func rawQueryParam(rawQuery, key string) (string, error) {
	if rawQuery == "" {
		return "", fmt.Errorf("missing %q parameter", key)
	}
	value := ""
	found := false
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, hasValue := strings.Cut(pair, "=")
		if !hasValue {
			return "", fmt.Errorf("parameter %q has no value", k)
		}
		if k != key {
			continue
		}
		if found {
			return "", fmt.Errorf("duplicate %q parameter", key)
		}
		found = true
		value = v
	}
	if !found {
		return "", fmt.Errorf("missing %q parameter", key)
	}
	return value, nil
}

// optionalQueryParam returns the still percent-encoded value of an optional
// key; ok reports whether the key was present at all.
func optionalQueryParam(rawQuery, key string) (value string, ok bool, err error) {
	if rawQuery == "" {
		return "", false, nil
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, hasValue := strings.Cut(pair, "=")
		if k != key {
			continue
		}
		if ok || !hasValue {
			return "", false, fmt.Errorf("duplicate or valueless %q parameter", key)
		}
		ok, value = true, v
	}
	return value, ok, nil
}

// parseServer validates the raw (still encoded) server parameter and returns
// the canonical host and optional base path. See ParseLink for the decoding
// policy.
func parseServer(raw string) (Endpoint, error) {
	hostPart, pathPart, hasPath, err := splitEncodedServer(raw)
	if err != nil {
		return Endpoint{}, err
	}

	host, port, err := parseHost(hostPart)
	if err != nil {
		return Endpoint{}, err
	}
	_ = port // only webPort is admissible and validated inside parseHost

	ep := Endpoint{Host: host}
	if !hasPath {
		return ep, nil
	}
	if err := validateBasePath(pathPart); err != nil {
		return Endpoint{}, err
	}
	ep.BasePath = pathPart
	return ep, nil
}

// splitEncodedServer strictly percent-decodes the server parameter into the
// host and base-path portions. The host/path separator is a literal "/" or
// its %2F/%2f escape, whichever comes first in the raw value. Within the host
// portion only escapes decoding to non-ASCII bytes are allowed (IDNA); within
// the path portion only the separator escape %2F/%2f is allowed, so a decoded
// path can never smuggle characters outside the base-path alphabet.
func splitEncodedServer(raw string) (host, basePath string, hasPath bool, err error) {
	hostEnd := -1
	pathStart := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '/' {
			hostEnd, pathStart = i, i+1
			break
		}
		if raw[i] == '%' {
			if i+2 >= len(raw) || !isHexDigit(raw[i+1]) || !isHexDigit(raw[i+2]) {
				return "", "", false, fmt.Errorf("malformed percent-escape in server parameter")
			}
			if strings.EqualFold(raw[i:i+3], "%2f") {
				hostEnd, pathStart = i, i+3
				break
			}
		}
	}
	hostEncoded := raw
	pathEncoded := ""
	if hostEnd >= 0 {
		hostEncoded = raw[:hostEnd]
		pathEncoded = raw[pathStart:]
		hasPath = true
	}

	host, err = decodeHostPortion(hostEncoded)
	if err != nil {
		return "", "", false, err
	}
	if !hasPath {
		return host, "", false, nil
	}

	var path strings.Builder
	for i := 0; i < len(pathEncoded); i++ {
		c := pathEncoded[i]
		if c != '%' {
			path.WriteByte(c)
			continue
		}
		if i+2 >= len(pathEncoded) || !isHexDigit(pathEncoded[i+1]) || !isHexDigit(pathEncoded[i+2]) {
			return "", "", false, fmt.Errorf("malformed percent-escape in server parameter")
		}
		// Only the separator escape is admissible inside the path portion.
		if !strings.EqualFold(pathEncoded[i:i+3], "%2f") {
			return "", "", false, fmt.Errorf("percent-escape %q is not allowed inside the base path", strings.ToLower(pathEncoded[i:i+3]))
		}
		path.WriteByte('/')
		i += 2 // skip the remaining escape bytes
	}
	return host, path.String(), true, nil
}

// decodeHostPortion percent-decodes the host portion, allowing escapes only
// when they decode to non-ASCII bytes (an IDNA hostname); ASCII hostname
// characters must be literal.
func decodeHostPortion(raw string) (string, error) {
	var out strings.Builder
	i := 0
	for i < len(raw) {
		c := raw[i]
		if c != '%' {
			if c >= 0x80 {
				// Literal non-ASCII: IDNA input, decoded below.
				out.WriteByte(c)
				i++
				continue
			}
			out.WriteByte(c)
			i++
			continue
		}
		if i+2 >= len(raw) || !isHexDigit(raw[i+1]) || !isHexDigit(raw[i+2]) {
			return "", fmt.Errorf("malformed percent-escape in server parameter")
		}
		decoded := unhexByte(raw[i+1], raw[i+2])
		if decoded < 0x80 {
			return "", fmt.Errorf("percent-escape of ASCII byte %#x is not allowed in the host portion", decoded)
		}
		out.WriteByte(decoded)
		i += 3
	}
	return out.String(), nil
}

// parseHost validates and canonicalizes the decoded host portion: an optional
// :443 port, IDNA/lowercase conversion, and DNS label checks.
func parseHost(host string) (canonical string, port int, err error) {
	port = webPort
	if h, p, hasPort := strings.Cut(host, ":"); hasPort {
		if p == "" {
			return "", 0, fmt.Errorf("empty port")
		}
		n, parseErr := strconv.ParseUint(p, 10, 16)
		if parseErr != nil {
			return "", 0, fmt.Errorf("invalid port")
		}
		if n != webPort {
			return "", 0, fmt.Errorf("port %d is not supported (web proxies are served on %d)", n, webPort)
		}
		host = h
	}
	if host == "" {
		return "", 0, fmt.Errorf("empty server host")
	}
	if strings.ContainsAny(host, ":/?#@%[]") {
		return "", 0, fmt.Errorf("invalid server host")
	}
	if strings.HasSuffix(host, ".") {
		return "", 0, fmt.Errorf("trailing dot in server host")
	}
	canonical, err = idna.Lookup.ToASCII(host)
	if err != nil || canonical == "" || len(canonical) > 253 {
		return "", 0, fmt.Errorf("invalid server host")
	}
	return canonical, port, nil
}

// validateBasePath checks the decoded base path: one or more "/"-separated
// segments of [A-Za-z0-9][A-Za-z0-9_-]*, at most 128 bytes total,
// case-sensitive, no dot segments or empty segments.
func validateBasePath(path string) error {
	if path == "" {
		return fmt.Errorf("empty base path")
	}
	if len(path) > maxBasePathBytes {
		return fmt.Errorf("base path exceeds %d bytes", maxBasePathBytes)
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" {
			return fmt.Errorf("empty base path segment")
		}
		if !isPathFirstByte(segment[0]) {
			return fmt.Errorf("base path segment must start with an ASCII letter or digit")
		}
		for i := 1; i < len(segment); i++ {
			c := segment[i]
			if !isPathByte(c) {
				return fmt.Errorf("base path contains character %q outside the allowed alphabet", string(rune(c)))
			}
		}
	}
	return nil
}

func isPathFirstByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// isPathByte reports whether c may appear after the first byte of a base
// path segment.
func isPathByte(c byte) bool {
	return isPathFirstByte(c) || c == '_' || c == '-'
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhexByte(hi, lo byte) byte {
	return unhexNibble(hi)<<4 | unhexNibble(lo)
}

func unhexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// parseSecret decodes the secret parameter. It reports whether the 0x70
// marked form was used and returns the secret bytes (dd prefix retained).
// The returned error never includes the secret value.
func parseSecret(raw string) (marked bool, secret []byte, err error) {
	decoded, ok := decodeSecretBytes(raw)
	if !ok {
		return false, nil, fmt.Errorf("invalid secret encoding (want hex or base64url)")
	}
	if len(decoded) >= 17 && decoded[0] == markedSecretPrefix {
		marked = true
		decoded = decoded[1:]
	}
	switch {
	case len(decoded) == 16:
	case len(decoded) == 17 && decoded[0] == paddedSecretPrefix:
	case len(decoded) >= 21 && decoded[0] == fakeTLSSecretPrefix:
		return false, nil, fmt.Errorf("FakeTLS (ee) secrets are not supported by web proxies")
	default:
		return false, nil, fmt.Errorf("invalid web proxy secret length %d", len(decoded))
	}
	return marked, decoded, nil
}

// decodeSecretBytes accepts hex or base64url secret encodings.
func decodeSecretBytes(s string) ([]byte, bool) {
	if b, err := hex.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, true
	}
	return nil, false
}

// deriveCapability computes the bridge capability: the v1 context for root
// deployments, the v2 context (host and base path) otherwise.
func deriveCapability(host, basePath string, secret []byte) string {
	var message []byte
	if basePath == "" {
		message = append(message, bridgeContextV1...)
		message = append(message, '\n')
		message = append(message, host...)
	} else {
		message = append(message, bridgeContextV2...)
		message = append(message, '\n')
		message = append(message, host...)
		message = append(message, '\n')
		message = append(message, basePath...)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(message)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
