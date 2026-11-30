package webproxy

// This file fetches the bridge document; the profile parsers it hands the
// document to live in bridge.go.

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// recoveryMediaType is the Telemt recovery representation media type.
const recoveryMediaType = "application/vnd.telemt.web-recovery+json"

// discover fetches the bridge document and extracts a bootstrap token.
//
// The client does not inherit HTTP_PROXY/HTTPS_PROXY environment variables:
// routing the web proxy carrier through another proxy is a deployment
// decision; see the package documentation.
func discover(ctx context.Context, client *http.Client, ep Endpoint) (discovered, error) {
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
