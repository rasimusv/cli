// Package webproxy implements the Telegram WEB proxy transport ("WEB" proxy
// type) natively: every MTProto TCP connection the Telegram client opens is
// mapped to a logical stream and multiplexed through one authenticated
// HTTPS/WSS carrier session, without Python, a browser or a local server.
//
// The transport plugs into gotd via the dcs.MTProxyOptions.Dial hook: gotd
// keeps owning the MTProxy obfuscation, codec and DC handshake, while this
// package provides the net.Conn for each logical stream.
//
// Wire compatibility is defined by the pinned server documents:
//
//   - telegramdesktop/tproxy-server PROTOCOL.md / BASE_PATH.md (revision
//     c8adb8b): shared frames, four carrier modes (https, https-lanes,
//     websocket, websocket-lanes), bridge capability derivation, root and
//     base-path deployments.
//   - telemt docs/WEB/WEB_PROXY.en.md (revision dac7aee): the recovery
//     representation used for discovery; negotiation extensions (PUT
//     carriers, conveyor windows, auto-negotiation) are deliberately not
//     enabled and no capabilities beyond the documented baseline are
//     advertised.
//
// Security posture: TLS verification is always on; redirects and cookies are
// rejected; carrier responses are read under hard bounds; errors are
// sanitized and never contain the URL query (which carries the derived
// capability), bridge documents, carrier bodies, bearer tokens or secrets.
// The default HTTP client does not inherit HTTP_PROXY/HTTPS_PROXY: routing
// the carrier through another proxy is an explicit deployment decision
// (provide Options.Client to override).
package webproxy

import (
	"net/http"
	"time"
)

// Options configures a Transport.
type Options struct {
	// Client is the HTTP client used for discovery, the HTTPS session
	// carrier and WebSocket dialing. If nil, a client equivalent to
	// http.DefaultTransport but with proxy-environment inheritance disabled
	// is used. TLS verification must stay enabled.
	Client *http.Client
	// RequestTimeout overrides the per-attempt carrier HTTP timeout.
	RequestTimeout time.Duration
	// RetryBudget overrides the identical-bytes retry budget of one carrier
	// HTTP operation.
	RetryBudget time.Duration
}

// carrierClient carries the effective HTTP plumbing.
type carrierClient struct {
	http           *http.Client
	requestTimeout time.Duration
	retryBudget    time.Duration
}

func (o Options) withDefaults() carrierClient {
	c := carrierClient{
		http:           o.Client,
		requestTimeout: o.RequestTimeout,
		retryBudget:    o.RetryBudget,
	}
	if c.http == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		// The WEB carrier must not silently inherit HTTP_PROXY et al.
		transport.Proxy = nil
		c.http = &http.Client{
			Transport: transport,
			// Redirects are rejected per the hardened carrier contract.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else if c.http.CheckRedirect == nil {
		// A custom client without a redirect policy still gets redirects
		// rejected.
		client := *c.http
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		c.http = &client
	}
	if c.requestTimeout <= 0 {
		c.requestTimeout = carrierRequestTimeout
	}
	if c.retryBudget <= 0 {
		c.retryBudget = carrierRetryBudget
	}
	return c
}
