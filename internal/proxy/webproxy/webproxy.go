package webproxy

import (
	"crypto/tls"
	"net/http"
	"time"
)

// Options configures a Transport.
type Options struct {
	// Client is the HTTP client used for discovery and the HTTPS session
	// carrier. If nil, a client equivalent to http.DefaultTransport but with
	// proxy-environment inheritance disabled is used. TLS verification must
	// stay enabled. WebSocket upgrades are dialed through an HTTP/1.1-only
	// transport derived from Client; a Client whose Transport is not an
	// *http.Transport is used for upgrades as is and must negotiate HTTP/1.1
	// itself.
	Client *http.Client
	// RequestTimeout overrides the per-attempt carrier HTTP timeout.
	RequestTimeout time.Duration
	// RetryBudget overrides the identical-bytes retry budget of one carrier
	// HTTP operation.
	RetryBudget time.Duration
}

// carrierClient carries the effective HTTP plumbing: the shared client and
// an HTTP/1.1-only one for WebSocket upgrades.
type carrierClient struct {
	http           *http.Client
	wsHTTP         *http.Client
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
	c.wsHTTP = websocketClient(c.http)
	if c.requestTimeout <= 0 {
		c.requestTimeout = carrierRequestTimeout
	}
	if c.retryBudget <= 0 {
		c.retryBudget = carrierRetryBudget
	}
	return c
}

// websocketClient derives an HTTP/1.1-only client from client for WebSocket
// upgrades. A WebSocket upgrade is an HTTP/1.1 mechanism: a transport that
// negotiates HTTP/2 with the terminator (the documented production front for
// https-lanes enables it) rejects the Upgrade request before sending it. A
// client whose transport is not an *http.Transport is returned unchanged;
// such a client must negotiate HTTP/1.1 itself for the WebSocket carriers.
func websocketClient(client *http.Client) *http.Client {
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		return client
	}
	ws := tr.Clone()
	ws.ForceAttemptHTTP2 = false
	ws.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if ws.TLSClientConfig == nil {
		ws.TLSClientConfig = &tls.Config{}
	}
	ws.TLSClientConfig = ws.TLSClientConfig.Clone()
	ws.TLSClientConfig.NextProtos = []string{"http/1.1"}
	return &http.Client{
		Transport:     ws,
		CheckRedirect: client.CheckRedirect,
		Timeout:       client.Timeout,
	}
}
