// Package proxy builds a gotd/td dcs.Resolver from a proxy URL, so every
// command can route MTProto traffic through a SOCKS5, MTProxy or WEB proxy.
//
// Supported URL schemes:
//
//	socks5://[user:pass@]host:port        SOCKS5 (also socks5h://)
//	tg://proxy?server=&port=&secret=      MTProxy (native)
//	tg://webproxy?server=&secret=         Telegram WEB proxy
//	https://t.me/webproxy?server=&secret= Telegram WEB proxy
//
// An empty URL yields a nil resolver (use the default).
//
// WEB proxies own transport lifetime (carrier session, goroutines and a
// best-effort server-side session delete), so New returns a Handle whose
// Cleanup must be called once the Telegram client stops.
package proxy

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/url"
	"strings"

	"github.com/go-faster/errors"
	xproxy "golang.org/x/net/proxy"

	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/transport"

	"github.com/gotd/cli/internal/proxy/webproxy"
)

// kind classifies a parsed proxy URL.
type kind int

const (
	kindSOCKS kind = iota
	kindMTProxy
	kindWEB
)

// parsed is the normalized form of a proxy URL.
type parsed struct {
	kind kind
	url  *url.URL // for SOCKS
	addr string   // host:port for MTProxy
	// secret for MTProxy.
	secret []byte
	// webLink is the raw WEB proxy link.
	webLink string
}

// parse normalizes a proxy URL string.
func parse(raw string) (parsed, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return parsed{}, errors.Wrap(err, "parse proxy url")
	}

	switch scheme := strings.ToLower(u.Scheme); scheme {
	case "socks5", "socks5h", "socks4", "socks4a":
		return parsed{kind: kindSOCKS, url: u}, nil
	case "tg", "mtproxy":
		// url.Parse stores "webproxy" of tg://webproxy?... in Host.
		if u.Opaque == "webproxy" || u.Host == "webproxy" {
			return parsed{kind: kindWEB, webLink: raw}, nil
		}
		return parseMTProxy(u)
	case "https":
		if strings.EqualFold(u.Hostname(), "t.me") && u.EscapedPath() == "/webproxy" {
			return parsed{kind: kindWEB, webLink: raw}, nil
		}
		return parsed{}, errors.Errorf("unsupported proxy scheme %q (use socks5://, tg://proxy?... or tg://webproxy?...)", scheme)
	default:
		return parsed{}, errors.Errorf("unsupported proxy scheme %q (use socks5://, tg://proxy?... or tg://webproxy?...)", scheme)
	}
}

// parseMTProxy extracts the server/port/secret from a tg://proxy?... link.
func parseMTProxy(u *url.URL) (parsed, error) {
	q := u.Query()
	server, port, secret := q.Get("server"), q.Get("port"), q.Get("secret")
	if server == "" || port == "" || secret == "" {
		return parsed{}, errors.New("mtproxy url requires server, port and secret")
	}
	raw, err := decodeSecret(secret)
	if err != nil {
		return parsed{}, err
	}
	return parsed{
		kind:   kindMTProxy,
		addr:   net.JoinHostPort(server, port),
		secret: raw,
	}, nil
}

// decodeSecret accepts a hex or base64url-encoded MTProxy secret. The error
// deliberately does not echo the invalid value: a secret is credential
// material and must not leak into logs or CLI output.
func decodeSecret(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return nil, errors.New("invalid mtproxy secret (want hex or base64url)")
}

// Handle is a resolver plus its optional cleanup. Cleanup is non-nil only for
// transports that own a lifetime (WEB proxies); it is safe to call when the
// client is already stopped and must be called with the client stopped.
type Handle struct {
	Resolver dcs.Resolver
	// Cleanup releases transport resources; nil when nothing is needed.
	Cleanup func()
}

// Resolver returns a dcs.Resolver for the given proxy URL, or (nil, nil) when
// raw is empty (meaning: use gotd's default resolver).
//
// Deprecated: use New, which also returns the WEB transport cleanup.
func Resolver(raw string) (dcs.Resolver, error) {
	h, err := New(raw)
	if err != nil {
		return nil, err
	}
	return h.Resolver, nil
}

// New builds the resolver for a proxy URL. For WEB proxy links it returns a
// Handle whose Cleanup must be invoked after the Telegram client stops.
func New(raw string) (Handle, error) {
	if strings.TrimSpace(raw) == "" {
		return Handle{}, nil
	}

	p, err := parse(raw)
	if err != nil {
		return Handle{}, err
	}

	switch p.kind {
	case kindSOCKS:
		r, err := socksResolver(p.url)
		if err != nil {
			return Handle{}, err
		}
		return Handle{Resolver: r}, nil
	case kindMTProxy:
		r, err := dcs.MTProxy(p.addr, p.secret, dcs.MTProxyOptions{})
		if err != nil {
			return Handle{}, errors.Wrap(err, "mtproxy resolver")
		}
		return Handle{Resolver: r}, nil
	case kindWEB:
		tr, err := webproxy.NewTransport(p.webLink, webproxy.Options{})
		if err != nil {
			return Handle{}, err
		}
		// gotd keeps its standard MTProxy obfuscation, codec and DC
		// handshake; the Dial hook only supplies the logical stream conn.
		// The address serves as the validated proxy identifier.
		r, err := dcs.MTProxy(tr.Endpoint().Addr, tr.Endpoint().Secret, dcs.MTProxyOptions{
			Dial: tr.DialContext,
		})
		if err != nil {
			_ = tr.Close()
			return Handle{}, errors.Wrap(err, "webproxy resolver")
		}
		return Handle{
			Resolver: r,
			Cleanup:  func() { _ = tr.Close() },
		}, nil
	default:
		return Handle{}, errors.Errorf("unsupported proxy kind %d", p.kind)
	}
}

// socksResolver builds a plain resolver dialing through a SOCKS proxy.
func socksResolver(u *url.URL) (dcs.Resolver, error) {
	d, err := xproxy.FromURL(u, xproxy.Direct)
	if err != nil {
		return nil, errors.Wrap(err, "socks dialer")
	}
	cd, ok := d.(xproxy.ContextDialer)
	if !ok {
		return nil, errors.New("socks dialer does not support contexts")
	}
	// Connect like Telegram Desktop over the proxy: Obfuscated2 + abridged
	// transport, matching the default (no-proxy) TDesktopResolver path.
	return dcs.Plain(dcs.PlainOptions{
		Dial:       cd.DialContext,
		Protocol:   transport.Abridged,
		Obfuscated: true,
	}), nil
}
