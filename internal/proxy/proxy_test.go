package proxy

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		wantKind kind
		wantErr  bool
	}{
		{"socks5", "socks5://user:pass@127.0.0.1:1080", kindSOCKS, false},
		{"socks5h", "socks5h://127.0.0.1:1080", kindSOCKS, false},
		{"mtproxy", "tg://proxy?server=1.2.3.4&port=443&secret=deadbeef", kindMTProxy, false},
		{"mtproxy missing secret", "tg://proxy?server=1.2.3.4&port=443", 0, true},
		{"http unsupported", "http://127.0.0.1:8080", 0, true},
		{"unknown scheme", "ftp://x", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parse(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.kind != tc.wantKind {
				t.Errorf("kind = %d, want %d", got.kind, tc.wantKind)
			}
		})
	}
}

func TestDecodeSecret(t *testing.T) {
	hexSecret := "dd000102030405060708090a0b0c0d0e0f"
	b, err := decodeSecret(hexSecret)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(b) != hexSecret {
		t.Errorf("hex roundtrip failed: %x", b)
	}

	// base64url secret.
	if _, err := decodeSecret("3q2-7w"); err != nil {
		t.Errorf("base64url decode failed: %v", err)
	}
}

func TestNewEmpty(t *testing.T) {
	h, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	if h.Resolver != nil || h.Cleanup != nil {
		t.Errorf("expected an empty handle for an empty url, got %+v", h)
	}
}

func TestNewMTProxy(t *testing.T) {
	h, err := New("tg://proxy?server=1.2.3.4&port=443&secret=dd00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.Resolver == nil {
		t.Error("expected non-nil resolver")
	}
	if h.Cleanup != nil {
		t.Error("mtproxy handle must not carry cleanup")
	}
}

func TestParseWebProxy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		wantKind kind
		wantErr  bool
	}{
		{"webproxy tg", "tg://webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f", kindWEB, false},
		{"webproxy t.me", "https://t.me/webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f", kindWEB, false},
		{"webproxy with path", "tg://webproxy?server=proxy.example.com%2Frelay&secret=cAABAgMEBQYHCAkKCwwNDg8", kindWEB, false},
		// parse only classifies; deep link validation happens in New.
		{"webproxy bad secret", "tg://webproxy?server=proxy.example.com&secret=zzz", kindWEB, false},
		{"webproxy missing server", "tg://webproxy?secret=000102030405060708090a0b0c0d0e0f", kindWEB, false},
		{"webproxy ee secret", "tg://webproxy?server=proxy.example.com&secret=ee0011223344556677889900112233456", kindWEB, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parse(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.kind != tc.wantKind {
				t.Errorf("kind = %d, want %d", got.kind, tc.wantKind)
			}
		})
	}
}

// TestNewWebProxyHandle: WEB proxy links yield a resolver plus a non-nil
// cleanup; non-WEB kinds yield no cleanup.
func TestNewWebProxyHandle(t *testing.T) {
	const link = "tg://webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f"
	h, err := New(link)
	if err != nil {
		t.Fatal(err)
	}
	if h.Resolver == nil {
		t.Fatal("expected resolver")
	}
	if h.Cleanup == nil {
		t.Fatal("expected cleanup for web proxy")
	}
	h.Cleanup() // must be safe before any dial
	h.Cleanup() // and idempotent

	h2, err := New("tg://proxy?server=1.2.3.4&port=443&secret=dd00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	if h2.Cleanup != nil {
		t.Fatal("mtproxy handle must not carry cleanup")
	}

	h3, err := New("")
	if err != nil || h3.Resolver != nil || h3.Cleanup != nil {
		t.Fatalf("empty url: %v %+v", err, h3)
	}
}

// TestNewWebProxyRejects: deep validation runs in New.
func TestNewWebProxyRejects(t *testing.T) {
	for _, raw := range []string{
		"tg://webproxy?server=proxy.example.com&secret=zzz",
		"tg://webproxy?secret=000102030405060708090a0b0c0d0e0f",
		"tg://webproxy?server=proxy.example.com&secret=ee0011223344556677889900112233456",
		"tg://webproxy?server=proxy.example.com:8443&secret=000102030405060708090a0b0c0d0e0f",
	} {
		if _, err := New(raw); err == nil {
			t.Fatalf("New accepted %q", raw)
		} else if strings.Contains(err.Error(), "000102030405060708090a0b0c0d0e0f") ||
			strings.Contains(err.Error(), "ee00112233") {
			t.Fatalf("error leaks secret material: %v", err)
		}
	}
}

// TestDecodeSecretNoLeak: the invalid-secret error must not echo the value.
func TestDecodeSecretNoLeak(t *testing.T) {
	secret := "definitely-not-a-secret-value"
	_, err := decodeSecret(secret)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks secret: %v", err)
	}
}
