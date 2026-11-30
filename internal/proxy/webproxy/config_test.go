package webproxy

import (
	"strings"
	"testing"
)

// Capability test vectors from the pinned protocol documents
// (telegramdesktop/tproxy-server PROTOCOL.md and BASE_PATH.md); see
// testdata/README.md for provenance.
func TestCapabilityVectors(t *testing.T) {
	const secret = "000102030405060708090a0b0c0d0e0f"
	const ddSecret = "dd000102030405060708090a0b0c0d0e0f"
	tests := []struct {
		name string
		link string
		want string
	}{
		{
			"root plain",
			"tg://webproxy?server=proxy.example.com&secret=" + secret,
			"MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk",
		},
		{
			"root dd",
			"tg://webproxy?server=proxy.example.com&secret=" + ddSecret,
			"IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := ParseLink(tc.link)
			if err != nil {
				t.Fatalf("ParseLink: %v", err)
			}
			if ep.Capability != tc.want {
				t.Fatalf("capability = %q, want %q", ep.Capability, tc.want)
			}
			if ep.BasePath != "" {
				t.Fatalf("base path = %q, want empty", ep.BasePath)
			}
			if ep.BaseURL != "https://proxy.example.com/" {
				t.Fatalf("base url = %q", ep.BaseURL)
			}
		})
	}
}

func TestParseLinkBasePathVectors(t *testing.T) {
	// Marked secret vectors from BASE_PATH.md: 0x70 || secret, base64url.
	const markedPlain = "cAABAgMEBQYHCAkKCwwNDg8" // 0x70 || 000102...0f
	tests := []struct {
		name string
		link string
		want string
	}{
		{
			"base path plain marked",
			"tg://webproxy?server=proxy.example.com%2Fdobry-cola-super-app&secret=" + markedPlain,
			"hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ",
		},
		{
			"base path via t.me",
			"https://t.me/webproxy?server=proxy.example.com%2Fdobry-cola-super-app&secret=" + markedPlain,
			"hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := ParseLink(tc.link)
			if err != nil {
				t.Fatalf("ParseLink: %v", err)
			}
			if ep.Capability != tc.want {
				t.Fatalf("capability = %q, want %q", ep.Capability, tc.want)
			}
			if ep.BasePath != "dobry-cola-super-app" {
				t.Fatalf("base path = %q", ep.BasePath)
			}
			if ep.BaseURL != "https://proxy.example.com/dobry-cola-super-app/" {
				t.Fatalf("base url = %q", ep.BaseURL)
			}
			if ep.Padded {
				t.Fatal("plain secret misclassified as padded")
			}
		})
	}
}

// The dd marked vector: 0x70 || dd || secret, base64url.
func TestParseLinkBasePathDDVector(t *testing.T) {
	// base64url(0x70 0xdd 0x00..0x0f)
	const markedDD = "cN0AAQIDBAUGBwgJCgsMDQ4P"
	ep, err := ParseLink(
		"tg://webproxy?server=proxy.example.com%2Fdobry-cola-super-app&secret=" + markedDD)
	if err != nil {
		t.Fatalf("ParseLink: %v", err)
	}
	if want := "TGUkZaevsavLbHvlNWipnRoYxgzZ51ioWvbxgGT3wHo"; ep.Capability != want {
		t.Fatalf("capability = %q, want %q", ep.Capability, want)
	}
	if !ep.Padded {
		t.Fatal("dd secret not classified as padded")
	}
	if len(ep.Secret) != 17 || ep.Secret[0] != 0xdd {
		t.Fatalf("secret = %x, want dd-prefixed 17 bytes", ep.Secret)
	}
}

func TestParseLinkAccepts(t *testing.T) {
	const secret = "000102030405060708090a0b0c0d0e0f"
	tests := []struct {
		name string
		link string
		host string
		path string
	}{
		{"root tg", "tg://webproxy?server=proxy.example.com&secret=" + secret, "proxy.example.com", ""},
		{"t.me root", "https://t.me/webproxy?server=proxy.example.com&secret=" + secret, "proxy.example.com", ""},
		{"explicit 443", "tg://webproxy?server=proxy.example.com:443&secret=" + secret, "proxy.example.com", ""},
		{"uppercase host", "tg://webproxy?server=PROXY.Example.COM&secret=" + secret, "proxy.example.com", ""},
		{"idna host", "tg://webproxy?server=пример.рф&secret=" + secret, "xn--e1afmkfd.xn--p1ai", ""},
		{
			"multi segment path",
			"tg://webproxy?server=example.com%2Ftelegram%2Fweb&secret=cAABAgMEBQYHCAkKCwwNDg8",
			"example.com", "telegram/web",
		},
		{
			"path with explicit port",
			"tg://webproxy?server=example.com:443%2Frelay&secret=cAABAgMEBQYHCAkKCwwNDg8",
			"example.com", "relay",
		},
		{"unknown params ignored", "tg://webproxy?server=proxy.example.com&secret=" + secret + "&future=1", "proxy.example.com", ""},
		{"explicit port param", "tg://webproxy?server=proxy.example.com&port=443&secret=" + secret, "proxy.example.com", ""},
		{"mtproxy scheme alias", "mtproxy://webproxy?server=proxy.example.com&secret=" + secret, "proxy.example.com", ""},
		{
			"dd base64url root secret",
			"tg://webproxy?server=proxy.example.com&secret=3QABAgMEBQYHCAkKCwwNDg",
			"proxy.example.com", "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := ParseLink(tc.link)
			if err != nil {
				t.Fatalf("ParseLink: %v", err)
			}
			if ep.Host != tc.host {
				t.Errorf("host = %q, want %q", ep.Host, tc.host)
			}
			if ep.BasePath != tc.path {
				t.Errorf("base path = %q, want %q", ep.BasePath, tc.path)
			}
		})
	}
}

func TestParseLinkRejects(t *testing.T) {
	const secret = "000102030405060708090a0b0c0d0e0f"
	const marked = "cAABAgMEBQYHCAkKCwwNDg8"
	tests := []struct {
		name string
		link string
	}{
		{"scheme proxy kept separate", "tg://proxy?server=proxy.example.com&port=443&secret=" + secret},
		{"wrong t.me path", "https://t.me/webproxies?server=x.com&secret=" + secret},
		{"t.me with port", "https://t.me:8443/webproxy?server=x.com&secret=" + secret},
		{"http not allowed", "http://t.me/webproxy?server=x.com&secret=" + secret},
		{"userinfo", "tg://webproxy?server=user%40proxy.example.com&secret=" + secret},
		{"unexpected port", "tg://webproxy?server=proxy.example.com:8443&secret=" + secret},
		{"unexpected port param", "tg://webproxy?server=proxy.example.com&port=8443&secret=" + secret},
		{"valueless port param", "tg://webproxy?server=proxy.example.com&port&secret=" + secret},
		{"duplicate port param", "tg://webproxy?server=proxy.example.com&port=443&port=443&secret=" + secret},
		{"nonnumeric port", "tg://webproxy?server=proxy.example.com:abc&secret=" + secret},
		{"empty server", "tg://webproxy?server=&secret=" + secret},
		{"missing secret", "tg://webproxy?server=proxy.example.com"},
		{"missing server", "tg://webproxy?secret=" + secret},
		{"duplicate server", "tg://webproxy?server=a.com&server=b.com&secret=" + secret},
		{"duplicate secret", "tg://webproxy?server=a.com&secret=" + secret + "&secret=" + secret},
		{"bare server key", "tg://webproxy?server&secret=" + secret},
		{"fragment", "tg://webproxy?server=a.com&secret=" + secret + "#f"},
		{"fakerefuses ee secret", "tg://webproxy?server=a.com&secret=ee" + secret + "000102030405"},
		{"bad secret length", "tg://webproxy?server=a.com&secret=00ff"},
		{"bad secret encoding", "tg://webproxy?server=a.com&secret=!!!not-a-secret!!!"},
		{"path link unmarked secret", "tg://webproxy?server=a.com%2Fpath&secret=" + secret},
		{"dot segment in path", "tg://webproxy?server=a.com%2F..&secret=" + marked},
		{"dot segment in path 2", "tg://webproxy?server=a.com%2F.%2Fx&secret=" + marked},
		{"empty path segment", "tg://webproxy?server=a.com%2F%2Fb&secret=" + marked},
		{"escape inside path segment", "tg://webproxy?server=a.com%2Fp%2541th&secret=" + marked},
		{"encoded ascii in path segment", "tg://webproxy?server=a.com%2Fpa%2574h&secret=" + marked},
		{"path segment bad first char", "tg://webproxy?server=a.com%2F-path&secret=" + marked},
		{"path segment bad inner char", "tg://webproxy?server=a.com%2Fpa.th&secret=" + marked},
		{"ascii escape in host", "tg://webproxy?server=proxy%2Eexample.com&secret=" + secret},
		{"trailing dot host", "tg://webproxy?server=proxy.example.com.&secret=" + secret},
		{"empty host", "tg://webproxy?server=%2Fpath&secret=" + marked},
		{"path too long", "tg://webproxy?server=a.com%2F" + strings.Repeat("x", 129) + "&secret=" + marked},
		{"underscore host label", "tg://webproxy?server=proxy._example.com&secret=" + secret},
		{"marked secret too short after strip", "tg://webproxy?server=a.com&secret=cAABAgMEBQ"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseLink(tc.link); err == nil {
				t.Fatalf("ParseLink accepted invalid link %q", tc.link)
			} else if strings.Contains(err.Error(), "000102030405060708090a0b0c0d0e0f") {
				t.Fatalf("error leaks secret material: %v", err)
			}
		})
	}
}

// The secret must never appear in any error text.
func TestParseLinkErrorSanitization(t *testing.T) {
	_, err := ParseLink("tg://webproxy?server=a.com%2Fp%2541th&secret=cAABAgMEBQYHCAkKCwwNDg8")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "cAABAgMEBQYHCAkKCwwNDg8") {
		t.Fatalf("error leaks marked secret: %v", err)
	}
}

func TestDeriveCapabilityPathEncoding(t *testing.T) {
	// The v2 context is "tdesktop-web-proxy-bridge-v2\n" + host + "\n" + path
	// with the path kept case-sensitive.
	ep, err := ParseLink("tg://webproxy?server=a.com%2FCase-Sensitive_path&secret=cAABAgMEBQYHCAkKCwwNDg8")
	if err != nil {
		t.Fatalf("ParseLink: %v", err)
	}
	if want := deriveCapability("a.com", "Case-Sensitive_path", ep.Secret); ep.Capability != want {
		t.Fatal("capability derivation is not path-exact")
	}
}
