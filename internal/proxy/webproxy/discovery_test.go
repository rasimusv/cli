package webproxy

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func syntheticEndpoint(t *testing.T) Endpoint {
	t.Helper()
	ep, err := ParseLink("tg://webproxy?server=bridge.test&secret=" + strings.Repeat("00", 16))
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

// TestDiscoveryBridgePageFixture parses the synthetic pinned-shape bridge
// page from testdata (see testdata/README.md for provenance).
func TestDiscoveryBridgePageFixture(t *testing.T) {
	ep := syntheticEndpoint(t)
	d, err := parseBridgePage(bytes.NewReader(loadFixture(t, "bridge_page.html")), ep)
	if err != nil {
		t.Fatalf("parseBridgePage: %v", err)
	}
	if d.Profile != ProfileTProxyServer {
		t.Fatalf("profile = %q", d.Profile)
	}
	want := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	if d.Bootstrap != want {
		t.Fatalf("bootstrap = %q, want %q", d.Bootstrap, want)
	}
	if d.CarrierAdv != carrierHTTPS {
		t.Fatalf("carrier = %q", d.CarrierAdv)
	}
}

func TestDiscoveryBridgePageRejects(t *testing.T) {
	ep := syntheticEndpoint(t)
	tests := []struct {
		name string
		page string
	}{
		{"unknown template", string(loadFixture(t, "bridge_page_unknown.html"))},
		{"no declaration", "<html></html>"},
		{"truncated after relayBase", `const relayBase="https:\/\/bridge.test\/"`},
		{"wrong key order", `const relayBase="https:\/\/bridge.test\/",mode="https";`},
		{"missing semicolon", `const relayBase="https:\/\/bridge.test\/",bootstrap=` +
			`"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",carrierMode="https"`},
		{"bad bootstrap shape", `const relayBase="https:\/\/bridge.test\/",bootstrap="short",carrierMode="https";`},
		{"unknown carrier", `const relayBase="https:\/\/bridge.test\/",bootstrap=` +
			`"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",carrierMode="quic";`},
		{"non-json relayBase", `const relayBase=https:\/\/bridge.test\/,bootstrap="x",carrierMode="https";`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseBridgePage(strings.NewReader(tc.page), ep)
			if err == nil {
				t.Fatal("page accepted")
			}
		})
	}
}

// TestDiscoveryBridgePageOriginEscape: the advertised relay base must equal
// the canonical endpoint; a page pointing elsewhere is rejected.
func TestDiscoveryBridgePageOriginEscape(t *testing.T) {
	ep := syntheticEndpoint(t)
	page := `const relayBase="https:\/\/evil.example\/",bootstrap=` +
		`"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",carrierMode="https";`
	_, err := parseBridgePage(strings.NewReader(page), ep)
	if err == nil {
		t.Fatal("page with foreign origin accepted")
	}
	if stageOf(err) != stageDiscovery {
		t.Fatalf("stage = %q", stageOf(err))
	}
}

// TestDiscoveryRecoveryFixture parses the synthetic Telemt recovery document.
func TestDiscoveryRecoveryFixture(t *testing.T) {
	d, err := parseRecoveryDocument(bytes.NewReader(loadFixture(t, "recovery.json")))
	if err != nil {
		t.Fatalf("parseRecoveryDocument: %v", err)
	}
	if d.Profile != ProfileTelemt {
		t.Fatalf("profile = %q", d.Profile)
	}
	if !validTokenShape(d.Bootstrap) {
		t.Fatalf("bootstrap = %q", d.Bootstrap)
	}
}

func TestDiscoveryRecoveryRejects(t *testing.T) {
	bootstrap := `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`
	tests := []struct {
		name string
		body string
	}{
		{"wrong version", `{"v":2,"bootstrap":` + bootstrap + `}`},
		{"missing bootstrap", `{"v":1}`},
		{"bad bootstrap shape", `{"v":1,"bootstrap":"nope"}`},
		{"not json", `<!doctype html>`},
		{"wrong types", `{"v":"1","bootstrap":123}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseRecoveryDocument(strings.NewReader(tc.body)); err == nil {
				t.Fatal("document accepted")
			}
		})
	}
}

// Recovery documents are bounded at 1024 bytes server-side; larger ones are
// rejected before parsing.
func TestDiscoveryRecoveryOversize(t *testing.T) {
	big := `{"v":1,"bootstrap":"` + strings.Repeat("A", maxRecoveryBody) + `"}`
	if _, err := parseRecoveryDocument(strings.NewReader(big)); err == nil {
		t.Fatal("oversized recovery document accepted")
	}
}

func TestValidTokenShape(t *testing.T) {
	if validTokenShape("") || validTokenShape("short") || validTokenShape(strings.Repeat("A", 44)) {
		t.Fatal("malformed tokens accepted")
	}
	if validTokenShape(strings.Repeat("!", 43)) {
		t.Fatal("non-alphabet token accepted")
	}
	if !validTokenShape(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))) {
		t.Fatal("valid token rejected")
	}
}
