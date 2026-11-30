package main

import (
	"strings"
	"testing"
)

// TestAccountStateWebProxyCleanup verifies that a WEB proxy in the account
// config installs the transport cleanup on the account state, while SOCKS and
// MTProxy keep the previous behavior (no cleanup). No network access happens
// here: discovery is lazy and starts only inside a client run.
func TestAccountStateWebProxyCleanup(t *testing.T) {
	const webLink = "tg://webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f"
	a := newApp()
	a.cfg = Config{Accounts: map[string]Account{
		"web":   {Proxy: webLink},
		"socks": {Proxy: "socks5://127.0.0.1:1080"},
		"mt":    {Proxy: "tg://proxy?server=1.2.3.4&port=443&secret=dd00112233445566778899aabbccddeeff"},
		"none":  {},
	}}

	web, err := a.accountState("web")
	if err != nil {
		t.Fatal(err)
	}
	if web.resolver == nil || web.cleanup == nil {
		t.Fatal("web proxy state must carry a resolver and cleanup")
	}
	web.cleanup() // safe before any dial

	socks, err := a.accountState("socks")
	if err != nil {
		t.Fatal(err)
	}
	if socks.resolver == nil || socks.cleanup != nil {
		t.Fatal("socks proxy state must not carry cleanup")
	}

	mt, err := a.accountState("mt")
	if err != nil {
		t.Fatal(err)
	}
	if mt.resolver == nil || mt.cleanup != nil {
		t.Fatal("mtproxy state must not carry cleanup")
	}

	none, err := a.accountState("none")
	if err != nil {
		t.Fatal(err)
	}
	if none.resolver == nil || none.cleanup != nil {
		t.Fatal("proxyless state must use the default resolver without cleanup")
	}
}

// TestAccountStateWebProxyFlagPrecedence: an explicit --proxy flag overrides
// the account config, per the existing precedence contract.
func TestAccountStateWebProxyFlagPrecedence(t *testing.T) {
	const webLink = "tg://webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f"
	a := newApp()
	a.proxyURL = webLink
	a.cfg = Config{Accounts: map[string]Account{
		"acct": {Proxy: "socks5://127.0.0.1:1080"},
	}}
	st, err := a.accountState("acct")
	if err != nil {
		t.Fatal(err)
	}
	if st.cleanup == nil {
		t.Fatal("flag web proxy did not take precedence")
	}
}

// TestWebProxyErrorSanitization: an invalid WEB link fails with a sanitized
// error; the secret never reaches CLI-visible error text.
func TestWebProxyErrorSanitization(t *testing.T) {
	a := newApp()
	a.cfg = Config{Accounts: map[string]Account{
		"bad": {Proxy: "tg://webproxy?server=proxy.example.com&secret=ee0011223344556677889900112233445566778899"},
	}}
	_, err := a.accountState("bad")
	if err == nil {
		t.Fatal("expected invalid web proxy link to fail")
	}
	if strings.Contains(err.Error(), "00112233") {
		t.Fatalf("error leaks secret material: %v", err)
	}
	if !strings.Contains(err.Error(), "webproxy") {
		t.Fatalf("error is not attributed to the web proxy: %v", err)
	}
}
