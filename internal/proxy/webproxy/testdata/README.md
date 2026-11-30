# Test fixtures

All fixtures in this directory are synthetic. They reproduce the *shape* of
the pinned server documents with placeholder values; no real proxy hostname,
secret, capability, bootstrap or session token appears here.

Provenance of the shapes:

- `bridge_page.html` — the `const relayBase=…,bootstrap=…,carrierMode=…;`
  declaration of the bridge page rendered by
  telegramdesktop/tproxy-server at revision `c8adb8b` (see
  `internal/bridge/page.go` there). The values are synthetic: host
  `bridge.test`, a zero-filled 16-byte secret, and placeholder tokens.
- `bridge_page_unknown.html` — a page that matches no pinned profile; used to
  assert `unsupported bridge format`.
- `recovery.json` — the Telemt recovery representation
  (`application/vnd.telemt.web-recovery+json`, at most 1024 bytes) emitted by
  telemt at revision `dac7aee` (see `src/web/http/recovery.rs` there).
  Placeholder values only.
- Capability derivation vectors used by `config_test.go` come from the public
  protocol documents (PROTOCOL.md and BASE_PATH.md of the pinned revisions)
  and use their documented example host `proxy.example.com` with example
  secrets; they are test vectors, not credentials.
