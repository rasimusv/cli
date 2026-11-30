# tg — Telegram CLI for humans and agents

`tg` is a single static Go binary for driving a Telegram **personal account** (or a
bot) from the command line or an AI agent: message yourself, list and triage chats,
read history, send/forward/edit/delete messages, upload and download files, manage
groups and channels, and stream new messages in real time.

Built on [`gotd/td`](https://github.com/gotd/td).

## Installation

Install with Homebrew:

```console
$ brew install --cask gotd/tap/tg
```

GoReleaser updates the tap when a new version is published, so future updates
use the regular Homebrew flow:

```console
$ brew upgrade tg
```

Alternatively, download a prebuilt binary or package (`.deb`/`.rpm`/`.apk`) for
your platform from the [latest release](https://github.com/gotd/cli/releases/latest).

## Quick start

```console
$ tg init                                          # write config (release binaries embed app credentials)
$ tg login                                         # QR login — scan once from a logged-in device
$ tg whoami                                         # confirm you're authenticated
$ tg send "Hello world"                             # message yourself (Saved Messages)
$ tg send --peer @gotd_test "Hello world"           # message a peer
```

App credentials are required. The prebuilt [release](https://github.com/gotd/cli/releases/latest)
binaries embed them at build time and present the session as a desktop client, so
`tg init` just works. If you build from source, provide your own from
<https://my.telegram.org>: `tg init --app-id APP_ID --app-hash APP_HASH`.

The config is written to the `gotd` subdirectory of your config dir, e.g.
`~/.config/gotd/gotd.cli.yaml`. The session persists too, so subsequent commands
run headless. On macOS the session is stored in the login Keychain by default; an
existing file session is migrated into the Keychain automatically on first use.
Set `keychain: false` in the config to keep it in a file alongside the config
instead (useful for headless macOS). Other platforms always use a file.

### Login options

```console
$ tg login                     # QR (default): scan from Settings → Devices → Link Desktop Device
$ tg login --phone +1234567890  # phone-code login (use --phone= to be prompted for the number)
$ TG_PASSWORD=secret tg login   # supply the 2FA cloud password non-interactively
```

Bot login still works too: provide a token via `tg init --token <bot-token>` and pass
`--bot` to commands that support it (e.g. `tg whoami --bot`).

## Agent-friendly by design

- **Structured output:** `--output json` (`-o json`) on any command emits a stable
  envelope `{"schema":1,"data":…}` on stdout. Logs, prompts and progress go to stderr.
- **Consistent peers:** every `<peer>` accepts `me`/`self`, `@username`, a phone number,
  or a `t.me/…` link. Resolved access-hashes are cached locally.
- **Safety:** destructive actions (`delete`, `delete-history`, `unpin-all`) require `--yes`.
- **Shell completion:** `tg completion bash|zsh|fish|powershell`, with dynamic completion
  for peers, accounts, output format and enum flags.

```console
$ tg chats list --output json | jq '.data.chats[].peer.username'
$ tg history @durov --limit 20 -o json
```

### Agent skill

This repo ships an installable [Claude Code](https://claude.com/claude-code) skill
(`skills/tg`) that teaches an agent how to drive Telegram with `tg` — setup checks,
the JSON/peers conventions, the `--yes` safety gate, and common recipes. Install it
with [`skills`](https://www.npmjs.com/package/skills):

```console
$ npx skills add https://github.com/gotd/cli --all
# or a single skill:
$ npx skills add https://github.com/gotd/cli --skill tg
```

## What you can do

Run `tg --help` for the full, grouped command list, or `tg <command> --help` for details.

- **Messaging:** `send`, `reply`, `edit`, `delete`, `delete-history`, `forward`,
  `history`, `search` (`--global`), `read`, `pin`/`unpin`/`unpin-all`/`pinned`,
  `react`/`unreact`/`reactions`, `draft`/`drafts`, `schedule`, `poll`, `link`, `context`.
- **Media:** `upload` (with `--type` video/audio/voice/gif/sticker), `album`, `download`,
  `stickers`.
- **Chats & contacts:** `chats list`, `chat get`/`full`, `mute`/`unmute`,
  `archive`/`unarchive`, `resolve`, `search-public`, `subscribe`, `contacts` (list,
  search, add, delete, block/unblock, blocked, import).
- **Groups & channels:** `create-group`, `create-channel`, `invite`, `leave`,
  `participants`/`admins`/`banned`, `promote`/`demote`, `ban`/`unban`, `slow-mode`,
  `set-title`/`set-about`/`set-photo`, `invite-link`/`join-link`, `topics`,
  `recent-actions`.
- **Profile & folders:** `profile` (update, set/delete photo, status), `folders`
  (list, create, add-chat/remove-chat, delete, reorder).
- **Realtime:** `watch [peer]` streams new messages as JSON lines; `wait [peer]` blocks
  until the next message (with `--timeout`).

## Global flags

| Flag | Description |
| --- | --- |
| `-o, --output text\|json` | output format (default `text`) |
| `-a, --account <label>` | select an account, or `all` to fan out across accounts |
| `-c, --config <path>` | config file to use |
| `--proxy <url>` | `socks5://…`, `tg://proxy?…` (MTProxy) or `tg://webproxy?…` (WEB proxy) |
| `--test` | connect to the Telegram test server (persisted by `tg init --test`) |

## Multiple accounts

Add named accounts and select them per command:

```console
$ tg accounts add work --app-id … --app-hash …
$ tg login --account work
$ tg accounts                       # list accounts + auth status
$ tg chats list --account work
$ tg watch --account all            # stream every account concurrently, labeled
```

## Using the test server

Initialize a config against the Telegram **test server**, then log in with a test
number. Test mode only switches the DC list — it uses the same app credentials as
production (so the same app-id/app-hash requirement applies):

```console
$ tg init --test                # persists test: true
$ tg login --phone 9996621234   # test number for DC 2; the code is 22222
$ tg whoami
```

## WEB proxies

`tg` natively supports Telegram **WEB proxies** — the `WEB` proxy type served
over plain HTTPS/WSS — without Python, a browser or a local server. The whole
transport lives inside the `tg` binary: each MTProto connection becomes a
logical stream inside one carrier session to the proxy origin.

Use the existing `proxy` setting with a `tg://webproxy` (or
`https://t.me/webproxy`) link, exactly like any other proxy:

```yaml
proxy: "tg://webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f"
```

```console
$ tg -c /path/to/config.yaml whoami -o json
$ tg -c /path/to/config.yaml chats list -o json
$ tg -c /path/to/config.yaml history me --limit 3 -o json
```

Root and base-path deployments, `plain` and `dd` secrets, hex and base64url
secret encodings and all four carrier modes (`https`, `https-lanes`,
`websocket`, `websocket-lanes`) are supported. The relay picks the carrier per
profile and `tg` follows its choice. Authentication, commands and output
formats are unchanged; changing the proxy does not require a re-login. WEB
proxies serve fixed port 443 — links with another port are rejected, as are
FakeTLS (`ee…`) secrets, which WEB mode does not support.

Keep real proxy links in the config file or `TG_PROXY` rather than on a shell
command line: CLI arguments can leak into shell history and process listings.

### Server compatibility

The wire contract is defined by the server implementations. `tg` recognizes
two documented bridge document formats and rejects anything else with
`unsupported bridge format`:

| Server | Pinned revision | Bridge document | Carriers | Verified how |
| --- | --- | --- | --- | --- |
| [telegramdesktop/tproxy-server](https://github.com/telegramdesktop/tproxy-server) | `c8adb8b` | page declaration | all four | interop target against the built relay, root and base path |
| [telemt/telemt](https://github.com/telemt/telemt) | `dac7aee` | recovery JSON | all four | `https` against a live server; the others follow the same wire contract |

Telemt's negotiation extensions (PUT carriers, uplink windows above 1,
auto-negotiation, session recovery) are deliberately not advertised: `tg` uses
the documented POST-only baseline both servers accept.

### Limitations

- No automatic fallback: if the WEB transport fails, `tg` reports the error
  and the command fails; it never silently retries over direct TCP, SOCKS or
  plain MTProxy.
- The carrier does not inherit `HTTP_PROXY`/`HTTPS_PROXY` environment
  variables; routing the WEB carrier through another proxy is not done
  implicitly.
- Carrier responses are read under a hard 8 MiB bound; a deployment that
  tunes its carrier batch above that fails the session by design.
- WebSocket carriers perform their upgrade over HTTP/1.1, as the servers'
  front-end configurations prescribe; the carrier requests themselves use
  HTTP/2 where the terminator offers it.
- A WEB proxy does not by itself defeat network blocking, and it does not
  remove the need to change servers when the proxy itself becomes
  unreachable.

### Testing

The unit tests run the client against a fake relay that models the pinned
`tproxy-server` semantics behind a local TLS listener with HTTP/2; they need
neither an account nor a network. An opt-in target runs the same client
against the real reference relay:

```bash
WEBPROXY_TPROXY_SERVER=/path/to/tproxy-server \
  go test -tags interop ./internal/proxy/webproxy/ -run TestInterop -v
```
