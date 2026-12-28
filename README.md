# dsh-adspower

AdsPower Local API tool face for [DSH](https://github.com/deepseek-ai/dsh) agents.

[AdsPower](https://www.adspower.com/) is a commercial anti-detect browser whose
[Local API](https://localapi-doc-en.adspower.com/) is publicly documented. This plugin wraps that
API as DSH tools: profile lifecycle, page automation over CDP attach, and bounded read-only
observation — with built-in throttling and structured failure diagnostics.

This is an independent community wrapper. It is not affiliated with or endorsed by AdsPower.

## What it does

- **Profile lifecycle** — list / start / stop / query AdsPower profiles via the Local API.
- **Page automation** — navigate, read text, screenshot, click, fill, select, scroll on an
  already-started profile. The plugin **attaches over CDP** (`connectOverCDP`); it never launches
  a browser itself and never passes `headless` (AdsPower default 0).
- **Restricted read-only tools** — fixed-function DOM reads, page-target listing and conditional
  waits, with URL redaction and bounded output. No arbitrary `eval` surface.
- **Optional strict bound mode (`m1`)** — observe/act on the *original* DOM object through an
  isolated world, backed by a durable on-disk coordination ledger (intent / in-flight / UNKNOWN
  fences, no auto-replay).
- **Remote AdsPower support** — optional SSH local-forward tunneling when the AdsPower client
  runs on another machine.

## Requirements

- A running AdsPower client with the Local API enabled (paid plan with API permission).
  Default endpoint: `http://local.adspower.net:50325/` (resolves to loopback; the port may differ —
  check AdsPower → Settings → Local API).
- Node.js >= 20 and a DSH installation.
- `playwright-core` >= 1.63 < 2 (installed automatically as a dependency).
- Optional: passwordless `ssh` access to the remote machine running AdsPower (for tunneling).

## Install

### From source (currently available)

```bash
dsh plugin --profile web add git+https://github.com/dearbld/dsh-adspower.git
```

The spec is the GitHub repository address. DSH runs pnpm in the profile directory to fetch the package from git and checks the package's bundle declaration.

### From npm (not yet published)

```bash
dsh plugin --profile web add dsh-adspower
```

This package is not on npm yet; use the source install above. The command will work once the package is published to the npm registry.

Or add to your profile's `package.json` dependencies:

```json
{ "dependencies": { "dsh-adspower": "^0.3.0" } }
```

The `package.json` form resolves the version from the npm registry, so it also only works after publication.

### Manual mount required

This package declares no `dsh.bundle.patch`, so installing it adds a plain dependency and does not activate the plugin by itself. Mount it in that profile's own patch layer, `~/.dsh/profiles/<profile>/cordis.patch.yml`:

```yaml
- insert:
    - id: dsh-adspower
      name: dsh-adspower
```

The plugin registers under the name `dsh-adspower` and injects `tools` and `credentials`. Restart the profile after mounting.

## Configuration

Plugin config (all optional):

| Key | Default | Effect |
|-----|---------|--------|
| `baseUrl` | `http://local.adspower.net:50325` | Local API base URL. Point it at the machine running AdsPower. |
| `sshHost` | *(unset)* | SSH host alias of a **remote** AdsPower machine. Setting it enables the SSH tunnel. |
| `tunnel` | `true` when `sshHost` is set, else `false` | Set `false` to force tunneling off. |
| `tunnelProbeMs` | `20000` | How long to wait for a tunnel's local forward to bind (covers cold-start spikes). |
| `throttleMs` | `2000` | Minimum gap between profile-layer calls (per tool key). |
| `pageThrottleMs` | `3000` | Minimum gap between page-layer calls (shared page key). |
| `m1` | *(unset)* | Strict bound mode; see below. |

Example:

```json
{
  "baseUrl": "http://local.adspower.net:50325",
  "throttleMs": 2000,
  "pageThrottleMs": 3000
}
```

Remote AdsPower example (AdsPower runs on another machine reachable via SSH):

```json
{
  "baseUrl": "http://<adspower-host>:50325",
  "sshHost": "my-adspower-box"
}
```

### Environment variables

| Variable | Effect |
|----------|--------|
| `DSH_ADSPOWER_NO_IMPLICIT_START=1` | Legacy page tools no longer start a stopped profile implicitly. They query `browser/active` and connect only if it is already running; otherwise they return a structured `ENV_NOT_STARTED` error asking for `adspower_env_start`. Unset = legacy implicit-start behavior. |
| `DSH_ADSPOWER_PAGE_TARGET_V1=1` | Registers the read-only `adspower_page_target` tool and enables target-identity binding (`target_id` + `browser_generation` + `expected_host`) for DOM reads. |
| `DSH_ADSPOWER_PAGE_WAIT=1` | Registers the read-only `adspower_page_wait` conditional-wait tool. |
| `DSH_ADSPOWER_TUNNEL_PROBE_MS` | Overrides `tunnelProbeMs` (read per call; invalid values fall back to the default). |

### API key

The Local API key is resolved **per operation** through the DSH credentials service under the
reference name `ADSPOWER_LOCAL_API_KEY` (sent as `Authorization: Bearer <key>` when present).
No key is stored in this package, in config, or in the repository. Register your key in the DSH
credentials store under that reference name. If AdsPower security verification is disabled, the
plugin also works without a key.

## Tool surface

### Default mode

| Tool | Kind | Notes |
|------|------|-------|
| `adspower_env_list` | read-only | Paginated profile list (id, name, group, serial number, remark). Does **not** return proxy status. |
| `adspower_env_start` | lifecycle | `browser/start`; returns ws availability. |
| `adspower_env_stop` | lifecycle | `browser/stop`; cleans the page session pool entry. |
| `adspower_env_active` | read-only | `browser/active`; is the profile running? |
| `adspower_page_navigate` | action | `goto` on the profile's existing tab. |
| `adspower_page_text` | read-only | `body` innerText, truncated; controlled failure codes. |
| `adspower_page_screenshot` | read-only | Current viewport only (not full page); saves a PNG. |
| `adspower_page_click` | action | CSS selector click. |
| `adspower_page_fill` | action | Raw fill (no typing rhythm). |
| `adspower_page_select` | action | Dropdown option select. |
| `adspower_page_scroll` | action | Mouse-wheel scroll by pixels. |
| `adspower_page_close` | session | Disconnects the CDP session only; does not stop the profile. |
| `adspower_page_dom` | read-only | Fixed-function bounded DOM read of a unique target node; redacted fields; no arbitrary eval. |
| `adspower_page_focus` | action | Focus a unique element; requires `allow_interaction: true`. |
| `adspower_page_press` | action | Restricted key set (Tab/Shift+Tab/Escape/Enter); Enter requires `ack_submit_risk: true`. |
| `adspower_page_target` | read-only | Only with `DSH_ADSPOWER_PAGE_TARGET_V1=1`. Lists page targets with redacted URLs. |
| `adspower_page_wait` | read-only | Only with `DSH_ADSPOWER_PAGE_WAIT=1`. Polls `selector_visible` / `selector_hidden` / `text_contains` / `url_matches`. |

All tools share built-in throttling. Page actions additionally return
`observation: { phase: "tool_return", businessVerification: "not_assessed" }` — a tool return is
**never** a proof of business success.

### Strict bound mode (`m1`)

Opt-in via config:

```json
{
  "m1": {
    "enabled": true,
    "rootDir": "/absolute/path/to/an/existing/coordination-dir",
    "minGapMs": 3000,
    "businessKeyAttributes": ["data-testid"],
    "allowedActions": ["focus", "set_value", "select_value", "activate"]
  }
}
```

- `rootDir` must be an **existing, canonical, symlink-free absolute directory** dedicated to the
  coordination ledger (mkdir/EEXIST mutexes, durable operation records). It is never created
  implicitly and never defaults to cwd.
- Registers `adspower_page_observe` (bounded observation of a unique node, returning an
  `observation_ref`), `adspower_page_act` (focus / set_value / select_value / activate on the
  *original* object bound by that ref; `activate` always requires `ack_submit_risk`), and
  `adspower_operation_status` (read-only local operation summary).
- Actions are native DOM assignments/events, **not** human typing or physical clicks. After a
  dispatched action, any mismatch keeps the operation `UNKNOWN`; nothing is auto-replayed.
- In strict mode the legacy read-only subset (`env_list`, `env_active`, `page_target`,
  `page_wait`) still works through the coordinator; other legacy entries return
  `M1_BOUND_REQUIRED` instead of falling back to raw page tools.
- `businessKeyAttributes` names the DOM attributes captured as a business binding (validated
  against secret-like names); `allowedActions` gates which actions are permitted at all.

#### Material extension (`m1.m2`, advanced)

`m1.m2` adds a single-file `attach_material` action to `adspower_page_act`: fixed bytes of one
approved file are set on the original `<input type="file">` object (never a submit/publish),
gated by a policy authority, hash/type checks, host-binding proofs and a private preview
verification. The real authority/adapter objects cannot travel through JSON config: they must be
supplied by a **host-side bootstrap provider** registered as the DSH service `adspowerM2Bootstrap`
(not part of this package). Without that provider, any `m2` configuration fails closed
(`M2_BOOTSTRAP_REQUIRED` / `M2_AUTHORITY_REQUIRED`). With `m2` absent or `false`, no material
module is loaded and the file-input sensitivity gate keeps rejecting file nodes.

## Remote AdsPower and the SSH tunnel

`browser/start` / `browser/active` return a puppeteer ws URL pointing at the AdsPower machine's
**own loopback** (`127.0.0.1:<debug_port>`), and that CDP port only listens on loopback. When
AdsPower runs on a remote machine, a direct connection from the DSH process fails. With
`sshHost` set, the plugin builds an SSH local forward
(`ssh -N -L <localPort>:127.0.0.1:<debug_port> <sshHost>`, multiplexing disabled,
`ExitOnForwardFailure=yes`), verifies the forwarded CDP answers with the **same browser id**,
and rewrites the ws host to the local end. Tunnel processes are torn down with the page session
and on plugin unload.

The plugin never asks AdsPower to expose CDP on `0.0.0.0` — a bare CDP endpoint on all
interfaces would widen the attack surface. SSH is the only remote path.

## Security model

- **Attach, never launch** — no `executablePath`, no browser launch, no third-party extensions
  installed into profiles.
- **Built-in throttling** — AdsPower's Local API is rate-limited (about 1 request/second across
  endpoints); the plugin enforces conservative per-key gaps by default.
- **No arbitrary code surface** — DOM reads and waits run fixed, bounded functions; selectors
  are CSS-only (no XPath / engine chains / JS); users supply data, never expressions.
- **Redaction** — token-like URL segments, sensitive routes and non-whitelisted query values are
  masked; secret-like fields (password/token/cookie/…) are redacted in DOM reads; fragments and
  userinfo-bearing URLs are never returned. Redaction is a bounded guarantee for the returned
  fields, not a general DLP claim.
- **Explicit interaction consent** — restricted focus/press require `allow_interaction: true`;
  Enter and `activate` require `ack_submit_risk: true`. A key press may submit; acknowledgment is
  not a business authorization.
- **Honest outcomes** — structured error codes; `ABORTED_ACTION_MAY_HAVE_RUN` /
  `BOUND_OUTCOME_UNKNOWN` are preserved, never rewritten into "did not happen"; strict mode keeps
  durable `UNKNOWN` fences that block further writes until resolved out-of-band.
- **Bounded diagnostics** — Local API / tunnel diagnostics carry only whitelisted fields (stage,
  origin, error name/code, HTTP status, bounded ssh stderr). They never copy free-text error
  messages, response bodies, auth headers or full URLs. Remote JSON cannot forge the local
  Symbol-marked diagnostics.

## AdsPower Local API dependency

Wired endpoints (legacy v1, all GET with query parameters):

- `GET /api/v1/user/list`
- `GET /api/v1/browser/start`
- `GET /api/v1/browser/stop`
- `GET /api/v1/browser/active`

`local-api-contracts.cjs` also mirrors AdsPower's published v2 contract shapes
(`/api/v2/browser-profile/*`) and `GET /status` for reference; v2 is **not wired** (the
`user_id` ↔ `profile_id` mapping is not verified here). Unknown commands/parameters fail closed.
The `/status` fingerprint is a shape + success-sentinel pin (`{"code":0,"msg":"success"}`), not a
client-version detector — the endpoint returns no version field.

See the official [Local API documentation](https://localapi-doc-en.adspower.com/) and
[AdsPower/localAPI](https://github.com/AdsPower/localAPI) for the upstream contract.

## Disclaimer

Use this plugin in compliance with AdsPower's terms of service and the terms of every site you
automate. The raw page actions have no human-like pacing; they are intended for low-risk
automation on sites you control. You are responsible for what your agents do with these tools.

## License

[MIT](LICENSE)
