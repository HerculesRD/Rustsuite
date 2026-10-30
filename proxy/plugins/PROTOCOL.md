# RustSuite plugin protocol (v1)

RustSuite plugins are **separate processes**. The host launches your plugin and talks to it over
**newline-delimited JSON** on `stdin`/`stdout` — one JSON object per line, each terminated by `\n`.
Anything written to `stderr` is shown in the plugin's log panel. Any language works; official thin
SDKs are provided for **Rust**, **Go** and **Python** under this folder.

Because plugins run out-of-process, a plugin that crashes or hangs can never take the host down, and
there is no shared-memory / ABI coupling between languages.

## Installing a plugin

Each plugin ships a `plugin.json` manifest next to its executable/script:

```json
{
  "name": "My Scanner",
  "command": ["python3", "main.py"],
  "description": "Flags responses missing security headers"
}
```

- `command` is the program and its arguments. It is run with the working directory set to the
  manifest's folder, so relative paths (like `main.py`) resolve.
- In RustSuite, open the **Plugins** tab → paste the path to `plugin.json` (or directly to an
  executable) → **Add** → toggle **Enabled**.

## Message framing

- Host → plugin and plugin → host messages are each a single line of UTF-8 JSON ending in `\n`.
- Every message has a `"type"` field (snake_case) that selects the variant.
- Unknown fields must be ignored; optional fields may be omitted.

## Host → plugin messages

| type | fields | meaning |
|------|--------|---------|
| `init` | `protocol` (int), `host` (string), `version` (string) | First message after launch. Reply with `ready`. |
| `traffic` | `seq` (int), `exchange` (Exchange) | An in-scope request/response pair to analyse (capability `passive`). |
| `action` | `seq` (int), `action` (string), `exchange` (Exchange) | User ran "Send to plugin" with your advertised action (capability `action`). Reply with `action_result` carrying the same `seq`. |
| `mutate` | `seq` (int), `exchange` (Exchange) | An outbound request offered for rewriting (capability `active`). Reply with `mutate_result`. |
| `collaborator` | `url` (string?) | The host's current out-of-band collaborator URL (the active Webhooker session), or omitted/null when there is none. Lets a plugin inject and poll the **same** OOB endpoint the Webhooker watches, so interactions show in both. Sent right after `ready` and whenever the session changes. |
| `ui_refresh` | — | Render your tab: reply with a `ui` message (capability `ui`). |
| `ui_event` | `component` (string), `value` (string) | A button press / field submit in your tab. |
| `cancel` | — | The user pressed **Stop**: abort any long-running work (a scan, a brute-force run) but keep running. Set a flag your worker loops check; you stay loaded and ready. Quick plugins can ignore it. |
| `shutdown` | — | Flush and exit. |

### Exchange object

```json
{
  "method": "GET",
  "url": "https://example.com/path?x=1",
  "host": "example.com",
  "status": 200,
  "request": "GET /path?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
  "response": "HTTP/1.1 200 OK\r\n...\r\n\r\n<body>"
}
```
`status` and `response` are omitted when there is no response.

## Plugin → host messages

| type | fields | effect |
|------|--------|--------|
| `ready` | `name`, `version`, `capabilities` ([string]), `actions` ([{`name`,`title`}]), `ui_title` (string?) | Handshake reply. `capabilities` ⊆ `passive`,`action`,`active`,`ui`. |
| `log` | `level` (string), `message` (string), `detail` (string?) | Appends a line to the plugin's log panel. If `detail` is set it becomes a collapsible block under the line — use it for the raw request/response you sent, or a file's contents, so the user can inspect exactly what the plugin did. |
| `issue` | `title`, `detail`, `severity` (`info`/`low`/`medium`/`high`/`critical`), `cwe` | Registers a finding in the **Issues** tab. |
| `resource` | `kind` (`secret`/`endpoint`/`path`/`subdomain`/`domain`/`email`/`cloud`/`ip`/`user`/`tech`), `value`, `detail` | Adds a recon item to the **Miner**. `ip` = IP address, `user` = username/account, `tech` = technology/software; unknown kinds fall back to `endpoint`. |
| `action_result` | `seq`, `message`, `repeater` ([{`title`,`url`,`request`}]) | Result of an `action`: shows `message` and opens any requests in the Repeater. |
| `mutate_result` | `seq`, `request` (string?), `drop` (bool) | Rewritten request, or `drop:true` to block it. |
| `ui` | `components` ([UiComponent]) | Declarative UI for your tab. |

### UiComponent

Each component has a `kind`: `heading`{`text`}, `label`{`text`}, `separator`, `button`{`id`,`text`},
`text_input`{`id`,`label`,`value`}. Button presses and text-input submits arrive back as `ui_event`
with the component's `id`.

## Capabilities

- **`passive`** — receive `traffic`, emit `issue`/`resource`/`log`. Safe, read-only. *(wired)*
- **`action`** — advertise named actions; receive `action`, emit `action_result`. *(wired)*
- **`ui`** — render a declarative tab via `ui`/`ui_refresh`/`ui_event`. *(wired)*
- **`active`** — receive `mutate`, rewrite/drop live requests. *(wired)* The host sends each
  outbound request (after match&replace) to every enabled active plugin **in order**; each reply may
  rewrite it (the next plugin sees the rewrite) or drop it. **You must reply to every `mutate`** with
  a `mutate_result` carrying the same `seq`; if a plugin stays silent the host waits a few seconds
  (per-plugin timeout) and then forwards the request unchanged, so a slow/stuck plugin can't block
  traffic. Active currently covers **requests** (not responses).

## Minimal lifecycle

1. Host sends `init`.
2. Plugin replies `ready` with its capabilities and actions.
3. Host streams `traffic`/`action`/`ui_*` as they happen; plugin replies/emits.
4. Host sends `shutdown` (or closes the pipe); plugin exits.
