# Developing RustSuite plugins

This guide shows how to build a RustSuite plugin in **Python**, **Go** or **Rust**. For the exact
message schema see [PROTOCOL.md](PROTOCOL.md); this is the practical "how to".

## 1. How plugins work

A plugin is a **normal program** that RustSuite launches and talks to over **newline-delimited
JSON** on stdin/stdout. One JSON object per line, each ending in `\n`:

```
host → plugin   {"type":"init", ...}         (sent once, at startup)
plugin → host   {"type":"ready", ...}         (your handshake reply)
host → plugin   {"type":"traffic", ...}       (a request/response to analyse)
plugin → host   {"type":"issue", ...}         (a finding you report)
...
host → plugin   {"type":"shutdown"}           (flush and exit)
```

Key consequences:

- **Any language works.** The official SDKs (this folder) cover Python, Go and Rust, but you can
  speak the protocol directly from anything that reads stdin and writes stdout.
- **Isolation.** A plugin that crashes or hangs never takes RustSuite down. For `active` rewriting
  there's a per-plugin timeout so a stuck plugin can't block live traffic.
- **stdout is the control channel.** Only write protocol JSON to stdout. Use **stderr** for your own
  debug prints — RustSuite shows stderr in the plugin's log panel.

## 2. The manifest

Every plugin ships a `plugin.json` next to its executable/script:

```json
{
  "name": "My Plugin",
  "command": ["python3", "main.py"],
  "description": "What it does"
}
```

- `command` = program + args. It runs with the working directory set to the manifest's folder.
- Examples: `["python3","main.py"]`, `["./plugin"]` (a compiled binary), `["node","index.js"]`.

## 3. Capabilities

Announce in `ready` what your plugin does. Only opt into what you use.

| Capability | You receive | You send | Use for |
|-----------|-------------|----------|---------|
| `passive` | `traffic` (every in-scope request/response) | `issue`, `resource`, `log` | scanners, recon, secret detection |
| `action`  | `action` (user clicked "Send to plugin") | `action_result` | on-demand tools, payload generators |
| `active`  | `mutate` (an outbound request) | `mutate_result` | live rewriting / blocking |
| `ui`      | `ui_refresh`, `ui_event` | `ui` | your own tab with controls |

You can combine them, e.g. `["passive","action","ui"]`.

## 4. Quickstart — Python

```python
# main.py — manifest: {"name":"My Scanner","command":["python3","main.py"]}
from rustsuite_plugin import Plugin   # copy rustsuite_plugin.py next to this file

plugin = Plugin("My Scanner", capabilities=["passive"])

@plugin.on_traffic
def scan(p, ex):
    # ex.method, ex.url, ex.host, ex.status, ex.request, ex.response
    # convenience: ex.response_headers(), ex.request_headers(), ex.response_body()
    if "x-frame-options" not in ex.response_headers():
        p.issue("Missing X-Frame-Options", detail=ex.url, severity="low", cwe="1021")
    if "set-cookie" in ex.response_headers():
        p.resource("endpoint", ex.url, "sets a cookie")

plugin.run()
```

Run `python3 main.py` needs nothing extra. See `python/example/` (passive + action + ui) and
`python/active_example/` (live request rewriting).

## 5. Quickstart — Go

```go
// manifest: {"name":"My Scanner","command":["./plugin"]}  →  go build -o plugin .
package main

import "rustsuite" // the SDK package in plugins/go/rustsuite

func main() {
    p := &rustsuite.Plugin{Name: "My Scanner", Capabilities: []string{"passive"}}
    p.OnTraffic = func(p *rustsuite.Plugin, ex rustsuite.Exchange) {
        if ex.ResponseHeaders()["x-frame-options"] == "" {
            p.Issue("Missing X-Frame-Options", ex.URL, "low", "1021")
        }
    }
    p.Run()
}
```

See `go/example/`. Build with `go build -o plugin .` (the manifest runs `./plugin`).

## 6. Quickstart — Rust

```rust
// manifest: {"name":"My Scanner","command":["./target/release/plugin"]}  →  cargo build --release
mod sdk; // copy plugins/rust/src/sdk.rs
use sdk::Plugin;

fn main() {
    let mut plugin = Plugin::new("My Scanner");
    plugin.capabilities = vec!["passive".into()];
    plugin.handlers.on_traffic = Some(Box::new(|emitter, ex| {
        if !ex.response_headers().iter().any(|(k, _)| k == "x-frame-options") {
            emitter.issue("Missing X-Frame-Options", &ex.url, "low", "1021");
        }
    }));
    plugin.run();
}
```

See `rust/` for a full crate (AWS-key scanner).

## 7. Actions ("Send to plugin")

Advertise actions in `ready`; they appear under right-click → **Send to plugin…** on any request.

```python
plugin = Plugin("Tools", capabilities=["action"],
                actions=[("replay", "Replay in Repeater")])

@plugin.on_action
def act(p, action, ex, seq):
    if action == "replay":
        p.action_result(seq, message="Opened a copy",
                        repeater=[{"title": ex.host, "url": ex.url, "request": ex.request}])
```

- `repeater` requests open as new Repeater tabs.
- Always reply with `action_result` carrying the same `seq`.

## 8. Active rewriting (live requests)

With `active`, the host sends each outbound request (after match&replace) as a `mutate`. Reply with
`mutate_result`:

- **keep** → `request=None, drop=false`
- **rewrite** → `request="<new raw request>"`
- **drop** → `drop=true` (host returns 403 to the client)

```python
plugin = Plugin("Injector", capabilities=["active"])

@plugin.on_mutate
def mutate(p, ex, seq):
    if " /admin" in ex.request.split("\n", 1)[0]:
        p.mutate_result(seq, drop=True)          # block
        return
    head, sep, rest = ex.request.partition("\r\n")
    p.mutate_result(seq, request=head + sep + "X-RustSuite: 1" + sep + rest)   # rewrite
```

Rules that matter:

- **Always reply.** Silence = the host waits a few seconds then forwards unchanged.
- **Be fast.** `mutate` is in the live request path. Do not do slow network calls here.
- **Chaining.** Multiple active plugins run in order; each sees the previous one's rewrite. Any one
  can drop.
- A rewritten request must be a valid raw HTTP request (start line + headers + blank line + body).

## 9. Your own UI tab

With `ui`, set `ui_title` in `ready`, answer `ui_refresh` with a list of components, and handle the
`ui_event` that a button/field produces.

```python
plugin = Plugin("Dash", capabilities=["ui"], ui_title="Dash")
state = {"n": 0}

@plugin.on_ui_refresh
def render(p):
    return [Plugin.heading("Dashboard"),
            Plugin.label("count = %d" % state["n"]),
            Plugin.button("inc", "Increment")]

@plugin.on_ui_event
def event(p, component, value):
    if component == "inc":
        state["n"] += 1   # the host re-renders after each event
```

Components: `heading`, `label`, `separator`, `button{id,text}`, `text_input{id,label,value}`.

## 10. Install, enable, persist

1. Build your plugin if needed (Go/Rust).
2. RustSuite → **Plugins** tab → paste the path to `plugin.json` → **Add**.
3. Select it, toggle **Enabled** (this launches the process). Status, capabilities, your UI and the
   log appear on the right. **Restart** relaunches; **Remove** unloads it.
4. Enabled plugins are saved in the project file and relaunched when you reopen it.

## 11. Debugging

- Print to **stderr** — it shows up verbatim in the plugin's log panel.
- The host logs the handshake, exits and malformed messages there too.
- A JSON parse error on a line is reported back as a log line (the line is skipped, not fatal).
- If `ready` never arrives, the plugin stays "starting" — check that your first output after `init`
  is exactly one `ready` JSON line and that nothing else writes to stdout.

## 12. Good practice

- Treat all traffic as untrusted data. You are analysing a target's responses — don't `eval` them.
- Keep `on_traffic` cheap; it runs for every in-scope exchange (the host already throttles delivery,
  but your own work adds up).
- Make handlers idempotent where possible (e.g. don't inject a header that's already present).
- Version your plugin via the `version` field so your logs are traceable.
