# RustSuite plugins

RustSuite plugins are **separate processes** that talk to the host over newline-delimited JSON on
stdin/stdout. Any language works; thin SDKs are provided for **Rust**, **Go** and **Python**.

- **[GUIDE.md](GUIDE.md)** — the practical developer guide (quickstarts, capabilities, examples).
- **[PROTOCOL.md](PROTOCOL.md)** — the full message spec (what a plugin receives and may send).
- **python/** — `rustsuite_plugin.py` SDK + `example/` (security-header scanner).
- **go/** — `rustsuite/` SDK package + `example/` (server-disclosure scanner).
- **rust/** — `src/sdk.rs` SDK + example (AWS-key scanner).

## What a plugin can do

| Capability | What it enables | Status |
|------------|-----------------|--------|
| `passive`  | Receive every in-scope request/response pair; report **Issues** and **Miner** resources. | ✅ wired |
| `action`   | Advertise named actions shown under right-click → **Send to plugin…**; return results / open Repeater tabs. | ✅ wired |
| `ui`       | Render a small declarative tab (headings, labels, buttons, inputs) inside the Plugins tab. | ✅ wired |
| `active`   | Rewrite or drop live requests in the proxy path (chained, with a per-plugin timeout). | ✅ wired |

## Installing

1. Build the example (Go/Rust) or use the Python one as-is.
2. In RustSuite open the **Plugins** tab.
3. Paste the path to the plugin's `plugin.json` (or directly to an executable) and click **Add**.
4. Select it and toggle **Enabled**. Logs, status and the plugin's own UI appear on the right.

Enabled plugins are remembered in the project file and relaunched when you reopen it.

## Writing one in 10 lines (Python)

```python
from rustsuite_plugin import Plugin
plugin = Plugin("My Scanner", capabilities=["passive"])

@plugin.on_traffic
def scan(p, ex):
    if "x-frame-options" not in ex.response_headers():
        p.issue("Missing X-Frame-Options", detail=ex.url, severity="low")

plugin.run()
```

Manifest (`plugin.json`):
```json
{ "name": "My Scanner", "command": ["python3", "main.py"] }
```
