#!/usr/bin/env python3
"""Example RustSuite plugin (Python): passive security-header scanner + action + UI tab.

Run it by adding this folder's plugin.json in the RustSuite Plugins tab. The SDK lives one level up;
we add it to the path so the example is self-contained.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from rustsuite_plugin import Plugin  # noqa: E402

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
]
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

plugin = Plugin(
    "Security Headers (Python)",
    version="1.0.0",
    capabilities=["passive", "action", "ui"],
    actions=[("duplicate", "Duplicate to Repeater")],
    ui_title="Security Headers",
)

_stats = {"scanned": 0, "flagged": 0}


@plugin.on_traffic
def scan(p, ex):
    _stats["scanned"] += 1
    headers = ex.response_headers()
    missing = [h for h in SECURITY_HEADERS if h not in headers]
    if missing:
        _stats["flagged"] += 1
        p.issue(
            title="Missing security headers: %s" % ", ".join(missing),
            detail="%s\nResponse is missing: %s" % (ex.url, ", ".join(missing)),
            severity="low",
            cwe="693",
        )
    for match in sorted(set(EMAIL.findall(ex.response_body())))[:20]:
        p.resource("email", match.lower(), detail="found by Python plugin")


@plugin.on_action
def duplicate(p, action, ex, seq):
    if action == "duplicate":
        p.action_result(seq, message="Opened a copy in the Repeater",
                        repeater=[{"title": "copy: %s" % ex.host, "url": ex.url, "request": ex.request}])
    else:
        p.action_result(seq, message="unknown action: %s" % action)


@plugin.on_ui_refresh
def render(p):
    return [
        Plugin.heading("Security Headers scanner"),
        Plugin.label("Scanned responses: %d" % _stats["scanned"]),
        Plugin.label("Flagged responses: %d" % _stats["flagged"]),
        Plugin.separator(),
        Plugin.button("reset", "Reset counters"),
    ]


@plugin.on_ui_event
def ui_event(p, component, value):
    if component == "reset":
        _stats["scanned"] = 0
        _stats["flagged"] = 0
        p.log("counters reset")


if __name__ == "__main__":
    plugin.run()
