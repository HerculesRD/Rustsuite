"""Thin Python SDK for RustSuite plugins.

Handles the newline-delimited JSON protocol on stdin/stdout so your plugin only writes handlers.

    from rustsuite_plugin import Plugin

    plugin = Plugin("My Scanner", capabilities=["passive"])

    @plugin.on_traffic
    def scan(p, ex):
        if "server" not in ex.response_headers():
            p.issue("Missing Server header", severity="info", detail=ex.url)

    plugin.run()
"""

import json
import sys


class Exchange:
    """One HTTP request/response pair handed to the plugin."""

    def __init__(self, data):
        self.method = data.get("method", "")
        self.url = data.get("url", "")
        self.host = data.get("host", "")
        self.status = data.get("status")
        self.request = data.get("request", "")
        self.response = data.get("response")

    def _headers(self, raw):
        headers = {}
        if not raw:
            return headers
        head = raw.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
        for line in head.splitlines()[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        return headers

    def request_headers(self):
        return self._headers(self.request)

    def response_headers(self):
        return self._headers(self.response)

    def response_body(self):
        if not self.response:
            return ""
        parts = self.response.split("\r\n\r\n", 1)
        if len(parts) == 2:
            return parts[1]
        parts = self.response.split("\n\n", 1)
        return parts[1] if len(parts) == 2 else ""


class Plugin:
    def __init__(self, name, version="0.1.0", capabilities=None, actions=None, ui_title=None):
        self.name = name
        self.version = version
        self.capabilities = list(capabilities or [])
        # actions: list of (name, title) tuples or {"name","title"} dicts
        self.actions = []
        for action in actions or []:
            if isinstance(action, dict):
                self.actions.append({"name": action["name"], "title": action.get("title", action["name"])})
            else:
                self.actions.append({"name": action[0], "title": action[1]})
        self.ui_title = ui_title
        self._on_traffic = None
        self._on_action = None
        self._on_ui_refresh = None
        self._on_ui_event = None
        self._on_mutate = None

    # ---- handler registration (usable as decorators) ----
    def on_traffic(self, fn):
        self._on_traffic = fn
        return fn

    def on_action(self, fn):
        self._on_action = fn
        return fn

    def on_ui_refresh(self, fn):
        self._on_ui_refresh = fn
        return fn

    def on_ui_event(self, fn):
        self._on_ui_event = fn
        return fn

    def on_mutate(self, fn):
        self._on_mutate = fn
        return fn

    # ---- emit helpers ----
    def _send(self, obj):
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

    def log(self, message, level="info"):
        self._send({"type": "log", "level": level, "message": str(message)})

    def issue(self, title, detail="", severity="info", cwe=""):
        self._send({"type": "issue", "title": title, "detail": detail, "severity": severity, "cwe": cwe})

    def resource(self, kind, value, detail=""):
        self._send({"type": "resource", "kind": kind, "value": value, "detail": detail})

    def action_result(self, seq, message="", repeater=None):
        self._send({"type": "action_result", "seq": seq, "message": message, "repeater": repeater or []})

    def ui(self, components):
        self._send({"type": "ui", "components": components})

    def mutate_result(self, seq, request=None, drop=False):
        """Reply to a `mutate`: keep (request=None), rewrite (request=new_raw) or drop (drop=True)."""
        self._send({"type": "mutate_result", "seq": seq, "request": request, "drop": drop})

    # ---- UI component builders ----
    @staticmethod
    def heading(text):
        return {"kind": "heading", "text": text}

    @staticmethod
    def label(text):
        return {"kind": "label", "text": text}

    @staticmethod
    def separator():
        return {"kind": "separator"}

    @staticmethod
    def button(cid, text):
        return {"kind": "button", "id": cid, "text": text}

    @staticmethod
    def text_input(cid, label, value=""):
        return {"kind": "text_input", "id": cid, "label": label, "value": value}

    # ---- main loop ----
    def _ready(self):
        self._send({
            "type": "ready",
            "name": self.name,
            "version": self.version,
            "capabilities": self.capabilities,
            "actions": self.actions,
            "ui_title": self.ui_title,
        })

    def run(self):
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError as error:
                self.log("bad message: %s" % error, level="error")
                continue
            kind = message.get("type")
            if kind == "init":
                self._ready()
            elif kind == "traffic" and self._on_traffic:
                self._on_traffic(self, Exchange(message.get("exchange", {})))
            elif kind == "action" and self._on_action:
                self._on_action(self, message.get("action", ""), Exchange(message.get("exchange", {})), message.get("seq", 0))
            elif kind == "mutate" and self._on_mutate:
                self._on_mutate(self, Exchange(message.get("exchange", {})), message.get("seq", 0))
            elif kind == "ui_refresh" and self._on_ui_refresh:
                self.ui(self._on_ui_refresh(self))
            elif kind == "ui_event" and self._on_ui_event:
                self._on_ui_event(self, message.get("component", ""), message.get("value", ""))
            elif kind == "shutdown":
                break
