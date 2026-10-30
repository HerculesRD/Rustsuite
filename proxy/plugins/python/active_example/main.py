#!/usr/bin/env python3
"""Active example: rewrites or drops live requests.

- Injects `X-RustSuite: 1` into every outbound request.
- Blocks any request whose path starts with /admin.

An active plugin MUST reply to every `mutate` (keep / rewrite / drop) or the host will time out
after a few seconds and forward the request unchanged.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from rustsuite_plugin import Plugin  # noqa: E402

plugin = Plugin("Header Injector (Python, active)", version="1.0.0", capabilities=["active"])


@plugin.on_mutate
def mutate(p, ex, seq):
    # Drop requests to the admin area.
    first_line = ex.request.split("\n", 1)[0]
    if " /admin" in first_line:
        p.mutate_result(seq, drop=True)
        return
    # Otherwise inject a header after the request line (idempotent).
    if "x-rustsuite:" in ex.request.lower():
        p.mutate_result(seq)  # already present → keep unchanged
        return
    head, sep, rest = ex.request.partition("\r\n")
    if not sep:
        head, sep, rest = ex.request.partition("\n")
        sep = "\n"
    rewritten = head + sep + "X-RustSuite: 1" + sep + rest
    p.mutate_result(seq, request=rewritten)


if __name__ == "__main__":
    plugin.run()
