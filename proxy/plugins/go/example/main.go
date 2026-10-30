// Example RustSuite plugin in Go: a passive scanner that flags server-version disclosure and
// surfaces the Server header as a resource, plus a "Send to plugin" action.
//
// Build:  go build -o plugin .
// Then add plugins/go/example/plugin.json in the RustSuite Plugins tab.
package main

import (
	"fmt"
	"strings"

	"rustsuite"
)

func main() {
	scanned := 0
	p := &rustsuite.Plugin{
		Name:         "Server Disclosure (Go)",
		Version:      "1.0.0",
		Capabilities: []string{"passive", "action", "ui"},
		Actions:      []rustsuite.Action{{Name: "headers", Title: "Dump response headers to log"}},
		UITitle:      "Server Disclosure",
	}

	p.OnTraffic = func(p *rustsuite.Plugin, ex rustsuite.Exchange) {
		scanned++
		server := ex.ResponseHeaders()["server"]
		if server == "" {
			return
		}
		p.Resource("endpoint", ex.URL, "server: "+server)
		// A version number in the Server header is an information-disclosure finding.
		if strings.ContainsAny(server, "0123456789") {
			p.Issue(
				"Server version disclosed: "+server,
				ex.URL+"\nServer header: "+server,
				"info", "200",
			)
		}
	}

	p.OnAction = func(p *rustsuite.Plugin, action string, ex rustsuite.Exchange, seq int) {
		var b strings.Builder
		for name, value := range ex.ResponseHeaders() {
			fmt.Fprintf(&b, "%s: %s\n", name, value)
		}
		p.ActionResult(seq, "Response headers:\n"+b.String(), nil)
	}

	p.OnUIRefresh = func(p *rustsuite.Plugin) []rustsuite.UiComponent {
		return []rustsuite.UiComponent{
			rustsuite.Heading("Server disclosure scanner"),
			rustsuite.Label(fmt.Sprintf("Scanned %d responses", scanned)),
		}
	}

	p.Run()
}
