// Package rustsuite is a thin Go SDK for RustSuite plugins. It implements the newline-delimited
// JSON protocol over stdin/stdout so your plugin only registers handlers.
package rustsuite

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
)

// Exchange is one HTTP request/response pair handed to the plugin.
type Exchange struct {
	Method   string `json:"method"`
	URL      string `json:"url"`
	Host     string `json:"host"`
	Status   *int   `json:"status"`
	Request  string `json:"request"`
	Response string `json:"response"`
}

// ResponseHeaders parses the response header block into a lowercase-keyed map.
func (e Exchange) ResponseHeaders() map[string]string { return headers(e.Response) }

// RequestHeaders parses the request header block into a lowercase-keyed map.
func (e Exchange) RequestHeaders() map[string]string { return headers(e.Request) }

func headers(raw string) map[string]string {
	out := map[string]string{}
	if raw == "" {
		return out
	}
	head := raw
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		head = raw[:i]
	} else if i := strings.Index(raw, "\n\n"); i >= 0 {
		head = raw[:i]
	}
	lines := strings.Split(head, "\n")
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if idx := strings.Index(line, ":"); idx >= 0 {
			out[strings.ToLower(strings.TrimSpace(line[:idx]))] = strings.TrimSpace(line[idx+1:])
		}
	}
	return out
}

// Action advertised for the "Send to plugin" menu.
type Action struct {
	Name  string `json:"name"`
	Title string `json:"title"`
}

// RepeaterRequest is a request a plugin can open in the Repeater from an action.
type RepeaterRequest struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Request string `json:"request"`
}

// UiComponent is one declarative widget in the plugin's tab.
type UiComponent map[string]any

func Heading(text string) UiComponent          { return UiComponent{"kind": "heading", "text": text} }
func Label(text string) UiComponent            { return UiComponent{"kind": "label", "text": text} }
func Separator() UiComponent                   { return UiComponent{"kind": "separator"} }
func Button(id, text string) UiComponent        { return UiComponent{"kind": "button", "id": id, "text": text} }
func TextInput(id, label, value string) UiComponent {
	return UiComponent{"kind": "text_input", "id": id, "label": label, "value": value}
}

// Plugin holds configuration and handlers.
type Plugin struct {
	Name         string
	Version      string
	Capabilities []string
	Actions      []Action
	UITitle      string

	OnTraffic func(p *Plugin, ex Exchange)
	OnAction  func(p *Plugin, action string, ex Exchange, seq int)
	OnMutate  func(p *Plugin, ex Exchange, seq int)
	OnUIRefresh func(p *Plugin) []UiComponent
	OnUIEvent func(p *Plugin, component, value string)

	out *bufio.Writer
}

func (p *Plugin) send(obj any) {
	data, _ := json.Marshal(obj)
	p.out.Write(data)
	p.out.WriteByte('\n')
	p.out.Flush()
}

func (p *Plugin) Log(message, level string) {
	p.send(map[string]any{"type": "log", "level": level, "message": message})
}
func (p *Plugin) Issue(title, detail, severity, cwe string) {
	p.send(map[string]any{"type": "issue", "title": title, "detail": detail, "severity": severity, "cwe": cwe})
}
func (p *Plugin) Resource(kind, value, detail string) {
	p.send(map[string]any{"type": "resource", "kind": kind, "value": value, "detail": detail})
}
func (p *Plugin) ActionResult(seq int, message string, repeater []RepeaterRequest) {
	p.send(map[string]any{"type": "action_result", "seq": seq, "message": message, "repeater": repeater})
}
func (p *Plugin) UI(components []UiComponent) {
	p.send(map[string]any{"type": "ui", "components": components})
}

// MutateResult replies to a mutate: keep (request=="" && !drop), rewrite (request=new raw) or drop.
func (p *Plugin) MutateResult(seq int, request string, drop bool) {
	msg := map[string]any{"type": "mutate_result", "seq": seq, "drop": drop}
	if request != "" {
		msg["request"] = request
	}
	p.send(msg)
}

// Run reads messages until the host closes the pipe or sends shutdown.
func (p *Plugin) Run() {
	if p.Version == "" {
		p.Version = "0.1.0"
	}
	p.out = bufio.NewWriter(os.Stdout)
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &msg) != nil {
			continue
		}
		var kind string
		json.Unmarshal(msg["type"], &kind)
		switch kind {
		case "init":
			p.send(map[string]any{
				"type": "ready", "name": p.Name, "version": p.Version,
				"capabilities": p.Capabilities, "actions": p.Actions, "ui_title": p.UITitle,
			})
		case "traffic":
			if p.OnTraffic != nil {
				var wrap struct{ Exchange Exchange `json:"exchange"` }
				json.Unmarshal([]byte(line), &wrap)
				p.OnTraffic(p, wrap.Exchange)
			}
		case "action":
			if p.OnAction != nil {
				var wrap struct {
					Action   string   `json:"action"`
					Seq      int      `json:"seq"`
					Exchange Exchange `json:"exchange"`
				}
				json.Unmarshal([]byte(line), &wrap)
				p.OnAction(p, wrap.Action, wrap.Exchange, wrap.Seq)
			}
		case "mutate":
			if p.OnMutate != nil {
				var wrap struct {
					Seq      int      `json:"seq"`
					Exchange Exchange `json:"exchange"`
				}
				json.Unmarshal([]byte(line), &wrap)
				p.OnMutate(p, wrap.Exchange, wrap.Seq)
			}
		case "ui_refresh":
			if p.OnUIRefresh != nil {
				p.UI(p.OnUIRefresh(p))
			}
		case "ui_event":
			if p.OnUIEvent != nil {
				var wrap struct{ Component, Value string }
				json.Unmarshal([]byte(line), &wrap)
				p.OnUIEvent(p, wrap.Component, wrap.Value)
			}
		case "shutdown":
			return
		}
	}
}
