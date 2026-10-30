//! Thin Rust SDK for RustSuite plugins: the protocol types plus a `run` loop that dispatches to
//! your handlers. Drop this file into your plugin crate (or copy it into a shared lib).
#![allow(dead_code)] // full SDK surface; a given plugin only uses part of it

use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Exchange {
	pub method: String,
	pub url: String,
	pub host: String,
	pub status: Option<u16>,
	pub request: String,
	#[serde(default)]
	pub response: Option<String>,
}

impl Exchange {
	/// Response headers parsed into lowercase (name, value) pairs.
	pub fn response_headers(&self) -> Vec<(String, String)> {
		headers(self.response.as_deref().unwrap_or(""))
	}
	pub fn request_headers(&self) -> Vec<(String, String)> { headers(&self.request) }
	pub fn response_body(&self) -> String {
		let raw = self.response.as_deref().unwrap_or("");
		raw.split_once("\r\n\r\n").or_else(|| raw.split_once("\n\n")).map(|(_, body)| body.to_owned()).unwrap_or_default()
	}
}

fn headers(raw: &str) -> Vec<(String, String)> {
	let head = raw.split_once("\r\n\r\n").or_else(|| raw.split_once("\n\n")).map(|(h, _)| h).unwrap_or(raw);
	head.lines().skip(1).filter_map(|line| {
		line.split_once(':').map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
	}).collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionDef { pub name: String, pub title: String }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepeaterRequest { pub title: String, pub url: String, pub request: String }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UiComponent {
	Heading { text: String },
	Label { text: String },
	Button { id: String, text: String },
	TextInput { id: String, label: String, value: String },
	Separator,
}

/// Handlers your plugin implements. All are optional.
#[derive(Default)]
pub struct Handlers {
	pub on_traffic: Option<Box<dyn FnMut(&Emitter, &Exchange)>>,
	pub on_action: Option<Box<dyn FnMut(&Emitter, &str, &Exchange, u64)>>,
	pub on_mutate: Option<Box<dyn FnMut(&Emitter, &Exchange, u64)>>,
	pub on_ui_refresh: Option<Box<dyn FnMut(&Emitter) -> Vec<UiComponent>>>,
	pub on_ui_event: Option<Box<dyn FnMut(&Emitter, &str, &str)>>,
}

/// Writes protocol messages back to the host (stdout).
pub struct Emitter;

impl Emitter {
	fn send(&self, value: serde_json::Value) {
		let mut stdout = std::io::stdout().lock();
		let _ = writeln!(stdout, "{value}");
		let _ = stdout.flush();
	}
	pub fn log(&self, level: &str, message: &str) {
		self.send(serde_json::json!({"type":"log","level":level,"message":message}));
	}
	pub fn issue(&self, title: &str, detail: &str, severity: &str, cwe: &str) {
		self.send(serde_json::json!({"type":"issue","title":title,"detail":detail,"severity":severity,"cwe":cwe}));
	}
	pub fn resource(&self, kind: &str, value: &str, detail: &str) {
		self.send(serde_json::json!({"type":"resource","kind":kind,"value":value,"detail":detail}));
	}
	pub fn action_result(&self, seq: u64, message: &str, repeater: &[RepeaterRequest]) {
		self.send(serde_json::json!({"type":"action_result","seq":seq,"message":message,"repeater":repeater}));
	}
	pub fn ui(&self, components: &[UiComponent]) {
		self.send(serde_json::json!({"type":"ui","components":components}));
	}
	/// Reply to a `mutate`: keep (`request=None, drop=false`), rewrite (`request=Some(raw)`) or drop.
	pub fn mutate_result(&self, seq: u64, request: Option<&str>, drop: bool) {
		self.send(serde_json::json!({"type":"mutate_result","seq":seq,"request":request,"drop":drop}));
	}
}

pub struct Plugin {
	pub name: String,
	pub version: String,
	pub capabilities: Vec<String>,
	pub actions: Vec<ActionDef>,
	pub ui_title: Option<String>,
	pub handlers: Handlers,
}

impl Plugin {
	pub fn new(name: &str) -> Self {
		Plugin { name: name.to_owned(), version: "0.1.0".to_owned(), capabilities: Vec::new(), actions: Vec::new(), ui_title: None, handlers: Handlers::default() }
	}

	/// Reads host messages until shutdown / EOF, dispatching to the handlers.
	pub fn run(mut self) {
		let emitter = Emitter;
		let stdin = std::io::stdin();
		for line in stdin.lock().lines().map_while(Result::ok) {
			let line = line.trim();
			if line.is_empty() { continue; }
			let Ok(message) = serde_json::from_str::<serde_json::Value>(line) else { continue; };
			match message.get("type").and_then(|t| t.as_str()) {
				Some("init") => {
					emitter.send(serde_json::json!({
						"type":"ready","name":self.name,"version":self.version,
						"capabilities":self.capabilities,"actions":self.actions,"ui_title":self.ui_title,
					}));
				}
				Some("traffic") => {
					if let Some(handler) = self.handlers.on_traffic.as_mut() {
						if let Ok(exchange) = serde_json::from_value::<Exchange>(message["exchange"].clone()) {
							handler(&emitter, &exchange);
						}
					}
				}
				Some("action") => {
					if let Some(handler) = self.handlers.on_action.as_mut() {
						let action = message.get("action").and_then(|a| a.as_str()).unwrap_or("").to_owned();
						let seq = message.get("seq").and_then(|s| s.as_u64()).unwrap_or(0);
						if let Ok(exchange) = serde_json::from_value::<Exchange>(message["exchange"].clone()) {
							handler(&emitter, &action, &exchange, seq);
						}
					}
				}
				Some("mutate") => {
					if let Some(handler) = self.handlers.on_mutate.as_mut() {
						let seq = message.get("seq").and_then(|s| s.as_u64()).unwrap_or(0);
						if let Ok(exchange) = serde_json::from_value::<Exchange>(message["exchange"].clone()) {
							handler(&emitter, &exchange, seq);
						}
					}
				}
				Some("ui_refresh") => {
					if let Some(handler) = self.handlers.on_ui_refresh.as_mut() {
						let components = handler(&emitter);
						emitter.ui(&components);
					}
				}
				Some("ui_event") => {
					if let Some(handler) = self.handlers.on_ui_event.as_mut() {
						let component = message.get("component").and_then(|c| c.as_str()).unwrap_or("");
						let value = message.get("value").and_then(|v| v.as_str()).unwrap_or("");
						handler(&emitter, component, value);
					}
				}
				Some("shutdown") => break,
				_ => {}
			}
		}
	}
}
