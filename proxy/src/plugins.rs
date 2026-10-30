//! Language-agnostic plugin runtime for RustSuite.
//!
//! Plugins are **separate processes** that talk to the host over **newline-delimited JSON** on
//! stdin/stdout (a tiny JSON-RPC-style protocol, like the Language Server Protocol). Any language
//! that can read stdin and write stdout can be a plugin — the official SDKs cover Rust, Go and
//! Python. Running out-of-process means a crashing or hanging plugin can never take the host down,
//! and there is no FFI/ABI coupling.
//!
//! Message flow:
//!   host → plugin: `HostMessage` (init, traffic, action, mutate, ui_event, shutdown)
//!   plugin → host: `PluginMessage` (ready, log, issue, resource, action_result, mutate_result, ui)
//!
//! Each message is one line of JSON terminated by `\n`. The `type` field tags the variant.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Protocol version the host speaks. Plugins receive this in `init` and may refuse to run.
pub const PROTOCOL_VERSION: u32 = 1;

/// A capability a plugin opts into (also announced back in `ready`). ACTIVE/UI are part of the
/// documented protocol surface used by the SDKs even where the host wiring is still in progress.
#[allow(dead_code)]
pub mod capability {
	pub const PASSIVE: &str = "passive";
	pub const ACTION: &str = "action";
	pub const ACTIVE: &str = "active";
	pub const UI: &str = "ui";
}

/// One HTTP exchange handed to a plugin. Raw text is provided verbatim; the parsed convenience
/// fields save every plugin from re-implementing an HTTP parser.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpExchange {
	pub method: String,
	pub url: String,
	pub host: String,
	pub status: Option<u16>,
	pub request: String,
	pub response: Option<String>,
}

/// Messages the host sends to a plugin.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostMessage {
	/// First message after spawn. The plugin replies with `ready`.
	Init { protocol: u32, host: String, version: String },
	/// A passive, in-scope request/response pair for analysis.
	Traffic { seq: u64, exchange: HttpExchange },
	/// A user-triggered "Send to plugin" action on a request.
	Action { seq: u64, action: String, exchange: HttpExchange },
	/// An outbound request offered for active rewriting; the plugin replies with `mutate_result`.
	Mutate { seq: u64, exchange: HttpExchange },
	/// The host's current out-of-band collaborator URL (the Webhooker session), or `None` when
	/// there is no active session. Lets a plugin share the host's OOB endpoint so interactions show
	/// in both the Webhooker and the plugin.
	Collaborator { url: Option<String> },
	/// A UI interaction (button pressed / field submitted) from the plugin's own tab.
	UiEvent { component: String, value: String },
	/// Ask the plugin to render (or re-render) its UI; it replies with `ui`.
	UiRefresh,
	/// Ask the plugin to abort whatever long-running work it is doing (a scan, a brute-force run),
	/// without exiting. The plugin stays alive and ready; it is up to the plugin to honour this.
	Cancel,
	/// Graceful stop request. The plugin should flush and exit.
	Shutdown,
}

/// A declarative UI component a plugin can render in its own tab (the plugin is not egui/Rust, so
/// the UI is described as data and rendered host-side).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UiComponent {
	Heading { text: String },
	Label { text: String },
	Button { id: String, text: String },
	TextInput { id: String, label: String, value: String },
	Separator,
}

/// An action a plugin advertises for the right-click "Send to plugin" menu.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionDef {
	pub name: String,
	pub title: String,
}

/// A repeater request a plugin can hand back from an action.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepeaterRequest {
	pub title: String,
	pub url: String,
	pub request: String,
}

/// Messages a plugin sends to the host.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PluginMessage {
	/// Handshake reply: identity, opted-in capabilities, advertised actions, optional UI tab title.
	Ready {
		name: String,
		version: String,
		#[serde(default)]
		capabilities: Vec<String>,
		#[serde(default)]
		actions: Vec<ActionDef>,
		#[serde(default)]
		ui_title: Option<String>,
	},
	/// Free-form log line surfaced in the plugin's panel. Level is informational. An optional
	/// `detail` (e.g. the raw request/response the plugin sent, or a file's contents) is shown in a
	/// collapsible block under the line.
	Log {
		#[serde(default = "default_level")]
		level: String,
		message: String,
		#[serde(default)]
		detail: Option<String>,
	},
	/// A finding to register in the Issues tab.
	Issue {
		title: String,
		#[serde(default)]
		detail: String,
		#[serde(default)]
		severity: String,
		#[serde(default)]
		cwe: String,
	},
	/// A recon item to surface in the Miner.
	Resource {
		kind: String,
		value: String,
		#[serde(default)]
		detail: String,
	},
	/// Result of an `action`: a message to show plus optional requests to open in the Repeater.
	ActionResult {
		seq: u64,
		#[serde(default)]
		message: String,
		#[serde(default)]
		repeater: Vec<RepeaterRequest>,
	},
	/// Result of a `mutate`: an optionally-rewritten request, or a drop instruction.
	MutateResult {
		seq: u64,
		#[serde(default)]
		request: Option<String>,
		#[serde(default)]
		drop: bool,
	},
	/// The plugin's declarative UI for its tab.
	Ui { components: Vec<UiComponent> },
}

fn default_level() -> String { "info".to_owned() }

/// The outcome of asking the active plugins to rewrite a request.
pub enum MutateOutcome {
	/// Forward the request unchanged.
	Keep,
	/// Forward this rewritten raw request instead.
	Replace(String),
	/// Block the request (the host returns a 403 to the client).
	Drop,
}

/// Shared, thread-safe bridge the proxy worker uses to run requests past `active` plugins and get a
/// decision back within a timeout. It lives behind an `Arc` shared between the plugin manager (which
/// registers plugin stdin writers and routes `mutate_result` replies) and the proxy worker thread.
#[derive(Default)]
pub struct ActiveBridge {
	inner: Mutex<BridgeInner>,
	seq: AtomicU64,
	/// Where to report rewrites/drops so they land in the plugin's activity log.
	activity: Mutex<Option<Sender<PluginInbound>>>,
}

#[derive(Default)]
struct BridgeInner {
	/// Ordered writers of enabled active plugins (requests are chained through them in order).
	senders: Vec<(u64, Sender<String>)>,
	/// Which registered plugins actually opted into `active` (known only after their `ready`).
	active: Vec<u64>,
	/// In-flight mutate requests awaiting a reply, keyed by seq.
	pending: HashMap<u64, Sender<PluginDecision>>,
}

enum PluginDecision { Keep, Replace(String), Drop }

impl ActiveBridge {
	pub fn new() -> Self { Self::default() }

	/// Wires the channel on which rewrite/drop activity is reported (called by the manager).
	fn set_activity_sink(&self, sender: Sender<PluginInbound>) {
		*self.activity.lock().expect("bridge activity") = Some(sender);
	}

	fn report(&self, id: u64, kind: ActivityKind, text: String, detail: Option<String>) {
		if let Some(sender) = self.activity.lock().expect("bridge activity").as_ref() {
			let _ = sender.send(PluginInbound::Activity { id, kind, text, detail });
		}
	}

	fn register(&self, id: u64, sender: Sender<String>) {
		let mut inner = self.inner.lock().expect("bridge");
		inner.senders.retain(|(existing, _)| *existing != id);
		inner.senders.push((id, sender));
	}

	fn unregister(&self, id: u64) {
		let mut inner = self.inner.lock().expect("bridge");
		inner.senders.retain(|(existing, _)| *existing != id);
		inner.active.retain(|existing| *existing != id);
	}

	fn set_active(&self, id: u64, active: bool) {
		let mut inner = self.inner.lock().expect("bridge");
		inner.active.retain(|existing| *existing != id);
		if active { inner.active.push(id); }
	}

	/// True when at least one active plugin is ready to rewrite requests.
	pub fn any_active(&self) -> bool {
		let inner = self.inner.lock().expect("bridge");
		inner.senders.iter().any(|(id, _)| inner.active.contains(id))
	}

	/// Routes a `mutate_result` reply (called by the plugin's reader thread).
	fn deliver(&self, seq: u64, decision: PluginDecision) {
		let reply = { self.inner.lock().expect("bridge").pending.remove(&seq) };
		if let Some(reply) = reply { let _ = reply.send(decision); }
	}

	/// Runs `exchange.request` through every active plugin in turn (blocking, with a per-plugin
	/// timeout). Each plugin may rewrite it or drop it; rewrites chain. Safe to call from a blocking
	/// task — it never holds the lock while waiting.
	pub fn mutate(&self, mut exchange: HttpExchange, timeout: Duration) -> MutateOutcome {
		let targets: Vec<(u64, Sender<String>)> = {
			let inner = self.inner.lock().expect("bridge");
			inner.senders.iter().filter(|(id, _)| inner.active.contains(id)).cloned().collect()
		};
		let label = format!("{} {}", exchange.method, exchange.url);
		let mut changed = false;
		for (plugin_id, sender) in targets {
			let seq = self.seq.fetch_add(1, Ordering::Relaxed);
			let before = exchange.request.clone();
			let (reply_tx, reply_rx) = mpsc::channel();
			self.inner.lock().expect("bridge").pending.insert(seq, reply_tx);
			let message = HostMessage::Mutate { seq, exchange: exchange.clone() };
			let Ok(line) = serde_json::to_string(&message) else { self.inner.lock().expect("bridge").pending.remove(&seq); continue; };
			if sender.send(line).is_err() { self.inner.lock().expect("bridge").pending.remove(&seq); continue; }
			match reply_rx.recv_timeout(timeout) {
				Ok(PluginDecision::Drop) => {
					self.report(plugin_id, ActivityKind::Drop, format!("dropped {label}"), Some(format!("Dropped request:\n\n{before}")));
					return MutateOutcome::Drop;
				}
				Ok(PluginDecision::Replace(request)) => {
					let detail = format!("{}\n\n--- original ---\n{before}\n\n--- rewritten ---\n{request}", header_changes(&before, &request));
					exchange.request = request;
					changed = true;
					self.report(plugin_id, ActivityKind::Rewrite, format!("rewrote {label}"), Some(detail));
				}
				Ok(PluginDecision::Keep) => {}
				Err(_) => { self.inner.lock().expect("bridge").pending.remove(&seq); }
			}
		}
		if changed { MutateOutcome::Replace(exchange.request) } else { MutateOutcome::Keep }
	}
}

/// A plugin manifest (`plugin.json`): what to run and under what name.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginManifest {
	pub name: String,
	/// Program + args, e.g. `["python3", "main.py"]` or `["./plugin"]`. Run with cwd = manifest dir.
	pub command: Vec<String>,
	#[serde(default)]
	pub description: String,
}

/// The lifecycle state of a plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginStatus {
	Stopped,
	Starting,
	Running,
	Error(String),
}

/// Category of a plugin activity entry, so the log can be coloured and filtered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivityKind {
	Info,      // lifecycle: started / stopped / ready
	Log,       // free-form log lines (and stderr) from the plugin
	Issue,     // a finding the plugin reported
	Resource,  // a recon item the plugin surfaced in the Miner
	Rewrite,   // an active rewrite of a live request
	Drop,      // an active drop of a live request
	Action,    // result of a "Send to plugin" action
	Error,     // an error (bad message, spawn failure, …)
}

impl ActivityKind {
	pub fn label(self) -> &'static str {
		match self {
			ActivityKind::Info => "info",
			ActivityKind::Log => "log",
			ActivityKind::Issue => "issue",
			ActivityKind::Resource => "resource",
			ActivityKind::Rewrite => "rewrite",
			ActivityKind::Drop => "drop",
			ActivityKind::Action => "action",
			ActivityKind::Error => "error",
		}
	}
	/// Whether this entry is a modification of live traffic.
	pub fn is_modification(self) -> bool { matches!(self, ActivityKind::Rewrite | ActivityKind::Drop) }
	/// Whether this entry is a detection/finding.
	pub fn is_detection(self) -> bool { matches!(self, ActivityKind::Issue | ActivityKind::Resource) }
}

/// One timestamped entry in a plugin's activity log. `detail` holds the full, expandable text
/// (e.g. the original vs. rewritten request, or an issue's full description).
#[derive(Clone)]
pub struct PluginActivity {
	pub time_ms: i64,
	pub kind: ActivityKind,
	pub text: String,
	pub detail: Option<String>,
}

fn now_ms() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Summarises which headers an active plugin added/changed/removed between two raw requests.
fn header_changes(before: &str, after: &str) -> String {
	fn headers(raw: &str) -> Vec<(String, String)> {
		let head = raw.split_once("\r\n\r\n").or_else(|| raw.split_once("\n\n")).map(|(h, _)| h).unwrap_or(raw);
		head.lines().skip(1).filter_map(|line| line.split_once(':').map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))).collect()
	}
	let (a, b) = (headers(before), headers(after));
	let mut notes = Vec::new();
	for (name, value) in &b {
		match a.iter().find(|(n, _)| n == name) {
			None => notes.push(format!("+ {name}: {value}")),
			Some((_, old)) if old != value => notes.push(format!("~ {name}: {old} -> {value}")),
			_ => {}
		}
	}
	for (name, _) in &a {
		if !b.iter().any(|(n, _)| n == name) { notes.push(format!("- {name}")); }
	}
	if notes.is_empty() { "Body or request line changed.".to_owned() } else { format!("Header changes:\n{}", notes.join("\n")) }
}

/// A message received from a plugin, tagged with its originating plugin id.
pub enum PluginInbound {
	Message { id: u64, message: PluginMessage },
	/// A host-observed activity (e.g. an active rewrite/drop seen by the bridge) to record on a plugin.
	Activity { id: u64, kind: ActivityKind, text: String, detail: Option<String> },
	Disconnected { id: u64 },
}

/// A loaded plugin and (when enabled) its running process.
pub struct PluginHandle {
	pub id: u64,
	pub name: String,
	pub manifest: PluginManifest,
	pub dir: PathBuf,
	pub source_path: PathBuf,
	pub enabled: bool,
	pub status: PluginStatus,
	pub capabilities: Vec<String>,
	pub actions: Vec<ActionDef>,
	pub ui_title: Option<String>,
	pub ui: Vec<UiComponent>,
	pub activity: Vec<PluginActivity>,
	writer: Option<Sender<String>>,
	child: Option<Child>,
}

impl PluginHandle {
	pub fn has_capability(&self, capability: &str) -> bool {
		self.capabilities.iter().any(|c| c == capability)
	}
	/// Records one activity entry (capped so a long-running plugin stays bounded in memory).
	pub fn push_activity(&mut self, kind: ActivityKind, text: impl Into<String>) {
		self.push_activity_detail(kind, text, None);
	}

	/// Records one activity entry with an optional expandable detail body.
	pub fn push_activity_detail(&mut self, kind: ActivityKind, text: impl Into<String>, detail: Option<String>) {
		self.activity.push(PluginActivity { time_ms: now_ms(), kind, text: text.into(), detail });
		const MAX: usize = 4000;
		if self.activity.len() > MAX { let overflow = self.activity.len() - MAX; self.activity.drain(0..overflow); }
	}
	/// True while the plugin process is alive (host-side view).
	pub fn is_running(&self) -> bool { self.child.is_some() }
	/// Marks the plugin stopped after its process exited on its own.
	pub fn mark_stopped(&mut self) {
		self.child = None;
		self.writer = None;
		self.enabled = false;
		self.status = PluginStatus::Stopped;
	}
}

/// Owns all loaded plugins and the shared inbound channel their reader threads push into.
pub struct PluginManager {
	pub plugins: Vec<PluginHandle>,
	next_id: u64,
	seq: u64,
	inbound_tx: Sender<PluginInbound>,
	pub inbound_rx: Receiver<PluginInbound>,
	host_version: String,
	bridge: Arc<ActiveBridge>,
}

/// Reads a manifest from a path that is either a `plugin.json` file or (as a convenience) a bare
/// executable/script, in which case a one-command manifest is synthesised.
pub fn load_manifest(path: &Path) -> Result<(PluginManifest, PathBuf), String> {
	if path.is_dir() {
		return load_manifest(&path.join("plugin.json"));
	}
	let dir = path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
	let is_json = path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
	if is_json {
		let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
		let manifest: PluginManifest = serde_json::from_str(&text).map_err(|e| format!("parse manifest: {e}"))?;
		if manifest.command.is_empty() { return Err("manifest 'command' is empty".to_owned()); }
		Ok((manifest, dir))
	} else {
		let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("plugin").to_owned();
		let command = vec![path.to_string_lossy().into_owned()];
		Ok((PluginManifest { name, command, description: String::new() }, dir))
	}
}

impl PluginManager {
	pub fn new(host_version: impl Into<String>, bridge: Arc<ActiveBridge>) -> Self {
		let (inbound_tx, inbound_rx) = mpsc::channel();
		bridge.set_activity_sink(inbound_tx.clone());
		PluginManager { plugins: Vec::new(), next_id: 1, seq: 1, inbound_tx, inbound_rx, host_version: host_version.into(), bridge }
	}

	/// Marks whether a plugin participates in active request rewriting (called when its `ready`
	/// announces the `active` capability).
	pub fn set_active(&self, id: u64, active: bool) { self.bridge.set_active(id, active); }

	fn next_seq(&mut self) -> u64 { let s = self.seq; self.seq += 1; s }

	/// Loads a plugin from a manifest/executable path (does not start it).
	pub fn add(&mut self, path: &Path) -> Result<u64, String> {
		let (manifest, dir) = load_manifest(path)?;
		let id = self.next_id;
		self.next_id += 1;
		self.plugins.push(PluginHandle {
			id,
			name: manifest.name.clone(),
			manifest,
			dir,
			source_path: path.to_path_buf(),
			enabled: false,
			status: PluginStatus::Stopped,
			capabilities: Vec::new(),
			actions: Vec::new(),
			ui_title: None,
			ui: Vec::new(),
			activity: Vec::new(),
			writer: None,
			child: None,
		});
		Ok(id)
	}

	pub fn get_mut(&mut self, id: u64) -> Option<&mut PluginHandle> {
		self.plugins.iter_mut().find(|p| p.id == id)
	}

	/// Stops (if running) and removes a plugin.
	pub fn remove(&mut self, id: u64) {
		self.disable(id);
		self.plugins.retain(|p| p.id != id);
	}

	/// Spawns the plugin process, wires reader/writer threads and sends the `init` handshake.
	pub fn enable(&mut self, id: u64) {
		let inbound = self.inbound_tx.clone();
		let host_version = self.host_version.clone();
		let bridge = self.bridge.clone();
		let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) else { return; };
		if plugin.child.is_some() { return; }
		let program = &plugin.manifest.command[0];
		let args = &plugin.manifest.command[1..];
		let mut command = Command::new(program);
		command.args(args).current_dir(&plugin.dir)
			.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
		let mut child = match command.spawn() {
			Ok(child) => child,
			Err(error) => {
				plugin.status = PluginStatus::Error(format!("spawn failed: {error}"));
				plugin.push_activity(ActivityKind::Error, format!("spawn failed: {error}"));
				return;
			}
		};
		let stdout = child.stdout.take().expect("piped stdout");
		let stderr = child.stderr.take();
		let stdin = child.stdin.take().expect("piped stdin");

		// Reader thread: each stdout line is a PluginMessage. `mutate_result` replies are routed
		// straight to the active bridge (the proxy worker is blocked waiting on them); everything
		// else goes to the UI inbound queue.
		{
			let inbound = inbound.clone();
			let bridge = bridge.clone();
			thread::spawn(move || {
				let reader = BufReader::new(stdout);
				for line in reader.lines() {
					let Ok(line) = line else { break; };
					if line.trim().is_empty() { continue; }
					match serde_json::from_str::<PluginMessage>(&line) {
						Ok(PluginMessage::MutateResult { seq, request, drop }) => {
							let decision = if drop { PluginDecision::Drop } else if let Some(request) = request { PluginDecision::Replace(request) } else { PluginDecision::Keep };
							bridge.deliver(seq, decision);
						}
						Ok(message) => { let _ = inbound.send(PluginInbound::Message { id, message }); }
						Err(error) => {
							let _ = inbound.send(PluginInbound::Message { id, message: PluginMessage::Log { level: "error".into(), message: format!("bad message: {error}: {line}"), detail: None } });
						}
					}
				}
				let _ = inbound.send(PluginInbound::Disconnected { id });
			});
		}
		// Stderr thread: surface plugin stderr as log lines.
		if let Some(stderr) = stderr {
			let inbound = inbound.clone();
			thread::spawn(move || {
				let reader = BufReader::new(stderr);
				for line in reader.lines().map_while(Result::ok) {
					if line.trim().is_empty() { continue; }
					let _ = inbound.send(PluginInbound::Message { id, message: PluginMessage::Log { level: "stderr".into(), message: line, detail: None } });
				}
			});
		}
		// Writer thread: serialised HostMessage lines are written to stdin in order.
		let (writer_tx, writer_rx) = mpsc::channel::<String>();
		{
			let stdin = Arc::new(Mutex::new(stdin));
			thread::spawn(move || {
				while let Ok(line) = writer_rx.recv() {
					let mut guard = stdin.lock().expect("stdin mutex");
					if guard.write_all(line.as_bytes()).is_err() { break; }
					if guard.write_all(b"\n").is_err() { break; }
					if guard.flush().is_err() { break; }
				}
			});
		}

		self.bridge.register(id, writer_tx.clone());
		let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) else { return; };
		plugin.child = Some(child);
		plugin.writer = Some(writer_tx);
		plugin.enabled = true;
		plugin.status = PluginStatus::Starting;
		plugin.ui.clear();
		plugin.push_activity(ActivityKind::Info, "started");
		let init = HostMessage::Init { protocol: PROTOCOL_VERSION, host: "RustSuite".to_owned(), version: host_version };
		send_to(plugin, &init);
	}

	/// Sends `shutdown`, drops the pipe and kills the process if it lingers.
	/// Ask a running plugin to abort its current work (cooperative cancel). The process keeps running.
	pub fn cancel(&mut self, id: u64) {
		let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) else { return; };
		if let Some(writer) = &plugin.writer {
			let _ = writer.send(serde_json::to_string(&HostMessage::Cancel).unwrap_or_default());
			plugin.push_activity(ActivityKind::Info, "stop requested by user");
		}
	}

	pub fn disable(&mut self, id: u64) {
		self.bridge.unregister(id);
		let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) else { return; };
		if let Some(writer) = &plugin.writer {
			let _ = writer.send(serde_json::to_string(&HostMessage::Shutdown).unwrap_or_default());
		}
		plugin.writer = None;
		if let Some(mut child) = plugin.child.take() {
			let _ = child.kill();
			let _ = child.wait();
		}
		plugin.enabled = false;
		plugin.status = PluginStatus::Stopped;
		plugin.push_activity(ActivityKind::Info, "stopped");
	}

	/// Handles a plugin process exiting on its own: unregister it from the active bridge and mark it
	/// stopped.
	pub fn handle_disconnect(&mut self, id: u64) {
		self.bridge.unregister(id);
		if let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) {
			plugin.mark_stopped();
			plugin.push_activity(ActivityKind::Info, "plugin exited");
		}
	}

	/// Sends a passive exchange to every enabled plugin that opted into `passive`.
	pub fn broadcast_traffic(&mut self, exchange: &HttpExchange) {
		let seq = self.next_seq();
		for plugin in self.plugins.iter_mut() {
			if plugin.child.is_some() && plugin.has_capability(capability::PASSIVE) {
				send_to(plugin, &HostMessage::Traffic { seq, exchange: exchange.clone() });
			}
		}
	}

	/// Shares the host's collaborator (Webhooker) URL with every running plugin.
	pub fn broadcast_collaborator(&mut self, url: Option<String>) {
		for plugin in self.plugins.iter_mut() {
			if plugin.child.is_some() {
				send_to(plugin, &HostMessage::Collaborator { url: url.clone() });
			}
		}
	}

	/// Shares the host's collaborator URL with one plugin (used right after it becomes ready).
	pub fn send_collaborator(&mut self, id: u64, url: Option<String>) {
		if let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) {
			send_to(plugin, &HostMessage::Collaborator { url });
		}
	}

	/// Invokes a named action on one plugin.
	pub fn send_action(&mut self, id: u64, action: &str, exchange: HttpExchange) {
		let seq = self.next_seq();
		if let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) {
			send_to(plugin, &HostMessage::Action { seq, action: action.to_owned(), exchange });
		}
	}

	/// Sends a UI event (button/field) to a plugin and asks it to re-render.
	pub fn send_ui_event(&mut self, id: u64, component: &str, value: &str) {
		if let Some(plugin) = self.plugins.iter_mut().find(|p| p.id == id) {
			send_to(plugin, &HostMessage::UiEvent { component: component.to_owned(), value: value.to_owned() });
			send_to(plugin, &HostMessage::UiRefresh);
		}
	}

	/// Snapshot of (id, name, action) across enabled action-capable plugins, for building menus.
	pub fn action_menu(&self) -> Vec<(u64, String, ActionDef)> {
		let mut out = Vec::new();
		for plugin in &self.plugins {
			if plugin.child.is_some() && plugin.has_capability(capability::ACTION) {
				for action in &plugin.actions {
					out.push((plugin.id, plugin.name.clone(), action.clone()));
				}
			}
		}
		out
	}
}

fn send_to(plugin: &mut PluginHandle, message: &HostMessage) {
	if let Some(writer) = &plugin.writer {
		match serde_json::to_string(message) {
			Ok(line) => { let _ = writer.send(line); }
			Err(error) => plugin.push_activity(ActivityKind::Error, format!("encode error: {error}")),
		}
	}
}

impl PluginManager {
	/// Snapshots the loaded plugins for project persistence: (source path, enabled).
	pub fn export(&self) -> Vec<(String, bool)> {
		self.plugins.iter().map(|p| (p.source_path.to_string_lossy().into_owned(), p.enabled)).collect()
	}

	/// Restores plugins from a snapshot, re-adding each and starting the ones that were enabled.
	pub fn import(&mut self, entries: &[(String, bool)]) {
		for (path, enabled) in entries {
			if let Ok(id) = self.add(Path::new(path)) {
				if *enabled { self.enable(id); }
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn host_messages_round_trip_as_json_lines() {
		let exchange = HttpExchange {
			method: "GET".into(), url: "https://example.com/".into(), host: "example.com".into(),
			status: Some(200), request: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".into(), response: Some("HTTP/1.1 200 OK\r\n\r\n".into()),
		};
		let message = HostMessage::Traffic { seq: 7, exchange };
		let line = serde_json::to_string(&message).unwrap();
		assert!(!line.contains('\n'), "a message must serialise to a single line");
		assert!(line.contains("\"type\":\"traffic\""));
		let decoded: HostMessage = serde_json::from_str(&line).unwrap();
		match decoded { HostMessage::Traffic { seq, exchange } => { assert_eq!(seq, 7); assert_eq!(exchange.host, "example.com"); } _ => panic!("wrong variant") }
	}

	#[test]
	fn plugin_messages_parse_with_defaults() {
		let ready: PluginMessage = serde_json::from_str(r#"{"type":"ready","name":"demo","version":"0.1","capabilities":["passive","action"],"actions":[{"name":"scan","title":"Scan"}]}"#).unwrap();
		match ready { PluginMessage::Ready { name, capabilities, actions, ui_title, .. } => {
			assert_eq!(name, "demo");
			assert!(capabilities.iter().any(|c| c == "passive"));
			assert_eq!(actions[0].name, "scan");
			assert!(ui_title.is_none());
		} _ => panic!("wrong variant") }
		// Minimal issue with omitted optional fields.
		let issue: PluginMessage = serde_json::from_str(r#"{"type":"issue","title":"Open redirect"}"#).unwrap();
		match issue { PluginMessage::Issue { title, detail, severity, cwe } => {
			assert_eq!(title, "Open redirect");
			assert!(detail.is_empty() && severity.is_empty() && cwe.is_empty());
		} _ => panic!("wrong variant") }
	}

	#[test]
	fn bare_executable_path_synthesises_a_manifest() {
		let dir = std::env::temp_dir();
		let exe = dir.join("rustsuite_fake_plugin.sh");
		std::fs::write(&exe, "#!/bin/sh\n").unwrap();
		let (manifest, resolved_dir) = load_manifest(&exe).unwrap();
		assert_eq!(manifest.command, vec![exe.to_string_lossy().into_owned()]);
		assert_eq!(resolved_dir, dir);
		let _ = std::fs::remove_file(&exe);
	}

	#[test]
	fn active_bridge_rewrites_and_times_out() {
		let bridge = Arc::new(ActiveBridge::new());
		// A fake active plugin: read the mutate request off its writer channel and reply Replace.
		let (writer_tx, writer_rx) = mpsc::channel::<String>();
		bridge.register(1, writer_tx);
		bridge.set_active(1, true);
		assert!(bridge.any_active());
		let responder = bridge.clone();
		let handle = thread::spawn(move || {
			if let Ok(line) = writer_rx.recv() {
				let value: serde_json::Value = serde_json::from_str(&line).unwrap();
				let seq = value["seq"].as_u64().unwrap();
				responder.deliver(seq, PluginDecision::Replace("REWRITTEN".to_owned()));
			}
		});
		let exchange = HttpExchange { method: "GET".into(), url: "u".into(), host: "h".into(), status: None, request: "ORIG".into(), response: None };
		match bridge.mutate(exchange, Duration::from_secs(2)) {
			MutateOutcome::Replace(request) => assert_eq!(request, "REWRITTEN"),
			_ => panic!("expected rewrite"),
		}
		handle.join().unwrap();

		// A silent active plugin must not hang the host: mutate returns Keep after the timeout.
		let (silent_tx, _silent_rx) = mpsc::channel::<String>();
		bridge.register(2, silent_tx);
		bridge.set_active(2, true);
		bridge.unregister(1);
		let exchange = HttpExchange { method: "GET".into(), url: "u".into(), host: "h".into(), status: None, request: "ORIG".into(), response: None };
		assert!(matches!(bridge.mutate(exchange, Duration::from_millis(80)), MutateOutcome::Keep));
	}

	#[test]
	fn json_manifest_parses_command_and_name() {
		let dir = std::env::temp_dir().join("rustsuite_plugin_test");
		let _ = std::fs::create_dir_all(&dir);
		let manifest_path = dir.join("plugin.json");
		std::fs::write(&manifest_path, r#"{"name":"My Plugin","command":["python3","main.py"],"description":"demo"}"#).unwrap();
		let (manifest, resolved_dir) = load_manifest(&manifest_path).unwrap();
		assert_eq!(manifest.name, "My Plugin");
		assert_eq!(manifest.command, vec!["python3".to_owned(), "main.py".to_owned()]);
		assert_eq!(resolved_dir, dir);
		let _ = std::fs::remove_file(&manifest_path);
	}
}
