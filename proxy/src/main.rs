//! RustSuite Proxy — an intercepting HTTP(S) proxy and web-security testing workbench (a
//! Burp-Suite-style tool) built on `egui`/`eframe`.
//!
//! # How the program is laid out
//!
//! Everything runs in one process with two halves that talk over channels:
//!
//! * **The proxy worker** — a Tokio runtime on a background thread (see [`main`] and
//!   `handle_client`). It accepts browser connections, does the HTTPS man-in-the-middle with a
//!   locally-generated CA (`ensure_ca`, `build_tls_server_config`), relays each request/response
//!   (`process_http_message`), and streams what it sees back to the UI as [`TrafficEntry`] values
//!   through an `mpsc` channel.
//! * **The UI** — the [`App`] struct (the single, large piece of application state) rendered every
//!   frame by its [`eframe::App::update`] implementation. It owns the captured traffic, scope,
//!   issues, repeater/fuzzer tabs, settings and every dialog's open/closed flag.
//!
//! Shared state the worker needs at runtime (the live [`Settings`], the Match & Replace rules, the
//! intercept queue) lives behind `Arc<RwLock<…>>` / channels so both halves can reach it safely.
//!
//! # The main building blocks
//!
//! * [`TrafficEntry`] / `TrafficMeta` — one captured request, response, status or error line.
//! * [`AppTab`] — the top-level tabs/modules (History, Scope, Intercept, Repeater, …); optional
//!   ones can be toggled per project.
//! * [`Settings`] — every operational knob (limits, timeouts, service endpoints, detection rules,
//!   hotkeys). Edited live and persisted with the project.
//! * [`ProjectFile`] — the on-disk project (traffic + all configuration), optionally encrypted
//!   (see [`project_crypto`]). [`ConfigBundle`] is the configuration-only counterpart.
//! * [`RequestAction`] — a deferred action produced by a context menu and applied after the UI pass
//!   by `apply_request_action`, so menus don't need mutable access to everything while drawing.
//!
//! # Sibling modules
//!
//! * [`plugins`] — the out-of-process plugin system (Rust/Go/Python over newline-delimited JSON).
//! * [`project_crypto`] — at-rest encryption of projects (Argon2id + XChaCha20-Poly1305).
//! * [`updater`] — signed in-app self-update from GitHub Releases (minisign-verified).

use chrono::TimeZone;

mod plugins;
mod project_crypto;
mod updater;

use eframe::egui;
use rcgen::{CertificateParams, Issuer, KeyPair};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::{PrivateKeyDer, ServerName}};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque}, io::Write, process::{Command, Stdio}, sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}, mpsc}, thread, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const DEFAULT_PROXY_HOST: &str = "127.0.0.1";
const DEFAULT_PROXY_PORT: u16 = 8080;
const PROJECT_EXTENSION: &str = "rsproject";
const CONFIG_EXTENSION: &str = "rsconfig";
const DROP_RESPONSE: &[u8] = b"HTTP/1.1 403 Request Dropped\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A user-defined secret pattern added on top of the built-in ones (Settings → Detection).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct SecretRule {
	name: String,
	pattern: String,
}

/// Every operational value that used to be hardcoded, gathered in one place. Persisted per project
/// and shared with the proxy/worker thread through an `Arc<RwLock<Settings>>`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
	// --- limits ---
	miner_body_cap: usize,
	miner_scan_cap: usize,
	max_resources: usize,
	max_technologies: usize,
	max_sources_per_item: usize,
	miner_chunk: usize,
	http_head_limit: usize,
	crtsh_result_cap: usize,
	plugin_log_cap: usize,
	// --- timeouts (milliseconds) ---
	plugin_mutate_timeout_ms: u64,
	webhook_poll_deadline_ms: u64,
	webhook_poll_timeout_ms: u64,
	// --- identity ---
	user_agent: String,
	// --- service endpoints ---
	nvd_api: String,
	nvd_api_key: String,
	crtsh_url: String,
	cwe_url: String,
	webhook_base: String,
	// --- detection ---
	custom_secret_rules: Vec<SecretRule>,
	// --- browser --- (optional path to a Chromium-family browser; empty = auto-detect)
	#[serde(default)]
	browser_path: String,
	// --- hotkeys --- (overrides keyed by HotkeyAction::id(); missing actions use their default)
	#[serde(default)]
	hotkeys: BTreeMap<String, Hotkey>,
}

impl Default for Settings {
	fn default() -> Self {
		Settings {
			miner_body_cap: 2_000_000,
			miner_scan_cap: 500_000,
			max_resources: 20_000,
			max_technologies: 2_000,
			max_sources_per_item: 25,
			miner_chunk: 24,
			http_head_limit: 64 * 1024,
			crtsh_result_cap: 500,
			plugin_log_cap: 1000,
			plugin_mutate_timeout_ms: 5000,
			webhook_poll_deadline_ms: 3000,
			webhook_poll_timeout_ms: 500,
			user_agent: "RustSuite".to_owned(),
			nvd_api: "https://services.nvd.nist.gov/rest/json/cves/2.0".to_owned(),
			nvd_api_key: String::new(),
			crtsh_url: "https://crt.sh".to_owned(),
			cwe_url: "https://cwe.mitre.org".to_owned(),
			webhook_base: "https://webhook.site".to_owned(),
			custom_secret_rules: Vec::new(),
			browser_path: String::new(),
			hotkeys: BTreeMap::new(),
		}
	}
}

/// A configurable keyboard shortcut: modifiers plus an egui key stored by its canonical name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Hotkey {
	#[serde(default)]
	ctrl: bool,
	#[serde(default)]
	shift: bool,
	#[serde(default)]
	alt: bool,
	key: String,
}

impl Hotkey {
	fn new(ctrl: bool, shift: bool, alt: bool, key: &str) -> Self { Hotkey { ctrl, shift, alt, key: key.to_owned() } }
	fn modifiers(&self) -> egui::Modifiers { egui::Modifiers { alt: self.alt, ctrl: self.ctrl, shift: self.shift, mac_cmd: false, command: false } }
	fn egui_key(&self) -> Option<egui::Key> { egui::Key::from_name(&self.key) }
	fn label(&self) -> String {
		let mut out = String::new();
		if self.ctrl { out.push_str("Ctrl+"); }
		if self.shift { out.push_str("Shift+"); }
		if self.alt { out.push_str("Alt+"); }
		out.push_str(&self.key);
		out
	}
}

/// Every app action that has a configurable global shortcut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HotkeyAction {
	PrimaryAction,
	RepeaterSend,
	AddToScope,
	SendToFuzzer,
	RegisterIssue,
	AddNote,
	Filtering,
	MatchReplace,
	ColumnsDialog,
	InterceptDrop,
	ToggleIntercept,
	WsChain,
	SaveProject,
	Configuration,
	Colors,
	CycleTabForward,
	CycleTabBack,
}

impl HotkeyAction {
	const ALL: [HotkeyAction; 17] = [
		HotkeyAction::PrimaryAction, HotkeyAction::RepeaterSend, HotkeyAction::AddToScope,
		HotkeyAction::SendToFuzzer, HotkeyAction::RegisterIssue, HotkeyAction::AddNote,
		HotkeyAction::Filtering, HotkeyAction::MatchReplace, HotkeyAction::ColumnsDialog,
		HotkeyAction::InterceptDrop, HotkeyAction::ToggleIntercept, HotkeyAction::WsChain,
		HotkeyAction::SaveProject, HotkeyAction::Configuration, HotkeyAction::Colors,
		HotkeyAction::CycleTabForward, HotkeyAction::CycleTabBack,
	];

	fn id(self) -> &'static str {
		match self {
			HotkeyAction::PrimaryAction => "primary_action",
			HotkeyAction::RepeaterSend => "repeater_send",
			HotkeyAction::AddToScope => "add_to_scope",
			HotkeyAction::SendToFuzzer => "send_to_fuzzer",
			HotkeyAction::RegisterIssue => "register_issue",
			HotkeyAction::AddNote => "add_note",
			HotkeyAction::Filtering => "filtering",
			HotkeyAction::MatchReplace => "match_replace",
			HotkeyAction::ColumnsDialog => "columns_dialog",
			HotkeyAction::InterceptDrop => "intercept_drop",
			HotkeyAction::ToggleIntercept => "toggle_intercept",
			HotkeyAction::WsChain => "ws_chain",
			HotkeyAction::SaveProject => "save_project",
			HotkeyAction::Configuration => "configuration",
			HotkeyAction::Colors => "colors",
			HotkeyAction::CycleTabForward => "cycle_tab_forward",
			HotkeyAction::CycleTabBack => "cycle_tab_back",
		}
	}

	fn label(self) -> &'static str {
		match self {
			HotkeyAction::PrimaryAction => "Primary action (Send / Start attack / Forward)",
			HotkeyAction::RepeaterSend => "Send to / from Repeater",
			HotkeyAction::AddToScope => "Add selected to scope",
			HotkeyAction::SendToFuzzer => "Send to Fuzzer",
			HotkeyAction::RegisterIssue => "Register an issue",
			HotkeyAction::AddNote => "Add a note",
			HotkeyAction::Filtering => "Open filtering",
			HotkeyAction::MatchReplace => "Open Match & Replace",
			HotkeyAction::ColumnsDialog => "Configure columns",
			HotkeyAction::InterceptDrop => "Drop intercepted request",
			HotkeyAction::ToggleIntercept => "Toggle request interception",
			HotkeyAction::WsChain => "Send WebSocket chain to WS Repeater",
			HotkeyAction::SaveProject => "Save project",
			HotkeyAction::Configuration => "Open proxy configuration",
			HotkeyAction::Colors => "Open colours",
			HotkeyAction::CycleTabForward => "Next tab",
			HotkeyAction::CycleTabBack => "Previous tab",
		}
	}

	fn scope(self) -> &'static str {
		match self {
			HotkeyAction::AddToScope | HotkeyAction::SendToFuzzer | HotkeyAction::RegisterIssue | HotkeyAction::AddNote | HotkeyAction::Filtering => "History & Scope",
			HotkeyAction::MatchReplace | HotkeyAction::ColumnsDialog => "History",
			HotkeyAction::InterceptDrop => "Intercept",
			HotkeyAction::WsChain => "WebSockets",
			_ => "Global",
		}
	}

	fn default_binding(self) -> Hotkey {
		match self {
			HotkeyAction::PrimaryAction => Hotkey::new(true, true, false, "S"),
			HotkeyAction::RepeaterSend => Hotkey::new(true, false, false, "R"),
			HotkeyAction::AddToScope => Hotkey::new(true, false, false, "U"),
			HotkeyAction::SendToFuzzer => Hotkey::new(true, false, false, "I"),
			HotkeyAction::RegisterIssue => Hotkey::new(true, false, false, "G"),
			HotkeyAction::AddNote => Hotkey::new(true, false, false, "N"),
			HotkeyAction::Filtering => Hotkey::new(true, false, false, "F"),
			HotkeyAction::MatchReplace => Hotkey::new(true, false, false, "M"),
			HotkeyAction::ColumnsDialog => Hotkey::new(true, true, false, "L"),
			HotkeyAction::InterceptDrop => Hotkey::new(true, true, false, "D"),
			HotkeyAction::ToggleIntercept => Hotkey::new(true, false, false, "H"),
			HotkeyAction::WsChain => Hotkey::new(true, false, false, "G"),
			HotkeyAction::SaveProject => Hotkey::new(true, false, false, "S"),
			HotkeyAction::Configuration => Hotkey::new(true, false, false, "1"),
			HotkeyAction::Colors => Hotkey::new(true, false, false, "2"),
			HotkeyAction::CycleTabForward => Hotkey::new(true, false, false, "Tab"),
			HotkeyAction::CycleTabBack => Hotkey::new(true, true, false, "Tab"),
		}
	}
}

/// Snapshot of the endpoint/identity settings the worker's async lookups need, cloned out of the
/// shared `Settings` so a network call never holds the lock.
#[derive(Clone)]
struct LookupConfig {
	user_agent: String,
	nvd_api: String,
	nvd_api_key: String,
	crtsh_url: String,
	cwe_url: String,
	webhook_base: String,
}

impl LookupConfig {
	fn from_settings(settings: &Settings) -> Self {
		LookupConfig {
			user_agent: settings.user_agent.clone(),
			nvd_api: settings.nvd_api.clone(),
			nvd_api_key: settings.nvd_api_key.clone(),
			crtsh_url: settings.crtsh_url.clone(),
			cwe_url: settings.cwe_url.clone(),
			webhook_base: settings.webhook_base.clone(),
		}
	}
}
/// Accent colour for the primary action button on a panel (Fuzzer "Start attack", Repeater
/// "Send Request"), so it stands out from the neutral secondary buttons around it.
const ACCENT_BLUE: egui::Color32 = egui::Color32::from_rgb(40, 110, 215);
/// High-visibility colour for the Fuzzer's planned-request counter, so it doesn't blend into the
/// surrounding config text.
const COUNTER_HIGHLIGHT: egui::Color32 = egui::Color32::from_rgb(120, 230, 170);

#[derive(Clone)]
/// One line of captured traffic streamed from the proxy worker to the UI: a request, its response,
/// a status note, or an error. `kind` is one of "Request" / "Response" / "Status" / "Error".
struct TrafficEntry {
	kind:  &'static str,
	summary: String,
	detail: String,
	scheme: Option<&'static str>,
	meta: TrafficMeta,
	note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct TrafficMeta {
	ip: Option<String>,
	time: Option<i64>,
	listener_port: Option<u16>,
}

struct RepeaterCommand {
	id: u64,
	scheme: String,
	request: String,
}

struct ListenerCommand {
	host: String,
	port: u16,
	reply: mpsc::Sender<Result<String, String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct WebhookSiteState {
	uuid: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
enum HookerSessionState {
	WebhookSite(WebhookSiteState),
}

impl HookerSessionState {
	fn url(&self) -> String {
		match self {
			HookerSessionState::WebhookSite(state) => format!("https://webhook.site/{}", state.uuid),
		}
	}
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct HookerInteraction {
	time: i64,
	protocol: String,
	source: String,
	summary: String,
	request: String,
	response: String,
}

struct HookerRegisterCommand {
	generation: u64,
}

struct HookerPollCommand {
	generation: u64,
	state: HookerSessionState,
}

enum HookerCommand {
	Register(HookerRegisterCommand),
	Poll(HookerPollCommand),
}

enum HookerEvent {
	Registered { generation: u64, result: Result<HookerSessionState, String> },
	Polled { generation: u64, result: Result<Vec<HookerInteraction>, String> },
}

struct CrtShCommand {
	domain: String,
}

struct CrtShEvent {
	domain: String,
	result: Result<Vec<String>, String>,
}

struct CweLookupCommand {
	issue_id: u64,
	cwe_id: String,
}

struct CweLookupEvent {
	issue_id: u64,
	cwe_id: String,
	result: Result<String, String>,
}

struct CveLookupCommand {
	query: String,
}

struct CveLookupEvent {
	query: String,
	result: Result<Vec<CveEntry>, String>,
}

enum WorkerEvent {
	Accepted(std::io::Result<(TcpStream, std::net::SocketAddr)>),
	Repeater(RepeaterCommand),
	Listener(ListenerCommand),
	Hooker(HookerCommand),
	CrtSh(CrtShCommand),
	WsRepeater(WsRepeaterCommand),
	CweLookup(CweLookupCommand),
	CveLookup(CveLookupCommand),
	Fuzzer(FuzzerCommand),
}

struct WsRepeaterCommand {
	tab_id: u64,
	url: String,
	extra_headers: String,
	frames: Vec<WsRepeaterFrame>,
}

#[derive(Clone)]
enum WsRepeaterEvent {
	Received { tab_id: u64, direction: WsDirection, opcode: u8, text: String, time: i64 },
	Done { tab_id: u64, error: Option<String> },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct WsRepeaterFrame {
	text: String,
	#[serde(default)] binary: bool,
	#[serde(default)] direction: WsDirection,
}

#[derive(Clone, Debug)]
struct WsRepeaterReceived {
	direction: WsDirection,
	opcode: u8,
	text: String,
	time: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WsRepeaterTab {
	id: u64,
	title: String,
	url: String,
	#[serde(default)] extra_headers: String,
	#[serde(default)] frames: Vec<WsRepeaterFrame>,
	#[serde(skip)] received: Vec<WsRepeaterReceived>,
	#[serde(skip)] loading: bool,
	#[serde(skip)] error: Option<String>,
}

struct RepeaterResult {
	id: u64,
	response: Result<String, String>,
}

/// Payload-position marker, the same role Burp Intruder's `§` plays: text between a pair of
/// these in a request template is a slot the Fuzzer substitutes payloads into. Kept as a single
/// constant so it can be swapped if a font ever renders it as tofu.
const FUZZ_MARKER: char = '§';

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum FuzzerAttack {
	#[default]
	Sniper,
	BatteringRam,
	Pitchfork,
	ClusterBomb,
}

impl FuzzerAttack {
	const ALL: [FuzzerAttack; 4] = [FuzzerAttack::Sniper, FuzzerAttack::BatteringRam, FuzzerAttack::Pitchfork, FuzzerAttack::ClusterBomb];

	fn label(self) -> &'static str {
		match self {
			FuzzerAttack::Sniper => "Sniper",
			FuzzerAttack::BatteringRam => "Battering ram",
			FuzzerAttack::Pitchfork => "Pitchfork",
			FuzzerAttack::ClusterBomb => "Cluster bomb",
		}
	}

	fn description(self) -> &'static str {
		match self {
			FuzzerAttack::Sniper => "One payload set; each position is fuzzed on its own, one at a time.",
			FuzzerAttack::BatteringRam => "One payload set; the same payload is placed in every position at once.",
			FuzzerAttack::Pitchfork => "One payload set per position, advanced in lockstep (stops at the shortest).",
			FuzzerAttack::ClusterBomb => "One payload set per position, every combination (cartesian product).",
		}
	}

	/// Whether this attack uses a distinct payload set per position (Pitchfork/Cluster bomb) as
	/// opposed to a single shared set (Sniper/Battering ram).
	fn multi_set(self) -> bool {
		matches!(self, FuzzerAttack::Pitchfork | FuzzerAttack::ClusterBomb)
	}
}

/// The payload generators, mirroring Burp Intruder's payload types. Most are generated up front
/// into a concrete list; `RecursiveGrep` is the exception and runs as a feedback loop in the
/// worker (each payload is extracted from the previous response).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum FuzzerPayloadKind {
	#[default]
	SimpleList,
	RuntimeFile,
	CustomIterator,
	CharSubstitution,
	CaseModification,
	RecursiveGrep,
	IllegalUnicode,
	CharacterBlocks,
	Numbers,
	Dates,
	BruteForcer,
	NullPayloads,
	CharacterFrobber,
	BitFlipper,
	UsernameGenerator,
}

impl FuzzerPayloadKind {
	const ALL: [FuzzerPayloadKind; 15] = [
		FuzzerPayloadKind::SimpleList, FuzzerPayloadKind::RuntimeFile, FuzzerPayloadKind::CustomIterator,
		FuzzerPayloadKind::CharSubstitution, FuzzerPayloadKind::CaseModification, FuzzerPayloadKind::RecursiveGrep,
		FuzzerPayloadKind::IllegalUnicode, FuzzerPayloadKind::CharacterBlocks, FuzzerPayloadKind::Numbers,
		FuzzerPayloadKind::Dates, FuzzerPayloadKind::BruteForcer, FuzzerPayloadKind::NullPayloads,
		FuzzerPayloadKind::CharacterFrobber, FuzzerPayloadKind::BitFlipper, FuzzerPayloadKind::UsernameGenerator,
	];

	fn label(self) -> &'static str {
		match self {
			FuzzerPayloadKind::SimpleList => "Simple list",
			FuzzerPayloadKind::RuntimeFile => "Runtime file",
			FuzzerPayloadKind::CustomIterator => "Custom iterator",
			FuzzerPayloadKind::CharSubstitution => "Character substitution",
			FuzzerPayloadKind::CaseModification => "Case modification",
			FuzzerPayloadKind::RecursiveGrep => "Recursive grep",
			FuzzerPayloadKind::IllegalUnicode => "Illegal Unicode",
			FuzzerPayloadKind::CharacterBlocks => "Character blocks",
			FuzzerPayloadKind::Numbers => "Numbers",
			FuzzerPayloadKind::Dates => "Dates",
			FuzzerPayloadKind::BruteForcer => "Brute forcer",
			FuzzerPayloadKind::NullPayloads => "Null payloads",
			FuzzerPayloadKind::CharacterFrobber => "Character frobber",
			FuzzerPayloadKind::BitFlipper => "Bit flipper",
			FuzzerPayloadKind::UsernameGenerator => "Username generator",
		}
	}

}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum FuzzCase { #[default] Lower, Upper, Title }

impl FuzzCase {
	fn apply(self, text: &str) -> String {
		match self {
			FuzzCase::Lower => text.to_lowercase(),
			FuzzCase::Upper => text.to_uppercase(),
			FuzzCase::Title => {
				let mut chars = text.chars();
				chars.next().map(|first| first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase()).unwrap_or_default()
			}
		}
	}
	fn label(self) -> &'static str { match self { FuzzCase::Lower => "lower", FuzzCase::Upper => "UPPER", FuzzCase::Title => "Title" } }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum FuzzEncoding { #[default] Url, Html, Base64, Hex }

impl FuzzEncoding {
	const ALL: [FuzzEncoding; 4] = [FuzzEncoding::Url, FuzzEncoding::Html, FuzzEncoding::Base64, FuzzEncoding::Hex];
	fn label(self) -> &'static str { match self { FuzzEncoding::Url => "URL", FuzzEncoding::Html => "HTML", FuzzEncoding::Base64 => "Base64", FuzzEncoding::Hex => "Hex" } }
	fn encode(self, text: &str) -> String {
		match self {
			FuzzEncoding::Url => percent_encode(text),
			FuzzEncoding::Html => html_entities_encode(text),
			FuzzEncoding::Base64 => base64_encode(text.as_bytes(), false),
			FuzzEncoding::Hex => to_hex(text.as_bytes()),
		}
	}
	fn decode(self, text: &str) -> String {
		let bytes = match self {
			FuzzEncoding::Url => percent_decode(text, false),
			FuzzEncoding::Html => return html_entities_decode(text).unwrap_or_else(|| text.to_owned()),
			FuzzEncoding::Base64 => base64_decode(text),
			FuzzEncoding::Hex => hex_decode(text),
		};
		bytes.map(|data| String::from_utf8_lossy(&data).into_owned()).unwrap_or_else(|| text.to_owned())
	}
}

/// One payload-processing rule, applied in order to each generated payload (Burp's payload
/// processing). A rule either transforms the payload or, for `SkipIfMatches`, drops it.
#[derive(Clone, Debug, Serialize, Deserialize)]
enum FuzzerProcessor {
	AddPrefix(String),
	AddSuffix(String),
	MatchReplace { regex: String, replace: String },
	Substring { start: usize, length: usize },
	ReverseSubstring { start: usize, length: usize },
	ModifyCase(FuzzCase),
	Encode(FuzzEncoding),
	Decode(FuzzEncoding),
	Hash(HashAlgo),
	AddRawPayload { before: bool },
	SkipIfMatches(String),
	ReplacePlaceholder(String),
}

impl FuzzerProcessor {
	fn label(&self) -> &'static str {
		match self {
			FuzzerProcessor::AddPrefix(_) => "Add prefix",
			FuzzerProcessor::AddSuffix(_) => "Add suffix",
			FuzzerProcessor::MatchReplace { .. } => "Match / replace",
			FuzzerProcessor::Substring { .. } => "Substring",
			FuzzerProcessor::ReverseSubstring { .. } => "Reverse substring",
			FuzzerProcessor::ModifyCase(_) => "Modify case",
			FuzzerProcessor::Encode(_) => "Encode",
			FuzzerProcessor::Decode(_) => "Decode",
			FuzzerProcessor::Hash(_) => "Hash",
			FuzzerProcessor::AddRawPayload { .. } => "Add raw payload",
			FuzzerProcessor::SkipIfMatches(_) => "Skip if matches regex",
			FuzzerProcessor::ReplacePlaceholder(_) => "Replace placeholder with base value",
		}
	}
}

/// Runs a payload through the processing rules in order. `raw` is the payload before any
/// processing (for "Add raw payload"); `seed` is the position's base value (for the placeholder
/// rule). Returns `None` if a `SkipIfMatches` rule dropped it.
fn fuzzer_apply_processors(processors: &[FuzzerProcessor], payload: &str, seed: &str) -> Option<String> {
	let raw = payload.to_owned();
	let mut current = payload.to_owned();
	for processor in processors {
		match processor {
			FuzzerProcessor::AddPrefix(prefix) => current = format!("{prefix}{current}"),
			FuzzerProcessor::AddSuffix(suffix) => current = format!("{current}{suffix}"),
			FuzzerProcessor::MatchReplace { regex, replace } => {
				if let Ok(re) = regex::Regex::new(regex) { current = re.replace_all(&current, replace.as_str()).into_owned(); }
			}
			FuzzerProcessor::Substring { start, length } => {
				let chars: Vec<char> = current.chars().collect();
				let from = (*start).min(chars.len());
				let to = from.saturating_add(*length).min(chars.len());
				current = chars[from..to].iter().collect();
			}
			FuzzerProcessor::ReverseSubstring { start, length } => {
				let chars: Vec<char> = current.chars().collect();
				let end = chars.len().saturating_sub(*start);
				let from = end.saturating_sub(*length);
				current = chars[from..end].iter().collect();
			}
			FuzzerProcessor::ModifyCase(case) => current = case.apply(&current),
			FuzzerProcessor::Encode(encoding) => current = encoding.encode(&current),
			FuzzerProcessor::Decode(encoding) => current = encoding.decode(&current),
			FuzzerProcessor::Hash(algo) => current = to_hex(&hash_bytes(*algo, current.as_bytes())),
			FuzzerProcessor::AddRawPayload { before } => current = if *before { format!("{raw}{current}") } else { format!("{current}{raw}") },
			FuzzerProcessor::SkipIfMatches(regex) => {
				if let Ok(re) = regex::Regex::new(regex) { if re.is_match(&current) { return None; } }
			}
			FuzzerProcessor::ReplacePlaceholder(token) => {
				if !token.is_empty() { current = current.replace(token.as_str(), seed); }
			}
		}
	}
	Some(current)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
struct FuzzerPayloadSet {
	kind: FuzzerPayloadKind,
	list: String,
	file_path: String,
	separator: String,
	sub_from: String,
	sub_to: String,
	case_lower: bool,
	case_upper: bool,
	case_title: bool,
	grep_regex: String,
	max_count: usize,
	block: String,
	block_min: usize,
	block_max: usize,
	block_step: usize,
	num_from: f64,
	num_to: f64,
	num_step: f64,
	num_hex: bool,
	num_pad: usize,
	date_from: String,
	date_to: String,
	date_step_days: i64,
	date_format: String,
	brute_charset: String,
	brute_min: usize,
	brute_max: usize,
	null_count: usize,
	processors: Vec<FuzzerProcessor>,
}

impl Default for FuzzerPayloadSet {
	fn default() -> Self {
		FuzzerPayloadSet {
			kind: FuzzerPayloadKind::SimpleList,
			list: String::new(),
			file_path: String::new(),
			separator: String::new(),
			sub_from: String::new(),
			sub_to: String::new(),
			case_lower: true,
			case_upper: true,
			case_title: false,
			grep_regex: String::new(),
			max_count: 100,
			block: "A".to_owned(),
			block_min: 1,
			block_max: 20,
			block_step: 1,
			num_from: 1.0,
			num_to: 100.0,
			num_step: 1.0,
			num_hex: false,
			num_pad: 0,
			date_from: String::new(),
			date_to: String::new(),
			date_step_days: 1,
			date_format: "%Y-%m-%d".to_owned(),
			brute_charset: "abcdefghijklmnopqrstuvwxyz".to_owned(),
			brute_min: 1,
			brute_max: 3,
			null_count: 10,
			processors: Vec::new(),
		}
	}
}

/// Hard ceiling on how many payloads a single set may expand to, so a careless Brute forcer or
/// Numbers range can't try to allocate millions of strings.
const FUZZ_MAX_PAYLOADS: usize = 100_000;

/// Expands one payload set into its concrete payload list. `seed` is the original marked text of
/// the position this set feeds, used only by seed-based generators. `RecursiveGrep` is rejected
/// here because it is executed as a feedback loop in the worker, not generated up front.
/// The result then runs through the set's payload-processing rules (transform / skip).
fn fuzzer_generate(set: &FuzzerPayloadSet, seed: &str) -> Result<Vec<String>, String> {
	let raw = fuzzer_generate_raw(set, seed)?;
	if set.processors.is_empty() { return Ok(raw); }
	Ok(raw.into_iter().filter_map(|payload| fuzzer_apply_processors(&set.processors, &payload, seed)).collect())
}

fn fuzzer_generate_raw(set: &FuzzerPayloadSet, seed: &str) -> Result<Vec<String>, String> {
	let lines = |text: &str| -> Vec<String> { text.lines().filter(|line| !line.is_empty()).map(str::to_owned).collect() };
	let capped = |values: Vec<String>| -> Result<Vec<String>, String> {
		if values.len() > FUZZ_MAX_PAYLOADS {
			Err(format!("{} payloads exceeds the {FUZZ_MAX_PAYLOADS} limit for one set.", values.len()))
		} else {
			Ok(values)
		}
	};
	match set.kind {
		FuzzerPayloadKind::SimpleList => capped(lines(&set.list)),
		FuzzerPayloadKind::RuntimeFile => {
			let text = std::fs::read_to_string(&set.file_path).map_err(|error| format!("Could not read {}: {error}", set.file_path))?;
			capped(lines(&text))
		}
		FuzzerPayloadKind::CustomIterator => {
			let slots: Vec<Vec<String>> = set.list.lines().filter(|line| !line.is_empty())
				.map(|line| line.split(',').map(|item| item.trim().to_owned()).collect())
				.collect();
			if slots.is_empty() { return Ok(Vec::new()); }
			let total: usize = slots.iter().try_fold(1usize, |acc, slot| acc.checked_mul(slot.len().max(1)))
				.filter(|value| *value <= FUZZ_MAX_PAYLOADS)
				.ok_or_else(|| format!("Custom iterator exceeds the {FUZZ_MAX_PAYLOADS} limit."))?;
			let mut out = Vec::with_capacity(total);
			let mut odometer = vec![0usize; slots.len()];
			for _ in 0..total {
				let combined: Vec<&str> = slots.iter().enumerate().map(|(i, slot)| slot.get(odometer[i]).map(String::as_str).unwrap_or("")).collect();
				out.push(combined.join(&set.separator));
				for i in (0..slots.len()).rev() {
					odometer[i] += 1;
					if odometer[i] < slots[i].len() { break; }
					odometer[i] = 0;
				}
			}
			Ok(out)
		}
		FuzzerPayloadKind::CharSubstitution => {
			let from: Vec<char> = set.sub_from.chars().collect();
			let to: Vec<char> = set.sub_to.chars().collect();
			let mut out = Vec::new();
			for base in lines(&set.list) {
				let substituted: String = base.chars().map(|character| {
					from.iter().position(|from_char| *from_char == character).and_then(|index| to.get(index)).copied().unwrap_or(character)
				}).collect();
				out.push(base.clone());
				if substituted != base { out.push(substituted); }
			}
			capped(out)
		}
		FuzzerPayloadKind::CaseModification => {
			let mut out = Vec::new();
			for base in lines(&set.list) {
				let mut variants = vec![base.clone()];
				if set.case_lower { variants.push(base.to_lowercase()); }
				if set.case_upper { variants.push(base.to_uppercase()); }
				if set.case_title {
					let mut chars = base.chars();
					let title = chars.next().map(|first| first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase()).unwrap_or_default();
					variants.push(title);
				}
				for variant in variants {
					if !out.contains(&variant) { out.push(variant); }
				}
			}
			capped(out)
		}
		FuzzerPayloadKind::RecursiveGrep => Err("Recursive grep runs as a live feedback attack and cannot be previewed; it is only valid as the single payload set of a Sniper attack.".to_owned()),
		FuzzerPayloadKind::IllegalUnicode => {
			let mut out = Vec::new();
			for base in lines(&set.list) {
				let mut encoded = String::new();
				for byte in base.bytes() {
					encoded.push_str(&format!("%{:02X}%{:02X}", 0xC0 | (byte >> 6), 0x80 | (byte & 0x3F)));
				}
				out.push(encoded);
			}
			capped(out)
		}
		FuzzerPayloadKind::CharacterBlocks => {
			if set.block.is_empty() { return Ok(Vec::new()); }
			let step = set.block_step.max(1);
			let mut out = Vec::new();
			let mut size = set.block_min;
			while size <= set.block_max {
				out.push(set.block.repeat(size));
				if out.len() > FUZZ_MAX_PAYLOADS { return Err(format!("Character blocks exceed the {FUZZ_MAX_PAYLOADS} limit.")); }
				size += step;
			}
			Ok(out)
		}
		FuzzerPayloadKind::Numbers => {
			if set.num_step == 0.0 { return Err("Number step cannot be zero.".to_owned()); }
			let mut out = Vec::new();
			let integral = set.num_from.fract() == 0.0 && set.num_to.fract() == 0.0 && set.num_step.fract() == 0.0;
			let mut value = set.num_from;
			let ascending = set.num_step > 0.0;
			while (ascending && value <= set.num_to) || (!ascending && value >= set.num_to) {
				let rendered = if set.num_hex {
					format!("{:x}", value as i64)
				} else if integral {
					format!("{}", value as i64)
				} else {
					format!("{value}")
				};
				let padded = if set.num_pad > rendered.len() { format!("{}{rendered}", "0".repeat(set.num_pad - rendered.len())) } else { rendered };
				out.push(padded);
				if out.len() > FUZZ_MAX_PAYLOADS { return Err(format!("Number range exceeds the {FUZZ_MAX_PAYLOADS} limit.")); }
				value += set.num_step;
			}
			Ok(out)
		}
		FuzzerPayloadKind::Dates => {
			let from = chrono::NaiveDate::parse_from_str(set.date_from.trim(), "%Y-%m-%d").map_err(|_| "Start date must be YYYY-MM-DD.".to_owned())?;
			let to = chrono::NaiveDate::parse_from_str(set.date_to.trim(), "%Y-%m-%d").map_err(|_| "End date must be YYYY-MM-DD.".to_owned())?;
			if set.date_step_days == 0 { return Err("Date step cannot be zero.".to_owned()); }
			let mut out = Vec::new();
			let mut day = from;
			while day <= to {
				out.push(day.format(&set.date_format).to_string());
				if out.len() > FUZZ_MAX_PAYLOADS { return Err(format!("Date range exceeds the {FUZZ_MAX_PAYLOADS} limit.")); }
				day = match day.checked_add_signed(chrono::Duration::days(set.date_step_days)) { Some(next) => next, None => break };
			}
			Ok(out)
		}
		FuzzerPayloadKind::BruteForcer => {
			let charset: Vec<char> = set.brute_charset.chars().collect();
			if charset.is_empty() || set.brute_min == 0 || set.brute_max < set.brute_min {
				return Err("Brute forcer needs a charset and 1 ≤ min ≤ max length.".to_owned());
			}
			let total: usize = (set.brute_min..=set.brute_max).try_fold(0usize, |acc, length| {
				charset.len().checked_pow(length as u32).and_then(|count| acc.checked_add(count))
			}).filter(|value| *value <= FUZZ_MAX_PAYLOADS)
				.ok_or_else(|| format!("Brute force space exceeds the {FUZZ_MAX_PAYLOADS} limit."))?;
			let mut out = Vec::with_capacity(total);
			for length in set.brute_min..=set.brute_max {
				let mut odometer = vec![0usize; length];
				loop {
					out.push(odometer.iter().map(|&index| charset[index]).collect::<String>());
					let mut carry = length;
					while carry > 0 {
						carry -= 1;
						odometer[carry] += 1;
						if odometer[carry] < charset.len() { break; }
						odometer[carry] = 0;
						if carry == 0 { carry = usize::MAX; break; }
					}
					if carry == usize::MAX { break; }
				}
			}
			Ok(out)
		}
		FuzzerPayloadKind::NullPayloads => Ok(vec![String::new(); set.null_count.min(FUZZ_MAX_PAYLOADS)]),
		FuzzerPayloadKind::CharacterFrobber => {
			let mut out = Vec::new();
			let chars: Vec<char> = seed.chars().collect();
			for index in 0..chars.len() {
				let mut variant = chars.clone();
				let bumped = char::from_u32((variant[index] as u32).wrapping_add(1)).unwrap_or(variant[index]);
				variant[index] = bumped;
				out.push(variant.into_iter().collect());
			}
			Ok(out)
		}
		FuzzerPayloadKind::BitFlipper => {
			let bytes = seed.as_bytes();
			let mut out = Vec::new();
			for (index, byte) in bytes.iter().enumerate() {
				for bit in 0..8 {
					let mut flipped = bytes.to_vec();
					flipped[index] = byte ^ (1 << bit);
					out.push(String::from_utf8_lossy(&flipped).into_owned());
					if out.len() > FUZZ_MAX_PAYLOADS { return Err(format!("Bit flipper exceeds the {FUZZ_MAX_PAYLOADS} limit.")); }
				}
			}
			Ok(out)
		}
		FuzzerPayloadKind::UsernameGenerator => {
			let mut out = Vec::new();
			for line in lines(&set.list) {
				let parts: Vec<String> = line.split_whitespace().map(|part| part.to_lowercase()).collect();
				let (first, last) = (parts.first().cloned().unwrap_or_default(), parts.get(1).cloned().unwrap_or_default());
				let fi = first.chars().next().map(|c| c.to_string()).unwrap_or_default();
				let li = last.chars().next().map(|c| c.to_string()).unwrap_or_default();
				let candidates = [
					first.clone(),
					last.clone(),
					format!("{first}{last}"),
					format!("{first}.{last}"),
					format!("{first}_{last}"),
					format!("{fi}{last}"),
					format!("{fi}.{last}"),
					format!("{first}{li}"),
				];
				for candidate in candidates {
					let trimmed = candidate.trim_matches(|c| c == '.' || c == '_').to_owned();
					if !trimmed.is_empty() && !out.contains(&trimmed) { out.push(trimmed); }
				}
			}
			capped(out)
		}
	}
}

/// Cheaply counts how many payloads a set would expand to, for the live attack estimate, without
/// building the strings or reading files. `Ok(None)` means the count can't be known until the
/// attack runs (a runtime file). List-expanding kinds that operate on the small in-memory list
/// fall back to generating, which is inexpensive for those.
fn fuzzer_count_set(set: &FuzzerPayloadSet, seed: &str) -> Result<Option<usize>, String> {
	// Processing rules can change how many payloads a set yields (e.g. "skip if matches"), so
	// when any are present fall back to generating — except for a runtime file, which is still
	// unknowable up front.
	if !set.processors.is_empty() && set.kind != FuzzerPayloadKind::RuntimeFile {
		return fuzzer_generate(set, seed).map(|values| Some(values.len()));
	}
	match set.kind {
		FuzzerPayloadKind::RuntimeFile => Ok(None),
		FuzzerPayloadKind::RecursiveGrep => Ok(Some(set.max_count.max(1))),
		FuzzerPayloadKind::NullPayloads => Ok(Some(set.null_count.min(FUZZ_MAX_PAYLOADS))),
		FuzzerPayloadKind::CharacterFrobber => Ok(Some(seed.chars().count())),
		FuzzerPayloadKind::BitFlipper => Ok(Some(seed.len().saturating_mul(8))),
		FuzzerPayloadKind::CharacterBlocks => {
			if set.block.is_empty() || set.block_min > set.block_max { return Ok(Some(0)); }
			Ok(Some((set.block_max - set.block_min) / set.block_step.max(1) + 1))
		}
		FuzzerPayloadKind::Numbers => {
			if set.num_step == 0.0 { return Err("Number step cannot be zero.".to_owned()); }
			let span = set.num_to - set.num_from;
			if span != 0.0 && span.signum() != set.num_step.signum() { return Ok(Some(0)); }
			Ok(Some((span / set.num_step).floor() as usize + 1))
		}
		FuzzerPayloadKind::Dates => {
			let from = chrono::NaiveDate::parse_from_str(set.date_from.trim(), "%Y-%m-%d").map_err(|_| "Start date must be YYYY-MM-DD.".to_owned())?;
			let to = chrono::NaiveDate::parse_from_str(set.date_to.trim(), "%Y-%m-%d").map_err(|_| "End date must be YYYY-MM-DD.".to_owned())?;
			if set.date_step_days == 0 { return Err("Date step cannot be zero.".to_owned()); }
			if to < from { return Ok(Some(0)); }
			Ok(Some(((to - from).num_days() / set.date_step_days.max(1)) as usize + 1))
		}
		FuzzerPayloadKind::BruteForcer => {
			let charset = set.brute_charset.chars().count();
			if charset == 0 || set.brute_min == 0 || set.brute_max < set.brute_min {
				return Err("Brute forcer needs a charset and 1 ≤ min ≤ max length.".to_owned());
			}
			(set.brute_min..=set.brute_max).try_fold(0usize, |acc, length| charset.checked_pow(length as u32).and_then(|count| acc.checked_add(count)))
				.filter(|value| *value <= FUZZ_MAX_PAYLOADS)
				.map(Some)
				.ok_or_else(|| format!("Brute force space exceeds the {FUZZ_MAX_PAYLOADS} limit."))
		}
		FuzzerPayloadKind::CustomIterator => {
			let slots: Vec<usize> = set.list.lines().filter(|line| !line.is_empty()).map(|line| line.split(',').count()).collect();
			if slots.is_empty() { return Ok(Some(0)); }
			slots.iter().try_fold(1usize, |acc, count| acc.checked_mul((*count).max(1)))
				.filter(|value| *value <= FUZZ_MAX_PAYLOADS)
				.map(Some)
				.ok_or_else(|| format!("Custom iterator exceeds the {FUZZ_MAX_PAYLOADS} limit."))
		}
		// SimpleList, CharSubstitution, CaseModification, IllegalUnicode, UsernameGenerator all
		// expand a small in-memory list, so generating to count is cheap and exact.
		_ => fuzzer_generate(set, seed).map(|values| Some(values.len())),
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum FuzzerColumn {
	Index,
	Payload,
	Status,
	Length,
	Time,
	Grep,
}

impl FuzzerColumn {
	const ALL: [FuzzerColumn; 6] = [
		FuzzerColumn::Index, FuzzerColumn::Payload, FuzzerColumn::Status,
		FuzzerColumn::Length, FuzzerColumn::Time, FuzzerColumn::Grep,
	];
	fn title(self) -> &'static str {
		match self {
			FuzzerColumn::Index => "#",
			FuzzerColumn::Payload => "Payload",
			FuzzerColumn::Status => "Status",
			FuzzerColumn::Length => "Length",
			FuzzerColumn::Time => "Time",
			FuzzerColumn::Grep => "Grep",
		}
	}
}

#[derive(Clone, Debug)]
struct FuzzerResult {
	index: usize,
	payloads: Vec<String>,
	status: Option<u16>,
	length: usize,
	duration_ms: u64,
	request: String,
	response: String,
	error: Option<String>,
}

struct FuzzerJob {
	index: usize,
	payloads: Vec<String>,
	request: String,
}

enum FuzzerPlan {
	Jobs(Vec<FuzzerJob>),
	Recursive(FuzzerRecursive),
}

struct FuzzerCommand {
	tab_id: u64,
	scheme: String,
	jobs: Vec<FuzzerJob>,
	cancel: Arc<AtomicBool>,
	recursive: Option<FuzzerRecursive>,
}

/// Runtime description of a Recursive grep attack: each request substitutes the current payload
/// into `position` of `template`, then the next payload is extracted from the response using
/// `regex` (capture group 1 if present, else the whole match), up to `max_count` requests.
struct FuzzerRecursive {
	template: String,
	position: usize,
	regex: String,
	max_count: usize,
	seed: String,
	url_encode: bool,
	prefix: String,
	suffix: String,
}

enum FuzzerEvent {
	Result {
		tab_id: u64,
		index: usize,
		payloads: Vec<String>,
		status: Option<u16>,
		length: usize,
		duration_ms: u64,
		request: String,
		response: String,
		error: Option<String>,
	},
	Done { tab_id: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FuzzerTab {
	id: u64,
	title: String,
	scheme: String,
	template: String,
	#[serde(default)]
	attack: FuzzerAttack,
	#[serde(default)]
	payload_sets: Vec<FuzzerPayloadSet>,
	#[serde(default)]
	url_encode: bool,
	#[serde(default)]
	prefix: String,
	#[serde(default)]
	suffix: String,
	#[serde(default)]
	grep: String,
	#[serde(default)]
	grep_regex: bool,
	#[serde(default)]
	hidden_columns: Vec<FuzzerColumn>,
	#[serde(skip)]
	results: Vec<FuzzerResult>,
	#[serde(skip)]
	running: bool,
	#[serde(skip)]
	total: usize,
	#[serde(skip)]
	selected_result: Option<usize>,
	#[serde(skip)]
	cancel: Arc<AtomicBool>,
	#[serde(skip)]
	error: Option<String>,
	#[serde(skip)]
	last_cursor: Option<(usize, usize)>,
	#[serde(skip)]
	sort: Option<(FuzzerColumn, bool)>,
}

/// Returns the inner text of each `§…§` position in order. An unterminated trailing marker is
/// ignored (treated as literal), matching how you'd expect a half-typed template to behave.
fn fuzzer_positions(template: &str) -> Vec<String> {
	let segments: Vec<&str> = template.split(FUZZ_MARKER).collect();
	let count = segments.len().saturating_sub(1) / 2;
	(0..count).map(|k| segments[2 * k + 1].to_owned()).collect()
}

/// Rebuilds a request from the template, replacing each position via `replace(position_index,
/// original_inner_text)`. Literal text (including any stray unterminated marker) is preserved.
fn fuzzer_build(template: &str, mut replace: impl FnMut(usize, &str) -> String) -> String {
	let segments: Vec<&str> = template.split(FUZZ_MARKER).collect();
	let count = segments.len().saturating_sub(1) / 2;
	let mut out = String::new();
	for k in 0..count {
		out.push_str(segments[2 * k]);
		out.push_str(&replace(k, segments[2 * k + 1]));
	}
	for (index, segment) in segments.iter().enumerate().skip(2 * count) {
		if index > 2 * count {
			out.push(FUZZ_MARKER);
		}
		out.push_str(segment);
	}
	out
}

fn fuzz_url_encode(text: &str) -> String {
	let mut out = String::new();
	for byte in text.bytes() {
		if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
			out.push(byte as char);
		} else {
			out.push('%');
			out.push_str(&format!("{byte:02X}"));
		}
	}
	out
}

fn fuzz_byte_of_char(text: &str, char_index: usize) -> usize {
	text.char_indices().nth(char_index).map_or(text.len(), |(byte, _)| byte)
}

fn fuzzer_response_parts(outcome: std::io::Result<String>) -> (Option<u16>, usize, String, Option<String>) {
	match outcome {
		Ok(response) => {
			let status = response.lines().next().filter(|line| line.starts_with("HTTP/"))
				.and_then(|line| line.split_whitespace().nth(1)).and_then(|code| code.parse().ok());
			let length = response.len();
			(status, length, response, None)
		}
		Err(error) => (None, 0, String::new(), Some(error.to_string())),
	}
}

async fn fuzzer_run(command: FuzzerCommand, results: mpsc::Sender<FuzzerEvent>) {
	if let Some(recursive) = command.recursive {
		fuzzer_run_recursive(command.tab_id, command.scheme, recursive, command.cancel, &results).await;
		let _ = results.send(FuzzerEvent::Done { tab_id: command.tab_id });
		return;
	}
	for job in command.jobs {
		if command.cancel.load(Ordering::Relaxed) {
			break;
		}
		let started = std::time::Instant::now();
		let outcome = send_repeater_request(&command.scheme, &job.request).await;
		let duration_ms = started.elapsed().as_millis() as u64;
		let (status, length, response, error) = fuzzer_response_parts(outcome);
		let event = FuzzerEvent::Result {
			tab_id: command.tab_id,
			index: job.index,
			payloads: job.payloads,
			status,
			length,
			duration_ms,
			request: job.request,
			response,
			error,
		};
		if results.send(event).is_err() {
			return;
		}
	}
	let _ = results.send(FuzzerEvent::Done { tab_id: command.tab_id });
}

async fn fuzzer_run_recursive(tab_id: u64, scheme: String, recursive: FuzzerRecursive, cancel: Arc<AtomicBool>, results: &mpsc::Sender<FuzzerEvent>) {
	let regex = match regex::Regex::new(&recursive.regex) {
		Ok(regex) => regex,
		Err(error) => {
			let _ = results.send(FuzzerEvent::Result {
				tab_id, index: 0, payloads: vec![recursive.seed.clone()], status: None, length: 0,
				duration_ms: 0, request: String::new(), response: String::new(),
				error: Some(format!("Invalid grep regex: {error}")),
			});
			return;
		}
	};
	let mut current = recursive.seed.clone();
	for index in 0..recursive.max_count {
		if cancel.load(Ordering::Relaxed) { break; }
		if current.is_empty() && index > 0 { break; }
		let processed = {
			let combined = format!("{}{}{}", recursive.prefix, current, recursive.suffix);
			if recursive.url_encode { fuzz_url_encode(&combined) } else { combined }
		};
		let request = fuzzer_build(&recursive.template, |position, original| {
			if position == recursive.position { processed.clone() } else { original.to_owned() }
		});
		let started = std::time::Instant::now();
		let outcome = send_repeater_request(&scheme, &request).await;
		let duration_ms = started.elapsed().as_millis() as u64;
		let (status, length, response, error) = fuzzer_response_parts(outcome);
		let had_error = error.is_some();
		let next = regex.captures(&response)
			.and_then(|captures| captures.get(1).or_else(|| captures.get(0)))
			.map(|matched| matched.as_str().to_owned());
		let event = FuzzerEvent::Result {
			tab_id, index, payloads: vec![current.clone()], status, length, duration_ms,
			request, response, error,
		};
		if results.send(event).is_err() || had_error { break; }
		match next {
			Some(value) if !value.is_empty() => current = value,
			_ => break,
		}
	}
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct RepeaterAttempt {
	request: String,
	response: String,
	#[serde(default)]
	scheme: Option<String>,
	#[serde(default)]
	time: Option<i64>,
	#[serde(default)]
	duration_ms: Option<u64>,
	#[serde(default)]
	title: String,
	#[serde(skip)]
	started: Option<std::time::Instant>,
}

impl RepeaterAttempt {
	fn status(&self) -> Option<u16> {
		let line = self.response.lines().next()?;
		if !line.starts_with("HTTP/") { return None; }
		line.split_whitespace().nth(1)?.parse().ok()
	}

	fn summary(&self, position: usize) -> String {
		let time = self.time.and_then(|millis| chrono::Local.timestamp_millis_opt(millis).single()).map_or_else(|| "—".to_owned(), |time| time.format("%H:%M:%S").to_string());
		let status = self.status().map_or_else(|| "—".to_owned(), |status| status.to_string());
		let duration = self.duration_ms.map_or_else(String::new, |duration| format!(" · {duration} ms"));
		let base = format!("#{} · {status} · {time}{duration} · {} B", position + 1, self.response.len());
		if self.title.trim().is_empty() { base } else { format!("{} — {base}", self.title.trim()) }
	}
}

fn start_repeater_request(tab: &mut RepeaterTab, sender: &tokio::sync::mpsc::UnboundedSender<RepeaterCommand>) {
	if tab.loading { return; }
	tab.loading = true;
	tab.viewing = None;
	let request = tab.request.clone();
	tab.response = "Sending request…".to_owned();
	tab.attempts.push(RepeaterAttempt {
		request: request.clone(),
		response: "Request in progress…".to_owned(),
		scheme: Some(tab.scheme.clone()),
		time: Some(chrono::Utc::now().timestamp_millis()),
		duration_ms: None,
		title: String::new(),
		started: Some(std::time::Instant::now()),
	});
	let command = RepeaterCommand { id: tab.id, scheme: tab.scheme.clone(), request };
	if sender.send(command).is_err() {
		tab.loading = false;
		tab.response = "Could not start request.".to_owned();
		if let Some(attempt) = tab.attempts.last_mut() { attempt.response = tab.response.clone(); }
	}
}

#[derive(Clone, Serialize, Deserialize)]
struct RepeaterTab {
	id: u64,
	title: String,
	scheme: String,
	request: String,
	response: String,
	#[serde(default)]
	attempts: Vec<RepeaterAttempt>,
	#[serde(skip)]
	loading: bool,
	#[serde(skip)]
	viewing: Option<usize>,
	#[serde(skip)]
	graphql_schema: Option<GraphqlSchema>,
	#[serde(skip)]
	graphql_schema_key: usize,
	#[serde(skip)]
	graphql_view: bool,
	#[serde(skip)]
	graphql_query: String,
	#[serde(skip)]
	graphql_nav: Vec<String>,
}

/// One field of a GraphQL type. `type_name` is the display type (e.g. `[User!]!`); `type_base`
/// is the underlying named type, used to navigate into it in the schema explorer.
#[derive(Clone, Debug, Default)]
struct GraphqlField {
	name: String,
	args: Vec<String>,
	type_name: String,
	type_base: String,
}

/// A GraphQL schema learned from introspection: every type's fields plus the root operation type
/// names, so the explorer can drill from Query/Mutation into any return type by clicking.
#[derive(Clone, Debug, Default)]
struct GraphqlSchema {
	query_type: Option<String>,
	mutation_type: Option<String>,
	subscription_type: Option<String>,
	types: std::collections::BTreeMap<String, Vec<GraphqlField>>,
}

impl GraphqlSchema {
	fn fields_of(&self, type_name: &str) -> &[GraphqlField] {
		self.types.get(type_name).map(Vec::as_slice).unwrap_or(&[])
	}
	fn root_fields(&self, root: &Option<String>) -> &[GraphqlField] {
		root.as_ref().map(|name| self.fields_of(name)).unwrap_or(&[])
	}
	fn queries(&self) -> &[GraphqlField] { self.root_fields(&self.query_type) }
	fn mutations(&self) -> &[GraphqlField] { self.root_fields(&self.mutation_type) }
	fn subscriptions(&self) -> &[GraphqlField] { self.root_fields(&self.subscription_type) }
	fn type_count(&self) -> usize { self.types.len() }
}

/// A compact GraphQL introspection query, the same request Burp/GraphiQL send to learn a schema.
const GRAPHQL_INTROSPECTION: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { kind name fields(includeDeprecated: true) { name args { name type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";

/// Renders an introspection type reference (the nested kind/name/ofType shape) as a readable
/// type string, e.g. `[User!]!`.
fn graphql_render_type(value: &serde_json::Value) -> String {
	match value.get("kind").and_then(|k| k.as_str()) {
		Some("NON_NULL") => format!("{}!", graphql_render_type(value.get("ofType").unwrap_or(&serde_json::Value::Null))),
		Some("LIST") => format!("[{}]", graphql_render_type(value.get("ofType").unwrap_or(&serde_json::Value::Null))),
		_ => value.get("name").and_then(|n| n.as_str()).unwrap_or("?").to_owned(),
	}
}

/// The underlying named type behind any NON_NULL/LIST wrappers, for navigation.
fn graphql_base_type_name(value: &serde_json::Value) -> String {
	match value.get("kind").and_then(|k| k.as_str()) {
		Some("NON_NULL" | "LIST") => graphql_base_type_name(value.get("ofType").unwrap_or(&serde_json::Value::Null)),
		_ => value.get("name").and_then(|n| n.as_str()).unwrap_or("").to_owned(),
	}
}

/// Parses a GraphQL introspection response into every type's fields plus the root operation
/// names, so the explorer can navigate the whole schema.
fn parse_graphql_introspection(body: &str) -> Option<GraphqlSchema> {
	let root: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
	let schema = root.get("data").and_then(|d| d.get("__schema")).or_else(|| root.get("__schema"))?;
	let type_name = |key: &str| schema.get(key).and_then(|t| t.get("name")).and_then(|n| n.as_str()).map(str::to_owned);
	let types = schema.get("types").and_then(|t| t.as_array())?;
	let mut type_map: std::collections::BTreeMap<String, Vec<GraphqlField>> = std::collections::BTreeMap::new();
	for ty in types {
		let Some(name) = ty.get("name").and_then(|n| n.as_str()) else { continue; };
		if name.starts_with("__") { continue; }
		let Some(fields) = ty.get("fields").and_then(|f| f.as_array()) else { continue; };
		let parsed = fields.iter().map(|field| {
			let args = field.get("args").and_then(|a| a.as_array()).map(|args| args.iter().map(|arg| {
				let arg_name = arg.get("name").and_then(|n| n.as_str()).unwrap_or("");
				let arg_type = arg.get("type").map(graphql_render_type).unwrap_or_default();
				format!("{arg_name}: {arg_type}")
			}).collect()).unwrap_or_default();
			GraphqlField {
				name: field.get("name").and_then(|n| n.as_str()).unwrap_or("").to_owned(),
				args,
				type_name: field.get("type").map(graphql_render_type).unwrap_or_default(),
				type_base: field.get("type").map(graphql_base_type_name).unwrap_or_default(),
			}
		}).collect();
		type_map.insert(name.to_owned(), parsed);
	}
	Some(GraphqlSchema {
		query_type: type_name("queryType"),
		mutation_type: type_name("mutationType"),
		subscription_type: type_name("subscriptionType"),
		types: type_map,
	})
}

/// Re-indents a GraphQL query so nested selection sets and fields are readable. Not a full
/// parser, but brace/paren aware: one field per line inside selection sets, arguments kept inline.
fn format_graphql_query(query: &str) -> String {
	let specials = ['{', '}', '(', ')', ':', ','];
	let mut tokens: Vec<String> = Vec::new();
	let mut current = String::new();
	let mut in_string = false;
	for c in query.chars() {
		if in_string {
			current.push(c);
			if c == '"' { tokens.push(std::mem::take(&mut current)); in_string = false; }
			continue;
		}
		if c == '"' {
			if !current.is_empty() { tokens.push(std::mem::take(&mut current)); }
			current.push(c);
			in_string = true;
		} else if c.is_whitespace() {
			if !current.is_empty() { tokens.push(std::mem::take(&mut current)); }
		} else if specials.contains(&c) {
			if !current.is_empty() { tokens.push(std::mem::take(&mut current)); }
			tokens.push(c.to_string());
		} else {
			current.push(c);
		}
	}
	if !current.is_empty() { tokens.push(current); }

	let mut out = String::new();
	let mut brace = 0usize;
	let mut paren = 0usize;
	let indent = |out: &mut String, brace: usize| { out.push('\n'); for _ in 0..brace { out.push_str("  "); } };
	for i in 0..tokens.len() {
		let token = tokens[i].as_str();
		let prev = i.checked_sub(1).map(|p| tokens[p].as_str());
		match token {
			"{" => {
				while out.ends_with(' ') { out.pop(); }
				if !out.is_empty() && !out.ends_with('\n') { out.push(' '); }
				out.push('{');
				brace += 1;
				indent(&mut out, brace);
			}
			"}" => {
				brace = brace.saturating_sub(1);
				while out.ends_with(' ') { out.pop(); }
				if !out.ends_with('\n') { out.push('\n'); }
				for _ in 0..brace { out.push_str("  "); }
				out.push('}');
			}
			"(" => { paren += 1; out.push('('); }
			")" => { paren = paren.saturating_sub(1); out.push(')'); }
			":" => { out.push_str(": "); }
			"," => { if paren > 0 { out.push_str(", "); } }
			_ => {
				if paren == 0 && brace >= 1 && !matches!(prev, Some("{") | Some(":")) && !out.ends_with('\n') {
					while out.ends_with(' ') { out.pop(); }
					indent(&mut out, brace);
				} else if paren > 0 || brace == 0 {
					if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') && !out.ends_with('(') { out.push(' '); }
				}
				out.push_str(token);
			}
		}
	}
	while out.ends_with('\n') || out.ends_with(' ') { out.pop(); }
	out
}

/// Returns the body of a raw HTTP request (everything after the header/body separator).
fn http_request_body(request: &str) -> &str {
	request.split_once("\r\n\r\n").or_else(|| request.split_once("\n\n")).map_or("", |(_, body)| body)
}

/// Replaces a raw HTTP request's body, refreshing Content-Length and normalizing CRLFs.
fn set_http_request_body(request: &str, body: &str) -> String {
	let normalized = request.replace("\r\n", "\n");
	let head = normalized.split_once("\n\n").map_or(normalized.as_str(), |(head, _)| head);
	let mut lines: Vec<String> = head.lines()
		.filter(|line| !line.to_ascii_lowercase().starts_with("content-length:"))
		.map(str::to_owned)
		.collect();
	lines.push(format!("Content-Length: {}", body.len()));
	format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

/// Pulls the GraphQL query text out of a request body, whether it's a JSON `{"query": "..."}`
/// envelope or a raw query document.
fn graphql_query_from_body(body: &str) -> Option<String> {
	let trimmed = body.trim();
	if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
		if let Some(query) = value.get("query").and_then(|q| q.as_str()) {
			return Some(query.to_owned());
		}
	}
	let starts = trimmed.trim_start_matches('#');
	if starts.starts_with('{') || starts.starts_with("query") || starts.starts_with("mutation") || starts.starts_with("subscription") || starts.starts_with("fragment") {
		return Some(trimmed.to_owned());
	}
	None
}

/// True when a request body looks like GraphQL (so the Repeater offers its GraphQL tools).
fn body_is_graphql(body: &str) -> bool {
	graphql_query_from_body(body).is_some()
}

/// Wraps a GraphQL query document in the standard JSON POST envelope.
fn graphql_json_body(query: &str) -> String {
	serde_json::json!({ "query": query }).to_string()
}

/// Appends a field into a GraphQL query draft (just before the final selection-set close), then
/// re-pretty-prints it. A flat insert — a quick scaffold for click-to-build exploration.
fn graphql_insert_field(query: &str, field: &str) -> String {
	let base = if query.trim().is_empty() {
		format!("query {{ {field} }}")
	} else if let Some(index) = query.rfind('}') {
		let mut scaffold = query.to_owned();
		scaffold.insert_str(index, &format!(" {field} "));
		scaffold
	} else {
		format!("{query} {field}")
	};
	format_graphql_query(&base)
}

/// Forces a request to be a `POST` with a JSON Content-Type, so a GraphQL body will be accepted.
fn ensure_graphql_post(request: &str) -> String {
	let normalized = request.replace("\r\n", "\n");
	let (head, body) = normalized.split_once("\n\n").unwrap_or((normalized.as_str(), ""));
	let mut lines: Vec<String> = head.lines().map(str::to_owned).collect();
	if let Some(first) = lines.first_mut() {
		let rest: Vec<&str> = first.split(' ').skip(1).collect();
		let mut line = format!("POST {}", rest.join(" "));
		if !line.contains("HTTP/") { line.push_str(" HTTP/1.1"); }
		*first = line;
	}
	if !lines.iter().any(|line| line.to_ascii_lowercase().starts_with("content-type:")) {
		lines.insert(1.min(lines.len()), "Content-Type: application/json".to_owned());
	}
	format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

#[derive(Clone, Serialize, Deserialize)]
struct ProjectTrafficEntry {
	kind: String,
	summary: String,
	detail: String,
	scheme: Option<String>,
	#[serde(default)]
	meta: TrafficMeta,
	#[serde(default)]
	note: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct ProjectFile {
	version: u32,
	server: String,
	port: u16,
	intercepting: bool,
	history_layout: HistoryLayout,
	active_tab: AppTab,
	traffic: Vec<ProjectTrafficEntry>,
	selected: Option<usize>,
	repeater_tabs: Vec<RepeaterTab>,
	selected_repeater: Option<u64>,
	next_repeater_id: u64,
	#[serde(default)]
	scope: TargetScope,
	#[serde(default, skip_serializing)]
	show_only_in_scope: bool,
	#[serde(default, skip_serializing)]
	search_filter: SearchFilter,
	#[serde(default, skip_serializing)]
	status_filter: StatusFilter,
	#[serde(default)]
	history_filter: Option<TrafficFilter>,
	#[serde(default)]
	scope_filter: TrafficFilter,
	#[serde(default = "default_history_columns")]
	history_columns: Vec<ColumnSetting>,
	#[serde(default)]
	scope_view: ScopeView,
	#[serde(default)]
	colors: ColorSettings,
	/// Per-request manual color highlights, keyed by traffic index (stable across save/load).
	#[serde(default)]
	manual_colors: BTreeMap<usize, [u8; 3]>,
	#[serde(default)]
	spider: SpiderSettings,
	#[serde(default)]
	websockets: Vec<WsSession>,
	#[serde(default)]
	alert_settings: AlertSettings,
	#[serde(default)]
	alerts: Vec<ScopeAlert>,
	#[serde(default)]
	dismissed_alerts: BTreeSet<String>,
	#[serde(default)]
	saved_searches: Vec<SavedSearch>,
	#[serde(default)]
	codec_input: String,
	#[serde(default)]
	codec_input_format: DataFormat,
	#[serde(default)]
	codec_output_format: DataFormat,
	#[serde(default)]
	codec_recipe: Vec<CodecOp>,

	#[serde(default)]
	hooker_session: Option<HookerSessionState>,
	#[serde(default)]
	hooker_interactions: Vec<HookerInteraction>,
	#[serde(default)]
	crtsh_enabled: bool,
	#[serde(default)]
	crtsh_findings: Vec<(String, String, i64)>,
	#[serde(default)]
	crtsh_dismissed: HashSet<String>,
	#[serde(default)]
	match_replace_rules: Vec<MatchReplaceRule>,
	#[serde(default)]
	issues: Vec<Issue>,
	#[serde(default)]
	next_issue_id: u64,
	#[serde(default)]
	fuzzer_tabs: Vec<FuzzerTab>,
	#[serde(default)]
	next_fuzzer_id: u64,
	#[serde(default)]
	plugins: Vec<(String, bool)>,
	#[serde(default)]
	settings: Settings,
	/// Optional modules enabled for this project. `None` (older projects) means "all enabled".
	#[serde(default)]
	enabled_modules: Option<Vec<AppTab>>,
}

/// A portable bundle of just the *configuration* — no captured traffic, issues, repeater tabs or
/// other per-target data. Saved and loaded independently of projects so a preferred setup (limits,
/// endpoints, hotkeys, colors, columns, alerts, match-&-replace, enabled modules…) can be reused
/// across projects. Stored as plain JSON under the app's `configs` directory.
#[derive(Clone, Serialize, Deserialize)]
struct ConfigBundle {
	version: u32,
	#[serde(default)]
	server: String,
	#[serde(default)]
	port: u16,
	#[serde(default)]
	history_layout: HistoryLayout,
	#[serde(default)]
	scope_view: ScopeView,
	#[serde(default)]
	settings: Settings,
	#[serde(default = "default_history_columns")]
	history_columns: Vec<ColumnSetting>,
	#[serde(default)]
	colors: ColorSettings,
	#[serde(default)]
	spider: SpiderSettings,
	#[serde(default)]
	alert_settings: AlertSettings,
	#[serde(default)]
	match_replace_rules: Vec<MatchReplaceRule>,
	#[serde(default)]
	saved_searches: Vec<SavedSearch>,
	#[serde(default)]
	enabled_modules: Option<Vec<AppTab>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InterceptPhase {
	Request,
	Response,
}

struct InterceptItem {
	id: u64,
	title: String,
	phase: InterceptPhase,
	scheme: &'static str,
	content: String,
	continuation: tokio::sync::oneshot::Sender<InterceptDecision>,
}

#[derive(Debug)]
enum InterceptDecision {
	Forward(String),
	Drop,
}

#[derive(Clone)]
struct InterceptContext {
	sender: mpsc::Sender<InterceptItem>,
	enabled: Arc<AtomicBool>,
	next_id: Arc<AtomicU64>,
	websocket: Option<mpsc::Sender<WsEvent>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum MrTarget {
	#[default] Both,
	Request,
	Response,
}
impl MrTarget {
	fn label(self) -> &'static str {
		match self { MrTarget::Both => "Both", MrTarget::Request => "Req", MrTarget::Response => "Resp" }
	}
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum MrPart {
	#[default] All,
	FirstLine,
	Headers,
	Body,
}
impl MrPart {
	fn label(self) -> &'static str {
		match self { MrPart::All => "All", MrPart::FirstLine => "First line", MrPart::Headers => "Headers", MrPart::Body => "Body" }
	}
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum MrComponentKind {
	#[default] Literal,   // fixed text
	MatchText,            // the matched string
	Counter,              // auto-increment integer
	RandInt,              // random int in [text .. text2]
	Uuid,                 // UUID v4
	Timestamp,            // unix ms timestamp
	RandStr,              // random alphanum of length = text (default 8)
	ListItem,             // cycle through newline-separated list in text2
}
impl MrComponentKind {
	fn label(self) -> &'static str {
		match self {
			Self::Literal => "Literal", Self::MatchText => "Match", Self::Counter => "Counter",
			Self::RandInt => "RandInt", Self::Uuid => "UUID", Self::Timestamp => "Timestamp",
			Self::RandStr => "RandStr", Self::ListItem => "List",
		}
	}
	fn needs_text(self) -> bool {
		matches!(self, Self::Literal | Self::RandInt | Self::RandStr)
	}
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct MrComponent {
	kind: MrComponentKind,
	text: String,    // Literal: the text; RandInt: min; RandStr: length
	text2: String,   // RandInt: max; ListItem: newline-separated values
	#[serde(default)]
	counter: MrCounter,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum MrCondition {
	#[default] Always,
	Contains, NotContains, MatchesRegex, StatusCode,
}
impl MrCondition {
	fn label(self) -> &'static str {
		match self {
			Self::Always => "Always", Self::Contains => "Contains", Self::NotContains => "Not contains",
			Self::MatchesRegex => "Regex", Self::StatusCode => "Status code",
		}
	}
	fn needs_str(self) -> bool { !matches!(self, Self::Always) }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum MrPostProcess {
	#[default] None,
	Base64Encode, UrlEncode, HexEncode, Sha256Hex,
}
impl MrPostProcess {
	fn label(self) -> &'static str {
		match self {
			Self::None => "None", Self::Base64Encode => "Base64", Self::UrlEncode => "URL enc",
			Self::HexEncode => "Hex", Self::Sha256Hex => "SHA-256",
		}
	}
}

/// Per-rule cycling counter shared between UI and proxy thread via Arc.
/// Serialises as 0 and always compares equal so MatchReplaceRule can derive PartialEq.
#[derive(Clone, Debug)]
struct MrCounter(std::sync::Arc<std::sync::atomic::AtomicU64>);
impl Default for MrCounter {
	fn default() -> Self { Self(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0))) }
}
impl PartialEq for MrCounter { fn eq(&self, _: &Self) -> bool { true } }
impl serde::Serialize for MrCounter {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(0) }
}
impl<'de> serde::Deserialize<'de> for MrCounter {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		let _ = u64::deserialize(d)?;
		Ok(Self::default())
	}
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct MatchReplaceRule {
	enabled: bool,
	target: MrTarget,
	part: MrPart,
	is_regex: bool,
	match_str: String,
	// ── replacement pipeline ──
	#[serde(default)]
	components: Vec<MrComponent>,
	// ── condition ──
	condition: MrCondition,
	condition_str: String,
	// ── final encoding applied to the concatenated replacement ──
	post_process: MrPostProcess,
	comment: String,
	// ── ui state (not serialised) ──
	#[serde(skip)]
	expanded: bool,
}

static WS_SESSION_IDS: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum WsDirection {
	#[default] ToServer,
	ToClient,
}

impl WsDirection {
	fn label(self) -> &'static str {
		match self {
			WsDirection::ToServer => "⬆ To server",
			WsDirection::ToClient => "⬇ To client",
		}
	}

	fn color(self) -> egui::Color32 {
		match self {
			WsDirection::ToServer => egui::Color32::from_rgb(100, 181, 246),
			WsDirection::ToClient => egui::Color32::from_rgb(129, 199, 132),
		}
	}
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct WsMessage {
	direction: WsDirection,
	opcode: u8,
	length: usize,
	text: String,
	binary: bool,
	time: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct WsSession {
	id: u64,
	url: String,
	request: String,
	response: String,
	status: Option<u16>,
	opened: i64,
	closed: Option<i64>,
	#[serde(default)]
	messages: Vec<WsMessage>,
	#[serde(default)]
	meta: TrafficMeta,
}

#[derive(Debug)]
enum WsEvent {
	Opened { id: u64, url: String, request: String, response: String, status: Option<u16>, time: i64, meta: TrafficMeta },
	Message { id: u64, direction: WsDirection, opcode: u8, length: usize, payload: Vec<u8>, time: i64 },
	Closed { id: u64, time: i64 },
}

fn ws_opcode_name(opcode: u8) -> String {
	match opcode {
		1 => "Text".to_owned(),
		2 => "Binary".to_owned(),
		8 => "Close".to_owned(),
		9 => "Ping".to_owned(),
		10 => "Pong".to_owned(),
		other => format!("0x{other:x}"),
	}
}

fn hex_dump(bytes: &[u8]) -> String {
	let mut dump = String::new();
	for (line, chunk) in bytes.chunks(16).take(256).enumerate() {
		let hex: Vec<String> = chunk.iter().map(|byte| format!("{byte:02x}")).collect();
		let ascii: String = chunk.iter().map(|&byte| if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' }).collect();
		dump.push_str(&format!("{:08x}  {:<47}  |{ascii}|\n", line * 16, hex.join(" ")));
	}
	if bytes.len() > 4096 { dump.push_str(&format!("… {} more bytes\n", bytes.len() - 4096)); }
	dump
}

fn websocket_payload_text(opcode: u8, payload: &[u8]) -> String {
	match opcode {
		2 => hex_dump(payload),
		8 if payload.len() >= 2 => {
			let code = u16::from_be_bytes([payload[0], payload[1]]);
			let reason = String::from_utf8_lossy(&payload[2..]);
			if reason.is_empty() { format!("Close code {code}") } else { format!("Close code {code}: {reason}") }
		}
		_ => String::from_utf8_lossy(payload).into_owned(),
	}
}

fn is_websocket_upgrade(headers: &[String]) -> bool {
	headers.iter().any(|line| line.split_once(':').is_some_and(|(name, value)| name.trim().eq_ignore_ascii_case("upgrade") && value.trim().eq_ignore_ascii_case("websocket")))
}

async fn relay_websocket_frames<R, W>(reader: &mut R, writer: &mut W, direction: WsDirection, id: u64, events: &Option<mpsc::Sender<WsEvent>>) -> std::io::Result<()>
where
	R: AsyncReadExt + Unpin,
	W: AsyncWriteExt + Unpin,
{
	let mut fragments: Vec<u8> = Vec::new();
	let mut fragment_opcode = 0;
	let emit = |opcode: u8, payload: Vec<u8>| {
		if let Some(events) = events {
			let length = payload.len();
			let payload = if payload.len() > 256 * 1024 { payload[..256 * 1024].to_vec() } else { payload };
			let _ = events.send(WsEvent::Message { id, direction, opcode, length, payload, time: chrono::Utc::now().timestamp_millis() });
		}
	};
	loop {
		let mut header = [0u8; 2];
		match reader.read_exact(&mut header).await {
			Ok(_) => {}
			Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
			Err(error) => return Err(error),
		}
		let fin = header[0] & 0x80 != 0;
		let opcode = header[0] & 0x0f;
		let masked = header[1] & 0x80 != 0;
		let mut raw = header.to_vec();
		let mut length = u64::from(header[1] & 0x7f);
		if length == 126 {
			let mut extended = [0u8; 2];
			reader.read_exact(&mut extended).await?;
			raw.extend_from_slice(&extended);
			length = u64::from(u16::from_be_bytes(extended));
		} else if length == 127 {
			let mut extended = [0u8; 8];
			reader.read_exact(&mut extended).await?;
			raw.extend_from_slice(&extended);
			length = u64::from_be_bytes(extended);
		}
		if length > 64 * 1024 * 1024 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "WebSocket frame too large")); }
		let mut mask = [0u8; 4];
		if masked {
			reader.read_exact(&mut mask).await?;
			raw.extend_from_slice(&mask);
		}
		let mut payload = vec![0u8; length as usize];
		reader.read_exact(&mut payload).await?;
		writer.write_all(&raw).await?;
		writer.write_all(&payload).await?;
		writer.flush().await?;
		if masked {
			for (position, byte) in payload.iter_mut().enumerate() { *byte ^= mask[position % 4]; }
		}
		match opcode {
			0 => {
				fragments.extend_from_slice(&payload);
				if fin { emit(fragment_opcode, std::mem::take(&mut fragments)); }
			}
			1 | 2 if !fin => {
				fragment_opcode = opcode;
				fragments = payload;
			}
			_ => emit(opcode, payload),
		}
	}
}

async fn proxy_websocket<C, U>(
	client: &mut C,
	upstream: &mut U,
	method: &str,
	path: &str,
	version: &str,
	request_headers: &[String],
	tunnel: Option<(&str, u16)>,
	intercept: &InterceptContext,
	meta: TrafficMeta,
) -> std::io::Result<bool>
where
	C: AsyncReadExt + AsyncWriteExt + Unpin,
	U: AsyncReadExt + AsyncWriteExt + Unpin,
{
	let mut forwarded = format!("{method} {path} {version}\r\n");
	for line in request_headers {
		let name = line.split_once(':').map_or("", |(name, _)| name.trim());
		if ["proxy-connection", "connection", "sec-websocket-extensions"].iter().any(|skip| name.eq_ignore_ascii_case(skip)) { continue; }
		forwarded.push_str(line);
		forwarded.push_str("\r\n");
	}
	forwarded.push_str("Connection: Upgrade\r\n\r\n");
	upstream.write_all(forwarded.as_bytes()).await?;
	upstream.flush().await?;
	let Some(head) = read_http_head(upstream, 64 * 1024).await? else { return Ok(false); };
	let response = String::from_utf8_lossy(&head).into_owned();
	let status = response.split_whitespace().nth(1).and_then(|code| code.parse::<u16>().ok());
	client.write_all(&head).await?;
	let host = request_headers.iter().find_map(|line| {
		let (name, value) = line.split_once(':')?;
		name.trim().eq_ignore_ascii_case("host").then(|| value.trim().to_owned())
	}).or_else(|| tunnel.map(|(host, port)| format_server_port(host, port))).unwrap_or_default();
	let scheme = if tunnel.is_some() { "wss" } else { "ws" };
	let id = WS_SESSION_IDS.fetch_add(1, Ordering::SeqCst);
	if let Some(events) = &intercept.websocket {
		let _ = events.send(WsEvent::Opened {
			id,
			url: format!("{scheme}://{host}{path}"),
			request: forwarded,
			response,
			status,
			time: chrono::Utc::now().timestamp_millis(),
			meta,
		});
	}
	if status != Some(101) {
		let body = read_http_body(upstream, &head, true).await.unwrap_or_default();
		client.write_all(&body).await?;
		if let Some(events) = &intercept.websocket { let _ = events.send(WsEvent::Closed { id, time: chrono::Utc::now().timestamp_millis() }); }
		return Ok(false);
	}
	client.flush().await?;
	let (mut client_read, mut client_write) = tokio::io::split(client);
	let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
	let result = tokio::select! {
		result = relay_websocket_frames(&mut client_read, &mut upstream_write, WsDirection::ToServer, id, &intercept.websocket) => result,
		result = relay_websocket_frames(&mut upstream_read, &mut client_write, WsDirection::ToClient, id, &intercept.websocket) => result,
	};
	if let Some(events) = &intercept.websocket { let _ = events.send(WsEvent::Closed { id, time: chrono::Utc::now().timestamp_millis() }); }
	result.map(|_| false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum AppTab {
	History,
	Repeater,
	Intercept,
	Scope,
	WebSockets,
	Codec,
	Hooker,
	Issues,
	Fuzzer,
	Miner,
	Plugins,
}

impl AppTab {
	/// Optional modules the user can enable/disable per project (everything but the three core tabs).
	const OPTIONAL: [AppTab; 8] = [
		AppTab::Repeater, AppTab::Fuzzer, AppTab::Hooker, AppTab::WebSockets,
		AppTab::Codec, AppTab::Issues, AppTab::Miner, AppTab::Plugins,
	];
	/// The always-on core modules.
	fn is_mandatory(self) -> bool {
		matches!(self, AppTab::History | AppTab::Scope | AppTab::Intercept)
	}
	fn module_name(self) -> &'static str {
		match self {
			AppTab::History => "History",
			AppTab::Repeater => "Repeater",
			AppTab::Intercept => "Intercept",
			AppTab::Scope => "Scope",
			AppTab::WebSockets => "WebSockets",
			AppTab::Codec => "Codec",
			AppTab::Hooker => "Webhooker",
			AppTab::Issues => "Issues",
			AppTab::Fuzzer => "Fuzzer",
			AppTab::Miner => "Miner",
			AppTab::Plugins => "Plugins",
		}
	}
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct TargetScope {
	include: Vec<String>,
	exclude: Vec<String>,
}

impl TargetScope {
	fn contains_url(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
		let matches = |rule: &String| scope_rule_matches(rule, scheme, host, port, path);
		self.include.iter().any(matches) && !self.exclude.iter().any(matches)
	}

	fn contains(&self, request: &TrafficEntry) -> bool {
		if request.kind != "Request" { return false; }
		let (_, host, port, endpoint) = App::request_columns(request);
		let scheme = request.scheme.unwrap_or("http");
		let matches = |rule: &String| scope_rule_matches(rule, scheme, &host, port, &endpoint);
		self.include.iter().any(matches) && !self.exclude.iter().any(matches)
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum HistoryColumn {
	Verb,
	Domain,
	StatusCode,
	Size,
	Endpoint,
	Params,
	MimeType,
	Tls,
	IpAddress,
	Time,
	ListenerPort,
	Note,
}

/// Sort direction for the History table when a column header has been clicked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SortDir {
	Asc,
	Desc,
}

impl HistoryColumn {
	const ALL: [HistoryColumn; 12] = [
		HistoryColumn::Verb,
		HistoryColumn::Domain,
		HistoryColumn::StatusCode,
		HistoryColumn::Size,
		HistoryColumn::Endpoint,
		HistoryColumn::Params,
		HistoryColumn::MimeType,
		HistoryColumn::Tls,
		HistoryColumn::IpAddress,
		HistoryColumn::Time,
		HistoryColumn::ListenerPort,
		HistoryColumn::Note,
	];

	fn title(self) -> &'static str {
		match self {
			HistoryColumn::Verb => "Verb",
			HistoryColumn::Domain => "Domain",
			HistoryColumn::StatusCode => "Status Code",
			HistoryColumn::Size => "Size",
			HistoryColumn::Endpoint => "Endpoint",
			HistoryColumn::Params => "Params",
			HistoryColumn::MimeType => "MIME Type",
			HistoryColumn::Tls => "TLS",
			HistoryColumn::IpAddress => "IP Address",
			HistoryColumn::Time => "Time",
			HistoryColumn::ListenerPort => "Listener Port",
			HistoryColumn::Note => "Note",
		}
	}

	/// Sensible initial width (px) for the column in the History table; the user can drag to resize.
	fn default_width(self) -> f32 {
		match self {
			HistoryColumn::Verb => 58.0,
			HistoryColumn::StatusCode => 70.0,
			HistoryColumn::Size => 70.0,
			HistoryColumn::Tls => 48.0,
			HistoryColumn::ListenerPort => 80.0,
			HistoryColumn::Params => 70.0,
			HistoryColumn::MimeType => 110.0,
			HistoryColumn::IpAddress => 120.0,
			HistoryColumn::Time => 150.0,
			HistoryColumn::Note => 140.0,
			HistoryColumn::Domain => 190.0,
			HistoryColumn::Endpoint => 280.0,
		}
	}
}

fn default_history_column_width() -> f32 { 130.0 }

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
struct ColumnSetting {
	column: HistoryColumn,
	visible: bool,
	#[serde(default = "default_history_column_width")]
	width: f32,
}

fn default_history_columns() -> Vec<ColumnSetting> {
	HistoryColumn::ALL.iter().map(|&column| ColumnSetting { column, visible: true, width: column.default_width() }).collect()
}

fn normalize_history_columns(columns: Vec<ColumnSetting>) -> Vec<ColumnSetting> {
	let mut normalized: Vec<ColumnSetting> = Vec::new();
	for setting in columns {
		if !normalized.iter().any(|existing| existing.column == setting.column) { normalized.push(setting); }
	}
	for column in HistoryColumn::ALL {
		if !normalized.iter().any(|existing| existing.column == column) { normalized.push(ColumnSetting { column, visible: false, width: column.default_width() }); }
	}
	if !normalized.iter().any(|setting| setting.visible) { return default_history_columns(); }
	normalized
}

#[derive(Debug, PartialEq)]
struct HistoryRow {
	verb: String,
	domain: String,
	status: String,
	size: String,
	endpoint: String,
	params: bool,
	mime_type: String,
	tls: bool,
	ip_address: String,
	time: String,
	listener_port: String,
	note: String,
}

impl HistoryRow {
	fn value(&self, column: HistoryColumn) -> String {
		let check = |value: bool| if value { "✔".to_owned() } else { String::new() };
		match column {
			HistoryColumn::Verb => self.verb.clone(),
			HistoryColumn::Domain => self.domain.clone(),
			HistoryColumn::StatusCode => self.status.clone(),
			HistoryColumn::Size => self.size.clone(),
			HistoryColumn::Endpoint => self.endpoint.clone(),
			HistoryColumn::Params => check(self.params),
			HistoryColumn::MimeType => self.mime_type.clone(),
			HistoryColumn::Tls => check(self.tls),
			HistoryColumn::IpAddress => self.ip_address.clone(),
			HistoryColumn::Time => self.time.clone(),
			HistoryColumn::ListenerPort => self.listener_port.clone(),
			HistoryColumn::Note => self.note.clone(),
		}
	}
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct SearchFilter {
	term: String,
	regex: bool,
	case_sensitive: bool,
	negative: bool,
	#[serde(default)]
	highlight: bool,
}

impl SearchFilter {
	fn compile(&self) -> Result<Option<regex::Regex>, String> {
		if !self.regex || self.term.is_empty() { return Ok(None); }
		regex::RegexBuilder::new(&self.term)
			.case_insensitive(!self.case_sensitive)
			.build()
			.map(Some)
			.map_err(|error| format!("Invalid regex: {error}"))
	}

	fn highlight_regex(&self) -> Option<regex::Regex> {
		if !self.highlight || self.term.is_empty() { return None; }
		let pattern = if self.regex { self.term.clone() } else { regex::escape(&self.term) };
		regex::RegexBuilder::new(&pattern).case_insensitive(!self.case_sensitive).build().ok()
	}

	fn matches(&self, compiled: Option<&regex::Regex>, text: &str) -> bool {
		if self.term.is_empty() { return true; }
		let found = match compiled {
			Some(regex) => regex.is_match(text),
			None if self.case_sensitive => text.contains(&self.term),
			None => text.to_lowercase().contains(&self.term.to_lowercase()),
		};
		found != self.negative
	}
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct StatusFilter {
	include: String,
	exclude: String,
}

impl StatusFilter {
	fn parse(text: &str) -> Result<Vec<(u16, u16)>, String> {
		text.split(',').map(str::trim).filter(|token| !token.is_empty()).map(|token| {
			let invalid = || format!("Invalid status code: {token}");
			let lower = token.to_ascii_lowercase();
			if let Some(class) = lower.strip_suffix("xx").filter(|class| class.len() == 1) {
				let class: u16 = class.parse().map_err(|_| invalid())?;
				return Ok((class * 100, class * 100 + 99));
			}
			if let Some((start, end)) = token.split_once('-') {
				let start: u16 = start.trim().parse().map_err(|_| invalid())?;
				let end: u16 = end.trim().parse().map_err(|_| invalid())?;
				return if start <= end { Ok((start, end)) } else { Err(invalid()) };
			}
			let code: u16 = token.parse().map_err(|_| invalid())?;
			Ok((code, code))
		}).collect()
	}

	fn validate(&self) -> Result<(), String> {
		Self::parse(&self.include)?;
		Self::parse(&self.exclude)?;
		Ok(())
	}

	fn is_active(&self) -> bool {
		!self.include.trim().is_empty() || !self.exclude.trim().is_empty()
	}

	fn matches(&self, status: Option<u16>) -> bool {
		let contains = |ranges: &[(u16, u16)]| status.is_some_and(|status| ranges.iter().any(|(start, end)| (*start..=*end).contains(&status)));
		let include = Self::parse(&self.include).unwrap_or_default();
		let exclude = Self::parse(&self.exclude).unwrap_or_default();
		(include.is_empty() || contains(&include)) && !contains(&exclude)
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum MimeCategory {
	Html,
	Script,
	Xml,
	Css,
	OtherText,
	Images,
	Flash,
	OtherBinary,
}

impl MimeCategory {
	const ALL: [MimeCategory; 8] = [
		MimeCategory::Html,
		MimeCategory::Script,
		MimeCategory::Xml,
		MimeCategory::Css,
		MimeCategory::OtherText,
		MimeCategory::Images,
		MimeCategory::Flash,
		MimeCategory::OtherBinary,
	];

	fn title(self) -> &'static str {
		match self {
			MimeCategory::Html => "HTML",
			MimeCategory::Script => "Script",
			MimeCategory::Xml => "XML",
			MimeCategory::Css => "CSS",
			MimeCategory::OtherText => "Other text",
			MimeCategory::Images => "Images",
			MimeCategory::Flash => "Flash",
			MimeCategory::OtherBinary => "Other binary",
		}
	}

	fn from_content_type(content_type: &str) -> MimeCategory {
		let essence = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
		let (top, sub) = essence.split_once('/').unwrap_or((essence.as_str(), ""));
		match (top, sub) {
			("image", _) => MimeCategory::Images,
			(_, "html" | "xhtml+xml") => MimeCategory::Html,
			(_, sub) if sub.contains("javascript") || sub.contains("ecmascript") || sub == "json" || sub.ends_with("+json") => MimeCategory::Script,
			(_, "css") => MimeCategory::Css,
			(_, sub) if sub == "xml" || sub.ends_with("+xml") => MimeCategory::Xml,
			(_, "x-shockwave-flash") => MimeCategory::Flash,
			("text", _) => MimeCategory::OtherText,
			_ => MimeCategory::OtherBinary,
		}
	}
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct MimeFilter {
	hidden: Vec<MimeCategory>,
}

impl Default for MimeFilter {
	fn default() -> Self {
		MimeFilter { hidden: vec![MimeCategory::Css, MimeCategory::Images, MimeCategory::OtherBinary] }
	}
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct ExtensionFilter {
	show_only_enabled: bool,
	show_only: String,
	hide_enabled: bool,
	hide: String,
}

impl Default for ExtensionFilter {
	fn default() -> Self {
		ExtensionFilter {
			show_only_enabled: false,
			show_only: "asp,aspx,jsp,php".to_owned(),
			hide_enabled: false,
			hide: "js,gif,jpg,png,css".to_owned(),
		}
	}
}

impl ExtensionFilter {
	fn list(text: &str) -> Vec<String> {
		text.split(',').map(|extension| extension.trim().trim_start_matches('.').to_ascii_lowercase()).filter(|extension| !extension.is_empty()).collect()
	}

	fn is_active(&self) -> bool {
		self.show_only_enabled || self.hide_enabled
	}

	fn matches(&self, path: &str) -> bool {
		let last = path.split(['?', '#']).next().unwrap_or_default().rsplit('/').next().unwrap_or_default();
		let extension = last.rsplit_once('.').map(|(_, extension)| extension.to_ascii_lowercase());
		let listed = |text: &str| extension.as_ref().is_some_and(|extension| Self::list(text).contains(extension));
		if self.show_only_enabled && !Self::list(&self.show_only).is_empty() && !listed(&self.show_only) { return false; }
		!(self.hide_enabled && listed(&self.hide))
	}
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct TrafficFilter {
	show_only_in_scope: bool,
	only_with_parameters: bool,
	hide_without_response: bool,
	search: SearchFilter,
	status: StatusFilter,
	mime: MimeFilter,
	extension: ExtensionFilter,
}

struct ActiveFilter {
	filter: TrafficFilter,
	search_regex: Option<regex::Regex>,
	highlight_regex: Option<regex::Regex>,
}

impl ActiveFilter {
	fn new(filter: TrafficFilter) -> Self {
		ActiveFilter {
			search_regex: filter.search.compile().ok().flatten(),
			highlight_regex: filter.search.highlight_regex(),
			filter,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ColorRuleKind {
	DomainAuto,
	Domain,
	UrlRegex,
	RequestRegex,
	ResponseRegex,
	StatusCode,
	MimeType,
	Method,
	Extension,
	InScope,
	HasParameters,
}

impl ColorRuleKind {
	const ALL: [ColorRuleKind; 11] = [
		ColorRuleKind::DomainAuto,
		ColorRuleKind::Domain,
		ColorRuleKind::UrlRegex,
		ColorRuleKind::RequestRegex,
		ColorRuleKind::ResponseRegex,
		ColorRuleKind::StatusCode,
		ColorRuleKind::MimeType,
		ColorRuleKind::Method,
		ColorRuleKind::Extension,
		ColorRuleKind::InScope,
		ColorRuleKind::HasParameters,
	];

	fn title(self) -> &'static str {
		match self {
			ColorRuleKind::DomainAuto => "Domain (automatic color)",
			ColorRuleKind::Domain => "Domain",
			ColorRuleKind::UrlRegex => "URL regex",
			ColorRuleKind::RequestRegex => "Request regex",
			ColorRuleKind::ResponseRegex => "Response regex",
			ColorRuleKind::StatusCode => "Status code",
			ColorRuleKind::MimeType => "MIME type",
			ColorRuleKind::Method => "HTTP method",
			ColorRuleKind::Extension => "Extension",
			ColorRuleKind::InScope => "In scope",
			ColorRuleKind::HasParameters => "Has parameters",
		}
	}

	fn hint(self) -> &'static str {
		match self {
			ColorRuleKind::Domain => "example.com, *.example.com",
			ColorRuleKind::UrlRegex => "/api/.*",
			ColorRuleKind::RequestRegex => "Authorization:",
			ColorRuleKind::ResponseRegex => "(?i)error|exception",
			ColorRuleKind::StatusCode => "4xx, 500-599",
			ColorRuleKind::Method => "POST, PUT, DELETE",
			ColorRuleKind::Extension => "php, jsp",
			_ => "",
		}
	}

	fn needs_value(self) -> bool {
		!matches!(self, ColorRuleKind::DomainAuto | ColorRuleKind::MimeType | ColorRuleKind::InScope | ColorRuleKind::HasParameters)
	}

	fn is_regex(self) -> bool {
		matches!(self, ColorRuleKind::UrlRegex | ColorRuleKind::RequestRegex | ColorRuleKind::ResponseRegex)
	}
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ColorRule {
	enabled: bool,
	kind: ColorRuleKind,
	value: String,
	#[serde(default)]
	mime: Option<MimeCategory>,
	color: [u8; 3],
}

impl ColorRule {
	fn domain_auto() -> Self {
		ColorRule { enabled: true, kind: ColorRuleKind::DomainAuto, value: String::new(), mime: None, color: [0, 0, 0] }
	}
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct ColorSettings {
	enabled: bool,
	rules: Vec<ColorRule>,
	domain_colors: BTreeMap<String, [u8; 3]>,
	syntax: SyntaxPalette,
}

impl Default for ColorSettings {
	fn default() -> Self {
		// Clean by default: no request highlighting until the user turns it on in Configuration → Colors.
		ColorSettings { enabled: false, rules: vec![ColorRule::domain_auto()], domain_colors: BTreeMap::new(), syntax: SyntaxPalette::default() }
	}
}

impl ColorSettings {
	fn compile(&self) -> Result<Vec<Option<regex::Regex>>, String> {
		self.rules.iter().enumerate().map(|(position, rule)| {
			if rule.kind == ColorRuleKind::StatusCode { StatusFilter::parse(&rule.value).map_err(|error| format!("Rule {}: {error}", position + 1))?; }
			if !rule.kind.is_regex() || rule.value.is_empty() { return Ok(None); }
			regex::Regex::new(&rule.value).map(Some).map_err(|error| format!("Rule {}: invalid regex: {error}", position + 1))
		}).collect()
	}
}

struct RuleSubject<'a> {
	host: &'a str,
	url: &'a str,
	method: &'a str,
	path: &'a str,
	request: &'a str,
	response: Option<&'a str>,
	status: Option<u16>,
	mime: Option<MimeCategory>,
	in_scope: bool,
	has_parameters: bool,
}

const DISCOVERED_TEXT: egui::Color32 = egui::Color32::from_rgb(150, 160, 175);

const SYNTAX_METHOD: egui::Color32 = egui::Color32::from_rgb(255, 121, 198);
const SYNTAX_PATH: egui::Color32 = egui::Color32::from_rgb(139, 233, 253);
const SYNTAX_PUNCT: egui::Color32 = egui::Color32::from_rgb(140, 145, 160);
const SYNTAX_HEADER_NAME: egui::Color32 = egui::Color32::from_rgb(130, 170, 255);
const SYNTAX_HEADER_VALUE: egui::Color32 = egui::Color32::from_rgb(236, 224, 190);
const SYNTAX_KEY: egui::Color32 = egui::Color32::from_rgb(255, 184, 108);
const SYNTAX_VALUE: egui::Color32 = egui::Color32::from_rgb(180, 230, 140);
const SYNTAX_NUMBER: egui::Color32 = egui::Color32::from_rgb(196, 160, 255);
const SYNTAX_LITERAL: egui::Color32 = egui::Color32::from_rgb(255, 121, 198);
const SYNTAX_BODY_LIMIT: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SyntaxMode {
	Http,
	Body,
}

type DetailCache = std::cell::RefCell<Vec<(u64, Arc<egui::Galley>)>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SyntaxToken {
	Method,
	Path,
	Punct,
	HeaderName,
	HeaderValue,
	Key,
	Value,
	Number,
	Literal,
	Status(Option<u16>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
struct SyntaxPalette {
	enabled: bool,
	method: [u8; 3],
	path: [u8; 3],
	punct: [u8; 3],
	header_name: [u8; 3],
	header_value: [u8; 3],
	key: [u8; 3],
	value: [u8; 3],
	number: [u8; 3],
	literal: [u8; 3],
	search_highlight: [u8; 3],
	note_color: [u8; 3],
}

impl Default for SyntaxPalette {
	fn default() -> Self {
		let rgb = |color: egui::Color32| [color.r(), color.g(), color.b()];
		SyntaxPalette {
			enabled: true,
			method: rgb(SYNTAX_METHOD),
			path: rgb(SYNTAX_PATH),
			punct: rgb(SYNTAX_PUNCT),
			header_name: rgb(SYNTAX_HEADER_NAME),
			header_value: rgb(SYNTAX_HEADER_VALUE),
			key: rgb(SYNTAX_KEY),
			value: rgb(SYNTAX_VALUE),
			number: rgb(SYNTAX_NUMBER),
			literal: rgb(SYNTAX_LITERAL),
			search_highlight: [255, 214, 10],
			note_color: [255, 255, 255],
		}
	}
}

impl SyntaxPalette {
	fn color(&self, token: SyntaxToken) -> egui::Color32 {
		let rgb = |[red, green, blue]: [u8; 3]| egui::Color32::from_rgb(red, green, blue);
		match token {
			SyntaxToken::Method => rgb(self.method),
			SyntaxToken::Path => rgb(self.path),
			SyntaxToken::Punct => rgb(self.punct),
			SyntaxToken::HeaderName => rgb(self.header_name),
			SyntaxToken::HeaderValue => rgb(self.header_value),
			SyntaxToken::Key => rgb(self.key),
			SyntaxToken::Value => rgb(self.value),
			SyntaxToken::Number => rgb(self.number),
			SyntaxToken::Literal => rgb(self.literal),
			SyntaxToken::Status(status) => status_color(status),
		}
	}
}

const SYNTAX_SAMPLE: &str = "POST /api/login?next=/home&debug=1 HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc123; theme=dark\r\nContent-Type: application/json\r\n\r\n{\"user\": \"bob\", \"age\": 30, \"admin\": false, \"note\": null}";

fn pair_spans(text: &str, start: usize, end: usize, separator: u8, spans: &mut Vec<(usize, usize, SyntaxToken)>) {
	let bytes = text.as_bytes();
	let mut segment_start = start;
	while segment_start < end {
		let segment_end = (segment_start..end).find(|&position| bytes[position] == separator).unwrap_or(end);
		let mut name_start = segment_start;
		while name_start < segment_end && bytes[name_start] == b' ' { name_start += 1; }
		match (name_start..segment_end).find(|&position| bytes[position] == b'=') {
			Some(equals) => {
				spans.push((name_start, equals, SyntaxToken::Key));
				spans.push((equals, equals + 1, SyntaxToken::Punct));
				spans.push((equals + 1, segment_end, SyntaxToken::Value));
			}
			None => spans.push((name_start, segment_end, SyntaxToken::Key)),
		}
		if segment_end < end { spans.push((segment_end, segment_end + 1, SyntaxToken::Punct)); }
		segment_start = segment_end + 1;
	}
}

fn json_spans(text: &str, start: usize, end: usize, spans: &mut Vec<(usize, usize, SyntaxToken)>) {
	let bytes = text.as_bytes();
	let mut position = start;
	while position < end {
		match bytes[position] {
			b'"' => {
				let token_start = position;
				position += 1;
				while position < end {
					match bytes[position] {
						b'\\' => position += 2,
						b'"' => { position += 1; break; }
						_ => position += 1,
					}
				}
				position = position.min(end);
				while !text.is_char_boundary(position) { position += 1; }
				let mut next = position;
				while next < end && bytes[next].is_ascii_whitespace() { next += 1; }
				spans.push((token_start, position, if next < end && bytes[next] == b':' { SyntaxToken::Key } else { SyntaxToken::Value }));
			}
			b'-' | b'0'..=b'9' => {
				let token_start = position;
				while position < end && matches!(bytes[position], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') { position += 1; }
				spans.push((token_start, position, SyntaxToken::Number));
			}
			b't' | b'f' | b'n' => {
				let literal = ["true", "false", "null"].iter().find(|literal| text[position..end].starts_with(*literal));
				match literal {
					Some(literal) => {
						spans.push((position, position + literal.len(), SyntaxToken::Literal));
						position += literal.len();
					}
					None => position += 1,
				}
			}
			b'{' | b'}' | b'[' | b']' | b',' | b':' => {
				spans.push((position, position + 1, SyntaxToken::Punct));
				position += 1;
			}
			_ => position += 1,
		}
	}
}

fn body_spans(text: &str, start: usize, content_type: &str, spans: &mut Vec<(usize, usize, SyntaxToken)>) {
	let mut end = text.len().min(start + SYNTAX_BODY_LIMIT);
	while !text.is_char_boundary(end) { end -= 1; }
	let body = text[start..end].trim();
	if body.is_empty() { return; }
	let content_type = content_type.to_ascii_lowercase();
	if content_type.contains("json") || body.starts_with('{') || body.starts_with('[') {
		json_spans(text, start, end, spans);
	} else if content_type.contains("x-www-form-urlencoded")
		|| (!content_type.contains("html") && body.contains('=') && !body.contains(char::is_whitespace) && !body.contains('<'))
	{
		let offset = start + (text[start..end].len() - text[start..end].trim_start().len());
		pair_spans(text, offset, offset + body.len(), b'&', spans);
	}
}

fn syntax_spans(text: &str, mode: SyntaxMode) -> Vec<(usize, usize, SyntaxToken)> {
	let mut spans = Vec::new();
	if mode == SyntaxMode::Body {
		body_spans(text, 0, "", &mut spans);
		return spans;
	}
	let (head_end, body_start) = match text.find("\r\n\r\n") {
		Some(position) => (position, Some(position + 4)),
		None => match text.find("\n\n") {
			Some(position) => (position, Some(position + 2)),
			None => (text.len(), None),
		},
	};
	let bytes = text.as_bytes();
	let mut content_type = "";
	let mut line_start = 0;
	let mut first = true;
	while line_start < head_end {
		let mut line_end = text[line_start..head_end].find('\n').map_or(head_end, |position| line_start + position);
		let next = line_end + 1;
		if line_end > line_start && bytes[line_end - 1] == b'\r' { line_end -= 1; }
		let line = &text[line_start..line_end];
		if first {
			first = false;
			let first_space = line.find(' ').map(|position| line_start + position);
			if line.starts_with("HTTP/") {
				if let Some(space) = first_space {
					spans.push((line_start, space, SyntaxToken::Punct));
					let code_end = text[space + 1..line_end].find(' ').map_or(line_end, |position| space + 1 + position);
					let status = text[space + 1..code_end].parse().ok();
					spans.push((space + 1, code_end, SyntaxToken::Status(status)));
				}
			} else if let Some(space) = first_space {
				spans.push((line_start, space, SyntaxToken::Method));
				let target_end = text[space + 1..line_end].find(' ').map_or(line_end, |position| space + 1 + position);
				match text[space + 1..target_end].find('?').map(|position| space + 1 + position) {
					Some(question) => {
						spans.push((space + 1, question, SyntaxToken::Path));
						spans.push((question, question + 1, SyntaxToken::Punct));
						let query_end = text[question + 1..target_end].find('#').map_or(target_end, |position| question + 1 + position);
						pair_spans(text, question + 1, query_end, b'&', &mut spans);
					}
					None => spans.push((space + 1, target_end, SyntaxToken::Path)),
				}
				if target_end < line_end { spans.push((target_end + 1, line_end, SyntaxToken::Punct)); }
			}
		} else if let Some(colon) = line.find(':').map(|position| line_start + position) {
			let name = text[line_start..colon].trim();
			spans.push((line_start, colon, SyntaxToken::HeaderName));
			spans.push((colon, colon + 1, SyntaxToken::Punct));
			let mut value_start = colon + 1;
			while value_start < line_end && bytes[value_start] == b' ' { value_start += 1; }
			if name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("set-cookie") {
				pair_spans(text, value_start, line_end, b';', &mut spans);
			} else {
				spans.push((value_start, line_end, SyntaxToken::HeaderValue));
			}
			if name.eq_ignore_ascii_case("content-type") { content_type = &text[value_start..line_end]; }
		}
		line_start = next;
	}
	if let Some(body_start) = body_start.filter(|start| *start < text.len()) {
		body_spans(text, body_start, content_type, &mut spans);
	}
	spans
}

fn syntax_job(text: &str, mode: SyntaxMode, font: egui::FontId, base: egui::Color32, highlight: Option<&regex::Regex>, wrap_width: f32, palette: &SyntaxPalette) -> egui::text::LayoutJob {
	let mut job = egui::text::LayoutJob::default();
	job.wrap.max_width = wrap_width;
	let mut segments: Vec<(usize, usize, egui::Color32)> = Vec::new();
	let mut position = 0;
	let spans = if palette.enabled { syntax_spans(text, mode) } else { Vec::new() };
	for (start, end, token) in spans {
		if start < position || end > text.len() || start >= end { continue; }
		if start > position { segments.push((position, start, base)); }
		segments.push((start, end, palette.color(token)));
		position = end;
	}
	if position < text.len() { segments.push((position, text.len(), base)); }
	let highlights: Vec<(usize, usize)> = highlight.map(|regex| regex.find_iter(text).filter(|found| !found.is_empty()).map(|found| (found.start(), found.end())).collect()).unwrap_or_default();
	let mut points: Vec<usize> = segments.iter().flat_map(|(start, end, _)| [*start, *end]).chain(highlights.iter().flat_map(|(start, end)| [*start, *end])).collect();
	points.sort_unstable();
	points.dedup();
	let (mut segment, mut mark) = (0, 0);
	for window in points.windows(2) {
		let (start, end) = (window[0], window[1]);
		while segment < segments.len() && segments[segment].1 <= start { segment += 1; }
		while mark < highlights.len() && highlights[mark].1 <= start { mark += 1; }
		let color = segments.get(segment).map_or(base, |segment| segment.2);
		let highlighted = highlights.get(mark).is_some_and(|(mark_start, _)| *mark_start <= start);
		let format = egui::TextFormat {
			font_id: font.clone(),
			color: if highlighted { egui::Color32::BLACK } else { color },
			background: if highlighted {
				egui::Color32::from_rgb(palette.search_highlight[0], palette.search_highlight[1], palette.search_highlight[2])
			} else {
				egui::Color32::TRANSPARENT
			},
			..Default::default()
		};
		job.append(&text[start..end], 0.0, format);
	}
	job
}

fn syntax_selectable(cache: &DetailCache, ui: &mut egui::Ui, text: &str, mode: SyntaxMode, highlight: Option<&regex::Regex>, highlight_key: u64, palette: &SyntaxPalette) -> (egui::Response, Option<String>) {
	let mut layouter = |ui: &egui::Ui, text: &str, wrap_width: f32| syntax_galley(cache, ui, text, mode, highlight, highlight_key, palette, wrap_width);
	let mut buffer = text;
	let output = egui::TextEdit::multiline(&mut buffer)
		.id_salt(("detail_text", text.as_ptr() as usize, text.len()))
		.frame(false)
		.desired_width(f32::INFINITY)
		.desired_rows(1)
		.layouter(&mut layouter)
		.show(ui);
	let selection = preserve_selection_on_right_click(ui, &output).map(|chars| {
		let byte = |index: usize| text.char_indices().nth(index).map_or(text.len(), |(byte, _)| byte);
		text[byte(chars.start)..byte(chars.end)].to_owned()
	});
	(output.response, selection)
}

/// egui collapses a text selection on any pointer *press*, right-click included (see
/// `text_cursor_state::pointer_interaction`, which checks `any_pressed()`). We want right-clicking
/// a selection to keep it — so the context menu acts on it and it stays visible. Because the
/// collapse happens on the press frame while the context menu opens on the later release frame,
/// this caches the live selection every frame (in egui temp memory, keyed by the widget id) and,
/// when a secondary press collapses it, re-applies the cached range to the widget's state. A
/// normal left-click press (no secondary) is left alone, so it still deselects as expected.
/// Returns the sorted character range of the current (or just-restored) non-empty selection.
fn preserve_selection_on_right_click(ui: &egui::Ui, output: &egui::text_edit::TextEditOutput) -> Option<std::ops::Range<usize>> {
	let id = output.response.id;
	let cache_id = id.with("rsuite_sel_cache");
	if let Some(range) = output.cursor_range.filter(|range| !range.is_empty()) {
		let chars = range.as_sorted_char_range();
		ui.ctx().data_mut(|data| data.insert_temp(cache_id, (chars.start, chars.end)));
		return Some(chars);
	}
	if output.response.hovered() && ui.input(|input| input.pointer.secondary_pressed()) {
		if let Some((start, end)) = ui.ctx().data(|data| data.get_temp::<(usize, usize)>(cache_id)) {
			if start != end {
				let range = egui::text::CCursorRange::two(egui::text::CCursor::new(start), egui::text::CCursor::new(end));
				let mut state = output.state.clone();
				state.cursor.set_char_range(Some(range));
				egui::TextEdit::store_state(ui.ctx(), id, state);
				ui.ctx().request_repaint();
				return Some(start..end);
			}
		}
	}
	// A primary click here deliberately deselects, so forget the cached range (otherwise a later
	// right-click would resurrect it).
	if output.response.clicked() {
		ui.ctx().data_mut(|data| data.remove::<(usize, usize)>(cache_id));
	}
	None
}

fn syntax_galley(cache: &DetailCache, ui: &egui::Ui, text: &str, mode: SyntaxMode, highlight: Option<&regex::Regex>, highlight_key: u64, palette: &SyntaxPalette, width: f32) -> Arc<egui::Galley> {
	use std::hash::{Hash, Hasher};
	let width = width.max(50.0);
	let mut hasher = std::collections::hash_map::DefaultHasher::new();
	(text.as_ptr() as usize, text.len(), mode, highlight_key, width.to_bits(), palette).hash(&mut hasher);
	text.as_bytes()[..text.len().min(64)].hash(&mut hasher);
	text.as_bytes()[text.len().saturating_sub(64)..].hash(&mut hasher);
	let key = hasher.finish();
	if let Some(galley) = cache.borrow().iter().find(|(entry, _)| *entry == key).map(|(_, galley)| galley.clone()) { return galley; }
	let font = egui::TextStyle::Monospace.resolve(ui.style());
	let job = syntax_job(text, mode, font, ui.visuals().text_color(), highlight, width, palette);
	let galley = ui.fonts(|fonts| fonts.layout_job(job));
	let mut cache = cache.borrow_mut();
	if cache.len() >= 8 { cache.remove(0); }
	cache.push((key, galley.clone()));
	galley
}

fn syntax_layout(ui: &egui::Ui, text: &str, wrap_width: f32, palette: &SyntaxPalette) -> Arc<egui::Galley> {
	let font = egui::TextStyle::Monospace.resolve(ui.style());
	let job = if text.len() > 256 * 1024 {
		egui::text::LayoutJob::simple(text.to_owned(), font, ui.visuals().text_color(), wrap_width)
	} else {
		syntax_job(text, SyntaxMode::Http, font, ui.visuals().text_color(), None, wrap_width, palette)
	};
	ui.fonts(|fonts| fonts.layout_job(job))
}

/// Renders selectable (read-only) HTTP text and wires up Ctrl+Q / right-click "Send to
/// Uncoder", available only while some text in the box is actually selected. Used anywhere a
/// request, response or message body is shown outside of History/Scope Details (which has its
/// own `App::detail_selectable`, plus an automatic on-select trigger). Takes explicit field
/// borrows (rather than `&self`) so it can be called while another field of `App` is mutably
/// borrowed, e.g. a `&mut RepeaterTab` reborrowed from `self.repeater_tabs`.
/// Wires up Ctrl+Q and a right-click "Send to Uncoder" menu item for a just-rendered text
/// widget, available only while `selection` is non-empty. Shared by every place a request,
/// response or message body is shown (read-only or editable).
/// Computes the effective selection for a just-rendered text widget: the current drag-selection
/// if any, else (on right-click with no active selection) the last selection cached for this
/// exact widget id. Does not open any context menu, so callers can combine it with other menu
/// items in a single `response.context_menu(...)` call — egui only honors one such call per
/// response per frame, so attaching it twice (e.g. once here, once more for extra actions)
/// silently breaks the second menu.
fn uncoder_effective_selection(
	response: &egui::Response,
	selection: Option<String>,
	last_sel: &std::cell::RefCell<Option<(egui::Id, String)>>,
) -> Option<String> {
	let id = response.id;
	match selection.filter(|s| !s.is_empty() && s.len() <= 64 * 1024) {
		Some(sel) => {
			*last_sel.borrow_mut() = Some((id, sel.clone()));
			Some(sel)
		}
		None if response.secondary_clicked() => {
			last_sel.borrow().as_ref().filter(|(cached_id, _)| *cached_id == id).map(|(_, s)| s.clone())
		}
		None => None,
	}
}

fn wire_uncoder_selection(
	ui: &mut egui::Ui,
	response: &egui::Response,
	selection: Option<String>,
	last_sel: &std::cell::RefCell<Option<(egui::Id, String)>>,
	request_action: &mut Option<RequestAction>,
) {
	let Some(selection) = uncoder_effective_selection(response, selection, last_sel) else { return; };
	if response.has_focus() && request_action.is_none() {
		if ui.input_mut(|input| input.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::Q)) {
			*request_action = Some(RequestAction::SendToCodec(selection.clone()));
		} else if ui.input_mut(|input| input.consume_key(egui::Modifiers::CTRL, egui::Key::Q)) {
			*request_action = Some(RequestAction::Decode(selection.clone()));
		}
	}
	response.context_menu(|ui| App::uncoder_menu_item(ui, &selection, request_action));
}

/// Renders selectable (read-only) HTTP text and wires up `wire_uncoder_selection`. Used
/// anywhere a request, response or message body is shown outside of History/Scope Details
/// (which has its own `App::detail_selectable`, plus an automatic on-select trigger). Takes
/// explicit field borrows (rather than `&self`) so it can be called while another field of
/// `App` is mutably borrowed, e.g. a `&mut RepeaterTab` reborrowed from `self.repeater_tabs`.
fn selectable_with_uncoder(
	cache: &DetailCache,
	palette: &SyntaxPalette,
	readonly_text_ids: &std::cell::RefCell<Vec<egui::Id>>,
	last_sel: &std::cell::RefCell<Option<(egui::Id, String)>>,
	ui: &mut egui::Ui,
	text: &str,
	mode: SyntaxMode,
	request_action: &mut Option<RequestAction>,
) -> egui::Response {
	let (response, selection) = syntax_selectable(cache, ui, text, mode, None, 0, palette);
	readonly_text_ids.borrow_mut().push(response.id);
	wire_uncoder_selection(ui, &response, selection, last_sel, request_action);
	response
}

/// Like `selectable_with_uncoder`, but lets the caller add its own menu items alongside
/// "Send to Uncoder" in the *same* `context_menu` call, since egui won't open a second menu
/// attached to an already-menu'd response. `extra_items` is always invoked while the menu is
/// open, regardless of whether there's a current text selection.
fn selectable_with_menu(
	cache: &DetailCache,
	palette: &SyntaxPalette,
	readonly_text_ids: &std::cell::RefCell<Vec<egui::Id>>,
	last_sel: &std::cell::RefCell<Option<(egui::Id, String)>>,
	ui: &mut egui::Ui,
	text: &str,
	mode: SyntaxMode,
	request_action: &mut Option<RequestAction>,
	extra_items: impl FnOnce(&mut egui::Ui, &mut Option<RequestAction>),
) -> egui::Response {
	let (response, selection) = syntax_selectable(cache, ui, text, mode, None, 0, palette);
	readonly_text_ids.borrow_mut().push(response.id);
	let effective = uncoder_effective_selection(&response, selection, last_sel);
	if let Some(sel) = &effective {
		if response.has_focus() && request_action.is_none() {
			if ui.input_mut(|input| input.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::Q)) {
				*request_action = Some(RequestAction::SendToCodec(sel.clone()));
			} else if ui.input_mut(|input| input.consume_key(egui::Modifiers::CTRL, egui::Key::Q)) {
				*request_action = Some(RequestAction::Decode(sel.clone()));
			}
		}
	}
	response.context_menu(|ui| {
		if let Some(sel) = &effective {
			App::uncoder_menu_item(ui, sel, request_action);
			ui.separator();
		}
		extra_items(ui, request_action);
	});
	response
}

/// Like `selectable_with_uncoder`, but for a live, editable buffer (the Repeater request editor,
/// the Intercept message editor): edits persist, and the widget is intentionally left out of
/// `readonly_text_ids` so the global Ctrl+R/S/X shortcuts don't hijack normal typing (in
/// particular Ctrl+X, which must still mean "cut" while this field has focus).
fn syntax_editable_selection(ui: &mut egui::Ui, buffer: &mut String, palette: &SyntaxPalette, min_size: egui::Vec2) -> (egui::Response, Option<String>) {
	let mut layouter = |ui: &egui::Ui, text: &str, wrap_width: f32| syntax_layout(ui, text, wrap_width, palette);
	let output = egui::TextEdit::multiline(buffer)
		.code_editor()
		.desired_width(f32::INFINITY)
		.min_size(min_size)
		.layouter(&mut layouter)
		.show(ui);
	let selection = preserve_selection_on_right_click(ui, &output).map(|chars| {
		let byte = |index: usize| buffer.char_indices().nth(index).map_or(buffer.len(), |(byte, _)| byte);
		buffer[byte(chars.start)..byte(chars.end)].to_owned()
	});
	(output.response, selection)
}

const BASE64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8], url_safe: bool) -> String {
	let mut encoded = String::new();
	for chunk in bytes.chunks(3) {
		let value = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
		for position in 0..4 {
			if position <= chunk.len() {
				let mut character = BASE64_ALPHABET[((value >> (18 - position * 6)) & 0x3f) as usize] as char;
				if url_safe { character = match character { '+' => '-', '/' => '_', other => other }; }
				encoded.push(character);
			} else if !url_safe {
				encoded.push('=');
			}
		}
	}
	encoded
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
	let cleaned: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
	let trimmed: &[u8] = &cleaned[..cleaned.iter().rposition(|byte| *byte != b'=').map_or(0, |position| position + 1)];
	if trimmed.is_empty() || trimmed.len() % 4 == 1 || cleaned.len() - trimmed.len() > 2 { return None; }
	let mut bits = 0u32;
	let mut count = 0;
	let mut decoded = Vec::with_capacity(trimmed.len() * 3 / 4);
	for &byte in trimmed {
		let value = match byte {
			b'A'..=b'Z' => byte - b'A',
			b'a'..=b'z' => byte - b'a' + 26,
			b'0'..=b'9' => byte - b'0' + 52,
			b'+' | b'-' => 62,
			b'/' | b'_' => 63,
			_ => return None,
		};
		bits = (bits << 6) | u32::from(value);
		count += 6;
		if count >= 8 {
			count -= 8;
			decoded.push((bits >> count) as u8);
		}
	}
	Some(decoded)
}

fn percent_decode(text: &str, plus_as_space: bool) -> Option<Vec<u8>> {
	let bytes = text.as_bytes();
	let has_escape = bytes.windows(3).any(|window| window[0] == b'%' && window[1].is_ascii_hexdigit() && window[2].is_ascii_hexdigit());
	if !has_escape && !(plus_as_space && text.contains('+')) { return None; }
	let mut decoded = Vec::with_capacity(bytes.len());
	let mut position = 0;
	while position < bytes.len() {
		match bytes[position] {
			b'%' if position + 2 < bytes.len() + 0 && bytes.get(position + 1).is_some_and(u8::is_ascii_hexdigit) && bytes.get(position + 2).is_some_and(u8::is_ascii_hexdigit) => {
				decoded.push(u8::from_str_radix(&text[position + 1..position + 3], 16).ok()?);
				position += 3;
			}
			b'+' if plus_as_space => { decoded.push(b' '); position += 1; }
			byte => { decoded.push(byte); position += 1; }
		}
	}
	Some(decoded)
}

fn percent_encode(text: &str) -> String {
	text.bytes().map(|byte| match byte {
		b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (byte as char).to_string(),
		other => format!("%{other:02X}"),
	}).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
	let cleaned: String = text.trim().trim_start_matches("0x").replace("\\x", "").chars().filter(|character| !character.is_whitespace() && *character != ':').collect();
	if cleaned.len() < 2 || cleaned.len() % 2 != 0 || !cleaned.chars().all(|character| character.is_ascii_hexdigit()) { return None; }
	(0..cleaned.len()).step_by(2).map(|position| u8::from_str_radix(&cleaned[position..position + 2], 16).ok()).collect()
}

fn html_entities_decode(text: &str) -> Option<String> {
	static ENTITY: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"&(#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,6});").expect("valid regex"));
	if !ENTITY.is_match(text) { return None; }
	let decoded = ENTITY.replace_all(text, |captures: &regex::Captures| {
		let entity = &captures[1];
		let character = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
			u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
		} else if let Some(decimal) = entity.strip_prefix('#') {
			decimal.parse().ok().and_then(char::from_u32)
		} else {
			match entity { "lt" => Some('<'), "gt" => Some('>'), "amp" => Some('&'), "quot" => Some('"'), "apos" => Some('\''), "nbsp" => Some('\u{a0}'), _ => None }
		};
		character.map_or_else(|| captures[0].to_owned(), |character| character.to_string())
	});
	(decoded != text).then(|| decoded.into_owned())
}

fn html_entities_encode(text: &str) -> String {
	text.chars().map(|character| match character {
		'<' => "&lt;".to_owned(),
		'>' => "&gt;".to_owned(),
		'&' => "&amp;".to_owned(),
		'"' => "&quot;".to_owned(),
		'\'' => "&#x27;".to_owned(),
		other => other.to_string(),
	}).collect()
}

fn unicode_unescape(text: &str) -> Option<String> {
	static ESCAPE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r#"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[nrt"\\/])"#).expect("valid regex"));
	if !text.contains("\\u") && !text.contains("\\x") { return None; }
	let decoded = ESCAPE.replace_all(text, |captures: &regex::Captures| {
		let escape = &captures[1];
		match escape.as_bytes()[0] {
			b'u' | b'x' => u32::from_str_radix(&escape[1..], 16).ok().and_then(char::from_u32).map_or_else(|| captures[0].to_owned(), |character| character.to_string()),
			b'n' => "\n".to_owned(),
			b'r' => "\r".to_owned(),
			b't' => "\t".to_owned(),
			other => (other as char).to_string(),
		}
	});
	(decoded != text).then(|| decoded.into_owned())
}

fn timestamp_text(seconds: i64) -> Option<String> {
	let utc = chrono::DateTime::from_timestamp(seconds, 0)?;
	let local = chrono::Local.timestamp_opt(seconds, 0).single()?;
	Some(format!("{} UTC ({} local)", utc.format("%Y-%m-%d %H:%M:%S"), local.format("%Y-%m-%d %H:%M:%S")))
}

fn timestamp_decode(text: &str) -> Option<String> {
	let text = text.trim();
	if !text.chars().all(|character| character.is_ascii_digit()) { return None; }
	match text.len() {
		10 => timestamp_text(text.parse().ok()?),
		13 => timestamp_text(text.parse::<i64>().ok()? / 1000),
		_ => None,
	}
}

fn jwt_decode(text: &str) -> Option<String> {
	let parts: Vec<&str> = text.trim().split('.').collect();
	if parts.len() != 3 || parts[..2].iter().any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')) { return None; }
	let decode = |part: &str| base64_decode(part).and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
	let header = decode(parts[0]).filter(|header| header.get("alg").is_some() || header.get("typ").is_some())?;
	let payload = decode(parts[1])?;
	let mut output = format!("Header:\n{}\n\nPayload:\n{}", serde_json::to_string_pretty(&header).ok()?, serde_json::to_string_pretty(&payload).ok()?);
	for claim in ["iat", "nbf", "exp"] {
		if let Some(time) = payload.get(claim).and_then(serde_json::Value::as_i64).and_then(timestamp_text) {
			output.push_str(&format!("\n{claim}: {time}"));
		}
	}
	output.push_str(&format!("\n\nSignature: {} bytes", base64_decode(parts[2]).map_or(0, |signature| signature.len())));
	Some(output)
}

fn printable_text(bytes: &[u8]) -> Option<String> {
	let text = std::str::from_utf8(bytes).ok()?;
	let total = text.chars().count();
	if total == 0 { return None; }
	let printable = text.chars().filter(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t')).count();
	(printable * 10 >= total * 9).then(|| text.to_owned())
}

fn bytes_preview(bytes: &[u8]) -> String {
	printable_text(bytes).unwrap_or_else(|| format!("(binary, {} bytes)\n{}", bytes.len(), hex_dump(&bytes[..bytes.len().min(512)])))
}

fn pretty_json(text: &str) -> Option<String> {
	let value: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
	(value.is_object() || value.is_array()).then(|| serde_json::to_string_pretty(&value).ok()).flatten()
}

#[derive(Clone, Debug, PartialEq)]
struct SmartDecode {
	steps: Vec<&'static str>,
	output: String,
}

fn decode_step(text: &str) -> Option<(&'static str, String)> {
	if let Some(jwt) = jwt_decode(text) { return Some(("JWT", jwt)); }
	if let Some(decoded) = percent_decode(text, false).and_then(|bytes| printable_text(&bytes)).filter(|decoded| decoded != text) {
		return Some(("URL encoding", decoded));
	}
	if let Some(decoded) = html_entities_decode(text) { return Some(("HTML entities", decoded)); }
	if let Some(decoded) = unicode_unescape(text) { return Some(("Unicode / JS escapes", decoded)); }
	let compact = text.trim();
	if compact.len() >= 8 && !compact.contains(char::is_whitespace) {
		if let Some(decoded) = base64_decode(compact).and_then(|bytes| printable_text(&bytes)) { return Some(("Base64", decoded)); }
	}
	if compact.len() >= 4 {
		if let Some(decoded) = hex_decode(compact).and_then(|bytes| printable_text(&bytes)) { return Some(("Hex", decoded)); }
	}
	None
}

fn smart_decode(input: &str) -> SmartDecode {
	let mut steps = Vec::new();
	let mut current = input.trim().to_owned();
	while steps.len() < 8 {
		let Some((step, decoded)) = decode_step(&current) else { break; };
		steps.push(step);
		current = decoded;
		if step == "JWT" { break; }
	}
	if let Some(pretty) = pretty_json(&current) {
		steps.push("JSON");
		current = pretty;
	} else if steps.is_empty() {
		if let Some(time) = timestamp_decode(&current) {
			steps.push("Unix timestamp");
			current = time;
		}
	}
	SmartDecode { steps, output: current }
}

fn all_decodings(input: &str) -> Vec<(&'static str, String)> {
	let text = input.trim();
	let mut results = Vec::new();
	if let Some(bytes) = percent_decode(text, false) { results.push(("URL decode", bytes_preview(&bytes))); }
	if text.contains('+') { if let Some(bytes) = percent_decode(text, true) { results.push(("URL decode (+ as space)", bytes_preview(&bytes))); } }
	if let Some(bytes) = base64_decode(text) { results.push(("Base64 / Base64URL", bytes_preview(&bytes))); }
	if let Some(bytes) = hex_decode(text) { results.push(("Hex", bytes_preview(&bytes))); }
	if let Some(decoded) = html_entities_decode(text) { results.push(("HTML entities", decoded)); }
	if let Some(decoded) = unicode_unescape(text) { results.push(("Unicode / JS escapes", decoded)); }
	if let Some(decoded) = jwt_decode(text) { results.push(("JWT", decoded)); }
	if let Some(decoded) = timestamp_decode(text) { results.push(("Unix timestamp", decoded)); }
	results
}

fn all_encodings(input: &str) -> Vec<(&'static str, String)> {
	vec![
		("URL encode", percent_encode(input)),
		("Base64", base64_encode(input.as_bytes(), false)),
		("Base64URL", base64_encode(input.as_bytes(), true)),
		("Hex", input.bytes().map(|byte| format!("{byte:02x}")).collect()),
		("HTML entities", html_entities_encode(input)),
	]
}

fn readonly_text(ui: &mut egui::Ui, id: impl std::hash::Hash, text: &str, rows: usize) -> egui::Response {
	let mut text = text;
	ui.add(egui::TextEdit::multiline(&mut text).id_salt(id).code_editor().desired_rows(rows).desired_width(f32::INFINITY))
}

fn to_hex(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
	let mut output = String::new();
	for chunk in data.chunks(5) {
		let mut buffer = [0u8; 5];
		buffer[..chunk.len()].copy_from_slice(chunk);
		let bits = u64::from_be_bytes([0, 0, 0, buffer[0], buffer[1], buffer[2], buffer[3], buffer[4]]);
		let characters = (chunk.len() * 8 + 4) / 5;
		for position in 0..8 {
			if position < characters {
				output.push(BASE32_ALPHABET[((bits >> (35 - position * 5)) & 0x1f) as usize] as char);
			} else {
				output.push('=');
			}
		}
	}
	output
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
	let cleaned: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=').collect();
	if cleaned.is_empty() { return None; }
	let mut bits = 0u64;
	let mut count = 0u32;
	let mut output = Vec::new();
	for byte in cleaned {
		let value = BASE32_ALPHABET.iter().position(|candidate| candidate.eq_ignore_ascii_case(&byte))?;
		bits = (bits << 5) | value as u64;
		count += 5;
		if count >= 8 {
			count -= 8;
			output.push((bits >> count) as u8);
		}
	}
	Some(output)
}

fn unicode_escape_encode(text: &str) -> String {
	text.chars().map(|character| if character.is_ascii_graphic() || character == ' ' {
		character.to_string()
	} else if (character as u32) <= 0xffff {
		format!("\\u{:04x}", character as u32)
	} else {
		character.encode_utf16(&mut [0u16; 2]).iter().map(|unit| format!("\\u{unit:04x}")).collect()
	}).collect()
}

fn rot13(text: &str) -> String {
	text.chars().map(|character| match character {
		'a'..='z' => (((character as u8 - b'a' + 13) % 26) + b'a') as char,
		'A'..='Z' => (((character as u8 - b'A' + 13) % 26) + b'A') as char,
		other => other,
	}).collect()
}

fn rot47(text: &str) -> String {
	text.chars().map(|character| if ('!'..='~').contains(&character) {
		(((character as u8 - b'!' + 47) % 94) + b'!') as char
	} else {
		character
	}).collect()
}

fn caesar(text: &str, shift: i32) -> String {
	let rotate = shift.rem_euclid(26) as u8;
	text.chars().map(|character| match character {
		'a'..='z' => (((character as u8 - b'a' + rotate) % 26) + b'a') as char,
		'A'..='Z' => (((character as u8 - b'A' + rotate) % 26) + b'A') as char,
		other => other,
	}).collect()
}

fn to_binary(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{byte:08b}")).collect::<Vec<_>>().join(" ")
}

fn from_binary(text: &str) -> Option<Vec<u8>> {
	let cleaned: String = text.chars().filter(|character| *character == '0' || *character == '1').collect();
	if cleaned.is_empty() || cleaned.len() % 8 != 0 { return None; }
	(0..cleaned.len()).step_by(8).map(|position| u8::from_str_radix(&cleaned[position..position + 8], 2).ok()).collect()
}

fn from_decimal(text: &str) -> Option<Vec<u8>> {
	let values: Option<Vec<u8>> = text.split(|character: char| !character.is_ascii_digit()).filter(|token| !token.is_empty()).map(|token| token.parse::<u8>().ok()).collect();
	values.filter(|bytes| !bytes.is_empty())
}

fn rc4_apply(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
	if key.is_empty() || key.len() > 256 { return Err("RC4 key must be 1 to 256 bytes".to_owned()); }
	let mut state: Vec<u8> = (0..=255).collect();
	let mut j = 0usize;
	for i in 0..256 {
		j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xff;
		state.swap(i, j);
	}
	let (mut i, mut j) = (0usize, 0usize);
	let output = data.iter().map(|&byte| {
		i = (i + 1) & 0xff;
		j = (j + state[i] as usize) & 0xff;
		state.swap(i, j);
		byte ^ state[(state[i] as usize + state[j] as usize) & 0xff]
	}).collect();
	Ok(output)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum HashAlgo { Md5, Sha1, Sha256, Sha384, Sha512, Sha3_256, Sha3_512 }

impl HashAlgo {
	const ALL: [HashAlgo; 7] = [HashAlgo::Md5, HashAlgo::Sha1, HashAlgo::Sha256, HashAlgo::Sha384, HashAlgo::Sha512, HashAlgo::Sha3_256, HashAlgo::Sha3_512];
	fn label(self) -> &'static str {
		match self {
			HashAlgo::Md5 => "MD5",
			HashAlgo::Sha1 => "SHA-1",
			HashAlgo::Sha256 => "SHA-256",
			HashAlgo::Sha384 => "SHA-384",
			HashAlgo::Sha512 => "SHA-512",
			HashAlgo::Sha3_256 => "SHA3-256",
			HashAlgo::Sha3_512 => "SHA3-512",
		}
	}
}

fn hash_bytes(algo: HashAlgo, data: &[u8]) -> Vec<u8> {
	use digest::Digest;
	match algo {
		HashAlgo::Md5 => md5::Md5::digest(data).to_vec(),
		HashAlgo::Sha1 => sha1::Sha1::digest(data).to_vec(),
		HashAlgo::Sha256 => sha2::Sha256::digest(data).to_vec(),
		HashAlgo::Sha384 => sha2::Sha384::digest(data).to_vec(),
		HashAlgo::Sha512 => sha2::Sha512::digest(data).to_vec(),
		HashAlgo::Sha3_256 => sha3::Sha3_256::digest(data).to_vec(),
		HashAlgo::Sha3_512 => sha3::Sha3_512::digest(data).to_vec(),
	}
}

fn hmac_bytes(algo: HashAlgo, key: &[u8], data: &[u8]) -> Vec<u8> {
	use hmac::{Hmac, Mac};
	macro_rules! run { ($hash:ty) => {{
		let mut mac = <Hmac<$hash>>::new_from_slice(key).expect("HMAC accepts any key length");
		mac.update(data);
		mac.finalize().into_bytes().to_vec()
	}} }
	match algo {
		HashAlgo::Md5 => run!(md5::Md5),
		HashAlgo::Sha1 => run!(sha1::Sha1),
		HashAlgo::Sha256 => run!(sha2::Sha256),
		HashAlgo::Sha384 => run!(sha2::Sha384),
		HashAlgo::Sha512 => run!(sha2::Sha512),
		HashAlgo::Sha3_256 => run!(sha3::Sha3_256),
		HashAlgo::Sha3_512 => run!(sha3::Sha3_512),
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum BlockAlgo { Aes, Des, TripleDes }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum CipherMode { Ecb, Cbc, Ctr }

impl BlockAlgo {
	fn label(self) -> &'static str { match self { BlockAlgo::Aes => "AES", BlockAlgo::Des => "DES", BlockAlgo::TripleDes => "3DES" } }
}
impl CipherMode {
	fn label(self) -> &'static str { match self { CipherMode::Ecb => "ECB", CipherMode::Cbc => "CBC", CipherMode::Ctr => "CTR" } }
}

fn block_crypt(algo: BlockAlgo, mode: CipherMode, encrypt: bool, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
	use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher, block_padding::Pkcs7};
	let bad = |_| "Invalid key or IV length for this cipher".to_owned();
	let fail = |_| "Decryption failed: wrong key, IV or padding".to_owned();
	macro_rules! dispatch { ($cipher:ty, $ctr:ty) => {
		match (mode, encrypt) {
			(CipherMode::Ecb, true) => Ok(ecb::Encryptor::<$cipher>::new_from_slice(key).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(data)),
			(CipherMode::Ecb, false) => ecb::Decryptor::<$cipher>::new_from_slice(key).map_err(bad)?.decrypt_padded_vec_mut::<Pkcs7>(data).map_err(fail),
			(CipherMode::Cbc, true) => Ok(cbc::Encryptor::<$cipher>::new_from_slices(key, iv).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(data)),
			(CipherMode::Cbc, false) => cbc::Decryptor::<$cipher>::new_from_slices(key, iv).map_err(bad)?.decrypt_padded_vec_mut::<Pkcs7>(data).map_err(fail),
			(CipherMode::Ctr, _) => {
				let mut cipher = <$ctr>::new_from_slices(key, iv).map_err(bad)?;
				let mut buffer = data.to_vec();
				cipher.apply_keystream(&mut buffer);
				Ok(buffer)
			}
		}
	} }
	match algo {
		BlockAlgo::Aes => match key.len() {
			16 => dispatch!(aes::Aes128, ctr::Ctr128BE<aes::Aes128>),
			24 => dispatch!(aes::Aes192, ctr::Ctr128BE<aes::Aes192>),
			32 => dispatch!(aes::Aes256, ctr::Ctr128BE<aes::Aes256>),
			_ => Err("AES key must be 16, 24 or 32 bytes".to_owned()),
		},
		BlockAlgo::Des => if key.len() == 8 { dispatch!(des::Des, ctr::Ctr64BE<des::Des>) } else { Err("DES key must be 8 bytes".to_owned()) },
		BlockAlgo::TripleDes => if key.len() == 24 { dispatch!(des::TdesEde3, ctr::Ctr64BE<des::TdesEde3>) } else { Err("3DES key must be 24 bytes".to_owned()) },
	}
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum DataFormat { #[default] Utf8, Hex, Base64 }

impl DataFormat {
	const ALL: [DataFormat; 3] = [DataFormat::Utf8, DataFormat::Hex, DataFormat::Base64];
	fn label(self) -> &'static str { match self { DataFormat::Utf8 => "UTF-8", DataFormat::Hex => "Hex", DataFormat::Base64 => "Base64" } }
	fn parse(self, text: &str) -> Result<Vec<u8>, String> {
		match self {
			DataFormat::Utf8 => Ok(text.as_bytes().to_vec()),
			DataFormat::Hex => hex_decode(text).ok_or_else(|| "Invalid hex input".to_owned()),
			DataFormat::Base64 => base64_decode(text).ok_or_else(|| "Invalid Base64 input".to_owned()),
		}
	}
	fn render(self, bytes: &[u8]) -> String {
		match self {
			DataFormat::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
			DataFormat::Hex => to_hex(bytes),
			DataFormat::Base64 => base64_encode(bytes, false),
		}
	}
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
enum CodecOp {
	ToBase64, FromBase64, ToBase64Url, FromBase64Url,
	ToHex, FromHex, ToBase32, FromBase32,
	UrlEncode, UrlDecode, HtmlEncode, HtmlDecode, UnicodeEscape, UnicodeUnescape,
	ToBinary, FromBinary, ToDecimal, FromDecimal,
	Reverse, ToUpper, ToLower, Rot13, Rot47, Caesar(i32),
	Xor { key: String, format: DataFormat },
	Rc4 { key: String, format: DataFormat },
	Hash(HashAlgo),
	Hmac { algo: HashAlgo, key: String, format: DataFormat },
	Cipher { algo: BlockAlgo, mode: CipherMode, encrypt: bool, key: String, key_format: DataFormat, iv: String, iv_format: DataFormat },
	JwtDecode, Magic, PrettyJson,
}

impl CodecOp {
	fn label(&self) -> &'static str {
		match self {
			CodecOp::ToBase64 => "To Base64",
			CodecOp::FromBase64 => "From Base64",
			CodecOp::ToBase64Url => "To Base64URL",
			CodecOp::FromBase64Url => "From Base64URL",
			CodecOp::ToHex => "To Hex",
			CodecOp::FromHex => "From Hex",
			CodecOp::ToBase32 => "To Base32",
			CodecOp::FromBase32 => "From Base32",
			CodecOp::UrlEncode => "URL Encode",
			CodecOp::UrlDecode => "URL Decode",
			CodecOp::HtmlEncode => "HTML Entity Encode",
			CodecOp::HtmlDecode => "HTML Entity Decode",
			CodecOp::UnicodeEscape => "Unicode Escape",
			CodecOp::UnicodeUnescape => "Unicode Unescape",
			CodecOp::ToBinary => "To Binary",
			CodecOp::FromBinary => "From Binary",
			CodecOp::ToDecimal => "To Decimal",
			CodecOp::FromDecimal => "From Decimal",
			CodecOp::Reverse => "Reverse",
			CodecOp::ToUpper => "To Uppercase",
			CodecOp::ToLower => "To Lowercase",
			CodecOp::Rot13 => "ROT13",
			CodecOp::Rot47 => "ROT47",
			CodecOp::Caesar(_) => "Caesar shift",
			CodecOp::Xor { .. } => "XOR",
			CodecOp::Rc4 { .. } => "RC4",
			CodecOp::Hash(_) => "Hash",
			CodecOp::Hmac { .. } => "HMAC",
			CodecOp::Cipher { .. } => "Cipher",
			CodecOp::JwtDecode => "JWT Decode",
			CodecOp::Magic => "Magic (auto-decode)",
			CodecOp::PrettyJson => "Pretty-print JSON",
		}
	}

	fn apply(&self, input: Vec<u8>) -> Result<Vec<u8>, String> {
		let text = || String::from_utf8_lossy(&input).into_owned();
		let parse_key = |key: &str, format: DataFormat| if key.is_empty() { Err("Key is empty".to_owned()) } else { format.parse(key) };
		match self {
			CodecOp::ToBase64 => Ok(base64_encode(&input, false).into_bytes()),
			CodecOp::FromBase64 | CodecOp::FromBase64Url => base64_decode(text().trim()).ok_or_else(|| "Invalid Base64".to_owned()),
			CodecOp::ToBase64Url => Ok(base64_encode(&input, true).into_bytes()),
			CodecOp::ToHex => Ok(to_hex(&input).into_bytes()),
			CodecOp::FromHex => hex_decode(&text()).ok_or_else(|| "Invalid hex".to_owned()),
			CodecOp::ToBase32 => Ok(base32_encode(&input).into_bytes()),
			CodecOp::FromBase32 => base32_decode(&text()).ok_or_else(|| "Invalid Base32".to_owned()),
			CodecOp::UrlEncode => Ok(percent_encode(&text()).into_bytes()),
			CodecOp::UrlDecode => percent_decode(&text(), true).ok_or_else(|| "Nothing to URL-decode".to_owned()),
			CodecOp::HtmlEncode => Ok(html_entities_encode(&text()).into_bytes()),
			CodecOp::HtmlDecode => Ok(html_entities_decode(&text()).unwrap_or_else(text).into_bytes()),
			CodecOp::UnicodeEscape => Ok(unicode_escape_encode(&text()).into_bytes()),
			CodecOp::UnicodeUnescape => Ok(unicode_unescape(&text()).unwrap_or_else(text).into_bytes()),
			CodecOp::ToBinary => Ok(to_binary(&input).into_bytes()),
			CodecOp::FromBinary => from_binary(&text()).ok_or_else(|| "Invalid binary".to_owned()),
			CodecOp::ToDecimal => Ok(input.iter().map(|byte| byte.to_string()).collect::<Vec<_>>().join(" ").into_bytes()),
			CodecOp::FromDecimal => from_decimal(&text()).ok_or_else(|| "Invalid decimal bytes".to_owned()),
			CodecOp::Reverse => { let mut bytes = input; bytes.reverse(); Ok(bytes) }
			CodecOp::ToUpper => Ok(text().to_uppercase().into_bytes()),
			CodecOp::ToLower => Ok(text().to_lowercase().into_bytes()),
			CodecOp::Rot13 => Ok(rot13(&text()).into_bytes()),
			CodecOp::Rot47 => Ok(rot47(&text()).into_bytes()),
			CodecOp::Caesar(shift) => Ok(caesar(&text(), *shift).into_bytes()),
			CodecOp::Xor { key, format } => {
				let key = parse_key(key, *format)?;
				Ok(input.iter().enumerate().map(|(index, byte)| byte ^ key[index % key.len()]).collect())
			}
			CodecOp::Rc4 { key, format } => rc4_apply(&parse_key(key, *format)?, &input),
			CodecOp::Hash(algo) => Ok(to_hex(&hash_bytes(*algo, &input)).into_bytes()),
			CodecOp::Hmac { algo, key, format } => Ok(to_hex(&hmac_bytes(*algo, &parse_key(key, *format)?, &input)).into_bytes()),
			CodecOp::Cipher { algo, mode, encrypt, key, key_format, iv, iv_format } => {
				let key = parse_key(key, *key_format)?;
				let iv = if iv.is_empty() { Vec::new() } else { iv_format.parse(iv)? };
				block_crypt(*algo, *mode, *encrypt, &key, &iv, &input)
			}
			CodecOp::JwtDecode => jwt_decode(text().trim()).map(String::into_bytes).ok_or_else(|| "Not a JWT".to_owned()),
			CodecOp::Magic => Ok(smart_decode(&text()).output.into_bytes()),
			CodecOp::PrettyJson => pretty_json(&text()).map(String::into_bytes).ok_or_else(|| "Not valid JSON".to_owned()),
		}
	}
}

impl CodecOp {
	fn inverse(&self) -> Option<CodecOp> {
		Some(match self {
			CodecOp::ToBase64 => CodecOp::FromBase64,
			CodecOp::FromBase64 => CodecOp::ToBase64,
			CodecOp::ToBase64Url => CodecOp::FromBase64Url,
			CodecOp::FromBase64Url => CodecOp::ToBase64Url,
			CodecOp::ToHex => CodecOp::FromHex,
			CodecOp::FromHex => CodecOp::ToHex,
			CodecOp::ToBase32 => CodecOp::FromBase32,
			CodecOp::FromBase32 => CodecOp::ToBase32,
			CodecOp::UrlEncode => CodecOp::UrlDecode,
			CodecOp::UrlDecode => CodecOp::UrlEncode,
			CodecOp::HtmlEncode => CodecOp::HtmlDecode,
			CodecOp::HtmlDecode => CodecOp::HtmlEncode,
			CodecOp::UnicodeEscape => CodecOp::UnicodeUnescape,
			CodecOp::UnicodeUnescape => CodecOp::UnicodeEscape,
			CodecOp::ToBinary => CodecOp::FromBinary,
			CodecOp::FromBinary => CodecOp::ToBinary,
			CodecOp::ToDecimal => CodecOp::FromDecimal,
			CodecOp::FromDecimal => CodecOp::ToDecimal,
			CodecOp::Reverse => CodecOp::Reverse,
			CodecOp::Rot13 => CodecOp::Rot13,
			CodecOp::Rot47 => CodecOp::Rot47,
			CodecOp::Caesar(shift) => CodecOp::Caesar(-shift),
			CodecOp::Xor { key, format } => CodecOp::Xor { key: key.clone(), format: *format },
			CodecOp::Rc4 { key, format } => CodecOp::Rc4 { key: key.clone(), format: *format },
			CodecOp::Cipher { algo, mode, encrypt, key, key_format, iv, iv_format } => CodecOp::Cipher { algo: *algo, mode: *mode, encrypt: !encrypt, key: key.clone(), key_format: *key_format, iv: iv.clone(), iv_format: *iv_format },
			CodecOp::ToUpper | CodecOp::ToLower | CodecOp::Hash(_) | CodecOp::Hmac { .. } | CodecOp::JwtDecode | CodecOp::Magic | CodecOp::PrettyJson => return None,
		})
	}
}

fn recipe_inverse(recipe: &[CodecOp]) -> Option<Vec<CodecOp>> {
	recipe.iter().rev().map(CodecOp::inverse).collect()
}

fn run_recipe(input: Vec<u8>, recipe: &[CodecOp]) -> Result<Vec<u8>, (usize, String)> {
	let mut bytes = input;
	for (index, op) in recipe.iter().enumerate() {
		bytes = op.apply(bytes).map_err(|error| (index, error))?;
	}
	Ok(bytes)
}

fn dialog_keys(ctx: &egui::Context) -> (bool, bool) {
	ctx.input(|input| (input.key_pressed(egui::Key::Enter), input.key_pressed(egui::Key::Escape)))
}

fn host_matches_pattern(pattern: &str, host: &str) -> bool {
	match pattern.strip_prefix("*.") {
		Some(suffix) => host.len() > suffix.len() && host.to_ascii_lowercase().ends_with(&format!(".{}", suffix.to_ascii_lowercase())),
		None => host.eq_ignore_ascii_case(pattern),
	}
}

fn rule_color(settings: &ColorSettings, compiled: &[Option<regex::Regex>], subject: &RuleSubject) -> Option<[u8; 3]> {
	if !settings.enabled { return None; }
	let list = |text: &str| text.split(',').map(|value| value.trim().to_ascii_lowercase()).filter(|value| !value.is_empty()).collect::<Vec<_>>();
	for (position, rule) in settings.rules.iter().enumerate() {
		if !rule.enabled { continue; }
		let regex = compiled.get(position).and_then(Option::as_ref);
		let matched = match rule.kind {
			ColorRuleKind::DomainAuto => {
				if let Some(color) = settings.domain_colors.get(subject.host) { return Some(*color); }
				false
			}
			ColorRuleKind::Domain => list(&rule.value).iter().any(|pattern| host_matches_pattern(pattern, subject.host)),
			ColorRuleKind::UrlRegex => regex.is_some_and(|regex| regex.is_match(subject.url)),
			ColorRuleKind::RequestRegex => regex.is_some_and(|regex| regex.is_match(subject.request)),
			ColorRuleKind::ResponseRegex => regex.zip(subject.response).is_some_and(|(regex, response)| regex.is_match(response)),
			ColorRuleKind::StatusCode => !rule.value.trim().is_empty()
				&& subject.status.is_some()
				&& StatusFilter { include: rule.value.clone(), exclude: String::new() }.matches(subject.status),
			ColorRuleKind::MimeType => rule.mime.is_some() && subject.mime == rule.mime,
			ColorRuleKind::Method => list(&rule.value).contains(&subject.method.to_ascii_lowercase()),
			ColorRuleKind::Extension => !list(&rule.value).is_empty()
				&& ExtensionFilter { show_only_enabled: true, show_only: rule.value.clone(), hide_enabled: false, hide: String::new() }.matches(subject.path),
			ColorRuleKind::InScope => subject.in_scope,
			ColorRuleKind::HasParameters => subject.has_parameters,
		};
		if matched { return Some(rule.color); }
	}
	None
}

fn random_color(seed: f32, position: usize) -> [u8; 3] {
	let hue = (seed + position as f32 * 0.618_034).fract();
	let color = egui::Color32::from(egui::ecolor::Hsva::new(hue, 0.65, 0.9, 1.0));
	[color.r(), color.g(), color.b()]
}

fn highlight_fill(color: [u8; 3], alpha: u8) -> egui::Color32 {
	egui::Color32::from_rgba_unmultiplied(color[0], color[1], color[2], alpha)
}

/// Named colors offered by the right-click "Assign color" menu for highlighting a single request.
/// All are light enough to read black text, so they work as swatch buttons in the menu.
const HIGHLIGHT_SWATCHES: [(&str, [u8; 3]); 9] = [
	("Red", [0xE5, 0x73, 0x73]),
	("Orange", [0xFF, 0xB0, 0x74]),
	("Yellow", [0xF2, 0xE0, 0x6A]),
	("Green", [0x9C, 0xCC, 0x65]),
	("Cyan", [0x4D, 0xD0, 0xE1]),
	("Blue", [0x64, 0xB5, 0xF6]),
	("Pink", [0xF4, 0x8F, 0xB1]),
	("Magenta", [0xBA, 0x68, 0xC8]),
	("Gray", [0xBD, 0xBD, 0xBD]),
];

fn dashed_rect(rect: egui::Rect, stroke: egui::Stroke, zoom: f32) -> Vec<egui::Shape> {
	let points = [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom(), rect.left_top()];
	egui::Shape::dashed_line(&points, stroke, 5.0 * zoom.max(0.5), 3.0 * zoom.max(0.5))
}

fn site_node_representative(node: &SiteMapNode) -> Option<usize> {
	node.requests.last().copied().or_else(|| node.children.values().find_map(site_node_representative))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColorsTab {
	Highlighting,
	Syntax,
}

struct ColorsDraft {
	settings: ColorSettings,
	tab: ColorsTab,
	error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RequestAction {
	SendToRepeater(usize),
	AddToScope(usize),
	ExcludeFromScope(usize),
	SendUrlToRepeater(String),
	AddUrlToScope(String),
	ExcludeUrlFromScope(String),
	AddHostToScope(String),
	ExcludeHostFromScope(String),
	Select(usize),
	Decode(String),
	SendToCodec(String),
	AddMatchReplace { match_str: String, target: MrTarget },
	SendWsSessionToRepeater(u64),
	SendWsFrameToRepeater { session_id: u64, msg_index: usize },
	SendWsSessionToWsRepeater(u64),
	SendWsFrameToWsRepeater { session_id: u64, msg_index: usize },
	SendWsChainToWsRepeater(String),
	AddNote(usize),
	RegisterIssue(usize),
	SendToFuzzer(usize),
	SendToPlugin { plugin_id: u64, action: String, index: usize },
	/// Highlight a single request with `color` (or clear it with `None`); shows in History & Scope.
	AssignColor { index: usize, color: Option<[u8; 3]> },
}

#[derive(Clone, Debug, PartialEq)]
struct RedirectHop {
	request: Option<usize>,
	method: String,
	scheme: String,
	host: String,
	url: String,
	status: Option<u16>,
}

#[derive(Clone, Debug, PartialEq)]
struct RedirectChain {
	hops: Vec<RedirectHop>,
	current: usize,
	next: Option<usize>,
	target: Option<String>,
	notes: Vec<String>,
}

fn request_url_parts(traffic: &[TrafficEntry], index: usize) -> Option<(String, String, String, u16, String, String)> {
	let request = traffic.get(index).filter(|request| request.kind == "Request")?;
	let (method, host, port, endpoint) = App::request_columns(request);
	if host == "—" { return None; }
	let scheme = request.scheme.unwrap_or("http").to_owned();
	let path = normalize_url_path(&endpoint);
	Some((canonical_url(&scheme, &host, port, &path), scheme, host, port, path, method))
}

fn response_status(traffic: &[TrafficEntry], index: usize) -> Option<u16> {
	let response = App::response_index(traffic, index)?;
	traffic[response].summary.split_whitespace().nth(1)?.parse().ok()
}

fn redirect_target(traffic: &[TrafficEntry], index: usize) -> Option<String> {
	let status = response_status(traffic, index)?;
	if !(300..400).contains(&status) || status == 304 { return None; }
	let response = App::response_index(traffic, index)?;
	let location = http_header_value(&traffic[response].detail, "location")?;
	let (_, scheme, host, port, path, _) = request_url_parts(traffic, index)?;
	let default_port = if scheme == "https" { 443 } else { 80 };
	let authority = if port == default_port { host } else { format_server_port(&host, port) };
	let absolute = resolve_link(location, &scheme, &authority, &path)?;
	let (scheme, host, port, path) = parse_absolute_url(&absolute)?;
	Some(canonical_url(&scheme, &host, port, &path))
}

fn follow_redirect(traffic: &[TrafficEntry], index: usize) -> Option<usize> {
	let target = redirect_target(traffic, index)?;
	let start = App::response_index(traffic, index).unwrap_or(index) + 1;
	(start..traffic.len()).find(|&candidate| request_url_parts(traffic, candidate).is_some_and(|(url, ..)| url == target))
}

fn redirect_source(traffic: &[TrafficEntry], index: usize) -> Option<usize> {
	let (url, ..) = request_url_parts(traffic, index)?;
	(index.saturating_sub(500)..index).rev().find(|&candidate| {
		redirect_target(traffic, candidate).as_deref() == Some(url.as_str()) && follow_redirect(traffic, candidate) == Some(index)
	})
}

fn redirect_chain(traffic: &[TrafficEntry], index: usize) -> Option<RedirectChain> {
	request_url_parts(traffic, index)?;
	let mut start = index;
	let mut visited = HashSet::from([index]);
	while let Some(source) = redirect_source(traffic, start) {
		if !visited.insert(source) || visited.len() > 20 { break; }
		start = source;
	}
	let mut hops: Vec<RedirectHop> = Vec::new();
	let mut notes = Vec::new();
	let mut cursor = Some(start);
	while let Some(request) = cursor {
		let Some((url, scheme, host, _, _, method)) = request_url_parts(traffic, request) else { break; };
		hops.push(RedirectHop { request: Some(request), method, scheme, host, url, status: response_status(traffic, request) });
		if hops.len() >= 20 { break; }
		let Some(target) = redirect_target(traffic, request) else { break; };
		if let Some(earlier) = hops.iter().position(|hop| hop.url == target) {
			notes.push(format!("Redirect loop: hop {} points back to hop {}", hops.len(), earlier + 1));
			break;
		}
		cursor = follow_redirect(traffic, request);
		if cursor.is_none() {
			let (scheme, host, ..) = parse_absolute_url(&target).unwrap_or_default();
			hops.push(RedirectHop { request: None, method: "GET".to_owned(), scheme, host, url: target, status: None });
			notes.push("The final redirect target was not requested in the captured traffic".to_owned());
		}
	}
	if hops.len() < 2 { return None; }
	for (position, pair) in hops.windows(2).enumerate() {
		let (from, to) = (&pair[0], &pair[1]);
		if from.host != to.host { notes.push(format!("Hop {} to {} leaves {} for {}", position + 1, position + 2, from.host, to.host)); }
		if from.scheme == "https" && to.scheme == "http" { notes.push(format!("HTTPS downgraded to HTTP at hop {}", position + 2)); }
		if to.request.is_some() && from.method != to.method { notes.push(format!("Method changed from {} to {} at hop {}", from.method, to.method, position + 2)); }
	}
	let current = hops.iter().position(|hop| hop.request == Some(index))?;
	Some(RedirectChain { hops, current, next: follow_redirect(traffic, index), target: redirect_target(traffic, index), notes })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct SavedSearch {
	name: String,
	search: SearchFilter,
}

fn upsert_saved_search(saved: &mut Vec<SavedSearch>, name: &str, search: &SearchFilter) -> bool {
	let name = name.trim();
	let mut search = search.clone();
	search.term = search.term.trim_end_matches(['\r', '\n']).to_owned();
	if let Some(existing) = saved.iter_mut().find(|existing| existing.name.eq_ignore_ascii_case(name)) {
		existing.search = search;
		return true;
	}
	saved.push(SavedSearch { name: name.to_owned(), search });
	saved.sort_by_key(|entry| entry.name.to_lowercase());
	false
}

struct FilterDraft {
	target: AppTab,
	filter: TrafficFilter,
	saved_name: String,
	error: Option<String>,
}

struct NoteDraft {
	index: usize,
	text: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum IssueSeverity {
	#[default]
	Info,
	Low,
	Medium,
	High,
	Critical,
}

impl IssueSeverity {
	const ALL: [IssueSeverity; 5] = [
		IssueSeverity::Info,
		IssueSeverity::Low,
		IssueSeverity::Medium,
		IssueSeverity::High,
		IssueSeverity::Critical,
	];

	fn label(self) -> &'static str {
		match self {
			IssueSeverity::Info => "Info",
			IssueSeverity::Low => "Low",
			IssueSeverity::Medium => "Medium",
			IssueSeverity::High => "High",
			IssueSeverity::Critical => "Critical",
		}
	}

	fn color(self) -> egui::Color32 {
		match self {
			IssueSeverity::Info => egui::Color32::from_rgb(120, 170, 220),
			IssueSeverity::Low => egui::Color32::from_rgb(102, 187, 106),
			IssueSeverity::Medium => egui::Color32::from_rgb(255, 193, 7),
			IssueSeverity::High => egui::Color32::from_rgb(255, 112, 67),
			IssueSeverity::Critical => egui::Color32::from_rgb(220, 60, 60),
		}
	}

}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
struct Issue {
	id: u64,
	name: String,
	#[serde(default)]
	detail: String,
	#[serde(default)]
	cwe: String,
	#[serde(default)]
	cwe_name: String,
	#[serde(default)]
	cvss: String,
	#[serde(default)]
	severity: IssueSeverity,
	#[serde(default)]
	request: Option<usize>,
	#[serde(default)]
	time: Option<i64>,
}

/// Background self-update events delivered from worker threads to the UI thread.
enum UpdaterEvent {
	Checked(Result<Option<updater::Available>, String>),
	Applied(Result<String, String>),
}

/// What the Updates dialog is currently showing.
#[derive(Default)]
enum UpdateUi {
	#[default]
	Idle,
	Checking,
	UpToDate,
	Available(updater::Available),
	Updating,
	Done(String),
	Error(String),
}

/// State for the "unlock encrypted project" dialog shown when opening an encrypted project.
struct UnlockPrompt {
	name: String,
	path: String,
	input: zeroize::Zeroizing<String>,
	error: Option<String>,
	from_startup: bool,
	remember_keychain: bool,
}

/// How the Issues list is ordered. `Manual` keeps the user's hand-arranged order (reorder with the
/// ↑/↓ buttons); the others are computed views that don't disturb the manual order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum IssueSort {
	#[default]
	Newest,
	Oldest,
	Severity,
	Name,
	Manual,
}

impl IssueSort {
	const ALL: [IssueSort; 5] = [IssueSort::Newest, IssueSort::Oldest, IssueSort::Severity, IssueSort::Name, IssueSort::Manual];
	fn label(self) -> &'static str {
		match self {
			IssueSort::Newest => "Newest first",
			IssueSort::Oldest => "Oldest first",
			IssueSort::Severity => "Severity",
			IssueSort::Name => "Name (A–Z)",
			IssueSort::Manual => "Manual (↑↓)",
		}
	}
}

fn severity_rank(s: IssueSeverity) -> u8 {
	match s {
		IssueSeverity::Critical => 4,
		IssueSeverity::High => 3,
		IssueSeverity::Medium => 2,
		IssueSeverity::Low => 1,
		IssueSeverity::Info => 0,
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cvss31Metrics {
	av: char,
	ac: char,
	pr: char,
	ui: char,
	scope: char,
	c: char,
	i: char,
	a: char,
}

impl Default for Cvss31Metrics {
	fn default() -> Self {
		Cvss31Metrics { av: 'N', ac: 'L', pr: 'N', ui: 'N', scope: 'U', c: 'N', i: 'N', a: 'N' }
	}
}

impl Cvss31Metrics {
	const AV: [(char, &'static str); 4] = [('N', "Network"), ('A', "Adjacent"), ('L', "Local"), ('P', "Physical")];
	const AC: [(char, &'static str); 2] = [('L', "Low"), ('H', "High")];
	const PR: [(char, &'static str); 3] = [('N', "None"), ('L', "Low"), ('H', "High")];
	const UI: [(char, &'static str); 2] = [('N', "None"), ('R', "Required")];
	const SCOPE: [(char, &'static str); 2] = [('U', "Unchanged"), ('C', "Changed")];
	const IMPACT: [(char, &'static str); 3] = [('N', "None"), ('L', "Low"), ('H', "High")];

	/// Parses a vector this calculator produced (or a hand-typed "AV:N/AC:L/.../A:N" string,
	/// with or without the "CVSS:3.1/" prefix and any score/severity text around it). Unknown or
	/// missing metrics fall back to the default for that metric, so a partial/garbled string
	/// degrades gracefully instead of failing outright.
	fn parse(text: &str) -> Self {
		let mut metrics = Cvss31Metrics::default();
		for segment in text.split(['/', ' ', '(', ')']) {
			let Some((key, value)) = segment.split_once(':') else { continue; };
			let Some(letter) = value.chars().next() else { continue; };
			match key {
				"AV" => metrics.av = letter,
				"AC" => metrics.ac = letter,
				"PR" => metrics.pr = letter,
				"UI" => metrics.ui = letter,
				"S" => metrics.scope = letter,
				"C" => metrics.c = letter,
				"I" => metrics.i = letter,
				"A" => metrics.a = letter,
				_ => {}
			}
		}
		metrics
	}

	fn vector(&self) -> String {
		format!("CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}", self.av, self.ac, self.pr, self.ui, self.scope, self.c, self.i, self.a)
	}

	/// The official CVSS v3.1 base score formula (first.org): weights below are the spec's
	/// published metric values, `roundup` matches the spec's integer-math rounding exactly
	/// (plain float rounding misclassifies scores like 4.0 due to binary floating-point error).
	fn score(&self) -> f64 {
		let av: f64 = match self.av { 'N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2, _ => 0.85 };
		let ac: f64 = match self.ac { 'L' => 0.77, 'H' => 0.44, _ => 0.77 };
		let changed = self.scope == 'C';
		let pr: f64 = match (self.pr, changed) {
			('N', _) => 0.85,
			('L', true) => 0.68,
			('L', false) => 0.62,
			('H', true) => 0.50,
			('H', false) => 0.27,
			_ => 0.85,
		};
		let ui: f64 = match self.ui { 'N' => 0.85, 'R' => 0.62, _ => 0.85 };
		let impact = |value: char| -> f64 { match value { 'N' => 0.0, 'L' => 0.22, 'H' => 0.56, _ => 0.0 } };
		let (c, i, a) = (impact(self.c), impact(self.i), impact(self.a));
		let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
		let impact_score = if changed {
			7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
		} else {
			6.42 * iss
		};
		if impact_score <= 0.0 { return 0.0; }
		let exploitability = 8.22 * av * ac * pr * ui;
		let roundup = |value: f64| {
			let scaled = (value * 100_000.0).round() as i64;
			if scaled % 10_000 == 0 { scaled as f64 / 100_000.0 } else { (scaled / 10_000 + 1) as f64 / 10.0 }
		};
		if changed {
			roundup((1.08 * (impact_score + exploitability)).min(10.0))
		} else {
			roundup((impact_score + exploitability).min(10.0))
		}
	}

	fn severity(score: f64) -> IssueSeverity {
		match score {
			s if s <= 0.0 => IssueSeverity::Info,
			s if s < 4.0 => IssueSeverity::Low,
			s if s < 7.0 => IssueSeverity::Medium,
			s if s < 9.0 => IssueSeverity::High,
			_ => IssueSeverity::Critical,
		}
	}
}

/// One CVSS metric's dropdown (e.g. Attack Vector). Returns true if the user picked a
/// different value this frame, so the caller knows to recompute and persist the score.
fn cvss_metric_row(ui: &mut egui::Ui, id: &str, label: &str, value: &mut char, options: &[(char, &'static str)]) -> bool {
	let mut changed = false;
	ui.vertical(|ui| {
		ui.label(label);
		let current = options.iter().find(|(code, _)| *code == *value).map_or("?", |(_, name)| name);
		egui::ComboBox::from_id_salt(id).selected_text(current).show_ui(ui, |ui| {
			for (code, name) in options {
				if ui.selectable_value(value, *code, *name).clicked() { changed = true; }
			}
		});
	});
	changed
}

#[derive(Default)]
struct ScopeListEditor {
	input: String,
	selected: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum ScopeView {
	#[default]
	Tree,
	MindMap,
	Graph,
	Endpoints,
	Parameters,
	StatusCodes,
	Subdomains,
	Resources,
}

impl ScopeView {
	const ALL: [ScopeView; 8] = [ScopeView::Tree, ScopeView::MindMap, ScopeView::Graph, ScopeView::Subdomains, ScopeView::Endpoints, ScopeView::Parameters, ScopeView::StatusCodes, ScopeView::Resources];

	fn title(self) -> &'static str {
		match self {
			ScopeView::Tree => "Tree",
			ScopeView::MindMap => "Mind map",
			ScopeView::Graph => "Graph",
			ScopeView::Endpoints => "Endpoints",
			ScopeView::Parameters => "Parameters",
			ScopeView::StatusCodes => "Status codes",
			ScopeView::Subdomains => "Subdomains",
			ScopeView::Resources => "Resources",
		}
	}
}

struct EndpointSummary {
	site: String,
	path: String,
	methods: BTreeSet<String>,
	statuses: BTreeSet<u16>,
	hits: usize,
	params: BTreeSet<String>,
	latest: Option<usize>,
	discovered: Option<String>,
}

struct ParameterSummary {
	name: String,
	location: &'static str,
	hits: usize,
	endpoints: BTreeMap<String, usize>,
	samples: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum AlertKind {
	NewSubdomain,
	CloudStorage,
	RelatedDomain,
}

impl AlertKind {
	fn title(self) -> &'static str {
		match self {
			AlertKind::NewSubdomain => "New subdomain",
			AlertKind::CloudStorage => "Cloud storage",
			AlertKind::RelatedDomain => "Related domain",
		}
	}

	fn color(self) -> egui::Color32 {
		match self {
			AlertKind::NewSubdomain => egui::Color32::from_rgb(255, 193, 7),
			AlertKind::CloudStorage => egui::Color32::from_rgb(239, 83, 80),
			AlertKind::RelatedDomain => egui::Color32::from_rgb(171, 140, 255),
		}
	}
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ScopeAlert {
	kind: AlertKind,
	rule: String,
	url: String,
	detail: String,
	time: i64,
	#[serde(skip)]
	request: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct AlertSettings {
	new_subdomains: bool,
	cloud_storage: bool,
	related_domains: bool,
}

impl Default for AlertSettings {
	fn default() -> Self {
		AlertSettings { new_subdomains: true, cloud_storage: true, related_domains: true }
	}
}

/// Categories of recon material the Miner extracts from in-scope response bodies (JSMiner-style).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
enum ResourceKind {
	Secret,
	Endpoint,
	Path,
	Subdomain,
	Domain,
	Email,
	CloudStorage,
	Ip,
	Username,
	Technology,
}

impl ResourceKind {
	const ALL: [ResourceKind; 10] = [
		ResourceKind::Secret, ResourceKind::Endpoint, ResourceKind::Path,
		ResourceKind::Subdomain, ResourceKind::Domain, ResourceKind::Email, ResourceKind::CloudStorage,
		ResourceKind::Ip, ResourceKind::Username, ResourceKind::Technology,
	];
	fn title(self) -> &'static str {
		match self {
			ResourceKind::Secret => "Secrets / keys",
			ResourceKind::Endpoint => "Endpoints",
			ResourceKind::Path => "Paths",
			ResourceKind::Subdomain => "Subdomains",
			ResourceKind::Domain => "Domains",
			ResourceKind::Email => "Emails",
			ResourceKind::CloudStorage => "Cloud storage",
			ResourceKind::Ip => "IP addresses",
			ResourceKind::Username => "Usernames",
			ResourceKind::Technology => "Technologies",
		}
	}
	fn color(self) -> egui::Color32 {
		match self {
			ResourceKind::Secret => egui::Color32::from_rgb(239, 83, 80),
			ResourceKind::Endpoint => egui::Color32::from_rgb(66, 165, 245),
			ResourceKind::Path => egui::Color32::from_rgb(120, 190, 255),
			ResourceKind::Subdomain => egui::Color32::from_rgb(255, 193, 7),
			ResourceKind::Domain => egui::Color32::from_rgb(171, 140, 255),
			ResourceKind::Email => egui::Color32::from_rgb(102, 187, 106),
			ResourceKind::CloudStorage => egui::Color32::from_rgb(255, 138, 101),
			ResourceKind::Ip => egui::Color32::from_rgb(77, 208, 225),
			ResourceKind::Username => egui::Color32::from_rgb(255, 167, 38),
			ResourceKind::Technology => egui::Color32::from_rgb(149, 117, 205),
		}
	}
}

#[derive(Clone, Debug)]
struct Resource {
	kind: ResourceKind,
	value: String,
	detail: String,
	sources: Vec<usize>,
}

/// Broad category a passively-detected technology falls into. Drives the colour in the Miner's
/// technology table; it has no behavioural meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TechCategory { Server, Language, Framework, Cms, JsLibrary, Analytics, Cdn, Security, Other }

impl TechCategory {
	fn label(self) -> &'static str {
		match self {
			TechCategory::Server => "Server",
			TechCategory::Language => "Language",
			TechCategory::Framework => "Framework",
			TechCategory::Cms => "CMS",
			TechCategory::JsLibrary => "JS library",
			TechCategory::Analytics => "Analytics",
			TechCategory::Cdn => "CDN / proxy",
			TechCategory::Security => "Security",
			TechCategory::Other => "Other",
		}
	}
	fn color(self) -> egui::Color32 {
		match self {
			TechCategory::Server => egui::Color32::from_rgb(66, 165, 245),
			TechCategory::Language => egui::Color32::from_rgb(171, 140, 255),
			TechCategory::Framework => egui::Color32::from_rgb(102, 187, 106),
			TechCategory::Cms => egui::Color32::from_rgb(255, 193, 7),
			TechCategory::JsLibrary => egui::Color32::from_rgb(120, 190, 255),
			TechCategory::Analytics => egui::Color32::from_rgb(255, 138, 101),
			TechCategory::Cdn => egui::Color32::from_rgb(0, 200, 180),
			TechCategory::Security => egui::Color32::from_rgb(239, 83, 80),
			TechCategory::Other => egui::Color32::from_rgb(180, 180, 180),
		}
	}
}

/// A technology (and optional version) fingerprinted passively from in-scope response headers and
/// bodies. `evidence` records the header/markup that revealed it; `sources` are traffic indices.
#[derive(Clone, Debug)]
struct DetectedTech {
	name: String,
	version: Option<String>,
	category: TechCategory,
	evidence: String,
	sources: Vec<usize>,
}

/// One vulnerability record returned by a CVE lookup (NVD). Reference links to the other sources
/// (Exploit-DB, GitHub, MITRE, …) are built on the fly in the UI from the technology name/version.
#[derive(Clone, Debug)]
struct CveEntry {
	id: String,
	summary: String,
	score: Option<f32>,
	severity: String,
	published: String,
	url: String,
}

/// Named secret/token patterns. Compiled once. Each matches the whole token.
fn resource_secret_rules() -> &'static [(&'static str, regex::Regex)] {
	static RULES: std::sync::OnceLock<Vec<(&'static str, regex::Regex)>> = std::sync::OnceLock::new();
	RULES.get_or_init(|| {
		let mut rules = Vec::new();
		let mut add = |name: &'static str, pattern: &str| {
			if let Ok(regex) = regex::Regex::new(pattern) { rules.push((name, regex)); }
		};
		add("AWS access key", r"AKIA[0-9A-Z]{16}");
		add("Google API key", r"AIza[0-9A-Za-z_\-]{35}");
		add("Google OAuth token", r"ya29\.[0-9A-Za-z_\-]{20,}");
		add("Slack token", r"xox[baprs]-[0-9A-Za-z-]{10,48}");
		add("Slack webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+");
		add("GitHub token", r"gh[pousr]_[0-9A-Za-z]{36,}");
		add("Stripe secret key", r"sk_live_[0-9A-Za-z]{24,}");
		add("Stripe publishable key", r"pk_live_[0-9A-Za-z]{24,}");
		add("JWT", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}");
		add("Private key block", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----");
		rules
	})
}

fn resource_regex(pattern: &str, slot: &'static std::sync::OnceLock<regex::Regex>) -> &'static regex::Regex {
	slot.get_or_init(|| regex::Regex::new(pattern).expect("valid resource regex"))
}

/// True when a hostname's last label looks like a static file extension, so it's junk for the
/// Domains/Subdomains buckets (e.g. "jquery.min.js", "logo.svg").
fn resource_host_is_file(host: &str) -> bool {
	const EXTENSIONS: [&str; 24] = [
		"js", "mjs", "css", "map", "json", "html", "htm", "php", "png", "jpg", "jpeg", "gif",
		"svg", "ico", "webp", "woff", "woff2", "ttf", "eot", "xml", "txt", "pdf", "wasm", "md",
	];
	host.rsplit('.').next().is_some_and(|ext| EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Passively pulls recon material out of a response body: secrets, absolute endpoints, relative
/// paths, hostnames (classified as domains vs subdomains), emails and cloud-storage buckets.
/// Returns `(kind, value, detail)` triples; callers deduplicate.
/// Classifies a hostname found in a body. To avoid the flood of false positives (`this.state`,
/// `object.property`, version strings, unrelated third-party hosts), a host is only kept as a
/// Domain/Subdomain when it belongs to an in-scope registrable domain (`base_domain`): the apex
/// itself becomes a Domain, anything under it a Subdomain, and everything else is dropped. Cloud
/// storage buckets are the exception — they're always surfaced, in or out of scope.
fn classify_resource_host(out: &mut Vec<(ResourceKind, String, String)>, host: &str, base_domain: Option<&str>) {
	let host = host.trim_matches('.').to_ascii_lowercase();
	if host.is_empty() || !host.contains('.') || resource_host_is_file(&host) { return; }
	if let Some(provider) = cloud_storage_provider(&host) {
		out.push((ResourceKind::CloudStorage, host, provider.to_owned()));
		return;
	}
	let Some(base) = base_domain.map(str::to_ascii_lowercase).filter(|base| base.contains('.')) else { return; };
	if host == base {
		out.push((ResourceKind::Domain, host, String::new()));
	} else if host.ends_with(&format!(".{base}")) {
		out.push((ResourceKind::Subdomain, host, String::new()));
	}
}

/// `base_domain` is the registrable domain of the in-scope request this body came from; host
/// extraction is scoped to it (see `classify_resource_host`).
fn extract_resources(body: &str, base_domain: Option<&str>, custom_secret_rules: &[(String, regex::Regex)]) -> Vec<(ResourceKind, String, String)> {
	let mut out: Vec<(ResourceKind, String, String)> = Vec::new();

	for (name, regex) in resource_secret_rules() {
		for found in regex.find_iter(body).take(200) {
			out.push((ResourceKind::Secret, found.as_str().to_owned(), (*name).to_owned()));
		}
	}
	// User-defined secret rules (Settings → Detection) extend the built-in set.
	for (name, regex) in custom_secret_rules {
		for found in regex.find_iter(body).take(200) {
			out.push((ResourceKind::Secret, found.as_str().to_owned(), name.clone()));
		}
	}
	static GENERIC: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let generic = resource_regex(r#"(?i)(api[_-]?key|secret|token|passwd|password|access[_-]?key|auth[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']([A-Za-z0-9_\-\.=+/]{8,})["']"#, &GENERIC);
	for caps in generic.captures_iter(body).take(200) {
		if let (Some(name), Some(value)) = (caps.get(1), caps.get(2)) {
			out.push((ResourceKind::Secret, value.as_str().to_owned(), name.as_str().to_ascii_lowercase()));
		}
	}
	static EMAIL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	for found in resource_regex(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", &EMAIL).find_iter(body).take(500) {
		out.push((ResourceKind::Email, found.as_str().to_ascii_lowercase(), String::new()));
	}
	static URLRE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	for found in resource_regex(r#"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%\-\[\]]+"#, &URLRE).find_iter(body).take(1000) {
		let url = found.as_str().trim_end_matches(|c| matches!(c, '"' | '\'' | ')' | ',' | ';' | '.' | '>' | '<' | '`')).to_owned();
		if let Some((_, host, _, _)) = parse_absolute_url(&url) { classify_resource_host(&mut out, &host, base_domain); }
		out.push((ResourceKind::Endpoint, url, String::new()));
	}
	static PATHRE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	for caps in resource_regex(r#"["'`](/[A-Za-z0-9_\-./]{2,}(?:\?[A-Za-z0-9_\-./=&%]*)?)["'`]"#, &PATHRE).captures_iter(body).take(1000) {
		if let Some(path) = caps.get(1) {
			let path = path.as_str();
			if !path.starts_with("//") { out.push((ResourceKind::Path, path.to_owned(), String::new())); }
		}
	}
	static DOMRE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	for found in resource_regex(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}", &DOMRE).find_iter(body).take(1000) {
		classify_resource_host(&mut out, found.as_str(), base_domain);
	}
	out
}

/// Extracts the bare host from a site string like `https://example.com:8443` → `example.com`.
fn host_from_site(site: &str) -> String {
	let rest = site.split_once("://").map_or(site, |(_, rest)| rest);
	let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
	split_host_port(authority, 0).map(|(host, _)| host).unwrap_or_default()
}

/// Shortens a graph node label so long resource values don't stretch the canvas off-screen.
fn graph_truncate(value: &str) -> String {
	const MAX: usize = 48;
	if value.chars().count() <= MAX { return value.to_owned(); }
	let kept: String = value.chars().take(MAX).collect();
	format!("{kept}…")
}

thread_local! {
	/// Per-frame snapshot of enabled action-capable plugins `(plugin_id, plugin_name, action_name,
	/// action_title)`, refreshed in `update`. Lets the (static) request context menu render a
	/// "Send to plugin" submenu without threading the plugin list through every caller.
	static PLUGIN_ACTION_MENU: std::cell::RefCell<Vec<(u64, String, String, String)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Maps a plugin's resource `kind` string to the Miner's `ResourceKind` (defaults to Endpoint).
fn resource_kind_from_tag(tag: &str) -> ResourceKind {
	match tag.trim().to_ascii_lowercase().as_str() {
		"secret" | "secrets" | "key" => ResourceKind::Secret,
		"path" => ResourceKind::Path,
		"subdomain" => ResourceKind::Subdomain,
		"domain" => ResourceKind::Domain,
		"email" => ResourceKind::Email,
		"cloud" | "cloudstorage" | "cloud_storage" => ResourceKind::CloudStorage,
		"ip" | "ipv4" | "ipv6" | "address" => ResourceKind::Ip,
		"user" | "username" | "account" => ResourceKind::Username,
		"tech" | "technology" | "software" | "stack" => ResourceKind::Technology,
		_ => ResourceKind::Endpoint,
	}
}

/// Maps a plugin's severity string to `IssueSeverity`.
fn parse_issue_severity(severity: &str) -> IssueSeverity {
	match severity.trim().to_ascii_lowercase().as_str() {
		"low" => IssueSeverity::Low,
		"medium" | "moderate" => IssueSeverity::Medium,
		"high" => IssueSeverity::High,
		"critical" => IssueSeverity::Critical,
		_ => IssueSeverity::Info,
	}
}

/// Paints a severity icon (shape + colour) for an issue, allocating a small square. Shapes are
/// drawn with the painter rather than glyphs, so there's no missing-font "tofu" risk: Info/Low/
/// Medium are a dot (ring / filled), High/Critical a warning triangle (Critical gets a "!").
/// Hover shows the severity name.
fn draw_severity_icon(ui: &mut egui::Ui, severity: IssueSeverity) {
	let (rect, response) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
	let color = severity.color();
	let center = rect.center();
	let painter = ui.painter();
	match severity {
		IssueSeverity::Info => { painter.circle_stroke(center, 5.0, egui::Stroke::new(2.0_f32, color)); }
		IssueSeverity::Low | IssueSeverity::Medium => { painter.circle_filled(center, 5.5, color); }
		IssueSeverity::High | IssueSeverity::Critical => {
			let r = 7.0_f32;
			let points = vec![
				center + egui::vec2(0.0, -r),
				center + egui::vec2(r * 0.9, r * 0.72),
				center + egui::vec2(-r * 0.9, r * 0.72),
			];
			painter.add(egui::Shape::convex_polygon(points, color, egui::Stroke::NONE));
			if severity == IssueSeverity::Critical {
				painter.text(center + egui::vec2(0.0, 1.5), egui::Align2::CENTER_CENTER, "!", egui::FontId::proportional(9.0), egui::Color32::WHITE);
			}
		}
	}
	response.on_hover_text(severity.label());
}

/// Colour for a plugin activity entry's category tag.
fn activity_color(kind: plugins::ActivityKind) -> egui::Color32 {
	match kind {
		plugins::ActivityKind::Issue => egui::Color32::from_rgb(239, 83, 80),
		plugins::ActivityKind::Resource => egui::Color32::from_rgb(0, 200, 180),
		plugins::ActivityKind::Rewrite => egui::Color32::from_rgb(255, 167, 38),
		plugins::ActivityKind::Drop => egui::Color32::from_rgb(239, 83, 80),
		plugins::ActivityKind::Action => egui::Color32::from_rgb(90, 169, 255),
		plugins::ActivityKind::Error => egui::Color32::from_rgb(239, 83, 80),
		plugins::ActivityKind::Info => egui::Color32::from_rgb(150, 160, 175),
		plugins::ActivityKind::Log => egui::Color32::from_rgb(140, 145, 160),
	}
}

/// Colour for a CVE's CVSS score/severity badge (critical → red, low → green).
fn cvss_color(score: Option<f32>, severity: &str) -> egui::Color32 {
	let sev = severity.to_ascii_uppercase();
	let value = score.unwrap_or(-1.0);
	if sev == "CRITICAL" || value >= 9.0 { egui::Color32::from_rgb(198, 40, 40) }
	else if sev == "HIGH" || value >= 7.0 { egui::Color32::from_rgb(239, 83, 80) }
	else if sev == "MEDIUM" || value >= 4.0 { egui::Color32::from_rgb(255, 167, 38) }
	else if sev == "LOW" || value >= 0.0 { egui::Color32::from_rgb(102, 187, 106) }
	else { egui::Color32::GRAY }
}

/// Percent-encodes a string for use inside a URL query value (RFC 3986 unreserved kept as-is).
fn url_query_encode(input: &str) -> String {
	let mut out = String::with_capacity(input.len());
	for byte in input.bytes() {
		match byte {
			b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
			_ => out.push_str(&format!("%{byte:02X}")),
		}
	}
	out
}

/// Extracts a version-looking token (e.g. `1.18.0`, `7.4`, `2.4.41`) from the tail of a value such
/// as `nginx/1.18.0` or `PHP/7.4.3`. Returns the normalised version if present.
fn tech_version_from(value: &str) -> Option<String> {
	static VER: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let re = resource_regex(r"\d+(?:\.\d+){1,3}(?:[-.][0-9A-Za-z]+)?", &VER);
	re.find(value).map(|m| m.as_str().to_owned())
}

/// Passively fingerprints technologies (and versions where exposed) from a response's header block
/// and body. Returns `(name, version, category, evidence)` tuples; callers deduplicate. Purely
/// observational — it only reads what the server already disclosed.
fn detect_technologies(head: &str, body: &str, scan_cap: usize) -> Vec<(String, Option<String>, TechCategory, String)> {
	let mut out: Vec<(String, Option<String>, TechCategory, String)> = Vec::new();
	let mut push = |name: &str, version: Option<String>, category: TechCategory, evidence: String| {
		out.push((name.to_owned(), version, category, evidence));
	};

	// --- Header-based signals -------------------------------------------------------------
	for line in head.lines() {
		let Some((raw_name, raw_value)) = line.split_once(':') else { continue; };
		let header = raw_name.trim().to_ascii_lowercase();
		let value = raw_value.trim();
		if value.is_empty() { continue; }
		let evidence = format!("{}: {value}", raw_name.trim());
		match header.as_str() {
			"server" => {
				// A Server header can stack products, e.g. "nginx/1.18.0 (Ubuntu)" or
				// "Apache/2.4.41 (Unix) OpenSSL/1.1.1".
				for product in value.split_whitespace().filter(|p| p.contains('/') || !p.starts_with('(')) {
					let (name, ver) = product.split_once('/').map_or((product, None), |(n, v)| (n, Some(v.to_owned())));
					let name = name.trim();
					if name.is_empty() || name.starts_with('(') { continue; }
					let cat = match name.to_ascii_lowercase().as_str() {
						"cloudflare" | "cloudfront" | "akamaighost" | "varnish" | "envoy" | "awselb" => TechCategory::Cdn,
						"openssl" => TechCategory::Security,
						_ => TechCategory::Server,
					};
					push(name, ver.and_then(|v| tech_version_from(&v)), cat, evidence.clone());
				}
			}
			"x-powered-by" => {
				for product in value.split(',') {
					let product = product.trim();
					let (name, ver) = product.split_once('/').map_or((product, None), |(n, v)| (n, Some(v.to_owned())));
					if name.is_empty() { continue; }
					push(name.trim(), ver.and_then(|v| tech_version_from(&v)), TechCategory::Language, evidence.clone());
				}
			}
			"x-aspnet-version" => push("ASP.NET", tech_version_from(value), TechCategory::Framework, evidence.clone()),
			"x-aspnetmvc-version" => push("ASP.NET MVC", tech_version_from(value), TechCategory::Framework, evidence.clone()),
			"x-generator" => push(value.split('/').next().unwrap_or(value).trim(), tech_version_from(value), TechCategory::Cms, evidence.clone()),
			"x-drupal-cache" | "x-drupal-dynamic-cache" => push("Drupal", None, TechCategory::Cms, evidence.clone()),
			"x-shopify-stage" => push("Shopify", None, TechCategory::Cms, evidence.clone()),
			"x-jenkins" => push("Jenkins", tech_version_from(value), TechCategory::Framework, evidence.clone()),
			"x-varnish" => push("Varnish", None, TechCategory::Cdn, evidence.clone()),
			"via" => {
				let lower = value.to_ascii_lowercase();
				if lower.contains("varnish") { push("Varnish", None, TechCategory::Cdn, evidence.clone()); }
				if lower.contains("cloudfront") { push("Amazon CloudFront", None, TechCategory::Cdn, evidence.clone()); }
			}
			"cf-ray" | "cf-cache-status" => push("Cloudflare", None, TechCategory::Cdn, evidence.clone()),
			"x-amz-cf-id" => push("Amazon CloudFront", None, TechCategory::Cdn, evidence.clone()),
			"set-cookie" => {
				let cookie = value.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
				let (name, cat) = match cookie.as_str() {
					"phpsessid" => ("PHP", TechCategory::Language),
					"jsessionid" => ("Java (JSP/Servlet)", TechCategory::Language),
					"asp.net_sessionid" | "aspsessionid" => ("ASP.NET", TechCategory::Framework),
					"laravel_session" => ("Laravel", TechCategory::Framework),
					"ci_session" => ("CodeIgniter", TechCategory::Framework),
					"_rails_session" | "_session_id" => ("Ruby on Rails", TechCategory::Framework),
					"django_session" | "sessionid" => ("Django", TechCategory::Framework),
					"connect.sid" => ("Express / Connect", TechCategory::Framework),
					c if c.starts_with("wordpress_") || c.starts_with("wp-") => ("WordPress", TechCategory::Cms),
					_ => ("", TechCategory::Other),
				};
				if !name.is_empty() { push(name, None, cat, evidence.clone()); }
			}
			_ => {}
		}
	}

	// --- Body-based signals ---------------------------------------------------------------
	// Limit body scanning to a reasonable window for performance.
	let scan = {
		let mut end = scan_cap.min(body.len());
		while end > 0 && !body.is_char_boundary(end) { end -= 1; }
		&body[..end]
	};

	// <meta name="generator" content="WordPress 6.4.2">
	static META_GEN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let meta = resource_regex(r#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']"#, &META_GEN);
	for caps in meta.captures_iter(scan).take(5) {
		if let Some(content) = caps.get(1) {
			let content = content.as_str().trim();
			let name = content.split(|c: char| c.is_ascii_digit()).next().unwrap_or(content).trim();
			let name = if name.is_empty() { content } else { name };
			push(name, tech_version_from(content), TechCategory::Cms, format!("<meta generator> {content}"));
		}
	}

	// Versioned JS/CSS asset filenames: jquery-3.6.0.min.js, bootstrap@5.2.3, vue.2.6.14.js, …
	static ASSET_VER: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
	let asset = resource_regex(r#"(?i)[/@]([a-z][a-z0-9_\-]*[a-z])[-_/@.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)"#, &ASSET_VER);
	let mut seen_asset: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
	for caps in asset.captures_iter(scan).take(400) {
		if let (Some(lib), Some(ver)) = (caps.get(1), caps.get(2)) {
			let lib = lib.as_str().to_ascii_lowercase();
			let known = ["jquery", "bootstrap", "vue", "angular", "react", "backbone", "ember", "lodash", "moment", "d3", "three", "axios", "underscore", "handlebars", "knockout", "modernizr", "require", "dojo", "mootools", "prototype", "swiper", "gsap"];
			let friendly = match lib.as_str() {
				"jquery" => "jQuery",
				"bootstrap" => "Bootstrap",
				"vue" => "Vue.js",
				"angular" => "AngularJS",
				"react" => "React",
				"d3" => "D3.js",
				"three" => "Three.js",
				other => { if !known.contains(&other) { continue; } other },
			};
			let key = (friendly.to_owned(), ver.as_str().to_owned());
			if seen_asset.insert(key) {
				push(friendly, Some(ver.as_str().to_owned()), TechCategory::JsLibrary, format!("asset {}", caps.get(0).map(|m| m.as_str()).unwrap_or("")));
			}
		}
	}

	// Fingerprints that don't carry a version but are strong signals.
	let markers: [(&str, &str, TechCategory); 9] = [
		("/wp-content/", "WordPress", TechCategory::Cms),
		("/wp-includes/", "WordPress", TechCategory::Cms),
		("/sites/default/files", "Drupal", TechCategory::Cms),
		("/_next/static/", "Next.js", TechCategory::Framework),
		("/_nuxt/", "Nuxt.js", TechCategory::Framework),
		("__NEXT_DATA__", "Next.js", TechCategory::Framework),
		("ng-version=", "Angular", TechCategory::Framework),
		("www.googletagmanager.com", "Google Tag Manager", TechCategory::Analytics),
		("www.google-analytics.com", "Google Analytics", TechCategory::Analytics),
	];
	for (needle, name, cat) in markers {
		if scan.contains(needle) {
			// Angular's ng-version attribute exposes a version.
			let version = if needle == "ng-version=" {
				static NG: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
				resource_regex(r#"ng-version=["']([0-9.]+)["']"#, &NG).captures(scan).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned())
			} else { None };
			push(name, version, cat, format!("body marker \"{needle}\""));
		}
	}

	out
}

fn cloud_storage_provider(host: &str) -> Option<&'static str> {
	let host = host.to_ascii_lowercase();
	let providers: [(&str, &str); 16] = [
		("s3.amazonaws.com", "Amazon S3"),
		(".amazonaws.com", "AWS"),
		("blob.core.windows.net", "Azure Blob Storage"),
		("web.core.windows.net", "Azure Storage website"),
		("storage.googleapis.com", "Google Cloud Storage"),
		("storage.cloud.google.com", "Google Cloud Storage"),
		("firebasestorage.googleapis.com", "Firebase Storage"),
		("firebaseio.com", "Firebase Realtime Database"),
		("appspot.com", "Google App Engine"),
		("digitaloceanspaces.com", "DigitalOcean Spaces"),
		("r2.cloudflarestorage.com", "Cloudflare R2"),
		("r2.dev", "Cloudflare R2"),
		("backblazeb2.com", "Backblaze B2"),
		("wasabisys.com", "Wasabi"),
		("linodeobjects.com", "Linode Object Storage"),
		("cloudfront.net", "Amazon CloudFront"),
	];
	providers.iter().find(|(suffix, _)| host == suffix.trim_start_matches('.') || host.ends_with(&format!(".{}", suffix.trim_start_matches('.')))).map(|(_, provider)| *provider)
}

fn cloud_storage_rule(scheme: &str, host: &str, path: &str) -> String {
	let path_style = ["s3.amazonaws.com", "storage.googleapis.com", "storage.cloud.google.com"].contains(&host)
		|| (host.starts_with("s3.") && host.ends_with(".amazonaws.com"))
		|| (host.starts_with("s3-") && host.ends_with(".amazonaws.com"));
	let bucket = path.trim_start_matches('/').split(['/', '?']).next().unwrap_or_default();
	if path_style && !bucket.is_empty() { format!("{scheme}://{host}/{bucket}/") } else { host.to_owned() }
}

fn scope_rule_host(rule: &str) -> Option<String> {
	let rest = rule.split_once("://").map_or(rule, |(_, rest)| rest);
	let authority = rest.split(['/', '?']).next()?;
	let host = split_host_port(authority, 0).map_or_else(|| authority.to_owned(), |(host, _)| host);
	(!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[derive(Debug, Default)]
struct AlertContext {
	include_hosts: Vec<String>,
	parents: HashSet<String>,
	brands: HashSet<String>,
}

impl AlertContext {
	fn new(scope: &TargetScope) -> Self {
		let include_hosts: Vec<String> = scope.include.iter().filter_map(|rule| scope_rule_host(rule)).collect();
		let parents: HashSet<String> = include_hosts.iter().map(|host| parent_domain(host.trim_start_matches("*."))).filter(|parent| parent != "IP addresses").collect();
		let brands = parents.iter().filter_map(|parent| parent.split('.').next()).filter(|brand| brand.len() >= 4).map(str::to_owned).collect();
		AlertContext { include_hosts, parents, brands }
	}

	fn host_in_scope(&self, host: &str) -> bool {
		self.include_hosts.iter().any(|pattern| host_matches_pattern(pattern, host))
	}

	fn classify(&self, settings: &AlertSettings, scheme: &str, host: &str, path: &str, from_scope: bool) -> Option<(AlertKind, String, String)> {
		if self.include_hosts.is_empty() || self.host_in_scope(host) { return None; }
		let parent = parent_domain(host);
		if settings.new_subdomains && self.parents.contains(&parent) {
			return Some((AlertKind::NewSubdomain, host.to_owned(), format!("{host} is a subdomain of {parent}, which is in scope")));
		}
		if !from_scope { return None; }
		if settings.cloud_storage {
			if let Some(provider) = cloud_storage_provider(host) {
				let rule = cloud_storage_rule(scheme, host, path);
				return Some((AlertKind::CloudStorage, rule.clone(), format!("{provider} resource {rule} is referenced by in-scope traffic")));
			}
		}
		if settings.related_domains && !self.parents.contains(&parent) {
			if let Some(brand) = self.brands.iter().find(|brand| host.contains(brand.as_str())) {
				return Some((AlertKind::RelatedDomain, host.to_owned(), format!("{host} contains \"{brand}\" and is referenced by in-scope traffic")));
			}
		}
		None
	}
}

#[derive(Clone, Debug, Default, PartialEq)]
struct HostSummary {
	requests: usize,
	latest: Option<usize>,
	schemes: BTreeSet<String>,
	statuses: BTreeSet<u16>,
	discovered: bool,
}

#[derive(Debug, Default)]
struct SubdomainNode {
	children: BTreeMap<String, SubdomainNode>,
	host: Option<String>,
}

fn parent_domain(host: &str) -> String {
	let is_ip = host.contains(':') || host.split('.').all(|label| !label.is_empty() && label.chars().all(|character| character.is_ascii_digit()));
	if is_ip { return "IP addresses".to_owned(); }
	let labels: Vec<&str> = host.split('.').collect();
	if labels.len() <= 2 { return host.to_owned(); }
	let tld = labels[labels.len() - 1];
	let second = labels[labels.len() - 2];
	let take = if tld.len() == 2 && ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob"].contains(&second) { 3 } else { 2 };
	labels[labels.len() - take..].join(".")
}

fn group_subdomains<'a>(hosts: impl Iterator<Item = &'a String>) -> BTreeMap<String, SubdomainNode> {
	let mut groups: BTreeMap<String, SubdomainNode> = BTreeMap::new();
	for host in hosts {
		let parent = parent_domain(host);
		let root = groups.entry(parent.clone()).or_default();
		if parent == "IP addresses" {
			root.children.entry(host.clone()).or_default().host = Some(host.clone());
			continue;
		}
		let prefix = host.strip_suffix(&parent).unwrap_or_default().trim_end_matches('.');
		let mut node = root;
		for label in prefix.split('.').filter(|label| !label.is_empty()).rev() {
			node = node.children.entry(label.to_owned()).or_default();
		}
		node.host = Some(host.clone());
	}
	groups
}

fn count_subdomain_hosts(node: &SubdomainNode) -> usize {
	node.children.values().map(|child| usize::from(child.host.is_some()) + count_subdomain_hosts(child)).sum()
}

struct ScopeAnalysis {
	hosts: BTreeMap<String, HostSummary>,
	sites: BTreeMap<String, SiteMapNode>,
	statuses: Vec<Option<u16>>,
	endpoints: Vec<EndpointSummary>,
	parameters: Vec<ParameterSummary>,
}

struct MindMapNode {
	key: String,
	label: String,
	depth: usize,
	row: f32,
	parent: Option<usize>,
	hidden_children: usize,
	has_children: bool,
	requests: Vec<usize>,
	representative: Option<usize>,
	discovered_url: Option<String>,
}

/// Entity classes in the Maltego-style scope graph.
#[derive(Clone, Copy, PartialEq)]
enum GraphKind { Root, Domain, Host, Bucket, Item }

/// One node of the scope graph (built on demand from the current expand state).
struct GraphNode {
	id: String,
	label: String,
	kind: GraphKind,
	color: egui::Color32,
	depth: usize,
	parent: Option<usize>,
	children: Vec<usize>,
	expandable: bool,
	expanded: bool,
	request: Option<usize>,
	url: Option<String>,
	leaf: f32,
	angle: f32,
	pos: egui::Pos2,
}

/// Cached, data-change-keyed groupings that feed the scope graph so it isn't rebuilt from the full
/// traffic/resource set every frame. Rebuilt only when the underlying counts change.
#[derive(Default)]
struct GraphData {
	hosts_by_domain: BTreeMap<String, BTreeSet<String>>,
	host_tech: HashMap<String, Vec<usize>>,
	host_res: HashMap<String, BTreeMap<ResourceKind, Vec<usize>>>,
	// Requested/discovered paths per host: (path, latest request index, discovered-only).
	host_endpoints: HashMap<String, Vec<(String, Option<usize>, bool)>>,
	// User-added entities per host (manual graph annotations).
	host_manual_paths: BTreeMap<String, BTreeSet<String>>,
	host_manual_tech: BTreeMap<String, Vec<(String, Option<String>)>>,
	host_manual_res: BTreeMap<String, BTreeMap<ResourceKind, BTreeSet<String>>>,
}

/// What a pending "Add new…" graph dialog will create.
#[derive(Clone)]
enum GraphAddKind {
	Domain,
	Host,
	Path(String),
	Technology(String),
	Resource(String, ResourceKind),
	Issue(String),
}

/// State of the modal that collects the value for a manual graph entity.
struct GraphAdd {
	kind: GraphAddKind,
	input: String,
}

/// A node captured at right-click time so the graph's context menu can act on it.
#[derive(Clone)]
struct GraphMenuTarget {
	kind: GraphKind,
	label: String,
	scope_host: Option<String>,
	host: Option<String>,
	request: Option<usize>,
	url: Option<String>,
}

#[derive(Default)]
struct SiteMapNode {
	children: BTreeMap<String, SiteMapNode>,
	requests: Vec<usize>,
	discovered: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct SpiderSettings {
	show_discovered: bool,
	include_external: bool,
}

impl Default for SpiderSettings {
	fn default() -> Self {
		SpiderSettings { show_discovered: true, include_external: false }
	}
}

#[derive(Clone, Debug, PartialEq)]
struct DiscoveredResource {
	url: String,
	scheme: String,
	host: String,
	port: u16,
	path: String,
	sources: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq)]
enum ItemRef {
	Request(usize),
	Discovered(String),
}

static LINK_ATTRIBUTE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
	regex::Regex::new(r#"(?i)\b(?:href|src|action|data-src|data-href|data-url|poster|formaction)\s*=\s*["']([^"'<>]+)["']"#).expect("valid regex")
});
static LINK_CSS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
	regex::Regex::new(r#"url\(\s*["']?([^"')\s]+)"#).expect("valid regex")
});
static LINK_ABSOLUTE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
	regex::Regex::new(r#"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s"'<>`\\)]*)?"#).expect("valid regex")
});
static LINK_SCRIPT_PATH: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
	regex::Regex::new(r#"["'`](/[A-Za-z0-9_\-./~%]*[A-Za-z0-9_\-/~%](?:\?[^"'`\s<>]*)?)["'`]"#).expect("valid regex")
});

fn normalize_url_path(path: &str) -> String {
	let (path, query) = path.split_once('?').map_or((path, None), |(path, query)| (path, Some(query)));
	let mut segments: Vec<&str> = Vec::new();
	let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
	for segment in path.split('/') {
		match segment {
			"" | "." => {}
			".." => { segments.pop(); }
			segment => segments.push(segment),
		}
	}
	let mut normalized = format!("/{}", segments.join("/"));
	if trailing_slash && normalized != "/" { normalized.push('/'); }
	if let Some(query) = query { normalized.push('?'); normalized.push_str(query); }
	normalized
}

fn parse_absolute_url(url: &str) -> Option<(String, String, u16, String)> {
	let (scheme, rest) = url.split_once("://")?;
	let scheme = scheme.to_ascii_lowercase();
	if scheme != "http" && scheme != "https" { return None; }
	let split = rest.find(['/', '?']).unwrap_or(rest.len());
	let authority = rest[..split].rsplit('@').next().unwrap_or_default();
	let default_port = if scheme == "https" { 443 } else { 80 };
	let (host, port) = split_host_port(authority, default_port)?;
	let host = host.to_ascii_lowercase();
	if host.is_empty() || !host.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | ':')) { return None; }
	let path = match &rest[split..] {
		"" => "/".to_owned(),
		path if path.starts_with('?') => format!("/{path}"),
		path => path.to_owned(),
	};
	Some((scheme, host, port, normalize_url_path(&path)))
}

fn resolve_link(link: &str, base_scheme: &str, base_authority: &str, base_path: &str) -> Option<String> {
	let link = link.trim().replace("&amp;", "&");
	let link = link.split('#').next().unwrap_or_default();
	let lower = link.to_ascii_lowercase();
	if link.is_empty() || link.contains(char::is_whitespace) || link.contains("{{") || link.contains("${") { return None; }
	if ["javascript:", "mailto:", "data:", "tel:", "about:", "blob:"].iter().any(|prefix| lower.starts_with(prefix)) { return None; }
	if link.starts_with("//") { return Some(format!("{base_scheme}:{link}")); }
	if lower.starts_with("http://") || lower.starts_with("https://") { return Some(link.to_owned()); }
	if link.find(':').is_some_and(|colon| link.find('/').is_none_or(|slash| colon < slash)) { return None; }
	if link.starts_with('/') { return Some(format!("{base_scheme}://{base_authority}{link}")); }
	let base_path = base_path.split('?').next().unwrap_or("/");
	let directory = &base_path[..base_path.rfind('/').map_or(0, |slash| slash + 1)];
	let directory = if directory.is_empty() { "/" } else { directory };
	Some(format!("{base_scheme}://{base_authority}{directory}{link}"))
}

fn canonical_url(scheme: &str, host: &str, port: u16, path: &str) -> String {
	format!("{}{path}", site_name(scheme, host, port))
}

fn extract_links(body: &str, base_scheme: &str, base_authority: &str, base_path: &str) -> Vec<(String, String, u16, String)> {
	let mut end = body.len().min(2 * 1024 * 1024);
	while !body.is_char_boundary(end) { end -= 1; }
	let body = &body[..end];
	let mut found = BTreeSet::new();
	let candidates = LINK_ATTRIBUTE.captures_iter(body).chain(LINK_CSS.captures_iter(body)).filter_map(|captures| captures.get(1).map(|link| link.as_str()))
		.chain(LINK_ABSOLUTE.find_iter(body).map(|link| link.as_str()))
		.chain(LINK_SCRIPT_PATH.captures_iter(body).filter_map(|captures| captures.get(1).map(|link| link.as_str())).filter(|link| !link.starts_with("//")));
	for candidate in candidates {
		let Some(absolute) = resolve_link(candidate, base_scheme, base_authority, base_path) else { continue; };
		if let Some(parsed) = parse_absolute_url(&absolute) { found.insert(parsed); }
	}
	found.into_iter().collect()
}

fn add_discovered_to_sites(sites: &mut BTreeMap<String, SiteMapNode>, resources: &[&DiscoveredResource]) {
	for resource in resources {
		let mut node = sites.entry(format!("{}://{}", resource.scheme, resource.host)).or_default();
		let (path, query) = resource.path.split_once('?').map_or((resource.path.as_str(), None), |(path, query)| (path, Some(query)));
		for segment in path.split('/').filter(|segment| !segment.is_empty()) {
			node = node.children.entry(segment.to_owned()).or_default();
		}
		if let Some(query) = query { node = node.children.entry(format!("?{query}")).or_default(); }
		if node.requests.is_empty() { node.discovered = Some(resource.url.clone()); }
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
enum HistoryLayout {
	TwoColumns,
	#[default]
	Stacked,
}

/// Sections (left-hand tabs) of the Global Configuration hub window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GlobalConfigSection {
	Proxy,
	General,
	Hotkeys,
	Modules,
	Colors,
	MatchReplace,
	Alerts,
	Spider,
	SaveLoad,
}

impl GlobalConfigSection {
	const ALL: [GlobalConfigSection; 9] = [
		GlobalConfigSection::Proxy,
		GlobalConfigSection::General,
		GlobalConfigSection::Hotkeys,
		GlobalConfigSection::Modules,
		GlobalConfigSection::Colors,
		GlobalConfigSection::MatchReplace,
		GlobalConfigSection::Alerts,
		GlobalConfigSection::Spider,
		GlobalConfigSection::SaveLoad,
	];

	fn title(self) -> &'static str {
		match self {
			GlobalConfigSection::Proxy => "Proxy server",
			GlobalConfigSection::General => "General settings",
			GlobalConfigSection::Hotkeys => "Hotkeys",
			GlobalConfigSection::Modules => "Modules",
			GlobalConfigSection::Colors => "Colors",
			GlobalConfigSection::MatchReplace => "Match & Replace",
			GlobalConfigSection::Alerts => "Alerts",
			GlobalConfigSection::Spider => "Spider",
			GlobalConfigSection::SaveLoad => "Save / Load config",
		}
	}
}

/// Filter for a plugin's activity log view.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PluginActivityFilter {
	All,
	Detections,
	Modifications,
	Logs,
}

struct App {
	rx: mpsc::Receiver<TrafficEntry>,
	listener_tx: tokio::sync::mpsc::UnboundedSender<ListenerCommand>,
	listener_result_rx: Option<mpsc::Receiver<Result<String, String>>>,
	repeater_tx: tokio::sync::mpsc::UnboundedSender<RepeaterCommand>,
	repeater_rx: mpsc::Receiver<RepeaterResult>,
	ws_repeater_tabs: Vec<WsRepeaterTab>,
	selected_ws_repeater: Option<u64>,
	next_ws_repeater_id: u64,
	ws_repeater_tx: tokio::sync::mpsc::UnboundedSender<WsRepeaterCommand>,
	ws_repeater_rx: mpsc::Receiver<WsRepeaterEvent>,
	intercept_rx: mpsc::Receiver<InterceptItem>,
	websocket_rx: mpsc::Receiver<WsEvent>,
	uncoder_open: bool,
	uncoder_input: String,
	codec_input: String,
	codec_input_format: DataFormat,
	codec_output_format: DataFormat,
	codec_recipe: Vec<CodecOp>,
	codec_output: String,
	codec_output_synced: String,
	hooker_tx: tokio::sync::mpsc::UnboundedSender<HookerCommand>,
	hooker_rx: mpsc::Receiver<HookerEvent>,

	hooker_session: Option<HookerSessionState>,
	hooker_interactions: Vec<HookerInteraction>,
	hooker_seen: HashSet<String>,
	hooker_selected: Option<usize>,
	hooker_status: String,
	hooker_registering: bool,
	hooker_polling: bool,
	hooker_generation: u64,
	hooker_auto_poll: bool,
	hooker_poll_interval: u32,
	hooker_last_poll: Option<std::time::Instant>,
	crtsh_tx: tokio::sync::mpsc::UnboundedSender<CrtShCommand>,
	crtsh_rx: mpsc::Receiver<CrtShEvent>,
	crtsh_enabled: bool,
	crtsh_open: bool,
	crtsh_queried: HashSet<String>,
	crtsh_pending: HashSet<String>,
	crtsh_findings: Vec<(String, String, i64)>,
	crtsh_dismissed: HashSet<String>,
	readonly_text_ids: std::cell::RefCell<Vec<egui::Id>>,
	last_uncoder_sel: std::cell::RefCell<Option<(egui::Id, String)>>,
	saved_searches: Vec<SavedSearch>,
	saved_search_message: Option<String>,
	detail_cache: DetailCache,
	history_scroll_offset: f32,
	history_seen: (usize, u64, bool),
	history_row_height: f32,
	history_line_height: f32,
	/// Active History-table sort (column + direction); `None` keeps the default newest-first order.
	history_sort: Option<(HistoryColumn, SortDir)>,
	alert_settings: AlertSettings,
	alerts: Vec<ScopeAlert>,
	dismissed_alerts: BTreeSet<String>,
	alerts_open: bool,
	alerts_processed: usize,
	alerts_seen_urls: HashSet<String>,
	alerts_key: Option<u64>,
	websocket_sessions: Vec<WsSession>,
	selected_websocket: Option<u64>,
	selected_websocket_message: Option<usize>,
	websocket_filter: String,
	websocket_show_to_server: bool,
	websocket_show_to_client: bool,
	websocket_hide_control: bool,
	intercept_queue: Vec<InterceptItem>,
	selected_intercept: Option<u64>,
	intercepting: bool,
	intercept_state: Arc<AtomicBool>,
	traffic: Vec<TrafficEntry>,
	selected: Option<usize>,
	repeater_tabs: Vec<RepeaterTab>,
	selected_repeater: Option<u64>,
	repeater_rename: Option<(u64, String)>,
	next_repeater_id: u64,
	active_tab: AppTab,
	history_layout: HistoryLayout,
	scope: TargetScope,
	history_filter: ActiveFilter,
	scope_filter: ActiveFilter,
	scope_visible: Vec<bool>,
	scope_visible_key: Option<(usize, u64)>,
	scope_analysis_key: Option<(usize, u64, u64)>,
	certificate_message: Option<Result<String, String>>,
	filter_dialog: Option<FilterDraft>,
	history_columns: Vec<ColumnSetting>,
	columns_dialog: Option<Vec<ColumnSetting>>,
	filter_generation: u64,
	visible_history: Vec<usize>,
	visible_history_key: Option<(usize, u64)>,
	targets_configuration_open: bool,
	scope_view: ScopeView,
	colors: ColorSettings,
	color_regexes: Vec<Option<regex::Regex>>,
	colors_dialog: Option<ColorsDraft>,
	color_seed: f32,
	color_generation: u64,
	request_colors: Vec<Option<[u8; 3]>>,
	request_colors_key: Option<(u64, u64)>,
	/// Per-request manual color overrides (right-click → Assign color), keyed by traffic index.
	/// A manual color always wins over the rule-based coloring and shows in History and Scope.
	manual_colors: BTreeMap<usize, [u8; 3]>,
	scope_analysis: Option<ScopeAnalysis>,
	plugin_manager: plugins::PluginManager,
	plugins_processed: usize,
	plugin_add_path: String,
	plugin_browser_dir: Option<std::path::PathBuf>,
	plugin_activity_filter: PluginActivityFilter,
	collaborator_sent: Option<Option<String>>,
	selected_plugin: Option<u64>,
	enabled_modules: Vec<AppTab>,
	modules_open: bool,
	modules_draft: Vec<AppTab>,
	maximize_frames: u8,
	settings: Settings,
	settings_shared: Arc<std::sync::RwLock<Settings>>,
	settings_open: bool,
	settings_pushed: Option<Settings>,
	// Global Configuration hub (one window, every config section as a tab).
	global_config_open: bool,
	global_config_section: GlobalConfigSection,
	// Status of the last "open proxied browser" launch.
	browser_message: Option<Result<String, String>>,
	// Save/load of configuration-only bundles (independent of projects).
	config_dialog_open: bool,
	config_name_input: String,
	config_names: Vec<String>,
	config_selected: Option<String>,
	config_message: Option<Result<String, String>>,
	hotkeys_open: bool,
	hotkey_capture: Option<HotkeyAction>,
	custom_secret_rules: Vec<(String, regex::Regex)>,
	custom_rules_key: Option<Vec<SecretRule>>,
	mind_map_pan: egui::Vec2,
	mind_map_zoom: f32,
	mind_map_collapsed: HashSet<String>,
	mind_map_context: Option<ItemRef>,
	graph_pan: egui::Vec2,
	graph_zoom: f32,
	graph_expanded: HashSet<String>,
	graph_selected: Option<String>,
	graph_scope_target: Option<String>,
	graph_menu: Option<GraphMenuTarget>,
	graph_add: Option<GraphAdd>,
	graph_manual_domains: BTreeSet<String>,
	graph_manual_hosts: BTreeSet<String>,
	graph_manual_paths: BTreeMap<String, BTreeSet<String>>,
	graph_manual_tech: BTreeMap<String, Vec<(String, Option<String>)>>,
	graph_manual_res: BTreeMap<String, BTreeMap<ResourceKind, BTreeSet<String>>>,
	graph_manual_version: u64,
	graph_data: Option<GraphData>,
	graph_data_key: Option<(u64, usize, usize, usize, usize, usize, u64, u64)>,
	spider: SpiderSettings,
	spider_open: bool,
	discovered: BTreeMap<String, DiscoveredResource>,
	requested_urls: HashSet<String>,
	spider_hosts: HashSet<String>,
	spider_processed: usize,
	spider_generation: u64,
	resources: Vec<Resource>,
	resource_index: HashMap<(ResourceKind, String), usize>,
	resources_processed: usize,
	response_pairs: Vec<Option<usize>>,
	response_pairs_key: usize,
	resources_filter_gen: u64,
	resource_filter: String,
	resource_kind_filter: Option<ResourceKind>,
	technologies: Vec<DetectedTech>,
	tech_index: HashMap<(String, Option<String>), usize>,
	selected_tech: Option<usize>,
	cve_cache: HashMap<String, Result<Vec<CveEntry>, String>>,
	cve_pending: HashSet<String>,
	cve_tx: tokio::sync::mpsc::UnboundedSender<CveLookupCommand>,
	cve_rx: mpsc::Receiver<CveLookupEvent>,
	selected_discovered: Option<String>,
	previous_selected: Option<usize>,
	redirect_chain: Option<RedirectChain>,
	redirect_chain_key: Option<(Option<usize>, usize)>,
	scope_include_editor: ScopeListEditor,
	scope_exclude_editor: ScopeListEditor,
	server_input: String,
	port_input: String,
	listen_addr: String,
	configuration_open: bool,
	configuration_error: Option<String>,
	configuration_pending: bool,
	startup_open: bool,
	project_names: Vec<String>,
	selected_project_name: Option<String>,
	project_name_input: String,
	startup_pending: bool,
	create_project_prompt: bool,
	pending_project_path: Option<String>,
	project_error: Option<String>,
	project_path: Option<String>,
	save_project_open: bool,
	/// The current project's passphrase, held (zeroized on drop) so saves re-encrypt without
	/// re-prompting. `None` means the project is unencrypted.
	project_passphrase: Option<zeroize::Zeroizing<String>>,
	/// Dialog state for encrypting on save and for unlocking an encrypted project on open.
	save_encrypt: bool,
	save_pass1: zeroize::Zeroizing<String>,
	save_pass2: zeroize::Zeroizing<String>,
	save_remember_keychain: bool,
	unlock: Option<UnlockPrompt>,
	/// Save-on-quit flow: dialog shown when a close is requested, and the latches that let the close
	/// through once the user decides (or quit right after the save dialog finishes).
	close_confirm_open: bool,
	allow_close: bool,
	quit_after_save: bool,
	/// Self-update UI state and the channel worker threads report progress on.
	update_dialog_open: bool,
	update_status: UpdateUi,
	update_tx: std::sync::mpsc::Sender<UpdaterEvent>,
	update_rx: std::sync::mpsc::Receiver<UpdaterEvent>,
	status: String,
	match_replace: std::sync::Arc<std::sync::RwLock<Vec<MatchReplaceRule>>>,
	match_replace_open: bool,
	note_dialog: Option<NoteDraft>,
	issues: Vec<Issue>,
	selected_issue: Option<u64>,
	issue_sort: IssueSort,
	next_issue_id: u64,
	cwe_tx: tokio::sync::mpsc::UnboundedSender<CweLookupCommand>,
	cwe_rx: mpsc::Receiver<CweLookupEvent>,
	cwe_cache: HashMap<String, Result<String, String>>,
	cwe_pending: HashSet<String>,
	fuzzer_tabs: Vec<FuzzerTab>,
	selected_fuzzer: Option<u64>,
	next_fuzzer_id: u64,
	fuzzer_tx: tokio::sync::mpsc::UnboundedSender<FuzzerCommand>,
	fuzzer_rx: mpsc::Receiver<FuzzerEvent>,
}

impl App {
	fn new() -> Self {
		let (tx, rx) = mpsc::channel();
		let (listener_tx, mut listener_commands) = tokio::sync::mpsc::unbounded_channel::<ListenerCommand>();
		let (repeater_tx, mut repeater_commands) = tokio::sync::mpsc::unbounded_channel::<RepeaterCommand>();
		let (repeater_results, repeater_rx) = mpsc::channel();
		let (intercept_tx, intercept_rx) = mpsc::channel();
		let intercept_state = Arc::new(AtomicBool::new(false));
		let intercept_ids = Arc::new(AtomicU64::new(1));
		let (websocket_tx, websocket_rx) = mpsc::channel();
		let intercept = InterceptContext { sender: intercept_tx, enabled: intercept_state.clone(), next_id: intercept_ids, websocket: Some(websocket_tx) };
		let (hooker_tx, mut hooker_commands) = tokio::sync::mpsc::unbounded_channel::<HookerCommand>();
		let (hooker_results, hooker_rx) = mpsc::channel::<HookerEvent>();
		let (crtsh_tx, mut crtsh_commands) = tokio::sync::mpsc::unbounded_channel::<CrtShCommand>();
		let (crtsh_results, crtsh_rx) = mpsc::channel::<CrtShEvent>();
		let (ws_repeater_tx, mut ws_repeater_commands) = tokio::sync::mpsc::unbounded_channel::<WsRepeaterCommand>();
		let (ws_repeater_results, ws_repeater_rx) = mpsc::channel::<WsRepeaterEvent>();
		let (cwe_tx, mut cwe_commands) = tokio::sync::mpsc::unbounded_channel::<CweLookupCommand>();
		let (cwe_results, cwe_rx) = mpsc::channel::<CweLookupEvent>();
		let (cve_tx, mut cve_commands) = tokio::sync::mpsc::unbounded_channel::<CveLookupCommand>();
		let (cve_results, cve_rx) = mpsc::channel::<CveLookupEvent>();
		let (fuzzer_tx, mut fuzzer_commands) = tokio::sync::mpsc::unbounded_channel::<FuzzerCommand>();
		let (fuzzer_results, fuzzer_rx) = mpsc::channel::<FuzzerEvent>();
		let (update_tx, update_rx) = mpsc::channel::<UpdaterEvent>();
		let match_replace = std::sync::Arc::new(std::sync::RwLock::new(Vec::<MatchReplaceRule>::new()));
		let match_replace_proxy = match_replace.clone();
		let active_bridge = Arc::new(plugins::ActiveBridge::new());
		let active_bridge_proxy = active_bridge.clone();
		let settings_shared = Arc::new(std::sync::RwLock::new(Settings::default()));
		let settings_proxy = settings_shared.clone();
		thread::spawn(move || {
			let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
				Ok(runtime) => runtime,
				Err(error) => {
					let _ = tx.send(TrafficEntry { kind: "Error", summary: error.to_string(), detail: error.to_string(), scheme: None, meta: TrafficMeta::default(), note: String::new() });
					return;
				}
			};
			runtime.block_on(async move {
				let mut active_addr = format_server_port(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT);
				let mut listener: Option<Arc<TcpListener>> = None;
				loop {
					let event = tokio::select! {
						accepted = async {
							match listener.clone() {
								Some(listener) => listener.accept().await,
								None => std::future::pending().await,
							}
						} => WorkerEvent::Accepted(accepted),
						Some(command) = repeater_commands.recv() => WorkerEvent::Repeater(command),
						Some(command) = listener_commands.recv() => WorkerEvent::Listener(command),
						Some(command) = hooker_commands.recv() => WorkerEvent::Hooker(command),
						Some(command) = crtsh_commands.recv() => WorkerEvent::CrtSh(command),
						Some(command) = ws_repeater_commands.recv() => WorkerEvent::WsRepeater(command),
						Some(command) = cwe_commands.recv() => WorkerEvent::CweLookup(command),
						Some(command) = cve_commands.recv() => WorkerEvent::CveLookup(command),
						Some(command) = fuzzer_commands.recv() => WorkerEvent::Fuzzer(command),
					};
					match event {
						WorkerEvent::Accepted(accepted) => match accepted {
							Ok((stream, _)) => {
								let tx = tx.clone();
								let intercept = intercept.clone();
								let mr = match_replace_proxy.clone();
								let bridge = active_bridge_proxy.clone();
								let settings = settings_proxy.clone();
								tokio::spawn(async move { handle_client(stream, tx, intercept, mr, bridge, settings).await; });
							}
							Err(error) => {
								let message = error.to_string();
								let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: message, scheme: None, meta: TrafficMeta::default(), note: String::new() });
							}
						},
						WorkerEvent::Repeater(command) => {
							let results = repeater_results.clone();
							tokio::spawn(async move {
								let response = send_repeater_request(&command.scheme, &command.request).await.map_err(|error| error.to_string());
								let _ = results.send(RepeaterResult { id: command.id, response });
							});
						}
						WorkerEvent::Listener(command) => {
							let requested_addr = format_server_port(&command.host, command.port);
							if listener.is_none() {
								match TcpListener::bind(&requested_addr).await {
									Ok(first_listener) => {
										listener = Some(Arc::new(first_listener));
										active_addr = requested_addr;
										let message = format!("Proxy listening on {active_addr}");
										let _ = tx.send(TrafficEntry { kind: "Status", summary: message.clone(), detail: message, scheme: None, meta: TrafficMeta::default(), note: String::new() });
										let _ = command.reply.send(Ok(active_addr.clone()));
									}
									Err(error) => {
										let _ = command.reply.send(Err(error.to_string()));
									}
								}
								continue;
							}
							if requested_addr == active_addr {
								let _ = command.reply.send(Ok(active_addr.clone()));
								continue;
							}
							let previous_addr = active_addr.clone();
							drop(listener.take());
							match TcpListener::bind(&requested_addr).await {
								Ok(replacement) => {
									listener = Some(Arc::new(replacement));
									active_addr = requested_addr;
									let message = format!("Proxy listening on {active_addr}");
									let _ = tx.send(TrafficEntry { kind: "Status", summary: message.clone(), detail: message, scheme: None, meta: TrafficMeta::default(), note: String::new() });
									let _ = command.reply.send(Ok(active_addr.clone()));
								}
								Err(error) => {
									let message = format!("Could not bind {requested_addr}: {error}");
									let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: message, scheme: None, meta: TrafficMeta::default(), note: String::new() });
									let _ = command.reply.send(Err(error.to_string()));
									match TcpListener::bind(&previous_addr).await {
										Ok(restored) => listener = Some(Arc::new(restored)),
										Err(restore_error) => {
											let message = format!("Could not restore listener on {previous_addr}: {restore_error}");
											let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: message, scheme: None, meta: TrafficMeta::default(), note: String::new() });
											return;
										}
									}
								}
							}
						}
					WorkerEvent::Hooker(command) => {
						let results = hooker_results.clone();
						let config = settings_proxy.read().map(|s| LookupConfig::from_settings(&s)).unwrap_or_else(|_| LookupConfig::from_settings(&Settings::default()));
						match command {
							HookerCommand::Register(cmd) => {
								let generation = cmd.generation;
								tokio::spawn(async move {
									let result = webhooksite_register(&config).await;
									let _ = results.send(HookerEvent::Registered { generation, result });
								});
							}
							HookerCommand::Poll(cmd) => {
								let generation = cmd.generation;
								let state = cmd.state;
								tokio::spawn(async move {
									let result = hooker_poll_async(&state, &config).await;
									let _ = results.send(HookerEvent::Polled { generation, result });
								});
							}
						}
					}
					WorkerEvent::CrtSh(command) => {
						let results = crtsh_results.clone();
						let domain = command.domain.clone();
						let config = settings_proxy.read().map(|s| LookupConfig::from_settings(&s)).unwrap_or_else(|_| LookupConfig::from_settings(&Settings::default()));
						tokio::spawn(async move {
							let result = crtsh_lookup(&domain, &config).await;
							let _ = results.send(CrtShEvent { domain: domain.clone(), result });
						});
					}
					WorkerEvent::WsRepeater(command) => {
						let results = ws_repeater_results.clone();
						tokio::spawn(async move { ws_repeater_run(command, results).await; });
					}
					WorkerEvent::CweLookup(command) => {
						let results = cwe_results.clone();
						let config = settings_proxy.read().map(|s| LookupConfig::from_settings(&s)).unwrap_or_else(|_| LookupConfig::from_settings(&Settings::default()));
						tokio::spawn(async move {
							let result = cwe_lookup(&command.cwe_id, &config).await;
							let _ = results.send(CweLookupEvent { issue_id: command.issue_id, cwe_id: command.cwe_id, result });
						});
					}
					WorkerEvent::CveLookup(command) => {
						let results = cve_results.clone();
						let config = settings_proxy.read().map(|s| LookupConfig::from_settings(&s)).unwrap_or_else(|_| LookupConfig::from_settings(&Settings::default()));
						tokio::spawn(async move {
							let result = cve_lookup(&command.query, &config).await;
							let _ = results.send(CveLookupEvent { query: command.query, result });
						});
					}
					WorkerEvent::Fuzzer(command) => {
						let results = fuzzer_results.clone();
						tokio::spawn(async move { fuzzer_run(command, results).await; });
					}
					}
				}
			});
		});
		Self {
			rx,
			listener_tx,
			listener_result_rx: None,
			repeater_tx,
			repeater_rx,
				intercept_rx,
				websocket_rx,
				hooker_tx,
				hooker_rx,
				hooker_session: None,
				hooker_interactions: Vec::new(),
				hooker_seen: HashSet::new(),
				hooker_selected: None,
				hooker_status: String::new(),
				hooker_registering: false,
				hooker_polling: false,
				hooker_generation: 0,
				hooker_auto_poll: true,
				hooker_poll_interval: 10,
				hooker_last_poll: None,
				crtsh_tx,
				crtsh_rx,
				crtsh_enabled: false,
				crtsh_open: false,
				crtsh_queried: HashSet::new(),
				crtsh_pending: HashSet::new(),
				crtsh_findings: Vec::new(),
				crtsh_dismissed: HashSet::new(),
				uncoder_open: false,
				uncoder_input: String::new(),
				codec_input: String::new(),
				codec_input_format: DataFormat::Utf8,
				codec_output_format: DataFormat::Utf8,
				codec_recipe: Vec::new(),
				codec_output: String::new(),
				codec_output_synced: String::new(),
				readonly_text_ids: std::cell::RefCell::new(Vec::new()),
				last_uncoder_sel: std::cell::RefCell::new(None),
				saved_searches: Vec::new(),
				saved_search_message: None,
				detail_cache: DetailCache::default(),
				history_scroll_offset: 0.0,
				history_seen: (0, 0, false),
				history_row_height: 21.0,
				history_line_height: 16.0,
				history_sort: None,
				alert_settings: AlertSettings::default(),
				alerts: Vec::new(),
				dismissed_alerts: BTreeSet::new(),
				alerts_open: false,
				alerts_processed: 0,
				alerts_seen_urls: HashSet::new(),
				alerts_key: None,
				websocket_sessions: Vec::new(),
				selected_websocket: None,
				selected_websocket_message: None,
				websocket_filter: String::new(),
				websocket_show_to_server: true,
				websocket_show_to_client: true,
				websocket_hide_control: false,
				intercept_queue: Vec::new(),
				selected_intercept: None,
				intercepting: false,
				intercept_state,
			traffic: Vec::new(),
			selected: None,
			repeater_tabs: Vec::new(),
			selected_repeater: None,
			repeater_rename: None,
			next_repeater_id: 1,
			active_tab: AppTab::History,
			history_layout: HistoryLayout::Stacked,
			scope: TargetScope::default(),
			history_filter: ActiveFilter::new(TrafficFilter::default()),
			scope_filter: ActiveFilter::new(TrafficFilter::default()),
			scope_visible: Vec::new(),
			scope_visible_key: None,
			scope_analysis_key: None,
			certificate_message: None,
			filter_dialog: None,
			history_columns: default_history_columns(),
			columns_dialog: None,
			filter_generation: 0,
			visible_history: Vec::new(),
			visible_history_key: None,
			targets_configuration_open: false,
			scope_view: ScopeView::Tree,
			colors: ColorSettings::default(),
			color_regexes: vec![None],
			colors_dialog: None,
			color_seed: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |time| (time.subsec_nanos() % 1000) as f32 / 1000.0),
			color_generation: 0,
			request_colors: Vec::new(),
			request_colors_key: None,
			manual_colors: BTreeMap::new(),
			scope_analysis: None,
			plugin_manager: plugins::PluginManager::new(env!("CARGO_PKG_VERSION"), active_bridge),
			plugins_processed: 0,
			plugin_add_path: String::new(),
			plugin_browser_dir: None,
			plugin_activity_filter: PluginActivityFilter::All,
			collaborator_sent: None,
			selected_plugin: None,
			enabled_modules: AppTab::OPTIONAL.to_vec(),
			modules_open: false,
			modules_draft: Vec::new(),
			maximize_frames: 3,
			settings: Settings::default(),
			settings_shared,
			settings_open: false,
			settings_pushed: None,
			global_config_open: false,
			global_config_section: GlobalConfigSection::Proxy,
			browser_message: None,
			config_dialog_open: false,
			config_name_input: String::new(),
			config_names: Vec::new(),
			config_selected: None,
			config_message: None,
			hotkeys_open: false,
			hotkey_capture: None,
			custom_secret_rules: Vec::new(),
			custom_rules_key: None,
			mind_map_pan: egui::Vec2::ZERO,
			mind_map_zoom: 1.0,
			mind_map_collapsed: HashSet::new(),
			mind_map_context: None,
			graph_pan: egui::Vec2::ZERO,
			graph_zoom: 1.0,
			graph_expanded: HashSet::new(),
			graph_selected: None,
			graph_scope_target: None,
			graph_menu: None,
			graph_add: None,
			graph_manual_domains: BTreeSet::new(),
			graph_manual_hosts: BTreeSet::new(),
			graph_manual_paths: BTreeMap::new(),
			graph_manual_tech: BTreeMap::new(),
			graph_manual_res: BTreeMap::new(),
			graph_manual_version: 0,
			graph_data: None,
			graph_data_key: None,
			spider: SpiderSettings::default(),
			spider_open: false,
			discovered: BTreeMap::new(),
			requested_urls: HashSet::new(),
			spider_hosts: HashSet::new(),
			spider_processed: 0,
			spider_generation: 0,
			resources: Vec::new(),
			resource_index: HashMap::new(),
			resources_processed: 0,
			response_pairs: Vec::new(),
			response_pairs_key: usize::MAX,
			resources_filter_gen: 0,
			resource_filter: String::new(),
			resource_kind_filter: None,
			technologies: Vec::new(),
			tech_index: HashMap::new(),
			selected_tech: None,
			cve_cache: HashMap::new(),
			cve_pending: HashSet::new(),
			cve_tx,
			cve_rx,
			selected_discovered: None,
			previous_selected: None,
			redirect_chain: None,
			redirect_chain_key: None,
			scope_include_editor: ScopeListEditor::default(),
			scope_exclude_editor: ScopeListEditor::default(),
			server_input: DEFAULT_PROXY_HOST.to_owned(),
			port_input: DEFAULT_PROXY_PORT.to_string(),
			listen_addr: format_server_port(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT),
			configuration_open: false,
			configuration_error: None,
			configuration_pending: false,
			startup_open: true,
			project_names: list_project_names().unwrap_or_default(),
			selected_project_name: None,
			project_name_input: String::new(),
			startup_pending: false,
			create_project_prompt: false,
			pending_project_path: None,
			project_error: None,
			project_path: None,
			save_project_open: false,
			project_passphrase: None,
			save_encrypt: false,
			save_pass1: zeroize::Zeroizing::new(String::new()),
			save_pass2: zeroize::Zeroizing::new(String::new()),
			save_remember_keychain: false,
			unlock: None,
			close_confirm_open: false,
			allow_close: false,
			quit_after_save: false,
			update_dialog_open: false,
			update_status: UpdateUi::Idle,
			update_tx,
			update_rx,
			status: format!("Starting proxy on {}…", format_server_port(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT)),
			match_replace,
			match_replace_open: false,
			ws_repeater_tabs: Vec::new(),
			selected_ws_repeater: None,
			next_ws_repeater_id: 1,
			ws_repeater_tx,
			ws_repeater_rx,
			note_dialog: None,
			issues: Vec::new(),
			selected_issue: None,
			issue_sort: IssueSort::Newest,
			next_issue_id: 1,
			cwe_tx,
			cwe_rx,
			cwe_cache: HashMap::new(),
			cwe_pending: HashSet::new(),
			fuzzer_tabs: Vec::new(),
			selected_fuzzer: None,
			next_fuzzer_id: 1,
			fuzzer_tx,
			fuzzer_rx,
		}
	}

	fn project_snapshot(&self) -> ProjectFile {
		let (server, port) = split_host_port(&self.listen_addr, DEFAULT_PROXY_PORT)
			.unwrap_or_else(|| (DEFAULT_PROXY_HOST.to_owned(), DEFAULT_PROXY_PORT));
		ProjectFile {
			version: 1,
			server,
			port,
			intercepting: self.intercepting,
			history_layout: self.history_layout,
			active_tab: self.active_tab,
			traffic: self.traffic.iter().map(|entry| ProjectTrafficEntry {
				kind: entry.kind.to_owned(),
				summary: entry.summary.clone(),
				detail: entry.detail.clone(),
				scheme: entry.scheme.map(str::to_owned),
				meta: entry.meta.clone(),
				note: entry.note.clone(),
			}).collect(),
			selected: self.selected,
			repeater_tabs: self.repeater_tabs.iter().map(|tab| RepeaterTab {
				id: tab.id,
				title: tab.title.clone(),
				scheme: tab.scheme.clone(),
				request: tab.request.clone(),
				response: tab.response.clone(),
				attempts: tab.attempts.clone(),
				loading: false,
				viewing: None,
				graphql_schema: None,
				graphql_schema_key: 0,
				graphql_view: false,
				graphql_query: String::new(),
				graphql_nav: Vec::new(),
			}).collect(),
			selected_repeater: self.selected_repeater,
			next_repeater_id: self.next_repeater_id,
			scope: self.scope.clone(),
			show_only_in_scope: false,
			search_filter: SearchFilter::default(),
			status_filter: StatusFilter::default(),
			history_filter: Some(self.history_filter.filter.clone()),
			scope_filter: self.scope_filter.filter.clone(),
			history_columns: self.history_columns.clone(),
			scope_view: self.scope_view,
			colors: self.colors.clone(),
			manual_colors: self.manual_colors.clone(),
			spider: self.spider.clone(),
			websockets: self.websocket_sessions.clone(),
			alert_settings: self.alert_settings.clone(),
			alerts: self.alerts.clone(),
			dismissed_alerts: self.dismissed_alerts.clone(),
			saved_searches: self.saved_searches.clone(),
			codec_input: self.codec_input.clone(),
			codec_input_format: self.codec_input_format,
			codec_output_format: self.codec_output_format,
			codec_recipe: self.codec_recipe.clone(),
			hooker_session: self.hooker_session.clone(),
			hooker_interactions: self.hooker_interactions.clone(),
			crtsh_enabled: self.crtsh_enabled,
			crtsh_findings: self.crtsh_findings.clone(),
			crtsh_dismissed: self.crtsh_dismissed.clone(),
			match_replace_rules: self.match_replace.read().map(|r| r.clone()).unwrap_or_default(),
			issues: self.issues.clone(),
			next_issue_id: self.next_issue_id,
			fuzzer_tabs: self.fuzzer_tabs.clone(),
			next_fuzzer_id: self.next_fuzzer_id,
			plugins: self.plugin_manager.export(),
			settings: self.settings.clone(),
			enabled_modules: Some(self.enabled_modules.clone()),
		}
	}

	fn restore_project(&mut self, project: ProjectFile) {
		self.server_input = project.server;
		self.port_input = project.port.to_string();
		self.intercepting = project.intercepting;
		self.intercept_state.store(self.intercepting, Ordering::SeqCst);
		self.history_layout = project.history_layout;
		self.active_tab = project.active_tab;
		self.traffic = project.traffic.into_iter().map(|entry| TrafficEntry {
			kind: match entry.kind.as_str() {
				"Request" => "Request",
				"Response" => "Response",
				"Status" => "Status",
				_ => "Error",
			},
			summary: entry.summary,
			detail: entry.detail,
			scheme: entry.scheme.as_deref().and_then(|scheme| match scheme {
				"http" => Some("http"),
				"https" => Some("https"),
				_ => None,
			}),
			meta: entry.meta,
			note: entry.note,
		}).collect();
		self.selected = project.selected.filter(|index| *index < self.traffic.len());
		self.repeater_tabs = project.repeater_tabs;
		self.selected_repeater = project.selected_repeater.filter(|id| self.repeater_tabs.iter().any(|tab| tab.id == *id));
		self.next_repeater_id = project.next_repeater_id.max(self.repeater_tabs.iter().map(|tab| tab.id).max().unwrap_or(0) + 1);
		self.scope = project.scope;
		let history_filter = project.history_filter.unwrap_or_else(|| TrafficFilter {
			show_only_in_scope: project.show_only_in_scope,
			search: project.search_filter,
			status: project.status_filter,
			..TrafficFilter::default()
		});
		self.history_filter = ActiveFilter::new(history_filter);
		self.scope_filter = ActiveFilter::new(project.scope_filter);
		self.history_columns = normalize_history_columns(project.history_columns);
		self.scope_view = project.scope_view;
		self.color_regexes = project.colors.compile().unwrap_or_else(|_| vec![None; project.colors.rules.len()]);
		self.colors = project.colors;
		self.manual_colors = project.manual_colors;
		self.color_generation += 1;
		self.spider = project.spider;
		WS_SESSION_IDS.fetch_max(project.websockets.iter().map(|session| session.id + 1).max().unwrap_or(1), Ordering::SeqCst);
		self.websocket_sessions = project.websockets;
		self.alert_settings = project.alert_settings;
		self.alerts = project.alerts;
		self.dismissed_alerts = project.dismissed_alerts;
		self.saved_searches = project.saved_searches;
		self.codec_input = project.codec_input;
		self.codec_input_format = project.codec_input_format;
		self.codec_output_format = project.codec_output_format;
		self.codec_recipe = project.codec_recipe;
		self.alerts_processed = 0;
		self.alerts_seen_urls.clear();
		self.alerts_key = None;
		self.selected_websocket = None;
		self.selected_websocket_message = None;
		self.discovered.clear();
		self.requested_urls.clear();
		self.spider_hosts.clear();
		self.spider_processed = 0;
		self.spider_generation += 1;
		self.resources.clear();
		self.resource_index.clear();
		self.resources_processed = 0;
		self.selected_discovered = None;
		self.scope_analysis = None;
		self.filter_generation += 1;
		self.hooker_session = project.hooker_session;
		self.hooker_interactions = project.hooker_interactions;
		self.hooker_seen = self.hooker_interactions.iter().map(hooker_interaction_key).collect();
		self.hooker_selected = None;
		self.hooker_status = String::new();
		self.hooker_generation += 1;
		self.hooker_last_poll = None;
		self.crtsh_enabled = project.crtsh_enabled;
		self.crtsh_findings = project.crtsh_findings;
		self.crtsh_dismissed = project.crtsh_dismissed;
		self.crtsh_queried.clear();
		self.crtsh_pending.clear();
		if let Ok(mut rules) = self.match_replace.write() {
			*rules = project.match_replace_rules;
		}
		self.issues = project.issues;
		for issue in &mut self.issues {
			issue.request = issue.request.filter(|index| *index < self.traffic.len());
		}
		self.next_issue_id = project.next_issue_id.max(self.issues.iter().map(|issue| issue.id).max().unwrap_or(0) + 1);
		self.selected_issue = None;
		self.note_dialog = None;
		self.fuzzer_tabs = project.fuzzer_tabs;
		self.next_fuzzer_id = project.next_fuzzer_id.max(self.fuzzer_tabs.iter().map(|tab| tab.id).max().unwrap_or(0) + 1);
		for id in self.plugin_manager.plugins.iter().map(|p| p.id).collect::<Vec<_>>() { self.plugin_manager.remove(id); }
		self.plugin_manager.import(&project.plugins);
		self.plugins_processed = 0;
		self.settings = project.settings;
		self.enabled_modules = project.enabled_modules.unwrap_or_else(|| AppTab::OPTIONAL.to_vec());
		self.settings_pushed = None;
		self.selected_fuzzer = self.fuzzer_tabs.first().map(|tab| tab.id);
	}

	fn request_listener_start(&mut self, host: String, port: u16, project_path: Option<String>) {
		let (reply, result) = mpsc::channel();
		if self.listener_tx.send(ListenerCommand { host, port, reply }).is_ok() {
			self.listener_result_rx = Some(result);
			self.startup_pending = self.startup_open;
			self.pending_project_path = project_path;
			self.project_error = None;
		} else {
			self.project_error = Some("The proxy worker is unavailable.".to_owned());
		}
	}

	fn start_without_project(&mut self) {
		self.restore_project(default_project());
		self.project_path = None;
		// No project means nothing persists, but let the user still pick modules for this session
		// (every module pre-checked).
		self.enabled_modules = AppTab::OPTIONAL.to_vec();
		self.active_tab = AppTab::History;
		self.open_modules_dialog();
		self.request_listener_start(DEFAULT_PROXY_HOST.to_owned(), DEFAULT_PROXY_PORT, None);
	}

	fn request_start_with_project(&mut self) {
		let Some(name) = self.selected_project_name.clone() else {
			self.project_error = Some("Select a project first.".to_owned());
			return;
		};
		let path = match project_file_path(&name) {
			Ok(path) => path,
			Err(error) => { self.project_error = Some(error); return; }
		};
		let path = path.to_string_lossy().into_owned();
		if project_is_encrypted(&path) {
			// Try a remembered keychain passphrase first; otherwise prompt for it.
			if let Some(passphrase) = keychain_get(&name) {
				if self.open_project_with(&name, &path, Some(passphrase), true).is_ok() { return; }
			}
			self.unlock = Some(UnlockPrompt {
				name, path, input: zeroize::Zeroizing::new(String::new()),
				error: None, from_startup: true, remember_keychain: false,
			});
			return;
		}
		if let Err(error) = self.open_project_with(&name, &path, None, true) {
			self.project_error = Some(error);
		}
	}

	/// Opens a project with the given passphrase (None for unencrypted), restoring state and, when
	/// `from_startup`, starting the proxy listener. Keeps the passphrase in the session for re-saves.
	fn open_project_with(&mut self, name: &str, path: &str, passphrase: Option<String>, from_startup: bool) -> Result<(), String> {
		let project = read_project(path, passphrase.as_deref())?;
		let host = project.server.clone();
		let port = project.port;
		self.project_passphrase = passphrase.map(zeroize::Zeroizing::new);
		self.selected_project_name = Some(name.to_owned());
		self.project_name_input = name.to_owned();
		self.restore_project(project);
		if from_startup {
			self.request_listener_start(host, port, Some(path.to_owned()));
		} else {
			self.project_path = Some(path.to_owned());
		}
		Ok(())
	}

	fn request_create_project(&mut self) {
		let filename = match normalize_project_name(&self.project_name_input) {
			Ok(filename) => filename,
			Err(error) => { self.project_error = Some(error); return; }
		};
		let path = match project_file_path(&filename) {
			Ok(path) => path,
			Err(error) => { self.project_error = Some(error); return; }
		};
		if path.exists() {
			self.project_error = Some("A project with this name already exists. Select it from the list.".to_owned());
			return;
		}
		self.pending_project_path = Some(path.to_string_lossy().into_owned());
		self.create_project_prompt = true;
		self.project_error = None;
		self.save_encrypt = false;
		self.save_remember_keychain = false;
		self.clear_passphrase_inputs();
	}

	fn create_project_and_start(&mut self) {
		let Some(path) = self.pending_project_path.clone() else { return; };
		let project = default_project();
		if let Err(error) = write_project(&path, &project, true, self.project_pass()) {
			self.project_error = Some(error);
			return;
		}
		self.project_name_input = std::path::Path::new(&path).file_stem().unwrap_or_default().to_string_lossy().into_owned();
		self.project_names = list_project_names().unwrap_or_default();
		self.selected_project_name = Some(self.project_name_input.clone());
		self.restore_project(project);
		// A brand-new project shows the chooser with every module pre-checked; the user unticks any
		// they don't want and accepts.
		self.enabled_modules = AppTab::OPTIONAL.to_vec();
		self.active_tab = AppTab::History;
		self.open_modules_dialog();
		self.request_listener_start(DEFAULT_PROXY_HOST.to_owned(), DEFAULT_PROXY_PORT, Some(path));
		self.create_project_prompt = false;
	}

	fn project_pass(&self) -> Option<&str> {
		self.project_passphrase.as_ref().map(|passphrase| passphrase.as_str())
	}

	fn save_project(&mut self, path: &str) -> Result<(), String> {
		if std::path::Path::new(path).exists() && self.project_path.as_deref() != Some(path) {
			return Err("A project with this name already exists.".to_owned());
		}
		write_project(path, &self.project_snapshot(), false, self.project_pass())?;
		self.project_path = Some(path.to_owned());
		self.project_name_input = std::path::Path::new(path).file_stem().unwrap_or_default().to_string_lossy().into_owned();
		self.selected_project_name = Some(self.project_name_input.clone());
		self.project_names = list_project_names()?;
		Ok(())
	}

	/// Resets the save dialog's encryption fields, pre-ticking Encrypt if the project is already
	/// encrypted so a re-save keeps it encrypted by default.
	fn prime_save_dialog(&mut self) {
		self.save_encrypt = self.project_passphrase.is_some();
		self.save_remember_keychain = false;
		self.save_pass1 = zeroize::Zeroizing::new(self.project_pass().unwrap_or("").to_owned());
		self.save_pass2 = self.save_pass1.clone();
		self.project_error = None;
	}

	/// Applies the encryption choice from the save/create dialog: validates the passphrase, sets the
	/// session passphrase (so later saves re-encrypt), and remembers/forgets it in the keychain for
	/// `name`. Returns Err(message) on a problem (empty/mismatched passphrase).
	fn apply_encrypt_choice(&mut self, name: &str) -> Result<(), String> {
		let passphrase = if self.save_encrypt {
			if self.save_pass1.is_empty() {
				return Err("Enter a passphrase, or untick Encrypt.".to_owned());
			}
			if self.save_pass1.as_str() != self.save_pass2.as_str() {
				return Err("Passphrases do not match.".to_owned());
			}
			Some(self.save_pass1.to_string())
		} else {
			None
		};
		self.project_passphrase = passphrase.as_ref().map(|p| zeroize::Zeroizing::new(p.clone()));
		if let Some(passphrase) = &passphrase {
			if self.save_remember_keychain {
				if let Err(error) = keychain_set(name, passphrase) { self.status = error; }
			}
		} else {
			keychain_delete(name);
		}
		Ok(())
	}

	/// Clears the dialog passphrase buffers (zeroizing them on drop).
	fn clear_passphrase_inputs(&mut self) {
		self.save_pass1 = zeroize::Zeroizing::new(String::new());
		self.save_pass2 = zeroize::Zeroizing::new(String::new());
	}

	fn save_current_project(&mut self) {
		if let Some(path) = self.project_path.clone() {
			if let Err(error) = self.save_project(&path) { self.project_error = Some(error); }
		} else {
			self.project_name_input.clear();
			self.prime_save_dialog();
			self.save_project_open = true;
		}
	}

	fn save_project_as(&mut self) {
		self.project_name_input = self.project_path.as_deref()
			.and_then(|path| std::path::Path::new(path).file_stem())
			.map(|stem| stem.to_string_lossy().into_owned())
			.unwrap_or_default();
		self.prime_save_dialog();
		self.save_project_open = true;
	}

	fn show_unlock_dialog(&mut self, ctx: &egui::Context) {
		if self.unlock.is_none() { return; }
		let mut submit = false;
		let mut cancel = false;
		if let Some(prompt) = self.unlock.as_mut() {
			egui::Window::new("Unlock project")
				.id(egui::Id::new("unlock_project_dialog"))
				.order(egui::Order::Foreground)
				.pivot(egui::Align2::CENTER_TOP)
				.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 80.0))
				.collapsible(false)
				.resizable(false)
				.show(ctx, |ui| {
					ui.label(format!("\"{}\" is encrypted. Enter its passphrase.", prompt.name));
					ui.add(egui::TextEdit::singleline(&mut *prompt.input).password(true).desired_width(260.0).hint_text("passphrase"));
					ui.checkbox(&mut prompt.remember_keychain, "Remember passphrase in the system keychain");
					if let Some(error) = &prompt.error {
						ui.colored_label(ui.visuals().error_fg_color, error);
					}
					ui.horizontal(|ui| {
						if ui.button("Cancel").clicked() { cancel = true; }
						if ui.button("Unlock").clicked() { submit = true; }
					});
				});
		}
		let (enter, escape) = dialog_keys(ctx);
		if enter { submit = true; }
		if escape { cancel = true; }
		if cancel {
			self.unlock = None;
			return;
		}
		if submit {
			let Some((name, path, passphrase, from_startup, remember)) = self.unlock.as_ref().map(|prompt|
				(prompt.name.clone(), prompt.path.clone(), prompt.input.to_string(), prompt.from_startup, prompt.remember_keychain)) else { return; };
			match self.open_project_with(&name, &path, Some(passphrase.clone()), from_startup) {
				Ok(()) => {
					if remember {
						if let Err(error) = keychain_set(&name, &passphrase) { self.status = error; }
					}
					self.unlock = None;
				}
				Err(error) => {
					if let Some(prompt) = self.unlock.as_mut() { prompt.error = Some(error); }
				}
			}
		}
	}

	/// Intercepts a window-close request: if there is something worth saving, cancels the close and
	/// opens the save-on-quit dialog. Call once per frame, early in `update`.
	fn handle_close_request(&mut self, ctx: &egui::Context) {
		if !ctx.input(|input| input.viewport().close_requested()) {
			return;
		}
		if self.allow_close {
			return; // user already chose; let it close
		}
		if self.project_path.is_some() || !self.traffic.is_empty() {
			ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
			self.close_confirm_open = true;
		}
	}

	fn show_close_confirm(&mut self, ctx: &egui::Context) {
		if !self.close_confirm_open {
			return;
		}
		let mut save = false;
		let mut discard = false;
		let mut cancel = false;
		egui::Window::new("Quit RustSuite")
			.id(egui::Id::new("close_confirm_dialog"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 80.0))
			.collapsible(false)
			.resizable(false)
			.show(ctx, |ui| {
				ui.label("Save the current project before quitting?");
				if let Some(path) = &self.project_path {
					let name = std::path::Path::new(path).file_stem().unwrap_or_default().to_string_lossy().into_owned();
					ui.weak(format!("Project: {name}{}", if self.project_passphrase.is_some() { " (encrypted)" } else { "" }));
				} else {
					ui.weak("This session has no project file yet — Save will ask for a name.");
				}
				if let Some(error) = &self.project_error {
					ui.colored_label(ui.visuals().error_fg_color, error);
				}
				ui.horizontal(|ui| {
					if ui.button("Save and quit").clicked() { save = true; }
					if ui.button("Quit without saving").clicked() { discard = true; }
					if ui.button("Cancel").clicked() { cancel = true; }
				});
			});
		let (enter, escape) = dialog_keys(ctx);
		if escape || cancel {
			self.close_confirm_open = false;
			return;
		}
		if discard {
			self.allow_close = true;
			self.close_confirm_open = false;
			ctx.send_viewport_cmd(egui::ViewportCommand::Close);
			return;
		}
		if save || enter {
			if let Some(path) = self.project_path.clone() {
				match self.save_project(&path) {
					Ok(()) => {
						self.allow_close = true;
						self.close_confirm_open = false;
						ctx.send_viewport_cmd(egui::ViewportCommand::Close);
					}
					Err(error) => self.project_error = Some(error),
				}
			} else {
				// No file yet: open the Save dialog and quit once it writes successfully.
				self.quit_after_save = true;
				self.close_confirm_open = false;
				self.project_name_input.clear();
				self.prime_save_dialog();
				self.save_project_open = true;
			}
		}
	}

	fn start_update_check(&mut self) {
		self.update_dialog_open = true;
		self.update_status = UpdateUi::Checking;
		let tx = self.update_tx.clone();
		std::thread::spawn(move || {
			let _ = tx.send(UpdaterEvent::Checked(updater::check()));
		});
	}

	fn start_update_apply(&mut self, version: String) {
		self.update_status = UpdateUi::Updating;
		let tx = self.update_tx.clone();
		std::thread::spawn(move || {
			let result = updater::apply(&version).map(|()| version);
			let _ = tx.send(UpdaterEvent::Applied(result));
		});
	}

	fn drain_update_events(&mut self) {
		while let Ok(event) = self.update_rx.try_recv() {
			self.update_status = match event {
				UpdaterEvent::Checked(Ok(Some(available))) => UpdateUi::Available(available),
				UpdaterEvent::Checked(Ok(None)) => UpdateUi::UpToDate,
				UpdaterEvent::Checked(Err(error)) => UpdateUi::Error(error),
				UpdaterEvent::Applied(Ok(version)) => UpdateUi::Done(version),
				UpdaterEvent::Applied(Err(error)) => UpdateUi::Error(error),
			};
		}
	}

	fn show_update_dialog(&mut self, ctx: &egui::Context) {
		if !self.update_dialog_open {
			return;
		}
		let mut close = false;
		let mut apply_version: Option<String> = None;
		egui::Window::new("Updates")
			.id(egui::Id::new("updates_dialog"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 80.0))
			.collapsible(false)
			.resizable(false)
			.default_width(440.0)
			.show(ctx, |ui| {
				ui.label(format!("Current version: v{}", updater::current_version()));
				ui.separator();
				match &self.update_status {
					UpdateUi::Checking => { ui.horizontal(|ui| { ui.spinner(); ui.label("Checking GitHub for updates…"); }); }
					UpdateUi::UpToDate => { ui.label("You are running the latest version."); }
					UpdateUi::Available(available) => {
						ui.label(egui::RichText::new(format!("New version available: v{}", available.version)).strong());
						if !available.notes.trim().is_empty() {
							ui.add_space(4.0);
							ui.label("Release notes:");
							egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
								ui.label(&available.notes);
							});
						}
						if let Some(url) = &available.url {
							ui.hyperlink_to("Open the release page", url);
						}
						ui.add_space(4.0);
						ui.weak("The download is verified with the built-in minisign key before it is installed.");
						if ui.button(format!("Download & install v{}", available.version)).clicked() {
							apply_version = Some(available.version.clone());
						}
					}
					UpdateUi::Updating => { ui.horizontal(|ui| { ui.spinner(); ui.label("Downloading, verifying signature and installing…"); }); }
					UpdateUi::Done(version) => {
						ui.colored_label(egui::Color32::from_rgb(102, 187, 106), format!("Updated to v{version}."));
						ui.label("Restart RustSuite to run the new version.");
					}
					UpdateUi::Error(error) => { ui.colored_label(ui.visuals().error_fg_color, error); }
					UpdateUi::Idle => {}
				}
				ui.separator();
				if ui.button("Close").clicked() { close = true; }
			});
		// Keep repainting while a background check/install runs so the result appears promptly.
		if matches!(self.update_status, UpdateUi::Checking | UpdateUi::Updating) {
			ctx.request_repaint_after(std::time::Duration::from_millis(200));
		}
		if dialog_keys(ctx).1 { close = true; }
		if let Some(version) = apply_version { self.start_update_apply(version); }
		if close { self.update_dialog_open = false; }
	}

	fn show_startup_dialog(&mut self, ctx: &egui::Context) {
		if !self.startup_open { return; }
		let mut start_without = false;
		let mut start_with = false;
		let mut create = false;
		egui::Window::new("Start RustSuite")
			.id(egui::Id::new("startup_project_dialog"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.default_width(430.0)
			.show(ctx, |ui| {
				ui.label("Choose how to start");
				ui.add_space(8.0);
				if ui.add_enabled(!self.startup_pending, egui::Button::new("Start without project")).clicked() { start_without = true; }
				ui.separator();
				ui.label("Existing project");
				egui::ComboBox::from_id_salt("startup_project_selection")
					.selected_text(self.selected_project_name.as_deref().unwrap_or("Select a project"))
					.show_ui(ui, |ui| {
						for name in &self.project_names {
							ui.selectable_value(&mut self.selected_project_name, Some(name.clone()), name);
						}
					});
				ui.horizontal(|ui| {
					if ui.add_enabled(!self.startup_pending, egui::Button::new("Start with project")).clicked() { start_with = true; }
				});
				ui.separator();
				ui.label(format!("New project name (.{PROJECT_EXTENSION} will be added)"));
				ui.text_edit_singleline(&mut self.project_name_input);
				if ui.add_enabled(!self.startup_pending, egui::Button::new("Create project")).clicked() { create = true; }
				if self.startup_pending { ui.label("Starting proxy…"); }
				if let Some(error) = &self.project_error {
					ui.colored_label(ui.visuals().error_fg_color, error);
				}
			});
		let (enter, _) = dialog_keys(ctx);
		if enter && !self.startup_pending {
			if !self.project_name_input.trim().is_empty() { create = true; } else if self.selected_project_name.is_some() { start_with = true; }
		}
		if start_without { self.start_without_project(); }
		if start_with { self.request_start_with_project(); }
			if create { self.request_create_project(); }
	}

	fn show_create_project_prompt(&mut self, ctx: &egui::Context) {
		if !self.create_project_prompt { return; }
		let mut create = false;
		let mut cancel = false;
		egui::Window::new("Create project file?")
			.id(egui::Id::new("create_project_prompt"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.show(ctx, |ui| {
				ui.label("This project file does not exist. Do you want to create it?");
				let name = self.pending_project_path.as_deref()
					.and_then(|path| std::path::Path::new(path).file_name())
					.map(|name| name.to_string_lossy())
					.unwrap_or_default();
				ui.label(name);
				ui.separator();
				ui.checkbox(&mut self.save_encrypt, "Encrypt this project (Argon2id + XChaCha20-Poly1305)");
				if self.save_encrypt {
					ui.horizontal(|ui| {
						ui.label("Passphrase:");
						ui.add(egui::TextEdit::singleline(&mut *self.save_pass1).password(true).desired_width(240.0));
					});
					ui.horizontal(|ui| {
						ui.label("Confirm:   ");
						ui.add(egui::TextEdit::singleline(&mut *self.save_pass2).password(true).desired_width(240.0));
					});
					ui.checkbox(&mut self.save_remember_keychain, "Remember passphrase in the system keychain");
					ui.weak("If the passphrase is lost the project cannot be recovered.");
				}
				if let Some(error) = &self.project_error {
					ui.colored_label(ui.visuals().error_fg_color, error);
				}
				ui.horizontal(|ui| {
					if ui.button("No").clicked() { cancel = true; }
					if ui.button("Yes, create file").clicked() { create = true; }
				});
			});
		let (enter, escape) = dialog_keys(ctx);
		if enter { create = true; }
		if escape { cancel = true; }
		if cancel {
			self.create_project_prompt = false;
			self.pending_project_path = None;
			self.clear_passphrase_inputs();
		}
		if create {
			let name = self.pending_project_path.as_deref()
				.and_then(|path| std::path::Path::new(path).file_stem())
				.map(|stem| stem.to_string_lossy().into_owned())
				.unwrap_or_default();
			match self.apply_encrypt_choice(&name) {
				Ok(()) => { self.create_project_and_start(); self.clear_passphrase_inputs(); }
				Err(error) => self.project_error = Some(error),
			}
		}
	}

	fn show_save_project_dialog(&mut self, ctx: &egui::Context) {
		if !self.save_project_open { return; }
		let open = self.save_project_open;
		let mut save = false;
		let mut cancel = false;
		egui::Window::new("Save project")
			.id(egui::Id::new("save_project_dialog"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.show(ctx, |ui| {
				ui.label(format!("Project name (.{PROJECT_EXTENSION} will be added)"));
				ui.text_edit_singleline(&mut self.project_name_input);
				ui.separator();
				ui.checkbox(&mut self.save_encrypt, "Encrypt this project (Argon2id + XChaCha20-Poly1305)");
				if self.save_encrypt {
					ui.horizontal(|ui| {
						ui.label("Passphrase:");
						ui.add(egui::TextEdit::singleline(&mut *self.save_pass1).password(true).desired_width(240.0));
					});
					ui.horizontal(|ui| {
						ui.label("Confirm:   ");
						ui.add(egui::TextEdit::singleline(&mut *self.save_pass2).password(true).desired_width(240.0));
					});
					ui.checkbox(&mut self.save_remember_keychain, "Remember passphrase in the system keychain");
					ui.weak("If the passphrase is lost the project cannot be recovered.");
				}
				if let Some(error) = &self.project_error {
					ui.colored_label(ui.visuals().error_fg_color, error);
				}
				ui.horizontal(|ui| {
					if ui.button("Cancel").clicked() { cancel = true; }
					if ui.button("Save").clicked() { save = true; }
				});
			});
		let (enter, escape) = dialog_keys(ctx);
		if enter { save = true; }
		if escape { cancel = true; }
		self.save_project_open = open && !cancel;
		if cancel { self.quit_after_save = false; }
		if save {
			let name = self.project_name_input.clone();
			match self.apply_encrypt_choice(&name) {
				Err(error) => self.project_error = Some(error),
				Ok(()) => match project_file_path(&self.project_name_input) {
					Ok(path) => match self.save_project(&path.to_string_lossy()) {
						Ok(()) => {
							self.save_project_open = false;
							self.project_error = None;
							self.clear_passphrase_inputs();
							if self.quit_after_save {
								self.allow_close = true;
								ctx.send_viewport_cmd(egui::ViewportCommand::Close);
							}
						}
						Err(error) => self.project_error = Some(error),
					},
					Err(error) => self.project_error = Some(error),
				},
			}
		}
	}

	/// Collects the current configuration (no traffic / per-target data) into a portable bundle.
	fn config_snapshot(&self) -> ConfigBundle {
		ConfigBundle {
			version: 1,
			server: self.server_input.clone(),
			port: self.port_input.parse().unwrap_or(DEFAULT_PROXY_PORT),
			history_layout: self.history_layout,
			scope_view: self.scope_view,
			settings: self.settings.clone(),
			history_columns: self.history_columns.clone(),
			colors: self.colors.clone(),
			spider: self.spider.clone(),
			alert_settings: self.alert_settings.clone(),
			match_replace_rules: self.match_replace.read().map(|rules| rules.clone()).unwrap_or_default(),
			saved_searches: self.saved_searches.clone(),
			enabled_modules: Some(self.enabled_modules.clone()),
		}
	}

	/// Applies a loaded configuration bundle to the running app, leaving captured traffic and other
	/// per-target data untouched. Recompiles color regexes and re-pushes settings to the worker.
	fn apply_config(&mut self, bundle: ConfigBundle) {
		if !bundle.server.trim().is_empty() { self.server_input = bundle.server; }
		if bundle.port != 0 { self.port_input = bundle.port.to_string(); }
		self.history_layout = bundle.history_layout;
		self.scope_view = bundle.scope_view;
		self.history_columns = normalize_history_columns(bundle.history_columns);
		self.color_regexes = bundle.colors.compile().unwrap_or_else(|_| vec![None; bundle.colors.rules.len()]);
		self.colors = bundle.colors;
		self.color_generation += 1;
		self.spider = bundle.spider;
		self.alert_settings = bundle.alert_settings;
		self.alerts_key = None;
		if let Ok(mut rules) = self.match_replace.write() { *rules = bundle.match_replace_rules; }
		self.saved_searches = bundle.saved_searches;
		if let Some(modules) = bundle.enabled_modules { self.enabled_modules = modules; }
		self.settings = bundle.settings;
		// Force sync_settings to re-publish to the shared lock and recompile custom secret rules.
		self.settings_pushed = None;
	}

	fn open_config_dialog(&mut self) {
		self.config_names = list_config_names().unwrap_or_default();
		if self.config_name_input.trim().is_empty() {
			self.config_name_input = self.project_name_input.clone();
		}
		self.config_message = None;
		self.config_dialog_open = true;
	}

	fn save_config(&mut self, name: &str) {
		match config_file_path(name).and_then(|path| write_config(&path, &self.config_snapshot()).map(|()| path)) {
			Ok(_) => {
				self.config_names = list_config_names().unwrap_or_default();
				self.config_selected = normalize_config_name(name).ok().map(|file| file.trim_end_matches(&format!(".{CONFIG_EXTENSION}")).to_owned());
				self.config_message = Some(Ok(format!("Saved configuration \"{}\".", name.trim())));
			}
			Err(error) => self.config_message = Some(Err(error)),
		}
	}

	fn load_config(&mut self, name: &str) {
		match config_file_path(name).and_then(|path| read_config(&path.to_string_lossy())) {
			Ok(bundle) => {
				self.apply_config(bundle);
				self.config_message = Some(Ok(format!("Loaded configuration \"{name}\".")));
			}
			Err(error) => self.config_message = Some(Err(error)),
		}
	}

	fn delete_config(&mut self, name: &str) {
		match config_file_path(name) {
			Ok(path) => {
				if let Err(error) = std::fs::remove_file(&path) {
					self.config_message = Some(Err(format!("Could not delete configuration: {error}")));
				} else {
					self.config_names = list_config_names().unwrap_or_default();
					if self.config_selected.as_deref() == Some(name) { self.config_selected = None; }
					self.config_message = Some(Ok(format!("Deleted configuration \"{name}\".")));
				}
			}
			Err(error) => self.config_message = Some(Err(error)),
		}
	}

	/// The save/load-configuration panel body, reused by the standalone Configurations dialog and the
	/// Global Configuration hub. Performs the save/load/delete actions directly.
	fn config_panel_ui(&mut self, ui: &mut egui::Ui) {
		let mut save: Option<String> = None;
		let mut load: Option<String> = None;
		let mut delete: Option<String> = None;
		ui.label("Save and reuse your setup (limits, endpoints, hotkeys, colors, columns, alerts, Match & Replace, enabled modules) across projects. Captured traffic is never included.");
		ui.separator();

		ui.strong("Save current configuration");
		ui.add_space(4.0);
		ui.horizontal(|ui| {
			ui.label(format!("Name (.{CONFIG_EXTENSION}):"));
			let field = ui.add(egui::TextEdit::singleline(&mut self.config_name_input).desired_width(200.0).hint_text("my-setup"));
			let submitted = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
			if (ui.button("Save").clicked() || submitted) && !self.config_name_input.trim().is_empty() {
				save = Some(self.config_name_input.clone());
			}
		});
		ui.separator();

		ui.strong("Load a saved configuration");
		ui.add_space(4.0);
		if self.config_names.is_empty() {
			ui.weak("No saved configurations yet.");
		} else {
			egui::ScrollArea::vertical().id_salt("config_list_scroll").max_height(180.0).show(ui, |ui| {
				for name in self.config_names.clone() {
					let selected = self.config_selected.as_deref() == Some(name.as_str());
					if ui.selectable_label(selected, &name).clicked() { self.config_selected = Some(name.clone()); }
				}
			});
			ui.add_space(6.0);
			ui.horizontal(|ui| {
				let has_selection = self.config_selected.is_some();
				if ui.add_enabled(has_selection, egui::Button::new("Load selected")).clicked() { load = self.config_selected.clone(); }
				if ui.add_enabled(has_selection, egui::Button::new("Delete selected")).clicked() { delete = self.config_selected.clone(); }
			});
		}
		if let Some(message) = &self.config_message {
			ui.separator();
			match message {
				Ok(text) => ui.colored_label(egui::Color32::from_rgb(0x4c, 0xaf, 0x50), text),
				Err(error) => ui.colored_label(ui.visuals().error_fg_color, error),
			};
		}
		ui.separator();

		ui.strong("Reset");
		ui.add_space(4.0);
		ui.weak("Restores the General settings (limits, timeouts, endpoints, detection rules) to their defaults.");
		ui.add_space(6.0);
		if ui.button("Reset settings to defaults").clicked() { self.settings = Settings::default(); }

		if let Some(name) = save { self.save_config(&name); }
		if let Some(name) = load { self.load_config(&name); }
		if let Some(name) = delete { self.delete_config(&name); }
	}

	fn show_config_dialog(&mut self, ctx: &egui::Context) {
		if !self.config_dialog_open { return; }
		let mut close = false;
		egui::Window::new("Configurations")
			.id(egui::Id::new("config_dialog"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.show(ctx, |ui| {
				self.config_panel_ui(ui);
				ui.separator();
				if ui.button("Close").clicked() { close = true; }
			});
		if dialog_keys(ctx).1 { close = true; }
		if close { self.config_dialog_open = false; }
	}

	fn open_global_config(&mut self) {
		self.config_names = list_config_names().unwrap_or_default();
		self.config_message = None;
		self.global_config_open = true;
	}

	/// The Global Configuration hub: one window with every configuration area as a left-hand tab.
	fn show_global_config(&mut self, ctx: &egui::Context) {
		if !self.global_config_open { return; }
		self.process_hotkey_capture(ctx);
		let mut open = self.global_config_open;
		// Keep the window inside the screen no matter what; big sections scroll rather than overflow.
		let screen = ctx.screen_rect();
		let max_w = (screen.width() - 40.0).max(320.0);
		let max_h = (screen.height() - 80.0).max(240.0);
		egui::Window::new("Global Configuration")
			.id(egui::Id::new("global_config"))
			.open(&mut open)
			.collapsible(false)
			.resizable(true)
			.default_width(720.0_f32.min(max_w))
			.max_width(max_w)
			.default_height(560.0_f32.min(max_h))
			.max_height(max_h)
			.show(ctx, |ui| {
				let body_height = ui.available_height();
				ui.horizontal_top(|ui| {
					// Left: the section selector.
					ui.vertical(|ui| {
						ui.set_min_width(150.0);
						ui.set_height(body_height);
						for section in GlobalConfigSection::ALL {
							ui.selectable_value(&mut self.global_config_section, section, section.title());
						}
					});
					ui.separator();
					// Right: the selected section's editor. Vertical-only scroll gives a finite content
					// width, so long labels wrap (instead of stretching the window) and widgets stack.
					let right_width = ui.available_width();
					egui::ScrollArea::vertical().id_salt("global_config_body").auto_shrink([false, false]).max_height(body_height).show(ui, |ui| {
						ui.set_max_width(right_width);
						// Force a top-down layout so each widget is on its own line (the parent is a
						// horizontal layout, which the scroll area would otherwise inherit).
						ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
							ui.set_width(right_width);
							let section = self.global_config_section;
							let heading = match section {
								GlobalConfigSection::Proxy => "Proxy server",
								GlobalConfigSection::General => "General settings",
								GlobalConfigSection::Hotkeys => "Hotkeys",
								GlobalConfigSection::Modules => "Modules",
								GlobalConfigSection::Colors => "Colors",
								GlobalConfigSection::MatchReplace => "Match & Replace",
								GlobalConfigSection::Alerts => "Scope alerts",
								GlobalConfigSection::Spider => "Passive spider",
								GlobalConfigSection::SaveLoad => "Save / Load config",
							};
							Self::config_heading(ui, heading);
							match section {
								GlobalConfigSection::Proxy => self.global_proxy_ui(ui),
								GlobalConfigSection::General => self.settings_body_ui(ui, false),
								GlobalConfigSection::Hotkeys => self.hotkeys_body_ui(ui),
								GlobalConfigSection::Modules => self.global_modules_ui(ui),
								GlobalConfigSection::Colors => self.global_colors_ui(ui),
								GlobalConfigSection::MatchReplace => self.global_match_replace_ui(ui),
								GlobalConfigSection::Alerts => self.global_alerts_ui(ui),
								GlobalConfigSection::Spider => self.global_spider_ui(ui),
								GlobalConfigSection::SaveLoad => self.config_panel_ui(ui),
							}
						});
					});
				});
			});
		if self.hotkey_capture.is_none() && dialog_keys(ctx).1 { open = false; }  // Esc closes
		self.global_config_open = open;
		if !open { self.hotkey_capture = None; }
	}

	/// A prominent section title for the Global Configuration panels, so each section stands out from
	/// its body text.
	fn config_heading(ui: &mut egui::Ui, text: &str) {
		ui.add_space(2.0);
		ui.label(egui::RichText::new(text).heading().strong().color(ACCENT_BLUE));
		ui.add_space(3.0);
		ui.separator();
		ui.add_space(6.0);
	}

	fn global_proxy_ui(&mut self, ui: &mut egui::Ui) {
		ui.add_space(10.0);
		ui.label("Server");
		ui.add(egui::TextEdit::singleline(&mut self.server_input).desired_width(260.0));
		ui.add_space(10.0);
		ui.label("Port");
		ui.add(egui::TextEdit::singleline(&mut self.port_input).desired_width(120.0));
		ui.add_space(10.0);
		ui.label(format!("Currently listening on {}", self.listen_addr));
		if let Some(error) = &self.configuration_error {
			ui.add_space(4.0);
			ui.colored_label(ui.visuals().error_fg_color, error);
		}
		if self.configuration_pending {
			ui.add_space(4.0);
			ui.label("Applying configuration…");
		}
		ui.add_space(10.0);
		if ui.add_enabled(!self.configuration_pending, egui::Button::new("Apply & restart listener")).clicked() {
			self.apply_server_port_configuration();
		}
		ui.add_space(10.0);
		if ui.button("Download CA certificate").clicked() { self.certificate_message = Some(export_ca_certificate()); }
		match &self.certificate_message {
			Some(Ok(path)) => { ui.add_space(4.0); ui.label(format!("Saved to {path}")); }
			Some(Err(error)) => { ui.add_space(4.0); ui.colored_label(ui.visuals().error_fg_color, error); }
			None => {}
		}
	}

	/// Launches an installed Chromium-family browser configured to use this proxy — the equivalent of
	/// Burp's embedded browser. It uses an isolated, persistent profile under the app data directory
	/// and ignores certificate errors so HTTPS interception works without importing the CA.
	fn launch_proxied_browser(&mut self) {
		let Some(binary) = find_browser_binary(&self.settings.browser_path) else {
			self.browser_message = Some(Err("No Chrome/Chromium/Edge/Brave found. Set a browser path in General settings.".to_owned()));
			return;
		};
		let port = self.port_input.trim();
		if port.is_empty() || port.parse::<u16>().is_err() {
			self.browser_message = Some(Err("Set a valid proxy port first.".to_owned()));
			return;
		}
		// The browser connects to the loopback address even when the proxy listens on 0.0.0.0.
		let host = match self.server_input.trim() { "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1", other => other };
		let proxy = format!("http://{host}:{port}");
		let profile = directories::ProjectDirs::from("com", "RustSuite", "RustSuite")
			.map(|dirs| dirs.data_local_dir().join("browser-profile"));
		if let Some(dir) = &profile { let _ = std::fs::create_dir_all(dir); }

		let mut command = std::process::Command::new(&binary);
		command
			.arg(format!("--proxy-server={proxy}"))
			// Send loopback targets through the proxy too (Chromium bypasses localhost by default).
			.arg("--proxy-bypass-list=<-loopback>")
			// Trust the MITM'd TLS so pages load without manual CA import. `--test-type` hides the
			// "unsupported flag" warning bar that would otherwise appear.
			.arg("--ignore-certificate-errors")
			.arg("--test-type")
			.arg("--no-first-run")
			.arg("--no-default-browser-check")
			.stdout(std::process::Stdio::null())
			.stderr(std::process::Stdio::null());
		if let Some(dir) = &profile { command.arg(format!("--user-data-dir={}", dir.display())); }
		command.arg("about:blank");
		self.browser_message = Some(match command.spawn() {
			Ok(_) => Ok(format!("Opened {} through {proxy}", binary.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_else(|| binary.display().to_string()))),
			Err(error) => Err(format!("Could not launch the browser: {error}")),
		});
		// Surface the outcome in the toolbar status line.
		self.status = match &self.browser_message {
			Some(Ok(text)) => text.clone(),
			Some(Err(error)) => error.clone(),
			None => self.status.clone(),
		};
	}

	fn global_modules_ui(&mut self, ui: &mut egui::Ui) {
		ui.label("Turn RustSuite's optional tools on or off. Each one is a tab across the top of the window.");
		ui.weak("Changes apply immediately and are saved with the project.");
		ui.add_space(12.0);

		ui.label(egui::RichText::new("Always on (core tools)").strong());
		ui.add_space(4.0);
		for tab in [AppTab::History, AppTab::Scope, AppTab::Intercept] {
			ui.label(format!("•  {}", tab.module_name()));
		}
		ui.add_space(12.0);

		ui.label(egui::RichText::new("Optional tools").strong());
		ui.add_space(6.0);
		let blurb = |tab: AppTab| match tab {
			AppTab::Repeater => "Resend and tweak individual requests by hand.",
			AppTab::Fuzzer => "Automated payload-based request fuzzing.",
			AppTab::Hooker => "Out-of-band interaction capture (webhook.site).",
			AppTab::WebSockets => "Inspect and replay WebSocket traffic.",
			AppTab::Codec => "Encode / decode and transform data (base64, hashes, ciphers…).",
			AppTab::Issues => "Track and report your findings.",
			AppTab::Miner => "Passive recon: resources, technologies and CVEs from in-scope responses.",
			AppTab::Plugins => "Run external Rust / Go / Python extensions.",
			_ => "",
		};
		let mut changed = false;
		for tab in AppTab::OPTIONAL {
			let mut on = self.enabled_modules.contains(&tab);
			if ui.checkbox(&mut on, egui::RichText::new(tab.module_name()).strong()).changed() {
				if on {
					if !self.enabled_modules.contains(&tab) { self.enabled_modules.push(tab); }
				} else {
					self.enabled_modules.retain(|existing| *existing != tab);
				}
				changed = true;
			}
			ui.weak(blurb(tab));
			ui.add_space(8.0);
		}
		ui.separator();
		if ui.button("Enable all optional tools").clicked() { self.enabled_modules = AppTab::OPTIONAL.to_vec(); changed = true; }
		ui.add_space(4.0);
		if ui.button("Disable all optional tools").clicked() { self.enabled_modules.clear(); changed = true; }
		if changed && !self.module_enabled(self.active_tab) { self.active_tab = AppTab::History; }
	}

	fn global_colors_ui(&mut self, ui: &mut egui::Ui) {
		ui.label("Row highlighting in History and Scope, and the message syntax palette used in Details, Repeater, Intercept and WebSockets.");
		ui.add_space(10.0);
		ui.label(format!("Highlighting rules: {}", self.colors.rules.len()));
		ui.add_space(2.0);
		ui.label(format!("Syntax coloring: {}", if self.colors.syntax.enabled { "on" } else { "off" }));
		ui.add_space(10.0);
		if ui.button("Open Colors editor…").clicked() {
			self.colors_dialog = Some(ColorsDraft { settings: self.colors.clone(), tab: ColorsTab::Highlighting, error: None });
		}
	}

	fn global_match_replace_ui(&mut self, ui: &mut egui::Ui) {
		ui.label("Rules that rewrite proxied requests and responses on the fly.");
		ui.add_space(10.0);
		let count = self.match_replace.read().map(|rules| rules.len()).unwrap_or(0);
		ui.label(format!("Defined rules: {count}"));
		ui.add_space(10.0);
		if ui.button("Open Match & Replace editor…").clicked() { self.match_replace_open = true; }
	}

	fn global_alerts_ui(&mut self, ui: &mut egui::Ui) {
		ui.label("Passive alerts raised for things seen just outside your scope. They never send requests.");
		ui.add_space(10.0);
		ui.checkbox(&mut self.alert_settings.new_subdomains, "New subdomains of in-scope domains");
		ui.add_space(6.0);
		ui.checkbox(&mut self.alert_settings.cloud_storage, "Cloud storage buckets (S3, GCS, Azure…)");
		ui.add_space(6.0);
		ui.checkbox(&mut self.alert_settings.related_domains, "Related domains");
	}

	fn global_spider_ui(&mut self, ui: &mut egui::Ui) {
		ui.label("The spider reads every response that goes through the proxy and extracts links (href, src, action, CSS url(), absolute URLs and paths inside JavaScript). It never sends requests on its own.");
		ui.add_space(10.0);
		let previous = self.spider.clone();
		ui.checkbox(&mut self.spider.show_discovered, "Show discovered resources in Scope");
		ui.add_space(6.0);
		ui.checkbox(&mut self.spider.include_external, "Include links to domains not seen in traffic");
		ui.add_space(12.0);
		let pending = self.discovered.keys().filter(|url| !self.requested_urls.contains(*url)).count();
		let visible = self.visible_discovered().len();
		egui::Grid::new("global_spider_stats").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
			ui.label("Discovered URLs"); ui.strong(self.discovered.len().to_string()); ui.end_row();
			ui.label("Not requested yet"); ui.strong(pending.to_string()); ui.end_row();
			ui.label("Shown in Scope"); ui.strong(visible.to_string()); ui.end_row();
		});
		ui.add_space(12.0);
		let mut rescan = false;
		let mut clear = false;
		if ui.button("Rescan all traffic").clicked() { rescan = true; }
		ui.add_space(4.0);
		if ui.button("Clear discovered").clicked() { clear = true; }
		if rescan {
			self.discovered.clear();
			self.requested_urls.clear();
			self.spider_hosts.clear();
			self.spider_processed = 0;
		}
		if clear { self.discovered.clear(); }
		if clear || rescan || self.spider != previous { self.spider_generation += 1; }
	}

	fn create_repeater_tab(&mut self, traffic_index: usize) {
		let Some(entry) = self.traffic.get(traffic_index) else { return; };
		if entry.kind != "Request" { return; }
		let (_, domain, _, _) = Self::request_columns(entry);
		let (scheme, request) = (entry.scheme.unwrap_or("http").to_owned(), entry.detail.clone());
		self.push_repeater_tab(domain, scheme, request);
	}

	fn push_repeater_tab(&mut self, title: String, scheme: String, request: String) {
		let id = self.next_repeater_id;
		self.next_repeater_id += 1;
		self.repeater_tabs.push(RepeaterTab {
			id,
			title,
			scheme,
			request,
			response: String::new(),
			attempts: Vec::new(),
			loading: false,
			viewing: None,
			graphql_schema: None,
			graphql_schema_key: 0,
			graphql_view: false,
			graphql_query: String::new(),
			graphql_nav: Vec::new(),
		});
		self.selected_repeater = Some(id);
		self.active_tab = AppTab::Repeater;
	}

	fn send_selected_repeater_request(&mut self) {
		let Some(id) = self.selected_repeater else { return; };
		let Some(tab) = self.repeater_tabs.iter_mut().find(|tab| tab.id == id) else { return; };
		start_repeater_request(tab, &self.repeater_tx);
	}

	fn push_fuzzer_tab(&mut self, title: String, scheme: String, template: String) {
		let id = self.next_fuzzer_id;
		self.next_fuzzer_id += 1;
		self.fuzzer_tabs.push(FuzzerTab {
			id,
			title,
			scheme,
			template,
			attack: FuzzerAttack::default(),
			payload_sets: vec![FuzzerPayloadSet::default()],
			url_encode: false,
			prefix: String::new(),
			suffix: String::new(),
			grep: String::new(),
			grep_regex: false,
			hidden_columns: Vec::new(),
			results: Vec::new(),
			running: false,
			total: 0,
			selected_result: None,
			cancel: Arc::new(AtomicBool::new(false)),
			error: None,
			last_cursor: None,
			sort: None,
		});
		self.selected_fuzzer = Some(id);
		self.active_tab = AppTab::Fuzzer;
	}

	fn create_fuzzer_tab(&mut self, traffic_index: usize) {
		let Some(entry) = self.traffic.get(traffic_index) else { return; };
		if entry.kind != "Request" { return; }
		let (_, domain, _, _) = Self::request_columns(entry);
		let scheme = entry.scheme.unwrap_or("http").to_owned();
		self.push_fuzzer_tab(domain, scheme, entry.detail.clone());
	}

	/// Plans a Fuzzer run: either the concrete list of per-request jobs, or a recursive-grep
	/// feedback descriptor the worker drives live. Returns an error string (shown in the tab)
	/// when the configuration can't produce a valid run — no positions, an empty or unreadable
	/// payload set, or an attack so large it would be unsafe to launch unintentionally.
	/// Live count of how many requests the current configuration would send. `Ok(None)` means a
	/// runtime-file set makes it unknowable until launch. Mirrors `fuzzer_build_plan`'s combining
	/// rules per attack type, but counts only (no request strings built).
	fn fuzzer_estimate(tab: &FuzzerTab) -> Result<Option<usize>, String> {
		let positions = fuzzer_positions(&tab.template);
		if positions.is_empty() { return Ok(Some(0)); }
		let set_at = |index: usize| tab.payload_sets.get(index).cloned().unwrap_or_default();
		if (0..tab.payload_sets.len().max(1)).any(|index| set_at(index).kind == FuzzerPayloadKind::RecursiveGrep) {
			return Ok(Some(set_at(0).max_count.max(1)));
		}
		match tab.attack {
			FuzzerAttack::Sniper => {
				let set = set_at(0);
				let mut total = 0usize;
				for seed in &positions {
					match fuzzer_count_set(&set, seed)? {
						Some(count) => total += count,
						None => return Ok(None),
					}
				}
				Ok(Some(total))
			}
			FuzzerAttack::BatteringRam => fuzzer_count_set(&set_at(0), positions.first().map(String::as_str).unwrap_or("")),
			FuzzerAttack::Pitchfork => {
				let mut rounds: Option<usize> = None;
				for (index, seed) in positions.iter().enumerate() {
					match fuzzer_count_set(&set_at(index), seed)? {
						Some(count) => rounds = Some(rounds.map_or(count, |current| current.min(count))),
						None => return Ok(None),
					}
				}
				Ok(Some(rounds.unwrap_or(0)))
			}
			FuzzerAttack::ClusterBomb => {
				let mut product = 1usize;
				for (index, seed) in positions.iter().enumerate() {
					match fuzzer_count_set(&set_at(index), seed)? {
						Some(count) => product = product.saturating_mul(count),
						None => return Ok(None),
					}
				}
				Ok(Some(product))
			}
		}
	}

	/// Whether a result's response counts as a grep hit, honoring the tab's regex toggle. An
	/// invalid regex simply never matches (the field shows no hits) rather than erroring.
	fn fuzzer_grep_hit(tab: &FuzzerTab, response: &str) -> bool {
		if tab.grep.is_empty() { return false; }
		if tab.grep_regex {
			regex::Regex::new(&tab.grep).map(|re| re.is_match(response)).unwrap_or(false)
		} else {
			response.contains(&tab.grep)
		}
	}

	fn fuzzer_build_plan(tab: &FuzzerTab) -> Result<FuzzerPlan, String> {
		const MAX_JOBS: usize = 100_000;
		let positions = fuzzer_positions(&tab.template);
		let position_count = positions.len();
		if position_count == 0 {
			return Err("Mark at least one payload position with § (select text and click \"Add §\").".to_owned());
		}
		let process = |raw: &str| -> String {
			let combined = format!("{}{}{}", tab.prefix, raw, tab.suffix);
			if tab.url_encode { fuzz_url_encode(&combined) } else { combined }
		};
		let set_at = |index: usize| -> FuzzerPayloadSet {
			tab.payload_sets.get(index).cloned().unwrap_or_default()
		};
		if (0..tab.payload_sets.len().max(1)).any(|index| set_at(index).kind == FuzzerPayloadKind::RecursiveGrep) {
			if tab.attack != FuzzerAttack::Sniper || position_count != 1 {
				return Err("Recursive grep is only supported as the single payload set of a Sniper attack on one position.".to_owned());
			}
			let set = set_at(0);
			if set.grep_regex.trim().is_empty() { return Err("Recursive grep needs an extraction regex.".to_owned()); }
			regex::Regex::new(&set.grep_regex).map_err(|error| format!("Invalid grep regex: {error}"))?;
			return Ok(FuzzerPlan::Recursive(FuzzerRecursive {
				template: tab.template.clone(),
				position: 0,
				regex: set.grep_regex.clone(),
				max_count: set.max_count.max(1),
				seed: set.list.lines().next().unwrap_or("").to_owned(),
				url_encode: tab.url_encode,
				prefix: tab.prefix.clone(),
				suffix: tab.suffix.clone(),
			}));
		}
		let mut jobs: Vec<FuzzerJob> = Vec::new();
		match tab.attack {
			FuzzerAttack::Sniper => {
				let set = set_at(0);
				for position in 0..position_count {
					let payloads = fuzzer_generate(&set, &positions[position])?;
					if payloads.is_empty() { return Err("The payload list is empty.".to_owned()); }
					for payload in &payloads {
						let request = fuzzer_build(&tab.template, |index, original| {
							if index == position { process(payload) } else { original.to_owned() }
						});
						jobs.push(FuzzerJob { index: jobs.len(), payloads: vec![format!("@{}: {payload}", position + 1)], request });
						if jobs.len() > MAX_JOBS { return Err(format!("That would send over {MAX_JOBS} requests; narrow the payloads or positions.")); }
					}
				}
			}
			FuzzerAttack::BatteringRam => {
				let set = set_at(0);
				let payloads = fuzzer_generate(&set, positions.first().map(String::as_str).unwrap_or(""))?;
				if payloads.is_empty() { return Err("The payload list is empty.".to_owned()); }
				for payload in &payloads {
					let request = fuzzer_build(&tab.template, |_, _| process(payload));
					jobs.push(FuzzerJob { index: jobs.len(), payloads: vec![payload.clone()], request });
				}
			}
			FuzzerAttack::Pitchfork => {
				let sets: Vec<Vec<String>> = (0..position_count)
					.map(|position| fuzzer_generate(&set_at(position), &positions[position]))
					.collect::<Result<_, _>>()?;
				let rounds = sets.iter().map(Vec::len).min().unwrap_or(0);
				if rounds == 0 { return Err("Each position needs at least one payload for Pitchfork.".to_owned()); }
				if rounds > MAX_JOBS { return Err(format!("That would send {rounds} requests (limit {MAX_JOBS}).")); }
				for round in 0..rounds {
					let chosen: Vec<String> = sets.iter().map(|set| set[round].clone()).collect();
					let request = fuzzer_build(&tab.template, |index, _| process(&chosen[index]));
					jobs.push(FuzzerJob { index: jobs.len(), payloads: chosen, request });
				}
			}
			FuzzerAttack::ClusterBomb => {
				let sets: Vec<Vec<String>> = (0..position_count)
					.map(|position| fuzzer_generate(&set_at(position), &positions[position]))
					.collect::<Result<_, _>>()?;
				if sets.iter().any(Vec::is_empty) {
					return Err("Every position needs at least one payload for Cluster bomb.".to_owned());
				}
				let total: usize = sets.iter().try_fold(1usize, |acc, set| acc.checked_mul(set.len()).filter(|value| *value <= MAX_JOBS))
					.ok_or_else(|| format!("That combination exceeds the {MAX_JOBS}-request limit."))?;
				let mut odometer = vec![0usize; position_count];
				for _ in 0..total {
					let chosen: Vec<String> = (0..position_count).map(|position| sets[position][odometer[position]].clone()).collect();
					let request = fuzzer_build(&tab.template, |index, _| process(&chosen[index]));
					jobs.push(FuzzerJob { index: jobs.len(), payloads: chosen, request });
					for position in (0..position_count).rev() {
						odometer[position] += 1;
						if odometer[position] < sets[position].len() { break; }
						odometer[position] = 0;
					}
				}
			}
		}
		Ok(FuzzerPlan::Jobs(jobs))
	}

	fn start_fuzzer_attack(&mut self, id: u64) {
		let Some(tab) = self.fuzzer_tabs.iter_mut().find(|tab| tab.id == id) else { return; };
		if tab.running { return; }
		let plan = match Self::fuzzer_build_plan(tab) {
			Ok(plan) => plan,
			Err(error) => { tab.error = Some(error); return; }
		};
		tab.error = None;
		tab.results.clear();
		tab.selected_result = None;
		tab.running = true;
		tab.cancel = Arc::new(AtomicBool::new(false));
		let (jobs, recursive, total) = match plan {
			FuzzerPlan::Jobs(jobs) => { let total = jobs.len(); (jobs, None, total) }
			FuzzerPlan::Recursive(recursive) => { let total = recursive.max_count; (Vec::new(), Some(recursive), total) }
		};
		tab.total = total;
		let command = FuzzerCommand { tab_id: id, scheme: tab.scheme.clone(), jobs, cancel: tab.cancel.clone(), recursive };
		if self.fuzzer_tx.send(command).is_err() {
			tab.running = false;
			tab.error = Some("The worker is unavailable.".to_owned());
		}
	}

	fn refresh_visible_history(&mut self) {
		let key = (self.traffic.len(), self.filter_generation);
		if self.visible_history_key == Some(key) { return; }
		self.visible_history = (0..self.traffic.len()).filter(|&index| self.entry_passes_filter(&self.history_filter, index)).collect();
		self.visible_history_key = Some(key);
	}

	fn refresh_scope_visible(&mut self) {
		let key = (self.traffic.len(), self.filter_generation);
		if self.scope_visible_key == Some(key) { return; }
		self.scope_visible = (0..self.traffic.len()).map(|index| self.entry_passes_filter(&self.scope_filter, index)).collect();
		self.scope_visible_key = Some(key);
	}

	fn entry_passes_filter(&self, active: &ActiveFilter, index: usize) -> bool {
		let filter = &active.filter;
		let item = &self.traffic[index];
		if item.kind == "Response" { return false; }
		if filter.show_only_in_scope && !self.scope.contains(item) { return false; }
		let request_filters = filter.status.is_active() || !filter.mime.hidden.is_empty() || filter.extension.is_active() || filter.only_with_parameters || filter.hide_without_response;
		if request_filters && item.kind != "Request" { return false; }
		let response = Self::response_index(&self.traffic, index).map(|response| &self.traffic[response]);
		if filter.hide_without_response && response.is_none() { return false; }
		if filter.only_with_parameters && !request_parameters(item).iter().any(|(_, location, _)| *location != "cookie") { return false; }
		if filter.status.is_active() {
			let status = response.and_then(|response| response.summary.split_whitespace().nth(1)?.parse().ok());
			if !filter.status.matches(status) { return false; }
		}
		if !filter.mime.hidden.is_empty() {
			let category = response.and_then(|response| http_header_value(&response.detail, "content-type")).map(MimeCategory::from_content_type);
			if category.is_some_and(|category| filter.mime.hidden.contains(&category)) { return false; }
		}
		if filter.extension.is_active() {
			let (_, _, _, endpoint) = Self::request_columns(item);
			if !filter.extension.matches(&endpoint) { return false; }
		}
		if filter.search.term.is_empty() { return true; }
		let mut text = item.detail.clone();
		if let Some(response) = response {
			text.push('\n');
			text.push_str(&response.detail);
		}
		filter.search.matches(active.search_regex.as_ref(), &text)
	}

	fn row_color(&self, index: usize) -> Option<[u8; 3]> {
		self.request_colors.get(index).copied().flatten()
	}

	fn refresh_request_colors(&mut self) {
		let key = (self.color_generation, self.filter_generation);
		let start = if self.request_colors_key == Some(key) { self.request_colors.len() } else { 0 };
		if start == self.traffic.len() && self.request_colors_key == Some(key) { return; }
		for index in start..self.traffic.len() {
			let request = &self.traffic[index];
			if request.kind != "Request" { continue; }
			let (_, host, _, _) = Self::request_columns(request);
			if host != "—" && !self.colors.domain_colors.contains_key(&host) {
				let color = random_color(self.color_seed, self.colors.domain_colors.len());
				self.colors.domain_colors.insert(host, color);
			}
		}
		self.request_colors.truncate(start);
		for index in start..self.traffic.len() {
			let color = self.compute_request_color(index);
			self.request_colors.push(color);
			if self.traffic[index].kind == "Response" {
				if let Some(request) = (0..index).rev().find(|&candidate| Self::response_index(&self.traffic, candidate) == Some(index)) {
					self.request_colors[request] = self.compute_request_color(request);
				}
			}
		}
		self.request_colors_key = Some(key);
	}

	fn compute_request_color(&self, index: usize) -> Option<[u8; 3]> {
		// A manual highlight (right-click → Assign color) always wins, even when rule-based
		// coloring is turned off entirely.
		if let Some(color) = self.manual_colors.get(&index) { return Some(*color); }
		let request = self.traffic.get(index).filter(|request| request.kind == "Request")?;
		let (method, host, port, endpoint) = Self::request_columns(request);
		let url = format!("{}{endpoint}", site_name(request.scheme.unwrap_or("http"), &host, port));
		let response = Self::response_index(&self.traffic, index).map(|response| &self.traffic[response]);
		let subject = RuleSubject {
			host: &host,
			url: &url,
			method: &method,
			path: &endpoint,
			request: &request.detail,
			response: response.map(|response| response.detail.as_str()),
			status: response.and_then(|response| response.summary.split_whitespace().nth(1)?.parse().ok()),
			mime: response.and_then(|response| http_header_value(&response.detail, "content-type")).map(MimeCategory::from_content_type),
			in_scope: self.scope.contains(request),
			has_parameters: !request_parameters(request).is_empty(),
		};
		rule_color(&self.colors, &self.color_regexes, &subject)
	}

	fn highlighted_label(&self, ui: &mut egui::Ui, selected: bool, text: impl Into<egui::WidgetText>, index: Option<usize>) -> egui::Response {
		let background = ui.painter().add(egui::Shape::Noop);
		let response = ui.selectable_label(selected, text);
		if let Some(color) = index.and_then(|index| self.row_color(index)) {
			ui.painter().set(background, egui::Shape::rect_filled(response.rect.expand(1.0), 3.0, highlight_fill(color, 60)));
		}
		response
	}

	fn scope_rule_for(&self, index: usize) -> Option<String> {
		let request = self.traffic.get(index).filter(|request| request.kind == "Request")?;
		let (_, domain, port, endpoint) = Self::request_columns(request);
		if domain == "—" { return None; }
		let path = endpoint.split(['?', '#']).next().unwrap_or("/");
		Some(format!("{}{}", site_name(request.scheme.unwrap_or("http"), &domain, port), if path.is_empty() { "/" } else { path }))
	}

	fn add_scope_rule(&mut self, index: usize, exclude: bool) {
		let Some(rule) = self.scope_rule_for(index) else { return; };
		let rules = if exclude { &mut self.scope.exclude } else { &mut self.scope.include };
		if !rules.contains(&rule) { rules.push(rule.clone()); }
		self.filter_generation += 1;
		self.status = if exclude { format!("Excluded {rule} from scope") } else { format!("Added {rule} to scope") };
	}

	fn apply_request_action(&mut self, action: RequestAction) {
		match action {
			RequestAction::SendToRepeater(index) => self.create_repeater_tab(index),
			RequestAction::AddToScope(index) => self.add_scope_rule(index, false),
			RequestAction::ExcludeFromScope(index) => self.add_scope_rule(index, true),
			RequestAction::SendUrlToRepeater(url) => self.create_repeater_tab_for_url(&url),
			RequestAction::AddUrlToScope(url) => self.add_url_scope_rule(&url, false),
			RequestAction::ExcludeUrlFromScope(url) => self.add_url_scope_rule(&url, true),
			RequestAction::AddHostToScope(host) => self.add_host_scope_rule(&host, false),
			RequestAction::ExcludeHostFromScope(host) => self.add_host_scope_rule(&host, true),
			RequestAction::Select(index) => self.selected = Some(index),
			RequestAction::Decode(text) => {
				self.uncoder_input = text;
				self.uncoder_open = true;
			}
			RequestAction::SendToCodec(text) => {
				self.codec_input = text;
				self.codec_input_format = DataFormat::Utf8;
				self.active_tab = AppTab::Codec;
			}
			RequestAction::AddMatchReplace { match_str, target } => {
				if let Ok(mut rules) = self.match_replace.write() {
					rules.push(MatchReplaceRule { enabled: true, target, match_str, ..Default::default() });
				}
				self.match_replace_open = true;
			}
			RequestAction::SendWsSessionToRepeater(id) => self.send_ws_session_to_repeater(id),
			RequestAction::SendWsFrameToRepeater { session_id, msg_index } => self.send_ws_frame_to_repeater(session_id, msg_index),
			RequestAction::SendWsSessionToWsRepeater(id) => self.send_ws_session_to_ws_repeater(id),
			RequestAction::SendWsFrameToWsRepeater { session_id, msg_index } => {
				let Some(session) = self.websocket_sessions.iter().find(|s| s.id == session_id) else { return; };
				let Some(msg) = session.messages.get(msg_index) else { return; };
				let url = session.url.clone();
				let host = url.trim_start_matches("wss://").trim_start_matches("ws://")
					.split('/').next().unwrap_or("ws").to_owned();
				let frame = WsRepeaterFrame { text: msg.text.clone(), binary: msg.binary, direction: WsDirection::ToServer };
				self.push_ws_repeater_tab(format!("{host} [frame]"), url, vec![frame]);
				self.active_tab = AppTab::Repeater;
			}
			RequestAction::SendWsChainToWsRepeater(host) => {
				self.send_ws_chain_to_ws_repeater(&host.clone());
				self.active_tab = AppTab::Repeater;
			}
			RequestAction::AddNote(index) => {
				if let Some(entry) = self.traffic.get(index) {
					self.note_dialog = Some(NoteDraft { index, text: entry.note.clone() });
				}
			}
			RequestAction::RegisterIssue(index) => {
				self.register_issue_for_request(index);
			}
			RequestAction::AssignColor { index, color } => {
				match color {
					Some(color) => { self.manual_colors.insert(index, color); }
					None => { self.manual_colors.remove(&index); }
				}
				// Invalidate the color cache so History and Scope repaint with the new highlight.
				self.color_generation += 1;
			}
			RequestAction::SendToFuzzer(index) => self.create_fuzzer_tab(index),
			RequestAction::SendToPlugin { plugin_id, action, index } => {
				if let Some(exchange) = self.plugin_exchange_for_request(index) {
					self.plugin_manager.send_action(plugin_id, &action, exchange);
					self.status = format!("Sent request to plugin action \"{action}\"");
				}
			}
		}
	}

	fn add_url_scope_rule(&mut self, url: &str, exclude: bool) {
		let Some((scheme, host, port, path)) = parse_absolute_url(url) else { return; };
		let rule = format!("{}{}", site_name(&scheme, &host, port), path.split('?').next().unwrap_or("/"));
		let rules = if exclude { &mut self.scope.exclude } else { &mut self.scope.include };
		if !rules.contains(&rule) { rules.push(rule.clone()); }
		self.filter_generation += 1;
		self.status = if exclude { format!("Excluded {rule} from scope") } else { format!("Added {rule} to scope") };
	}

	/// Adds a scheme-less, path-less host rule (matches any scheme/port/path for that host). Used by
	/// the scope tree and graph where a node is just a host or domain, not a full request.
	fn add_host_scope_rule(&mut self, host: &str, exclude: bool) {
		let rule = host.trim().trim_end_matches('/').to_owned();
		if rule.is_empty() { return; }
		let rules = if exclude { &mut self.scope.exclude } else { &mut self.scope.include };
		if !rules.contains(&rule) { rules.push(rule.clone()); }
		self.filter_generation += 1;
		self.status = if exclude { format!("Excluded {rule} from scope") } else { format!("Added {rule} to scope") };
	}

	fn send_hooker_to_repeater(&mut self, interaction: &HookerInteraction) {
		let (scheme, title, request) = hooker_interaction_to_repeater(interaction);
		self.push_repeater_tab(title, scheme, request);
	}

	fn send_hooker_chain_to_repeater(&mut self, source: &str) {
		let chain: Vec<HookerInteraction> = self.hooker_interactions.iter()
			.filter(|i| i.source == source)
			.cloned()
			.collect();
		for interaction in chain {
			let (scheme, title, request) = hooker_interaction_to_repeater(&interaction);
			self.push_repeater_tab(title, scheme, request);
		}
	}

	fn send_ws_session_to_repeater(&mut self, session_id: u64) {
		let Some(session) = self.websocket_sessions.iter().find(|s| s.id == session_id) else { return; };
		let url = session.url.clone();
		let request = session.request.clone();
		let scheme = if url.starts_with("wss://") { "https" } else { "http" }.to_owned();
		let host = url.trim_start_matches("wss://").trim_start_matches("ws://")
			.split('/').next().unwrap_or("ws").to_owned();
		self.push_repeater_tab(host, scheme, request);
	}

	fn send_ws_frame_to_repeater(&mut self, session_id: u64, msg_index: usize) {
		let Some(session) = self.websocket_sessions.iter().find(|s| s.id == session_id) else { return; };
		let Some(msg) = session.messages.get(msg_index) else { return; };
		let url = session.url.clone();
		let scheme = if url.starts_with("wss://") { "https" } else { "http" }.to_owned();
		let host = url.trim_start_matches("wss://").trim_start_matches("ws://")
			.split('/').next().unwrap_or("ws").to_owned();
		let dir = msg.direction.label().to_owned();
		let body = msg.text.clone();
		let len = body.len();
		let request = format!(
			"POST /ws-frame HTTP/1.1\r\nHost: {host}\r\nX-WS-Direction: {dir}\r\nContent-Type: text/plain\r\nContent-Length: {len}\r\n\r\n{body}"
		);
		let title = format!("{host} [WS frame]");
		self.push_repeater_tab(title, scheme, request);
	}

	fn new_issue(&mut self, request: Option<usize>) -> u64 {
		let id = self.next_issue_id;
		self.next_issue_id += 1;
		let name = request.and_then(|index| self.traffic.get(index)).map_or_else(|| "New issue".to_owned(), |entry| {
			let (verb, domain, _, endpoint) = Self::request_columns(entry);
			format!("{verb} {domain}{endpoint}")
		});
		self.issues.push(Issue {
			id,
			name,
			detail: String::new(),
			cwe: String::new(),
			cwe_name: String::new(),
			cvss: String::new(),
			severity: IssueSeverity::default(),
			request,
			time: Some(chrono::Utc::now().timestamp_millis()),
		});
		self.selected_issue = Some(id);
		id
	}

	fn register_issue_for_request(&mut self, index: usize) {
		if index >= self.traffic.len() { return; }
		self.new_issue(Some(index));
		self.active_tab = AppTab::Issues;
	}

	fn push_ws_repeater_tab(&mut self, title: String, url: String, frames: Vec<WsRepeaterFrame>) {
		let id = self.next_ws_repeater_id;
		self.next_ws_repeater_id += 1;
		self.ws_repeater_tabs.push(WsRepeaterTab {
			id, title, url, extra_headers: String::new(), frames,
			received: Vec::new(), loading: false, error: None,
		});
		self.selected_ws_repeater = Some(id);
	}

	fn send_ws_session_to_ws_repeater(&mut self, session_id: u64) {
		let Some(session) = self.websocket_sessions.iter().find(|s| s.id == session_id) else { return; };
		let url = session.url.clone();
		let host = url.trim_start_matches("wss://").trim_start_matches("ws://")
			.split('/').next().unwrap_or("ws").to_owned();
		let frames: Vec<WsRepeaterFrame> = session.messages.iter()
			.filter(|m| m.direction == WsDirection::ToServer)
			.map(|m| WsRepeaterFrame { text: m.text.clone(), binary: m.binary, direction: WsDirection::ToServer })
			.collect();
		self.push_ws_repeater_tab(host, url, frames);
		self.active_tab = AppTab::Repeater;
	}

	fn send_ws_chain_to_ws_repeater(&mut self, host: &str) {
		let mut first_url: Option<String> = None;
		let mut timed_frames: Vec<(i64, WsRepeaterFrame)> = Vec::new();
		for session in self.websocket_sessions.iter()
			.filter(|s| s.url.trim_start_matches("wss://").trim_start_matches("ws://").split('/').next().unwrap_or("") == host)
		{
			if first_url.is_none() { first_url = Some(session.url.clone()); }
			for message in session.messages.iter().filter(|m| m.direction == WsDirection::ToServer) {
				timed_frames.push((message.time, WsRepeaterFrame { text: message.text.clone(), binary: message.binary, direction: WsDirection::ToServer }));
			}
		}
		let Some(url) = first_url else { return; };
		timed_frames.sort_by_key(|(time, _)| *time);
		let frames: Vec<WsRepeaterFrame> = timed_frames.into_iter().map(|(_, frame)| frame).collect();
		self.push_ws_repeater_tab(format!("{host} [chain]"), url, frames);
		self.active_tab = AppTab::Repeater;
	}

	fn create_repeater_tab_for_url(&mut self, url: &str) {
		let Some((scheme, host, port, path)) = parse_absolute_url(url) else { return; };
		let default_port = if scheme == "https" { 443 } else { 80 };
		let host_header = if port == default_port { host.clone() } else { format_server_port(&host, port) };
		let request = format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: RustSuite\r\nAccept: */*\r\nConnection: close\r\n\r\n");
		self.push_repeater_tab(host, scheme, request);
	}

	/// Rebuilds the response→request pairing map only when the traffic length changed, caching it
	/// so the spider and the miner share a single O(n) pass instead of each rebuilding it per frame
	/// (which, during a chunked mine over static traffic, would be O(n) every frame).
	fn ensure_response_pairs(&mut self) {
		if self.response_pairs_key != self.traffic.len() {
			self.response_pairs = Self::request_for_response_map(&self.traffic);
			self.response_pairs_key = self.traffic.len();
		}
	}

	fn refresh_spider(&mut self) {
		if self.spider_processed > self.traffic.len() { self.spider_processed = 0; }
		let start = self.spider_processed;
		if start == self.traffic.len() { return; }
		self.ensure_response_pairs();
		for index in start..self.traffic.len() {
			let entry = &self.traffic[index];
			if entry.kind == "Request" {
				let (_, host, port, endpoint) = Self::request_columns(entry);
				if host != "—" {
					self.requested_urls.insert(canonical_url(entry.scheme.unwrap_or("http"), &host, port, &normalize_url_path(&endpoint)));
					self.spider_hosts.insert(host);
				}
				continue;
			}
			if entry.kind != "Response" { continue; }
			let category = http_header_value(&entry.detail, "content-type").map(MimeCategory::from_content_type);
			if matches!(category, Some(MimeCategory::Images | MimeCategory::Flash | MimeCategory::OtherBinary)) { continue; }
			let Some(request) = self.response_pairs[index] else { continue; };
			let (_, host, port, endpoint) = Self::request_columns(&self.traffic[request]);
			if host == "—" { continue; }
			let scheme = self.traffic[request].scheme.unwrap_or("http");
			let default_port = if scheme == "https" { 443 } else { 80 };
			let authority = if port == default_port { host.clone() } else { format_server_port(&host, port) };
			let body = entry.detail.split_once("\r\n\r\n").or_else(|| entry.detail.split_once("\n\n")).map_or("", |(_, body)| body);
			for (link_scheme, link_host, link_port, link_path) in extract_links(body, scheme, &authority, &endpoint) {
				let url = canonical_url(&link_scheme, &link_host, link_port, &link_path);
				let resource = self.discovered.entry(url.clone()).or_insert_with(|| DiscoveredResource {
					url,
					scheme: link_scheme,
					host: link_host,
					port: link_port,
					path: link_path,
					sources: Vec::new(),
				});
				if !resource.sources.contains(&request) && resource.sources.len() < 20 { resource.sources.push(request); }
			}
		}
		self.spider_processed = self.traffic.len();
		self.spider_generation += 1;
	}

	/// Incrementally mines recon material (secrets, endpoints, hosts, …) from the bodies of
	/// in-scope responses. Mirrors the spider's incremental processing. When the scope changes
	/// (filter generation bumps) everything is recomputed, since scope membership decides what is
	/// mined. With an empty scope nothing is in scope, so nothing is mined — by design.
	/// Returns `true` while more traffic remains to mine, so the caller keeps requesting repaints
	/// until the backlog is drained.
	fn refresh_resources(&mut self) -> bool {
		if self.resources_filter_gen != self.filter_generation {
			self.resources_filter_gen = self.filter_generation;
			self.resources.clear();
			self.resource_index.clear();
			self.technologies.clear();
			self.tech_index.clear();
			self.selected_tech = None;
			self.resources_processed = 0;
		}
		if self.resources_processed > self.traffic.len() {
			self.resources.clear();
			self.resource_index.clear();
			self.technologies.clear();
			self.tech_index.clear();
			self.selected_tech = None;
			self.resources_processed = 0;
		}
		let total = self.traffic.len();
		let start = self.resources_processed;
		if start == total { return false; }
		self.ensure_response_pairs();
		// Mine only a bounded number of in-scope response bodies per frame (configurable in Settings)
		// so a freshly loaded project streams its recon in across frames instead of blocking the
		// first paint. Cheap skips (requests, binary bodies, out-of-scope responses) don't count.
		let mine_budget = self.settings.miner_chunk.max(1);
		let body_cap = self.settings.miner_body_cap;
		let scan_cap = self.settings.miner_scan_cap;
		let max_sources = self.settings.max_sources_per_item;
		let max_resources = self.settings.max_resources;
		let max_tech = self.settings.max_technologies;
		let custom_rules = self.custom_secret_rules.clone();
		let mut mined = 0usize;
		let mut index = start;
		while index < total {
			let cur = index;
			index += 1;
			let entry = &self.traffic[cur];
			if entry.kind != "Response" { continue; }
			let category = http_header_value(&entry.detail, "content-type").map(MimeCategory::from_content_type);
			if matches!(category, Some(MimeCategory::Images | MimeCategory::Flash | MimeCategory::OtherBinary)) { continue; }
			let Some(request) = self.response_pairs[cur] else { continue; };
			let req = &self.traffic[request];
			let (_, host, port, endpoint) = Self::request_columns(req);
			if host == "—" { continue; }
			let scheme = req.scheme.unwrap_or("http");
			let path_only = endpoint.split(['?', '#']).next().unwrap_or("/");
			if !self.scope.contains_url(scheme, &host, port, path_only) { continue; }
			let (head, body) = entry.detail.split_once("\r\n\r\n").or_else(|| entry.detail.split_once("\n\n")).unwrap_or(("", entry.detail.as_str()));
			let body = if body.len() > body_cap { let mut end = body_cap; while end > 0 && !body.is_char_boundary(end) { end -= 1; } &body[..end] } else { body };
			let base_domain = parent_domain(&host);
			for (kind, value, detail) in extract_resources(body, Some(&base_domain), &custom_rules) {
				let key = (kind, value.clone());
				if let Some(&position) = self.resource_index.get(&key) {
					let resource = &mut self.resources[position];
					if !resource.sources.contains(&request) && resource.sources.len() < max_sources { resource.sources.push(request); }
				} else if self.resources.len() < max_resources {
					self.resource_index.insert(key, self.resources.len());
					self.resources.push(Resource { kind, value, detail, sources: vec![request] });
				}
			}
			for (name, version, tech_category, evidence) in detect_technologies(head, body, scan_cap) {
				let key = (name.clone(), version.clone());
				if let Some(&position) = self.tech_index.get(&key) {
					let tech = &mut self.technologies[position];
					if !tech.sources.contains(&request) && tech.sources.len() < max_sources { tech.sources.push(request); }
				} else if self.technologies.len() < max_tech {
					self.tech_index.insert(key, self.technologies.len());
					self.technologies.push(DetectedTech { name, version, category: tech_category, evidence, sources: vec![request] });
				}
			}
			mined += 1;
			if mined >= mine_budget { break; }
		}
		self.resources_processed = index;
		index < total
	}

	fn refresh_scope_alerts(&mut self) {
		if self.alerts_key != Some(self.filter_generation) {
			self.alerts_key = Some(self.filter_generation);
			self.alerts_processed = 0;
			self.alerts_seen_urls.clear();
			let context = AlertContext::new(&self.scope);
			self.alerts.retain(|alert| !scope_rule_host(&alert.rule).is_some_and(|host| context.host_in_scope(&host)) || alert.kind == AlertKind::CloudStorage);
		}
		if self.alerts_processed == self.traffic.len() && self.alerts_seen_urls.len() == self.discovered.len() { return; }
		let context = AlertContext::new(&self.scope);
		if context.include_hosts.is_empty() {
			self.alerts_processed = self.traffic.len();
			return;
		}
		let mut found: Vec<ScopeAlert> = Vec::new();
		let now = chrono::Utc::now().timestamp_millis();
		for index in self.alerts_processed..self.traffic.len() {
			let request = &self.traffic[index];
			if request.kind != "Request" { continue; }
			let (method, host, port, endpoint) = Self::request_columns(request);
			if host == "—" { continue; }
			let scheme = request.scheme.unwrap_or("http");
			let from_scope = ["referer", "origin"].iter().any(|header| {
				http_header_value(&request.detail, header).and_then(parse_absolute_url).is_some_and(|(_, referrer, _, _)| context.host_in_scope(&referrer))
			});
			if let Some((kind, rule, detail)) = context.classify(&self.alert_settings, scheme, &host, &endpoint, from_scope) {
				let url = canonical_url(scheme, &host, port, &endpoint);
				found.push(ScopeAlert { kind, rule, url, detail: format!("{detail} · seen in traffic: {method} {}", endpoint), time: now, request: Some(index) });
			}
		}
		self.alerts_processed = self.traffic.len();
		let mut seen = std::mem::take(&mut self.alerts_seen_urls);
		for resource in self.discovered.values() {
			if !seen.insert(resource.url.clone()) { continue; }
			let source = resource.sources.iter().copied().find(|&source| {
				request_url_parts(&self.traffic, source).is_some_and(|(_, _, host, ..)| context.host_in_scope(&host))
			});
			if let Some((kind, rule, detail)) = context.classify(&self.alert_settings, &resource.scheme, &resource.host, &resource.path, source.is_some()) {
				let origin = source.or(resource.sources.first().copied()).filter(|&source| source < self.traffic.len()).map(|source| self.request_label(source)).unwrap_or_default();
				found.push(ScopeAlert { kind, rule, url: resource.url.clone(), detail: format!("{detail} · referenced by {origin}"), time: now, request: None });
			}
		}
		self.alerts_seen_urls = seen;
		for alert in found {
			if self.dismissed_alerts.contains(&alert.rule) || self.alerts.iter().any(|existing| existing.rule == alert.rule) { continue; }
			if self.crtsh_enabled && alert.kind == AlertKind::NewSubdomain {
				let parent = parent_domain(&alert.rule);
				if parent != "IP addresses" && self.crtsh_queried.insert(parent.clone()) {
					self.crtsh_pending.insert(parent.clone());
					let _ = self.crtsh_tx.send(CrtShCommand { domain: parent });
				}
			}
			self.alerts.push(alert);
		}
	}

	fn add_alert_to_scope(&mut self, rule: &str) {
		if !self.scope.include.iter().any(|existing| existing == rule) { self.scope.include.push(rule.to_owned()); }
		self.alerts.retain(|alert| alert.rule != rule);
		self.filter_generation += 1;
		self.status = format!("Added {rule} to scope");
	}

	fn dismiss_alert(&mut self, rule: &str) {
		self.dismissed_alerts.insert(rule.to_owned());
		self.alerts.retain(|alert| alert.rule != rule);
	}

	fn show_alerts_panel(&mut self, ctx: &egui::Context) {
		let count = self.alerts.len();
		let mut add = None;
		let mut dismiss = None;
		let mut dismiss_all = false;
		let mut open_item: Option<(Option<usize>, String)> = None;
		let panel = egui::TopBottomPanel::bottom("scope_alerts").resizable(self.alerts_open);
		let panel = if self.alerts_open { panel.default_height(200.0).min_height(120.0) } else { panel };
		panel.show(ctx, |ui| {
			ui.horizontal(|ui| {
				let arrow = if self.alerts_open { "⬇" } else { "⬆" };
				let title = egui::RichText::new(format!("{arrow}  Scope alerts ({count})")).strong();
				let title = if count > 0 { title.color(egui::Color32::from_rgb(255, 193, 7)) } else { title };
				if ui.add(egui::Button::new(title).frame(false)).on_hover_text(if self.alerts_open { "Minimize" } else { "Show alerts" }).clicked() {
					self.alerts_open = !self.alerts_open;
				}
				if self.alerts_open {
					ui.separator();
					ui.checkbox(&mut self.alert_settings.new_subdomains, "New subdomains");
					ui.checkbox(&mut self.alert_settings.cloud_storage, "Cloud storage / buckets");
					ui.checkbox(&mut self.alert_settings.related_domains, "Related domains");
					if count > 0 && ui.button("Dismiss all").clicked() { dismiss_all = true; }
				} else if self.scope.include.is_empty() {
					ui.weak("Add domains to the scope to get alerts about new subdomains, buckets and related domains.");
				}
			});
			if !self.alerts_open { return; }
			ui.separator();
			if self.alerts.is_empty() {
				ui.weak(if self.scope.include.is_empty() {
					"No include rules yet: alerts start once a domain is in scope (Targets Configuration)."
				} else {
					"No new subdomains, buckets or related domains outside the scope so far."
				});
				return;
			}
			let format_time = |millis: i64| chrono::Local.timestamp_millis_opt(millis).single().map_or_else(|| "—".to_owned(), |time| time.format("%H:%M:%S").to_string());
			egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
				egui::Grid::new("scope_alerts_grid").striped(true).num_columns(5).show(ui, |ui| {
					for alert in self.alerts.iter().rev() {
						ui.colored_label(alert.kind.color(), egui::RichText::new(alert.kind.title()).strong());
						let target = ui.add(egui::Label::new(egui::RichText::new(&alert.rule).monospace()).sense(egui::Sense::click()))
							.on_hover_text(format!("{}\nClick to inspect", alert.url));
						if target.clicked() { open_item = Some((alert.request, alert.url.clone())); }
						ui.horizontal(|ui| {
							if ui.button("Add to scope").clicked() { add = Some(alert.rule.clone()); }
							if ui.button("Dismiss").clicked() { dismiss = Some(alert.rule.clone()); }
						});
						ui.weak(format_time(alert.time));
						ui.weak(&alert.detail);
						ui.end_row();
					}
				});
			});
		});
		if let Some(rule) = add { self.add_alert_to_scope(&rule); }
		if let Some(rule) = dismiss { self.dismiss_alert(&rule); }
		if dismiss_all {
			let rules: Vec<String> = self.alerts.iter().map(|alert| alert.rule.clone()).collect();
			for rule in rules { self.dismiss_alert(&rule); }
		}
		if let Some((request, url)) = open_item {
			match request {
				Some(index) => {
					self.selected = Some(index);
					if !matches!(self.active_tab, AppTab::History | AppTab::Scope) { self.active_tab = AppTab::History; }
				}
				None if self.discovered.contains_key(&url) => {
					self.select_discovered(&url);
					self.active_tab = AppTab::Scope;
				}
				None => {}
			}
		}
	}

	fn visible_discovered(&self) -> Vec<&DiscoveredResource> {
		if !self.spider.show_discovered { return Vec::new(); }
		let filter = &self.scope_filter.filter;
		if !filter.status.include.trim().is_empty() || !filter.search.term.is_empty() || filter.hide_without_response { return Vec::new(); }
		self.discovered.values().filter(|resource| {
			!self.requested_urls.contains(&resource.url)
				&& (self.spider.include_external || self.spider_hosts.contains(&resource.host))
				&& (!filter.show_only_in_scope || self.scope.contains_url(&resource.scheme, &resource.host, resource.port, &resource.path))
				&& (!filter.extension.is_active() || filter.extension.matches(&resource.path))
				&& (!filter.only_with_parameters || resource.path.contains('?'))
		}).collect()
	}

	fn merge_discovered_into_analysis(&self, analysis: &mut ScopeAnalysis) {
		let discovered = self.visible_discovered();
		add_discovered_to_sites(&mut analysis.sites, &discovered);
		for resource in &discovered {
			analysis.hosts.entry(resource.host.clone()).or_insert_with(|| HostSummary { discovered: true, ..HostSummary::default() }).schemes.insert(resource.scheme.clone());
		}
		let mut known: HashSet<(String, String)> = analysis.endpoints.iter().map(|endpoint| (endpoint.site.clone(), endpoint.path.clone())).collect();
		for resource in discovered {
			let path = resource.path.split('?').next().unwrap_or("/").to_owned();
			let site = site_name(&resource.scheme, &resource.host, resource.port);
			if !known.insert((site.clone(), path.clone())) { continue; }
			let params = resource.path.split_once('?').map(|(_, query)| split_pairs(query, '&').map(|(name, _)| name).collect()).unwrap_or_default();
			analysis.endpoints.push(EndpointSummary {
				site,
				path,
				methods: BTreeSet::new(),
				statuses: BTreeSet::new(),
				hits: 0,
				params,
				latest: None,
				discovered: Some(resource.url.clone()),
			});
		}
		analysis.endpoints.sort_by(|left, right| (&left.site, &left.path).cmp(&(&right.site, &right.path)));
	}

	fn url_menu(response: &egui::Response, url: &str, request_action: &mut Option<RequestAction>) {
		response.context_menu(|ui| {
			let items = [
				("Send to Repeater", "Ctrl+R", RequestAction::SendUrlToRepeater(url.to_owned())),
				("Add to scope", "Ctrl+U", RequestAction::AddUrlToScope(url.to_owned())),
				("Exclude from scope", "Ctrl+X", RequestAction::ExcludeUrlFromScope(url.to_owned())),
			];
			for (label, shortcut, action) in items {
				if ui.add(egui::Button::new(label).shortcut_text(shortcut)).clicked() {
					*request_action = Some(action);
					ui.close_menu();
				}
			}
			if ui.button("Copy URL").clicked() {
				ui.ctx().copy_text(url.to_owned());
				ui.close_menu();
			}
		});
	}

	/// Right-click menu for a bare host/domain node (no backing request): add/exclude it to scope.
	fn host_scope_menu(response: &egui::Response, host: &str, request_action: &mut Option<RequestAction>) {
		response.context_menu(|ui| {
			if ui.add(egui::Button::new("Add to scope").shortcut_text("Ctrl+U")).clicked() {
				*request_action = Some(RequestAction::AddHostToScope(host.to_owned()));
				ui.close_menu();
			}
			if ui.add(egui::Button::new("Exclude from scope").shortcut_text("Ctrl+X")).clicked() {
				*request_action = Some(RequestAction::ExcludeHostFromScope(host.to_owned()));
				ui.close_menu();
			}
			if ui.button("Copy host").clicked() {
				ui.ctx().copy_text(host.to_owned());
				ui.close_menu();
			}
		});
	}

	fn select_discovered(&mut self, url: &str) {
		self.selected = None;
		self.previous_selected = None;
		self.selected_discovered = Some(url.to_owned());
	}

	fn response_index(traffic: &[TrafficEntry], index: usize) -> Option<usize> {
		let request = traffic.get(index)?;
		if request.kind != "Request" { return None; }
		let path = request.summary.split_once(' ').map_or(request.summary.as_str(), |(_, path)| path);
		let suffix = format!(" {path}");
		(index + 1..traffic.len()).find(|&candidate| traffic[candidate].kind == "Response" && traffic[candidate].summary.ends_with(&suffix))
	}

	/// Maps each Response entry to its originating Request in a single O(n) pass, pairing by path
	/// in FIFO order. Replaces an O(n²) reverse scan that the spider/Miner would otherwise do for
	/// every response — the main cost when loading a large project.
	fn request_for_response_map(traffic: &[TrafficEntry]) -> Vec<Option<usize>> {
		let mut pending: HashMap<&str, VecDeque<usize>> = HashMap::new();
		let mut map = vec![None; traffic.len()];
		for (index, entry) in traffic.iter().enumerate() {
			match entry.kind {
				"Request" => {
					let path = entry.summary.split_once(' ').map_or(entry.summary.as_str(), |(_, path)| path);
					pending.entry(path).or_default().push_back(index);
				}
				"Response" => {
					if let Some(path) = entry.summary.rsplit(' ').next() {
						if let Some(queue) = pending.get_mut(path) { map[index] = queue.pop_front(); }
					}
				}
				_ => {}
			}
		}
		map
	}

	fn history_scroll_area(&mut self, table: bool) -> egui::ScrollArea {
		let new_rows: Vec<usize> = if self.history_seen.1 == self.filter_generation && self.history_seen.2 == table && self.visible_history.len() > self.history_seen.0 {
			self.visible_history[self.history_seen.0..].to_vec()
		} else {
			Vec::new()
		};
		// Vertical only: the History table's horizontal scroll is an outer wrapper so the header row
		// can stay pinned above the body (see show_history_table).
		let scroll = egui::ScrollArea::vertical();
		let scroll = scroll.id_salt(("history_scroll", table)).auto_shrink([false, false]);
		if new_rows.is_empty() { return scroll; }
		if self.selected.is_some() {
			let added: f32 = new_rows.iter().map(|&index| {
				let item = &self.traffic[index];
				if table { return if item.kind == "Request" { self.history_row_height } else { 0.0 }; }
				let lines = if item.kind == "Request" { 1 } else { 2 + item.summary.matches('\n').count() };
				self.history_row_height + (lines - 1) as f32 * self.history_line_height
			}).sum();
			self.history_scroll_offset += added;
		} else {
			self.history_scroll_offset = 0.0;
		}
		scroll.vertical_scroll_offset(self.history_scroll_offset)
	}

	fn finish_history_scroll(&mut self, offset: f32, table: bool) {
		self.history_scroll_offset = offset;
		self.history_seen = (self.visible_history.len(), self.filter_generation, table);
	}

	fn show_history_list(&mut self, ui: &mut egui::Ui, request_action: &mut Option<RequestAction>, max_height: Option<f32>) {
		ui.heading("Requests and responses");
		self.refresh_visible_history();
		self.history_line_height = ui.text_style_height(&egui::TextStyle::Body);
		let mut scroll = self.history_scroll_area(false);
		if let Some(max_height) = max_height { scroll = scroll.max_height(max_height); }
		let mut previous_single: Option<f32> = None;
		let mut measured = None;
		let output = scroll.show(ui, |ui| {
			for &index in self.visible_history.iter().rev() {
				let item = &self.traffic[index];
				let label = if item.kind == "Request" { item.summary.clone() } else { format!("{}\n{}", item.kind, item.summary) };
				let response = self.highlighted_label(ui, self.selected == Some(index), label, Some(index));
				if item.kind == "Request" {
					if let Some(previous) = previous_single.filter(|_| measured.is_none()) { measured = Some(response.rect.top() - previous); }
					previous_single = Some(response.rect.top());
				} else {
					previous_single = None;
				}
				if response.clicked() { self.selected = Some(index); }
				if item.kind == "Request" { Self::request_menu(&response, index, request_action); }
			}
		});
		if let Some(height) = measured.filter(|height| *height > 0.0) { self.history_row_height = height; }
		self.finish_history_scroll(output.state.offset.y, false);
	}

fn request_columns(request: &TrafficEntry) -> (String, String, u16, String) {
		let mut request_line = request.detail.lines();
		let line = request_line.next().unwrap_or_default();
		let mut parts = line.split_whitespace();
		let verb = parts.next().unwrap_or("—").to_owned();
		let target = parts.next().unwrap_or("—");
		let default_port = if request.scheme == Some("https") { 443 } else { 80 };
		let mut domain = request.detail.lines().skip(1).find_map(|line| {
			let (name, value) = line.split_once(':')?;
			name.eq_ignore_ascii_case("host").then(|| value.trim().to_owned())
		}).unwrap_or_default();
		let endpoint = if let Some(rest) = target.strip_prefix("http://").or_else(|| target.strip_prefix("https://")) {
			let split = rest.find(|character| matches!(character, '/' | '?' | '#')).unwrap_or(rest.len());
			if domain.is_empty() { domain = rest[..split].to_owned(); }
			match rest.get(split..) {
				Some("") => "/".to_owned(),
				Some(value) if value.starts_with('/') => value.to_owned(),
				Some(value) => format!("/{value}"),
				None => "/".to_owned(),
			}
		} else {
			target.to_owned()
		};
		let mut port = default_port;
		if !domain.is_empty() {
			if let Some((host, host_port)) = split_host_port(&domain, default_port) { (domain, port) = (host, host_port); }
		} else {
			domain = "—".to_owned();
		}
		(verb, domain, port, endpoint)
	}

	fn history_table_values(traffic: &[TrafficEntry], index: usize) -> Option<HistoryRow> {
		let request = traffic.get(index)?;
		if request.kind != "Request" { return None; }
		let (verb, domain, _, endpoint) = Self::request_columns(request);
		let response = Self::response_index(traffic, index).map(|response| &traffic[response]);
		let status = response.and_then(|entry| entry.summary.split_whitespace().nth(1)).unwrap_or("—").to_owned();
		let size = response.map(|entry| {
			let headers = entry.detail.split_once("\r\n\r\n").map(|(headers, _)| headers).unwrap_or(&entry.detail);
			headers.lines().find_map(|line| {
				let (name, value) = line.split_once(':')?;
				name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok()).flatten()
			}).unwrap_or_else(|| entry.detail.split_once("\r\n\r\n").map(|(_, body)| body.len()).unwrap_or(0))
		}).map(|size| format!("{size} B")).unwrap_or_else(|| "—".to_owned());
		let request_body = request.detail.split_once("\r\n\r\n").or_else(|| request.detail.split_once("\n\n")).map_or("", |(_, body)| body);
		let params = endpoint.split_once('?').is_some_and(|(_, query)| !query.is_empty()) || !request_body.is_empty();
		let mime_type = response.and_then(|entry| http_header_value(&entry.detail, "content-type")).map(mime_label).unwrap_or_default();
		let time = request.meta.time
			.and_then(|millis| chrono::Local.timestamp_millis_opt(millis).single())
			.map(|time| time.format("%H:%M:%S %d %b %Y").to_string())
			.unwrap_or_else(|| "—".to_owned());
		Some(HistoryRow {
			verb,
			domain,
			status,
			size,
			endpoint,
			params,
			mime_type,
			tls: request.scheme == Some("https"),
			ip_address: request.meta.ip.clone().unwrap_or_else(|| "—".to_owned()),
			time,
			listener_port: request.meta.listener_port.map(|port| port.to_string()).unwrap_or_else(|| "—".to_owned()),
			note: request.note.clone(),
		})
	}

	/// Cycles the sort for `column` on a header click: unsorted → ascending → descending → unsorted
	/// (back to the default newest-first order). Clicking a different column starts it ascending.
	fn toggle_history_sort(&mut self, column: HistoryColumn) {
		self.history_sort = match self.history_sort {
			Some((current, SortDir::Asc)) if current == column => Some((column, SortDir::Desc)),
			Some((current, SortDir::Desc)) if current == column => None,
			_ => Some((column, SortDir::Asc)),
		};
	}

	/// Orders two History rows by one column. Status/Size/Listener-Port compare numerically (missing
	/// values sort first); Time orders by capture order (the traffic index); everything else is a
	/// case-insensitive text compare. Caller applies direction and a stable index tie-break.
	fn history_sort_cmp(a: &(usize, HistoryRow), b: &(usize, HistoryRow), column: HistoryColumn) -> std::cmp::Ordering {
		use std::cmp::Ordering;
		let leading_number = |text: &str| text.trim().chars().take_while(char::is_ascii_digit).collect::<String>().parse::<i64>().ok();
		match column {
			HistoryColumn::Time => a.0.cmp(&b.0),
			HistoryColumn::StatusCode | HistoryColumn::Size | HistoryColumn::ListenerPort => {
				match (leading_number(&a.1.value(column)), leading_number(&b.1.value(column))) {
					(Some(x), Some(y)) => x.cmp(&y),
					(Some(_), None) => Ordering::Greater,
					(None, Some(_)) => Ordering::Less,
					(None, None) => Ordering::Equal,
				}
			}
			other => a.1.value(other).to_lowercase().cmp(&b.1.value(other).to_lowercase()),
		}
	}

	fn show_history_table(&mut self, ui: &mut egui::Ui, request_action: &mut Option<RequestAction>, max_height: f32) {
		ui.heading("Requests and responses");
		self.refresh_visible_history();
		let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 6.0).max(18.0);
		self.history_row_height = row_h;
		// Indices into self.history_columns of the visible columns, their column kind and current
		// (user-resizable) width. Widths are written back after rendering so they persist.
		let visible_indices: Vec<usize> = self.history_columns.iter().enumerate().filter(|(_, setting)| setting.visible).map(|(index, _)| index).collect();
		let columns: Vec<HistoryColumn> = visible_indices.iter().map(|&i| self.history_columns[i].column).collect();
		let mut widths: Vec<f32> = visible_indices.iter().map(|&i| self.history_columns[i].width.max(28.0)).collect();
		const HANDLE: f32 = 6.0;
		let header_h = row_h;
		// Total width of all columns (title cell + resize handle). The outer horizontal scroll sizes
		// its content to this so the pinned header and the scrolling body stay column-aligned.
		let total_width: f32 = widths.iter().map(|width| width + HANDLE).sum();
		let body_height = (max_height - header_h - 10.0).max(60.0);
		egui::ScrollArea::horizontal().id_salt("history_h_scroll").auto_shrink([false, false]).show(ui, |ui| {
			ui.set_min_width(total_width);
			ui.spacing_mut().item_spacing = egui::vec2(0.0, 2.0);
			// Header row with a draggable resize handle after each column title. It lives ABOVE the
			// body's vertical scroll, so it stays visible no matter how far you scroll the history.
			ui.horizontal(|ui| {
				ui.spacing_mut().item_spacing.x = 0.0;
				for (slot, &column) in columns.iter().enumerate() {
					// Clickable, sortable header: an arrow shows the active column and its direction.
					let arrow = match self.history_sort {
						Some((sorted, SortDir::Asc)) if sorted == column => " ▲",
						Some((sorted, SortDir::Desc)) if sorted == column => " ▼",
						_ => "",
					};
					let title = egui::RichText::new(format!("{}{arrow}", column.title())).strong();
					let header = ui.add_sized([widths[slot], header_h], egui::Label::new(title).truncate().sense(egui::Sense::click()))
						.on_hover_text("Click to sort by this column; click again to reverse, once more to clear");
					if header.clicked() { self.toggle_history_sort(column); }
					let (handle_rect, handle) = ui.allocate_exact_size(egui::vec2(HANDLE, header_h), egui::Sense::drag());
					if handle.dragged() { widths[slot] = (widths[slot] + handle.drag_delta().x).clamp(28.0, 1200.0); }
					if handle.hovered() || handle.dragged() { ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal); }
					let line = if handle.hovered() || handle.dragged() { egui::Color32::from_gray(200) } else { egui::Color32::from_gray(90) };
					ui.painter().vline(handle_rect.center().x, handle_rect.y_range(), egui::Stroke::new(1.0_f32, line));
				}
			});
			ui.separator();
			// Only the body scrolls vertically; the outer scroll above handles horizontal movement.
			let inner = self.history_scroll_area(true).max_height(body_height);
			let output = inner.show(ui, |ui| {
				ui.set_min_width(total_width);
				ui.spacing_mut().item_spacing = egui::vec2(0.0, 2.0);
				// Build the visible rows, then order them: by the clicked column (stable, with an index
				// tie-break), or — with no sort active — newest first (reverse capture order).
				let mut rows: Vec<(usize, HistoryRow)> = self.visible_history.iter()
					.filter_map(|&index| Self::history_table_values(&self.traffic, index).map(|row| (index, row)))
					.collect();
				match self.history_sort {
					Some((column, direction)) => rows.sort_by(|a, b| {
						let ordering = Self::history_sort_cmp(a, b, column).then_with(|| a.0.cmp(&b.0));
						if direction == SortDir::Desc { ordering.reverse() } else { ordering }
					}),
					None => rows.reverse(),
				}
				for (index, row) in rows {
					let selected = self.selected == Some(index);
					ui.horizontal(|ui| {
						ui.spacing_mut().item_spacing.x = 0.0;
						let background = ui.painter().add(egui::Shape::Noop);
						let mut row_rect: Option<egui::Rect> = None;
						for (slot, &column) in columns.iter().enumerate() {
							let width = widths[slot] + HANDLE;
							let cell = ui.add_sized([width, row_h], egui::Label::new(row.value(column)).truncate().sense(egui::Sense::click()));
							row_rect = Some(row_rect.map_or(cell.rect, |rect| rect.union(cell.rect)));
							if cell.clicked() { self.selected = Some(index); }
							Self::request_menu(&cell, index, request_action);
						}
						if let Some(rect) = row_rect {
							let fill = if selected {
								Some(ui.visuals().selection.bg_fill)
							} else {
								self.row_color(index).map(|color| highlight_fill(color, 60))
							};
							if let Some(fill) = fill {
								ui.painter().set(background, egui::Shape::rect_filled(rect.expand2(egui::vec2(0.0, 1.0)), 2.0, fill));
							}
						}
					});
				}
			});
			self.finish_history_scroll(output.state.offset.y, true);
		});
		for (slot, &index) in visible_indices.iter().enumerate() {
			self.history_columns[index].width = widths[slot];
		}
	}

	fn build_site_map(traffic: &[TrafficEntry], visible: Option<&[bool]>) -> BTreeMap<String, SiteMapNode> {
		let mut sites = BTreeMap::<String, SiteMapNode>::new();
		for (index, request) in traffic.iter().enumerate() {
			if request.kind != "Request" || visible.is_some_and(|visible| !visible[index]) { continue; }
			let (_, domain, _, endpoint) = Self::request_columns(request);
			let mut node = sites.entry(format!("{}://{domain}", request.scheme.unwrap_or("http"))).or_default();
			let endpoint = endpoint.split('#').next().unwrap_or_default();
			let (path, query) = endpoint.split_once('?').map_or((endpoint, None), |(path, query)| (path, Some(query)));
			for segment in path.split('/').filter(|segment| !segment.is_empty()) {
				node = node.children.entry(segment.to_owned()).or_default();
			}
			if let Some(query) = query { node = node.children.entry(format!("?{query}")).or_default(); }
			node.requests.push(index);
		}
		sites
	}

	/// Builds a site-map child's full URL from its parent's URL and the segment name (query segments
	/// start with `?` and attach without a slash).
	fn site_child_url(parent: &str, name: &str) -> String {
		if name.starts_with('?') { format!("{parent}{name}") } else { format!("{}/{name}", parent.trim_end_matches('/')) }
	}

	/// Context menu for any site-map node (a leaf request, a discovered node, or a grouping host /
	/// path node): always offers add/exclude-to-scope for the node's URL, plus the request actions
	/// when the node has a backing request.
	fn site_node_menu(response: &egui::Response, full_url: &str, representative: Option<usize>, request_action: &mut Option<RequestAction>) {
		response.context_menu(|ui| {
			if ui.add(egui::Button::new("Add to scope").shortcut_text("Ctrl+U")).clicked() {
				*request_action = Some(RequestAction::AddUrlToScope(full_url.to_owned()));
				ui.close_menu();
			}
			if ui.button("Exclude from scope").clicked() {
				*request_action = Some(RequestAction::ExcludeUrlFromScope(full_url.to_owned()));
				ui.close_menu();
			}
			if let Some(index) = representative {
				ui.separator();
				Self::request_menu_items(ui, index, request_action);
			}
			if ui.button("Copy URL").clicked() { ui.ctx().copy_text(full_url.to_owned()); ui.close_menu(); }
		});
	}

	fn show_site_map_label(&mut self, ui: &mut egui::Ui, label: &str, full: &str, node: &SiteMapNode, request_action: &mut Option<RequestAction>) -> bool {
		let representative = site_node_representative(node);
		if representative.is_none() {
			let selected = node.discovered.is_some() && self.selected_discovered == node.discovered;
			let text = egui::RichText::new(label).italics().color(DISCOVERED_TEXT);
			let response = ui.selectable_label(selected, text).on_hover_text("Discovered passively or a grouping node · right-click to add to scope");
			if let Some(url) = &node.discovered {
				if response.clicked() { self.select_discovered(url); }
			}
			let menu_url = node.discovered.clone().unwrap_or_else(|| full.to_owned());
			Self::site_node_menu(&response, &menu_url, None, request_action);
			return response.double_clicked();
		}
		let selected = self.selected.is_some_and(|index| node.requests.contains(&index));
		let text = if node.requests.len() > 1 { format!("{label} ({})", node.requests.len()) } else { label.to_owned() };
		let response = self.highlighted_label(ui, selected, text, representative);
		let double_clicked = response.double_clicked();
		let latest = node.requests.last().copied();
		if let Some(latest) = latest {
			if response.clicked() { self.selected = Some(latest); }
		}
		Self::site_node_menu(&response, full, representative, request_action);
		double_clicked
	}

	fn show_site_map_node(&mut self, ui: &mut egui::Ui, label: &str, full: &str, node: &SiteMapNode, id: egui::Id, request_action: &mut Option<RequestAction>) {
		if node.children.is_empty() {
			ui.horizontal(|ui| {
				ui.add_space(ui.spacing().indent);
				self.show_site_map_label(ui, label, full, node, request_action);
			});
			return;
		}
		let mut toggle = false;
		egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false)
			.show_header(ui, |ui| toggle = self.show_site_map_label(ui, label, full, node, request_action))
			.body(|ui| {
				for (name, child) in &node.children {
					let child_full = Self::site_child_url(full, name);
					self.show_site_map_node(ui, name, &child_full, child, id.with(name), request_action);
				}
			});
		if toggle {
			let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
			state.toggle(ui);
			state.store(ui.ctx());
		}
	}

	/// Whether a module/tab is active in this project (core tabs are always on).
	fn module_enabled(&self, tab: AppTab) -> bool {
		tab.is_mandatory() || self.enabled_modules.contains(&tab)
	}

	/// Opens the module chooser, snapshotting the current selection so Cancel can revert.
	fn open_modules_dialog(&mut self) {
		self.modules_draft = self.enabled_modules.clone();
		self.modules_open = true;
	}

	/// The visible tabs, in bar order, honouring which optional modules are enabled.
	fn visible_tabs(&self) -> Vec<AppTab> {
		const ORDER: [AppTab; 11] = [
			AppTab::Scope, AppTab::Intercept, AppTab::History, AppTab::Repeater, AppTab::Fuzzer,
			AppTab::Hooker, AppTab::WebSockets, AppTab::Codec, AppTab::Issues, AppTab::Miner, AppTab::Plugins,
		];
		ORDER.into_iter().filter(|tab| self.module_enabled(*tab)).collect()
	}

	/// A minimal top-bar tab: frameless label with an accent underline when active and a faint one on
	/// hover. Keeps the bar clean and makes the current tab obvious.
	fn tab_button(ui: &mut egui::Ui, active: &mut AppTab, tab: AppTab, label: &str) {
		let selected = *active == tab;
		let color = if selected { MID_TEXT } else { MID_TEXT_DIM };
		let response = ui.add(egui::Button::new(egui::RichText::new(label).color(color)).frame(false).min_size(egui::vec2(0.0, 26.0)));
		if response.clicked() { *active = tab; }
		let rect = response.rect;
		if selected {
			ui.painter().hline(rect.x_range(), rect.bottom() - 1.0, egui::Stroke::new(2.0_f32, MID_ACCENT));
		} else if response.hovered() {
			ui.painter().hline(rect.x_range(), rect.bottom() - 1.0, egui::Stroke::new(2.0_f32, MID_BORDER));
		}
	}

	/// The current binding for an action (user override, else the default).
	fn binding(&self, action: HotkeyAction) -> Hotkey {
		self.settings.hotkeys.get(action.id()).cloned().unwrap_or_else(|| action.default_binding())
	}

	/// True (consuming the key) when the action's configured shortcut was pressed this frame. While
	/// the user is rebinding a hotkey, all shortcuts are suppressed so the key can be captured.
	fn hotkey(&self, ctx: &egui::Context, action: HotkeyAction) -> bool {
		if self.hotkey_capture.is_some() { return false; }
		let binding = self.binding(action);
		match binding.egui_key() {
			Some(key) => ctx.input_mut(|input| input.consume_key(binding.modifiers(), key)),
			None => false,
		}
	}

	fn request_menu(response: &egui::Response, index: usize, request_action: &mut Option<RequestAction>) {
		response.context_menu(|ui| Self::request_menu_items(ui, index, request_action));
	}

	fn request_menu_items(ui: &mut egui::Ui, index: usize, request_action: &mut Option<RequestAction>) {
		let items = [
			("Send to Repeater", "Ctrl+R", RequestAction::SendToRepeater(index)),
			("Add to scope", "Ctrl+U", RequestAction::AddToScope(index)),
			("Exclude from scope", "Ctrl+X", RequestAction::ExcludeFromScope(index)),
		];
		for (label, shortcut, action) in items {
			if ui.add(egui::Button::new(label).shortcut_text(shortcut)).clicked() {
				*request_action = Some(action);
				ui.close_menu();
			}
		}
		ui.separator();
		if ui.add(egui::Button::new("Add a note").shortcut_text("Ctrl+N")).clicked() {
			*request_action = Some(RequestAction::AddNote(index));
			ui.close_menu();
		}
		if ui.add(egui::Button::new("Register an issue").shortcut_text("Ctrl+G")).clicked() {
			*request_action = Some(RequestAction::RegisterIssue(index));
			ui.close_menu();
		}
		if ui.add(egui::Button::new("Send to Fuzzer").shortcut_text("Ctrl+I")).clicked() {
			*request_action = Some(RequestAction::SendToFuzzer(index));
			ui.close_menu();
		}
		ui.separator();
		ui.menu_button("Assign color", |ui| {
			for (name, rgb) in HIGHLIGHT_SWATCHES {
				let fill = egui::Color32::from_rgb(rgb[0], rgb[1], rgb[2]);
				let label = egui::RichText::new(name).color(egui::Color32::BLACK);
				if ui.add(egui::Button::new(label).fill(fill).min_size(egui::vec2(120.0, 0.0))).clicked() {
					*request_action = Some(RequestAction::AssignColor { index, color: Some(rgb) });
					ui.close_menu();
				}
			}
			ui.separator();
			if ui.button("Clear color").clicked() {
				*request_action = Some(RequestAction::AssignColor { index, color: None });
				ui.close_menu();
			}
		});
		ui.menu_button("Send to plugin", |ui| {
			PLUGIN_ACTION_MENU.with(|menu| {
				let list = menu.borrow();
				if list.is_empty() {
					ui.weak("No action-capable plugin is enabled.");
				}
				for (plugin_id, plugin_name, action_name, action_title) in list.iter() {
					if ui.button(format!("{plugin_name} — {action_title}")).clicked() {
						*request_action = Some(RequestAction::SendToPlugin { plugin_id: *plugin_id, action: action_name.clone(), index });
						ui.close_menu();
					}
				}
			});
		});
	}

	fn ws_session_menu_items(ui: &mut egui::Ui, session_id: u64, host: &str, chain_count: usize, request_action: &mut Option<RequestAction>) {
		if ui.add(egui::Button::new("Send request to WebSocket Repeater").shortcut_text("Ctrl+R")).clicked() {
			*request_action = Some(RequestAction::SendWsSessionToWsRepeater(session_id));
			ui.close_menu();
		}
		if chain_count > 1 {
			let label = format!("Send chain to WebSocket Repeater ({chain_count})");
			if ui.add(egui::Button::new(label).shortcut_text("Ctrl+G")).clicked() {
				*request_action = Some(RequestAction::SendWsChainToWsRepeater(host.to_owned()));
				ui.close_menu();
			}
		}
		ui.separator();
		if ui.button("Send handshake to HTTP Repeater (as a regular HTTP request)").clicked() {
			*request_action = Some(RequestAction::SendWsSessionToRepeater(session_id));
			ui.close_menu();
		}
	}

	fn ws_frame_menu_items(ui: &mut egui::Ui, session_id: u64, msg_index: usize, request_action: &mut Option<RequestAction>) {
		if ui.button("Send frame to WebSocket Repeater").clicked() {
			*request_action = Some(RequestAction::SendWsFrameToWsRepeater { session_id, msg_index });
			ui.close_menu();
		}
		if ui.button("Send frame to HTTP Repeater (as a regular HTTP request)").clicked() {
			*request_action = Some(RequestAction::SendWsFrameToRepeater { session_id, msg_index });
			ui.close_menu();
		}
	}

	fn request_label(&self, index: usize) -> String {
		let request = &self.traffic[index];
		let (verb, domain, port, endpoint) = Self::request_columns(request);
		format!("{verb} {}{endpoint}", site_name(request.scheme.unwrap_or("http"), &domain, port))
	}

	fn show_scope_view_selector(&mut self, ui: &mut egui::Ui) {
		egui::ComboBox::from_id_salt("scope_view_selector")
			.selected_text(self.scope_view.title())
			.show_ui(ui, |ui| {
				for view in ScopeView::ALL { ui.selectable_value(&mut self.scope_view, view, view.title()); }
			});
	}

	fn show_scope_view(&mut self, ui: &mut egui::Ui, request_action: &mut Option<RequestAction>) {
		self.refresh_scope_visible();
		let key = (self.traffic.len(), self.filter_generation, self.spider_generation);
		if self.scope_analysis.is_none() || self.scope_analysis_key != Some(key) {
			let mut analysis = analyze_traffic(&self.traffic, Some(&self.scope_visible));
			self.merge_discovered_into_analysis(&mut analysis);
			self.scope_analysis = Some(analysis);
			self.scope_analysis_key = Some(key);
		}
		let Some(analysis) = self.scope_analysis.take() else { return; };
		ui.horizontal(|ui| {
			ui.heading("Site map");
			self.show_scope_view_selector(ui);
		});
		ui.separator();
		if self.scope_view == ScopeView::Resources {
			self.show_resources_body(ui);
		} else if analysis.sites.is_empty() {
			ui.label("No domains seen yet.");
		} else {
			match self.scope_view {
				ScopeView::Tree | ScopeView::MindMap => self.show_mind_map(ui, &analysis, request_action),
				ScopeView::Graph => self.show_scope_graph(ui, &analysis, request_action),
				ScopeView::Endpoints => self.show_endpoints_view(ui, &analysis, request_action),
				ScopeView::Parameters => self.show_parameters_view(ui, &analysis, request_action),
				ScopeView::StatusCodes => self.show_status_codes_view(ui, &analysis, request_action),
				ScopeView::Subdomains => self.show_subdomains_view(ui, &analysis, request_action),
				ScopeView::Resources => {}
			}
		}
		self.scope_analysis = Some(analysis);
	}

	/// Shared renderer for the Miner tab and the Scope "Resources" view: kind filter chips, a
	/// text filter, and a table of discovered recon material with source links and copy/send
	/// actions. Operates directly on `self` (selecting a source jumps to History).
	fn show_resources_body(&mut self, ui: &mut egui::Ui) {
		if self.scope.include.is_empty() {
			ui.colored_label(egui::Color32::from_rgb(255, 193, 7), "Nothing is in scope yet. Add an include rule in the Scope target configuration — the Miner only extracts from in-scope responses.");
			return;
		}
		let counts: std::collections::HashMap<ResourceKind, usize> = {
			let mut map = std::collections::HashMap::new();
			for resource in &self.resources { *map.entry(resource.kind).or_insert(0) += 1; }
			map
		};
		ui.horizontal_wrapped(|ui| {
			let total = self.resources.len();
			if ui.selectable_label(self.resource_kind_filter.is_none(), format!("All ({total})")).clicked() {
				self.resource_kind_filter = None;
			}
			for kind in ResourceKind::ALL {
				let count = counts.get(&kind).copied().unwrap_or(0);
				let label = egui::RichText::new(format!("{} ({count})", kind.title())).color(kind.color());
				if ui.selectable_label(self.resource_kind_filter == Some(kind), label).clicked() {
					self.resource_kind_filter = if self.resource_kind_filter == Some(kind) { None } else { Some(kind) };
				}
			}
		});
		ui.horizontal(|ui| {
			ui.label("Filter");
			ui.add(egui::TextEdit::singleline(&mut self.resource_filter).desired_width(240.0).hint_text("substring"));
			if ui.button("Clear").clicked() { self.resource_filter.clear(); }
			ui.separator();
			ui.weak(format!("{} resources from in-scope responses", self.resources.len()));
		});
		ui.separator();
		let needle = self.resource_filter.to_lowercase();
		let kind_filter = self.resource_kind_filter;
		let mut rows: Vec<usize> = (0..self.resources.len())
			.filter(|&i| {
				let resource = &self.resources[i];
				kind_filter.is_none_or(|kind| resource.kind == kind)
					&& (needle.is_empty() || resource.value.to_lowercase().contains(&needle))
			})
			.collect();
		rows.sort_by(|&a, &b| {
			let ra = &self.resources[a];
			let rb = &self.resources[b];
			ra.kind.cmp(&rb.kind).then_with(|| ra.value.cmp(&rb.value))
		});
		let mut jump_to: Option<usize> = None;
		let mut copy: Option<String> = None;
		let mut add_scope: Option<String> = None;
		let mut send_repeater: Option<String> = None;
		egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
			egui::Grid::new("miner_grid").striped(true).num_columns(4).show(ui, |ui| {
				for heading in ["Kind", "Value", "Seen", "Source"] { ui.strong(heading); }
				ui.end_row();
				for &i in &rows {
					let resource = &self.resources[i];
					ui.colored_label(resource.kind.color(), resource.kind.title());
					let value_text = if resource.detail.is_empty() { resource.value.clone() } else { format!("{}  ({})", resource.value, resource.detail) };
					let value_label = ui.add(egui::Label::new(egui::RichText::new(&value_text).monospace()).sense(egui::Sense::click()));
					let absolute_url = resource.value.starts_with("http://") || resource.value.starts_with("https://");
					value_label.context_menu(|ui| {
						if ui.button("Copy value").clicked() { copy = Some(resource.value.clone()); ui.close_menu(); }
						if absolute_url {
							if ui.button("Send to Repeater").clicked() { send_repeater = Some(resource.value.clone()); ui.close_menu(); }
							if ui.button("Add to scope").clicked() { add_scope = Some(resource.value.clone()); ui.close_menu(); }
						}
					});
					ui.label(format!("{}", resource.sources.len()));
					if let Some(&first) = resource.sources.first() {
						if ui.button("view").on_hover_text("Open the response it was found in").clicked() { jump_to = Some(first); }
					} else {
						ui.label("—");
					}
					ui.end_row();
				}
			});
		});
		if let Some(text) = copy { ui.ctx().copy_text(text); }
		if let Some(url) = send_repeater { self.create_repeater_tab_for_url(&url); }
		if let Some(url) = add_scope { self.add_url_scope_rule(&url, false); }
		if let Some(index) = jump_to {
			self.selected = Some(index);
			self.active_tab = AppTab::History;
		}
	}

	/// Builds the HTTP exchange handed to plugins for a request index (response paired when known).
	fn plugin_exchange_for_request(&self, index: usize) -> Option<plugins::HttpExchange> {
		let req = self.traffic.get(index)?;
		if req.kind != "Request" { return None; }
		let (method, host, port, endpoint) = Self::request_columns(req);
		if host == "—" { return None; }
		let scheme = req.scheme.unwrap_or("http");
		let url = format!("{}{}", site_name(scheme, &host, port), endpoint);
		let response = self.response_pairs.iter().position(|paired| *paired == Some(index))
			.and_then(|ri| self.traffic.get(ri));
		let status = response.and_then(|entry| entry.detail.lines().next())
			.and_then(|line| line.split_whitespace().nth(1)).and_then(|code| code.parse().ok());
		Some(plugins::HttpExchange { method, url, host, status, request: req.detail.clone(), response: response.map(|entry| entry.detail.clone()) })
	}

	/// Publishes settings changes to the shared lock (seen by the proxy/worker) and recompiles the
	/// custom secret rules. Changing a limit or a rule re-runs the Miner so results reflect it.
	fn sync_settings(&mut self) {
		if self.settings_pushed.as_ref() == Some(&self.settings) { return; }
		if let Ok(mut shared) = self.settings_shared.write() { *shared = self.settings.clone(); }
		// Re-mining existing traffic is only needed when a mining-relevant knob changed; editing an
		// endpoint or the User-Agent must not wipe and recompute the Miner.
		let mining_changed = match &self.settings_pushed {
			None => true,
			Some(previous) => previous.miner_body_cap != self.settings.miner_body_cap
				|| previous.miner_scan_cap != self.settings.miner_scan_cap
				|| previous.max_resources != self.settings.max_resources
				|| previous.max_technologies != self.settings.max_technologies
				|| previous.max_sources_per_item != self.settings.max_sources_per_item
				|| previous.custom_secret_rules != self.settings.custom_secret_rules,
		};
		if self.custom_rules_key.as_ref() != Some(&self.settings.custom_secret_rules) {
			self.custom_secret_rules = self.settings.custom_secret_rules.iter()
				.filter_map(|rule| regex::Regex::new(&rule.pattern).ok().map(|compiled| (rule.name.clone(), compiled)))
				.collect();
			self.custom_rules_key = Some(self.settings.custom_secret_rules.clone());
		}
		if mining_changed { self.filter_generation += 1; }
		self.settings_pushed = Some(self.settings.clone());
	}

	/// The host's current out-of-band collaborator URL (the active Webhooker session), or `None`.
	fn current_collaborator_url(&self) -> Option<String> {
		match &self.hooker_session {
			Some(HookerSessionState::WebhookSite(state)) => Some(format!("{}/{}", self.settings.webhook_base.trim_end_matches('/'), state.uuid)),
			None => None,
		}
	}

	/// Shares the collaborator URL with plugins whenever the Webhooker session changes, so
	/// Collaborator-style plugins inject the same endpoint the Webhooker is watching.
	fn sync_collaborator(&mut self) {
		let current = self.current_collaborator_url();
		if self.collaborator_sent.as_ref() != Some(&current) {
			self.plugin_manager.broadcast_collaborator(current.clone());
			self.collaborator_sent = Some(current);
		}
	}

	/// Streams new in-scope request/response pairs to passive plugins, bounded per frame so a large
	/// backlog doesn't stall the UI.
	fn feed_plugins(&mut self) {
		if self.plugin_manager.plugins.iter().all(|plugin| !plugin.is_running()) {
			self.plugins_processed = self.traffic.len();
			return;
		}
		if self.plugins_processed > self.traffic.len() { self.plugins_processed = 0; }
		if self.plugins_processed == self.traffic.len() { return; }
		self.ensure_response_pairs();
		const BUDGET: usize = 20;
		let mut sent = 0usize;
		let mut index = self.plugins_processed;
		while index < self.traffic.len() {
			let cur = index;
			index += 1;
			let entry = &self.traffic[cur];
			if entry.kind != "Response" { continue; }
			let Some(request) = self.response_pairs[cur] else { continue; };
			let req = &self.traffic[request];
			let (method, host, port, endpoint) = Self::request_columns(req);
			if host == "—" { continue; }
			let scheme = req.scheme.unwrap_or("http");
			let path_only = endpoint.split(['?', '#']).next().unwrap_or("/");
			if !self.scope.contains_url(scheme, &host, port, path_only) { continue; }
			let url = format!("{}{}", site_name(scheme, &host, port), endpoint);
			let status = entry.detail.lines().next().and_then(|line| line.split_whitespace().nth(1)).and_then(|code| code.parse().ok());
			let exchange = plugins::HttpExchange { method, url, host, status, request: req.detail.clone(), response: Some(entry.detail.clone()) };
			self.plugin_manager.broadcast_traffic(&exchange);
			sent += 1;
			if sent >= BUDGET { break; }
		}
		self.plugins_processed = index;
	}

	/// Drains everything plugins have sent since the last frame and applies it to the app.
	fn drain_plugin_messages(&mut self) {
		let mut events = Vec::new();
		while let Ok(event) = self.plugin_manager.inbound_rx.try_recv() { events.push(event); }
		for event in events {
			match event {
				plugins::PluginInbound::Disconnected { id } => self.plugin_manager.handle_disconnect(id),
				plugins::PluginInbound::Activity { id, kind, text, detail } => {
					if let Some(plugin) = self.plugin_manager.get_mut(id) { plugin.push_activity_detail(kind, text, detail); }
				}
				plugins::PluginInbound::Message { id, message } => self.handle_plugin_message(id, message),
			}
		}
	}

	fn handle_plugin_message(&mut self, id: u64, message: plugins::PluginMessage) {
		match message {
			plugins::PluginMessage::Ready { name, version, capabilities, actions, ui_title } => {
				let is_active = capabilities.iter().any(|c| c == plugins::capability::ACTIVE);
				if let Some(plugin) = self.plugin_manager.get_mut(id) {
					if !name.is_empty() { plugin.name = name; }
					plugin.capabilities = capabilities;
					plugin.actions = actions;
					plugin.ui_title = ui_title;
					plugin.status = plugins::PluginStatus::Running;
					plugin.push_activity(plugins::ActivityKind::Info, format!("ready (v{version})"));
				}
				self.plugin_manager.set_active(id, is_active);
				let collaborator = self.current_collaborator_url();
				self.plugin_manager.send_collaborator(id, collaborator);
			}
			plugins::PluginMessage::Log { level, message, detail } => {
				let kind = if level.eq_ignore_ascii_case("error") || level.eq_ignore_ascii_case("stderr") { plugins::ActivityKind::Error } else { plugins::ActivityKind::Log };
				let detail_text = detail.filter(|d| !d.is_empty());
				if let Some(plugin) = self.plugin_manager.get_mut(id) { plugin.push_activity_detail(kind, message, detail_text); }
			}
			plugins::PluginMessage::Issue { title, detail, severity, cwe } => {
				let plugin_name = self.plugin_manager.plugins.iter().find(|p| p.id == id).map(|p| p.name.clone()).unwrap_or_default();
				if let Some(plugin) = self.plugin_manager.get_mut(id) {
					let detail_text = if detail.is_empty() { None } else { Some(detail.clone()) };
					plugin.push_activity_detail(plugins::ActivityKind::Issue, format!("{} [{}]", title, if severity.is_empty() { "info" } else { &severity }), detail_text);
				}
				let issue_id = self.new_issue(None);
				if let Some(issue) = self.issues.iter_mut().find(|issue| issue.id == issue_id) {
					issue.name = title;
					issue.detail = if detail.is_empty() { format!("Reported by plugin \"{plugin_name}\"") } else { format!("{detail}\n\nReported by plugin \"{plugin_name}\"") };
					issue.cwe = cwe;
					issue.severity = parse_issue_severity(&severity);
				}
			}
			plugins::PluginMessage::Resource { kind, value, detail } => {
				if let Some(plugin) = self.plugin_manager.get_mut(id) {
					let detail_text = if detail.is_empty() { None } else { Some(detail.clone()) };
					plugin.push_activity_detail(plugins::ActivityKind::Resource, format!("{kind}: {value}"), detail_text);
				}
				let kind = resource_kind_from_tag(&kind);
				let key = (kind, value.clone());
				if !self.resource_index.contains_key(&key) && self.resources.len() < self.settings.max_resources {
					self.resource_index.insert(key, self.resources.len());
					self.resources.push(Resource { kind, value, detail, sources: Vec::new() });
				}
			}
			plugins::PluginMessage::ActionResult { seq: _, message, repeater } => {
				if let Some(plugin) = self.plugin_manager.get_mut(id) {
					let note = if repeater.is_empty() { message.clone() } else { format!("{} (+{} repeater request(s))", message, repeater.len()) };
					plugin.push_activity(plugins::ActivityKind::Action, if note.is_empty() { "action result".to_owned() } else { note });
				}
				for request in repeater {
					let scheme = if request.url.starts_with("https") { "https" } else { "http" }.to_owned();
					self.push_repeater_tab(request.title, scheme, request.request);
				}
				if !message.is_empty() { self.status = message; }
			}
			// mutate_result is routed directly to the active bridge by the reader thread, so it does
			// not reach here; this arm only keeps the match exhaustive.
			plugins::PluginMessage::MutateResult { .. } => {}
			plugins::PluginMessage::Ui { components } => {
				if let Some(plugin) = self.plugin_manager.get_mut(id) { plugin.ui = components; }
			}
		}
	}

	fn show_plugins(&mut self, ctx: &egui::Context) {
		egui::CentralPanel::default().show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.heading("Plugins");
				ui.weak("Extend RustSuite with out-of-process plugins in Rust, Go, Python or any language that speaks the stdio JSON protocol.");
			});
			ui.separator();
			ui.horizontal(|ui| {
				ui.label("Add plugin:");
				ui.add(egui::TextEdit::singleline(&mut self.plugin_add_path).desired_width(300.0).hint_text("path to plugin.json (or an executable)"));
				if ui.button("Browse…").on_hover_text("Find a plugin on disk").clicked() {
					let start = if !self.plugin_add_path.trim().is_empty() {
						let candidate = std::path::PathBuf::from(self.plugin_add_path.trim());
						if candidate.is_dir() { candidate } else { candidate.parent().map(std::path::Path::to_path_buf).unwrap_or_else(default_browse_dir) }
					} else {
						default_browse_dir()
					};
					self.plugin_browser_dir = Some(start);
				}
				if ui.button("Add").clicked() {
					let path = std::path::PathBuf::from(self.plugin_add_path.trim());
					if !self.plugin_add_path.trim().is_empty() {
						match self.plugin_manager.add(&path) {
							Ok(id) => { self.selected_plugin = Some(id); self.plugin_add_path.clear(); self.status = "Plugin added".to_owned(); }
							Err(error) => self.status = format!("Add plugin failed: {error}"),
						}
					}
				}
			});
			ui.separator();
			egui::SidePanel::left("plugins_list").resizable(true).default_width(260.0).show_inside(ui, |ui| {
				ui.strong("Loaded");
				if self.plugin_manager.plugins.is_empty() {
					ui.weak("No plugins yet.");
				}
				let ids: Vec<u64> = self.plugin_manager.plugins.iter().map(|p| p.id).collect();
				for id in ids {
					let Some((name, status, enabled)) = self.plugin_manager.plugins.iter()
						.find(|p| p.id == id)
						.map(|plugin| (plugin.name.clone(), plugin.status.clone(), plugin.enabled))
					else { continue };
					ui.horizontal(|ui| {
						let dot = match status { plugins::PluginStatus::Running => egui::Color32::from_rgb(102, 187, 106), plugins::PluginStatus::Starting => egui::Color32::from_rgb(255, 193, 7), plugins::PluginStatus::Error(_) => egui::Color32::from_rgb(239, 83, 80), plugins::PluginStatus::Stopped => egui::Color32::GRAY };
						let (marker, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
						ui.painter().circle_filled(marker.center(), 4.0, dot);
						if ui.selectable_label(self.selected_plugin == Some(id), &name).clicked() { self.selected_plugin = Some(id); }
					});
					let _ = enabled;
				}
			});
			egui::CentralPanel::default().show_inside(ui, |ui| {
				let Some(id) = self.selected_plugin else { ui.weak("Select a plugin, or add one above."); return; };
				let Some(idx) = self.plugin_manager.plugins.iter().position(|p| p.id == id) else { self.selected_plugin = None; return; };
				let (name, enabled, status, caps, ui_title, command) = {
					let plugin = &self.plugin_manager.plugins[idx];
					(plugin.name.clone(), plugin.enabled, plugin.status.clone(), plugin.capabilities.join(", "), plugin.ui_title.clone(), plugin.manifest.command.join(" "))
				};
				ui.horizontal(|ui| {
					ui.heading(&name);
					match &status {
						plugins::PluginStatus::Running => { ui.colored_label(egui::Color32::from_rgb(102, 187, 106), "running"); }
						plugins::PluginStatus::Starting => { ui.colored_label(egui::Color32::from_rgb(255, 193, 7), "starting"); }
						plugins::PluginStatus::Error(error) => { ui.colored_label(egui::Color32::from_rgb(239, 83, 80), format!("error: {error}")); }
						plugins::PluginStatus::Stopped => { ui.weak("stopped"); }
					}
				});
				ui.weak(format!("command: {command}"));
				if !caps.is_empty() { ui.weak(format!("capabilities: {caps}")); }
				// Capture the clicks, then apply them in the panel body — mutating the plugin list
				// inside the horizontal closure would leave `idx` stale for the rest of the render.
				let mut toggle_to: Option<bool> = None;
				let mut restart = false;
				let mut remove = false;
				let mut stop = false;
				let running = matches!(status, plugins::PluginStatus::Running);
				ui.horizontal(|ui| {
					let mut toggled = enabled;
					if ui.toggle_value(&mut toggled, if enabled { "Enabled" } else { "Disabled" }).changed() { toggle_to = Some(toggled); }
					if ui.add_enabled(running, egui::Button::new("Stop")).on_hover_text("Ask the plugin to abort its current run (scan / brute-force). It stays loaded.").clicked() { stop = true; }
					if ui.button("Restart").clicked() { restart = true; }
					if ui.button("Remove").clicked() { remove = true; }
				});
				if remove {
					self.plugin_manager.remove(id);
					self.selected_plugin = None;
					return;
				}
				if stop { self.plugin_manager.cancel(id); }
				if let Some(on) = toggle_to {
					if on { self.plugin_manager.enable(id); } else { self.plugin_manager.disable(id); }
				}
				if restart { self.plugin_manager.disable(id); self.plugin_manager.enable(id); }
				ui.separator();
				// The plugin's own declarative UI tab (rendered host-side from the components it sent).
				if ui_title.is_some() || self.plugin_manager.plugins[idx].ui.iter().count() > 0 {
					if let Some(title) = &ui_title { ui.strong(title); }
					let components = self.plugin_manager.plugins[idx].ui.clone();
					let mut ui_event: Option<(String, String)> = None;
					egui::ScrollArea::vertical().max_height(240.0).auto_shrink([false, true]).id_salt("plugin_ui_scroll").show(ui, |ui| {
					for component in &components {
						match component {
							plugins::UiComponent::Heading { text } => { ui.heading(text); }
							plugins::UiComponent::Label { text } => { ui.label(text); }
							plugins::UiComponent::Separator => { ui.separator(); }
							plugins::UiComponent::Button { id: cid, text } => { if ui.button(text).clicked() { ui_event = Some((cid.clone(), String::new())); } }
							plugins::UiComponent::TextInput { id: cid, label, value } => {
								let mut value = value.clone();
								ui.horizontal(|ui| {
									ui.label(label);
									if ui.add(egui::TextEdit::singleline(&mut value).desired_width(240.0)).lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
										ui_event = Some((cid.clone(), value.clone()));
									}
								});
							}
						}
					}
					});
					if let Some((component, value)) = ui_event { self.plugin_manager.send_ui_event(id, &component, &value); }
					ui.separator();
				}
				// Per-plugin activity log: what it modified, detected and logged.
				let activity = &self.plugin_manager.plugins[idx].activity;
				let (mut issues, mut resources, mut mods) = (0usize, 0usize, 0usize);
				for entry in activity {
					match entry.kind {
						plugins::ActivityKind::Issue => issues += 1,
						plugins::ActivityKind::Resource => resources += 1,
						plugins::ActivityKind::Rewrite | plugins::ActivityKind::Drop => mods += 1,
						_ => {}
					}
				}
				ui.horizontal(|ui| {
					ui.strong("Activity");
					ui.weak(format!("{} entries · {issues} issues · {resources} resources · {mods} modifications  \u{2014}  click a \u{25b8} row to see its request / response / content", activity.len()));
				});
				ui.horizontal(|ui| {
					for (label, filter) in [("All", PluginActivityFilter::All), ("Detections", PluginActivityFilter::Detections), ("Modifications", PluginActivityFilter::Modifications), ("Logs", PluginActivityFilter::Logs)] {
						if ui.selectable_label(self.plugin_activity_filter == filter, label).clicked() { self.plugin_activity_filter = filter; }
					}
				});
				let filter = self.plugin_activity_filter;
				let shown_cap = self.settings.plugin_log_cap.max(1);
				egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
					let activity = &self.plugin_manager.plugins[idx].activity;
					let filtered: Vec<&plugins::PluginActivity> = activity.iter().filter(|entry| match filter {
						PluginActivityFilter::All => true,
						PluginActivityFilter::Detections => entry.kind.is_detection(),
						PluginActivityFilter::Modifications => entry.kind.is_modification(),
						PluginActivityFilter::Logs => matches!(entry.kind, plugins::ActivityKind::Log | plugins::ActivityKind::Info | plugins::ActivityKind::Error),
					}).collect();
					let start = filtered.len().saturating_sub(shown_cap);
					if filtered.is_empty() { ui.weak("No activity for this filter yet."); }
					for (row, entry) in filtered[start..].iter().enumerate() {
						let clock = chrono::Local.timestamp_millis_opt(entry.time_ms).single().map(|t| t.format("%H:%M:%S").to_string()).unwrap_or_default();
						let header = egui::RichText::new(format!("{clock}  [{}]  {}", entry.kind.label(), entry.text)).monospace().size(12.0).color(activity_color(entry.kind));
						match &entry.detail {
							Some(detail) => {
								egui::CollapsingHeader::new(header).id_salt((idx, start + row, entry.time_ms)).show(ui, |ui| {
									ui.horizontal(|ui| {
										if ui.small_button("Copy").clicked() { ui.ctx().copy_text(detail.clone()); }
										ui.weak(format!("{} chars \u{2014} select to copy, scroll to read all", detail.len()));
									});
									egui::ScrollArea::vertical().max_height(400.0).id_salt((idx, start + row, entry.time_ms, "detail")).show(ui, |ui| {
										let mut body = detail.clone();
										ui.add(egui::TextEdit::multiline(&mut body).code_editor().desired_width(f32::INFINITY).desired_rows(12).interactive(true));
									});
								});
							}
							None => { ui.label(header); }
						}
					}
				});
			});
		});
		self.show_plugin_browser(ctx);
	}

	/// A small built-in file browser to find a plugin on disk (no native dialog dependency). Picking
	/// a `plugin.json`, an executable, or a folder containing a `plugin.json` loads it.
	fn show_plugin_browser(&mut self, ctx: &egui::Context) {
		let Some(dir) = self.plugin_browser_dir.clone() else { return; };
		let mut open = true;
		let mut navigate: Option<std::path::PathBuf> = None;
		let mut add: Option<std::path::PathBuf> = None;
		egui::Window::new("Browse for a plugin").open(&mut open).resizable(true).default_width(560.0).default_height(440.0).show(ctx, |ui| {
			ui.horizontal(|ui| {
				if ui.button("⬆ Up").clicked() { if let Some(parent) = dir.parent() { navigate = Some(parent.to_path_buf()); } }
				if ui.button("🏠 Home").clicked() { navigate = Some(default_browse_dir()); }
				if ui.button("Use this folder").on_hover_text("Load the folder as a plugin (needs a plugin.json inside)").clicked() { add = Some(dir.clone()); }
			});
			ui.add(egui::Label::new(egui::RichText::new(dir.display().to_string()).monospace().color(MID_TEXT_DIM)).truncate());
			ui.weak("Pick a plugin.json or an executable. Folders open on click.");
			ui.separator();
			egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
				match list_plugin_dir(&dir) {
					Ok(entries) => {
						if entries.is_empty() { ui.weak("(empty)"); }
						for (name, path, is_dir) in entries {
							if is_dir {
								if ui.add_sized([ui.available_width(), 22.0], egui::Button::new(format!("📁  {name}")).frame(false)).clicked() {
									navigate = Some(path);
								}
							} else {
								let manifest = name.eq_ignore_ascii_case("plugin.json");
								let label = if manifest { format!("📄  {name}   (manifest)") } else { format!("📄  {name}") };
								let color = if manifest { MID_ACCENT } else { MID_TEXT };
								if ui.add_sized([ui.available_width(), 22.0], egui::Button::new(egui::RichText::new(label).color(color)).frame(false)).clicked() {
									add = Some(path);
								}
							}
						}
					}
					Err(error) => { ui.colored_label(egui::Color32::from_rgb(239, 83, 80), format!("Cannot read folder: {error}")); }
				}
			});
		});
		if let Some(path) = navigate {
			self.plugin_browser_dir = Some(path);
			return;
		}
		if let Some(path) = add {
			match self.plugin_manager.add(&path) {
				Ok(id) => { self.selected_plugin = Some(id); self.status = format!("Loaded plugin from {}", path.display()); self.plugin_browser_dir = None; }
				Err(error) => self.status = format!("Add plugin failed: {error}"),
			}
			return;
		}
		if !open { self.plugin_browser_dir = None; }
	}

	/// Module chooser (Configuration → Modules, and shown for a new project). Core tabs are always
	/// on; the rest are toggled per project and saved with it.
	fn show_modules(&mut self, ctx: &egui::Context) {
		if !self.modules_open { return; }
		let has_project = self.project_path.is_some();
		let mut open = true;
		let mut accept = false;
		let mut cancel = false;
		egui::Window::new("Modules").collapsible(false).resizable(false).default_width(320.0).open(&mut open).show(ctx, |ui| {
			ui.weak("Choose which modules (tabs) are active. Core modules are always on.");
			ui.add_space(6.0);
			ui.label(egui::RichText::new("Always on").strong());
			for tab in [AppTab::History, AppTab::Scope, AppTab::Intercept] {
				let mut on = true;
				ui.add_enabled(false, egui::Checkbox::new(&mut on, tab.module_name()));
			}
			ui.add_space(6.0);
			ui.label(egui::RichText::new("Optional").strong());
			for tab in AppTab::OPTIONAL {
				let mut on = self.modules_draft.contains(&tab);
				if ui.checkbox(&mut on, tab.module_name()).changed() {
					if on {
						if !self.modules_draft.contains(&tab) { self.modules_draft.push(tab); }
					} else {
						self.modules_draft.retain(|t| *t != tab);
					}
				}
			}
			ui.add_space(6.0);
			ui.horizontal(|ui| {
				if ui.button("Enable all").clicked() { self.modules_draft = AppTab::OPTIONAL.to_vec(); }
				if ui.button("Disable all").clicked() { self.modules_draft.clear(); }
			});
			ui.weak(if has_project { "Saved with the project on Accept." } else { "No project loaded — this applies to the current session only." });
			ui.separator();
			ui.horizontal(|ui| {
				if ui.button("Accept").clicked() { accept = true; }
				if ui.button("Cancel").clicked() { cancel = true; }
			});
		});
		// Keyboard: Enter accepts, Esc cancels (no text fields in this dialog to conflict with).
		let (enter, escape) = dialog_keys(ctx);
		if enter { accept = true; }
		if escape { cancel = true; }
		if accept {
			self.enabled_modules = self.modules_draft.clone();
			if !self.module_enabled(self.active_tab) { self.active_tab = AppTab::History; }
			self.modules_open = false;
		} else if cancel || !open {
			self.modules_open = false;
		}
	}

	/// The Settings window: every operational knob that used to be hardcoded, grouped by area.
	/// Edits land in `self.settings`; `sync_settings` publishes them each frame.
	fn show_settings(&mut self, ctx: &egui::Context) {
		if !self.settings_open { return; }
		let mut open = self.settings_open;
		egui::Window::new("⚙ Settings").open(&mut open).resizable(true).default_width(560.0).vscroll(true).show(ctx, |ui| {
			self.settings_body_ui(ui, true);
		});
		if dialog_keys(ctx).1 { open = false; }  // Esc closes
		self.settings_open = open;
	}

	/// The operational-settings editor body (limits, timeouts, endpoints, detection rules), reused by
	/// the standalone Settings window and the Global Configuration hub. Edits `self.settings` live.
	/// `show_reset` draws the "Reset to defaults" button (the hub puts that in Save / Load instead).
	fn settings_body_ui(&mut self, ui: &mut egui::Ui, show_reset: bool) {
			let s = &mut self.settings;
			if show_reset {
				if ui.button("Reset to defaults").clicked() { *s = Settings::default(); }
				ui.separator();
			}

			egui::CollapsingHeader::new("Limits").default_open(true).show(ui, |ui| {
				egui::Grid::new("set_limits").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
					let row = |ui: &mut egui::Ui, label: &str, value: &mut usize, min: usize, max: usize, hint: &str| {
						ui.label(label).on_hover_text(hint);
						ui.add(egui::DragValue::new(value).range(min..=max).speed(1));
						ui.end_row();
					};
					row(ui, "Max response body analysed (bytes)", &mut s.miner_body_cap, 1024, 100_000_000, "Miner reads at most this many bytes of each response body.");
					row(ui, "Tech-detection scan window (bytes)", &mut s.miner_scan_cap, 1024, 100_000_000, "Technology fingerprinting scans at most this many bytes of the body.");
					row(ui, "Max resources kept", &mut s.max_resources, 100, 1_000_000, "Upper bound on recon items held in the Miner.");
					row(ui, "Max technologies kept", &mut s.max_technologies, 50, 100_000, "Upper bound on detected technologies.");
					row(ui, "Max sources per item", &mut s.max_sources_per_item, 1, 1000, "How many source requests are recorded per resource/technology.");
					row(ui, "Miner chunk per frame", &mut s.miner_chunk, 1, 1000, "In-scope responses mined per UI frame (higher = faster fill, more work per frame).");
					row(ui, "Max HTTP header size (bytes)", &mut s.http_head_limit, 4096, 16_000_000, "Requests with a header block larger than this are rejected.");
					row(ui, "crt.sh results kept", &mut s.crtsh_result_cap, 1, 100_000, "Subdomains kept from a crt.sh lookup.");
					row(ui, "Plugin log lines kept", &mut s.plugin_log_cap, 10, 100_000, "Rolling log size per plugin.");
				});
			});

			egui::CollapsingHeader::new("Timeouts (ms)").default_open(true).show(ui, |ui| {
				egui::Grid::new("set_timeouts").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
					ui.label("Active plugin rewrite timeout").on_hover_text("How long the proxy waits for an active plugin to reply before forwarding the request unchanged.");
					ui.add(egui::DragValue::new(&mut s.plugin_mutate_timeout_ms).range(50..=60_000));
					ui.end_row();
					ui.label("Webhooker poll window");
					ui.add(egui::DragValue::new(&mut s.webhook_poll_deadline_ms).range(100..=60_000));
					ui.end_row();
					ui.label("Webhooker per-request timeout");
					ui.add(egui::DragValue::new(&mut s.webhook_poll_timeout_ms).range(50..=60_000));
					ui.end_row();
				});
			});

			egui::CollapsingHeader::new("Identity & endpoints").default_open(true).show(ui, |ui| {
				egui::Grid::new("set_endpoints").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
					let text = |ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str| {
						ui.label(label).on_hover_text(hint);
						ui.add(egui::TextEdit::singleline(value).desired_width(260.0));
						ui.end_row();
					};
					text(ui, "User-Agent", &mut s.user_agent, "Sent on RustSuite's own outbound requests (crt.sh, NVD, CWE, webhook.site).");
					text(ui, "NVD API base", &mut s.nvd_api, "CVE lookup endpoint (NVD 2.0 or a compatible mirror).");
					text(ui, "NVD API key", &mut s.nvd_api_key, "Optional. Raises NVD rate limits; sent as the apiKey header.");
					text(ui, "crt.sh base URL", &mut s.crtsh_url, "Subdomain discovery source.");
					text(ui, "CWE (MITRE) base URL", &mut s.cwe_url, "Resolves CWE names on issues.");
					text(ui, "webhook.site base URL", &mut s.webhook_base, "Out-of-band interaction server for the Webhooker.");
					text(ui, "Browser binary (optional)", &mut s.browser_path, "Path to Chrome/Chromium/Edge/Brave for the \"Open proxied browser\" button. Empty = auto-detect.");
				});
			});

			egui::CollapsingHeader::new("Detection — custom secret rules").default_open(false).show(ui, |ui| {
				ui.weak("Added on top of the built-in secret patterns. Each is a regex matched against response bodies; a valid regex is required.");
				let mut remove: Option<usize> = None;
				for (index, rule) in s.custom_secret_rules.iter_mut().enumerate() {
					ui.horizontal(|ui| {
						ui.add(egui::TextEdit::singleline(&mut rule.name).hint_text("name").desired_width(120.0));
						let valid = regex::Regex::new(&rule.pattern).is_ok();
						let edit = egui::TextEdit::singleline(&mut rule.pattern).hint_text("regex pattern").desired_width(240.0)
							.text_color(if valid { ui.visuals().text_color() } else { egui::Color32::from_rgb(239, 83, 80) });
						ui.add(edit);
						if ui.button("✕").clicked() { remove = Some(index); }
					});
				}
				if let Some(index) = remove { s.custom_secret_rules.remove(index); }
				if ui.button("➕ Add rule").clicked() { s.custom_secret_rules.push(SecretRule { name: "custom".to_owned(), pattern: String::new() }); }
			});
	}

	/// Keyboard-shortcut configuration (Configuration → Hotkeys). Click a shortcut to rebind it; the
	/// next key press with its modifiers becomes the binding (Esc cancels).
	/// While a hotkey rebind is in progress, the next key press (with its modifiers) becomes the
	/// shortcut. Shared by the standalone Hotkeys window and the Global Configuration hub.
	fn process_hotkey_capture(&mut self, ctx: &egui::Context) {
		if let Some(action) = self.hotkey_capture {
			let event = ctx.input(|input| input.events.iter().rev().find_map(|event| match event {
				egui::Event::Key { key, pressed: true, modifiers, .. } => Some((*key, *modifiers)),
				_ => None,
			}));
			if let Some((key, modifiers)) = event {
				if key != egui::Key::Escape {
					let hotkey = Hotkey { ctrl: modifiers.ctrl || modifiers.command, shift: modifiers.shift, alt: modifiers.alt, key: key.name().to_owned() };
					self.settings.hotkeys.insert(action.id().to_owned(), hotkey);
				}
				self.hotkey_capture = None;
				ctx.input_mut(|input| input.events.retain(|event| !matches!(event, egui::Event::Key { .. })));
			}
		}
	}

	fn show_hotkeys(&mut self, ctx: &egui::Context) {
		if !self.hotkeys_open { return; }
		self.process_hotkey_capture(ctx);
		let mut open = self.hotkeys_open;
		egui::Window::new("Hotkeys").open(&mut open).resizable(true).default_width(480.0).vscroll(true).show(ctx, |ui| {
			self.hotkeys_body_ui(ui);
		});
		if self.hotkey_capture.is_none() && dialog_keys(ctx).1 { open = false; }  // Esc closes
		self.hotkeys_open = open;
		if !open { self.hotkey_capture = None; }
	}

	/// The hotkey table body, reused by the Hotkeys window and the Global Configuration hub.
	fn hotkeys_body_ui(&mut self, ui: &mut egui::Ui) {
		let s = &mut self.settings;
		let capture = &mut self.hotkey_capture;
		// Count labels to flag shortcuts shared by more than one action.
		let mut counts: HashMap<String, usize> = HashMap::new();
		for action in HotkeyAction::ALL {
			let binding = s.hotkeys.get(action.id()).cloned().unwrap_or_else(|| action.default_binding());
			*counts.entry(binding.label()).or_default() += 1;
		}
		egui::Grid::new("hotkeys_grid").num_columns(3).striped(true).spacing([10.0, 6.0]).show(ui, |ui| {
			for action in HotkeyAction::ALL {
				let binding = s.hotkeys.get(action.id()).cloned().unwrap_or_else(|| action.default_binding());
				let capturing = *capture == Some(action);
				let duplicate = counts.get(&binding.label()).copied().unwrap_or(0) > 1;
				ui.horizontal(|ui| {
					ui.label(action.label()).on_hover_text(format!("Scope: {}", action.scope()));
					if duplicate { ui.colored_label(egui::Color32::from_rgb(0xF2, 0xC1, 0x4E), "⚠").on_hover_text("Shared with another action (fine when they're in different tabs)"); }
				});
				let text = if capturing { "press keys…".to_owned() } else { binding.label() };
				let mut button = egui::Button::new(egui::RichText::new(text).monospace());
				if capturing { button = button.fill(ACCENT_BLUE); }
				if ui.add_sized([160.0, 22.0], button).clicked() { *capture = Some(action); }
				if ui.button("Default").clicked() { s.hotkeys.remove(action.id()); }
				ui.end_row();
			}
		});
		ui.add_space(8.0);
		ui.separator();
		if ui.button("Reset all to defaults").clicked() { s.hotkeys.clear(); }
	}

	fn show_miner(&mut self, ctx: &egui::Context) {
		egui::CentralPanel::default().show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.heading("Miner");
				ui.weak("Recon material and passively-detected technologies from in-scope responses.");
				ui.weak("· drag the dividers to resize each section");
			});
			ui.separator();
			// Each section lives in its own resizable panel so the user controls how much room the
			// technology table, the CVE detail and the resource list get. Dividers are draggable.
			egui::TopBottomPanel::top("miner_tech_panel")
				.resizable(true)
				.default_height(200.0)
				.min_height(60.0)
				.show_inside(ui, |ui| self.show_tech_section(ui));
			let show_cve = matches!(self.selected_tech, Some(i) if i < self.technologies.len());
			if !matches!(self.selected_tech, None) && !show_cve { self.selected_tech = None; }
			if show_cve {
				egui::TopBottomPanel::top("miner_cve_panel")
					.resizable(true)
					.default_height(260.0)
					.min_height(80.0)
					.show_inside(ui, |ui| {
						if let Some(index) = self.selected_tech { self.show_cve_detail(ui, index); }
					});
			}
			egui::CentralPanel::default().show_inside(ui, |ui| self.show_resources_body(ui));
		});
	}

	/// Renders the passive technology/version table. Fills whatever height its (resizable) panel is
	/// given; selecting a row opens the CVE panel rendered separately by `show_miner`.
	fn show_tech_section(&mut self, ui: &mut egui::Ui) {
		ui.horizontal(|ui| {
			ui.strong(format!("Technologies & versions ({})", self.technologies.len()));
			ui.weak("· passive · click a row for CVEs");
		});
		if self.scope.include.is_empty() {
			ui.colored_label(egui::Color32::from_rgb(255, 193, 7), "Nothing is in scope yet — technologies are fingerprinted only from in-scope responses.");
			return;
		}
		if self.technologies.is_empty() {
			ui.weak("No technologies detected yet. They surface passively from response headers (Server, X-Powered-By, Set-Cookie, …) and markup (meta generator, versioned JS/CSS assets).");
			return;
		}
		let mut pick: Option<usize> = None;
		let mut rows: Vec<usize> = (0..self.technologies.len()).collect();
		rows.sort_by(|&a, &b| {
			let ta = &self.technologies[a];
			let tb = &self.technologies[b];
			(ta.category as u8).cmp(&(tb.category as u8))
				.then_with(|| ta.name.to_lowercase().cmp(&tb.name.to_lowercase()))
				.then_with(|| ta.version.cmp(&tb.version))
		});
		egui::ScrollArea::vertical().id_salt("tech_table").auto_shrink([false, false]).show(ui, |ui| {
			egui::Grid::new("tech_grid").striped(true).num_columns(5).show(ui, |ui| {
				for heading in ["Category", "Technology", "Version", "Seen", "Evidence"] { ui.strong(heading); }
				ui.end_row();
				for &i in &rows {
					let tech = &self.technologies[i];
					let selected = self.selected_tech == Some(i);
					if ui.selectable_label(selected, egui::RichText::new(tech.category.label()).color(tech.category.color())).clicked() { pick = Some(i); }
					if ui.selectable_label(selected, egui::RichText::new(&tech.name).monospace().strong()).clicked() { pick = Some(i); }
					let version = tech.version.clone().unwrap_or_else(|| "—".to_owned());
					if ui.selectable_label(selected, egui::RichText::new(version).monospace().color(egui::Color32::LIGHT_BLUE)).clicked() { pick = Some(i); }
					ui.label(format!("{}", tech.sources.len()));
					ui.add(egui::Label::new(egui::RichText::new(&tech.evidence).weak().monospace()).truncate());
					ui.end_row();
				}
			});
		});
		if let Some(i) = pick {
			self.selected_tech = if self.selected_tech == Some(i) { None } else { Some(i) };
		}
	}

	/// CVE/vulnerability panel for a selected technology: cross-source reference links (always
	/// available) plus a live NVD lookup for the detected version.
	fn show_cve_detail(&mut self, ui: &mut egui::Ui, index: usize) {
		let tech = self.technologies[index].clone();
		let query = match &tech.version {
			Some(version) => format!("{} {}", tech.name, version),
			None => tech.name.clone(),
		};
		ui.separator();
		let mut close = false;
		let mut retry = false;
		ui.horizontal(|ui| {
			ui.strong(format!("Vulnerabilities — {}", tech.name));
			match &tech.version {
				Some(version) => { ui.colored_label(egui::Color32::LIGHT_BLUE, version); }
				None => { ui.weak("(no version detected — results may be broad)"); }
			}
			if ui.button("✕ close").clicked() { close = true; }
		});
		let encoded = url_query_encode(&query);
		ui.horizontal_wrapped(|ui| {
			ui.label("Reference search:");
			ui.hyperlink_to("NVD", format!("https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query={encoded}"));
			ui.hyperlink_to("MITRE / CVE.org", format!("https://www.cve.org/CVERecord/SearchResults?query={encoded}"));
			ui.hyperlink_to("Exploit-DB", format!("https://www.exploit-db.com/search?q={encoded}"));
			ui.hyperlink_to("GitHub advisories", format!("https://github.com/advisories?query={encoded}"));
			ui.hyperlink_to("GitHub PoCs", format!("https://github.com/search?q={encoded}%20CVE&type=repositories"));
			ui.hyperlink_to("OSV", format!("https://osv.dev/list?q={encoded}"));
			ui.hyperlink_to("Snyk", format!("https://security.snyk.io/vuln?search={encoded}"));
		});
		let cached = self.cve_cache.get(&query).cloned();
		match cached {
			None => {
				if !self.cve_pending.contains(&query) {
					self.cve_pending.insert(query.clone());
					let _ = self.cve_tx.send(CveLookupCommand { query: query.clone() });
				}
				ui.horizontal(|ui| { ui.spinner(); ui.weak("Querying the NVD CVE database…"); });
			}
			Some(Err(error)) => {
				ui.colored_label(egui::Color32::from_rgb(239, 83, 80), format!("NVD lookup failed: {error}"));
				if ui.button("Retry").clicked() { retry = true; }
			}
			Some(Ok(cves)) => {
				if cves.is_empty() {
					ui.weak("No CVEs matched on NVD for this query. The reference links above cover broader sources (Exploit-DB, GitHub, Snyk, OSV).");
				} else {
					ui.weak(format!("{} CVE(s) from NVD, highest CVSS first:", cves.len()));
					egui::ScrollArea::vertical().id_salt("cve_list").auto_shrink([false, false]).show(ui, |ui| {
						egui::Grid::new("cve_grid").striped(true).num_columns(4).show(ui, |ui| {
							for heading in ["CVE", "Severity", "Published", "Description"] { ui.strong(heading); }
							ui.end_row();
							for cve in &cves {
								ui.hyperlink_to(egui::RichText::new(&cve.id).monospace(), &cve.url);
								let severity_text = match cve.score {
									Some(score) => format!("{} {score:.1}", if cve.severity.is_empty() { "CVSS" } else { &cve.severity }),
									None => if cve.severity.is_empty() { "—".to_owned() } else { cve.severity.clone() },
								};
								ui.colored_label(cvss_color(cve.score, &cve.severity), severity_text);
								ui.label(egui::RichText::new(if cve.published.is_empty() { "—" } else { &cve.published }).weak());
								ui.add(egui::Label::new(cve.summary.as_str()).wrap());
								ui.end_row();
							}
						});
					});
				}
			}
		}
		if retry { self.cve_cache.remove(&query); }
		if close { self.selected_tech = None; }
	}

	fn show_endpoints_view(&mut self, ui: &mut egui::Ui, analysis: &ScopeAnalysis, request_action: &mut Option<RequestAction>) {
		let discovered = analysis.endpoints.iter().filter(|endpoint| endpoint.discovered.is_some()).count();
		ui.weak(format!("{} unique endpoints ({discovered} discovered by the spider, shown in italics). Click a row to see its latest request.", analysis.endpoints.len()));
		egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
			egui::Grid::new("scope_endpoints").striped(true).show(ui, |ui| {
				for heading in ["Host", "Path", "Methods", "Status", "Hits", "Params"] { ui.strong(heading); }
				ui.end_row();
				for endpoint in &analysis.endpoints {
					if let Some(url) = &endpoint.discovered {
						let selected = self.selected_discovered.as_ref() == Some(url);
						let style = |text: String| egui::RichText::new(text).italics().color(DISCOVERED_TEXT);
						let values = [
							style(endpoint.site.clone()),
							style(endpoint.path.clone()),
							style("—".to_owned()),
							style("not requested".to_owned()),
							style("0".to_owned()),
							style(endpoint.params.iter().cloned().collect::<Vec<_>>().join(", ")),
						];
						for value in values {
							let cell = ui.selectable_label(selected, value);
							if cell.clicked() { self.select_discovered(url); }
							Self::url_menu(&cell, url, request_action);
						}
						ui.end_row();
						continue;
					}
					let Some(latest) = endpoint.latest else { continue; };
					let selected = self.selected == Some(latest);
					let statuses = endpoint.statuses.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
					let values = [
						egui::RichText::new(&endpoint.site),
						egui::RichText::new(&endpoint.path),
						egui::RichText::new(endpoint.methods.iter().cloned().collect::<Vec<_>>().join(", ")),
						egui::RichText::new(if statuses.is_empty() { "—".to_owned() } else { statuses })
							.color(status_color(endpoint.statuses.iter().next_back().copied())),
						egui::RichText::new(endpoint.hits.to_string()),
						egui::RichText::new(endpoint.params.iter().cloned().collect::<Vec<_>>().join(", ")),
					];
					let background = ui.painter().add(egui::Shape::Noop);
					let mut row_rect: Option<egui::Rect> = None;
					for value in values {
						let cell = ui.selectable_label(selected, value);
						row_rect = Some(row_rect.map_or(cell.rect, |rect| rect.union(cell.rect)));
						if cell.clicked() { self.selected = Some(latest); }
						Self::request_menu(&cell, latest, request_action);
					}
					if let Some((color, rect)) = self.row_color(latest).zip(row_rect) {
						ui.painter().set(background, egui::Shape::rect_filled(rect.expand2(egui::vec2(3.0, 1.0)), 2.0, highlight_fill(color, 60)));
					}
					ui.end_row();
				}
			});
		});
	}

	fn show_parameters_view(&mut self, ui: &mut egui::Ui, analysis: &ScopeAnalysis, request_action: &mut Option<RequestAction>) {
		ui.weak(format!("{} parameters found in query strings, bodies, JSON and cookies. Expand one to see where it is used.", analysis.parameters.len()));
		egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
			for parameter in &analysis.parameters {
				let header = format!(
					"{}  ·  {}  ·  {} hits  ·  {} endpoints",
					parameter.name, parameter.location, parameter.hits, parameter.endpoints.len(),
				);
				egui::CollapsingHeader::new(header).id_salt(("scope_parameter", &parameter.name, parameter.location)).show(ui, |ui| {
					if !parameter.samples.is_empty() {
						ui.weak(format!("Examples: {}", parameter.samples.join("  |  ")));
					}
					for (label, &index) in &parameter.endpoints {
						let response = self.highlighted_label(ui, self.selected == Some(index), label, Some(index));
						if response.clicked() { self.selected = Some(index); }
						Self::request_menu(&response, index, request_action);
					}
				});
			}
		});
	}

	fn show_subdomains_view(&mut self, ui: &mut egui::Ui, analysis: &ScopeAnalysis, request_action: &mut Option<RequestAction>) {
		let groups = group_subdomains(analysis.hosts.keys());
		ui.weak(format!("{} parent domains · {} hosts. Double-click a domain to expand or collapse it.", groups.len(), analysis.hosts.len()));
		egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
			for (parent, node) in &groups {
				let id = egui::Id::new("subdomains").with(parent);
				let mut toggle = false;
				egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, true)
					.show_header(ui, |ui| {
						let subdomains = count_subdomain_hosts(node);
						let label = egui::RichText::new(format!("{parent}   ({subdomains} subdomain{})", if subdomains == 1 { "" } else { "s" })).strong();
						let response = match node.host.as_ref().and_then(|host| analysis.hosts.get(host)) {
							Some(summary) => { let host = node.host.clone().unwrap_or_else(|| parent.clone()); self.subdomain_label(ui, label, &host, summary, request_action) }
							None => {
								let group = ui.selectable_label(false, label);
								Self::host_scope_menu(&group, parent, request_action);
								group
							}
						};
						toggle = response.double_clicked();
					})
					.body(|ui| {
						for (name, child) in &node.children {
							let full = if parent == "IP addresses" { name.clone() } else { format!("{name}.{parent}") };
							self.show_subdomain_node(ui, &full, child, analysis, id.with(name), request_action);
						}
					});
				if toggle {
					let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, true);
					state.toggle(ui);
					state.store(ui.ctx());
				}
			}
		});
	}

	fn show_subdomain_node(&mut self, ui: &mut egui::Ui, name: &str, node: &SubdomainNode, analysis: &ScopeAnalysis, id: egui::Id, request_action: &mut Option<RequestAction>) {
		let summary = node.host.as_ref().and_then(|host| analysis.hosts.get(host));
		let mut label_ui = |ui: &mut egui::Ui, this: &mut Self| match summary {
			Some(summary) => this.subdomain_label(ui, egui::RichText::new(name), name, summary, request_action),
			None => {
				let response = ui.label(egui::RichText::new(name).weak());
				Self::host_scope_menu(&response, name, request_action);
				response
			}
		};
		if node.children.is_empty() {
			ui.horizontal(|ui| {
				ui.add_space(ui.spacing().indent);
				label_ui(ui, self);
			});
			return;
		}
		let mut toggle = false;
		egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, true)
			.show_header(ui, |ui| toggle = label_ui(ui, self).double_clicked())
			.body(|ui| {
				for (label, child) in &node.children {
					self.show_subdomain_node(ui, &format!("{label}.{name}"), child, analysis, id.with(label), request_action);
				}
			});
		if toggle {
			let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, true);
			state.toggle(ui);
			state.store(ui.ctx());
		}
	}

	fn subdomain_label(&mut self, ui: &mut egui::Ui, name: egui::RichText, host: &str, summary: &HostSummary, request_action: &mut Option<RequestAction>) -> egui::Response {
		let schemes = summary.schemes.iter().cloned().collect::<Vec<_>>().join("/");
		if summary.discovered && summary.requests == 0 {
			let response = ui.label(name.italics().color(DISCOVERED_TEXT))
				.on_hover_text(format!("Discovered passively by the spider ({schemes}), never requested · right-click to add to scope"));
			Self::host_scope_menu(&response, host, request_action);
			return response;
		}
		let worst = summary.statuses.iter().next_back().copied();
		let response = ui.horizontal(|ui| {
			let response = self.highlighted_label(ui, summary.latest.is_some() && self.selected == summary.latest, name, summary.latest);
			ui.weak(format!("{} request{} · {schemes}", summary.requests, if summary.requests == 1 { "" } else { "s" }));
			if let Some(status) = worst { ui.colored_label(status_color(Some(status)), format!("max {status}")); }
			response
		}).inner;
		if let Some(latest) = summary.latest {
			if response.clicked() { self.selected = Some(latest); }
			Self::request_menu(&response, latest, request_action);
		}
		response
	}

	fn show_status_codes_view(&mut self, ui: &mut egui::Ui, analysis: &ScopeAnalysis, request_action: &mut Option<RequestAction>) {
		let mut groups: BTreeMap<u16, BTreeMap<Option<u16>, Vec<usize>>> = BTreeMap::new();
		for (index, entry) in self.traffic.iter().enumerate() {
			if entry.kind != "Request" || !self.scope_visible.get(index).copied().unwrap_or(true) { continue; }
			let status = analysis.statuses[index];
			groups.entry(status.map_or(0, |status| status / 100)).or_default().entry(status).or_default().push(index);
		}
		egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
			let ordered = groups.iter().filter(|(class, _)| **class != 0).rev().chain(groups.iter().filter(|(class, _)| **class == 0));
			for (class, codes) in ordered {
				let total: usize = codes.values().map(Vec::len).sum();
				let title = match class {
					0 => "No response",
					1 => "1xx Informational",
					2 => "2xx Success",
					3 => "3xx Redirection",
					4 => "4xx Client error",
					5 => "5xx Server error",
					_ => "Other",
				};
				let color = status_color(codes.keys().next().copied().flatten());
				egui::CollapsingHeader::new(egui::RichText::new(format!("{title} ({total})")).color(color).strong())
					.id_salt(("scope_status_class", class))
					.default_open(true)
					.show(ui, |ui| {
						for (code, requests) in codes {
							let code_label = code.map_or("—".to_owned(), |code| code.to_string());
							egui::CollapsingHeader::new(format!("{code_label} ({})", requests.len()))
								.id_salt(("scope_status_code", code))
								.show(ui, |ui| {
									for &index in requests.iter().rev() {
										let response = self.highlighted_label(ui, self.selected == Some(index), self.request_label(index), Some(index));
										if response.clicked() { self.selected = Some(index); }
										Self::request_menu(&response, index, request_action);
									}
								});
						}
					});
			}
		});
	}

	fn show_mind_map(&mut self, ui: &mut egui::Ui, analysis: &ScopeAnalysis, request_action: &mut Option<RequestAction>) {
		let nodes = mind_map_layout(&analysis.sites, &self.mind_map_collapsed);
		ui.horizontal_wrapped(|ui| {
			if ui.button("Reset view").clicked() {
				self.mind_map_pan = egui::Vec2::ZERO;
				self.mind_map_zoom = 1.0;
			}
			if ui.button("Expand all").clicked() { self.mind_map_collapsed.clear(); }
			if ui.button("Collapse all").clicked() {
				self.mind_map_collapsed = nodes.iter().filter(|node| node.has_children).map(|node| node.key.clone()).collect();
			}
			ui.separator();
			for (label, status) in [("2xx", Some(200)), ("3xx", Some(300)), ("4xx", Some(400)), ("5xx", Some(500)), ("no response", None)] {
				let (dot, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
				ui.painter().circle_filled(dot.center(), 4.0, status_color(status));
				ui.colored_label(status_color(status), label);
			}
			let (sample, _) = ui.allocate_exact_size(egui::vec2(18.0, 12.0), egui::Sense::hover());
			ui.painter().extend(dashed_rect(sample, egui::Stroke::new(1.2_f32, DISCOVERED_TEXT), 0.6));
			ui.colored_label(DISCOVERED_TEXT, "discovered");
			ui.separator();
			ui.weak("Drag to pan · scroll to zoom · double-click to expand/collapse");
		});
		let (rect, response) = ui.allocate_exact_size(ui.available_size(), egui::Sense::click_and_drag());
		let painter = ui.painter_at(rect);
		painter.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
		if response.dragged() { self.mind_map_pan += response.drag_delta(); }
		if response.hovered() {
			let (scroll, pinch) = ui.input(|input| (input.smooth_scroll_delta.y, input.zoom_delta()));
			let factor = pinch * (scroll * 0.0015).exp();
			if (factor - 1.0).abs() > f32::EPSILON {
				let new_zoom = (self.mind_map_zoom * factor).clamp(0.25, 3.0);
				if let Some(pointer) = response.hover_pos() {
					let anchor = pointer - rect.min - self.mind_map_pan;
					self.mind_map_pan = pointer - rect.min - anchor * (new_zoom / self.mind_map_zoom);
				}
				self.mind_map_zoom = new_zoom;
			}
		}
		let zoom = self.mind_map_zoom;
		let font = egui::FontId::proportional(13.0 * zoom);
		let text_color = ui.visuals().text_color();
		let galleys: Vec<_> = nodes.iter().map(|node| {
			let mut text = node.label.clone();
			if node.requests.len() > 1 { text.push_str(&format!("  ×{}", node.requests.len())); }
			if node.hidden_children > 0 { text.push_str(&format!("  +{}", node.hidden_children)); }
			painter.layout_no_wrap(text, font.clone(), text_color)
		}).collect();
		let padding = egui::vec2(8.0, 4.0) * zoom;
		let depth_count = nodes.iter().map(|node| node.depth + 1).max().unwrap_or(0);
		let mut column_width = vec![0.0f32; depth_count];
		for (node, galley) in nodes.iter().zip(&galleys) {
			column_width[node.depth] = column_width[node.depth].max(galley.size().x + padding.x * 2.0);
		}
		let mut column_x = vec![0.0f32; depth_count];
		for depth in 1..depth_count { column_x[depth] = column_x[depth - 1] + column_width[depth - 1] + 70.0 * zoom; }
		let origin = rect.min + self.mind_map_pan + egui::vec2(20.0, 20.0);
		let rects: Vec<egui::Rect> = nodes.iter().zip(&galleys).map(|(node, galley)| {
			let size = galley.size() + padding * 2.0;
			let left_center = origin + egui::vec2(column_x[node.depth], node.row * 30.0 * zoom + size.y / 2.0);
			egui::Rect::from_min_size(left_center - egui::vec2(0.0, size.y / 2.0), size)
		}).collect();
		let pointer = response.interact_pointer_pos().or(response.hover_pos());
		let hovered = pointer.and_then(|pointer| rects.iter().position(|node_rect| node_rect.contains(pointer)));
		if let Some(node) = hovered {
			if response.double_clicked() && nodes[node].has_children {
				let key = &nodes[node].key;
				if !self.mind_map_collapsed.remove(key) { self.mind_map_collapsed.insert(key.clone()); }
			} else if response.clicked() {
				if let Some(&latest) = nodes[node].requests.last() {
					self.selected = Some(latest);
				} else if let Some(url) = nodes[node].discovered_url.clone() {
					self.select_discovered(&url);
				}
			}
			if response.secondary_clicked() {
				self.mind_map_context = nodes[node].requests.last().map(|&index| ItemRef::Request(index))
					.or_else(|| nodes[node].discovered_url.clone().map(ItemRef::Discovered));
			}
		} else if response.secondary_clicked() {
			self.mind_map_context = None;
		}
		for (index, node) in nodes.iter().enumerate() {
			let Some(parent) = node.parent else { continue; };
			let start = rects[parent].right_center();
			let end = rects[index].left_center();
			let bend = egui::vec2((end.x - start.x) * 0.5, 0.0);
			let curve = egui::epaint::CubicBezierShape::from_points_stroke(
				[start, start + bend, end - bend, end],
				false,
				egui::Color32::TRANSPARENT,
				egui::Stroke::new(1.5 * zoom.max(0.5), egui::Color32::from_gray(110)),
			);
			if node.representative.is_none() {
				let points = curve.flatten(Some(0.5));
				painter.extend(egui::Shape::dashed_line(&points, egui::Stroke::new(1.2 * zoom.max(0.5), DISCOVERED_TEXT.gamma_multiply(0.7)), 6.0 * zoom, 4.0 * zoom));
			} else {
				painter.add(curve);
			}
		}
		for (index, (node, galley)) in nodes.iter().zip(galleys).enumerate() {
			let node_rect = rects[index];
			if !rect.intersects(node_rect) { continue; }
			let status = node.requests.last().and_then(|&request| analysis.statuses[request]);
			let accent = if node.requests.is_empty() { egui::Color32::from_gray(120) } else { status_color(status) };
			let fill = match node.representative.and_then(|request| self.row_color(request)) {
				Some([red, green, blue]) => egui::Color32::from_rgb((red as f32 * 0.5) as u8, (green as f32 * 0.5) as u8, (blue as f32 * 0.5) as u8),
				None if node.depth == 0 => egui::Color32::from_rgb(30, 58, 95),
				None => ui.visuals().widgets.inactive.bg_fill,
			};
			let selected = self.selected.is_some_and(|selected| node.requests.contains(&selected));
			let stroke = if selected {
				egui::Stroke::new(2.5_f32, egui::Color32::WHITE)
			} else if hovered == Some(index) {
				egui::Stroke::new(1.5_f32, egui::Color32::from_gray(200))
			} else {
				egui::Stroke::new(1.0_f32, accent)
			};
			if node.representative.is_none() {
				let stroke = if hovered == Some(index) || (node.discovered_url.is_some() && self.selected_discovered == node.discovered_url) {
					egui::Stroke::new(1.5_f32, egui::Color32::WHITE)
				} else {
					egui::Stroke::new(1.2_f32, DISCOVERED_TEXT)
				};
				painter.rect_filled(node_rect, 6.0 * zoom, egui::Color32::from_rgba_unmultiplied(150, 160, 175, 18));
				painter.extend(dashed_rect(node_rect.shrink(0.5), stroke, zoom));
				painter.galley(node_rect.min + padding, galley, DISCOVERED_TEXT);
				continue;
			}
			painter.rect(node_rect, 6.0 * zoom, fill, stroke, egui::StrokeKind::Inside);
			painter.circle_filled(node_rect.left_center(), 3.5 * zoom.max(0.6), accent);
			painter.galley(node_rect.min + padding, galley, text_color);
		}
		if let Some(node) = hovered {
			let node = &nodes[node];
			let status = node.requests.last().and_then(|&request| analysis.statuses[request]).map_or("no response".to_owned(), |status| status.to_string());
			let text = if node.representative.is_none() {
				format!("{}\nDiscovered passively by the spider · not requested yet", node.key)
			} else if node.requests.is_empty() {
				node.key.clone()
			} else {
				format!("{}\n{} request(s) · latest status {status}", node.key, node.requests.len())
			};
			response.clone().on_hover_text_at_pointer(text);
		}
		match &self.mind_map_context {
			Some(ItemRef::Request(index)) => Self::request_menu(&response, *index, request_action),
			Some(ItemRef::Discovered(url)) => Self::url_menu(&response, url, request_action),
			None => {}
		}
	}

	/// Rebuilds the scope-graph groupings (host-by-domain, technologies and resources per host) when
	/// the underlying data changed; otherwise reuses the cache so the graph doesn't re-scan all
	/// traffic every frame.
	fn ensure_graph_data(&mut self, analysis: &ScopeAnalysis) {
		let key = (self.filter_generation, self.traffic.len(), self.technologies.len(), self.resources.len(), self.discovered.len(), self.crtsh_findings.len(), self.spider_generation, self.graph_manual_version);
		if self.graph_data_key == Some(key) { return; }
		let mut data = GraphData::default();
		for host in analysis.hosts.keys() {
			data.hosts_by_domain.entry(parent_domain(host)).or_default().insert(host.clone());
		}
		// Manually-added domains/hosts always appear (even without traffic yet).
		for domain in &self.graph_manual_domains { data.hosts_by_domain.entry(domain.clone()).or_default(); }
		for host in &self.graph_manual_hosts { data.hosts_by_domain.entry(parent_domain(host)).or_default().insert(host.clone()); }
		data.host_manual_paths = self.graph_manual_paths.clone();
		data.host_manual_tech = self.graph_manual_tech.clone();
		data.host_manual_res = self.graph_manual_res.clone();
		let domains: BTreeSet<String> = data.hosts_by_domain.keys().cloned().collect();
		for resource in self.discovered.values() {
			let domain = parent_domain(&resource.host);
			if domains.contains(&domain) { data.hosts_by_domain.entry(domain).or_default().insert(resource.host.clone()); }
		}
		for (_, host, _) in &self.crtsh_findings {
			let domain = parent_domain(host);
			if domains.contains(&domain) { data.hosts_by_domain.entry(domain).or_default().insert(host.clone()); }
		}
		for resource in &self.resources {
			if matches!(resource.kind, ResourceKind::Subdomain | ResourceKind::Domain) {
				let domain = parent_domain(&resource.value);
				if domains.contains(&domain) { data.hosts_by_domain.entry(domain).or_default().insert(resource.value.clone()); }
			}
		}
		for (index, tech) in self.technologies.iter().enumerate() {
			if let Some(&source) = tech.sources.first() {
				if let Some(entry) = self.traffic.get(source) {
					let host = Self::request_columns(entry).1;
					if !host.is_empty() && host != "—" { data.host_tech.entry(host).or_default().push(index); }
				}
			}
		}
		// Every mined resource is attributed to the host whose response it was found in — so
		// everything visible in the Miner is reachable in the graph under its related host. All
		// kinds are included (subdomains/domains found in a body are related to that host too).
		for (index, resource) in self.resources.iter().enumerate() {
			if let Some(&source) = resource.sources.first() {
				if let Some(entry) = self.traffic.get(source) {
					let host = Self::request_columns(entry).1;
					if !host.is_empty() && host != "—" {
						data.host_res.entry(host).or_default().entry(resource.kind).or_default().push(index);
					}
				}
			}
		}
		// Observed/discovered endpoints per host (the actual request paths + spider finds).
		for endpoint in &analysis.endpoints {
			let host = host_from_site(&endpoint.site);
			if host.is_empty() { continue; }
			data.host_endpoints.entry(host).or_default().push((endpoint.path.clone(), endpoint.latest, endpoint.discovered.is_some() && endpoint.latest.is_none()));
		}
		// Guarantee every host that carries data (tech / resources / endpoints / manual items) has a
		// node, even if it wasn't an observed in-scope request host.
		let data_hosts: Vec<String> = data.host_tech.keys()
			.chain(data.host_res.keys())
			.chain(data.host_endpoints.keys())
			.chain(data.host_manual_tech.keys())
			.chain(data.host_manual_res.keys())
			.chain(data.host_manual_paths.keys())
			.cloned().collect();
		for host in data_hosts { data.hosts_by_domain.entry(parent_domain(&host)).or_default().insert(host); }
		self.graph_data = Some(data);
		self.graph_data_key = Some(key);
	}

	/// Builds the flattened, expand-aware node list for the scope graph.
	fn build_graph_nodes(&self, analysis: &ScopeAnalysis) -> Vec<GraphNode> {
		const ITEM_CAP: usize = 80;
		const HOST_CAP: usize = 300;
		let Some(data) = self.graph_data.as_ref() else { return Vec::new(); };
		let mut nodes: Vec<GraphNode> = Vec::new();
		let node = |id: String, label: String, kind: GraphKind, color: egui::Color32, depth: usize, parent: Option<usize>, expandable: bool, expanded: bool, request: Option<usize>, url: Option<String>| GraphNode {
			id, label, kind, color, depth, parent, children: Vec::new(), expandable, expanded, request, url, leaf: 0.0, angle: 0.0, pos: egui::Pos2::ZERO,
		};
		nodes.push(node("root".into(), format!("Scope · {} domain(s)", data.hosts_by_domain.len()), GraphKind::Root, egui::Color32::from_rgb(120, 170, 230), 0, None, false, true, None, None));
		for (domain, hosts) in &data.hosts_by_domain {
			let domain_id = format!("dom:{domain}");
			let expanded = self.graph_expanded.contains(&domain_id);
			let domain_idx = nodes.len();
			nodes.push(node(domain_id, format!("{domain}  ({} host(s))", hosts.len()), GraphKind::Domain, egui::Color32::from_rgb(171, 140, 255), 1, Some(0), !hosts.is_empty(), expanded, None, None));
			nodes[0].children.push(domain_idx);
			if !expanded { continue; }
			for host in hosts.iter().take(HOST_CAP) {
				let host_id = format!("host:{host}");
				let host_expanded = self.graph_expanded.contains(&host_id);
				let techs = data.host_tech.get(host);
				let resources = data.host_res.get(host);
				let endpoints = data.host_endpoints.get(host);
				let manual_paths = data.host_manual_paths.get(host);
				let manual_tech = data.host_manual_tech.get(host);
				let manual_res = data.host_manual_res.get(host);
				let has_children = techs.is_some_and(|t| !t.is_empty())
					|| resources.is_some_and(|m| !m.is_empty())
					|| endpoints.is_some_and(|e| !e.is_empty())
					|| manual_paths.is_some_and(|p| !p.is_empty())
					|| manual_tech.is_some_and(|t| !t.is_empty())
					|| manual_res.is_some_and(|m| !m.is_empty());
				let host_request = analysis.hosts.get(host).and_then(|summary| summary.latest);
				let host_url = self.discovered.values().find(|resource| &resource.host == host).map(|resource| resource.url.clone());
				let apex = host == domain;
				let color = if apex { egui::Color32::from_rgb(120, 190, 255) } else { egui::Color32::from_rgb(255, 193, 7) };
				let host_idx = nodes.len();
				nodes.push(node(host_id, host.clone(), GraphKind::Host, color, 2, Some(domain_idx), has_children, host_expanded, host_request, host_url));
				nodes[domain_idx].children.push(host_idx);
				if !host_expanded { continue; }
				let tech_total = techs.map_or(0, Vec::len) + manual_tech.map_or(0, Vec::len);
				if tech_total > 0 {
					let bucket_id = format!("b:tech:{host}");
					let bucket_expanded = self.graph_expanded.contains(&bucket_id);
					let bucket_idx = nodes.len();
					nodes.push(node(bucket_id, format!("Technologies ({tech_total})"), GraphKind::Bucket, egui::Color32::from_rgb(66, 165, 245), 3, Some(host_idx), true, bucket_expanded, None, None));
					nodes[host_idx].children.push(bucket_idx);
					if bucket_expanded {
						if let Some(techs) = techs {
							for &ti in techs.iter().take(ITEM_CAP) {
								let tech = &self.technologies[ti];
								let label = match &tech.version { Some(version) => format!("{} {version}", tech.name), None => tech.name.clone() };
								let item_idx = nodes.len();
								nodes.push(node(format!("tech:{host}:{ti}"), graph_truncate(&label), GraphKind::Item, tech.category.color(), 4, Some(bucket_idx), false, false, tech.sources.first().copied(), None));
								nodes[bucket_idx].children.push(item_idx);
							}
						}
						if let Some(manual) = manual_tech {
							for (idx, (name, version)) in manual.iter().take(ITEM_CAP).enumerate() {
								let label = match version { Some(version) => format!("{name} {version}  (added)"), None => format!("{name}  (added)") };
								let item_idx = nodes.len();
								nodes.push(node(format!("mtech:{host}:{idx}"), graph_truncate(&label), GraphKind::Item, egui::Color32::from_rgb(66, 165, 245), 4, Some(bucket_idx), false, false, None, None));
								nodes[bucket_idx].children.push(item_idx);
							}
						}
					}
				}
				{
					let mut kinds: BTreeSet<ResourceKind> = BTreeSet::new();
					if let Some(real) = resources { kinds.extend(real.keys().copied()); }
					if let Some(manual) = manual_res { kinds.extend(manual.keys().copied()); }
					for kind in kinds {
						let real = resources.and_then(|map| map.get(&kind));
						let manual = manual_res.and_then(|map| map.get(&kind));
						let total = real.map_or(0, Vec::len) + manual.map_or(0, BTreeSet::len);
						if total == 0 { continue; }
						let bucket_id = format!("b:res:{}:{host}", kind as u8);
						let bucket_expanded = self.graph_expanded.contains(&bucket_id);
						let bucket_idx = nodes.len();
						nodes.push(node(bucket_id, format!("{} ({total})", kind.title()), GraphKind::Bucket, kind.color(), 3, Some(host_idx), true, bucket_expanded, None, None));
						nodes[host_idx].children.push(bucket_idx);
						if bucket_expanded {
							if let Some(list) = real {
								for &ri in list.iter().take(ITEM_CAP) {
									let resource = &self.resources[ri];
									let url = if resource.value.starts_with("http://") || resource.value.starts_with("https://") { Some(resource.value.clone()) } else { None };
									let item_idx = nodes.len();
									nodes.push(node(format!("res:{host}:{ri}"), graph_truncate(&resource.value), GraphKind::Item, kind.color(), 4, Some(bucket_idx), false, false, resource.sources.first().copied(), url));
									nodes[bucket_idx].children.push(item_idx);
								}
							}
							if let Some(values) = manual {
								for value in values.iter().take(ITEM_CAP) {
									let url = if value.starts_with("http://") || value.starts_with("https://") { Some(value.clone()) } else { None };
									let item_idx = nodes.len();
									nodes.push(node(format!("mres:{host}:{}:{value}", kind as u8), graph_truncate(&format!("{value}  (added)")), GraphKind::Item, kind.color(), 4, Some(bucket_idx), false, false, None, url));
									nodes[bucket_idx].children.push(item_idx);
								}
							}
						}
					}
				}
				if let Some(endpoints) = endpoints.filter(|e| !e.is_empty()) {
					let bucket_id = format!("b:ep:{host}");
					let bucket_expanded = self.graph_expanded.contains(&bucket_id);
					let bucket_idx = nodes.len();
					nodes.push(node(bucket_id, format!("Requested paths ({})", endpoints.len()), GraphKind::Bucket, egui::Color32::from_rgb(120, 190, 255), 3, Some(host_idx), true, bucket_expanded, None, None));
					nodes[host_idx].children.push(bucket_idx);
					if bucket_expanded {
						for (path, latest, discovered) in endpoints.iter().take(ITEM_CAP) {
							let color = if *discovered { DISCOVERED_TEXT } else { egui::Color32::from_rgb(120, 190, 255) };
							let item_idx = nodes.len();
							nodes.push(node(format!("ep:{host}:{path}"), graph_truncate(path), GraphKind::Item, color, 4, Some(bucket_idx), false, false, *latest, None));
							nodes[bucket_idx].children.push(item_idx);
						}
					}
				}
				if let Some(paths) = manual_paths.filter(|p| !p.is_empty()) {
					let bucket_id = format!("b:added:{host}");
					let bucket_expanded = self.graph_expanded.contains(&bucket_id);
					let bucket_idx = nodes.len();
					nodes.push(node(bucket_id, format!("Added paths ({})", paths.len()), GraphKind::Bucket, egui::Color32::from_rgb(102, 187, 106), 3, Some(host_idx), true, bucket_expanded, None, None));
					nodes[host_idx].children.push(bucket_idx);
					if bucket_expanded {
						for path in paths.iter().take(ITEM_CAP) {
							let item_idx = nodes.len();
							nodes.push(node(format!("added:{host}:{path}"), graph_truncate(path), GraphKind::Item, egui::Color32::from_rgb(102, 187, 106), 4, Some(bucket_idx), false, false, None, None));
							nodes[bucket_idx].children.push(item_idx);
						}
					}
				}
			}
		}
		nodes
	}

	/// Maltego-style interactive graph of the scope: a central root fans out to in-scope domains,
	/// each domain expands into its hosts/subdomains, and each host expands into buckets of
	/// technologies and mined resources. Pan with drag, zoom with scroll, click a node to expand it
	/// or to jump to its request.
	fn show_scope_graph(&mut self, ui: &mut egui::Ui, analysis: &ScopeAnalysis, request_action: &mut Option<RequestAction>) {
		self.ensure_graph_data(analysis);
		ui.horizontal_wrapped(|ui| {
			if ui.button("Reset view").clicked() { self.graph_pan = egui::Vec2::ZERO; self.graph_zoom = 1.0; }
			if ui.button("Expand domains").clicked() {
				if let Some(data) = &self.graph_data {
					for domain in data.hosts_by_domain.keys() { self.graph_expanded.insert(format!("dom:{domain}")); }
				}
			}
			if ui.button("Collapse all").clicked() { self.graph_expanded.clear(); }
			ui.separator();
			for (swatch, label) in [
				(egui::Color32::from_rgb(171, 140, 255), "domain"),
				(egui::Color32::from_rgb(120, 190, 255), "host"),
				(egui::Color32::from_rgb(255, 193, 7), "subdomain"),
				(egui::Color32::from_rgb(66, 165, 245), "tech"),
				(egui::Color32::from_rgb(239, 83, 80), "resource"),
			] {
				let (dot, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
				ui.painter().circle_filled(dot.center(), 4.0, swatch);
				ui.colored_label(swatch, label);
			}
			ui.separator();
			ui.weak("drag to pan · scroll to zoom · click a node to expand / open");
		});

		let mut nodes = self.build_graph_nodes(analysis);
		if nodes.len() <= 1 {
			ui.weak("No in-scope hosts yet. Browse through the proxy with something in scope, and domains will appear here to expand.");
			return;
		}

		let (rect, response) = ui.allocate_exact_size(ui.available_size(), egui::Sense::click_and_drag());
		let painter = ui.painter_at(rect);
		painter.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
		if response.dragged() { self.graph_pan += response.drag_delta(); }
		if response.hovered() {
			let (scroll, pinch) = ui.input(|input| (input.smooth_scroll_delta.y, input.zoom_delta()));
			let factor = pinch * (scroll * 0.0015).exp();
			if (factor - 1.0).abs() > f32::EPSILON {
				let new_zoom = (self.graph_zoom * factor).clamp(0.3, 3.0);
				if let Some(pointer) = response.hover_pos() {
					let anchor = pointer - rect.center() - self.graph_pan;
					self.graph_pan = pointer - rect.center() - anchor * (new_zoom / self.graph_zoom);
				}
				self.graph_zoom = new_zoom;
			}
		}
		let zoom = self.graph_zoom;
		let center = rect.center() + self.graph_pan;

		// Leaf weights (bottom-up: children always have a higher index than their parent).
		for i in (0..nodes.len()).rev() {
			if nodes[i].children.is_empty() {
				nodes[i].leaf = 1.0;
			} else {
				let sum: f32 = nodes[i].children.iter().map(|&c| nodes[c].leaf).sum();
				nodes[i].leaf = sum.max(1.0);
			}
		}
		// Radial angle assignment: each node gets an angular sector of its parent's, split by leaf weight.
		let mut stack = vec![(0usize, 0.0f32, std::f32::consts::TAU)];
		while let Some((i, start_angle, end_angle)) = stack.pop() {
			let total: f32 = nodes[i].children.iter().map(|&c| nodes[c].leaf).sum::<f32>().max(1.0);
			let mut cursor = start_angle;
			for c in nodes[i].children.clone() {
				let span = (end_angle - start_angle) * (nodes[c].leaf / total);
				nodes[c].angle = cursor + span / 2.0;
				stack.push((c, cursor, cursor + span));
				cursor += span;
			}
		}
		let ring = 165.0 * zoom;
		for node in nodes.iter_mut() {
			node.pos = if node.depth == 0 { center } else { center + egui::vec2(node.angle.cos(), node.angle.sin()) * (ring * node.depth as f32) };
		}

		let node_radius = |kind: GraphKind| -> f32 {
			(match kind { GraphKind::Root => 11.0, GraphKind::Domain => 9.0, GraphKind::Host => 7.5, GraphKind::Bucket => 5.5, GraphKind::Item => 4.0 }) * zoom.max(0.4)
		};
		let pointer = response.interact_pointer_pos().or(response.hover_pos());
		let hovered = pointer.and_then(|pointer| {
			nodes.iter().enumerate()
				.filter(|(_, node)| rect.contains(node.pos))
				.map(|(index, node)| (index, node.pos.distance(pointer)))
				.filter(|(index, distance)| *distance <= node_radius(nodes[*index].kind) + 10.0 * zoom)
				.min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
				.map(|(index, _)| index)
		});

		// Edges.
		for node in &nodes {
			let Some(parent) = node.parent else { continue; };
			if !rect.contains(node.pos) && !rect.contains(nodes[parent].pos) { continue; }
			painter.line_segment([nodes[parent].pos, node.pos], egui::Stroke::new(1.2 * zoom.max(0.4), egui::Color32::from_gray(90)));
		}
		// Nodes.
		let font = egui::FontId::proportional(12.0 * zoom.max(0.5));
		let text_color = ui.visuals().text_color();
		for (index, node) in nodes.iter().enumerate() {
			if !rect.contains(node.pos) { continue; }
			let radius = node_radius(node.kind);
			let selected = node.id == self.graph_selected.clone().unwrap_or_default()
				|| (node.request.is_some() && node.request == self.selected);
			painter.circle_filled(node.pos, radius, node.color);
			if node.expandable {
				let stroke_color = if node.expanded { egui::Color32::from_gray(210) } else { egui::Color32::WHITE };
				painter.circle_stroke(node.pos, radius + 2.0 * zoom.max(0.4), egui::Stroke::new(1.5 * zoom.max(0.4), stroke_color));
				if !node.expanded {
					painter.text(node.pos, egui::Align2::CENTER_CENTER, "+", egui::FontId::proportional(radius * 1.4), egui::Color32::BLACK);
				}
			}
			if selected || hovered == Some(index) {
				painter.circle_stroke(node.pos, radius + 4.0 * zoom.max(0.4), egui::Stroke::new(2.0 * zoom.max(0.4), egui::Color32::WHITE));
			}
			painter.text(node.pos + egui::vec2(radius + 5.0 * zoom, 0.0), egui::Align2::LEFT_CENTER, &node.label, font.clone(), text_color);
		}

		// Interaction.
		if let Some(index) = hovered {
			let node = &nodes[index];
			if response.clicked() {
				if node.expandable {
					if !self.graph_expanded.remove(&node.id) { self.graph_expanded.insert(node.id.clone()); }
				}
				self.graph_selected = Some(node.id.clone());
				self.graph_scope_target = match node.kind {
					GraphKind::Domain => node.id.strip_prefix("dom:").map(str::to_owned),
					GraphKind::Host => node.id.strip_prefix("host:").map(str::to_owned),
					_ => None,
				};
				if let Some(request) = node.request { self.selected = Some(request); }
				else if let Some(url) = &node.url { self.select_discovered(url); }
			}
			if response.secondary_clicked() {
				let scope_host = match node.kind {
					GraphKind::Domain => node.id.strip_prefix("dom:").map(str::to_owned),
					GraphKind::Host => node.id.strip_prefix("host:").map(str::to_owned),
					_ => None,
				};
				let host = node.id.strip_prefix("host:").map(str::to_owned);
				self.graph_menu = Some(GraphMenuTarget { kind: node.kind, label: node.label.clone(), scope_host, host, request: node.request, url: node.url.clone() });
			}
			let tooltip = match node.kind {
				GraphKind::Root => format!("{}\nright-click to add a domain", node.label),
				GraphKind::Domain => format!("{}\nclick to expand hosts · right-click to add to scope or add a subdomain", node.label),
				GraphKind::Host => format!("{}\nclick to expand its data · right-click to add to scope or add a path", node.label),
				GraphKind::Bucket => node.label.clone(),
				GraphKind::Item => node.label.clone(),
			};
			response.clone().on_hover_text_at_pointer(tooltip);
		}

		// Node-aware context menu (built from the node captured at right-click time).
		if let Some(target) = self.graph_menu.clone() {
			let mut add_request: Option<GraphAddKind> = None;
			response.context_menu(|ui| {
				ui.label(egui::RichText::new(graph_truncate(&target.label)).strong());
				ui.separator();
				match target.kind {
					GraphKind::Root => {
						ui.menu_button("Add new…", |ui| {
							if ui.button("Domain…").clicked() { add_request = Some(GraphAddKind::Domain); ui.close_menu(); }
							if ui.button("Host / subdomain…").clicked() { add_request = Some(GraphAddKind::Host); ui.close_menu(); }
						});
					}
					GraphKind::Domain => {
						ui.menu_button("Add new…", |ui| {
							if ui.button("Host / subdomain…").clicked() { add_request = Some(GraphAddKind::Host); ui.close_menu(); }
							if ui.button("Domain…").clicked() { add_request = Some(GraphAddKind::Domain); ui.close_menu(); }
						});
					}
					GraphKind::Host => {
						if let Some(host) = &target.host {
							let host = host.clone();
							ui.menu_button("Add new…", |ui| {
								if ui.button("Subdomain / host…").clicked() { add_request = Some(GraphAddKind::Host); ui.close_menu(); }
								if ui.button("Technology…").clicked() { add_request = Some(GraphAddKind::Technology(host.clone())); ui.close_menu(); }
								ui.menu_button("Resource", |ui| {
									for kind in ResourceKind::ALL {
										if ui.button(kind.title()).clicked() { add_request = Some(GraphAddKind::Resource(host.clone(), kind)); ui.close_menu(); }
									}
								});
								if ui.button("Path / endpoint…").clicked() { add_request = Some(GraphAddKind::Path(host.clone())); ui.close_menu(); }
								if ui.button("Issue…").clicked() { add_request = Some(GraphAddKind::Issue(host.clone())); ui.close_menu(); }
							});
						}
					}
					GraphKind::Bucket | GraphKind::Item => {}
				}
				if let Some(host) = &target.scope_host {
					if ui.add(egui::Button::new("Add to scope").shortcut_text("Ctrl+U")).clicked() {
						*request_action = Some(RequestAction::AddHostToScope(host.clone()));
						ui.close_menu();
					}
					if ui.button("Exclude from scope").clicked() {
						*request_action = Some(RequestAction::ExcludeHostFromScope(host.clone()));
						ui.close_menu();
					}
				}
				if let Some(request) = target.request {
					ui.separator();
					Self::request_menu_items(ui, request, request_action);
				}
				if let Some(url) = &target.url {
					ui.separator();
					if ui.button("Add URL to scope").clicked() { *request_action = Some(RequestAction::AddUrlToScope(url.clone())); ui.close_menu(); }
					if ui.button("Copy URL").clicked() { ui.ctx().copy_text(url.clone()); ui.close_menu(); }
				}
			});
			if let Some(add) = add_request { self.graph_add = Some(GraphAdd { kind: add, input: String::new() }); }
		}

		self.show_graph_add_dialog(ui.ctx());
	}

	/// Modal that collects a value for a manually-added graph entity (domain / host / path), adds it
	/// to scope and records it so it shows in the graph even before any traffic hits it.
	fn show_graph_add_dialog(&mut self, ctx: &egui::Context) {
		let Some(add) = self.graph_add.as_mut() else { return; };
		let (title, hint) = match &add.kind {
			GraphAddKind::Domain => ("Add domain to scope", "example.com"),
			GraphAddKind::Host => ("Add host / subdomain to scope", "api.example.com"),
			GraphAddKind::Path(_) => ("Add path / endpoint to scope", "/api/v1/users"),
			GraphAddKind::Technology(_) => ("Add technology", "nginx 1.18.0"),
			GraphAddKind::Resource(_, kind) => (kind.title(), "value"),
			GraphAddKind::Issue(_) => ("Register an issue", "Reflected XSS in search"),
		};
		let mut open = true;
		let mut submit = false;
		let mut cancel = false;
		egui::Window::new(title).collapsible(false).resizable(false).open(&mut open).show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.label("Value:");
				let response = ui.add(egui::TextEdit::singleline(&mut add.input).hint_text(hint).desired_width(260.0));
				response.request_focus();
				if response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) { submit = true; }
			});
			ui.horizontal(|ui| {
				if ui.button("Add").clicked() { submit = true; }
				if ui.button("Cancel").clicked() { cancel = true; }
			});
		});
		if submit {
			let kind = add.kind.clone();
			let value = add.input.trim().to_owned();
			self.graph_add = None;
			if !value.is_empty() { self.apply_graph_add(kind, value); }
		} else if cancel || !open {
			self.graph_add = None;
		}
	}

	/// Applies a manual graph addition: records it, pushes a matching scope rule, and expands the
	/// branch so the new entity is visible immediately.
	fn apply_graph_add(&mut self, kind: GraphAddKind, value: String) {
		let bare = |value: &str| value.trim().trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("").trim().to_ascii_lowercase();
		match kind {
			GraphAddKind::Domain => {
				let domain = bare(&value);
				if domain.is_empty() { return; }
				self.graph_manual_domains.insert(domain.clone());
				self.add_host_scope_rule(&domain, false);
				self.add_host_scope_rule(&format!("*.{domain}"), false);
				self.graph_expanded.insert(format!("dom:{domain}"));
			}
			GraphAddKind::Host => {
				let host = bare(&value);
				if host.is_empty() { return; }
				self.graph_manual_hosts.insert(host.clone());
				self.add_host_scope_rule(&host, false);
				self.graph_expanded.insert(format!("dom:{}", parent_domain(&host)));
				self.graph_expanded.insert(format!("host:{host}"));
			}
			GraphAddKind::Path(host) => {
				let mut path = value.trim().to_owned();
				if !path.starts_with('/') { path.insert(0, '/'); }
				self.graph_manual_paths.entry(host.clone()).or_default().insert(path.clone());
				self.add_host_scope_rule(&format!("{host}{path}"), false);
				self.graph_expanded.insert(format!("host:{host}"));
				self.graph_expanded.insert(format!("b:added:{host}"));
			}
			GraphAddKind::Technology(host) => {
				let name = value.trim();
				if name.is_empty() { return; }
				let version = tech_version_from(name);
				let display = version.as_ref().map_or(name.to_owned(), |v| name.trim_end_matches(v.as_str()).trim().to_owned());
				let display = if display.is_empty() { name.to_owned() } else { display };
				self.graph_manual_tech.entry(host.clone()).or_default().push((display, version));
				self.graph_expanded.insert(format!("host:{host}"));
				self.graph_expanded.insert(format!("b:tech:{host}"));
			}
			GraphAddKind::Resource(host, kind) => {
				if value.trim().is_empty() { return; }
				self.graph_manual_res.entry(host.clone()).or_default().entry(kind).or_default().insert(value.trim().to_owned());
				self.graph_expanded.insert(format!("host:{host}"));
				self.graph_expanded.insert(format!("b:res:{}:{host}", kind as u8));
			}
			GraphAddKind::Issue(host) => {
				let title = value.trim();
				if title.is_empty() { return; }
				let latest = self.scope_analysis.as_ref().and_then(|analysis| analysis.hosts.get(&host)).and_then(|summary| summary.latest);
				let id = self.new_issue(latest);
				if let Some(issue) = self.issues.iter_mut().find(|issue| issue.id == id) {
					issue.name = title.to_owned();
					if issue.detail.is_empty() { issue.detail = format!("Host: {host}"); }
				}
			}
		}
		self.graph_manual_version += 1;
	}

	fn show_scope(&mut self, ui: &mut egui::Ui, request_action: &mut Option<RequestAction>) {
		ui.horizontal(|ui| {
			ui.heading("Site map");
			self.show_scope_view_selector(ui);
		});
		self.refresh_scope_visible();
		let mut sites = Self::build_site_map(&self.traffic, Some(&self.scope_visible));
		add_discovered_to_sites(&mut sites, &self.visible_discovered());
		egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
			if sites.is_empty() { ui.label("No domains seen yet."); }
			for (site, node) in &sites {
				self.show_site_map_node(ui, site, site, node, egui::Id::new("site_map").with(site), request_action);
			}
		});
	}

	fn uncoder_menu_item(ui: &mut egui::Ui, selection: &str, request_action: &mut Option<RequestAction>) {
		if ui.add(egui::Button::new("Send to Uncoder").shortcut_text("Ctrl+Q")).clicked() {
			*request_action = Some(RequestAction::Decode(selection.to_owned()));
			ui.close_menu();
		}
		if ui.add(egui::Button::new("Send to Codec").shortcut_text("Ctrl+Shift+Q")).clicked() {
			*request_action = Some(RequestAction::SendToCodec(selection.to_owned()));
			ui.close_menu();
		}
	}

	fn detail_selectable(&self, ui: &mut egui::Ui, text: &str, request_action: &mut Option<RequestAction>) -> (egui::Response, Option<String>) {
		let scope = self.active_tab == AppTab::Scope;
		let regex = if scope { &self.scope_filter } else { &self.history_filter }.highlight_regex.as_ref();
		let highlight_key = if regex.is_some() { self.filter_generation * 2 + u64::from(scope) + 1 } else { 0 };
		let (response, selection) = syntax_selectable(&self.detail_cache, ui, text, SyntaxMode::Http, regex, highlight_key, &self.colors.syntax);
		self.readonly_text_ids.borrow_mut().push(response.id);
		let id = response.id;
		let selection = selection.filter(|selection| selection.len() <= 64 * 1024);
		if let Some(sel) = &selection {
			*self.last_uncoder_sel.borrow_mut() = Some((id, sel.clone()));
			let dragging = ui.input(|input| input.pointer.any_down());
			if !dragging && *sel != self.uncoder_input && request_action.is_none() {
				*request_action = Some(RequestAction::Decode(sel.clone()));
			}
			if response.has_focus() && request_action.is_none() {
				if ui.input_mut(|input| input.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::Q)) {
					*request_action = Some(RequestAction::SendToCodec(sel.clone()));
				} else if ui.input_mut(|input| input.consume_key(egui::Modifiers::CTRL, egui::Key::Q)) {
					*request_action = Some(RequestAction::Decode(sel.clone()));
				}
			}
		}
		let effective_selection = match &selection {
			Some(_) => selection.clone(),
			None if response.secondary_clicked() => {
				self.last_uncoder_sel.borrow().as_ref()
					.filter(|(cached_id, _)| *cached_id == id)
					.map(|(_, s)| s.clone())
			}
			None => None,
		};
		(response, effective_selection)
	}

	fn show_uncoder(&mut self, ui: &mut egui::Ui) {
		ui.horizontal(|ui| {
			ui.heading("Uncoder");
			ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
				if ui.button("Close").clicked() { self.uncoder_open = false; }
				if ui.button("Clear").clicked() { self.uncoder_input.clear(); }
			});
		});
		ui.weak("Select text in Details to decode it, or type / paste it here.");
		ui.separator();
		egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
			ui.strong("Input");
			ui.add(egui::TextEdit::multiline(&mut self.uncoder_input).id_salt("uncoder_input").code_editor().desired_rows(4).desired_width(f32::INFINITY));
			if self.uncoder_input.trim().is_empty() { return; }
			ui.add_space(6.0);
			let smart = smart_decode(&self.uncoder_input);
			ui.horizontal_wrapped(|ui| {
				ui.strong("Smart decode:");
				if smart.steps.is_empty() {
					ui.weak("no encoding detected");
				} else {
					ui.colored_label(egui::Color32::from_rgb(130, 200, 255), smart.steps.join("  >  "));
				}
			});
			if !smart.steps.is_empty() {
				readonly_text(ui, "uncoder_smart", &smart.output, 6);
				ui.horizontal(|ui| {
					if ui.button("Copy").clicked() { ui.ctx().copy_text(smart.output.clone()); }
					if ui.button("Use as input").on_hover_text("Replace the input with this result to keep decoding manually").clicked() { self.uncoder_input = smart.output.clone(); }
				});
			}
			ui.add_space(6.0);
			egui::CollapsingHeader::new("All decodings").id_salt("uncoder_all").default_open(smart.steps.is_empty()).show(ui, |ui| {
				let decodings = all_decodings(&self.uncoder_input);
				if decodings.is_empty() { ui.weak("None of the decoders apply to this input."); }
				for (name, output) in decodings {
					ui.horizontal(|ui| {
						ui.label(name);
						if ui.small_button("Copy").clicked() { ui.ctx().copy_text(output.clone()); }
					});
					readonly_text(ui, ("uncoder_decoding", name), &output, 2);
				}
			});
			egui::CollapsingHeader::new("Encode").id_salt("uncoder_encode").show(ui, |ui| {
				for (name, output) in all_encodings(&self.uncoder_input) {
					ui.horizontal(|ui| {
						ui.label(name);
						if ui.small_button("Copy").clicked() { ui.ctx().copy_text(output.clone()); }
					});
					readonly_text(ui, ("uncoder_encoding", name), &output, 2);
				}
			});
		});
	}

	fn show_details_with_uncoder(&mut self, ui: &mut egui::Ui, request_action: &mut Option<RequestAction>) {
		if self.uncoder_open {
			egui::SidePanel::right(egui::Id::new("uncoder_panel").with(self.active_tab == AppTab::Scope))
				.resizable(true)
				.default_width(360.0)
				.show_inside(ui, |ui| self.show_uncoder(ui));
		}
		self.show_history_detail(ui, request_action);
	}

	fn show_history_detail(&self, ui: &mut egui::Ui, request_action: &mut Option<RequestAction>) {
		ui.horizontal(|ui| {
			ui.heading("Details");
			if !self.uncoder_open && ui.button("Uncoder").on_hover_text("Open the decoder; selecting text in Details opens it too").clicked() {
				*request_action = Some(RequestAction::Decode(self.uncoder_input.clone()));
			}
		});
		if let Some(resource) = self.selected_discovered.as_ref().and_then(|url| self.discovered.get(url)) {
			ui.colored_label(DISCOVERED_TEXT, egui::RichText::new("Discovered resource · not requested yet").italics());
			ui.separator();
			let url = ui.monospace(&resource.url);
			Self::url_menu(&url, &resource.url, request_action);
			ui.add_space(6.0);
			ui.label("Found passively by the spider in:");
			for &source in &resource.sources {
				if source < self.traffic.len() { ui.monospace(format!("• {}", self.request_label(source))); }
			}
			ui.add_space(6.0);
			ui.weak("Right-click the URL to send it to the Repeater or add it to the scope.");
			return;
		}
		if let Some((index, item)) = self.selected.and_then(|index| self.traffic.get(index).map(|item| (index, item))) {
			ui.strong(item.kind);
			ui.separator();
			if let Some(chain) = self.redirect_chain.as_ref().filter(|chain| chain.hops.get(chain.current).and_then(|hop| hop.request) == Some(index)) {
				self.show_redirect_chain(ui, chain, request_action);
			}
			let add_menu = |response: egui::Response, selection: Option<String>, mr_target: MrTarget, request_action: &mut Option<RequestAction>| {
				if item.kind != "Request" && selection.is_none() { return; }
				response.context_menu(|ui| {
					if item.kind == "Request" {
						Self::request_menu_items(ui, index, request_action);
						if selection.is_some() { ui.separator(); }
					}
					if let Some(sel) = &selection {
						Self::uncoder_menu_item(ui, sel, request_action);
						if ui.button("Add to Match & Replace").clicked() {
							*request_action = Some(RequestAction::AddMatchReplace { match_str: sel.clone(), target: mr_target });
							ui.close_menu();
						}
					}
				});
			};
			if item.kind == "Request" {
				ui.horizontal(|ui| {
					ui.strong("Note");
					if ui.small_button(if item.note.is_empty() { "Add a note" } else { "Edit note" }).on_hover_text("Ctrl+N").clicked() {
						*request_action = Some(RequestAction::AddNote(index));
					}
				});
				if !item.note.is_empty() {
					let [r, g, b] = self.colors.syntax.note_color;
					let mut note_buf = item.note.clone();
					let output = egui::TextEdit::multiline(&mut note_buf)
						.id_salt(("note_text", index))
						.frame(false)
						.desired_width(f32::INFINITY)
						.desired_rows(1)
						.text_color(egui::Color32::from_rgb(r, g, b))
						.show(ui);
					self.readonly_text_ids.borrow_mut().push(output.response.id);
					let selection = output.cursor_range.filter(|range| !range.is_empty()).map(|range| {
						let chars = range.as_sorted_char_range();
						let byte = |position: usize| note_buf.char_indices().nth(position).map_or(note_buf.len(), |(byte, _)| byte);
						note_buf[byte(chars.start)..byte(chars.end)].to_owned()
					});
					if let Some(sel) = &selection {
						*self.last_uncoder_sel.borrow_mut() = Some((output.response.id, sel.clone()));
					}
					let effective_selection = match &selection {
						Some(_) => selection.clone(),
						None if output.response.secondary_clicked() => {
							self.last_uncoder_sel.borrow().as_ref().filter(|(id, _)| *id == output.response.id).map(|(_, s)| s.clone())
						}
						None => None,
					};
					add_menu(output.response, effective_selection, MrTarget::Request, request_action);
				}
				ui.separator();
			}
			// Request and response side by side, each in its own independently-scrollable column.
			let response_index = Self::response_index(&self.traffic, index);
			ui.columns(2, |cols| {
				cols[0].strong("Request");
				egui::ScrollArea::both().id_salt("detail_request_scroll").auto_shrink([false, false]).show(&mut cols[0], |ui| {
					let (request, selection) = self.detail_selectable(ui, &item.detail, request_action);
					add_menu(request, selection, MrTarget::Request, request_action);
				});
				cols[1].strong("Response");
				egui::ScrollArea::both().id_salt("detail_response_scroll").auto_shrink([false, false]).show(&mut cols[1], |ui| {
					match response_index {
						Some(response) => {
							let (response, selection) = self.detail_selectable(ui, &self.traffic[response].detail, request_action);
							add_menu(response, selection, MrTarget::Response, request_action);
						}
						None => { ui.weak("No response yet."); }
					}
				});
			});
		} else {
			ui.label("Select a request to view its headers, body, and response.");
		}
	}

	fn codec_add_menu(&mut self, ui: &mut egui::Ui) {
		let mut chosen: Option<CodecOp> = None;
		ui.menu_button("Encoding / decoding", |ui| {
			for op in [CodecOp::ToBase64, CodecOp::FromBase64, CodecOp::ToBase64Url, CodecOp::FromBase64Url, CodecOp::ToHex, CodecOp::FromHex, CodecOp::ToBase32, CodecOp::FromBase32, CodecOp::UrlEncode, CodecOp::UrlDecode, CodecOp::HtmlEncode, CodecOp::HtmlDecode, CodecOp::UnicodeEscape, CodecOp::UnicodeUnescape, CodecOp::ToBinary, CodecOp::FromBinary, CodecOp::ToDecimal, CodecOp::FromDecimal] {
				if ui.button(op.label()).clicked() { chosen = Some(op); ui.close_menu(); }
			}
		});
		ui.menu_button("Text", |ui| {
			for op in [CodecOp::Reverse, CodecOp::ToUpper, CodecOp::ToLower, CodecOp::Rot13, CodecOp::Rot47, CodecOp::Caesar(3)] {
				if ui.button(op.label()).clicked() { chosen = Some(op); ui.close_menu(); }
			}
		});
		ui.menu_button("Hashing", |ui| {
			for algo in HashAlgo::ALL {
				if ui.button(algo.label()).clicked() { chosen = Some(CodecOp::Hash(algo)); ui.close_menu(); }
			}
			ui.separator();
			if ui.button("HMAC").clicked() { chosen = Some(CodecOp::Hmac { algo: HashAlgo::Sha256, key: String::new(), format: DataFormat::Utf8 }); ui.close_menu(); }
		});
		ui.menu_button("Ciphers", |ui| {
			if ui.button("XOR").clicked() { chosen = Some(CodecOp::Xor { key: String::new(), format: DataFormat::Utf8 }); ui.close_menu(); }
			if ui.button("RC4").clicked() { chosen = Some(CodecOp::Rc4 { key: String::new(), format: DataFormat::Utf8 }); ui.close_menu(); }
			ui.separator();
			for algo in [BlockAlgo::Aes, BlockAlgo::Des, BlockAlgo::TripleDes] {
				if ui.button(format!("{} encrypt", algo.label())).clicked() { chosen = Some(CodecOp::Cipher { algo, mode: CipherMode::Cbc, encrypt: true, key: String::new(), key_format: DataFormat::Hex, iv: String::new(), iv_format: DataFormat::Hex }); ui.close_menu(); }
				if ui.button(format!("{} decrypt", algo.label())).clicked() { chosen = Some(CodecOp::Cipher { algo, mode: CipherMode::Cbc, encrypt: false, key: String::new(), key_format: DataFormat::Hex, iv: String::new(), iv_format: DataFormat::Hex }); ui.close_menu(); }
			}
		});
		ui.menu_button("Smart", |ui| {
			for op in [CodecOp::Magic, CodecOp::JwtDecode, CodecOp::PrettyJson] {
				if ui.button(op.label()).clicked() { chosen = Some(op); ui.close_menu(); }
			}
		});
		if let Some(op) = chosen { self.codec_recipe.push(op); }
	}

	fn codec_op_row(ui: &mut egui::Ui, op: &mut CodecOp) {
		let key_editor = |ui: &mut egui::Ui, key: &mut String, format: &mut DataFormat| {
			ui.label("key");
			ui.add(egui::TextEdit::singleline(key).hint_text("key").desired_width(150.0));
			egui::ComboBox::from_id_salt(("codec_key_fmt", key as *const String)).width(74.0).selected_text(format.label()).show_ui(ui, |ui| {
				for value in DataFormat::ALL { ui.selectable_value(format, value, value.label()); }
			});
		};
		match op {
			CodecOp::Caesar(shift) => { ui.add(egui::DragValue::new(shift).range(0..=25).prefix("shift ")); }
			CodecOp::Xor { key, format } | CodecOp::Rc4 { key, format } => key_editor(ui, key, format),
			CodecOp::Hash(algo) => { egui::ComboBox::from_id_salt(("codec_hash", algo as *const HashAlgo)).selected_text(algo.label()).show_ui(ui, |ui| { for value in HashAlgo::ALL { ui.selectable_value(algo, value, value.label()); } }); }
			CodecOp::Hmac { algo, key, format } => {
				egui::ComboBox::from_id_salt(("codec_hmac", algo as *const HashAlgo)).width(100.0).selected_text(algo.label()).show_ui(ui, |ui| { for value in HashAlgo::ALL { ui.selectable_value(algo, value, value.label()); } });
				key_editor(ui, key, format);
			}
			CodecOp::Cipher { algo, mode, encrypt, key, key_format, iv, iv_format } => {
				egui::ComboBox::from_id_salt(("codec_cipher_algo", key as *const String)).width(64.0).selected_text(algo.label()).show_ui(ui, |ui| { for value in [BlockAlgo::Aes, BlockAlgo::Des, BlockAlgo::TripleDes] { ui.selectable_value(algo, value, value.label()); } });
				egui::ComboBox::from_id_salt(("codec_cipher_mode", key as *const String)).width(64.0).selected_text(mode.label()).show_ui(ui, |ui| { for value in [CipherMode::Ecb, CipherMode::Cbc, CipherMode::Ctr] { ui.selectable_value(mode, value, value.label()); } });
				egui::ComboBox::from_id_salt(("codec_cipher_dir", key as *const String)).width(84.0).selected_text(if *encrypt { "encrypt" } else { "decrypt" }).show_ui(ui, |ui| { ui.selectable_value(encrypt, true, "encrypt"); ui.selectable_value(encrypt, false, "decrypt"); });
				key_editor(ui, key, key_format);
				if *mode != CipherMode::Ecb {
					ui.label("IV");
					ui.add(egui::TextEdit::singleline(iv).hint_text("IV / nonce").desired_width(120.0));
					egui::ComboBox::from_id_salt(("codec_iv_fmt", iv as *const String)).width(74.0).selected_text(iv_format.label()).show_ui(ui, |ui| { for value in DataFormat::ALL { ui.selectable_value(iv_format, value, value.label()); } });
				}
			}
			_ => {}
		}
	}

	fn show_codec(&mut self, ctx: &egui::Context) {
		let input_bytes = self.codec_input_format.parse(&self.codec_input);
		let result = match &input_bytes {
			Ok(bytes) => run_recipe(bytes.clone(), &self.codec_recipe).map_err(|(index, error)| format!("Step {} ({}): {error}", index + 1, self.codec_recipe[index].label())),
			Err(error) => Err(error.clone()),
		};
		egui::TopBottomPanel::top("codec_input").resizable(true).default_height(150.0).show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.heading("Codec");
				ui.weak("A CyberChef-style workbench: stack operations into a recipe applied top to bottom.");
			});
			ui.horizontal(|ui| {
				ui.label("Input");
				for value in DataFormat::ALL { ui.selectable_value(&mut self.codec_input_format, value, value.label()); }
				ui.weak(match &input_bytes { Ok(bytes) => format!("{} bytes", bytes.len()), Err(_) => "invalid input".to_owned() });
			});
			egui::ScrollArea::vertical().id_salt("codec_input_scroll").show(ui, |ui| {
				ui.add(egui::TextEdit::multiline(&mut self.codec_input).code_editor().desired_rows(3).desired_width(f32::INFINITY).hint_text("Text to transform, or paste something to decode"));
			});
		});
		let forward_rendered = result.as_ref().ok().map(|bytes| self.codec_output_format.render(bytes));
		let inverse_recipe = recipe_inverse(&self.codec_recipe);
		let mut send_to_input: Option<String> = None;
		let mut new_input: Option<String> = None;
		egui::TopBottomPanel::bottom("codec_output").resizable(true).default_height(220.0).show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.label("Output");
				for value in DataFormat::ALL { ui.selectable_value(&mut self.codec_output_format, value, value.label()); }
				match &result {
					Ok(bytes) => {
						ui.weak(format!("{} bytes", bytes.len()));
						if ui.button("Copy").clicked() { ui.ctx().copy_text(self.codec_output.clone()); }
						if ui.button("Send to input").on_hover_text("Use this output as the new input and clear the recipe").clicked() { send_to_input = forward_rendered.clone(); }
					}
					Err(_) => { ui.colored_label(ui.visuals().error_fg_color, "error"); }
				}
			});
			if let Some(error) = result.as_ref().err() {
				ui.separator();
				egui::ScrollArea::vertical().id_salt("codec_output_scroll").auto_shrink([false, false]).show(ui, |ui| { ui.colored_label(ui.visuals().error_fg_color, error); });
				return;
			}
			let editable = inverse_recipe.is_some();
			if editable {
				ui.weak("Editable: your changes run the recipe in reverse to rebuild the input.");
			} else {
				ui.weak("Editable, but the recipe can't be reversed (hash, uppercase, Magic…), so edits won't update the input.");
			}
			ui.separator();
			if let Some(rendered) = &forward_rendered {
				if *rendered != self.codec_output_synced {
					self.codec_output = rendered.clone();
					self.codec_output_synced = rendered.clone();
				}
			}
			egui::ScrollArea::both().id_salt("codec_output_scroll").auto_shrink([false, false]).show(ui, |ui| {
				let response = ui.add(egui::TextEdit::multiline(&mut self.codec_output).code_editor().desired_rows(4).desired_width(f32::INFINITY));
				if editable && response.changed() {
					if let (Some(inverse), Ok(bytes)) = (&inverse_recipe, self.codec_output_format.parse(&self.codec_output)) {
						if let Ok(back) = run_recipe(bytes, inverse) { new_input = Some(self.codec_input_format.render(&back)); }
					}
				}
			});
		});
		if let Some(rendered) = send_to_input {
			self.codec_input = rendered;
			self.codec_input_format = self.codec_output_format;
			self.codec_recipe.clear();
			self.codec_output.clear();
			self.codec_output_synced.clear();
		}
		if let Some(input) = new_input { self.codec_input = input; }
		egui::CentralPanel::default().show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.strong(format!("Recipe ({} steps)", self.codec_recipe.len()));
				ui.menu_button("Add operation", |ui| self.codec_add_menu(ui));
				if ui.add_enabled(!self.codec_recipe.is_empty(), egui::Button::new("Clear")).clicked() { self.codec_recipe.clear(); }
			});
			ui.separator();
			if self.codec_recipe.is_empty() {
				ui.weak("The recipe is empty, so the output equals the input. Add operations to build a transformation.");
				return;
			}
			let mut action: Option<(&str, usize)> = None;
			let last = self.codec_recipe.len() - 1;
			egui::ScrollArea::vertical().id_salt("codec_recipe_scroll").auto_shrink([false, false]).show(ui, |ui| {
				for position in 0..self.codec_recipe.len() {
					egui::Frame::group(ui.style()).show(ui, |ui| {
						ui.horizontal_wrapped(|ui| {
							ui.weak(format!("{}.", position + 1));
							ui.strong(self.codec_recipe[position].label());
							Self::codec_op_row(ui, &mut self.codec_recipe[position]);
							ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
								if ui.button("del").on_hover_text("Remove").clicked() { action = Some(("remove", position)); }
								if ui.add_enabled(position < last, egui::Button::new("dn")).clicked() { action = Some(("down", position)); }
								if ui.add_enabled(position > 0, egui::Button::new("up")).clicked() { action = Some(("up", position)); }
							});
						});
					});
				}
			});
			match action {
				Some(("remove", position)) => { self.codec_recipe.remove(position); }
				Some(("up", position)) => self.codec_recipe.swap(position, position - 1),
				Some(("down", position)) => self.codec_recipe.swap(position, position + 1),
				_ => {}
			}
		});
	}

	fn show_websockets(&mut self, ctx: &egui::Context) {
		let format_time = |millis: i64, pattern: &str| chrono::Local.timestamp_millis_opt(millis).single().map_or_else(|| "—".to_owned(), |time| time.format(pattern).to_string());
		let mut clear = false;
		let mut request_action: Option<RequestAction> = None;
		egui::SidePanel::left("websocket_sessions").resizable(true).default_width(340.0).show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.heading("WebSocket sessions");
				if ui.add_enabled(!self.websocket_sessions.is_empty(), egui::Button::new("Clear")).clicked() { clear = true; }
			});
			ui.separator();
			if self.websocket_sessions.is_empty() {
				ui.weak("No WebSocket connections captured yet. Browse a site that uses ws:// or wss:// through the proxy.");
			}
					egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
					let sessions: Vec<_> = self.websocket_sessions.iter().rev()
						.map(|s| (s.id, s.url.clone(), s.opened, s.closed, s.status, s.messages.len()))
						.collect();
					let host_counts: std::collections::HashMap<String, usize> = {
						let mut m: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
						for (_, url, _, _, _, _) in &sessions {
							let h = url.trim_start_matches("wss://").trim_start_matches("ws://").split('/').next().unwrap_or("").to_owned();
							*m.entry(h).or_insert(0) += 1;
						}
						m
					};
					for (id, url, opened, closed, status, msg_count) in sessions {
						let state = match (closed, status) {
							(_, Some(s)) if s != 101 => format!("rejected ({s})"),
							(Some(_), _) => "closed".to_owned(),
							(None, _) => "open".to_owned(),
						};
						let host = url.trim_start_matches("wss://").trim_start_matches("ws://").split('/').next().unwrap_or("").to_owned();
						let chain_count = host_counts.get(&host).copied().unwrap_or(1);
						let label = format!("{url}\n{state} · {msg_count} messages · {}", format_time(opened, "%H:%M:%S"));
						let row = ui.selectable_label(self.selected_websocket == Some(id), label);
						if row.clicked() {
							self.selected_websocket = Some(id);
							self.selected_websocket_message = None;
						}
						row.context_menu(|ui| Self::ws_session_menu_items(ui, id, &host, chain_count, &mut request_action));
					}
				});
		});
		if clear {
			self.websocket_sessions.clear();
			self.selected_websocket = None;
			self.selected_websocket_message = None;
		}
		let Some(session) = self.selected_websocket.and_then(|id| self.websocket_sessions.iter().find(|session| session.id == id)) else {
			egui::CentralPanel::default().show(ctx, |ui| { ui.label("Select a WebSocket session to see its messages."); });
			return;
		};
		let filter = self.websocket_filter.to_lowercase();
		let visible: Vec<usize> = session.messages.iter().enumerate().filter(|(_, message)| {
			(message.direction == WsDirection::ToServer && self.websocket_show_to_server || message.direction == WsDirection::ToClient && self.websocket_show_to_client)
				&& !(self.websocket_hide_control && matches!(message.opcode, 9 | 10))
				&& (filter.is_empty() || message.text.to_lowercase().contains(&filter))
		}).map(|(position, _)| position).collect();
		let selected_message = self.selected_websocket_message.and_then(|position| session.messages.get(position).map(|message| (position, message)));
		egui::TopBottomPanel::bottom("websocket_message_detail")
			.resizable(true)
			.default_height(ctx.available_rect().height() * 0.4)
			.show(ctx, |ui| {
				egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
					let ws_session_id = session.id;
					if let Some((position, message)) = selected_message {
						ui.horizontal(|ui| {
							ui.heading("Message");
							ui.label(format!("#{}", position + 1));
							ui.colored_label(message.direction.color(), message.direction.label());
							ui.label(format!("· {} · {} bytes · {}", ws_opcode_name(message.opcode), message.length, format_time(message.time, "%H:%M:%S%.3f")));
						});
						ui.separator();
						let pretty = (!message.binary).then(|| serde_json::from_str::<serde_json::Value>(&message.text).ok())
							.flatten()
							.filter(|value| value.is_object() || value.is_array())
							.and_then(|value| serde_json::to_string_pretty(&value).ok());
						selectable_with_menu(&self.detail_cache, &self.colors.syntax, &self.readonly_text_ids, &self.last_uncoder_sel, ui, pretty.as_deref().unwrap_or(&message.text), SyntaxMode::Body, &mut request_action,
							|ui, request_action| Self::ws_frame_menu_items(ui, ws_session_id, position, request_action));
					} else {
						ui.horizontal(|ui| {
							ui.heading("Handshake");
						});
						ui.separator();
						ui.strong("Request");
						let host = session.url.trim_start_matches("wss://").trim_start_matches("ws://").split('/').next().unwrap_or("").to_owned();
						let chain_count = self.websocket_sessions.iter()
							.filter(|s| s.url.trim_start_matches("wss://").trim_start_matches("ws://").split('/').next().unwrap_or("") == host)
							.count();
						selectable_with_menu(&self.detail_cache, &self.colors.syntax, &self.readonly_text_ids, &self.last_uncoder_sel, ui, &session.request, SyntaxMode::Http, &mut request_action,
							|ui, request_action| Self::ws_session_menu_items(ui, ws_session_id, &host, chain_count, request_action));
						ui.separator();
						ui.strong("Response");
						selectable_with_uncoder(&self.detail_cache, &self.colors.syntax, &self.readonly_text_ids, &self.last_uncoder_sel, ui, &session.response, SyntaxMode::Http, &mut request_action);
					}
				});
			});
		let mut clicked = None;
		egui::CentralPanel::default().show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.heading(&session.url);
			});
			let state = match session.closed {
				Some(closed) => format!("Closed at {}", format_time(closed, "%H:%M:%S")),
				None => "Open".to_owned(),
			};
			ui.weak(format!("Opened {} · {state} · {} messages ({} shown)", format_time(session.opened, "%H:%M:%S %d %b %Y"), session.messages.len(), visible.len()));
			ui.horizontal_wrapped(|ui| {
				ui.add(egui::TextEdit::singleline(&mut self.websocket_filter).hint_text("Filter messages").desired_width(220.0));
				ui.checkbox(&mut self.websocket_show_to_server, egui::RichText::new(WsDirection::ToServer.label()).color(WsDirection::ToServer.color()));
				ui.checkbox(&mut self.websocket_show_to_client, egui::RichText::new(WsDirection::ToClient.label()).color(WsDirection::ToClient.color()));
				ui.checkbox(&mut self.websocket_hide_control, "Hide ping/pong");
				if self.selected_websocket_message.is_some() && ui.button("Show handshake").clicked() { clicked = Some(None); }
			});
			ui.separator();
			egui::ScrollArea::both().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
				egui::Grid::new("websocket_messages").striped(true).show(ui, |ui| {
					for heading in ["#", "Direction", "Type", "Length", "Time", "Data"] { ui.strong(heading); }
					ui.end_row();
					for &position in &visible {
						let message = &session.messages[position];
						let ws_sid = session.id;
						let selected = self.selected_websocket_message == Some(position);
						let preview: String = message.text.chars().take(120).map(|character| if character.is_control() { ' ' } else { character }).collect();
						let cells = [
							egui::RichText::new((position + 1).to_string()),
							egui::RichText::new(message.direction.label()).color(message.direction.color()),
							egui::RichText::new(ws_opcode_name(message.opcode)),
							egui::RichText::new(message.length.to_string()),
							egui::RichText::new(format_time(message.time, "%H:%M:%S%.3f")),
							egui::RichText::new(preview).monospace(),
						];
						for cell in cells {
							let r = ui.selectable_label(selected, cell);
							if r.clicked() { clicked = Some(Some(position)); }
							r.context_menu(|ui| Self::ws_frame_menu_items(ui, ws_sid, position, &mut request_action));
						}
						ui.end_row();
					}
				});
			});
		});
		if let Some(message) = clicked { self.selected_websocket_message = message; }
		if let Some(action) = request_action { self.apply_request_action(action); }
	}

	fn show_redirect_chain(&self, ui: &mut egui::Ui, chain: &RedirectChain, request_action: &mut Option<RequestAction>) {
		let width = (ui.available_width() - 14.0).max(120.0);
		egui::Frame::group(ui.style()).show(ui, |ui| {
			ui.set_width(width);
			ui.horizontal_wrapped(|ui| {
				ui.strong(format!("Redirect chain · {} hops", chain.hops.len()));
				if let Some(target) = &chain.target {
					ui.separator();
					match chain.next {
						Some(next) => {
							if ui.button("Follow Redirection").on_hover_text(format!("Go to the request for {target}")).clicked() {
								*request_action = Some(RequestAction::Select(next));
							}
						}
						None => {
							ui.add_enabled(false, egui::Button::new("Follow Redirection"))
								.on_disabled_hover_text("The redirect target was not requested in the captured traffic");
							if ui.button("Send target to Repeater").clicked() {
								*request_action = Some(RequestAction::SendUrlToRepeater(target.clone()));
							}
						}
					}
				}
			});
			egui::ScrollArea::both()
				.id_salt("redirect_chain_scroll")
				.max_width(width)
				.max_height(160.0)
				.auto_shrink([false, true])
				.show(ui, |ui| egui::Grid::new("redirect_chain_grid").num_columns(3).spacing([8.0, 2.0]).show(ui, |ui| {
				for (position, hop) in chain.hops.iter().enumerate() {
					ui.weak(format!("{}.", position + 1));
					match hop.status {
						Some(status) => ui.colored_label(status_color(Some(status)), egui::RichText::new(status.to_string()).strong()),
						None if hop.request.is_some() => ui.colored_label(status_color(None), "—"),
						None => ui.colored_label(DISCOVERED_TEXT, egui::RichText::new("not captured").italics()),
					};
					let text = egui::RichText::new(format!("{} {}", hop.method, hop.url)).monospace();
					match hop.request {
						Some(request) => {
							let current = position == chain.current;
							let row = ui.selectable_label(current, if current { text.strong() } else { text });
							if row.clicked() && !current { *request_action = Some(RequestAction::Select(request)); }
							Self::request_menu(&row, request, request_action);
						}
						None => {
							let row = ui.label(text.italics().color(DISCOVERED_TEXT));
							Self::url_menu(&row, &hop.url, request_action);
						}
					}
					ui.end_row();
				}
			}));
			for note in &chain.notes {
				ui.add(egui::Label::new(egui::RichText::new(format!("⚠ {note}")).color(egui::Color32::from_rgb(255, 193, 7))).wrap());
			}
		});
		ui.add_space(4.0);
	}

	fn show_repeater(&mut self, ctx: &egui::Context) {
		let mut request_action: Option<RequestAction> = None;
		egui::CentralPanel::default().show(ctx, |ui| {
			let mut close_session = None;
			let mut close_ws_session = None;
			let mut start_rename = None;
			let mut finish_rename = None;
			ui.horizontal_wrapped(|ui| {
				for tab in &self.repeater_tabs {
					if let Some((rename_id, text)) = self.repeater_rename.as_mut().filter(|(rename_id, _)| *rename_id == tab.id) {
						let edit = ui.add(egui::TextEdit::singleline(text).desired_width(140.0));
						if !edit.has_focus() && !edit.lost_focus() { edit.request_focus(); }
						if ui.input(|input| input.key_pressed(egui::Key::Escape)) {
							finish_rename = Some(None);
						} else if edit.lost_focus() {
							finish_rename = Some(Some((*rename_id, text.trim().to_owned())));
						}
					} else {
						let selected = self.selected_repeater == Some(tab.id) && self.selected_ws_repeater.is_none();
						let label = ui.selectable_label(selected, &tab.title);
						if label.clicked() { self.selected_repeater = Some(tab.id); self.selected_ws_repeater = None; }
						if label.double_clicked() { start_rename = Some((tab.id, tab.title.clone())); }
						label.context_menu(|ui| {
							if ui.button("Rename").clicked() {
								start_rename = Some((tab.id, tab.title.clone()));
								ui.close_menu();
							}
							if ui.button("Close").clicked() {
								close_session = Some(tab.id);
								ui.close_menu();
							}
						});
					}
					if ui.small_button("x").on_hover_text("Close session").clicked() {
						close_session = Some(tab.id);
					}
				}
				if !self.ws_repeater_tabs.is_empty() && !self.repeater_tabs.is_empty() {
					ui.separator();
				}
				for ws_tab in &self.ws_repeater_tabs {
					let selected = self.selected_ws_repeater == Some(ws_tab.id);
					let title = format!("WS: {}", ws_tab.title);
					let loading_marker = if ws_tab.loading { " ..." } else { "" };
					let label = ui.selectable_label(selected, format!("{title}{loading_marker}"));
					if label.clicked() { self.selected_ws_repeater = Some(ws_tab.id); }
					label.context_menu(|ui| {
						if ui.button("Close").clicked() {
							close_ws_session = Some(ws_tab.id);
							ui.close_menu();
						}
					});
					if ui.small_button("x").on_hover_text("Close WS session").clicked() {
						close_ws_session = Some(ws_tab.id);
					}
				}
			});
			if let Some(result) = finish_rename {
				if let Some((id, title)) = result.filter(|(_, title)| !title.is_empty()) {
					if let Some(tab) = self.repeater_tabs.iter_mut().find(|tab| tab.id == id) { tab.title = title; }
				}
				self.repeater_rename = None;
			}
			if let Some(rename) = start_rename {
				self.selected_repeater = Some(rename.0);
				self.repeater_rename = Some(rename);
			}
			if let Some(id) = close_session {
				self.repeater_tabs.retain(|tab| tab.id != id);
				if self.selected_repeater == Some(id) {
					self.selected_repeater = self.repeater_tabs.first().map(|tab| tab.id);
				}
			}
			if let Some(id) = close_ws_session {
				self.ws_repeater_tabs.retain(|tab| tab.id != id);
				if self.selected_ws_repeater == Some(id) {
					self.selected_ws_repeater = self.ws_repeater_tabs.first().map(|tab| tab.id);
				}
			}
			ui.separator();
			if let Some(ws_id) = self.selected_ws_repeater {
				let send_command = {
					let Some(ws_tab) = self.ws_repeater_tabs.iter_mut().find(|t| t.id == ws_id) else {
						ui.label("No WS session selected.");
						return;
					};
					Self::show_ws_repeater_tab(ui, ws_tab)
				};
				if let Some(command) = send_command {
					let _ = self.ws_repeater_tx.send(command);
				}
				return;
			}
			let Some(id) = self.selected_repeater else {
				ui.label("Right-click a request in History and choose Send to Repeater.");
				return;
			};
			let Some(tab) = self.repeater_tabs.iter_mut().find(|tab| tab.id == id) else {
				ui.label("No session selected.");
				return;
			};
			ui.horizontal(|ui| {
				ui.heading(&tab.title);
				ui.separator();
				egui::ComboBox::from_id_salt("repeater_scheme")
					.selected_text(&tab.scheme)
					.show_ui(ui, |ui| {
						ui.selectable_value(&mut tab.scheme, "http".to_owned(), "HTTP");
						ui.selectable_value(&mut tab.scheme, "https".to_owned(), "HTTPS");
					});
				if ui.add_enabled(!tab.loading, egui::Button::new(egui::RichText::new("Send Request").color(egui::Color32::WHITE).strong()).fill(ACCENT_BLUE)).on_hover_text("Ctrl+Shift+S").clicked() { start_repeater_request(tab, &self.repeater_tx); }
				ui.separator();
				let total = tab.attempts.len();
				let previous = match tab.viewing { None => total.checked_sub(1), Some(position) => position.checked_sub(1) };
				let next = tab.viewing.map(|position| (position + 1 < total).then_some(position + 1));
				if ui.add_enabled(previous.is_some(), egui::Button::new(" < ")).on_hover_text("Previous request in this tab's history").clicked() {
					tab.viewing = previous;
				}
				if ui.add_enabled(next.is_some(), egui::Button::new(" > ")).on_hover_text("Next request (the last step returns to the editor)").clicked() {
					tab.viewing = next.flatten();
				}
				let selected_text = match tab.viewing {
					Some(position) => format!("History #{} of {total}", position + 1),
					None => format!("Editor · {total} sent"),
				};
				egui::ComboBox::from_id_salt(("repeater_history", tab.id))
					.width(260.0)
					.selected_text(selected_text)
					.show_ui(ui, |ui| {
						ui.selectable_value(&mut tab.viewing, None, "Editor (current request)");
						for position in (0..total).rev() {
							let label = egui::RichText::new(tab.attempts[position].summary(position)).color(status_color(tab.attempts[position].status()));
							ui.selectable_value(&mut tab.viewing, Some(position), label);
						}
					});
			});
			ui.separator();
			if let Some(position) = tab.viewing.filter(|position| *position < tab.attempts.len()) {
				let mut load = false;
				let mut back = false;
				let mut send_from_history = false;
				let summary = tab.attempts[position].summary(position);
				let scheme_label = tab.attempts[position].scheme.clone();
				let mut title = tab.attempts[position].title.clone();
				ui.horizontal(|ui| {
					ui.colored_label(egui::Color32::from_rgb(255, 193, 7), format!("Viewing history {summary}"));
					if let Some(scheme) = &scheme_label { ui.weak(format!("({scheme})")); }
					ui.label("Name:");
					if ui.add(egui::TextEdit::singleline(&mut title).hint_text("optional name").desired_width(140.0)).changed() {
						tab.attempts[position].title = title;
					}
					if ui.add_enabled(!tab.loading, egui::Button::new(egui::RichText::new("Send Request").color(egui::Color32::WHITE).strong()).fill(ACCENT_BLUE)).on_hover_text("Send the request below (edit it first if needed); the result is added as a new history entry").clicked() { send_from_history = true; }
					if ui.button("Load into editor").on_hover_text("Copy this request into the editor so you can modify and resend it").clicked() { load = true; }
					if ui.button("Back to editor").clicked() { back = true; }
				});
				let palette = self.colors.syntax.clone();
				ui.columns(2, |columns| {
					columns[0].label("Request (editable)");
					let size = columns[0].available_size();
					let attempt = &mut tab.attempts[position];
					let (request_response, selection) = syntax_editable_selection(&mut columns[0], &mut attempt.request, &palette, size);
					wire_uncoder_selection(&mut columns[0], &request_response, selection, &self.last_uncoder_sel, &mut request_action);
					columns[1].label("Response");
					egui::ScrollArea::both().id_salt("repeater_history_response").auto_shrink([false, false]).show(&mut columns[1], |ui| {
						selectable_with_uncoder(&self.detail_cache, &self.colors.syntax, &self.readonly_text_ids, &self.last_uncoder_sel, ui, &tab.attempts[position].response, SyntaxMode::Http, &mut request_action);
					});
				});
				if send_from_history {
					tab.request = tab.attempts[position].request.clone();
					if let Some(scheme) = tab.attempts[position].scheme.clone() { tab.scheme = scheme; }
					start_repeater_request(tab, &self.repeater_tx);
					tab.viewing = None;
				}
				if load {
					tab.request = tab.attempts[position].request.clone();
					if let Some(scheme) = tab.attempts[position].scheme.clone() { tab.scheme = scheme; }
					tab.viewing = None;
				}
				if back { tab.viewing = None; }
				return;
			}
			let response_key = tab.response.len();
			if response_key != tab.graphql_schema_key && tab.response.contains("__schema") {
				let parsed = parse_graphql_introspection(http_request_body(&tab.response));
				tab.graphql_schema_key = response_key;
				if parsed.is_some() {
					tab.graphql_schema = parsed;
					tab.graphql_view = true;
					tab.graphql_nav = tab.graphql_schema.as_ref().and_then(|s| s.query_type.clone()).into_iter().collect();
					tab.graphql_query = graphql_query_from_body(http_request_body(&tab.request)).map(|q| format_graphql_query(&q)).unwrap_or_default();
				}
			}
			let body = http_request_body(&tab.request).to_owned();
			let is_graphql = body_is_graphql(&body) || tab.graphql_schema.is_some();
			let mut do_introspect = false;
			let mut do_prettify = false;
			ui.horizontal(|ui| {
				if is_graphql {
					ui.label("View:");
					if ui.selectable_label(!tab.graphql_view, "Raw").clicked() { tab.graphql_view = false; }
					if ui.selectable_label(tab.graphql_view, "GraphQL").clicked() {
						tab.graphql_view = true;
						tab.graphql_query = graphql_query_from_body(&body).map(|q| format_graphql_query(&q)).unwrap_or_default();
						if tab.graphql_nav.is_empty() {
							if let Some(root) = tab.graphql_schema.as_ref().and_then(|s| s.query_type.clone()) { tab.graphql_nav = vec![root]; }
						}
					}
					ui.separator();
				}
				if ui.button("Introspect").on_hover_text("Replace the body with a schema introspection query and send it").clicked() { do_introspect = true; }
				if ui.button("Prettify").on_hover_text("Pretty-print the JSON request body").clicked() { do_prettify = true; }
				if let Some(schema) = &tab.graphql_schema {
					ui.weak(format!("schema: {} queries \u{b7} {} mutations \u{b7} {} subscriptions \u{b7} {} types", schema.queries().len(), schema.mutations().len(), schema.subscriptions().len(), schema.type_count()));
				}
			});
			if do_introspect {
				tab.request = ensure_graphql_post(&tab.request);
				tab.request = set_http_request_body(&tab.request, &graphql_json_body(GRAPHQL_INTROSPECTION));
				start_repeater_request(tab, &self.repeater_tx);
			}
			if do_prettify {
				let current = http_request_body(&tab.request).trim().to_owned();
				if let Ok(value) = serde_json::from_str::<serde_json::Value>(&current) {
					if let Ok(pretty) = serde_json::to_string_pretty(&value) {
						tab.request = set_http_request_body(&tab.request, &pretty);
					}
				}
			}
			let palette = self.colors.syntax.clone();
			let pane_h = (ui.available_height() - 26.0).max(80.0);
			if tab.graphql_view && is_graphql {
				let schema = tab.graphql_schema.clone();
				ui.columns(2, |columns| {
					let (left, right) = columns.split_at_mut(1);
					let ui = &mut left[0];
					let col_w = ui.available_width();
					egui::ScrollArea::vertical().id_salt(("gql_left", tab.id)).max_height(pane_h).auto_shrink([false, false]).show(ui, |ui| {
					ui.set_max_width(col_w);
					ui.label("GraphQL query (editable)");
					let changed = ui.add(egui::TextEdit::multiline(&mut tab.graphql_query).code_editor().desired_rows(6).desired_width(f32::INFINITY).id_salt(("gql_q", tab.id))).changed();
					if changed {
						let mut envelope = serde_json::from_str::<serde_json::Value>(http_request_body(&tab.request).trim()).ok().filter(serde_json::Value::is_object).unwrap_or_else(|| serde_json::json!({}));
						envelope["query"] = serde_json::Value::String(tab.graphql_query.clone());
						tab.request = set_http_request_body(&tab.request, &envelope.to_string());
					}
					ui.separator();
					match &schema {
						Some(schema) => {
							if tab.graphql_nav.is_empty() {
								if let Some(root) = schema.query_type.clone() { tab.graphql_nav = vec![root]; }
							}
							ui.strong("Schema explorer");
							ui.weak("Pick a root, then click a field marked > to drill into its type; + adds it to the query above.");
							ui.horizontal(|ui| {
								ui.label("Root:");
								if schema.query_type.is_some() && ui.button("Query").clicked() { tab.graphql_nav = schema.query_type.clone().into_iter().collect(); }
								if schema.mutation_type.is_some() && ui.button("Mutation").clicked() { tab.graphql_nav = schema.mutation_type.clone().into_iter().collect(); }
								if schema.subscription_type.is_some() && ui.button("Subscription").clicked() { tab.graphql_nav = schema.subscription_type.clone().into_iter().collect(); }
							});
							let mut go_to: Option<usize> = None;
							ui.horizontal_wrapped(|ui| {
								ui.label("Path:");
								for (depth, type_name) in tab.graphql_nav.iter().enumerate() {
									if depth > 0 { ui.label(">"); }
									if ui.link(egui::RichText::new(type_name).strong()).clicked() { go_to = Some(depth); }
								}
							});
							if let Some(depth) = go_to { tab.graphql_nav.truncate(depth + 1); }
							let current = tab.graphql_nav.last().cloned().unwrap_or_default();
							let fields = schema.fields_of(&current).to_vec();
							let mut drill: Option<String> = None;
							let mut add_field: Option<String> = None;
							ui.separator();
							ui.label(egui::RichText::new(format!("{current}  ({} fields)", fields.len())).monospace().strong());
								if fields.is_empty() { ui.weak("No fields on this type (scalar, enum, union or unknown)."); }
								for field in &fields {
									let navigable = schema.types.contains_key(&field.type_base);
									ui.horizontal(|ui| {
										if ui.small_button("+").on_hover_text("Add this field to the query above").clicked() { add_field = Some(field.name.clone()); }
										let args = if field.args.is_empty() { String::new() } else { format!("({})", field.args.join(", ")) };
										let text = format!("{}{args}: {}{}", field.name, field.type_name, if navigable { "   >" } else { "" });
										if navigable {
											let button = egui::Button::new(egui::RichText::new(text).monospace()).fill(egui::Color32::from_rgb(40, 60, 90)).truncate();
											let w = ui.available_width().max(24.0);
											if ui.add_sized([w, 22.0], button).on_hover_text(format!("Drill into {}", field.type_base)).clicked() { drill = Some(field.type_base.clone()); }
										} else {
											let w = ui.available_width().max(24.0);
											ui.add_sized([w, 22.0], egui::Label::new(egui::RichText::new(text).monospace()).truncate());
										}
									});
								}
							if let Some(type_name) = drill { tab.graphql_nav.push(type_name); }
							if let Some(field_name) = add_field {
								tab.graphql_query = graphql_insert_field(&tab.graphql_query, &field_name);
								let mut envelope = serde_json::from_str::<serde_json::Value>(http_request_body(&tab.request).trim()).ok().filter(serde_json::Value::is_object).unwrap_or_else(|| serde_json::json!({}));
								envelope["query"] = serde_json::Value::String(tab.graphql_query.clone());
								tab.request = set_http_request_body(&tab.request, &envelope.to_string());
							}
						}
						None => { ui.weak("No schema yet. Click Introspect and send to explore the schema here."); }
					}
					});
					let ui = &mut right[0];
					ui.label("Response");
					egui::ScrollArea::both().id_salt(("gql_resp", tab.id)).max_height(pane_h).auto_shrink([false, false]).show(ui, |ui| {
						selectable_with_uncoder(&self.detail_cache, &palette, &self.readonly_text_ids, &self.last_uncoder_sel, ui, &tab.response, SyntaxMode::Http, &mut request_action);
					});
				});
			} else {
				ui.columns(2, |columns| {
					columns[0].label("Request");
					let size = columns[0].available_size();
					egui::ScrollArea::vertical().id_salt(("rep_req", tab.id)).max_height(pane_h).auto_shrink([false, false]).show(&mut columns[0], |ui| {
						let (request_response, selection) = syntax_editable_selection(ui, &mut tab.request, &palette, egui::vec2(size.x, 0.0));
						wire_uncoder_selection(ui, &request_response, selection, &self.last_uncoder_sel, &mut request_action);
					});
					columns[1].label("Response");
					egui::ScrollArea::both().id_salt(("rep_resp", tab.id)).max_height(pane_h).auto_shrink([false, false]).show(&mut columns[1], |ui| {
						selectable_with_uncoder(&self.detail_cache, &self.colors.syntax, &self.readonly_text_ids, &self.last_uncoder_sel, ui, &tab.response, SyntaxMode::Http, &mut request_action);
					});
				});
			}
		});
		if let Some(action) = request_action { self.apply_request_action(action); }
	}

	fn forward_selected_intercept(&mut self) {
		let Some(id) = self.selected_intercept else { return; };
		if let Some(index) = self.intercept_queue.iter().position(|item| item.id == id) {
			let item = self.intercept_queue.remove(index);
			let _ = item.continuation.send(InterceptDecision::Forward(item.content));
			self.selected_intercept = self.intercept_queue.get(index.min(self.intercept_queue.len().saturating_sub(1))).map(|item| item.id);
		}
	}

	fn drop_selected_intercept(&mut self) {
		let Some(id) = self.selected_intercept else { return; };
		if let Some(index) = self.intercept_queue.iter().position(|item| item.id == id) {
			let item = self.intercept_queue.remove(index);
			let _ = item.continuation.send(InterceptDecision::Drop);
			self.selected_intercept = self.intercept_queue.get(index.min(self.intercept_queue.len().saturating_sub(1))).map(|item| item.id);
		}
	}

	fn apply_server_port_configuration(&mut self) {
		let host = self.server_input.trim();
		if host.is_empty() {
			self.configuration_error = Some("Server cannot be empty.".to_owned());
			return;
		}
		let port = match self.port_input.trim().parse::<u16>() {
			Ok(port) if port > 0 => port,
			_ => {
				self.configuration_error = Some("Enter a port from 1 to 65535.".to_owned());
				return;
			}
		};
		let (reply, result) = mpsc::channel();
		if self.listener_tx.send(ListenerCommand { host: host.to_owned(), port, reply }).is_ok() {
			self.listener_result_rx = Some(result);
			self.configuration_pending = true;
			self.configuration_error = None;
		} else {
			self.configuration_error = Some("The proxy listener is unavailable.".to_owned());
		}
	}

	fn show_server_port_configuration(&mut self, ctx: &egui::Context) {
		if !self.configuration_open { return; }
		let mut open = self.configuration_open;
		let mut apply = false;
		let mut cancel = false;
		egui::Window::new("Server Configuration")
			.open(&mut open)
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.default_width(360.0)
			.show(ctx, |ui| {
				ui.label("Server");
				ui.text_edit_singleline(&mut self.server_input);
				ui.add_space(8.0);
				ui.label("Port");
				ui.text_edit_singleline(&mut self.port_input);
				ui.add_space(8.0);
				ui.label(format!("Currently listening on {}", self.listen_addr));
				if let Some(error) = &self.configuration_error {
					ui.colored_label(ui.visuals().error_fg_color, error);
				}
				if self.configuration_pending { ui.label("Applying configuration…"); }
				ui.horizontal(|ui| {
					if ui.button("Cancel").clicked() { cancel = true; }
					if ui.add_enabled(!self.configuration_pending, egui::Button::new("Apply")).clicked() { apply = true; }
				});
				ui.separator();
				ui.label("CA certificate: import it in your browser to intercept HTTPS traffic.");
				if ui.button("Download CA certificate").clicked() { self.certificate_message = Some(export_ca_certificate()); }
				match &self.certificate_message {
					Some(Ok(path)) => { ui.label(format!("Saved to {path}")); }
					Some(Err(error)) => { ui.colored_label(ui.visuals().error_fg_color, error); }
					None => {}
				}
			});
		let (enter, escape) = dialog_keys(ctx);
		if enter && !self.configuration_pending { apply = true; }
		if escape { cancel = true; }
		self.configuration_open = open && !cancel;
		if apply { self.apply_server_port_configuration(); }
	}

	fn show_scope_list(ui: &mut egui::Ui, id: &str, title: &str, rules: &mut Vec<String>, editor: &mut ScopeListEditor) {
		ui.group(|ui| {
			ui.set_width(ui.available_width());
			ui.strong(title);
			egui::ScrollArea::vertical().id_salt(id).max_height(140.0).auto_shrink([false, true]).show(ui, |ui| {
				if rules.is_empty() { ui.weak("No entries."); }
				for (index, rule) in rules.iter().enumerate() {
					if ui.selectable_label(editor.selected == Some(index), rule).clicked() { editor.selected = Some(index); }
				}
			});
			ui.horizontal(|ui| {
				let input = ui.add(egui::TextEdit::singleline(&mut editor.input).hint_text("https://example.com/path").desired_width(260.0));
				let submitted = input.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
				let rule = editor.input.trim().to_owned();
				if (ui.button("Add").clicked() || submitted) && !rule.is_empty() {
					if !rules.contains(&rule) { rules.push(rule); }
					editor.input.clear();
				}
				let can_remove = editor.selected.is_some_and(|index| index < rules.len());
				if ui.add_enabled(can_remove, egui::Button::new("Remove")).clicked() {
					if let Some(index) = editor.selected.take() { rules.remove(index); }
				}
			});
		});
	}

	fn show_columns_dialog(&mut self, ctx: &egui::Context) {
		let Some(draft) = self.columns_dialog.as_mut() else { return; };
		let mut accept = false;
		let mut cancel = false;
		egui::Window::new("Columns")
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.show(ctx, |ui| {
				ui.label("Choose which columns are shown and their order.");
				ui.weak("Drag the ⠿ handle to reorder (or use up/dn). Toggle a checkbox to show or hide a column.");
				ui.add_space(6.0);
				let mut move_column: Option<(usize, usize)> = None;
				let mut drop_target: Option<usize> = None;
				let last = draft.len().saturating_sub(1);
				let (_, dropped) = ui.dnd_drop_zone::<usize, ()>(egui::Frame::default(), |ui| {
					for (index, setting) in draft.iter_mut().enumerate() {
						let row = ui.horizontal(|ui| {
							ui.dnd_drag_source(egui::Id::new(("history_column_handle", index)), index, |ui| {
								ui.label(egui::RichText::new("⠿").weak());
							}).response.on_hover_cursor(egui::CursorIcon::Grab);
							ui.checkbox(&mut setting.visible, setting.column.title());
							if ui.add_enabled(index > 0, egui::Button::new("up")).on_hover_text("Move up").clicked() { move_column = Some((index, index - 1)); }
							if ui.add_enabled(index < last, egui::Button::new("dn")).on_hover_text("Move down").clicked() { move_column = Some((index, index + 1)); }
						}).response;
						// While another row is dragged over this one, show where it would land.
						if row.dnd_hover_payload::<usize>().is_some() {
							let rect = row.rect;
							let before = ui.input(|input| input.pointer.hover_pos()).is_none_or(|pos| pos.y < rect.center().y);
							let y = if before { rect.top() } else { rect.bottom() };
							ui.painter().hline(rect.x_range(), y, egui::Stroke::new(2.0_f32, ui.visuals().selection.stroke.color));
							drop_target = Some(if before { index } else { index + 1 });
						}
					}
				});
				if let (Some(source), Some(mut to)) = (dropped, drop_target) {
					let from = *source;
					if from < to { to -= 1; }
					let to = to.min(draft.len().saturating_sub(1));
					if from != to { let item = draft.remove(from); draft.insert(to, item); }
				}
				if let Some((from, to)) = move_column { draft.swap(from, to); }
				ui.add_space(6.0);
				let any_visible = draft.iter().any(|setting| setting.visible);
				if !any_visible { ui.colored_label(ui.visuals().error_fg_color, "Select at least one column."); }
				ui.horizontal(|ui| {
					if ui.add_enabled(any_visible, egui::Button::new("Accept")).clicked() { accept = true; }
					if ui.button("Cancel").clicked() { cancel = true; }
				});
			});
		let (enter, escape) = dialog_keys(ctx);
		if enter && draft.iter().any(|setting| setting.visible) { accept = true; }
		if escape { cancel = true; }
		if accept {
			if let Some(draft) = self.columns_dialog.take() { self.history_columns = draft; }
		} else if cancel {
			self.columns_dialog = None;
		}
	}

	fn show_filter_dialog(&mut self, ctx: &egui::Context) {
		let Some(draft) = self.filter_dialog.as_mut() else { return; };
		let mut apply = false;
		let mut cancel = false;
		let title = if draft.target == AppTab::Scope { "Scope Filter" } else { "History Filter" };
		let mut save_enter = false;
		let mut saved_message = self.saved_search_message.take();
		egui::Window::new(title)
			.id(egui::Id::new("traffic_filter_dialog"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.default_width(640.0)
			.show(ctx, |ui| {
				let filter = &mut draft.filter;
				ui.columns(2, |columns| {
					let ui = &mut columns[0];
					ui.group(|ui| {
						ui.set_width(ui.available_width());
						ui.strong("Filter by request type");
						ui.checkbox(&mut filter.show_only_in_scope, "Show only in-scope items");
						ui.checkbox(&mut filter.only_with_parameters, "Show only requests with parameters");
						ui.checkbox(&mut filter.hide_without_response, "Hide requests without responses");
					});
					ui.add_space(6.0);
					ui.group(|ui| {
						ui.set_width(ui.available_width());
						ui.strong("Filter By MIME Type");
						egui::Grid::new("mime_filter_grid").num_columns(2).show(ui, |ui| {
							for (position, category) in MimeCategory::ALL.into_iter().enumerate() {
								let mut shown = !filter.mime.hidden.contains(&category);
								if ui.checkbox(&mut shown, category.title()).changed() {
									filter.mime.hidden.retain(|hidden| *hidden != category);
									if !shown { filter.mime.hidden.push(category); }
								}
								if position % 2 == 1 { ui.end_row(); }
							}
						});
					});
					ui.add_space(6.0);
					ui.group(|ui| {
						ui.set_width(ui.available_width());
						ui.strong("Filter By Extension");
						ui.checkbox(&mut filter.extension.show_only_enabled, "Show only:");
						ui.add_enabled(filter.extension.show_only_enabled, egui::TextEdit::singleline(&mut filter.extension.show_only).desired_width(f32::INFINITY));
						ui.checkbox(&mut filter.extension.hide_enabled, "Hide:");
						ui.add_enabled(filter.extension.hide_enabled, egui::TextEdit::singleline(&mut filter.extension.hide).desired_width(f32::INFINITY));
					});
					let ui = &mut columns[1];
					ui.group(|ui| {
						ui.set_width(ui.available_width());
						ui.strong("Filter By Status Code");
						egui::Grid::new("status_filter_grid").num_columns(2).show(ui, |ui| {
							ui.label("Include");
							ui.add(egui::TextEdit::singleline(&mut filter.status.include).hint_text("200, 3xx, 500-599").desired_width(f32::INFINITY));
							ui.end_row();
							ui.label("Exclude");
							ui.add(egui::TextEdit::singleline(&mut filter.status.exclude).hint_text("404, 304").desired_width(f32::INFINITY));
							ui.end_row();
						});
					});
					ui.add_space(6.0);
					ui.group(|ui| {
						ui.set_width(ui.available_width());
						ui.strong("Search term");
						let saved_searches = &mut self.saved_searches;
						let saved_name = &mut draft.saved_name;
						egui::ComboBox::from_id_salt("saved_searches")
							.width(ui.available_width() - 8.0)
							.selected_text(if saved_searches.is_empty() { "No saved searches yet" } else { "Load saved search…" })
							.show_ui(ui, |ui| {
								for entry in saved_searches.iter() {
									let response = ui.selectable_label(entry.name.eq_ignore_ascii_case(saved_name), &entry.name).on_hover_text(&entry.search.term);
									if response.clicked() {
										filter.search = entry.search.clone();
										*saved_name = entry.name.clone();
									}
								}
							});
						ui.add(egui::TextEdit::singleline(&mut filter.search.term).hint_text("Text to find in requests and responses").desired_width(f32::INFINITY));
						ui.horizontal_wrapped(|ui| {
							ui.checkbox(&mut filter.search.regex, "Regex");
							ui.checkbox(&mut filter.search.case_sensitive, "Case sensitive");
							ui.checkbox(&mut filter.search.negative, "Negative search");
							ui.checkbox(&mut filter.search.highlight, "Highlight");
						});
						ui.horizontal(|ui| {
							let name = ui.add(egui::TextEdit::singleline(saved_name).hint_text("Name for this search").desired_width(150.0));
							let can_save = !saved_name.trim().is_empty() && !filter.search.term.is_empty();
							let enter_on_name = name.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
							if enter_on_name { save_enter = true; }
							let exists = saved_searches.iter().any(|entry| entry.name.eq_ignore_ascii_case(saved_name.trim()));
							let save_label = if exists { "Update" } else { "Save" };
							if ui.add_enabled(can_save, egui::Button::new(save_label)).on_hover_text("Store the term and its options under this name").clicked() || (enter_on_name && can_save) {
								let updated = upsert_saved_search(saved_searches, saved_name, &filter.search);
								saved_message = Some(format!("{} \"{}\"", if updated { "Updated" } else { "Saved" }, saved_name.trim()));
							}
							if ui.add_enabled(exists, egui::Button::new("Delete")).clicked() {
								saved_searches.retain(|entry| !entry.name.eq_ignore_ascii_case(saved_name.trim()));
								saved_message = Some(format!("Deleted \"{}\"", saved_name.trim()));
								saved_name.clear();
							}
						});
						if let Some(message) = &saved_message { ui.weak(message); }
					});
				});
				if let Some(error) = &draft.error { ui.colored_label(ui.visuals().error_fg_color, error); }
				ui.add_space(6.0);
				ui.horizontal(|ui| {
					if ui.button("Apply").clicked() { apply = true; }
					if ui.button("Cancel").clicked() { cancel = true; }
				});
			});
		self.saved_search_message = saved_message;
		let (enter, escape) = dialog_keys(ctx);
		if enter && !save_enter { apply = true; }
		if escape { cancel = true; }
		if apply || cancel { self.saved_search_message = None; }
		if apply {
			match draft.filter.status.validate().and_then(|_| draft.filter.search.compile()) {
				Ok(_) => {
					let draft = self.filter_dialog.take().expect("filter dialog is open");
					let active = ActiveFilter::new(draft.filter);
					if draft.target == AppTab::Scope { self.scope_filter = active; } else { self.history_filter = active; }
					self.filter_generation += 1;
				}
				Err(error) => draft.error = Some(error),
			}
		} else if cancel {
			self.filter_dialog = None;
		}
	}

	fn show_spider_dialog(&mut self, ctx: &egui::Context) {
		if !self.spider_open { return; }
		let previous = self.spider.clone();
		let mut open = true;
		let mut clear = false;
		let mut rescan = false;
		let pending = self.discovered.keys().filter(|url| !self.requested_urls.contains(*url)).count();
		let visible = self.visible_discovered().len();
		egui::Window::new("Passive Spider")
			.open(&mut open)
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.default_width(460.0)
			.show(ctx, |ui| {
				ui.label("The spider reads every response that goes through the proxy and extracts links (href, src, action, CSS url(), absolute URLs and paths inside JavaScript). It never sends requests on its own.");
				ui.add_space(6.0);
				ui.checkbox(&mut self.spider.show_discovered, "Show discovered resources in Scope");
				ui.checkbox(&mut self.spider.include_external, "Include links to domains not seen in traffic");
				ui.add_space(6.0);
				egui::Grid::new("spider_stats").num_columns(2).show(ui, |ui| {
					ui.label("Discovered URLs");
					ui.strong(self.discovered.len().to_string());
					ui.end_row();
					ui.label("Not requested yet");
					ui.strong(pending.to_string());
					ui.end_row();
					ui.label("Shown in Scope");
					ui.strong(visible.to_string());
					ui.end_row();
				});
				ui.add_space(6.0);
				ui.horizontal(|ui| {
					if ui.button("Rescan all traffic").clicked() { rescan = true; }
					if ui.button("Clear discovered").clicked() { clear = true; }
				});
			});
		let (enter, escape) = dialog_keys(ctx);
		self.spider_open = open && !enter && !escape;
		if rescan {
			self.discovered.clear();
			self.requested_urls.clear();
			self.spider_hosts.clear();
			self.spider_processed = 0;
		}
		if clear { self.discovered.clear(); }
		if clear || rescan || self.spider != previous { self.spider_generation += 1; }
	}

	fn show_syntax_palette_editor(ui: &mut egui::Ui, palette: &mut SyntaxPalette) {
		ui.checkbox(&mut palette.enabled, "Color HTTP requests, responses and WebSocket messages");
		ui.weak("Used in Details (History and Scope), Repeater, Intercept and WebSockets. Status codes use the 2xx/3xx/4xx/5xx colors.");
		ui.add_space(6.0);
		ui.columns(2, |columns| {
			egui::Grid::new("syntax_palette_grid").num_columns(2).spacing([12.0, 6.0]).show(&mut columns[0], |ui| {
				let entries: [(&str, &mut [u8; 3]); 11] = [
					("HTTP method", &mut palette.method),
					("Path", &mut palette.path),
					("Punctuation and HTTP version", &mut palette.punct),
					("Header name", &mut palette.header_name),
					("Header value", &mut palette.header_value),
					("Parameter, cookie or JSON key", &mut palette.key),
					("Parameter, cookie or JSON value", &mut palette.value),
					("JSON number", &mut palette.number),
					("true / false / null", &mut palette.literal),
					("Search highlight background", &mut palette.search_highlight),
					("Note text", &mut palette.note_color),
				];
				for (label, color) in entries {
					ui.label(label);
					egui::color_picker::color_edit_button_srgb(ui, color);
					ui.end_row();
				}
			});
			let ui = &mut columns[1];
			ui.strong("Preview");
			egui::Frame::group(ui.style()).fill(ui.visuals().extreme_bg_color).show(ui, |ui| {
				let font = egui::TextStyle::Monospace.resolve(ui.style());
				let highlight = regex::Regex::new("bob").ok();
				let job = syntax_job(SYNTAX_SAMPLE, SyntaxMode::Http, font, ui.visuals().text_color(), highlight.as_ref(), ui.available_width(), palette);
				ui.label(job);
			});
		});
		ui.add_space(6.0);
		if ui.button("Reset syntax colors").clicked() { *palette = SyntaxPalette::default(); }
	}

	fn show_ws_repeater_tab(ui: &mut egui::Ui, tab: &mut WsRepeaterTab) -> Option<WsRepeaterCommand> {
		let mut send_command = None;
		ui.horizontal(|ui| {
			ui.label(egui::RichText::new("URL:").strong());
			ui.add(egui::TextEdit::singleline(&mut tab.url)
				.hint_text("ws://host/path")
				.font(egui::FontId::monospace(15.0))
				.desired_width(420.0));
			let send_all = ui.add_enabled(!tab.loading && !tab.frames.is_empty(), egui::Button::new(egui::RichText::new("Send chain").strong()))
				.on_hover_text("Connect once and send every frame below, in order");
			if send_all.clicked() {
				tab.loading = true;
				tab.error = None;
				send_command = Some(WsRepeaterCommand {
					tab_id: tab.id,
					url: tab.url.clone(),
					extra_headers: tab.extra_headers.clone(),
					frames: tab.frames.clone(),
				});
			}
			if tab.loading { ui.spinner(); }
		});
		ui.collapsing("Extra Headers", |ui| {
			ui.add(egui::TextEdit::multiline(&mut tab.extra_headers)
				.hint_text("Header: value\nHeader: value")
				.font(egui::FontId::monospace(14.0))
				.desired_width(f32::INFINITY)
				.desired_rows(3));
		});
		if let Some(err) = &tab.error {
			ui.colored_label(egui::Color32::from_rgb(220, 80, 80), format!("Error: {err}"));
		}
		ui.separator();
		let avail = ui.available_height();
		let half = avail / 2.0;
		egui::ScrollArea::vertical()
			.id_salt("ws_rep_frames")
			.max_height(half)
			.show(ui, |ui| {
				ui.label(egui::RichText::new(format!("Frames to send ({})", tab.frames.len())).strong().size(15.0));
				let mut remove = None;
				let mut move_up = None;
				let mut move_down = None;
				let mut send_one = None;
				let count = tab.frames.len();
				for (i, frame) in tab.frames.iter_mut().enumerate() {
					egui::Frame::group(ui.style()).show(ui, |ui| {
						ui.set_width(ui.available_width());
						ui.horizontal(|ui| {
							ui.strong(format!("Frame {}", i + 1));
							ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
								if ui.button("Remove").clicked() { remove = Some(i); }
								if ui.add_enabled(i + 1 < count, egui::Button::new("Move down")).clicked() { move_down = Some(i); }
								if ui.add_enabled(i > 0, egui::Button::new("Move up")).clicked() { move_up = Some(i); }
								if ui.add_enabled(!tab.loading, egui::Button::new(egui::RichText::new("Send this frame").strong()))
									.on_hover_text("Connect and send just this one frame")
									.clicked()
								{
									send_one = Some(i);
								}
							});
						});
						ui.add_space(4.0);
						ui.add(egui::TextEdit::multiline(&mut frame.text)
							.hint_text("Frame payload")
							.font(egui::FontId::monospace(15.0))
							.desired_rows(3)
							.desired_width(f32::INFINITY));
					});
					ui.add_space(6.0);
				}
				if let Some(i) = send_one {
					if let Some(frame) = tab.frames.get(i).cloned() {
						tab.loading = true;
						tab.error = None;
						send_command = Some(WsRepeaterCommand {
							tab_id: tab.id,
							url: tab.url.clone(),
							extra_headers: tab.extra_headers.clone(),
							frames: vec![frame],
						});
					}
				}
				if let Some(i) = remove { tab.frames.remove(i); }
				if let Some(i) = move_up.filter(|&i| i > 0) { tab.frames.swap(i, i - 1); }
				if let Some(i) = move_down.filter(|&i| i + 1 < tab.frames.len()) { tab.frames.swap(i, i + 1); }
				if ui.button("+ Add frame").clicked() {
					tab.frames.push(WsRepeaterFrame { text: String::new(), binary: false, direction: WsDirection::ToServer });
				}
			});
		ui.separator();
		egui::ScrollArea::vertical()
			.id_salt("ws_rep_received")
			.auto_shrink([false, false])
			.show(ui, |ui| {
				ui.horizontal(|ui| {
					ui.label(egui::RichText::new(format!("Received ({})", tab.received.len())).strong().size(15.0));
					if ui.small_button("Clear").clicked() { tab.received.clear(); }
				});
				for msg in &tab.received {
					let (dir, dir_color) = if msg.direction == WsDirection::ToServer { (">>>", WsDirection::ToServer.color()) } else { ("<<<", WsDirection::ToClient.color()) };
					let opcode_label = match msg.opcode { 1 => "text", 2 => "bin", 8 => "close", 9 => "ping", 10 => "pong", _ => "?" };
					let ts = chrono::DateTime::from_timestamp_millis(msg.time)
						.map(|t| t.format("%H:%M:%S").to_string())
						.unwrap_or_default();
					egui::Frame::group(ui.style()).show(ui, |ui| {
						ui.set_width(ui.available_width());
						ui.horizontal(|ui| {
							ui.colored_label(dir_color, egui::RichText::new(dir).strong());
							ui.monospace(format!("{ts} [{opcode_label}]"));
						});
						ui.add(egui::Label::new(egui::RichText::new(&msg.text).monospace().size(14.0)).wrap());
					});
				}
			});
		send_command
	}

	fn show_note_dialog(&mut self, ctx: &egui::Context) {
		let Some(draft) = self.note_dialog.as_mut() else { return; };
		let mut save = false;
		let mut remove = false;
		let mut cancel = false;
		let title = self.traffic.get(draft.index).map_or_else(|| "Note".to_owned(), |entry| format!("Note for {}", entry.summary));
		egui::Window::new(title)
			.id(egui::Id::new("note_dialog"))
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.default_width(420.0)
			.show(ctx, |ui| {
				ui.add(egui::TextEdit::multiline(&mut draft.text)
					.hint_text("Write a note about this request…")
					.desired_rows(8)
					.desired_width(f32::INFINITY));
				ui.horizontal(|ui| {
					if ui.button("Save").clicked() { save = true; }
					if ui.button("Cancel").clicked() { cancel = true; }
					if !draft.text.is_empty() && ui.button("Remove note").clicked() { remove = true; }
				});
			});
		if ctx.input(|i| i.key_pressed(egui::Key::Escape)) { cancel = true; }
		if ctx.input(|i| (i.modifiers.ctrl || i.modifiers.command) && i.key_pressed(egui::Key::Enter)) { save = true; }
		if save {
			if let Some(entry) = self.traffic.get_mut(draft.index) { entry.note = draft.text.trim().to_owned(); }
			self.note_dialog = None;
		} else if remove {
			if let Some(entry) = self.traffic.get_mut(draft.index) { entry.note.clear(); }
			self.note_dialog = None;
		} else if cancel {
			self.note_dialog = None;
		}
	}

	fn show_colors_dialog(&mut self, ctx: &egui::Context) {
		let seed = self.color_seed;
		let Some(draft) = self.colors_dialog.as_mut() else { return; };
		let mut accept = false;
		let mut cancel = false;
		egui::Window::new("Colors")
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.resizable(false)
			.default_width(760.0)
			.show(ctx, |ui| {
				ui.horizontal(|ui| {
					ui.selectable_value(&mut draft.tab, ColorsTab::Highlighting, "Row highlighting");
					ui.selectable_value(&mut draft.tab, ColorsTab::Syntax, "Message syntax");
				});
				ui.separator();
				if draft.tab == ColorsTab::Syntax {
					Self::show_syntax_palette_editor(ui, &mut draft.settings.syntax);
				} else {
					let settings = &mut draft.settings;
					ui.checkbox(&mut settings.enabled, "Highlight requests in History and Scope");
					ui.weak("Rules are checked from top to bottom and the first match colors the request. Requests that match no rule are not highlighted.");
					ui.add_space(6.0);
					let mut action: Option<(&str, usize)> = None;
					egui::ScrollArea::vertical().id_salt("color_rules_scroll").max_height(260.0).show(ui, |ui| {
						egui::Grid::new("color_rules").striped(true).num_columns(5).show(ui, |ui| {
							for heading in ["On", "Condition", "Value", "Color", ""] { ui.strong(heading); }
							ui.end_row();
							let last = settings.rules.len().saturating_sub(1);
							for (position, rule) in settings.rules.iter_mut().enumerate() {
								ui.checkbox(&mut rule.enabled, "");
								egui::ComboBox::from_id_salt(("color_rule_kind", position))
									.width(190.0)
									.selected_text(rule.kind.title())
									.show_ui(ui, |ui| {
										for kind in ColorRuleKind::ALL { ui.selectable_value(&mut rule.kind, kind, kind.title()); }
									});
								if rule.kind == ColorRuleKind::MimeType {
									egui::ComboBox::from_id_salt(("color_rule_mime", position))
										.width(190.0)
										.selected_text(rule.mime.map_or("Choose…", MimeCategory::title))
										.show_ui(ui, |ui| {
											for category in MimeCategory::ALL { ui.selectable_value(&mut rule.mime, Some(category), category.title()); }
										});
								} else if rule.kind.needs_value() {
									ui.add_sized([200.0, 20.0], egui::TextEdit::singleline(&mut rule.value).hint_text(rule.kind.hint()));
								} else {
									ui.add_sized([200.0, 20.0], egui::Label::new(egui::RichText::new("—").weak()));
								}
								if rule.kind == ColorRuleKind::DomainAuto {
									ui.weak("per domain");
								} else {
									egui::color_picker::color_edit_button_srgb(ui, &mut rule.color);
								}
								ui.horizontal(|ui| {
									if ui.add_enabled(position > 0, egui::Button::new("up")).on_hover_text("Move up").clicked() { action = Some(("up", position)); }
									if ui.add_enabled(position < last, egui::Button::new("dn")).on_hover_text("Move down").clicked() { action = Some(("down", position)); }
									if ui.button("Remove").clicked() { action = Some(("remove", position)); }
								});
								ui.end_row();
							}
						});
					});
					match action {
						Some(("up", position)) => settings.rules.swap(position, position - 1),
						Some(("down", position)) => settings.rules.swap(position, position + 1),
						Some(("remove", position)) => { settings.rules.remove(position); }
						_ => {}
					}
					if settings.rules.is_empty() { ui.weak("No rules: nothing will be highlighted."); }
					ui.horizontal(|ui| {
						if ui.button("Add rule").clicked() {
							let color = random_color(seed, settings.rules.len() + 7);
							settings.rules.push(ColorRule { enabled: true, kind: ColorRuleKind::Domain, value: String::new(), mime: None, color });
						}
						if ui.button("Reset rules to default").clicked() { settings.rules = ColorSettings::default().rules; }
					});
					ui.add_space(6.0);
					egui::CollapsingHeader::new(format!("Domain colors ({})", settings.domain_colors.len()))
						.id_salt("domain_colors")
						.default_open(true)
						.show(ui, |ui| {
							ui.weak("Used by the \"Domain (automatic color)\" rule. New domains get a random color the first time they are seen.");
							egui::ScrollArea::vertical().id_salt("domain_colors_scroll").max_height(180.0).show(ui, |ui| {
								egui::Grid::new("domain_colors_grid").num_columns(2).show(ui, |ui| {
									for (domain, color) in settings.domain_colors.iter_mut() {
										ui.label(domain.as_str());
										egui::color_picker::color_edit_button_srgb(ui, color);
										ui.end_row();
									}
								});
							});
							if ui.button("Randomize domain colors").clicked() {
								let new_seed = (seed + 0.37).fract();
								for (position, color) in settings.domain_colors.values_mut().enumerate() { *color = random_color(new_seed, position); }
							}
						});
				}
				if let Some(error) = &draft.error { ui.colored_label(ui.visuals().error_fg_color, error); }
				ui.add_space(6.0);
				ui.horizontal(|ui| {
					if ui.button("Accept").clicked() { accept = true; }
					if ui.button("Cancel").clicked() { cancel = true; }
				});
			});
		let (enter, escape) = dialog_keys(ctx);
		if enter { accept = true; }
		if escape { cancel = true; }
		if accept {
			match draft.settings.compile() {
				Ok(compiled) => {
					let draft = self.colors_dialog.take().expect("colors dialog is open");
					self.colors = draft.settings;
					self.color_regexes = compiled;
					self.color_generation += 1;
				}
				Err(error) => draft.error = Some(error),
			}
		} else if cancel {
			self.colors_dialog = None;
		}
	}

	fn show_targets_configuration(&mut self, ctx: &egui::Context) {
		if !self.targets_configuration_open { return; }
		let previous_scope = self.scope.clone();
		let mut open = self.targets_configuration_open;
		egui::Window::new("Targets Configuration")
			.open(&mut open)
			.order(egui::Order::Foreground)
			.pivot(egui::Align2::CENTER_TOP)
			.default_pos(ctx.screen_rect().center_top() + egui::vec2(0.0, 60.0))
			.collapsible(false)
			.default_width(460.0)
			.show(ctx, |ui| {
				ui.label("Enter URL prefixes. Without a scheme, any protocol and port match; *.example.com matches subdomains.");
				ui.add_space(6.0);
				Self::show_scope_list(ui, "scope_include", "Include in scope", &mut self.scope.include, &mut self.scope_include_editor);
				ui.add_space(6.0);
				Self::show_scope_list(ui, "scope_exclude", "Exclude from scope", &mut self.scope.exclude, &mut self.scope_exclude_editor);
				ui.add_space(6.0);
				ui.group(|ui| {
					ui.set_width(ui.available_width());
					ui.strong("Scope alerts");
					ui.weak("Shown in the Scope alerts bar at the bottom of the window.");
					ui.checkbox(&mut self.alert_settings.new_subdomains, "Alert for new subdomains of in-scope domains");
					ui.checkbox(&mut self.alert_settings.cloud_storage, "Alert for cloud storage / buckets referenced by in-scope traffic");
					ui.checkbox(&mut self.alert_settings.related_domains, "Alert for related domains (same name, other TLD or domain)");
				});
			});
		let (_, escape) = dialog_keys(ctx);
		self.targets_configuration_open = open && !escape;
		if self.scope != previous_scope { self.filter_generation += 1; }
	}

	fn show_intercept(&mut self, ctx: &egui::Context) {
		let palette = self.colors.syntax.clone();
		let mut request_action: Option<RequestAction> = None;
		egui::SidePanel::left("intercept_queue").resizable(true).default_width(300.0).show(ctx, |ui| {
			ui.heading(format!("Queue ({})", self.intercept_queue.len()));
			ui.separator();
			for item in &self.intercept_queue {
				let phase = match item.phase { InterceptPhase::Request => "Request", InterceptPhase::Response => "Response" };
				let label = format!("{phase} · {} · {}", item.scheme.to_uppercase(), item.title);
				ui.selectable_value(&mut self.selected_intercept, Some(item.id), label);
			}
		});
		egui::CentralPanel::default().show(ctx, |ui| {
			let mut forward = false;
			let mut drop_message = false;
			let Some(id) = self.selected_intercept else {
				ui.label("No intercepted messages are queued.");
				return;
			};
			let Some(item) = self.intercept_queue.iter_mut().find(|item| item.id == id) else {
				ui.label("No message selected.");
				return;
			};
			ui.horizontal(|ui| {
				let phase = match item.phase { InterceptPhase::Request => "Request", InterceptPhase::Response => "Response" };
				ui.heading(format!("{phase} · {} · {}", item.scheme.to_uppercase(), item.title));
				if ui.add(egui::Button::new(egui::RichText::new("Forward").color(egui::Color32::WHITE).strong()).fill(ACCENT_BLUE)).on_hover_text("Ctrl+Shift+S").clicked() { forward = true; }
				if ui.button("Drop").on_hover_text("Ctrl+Shift+D").clicked() { drop_message = true; }
			});
			ui.separator();
			egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
				let min_size = ui.available_size();
				let (response, selection) = syntax_editable_selection(ui, &mut item.content, &palette, min_size);
				wire_uncoder_selection(ui, &response, selection, &self.last_uncoder_sel, &mut request_action);
			});
			if forward { self.forward_selected_intercept(); }
			if drop_message { self.drop_selected_intercept(); }
		});
		if let Some(action) = request_action { self.apply_request_action(action); }
	}

	fn hooker_start_session(&mut self) {
		self.hooker_generation += 1;
		let generation = self.hooker_generation;
		self.hooker_interactions.clear();
		self.hooker_seen.clear();
		self.hooker_selected = None;
		self.hooker_session = None;
		self.hooker_registering = true;
		self.hooker_polling = false;
		self.hooker_status = "Registering...".to_owned();
		let _ = self.hooker_tx.send(HookerCommand::Register(HookerRegisterCommand {
			generation,
		}));
	}

	fn hooker_poll(&mut self) {
		if let Some(session) = self.hooker_session.clone() {
			let generation = self.hooker_generation;
			self.hooker_polling = true;
			self.hooker_last_poll = Some(std::time::Instant::now());
			let _ = self.hooker_tx.send(HookerCommand::Poll(HookerPollCommand {
				generation,
				state: session,
			}));
		}
	}

	/// Per-payload-set config editor: a kind picker plus only the widgets that kind needs.
	fn fuzzer_set_editor(ui: &mut egui::Ui, set: &mut FuzzerPayloadSet, salt: (u64, usize)) {
		egui::ComboBox::from_id_salt(("fuzz_kind", salt)).width(190.0).selected_text(set.kind.label()).show_ui(ui, |ui| {
			for kind in FuzzerPayloadKind::ALL {
				ui.selectable_value(&mut set.kind, kind, kind.label());
			}
		});
		// A list editor with a "Load" button that imports a file's lines into the list. `path` is
		// a scratch field (the set's `file_path`, unused by list kinds) holding the load source.
		let list_editor = |ui: &mut egui::Ui, text: &mut String, path: &mut String, hint: &str, salt: (u64, usize)| {
			ui.add(egui::TextEdit::multiline(text).id_salt(("fuzz_list", salt)).desired_rows(4).desired_width(f32::INFINITY).hint_text(hint));
			ui.horizontal(|ui| {
				ui.add(egui::TextEdit::singleline(path).id_salt(("fuzz_loadpath", salt)).desired_width(300.0).hint_text("/path/to/list.txt"));
				if ui.button("Load").on_hover_text("Replace the list with this file's lines").clicked() {
					match std::fs::read_to_string(path.as_str()) {
						Ok(contents) => *text = contents,
						Err(error) => { ui.colored_label(egui::Color32::from_rgb(220, 80, 80), format!("{error}")); }
					}
				}
			});
		};
		match set.kind {
			FuzzerPayloadKind::SimpleList => list_editor(ui, &mut set.list, &mut set.file_path, "one payload per line", salt),
			FuzzerPayloadKind::RuntimeFile => {
				ui.horizontal(|ui| {
					ui.label("File path");
					ui.add(egui::TextEdit::singleline(&mut set.file_path).desired_width(360.0).hint_text("/path/to/wordlist.txt"));
				});
				ui.weak("Read line by line when the attack starts.");
			}
			FuzzerPayloadKind::CustomIterator => {
				list_editor(ui, &mut set.list, &mut set.file_path, "one slot per line; items comma-separated (e.g. admin,user)", salt);
				ui.horizontal(|ui| {
					ui.label("Separator");
					ui.add(egui::TextEdit::singleline(&mut set.separator).desired_width(80.0));
				});
				ui.weak("Generates every combination of one item from each line, joined by the separator.");
			}
			FuzzerPayloadKind::CharSubstitution => {
				list_editor(ui, &mut set.list, &mut set.file_path, "base payloads, one per line", salt);
				ui.horizontal(|ui| {
					ui.label("From");
					ui.add(egui::TextEdit::singleline(&mut set.sub_from).desired_width(120.0).hint_text("aeiost"));
					ui.label("To");
					ui.add(egui::TextEdit::singleline(&mut set.sub_to).desired_width(120.0).hint_text("@310$7"));
				});
				ui.weak("Each From character is replaced by the To character at the same position.");
			}
			FuzzerPayloadKind::CaseModification => {
				list_editor(ui, &mut set.list, &mut set.file_path, "base payloads, one per line", salt);
				ui.horizontal(|ui| {
					ui.checkbox(&mut set.case_lower, "lowercase");
					ui.checkbox(&mut set.case_upper, "UPPERCASE");
					ui.checkbox(&mut set.case_title, "Title case");
				});
			}
			FuzzerPayloadKind::RecursiveGrep => {
				ui.horizontal(|ui| {
					ui.label("Extract regex");
					ui.add(egui::TextEdit::singleline(&mut set.grep_regex).desired_width(280.0).hint_text("name=\"csrf\" value=\"([^\"]+)\""));
				});
				ui.horizontal(|ui| {
					ui.label("Max requests");
					ui.add(egui::DragValue::new(&mut set.max_count).range(1..=FUZZ_MAX_PAYLOADS));
					ui.label("Initial value");
					ui.add(egui::TextEdit::singleline(&mut set.list).desired_width(140.0).hint_text("optional seed"));
				});
				ui.weak("Sniper + one position only. Capture group 1 (or the whole match) of each response becomes the next payload.");
			}
			FuzzerPayloadKind::IllegalUnicode => {
				list_editor(ui, &mut set.list, &mut set.file_path, "base payloads, one per line", salt);
				ui.weak("Each byte is re-encoded as an overlong 2-byte UTF-8 sequence (percent-encoded).");
			}
			FuzzerPayloadKind::CharacterBlocks => {
				ui.horizontal(|ui| {
					ui.label("Block");
					ui.add(egui::TextEdit::singleline(&mut set.block).desired_width(80.0));
					ui.label("Min");
					ui.add(egui::DragValue::new(&mut set.block_min).range(0..=100_000));
					ui.label("Max");
					ui.add(egui::DragValue::new(&mut set.block_max).range(0..=100_000));
					ui.label("Step");
					ui.add(egui::DragValue::new(&mut set.block_step).range(1..=100_000));
				});
				ui.weak("Repeats the block from Min to Max characters in Step increments.");
			}
			FuzzerPayloadKind::Numbers => {
				ui.horizontal(|ui| {
					ui.label("From");
					ui.add(egui::DragValue::new(&mut set.num_from));
					ui.label("To");
					ui.add(egui::DragValue::new(&mut set.num_to));
					ui.label("Step");
					ui.add(egui::DragValue::new(&mut set.num_step));
				});
				ui.horizontal(|ui| {
					ui.checkbox(&mut set.num_hex, "Hex");
					ui.label("Zero-pad to");
					ui.add(egui::DragValue::new(&mut set.num_pad).range(0..=32));
				});
			}
			FuzzerPayloadKind::Dates => {
				ui.horizontal(|ui| {
					ui.label("From");
					ui.add(egui::TextEdit::singleline(&mut set.date_from).desired_width(100.0).hint_text("2024-01-01"));
					ui.label("To");
					ui.add(egui::TextEdit::singleline(&mut set.date_to).desired_width(100.0).hint_text("2024-12-31"));
					ui.label("Step (days)");
					ui.add(egui::DragValue::new(&mut set.date_step_days).range(1..=3650));
				});
				ui.horizontal(|ui| {
					ui.label("Output format");
					ui.add(egui::TextEdit::singleline(&mut set.date_format).desired_width(140.0).hint_text("%Y-%m-%d"));
				});
			}
			FuzzerPayloadKind::BruteForcer => {
				ui.horizontal(|ui| {
					ui.label("Charset");
					ui.add(egui::TextEdit::singleline(&mut set.brute_charset).desired_width(260.0));
				});
				ui.horizontal(|ui| {
					ui.label("Min length");
					ui.add(egui::DragValue::new(&mut set.brute_min).range(1..=12));
					ui.label("Max length");
					ui.add(egui::DragValue::new(&mut set.brute_max).range(1..=12));
				});
			}
			FuzzerPayloadKind::NullPayloads => {
				ui.horizontal(|ui| {
					ui.label("Count");
					ui.add(egui::DragValue::new(&mut set.null_count).range(1..=FUZZ_MAX_PAYLOADS));
				});
				ui.weak("Sends the request this many times with an empty payload (useful for timing tests).");
			}
			FuzzerPayloadKind::CharacterFrobber => {
				ui.weak("Takes the position's original value and increments each character by one, one at a time.");
			}
			FuzzerPayloadKind::BitFlipper => {
				ui.weak("Takes the position's original value and flips each bit of each byte, one at a time.");
			}
			FuzzerPayloadKind::UsernameGenerator => {
				list_editor(ui, &mut set.list, &mut set.file_path, "one full name per line (e.g. John Smith)", salt);
				ui.weak("Generates common username permutations from each name.");
			}
		}
		ui.separator();
		egui::CollapsingHeader::new(format!("Payload processing ({})", set.processors.len())).id_salt(("fuzz_proc", salt)).default_open(false).show(ui, |ui| {
			ui.weak("Rules run top to bottom on each generated payload before prefix/suffix/encoding.");
			let mut remove: Option<usize> = None;
			let mut move_up: Option<usize> = None;
			let mut move_down: Option<usize> = None;
			let count = set.processors.len();
			for (i, processor) in set.processors.iter_mut().enumerate() {
				ui.horizontal(|ui| {
					ui.strong(format!("{}.", i + 1));
					ui.label(processor.label());
					match processor {
						FuzzerProcessor::AddPrefix(text) | FuzzerProcessor::AddSuffix(text) => {
							ui.add(egui::TextEdit::singleline(text).desired_width(180.0).hint_text("text"));
						}
						FuzzerProcessor::MatchReplace { regex, replace } => {
							ui.add(egui::TextEdit::singleline(regex).desired_width(130.0).hint_text("regex"));
							ui.label("→");
							ui.add(egui::TextEdit::singleline(replace).desired_width(130.0).hint_text("replacement"));
						}
						FuzzerProcessor::Substring { start, length } | FuzzerProcessor::ReverseSubstring { start, length } => {
							ui.label("start");
							ui.add(egui::DragValue::new(start).range(0..=100_000));
							ui.label("len");
							ui.add(egui::DragValue::new(length).range(0..=100_000));
						}
						FuzzerProcessor::ModifyCase(case) => {
							egui::ComboBox::from_id_salt(("fuzz_proc_case", salt, i)).width(90.0).selected_text(case.label()).show_ui(ui, |ui| {
								for option in [FuzzCase::Lower, FuzzCase::Upper, FuzzCase::Title] {
									ui.selectable_value(case, option, option.label());
								}
							});
						}
						FuzzerProcessor::Encode(encoding) | FuzzerProcessor::Decode(encoding) => {
							egui::ComboBox::from_id_salt(("fuzz_proc_enc", salt, i)).width(90.0).selected_text(encoding.label()).show_ui(ui, |ui| {
								for option in FuzzEncoding::ALL {
									ui.selectable_value(encoding, option, option.label());
								}
							});
						}
						FuzzerProcessor::Hash(algo) => {
							egui::ComboBox::from_id_salt(("fuzz_proc_hash", salt, i)).width(100.0).selected_text(algo.label()).show_ui(ui, |ui| {
								for option in HashAlgo::ALL {
									ui.selectable_value(algo, option, option.label());
								}
							});
						}
						FuzzerProcessor::AddRawPayload { before } => {
							egui::ComboBox::from_id_salt(("fuzz_proc_raw", salt, i)).width(90.0).selected_text(if *before { "before" } else { "after" }).show_ui(ui, |ui| {
								ui.selectable_value(before, true, "before");
								ui.selectable_value(before, false, "after");
							});
						}
						FuzzerProcessor::SkipIfMatches(regex) => {
							ui.add(egui::TextEdit::singleline(regex).desired_width(180.0).hint_text("regex"));
						}
						FuzzerProcessor::ReplacePlaceholder(token) => {
							ui.add(egui::TextEdit::singleline(token).desired_width(140.0).hint_text("placeholder e.g. {base}"));
						}
					}
					ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
						if ui.small_button("del").clicked() { remove = Some(i); }
						if ui.add_enabled(i + 1 < count, egui::Button::new("dn").small()).clicked() { move_down = Some(i); }
						if ui.add_enabled(i > 0, egui::Button::new("up").small()).clicked() { move_up = Some(i); }
					});
				});
			}
			if let Some(i) = remove { set.processors.remove(i); }
			if let Some(i) = move_up.filter(|&i| i > 0) { set.processors.swap(i, i - 1); }
			if let Some(i) = move_down.filter(|&i| i + 1 < set.processors.len()) { set.processors.swap(i, i + 1); }
			ui.menu_button("+ Add rule", |ui| {
				let mut add = |ui: &mut egui::Ui, processor: FuzzerProcessor| {
					if ui.button(processor.label()).clicked() { set.processors.push(processor); ui.close_menu(); }
				};
				add(ui, FuzzerProcessor::AddPrefix(String::new()));
				add(ui, FuzzerProcessor::AddSuffix(String::new()));
				add(ui, FuzzerProcessor::MatchReplace { regex: String::new(), replace: String::new() });
				add(ui, FuzzerProcessor::Substring { start: 0, length: 1 });
				add(ui, FuzzerProcessor::ReverseSubstring { start: 0, length: 1 });
				add(ui, FuzzerProcessor::ModifyCase(FuzzCase::Lower));
				add(ui, FuzzerProcessor::Encode(FuzzEncoding::Url));
				add(ui, FuzzerProcessor::Decode(FuzzEncoding::Url));
				add(ui, FuzzerProcessor::Hash(HashAlgo::Sha256));
				add(ui, FuzzerProcessor::AddRawPayload { before: false });
				add(ui, FuzzerProcessor::SkipIfMatches(String::new()));
				add(ui, FuzzerProcessor::ReplacePlaceholder("{base}".to_owned()));
			});
		});
	}

	fn show_fuzzer(&mut self, ctx: &egui::Context) {
		let mut request_action: Option<RequestAction> = None;
		let mut start_id: Option<u64> = None;
		let mut stop_id: Option<u64> = None;
		// Tab bar (fixed height).
		let mut close: Option<u64> = None;
		let mut new_tab = false;
		egui::TopBottomPanel::top("fuzzer_tabs").show(ctx, |ui| {
			ui.add_space(2.0);
			ui.horizontal_wrapped(|ui| {
				for tab in &self.fuzzer_tabs {
					let selected = self.selected_fuzzer == Some(tab.id);
					let title = if tab.running { format!("{} …", tab.title) } else { tab.title.clone() };
					let resp = ui.selectable_label(selected, title);
					if resp.clicked() { self.selected_fuzzer = Some(tab.id); }
					let tid = tab.id;
					resp.context_menu(|ui| {
						if ui.button("Close").clicked() { close = Some(tid); ui.close_menu(); }
					});
					if ui.small_button("x").on_hover_text("Close").clicked() { close = Some(tid); }
				}
				if ui.button("+ New").clicked() { new_tab = true; }
			});
			ui.add_space(2.0);
		});
		if new_tab { self.push_fuzzer_tab("Fuzzer".to_owned(), "http".to_owned(), String::new()); }
		if let Some(id) = close {
			self.fuzzer_tabs.retain(|tab| tab.id != id);
			if self.selected_fuzzer == Some(id) {
				self.selected_fuzzer = self.fuzzer_tabs.first().map(|tab| tab.id);
			}
		}
		let Some(id) = self.selected_fuzzer else {
			egui::CentralPanel::default().show(ctx, |ui| {
				ui.label("Right-click a request in History or Repeater and choose Send to Fuzzer (Ctrl+I), or click + New.");
			});
			return;
		};
		let Some(pos) = self.fuzzer_tabs.iter().position(|tab| tab.id == id) else {
			egui::CentralPanel::default().show(ctx, |ui| { ui.label("No tab selected."); });
			return;
		};
		let palette = self.colors.syntax.clone();

		// Configuration (resizable, at the top): controls + progress + positions + payloads.
		egui::TopBottomPanel::top("fuzzer_config").resizable(true).default_height(360.0).min_height(120.0).show(ctx, |ui| {
			let mut add_marker = false;
			let mut clear_markers = false;
			let mut clear_results = false;
			let tab = &mut self.fuzzer_tabs[pos];
			ui.add_space(4.0);
			ui.horizontal(|ui| {
				ui.add(egui::TextEdit::singleline(&mut tab.title).desired_width(150.0));
				egui::ComboBox::from_id_salt(("fuzz_scheme", id)).width(70.0).selected_text(tab.scheme.to_ascii_uppercase()).show_ui(ui, |ui| {
					ui.selectable_value(&mut tab.scheme, "http".to_owned(), "HTTP");
					ui.selectable_value(&mut tab.scheme, "https".to_owned(), "HTTPS");
				});
				egui::ComboBox::from_id_salt(("fuzz_attack", id)).width(130.0).selected_text(tab.attack.label()).show_ui(ui, |ui| {
					for attack in FuzzerAttack::ALL {
						ui.selectable_value(&mut tab.attack, attack, attack.label());
					}
				});
				if tab.running {
					if ui.button("Stop").on_hover_text("Ctrl+Shift+S").clicked() { stop_id = Some(id); }
				} else if ui.add(egui::Button::new(egui::RichText::new("Start attack").color(egui::Color32::WHITE).strong()).fill(ACCENT_BLUE)).on_hover_text("Ctrl+Shift+S").clicked() {
					start_id = Some(id);
				}
				if ui.button("Clear results").clicked() { clear_results = true; }
			});
			// Live request counter: progress while running, planned estimate otherwise.
			if tab.running {
				let fraction = if tab.total > 0 { tab.results.len() as f32 / tab.total as f32 } else { 0.0 };
				ui.add(egui::ProgressBar::new(fraction).desired_width(320.0).fill(ACCENT_BLUE)
					.text(egui::RichText::new(format!("{} / {} requests sent", tab.results.len(), tab.total)).color(egui::Color32::WHITE).strong()));
			} else {
				match Self::fuzzer_estimate(tab) {
					Ok(Some(count)) => {
						let suffix = if tab.results.is_empty() { String::new() } else { format!(" · last run sent {}", tab.results.len()) };
						ui.label(egui::RichText::new(format!("Planned: {count} request(s){suffix}")).color(COUNTER_HIGHLIGHT).strong().size(15.0));
					}
					Ok(None) => { ui.weak("Planned: depends on the runtime file (count known when the attack starts)."); }
					Err(error) => { ui.colored_label(egui::Color32::from_rgb(255, 193, 7), format!("Configuration: {error}")); }
				}
			}
			if let Some(error) = &tab.error {
				ui.colored_label(egui::Color32::from_rgb(220, 80, 80), error);
			}
			egui::ScrollArea::vertical().id_salt(("fuzz_config_scroll", id)).auto_shrink([false, false]).show(ui, |ui| {
				egui::CollapsingHeader::new("Positions").id_salt(("fuzz_pos", id)).default_open(true).show(ui, |ui| {
					ui.horizontal(|ui| {
						if ui.button("Add §").on_hover_text("Wrap the selected template text (or insert at the cursor) as a payload position").clicked() { add_marker = true; }
						if ui.button("Clear §").clicked() { clear_markers = true; }
						ui.weak(format!("{} position(s)", fuzzer_positions(&tab.template).len()));
					});
					let output = egui::TextEdit::multiline(&mut tab.template)
						.code_editor()
						.desired_rows(8)
						.desired_width(f32::INFINITY)
						.hint_text("Paste or edit a raw HTTP request, then select a value and click \"Add §\" to mark it.")
						.show(ui);
					if let Some(range) = output.cursor_range {
						let chars = range.as_sorted_char_range();
						tab.last_cursor = Some((chars.start, chars.end));
					}
				});
				egui::CollapsingHeader::new("Payloads").id_salt(("fuzz_pay", id)).default_open(true).show(ui, |ui| {
					ui.weak(tab.attack.description());
					let position_count = fuzzer_positions(&tab.template).len().max(1);
					let needed = if tab.attack.multi_set() { position_count } else { 1 };
					while tab.payload_sets.len() < needed { tab.payload_sets.push(FuzzerPayloadSet::default()); }
					for index in 0..needed {
						let heading = if tab.attack.multi_set() { format!("Position {}", index + 1) } else { "Payload set".to_owned() };
						egui::CollapsingHeader::new(heading).id_salt(("fuzz_set_hdr", id, index)).default_open(true).show(ui, |ui| {
							Self::fuzzer_set_editor(ui, &mut tab.payload_sets[index], (id, index));
						});
					}
					ui.separator();
					ui.horizontal(|ui| {
						ui.checkbox(&mut tab.url_encode, "URL-encode payloads");
						ui.separator();
						ui.label("Prefix");
						ui.add(egui::TextEdit::singleline(&mut tab.prefix).desired_width(110.0));
						ui.label("Suffix");
						ui.add(egui::TextEdit::singleline(&mut tab.suffix).desired_width(110.0));
					});
					ui.weak("Prefix, suffix and URL-encoding are applied after each set's own processing rules.");
					ui.horizontal(|ui| {
						ui.label("Grep");
						ui.add(egui::TextEdit::singleline(&mut tab.grep).desired_width(220.0).hint_text("flag responses that match"));
						ui.checkbox(&mut tab.grep_regex, "regex");
						ui.separator();
						ui.menu_button("Columns", |ui| {
							for column in FuzzerColumn::ALL {
								if column == FuzzerColumn::Index { continue; }
								let mut visible = !tab.hidden_columns.contains(&column);
								if ui.checkbox(&mut visible, column.title()).changed() {
									tab.hidden_columns.retain(|hidden| *hidden != column);
									if !visible { tab.hidden_columns.push(column); }
								}
							}
						});
					});
				});
			});
			if add_marker {
				match tab.last_cursor {
					Some((lo, hi)) if lo != hi => {
						let hb = fuzz_byte_of_char(&tab.template, hi);
						tab.template.insert(hb, FUZZ_MARKER);
						let lb = fuzz_byte_of_char(&tab.template, lo);
						tab.template.insert(lb, FUZZ_MARKER);
					}
					Some((at, _)) => {
						let byte = fuzz_byte_of_char(&tab.template, at);
						tab.template.insert(byte, FUZZ_MARKER);
						tab.template.insert(byte, FUZZ_MARKER);
					}
					None => { tab.template.push(FUZZ_MARKER); tab.template.push(FUZZ_MARKER); }
				}
			}
			if clear_markers { tab.template = tab.template.replace(FUZZ_MARKER, ""); }
			if clear_results {
				tab.results.clear();
				tab.total = 0;
				tab.selected_result = None;
			}
		});

		// Selected result detail (resizable, at the bottom).
		egui::TopBottomPanel::bottom("fuzzer_detail").resizable(true).default_height(240.0).min_height(60.0).show(ctx, |ui| {
			let tab = &self.fuzzer_tabs[pos];
			match tab.selected_result.filter(|row| *row < tab.results.len()) {
				Some(row) => {
					let result = &tab.results[row];
					if let Some(error) = &result.error {
						ui.colored_label(egui::Color32::from_rgb(220, 80, 80), format!("Error: {error}"));
					}
					ui.columns(2, |columns| {
						columns[0].label("Request");
						egui::ScrollArea::both().id_salt(("fuzz_req", id)).auto_shrink([false, false]).show(&mut columns[0], |ui| {
							selectable_with_uncoder(&self.detail_cache, &palette, &self.readonly_text_ids, &self.last_uncoder_sel, ui, &result.request, SyntaxMode::Http, &mut request_action);
						});
						columns[1].label("Response");
						egui::ScrollArea::both().id_salt(("fuzz_resp", id)).auto_shrink([false, false]).show(&mut columns[1], |ui| {
							selectable_with_uncoder(&self.detail_cache, &palette, &self.readonly_text_ids, &self.last_uncoder_sel, ui, &result.response, SyntaxMode::Http, &mut request_action);
						});
					});
				}
				None => { ui.weak("Select a result row above to see its request and response here."); }
			}
		});

		// Results table (fills the space between config and detail).
		egui::CentralPanel::default().show(ctx, |ui| {
			let tab = &mut self.fuzzer_tabs[pos];
			let mut pick: Option<usize> = None;
			let mut sort_click: Option<FuzzerColumn> = None;
			let visible_columns: Vec<FuzzerColumn> = FuzzerColumn::ALL.into_iter()
				.filter(|column| *column == FuzzerColumn::Index || (*column != FuzzerColumn::Grep && !tab.hidden_columns.contains(column)) || (*column == FuzzerColumn::Grep && !tab.grep.is_empty() && !tab.hidden_columns.contains(column)))
				.collect();
			let mut order: Vec<usize> = (0..tab.results.len()).collect();
			if let Some((column, ascending)) = tab.sort {
				order.sort_by(|&a, &b| {
					let ra = &tab.results[a];
					let rb = &tab.results[b];
					let ordering = match column {
						FuzzerColumn::Index => ra.index.cmp(&rb.index),
						FuzzerColumn::Payload => ra.payloads.join(" | ").cmp(&rb.payloads.join(" | ")),
						FuzzerColumn::Status => ra.status.cmp(&rb.status),
						FuzzerColumn::Length => ra.length.cmp(&rb.length),
						FuzzerColumn::Time => ra.duration_ms.cmp(&rb.duration_ms),
						FuzzerColumn::Grep => Self::fuzzer_grep_hit(tab, &ra.response).cmp(&Self::fuzzer_grep_hit(tab, &rb.response)),
					};
					if ascending { ordering } else { ordering.reverse() }
				});
			}
			egui::ScrollArea::both().id_salt(("fuzz_results", id)).auto_shrink([false, false]).show(ui, |ui| {
				egui::Grid::new(("fuzz_grid", id)).striped(true).num_columns(visible_columns.len()).show(ui, |ui| {
					for column in &visible_columns {
						let arrow = match tab.sort {
							Some((sorted, true)) if sorted == *column => " ^",
							Some((sorted, false)) if sorted == *column => " v",
							_ => "",
						};
						if ui.button(egui::RichText::new(format!("{}{arrow}", column.title())).strong()).on_hover_text("Click to sort").clicked() {
							sort_click = Some(*column);
						}
					}
					ui.end_row();
					for &row in &order {
						let result = &tab.results[row];
						let selected = tab.selected_result == Some(row);
						for column in &visible_columns {
							let text = match column {
								FuzzerColumn::Index => egui::RichText::new(format!("{}", result.index + 1)),
								FuzzerColumn::Payload => egui::RichText::new(result.payloads.join(" | ")),
								FuzzerColumn::Status => match &result.error {
									Some(_) => egui::RichText::new("error").color(egui::Color32::from_gray(150)),
									None => egui::RichText::new(result.status.map_or_else(|| "—".to_owned(), |code| code.to_string())).color(status_color(result.status)),
								},
								FuzzerColumn::Length => egui::RichText::new(format!("{} B", result.length)),
								FuzzerColumn::Time => egui::RichText::new(format!("{} ms", result.duration_ms)),
								FuzzerColumn::Grep => if Self::fuzzer_grep_hit(tab, &result.response) {
									egui::RichText::new("match").color(egui::Color32::from_rgb(102, 187, 106))
								} else {
									egui::RichText::new("")
								},
							};
							if ui.selectable_label(selected, text).clicked() { pick = Some(row); }
						}
						ui.end_row();
					}
				});
			});
			if let Some(column) = sort_click {
				tab.sort = match tab.sort {
					Some((current, ascending)) if current == column => Some((column, !ascending)),
					_ => Some((column, true)),
				};
			}
			if let Some(row) = pick { tab.selected_result = Some(row); }
		});

		if let Some(id) = start_id { self.start_fuzzer_attack(id); }
		if let Some(id) = stop_id {
			if let Some(tab) = self.fuzzer_tabs.iter_mut().find(|tab| tab.id == id) {
				tab.cancel.store(true, Ordering::Relaxed);
				tab.running = false;
			}
		}
		if let Some(action) = request_action { self.apply_request_action(action); }
	}

	fn show_issues(&mut self, ctx: &egui::Context) {
		let mut request_action: Option<RequestAction> = None;
		let mut delete_id: Option<u64> = None;
		egui::SidePanel::left("issues_list").resizable(true).default_width(280.0).show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.heading("Issues");
				if ui.button("+ New Issue").clicked() {
					self.new_issue(None);
				}
			});
			ui.horizontal(|ui| {
				ui.label("Sort:");
				egui::ComboBox::from_id_salt("issue_sort")
					.selected_text(self.issue_sort.label())
					.show_ui(ui, |ui| {
						for sort in IssueSort::ALL {
							ui.selectable_value(&mut self.issue_sort, sort, sort.label());
						}
					});
			});
			ui.separator();
			if self.issues.is_empty() {
				ui.weak("No issues registered yet. Right-click a request and choose \"Register an issue\" (Ctrl+G), or click New Issue.");
			}
			// Display order: Manual keeps self.issues order; the others are computed views.
			let mut order: Vec<usize> = (0..self.issues.len()).collect();
			match self.issue_sort {
				IssueSort::Manual => {}
				IssueSort::Newest => order.sort_by(|&a, &b| self.issues[b].id.cmp(&self.issues[a].id)),
				IssueSort::Oldest => order.sort_by(|&a, &b| self.issues[a].id.cmp(&self.issues[b].id)),
				IssueSort::Severity => order.sort_by(|&a, &b| severity_rank(self.issues[b].severity).cmp(&severity_rank(self.issues[a].severity)).then(self.issues[b].id.cmp(&self.issues[a].id))),
				IssueSort::Name => order.sort_by(|&a, &b| self.issues[a].name.to_lowercase().cmp(&self.issues[b].name.to_lowercase())),
			}
			let manual = self.issue_sort == IssueSort::Manual;
			let mut move_swap: Option<(usize, usize)> = None;
			egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
				for &i in &order {
					let issue = &self.issues[i];
					let selected = self.selected_issue == Some(issue.id);
					let id = issue.id;
					let severity = issue.severity;
					let label = egui::RichText::new(issue.name.clone()).color(severity.color());
					let count = self.issues.len();
					let row = ui.horizontal(|ui| {
						if manual {
							if ui.add_enabled(i > 0, egui::Button::new("↑").small()).on_hover_text("Move up").clicked() { move_swap = Some((i, i - 1)); }
							if ui.add_enabled(i + 1 < count, egui::Button::new("↓").small()).on_hover_text("Move down").clicked() { move_swap = Some((i, i + 1)); }
						}
						draw_severity_icon(ui, severity);
						ui.selectable_label(selected, label)
					}).inner;
					if row.clicked() { self.selected_issue = Some(id); }
					row.context_menu(|ui| {
						if ui.button("Delete issue").clicked() {
							delete_id = Some(id);
							ui.close_menu();
						}
					});
				}
			});
			if let Some((a, b)) = move_swap { self.issues.swap(a, b); }
		});
		if let Some(id) = delete_id {
			self.issues.retain(|issue| issue.id != id);
			if self.selected_issue == Some(id) { self.selected_issue = None; }
		}
		egui::CentralPanel::default().show(ctx, |ui| {
			egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
			let Some(id) = self.selected_issue else {
				ui.label("Select an issue on the left, or create a New Issue.");
				return;
			};
			let Some(pos) = self.issues.iter().position(|issue| issue.id == id) else {
				ui.label("Issue not found.");
				return;
			};
			let issue = &mut self.issues[pos];
			ui.horizontal(|ui| {
				ui.label(egui::RichText::new("Name:").strong());
				ui.add(egui::TextEdit::singleline(&mut issue.name).desired_width(300.0).font(egui::FontId::proportional(16.0)));
				if issue.name.trim().is_empty() {
					ui.colored_label(egui::Color32::from_rgb(220, 80, 80), "required");
				}
			});
			ui.add_space(4.0);
			ui.horizontal(|ui| {
				ui.label("Severity:");
				egui::ComboBox::from_id_salt("issue_severity")
					.selected_text(egui::RichText::new(issue.severity.label()).color(issue.severity.color()))
					.show_ui(ui, |ui| {
						for severity in IssueSeverity::ALL {
							ui.selectable_value(&mut issue.severity, severity, egui::RichText::new(severity.label()).color(severity.color()));
						}
					});
				ui.separator();
				ui.label("CWE-");
				let mut digits: String = issue.cwe.trim_start_matches("CWE-").trim_start_matches("cwe-").chars().filter(char::is_ascii_digit).collect();
				let cwe_response = ui.add(egui::TextEdit::singleline(&mut digits).hint_text("89").desired_width(50.0));
				if cwe_response.changed() {
					issue.cwe = if digits.is_empty() { String::new() } else { format!("CWE-{digits}") };
					issue.cwe_name.clear();
				}
				if !digits.is_empty() {
					if !issue.cwe_name.is_empty() {
						ui.weak(&issue.cwe_name);
					} else if let Some(cached) = self.cwe_cache.get(&digits) {
						match cached {
							Ok(name) => { ui.weak(name); }
							Err(error) => { ui.colored_label(egui::Color32::from_rgb(220, 80, 80), error); }
						}
					} else if self.cwe_pending.contains(&digits) {
						ui.spinner();
					} else if cwe_response.lost_focus() {
						self.cwe_pending.insert(digits.clone());
						let _ = self.cwe_tx.send(CweLookupCommand { issue_id: issue.id, cwe_id: digits.clone() });
					}
				}
				ui.separator();
				ui.label("CVSS:");
				ui.add(egui::TextEdit::singleline(&mut issue.cvss).hint_text("e.g. 7.5 or a CVSS vector").desired_width(220.0));
			});
			ui.collapsing("CVSS 3.1 calculator", |ui| {
				let mut metrics = Cvss31Metrics::parse(&issue.cvss);
				let mut edited = false;
				ui.horizontal_wrapped(|ui| {
					edited |= cvss_metric_row(ui, "cvss_av", "Attack Vector", &mut metrics.av, &Cvss31Metrics::AV);
					edited |= cvss_metric_row(ui, "cvss_ac", "Attack Complexity", &mut metrics.ac, &Cvss31Metrics::AC);
					edited |= cvss_metric_row(ui, "cvss_pr", "Privileges Required", &mut metrics.pr, &Cvss31Metrics::PR);
					edited |= cvss_metric_row(ui, "cvss_ui", "User Interaction", &mut metrics.ui, &Cvss31Metrics::UI);
					edited |= cvss_metric_row(ui, "cvss_s", "Scope", &mut metrics.scope, &Cvss31Metrics::SCOPE);
				});
				ui.horizontal_wrapped(|ui| {
					edited |= cvss_metric_row(ui, "cvss_c", "Confidentiality", &mut metrics.c, &Cvss31Metrics::IMPACT);
					edited |= cvss_metric_row(ui, "cvss_i", "Integrity", &mut metrics.i, &Cvss31Metrics::IMPACT);
					edited |= cvss_metric_row(ui, "cvss_a", "Availability", &mut metrics.a, &Cvss31Metrics::IMPACT);
				});
				if edited {
					let score = metrics.score();
					issue.severity = Cvss31Metrics::severity(score);
					issue.cvss = format!("{:.1} ({})", score, metrics.vector());
				}
				let score = metrics.score();
				let severity = Cvss31Metrics::severity(score);
				ui.add_space(4.0);
				ui.horizontal(|ui| {
					ui.strong(format!("Score: {score:.1}"));
					ui.colored_label(severity.color(), severity.label());
				});
				ui.weak(metrics.vector());
				ui.weak("Changing a metric here overwrites the CVSS field (and Severity) above.");
			});
			ui.separator();
			match issue.request {
				Some(request_index) => {
					ui.horizontal(|ui| {
						match self.traffic.get(request_index) {
							Some(entry) => { ui.weak(format!("Linked request: {}", entry.summary)); }
							None => { ui.weak("Linked request (no longer available)"); }
						}
						if ui.button("View request").clicked() {
							request_action = Some(RequestAction::Select(request_index));
						}
						if ui.button("Unlink").clicked() {
							issue.request = None;
						}
					});
				}
				None => {
					ui.weak("No request linked. Right-click a request in History and choose \"Register an issue\" to link one here.");
				}
			}
			ui.separator();
			ui.label(egui::RichText::new("Detail").strong());
			ui.add(egui::TextEdit::multiline(&mut issue.detail)
				.hint_text("Describe the vulnerability, impact, reproduction steps, remediation…")
				.desired_rows(20)
				.desired_width(f32::INFINITY));
			});
		});
		if let Some(action) = request_action {
			self.active_tab = AppTab::History;
			self.apply_request_action(action);
		}
	}

	fn show_hooker(&mut self, ctx: &egui::Context) {
		egui::CentralPanel::default().show(ctx, |ui| {
			ui.vertical(|ui| {
				ui.add_space(4.0);
				ui.horizontal(|ui| {
					ui.separator();
					let busy = self.hooker_registering;
					if ui.add_enabled(!busy, egui::Button::new(if self.hooker_session.is_none() { "⚡ New session" } else { "⚡ New session" })).clicked() {
						self.hooker_start_session();
					}
					if self.hooker_session.is_some() {
						let polling = self.hooker_polling;
						if ui.add_enabled(!polling, egui::Button::new("⟳ Poll now")).clicked() {
							self.hooker_poll();
						}
						ui.separator();
						ui.checkbox(&mut self.hooker_auto_poll, "Auto-poll");
						if self.hooker_auto_poll {
							ui.label("every");
							ui.add(egui::DragValue::new(&mut self.hooker_poll_interval).range(5..=300).suffix("s"));
						}
					}
				});
				ui.add_space(2.0);
				if let Some(session) = &self.hooker_session {
					let url = session.url();
					ui.horizontal(|ui| {
						ui.strong("URL:");
						let url_text = egui::RichText::new(&url).monospace().color(egui::Color32::from_rgb(100, 210, 255));
						ui.label(url_text);
						if ui.small_button("📋").on_hover_text("Copy to clipboard").clicked() {
							ui.ctx().copy_text(url.clone());
						}
					});
				}
				if !self.hooker_status.is_empty() {
					let color = if self.hooker_status.starts_with("Error") { egui::Color32::from_rgb(255, 100, 100) } else { egui::Color32::from_rgb(180, 180, 180) };
					ui.label(egui::RichText::new(&self.hooker_status.clone()).small().color(color));
				}
				ui.separator();
				ui.horizontal(|ui| {
					ui.strong(format!("Interactions ({})", self.hooker_interactions.len()));
					if !self.hooker_interactions.is_empty() {
						if ui.small_button("Clear").clicked() {
							self.hooker_interactions.clear();
							self.hooker_seen.clear();
							self.hooker_selected = None;
						}
					}
				});
				let avail = ui.available_height();
				let list_height = if self.hooker_selected.is_some() { avail * 0.35 } else { avail };
				let mut send_single: Option<usize> = None;
				let mut send_chain: Option<String> = None;
				egui::ScrollArea::vertical().id_salt("hooker_list").max_height(list_height).show(ui, |ui| {
					ui.set_min_width(ui.available_width());
					let interactions = self.hooker_interactions.clone();
					let chain_counts: std::collections::HashMap<&str, usize> = {
						let mut m = std::collections::HashMap::new();
						for i in &interactions { *m.entry(i.source.as_str()).or_insert(0) += 1; }
						m
					};
					for (idx, interaction) in interactions.iter().enumerate() {
						let ts = chrono::DateTime::from_timestamp_millis(interaction.time)
							.map(|dt| dt.format("%H:%M:%S").to_string())
							.unwrap_or_else(|| "?".to_owned());
						let label = format!("[{ts}] {} from {}", interaction.protocol.to_uppercase(), interaction.source);
						let selected = self.hooker_selected == Some(idx);
						let count = chain_counts.get(interaction.source.as_str()).copied().unwrap_or(1);
						ui.horizontal(|ui| {
							if ui.small_button("Repeater").on_hover_text("Send to Repeater  (Ctrl+R)").clicked() {
								send_single = Some(idx);
							}
							if count > 1 && ui.small_button(format!("Chain({count})"))
								.on_hover_text(format!("Send all {} requests from this source to Repeater", count))
								.clicked()
							{
								send_chain = Some(interaction.source.clone());
							}
							let row = egui::SelectableLabel::new(selected, &label);
							if ui.add(row).clicked() { self.hooker_selected = Some(idx); }
						});
					}
				});
				if let Some(idx) = send_single {
					if let Some(i) = self.hooker_interactions.get(idx).cloned() { self.send_hooker_to_repeater(&i); }
				}
				if let Some(src) = send_chain { self.send_hooker_chain_to_repeater(&src.clone()); }
				if let Some(idx) = self.hooker_selected {
					if let Some(interaction) = self.hooker_interactions.get(idx).cloned() {
						ui.separator();
						ui.horizontal(|ui| {
							ui.strong(&interaction.summary);
							ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
								let src = interaction.source.clone();
								let count = self.hooker_interactions.iter().filter(|i| i.source == src).count();
								if count > 1 && ui.button(format!("Send chain ({count}) to Repeater"))
									.on_hover_text(format!("Send all {} requests from {} as separate Repeater tabs", count, src))
									.clicked()
								{
									self.send_hooker_chain_to_repeater(&src);
								}
								if ui.button("Send to Repeater").clicked() {
									self.send_hooker_to_repeater(&interaction);
								}
							});
						});
						let request = interaction.request.clone();
						let response = interaction.response.clone();
						egui::ScrollArea::vertical().id_salt("hooker_detail").show(ui, |ui| {
							ui.set_min_width(ui.available_width());
							if !request.is_empty() {
								ui.strong("Raw request:");
								let mut req_str: &str = &request;
								ui.add(egui::TextEdit::multiline(&mut req_str)
									.font(egui::TextStyle::Monospace)
									.desired_width(f32::INFINITY)
									.interactive(false));
								ui.add_space(4.0);
							}
							if !response.is_empty() {
								ui.strong("Raw response:");
								let mut res_str: &str = &response;
								ui.add(egui::TextEdit::multiline(&mut res_str)
									.font(egui::TextStyle::Monospace)
									.desired_width(f32::INFINITY)
									.interactive(false));
							}
						});
					}
				}
			});
		});
	}

	fn show_match_replace(&mut self, ctx: &egui::Context) {
		if !self.match_replace_open { return; }
		let Ok(mut rules) = self.match_replace.write() else { return; };
		let mut open = self.match_replace_open;
		let (_, escape) = dialog_keys(ctx);
		if escape { open = false; }
		egui::Window::new("Match & Replace")
			.open(&mut open)
			.resizable(true)
			.default_width(1000.0)
			.default_height(500.0)
			.show(ctx, |ui| {
				ui.horizontal(|ui| {
					if ui.button("+ Add rule").clicked() {
						rules.push(MatchReplaceRule { enabled: true, ..Default::default() });
					}
					ui.label(egui::RichText::new("Rules apply in order. Ctrl+M or Esc closes this window.").weak());
				});
				ui.add_space(4.0);
				egui::ScrollArea::vertical().show(ui, |ui| {
					let mut to_delete: Option<usize> = None;
					let mut swap: Option<(usize, usize)> = None;
					for (i, rule) in rules.iter_mut().enumerate() {
						// compact row
						ui.horizontal(|ui| {
							ui.checkbox(&mut rule.enabled, "");
							egui::ComboBox::from_id_salt(("mr_target", i))
								.selected_text(rule.target.label()).width(46.0)
								.show_ui(ui, |ui| {
									ui.selectable_value(&mut rule.target, MrTarget::Both, "Both");
									ui.selectable_value(&mut rule.target, MrTarget::Request, "Request");
									ui.selectable_value(&mut rule.target, MrTarget::Response, "Response");
								});
							egui::ComboBox::from_id_salt(("mr_part", i))
								.selected_text(rule.part.label()).width(72.0)
								.show_ui(ui, |ui| {
									ui.selectable_value(&mut rule.part, MrPart::All, "All");
									ui.selectable_value(&mut rule.part, MrPart::FirstLine, "First line");
									ui.selectable_value(&mut rule.part, MrPart::Headers, "Headers");
									ui.selectable_value(&mut rule.part, MrPart::Body, "Body");
								});
							ui.checkbox(&mut rule.is_regex, "Regex");
							ui.add(egui::TextEdit::singleline(&mut rule.match_str).hint_text("Match").desired_width(150.0));
							ui.label("→");
							// compact replace field: editable when pipeline is a single Literal (or empty), read-only summary otherwise
							let is_simple = rule.components.is_empty()
								|| (rule.components.len() == 1 && rule.components[0].kind == MrComponentKind::Literal);
							if is_simple {
								let mut text = rule.components.first().map(|c| c.text.clone()).unwrap_or_default();
								let changed = ui.add(egui::TextEdit::singleline(&mut text).hint_text("Replace with…").desired_width(130.0)).changed();
								if changed {
									if rule.components.is_empty() {
										rule.components.push(MrComponent { kind: MrComponentKind::Literal, text, ..Default::default() });
									} else {
										rule.components[0].text = text;
									}
								}
							} else {
								let mut summary = rule.components.iter().map(|c| c.kind.label()).collect::<Vec<_>>().join("+");
								ui.add_enabled(false, egui::TextEdit::singleline(&mut summary).desired_width(130.0));
							}
							ui.add(egui::TextEdit::singleline(&mut rule.comment).hint_text("Comment").desired_width(100.0));
							if rule.condition != MrCondition::Always {
								ui.label(egui::RichText::new("if").color(egui::Color32::from_rgb(255, 200, 80)).small());
							}
							if rule.post_process != MrPostProcess::None {
								ui.label(egui::RichText::new(rule.post_process.label()).color(egui::Color32::from_rgb(180, 255, 180)).small());
							}
							let exp_lbl = if rule.expanded { "[-]" } else { "[+]" };
							let exp_tip = if rule.expanded { "Hide pipeline / condition" } else { "Edit pipeline / condition" };
							if ui.small_button(exp_lbl).on_hover_text(exp_tip).clicked() { rule.expanded = !rule.expanded; }
							if i > 0 && ui.small_button("up").on_hover_text("Move rule up").clicked() { swap = Some((i - 1, i)); }
							if ui.small_button("dn").on_hover_text("Move rule down").clicked() { swap = Some((i, i + 1)); }
							if ui.small_button("del").on_hover_text("Delete rule").clicked() { to_delete = Some(i); }
						});
						// expanded section
						if rule.expanded {
							egui::Frame::new().inner_margin(egui::Margin::symmetric(16_i8, 4_i8)).show(ui, |ui| {
								// ── replacement pipeline ──────────────────────────────
								ui.label(egui::RichText::new("Replacement pipeline (concatenated in order):").strong());
								let mut comp_delete: Option<usize> = None;
								let mut comp_swap: Option<(usize, usize)> = None;
								for (ci, comp) in rule.components.iter_mut().enumerate() {
									ui.horizontal(|ui| {
										egui::ComboBox::from_id_salt(("mr_comp_kind", i, ci))
											.selected_text(comp.kind.label()).width(70.0)
											.show_ui(ui, |ui| {
												for kind in [MrComponentKind::Literal, MrComponentKind::MatchText, MrComponentKind::Counter, MrComponentKind::RandInt, MrComponentKind::Uuid, MrComponentKind::Timestamp, MrComponentKind::RandStr, MrComponentKind::ListItem] {
													ui.selectable_value(&mut comp.kind, kind, kind.label());
												}
											});
										if comp.kind.needs_text() {
											let lbl = match comp.kind {
												MrComponentKind::RandInt => "Min",
												MrComponentKind::RandStr => "Len",
												_ => "Text",
											};
											ui.add(egui::TextEdit::singleline(&mut comp.text).hint_text(lbl).desired_width(100.0));
										}
										if comp.kind == MrComponentKind::RandInt {
											ui.label("–");
											ui.add(egui::TextEdit::singleline(&mut comp.text2).hint_text("Max").desired_width(100.0));
										}
										if comp.kind == MrComponentKind::ListItem {
											// inline compact textarea for the list
											ui.add(egui::TextEdit::multiline(&mut comp.text2)
												.hint_text("value1\nvalue2\n…")
												.desired_width(220.0)
												.desired_rows(2));
										}
										if ci > 0 && ui.small_button("up").on_hover_text("Move up").clicked() { comp_swap = Some((ci - 1, ci)); }
										if ui.small_button("dn").on_hover_text("Move down").clicked() { comp_swap = Some((ci, ci + 1)); }
										if ui.small_button("del").on_hover_text("Remove component").clicked() { comp_delete = Some(ci); }
									});
								}
								if let Some(ci) = comp_delete { rule.components.remove(ci); }
								if let Some((a, b)) = comp_swap { if b < rule.components.len() { rule.components.swap(a, b); } }
								ui.horizontal(|ui| {
									if ui.small_button("+ Literal").clicked() { rule.components.push(MrComponent { kind: MrComponentKind::Literal, ..Default::default() }); }
									if ui.small_button("+ Match").clicked() { rule.components.push(MrComponent { kind: MrComponentKind::MatchText, ..Default::default() }); }
									if ui.small_button("+ RandInt").clicked() { rule.components.push(MrComponent { kind: MrComponentKind::RandInt, text: "1".into(), text2: "100".into(), ..Default::default() }); }
									if ui.small_button("+ Counter").clicked() { rule.components.push(MrComponent { kind: MrComponentKind::Counter, ..Default::default() }); }
									if ui.small_button("+ UUID").clicked() { rule.components.push(MrComponent { kind: MrComponentKind::Uuid, ..Default::default() }); }
									if ui.small_button("+ List").clicked() { rule.components.push(MrComponent { kind: MrComponentKind::ListItem, ..Default::default() }); }
								});
								ui.add_space(4.0);
								// ── condition ──────────────────────────────────────────
								ui.horizontal(|ui| {
									ui.label("Condition:");
									egui::ComboBox::from_id_salt(("mr_cond", i))
										.selected_text(rule.condition.label()).width(100.0)
										.show_ui(ui, |ui| {
											for cond in [MrCondition::Always, MrCondition::Contains, MrCondition::NotContains, MrCondition::MatchesRegex, MrCondition::StatusCode] {
												ui.selectable_value(&mut rule.condition, cond, cond.label());
											}
										});
									if rule.condition.needs_str() {
										ui.add(egui::TextEdit::singleline(&mut rule.condition_str).hint_text("value / pattern / status code").desired_width(200.0));
									}
								});
								// ── post-process (applied to full concatenated result) ──
								ui.horizontal(|ui| {
									ui.label("Post-process:");
									egui::ComboBox::from_id_salt(("mr_post", i))
										.selected_text(rule.post_process.label()).width(80.0)
										.show_ui(ui, |ui| {
											for pp in [MrPostProcess::None, MrPostProcess::Base64Encode, MrPostProcess::UrlEncode, MrPostProcess::HexEncode, MrPostProcess::Sha256Hex] {
												ui.selectable_value(&mut rule.post_process, pp, pp.label());
											}
										});
									ui.label(egui::RichText::new("← applied to the whole concatenated replacement").weak().small());
								});
							});
							ui.separator();
						}
					}
					if let Some(i) = to_delete { rules.remove(i); }
					if let Some((a, b)) = swap { if b < rules.len() { rules.swap(a, b); } }
				});
			});
		self.match_replace_open = open;
	}

	fn show_crtsh_panel(&mut self, ctx: &egui::Context) {
		let count = self.crtsh_findings.len();
		let panel = egui::TopBottomPanel::bottom("crtsh_panel").resizable(self.crtsh_open);
		let panel = if self.crtsh_open { panel.default_height(160.0).min_height(80.0) } else { panel };
		let mut add_scope: Option<String> = None;
		let mut dismiss: Option<usize> = None;
		panel.show(ctx, |ui| {
			ui.horizontal(|ui| {
				let arrow = if self.crtsh_open { "⬇" } else { "⬆" };
				let title = egui::RichText::new(format!("{arrow}  crt.sh findings ({count})")).strong();
				let title = if count > 0 { title.color(egui::Color32::from_rgb(100, 210, 100)) } else { title };
				if ui.add(egui::Button::new(title).frame(false)).on_hover_text(if self.crtsh_open { "Minimize" } else { "Show crt.sh findings" }).clicked() {
					self.crtsh_open = !self.crtsh_open;
				}
				if self.crtsh_open {
					ui.separator();
					ui.label("Certificate transparency subdomain discovery:");
					let prev = self.crtsh_enabled;
					ui.checkbox(&mut self.crtsh_enabled, "Enable");
					if self.crtsh_enabled != prev && self.crtsh_enabled {
						self.crtsh_queried.clear();
						self.crtsh_pending.clear();
					}
				}
			});
			if self.crtsh_open {
				ui.separator();
				if !self.crtsh_enabled {
					ui.label(egui::RichText::new("Enable crt.sh lookups above to discover related subdomains when new scope alerts arrive.").italics().color(egui::Color32::from_rgb(140, 140, 140)));
				} else if self.crtsh_findings.is_empty() {
					let pending_count = self.crtsh_pending.len();
					if pending_count > 0 {
						ui.label(format!("Looking up {} domain(s) on crt.sh...", pending_count));
					} else {
						ui.label(egui::RichText::new("No findings yet. Trigger new scope alerts to start lookups.").italics().color(egui::Color32::from_rgb(140, 140, 140)));
					}
				} else {
					egui::ScrollArea::vertical().id_salt("crtsh_scroll").show(ui, |ui| {
						ui.set_min_width(ui.available_width());
						let findings = self.crtsh_findings.clone();
						for (idx, (parent, host, _ts)) in findings.iter().enumerate() {
							ui.horizontal(|ui| {
								ui.label(egui::RichText::new(host).monospace().color(egui::Color32::from_rgb(100, 210, 255)));
								ui.weak(format!("({parent})"));
								if ui.small_button("Add to scope").clicked() {
									add_scope = Some(host.clone());
								}
								if ui.small_button("Dismiss").clicked() {
									dismiss = Some(idx);
								}
							});
						}
					});
				}
			}
		});
		if let Some(host) = add_scope {
			if !self.scope.include.iter().any(|r| r == &host) { self.scope.include.push(host.clone()); }
			self.crtsh_findings.retain(|(_, h, _)| h != &host);
			self.crtsh_dismissed.insert(host);
		}
		if let Some(idx) = dismiss {
			if idx < self.crtsh_findings.len() {
				let host = self.crtsh_findings[idx].1.clone();
				self.crtsh_dismissed.insert(host);
				self.crtsh_findings.remove(idx);
			}
		}
	}


}

impl eframe::App for App {
	fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
		// Offer to save the project when the user tries to close the whole app.
		self.handle_close_request(ctx);
		// Force-maximize on the first frames: some Linux compositors ignore the initial window hint.
		if self.maximize_frames > 0 {
			self.maximize_frames -= 1;
			ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
			ctx.request_repaint();
		}
		let listener_result = self.listener_result_rx.as_ref().and_then(|receiver| receiver.try_recv().ok());
		if let Some(result) = listener_result {
			self.listener_result_rx = None;
			self.configuration_pending = false;
			let starting = self.startup_pending;
			self.startup_pending = false;
			match result {
				Ok(address) => {
					self.listen_addr = address.clone();
					self.status = format!("Proxy listening on {address}");
					self.configuration_error = None;
					if starting {
						self.startup_open = false;
						self.project_path = self.pending_project_path.take();
					} else {
						self.configuration_open = false;
					}
				}
				Err(error) => {
					if starting {
						self.project_error = Some(format!("Could not start proxy: {error}"));
					} else {
						self.configuration_error = Some(format!("Could not apply configuration: {error}"));
					}
				}
			}
		}
		while let Ok(entry) = self.rx.try_recv() {
			if entry.kind == "Status" || entry.kind == "Error" { self.status = entry.summary.clone(); }
			self.traffic.push(entry);
		}
		self.refresh_request_colors();
		self.refresh_spider();
		if self.refresh_resources() { ctx.request_repaint(); }
		self.refresh_scope_alerts();
		self.sync_settings();
		self.sync_collaborator();
		self.feed_plugins();
		self.drain_plugin_messages();
		PLUGIN_ACTION_MENU.with(|menu| {
			*menu.borrow_mut() = self.plugin_manager.action_menu().into_iter().map(|(id, name, action)| (id, name, action.name, action.title)).collect();
		});
		while let Ok(event) = self.websocket_rx.try_recv() {
			match event {
				WsEvent::Opened { id, url, request, response, status, time, meta } => {
					self.websocket_sessions.push(WsSession { id, url, request, response, status, opened: time, closed: None, messages: Vec::new(), meta });
				}
				WsEvent::Message { id, direction, opcode, length, payload, time } => {
					if let Some(session) = self.websocket_sessions.iter_mut().find(|session| session.id == id) {
						session.messages.push(WsMessage { direction, opcode, length, text: websocket_payload_text(opcode, &payload), binary: opcode == 2, time });
					}
				}
				WsEvent::Closed { id, time } => {
					if let Some(session) = self.websocket_sessions.iter_mut().find(|session| session.id == id) { session.closed = Some(time); }
				}
			}
		}
		while let Ok(event) = self.hooker_rx.try_recv() {
			match event {
				HookerEvent::Registered { generation, result } => {
					if generation != self.hooker_generation { continue; }
					self.hooker_registering = false;
					match result {
						Ok(state) => {
							self.hooker_status = format!("New session: {}", state.url());
							self.hooker_session = Some(state);
							self.hooker_interactions.clear();
							self.hooker_seen.clear();
							self.hooker_last_poll = None;
						}
						Err(error) => self.hooker_status = format!("Could not start session: {error}"),
					}
				}
				HookerEvent::Polled { generation, result } => {
					if generation != self.hooker_generation { continue; }
					self.hooker_polling = false;
					match result {
						Ok(interactions) => {
							let mut added = 0;
							for interaction in interactions {
								if self.hooker_seen.insert(hooker_interaction_key(&interaction)) {
									self.hooker_interactions.push(interaction);
									added += 1;
								}
							}
							if added > 0 { self.hooker_status = format!("{added} new interaction(s)"); }
						}
						Err(error) => self.hooker_status = format!("Poll failed: {error}"),
					}
				}
			}
		}
		if self.hooker_auto_poll && self.hooker_session.is_some() && !self.hooker_polling {
			let due = self.hooker_last_poll.is_none_or(|last| last.elapsed().as_secs() >= u64::from(self.hooker_poll_interval.max(1)));
			if due { self.hooker_poll(); }
		}
		while let Ok(event) = self.crtsh_rx.try_recv() {
			self.crtsh_pending.remove(&event.domain);
			match event.result {
				Ok(hosts) => {
					let now = chrono::Utc::now().timestamp_millis();
					for host in hosts.into_iter().take(self.settings.crtsh_result_cap) {
						if self.crtsh_dismissed.contains(&host) { continue; }
						if self.crtsh_findings.iter().any(|(_, existing, _)| *existing == host) { continue; }
						self.crtsh_findings.push((event.domain.clone(), host, now));
					}
				}
				Err(error) => self.hooker_status = format!("crt.sh lookup for {} failed: {error}", event.domain),
			}
		}
		let redirect_key = (self.selected, self.traffic.len());
		if self.redirect_chain_key != Some(redirect_key) {
			self.redirect_chain = self.selected.and_then(|index| redirect_chain(&self.traffic, index));
			self.redirect_chain_key = Some(redirect_key);
		}
		if self.selected != self.previous_selected {
			if self.selected.is_some() { self.selected_discovered = None; }
			self.previous_selected = self.selected;
		}
		while let Ok(result) = self.repeater_rx.try_recv() {
			if let Some(tab) = self.repeater_tabs.iter_mut().find(|tab| tab.id == result.id) {
				let response = result.response.unwrap_or_else(|error| format!("Error: {error}"));
				tab.response = response.clone();
				tab.loading = false;
				if let Some(attempt) = tab.attempts.last_mut() {
					attempt.response = response;
					attempt.duration_ms = attempt.started.take().map(|started| started.elapsed().as_millis() as u64);
				}
			}
		}
		while let Ok(event) = self.ws_repeater_rx.try_recv() {
			match event {
				WsRepeaterEvent::Received { tab_id, direction, opcode, text, time } => {
					if let Some(tab) = self.ws_repeater_tabs.iter_mut().find(|t| t.id == tab_id) {
						tab.received.push(WsRepeaterReceived { direction, opcode, text, time });
					}
				}
				WsRepeaterEvent::Done { tab_id, error } => {
					if let Some(tab) = self.ws_repeater_tabs.iter_mut().find(|t| t.id == tab_id) {
						tab.loading = false;
						tab.error = error;
					}
				}
			}
		}
		while let Ok(event) = self.cwe_rx.try_recv() {
			self.cwe_pending.remove(&event.cwe_id);
			if let Some(issue) = self.issues.iter_mut().find(|issue| issue.id == event.issue_id) {
				if let Ok(name) = &event.result { issue.cwe_name = name.clone(); }
			}
			self.cwe_cache.insert(event.cwe_id, event.result);
		}
		while let Ok(event) = self.cve_rx.try_recv() {
			self.cve_pending.remove(&event.query);
			self.cve_cache.insert(event.query, event.result);
		}
		while let Ok(event) = self.fuzzer_rx.try_recv() {
			match event {
				FuzzerEvent::Result { tab_id, index, payloads, status, length, duration_ms, request, response, error } => {
					if let Some(tab) = self.fuzzer_tabs.iter_mut().find(|tab| tab.id == tab_id) {
						if tab.selected_result.is_none() { tab.selected_result = Some(tab.results.len()); }
						tab.results.push(FuzzerResult { index, payloads, status, length, duration_ms, request, response, error });
					}
				}
				FuzzerEvent::Done { tab_id } => {
					if let Some(tab) = self.fuzzer_tabs.iter_mut().find(|tab| tab.id == tab_id) {
						tab.running = false;
					}
				}
			}
		}
		while let Ok(item) = self.intercept_rx.try_recv() {
			if self.selected_intercept.is_none() { self.selected_intercept = Some(item.id); }
			self.intercept_queue.push(item);
		}
		let readonly_focus = ctx.memory(|memory| memory.focused()).is_none_or(|focused| self.readonly_text_ids.borrow().contains(&focused));
		self.readonly_text_ids.borrow_mut().clear();
		if matches!(self.active_tab, AppTab::History | AppTab::Scope) && readonly_focus {
			let add = self.hotkey(ctx, HotkeyAction::AddToScope);
			let exclude = ctx.input(|input| input.events.iter().any(|event| matches!(event, egui::Event::Cut)));
			let graph_host = (self.active_tab == AppTab::Scope && self.scope_view == ScopeView::Graph).then(|| self.graph_scope_target.clone()).flatten();
			if let Some(host) = graph_host {
				if add { self.add_host_scope_rule(&host, false); }
				if exclude { self.add_host_scope_rule(&host, true); }
			} else if let Some(url) = self.selected_discovered.clone() {
				if add { self.add_url_scope_rule(&url, false); }
				if exclude { self.add_url_scope_rule(&url, true); }
			} else if let Some(index) = self.selected {
				if add { self.add_scope_rule(index, false); }
				if exclude { self.add_scope_rule(index, true); }
			}
		}
		let chain_shortcut = self.active_tab == AppTab::WebSockets && self.hotkey(ctx, HotkeyAction::WsChain);
		if chain_shortcut {
			if let Some(id) = self.selected_websocket {
				if let Some(session) = self.websocket_sessions.iter().find(|s| s.id == id) {
					let host = session.url.trim_start_matches("wss://").trim_start_matches("ws://").split('/').next().unwrap_or("").to_owned();
					self.send_ws_chain_to_ws_repeater(&host);
				}
			}
		}
		let repeater_shortcut = self.hotkey(ctx, HotkeyAction::RepeaterSend);
		if repeater_shortcut {
			match self.active_tab {
				AppTab::History | AppTab::Scope => {
					if let Some(url) = self.selected_discovered.clone() {
						self.create_repeater_tab_for_url(&url);
					} else if let Some(index) = self.selected {
						self.create_repeater_tab(index);
					}
				}
				AppTab::Repeater => self.send_selected_repeater_request(),
				AppTab::Intercept => self.forward_selected_intercept(),
				AppTab::Hooker => {
					if let Some(idx) = self.hooker_selected {
						if let Some(i) = self.hooker_interactions.get(idx).cloned() {
							self.send_hooker_to_repeater(&i);
						}
					}
				}
				AppTab::WebSockets => {
				if let Some(id) = self.selected_websocket {
					self.send_ws_session_to_ws_repeater(id);
				}
			}
			AppTab::Codec => {}
			AppTab::Issues => {}
			AppTab::Fuzzer => { if let Some(id) = self.selected_fuzzer { self.start_fuzzer_attack(id); } }
			AppTab::Miner => {}
			AppTab::Plugins => {}
			}
		}
		// Ctrl+Shift+S: primary action of the active tab (send / start / forward). Checked before
		// the plain Ctrl+S "save project" so the extra Shift is not swallowed by it.
		if self.hotkey(ctx, HotkeyAction::PrimaryAction) {
			match self.active_tab {
				AppTab::Repeater => self.send_selected_repeater_request(),
				AppTab::Fuzzer => {
					if let Some(id) = self.selected_fuzzer {
						let running = self.fuzzer_tabs.iter().find(|tab| tab.id == id).is_some_and(|tab| tab.running);
						if running {
							if let Some(tab) = self.fuzzer_tabs.iter_mut().find(|tab| tab.id == id) {
								tab.cancel.store(true, Ordering::Relaxed);
								tab.running = false;
							}
						} else {
							self.start_fuzzer_attack(id);
						}
					}
				}
				AppTab::Intercept => self.forward_selected_intercept(),
				_ => {}
			}
		}
		if self.active_tab == AppTab::Intercept && self.hotkey(ctx, HotkeyAction::InterceptDrop) {
			self.drop_selected_intercept();
		}
		if self.active_tab == AppTab::History && self.hotkey(ctx, HotkeyAction::MatchReplace) {
			if !self.match_replace_open {
				self.match_replace_open = true;
				if let Some((_, sel)) = self.last_uncoder_sel.borrow().clone() {
					if !sel.is_empty() {
						if let Ok(mut rules) = self.match_replace.write() {
							rules.push(MatchReplaceRule { enabled: true, match_str: sel, ..Default::default() });
						}
					}
				}
			} else {
				self.match_replace_open = false;
			}
		}
		if matches!(self.active_tab, AppTab::History | AppTab::Scope) && self.hotkey(ctx, HotkeyAction::Filtering) {
			let filter = if self.active_tab == AppTab::History { self.history_filter.filter.clone() } else { self.scope_filter.filter.clone() };
			self.filter_dialog = Some(FilterDraft { target: self.active_tab, filter, saved_name: String::new(), error: None });
		}
		if matches!(self.active_tab, AppTab::History | AppTab::Scope) && self.hotkey(ctx, HotkeyAction::AddNote) {
			if let Some(index) = self.selected {
				if let Some(entry) = self.traffic.get(index) {
					self.note_dialog = Some(NoteDraft { index, text: entry.note.clone() });
				}
			}
		}
		if matches!(self.active_tab, AppTab::History | AppTab::Scope) && self.hotkey(ctx, HotkeyAction::SendToFuzzer) {
			if let Some(index) = self.selected {
				self.create_fuzzer_tab(index);
			}
		}
		if matches!(self.active_tab, AppTab::History | AppTab::Scope) && self.hotkey(ctx, HotkeyAction::RegisterIssue) {
			if let Some(index) = self.selected {
				self.register_issue_for_request(index);
			}
		}
		if self.hotkey(ctx, HotkeyAction::SaveProject) {
			self.save_current_project();
		}
		if self.hotkey(ctx, HotkeyAction::Configuration) {
			self.configuration_open = true;
		}
		if self.hotkey(ctx, HotkeyAction::Colors) {
			self.colors_dialog = Some(ColorsDraft { settings: self.colors.clone(), tab: ColorsTab::Highlighting, error: None });
		}
		if self.active_tab == AppTab::History && self.hotkey(ctx, HotkeyAction::ColumnsDialog) {
			self.columns_dialog = Some(self.history_columns.clone());
		}
		if self.hotkey(ctx, HotkeyAction::ToggleIntercept) {
			self.intercepting = !self.intercepting;
			self.intercept_state.store(self.intercepting, Ordering::SeqCst);
		}
		// If the active tab's module was disabled, fall back to a core tab.
		if !self.module_enabled(self.active_tab) { self.active_tab = AppTab::History; }
		// Ctrl+Tab / Ctrl+Shift+Tab cycle the enabled tabs, in the order they appear in the tab bar.
		let tab_back = self.hotkey(ctx, HotkeyAction::CycleTabBack);
		let tab_forward = !tab_back && self.hotkey(ctx, HotkeyAction::CycleTabForward);
		if tab_back || tab_forward {
			let order = self.visible_tabs();
			let count = order.len().max(1);
			let current = order.iter().position(|tab| *tab == self.active_tab).unwrap_or(0);
			let next = if tab_back { (current + count - 1) % count } else { (current + 1) % count };
			if let Some(tab) = order.get(next) { self.active_tab = *tab; }
		}
		egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
			ui.horizontal(|ui| {
				ui.heading("RustSuite Proxy for Hackers");
				ui.separator();
				ui.label(format!("Listening on {}", self.listen_addr));
				ui.separator();
				ui.menu_button("Configuration", |ui| {
					if ui.button("Global Configuration…").clicked() {
						self.open_global_config();
						ui.close_menu();
					}
					ui.separator();
					if ui.add(egui::Button::new("Server Configuration").shortcut_text("Ctrl+1")).clicked() {
						self.configuration_open = true;
						ui.close_menu();
					}
					if ui.button("Modules").clicked() {
						self.open_modules_dialog();
						ui.close_menu();
					}
					if ui.button("Hotkeys").clicked() {
						self.hotkeys_open = true;
						ui.close_menu();
					}
					if matches!(self.active_tab, AppTab::History | AppTab::Scope) && ui.add(egui::Button::new("Colors").shortcut_text("Ctrl+2")).clicked() {
						self.colors_dialog = Some(ColorsDraft { settings: self.colors.clone(), tab: ColorsTab::Highlighting, error: None });
						ui.close_menu();
					}
					ui.separator();
					if ui.add(egui::Button::new("Save project").shortcut_text("Ctrl+S")).clicked() {
						self.save_current_project();
						ui.close_menu();
					}
					if ui.button("Save project as…").clicked() {
						self.save_project_as();
						ui.close_menu();
					}
					if ui.button("Configurations… (save / load settings only)").clicked() {
						self.open_config_dialog();
						ui.close_menu();
					}
					if self.active_tab == AppTab::History {
						ui.separator();
						ui.menu_button("History view", |ui| {
							ui.selectable_value(&mut self.history_layout, HistoryLayout::TwoColumns, "Two columns");
							ui.selectable_value(&mut self.history_layout, HistoryLayout::Stacked, "List above, details below");
						});
						if ui.add(egui::Button::new("Match & Replace").shortcut_text("Ctrl+M")).clicked() {
							self.match_replace_open = true;
							if let Some((_, sel)) = self.last_uncoder_sel.borrow().clone() {
								if !sel.is_empty() {
									if let Ok(mut rules) = self.match_replace.write() {
										rules.push(MatchReplaceRule { enabled: true, match_str: sel, ..Default::default() });
									}
								}
							}
							ui.close_menu();
						}
						if ui.add(egui::Button::new("Filtering").shortcut_text("Ctrl+F")).clicked() {
							self.filter_dialog = Some(FilterDraft { target: AppTab::History, filter: self.history_filter.filter.clone(), saved_name: String::new(), error: None });
							ui.close_menu();
						}
						if ui.add(egui::Button::new("Columns").shortcut_text("Ctrl+Shift+L")).clicked() {
							self.columns_dialog = Some(self.history_columns.clone());
							ui.close_menu();
						}
					}
					if self.active_tab == AppTab::Scope {
						ui.separator();
						if ui.button("Targets Configuration").clicked() {
							self.targets_configuration_open = true;
							ui.close_menu();
						}
						if ui.button("Spider").clicked() {
							self.spider_open = true;
							ui.close_menu();
						}
						if ui.add(egui::Button::new("Filtering").shortcut_text("Ctrl+F")).clicked() {
							self.filter_dialog = Some(FilterDraft { target: AppTab::Scope, filter: self.scope_filter.filter.clone(), saved_name: String::new(), error: None });
							ui.close_menu();
						}
						ui.menu_button("Scope view", |ui| {
							for view in ScopeView::ALL {
								if ui.selectable_value(&mut self.scope_view, view, view.title()).clicked() { ui.close_menu(); }
							}
						});
					}
				});
				ui.menu_button("Help", |ui| {
					ui.label(format!("RustSuite v{}", updater::current_version()));
					ui.separator();
					if ui.button("Check for updates…").clicked() {
						self.start_update_check();
						ui.close_menu();
					}
				});
			});
			ui.add_space(2.0);
			ui.horizontal(|ui| {
				let issues_label = if self.issues.is_empty() { "Issues".to_owned() } else { format!("Issues ({})", self.issues.len()) };
				let miner_label = if self.resources.is_empty() { "Miner".to_owned() } else { format!("Miner ({})", self.resources.len()) };
				let active_plugins = self.plugin_manager.plugins.iter().filter(|p| p.enabled).count();
				let plugins_label = if active_plugins == 0 { "Plugins".to_owned() } else { format!("Plugins ({active_plugins})") };
				for tab in self.visible_tabs() {
					let label = match tab {
						AppTab::Issues => issues_label.clone(),
						AppTab::Miner => miner_label.clone(),
						AppTab::Plugins => plugins_label.clone(),
						other => other.module_name().to_owned(),
					};
					Self::tab_button(ui, &mut self.active_tab, tab, &label);
				}
				ui.add_space(6.0);
				ui.separator();
				ui.toggle_value(&mut self.intercepting, "Intercept requests").on_hover_text("Ctrl+H");
				self.intercept_state.store(self.intercepting, Ordering::SeqCst);
				if ui.button("⚙ Settings").on_hover_text("Operational limits, timeouts, service endpoints and detection rules").clicked() { self.settings_open = true; }
				ui.separator();
				ui.label(egui::RichText::new(&self.status).color(MID_TEXT_DIM));
				// On History, a Burp-style launcher for a browser pre-configured to use this proxy,
				// pinned to the far right of the toolbar.
				if self.active_tab == AppTab::History {
					ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
						if ui.button("🌐 Open browser")
							.on_hover_text("Launch Chrome/Chromium/Edge/Brave in a throwaway profile, routed through this proxy with HTTPS interception enabled.")
							.clicked()
						{
							self.launch_proxied_browser();
						}
					});
				}
			});
			ui.add_space(2.0);
		});
		self.show_alerts_panel(ctx);
		self.show_crtsh_panel(ctx);
		self.show_match_replace(ctx);
		self.show_settings(ctx);
		self.show_hotkeys(ctx);
		self.show_modules(ctx);
		if self.active_tab == AppTab::History {
			let mut request_action = None;
			if self.history_layout == HistoryLayout::TwoColumns {
				egui::SidePanel::left("traffic_list").resizable(true).default_width(300.0).show(ctx, |ui| {
					self.show_history_list(ui, &mut request_action, None);
				});
				egui::CentralPanel::default().show(ctx, |ui| self.show_details_with_uncoder(ui, &mut request_action));
			} else {
				egui::TopBottomPanel::top("history_table_panel")
					.resizable(true)
					.default_height(ctx.available_rect().height() * 0.45)
					.show(ctx, |ui| self.show_history_table(ui, &mut request_action, ui.available_height()));
				egui::CentralPanel::default().show(ctx, |ui| self.show_details_with_uncoder(ui, &mut request_action));
			}
			if let Some(action) = request_action { self.apply_request_action(action); }
		} else if self.active_tab == AppTab::Scope {
			let mut request_action = None;
			if self.scope_view == ScopeView::Tree {
				egui::SidePanel::left("site_map").resizable(true).default_width(350.0).show(ctx, |ui| {
					self.show_scope(ui, &mut request_action);
				});
				egui::CentralPanel::default().show(ctx, |ui| self.show_details_with_uncoder(ui, &mut request_action));
			} else {
				egui::TopBottomPanel::bottom("scope_details")
					.resizable(true)
					.default_height(ctx.available_rect().height() * 0.35)
					.show(ctx, |ui| self.show_details_with_uncoder(ui, &mut request_action));
				egui::CentralPanel::default().show(ctx, |ui| self.show_scope_view(ui, &mut request_action));
			}
			if let Some(action) = request_action { self.apply_request_action(action); }
		} else {
			match self.active_tab {
				AppTab::Repeater => self.show_repeater(ctx),
				AppTab::WebSockets => self.show_websockets(ctx),
				AppTab::Codec => self.show_codec(ctx),
				AppTab::Hooker => self.show_hooker(ctx),
				AppTab::Issues => self.show_issues(ctx),
				AppTab::Fuzzer => self.show_fuzzer(ctx),
				AppTab::Miner => self.show_miner(ctx),
				AppTab::Plugins => self.show_plugins(ctx),
				_ => self.show_intercept(ctx),
			}
		}
		self.show_startup_dialog(ctx);
		self.show_create_project_prompt(ctx);
		self.show_save_project_dialog(ctx);
		self.show_config_dialog(ctx);
		self.show_global_config(ctx);
		self.show_unlock_dialog(ctx);
		self.show_close_confirm(ctx);
		self.drain_update_events();
		self.show_update_dialog(ctx);
		self.show_server_port_configuration(ctx);
		self.show_targets_configuration(ctx);
		self.show_filter_dialog(ctx);
		self.show_columns_dialog(ctx);
		self.show_colors_dialog(ctx);
		self.show_note_dialog(ctx);
		self.show_spider_dialog(ctx);
		ctx.request_repaint_after(Duration::from_millis(200));
	}
}

#[tokio::main]
async fn main() -> eframe::Result<()> {
	ensure_crypto_provider();
	let options = eframe::NativeOptions {
		viewport: egui::ViewportBuilder::default().with_maximized(true),
		..Default::default()
	};
	eframe::run_native("RustSuite", options, Box::new(|cc| {
		configure_fonts(&cc.egui_ctx);
		configure_visuals(&cc.egui_ctx);
		Ok(Box::new(App::new()))
	}))
}

/// Loads the bundled UI (Inter) and monospace (JetBrains Mono) fonts, making them the default for
/// proportional and monospace text respectively.
fn configure_fonts(ctx: &egui::Context) {
	use egui::{FontData, FontDefinitions, FontFamily};
	let mut fonts = FontDefinitions::default();
	fonts.font_data.insert("inter".to_owned(), std::sync::Arc::new(FontData::from_static(include_bytes!("../assets/fonts/Inter.ttf"))));
	fonts.font_data.insert("jetbrains".to_owned(), std::sync::Arc::new(FontData::from_static(include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf"))));
	fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "inter".to_owned());
	fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "jetbrains".to_owned());
	ctx.set_fonts(fonts);
}

// --- "Midnight" dark theme palette ---------------------------------------------------------------
const MID_BASE: egui::Color32 = egui::Color32::from_rgb(0x0E, 0x11, 0x16); // deepest (text areas, scroll bg)
const MID_SURFACE: egui::Color32 = egui::Color32::from_rgb(0x15, 0x1A, 0x21); // panels
const MID_ELEVATED: egui::Color32 = egui::Color32::from_rgb(0x1B, 0x22, 0x2C); // buttons, windows
const MID_HOVER: egui::Color32 = egui::Color32::from_rgb(0x24, 0x2D, 0x3A);
const MID_ACTIVE: egui::Color32 = egui::Color32::from_rgb(0x2C, 0x37, 0x47);
const MID_STRIPE: egui::Color32 = egui::Color32::from_rgb(0x1A, 0x20, 0x29);
const MID_BORDER: egui::Color32 = egui::Color32::from_rgb(0x2A, 0x31, 0x3C);
const MID_TEXT: egui::Color32 = egui::Color32::from_rgb(0xE8, 0xEB, 0xF0);
const MID_TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(0xC2, 0xC8, 0xD2);
const MID_ACCENT: egui::Color32 = egui::Color32::from_rgb(0x5A, 0xA9, 0xFF); // bright blue — links, selection, active

/// Builds the "Midnight" dark theme: a three-level surface hierarchy, one blue accent, soft borders
/// and rounded widgets. Minimalist and consistent across every panel.
fn configure_visuals(ctx: &egui::Context) {
	let round = egui::CornerRadius::same(6);
	let mut visuals = egui::Visuals::dark();
	visuals.dark_mode = true;
	visuals.panel_fill = MID_SURFACE;
	visuals.window_fill = MID_ELEVATED;
	visuals.window_stroke = egui::Stroke::new(1.0_f32, MID_BORDER);
	visuals.window_corner_radius = egui::CornerRadius::same(10);
	visuals.menu_corner_radius = egui::CornerRadius::same(8);
	visuals.extreme_bg_color = MID_BASE;
	visuals.faint_bg_color = MID_STRIPE;
	visuals.code_bg_color = MID_BASE;
	visuals.hyperlink_color = MID_ACCENT;
	visuals.selection = egui::style::Selection {
		bg_fill: egui::Color32::from_rgba_unmultiplied(0x5A, 0xA9, 0xFF, 40),
		stroke: egui::Stroke::new(1.0_f32, MID_ACCENT),
	};

	let widget = |bg: egui::Color32, weak_bg: egui::Color32, border: egui::Color32, fg: egui::Color32| egui::style::WidgetVisuals {
		bg_fill: bg,
		weak_bg_fill: weak_bg,
		bg_stroke: egui::Stroke::new(1.0_f32, border),
		corner_radius: round,
		fg_stroke: egui::Stroke::new(1.0_f32, fg),
		expansion: 0.0,
	};
	visuals.widgets.noninteractive = widget(MID_SURFACE, MID_SURFACE, MID_BORDER, MID_TEXT);
	visuals.widgets.inactive = widget(MID_ELEVATED, MID_ELEVATED, MID_BORDER, MID_TEXT_DIM);
	visuals.widgets.hovered = widget(MID_HOVER, MID_HOVER, MID_ACCENT.gamma_multiply(0.55), MID_TEXT);
	visuals.widgets.active = widget(MID_ACTIVE, MID_ACTIVE, MID_ACCENT, egui::Color32::WHITE);
	visuals.widgets.open = widget(MID_ELEVATED, MID_ELEVATED, MID_BORDER, MID_TEXT);

	ctx.set_visuals_of(egui::Theme::Dark, visuals);
	ctx.set_theme(egui::Theme::Dark);
	ctx.all_styles_mut(|style| {
		style.spacing.item_spacing = egui::vec2(8.0, 6.0);
		style.spacing.button_padding = egui::vec2(10.0, 5.0);
		style.spacing.menu_margin = egui::Margin::same(6);
		style.spacing.window_margin = egui::Margin::same(10);
		style.spacing.interact_size.y = 26.0;
		style.text_styles = [
			(egui::TextStyle::Heading, egui::FontId::new(18.0, egui::FontFamily::Proportional)),
			(egui::TextStyle::Body, egui::FontId::new(14.0, egui::FontFamily::Proportional)),
			(egui::TextStyle::Button, egui::FontId::new(14.0, egui::FontFamily::Proportional)),
			(egui::TextStyle::Small, egui::FontId::new(11.5, egui::FontFamily::Proportional)),
			(egui::TextStyle::Monospace, egui::FontId::new(13.0, egui::FontFamily::Monospace)),
		].into();
	});
}

/// True for the ordinary "the other end hung up" I/O errors that happen constantly during normal
/// browsing (a tab was closed, a keep-alive connection was dropped, the server reset the socket).
/// These are noise rather than real proxy failures, so they are not surfaced as Error entries.
fn is_benign_disconnect(error: &std::io::Error) -> bool {
	use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected, UnexpectedEof};
	matches!(error.kind(), BrokenPipe | ConnectionReset | ConnectionAborted | UnexpectedEof | NotConnected)
}

async fn handle_client(mut client: TcpStream, tx: mpsc::Sender<TrafficEntry>, intercept: InterceptContext, match_replace: std::sync::Arc<std::sync::RwLock<Vec<MatchReplaceRule>>>, active: Arc<plugins::ActiveBridge>, settings: Arc<std::sync::RwLock<Settings>>) {
	let head_limit = settings.read().map(|s| s.http_head_limit).unwrap_or(64 * 1024);
	let head = match read_http_head(&mut client, head_limit).await {
		Ok(Some(head)) => head,
		_ => return,
	};
	let text = String::from_utf8_lossy(&head);
	let request_line = text.lines().next().unwrap_or_default().trim_end_matches('\r');
	let mut parts = request_line.split_whitespace();
	let method = parts.next().unwrap_or("").to_owned();
	let target = parts.next().unwrap_or("").to_owned();

	if method.eq_ignore_ascii_case("CONNECT") {
		if let Err(error) = handle_connect_tunnel(client, &target, tx.clone(), intercept, match_replace.clone(), active, settings).await {
			if !is_benign_disconnect(&error) {
				let message = format!("HTTPS tunnel {target}: {error}");
				let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: format!("{}\n{error}", format_request_head(&head)), scheme: None, meta: TrafficMeta::default(), note: String::new() });
			}
		}
		return;
	}

	let parsed = parse_http_target(&target, &text);
	let (host, port, _) = match parsed {
		Some(parts) => parts,
		None => {
			let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await;
			let message = format!("{method} {target}: invalid HTTP endpoint");
			let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: format!("{message}\n\n{}", format_request_head(&head)), scheme: None, meta: TrafficMeta::default(), note: String::new() });
			return;
		}
	};
	let mut upstream = match TcpStream::connect((host.as_str(), port)).await {
		Ok(stream) => stream,
		Err(error) => {
			let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
			let message = format!("{method} {target} (Host: {host}): {error}");
			let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: format!("{message}\n\n{}", format_request_head(&head)), scheme: None, meta: TrafficMeta::default(), note: String::new() });
			return;
		}
	};
	let meta = TrafficMeta {
		ip: upstream.peer_addr().ok().map(|address| address.ip().to_string()),
		time: None,
		listener_port: client.local_addr().ok().map(|address| address.port()),
	};
	if let Err(error) = process_http_message(&mut client, &mut upstream, head, tx.clone(), None, intercept, match_replace, active, settings, meta).await {
		if !is_benign_disconnect(&error) {
			let message = format!("{method} {target} (Host: {host}): {error}");
			let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: message, scheme: None, meta: TrafficMeta::default(), note: String::new() });
		}
	}
}

async fn handle_connect_tunnel(mut client: TcpStream, target: &str, tx: mpsc::Sender<TrafficEntry>, intercept: InterceptContext, match_replace: std::sync::Arc<std::sync::RwLock<Vec<MatchReplaceRule>>>, active: Arc<plugins::ActiveBridge>, settings: Arc<std::sync::RwLock<Settings>>) -> std::io::Result<()> {
	let (host, port) = split_host_port(target, 443).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid CONNECT destination"))?;
	let acceptor = TlsAcceptor::from(build_tls_server_config(&host)?);
	let connector = build_tls_connector();
	let listener_port = client.local_addr().ok().map(|address| address.port());
	let connect_response = b"HTTP/1.1 200 Connection Established\r\n\r\n";
	client.write_all(connect_response).await?;
	let mut client = acceptor.accept(client).await?;
	loop {
		let head_limit = settings.read().map(|s| s.http_head_limit).unwrap_or(64 * 1024);
		let Some(head) = read_http_head(&mut client, head_limit).await? else { break; };
		let upstream = TcpStream::connect((host.as_str(), port)).await?;
		let meta = TrafficMeta { ip: upstream.peer_addr().ok().map(|address| address.ip().to_string()), time: None, listener_port };
		let server_name = ServerName::try_from(host.clone()).map_err(std::io::Error::other)?;
		let mut upstream = connector.connect(server_name, upstream).await?;
		match process_http_message(&mut client, &mut upstream, head, tx.clone(), Some((&host, port)), intercept.clone(), match_replace.clone(), active.clone(), settings.clone(), meta).await {
			Ok(true) => {}
			Ok(false) => break,
			Err(error) => {
				if !is_benign_disconnect(&error) {
					let message = format!("HTTPS {host}:{port}: {error}");
					let _ = tx.send(TrafficEntry { kind: "Error", summary: message.clone(), detail: message, scheme: None, meta: TrafficMeta::default(), note: String::new() });
				}
				break;
			}
		}
	}
	Ok(())
}

/// Locations of the interception CA, under the per-user data directory (NOT the build tree). The
/// CA is generated on first use so every installation has its own unique key.
fn ca_paths() -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
	let dirs = directories::ProjectDirs::from("com", "RustSuite", "RustSuite")
		.ok_or_else(|| "Could not locate the application data directory.".to_owned())?;
	let directory = dirs.data_local_dir();
	std::fs::create_dir_all(directory).map_err(|error| format!("Could not create the data directory: {error}"))?;
	Ok((directory.join("rustsuite-ca.pem"), directory.join("rustsuite-ca-key.pem")))
}

/// Returns the CA (cert PEM, key PEM), generating a fresh per-installation CA the first time.
fn ensure_ca() -> std::io::Result<(String, String)> {
	let (cert_path, key_path) = ca_paths().map_err(std::io::Error::other)?;
	if cert_path.exists() && key_path.exists() {
		return Ok((std::fs::read_to_string(&cert_path)?, std::fs::read_to_string(&key_path)?));
	}
	let key_pair = KeyPair::generate().map_err(std::io::Error::other)?;
	let mut params = CertificateParams::new(Vec::new()).map_err(std::io::Error::other)?;
	params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
	params.distinguished_name.push(rcgen::DnType::CommonName, "RustSuite CA");
	params.distinguished_name.push(rcgen::DnType::OrganizationName, "RustSuite");
	params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign, rcgen::KeyUsagePurpose::DigitalSignature];
	let certificate = params.self_signed(&key_pair).map_err(std::io::Error::other)?;
	let cert_pem = certificate.pem();
	let key_pem = key_pair.serialize_pem();
	std::fs::write(&cert_path, &cert_pem)?;
	std::fs::write(&key_path, &key_pem)?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
	}
	Ok((cert_pem, key_pem))
}

fn export_ca_certificate() -> Result<String, String> {
	let (certificate, _) = ensure_ca().map_err(|error| format!("Could not prepare CA certificate: {error}"))?;
	let directory = directories::UserDirs::new()
		.and_then(|dirs| dirs.download_dir().map(std::path::Path::to_path_buf).or_else(|| Some(dirs.home_dir().to_path_buf())))
		.ok_or_else(|| "Could not locate the Downloads directory.".to_owned())?;
	let path = directory.join("rustsuite-ca.crt");
	std::fs::write(&path, certificate).map_err(|error| format!("Could not save CA certificate: {error}"))?;
	Ok(path.display().to_string())
}

/// Pins rustls to the `ring` crypto provider as the process default. Needed because pulling in
/// reqwest (for the self-updater) brings a second provider into the build, which makes rustls's
/// automatic provider selection ambiguous; our own TLS configs use `ring` explicitly via this.
fn ensure_crypto_provider() {
	static ONCE: std::sync::Once = std::sync::Once::new();
	ONCE.call_once(|| {
		let _ = rustls::crypto::ring::default_provider().install_default();
	});
}

fn build_tls_server_config(host: &str) -> std::io::Result<std::sync::Arc<ServerConfig>> {
	ensure_crypto_provider();
	let (ca_cert_pem, ca_key_pem) = ensure_ca()?;
	let ca_key = KeyPair::from_pem(&ca_key_pem).map_err(std::io::Error::other)?;
	let issuer = Issuer::from_ca_cert_pem(&ca_cert_pem, ca_key).map_err(std::io::Error::other)?;
	let leaf_key = KeyPair::generate().map_err(std::io::Error::other)?;
	let leaf_params = CertificateParams::new(vec![host.to_owned()]).map_err(std::io::Error::other)?;
	let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).map_err(std::io::Error::other)?;
	let private_key = PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
	let mut config = ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![leaf_cert.der().clone()], private_key)
		.map_err(std::io::Error::other)?;
	config.alpn_protocols = vec![b"http/1.1".to_vec()];
	Ok(std::sync::Arc::new(config))
}

fn build_tls_connector() -> TlsConnector {
	ensure_crypto_provider();
	let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
	let mut config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
	config.alpn_protocols = vec![b"http/1.1".to_vec()];
	TlsConnector::from(std::sync::Arc::new(config))
}

async fn read_http_head<S: AsyncReadExt + Unpin>(stream: &mut S, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
	let mut head = Vec::with_capacity(4096);
	let mut byte = [0u8; 1];
	while head.len() < limit {
		match stream.read(&mut byte).await? {
			0 if head.is_empty() => return Ok(None),
			0 => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "Incomplete HTTP headers")),
			_ => head.push(byte[0]),
		}
		if head.ends_with(b"\r\n\r\n") { return Ok(Some(head)); }
	}
	Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "HTTP headers too large"))
}

async fn process_http_message<C, U>(
	client: &mut C,
	upstream: &mut U,
	head: Vec<u8>,
	tx: mpsc::Sender<TrafficEntry>,
	tunnel: Option<(&str, u16)>,
	intercept: InterceptContext,
	match_replace: std::sync::Arc<std::sync::RwLock<Vec<MatchReplaceRule>>>,
	active: Arc<plugins::ActiveBridge>,
	settings: Arc<std::sync::RwLock<Settings>>,
	meta: TrafficMeta,
) -> std::io::Result<bool>
where
	C: AsyncReadExt + AsyncWriteExt + Unpin,
	U: AsyncReadExt + AsyncWriteExt + Unpin,
{
	let text = String::from_utf8_lossy(&head);
	let mut lines = text.lines();
	let request_line = lines.next().unwrap_or_default().trim_end_matches('\r');
	let mut parts = request_line.split_whitespace();
	let mut method = parts.next().unwrap_or("").to_owned();
	let target = parts.next().unwrap_or("");
	let mut version = parts.next().unwrap_or("HTTP/1.1").to_owned();
	let path = if let Some((_host, _port)) = tunnel {
		let path = if let Some(rest) = target.strip_prefix("https://") {
			let split = rest.find(|character| matches!(character, '/' | '?' | '#')).unwrap_or(rest.len());
			match rest.get(split..) {
				Some("") => "/".to_owned(),
				Some(value) if value.starts_with('/') => value.to_owned(),
				Some(value) => format!("/{value}"),
				None => "/".to_owned(),
			}
		} else {
			target.to_owned()
		};
		path
	} else {
		match parse_http_target(target, &text) {
			Some((_, _, path)) => path,
			None => {
				client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await?;
				return Ok(false);
			}
		}
	};
	let scheme = if tunnel.is_some() { "https" } else { "http" };
	let mut request_body = read_http_body(client, &head, false).await?;
	let mut request_headers: Vec<String> = lines
		.map(|line| line.trim_end_matches('\r'))
		.take_while(|line| !line.is_empty())
		.map(str::to_owned)
		.collect();
	if intercept.enabled.load(Ordering::SeqCst) {
		let request_was_decoded_gzip = request_headers.iter().any(|line| {
			line.split_once(':').is_some_and(|(name, value)| {
				name.eq_ignore_ascii_case("content-encoding") && value.trim().eq_ignore_ascii_case("gzip")
			})
		}) && display_http_body(&head, &request_body) != request_body;
		let request_text = format_intercept_message(&format!("{method} {path} {version}"), &request_headers, &request_body);
		let edited = match wait_for_intercept(&intercept, InterceptPhase::Request, scheme, format!("{method} {path}"), request_text).await? {
			InterceptDecision::Forward(edited) => edited,
			InterceptDecision::Drop => {
				client.write_all(DROP_RESPONSE).await?;
				return Ok(false);
			}
		};
		let parsed = parse_repeater_request(scheme, &edited)?;
		method = parsed.method;
		version = parsed.version;
		request_headers = parsed.headers;
		if request_was_decoded_gzip {
			request_headers.retain(|line| !line.split_once(':').is_some_and(|(name, _)| name.eq_ignore_ascii_case("content-encoding")));
		}
		request_body = parsed.body;
		let path = parsed.path;
		return process_http_request_and_response(client, upstream, method, path, version, request_headers, request_body, tx, tunnel, intercept, match_replace, active, settings, meta).await;
	}
	process_http_request_and_response(client, upstream, method, path, version, request_headers, request_body, tx, tunnel, intercept, match_replace, active, settings, meta).await
}

async fn process_http_request_and_response<C, U>(
	client: &mut C,
	upstream: &mut U,
	method: String,
	path: String,
	version: String,
	request_headers: Vec<String>,
	request_body: Vec<u8>,
	tx: mpsc::Sender<TrafficEntry>,
	tunnel: Option<(&str, u16)>,
	intercept: InterceptContext,
	match_replace: std::sync::Arc<std::sync::RwLock<Vec<MatchReplaceRule>>>,
	active: Arc<plugins::ActiveBridge>,
	settings: Arc<std::sync::RwLock<Settings>>,
	meta: TrafficMeta,
) -> std::io::Result<bool>
where
	C: AsyncReadExt + AsyncWriteExt + Unpin,
	U: AsyncReadExt + AsyncWriteExt + Unpin,
{
	if is_websocket_upgrade(&request_headers) {
		let meta = TrafficMeta { time: Some(chrono::Utc::now().timestamp_millis()), ..meta };
		return proxy_websocket(client, upstream, &method, &path, &version, &request_headers, tunnel, &intercept, meta).await;
	}
	let scheme = if tunnel.is_some() { "https" } else { "http" };
	let meta = TrafficMeta { time: Some(chrono::Utc::now().timestamp_millis()), ..meta };
	let (method, path, version, request_headers, request_body) = if let Ok(rules) = match_replace.read() {
		mr_apply_request(&rules, method, path, version, request_headers, request_body)
	} else {
		(method, path, version, request_headers, request_body)
	};
	// Active plugins may rewrite or drop the outbound request (run on the blocking pool so a slow
	// plugin never stalls the async worker; per-plugin timeout keeps a dead plugin from hanging it).
	let (method, path, version, request_headers, request_body) = if active.any_active() {
		let host = request_headers.iter().find_map(|line| {
			line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("host")).map(|(_, value)| value.trim().to_owned())
		}).unwrap_or_default();
		let request_text = format_intercept_message(&format!("{method} {path} {version}"), &request_headers, &request_body);
		let exchange = plugins::HttpExchange { method: method.clone(), url: format!("{scheme}://{host}{path}"), host, status: None, request: request_text, response: None };
		let bridge = active.clone();
		let timeout_ms = settings.read().map(|s| s.plugin_mutate_timeout_ms).unwrap_or(5000);
		let outcome = tokio::task::spawn_blocking(move || bridge.mutate(exchange, Duration::from_millis(timeout_ms))).await.unwrap_or(plugins::MutateOutcome::Keep);
		match outcome {
			plugins::MutateOutcome::Keep => (method, path, version, request_headers, request_body),
			plugins::MutateOutcome::Drop => { client.write_all(DROP_RESPONSE).await?; return Ok(false); }
			plugins::MutateOutcome::Replace(edited) => match parse_repeater_request(scheme, &edited) {
				Ok(parsed) => (parsed.method, parsed.path, parsed.version, parsed.headers, parsed.body),
				Err(_) => (method, path, version, request_headers, request_body),
			},
		}
	} else {
		(method, path, version, request_headers, request_body)
	};
	let request_detail = format_intercept_message(&format!("{method} {path} {version}"), &request_headers, &request_body);
	let _ = tx.send(TrafficEntry {
		kind: "Request",
		summary: format!("{method} {path}"),
		detail: request_detail,
		scheme: Some(scheme),
		meta: meta.clone(),
		note: String::new(),
	});
	let mut response = exchange_http_request(upstream, &method, &path, &version, &request_headers, &request_body).await?;
	if let Ok(rules) = match_replace.read() {
		response = mr_apply_response(&rules, response);
	}
	if intercept.enabled.load(Ordering::SeqCst) {
		let response_text = display_http_message(&response);
		match wait_for_intercept(&intercept, InterceptPhase::Response, scheme, format!("{method} {path}"), response_text).await? {
			InterceptDecision::Forward(edited) => response = encode_edited_http_message(&edited)?,
			InterceptDecision::Drop => {
				client.write_all(DROP_RESPONSE).await?;
				return Ok(false);
			}
		}
	}
	let response_head = response.split(|byte| *byte == b'\n').next().unwrap_or_default();
	let response_status = String::from_utf8_lossy(response_head).trim().to_owned();
	let response_detail = response.windows(4).position(|window| window == b"\r\n\r\n");
	let _ = tx.send(TrafficEntry {
		kind: "Response",
		summary: format!("{response_status} {path}"),
		detail: if let Some(separator) = response_detail {
			let mut detail = response[..separator + 4].to_vec();
			detail.extend_from_slice(&display_http_body(&response[..separator], &response[separator + 4..]));
			String::from_utf8_lossy(&detail).into_owned()
		} else { String::from_utf8_lossy(&response).into_owned() },
		scheme: Some(if tunnel.is_some() { "https" } else { "http" }),
		meta,
		note: String::new(),
	});
	client.write_all(&response).await?;
	Ok(true)
}

async fn wait_for_intercept(
	context: &InterceptContext,
	phase: InterceptPhase,
	scheme: &'static str,
	title: String,
	content: String,
) -> std::io::Result<InterceptDecision> {
	if !context.enabled.load(Ordering::SeqCst) { return Ok(InterceptDecision::Forward(content)); }
	let id = context.next_id.fetch_add(1, Ordering::SeqCst);
	let (continuation, receiver) = tokio::sync::oneshot::channel();
	context.sender.send(InterceptItem { id, title, phase, scheme, content, continuation })
		.map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "Intercept queue is no longer available"))?;
	receiver.await.map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "Interception was cancelled"))
}

fn format_intercept_message(start_line: &str, headers: &[String], body: &[u8]) -> String {
	let header_bytes = headers.join("\r\n").into_bytes();
	let display_body = display_http_body(&header_bytes, body);
	let mut message = format!("{start_line}\r\n");
	for header in headers { message.push_str(&format!("{header}\r\n")); }
	message.push_str("\r\n");
	message.push_str(&String::from_utf8_lossy(&display_body));
	message
}

fn display_http_message(message: &[u8]) -> String {
	let Some(separator) = message.windows(4).position(|window| window == b"\r\n\r\n") else {
		return String::from_utf8_lossy(message).into_owned();
	};
	let head = String::from_utf8_lossy(&message[..separator]);
	let mut lines = head.lines();
	let start_line = lines.next().unwrap_or_default();
	let headers = lines.map(str::to_owned).collect::<Vec<_>>();
	format_intercept_message(start_line, &headers, &message[separator + 4..])
}

fn encode_edited_http_message(message: &str) -> std::io::Result<Vec<u8>> {
	let mut offset = 0;
	let mut split = (message, "");
	for line in message.split_inclusive('\n') {
		if line.trim_end_matches(['\r', '\n']).is_empty() {
			split = (&message[..offset], &message[offset + line.len()..]);
			break;
		}
		offset += line.len();
	}
	let (head, body) = split;
	let head = head.replace("\r\n", "\n").replace('\r', "\n");
	let mut lines = head.split('\n');
	let start_line = lines.next().unwrap_or_default();
	if start_line.is_empty() { return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing HTTP status line")); }
	let mut headers = Vec::new();
	for line in lines {
		let Some((name, _)) = line.split_once(':') else { continue; };
		if !name.eq_ignore_ascii_case("content-length")
			&& !name.eq_ignore_ascii_case("transfer-encoding")
			&& !name.eq_ignore_ascii_case("connection")
		{
			let is_decoded_gzip = name.eq_ignore_ascii_case("content-encoding")
				&& line.split_once(':').is_some_and(|(_, value)| value.trim().eq_ignore_ascii_case("gzip"));
			if !is_decoded_gzip { headers.push(line.to_owned()); }
		}
	}
	let body = body.as_bytes();
	let mut encoded = format!("{start_line}\r\n");
	for header in &headers { encoded.push_str(&format!("{header}\r\n")); }
	let status = start_line.split_whitespace().nth(1).and_then(|value| value.parse::<u16>().ok()).unwrap_or(0);
	if !(100..200).contains(&status) && status != 204 && status != 304 {
		encoded.push_str(&format!("Content-Length: {}\r\n", body.len()));
	}
	encoded.push_str("Connection: close\r\n\r\n");
	let mut encoded = encoded.into_bytes();
	if !(100..200).contains(&status) && status != 204 && status != 304 { encoded.extend_from_slice(body); }
	Ok(encoded)
}

async fn exchange_http_request<U: AsyncReadExt + AsyncWriteExt + Unpin>(
	upstream: &mut U,
	method: &str,
	path: &str,
	version: &str,
	headers: &[String],
	body: &[u8],
) -> std::io::Result<Vec<u8>> {
	let mut forwarded = format!("{method} {path} {version}\r\n");
	let mut accept_encoding_forwarded = false;
	for line in headers {
		let lower = line.to_ascii_lowercase();
		if lower.starts_with("accept-encoding:") {
			if !accept_encoding_forwarded {
				forwarded.push_str("Accept-Encoding: identity\r\n");
				accept_encoding_forwarded = true;
			}
		} else if !lower.starts_with("proxy-connection:") && !lower.starts_with("connection:") {
			forwarded.push_str(line);
			forwarded.push_str("\r\n");
		}
	}
	forwarded.push_str("Connection: close\r\n\r\n");
	upstream.write_all(forwarded.as_bytes()).await?;
	upstream.write_all(body).await?;
	read_http_response(upstream, method.eq_ignore_ascii_case("HEAD")).await
}

struct ParsedRepeaterRequest {
	host: String,
	port: u16,
	method: String,
	path: String,
	version: String,
	headers: Vec<String>,
	body: Vec<u8>,
}

fn parse_repeater_request(scheme: &str, request: &str) -> std::io::Result<ParsedRepeaterRequest> {
	let normalized = request.replace("\r\n", "\n").replace('\r', "\n").replace('\n', "\r\n");
	let (head, body) = normalized.split_once("\r\n\r\n").unwrap_or((&normalized, ""));
	let mut lines = head.split("\r\n");
	let request_line = lines.next().unwrap_or_default();
	let mut parts = request_line.split_whitespace();
	let method = parts.next().unwrap_or_default().to_owned();
	let target = parts.next().unwrap_or_default();
	let version = parts.next().unwrap_or("HTTP/1.1").to_owned();
	if method.is_empty() || target.is_empty() {
		return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Request must include a method and path"));
	}
	let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
	let parsed_absolute = if let Some(rest) = target.strip_prefix("https://").or_else(|| target.strip_prefix("http://")) {
		let split = rest.find(|character| matches!(character, '/' | '?' | '#')).unwrap_or(rest.len());
		let authority = &rest[..split];
		let path = match rest.get(split..) {
			Some("") => "/".to_owned(),
			Some(value) if value.starts_with('/') => value.to_owned(),
			Some(value) => format!("/{value}"),
			None => "/".to_owned(),
		};
		split_host_port(authority, default_port).map(|(host, port)| (host, port, path))
	} else {
		None
	};
	let (host, port, path) = if let Some(parsed) = parsed_absolute {
		parsed
	} else {
		let host_header = lines.find_map(|line| {
			let (name, value) = line.split_once(':')?;
			name.eq_ignore_ascii_case("host").then(|| value.trim())
		}).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing Host header"))?;
		let (host, port) = split_host_port(host_header, default_port)
			.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid Host header"))?;
		let path = if target.starts_with('/') { target.to_owned() } else { format!("/{target}") };
		(host, port, path)
	};
	let body = body.as_bytes().to_vec();
	let mut had_body_framing = false;
	let mut headers: Vec<String> = head
		.split("\r\n")
		.skip(1)
		.filter(|line| {
			let Some((name, _)) = line.split_once(':') else { return true; };
			if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding") {
				had_body_framing = true;
				return false;
			}
			if name.eq_ignore_ascii_case("content-encoding") {
				let decoded_gzip = line.split_once(':').is_some_and(|(_, value)| value.trim().eq_ignore_ascii_case("gzip"));
				if decoded_gzip { return false; }
			}
			!name.eq_ignore_ascii_case("connection") && !name.eq_ignore_ascii_case("proxy-connection")
		})
		.map(str::to_owned)
		.collect();
	if !headers.iter().any(|line| line.to_ascii_lowercase().starts_with("host:")) {
		let host_header = if host.contains(':') { format!("[{host}]") } else { host.clone() };
		let standard_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
		let authority = if port == standard_port { host_header } else { format!("{host_header}:{port}") };
		headers.insert(0, format!("Host: {authority}"));
	}
	if !body.is_empty() || had_body_framing || ["POST", "PUT", "PATCH"].iter().any(|verb| method.eq_ignore_ascii_case(verb)) {
		headers.push(format!("Content-Length: {}", body.len()));
	}
	Ok(ParsedRepeaterRequest { host, port, method, path, version, headers, body })
}

async fn send_repeater_request(scheme: &str, request: &str) -> std::io::Result<String> {
	if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
		return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "El esquema debe ser HTTP o HTTPS"));
	}
	let parsed = parse_repeater_request(scheme, request)?;
	let response = if scheme.eq_ignore_ascii_case("https") {
		let upstream = TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
		let server_name = ServerName::try_from(parsed.host.clone()).map_err(std::io::Error::other)?;
		let connector = build_tls_connector();
		let mut upstream = connector.connect(server_name, upstream).await?;
		exchange_http_request(&mut upstream, &parsed.method, &parsed.path, &parsed.version, &parsed.headers, &parsed.body).await?
	} else {
		let mut upstream = TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
		exchange_http_request(&mut upstream, &parsed.method, &parsed.path, &parsed.version, &parsed.headers, &parsed.body).await?
	};
	let Some(separator) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
		return Ok(String::from_utf8_lossy(&response).into_owned());
	};
	let mut detail = response[..separator + 4].to_vec();
	detail.extend_from_slice(&display_http_body(&response[..separator], &response[separator + 4..]));
	Ok(String::from_utf8_lossy(&detail).into_owned())
}

fn display_http_body(headers: &[u8], body: &[u8]) -> Vec<u8> {
	let text = String::from_utf8_lossy(headers);
	let chunked = text.lines().any(|line| {
		line.trim_end_matches('\r').split_once(':').is_some_and(|(name, value)| {
			name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked")
		})
	});
	let mut decoded = if !chunked {
		body.to_vec()
	} else {
		let mut decoded = Vec::new();
		let mut offset = 0;
		loop {
			let Some(relative_end) = body.get(offset..).and_then(|rest| rest.windows(2).position(|window| window == b"\r\n")) else { return body.to_vec(); };
			let end = offset + relative_end;
			let line = String::from_utf8_lossy(&body[offset..end]);
			let size_text = line.trim().split(';').next().unwrap_or_default();
			let Ok(size) = usize::from_str_radix(size_text, 16) else { return body.to_vec(); };
			offset = end + 2;
			if size == 0 { break decoded; }
			let Some(chunk_end) = offset.checked_add(size) else { return body.to_vec(); };
			if body.get(chunk_end..chunk_end + 2) != Some(b"\r\n") { return body.to_vec(); }
			let Some(chunk) = body.get(offset..chunk_end) else { return body.to_vec(); };
			decoded.extend_from_slice(chunk);
			offset = chunk_end + 2;
		}
	};
	let gzip = text.lines().any(|line| {
		line.trim_end_matches('\r').split_once(':').is_some_and(|(name, value)| {
			name.eq_ignore_ascii_case("content-encoding") && value.split(',').any(|encoding| encoding.trim().eq_ignore_ascii_case("gzip"))
		})
	});
	if gzip {
		if let Ok(mut child) = Command::new("gzip").arg("-dc").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
			let input_ok = child.stdin.take().is_some_and(|mut stdin| stdin.write_all(&decoded).is_ok());
			if input_ok {
				if let Ok(output) = child.wait_with_output() {
					if output.status.success() { decoded = output.stdout; }
				}
			}
		}
	}
	decoded
}

fn format_request_head(head: &[u8]) -> String {
	let text = String::from_utf8_lossy(head);
	let mut lines = text.lines();
	let request_line = lines.next().unwrap_or_default().trim_end_matches('\r');
	let mut headers: Vec<(usize, usize, &str)> = Vec::new();
	for (index, line) in lines.enumerate() {
		let line = line.trim_end_matches('\r');
		if line.is_empty() { break; }
		let name = line.split_once(':').map(|(name, _)| name.trim().to_ascii_lowercase()).unwrap_or_default();
		let priority = match name.as_str() {
			"host" => 0,
			"authorization" => 1,
			"proxy-authorization" => 2,
			"cookie" | "set-cookie" => 3,
			"origin" => 4,
			"referer" => 5,
			"content-type" => 6,
			"content-length" | "transfer-encoding" => 7,
			"user-agent" => 8,
			"accept" | "accept-encoding" | "accept-language" => 9,
			"connection" | "proxy-connection" => 10,
			_ => 20,
		};
		headers.push((priority, index, line));
	}
	headers.sort_by_key(|(priority, index, _)| (*priority, *index));
	let mut formatted = String::new();
	formatted.push_str(request_line);
	formatted.push_str("\r\n");
	for (_, _, line) in headers {
		formatted.push_str(line);
		formatted.push_str("\r\n");
	}
	formatted.push_str("\r\n");
	formatted
}

async fn read_http_response<R: AsyncReadExt + Unpin>(stream: &mut R, head_request: bool) -> std::io::Result<Vec<u8>> {
	let mut message = Vec::with_capacity(4096);
	let mut byte = [0u8; 1];
	while message.len() < 64 * 1024 {
		if stream.read(&mut byte).await? == 0 {
			return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "Incomplete HTTP response"));
		}
		message.push(byte[0]);
		if message.ends_with(b"\r\n\r\n") { break; }
	}
	if !message.ends_with(b"\r\n\r\n") {
		return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Response headers too large"));
	}
	let status = String::from_utf8_lossy(&message).lines().next().unwrap_or_default().split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
	let bodyless = head_request || (100..200).contains(&status) || status == 204 || status == 304;
	if !bodyless {
		let body = read_http_body(stream, &message, true).await?;
		message.extend_from_slice(&body);
	}
	Ok(message)
}

async fn read_http_body<R: AsyncReadExt + Unpin>(stream: &mut R, headers: &[u8], close_delimited: bool) -> std::io::Result<Vec<u8>> {
	let text = String::from_utf8_lossy(headers);
	let mut content_length = None;
	let mut chunked = false;
	for line in text.lines().skip(1) {
		if let Some((name, value)) = line.trim_end_matches('\r').split_once(':') {
			if name.eq_ignore_ascii_case("content-length") {
				content_length = value.trim().parse::<usize>().ok();
			} else if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") {
				chunked = true;
			}
		}
	}
	if let Some(length) = content_length {
		let mut body = vec![0; length];
		stream.read_exact(&mut body).await?;
		return Ok(body);
	}
	if chunked {
		let mut body = Vec::new();
		loop {
            let line = read_crlf_line(stream).await?;
            let line_text = String::from_utf8_lossy(&line);
            let size = line_text.trim().split(';').next().unwrap_or_default();
            let size = usize::from_str_radix(size, 16).map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
			body.extend_from_slice(&line);
			if size == 0 {
				loop {
					let trailer = read_crlf_line(stream).await?;
					let done = trailer == b"\r\n";
					body.extend_from_slice(&trailer);
					if done { return Ok(body); }
				}
			}
			let start = body.len();
			body.resize(start + size + 2, 0);
			stream.read_exact(&mut body[start..]).await?;
		}
	}
	if close_delimited {
		let mut body = Vec::new();
		stream.read_to_end(&mut body).await?;
		return Ok(body);
	}
	Ok(Vec::new())
}

async fn read_crlf_line<R: AsyncReadExt + Unpin>(stream: &mut R) -> std::io::Result<Vec<u8>> {
	let mut line = Vec::new();
	let mut byte = [0u8; 1];
	while line.len() < 8192 {
		stream.read_exact(&mut byte).await?;
		line.push(byte[0]);
		if line.ends_with(b"\r\n") { return Ok(line); }
	}
	Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "HTTP line too large"))
}

fn parse_http_target(target: &str, headers: &str) -> Option<(String, u16, String)> {
	if let Some(rest) = target.strip_prefix("http://") {
		let split = rest.find(|character| character == '/' || character == '?' || character == '#').unwrap_or(rest.len());
		let authority = &rest[..split];
		let path = match rest.get(split..).unwrap_or_default() {
			"" => "/".to_owned(),
			value if value.starts_with('/') => value.to_owned(),
			value => format!("/{value}"),
		};
		let (host, port) = split_host_port(authority, 80)?;
		return Some((host, port, path));
	}
	let host = headers.lines().find_map(|line| {
		let (key, value) = line.trim_end_matches('\r').split_once(':')?;
		key.eq_ignore_ascii_case("host").then(|| value.trim())
	})?;
	let (host, port) = split_host_port(host, 80)?;
	Some((host, port, target.to_owned()))
}

fn site_name(scheme: &str, host: &str, port: u16) -> String {
	let default_port = if scheme == "https" { 443 } else { 80 };
	if port == default_port { format!("{scheme}://{host}") } else { format!("{scheme}://{}", format_server_port(host, port)) }
}

fn status_color(status: Option<u16>) -> egui::Color32 {
	match status.map(|status| status / 100) {
		Some(2) => egui::Color32::from_rgb(102, 187, 106),
		Some(3) => egui::Color32::from_rgb(66, 165, 245),
		Some(4) => egui::Color32::from_rgb(255, 167, 38),
		Some(5) => egui::Color32::from_rgb(239, 83, 80),
		Some(_) => egui::Color32::from_rgb(171, 71, 188),
		None => egui::Color32::from_gray(150),
	}
}

fn split_pairs(text: &str, separator: char) -> impl Iterator<Item = (String, String)> + '_ {
	text.split(separator).map(str::trim).filter(|pair| !pair.is_empty()).map(|pair| {
		let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
		(name.to_owned(), value.to_owned())
	})
}

fn request_parameters(request: &TrafficEntry) -> Vec<(String, &'static str, String)> {
	let (_, _, _, endpoint) = App::request_columns(request);
	let mut parameters = Vec::new();
	if let Some((_, query)) = endpoint.split_once('?') {
		let query = query.split('#').next().unwrap_or_default();
		parameters.extend(split_pairs(query, '&').map(|(name, value)| (name, "query", value)));
	}
	let (head, body) = request.detail.split_once("\r\n\r\n").or_else(|| request.detail.split_once("\n\n")).unwrap_or((&request.detail, ""));
	for line in head.lines().skip(1) {
		let Some((name, value)) = line.split_once(':') else { continue; };
		if name.trim().eq_ignore_ascii_case("cookie") {
			parameters.extend(split_pairs(value, ';').map(|(name, value)| (name, "cookie", value)));
		}
	}
	let body = body.trim();
	let content_type = http_header_value(&request.detail, "content-type").unwrap_or_default().to_ascii_lowercase();
	if body.is_empty() { return parameters; }
	if content_type.contains("json") {
		if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body) {
			for (name, value) in map {
				let value = match value { serde_json::Value::String(text) => text, other => other.to_string() };
				parameters.push((name, "json", value));
			}
		}
	} else if content_type.contains("x-www-form-urlencoded") || (content_type.is_empty() && body.contains('=') && !body.contains(char::is_whitespace)) {
		parameters.extend(split_pairs(body, '&').map(|(name, value)| (name, "body", value)));
	}
	parameters
}

fn analyze_traffic(traffic: &[TrafficEntry], visible: Option<&[bool]>) -> ScopeAnalysis {
	let mut statuses = vec![None; traffic.len()];
	let mut pending: HashMap<&str, VecDeque<usize>> = HashMap::new();
	for (index, entry) in traffic.iter().enumerate() {
		match entry.kind {
			"Request" => {
				let path = entry.summary.split_once(' ').map_or(entry.summary.as_str(), |(_, path)| path);
				pending.entry(path).or_default().push_back(index);
			}
			"Response" => {
				let Some((head, path)) = entry.summary.rsplit_once(' ') else { continue; };
				if let Some(request) = pending.get_mut(path).and_then(VecDeque::pop_front) {
					statuses[request] = head.split_whitespace().nth(1).and_then(|code| code.parse().ok());
				}
			}
			_ => {}
		}
	}
	let mut endpoints: BTreeMap<(String, String), EndpointSummary> = BTreeMap::new();
	let mut hosts: BTreeMap<String, HostSummary> = BTreeMap::new();
	let mut parameters: BTreeMap<(String, &'static str), ParameterSummary> = BTreeMap::new();
	for (index, request) in traffic.iter().enumerate() {
		if request.kind != "Request" || visible.is_some_and(|visible| !visible[index]) { continue; }
		let (verb, domain, port, endpoint) = App::request_columns(request);
		let site = site_name(request.scheme.unwrap_or("http"), &domain, port);
		let path = endpoint.split(['?', '#']).next().unwrap_or_default().to_owned();
		let request_parameters = request_parameters(request);
		let summary = endpoints.entry((site.clone(), path.clone())).or_insert_with(|| EndpointSummary {
			site: site.clone(),
			path: path.clone(),
			methods: BTreeSet::new(),
			statuses: BTreeSet::new(),
			hits: 0,
			params: BTreeSet::new(),
			latest: Some(index),
			discovered: None,
		});
		summary.methods.insert(verb.clone());
		if let Some(status) = statuses[index] { summary.statuses.insert(status); }
		if domain != "—" {
			let host = hosts.entry(domain.clone()).or_default();
			host.requests += 1;
			host.latest = Some(index);
			host.schemes.insert(request.scheme.unwrap_or("http").to_owned());
			if let Some(status) = statuses[index] { host.statuses.insert(status); }
		}
		summary.hits += 1;
		summary.latest = Some(index);
		for (name, location, value) in request_parameters {
			summary.params.insert(name.clone());
			let parameter = parameters.entry((name.clone(), location)).or_insert_with(|| ParameterSummary {
				name,
				location,
				hits: 0,
				endpoints: BTreeMap::new(),
				samples: Vec::new(),
			});
			parameter.hits += 1;
			parameter.endpoints.insert(format!("{verb} {site}{path}"), index);
			let sample: String = value.chars().take(40).collect();
			if !sample.is_empty() && parameter.samples.len() < 5 && !parameter.samples.contains(&sample) { parameter.samples.push(sample); }
		}
	}
	let mut parameters: Vec<ParameterSummary> = parameters.into_values().collect();
	parameters.sort_by(|left, right| right.hits.cmp(&left.hits).then_with(|| left.name.cmp(&right.name)));
	ScopeAnalysis {
		hosts,
		sites: App::build_site_map(traffic, visible),
		statuses,
		endpoints: endpoints.into_values().collect(),
		parameters,
	}
}

fn mind_map_layout(sites: &BTreeMap<String, SiteMapNode>, collapsed: &HashSet<String>) -> Vec<MindMapNode> {
	fn visit(label: &str, key: String, node: &SiteMapNode, depth: usize, parent: Option<usize>, collapsed: &HashSet<String>, nodes: &mut Vec<MindMapNode>, next_row: &mut f32) -> f32 {
		let index = nodes.len();
		let expanded = !node.children.is_empty() && !collapsed.contains(&key);
		nodes.push(MindMapNode {
			key: key.clone(),
			label: label.to_owned(),
			depth,
			row: 0.0,
			parent,
			hidden_children: if expanded { 0 } else { node.children.len() },
			has_children: !node.children.is_empty(),
			requests: node.requests.clone(),
			representative: site_node_representative(node),
			discovered_url: node.discovered.clone(),
		});
		let row = if expanded {
			let rows: Vec<f32> = node.children.iter()
				.map(|(name, child)| visit(name, format!("{key}/{name}"), child, depth + 1, Some(index), collapsed, nodes, next_row))
				.collect();
			(rows[0] + rows[rows.len() - 1]) / 2.0
		} else {
			let row = *next_row;
			*next_row += 1.0;
			row
		};
		nodes[index].row = row;
		row
	}
	let mut nodes = Vec::new();
	let mut next_row = 0.0;
	for (site, node) in sites {
		visit(site, site.clone(), node, 0, None, collapsed, &mut nodes, &mut next_row);
		next_row += 0.6;
	}
	nodes
}

fn http_header_value<'a>(message: &'a str, header: &str) -> Option<&'a str> {
	let head = message.split_once("\r\n\r\n").or_else(|| message.split_once("\n\n")).map_or(message, |(head, _)| head);
	head.lines().skip(1).find_map(|line| {
		let (name, value) = line.split_once(':')?;
		name.trim().eq_ignore_ascii_case(header).then(|| value.trim())
	})
}

fn mime_label(content_type: &str) -> String {
	let essence = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
	let (top, sub) = essence.split_once('/').unwrap_or((essence.as_str(), ""));
	match (top, sub) {
		("", _) => String::new(),
		("image", sub) => sub.trim_end_matches("+xml").to_ascii_uppercase(),
		(_, "html" | "xhtml+xml") => "HTML".to_owned(),
		(_, sub) if sub == "json" || sub.ends_with("+json") => "JSON".to_owned(),
		(_, sub) if sub.contains("javascript") || sub.contains("ecmascript") => "script".to_owned(),
		(_, "css") => "CSS".to_owned(),
		(_, sub) if sub == "xml" || sub.ends_with("+xml") => "XML".to_owned(),
		("text", _) => "text".to_owned(),
		("font", _) => "font".to_owned(),
		(_, sub) => sub.to_owned(),
	}
}

fn scope_rule_matches(rule: &str, scheme: &str, host: &str, port: u16, endpoint: &str) -> bool {
	let rule = rule.trim();
	let (rule_scheme, rest) = rule.split_once("://").map_or((None, rule), |(scheme, rest)| (Some(scheme), rest));
	if rule_scheme.is_some_and(|rule_scheme| !rule_scheme.eq_ignore_ascii_case(scheme)) { return false; }
	let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
	let (authority, path) = rest.split_at(split);
	let Some((rule_host, rule_port)) = split_host_port(authority, 0) else { return false; };
	let rule_port = match (rule_port, rule_scheme) {
		(0, Some(rule_scheme)) => Some(if rule_scheme.eq_ignore_ascii_case("https") { 443 } else { 80 }),
		(0, None) => None,
		(rule_port, _) => Some(rule_port),
	};
	if rule_port.is_some_and(|rule_port| rule_port != port) { return false; }
	let host_matches = match rule_host.strip_prefix("*.") {
		Some(suffix) => host.len() > suffix.len() && host.to_ascii_lowercase().ends_with(&format!(".{}", suffix.to_ascii_lowercase())),
		None => host.eq_ignore_ascii_case(&rule_host),
	};
	host_matches && endpoint.starts_with(path)
}

fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
	if let Some(rest) = authority.strip_prefix('[') {
		let end = rest.find(']')?;
		let host = &rest[..end];
		let port = rest[end + 1..].strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default_port);
		return Some((host.to_owned(), port));
	}
	if let Some((host, port)) = authority.rsplit_once(':') {
		if let Ok(port) = port.parse() { return Some((host.to_owned(), port)); }
	}
	if authority.is_empty() { None } else { Some((authority.to_owned(), default_port)) }
}

fn format_server_port(host: &str, port: u16) -> String {
	let host = host.trim();
	if host.starts_with('[') && host.ends_with(']') {
		format!("{host}:{port}")
	} else if host.contains(':') {
		format!("[{host}]:{port}")
	} else {
		format!("{host}:{port}")
	}
}

fn default_project() -> ProjectFile {
	ProjectFile {
		version: 1,
		server: DEFAULT_PROXY_HOST.to_owned(),
		port: DEFAULT_PROXY_PORT,
		intercepting: false,
		history_layout: HistoryLayout::Stacked,
		active_tab: AppTab::History,
		traffic: Vec::new(),
		selected: None,
		repeater_tabs: Vec::new(),
		selected_repeater: None,
		next_repeater_id: 1,
		scope: TargetScope::default(),
		show_only_in_scope: false,
		search_filter: SearchFilter::default(),
		status_filter: StatusFilter::default(),
		history_filter: None,
		scope_filter: TrafficFilter::default(),
		history_columns: default_history_columns(),
		scope_view: ScopeView::Tree,
		colors: ColorSettings::default(),
		manual_colors: BTreeMap::new(),
		spider: SpiderSettings::default(),
		websockets: Vec::new(),
		alert_settings: AlertSettings::default(),
		alerts: Vec::new(),
		dismissed_alerts: BTreeSet::new(),
		saved_searches: Vec::new(),
		codec_input: String::new(),
		codec_input_format: DataFormat::Utf8,
		codec_output_format: DataFormat::Utf8,
		codec_recipe: Vec::new(),
		hooker_session: None,
		hooker_interactions: Vec::new(),
		crtsh_enabled: false,
		crtsh_findings: Vec::new(),
		crtsh_dismissed: HashSet::new(),
		match_replace_rules: Vec::new(),
		issues: Vec::new(),
		next_issue_id: 1,
		fuzzer_tabs: Vec::new(),
		next_fuzzer_id: 1,
		plugins: Vec::new(),
		settings: Settings::default(),
		enabled_modules: Some(AppTab::OPTIONAL.to_vec()),
	}
}

/// Where the plugin file browser opens by default: the home directory (or current dir as fallback).
fn default_browse_dir() -> std::path::PathBuf {
	directories::UserDirs::new()
		.map(|dirs| dirs.home_dir().to_path_buf())
		.or_else(|| std::env::current_dir().ok())
		.unwrap_or_else(|| std::path::PathBuf::from("/"))
}

/// Lists a directory for the plugin browser: `(name, full_path, is_dir)`, directories first then
/// files, each alphabetical, hidden entries last.
fn list_plugin_dir(dir: &std::path::Path) -> std::io::Result<Vec<(String, std::path::PathBuf, bool)>> {
	let mut entries: Vec<(String, std::path::PathBuf, bool)> = Vec::new();
	for entry in std::fs::read_dir(dir)? {
		let entry = entry?;
		let path = entry.path();
		let name = entry.file_name().to_string_lossy().into_owned();
		let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
		entries.push((name, path, is_dir));
	}
	entries.sort_by(|a, b| {
		let hidden_a = a.0.starts_with('.');
		let hidden_b = b.0.starts_with('.');
		hidden_a.cmp(&hidden_b)
			.then_with(|| b.2.cmp(&a.2))
			.then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
	});
	Ok(entries)
}

fn project_directory() -> Result<std::path::PathBuf, String> {
	let directories = directories::ProjectDirs::from("com", "RustSuite", "RustSuite")
		.ok_or_else(|| "Could not locate the application data directory.".to_owned())?;
	let directory = directories.data_local_dir().join("projects");
	std::fs::create_dir_all(&directory).map_err(|error| format!("Could not create project directory: {error}"))?;
	Ok(directory)
}

fn normalize_project_name(name: &str) -> Result<String, String> {
	let name = name.trim();
	if name.is_empty() { return Err("Enter a project name.".to_owned()); }
	if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
		return Err("Enter a file name only, without folders.".to_owned());
	}
	let lower = name.to_ascii_lowercase();
	let stem = if lower.ends_with(".rsproject") {
		&name[..name.len() - PROJECT_EXTENSION.len() - 1]
	} else if name.rsplit_once('.').is_some() {
		return Err(format!("Project files must use the .{PROJECT_EXTENSION} extension."));
	} else {
		name
	};
	if stem.trim().is_empty() { return Err("Enter a project name.".to_owned()); }
	Ok(format!("{stem}.{PROJECT_EXTENSION}"))
}

fn project_file_path(name: &str) -> Result<std::path::PathBuf, String> {
	let filename = normalize_project_name(name)?;
	Ok(project_directory()?.join(filename))
}

fn list_project_names() -> Result<Vec<String>, String> {
	let directory = project_directory()?;
	let mut names = std::fs::read_dir(directory)
		.map_err(|error| format!("Could not list projects: {error}"))?
		.filter_map(Result::ok)
		.filter_map(|entry| {
			let path = entry.path();
			(path.is_file() && path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case(PROJECT_EXTENSION)))
				.then(|| path.file_stem().map(|stem| stem.to_string_lossy().into_owned()))
				.flatten()
		})
		.collect::<Vec<_>>();
	names.sort_unstable_by_key(|name| name.to_ascii_lowercase());
	Ok(names)
}

/// System-keychain service name under which remembered project passphrases are stored (account =
/// project name). The passphrase itself never touches the project file.
const KEYCHAIN_SERVICE: &str = "rustsuite-proxy";

fn keychain_get(name: &str) -> Option<String> {
	keyring::Entry::new(KEYCHAIN_SERVICE, name).ok()?.get_password().ok()
}

fn keychain_set(name: &str, passphrase: &str) -> Result<(), String> {
	keyring::Entry::new(KEYCHAIN_SERVICE, name)
		.and_then(|entry| entry.set_password(passphrase))
		.map_err(|error| format!("Could not save to the system keychain: {error}"))
}

fn keychain_delete(name: &str) {
	if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, name) {
		let _ = entry.delete_credential();
	}
}

/// True if the project file on disk is one of our encrypted containers (checks the magic bytes).
fn project_is_encrypted(path: &str) -> bool {
	use std::io::Read as _;
	std::fs::File::open(path)
		.and_then(|mut file| { let mut magic = [0u8; 8]; let read = file.read(&mut magic)?; Ok(magic[..read].to_vec()) })
		.map(|magic| project_crypto::is_encrypted(&magic))
		.unwrap_or(false)
}

/// Reads a project. For an encrypted file `passphrase` must be `Some`; otherwise it is ignored.
fn read_project(path: &str, passphrase: Option<&str>) -> Result<ProjectFile, String> {
	let raw = std::fs::read(path).map_err(|error| format!("Could not read project: {error}"))?;
	let json = if project_crypto::is_encrypted(&raw) {
		let passphrase = passphrase.ok_or("This project is encrypted; a passphrase is required.")?;
		project_crypto::decrypt(&raw, passphrase)?
	} else {
		raw
	};
	let project: ProjectFile = serde_json::from_slice(&json).map_err(|error| format!("Invalid project file: {error}"))?;
	if project.version != 1 { return Err(format!("Unsupported project version: {}", project.version)); }
	if project.server.trim().is_empty() || project.port == 0 { return Err("Project has an invalid server or port.".to_owned()); }
	Ok(project)
}

/// Writes a project. With `passphrase = Some`, the file is Argon2id + XChaCha20-Poly1305 encrypted;
/// with `None` it is plain JSON (legacy, unencrypted).
fn write_project(path: &str, project: &ProjectFile, create_new: bool, passphrase: Option<&str>) -> Result<(), String> {
	let json = serde_json::to_vec_pretty(project).map_err(|error| format!("Could not serialize project: {error}"))?;
	let content = match passphrase {
		Some(passphrase) => project_crypto::encrypt(&json, passphrase)?,
		None => json,
	};
	if let Some(parent) = std::path::Path::new(path).parent().filter(|parent| !parent.as_os_str().is_empty()) {
		std::fs::create_dir_all(parent).map_err(|error| format!("Could not create project directory: {error}"))?;
	}
	if create_new {
		use std::io::Write as _;
		let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)
			.map_err(|error| format!("Could not create project file: {error}"))?;
		file.write_all(&content).map_err(|error| format!("Could not write project file: {error}"))?;
	} else {
		std::fs::write(path, content).map_err(|error| format!("Could not save project: {error}"))?;
	}
	Ok(())
}

/// Directory holding configuration-only bundles (`*.rsconfig`), created on first use.
fn config_directory() -> Result<std::path::PathBuf, String> {
	let directories = directories::ProjectDirs::from("com", "RustSuite", "RustSuite")
		.ok_or_else(|| "Could not locate the application data directory.".to_owned())?;
	let directory = directories.data_local_dir().join("configs");
	std::fs::create_dir_all(&directory).map_err(|error| format!("Could not create config directory: {error}"))?;
	Ok(directory)
}

fn normalize_config_name(name: &str) -> Result<String, String> {
	let name = name.trim();
	if name.is_empty() { return Err("Enter a configuration name.".to_owned()); }
	if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
		return Err("Enter a file name only, without folders.".to_owned());
	}
	let lower = name.to_ascii_lowercase();
	let stem = if lower.ends_with(&format!(".{CONFIG_EXTENSION}")) {
		&name[..name.len() - CONFIG_EXTENSION.len() - 1]
	} else if name.rsplit_once('.').is_some() {
		return Err(format!("Configuration files must use the .{CONFIG_EXTENSION} extension."));
	} else {
		name
	};
	if stem.trim().is_empty() { return Err("Enter a configuration name.".to_owned()); }
	Ok(format!("{stem}.{CONFIG_EXTENSION}"))
}

fn config_file_path(name: &str) -> Result<std::path::PathBuf, String> {
	Ok(config_directory()?.join(normalize_config_name(name)?))
}

fn list_config_names() -> Result<Vec<String>, String> {
	let directory = config_directory()?;
	let mut names = std::fs::read_dir(directory)
		.map_err(|error| format!("Could not list configurations: {error}"))?
		.filter_map(Result::ok)
		.filter_map(|entry| {
			let path = entry.path();
			(path.is_file() && path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case(CONFIG_EXTENSION)))
				.then(|| path.file_stem().map(|stem| stem.to_string_lossy().into_owned()))
				.flatten()
		})
		.collect::<Vec<_>>();
	names.sort_unstable_by_key(|name| name.to_ascii_lowercase());
	Ok(names)
}

fn read_config(path: &str) -> Result<ConfigBundle, String> {
	let raw = std::fs::read(path).map_err(|error| format!("Could not read configuration: {error}"))?;
	let bundle: ConfigBundle = serde_json::from_slice(&raw).map_err(|error| format!("Invalid configuration file: {error}"))?;
	if bundle.version != 1 { return Err(format!("Unsupported configuration version: {}", bundle.version)); }
	Ok(bundle)
}

fn write_config(path: &std::path::Path, bundle: &ConfigBundle) -> Result<(), String> {
	let json = serde_json::to_vec_pretty(bundle).map_err(|error| format!("Could not serialize configuration: {error}"))?;
	std::fs::write(path, json).map_err(|error| format!("Could not save configuration: {error}"))
}

/// Locates a Chromium-family browser to launch for the proxied-browser feature. Honours a
/// user-configured path first, then OS-specific install locations, then the system PATH.
fn find_browser_binary(custom: &str) -> Option<std::path::PathBuf> {
	let custom = custom.trim();
	if !custom.is_empty() {
		let path = std::path::PathBuf::from(custom);
		return path.exists().then_some(path);
	}
	let absolute: &[&str] = if cfg!(target_os = "macos") {
		&[
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		]
	} else if cfg!(target_os = "windows") {
		&[
			r"C:\Program Files\Google\Chrome\Application\chrome.exe",
			r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
			r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
			r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
			r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
		]
	} else {
		&[]
	};
	for path in absolute {
		let path = std::path::PathBuf::from(path);
		if path.is_file() { return Some(path); }
	}
	let names: &[&str] = if cfg!(target_os = "windows") {
		&["chrome.exe", "msedge.exe", "brave.exe", "chromium.exe"]
	} else {
		&["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge", "chrome"]
	};
	let path_var = std::env::var_os("PATH")?;
	for dir in std::env::split_paths(&path_var) {
		for name in names {
			let candidate = dir.join(name);
			if candidate.is_file() { return Some(candidate); }
		}
	}
	None
}

fn hooker_interaction_key(interaction: &HookerInteraction) -> String {
	format!("{}-{}-{}", interaction.time, interaction.protocol, interaction.source)
}


async fn https_post_json(url: &str, body: &str, user_agent: &str) -> Result<(u16, Vec<u8>), String> {
	let url_parsed = url.strip_prefix("https://").ok_or("Expected https URL")?;
	let (host_port, path) = url_parsed.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((url_parsed, "/".to_owned()));
	let (host, port) = if let Some((h, p)) = host_port.split_once(':') {
		(h.to_owned(), p.parse::<u16>().unwrap_or(443))
	} else {
		(host_port.to_owned(), 443u16)
	};
	let addr = format!("{host}:{port}");
	let stream = tokio::net::TcpStream::connect(&addr).await.map_err(|e| format!("Connect to {addr}: {e}"))?;
	let connector = build_tls_connector();
	let server_name = rustls::pki_types::ServerName::try_from(host.as_str()).map_err(|e| format!("Bad server name: {e}"))?.to_owned();
	let mut tls = connector.connect(server_name, stream).await.map_err(|e| format!("TLS handshake: {e}"))?;
	let request = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	tls.write_all(request.as_bytes()).await.map_err(|e| format!("Write: {e}"))?;
	let mut resp = Vec::new();
	tls.read_to_end(&mut resp).await.map_err(|e| format!("Read: {e}"))?;
	let head_end = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or("No HTTP header separator")?;
	let head_bytes = &resp[..head_end];
	let raw_body = &resp[head_end + 4..];
	let head = String::from_utf8_lossy(head_bytes);
	let status: u16 = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
	let decoded_body = display_http_body(head_bytes, raw_body);
	Ok((status, decoded_body))
}

async fn https_get(url: &str, user_agent: &str, extra_headers: &[(&str, &str)]) -> Result<(u16, Vec<u8>), String> {
	let url_parsed = url.strip_prefix("https://").ok_or("Expected https URL")?;
	let (host_port, path) = url_parsed.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((url_parsed, "/".to_owned()));
	let (host, port) = if let Some((h, p)) = host_port.split_once(':') {
		(h.to_owned(), p.parse::<u16>().unwrap_or(443))
	} else {
		(host_port.to_owned(), 443u16)
	};
	let addr = format!("{host}:{port}");
	let stream = tokio::net::TcpStream::connect(&addr).await.map_err(|e| format!("Connect {addr}: {e}"))?;
	let connector = build_tls_connector();
	let server_name = rustls::pki_types::ServerName::try_from(host.as_str()).map_err(|e| format!("Bad server name: {e}"))?.to_owned();
	let mut tls = connector.connect(server_name, stream).await.map_err(|e| format!("TLS: {e}"))?;
	let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nAccept: application/json\r\n");
	for (name, value) in extra_headers {
		if !value.is_empty() { request.push_str(&format!("{name}: {value}\r\n")); }
	}
	request.push_str("Connection: close\r\n\r\n");
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	tls.write_all(request.as_bytes()).await.map_err(|e| format!("Write: {e}"))?;
	let mut resp = Vec::new();
	tls.read_to_end(&mut resp).await.map_err(|e| format!("Read: {e}"))?;
	let head_end = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or("No header separator")?;
	let head_bytes = &resp[..head_end];
	let raw_body = &resp[head_end + 4..];
	let head = String::from_utf8_lossy(head_bytes);
	let status: u16 = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
	let decoded_body = display_http_body(head_bytes, raw_body);
	Ok((status, decoded_body))
}

async fn webhooksite_register(config: &LookupConfig) -> Result<HookerSessionState, String> {
	let base = config.webhook_base.trim_end_matches('/');
	let (status, body) = https_post_json(&format!("{base}/token"), "{}", &config.user_agent).await?;
	if status < 200 || status >= 300 {
		return Err(format!("webhook.site token creation failed ({status})"));
	}
	let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("JSON: {e}"))?;
	let uuid = v.get("uuid").and_then(|u| u.as_str()).ok_or("Missing uuid in response")?.to_owned();
	Ok(HookerSessionState::WebhookSite(WebhookSiteState { uuid }))
}

async fn webhooksite_poll(state: &WebhookSiteState, config: &LookupConfig) -> Result<Vec<HookerInteraction>, String> {
	let base = config.webhook_base.trim_end_matches('/');
	let url = format!("{base}/token/{}/requests?sorting=newest", state.uuid);
	let (status, body) = https_get(&url, &config.user_agent, &[]).await?;
	if status < 200 || status >= 300 {
		return Err(format!("webhook.site poll failed ({status})"));
	}
	let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("JSON: {e}"))?;
	let entries = v.get("data").and_then(|d| d.as_array()).ok_or("Missing data array")?;
	let mut interactions = Vec::new();
	for entry in entries {
		interactions.push(hooker_interaction_from_webhooksite(entry));
	}
	Ok(interactions)
}

fn hooker_interaction_to_repeater(interaction: &HookerInteraction) -> (String, String, String) {
	let mut lines = interaction.request.lines();
	let first_line = lines.next().unwrap_or("GET /");
	let first_http = if first_line.split_whitespace().count() >= 3 {
		first_line.to_owned()
	} else {
		format!("{first_line} HTTP/1.1")
	};
	let mut host = String::new();
	let mut header_lines: Vec<String> = Vec::new();
	let mut in_body = false;
	let mut body = String::new();
	for line in lines {
		if !in_body && line.is_empty() { in_body = true; continue; }
		if in_body {
			body.push_str(line);
			body.push('\n');
		} else {
			if line.to_ascii_lowercase().starts_with("host:") {
				host = line.splitn(2, ':').nth(1).unwrap_or("").trim().to_owned();
			}
			header_lines.push(line.to_owned());
		}
	}
	let mut request = format!("{first_http}\r\n");
	for h in &header_lines { request.push_str(h); request.push_str("\r\n"); }
	request.push_str("\r\n");
	if !body.is_empty() { request.push_str(body.trim_end_matches('\n')); }
	let title = if !host.is_empty() { host.clone() } else { interaction.source.clone() };
	let scheme = if host.ends_with(":443") || host.contains(":443/") { "https".to_owned() } else { "http".to_owned() };
	(scheme, title, request)
}

fn hooker_interaction_from_webhooksite(v: &serde_json::Value) -> HookerInteraction {
	let source = v.get("ip").and_then(|i| i.as_str()).unwrap_or("").to_owned();
	let protocol = v.get("type").and_then(|t| t.as_str()).unwrap_or("http").to_owned();
	let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("").to_owned();
	let url = v.get("url").and_then(|u| u.as_str()).unwrap_or("").to_owned();
	let content = v.get("content").and_then(|c| c.as_str()).unwrap_or("").to_owned();
	let ts_str = v.get("created_at").and_then(|t| t.as_str()).unwrap_or("").to_owned();
	let time = chrono::NaiveDateTime::parse_from_str(&ts_str, "%Y-%m-%d %H:%M:%S")
		.map(|dt| dt.and_utc().timestamp_millis())
		.unwrap_or_else(|_| chrono::Local::now().timestamp_millis());
	let summary = format!("{method} {url} from {source}");
	let headers_obj = v.get("headers").and_then(|h| h.as_object());
	let mut request_lines = format!("{method} {url}\n");
	if let Some(headers) = headers_obj {
		for (k, vals) in headers {
			if let Some(arr) = vals.as_array() {
				for val in arr {
					if let Some(s) = val.as_str() {
						request_lines.push_str(&format!("{k}: {s}\n"));
					}
				}
			}
		}
	}
	if !content.is_empty() {
		request_lines.push('\n');
		request_lines.push_str(&content);
	}
	HookerInteraction { time, protocol, source, summary, request: request_lines, response: String::new() }
}

async fn hooker_poll_async(state: &HookerSessionState, config: &LookupConfig) -> Result<Vec<HookerInteraction>, String> {
	match state {
		HookerSessionState::WebhookSite(s) => webhooksite_poll(s, config).await,
	}
}

async fn crtsh_lookup(domain: &str, config: &LookupConfig) -> Result<Vec<String>, String> {
	let base = config.crtsh_url.trim_end_matches('/');
	let url = format!("{base}/?q=%25.{domain}&output=json");
	let (status, body) = https_get(&url, &config.user_agent, &[]).await?;
	if status < 200 || status >= 300 {
		return Err(format!("crt.sh returned {status}"));
	}
	if body.is_empty() { return Ok(vec![]); }
	let entries: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("crt.sh JSON parse: {e}"))?;
	let arr = entries.as_array().ok_or("Expected JSON array from crt.sh")?;
	let mut found: std::collections::HashSet<String> = std::collections::HashSet::new();
	for entry in arr {
		let name_value = entry.get("name_value").and_then(|v| v.as_str()).unwrap_or("");
		for name in name_value.split('\n') {
			let name = name.trim().to_ascii_lowercase();
			let name = name.strip_prefix("*.").unwrap_or(&name).to_owned();
			if name.is_empty() { continue; }
			let is_subdomain = name.ends_with(&format!(".{domain}")) || name == domain;
			if is_subdomain { found.insert(name); }
		}
	}
	let mut result: Vec<String> = found.into_iter().collect();
	result.sort();
	Ok(result)
}

async fn cwe_lookup(cwe_id: &str, config: &LookupConfig) -> Result<String, String> {
	let digits = cwe_id.trim().trim_start_matches("CWE-").trim_start_matches("cwe-");
	if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
		return Err("CWE id must be numeric".to_owned());
	}
	let base = config.cwe_url.trim_end_matches('/');
	let url = format!("{base}/data/definitions/{digits}.html");
	let (status, body) = https_get(&url, &config.user_agent, &[]).await?;
	if status < 200 || status >= 300 {
		return Err(format!("MITRE returned {status} for CWE-{digits}"));
	}
	let html = String::from_utf8_lossy(&body);
	let title = html.split("<title>").nth(1).and_then(|rest| rest.split("</title>").next())
		.ok_or("Could not find a <title> in the MITRE page")?;
	let title = title.trim();
	let name = title.strip_prefix(&format!("CWE-{digits}:")).unwrap_or(title).trim();
	let name = match name.rfind('(') {
		Some(position) if name[position..].ends_with(')') && name[position + 1..].chars().next().is_some_and(|c| c.is_ascii_digit()) => name[..position].trim(),
		_ => name,
	};
	if name.is_empty() || name.eq_ignore_ascii_case("CWE") {
		return Err(format!("CWE-{digits} not found"));
	}
	Ok(name.to_owned())
}

/// Looks up known CVEs for a technology/version query against the NVD 2.0 API (NIST's National
/// Vulnerability Database — the authoritative CVE feed that MITRE records flow into). Matches the
/// query words against CVE descriptions and returns the most relevant records, newest first.
async fn cve_lookup(query: &str, config: &LookupConfig) -> Result<Vec<CveEntry>, String> {
	let trimmed = query.trim();
	if trimmed.is_empty() { return Err("Empty query".to_owned()); }
	let base = config.nvd_api.trim_end_matches('/');
	let separator = if base.contains('?') { '&' } else { '?' };
	let url = format!("{base}{separator}keywordSearch={}&resultsPerPage=30", url_query_encode(trimmed));
	let (status, body) = https_get(&url, &config.user_agent, &[("apiKey", config.nvd_api_key.as_str())]).await?;
	if status == 403 || status == 429 {
		return Err(format!("NVD rate-limited this lookup ({status}); wait ~30s and retry, or use the reference links below."));
	}
	if status < 200 || status >= 300 {
		return Err(format!("NVD returned {status}"));
	}
	let json: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("NVD JSON parse: {e}"))?;
	let vulns = json.get("vulnerabilities").and_then(|v| v.as_array()).cloned().unwrap_or_default();
	let mut out: Vec<CveEntry> = Vec::new();
	for entry in &vulns {
		let Some(cve) = entry.get("cve") else { continue; };
		let id = cve.get("id").and_then(|v| v.as_str()).unwrap_or("").to_owned();
		if id.is_empty() { continue; }
		let summary = cve.get("descriptions").and_then(|d| d.as_array()).and_then(|arr| {
			arr.iter().find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
				.or_else(|| arr.first())
				.and_then(|d| d.get("value").and_then(|v| v.as_str()))
		}).unwrap_or("").to_owned();
		let published = cve.get("published").and_then(|v| v.as_str()).map(|s| s.split('T').next().unwrap_or(s).to_owned()).unwrap_or_default();
		// Prefer CVSS v3.1, then v3.0, then v2 for the score/severity.
		let metrics = cve.get("metrics");
		let (score, severity) = metrics.map(|m| {
			for key in ["cvssMetricV31", "cvssMetricV30"] {
				if let Some(first) = m.get(key).and_then(|a| a.as_array()).and_then(|a| a.first()) {
					let data = first.get("cvssData");
					let score = data.and_then(|d| d.get("baseScore")).and_then(|s| s.as_f64()).map(|s| s as f32);
					let sev = data.and_then(|d| d.get("baseSeverity")).and_then(|s| s.as_str()).unwrap_or("").to_owned();
					if score.is_some() { return (score, sev); }
				}
			}
			if let Some(first) = m.get("cvssMetricV2").and_then(|a| a.as_array()).and_then(|a| a.first()) {
				let score = first.get("cvssData").and_then(|d| d.get("baseScore")).and_then(|s| s.as_f64()).map(|s| s as f32);
				let sev = first.get("baseSeverity").and_then(|s| s.as_str()).unwrap_or("").to_owned();
				return (score, sev);
			}
			(None, String::new())
		}).unwrap_or((None, String::new()));
		out.push(CveEntry {
			url: format!("https://nvd.nist.gov/vuln/detail/{id}"),
			id,
			summary,
			score,
			severity,
			published,
		});
	}
	// Highest CVSS score first, then newest.
	out.sort_by(|a, b| {
		b.score.unwrap_or(-1.0).partial_cmp(&a.score.unwrap_or(-1.0)).unwrap_or(std::cmp::Ordering::Equal)
			.then_with(|| b.published.cmp(&a.published))
	});
	Ok(out)
}

fn mr_post_process(pp: MrPostProcess, value: String) -> String {
	match pp {
		MrPostProcess::None => value,
		MrPostProcess::Base64Encode => {
			use base64::Engine as _;
			base64::engine::general_purpose::STANDARD.encode(value.as_bytes())
		}
		MrPostProcess::UrlEncode => {
			value.bytes().flat_map(|b| {
				if b.is_ascii_alphanumeric() || matches!(b, b'-'|b'_'|b'.'|b'~') {
					format!("{}", b as char).into_bytes()
				} else {
					format!("%{b:02X}").into_bytes()
				}
			}).collect::<Vec<u8>>().into_iter().map(|b| b as char).collect()
		}
		MrPostProcess::HexEncode => value.bytes().map(|b| format!("{b:02x}")).collect(),
		MrPostProcess::Sha256Hex => {
			use sha2::Digest as _;
			sha2::Sha256::digest(value.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
		}
	}
}

fn mr_check_condition(rule: &MatchReplaceRule, full_text: &str, is_response: bool) -> bool {
	match rule.condition {
		MrCondition::Always => true,
		MrCondition::Contains => full_text.contains(&rule.condition_str),
		MrCondition::NotContains => !full_text.contains(&rule.condition_str),
		MrCondition::MatchesRegex => {
			regex::Regex::new(&rule.condition_str).map(|re| re.is_match(full_text)).unwrap_or(false)
		}
		MrCondition::StatusCode => {
			if !is_response { return false; }
			let expected: u16 = rule.condition_str.parse().unwrap_or(0);
			let actual: u16 = full_text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
			actual == expected
		}
	}
}

/// Produce the replacement string for one occurrence of the match.
/// `matched` is the captured/found text (used for Prefix/Suffix/Wrap).
fn mr_eval_component(comp: &MrComponent, matched: &str) -> String {
	use std::sync::atomic::Ordering;
	use rand::Rng as _;
	match comp.kind {
		MrComponentKind::Literal => comp.text.clone(),
		MrComponentKind::MatchText => matched.to_owned(),
		MrComponentKind::Counter => comp.counter.0.fetch_add(1, Ordering::Relaxed).to_string(),
		MrComponentKind::RandInt => {
			let min = comp.text.parse::<i64>().unwrap_or(0);
			let max = comp.text2.parse::<i64>().unwrap_or(100);
			if min >= max { min.to_string() } else { rand::thread_rng().gen_range(min..=max).to_string() }
		}
		MrComponentKind::Uuid => {
			let b: [u8; 16] = rand::thread_rng().r#gen();
			format!("{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
				u32::from_be_bytes(b[0..4].try_into().unwrap()),
				u16::from_be_bytes(b[4..6].try_into().unwrap()),
				u16::from_be_bytes(b[6..8].try_into().unwrap()) & 0x0fff,
				(u16::from_be_bytes(b[8..10].try_into().unwrap()) & 0x3fff) | 0x8000,
				b[10..16].iter().fold(0u64, |acc, &x| (acc << 8) | x as u64))
		}
		MrComponentKind::Timestamp => chrono::Local::now().timestamp_millis().to_string(),
		MrComponentKind::RandStr => {
			let len = comp.text.parse::<usize>().unwrap_or(8).min(256);
			let mut rng = rand::thread_rng();
			(0..len).map(|_| {
				let n: u8 = rng.gen_range(0..62);
				match n { 0..=25 => (b'a'+n) as char, 26..=51 => (b'A'+n-26) as char, _ => (b'0'+n-52) as char }
			}).collect()
		}
		MrComponentKind::ListItem => {
			let vals: Vec<&str> = comp.text2.lines().filter(|l| !l.is_empty()).collect();
			if vals.is_empty() { return String::new(); }
			let idx = comp.counter.0.fetch_add(1, Ordering::Relaxed) as usize;
			vals[idx % vals.len()].to_owned()
		}
	}
}

fn mr_generate(rule: &MatchReplaceRule, matched: &str) -> String {
	if rule.components.is_empty() { return matched.to_owned(); }
	let built: String = rule.components.iter().map(|c| mr_eval_component(c, matched)).collect();
	mr_post_process(rule.post_process, built)
}

fn mr_replace(rule: &MatchReplaceRule, text: &str) -> String {
	if rule.match_str.is_empty() { return text.to_owned(); }
	if rule.is_regex {
		match regex::Regex::new(&rule.match_str) {
			Ok(re) => {
				let mut result = String::with_capacity(text.len());
				let mut last = 0;
				for m in re.find_iter(text) {
					result.push_str(&text[last..m.start()]);
					result.push_str(&mr_generate(rule, m.as_str()));
					last = m.end();
				}
				result.push_str(&text[last..]);
				result
			}
			Err(_) => text.to_owned(),
		}
	} else {
		let mut result = String::with_capacity(text.len());
		let mut remaining = text;
		while let Some(pos) = remaining.find(&rule.match_str) {
			result.push_str(&remaining[..pos]);
			result.push_str(&mr_generate(rule, &rule.match_str));
			remaining = &remaining[pos + rule.match_str.len()..];
		}
		result.push_str(remaining);
		result
	}
}

fn mr_apply_request(
	rules: &[MatchReplaceRule],
	mut method: String,
	mut path: String,
	mut version: String,
	mut headers: Vec<String>,
	mut body: Vec<u8>,
) -> (String, String, String, Vec<String>, Vec<u8>) {
	for rule in rules {
		if !rule.enabled { continue; }
		if rule.target == MrTarget::Response { continue; }
		if rule.condition != MrCondition::Always {
			let mut full = format!("{method} {path} {version}\r\n");
			for h in &headers { full.push_str(h); full.push_str("\r\n"); }
			full.push_str("\r\n");
			full.push_str(&String::from_utf8_lossy(&body));
			if !mr_check_condition(rule, &full, false) { continue; }
		}
		match rule.part {
			MrPart::FirstLine => {
				let first = format!("{method} {path} {version}");
				let replaced = mr_replace(rule, &first);
				let mut parts = replaced.splitn(3, ' ');
				method = parts.next().unwrap_or("GET").to_owned();
				path = parts.next().unwrap_or("/").to_owned();
				version = parts.next().unwrap_or("HTTP/1.1").to_owned();
			}
			MrPart::Headers => {
				let joined = headers.join("\r\n");
				headers = mr_replace(rule, &joined).split("\r\n").map(str::to_owned).filter(|l| !l.is_empty()).collect();
			}
			MrPart::Body => {
				body = mr_replace(rule, &String::from_utf8_lossy(&body)).into_bytes();
			}
			MrPart::All => {
				let mut full = format!("{method} {path} {version}\r\n");
				for h in &headers { full.push_str(h); full.push_str("\r\n"); }
				full.push_str("\r\n");
				full.push_str(&String::from_utf8_lossy(&body));
				full = mr_replace(rule, &full);
				if let Some((head, rest)) = full.split_once("\r\n\r\n") {
					let mut lines = head.lines();
					let first = lines.next().unwrap_or("GET / HTTP/1.1").trim_end_matches('\r');
					let mut parts = first.splitn(3, ' ');
					method = parts.next().unwrap_or("GET").to_owned();
					path = parts.next().unwrap_or("/").to_owned();
					version = parts.next().unwrap_or("HTTP/1.1").to_owned();
					headers = lines.map(|l| l.trim_end_matches('\r').to_owned()).filter(|l| !l.is_empty()).collect();
					body = rest.as_bytes().to_vec();
				}
			}
		}
	}
	(method, path, version, headers, body)
}

fn mr_apply_response(rules: &[MatchReplaceRule], mut response: Vec<u8>) -> Vec<u8> {
	if !rules.iter().any(|r| r.enabled && r.target != MrTarget::Request) { return response; }
	for rule in rules {
		if !rule.enabled { continue; }
		if rule.target == MrTarget::Request { continue; }
		if rule.condition != MrCondition::Always {
			if let Ok(s) = String::from_utf8(response.clone()) {
				if !mr_check_condition(rule, &s, true) { continue; }
			}
		}
		let sep_pos = response.windows(4).position(|w| w == b"\r\n\r\n");
		match rule.part {
			MrPart::All => {
				if let Ok(s) = String::from_utf8(response.clone()) {
					response = mr_replace(rule, &s).into_bytes();
				}
			}
			MrPart::FirstLine => {
				if let Ok(s) = String::from_utf8(response.clone()) {
					if let Some((first, rest)) = s.split_once("\r\n") {
						response = format!("{}\r\n{rest}", mr_replace(rule, first.trim_end_matches('\r'))).into_bytes();
					}
				}
			}
			MrPart::Headers => {
				if let (Ok(s), Some(_sep)) = (String::from_utf8(response.clone()), sep_pos) {
					if let Some((head, body)) = s.split_once("\r\n\r\n") {
						if let Some((status_line, rest_head)) = head.split_once("\r\n") {
							response = format!("{status_line}\r\n{}\r\n\r\n{body}", mr_replace(rule, rest_head)).into_bytes();
						}
					}
				}
			}
			MrPart::Body => {
				if let Some(sep) = sep_pos {
					let head = response[..sep + 4].to_vec();
					if let Ok(body_str) = String::from_utf8(response[sep + 4..].to_vec()) {
						response = [head, mr_replace(rule, &body_str).into_bytes()].concat();
					}
				}
			}
		}
	}
	response
}

fn ws_encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
	let mut frame = Vec::with_capacity(10 + payload.len());
	frame.push(0x80 | (opcode & 0x0f));
	let len = payload.len();
	let mask: [u8; 4] = rand::random();
	if len < 126 {
		frame.push(0x80 | len as u8);
	} else if len < 65536 {
		frame.push(0x80 | 126u8);
		frame.extend_from_slice(&(len as u16).to_be_bytes());
	} else {
		frame.push(0x80 | 127u8);
		frame.extend_from_slice(&(len as u64).to_be_bytes());
	}
	frame.extend_from_slice(&mask);
	for (i, b) in payload.iter().enumerate() {
		frame.push(b ^ mask[i % 4]);
	}
	frame
}

async fn ws_repeater_run(command: WsRepeaterCommand, results: mpsc::Sender<WsRepeaterEvent>) {
	let send = |event: WsRepeaterEvent| { let _ = results.send(event); };
	let tab_id = command.tab_id;

	let url = command.url.trim().to_owned();
	let (is_tls, host_port, path) = if let Some(rest) = url.strip_prefix("wss://") {
		let (hp, p) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".to_owned()));
		(true, hp.to_owned(), p)
	} else if let Some(rest) = url.strip_prefix("ws://") {
		let (hp, p) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".to_owned()));
		(false, hp.to_owned(), p)
	} else {
		send(WsRepeaterEvent::Done { tab_id, error: Some("URL must start with ws:// or wss://".to_owned()) });
		return;
	};

	let (host, port) = if let Some((h, p)) = host_port.split_once(':') {
		(h.to_owned(), p.parse::<u16>().unwrap_or(if is_tls { 443 } else { 80 }))
	} else {
		(host_port.clone(), if is_tls { 443 } else { 80 })
	};

	let nonce_bytes: [u8; 16] = rand::random();
	let nonce = base64_encode(&nonce_bytes, false);

	let mut upgrade = format!(
		"GET {path} HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {nonce}\r\nSec-WebSocket-Version: 13\r\n"
	);
	for line in command.extra_headers.lines() {
		let line = line.trim();
		if !line.is_empty() { upgrade.push_str(line); upgrade.push_str("\r\n"); }
	}
	upgrade.push_str("\r\n");

	macro_rules! try_io {
		($expr:expr, $msg:literal) => {
			match $expr {
				Ok(v) => v,
				Err(e) => {
					send(WsRepeaterEvent::Done { tab_id, error: Some(format!("{}: {e}", $msg)) });
					return;
				}
			}
		};
	}

	let tcp = try_io!(TcpStream::connect((host.as_str(), port)).await, "TCP connect");

	enum AnyStream {
		Plain(TcpStream),
		Tls(tokio_rustls::client::TlsStream<TcpStream>),
	}
	impl AnyStream {
		async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
			match self {
				Self::Plain(s) => { use tokio::io::AsyncWriteExt; s.write_all(buf).await }
				Self::Tls(s) => { use tokio::io::AsyncWriteExt; s.write_all(buf).await }
			}
		}
		async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
			match self {
				Self::Plain(s) => { use tokio::io::AsyncReadExt; s.read_exact(buf).await.map(|_| ()) }
				Self::Tls(s) => { use tokio::io::AsyncReadExt; s.read_exact(buf).await.map(|_| ()) }
			}
		}
		async fn read_u8(&mut self) -> std::io::Result<u8> {
			let mut buf = [0u8; 1];
			self.read_exact(&mut buf).await?;
			Ok(buf[0])
		}
	}

	let mut stream = if is_tls {
		let server_name = try_io!(ServerName::try_from(host.clone()).map_err(std::io::Error::other), "TLS name");
		let connector = build_tls_connector();
		let tls = try_io!(connector.connect(server_name, tcp).await, "TLS connect");
		AnyStream::Tls(tls)
	} else {
		AnyStream::Plain(tcp)
	};

	try_io!(stream.write_all(upgrade.as_bytes()).await, "Send upgrade");

	let mut response_head = Vec::new();
	loop {
		let b = try_io!(stream.read_u8().await, "Read upgrade response");
		response_head.push(b);
		if response_head.ends_with(b"\r\n\r\n") { break; }
		if response_head.len() > 8192 {
			send(WsRepeaterEvent::Done { tab_id, error: Some("Upgrade response too large".to_owned()) });
			return;
		}
	}
	let head_str = String::from_utf8_lossy(&response_head);
	let status_line = head_str.lines().next().unwrap_or_default();
	if !status_line.contains("101") {
		send(WsRepeaterEvent::Done { tab_id, error: Some(format!("Upgrade failed: {status_line}")) });
		return;
	}

	for frame in &command.frames {
		if frame.direction == WsDirection::ToServer {
			let opcode = if frame.binary { 2u8 } else { 1u8 };
			let encoded = ws_encode_frame(opcode, frame.text.as_bytes());
			try_io!(stream.write_all(&encoded).await, "Send frame");
			send(WsRepeaterEvent::Received {
				tab_id,
				direction: WsDirection::ToServer,
				opcode,
				text: frame.text.clone(),
				time: chrono::Local::now().timestamp_millis(),
			});
		}
		let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
		loop {
			if std::time::Instant::now() > deadline { break; }
			let first = {
				use tokio::io::AsyncReadExt;
				let mut b = [0u8; 1];
				match tokio::time::timeout(std::time::Duration::from_millis(500), async {
					match &mut stream {
						AnyStream::Plain(s) => s.read_exact(&mut b).await.map(|_| b[0]),
						AnyStream::Tls(s) => s.read_exact(&mut b).await.map(|_| b[0]),
					}
				}).await {
					Ok(Ok(v)) => v,
					_ => break,
				}
			};
			let opcode = first & 0x0f;
			let mut len_byte = [0u8; 1];
			try_io!(stream.read_exact(&mut len_byte).await, "Read frame len");
			let masked = len_byte[0] & 0x80 != 0;
			let mut length = u64::from(len_byte[0] & 0x7f);
			if length == 126 {
				let mut ext = [0u8; 2];
				try_io!(stream.read_exact(&mut ext).await, "Read frame len ext");
				length = u64::from(u16::from_be_bytes(ext));
			} else if length == 127 {
				let mut ext = [0u8; 8];
				try_io!(stream.read_exact(&mut ext).await, "Read frame len ext");
				length = u64::from_be_bytes(ext);
			}
			if length > 1024 * 1024 { break; }
			let mut mask = [0u8; 4];
			if masked { try_io!(stream.read_exact(&mut mask).await, "Read mask"); }
			let mut payload = vec![0u8; length as usize];
			try_io!(stream.read_exact(&mut payload).await, "Read payload");
			if masked { for (i, b) in payload.iter_mut().enumerate() { *b ^= mask[i % 4]; } }
			let text = String::from_utf8_lossy(&payload).into_owned();
			send(WsRepeaterEvent::Received {
				tab_id,
				direction: WsDirection::ToClient,
				opcode,
				text,
				time: chrono::Local::now().timestamp_millis(),
			});
			if opcode == 8 { break; }
		}
	}
	let close = ws_encode_frame(8, b"");
	let _ = stream.write_all(&close).await;
	send(WsRepeaterEvent::Done { tab_id, error: None });
}

#[cfg(test)]
mod tests {
	use eframe::egui;
	use super::{base32_decode, base32_encode, from_binary, from_decimal, hash_bytes, hmac_bytes, rc4_apply, recipe_inverse, rot13, rot47, run_recipe, to_hex, BlockAlgo, CipherMode, CodecOp, DataFormat, HashAlgo, all_decodings, all_encodings, base64_decode, base64_encode, hex_decode, html_entities_decode, percent_decode, percent_encode, smart_decode, unicode_unescape, upsert_saved_search, SavedSearch, syntax_job, syntax_spans, SyntaxMode, SyntaxPalette, SyntaxToken, cloud_storage_provider, scope_rule_host, AlertContext, AlertKind, AlertSettings, count_subdomain_hosts, group_subdomains, is_websocket_upgrade, parent_domain, relay_websocket_frames, websocket_payload_text, WsDirection, WsEvent, follow_redirect, redirect_chain, redirect_source, add_discovered_to_sites, canonical_url, extract_links, normalize_url_path, parse_absolute_url, site_node_representative, DiscoveredResource, analyze_traffic, random_color, rule_color, ColorRule, ColorRuleKind, ColorSettings, RuleSubject, ExtensionFilter, MimeCategory, StatusFilter, TrafficFilter, mind_map_layout, App, AppTab, ColumnSetting, HistoryColumn, HistoryRow, SearchFilter, TrafficMeta, default_history_columns, mime_label, normalize_history_columns, HashSet, HistoryLayout, ProjectTrafficEntry, RepeaterAttempt, RepeaterTab, TrafficEntry, TargetScope, build_tls_server_config, encode_edited_http_message, scope_rule_matches, default_project, format_server_port, normalize_project_name, read_project, write_project, project_is_encrypted, Cvss31Metrics, IssueSeverity, FuzzerTab, FuzzerAttack, FuzzerPayloadSet, fuzzer_positions};

	#[test]
	fn builds_leaf_certificate_from_local_ca() {
		assert!(build_tls_server_config("example.com").is_ok());
	}

	#[test]
	fn formats_ipv4_and_ipv6_listener_addresses() {
		assert_eq!(format_server_port("127.0.0.1", 8080), "127.0.0.1:8080");
		assert_eq!(format_server_port("::1", 8080), "[::1]:8080");
	}

	#[test]
	fn project_names_always_use_the_required_extension_and_reject_paths() {
		assert_eq!(normalize_project_name("  Demo  ").unwrap(), "Demo.rsproject");
		assert_eq!(normalize_project_name("Demo.rsproject").unwrap(), "Demo.rsproject");
		assert!(normalize_project_name("folder/Demo").is_err());
		assert!(normalize_project_name("Demo.json").is_err());
	}

	#[test]
	fn history_table_extracts_request_columns_and_response_status() {
		let traffic = vec![
			TrafficEntry {
				kind: "Request",
				summary: "GET /api/v1".to_owned(),
				detail: "GET /api/v1 HTTP/1.1\r\nHost: api.example.test:8080\r\nContent-Length: 4\r\n\r\ndata".to_owned(),
				scheme: Some("http"),
				meta: TrafficMeta { ip: Some("10.0.0.5".to_owned()), time: None, listener_port: Some(8080) },
				note: "check for IDOR".to_owned(),
			},
			TrafficEntry {
				kind: "Response",
				summary: "HTTP/1.1 201 Created /api/v1".to_owned(),
				detail: "HTTP/1.1 201 Created\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 6\r\n\r\nanswer".to_owned(),
				scheme: Some("http"),
				meta: TrafficMeta::default(),
				note: String::new(),
			},
		];
		assert_eq!(App::history_table_values(&traffic, 0), Some(HistoryRow {
			verb: "GET".to_owned(),
			domain: "api.example.test".to_owned(),
			status: "201".to_owned(),
			size: "6 B".to_owned(),
			endpoint: "/api/v1".to_owned(),
			params: true,
			mime_type: "JSON".to_owned(),
			tls: false,
			ip_address: "10.0.0.5".to_owned(),
			time: "—".to_owned(),
			listener_port: "8080".to_owned(),
			note: "check for IDOR".to_owned(),
		}));
	}

	#[test]
	fn analysis_pairs_responses_and_collects_parameters() {
		let entry = |kind, summary: &str, detail: &str| TrafficEntry { kind, summary: summary.to_owned(), detail: detail.to_owned(), scheme: Some("https"), meta: TrafficMeta::default(), note: String::new() };
		let traffic = vec![
			entry("Request", "GET /a?id=1", "GET /a?id=1 HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc; theme=dark\r\n\r\n"),
			entry("Request", "POST /a", "POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"user\":\"bob\",\"id\":2}"),
			entry("Response", "HTTP/1.1 404 Not Found /a?id=1", "HTTP/1.1 404 Not Found\r\n\r\n"),
			entry("Response", "HTTP/1.1 201 Created /a", "HTTP/1.1 201 Created\r\n\r\n"),
		];
		let analysis = analyze_traffic(&traffic, None);
		assert_eq!(analysis.statuses[..2], [Some(404), Some(201)]);
		assert_eq!(analysis.endpoints.len(), 1);
		let endpoint = &analysis.endpoints[0];
		assert_eq!((endpoint.site.as_str(), endpoint.path.as_str(), endpoint.hits, endpoint.latest), ("https://example.com", "/a", 2, Some(1)));
		assert_eq!(endpoint.methods.iter().collect::<Vec<_>>(), ["GET", "POST"]);
		assert_eq!(endpoint.statuses.iter().collect::<Vec<_>>(), [&201, &404]);
		let names: Vec<_> = analysis.parameters.iter().map(|parameter| (parameter.name.as_str(), parameter.location, parameter.hits)).collect();
		assert_eq!(names, [("id", "json", 1), ("id", "query", 1), ("session", "cookie", 1), ("theme", "cookie", 1), ("user", "json", 1)]);
	}

	#[test]
	fn mind_map_layout_centers_parents_and_respects_collapsed_nodes() {
		let request = |path: &str| TrafficEntry { kind: "Request", summary: format!("GET {path}"), detail: format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n"), scheme: Some("https"), meta: TrafficMeta::default(), note: String::new() };
		let sites = App::build_site_map(&[request("/api/a"), request("/api/b")], None);
		let nodes = mind_map_layout(&sites, &HashSet::new());
		let labels: Vec<_> = nodes.iter().map(|node| (node.label.as_str(), node.depth, node.row)).collect();
		assert_eq!(labels, [("https://example.com", 0, 0.5), ("api", 1, 0.5), ("a", 2, 0.0), ("b", 2, 1.0)]);
		let collapsed = HashSet::from(["https://example.com/api".to_owned()]);
		let nodes = mind_map_layout(&sites, &collapsed);
		assert_eq!(nodes.len(), 2);
		assert_eq!(nodes[1].hidden_children, 2);
	}

	fn fuzzer_tab(template: &str, attack: FuzzerAttack, sets: &[&str]) -> FuzzerTab {
		let payload_sets = sets.iter().map(|lines| {
			let mut set = FuzzerPayloadSet::default();
			set.list = (*lines).to_owned();
			set
		}).collect();
		FuzzerTab {
			id: 1,
			title: "t".to_owned(),
			scheme: "http".to_owned(),
			template: template.to_owned(),
			attack,
			payload_sets,
			url_encode: false,
			prefix: String::new(),
			suffix: String::new(),
			grep: String::new(),
			grep_regex: false,
			hidden_columns: Vec::new(),
			results: Vec::new(),
			running: false,
			total: 0,
			selected_result: None,
			cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
			error: None,
			last_cursor: None,
			sort: None,
		}
	}

	fn fuzzer_jobs(tab: &FuzzerTab) -> Result<Vec<super::FuzzerJob>, String> {
		match App::fuzzer_build_plan(tab)? {
			super::FuzzerPlan::Jobs(jobs) => Ok(jobs),
			super::FuzzerPlan::Recursive(_) => Err("recursive".to_owned()),
		}
	}

	#[test]
	fn fuzzer_attack_types_expand_positions_and_payloads_like_intruder() {
		// Two positions marked with the section marker.
		let template = "GET /?a=\u{a7}x\u{a7}&b=\u{a7}y\u{a7} HTTP/1.1\r\nHost: h\r\n\r\n";
		assert_eq!(fuzzer_positions(template), vec!["x".to_owned(), "y".to_owned()]);

		// Sniper: one set, each position fuzzed alone → positions × payloads, others keep originals.
		let sniper = fuzzer_jobs(&fuzzer_tab(template, FuzzerAttack::Sniper, &["1\n2"])).unwrap();
		assert_eq!(sniper.len(), 4);
		assert!(sniper[0].request.contains("a=1") && sniper[0].request.contains("b=y"));
		assert!(sniper[2].request.contains("a=x") && sniper[2].request.contains("b=1"));

		// Battering ram: one set, same payload in every position.
		let ram = fuzzer_jobs(&fuzzer_tab(template, FuzzerAttack::BatteringRam, &["z"])).unwrap();
		assert_eq!(ram.len(), 1);
		assert!(ram[0].request.contains("a=z") && ram[0].request.contains("b=z"));

		// Pitchfork: one set per position, lockstep, stops at the shortest.
		let pitchfork = fuzzer_jobs(&fuzzer_tab(template, FuzzerAttack::Pitchfork, &["1\n2\n3", "a\nb"])).unwrap();
		assert_eq!(pitchfork.len(), 2);
		assert!(pitchfork[1].request.contains("a=2") && pitchfork[1].request.contains("b=b"));

		// Cluster bomb: cartesian product.
		let cluster = fuzzer_jobs(&fuzzer_tab(template, FuzzerAttack::ClusterBomb, &["1\n2", "a\nb"])).unwrap();
		assert_eq!(cluster.len(), 4);
		assert!(cluster[0].request.contains("a=1") && cluster[0].request.contains("b=a"));
		assert!(cluster[3].request.contains("a=2") && cluster[3].request.contains("b=b"));

		// No positions marked is an error.
		assert!(fuzzer_jobs(&fuzzer_tab("GET / HTTP/1.1\r\n\r\n", FuzzerAttack::Sniper, &["1"])).is_err());
	}

	#[test]
	fn fuzzer_estimate_matches_actual_job_count() {
		let template = "GET /?a=\u{a7}x\u{a7}&b=\u{a7}y\u{a7} HTTP/1.1\r\nHost: h\r\n\r\n";
		for (attack, sets) in [
			(FuzzerAttack::Sniper, &["1\n2\n3"][..]),
			(FuzzerAttack::BatteringRam, &["1\n2\n3\n4"][..]),
			(FuzzerAttack::Pitchfork, &["1\n2\n3", "a\nb"][..]),
			(FuzzerAttack::ClusterBomb, &["1\n2", "a\nb\nc"][..]),
		] {
			let tab = fuzzer_tab(template, attack, sets);
			let estimated = App::fuzzer_estimate(&tab).unwrap().unwrap();
			let actual = fuzzer_jobs(&tab).unwrap().len();
			assert_eq!(estimated, actual, "estimate != actual for {attack:?}");
		}
	}

	#[test]
	fn graphql_formats_queries_and_parses_introspection() {
		use super::{format_graphql_query, parse_graphql_introspection, graphql_query_from_body, set_http_request_body, http_request_body};
		// Prettify collapses a minified query into one field per line with indentation.
		let pretty = format_graphql_query("query GetUser { user(id: 5) { id name email } }");
		assert!(pretty.contains("query GetUser {"));
		assert!(pretty.contains("\n  user(id: 5) {"));
		assert!(pretty.contains("\n    id\n    name\n    email"));

		// Extracting a query from a JSON envelope.
		let body = r#"{"query":"query { me { id } }","variables":{}}"#;
		assert_eq!(graphql_query_from_body(body).as_deref(), Some("query { me { id } }"));

		// Introspection parsing picks up root fields, argument/return types, and all named types
		// so the explorer can drill from Query → User → Post by following `type_base`.
		let introspection = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"subscriptionType":null,"types":[
			{"kind":"OBJECT","name":"Query","fields":[{"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID"}}}],"type":{"kind":"OBJECT","name":"User"}}]},
			{"kind":"OBJECT","name":"Mutation","fields":[{"name":"login","args":[],"type":{"kind":"SCALAR","name":"String"}}]},
			{"kind":"OBJECT","name":"User","fields":[{"name":"posts","args":[],"type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"Post"}}}]},
			{"kind":"OBJECT","name":"Post","fields":[{"name":"title","args":[],"type":{"kind":"SCALAR","name":"String"}}]}
		]}}}"#;
		let schema = parse_graphql_introspection(introspection).unwrap();
		assert_eq!(schema.queries().len(), 1);
		assert_eq!(schema.queries()[0].name, "user");
		assert_eq!(schema.queries()[0].args, vec!["id: ID!".to_owned()]);
		assert_eq!(schema.queries()[0].type_name, "User");
		assert_eq!(schema.queries()[0].type_base, "User");
		assert_eq!(schema.mutations().len(), 1);
		assert_eq!(schema.mutations()[0].name, "login");
		assert!(schema.subscriptions().is_empty());
		// Navigation: Query.user → User (has `posts`), User.posts → Post (type_base strips [..]).
		let user_fields = schema.fields_of("User");
		assert_eq!(user_fields.len(), 1);
		assert_eq!(user_fields[0].name, "posts");
		assert_eq!(user_fields[0].type_name, "[Post]");
		assert_eq!(user_fields[0].type_base, "Post");
		assert!(schema.types.contains_key("Post"));

		// Body replacement refreshes Content-Length.
		let request = "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
		let updated = set_http_request_body(request, "hello");
		assert_eq!(http_request_body(&updated), "hello");
		assert!(updated.contains("Content-Length: 5"));
	}

	#[test]
	fn request_response_pairing_is_linear_and_fifo() {
		let entry = |kind, summary: &str| TrafficEntry { kind, summary: summary.to_owned(), detail: String::new(), scheme: Some("https"), meta: TrafficMeta::default(), note: String::new() };
		// Two concurrent requests to the same and different paths, responses interleaved.
		let traffic = vec![
			entry("Request", "GET /a"),          // 0
			entry("Request", "GET /b"),          // 1
			entry("Response", "HTTP/1.1 200 /b"),// 2 -> req 1
			entry("Response", "HTTP/1.1 200 /a"),// 3 -> req 0
			entry("Request", "GET /a"),          // 4
			entry("Response", "HTTP/1.1 500 /a"),// 5 -> req 4 (FIFO: req 0 already paired)
		];
		let map = App::request_for_response_map(&traffic);
		assert_eq!(map[2], Some(1));
		assert_eq!(map[3], Some(0));
		assert_eq!(map[5], Some(4));
		assert_eq!(map[0], None);
	}

	#[test]
	fn miner_extracts_recon_material_and_classifies_hosts() {
		use super::{extract_resources, ResourceKind};
		let body = r#"
			const KEY = "AKIAIOSFODNN7EXAMPLE";
			var cfg = { api_key: "abcd1234efgh5678", url: "https://api.example.com/v2/users" };
			fetch("/internal/admin/metrics");
			// contact ops@example.com and visit cdn.assets.example.com
		"#;
		let found = extract_resources(body, Some("example.com"), &[]);
		let has = |kind: ResourceKind, needle: &str| found.iter().any(|(k, v, _)| *k == kind && v.contains(needle));
		assert!(has(ResourceKind::Secret, "AKIAIOSFODNN7EXAMPLE"));
		assert!(has(ResourceKind::Secret, "abcd1234efgh5678"));
		assert!(has(ResourceKind::Endpoint, "https://api.example.com/v2/users"));
		assert!(has(ResourceKind::Path, "/internal/admin/metrics"));
		assert!(has(ResourceKind::Email, "ops@example.com"));
		// In-scope hosts are classified relative to the scope's registrable domain.
		assert!(has(ResourceKind::Subdomain, "api.example.com"));
		assert!(has(ResourceKind::Subdomain, "cdn.assets.example.com"));
		// Code fragments / unrelated hosts must NOT be mistaken for domains or subdomains.
		let noisy = "if (this.state.ready) { module.exports = obj.property; } fetch('https://cdn.jsdelivr.net/x'); var v='1.2.3';";
		let clean = extract_resources(noisy, Some("example.com"), &[]);
		assert!(!clean.iter().any(|(k, _, _)| matches!(k, ResourceKind::Domain | ResourceKind::Subdomain)));
	}

	#[test]
	fn modules_mandatory_optional_and_backward_compat() {
		use super::AppTab;
		// Core tabs are mandatory; the 8 optional ones are not.
		for tab in [AppTab::History, AppTab::Scope, AppTab::Intercept] { assert!(tab.is_mandatory()); }
		assert_eq!(AppTab::OPTIONAL.len(), 8);
		for tab in AppTab::OPTIONAL { assert!(!tab.is_mandatory()); }
		// An older project (no "enabled_modules" key) deserialises to None → treated as "all enabled".
		let mut value = serde_json::to_value(super::default_project()).unwrap();
		value.as_object_mut().unwrap().remove("enabled_modules");
		let project: super::ProjectFile = serde_json::from_value(value).unwrap();
		assert_eq!(project.enabled_modules, None);
		// A saved subset round-trips.
		let mut value2 = serde_json::to_value(super::default_project()).unwrap();
		value2.as_object_mut().unwrap().insert("enabled_modules".into(), serde_json::json!(["Repeater", "Miner"]));
		let project2: super::ProjectFile = serde_json::from_value(value2).unwrap();
		assert_eq!(project2.enabled_modules, Some(vec![AppTab::Repeater, AppTab::Miner]));
	}

	#[test]
	fn settings_persist_and_default_when_absent() {
		use super::Settings;
		// A project saved without a "settings" field (e.g. an older project) loads with defaults.
		let mut value = serde_json::to_value(super::default_project()).unwrap();
		value.as_object_mut().unwrap().remove("settings");
		let without: super::ProjectFile = serde_json::from_value(value).unwrap();
		assert_eq!(without.settings, Settings::default());
		// A round-trip preserves edited values.
		let mut settings = Settings::default();
		settings.user_agent = "Custom/1.0".to_owned();
		settings.miner_body_cap = 123_456;
		settings.nvd_api_key = "secret".to_owned();
		settings.custom_secret_rules = vec![super::SecretRule { name: "jwt".to_owned(), pattern: r"ey[A-Za-z0-9]+".to_owned() }];
		let json = serde_json::to_string(&settings).unwrap();
		let back: Settings = serde_json::from_str(&json).unwrap();
		assert_eq!(settings, back);
	}

	#[test]
	fn plugin_browser_lists_dirs_first_then_files() {
		use super::list_plugin_dir;
		let base = std::env::temp_dir().join(format!("rustsuite_browse_{}", std::process::id()));
		let _ = std::fs::create_dir_all(base.join("subdir"));
		std::fs::write(base.join("plugin.json"), "{}").unwrap();
		std::fs::write(base.join(".hidden"), "x").unwrap();
		let entries = list_plugin_dir(&base).unwrap();
		let names: Vec<(String, bool)> = entries.iter().map(|(name, _, is_dir)| (name.clone(), *is_dir)).collect();
		// Directory comes before the regular file, and the dotfile is last.
		assert_eq!(names[0], ("subdir".to_owned(), true));
		assert_eq!(names[1], ("plugin.json".to_owned(), false));
		assert_eq!(names.last().unwrap().0, ".hidden");
		let _ = std::fs::remove_dir_all(&base);
	}

	#[test]
	fn hotkey_defaults_resolve_and_round_trip() {
		use super::{Hotkey, HotkeyAction};
		let mut ids = std::collections::HashSet::new();
		for action in HotkeyAction::ALL {
			assert!(ids.insert(action.id()), "duplicate hotkey id {}", action.id());
			let binding = action.default_binding();
			assert!(binding.egui_key().is_some(), "{} key '{}' must resolve to an egui::Key", action.id(), binding.key);
			let json = serde_json::to_string(&binding).unwrap();
			let back: Hotkey = serde_json::from_str(&json).unwrap();
			assert_eq!(binding, back);
		}
		assert_eq!(HotkeyAction::PrimaryAction.default_binding().label(), "Ctrl+Shift+S");
		assert_eq!(HotkeyAction::Configuration.default_binding().label(), "Ctrl+1");
		assert_eq!(HotkeyAction::ALL.len(), 17);
	}

	#[test]
	fn host_scope_rule_and_site_parsing_for_graph_menus() {
		use super::{host_from_site, scope_rule_matches};
		// A bare host rule (what right-click "Add to scope" writes) matches any scheme/port/path.
		assert!(scope_rule_matches("api.example.com", "https", "api.example.com", 443, "/v1/users"));
		assert!(scope_rule_matches("api.example.com", "http", "api.example.com", 80, "/"));
		assert!(!scope_rule_matches("api.example.com", "https", "cdn.example.com", 443, "/"));
		// A wildcard domain rule (what "Add domain" writes) covers subdomains.
		assert!(scope_rule_matches("*.example.com", "https", "api.example.com", 443, "/"));
		// host_from_site strips the scheme and port.
		assert_eq!(host_from_site("https://example.com:8443"), "example.com");
		assert_eq!(host_from_site("http://api.example.com/x"), "api.example.com");
	}

	#[test]
	fn tech_detection_reads_headers_and_markup_passively() {
		use super::detect_technologies;
		let head = "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\nX-Powered-By: PHP/7.4.3\r\nSet-Cookie: wordpress_logged_in=abc; path=/\r\nCF-RAY: 12ab\r\n";
		let body = r#"<meta name="generator" content="WordPress 6.4.2"><script src="/assets/jquery-3.6.0.min.js"></script><div ng-version="15.2.1"></div>"#;
		let found = detect_technologies(head, body, 500_000);
		let has = |name: &str, version: Option<&str>| found.iter().any(|(n, v, _, _)| n == name && v.as_deref() == version);
		assert!(has("nginx", Some("1.18.0")), "nginx version from Server header");
		assert!(has("PHP", Some("7.4.3")), "PHP version from X-Powered-By");
		assert!(has("WordPress", None) || has("WordPress", Some("6.4.2")), "WordPress from cookie/meta");
		assert!(found.iter().any(|(n, v, _, _)| n == "WordPress" && v.as_deref() == Some("6.4.2")), "WordPress version from meta generator");
		assert!(has("jQuery", Some("3.6.0")), "jQuery version from asset filename");
		assert!(has("Cloudflare", None), "Cloudflare from CF-RAY");
		assert!(has("Angular", Some("15.2.1")), "Angular version from ng-version");
	}

	#[test]
	fn fuzzer_payload_processors_transform_and_skip() {
		use super::{fuzzer_apply_processors, FuzzerProcessor, FuzzCase, FuzzEncoding};
		// Prefix + suffix + case.
		let rules = vec![
			FuzzerProcessor::AddPrefix("a_".to_owned()),
			FuzzerProcessor::AddSuffix("_z".to_owned()),
			FuzzerProcessor::ModifyCase(FuzzCase::Upper),
		];
		assert_eq!(fuzzer_apply_processors(&rules, "Mid", "seed").as_deref(), Some("A_MID_Z"));
		// Match/replace via regex.
		let rules = vec![FuzzerProcessor::MatchReplace { regex: "[0-9]+".to_owned(), replace: "N".to_owned() }];
		assert_eq!(fuzzer_apply_processors(&rules, "ab12cd34", "").as_deref(), Some("abNcdN"));
		// Skip if matches drops the payload.
		let rules = vec![FuzzerProcessor::SkipIfMatches("^admin$".to_owned())];
		assert_eq!(fuzzer_apply_processors(&rules, "admin", ""), None);
		assert_eq!(fuzzer_apply_processors(&rules, "guest", "").as_deref(), Some("guest"));
		// Add raw payload (after) concatenates the pre-processing value.
		let rules = vec![FuzzerProcessor::AddPrefix("X".to_owned()), FuzzerProcessor::AddRawPayload { before: false }];
		assert_eq!(fuzzer_apply_processors(&rules, "p", "").as_deref(), Some("Xpp"));
		// Placeholder replaced with the position's base value (seed).
		let rules = vec![FuzzerProcessor::ReplacePlaceholder("{base}".to_owned())];
		assert_eq!(fuzzer_apply_processors(&rules, "id={base}", "42").as_deref(), Some("id=42"));
		// Encode then the result is URL-encoded.
		let rules = vec![FuzzerProcessor::Encode(FuzzEncoding::Url)];
		assert_eq!(fuzzer_apply_processors(&rules, "a b&c", "").as_deref(), Some("a%20b%26c"));
	}

	#[test]
	fn fuzzer_payload_generators_cover_burp_types() {
		use super::{fuzzer_generate, FuzzerPayloadSet, FuzzerPayloadKind};
		let mut set = FuzzerPayloadSet::default();

		set.kind = FuzzerPayloadKind::Numbers;
		set.num_from = 1.0; set.num_to = 3.0; set.num_step = 1.0;
		assert_eq!(fuzzer_generate(&set, "").unwrap(), vec!["1", "2", "3"]);

		set = FuzzerPayloadSet::default();
		set.kind = FuzzerPayloadKind::BruteForcer;
		set.brute_charset = "ab".to_owned(); set.brute_min = 1; set.brute_max = 2;
		assert_eq!(fuzzer_generate(&set, "").unwrap(), vec!["a", "b", "aa", "ab", "ba", "bb"]);

		set = FuzzerPayloadSet::default();
		set.kind = FuzzerPayloadKind::NullPayloads;
		set.null_count = 3;
		assert_eq!(fuzzer_generate(&set, "").unwrap(), vec![String::new(), String::new(), String::new()]);

		set = FuzzerPayloadSet::default();
		set.kind = FuzzerPayloadKind::CharacterFrobber;
		assert_eq!(fuzzer_generate(&set, "ab").unwrap(), vec!["bb", "ac"]);

		set = FuzzerPayloadSet::default();
		set.kind = FuzzerPayloadKind::BitFlipper;
		assert_eq!(fuzzer_generate(&set, "A").unwrap().len(), 8);

		set = FuzzerPayloadSet::default();
		set.kind = FuzzerPayloadKind::CustomIterator;
		set.list = "a,b\n1,2".to_owned(); set.separator = "-".to_owned();
		assert_eq!(fuzzer_generate(&set, "").unwrap(), vec!["a-1", "a-2", "b-1", "b-2"]);

		set = FuzzerPayloadSet::default();
		set.kind = FuzzerPayloadKind::CharacterBlocks;
		set.block = "A".to_owned(); set.block_min = 1; set.block_max = 3; set.block_step = 1;
		assert_eq!(fuzzer_generate(&set, "").unwrap(), vec!["A", "AA", "AAA"]);

		set = FuzzerPayloadSet::default();
		set.kind = FuzzerPayloadKind::UsernameGenerator;
		set.list = "John Smith".to_owned();
		let usernames = fuzzer_generate(&set, "").unwrap();
		assert!(usernames.contains(&"jsmith".to_owned()) && usernames.contains(&"john.smith".to_owned()));
	}

	#[test]
	fn cvss31_scores_match_published_reference_vectors() {
		let critical = Cvss31Metrics::parse("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
		assert!((critical.score() - 9.8).abs() < 1e-9);
		assert_eq!(Cvss31Metrics::severity(critical.score()), IssueSeverity::Critical);

		let medium = Cvss31Metrics::parse("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N");
		assert!((medium.score() - 5.4).abs() < 1e-9);
		assert_eq!(Cvss31Metrics::severity(medium.score()), IssueSeverity::Medium);

		let none = Cvss31Metrics::parse("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N");
		assert_eq!(none.score(), 0.0);

		let reparsed = Cvss31Metrics::parse(&critical.vector());
		assert_eq!(reparsed, critical);
		assert_eq!(critical.vector(), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
	}

	#[test]
	fn mime_labels_follow_burp_style() {
		assert_eq!(mime_label("text/html; charset=utf-8"), "HTML");
		assert_eq!(mime_label("application/javascript"), "script");
		assert_eq!(mime_label("image/svg+xml"), "SVG");
		assert_eq!(mime_label("application/problem+json"), "JSON");
		assert_eq!(mime_label(""), "");
	}

	#[test]
	fn search_filter_supports_case_regex_and_negative() {
		let plain = SearchFilter { term: "Token".to_owned(), ..SearchFilter::default() };
		assert!(plain.matches(None, "auth token=1"));
		let sensitive = SearchFilter { case_sensitive: true, ..plain.clone() };
		assert!(!sensitive.matches(None, "auth token=1"));
		let negative = SearchFilter { negative: true, ..plain.clone() };
		assert!(!negative.matches(None, "auth token=1"));
		let regex = SearchFilter { term: r"id=\d+".to_owned(), regex: true, ..SearchFilter::default() };
		assert!(regex.matches(regex.compile().unwrap().as_ref(), "GET /?ID=42"));
		assert!(SearchFilter { term: "(".to_owned(), regex: true, ..SearchFilter::default() }.compile().is_err());
		let highlight = SearchFilter { term: "a.b".to_owned(), highlight: true, ..SearchFilter::default() }.highlight_regex().unwrap();
		assert_eq!(highlight.find_iter("A.B axb a.b").count(), 2);
		assert!(SearchFilter { term: "x".to_owned(), ..SearchFilter::default() }.highlight_regex().is_none());
	}

	#[test]
	fn status_filter_supports_codes_classes_and_ranges() {
		let filter = StatusFilter { include: "200, 3xx, 500-502".to_owned(), exclude: "302".to_owned() };
		assert!(filter.validate().is_ok());
		assert!(filter.matches(Some(200)));
		assert!(filter.matches(Some(301)));
		assert!(!filter.matches(Some(302)));
		assert!(filter.matches(Some(501)));
		assert!(!filter.matches(Some(404)));
		assert!(!filter.matches(None));
		let exclude_only = StatusFilter { include: String::new(), exclude: "4xx".to_owned() };
		assert!(exclude_only.matches(Some(200)) && exclude_only.matches(None) && !exclude_only.matches(Some(404)));
		assert!(StatusFilter { include: "abc".to_owned(), exclude: String::new() }.validate().is_err());
		assert!(StatusFilter { include: "500-400".to_owned(), exclude: String::new() }.validate().is_err());
	}

	#[test]
	fn mime_and_extension_filters_follow_burp_semantics() {
		assert_eq!(MimeCategory::from_content_type("text/html; charset=utf-8"), MimeCategory::Html);
		assert_eq!(MimeCategory::from_content_type("application/json"), MimeCategory::Script);
		assert_eq!(MimeCategory::from_content_type("image/svg+xml"), MimeCategory::Images);
		assert_eq!(MimeCategory::from_content_type("application/xml"), MimeCategory::Xml);
		assert_eq!(MimeCategory::from_content_type("text/plain"), MimeCategory::OtherText);
		assert_eq!(MimeCategory::from_content_type("application/octet-stream"), MimeCategory::OtherBinary);
		let mut extension = ExtensionFilter { hide_enabled: true, ..ExtensionFilter::default() };
		assert!(!extension.matches("/static/app.JS?v=1"));
		assert!(extension.matches("/api/users"));
		extension = ExtensionFilter { show_only_enabled: true, ..ExtensionFilter::default() };
		assert!(extension.matches("/index.php?id=1"));
		assert!(!extension.matches("/api/users"));
		assert!(!extension.matches("/v1.2/users"));
	}

	#[test]
	fn color_rules_apply_first_match_and_domain_colors() {
		let mut settings = ColorSettings::default();
		settings.enabled = true;  // default is now clean/off; this test exercises the rule logic
		settings.domain_colors.insert("example.com".to_owned(), [1, 2, 3]);
		let subject = RuleSubject {
			host: "example.com",
			url: "https://example.com/api/login",
			method: "POST",
			path: "/api/login",
			request: "POST /api/login HTTP/1.1\r\nAuthorization: Bearer x\r\n\r\n",
			response: Some("HTTP/1.1 500 Internal Server Error\r\n\r\nstack trace"),
			status: Some(500),
			mime: Some(MimeCategory::Html),
			in_scope: false,
			has_parameters: false,
		};
		let compiled = settings.compile().unwrap();
		assert_eq!(rule_color(&settings, &compiled, &subject), Some([1, 2, 3]));
		settings.rules.insert(0, ColorRule { enabled: true, kind: ColorRuleKind::StatusCode, value: "5xx".to_owned(), mime: None, color: [9, 9, 9] });
		settings.rules.insert(0, ColorRule { enabled: false, kind: ColorRuleKind::Method, value: "post".to_owned(), mime: None, color: [7, 7, 7] });
		let compiled = settings.compile().unwrap();
		assert_eq!(rule_color(&settings, &compiled, &subject), Some([9, 9, 9]));
		settings.rules = vec![ColorRule { enabled: true, kind: ColorRuleKind::ResponseRegex, value: "(?i)STACK".to_owned(), mime: None, color: [4, 4, 4] }];
		let compiled = settings.compile().unwrap();
		assert_eq!(rule_color(&settings, &compiled, &subject), Some([4, 4, 4]));
		settings.rules = vec![ColorRule { enabled: true, kind: ColorRuleKind::Domain, value: "*.other.com".to_owned(), mime: None, color: [5, 5, 5] }];
		assert_eq!(rule_color(&settings, &settings.compile().unwrap(), &subject), None);
		settings.rules.clear();
		assert_eq!(rule_color(&settings, &[], &subject), None);
		settings.rules = vec![ColorRule { enabled: true, kind: ColorRuleKind::UrlRegex, value: "(".to_owned(), mime: None, color: [0, 0, 0] }];
		assert!(settings.compile().is_err());
		assert_ne!(random_color(0.2, 0), random_color(0.2, 1));
	}

	#[test]
	fn spider_extracts_and_resolves_links_passively() {
		let body = r#"<html><head><base href="/ignored/"><link href="/static/main.css?v=2" rel="stylesheet"></head>
			<body><a href="about.html#team">About</a> <a href="../up/page">Up</a> <a href="mailto:x@y.z">mail</a>
			<a href="javascript:void(0)">js</a> <img src="//cdn.example.net/logo.png"> <form action="/login" method="post"></form>
			<div style="background:url('/img/bg.jpg')"></div>
			<script>fetch("/api/v1/users?id=3"); const other = "https://api.example.com:8443/v2/items"; const tpl = "/x/${id}";</script></body></html>"#;
		let links: Vec<String> = extract_links(body, "https", "example.com", "/docs/index.html")
			.into_iter().map(|(scheme, host, port, path)| canonical_url(&scheme, &host, port, &path)).collect();
		for expected in [
			"https://example.com/static/main.css?v=2",
			"https://example.com/docs/about.html",
			"https://example.com/up/page",
			"https://cdn.example.net/logo.png",
			"https://example.com/login",
			"https://example.com/img/bg.jpg",
			"https://example.com/api/v1/users?id=3",
			"https://api.example.com:8443/v2/items",
		] {
			assert!(links.contains(&expected.to_owned()), "missing {expected} in {links:?}");
		}
		assert!(!links.iter().any(|link| link.contains("mailto") || link.contains("javascript") || link.contains("${")));
		assert_eq!(normalize_url_path("/a/./b/../c/?q=1"), "/a/c/?q=1");
		assert_eq!(parse_absolute_url("HTTP://Example.COM"), Some(("http".to_owned(), "example.com".to_owned(), 80, "/".to_owned())));
		assert_eq!(parse_absolute_url("ftp://example.com/x"), None);
	}

	#[test]
	fn discovered_resources_are_added_to_site_map_without_requests() {
		let request = TrafficEntry { kind: "Request", summary: "GET /a".to_owned(), detail: "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n".to_owned(), scheme: Some("https"), meta: TrafficMeta::default(), note: String::new() };
		let mut sites = App::build_site_map(&[request], None);
		let resource = DiscoveredResource {
			url: "https://example.com/a/b".to_owned(),
			scheme: "https".to_owned(),
			host: "example.com".to_owned(),
			port: 443,
			path: "/a/b".to_owned(),
			sources: vec![0],
		};
		add_discovered_to_sites(&mut sites, &[&resource]);
		let a = &sites["https://example.com"].children["a"];
		assert_eq!(a.requests, [0]);
		assert_eq!(a.discovered, None);
		assert_eq!(a.children["b"].discovered.as_deref(), Some("https://example.com/a/b"));
		assert!(site_node_representative(&a.children["b"]).is_none());
	}

	#[test]
	fn redirect_chain_follows_location_headers_across_hops() {
		let entry = |kind, summary: &str, detail: &str, scheme| TrafficEntry { kind, summary: summary.to_owned(), detail: detail.to_owned(), scheme: Some(scheme), meta: TrafficMeta::default(), note: String::new() };
		let traffic = vec![
			entry("Request", "POST /login", "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=a", "https"),
			entry("Response", "HTTP/1.1 302 Found /login", "HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n", "https"),
			entry("Request", "GET /home", "GET /home HTTP/1.1\r\nHost: example.com\r\n\r\n", "https"),
			entry("Response", "HTTP/1.1 301 Moved /home", "HTTP/1.1 301 Moved\r\nLocation: http://cdn.example.net/welcome\r\n\r\n", "https"),
			entry("Request", "GET /welcome", "GET /welcome HTTP/1.1\r\nHost: cdn.example.net\r\n\r\n", "http"),
			entry("Response", "HTTP/1.1 302 Found /welcome", "HTTP/1.1 302 Found\r\nLocation: /final\r\n\r\n", "http"),
		];
		assert_eq!(follow_redirect(&traffic, 0), Some(2));
		assert_eq!(redirect_source(&traffic, 2), Some(0));
		let chain = redirect_chain(&traffic, 2).unwrap();
		assert_eq!(chain.current, 1);
		assert_eq!(chain.next, Some(4));
		let urls: Vec<_> = chain.hops.iter().map(|hop| (hop.url.as_str(), hop.status, hop.request)).collect();
		assert_eq!(urls, [
			("https://example.com/login", Some(302), Some(0)),
			("https://example.com/home", Some(301), Some(2)),
			("http://cdn.example.net/welcome", Some(302), Some(4)),
			("http://cdn.example.net/final", None, None),
		]);
		assert!(chain.notes.iter().any(|note| note.contains("downgraded")));
		assert!(chain.notes.iter().any(|note| note.contains("leaves example.com for cdn.example.net")));
		assert!(chain.notes.iter().any(|note| note.contains("POST to GET")));
		assert!(chain.notes.iter().any(|note| note.contains("not requested")));
		let looping = vec![
			entry("Request", "GET /a", "GET /a HTTP/1.1\r\nHost: x.com\r\n\r\n", "https"),
			entry("Response", "HTTP/1.1 302 Found /a", "HTTP/1.1 302 Found\r\nLocation: /b\r\n\r\n", "https"),
			entry("Request", "GET /b", "GET /b HTTP/1.1\r\nHost: x.com\r\n\r\n", "https"),
			entry("Response", "HTTP/1.1 302 Found /b", "HTTP/1.1 302 Found\r\nLocation: /a\r\n\r\n", "https"),
		];
		let chain = redirect_chain(&looping, 0).unwrap();
		assert_eq!(chain.hops.len(), 2);
		assert!(chain.notes.iter().any(|note| note.contains("loop")));
		assert!(redirect_chain(&traffic[..1], 0).is_none());
	}

	#[tokio::test]
	async fn websocket_frames_are_forwarded_unchanged_and_decoded() {
		let mask = [1u8, 2, 3, 4];
		let masked = |text: &[u8]| text.iter().enumerate().map(|(position, byte)| byte ^ mask[position % 4]).collect::<Vec<u8>>();
		let mut frames = vec![0x81, 0x82];
		frames.extend_from_slice(&mask);
		frames.extend(masked(b"hi"));
		frames.extend_from_slice(&[0x01, 0x83]);
		frames.extend_from_slice(&mask);
		frames.extend(masked(b"abc"));
		frames.extend_from_slice(&[0x80, 0x83]);
		frames.extend_from_slice(&mask);
		frames.extend(masked(b"def"));
		frames.extend_from_slice(&[0x89, 0x00]);
		frames.extend_from_slice(&[0x82, 0x7e, 0x00, 0x80]);
		frames.extend(std::iter::repeat_n(0xab, 128));
		let (events_tx, events_rx) = std::sync::mpsc::channel();
		let mut reader: &[u8] = &frames;
		let mut writer = Vec::new();
		relay_websocket_frames(&mut reader, &mut writer, WsDirection::ToServer, 9, &Some(events_tx)).await.unwrap();
		assert_eq!(writer, frames);
		let messages: Vec<(u8, usize, Vec<u8>)> = events_rx.try_iter().map(|event| match event {
			WsEvent::Message { id, direction, opcode, length, payload, .. } => {
				assert_eq!((id, direction), (9, WsDirection::ToServer));
				(opcode, length, payload)
			}
			other => panic!("unexpected event {other:?}"),
		}).collect();
		assert_eq!(messages[0], (1, 2, b"hi".to_vec()));
		assert_eq!(messages[1], (1, 6, b"abcdef".to_vec()));
		assert_eq!(messages[2], (9, 0, Vec::new()));
		assert_eq!((messages[3].0, messages[3].1), (2, 128));
		assert!(websocket_payload_text(2, &[0x41, 0x00]).starts_with("00000000  41 00"));
		assert_eq!(websocket_payload_text(8, &[0x03, 0xe8, b'o', b'k']), "Close code 1000: ok");
		assert!(is_websocket_upgrade(&["Upgrade: WebSocket".to_owned()]));
		assert!(!is_websocket_upgrade(&["Upgrade: h2c".to_owned()]));
	}

	#[test]
	fn subdomains_are_grouped_under_parent_domains() {
		assert_eq!(parent_domain("v2.api.example.com"), "example.com");
		assert_eq!(parent_domain("shop.example.co.uk"), "example.co.uk");
		assert_eq!(parent_domain("example.com"), "example.com");
		assert_eq!(parent_domain("10.0.0.1"), "IP addresses");
		let hosts: Vec<String> = ["example.com", "api.example.com", "v2.api.example.com", "cdn.example.com", "other.net", "10.0.0.1"].iter().map(|host| host.to_string()).collect();
		let groups = group_subdomains(hosts.iter());
		let example = &groups["example.com"];
		assert_eq!(example.host.as_deref(), Some("example.com"));
		assert_eq!(example.children["api"].host.as_deref(), Some("api.example.com"));
		assert_eq!(example.children["api"].children["v2"].host.as_deref(), Some("v2.api.example.com"));
		assert_eq!(count_subdomain_hosts(example), 3);
		assert_eq!(count_subdomain_hosts(&groups["other.net"]), 0);
		assert!(groups["IP addresses"].children.contains_key("10.0.0.1"));
	}

	#[test]
	fn scope_alerts_classify_subdomains_buckets_and_related_domains() {
		let scope = TargetScope { include: vec!["https://www.acme-corp.com/".to_owned(), "api.acme-corp.com".to_owned()], exclude: Vec::new() };
		let context = AlertContext::new(&scope);
		let settings = AlertSettings::default();
		assert_eq!(context.classify(&settings, "https", "www.acme-corp.com", "/", true), None);
		assert_eq!(context.classify(&settings, "https", "dev.acme-corp.com", "/", false).map(|(kind, rule, _)| (kind, rule)), Some((AlertKind::NewSubdomain, "dev.acme-corp.com".to_owned())));
		assert_eq!(context.classify(&settings, "https", "files.s3.amazonaws.com", "/a.png", false), None);
		assert_eq!(context.classify(&settings, "https", "files.s3.amazonaws.com", "/a.png", true).map(|(kind, rule, _)| (kind, rule)), Some((AlertKind::CloudStorage, "files.s3.amazonaws.com".to_owned())));
		assert_eq!(context.classify(&settings, "https", "s3.amazonaws.com", "/acme-backups/db.sql", true).map(|(_, rule, _)| rule), Some("https://s3.amazonaws.com/acme-backups/".to_owned()));
		assert_eq!(context.classify(&settings, "https", "acme-corp.io", "/", true).map(|(kind, _, _)| kind), Some(AlertKind::RelatedDomain));
		assert_eq!(context.classify(&settings, "https", "google.com", "/", true), None);
		let disabled = AlertSettings { new_subdomains: false, ..AlertSettings::default() };
		assert_eq!(context.classify(&disabled, "https", "dev.acme-corp.com", "/", false), None);
		assert!(AlertContext::new(&TargetScope::default()).classify(&settings, "https", "dev.acme-corp.com", "/", true).is_none());
		assert_eq!(cloud_storage_provider("mybucket.blob.core.windows.net"), Some("Azure Blob Storage"));
		assert_eq!(scope_rule_host("https://Shop.Example.com:8443/path"), Some("shop.example.com".to_owned()));
	}

	#[test]
	fn syntax_spans_color_http_parts_parameters_and_values() {
		let request = "POST /api/login?next=/home&debug=1 HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc; theme=dark\r\nContent-Type: application/json\r\n\r\n{\"user\": \"bob\", \"age\": 30, \"admin\": false}";
		let colored = |mode| syntax_spans(request, mode).into_iter().map(|(start, end, color)| (request[start..end].to_owned(), color)).collect::<Vec<_>>();
		let spans = colored(SyntaxMode::Http);
		let has = |text: &str, color| spans.iter().any(|(span, span_color)| span == text && *span_color == color);
		assert!(has("POST", SyntaxToken::Method));
		assert!(has("/api/login", SyntaxToken::Path));
		assert!(has("next", SyntaxToken::Key) && has("/home", SyntaxToken::Value) && has("debug", SyntaxToken::Key));
		assert!(has("HTTP/1.1", SyntaxToken::Punct));
		assert!(has("Host", SyntaxToken::HeaderName) && has("example.com", SyntaxToken::HeaderValue));
		assert!(has("session", SyntaxToken::Key) && has("abc", SyntaxToken::Value) && has("theme", SyntaxToken::Key));
		assert!(has("\"user\"", SyntaxToken::Key) && has("\"bob\"", SyntaxToken::Value) && has("30", SyntaxToken::Number) && has("false", SyntaxToken::Literal));
		let response = "HTTP/1.1 404 Not Found\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=1&b=two";
		let spans: Vec<_> = syntax_spans(response, SyntaxMode::Http).into_iter().map(|(start, end, color)| (&response[start..end], color)).collect();
		assert!(spans.contains(&("404", SyntaxToken::Status(Some(404)))));
		assert!(spans.contains(&("b", SyntaxToken::Key)) && spans.contains(&("two", SyntaxToken::Value)));
		let job = syntax_job(request, SyntaxMode::Http, egui::FontId::monospace(12.0), egui::Color32::WHITE, regex::Regex::new("bob").ok().as_ref(), 500.0, &SyntaxPalette::default());
		assert_eq!(job.text, request);
		assert!(job.sections.iter().any(|section| &request[section.byte_range.clone()] == "bob" && section.format.background != egui::Color32::TRANSPARENT));
		let disabled = SyntaxPalette { enabled: false, ..SyntaxPalette::default() };
		let plain = syntax_job(request, SyntaxMode::Http, egui::FontId::monospace(12.0), egui::Color32::WHITE, None, 500.0, &disabled);
		assert!(plain.sections.iter().all(|section| section.format.color == egui::Color32::WHITE));
		let custom = SyntaxPalette { method: [1, 2, 3], ..SyntaxPalette::default() };
		let colored = syntax_job(request, SyntaxMode::Http, egui::FontId::monospace(12.0), egui::Color32::WHITE, None, 500.0, &custom);
		assert_eq!(colored.sections[0].format.color, egui::Color32::from_rgb(1, 2, 3));
		let ws = syntax_spans("{\"type\":\"ping\"}", SyntaxMode::Body);
		assert_eq!(ws.len(), 5);
	}

	#[test]
	fn saved_searches_are_named_sorted_and_updated_in_place() {
		let mut saved = Vec::new();
		let secrets = SearchFilter { term: "(?i)api[_-]?key".to_owned(), regex: true, highlight: true, ..SearchFilter::default() };
		assert!(!upsert_saved_search(&mut saved, " Secrets ", &secrets));
		assert!(!upsert_saved_search(&mut saved, "admin panels", &SearchFilter { term: "/admin".to_owned(), ..SearchFilter::default() }));
		assert_eq!(saved.iter().map(|entry| entry.name.as_str()).collect::<Vec<_>>(), ["admin panels", "Secrets"]);
		assert_eq!(saved[1].search, secrets);
		let updated = SearchFilter { term: "token".to_owned(), ..SearchFilter::default() };
		assert!(upsert_saved_search(&mut saved, "SECRETS", &updated));
		assert_eq!(saved.len(), 2);
		assert_eq!(saved[1].name, "Secrets");
		assert_eq!(saved[1].search.term, "token");
	}

	#[test]
	fn uncoder_decodes_layers_and_detects_formats() {
		assert_eq!(base64_encode(b"hello world", false), "aGVsbG8gd29ybGQ=");
		assert_eq!(base64_encode(&[0xfb, 0xff], true), "-_8");
		assert_eq!(base64_decode("aGVsbG8gd29ybGQ").unwrap(), b"hello world");
		assert_eq!(base64_decode("-_8=").unwrap(), [0xfb, 0xff]);
		assert!(base64_decode("abc*").is_none());
		assert_eq!(hex_decode("0x68 65 6c 6c 6f").unwrap(), b"hello");
		assert_eq!(percent_decode("a%20b+c", true).unwrap(), b"a b c");
		assert_eq!(percent_encode("a b/é"), "a%20b%2F%C3%A9");
		assert_eq!(html_entities_decode("&lt;script&gt;alert(&#39;x&#x27;)").as_deref(), Some("<script>alert('x')"));
		assert_eq!(unicode_unescape("\\u003cb\\x3e").as_deref(), Some("<b>"));
		let layered = percent_encode(&base64_encode(br#"{"user":"bob!","admin":true}"#, false));
		assert!(layered.ends_with("%3D"));
		let smart = smart_decode(&layered);
		assert_eq!(smart.steps, ["URL encoding", "Base64", "JSON"]);
		assert!(smart.output.contains("\"admin\": true"));
		let header = base64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true);
		let payload = base64_encode(br#"{"sub":"42","exp":1700000000}"#, true);
		let token = format!("{header}.{payload}.c2lnbmF0dXJl");
		let smart = smart_decode(&token);
		assert_eq!(smart.steps, ["JWT"]);
		assert!(smart.output.contains("\"sub\": \"42\"") && smart.output.contains("exp: 2023-11-14 22:13:20 UTC"));
		assert_eq!(smart_decode("68656c6c6f20776f726c64").steps, ["Hex"]);
		assert_eq!(smart_decode("password").steps, Vec::<&str>::new());
		assert_eq!(smart_decode("1700000000").steps, ["Unix timestamp"]);
		assert!(all_decodings("aGk=").iter().any(|(name, output)| *name == "Base64 / Base64URL" && output == "hi"));
		assert!(all_encodings("<a>").iter().any(|(name, output)| *name == "HTML entities" && output == "&lt;a&gt;"));
	}

	#[test]
	fn codec_primitives_match_known_vectors() {
		assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI======");
		assert_eq!(base32_decode("mzxw6ytboi").unwrap(), b"foobar");
		assert_eq!(rot13("Hello, World!"), "Uryyb, Jbeyq!");
		assert_eq!(rot13(&rot13("abcXYZ")), "abcXYZ");
		assert_eq!(rot47("Hello"), "w6==@");
		assert_eq!(to_hex(&hash_bytes(HashAlgo::Md5, b"abc")), "900150983cd24fb0d6963f7d28e17f72");
		assert_eq!(to_hex(&hash_bytes(HashAlgo::Sha1, b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
		assert_eq!(to_hex(&hash_bytes(HashAlgo::Sha256, b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
		assert_eq!(to_hex(&hmac_bytes(HashAlgo::Sha256, b"key", b"The quick brown fox jumps over the lazy dog")), "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
		assert_eq!(to_hex(&rc4_apply(b"Key", b"Plaintext").unwrap()), "bbf316e8d940af0ad3");
		assert_eq!(rc4_apply(&rc4_apply(b"secret", b"message").unwrap()[..], b"").unwrap().len(), 0);
		let xor = CodecOp::Xor { key: "ff".to_owned(), format: DataFormat::Hex };
		assert_eq!(xor.apply(vec![0x00, 0x0f, 0xff]).unwrap(), vec![0xff, 0xf0, 0x00]);
		assert_eq!(from_binary("01101000 01101001").unwrap(), b"hi");
		assert_eq!(from_decimal("104, 105").unwrap(), b"hi");
	}

	#[test]
	fn codec_recipe_chains_and_round_trips_ciphers() {
		let recipe = vec![CodecOp::ToBase64, CodecOp::ToHex];
		let out = run_recipe(b"hi".to_vec(), &recipe).unwrap();
		assert_eq!(String::from_utf8(out).unwrap(), to_hex(b"aGk="));
		let magic = run_recipe(percent_encode(&base64_encode(br#"{"a":1}"#, false)).into_bytes(), &[CodecOp::Magic]).unwrap();
		assert_eq!(String::from_utf8_lossy(&magic).replace(char::is_whitespace, ""), r#"{"a":1}"#);
		for (algo, key_len, mode) in [(BlockAlgo::Aes, 16usize, CipherMode::Cbc), (BlockAlgo::Aes, 32, CipherMode::Ctr), (BlockAlgo::Aes, 16, CipherMode::Ecb), (BlockAlgo::Des, 8, CipherMode::Cbc), (BlockAlgo::TripleDes, 24, CipherMode::Ctr)] {
			let key = to_hex(&vec![0x11u8; key_len]);
			let iv = to_hex(&vec![0x22u8; if algo == BlockAlgo::Aes { 16 } else { 8 }]);
			let plaintext = b"Attack at dawn! Secret payload.".to_vec();
			let encrypt = CodecOp::Cipher { algo, mode, encrypt: true, key: key.clone(), key_format: DataFormat::Hex, iv: iv.clone(), iv_format: DataFormat::Hex };
			let decrypt = CodecOp::Cipher { algo, mode, encrypt: false, key, key_format: DataFormat::Hex, iv, iv_format: DataFormat::Hex };
			let ciphertext = encrypt.apply(plaintext.clone()).unwrap();
			assert_ne!(ciphertext, plaintext);
			assert_eq!(decrypt.apply(ciphertext).unwrap(), plaintext, "round trip failed for {algo:?} {mode:?}");
		}
		assert!(run_recipe(b"zz".to_vec(), &[CodecOp::FromHex]).is_err());
		let bad = CodecOp::Cipher { algo: BlockAlgo::Aes, mode: CipherMode::Cbc, encrypt: true, key: "abc".to_owned(), key_format: DataFormat::Utf8, iv: String::new(), iv_format: DataFormat::Hex };
		assert!(bad.apply(b"x".to_vec()).is_err());
	}

	#[test]
	fn codec_recipe_inverts_for_editable_output() {
		let recipe = vec![
			CodecOp::Xor { key: "7f".to_owned(), format: DataFormat::Hex },
			CodecOp::ToBase64,
			CodecOp::UrlEncode,
		];
		let input = b"round trip me!".to_vec();
		let output = run_recipe(input.clone(), &recipe).unwrap();
		let inverse = recipe_inverse(&recipe).unwrap();
		assert_eq!(run_recipe(output, &inverse).unwrap(), input);
		let cipher = vec![CodecOp::Cipher { algo: BlockAlgo::Aes, mode: CipherMode::Cbc, encrypt: true, key: to_hex(&[9u8; 16]), key_format: DataFormat::Hex, iv: to_hex(&[3u8; 16]), iv_format: DataFormat::Hex }];
		let encrypted = run_recipe(b"secret".to_vec(), &cipher).unwrap();
		assert_eq!(run_recipe(encrypted, &recipe_inverse(&cipher).unwrap()).unwrap(), b"secret");
		assert!(recipe_inverse(&[CodecOp::Hash(HashAlgo::Md5)]).is_none());
		assert!(recipe_inverse(&[CodecOp::ToUpper]).is_none());
		assert_eq!(CodecOp::Caesar(3).inverse(), Some(CodecOp::Caesar(-3)));
	}

	#[test]
	fn history_columns_are_normalized() {
		let columns = normalize_history_columns(vec![ColumnSetting { column: HistoryColumn::Time, visible: true, width: 150.0 }, ColumnSetting { column: HistoryColumn::Time, visible: false, width: 150.0 }]);
		assert_eq!(columns.len(), HistoryColumn::ALL.len());
		assert_eq!(columns[0], ColumnSetting { column: HistoryColumn::Time, visible: true, width: 150.0 });
		assert!(columns[1..].iter().all(|setting| !setting.visible));
		assert_eq!(normalize_history_columns(Vec::new()), default_history_columns());
	}

	#[test]
	fn scope_rules_match_like_burp_simple_scope() {
		assert!(scope_rule_matches("https://example.com/api", "https", "example.com", 443, "/api/users?id=1"));
		assert!(!scope_rule_matches("https://example.com/api", "https", "example.com", 443, "/other"));
		assert!(!scope_rule_matches("https://example.com", "http", "example.com", 80, "/"));
		assert!(!scope_rule_matches("https://example.com", "https", "example.com", 8443, "/"));
		assert!(scope_rule_matches("https://example.com:8443/", "https", "example.com", 8443, "/"));
		assert!(scope_rule_matches("Example.com", "http", "example.com", 8080, "/"));
		assert!(!scope_rule_matches("example.com", "http", "example.com.evil.test", 80, "/"));
		assert!(scope_rule_matches("*.example.com", "https", "api.example.com", 443, "/"));
		assert!(!scope_rule_matches("*.example.com", "https", "example.com", 443, "/"));
	}

	#[test]
	fn target_scope_includes_and_then_excludes() {
		let request = |detail: &str| TrafficEntry { kind: "Request", summary: String::new(), detail: detail.to_owned(), scheme: Some("https"), meta: TrafficMeta::default(), note: String::new() };
		let scope = TargetScope { include: vec!["https://example.com/".to_owned()], exclude: vec!["https://example.com/logout".to_owned()] };
		assert!(scope.contains(&request("GET /home HTTP/1.1\r\nHost: example.com\r\n\r\n")));
		assert!(!scope.contains(&request("GET /logout HTTP/1.1\r\nHost: example.com\r\n\r\n")));
		assert!(!scope.contains(&request("GET /home HTTP/1.1\r\nHost: other.test\r\n\r\n")));
		assert!(!TargetScope::default().contains(&request("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")));
	}

	#[test]
	fn edited_message_keeps_body_bytes_and_normalizes_head() {
		let encoded = encode_edited_http_message("HTTP/1.1 200 OK\nContent-Length: 1\n\nline1\nline2\r\n").unwrap();
		assert_eq!(encoded, b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nline1\nline2\r\n");
	}

	#[test]
	fn site_map_groups_requests_by_domain_and_path_segments() {
		let request = |detail: &str, scheme| TrafficEntry { kind: "Request", summary: String::new(), detail: detail.to_owned(), scheme: Some(scheme), meta: TrafficMeta::default(), note: String::new() };
		let traffic = vec![
			request("GET /api/v1/users?id=1 HTTP/1.1\r\nHost: example.test\r\n\r\n", "https"),
			request("GET /api/v1/users?id=1 HTTP/1.1\r\nHost: example.test\r\n\r\n", "https"),
			request("GET / HTTP/1.1\r\nHost: other.test:8080\r\n\r\n", "http"),
		];
		let sites = App::build_site_map(&traffic, None);
		assert_eq!(sites.keys().collect::<Vec<_>>(), ["http://other.test", "https://example.test"]);
		assert_eq!(sites["http://other.test"].requests, [2]);
		let users = &sites["https://example.test"].children["api"].children["v1"].children["users"];
		assert!(users.requests.is_empty());
		assert_eq!(users.children["?id=1"].requests, [0, 1]);
	}

	#[test]
	fn project_round_trip_preserves_configuration_history_and_repeater() {
		let mut project = default_project();
		project.server = "0.0.0.0".to_owned();
		project.port = 9090;
		project.intercepting = true;
		project.history_layout = HistoryLayout::Stacked;
		project.scope.include.push("https://example.com/".to_owned());
		project.history_filter = Some(TrafficFilter { show_only_in_scope: true, ..TrafficFilter::default() });
		project.scope_filter.mime.hidden = vec![MimeCategory::Flash];
		project.active_tab = AppTab::Repeater;
		project.traffic.push(ProjectTrafficEntry {
			kind: "Request".to_owned(),
			summary: "POST /save".to_owned(),
			detail: "POST /save HTTP/1.1\r\nHost: example.test\r\n\r\npayload".to_owned(),
			scheme: Some("https".to_owned()),
			meta: TrafficMeta { ip: Some("192.0.2.1".to_owned()), time: Some(1_700_000_000_000), listener_port: Some(8080) },
			note: "needs retest".to_owned(),
		});
		project.history_columns.reverse();
		project.history_filter.as_mut().unwrap().search.term = "payload".to_owned();
		project.saved_searches.push(SavedSearch { name: "Payloads".to_owned(), search: SearchFilter { term: "payload".to_owned(), ..SearchFilter::default() } });
		project.repeater_tabs.push(RepeaterTab {
			id: 7,
			title: "POST /save".to_owned(),
			scheme: "https".to_owned(),
			request: "POST /save HTTP/1.1\r\nHost: example.test\r\n\r\nchanged".to_owned(),
			response: "HTTP/1.1 201 Created".to_owned(),
			attempts: vec![
				RepeaterAttempt { request: "POST /save HTTP/1.1\r\n\r\nfirst".to_owned(), response: "HTTP/1.1 400 Bad Request".to_owned(), time: Some(1_700_000_000_000), duration_ms: Some(12), ..RepeaterAttempt::default() },
				RepeaterAttempt { request: "POST /save HTTP/1.1\r\n\r\nchanged".to_owned(), response: "HTTP/1.1 201 Created".to_owned(), ..RepeaterAttempt::default() },
			],
			loading: true,
			viewing: Some(1),
			graphql_schema: None,
			graphql_schema_key: 0,
			graphql_view: false,
			graphql_query: String::new(),
			graphql_nav: Vec::new(),
		});
		project.selected_repeater = Some(7);
		project.next_repeater_id = 8;
		let project_dir = std::env::temp_dir().join(format!("rustsuite-project-test-{}", std::process::id())).join("nested");
		let path = project_dir.join("project.json");
		let path = path.to_string_lossy().into_owned();

		write_project(&path, &project, true, None).unwrap();
		let loaded = read_project(&path, None).unwrap();

		// Encrypted round-trip: the same project, written with a passphrase, reads back only with it.
		let enc_path = project_dir.join("project.rsproj").to_string_lossy().into_owned();
		write_project(&enc_path, &project, true, Some("s3cret pass")).unwrap();
		assert!(project_is_encrypted(&enc_path));
		assert!(read_project(&enc_path, None).is_err());
		assert!(read_project(&enc_path, Some("wrong")).is_err());
		let unlocked = read_project(&enc_path, Some("s3cret pass")).unwrap();
		assert_eq!(unlocked.server, loaded.server);
		assert_eq!(unlocked.port, loaded.port);

		std::fs::remove_dir_all(project_dir.parent().unwrap()).unwrap();

		assert_eq!(loaded.server, "0.0.0.0");
		assert_eq!(loaded.port, 9090);
		assert!(loaded.intercepting);
		assert_eq!(loaded.history_layout, HistoryLayout::Stacked);
		assert_eq!(loaded.scope.include, ["https://example.com/"]);
		assert!(loaded.history_filter.as_ref().unwrap().show_only_in_scope);
		assert_eq!(loaded.scope_filter.mime.hidden, [MimeCategory::Flash]);
		assert_eq!(TrafficFilter::default().mime.hidden, [MimeCategory::Css, MimeCategory::Images, MimeCategory::OtherBinary]);
		assert!(!TrafficFilter::default().only_with_parameters && !TrafficFilter::default().hide_without_response);
		assert_eq!(loaded.traffic[0].detail, project.traffic[0].detail);
		assert_eq!(loaded.traffic[0].meta, project.traffic[0].meta);
		assert_eq!(loaded.traffic[0].note, "needs retest");
		assert_eq!(loaded.history_columns, project.history_columns);
		assert_eq!(loaded.history_filter.as_ref().unwrap().search.term, "payload");
		assert_eq!(loaded.saved_searches[0].name, "Payloads");
		assert_eq!(loaded.repeater_tabs[0].request, project.repeater_tabs[0].request);
		assert_eq!(loaded.repeater_tabs[0].response, project.repeater_tabs[0].response);
		assert_eq!(loaded.repeater_tabs[0].attempts.len(), 2);
		assert_eq!(loaded.repeater_tabs[0].attempts[0].duration_ms, Some(12));
		assert_eq!(loaded.repeater_tabs[0].attempts[0].status(), Some(400));
		assert!(loaded.repeater_tabs[0].attempts[0].summary(0).starts_with("#1 · 400 · "));
		assert_eq!(loaded.repeater_tabs[0].viewing, None);
		assert_eq!(loaded.repeater_tabs[0].attempts[0].response, "HTTP/1.1 400 Bad Request");
		assert!(!loaded.repeater_tabs[0].loading);
		assert_eq!(loaded.selected_repeater, Some(7));
	}

	#[tokio::test]
	async fn repeater_sends_edited_http_request_and_returns_response() {
		use super::{send_repeater_request, AsyncWriteExt, TcpListener};

		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let address = listener.local_addr().unwrap();
		let server = tokio::spawn(async move {
			let (mut stream, _) = listener.accept().await.unwrap();
			let head = super::read_http_head(&mut stream, 64 * 1024).await.unwrap().unwrap();
			let body = super::read_http_body(&mut stream, &head, false).await.unwrap();
			let headers = String::from_utf8_lossy(&head);
			assert!(headers.contains("POST /replay HTTP/1.1"));
			assert!(headers.contains("Content-Length: 7"));
			assert!(headers.contains("Accept-Encoding: identity"));
			assert_eq!(body, b"updated");
			stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nreceived").await.unwrap();
		});
		let request = format!("POST /replay HTTP/1.1\r\nHost: {address}\r\nContent-Length: 3\r\nAccept-Encoding: gzip\r\n\r\nold");
		let response = send_repeater_request("http", &request.replace("old", "updated")).await.unwrap();
		assert!(response.contains("HTTP/1.1 200 OK"));
		assert!(response.ends_with("received"));
		server.await.unwrap();
	}

	#[tokio::test]
	async fn interception_holds_and_forwards_edited_request_and_response() {
		use super::{InterceptContext, InterceptDecision, InterceptPhase, process_http_message, read_http_head, read_http_body, AsyncReadExt, AsyncWriteExt, TcpListener, TcpStream, TrafficEntry};
		use std::sync::{Arc, atomic::{AtomicBool, AtomicU64}};

		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let address = listener.local_addr().unwrap();
		let server = tokio::spawn(async move {
			let (mut stream, _) = listener.accept().await.unwrap();
			let head = read_http_head(&mut stream, 64 * 1024).await.unwrap().unwrap();
			let body = read_http_body(&mut stream, &head, false).await.unwrap();
			assert_eq!(body, b"edited");
			assert!(String::from_utf8_lossy(&head).contains("Content-Length: 6"));
			stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\noriginal").await.unwrap();
		});
		let (pending_tx, pending_rx) = std::sync::mpsc::channel();
		let pending_rx = Arc::new(std::sync::Mutex::new(pending_rx));
		let context = InterceptContext {
			sender: pending_tx,
			enabled: Arc::new(AtomicBool::new(true)),
			next_id: Arc::new(AtomicU64::new(1)),
			websocket: None,
		};
		let (mut client, mut proxy_client) = tokio::io::duplex(16 * 1024);
		client.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nold").await.unwrap();
		let request_head = read_http_head(&mut proxy_client, 64 * 1024).await.unwrap().unwrap();
		let mut upstream = TcpStream::connect(address).await.unwrap();
		let (traffic_tx, _traffic_rx) = std::sync::mpsc::channel::<TrafficEntry>();
		let proxy = tokio::spawn(async move {
			process_http_message(&mut proxy_client, &mut upstream, request_head, traffic_tx, None, context, std::sync::Arc::new(std::sync::RwLock::new(vec![])), std::sync::Arc::new(crate::plugins::ActiveBridge::new()), std::sync::Arc::new(std::sync::RwLock::new(crate::Settings::default())), TrafficMeta::default()).await.unwrap();
		});

		let request_rx = pending_rx.clone();
		let request = tokio::task::spawn_blocking(move || request_rx.lock().unwrap().recv().unwrap()).await.unwrap();
		assert_eq!(request.phase, InterceptPhase::Request);
		request.continuation.send(InterceptDecision::Forward(request.content.replace("old", "edited"))).unwrap();
		let response_rx = pending_rx.clone();
		let response = tokio::task::spawn_blocking(move || response_rx.lock().unwrap().recv().unwrap()).await.unwrap();
		assert_eq!(response.phase, InterceptPhase::Response);
		response.continuation.send(InterceptDecision::Forward(response.content.replace("original", "edited!"))).unwrap();
		proxy.await.unwrap();
		server.await.unwrap();
		let mut response_wire = Vec::new();
		client.read_to_end(&mut response_wire).await.unwrap();
		let response_wire = String::from_utf8_lossy(&response_wire);
		assert!(response_wire.contains("Content-Length: 7"));
		assert!(response_wire.ends_with("edited!"));
	}

	#[tokio::test]
	async fn dropping_intercepted_request_does_not_send_it_upstream() {
		use super::{InterceptContext, InterceptDecision, InterceptPhase, process_http_message, read_http_head, AsyncReadExt, AsyncWriteExt, TcpListener, TcpStream, TrafficEntry};
		use std::sync::{Arc, atomic::{AtomicBool, AtomicU64}};

		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let address = listener.local_addr().unwrap();
		let upstream_read = tokio::spawn(async move {
			let (mut stream, _) = listener.accept().await.unwrap();
			let mut bytes = Vec::new();
			stream.read_to_end(&mut bytes).await.unwrap();
			bytes
		});
		let (pending_tx, pending_rx) = std::sync::mpsc::channel();
		let context = InterceptContext {
			sender: pending_tx,
			enabled: Arc::new(AtomicBool::new(true)),
			next_id: Arc::new(AtomicU64::new(1)),
			websocket: None,
		};
		let (mut client, mut proxy_client) = tokio::io::duplex(4096);
		client.write_all(b"GET /drop HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
		let request_head = read_http_head(&mut proxy_client, 64 * 1024).await.unwrap().unwrap();
		let mut upstream = TcpStream::connect(address).await.unwrap();
		let (traffic_tx, _traffic_rx) = std::sync::mpsc::channel::<TrafficEntry>();
		let proxy = tokio::spawn(async move {
			process_http_message(&mut proxy_client, &mut upstream, request_head, traffic_tx, None, context, std::sync::Arc::new(std::sync::RwLock::new(vec![])), std::sync::Arc::new(crate::plugins::ActiveBridge::new()), std::sync::Arc::new(std::sync::RwLock::new(crate::Settings::default())), TrafficMeta::default()).await.unwrap()
		});

		let request = tokio::task::spawn_blocking(move || pending_rx.recv().unwrap()).await.unwrap();
		assert_eq!(request.phase, InterceptPhase::Request);
		request.continuation.send(InterceptDecision::Drop).unwrap();
		assert!(!proxy.await.unwrap());
		assert!(upstream_read.await.unwrap().is_empty());
		let mut drop_response = Vec::new();
		client.read_to_end(&mut drop_response).await.unwrap();
		assert!(drop_response.starts_with(b"HTTP/1.1 403 Request Dropped\r\n"));
		assert!(drop_response.ends_with(b"\r\n\r\n"));
	}
}
