//! Example RustSuite plugin in Rust: a passive AWS-key scanner + an action that counts the body.
//!
//! Build:  cargo build --release   (binary at target/release/plugin)
//! Then add plugins/rust/plugin.json in the RustSuite Plugins tab.

mod sdk;

use sdk::{Plugin, RepeaterRequest};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn main() {
	let mut plugin = Plugin::new("AWS Key Scanner (Rust)");
	plugin.version = "1.0.0".to_owned();
	plugin.capabilities = vec!["passive".into(), "action".into(), "ui".into()];
	plugin.actions = vec![sdk::ActionDef { name: "size".into(), title: "Report response size".into() }];
	plugin.ui_title = Some("AWS Key Scanner".into());

	let scanned = Arc::new(AtomicUsize::new(0));

	let scanned_traffic = scanned.clone();
	plugin.handlers.on_traffic = Some(Box::new(move |emitter, exchange| {
		scanned_traffic.fetch_add(1, Ordering::Relaxed);
		let body = exchange.response_body();
		// Very small demonstration matcher for an AWS access key id.
		for (index, _) in body.match_indices("AKIA") {
			let candidate: String = body[index..].chars().take(20).collect();
			if candidate.len() == 20 && candidate[4..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
				emitter.issue("AWS access key id exposed", &format!("{}\nfound: {candidate}", exchange.url), "high", "312");
				emitter.resource("secret", &candidate, "AWS access key (Rust plugin)");
			}
		}
	}));

	plugin.handlers.on_action = Some(Box::new(|emitter, action, exchange, seq| {
		if action == "size" {
			let size = exchange.response.as_deref().map(str::len).unwrap_or(0);
			emitter.action_result(seq, &format!("Response is {size} bytes"), &[RepeaterRequest {
				title: format!("replay: {}", exchange.host),
				url: exchange.url.clone(),
				request: exchange.request.clone(),
			}]);
		}
	}));

	let scanned_ui = scanned.clone();
	plugin.handlers.on_ui_refresh = Some(Box::new(move |_emitter| {
		vec![
			sdk::UiComponent::Heading { text: "AWS key scanner".into() },
			sdk::UiComponent::Label { text: format!("Scanned {} responses", scanned_ui.load(Ordering::Relaxed)) },
		]
	}));

	plugin.run();
}
