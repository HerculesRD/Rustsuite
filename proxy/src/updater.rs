//! In-app self-update from GitHub Releases, with **mandatory** minisign signature verification.
//!
//! Flow: list the repo's releases → if the newest is greater than the running version, offer it →
//! on confirm, download the per-platform asset **and** its `.minisig`, verify the signature against
//! the public key baked into this binary, and only then swap the running executable. A download
//! whose signature does not verify against our key is refused — so a tampered or attacker-published
//! asset cannot be installed.
//!
//! Setup before publishing (see RELEASING.md): generate a minisign key pair, paste the PUBLIC key
//! into `MINISIGN_PUBLIC_KEY`, set `REPO_OWNER`/`REPO_NAME`, and have CI sign each asset. The
//! private key never leaves your signing environment.

pub const REPO_OWNER: &str = "HerculesRD";
pub const REPO_NAME: &str = "rustsuite";
pub const BIN_NAME: &str = "rustsuite";
pub const MINISIGN_PUBLIC_KEY: &str = "RWQ/71k1yuehXT8wQzr+bGiMa0tPGdTfoJckRR7YYZAyYKauje1/vCc5";
use minisign_verify::{PublicKey, Signature};
use std::path::Path;

/// The version compiled into this binary (from Cargo.toml).
pub fn current_version() -> &'static str {
	env!("CARGO_PKG_VERSION")
}

/// True once the maintainer has filled in the repo and a real public key.
pub fn configured() -> bool {
	REPO_OWNER != "CHANGE_ME"
		&& MINISIGN_PUBLIC_KEY.starts_with("RW")
		&& !MINISIGN_PUBLIC_KEY.contains("PLACEHOLDER")
}

/// A newer release that is available to install.
#[derive(Clone, Debug)]
pub struct Available {
	pub version: String,
	pub notes: String,
	pub url: Option<String>,
}

fn release_list() -> Result<Vec<self_update::Release>, String> {
	let releases = self_update::backends::github::ReleaseList::configure()
		.repo_owner(REPO_OWNER)
		.repo_name(REPO_NAME)
		.build()
		.map_err(|error| error.to_string())?
		.fetch()
		.map_err(|error| error.to_string())?;
	Ok(releases.into_vec())
}

/// Checks GitHub for a release newer than the running version.
pub fn check() -> Result<Option<Available>, String> {
	if !configured() {
		return Err("Updates are not configured in this build (set REPO_OWNER and the minisign public key in updater.rs).".to_owned());
	}
	let releases = release_list()?;
	let Some(latest) = releases.into_iter().next() else { return Ok(None); };
	let newer = self_update::version::bump_is_greater(current_version(), latest.version())
		.map_err(|error| error.to_string())?;
	Ok(newer.then(|| Available {
		version: latest.version().to_owned(),
		notes: latest.body().unwrap_or("").to_owned(),
		url: latest.release_notes_url().map(str::to_owned),
	}))
}

fn bin_file_name() -> String {
	format!("{BIN_NAME}{}", std::env::consts::EXE_SUFFIX)
}

fn download(url: &str, dest: &Path) -> Result<(), String> {
	let mut file = std::fs::File::create(dest).map_err(|error| error.to_string())?;
	let mut download = self_update::Download::from_url(url);
	// GitHub serves the raw bytes of an asset's API url only with this Accept header.
	download.request_header("Accept", "application/octet-stream");
	download.download_to(&mut file).map_err(|error| error.to_string())
}

/// Verifies `data` against a detached minisign signature file's text. Accepts both prehashed and
/// legacy ed25519 signatures. Returns Err on any mismatch — the caller must not install on Err.
pub fn verify_signature(data: &[u8], minisig_text: &str) -> Result<(), String> {
	let public_key = PublicKey::from_base64(MINISIGN_PUBLIC_KEY)
		.map_err(|error| format!("Invalid built-in public key: {error}"))?;
	let signature = Signature::decode(minisig_text)
		.map_err(|error| format!("Invalid signature file: {error}"))?;
	public_key
		.verify(data, &signature, true)
		.map_err(|_| "Signature verification FAILED — the update was NOT installed.".to_owned())
}

/// Downloads, verifies and installs the given release version, replacing the running executable.
/// The app must be restarted afterwards to run the new binary.
pub fn apply(version: &str) -> Result<(), String> {
	if !configured() {
		return Err("Updates are not configured in this build.".to_owned());
	}
	let release = release_list()?
		.into_iter()
		.find(|release| release.version() == version)
		.ok_or("That release is no longer available.")?;

	let target = self_update::get_target();
	let asset = release
		.asset_for(target, None)
		.ok_or_else(|| format!("No download is published for this platform ({target})."))?;
	let sig_name = format!("{}.minisig", asset.name());
	let sig_asset = release
		.assets()
		.iter()
		.find(|candidate| candidate.name() == sig_name)
		.cloned()
		.ok_or("The release is missing the .minisig signature for this platform's asset.")?;

	let tmp = std::env::temp_dir().join(format!("rustsuite-update-{}", std::process::id()));
	let _ = std::fs::remove_dir_all(&tmp);
	std::fs::create_dir_all(&tmp).map_err(|error| error.to_string())?;

	let archive_path = tmp.join(asset.name());
	let sig_path = tmp.join(&sig_name);
	download(asset.download_url(), &archive_path)?;
	download(sig_asset.download_url(), &sig_path)?;

	// Verify BEFORE touching the running binary.
	let archive_bytes = std::fs::read(&archive_path).map_err(|error| error.to_string())?;
	let sig_text = std::fs::read_to_string(&sig_path).map_err(|error| error.to_string())?;
	verify_signature(&archive_bytes, &sig_text)?;

	// Extract the binary and atomically replace the current executable.
	let bin = bin_file_name();
	let extracted = tmp.join("extracted");
	std::fs::create_dir_all(&extracted).map_err(|error| error.to_string())?;
	self_update::Extract::from_source(&archive_path)
		.extract_file(&extracted, &bin)
		.map_err(|error| format!("Could not extract {bin} from the archive: {error}"))?;
	let new_exe = extracted.join(&bin);
	self_replace::self_replace(&new_exe).map_err(|error| format!("Could not replace the executable: {error}"))?;

	let _ = std::fs::remove_dir_all(&tmp);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn rejects_signature_that_does_not_match_the_key() {
		// A malformed / mismatched signature must never verify, so a bad download can't be installed.
		let malformed = "untrusted comment: x\nRUQf6LRCGA9i5wBz...invalid...\ntrusted comment: y\nAAAA\n";
		assert!(verify_signature(b"some update bytes", malformed).is_err());
		// An empty / garbage signature file is rejected too.
		assert!(verify_signature(b"data", "not a signature").is_err());
	}

	#[test]
	fn public_key_is_valid_and_build_is_configured() {
		// The baked-in public key must parse, and with a real repo owner + key the updater is enabled.
		assert!(PublicKey::from_base64(MINISIGN_PUBLIC_KEY).is_ok(), "MINISIGN_PUBLIC_KEY must be a valid minisign public key");
		assert!(configured(), "updater should be configured once REPO_OWNER and the key are set");
	}
}
