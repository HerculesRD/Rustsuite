//! At-rest encryption for project files.
//!
//! Construction (standard, not home-rolled): a passphrase is stretched with **Argon2id** into a
//! 256-bit key, which encrypts the gzipped project JSON with **XChaCha20-Poly1305** (AEAD, so the
//! file is both secret and tamper-evident). The on-disk container is self-describing and versioned:
//!
//! ```text
//! magic "RSENC\x01" | salt_len(1) | salt | m(4) t(4) p(4) LE | nonce(24) | ciphertext
//!                   \__________________ header, authenticated as AAD _______________/
//! ```
//!
//! The KDF parameters travel in the header (so a file stays readable if we tune them later) and are
//! authenticated as additional data, so they can't be downgraded by tampering. A wrong passphrase
//! or any modification fails the AEAD tag check and is reported as such.

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::RngCore;
use std::io::{Read, Write};
use zeroize::Zeroize;

const MAGIC: &[u8; 6] = b"RSENC\x01";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
// Argon2id cost: 64 MiB, 3 passes, 1 lane — a sensible desktop default (sub-second, brute-force-hard).
const ARGON_M: u32 = 64 * 1024;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 1;

/// True if `bytes` looks like one of our encrypted containers (vs. legacy plain JSON).
pub fn is_encrypted(bytes: &[u8]) -> bool {
	bytes.starts_with(MAGIC)
}

fn derive_key(passphrase: &[u8], salt: &[u8], m: u32, t: u32, p: u32) -> Result<[u8; 32], String> {
	let params = argon2::Params::new(m, t, p, Some(32)).map_err(|error| format!("Argon2 params: {error}"))?;
	let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
	let mut key = [0u8; 32];
	argon.hash_password_into(passphrase, salt, &mut key).map_err(|error| format!("Key derivation failed: {error}"))?;
	Ok(key)
}

fn gzip(data: &[u8]) -> Result<Vec<u8>, String> {
	let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
	encoder.write_all(data).map_err(|error| format!("Compression failed: {error}"))?;
	encoder.finish().map_err(|error| format!("Compression failed: {error}"))
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
	let mut decoder = GzDecoder::new(data);
	let mut out = Vec::new();
	decoder.read_to_end(&mut out).map_err(|error| format!("Decompression failed: {error}"))?;
	Ok(out)
}

/// Encrypts `plaintext` (the project JSON) under `passphrase` into a container ready to write to disk.
pub fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
	let compressed = gzip(plaintext)?;

	let mut salt = [0u8; SALT_LEN];
	let mut nonce = [0u8; NONCE_LEN];
	rand::rngs::OsRng.fill_bytes(&mut salt);
	rand::rngs::OsRng.fill_bytes(&mut nonce);

	let mut header = Vec::with_capacity(MAGIC.len() + 1 + SALT_LEN + 12 + NONCE_LEN);
	header.extend_from_slice(MAGIC);
	header.push(SALT_LEN as u8);
	header.extend_from_slice(&salt);
	header.extend_from_slice(&ARGON_M.to_le_bytes());
	header.extend_from_slice(&ARGON_T.to_le_bytes());
	header.extend_from_slice(&ARGON_P.to_le_bytes());
	header.extend_from_slice(&nonce);

	let mut key = derive_key(passphrase.as_bytes(), &salt, ARGON_M, ARGON_T, ARGON_P)?;
	let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|error| format!("Cipher init failed: {error}"))?;
	let ciphertext = cipher
		.encrypt(XNonce::from_slice(&nonce), Payload { msg: &compressed, aad: &header })
		.map_err(|_| "Encryption failed".to_owned());
	key.zeroize();
	let ciphertext = ciphertext?;

	let mut out = header;
	out.extend_from_slice(&ciphertext);
	Ok(out)
}

/// Decrypts a container produced by [`encrypt`]. Returns the project JSON, or an error (a wrong
/// passphrase and a tampered/corrupt file both surface here as an authentication failure).
pub fn decrypt(bytes: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
	if !is_encrypted(bytes) {
		return Err("Not an encrypted project file".to_owned());
	}
	let mut offset = MAGIC.len();
	let read = |offset: &mut usize, n: usize| -> Result<&[u8], String> {
		let end = offset.checked_add(n).filter(|end| *end <= bytes.len()).ok_or("Truncated project file")?;
		let slice = &bytes[*offset..end];
		*offset = end;
		Ok(slice)
	};
	let salt_len = *read(&mut offset, 1)?.first().ok_or("Truncated project file")? as usize;
	let salt = read(&mut offset, salt_len)?.to_vec();
	let m = u32::from_le_bytes(read(&mut offset, 4)?.try_into().map_err(|_| "Bad header")?);
	let t = u32::from_le_bytes(read(&mut offset, 4)?.try_into().map_err(|_| "Bad header")?);
	let p = u32::from_le_bytes(read(&mut offset, 4)?.try_into().map_err(|_| "Bad header")?);
	let nonce = read(&mut offset, NONCE_LEN)?.to_vec();
	let header = &bytes[..offset];
	let ciphertext = &bytes[offset..];

	let mut key = derive_key(passphrase.as_bytes(), &salt, m, t, p)?;
	let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|error| format!("Cipher init failed: {error}"))?;
	let plaintext = cipher
		.decrypt(XNonce::from_slice(&nonce), Payload { msg: ciphertext, aad: header })
		.map_err(|_| "Wrong passphrase, or the project file is corrupted.".to_owned());
	key.zeroize();
	gunzip(&plaintext?)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn round_trips_and_rejects_wrong_passphrase_and_tampering() {
		let secret = br#"{"version":1,"server":"127.0.0.1","port":8080,"traffic":"sensitive"}"#;
		let blob = encrypt(secret, "correct horse battery staple").unwrap();

		assert!(is_encrypted(&blob));
		assert!(!is_encrypted(b"{\"version\":1}"));
		// The plaintext must not appear anywhere in the container.
		assert!(blob.windows(9).all(|w| w != b"sensitive"));

		assert_eq!(decrypt(&blob, "correct horse battery staple").unwrap(), secret);
		assert!(decrypt(&blob, "wrong passphrase").is_err());

		let mut tampered = blob.clone();
		*tampered.last_mut().unwrap() ^= 0x01;
		assert!(decrypt(&tampered, "correct horse battery staple").is_err());
	}
}
