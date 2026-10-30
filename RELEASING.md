# Releasing & auto-updates

RustSuite updates itself from **GitHub Releases**, verifying every download with **minisign** before
it replaces the running binary. This document is the one-time setup plus the per-release checklist.

## How it works

- `Help → Check for updates` in the app calls `src/updater.rs`, which lists the repo's releases and,
  if the newest tag is a higher semver than the running build, offers it.
- On confirm it downloads the asset for the user's platform **and** its `.minisig`, verifies the
  signature against the public key compiled into the binary, and only then swaps the executable
  (`self_replace`). A download that fails verification is refused — a tampered or
  attacker-published asset cannot be installed.
- Anyone can independently verify a release with the standard CLI:
  `minisign -Vm rustsuite-<target>.tar.gz -P <your public key>`.

## One-time setup

1. **Generate a signing key pair (passwordless, for CI):**
   ```sh
   minisign -W -G -p minisign.pub -s minisign.key
   ```
   - `minisign.pub` — the public key. Copy the **base64 line** (the one under `untrusted comment:`)
     into `MINISIGN_PUBLIC_KEY` in `src/updater.rs`. Commit `minisign.pub` to the repo too, so users
     can verify manually.
   - `minisign.key` — the **private** key. Never commit it.

2. **Store the private key as a repository secret** named `MINISIGN_SECRET_KEY`
   (Settings → Secrets and variables → Actions → New repository secret). Paste the full contents of
   `minisign.key`. Then delete your local `minisign.key`, or keep it offline.

3. **Point the updater at your repo:** in `src/updater.rs` set
   ```rust
   pub const REPO_OWNER: &str = "your-github-user";
   pub const REPO_NAME:  &str = "rustsuite";          // the repository name
   pub const BIN_NAME:   &str = "rustsuite";          // the binary name inside the archives
   ```
   Until `REPO_OWNER` and `MINISIGN_PUBLIC_KEY` are real, `updater::configured()` is false and the
   app reports "updates are not configured" instead of contacting the network.

## Cutting a release

1. Bump the version in `proxy/Cargo.toml` (`version = "X.Y.Z"`), commit.
2. Tag and push:
   ```sh
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```
3. `.github/workflows/release.yml` then:
   - builds `proxy` for Linux x86_64, macOS arm64 & x86_64, and Windows x86_64;
   - packages each as `rustsuite-<target>.tar.gz` (`.zip` on Windows) containing the binary renamed
     to `rustsuite` / `rustsuite.exe`;
   - signs every asset with minisign (`.minisig`) and writes `SHA256SUMS`;
   - publishes them all to the `vX.Y.Z` GitHub Release.

Older installs will see the new version under `Help → Check for updates`.

## Notes

- The asset name must contain the Rust target triple; `self_update` matches the download to the
  user's platform by that triple. The workflow names them accordingly — don't rename assets by hand.
- Version comparison is plain semver; tags are `vX.Y.Z` and the in-binary version comes from
  `CARGO_PKG_VERSION`.
- To rotate the signing key: generate a new pair, update `MINISIGN_PUBLIC_KEY` **and** ship that
  change in a normal (old-key-signed) release first, so clients update to a build that trusts the
  new key before you start signing with it.
