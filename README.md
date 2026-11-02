# RustSuite Proxy

An intercepting HTTP(S) proxy and web-security testing toolkit written in Rust (egui/eframe) —
a Burp-Suite-style workbench: live interception, history, scope, a recon "Miner", issue tracking,
a repeater/fuzzer, and an out-of-process **plugin system** (Rust, Go, Python). Projects can be saved
**encrypted at rest** (Argon2id + XChaCha20-Poly1305), and the app can **update itself** from signed
releases (minisign-verified).

It is important to clarify that this tool was developed almost entirely using AI-assisted coding; it is being released as open source with the intention that any contributions—whether for modifying, improving, or enhancing its utility, security, or overall development—will be welcomed.

Naturally, one should expect the initial versions to be unpolished, broken, and full of bugs, vulnerabilities, and usability issues. The long-term goal is to continue refining the tool, ultimately creating a truly compelling alternative.

> ⚠️ **Authorized use only.** RustSuite is intended for security testing of systems you own or are
> explicitly authorized to assess (pentests, CTFs, research, defensive work). You are solely
> responsible for how you use it. The software is provided **without warranty**; the authors are not
> liable for misuse or for any damage caused by its use.

## Donations
Donations will be accepted through various channels:

USDT (Trc20): TLhvyFwPZ8x8Rj5UaRSzwEtiQEKR5U4ZXb

Bitcoin (bep20): 0x352F33e6457bddB433683F24eC294e2d9b3F5eE2

PayPal: @Luchop1

For other types of donations, you can reach out to rustsuite1337@gmail.com.

## Build & run

```sh
cd proxy
cargo build --release
./target/release/proxy      # or: cargo run --release
```

Import the generated CA certificate (Configuration → Download CA certificate) into your browser to
intercept HTTPS.

## Updates

Published releases are built and signed in CI; the app checks for and installs them from
**Help → Check for updates**, verifying the minisign signature before replacing the binary. See
[`RELEASING.md`](RELEASING.md) for the maintainer release process.

## License

RustSuite Proxy is **dual-licensed**:

- **GNU AGPL-3.0** — free and open source (see [`LICENSE`](LICENSE)). If you distribute it or run it
  as a network service, the AGPL requires you to make your complete source code available to users
  under the same license.
- **Commercial license** — for closed-source embedding, hosted/SaaS use without releasing source, or
  enterprise terms. See [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md).

Not sure which applies? If you can and do comply with the AGPL, it's free. If you can't (closed
product, SaaS without source release), you need a commercial license.

Contributions are welcome under the [Contributor License Agreement](CLA.md) — see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

© 2026 **Luciano Pagliaro**. "RustSuite" is a trademark of the copyright holder.
