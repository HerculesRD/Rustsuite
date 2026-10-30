# Contributing to RustSuite Proxy

Thanks for your interest! A few things to know before you send a change.

## License of contributions (important)

This project is **dual-licensed** (AGPL-3.0 + a commercial license). By contributing you agree to the
**[Contributor License Agreement](CLA.md)**, which lets the maintainer ship your contribution under
**both** licenses while you keep your copyright. Sign off your commits to record agreement:

```sh
git commit -s -m "your message"
```

## Development

- Build:  `cd proxy && cargo build`
- Test:   `cd proxy && cargo test`
- Lint:   `cargo clippy --all-targets` (please keep it warning-free)
- Keep the code style consistent with the surrounding file.

## Scope & ethics

RustSuite is a tool for **authorized** security testing. Contributions that exist purely to attack
third parties without authorization, to evade detection for malicious ends, or to enable mass abuse
will be declined. Dual-use offensive features (bypass checks, smuggling probes, OOB, etc.) are fine
when framed for legitimate, authorized assessment.

## Pull requests

- One focused change per PR; describe what and why.
- Add/adjust tests when you change behavior.
- Don't commit build output (`target/`) or any secret/key material.
