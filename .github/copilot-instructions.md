# GitHub Copilot Instructions (Public Repository)

This repository contains the MIT-licensed public GitHub Action, standalone CLI scanner (`rust-guard/`), OpenAPI 3.1 contract (`openapi.json`), and runnable client examples (`examples/`), with official guides hosted on the [GitHub Wiki tab](https://github.com/slader123456/stackcaliper/wiki).

## Rules for Automated Changes and Issue Responses
- Keep `rust-guard/` strictly free of external crate dependencies (`[dependencies]` empty in `Cargo.toml`).
- Verify `cargo test --manifest-path rust-guard/Cargo.toml`, `cargo clippy --manifest-path rust-guard/Cargo.toml -- -D warnings`, and `cargo run --manifest-path rust-guard/Cargo.toml -- . --strict` pass before any merge.
- Do not introduce Unicode em-dashes (`\u2014`) or en-dashes (`\u2013`) in documentation, comments, or output.
- Never request or commit secrets, tokens, or proprietary service details; SaaS backend changes and catalog updates happen exclusively in the private core repository via sanitized issue relay.
