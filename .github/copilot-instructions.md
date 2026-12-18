# GitHub Copilot Instructions (Public Repository)

This repository contains the open-source GitHub Action, standalone `stackcaliper-guard` CLI (`rust-guard/`), OpenAPI 3.1 contract (`openapi.json`), and runnable client examples (`examples/`), with full guides hosted on the [GitHub Wiki tab](https://github.com/slader123456/stackcaliper/wiki).

## Full-File Reading, Schema Parity & Verification Rules
- Read any target file and its callers in full (line 1 to EOF) before proposing edits; match existing schemas, flags, and rule formats exactly (`CONTRIBUTING.md`).
- Keep `rust-guard/Cargo.toml` free of external crate dependencies (`[dependencies]` empty).
- Verify all checks pass before marking ready:
  - `cargo test --manifest-path rust-guard/Cargo.toml`
  - `cargo clippy --manifest-path rust-guard/Cargo.toml -- -D warnings`
  - `cargo run --manifest-path rust-guard/Cargo.toml -- . --strict`
  - `bash examples/action_test_clean_baseline.sh .`
  - `bash examples/action_test_full_spectrum_triggers.sh .`
- Do not introduce Unicode em-dashes (`\u2014`) or en-dashes (`\u2013`), secrets, tokens, or proprietary service details anywhere; review `SECURITY.md` for coordinated disclosure.
