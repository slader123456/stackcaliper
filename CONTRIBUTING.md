# Contributing to StackCaliper Public Tools

Thank you for helping improve the open-source StackCaliper Action, `stackcaliper-guard` CLI, OpenAPI contract, and client examples.

## Before Opening a Pull Request

1. Read target files and existing examples in full so new rules, flags, or examples match existing schema conventions.
2. Keep `rust-guard/Cargo.toml` free of external runtime crate dependencies so builds stay portable and auditable.
3. Run the complete local test and fixture verification suite cleanly before submitting:

```bash
cargo test --manifest-path rust-guard/Cargo.toml
cargo clippy --manifest-path rust-guard/Cargo.toml -- -D warnings
cargo run --manifest-path rust-guard/Cargo.toml -- . --strict
python3 -m json.tool openapi.json > /dev/null
bash -n examples/curl_cookbook.sh examples/action_test_clean_baseline.sh examples/action_test_full_spectrum_triggers.sh
bash examples/action_test_clean_baseline.sh .
bash examples/action_test_full_spectrum_triggers.sh .
```

## Coding & Documentation Standards

- Avoid Unicode em-dashes and en-dashes in code comments, CLI output, and Markdown files.
- Never commit API keys, bearer tokens, webhooks, or internal infrastructure details in issues, tests, or fixtures.
- For catalog feed additions, rule accuracy reports, or portal feature requests, open an issue using the structured templates under `.github/ISSUE_TEMPLATE/`. See `SECURITY.md` for vulnerability reporting.
