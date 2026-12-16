# 2. Local Rust CLI Guide

The `stackcaliper-guard` binary compiles with zero external crates.

## Install & Run from Source

```bash
git clone https://github.com/slader123456/stackcaliper.git
cd stackcaliper
cargo run --manifest-path rust-guard/Cargo.toml -- /path/to/your-project --strict
```

## Output Formats

- Human text: `--format text`
- Machine JSON: `--format json`
- GitHub Code Scanning SARIF: `--format sarif > results.sarif`
