# StackCaliper Public CLI, GitHub Action & Remote MCP

[![AI Model Rates](https://stackcaliper.ca/api/v1/badges/best-coding.svg)](https://stackcaliper.ca/pricing-radar/)
[![Active CISA KEV](https://stackcaliper.ca/api/v1/badges/kev-watch.svg)](https://stackcaliper.ca/deprecations/)
[![EOL Runtimes](https://stackcaliper.ca/api/v1/badges/guard-protected.svg)](https://stackcaliper.ca/deprecations/)

**StackCaliper** tracks AI model coding/writing/reasoning benchmarks, token price changes, cloud egress rates, runtime EOL dates, and exploited CVEs (CISA KEV, OSV, NVD, FIRST EPSS), then enforces those checks inside Pull Requests using a zero-dependency Rust scanner (`stackcaliper-guard`).

## 1. Add to GitHub Actions in 2 Minutes

Create `.github/workflows/stackcaliper-guard.yml` in your repository:

```yaml
name: StackCaliper Guard
on:
  pull_request:
  push:
    branches: ["main"]

jobs:
  guard:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: slader123456/stackcaliper@v1
        with:
          target-path: "."
          output-format: "sarif"
          fail-on-findings: "true"
```

## 2. Run Locally with Cargo (Rust)

```bash
cargo run --manifest-path rust-guard/Cargo.toml -- . --strict
```

Formats supported: `--format text`, `--format json`, `--format sarif`.

## 3. Connect Your Editor via Remote MCP

Add `https://stackcaliper.ca/mcp` to Cursor, Claude Desktop, or Windsurf.
Available tools: `query_sku_diffs`, `estimate_workload_cost`, `recommend_model_for_task`, `audit_cve_and_eol`, `render_architecture_blueprint`.
All REST and MCP tools support 6 currencies (`?currency=USD|CAD|EUR|GBP|AUD|JPY`) and 12 languages (`?lang=en|fr|es|de|pt|it|nl|ja|ko|zh|hi|ar`).

## Documentation & Support

- Beginner Guides: see [`wiki/Home.md`](wiki/Home.md) (7 step-by-step guides)
- Live Dashboard: https://stackcaliper.ca
- OpenAPI 3.1 Spec: [`openapi.json`](openapi.json)
- Atom Feed: https://stackcaliper.ca/feed.xml
- Report a bug or request a feed: [Open an Issue](https://github.com/slader123456/stackcaliper/issues)
