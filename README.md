# StackCaliper CLI, GitHub Action, API & Remote MCP (v1.12.0)

[![Best Coding Model](https://stackcaliper.ca/api/v1/badges/best-coding.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Reasoning Model](https://stackcaliper.ca/api/v1/badges/best-reasoning.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Writing Model](https://stackcaliper.ca/api/v1/badges/best-writing.svg)](https://stackcaliper.ca/pricing-radar/)
[![Active CISA KEV](https://stackcaliper.ca/api/v1/badges/kev-watch.svg)](https://stackcaliper.ca/deprecations/)
[![EOL Watch](https://stackcaliper.ca/api/v1/badges/eol-alert.svg)](https://stackcaliper.ca/deprecations/)
[![Pareto Leader](https://stackcaliper.ca/api/v1/badges/pareto-leader.svg)](https://stackcaliper.ca/pricing-radar/)
[![Snapshot Freshness](https://stackcaliper.ca/api/v1/badges/snapshot-freshness.svg)](https://stackcaliper.ca/)
[![Guard Protected](https://stackcaliper.ca/api/v1/badges/guard-protected.svg)](https://stackcaliper.ca/docs/)
[![Best Value Model](https://stackcaliper.ca/api/v1/badges/best-value-model.svg)](https://stackcaliper.ca/pricing-radar/)
[![Dedup Feed Coverage](https://stackcaliper.ca/api/v1/badges/dedup-feed-coverage.svg)](https://stackcaliper.ca/)

**StackCaliper** tracks 2,100+ deduplicated AI model benchmarks (Coding, Writing, Reasoning), cloud compute/GPU/storage SKUs, software End-of-Life dates, and actively exploited CVEs across 277 curated official feeds (CISA KEV, OSV, NVD, FIRST EPSS, 25+ cloud & AI vendors) with 1600 A3 SVG/JSON technical charts, Shared Team Workspaces, and PR Risk Score gates in CI across 800+ rules via `stackcaliper-guard`.

> **Start with the Full Documentation Wiki:** [Read all 12 Step-by-Step Guides on GitHub Wiki](https://github.com/slader123456/stackcaliper/wiki)

## 1. Add to GitHub Actions in 2 Minutes

Create `.github/workflows/stackcaliper-guard.yml` in any repository:

```yaml
name: StackCaliper Guard
on:
  pull_request:
  push:
    branches: ["main"]

permissions:
  contents: read
  security-events: write

jobs:
  guard:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: slader123456/stackcaliper@v1
        id: guard
        with:
          target-path: "."
          output-format: "sarif"
          fail-on-findings: "true"
```

Outputs emitted by the Action: `findings-count`, `risk-score`, `raw-risk-score`, `risk-grade`, `remediation-sla`, `active-rules-checked`, plus an automatic Markdown PR Category Breakdown & per-finding Points table in the GitHub Job Summary.

Pin evergreen floating tags (`@v1` or `@latest`) for automatic rule/scanner updates, `@main` for head builds, or an immutable `vX.Y.Z` tag / commit SHA for locked releases.

## 2. Clone & Run Locally (`stackcaliper-guard`)

Prerequisites: Git and the Cargo toolchain installed locally.

```bash
git clone https://github.com/slader123456/stackcaliper.git
cd stackcaliper
cargo build --release --manifest-path rust-guard/Cargo.toml
./rust-guard/target/release/stackcaliper-guard /path/to/your-project --strict
```

Supported flags: `--format text`, `--format json`, `--format sarif`, `--summary-markdown report.md`, `--strict`, `--version`.

## 3. Connect Your Editor via Remote MCP

Add `https://stackcaliper.ca/mcp` to Cursor, Claude Desktop, Windsurf, or VS Code Copilot.
Tools available: `query_sku_diffs`, `estimate_workload_cost`, `recommend_model_for_task`, `audit_cve_and_eol`, and `render_architecture_blueprint`.
All REST endpoints and MCP tools default to `CAD` (`?currency=USD|CAD|EUR|GBP|AUD|JPY`) and support 12 languages (`?lang=en|fr|es|de|pt|it|nl|ja|ko|zh|hi|ar`).

## 4. Runnable Examples & Wiki Guides

- **12-Guide Official Wiki:** [https://github.com/slader123456/stackcaliper/wiki](https://github.com/slader123456/stackcaliper/wiki)
- **Runnable Code Examples:**
  - [`examples/python_client.py`](examples/python_client.py) (zero-dependency Python REST + MCP client)
  - [`examples/node_mcp_and_rest.mjs`](examples/node_mcp_and_rest.mjs) (Node 22+ native fetch client)
  - [`examples/curl_cookbook.sh`](examples/curl_cookbook.sh) (filtered queries, recommender, alerts, badges)
  - [`examples/github_workflow_sarif.yml`](examples/github_workflow_sarif.yml) (SARIF upload workflow)
- **Live Dashboard:** https://stackcaliper.ca
- **Cumulative Plans & Bundles:** https://stackcaliper.ca/plans/
- **OpenAPI 3.1 Spec:** [`openapi.json`](openapi.json)
- **Atom Feed:** https://stackcaliper.ca/feed.xml
- **Report Bugs or Suggest Feeds:** [Open a GitHub Issue](https://github.com/slader123456/stackcaliper/issues)
