# StackCaliper CLI, GitHub Action, API & Remote MCP (v1.20.0)

[![Best Coding Model](https://stackcaliper.ca/api/v1/badges/best-coding.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Reasoning Model](https://stackcaliper.ca/api/v1/badges/best-reasoning.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Writing Model](https://stackcaliper.ca/api/v1/badges/best-writing.svg)](https://stackcaliper.ca/pricing-radar/)
[![Active CISA KEV](https://stackcaliper.ca/api/v1/badges/kev-watch.svg)](https://stackcaliper.ca/deprecations/)
[![EOL Runtimes](https://stackcaliper.ca/api/v1/badges/eol-alert.svg)](https://stackcaliper.ca/deprecations/)
[![Pareto Leader](https://stackcaliper.ca/api/v1/badges/pareto-leader.svg)](https://stackcaliper.ca/pricing-radar/)
[![Snapshot Freshness](https://stackcaliper.ca/api/v1/badges/snapshot-freshness.svg)](https://stackcaliper.ca/)
[![Guard Protected](https://stackcaliper.ca/api/v1/badges/guard-protected.svg)](https://stackcaliper.ca/docs/)
[![Best Value Model](https://stackcaliper.ca/api/v1/badges/best-value-model.svg)](https://stackcaliper.ca/pricing-radar/)
[![Node 24 CI Ready](https://stackcaliper.ca/api/v1/badges/node24-ci-ready.svg)](https://stackcaliper.ca/docs/)
[![Runtime EOL Shield](https://stackcaliper.ca/api/v1/badges/runtime-eol-shield.svg)](https://stackcaliper.ca/deprecations/)
[![AI Budget Caliper](https://stackcaliper.ca/api/v1/badges/ai-budget-caliper.svg)](https://stackcaliper.ca/pricing-radar/)
[![Dedup Feed Coverage](https://stackcaliper.ca/api/v1/badges/dedup-feed-coverage.svg)](https://stackcaliper.ca/)
[![Stack Risk Card](https://stackcaliper.ca/api/v1/badges/stack-risk-card.svg)](https://stackcaliper.ca/)

**StackCaliper** tracks 2,100+ deduplicated AI model benchmarks (Coding, Writing, Reasoning), cloud compute/GPU/storage SKUs, software End-of-Life dates, and actively exploited CVEs across 714 curated official feeds (CISA KEV, OSV, NVD, FIRST EPSS, 25+ cloud & AI vendors) with 1812 A3 SVG/JSON technical charts, Shared Team Workspaces, and PR Risk Score gates in CI across 800+ rules via `stackcaliper-guard`.

> **Install on GitHub Marketplace:** [StackCaliper PR Cost, CVE & EOL Guard Action](https://github.com/marketplace/actions/stackcaliper-pr-cost-cve-eol-guard)  
> **Full 12-Guide Manual (Synced 1:1 With Website /docs/):** [Read Step-by-Step Guides on GitHub Wiki](https://github.com/slader123456/stackcaliper/wiki)

## 1. Quickstart: 5-Minute GitHub Action

Create `.github/workflows/stackcaliper-guard.yml` in any repository:

```yaml
name: "StackCaliper PR Guard"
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
      - name: Fetch current repo code before running the check
        uses: actions/checkout@main

      - name: StackCaliper PR Cost, CVE & EOL Guard
        id: guard
        uses: slader123456/stackcaliper@latest
        with:
          target-path: "."
          output-format: "sarif"
          sarif-file: "stackcaliper.sarif"
          fail-on-findings: "true"

      - name: Upload SARIF report to GitHub Code Scanning
        if: always() && hashFiles('stackcaliper.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: "stackcaliper.sarif"
```

| Input | Default | Options | Purpose |
| :--- | :--- | :--- | :--- |
| `target-path` | `.` | Relative path or file | Folder or file to scan |
| `output-format` | `text` | text, json, or sarif | Output format written to stdout |
| `sarif-file` | `""` | Relative .sarif path | Optional SARIF 2.1.0 report file path |
| `fail-on-findings` | `true` | true or false | Exit non-zero when any error or warning exists |

| Output | Example Value | Purpose |
| :--- | :--- | :--- |
| `findings-count` | `3` | Total count of findings detected |
| `risk-score` | `45` | 0-100 risk score across vulnerabilities, sunsets, and spend drift |
| `raw-risk-score` | `45` | Uncapped sum of per-finding risk points before 100 ceiling |
| `risk-grade` | `D` | Risk letter grade (A clean through F critical) |
| `remediation-sla` | `Immediate (24h)` | Recommended remediation SLA window |
| `active-rules-checked` | `866` | Total built-in and live feed-compiled rules evaluated |
| `sarif-file` | `stackcaliper.sarif` | Written SARIF file path when sarif-file input is set |

Every workflow run emits an automatic Markdown PR Category Breakdown & per-finding Points table in the GitHub Job Summary. Pin evergreen floating tags (`@latest`, `@main`, or `@v1`) to receive automated rule and scanner updates without changing workflows, or pin an immutable `vX.Y.Z` tag / commit SHA for strict locked builds.

## 2. Clone & Run Locally (`stackcaliper-guard`) & Action Test Fixtures

Prerequisites: Git and the Cargo toolchain installed locally.

```bash
# Clone and build the standalone local scanner binary (zero source uploads)
git clone https://github.com/slader123456/stackcaliper.git
cargo build --release --manifest-path stackcaliper/rust-guard/Cargo.toml
./stackcaliper/rust-guard/target/release/stackcaliper-guard --version
./stackcaliper/rust-guard/target/release/stackcaliper-guard ./your-repo --format text --strict
./stackcaliper/rust-guard/target/release/stackcaliper-guard ./your-repo --format json --summary-markdown report.md
./stackcaliper/rust-guard/target/release/stackcaliper-guard ./your-repo --format sarif > stackcaliper.sarif
```

Supported flags: `--format text`, `--format json`, `--format sarif`, `--summary-markdown report.md`, `--strict`, `--version`, `--help`.

Verify Action triggers and clean baselines against the bundled fixtures:

```bash
# 1. Verify clean baseline exits 0 (Risk Score 0/100)
bash stackcaliper/examples/action_test_clean_baseline.sh

# 2. Verify full-spectrum CVE, EOL, Docker & AI cost triggers + SARIF 2.1.0
bash stackcaliper/examples/action_test_full_spectrum_triggers.sh

# 3. Optional: copy ready-made CI self-test workflow into any repository
cp stackcaliper/examples/test_stackcaliper_action.yml .github/workflows/test-stackcaliper-action.yml
```

## 3. Connect Your Editor via Remote MCP

Add `https://stackcaliper.ca/mcp` to Cursor, Claude Desktop, Windsurf, or VS Code Copilot (`Authorization: Bearer sc_live_*` required on tool calls):

```json
{
  "mcpServers": {
    "stackcaliper": {
      "url": "https://stackcaliper.ca/mcp",
      "headers": {
        "Authorization": "Bearer sc_live_your_key_here"
      }
    }
  }
}
```

Tools available: `query_sku_diffs`, `estimate_workload_cost`, `recommend_model_for_task`, `audit_cve_and_eol`, and `render_architecture_blueprint`.
All REST endpoints and MCP tools default to `CAD` (`?currency=USD|CAD|EUR|GBP|AUD|JPY`) and support 12 languages (`?lang=en|fr|es|de|pt|it|nl|ja|ko|zh|hi|ar`).

## 4. Authenticated REST API, Tenant Auditor & Examples

```bash
# 1. Benchmark lookup converted to CAD in your chosen language (Bearer key required)
curl -s -H "Authorization: Bearer sc_live_your_key_here" \
  "https://stackcaliper.ca/api/v1/benchmarks/recommend?task=coding&input_millions=25&output_millions=5&currency=CAD&lang=en&current_sku=claude-sonnet-4-6"

# 2. Paid key query filtering models by vision support and cost ceiling
curl -s -H "Authorization: Bearer sc_live_your_key_here" \
  "https://stackcaliper.ca/api/v1/catalog?attr.capabilities=vision&min_coding=70&max_output_price=15&currency=CAD"

# 3. Paid security query filtering actively exploited KEV items only
curl -s -H "Authorization: Bearer sc_live_your_key_here" \
  "https://stackcaliper.ca/api/v1/advisories?q=netscaler&min_epss=0.5&only_kev=true&currency=CAD"
```

Enterprise & Custom accounts can submit read-only sanitized manifests or zero-format `raw_text` CSV/TSV/CLI exports (raw secrets rejected with HTTP 400):

```bash
# 1. Submit sanitized read-only JSON inventory (zero secrets; rejects secrets with HTTP 400)
curl -s -X POST -H "Authorization: Bearer sc_live_your_enterprise_key" \
  -H "Content-Type: application/json" \
  -d '{"provider": "azure", "currency": "CAD", "resources": [{"service": "Azure Cobalt 100 ARM64 D4ps v6", "units": 4, "monthly_hours": 720}]}' \
  "https://stackcaliper.ca/api/v1/tenant/audit"

# 2. Or paste zero-format CSV, TSV, pipe table, or CLI output directly via raw_text
curl -s -X POST -H "Authorization: Bearer sc_live_your_enterprise_key" \
  -H "Content-Type: application/json" \
  -d '{"provider": "multi", "currency": "CAD", "raw_text": "provider,sku,monthly_spend_usd,runtime\\nazure,Azure AKS,280,Kubernetes 1.30\\naws,AWS EC2 Graviton4 c8g.2xlarge,340,Amazon Linux 2023"}' \
  "https://stackcaliper.ca/api/v1/tenant/audit"
```

- **12-Guide Official Wiki:** [https://github.com/slader123456/stackcaliper/wiki](https://github.com/slader123456/stackcaliper/wiki)
- **Runnable Code Examples ([`examples/`](https://github.com/slader123456/stackcaliper/tree/main/examples)):**
  - [`examples/python_client.py`](examples/python_client.py) (zero-dependency Python REST + MCP client)
  - [`examples/node_mcp_and_rest.mjs`](examples/node_mcp_and_rest.mjs) (Node 22+ native fetch client)
  - [`examples/curl_cookbook.sh`](examples/curl_cookbook.sh) (filtered queries, recommender, alerts, badges)
  - [`examples/github_workflow_sarif.yml`](examples/github_workflow_sarif.yml) (SARIF upload workflow)
  - [`examples/test_stackcaliper_action.yml`](examples/test_stackcaliper_action.yml), [`examples/action_test_clean_baseline.sh`](examples/action_test_clean_baseline.sh), [`examples/action_test_full_spectrum_triggers.sh`](examples/action_test_full_spectrum_triggers.sh)
- **Live Dashboard:** https://stackcaliper.ca
- **Cumulative Plans & Bundles:** https://stackcaliper.ca/plans/
- **API & CI Docs:** https://stackcaliper.ca/docs/
- **OpenAPI 3.1 Spec:** [`openapi.json`](openapi.json)
- **Atom Feed:** https://stackcaliper.ca/feed.xml
- **Report Bugs or Suggest Feeds:** [Open a GitHub Issue](https://github.com/slader123456/stackcaliper/issues)
