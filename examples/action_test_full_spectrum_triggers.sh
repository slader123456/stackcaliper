#!/usr/bin/env bash
# Full-spectrum trigger verification for stackcaliper-guard across deprecated models, EOL Dockerfiles, CVEs, and leaked tokens.
set -euo pipefail

ROOT_REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
export PATH="${HOME}/.cargo/bin:/usr/share/rust/.cargo/bin:/usr/local/cargo/bin:${PATH}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

cargo build --release --manifest-path "${ROOT_REPO}/rust-guard/Cargo.toml" --quiet
BIN="${ROOT_REPO}/rust-guard/target/release/stackcaliper-guard"

cat > "${WORK_DIR}/Dockerfile" <<'DOCKER'
FROM node:18-alpine
WORKDIR /app
DOCKER
cat > "${WORK_DIR}/requirements.txt" <<'REQ'
urllib3==1.26.4
cryptography==39.0.0
REQ
cat > "${WORK_DIR}/app.py" <<'APP'
MODEL = "gpt-3.5-turbo"
SECRET_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"
APP

set +e
"${BIN}" "${WORK_DIR}" --strict --format json --summary-markdown "${WORK_DIR}/summary.md" > "${WORK_DIR}/report.json"
RC=$?
set -e
test "${RC}" -ne 0
"${BIN}" "${WORK_DIR}" --format sarif > "${WORK_DIR}/report.sarif" || true

python3 - "${WORK_DIR}/report.json" "${WORK_DIR}/summary.md" "${WORK_DIR}/report.sarif" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
md = open(sys.argv[2], encoding="utf-8").read()
sarif = json.load(open(sys.argv[3], encoding="utf-8"))
assert rep.get("count", 0) >= 3, f"Expected >= 3 findings, got {rep}"
assert rep.get("risk_score", 0) > 0, f"Expected positive risk score, got {rep}"
assert "Risk Score" in md and "### Category Breakdown" in md and "### Findings & Per-Finding Points" in md, "Summary markdown incomplete"
assert sarif.get("version") == "2.1.0" and len(sarif.get("runs", [{}])[0].get("results", [])) >= 3
print(f"[PASS] Full-spectrum triggers verified: {rep['count']} findings, score={rep['risk_score']}/100 ({rep['risk_grade']}), SARIF valid.")
PY
