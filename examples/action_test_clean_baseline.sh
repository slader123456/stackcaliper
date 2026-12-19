#!/usr/bin/env bash
# End-to-end clean baseline smoke test for stackcaliper-guard (expects exit 0 and 0 findings).
set -euo pipefail

ROOT_REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
export PATH="${HOME}/.cargo/bin:/usr/share/rust/.cargo/bin:/usr/local/cargo/bin:${PATH}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

cargo build --release --manifest-path "${ROOT_REPO}/rust-guard/Cargo.toml" --quiet
BIN="${ROOT_REPO}/rust-guard/target/release/stackcaliper-guard"

mkdir -p "${WORK_DIR}/src"
cat > "${WORK_DIR}/Dockerfile" <<'DOCKER'
FROM python:3.14-slim-bookworm
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
DOCKER
cat > "${WORK_DIR}/requirements.txt" <<'REQ'
urllib3>=2.6.3
cryptography>=44.0.0
REQ

"${BIN}" "${WORK_DIR}" --strict --format json > "${WORK_DIR}/report.json"
python3 - "${WORK_DIR}/report.json" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
assert rep.get("count") == 0, f"Expected 0 findings on clean baseline, got {rep}"
assert rep.get("risk_score") == 0, f"Expected risk_score 0, got {rep}"
assert int(rep.get("active_rules_checked", 0)) > 500, f"Expected >500 active rules, got {rep.get('active_rules_checked')}"
print(f"[PASS] Clean baseline verified: 0 findings across {rep.get('active_rules_checked')} active rules.")
PY
