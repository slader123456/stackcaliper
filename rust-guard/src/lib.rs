//! StackCaliper zero-dependency static repository scanner for PR gates and local CLI checks.
//!
//! SCRIPT_VERSION = "1.1.0"
//! ROOT_CAUSE_HISTORY:
//! - RCH-RUST-GUARD-001: Python-only scanner required Python 3.11+ inside every target CI runner.
//!   Invariant: Compile a self-contained std-only Rust binary implementing full parity across SC-* rules and SARIF 2.1.0.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const SCRIPT_VERSION: &str = "1.1.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardFinding {
    pub rule_id: String,
    pub level: String,
    pub file_path: String,
    pub line: usize,
    pub message: String,
    pub remediation: String,
    pub estimated_monthly_savings_usd: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub short_description: &'static str,
}

pub const RULE_DESCRIPTORS: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SC-CF-001",
        name: "Legacy Wrangler TOML",
        short_description: "Migrate wrangler.toml to wrangler.jsonc.",
    },
    RuleDescriptor {
        id: "SC-CF-002",
        name: "Cloudflare Worker Safety",
        short_description: "Require valid JSONC, observability traces, and limits.cpu_ms.",
    },
    RuleDescriptor {
        id: "SC-PAY-001",
        name: "Sunsetting Payment Rail",
        short_description: "Replace sunsetting LemonSqueezy billing rail (ends March 31, 2027).",
    },
    RuleDescriptor {
        id: "SC-CI-001",
        name: "Deprecated GitHub CI Pin",
        short_description: "Upgrade retired GitHub runners or Node-16 actions.",
    },
    RuleDescriptor {
        id: "SC-AI-001",
        name: "Retired AI Model Identifier",
        short_description: "Replace retired or costly legacy LLM identifiers.",
    },
    RuleDescriptor {
        id: "SC-PY-001",
        name: "End-of-Life Python Version",
        short_description: "Upgrade Python version floor to >=3.11.",
    },
    RuleDescriptor {
        id: "SC-NODE-001",
        name: "End-of-Life Node.js Version",
        short_description: "Upgrade Node.js runtime to active LTS (>=22).",
    },
    RuleDescriptor {
        id: "SC-SEC-001",
        name: "Embedded Live Credential",
        short_description: "Remove hardcoded API keys, GitHub tokens, or private keys before push.",
    },
];

const SKIP_DIRS: &[&str] = &[
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "target",
    ".wrangler",
    "state",
];

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64, bool),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

#[derive(Debug)]
struct JsonErr {
    line: usize,
    msg: String,
}

impl fmt::Display for JsonErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (line {})", self.msg, self.line)
    }
}

/// Remove `//`, `/* */` comments and trailing commas outside string literals while preserving newlines.
pub fn strip_jsonc_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let n = bytes.len();
    let mut in_str = false;
    let mut escaped = false;

    while i < n {
        let ch = bytes[i];
        if in_str {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            no_comments.push(ch);
            i += 1;
        } else if ch == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
        } else if ch == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i < n {
                if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            if !closed {
                no_comments.extend_from_slice(b"/*");
            }
        } else {
            no_comments.push(ch);
            i += 1;
        }
    }

    let mut out = Vec::with_capacity(no_comments.len());
    let len = no_comments.len();
    let mut k = 0;
    in_str = false;
    escaped = false;
    while k < len {
        let ch = no_comments[k];
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_str = false;
            }
            k += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push(ch);
            k += 1;
            continue;
        }
        if ch == b',' {
            let mut j = k + 1;
            while j < len && matches!(no_comments[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if j < len && matches!(no_comments[j], b'}' | b']') {
                k += 1;
                continue;
            }
        }
        out.push(ch);
        k += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\n' => {
                    self.line += 1;
                    self.pos += 1;
                }
                _ => break,
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonVal, JsonErr> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(JsonErr {
                line: self.line,
                msg: "Unexpected trailing characters after JSON value".to_string(),
            });
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonVal, JsonErr> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(JsonErr {
                line: self.line,
                msg: "Unexpected end of JSON input".to_string(),
            });
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(JsonErr {
                line: self.line,
                msg: format!("Unexpected character '{}'", other as char),
            }),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, JsonErr> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonErr {
                line: self.line,
                msg: "Invalid JSON literal".to_string(),
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonErr> {
        self.pos += 1;
        let start = self.pos;
        let mut out = String::new();
        let mut plain_start = start;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&String::from_utf8_lossy(&self.bytes[plain_start..self.pos]));
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\n' {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Unterminated string literal".to_string(),
                });
            }
            if b == b'\\' {
                out.push_str(&String::from_utf8_lossy(&self.bytes[plain_start..self.pos]));
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(JsonErr {
                        line: self.line,
                        msg: "Unterminated escape sequence".to_string(),
                    });
                }
                let esc = self.bytes[self.pos];
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 >= self.bytes.len() {
                            return Err(JsonErr {
                                line: self.line,
                                msg: "Invalid unicode escape".to_string(),
                            });
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos + 1..self.pos + 5])
                            .map_err(|_| JsonErr {
                                line: self.line,
                                msg: "Invalid UTF-8 in escape".to_string(),
                            })?;
                        let cp = u32::from_str_radix(hex, 16).map_err(|_| JsonErr {
                            line: self.line,
                            msg: "Invalid hex in unicode escape".to_string(),
                        })?;
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                        self.pos += 4;
                    }
                    _ => {
                        return Err(JsonErr {
                            line: self.line,
                            msg: "Invalid string escape".to_string(),
                        });
                    }
                }
                self.pos += 1;
                plain_start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        Err(JsonErr {
            line: self.line,
            msg: "Unterminated string".to_string(),
        })
    }

    fn parse_number(&mut self) -> Result<JsonVal, JsonErr> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let mut has_digits = false;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            has_digits = true;
            self.pos += 1;
        }
        if !has_digits {
            return Err(JsonErr {
                line: self.line,
                msg: "Invalid JSON number".to_string(),
            });
        }
        let mut is_int = true;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            is_int = false;
            self.pos += 1;
            let mut frac_digits = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                frac_digits = true;
                self.pos += 1;
            }
            if !frac_digits {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Invalid decimal fraction".to_string(),
                });
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            is_int = false;
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let mut exp_digits = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                exp_digits = true;
                self.pos += 1;
            }
            if !exp_digits {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Invalid exponent".to_string(),
                });
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| JsonErr {
            line: self.line,
            msg: "Non-UTF8 number".to_string(),
        })?;
        let val: f64 = slice.parse().map_err(|_| JsonErr {
            line: self.line,
            msg: "Malformed number".to_string(),
        })?;
        Ok(JsonVal::Num(val, is_int))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, JsonErr> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Unterminated array".to_string(),
                });
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => {
                    return Err(JsonErr {
                        line: self.line,
                        msg: "Expected ',' or ']' in array".to_string(),
                    });
                }
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, JsonErr> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Expected string key in object".to_string(),
                });
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Expected ':' after object key".to_string(),
                });
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Unterminated object".to_string(),
                });
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => {
                    return Err(JsonErr {
                        line: self.line,
                        msg: "Expected ',' or '}' in object".to_string(),
                    });
                }
            }
        }
    }
}

fn check_wrangler_file(path: &Path, rel: &str, findings: &mut Vec<GuardFinding>) {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if fname == "wrangler.toml" {
        findings.push(GuardFinding {
            rule_id: "SC-CF-001".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Legacy wrangler.toml configuration detected; Cloudflare Workers schemas target wrangler.jsonc.".to_string(),
            remediation: "Migrate wrangler.toml to wrangler.jsonc with observability.traces.enabled=true and limits.cpu_ms.".to_string(),
            estimated_monthly_savings_usd: None,
        });
        return;
    }
    if fname != "wrangler.jsonc" && fname != "wrangler.json" {
        return;
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return,
    };
    let clean = if fname.ends_with(".jsonc") {
        strip_jsonc_comments(&raw)
    } else {
        raw
    };
    let parsed = match JsonParser::new(&clean).parse_root() {
        Ok(v) => v,
        Err(err) => {
            findings.push(GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: err.line.max(1),
                message: format!("Invalid JSON/JSONC syntax in {fname}: {}", err.msg),
                remediation: "Fix malformed JSONC syntax and validate against Wrangler configuration schema.".to_string(),
                estimated_monthly_savings_usd: None,
            });
            return;
        }
    };

    let obj = match parsed {
        JsonVal::Obj(m) => m,
        _ => {
            findings.push(GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: 1,
                message: format!("{fname} root must be a JSON object."),
                remediation: "Replace top-level config with a JSON object.".to_string(),
                estimated_monthly_savings_usd: None,
            });
            return;
        }
    };

    let obs_ok = match obj.get("observability") {
        Some(JsonVal::Obj(obs)) => {
            let enabled = matches!(obs.get("enabled"), Some(JsonVal::Bool(true)));
            let traces_enabled = match obs.get("traces") {
                Some(JsonVal::Obj(tr)) => matches!(tr.get("enabled"), Some(JsonVal::Bool(true))),
                _ => false,
            };
            enabled && traces_enabled
        }
        _ => false,
    };
    if !obs_ok {
        findings.push(GuardFinding {
            rule_id: "SC-CF-002".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Workers observability.enabled and observability.traces.enabled must both be true.".to_string(),
            remediation: "Set observability.enabled=true and observability.traces.enabled=true in wrangler.jsonc.".to_string(),
            estimated_monthly_savings_usd: None,
        });
    }

    let cpu_ok = match obj.get("limits") {
        Some(JsonVal::Obj(lim)) => match lim.get("cpu_ms") {
            Some(JsonVal::Num(val, true)) => {
                let iv = *val as i64;
                (1..=30_000).contains(&iv)
            }
            _ => false,
        },
        _ => false,
    };
    if !cpu_ok {
        findings.push(GuardFinding {
            rule_id: "SC-CF-002".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Missing or invalid limits.cpu_ms integer cap (1-30000) exposes Worker to runaway CPU billing loops.".to_string(),
            remediation: "Set limits.cpu_ms (for example 500) in wrangler.jsonc.".to_string(),
            estimated_monthly_savings_usd: None,
        });
    }
}

fn contains_eol_python_ver(line: &str) -> bool {
    let bytes = line.as_bytes();
    let needle = b"3.";
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 2] == needle {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            let next = bytes[i + 2];
            let after = bytes.get(i + 3).copied();
            let after_not_digit = !matches!(after, Some(b'0'..=b'9'));
            if prev_ok && next.is_ascii_digit() && after_not_digit {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_eol_node_ver(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    for ver in ["14", "16", "18", "21"] {
        for pat in [
            format!("node:{ver}"),
            format!("node-version: '{ver}'"),
            format!("node-version: \"{ver}\""),
            format!("node-version: {ver}"),
        ] {
            if lower.contains(&pat) {
                return true;
            }
        }
    }
    false
}

fn has_live_secret_pattern(line: &str) -> bool {
    // Detect AWS key id, GitHub PAT, OpenAI project key, or PEM private key header without embedding literal secrets.
    let bytes = line.as_bytes();
    let aws_prefix = *b"AKIA";
    for win in bytes.windows(20) {
        if win[..4] == aws_prefix && win[4..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
            return true;
        }
    }
    let gh_prefix = *b"ghp_";
    for win in bytes.windows(40) {
        if win[..4] == gh_prefix && win[4..].iter().all(|b| b.is_ascii_alphanumeric()) {
            return true;
        }
    }
    let oai_prefix = *b"sk-proj-";
    for win in bytes.windows(28) {
        if win[..8] == oai_prefix && win[8..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return true;
        }
    }
    let pem_marker = *b"BEGIN RSA PRIVATE";
    bytes.windows(pem_marker.len()).any(|w| w == pem_marker)
}

fn check_workflow_file(path: &Path, rel: &str, findings: &mut Vec<GuardFinding>) {
    let text = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return,
    };
    let legacy_runners = ["ubuntu-18.04", "ubuntu-20.04", "macos-12"];
    let legacy_actions = [
        "actions/checkout@v1",
        "actions/checkout@v2",
        "actions/checkout@v3",
        "actions/setup-python@v1",
        "actions/setup-python@v2",
        "actions/setup-python@v3",
        "actions/setup-node@v1",
        "actions/setup-node@v2",
    ];

    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let code_part = line.split(" #").next().unwrap_or(line);
        if legacy_runners.iter().any(|r| code_part.contains(r)) {
            findings.push(GuardFinding {
                rule_id: "SC-CI-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Retired GitHub runner image detected (ubuntu-18.04, ubuntu-20.04, or macos-12).".to_string(),
                remediation: "Upgrade runs-on to ubuntu-24.04.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if legacy_actions.iter().any(|a| code_part.contains(a)) {
            findings.push(GuardFinding {
                rule_id: "SC-CI-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Deprecated legacy GitHub Action tag detected (Node 12/16 runtime sunset).".to_string(),
                remediation: "Upgrade to v4+ action tags or pinned commit SHAs.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if code_part.contains("python-version") && contains_eol_python_ver(code_part) {
            findings.push(GuardFinding {
                rule_id: "SC-PY-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "End-of-life Python version (<3.10) configured in GitHub workflow.".to_string(),
                remediation: "Upgrade python-version to '3.14' or '3.13'.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if contains_eol_node_ver(code_part) {
            findings.push(GuardFinding {
                rule_id: "SC-NODE-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "End-of-life Node.js version configured in GitHub workflow.".to_string(),
                remediation: "Upgrade node-version to '22' or '24'.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if has_live_secret_pattern(code_part) {
            findings.push(GuardFinding {
                rule_id: "SC-SEC-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Hardcoded credential pattern detected in workflow file.".to_string(),
                remediation: "Move secrets into GitHub Repository Secrets and reference via ${{ secrets.* }}.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
    }
}

fn check_manifest_or_code_file(path: &Path, rel: &str, findings: &mut Vec<GuardFinding>) {
    if rel == "src/stackcaliper/guard/scanner.py"
        || rel == "rust-guard/src/lib.rs"
        || rel == "edge/generated_snapshot.mjs"
    {
        return;
    }
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let text = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return,
    };

    let legacy_mor_pkg = ["lemon", "squeezy"].concat();
    let legacy_mor_host = ["api.", "lemonsqueezy.com"].concat();
    let retired_models = [
        ["gpt-", "3.5-turbo"].concat(),
        ["text-davinci-", "003"].concat(),
        ["claude-", "2.0"].concat(),
        ["claude-", "2.1"].concat(),
        ["claude-instant-", "1.2"].concat(),
    ];

    let is_manifest = matches!(
        fname,
        "pyproject.toml"
            | "package.json"
            | "requirements.txt"
            | "requirements-dev.txt"
            | "Cargo.toml"
            | ".python-version"
            | ".nvmrc"
            | "Dockerfile"
    );

    if is_manifest {
        for (idx, line) in text.lines().enumerate() {
            let lineno = idx + 1;
            let lower = line.to_ascii_lowercase();
            if lower.contains(&legacy_mor_pkg) {
                findings.push(GuardFinding {
                    rule_id: "SC-PAY-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Sunsetting Merchant of Record dependency detected (terminates March 31, 2027).".to_string(),
                    remediation: "Migrate billing integration to Polar.sh or Stripe Managed Payments.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if ((fname == "pyproject.toml" && lower.contains("requires-python"))
                || (fname.starts_with("requirements") && lower.contains("python"))
                || fname == ".python-version"
                || (fname == "Dockerfile" && lower.contains("python:3.")))
                && contains_eol_python_ver(line)
            {
                findings.push(GuardFinding {
                    rule_id: "SC-PY-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Python floor (<3.10) declared in manifest.".to_string(),
                    remediation: "Raise Python version floor to >=3.11.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if (fname == ".nvmrc" && matches!(line.trim(), "14" | "16" | "18" | "21"))
                || (fname == "Dockerfile" && contains_eol_node_ver(line))
            {
                findings.push(GuardFinding {
                    rule_id: "SC-NODE-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Node.js runtime referenced in manifest.".to_string(),
                    remediation: "Upgrade Node.js runtime to active LTS (>=22).".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if has_live_secret_pattern(line) {
                findings.push(GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Hardcoded credential pattern detected in manifest.".to_string(),
                    remediation: "Remove secret from committed file and rotate immediately.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
        }
        return;
    }

    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(ext, "py" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "rs" | "go") {
        for (idx, line) in text.lines().enumerate() {
            let lineno = idx + 1;
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            if line.to_ascii_lowercase().contains(&legacy_mor_host) {
                findings.push(GuardFinding {
                    rule_id: "SC-PAY-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Sunsetting LemonSqueezy API endpoint referenced in code.".to_string(),
                    remediation: "Migrate billing API endpoints to Polar.sh or Stripe Managed Payments.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if retired_models.iter().any(|m| line.contains(m)) {
                findings.push(GuardFinding {
                    rule_id: "SC-AI-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Retired or legacy high-cost AI model identifier referenced in code.".to_string(),
                    remediation: "Migrate to deepseek-v3, gpt-4.1-mini, or gemini-2.5-flash (see StackCaliper benchmarks).".to_string(),
                    estimated_monthly_savings_usd: Some(42),
                });
            }
            if has_live_secret_pattern(line) {
                findings.push(GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Hardcoded credential pattern detected in source code.".to_string(),
                    remediation: "Load secret from environment variables or Cloudflare secret bindings.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
        }
    }
}

fn collect_files_sorted(root: &Path, current: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(current)?
        .filter_map(|res| res.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        let rel = match path.strip_prefix(root) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let parts: Vec<&str> = rel.iter().filter_map(|p| p.to_str()).collect();
        if parts.iter().any(|p| SKIP_DIRS.contains(p)) {
            continue;
        }
        if matches!(parts.first().copied(), Some("tests" | "docs" | "public_repo")) {
            continue;
        }
        if parts.len() >= 2 && parts[0] == "data" && parts[1] == "seeds" {
            continue;
        }
        if path.is_dir() {
            collect_files_sorted(root, &path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Scan a directory tree or single file cleanly and return sorted findings.
pub fn scan_repository(target: &Path) -> io::Result<Vec<GuardFinding>> {
    if !target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Guard target path does not exist: {}", target.display()),
        ));
    }
    let root = target.canonicalize()?;
    let mut findings = Vec::new();

    if root.is_file() {
        let rel = root.file_name().and_then(|s| s.to_str()).unwrap_or("target");
        let ext = root.extension().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(rel, "wrangler.toml" | "wrangler.jsonc" | "wrangler.json") {
            check_wrangler_file(&root, rel, &mut findings);
        } else if matches!(ext, "yml" | "yaml") {
            check_workflow_file(&root, rel, &mut findings);
        } else {
            check_manifest_or_code_file(&root, rel, &mut findings);
        }
    } else {
        let mut files = Vec::new();
        collect_files_sorted(&root, &root, &mut files)?;
        for path in files {
            let rel_path = match path.strip_prefix(&root) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let rel = rel_path.to_string_lossy().replace('\\', "/");
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(fname, "wrangler.toml" | "wrangler.jsonc" | "wrangler.json") {
                check_wrangler_file(&path, &rel, &mut findings);
            } else if rel.starts_with(".github/workflows/") && matches!(ext, "yml" | "yaml") {
                check_workflow_file(&path, &rel, &mut findings);
            } else {
                check_manifest_or_code_file(&path, &rel, &mut findings);
            }
        }
    }

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    Ok(findings)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn findings_to_json(findings: &[GuardFinding]) -> String {
    let mut items = Vec::with_capacity(findings.len());
    for f in findings {
        let savings = match f.estimated_monthly_savings_usd {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        items.push(format!(
            concat!(
                "    {{\n",
                "      \"estimated_monthly_savings_usd\": {},\n",
                "      \"file_path\": {},\n",
                "      \"level\": {},\n",
                "      \"line\": {},\n",
                "      \"message\": {},\n",
                "      \"remediation\": {},\n",
                "      \"rule_id\": {}\n",
                "    }}"
            ),
            savings,
            json_escape(&f.file_path),
            json_escape(&f.level),
            f.line,
            json_escape(&f.message),
            json_escape(&f.remediation),
            json_escape(&f.rule_id),
        ));
    }
    format!(
        "{{\n  \"count\": {},\n  \"findings\": [\n{}\n  ]\n}}",
        findings.len(),
        items.join(",\n")
    )
}

pub fn findings_to_sarif(findings: &[GuardFinding]) -> String {
    let rules_json: Vec<String> = RULE_DESCRIPTORS
        .iter()
        .map(|r| {
            format!(
                concat!(
                    "            {{\n",
                    "              \"id\": {},\n",
                    "              \"name\": {},\n",
                    "              \"shortDescription\": {{ \"text\": {} }}\n",
                    "            }}"
                ),
                json_escape(r.id),
                json_escape(r.name),
                json_escape(r.short_description),
            )
        })
        .collect();

    let results_json: Vec<String> = findings
        .iter()
        .map(|f| {
            let msg = format!("{} Remediation: {}", f.message, f.remediation);
            format!(
                concat!(
                    "        {{\n",
                    "          \"ruleId\": {},\n",
                    "          \"level\": {},\n",
                    "          \"message\": {{ \"text\": {} }},\n",
                    "          \"locations\": [\n",
                    "            {{\n",
                    "              \"physicalLocation\": {{\n",
                    "                \"artifactLocation\": {{ \"uri\": {} }},\n",
                    "                \"region\": {{ \"startLine\": {} }}\n",
                    "              }}\n",
                    "            }}\n",
                    "          ]\n",
                    "        }}"
                ),
                json_escape(&f.rule_id),
                json_escape(&f.level),
                json_escape(&msg),
                json_escape(&f.file_path),
                f.line.max(1),
            )
        })
        .collect();

    format!(
        concat!(
            "{{\n",
            "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n",
            "  \"version\": \"2.1.0\",\n",
            "  \"runs\": [\n",
            "    {{\n",
            "      \"tool\": {{\n",
            "        \"driver\": {{\n",
            "          \"name\": \"StackCaliper PR Cost & Deprecation Guard\",\n",
            "          \"version\": {},\n",
            "          \"rules\": [\n",
            "{}\n",
            "          ]\n",
            "        }}\n",
            "      }},\n",
            "      \"results\": [\n",
            "{}\n",
            "      ]\n",
            "    }}\n",
            "  ]\n",
            "}}"
        ),
        json_escape(SCRIPT_VERSION),
        rules_json.join(",\n"),
        results_json.join(",\n"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sc_rust_guard_{label}_{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn strip_jsonc_trailing_commas_and_comments_preserves_lines() {
        let raw = "{\n  // comment\n  \"a\": [1, 2,],\n  \"url\": \"https://x.dev/a//b\",\n}\n";
        let clean = strip_jsonc_comments(raw);
        let parsed = JsonParser::new(&clean).parse_root().expect("valid jsonc");
        match parsed {
            JsonVal::Obj(map) => {
                assert!(map.contains_key("a"));
                assert_eq!(map.get("url"), Some(&JsonVal::Str("https://x.dev/a//b".to_string())));
            }
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn detects_legacy_configs_eol_and_credentials_and_emits_sarif() {
        let dir = make_temp_dir("detects");
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(dir.join("wrangler.toml"), "name = \"legacy\"\n").unwrap();
        fs::write(dir.join("pyproject.toml"), "requires-python = \">=3.9\"\n[project]\ndependencies = [\"lemonsqueezy\"]\n").unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  b:\n    runs-on: ubuntu-20.04\n    steps:\n      - uses: actions/checkout@v2\n      - with:\n          node-version: '18'\n",
        )
        .unwrap();
        let cred = ["sk", "-proj-", "1234567890abcdef1234567890"].concat();
        let retired = ["gpt-", "3.5-turbo"].concat();
        fs::write(dir.join("app.py"), format!("M = \"{retired}\"\nK = \"{cred}\"\n")).unwrap();

        let findings = scan_repository(&dir).expect("scan succeeds");
        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for req in ["SC-CF-001", "SC-PAY-001", "SC-PY-001", "SC-CI-001", "SC-NODE-001", "SC-AI-001", "SC-SEC-001"] {
            assert!(rules.contains(&req), "missing rule {req} in {rules:?}");
        }
        let sarif = findings_to_sarif(&findings);
        assert!(sarif.contains("StackCaliper PR Cost & Deprecation Guard"));
        assert!(sarif.contains("\"rules\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_target_returns_not_found() {
        let res = scan_repository(Path::new("/tmp/stackcaliper_does_not_exist_12345"));
        assert!(res.is_err());
    }

    #[test]
    fn valid_wrangler_jsonc_with_trailing_commas_passes_cleanly() {
        let dir = make_temp_dir("valid_jsonc");
        fs::write(
            dir.join("wrangler.jsonc"),
            "{\n  // trailing commas OK\n  \"limits\": { \"cpu_ms\": 500, },\n  \"observability\": { \"enabled\": true, \"traces\": { \"enabled\": true, }, },\n}\n",
        )
        .unwrap();
        let findings = scan_repository(&dir).expect("scan ok");
        assert!(findings.is_empty(), "expected 0 findings, got {findings:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
