use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use stackcaliper_guard::{
    compute_risk_summary, finding_points, findings_to_json, findings_to_markdown, findings_to_sarif,
    scan_repository, SCRIPT_VERSION,
};

fn print_help() {
    println!(
        "stackcaliper-guard {SCRIPT_VERSION}\nUsage: stackcaliper-guard <target-path> [--format text|json|sarif] [--strict] [--summary-markdown <path>] [--version]"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("stackcaliper-guard {SCRIPT_VERSION}");
        return;
    }

    let mut target: Option<String> = None;
    let mut format = String::from("text");
    let mut summary_md: Option<PathBuf> = None;
    let mut strict = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--strict" => strict = true,
            "--format" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("[ERROR] --format requires one of: text, json, sarif");
                    process::exit(2);
                }
                format = args[i].clone();
            }
            val if val.starts_with("--format=") => {
                format = val.trim_start_matches("--format=").to_string();
            }
            "--summary-markdown" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("[ERROR] --summary-markdown requires a file path");
                    process::exit(2);
                }
                summary_md = Some(PathBuf::from(&args[i]));
            }
            val if val.starts_with("--summary-markdown=") => {
                summary_md = Some(PathBuf::from(val.trim_start_matches("--summary-markdown=")));
            }
            val if val.starts_with('-') => {
                eprintln!("[ERROR] Unknown flag: {val}");
                process::exit(2);
            }
            val => {
                if target.is_none() {
                    target = Some(val.to_string());
                } else {
                    eprintln!("[ERROR] Unexpected positional argument: {val}");
                    process::exit(2);
                }
            }
        }
        i += 1;
    }

    if !matches!(format.as_str(), "text" | "json" | "sarif") {
        eprintln!("[ERROR] Invalid format '{format}'. Expected text, json, or sarif.");
        process::exit(2);
    }

    let target_path = PathBuf::from(target.unwrap_or_else(|| ".".to_string()));
    let findings = match scan_repository(&target_path) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("[ERROR] {err}");
            process::exit(2);
        }
    };

    if let Some(md_path) = summary_md {
        let md = findings_to_markdown(&findings);
        if let Err(err) = fs::write(&md_path, md) {
            eprintln!("[ERROR] Failed writing Markdown summary to {}: {err}", md_path.display());
            process::exit(2);
        }
    }

    let summary = compute_risk_summary(&findings);
    match format.as_str() {
        "sarif" => println!("{}", findings_to_sarif(&findings)),
        "json" => println!("{}", findings_to_json(&findings)),
        _ => {
            if findings.is_empty() {
                println!(
                    "[PASS] StackCaliper Guard checked {} rules and found 0 issues. Risk Score: {}/100 (Raw: {}, Grade {}) | SLA: {}",
                    summary.active_rules_checked,
                    summary.risk_score,
                    summary.raw_score,
                    summary.risk_grade,
                    summary.remediation_sla
                );
            } else {
                for f in &findings {
                    let pts = finding_points(&f.level);
                    println!(
                        "[{} +{}pts] {}:{} ({}) {} | Fix: {}",
                        f.level.to_ascii_uppercase(),
                        pts,
                        f.file_path,
                        f.line,
                        f.rule_id,
                        f.message,
                        f.remediation
                    );
                }
                println!(
                    "Summary: {} findings across {} rules | Risk Score: {}/100 (Raw: {}, Grade {}) | Formula: {} | Remediation SLA: {}",
                    summary.count,
                    summary.active_rules_checked,
                    summary.risk_score,
                    summary.raw_score,
                    summary.risk_grade,
                    summary.formula,
                    summary.remediation_sla
                );
            }
        }
    }

    if strict && !findings.is_empty() {
        process::exit(1);
    }
}
