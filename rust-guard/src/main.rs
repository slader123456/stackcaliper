use std::env;
use std::path::PathBuf;
use std::process;

use stackcaliper_guard::{findings_to_json, findings_to_sarif, scan_repository, SCRIPT_VERSION};

fn print_help() {
    println!(
        "stackcaliper-guard {SCRIPT_VERSION}\nUsage: stackcaliper-guard <target-path> [--format text|json|sarif] [--strict]"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    let mut target: Option<String> = None;
    let mut format = String::from("text");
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

    match format.as_str() {
        "sarif" => println!("{}", findings_to_sarif(&findings)),
        "json" => println!("{}", findings_to_json(&findings)),
        _ => {
            if findings.is_empty() {
                println!("[PASS] StackCaliper Rust Guard found 0 issues.");
            } else {
                for f in &findings {
                    println!(
                        "[{}] {}:{} ({}) {} | Fix: {}",
                        f.level.to_uppercase(),
                        f.file_path,
                        f.line,
                        f.rule_id,
                        f.message,
                        f.remediation
                    );
                }
            }
        }
    }

    if strict && !findings.is_empty() {
        process::exit(1);
    }
}
