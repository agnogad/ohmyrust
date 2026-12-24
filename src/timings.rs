use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::{ArgCursor, OutputMode, StrictMode, cli_error, required_value};
use crate::deps::{cargo_paths, find_duplicate_crates};
use crate::fs_util::{resolve_cwd, run_command_with_timeout};
use crate::json::{JsonValue, parse_json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingsAction {
    InspectOnly,
    RunBuild,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TimingsOptions {
    pub top: usize,
    pub threshold_secs: f64,
}

impl Default for TimingsOptions {
    fn default() -> Self {
        Self {
            top: 15,
            threshold_secs: 0.0,
        }
    }
}

impl TimingsOptions {
    pub fn validate(&self) -> Result<(), String> {
        if self.top == 0 {
            return Err("--top must be a positive integer".to_owned());
        }
        if !self.threshold_secs.is_finite() || self.threshold_secs < 0.0 {
            return Err("--threshold-secs must be a non-negative finite number".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct CrateTiming {
    pub name: String,
    pub duration_secs: f64,
}

#[derive(Debug, Clone)]
pub struct TimingsReport {
    pub status: String,
    pub exit_code: i32,
    pub cwd: PathBuf,
    pub report_path: Option<PathBuf>,
    pub slowest_crates: Vec<CrateTiming>,
    pub note: Option<String>,
}

fn cargo_timing_dir(cwd: &Path) -> PathBuf {
    cargo_paths(cwd).target_directory.join("cargo-timings")
}

fn find_latest_timing_html(dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("cargo-timing") || !name_str.ends_with(".html") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && let Ok(mtime) = meta.modified()
        {
            match &best {
                Some((prev, _)) if mtime <= *prev => {}
                _ => best = Some((mtime, path)),
            }
        }
    }
    best.map(|(_, p)| p)
}

/// Extract and aggregate crate timing entries from `cargo build --timings` HTML (`UNIT_DATA` JSON array).
pub fn parse_timing_html(html: &str) -> Vec<CrateTiming> {
    parse_timing_html_with_options(html, &TimingsOptions::default())
}

pub fn parse_timing_html_with_options(html: &str, options: &TimingsOptions) -> Vec<CrateTiming> {
    let mut results: Vec<CrateTiming> = crate_totals(html, StrictMode::Normal)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, total)| CrateTiming {
            name,
            duration_secs: (total * 100.0).round() / 100.0,
        })
        .collect();

    results.retain(|c| c.duration_secs >= options.threshold_secs);
    results.sort_by(|a, b| b.duration_secs.total_cmp(&a.duration_secs));
    results.truncate(options.top);
    results
}

// Existing single-report inspection can salvage partial data. A comparison
// needs both complete reports to avoid inventing improvements or regressions.
fn crate_totals(html: &str, mode: StrictMode) -> Option<BTreeMap<String, f64>> {
    let strict = mode == StrictMode::Strict;
    let rest = html.split_once("UNIT_DATA")?.1;
    let slice = &rest[rest.find('[')?..];
    let end = match find_json_array_end(slice) {
        Some(end) => end,
        None if strict => return None,
        None => slice.len(),
    };
    let array_src = &slice[..end];

    let mut totals: BTreeMap<String, f64> = BTreeMap::new();
    if let Ok(JsonValue::Array(items)) = parse_json(array_src) {
        for item in items {
            let obj = item.as_object();
            let name = obj.and_then(|o| o.get("name")).and_then(JsonValue::as_str);
            let dur = match obj.and_then(|o| o.get("duration")) {
                Some(JsonValue::Number(n)) => Some(*n),
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "build timing durations are display-only f64 seconds"
                )]
                Some(JsonValue::Integer(i)) => Some(*i as f64),
                _ => None,
            };
            if let (Some(name), Some(d)) = (name, dur) {
                if strict && (!d.is_finite() || d < 0.0) {
                    return None;
                }
                *totals.entry(name.to_owned()).or_insert(0.0) += d;
            } else if strict {
                return None;
            }
        }
    } else if strict {
        return None;
    } else {
        for chunk in array_src.split('{').skip(1) {
            let name = extract_json_str_field(chunk, "\"name\"");
            let dur = extract_json_num_field(chunk, "\"duration\"");
            if let (Some(n), Some(d)) = (name, dur) {
                *totals.entry(n).or_insert(0.0) += d;
            }
        }
    }

    Some(totals)
}

fn find_json_array_end(slice: &str) -> Option<usize> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in slice.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '[' => depth += 1,
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_json_str_field(chunk: &str, key: &str) -> Option<String> {
    let pos = chunk.find(key)?;
    let after = chunk[pos + key.len()..].trim_start();
    let after_colon = after.strip_prefix(':')?.trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let mut escaped = false;
    for (idx, ch) in after_quote.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(after_quote[..idx].to_owned());
        }
    }
    None
}

fn extract_json_num_field(chunk: &str, key: &str) -> Option<f64> {
    let pos = chunk.find(key)?;
    let after = chunk[pos + key.len()..].trim_start();
    let after_colon = after.strip_prefix(':')?.trim_start();
    let num_str: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
        .collect();
    num_str.parse::<f64>().ok()
}

pub fn analyze_timings(cwd_opt: Option<&Path>, action: TimingsAction) -> TimingsReport {
    analyze_timings_with_options(cwd_opt, action, &TimingsOptions::default())
}

pub fn analyze_timings_with_options(
    cwd_opt: Option<&Path>,
    action: TimingsAction,
    options: &TimingsOptions,
) -> TimingsReport {
    let cwd = resolve_cwd(cwd_opt);
    if !cwd.join("Cargo.toml").exists() {
        return TimingsReport {
            status: "fail".to_owned(),
            exit_code: 2,
            cwd,
            report_path: None,
            slowest_crates: Vec::new(),
            note: Some("No Cargo.toml found in target directory.".to_owned()),
        };
    }

    if action == TimingsAction::RunBuild {
        match run_command_with_timeout(
            "cargo",
            &["build", "--timings"],
            Some(&cwd),
            Duration::from_secs(180),
        ) {
            Ok(res) if res.exit_code != 0 => {
                return TimingsReport {
                    status: "fail".to_owned(),
                    exit_code: 2,
                    cwd,
                    report_path: None,
                    slowest_crates: Vec::new(),
                    note: Some(format!(
                        "cargo build --timings failed (exit {})",
                        res.exit_code
                    )),
                };
            }
            Err(err) => {
                return TimingsReport {
                    status: "fail".to_owned(),
                    exit_code: 2,
                    cwd,
                    report_path: None,
                    slowest_crates: Vec::new(),
                    note: Some(err.to_string()),
                };
            }
            Ok(_) => {}
        }
    }

    let timing_dir = cargo_timing_dir(&cwd);
    let Some(report_path) = find_latest_timing_html(&timing_dir) else {
        return TimingsReport {
            status: "ok".to_owned(),
            exit_code: 0,
            cwd,
            report_path: None,
            slowest_crates: Vec::new(),
            note: Some(format!(
                "No timing report found in {}. Run `ohmyrust timings --run` to generate one.",
                timing_dir.display()
            )),
        };
    };

    let html = fs::read_to_string(&report_path).unwrap_or_default();
    let slowest_crates = parse_timing_html_with_options(&html, options);
    let duplicates = find_duplicate_crates(&cwd);
    let overlap_note = if !duplicates.is_empty() && !slowest_crates.is_empty() {
        let dup_names: Vec<&str> = duplicates.iter().map(|d| d.name.as_str()).collect();
        let slow_dups: Vec<&str> = slowest_crates
            .iter()
            .filter(|c| dup_names.contains(&c.name.as_str()))
            .map(|c| c.name.as_str())
            .collect();
        if slow_dups.is_empty() {
            None
        } else {
            Some(format!(
                "Duplicate versions detected in slow crates ({}); consider cargo-hakari or feature unification.",
                slow_dups.join(", ")
            ))
        }
    } else {
        None
    };

    TimingsReport {
        status: "ok".to_owned(),
        exit_code: 0,
        cwd,
        report_path: Some(report_path),
        slowest_crates,
        note: overlap_note,
    }
}

impl TimingsReport {
    pub fn to_json(&self) -> JsonValue {
        let crates_json: Vec<JsonValue> = self
            .slowest_crates
            .iter()
            .map(|c| {
                JsonValue::from_pairs(vec![
                    ("name", JsonValue::String(c.name.clone())),
                    ("duration_secs", JsonValue::Number(c.duration_secs)),
                ])
            })
            .collect();

        JsonValue::from_pairs(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            (
                "cwd",
                JsonValue::String(self.cwd.to_string_lossy().into_owned()),
            ),
            (
                "report_path",
                match &self.report_path {
                    Some(p) => JsonValue::String(p.to_string_lossy().into_owned()),
                    None => JsonValue::Null,
                },
            ),
            ("slowest_crates", JsonValue::Array(crates_json)),
            (
                "note",
                match &self.note {
                    Some(n) => JsonValue::String(n.clone()),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

mod diff;
mod history;

const USAGE: &str = "Usage: ohmyrust timings [--cwd <dir>] [--run] [--top <N>] [--threshold-secs <S>] [--json]
       ohmyrust timings --diff <base.html> <head.html> [--max-regression-pct <N>] [--cwd <dir>] [--json]
       ohmyrust timings --record [--cwd <dir>] [--json]
       ohmyrust timings --trend [--limit <N>] [--cwd <dir>] [--json]";

pub fn run_cli(args: &[String]) -> i32 {
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--record" | "--trend"))
    {
        return crate::cli::case_command_output(args, USAGE, history::run);
    }
    if args
        .iter()
        .any(|arg| arg == "--diff" || arg.starts_with("--max-regression-pct"))
    {
        return crate::cli::case_command_output(args, USAGE, diff::run);
    }
    let mut cwd_arg: Option<PathBuf> = None;
    let mut mode = if args.iter().any(|a| a == "--json") {
        OutputMode::Json
    } else {
        OutputMode::Human
    };
    let mut action = TimingsAction::InspectOnly;
    let mut options = TimingsOptions::default();
    let mut cur = ArgCursor::new(args);
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!("{USAGE}");
            return 0;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else if arg == "--run" {
            action = TimingsAction::RunBuild;
        } else {
            match required_value(&mut cur, arg, "--cwd") {
                Ok(Some(val)) => {
                    cwd_arg = Some(PathBuf::from(val));
                    continue;
                }
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            match required_value(&mut cur, arg, "--top") {
                Ok(Some(val)) => match val.parse::<usize>() {
                    Ok(top) if top >= 1 => {
                        options.top = top;
                        continue;
                    }
                    _ => return cli_error(mode, "--top must be a positive integer"),
                },
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            match required_value(&mut cur, arg, "--threshold-secs") {
                Ok(Some(val)) => match val.parse::<f64>() {
                    Ok(threshold) if threshold.is_finite() && threshold >= 0.0 => {
                        options.threshold_secs = threshold;
                        continue;
                    }
                    _ => {
                        return cli_error(
                            mode,
                            "--threshold-secs must be a non-negative finite number",
                        );
                    }
                },
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            return cli_error(mode, &format!("Unexpected argument '{arg}'"));
        }
    }

    let report = analyze_timings_with_options(cwd_arg.as_deref(), action, &options);
    match mode {
        OutputMode::Json => println!("{}", report.to_json().to_pretty_string()),
        OutputMode::Human => {
            println!(
                "ohmyrust timings — {} ({})",
                report.status.to_uppercase(),
                report.cwd.display()
            );
            if let Some(p) = &report.report_path {
                println!("  Report: {}", p.display());
            }
            for c in &report.slowest_crates {
                println!("  - {:<28} {:.2}s", c.name, c.duration_secs);
            }
            if let Some(note) = &report.note {
                println!("  * {note}");
            }
        }
    }

    report.exit_code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_timing_html_handles_brackets_in_strings_and_scientific_notation() {
        let html = r#"<script>const UNIT_DATA = [{"name": "a];b", "duration": 1.5e-1}, {"name": "c", "duration": 2.0}];</script>"#;
        let parsed = parse_timing_html(html);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "c");
        assert_eq!(parsed[1].name, "a];b");
        assert!((parsed[1].duration_secs - 0.15).abs() < 0.001);
        assert_eq!(
            extract_json_num_field(r#""duration": 1.5e-2"#, "\"duration\""),
            Some(0.015)
        );
    }

    #[test]
    fn parse_timing_html_applies_top_and_threshold_filters() {
        let html = r#"<script>const UNIT_DATA = [{"name": "a", "duration": 3.0}, {"name": "b", "duration": 2.0}, {"name": "c", "duration": 1.0}, {"name": "d", "duration": 0.5}];</script>"#;
        let parsed = parse_timing_html_with_options(
            html,
            &TimingsOptions {
                top: 2,
                threshold_secs: 1.0,
            },
        );
        assert_eq!(
            parsed.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );

        let parsed = parse_timing_html_with_options(
            html,
            &TimingsOptions {
                top: 15,
                threshold_secs: 2.0,
            },
        );
        assert_eq!(
            parsed.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
    }

    #[test]
    fn timings_options_reject_invalid_values() {
        assert!(
            TimingsOptions {
                top: 0,
                threshold_secs: 0.0,
            }
            .validate()
            .is_err()
        );
        for threshold_secs in [-1.0, f64::NAN, f64::INFINITY] {
            assert!(
                TimingsOptions {
                    top: 1,
                    threshold_secs,
                }
                .validate()
                .is_err()
            );
        }
        assert!(TimingsOptions::default().validate().is_ok());
    }
}
