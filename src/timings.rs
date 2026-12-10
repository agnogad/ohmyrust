use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::{ArgCursor, OutputMode, cli_error, required_value};
use crate::deps::find_duplicate_crates;
use crate::fs_util::{resolve_cwd, run_command_with_timeout};
use crate::json::{JsonValue, parse_json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingsAction {
    InspectOnly,
    RunBuild,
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

fn find_latest_timing_html(cwd: &Path) -> Option<PathBuf> {
    let dir = cwd.join("target").join("cargo-timings");
    let entries = fs::read_dir(&dir).ok()?;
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
    let Some(start) = html.find("UNIT_DATA") else {
        return Vec::new();
    };
    let rest = &html[start..];
    let Some(arr_start) = rest.find('[') else {
        return Vec::new();
    };
    let slice = &rest[arr_start..];
    let end = find_json_array_end(slice).unwrap_or(slice.len());
    let array_src = &slice[..end];

    let mut totals: BTreeMap<String, f64> = BTreeMap::new();
    if let Ok(JsonValue::Array(items)) = parse_json(array_src) {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(name) = obj.get("name").and_then(JsonValue::as_str) else {
                continue;
            };
            let dur = match obj.get("duration") {
                Some(JsonValue::Number(n)) => Some(*n),
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "build timing durations are display-only f64 seconds"
                )]
                Some(JsonValue::Integer(i)) => Some(*i as f64),
                _ => None,
            };
            if let Some(d) = dur {
                *totals.entry(name.to_owned()).or_insert(0.0) += d;
            }
        }
    } else {
        for chunk in array_src.split('{').skip(1) {
            let name = extract_json_str_field(chunk, "\"name\"");
            let dur = extract_json_num_field(chunk, "\"duration\"");
            if let (Some(n), Some(d)) = (name, dur) {
                *totals.entry(n).or_insert(0.0) += d;
            }
        }
    }

    let mut results: Vec<CrateTiming> = totals
        .into_iter()
        .map(|(name, total)| CrateTiming {
            name,
            duration_secs: (total * 100.0).round() / 100.0,
        })
        .collect();

    results.sort_by(|a, b| {
        b.duration_secs
            .partial_cmp(&a.duration_secs)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    results.truncate(15);
    results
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

    let Some(report_path) = find_latest_timing_html(&cwd) else {
        return TimingsReport {
            status: "ok".to_owned(),
            exit_code: 0,
            cwd,
            report_path: None,
            slowest_crates: Vec::new(),
            note: Some(
                "No timing report found in target/cargo-timings/. Run `ohmyrust timings --run` to generate one."
                    .to_owned(),
            ),
        };
    };

    let html = fs::read_to_string(&report_path).unwrap_or_default();
    let slowest_crates = parse_timing_html(&html);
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

const USAGE: &str = "Usage: ohmyrust timings [--cwd <dir>] [--run] [--json]";

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd_arg: Option<PathBuf> = None;
    let mut mode = OutputMode::Human;
    let mut action = TimingsAction::InspectOnly;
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
            return cli_error(mode, &format!("Unexpected argument '{arg}'"));
        }
    }

    let report = analyze_timings(cwd_arg.as_deref(), action);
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
}
