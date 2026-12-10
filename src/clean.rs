use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::{ApplyMode, ArgCursor, OutputMode, cli_error, required_value};
use crate::fs_util::{
    dir_size_bytes, head_chars, probe_command, resolve_cwd, run_command_with_timeout,
};
use crate::json::JsonValue;

#[derive(Debug, Clone)]
pub struct CleanActionResult {
    pub exit_code: i32,
    pub output: String,
}

#[derive(Debug, Clone)]
pub struct CleanReport {
    pub status: String,
    pub exit_code: i32,
    pub cwd: PathBuf,
    pub target_exists: bool,
    pub target_mb_before: f64,
    pub target_mb_after: f64,
    pub threshold_mb: f64,
    pub strategy: String,
    pub applied: bool,
    pub recommendation: Option<String>,
    pub action_result: Option<CleanActionResult>,
}

fn bytes_to_mb(bytes: u64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "display-only MB conversion from byte count"
    )]
    let raw = (bytes as f64) / (1024.0 * 1024.0);
    (raw * 100.0).round() / 100.0
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn collect_incremental_dirs(target_dir: &Path) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if !is_real_dir(target_dir) {
        return dirs;
    }
    let tmp_dir = target_dir.join("tmp");
    if is_real_dir(&tmp_dir) {
        dirs.push(tmp_dir);
    }
    if let Ok(entries) = std::fs::read_dir(target_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if is_real_dir(&path) {
                let inc = path.join("incremental");
                if is_real_dir(&inc) {
                    dirs.push(inc);
                }
            }
        }
    }
    dirs
}

pub fn run_clean(cwd_opt: Option<&Path>, apply: ApplyMode, min_mb: f64) -> CleanReport {
    let cwd = resolve_cwd(cwd_opt);
    let threshold_mb = if min_mb.is_finite() && min_mb >= 0.0 {
        min_mb
    } else {
        0.0
    };
    let target_dir = cwd.join("target");
    let exists = is_real_dir(&target_dir);
    let size_before = if exists {
        dir_size_bytes(&target_dir)
    } else {
        0
    };
    let mb_before = bytes_to_mb(size_before);

    let has_cargo_gc = probe_command("cargo", &["gc", "--version"]).is_some();
    let has_cargo_steward = probe_command("cargo", &["steward", "--version"]).is_some();
    let is_apply = apply == ApplyMode::Apply;

    let mut strategy = "none".to_owned();
    let mut action_result = None;

    let run_external_gc = |args: &[&str]| -> CleanActionResult {
        match run_command_with_timeout("cargo", args, Some(&cwd), Duration::from_secs(60)) {
            Ok(res) if res.timed_out => CleanActionResult {
                exit_code: 2,
                output: "Command timed out after 60s".to_owned(),
            },
            Ok(res) => {
                let text = if res.stdout.trim().is_empty() {
                    res.stderr
                } else {
                    res.stdout
                };
                CleanActionResult {
                    exit_code: res.exit_code,
                    output: head_chars(&text, 1500),
                }
            }
            Err(err) => CleanActionResult {
                exit_code: 2,
                output: err.to_string(),
            },
        }
    };

    if !exists {
        strategy = "skipped".to_owned();
    } else if is_apply && mb_before < threshold_mb {
        strategy = "skipped".to_owned();
        action_result = Some(CleanActionResult {
            exit_code: 0,
            output: format!(
                "skipped: target ({mb_before} MB) is below --min-mb ({threshold_mb} MB)"
            ),
        });
    } else if has_cargo_steward {
        strategy = "cargo-steward".to_owned();
        let args: &[&str] = if is_apply {
            &["steward", "gc", "--apply"]
        } else {
            &["steward", "gc"]
        };
        action_result = Some(run_external_gc(args));
    } else if has_cargo_gc {
        strategy = "cargo-gc".to_owned();
        let args: &[&str] = if is_apply {
            &["gc", "--unused"]
        } else {
            &["gc", "--unused", "--dry-run"]
        };
        action_result = Some(run_external_gc(args));
    } else if exists {
        let inc_dirs = collect_incremental_dirs(&target_dir);
        if !inc_dirs.is_empty() {
            strategy = "builtin-incremental".to_owned();
            let reclaim_bytes: u64 = inc_dirs.iter().map(|d| dir_size_bytes(d)).sum();
            let reclaim_mb = bytes_to_mb(reclaim_bytes);
            if is_apply {
                let mut removed = 0_usize;
                let mut failed = 0_usize;
                for d in &inc_dirs {
                    if std::fs::remove_dir_all(d).is_ok() {
                        removed += 1;
                    } else {
                        failed += 1;
                    }
                }
                action_result = Some(CleanActionResult {
                    exit_code: if failed > 0 { 2 } else { 0 },
                    output: format!(
                        "Removed {removed} incremental/tmp cache dir(s) (~{reclaim_mb} MB), {failed} failed."
                    ),
                });
            } else {
                action_result = Some(CleanActionResult {
                    exit_code: 0,
                    output: format!(
                        "Dry-run: would remove {} incremental/tmp cache dir(s) (~{reclaim_mb} MB). Pass --apply to clean.",
                        inc_dirs.len()
                    ),
                });
            }
        }
    }

    let size_after = if is_apply && exists {
        dir_size_bytes(&target_dir)
    } else {
        size_before
    };
    let mb_after = bytes_to_mb(size_after);
    let warn_threshold_mb = if threshold_mb > 0.0 {
        threshold_mb
    } else {
        2048.0
    };
    let action_failed = action_result.as_ref().is_some_and(|r| r.exit_code != 0);
    let status = if action_failed {
        "fail"
    } else if strategy == "none" && exists && mb_before > warn_threshold_mb {
        "degraded"
    } else {
        "ok"
    };
    let exit_code = if action_failed { 2 } else { 0 };
    let recommendation = if strategy == "none" && exists {
        Some(
            "Install cargo-gc (single repo) or cargo-steward (multi-worktree) to keep ./target bounded."
                .to_owned(),
        )
    } else {
        None
    };

    CleanReport {
        status: status.to_owned(),
        exit_code,
        cwd,
        target_exists: exists,
        target_mb_before: mb_before,
        target_mb_after: mb_after,
        threshold_mb,
        strategy,
        applied: is_apply,
        recommendation,
        action_result,
    }
}

impl CleanReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_pairs(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            (
                "cwd",
                JsonValue::String(self.cwd.to_string_lossy().into_owned()),
            ),
            ("target_exists", JsonValue::Bool(self.target_exists)),
            ("target_mb_before", JsonValue::Number(self.target_mb_before)),
            ("target_mb_after", JsonValue::Number(self.target_mb_after)),
            ("threshold_mb", JsonValue::Number(self.threshold_mb)),
            ("strategy", JsonValue::String(self.strategy.clone())),
            ("applied", JsonValue::Bool(self.applied)),
            (
                "recommendation",
                match &self.recommendation {
                    Some(r) => JsonValue::String(r.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "action_result",
                match &self.action_result {
                    Some(ar) => JsonValue::from_pairs(vec![
                        ("exit_code", JsonValue::Integer(i64::from(ar.exit_code))),
                        ("output", JsonValue::String(ar.output.clone())),
                    ]),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

const USAGE: &str =
    "Usage: ohmyrust clean [--cwd <dir>] [--min-mb <n>] [--dry-run|--apply] [--json]";

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd_arg: Option<PathBuf> = None;
    let mut apply = ApplyMode::DryRun;
    let mut mode = OutputMode::Human;
    let mut min_mb = 0.0_f64;
    let mut cur = ArgCursor::new(args);
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!("{USAGE}");
            return 0;
        } else if arg == "--apply" {
            apply = ApplyMode::Apply;
        } else if arg == "--dry-run" {
            apply = ApplyMode::DryRun;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else {
            match required_value(&mut cur, arg, "--cwd") {
                Ok(Some(val)) => {
                    cwd_arg = Some(PathBuf::from(val));
                    continue;
                }
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            match required_value(&mut cur, arg, "--min-mb") {
                Ok(Some(val)) => match val.parse::<f64>() {
                    Ok(v) if v.is_finite() && v >= 0.0 => {
                        min_mb = v;
                        continue;
                    }
                    _ => {
                        return cli_error(
                            mode,
                            &format!("--min-mb requires a non-negative number, got '{val}'"),
                        );
                    }
                },
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            return cli_error(mode, &format!("Unexpected argument '{arg}'"));
        }
    }

    let report = run_clean(cwd_arg.as_deref(), apply, min_mb);
    match mode {
        OutputMode::Json => println!("{}", report.to_json().to_pretty_string()),
        OutputMode::Human => {
            println!(
                "ohmyrust clean — target: {} MB -> {} MB (strategy: {}, applied: {})",
                report.target_mb_before, report.target_mb_after, report.strategy, report.applied
            );
            if let Some(rec) = &report.recommendation {
                println!("  * {rec}");
            }
            if let Some(ar) = &report.action_result
                && !ar.output.is_empty()
            {
                println!("{}", ar.output);
            }
        }
    }
    report.exit_code
}

#[cfg(test)]
mod tests {
    use super::bytes_to_mb;

    #[test]
    fn bytes_to_mb_rounds_to_two_decimals() {
        assert_eq!(bytes_to_mb(1_048_576), 1.0);
        assert_eq!(bytes_to_mb(524_288), 0.5);
    }
}
