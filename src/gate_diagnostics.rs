use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::cli::StrictMode;
use crate::fs_util::{probe_command, run_command_with_timeout, tail_chars};
use crate::json::{JsonValue, parse_json};

use super::{GateStatus, GateStep, degraded_step};

#[derive(Debug, Clone, Default)]
pub(crate) struct GateOverrides {
    pub fmt_args: Option<Vec<String>>,
    pub clippy_args: Option<Vec<String>>,
    pub test_args: Option<Vec<String>>,
    pub timeout_secs: Option<u64>,
    pub min_coverage_pct: Option<f64>,
}

pub(crate) fn load_gate_overrides(cwd: &Path) -> GateOverrides {
    let Ok(raw) = fs::read_to_string(cwd.join(".ohmyrust").join("project.json")) else {
        return GateOverrides::default();
    };
    let Ok(val) = parse_json(&raw) else {
        return GateOverrides::default();
    };
    let Some(obj) = val.as_object() else {
        return GateOverrides::default();
    };
    let read_str_list = |key: &str| -> Option<Vec<String>> {
        let items: Vec<String> = obj
            .get(key)?
            .as_array()?
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
        if items.is_empty() { None } else { Some(items) }
    };
    let timeout_secs = obj
        .get("gate_timeout_secs")
        .and_then(|v| match v {
            JsonValue::Integer(n) => u64::try_from(*n).ok(),
            JsonValue::Number(n) => {
                if n.is_finite() && n.fract() == 0.0 && *n >= 1.0 {
                    #[allow(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "verified finite non-negative integer via is_finite, fract() == 0.0, and >= 1.0"
                    )]
                    Some(*n as u64)
                } else {
                    None
                }
            }
            _ => None,
        })
        .filter(|secs| *secs >= 1);
    let min_coverage_pct = obj.get("min_coverage_pct").and_then(|v| match v {
        JsonValue::Number(n) if n.is_finite() && (0.0..=100.0).contains(n) => Some(*n),
        JsonValue::Integer(n) if (0..=100).contains(n) =>
        {
            #[allow(
                clippy::cast_precision_loss,
                reason = "percentage integer is bounded to 0..=100 and exact in f64"
            )]
            Some(*n as f64)
        }
        _ => None,
    });
    GateOverrides {
        fmt_args: read_str_list("fmt_args"),
        clippy_args: read_str_list("clippy_args"),
        test_args: read_str_list("test_args"),
        timeout_secs,
        min_coverage_pct,
    }
}

/// Parses `cargo llvm-cov --json --summary-only` output and returns line (or region) coverage %.
pub fn parse_llvm_cov_summary(json_text: &str) -> Option<f64> {
    let val = parse_json(json_text).ok()?;
    let data = val.as_object()?.get("data")?.as_array()?;
    let totals = data.first()?.as_object()?.get("totals")?.as_object()?;
    let extract_pct = |section: &str| -> Option<f64> {
        let pct = totals.get(section)?.as_object()?.get("percent")?;
        match pct {
            JsonValue::Number(n) if n.is_finite() => Some((*n * 100.0).round() / 100.0),
            JsonValue::Integer(i) =>
            {
                #[allow(
                    clippy::cast_precision_loss,
                    reason = "coverage percentage integers are small and exact in f64"
                )]
                Some(*i as f64)
            }
            _ => None,
        }
    };
    extract_pct("lines").or_else(|| extract_pct("regions"))
}

/// Parses `cargo deny check --format json` JSON-lines diagnostics into concise structured entries.
pub fn parse_cargo_deny_json(output: &str) -> Vec<String> {
    let mut diagnostics = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = parse_json(trimmed) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        if obj.get("type").and_then(JsonValue::as_str) != Some("diagnostic") {
            continue;
        }
        let Some(fields) = obj.get("fields").and_then(JsonValue::as_object) else {
            continue;
        };
        let severity = fields
            .get("severity")
            .and_then(JsonValue::as_str)
            .unwrap_or("error");
        let code = fields
            .get("code")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                fields
                    .get("advisory")
                    .and_then(JsonValue::as_object)
                    .and_then(|a| a.get("id"))
                    .and_then(JsonValue::as_str)
            })
            .unwrap_or("deny");
        let crate_name = fields
            .get("advisory")
            .and_then(JsonValue::as_object)
            .and_then(|a| a.get("package"))
            .and_then(JsonValue::as_str)
            .or_else(|| {
                fields
                    .get("graphs")
                    .and_then(JsonValue::as_array)
                    .and_then(|g| g.first())
                    .and_then(JsonValue::as_object)
                    .and_then(|g| g.get("Krate"))
                    .and_then(JsonValue::as_object)
                    .and_then(|k| k.get("name"))
                    .and_then(JsonValue::as_str)
            });
        let msg = fields
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or("policy violation");
        let entry = match crate_name {
            Some(pkg) => format!("[{severity}] {code} ({pkg}): {msg}"),
            None => format!("[{severity}] {code}: {msg}"),
        };
        if !diagnostics.contains(&entry) {
            diagnostics.push(entry);
        }
    }
    diagnostics
}

/// Parses `cargo machete --with-metadata` output to extract unused crate names.
pub fn parse_cargo_machete_output(output: &str) -> Vec<String> {
    let mut unused = Vec::new();
    let mut in_list = false;
    for raw in output.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            in_list = false;
            continue;
        }
        if trimmed.contains("following unused dependencies") || trimmed.ends_with("Cargo.toml:") {
            in_list = true;
            continue;
        }
        if in_list && let Some(rest) = trimmed.strip_prefix("-- ") {
            let name = rest.split_whitespace().next().unwrap_or("").trim();
            if !name.is_empty() && !unused.contains(&name.to_owned()) {
                unused.push(name.to_owned());
            }
        }
    }
    unused
}

pub(crate) fn run_deny_step(cwd: &Path, timeout_secs: u64) -> GateStep {
    if probe_command("cargo", &["deny", "--version"]).is_none() {
        return degraded_step("deny", "cargo-deny not installed");
    }
    let args = &["deny", "check", "--format", "json"];
    let command = Some("cargo deny check --format json".to_owned());
    match run_command_with_timeout("cargo", args, Some(cwd), Duration::from_secs(timeout_secs)) {
        Ok(res) => {
            let combined = format!("{}\n{}", res.stdout, res.stderr);
            let diags = parse_cargo_deny_json(&combined);
            let status = if !res.timed_out && res.exit_code == 0 {
                GateStatus::Pass
            } else {
                GateStatus::Fail
            };
            let output = if res.timed_out {
                Some(format!("Command timed out after {}ms", timeout_secs * 1000))
            } else if status == GateStatus::Pass {
                None
            } else if !diags.is_empty() {
                Some(diags.join("\n"))
            } else {
                let raw = if res.stderr.trim().is_empty() {
                    &res.stdout
                } else {
                    &res.stderr
                };
                Some(tail_chars(raw, 1500))
            };
            GateStep {
                name: "deny".to_owned(),
                command,
                status,
                exit_code: Some(res.exit_code),
                timed_out: Some(res.timed_out),
                duration_ms: Some(res.duration_ms),
                reason: None,
                errors: (!diags.is_empty()).then_some(diags.len()),
                warnings: None,
                output,
            }
        }
        Err(err) => GateStep {
            name: "deny".to_owned(),
            command,
            status: GateStatus::Fail,
            exit_code: Some(1),
            timed_out: Some(false),
            duration_ms: Some(0),
            reason: None,
            errors: None,
            warnings: None,
            output: Some(err.to_string()),
        },
    }
}

pub(crate) fn run_machete_step(cwd: &Path, timeout_secs: u64) -> GateStep {
    if probe_command("cargo", &["machete", "--version"]).is_none() {
        return degraded_step("machete", "cargo-machete not installed");
    }
    let args = &["machete", "--with-metadata"];
    let command = Some("cargo machete --with-metadata".to_owned());
    match run_command_with_timeout("cargo", args, Some(cwd), Duration::from_secs(timeout_secs)) {
        Ok(res) => {
            let combined = format!("{}\n{}", res.stdout, res.stderr);
            let unused = parse_cargo_machete_output(&combined);
            let status = if !res.timed_out && res.exit_code == 0 {
                GateStatus::Pass
            } else {
                GateStatus::Fail
            };
            let output = if res.timed_out {
                Some(format!("Command timed out after {}ms", timeout_secs * 1000))
            } else if status == GateStatus::Pass {
                None
            } else if !unused.is_empty() {
                Some(format!("Unused dependencies: {}", unused.join(", ")))
            } else {
                let raw = if res.stderr.trim().is_empty() {
                    &res.stdout
                } else {
                    &res.stderr
                };
                Some(tail_chars(raw, 1500))
            };
            GateStep {
                name: "machete".to_owned(),
                command,
                status,
                exit_code: Some(res.exit_code),
                timed_out: Some(res.timed_out),
                duration_ms: Some(res.duration_ms),
                reason: None,
                errors: (!unused.is_empty()).then_some(unused.len()),
                warnings: None,
                output,
            }
        }
        Err(err) => GateStep {
            name: "machete".to_owned(),
            command,
            status: GateStatus::Fail,
            exit_code: Some(1),
            timed_out: Some(false),
            duration_ms: Some(0),
            reason: None,
            errors: None,
            warnings: None,
            output: Some(err.to_string()),
        },
    }
}

pub(crate) fn run_coverage_step(
    cwd: &Path,
    timeout_secs: u64,
    strict: StrictMode,
    min_coverage: Option<f64>,
) -> (GateStep, Option<f64>) {
    if probe_command("cargo", &["llvm-cov", "--version"]).is_none() {
        let hint = "cargo-llvm-cov not installed (install via: cargo install cargo-llvm-cov)";
        if strict == StrictMode::Strict || min_coverage.is_some() {
            return (
                GateStep {
                    name: "coverage".to_owned(),
                    command: Some("cargo llvm-cov --json --summary-only".to_owned()),
                    status: GateStatus::Fail,
                    exit_code: Some(2),
                    timed_out: Some(false),
                    duration_ms: Some(0),
                    reason: Some(hint.to_owned()),
                    errors: Some(1),
                    warnings: None,
                    output: Some(hint.to_owned()),
                },
                None,
            );
        }
        return (degraded_step("coverage", hint), None);
    }

    let args = &["llvm-cov", "--json", "--summary-only"];
    let command = Some("cargo llvm-cov --json --summary-only".to_owned());
    match run_command_with_timeout("cargo", args, Some(cwd), Duration::from_secs(timeout_secs)) {
        Ok(res) => {
            let pct = parse_llvm_cov_summary(&res.stdout);
            if res.timed_out {
                return (
                    GateStep {
                        name: "coverage".to_owned(),
                        command,
                        status: GateStatus::Fail,
                        exit_code: Some(res.exit_code),
                        timed_out: Some(true),
                        duration_ms: Some(res.duration_ms),
                        reason: None,
                        errors: None,
                        warnings: None,
                        output: Some(format!("Command timed out after {}ms", timeout_secs * 1000)),
                    },
                    None,
                );
            }
            if res.exit_code != 0 {
                let raw = if res.stderr.trim().is_empty() {
                    &res.stdout
                } else {
                    &res.stderr
                };
                return (
                    GateStep {
                        name: "coverage".to_owned(),
                        command,
                        status: GateStatus::Fail,
                        exit_code: Some(res.exit_code),
                        timed_out: Some(false),
                        duration_ms: Some(res.duration_ms),
                        reason: None,
                        errors: None,
                        warnings: None,
                        output: Some(tail_chars(raw, 1500)),
                    },
                    pct,
                );
            }
            let Some(actual) = pct else {
                return (
                    GateStep {
                        name: "coverage".to_owned(),
                        command,
                        status: GateStatus::Fail,
                        exit_code: Some(2),
                        timed_out: Some(false),
                        duration_ms: Some(res.duration_ms),
                        reason: Some("failed to parse cargo llvm-cov JSON summary".to_owned()),
                        errors: Some(1),
                        warnings: None,
                        output: Some(tail_chars(&res.stdout, 1000)),
                    },
                    None,
                );
            };
            if let Some(min_pct) = min_coverage
                && actual < min_pct
            {
                return (
                    GateStep {
                        name: "coverage".to_owned(),
                        command,
                        status: GateStatus::Fail,
                        exit_code: Some(2),
                        timed_out: Some(false),
                        duration_ms: Some(res.duration_ms),
                        reason: Some(format!(
                            "coverage {actual:.2}% is below --min-coverage {min_pct:.2}%"
                        )),
                        errors: Some(1),
                        warnings: None,
                        output: Some(format!(
                            "Line coverage {actual:.2}% failed minimum threshold {min_pct:.2}%"
                        )),
                    },
                    Some(actual),
                );
            }
            (
                GateStep {
                    name: "coverage".to_owned(),
                    command,
                    status: GateStatus::Pass,
                    exit_code: Some(0),
                    timed_out: Some(false),
                    duration_ms: Some(res.duration_ms),
                    reason: Some(format!("{actual:.2}% line coverage")),
                    errors: None,
                    warnings: None,
                    output: None,
                },
                Some(actual),
            )
        }
        Err(err) => (
            GateStep {
                name: "coverage".to_owned(),
                command,
                status: GateStatus::Fail,
                exit_code: Some(1),
                timed_out: Some(false),
                duration_ms: Some(0),
                reason: None,
                errors: None,
                warnings: None,
                output: Some(err.to_string()),
            },
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_realistic_llvm_cov_summary_json() {
        let payload = r#"{
            "cargo_llvm_cov": { "version": "0.6.15" },
            "data": [{
                "files": [],
                "totals": {
                    "branches": { "count": 0, "covered": 0, "percent": 0.0 },
                    "functions": { "count": 12, "covered": 10, "percent": 83.33 },
                    "lines": { "count": 200, "covered": 173, "percent": 86.5 },
                    "regions": { "count": 250, "covered": 210, "percent": 84.0 }
                }
            }],
            "type": "llvm.coverage.json.export",
            "version": "2.0.1"
        }"#;
        assert_eq!(parse_llvm_cov_summary(payload), Some(86.5));
        assert_eq!(parse_llvm_cov_summary("{}"), None);
    }

    #[test]
    fn parses_realistic_cargo_deny_json_lines() {
        let payload = concat!(
            "{\"type\":\"diagnostic\",\"fields\":{\"severity\":\"error\",\"code\":\"A001\",\"message\":\"security vulnerability detected\",\"advisory\":{\"id\":\"RUSTSEC-2024-0001\",\"package\":\"demo-vuln\"}}}\n",
            "{\"type\":\"diagnostic\",\"fields\":{\"severity\":\"error\",\"code\":\"L001\",\"message\":\"failed to satisfy license requirements\",\"graphs\":[{\"Krate\":{\"name\":\"gpl-dep\",\"version\":\"0.1.0\"}}]}}\n",
            "{\"type\":\"summary\",\"fields\":{\"advisories\":{\"errors\":1}}}\n"
        );
        let diags = parse_cargo_deny_json(payload);
        assert_eq!(diags.len(), 2);
        assert!(diags[0].contains("A001") && diags[0].contains("demo-vuln"));
        assert!(diags[1].contains("L001") && diags[1].contains("gpl-dep"));
    }

    #[test]
    fn parses_cargo_machete_unused_dependencies() {
        let payload = "cargo-machete found the following unused dependencies in this project:\ndemo -- ./Cargo.toml:\n        -- serde_yaml\n        -- regex\n";
        let unused = parse_cargo_machete_output(payload);
        assert_eq!(unused, vec!["serde_yaml".to_owned(), "regex".to_owned()]);
    }
}
