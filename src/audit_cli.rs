use std::path::Path;

use crate::audit::{AuditOptions, AuditReport, RULES, Severity, run_audit, validate_members};
use crate::audit_scope::Scope;
use crate::cli::{ArgCursor, StrictMode, push_csv, required_value};
use crate::fs_util::{resolve_cwd, sanitize_terminal_text, write_stdout_line};
use crate::json::JsonValue;

/// Per-rule finding totals used by `audit --summary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSummary<'a> {
    pub rule: &'a str,
    pub severity: Severity,
    pub count: usize,
    pub production: usize,
}

impl AuditReport {
    /// Groups findings by rule, sorted by count descending then rule id ascending.
    pub fn rule_summary(&self) -> Vec<RuleSummary<'_>> {
        let mut rows: Vec<RuleSummary<'_>> = Vec::new();
        for f in &self.findings {
            let production = usize::from(f.scope == Scope::Production);
            if let Some(row) = rows.iter_mut().find(|r| r.rule == f.rule) {
                row.count += 1;
                row.production += production;
            } else {
                rows.push(RuleSummary {
                    rule: &f.rule,
                    severity: f.severity,
                    count: 1,
                    production,
                });
            }
        }
        rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.rule.cmp(b.rule)));
        rows
    }

    /// Same as [`AuditReport::to_json`], plus a `summary` array of per-rule totals.
    pub fn to_json_with_summary(&self) -> JsonValue {
        let summary: Vec<JsonValue> = self
            .rule_summary()
            .into_iter()
            .map(|r| {
                JsonValue::from_pairs(vec![
                    ("rule", JsonValue::String(r.rule.to_owned())),
                    (
                        "severity",
                        JsonValue::String(r.severity.as_str().to_owned()),
                    ),
                    (
                        "count",
                        JsonValue::Integer(i64::try_from(r.count).unwrap_or(0)),
                    ),
                    (
                        "production_count",
                        JsonValue::Integer(i64::try_from(r.production).unwrap_or(0)),
                    ),
                ])
            })
            .collect();
        match self.to_json() {
            JsonValue::Object(mut map) => {
                map.insert("summary".to_owned(), JsonValue::Array(summary));
                JsonValue::Object(map)
            }
            other => other,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let findings_json: Vec<JsonValue> = self
            .findings
            .iter()
            .map(|f| {
                JsonValue::from_pairs(vec![
                    ("rule", JsonValue::String(f.rule.clone())),
                    (
                        "severity",
                        JsonValue::String(f.severity.as_str().to_owned()),
                    ),
                    ("file", JsonValue::String(f.file.clone())),
                    (
                        "line",
                        JsonValue::Integer(i64::try_from(f.line).unwrap_or(0)),
                    ),
                    ("message", JsonValue::String(f.message.clone())),
                    ("scope", JsonValue::String(f.scope.as_str().to_owned())),
                ])
            })
            .collect();
        let scope_counts = JsonValue::from_pairs(
            self.findings_by_scope
                .iter()
                .map(|(scope, count)| {
                    (
                        scope.as_str(),
                        JsonValue::Integer(i64::try_from(*count).unwrap_or(0)),
                    )
                })
                .collect(),
        );

        JsonValue::from_pairs(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            ("score", JsonValue::Integer(i64::from(self.score))),
            (
                "normalized_score",
                JsonValue::Integer(i64::from(self.normalized_score)),
            ),
            (
                "cwd",
                JsonValue::String(self.cwd.to_string_lossy().into_owned()),
            ),
            (
                "files_scanned",
                JsonValue::Integer(i64::try_from(self.files_scanned).unwrap_or(0)),
            ),
            (
                "lines_scanned",
                JsonValue::Integer(i64::try_from(self.lines_scanned).unwrap_or(0)),
            ),
            (
                "production_lines_scanned",
                JsonValue::Integer(i64::try_from(self.production_lines_scanned).unwrap_or(0)),
            ),
            ("findings_by_scope", scope_counts),
            ("density_per_kloc", JsonValue::Number(self.density_per_kloc)),
            (
                "errors",
                JsonValue::Integer(i64::try_from(self.errors).unwrap_or(0)),
            ),
            (
                "warnings",
                JsonValue::Integer(i64::try_from(self.warnings).unwrap_or(0)),
            ),
            (
                "waived_count",
                JsonValue::Integer(i64::try_from(self.waived_count).unwrap_or(0)),
            ),
            (
                "expired_waiver_count",
                JsonValue::Integer(i64::try_from(self.expired_waiver_count).unwrap_or(0)),
            ),
            ("findings", JsonValue::Array(findings_json)),
        ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditFormat {
    Human,
    Json,
    Github,
    Sarif,
}

fn to_sarif(report: &AuditReport) -> JsonValue {
    let rules_json: Vec<JsonValue> = RULES
        .iter()
        .map(|r| {
            JsonValue::from_pairs(vec![
                ("id", JsonValue::String(r.id.to_owned())),
                (
                    "shortDescription",
                    JsonValue::from_pairs(vec![("text", JsonValue::String(r.summary.to_owned()))]),
                ),
            ])
        })
        .collect();

    let results_json: Vec<JsonValue> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Error => "error",
                Severity::Warn => "warning",
            };
            JsonValue::from_pairs(vec![
                ("ruleId", JsonValue::String(f.rule.clone())),
                ("level", JsonValue::String(level.to_owned())),
                (
                    "message",
                    JsonValue::from_pairs(vec![("text", JsonValue::String(f.message.clone()))]),
                ),
                (
                    "properties",
                    JsonValue::from_pairs(vec![(
                        "scope",
                        JsonValue::String(f.scope.as_str().to_owned()),
                    )]),
                ),
                (
                    "locations",
                    JsonValue::Array(vec![JsonValue::from_pairs(vec![(
                        "physicalLocation",
                        JsonValue::from_pairs(vec![
                            (
                                "artifactLocation",
                                JsonValue::from_pairs(vec![(
                                    "uri",
                                    JsonValue::String(f.file.clone()),
                                )]),
                            ),
                            (
                                "region",
                                JsonValue::from_pairs(vec![(
                                    "startLine",
                                    JsonValue::Integer(i64::try_from(f.line).unwrap_or(1)),
                                )]),
                            ),
                        ]),
                    )])]),
                ),
            ])
        })
        .collect();

    JsonValue::from_pairs(vec![
        (
            "$schema",
            JsonValue::String(
                "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
                    .to_owned(),
            ),
        ),
        ("version", JsonValue::String("2.1.0".to_owned())),
        (
            "runs",
            JsonValue::Array(vec![JsonValue::from_pairs(vec![
                (
                    "tool",
                    JsonValue::from_pairs(vec![(
                        "driver",
                        JsonValue::from_pairs(vec![
                            ("name", JsonValue::String("ohmyrust".to_owned())),
                            ("version", JsonValue::String(crate::VERSION.to_owned())),
                            ("rules", JsonValue::Array(rules_json)),
                        ]),
                    )]),
                ),
                ("results", JsonValue::Array(results_json)),
            ])]),
        ),
    ])
}

/// Renders the human `--summary` table (header row plus one row per rule).
/// Returns no lines when there are no rows.
fn format_summary(rows: &[RuleSummary<'_>]) -> Vec<String> {
    if rows.is_empty() {
        return Vec::new();
    }
    let width = rows.iter().map(|r| r.rule.len()).max().unwrap_or(0).max(4);
    let mut lines = vec![format!(
        "  {:<width$} {:<8} {:>5} {:>10}",
        "RULE", "SEVERITY", "COUNT", "PRODUCTION"
    )];
    for r in rows {
        lines.push(format!(
            "  {:<width$} {:<8} {:>5} {:>10}",
            r.rule,
            r.severity.as_str(),
            r.count,
            r.production
        ));
    }
    lines
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd = resolve_cwd(None);
    let mut format = AuditFormat::Human;
    let mut strict = StrictMode::Normal;
    let mut list_rules = false;
    let mut min_score: Option<u32> = None;
    let mut min_normalized_score: Option<u32> = None;
    let mut exclude = Vec::new();
    let mut rules_filter = Vec::new();
    let mut members = Vec::new();
    let mut no_cache = false;
    let mut changed_only = false;
    let mut summary = false;

    let mut cur = ArgCursor::new(args);
    let mut cli_err: Option<String> = None;
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: ohmyrust audit [--cwd <dir>] [--strict] [--changed] [--member <name>] [--no-cache] [--list-rules] [--format human|json|github|sarif] [--min-score <0-100>] [--min-normalized-score <0-100>] [--exclude <csv>] [--rule <csv>] [--summary]"
            );
            return 0;
        } else if arg == "--json" {
            format = AuditFormat::Json;
        } else if arg == "--strict" {
            strict = StrictMode::Strict;
        } else if arg == "--changed" {
            changed_only = true;
        } else if arg == "--no-cache" {
            no_cache = true;
        } else if arg == "--summary" {
            summary = true;
        } else if arg == "--list-rules" {
            list_rules = true;
        } else {
            match required_value(&mut cur, arg, "--format") {
                Ok(Some(val)) => {
                    format = match val {
                        "human" => AuditFormat::Human,
                        "json" => AuditFormat::Json,
                        "github" => AuditFormat::Github,
                        "sarif" => AuditFormat::Sarif,
                        _ => {
                            cli_err = Some(format!(
                                "Invalid --format '{val}'. Valid: human, json, github, sarif"
                            ));
                            break;
                        }
                    };
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--min-score") {
                Ok(Some(val)) => {
                    let Ok(s) = val.parse::<u32>() else {
                        cli_err = Some(format!("Invalid --min-score '{val}'"));
                        break;
                    };
                    min_score = Some(s.min(100));
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--min-normalized-score") {
                Ok(Some(val)) => {
                    let Ok(s) = val.parse::<u32>() else {
                        cli_err = Some(format!("Invalid --min-normalized-score '{val}'"));
                        break;
                    };
                    if s > 100 {
                        cli_err = Some(format!(
                            "Invalid --min-normalized-score '{val}': must be between 0 and 100"
                        ));
                        break;
                    }
                    min_normalized_score = Some(s);
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--cwd") {
                Ok(Some(val)) => {
                    cwd = resolve_cwd(Some(Path::new(val)));
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--exclude") {
                Ok(Some(val)) => {
                    push_csv(&mut exclude, val);
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--rule") {
                Ok(Some(val)) => {
                    push_csv(&mut rules_filter, val);
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--member") {
                Ok(Some(val)) => {
                    push_csv(&mut members, val);
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            cli_err = Some(format!("Unknown argument '{arg}'"));
            break;
        }
    }

    if let Some(err) = cli_err {
        if format == AuditFormat::Json {
            let val = JsonValue::from_pairs(vec![
                ("status", JsonValue::String("error".to_owned())),
                ("exit_code", JsonValue::Integer(2)),
                ("error", JsonValue::String(err)),
            ]);
            write_stdout_line(&val.to_pretty_string());
        } else {
            eprintln!("Error: {err}");
        }
        return 2;
    }

    if list_rules {
        match format {
            AuditFormat::Json => {
                let list: Vec<JsonValue> = RULES
                    .iter()
                    .map(|r| {
                        JsonValue::from_pairs(vec![
                            ("id", JsonValue::String(r.id.to_owned())),
                            (
                                "severity",
                                JsonValue::String(r.severity.as_str().to_owned()),
                            ),
                            ("summary", JsonValue::String(r.summary.to_owned())),
                        ])
                    })
                    .collect();
                write_stdout_line(&JsonValue::Array(list).to_pretty_string());
            }
            AuditFormat::Human | AuditFormat::Github | AuditFormat::Sarif => {
                for r in RULES {
                    if !write_stdout_line(&format!(
                        "{:<24} {:<6} {}",
                        r.id,
                        r.severity.as_str(),
                        r.summary
                    )) {
                        break;
                    }
                }
            }
        }
        return 0;
    }

    if !members.is_empty()
        && let Err(err) = validate_members(&cwd, &members)
    {
        if format == AuditFormat::Json {
            let val = JsonValue::from_pairs(vec![
                ("status", JsonValue::String("error".to_owned())),
                ("exit_code", JsonValue::Integer(2)),
                ("error", JsonValue::String(err)),
            ]);
            write_stdout_line(&val.to_pretty_string());
        } else {
            eprintln!("Error: {err}");
        }
        return 2;
    }

    let mut report = run_audit(&AuditOptions {
        cwd,
        strict,
        exclude,
        rules_filter,
        changed_only,
        members,
        no_cache,
    });

    if let Some(min) = min_score
        && report.score < min
    {
        report.status = "fail".to_owned();
        report.exit_code = 2;
    }
    if let Some(min_norm) = min_normalized_score
        && report.normalized_score < min_norm
    {
        report.status = "fail".to_owned();
        report.exit_code = 2;
    }

    match format {
        AuditFormat::Json => {
            let json = if summary {
                report.to_json_with_summary()
            } else {
                report.to_json()
            };
            write_stdout_line(&json.to_pretty_string());
        }
        AuditFormat::Sarif => {
            write_stdout_line(&to_sarif(&report).to_pretty_string());
        }
        AuditFormat::Github => {
            let esc_prop = |s: &str| {
                s.replace('%', "%25")
                    .replace('\r', "%0D")
                    .replace('\n', "%0A")
                    .replace(':', "%3A")
                    .replace(',', "%2C")
            };
            let esc_msg = |s: &str| {
                s.replace('%', "%25")
                    .replace('\r', "%0D")
                    .replace('\n', "%0A")
            };
            for f in &report.findings {
                let level = match f.severity {
                    Severity::Error => "error",
                    Severity::Warn => "warning",
                };
                if !write_stdout_line(&format!(
                    "::{level} file={},line={}::[{}][scope={}] {}",
                    esc_prop(&f.file),
                    f.line,
                    esc_msg(&f.rule),
                    f.scope.as_str(),
                    esc_msg(&f.message)
                )) {
                    break;
                }
            }
        }
        AuditFormat::Human => {
            let scope_summary = report
                .findings_by_scope
                .iter()
                .map(|(scope, count)| format!("{scope}:{count}"))
                .collect::<Vec<_>>()
                .join(", ");
            if !write_stdout_line(&format!(
                "ohmyrust audit — {} (score: {}/100, normalized: {}/100, {} files, {} lines, {} production lines, {} errors, {} warnings, {} expired waivers, density {:.1}/KLOC; scopes: {})",
                report.status.to_uppercase(),
                report.score,
                report.normalized_score,
                report.files_scanned,
                report.lines_scanned,
                report.production_lines_scanned,
                report.errors,
                report.warnings,
                report.expired_waiver_count,
                report.density_per_kloc,
                scope_summary
            )) {
                return report.exit_code;
            }
            if summary {
                for line in format_summary(&report.rule_summary()) {
                    if !write_stdout_line(&line) {
                        break;
                    }
                }
                return report.exit_code;
            }
            for f in &report.findings {
                if !write_stdout_line(&format!(
                    "  [{}] {}:{} ({}) {}",
                    f.severity.as_str().to_uppercase(),
                    sanitize_terminal_text(&f.file),
                    f.line,
                    f.rule,
                    sanitize_terminal_text(&f.message)
                )) {
                    break;
                }
            }
        }
    }

    report.exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Finding;

    fn report(findings: Vec<Finding>) -> AuditReport {
        AuditReport {
            status: "ok".to_owned(),
            exit_code: 0,
            score: 100,
            normalized_score: 100,
            cwd: std::path::PathBuf::from("."),
            files_scanned: 0,
            lines_scanned: 0,
            production_lines_scanned: 0,
            errors: 0,
            warnings: 0,
            waived_count: 0,
            expired_waiver_count: 0,
            findings_by_scope: std::collections::BTreeMap::new(),
            density_per_kloc: 0.0,
            findings,
        }
    }

    #[test]
    fn rule_summary_sorts_by_count_then_rule_and_counts_production() {
        let r = report(vec![
            Finding::new(
                "B_RULE",
                Severity::Warn,
                "src/a.rs",
                1,
                "m",
                Scope::Production,
            ),
            Finding::new(
                "A_RULE",
                Severity::Error,
                "src/a.rs",
                2,
                "m",
                Scope::Production,
            ),
            Finding::new("C_RULE", Severity::Warn, "tests/t.rs", 1, "m", Scope::Test),
            Finding::new(
                "C_RULE",
                Severity::Warn,
                "src/b.rs",
                3,
                "m",
                Scope::Production,
            ),
            Finding::new("C_RULE", Severity::Warn, "tests/t.rs", 4, "m", Scope::Test),
        ]);
        let rows = r.rule_summary();
        let ids: Vec<&str> = rows.iter().map(|x| x.rule).collect();
        assert_eq!(ids, ["C_RULE", "A_RULE", "B_RULE"]);
        assert_eq!((rows[0].count, rows[0].production), (3, 1));

        let lines = format_summary(&rows);
        assert_eq!(lines[0], "  RULE   SEVERITY COUNT PRODUCTION");
        assert_eq!(lines[1], "  C_RULE warn         3          1");
    }

    #[test]
    fn json_summary_only_present_when_requested() {
        let r = report(vec![
            Finding::new(
                "A_RULE",
                Severity::Error,
                "src/a.rs",
                1,
                "m",
                Scope::Production,
            ),
            Finding::new("B_RULE", Severity::Warn, "tests/t.rs", 1, "m", Scope::Test),
            Finding::new("B_RULE", Severity::Warn, "tests/t.rs", 2, "m", Scope::Test),
        ]);
        let plain = r.to_json();
        assert!(
            plain
                .as_object()
                .is_some_and(|o| !o.contains_key("summary"))
        );

        let with = r.to_json_with_summary();
        let mut obj = with.as_object().cloned().unwrap_or_default();
        let summary = obj.remove("summary").unwrap_or(JsonValue::Null);
        let rows = summary.as_array().cloned().unwrap_or_default();
        assert_eq!(rows.len(), 2);
        let expected = [("B_RULE", "warn", 2, 0), ("A_RULE", "error", 1, 1)];
        for (row, (rule, sev, count, prod)) in rows.iter().zip(expected) {
            let o = row.as_object().cloned().unwrap_or_default();
            assert_eq!(o.len(), 4, "{row:?}");
            assert_eq!(o.get("rule"), Some(&JsonValue::String(rule.to_owned())));
            assert_eq!(o.get("severity"), Some(&JsonValue::String(sev.to_owned())));
            assert_eq!(o.get("count"), Some(&JsonValue::Integer(count)));
            assert_eq!(o.get("production_count"), Some(&JsonValue::Integer(prod)));
        }
        // Everything except `summary` matches the plain JSON.
        assert_eq!(JsonValue::Object(obj), plain);
    }

    #[test]
    fn zero_findings_yield_empty_summary() {
        let r = report(Vec::new());
        assert!(r.rule_summary().is_empty());
        assert!(format_summary(&r.rule_summary()).is_empty());
        let with = r.to_json_with_summary();
        let summary = with.as_object().and_then(|o| o.get("summary"));
        assert_eq!(summary, Some(&JsonValue::Array(Vec::new())));
    }
}
