use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::audit::{AuditOptions, Severity, run_audit, validate_members};
use crate::cli::{ArgCursor, OutputMode, StrictMode, push_csv, required_value};
use crate::fs_util::{
    probe_command, resolve_cwd, run_command_with_timeout, sanitize_terminal_text, tail_chars,
    write_stdout_line,
};
use crate::json::JsonValue;
use crate::receipt::{
    VerificationReceipt, build_receipt, collect_code_metrics, write_receipt_file,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateStatus {
    Pass,
    Fail,
    Degraded,
}

impl GateStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Degraded => "degraded",
        }
    }
}

impl PartialEq<&str> for GateStatus {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[path = "gate_diagnostics.rs"]
pub mod diagnostics;

pub(crate) use diagnostics::{GateOverrides, load_gate_overrides};
pub use diagnostics::{parse_cargo_deny_json, parse_cargo_machete_output, parse_llvm_cov_summary};

/// The gate timeout in seconds: the CLI or MCP value when one is given,
/// else `.ohmyrust/project.json`'s `gate_timeout_secs`, else 120.
pub(crate) fn effective_timeout_secs(cli: Option<u64>, overrides: &GateOverrides) -> u64 {
    cli.or(overrides.timeout_secs)
        .unwrap_or(DEFAULT_GATE_TIMEOUT_SECS)
}

const DEFAULT_GATE_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, Default)]
pub struct GateOptions {
    pub cwd: PathBuf,
    pub strict: StrictMode,
    pub timeout_secs: u64,
    pub skip: Vec<String>,
    pub fail_fast: bool,
    pub verify_unsafe: bool,
    pub receipt_path: Option<PathBuf>,
    pub coverage: bool,
    pub min_coverage: Option<f64>,
    pub members: Vec<String>,
    pub no_cache: bool,
}

#[derive(Debug, Clone)]
pub struct GateStep {
    pub name: String,
    pub command: Option<String>,
    pub status: GateStatus,
    pub exit_code: Option<i32>,
    pub timed_out: Option<bool>,
    pub duration_ms: Option<u64>,
    pub reason: Option<String>,
    pub errors: Option<usize>,
    pub warnings: Option<usize>,
    pub output: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GateReport {
    pub status: GateStatus,
    pub exit_code: i32,
    pub score: Option<u32>,
    pub coverage_pct: Option<f64>,
    pub cwd: PathBuf,
    pub error: Option<String>,
    pub gates: Vec<GateStep>,
    pub receipt: Option<VerificationReceipt>,
}

fn run_check(name: &str, cmd: &str, args: &[&str], cwd: &Path, timeout_secs: u64) -> GateStep {
    let command_str = format!("{cmd} {}", args.join(" "));
    match run_command_with_timeout(cmd, args, Some(cwd), Duration::from_secs(timeout_secs)) {
        Ok(res) => {
            let status = if !res.timed_out && res.exit_code == 0 {
                GateStatus::Pass
            } else {
                GateStatus::Fail
            };
            let output = if res.timed_out {
                Some(format!("Command timed out after {}ms", timeout_secs * 1000))
            } else if res.exit_code == 0 {
                None
            } else {
                let raw = if res.stderr.trim().is_empty() {
                    &res.stdout
                } else {
                    &res.stderr
                };
                Some(tail_chars(raw, 1500))
            };
            GateStep {
                name: name.to_owned(),
                command: Some(command_str),
                status,
                exit_code: Some(res.exit_code),
                timed_out: Some(res.timed_out),
                duration_ms: Some(res.duration_ms),
                reason: None,
                errors: None,
                warnings: None,
                output,
            }
        }
        Err(err) => GateStep {
            name: name.to_owned(),
            command: Some(command_str),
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

fn degraded_step(name: &str, reason: &str) -> GateStep {
    GateStep {
        name: name.to_owned(),
        command: None,
        status: GateStatus::Degraded,
        exit_code: None,
        timed_out: None,
        duration_ms: None,
        reason: Some(reason.to_owned()),
        errors: None,
        warnings: None,
        output: None,
    }
}

pub fn run_gate(opts: &GateOptions) -> GateReport {
    let cwd = resolve_cwd(Some(&opts.cwd));
    run_gate_inner(opts, &load_gate_overrides(&cwd), cwd)
}

/// Case verification runs built-in gate commands, not project-provided argument overrides.
pub(crate) fn run_gate_with_defaults(opts: &GateOptions) -> GateReport {
    run_gate_inner(
        opts,
        &GateOverrides::default(),
        resolve_cwd(Some(&opts.cwd)),
    )
}

fn run_gate_inner(opts: &GateOptions, overrides: &GateOverrides, cwd: PathBuf) -> GateReport {
    let cargo_toml_path = cwd.join("Cargo.toml");
    let preflight_err = if !cargo_toml_path.exists() {
        Some(format!("No Cargo.toml in {}", cwd.display()))
    } else if !opts.members.is_empty() {
        validate_members(&cwd, &opts.members).err()
    } else {
        None
    };
    if let Some(err) = preflight_err {
        return GateReport {
            status: GateStatus::Fail,
            exit_code: 2,
            score: None,
            coverage_pct: None,
            error: Some(err),
            cwd,
            gates: Vec::new(),
            receipt: None,
        };
    }

    let is_skipped = |name: &str| opts.skip.iter().any(|s| s == name);
    let mut gates = Vec::new();
    let is_strict = opts.strict == StrictMode::Strict;

    // `--skip static_audit` / `--skip audit` means skip the audit entirely,
    // not just hide its gate step: run_audit walks the whole codebase and can
    // be the slowest part of `gate` on a large crate.
    let audit_report = if is_skipped("static_audit") || is_skipped("audit") {
        None
    } else {
        Some(run_audit(&AuditOptions {
            cwd: resolve_cwd(Some(&opts.cwd)),
            strict: opts.strict,
            exclude: Vec::new(),
            rules_filter: Vec::new(),
            changed_only: false,
            members: opts.members.clone(),
            no_cache: opts.no_cache,
        }))
    };
    let audit_score = audit_report.as_ref().map(|r| r.score);

    if let Some(audit_report) = &audit_report {
        let audit_failed = audit_report.errors > 0 || (is_strict && audit_report.warnings > 0);
        let output = if audit_failed {
            let lines: Vec<String> = audit_report
                .findings
                .iter()
                .filter(|f| {
                    f.severity == Severity::Error || (is_strict && f.severity == Severity::Warn)
                })
                .take(10)
                .map(|f| format!("{}:{} [{}] {}", f.file, f.line, f.rule, f.message))
                .collect();
            Some(lines.join("\n"))
        } else {
            None
        };
        gates.push(GateStep {
            name: "static_audit".to_owned(),
            command: None,
            status: if audit_failed {
                GateStatus::Fail
            } else {
                GateStatus::Pass
            },
            exit_code: None,
            timed_out: None,
            duration_ms: None,
            reason: None,
            errors: Some(audit_report.errors),
            warnings: Some(audit_report.warnings),
            output,
        });
    }

    let has_failed = |gates: &[GateStep]| gates.iter().any(|g| g.status == GateStatus::Fail);
    let should_run = |name: &str, gates: &[GateStep]| {
        !is_skipped(name) && (!opts.fail_fast || !has_failed(gates))
    };

    if should_run("fmt", &gates) {
        let default_fmt = ["fmt", "--check"];
        let fmt_refs: Vec<&str> = match &overrides.fmt_args {
            Some(v) => v.iter().map(String::as_str).collect(),
            None => default_fmt.to_vec(),
        };
        gates.push(run_check(
            "fmt",
            "cargo",
            &fmt_refs,
            &cwd,
            opts.timeout_secs,
        ));
    }

    if should_run("clippy", &gates) {
        let default_clippy = [
            "clippy",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ];
        let clippy_refs: Vec<&str> = match &overrides.clippy_args {
            Some(v) => v.iter().map(String::as_str).collect(),
            None => default_clippy.to_vec(),
        };
        gates.push(run_check(
            "clippy",
            "cargo",
            &clippy_refs,
            &cwd,
            opts.timeout_secs,
        ));
    }

    let cargo_toml = fs::read_to_string(&cargo_toml_path).unwrap_or_default();
    let has_lib_or_workspace = cargo_toml
        .lines()
        .any(|l| l.trim_start().starts_with("[workspace]") || l.trim_start().starts_with("[lib]"))
        || cwd.join("src").join("lib.rs").exists();

    if should_run("test", &gates) {
        if let Some(ref custom_test) = overrides.test_args {
            let refs: Vec<&str> = custom_test.iter().map(String::as_str).collect();
            gates.push(run_check("test", "cargo", &refs, &cwd, opts.timeout_secs));
        } else if probe_command("cargo", &["nextest", "--version"]).is_some() {
            let nextest_failed = if !is_skipped("nextest") {
                let nextest_step = run_check(
                    "nextest",
                    "cargo",
                    &["nextest", "run", "--no-tests=warn"],
                    &cwd,
                    opts.timeout_secs,
                );
                let failed = nextest_step.status == GateStatus::Fail;
                gates.push(nextest_step);
                failed
            } else {
                false
            };
            if !is_skipped("doctest") && has_lib_or_workspace && !(opts.fail_fast && nextest_failed)
            {
                gates.push(run_check(
                    "doctest",
                    "cargo",
                    &["test", "--doc"],
                    &cwd,
                    opts.timeout_secs,
                ));
            }
        } else {
            gates.push(run_check(
                "test",
                "cargo",
                &["test"],
                &cwd,
                opts.timeout_secs,
            ));
        }
    }

    if !is_skipped("deny")
        && cwd.join("deny.toml").exists()
        && !(opts.fail_fast && has_failed(&gates))
    {
        gates.push(diagnostics::run_deny_step(&cwd, opts.timeout_secs));
    }

    if !is_skipped("machete") && !(opts.fail_fast && has_failed(&gates)) {
        gates.push(diagnostics::run_machete_step(&cwd, opts.timeout_secs));
    }

    let effective_min_coverage = opts.min_coverage.or(overrides.min_coverage_pct);
    let mut coverage_pct: Option<f64> = None;
    if (opts.coverage || effective_min_coverage.is_some())
        && !is_skipped("coverage")
        && !(opts.fail_fast && has_failed(&gates))
    {
        let (step, pct) = diagnostics::run_coverage_step(
            &cwd,
            opts.timeout_secs,
            opts.strict,
            effective_min_coverage,
        );
        coverage_pct = pct;
        gates.push(step);
    }

    let metrics = collect_code_metrics(&cwd);
    let mut unsafe_verification = if metrics.unsafe_blocks_count == 0 {
        "none (no unsafe)".to_owned()
    } else {
        "unverified".to_owned()
    };

    if opts.verify_unsafe
        && metrics.unsafe_blocks_count > 0
        && !is_skipped("unsafe_verify")
        && !(opts.fail_fast && has_failed(&gates))
    {
        if probe_command("cargo", &["anneal", "--version"]).is_some() {
            let step = run_check(
                "anneal",
                "cargo",
                &["anneal", "verify"],
                &cwd,
                opts.timeout_secs,
            );
            unsafe_verification = if step.status == GateStatus::Pass {
                "verified (anneal)".to_owned()
            } else {
                "failed (anneal)".to_owned()
            };
            gates.push(step);
        } else if probe_command("cargo", &["kani", "--version"]).is_some() {
            let step = run_check("kani", "cargo", &["kani"], &cwd, opts.timeout_secs);
            unsafe_verification = if step.status == GateStatus::Pass {
                "verified (kani)".to_owned()
            } else {
                "failed (kani)".to_owned()
            };
            gates.push(step);
        } else if probe_command("cargo", &["careful", "--version"]).is_some() {
            let step = run_check(
                "careful",
                "cargo",
                &["careful", "test"],
                &cwd,
                opts.timeout_secs,
            );
            unsafe_verification = if step.status == GateStatus::Pass {
                "verified (careful)".to_owned()
            } else {
                "failed (careful)".to_owned()
            };
            gates.push(step);
        } else if probe_command("cargo", &["miri", "--version"]).is_some() {
            let step = run_check("miri", "cargo", &["miri", "test"], &cwd, opts.timeout_secs);
            unsafe_verification = if step.status == GateStatus::Pass {
                "verified (miri)".to_owned()
            } else {
                "failed (miri)".to_owned()
            };
            gates.push(step);
        } else {
            gates.push(degraded_step(
                "unsafe_verify",
                "neither cargo-anneal, cargo-kani, cargo-careful, nor cargo-miri is installed",
            ));
        }
    }

    let mut receipt = build_receipt(
        &cwd,
        &gates,
        &opts.skip,
        audit_report.as_ref().map_or(0, |r| r.waived_count),
        &metrics,
        &unsafe_verification,
    );
    receipt.coverage_pct = coverage_pct;
    if let Some(ref rpath) = opts.receipt_path {
        let resolved: std::borrow::Cow<'_, Path> = if rpath.is_absolute() {
            std::borrow::Cow::Borrowed(rpath.as_path())
        } else {
            std::borrow::Cow::Owned(cwd.join(rpath))
        };
        if let Err(err) = write_receipt_file(&cwd, &resolved, &receipt) {
            gates.push(GateStep {
                name: "receipt".to_owned(),
                command: None,
                status: GateStatus::Fail,
                exit_code: Some(2),
                timed_out: Some(false),
                duration_ms: Some(0),
                reason: None,
                errors: None,
                warnings: None,
                output: Some(err),
            });
        }
    }

    let failed = has_failed(&gates);
    let degraded = gates.iter().any(|g| g.status == GateStatus::Degraded);
    let status = if failed {
        GateStatus::Fail
    } else if degraded {
        GateStatus::Degraded
    } else {
        GateStatus::Pass
    };
    let exit_code = if failed || (is_strict && degraded) {
        2
    } else {
        0
    };

    GateReport {
        status,
        exit_code,
        score: audit_score,
        coverage_pct,
        cwd,
        error: None,
        gates,
        receipt: Some(receipt),
    }
}

#[path = "gate_table.rs"]
mod table;

impl GateReport {
    pub fn to_json(&self) -> JsonValue {
        if let Some(err) = &self.error {
            return JsonValue::from_pairs(vec![
                ("status", JsonValue::String("fail".to_owned())),
                ("exit_code", JsonValue::Integer(2)),
                (
                    "cwd",
                    JsonValue::String(self.cwd.to_string_lossy().into_owned()),
                ),
                ("total_duration_ms", JsonValue::Integer(0)),
                ("error", JsonValue::String(err.clone())),
                ("gates", JsonValue::Array(Vec::new())),
            ]);
        }

        let gates_json: Vec<JsonValue> = self
            .gates
            .iter()
            .map(|g| {
                let mut pairs = vec![
                    ("name", JsonValue::String(g.name.clone())),
                    ("status", JsonValue::String(g.status.as_str().to_owned())),
                ];
                if let Some(cmd) = &g.command {
                    pairs.push(("command", JsonValue::String(cmd.clone())));
                }
                if let Some(code) = g.exit_code {
                    pairs.push(("exit_code", JsonValue::Integer(i64::from(code))));
                }
                if let Some(to) = g.timed_out {
                    pairs.push(("timed_out", JsonValue::Bool(to)));
                }
                if let Some(ms) = g.duration_ms {
                    pairs.push((
                        "duration_ms",
                        JsonValue::Integer(i64::try_from(ms).unwrap_or(i64::MAX)),
                    ));
                }
                if let Some(reason) = &g.reason {
                    pairs.push(("reason", JsonValue::String(reason.clone())));
                }
                if let Some(errs) = g.errors {
                    pairs.push((
                        "errors",
                        JsonValue::Integer(i64::try_from(errs).unwrap_or(0)),
                    ));
                }
                if let Some(warns) = g.warnings {
                    pairs.push((
                        "warnings",
                        JsonValue::Integer(i64::try_from(warns).unwrap_or(0)),
                    ));
                }
                if let Some(out) = &g.output
                    && !out.is_empty()
                {
                    pairs.push(("output", JsonValue::String(out.clone())));
                }
                JsonValue::from_pairs(pairs)
            })
            .collect();

        let mut root_pairs = vec![
            ("status", JsonValue::String(self.status.as_str().to_owned())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            (
                "score",
                match self.score {
                    Some(s) => JsonValue::Integer(i64::from(s)),
                    None => JsonValue::Null,
                },
            ),
            (
                "cwd",
                JsonValue::String(self.cwd.to_string_lossy().into_owned()),
            ),
            (
                "total_duration_ms",
                JsonValue::Integer(i64::try_from(self.total_duration_ms()).unwrap_or(i64::MAX)),
            ),
            ("gates", JsonValue::Array(gates_json)),
        ];
        if let Some(pct) = self.coverage_pct {
            root_pairs.push(("coverage_pct", JsonValue::Number(pct)));
        }
        if let Some(ref receipt) = self.receipt {
            root_pairs.push(("receipt", receipt.to_json()));
        }
        JsonValue::from_pairs(root_pairs)
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd = resolve_cwd(None);
    let mut mode = OutputMode::Human;
    let mut strict = StrictMode::Normal;
    let mut timeout_secs: Option<u64> = None;
    let mut skip = Vec::new();
    let mut fail_fast = false;
    let mut verify_unsafe = false;
    let mut receipt_path: Option<PathBuf> = None;
    let mut coverage = false;
    let mut min_coverage: Option<f64> = None;
    let mut members = Vec::new();
    let mut no_cache = false;

    let mut cur = ArgCursor::new(args);
    let mut cli_err: Option<String> = None;
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: ohmyrust gate [--cwd <dir>] [--strict] [--member <name>] [--no-cache] [--timeout <secs>] [--skip <steps>] [--fail-fast] [--verify-unsafe] [--coverage] [--min-coverage <0-100>] [--receipt [path]] [--json]"
            );
            return 0;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else if arg == "--strict" {
            strict = StrictMode::Strict;
        } else if arg == "--no-cache" {
            no_cache = true;
        } else if arg == "--fail-fast" {
            fail_fast = true;
        } else if arg == "--verify-unsafe" {
            verify_unsafe = true;
        } else if arg == "--coverage" {
            coverage = true;
        } else if arg == "--receipt" {
            let val = cur
                .take_optional_positional()
                .unwrap_or(".ohmyrust/receipt.json");
            receipt_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--receipt=") {
            if val.is_empty() {
                cli_err = Some("--receipt requires a non-empty path".to_owned());
                break;
            }
            receipt_path = Some(PathBuf::from(val));
        } else {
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
            match required_value(&mut cur, arg, "--timeout") {
                Ok(Some(val)) => {
                    let Ok(sec) = val.parse::<u64>() else {
                        cli_err = Some(format!("Invalid --timeout '{val}'"));
                        break;
                    };
                    if sec == 0 {
                        cli_err = Some("--timeout must be greater than 0".to_owned());
                        break;
                    }
                    timeout_secs = Some(sec);
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--skip") {
                Ok(Some(val)) => {
                    push_csv(&mut skip, val);
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    cli_err = Some(err);
                    break;
                }
            }
            match required_value(&mut cur, arg, "--min-coverage") {
                Ok(Some(val)) => {
                    let Ok(pct) = val.parse::<f64>() else {
                        cli_err = Some(format!("Invalid --min-coverage '{val}'"));
                        break;
                    };
                    if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                        cli_err = Some("--min-coverage must be between 0 and 100".to_owned());
                        break;
                    }
                    min_coverage = Some(pct);
                    coverage = true;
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

    // Accept only names already recognized by the gate runner, including its audit alias.
    const SKIP_STEPS: &[&str] = &[
        "static_audit",
        "audit",
        "fmt",
        "clippy",
        "test",
        "nextest",
        "doctest",
        "deny",
        "machete",
        "coverage",
        "unsafe_verify",
    ];
    let cli_err = cli_err.or_else(|| {
        skip.iter()
            .find(|name| !SKIP_STEPS.contains(&name.as_str()))
            .map(|name| format!("Unknown --skip step {name:?}"))
    });

    if let Some(err) = cli_err {
        if mode == OutputMode::Json {
            let val = JsonValue::from_pairs(vec![
                ("status", JsonValue::String("error".to_owned())),
                ("exit_code", JsonValue::Integer(2)),
                ("error", JsonValue::String(err)),
            ]);
            println!("{}", val.to_pretty_string());
        } else {
            eprintln!("Error: {err}");
        }
        return 2;
    }

    let timeout_secs = effective_timeout_secs(timeout_secs, &load_gate_overrides(&cwd));
    let report = run_gate(&GateOptions {
        cwd,
        strict,
        timeout_secs,
        skip,
        fail_fast,
        verify_unsafe,
        receipt_path,
        coverage,
        min_coverage,
        members,
        no_cache,
    });

    match mode {
        OutputMode::Json => {
            write_stdout_line(&report.to_json().to_pretty_string());
        }
        OutputMode::Human => {
            if let Some(err) = &report.error {
                eprintln!("Error: {err}");
            } else {
                if !write_stdout_line(&format!(
                    "ohmyrust gate — {} ({})",
                    report.status.as_str().to_uppercase(),
                    report.cwd.display()
                )) {
                    return report.exit_code;
                }
                for g in &report.gates {
                    let extra = if let Some(r) = &g.reason {
                        format!(" ({r})")
                    } else if let Some(ms) = g.duration_ms {
                        format!(" ({ms}ms)")
                    } else {
                        String::new()
                    };
                    if !write_stdout_line(&format!(
                        "  - {}: {}{extra}",
                        g.name,
                        g.status.as_str().to_uppercase()
                    )) {
                        return report.exit_code;
                    }
                    if let Some(out) = &g.output
                        && !out.is_empty()
                        && !write_stdout_line(&sanitize_terminal_text(out))
                    {
                        return report.exit_code;
                    }
                }
                if !report.gates.is_empty() && !write_stdout_line(&report.format_duration_table()) {
                    return report.exit_code;
                }
                if let Some(ref receipt) = report.receipt
                    && receipt.tainted
                {
                    write_stdout_line(&format!(
                        "  [TAINTED RECEIPT] {}",
                        sanitize_terminal_text(&receipt.taint_reasons.join("; "))
                    ));
                }
            }
        }
    }

    report.exit_code
}
