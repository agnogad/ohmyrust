use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::audit::{AuditOptions, run_audit};
use crate::audit_strip::strip_comments_and_strings;
use crate::cli::{ApplyMode, ArgCursor, OutputMode, OverwriteMode, StrictMode, required_value};
use crate::fs_util::{atomic_write, resolve_cwd, run_command_with_timeout, tail_chars};
use crate::init::{HooksMode, InitOptions, plan_init};
use crate::json::JsonValue;

mod git_subtables;
use git_subtables::pin_git_subtables;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinGitMode {
    Skip,
    Pin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowChecksMode {
    Skip,
    Fix,
}

#[derive(Debug, Clone)]
pub struct FixOptions {
    pub cwd: PathBuf,
    pub apply: ApplyMode,
    pub resolve_wrapper: Option<String>,
    pub pin_git: PinGitMode,
    pub fix_overflow_checks: OverflowChecksMode,
}

#[derive(Debug, Clone)]
pub struct FixStep {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct FixReport {
    pub status: String,
    pub exit_code: i32,
    pub cwd: PathBuf,
    pub applied: bool,
    pub steps: Vec<FixStep>,
    pub audit_score_after: Option<u32>,
}

pub fn run_fix(cwd_opt: Option<&Path>, apply: ApplyMode) -> FixReport {
    run_fix_with_options(&FixOptions {
        cwd: resolve_cwd(cwd_opt),
        apply,
        resolve_wrapper: None,
        pin_git: PinGitMode::Skip,
        fix_overflow_checks: OverflowChecksMode::Skip,
    })
}

fn apply_wrapper_resolution(cwd: &Path, wrapper: &str, apply: ApplyMode) -> FixStep {
    let valid = ["kache", "sccache", "cargo-steward"];
    if !valid.contains(&wrapper) {
        return FixStep {
            name: "resolve_wrapper".to_owned(),
            status: "fail".to_owned(),
            detail: format!("Invalid wrapper '{wrapper}'. Valid: {}", valid.join(", ")),
        };
    }
    let config_path = cwd.join(".cargo").join("config.toml");
    let existing = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return FixStep {
                name: "resolve_wrapper".to_owned(),
                status: "fail".to_owned(),
                detail: format!("Failed to read {}: {e}", config_path.display()),
            };
        }
    };
    let mut lines: Vec<String> = existing.lines().map(str::to_owned).collect();
    let mut replaced = false;
    for line in &mut lines {
        let trimmed = line.trim_start();
        if let Some(after) = trimmed.strip_prefix("rustc-wrapper")
            && after.trim_start().starts_with('=')
        {
            *line = format!("rustc-wrapper = \"{wrapper}\"");
            replaced = true;
        }
    }
    if !replaced {
        let entry = format!("rustc-wrapper = \"{wrapper}\"");
        if let Some(build_idx) = lines.iter().position(|l| l.trim() == "[build]") {
            lines.insert(build_idx + 1, entry);
        } else {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push("[build]".to_owned());
            lines.push(entry);
        }
    }
    let updated = format!("{}\n", lines.join("\n"));
    if apply == ApplyMode::Apply {
        if let Some(parent) = config_path.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            return FixStep {
                name: "resolve_wrapper".to_owned(),
                status: "fail".to_owned(),
                detail: e.to_string(),
            };
        }
        if let Err(e) = atomic_write(&config_path, updated.as_bytes()) {
            return FixStep {
                name: "resolve_wrapper".to_owned(),
                status: "fail".to_owned(),
                detail: e.to_string(),
            };
        }
        FixStep {
            name: "resolve_wrapper".to_owned(),
            status: "pass".to_owned(),
            detail: format!("Set rustc-wrapper = \"{wrapper}\" in .cargo/config.toml."),
        }
    } else {
        FixStep {
            name: "resolve_wrapper".to_owned(),
            status: "dry_run".to_owned(),
            detail: format!("Would set rustc-wrapper = \"{wrapper}\" in .cargo/config.toml."),
        }
    }
}

fn is_safe_git_url(url: &str) -> bool {
    !url.is_empty()
        && !url.starts_with('-')
        && (url.starts_with("https://")
            || url.starts_with("http://")
            || url.starts_with("ssh://")
            || url.starts_with("git://"))
}

fn strip_toml_line_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn extract_git_url(line: &str) -> Option<String> {
    let line = strip_toml_line_comment(line);
    let mut start = 0;
    while let Some(pos) = line[start..].find("git") {
        let abs = start + pos;
        let before_ok = abs == 0 || !line.as_bytes()[abs - 1].is_ascii_alphanumeric();
        let after = &line[abs + 3..];
        if before_ok && let Some(after_eq) = after.trim_start().strip_prefix('=') {
            let after_eq = after_eq.trim_start();
            let quote = after_eq.chars().next()?;
            if quote != '"' && quote != '\'' {
                return None;
            }
            let url = after_eq[1..].split(quote).next()?.trim();
            return is_safe_git_url(url).then(|| url.to_owned());
        }
        start = abs + 3;
    }
    None
}

fn strip_inline_branch_attr(inside: &str) -> String {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in inside.chars() {
        if escaped {
            escaped = false;
            current.push(ch);
            continue;
        }
        match ch {
            '\\' if in_double => {
                escaped = true;
                current.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(ch);
            }
            ',' if !in_double && !in_single => {
                let t = current.trim();
                let is_branch =
                    t.starts_with("branch") && t["branch".len()..].trim_start().starts_with('=');
                if !t.is_empty() && !is_branch {
                    parts.push(t.to_owned());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let t = current.trim();
    let is_branch = t.starts_with("branch") && t["branch".len()..].trim_start().starts_with('=');
    if !t.is_empty() && !is_branch {
        parts.push(t.to_owned());
    }
    parts.join(", ")
}

fn render_pinned_git_line(line: &str, brace_start: usize, brace_end: usize, sha: &str) -> String {
    let prefix = &line[..=brace_start];
    let suffix = &line[brace_end + 1..];
    let cleaned_inner = strip_inline_branch_attr(&line[brace_start + 1..brace_end]);
    let sep = if cleaned_inner.is_empty() { "" } else { ", " };
    format!("{prefix} {cleaned_inner}{sep}rev = \"{sha}\" }}{suffix}")
}

/// Renders the existing git-pin recipe for a validated single inline dependency.
/// Unlike `fix --pin-git`, the caller supplies the revision from the lockfile.
pub(crate) fn pin_git_line_at_revision(line: &str, sha: &str) -> Option<String> {
    let start = line.find('{')?;
    let end = line.rfind('}').filter(|end| *end > start)?;
    (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| render_pinned_git_line(line, start, end, sha))
}

fn git_head(cwd: &Path, url: &str) -> Option<String> {
    let result = run_command_with_timeout(
        "git",
        &["ls-remote", "--", url, "HEAD"],
        Some(cwd),
        Duration::from_secs(15),
    )
    .ok()?;
    let sha = result.stdout.split_whitespace().next()?;
    (result.exit_code == 0 && sha.len() >= 7 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| sha.to_owned())
}

fn pin_git_dependencies(cwd: &Path, apply: ApplyMode) -> FixStep {
    let cargo_path = cwd.join("Cargo.toml");
    let Ok(content) = fs::read_to_string(&cargo_path) else {
        return FixStep {
            name: "pin_git".to_owned(),
            status: "fail".to_owned(),
            detail: "Failed to read Cargo.toml.".to_owned(),
        };
    };
    let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
    let newline = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut pinned = 0_usize;

    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed.starts_with('#')
            || !trimmed.contains("git")
            || trimmed.contains("rev =")
            || trimmed.contains("rev=")
            || trimmed.contains("tag =")
            || trimmed.contains("tag=")
        {
            continue;
        }
        if let Some(url) = extract_git_url(trimmed)
            && strip_toml_line_comment(line).rfind('}').is_some()
        {
            if apply == ApplyMode::DryRun {
                pinned += 1;
                continue;
            }
            if let Some(sha) = git_head(cwd, &url)
                && let code_part = strip_toml_line_comment(line)
                && let Some(brace_start) = code_part.find('{')
                && let Some(brace_end) = code_part.rfind('}')
                && brace_end > brace_start
            {
                *line = render_pinned_git_line(line, brace_start, brace_end, &sha);
                pinned += 1;
            }
        }
    }
    pinned += pin_git_subtables(cwd, &mut lines, apply, newline);

    if pinned == 0 {
        return FixStep {
            name: "pin_git".to_owned(),
            status: "pass".to_owned(),
            detail: "No unpinned git dependencies updated.".to_owned(),
        };
    }

    if apply == ApplyMode::Apply {
        let mut updated = lines.join(newline);
        if content.ends_with('\n') {
            updated.push_str(newline);
        }
        if let Err(e) = atomic_write(&cargo_path, updated.as_bytes()) {
            return FixStep {
                name: "pin_git".to_owned(),
                status: "fail".to_owned(),
                detail: e.to_string(),
            };
        }
        FixStep {
            name: "pin_git".to_owned(),
            status: "pass".to_owned(),
            detail: format!("Pinned {pinned} git dependency rev(s) in Cargo.toml."),
        }
    } else {
        FixStep {
            name: "pin_git".to_owned(),
            status: "dry_run".to_owned(),
            detail: format!("Would pin {pinned} git dependency rev(s) in Cargo.toml."),
        }
    }
}

fn fix_allow_reasons(cwd: &Path, apply: ApplyMode) -> FixStep {
    let mut rs_files = Vec::new();
    let mut stack = vec![cwd.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if name == "target" || name == ".git" || name == "node_modules" {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                rs_files.push(path);
            }
        }
    }

    let mut matched = 0_usize;
    let mut updated_files = 0_usize;
    let mut write_failures = 0_usize;
    for file in rs_files {
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        let lines: Vec<_> = content.lines().collect();
        let stripped_lines = strip_comments_and_strings(&lines);
        let mut changed = false;
        let mut out_lines = Vec::new();
        for (line, stripped) in lines.into_iter().zip(stripped_lines) {
            let trimmed = line.trim();
            let (code_only, trailing_comment) = match trimmed.find("//") {
                Some(pos) => (trimmed[..pos].trim_end(), &trimmed[pos..]),
                None => (trimmed, ""),
            };
            // Use the stripped line to find real attributes, but rewrite the original
            // line to retain indentation, lint names and comments.
            let stripped = stripped.trim_start();
            if let Some(attr_prefix) = ["#[allow(", "#![allow("]
                .into_iter()
                .find(|&prefix| code_only.starts_with(prefix) && stripped.starts_with(prefix))
                && code_only.ends_with(")]")
                && !code_only.contains("reason =")
                && !code_only.contains("reason=")
            {
                let inner = code_only[attr_prefix.len()..code_only.len() - 2]
                    .trim()
                    .trim_end_matches(',');
                if !inner.is_empty() {
                    matched += 1;
                    if apply == ApplyMode::Apply {
                        let indent_len = line.len() - line.trim_start().len();
                        let indent = &line[..indent_len];
                        let comment_suffix = if trailing_comment.is_empty() {
                            String::new()
                        } else {
                            format!(" {trailing_comment}")
                        };
                        out_lines.push(format!(
                            "{indent}{attr_prefix}{inner}, reason = \"TODO: document reason\")]\
                             {comment_suffix}"
                        ));
                        changed = true;
                        continue;
                    }
                }
            }
            out_lines.push(line.to_owned());
        }
        if changed {
            let trailing_nl = if content.ends_with('\n') { "\n" } else { "" };
            if atomic_write(
                &file,
                format!("{}{trailing_nl}", out_lines.join("\n")).as_bytes(),
            )
            .is_ok()
            {
                updated_files += 1;
            } else {
                write_failures += 1;
            }
        }
    }

    let detail = if write_failures > 0 {
        format!("Failed to write {write_failures} file(s) while updating allow reasons.")
    } else if matched == 0 {
        "No #[allow(...)] attributes missing reason.".to_owned()
    } else if apply == ApplyMode::Apply {
        format!(
            "Added reason placeholders to {matched} #[allow(...)] attribute(s) in {updated_files} file(s)."
        )
    } else {
        format!("Would add reason placeholders to {matched} #[allow(...)] attribute(s).")
    };
    FixStep {
        name: "allow_reasons".to_owned(),
        status: if write_failures > 0 {
            "fail"
        } else if matched > 0 && apply == ApplyMode::DryRun {
            "would_fix"
        } else {
            "pass"
        }
        .to_owned(),
        detail,
    }
}

#[path = "fix/overflow.rs"]
mod overflow;
use overflow::apply_fix_overflow_checks;

pub fn run_fix_with_options(opts: &FixOptions) -> FixReport {
    let cwd = resolve_cwd(Some(&opts.cwd));
    let apply = opts.apply;
    if !cwd.join("Cargo.toml").exists() {
        return FixReport {
            status: "fail".to_owned(),
            exit_code: 2,
            cwd,
            applied: apply == ApplyMode::Apply,
            steps: vec![FixStep {
                name: "preflight".to_owned(),
                status: "fail".to_owned(),
                detail: "No Cargo.toml found in target directory.".to_owned(),
            }],
            audit_score_after: None,
        };
    }

    let is_apply = apply == ApplyMode::Apply;
    let mut steps = Vec::new();

    if let Some(wrapper) = &opts.resolve_wrapper {
        steps.push(apply_wrapper_resolution(&cwd, wrapper, apply));
    }

    if opts.pin_git == PinGitMode::Pin {
        steps.push(pin_git_dependencies(&cwd, apply));
    }

    if opts.fix_overflow_checks == OverflowChecksMode::Fix {
        steps.push(apply_fix_overflow_checks(&cwd, apply));
    }

    // 1. Ensure BeautifulRust configs via init.
    let init_report = plan_init(&InitOptions {
        cwd: cwd.clone(),
        apply,
        overwrite: OverwriteMode::Preserve,
        linker: None,
        ci: None,
        hooks: HooksMode::None,
        bacon: false,
        workspace_hack: false,
    });
    let changed_count = init_report
        .actions
        .iter()
        .filter(|a| a.action_type != "skip")
        .count();
    steps.push(FixStep {
        name: "init_configs".to_owned(),
        status: if init_report.exit_code == 0 {
            "pass"
        } else {
            "fail"
        }
        .to_owned(),
        detail: if changed_count == 0 {
            "All BeautifulRust config files already present.".to_owned()
        } else if is_apply {
            format!("Created/updated {changed_count} config item(s).")
        } else {
            format!("Would create/update {changed_count} config item(s).")
        },
    });

    // 2. Formatting (cargo fmt --all or --check).
    let fmt_args: &[&str] = if is_apply {
        &["fmt", "--all"]
    } else {
        &["fmt", "--check"]
    };
    match run_command_with_timeout("cargo", fmt_args, Some(&cwd), Duration::from_secs(60)) {
        Ok(res) if res.exit_code == 0 => steps.push(FixStep {
            name: "rustfmt".to_owned(),
            status: "pass".to_owned(),
            detail: if is_apply {
                "Formatted workspace with cargo fmt --all.".to_owned()
            } else {
                "cargo fmt --check passed.".to_owned()
            },
        }),
        Ok(res) => steps.push(FixStep {
            name: "rustfmt".to_owned(),
            status: if is_apply { "fail" } else { "would_fix" }.to_owned(),
            detail: tail_chars(&res.stderr, 400),
        }),
        Err(err) => steps.push(FixStep {
            name: "rustfmt".to_owned(),
            status: "fail".to_owned(),
            detail: err.to_string(),
        }),
    }

    // 2b. Add reason = "..." placeholders before clippy --fix runs.
    steps.push(fix_allow_reasons(&cwd, apply));

    // 3. Clippy auto-fix when --apply is set.
    if is_apply {
        let clippy_args = [
            "clippy",
            "--fix",
            "--allow-dirty",
            "--allow-staged",
            "--all-targets",
            "--all-features",
        ];
        match run_command_with_timeout("cargo", &clippy_args, Some(&cwd), Duration::from_secs(120))
        {
            Ok(res) if res.exit_code == 0 => steps.push(FixStep {
                name: "clippy_fix".to_owned(),
                status: "pass".to_owned(),
                detail: "Applied safe cargo clippy --fix suggestions.".to_owned(),
            }),
            Ok(res) => steps.push(FixStep {
                name: "clippy_fix".to_owned(),
                status: "warn".to_owned(),
                detail: tail_chars(&res.stderr, 500),
            }),
            Err(err) => steps.push(FixStep {
                name: "clippy_fix".to_owned(),
                status: "fail".to_owned(),
                detail: err.to_string(),
            }),
        }
    } else {
        steps.push(FixStep {
            name: "clippy_fix".to_owned(),
            status: "dry_run".to_owned(),
            detail: "Pass --apply to run cargo clippy --fix --allow-dirty --allow-staged."
                .to_owned(),
        });
    }

    // 4. Re-run static audit to report remaining score.
    let audit = run_audit(&AuditOptions {
        cwd: cwd.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
    });
    steps.push(FixStep {
        name: "static_audit".to_owned(),
        status: audit.status.clone(),
        detail: format!(
            "score {}/100 ({} errors, {} warnings)",
            audit.score, audit.errors, audit.warnings
        ),
    });

    let has_fail = steps.iter().any(|s| s.status == "fail");
    FixReport {
        status: if has_fail { "fail" } else { "ok" }.to_owned(),
        exit_code: if has_fail { 2 } else { 0 },
        cwd,
        applied: is_apply,
        steps,
        audit_score_after: Some(audit.score),
    }
}

impl FixReport {
    pub fn to_json(&self) -> JsonValue {
        let steps_json: Vec<JsonValue> = self
            .steps
            .iter()
            .map(|s| {
                JsonValue::from_pairs(vec![
                    ("name", JsonValue::String(s.name.clone())),
                    ("status", JsonValue::String(s.status.clone())),
                    ("detail", JsonValue::String(s.detail.clone())),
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
            ("applied", JsonValue::Bool(self.applied)),
            (
                "audit_score_after",
                match self.audit_score_after {
                    Some(s) => JsonValue::Integer(i64::from(s)),
                    None => JsonValue::Null,
                },
            ),
            ("steps", JsonValue::Array(steps_json)),
        ])
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd_arg: Option<PathBuf> = None;
    let mut apply = ApplyMode::DryRun;
    let mut mode = OutputMode::Human;
    let mut resolve_wrapper: Option<String> = None;
    let mut pin_git = PinGitMode::Skip;
    let mut fix_overflow_checks = OverflowChecksMode::Skip;

    let mut cur = ArgCursor::new(args);
    let mut cli_err: Option<String> = None;
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: ohmyrust fix [--cwd <dir>] [--apply | --dry-run] [--pin-git] [--fix-overflow-checks] [--resolve-wrapper <name>] [--json]"
            );
            return 0;
        } else if arg == "--apply" {
            apply = ApplyMode::Apply;
        } else if arg == "--dry-run" {
            apply = ApplyMode::DryRun;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else if arg == "--pin-git" {
            pin_git = PinGitMode::Pin;
        } else if arg == "--fix-overflow-checks" {
            fix_overflow_checks = OverflowChecksMode::Fix;
        } else {
            match required_value(&mut cur, arg, "--resolve-wrapper") {
                Ok(Some(val)) => {
                    resolve_wrapper = Some(val.to_owned());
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
                    cwd_arg = Some(PathBuf::from(val));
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

    let report = run_fix_with_options(&FixOptions {
        cwd: resolve_cwd(cwd_arg.as_deref()),
        apply,
        resolve_wrapper,
        pin_git,
        fix_overflow_checks,
    });
    match mode {
        OutputMode::Json => println!("{}", report.to_json().to_pretty_string()),
        OutputMode::Human => {
            println!(
                "ohmyrust fix ({}) — {} ({})",
                if report.applied { "APPLIED" } else { "DRY-RUN" },
                report.status.to_uppercase(),
                report.cwd.display()
            );
            for s in &report.steps {
                println!("  - {}: {} — {}", s.name, s.status.to_uppercase(), s.detail);
            }
        }
    }

    report.exit_code
}
