use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit_anti_cheat::{
    check_broad_allow, check_trivial_attr_reason, collect_changed_rel_paths,
    extract_reason_literal, has_inline_waiver, inspect_safety_comment, is_trivial_reason,
};
use crate::audit_async::AsyncFunctions;
use crate::audit_cargo::{
    audit_cargo_tomls, has_unbounded_channel, is_waived, load_waivers_with_findings,
};
use crate::audit_rules::{
    collect_attribute_span, collect_multiline_span, has_box_dyn_error_pub_api, has_raw_bool_param,
    has_unsafe_item, is_silent_error_drop,
};
use crate::audit_scope::{Scope, classify_path};
use crate::audit_strip::{
    contains_word, count_clone_calls, has_hardcoded_secret, has_macro_call, has_method_call,
    strip_with_comment_boundaries,
};
use crate::cli::StrictMode;
use crate::fs_util::resolve_cwd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warn,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RuleDef {
    pub id: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
}

pub use crate::audit_cargo::RULES;

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub scope: Scope,
}

impl Finding {
    pub(crate) fn new(
        rule: &str,
        severity: Severity,
        file: &str,
        line: usize,
        message: impl Into<String>,
        scope: Scope,
    ) -> Self {
        Self {
            rule: rule.to_owned(),
            severity,
            file: file.to_owned(),
            line,
            message: message.into(),
            scope,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Waiver {
    pub rule: String,
    pub reason: String,
    pub file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub cwd: PathBuf,
    pub strict: StrictMode,
    pub exclude: Vec<String>,
    pub rules_filter: Vec<String>,
    pub changed_only: bool,
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub status: String,
    pub exit_code: i32,
    pub score: u32,
    pub normalized_score: u32,
    pub cwd: PathBuf,
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub production_lines_scanned: usize,
    pub errors: usize,
    pub warnings: usize,
    pub waived_count: usize,
    pub findings_by_scope: BTreeMap<String, usize>,
    pub density_per_kloc: f64,
    pub findings: Vec<Finding>,
}

pub(crate) fn normalize_rel(root: &Path, full: &Path) -> String {
    full.strip_prefix(root)
        .unwrap_or(full)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Normalize one exclusion entry, or reject it when it is not a safe
/// workspace-relative path/glob. Backslashes are treated as separators on
/// every platform so a `.ohmyrustignore` written on Windows behaves the
/// same on Linux/macOS (and vice versa). Absolute paths (POSIX or
/// `C:\...`), `..` components and empty entries are rejected rather than
/// silently reinterpreted.
fn normalize_exclude_entry(raw: &str) -> Option<String> {
    let mut entry = raw.trim().replace('\\', "/");
    // Strip a leading "./" (possibly repeated) and trailing slashes.
    while let Some(rest) = entry.strip_prefix("./") {
        entry = rest.to_owned();
    }
    while entry.len() > 1 && entry.ends_with('/') {
        entry.pop();
    }
    if entry.is_empty() || entry == "." || entry.starts_with('/') {
        return None;
    }
    // Windows drive / UNC-style absolute paths, e.g. `C:/x` or `//host/x`.
    let bytes = entry.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in entry.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            _ => parts.push(part),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Parse `.ohmyrustignore` contents: one relative path prefix/glob per
/// line, blank lines and `#` comment lines ignored, unsafe entries
/// dropped (see [`normalize_exclude_entry`]).
fn parse_ohmyrustignore(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(normalize_exclude_entry)
        .collect()
}

/// Load `<cwd>/.ohmyrustignore`, if present. A symlinked ignore file is
/// only followed when its target stays inside the workspace, so audit
/// never reads (or is steered by) a file outside the tree being audited.
/// Missing/unreadable/escaping files simply contribute no entries.
fn load_ohmyrustignore(cwd: &Path) -> Vec<String> {
    let path = cwd.join(".ohmyrustignore");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() {
        let (Ok(target), Ok(root)) = (fs::canonicalize(&path), fs::canonicalize(cwd)) else {
            return Vec::new();
        };
        if !target.starts_with(&root) {
            return Vec::new();
        }
    } else if !meta.is_file() {
        return Vec::new();
    }
    fs::read_to_string(&path)
        .map(|content| parse_ohmyrustignore(&content))
        .unwrap_or_default()
}

/// Match one path segment against a glob segment (`*` = any run, `?` =
/// any single character; neither crosses `/` because segments are split
/// before this is called).
fn glob_segment_matches(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    // Classic two-pointer wildcard match with backtracking on `*`.
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star, mut retry) = (None, 0_usize);
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star = Some(pi);
            retry = ti;
            pi += 1;
        } else if let Some(star_pi) = star {
            pi = star_pi + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Match a `/`-separated glob against a `/`-separated relative path.
/// `**` as a whole segment matches zero or more segments.
fn glob_path_matches(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let seg: Vec<&str> = path.split('/').collect();
    fn rec(pat: &[&str], seg: &[&str]) -> bool {
        match pat.first() {
            None => seg.is_empty(),
            Some(&"**") => (0..=seg.len()).any(|skip| rec(&pat[1..], &seg[skip..])),
            Some(first) => {
                !seg.is_empty() && glob_segment_matches(first, seg[0]) && rec(&pat[1..], &seg[1..])
            }
        }
    }
    rec(&pat, &seg)
}

fn is_excluded(rel_path: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    let rel = rel_path.replace('\\', "/");
    prefixes.iter().any(|raw| {
        let Some(p) = normalize_exclude_entry(raw) else {
            return false;
        };
        if !p.contains(['*', '?']) {
            // Plain entry: exact path or directory prefix (unchanged
            // `--exclude` semantics).
            return rel == p || rel.starts_with(&format!("{p}/"));
        }
        // Glob entry: matches the path itself or any ancestor directory,
        // so `gen*` also excludes everything under a matching directory.
        // A glob without `/` additionally matches the file name at any
        // depth, gitignore-style (e.g. `*.gen.rs`).
        let mut candidate = rel.as_str();
        loop {
            if glob_path_matches(&p, candidate) {
                return true;
            }
            match candidate.rsplit_once('/') {
                Some((parent, _)) => candidate = parent,
                None => break,
            }
        }
        if !p.contains('/') {
            let name = rel.rsplit('/').next().unwrap_or(&rel);
            return glob_segment_matches(&p, name);
        }
        false
    })
}

pub(crate) fn collect_files(
    dir: &Path,
    ext_or_name: &str,
    match_exact_name: MatchKind,
    root: &Path,
    exclude: &[String],
    out: &mut Vec<PathBuf>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "node_modules" {
            continue;
        }
        let full = entry.path();
        let rel = normalize_rel(root, &full);
        if is_excluded(&rel, exclude) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files(&full, ext_or_name, match_exact_name, root, exclude, out);
        } else {
            let matched = match match_exact_name {
                MatchKind::ExactName => name_str == ext_or_name,
                MatchKind::Suffix => name_str.ends_with(ext_or_name),
            };
            if matched {
                out.push(full);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum MatchKind {
    ExactName,
    Suffix,
}

pub fn audit_file(file_path: &Path, rel_path: &str) -> Vec<Finding> {
    audit_file_with_inline(file_path, rel_path).0
}

fn audit_file_with_inline(file_path: &Path, rel_path: &str) -> (Vec<Finding>, usize, usize, usize) {
    let Ok(content) = fs::read_to_string(file_path) else {
        return (Vec::new(), 0, 0, 0);
    };
    let lines: Vec<&str> = content.lines().collect();
    let line_count = lines.len();
    let (raw_findings, production_lines) = audit_lines(&lines, rel_path);
    let mut kept = Vec::new();
    let mut inline_waived = 0_usize;
    for f in raw_findings {
        if has_inline_waiver(&lines, f.line.saturating_sub(1), &f.rule) {
            inline_waived += 1;
        } else {
            kept.push(f);
        }
    }
    (kept, inline_waived, line_count, production_lines)
}

#[derive(Clone, Copy)]
struct LineScope {
    before_attribute: Scope,
    code: Scope,
}

fn line_scopes(stripped: &[String], path_scope: Scope) -> Vec<LineScope> {
    let file_is_test = path_scope == Scope::Test;
    let mut cfg_test_pending = false;
    let mut cfg_test_active = false;
    let mut cfg_test_depth = 0_i32;
    stripped
        .iter()
        .enumerate()
        .map(|(idx, code)| {
            let code_trimmed = code.trim();
            let single_line_test_attribute = code_trimmed.starts_with("#[cfg(test)]")
                || code_trimmed.starts_with("#[cfg(all(test")
                || code_trimmed.starts_with("#[test]")
                || code_trimmed.starts_with("#[tokio::test")
                || code_trimmed.starts_with("#[async_std::test")
                || code_trimmed.starts_with("#[rstest]")
                || code_trimmed.starts_with("#[rstest::rstest]")
                || code_trimmed.starts_with("#[sqlx::test");
            // A `#[cfg(...)]` that does not close on this line may still be a
            // `#[cfg(test)]` / `#[cfg(all(test, ...))]` spread over several lines
            // (rustfmt wraps long cfg attributes this way). Join forward to the
            // closing `]` and re-check the same prefixes with whitespace removed.
            let is_test_attribute = single_line_test_attribute
                || (code_trimmed.starts_with("#[cfg(") && !code_trimmed.contains(')') && {
                    let span = collect_multiline_span(stripped, idx, &[']'], 8);
                    let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
                    compact.starts_with("#[cfg(test)]") || compact.starts_with("#[cfg(all(test")
                });
            let in_test_pre = file_is_test || cfg_test_active || cfg_test_pending;
            if is_test_attribute {
                cfg_test_pending = true;
            }

            let in_test = file_is_test || cfg_test_active || cfg_test_pending;

            if cfg_test_pending || cfg_test_active {
                let mut saw_brace = false;
                for ch in code.chars() {
                    if ch == '{' {
                        cfg_test_depth += 1;
                        cfg_test_active = true;
                        cfg_test_pending = false;
                        saw_brace = true;
                    } else if ch == '}' {
                        cfg_test_depth -= 1;
                    }
                }
                if cfg_test_pending && !saw_brace && code_trimmed.ends_with(';') {
                    cfg_test_pending = false;
                }
                if cfg_test_active && cfg_test_depth <= 0 {
                    cfg_test_active = false;
                    cfg_test_depth = 0;
                }
            }
            LineScope {
                before_attribute: if in_test_pre { Scope::Test } else { path_scope },
                code: if in_test { Scope::Test } else { path_scope },
            }
        })
        .collect()
}

fn audit_lines(lines: &[&str], rel_path: &str) -> (Vec<Finding>, usize) {
    let mut comment_boundaries = Vec::new();
    let stripped = strip_with_comment_boundaries(lines, |line, column| {
        comment_boundaries.push((line, column));
    });
    let mut findings = Vec::new();

    let path_scope = classify_path(rel_path);
    let is_lib_rs = rel_path == "src/lib.rs" || rel_path.ends_with("/src/lib.rs");
    let mut blocking_candidates: Vec<(usize, Scope)> = Vec::new();

    let scopes = line_scopes(&stripped, path_scope);
    let async_functions = AsyncFunctions::scan(&stripped, &comment_boundaries, |line| {
        scopes[line].code.is_production_code()
    });
    let mut prod_clone_count: usize = 0;
    let mut production_lines = 0_usize;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_num = idx + 1;
        let code = &stripped[idx];
        let code_trimmed = code.trim();
        let LineScope {
            before_attribute,
            code: finding_scope,
        } = scopes[idx];
        if finding_scope == Scope::Production {
            production_lines += 1;
        }
        if before_attribute != Scope::Test && has_hardcoded_secret(raw_line) {
            findings.push(Finding {
                rule: "HARDCODED_SECRET".to_owned(),
                severity: Severity::Error,
                file: rel_path.to_owned(),
                line: line_num,
                scope: before_attribute,
                message: "Potential hardcoded secret/private key detected; load from environment or secret manager.".to_owned(),
            });
        }
        if let Some(pos) = raw_line.find("ohmyrust:allow") {
            let rest = &raw_line[pos + "ohmyrust:allow".len()..];
            if let Some(reason) = extract_reason_literal(rest)
                && is_trivial_reason(reason)
            {
                findings.push(Finding {
                    rule: "TRIVIAL_WAIVER_REASON".to_owned(),
                    severity: Severity::Error,
                    file: rel_path.to_owned(),
                    line: line_num,
                    scope: before_attribute,
                    message: format!(
                        "Inline waiver reason \"{reason}\" is trivial; explain the invariant or constraint (>= 12 chars)."
                    ),
                });
            }
        }
        if code_trimmed.is_empty() {
            continue;
        }

        if finding_scope.is_production_code() {
            prod_clone_count += count_clone_calls(code);
        }

        // Build scripts are deliberately excluded from PROD_UNWRAP and
        // PROD_PANIC_MACRO: expect/panic aborts the build loudly at build time,
        // not on a user's runtime path.
        if finding_scope == Scope::Production
            && (has_method_call(code, "unwrap") || has_method_call(code, "expect"))
        {
            findings.push(Finding {
                rule: "PROD_UNWRAP".to_owned(),
                severity: Severity::Error,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Avoid .unwrap()/.expect() in production code; propagate with ? or handle explicitly.".to_owned(),
            });
        }

        if has_unsafe_item(code) {
            let mut has_safety = raw_line.contains("SAFETY:");
            let mut back = idx;
            while !has_safety && back > 0 {
                back -= 1;
                let prev = lines[back].trim();
                let is_comment_line = prev.starts_with("//")
                    || prev.starts_with("/*")
                    || prev.starts_with('*')
                    || prev.ends_with("*/");
                if is_comment_line && prev.contains("SAFETY:") {
                    has_safety = true;
                    break;
                }
                if !(prev.is_empty() || is_comment_line || prev.starts_with("#[")) {
                    break;
                }
            }
            if !has_safety {
                findings.push(Finding {
                    rule: "UNDOCUMENTED_UNSAFE".to_owned(),
                    severity: Severity::Error,
                    file: rel_path.to_owned(),
                    line: line_num,
                    scope: finding_scope,
                    message: "unsafe block/fn missing preceding // SAFETY: comment.".to_owned(),
                });
            } else if let (Some(weak_finding), _) =
                inspect_safety_comment(lines, idx, rel_path, line_num, finding_scope)
            {
                findings.push(weak_finding);
            }
        }

        let is_allow_attribute =
            code_trimmed.starts_with("#[allow(") || code_trimmed.starts_with("#![allow(");
        let is_suppression_attribute = is_allow_attribute
            || code_trimmed.starts_with("#[expect(")
            || code_trimmed.starts_with("#![expect(");
        if is_suppression_attribute {
            let attribute = collect_attribute_span(lines, idx, 32);
            if let Some(f) = check_broad_allow(&attribute, rel_path, line_num, finding_scope) {
                findings.push(f);
            }
            if let Some(f) =
                check_trivial_attr_reason(&attribute, rel_path, line_num, finding_scope)
            {
                findings.push(f);
            }
            // Missing reasons remain warnings even in tests and benches: they never
            // increase the error count, while still making suppressions visible.
            if is_allow_attribute && extract_reason_literal(&attribute).is_none() {
                findings.push(Finding {
                    rule: "ALLOW_WITHOUT_REASON".to_owned(),
                    severity: Severity::Warn,
                    file: rel_path.to_owned(),
                    line: line_num,
                    scope: finding_scope,
                    message: "#[allow(...)] should include reason = \"...\" (or use #[expect(..., reason = \"...\")]).".to_owned(),
                });
            }
        }

        if finding_scope.is_production_code()
            && (has_macro_call(code, "dbg") || has_macro_call(code, "todo"))
        {
            findings.push(Finding {
                rule: "DBG_OR_TODO".to_owned(),
                severity: Severity::Warn,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Remove dbg!()/todo!() macro from production code.".to_owned(),
            });
        }

        if finding_scope == Scope::Production
            && (has_macro_call(code, "panic")
                || has_macro_call(code, "unimplemented")
                || has_macro_call(code, "unreachable"))
        {
            findings.push(Finding {
                rule: "PROD_PANIC_MACRO".to_owned(),
                severity: Severity::Error,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Avoid panic!()/unimplemented!()/unreachable!() in production code; return a typed Result.".to_owned(),
            });
        }

        let fn_span = if contains_word(code, "fn") && !code.contains('{') && !code.contains(';') {
            Some(collect_multiline_span(&stripped, idx, &['{', ';'], 12))
        } else {
            None
        };
        let fn_code = fn_span.as_deref().unwrap_or(code);

        if finding_scope.is_production_code() && has_raw_bool_param(fn_code) {
            findings.push(Finding {
                rule: "RAW_BOOL_PARAM".to_owned(),
                severity: Severity::Warn,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message:
                    "Prefer a two-variant enum over a raw bool parameter for call-site clarity."
                        .to_owned(),
            });
        }

        if finding_scope.is_production_code() && has_box_dyn_error_pub_api(fn_code) {
            findings.push(Finding {
                rule: "BOX_DYN_ERROR_API".to_owned(),
                severity: Severity::Warn,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Prefer a structured thiserror enum over Box<dyn Error> in public APIs."
                    .to_owned(),
            });
        }

        if finding_scope.is_production_code()
            && (code.contains("std::thread::sleep") || code.contains("std::fs::"))
        {
            blocking_candidates.push((line_num, finding_scope));
        }

        if async_functions.lock_lines.contains(&idx) {
            findings.push(Finding {
                rule: "MUTEX_ACROSS_AWAIT".to_owned(),
                severity: Severity::Error,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "std::sync::Mutex/RwLock in async fn risks holding lock across .await; use tokio::sync or isolate sync scope.".to_owned(),
            });
        }

        let let_span = if code_trimmed.starts_with("let") && !code_trimmed.contains(';') {
            Some(collect_multiline_span(&stripped, idx, &[';'], 5))
        } else {
            None
        };
        let let_code = let_span.as_deref().unwrap_or(code);
        if finding_scope.is_production_code() && is_silent_error_drop(let_code) {
            findings.push(Finding {
                rule: "SILENT_ERROR_DROP".to_owned(),
                severity: Severity::Error,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Silent `let _ = ...` drops Result from fallible I/O or channel call; handle or log explicitly.".to_owned(),
            });
        }

        if finding_scope.is_production_code()
            && is_lib_rs
            && (has_macro_call(code, "println") || has_macro_call(code, "eprintln"))
        {
            findings.push(Finding {
                rule: "PRINTLN_IN_LIB".to_owned(),
                severity: Severity::Warn,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Avoid println!/eprintln! in library code; use tracing or return structured output.".to_owned(),
            });
        }

        if finding_scope.is_production_code() && code.contains("mem::transmute") {
            findings.push(Finding {
                rule: "TRANSMUTE_USAGE".to_owned(),
                severity: Severity::Error,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message:
                    "Avoid std::mem::transmute in production; use safe conversions or bytemuck."
                        .to_owned(),
            });
        }

        if finding_scope.is_production_code() && has_unbounded_channel(code) {
            findings.push(Finding {
                rule: "UNBOUNDED_CHANNEL".to_owned(),
                severity: Severity::Warn,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Unbounded channel risks unbounded memory growth; prefer bounded channel with backpressure.".to_owned(),
            });
        }
    }

    if async_functions.has_async_fn {
        for (line_num, finding_scope) in blocking_candidates {
            findings.push(Finding {
                rule: "BLOCKING_IN_ASYNC_FILE".to_owned(),
                severity: Severity::Warn,
                file: rel_path.to_owned(),
                line: line_num,
                scope: finding_scope,
                message: "Blocking std::fs/std::thread::sleep in file containing async fn; use tokio::fs or spawn_blocking.".to_owned(),
            });
        }
    }

    if path_scope.is_production_code() && lines.len() > 800 {
        findings.push(Finding {
            rule: "LARGE_FILE_LOC".to_owned(),
            severity: Severity::Warn,
            file: rel_path.to_owned(),
            line: 1,
            scope: path_scope,
            message: format!(
                "File has {} lines (exceeds 800-line ceiling); consider splitting into smaller modules.",
                lines.len()
            ),
        });
    }

    if path_scope.is_production_code() && prod_clone_count >= 8 {
        findings.push(Finding {
            rule: "CLONE_DENSITY".to_owned(),
            severity: Severity::Warn,
            file: rel_path.to_owned(),
            line: 1,
            scope: path_scope,
            message: format!(
                "High .clone() count ({prod_clone_count}) in production code; check if borrowing (&str, &[T]) removes copies."
            ),
        });
    }

    (findings, production_lines)
}

pub fn run_audit(opts: &AuditOptions) -> AuditReport {
    let cwd = resolve_cwd(Some(&opts.cwd));
    let changed_filter = if opts.changed_only {
        collect_changed_rel_paths(&cwd)
    } else {
        None
    };

    // `.ohmyrustignore` entries merge with CLI `--exclude` entries
    // before any file collection.
    let mut exclude = opts.exclude.clone();
    exclude.extend(load_ohmyrustignore(&cwd));

    let mut rs_files = Vec::new();
    collect_files(
        &cwd,
        ".rs",
        MatchKind::Suffix,
        &cwd,
        &exclude,
        &mut rs_files,
    );
    if let Some(ref changed) = changed_filter {
        rs_files.retain(|f| {
            let rel = normalize_rel(&cwd, f);
            changed.iter().any(|c| c == &rel)
        });
    }

    let mut raw_findings = audit_cargo_tomls(&cwd, &exclude);
    if let Some(ref changed) = changed_filter {
        raw_findings.retain(|f| changed.iter().any(|c| c == &f.file));
    }

    let mut lines_scanned = 0_usize;
    let mut production_lines_scanned = 0_usize;
    let mut waived_count = 0_usize;
    if rs_files.len() >= 8 {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(rs_files.len());
        let chunk_size = rs_files.len().div_ceil(workers);
        let chunk_results: Vec<(usize, usize, usize, Vec<Finding>)> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for chunk in rs_files.chunks(chunk_size) {
                let cwd_ref = &cwd;
                handles.push(s.spawn(move || {
                    let mut local_lines = 0_usize;
                    let mut local_production_lines = 0_usize;
                    let mut local_waived = 0_usize;
                    let mut local_findings = Vec::new();
                    for file in chunk {
                        let rel = normalize_rel(cwd_ref, file);
                        let (ff, iw, lc, pc) = audit_file_with_inline(file, &rel);
                        local_lines += lc;
                        local_production_lines += pc;
                        local_waived += iw;
                        local_findings.extend(ff);
                    }
                    (
                        local_lines,
                        local_production_lines,
                        local_waived,
                        local_findings,
                    )
                }));
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        for (l, p, w, f) in chunk_results {
            lines_scanned += l;
            production_lines_scanned += p;
            waived_count += w;
            raw_findings.extend(f);
        }
    } else {
        for file in &rs_files {
            let rel = normalize_rel(&cwd, file);
            let (file_findings, inline_waived, lc, pc) = audit_file_with_inline(file, &rel);
            lines_scanned += lc;
            production_lines_scanned += pc;
            waived_count += inline_waived;
            raw_findings.extend(file_findings);
        }
    }

    let (waivers, project_waiver_findings) = load_waivers_with_findings(&cwd);
    raw_findings.extend(project_waiver_findings);
    if let Some(ref changed) = changed_filter {
        raw_findings.retain(|f| changed.iter().any(|c| c == &f.file));
    }

    if !opts.rules_filter.is_empty() {
        raw_findings.retain(|f| opts.rules_filter.iter().any(|r| r == &f.rule));
    }

    let mut findings = Vec::new();
    for f in raw_findings {
        if is_waived(&f, &waivers) {
            waived_count += 1;
        } else {
            findings.push(f);
        }
    }

    let errors = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.severity == Severity::Warn)
        .count();

    let mut findings_by_scope = BTreeMap::new();
    for scope in [
        Scope::Production,
        Scope::Test,
        Scope::Bench,
        Scope::Example,
        Scope::BuildScript,
    ] {
        findings_by_scope.insert(scope.as_str().to_owned(), 0_usize);
    }
    for finding in &findings {
        *findings_by_scope
            .entry(finding.scope.as_str().to_owned())
            .or_insert(0) += 1;
    }
    let production_finding_count = findings
        .iter()
        .filter(|f| f.scope == Scope::Production)
        .count();
    let density_per_kloc = if production_lines_scanned == 0 {
        0.0
    } else {
        let count = f64::from(u32::try_from(production_finding_count).unwrap_or(u32::MAX));
        let lines = f64::from(u32::try_from(production_lines_scanned).unwrap_or(u32::MAX));
        (count * 10_000.0 / lines).round() / 10.0
    };

    let penalty = errors
        .saturating_mul(15)
        .saturating_add(warnings.saturating_mul(5));
    let score = 100_u32.saturating_sub(u32::try_from(penalty).unwrap_or(100));
    let prod_errors = findings
        .iter()
        .filter(|f| f.scope == Scope::Production && f.severity == Severity::Error)
        .count();
    let prod_warnings = findings
        .iter()
        .filter(|f| f.scope == Scope::Production && f.severity == Severity::Warn)
        .count();
    let normalized_score =
        compute_normalized_score(prod_errors, prod_warnings, production_lines_scanned, score);
    let failed = errors > 0 || (opts.strict == StrictMode::Strict && warnings > 0);

    let status = if failed {
        "fail"
    } else if warnings > 0 {
        "warn"
    } else {
        "pass"
    };

    AuditReport {
        status: status.to_owned(),
        exit_code: if failed { 2 } else { 0 },
        score,
        normalized_score,
        cwd,
        files_scanned: rs_files.len(),
        lines_scanned,
        production_lines_scanned,
        errors,
        warnings,
        waived_count,
        findings_by_scope,
        density_per_kloc,
        findings,
    }
}

/// Compute a 0-100 size-normalized score from severity-weighted production finding density.
/// Uses a 1,000-line floor so small repos match the raw `score` scale while large workspaces
/// with low finding density do not bottom out at 0.
pub(crate) fn compute_normalized_score(
    prod_errors: usize,
    prod_warnings: usize,
    production_lines_scanned: usize,
    raw_score: u32,
) -> u32 {
    if production_lines_scanned == 0 {
        return raw_score;
    }
    let weighted = prod_errors
        .saturating_mul(15)
        .saturating_add(prod_warnings.saturating_mul(5));
    if weighted == 0 {
        return 100;
    }
    let effective_lines = u128::try_from(production_lines_scanned.max(1000)).unwrap_or(1000);
    let numerator = u128::try_from(weighted)
        .unwrap_or(u128::MAX)
        .saturating_mul(1000);
    let penalty = numerator.div_ceil(effective_lines).min(100);
    100_u32.saturating_sub(u32::try_from(penalty).unwrap_or(100))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ohmyrustignore_skips_comments_blanks_and_unsafe_entries() {
        let entries = parse_ohmyrustignore(
            "# generated code\n\n  vendored/gen  \n./fixtures/\n*.gen.rs\n../outside\n/abs/path\nC:\\windows\\abs\nsrc\\windows\\gen\n# trailing comment\n",
        );
        assert_eq!(
            entries,
            vec![
                "vendored/gen".to_owned(),
                "fixtures".to_owned(),
                "*.gen.rs".to_owned(),
                "src/windows/gen".to_owned(),
            ]
        );
    }

    #[test]
    fn is_excluded_supports_prefixes_and_globs() {
        let entries = vec![
            "generated".to_owned(),
            "*.gen.rs".to_owned(),
            "vendor/**/proto".to_owned(),
            "src\\windows".to_owned(),
        ];
        assert!(is_excluded("generated/a.rs", &entries));
        assert!(is_excluded("src/model.gen.rs", &entries));
        assert!(is_excluded("vendor/x/y/proto/a.rs", &entries));
        assert!(is_excluded("src/windows/a.rs", &entries));
        assert!(!is_excluded("src/generated.rs", &entries));
        assert!(!is_excluded("src/lib.rs", &entries));
    }
}
