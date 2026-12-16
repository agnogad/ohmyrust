use std::fs;
use std::path::Path;

use crate::audit::{Finding, MatchKind, RuleDef, Severity, Waiver, collect_files, normalize_rel};
use crate::audit_anti_cheat::is_trivial_reason;
use crate::audit_scope::{Scope, classify_path};
use crate::audit_strip::{contains_word, is_ident_byte};
use crate::fs_util::{is_valid_yyyy_mm_dd, today_utc};
use crate::json::{JsonValue, parse_json};
use crate::toml_util::toml_bracket_delta;

pub(crate) fn has_unbounded_channel(code: &str) -> bool {
    let bytes = code.as_bytes();
    for pat in ["unbounded_channel(", "unbounded_channel::", "::unbounded("] {
        let mut start = 0;
        while let Some(pos) = code[start..].find(pat) {
            let abs = start + pos;
            if pat.starts_with("::") || abs == 0 || !is_ident_byte(bytes[abs - 1]) {
                return true;
            }
            start = abs + pat.len();
        }
    }
    let mut start = 0;
    while let Some(pos) = code[start..].find("mpsc::channel") {
        let after = code[start + pos + "mpsc::channel".len()..].trim_start();
        let rest = if let Some(after_turbo) = after.strip_prefix("::<") {
            let mut depth = 1_usize;
            let mut end = after_turbo.len();
            let mut prev_char = '\0';
            for (idx, ch) in after_turbo.char_indices() {
                match ch {
                    '<' => depth += 1,
                    '>' if prev_char != '-' => {
                        depth -= 1;
                        if depth == 0 {
                            end = idx + 1;
                            break;
                        }
                    }
                    _ => {}
                }
                prev_char = ch;
            }
            after_turbo[end..].trim_start()
        } else {
            after
        };
        if let Some(after_paren) = rest.strip_prefix('(')
            && after_paren.trim_start().starts_with(')')
        {
            return true;
        }
        start += pos + "mpsc::channel".len();
    }
    false
}

pub const RULES: &[RuleDef] = &[
    RuleDef {
        id: "PROD_UNWRAP",
        severity: Severity::Error,
        summary: "Avoid .unwrap()/.expect() in production code",
    },
    RuleDef {
        id: "UNDOCUMENTED_UNSAFE",
        severity: Severity::Error,
        summary: "unsafe block/fn missing preceding // SAFETY: comment",
    },
    RuleDef {
        id: "MISSING_SAFETY_DOC",
        severity: Severity::Warn,
        summary: "pub unsafe fn missing a # Safety section in its doc comment",
    },
    RuleDef {
        id: "ALLOW_WITHOUT_REASON",
        severity: Severity::Warn,
        summary: "#[allow(...)] without reason = \"...\"",
    },
    RuleDef {
        id: "DBG_OR_TODO",
        severity: Severity::Warn,
        summary: "dbg!() or todo!() in production code",
    },
    RuleDef {
        id: "PROD_PANIC_MACRO",
        severity: Severity::Error,
        summary: "panic!()/unimplemented!()/unreachable!() in production code",
    },
    RuleDef {
        id: "RAW_BOOL_PARAM",
        severity: Severity::Warn,
        summary: "Raw bool parameter in fn signature; prefer a two-variant enum",
    },
    RuleDef {
        id: "BOX_DYN_ERROR_API",
        severity: Severity::Warn,
        summary: "Box<dyn Error> in public API; prefer typed thiserror enum",
    },
    RuleDef {
        id: "BLOCKING_IN_ASYNC_FILE",
        severity: Severity::Warn,
        summary: "Blocking std::fs/std::thread::sleep in file with async fn",
    },
    RuleDef {
        id: "SILENT_ERROR_DROP",
        severity: Severity::Error,
        summary: "let _ = ... drops fallible I/O or channel Result",
    },
    RuleDef {
        id: "CLONE_DENSITY",
        severity: Severity::Warn,
        summary: "High .clone() count (>=8) in production file",
    },
    RuleDef {
        id: "UNPINNED_GIT_DEP",
        severity: Severity::Warn,
        summary: "Git dependency in Cargo.toml without rev= or tag=",
    },
    RuleDef {
        id: "TOKIO_FULL_IN_LIB",
        severity: Severity::Warn,
        summary: "Library crate enables tokio features=[\"full\"]",
    },
    RuleDef {
        id: "MUTEX_ACROSS_AWAIT",
        severity: Severity::Error,
        summary: "std::sync::Mutex/RwLock in file with async fn; use tokio::sync or drop before .await",
    },
    RuleDef {
        id: "WILDCARD_DEP_VERSION",
        severity: Severity::Warn,
        summary: "Wildcard \"*\" dependency version in Cargo.toml",
    },
    RuleDef {
        id: "PRINTLN_IN_LIB",
        severity: Severity::Warn,
        summary: "println!/eprintln! in src/lib.rs; use tracing or return structured output",
    },
    RuleDef {
        id: "LARGE_FILE_LOC",
        severity: Severity::Warn,
        summary: "Production .rs file exceeds 800 lines; split into cohesive modules",
    },
    RuleDef {
        id: "TRANSMUTE_USAGE",
        severity: Severity::Error,
        summary: "std::mem::transmute in production code; prefer safe From/bytemuck/to_ne_bytes",
    },
    RuleDef {
        id: "HARDCODED_SECRET",
        severity: Severity::Error,
        summary: "Potential hardcoded secret or private key literal in source",
    },
    RuleDef {
        id: "UNBOUNDED_CHANNEL",
        severity: Severity::Warn,
        summary: "Unbounded channel (unbounded_channel/mpsc::channel); prefer bounded channel with backpressure",
    },
    RuleDef {
        id: "OPENSSL_SYS_DEP",
        severity: Severity::Warn,
        summary: "openssl/openssl-sys dependency in Cargo.toml; prefer pure-Rust rustls",
    },
    RuleDef {
        id: "BROAD_ALLOW_SUPPRESSION",
        severity: Severity::Error,
        summary: "Overly broad #![allow(...)] or allow(clippy::all/warnings) suppression",
    },
    RuleDef {
        id: "TRIVIAL_WAIVER_REASON",
        severity: Severity::Error,
        summary: "Waiver or #[allow]/#[expect] reason is trivial or placeholder (<12 chars)",
    },
    RuleDef {
        id: "WEAK_SAFETY_COMMENT",
        severity: Severity::Warn,
        summary: "// SAFETY: comment is too vague; state preconditions/invariants",
    },
    RuleDef {
        id: "OVERFLOW_CHECKS_DISABLED",
        severity: Severity::Warn,
        summary: "overflow-checks = false in Cargo.toml profile disables integer overflow checks",
    },
    RuleDef {
        id: "PROCESS_EXIT_IN_LIB",
        severity: Severity::Error,
        summary: "std::process::exit in library code; return an error or ExitCode to the caller",
    },
    RuleDef {
        id: "WORKSPACE_MSRV_DRIFT",
        severity: Severity::Warn,
        summary: "Workspace member rust-version diverges from [workspace.package].rust-version or peer members",
    },
    RuleDef {
        id: "WORKSPACE_DEP_DUPLICATION",
        severity: Severity::Warn,
        summary: "Workspace member duplicates or conflicts on a dependency version instead of using [workspace.dependencies]",
    },
    RuleDef {
        id: "HEAVY_DEFAULT_FEATURES",
        severity: Severity::Warn,
        summary: "Library crate depends on a feature-heavy crate (reqwest/sqlx/chrono/hyper/aws-sdk-*) without default-features = false",
    },
];

pub(crate) fn audit_cargo_tomls(cwd: &Path, exclude: &[String]) -> Vec<Finding> {
    let mut cargo_paths = Vec::new();
    collect_files(
        cwd,
        "Cargo.toml",
        MatchKind::ExactName,
        cwd,
        exclude,
        &mut cargo_paths,
    );
    let mut findings = Vec::new();
    let mut parsed_inputs: Vec<crate::audit_workspace::ManifestInput> =
        Vec::with_capacity(cargo_paths.len());

    for cargo_path in cargo_paths {
        let rel = normalize_rel(cwd, &cargo_path);
        let crate_dir = cargo_path.parent().unwrap_or(cwd);
        let Ok(content) = fs::read_to_string(&cargo_path) else {
            continue;
        };
        let has_lib = content.lines().any(|l| l.trim_start().starts_with("[lib]"))
            || crate_dir.join("src").join("lib.rs").exists();

        let raw_lines: Vec<&str> = content.lines().collect();
        let mut idx = 0;
        let mut in_dep_section = false;
        let mut in_dep_subtable = false;
        let mut subtable_crate: Option<String> = None;
        let mut subtable_start_line = 0_usize;
        let mut subtable_has_git = false;
        let mut subtable_has_pin = false;
        let mut subtable_openssl_reported = false;
        let flush_subtable = |findings: &mut Vec<Finding>,
                              has_git: &mut bool,
                              has_pin: &mut bool,
                              line: usize| {
            if *has_git && !*has_pin {
                findings.push(Finding::new(
                    "UNPINNED_GIT_DEP",
                    Severity::Warn,
                    &rel,
                    line,
                    "Git dependency without rev= or tag= (e.g. anomalyco/rune should pin a dev rev).",
                    classify_path(&rel),
                ));
            }
            *has_git = false;
            *has_pin = false;
        };

        while idx < raw_lines.len() {
            let line = raw_lines[idx];
            let trimmed = strip_toml_inline_comment(line).trim();
            if trimmed.is_empty() {
                idx += 1;
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                flush_subtable(
                    &mut findings,
                    &mut subtable_has_git,
                    &mut subtable_has_pin,
                    subtable_start_line,
                );
                let inner_hdr = &trimmed[1..trimmed.len() - 1];
                (in_dep_section, subtable_crate) = parse_dep_table_header(inner_hdr);
                in_dep_subtable = subtable_crate.is_some();
                subtable_start_line = idx + 1;
                subtable_openssl_reported = false;
                if matches!(subtable_crate.as_deref(), Some("openssl" | "openssl-sys")) {
                    findings.push(Finding::new(
                        "OPENSSL_SYS_DEP",
                        Severity::Warn,
                        &rel,
                        subtable_start_line,
                        "Prefer pure-Rust rustls over openssl/openssl-sys to avoid C toolchain & ABI issues.",
                        classify_path(&rel),
                    ));
                    subtable_openssl_reported = true;
                }
                idx += 1;
                continue;
            }
            let start_line = idx + 1;
            let mut block = trimmed.to_owned();
            let (open_braces, close_braces) = toml_bracket_delta(trimmed, '{', '}');
            let (open_brackets, close_brackets) = toml_bracket_delta(trimmed, '[', ']');
            let mut brace_depth = open_braces.saturating_sub(close_braces)
                + open_brackets.saturating_sub(close_brackets);
            while brace_depth > 0 && idx + 1 < raw_lines.len() {
                idx += 1;
                let next_trimmed = strip_toml_inline_comment(raw_lines[idx]).trim();
                if !next_trimmed.is_empty() {
                    block.push(' ');
                    block.push_str(next_trimmed);
                    let (open_braces, close_braces) = toml_bracket_delta(next_trimmed, '{', '}');
                    let (open_brackets, close_brackets) =
                        toml_bracket_delta(next_trimmed, '[', ']');
                    brace_depth = brace_depth
                        .saturating_add(open_braces)
                        .saturating_sub(close_braces)
                        .saturating_add(open_brackets)
                        .saturating_sub(close_brackets);
                }
            }

            if in_dep_subtable {
                if contains_word(&block, "git") && block.contains('=') {
                    subtable_has_git = true;
                }
                if (contains_word(&block, "rev") || contains_word(&block, "tag"))
                    && block.contains('=')
                {
                    subtable_has_pin = true;
                }
            } else if in_dep_section
                && block.contains("git")
                && block.contains('=')
                && contains_word(&block, "git")
                && !contains_word(&block, "rev")
                && !contains_word(&block, "tag")
            {
                findings.push(Finding {
                    rule: "UNPINNED_GIT_DEP".to_owned(),
                    severity: Severity::Warn,
                    file: rel.clone(),
                    line: start_line,
                    scope: classify_path(&rel),
                    message: "Git dependency without rev= or tag= (e.g. anomalyco/rune should pin a dev rev).".to_owned(),
                });
            }
            let is_tokio_dep =
                contains_word(&block, "tokio") || subtable_crate.as_deref() == Some("tokio");
            if in_dep_section
                && has_lib
                && is_tokio_dep
                && block.contains("features")
                && (block.contains("\"full\"") || block.contains("'full'"))
            {
                findings.push(Finding {
                    rule: "TOKIO_FULL_IN_LIB".to_owned(),
                    severity: Severity::Warn,
                    file: rel.clone(),
                    line: start_line,
                    scope: classify_path(&rel),
                    message: "Library crate enables tokio features=[\"full\"]; enable only needed features.".to_owned(),
                });
            }
            if in_dep_section
                && (block.contains("\"*\"") || block.contains("'*'"))
                && block.contains('=')
            {
                findings.push(Finding {
                    rule: "WILDCARD_DEP_VERSION".to_owned(),
                    severity: Severity::Warn,
                    file: rel.clone(),
                    line: start_line,
                    scope: classify_path(&rel),
                    message:
                        "Avoid wildcard \"*\" dependency version; pin a concrete semver range."
                            .to_owned(),
                });
            }
            let is_openssl_dep = contains_word(&block, "openssl") || block.contains("openssl-sys");
            if in_dep_section && is_openssl_dep && !subtable_openssl_reported {
                findings.push(Finding {
                    rule: "OPENSSL_SYS_DEP".to_owned(),
                    severity: Severity::Warn,
                    file: rel.clone(),
                    line: start_line,
                    scope: classify_path(&rel),
                    message: "Prefer pure-Rust rustls over openssl/openssl-sys to avoid C toolchain & ABI issues.".to_owned(),
                });
                if in_dep_subtable {
                    subtable_openssl_reported = true;
                }
            }
            if block.contains("overflow-checks")
                && block.contains('=')
                && contains_word(&block, "false")
            {
                findings.push(Finding {
                    rule: "OVERFLOW_CHECKS_DISABLED".to_owned(),
                    severity: Severity::Warn,
                    file: rel.clone(),
                    line: start_line,
                    scope: classify_path(&rel),
                    message: "overflow-checks = false disables runtime integer overflow checks; keep enabled or document invariant.".to_owned(),
                });
            }
            idx += 1;
        }
        flush_subtable(
            &mut findings,
            &mut subtable_has_git,
            &mut subtable_has_pin,
            subtable_start_line,
        );
        parsed_inputs.push(crate::audit_workspace::ManifestInput {
            rel,
            content,
            has_lib,
        });
    }

    findings.extend(crate::audit_workspace::audit_workspace_and_features(
        cwd,
        &parsed_inputs,
    ));
    findings
}

pub(crate) fn strip_toml_inline_comment(line: &str) -> &str {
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

pub(crate) fn load_waivers(cwd: &Path) -> Vec<Waiver> {
    load_waivers_with_findings(cwd).0
}

/// Returns active (non-expired) waivers, findings, and the number of
/// expired waivers. Expired waivers never suppress findings; a waiver
/// whose `expires` value is present but not a valid `YYYY-MM-DD` date
/// is likewise treated as expired so it cannot suppress indefinitely.
pub(crate) fn load_waivers_with_findings(cwd: &Path) -> (Vec<Waiver>, Vec<Finding>, usize) {
    let project_json = cwd.join(".ohmyrust").join("project.json");
    let Ok(raw) = fs::read_to_string(project_json) else {
        return (Vec::new(), Vec::new(), 0);
    };
    let val = match parse_json(&raw) {
        Ok(v) => v,
        Err(err) => {
            return (
                Vec::new(),
                vec![Finding {
                    rule: "TRIVIAL_WAIVER_REASON".to_owned(),
                    severity: Severity::Error,
                    file: ".ohmyrust/project.json".to_owned(),
                    line: 1,
                    scope: Scope::Production,
                    message: format!(
                        "Malformed .ohmyrust/project.json ({err}); waivers could not be verified."
                    ),
                }],
                0,
            );
        }
    };
    let Some(obj) = val.as_object() else {
        return (Vec::new(), Vec::new(), 0);
    };
    let Some(arr) = obj.get("waivers").and_then(JsonValue::as_array) else {
        return (Vec::new(), Vec::new(), 0);
    };

    let today = today_utc();
    let mut waivers = Vec::new();
    let mut findings = Vec::new();
    let mut expired_waiver_count = 0_usize;
    for item in arr {
        let Some(wobj) = item.as_object() else {
            continue;
        };
        let Some(rule) = wobj.get("rule").and_then(JsonValue::as_str) else {
            continue;
        };
        let reason = wobj
            .get("reason")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();
        if is_trivial_reason(reason) {
            findings.push(Finding::new(
                "TRIVIAL_WAIVER_REASON",
                Severity::Error,
                ".ohmyrust/project.json",
                1,
                format!(
                    "Project waiver for {rule} has a trivial reason \"{reason}\"; explain the invariant or constraint (>= 12 chars)."
                ),
                Scope::Production,
            ));
            continue;
        }
        let file = wobj
            .get("file")
            .and_then(JsonValue::as_str)
            .map(|f| f.replace('\\', "/"));
        // `expires` is optional for backward compatibility. Valid
        // zero-padded dates compare correctly as strings; the waiver
        // is active through its expiry date and expired after it.
        let expires = match wobj.get("expires") {
            None => None,
            Some(JsonValue::String(date)) if is_valid_yyyy_mm_dd(date) => {
                if date.as_str() < today.as_str() {
                    expired_waiver_count += 1;
                    continue;
                }
                Some(date.clone())
            }
            Some(_) => {
                expired_waiver_count += 1;
                continue;
            }
        };
        waivers.push(Waiver {
            rule: rule.to_owned(),
            reason: reason.to_owned(),
            file,
            expires,
        });
    }
    (waivers, findings, expired_waiver_count)
}

pub(crate) fn is_waived(finding: &Finding, waivers: &[Waiver]) -> bool {
    let norm_file = finding.file.replace('\\', "/");
    waivers
        .iter()
        .any(|w| w.rule == finding.rule && w.file.as_deref().is_none_or(|wf| wf == norm_file))
}

fn split_toml_table_segments(inner: &str) -> Vec<&str> {
    let bytes = inner.as_bytes();
    let mut segments = Vec::new();
    let mut start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'.' => {
                segments.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    segments.push(inner[start..].trim());
    segments
}

fn unquote_toml_key(segment: &str) -> String {
    segment.trim_matches(&['"', '\''][..]).to_owned()
}

fn is_dep_kind(segment: &str) -> bool {
    matches!(
        segment,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

pub(crate) fn parse_dep_table_header(inner: &str) -> (bool, Option<String>) {
    let segs = split_toml_table_segments(inner);
    match segs.as_slice() {
        [kind] if is_dep_kind(kind) => (true, None),
        ["workspace", "dependencies"] => (true, None),
        [kind, krate] if is_dep_kind(kind) && !krate.is_empty() => {
            (true, Some(unquote_toml_key(krate)))
        }
        ["workspace", "dependencies", krate] if !krate.is_empty() => {
            (true, Some(unquote_toml_key(krate)))
        }
        ["target", cfg, kind] if !cfg.is_empty() && is_dep_kind(kind) => (true, None),
        ["target", cfg, kind, krate]
            if !cfg.is_empty() && is_dep_kind(kind) && !krate.is_empty() =>
        {
            (true, Some(unquote_toml_key(krate)))
        }
        _ => (false, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbounded_channel_and_toml_comments_work() {
        assert!(has_unbounded_channel(
            "let (tx, rx) = unbounded_channel::<String>();"
        ));
        assert!(has_unbounded_channel(
            "let (tx, rx) = mpsc::channel::<u8>();"
        ));
        assert!(!has_unbounded_channel("let (tx, rx) = mpsc::channel(32);"));
        assert_eq!(
            strip_toml_inline_comment("rustls = \"0.23\" # replaces openssl-sys"),
            "rustls = \"0.23\" "
        );
    }

    #[test]
    fn openssl_subtable_reports_once_and_target_dep_subtables_are_audited() {
        let unique = format!(
            "ohmyrust-audit-cargo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let root = std::env::temp_dir().join(unique);
        assert!(fs::create_dir_all(&root).is_ok());
        let cargo_toml = root.join("Cargo.toml");
        let content = r#"[package]
name = "demo"
version = "0.1.0"
edition = "2024"

[dependencies.openssl]
version = "0.10"
features = ["vendored"]
optional = true

[target.'cfg(unix)'.dependencies.my-git-dep]
git = "https://github.com/example/repo"

[target.'cfg(unix)'.dependencies.openssl-sys]
version = "0.9"
"#;
        assert!(fs::write(&cargo_toml, content).is_ok());

        let findings = audit_cargo_tomls(&root, &[]);
        let openssl_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "OPENSSL_SYS_DEP")
            .collect();
        assert_eq!(openssl_findings.len(), 2);
        assert_eq!(openssl_findings[0].line, 6);
        assert_eq!(openssl_findings[1].line, 14);

        let git_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "UNPINNED_GIT_DEP")
            .collect();
        assert_eq!(git_findings.len(), 1);
        assert_eq!(git_findings[0].line, 11);

        let _ = fs::remove_dir_all(&root);
    }
}
