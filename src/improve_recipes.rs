use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::fs_util::run_command_with_timeout;
use crate::improve::{AutoEdit, read_target, toml_string_field};
use crate::investigate::{Case, owned_path, workspace_lock};
use crate::receipt::fnv1a_64_hex;

/// Render a minimal unified diff between `original` and `replacement` for `file`.
pub(crate) fn render_unified_diff(file: &str, original: &str, replacement: &str) -> String {
    if original == replacement {
        return String::new();
    }
    let old_lines: Vec<&str> = original.lines().collect();
    let new_lines: Vec<&str> = replacement.lines().collect();

    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }

    let ctx_start = prefix.saturating_sub(2);
    let old_ctx_end = (old_end + 2).min(old_lines.len());
    let new_ctx_end = (new_end + 2).min(new_lines.len());

    let old_start_num = ctx_start + 1;
    let new_start_num = ctx_start + 1;
    let old_count = old_ctx_end.saturating_sub(ctx_start);
    let new_count = new_ctx_end.saturating_sub(ctx_start);

    let mut out = Vec::new();
    out.push(format!("--- a/{file}"));
    out.push(format!("+++ b/{file}"));
    out.push(format!(
        "@@ -{old_start_num},{old_count} +{new_start_num},{new_count} @@"
    ));
    for line in &old_lines[ctx_start..prefix] {
        out.push(format!(" {line}"));
    }
    for line in &old_lines[prefix..old_end] {
        out.push(format!("-{line}"));
    }
    for line in &new_lines[prefix..new_end] {
        out.push(format!("+{line}"));
    }
    for line in &old_lines[old_end..old_ctx_end] {
        out.push(format!(" {line}"));
    }
    out.join("\n")
}

fn replace_single_line(original: &str, line_number: usize, new_line: &str) -> Option<String> {
    let raw_lines: Vec<&str> = original.split_inclusive('\n').collect();
    let idx = line_number.checked_sub(1)?;
    let raw_target = *raw_lines.get(idx)?;
    let trimmed_len = raw_target.trim_end_matches(['\r', '\n']).len();
    let mut out = String::with_capacity(original.len() + new_line.len());
    for (i, raw) in raw_lines.iter().enumerate() {
        if i == idx {
            out.push_str(new_line);
            out.push_str(&raw[trimmed_len..]);
        } else {
            out.push_str(raw);
        }
    }
    Some(out)
}

fn locked_version<'a>(lock: &'a str, name: &str) -> Result<&'a str, String> {
    let mut versions: BTreeSet<&'a str> = BTreeSet::new();
    for package in lock.split("[[package]]").skip(1) {
        let field = |key| {
            package
                .lines()
                .map(str::trim)
                .find_map(|line| toml_string_field(line, key))
        };
        if field("name") == Some(name)
            && let Some(ver) = field("version")
        {
            versions.insert(ver);
        }
    }
    match versions.len() {
        0 => Err(format!(
            "Package '{name}' not found in Cargo.lock; manual semver pinning required"
        )),
        1 => versions
            .into_iter()
            .next()
            .ok_or_else(|| format!("Failed to resolve locked version for '{name}'")),
        _ => Err(format!(
            "Multiple versions of '{name}' exist in Cargo.lock; manual pinning required"
        )),
    }
}

pub(crate) fn wildcard_dep_edit(cwd: &Path, case: &Case) -> Result<AutoEdit, String> {
    let unavailable = || "No single-line wildcard dependency in Cargo.toml".to_owned();
    if case.rule != "WILDCARD_DEP_VERSION" || case.scope.is_non_production() {
        return Err(unavailable());
    }
    let [line_number] = case.lines.as_slice() else {
        return Err(unavailable());
    };
    let path = owned_path(cwd, &case.file)?;
    if path.file_name().and_then(|n| n.to_str()) != Some("Cargo.toml") {
        return Err(unavailable());
    }
    let original = read_target(cwd, &case.file)?.ok_or_else(unavailable)?;
    if fnv1a_64_hex(original.as_bytes()) != case.source_hash {
        return Err(unavailable());
    }
    let line = original
        .lines()
        .nth(line_number.saturating_sub(1))
        .ok_or_else(unavailable)?;
    let (lhs, rhs) = line.split_once('=').ok_or_else(unavailable)?;
    let dep_name = lhs.trim();
    if dep_name.is_empty()
        || !dep_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(unavailable());
    }
    let lock = workspace_lock(cwd)
        .ok_or_else(|| "No Cargo.lock found to resolve wildcard dependency version".to_owned())?;
    let ver = locked_version(&lock, dep_name)?;
    let new_rhs = if rhs.contains("\"*\"") {
        rhs.replacen("\"*\"", &format!("\"{ver}\""), 1)
    } else if rhs.contains("'*'") {
        rhs.replacen("'*'", &format!("'{ver}'"), 1)
    } else {
        return Err(unavailable());
    };
    let new_line = format!("{lhs}={new_rhs}");
    let replacement =
        replace_single_line(&original, *line_number, &new_line).ok_or_else(unavailable)?;
    Ok(AutoEdit {
        path,
        old_line: line.to_owned(),
        original,
        replacement,
        new_line,
        lock_hash: Some(fnv1a_64_hex(lock.as_bytes())),
    })
}

fn detect_tokio_features(src_dir: &Path) -> Vec<&'static str> {
    let mut feats: BTreeSet<&'static str> = BTreeSet::new();
    let mut stack = vec![src_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Ok(text) = fs::read_to_string(&p)
            {
                if text.contains("tokio::sync") {
                    feats.insert("sync");
                }
                if text.contains("tokio::time") {
                    feats.insert("time");
                }
                if text.contains("tokio::io") {
                    feats.insert("io-util");
                }
                if text.contains("tokio::net") {
                    feats.insert("net");
                }
                if text.contains("tokio::fs") {
                    feats.insert("fs");
                }
                if text.contains("tokio::signal") {
                    feats.insert("signal");
                }
                if text.contains("tokio::process") {
                    feats.insert("process");
                }
                if text.contains("tokio::spawn") || text.contains("tokio::task") {
                    feats.insert("rt");
                }
                if text.contains("tokio::select!") || text.contains("tokio::test") {
                    feats.insert("macros");
                }
            }
        }
    }
    if feats.is_empty() {
        vec!["rt", "sync"]
    } else {
        feats.into_iter().collect()
    }
}

pub(crate) fn tokio_full_edit(cwd: &Path, case: &Case) -> Result<AutoEdit, String> {
    let unavailable =
        || "No single-line tokio features=[\"full\"] in library Cargo.toml".to_owned();
    if case.rule != "TOKIO_FULL_IN_LIB" || case.scope.is_non_production() {
        return Err(unavailable());
    }
    let [line_number] = case.lines.as_slice() else {
        return Err(unavailable());
    };
    let path = owned_path(cwd, &case.file)?;
    if path.file_name().and_then(|n| n.to_str()) != Some("Cargo.toml") {
        return Err(unavailable());
    }
    let crate_dir = path.parent().unwrap_or(cwd);
    if !crate_dir.join("src").join("lib.rs").exists()
        || crate_dir.join("src").join("main.rs").exists()
    {
        return Err("TOKIO_FULL_IN_LIB auto-fix applies only to pure library crates".to_owned());
    }
    let original = read_target(cwd, &case.file)?.ok_or_else(unavailable)?;
    if fnv1a_64_hex(original.as_bytes()) != case.source_hash
        || original.lines().any(|l| l.trim() == "[[bin]]")
    {
        return Err(unavailable());
    }
    let line = original
        .lines()
        .nth(line_number.saturating_sub(1))
        .ok_or_else(unavailable)?;
    if !line.contains("tokio") || !line.contains("\"full\"") {
        return Err(unavailable());
    }
    let features = detect_tokio_features(&crate_dir.join("src"));
    let joined: Vec<String> = features.iter().map(|f| format!("\"{f}\"")).collect();
    let new_line = line.replacen("\"full\"", &joined.join(", "), 1);
    let replacement =
        replace_single_line(&original, *line_number, &new_line).ok_or_else(unavailable)?;
    Ok(AutoEdit {
        path,
        old_line: line.to_owned(),
        original,
        replacement,
        new_line,
        lock_hash: None,
    })
}

pub(crate) fn dbg_unwrap_edit(cwd: &Path, case: &Case) -> Result<AutoEdit, String> {
    let unavailable = || "No simple single-line dbg!(expr) wrapper to unwrap".to_owned();
    if case.rule != "DBG_OR_TODO" || case.scope.is_non_production() {
        return Err(unavailable());
    }
    let [line_number] = case.lines.as_slice() else {
        return Err(unavailable());
    };
    let path = owned_path(cwd, &case.file)?;
    let original = read_target(cwd, &case.file)?.ok_or_else(unavailable)?;
    if fnv1a_64_hex(original.as_bytes()) != case.source_hash {
        return Err(unavailable());
    }
    let line = original
        .lines()
        .nth(line_number.saturating_sub(1))
        .ok_or_else(unavailable)?;
    let start = line.find("dbg!(").ok_or_else(unavailable)?;
    let after = &line[start + "dbg!(".len()..];
    let mut depth = 1_usize;
    let mut end_rel = None;
    for (idx, ch) in after.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end_rel = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end_rel.ok_or_else(unavailable)?;
    let inner = after[..end].trim();
    if inner.is_empty() || inner.contains(',') {
        return Err(unavailable());
    }
    let before = &line[..start];
    let tail = &after[end + 1..];
    let new_line = format!("{before}{inner}{tail}");
    let replacement =
        replace_single_line(&original, *line_number, &new_line).ok_or_else(unavailable)?;
    Ok(AutoEdit {
        path,
        old_line: line.to_owned(),
        original,
        replacement,
        new_line,
        lock_hash: None,
    })
}

pub(crate) fn allow_reason_edit(
    cwd: &Path,
    case: &Case,
    reason: Option<&str>,
) -> Result<AutoEdit, String> {
    let reason = reason
        .map(str::trim)
        .filter(|r| r.len() >= 8)
        .ok_or_else(|| {
            "ALLOW_WITHOUT_REASON auto-fix requires an explicit --reason \"...\" (>= 8 chars)"
                .to_owned()
        })?;
    if case.rule != "ALLOW_WITHOUT_REASON" || case.scope.is_non_production() {
        return Err("ALLOW_WITHOUT_REASON auto-fix applies only to production code".to_owned());
    }
    let [line_number] = case.lines.as_slice() else {
        return Err("Multi-line #[allow] requires manual review".to_owned());
    };
    let path = owned_path(cwd, &case.file)?;
    let original = read_target(cwd, &case.file)?
        .ok_or_else(|| "Target file missing for ALLOW_WITHOUT_REASON".to_owned())?;
    if fnv1a_64_hex(original.as_bytes()) != case.source_hash {
        return Err("Stale file hash for ALLOW_WITHOUT_REASON".to_owned());
    }
    let line = original
        .lines()
        .nth(line_number.saturating_sub(1))
        .ok_or_else(|| "Line out of range".to_owned())?;
    if line.contains("reason") {
        return Err("Attribute already has a reason".to_owned());
    }
    let close = line
        .rfind(")]")
        .ok_or_else(|| "Expected single-line #[allow(...)] attribute".to_owned())?;
    let escaped = reason.replace('"', "\\\"");
    let new_line = format!(
        "{}, reason = \"{escaped}\"{}",
        &line[..close],
        &line[close..]
    );
    let replacement = replace_single_line(&original, *line_number, &new_line)
        .ok_or_else(|| "Failed to build replacement".to_owned())?;
    Ok(AutoEdit {
        path,
        old_line: line.to_owned(),
        original,
        replacement,
        new_line,
        lock_hash: None,
    })
}

/// Run `cargo check --all-targets` to verify edits compile cleanly.
pub(crate) fn verify_compile_check(cwd: &Path) -> Result<(), String> {
    let res = run_command_with_timeout(
        "cargo",
        &["check", "--all-targets"],
        Some(cwd),
        Duration::from_secs(120),
    )
    .map_err(|e| format!("Failed to run cargo check: {e}"))?;
    if res.timed_out {
        return Err("cargo check --all-targets timed out".to_owned());
    }
    if res.exit_code != 0 {
        return Err(format!(
            "cargo check --all-targets failed (exit {}): {}",
            res.exit_code,
            res.stderr.trim()
        ));
    }
    Ok(())
}

/// Restore a list of in-memory file snapshots back to disk.
pub(crate) fn restore_snapshots(snapshots: &[(PathBuf, String)]) -> Result<(), String> {
    for (path, original) in snapshots {
        crate::fs_util::atomic_write(path, original.as_bytes())
            .map_err(|e| format!("Failed to restore {}: {e}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_unified_diff_with_context() {
        let old = "line1\nline2\nfoo = \"*\"\nline4\n";
        let new = "line1\nline2\nfoo = \"1.2.3\"\nline4\n";
        let diff = render_unified_diff("Cargo.toml", old, new);
        assert!(diff.contains("--- a/Cargo.toml"));
        assert!(diff.contains("+++ b/Cargo.toml"));
        assert!(diff.contains("-foo = \"*\""));
        assert!(diff.contains("+foo = \"1.2.3\""));
    }

    #[test]
    fn resolves_unambiguous_version_from_cargo_lock() {
        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\n";
        assert_eq!(locked_version(lock, "serde").ok(), Some("1.0.210"));
        assert!(locked_version(lock, "missing").is_err());

        let dup = "[[package]]\nname = \"syn\"\nversion = \"1.0.109\"\n\n[[package]]\nname = \"syn\"\nversion = \"2.0.87\"\n";
        assert!(locked_version(dup, "syn").is_err());
    }
}
