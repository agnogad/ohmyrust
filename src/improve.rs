//! Plans and executes one case at a time; neither a diagnosis nor a saved recipe is executable.
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit::AuditReport;
use crate::cli::{ArgCursor, case_command_output, required_value};
use crate::fix::pin_git_line_at_revision;
use crate::fs_util::{atomic_write, resolve_cwd};
use crate::gate::{GateOptions, run_gate_with_defaults};
use crate::investigate::{
    CASES_PATH, CASES_SCHEMA, Case, InvestigationOptions, SCHEMA, ScopeFilter, audit_summary,
    audit_workspace, get, owned_path, read_json, run_investigate, save_json, text, workspace_lock,
};
use crate::json::JsonValue;
use crate::prescribe::{ApplyMode, Prescription, deterministic_prescription};
use crate::receipt::{CaseReceipt, ImprovementReceipt, build_audit_only_receipt, fnv1a_64_hex};

const RECEIPT_PATH: &str = ".ohmyrust/improvement-receipt.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImproveMode {
    Plan,
    Apply,
    Verify,
}

#[derive(Debug, Clone)]
pub struct ImproveOptions {
    pub cwd: PathBuf,
    pub case: String,
    pub mode: ImproveMode,
    pub gate: bool,
    pub diff: bool,
    pub verify_compile: bool,
    pub reason: Option<String>,
}

#[derive(Debug)]
struct SavedCase {
    rule: String,
    file: String,
    source_hash: String,
    lock_hash: Option<String>,
    pre_audit: JsonValue,
    before_rule_count: usize,
    before_file_rule_count: usize,
    waived_count: usize,
}

fn is_hash(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn as_count(value: &JsonValue) -> Option<usize> {
    match value {
        JsonValue::Integer(n) => usize::try_from(*n).ok(),
        _ => None,
    }
}

fn load_saved_case(cwd: &Path, id: &str) -> Result<SavedCase, String> {
    let missing = || {
        format!(
            "No saved snapshot for {id}; run investigate --finding {id} --scope all --save before editing"
        )
    };
    let path = owned_path(cwd, CASES_PATH)?;
    if !path.exists() {
        return Err(missing());
    }
    let store = read_json(&path)?;
    if get(&store, "schema_version") != Some(&CASES_SCHEMA) {
        return Err(
            "Unsupported cases.json schema; rerun investigate --scope all --save before editing"
                .to_owned(),
        );
    }
    let invalid = || format!("Invalid saved case {id}; rerun investigate --scope all --save");
    let cases = get(&store, "cases")
        .and_then(JsonValue::as_array)
        .ok_or_else(invalid)?;
    let mut matches = cases
        .iter()
        .filter(|c| get(c, "case_id").and_then(JsonValue::as_str) == Some(id));
    let case = matches.next().ok_or_else(missing)?;
    if matches.next().is_some() || get(case, "schema_version") != Some(&SCHEMA) {
        return Err(invalid());
    }
    let finding = get(case, "finding").ok_or_else(invalid)?;
    let rule = get(finding, "rule_id")
        .and_then(JsonValue::as_str)
        .filter(|r| crate::audit::RULES.iter().any(|def| def.id == *r))
        .ok_or_else(invalid)?;
    let file = get(finding, "location")
        .and_then(|obj| get(obj, "file"))
        .and_then(JsonValue::as_str)
        .ok_or_else(invalid)?;
    let hash = get(finding, "source_hash")
        .and_then(JsonValue::as_str)
        .filter(|v| is_hash(v))
        .ok_or_else(invalid)?;
    let verification = get(case, "verification").ok_or_else(invalid)?;
    let pre_audit = get(verification, "pre_audit").ok_or_else(invalid)?;
    let waived_count = get(pre_audit, "waived_count")
        .and_then(as_count)
        .ok_or_else(invalid)?;
    let before_rule_count = get(verification, "before_rule_count")
        .and_then(as_count)
        .ok_or_else(invalid)?;
    let before_file_rule_count = get(verification, "before_file_rule_count")
        .and_then(as_count)
        .filter(|n| *n > 0 && *n <= before_rule_count)
        .ok_or_else(invalid)?;
    Ok(SavedCase {
        rule: rule.to_owned(),
        file: file.to_owned(),
        source_hash: hash.to_owned(),
        pre_audit: pre_audit.clone(),
        lock_hash: get(&store, "cargo_lock_hash")
            .and_then(JsonValue::as_str)
            .filter(|s| is_hash(s))
            .map(str::to_owned),
        before_rule_count,
        before_file_rule_count,
        waived_count,
    })
}

pub(crate) fn read_target(cwd: &Path, file: &str) -> Result<Option<String>, String> {
    let path = owned_path(cwd, file)?;
    match fs::read_to_string(&path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Cannot read {file}: {e}")),
    }
}

fn locked_revision<'a>(lock: &'a str, name: &str, url: &str) -> Option<&'a str> {
    let mut revisions = lock.split("[[package]]").skip(1).filter_map(|package| {
        let field = |key| {
            package
                .lines()
                .map(str::trim)
                .find_map(|line| toml_string_field(line, key))
        };
        if field("name")? != name {
            return None;
        }
        let (locked_url, sha) = field("source")?.strip_prefix("git+")?.rsplit_once('#')?;
        (locked_url == url && sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
            .then_some(sha)
    });
    let revision = revisions.next()?;
    revisions.all(|other| other == revision).then_some(revision)
}

pub(crate) fn toml_string_field<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.strip_prefix(key)?
        .trim_start()
        .strip_prefix('=')?
        .trim()
        .strip_prefix('"')?
        .strip_suffix('"')
}

#[derive(Debug)]
pub(crate) struct AutoEdit {
    pub(crate) path: PathBuf,
    pub(crate) original: String,
    pub(crate) replacement: String,
    pub(crate) old_line: String,
    pub(crate) new_line: String,
    pub(crate) lock_hash: Option<String>,
}

pub(crate) fn auto_edit(cwd: &Path, case: &Case) -> Result<AutoEdit, String> {
    auto_edit_with_reason(cwd, case, None)
}

pub(crate) fn auto_edit_with_reason(
    cwd: &Path,
    case: &Case,
    reason: Option<&str>,
) -> Result<AutoEdit, String> {
    match case.rule.as_str() {
        "UNPINNED_GIT_DEP" => locked_git_edit(cwd, case),
        "OVERFLOW_CHECKS_DISABLED" => overflow_checks_edit(cwd, case),
        "WILDCARD_DEP_VERSION" => crate::improve_recipes::wildcard_dep_edit(cwd, case),
        "TOKIO_FULL_IN_LIB" => crate::improve_recipes::tokio_full_edit(cwd, case),
        "DBG_OR_TODO" => crate::improve_recipes::dbg_unwrap_edit(cwd, case),
        "ALLOW_WITHOUT_REASON" => crate::improve_recipes::allow_reason_edit(cwd, case, reason),
        _ => Err(format!("No safe auto-apply recipe for {}", case.rule)),
    }
}

fn overflow_checks_edit(cwd: &Path, case: &Case) -> Result<AutoEdit, String> {
    let unavailable = || "No single-line overflow-checks = false entry in Cargo.toml".to_owned();
    if case.rule != "OVERFLOW_CHECKS_DISABLED" || case.scope.is_non_production() {
        return Err(unavailable());
    }
    let [line_number] = case.lines.as_slice() else {
        return Err(unavailable());
    };
    let path = owned_path(cwd, &case.file)?;
    if path.file_name().and_then(|name| name.to_str()) != Some("Cargo.toml") {
        return Err(unavailable());
    }
    let original = read_target(cwd, &case.file)?.ok_or_else(unavailable)?;
    if fnv1a_64_hex(original.as_bytes()) != case.source_hash {
        return Err(unavailable());
    }
    let raw_lines: Vec<&str> = original.split_inclusive('\n').collect();
    let index = line_number.checked_sub(1).ok_or_else(unavailable)?;
    let raw_target = *raw_lines.get(index).ok_or_else(unavailable)?;
    let line = raw_target.trim_end_matches(['\r', '\n']);
    let code_end = line.find('#').unwrap_or(line.len());
    let (code, comment) = line.split_at(code_end);
    let (lhs, rhs) = code.split_once('=').ok_or_else(unavailable)?;
    if lhs.trim() != "overflow-checks" || rhs.trim() != "false" {
        return Err(unavailable());
    }
    let false_pos = rhs.find("false").ok_or_else(unavailable)?;
    let mut new_rhs = String::with_capacity(rhs.len());
    new_rhs.push_str(&rhs[..false_pos]);
    new_rhs.push_str("true");
    new_rhs.push_str(&rhs[false_pos + "false".len()..]);
    let new_line = format!("{lhs}={new_rhs}{comment}");
    let mut replacement = String::with_capacity(original.len());
    for (idx, raw) in raw_lines.iter().enumerate() {
        if idx == index {
            replacement.push_str(&new_line);
            replacement.push_str(&raw[line.len()..]);
        } else {
            replacement.push_str(raw);
        }
    }
    Ok(AutoEdit {
        path,
        old_line: line.to_owned(),
        original,
        replacement,
        new_line,
        lock_hash: None,
    })
}

/// Scope the existing fix recipe to one simple inline dependency and its unambiguous lock entry.
/// Complex TOML, branch selectors, and absent/ambiguous lock entries require review, never `git HEAD`.
pub(crate) fn locked_git_edit(cwd: &Path, case: &Case) -> Result<AutoEdit, String> {
    let unavailable =
        || "No unambiguous locked revision for a simple inline git dependency".to_owned();
    if case.rule != "UNPINNED_GIT_DEP" || case.scope.is_non_production() {
        return Err(unavailable());
    }
    let [line_number] = case.lines.as_slice() else {
        return Err(unavailable());
    };
    let path = owned_path(cwd, &case.file)?;
    if path.file_name().and_then(|name| name.to_str()) != Some("Cargo.toml") {
        return Err(unavailable());
    }
    let original = read_target(cwd, &case.file)?.ok_or_else(unavailable)?;
    if fnv1a_64_hex(original.as_bytes()) != case.source_hash
        || original.contains("\"\"\"")
        || original.contains("'''")
    {
        return Err(unavailable());
    }
    let mut lines = original.lines();
    let section = lines
        .by_ref()
        .take(line_number.saturating_sub(1))
        .map(str::trim)
        .filter(|line| line.starts_with('['))
        .last();
    if !matches!(
        section,
        Some(
            "[dependencies]"
                | "[dev-dependencies]"
                | "[build-dependencies]"
                | "[workspace.dependencies]"
        )
    ) {
        return Err(unavailable());
    }
    let line = lines.next().ok_or_else(unavailable)?;
    if crate::audit_strip::has_hardcoded_secret(line) {
        return Err(unavailable());
    }
    let (name, value) = line.split_once('=').ok_or_else(unavailable)?;
    let name = name.trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(unavailable());
    }
    let inline = value
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(unavailable)?;
    let url = toml_string_field(inline.trim(), "git").ok_or_else(unavailable)?;
    if !url.starts_with("https://")
        || url.bytes().any(|b| {
            b.is_ascii_whitespace() || matches!(b, b'\"' | b'\\' | b'{' | b'}' | b'#' | b'?' | b'@')
        })
    {
        return Err(unavailable());
    }
    let lock = workspace_lock(cwd).ok_or_else(unavailable)?;
    let sha = locked_revision(&lock, name, url).ok_or_else(unavailable)?;
    let new_line = pin_git_line_at_revision(line, sha).ok_or_else(unavailable)?;
    let mut replacement = String::with_capacity(original.len() + sha.len() + 16);
    for (i, raw) in original.split_inclusive('\n').enumerate() {
        if i + 1 == *line_number {
            replacement.push_str(&new_line);
            replacement.push_str(&raw[line.len()..]); // Keep this line's CRLF/LF (or no final newline).
        } else {
            replacement.push_str(raw);
        }
    }
    Ok(AutoEdit {
        path,
        old_line: line.to_owned(),
        original,
        replacement,
        new_line,
        lock_hash: Some(fnv1a_64_hex(lock.as_bytes())),
    })
}

fn current_cases(
    cwd: &Path,
    rule: Option<String>,
) -> Result<crate::investigate::InvestigationReport, String> {
    run_investigate(&InvestigationOptions {
        cwd: cwd.to_path_buf(),
        rule,
        finding: None,
        scope: ScopeFilter::All,
        context: 0,
        save: false,
        output: None,
        members: Vec::new(),
        no_cache: false,
    })
}

fn rule_counts(report: &AuditReport, rule: &str, file: &str) -> (usize, usize) {
    let mut all = 0;
    let mut local = 0;
    for f in &report.findings {
        if f.rule == rule {
            all += 1;
            local += usize::from(f.file == file);
        }
    }
    (all, local)
}

fn plan(cwd: &Path, opts: &ImproveOptions) -> Result<(JsonValue, String, i32), String> {
    let id = opts.case.as_str();
    let report = current_cases(cwd, None)?;
    let case = report
        .cases
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| format!("No current finding for {id}; use --verify if it was edited"))?;
    let prescription = deterministic_prescription(cwd, case);
    let preview = auto_edit_with_reason(cwd, case, opts.reason.as_deref()).ok();
    let preview_diff = preview.as_ref().map(|edit| {
        crate::improve_recipes::render_unified_diff(&case.file, &edit.original, &edit.replacement)
    });
    let rendered = preview.as_ref().map_or(JsonValue::Null, |edit| {
        JsonValue::from_pairs(vec![
            ("file", text(&case.file)),
            ("before", text(&edit.old_line)),
            ("after", text(&edit.new_line)),
        ])
    });
    let steps = if prescription.mode == ApplyMode::Auto || preview.is_some() {
        vec![
            "Save the case snapshot before applying.",
            "Check the saved source and lockfile hashes.",
            "Apply the deterministic fix recipe, then re-audit.",
        ]
    } else {
        vec![
            "Review the case and its prescription. No automatic edit is allowed.",
            "For an approved agent patch, save the case before editing and run improve --verify afterward.",
        ]
    };
    let mut steps = steps;
    if opts.gate {
        steps.push(
            "Run the gate after the explicitly requested apply or verify; plan does not run it.",
        );
    }
    let diff_block = if opts.diff {
        preview_diff
            .as_deref()
            .filter(|d| !d.is_empty())
            .map_or_else(String::new, |d| format!("\n{d}"))
    } else {
        preview.as_ref().map_or_else(String::new, |edit| {
            format!("\n  - {}\n  + {}", edit.old_line, edit.new_line)
        })
    };
    let human = format!(
        "ohmyrust improve plan — {id} [{}]\n  {}\n  - {}{diff_block}",
        prescription.mode.as_str(),
        prescription.summary(),
        steps.join("\n  - "),
    );
    Ok((
        JsonValue::from_pairs(vec![
            ("schema_version", SCHEMA),
            ("status", text("planned")),
            ("exit_code", JsonValue::Integer(0)),
            ("case_id", text(id)),
            ("case", case.to_json(&report.audit)),
            ("prescription", prescription.to_json()),
            ("preview", rendered),
            (
                "preview_diff",
                preview_diff.as_deref().map_or(JsonValue::Null, text),
            ),
            ("steps", crate::investigate::strings(&steps)),
        ]),
        human,
        0,
    ))
}

type ApplyOutcome = (Prescription, AuditReport, Vec<(PathBuf, String)>);

fn apply(cwd: &Path, opts: &ImproveOptions, saved: &SavedCase) -> Result<ApplyOutcome, String> {
    let id = opts.case.as_str();
    let stale = || {
        format!(
            "Stale case {id}: source or lockfile changed; rerun investigate --scope all --save and review the plan"
        )
    };
    let current = read_target(cwd, &saved.file)?.ok_or_else(stale)?;
    if fnv1a_64_hex(current.as_bytes()) != saved.source_hash {
        return Err(stale());
    }
    let report = current_cases(cwd, Some(saved.rule.clone()))?;
    let case = report
        .cases
        .iter()
        .find(|c| c.id == id && c.file == saved.file && c.source_hash == saved.source_hash)
        .ok_or_else(stale)?;
    let prescription = deterministic_prescription(cwd, case);
    let edit_res = auto_edit_with_reason(cwd, case, opts.reason.as_deref());
    if prescription.mode != ApplyMode::Auto && edit_res.is_err() {
        if matches!(
            case.rule.as_str(),
            "UNPINNED_GIT_DEP" | "WILDCARD_DEP_VERSION"
        ) && workspace_lock(cwd).map(|s| fnv1a_64_hex(s.as_bytes())) != saved.lock_hash
        {
            return Err(stale());
        }
        return Err(format!(
            "Case {id} is {}; use an approved agent patch + improve --verify, not --apply",
            prescription.mode.as_str()
        ));
    }
    let edit = edit_res?;
    let lock_stale = edit.lock_hash.as_ref().is_some_and(|lh| {
        saved.lock_hash.as_ref() != Some(lh)
            || workspace_lock(cwd)
                .map(|s| fnv1a_64_hex(s.as_bytes()))
                .as_ref()
                != Some(lh)
    });
    if lock_stale
        || edit.original != current
        || read_target(cwd, &saved.file)?.as_ref() != Some(&edit.original)
    {
        return Err(stale());
    }
    let snapshots = vec![(edit.path.to_path_buf(), edit.original)];
    atomic_write(&edit.path, edit.replacement.as_bytes())
        .map_err(|e| format!("Cannot update {}: {e}", saved.file))?;
    Ok((prescription, report.audit, snapshots))
}

pub fn run_improve(opts: &ImproveOptions) -> Result<(JsonValue, String, i32), String> {
    if !is_hash(&opts.case) {
        return Err("--case must be a 16-digit hexadecimal case ID".to_owned());
    }
    let cwd = resolve_cwd(Some(&opts.cwd));
    if opts.mode == ImproveMode::Plan {
        return plan(&cwd, opts);
    }
    let saved = load_saved_case(&cwd, &opts.case)?;
    owned_path(&cwd, RECEIPT_PATH)?;
    let applied = if opts.mode == ImproveMode::Apply {
        Some(apply(&cwd, opts, &saved)?)
    } else {
        audit_workspace(&cwd)?;
        None
    };
    let mut rolled_back = false;
    let mut rollback_reason: Option<String> = None;
    if let Some((_, _, ref snapshots)) = applied
        && (opts.verify_compile || opts.gate)
        && let Err(compile_err) = crate::improve_recipes::verify_compile_check(&cwd)
    {
        crate::improve_recipes::restore_snapshots(snapshots)?;
        rolled_back = true;
        rollback_reason = Some(compile_err);
    }
    let (before_rule_count, before_file_rule_count, waived_count, pre_audit) =
        if let Some((_, live, _)) = &applied {
            let (all, local) = rule_counts(live, &saved.rule, &saved.file);
            (all, local, live.waived_count, audit_summary(live))
        } else {
            (
                saved.before_rule_count,
                saved.before_file_rule_count,
                saved.waived_count,
                saved.pre_audit,
            )
        };
    let hash_current =
        || Ok::<_, String>(read_target(&cwd, &saved.file)?.map(|v| fnv1a_64_hex(v.as_bytes())));
    let post_before_gate = hash_current()?;
    let lock_before_gate = workspace_lock(&cwd).map(|lock| fnv1a_64_hex(lock.as_bytes()));
    let gate = (opts.gate && !rolled_back).then(|| {
        run_gate_with_defaults(&GateOptions {
            cwd: cwd.clone(),
            timeout_secs: 120,
            ..GateOptions::default()
        })
    });
    let post = current_cases(&cwd, Some(saved.rule.clone()))?;
    let post_hash = hash_current()?;
    let case_gone = !post
        .cases
        .iter()
        .any(|c| c.id == opts.case && c.file == saved.file);
    let (after_rule_count, after_file_rule_count) =
        rule_counts(&post.audit, &saved.rule, &saved.file);
    let audit_rule_cleared = case_gone
        && post_hash.as_ref() != Some(&saved.source_hash)
        && after_file_rule_count < before_file_rule_count
        && after_rule_count < before_rule_count
        && post.audit.waived_count <= waived_count;
    // Serialize the gate report before taking its receipt by value.
    let gate_json = gate
        .as_ref()
        .map_or(JsonValue::Null, crate::gate::GateReport::to_json);
    let (gate_status, gate_receipt) = match gate {
        Some(g) => (g.status.as_str(), g.receipt),
        None => ("not_run", None),
    };
    let mut receipt =
        gate_receipt.unwrap_or_else(|| build_audit_only_receipt(&cwd, post.audit.waived_count));
    if let Some(ref reason) = rollback_reason {
        receipt.mark_case_taint(format!("rolled back after compile check failed: {reason}"));
    }
    if gate_status != "pass" {
        receipt.mark_case_taint(format!("improvement gate: {gate_status}"));
    }
    if !audit_rule_cleared {
        receipt.mark_case_taint("case audit clearance not established".to_owned());
    }
    if post_before_gate != post_hash {
        receipt.mark_case_taint("target source changed while verification was running".to_owned());
    }
    let lock_after_gate = workspace_lock(&cwd).map(|lock| fnv1a_64_hex(lock.as_bytes()));
    if lock_before_gate != lock_after_gate {
        receipt.mark_case_taint(
            "Cargo.lock changed while verification was running; review and rerun".to_owned(),
        );
    }
    let prescription_id = applied.as_ref().map(|(p, _, _)| p.id.to_owned());
    let changed_files = [
        (
            saved.file.as_str(),
            Some(saved.source_hash.as_str()),
            post_hash.as_deref(),
        ),
        (
            "Cargo.lock",
            saved.lock_hash.as_deref(),
            lock_after_gate.as_deref(),
        ),
    ]
    .into_iter()
    .filter(|(_, before, after)| before != after)
    .map(|(file, before, after)| {
        JsonValue::from_pairs(vec![
            ("file", text(file)),
            ("before_hash", before.map_or(JsonValue::Null, text)),
            ("after_hash", after.map_or(JsonValue::Null, text)),
        ])
    })
    .collect();
    let improvement = ImprovementReceipt {
        case_id: opts.case.clone(),
        prescription_id,
        before_rule_count,
        after_rule_count,
        before_file_rule_count,
        after_file_rule_count,
        case_gone,
        audit_rule_cleared,
        gate_status: gate_status.to_owned(),
        tainted: receipt.tainted,
        rolled_back,
        pre_audit,
        post_audit: audit_summary(&post.audit),
        changed_files,
    };
    let code = if rolled_back || !audit_rule_cleared || (opts.gate && receipt.tainted) {
        2
    } else {
        0
    };
    let status = if rolled_back {
        "rolled_back"
    } else if code != 0 {
        "fail"
    } else if receipt.tainted {
        "audit_only"
    } else {
        "verified"
    };
    let human = format!(
        "ohmyrust improve — {status} for {} ({})\n  Rule count: {} → {after_rule_count}; case gone: {case_gone}; gate: {gate_status}\n  Receipt: {RECEIPT_PATH}",
        opts.case, saved.rule, before_rule_count
    );
    let verification = improvement.into_json();
    receipt.record_case(
        CaseReceipt {
            case_id: opts.case.clone(),
            rule_id: saved.rule,
            file: saved.file,
            source_hash: saved.source_hash,
        },
        verification.clone(),
    );
    save_json(&cwd, RECEIPT_PATH, &receipt.to_json())?;
    Ok((JsonValue::from_pairs(vec![
        ("schema_version", SCHEMA), ("status", text(status)), ("exit_code", JsonValue::Integer(i64::from(code))),
        ("case_id", text(&opts.case)), ("mode", text(if applied.is_some() { "apply" } else { "verify" })),
        ("verification", verification), ("receipt_ref", text(RECEIPT_PATH)),
        ("gate", gate_json),
        ("recovery", applied.map_or(JsonValue::Null, |_| text("Review the manifest diff. To revert, restore only the target line from your reviewed baseline after comparing the reported hash; no automatic rollback was attempted."))),
    ]), human, code))
}

pub fn run_cli(args: &[String]) -> i32 {
    case_command_output(
        args,
        "Usage: ohmyrust improve --case CASE_ID [--plan|--apply|--verify] [--diff] [--reason TEXT] [--cwd DIR] [--gate] [--json]",
        |args| {
            let mut cwd = PathBuf::from(".");
            let mut case = None;
            let mut plan_flag = false;
            let mut apply_flag = false;
            let mut verify_flag = false;
            let mut gate = false;
            let mut diff = false;
            let mut reason: Option<String> = None;
            let mut cur = ArgCursor::new(args);
            while let Some(arg) = cur.next_arg() {
                if let Some(v) = required_value(&mut cur, arg, "--cwd")? {
                    cwd = v.into();
                } else if let Some(v) = required_value(&mut cur, arg, "--case")? {
                    case = Some(v.to_owned());
                } else if let Some(v) = required_value(&mut cur, arg, "--reason")? {
                    reason = Some(v.to_owned());
                } else if arg == "--gate" {
                    gate = true;
                } else if arg == "--diff" {
                    diff = true;
                } else if arg == "--plan" {
                    plan_flag = true;
                } else if arg == "--apply" {
                    apply_flag = true;
                } else if arg == "--verify" {
                    verify_flag = true;
                } else if arg != "--json" {
                    return Err(format!("Unknown improve option: {arg}"));
                }
            }
            if plan_flag && (apply_flag || verify_flag) {
                return Err("Cannot combine --plan with --apply or --verify".to_owned());
            }
            let (mode, verify_compile) = if apply_flag {
                (ImproveMode::Apply, verify_flag)
            } else if verify_flag {
                (ImproveMode::Verify, false)
            } else {
                (ImproveMode::Plan, false)
            };
            run_improve(&ImproveOptions {
                cwd,
                case: case.ok_or_else(|| "--case is required".to_owned())?,
                mode,
                gate,
                diff,
                verify_compile,
                reason,
            })
        },
    )
}
