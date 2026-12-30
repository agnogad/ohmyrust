use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::audit_cargo::load_waivers;
use crate::audit_strip::{contains_word, strip_comments_and_strings};
use crate::fs_util::{
    atomic_write, ensure_gitignore_entry, iso8601_now, probe_command, run_command_with_timeout,
};
use crate::gate::GateStep;
use crate::json::{JsonValue, parse_json};

#[derive(Debug, Clone, Default)]
pub struct CodeMetrics {
    pub unsafe_blocks_count: usize,
    pub unsafe_fn_count: usize,
    pub unsafe_impl_count: usize,
    pub unsafe_contract_tags_count: usize,
    pub allow_attributes_count: usize,
    pub ffi_extern_count: usize,
    pub inline_asm_count: usize,
}

#[derive(Debug, Clone)]
pub struct VerificationReceipt {
    pub generated_at: String,
    pub git_head: Option<String>,
    pub rustc_version: Option<String>,
    pub cargo_lock_hash: Option<String>,
    pub tainted: bool,
    pub taint_reasons: Vec<String>,
    pub verified_steps: Vec<String>,
    pub failed_steps: Vec<String>,
    pub degraded_steps: Vec<String>,
    pub skipped_steps: Vec<String>,
    pub project_waivers: Vec<String>,
    pub waived_count: usize,
    pub allow_attributes_count: usize,
    pub unsafe_blocks_count: usize,
    pub unsafe_fn_count: usize,
    pub unsafe_impl_count: usize,
    pub unsafe_contract_tags_count: usize,
    pub ffi_extern_count: usize,
    pub inline_asm_count: usize,
    pub unsafe_verification: String,
    pub coverage_pct: Option<f64>,
    cases: Vec<CaseReceipt>,
    /// Serialized `ImprovementReceipt`s, stored once so `improve` and the receipt share one form.
    improvements: Vec<JsonValue>,
}

#[derive(Debug, Clone)]
pub(crate) struct CaseReceipt {
    pub case_id: String,
    pub rule_id: String,
    pub file: String,
    pub source_hash: String,
}

impl CaseReceipt {
    fn to_json(&self) -> JsonValue {
        use crate::investigate::{SCHEMA, text};
        JsonValue::from_pairs(vec![
            ("schema_version", SCHEMA),
            ("case_id", text(&self.case_id)),
            ("rule_id", text(&self.rule_id)),
            ("file", text(&self.file)),
            ("source_hash", text(&self.source_hash)),
        ])
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ImprovementReceipt {
    pub case_id: String,
    pub prescription_id: Option<String>,
    pub before_rule_count: usize,
    pub after_rule_count: usize,
    pub before_file_rule_count: usize,
    pub after_file_rule_count: usize,
    pub case_gone: bool,
    pub audit_rule_cleared: bool,
    pub gate_status: String,
    pub tainted: bool,
    pub rolled_back: bool,
    pub pre_audit: JsonValue,
    pub post_audit: JsonValue,
    pub changed_files: Vec<JsonValue>,
}

impl ImprovementReceipt {
    pub(crate) fn into_json(self) -> JsonValue {
        use crate::investigate::{SCHEMA, count};
        JsonValue::from_pairs(vec![
            ("schema_version", SCHEMA),
            ("case_id", JsonValue::String(self.case_id)),
            (
                "prescription_id",
                self.prescription_id
                    .map_or(JsonValue::Null, JsonValue::String),
            ),
            ("before_rule_count", count(self.before_rule_count)),
            ("after_rule_count", count(self.after_rule_count)),
            ("before_file_rule_count", count(self.before_file_rule_count)),
            ("after_file_rule_count", count(self.after_file_rule_count)),
            ("case_gone", JsonValue::Bool(self.case_gone)),
            (
                "audit_rule_cleared",
                JsonValue::Bool(self.audit_rule_cleared),
            ),
            ("gate_status", JsonValue::String(self.gate_status)),
            ("tainted", JsonValue::Bool(self.tainted)),
            ("rolled_back", JsonValue::Bool(self.rolled_back)),
            ("pre_audit", self.pre_audit),
            ("post_audit", self.post_audit),
            ("changed_files", JsonValue::Array(self.changed_files)),
        ])
    }
}

pub(crate) fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn git_head_sha(cwd: &Path) -> Option<String> {
    let res = run_command_with_timeout(
        "git",
        &["rev-parse", "--short=12", "HEAD"],
        Some(cwd),
        Duration::from_secs(3),
    )
    .ok()?;
    if res.exit_code == 0 {
        let sha = res.stdout.trim();
        if !sha.is_empty() {
            return Some(sha.to_owned());
        }
    }
    None
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.')
            || matches!(
                name_str.as_ref(),
                "target" | "tests" | "benches" | "examples"
            )
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_rs_files_recursive(&path, out);
        } else if name_str.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Scans production `.rs` files in `cwd` for `unsafe` density, literate contract tags, and `allow` suppressions.
pub fn collect_code_metrics(cwd: &Path) -> CodeMetrics {
    let mut files = Vec::new();
    collect_rs_files_recursive(cwd, &mut files);
    let mut metrics = CodeMetrics::default();

    for file in files {
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        let lines: Vec<&str> = content.lines().collect();
        let stripped = strip_comments_and_strings(&lines);
        let mut cfg_test_pending = false;
        let mut cfg_test_active = false;
        let mut cfg_test_depth = 0_i32;

        for (idx, raw) in lines.iter().enumerate() {
            let trimmed = raw.trim();
            let code = &stripped[idx];
            let code_trimmed = code.trim();
            if code_trimmed.starts_with("#[cfg(test)]")
                || code_trimmed.starts_with("#[cfg(all(test")
            {
                cfg_test_pending = true;
            }
            let in_test = cfg_test_pending || cfg_test_active;
            if in_test {
                for ch in code.chars() {
                    if ch == '{' {
                        cfg_test_depth += 1;
                        cfg_test_active = true;
                        cfg_test_pending = false;
                    } else if ch == '}' {
                        cfg_test_depth -= 1;
                    }
                }
                if cfg_test_pending && code_trimmed.ends_with(';') {
                    cfg_test_pending = false;
                }
                if cfg_test_active && cfg_test_depth <= 0 {
                    cfg_test_active = false;
                    cfg_test_depth = 0;
                }
                continue;
            }

            if contains_word(code, "unsafe")
                && !code.contains("r#unsafe")
                && !trimmed.starts_with("#[unsafe")
            {
                metrics.unsafe_blocks_count += 1;
                if contains_word(code, "fn") {
                    metrics.unsafe_fn_count += 1;
                } else if contains_word(code, "impl") {
                    metrics.unsafe_impl_count += 1;
                }
            }
            if contains_word(code, "extern")
                && !contains_word(code, "crate")
                && (raw.contains("extern \"") || raw.contains("extern '"))
            {
                metrics.ffi_extern_count += 1;
            }
            if code.contains("asm!(")
                || code.contains("naked_asm!(")
                || code.contains("global_asm!(")
            {
                metrics.inline_asm_count += 1;
            }
            if trimmed.starts_with("#[allow(") || trimmed.starts_with("#![allow(") {
                metrics.allow_attributes_count += 1;
            }
            if (trimmed.starts_with("//") || trimmed.starts_with('*'))
                && (trimmed.contains("PRE:")
                    || trimmed.contains("POST:")
                    || trimmed.contains("INVARIANT:"))
            {
                metrics.unsafe_contract_tags_count += 1;
            }
        }
    }

    metrics
}

/// Builds a TCB & assumption-aware verification receipt from gate execution results.
pub fn build_receipt(
    cwd: &Path,
    gates: &[GateStep],
    skipped: &[String],
    waived_count: usize,
    metrics: &CodeMetrics,
    unsafe_verification: &str,
) -> VerificationReceipt {
    let cargo_lock_hash = fs::read(cwd.join("Cargo.lock"))
        .ok()
        .map(|b| fnv1a_64_hex(&b));

    let project_waivers = load_waivers(cwd)
        .into_iter()
        .map(|w| {
            let expiry = w
                .expires
                .as_deref()
                .map_or_else(String::new, |date| format!(", expires {date}"));
            match w.file {
                Some(f) => format!("{} ({f}: {}{expiry})", w.rule, w.reason),
                None => format!("{} ({}{expiry})", w.rule, w.reason),
            }
        })
        .collect();

    let mut verified_steps = Vec::new();
    let mut failed_steps = Vec::new();
    let mut degraded_steps = Vec::new();
    for g in gates {
        match g.status.as_str() {
            "pass" => verified_steps.push(g.name.clone()),
            "fail" => failed_steps.push(g.name.clone()),
            "degraded" => degraded_steps.push(g.name.clone()),
            _ => {}
        }
    }

    let mut taint_reasons = Vec::new();
    if !skipped.is_empty() {
        taint_reasons.push(format!("skipped gate steps: {}", skipped.join(", ")));
    }
    if !degraded_steps.is_empty() {
        taint_reasons.push(format!(
            "degraded gate steps: {}",
            degraded_steps.join(", ")
        ));
    }
    if waived_count > 0 {
        taint_reasons.push(format!("active rule waivers: {waived_count}"));
    }
    if metrics.unsafe_blocks_count > 0 && !unsafe_verification.starts_with("verified") {
        taint_reasons.push(format!(
            "unverified unsafe blocks: {}",
            metrics.unsafe_blocks_count
        ));
    }
    if metrics.ffi_extern_count > 0 {
        taint_reasons.push(format!(
            "FFI extern boundaries outside Rust AM: {}",
            metrics.ffi_extern_count
        ));
    }
    if metrics.inline_asm_count > 0 {
        taint_reasons.push(format!(
            "inline assembly blocks outside Rust AM: {}",
            metrics.inline_asm_count
        ));
    }
    let tainted = !taint_reasons.is_empty();

    VerificationReceipt {
        generated_at: iso8601_now(),
        git_head: git_head_sha(cwd),
        rustc_version: probe_command("rustc", &["--version"]),
        cargo_lock_hash,
        tainted,
        taint_reasons,
        verified_steps,
        failed_steps,
        degraded_steps,
        skipped_steps: skipped.to_vec(),
        project_waivers,
        waived_count,
        allow_attributes_count: metrics.allow_attributes_count,
        unsafe_blocks_count: metrics.unsafe_blocks_count,
        unsafe_fn_count: metrics.unsafe_fn_count,
        unsafe_impl_count: metrics.unsafe_impl_count,
        unsafe_contract_tags_count: metrics.unsafe_contract_tags_count,
        ffi_extern_count: metrics.ffi_extern_count,
        inline_asm_count: metrics.inline_asm_count,
        unsafe_verification: unsafe_verification.to_owned(),
        coverage_pct: None,
        cases: Vec::new(),
        improvements: Vec::new(),
    }
}

pub(crate) fn build_audit_only_receipt(cwd: &Path, waived: usize) -> VerificationReceipt {
    let metrics = collect_code_metrics(cwd);
    let unsafe_status = if metrics.unsafe_blocks_count > 0 {
        "unverified"
    } else {
        "none (no unsafe)"
    };
    build_receipt(cwd, &[], &[], waived, &metrics, unsafe_status)
}

impl VerificationReceipt {
    pub(crate) fn mark_case_taint(&mut self, reason: String) {
        self.tainted = true;
        self.taint_reasons.push(reason);
    }

    pub(crate) fn record_case(&mut self, case: CaseReceipt, improvement: JsonValue) {
        self.cases.push(case);
        self.improvements.push(improvement);
    }

    pub fn to_json(&self) -> JsonValue {
        let to_arr = |items: &[String]| {
            JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
        };
        let opt_str = |v: &Option<String>| match v {
            Some(s) => JsonValue::String(s.clone()),
            None => JsonValue::Null,
        };

        let assumptions = JsonValue::from_pairs(vec![
            ("project_waivers", to_arr(&self.project_waivers)),
            (
                "waived_count",
                JsonValue::Integer(i64::try_from(self.waived_count).unwrap_or(0)),
            ),
            (
                "allow_attributes_count",
                JsonValue::Integer(i64::try_from(self.allow_attributes_count).unwrap_or(0)),
            ),
            (
                "unsafe_blocks_count",
                JsonValue::Integer(i64::try_from(self.unsafe_blocks_count).unwrap_or(0)),
            ),
            (
                "unsafe_fn_count",
                JsonValue::Integer(i64::try_from(self.unsafe_fn_count).unwrap_or(0)),
            ),
            (
                "unsafe_impl_count",
                JsonValue::Integer(i64::try_from(self.unsafe_impl_count).unwrap_or(0)),
            ),
            (
                "unsafe_contract_tags_count",
                JsonValue::Integer(i64::try_from(self.unsafe_contract_tags_count).unwrap_or(0)),
            ),
            (
                "ffi_extern_count",
                JsonValue::Integer(i64::try_from(self.ffi_extern_count).unwrap_or(0)),
            ),
            (
                "inline_asm_count",
                JsonValue::Integer(i64::try_from(self.inline_asm_count).unwrap_or(0)),
            ),
            (
                "unsafe_verification",
                JsonValue::String(self.unsafe_verification.clone()),
            ),
        ]);

        let mut fields = vec![
            ("generated_at", JsonValue::String(self.generated_at.clone())),
            ("git_head", opt_str(&self.git_head)),
            ("rustc_version", opt_str(&self.rustc_version)),
            ("cargo_lock_hash", opt_str(&self.cargo_lock_hash)),
            ("tainted", JsonValue::Bool(self.tainted)),
            ("taint_reasons", to_arr(&self.taint_reasons)),
            ("verified_steps", to_arr(&self.verified_steps)),
            ("failed_steps", to_arr(&self.failed_steps)),
            ("degraded_steps", to_arr(&self.degraded_steps)),
            ("skipped_steps", to_arr(&self.skipped_steps)),
            ("assumptions", assumptions),
        ];
        if let Some(pct) = self.coverage_pct {
            fields.push(("coverage_pct", JsonValue::Number(pct)));
        }
        if !self.cases.is_empty() {
            fields.push((
                "cases",
                JsonValue::Array(self.cases.iter().map(CaseReceipt::to_json).collect()),
            ));
        }
        if !self.improvements.is_empty() {
            fields.push(("improvements", JsonValue::Array(self.improvements.clone())));
        }
        JsonValue::from_pairs(fields)
    }
}

/// Compares two serialized verification receipts and flags regressions.
pub fn diff_receipts_json(base_raw: &str, head_raw: &str) -> Result<JsonValue, String> {
    let base = parse_json(base_raw).map_err(|e| format!("Invalid base receipt JSON: {e}"))?;
    let head = parse_json(head_raw).map_err(|e| format!("Invalid head receipt JSON: {e}"))?;

    let validate = |v: &JsonValue, label: &str| -> Result<(), String> {
        let obj = v
            .as_object()
            .ok_or_else(|| format!("Invalid {label} receipt: expected JSON object"))?;
        if !matches!(obj.get("tainted"), Some(JsonValue::Bool(_))) {
            return Err(format!(
                "Invalid {label} receipt schema: missing boolean 'tainted'"
            ));
        }
        if obj
            .get("assumptions")
            .and_then(JsonValue::as_object)
            .is_none()
        {
            return Err(format!(
                "Invalid {label} receipt schema: missing object 'assumptions'"
            ));
        }
        Ok(())
    };
    validate(&base, "base")?;
    validate(&head, "head")?;

    let get_i64 = |v: &JsonValue, section: &str, key: &str| -> i64 {
        match v
            .as_object()
            .and_then(|o| o.get(section))
            .and_then(JsonValue::as_object)
            .and_then(|s| s.get(key))
        {
            Some(JsonValue::Integer(i)) => *i,
            _ => 0,
        }
    };
    let get_bool = |v: &JsonValue, key: &str| -> bool {
        matches!(
            v.as_object().and_then(|o| o.get(key)),
            Some(JsonValue::Bool(true))
        )
    };
    let get_str = |v: &JsonValue, key: &str| -> Option<String> {
        v.as_object()
            .and_then(|o| o.get(key))
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned)
    };
    let get_arr_len = |v: &JsonValue, key: &str| -> usize {
        v.as_object()
            .and_then(|o| o.get(key))
            .and_then(JsonValue::as_array)
            .map_or(0, Vec::len)
    };

    let waived_delta = get_i64(&head, "assumptions", "waived_count").saturating_sub(get_i64(
        &base,
        "assumptions",
        "waived_count",
    ));
    let allow_delta = get_i64(&head, "assumptions", "allow_attributes_count")
        .saturating_sub(get_i64(&base, "assumptions", "allow_attributes_count"));
    let unsafe_delta = get_i64(&head, "assumptions", "unsafe_blocks_count")
        .saturating_sub(get_i64(&base, "assumptions", "unsafe_blocks_count"));
    let ffi_delta = get_i64(&head, "assumptions", "ffi_extern_count").saturating_sub(get_i64(
        &base,
        "assumptions",
        "ffi_extern_count",
    ));
    let asm_delta = get_i64(&head, "assumptions", "inline_asm_count").saturating_sub(get_i64(
        &base,
        "assumptions",
        "inline_asm_count",
    ));

    let head_failed_count = get_arr_len(&head, "failed_steps");
    let skipped_delta = i64::try_from(get_arr_len(&head, "skipped_steps"))
        .unwrap_or(0)
        .saturating_sub(i64::try_from(get_arr_len(&base, "skipped_steps")).unwrap_or(0));
    let degraded_delta = i64::try_from(get_arr_len(&head, "degraded_steps"))
        .unwrap_or(0)
        .saturating_sub(i64::try_from(get_arr_len(&base, "degraded_steps")).unwrap_or(0));

    let get_f64 = |v: &JsonValue, key: &str| -> Option<f64> {
        match v.as_object()?.get(key)? {
            JsonValue::Number(n) if n.is_finite() => Some(*n),
            JsonValue::Integer(i) =>
            {
                #[allow(
                    clippy::cast_precision_loss,
                    reason = "coverage percentage integers are bounded and exact in f64"
                )]
                Some(*i as f64)
            }
            _ => None,
        }
    };
    let coverage_delta_pct = match (
        get_f64(&base, "coverage_pct"),
        get_f64(&head, "coverage_pct"),
    ) {
        (Some(b), Some(h)) => Some(((h - b) * 100.0).round() / 100.0),
        _ => None,
    };

    let base_tainted = get_bool(&base, "tainted");
    let head_tainted = get_bool(&head, "tainted");
    let regressed = waived_delta > 0
        || allow_delta > 0
        || unsafe_delta > 0
        || ffi_delta > 0
        || asm_delta > 0
        || head_failed_count > 0
        || skipped_delta > 0
        || degraded_delta > 0
        || coverage_delta_pct.is_some_and(|d| d < 0.0)
        || (!base_tainted && head_tainted);

    let opt = |v: Option<String>| match v {
        Some(s) => JsonValue::String(s),
        None => JsonValue::Null,
    };

    Ok(JsonValue::from_pairs(vec![
        ("regressed", JsonValue::Bool(regressed)),
        ("base_git_head", opt(get_str(&base, "git_head"))),
        ("head_git_head", opt(get_str(&head, "git_head"))),
        ("base_tainted", JsonValue::Bool(base_tainted)),
        ("head_tainted", JsonValue::Bool(head_tainted)),
        ("waived_delta", JsonValue::Integer(waived_delta)),
        ("allow_attributes_delta", JsonValue::Integer(allow_delta)),
        ("unsafe_blocks_delta", JsonValue::Integer(unsafe_delta)),
        ("ffi_extern_delta", JsonValue::Integer(ffi_delta)),
        ("inline_asm_delta", JsonValue::Integer(asm_delta)),
        ("skipped_steps_delta", JsonValue::Integer(skipped_delta)),
        ("degraded_steps_delta", JsonValue::Integer(degraded_delta)),
        (
            "coverage_delta_pct",
            coverage_delta_pct.map_or(JsonValue::Null, JsonValue::Number),
        ),
    ]))
}

/// Persists a verification receipt JSON file atomically (creating parent directories if needed).
pub fn write_receipt_file(
    cwd: &Path,
    path: &Path,
    receipt: &VerificationReceipt,
) -> Result<(), String> {
    let body = format!("{}\n", receipt.to_json().to_pretty_string());
    atomic_write(path, body.as_bytes())
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
    if path.starts_with(cwd.join(".ohmyrust")) {
        ensure_gitignore_entry(cwd, ".ohmyrust/")
            .map_err(|e| format!("Failed to update .gitignore: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::GateStatus;

    #[test]
    fn receipt_marks_tainted_when_skipped_or_ffi_present() {
        let cwd = std::env::temp_dir();
        let gates = vec![GateStep {
            name: "fmt".to_owned(),
            command: None,
            status: GateStatus::Pass,
            exit_code: None,
            timed_out: None,
            duration_ms: None,
            reason: None,
            errors: None,
            warnings: None,
            output: None,
        }];
        let metrics = CodeMetrics {
            unsafe_blocks_count: 1,
            unsafe_fn_count: 0,
            unsafe_impl_count: 0,
            unsafe_contract_tags_count: 1,
            allow_attributes_count: 0,
            ffi_extern_count: 1,
            inline_asm_count: 0,
        };
        let r = build_receipt(
            &cwd,
            &gates,
            &["clippy".to_owned()],
            0,
            &metrics,
            "unverified",
        );
        assert!(r.tainted);
        assert_eq!(r.taint_reasons.len(), 3);
    }
}
