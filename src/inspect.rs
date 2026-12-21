use std::fs;
use std::path::PathBuf;

use crate::cli::{ArgCursor, required_value};
use crate::fs_util::sanitize_terminal_text;
use crate::json::{JsonValue, parse_json};
use crate::receipt::diff_receipts_json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectFormat {
    Human,
    Json,
    Markdown,
}

fn str_field<'a>(obj: &'a JsonValue, key: &str) -> Option<&'a str> {
    obj.as_object()?.get(key)?.as_str()
}

fn bool_field(obj: &JsonValue, key: &str) -> Option<bool> {
    match obj.as_object()?.get(key)? {
        JsonValue::Bool(b) => Some(*b),
        _ => None,
    }
}

fn int_field(obj: &JsonValue, key: &str) -> Option<i64> {
    match obj.as_object()?.get(key)? {
        JsonValue::Integer(i) => Some(*i),
        _ => None,
    }
}

fn float_field(obj: &JsonValue, key: &str) -> Option<f64> {
    match obj.as_object()?.get(key)? {
        JsonValue::Number(n) if n.is_finite() => Some(*n),
        JsonValue::Integer(i) =>
        {
            #[allow(
                clippy::cast_precision_loss,
                reason = "percentage integers are bounded and exact in f64"
            )]
            Some(*i as f64)
        }
        _ => None,
    }
}

fn escape_md_cell(s: &str) -> String {
    sanitize_terminal_text(s)
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn format_delta(delta: i64) -> String {
    if delta > 0 {
        format!("+{delta}")
    } else {
        delta.to_string()
    }
}

fn format_human_receipt(val: &JsonValue) -> String {
    let mut lines = Vec::new();
    let tainted = bool_field(val, "tainted").unwrap_or(false);
    let badge = if tainted { "TAINTED" } else { "UNTAINTED" };
    let git_head = str_field(val, "git_head").unwrap_or("-");
    let lock_hash = str_field(val, "cargo_lock_hash").unwrap_or("-");
    lines.push(format!(
        "ohmyrust receipt — {badge} (git: {}, lock: {})",
        sanitize_terminal_text(git_head),
        sanitize_terminal_text(lock_hash)
    ));
    if let Some(rustc) = str_field(val, "rustc_version") {
        lines.push(format!("  rustc: {}", sanitize_terminal_text(rustc)));
    }
    if let Some(cov) = float_field(val, "coverage_pct") {
        lines.push(format!("  coverage: {cov:.2}%"));
    }
    if let Some(taint_arr) = val
        .as_object()
        .and_then(|o| o.get("taint_reasons"))
        .and_then(JsonValue::as_array)
        && !taint_arr.is_empty()
    {
        lines.push("  taint_reasons:".to_owned());
        for item in taint_arr {
            if let Some(s) = item.as_str() {
                lines.push(format!("    - {}", sanitize_terminal_text(s)));
            }
        }
    }
    if let Some(assumptions) = val.as_object().and_then(|o| o.get("assumptions")) {
        lines.push(format!(
            "  assumptions: waived={}, allow_attrs={}, unsafe={}, ffi_extern={}, inline_asm={}, unsafe_verify={}",
            int_field(assumptions, "waived_count").unwrap_or(0),
            int_field(assumptions, "allow_attributes_count").unwrap_or(0),
            int_field(assumptions, "unsafe_blocks_count").unwrap_or(0),
            int_field(assumptions, "ffi_extern_count").unwrap_or(0),
            int_field(assumptions, "inline_asm_count").unwrap_or(0),
            sanitize_terminal_text(str_field(assumptions, "unsafe_verification").unwrap_or("-")),
        ));
    }
    for key in ["cases", "improvements"] {
        if let Some(items) = val
            .as_object()
            .and_then(|o| o.get(key))
            .and_then(JsonValue::as_array)
        {
            lines.push(format!("  {key}: {}", items.len()));
            if key == "improvements" {
                for item in items {
                    lines.push(format!(
                        "    - {}: {} → {} (gate: {}, tainted: {})",
                        sanitize_terminal_text(str_field(item, "case_id").unwrap_or("-")),
                        int_field(item, "before_rule_count")
                            .map_or_else(|| "-".to_owned(), |n| n.to_string()),
                        int_field(item, "after_rule_count")
                            .map_or_else(|| "-".to_owned(), |n| n.to_string()),
                        sanitize_terminal_text(str_field(item, "gate_status").unwrap_or("-")),
                        bool_field(item, "tainted")
                            .map_or_else(|| "-".to_owned(), |b| b.to_string()),
                    ));
                }
            }
        }
    }
    lines.join("\n")
}

pub fn format_markdown_receipt(val: &JsonValue) -> String {
    let mut lines = Vec::new();
    let tainted = bool_field(val, "tainted").unwrap_or(false);
    let badge = if tainted { "TAINTED" } else { "UNTAINTED" };
    let git_head = escape_md_cell(str_field(val, "git_head").unwrap_or("-"));
    let lock_hash = escape_md_cell(str_field(val, "cargo_lock_hash").unwrap_or("-"));

    lines.push(format!("### ohmyrust Verification Receipt — {badge}"));
    lines.push(String::new());
    lines.push("| Field | Value |".to_owned());
    lines.push("| --- | --- |".to_owned());
    lines.push(format!("| Status | `{badge}` |"));
    lines.push(format!("| Git HEAD | `{git_head}` |"));
    lines.push(format!("| Cargo.lock Hash | `{lock_hash}` |"));
    if let Some(rustc) = str_field(val, "rustc_version") {
        lines.push(format!("| rustc | `{}` |", escape_md_cell(rustc)));
    }
    if let Some(cov) = float_field(val, "coverage_pct") {
        lines.push(format!("| Coverage | `{cov:.2}%` |"));
    }

    if let Some(taint_arr) = val
        .as_object()
        .and_then(|o| o.get("taint_reasons"))
        .and_then(JsonValue::as_array)
        && !taint_arr.is_empty()
    {
        lines.push(String::new());
        lines.push("#### Taint Reasons".to_owned());
        for item in taint_arr {
            if let Some(s) = item.as_str() {
                lines.push(format!("- {}", sanitize_terminal_text(s)));
            }
        }
    }

    if let Some(assumptions) = val.as_object().and_then(|o| o.get("assumptions")) {
        lines.push(String::new());
        lines.push("#### Assumptions".to_owned());
        lines.push(String::new());
        lines.push("| Metric | Value |".to_owned());
        lines.push("| --- | --- |".to_owned());
        lines.push(format!(
            "| Waived rules | {} |",
            int_field(assumptions, "waived_count").unwrap_or(0)
        ));
        lines.push(format!(
            "| `#[allow]` attributes | {} |",
            int_field(assumptions, "allow_attributes_count").unwrap_or(0)
        ));
        lines.push(format!(
            "| `unsafe` blocks | {} |",
            int_field(assumptions, "unsafe_blocks_count").unwrap_or(0)
        ));
        lines.push(format!(
            "| FFI `extern` items | {} |",
            int_field(assumptions, "ffi_extern_count").unwrap_or(0)
        ));
        lines.push(format!(
            "| Inline assembly | {} |",
            int_field(assumptions, "inline_asm_count").unwrap_or(0)
        ));
        lines.push(format!(
            "| Unsafe verification | `{}` |",
            escape_md_cell(str_field(assumptions, "unsafe_verification").unwrap_or("-"))
        ));
    }

    if let Some(items) = val
        .as_object()
        .and_then(|o| o.get("improvements"))
        .and_then(JsonValue::as_array)
        && !items.is_empty()
    {
        lines.push(String::new());
        lines.push("#### Improvements".to_owned());
        lines.push(String::new());
        lines.push("| Case | Before | After | Gate | Tainted |".to_owned());
        lines.push("| --- | --- | --- | --- | --- |".to_owned());
        for item in items {
            lines.push(format!(
                "| `{}` | {} | {} | `{}` | {} |",
                escape_md_cell(str_field(item, "case_id").unwrap_or("-")),
                int_field(item, "before_rule_count")
                    .map_or_else(|| "-".to_owned(), |n| n.to_string()),
                int_field(item, "after_rule_count")
                    .map_or_else(|| "-".to_owned(), |n| n.to_string()),
                escape_md_cell(str_field(item, "gate_status").unwrap_or("-")),
                bool_field(item, "tainted").map_or_else(|| "-".to_owned(), |b| b.to_string()),
            ));
        }
    }

    lines.join("\n")
}

pub fn format_markdown_diff(diff_val: &JsonValue) -> String {
    let mut lines = Vec::new();
    let regressed = bool_field(diff_val, "regressed").unwrap_or(false);
    let badge = if regressed { "REGRESSED" } else { "OK" };
    let base_head = escape_md_cell(str_field(diff_val, "base_git_head").unwrap_or("-"));
    let head_head = escape_md_cell(str_field(diff_val, "head_git_head").unwrap_or("-"));
    let base_tainted = bool_field(diff_val, "base_tainted").unwrap_or(false);
    let head_tainted = bool_field(diff_val, "head_tainted").unwrap_or(false);
    let taint_status = if !base_tainted && head_tainted {
        "REGRESSED (newly tainted)"
    } else if head_tainted {
        "TAINTED"
    } else {
        "UNTAINTED"
    };

    lines.push(format!("### ohmyrust Receipt Diff — {badge}"));
    lines.push(String::new());
    lines.push("| Field | Value |".to_owned());
    lines.push("| --- | --- |".to_owned());
    lines.push(format!("| Status | `{badge}` |"));
    lines.push(format!("| Base Git HEAD | `{base_head}` |"));
    lines.push(format!("| Head Git HEAD | `{head_head}` |"));
    lines.push(format!(
        "| Taint | `{base_tainted}` -> `{head_tainted}` ({taint_status}) |"
    ));

    lines.push(String::new());
    lines.push("#### Metric Deltas".to_owned());
    lines.push(String::new());
    lines.push("| Metric | Delta | Status |".to_owned());
    lines.push("| --- | ---: | --- |".to_owned());
    for (label, key) in [
        ("Waived rules", "waived_delta"),
        ("`#[allow]` attributes", "allow_attributes_delta"),
        ("`unsafe` blocks", "unsafe_blocks_delta"),
        ("FFI `extern` items", "ffi_extern_delta"),
        ("Inline assembly", "inline_asm_delta"),
        ("Skipped steps", "skipped_steps_delta"),
        ("Degraded steps", "degraded_steps_delta"),
    ] {
        let delta = int_field(diff_val, key).unwrap_or(0);
        let status = if delta > 0 { "REGRESSED" } else { "OK" };
        lines.push(format!(
            "| {label} | {} | `{status}` |",
            format_delta(delta)
        ));
    }
    if let Some(cov_delta) = float_field(diff_val, "coverage_delta_pct") {
        let status = if cov_delta < 0.0 { "REGRESSED" } else { "OK" };
        let sign = if cov_delta > 0.0 { "+" } else { "" };
        lines.push(format!(
            "| Coverage (%) | {sign}{cov_delta:.2}% | `{status}` |"
        ));
    }

    lines.join("\n")
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut format = InspectFormat::Human;
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut diff_mode = false;

    let mut cur = ArgCursor::new(args);
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: ohmyrust inspect [receipt.json] [--diff <base.json> <head.json>] [--format human|json|markdown] [--json]"
            );
            return 0;
        } else if arg == "--json" {
            format = InspectFormat::Json;
        } else if arg == "--diff" {
            diff_mode = true;
        } else {
            match required_value(&mut cur, arg, "--format") {
                Ok(Some(val)) => {
                    match val {
                        "human" => format = InspectFormat::Human,
                        "json" => format = InspectFormat::Json,
                        "markdown" => format = InspectFormat::Markdown,
                        other => {
                            eprintln!(
                                "Error: unknown --format '{}'; expected human, json, or markdown",
                                sanitize_terminal_text(other)
                            );
                            return 2;
                        }
                    }
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("Error: {err}");
                    return 2;
                }
            }
            if arg.starts_with('-') {
                eprintln!("Error: unknown flag '{arg}'");
                return 2;
            }
            positionals.push(PathBuf::from(arg));
        }
    }

    let diff_paths = if diff_mode {
        positionals.clone()
    } else {
        Vec::new()
    };
    let receipt_path = if !diff_mode {
        positionals.into_iter().next()
    } else {
        None
    };

    if diff_mode {
        if diff_paths.len() != 2 {
            eprintln!(
                "Usage: ohmyrust inspect --diff <base.json> <head.json> [--format human|json|markdown] [--json]"
            );
            return 2;
        }
        let Ok(base_raw) = fs::read_to_string(&diff_paths[0]) else {
            eprintln!("Failed to read {}", diff_paths[0].display());
            return 2;
        };
        let Ok(head_raw) = fs::read_to_string(&diff_paths[1]) else {
            eprintln!("Failed to read {}", diff_paths[1].display());
            return 2;
        };
        match diff_receipts_json(&base_raw, &head_raw) {
            Ok(diff_val) => {
                let regressed = bool_field(&diff_val, "regressed").unwrap_or(false);
                match format {
                    InspectFormat::Json => println!("{}", diff_val.to_pretty_string()),
                    InspectFormat::Markdown => println!("{}", format_markdown_diff(&diff_val)),
                    InspectFormat::Human => {
                        println!(
                            "ohmyrust receipt diff — {}",
                            if regressed { "REGRESSED" } else { "OK" }
                        );
                        println!("{}", diff_val.to_pretty_string());
                    }
                }
                return if regressed { 2 } else { 0 };
            }
            Err(e) => {
                eprintln!("Error: {e}");
                return 2;
            }
        }
    }

    let path = receipt_path.unwrap_or_else(|| PathBuf::from(".ohmyrust/receipt.json"));
    let Ok(raw) = fs::read_to_string(&path) else {
        eprintln!("Failed to read {}", path.display());
        return 2;
    };
    match parse_json(&raw) {
        Ok(val) => {
            let valid_schema = val
                .as_object()
                .is_some_and(|o| o.contains_key("tainted") && o.contains_key("assumptions"));
            if !valid_schema {
                eprintln!(
                    "Invalid receipt schema in {}: missing 'tainted' or 'assumptions'",
                    path.display()
                );
                return 2;
            }
            match format {
                InspectFormat::Json => println!("{}", val.to_pretty_string()),
                InspectFormat::Markdown => println!("{}", format_markdown_receipt(&val)),
                InspectFormat::Human => println!("{}", format_human_receipt(&val)),
            }
            0
        }
        Err(e) => {
            eprintln!("Invalid receipt JSON in {}: {e}", path.display());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{format_markdown_diff, format_markdown_receipt};
    use crate::json::parse_json;
    use crate::receipt::diff_receipts_json;

    const BASE_RECEIPT: &str = r#"{
        "tainted": false,
        "git_head": "abc1234",
        "cargo_lock_hash": "lock001",
        "rustc_version": "rustc 1.85.0",
        "taint_reasons": [],
        "assumptions": {
            "waived_count": 0,
            "allow_attributes_count": 1,
            "unsafe_blocks_count": 0,
            "ffi_extern_count": 0,
            "inline_asm_count": 0,
            "unsafe_verification": "none"
        }
    }"#;

    const REGRESSED_RECEIPT: &str = r#"{
        "tainted": true,
        "git_head": "def5678",
        "cargo_lock_hash": "lock002",
        "rustc_version": "rustc 1.85.0",
        "taint_reasons": ["skipped clippy"],
        "assumptions": {
            "waived_count": 1,
            "allow_attributes_count": 2,
            "unsafe_blocks_count": 1,
            "ffi_extern_count": 0,
            "inline_asm_count": 0,
            "unsafe_verification": "none"
        }
    }"#;

    #[test]
    fn format_markdown_receipt_renders_gfm_tables_and_taint_reasons() {
        let val = parse_json(REGRESSED_RECEIPT).expect("valid receipt JSON");
        let md = format_markdown_receipt(&val);
        assert!(md.contains("### ohmyrust Verification Receipt — TAINTED"));
        assert!(md.contains("| Field | Value |"));
        assert!(md.contains("| Status | `TAINTED` |"));
        assert!(md.contains("#### Taint Reasons"));
        assert!(md.contains("- skipped clippy"));
        assert!(md.contains("#### Assumptions"));
        assert!(md.contains("| `unsafe` blocks | 1 |"));
    }

    #[test]
    fn format_markdown_diff_highlights_regressions_and_clean_diffs() {
        let regressed_diff =
            diff_receipts_json(BASE_RECEIPT, REGRESSED_RECEIPT).expect("diff succeeds");
        let md_reg = format_markdown_diff(&regressed_diff);
        assert!(md_reg.contains("### ohmyrust Receipt Diff — REGRESSED"));
        assert!(md_reg.contains("REGRESSED (newly tainted)"));
        assert!(md_reg.contains("| Waived rules | +1 | `REGRESSED` |"));
        assert!(md_reg.contains("| `unsafe` blocks | +1 | `REGRESSED` |"));

        let clean_diff = diff_receipts_json(BASE_RECEIPT, BASE_RECEIPT).expect("diff succeeds");
        let md_ok = format_markdown_diff(&clean_diff);
        assert!(md_ok.contains("### ohmyrust Receipt Diff — OK"));
        assert!(md_ok.contains("| Waived rules | 0 | `OK` |"));
    }

    #[test]
    fn diff_detects_coverage_regression_in_json_and_markdown() {
        let base = BASE_RECEIPT.replace(
            "\"tainted\": false,",
            "\"tainted\": false, \"coverage_pct\": 85.0,",
        );
        let head = BASE_RECEIPT.replace(
            "\"tainted\": false,",
            "\"tainted\": false, \"coverage_pct\": 81.25,",
        );
        let diff = diff_receipts_json(&base, &head).expect("diff succeeds");
        assert_eq!(
            diff.as_object().and_then(|o| o.get("regressed")),
            Some(&crate::json::JsonValue::Bool(true))
        );
        let md = format_markdown_diff(&diff);
        assert!(
            md.contains("| Coverage (%) | -3.75% | `REGRESSED` |"),
            "{md}"
        );
    }
}
