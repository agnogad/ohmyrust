use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use crate::VERSION;
use crate::audit::{AuditOptions, run_audit, validate_members};
use crate::clean::{CleanOptions, run_clean_with_options};
use crate::cli::{ApplyMode, OverwriteMode, StrictMode};
use crate::deps::{DepsOptions, analyze_deps_with_options};
use crate::doctor::run_doctor;
use crate::fix::{FixOptions, OverflowChecksMode, PinGitMode, run_fix_with_options};
use crate::fs_util::resolve_cwd;
use crate::gate::{GateOptions, effective_timeout_secs, load_gate_overrides, run_gate};
use crate::improve::{ImproveMode, ImproveOptions, run_improve};
use crate::init::{HooksMode, InitOptions, plan_init};
use crate::investigate::{DEFAULT_CONTEXT, InvestigationOptions, ScopeFilter, run_investigate};
use crate::json::{JsonValue, parse_json};
use crate::mcp_install::{McpInstallAction, McpInstallScope, run_mcp_install};
use crate::mcp_prompts::{
    is_safe_case_id, progress_notification, prompts_get, prompts_list, resource_templates_list,
};
use crate::mcp_schema::tools_list;
use crate::port::analyze_port;
use crate::prescribe::{PrescriptionOptions, run_prescribe};
use crate::scaffold::{ScaffoldOptions, scaffold_project};
use crate::timings::{TimingsAction, TimingsOptions, analyze_timings_with_options};
use crate::waive::add_waiver_with_expires;

fn json_rpc_result(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("jsonrpc", JsonValue::String("2.0".to_owned())),
        ("id", id),
        ("result", result),
    ])
}

fn json_rpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("jsonrpc", JsonValue::String("2.0".to_owned())),
        ("id", id),
        (
            "error",
            JsonValue::from_pairs(vec![
                ("code", JsonValue::Integer(code)),
                ("message", JsonValue::String(message.to_owned())),
            ]),
        ),
    ])
}

fn arg_str(args: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    args.get(key).and_then(JsonValue::as_str).map(str::to_owned)
}

fn arg_bool(args: &BTreeMap<String, JsonValue>, key: &str) -> Option<bool> {
    match args.get(key) {
        Some(JsonValue::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn arg_f64(args: &BTreeMap<String, JsonValue>, key: &str) -> Option<f64> {
    match args.get(key) {
        Some(JsonValue::Number(n)) => Some(*n),
        #[expect(
            clippy::cast_precision_loss,
            reason = "MCP numeric arguments are represented as f64"
        )]
        Some(JsonValue::Integer(i)) => Some(*i as f64),
        _ => None,
    }
}

fn arg_str_list(args: &BTreeMap<String, JsonValue>, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn execute_tool(name: &str, args: &BTreeMap<String, JsonValue>) -> Result<JsonValue, String> {
    let cwd_opt = arg_str(args, "cwd").map(PathBuf::from);
    let cwd = cwd_opt.clone().unwrap_or_else(|| PathBuf::from("."));
    let payload = match name {
        "ohmyrust_doctor" => run_doctor(cwd_opt.as_deref()).to_json(),
        "ohmyrust_init" => {
            let apply = if arg_bool(args, "apply").unwrap_or(false) {
                ApplyMode::Apply
            } else {
                ApplyMode::DryRun
            };
            let hooks = if arg_bool(args, "hooks").unwrap_or(false) {
                HooksMode::InstallPreCommit
            } else {
                HooksMode::None
            };
            plan_init(&InitOptions {
                cwd,
                apply,
                overwrite: OverwriteMode::Preserve,
                linker: arg_str(args, "linker"),
                ci: arg_str(args, "ci"),
                hooks,
                bacon: arg_bool(args, "bacon").unwrap_or(false),
                workspace_hack: arg_bool(args, "workspace_hack").unwrap_or(false),
            })
            .to_json()
        }
        "ohmyrust_audit" => {
            let strict = if arg_bool(args, "strict").unwrap_or(false) {
                StrictMode::Strict
            } else {
                StrictMode::Normal
            };
            let min_normalized_score = match args.get("min_normalized_score") {
                Some(JsonValue::Integer(v)) if (0..=100).contains(v) => {
                    Some(u32::try_from(*v).unwrap_or(100))
                }
                Some(_) => {
                    return Err("min_normalized_score must be an integer from 0 to 100".to_owned());
                }
                None => None,
            };
            let members = arg_str_list(args, "member");
            if !members.is_empty() {
                validate_members(&cwd, &members)?;
            }
            let mut report = run_audit(&AuditOptions {
                cwd,
                strict,
                exclude: arg_str_list(args, "exclude"),
                rules_filter: arg_str_list(args, "rule"),
                changed_only: arg_bool(args, "changed").unwrap_or(false),
                members,
                no_cache: arg_bool(args, "no_cache").unwrap_or(false),
            });
            if let Some(min_norm) = min_normalized_score
                && report.normalized_score < min_norm
            {
                report.status = "fail".to_owned();
                report.exit_code = 2;
            }
            if arg_bool(args, "summary").unwrap_or(false) {
                report.to_json_with_summary()
            } else {
                report.to_json()
            }
        }
        "ohmyrust_investigate" => {
            let context = match args.get("context") {
                Some(JsonValue::Integer(v)) => {
                    usize::try_from(*v).map_err(|_| "context must be an integer from 0 to 50")?
                }
                Some(_) => return Err("context must be an integer from 0 to 50".to_owned()),
                None => DEFAULT_CONTEXT,
            };
            let scope = arg_str(args, "scope")
                .as_deref()
                .map(ScopeFilter::parse)
                .transpose()?
                .unwrap_or_default();
            run_investigate(&InvestigationOptions {
                cwd,
                rule: arg_str(args, "rule"),
                finding: arg_str(args, "finding"),
                scope,
                context,
                save: arg_bool(args, "save") == Some(true),
                output: arg_str(args, "output"),
                members: arg_str_list(args, "member"),
                no_cache: arg_bool(args, "no_cache").unwrap_or(false),
            })?
            .to_json()
        }
        "ohmyrust_prescribe" => {
            let diagnoses = arg_str(args, "diagnoses")
                .map(|p| crate::investigate::owned_path(&cwd, &p))
                .transpose()?;
            run_prescribe(&PrescriptionOptions {
                cwd,
                case: arg_str(args, "case"),
                diagnoses,
                severity: arg_str(args, "severity"),
                scope: arg_str(args, "scope"),
            })?
            .0
        }
        "ohmyrust_improve" => {
            let mut modes = Vec::new();
            if let Some(value) = args.get("mode") {
                modes.push(match value.as_str() {
                    Some("plan") => ImproveMode::Plan,
                    Some("apply") => ImproveMode::Apply,
                    Some("verify") => ImproveMode::Verify,
                    _ => return Err("mode must be plan, apply or verify".to_owned()),
                });
            }
            for (key, mode) in [
                ("apply", ImproveMode::Apply),
                ("verify", ImproveMode::Verify),
            ] {
                match args.get(key) {
                    Some(JsonValue::Bool(true)) => modes.push(mode),
                    None | Some(JsonValue::Bool(false)) => (),
                    Some(_) => return Err(format!("{key} must be a boolean")),
                }
            }
            if modes.len() > 1 {
                return Err("Choose only one improve mode".to_owned());
            }
            let mode = modes.first().copied().unwrap_or(ImproveMode::Plan);
            if mode == ImproveMode::Apply && arg_bool(args, "confirm") != Some(true) {
                return Err(
                    "improve apply requires explicit human approval: confirm: true".to_owned(),
                );
            }
            let case = arg_str(args, "case").ok_or_else(|| "Missing required 'case'".to_owned())?;
            run_improve(&ImproveOptions {
                cwd,
                case,
                mode,
                gate: arg_bool(args, "gate") == Some(true),
                diff: arg_bool(args, "diff") == Some(true),
                verify_compile: arg_bool(args, "verify_compile") == Some(true),
                reason: arg_str(args, "reason"),
            })?
            .0
        }
        "ohmyrust_waive" => {
            let rule = arg_str(args, "rule").ok_or_else(|| "Missing required 'rule'".to_owned())?;
            let reason =
                arg_str(args, "reason").ok_or_else(|| "Missing required 'reason'".to_owned())?;
            let file = arg_str(args, "file");
            let expires = arg_str(args, "expires");
            add_waiver_with_expires(&cwd, &rule, &reason, file.as_deref(), expires.as_deref())?
        }
        "ohmyrust_fix" => {
            let apply = if arg_bool(args, "apply").unwrap_or(false) {
                ApplyMode::Apply
            } else {
                ApplyMode::DryRun
            };
            let pin_git = if arg_bool(args, "pin_git").unwrap_or(false) {
                PinGitMode::Pin
            } else {
                PinGitMode::Skip
            };
            run_fix_with_options(&FixOptions {
                cwd,
                apply,
                resolve_wrapper: arg_str(args, "resolve_wrapper"),
                pin_git,
                fix_overflow_checks: OverflowChecksMode::Skip,
            })
            .to_json()
        }
        "ohmyrust_gate" => {
            let strict = if arg_bool(args, "strict").unwrap_or(false) {
                StrictMode::Strict
            } else {
                StrictMode::Normal
            };
            let receipt_path = if arg_bool(args, "receipt").unwrap_or(false) {
                Some(std::path::PathBuf::from(".ohmyrust/receipt.json"))
            } else {
                None
            };
            let cli_timeout = arg_f64(args, "timeout_secs")
                .filter(|secs| secs.is_finite() && *secs >= 1.0)
                .map(|secs| {
                    #[allow(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "timeout_secs is checked finite and >= 1.0"
                    )]
                    {
                        secs as u64
                    }
                });
            let min_coverage = match args.get("min_coverage") {
                Some(JsonValue::Number(n)) if n.is_finite() && (0.0..=100.0).contains(n) => {
                    Some(*n)
                }
                Some(JsonValue::Integer(i)) if (0..=100).contains(i) =>
                {
                    #[allow(
                        clippy::cast_precision_loss,
                        reason = "percentage integer is bounded to 0..=100 and exact in f64"
                    )]
                    Some(*i as f64)
                }
                Some(_) => {
                    return Err("min_coverage must be a number between 0 and 100".to_owned());
                }
                None => None,
            };
            run_gate(&GateOptions {
                cwd: cwd.clone(),
                strict,
                timeout_secs: effective_timeout_secs(cli_timeout, &load_gate_overrides(&cwd)),
                skip: arg_str_list(args, "skip"),
                fail_fast: arg_bool(args, "fail_fast").unwrap_or(false),
                verify_unsafe: arg_bool(args, "verify_unsafe").unwrap_or(false),
                receipt_path,
                coverage: arg_bool(args, "coverage").unwrap_or(false) || min_coverage.is_some(),
                min_coverage,
                members: arg_str_list(args, "member"),
                no_cache: arg_bool(args, "no_cache").unwrap_or(false),
            })
            .to_json()
        }
        "ohmyrust_deps" => analyze_deps_with_options(&DepsOptions {
            cwd: cwd_opt,
            fail_on_duplicates: arg_bool(args, "fail_on_duplicates").unwrap_or(false),
            fail_on_openssl: arg_bool(args, "fail_on_openssl").unwrap_or(false),
        })
        .to_json(),
        "ohmyrust_timings" => {
            let action = if arg_bool(args, "run").unwrap_or(false) {
                TimingsAction::RunBuild
            } else {
                TimingsAction::InspectOnly
            };
            let mut options = TimingsOptions::default();
            match args.get("top") {
                Some(JsonValue::Integer(v)) => {
                    options.top = usize::try_from(*v)
                        .map_err(|_| "top must be a positive integer".to_owned())?;
                }
                Some(_) => return Err("top must be a positive integer".to_owned()),
                None => {}
            }
            if args.contains_key("threshold_secs") {
                options.threshold_secs = arg_f64(args, "threshold_secs").ok_or_else(|| {
                    "threshold_secs must be a non-negative finite number".to_owned()
                })?;
            }
            options.validate().map_err(|err| {
                err.replace("--top", "top")
                    .replace("--threshold-secs", "threshold_secs")
            })?;
            analyze_timings_with_options(cwd_opt.as_deref(), action, &options).to_json()
        }
        "ohmyrust_port" => analyze_port(cwd_opt.as_deref()).to_json(),
        "ohmyrust_clean" => {
            let apply = if arg_bool(args, "apply").unwrap_or(false) {
                ApplyMode::Apply
            } else {
                ApplyMode::DryRun
            };
            let min_mb = arg_f64(args, "min_mb").unwrap_or(0.0).max(0.0);
            let older_than_days = match args.get("older_than_days") {
                Some(JsonValue::Integer(v)) => Some(
                    u64::try_from(*v)
                        .map_err(|_| "older_than_days must be a non-negative integer")?,
                ),
                Some(_) => return Err("older_than_days must be a non-negative integer".to_owned()),
                None => None,
            };
            run_clean_with_options(&CleanOptions {
                cwd: cwd_opt,
                apply,
                min_mb,
                older_than_days,
                doc: arg_bool(args, "doc").unwrap_or(false),
                release: arg_bool(args, "release").unwrap_or(false),
                all_targets: arg_bool(args, "all_targets").unwrap_or(false),
            })
            .to_json()
        }
        "ohmyrust_new" => {
            let kind = arg_str(args, "kind").unwrap_or_else(|| "cli".to_owned());
            let proj_name = arg_str(args, "name");
            let apply = if arg_bool(args, "dry_run").unwrap_or(false) {
                ApplyMode::DryRun
            } else {
                ApplyMode::Apply
            };
            scaffold_project(&ScaffoldOptions {
                kind,
                name: proj_name,
                dir: cwd,
                apply,
                member: arg_bool(args, "member").unwrap_or(false),
            })
            .to_json()
        }
        "ohmyrust_inspect" => {
            let base = arg_str(args, "base");
            let head = arg_str(args, "head");
            if base.is_some() || head.is_some() {
                let (Some(base), Some(head)) = (base, head) else {
                    return Err("Both 'base' and 'head' are required for diff mode".to_owned());
                };
                let base_path = crate::investigate::owned_path(&cwd, &base)?;
                let head_path = crate::investigate::owned_path(&cwd, &head)?;
                let base_raw = std::fs::read_to_string(&base_path)
                    .map_err(|e| format!("Failed to read {}: {e}", base_path.display()))?;
                let head_raw = std::fs::read_to_string(&head_path)
                    .map_err(|e| format!("Failed to read {}: {e}", head_path.display()))?;
                crate::receipt::diff_receipts_json(&base_raw, &head_raw)?
            } else {
                let rel =
                    arg_str(args, "receipt").unwrap_or_else(|| ".ohmyrust/receipt.json".to_owned());
                let path = crate::investigate::owned_path(&cwd, &rel)?;
                let raw = std::fs::read_to_string(&path)
                    .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
                let val = crate::json::parse_json(&raw)
                    .map_err(|e| format!("Invalid receipt JSON in {}: {e}", path.display()))?;
                let valid_schema = val
                    .as_object()
                    .is_some_and(|o| o.contains_key("tainted") && o.contains_key("assumptions"));
                if !valid_schema {
                    return Err(format!(
                        "Invalid receipt schema in {}: missing 'tainted' or 'assumptions'",
                        path.display()
                    ));
                }
                val
            }
        }
        other => return Err(format!("Unknown tool: {other}")),
    };

    let is_error = payload.as_object().is_some_and(|obj| {
        obj.get("status")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| s == "error" || s == "fail")
            || obj
                .get("exit_code")
                .and_then(|v| match v {
                    JsonValue::Integer(i) => Some(*i),
                    _ => None,
                })
                .is_some_and(|c| c != 0)
    });

    let mut pairs = vec![(
        "content",
        JsonValue::Array(vec![JsonValue::from_pairs(vec![
            ("type", JsonValue::String("text".to_owned())),
            ("text", JsonValue::String(payload.to_pretty_string())),
        ])]),
    )];
    if is_error {
        pairs.push(("isError", JsonValue::Bool(true)));
    }
    Ok(JsonValue::from_pairs(pairs))
}

fn resources_list() -> JsonValue {
    JsonValue::from_pairs(vec![(
        "resources",
        JsonValue::Array(vec![
            JsonValue::from_pairs(vec![
                (
                    "uri",
                    JsonValue::String("ohmyrust://project.json".to_owned()),
                ),
                (
                    "name",
                    JsonValue::String(".ohmyrust/project.json".to_owned()),
                ),
                (
                    "description",
                    JsonValue::String(
                        "Project waivers, rules, and metadata (.ohmyrust/project.json)".to_owned(),
                    ),
                ),
                ("mimeType", JsonValue::String("application/json".to_owned())),
            ]),
            JsonValue::from_pairs(vec![
                (
                    "uri",
                    JsonValue::String("ohmyrust://receipt.json".to_owned()),
                ),
                (
                    "name",
                    JsonValue::String(".ohmyrust/receipt.json".to_owned()),
                ),
                (
                    "description",
                    JsonValue::String(
                        "Latest verification gate receipt (.ohmyrust/receipt.json)".to_owned(),
                    ),
                ),
                ("mimeType", JsonValue::String("application/json".to_owned())),
            ]),
        ]),
    )])
}

pub(crate) fn read_resource(uri: &str, cwd: &Path) -> Result<JsonValue, String> {
    let path = match uri {
        "ohmyrust://project.json" => cwd.join(".ohmyrust/project.json"),
        "ohmyrust://receipt.json" => cwd.join(".ohmyrust/receipt.json"),
        _ => {
            if let Some(raw_id) = uri.strip_prefix("ohmyrust://cases/") {
                if !is_safe_case_id(raw_id) {
                    return Err(format!("Invalid case resource ID: '{raw_id}'"));
                }
                let cases_dir = cwd.join(".ohmyrust/cases");
                let with_ext = cases_dir.join(format!("{raw_id}.json"));
                if with_ext.is_file() {
                    with_ext
                } else {
                    cases_dir.join(raw_id)
                }
            } else {
                return Err(format!("Unknown resource URI: '{uri}'"));
            }
        }
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    Ok(JsonValue::from_pairs(vec![(
        "contents",
        JsonValue::Array(vec![JsonValue::from_pairs(vec![
            ("uri", JsonValue::String(uri.to_owned())),
            ("mimeType", JsonValue::String("application/json".to_owned())),
            ("text", JsonValue::String(text)),
        ])]),
    )]))
}

pub fn handle_mcp_request(line: &str) -> Option<String> {
    handle_mcp_request_messages(line).pop()
}

pub fn handle_mcp_request_messages(line: &str) -> Vec<String> {
    let Ok(val) = parse_json(line) else {
        return vec![json_rpc_error(JsonValue::Null, -32700, "Parse error").to_compact_string()];
    };
    let Some(obj) = val.as_object() else {
        return vec![
            json_rpc_error(JsonValue::Null, -32600, "Invalid Request").to_compact_string(),
        ];
    };

    let id = obj.get("id").cloned().unwrap_or(JsonValue::Null);
    let Some(method) = obj.get("method").and_then(JsonValue::as_str) else {
        return vec![
            json_rpc_error(id, -32600, "Invalid Request: missing 'method'").to_compact_string(),
        ];
    };

    // Notifications (no id) require no response.
    if method.starts_with("notifications/") || !obj.contains_key("id") {
        return Vec::new();
    }

    let mut messages = Vec::new();
    let response = match method {
        "initialize" => json_rpc_result(
            id,
            JsonValue::from_pairs(vec![
                (
                    "protocolVersion",
                    JsonValue::String("2024-11-05".to_owned()),
                ),
                (
                    "capabilities",
                    JsonValue::from_pairs(vec![
                        ("tools", JsonValue::object()),
                        ("resources", JsonValue::object()),
                        ("prompts", JsonValue::object()),
                    ]),
                ),
                (
                    "serverInfo",
                    JsonValue::from_pairs(vec![
                        ("name", JsonValue::String("ohmyrust".to_owned())),
                        ("version", JsonValue::String(VERSION.to_owned())),
                    ]),
                ),
            ]),
        ),
        "ping" => json_rpc_result(id, JsonValue::object()),
        "tools/list" => json_rpc_result(id, tools_list()),
        "resources/list" => json_rpc_result(id, resources_list()),
        "resources/templates/list" => json_rpc_result(id, resource_templates_list()),
        "prompts/list" => json_rpc_result(id, prompts_list()),
        "prompts/get" => {
            let params = obj.get("params").and_then(JsonValue::as_object);
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let empty = BTreeMap::new();
            let prompt_args = params
                .and_then(|p| p.get("arguments"))
                .and_then(JsonValue::as_object)
                .unwrap_or(&empty);
            match prompts_get(name, prompt_args) {
                Ok(res) => json_rpc_result(id, res),
                Err(msg) => json_rpc_error(id, -32602, &msg),
            }
        }
        "resources/read" => {
            let uri = obj
                .get("params")
                .and_then(JsonValue::as_object)
                .and_then(|p| p.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            match read_resource(uri, &resolve_cwd(None)) {
                Ok(res) => json_rpc_result(id, res),
                Err(msg) => json_rpc_error(id, -32602, &msg),
            }
        }
        "tools/call" => {
            let params = obj.get("params").and_then(JsonValue::as_object);
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let progress_token = params
                .and_then(|p| p.get("_meta"))
                .and_then(JsonValue::as_object)
                .and_then(|m| m.get("progressToken"))
                .filter(|v| matches!(v, JsonValue::String(_) | JsonValue::Integer(_)));
            if let Some(token) = progress_token
                && matches!(tool_name, "ohmyrust_gate" | "ohmyrust_improve")
            {
                messages.push(
                    progress_notification(token, 0, 1, &format!("Starting {tool_name}"))
                        .to_compact_string(),
                );
            }
            let empty = BTreeMap::new();
            let args_res = match params.and_then(|p| p.get("arguments")) {
                None | Some(JsonValue::Null) => Ok(&empty),
                Some(v) => v
                    .as_object()
                    .ok_or("Invalid arguments: expected JSON object"),
            };
            let tool_resp = match args_res {
                Ok(args) => match execute_tool(tool_name, args) {
                    Ok(res) => json_rpc_result(id, res),
                    Err(msg) => json_rpc_error(id, -32602, &msg),
                },
                Err(msg) => json_rpc_error(id, -32602, msg),
            };
            if let Some(token) = progress_token
                && matches!(tool_name, "ohmyrust_gate" | "ohmyrust_improve")
            {
                messages.push(
                    progress_notification(token, 1, 1, &format!("Completed {tool_name}"))
                        .to_compact_string(),
                );
            }
            tool_resp
        }
        other => json_rpc_error(id, -32601, &format!("Method not found: {other}")),
    };

    messages.push(response.to_compact_string());
    messages
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.first().map(String::as_str) == Some("install") {
        let mut apply = ApplyMode::Apply;
        let mut action = McpInstallAction::Install;
        let mut scope = McpInstallScope::Detected;
        let mut project_dir: Option<Option<PathBuf>> = None;
        let mut target_name: Option<String> = None;

        let mut idx = 1;
        while idx < args.len() {
            let arg = &args[idx];
            if arg == "--help" || arg == "-h" {
                println!(
                    "Usage: ohmyrust mcp install [--project [dir]] [--target <name>] [--all] [--dry-run] [--uninstall]\n\n\
                     Global targets:  claude, codex, gemini, antigravity, cursor, opencode\n\
                     Project targets: claude, codex, cursor, opencode, copilot"
                );
                return 0;
            } else if arg == "--dry-run" {
                apply = ApplyMode::DryRun;
            } else if arg == "--uninstall" {
                action = McpInstallAction::Uninstall;
            } else if arg == "--all" {
                scope = McpInstallScope::All;
            } else if arg == "--project" {
                if idx + 1 < args.len() && !args[idx + 1].starts_with('-') {
                    project_dir = Some(Some(PathBuf::from(&args[idx + 1])));
                    idx += 1;
                } else {
                    project_dir = Some(None);
                }
            } else if let Some(val) = arg.strip_prefix("--project=") {
                project_dir = Some(Some(PathBuf::from(val)));
            } else if arg == "--target" {
                if idx + 1 < args.len() && !args[idx + 1].starts_with('-') {
                    target_name = Some(args[idx + 1].clone());
                    idx += 1;
                } else {
                    eprintln!("Error: --target requires a value");
                    return 2;
                }
            } else if let Some(val) = arg.strip_prefix("--target=") {
                if val.is_empty() {
                    eprintln!("Error: --target requires a value");
                    return 2;
                }
                target_name = Some(val.to_owned());
            } else {
                eprintln!("Error: unknown flag '{arg}'");
                return 2;
            }
            idx += 1;
        }

        return run_mcp_install(project_dir, target_name.as_deref(), scope, action, apply);
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        for reply in handle_mcp_request_messages(trimmed) {
            if writeln!(stdout, "{reply}").is_err() {
                return 1;
            }
            if stdout.flush().is_err() {
                return 1;
            }
        }
    }
    0
}

#[cfg(test)]
mod resource_tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{handle_mcp_request, handle_mcp_request_messages, read_resource};
    use crate::json::parse_json;

    #[test]
    fn mcp_initialize_and_resources_list_advertise_project_and_receipt() {
        let init_raw =
            handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
                .expect("initialize returns response");
        let init = parse_json(&init_raw).expect("valid JSON");
        assert!(
            init.as_object()
                .and_then(|o| o.get("result"))
                .and_then(crate::json::JsonValue::as_object)
                .and_then(|r| r.get("capabilities"))
                .and_then(crate::json::JsonValue::as_object)
                .is_some_and(|c| c.contains_key("resources") && c.contains_key("prompts"))
        );

        let list_raw = handle_mcp_request(r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#)
            .expect("resources/list returns response");
        assert!(list_raw.contains("ohmyrust://project.json"));
        assert!(list_raw.contains("ohmyrust://receipt.json"));

        let tmpl_raw =
            handle_mcp_request(r#"{"jsonrpc":"2.0","id":3,"method":"resources/templates/list"}"#)
                .expect("resources/templates/list");
        assert!(tmpl_raw.contains("ohmyrust://cases/{id}"));

        let prompts_raw = handle_mcp_request(r#"{"jsonrpc":"2.0","id":4,"method":"prompts/list"}"#)
            .expect("prompts/list");
        assert!(prompts_raw.contains("rust-pre-commit-gate"));
        assert!(prompts_raw.contains("rust-audit-triage"));
        assert!(prompts_raw.contains("rust-port-assessment"));

        let get_raw = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"rust-audit-triage","arguments":{"cwd":"/tmp/demo"}}}"#,
        )
        .expect("prompts/get");
        assert!(get_raw.contains("ohmyrust_investigate"));
        assert!(get_raw.contains("/tmp/demo"));

        // Progress notifications emitted only when _meta.progressToken is supplied.
        let with_prog = handle_mcp_request_messages(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ohmyrust_gate","arguments":{"cwd":"/nonexistent-dir-ohmyrust-test"},"_meta":{"progressToken":"tok-1"}}}"#,
        );
        assert_eq!(with_prog.len(), 3);
        assert!(with_prog[0].contains("notifications/progress"));
        assert!(with_prog[0].contains("tok-1"));
        assert!(with_prog[1].contains("notifications/progress"));

        let without_prog = handle_mcp_request_messages(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ohmyrust_gate","arguments":{"cwd":"/nonexistent-dir-ohmyrust-test"}}}"#,
        );
        assert_eq!(without_prog.len(), 1);
    }

    #[test]
    fn mcp_read_resource_reads_project_and_receipt_files() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ohmyrust-mcp-res-{nanos}"));
        let meta_dir = dir.join(".ohmyrust");
        fs::create_dir_all(&meta_dir).expect("create .ohmyrust dir");
        fs::write(meta_dir.join("project.json"), r#"{"waivers":[]}"#).expect("write project.json");
        fs::write(meta_dir.join("receipt.json"), r#"{"tainted":false}"#)
            .expect("write receipt.json");

        let proj = read_resource("ohmyrust://project.json", &dir).expect("read project resource");
        assert!(proj.to_compact_string().contains("waivers"));
        let rcpt = read_resource("ohmyrust://receipt.json", &dir).expect("read receipt resource");
        assert!(rcpt.to_compact_string().contains("tainted"));
        let cases_dir = meta_dir.join("cases");
        fs::create_dir_all(&cases_dir).expect("create cases dir");
        fs::write(cases_dir.join("case-1.json"), r#"{"id":"case-1"}"#).expect("write case");
        let case_res = read_resource("ohmyrust://cases/case-1", &dir).expect("read case resource");
        assert!(case_res.to_compact_string().contains("case-1"));
        assert!(read_resource("ohmyrust://cases/../project.json", &dir).is_err());
        assert!(read_resource("ohmyrust://unknown.json", &dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
