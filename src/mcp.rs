use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use crate::VERSION;
use crate::audit::{AuditOptions, run_audit};
use crate::clean::run_clean;
use crate::cli::{ApplyMode, OverwriteMode, StrictMode};
use crate::deps::analyze_deps;
use crate::doctor::run_doctor;
use crate::fix::{FixOptions, PinGitMode, run_fix_with_options};
use crate::gate::{GateOptions, run_gate};
use crate::improve::{ImproveMode, ImproveOptions, run_improve};
use crate::init::{HooksMode, InitOptions, plan_init};
use crate::investigate::{DEFAULT_CONTEXT, InvestigationOptions, ScopeFilter, run_investigate};
use crate::json::{JsonValue, parse_json};
use crate::mcp_install::{McpInstallAction, McpInstallScope, run_mcp_install};
use crate::port::analyze_port;
use crate::prescribe::{PrescriptionOptions, run_prescribe};
use crate::scaffold::{ScaffoldOptions, scaffold_project};
use crate::timings::{TimingsAction, analyze_timings};
use crate::waive::add_waiver;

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

fn schema_cwd() -> JsonValue {
    JsonValue::from_pairs(vec![
        ("type", JsonValue::String("object".to_owned())),
        (
            "properties",
            JsonValue::from_pairs(vec![(
                "cwd",
                JsonValue::from_pairs(vec![
                    ("type", JsonValue::String("string".to_owned())),
                    (
                        "description",
                        JsonValue::String("Target project directory".to_owned()),
                    ),
                ]),
            )]),
        ),
    ])
}

fn tool_def(name: &str, description: &str, input_schema: JsonValue) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("name", JsonValue::String(name.to_owned())),
        ("description", JsonValue::String(description.to_owned())),
        ("inputSchema", input_schema),
    ])
}

fn prop_str(desc: &str) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("type", JsonValue::String("string".to_owned())),
        ("description", JsonValue::String(desc.to_owned())),
    ])
}

fn prop_bool(desc: &str) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("type", JsonValue::String("boolean".to_owned())),
        ("description", JsonValue::String(desc.to_owned())),
    ])
}

fn prop_num(desc: &str) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("type", JsonValue::String("number".to_owned())),
        ("description", JsonValue::String(desc.to_owned())),
    ])
}

fn prop_str_array(desc: &str) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("type", JsonValue::String("array".to_owned())),
        (
            "items",
            JsonValue::from_pairs(vec![("type", JsonValue::String("string".to_owned()))]),
        ),
        ("description", JsonValue::String(desc.to_owned())),
    ])
}

fn schema_props(props: Vec<(&str, JsonValue)>, required: Vec<&str>) -> JsonValue {
    let mut pairs = vec![
        ("type", JsonValue::String("object".to_owned())),
        ("properties", JsonValue::from_pairs(props)),
    ];
    if !required.is_empty() {
        pairs.push((
            "required",
            JsonValue::Array(
                required
                    .into_iter()
                    .map(|r| JsonValue::String(r.to_owned()))
                    .collect(),
            ),
        ));
    }
    JsonValue::from_pairs(pairs)
}

fn tools_list() -> JsonValue {
    let tools = vec![
        tool_def(
            "ohmyrust_doctor",
            "Audit Rust toolchain, RUSTC_WRAPPER conflicts, edition, and project config.",
            schema_cwd(),
        ),
        tool_def(
            "ohmyrust_init",
            "Scaffold clippy.toml, [lints], deny.toml, justfile, CI, and git pre-commit hook.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("apply", prop_bool("Write files (default false = dry-run)")),
                    ("linker", prop_str("Optional fast linker: mold or lld")),
                    ("ci", prop_str("Optional CI template: github")),
                    ("hooks", prop_bool("Install git pre-commit hook")),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_audit",
            "Run 24-rule zero-compile static analysis on a Rust project.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("strict", prop_bool("Fail on warnings as well as errors")),
                    ("changed", prop_bool("Scan only git-changed files")),
                    (
                        "exclude",
                        prop_str_array("Relative paths/prefixes to exclude"),
                    ),
                    ("rule", prop_str_array("Filter to specific rule IDs")),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_investigate",
            "Collect case evidence for audit findings. Read-only unless save is requested.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("rule", prop_str("Filter by audit rule ID")),
                    ("finding", prop_str("Filter by stable case ID")),
                    ("scope", prop_str("production (default) or all")),
                    (
                        "context",
                        prop_num("Surrounding source lines (integer 0–50, default 2)"),
                    ),
                    (
                        "save",
                        prop_bool("Write the selected snapshot to .ohmyrust/cases.json"),
                    ),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_prescribe",
            "Rank deterministic case prescriptions with optional advisory diagnoses.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("case", prop_str("Filter by case ID")),
                    (
                        "diagnoses",
                        prop_str("Path to the diagnosis JSON file (relative to cwd)"),
                    ),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_improve",
            "Plan, apply a single allowlisted fix, or verify an approved patch. Apply requires explicit confirm: true.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    (
                        "case",
                        prop_str("Stable case ID; apply/verify require a saved snapshot"),
                    ),
                    ("mode", prop_str("plan (default), apply, or verify")),
                    (
                        "apply",
                        prop_bool("Apply instead of planning (alternative to mode)"),
                    ),
                    (
                        "verify",
                        prop_bool("Verify instead of planning (alternative to mode)"),
                    ),
                    ("confirm", prop_bool("Explicit human approval for apply")),
                    (
                        "gate",
                        prop_bool("Run built-in gate checks after apply or verify"),
                    ),
                ],
                vec!["case"],
            ),
        ),
        tool_def(
            "ohmyrust_waive",
            "Record a justified rule waiver in .ohmyrust/project.json.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("rule", prop_str("Rule ID to waive (e.g. CLONE_DENSITY)")),
                    ("reason", prop_str("Justification for the waiver")),
                    ("file", prop_str("Optional relative file path")),
                ],
                vec!["rule", "reason"],
            ),
        ),
        tool_def(
            "ohmyrust_fix",
            "Apply BeautifulRust configs, rustfmt, clippy --fix, wrapper resolution, and git dep pinning.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("apply", prop_bool("Apply fixes (default false = dry-run)")),
                    (
                        "resolve_wrapper",
                        prop_str("Keep single RUSTC_WRAPPER (kache, sccache, cargo-steward)"),
                    ),
                    (
                        "pin_git",
                        prop_bool("Pin unpinned git dependencies to current HEAD"),
                    ),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_gate",
            "Run verification gate (audit, fmt, clippy, test, deny, machete).",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("strict", prop_bool("Fail on warnings or degraded tools")),
                    (
                        "skip",
                        prop_str_array("Gate steps to skip (e.g. deny, machete)"),
                    ),
                    ("fail_fast", prop_bool("Stop on first failing gate step")),
                    (
                        "verify_unsafe",
                        prop_bool("Run anneal/kani/careful/miri when unsafe code is present"),
                    ),
                    (
                        "receipt",
                        prop_bool("Write verification receipt to .ohmyrust/receipt.json"),
                    ),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_deps",
            "Inspect Cargo.lock for duplicate crate versions.",
            schema_cwd(),
        ),
        tool_def(
            "ohmyrust_timings",
            "Analyze cargo build --timings slowest compiled crates.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("run", prop_bool("Run cargo build --timings first")),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_port",
            "Analyze non-Rust repo and recommend fast-anything vs rust-anything porting strategy.",
            schema_cwd(),
        ),
        tool_def(
            "ohmyrust_clean",
            "Measure ./target size and compact stale artifacts.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    (
                        "apply",
                        prop_bool("Compact stale artifacts (default false = dry-run)"),
                    ),
                    (
                        "min_mb",
                        prop_num("Minimum ./target size in MB before compacting"),
                    ),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_new",
            "Scaffold a lint-clean Rust project (cli, lib, service, workspace, rune-gui, gpui, iced, egui).",
            schema_props(
                vec![
                    (
                        "kind",
                        prop_str(
                            "Template kind: cli, lib, service, workspace, rune-gui, gpui, iced, egui",
                        ),
                    ),
                    ("name", prop_str("Project name")),
                    ("cwd", prop_str("Parent directory")),
                ],
                vec!["kind", "name"],
            ),
        ),
        tool_def(
            "ohmyrust_inspect",
            "Inspect or diff .ohmyrust/receipt.json verification receipts.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    (
                        "receipt",
                        prop_str("Path to receipt JSON (default .ohmyrust/receipt.json)"),
                    ),
                    ("base", prop_str("Base receipt path for diff mode")),
                    ("head", prop_str("Head receipt path for diff mode")),
                ],
                Vec::new(),
            ),
        ),
    ];

    JsonValue::from_pairs(vec![("tools", JsonValue::Array(tools))])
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
            })
            .to_json()
        }
        "ohmyrust_audit" => {
            let strict = if arg_bool(args, "strict").unwrap_or(false) {
                StrictMode::Strict
            } else {
                StrictMode::Normal
            };
            run_audit(&AuditOptions {
                cwd,
                strict,
                exclude: arg_str_list(args, "exclude"),
                rules_filter: arg_str_list(args, "rule"),
                changed_only: arg_bool(args, "changed").unwrap_or(false),
            })
            .to_json()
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
                output: None,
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
            })?
            .0
        }
        "ohmyrust_waive" => {
            let rule = arg_str(args, "rule").ok_or_else(|| "Missing required 'rule'".to_owned())?;
            let reason =
                arg_str(args, "reason").ok_or_else(|| "Missing required 'reason'".to_owned())?;
            let file = arg_str(args, "file");
            add_waiver(&cwd, &rule, &reason, file.as_deref())?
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
            run_gate(&GateOptions {
                cwd,
                strict,
                timeout_secs: 120,
                skip: arg_str_list(args, "skip"),
                fail_fast: arg_bool(args, "fail_fast").unwrap_or(false),
                verify_unsafe: arg_bool(args, "verify_unsafe").unwrap_or(false),
                receipt_path,
            })
            .to_json()
        }
        "ohmyrust_deps" => analyze_deps(cwd_opt.as_deref()).to_json(),
        "ohmyrust_timings" => {
            let action = if arg_bool(args, "run").unwrap_or(false) {
                TimingsAction::RunBuild
            } else {
                TimingsAction::InspectOnly
            };
            analyze_timings(cwd_opt.as_deref(), action).to_json()
        }
        "ohmyrust_port" => analyze_port(cwd_opt.as_deref()).to_json(),
        "ohmyrust_clean" => {
            let apply = if arg_bool(args, "apply").unwrap_or(false) {
                ApplyMode::Apply
            } else {
                ApplyMode::DryRun
            };
            let min_mb = arg_f64(args, "min_mb").unwrap_or(0.0).max(0.0);
            run_clean(cwd_opt.as_deref(), apply, min_mb).to_json()
        }
        "ohmyrust_new" => {
            let kind = arg_str(args, "kind").unwrap_or_else(|| "cli".to_owned());
            let proj_name = arg_str(args, "name");
            scaffold_project(&ScaffoldOptions {
                kind,
                name: proj_name,
                dir: cwd,
                apply: ApplyMode::Apply,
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

pub fn handle_mcp_request(line: &str) -> Option<String> {
    let Ok(val) = parse_json(line) else {
        return Some(json_rpc_error(JsonValue::Null, -32700, "Parse error").to_compact_string());
    };
    let Some(obj) = val.as_object() else {
        return Some(
            json_rpc_error(JsonValue::Null, -32600, "Invalid Request").to_compact_string(),
        );
    };

    let id = obj.get("id").cloned().unwrap_or(JsonValue::Null);
    let Some(method) = obj.get("method").and_then(JsonValue::as_str) else {
        return Some(
            json_rpc_error(id, -32600, "Invalid Request: missing 'method'").to_compact_string(),
        );
    };

    // Notifications (no id) require no response.
    if method.starts_with("notifications/") || !obj.contains_key("id") {
        return None;
    }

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
                    JsonValue::from_pairs(vec![("tools", JsonValue::object())]),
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
        "tools/call" => {
            let params = obj.get("params").and_then(JsonValue::as_object);
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let empty = BTreeMap::new();
            let args_res = match params.and_then(|p| p.get("arguments")) {
                None | Some(JsonValue::Null) => Ok(&empty),
                Some(v) => v
                    .as_object()
                    .ok_or("Invalid arguments: expected JSON object"),
            };
            match args_res {
                Ok(args) => match execute_tool(tool_name, args) {
                    Ok(res) => json_rpc_result(id, res),
                    Err(msg) => json_rpc_error(id, -32602, &msg),
                },
                Err(msg) => json_rpc_error(id, -32602, msg),
            }
        }
        other => json_rpc_error(id, -32601, &format!("Method not found: {other}")),
    };

    Some(response.to_compact_string())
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
        if let Some(reply) = handle_mcp_request(trimmed) {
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
