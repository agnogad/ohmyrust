use std::collections::BTreeMap;

use crate::json::JsonValue;

fn optional_prompt_arg(name: &str, description: &str) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("name", JsonValue::String(name.to_owned())),
        ("description", JsonValue::String(description.to_owned())),
        ("required", JsonValue::Bool(false)),
    ])
}

pub(crate) fn prompts_list() -> JsonValue {
    JsonValue::from_pairs(vec![(
        "prompts",
        JsonValue::Array(vec![
            JsonValue::from_pairs(vec![
                ("name", JsonValue::String("rust-pre-commit-gate".to_owned())),
                (
                    "description",
                    JsonValue::String(
                        "Run doctor -> audit --strict -> gate --receipt before committing."
                            .to_owned(),
                    ),
                ),
                (
                    "arguments",
                    JsonValue::Array(vec![optional_prompt_arg(
                        "cwd",
                        "Target Rust project directory",
                    )]),
                ),
            ]),
            JsonValue::from_pairs(vec![
                ("name", JsonValue::String("rust-audit-triage".to_owned())),
                (
                    "description",
                    JsonValue::String(
                        "Triage static audit findings: audit -> investigate -> prescribe -> improve."
                            .to_owned(),
                    ),
                ),
                (
                    "arguments",
                    JsonValue::Array(vec![
                        optional_prompt_arg("cwd", "Target Rust project directory"),
                        optional_prompt_arg("rule", "Optional specific rule ID to focus on"),
                    ]),
                ),
            ]),
            JsonValue::from_pairs(vec![
                (
                    "name",
                    JsonValue::String("rust-port-assessment".to_owned()),
                ),
                (
                    "description",
                    JsonValue::String(
                        "Assess a non-Rust repository for porting: port -> scaffold -> init."
                            .to_owned(),
                    ),
                ),
                (
                    "arguments",
                    JsonValue::Array(vec![optional_prompt_arg(
                        "cwd",
                        "Target repository directory",
                    )]),
                ),
            ]),
        ]),
    )])
}

pub(crate) fn prompts_get(
    name: &str,
    args: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue, String> {
    let cwd = args.get("cwd").and_then(JsonValue::as_str).unwrap_or(".");
    let (description, text) = match name {
        "rust-pre-commit-gate" => (
            "Run doctor -> audit --strict -> gate --receipt before committing.",
            format!(
                "Run the pre-commit verification workflow for the Rust project at `{cwd}`:\n\
                 1. Call `ohmyrust_doctor` with `cwd: \"{cwd}\"` to verify toolchain and wrapper health.\n\
                 2. Call `ohmyrust_audit` with `cwd: \"{cwd}\"` and `strict: true` to catch static issues.\n\
                 3. Call `ohmyrust_gate` with `cwd: \"{cwd}\"`, `strict: true`, and `receipt: true` to run fmt, clippy, tests, and write `.ohmyrust/receipt.json`."
            ),
        ),
        "rust-audit-triage" => {
            let rule_hint = args
                .get("rule")
                .and_then(JsonValue::as_str)
                .map(|r| format!(" focusing on rule `{r}`"))
                .unwrap_or_default();
            (
                "Triage static audit findings: audit -> investigate -> prescribe -> improve.",
                format!(
                    "Triage static audit findings in `{cwd}`{rule_hint}:\n\
                     1. Call `ohmyrust_audit` with `cwd: \"{cwd}\"` and `summary: true`.\n\
                     2. Call `ohmyrust_investigate` with `cwd: \"{cwd}\"` and `save: true` to capture case evidence.\n\
                     3. Call `ohmyrust_prescribe` with `cwd: \"{cwd}\"` to rank actionable fixes.\n\
                     4. Call `ohmyrust_improve` with `plan: true` (and `apply: true, verify: true` after review)."
                ),
            )
        }
        "rust-port-assessment" => (
            "Assess a non-Rust repository for porting: port -> scaffold -> init.",
            format!(
                "Assess `{cwd}` for porting to Rust:\n\
                 1. Call `ohmyrust_port` with `cwd: \"{cwd}\"` to inspect languages, FFI bridges, and porting strategy.\n\
                 2. Call `ohmyrust_new` (with `dry_run: true` first) to scaffold the target Rust crate or workspace.\n\
                 3. Call `ohmyrust_init` to configure lints, CI, and pre-commit hooks."
            ),
        ),
        other => return Err(format!("Unknown prompt: '{other}'")),
    };

    Ok(JsonValue::from_pairs(vec![
        ("description", JsonValue::String(description.to_owned())),
        (
            "messages",
            JsonValue::Array(vec![JsonValue::from_pairs(vec![
                ("role", JsonValue::String("user".to_owned())),
                (
                    "content",
                    JsonValue::from_pairs(vec![
                        ("type", JsonValue::String("text".to_owned())),
                        ("text", JsonValue::String(text)),
                    ]),
                ),
            ])]),
        ),
    ]))
}

pub(crate) fn resource_templates_list() -> JsonValue {
    JsonValue::from_pairs(vec![(
        "resourceTemplates",
        JsonValue::Array(vec![JsonValue::from_pairs(vec![
            (
                "uriTemplate",
                JsonValue::String("ohmyrust://cases/{id}".to_owned()),
            ),
            ("name", JsonValue::String("Audit Case Evidence".to_owned())),
            (
                "description",
                JsonValue::String(
                    "Saved audit case evidence JSON from .ohmyrust/cases/{id}.json".to_owned(),
                ),
            ),
            ("mimeType", JsonValue::String("application/json".to_owned())),
        ])]),
    )])
}

pub(crate) fn progress_notification(
    token: &JsonValue,
    progress: i64,
    total: i64,
    message: &str,
) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("jsonrpc", JsonValue::String("2.0".to_owned())),
        (
            "method",
            JsonValue::String("notifications/progress".to_owned()),
        ),
        (
            "params",
            JsonValue::from_pairs(vec![
                ("progressToken", token.clone()),
                ("progress", JsonValue::Integer(progress)),
                ("total", JsonValue::Integer(total)),
                ("message", JsonValue::String(message.to_owned())),
            ]),
        ),
    ])
}

pub(crate) fn is_safe_case_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
