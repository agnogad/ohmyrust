use crate::json::JsonValue;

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

pub(crate) fn tools_list() -> JsonValue {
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
            "Run 25-rule zero-compile static analysis on a Rust project.",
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
                    (
                        "member",
                        prop_str_array("Filter to workspace member names or relative directories"),
                    ),
                    ("no_cache", prop_bool("Bypass .ohmyrust/audit-cache.json")),
                    (
                        "min_normalized_score",
                        prop_num("Fail with exit code 2 if normalized_score is below 0-100"),
                    ),
                    (
                        "summary",
                        prop_bool("Include per-rule finding summary counts in JSON output"),
                    ),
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
                    (
                        "output",
                        prop_str("Optional workspace-relative output path when save is true"),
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
                    ("severity", prop_str("Filter by severity: error or warn")),
                    (
                        "scope",
                        prop_str(
                            "Filter by scope: production, test, bench, example or build-script",
                        ),
                    ),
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
                    (
                        "expires",
                        prop_str("Optional expiry deadline as YYYY-MM-DD"),
                    ),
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
                        "timeout_secs",
                        prop_num(
                            "Timeout per gate step in seconds (default 120, or the project's gate_timeout_secs)",
                        ),
                    ),
                    (
                        "verify_unsafe",
                        prop_bool("Run anneal/kani/careful/miri when unsafe code is present"),
                    ),
                    (
                        "receipt",
                        prop_bool("Write verification receipt to .ohmyrust/receipt.json"),
                    ),
                    (
                        "coverage",
                        prop_bool("Run cargo llvm-cov --json --summary-only coverage step"),
                    ),
                    (
                        "min_coverage",
                        prop_num("Minimum line coverage percentage (0-100) required to pass"),
                    ),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_deps",
            "Inspect Cargo.lock for duplicate crate versions and openssl-sys.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    (
                        "fail_on_duplicates",
                        prop_bool("Exit 2 if duplicate crate versions are found"),
                    ),
                    (
                        "fail_on_openssl",
                        prop_bool("Exit 2 if openssl-sys or native-tls is present"),
                    ),
                ],
                Vec::new(),
            ),
        ),
        tool_def(
            "ohmyrust_timings",
            "Analyze cargo build --timings slowest compiled crates.",
            schema_props(
                vec![
                    ("cwd", prop_str("Target project directory")),
                    ("run", prop_bool("Run cargo build --timings first")),
                    (
                        "top",
                        prop_num(
                            "Maximum number of slowest crates to return (positive integer, default 15)",
                        ),
                    ),
                    (
                        "threshold_secs",
                        prop_num(
                            "Only return crates taking at least this many seconds (non-negative)",
                        ),
                    ),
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
                    (
                        "older_than_days",
                        prop_num("Only prune target directories older than N days"),
                    ),
                    ("doc", prop_bool("Also prune target/doc")),
                    ("release", prop_bool("Also prune target/release")),
                    (
                        "all_targets",
                        prop_bool("Prune doc, release, and target-triple directories"),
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
                    (
                        "member",
                        prop_bool("Register the new crate in the ancestor [workspace].members"),
                    ),
                    (
                        "dry_run",
                        prop_bool("Preview files and workspace edits without writing"),
                    ),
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
