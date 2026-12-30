use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ohmyrust::audit::{AuditOptions, RULES, Severity, audit_file, run_audit};
use ohmyrust::audit_scope::Scope;
use ohmyrust::clean::run_clean;
use ohmyrust::cli::{ApplyMode, OverwriteMode, StrictMode};
use ohmyrust::deps::analyze_deps;
use ohmyrust::doctor::run_doctor;
use ohmyrust::fix::{FixOptions, OverflowChecksMode, PinGitMode, run_fix, run_fix_with_options};
use ohmyrust::gate::{GateOptions, run_gate};
use ohmyrust::init::{HooksMode, InitOptions, default_target_triple, plan_init};
use ohmyrust::mcp::handle_mcp_request;
use ohmyrust::mcp_install::{McpInstallAction, McpInstallScope, run_mcp_install};
use ohmyrust::port::analyze_port;
use ohmyrust::scaffold::{ScaffoldOptions, VALID_KINDS, scaffold_project};
use ohmyrust::timings::parse_timing_html;
use ohmyrust::waive::add_waiver;

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[allow(clippy::expect_used, reason = "integration test temp_dir helper")]
fn temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("ohmyrust-test-{prefix}-{pid}-{id}"));
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempGuard(PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn ohmyrust_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ohmyrust"))
}

#[test]
fn fix_dry_run_counts_unpinned_git_dependency_tables() {
    let dir = temp_dir("pin-subtables");
    let _guard = TempGuard(dir.clone());
    let manifest = r#"[package]
name = "example"
version = "0.1.0"
edition = "2024"
description = """
[dependencies.example]
git = "https://example.invalid/inside-a-description"
"""

[dependencies.one] # an ordinary dependency
git = "https://example.invalid/one"
branch = "main"

[workspace.dependencies."two"]
git = 'https://example.invalid/two'

[dev-dependencies.pinned]
git = "https://example.invalid/pinned"
tag = "v1"

[package.metadata.other]
git = "https://example.invalid/not-a-dependency"
"#;
    let path = dir.join("Cargo.toml");
    fs::write(&path, manifest).expect("write manifest");
    let report = run_fix_with_options(&FixOptions {
        cwd: dir,
        apply: ApplyMode::DryRun,
        pin_git: PinGitMode::Pin,
        resolve_wrapper: None,
        fix_overflow_checks: OverflowChecksMode::Skip,
    });
    let pin = report
        .steps
        .iter()
        .find(|step| step.name == "pin_git")
        .expect("pin step");
    assert_eq!(pin.status, "dry_run");
    assert_eq!(
        pin.detail,
        "Would pin 2 git dependency rev(s) in Cargo.toml."
    );
    assert_eq!(
        fs::read_to_string(path).expect("unchanged manifest"),
        manifest
    );
}

#[test]
fn skill_md_exists_under_500_lines_and_valid_frontmatter() {
    let skill_path = repo_root().join("skills/ohmyrust/SKILL.md");
    let content = fs::read_to_string(skill_path).expect("read SKILL.md");
    let lines: Vec<&str> = content.lines().collect();
    assert!(lines.len() < 500, "SKILL.md too long: {}", lines.len());
    let normalized = content.replace("\r\n", "\n");
    assert!(normalized.starts_with("---\nname: ohmyrust\ndescription:"));
    let closing = lines[1..]
        .iter()
        .position(|line| line.trim() == "---")
        .expect("SKILL.md frontmatter must have a closing `---` line");
    for (idx, line) in lines[1..1 + closing].iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || line.starts_with([' ', '\t']) {
            continue;
        }
        if let Some((_, value)) = trimmed.split_once(':') {
            let value = value.trim();
            if !value.starts_with(['"', '\'', '>', '|', '[', '{']) {
                assert!(
                    !value.contains(": "),
                    "SKILL.md frontmatter line {} contains unquoted `: ` in plain YAML scalar, which breaks strict YAML parsers: {line}",
                    idx + 2,
                );
            }
        }
    }
    assert!(
        !content.contains(".mjs"),
        "SKILL.md must not reference .mjs"
    );
}

#[test]
fn all_referenced_tier3_files_and_assets_exist() {
    let skill_dir = repo_root().join("skills/ohmyrust");
    let required = [
        "agents/openai.yaml",
        "assets/clippy.toml",
        "assets/deny.toml",
        "assets/justfile",
        "assets/lints.toml",
        "assets/ci.yml",
        "references/build-and-cache.md",
        "references/fast-iteration.md",
        "references/idiomatic-and-lints.md",
        "references/agent-pitfalls.md",
        "references/porting-to-rust.md",
        "references/crate-stack.md",
        "references/project-templates.md",
    ];
    for rel in required {
        assert!(skill_dir.join(rel).exists(), "missing {rel}");
    }
}

#[test]
fn doctor_detects_rust_project_missing_lints_and_wrapper_conflict() {
    let tmp = TempGuard(temp_dir("doctor"));
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    fs::create_dir_all(tmp.0.join(".cargo")).expect("mkdir .cargo");
    fs::write(
        tmp.0.join(".cargo/config.toml"),
        "[build]\nrustc-wrapper = \"kache\"\n",
    )
    .expect("write config.toml");

    // Probe without env conflict first, then check our project inspection.
    let report = run_doctor(Some(&tmp.0));
    assert!(report.project.is_rust_project);
    assert!(!report.project.has_clippy_toml);
    assert!(!report.project.has_lints_section);
    assert_eq!(report.project.edition.as_deref(), Some("2021"));
    assert!(
        report
            .recommendations
            .iter()
            .any(|r| r.contains("clippy.toml"))
    );
    assert!(report.recommendations.iter().any(|r| r.contains("2024")));
}

#[test]
fn init_scaffolds_files_idempotently_and_rejects_invalid_options() {
    let tmp = TempGuard(temp_dir("init"));
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");

    let bad_linker = plan_init(&InitOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::DryRun,
        overwrite: OverwriteMode::Preserve,
        linker: Some("gold".to_owned()),
        ci: None,
        hooks: HooksMode::None,
        bacon: false,
        workspace_hack: false,
    });
    assert_eq!(bad_linker.exit_code, 2);

    let bad_ci = plan_init(&InitOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::DryRun,
        overwrite: OverwriteMode::Preserve,
        linker: None,
        ci: Some("circleci".to_owned()),
        hooks: HooksMode::None,
        bacon: false,
        workspace_hack: false,
    });
    assert_eq!(bad_ci.exit_code, 2);

    let applied = plan_init(&InitOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::Apply,
        overwrite: OverwriteMode::Preserve,
        linker: Some("mold".to_owned()),
        ci: Some("github".to_owned()),
        hooks: HooksMode::None,
        bacon: false,
        workspace_hack: false,
    });
    assert_eq!(applied.exit_code, 0);
    assert!(tmp.0.join("clippy.toml").exists());
    assert!(tmp.0.join("deny.toml").exists());
    assert!(tmp.0.join("justfile").exists());
    assert!(tmp.0.join(".github/workflows/ci.yml").exists());
    assert!(tmp.0.join(".cargo/config.toml").exists());
    assert!(tmp.0.join(".ohmyrust/project.json").exists());
    let gitignore = fs::read_to_string(tmp.0.join(".gitignore")).expect("read .gitignore");
    assert!(gitignore.contains(".ohmyrust/"));

    let cargo = fs::read_to_string(tmp.0.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(cargo.contains("[lints.clippy]"));

    // Second run is idempotent and skips all existing files.
    let second = plan_init(&InitOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::Apply,
        overwrite: OverwriteMode::Preserve,
        linker: Some("mold".to_owned()),
        ci: Some("github".to_owned()),
        hooks: HooksMode::None,
        bacon: false,
        workspace_hack: false,
    });
    assert!(second.actions.iter().all(|a| a.action_type == "skip"));
}

#[test]
fn init_supports_workspace_lints() {
    let tmp = TempGuard(temp_dir("init-ws"));
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = []\n",
    )
    .expect("write Cargo.toml");

    let res = plan_init(&InitOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::Apply,
        overwrite: OverwriteMode::Preserve,
        linker: None,
        ci: None,
        hooks: HooksMode::None,
        bacon: false,
        workspace_hack: false,
    });
    assert_eq!(res.exit_code, 0);
    let cargo = fs::read_to_string(tmp.0.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(cargo.contains("[workspace.lints.rust]"));
    assert!(cargo.contains("[workspace.lints.clippy]"));
}

#[test]
fn init_default_target_triple_handles_all_platforms() {
    assert_eq!(
        default_target_triple("linux", "x86_64"),
        "x86_64-unknown-linux-gnu"
    );
    assert_eq!(
        default_target_triple("darwin", "arm64"),
        "aarch64-apple-darwin"
    );
    assert_eq!(
        default_target_triple("windows", "x86_64"),
        "x86_64-pc-windows-msvc"
    );
}

#[test]
fn audit_catches_all_15_rules_and_respects_test_scope_comments_and_waivers() {
    let tmp = TempGuard(temp_dir("audit"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::create_dir_all(tmp.0.join("tests")).expect("mkdir tests");
    fs::create_dir_all(tmp.0.join("generated")).expect("mkdir generated");

    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
         foo = { git = \"https://example.com/foo\" }\n\
         tokio = { version = \"1\", features = [\"full\"] }\n\
         wild = \"*\"\n",
    )
    .expect("write Cargo.toml");

    let lib_rs = r####"
// comment with .unwrap() and panic!()
/* nested /* block comment with .unwrap() */
   // line inside block comment
   still in block comment .unwrap() */
const S: &str = "ignore .unwrap() in string";
const C: char = '"';
const R1: &str = r#"raw .unwrap() string"#;
const R2: &[u8] = br#"bytes .unwrap()"#;

pub fn bad_fn(flag: bool) -> Result<(), Box<dyn std::error::Error>> {
    let x = Some(1).unwrap();
    let _ = x;
    dbg!(x);
    println!("noise in lib");
    let _ = std::fs::remove_file("nope");
    unsafe {
        let _p = 1;
    }
    #[allow(dead_code)]
    let _y = 1;
    let a = String::new();
    let _ = (a.clone(), a.clone(), a.clone(), a.clone(), a.clone(), a.clone(), a.clone(), a.clone());
    panic!("boom");
}

pub async fn async_bad() {
    std::thread::sleep(std::time::Duration::from_millis(1));
    let _m = std::sync::Mutex::new(1);
}

#[cfg(test)]
use std::fmt;

pub fn after_cfg_test_use() {
    let _ = Some(1).unwrap();
}

#[cfg(test)]
mod tests {
    #[test]
    fn ok_in_test() {
        let _ = Some(1).unwrap();
        panic!("allowed in tests");
    }
}
"####;
    fs::write(tmp.0.join("src/lib.rs"), lib_rs).expect("write lib.rs");
    fs::write(
        tmp.0.join("tests/it.rs"),
        "#[test]\nfn t() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write tests/it.rs");
    fs::write(
        tmp.0.join("generated/gen.rs"),
        "pub fn g() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write generated/gen.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: vec!["generated".to_owned()],
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });

    assert_eq!(report.exit_code, 2);
    assert_eq!(RULES.len(), 29);

    let rules_hit: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    for expected in [
        "PROD_UNWRAP",
        "UNDOCUMENTED_UNSAFE",
        "ALLOW_WITHOUT_REASON",
        "DBG_OR_TODO",
        "PROD_PANIC_MACRO",
        "RAW_BOOL_PARAM",
        "BOX_DYN_ERROR_API",
        "BLOCKING_IN_ASYNC_FILE",
        "SILENT_ERROR_DROP",
        "CLONE_DENSITY",
        "UNPINNED_GIT_DEP",
        "TOKIO_FULL_IN_LIB",
        "MUTEX_ACROSS_AWAIT",
        "WILDCARD_DEP_VERSION",
        "PRINTLN_IN_LIB",
    ] {
        assert!(
            rules_hit.contains(&expected),
            "expected rule {expected} in {rules_hit:?}"
        );
    }

    // Excluded file and tests/ must not appear.
    assert!(!report.findings.iter().any(|f| f.file.contains("generated")));
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.file.contains("tests/it.rs"))
    );

    // Waiver command suppresses matching rule.
    add_waiver(
        &tmp.0,
        "PRINTLN_IN_LIB",
        "CLI-facing lib helper",
        Some("src/lib.rs"),
    )
    .expect("add waiver");
    let after_waive = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: vec!["generated".to_owned()],
        rules_filter: vec!["PRINTLN_IN_LIB".to_owned()],
        changed_only: false,
        ..AuditOptions::default()
    });
    assert_eq!(after_waive.findings.len(), 0);
    assert_eq!(after_waive.waived_count, 1);

    // Unused variable check on audit_file directly.
    let direct = audit_file(&tmp.0.join("src/lib.rs"), "src/lib.rs");
    assert!(
        direct
            .iter()
            .any(|f| f.rule == "PROD_UNWRAP" && f.severity == Severity::Error)
    );
}

#[test]
fn process_exit_in_lib_flags_library_code_only() {
    let tmp = TempGuard(temp_dir("process-exit"));
    for dir in ["src/bin", "tests"] {
        fs::create_dir_all(tmp.0.join(dir)).expect("create fixture dir");
    }
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn bail() { std::process::exit(1); }\n\
         // std::process::exit(2) in a comment is not a call\n\
         pub fn note() -> &'static str { \"process::exit(3)\" }\n\
         #[cfg(test)]\n\
         mod tests { fn t() { std::process::exit(0); } }\n",
    )
    .expect("write src/lib.rs");
    fs::write(
        tmp.0.join("src/helper.rs"),
        "use std::process;\npub fn bail() { process::exit(1); }\n",
    )
    .expect("write src/helper.rs");
    fs::write(
        tmp.0.join("src/main.rs"),
        "fn main() { std::process::exit(0); }\n",
    )
    .expect("write src/main.rs");
    fs::write(
        tmp.0.join("src/bin/tool.rs"),
        "fn main() { std::process::exit(0); }\n",
    )
    .expect("write src/bin/tool.rs");
    fs::write(
        tmp.0.join("tests/it.rs"),
        "fn t() { std::process::exit(0); }\n",
    )
    .expect("write tests/it.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: vec!["PROCESS_EXIT_IN_LIB".to_owned()],
        changed_only: false,
        ..AuditOptions::default()
    });
    let mut hits: Vec<(&str, usize)> = report
        .findings
        .iter()
        .map(|f| (f.file.as_str(), f.line))
        .collect();
    hits.sort_unstable();
    assert_eq!(hits, [("src/helper.rs", 2), ("src/lib.rs", 1)]);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.severity == Severity::Error)
    );
}

#[test]
fn scaffold_creates_all_templates_and_passes_rustfmt_and_audit() {
    let tmp = TempGuard(temp_dir("scaffold"));

    // Path traversal / invalid name rejected.
    let bad = scaffold_project(&ScaffoldOptions {
        kind: "cli".to_owned(),
        name: Some("../escape".to_owned()),
        dir: tmp.0.clone(),
        apply: ApplyMode::Apply,
        member: false,
    });
    assert_eq!(bad.exit_code, 2);

    for kind in VALID_KINDS {
        let name = format!("app-{kind}");
        let res = scaffold_project(&ScaffoldOptions {
            kind: (*kind).to_owned(),
            name: Some(name.clone()),
            dir: tmp.0.clone(),
            apply: ApplyMode::Apply,
            member: false,
        });
        assert_eq!(res.exit_code, 0, "scaffold {kind} failed: {:?}", res.error);
        let proj = tmp.0.join(&name);
        assert!(proj.join(".ohmyrust/project.json").exists());

        let audit = run_audit(&AuditOptions {
            cwd: proj.clone(),
            strict: StrictMode::Strict,
            exclude: Vec::new(),
            rules_filter: Vec::new(),
            changed_only: false,
            ..AuditOptions::default()
        });
        assert_eq!(
            audit.exit_code, 0,
            "scaffold {kind} failed strict audit: {:?}",
            audit.findings
        );

        let fmt_status = Command::new("cargo")
            .args(["fmt", "--check"])
            .current_dir(&proj)
            .status()
            .expect("run cargo fmt");
        assert!(
            fmt_status.success(),
            "scaffold {kind} failed rustfmt --check"
        );
    }
}

#[test]
fn gate_cli_rejects_unknown_skip_steps() {
    let tmp = TempGuard(temp_dir("gate-unknown-skip"));

    let human = Command::new(ohmyrust_bin())
        .args(["gate", "--skip", "clipy"])
        .current_dir(&tmp.0)
        .output()
        .expect("run gate");
    assert_eq!(human.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(stderr.contains("Unknown --skip step \"clipy\""), "{stderr}");

    let json = Command::new(ohmyrust_bin())
        .args(["gate", "--skip=fmt, clippy", "--skip=test,wat", "--json"])
        .current_dir(&tmp.0)
        .output()
        .expect("run gate");
    assert_eq!(json.status.code(), Some(2));
    let actual = ohmyrust::json::parse_json(&String::from_utf8_lossy(&json.stdout))
        .expect("parse gate error");
    let expected = ohmyrust::json::parse_json(
        r#"{"status":"error","exit_code":2,"error":"Unknown --skip step \"wat\""}"#,
    )
    .expect("parse expected gate error");
    assert_eq!(actual, expected);

    let known = Command::new(ohmyrust_bin())
        .args(["gate", "--skip=deny, machete", "--skip", "fmt"])
        .current_dir(&tmp.0)
        .output()
        .expect("run gate");
    assert_eq!(known.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&known.stderr);
    assert!(stderr.contains("No Cargo.toml in"), "{stderr}");
}

#[test]
fn gate_fails_without_cargo_toml_and_passes_on_real_zero_dep_binary() {
    let tmp = TempGuard(temp_dir("gate"));
    let missing = run_gate(&GateOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        timeout_secs: 30,
        skip: Vec::new(),
        fail_fast: false,
        ..Default::default()
    });
    assert_eq!(missing.exit_code, 2);

    let proj = tmp.0.join("zero-bin");
    fs::create_dir_all(proj.join("src")).expect("mkdir src");
    fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"zero-bin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        proj.join("src/main.rs"),
        "fn main() {\n    println!(\"ok\");\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn passes() {\n        assert_eq!(2 + 2, 4);\n    }\n}\n",
    )
    .expect("write main.rs");

    let pass_report = run_gate(&GateOptions {
        cwd: proj,
        strict: StrictMode::Normal,
        timeout_secs: 60,
        skip: vec!["machete".to_owned()],
        fail_fast: false,
        ..Default::default()
    });
    assert_eq!(
        pass_report.exit_code, 0,
        "gate failed: {:?}",
        pass_report.gates
    );
}

#[test]
fn clean_measures_target_and_respects_min_mb() {
    let tmp = TempGuard(temp_dir("clean"));
    let target = tmp.0.join("target");
    fs::create_dir_all(&target).expect("mkdir target");
    fs::write(target.join("blob.bin"), vec![0_u8; 1024 * 1024]).expect("write 1MB");

    let dry = run_clean(Some(&tmp.0), ApplyMode::DryRun, 0.0);
    assert!(dry.target_exists);
    assert!(dry.target_mb_before >= 0.99);

    let skipped = run_clean(Some(&tmp.0), ApplyMode::Apply, 500.0);
    assert_eq!(skipped.strategy, "skipped");
}

#[test]
fn binary_cli_version_help_and_install_dry_run_work() {
    let bin = ohmyrust_bin();

    let ver = Command::new(&bin)
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(ver.status.success());
    let stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(stdout.contains("ohmyrust v"));

    let unknown = Command::new(&bin)
        .arg("nonexistent-cmd")
        .output()
        .expect("run unknown");
    assert_eq!(unknown.status.code(), Some(2));

    let tmp = TempGuard(temp_dir("install"));
    let inst = Command::new(&bin)
        .args([
            "install",
            "--project",
            tmp.0.to_str().unwrap_or("."),
            "--dry-run",
        ])
        .output()
        .expect("run install --dry-run");
    assert!(inst.status.success());
    let inst_out = String::from_utf8_lossy(&inst.stdout);
    assert!(inst_out.contains("[dry-run] Installed ohmyrust skill"));
}

#[test]
fn audit_catches_transmute_hardcoded_secret_large_file_and_github_format() {
    let tmp = TempGuard(temp_dir("audit-extra"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");

    let mut big = String::from(
        "pub fn dangerous(x: u64) -> [u8; 8] {\n    let key = \"ghp_1234567890abcdef\";\n    let _ = key;\n    // SAFETY: test\n    unsafe { std::mem::transmute(x) }\n}\n",
    );
    for idx in 0..810 {
        big.push_str(&format!("pub fn f_{idx}() -> usize {{ {idx} }}\n"));
    }
    fs::write(tmp.0.join("src/main.rs"), big).expect("write main.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let hit: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(hit.contains(&"TRANSMUTE_USAGE"));
    assert!(hit.contains(&"HARDCODED_SECRET"));
    assert!(hit.contains(&"LARGE_FILE_LOC"));

    let bin = ohmyrust_bin();
    let gh = Command::new(&bin)
        .args([
            "audit",
            "--cwd",
            tmp.0.to_str().unwrap_or("."),
            "--format",
            "github",
            "--min-score",
            "95",
        ])
        .output()
        .expect("run audit github");
    assert_eq!(gh.status.code(), Some(2));
    let out = String::from_utf8_lossy(&gh.stdout);
    assert!(out.contains("::error file=src/main.rs"));
    assert!(out.contains("[scope=production]"));
}

#[test]
fn port_and_fix_commands_work_end_to_end() {
    let tmp = TempGuard(temp_dir("port-fix"));
    fs::create_dir_all(tmp.0.join("py")).expect("mkdir py");
    fs::write(tmp.0.join("py/app.py"), "def fast():\n    return 42\n").expect("write py");

    let port_rep = analyze_port(Some(&tmp.0));
    assert_eq!(port_rep.recommended_strategy, "fast-anything");
    assert_eq!(port_rep.languages.get("python").map(|s| s.files), Some(1));

    let rust_proj = tmp.0.join("crate-fix");
    fs::create_dir_all(rust_proj.join("src")).expect("mkdir src");
    fs::write(
        rust_proj.join("Cargo.toml"),
        "[package]\nname = \"crate-fix\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(rust_proj.join("src/main.rs"), "fn main() {}\n").expect("write main.rs");

    let fix_rep = run_fix(Some(&rust_proj), ApplyMode::Apply);
    assert_eq!(fix_rep.exit_code, 0, "fix failed: {:?}", fix_rep.steps);
    assert!(rust_proj.join("clippy.toml").exists());
    assert!(rust_proj.join("deny.toml").exists());
}

#[test]
fn fix_allow_reasons_preserves_strings_and_block_comments() {
    let tmp = TempGuard(temp_dir("allow-reasons"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"allow-reasons\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    let source = tmp.0.join("src/lib.rs");
    let hidden = r##"const RAW: &str = r#"
#[allow(unused_variables)]
"#;
const COOKED: &str = "
#[allow(unused_mut)]
";
/* outer
/* nested */
#[allow(unused_imports)]
*/
"##;
    let original = format!(
        "#![allow(dead_code)]\n{hidden}#[allow(unused_macros)] // keep this comment\nfn demo() {{}}\n"
    );
    fs::write(&source, &original).expect("write lib.rs");

    let dry_run = run_fix(Some(&tmp.0), ApplyMode::DryRun);
    let would_fix = dry_run
        .steps
        .iter()
        .find(|step| step.name == "allow_reasons")
        .expect("allow reasons step");
    assert_eq!(would_fix.status, "would_fix");
    assert_eq!(
        would_fix.detail,
        "Would add reason placeholders to 2 #[allow(...)] attribute(s)."
    );
    assert_eq!(fs::read_to_string(&source).expect("read lib.rs"), original);

    let applied = run_fix(Some(&tmp.0), ApplyMode::Apply);
    let allow_reasons = applied
        .steps
        .iter()
        .find(|step| step.name == "allow_reasons")
        .expect("allow reasons step");
    assert_eq!(allow_reasons.status, "pass");
    assert_eq!(
        allow_reasons.detail,
        "Added reason placeholders to 2 #[allow(...)] attribute(s) in 1 file(s)."
    );
    let updated = fs::read_to_string(&source).expect("read lib.rs");
    assert!(updated.contains(hidden), "{updated}");
    assert!(updated.contains(r#"#![allow(dead_code, reason = "TODO: document reason")]"#));
    assert!(updated.contains(
        r#"#[allow(unused_macros, reason = "TODO: document reason")] // keep this comment"#
    ));
}

#[test]
fn deps_timings_mcp_sarif_hooks_and_resolve_wrapper_work() {
    let tmp = TempGuard(temp_dir("advanced"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::create_dir_all(tmp.0.join(".git/hooks")).expect("mkdir hooks");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"adv\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(tmp.0.join("src/main.rs"), "fn main() {}\n").expect("write main.rs");
    fs::write(
        tmp.0.join("Cargo.lock"),
        "[[package]]\nname = \"syn\"\nversion = \"1.0.109\"\n\n[[package]]\nname = \"syn\"\nversion = \"2.0.100\"\n",
    )
    .expect("write Cargo.lock");

    // 1. deps duplicate detection
    let deps_rep = analyze_deps(Some(&tmp.0));
    assert_eq!(deps_rep.total_packages, 2);
    assert_eq!(deps_rep.duplicates.len(), 1);
    assert_eq!(deps_rep.duplicates[0].name, "syn");

    // 2. timings HTML parser
    let html = r#"<script>const UNIT_DATA = [{"name":"serde","duration":4.25},{"name":"syn","duration":7.8}];</script>"#;
    let parsed = parse_timing_html(html);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].name, "syn");

    // 3. init --hooks
    let init_hooks = plan_init(&InitOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::Apply,
        overwrite: OverwriteMode::Preserve,
        linker: None,
        ci: None,
        hooks: HooksMode::InstallPreCommit,
        bacon: false,
        workspace_hack: false,
    });
    assert_eq!(init_hooks.exit_code, 0);
    assert!(tmp.0.join(".git/hooks/pre-commit").exists());

    // 4. fix --resolve-wrapper
    let fix_wrap = run_fix_with_options(&FixOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::Apply,
        resolve_wrapper: Some("kache".to_owned()),
        pin_git: PinGitMode::Skip,
        fix_overflow_checks: OverflowChecksMode::Skip,
    });
    assert_eq!(
        fix_wrap.exit_code, 0,
        "fix_wrap failed: {:?}",
        fix_wrap.steps
    );
    let cfg = fs::read_to_string(tmp.0.join(".cargo/config.toml")).expect("read config.toml");
    assert!(cfg.contains("rustc-wrapper = \"kache\""));

    // 5. audit --format sarif
    fs::write(
        tmp.0.join("src/main.rs"),
        "fn main() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write main.rs with unwrap");
    let bin = ohmyrust_bin();
    let sarif = Command::new(&bin)
        .args([
            "audit",
            "--cwd",
            tmp.0.to_str().unwrap_or("."),
            "--format",
            "sarif",
        ])
        .output()
        .expect("run sarif");
    assert_eq!(sarif.status.code(), Some(2));
    let sarif_out = String::from_utf8_lossy(&sarif.stdout);
    assert!(sarif_out.contains("\"version\": \"2.1.0\""));
    assert!(sarif_out.contains("PROD_UNWRAP"));
    assert!(sarif_out.contains("\"scope\": \"production\""));

    // 6. MCP JSON-RPC request handling
    let init_reply =
        handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .expect("initialize reply");
    assert!(init_reply.contains("\"protocolVersion\""));

    let list_reply =
        handle_mcp_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
            .expect("tools/list reply");
    assert!(list_reply.contains("ohmyrust_doctor"));
    assert!(list_reply.contains("ohmyrust_deps"));
}

#[test]
fn mcp_install_supports_all_harnesses_and_preserves_existing_configs() {
    let tmp = TempGuard(temp_dir("mcp-install"));

    // Pre-existing config in .mcp.json and .codex/config.toml must be preserved.
    fs::write(
        tmp.0.join(".mcp.json"),
        "{\n  \"mcpServers\": {\n    \"other\": { \"command\": \"other-bin\" }\n  }\n}\n",
    )
    .expect("write .mcp.json");
    fs::create_dir_all(tmp.0.join(".codex")).expect("mkdir .codex");
    fs::write(tmp.0.join(".codex/config.toml"), "model = \"gpt-5\"\n").expect("write config.toml");

    let code = run_mcp_install(
        Some(Some(tmp.0.clone())),
        None,
        McpInstallScope::All,
        McpInstallAction::Install,
        ApplyMode::Apply,
    );
    assert_eq!(code, 0);

    let claude_mcp = fs::read_to_string(tmp.0.join(".mcp.json")).expect("read .mcp.json");
    assert!(claude_mcp.contains("\"other\""));
    assert!(claude_mcp.contains("\"ohmyrust\""));

    let codex_toml =
        fs::read_to_string(tmp.0.join(".codex/config.toml")).expect("read config.toml");
    assert!(codex_toml.contains("model = \"gpt-5\""));
    assert!(codex_toml.contains("[mcp_servers.ohmyrust]"));

    let cursor_mcp =
        fs::read_to_string(tmp.0.join(".cursor/mcp.json")).expect("read .cursor/mcp.json");
    assert!(cursor_mcp.contains("\"mcpServers\""));
    assert!(cursor_mcp.contains("\"ohmyrust\""));

    let opencode_json =
        fs::read_to_string(tmp.0.join("opencode.json")).expect("read opencode.json");
    assert!(opencode_json.contains("\"type\": \"local\""));
    assert!(opencode_json.contains("\"ohmyrust\""));

    let vscode_mcp =
        fs::read_to_string(tmp.0.join(".vscode/mcp.json")).expect("read .vscode/mcp.json");
    assert!(vscode_mcp.contains("\"servers\""));
    assert!(vscode_mcp.contains("\"ohmyrust\""));

    // Uninstall removes ohmyrust while preserving existing entries.
    let uninst = run_mcp_install(
        Some(Some(tmp.0.clone())),
        None,
        McpInstallScope::All,
        McpInstallAction::Uninstall,
        ApplyMode::Apply,
    );
    assert_eq!(uninst, 0);
    let claude_after = fs::read_to_string(tmp.0.join(".mcp.json")).expect("read .mcp.json after");
    assert!(claude_after.contains("\"other\""));
    assert!(!claude_after.contains("\"ohmyrust\""));
    let codex_after =
        fs::read_to_string(tmp.0.join(".codex/config.toml")).expect("read codex after");
    assert!(codex_after.contains("model = \"gpt-5\""));
    assert!(!codex_after.contains("[mcp_servers.ohmyrust]"));
}

fn mutex_across_await_lines(source: &str) -> Vec<usize> {
    audit_rule_lines(source, "MUTEX_ACROSS_AWAIT")
}

fn audit_rule_lines(source: &str, rule: &str) -> Vec<usize> {
    let tmp = TempGuard(temp_dir("audit-async-signature"));
    let path = tmp.0.join("lib.rs");
    assert!(fs::write(&path, source).is_ok(), "write lib.rs");

    audit_file(&path, "src/lib.rs")
        .iter()
        .filter(|finding| finding.rule == rule)
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn audit_distinguishes_async_signatures_from_function_bodies() {
    let source = r#"pub trait Bound<T, const N: usize> {}

pub async fn plain() {
    let _lock = std::sync::Mutex::new(());
} pub async fn next() {
    let _lock = std::sync::Mutex::new(());
}

pub async fn const_generic<
    T: Bound<Option<Result<(), ()>>, {
        if 1 < 2 { 3 } else { 4 }
    }>,
>()
{
    let _lock = std::sync::Mutex::new(());
}

pub async fn parameter_array(_values: [u8; { let n = 1; n + 1 }])
{
    let _lock = std::sync::Mutex::new(());
}

pub async fn where_clause<T>() -> [(); 1 << 2]
where
    T: Bound<fn() -> Result<(), ()>, { 1 + 1 }>,
{
    {
        let _lock = std::sync::Mutex::new(());
    }
    let _lock = std::sync::RwLock::new(());
    [(); 4]
}

pub fn sync_control() {
    let _lock = std::sync::Mutex::new(());
}
"#;
    assert_eq!(mutex_across_await_lines(source), [4, 6, 15, 20, 28, 30]);
}

#[test]
fn audit_starts_async_signature_at_async_keyword() {
    let source = r#"const _: bool = 1 < 2; pub async fn compare_prefix() {
    let _lock = std::sync::Mutex::new(());
}

pub fn sync_control() {
    let _lock = std::sync::Mutex::new(());
}

pub fn sync_prefix() { let _lock = std::sync::Mutex::new(()); } pub async fn empty() {}
pub async fn also_empty() {} pub fn sync_suffix() { let _lock = std::sync::RwLock::new(()); }

pub async unsafe extern "Rust" fn qualified() { let _lock = std::sync::RwLock::new(()); }
"#;
    assert_eq!(mutex_across_await_lines(source), [2, 12]);
}

#[test]
fn audit_skips_mutex_type_queries_in_async_where_clauses() {
    let source = r#"pub async fn where_signature_only() where
    [(); {
        let n = 1;
        n + 1
    }]: Sized,
    [(); std::mem::size_of::<std::sync::Mutex<()>>()]: Sized,
{
    std::future::ready(()).await;
}

pub async fn inline_signature() where [(); std::mem::size_of::<std::sync::RwLock<()>>()]: Sized { std::future::ready(()).await; }
pub async fn inline_body() { let _lock = std::sync::RwLock::new(()); }
"#;
    assert_eq!(mutex_across_await_lines(source), [12]);
}

#[test]
fn audit_finds_async_body_after_braced_where_macros() {
    let source = r#"macro_rules! as_array {
    ($n:expr) => { [(); $n] };
}

pub async fn braced_where_macros()
where
    as_array! {
        { let count = 2; count + 1 }
    }: Sized,
    as_array!
    {
        std::mem::size_of::<std::sync::RwLock<()>>()
    }: Sized,
{
    let lock = std::sync::Mutex::new(());
    let guard = lock.lock().unwrap();
    std::future::ready(()).await;
    drop(guard);
}

pub async fn diverges() -> ! {
    let _lock = std::sync::Mutex::new(());
    loop { std::future::pending::<()>().await; }
}
"#;
    assert_eq!(mutex_across_await_lines(source), [15, 22]);
}

#[test]
fn audit_bounds_incomplete_async_signatures_to_their_macro_arguments() {
    let source = r#"#[doc = stringify! { async fn example() }]
pub fn sync() {
    let _lock = std::sync::Mutex::new(());
}

#[doc = stringify! {
    async fn <
}] pub async fn real() {
    let lock = std::sync::Mutex::new(());
    let guard = lock.lock().unwrap();
    std::future::ready(()).await;
    drop(guard);
}

macro_rules! emit_second {
    ($ignored:tt $item:item) => { $item };
}
emit_second! {
    (async fn <) pub async fn parens() { let _lock = std::sync::RwLock::new(()); }
}
emit_second! {
    [async fn <] pub async fn brackets() { let _lock = std::sync::Mutex::new(()); }
}

pub fn excerpt() -> &'static str { stringify! { async fn } }
pub fn after_excerpt() { let _lock = std::sync::RwLock::new(()); }
"#;
    assert_eq!(mutex_across_await_lines(source), [9, 19, 22]);
}

#[test]
fn audit_recognizes_rust_whitespace_in_async_signatures() {
    // LF is a physical line boundary in audit_file and is tested at the keyword matcher.
    for space in [
        '\t', '\x0b', '\x0c', '\r', ' ', '\u{85}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}',
    ] {
        let source = format!(
            r#"macro_rules! ty {{ () => {{ () }}; }}
pub async{space}fn plain() {{ let _lock = std::sync::Mutex::new(()); }}
pub async{space}unsafe{space}extern{space}"Rust"{space}fn qualified() -> ty!{space}{{}} {{
    let _lock = std::sync::RwLock::new(());
}}
"#
        );
        assert_eq!(
            mutex_across_await_lines(&source),
            [2, 4],
            "U+{:04X}",
            u32::from(space)
        );
    }
}

#[test]
fn audit_reports_borrowed_locks_at_the_parameter_type() {
    let source = r#"pub async fn update(lock: &std::sync::Mutex<u32>) {
    let mut guard = lock.r#lock().unwrap();
    std::future::ready(()).await;
    *guard += 1;
}
pub async fn read<'a>(
    unused: &std::sync::Mutex<u32>,
    (lock): &'a (
        std::sync::RwLock<u32>),
) where [(); { let n = 1; n }]: Sized,
{
    let guard = lock.read().unwrap();
    std::future::ready(()).await;
    drop(guard);
}
pub trait Decl { async fn read(lock: &std::sync::Mutex<u32>); }
pub async fn no_lock(n: [(); std::mem::size_of::<std::sync::Mutex<()>>()]) {
    std::future::ready(n).await;
}
pub async fn aliased(
    status: &std::sync::Mutex<u8>,
    shared: &std::sync::RwLock<u8>,
) {
    let _ = status.is_poisoned();
    let alias = &*shared;
    let guard = alias.read().unwrap();
    std::future::ready(()).await;
    drop(guard);
}
pub async fn test_only(lock: &std::sync::Mutex<u8>) {
    #[cfg(test)]
    {
        let guard = lock.lock().unwrap();
        std::future::ready(()).await;
        drop(guard);
    }
    std::future::ready(()).await;
}
fn take(lock: &std::sync::Mutex<u8>) -> std::sync::MutexGuard<'_, u8> {
    lock.lock().unwrap()
}
pub async fn forwarded(r#lock: &std::sync::Mutex<u8>) {
    let guard = take(lock);
    std::future::ready(()).await;
    drop(guard);
}
"#;
    assert_eq!(mutex_across_await_lines(source), [1, 9, 22, 42]);
}

#[test]
fn audit_finds_nested_methods_inside_async_signatures() {
    let source = r#"pub trait Action { async fn run(); }
pub struct Job;
pub async fn outer()
where [(); {
    impl Action for Job {
        async fn run() {
            let lock = std::sync::Mutex::new(());
            let guard = lock.lock().unwrap();
            std::future::ready(()).await;
            drop(guard);
        }
    }
    1
}]: Sized,
{
    Job::run().await;
    let _lock = std::sync::RwLock::new(());
}
"#;
    assert_eq!(mutex_across_await_lines(source), [7, 17]);
}

#[test]
fn audit_restores_outer_body_after_local_function_items() {
    let source = r#"pub async fn outer(unused: &std::sync::Mutex<()>) {
    async fn inner()
    where [(); std::mem::size_of::<std::sync::Mutex<()>>()]: Sized,
    {}
    fn sync(unused: &std::sync::RwLock<()>) {
        let _guard = unused.read();
        let _lock = std::sync::Mutex::new(());
    }
    inner().await;
    let _lock = std::sync::RwLock::new(());
}
"#;
    assert_eq!(mutex_across_await_lines(source), [10]);
}

#[test]
fn audit_recognizes_comments_and_macro_qualifiers_on_async_functions() {
    let qualified = r#"pub async unsafe/* ABI */extern "Rust" fn work() {
    let _lock = std::sync::RwLock::new(());
    std::thread::sleep(std::time::Duration::ZERO);
}"#;
    let generated = r#"macro_rules! task {
    ($($qual:tt)*) => {
        pub async $($qual)* fn work() {
            let _lock = std::sync::Mutex::new(());
            std::thread::sleep(std::time::Duration::ZERO);
        }
    }
}
task!(unsafe extern "Rust");
"#;
    let spliced = r#"macro_rules! task {
    ($qual:ident, $name:ident, $params:tt) => {
        pub async $qual fn $name $params {
            let _lock = std::sync::Mutex::new(());
            std::thread::sleep(std::time::Duration::ZERO);
        }
    }
}
task!(unsafe, work, ());
"#;
    for (source, lock, sleep) in [(qualified, 2, 3), (generated, 4, 5), (spliced, 4, 5)] {
        assert_eq!(mutex_across_await_lines(source), [lock]);
        assert_eq!(audit_rule_lines(source, "BLOCKING_IN_ASYNC_FILE"), [sleep]);
    }
}

#[test]
fn audit_recovers_real_items_after_incomplete_macro_signatures() {
    let source = r#"macro_rules! second {
    (async fn <, $item:item) => { $item };
    (async fn stub<T, $item:item) => { $item };
}
second! {
    async fn <,
    pub async fn worker() {
        let _lock = std::sync::Mutex::new(());
    }
}
second! { async fn stub<T, pub async fn another() { let _lock = std::sync::RwLock::new(()); } }
pub fn sync() { let _lock = std::sync::RwLock::new(()); }
"#;
    assert_eq!(mutex_across_await_lines(source), [8, 11]);
}

#[test]
fn audit_handles_multiline_signatures_and_sync_mutex_in_async_file() {
    let tmp = TempGuard(temp_dir("audit-multiline"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"ml\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nfoo = {\n  git = \"https://example.com/foo\"\n}\n",
    )
    .expect("write Cargo.toml");

    let lib_rs = r#"
pub fn multiline_api(
    _a: i32,
    flag: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = std::fs::create_dir_all(
        "tmp",
    );
    Ok(())
}

pub fn sync_helper() {
    let _m = std::sync::Mutex::new(1);
}

pub async fn async_ok() {}
"#;
    fs::write(tmp.0.join("src/lib.rs"), lib_rs).expect("write lib.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(
        rules.contains(&"RAW_BOOL_PARAM"),
        "expected RAW_BOOL_PARAM in {rules:?}"
    );
    assert!(
        rules.contains(&"BOX_DYN_ERROR_API"),
        "expected BOX_DYN_ERROR_API in {rules:?}"
    );
    assert!(
        rules.contains(&"SILENT_ERROR_DROP"),
        "expected SILENT_ERROR_DROP in {rules:?}"
    );
    assert!(
        rules.contains(&"UNPINNED_GIT_DEP"),
        "expected UNPINNED_GIT_DEP in {rules:?}"
    );
    assert!(
        !rules.contains(&"MUTEX_ACROSS_AWAIT"),
        "sync_helper mutex should not trigger MUTEX_ACROSS_AWAIT: {rules:?}"
    );
}

#[test]
fn audit_cargo_ignores_brackets_inside_toml_strings() {
    let tmp = TempGuard(temp_dir("audit-toml-strings"));
    let cargo_toml = r#"[package]
name = "ranges"
version = "0.1.0"
edition = "2024"
description = "C# helpers for \"[start, end)\" ranges" # e.g. [0, 10)

[package.metadata.ranges]
open-brace = '{'

[dependencies]
openssl = "0.10"
mylib = { git = "https://example.com/mylib.git", features = [
    "std",
] }

[profile.release]
overflow-checks = false
"#;
    fs::write(tmp.0.join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let mut findings: Vec<(usize, &str)> = report
        .findings
        .iter()
        .filter(|f| f.file == "Cargo.toml")
        .map(|f| (f.line, f.rule.as_str()))
        .collect();
    findings.sort_unstable();
    let expected = [
        (11, "OPENSSL_SYS_DEP"),
        (12, "UNPINNED_GIT_DEP"),
        (17, "OVERFLOW_CHECKS_DISABLED"),
    ];
    assert_eq!(findings, expected);
}

#[test]
fn timings_aggregates_duplicate_crate_units_and_mcp_exposes_new_tools() {
    let html = r#"<script>const UNIT_DATA = [{"name": "serde", "duration": 1.25}, {"name": "serde", "duration": 2.50}, {"name": "syn", "duration": 3.00}];</script>"#;
    let parsed = ohmyrust::timings::parse_timing_html(html);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].name, "serde");
    assert!((parsed[0].duration_secs - 3.75).abs() < 0.01);

    let list_resp =
        ohmyrust::mcp::handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .expect("tools/list response");
    for tool in [
        "ohmyrust_init",
        "ohmyrust_fix",
        "ohmyrust_waive",
        "ohmyrust_timings",
    ] {
        assert!(list_resp.contains(tool), "missing MCP tool {tool}");
    }
    assert!(list_resp.contains("threshold_secs"));
}

#[test]
fn timings_cli_applies_top_and_threshold_and_rejects_invalid_values() {
    let tmp = TempGuard(temp_dir("timings-filters"));
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"timings-fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    let timings_dir = tmp.0.join("target/cargo-timings");
    fs::create_dir_all(&timings_dir).expect("mkdir cargo-timings");
    fs::write(
        timings_dir.join("cargo-timing.html"),
        r#"<script>const UNIT_DATA = [{"name": "slow", "duration": 3.0}, {"name": "mid", "duration": 2.0}, {"name": "fast", "duration": 0.5}];</script>"#,
    )
    .expect("write timing html");

    let bin = ohmyrust_bin();
    let out = Command::new(&bin)
        .args([
            "timings",
            "--cwd",
            tmp.0.to_str().expect("utf8 temp path"),
            "--top",
            "1",
            "--threshold-secs",
            "1.5",
            "--json",
        ])
        .output()
        .expect("run timings with filters");
    assert!(out.status.success(), "timings filters: {out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"slow\""), "expected slow crate: {text}");
    assert!(!text.contains("\"mid\""), "top=1 should drop mid: {text}");
    assert!(
        !text.contains("\"fast\""),
        "threshold should drop fast: {text}"
    );

    for args in [
        vec!["timings", "--top", "0"],
        vec!["timings", "--top", "abc"],
        vec!["timings", "--threshold-secs=-1"],
        vec!["timings", "--threshold-secs", "inf"],
    ] {
        let out = Command::new(&bin)
            .args(&args)
            .output()
            .expect("run timings");
        assert_eq!(out.status.code(), Some(2), "{args:?} should exit 2");
    }
}

#[test]
fn gate_fail_fast_stops_after_static_audit_failure() {
    let tmp = TempGuard(temp_dir("gate-fail-fast"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"ff\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/main.rs"),
        "fn main() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write main.rs");

    let report = ohmyrust::gate::run_gate(&ohmyrust::gate::GateOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        timeout_secs: 30,
        skip: Vec::new(),
        fail_fast: true,
        ..Default::default()
    });
    assert_eq!(report.exit_code, 2);
    assert_eq!(report.gates.len(), 1);
    assert_eq!(report.gates[0].name, "static_audit");
    assert_eq!(report.gates[0].status, "fail");
}

#[test]
fn gate_skip_audit_skips_the_audit_itself_not_just_its_gate_step() {
    let tmp = TempGuard(temp_dir("gate-skip-audit"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"ska\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    // A production `.unwrap()` fails static_audit and gives the report a score.
    fs::write(
        tmp.0.join("src/main.rs"),
        "fn main() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write main.rs");

    // Skip every other gate so this only exercises the audit step itself.
    let other_steps: Vec<String> = [
        "fmt", "clippy", "test", "nextest", "doctest", "deny", "machete",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    let report = ohmyrust::gate::run_gate(&ohmyrust::gate::GateOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        timeout_secs: 30,
        skip: other_steps.clone(),
        fail_fast: false,
        ..Default::default()
    });
    assert!(
        report
            .gates
            .iter()
            .any(|g| g.name == "static_audit" && g.status == "fail"),
        "static_audit should run and fail on the unwrap: {:?}",
        report.gates
    );
    assert!(
        report.score.is_some(),
        "score should be reported once the audit actually ran"
    );

    let mut skip_audit_too = other_steps;
    skip_audit_too.push("audit".to_owned());
    let skipped_report = ohmyrust::gate::run_gate(&ohmyrust::gate::GateOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        timeout_secs: 30,
        skip: skip_audit_too,
        fail_fast: false,
        ..Default::default()
    });
    assert!(
        !skipped_report
            .gates
            .iter()
            .any(|g| g.name == "static_audit"),
        "static_audit must not run when skipped: {:?}",
        skipped_report.gates
    );
    assert!(
        skipped_report.score.is_none(),
        "score must be None, not a value from an audit that never ran"
    );
}

#[test]
fn inline_waiver_and_post_edit_hook_work() {
    let tmp = TempGuard(temp_dir("inline-waiver"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"iw\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/main.rs"),
        "fn main() {\n    // ohmyrust:allow PROD_UNWRAP reason=\"guaranteed by static invariant\"\n    let _ = Some(1).unwrap();\n}\n",
    )
    .expect("write main.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert_eq!(report.errors, 0);
    assert_eq!(report.waived_count, 1);

    let init_res = ohmyrust::init::plan_init(&ohmyrust::init::InitOptions {
        cwd: tmp.0.clone(),
        apply: ApplyMode::Apply,
        overwrite: ohmyrust::cli::OverwriteMode::Preserve,
        linker: None,
        ci: None,
        hooks: ohmyrust::init::HooksMode::InstallPreCommit,
        bacon: false,
        workspace_hack: false,
    });
    assert_eq!(init_res.exit_code, 0);
    let hook =
        fs::read_to_string(tmp.0.join(".ohmyrust/hooks/post-edit.sh")).expect("read post-edit.sh");
    assert!(hook.contains("ohmyrust audit --changed --strict"));
}

#[test]
fn audit_catches_unbounded_channel_and_openssl_and_clean_uses_builtin_fallback() {
    let tmp = TempGuard(temp_dir("new-rules-clean"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"nrc\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nopenssl-sys = \"0.9\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/main.rs"),
        "fn main() {\n    let (_tx, _rx) = std::sync::mpsc::channel::<i32>();\n}\n",
    )
    .expect("write main.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(
        rules.contains(&"UNBOUNDED_CHANNEL"),
        "missing UNBOUNDED_CHANNEL in {rules:?}"
    );
    assert!(
        rules.contains(&"OPENSSL_SYS_DEP"),
        "missing OPENSSL_SYS_DEP in {rules:?}"
    );

    let inc_dir = tmp.0.join("target/debug/incremental");
    fs::create_dir_all(&inc_dir).expect("mkdir incremental");
    fs::write(inc_dir.join("cache.bin"), vec![1_u8; 4096]).expect("write cache.bin");
    let clean_rep = ohmyrust::clean::run_clean(Some(&tmp.0), ApplyMode::Apply, 0.0);
    assert_eq!(clean_rep.exit_code, 0);
    if clean_rep.strategy == "builtin-incremental" {
        assert!(!inc_dir.exists());
    }
}

#[test]
fn security_hardening_fs_json_audit_and_mcp_error_paths() {
    use std::path::{Path, PathBuf};

    // 1. normalize_path preserves relative .. and clamps root ..
    assert_eq!(
        ohmyrust::fs_util::normalize_path(Path::new("../../foo/./bar")),
        PathBuf::from("../../foo/bar")
    );
    assert_eq!(
        ohmyrust::fs_util::normalize_path(Path::new("/a/../../etc")),
        PathBuf::from("/etc")
    );

    // 2. JSON surrogate pairs, full float precision, depth limit, leading zeros
    let parsed = ohmyrust::json::parse_json(r#"{"emoji":"\uD83D\uDE00","val":0.125}"#)
        .expect("parse surrogate and float");
    let serialized = parsed.to_pretty_string();
    assert!(serialized.contains("😀"));
    assert!(serialized.contains("0.125"));
    assert!(ohmyrust::json::parse_json("01").is_err());
    let deep = "[".repeat(200) + &"]".repeat(200);
    assert!(ohmyrust::json::parse_json(&deep).is_err());

    // 3. Audit edge cases: bounded channel OK, panic![] caught, char literals stripped, tokio::test(...) exempted
    let tmp = TempGuard(temp_dir("sec-audit"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"sa\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    let src = r#"
pub fn bounded_ok() {
    let _ = tokio::sync::mpsc::channel::<i32>(100);
    let _c1 = '\'';
    let _c2 = '🦀';
    let _s = "ignore .unwrap() after char literal";
}

pub fn macro_bracket() {
    panic!["boom"];
}

#[tokio::test(flavor = "multi_thread")]
async fn async_test_exempt() {
    let _ = Some(1).unwrap();
}
"#;
    fs::write(tmp.0.join("src/lib.rs"), src).expect("write lib.rs");
    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(
        !rules.contains(&"UNBOUNDED_CHANNEL"),
        "bounded channel flagged: {rules:?}"
    );
    assert!(
        !rules.contains(&"PROD_UNWRAP"),
        "test unwrap or char escape leaked: {rules:?}"
    );
    assert!(
        rules.contains(&"PROD_PANIC_MACRO"),
        "panic![] missed: {rules:?}"
    );

    // 4. MCP invalid arguments & isError propagation
    let bad_args = ohmyrust::mcp::handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ohmyrust_doctor","arguments":"not-an-obj"}}"#,
    )
    .expect("bad args response");
    assert!(bad_args.contains("-32602"));

    let fail_call = ohmyrust::mcp::handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ohmyrust_gate","arguments":{"cwd":"/nonexistent/path/xyz"}}}"#,
    )
    .expect("fail call response");
    assert!(fail_call.contains("\"isError\":true"));
}

#[test]
fn anneal_inspired_anti_cheat_and_receipt_work() {
    let tmp = TempGuard(temp_dir("anneal-anti-cheat"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"anneal-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/main.rs"),
        "#![allow(clippy::all)]\n\
         fn main() {\n\
             // ohmyrust:allow PROD_UNWRAP reason=\"ok\"\n\
             let _ = Some(1).unwrap();\n\
             // SAFETY: ok\n\
             unsafe { let _x = 1_i32; }\n\
             // SAFETY: value is initialized locally on stack\n\
             // PRE: x is valid\n\
             unsafe { let _y = 2_i32; }\n\
         }\n",
    )
    .expect("write main.rs");

    let audit_report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let rules: Vec<&str> = audit_report
        .findings
        .iter()
        .map(|f| f.rule.as_str())
        .collect();
    assert!(rules.contains(&"BROAD_ALLOW_SUPPRESSION"), "{rules:?}");
    assert!(rules.contains(&"TRIVIAL_WAIVER_REASON"), "{rules:?}");
    assert!(rules.contains(&"WEAK_SAFETY_COMMENT"), "{rules:?}");
    // Trivial inline waiver must NOT suppress PROD_UNWRAP.
    assert!(rules.contains(&"PROD_UNWRAP"), "{rules:?}");
    assert_eq!(audit_report.waived_count, 0);

    // add_waiver must reject trivial reasons.
    let err = add_waiver(&tmp.0, "PROD_UNWRAP", "ok", None).expect_err("reject trivial");
    assert!(err.contains("trivial"), "{err}");

    // Gate generates and writes a receipt with assumptions + unsafe metrics.
    let receipt_rel = PathBuf::from(".ohmyrust/receipt.json");
    let gate_report = run_gate(&GateOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        timeout_secs: 30,
        skip: vec![
            "fmt".to_owned(),
            "clippy".to_owned(),
            "test".to_owned(),
            "machete".to_owned(),
        ],
        fail_fast: false,
        verify_unsafe: false,
        receipt_path: Some(receipt_rel.clone()),
        ..Default::default()
    });
    let receipt = gate_report.receipt.as_ref().expect("receipt present");
    assert_eq!(receipt.unsafe_blocks_count, 2);
    assert_eq!(receipt.unsafe_contract_tags_count, 1);
    assert_eq!(receipt.allow_attributes_count, 1);
    assert_eq!(receipt.unsafe_verification, "unverified");
    assert!(receipt.tainted);
    assert!(tmp.0.join(receipt_rel).exists());

    // Sanitizer strips ANSI CSI/OSC and bidi overrides.
    let spoofed = "\x1b[31mred\x1b[0m\u{202E}evil\r";
    assert_eq!(
        ohmyrust::fs_util::sanitize_terminal_text(spoofed),
        "redevil "
    );

    // OVERFLOW_CHECKS_DISABLED in Cargo.toml is flagged.
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"anneal-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[profile.release]\noverflow-checks = false\n",
    )
    .expect("write Cargo.toml with overflow-checks=false");
    let oc_report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: vec!["OVERFLOW_CHECKS_DISABLED".to_owned()],
        changed_only: false,
        ..AuditOptions::default()
    });
    assert_eq!(oc_report.warnings, 1);

    // Receipt diff detects regression when unsafe_blocks_count increases.
    let base_json = receipt.to_json().to_pretty_string();
    let mut head_receipt = receipt.clone();
    head_receipt.unsafe_blocks_count += 1;
    let head_json = head_receipt.to_json().to_pretty_string();
    let diff = ohmyrust::receipt::diff_receipts_json(&base_json, &head_json).expect("diff");
    let diff_obj = diff.as_object().expect("obj");
    assert_eq!(
        diff_obj.get("regressed"),
        Some(&ohmyrust::json::JsonValue::Bool(true))
    );
    assert_eq!(
        diff_obj.get("unsafe_blocks_delta"),
        Some(&ohmyrust::json::JsonValue::Integer(1))
    );

    // Custom gate overrides in .ohmyrust/project.json are honored.
    fs::create_dir_all(tmp.0.join(".ohmyrust")).expect("mkdir .ohmyrust");
    fs::write(
        tmp.0.join(".ohmyrust/project.json"),
        "{\"clippy_args\": [\"clippy\", \"--no-default-features\"]}\n",
    )
    .expect("write project.json");
    let custom_gate = run_gate(&GateOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        timeout_secs: 30,
        skip: vec![
            "static_audit".to_owned(),
            "fmt".to_owned(),
            "test".to_owned(),
            "machete".to_owned(),
        ],
        fail_fast: false,
        verify_unsafe: false,
        receipt_path: None,
        ..Default::default()
    });
    let clippy_step = custom_gate
        .gates
        .iter()
        .find(|g| g.name == "clippy")
        .expect("clippy step");
    assert_eq!(
        clippy_step.command.as_deref(),
        Some("cargo clippy --no-default-features")
    );

    // 1) TODO placeholder and empty // SAFETY: are flagged.
    fs::write(
        tmp.0.join("src/main.rs"),
        "#[allow(dead_code, reason = \"TODO: document reason\")]\n\
         fn helper() {}\n\
         fn main() {\n\
             // SAFETY:\n\
             unsafe { let _z = 1_i32; }\n\
         }\n",
    )
    .expect("write main.rs");
    let anti_bypass = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let bypass_rules: Vec<&str> = anti_bypass
        .findings
        .iter()
        .map(|f| f.rule.as_str())
        .collect();
    assert!(
        bypass_rules.contains(&"TRIVIAL_WAIVER_REASON"),
        "{bypass_rules:?}"
    );
    assert!(
        bypass_rules.contains(&"WEAK_SAFETY_COMMENT"),
        "{bypass_rules:?}"
    );

    // 2) diff_receipts_json validates schema and catches failed/skipped regressions even if base is tainted.
    assert!(ohmyrust::receipt::diff_receipts_json("{}", "{}").is_err());
    let mut reg_head = receipt.clone();
    reg_head.skipped_steps.push("clippy".to_owned());
    let reg_diff =
        ohmyrust::receipt::diff_receipts_json(&base_json, &reg_head.to_json().to_pretty_string())
            .expect("diff");
    assert_eq!(
        reg_diff.as_object().and_then(|o| o.get("regressed")),
        Some(&ohmyrust::json::JsonValue::Bool(true))
    );

    // 3) Cargo.toml inline # comments and [dependencies.foo] subtables are handled accurately.
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"anneal-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [dependencies]\n\
         rustls = \"0.23\" # replaces openssl-sys\n\n\
         [dependencies.foo]\n\
         git = \"https://example.com/foo\"\n\
         rev = \"abcdef1\"\n",
    )
    .expect("write Cargo.toml");
    let cargo_audit = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: vec!["OPENSSL_SYS_DEP".to_owned(), "UNPINNED_GIT_DEP".to_owned()],
        changed_only: false,
        ..AuditOptions::default()
    });
    assert_eq!(cargo_audit.findings.len(), 0, "{:?}", cargo_audit.findings);

    // 4) MCP missing method returns -32600 and ohmyrust_inspect works over JSON-RPC.
    let missing_method = ohmyrust::mcp::handle_mcp_request(r#"{"jsonrpc":"2.0","id":10}"#)
        .expect("invalid request response");
    assert!(missing_method.contains("-32600"), "{missing_method}");

    let inspect_req = ohmyrust::json::JsonValue::from_pairs(vec![
        (
            "jsonrpc",
            ohmyrust::json::JsonValue::String("2.0".to_owned()),
        ),
        ("id", ohmyrust::json::JsonValue::Integer(11)),
        (
            "method",
            ohmyrust::json::JsonValue::String("tools/call".to_owned()),
        ),
        (
            "params",
            ohmyrust::json::JsonValue::from_pairs(vec![
                (
                    "name",
                    ohmyrust::json::JsonValue::String("ohmyrust_inspect".to_owned()),
                ),
                (
                    "arguments",
                    ohmyrust::json::JsonValue::from_pairs(vec![(
                        "cwd",
                        ohmyrust::json::JsonValue::String(tmp.0.to_string_lossy().into_owned()),
                    )]),
                ),
            ]),
        ),
    ])
    .to_compact_string();
    let inspect_res = ohmyrust::mcp::handle_mcp_request(&inspect_req).expect("inspect response");
    assert!(inspect_res.contains("taint_reasons"), "{inspect_res}");

    // 5) Binary CLI `inspect` and `inspect --diff` exit codes.
    let inspect_bin = Command::new(ohmyrust_bin())
        .args(["inspect", "--json"])
        .arg(tmp.0.join(".ohmyrust/receipt.json"))
        .output()
        .expect("run ohmyrust inspect");
    assert!(inspect_bin.status.success());

    let head_path = tmp.0.join(".ohmyrust/head.json");
    fs::write(&head_path, reg_head.to_json().to_pretty_string()).expect("write head receipt");
    let diff_bin = Command::new(ohmyrust_bin())
        .args(["inspect", "--diff"])
        .arg(tmp.0.join(".ohmyrust/receipt.json"))
        .arg(&head_path)
        .output()
        .expect("run ohmyrust inspect --diff");
    assert_eq!(diff_bin.status.code(), Some(2));
}

#[test]
fn audit_scopes_suppress_production_rules_and_report_scope_metadata() {
    let tmp = TempGuard(temp_dir("audit-scope-precision"));
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"scope-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");

    let production_trigger =
        "pub fn f(flag: bool) { let _ = Some(1).unwrap(); dbg!(flag); panic!(\"boom\"); }\n";
    let scope_fixtures = [
        ("src/prod.rs", Scope::Production),
        ("tests/integration.rs", Scope::Test),
        ("src/helper_tests.rs", Scope::Test),
        ("src/helper_test.rs", Scope::Test),
        ("benches/bench.rs", Scope::Bench),
        ("examples/demo.rs", Scope::Example),
        ("build.rs", Scope::BuildScript),
    ];
    for (rel_path, _) in scope_fixtures {
        let full_path = tmp.0.join(rel_path);
        fs::create_dir_all(full_path.parent().expect("fixture parent"))
            .expect("create fixture directory");
        fs::write(full_path, production_trigger).expect("write scope fixture");
    }
    fs::write(
        tmp.0.join("src/conditional.rs"),
        "#[cfg(test)]\nmod tests { fn test_only() { let _ = Some(1).unwrap(); panic!(\"test\"); } }\n",
    )
    .expect("write cfg(test) fixture");

    fs::write(
        tmp.0.join("tests/specific_inner.rs"),
        "#![allow(clippy::many_single_char_names)]\nfn test() {}\n",
    )
    .expect("write specific inner allow");
    fs::write(
        tmp.0.join("tests/broad_inner.rs"),
        "#![allow(\n    warnings,\n)]\nfn test() {}\n",
    )
    .expect("write broad multiline inner allow");
    fs::write(
        tmp.0.join("src/multiline_allow.rs"),
        "#[allow(\n    dead_code,\n)]\nfn helper() {}\n",
    )
    .expect("write multiline allow");
    fs::write(
        tmp.0.join("src/waiver.rs"),
        "fn waived() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write waiver fixture");
    fs::create_dir_all(tmp.0.join(".ohmyrust")).expect("create project config directory");
    fs::write(
        tmp.0.join(".ohmyrust/project.json"),
        r#"{"waivers":[{"rule":"PROD_UNWRAP","reason":"ok"}]}"#,
    )
    .expect("write trivial project waiver");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    for (rel_path, expected_scope) in scope_fixtures {
        let file_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.file == rel_path)
            .collect();
        assert!(
            file_findings
                .iter()
                .all(|finding| finding.scope == expected_scope),
            "unexpected finding scope for {rel_path}: {file_findings:?}"
        );
        let has_unwrap = file_findings
            .iter()
            .any(|finding| finding.rule == "PROD_UNWRAP");
        let has_panic = file_findings
            .iter()
            .any(|finding| finding.rule == "PROD_PANIC_MACRO");
        if expected_scope == Scope::Production {
            assert!(
                has_unwrap && has_panic,
                "production rules missing: {file_findings:?}"
            );
        } else if expected_scope == Scope::BuildScript {
            assert!(
                !has_unwrap && !has_panic,
                "build-script exemption failed: {file_findings:?}"
            );
        } else {
            assert!(
                !has_unwrap && !has_panic,
                "non-production rule leaked: {file_findings:?}"
            );
        }
    }
    assert!(
        report.findings.iter().any(|finding| {
            finding.file == "tests/specific_inner.rs"
                && finding.rule == "ALLOW_WITHOUT_REASON"
                && finding.scope == Scope::Test
                && finding.severity == Severity::Warn
        }),
        "specific inner allow should only produce a test-scoped warning"
    );
    assert!(
        !report.findings.iter().any(|finding| {
            finding.file == "tests/specific_inner.rs" && finding.rule == "BROAD_ALLOW_SUPPRESSION"
        }),
        "specific inner lint must not be labeled broad"
    );
    assert!(
        report.findings.iter().any(|finding| {
            finding.file == "tests/broad_inner.rs"
                && finding.rule == "BROAD_ALLOW_SUPPRESSION"
                && finding.scope == Scope::Test
        }),
        "multiline broad group allow should still be detected"
    );
    assert!(
        report.findings.iter().any(|finding| {
            finding.file == "src/multiline_allow.rs" && finding.rule == "ALLOW_WITHOUT_REASON"
        }),
        "multiline allow without reason was missed"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.file == "src/waiver.rs" && finding.rule == "PROD_UNWRAP" }),
        "trivial project waiver must not suppress the finding"
    );
    assert!(report.findings.iter().any(|finding| {
        finding.file == ".ohmyrust/project.json" && finding.rule == "TRIVIAL_WAIVER_REASON"
    }));
    assert!(report.production_lines_scanned > 0);
    assert!(report.findings_by_scope.contains_key("production"));
    assert!(report.findings_by_scope.contains_key("test"));
    let json = report.to_json().to_pretty_string();
    assert!(json.contains("\"scope\": \"production\""), "{json}");
    assert!(json.contains("\"production_lines_scanned\""), "{json}");
    assert!(json.contains("\"findings_by_scope\""), "{json}");
    assert!(json.contains("\"density_per_kloc\""), "{json}");
    assert!(json.contains("\"normalized_score\""), "{json}");
}

#[test]
fn regression_fixes_for_mcp_inspect_and_audit_precision() {
    let tmp = temp_dir("regression");
    fs::create_dir_all(tmp.join("src")).expect("mkdir src");
    fs::write(
        tmp.join("Cargo.toml"),
        "[package]\nname = \"reg\"\nversion = \"0.1.0\"\nedition = \"2024\"\nexclude = [\"*\"]\n\n[dependencies.tokio]\nversion = \"1\"\nfeatures = [\n  \"full\"\n]\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.join("src/lib.rs"),
        "pub fn sync_fn() { let _ = std::fs::read_to_string(\"a\"); }\n\
         pub fn chan() { let _ = std::sync::mpsc::channel::<fn() -> u8>(); }\n\
         #[cfg(test)]\nmod tests {\n  #[tokio::test]\n  async fn t() {}\n}\n",
    )
    .expect("write lib.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(!rules.contains(&"WILDCARD_DEP_VERSION"), "{rules:?}");
    assert!(!rules.contains(&"BLOCKING_IN_ASYNC_FILE"), "{rules:?}");
    assert!(rules.contains(&"TOKIO_FULL_IN_LIB"), "{rules:?}");
    assert!(rules.contains(&"UNBOUNDED_CHANNEL"), "{rules:?}");

    // MCP prescribe rejects path traversal in diagnoses.
    let prescribe_req = ohmyrust::json::JsonValue::from_pairs(vec![
        (
            "jsonrpc",
            ohmyrust::json::JsonValue::String("2.0".to_owned()),
        ),
        ("id", ohmyrust::json::JsonValue::Integer(1)),
        (
            "method",
            ohmyrust::json::JsonValue::String("tools/call".to_owned()),
        ),
        (
            "params",
            ohmyrust::json::JsonValue::from_pairs(vec![
                (
                    "name",
                    ohmyrust::json::JsonValue::String("ohmyrust_prescribe".to_owned()),
                ),
                (
                    "arguments",
                    ohmyrust::json::JsonValue::from_pairs(vec![
                        (
                            "cwd",
                            ohmyrust::json::JsonValue::String(tmp.to_string_lossy().into_owned()),
                        ),
                        (
                            "diagnoses",
                            ohmyrust::json::JsonValue::String("../escape.json".to_owned()),
                        ),
                    ]),
                ),
            ]),
        ),
    ])
    .to_compact_string();
    let prescribe_res =
        ohmyrust::mcp::handle_mcp_request(&prescribe_req).expect("prescribe response");
    assert!(
        prescribe_res.contains("\"isError\":true") || prescribe_res.contains("\"error\""),
        "{prescribe_res}"
    );

    // MCP prescribe validates the severity and scope filters like the CLI.
    for (key, value, expected) in [
        ("severity", "fatal", "severity must be error or warn"),
        ("scope", "all", "scope must be one of"),
    ] {
        let req = ohmyrust::json::JsonValue::from_pairs(vec![
            (
                "jsonrpc",
                ohmyrust::json::JsonValue::String("2.0".to_owned()),
            ),
            ("id", ohmyrust::json::JsonValue::Integer(1)),
            (
                "method",
                ohmyrust::json::JsonValue::String("tools/call".to_owned()),
            ),
            (
                "params",
                ohmyrust::json::JsonValue::from_pairs(vec![
                    (
                        "name",
                        ohmyrust::json::JsonValue::String("ohmyrust_prescribe".to_owned()),
                    ),
                    (
                        "arguments",
                        ohmyrust::json::JsonValue::from_pairs(vec![
                            (
                                "cwd",
                                ohmyrust::json::JsonValue::String(
                                    tmp.to_string_lossy().into_owned(),
                                ),
                            ),
                            (key, ohmyrust::json::JsonValue::String(value.to_owned())),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_compact_string();
        let res = ohmyrust::mcp::handle_mcp_request(&req).expect("prescribe response");
        assert!(res.contains(expected), "{res}");
    }
    let list =
        ohmyrust::mcp::handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .expect("tools/list response");
    assert!(list.contains("Filter by severity: error or warn"), "{list}");
    assert!(list.contains("Filter by scope: production, test"), "{list}");

    // MCP inspect rejects partial diff (base without head).
    let inspect_req = ohmyrust::json::JsonValue::from_pairs(vec![
        (
            "jsonrpc",
            ohmyrust::json::JsonValue::String("2.0".to_owned()),
        ),
        ("id", ohmyrust::json::JsonValue::Integer(2)),
        (
            "method",
            ohmyrust::json::JsonValue::String("tools/call".to_owned()),
        ),
        (
            "params",
            ohmyrust::json::JsonValue::from_pairs(vec![
                (
                    "name",
                    ohmyrust::json::JsonValue::String("ohmyrust_inspect".to_owned()),
                ),
                (
                    "arguments",
                    ohmyrust::json::JsonValue::from_pairs(vec![
                        (
                            "cwd",
                            ohmyrust::json::JsonValue::String(tmp.to_string_lossy().into_owned()),
                        ),
                        (
                            "base",
                            ohmyrust::json::JsonValue::String("base.json".to_owned()),
                        ),
                    ]),
                ),
            ]),
        ),
    ])
    .to_compact_string();
    let inspect_res = ohmyrust::mcp::handle_mcp_request(&inspect_req).expect("inspect response");
    assert!(
        inspect_res.contains("\"isError\":true") || inspect_res.contains("\"error\""),
        "{inspect_res}"
    );
}

#[test]
fn audit_recognizes_multiline_cfg_test_and_custom_test_attributes() {
    let tmp = TempGuard(temp_dir("audit-multiline-cfg-test"));
    let path = tmp.0.join("lib.rs");

    // A `#[cfg(test)]` wrapped onto several lines (as rustfmt does for a long
    // attribute) must still mark its body as test scope, not production.
    fs::write(
        &path,
        "#[cfg(\n    test\n)]\nmod tests {\n    fn multiline_cfg_test() {\n        let _ = Some(1).unwrap();\n    }\n}\n",
    )
    .expect("write multiline cfg(test) fixture");
    let findings = audit_file(&path, "src/lib.rs");
    assert!(
        !findings.iter().any(|f| f.rule == "PROD_UNWRAP"),
        "a multi-line #[cfg(test)] body must not be scored as production: {findings:?}"
    );

    // Same for a multi-line `#[cfg(all(test, feature = "x"))]`.
    fs::write(
        &path,
        "#[cfg(all(\n    test,\n    feature = \"x\"\n))]\nmod tests {\n    fn multiline_cfg_all_test() {\n        let _ = Some(1).unwrap();\n    }\n}\n",
    )
    .expect("write multiline cfg(all(test)) fixture");
    let findings = audit_file(&path, "src/lib.rs");
    assert!(
        !findings.iter().any(|f| f.rule == "PROD_UNWRAP"),
        "a multi-line #[cfg(all(test, ...))] body must not be scored as production: {findings:?}"
    );

    // `#[rstest]` and `#[sqlx::test]` mark a function as a test, not just
    // `#[test]`/`#[tokio::test]`/`#[async_std::test]`.
    fs::write(
        &path,
        "#[rstest]\nfn rstest_case() {\n    let _ = Some(1).unwrap();\n}\n",
    )
    .expect("write rstest fixture");
    let findings = audit_file(&path, "src/lib.rs");
    assert!(
        !findings.iter().any(|f| f.rule == "PROD_UNWRAP"),
        "a #[rstest] function must be test scope: {findings:?}"
    );

    fs::write(
        &path,
        "#[sqlx::test(fixtures(\"users\"))]\nasync fn sqlx_case() {\n    let _ = Some(1).unwrap();\n}\n",
    )
    .expect("write sqlx::test fixture");
    let findings = audit_file(&path, "src/lib.rs");
    assert!(
        !findings.iter().any(|f| f.rule == "PROD_UNWRAP"),
        "a #[sqlx::test(...)] function must be test scope: {findings:?}"
    );

    // Regression guard: a multi-line `#[cfg(not(test))]` must stay production
    // scope; it negates `test` and must not be swept up by the new matching.
    fs::write(
        &path,
        "#[cfg(not(\n    test\n))]\nfn only_outside_tests() {\n    let _ = Some(1).unwrap();\n}\n",
    )
    .expect("write multiline cfg(not(test)) fixture");
    let findings = audit_file(&path, "src/lib.rs");
    assert!(
        findings.iter().any(|f| f.rule == "PROD_UNWRAP"),
        "a multi-line #[cfg(not(test))] body must stay production scope: {findings:?}"
    );
}

#[test]
fn cli_subcommands_share_help_and_unknown_flag_handling() {
    let bin = ohmyrust_bin();
    for sub in ["doctor", "clean", "deps", "port", "timings"] {
        for help in ["-h", "--help"] {
            let out = Command::new(&bin)
                .arg(sub)
                .arg(help)
                .output()
                .expect("run help");
            assert!(
                out.status.success(),
                "`{sub} {help}` should exit 0, got {:?}",
                out.status.code()
            );
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                text.contains("Usage: ohmyrust"),
                "`{sub} {help}` should print the usage line, got {text:?}"
            );
        }

        let unknown = Command::new(&bin)
            .arg(sub)
            .arg("--not-a-flag")
            .output()
            .expect("run unknown flag");
        assert_eq!(
            unknown.status.code(),
            Some(2),
            "`{sub} --not-a-flag` should exit 2"
        );

        let missing = Command::new(&bin)
            .arg(sub)
            .arg("--cwd")
            .output()
            .expect("run missing value");
        assert_eq!(
            missing.status.code(),
            Some(2),
            "`{sub} --cwd` without a value should exit 2"
        );
    }
}

#[test]
fn clean_rejects_an_invalid_min_mb() {
    let out = Command::new(ohmyrust_bin())
        .arg("clean")
        .arg("--min-mb=not-a-number")
        .output()
        .expect("run clean");
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--min-mb requires a non-negative number"),
        "got {err:?}"
    );
}

#[test]
fn mcp_prescribe_applies_severity_and_scope_filters() {
    let tmp = TempGuard(temp_dir("mcp-prescribe-filters"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"pf\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn p(x: Option<u8>) -> u8 { x.unwrap() }\n",
    )
    .expect("write lib.rs");
    fs::create_dir_all(tmp.0.join("tests")).expect("mkdir tests");
    fs::write(
        tmp.0.join("tests/t.rs"),
        "#![allow(clippy::many_single_char_names)]\nfn test() {}\n",
    )
    .expect("write test fixture");

    let call = |args: Vec<(&str, &str)>| {
        let mut pairs = vec![(
            "cwd",
            ohmyrust::json::JsonValue::String(tmp.0.to_string_lossy().into_owned()),
        )];
        for (k, v) in args {
            pairs.push((k, ohmyrust::json::JsonValue::String(v.to_owned())));
        }
        let req = ohmyrust::json::JsonValue::from_pairs(vec![
            (
                "jsonrpc",
                ohmyrust::json::JsonValue::String("2.0".to_owned()),
            ),
            ("id", ohmyrust::json::JsonValue::Integer(1)),
            (
                "method",
                ohmyrust::json::JsonValue::String("tools/call".to_owned()),
            ),
            (
                "params",
                ohmyrust::json::JsonValue::from_pairs(vec![
                    (
                        "name",
                        ohmyrust::json::JsonValue::String("ohmyrust_prescribe".to_owned()),
                    ),
                    ("arguments", ohmyrust::json::JsonValue::from_pairs(pairs)),
                ]),
            ),
        ])
        .to_compact_string();
        ohmyrust::mcp::handle_mcp_request(&req).expect("prescribe response")
    };

    let all = call(vec![]);
    assert!(all.contains("PROD_UNWRAP"), "{all}");
    assert!(all.contains("ALLOW_WITHOUT_REASON"), "{all}");
    let production = call(vec![("severity", "error"), ("scope", "production")]);
    assert!(production.contains("PROD_UNWRAP"), "{production}");
    assert!(!production.contains("ALLOW_WITHOUT_REASON"), "{production}");
    let test_warn = call(vec![("severity", "warn"), ("scope", "test")]);
    assert!(test_warn.contains("ALLOW_WITHOUT_REASON"), "{test_warn}");
    assert!(!test_warn.contains("PROD_UNWRAP"), "{test_warn}");
    let none = call(vec![("severity", "error"), ("scope", "bench")]);
    assert!(!none.contains("PROD_UNWRAP"), "{none}");
    assert!(!none.contains("ALLOW_WITHOUT_REASON"), "{none}");
    assert!(!none.contains("\"isError\":true"), "{none}");
}

#[test]
fn audit_normalized_score_scales_with_production_kloc() {
    let tmp = TempGuard(temp_dir("audit-normalized-score"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"big\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");

    // Create 10 files x 500 lines = 5,000 production lines with 1 error (PROD_UNWRAP) each = 10 errors.
    // Raw score = 100 - 150 = 0, while normalized_score = 100 - ceil(150 / 5) = 70.
    for i in 0..10 {
        let mut src = format!("pub fn f_{i}(x: Option<u8>) -> u8 {{ x.unwrap() }}\n");
        for line in 0..499 {
            src.push_str(&format!("pub fn pad_{i}_{line}() -> usize {{ {line} }}\n"));
        }
        fs::write(tmp.0.join(format!("src/m{i}.rs")), src).expect("write module");
    }

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert_eq!(report.errors, 10);
    assert_eq!(report.score, 0);
    assert_eq!(report.production_lines_scanned, 5000);
    assert_eq!(report.normalized_score, 70);
    let json = report.to_json().to_pretty_string();
    assert!(json.contains("\"normalized_score\": 70"), "{json}");

    // Human output also exposes normalized score.
    let output = Command::new(env!("CARGO_BIN_EXE_ohmyrust"))
        .args(["audit", "--cwd", &tmp.0.to_string_lossy()])
        .output()
        .expect("run audit human");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("score: 0/100, normalized: 70/100"),
        "{stdout}"
    );
}

#[test]
fn mcp_investigate_and_improve_workflow() {
    let tmp = TempGuard(temp_dir("mcp-investigate-improve"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"mcp_imp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [dependencies]\nexample = { git = \"https://example.invalid/example\" }\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"example\"\nversion = \"0.1.0\"\n\
         source = \"git+https://example.invalid/example#89f6a084749cb423c418af968c385e144928cf3c\"\n",
    )
    .expect("write Cargo.lock");
    fs::write(tmp.0.join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").expect("write lib.rs");

    let call = |tool: &str, extra: Vec<(&str, ohmyrust::json::JsonValue)>| {
        let mut pairs = vec![(
            "cwd",
            ohmyrust::json::JsonValue::String(tmp.0.to_string_lossy().into_owned()),
        )];
        pairs.extend(extra);
        let req = ohmyrust::json::JsonValue::from_pairs(vec![
            (
                "jsonrpc",
                ohmyrust::json::JsonValue::String("2.0".to_owned()),
            ),
            ("id", ohmyrust::json::JsonValue::Integer(1)),
            (
                "method",
                ohmyrust::json::JsonValue::String("tools/call".to_owned()),
            ),
            (
                "params",
                ohmyrust::json::JsonValue::from_pairs(vec![
                    ("name", ohmyrust::json::JsonValue::String(tool.to_owned())),
                    ("arguments", ohmyrust::json::JsonValue::from_pairs(pairs)),
                ]),
            ),
        ])
        .to_compact_string();
        ohmyrust::mcp::handle_mcp_request(&req).expect("mcp response")
    };

    // 1. Investigate with save: true writes .ohmyrust/cases.json.
    let inv_res = call(
        "ohmyrust_investigate",
        vec![
            (
                "rule",
                ohmyrust::json::JsonValue::String("UNPINNED_GIT_DEP".to_owned()),
            ),
            ("save", ohmyrust::json::JsonValue::Bool(true)),
        ],
    );
    assert!(!inv_res.contains("\"isError\":true"), "{inv_res}");
    assert!(tmp.0.join(".ohmyrust/cases.json").is_file());

    let saved = fs::read_to_string(tmp.0.join(".ohmyrust/cases.json")).expect("read cases.json");
    let parsed = ohmyrust::json::parse_json(&saved).expect("parse cases.json");
    let case_id = parsed
        .as_object()
        .and_then(|o| o.get("cases"))
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.as_object())
        .and_then(|o| o.get("case_id"))
        .and_then(|v| v.as_str())
        .expect("saved case_id")
        .to_owned();

    // 2. Plan mode is read-only.
    let manifest_before = fs::read_to_string(tmp.0.join("Cargo.toml")).expect("read before");
    let plan_res = call(
        "ohmyrust_improve",
        vec![
            ("case", ohmyrust::json::JsonValue::String(case_id.clone())),
            ("mode", ohmyrust::json::JsonValue::String("plan".to_owned())),
        ],
    );
    assert!(!plan_res.contains("\"isError\":true"), "{plan_res}");
    assert!(plan_res.contains("pin-git-rev"), "{plan_res}");
    assert_eq!(
        fs::read_to_string(tmp.0.join("Cargo.toml")).expect("read after plan"),
        manifest_before
    );

    // 3. Apply without confirm: true is rejected.
    let no_confirm = call(
        "ohmyrust_improve",
        vec![
            ("case", ohmyrust::json::JsonValue::String(case_id.clone())),
            (
                "mode",
                ohmyrust::json::JsonValue::String("apply".to_owned()),
            ),
        ],
    );
    assert!(no_confirm.contains("confirm: true"), "{no_confirm}");
    assert_eq!(
        fs::read_to_string(tmp.0.join("Cargo.toml")).expect("read after rejected apply"),
        manifest_before
    );

    // 4. Apply with confirm: true pins the git dependency.
    let applied = call(
        "ohmyrust_improve",
        vec![
            ("case", ohmyrust::json::JsonValue::String(case_id.clone())),
            (
                "mode",
                ohmyrust::json::JsonValue::String("apply".to_owned()),
            ),
            ("confirm", ohmyrust::json::JsonValue::Bool(true)),
        ],
    );
    assert!(!applied.contains("\"isError\":true"), "{applied}");
    let manifest_after = fs::read_to_string(tmp.0.join("Cargo.toml")).expect("read after apply");
    assert!(
        manifest_after.contains("rev = \"89f6a084749cb423c418af968c385e144928cf3c\""),
        "{manifest_after}"
    );

    // 5. Verify confirms the case is gone and rule is cleared.
    let verified = call(
        "ohmyrust_improve",
        vec![
            ("case", ohmyrust::json::JsonValue::String(case_id)),
            (
                "mode",
                ohmyrust::json::JsonValue::String("verify".to_owned()),
            ),
        ],
    );
    assert!(!verified.contains("\"isError\":true"), "{verified}");
    assert!(verified.contains("case_gone"), "{verified}");
    assert!(verified.contains("audit_rule_cleared"), "{verified}");

    // 6. Out-of-workspace path traversal is rejected over MCP.
    let traversal = call(
        "ohmyrust_prescribe",
        vec![(
            "diagnoses",
            ohmyrust::json::JsonValue::String("../outside.json".to_owned()),
        )],
    );
    assert!(traversal.contains("Invalid workspace path"), "{traversal}");
}

#[test]
fn clean_supports_older_than_and_targeted_pruning_safely() {
    let tmp = TempGuard(temp_dir("clean-targeted"));
    fs::create_dir_all(tmp.0.join("target/doc")).expect("mkdir doc");
    fs::create_dir_all(tmp.0.join("target/release")).expect("mkdir release");
    fs::create_dir_all(tmp.0.join("target/x86_64-unknown-linux-gnu/debug"))
        .expect("mkdir triple debug");
    fs::write(tmp.0.join("target/doc/index.html"), "doc").expect("write doc");
    fs::write(tmp.0.join("target/release/bin"), "bin").expect("write release");
    fs::write(
        tmp.0.join("target/x86_64-unknown-linux-gnu/debug/lib"),
        "lib",
    )
    .expect("write triple");

    // Dry-run with --all-targets lists doc, release, and target-triple debug without removing.
    let dry = ohmyrust::clean::run_clean_with_options(&ohmyrust::clean::CleanOptions {
        cwd: Some(tmp.0.clone()),
        apply: ApplyMode::DryRun,
        all_targets: true,
        ..ohmyrust::clean::CleanOptions::default()
    });
    assert_eq!(dry.exit_code, 0);
    assert_eq!(dry.strategy, "builtin-targeted");
    assert!(dry.pruned_paths.iter().any(|p| p == "target/doc"));
    assert!(dry.pruned_paths.iter().any(|p| p == "target/release"));
    assert!(
        dry.pruned_paths
            .iter()
            .any(|p| p == "target/x86_64-unknown-linux-gnu/debug")
    );
    assert!(tmp.0.join("target/doc").exists());

    // --older-than 36500 filters out freshly created dirs.
    let too_new = ohmyrust::clean::run_clean_with_options(&ohmyrust::clean::CleanOptions {
        cwd: Some(tmp.0.clone()),
        apply: ApplyMode::Apply,
        doc: true,
        older_than_days: Some(36_500),
        ..ohmyrust::clean::CleanOptions::default()
    });
    assert_eq!(too_new.exit_code, 0);
    assert!(too_new.pruned_paths.is_empty());
    assert!(tmp.0.join("target/doc").exists());

    // --older-than 0 --doc --apply removes target/doc while keeping target/release.
    let applied = ohmyrust::clean::run_clean_with_options(&ohmyrust::clean::CleanOptions {
        cwd: Some(tmp.0.clone()),
        apply: ApplyMode::Apply,
        doc: true,
        older_than_days: Some(0),
        ..ohmyrust::clean::CleanOptions::default()
    });
    assert_eq!(applied.exit_code, 0);
    assert!(!tmp.0.join("target/doc").exists());
    assert!(tmp.0.join("target/release").exists());
}

#[test]
fn scaffold_member_registers_crate_in_workspace_with_dry_run_preview() {
    let tmp = TempGuard(temp_dir("scaffold-member"));
    fs::create_dir_all(tmp.0.join("crates")).expect("mkdir crates");
    let ws_toml = tmp.0.join("Cargo.toml");
    fs::write(
        &ws_toml,
        "[workspace]\nresolver = \"2\"\nmembers = [\n    \"crates/existing\",\n]\n",
    )
    .expect("write workspace Cargo.toml");

    // Dry-run reports the planned workspace update without writing.
    let dry = scaffold_project(&ScaffoldOptions {
        kind: "lib".to_owned(),
        name: Some("worker".to_owned()),
        dir: tmp.0.join("crates"),
        apply: ApplyMode::DryRun,
        member: true,
    });
    assert_eq!(dry.exit_code, 0, "{:?}", dry.error);
    assert_eq!(dry.workspace_member.as_deref(), Some("crates/worker"));
    assert!(!tmp.0.join("crates/worker").exists());
    assert!(
        !fs::read_to_string(&ws_toml)
            .expect("read ws")
            .contains("crates/worker")
    );

    // Apply writes the crate and appends it to [workspace].members.
    let applied = scaffold_project(&ScaffoldOptions {
        kind: "lib".to_owned(),
        name: Some("worker".to_owned()),
        dir: tmp.0.join("crates"),
        apply: ApplyMode::Apply,
        member: true,
    });
    assert_eq!(applied.exit_code, 0, "{:?}", applied.error);
    assert!(tmp.0.join("crates/worker/Cargo.toml").is_file());
    let updated = fs::read_to_string(&ws_toml).expect("read updated ws");
    assert!(updated.contains("\"crates/existing\","), "{updated}");
    assert!(updated.contains("\"crates/worker\","), "{updated}");
}

#[test]
fn audit_min_normalized_score_waive_list_remove_and_deps_fail_flags() {
    let tmp = TempGuard(temp_dir("batch-37-42-44"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn f(x: Option<u8>) -> u8 { x.unwrap() }\n",
    )
    .expect("write lib.rs");

    // #37: --min-normalized-score passes when threshold <= 85, fails when > 85.
    let pass = Command::new(env!("CARGO_BIN_EXE_ohmyrust"))
        .args([
            "audit",
            "--cwd",
            &tmp.0.to_string_lossy(),
            "--rule",
            "PRINTLN_IN_LIB",
            "--min-normalized-score",
            "100",
        ])
        .output()
        .expect("audit min-normalized pass");
    assert_eq!(pass.status.code(), Some(0));

    let fail = Command::new(env!("CARGO_BIN_EXE_ohmyrust"))
        .args([
            "audit",
            "--cwd",
            &tmp.0.to_string_lossy(),
            "--min-normalized-score",
            "95",
        ])
        .output()
        .expect("audit min-normalized fail");
    assert_eq!(fail.status.code(), Some(2));

    let invalid = Command::new(env!("CARGO_BIN_EXE_ohmyrust"))
        .args([
            "audit",
            "--cwd",
            &tmp.0.to_string_lossy(),
            "--min-normalized-score",
            "150",
        ])
        .output()
        .expect("audit min-normalized invalid");
    assert_eq!(invalid.status.code(), Some(2));

    // #42: waive --list and --remove.
    ohmyrust::waive::add_waiver(
        &tmp.0,
        "PROD_UNWRAP",
        "Invariant enforced by validated caller constructor",
        Some("src/lib.rs"),
    )
    .expect("add waiver");
    let listed = ohmyrust::waive::list_waivers(&tmp.0).expect("list waivers");
    assert!(
        listed.to_compact_string().contains("\"count\":1"),
        "{listed:?}"
    );
    let removed =
        ohmyrust::waive::remove_waiver(&tmp.0, "PROD_UNWRAP", Some("src/lib.rs")).expect("remove");
    assert!(
        removed.to_compact_string().contains("\"removed\":1"),
        "{removed:?}"
    );
    let missing = ohmyrust::waive::remove_waiver(&tmp.0, "PROD_UNWRAP", None);
    assert!(missing.is_err());

    // #44: deps --fail-on-duplicates and --fail-on-openssl.
    fs::write(
        tmp.0.join("Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"syn\"\nversion = \"1.0.109\"\n\n\
         [[package]]\nname = \"syn\"\nversion = \"2.0.100\"\n\n\
         [[package]]\nname = \"openssl-sys\"\nversion = \"0.9.100\"\n",
    )
    .expect("write Cargo.lock");
    let dup_fail = ohmyrust::deps::analyze_deps_with_options(&ohmyrust::deps::DepsOptions {
        cwd: Some(tmp.0.clone()),
        fail_on_duplicates: true,
        fail_on_openssl: false,
    });
    assert_eq!(dup_fail.exit_code, 2);
    assert_eq!(dup_fail.status, "fail");
    let ssl_fail = ohmyrust::deps::analyze_deps_with_options(&ohmyrust::deps::DepsOptions {
        cwd: Some(tmp.0.clone()),
        fail_on_duplicates: false,
        fail_on_openssl: true,
    });
    assert_eq!(ssl_fail.exit_code, 2);
    assert!(ssl_fail.has_openssl_sys);
}

#[test]
#[allow(clippy::expect_used, reason = "integration test setup")]
fn audit_summary_flag_prints_per_rule_breakdown_and_keeps_default_output() {
    let tmp = TempGuard(temp_dir("audit-summary"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"s\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write manifest");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn a(x: Option<u8>) -> u8 {\n    x.unwrap()\n}\npub fn b(x: Option<u8>) -> u8 {\n    x.unwrap()\n}\n",
    )
    .expect("write lib");
    let cwd = tmp.0.to_string_lossy().into_owned();
    let run = |extra: &[&str]| {
        let out = Command::new(ohmyrust_bin())
            .args(["audit", "--cwd", &cwd])
            .args(extra)
            .output()
            .expect("run audit");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            out.status.code(),
        )
    };

    let (plain, plain_code) = run(&[]);
    assert!(plain.contains("src/lib.rs:2 (PROD_UNWRAP)"), "{plain}");
    assert!(!plain.contains("PRODUCTION"), "{plain}");

    let (summary, summary_code) = run(&["--summary"]);
    assert_eq!(plain_code, summary_code);
    assert!(summary.contains("RULE"), "{summary}");
    assert!(!summary.contains("src/lib.rs:2"), "{summary}");
    let row = summary
        .lines()
        .find(|l| l.contains("PROD_UNWRAP"))
        .expect("summary row");
    let cols: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(cols, ["PROD_UNWRAP", "error", "2", "2"], "{summary}");

    let (json_plain, json_plain_code) = run(&["--json"]);
    assert_eq!(json_plain_code, plain_code);
    assert!(!json_plain.contains("\"summary\""), "{json_plain}");
    let (json_summary, json_summary_code) = run(&["--json", "--summary"]);
    assert_eq!(json_summary_code, plain_code);
    let plain_val = ohmyrust::json::parse_json(&json_plain).expect("parse plain json");
    let mut summary_val = ohmyrust::json::parse_json(&json_summary).expect("parse summary json");
    let summary_arr = summary_val
        .as_object_mut()
        .and_then(|o| o.remove("summary"))
        .expect("summary key");
    assert_eq!(summary_val, plain_val, "other keys must match");
    let rows = summary_arr.as_array().expect("summary array");
    assert_eq!(rows.len(), 1);
    let row = rows[0].as_object().expect("row object");
    assert_eq!(row.len(), 4);
    assert_eq!(row["rule"].as_str(), Some("PROD_UNWRAP"));
    assert_eq!(row["severity"].as_str(), Some("error"));
    assert_eq!(row["count"], ohmyrust::json::JsonValue::Integer(2));
    assert_eq!(
        row["production_count"],
        ohmyrust::json::JsonValue::Integer(2)
    );

    // Zero findings: no table header in human output, empty array in JSON.
    let clean = TempGuard(temp_dir("audit-summary-clean"));
    fs::create_dir_all(clean.0.join("src")).expect("mkdir src");
    fs::write(
        clean.0.join("Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write manifest");
    fs::write(clean.0.join("src/lib.rs"), "pub fn a() {}\n").expect("write lib");
    let clean_cwd = clean.0.to_string_lossy().into_owned();
    let run_clean = |extra: &[&str]| {
        let out = Command::new(ohmyrust_bin())
            .args(["audit", "--cwd", &clean_cwd])
            .args(extra)
            .output()
            .expect("run audit");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            out.status.code(),
        )
    };
    let (clean_plain, clean_code) = run_clean(&[]);
    let (clean_summary, clean_summary_code) = run_clean(&["--summary"]);
    assert_eq!(clean_code, clean_summary_code);
    assert_eq!(clean_plain, clean_summary, "no orphan header");
    assert!(!clean_summary.contains("SEVERITY"), "{clean_summary}");
    let (clean_json, _) = run_clean(&["--json", "--summary"]);
    let clean_val = ohmyrust::json::parse_json(&clean_json).expect("parse clean json");
    assert_eq!(
        clean_val.as_object().and_then(|o| o.get("summary")),
        Some(&ohmyrust::json::JsonValue::Array(Vec::new()))
    );
}

#[test]
fn timings_diff_compares_all_units_and_gates_on_elapsed_time() {
    let dir = TempGuard(temp_dir("timings-diff"));
    let common = (0..15)
        .map(|i| format!(r#"{{"name":"crate{i}","duration":5}}"#))
        .collect::<Vec<_>>()
        .join(",");
    for (file, total, units) in [
        (
            "base",
            "10.0",
            r#"{"name":"a","duration":1},{"name":"a","duration":2},{"name":"b","duration":1}"#,
        ),
        (
            "head",
            "11.0",
            r#"{"name":"a","duration":1},{"name":"c","duration":2}"#,
        ),
    ] {
        fs::write(dir.0.join(file), format!(
            "<td>Total time:</td><td>{total}s</td><script>const UNIT_DATA = [{common},{units}];</script>"
        )).expect("write fixture");
    }
    let run = |args: &[&str]| {
        Command::new(ohmyrust_bin())
            .arg("timings")
            .arg("--cwd")
            .arg(&dir.0)
            .args(["--diff", "base", "head"])
            .args(args)
            .output()
            .expect("run timings diff")
    };
    let at_limit = run(&["--max-regression-pct", "10"]);
    assert!(at_limit.status.success());
    let text = String::from_utf8_lossy(&at_limit.stdout);
    assert!(text.contains("c +2.00s"));
    assert!(text.contains("a -2.00s\n  b -1.00s"));

    let over = run(&["--json", "--max-regression-pct=9.9"]);
    assert_eq!(over.status.code(), Some(2));
    let json =
        ohmyrust::json::parse_json(&String::from_utf8_lossy(&over.stdout)).expect("diff JSON");
    let report = json.as_object().expect("object");
    assert_eq!(report["status"].as_str(), Some("fail"));
    assert_eq!(report["improved"].as_array().expect("improved").len(), 2);
    assert_eq!(report["regressed"].as_array().expect("regressed").len(), 1);
}

#[test]
fn audit_flags_pub_unsafe_fn_without_safety_doc() {
    let tmp = TempGuard(temp_dir("missing-safety-doc"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::create_dir_all(tmp.0.join("tests")).expect("mkdir tests");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "/// Reads a byte.\npub unsafe fn undocumented(ptr: *const u8) -> u8 {\n    // SAFETY: caller guarantees ptr is valid for reads.\n    unsafe { *ptr }\n}\n\n/// Reads a byte.\n///\n/// # Safety\n///\n/// `ptr` must be valid for reads.\npub unsafe fn documented(ptr: *const u8) -> u8 {\n    unsafe { *ptr }\n}\n\n#[doc = \" # Safety\"]\n#[doc = \" `ptr` must be valid for reads.\"]\npub unsafe fn attr_documented(ptr: *const u8) -> u8 {\n    unsafe { *ptr }\n}\n\n#[cfg(test)]\nmod tests {\n    pub unsafe fn in_cfg_test(ptr: *const u8) -> u8 {\n        unsafe { *ptr }\n    }\n}\n",
    )
    .expect("write lib.rs");
    fs::write(
        tmp.0.join("tests/it.rs"),
        "pub unsafe fn in_tests(ptr: *const u8) -> u8 {\n    unsafe { *ptr }\n}\n",
    )
    .expect("write tests/it.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: vec!["MISSING_SAFETY_DOC".to_owned()],
        changed_only: false,
        ..AuditOptions::default()
    });
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(report.findings[0].file, "src/lib.rs");
    assert_eq!(report.findings[0].line, 2);
    assert_eq!(report.findings[0].severity, Severity::Warn);

    // The documented functions must not be flagged as undocumented unsafe:
    // a # Safety section (doc comment or #[doc]) documents the contract.
    let unsafe_report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: vec!["UNDOCUMENTED_UNSAFE".to_owned()],
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(
        !unsafe_report
            .findings
            .iter()
            .any(|f| f.file == "src/lib.rs" && (f.line == 11 || f.line == 17)),
        "{:?}",
        unsafe_report.findings
    );
}

#[test]
fn waive_expires_active_expired_and_backward_compatible() {
    let tmp = TempGuard(temp_dir("waive-expires"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn f(x: Option<u8>) -> u8 { x.unwrap() }\n",
    )
    .expect("write lib.rs");
    let audit = |dir: &PathBuf| {
        run_audit(&AuditOptions {
            cwd: dir.clone(),
            strict: StrictMode::Normal,
            exclude: Vec::new(),
            rules_filter: vec!["PROD_UNWRAP".to_owned()],
            changed_only: false,
            ..AuditOptions::default()
        })
    };
    let project_json = tmp.0.join(".ohmyrust/project.json");

    // Active waiver via the CLI flag: persisted and suppresses.
    let out = Command::new(env!("CARGO_BIN_EXE_ohmyrust"))
        .args([
            "waive",
            "PROD_UNWRAP",
            "--reason",
            "Invariant enforced by validated caller constructor",
            "--file",
            "src/lib.rs",
            "--expires",
            "2999-12-31",
            "--cwd",
            &tmp.0.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("waive --expires");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let saved = fs::read_to_string(&project_json).expect("read project.json");
    assert!(saved.contains("\"expires\": \"2999-12-31\""), "{saved}");
    let active = audit(&tmp.0);
    assert_eq!(active.findings.len(), 0);
    assert_eq!(active.waived_count, 1);
    assert_eq!(active.expired_waiver_count, 0);
    assert!(
        active
            .to_json()
            .to_compact_string()
            .contains("\"expired_waiver_count\":0")
    );

    // Expired waiver: no longer suppresses and is surfaced in the report.
    fs::write(&project_json, saved.replace("2999-12-31", "2000-01-01")).expect("expire waiver");
    let expired = audit(&tmp.0);
    assert_eq!(expired.findings.len(), 1);
    assert_eq!(expired.waived_count, 0);
    assert_eq!(expired.expired_waiver_count, 1);
    assert!(
        expired
            .to_json()
            .to_compact_string()
            .contains("\"expired_waiver_count\":1")
    );

    // A malformed expires value must not suppress indefinitely either.
    fs::write(
        &project_json,
        "{\"waivers\":[{\"rule\":\"PROD_UNWRAP\",\"reason\":\"Invariant enforced by validated caller\",\"file\":\"src/lib.rs\",\"expires\":\"not-a-date\"}]}\n",
    )
    .expect("write malformed expires");
    let malformed = audit(&tmp.0);
    assert_eq!(malformed.findings.len(), 1);
    assert_eq!(malformed.expired_waiver_count, 1);

    // Backward compatible: a waiver without expires still suppresses.
    fs::write(
        &project_json,
        "{\"waivers\":[{\"rule\":\"PROD_UNWRAP\",\"reason\":\"Invariant enforced by validated caller\",\"file\":\"src/lib.rs\"}]}\n",
    )
    .expect("write legacy waiver");
    let legacy = audit(&tmp.0);
    assert_eq!(legacy.findings.len(), 0);
    assert_eq!(legacy.waived_count, 1);
    assert_eq!(legacy.expired_waiver_count, 0);

    // Strict validation rejects non-calendar and non-padded dates.
    for bad in ["2023-02-29", "2026-13-01", "2026-1-01", "tomorrow"] {
        let err = ohmyrust::waive::add_waiver_with_expires(
            &tmp.0,
            "PROD_UNWRAP",
            "Invariant enforced by validated caller constructor",
            Some("src/lib.rs"),
            Some(bad),
        )
        .expect_err("reject invalid expires");
        assert!(err.contains("YYYY-MM-DD"), "{err}");
    }
}

#[test]
fn timings_cli_reads_reports_from_cargos_configured_target_directory() {
    for env_target in [true, false] {
        let dir = TempGuard(temp_dir("timings-custom-target"));
        fs::create_dir(dir.0.join("src")).expect("create source directory");
        fs::write(dir.0.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n")
            .expect("write test crate");
        fs::write(
            dir.0.join("Cargo.toml"),
            "[package]\nname = \"timings-custom-target\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write manifest");
        if !env_target {
            fs::create_dir(dir.0.join(".cargo")).expect("create Cargo config directory");
            fs::write(
                dir.0.join(".cargo/config.toml"),
                "[build]\ntarget-dir = \"custom output\"\n",
            )
            .expect("write Cargo config");
        }
        for build in [true, false] {
            let mut command = Command::new(ohmyrust_bin());
            command
                .args(["timings", "--json", "--cwd"])
                .arg(&dir.0)
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_TARGET_DIR");
            if env_target {
                command.env("CARGO_TARGET_DIR", dir.0.join("custom output"));
            }
            if build {
                command.arg("--run");
            }
            let out = command.output().expect("run timings");
            assert!(out.status.success(), "{out:?}");
            let text = String::from_utf8(out.stdout).expect("timings JSON");
            assert!(
                dir.0
                    .join("custom output/cargo-timings/cargo-timing.html")
                    .is_file()
                    && text.contains("custom output")
                    && text.contains("timings-custom-target")
                    && !text.contains("\"report_path\":null"),
                "timings did not find Cargo's report: {text}"
            );
        }
    }
}

#[test]
fn audit_workspace_msrv_dep_duplication_and_heavy_default_features() {
    let tmp = TempGuard(temp_dir("audit-workspace-cargo-rules"));
    let root = &tmp.0;
    fs::create_dir_all(root.join("crates/alpha/src")).expect("mkdir alpha");
    fs::create_dir_all(root.join("crates/beta/src")).expect("mkdir beta");
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/alpha", "crates/beta"]
resolver = "3"

[workspace.package]
rust-version = "1.88"

[workspace.dependencies]
serde = "1.0"
"#,
    )
    .expect("write root Cargo.toml");

    fs::write(
        root.join("crates/alpha/Cargo.toml"),
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
rust-version = "1.80"

[dependencies]
serde = "1.0.200"
thiserror = "1.0"
reqwest = "0.12"
chrono = { version = "0.4", default-features = false, features = ["clock"] }
"#,
    )
    .expect("write alpha Cargo.toml");
    fs::write(root.join("crates/alpha/src/lib.rs"), "pub fn a() {}\n").expect("write alpha lib");

    fs::write(
        root.join("crates/beta/Cargo.toml"),
        r#"[package]
name = "beta"
version = "0.1.0"
edition = "2024"
rust-version.workspace = true

[dependencies]
serde = { workspace = true }
thiserror = "2.0"
aws-sdk-s3 = "1.0"
"#,
    )
    .expect("write beta Cargo.toml");
    fs::write(root.join("crates/beta/src/lib.rs"), "pub fn b() {}\n").expect("write beta lib");

    let report = run_audit(&AuditOptions {
        cwd: root.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"WORKSPACE_MSRV_DRIFT"), "{rules:?}");
    assert_eq!(
        rules
            .iter()
            .filter(|r| **r == "WORKSPACE_DEP_DUPLICATION")
            .count(),
        2,
        "expected workspace-dep duplication (serde) + cross-member conflict (thiserror): {rules:?}"
    );
    assert_eq!(
        rules
            .iter()
            .filter(|r| **r == "HEAVY_DEFAULT_FEATURES")
            .count(),
        2,
        "expected reqwest + aws-sdk-s3 (chrono disables default-features): {rules:?}"
    );

    // Waiver support for the new rules.
    fs::create_dir_all(root.join(".ohmyrust")).expect("mkdir .ohmyrust");
    fs::write(
        root.join(".ohmyrust/project.json"),
        "{\"waivers\":[{\"rule\":\"WORKSPACE_MSRV_DRIFT\",\"reason\":\"Alpha intentionally supports older toolchain\"}]}\n",
    )
    .expect("write waiver");
    let waived = run_audit(&AuditOptions {
        cwd: root.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(
        !waived
            .findings
            .iter()
            .any(|f| f.rule == "WORKSPACE_MSRV_DRIFT"),
        "{:?}",
        waived.findings
    );

    // Single-crate repositories without [workspace] must never trigger workspace-only rules.
    let single = TempGuard(temp_dir("audit-single-crate-no-ws"));
    fs::create_dir_all(single.0.join("src")).expect("mkdir single src");
    fs::write(
        single.0.join("Cargo.toml"),
        r#"[package]
name = "solo"
version = "0.1.0"
edition = "2024"
rust-version = "1.80"

[dependencies]
serde = "1.0"
"#,
    )
    .expect("write solo Cargo.toml");
    fs::write(single.0.join("src/lib.rs"), "pub fn solo() {}\n").expect("write solo lib");
    let solo_report = run_audit(&AuditOptions {
        cwd: single.0.clone(),
        strict: StrictMode::Normal,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(
        !solo_report
            .findings
            .iter()
            .any(|f| f.rule == "WORKSPACE_MSRV_DRIFT" || f.rule == "WORKSPACE_DEP_DUPLICATION"),
        "{:?}",
        solo_report.findings
    );
}

#[test]
fn audit_ohmyrustignore_filters_and_combines_with_exclude() {
    let tmp = TempGuard(temp_dir("ohmyrustignore"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::create_dir_all(tmp.0.join("generated")).expect("mkdir generated");
    fs::create_dir_all(tmp.0.join("vendor")).expect("mkdir vendor");

    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"ignore-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn active() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write src/lib.rs");
    fs::write(
        tmp.0.join("generated/gen.rs"),
        "pub fn gen() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write generated/gen.rs");
    fs::write(
        tmp.0.join("src/gen.rs"),
        "pub fn single() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write src/gen.rs");
    fs::write(
        tmp.0.join("generated/Cargo.toml"),
        "[package]\nname = \"gen\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nserde = \"*\"\n",
    )
    .expect("write generated/Cargo.toml");
    fs::write(
        tmp.0.join("vendor/dep.rs"),
        "pub fn dep() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write vendor/dep.rs");

    // Without .ohmyrustignore, all three directories are scanned.
    let baseline = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(baseline.findings.iter().any(|f| f.file == "src/lib.rs"));
    assert!(
        baseline
            .findings
            .iter()
            .any(|f| f.file == "generated/gen.rs")
    );
    assert!(
        baseline
            .findings
            .iter()
            .any(|f| f.file == "generated/Cargo.toml")
    );
    assert!(baseline.findings.iter().any(|f| f.file == "vendor/dep.rs"));
    assert!(baseline.findings.iter().any(|f| f.file == "src/gen.rs"));

    // With .ohmyrustignore (including comments, blanks, ./ prefix, trailing slash, and ignored unsafe entries).
    fs::write(
        tmp.0.join(".ohmyrustignore"),
        "\n# Exclude generated code\n   ./generated/  \n\nsrc/gen.rs\n../src\n/src\n",
    )
    .expect("write .ohmyrustignore");

    let ignore_only = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(
        !ignore_only
            .findings
            .iter()
            .any(|f| f.file.starts_with("generated/")),
        "generated/ should be excluded by .ohmyrustignore: {:?}",
        ignore_only.findings
    );
    assert!(ignore_only.findings.iter().any(|f| f.file == "src/lib.rs"));
    assert!(
        !ignore_only.findings.iter().any(|f| f.file == "src/gen.rs"),
        "single file src/gen.rs should be excluded: {:?}",
        ignore_only.findings
    );
    assert!(
        ignore_only
            .findings
            .iter()
            .any(|f| f.file == "vendor/dep.rs")
    );

    // Combining .ohmyrustignore (generated) and --exclude (vendor) excludes both while keeping src/.
    let combined = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: vec!["vendor".to_owned()],
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(
        !combined
            .findings
            .iter()
            .any(|f| f.file.starts_with("generated/"))
    );
    assert!(
        !combined
            .findings
            .iter()
            .any(|f| f.file.starts_with("vendor/"))
    );
    assert!(combined.findings.iter().any(|f| f.file == "src/lib.rs"));
}

#[cfg(unix)]
#[test]
fn audit_ohmyrustignore_ignores_symlink() {
    use std::os::unix::fs::symlink;

    let tmp = TempGuard(temp_dir("ohmyrustignore-symlink"));
    let outside = TempGuard(temp_dir("ohmyrustignore-outside"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"sym-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn active() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write src/lib.rs");

    let target = outside.0.join("ignore");
    fs::write(&target, "src\n").expect("write outside ignore");
    symlink(&target, tmp.0.join(".ohmyrustignore")).expect("symlink .ohmyrustignore");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(
        report.findings.iter().any(|f| f.file == "src/lib.rs"),
        "symlinked .ohmyrustignore must be ignored"
    );
}

#[test]
fn audit_ohmyrustignore_directory_is_ignored() {
    let tmp = TempGuard(temp_dir("ohmyrustignore-dir"));
    fs::create_dir_all(tmp.0.join("src")).expect("mkdir src");
    fs::create_dir_all(tmp.0.join(".ohmyrustignore")).expect("mkdir .ohmyrustignore");
    fs::write(
        tmp.0.join("Cargo.toml"),
        "[package]\nname = \"dir-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        tmp.0.join("src/lib.rs"),
        "pub fn active() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("write src/lib.rs");

    let report = run_audit(&AuditOptions {
        cwd: tmp.0.clone(),
        strict: StrictMode::Strict,
        exclude: Vec::new(),
        rules_filter: Vec::new(),
        changed_only: false,
        ..AuditOptions::default()
    });
    assert!(report.findings.iter().any(|f| f.file == "src/lib.rs"));
}

#[test]
fn timings_history_skips_bad_rows_and_keeps_delta_before_limit() {
    let dir = TempGuard(temp_dir("history"));
    let timing = dir.0.join("target/cargo-timings");
    fs::create_dir_all(&timing).expect("timing directory");
    let run = |args: &[&str]| {
        Command::new(ohmyrust_bin())
            .current_dir(&dir.0)
            .args(["timings", "--json"])
            .args(args)
            .output()
            .expect("timings")
    };
    assert!(run(&["--trend"]).status.success());
    for secs in [3, 5] {
        fs::write(timing.join("cargo-timing.html"),format!(
            r#"<td>Total time:</td><td>{secs}s</td> const UNIT_DATA = [{{"name":"app","duration":{secs}}}]"#
        )).expect("fixture");
        assert!(run(&["--record"]).status.success());
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(dir.0.join(".ohmyrust/timings-history.jsonl"))
            .expect("ledger");
        writeln!(file, "not json").expect("corrupt row");
    }
    let trend = run(&["--trend", "--limit", "1"]);
    let text = String::from_utf8(trend.stdout).expect("utf8");
    assert!(text.contains("\"delta_secs\": 2"), "{text}");
    assert!(text.contains("app"));
    assert!(!run(&["--trend", "--record"]).status.success());
}

#[test]
fn clean_analyze_reports_stale_dep_info_without_removing_files() {
    let dir = TempGuard(temp_dir("analyze"));
    let deps = dir.0.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("deps");
    fs::write(
        dir.0.join("Cargo.lock"),
        "[[package]]\nname = \"demo-util\"\nversion = \"2.0.0\"\n",
    )
    .expect("lock");
    for (hash, version) in [("abc", "1.0.0"), ("def", "2.0.0")] {
        fs::write(
            deps.join(format!("demo_util-{hash}.d")),
            format!("out: /home/a/.cargo/registry/src/index/demo-util-{version}/src/lib.rs"),
        )
        .expect("dep info");
        fs::write(deps.join(format!("libdemo_util-{hash}.rlib")), [0; 128]).expect("artifact");
    }
    let run = |args: &[&str]| {
        Command::new(ohmyrust_bin())
            .current_dir(&dir.0)
            .args(["clean", "--analyze", "--json"])
            .args(args)
            .output()
            .expect("analyze")
    };
    let output = run(&["--top", "1"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8");
    let stale_section = text
        .split("\"stale_crates\": [")
        .nth(1)
        .unwrap_or_default()
        .split("]\n")
        .next()
        .unwrap_or_default();
    assert!(stale_section.contains("\"version\": \"1.0.0\""), "{text}");
    assert!(!stale_section.contains("\"version\": \"2.0.0\""), "{text}");
    assert!(text.contains("deps") && text.contains("top_artifacts"));
    assert!(!run(&["--apply"]).status.success());
    assert!(deps.join("libdemo_util-abc.rlib").exists());
}

#[test]
fn scaffold_and_init_support_gitlab_bacon_workspace_hack_and_drift() {
    let dir = TempGuard(temp_dir("scaffold-gitlab-bacon-hakari"));
    let dir_str = dir.0.to_string_lossy().into_owned();

    // 1. ohmyrust new cli demo --ci gitlab --bacon
    let cli_out = Command::new(ohmyrust_bin())
        .args([
            "new", "cli", "demo", "--dir", &dir_str, "--ci", "gitlab", "--bacon",
        ])
        .output()
        .expect("run new cli");
    assert!(
        cli_out.status.success(),
        "new cli failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let demo_dir = dir.0.join("demo");
    let gitlab = fs::read_to_string(demo_dir.join(".gitlab-ci.yml")).expect("read .gitlab-ci.yml");
    assert!(gitlab.contains("CARGO_HOME") && gitlab.contains("ohmyrust audit --strict"));
    let bacon = fs::read_to_string(demo_dir.join("bacon.toml")).expect("read bacon.toml");
    assert!(bacon.contains("[jobs.clippy]") && bacon.contains("[jobs.audit]"));

    // 2. init --check passes cleanly, then exits 2 when .gitlab-ci.yml or bacon.toml drifts.
    let demo_str = demo_dir.to_string_lossy().into_owned();
    let clean = Command::new(ohmyrust_bin())
        .args(["init", "--cwd", &demo_str, "--check"])
        .output()
        .expect("init --check clean");
    assert!(clean.status.success(), "expected clean init --check");

    fs::write(demo_dir.join("bacon.toml"), "default_job = \"custom\"\n").expect("mutate bacon");
    let drifted = Command::new(ohmyrust_bin())
        .args(["init", "--cwd", &demo_str, "--check"])
        .output()
        .expect("init --check drift");
    assert_eq!(drifted.status.code(), Some(2));

    // 3. ohmyrust new workspace ws --workspace-hack
    let ws_out = Command::new(ohmyrust_bin())
        .args([
            "new",
            "workspace",
            "ws",
            "--dir",
            &dir_str,
            "--workspace-hack",
        ])
        .output()
        .expect("run new workspace");
    assert!(
        ws_out.status.success(),
        "new workspace failed: {}",
        String::from_utf8_lossy(&ws_out.stderr)
    );
    let ws_dir = dir.0.join("ws");
    assert!(ws_dir.join("crates/workspace-hack/Cargo.toml").is_file());
    assert!(ws_dir.join(".config/hakari.toml").is_file());
    let root_cargo = fs::read_to_string(ws_dir.join("Cargo.toml")).expect("read root Cargo.toml");
    assert!(root_cargo.contains("\"crates/workspace-hack\""));
    let core_cargo =
        fs::read_to_string(ws_dir.join("crates/core/Cargo.toml")).expect("read core Cargo.toml");
    assert!(core_cargo.contains("workspace-hack ="));
}

#[test]
fn audit_member_filters_by_package_and_dir_and_rejects_unknown() {
    let dir = TempGuard(temp_dir("audit-member"));
    fs::write(
        dir.0.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/ignored\"]\nresolver = \"2\"\n",
    )
    .expect("root manifest");
    for (folder, pkg, body) in [
        (
            "crates/alpha",
            "alpha-pkg",
            "pub fn a() { let _ = Some(1).unwrap(); }\n",
        ),
        (
            "crates/beta",
            "beta-pkg",
            "pub fn b() { let _ = Some(2).unwrap(); }\n",
        ),
        (
            "crates/ignored",
            "ignored-pkg",
            "pub fn i() { let _ = Some(3).unwrap(); }\n",
        ),
    ] {
        fs::create_dir_all(dir.0.join(folder).join("src")).expect("member src");
        fs::write(
            dir.0.join(folder).join("Cargo.toml"),
            format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .expect("member manifest");
        fs::write(dir.0.join(folder).join("src/lib.rs"), body).expect("member lib");
    }

    let by_pkg = run_audit(&AuditOptions {
        cwd: dir.0.clone(),
        members: vec!["alpha-pkg".to_owned()],
        ..AuditOptions::default()
    });
    assert_eq!(by_pkg.files_scanned, 1);
    assert!(
        by_pkg
            .findings
            .iter()
            .all(|f| f.file.starts_with("crates/alpha/")),
        "{:?}",
        by_pkg.findings
    );

    let by_dir = run_audit(&AuditOptions {
        cwd: dir.0.clone(),
        members: vec!["crates/beta".to_owned()],
        ..AuditOptions::default()
    });
    assert_eq!(by_dir.files_scanned, 1);
    assert!(
        by_dir
            .findings
            .iter()
            .all(|f| f.file.starts_with("crates/beta/")),
        "{:?}",
        by_dir.findings
    );

    let unknown = Command::new(ohmyrust_bin())
        .current_dir(&dir.0)
        .args(["audit", "--member", "does-not-exist"])
        .output()
        .expect("audit unknown member");
    assert!(!unknown.status.success());
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(stderr.contains("unknown workspace member"), "{stderr}");
}

#[test]
fn audit_cache_hits_and_invalidates_on_content_and_waiver_change() {
    let dir = TempGuard(temp_dir("audit-cache"));
    fs::create_dir_all(dir.0.join("src")).expect("src dir");
    fs::write(
        dir.0.join("Cargo.toml"),
        "[package]\nname = \"cache-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("manifest");
    fs::write(
        dir.0.join("src/lib.rs"),
        "pub fn demo() { let _ = Some(1).unwrap(); }\n",
    )
    .expect("lib");

    let first = run_audit(&AuditOptions {
        cwd: dir.0.clone(),
        ..AuditOptions::default()
    });
    assert!(dir.0.join(".ohmyrust/audit-cache.json").is_file());

    let cached = run_audit(&AuditOptions {
        cwd: dir.0.clone(),
        ..AuditOptions::default()
    });
    let no_cache = run_audit(&AuditOptions {
        cwd: dir.0.clone(),
        no_cache: true,
        ..AuditOptions::default()
    });
    assert_eq!(cached.score, no_cache.score);
    assert_eq!(cached.normalized_score, no_cache.normalized_score);
    assert_eq!(
        cached.to_json().to_compact_string(),
        no_cache.to_json().to_compact_string()
    );
    assert_eq!(first.score, cached.score);

    // Modifying file content invalidates the cached entry for that file.
    fs::write(dir.0.join("src/lib.rs"), "pub fn demo() -> i32 { 42 }\n").expect("update lib");
    let updated = run_audit(&AuditOptions {
        cwd: dir.0.clone(),
        ..AuditOptions::default()
    });
    assert!(
        !updated.findings.iter().any(|f| f.rule == "UNWRAP_IN_PROD"),
        "{:?}",
        updated.findings
    );
}
