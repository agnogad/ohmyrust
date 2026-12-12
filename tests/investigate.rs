#![allow(clippy::unwrap_used, reason = "integration test helpers")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ohmyrust::json::{JsonValue, parse_json};

struct Project(PathBuf);

impl Project {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "ohmyrust-case-{}-{time}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        let project = Self(root);
        project.write(
            "Cargo.toml",
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        project
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn call(&self, command: &str, args: &[&str]) -> (i32, JsonValue) {
        let result = self.output(command, args);
        let stdout = String::from_utf8(result.stdout).unwrap();
        let parsed = parse_json(&stdout);
        assert!(
            parsed.is_ok(),
            "not a single JSON document: {stdout}\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
        (result.status.code().unwrap(), parsed.unwrap())
    }

    fn output(&self, command: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ohmyrust"))
            .current_dir(&self.0)
            .arg(command)
            .args(args)
            .arg("--json")
            .output()
            .unwrap()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

fn field<'a>(value: &'a JsonValue, key: &str) -> &'a JsonValue {
    let field = value.as_object().unwrap().get(key);
    assert!(field.is_some(), "missing {key}: {value:?}");
    field.unwrap()
}

fn string<'a>(value: &'a JsonValue, key: &str) -> &'a str {
    field(value, key).as_str().unwrap()
}

fn one<'a>(value: &'a JsonValue, key: &str) -> &'a JsonValue {
    let array = field(value, key).as_array().unwrap();
    assert_eq!(array.len(), 1, "{array:?}");
    &array[0]
}

fn from_rule(project: &Project, rule: &str, extra: &[&str]) -> JsonValue {
    let args = [&["--rule", rule][..], extra].concat();
    let (code, value) = project.call("investigate", &args);
    assert_eq!(code, 0, "{value:?}");
    one(&value, "cases").clone()
}

#[test]
fn ids_survive_line_shifts_but_snapshot_hashes_do_not() {
    let project = Project::new();
    let source = "fn foo() {\n    let _value = Some(42).unwrap();\n}\n";
    project.write("src/lib.rs", source);
    let before = from_rule(&project, "PROD_UNWRAP", &["--context", "1"]);
    assert!(!project.0.join(".ohmyrust").exists());
    project.write("src/lib.rs", &format!("// 신규\n\n{source}"));
    let after = from_rule(&project, "PROD_UNWRAP", &["--save", "--context=0"]);
    assert_eq!(string(&before, "case_id"), string(&after, "case_id"));
    let before = field(&before, "finding");
    let finding = field(&after, "finding");
    assert_ne!(
        string(before, "source_hash"),
        string(finding, "source_hash")
    );
    assert_eq!(
        field(one(finding, "evidence"), "line"),
        &JsonValue::Integer(4)
    );
    assert_eq!(string(finding, "scope"), "production");
    assert!(project.0.join(".ohmyrust/cases.json").is_file());
    let (code, errors) = project.call("investigate", &["--scope", "unknown"]);
    assert_eq!(code, 2);
    assert!(string(&errors, "error").contains("scope"));
}

#[test]
fn identical_matches_are_grouped_and_secrets_are_not_excerpts() {
    let project = Project::new();
    project.write(
        "src/lib.rs",
        "fn foo() {\n    work().unwrap();\n    work().unwrap();\n}\n",
    );
    let case = from_rule(&project, "PROD_UNWRAP", &[]);
    assert_eq!(
        field(field(&case, "finding"), "locations")
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let secret = ["gh", "p_0123456789012345678901"].concat();
    project.write(
        "src/lib.rs",
        &format!("const FIXTURE: &str = {secret:?};\nfn foo() {{ work().unwrap(); }}\n"),
    );
    for rule in ["PROD_UNWRAP", "HARDCODED_SECRET"] {
        let case = from_rule(&project, rule, &[]);
        assert!(case.to_compact_string().contains("[redacted:"));
        assert!(!case.to_compact_string().contains(&secret));
    }
}

#[test]
fn non_production_cases_are_filtered_or_triaged() {
    let project = Project::new();
    project.write(
        "examples/demo.rs",
        "fn demo(p: *const u32) { let _n = unsafe { *p }; }\n",
    );
    let (code, prod) = project.call("investigate", &["--rule", "UNDOCUMENTED_UNSAFE"]);
    assert_eq!(code, 0);
    assert!(field(&prod, "cases").as_array().unwrap().is_empty());
    let case = from_rule(&project, "UNDOCUMENTED_UNSAFE", &["--scope", "all"]);
    assert_eq!(string(field(&case, "finding"), "scope"), "example");
    let (code, plan) = project.call("prescribe", &["--case", string(&case, "case_id")]);
    assert_eq!(code, 0);
    let prescription = one(one(&plan, "cases"), "prescriptions");
    assert_eq!(string(prescription, "apply_mode"), "triage_only");
    assert_eq!(field(prescription, "priority"), &JsonValue::Integer(0));
}

#[test]
fn agent_fields_cannot_replace_facts_or_request_execution() {
    let project = Project::new();
    project.write("src/lib.rs", "fn foo() { work().unwrap(); }\n");
    let case = from_rule(&project, "PROD_UNWRAP", &[]);
    let id = string(&case, "case_id");
    let hash = string(field(&case, "finding"), "source_hash");
    project.write("diagnoses.json", &format!(r#"{{"schema_version":1,"diagnoses":[{{"case_id":"{id}","source_hash":"{hash}","diagnosis":{{"status":"false_positive","confidence":0.9,"evidence_refs":["src/lib.rs:1"],"finding":{{"scope":"test"}},"apply_mode":"auto","command":"not-a-command"}}}}]}}"#));
    let (code, prescribed) = project.call(
        "prescribe",
        &["--case", id, "--diagnoses", "diagnoses.json"],
    );
    assert_eq!(code, 0);
    let interpreted = one(&prescribed, "cases");
    assert_eq!(field(interpreted, "finding"), field(&case, "finding"));
    assert_eq!(
        string(field(interpreted, "diagnosis"), "status"),
        "unreviewed"
    );
    assert_eq!(
        string(
            field(field(interpreted, "agent_suggestions"), "diagnosis"),
            "status"
        ),
        "false_positive"
    );
    assert_eq!(
        string(one(interpreted, "prescriptions"), "apply_mode"),
        "triage_only"
    );
    assert!(!prescribed.to_compact_string().contains("not-a-command"));
    project.write("src/lib.rs", "\nfn foo() { work().unwrap(); }\n");
    let (code, stale) = project.call("prescribe", &["--diagnoses", "diagnoses.json"]);
    assert_eq!(code, 2);
    assert!(string(&stale, "error").contains("Stale diagnosis"));
}

fn git_case(project: &Project) -> JsonValue {
    let manifest = fs::read_to_string(project.0.join("Cargo.toml")).unwrap();
    project.write(
        "Cargo.toml",
        &format!(
            "{}\r\n[dependencies]\r\nexample = {{ git = \"https://example.invalid/example\" }}\r\n",
            manifest.replace('\n', "\r\n")
        ),
    );
    project.write("Cargo.lock", "version = 4\n\n[[package]]\nname = \"example\"\nversion = \"0.1.0\"\nsource = \"git+https://example.invalid/example#89f6a084749cb423c418af968c385e144928cf3c\"\n");
    from_rule(project, "UNPINNED_GIT_DEP", &["--save"])
}

#[test]
fn auto_apply_is_one_offline_edit_and_records_before_and_after() {
    let project = Project::new();
    let case = git_case(&project);
    let id = string(&case, "case_id");
    let before = fs::read(project.0.join("Cargo.toml")).unwrap();
    let (code, plan) = project.call("improve", &["--case", id]);
    assert_eq!(code, 0);
    assert_eq!(string(field(&plan, "prescription"), "apply_mode"), "auto");
    assert!(string(field(&plan, "preview"), "after").contains("89f6a084"));
    assert_eq!(fs::read(project.0.join("Cargo.toml")).unwrap(), before);
    assert!(
        !project
            .0
            .join(".ohmyrust/improvement-receipt.json")
            .exists()
    );

    let (code, applied) = project.call("improve", &["--case", id, "--apply"]);
    assert_eq!(code, 0, "{applied:?}");
    assert_eq!(string(&applied, "status"), "audit_only");
    let result = field(&applied, "verification");
    assert_eq!(field(result, "before_rule_count"), &JsonValue::Integer(1));
    assert_eq!(field(result, "after_rule_count"), &JsonValue::Integer(0));
    assert_eq!(field(result, "case_gone"), &JsonValue::Bool(true));
    assert_eq!(string(result, "prescription_id"), "pin-git-rev");
    let expected = String::from_utf8(before).unwrap();
    let after = fs::read_to_string(project.0.join("Cargo.toml")).unwrap();
    assert_eq!(
        after,
        expected.replace(
            "\" }\r\n",
            "\", rev = \"89f6a084749cb423c418af968c385e144928cf3c\" }\r\n"
        )
    );
    let path = string(&applied, "receipt_ref");
    let (code, receipt) = project.call("inspect", &[path]);
    assert_eq!(code, 0);
    assert_eq!(string(one(&receipt, "cases"), "case_id"), id);
    assert_eq!(one(&receipt, "improvements"), result);
    assert!(!project.0.join(".gitignore").exists());
}

#[test]
fn stale_source_or_lock_never_applies() {
    for stale_file in ["Cargo.toml", "Cargo.lock"] {
        let project = Project::new();
        let case = git_case(&project);
        let id = string(&case, "case_id");
        let content = fs::read_to_string(project.0.join(stale_file)).unwrap();
        project.write(stale_file, &format!("# unrelated shift\n{content}"));
        let before = fs::read(project.0.join("Cargo.toml")).unwrap();
        let (code, error) = project.call("improve", &["--case", id, "--apply"]);
        assert_eq!(code, 2);
        assert!(string(&error, "error").contains("Stale case"));
        assert_eq!(fs::read(project.0.join("Cargo.toml")).unwrap(), before);
        assert!(
            !project
                .0
                .join(".ohmyrust/improvement-receipt.json")
                .exists()
        );
    }
}

#[test]
fn verify_distinguishes_a_changed_match_from_rule_clearance() {
    let project = Project::new();
    project.write("src/lib.rs", "fn foo() { work().unwrap(); }\n");
    let case = from_rule(&project, "PROD_UNWRAP", &["--save"]);
    let id = string(&case, "case_id");
    let (code, refusal) = project.call("improve", &["--case", id, "--apply"]);
    assert_eq!(code, 2);
    assert!(string(&refusal, "error").contains("use an approved agent patch + improve --verify"));
    project.write(
        "src/lib.rs",
        "fn foo() { work().expect(\"clearly a changed line\"); }\n",
    );
    let (code, verification) = project.call("improve", &["--case", id, "--verify"]);
    assert_eq!(code, 2);
    let result = field(&verification, "verification");
    assert_eq!(field(result, "case_gone"), &JsonValue::Bool(true));
    assert_eq!(field(result, "audit_rule_cleared"), &JsonValue::Bool(false));
    project.write(
        "src/lib.rs",
        "fn foo() { if let Some(value) = work() { use_value(value); } }\n",
    );
    let (code, verified) = project.call("improve", &["--case", id, "--verify"]);
    assert_eq!(code, 0);
    assert_eq!(
        field(field(&verified, "verification"), "audit_rule_cleared"),
        &JsonValue::Bool(true)
    );
    assert_eq!(string(&verified, "status"), "audit_only");
}

#[test]
fn mcp_requires_boolean_true_before_an_apply() {
    let project = Project::new();
    let case = git_case(&project);
    let id = string(&case, "case_id");
    let cwd = JsonValue::String(project.0.to_string_lossy().into_owned()).to_compact_string();
    let before = fs::read(project.0.join("Cargo.toml")).unwrap();
    let call = |options: &str| {
        let raw = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"ohmyrust_improve","arguments":{{"cwd":{cwd},"case":"{id}",{options}}}}}}}"#
        );
        parse_json(&ohmyrust::mcp::handle_mcp_request(&raw).unwrap()).unwrap()
    };
    for options in [
        r#""mode":"apply""#,
        r#""apply":true,"confirm":false"#,
        r#""mode":"apply","confirm":"true""#,
    ] {
        let error = call(options);
        assert!(string(field(&error, "error"), "message").contains("confirm: true"));
        assert_eq!(fs::read(project.0.join("Cargo.toml")).unwrap(), before);
    }
    let result = call(r#""mode":"apply","confirm":true"#);
    assert!(string(one(field(&result, "result"), "content"), "text").contains("audit_only"));
    assert_ne!(fs::read(project.0.join("Cargo.toml")).unwrap(), before);
}

#[test]
fn old_receipts_still_inspect_and_diff() {
    let project = Project::new();
    project.write(
        "old.json",
        r#"{"tainted":false,"assumptions":{"waived_count":0},"verified_steps":["fmt"]}"#,
    );
    assert_eq!(project.call("inspect", &["old.json"]).0, 0);
    let (code, diff) = project.call("inspect", &["--diff", "old.json", "old.json"]);
    assert_eq!(code, 0);
    assert_eq!(field(&diff, "regressed"), &JsonValue::Bool(false));
    assert!(
        ohmyrust::assets::SKILL_BUNDLE
            .iter()
            .any(|(name, _)| *name == "references/investigate-prescribe.md")
    );
}

#[test]
fn investigate_save_supports_custom_output_and_rejects_traversal() {
    let project = Project::new();
    let (code, _) = project.call("investigate", &["--output", "custom/cases.json"]);
    assert_ne!(code, 0);

    let (code, _) = project.call("investigate", &["--save", "--output", "../escape.json"]);
    assert_ne!(code, 0);

    let (code, report) = project.call(
        "investigate",
        &["--save", "--output", "custom/cases.json"],
    );
    assert_eq!(code, 0);
    assert_eq!(field(&report, "schema_version"), &JsonValue::Integer(1));
    assert!(project.0.join("custom/cases.json").is_file());
}
