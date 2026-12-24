//! `clean --analyze` must inspect the target directory that Cargo uses.
#![allow(clippy::unwrap_used, reason = "integration test helpers")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use ohmyrust::json::{JsonValue, parse_json};

const TARGET_DIR_CONFIG: &str = "[build]\ntarget-dir = \"config out\"\n";

/// A workspace with one member. All paths are relative to the workspace root.
struct Case {
    name: &'static str,
    cwd: &'static str,
    env: Option<(&'static str, &'static str)>,
    config: Option<&'static str>,
    target: &'static str,
}

const CASES: &[Case] = &[
    Case {
        name: "default",
        cwd: "",
        env: None,
        config: None,
        target: "target",
    },
    Case {
        name: "environment",
        cwd: "",
        env: Some(("CARGO_TARGET_DIR", "env out")),
        config: None,
        target: "env out",
    },
    Case {
        name: "config-environment",
        cwd: "",
        env: Some(("CARGO_BUILD_TARGET_DIR", "env out")),
        config: None,
        target: "env out",
    },
    Case {
        name: "relative-config",
        cwd: "",
        env: None,
        config: Some(TARGET_DIR_CONFIG),
        target: "config out",
    },
    Case {
        name: "member",
        cwd: "member",
        env: None,
        config: None,
        target: "target",
    },
    Case {
        name: "member-config",
        cwd: "member",
        env: None,
        config: Some(TARGET_DIR_CONFIG),
        target: "config out",
    },
];

struct Project(PathBuf);

impl Drop for Project {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

impl Project {
    fn new(name: &str) -> Self {
        let id = std::process::id();
        let project = Self(std::env::temp_dir().join(format!("ohmyrust-analyze-{name}-{id}")));
        let package = "version = \"0.1.0\"\nedition = \"2024\"\n";
        project.write(
            "Cargo.toml",
            &format!("[workspace]\nmembers = [\"member\"]\n[package]\nname = \"root\"\n{package}"),
        );
        project.write(
            "member/Cargo.toml",
            &format!("[package]\nname = \"member\"\n{package}"),
        );
        project.write("src/lib.rs", "");
        project.write("member/src/lib.rs", "");
        project.write(
            "Cargo.lock",
            "[[package]]\nname = \"demo-util\"\nversion = \"2.0.0\"\n",
        );
        project
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Writes dep-info for the locked `demo-util` 2.0.0 and for the unlocked 1.0.0.
    fn write_artifacts(&self, target: &str) {
        for version in ["1.0.0", "2.0.0"] {
            self.write(
                &format!("{target}/debug/deps/demo_util-{version}.d"),
                &format!("out: /home/a/.cargo/registry/src/index/demo-util-{version}/src/lib.rs"),
            );
        }
        self.write(&format!("{target}/cargo-timings/cargo-timing.html"), "");
    }

    fn run(&self, case: &Case, args: &[&str]) -> String {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ohmyrust"));
        command
            .current_dir(self.0.join(case.cwd))
            .args(args)
            // Ignore the Cargo configuration of the user who runs the tests.
            .env("CARGO_HOME", self.0.join("cargo-home"))
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_TARGET_DIR");
        if let Some((key, path)) = case.env {
            command.env(key, self.0.join(path));
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{}: {output:?}", case.name);
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, case: &Case, args: &[&str]) -> BTreeMap<String, JsonValue> {
        let value = parse_json(&self.run(case, args)).unwrap();
        value.as_object().unwrap().clone()
    }

    fn files(&self) -> BTreeMap<PathBuf, (Vec<u8>, SystemTime)> {
        let mut files = BTreeMap::new();
        let mut pending = vec![self.0.clone()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let modified = path.metadata().unwrap().modified().unwrap();
                    files.insert(path.clone(), (fs::read(&path).unwrap(), modified));
                }
            }
        }
        files
    }
}

/// Resolves links in the parent, because `path` itself can be absent.
fn resolved(path: &Path) -> PathBuf {
    let parent = fs::canonicalize(path.parent().unwrap()).unwrap();
    parent.join(path.file_name().unwrap())
}

fn assert_analyzes(project: &Project, case: &Case) {
    let target = project.0.join(case.target);
    let before = project.files();
    let report = project.json(case, &["clean", "--analyze", "--json"]);
    let timings = project.json(case, &["timings", "--json"]);
    assert_eq!(project.files(), before, "{}: files changed", case.name);

    let reported = report["target"].as_str().unwrap();
    assert_eq!(resolved(Path::new(reported)), resolved(&target));
    let bytes: usize = before
        .iter()
        .filter(|(path, _)| path.starts_with(&target))
        .map(|(_, (contents, _))| contents.len())
        .sum();
    assert_eq!(
        report["total_bytes"],
        JsonValue::Integer(i64::try_from(bytes).unwrap()),
        "{}",
        case.name
    );
    assert_eq!(report["target_exists"], JsonValue::Bool(bytes > 0));
    let stale = if bytes > 0 {
        r#"[{"active_versions":["2.0.0"],"name":"demo-util","version":"1.0.0"}]"#
    } else {
        "[]"
    };
    assert_eq!(
        report["stale_crates"].to_compact_string(),
        stale,
        "{}",
        case.name
    );

    let timing_report = timings["report_path"].as_str().map(Path::new);
    let expected = target.join("cargo-timings/cargo-timing.html");
    assert_eq!(
        timing_report.map(resolved),
        (bytes > 0).then(|| resolved(&expected)),
        "{}",
        case.name
    );
}

#[test]
fn analyzes_the_target_directory_that_cargo_uses() {
    for case in CASES {
        let project = Project::new(case.name);
        if let Some(config) = case.config {
            project.write(".cargo/config.toml", config);
        }
        assert_analyzes(&project, case); // The target directory is absent.
        project.write_artifacts(case.target);
        assert_analyzes(&project, case);
        let old = Path::new(case.cwd).join("target/debug/deps/old.rlib");
        if !old.starts_with(case.target) {
            project.write(old.to_str().unwrap(), "from an earlier build");
            assert_analyzes(&project, case);
        }
    }
}

#[test]
fn analyzes_the_local_target_directory_without_a_valid_manifest() {
    let case = Case {
        name: "invalid-manifest",
        cwd: "",
        env: Some(("CARGO_TARGET_DIR", "env out")),
        config: None,
        target: "target",
    };
    let project = Project::new(case.name);
    project.write("Cargo.toml", "[package");
    project.write_artifacts(case.target);
    assert_analyzes(&project, &case);
}

#[test]
fn human_output_names_the_analyzed_directory() {
    let case = Case {
        name: "human-output",
        cwd: "",
        env: Some(("CARGO_TARGET_DIR", "env out")),
        config: None,
        target: "env out",
    };
    let project = Project::new(case.name);
    let text = project.run(&case, &["clean", "--analyze"]);
    assert!(text.contains("env out disk usage: 0 bytes"), "{text}");
}
