use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::{ArgCursor, OutputMode, cli_error, required_value};
use crate::fs_util::{home_dir, probe_command, resolve_cwd};
use crate::json::{JsonValue, parse_json};

#[derive(Debug, Clone)]
pub struct ToolStatus {
    pub installed: bool,
    pub version: Option<String>,
}

impl ToolStatus {
    fn from_probe(res: Option<String>) -> Self {
        match res {
            Some(v) => Self {
                installed: true,
                version: Some(v),
            },
            None => Self {
                installed: false,
                version: None,
            },
        }
    }

    fn to_json_for(&self, name: &str) -> JsonValue {
        let parsed = (name != "relax")
            .then(|| self.version.as_deref().and_then(version_token))
            .flatten();
        let hint = (!self.installed)
            .then(|| hints::install_hint(name))
            .flatten();
        let opt_str =
            |v: Option<&str>| v.map_or(JsonValue::Null, |s| JsonValue::String(s.to_owned()));
        JsonValue::from_pairs(vec![
            ("installed", JsonValue::Bool(self.installed)),
            ("version", opt_str(self.version.as_deref())),
            ("parsed_version", opt_str(parsed)),
            ("install_hint", opt_str(hint)),
        ])
    }
}

// Render only a short version token, not a tool's arbitrary output line.
fn version_token(output: &str) -> Option<&str> {
    output.split_ascii_whitespace().find(|token| {
        let version = token.strip_prefix('v').unwrap_or(token);
        let (number, suffix) = match version.split_once(['-', '+']) {
            Some((_, "")) => return false,
            Some(pair) => pair,
            None => (version, ""),
        };
        token.len() <= 64
            && number.contains('.')
            && number
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
    })
}

fn format_optional_tool(name: &str, info: &ToolStatus) -> String {
    if !info.installed {
        return format!("{name}=no");
    }
    // Relax is probed with --help, so its first line isn't a version probe.
    if name != "relax"
        && let Some(version) = info.version.as_deref().and_then(version_token)
    {
        return format!("{name}=yes ({version})");
    }
    format!("{name}=yes")
}

#[derive(Debug, Clone)]
pub struct WrapperSource {
    pub source: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct ProjectInspection {
    pub cwd: PathBuf,
    pub is_rust_project: bool,
    pub is_workspace: bool,
    pub tokio_full_in_lib: bool,
    pub has_cargo_lock: bool,
    pub has_rust_toolchain: bool,
    pub has_clippy_toml: bool,
    pub has_lints_section: bool,
    pub has_deny_toml: bool,
    pub has_justfile: bool,
    pub edition: Option<String>,
    pub ci_cache: Option<String>,
    pub project_memory: Option<JsonValue>,
    pub rustc_wrappers: Vec<WrapperSource>,
    pub rustc_wrapper_conflict: bool,
    pub linker_configured: Option<String>,
    pub linker_effective: bool,
    pub wrapper_healthy: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub status: String,
    pub exit_code: i32,
    pub core: Vec<(&'static str, ToolStatus)>,
    pub tooling: Vec<(&'static str, Vec<(&'static str, ToolStatus)>)>,
    pub project: ProjectInspection,
    pub cranelift_ready: bool,
    pub blocking: Vec<String>,
    pub degraded: Vec<String>,
    pub recommendations: Vec<String>,
}

fn read_text_safe(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn extract_edition(cargo_toml: &str) -> Option<String> {
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("edition") {
            let rest = rest.trim_start();
            if let Some(after_eq) = rest.strip_prefix('=')
                && let Some(val) = probes::strip_quotes(after_eq.trim())
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn has_tokio_full(cargo_toml: &str) -> bool {
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("tokio")
            && trimmed.contains("features")
            && (trimmed.contains("\"full\"") || trimmed.contains("'full'"))
        {
            return true;
        }
    }
    false
}

fn has_section_prefix(toml: &str, prefix: &str) -> bool {
    toml.lines()
        .any(|line| line.trim_start().starts_with(prefix))
}

pub fn inspect_project(cwd: &Path) -> ProjectInspection {
    let cargo_toml_path = cwd.join("Cargo.toml");
    let cargo_toml = read_text_safe(&cargo_toml_path);
    let has_cargo_toml = cargo_toml.is_some();

    let has_clippy_toml = cwd.join("clippy.toml").exists() || cwd.join(".clippy.toml").exists();
    let has_deny_toml = cwd.join("deny.toml").exists();
    let has_justfile = cwd.join("justfile").exists() || cwd.join("Justfile").exists();
    let has_rust_toolchain =
        cwd.join("rust-toolchain.toml").exists() || cwd.join("rust-toolchain").exists();
    let has_cargo_lock = cwd.join("Cargo.lock").exists();

    let (has_lints_section, is_workspace, has_lib_target, tokio_full_in_lib, edition) =
        match cargo_toml.as_deref() {
            Some(toml) => {
                let lints = has_section_prefix(toml, "[lints.")
                    || has_section_prefix(toml, "[workspace.lints");
                let workspace = has_section_prefix(toml, "[workspace]");
                let lib_target =
                    has_section_prefix(toml, "[lib]") || cwd.join("src").join("lib.rs").exists();
                let tokio_full = lib_target && has_tokio_full(toml);
                let edition = extract_edition(toml);
                (lints, workspace, lib_target, tokio_full, edition)
            }
            None => (false, false, false, false, None),
        };
    let _ = has_lib_target;

    let project_cargo_config = read_text_safe(&cwd.join(".cargo").join("config.toml"));
    let home_cargo_config =
        home_dir().and_then(|h| read_text_safe(&h.join(".cargo").join("config.toml")));

    let mut wrapper_sources = Vec::new();
    if let Ok(env_wrapper) = std::env::var("RUSTC_WRAPPER")
        && !env_wrapper.trim().is_empty()
    {
        wrapper_sources.push(WrapperSource {
            source: "env:RUSTC_WRAPPER".to_owned(),
            value: env_wrapper,
        });
    }
    for w in probes::extract_rustc_wrappers(project_cargo_config.as_deref()) {
        wrapper_sources.push(WrapperSource {
            source: "project:.cargo/config.toml".to_owned(),
            value: w,
        });
    }
    for w in probes::extract_rustc_wrappers(home_cargo_config.as_deref()) {
        wrapper_sources.push(WrapperSource {
            source: "home:~/.cargo/config.toml".to_owned(),
            value: w,
        });
    }
    let linker_configured = probes::extract_configured_linker(project_cargo_config.as_deref())
        .or_else(|| probes::extract_configured_linker(home_cargo_config.as_deref()));

    let unique_wrappers: BTreeSet<String> = wrapper_sources
        .iter()
        .map(|w| {
            Path::new(&w.value)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(w.value.as_str())
                .to_owned()
        })
        .collect();
    let wrapper_conflict = unique_wrappers.len() > 1;

    let workflows_dir = cwd.join(".github").join("workflows");
    let mut ci_cache = None;
    if let Ok(entries) = fs::read_dir(&workflows_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.ends_with(".yml") && !name_str.ends_with(".yaml") {
                continue;
            }
            if let Some(content) = read_text_safe(&entry.path()) {
                if content.contains("Swatinem/rust-cache") {
                    ci_cache = Some("Swatinem/rust-cache".to_owned());
                }
                if content.contains("kunobi-ninja/kache-action") {
                    ci_cache = Some("kunobi-ninja/kache-action".to_owned());
                }
            }
        }
    }

    let project_memory = read_text_safe(&cwd.join(".ohmyrust").join("project.json")).map(|raw| {
        parse_json(&raw)
            .unwrap_or_else(|_| JsonValue::from_pairs(vec![("parse_error", JsonValue::Bool(true))]))
    });

    ProjectInspection {
        cwd: cwd.to_path_buf(),
        is_rust_project: has_cargo_toml,
        is_workspace,
        tokio_full_in_lib,
        has_cargo_lock,
        has_rust_toolchain,
        has_clippy_toml,
        has_lints_section,
        has_deny_toml,
        has_justfile,
        edition,
        ci_cache,
        project_memory,
        rustc_wrappers: wrapper_sources,
        rustc_wrapper_conflict: wrapper_conflict,
        linker_configured,
        linker_effective: false,
        wrapper_healthy: None,
    }
}

pub fn run_doctor(cwd_opt: Option<&Path>) -> DoctorReport {
    let cwd = resolve_cwd(cwd_opt);

    let probe_specs: &[(&str, &str, &str, &[&str])] = &[
        ("core", "rustc", "rustc", &["--version"]),
        ("core", "cargo", "cargo", &["--version"]),
        ("core", "rustfmt", "rustfmt", &["--version"]),
        ("core", "clippy", "cargo", &["clippy", "--version"]),
        ("build_and_cache", "kache", "kache", &["--version"]),
        ("build_and_cache", "cargo_gc", "cargo", &["gc", "--version"]),
        (
            "build_and_cache",
            "cargo_steward",
            "cargo",
            &["steward", "--version"],
        ),
        (
            "build_and_cache",
            "cargo_hakari",
            "cargo",
            &["hakari", "--version"],
        ),
        ("build_and_cache", "sccache", "sccache", &["--version"]),
        ("build_and_cache", "mold", "mold", &["--version"]),
        ("build_and_cache", "lld", "ld.lld", &["--version"]),
        ("fast_iteration", "blaze", "blaze", &["--version"]),
        ("fast_iteration", "relax", "relax", &["--help"]),
        ("fast_iteration", "bacon", "bacon", &["--version"]),
        (
            "fast_iteration",
            "cargo_nextest",
            "cargo",
            &["nextest", "--version"],
        ),
        ("fast_iteration", "just", "just", &["--version"]),
        (
            "fast_iteration",
            "rust_analyzer",
            "rust-analyzer",
            &["--version"],
        ),
        (
            "quality_and_security",
            "cargo_deny",
            "cargo",
            &["deny", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_audit",
            "cargo",
            &["audit", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_machete",
            "cargo",
            &["machete", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_llvm_cov",
            "cargo",
            &["llvm-cov", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_mutants",
            "cargo",
            &["mutants", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_semver_checks",
            "cargo",
            &["semver-checks", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_careful",
            "cargo",
            &["careful", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_kani",
            "cargo",
            &["kani", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_geiger",
            "cargo",
            &["geiger", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_vet",
            "cargo",
            &["vet", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_miri",
            "cargo",
            &["miri", "--version"],
        ),
        (
            "quality_and_security",
            "cargo_anneal",
            "cargo",
            &["anneal", "--version"],
        ),
        ("porting", "rust_anything", "rust-anything", &["--version"]),
        ("porting", "fast_anything", "fast-anything", &["--version"]),
    ];

    let results: Vec<(&str, &str, ToolStatus)> = std::thread::scope(|s| {
        let handles: Vec<_> = probe_specs
            .iter()
            .map(|(group, name, cmd, args)| {
                s.spawn(move || {
                    (
                        *group,
                        *name,
                        ToolStatus::from_probe(probe_command(cmd, args)),
                    )
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let mut core = Vec::new();
    let mut build_and_cache = Vec::new();
    let mut fast_iteration = Vec::new();
    let mut quality_and_security = Vec::new();
    let mut porting = Vec::new();
    for (group, name, status) in results {
        match group {
            "core" => core.push((name, status)),
            "build_and_cache" => build_and_cache.push((name, status)),
            "fast_iteration" => fast_iteration.push((name, status)),
            "quality_and_security" => quality_and_security.push((name, status)),
            "porting" => porting.push((name, status)),
            _ => {}
        }
    }
    let tooling = vec![
        ("build_and_cache", build_and_cache),
        ("fast_iteration", fast_iteration),
        ("quality_and_security", quality_and_security),
        ("porting", porting),
    ];

    let mut project = inspect_project(&cwd);
    let mut blocking = Vec::new();
    let mut degraded = Vec::new();

    let rustc_ok = core
        .iter()
        .find(|(k, _)| *k == "rustc")
        .is_some_and(|(_, v)| v.installed);
    let cargo_ok = core
        .iter()
        .find(|(k, _)| *k == "cargo")
        .is_some_and(|(_, v)| v.installed);
    if !rustc_ok || !cargo_ok {
        blocking.push("Missing core Rust toolchain (rustc/cargo). Install via rustup.".to_owned());
    }
    if project.rustc_wrapper_conflict {
        let joined: Vec<String> = project
            .rustc_wrappers
            .iter()
            .map(|w| format!("{}={}", w.source, w.value))
            .collect();
        blocking.push(format!(
            "Multiple RUSTC_WRAPPER tools configured ({}). Keep only one.",
            joined.join(", ")
        ));
    }

    for (group, tools) in &tooling {
        for (name, info) in tools {
            if !info.installed {
                degraded.push(format!("{group}.{name}"));
            }
        }
    }

    let mut recommendations = Vec::new();
    if project.is_rust_project {
        if !project.has_clippy_toml {
            recommendations
                .push("Add clippy.toml (ohmyrust init) for BeautifulRust rules.".to_owned());
        }
        if !project.has_lints_section {
            recommendations.push("Add [lints] section (ohmyrust init) to Cargo.toml.".to_owned());
        }
        if !project.has_deny_toml {
            recommendations
                .push("Consider deny.toml + cargo-deny for supply-chain checks.".to_owned());
        }
        if project.tokio_full_in_lib {
            recommendations.push(
                "Library crate uses tokio features=[\"full\"]; trim to only required features."
                    .to_owned(),
            );
        }
        if let Some(ed) = &project.edition
            && ed != "2024"
        {
            recommendations.push(format!(
                "Cargo.toml uses edition = \"{ed}\"; consider upgrading to edition = \"2024\"."
            ));
        }
        let hakari_installed = tooling
            .iter()
            .find(|(g, _)| *g == "build_and_cache")
            .and_then(|(_, list)| list.iter().find(|(n, _)| *n == "cargo_hakari"))
            .is_some_and(|(_, s)| s.installed);
        if project.is_workspace && !hakari_installed {
            recommendations.push(
                "Workspace detected; consider cargo-hakari if feature unification slows builds."
                    .to_owned(),
            );
        }
    }

    if let Some(home) = home_dir() {
        let skill_candidates = [
            home.join(".gemini/skills/ohmyrust/SKILL.md"),
            home.join(".claude/skills/ohmyrust/SKILL.md"),
            home.join(".codex/skills/ohmyrust/SKILL.md"),
        ];
        for skill_path in skill_candidates {
            if let Some(content) = read_text_safe(&skill_path)
                && (content.contains("scripts/ohmyrust.mjs") || content.contains("12 anti-pattern"))
            {
                recommendations.push(format!(
                    "Installed skill at {} is outdated (legacy Node.js); run 'ohmyrust install --mcp' to sync.",
                    skill_path.display()
                ));
            }
        }
    }

    let cranelift_ready =
        probes::evaluate_runtime_probes(&mut project, &tooling, &mut recommendations);

    let has_blocking = !blocking.is_empty();
    DoctorReport {
        status: if has_blocking { "issues" } else { "ok" }.to_owned(),
        exit_code: if has_blocking { 2 } else { 0 },
        core,
        tooling,
        project,
        cranelift_ready,
        blocking,
        degraded,
        recommendations,
    }
}

impl DoctorReport {
    pub fn to_json(&self) -> JsonValue {
        let core_pairs: Vec<(&str, JsonValue)> = self
            .core
            .iter()
            .map(|(k, v)| (*k, v.to_json_for(k)))
            .collect();
        let tooling_pairs: Vec<(&str, JsonValue)> = self
            .tooling
            .iter()
            .map(|(group, tools)| {
                let inner: Vec<(&str, JsonValue)> =
                    tools.iter().map(|(k, v)| (*k, v.to_json_for(k))).collect();
                (*group, JsonValue::from_pairs(inner))
            })
            .collect();

        let wrappers_json: Vec<JsonValue> = self
            .project
            .rustc_wrappers
            .iter()
            .map(|w| {
                JsonValue::from_pairs(vec![
                    ("source", JsonValue::String(w.source.clone())),
                    ("value", JsonValue::String(w.value.clone())),
                ])
            })
            .collect();

        let project_json = JsonValue::from_pairs(vec![
            (
                "cwd",
                JsonValue::String(self.project.cwd.to_string_lossy().into_owned()),
            ),
            (
                "is_rust_project",
                JsonValue::Bool(self.project.is_rust_project),
            ),
            ("is_workspace", JsonValue::Bool(self.project.is_workspace)),
            (
                "tokio_full_in_lib",
                JsonValue::Bool(self.project.tokio_full_in_lib),
            ),
            (
                "has_cargo_lock",
                JsonValue::Bool(self.project.has_cargo_lock),
            ),
            (
                "has_rust_toolchain",
                JsonValue::Bool(self.project.has_rust_toolchain),
            ),
            (
                "has_clippy_toml",
                JsonValue::Bool(self.project.has_clippy_toml),
            ),
            (
                "has_lints_section",
                JsonValue::Bool(self.project.has_lints_section),
            ),
            ("has_deny_toml", JsonValue::Bool(self.project.has_deny_toml)),
            ("has_justfile", JsonValue::Bool(self.project.has_justfile)),
            (
                "edition",
                match &self.project.edition {
                    Some(ed) => JsonValue::String(ed.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "ci_cache",
                match &self.project.ci_cache {
                    Some(c) => JsonValue::String(c.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "project_memory",
                self.project
                    .project_memory
                    .clone()
                    .unwrap_or(JsonValue::Null),
            ),
            ("rustc_wrappers", JsonValue::Array(wrappers_json)),
            (
                "rustc_wrapper_conflict",
                JsonValue::Bool(self.project.rustc_wrapper_conflict),
            ),
            (
                "linker_configured",
                self.project
                    .linker_configured
                    .as_deref()
                    .map_or(JsonValue::Null, |s| JsonValue::String(s.to_owned())),
            ),
            (
                "linker_effective",
                JsonValue::Bool(self.project.linker_effective),
            ),
            (
                "wrapper_healthy",
                self.project
                    .wrapper_healthy
                    .map_or(JsonValue::Null, JsonValue::Bool),
            ),
        ]);

        JsonValue::from_pairs(vec![
            ("status", JsonValue::String(self.status.to_owned())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            ("core", JsonValue::from_pairs(core_pairs)),
            ("tooling", JsonValue::from_pairs(tooling_pairs)),
            ("project", project_json),
            ("cranelift_ready", JsonValue::Bool(self.cranelift_ready)),
            (
                "blocking",
                JsonValue::Array(
                    self.blocking
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
            (
                "degraded",
                JsonValue::Array(
                    self.degraded
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
            (
                "recommendations",
                JsonValue::Array(
                    self.recommendations
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
        ])
    }

    pub fn format_human(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "ohmyrust doctor — status: {}",
            self.status.to_uppercase()
        ));
        lines.push(format!(
            "cwd: {} (rust project: {})",
            self.project.cwd.display(),
            self.project.is_rust_project
        ));
        lines.push(probes::format_probe_summary(self));
        lines.push(String::new());
        lines.push("Core toolchain:".to_owned());
        for (name, info) in &self.core {
            let label = info.version.as_deref().unwrap_or("MISSING");
            lines.push(format!("  - {name}: {label}"));
        }
        lines.push(String::new());
        lines.push("Optional tooling:".to_owned());
        for (group, tools) in &self.tooling {
            let summary: Vec<String> = tools
                .iter()
                .map(|(name, info)| format_optional_tool(name, info))
                .collect();
            lines.push(format!("  - {group}: {}", summary.join(", ")));
        }
        if !self.blocking.is_empty() {
            lines.push(String::new());
            lines.push("BLOCKING:".to_owned());
            for b in &self.blocking {
                lines.push(format!("  ! {b}"));
            }
        }
        if !self.recommendations.is_empty() {
            lines.push(String::new());
            lines.push("Recommendations:".to_owned());
            for r in &self.recommendations {
                lines.push(format!("  * {r}"));
            }
        }
        let missing_hints = hints::missing_hint_lines(&self.core, &self.tooling);
        if !missing_hints.is_empty() {
            lines.push(String::new());
            lines.push("Install hints (missing tools):".to_owned());
            lines.extend(missing_hints);
        }
        lines.join("\n")
    }
}

const USAGE: &str = "Usage: ohmyrust doctor [--cwd <dir>] [--json]";

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd_arg: Option<PathBuf> = None;
    let mut mode = OutputMode::Human;
    let mut cur = ArgCursor::new(args);
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!("{USAGE}");
            return 0;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else {
            match required_value(&mut cur, arg, "--cwd") {
                Ok(Some(val)) => {
                    cwd_arg = Some(PathBuf::from(val));
                    continue;
                }
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            return cli_error(mode, &format!("Unexpected argument '{arg}'"));
        }
    }

    let report = run_doctor(cwd_arg.as_deref());
    match mode {
        OutputMode::Json => println!("{}", report.to_json().to_pretty_string()),
        OutputMode::Human => println!("{}", report.format_human()),
    }
    report.exit_code
}

mod hints;
mod probes;

#[cfg(test)]
mod version_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_edition_and_tokio_full_work() {
        let toml = "[package]\nname = \"demo\"\nedition = \"2024\"\n\n[dependencies]\ntokio = { version = \"1\", features = [\"full\"] }\n";
        assert_eq!(extract_edition(toml).as_deref(), Some("2024"));
        assert!(has_tokio_full(toml));
        assert_eq!(
            probes::extract_rustc_wrappers(Some("[build]\nrustc-wrapper = \"kache\"\n")),
            vec!["kache"]
        );
    }
}
