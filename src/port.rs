use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::{ArgCursor, OutputMode, cli_error, required_value};
use crate::fs_util::resolve_cwd;
use crate::json::JsonValue;

#[path = "port_plan.rs"]
pub mod plan;

pub use plan::{CrateRecommendation, MigrationPhase, format_markdown};

#[derive(Debug, Clone, Default)]
pub struct LangStats {
    pub files: usize,
    pub lines: usize,
}

#[derive(Debug, Clone)]
pub struct PortReport {
    pub status: String,
    pub exit_code: i32,
    pub cwd: PathBuf,
    pub languages: BTreeMap<String, LangStats>,
    pub detected_bridges: Vec<String>,
    pub has_cargo_toml: bool,
    pub recommended_strategy: String,
    pub rationale: String,
    pub next_steps: Vec<String>,
    pub crate_recommendations: Vec<CrateRecommendation>,
    pub ffi_surface_count: usize,
    pub recommended_bridge: Option<String>,
    pub migration_phases: Vec<MigrationPhase>,
}

fn classify_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "rs" => Some("rust"),
        "py" | "pyi" => Some("python"),
        "js" | "mjs" | "cjs" => Some("javascript"),
        "ts" | "tsx" => Some("typescript"),
        "go" => Some("go"),
        "c" | "h" => Some("c"),
        "cpp" | "cc" | "cxx" | "hpp" => Some("cpp"),
        "swift" => Some("swift"),
        "kt" | "kts" => Some("kotlin"),
        _ => None,
    }
}

fn walk_repo(dir: &Path, langs: &mut BTreeMap<String, LangStats>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "target"
                | ".git"
                | "node_modules"
                | ".venv"
                | "venv"
                | "dist"
                | "build"
                | "__pycache__"
        ) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_repo(&path, langs);
        } else if meta.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && let Some(lang) = classify_extension(ext)
            && let Ok(content) = fs::read_to_string(&path)
        {
            let line_count = content.lines().count();
            let stats = langs.entry(lang.to_owned()).or_default();
            stats.files += 1;
            stats.lines += line_count;
        }
    }
}

fn has_toml_dep(cargo_toml: &str, crate_name: &str) -> bool {
    cargo_toml.lines().any(|line| {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            return false;
        }
        let mut search_from = 0;
        while let Some(pos) = trimmed[search_from..].find(crate_name) {
            let abs = search_from + pos;
            let before_ok = abs == 0
                || !trimmed[..abs]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            let after = abs + crate_name.len();
            let after_ok = after == trimmed.len()
                || !trimmed[after..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            if before_ok && after_ok {
                return true;
            }
            search_from = abs + crate_name.len();
        }
        false
    })
}

fn scan_bridge_markers(
    dir: &Path,
    found_cgo: &mut bool,
    found_swift_ffi: &mut bool,
    found_kotlin_jni: &mut bool,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "target"
                | ".git"
                | "node_modules"
                | ".venv"
                | "venv"
                | "dist"
                | "build"
                | "__pycache__"
        ) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            scan_bridge_markers(&path, found_cgo, found_swift_ffi, found_kotlin_jni);
        } else if meta.is_file() {
            if name_str.ends_with("-Bridging-Header.h") || name_str == "module.modulemap" {
                *found_swift_ffi = true;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext == "go" && !*found_cgo {
                if let Ok(content) = fs::read_to_string(&path)
                    && (content.contains("import \"C\"") || content.contains("#cgo"))
                {
                    *found_cgo = true;
                }
            } else if ext == "swift" && !*found_swift_ffi {
                if let Ok(content) = fs::read_to_string(&path)
                    && (content.contains("@_silgen_name")
                        || content.contains("import Foundation")
                            && content.contains("UnsafePointer"))
                {
                    *found_swift_ffi = true;
                }
            } else if (ext == "kt" || ext == "kts")
                && !*found_kotlin_jni
                && let Ok(content) = fs::read_to_string(&path)
                && (content.contains("external fun ") || content.contains("System.loadLibrary("))
            {
                *found_kotlin_jni = true;
            }
        }
    }
}

fn push_unique(bridges: &mut Vec<String>, name: &str) {
    if !bridges.iter().any(|b| b == name) {
        bridges.push(name.to_owned());
    }
}

fn detect_bridges(cwd: &Path) -> Vec<String> {
    let mut bridges = Vec::new();
    let cargo_toml = fs::read_to_string(cwd.join("Cargo.toml")).unwrap_or_default();
    for crate_name in [
        "pyo3",
        "napi",
        "wasm-bindgen",
        "cxx",
        "bindgen",
        "libc",
        "uniffi",
        "swift-bridge",
        "jni",
    ] {
        if has_toml_dep(&cargo_toml, crate_name) {
            push_unique(&mut bridges, crate_name);
        }
    }
    if cwd.join("pyproject.toml").exists() {
        let pyproj = fs::read_to_string(cwd.join("pyproject.toml")).unwrap_or_default();
        if pyproj.contains("maturin") && !bridges.iter().any(|b| b == "pyo3") {
            push_unique(&mut bridges, "maturin");
        }
    }
    let mut found_cgo = false;
    let mut found_swift_ffi = false;
    let mut found_kotlin_jni = false;
    scan_bridge_markers(
        cwd,
        &mut found_cgo,
        &mut found_swift_ffi,
        &mut found_kotlin_jni,
    );
    if found_cgo {
        push_unique(&mut bridges, "cgo");
    }
    if found_swift_ffi && !bridges.iter().any(|b| b == "swift-bridge") {
        push_unique(&mut bridges, "swift-ffi");
    }
    if found_kotlin_jni && !bridges.iter().any(|b| b == "jni") {
        push_unique(&mut bridges, "kotlin-jni");
    }
    bridges
}

pub fn analyze_port(cwd_opt: Option<&Path>) -> PortReport {
    let cwd = resolve_cwd(cwd_opt);
    let mut languages = BTreeMap::new();
    walk_repo(&cwd, &mut languages);

    let has_cargo_toml = cwd.join("Cargo.toml").exists();
    let detected_bridges = detect_bridges(&cwd);

    let rust_lines = languages.get("rust").map_or(0, |s| s.lines);
    let non_rust_lines: usize = languages
        .iter()
        .filter(|(k, _)| k.as_str() != "rust")
        .map(|(_, s)| s.lines)
        .sum();
    let non_rust_files: usize = languages
        .iter()
        .filter(|(k, _)| k.as_str() != "rust")
        .map(|(_, s)| s.files)
        .sum();

    let (recommended_strategy, rationale, next_steps) = if non_rust_lines == 0 && rust_lines > 0 {
        (
            "pure-rust".to_owned(),
            "Repository already contains only Rust source files.".to_owned(),
            vec![
                "Run `ohmyrust audit --strict` to check code health.".to_owned(),
                "Run `ohmyrust gate` to verify fmt, clippy, and tests.".to_owned(),
            ],
        )
    } else if non_rust_lines == 0 {
        (
            "none".to_owned(),
            "No supported source files detected in directory.".to_owned(),
            vec!["Run `ohmyrust new <kind> <name>` to bootstrap a Rust project.".to_owned()],
        )
    } else if non_rust_lines <= 5000 || !detected_bridges.is_empty() {
        (
            "fast-anything".to_owned(),
            format!(
                "Detected {non_rust_files} non-Rust files ({non_rust_lines} lines); hot-path FFI/WASM acceleration is ideal before a full rewrite."
            ),
            vec![
                "Profile the target app and isolate the slowest 5% hot path.".to_owned(),
                "Use `fast-anything` (PyO3/maturin, napi-rs, or wasm-bindgen) with a parity benchmark.".to_owned(),
                "Scaffold the Rust crate with `ohmyrust new lib <crate-name>`.".to_owned(),
            ],
        )
    } else {
        (
            "rust-anything".to_owned(),
            format!(
                "Large non-Rust codebase ({non_rust_files} files, {non_rust_lines} lines); migrate module-by-module with recorded parity checks."
            ),
            vec![
                "Bootstrap a Cargo workspace via `ohmyrust new workspace <name>`.".to_owned(),
                "Use `rust-anything` to port one leaf module at a time and record golden parity tests.".to_owned(),
                "Gate each migrated module with `ohmyrust gate --strict`.".to_owned(),
            ],
        )
    };

    let crate_recommendations = plan::collect_crate_recommendations(&cwd);
    let ffi_surface_count = plan::estimate_ffi_surface(&cwd);
    let recommended_bridge = plan::recommend_bridge(&languages, &detected_bridges);
    let migration_phases = plan::build_migration_phases(
        &cwd,
        &recommended_strategy,
        recommended_bridge.as_deref(),
        ffi_surface_count,
        &crate_recommendations,
    );

    PortReport {
        status: "ok".to_owned(),
        exit_code: 0,
        cwd,
        languages,
        detected_bridges,
        has_cargo_toml,
        recommended_strategy,
        rationale,
        next_steps,
        crate_recommendations,
        ffi_surface_count,
        recommended_bridge,
        migration_phases,
    }
}

impl PortReport {
    pub fn to_json(&self) -> JsonValue {
        let langs_pairs: Vec<(&str, JsonValue)> = self
            .languages
            .iter()
            .map(|(lang, stats)| {
                (
                    lang.as_str(),
                    JsonValue::from_pairs(vec![
                        (
                            "files",
                            JsonValue::Integer(i64::try_from(stats.files).unwrap_or(0)),
                        ),
                        (
                            "lines",
                            JsonValue::Integer(i64::try_from(stats.lines).unwrap_or(0)),
                        ),
                    ]),
                )
            })
            .collect();

        JsonValue::from_pairs(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            (
                "cwd",
                JsonValue::String(self.cwd.to_string_lossy().into_owned()),
            ),
            ("has_cargo_toml", JsonValue::Bool(self.has_cargo_toml)),
            ("languages", JsonValue::from_pairs(langs_pairs)),
            (
                "detected_bridges",
                JsonValue::Array(
                    self.detected_bridges
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
            (
                "recommended_strategy",
                JsonValue::String(self.recommended_strategy.clone()),
            ),
            ("rationale", JsonValue::String(self.rationale.clone())),
            (
                "next_steps",
                JsonValue::Array(
                    self.next_steps
                        .iter()
                        .map(|s| JsonValue::String(s.to_owned()))
                        .collect(),
                ),
            ),
            (
                "crate_recommendations",
                JsonValue::Array(
                    self.crate_recommendations
                        .iter()
                        .map(|r| {
                            JsonValue::from_pairs(vec![
                                (
                                    "source_package",
                                    JsonValue::String(r.source_package.to_owned()),
                                ),
                                ("ecosystem", JsonValue::String(r.ecosystem.to_owned())),
                                ("rust_crate", JsonValue::String(r.rust_crate.to_owned())),
                                ("notes", JsonValue::String(r.notes.to_owned())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "ffi_surface_count",
                JsonValue::Integer(i64::try_from(self.ffi_surface_count).unwrap_or(0)),
            ),
            (
                "recommended_bridge",
                self.recommended_bridge
                    .as_deref()
                    .map_or(JsonValue::Null, |b| JsonValue::String(b.to_owned())),
            ),
            (
                "migration_phases",
                JsonValue::Array(
                    self.migration_phases
                        .iter()
                        .map(|p| {
                            JsonValue::from_pairs(vec![
                                (
                                    "phase",
                                    JsonValue::Integer(i64::try_from(p.phase).unwrap_or(0)),
                                ),
                                ("title", JsonValue::String(p.title.to_owned())),
                                (
                                    "steps",
                                    JsonValue::Array(
                                        p.steps
                                            .iter()
                                            .map(|s| JsonValue::String(s.to_owned()))
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortFormat {
    Human,
    Json,
    Markdown,
}

const USAGE: &str =
    "Usage: ohmyrust port [--cwd <dir>] [--plan] [--format human|json|markdown] [--json]";

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd_arg: Option<PathBuf> = None;
    let mut format = PortFormat::Human;
    let mut show_plan = false;
    let mut cur = ArgCursor::new(args);
    while let Some(arg) = cur.next_arg() {
        let mode = if format == PortFormat::Json {
            OutputMode::Json
        } else {
            OutputMode::Human
        };
        if arg == "-h" || arg == "--help" {
            println!("{USAGE}");
            return 0;
        } else if arg == "--json" {
            format = PortFormat::Json;
        } else if arg == "--plan" {
            show_plan = true;
        } else {
            match required_value(&mut cur, arg, "--cwd") {
                Ok(Some(val)) => {
                    cwd_arg = Some(PathBuf::from(val));
                    continue;
                }
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            match required_value(&mut cur, arg, "--format") {
                Ok(Some("human")) => {
                    format = PortFormat::Human;
                    continue;
                }
                Ok(Some("json")) => {
                    format = PortFormat::Json;
                    continue;
                }
                Ok(Some("markdown")) => {
                    format = PortFormat::Markdown;
                    continue;
                }
                Ok(Some(other)) => {
                    return cli_error(
                        mode,
                        &format!("Unknown --format '{other}'; expected human, json, or markdown"),
                    );
                }
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            return cli_error(mode, &format!("Unexpected argument '{arg}'"));
        }
    }

    let report = analyze_port(cwd_arg.as_deref());
    match format {
        PortFormat::Json => println!("{}", report.to_json().to_pretty_string()),
        PortFormat::Markdown => println!("{}", format_markdown(&report)),
        PortFormat::Human => {
            println!(
                "ohmyrust port — strategy: {} ({})",
                report.recommended_strategy,
                report.cwd.display()
            );
            println!("  Rationale: {}", report.rationale);
            if !report.languages.is_empty() {
                println!("  Languages:");
                for (lang, stats) in &report.languages {
                    println!("    - {lang}: {} files, {} lines", stats.files, stats.lines);
                }
            }
            if !report.detected_bridges.is_empty() {
                println!("  Bridges: {}", report.detected_bridges.join(", "));
            }
            if report.ffi_surface_count > 0 || report.recommended_bridge.is_some() {
                println!(
                    "  FFI surface: {} entry points (recommended bridge: {})",
                    report.ffi_surface_count,
                    report.recommended_bridge.as_deref().unwrap_or("none")
                );
            }
            if !report.crate_recommendations.is_empty() {
                println!("  Crate recommendations:");
                for rec in &report.crate_recommendations {
                    println!(
                        "    - {} ({}) -> {} ({})",
                        rec.source_package, rec.ecosystem, rec.rust_crate, rec.notes
                    );
                }
            }
            if show_plan {
                println!("  Migration plan:");
                for phase in &report.migration_phases {
                    println!("    Phase {}: {}", phase.phase, phase.title);
                    for step in &phase.steps {
                        println!("      - {step}");
                    }
                }
            } else {
                println!("  Next steps:");
                for step in &report.next_steps {
                    println!("    * {step}");
                }
            }
        }
    }

    report.exit_code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_toml_dep_respects_boundaries() {
        let toml = "[dependencies]\nwasm-bindgen = \"0.2\"\n# bindgen = \"0.69\"\n";
        assert!(has_toml_dep(toml, "wasm-bindgen"));
        assert!(!has_toml_dep(toml, "bindgen"));
    }

    #[test]
    fn detect_bridges_finds_cgo_swift_and_kotlin_mobile_bridges() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ohmyrust-port-bridges-{nanos}"));
        fs::create_dir_all(dir.join("mobile")).expect("create temp dir");
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"bridge-demo\"\nversion = \"0.1.0\"\n[dependencies]\nuniffi = \"0.28\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(
            dir.join("main.go"),
            "package main\n// #cgo LDFLAGS: -ldemo\nimport \"C\"\nfunc main() {}\n",
        )
        .expect("write main.go");
        fs::write(
            dir.join("mobile").join("Bridge.kt"),
            "class Bridge { external fun compute(): Int }\n",
        )
        .expect("write Bridge.kt");
        fs::write(
            dir.join("mobile").join("App-Bridging-Header.h"),
            "int compute(void);\n",
        )
        .expect("write bridging header");

        let report = analyze_port(Some(&dir));
        assert!(report.detected_bridges.iter().any(|b| b == "uniffi"));
        assert!(report.detected_bridges.iter().any(|b| b == "cgo"));
        assert!(report.detected_bridges.iter().any(|b| b == "swift-ffi"));
        assert!(report.detected_bridges.iter().any(|b| b == "kotlin-jni"));
        assert!(report.languages.contains_key("go"));
        assert!(report.languages.contains_key("kotlin"));

        let _ = fs::remove_dir_all(&dir);
    }
}
