use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::fs_util::sanitize_terminal_text;
use crate::json::{JsonValue, parse_json};

use super::{LangStats, PortReport};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateRecommendation {
    pub source_package: String,
    pub ecosystem: String,
    pub rust_crate: String,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPhase {
    pub phase: usize,
    pub title: String,
    pub steps: Vec<String>,
}

fn map_package_to_crate(ecosystem: &str, pkg: &str) -> Option<(&'static str, &'static str)> {
    let lower = pkg.to_ascii_lowercase();
    let short = lower.rsplit('/').next().unwrap_or(lower.as_str());
    match short {
        "express" | "fastify" | "koa" | "hono" | "fastapi" | "flask" | "django" | "starlette"
        | "gin" | "echo" | "fiber" | "chi" => Some(("axum", "Async HTTP web framework")),
        "axios" | "node-fetch" | "got" | "undici" | "requests" | "httpx" | "aiohttp" | "curl"
        | "libcurl" => Some(("reqwest", "Ergonomic HTTP client")),
        "commander" | "yargs" | "click" | "typer" | "cobra" | "cli11" | "cxxopts" => {
            Some(("clap", "Type-safe CLI argument parser"))
        }
        "pydantic" | "zod" | "nlohmann_json" | "nlohmann-json" | "rapidjson" | "json" => {
            Some(("serde_json", "Zero-copy JSON serialization with serde"))
        }
        "pg" | "psycopg" | "psycopg2" | "sqlalchemy" | "pgx" | "gorm" | "sqlx" => {
            Some(("sqlx", "Async compile-time-checked SQL toolkit"))
        }
        "sqlite3" | "better-sqlite3" => Some(("rusqlite", "Safe SQLite bindings")),
        "redis" | "ioredis" | "go-redis" => Some(("redis", "Redis client for Rust")),
        "winston" | "pino" | "loguru" | "structlog" | "zap" | "zerolog" | "spdlog" => {
            Some(("tracing", "Structured async-aware diagnostics and logging"))
        }
        "asyncio" | "anyio" | "uvloop" | "boost_asio" | "asio" => {
            Some(("tokio", "Production async runtime"))
        }
        "numpy" | "scipy" => Some(("ndarray", "N-dimensional array processing")),
        "pandas" | "polars" => Some(("polars", "Fast DataFrame library")),
        "re2" | "regex" => Some(("regex", "Linear-time regular expressions")),
        "dayjs" | "moment" | "luxon" | "dateutil" => Some(("chrono", "Date and time library")),
        "grpc" | "@grpc/grpc-js" | "grpcio" | "protobuf" => {
            Some(("tonic", "gRPC and Protocol Buffers over HTTP/2"))
        }
        "openssl" | "cryptography" => Some(("rustls", "Memory-safe pure-Rust TLS")),
        "maturin" | "cython" | "cffi" => Some(("pyo3", "Rust bindings for Python")),
        "node-gyp" | "node-addon-api" | "@napi-rs/cli" => {
            Some(("napi", "Node-API (napi-rs) native addon bridge"))
        }
        "pybind11" | "swig" | "boost" => Some(("cxx", "Safe C++/Rust FFI bridge")),
        _ => match ecosystem {
            "python" if lower.starts_with("uvicorn") => Some(("tokio", "Async runtime for HTTP")),
            _ => None,
        },
    }
}

pub fn parse_package_json_deps(text: &str) -> Vec<String> {
    let Ok(val) = parse_json(text) else {
        return Vec::new();
    };
    let Some(obj) = val.as_object() else {
        return Vec::new();
    };
    let mut deps = BTreeSet::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(map) = obj.get(section).and_then(JsonValue::as_object) {
            for key in map.keys() {
                deps.insert(key.to_owned());
            }
        }
    }
    deps.into_iter().collect()
}

fn normalize_python_dep_name(spec: &str) -> Option<String> {
    let trimmed = spec
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ',');
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
        return None;
    }
    let name: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

pub fn parse_requirements_txt_deps(text: &str) -> Vec<String> {
    let mut deps = BTreeSet::new();
    for line in text.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if let Some(name) = normalize_python_dep_name(code) {
            deps.insert(name);
        }
    }
    deps.into_iter().collect()
}

pub fn parse_pyproject_toml_deps(text: &str) -> Vec<String> {
    let mut deps = BTreeSet::new();
    let mut in_deps_array = false;
    let mut in_poetry_deps = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_poetry_deps = line == "[tool.poetry.dependencies]";
            in_deps_array = false;
            continue;
        }
        if in_poetry_deps {
            if let Some((key, _)) = line.split_once('=') {
                let k = key.trim();
                if k != "python" && !k.is_empty() {
                    deps.insert(k.to_owned());
                }
            }
            continue;
        }
        if line.starts_with("dependencies") && line.contains('=') && line.contains('[') {
            in_deps_array = true;
            if let Some(after_open) = line.split_once('[').map(|(_, r)| r) {
                let slice = after_open.split(']').next().unwrap_or(after_open);
                for item in slice.split(',') {
                    if let Some(name) = normalize_python_dep_name(item) {
                        deps.insert(name);
                    }
                }
                if after_open.contains(']') {
                    in_deps_array = false;
                }
            }
            continue;
        }
        if in_deps_array {
            let slice = line.split(']').next().unwrap_or(line);
            for item in slice.split(',') {
                if let Some(name) = normalize_python_dep_name(item) {
                    deps.insert(name);
                }
            }
            if line.contains(']') {
                in_deps_array = false;
            }
        }
    }
    deps.into_iter().collect()
}

pub fn parse_go_mod_deps(text: &str) -> Vec<String> {
    let mut deps = BTreeSet::new();
    let mut in_require = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require = true;
            continue;
        }
        if in_require {
            if line == ")" {
                in_require = false;
                continue;
            }
            if let Some(module) = line.split_whitespace().next() {
                deps.insert(module.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("require ")
            && let Some(module) = rest.split_whitespace().next()
        {
            deps.insert(module.to_owned());
        }
    }
    deps.into_iter().collect()
}

pub fn parse_cmake_deps(text: &str) -> Vec<String> {
    let mut deps = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        let lower = line.to_ascii_lowercase();
        for prefix in ["find_package(", "fetchcontent_declare("] {
            if let Some(pos) = lower.find(prefix) {
                let after = &line[pos + prefix.len()..];
                let inner = after.split(')').next().unwrap_or(after);
                if let Some(pkg) = inner.split_whitespace().next() {
                    let clean = pkg.trim_matches('"');
                    if !clean.is_empty() {
                        deps.insert(clean.to_owned());
                    }
                }
            }
        }
    }
    deps.into_iter().collect()
}

pub fn parse_vcpkg_json_deps(text: &str) -> Vec<String> {
    let Ok(val) = parse_json(text) else {
        return Vec::new();
    };
    let Some(arr) = val
        .as_object()
        .and_then(|o| o.get("dependencies"))
        .and_then(JsonValue::as_array)
    else {
        return Vec::new();
    };
    let mut deps = BTreeSet::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            deps.insert(s.to_owned());
        } else if let Some(name) = item
            .as_object()
            .and_then(|o| o.get("name"))
            .and_then(JsonValue::as_str)
        {
            deps.insert(name.to_owned());
        }
    }
    deps.into_iter().collect()
}

pub fn parse_conanfile_txt_deps(text: &str) -> Vec<String> {
    let mut deps = BTreeSet::new();
    let mut in_requires = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_requires = line == "[requires]";
            continue;
        }
        if in_requires && let Some(name) = line.split('/').next() {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                deps.insert(trimmed.to_owned());
            }
        }
    }
    deps.into_iter().collect()
}

pub(crate) fn collect_crate_recommendations(cwd: &Path) -> Vec<CrateRecommendation> {
    let mut sources: Vec<(&str, Vec<String>)> = Vec::new();
    if let Ok(text) = fs::read_to_string(cwd.join("package.json")) {
        sources.push(("node", parse_package_json_deps(&text)));
    }
    if let Ok(text) = fs::read_to_string(cwd.join("pyproject.toml")) {
        sources.push(("python", parse_pyproject_toml_deps(&text)));
    }
    if let Ok(text) = fs::read_to_string(cwd.join("requirements.txt")) {
        sources.push(("python", parse_requirements_txt_deps(&text)));
    }
    if let Ok(text) = fs::read_to_string(cwd.join("go.mod")) {
        sources.push(("go", parse_go_mod_deps(&text)));
    }
    if let Ok(text) = fs::read_to_string(cwd.join("CMakeLists.txt")) {
        sources.push(("cpp", parse_cmake_deps(&text)));
    }
    if let Ok(text) = fs::read_to_string(cwd.join("vcpkg.json")) {
        sources.push(("cpp", parse_vcpkg_json_deps(&text)));
    }
    if let Ok(text) = fs::read_to_string(cwd.join("conanfile.txt")) {
        sources.push(("cpp", parse_conanfile_txt_deps(&text)));
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (eco, pkgs) in sources {
        for pkg in pkgs {
            if let Some((crate_name, notes)) = map_package_to_crate(eco, &pkg)
                && seen.insert((pkg.to_ascii_lowercase(), crate_name))
            {
                out.push(CrateRecommendation {
                    source_package: pkg,
                    ecosystem: eco.to_owned(),
                    rust_crate: crate_name.to_owned(),
                    notes: notes.to_owned(),
                });
            }
        }
    }
    out
}

pub(crate) fn estimate_ffi_surface(dir: &Path) -> usize {
    let mut total = 0;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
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
            total += estimate_ffi_surface(&path);
        } else if meta.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(
                ext,
                "rs" | "go"
                    | "c"
                    | "h"
                    | "cpp"
                    | "cc"
                    | "cxx"
                    | "hpp"
                    | "kt"
                    | "kts"
                    | "swift"
                    | "py"
                    | "ts"
                    | "js"
            )
            && let Ok(content) = fs::read_to_string(&path)
        {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("//export ")
                    || trimmed.contains("extern \"C\"")
                    || trimmed.contains("#[no_mangle]")
                    || trimmed.contains("JNIEXPORT")
                    || trimmed.contains("external fun ")
                    || trimmed.contains("PyModule")
                    || trimmed.contains("#[pyfunction]")
                    || trimmed.contains("#[napi]")
                {
                    total += 1;
                }
            }
        }
    }
    total
}

pub(crate) fn recommend_bridge(
    languages: &BTreeMap<String, LangStats>,
    detected_bridges: &[String],
) -> Option<String> {
    if detected_bridges
        .iter()
        .any(|b| b == "pyo3" || b == "maturin")
        || languages.contains_key("python")
    {
        return Some("pyo3".to_owned());
    }
    if detected_bridges.iter().any(|b| b == "napi")
        || languages.contains_key("typescript")
        || languages.contains_key("javascript")
    {
        return Some("napi-rs".to_owned());
    }
    if detected_bridges.iter().any(|b| b == "cxx")
        || languages.contains_key("cpp")
        || languages.contains_key("c")
    {
        return Some("cxx".to_owned());
    }
    if detected_bridges
        .iter()
        .any(|b| b == "uniffi" || b == "swift-ffi")
        || languages.contains_key("swift")
    {
        return Some("uniffi".to_owned());
    }
    if detected_bridges
        .iter()
        .any(|b| b == "jni" || b == "kotlin-jni")
        || languages.contains_key("kotlin")
    {
        return Some("jni".to_owned());
    }
    None
}

pub(crate) fn build_migration_phases(
    cwd: &Path,
    strategy: &str,
    recommended_bridge: Option<&str>,
    ffi_surface_count: usize,
    recs: &[CrateRecommendation],
) -> Vec<MigrationPhase> {
    let has_cargo_toml = cwd.join("Cargo.toml").exists();
    let proj_name = cwd
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("migrated-core");
    let scaffold_cmd = if has_cargo_toml {
        format!("ohmyrust new lib {proj_name}-core --member")
    } else if strategy == "rust-anything" {
        format!("ohmyrust new workspace {proj_name}-rs")
    } else {
        format!("ohmyrust new lib {proj_name}-rs")
    };
    let harness_desc = if strategy == "rust-anything" {
        "Set up a `rust-anything` module-by-module golden parity test harness against the existing implementation."
    } else {
        "Profile the application and isolate the top hot path using a `fast-anything` parity benchmark harness."
    };

    let mut phase3 = Vec::new();
    if let Some(bridge) = recommended_bridge {
        phase3.push(format!(
            "Wire FFI boundary via `{bridge}` ({ffi_surface_count} detected FFI entry points)."
        ));
    } else {
        phase3.push(format!(
            "Keep Rust internals pure and verify FFI surface ({ffi_surface_count} detected entry points)."
        ));
    }
    if !recs.is_empty() {
        let crates: Vec<&str> = recs
            .iter()
            .map(|r| r.rust_crate.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        phase3.push(format!(
            "Add mapped Rust dependencies to Cargo.toml: {}.",
            crates.join(", ")
        ));
    }
    phase3.push(
        "Run `ohmyrust audit --strict` and `ohmyrust gate --strict` before cutover.".to_owned(),
    );

    vec![
        MigrationPhase {
            phase: 1,
            title: "Hot-Path & Parity Harness".to_owned(),
            steps: vec![
                harness_desc.to_owned(),
                "Freeze golden input/output fixtures for leaf pure-logic functions.".to_owned(),
            ],
        },
        MigrationPhase {
            phase: 2,
            title: "Scaffold Rust Target".to_owned(),
            steps: vec![
                format!("Run `{scaffold_cmd}` to create the Rust crate with BeautifulRust lints."),
                "Run `ohmyrust init --apply --ci github` if migrating in-place.".to_owned(),
            ],
        },
        MigrationPhase {
            phase: 3,
            title: "Dependency & FFI Bridge Wiring".to_owned(),
            steps: phase3,
        },
    ]
}

pub fn format_markdown(report: &PortReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "# ohmyrust Port Plan — `{}`",
        sanitize_terminal_text(&report.recommended_strategy)
    ));
    lines.push(String::new());
    lines.push(format!(
        "- **Workspace**: `{}`",
        sanitize_terminal_text(&report.cwd.display().to_string())
    ));
    lines.push(format!(
        "- **Rationale**: {}",
        sanitize_terminal_text(&report.rationale)
    ));
    lines.push(format!(
        "- **FFI Surface Count**: {}",
        report.ffi_surface_count
    ));
    if let Some(bridge) = &report.recommended_bridge {
        lines.push(format!(
            "- **Recommended Bridge**: `{}`",
            sanitize_terminal_text(bridge)
        ));
    }

    if !report.languages.is_empty() {
        lines.push(String::new());
        lines.push("## Languages".to_owned());
        lines.push(String::new());
        lines.push("| Language | Files | Lines |".to_owned());
        lines.push("| --- | ---: | ---: |".to_owned());
        for (lang, stats) in &report.languages {
            lines.push(format!("| `{lang}` | {} | {} |", stats.files, stats.lines));
        }
    }

    if !report.crate_recommendations.is_empty() {
        lines.push(String::new());
        lines.push("## Crate Recommendations".to_owned());
        lines.push(String::new());
        lines.push("| Source Package | Ecosystem | Rust Crate | Notes |".to_owned());
        lines.push("| --- | --- | --- | --- |".to_owned());
        for rec in &report.crate_recommendations {
            lines.push(format!(
                "| `{}` | {} | `{}` | {} |",
                sanitize_terminal_text(&rec.source_package),
                sanitize_terminal_text(&rec.ecosystem),
                sanitize_terminal_text(&rec.rust_crate),
                sanitize_terminal_text(&rec.notes)
            ));
        }
    }

    if !report.migration_phases.is_empty() {
        lines.push(String::new());
        lines.push("## Phased Migration Checklist".to_owned());
        for phase in &report.migration_phases {
            lines.push(String::new());
            lines.push(format!(
                "### Phase {}: {}",
                phase.phase,
                sanitize_terminal_text(&phase.title)
            ));
            for step in &phase.steps {
                lines.push(format!("- [ ] {}", sanitize_terminal_text(step)));
            }
        }
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_language_manifests_and_maps_crates() {
        let pkg_json = r#"{"dependencies":{"express":"^4.19","axios":"^1.7"},"devDependencies":{"zod":"^3.0"}}"#;
        let node = parse_package_json_deps(pkg_json);
        assert!(node.contains(&"express".to_owned()));
        assert!(node.contains(&"zod".to_owned()));

        let pyproj =
            "[project]\ndependencies = [\n  \"fastapi>=0.115\",\n  \"httpx[http2]>=0.27\",\n]\n";
        let py = parse_pyproject_toml_deps(pyproj);
        assert!(py.contains(&"fastapi".to_owned()));
        assert!(py.contains(&"httpx".to_owned()));

        let go_mod = "module demo\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/spf13/cobra v1.8.0\n)\n";
        let go = parse_go_mod_deps(go_mod);
        assert!(go.contains(&"github.com/gin-gonic/gin".to_owned()));
        assert_eq!(
            map_package_to_crate("go", "github.com/gin-gonic/gin").map(|(c, _)| c),
            Some("axum")
        );

        let cmake = "find_package(nlohmann_json REQUIRED)\nFetchContent_Declare(spdlog GIT_REPOSITORY ...)\n";
        let cpp = parse_cmake_deps(cmake);
        assert!(cpp.contains(&"nlohmann_json".to_owned()));
        assert!(cpp.contains(&"spdlog".to_owned()));
    }

    #[test]
    fn analyze_port_reports_crate_recs_ffi_surface_and_clean_markdown() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ohmyrust-port-plan-{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir temp");
        fs::write(
            dir.join("package.json"),
            r#"{"dependencies":{"express":"^4.19","axios":"^1.7"}}"#,
        )
        .expect("write package.json");
        fs::write(
            dir.join("bridge.rs"),
            "#[napi]\npub fn fast_sum(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .expect("write bridge.rs");
        fs::write(dir.join("index.ts"), "export const x = 1;\n").expect("write index.ts");

        let report = crate::port::analyze_port(Some(&dir));
        assert!(report.ffi_surface_count >= 1);
        assert_eq!(report.recommended_bridge.as_deref(), Some("napi-rs"));
        assert!(
            report
                .crate_recommendations
                .iter()
                .any(|r| r.rust_crate == "axum")
        );
        assert_eq!(report.migration_phases.len(), 3);

        let json = report.to_json();
        let obj = json.as_object().expect("json object");
        assert!(obj.contains_key("crate_recommendations"));
        assert!(obj.contains_key("ffi_surface_count"));
        assert!(obj.contains_key("migration_phases"));

        let md = format_markdown(&report);
        assert!(md.contains("## Crate Recommendations"));
        assert!(md.contains("## Phased Migration Checklist"));
        assert!(!md.contains('\x1b'));

        let _ = fs::remove_dir_all(&dir);
    }
}
