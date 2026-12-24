use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::{ArgCursor, OutputMode, cli_error, required_value};
use crate::fs_util::{probe_command, resolve_cwd, run_command_with_timeout};
use crate::json::{JsonValue, parse_json};

#[derive(Debug, Clone)]
pub struct DuplicateCrate {
    pub name: String,
    pub versions: Vec<String>,
    /// Top-level (root) crates that pull in each version, keyed by version.
    ///
    /// A root is a package no other package depends on (typically a
    /// workspace member), so a version listed under its own name is a
    /// direct/top-level crate while other names show it is transitive.
    /// When a version is only reachable through a dependency cycle (no
    /// root exists), its direct parents are reported instead.
    pub pulled_by: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct DepsOptions {
    pub cwd: Option<PathBuf>,
    pub fail_on_duplicates: bool,
    pub fail_on_openssl: bool,
}

#[derive(Debug, Clone)]
pub struct DepsReport {
    pub status: String,
    pub exit_code: i32,
    pub cwd: PathBuf,
    pub has_cargo_lock: bool,
    pub has_openssl_sys: bool,
    pub total_packages: usize,
    pub duplicates: Vec<DuplicateCrate>,
    pub recommendations: Vec<String>,
}

fn strip_toml_quotes(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        rest.split('\'').next()
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
struct LockPackage {
    name: String,
    version: String,
    /// Raw `dependencies = [...]` entries, e.g. `syn 2.0.100` or
    /// `syn 2.0.100 (registry+https://github.com/rust-lang/crates.io-index)`.
    dependencies: Vec<String>,
}

fn quoted_strings(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let mut value = String::new();
            for inner in chars.by_ref() {
                if inner == ch {
                    break;
                }
                value.push(inner);
            }
            out.push(value);
        }
    }
    out
}

/// Minimal zero-dependency `Cargo.lock` parser (v3 and v4 share the
/// `[[package]]` / `dependencies = [...]` layout handled here).
fn parse_cargo_lock(content: &str) -> Vec<LockPackage> {
    let mut packages = Vec::new();
    let mut current: Option<LockPackage> = None;
    let mut in_dependencies = false;

    let flush = |current: &mut Option<LockPackage>, packages: &mut Vec<LockPackage>| {
        if let Some(pkg) = current.take()
            && !pkg.name.is_empty()
            && !pkg.version.is_empty()
        {
            packages.push(pkg);
        }
    };

    for line in content.lines() {
        let trimmed = line.trim();
        if in_dependencies {
            if let Some(pkg) = current.as_mut() {
                pkg.dependencies.extend(quoted_strings(trimmed));
            }
            if trimmed.contains(']') {
                in_dependencies = false;
            }
            continue;
        }
        if trimmed == "[[package]]" {
            flush(&mut current, &mut packages);
            current = Some(LockPackage::default());
            continue;
        }
        if trimmed.starts_with('[') {
            flush(&mut current, &mut packages);
            continue;
        }
        let Some(pkg) = current.as_mut() else {
            continue;
        };
        if let Some(rest) = trimmed.strip_prefix("dependencies")
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
        {
            pkg.dependencies.extend(quoted_strings(after_eq));
            in_dependencies = after_eq.contains('[') && !after_eq.contains(']');
        } else if let Some(rest) = trimmed.strip_prefix("name")
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
            && let Some(val) = strip_toml_quotes(after_eq)
        {
            pkg.name = val.to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("version")
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
            && let Some(val) = strip_toml_quotes(after_eq)
        {
            pkg.version = val.to_owned();
        }
    }
    flush(&mut current, &mut packages);
    packages
}

/// Resolves a lockfile dependency entry to matching package indices.
/// Entries are `name`, `name version`, or `name version (source)`.
fn resolve_dependency<'a>(
    spec: &str,
    packages: &'a [LockPackage],
) -> impl Iterator<Item = usize> + 'a {
    let mut parts = spec.split_whitespace();
    let name = parts.next().unwrap_or_default().to_owned();
    let version = parts
        .next()
        .filter(|v| !v.starts_with('('))
        .map(str::to_owned);
    packages.iter().enumerate().filter_map(move |(idx, pkg)| {
        let version_matches = version.as_deref().is_none_or(|v| v == pkg.version);
        (pkg.name == name && version_matches).then_some(idx)
    })
}

/// Directories that Cargo uses for the project in `cwd`.
#[derive(Debug)]
pub(crate) struct CargoPaths {
    pub(crate) workspace_root: PathBuf,
    pub(crate) target_directory: PathBuf,
}

pub(crate) fn cargo_paths(cwd: &Path) -> CargoPaths {
    // Cargo resolves workspace roots, environment overrides and .cargo/config.toml.
    // Metadata is offline and does not build the project. Keep inspection useful
    // for saved reports when Cargo or a valid manifest is unavailable.
    let options = [
        "metadata",
        "--format-version",
        "1",
        "--no-deps",
        "--offline",
    ];
    run_command_with_timeout("cargo", &options, Some(cwd), Duration::from_secs(5))
        .ok()
        .filter(|result| result.exit_code == 0)
        .and_then(|result| parse_json(&result.stdout).ok())
        .and_then(|metadata| {
            let fields = metadata.as_object()?;
            let path = |key| fields.get(key)?.as_str().map(PathBuf::from);
            Some(CargoPaths {
                workspace_root: path("workspace_root")?,
                target_directory: path("target_directory")?,
            })
        })
        .unwrap_or_else(|| CargoPaths {
            workspace_root: cwd.to_path_buf(),
            target_directory: cwd.join("target"),
        })
}

/// Parses `Cargo.lock` into the active versions for each crate, without spawning subprocesses.
pub(crate) fn locked_versions(cwd: &Path) -> BTreeMap<String, Vec<String>> {
    let Ok(content) = fs::read_to_string(cwd.join("Cargo.lock")) else {
        return BTreeMap::new();
    };
    let mut pkg_versions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pkg in parse_cargo_lock(&content) {
        pkg_versions.entry(pkg.name).or_default().push(pkg.version);
    }
    for versions in pkg_versions.values_mut() {
        versions.sort();
        versions.dedup();
    }
    pkg_versions
}

/// Names of the root crates that (transitively) pull in `starts`.
/// Walks reverse dependency edges with a visited set, so cycles
/// terminate; a cycle with no root falls back to direct parents.
fn top_level_parents(
    starts: &[usize],
    parents: &[BTreeSet<usize>],
    packages: &[LockPackage],
) -> Vec<String> {
    let mut roots: BTreeSet<&str> = BTreeSet::new();
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut stack: Vec<usize> = starts.to_vec();
    while let Some(idx) = stack.pop() {
        if !visited.insert(idx) {
            continue;
        }
        if parents[idx].is_empty() {
            roots.insert(packages[idx].name.as_str());
        } else {
            stack.extend(parents[idx].iter().copied());
        }
    }
    if roots.is_empty() {
        for &start in starts {
            for &parent in &parents[start] {
                roots.insert(packages[parent].name.as_str());
            }
        }
    }
    if roots.is_empty() {
        for &start in starts {
            roots.insert(packages[start].name.as_str());
        }
    }
    roots.into_iter().map(str::to_owned).collect()
}

fn duplicates_from_packages(packages: &[LockPackage]) -> Vec<DuplicateCrate> {
    let mut pkg_versions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for pkg in packages {
        pkg_versions
            .entry(pkg.name.as_str())
            .or_default()
            .insert(pkg.version.as_str());
    }

    // Reverse edges: parents[child] = packages that depend on child.
    let mut parents: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); packages.len()];
    for (idx, pkg) in packages.iter().enumerate() {
        for spec in &pkg.dependencies {
            for target in resolve_dependency(spec, packages) {
                parents[target].insert(idx);
            }
        }
    }

    let mut duplicates = Vec::new();
    for (name, versions) in pkg_versions {
        if versions.len() <= 1 {
            continue;
        }
        let versions: Vec<String> = versions.into_iter().map(str::to_owned).collect();
        let mut pulled_by = BTreeMap::new();
        for version in &versions {
            let starts: Vec<usize> = packages
                .iter()
                .enumerate()
                .filter(|(_, pkg)| pkg.name == name && &pkg.version == version)
                .map(|(idx, _)| idx)
                .collect();
            pulled_by.insert(
                version.clone(),
                top_level_parents(&starts, &parents, packages),
            );
        }
        duplicates.push(DuplicateCrate {
            name: name.to_owned(),
            versions,
            pulled_by,
        });
    }
    duplicates
}

/// Parses `Cargo.lock` and returns crates with multiple distinct versions (without spawning subprocesses).
pub(crate) fn find_duplicate_crates(cwd: &Path) -> Vec<DuplicateCrate> {
    let Ok(content) = fs::read_to_string(cwd.join("Cargo.lock")) else {
        return Vec::new();
    };
    duplicates_from_packages(&parse_cargo_lock(&content))
}

pub fn analyze_deps(cwd_opt: Option<&Path>) -> DepsReport {
    analyze_deps_with_options(&DepsOptions {
        cwd: cwd_opt.map(Path::to_path_buf),
        ..DepsOptions::default()
    })
}

pub fn analyze_deps_with_options(opts: &DepsOptions) -> DepsReport {
    let cwd = resolve_cwd(opts.cwd.as_deref());
    let lock_path = cwd.join("Cargo.lock");
    if !lock_path.exists() {
        return DepsReport {
            status: "ok".to_owned(),
            exit_code: 0,
            cwd,
            has_cargo_lock: false,
            has_openssl_sys: false,
            total_packages: 0,
            duplicates: Vec::new(),
            recommendations: vec![
                "No Cargo.lock found; run `cargo generate-lockfile` or `cargo check` first."
                    .to_owned(),
            ],
        };
    }

    let content = fs::read_to_string(&lock_path).unwrap_or_default();
    let packages = parse_cargo_lock(&content);
    let total_packages = packages.len();
    let has_openssl_sys = packages.iter().any(|pkg| pkg.name == "openssl-sys");
    let has_native_tls = packages.iter().any(|pkg| pkg.name == "native-tls");
    let duplicates = duplicates_from_packages(&packages);

    let mut recommendations = Vec::new();
    if !duplicates.is_empty() {
        recommendations.push(format!(
            "Found {} duplicate crate(s) in Cargo.lock; run `cargo tree -d` or `cargo deny check bans` to inspect.",
            duplicates.len()
        ));
    }
    if has_openssl_sys || has_native_tls {
        recommendations.push(
            "Detected openssl-sys/native-tls in Cargo.lock; prefer pure-Rust `rustls` to simplify cross-compilation."
                .to_owned(),
        );
    }
    if probe_command("cargo", &["audit", "--version"]).is_some()
        && let Ok(res) = run_command_with_timeout(
            "cargo",
            &["audit", "--json", "--no-fetch"],
            Some(&cwd),
            Duration::from_secs(15),
        )
        && let Ok(val) = parse_json(&res.stdout)
        && let Some(vulns) = val
            .as_object()
            .and_then(|o| o.get("vulnerabilities"))
            .and_then(JsonValue::as_object)
            .and_then(|v| v.get("count"))
        && let Some(count_str) = match vulns {
            JsonValue::Integer(i) if *i > 0 => Some(i.to_string()),
            JsonValue::Number(n) if *n > 0.0 => Some(format!("{n:.0}")),
            _ => None,
        }
    {
        recommendations.push(format!(
            "cargo-audit (offline DB) reported {count_str} vulnerability/advisory hit(s); run `cargo audit`."
        ));
    }

    let fail_dups = opts.fail_on_duplicates && !duplicates.is_empty();
    let fail_openssl = opts.fail_on_openssl && (has_openssl_sys || has_native_tls);
    let failed = fail_dups || fail_openssl;

    DepsReport {
        status: if failed { "fail" } else { "ok" }.to_owned(),
        exit_code: if failed { 2 } else { 0 },
        cwd,
        has_cargo_lock: true,
        has_openssl_sys,
        total_packages,
        duplicates,
        recommendations,
    }
}

impl DepsReport {
    pub fn to_json(&self) -> JsonValue {
        let dups_json: Vec<JsonValue> = self
            .duplicates
            .iter()
            .map(|d| {
                JsonValue::from_pairs(vec![
                    ("name", JsonValue::String(d.name.clone())),
                    (
                        "versions",
                        JsonValue::Array(
                            d.versions.iter().cloned().map(JsonValue::String).collect(),
                        ),
                    ),
                    (
                        "pulled_by",
                        JsonValue::Object(
                            d.pulled_by
                                .iter()
                                .map(|(version, parents)| {
                                    (
                                        version.clone(),
                                        JsonValue::Array(
                                            parents
                                                .iter()
                                                .cloned()
                                                .map(JsonValue::String)
                                                .collect(),
                                        ),
                                    )
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();

        JsonValue::from_pairs(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            (
                "cwd",
                JsonValue::String(self.cwd.to_string_lossy().into_owned()),
            ),
            ("has_cargo_lock", JsonValue::Bool(self.has_cargo_lock)),
            ("has_openssl_sys", JsonValue::Bool(self.has_openssl_sys)),
            (
                "total_packages",
                JsonValue::Integer(i64::try_from(self.total_packages).unwrap_or(0)),
            ),
            (
                "duplicate_count",
                JsonValue::Integer(i64::try_from(self.duplicates.len()).unwrap_or(0)),
            ),
            ("duplicates", JsonValue::Array(dups_json)),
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
}

const USAGE: &str =
    "Usage: ohmyrust deps [--cwd <dir>] [--fail-on-duplicates] [--fail-on-openssl] [--json]";

pub fn run_cli(args: &[String]) -> i32 {
    let mut opts = DepsOptions::default();
    let mut mode = OutputMode::Human;
    let mut cur = ArgCursor::new(args);
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!("{USAGE}");
            return 0;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else if arg == "--fail-on-duplicates" {
            opts.fail_on_duplicates = true;
        } else if arg == "--fail-on-openssl" {
            opts.fail_on_openssl = true;
        } else {
            match required_value(&mut cur, arg, "--cwd") {
                Ok(Some(val)) => {
                    opts.cwd = Some(PathBuf::from(val));
                    continue;
                }
                Ok(None) => {}
                Err(err) => return cli_error(mode, &err),
            }
            return cli_error(mode, &format!("Unexpected argument '{arg}'"));
        }
    }

    let report = analyze_deps_with_options(&opts);
    match mode {
        OutputMode::Json => println!("{}", report.to_json().to_pretty_string()),
        OutputMode::Human => {
            println!(
                "ohmyrust deps — {} packages, {} duplicate crate(s) ({})",
                report.total_packages,
                report.duplicates.len(),
                report.cwd.display()
            );
            for d in &report.duplicates {
                let versions: Vec<String> = d
                    .versions
                    .iter()
                    .map(|version| match d.pulled_by.get(version) {
                        Some(parents) if !parents.is_empty() => {
                            format!("{version} (pulled by {})", parents.join(", "))
                        }
                        _ => version.clone(),
                    })
                    .collect();
                println!("  - {}: {}", d.name, versions.join(", "));
            }
            for r in &report.recommendations {
                println!("  * {r}");
            }
        }
    }

    report.exit_code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn duplicates(lock: &str) -> Vec<DuplicateCrate> {
        duplicates_from_packages(&parse_cargo_lock(lock))
    }

    #[test]
    fn v4_reports_top_level_parent_per_duplicate_version() {
        // `app` pulls syn 1 transitively via `mid`; `tool` depends on
        // syn 2 directly. Both roots should be named, not `mid`.
        let dups = duplicates(
            r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "mid",
]

[[package]]
name = "mid"
version = "0.1.0"
dependencies = [
 "syn 1.0.109",
]

[[package]]
name = "tool"
version = "0.1.0"
dependencies = [
 "syn 2.0.100",
]

[[package]]
name = "syn"
version = "1.0.109"

[[package]]
name = "syn"
version = "2.0.100"
"#,
        );
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].name, "syn");
        assert_eq!(dups[0].versions, ["1.0.109", "2.0.100"]);
        assert_eq!(dups[0].pulled_by["1.0.109"], ["app"]);
        assert_eq!(dups[0].pulled_by["2.0.100"], ["tool"]);
    }

    #[test]
    fn v3_inline_dependencies_with_source_suffix() {
        let dups = duplicates(
            r#"
version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["syn 1.0.109 (registry+https://github.com/rust-lang/crates.io-index)"]

[[package]]
name = "syn"
version = "1.0.109"

[[package]]
name = "syn"
version = "2.0.100"
"#,
        );
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].pulled_by["1.0.109"], ["app"]);
        // No parent at all: the crate itself is top-level.
        assert_eq!(dups[0].pulled_by["2.0.100"], ["syn"]);
    }

    #[test]
    fn dependency_cycle_terminates_and_falls_back_to_direct_parent() {
        let dups = duplicates(
            r#"
version = 4

[[package]]
name = "a"
version = "0.1.0"
dependencies = [
 "b",
 "syn 1.0.109",
]

[[package]]
name = "b"
version = "0.1.0"
dependencies = [
 "a",
]

[[package]]
name = "syn"
version = "1.0.109"

[[package]]
name = "syn"
version = "2.0.100"
"#,
        );
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].pulled_by["1.0.109"], ["a"]);
        assert_eq!(dups[0].pulled_by["2.0.100"], ["syn"]);
    }

    #[test]
    fn shared_root_is_listed_once_per_version() {
        let dups = duplicates(
            r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "left",
 "right",
]

[[package]]
name = "left"
version = "0.1.0"
dependencies = [
 "syn 1.0.109",
]

[[package]]
name = "right"
version = "0.1.0"
dependencies = [
 "syn 1.0.109",
 "syn 2.0.100",
]

[[package]]
name = "syn"
version = "1.0.109"

[[package]]
name = "syn"
version = "2.0.100"
"#,
        );
        assert_eq!(dups[0].pulled_by["1.0.109"], ["app"]);
        assert_eq!(dups[0].pulled_by["2.0.100"], ["app"]);
    }

    #[test]
    fn json_includes_pulled_by() {
        let report = DepsReport {
            status: "ok".to_owned(),
            exit_code: 0,
            cwd: PathBuf::from("."),
            has_cargo_lock: true,
            has_openssl_sys: false,
            total_packages: 3,
            duplicates: duplicates(
                "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"syn 1.0.109\",\n]\n\n[[package]]\nname = \"syn\"\nversion = \"1.0.109\"\n\n[[package]]\nname = \"syn\"\nversion = \"2.0.100\"\n",
            ),
            recommendations: Vec::new(),
        };
        let json = report.to_json().to_compact_string();
        assert!(
            json.contains(r#""pulled_by":{"1.0.109":["app"],"2.0.100":["syn"]}"#),
            "{json}"
        );
    }
}
