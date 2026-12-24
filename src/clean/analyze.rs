use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::{ArgCursor, required_value};
use crate::deps::{CargoPaths, cargo_paths, locked_versions};
use crate::fs_util::resolve_cwd;
use crate::json::JsonValue;

#[derive(Debug, Clone)]
struct Artifact {
    path: String,
    bytes: u64,
}

#[derive(Debug)]
struct StaleCrate {
    name: String,
    version: String,
    active_versions: Vec<String>,
}

fn category(relative: &Path) -> &'static str {
    for component in relative.parent().unwrap_or(relative).components() {
        let name = component.as_os_str().to_string_lossy();
        match name.as_ref() {
            "deps" => return "deps",
            "incremental" => return "incremental",
            "build" => return "build",
            "doc" => return "doc",
            _ => {}
        }
    }
    let components: Vec<_> = relative.components().collect();
    if components.len() == 2
        && matches!(
            components[0].as_os_str().to_string_lossy().as_ref(),
            "debug" | "release"
        )
        && components[1]
            .as_os_str()
            .to_string_lossy()
            .chars()
            .next()
            .is_some_and(|character| character != '.')
    {
        let name = components[1].as_os_str().to_string_lossy();
        if !matches!(name.as_ref(), "CACHEDIR.TAG")
            && ![".d", ".json", ".lock", ".rmeta"]
                .iter()
                .any(|ext| name.ends_with(ext))
        {
            return "top_level";
        }
    }
    "other"
}

fn walk_target(target: &Path) -> Result<Vec<Artifact>, String> {
    if !super::is_real_dir(target) {
        return Ok(Vec::new());
    }
    let mut pending = vec![target.to_path_buf()];
    let mut artifacts = Vec::new();
    while let Some(directory) = pending.pop() {
        let entries =
            fs::read_dir(&directory).map_err(|err| format!("{}: {err}", directory.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| format!("{}: {err}", directory.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|err| format!("{}: {err}", path.display()))?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file() {
                let metadata = entry
                    .metadata()
                    .map_err(|err| format!("{}: {err}", path.display()))?;
                let relative = path.strip_prefix(target).unwrap_or(&path);
                artifacts.push(Artifact {
                    path: relative.to_string_lossy().replace('\\', "/"),
                    bytes: metadata.len(),
                });
            }
        }
    }
    artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(artifacts)
}

fn valid_version(version: &str) -> bool {
    let (without_build, build) = version
        .split_once('+')
        .map_or((version, None), |(base, suffix)| (base, Some(suffix)));
    if build.is_some_and(|value| {
        value.is_empty()
            || !value
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
    }) {
        return false;
    }
    let (core, prerelease) = without_build
        .split_once('-')
        .map_or((without_build, None), |(core, suffix)| (core, Some(suffix)));
    if prerelease.is_some_and(|value| {
        value.is_empty()
            || !value
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
    }) {
        return false;
    }
    core.split('.').count() == 3 && core.split('.').all(|part| part.parse::<u64>().is_ok())
}

fn package_name_version(directory: &str) -> Option<(String, String)> {
    for (index, _) in directory.match_indices('-').rev() {
        let version = &directory[index + 1..];
        let name = &directory[..index];
        if !name.is_empty() && valid_version(version) {
            return Some((name.to_owned(), version.to_owned()));
        }
    }
    None
}

fn dependency_versions(
    artifacts: &[Artifact],
    target: &Path,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut packages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for artifact in artifacts.iter().filter(|entry| entry.path.ends_with(".d")) {
        if !artifact
            .path
            .split('/')
            .any(|component| component == "deps")
        {
            continue;
        }
        let path = target.join(&artifact.path);
        let Ok(contents) = fs::read_to_string(path) else {
            continue;
        };
        let normalized = contents.replace('\\', "/");
        let segments: Vec<_> = normalized.split('/').collect();
        for index in 2..segments.len() {
            if segments[index - 2] != "registry" || segments[index - 1] != "src" {
                continue;
            }
            if let Some(package) = segments.get(index + 1)
                && let Some((name, version)) = package_name_version(package)
            {
                packages.entry(name).or_default().insert(version);
            }
        }
    }
    packages
}

fn stale_crates(paths: &CargoPaths, artifacts: &[Artifact]) -> Vec<StaleCrate> {
    // Workspace members share the Cargo.lock in the workspace root.
    let locked = locked_versions(&paths.workspace_root);
    dependency_versions(artifacts, &paths.target_directory)
        .into_iter()
        .flat_map(|(name, versions)| {
            let active = locked.get(&name).cloned().unwrap_or_default();
            versions
                .into_iter()
                .filter(|version| !active.contains(version))
                .map(|version| StaleCrate {
                    name: name.clone(),
                    version,
                    active_versions: active.clone(),
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

fn as_i64(value: u64) -> JsonValue {
    JsonValue::Integer(i64::try_from(value).unwrap_or(i64::MAX))
}

fn analyze(cwd: &Path, top: usize) -> Result<(JsonValue, String), String> {
    let paths = cargo_paths(cwd);
    let target = &paths.target_directory;
    let target_exists = super::is_real_dir(target);
    let artifacts = walk_target(target)?;
    let all_artifacts = artifacts.clone();
    let mut totals = BTreeMap::from([
        ("deps", 0_u64),
        ("incremental", 0_u64),
        ("build", 0_u64),
        ("doc", 0_u64),
        ("top_level", 0_u64),
        ("other", 0_u64),
    ]);
    let mut total_bytes = 0_u64;
    for artifact in &artifacts {
        let item_category = category(Path::new(&artifact.path));
        if let Some(total) = totals.get_mut(item_category) {
            *total = total.saturating_add(artifact.bytes);
        }
        total_bytes = total_bytes.saturating_add(artifact.bytes);
    }
    let mut largest = artifacts;
    largest.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    largest.truncate(top);
    let category_json = JsonValue::Object(
        totals
            .iter()
            .map(|(name, bytes)| ((*name).to_owned(), as_i64(*bytes)))
            .collect(),
    );
    let top_json = JsonValue::Array(
        largest
            .iter()
            .map(|artifact| {
                JsonValue::from_pairs(vec![
                    ("path", JsonValue::String(artifact.path.clone())),
                    ("bytes", as_i64(artifact.bytes)),
                ])
            })
            .collect(),
    );
    let stale = stale_crates(&paths, &all_artifacts);
    let stale_json = JsonValue::Array(
        stale
            .iter()
            .map(|entry| {
                JsonValue::from_pairs(vec![
                    ("name", JsonValue::String(entry.name.clone())),
                    ("version", JsonValue::String(entry.version.clone())),
                    (
                        "active_versions",
                        JsonValue::Array(
                            entry
                                .active_versions
                                .iter()
                                .cloned()
                                .map(JsonValue::String)
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    );
    let value = JsonValue::from_pairs(vec![
        (
            "target",
            JsonValue::String(target.to_string_lossy().into_owned()),
        ),
        ("target_exists", JsonValue::Bool(target_exists)),
        ("total_bytes", as_i64(total_bytes)),
        ("categories", category_json),
        ("top_artifacts", top_json),
        ("stale_crates", stale_json),
    ]);
    let mut text = format!("{} disk usage: {total_bytes} bytes\n", target.display());
    for (name, bytes) in totals {
        text.push_str(&format!("  {name:<12} {bytes:>12} bytes\n"));
    }
    text.push_str("Largest artifacts:\n");
    for artifact in largest {
        text.push_str(&format!(
            "  {:>12} bytes  {}\n",
            artifact.bytes, artifact.path
        ));
    }
    if !stale.is_empty() {
        text.push_str("Dependency versions missing from Cargo.lock:\n");
        for entry in stale {
            text.push_str(&format!("  {} {}\n", entry.name, entry.version));
        }
    }
    Ok((value, text))
}

pub(super) fn run(args: &[String]) -> Result<(JsonValue, String, i32), String> {
    let mut cur = ArgCursor::new(args);
    let mut cwd = None;
    let mut top = 20_usize;
    while let Some(arg) = cur.next_arg() {
        if matches!(arg, "--analyze" | "--json" | "-h" | "--help") {
            continue;
        } else if let Some(value) = required_value(&mut cur, arg, "--cwd")? {
            cwd = Some(PathBuf::from(value));
        } else if let Some(value) = required_value(&mut cur, arg, "--top")? {
            top = value
                .parse::<usize>()
                .ok()
                .filter(|count| (1..=1000).contains(count))
                .ok_or("--top must be between 1 and 1000")?;
        } else {
            return Err(format!("Unexpected argument '{arg}' with --analyze"));
        }
    }
    let cwd = resolve_cwd(cwd.as_deref());
    let (value, text) = analyze(&cwd, top)?;
    Ok((value, text, 0))
}

#[cfg(test)]
mod tests {
    use super::{category, package_name_version};
    use std::path::Path;

    #[test]
    fn identifies_target_categories_and_crate_versions() {
        assert_eq!(category(Path::new("debug/deps/libdemo-abc.rlib")), "deps");
        assert_eq!(category(Path::new("release/my-app")), "top_level");
        assert_eq!(
            package_name_version("demo-util-1.2.3-alpha.1"),
            Some(("demo-util".to_owned(), "1.2.3-alpha.1".to_owned()))
        );
    }
}
