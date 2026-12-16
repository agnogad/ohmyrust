use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::audit::{Finding, Severity};
use crate::audit_cargo::{parse_dep_table_header, strip_toml_inline_comment};
use crate::audit_scope::classify_path;
use crate::toml_util::toml_bracket_delta;

const HEAVY_CRATES: &[&str] = &["reqwest", "sqlx", "chrono", "hyper"];

fn is_heavy_default_crate(name: &str) -> bool {
    HEAVY_CRATES.contains(&name) || name.starts_with("aws-sdk-")
}

#[derive(Debug)]
pub(crate) struct ManifestInput {
    pub(crate) rel: String,
    pub(crate) content: String,
    pub(crate) has_lib: bool,
}

#[derive(Debug)]
struct ParsedManifest<'a> {
    rel: &'a str,
    is_workspace_root: bool,
    has_lib: bool,
    workspace_msrv: Option<String>,
    package_msrv: Option<(String, usize)>,
    workspace_deps: BTreeSet<String>,
    member_deps: Vec<DepEntry>,
}

#[derive(Debug)]
struct DepEntry {
    crate_name: String,
    version: Option<String>,
    uses_workspace: bool,
    disables_default_features: bool,
    is_dev: bool,
    line: usize,
}

fn extract_quoted_value(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim();
    for quote in ['"', '\''] {
        if let Some(rest) = trimmed.strip_prefix(quote)
            && let Some(end) = rest.find(quote)
        {
            let val = &rest[..end];
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn extract_inline_field(block: &str, key: &str) -> Option<String> {
    let bytes = block.as_bytes();
    let mut start = 0;
    while let Some(pos) = block[start..].find(key) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !(bytes[abs - 1].is_ascii_alphanumeric()
                || bytes[abs - 1] == b'_'
                || bytes[abs - 1] == b'-');
        let after = &block[abs + key.len()..];
        let trimmed_after = after.trim_start();
        if before_ok && let Some(rhs) = trimmed_after.strip_prefix('=') {
            let rhs = rhs.trim_start();
            if let Some(q) = extract_quoted_value(rhs) {
                return Some(q);
            }
            let token: String = rhs
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if !token.is_empty() {
                return Some(token);
            }
        }
        start = abs + key.len();
    }
    None
}

fn is_dev_section_header(inner_hdr: &str) -> bool {
    inner_hdr == "dev-dependencies"
        || inner_hdr.starts_with("dev-dependencies.")
        || inner_hdr.contains(".dev-dependencies")
}

fn parse_manifest(input: &ManifestInput) -> ParsedManifest<'_> {
    let raw_lines: Vec<&str> = input.content.lines().collect();
    let mut idx = 0;
    let mut section = String::new();
    let mut in_dep_section = false;
    let mut in_workspace_deps = false;
    let mut is_dev = false;
    let mut subtable_crate: Option<String> = None;
    let mut subtable_start_line = 0_usize;
    let mut subtable_version: Option<String> = None;
    let mut subtable_workspace = false;
    let mut subtable_no_default = false;

    let mut is_workspace_root = false;
    let mut workspace_msrv: Option<String> = None;
    let mut package_msrv: Option<(String, usize)> = None;
    let mut workspace_deps: BTreeSet<String> = BTreeSet::new();
    let mut member_deps: Vec<DepEntry> = Vec::new();

    let flush_subtable = |subtable_crate: &mut Option<String>,
                          in_ws_deps: bool,
                          is_dev_sec: bool,
                          start_line: usize,
                          ver: &mut Option<String>,
                          uses_ws: &mut bool,
                          no_def: &mut bool,
                          ws_deps: &mut BTreeSet<String>,
                          m_deps: &mut Vec<DepEntry>| {
        if let Some(krate) = subtable_crate.take() {
            if in_ws_deps {
                ws_deps.insert(krate);
            } else {
                m_deps.push(DepEntry {
                    crate_name: krate,
                    version: ver.take(),
                    uses_workspace: *uses_ws,
                    disables_default_features: *no_def,
                    is_dev: is_dev_sec,
                    line: start_line,
                });
            }
        }
        *ver = None;
        *uses_ws = false;
        *no_def = false;
    };

    while idx < raw_lines.len() {
        let trimmed = strip_toml_inline_comment(raw_lines[idx]).trim();
        if trimmed.is_empty() {
            idx += 1;
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            flush_subtable(
                &mut subtable_crate,
                in_workspace_deps,
                is_dev,
                subtable_start_line,
                &mut subtable_version,
                &mut subtable_workspace,
                &mut subtable_no_default,
                &mut workspace_deps,
                &mut member_deps,
            );
            let inner = &trimmed[1..trimmed.len() - 1];
            section = inner.trim().to_owned();
            if section == "workspace" || section.starts_with("workspace.") {
                is_workspace_root = true;
            }
            (in_dep_section, subtable_crate) = parse_dep_table_header(&section);
            in_workspace_deps = section == "workspace.dependencies"
                || section.starts_with("workspace.dependencies.");
            is_dev = is_dev_section_header(&section);
            subtable_start_line = idx + 1;
            idx += 1;
            continue;
        }

        let start_line = idx + 1;
        let mut block = trimmed.to_owned();
        let (ob, cb) = toml_bracket_delta(trimmed, '{', '}');
        let (ok, ck) = toml_bracket_delta(trimmed, '[', ']');
        let mut depth = ob.saturating_sub(cb) + ok.saturating_sub(ck);
        while depth > 0 && idx + 1 < raw_lines.len() {
            idx += 1;
            let next_trimmed = strip_toml_inline_comment(raw_lines[idx]).trim();
            if !next_trimmed.is_empty() {
                block.push(' ');
                block.push_str(next_trimmed);
                let (ob, cb) = toml_bracket_delta(next_trimmed, '{', '}');
                let (ok, ck) = toml_bracket_delta(next_trimmed, '[', ']');
                depth = depth
                    .saturating_add(ob)
                    .saturating_sub(cb)
                    .saturating_add(ok)
                    .saturating_sub(ck);
            }
        }

        if let Some((lhs, rhs)) = block.split_once('=') {
            let key = lhs.trim().trim_matches(&['"', '\''][..]);
            let rhs_trim = rhs.trim();
            if section == "workspace.package" && key == "rust-version" {
                workspace_msrv = extract_quoted_value(rhs_trim);
            } else if section == "package" && key == "rust-version" {
                let is_ws = extract_inline_field(rhs_trim, "workspace").as_deref() == Some("true");
                if !is_ws && let Some(ver) = extract_quoted_value(rhs_trim) {
                    package_msrv = Some((ver, start_line));
                }
            } else if subtable_crate.is_some() {
                if key == "version" {
                    subtable_version = extract_quoted_value(rhs_trim);
                } else if key == "workspace" && rhs_trim == "true" {
                    subtable_workspace = true;
                } else if (key == "default-features" || key == "default_features")
                    && rhs_trim == "false"
                {
                    subtable_no_default = true;
                }
            } else if in_dep_section {
                if in_workspace_deps {
                    workspace_deps.insert(key.to_owned());
                } else if !key.contains('.') {
                    let (version, uses_workspace, disables_default_features) =
                        if rhs_trim.starts_with('{') {
                            let ver = extract_inline_field(rhs_trim, "version");
                            let ws = extract_inline_field(rhs_trim, "workspace").as_deref()
                                == Some("true");
                            let no_def = extract_inline_field(rhs_trim, "default-features")
                                .or_else(|| extract_inline_field(rhs_trim, "default_features"))
                                .as_deref()
                                == Some("false");
                            (ver, ws, no_def)
                        } else {
                            (extract_quoted_value(rhs_trim), false, false)
                        };
                    member_deps.push(DepEntry {
                        crate_name: key.to_owned(),
                        version,
                        uses_workspace,
                        disables_default_features,
                        is_dev,
                        line: start_line,
                    });
                }
            }
        }
        idx += 1;
    }

    flush_subtable(
        &mut subtable_crate,
        in_workspace_deps,
        is_dev,
        subtable_start_line,
        &mut subtable_version,
        &mut subtable_workspace,
        &mut subtable_no_default,
        &mut workspace_deps,
        &mut member_deps,
    );

    ParsedManifest {
        rel: &input.rel,
        is_workspace_root,
        has_lib: input.has_lib,
        workspace_msrv,
        package_msrv,
        workspace_deps,
        member_deps,
    }
}

pub(crate) fn audit_workspace_and_features(
    cwd: &Path,
    manifests: &[ManifestInput],
) -> Vec<Finding> {
    let _ = cwd;
    let parsed: Vec<ParsedManifest<'_>> = manifests.iter().map(parse_manifest).collect();

    let mut findings = Vec::new();

    // 1. HEAVY_DEFAULT_FEATURES (applies to any library crate, single-crate or workspace).
    for m in &parsed {
        if !m.has_lib {
            continue;
        }
        for dep in &m.member_deps {
            if dep.is_dev || dep.uses_workspace || dep.disables_default_features {
                continue;
            }
            if is_heavy_default_crate(&dep.crate_name) {
                findings.push(Finding {
                    rule: "HEAVY_DEFAULT_FEATURES".to_owned(),
                    severity: Severity::Warn,
                    file: m.rel.to_owned(),
                    line: dep.line,
                    scope: classify_path(m.rel),
                    message: format!(
                        "Library crate depends on '{}' without default-features = false; disable default features and enable only what is needed.",
                        dep.crate_name
                    ),
                });
            }
        }
    }

    // 2. Workspace-only rules: skip completely for single-crate repositories without [workspace].
    let ws_roots: Vec<&ParsedManifest<'_>> =
        parsed.iter().filter(|m| m.is_workspace_root).collect();
    if ws_roots.is_empty() {
        return findings;
    }

    let ws_msrv = ws_roots.iter().find_map(|m| m.workspace_msrv.as_deref());
    let mut ws_deps: BTreeSet<&str> = BTreeSet::new();
    for root in &ws_roots {
        for dep in &root.workspace_deps {
            ws_deps.insert(dep.as_str());
        }
    }

    // 2a. WORKSPACE_MSRV_DRIFT
    let members: Vec<&ParsedManifest<'_>> =
        parsed.iter().filter(|m| !m.is_workspace_root).collect();
    if let Some(expected_msrv) = ws_msrv {
        for m in &members {
            if let Some((member_msrv, line)) = &m.package_msrv
                && member_msrv != expected_msrv
            {
                findings.push(Finding {
                    rule: "WORKSPACE_MSRV_DRIFT".to_owned(),
                    severity: Severity::Warn,
                    file: m.rel.to_owned(),
                    line: *line,
                    scope: classify_path(m.rel),
                    message: format!(
                        "Member rust-version \"{member_msrv}\" differs from [workspace.package].rust-version \"{expected_msrv}\"; inherit with rust-version.workspace = true."
                    ),
                });
            }
        }
    } else {
        let mut baseline_msrv: Option<&str> = None;
        for m in &members {
            if let Some((member_msrv, line)) = &m.package_msrv {
                match baseline_msrv {
                    None => baseline_msrv = Some(member_msrv.as_str()),
                    Some(base) if base != member_msrv => {
                        findings.push(Finding {
                            rule: "WORKSPACE_MSRV_DRIFT".to_owned(),
                            severity: Severity::Warn,
                            file: m.rel.to_owned(),
                            line: *line,
                            scope: classify_path(m.rel),
                            message: format!(
                                "Member rust-version \"{member_msrv}\" diverges from workspace peer MSRV \"{base}\"; standardize via [workspace.package].rust-version."
                            ),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    // 2b. WORKSPACE_DEP_DUPLICATION
    // Track explicit versions across members to detect conflicting versions even when not in [workspace.dependencies].
    let mut seen_versions: BTreeMap<&str, Vec<(&str, &str, usize)>> = BTreeMap::new();
    let mut flagged_ws_dups: BTreeSet<(&str, usize, &str)> = BTreeSet::new();

    for m in &members {
        for dep in &m.member_deps {
            if dep.uses_workspace {
                continue;
            }
            let Some(ver) = dep.version.as_deref() else {
                continue;
            };
            if ws_deps.contains(dep.crate_name.as_str()) {
                flagged_ws_dups.insert((m.rel, dep.line, dep.crate_name.as_str()));
                findings.push(Finding {
                    rule: "WORKSPACE_DEP_DUPLICATION".to_owned(),
                    severity: Severity::Warn,
                    file: m.rel.to_owned(),
                    line: dep.line,
                    scope: classify_path(m.rel),
                    message: format!(
                        "Dependency '{}' hardcodes version \"{ver}\" even though it is declared in [workspace.dependencies]; use `{} = {{ workspace = true }}`.",
                        dep.crate_name, dep.crate_name
                    ),
                });
            } else {
                seen_versions
                    .entry(dep.crate_name.as_str())
                    .or_default()
                    .push((ver, m.rel, dep.line));
            }
        }
    }

    for (crate_name, entries) in seen_versions {
        let distinct: BTreeSet<&str> = entries.iter().map(|(v, _, _)| *v).collect();
        if distinct.len() <= 1 {
            continue;
        }
        let baseline = entries.first().map_or("", |(v, _, _)| *v);
        for &(ver, rel, line) in &entries {
            if ver != baseline && !flagged_ws_dups.contains(&(rel, line, crate_name)) {
                findings.push(Finding {
                    rule: "WORKSPACE_DEP_DUPLICATION".to_owned(),
                    severity: Severity::Warn,
                    file: rel.to_owned(),
                    line,
                    scope: classify_path(rel),
                    message: format!(
                        "Dependency '{crate_name}' specifies conflicting version \"{ver}\" (peer uses \"{baseline}\"); unify in [workspace.dependencies]."
                    ),
                });
            }
        }
    }

    findings
}
