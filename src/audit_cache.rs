use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::VERSION;
use crate::audit::{Finding, Severity, Waiver};
use crate::audit_cargo::strip_toml_inline_comment;
use crate::audit_scope::{Scope, normalize_rel};
use crate::json::{JsonValue, parse_json};

const CACHE_REL_PATH: &str = ".ohmyrust/audit-cache.json";
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceMember {
    pub(crate) name: Option<String>,
    pub(crate) rel_dir: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedFileEntry {
    pub(crate) path: String,
    pub(crate) len: u64,
    pub(crate) hash: String,
    pub(crate) lines: usize,
    pub(crate) production_lines: usize,
    pub(crate) inline_waived: usize,
    pub(crate) findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub(crate) struct AuditCache {
    version: String,
    fingerprint: String,
    entries: BTreeMap<String, CachedFileEntry>,
    dirty: bool,
}

pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub(crate) fn hash_hex(bytes: &[u8]) -> String {
    format!("{:016x}", fnv1a_64(bytes))
}

pub(crate) fn waivers_fingerprint(waivers: &[Waiver]) -> String {
    let mut buf = String::new();
    for w in waivers {
        buf.push_str(&w.rule);
        buf.push('\0');
        buf.push_str(&w.reason);
        buf.push('\0');
        if let Some(ref f) = w.file {
            buf.push_str(f);
        }
        buf.push('\0');
        if let Some(ref e) = w.expires {
            buf.push_str(e);
        }
        buf.push('\n');
    }
    hash_hex(buf.as_bytes())
}

impl AuditCache {
    pub(crate) fn empty(fingerprint: &str) -> Self {
        Self {
            version: VERSION.to_owned(),
            fingerprint: fingerprint.to_owned(),
            entries: BTreeMap::new(),
            dirty: false,
        }
    }

    pub(crate) fn load(cwd: &Path, expected_fingerprint: &str) -> Self {
        let path = cwd.join(CACHE_REL_PATH);
        let Ok(content) = fs::read_to_string(path) else {
            return Self::empty(expected_fingerprint);
        };
        let Ok(JsonValue::Object(root)) = parse_json(&content) else {
            return Self::empty(expected_fingerprint);
        };
        let version = root.get("version").and_then(JsonValue::as_str);
        let fingerprint = root.get("fingerprint").and_then(JsonValue::as_str);
        if version != Some(VERSION) || fingerprint != Some(expected_fingerprint) {
            return Self::empty(expected_fingerprint);
        }
        let mut entries = BTreeMap::new();
        if let Some(JsonValue::Array(arr)) = root.get("entries") {
            for item in arr {
                if let Some(entry) = parse_entry(item) {
                    entries.insert(entry.path.to_owned(), entry);
                }
            }
        }
        Self {
            version: VERSION.to_owned(),
            fingerprint: expected_fingerprint.to_owned(),
            entries,
            dirty: false,
        }
    }

    pub(crate) fn get(&self, rel: &str, len: u64, content_hash: &str) -> Option<&CachedFileEntry> {
        let entry = self.entries.get(rel)?;
        if entry.len == len && entry.hash == content_hash {
            Some(entry)
        } else {
            None
        }
    }

    pub(crate) fn insert(&mut self, entry: CachedFileEntry) {
        self.entries.insert(entry.path.to_owned(), entry);
        self.dirty = true;
    }

    pub(crate) fn save(&self, cwd: &Path) {
        if !self.dirty && cwd.join(CACHE_REL_PATH).is_file() {
            return;
        }
        let path = cwd.join(CACHE_REL_PATH);
        if let Some(parent) = path.parent()
            && fs::create_dir_all(parent).is_err()
        {
            return;
        }
        let entries_json: Vec<JsonValue> = self
            .entries
            .values()
            .map(|e| {
                let findings: Vec<JsonValue> = e
                    .findings
                    .iter()
                    .map(|f| {
                        JsonValue::from_pairs(vec![
                            ("rule", JsonValue::String(f.rule.to_owned())),
                            (
                                "severity",
                                JsonValue::String(f.severity.as_str().to_owned()),
                            ),
                            ("file", JsonValue::String(f.file.to_owned())),
                            (
                                "line",
                                JsonValue::Integer(i64::try_from(f.line).unwrap_or(0)),
                            ),
                            ("message", JsonValue::String(f.message.to_owned())),
                            ("scope", JsonValue::String(f.scope.as_str().to_owned())),
                        ])
                    })
                    .collect();
                JsonValue::from_pairs(vec![
                    ("path", JsonValue::String(e.path.to_owned())),
                    ("len", JsonValue::Integer(i64::try_from(e.len).unwrap_or(0))),
                    ("hash", JsonValue::String(e.hash.to_owned())),
                    (
                        "lines",
                        JsonValue::Integer(i64::try_from(e.lines).unwrap_or(0)),
                    ),
                    (
                        "production_lines",
                        JsonValue::Integer(i64::try_from(e.production_lines).unwrap_or(0)),
                    ),
                    (
                        "inline_waived",
                        JsonValue::Integer(i64::try_from(e.inline_waived).unwrap_or(0)),
                    ),
                    ("findings", JsonValue::Array(findings)),
                ])
            })
            .collect();
        let doc = JsonValue::from_pairs(vec![
            ("version", JsonValue::String(self.version.to_owned())),
            (
                "fingerprint",
                JsonValue::String(self.fingerprint.to_owned()),
            ),
            ("entries", JsonValue::Array(entries_json)),
        ]);
        if let Err(err) = fs::write(path, doc.to_compact_string()) {
            eprintln!("warning: could not write audit cache: {err}");
        }
    }
}

pub(crate) type FileScanFn = fn(&Path, &str) -> (Vec<Finding>, usize, usize, usize);

pub(crate) struct ScanSummary {
    pub(crate) lines_scanned: usize,
    pub(crate) production_lines_scanned: usize,
    pub(crate) inline_waived: usize,
    pub(crate) findings: Vec<Finding>,
}

pub(crate) fn scan_rs_files(
    cwd: &Path,
    rs_files: &[PathBuf],
    waivers: &[Waiver],
    use_cache: CacheMode,
    scan_fn: FileScanFn,
) -> ScanSummary {
    let fingerprint = waivers_fingerprint(waivers);
    let caching = matches!(use_cache, CacheMode::Enabled);
    let mut cache = if caching {
        AuditCache::load(cwd, &fingerprint)
    } else {
        AuditCache::empty(&fingerprint)
    };

    let mut to_scan: Vec<(PathBuf, String, u64, String)> = Vec::new();
    let mut per_file: Vec<(String, Vec<Finding>, usize, usize, usize)> = Vec::new();
    for file in rs_files {
        let rel = normalize_rel(cwd, file);
        if let Ok(bytes) = fs::read(file) {
            let len = u64::try_from(bytes.len()).unwrap_or(0);
            let digest = hash_hex(&bytes);
            if caching && let Some(hit) = cache.get(&rel, len, &digest) {
                per_file.push((
                    rel,
                    hit.findings.clone(),
                    hit.inline_waived,
                    hit.lines,
                    hit.production_lines,
                ));
                continue;
            }
            to_scan.push((file.to_path_buf(), rel, len, digest));
        } else {
            to_scan.push((file.to_path_buf(), rel, 0, String::new()));
        }
    }

    let scanned: Vec<CachedFileEntry> = if to_scan.len() >= 8 {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(to_scan.len());
        let chunk_size = to_scan.len().div_ceil(workers);
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for chunk in to_scan.chunks(chunk_size) {
                handles.push(s.spawn(move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    for (file, rel, len, digest) in chunk {
                        let (ff, iw, lc, pc) = scan_fn(file, rel);
                        local.push(CachedFileEntry {
                            path: rel.to_owned(),
                            len: *len,
                            hash: digest.to_owned(),
                            lines: lc,
                            production_lines: pc,
                            inline_waived: iw,
                            findings: ff,
                        });
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .flatten()
                .collect()
        })
    } else {
        to_scan
            .into_iter()
            .map(|(file, rel, len, digest)| {
                let (ff, iw, lc, pc) = scan_fn(&file, &rel);
                CachedFileEntry {
                    path: rel,
                    len,
                    hash: digest,
                    lines: lc,
                    production_lines: pc,
                    inline_waived: iw,
                    findings: ff,
                }
            })
            .collect()
    };

    for entry in scanned {
        per_file.push((
            entry.path.to_owned(),
            entry.findings.clone(),
            entry.inline_waived,
            entry.lines,
            entry.production_lines,
        ));
        if caching && !entry.hash.is_empty() {
            cache.insert(entry);
        }
    }
    per_file.sort_by(|a, b| a.0.cmp(&b.0));

    let mut summary = ScanSummary {
        lines_scanned: 0,
        production_lines_scanned: 0,
        inline_waived: 0,
        findings: Vec::new(),
    };
    for (_, ff, iw, lc, pc) in per_file {
        summary.lines_scanned += lc;
        summary.production_lines_scanned += pc;
        summary.inline_waived += iw;
        summary.findings.extend(ff);
    }
    if caching {
        cache.save(cwd);
    }
    summary
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CacheMode {
    Enabled,
    Disabled,
}

fn json_usize(v: Option<&JsonValue>) -> Option<usize> {
    match v {
        Some(JsonValue::Integer(n)) => usize::try_from(*n).ok(),
        _ => None,
    }
}

fn json_u64(v: Option<&JsonValue>) -> Option<u64> {
    match v {
        Some(JsonValue::Integer(n)) => u64::try_from(*n).ok(),
        _ => None,
    }
}

fn parse_scope(s: &str) -> Option<Scope> {
    match s {
        "production" => Some(Scope::Production),
        "test" => Some(Scope::Test),
        "bench" => Some(Scope::Bench),
        "example" => Some(Scope::Example),
        "build-script" => Some(Scope::BuildScript),
        _ => None,
    }
}

fn parse_severity(s: &str) -> Option<Severity> {
    match s {
        "error" => Some(Severity::Error),
        "warn" => Some(Severity::Warn),
        _ => None,
    }
}

fn parse_entry(val: &JsonValue) -> Option<CachedFileEntry> {
    let map = val.as_object()?;
    let path = map.get("path")?.as_str()?.to_owned();
    let len = json_u64(map.get("len"))?;
    let hash = map.get("hash")?.as_str()?.to_owned();
    let lines = json_usize(map.get("lines"))?;
    let production_lines = json_usize(map.get("production_lines"))?;
    let inline_waived = json_usize(map.get("inline_waived"))?;
    let mut findings = Vec::new();
    if let Some(JsonValue::Array(arr)) = map.get("findings") {
        for item in arr {
            let f = item.as_object()?;
            let rule = f.get("rule")?.as_str()?.to_owned();
            let severity = parse_severity(f.get("severity")?.as_str()?)?;
            let file = f.get("file")?.as_str()?.to_owned();
            let line = json_usize(f.get("line"))?;
            let message = f.get("message")?.as_str()?.to_owned();
            let scope = parse_scope(f.get("scope")?.as_str()?)?;
            findings.push(Finding {
                rule,
                severity,
                file,
                line,
                message,
                scope,
            });
        }
    }
    Some(CachedFileEntry {
        path,
        len,
        hash,
        lines,
        production_lines,
        inline_waived,
        findings,
    })
}

fn parse_package_name(cargo_toml: &str) -> Option<String> {
    let mut in_package = false;
    for raw in cargo_toml.lines() {
        let line = strip_toml_inline_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "name"
        {
            let trimmed = val.trim();
            for quote in ['"', '\''] {
                if let Some(rest) = trimmed.strip_prefix(quote)
                    && let Some(end) = rest.find(quote)
                {
                    return Some(rest[..end].to_owned());
                }
            }
        }
    }
    None
}

fn parse_workspace_arrays(cargo_toml: &str) -> (Vec<String>, Vec<String>) {
    let mut in_workspace = false;
    let mut active_key: Option<&str> = None;
    let mut members = Vec::new();
    let mut exclude = Vec::new();
    let mut buf = String::new();

    for raw in cargo_toml.lines() {
        let line = strip_toml_inline_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if active_key.is_none() && line.starts_with('[') && line.ends_with(']') {
            in_workspace = line == "[workspace]";
            continue;
        }
        if !in_workspace {
            continue;
        }
        if active_key.is_none() {
            if let Some((key, rhs)) = line.split_once('=') {
                let k = key.trim();
                if k == "members" || k == "exclude" {
                    active_key = Some(k);
                    buf.clear();
                    buf.push_str(rhs.trim());
                }
            }
        } else {
            buf.push(' ');
            buf.push_str(line);
        }
        if let Some(k) = active_key
            && buf.contains(']')
        {
            let parsed = extract_quoted_strings(&buf);
            if k == "members" {
                members.extend(parsed);
            } else {
                exclude.extend(parsed);
            }
            active_key = None;
            buf.clear();
        }
    }
    (members, exclude)
}

fn extract_quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            let mut s = String::new();
            for ch in chars.by_ref() {
                if ch == c {
                    break;
                }
                s.push(ch);
            }
            if !s.is_empty() {
                out.push(s);
            }
        }
    }
    out
}

fn glob_match(pattern: &str, path: &str) -> bool {
    let pat = pattern.trim_matches('/');
    let p = path.trim_matches('/');
    if pat == p {
        return true;
    }
    let pat_segs: Vec<&str> = pat.split('/').collect();
    let path_segs: Vec<&str> = p.split('/').collect();
    glob_segs_match(&pat_segs, &path_segs)
}

fn glob_segs_match(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            glob_segs_match(&pat[1..], path)
                || (!path.is_empty() && glob_segs_match(pat, &path[1..]))
        }
        (Some(p), Some(s)) => {
            wildcard_segment_match(p, s) && glob_segs_match(&pat[1..], &path[1..])
        }
        _ => false,
    }
}

fn wildcard_segment_match(pat: &str, seg: &str) -> bool {
    if pat == "*" {
        return true;
    }
    if !pat.contains('*') {
        return pat == seg;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    let mut rest = seg;
    for (idx, part) in parts.iter().enumerate() {
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx + 1 == parts.len() {
            return rest.ends_with(part);
        } else {
            let Some(pos) = rest.find(part) else {
                return false;
            };
            rest = &rest[pos + part.len()..];
        }
    }
    true
}

fn collect_member_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "node_modules" {
            continue;
        }
        let full = entry.path();
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if full.join("Cargo.toml").is_file() {
            out.push(full.to_path_buf());
        }
        collect_member_dirs(&full, out);
    }
}

pub(crate) fn discover_workspace_members(cwd: &Path) -> Vec<WorkspaceMember> {
    let root_manifest = cwd.join("Cargo.toml");
    let Ok(root_content) = fs::read_to_string(&root_manifest) else {
        return Vec::new();
    };
    let (member_pats, exclude_pats) = parse_workspace_arrays(&root_content);
    let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
    let mut members = Vec::new();

    if let Some(root_name) = parse_package_name(&root_content) {
        seen_dirs.insert(String::new());
        members.push(WorkspaceMember {
            name: Some(root_name),
            rel_dir: String::new(),
        });
    }

    if !member_pats.is_empty() {
        let mut candidate_dirs = Vec::new();
        collect_member_dirs(cwd, &mut candidate_dirs);
        candidate_dirs.sort();
        for dir in candidate_dirs {
            let rel = normalize_rel(cwd, &dir);
            let included = member_pats.iter().any(|pat| glob_match(pat, &rel));
            let excluded = exclude_pats.iter().any(|pat| glob_match(pat, &rel));
            if included && !excluded && seen_dirs.insert(rel.to_owned()) {
                let name = fs::read_to_string(dir.join("Cargo.toml"))
                    .ok()
                    .and_then(|c| parse_package_name(&c));
                members.push(WorkspaceMember { name, rel_dir: rel });
            }
        }
    }
    members
}

pub(crate) fn resolve_member_prefixes(
    cwd: &Path,
    requested: &[String],
) -> Result<Vec<String>, String> {
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let members = discover_workspace_members(cwd);
    let mut prefixes = Vec::new();
    for raw in requested {
        let req = raw.trim().trim_matches('/');
        if req.is_empty() {
            continue;
        }
        let matched = members.iter().find(|m| {
            m.name.as_deref() == Some(req)
                || m.rel_dir == req
                || (!m.rel_dir.is_empty() && m.rel_dir.rsplit('/').next() == Some(req))
        });
        if let Some(m) = matched {
            if !prefixes.contains(&m.rel_dir) {
                prefixes.push(m.rel_dir.to_owned());
            }
        } else {
            let available: Vec<String> = members
                .iter()
                .map(|m| match (&m.name, m.rel_dir.is_empty()) {
                    (Some(n), true) => format!("{n} (root)"),
                    (Some(n), false) => format!("{n} ({})", m.rel_dir),
                    (None, _) => m.rel_dir.clone(),
                })
                .collect();
            return Err(format!(
                "unknown workspace member `{req}` (available: {})",
                if available.is_empty() {
                    "none".to_owned()
                } else {
                    available.join(", ")
                }
            ));
        }
    }
    Ok(prefixes)
}

pub(crate) fn path_matches_members(rel: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    prefixes.iter().any(|prefix| {
        if prefix.is_empty() {
            true
        } else {
            rel == prefix
                || rel
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_star_and_doublestar() {
        assert!(glob_match("crates/*", "crates/core"));
        assert!(!glob_match("crates/*", "crates/core/sub"));
        assert!(glob_match("apps/**", "apps/web"));
        assert!(glob_match("apps/**", "apps/web/api"));
        assert!(glob_match("crates/a", "crates/a"));
    }

    #[test]
    fn fnv1a_is_deterministic_and_sensitive() {
        assert_eq!(hash_hex(b"hello"), hash_hex(b"hello"));
        assert_ne!(hash_hex(b"hello"), hash_hex(b"hello!"));
    }
}
