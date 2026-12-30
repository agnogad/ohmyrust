//! Deterministic evidence for audit findings. Saved cases are snapshots, not approvals.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::audit::{AuditOptions, AuditReport, RULES, run_audit, validate_members};
use crate::audit_scope::{Scope, classify_path};
use crate::audit_strip::has_hardcoded_secret;
use crate::cli::{ArgCursor, case_command_output, push_csv, required_value};
use crate::fs_util::{atomic_write, resolve_cwd};
use crate::json::{JsonValue, parse_json};
use crate::prescribe::recipe;
use crate::receipt::fnv1a_64_hex;

pub(crate) const CASES_PATH: &str = ".ohmyrust/cases.json";
pub(crate) const SCHEMA: JsonValue = JsonValue::Integer(1);
// Version 2: the case ID includes the scope of in-file test findings.
pub(crate) const CASES_SCHEMA: JsonValue = JsonValue::Integer(2);
pub(crate) const DEFAULT_CONTEXT: usize = 2;
const MAX_CONTEXT: usize = 50;
const MAX_EXCERPT_CHARS: usize = 500;

#[derive(Debug, Clone, Copy, Default)]
pub enum ScopeFilter {
    All,
    #[default]
    Production,
}

impl ScopeFilter {
    pub(crate) fn parse(s: &str) -> Result<Self, String> {
        match s {
            "all" => Ok(Self::All),
            "production" => Ok(Self::Production),
            _ => Err("scope must be production or all".to_owned()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InvestigationOptions {
    pub cwd: PathBuf,
    pub rule: Option<String>,
    pub finding: Option<String>,
    pub scope: ScopeFilter,
    pub context: usize,
    pub save: bool,
    pub output: Option<String>,
    pub members: Vec<String>,
    pub no_cache: bool,
}

#[derive(Debug, Clone)]
struct Evidence {
    line: usize,
    excerpt: String,
}

#[derive(Debug, Clone)]
pub struct Case {
    pub id: String,
    pub rule: String,
    pub severity: &'static str,
    pub file: String,
    pub lines: Vec<usize>,
    pub message: String,
    pub scope: Scope,
    pub source_hash: String,
    evidence: Vec<Evidence>,
}

#[derive(Debug, Clone)]
pub struct InvestigationReport {
    pub audit: AuditReport,
    pub cases: Vec<Case>,
}

pub(crate) fn text(s: impl Into<String>) -> JsonValue {
    JsonValue::String(s.into())
}

pub(crate) fn count(n: usize) -> JsonValue {
    JsonValue::Integer(i64::try_from(n).unwrap_or(i64::MAX))
}

pub(crate) fn strings(items: &[&str]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| text(*s)).collect())
}

pub(crate) fn get<'a>(obj: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    obj.as_object()?.get(key)
}

pub(crate) fn audit_summary(report: &AuditReport) -> JsonValue {
    JsonValue::from_pairs(vec![
        ("score", JsonValue::Integer(i64::from(report.score))),
        ("errors", count(report.errors)),
        ("warnings", count(report.warnings)),
        ("waived_count", count(report.waived_count)),
        ("files_scanned", count(report.files_scanned)),
    ])
}

pub(crate) fn owned_path(cwd: &Path, rel: &str) -> Result<PathBuf, String> {
    let path = Path::new(rel);
    if rel.is_empty() || rel.contains('\\') || rel.contains(':') {
        return Err(format!("Invalid workspace path: {rel}"));
    }
    let mut full = cwd.to_path_buf();
    for part in path.components() {
        let Component::Normal(name) = part else {
            return Err(format!("Invalid workspace path: {rel}"));
        };
        full.push(name);
        match fs::symlink_metadata(&full) {
            Ok(meta) if meta.file_type().is_symlink() || is_reparse_point(&meta) => {
                return Err(format!("Refusing linked workspace path: {rel}"));
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("Cannot inspect {rel}: {e}")),
        }
    }
    Ok(full)
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    meta.file_attributes() & 0x0400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_: &fs::Metadata) -> bool {
    false
}

pub(crate) fn workspace_lock(cwd: &Path) -> Option<String> {
    fs::read_to_string(owned_path(cwd, "Cargo.lock").ok()?).ok()
}

pub(crate) fn save_json(cwd: &Path, rel: &str, value: &JsonValue) -> Result<(), String> {
    let path = owned_path(cwd, rel)?;
    let body = format!("{}\n", value.to_pretty_string());
    atomic_write(&path, body.as_bytes()).map_err(|e| format!("Cannot write {rel}: {e}"))
}

fn case_id(rule: &str, file: &str, line: &str, scope: Scope) -> String {
    // Trim indentation and trailing whitespace, but preserve whitespace inside literals.
    let key = format!("{rule}|{file}|{}", line.trim());
    // Add the scope only where it differs from the path scope, so that all other IDs stay stable.
    if scope == classify_path(file) {
        fnv1a_64_hex(key.as_bytes())
    } else {
        fnv1a_64_hex(format!("{}|{key}", scope.as_str()).as_bytes())
    }
}

fn excerpt(line: &str) -> String {
    let mut chars = line.chars();
    let mut value: String = chars.by_ref().take(MAX_EXCERPT_CHARS).collect();
    if chars.next().is_some() {
        value.push('…');
    }
    value
}

impl Case {
    pub(crate) fn to_json(&self, audit: &AuditReport) -> JsonValue {
        let hints = recipe(&self.rule);
        let location = |line| {
            JsonValue::from_pairs(vec![
                ("file", text(&self.file)),
                ("start_line", count(line)),
                ("end_line", count(line)),
            ])
        };
        JsonValue::from_pairs(vec![
            ("schema_version", SCHEMA),
            ("case_id", text(&self.id)),
            (
                "finding",
                JsonValue::from_pairs(vec![
                    ("rule_id", text(&self.rule)),
                    ("severity", text(self.severity)),
                    ("scope", text(self.scope.as_str())),
                    (
                        "location",
                        location(self.lines.first().copied().unwrap_or(0)),
                    ),
                    (
                        "locations",
                        JsonValue::Array(self.lines.iter().copied().map(location).collect()),
                    ),
                    ("message", text(&self.message)),
                    ("source_hash", text(&self.source_hash)),
                    (
                        "evidence",
                        JsonValue::Array(
                            self.evidence
                                .iter()
                                .map(|line| {
                                    JsonValue::from_pairs(vec![
                                        ("file", text(&self.file)),
                                        ("line", count(line.line)),
                                        ("excerpt", text(&line.excerpt)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]),
            ),
            (
                "diagnosis",
                JsonValue::from_pairs(vec![
                    ("status", text("unreviewed")),
                    ("questions", strings(hints.questions)),
                    ("counterevidence_hints", strings(hints.hints)),
                    ("review_required", JsonValue::Bool(true)),
                ]),
            ),
            ("agent_suggestions", JsonValue::Null),
            ("prescriptions", JsonValue::Array(Vec::new())),
            (
                "verification",
                JsonValue::from_pairs(vec![
                    ("pre_audit", audit_summary(audit)),
                    (
                        "before_rule_count",
                        count(
                            audit
                                .findings
                                .iter()
                                .filter(|f| f.rule == self.rule)
                                .count(),
                        ),
                    ),
                    (
                        "before_file_rule_count",
                        count(
                            audit
                                .findings
                                .iter()
                                .filter(|f| f.rule == self.rule && f.file == self.file)
                                .count(),
                        ),
                    ),
                    ("post_audit", JsonValue::Null),
                    ("gate_status", text("not_run")),
                    ("receipt_ref", JsonValue::Null),
                    ("changed_files", JsonValue::Array(Vec::new())),
                    ("tainted", JsonValue::Bool(true)),
                ]),
            ),
        ])
    }
}

fn collect_cases(opts: &InvestigationOptions, audit: &AuditReport) -> Result<Vec<Case>, String> {
    let mut by_file: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for f in &audit.findings {
        if matches!(opts.scope, ScopeFilter::Production) && f.scope.is_non_production() {
            continue;
        }
        if opts.rule.as_ref().is_some_and(|r| r != &f.rule) {
            continue;
        }
        by_file.entry(&f.file).or_default().push(f);
    }
    let mut cases = BTreeMap::<String, Case>::new();
    for (file, mut findings) in by_file {
        let source = fs::read_to_string(owned_path(&audit.cwd, file)?)
            .map_err(|e| format!("Cannot read finding source {file}: {e}"))?;
        let source_hash = fnv1a_64_hex(source.as_bytes());
        let lines: Vec<_> = source.lines().collect();
        // Suppress the whole excerpt if a potential secret is detected anywhere in this file,
        // even if it was waived or excluded by a rule filter. PEM bodies span multiple lines.
        let redact = lines
            .iter()
            .any(|line| has_hardcoded_secret(line) || line.contains("PRIVATE KEY-----"));
        findings.sort_by_key(|f| f.line);
        for f in findings {
            let idx = f
                .line
                .checked_sub(1)
                .filter(|i| *i < lines.len())
                .ok_or_else(|| {
                    format!(
                        "Finding location {}:{} no longer exists; rerun investigate",
                        file, f.line
                    )
                })?;
            let id = case_id(&f.rule, file, lines[idx], f.scope);
            if opts.finding.as_ref().is_some_and(|wanted| wanted != &id) {
                continue;
            }
            let case = cases.entry(id.clone()).or_insert_with(|| Case {
                id,
                rule: f.rule.clone(),
                severity: f.severity.as_str(),
                file: file.to_owned(),
                lines: Vec::new(),
                message: if redact {
                    RULES
                        .iter()
                        .find(|rule| rule.id == f.rule)
                        .map_or("Finding in redacted source", |rule| rule.summary)
                        .to_owned()
                } else {
                    f.message.clone()
                },
                scope: f.scope,
                source_hash: source_hash.clone(),
                evidence: Vec::new(),
            });
            if case.rule != f.rule || case.file != file || case.scope != f.scope {
                return Err(format!(
                    "Ambiguous case ID {}; cannot group different findings",
                    case.id
                ));
            }
            case.lines.push(f.line);
            let start = idx.saturating_sub(opts.context);
            let end = (idx + opts.context + 1).min(lines.len());
            for (i, raw) in lines[start..end].iter().enumerate() {
                let line = start + i + 1;
                if case.evidence.last().is_some_and(|seen| seen.line >= line) {
                    continue;
                }
                case.evidence.push(Evidence {
                    line,
                    excerpt: if redact {
                        "[redacted: potential secret in file]".to_owned()
                    } else {
                        excerpt(raw)
                    },
                });
            }
        }
    }
    let mut cases: Vec<_> = cases.into_values().collect();
    cases.sort_by(|a, b| (&a.file, &a.lines, &a.rule).cmp(&(&b.file, &b.lines, &b.rule)));
    if cases.is_empty()
        && let Some(id) = &opts.finding
    {
        return Err(format!(
            "No current finding for case {id} with these filters"
        ));
    }
    Ok(cases)
}

pub fn run_investigate(opts: &InvestigationOptions) -> Result<InvestigationReport, String> {
    if opts.context > MAX_CONTEXT {
        return Err(format!("context must be between 0 and {MAX_CONTEXT}"));
    }
    if let Some(rule) = &opts.rule
        && !RULES.iter().any(|known| known.id == rule)
    {
        return Err(format!("Unknown audit rule: {rule}"));
    }
    if opts.output.is_some() && !opts.save {
        return Err("--output requires --save".to_owned());
    }
    if !opts.members.is_empty() {
        validate_members(&opts.cwd, &opts.members)?;
    }
    let audit = audit_workspace_opts(opts)?;
    let cases = collect_cases(opts, &audit)?;
    let report = InvestigationReport { audit, cases };
    if opts.save {
        let output = opts.output.as_deref().unwrap_or(CASES_PATH);
        save_json(&report.audit.cwd, output, &report.to_json())?;
    }
    Ok(report)
}

pub(crate) fn audit_workspace(cwd: &Path) -> Result<AuditReport, String> {
    let cwd = resolve_cwd(Some(cwd));
    let manifest = cwd.join("Cargo.toml");
    if !manifest.is_file() {
        return Err(format!("No Cargo.toml in {}", cwd.display()));
    }
    fs::File::open(&manifest).map_err(|e| format!("Cannot read {}: {e}", manifest.display()))?;
    Ok(run_audit(&AuditOptions {
        cwd,
        ..AuditOptions::default()
    }))
}

fn audit_workspace_opts(opts: &InvestigationOptions) -> Result<AuditReport, String> {
    let cwd = resolve_cwd(Some(&opts.cwd));
    let manifest = cwd.join("Cargo.toml");
    if !manifest.is_file() {
        return Err(format!("No Cargo.toml in {}", cwd.display()));
    }
    fs::File::open(&manifest).map_err(|e| format!("Cannot read {}: {e}", manifest.display()))?;
    Ok(run_audit(&AuditOptions {
        cwd: cwd.clone(),
        members: opts.members.clone(),
        no_cache: opts.no_cache || (!opts.save && !cwd.join(".ohmyrust").exists()),
        ..AuditOptions::default()
    }))
}

impl InvestigationReport {
    pub fn to_json(&self) -> JsonValue {
        self.envelope(
            self.cases
                .iter()
                .map(|case| case.to_json(&self.audit))
                .collect(),
        )
    }

    pub(crate) fn envelope(&self, cases: Vec<JsonValue>) -> JsonValue {
        JsonValue::from_pairs(vec![
            ("schema_version", CASES_SCHEMA),
            ("status", text("ok")),
            ("exit_code", JsonValue::Integer(0)),
            ("cwd", text(self.audit.cwd.to_string_lossy())),
            ("audit", audit_summary(&self.audit)),
            (
                "cargo_lock_hash",
                workspace_lock(&self.audit.cwd)
                    .map_or(JsonValue::Null, |lock| text(fnv1a_64_hex(lock.as_bytes()))),
            ),
            ("cases", JsonValue::Array(cases)),
        ])
    }
}

pub(crate) fn read_json(path: &Path) -> Result<JsonValue, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    parse_json(&raw).map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))
}

pub fn run_cli(args: &[String]) -> i32 {
    case_command_output(
        args,
        "Usage: ohmyrust investigate [--cwd DIR] [--member NAME] [--no-cache] [--rule R] [--finding CASE_ID] [--scope production|all] [--context N] [--save] [--output PATH] [--json]",
        |args| {
            let mut opts = InvestigationOptions {
                cwd: PathBuf::from("."),
                rule: None,
                finding: None,
                scope: ScopeFilter::default(),
                context: DEFAULT_CONTEXT,
                save: false,
                output: None,
                members: Vec::new(),
                no_cache: false,
            };
            let mut cur = ArgCursor::new(args);
            while let Some(arg) = cur.next_arg() {
                if let Some(v) = required_value(&mut cur, arg, "--cwd")? {
                    opts.cwd = v.into();
                } else if let Some(v) = required_value(&mut cur, arg, "--member")? {
                    push_csv(&mut opts.members, v);
                } else if arg == "--no-cache" {
                    opts.no_cache = true;
                } else if let Some(v) = required_value(&mut cur, arg, "--rule")? {
                    opts.rule = Some(v.to_owned());
                } else if let Some(v) = required_value(&mut cur, arg, "--finding")? {
                    opts.finding = Some(v.to_owned());
                } else if let Some(v) = required_value(&mut cur, arg, "--scope")? {
                    opts.scope = ScopeFilter::parse(v)?;
                } else if let Some(v) = required_value(&mut cur, arg, "--context")? {
                    opts.context = v
                        .parse()
                        .map_err(|_| "context must be a non-negative integer".to_owned())?;
                } else if arg == "--save" {
                    opts.save = true;
                } else if let Some(v) = required_value(&mut cur, arg, "--output")? {
                    opts.output = Some(v.to_owned());
                } else if arg != "--json" {
                    return Err(format!("Unknown investigate option: {arg}"));
                }
            }
            let report = run_investigate(&opts)?;
            let mut lines = vec![format!(
                "ohmyrust investigate — {} case(s)",
                report.cases.len()
            )];
            for case in &report.cases {
                lines.push(format!(
                    "  {} [{} / {}] {}:{:?} — {}",
                    case.id,
                    case.rule,
                    case.scope.as_str(),
                    case.file,
                    case.lines,
                    case.message
                ));
                let hints = recipe(&case.rule);
                lines.extend(hints.questions.iter().map(|q| format!("    ? {q}")));
                lines.extend(
                    case.evidence
                        .iter()
                        .map(|e| format!("    {:>5} | {}", e.line, e.excerpt)),
                );
            }
            if opts.save {
                let dest = opts.output.as_deref().unwrap_or(CASES_PATH);
                lines.push(format!("Saved {dest}"));
            }
            Ok((report.to_json(), lines.join("\n"), 0))
        },
    )
}
