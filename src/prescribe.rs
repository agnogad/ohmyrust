//! Rule-specific prescriptions. External diagnoses advise ranking and triage, never authorize edits.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::audit_scope::Scope;
use crate::cli::{ArgCursor, case_command_output, required_value};
use crate::investigate::{
    Case, DEFAULT_CONTEXT, InvestigationOptions, SCHEMA, ScopeFilter, get, read_json,
    run_investigate, strings, text,
};

use crate::json::JsonValue;
use crate::prescribe_recipes::Recipe;
pub(crate) use crate::prescribe_recipes::recipe;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApplyMode {
    Auto,
    AgentPatchReview,
    TriageOnly,
}

impl ApplyMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::AgentPatchReview => "agent_patch_review",
            Self::TriageOnly => "triage_only",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Verification {
    Fmt,
    Clippy,
    Test,
    AuditRuleCleared,
    Gate,
}

impl Verification {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fmt => "fmt",
            Self::Clippy => "clippy",
            Self::Test => "test",
            Self::AuditRuleCleared => "audit_rule_cleared",
            Self::Gate => "gate",
        }
    }
}

const PATCH_CHECKS: &[Verification] = &[
    Verification::Fmt,
    Verification::Clippy,
    Verification::Test,
    Verification::AuditRuleCleared,
    Verification::Gate,
];
const TRIAGE_CHECKS: &[Verification] = &[Verification::AuditRuleCleared];

#[derive(Debug)]
struct Diagnosis {
    status: String,
    confidence: f64,
    fields: JsonValue,
}

fn load_diagnoses(path: &Path, cases: &[Case]) -> Result<BTreeMap<String, Diagnosis>, String> {
    let source = read_json(path)?;
    if get(&source, "schema_version") != Some(&SCHEMA) {
        return Err("Diagnoses require schema_version: 1".to_owned());
    }
    let entries = get(&source, "diagnoses")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Diagnoses must contain a diagnoses array".to_owned())?;
    let by_id: BTreeMap<_, _> = cases.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut diagnoses = BTreeMap::new();
    for item in entries {
        let id = get(item, "case_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Missing diagnosis case_id".to_owned())?;
        let case = by_id
            .get(id)
            .ok_or_else(|| format!("Unknown or stale diagnosis case_id: {id}"))?;
        if let Some(hash) = get(item, "source_hash")
            && hash.as_str() != Some(&case.source_hash)
        {
            return Err(format!("Stale diagnosis source_hash for case {id}"));
        }
        let diag =
            get(item, "diagnosis").ok_or_else(|| format!("Missing diagnosis object for {id}"))?;
        let status = get(diag, "status")
            .and_then(JsonValue::as_str)
            .filter(|s| {
                matches!(
                    *s,
                    "confirmed" | "false_positive" | "intended" | "needs_info"
                )
            })
            .ok_or_else(|| format!("Invalid diagnosis status for {id}"))?;
        let confidence = match get(diag, "confidence") {
            Some(JsonValue::Number(n)) if (0.0..=1.0).contains(n) => *n,
            Some(JsonValue::Integer(0)) => 0.0,
            Some(JsonValue::Integer(1)) => 1.0,
            _ => return Err(format!("Diagnosis confidence must be in [0, 1] for {id}")),
        };
        let refs = get(diag, "evidence_refs")
            .and_then(JsonValue::as_array)
            .filter(|a| {
                a.iter()
                    .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
            })
            .ok_or_else(|| {
                format!("Diagnosis evidence_refs must be an array of nonempty strings for {id}")
            })?;
        if status == "confirmed" && refs.is_empty() {
            return Err(format!(
                "Confirmed diagnosis requires evidence_refs for {id}"
            ));
        }
        let mut known = vec![
            ("status", text(status)),
            ("confidence", JsonValue::Number(confidence)),
            ("evidence_refs", JsonValue::Array(refs.clone())),
        ];
        for key in ["risk", "scenario", "notes", "invariants", "counterevidence"] {
            if let Some(v) = get(diag, key) {
                let valid = if matches!(key, "invariants" | "counterevidence") {
                    v.as_array()
                        .is_some_and(|a| a.iter().all(|item| item.as_str().is_some()))
                } else {
                    v.as_str().is_some()
                };
                if !valid {
                    return Err(format!("Invalid diagnosis {key} for {id}"));
                }
                known.push((key, v.clone()));
            }
        }
        if diagnoses
            .insert(
                id.to_owned(),
                Diagnosis {
                    status: status.to_owned(),
                    confidence,
                    fields: JsonValue::from_pairs(known),
                },
            )
            .is_some()
        {
            return Err(format!("Duplicate diagnosis case_id: {id}"));
        }
    }
    Ok(diagnoses)
}

#[derive(Debug)]
pub(crate) struct Prescription {
    recipe: Recipe,
    pub(crate) id: &'static str,
    pub(crate) mode: ApplyMode,
    pub(crate) priority: u32,
}

fn rank(recipe: &Recipe, confidence: f64) -> u32 {
    let normalized = |v: u8| f64::from(v) / 5.0;
    let score = 100.0
        * (0.30 * normalized(recipe.impact)
            + 0.25 * normalized(recipe.likelihood)
            + 0.20 * confidence
            + 0.15 * normalized(recipe.reach)
            + 0.10 * f64::from(u8::from(recipe.reversible)))
        / (1.0 + normalized(recipe.effort));
    #[expect(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "rounded, bounded priority in [0, 100]"
    )]
    let priority = score.round() as u32;
    priority
}

impl Prescription {
    pub(crate) fn to_json(&self) -> JsonValue {
        let triage = self.mode == ApplyMode::TriageOnly;
        let verification = if triage { TRIAGE_CHECKS } else { PATCH_CHECKS };
        JsonValue::from_pairs(vec![
            ("id", text(self.id)),
            ("kind", text(if triage { "triage" } else { "remediation" })),
            ("summary", text(self.summary())),
            (
                "alternatives",
                strings(if triage {
                    &["Record supporting evidence and revisit if scope or behavior changes."]
                } else {
                    self.recipe.alternatives
                }),
            ),
            (
                "risk_reduction",
                JsonValue::Integer(if triage {
                    0
                } else {
                    i64::from(self.recipe.impact)
                }),
            ),
            (
                "effort",
                JsonValue::Integer(if triage {
                    1
                } else {
                    i64::from(self.recipe.effort)
                }),
            ),
            (
                "reversible",
                JsonValue::Bool(triage || self.recipe.reversible),
            ),
            ("apply_mode", text(self.mode.as_str())),
            ("priority", JsonValue::Integer(i64::from(self.priority))),
            (
                "verification",
                JsonValue::Array(verification.iter().map(|v| text(v.as_str())).collect()),
            ),
            (
                "acceptance_criterion",
                text(if triage {
                    "Document the evidence for the scope or diagnosis and leave the matcher output intact."
                } else {
                    self.recipe.criterion
                }),
            ),
        ])
    }

    pub(crate) fn summary(&self) -> &'static str {
        match self.mode {
            ApplyMode::TriageOnly => {
                "Review the scope or diagnosis; do not edit merely to clear the finding."
            }
            ApplyMode::Auto if self.recipe.id == "pin-git-rev" => {
                "Pin only this inline dependency to its currently locked commit."
            }
            ApplyMode::Auto => self.recipe.summary,
            ApplyMode::AgentPatchReview => self.recipe.summary,
        }
    }
}

fn prescribe_case(cwd: &Path, case: &Case, diagnosis: Option<&Diagnosis>) -> Prescription {
    let recipe = recipe(&case.rule);
    let triage = case.scope.is_non_production()
        || recipe.id == "review-unmapped-rule"
        || diagnosis.is_some_and(|d| d.status != "confirmed");
    let mode = if triage {
        ApplyMode::TriageOnly
    } else if crate::improve::auto_edit(cwd, case).is_ok() {
        ApplyMode::Auto
    } else {
        ApplyMode::AgentPatchReview
    };
    let priority = if triage {
        0
    } else {
        rank(&recipe, diagnosis.map_or(0.5, |d| d.confidence))
    };
    Prescription {
        id: if triage { "triage-finding" } else { recipe.id },
        recipe,
        mode,
        priority,
    }
}

pub(crate) fn deterministic_prescription(cwd: &Path, case: &Case) -> Prescription {
    prescribe_case(cwd, case, None)
}

#[derive(Debug, Clone)]
pub struct PrescriptionOptions {
    pub cwd: PathBuf,
    pub case: Option<String>,
    pub diagnoses: Option<PathBuf>,
    pub severity: Option<String>,
    pub scope: Option<String>,
}

const SEVERITIES: &[&str] = &["error", "warn"];
const SCOPES: &[Scope] = &[
    Scope::Production,
    Scope::Test,
    Scope::Bench,
    Scope::Example,
    Scope::BuildScript,
];

/// Validate a `--severity` value against the severities that cases carry.
fn parse_severity(value: &str) -> Result<&'static str, String> {
    SEVERITIES
        .iter()
        .copied()
        .find(|s| *s == value)
        .ok_or_else(|| "severity must be error or warn".to_owned())
}

/// Validate a `--scope` value against the scope names that cases carry.
fn parse_scope(value: &str) -> Result<Scope, String> {
    SCOPES
        .iter()
        .copied()
        .find(|s| s.as_str() == value)
        .ok_or_else(|| {
            let names: Vec<_> = SCOPES.iter().map(|s| s.as_str()).collect();
            format!("scope must be one of: {}", names.join(", "))
        })
}

pub fn run_prescribe(opts: &PrescriptionOptions) -> Result<(JsonValue, String), String> {
    let severity = opts.severity.as_deref().map(parse_severity).transpose()?;
    let scope = opts.scope.as_deref().map(parse_scope).transpose()?;
    let report = run_investigate(&InvestigationOptions {
        cwd: opts.cwd.clone(),
        rule: None,
        finding: None,
        scope: ScopeFilter::All,
        context: DEFAULT_CONTEXT,
        save: false,
        output: None,
        members: Vec::new(),
        no_cache: false,
    })?;
    let diagnoses = opts
        .diagnoses
        .as_ref()
        .map(|p| load_diagnoses(p, &report.cases))
        .transpose()?
        .unwrap_or_default();
    let mut ranked: Vec<_> = report
        .cases
        .iter()
        .filter(|c| opts.case.as_ref().is_none_or(|id| id == &c.id))
        .filter(|c| severity.is_none_or(|s| s == c.severity))
        .filter(|c| scope.is_none_or(|s| s == c.scope))
        .map(|c| {
            let diagnosis = diagnoses.get(&c.id);
            (
                c,
                diagnosis,
                prescribe_case(&report.audit.cwd, c, diagnosis),
            )
        })
        .collect();
    if ranked.is_empty()
        && let Some(id) = &opts.case
    {
        return Err(format!("No current finding for case {id}"));
    }
    ranked.sort_by_key(|(_, _, p)| std::cmp::Reverse(p.priority));
    let mut lines = vec![format!("ohmyrust prescribe — {} case(s)", ranked.len())];
    let cases = ranked
        .into_iter()
        .map(|(case, diagnosis, prescription)| {
            lines.push(format!(
                "  {:>3} {} [{} / {}] — {}",
                prescription.priority,
                case.id,
                case.rule,
                prescription.mode.as_str(),
                prescription.summary()
            ));
            lines.push(format!(
                "    Verify: {}",
                if prescription.mode == ApplyMode::TriageOnly {
                    "review evidence and scope"
                } else {
                    prescription.recipe.criterion
                }
            ));
            let mut value = case.to_json(&report.audit);
            if let Some(obj) = value.as_object_mut() {
                obj.insert(
                    "prescriptions".to_owned(),
                    JsonValue::Array(vec![prescription.to_json()]),
                );
                if let Some(diag) = diagnosis {
                    obj.insert(
                        "agent_suggestions".to_owned(),
                        JsonValue::from_pairs(vec![("diagnosis", diag.fields.clone())]),
                    );
                }
            }
            value
        })
        .collect();
    Ok((report.envelope(cases), lines.join("\n")))
}

/// Formats a `run_prescribe` JSON envelope as a GitHub-flavored Markdown code-review checklist.
pub fn format_prescribe_markdown(envelope: &JsonValue) -> String {
    let mut lines = vec![
        "### ohmyrust Prescription Checklist".to_owned(),
        String::new(),
    ];
    let cases = envelope
        .as_object()
        .and_then(|o| o.get("cases"))
        .and_then(JsonValue::as_array);
    let Some(cases) = cases else {
        lines.push("_No cases to prescribe._".to_owned());
        return lines.join("\n");
    };
    if cases.is_empty() {
        lines.push("_No cases to prescribe._".to_owned());
        return lines.join("\n");
    }

    for case in cases {
        let Some(cobj) = case.as_object() else {
            continue;
        };
        let id = cobj.get("id").and_then(JsonValue::as_str).unwrap_or("-");
        let rule = cobj.get("rule").and_then(JsonValue::as_str).unwrap_or("-");
        let severity = cobj
            .get("severity")
            .and_then(JsonValue::as_str)
            .unwrap_or("warn");
        let presc = cobj
            .get("prescriptions")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(JsonValue::as_object);
        let mode = presc
            .and_then(|p| p.get("mode"))
            .and_then(JsonValue::as_str)
            .unwrap_or("triage");
        let summary = presc
            .and_then(|p| p.get("summary"))
            .and_then(JsonValue::as_str)
            .unwrap_or("Review case evidence");
        let criterion = presc
            .and_then(|p| p.get("verification_criterion"))
            .and_then(JsonValue::as_str)
            .unwrap_or("review evidence and scope");

        lines.push(format!(
            "- [ ] **`{id}`** (`{rule}`, `{severity}`, `{mode}`): {summary}"
        ));
        lines.push(format!("  - Verify: {criterion}"));
    }

    lines.join("\n")
}

pub fn run_cli(args: &[String]) -> i32 {
    case_command_output(
        args,
        "Usage: ohmyrust prescribe [--cwd DIR] [--case CASE_ID] [--severity error|warn] [--scope production|test|bench|example|build-script] [--diagnoses FILE.json] [--format human|json|markdown] [--json]",
        |args| {
            let mut opts = PrescriptionOptions {
                cwd: PathBuf::from("."),
                case: None,
                diagnoses: None,
                severity: None,
                scope: None,
            };
            let mut markdown = false;
            let mut format_json = false;
            let mut cur = ArgCursor::new(args);
            while let Some(arg) = cur.next_arg() {
                if let Some(v) = required_value(&mut cur, arg, "--cwd")? {
                    opts.cwd = v.into();
                } else if let Some(v) = required_value(&mut cur, arg, "--case")? {
                    opts.case = Some(v.to_owned());
                } else if let Some(v) = required_value(&mut cur, arg, "--severity")? {
                    opts.severity = Some(v.to_owned());
                } else if let Some(v) = required_value(&mut cur, arg, "--scope")? {
                    opts.scope = Some(v.to_owned());
                } else if let Some(v) = required_value(&mut cur, arg, "--diagnoses")? {
                    opts.diagnoses = Some(v.into());
                } else if let Some(v) = required_value(&mut cur, arg, "--format")? {
                    match v {
                        "human" => {
                            markdown = false;
                            format_json = false;
                        }
                        "markdown" => {
                            markdown = true;
                            format_json = false;
                        }
                        "json" => {
                            format_json = true;
                            markdown = false;
                        }
                        other => {
                            return Err(format!(
                                "Unknown --format '{other}'; expected human, json, or markdown"
                            ));
                        }
                    }
                } else if arg != "--json" {
                    return Err(format!("Unknown prescribe option: {arg}"));
                }
            }
            let (json, human) = run_prescribe(&opts)?;
            let text = if format_json {
                json.to_pretty_string()
            } else if markdown {
                format_prescribe_markdown(&json)
            } else {
                human
            };
            Ok((json, text, 0))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::RULES;

    #[test]
    fn every_audit_rule_has_a_specific_recipe() {
        for rule in RULES {
            assert_ne!(recipe(rule.id).id, "review-unmapped-rule", "{}", rule.id);
        }
    }

    #[test]
    fn ranking_rewards_confidence_reversibility_and_lower_effort() {
        let mut candidate = recipe("UNBOUNDED_CHANNEL");
        let baseline = rank(&candidate, 0.5);
        assert!(rank(&candidate, 0.9) > baseline);
        candidate.effort += 2;
        assert!(rank(&candidate, 0.5) < baseline);
        candidate.effort -= 2;
        candidate.reversible = false;
        assert!(rank(&candidate, 0.5) < baseline);
    }

    #[test]
    fn format_prescribe_markdown_renders_review_checklist() {
        let envelope = JsonValue::from_pairs(vec![(
            "cases",
            JsonValue::Array(vec![JsonValue::from_pairs(vec![
                ("id", JsonValue::String("CASE-001".to_owned())),
                ("rule", JsonValue::String("UNBOUNDED_CHANNEL".to_owned())),
                ("severity", JsonValue::String("error".to_owned())),
                (
                    "prescriptions",
                    JsonValue::Array(vec![JsonValue::from_pairs(vec![
                        ("mode", JsonValue::String("guided".to_owned())),
                        (
                            "summary",
                            JsonValue::String("Replace unbounded channel with bounded".to_owned()),
                        ),
                        (
                            "verification_criterion",
                            JsonValue::String("cargo test passes".to_owned()),
                        ),
                    ])]),
                ),
            ])]),
        )]);
        let md = format_prescribe_markdown(&envelope);
        assert!(md.contains("### ohmyrust Prescription Checklist"));
        assert!(md.contains("- [ ] **`CASE-001`** (`UNBOUNDED_CHANNEL`, `error`, `guided`): Replace unbounded channel with bounded"));
        assert!(md.contains("  - Verify: cargo test passes"));

        let empty = JsonValue::from_pairs(vec![("cases", JsonValue::Array(Vec::new()))]);
        assert!(format_prescribe_markdown(&empty).contains("_No cases to prescribe._"));
    }
}
