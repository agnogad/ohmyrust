//! Rule-specific prescriptions. External diagnoses advise ranking and triage, never authorize edits.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::cli::{ArgCursor, case_command_output, required_value};
use crate::investigate::{
    Case, DEFAULT_CONTEXT, InvestigationOptions, SCHEMA, ScopeFilter, get, read_json,
    run_investigate, strings, text,
};

use crate::json::JsonValue;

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
pub(crate) struct Recipe {
    id: &'static str,
    summary: &'static str,
    alternatives: &'static [&'static str],
    pub(crate) questions: &'static [&'static str],
    pub(crate) hints: &'static [&'static str],
    criterion: &'static str,
    impact: u8,
    likelihood: u8,
    reach: u8,
    effort: u8,
    reversible: bool,
}

pub(crate) fn recipe(rule: &str) -> Recipe {
    macro_rules! r {
        ($id:literal, $summary:literal, $alternative:literal, $question:literal, $hint:literal, $criterion:literal, $impact:literal, $likelihood:literal, $reach:literal, $effort:literal, $reversible:literal) => {
            Recipe {
                id: $id,
                summary: $summary,
                alternatives: &[$alternative],
                questions: &[$question],
                hints: &[$hint],
                criterion: $criterion,
                impact: $impact,
                likelihood: $likelihood,
                reach: $reach,
                effort: $effort,
                reversible: $reversible,
            }
        };
    }
    match rule {
        "PROD_UNWRAP" => r!(
            "handle-missing-or-error",
            "Propagate a typed error or handle the missing value at the boundary.",
            "Keep a proven invariant with a focused regression test and review its policy treatment.",
            "Which inputs reach this call and can the value actually be absent or erroneous?",
            "An expect message may name an invariant, but inspect its enforcing guard or constructor; look for total_cmp in float comparisons.",
            "Exercise the absent/error input and any claimed invariant without panicking.",
            5,
            3,
            4,
            2,
            true
        ),
        "UNDOCUMENTED_UNSAFE" => r!(
            "document-unsafe-contract",
            "Prove and document the unsafe operation's caller and callee obligations.",
            "Remove the unsafe operation by switching to a safe abstraction.",
            "Which lifetime, alignment, ownership or FFI guarantees make this operation sound?",
            "A safe wrapper can enforce the obligations; validate the wrapper rather than assuming it does.",
            "Review the contract against the actual API and test the supported boundary paths.",
            5,
            3,
            3,
            1,
            true
        ),
        "ALLOW_WITHOUT_REASON" => r!(
            "justify-narrow-lint-exception",
            "Remove the allow or add the specific reason at the narrowest scope.",
            "Rewrite the source so the lint no longer applies.",
            "Which deliberate tradeoff requires the suppression and what is its minimal scope?",
            "A nearby architecture comment may explain it; never insert a placeholder reason.",
            "Confirm no new blanket lint allowances or trivial waiver reasons.",
            2,
            3,
            2,
            1,
            true
        ),
        "DBG_OR_TODO" => r!(
            "complete-or-remove-debug-code",
            "Remove unintended debug output or implement the missing behavior.",
            "Use intentional structured diagnostics or return an explicit unsupported error.",
            "Is this branch reachable and is the output part of a supported interface?",
            "A feature-gated development-only path may be intentional.",
            "Check expected output and exercise the previously unfinished branch.",
            3,
            3,
            3,
            2,
            true
        ),
        "PROD_PANIC_MACRO" => r!(
            "make-panic-path-explicit",
            "Return a typed error for reachable failures or encode the invariant in types.",
            "Test and document a deliberately unreachable arm after tracing its callers.",
            "What makes the branch unreachable, and can invalid external input bypass that guard?",
            "An exhaustive match or validated constructor can make an arm unreachable.",
            "Exercise failed preconditions and show invariant-preserving inputs still work.",
            5,
            3,
            4,
            2,
            true
        ),
        "RAW_BOOL_PARAM" => r!(
            "name-parameter-semantics",
            "Replace opaque positional flags with named modes or an options type.",
            "Keep an independently meaningful setter or private predicate when call sites are clear.",
            "Are values opaque at call sites, and do flags represent independent axes?",
            "A single named boolean setter or independently composable flags may be clear.",
            "Review caller readability and preserve all previously valid option combinations.",
            2,
            2,
            3,
            3,
            true
        ),
        "BOX_DYN_ERROR_API" => r!(
            "expose-typed-error",
            "Expose a typed error for callers that need to distinguish causes.",
            "Keep a boxed error at a binary or plugin boundary where consumers do not branch on causes.",
            "Is this a public API, and do callers need structured recovery?",
            "A top-level CLI or erased plugin boundary may intentionally carry arbitrary errors.",
            "Exercise the distinct recoverable failure variants and assess API compatibility.",
            2,
            3,
            3,
            3,
            true
        ),
        "BLOCKING_IN_ASYNC_FILE" => r!(
            "isolate-blocking-work",
            "Use an async API or move proven blocking work off the executor thread.",
            "Keep the operation synchronous when already isolated to a dedicated worker.",
            "Can the blocking call execute on an async runtime worker?",
            "Same-file proximity is not proof; trace the call graph and existing spawn_blocking wrappers.",
            "Exercise the slow operation while a concurrent task remains responsive.",
            4,
            3,
            4,
            2,
            true
        ),
        "SILENT_ERROR_DROP" => r!(
            "surface-fallible-io",
            "Handle the error according to the protocol: propagate, log, or recover explicitly.",
            "Document intentional best effort after checking retry and duplicate effects.",
            "Does a failed I/O or send operation affect delivery, retries or committed state?",
            "An ACK may be best effort, but check whether failed ACKs trigger duplicate requests.",
            "Inject operation failure and assert the caller-visible outcome and retry behavior.",
            5,
            4,
            4,
            2,
            true
        ),
        "CLONE_DENSITY" => r!(
            "measure-and-reduce-ownership-cost",
            "Profile clone cost and replace demonstrated expensive copies with borrowing or sharing.",
            "Keep cheap or intentional snapshots, and bound retained history instead.",
            "Which types are cloned, how often, and how long are the clones retained?",
            "Range, Copy, or Arc clones and off-hot-path snapshots can be cheap.",
            "Compare peak retained bytes or allocations on representative data; preserve snapshot isolation.",
            3,
            2,
            3,
            3,
            true
        ),
        "UNPINNED_GIT_DEP" => r!(
            "pin-git-rev",
            "Pin the dependency to an audited commit, preferably the currently locked revision.",
            "Use a semver-constrained registry release or review a more complex manifest edit.",
            "What commit is actually in use, and why is a Git source required?",
            "A separately declared source override or stable registry release may change applicability.",
            "Confirm the intended revision and review the lockfile before and after a locked build.",
            4,
            3,
            4,
            2,
            true
        ),
        "TOKIO_FULL_IN_LIB" => r!(
            "minimize-tokio-features",
            "Enable only Tokio features actually used by the library.",
            "Move executable-only features to the binary crate or an opt-in feature.",
            "Which features are needed by each consumer and target?",
            "Workspace feature unification can hide a missing feature in isolated builds.",
            "Build and test the library in isolation across its supported feature combinations.",
            2,
            3,
            3,
            2,
            true
        ),
        "MUTEX_ACROSS_AWAIT" => r!(
            "drop-lock-before-await",
            "Limit synchronous lock guard lifetime to a block before suspension.",
            "Use an async lock or a state-owning task if suspension while holding state is required.",
            "Which guard is alive at suspension, and does the operation need to lock across it?",
            "A lexical scope or proof that a synchronous helper releases before await rebuts the finding.",
            "Confirm guard drop before await and test competing tasks under contention.",
            5,
            3,
            4,
            2,
            true
        ),
        "WILDCARD_DEP_VERSION" => r!(
            "constrain-dependency-version",
            "Replace the wildcard dependency with a tested compatible semver range.",
            "Inherit the supported range from workspace dependencies.",
            "What version range is supported, and is this value actually a version requirement?",
            "The matcher may see a wildcard in non-dependency metadata.",
            "Resolve the minimum supported and locked dependency sets and run tests.",
            3,
            4,
            4,
            1,
            true
        ),
        "PRINTLN_IN_LIB" => r!(
            "return-library-output",
            "Return structured output or expose opt-in diagnostics instead of unconditional printing.",
            "Accept a caller-provided writer for intentional output APIs.",
            "Who owns stdout or stderr, and is printing part of the public contract?",
            "An explicit writer-oriented API or doctest output can be intentional.",
            "Exercise the library via a caller and confirm output is controlled by that caller.",
            2,
            3,
            3,
            2,
            true
        ),
        "LARGE_FILE_LOC" => r!(
            "split-by-responsibility",
            "Extract a cohesive module with narrow interfaces while preserving behavior.",
            "Keep generated or genuinely cohesive code together and document why.",
            "Where are the stable responsibility and dependency boundaries?",
            "Generated code, tables and fixtures may be long without coupling concerns.",
            "Review visibility and dependency direction; run existing behavior tests unchanged.",
            2,
            2,
            2,
            4,
            true
        ),
        "TRANSMUTE_USAGE" => r!(
            "replace-layout-reinterpretation",
            "Use a checked conversion or a layout-safe byte API where possible.",
            "If unavoidable, document validity, provenance, layout and lifetime invariants explicitly.",
            "Are all bit patterns and lifetimes valid for the target type on every supported target?",
            "A matching size alone does not prove validity or provenance.",
            "Test the conversion boundaries and review safety assumptions on supported targets.",
            5,
            3,
            4,
            3,
            true
        ),
        "HARDCODED_SECRET" => r!(
            "remove-and-rotate-secret",
            "Move the credential to runtime secret storage and revoke or rotate it if real.",
            "Replace clearly synthetic fixtures with non-credential placeholders without exposing values.",
            "Is it a real credential, where has it been exposed, and who owns rotation?",
            "A synthetic fixture may be intentional; never copy credential text into the diagnosis.",
            "Verify the old credential is invalid and the source no longer contains it; test missing configuration.",
            5,
            5,
            5,
            3,
            false
        ),
        "UNBOUNDED_CHANNEL" => r!(
            "bound-queue-growth",
            "Add backpressure or coalesce obsolete work and bound retained data.",
            "Use a bounded queue with an explicit full policy and fairness checks.",
            "What do producers do under burst load, and what limits retained work when the consumer stalls?",
            "Debouncing can limit typical throughput; check whether stale work is discarded before enqueue or only after processing.",
            "Use a slow consumer and bursty producers; assert memory bounds, fairness and the documented full policy.",
            4,
            4,
            4,
            2,
            true
        ),
        "OPENSSL_SYS_DEP" => r!(
            "review-tls-backend",
            "Prefer a compatible pure-Rust TLS backend when requirements permit.",
            "Keep the native backend if platform integration or compliance requires it.",
            "Is OpenSSL active for shipped targets and which compatibility requirements constrain replacement?",
            "A dev-only dependency or platform-mandated backend may not be actionable.",
            "Test representative TLS connections, trust roots and all supported target builds.",
            3,
            3,
            3,
            4,
            true
        ),
        "BROAD_ALLOW_SUPPRESSION" => r!(
            "narrow-suppression",
            "Remove blanket suppression or narrow it to the specific lint and item with a reason.",
            "Fix the causes and enable the full lint set without exceptions.",
            "Which specific diagnostic is needed, and which unrelated findings could be hidden?",
            "A single targeted lint for a test may be narrow despite an inner attribute.",
            "Re-run strict Clippy and review newly exposed diagnostics and exception scope.",
            4,
            4,
            4,
            2,
            true
        ),
        "TRIVIAL_WAIVER_REASON" => r!(
            "replace-trivial-waiver",
            "Remove the waiver or record the concrete invariant or policy tradeoff behind it.",
            "Fix the underlying finding rather than documenting it away.",
            "What verifiable invariant or constraint justifies this exact exception?",
            "A long placeholder is still not evidence; check reasons against the source.",
            "Review that the exception is narrowly scoped and the documented tradeoff still holds.",
            4,
            4,
            3,
            1,
            true
        ),
        "WEAK_SAFETY_COMMENT" => r!(
            "state-safety-invariants",
            "Replace generic safety prose with concrete operation-specific obligations.",
            "Refactor behind a safe interface whose constructor enforces those obligations.",
            "Which preconditions are established at every call site?",
            "A referenced safety contract may carry evidence, but verify it is relevant and current.",
            "Review the safety argument and test boundaries appropriate to the contract.",
            5,
            3,
            3,
            1,
            true
        ),
        "OVERFLOW_CHECKS_DISABLED" => r!(
            "retain-overflow-checks",
            "Re-enable checks and express intentional wrapping or saturation at each operation.",
            "Retain a narrowly documented profile exception with measured impact and boundary tests.",
            "Why do checks need to be disabled, and which data paths rely on wrapping?",
            "An explicit wrapping operation or a verified bounded range can explain behavior.",
            "Test values at numeric boundaries under both debug and release profiles.",
            4,
            3,
            4,
            2,
            true
        ),
        _ => r!(
            "review-unmapped-rule",
            "Review the audit match before proposing a change.",
            "Keep it unreviewed until there is evidence.",
            "What source or policy invariant explains the audit match?",
            "A text match does not prove reachability.",
            "Check the original source and audit results.",
            1,
            1,
            1,
            1,
            true
        ),
    }
}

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
            ApplyMode::Auto => "Pin only this inline dependency to its currently locked commit.",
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
    } else if case.rule == "UNPINNED_GIT_DEP" && crate::improve::locked_git_edit(cwd, case).is_ok()
    {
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
}

pub fn run_prescribe(opts: &PrescriptionOptions) -> Result<(JsonValue, String), String> {
    let report = run_investigate(&InvestigationOptions {
        cwd: opts.cwd.clone(),
        rule: None,
        finding: None,
        scope: ScopeFilter::All,
        context: DEFAULT_CONTEXT,
        save: false,
        output: None,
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

pub fn run_cli(args: &[String]) -> i32 {
    case_command_output(
        args,
        "Usage: ohmyrust prescribe [--cwd DIR] [--case CASE_ID] [--diagnoses FILE.json] [--json]",
        |args| {
            let mut opts = PrescriptionOptions {
                cwd: PathBuf::from("."),
                case: None,
                diagnoses: None,
            };
            let mut cur = ArgCursor::new(args);
            while let Some(arg) = cur.next_arg() {
                if let Some(v) = required_value(&mut cur, arg, "--cwd")? {
                    opts.cwd = v.into();
                } else if let Some(v) = required_value(&mut cur, arg, "--case")? {
                    opts.case = Some(v.to_owned());
                } else if let Some(v) = required_value(&mut cur, arg, "--diagnoses")? {
                    opts.diagnoses = Some(v.into());
                } else if arg != "--json" {
                    return Err(format!("Unknown prescribe option: {arg}"));
                }
            }
            let (json, human) = run_prescribe(&opts)?;
            Ok((json, human, 0))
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
}
