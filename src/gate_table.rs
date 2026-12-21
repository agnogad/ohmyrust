use std::fs;
use std::path::Path;

use crate::json::{JsonValue, parse_json};

use super::GateReport;

const DEFAULT_GATE_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, Default)]
pub(crate) struct GateOverrides {
    pub(crate) fmt_args: Option<Vec<String>>,
    pub(crate) clippy_args: Option<Vec<String>>,
    pub(crate) test_args: Option<Vec<String>>,
    pub(crate) timeout_secs: Option<u64>,
}

pub(crate) fn load_gate_overrides(cwd: &Path) -> GateOverrides {
    let Ok(raw) = fs::read_to_string(cwd.join(".ohmyrust").join("project.json")) else {
        return GateOverrides::default();
    };
    let Ok(val) = parse_json(&raw) else {
        return GateOverrides::default();
    };
    let Some(obj) = val.as_object() else {
        return GateOverrides::default();
    };
    let read_str_list = |key: &str| -> Option<Vec<String>> {
        let items: Vec<String> = obj
            .get(key)?
            .as_array()?
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
        if items.is_empty() { None } else { Some(items) }
    };
    let timeout_secs = obj
        .get("gate_timeout_secs")
        .and_then(|v| match v {
            JsonValue::Integer(n) => u64::try_from(*n).ok(),
            JsonValue::Number(n) => {
                if n.is_finite() && n.fract() == 0.0 && *n >= 1.0 {
                    #[allow(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "verified finite non-negative integer via is_finite, fract() == 0.0, and >= 1.0"
                    )]
                    Some(*n as u64)
                } else {
                    None
                }
            }
            _ => None,
        })
        .filter(|secs| *secs >= 1);
    GateOverrides {
        fmt_args: read_str_list("fmt_args"),
        clippy_args: read_str_list("clippy_args"),
        test_args: read_str_list("test_args"),
        timeout_secs,
    }
}

pub(crate) fn effective_timeout_secs(cli: Option<u64>, overrides: &GateOverrides) -> u64 {
    cli.or(overrides.timeout_secs)
        .unwrap_or(DEFAULT_GATE_TIMEOUT_SECS)
}

impl GateReport {
    pub fn total_duration_ms(&self) -> u64 {
        self.gates
            .iter()
            .filter_map(|g| g.duration_ms)
            .fold(0_u64, u64::saturating_add)
    }

    pub fn format_duration_table(&self) -> String {
        let rows: Vec<(&str, String, String)> = self
            .gates
            .iter()
            .map(|g| {
                let status = g.status.as_str().to_uppercase();
                let dur = g
                    .duration_ms
                    .map_or_else(|| "-".to_owned(), |ms| format!("{ms}ms"));
                (g.name.as_str(), status, dur)
            })
            .collect();
        let total_str = format!("{}ms", self.total_duration_ms());

        let step_w = rows
            .iter()
            .map(|(n, _, _)| n.len())
            .max()
            .unwrap_or(0)
            .max("Step".len())
            .max("Total".len());
        let status_w = rows
            .iter()
            .map(|(_, s, _)| s.len())
            .max()
            .unwrap_or(0)
            .max("Status".len());
        let dur_w = rows
            .iter()
            .map(|(_, _, d)| d.len())
            .max()
            .unwrap_or(0)
            .max("Duration".len())
            .max(total_str.len());

        let sep = format!(
            "  {}  {}  {}",
            "-".repeat(step_w),
            "-".repeat(status_w),
            "-".repeat(dur_w),
        );

        let mut lines = Vec::with_capacity(rows.len() + 4);
        lines.push(format!(
            "  {:<step_w$}  {:<status_w$}  {:>dur_w$}",
            "Step", "Status", "Duration"
        ));
        lines.push(sep.clone());
        for (name, status, dur) in &rows {
            lines.push(format!(
                "  {name:<step_w$}  {status:<status_w$}  {dur:>dur_w$}"
            ));
        }
        lines.push(sep);
        lines.push(format!(
            "  {:<step_w$}  {:<status_w$}  {:>dur_w$}",
            "Total", "", total_str
        ));
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::super::{GateReport, GateStatus, GateStep};
    use crate::json::JsonValue;

    fn sample_report() -> GateReport {
        GateReport {
            status: GateStatus::Pass,
            exit_code: 0,
            score: Some(95),
            cwd: PathBuf::from("/tmp/example"),
            error: None,
            gates: vec![
                GateStep {
                    name: "static_audit".to_owned(),
                    command: None,
                    status: GateStatus::Pass,
                    exit_code: Some(0),
                    timed_out: Some(false),
                    duration_ms: Some(12),
                    reason: None,
                    errors: Some(0),
                    warnings: Some(0),
                    output: None,
                },
                GateStep {
                    name: "fmt".to_owned(),
                    command: Some("cargo fmt --check".to_owned()),
                    status: GateStatus::Pass,
                    exit_code: Some(0),
                    timed_out: Some(false),
                    duration_ms: Some(45),
                    reason: None,
                    errors: None,
                    warnings: None,
                    output: None,
                },
                GateStep {
                    name: "clippy".to_owned(),
                    command: None,
                    status: GateStatus::Degraded,
                    exit_code: None,
                    timed_out: None,
                    duration_ms: None,
                    reason: Some("skipped by --skip".to_owned()),
                    errors: None,
                    warnings: None,
                    output: None,
                },
            ],
            receipt: None,
        }
    }

    #[test]
    fn gate_report_computes_total_duration_ms_and_emits_in_json() {
        let report = sample_report();
        assert_eq!(report.total_duration_ms(), 57);

        let json = report.to_json();
        let obj = json.as_object().expect("gate JSON should be an object");
        assert_eq!(obj.get("total_duration_ms"), Some(&JsonValue::Integer(57)));
        assert_eq!(
            obj.get("status"),
            Some(&JsonValue::String("pass".to_owned()))
        );
        assert!(obj.contains_key("gates"));
    }

    #[test]
    fn gate_report_formats_plain_aligned_duration_table() {
        let report = sample_report();
        let table = report.format_duration_table();
        assert!(!table.contains('\x1b'));
        assert!(table.contains("Step"));
        assert!(table.contains("Status"));
        assert!(table.contains("Duration"));
        assert!(table.contains("static_audit"));
        assert!(table.contains("12ms"));
        assert!(table.contains("45ms"));
        assert!(table.contains("clippy"));
        assert!(table.contains("DEGRADED"));
        assert!(table.contains("Total"));
        assert!(table.contains("57ms"));
    }

    fn project_with(raw: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ohmyrust-gate-timeout-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".ohmyrust")).expect("create .ohmyrust");
        std::fs::write(dir.join(".ohmyrust").join("project.json"), raw)
            .expect("write project.json");
        dir
    }

    #[test]
    fn reads_gate_timeout_secs_from_project_json() {
        let dir = project_with(r#"{"gate_timeout_secs": 300}"#);
        assert_eq!(
            Some(300),
            super::super::load_gate_overrides(&dir).timeout_secs
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ignores_a_zero_or_negative_or_non_integer_gate_timeout() {
        for raw in [
            r#"{"gate_timeout_secs": 0}"#,
            r#"{"gate_timeout_secs": -5}"#,
            r#"{"gate_timeout_secs": "300"}"#,
        ] {
            let dir = project_with(raw);
            assert_eq!(
                None,
                super::super::load_gate_overrides(&dir).timeout_secs,
                "{raw}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn cli_timeout_beats_the_project_default() {
        let dir = project_with(r#"{"gate_timeout_secs": 300}"#);
        let overrides = super::super::load_gate_overrides(&dir);
        assert_eq!(300, super::super::effective_timeout_secs(None, &overrides));
        assert_eq!(
            45,
            super::super::effective_timeout_secs(Some(45), &overrides)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_project_file_the_default_is_120() {
        let dir = std::env::temp_dir().join(format!("ohmyrust-gate-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        assert_eq!(
            120,
            super::super::effective_timeout_secs(None, &super::super::load_gate_overrides(&dir))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
