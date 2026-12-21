use std::path::Path;
use std::time::Duration;

use crate::fs_util::run_command_with_timeout;

use super::{DoctorReport, ProjectInspection, ToolStatus, WrapperSource};

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) fn strip_quotes(s: &str) -> Option<&str> {
    if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next()
    } else if let Some(rest) = s.strip_prefix('\'') {
        rest.split('\'').next()
    } else {
        None
    }
}

pub(super) fn extract_rustc_wrappers(toml_text: Option<&str>) -> Vec<String> {
    let Some(text) = toml_text else {
        return Vec::new();
    };
    let mut wrappers = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("rustc-wrapper") {
            let rest = rest.trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let val = after_eq.trim();
                if let Some(quoted) = strip_quotes(val)
                    && !quoted.is_empty()
                {
                    wrappers.push(quoted.to_owned());
                }
            }
        }
    }
    wrappers
}

/// Detect fast linker wiring (`mold`, `lld`, or custom `[target.*].linker`) from `.cargo/config.toml`.
pub(crate) fn extract_configured_linker(toml_text: Option<&str>) -> Option<String> {
    let text = toml_text?;
    let mut in_target = false;
    let mut fallback_linker: Option<String> = None;

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_target = line.starts_with("[target.");
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("-fuse-ld=mold") || lower.contains("ld.mold") {
            return Some("mold".to_owned());
        }
        if lower.contains("-fuse-ld=lld")
            || lower.contains("lld-link")
            || lower.contains("rust-lld")
        {
            return Some("lld".to_owned());
        }
        if in_target
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "linker"
            && let Some(quoted) = strip_quotes(val.trim())
            && !quoted.is_empty()
        {
            let name = Path::new(quoted)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(quoted);
            let name_lower = name.to_ascii_lowercase();
            if name_lower.contains("mold") {
                return Some("mold".to_owned());
            }
            if name_lower.contains("lld") {
                return Some("lld".to_owned());
            }
            if fallback_linker.is_none() {
                fallback_linker = Some(name.to_owned());
            }
        }
    }
    fallback_linker
}

pub(crate) fn parse_cranelift_ready(rustup_components_output: &str) -> bool {
    rustup_components_output
        .lines()
        .any(|line| line.trim().starts_with("rustc-codegen-cranelift"))
}

pub(crate) fn probe_cranelift_ready(cwd: &Path) -> bool {
    for args in [
        &["component", "list", "--toolchain", "nightly", "--installed"][..],
        &["component", "list", "--installed"][..],
    ] {
        if let Ok(out) = run_command_with_timeout("rustup", args, Some(cwd), PROBE_TIMEOUT)
            && !out.timed_out
            && out.exit_code == 0
            && parse_cranelift_ready(&out.stdout)
        {
            return true;
        }
    }
    false
}

pub(crate) fn probe_wrapper_health(wrappers: &[WrapperSource], cwd: &Path) -> Option<bool> {
    let first = wrappers.first()?;
    let bin = Path::new(&first.value)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(first.value.as_str())
        .to_ascii_lowercase();
    let (cmd, args): (&str, &[&str]) = if bin.contains("sccache") {
        (first.value.as_str(), &["--show-stats"])
    } else if bin.contains("kache") {
        (first.value.as_str(), &["--version"])
    } else {
        return None;
    };
    match run_command_with_timeout(cmd, args, Some(cwd), PROBE_TIMEOUT) {
        Ok(out) => Some(!out.timed_out && out.exit_code == 0),
        Err(_) => Some(false),
    }
}

pub(crate) fn evaluate_runtime_probes(
    project: &mut ProjectInspection,
    tooling: &[(&'static str, Vec<(&'static str, ToolStatus)>)],
    recommendations: &mut Vec<String>,
) -> bool {
    let tool_installed = |name: &str| {
        tooling
            .iter()
            .find(|(g, _)| *g == "build_and_cache")
            .and_then(|(_, list)| list.iter().find(|(n, _)| *n == name))
            .is_some_and(|(_, s)| s.installed)
    };
    let mold_installed = tool_installed("mold");
    let lld_installed = tool_installed("lld");

    project.linker_effective = match project.linker_configured.as_deref() {
        Some("mold") => mold_installed,
        Some("lld") => lld_installed,
        Some(_) => true,
        None => false,
    };

    if project.is_rust_project && project.linker_configured.is_none() {
        if mold_installed {
            recommendations.push(
                "mold is installed but not wired in .cargo/config.toml; run 'ohmyrust init --linker mold'."
                    .to_owned(),
            );
        } else if lld_installed {
            recommendations.push(
                "lld is installed but not wired in .cargo/config.toml; run 'ohmyrust init --linker lld'."
                    .to_owned(),
            );
        }
    }

    if !project.rustc_wrapper_conflict {
        project.wrapper_healthy = probe_wrapper_health(&project.rustc_wrappers, &project.cwd);
        if project.wrapper_healthy == Some(false) {
            let wrapper_name = project
                .rustc_wrappers
                .first()
                .map_or("rustc-wrapper", |w| w.value.as_str());
            recommendations.push(format!(
                "Configured RUSTC_WRAPPER '{wrapper_name}' failed health probe; verify daemon/socket or unset RUSTC_WRAPPER."
            ));
        }
    }

    let cranelift_ready = probe_cranelift_ready(&project.cwd);
    if cranelift_ready && project.is_rust_project {
        recommendations.push(
            "rustc-codegen-cranelift is installed; enable fast dev builds with `[unstable] codegen-backend = true` and `[profile.dev] codegen-backend = \"cranelift\"`."
                .to_owned(),
        );
    }
    cranelift_ready
}

pub(crate) fn format_probe_summary(report: &DoctorReport) -> String {
    let linker = report
        .project
        .linker_configured
        .as_deref()
        .unwrap_or("default");
    let wrapper = match report.project.wrapper_healthy {
        Some(true) => "healthy",
        Some(false) => "unhealthy",
        None => "none",
    };
    format!(
        "build probes: linker={linker} (effective={}), wrapper={wrapper}, cranelift_ready={}",
        report.project.linker_effective, report.cranelift_ready
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_mold_and_lld_from_cargo_config() {
        let mold_cfg = r#"
[target.x86_64-unknown-linux-gnu]
linker = "clang"
rustflags = ["-C", "link-arg=-fuse-ld=mold"]
"#;
        assert_eq!(
            extract_configured_linker(Some(mold_cfg)).as_deref(),
            Some("mold")
        );

        let lld_cfg = r#"
[target.x86_64-pc-windows-msvc]
linker = "lld-link.exe"
"#;
        assert_eq!(
            extract_configured_linker(Some(lld_cfg)).as_deref(),
            Some("lld")
        );

        assert_eq!(extract_configured_linker(Some("[build]\njobs = 4\n")), None);
    }

    #[test]
    fn parses_cranelift_component_output() {
        let installed =
            "cargo-aarch64-apple-darwin\nrustc-codegen-cranelift-preview-aarch64-apple-darwin\n";
        assert!(parse_cranelift_ready(installed));
        assert!(!parse_cranelift_ready(
            "cargo-aarch64-apple-darwin\nclippy\n"
        ));
    }

    #[test]
    fn probe_wrapper_health_returns_none_for_unknown_or_empty() {
        let cwd = Path::new(".");
        assert_eq!(probe_wrapper_health(&[], cwd), None);
        let other = vec![WrapperSource {
            source: "env:RUSTC_WRAPPER".to_owned(),
            value: "custom-wrapper".to_owned(),
        }];
        assert_eq!(probe_wrapper_health(&other, cwd), None);
    }
}
