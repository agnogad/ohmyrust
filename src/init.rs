use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::assets::{CI_YML, CLIPPY_TOML, DENY_TOML, JUSTFILE, LINTS_TOML};
use crate::cli::{ApplyMode, ArgCursor, OutputMode, OverwriteMode};
use crate::fs_util::{has_gitignore_entry, iso8601_now, resolve_cwd};
use crate::json::JsonValue;

pub(crate) mod templates;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HooksMode {
    None,
    InstallPreCommit,
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub cwd: PathBuf,
    pub apply: ApplyMode,
    pub overwrite: OverwriteMode,
    pub linker: Option<String>,
    pub ci: Option<String>,
    pub hooks: HooksMode,
    pub bacon: bool,
    pub workspace_hack: bool,
}

#[derive(Debug, Clone)]
pub struct InitAction {
    pub action_type: String,
    pub path: PathBuf,
    pub reason: Option<String>,
    pub content: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InitReport {
    pub status: String,
    pub exit_code: i32,
    pub error: Option<String>,
    pub applied: bool,
    pub cwd: PathBuf,
    pub actions: Vec<InitAction>,
}

pub fn default_target_triple(os: &str, arch: &str) -> &'static str {
    let is_arm = arch == "aarch64" || arch == "arm64";
    match os {
        "macos" | "darwin" => {
            if is_arm {
                "aarch64-apple-darwin"
            } else {
                "x86_64-apple-darwin"
            }
        }
        "windows" | "win32" => {
            if is_arm {
                "aarch64-pc-windows-msvc"
            } else {
                "x86_64-pc-windows-msvc"
            }
        }
        _ => {
            if is_arm {
                "aarch64-unknown-linux-gnu"
            } else {
                "x86_64-unknown-linux-gnu"
            }
        }
    }
}

fn host_target_triple() -> &'static str {
    default_target_triple(std::env::consts::OS, std::env::consts::ARCH)
}

fn has_section_prefix(toml: &str, prefix: &str) -> bool {
    toml.lines()
        .any(|line| line.trim_start().starts_with(prefix))
}

pub(crate) fn validate_init_flags(linker: Option<&str>, ci: Option<&str>) -> Result<(), String> {
    if let Some(linker) = linker
        && linker != "mold"
        && linker != "lld"
    {
        return Err(format!("Invalid --linker '{linker}'. Valid: mold, lld"));
    }
    if let Some(ci) = ci
        && ci != "github"
        && ci != "gitlab"
    {
        return Err(format!("Invalid --ci '{ci}'. Valid: github, gitlab"));
    }
    Ok(())
}

pub fn plan_init(opts: &InitOptions) -> InitReport {
    let cwd = resolve_cwd(Some(&opts.cwd));
    let cargo_toml_path = cwd.join("Cargo.toml");
    if !cargo_toml_path.exists() {
        return InitReport {
            status: "error".to_owned(),
            exit_code: 2,
            error: Some(format!("No Cargo.toml found in {}", cwd.display())),
            applied: false,
            cwd,
            actions: Vec::new(),
        };
    }

    if let Some(linker) = &opts.linker
        && linker != "mold"
        && linker != "lld"
    {
        return InitReport {
            status: "error".to_owned(),
            exit_code: 2,
            error: Some(format!("Invalid --linker '{linker}'. Valid: mold, lld")),
            applied: false,
            cwd,
            actions: Vec::new(),
        };
    }

    if let Some(ci) = &opts.ci
        && ci != "github"
        && ci != "gitlab"
    {
        return InitReport {
            status: "error".to_owned(),
            exit_code: 2,
            error: Some(format!("Invalid --ci '{ci}'. Valid: github, gitlab")),
            applied: false,
            cwd,
            actions: Vec::new(),
        };
    }

    let force = opts.overwrite == OverwriteMode::Force;
    let mut actions = Vec::new();

    let assets = [
        (cwd.join("clippy.toml"), CLIPPY_TOML),
        (cwd.join("deny.toml"), DENY_TOML),
        (cwd.join("justfile"), JUSTFILE),
    ];

    for (target, content) in assets {
        let exists = target.exists();
        if exists && !force {
            actions.push(InitAction {
                action_type: "skip".to_owned(),
                path: target,
                reason: Some("already exists".to_owned()),
                content: None,
            });
        } else {
            actions.push(InitAction {
                action_type: if exists { "overwrite" } else { "create" }.to_owned(),
                path: target,
                reason: None,
                content: Some(content.to_owned()),
            });
        }
    }

    let cargo_toml = fs::read_to_string(&cargo_toml_path).unwrap_or_default();
    let is_workspace = has_section_prefix(&cargo_toml, "[workspace]");
    let has_lints = has_section_prefix(&cargo_toml, "[lints]")
        || has_section_prefix(&cargo_toml, "[lints.")
        || has_section_prefix(&cargo_toml, "[workspace.lints");

    if !has_lints {
        let mut snippet = LINTS_TOML.to_owned();
        if is_workspace {
            snippet = snippet
                .replace("[lints.rust]", "[workspace.lints.rust]")
                .replace("[lints.clippy]", "[workspace.lints.clippy]");
        }
        actions.push(InitAction {
            action_type: "append".to_owned(),
            path: cargo_toml_path,
            reason: None,
            content: Some(format!("\n{snippet}")),
        });
    } else {
        actions.push(InitAction {
            action_type: "skip".to_owned(),
            path: cargo_toml_path,
            reason: Some("[lints] already present".to_owned()),
            content: None,
        });
    }

    if opts.ci.as_deref() == Some("github") {
        let ci_path = cwd.join(".github").join("workflows").join("ci.yml");
        actions.push(templates::file_action(ci_path, CI_YML, opts.overwrite));
    } else if opts.ci.as_deref() == Some("gitlab") {
        let ci_path = cwd.join(".gitlab-ci.yml");
        actions.push(templates::file_action(
            ci_path,
            templates::GITLAB_CI_YML,
            opts.overwrite,
        ));
    }

    if opts.bacon {
        actions.push(templates::file_action(
            cwd.join("bacon.toml"),
            templates::BACON_TOML,
            opts.overwrite,
        ));
    }

    if opts.workspace_hack {
        if !is_workspace {
            return InitReport {
                status: "error".to_owned(),
                exit_code: 2,
                error: Some("--workspace-hack requires a Cargo workspace ([workspace])".to_owned()),
                applied: false,
                cwd,
                actions: Vec::new(),
            };
        }
        actions.extend(templates::plan_workspace_hack_actions(
            &cwd,
            &cargo_toml,
            opts.overwrite,
        ));
    }

    if let Some(linker) = opts.linker.as_deref()
        && (linker == "mold" || linker == "lld")
    {
        let cargo_config_path = cwd.join(".cargo").join("config.toml");
        let exists = cargo_config_path.exists();
        if exists && !force {
            actions.push(InitAction {
                action_type: "skip".to_owned(),
                path: cargo_config_path,
                reason: Some("already exists".to_owned()),
                content: None,
            });
        } else {
            let triple = host_target_triple();
            let content = if linker == "mold" {
                "[target.'cfg(target_os = \"linux\")']\nlinker = \"clang\"\nrustflags = [\"-C\", \"link-arg=-fuse-ld=mold\"]\n".to_owned()
            } else {
                format!(
                    "[target.{triple}]\nlinker = \"clang\"\nrustflags = [\"-C\", \"link-arg=-fuse-ld=lld\"]\n"
                )
            };
            actions.push(InitAction {
                action_type: if exists { "overwrite" } else { "create" }.to_owned(),
                path: cargo_config_path,
                reason: None,
                content: Some(content),
            });
        }
    }

    let project_meta_path = cwd.join(".ohmyrust").join("project.json");
    let meta_exists = project_meta_path.exists();
    if meta_exists && !force {
        actions.push(InitAction {
            action_type: "skip".to_owned(),
            path: project_meta_path,
            reason: Some("already exists".to_owned()),
            content: None,
        });
    } else {
        let meta = JsonValue::from_pairs(vec![
            ("workspace", JsonValue::Bool(is_workspace)),
            ("lints", JsonValue::String("beautiful-rust".to_owned())),
            (
                "linker",
                match &opts.linker {
                    Some(l) => JsonValue::String(l.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "ci",
                match &opts.ci {
                    Some(c) => JsonValue::String(c.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("updated_at", JsonValue::String(iso8601_now())),
        ]);
        actions.push(InitAction {
            action_type: if meta_exists { "overwrite" } else { "create" }.to_owned(),
            path: project_meta_path,
            reason: None,
            content: Some(format!("{}\n", meta.to_pretty_string())),
        });
    }

    let gitignore_path = cwd.join(".gitignore");
    if gitignore_path.exists() {
        let existing = fs::read_to_string(&gitignore_path).unwrap_or_default();
        if has_gitignore_entry(&existing, ".ohmyrust/") {
            actions.push(InitAction {
                action_type: "skip".to_owned(),
                path: gitignore_path,
                reason: Some(".ohmyrust/ already in .gitignore".to_owned()),
                content: None,
            });
        } else {
            let prefix = if existing.is_empty() || existing.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            actions.push(InitAction {
                action_type: "append".to_owned(),
                path: gitignore_path,
                reason: None,
                content: Some(format!("{prefix}.ohmyrust/\n")),
            });
        }
    } else {
        actions.push(InitAction {
            action_type: "create".to_owned(),
            path: gitignore_path,
            reason: None,
            content: Some("target/\n.ohmyrust/\n".to_owned()),
        });
    }

    if opts.hooks == HooksMode::InstallPreCommit && cwd.join(".git").is_dir() {
        let hook_path = cwd.join(".git").join("hooks").join("pre-commit");
        let exists = hook_path.exists();
        if exists && !force {
            actions.push(InitAction {
                action_type: "skip".to_owned(),
                path: hook_path,
                reason: Some("already exists".to_owned()),
                content: None,
            });
        } else {
            let hook_script =
                "#!/usr/bin/env sh\nset -e\nohmyrust audit --strict\ncargo fmt --check\n";
            actions.push(InitAction {
                action_type: if exists { "overwrite" } else { "create" }.to_owned(),
                path: hook_path,
                reason: None,
                content: Some(hook_script.to_owned()),
            });
        }
    }

    if opts.hooks == HooksMode::InstallPreCommit {
        let agent_hook_path = cwd.join(".ohmyrust").join("hooks").join("post-edit.sh");
        let exists = agent_hook_path.exists();
        if exists && !force {
            actions.push(InitAction {
                action_type: "skip".to_owned(),
                path: agent_hook_path,
                reason: Some("already exists".to_owned()),
                content: None,
            });
        } else {
            let agent_hook = "#!/usr/bin/env sh\nset -e\nohmyrust audit --changed --strict\n";
            actions.push(InitAction {
                action_type: if exists { "overwrite" } else { "create" }.to_owned(),
                path: agent_hook_path,
                reason: None,
                content: Some(agent_hook.to_owned()),
            });
        }
    }

    let applied = opts.apply == ApplyMode::Apply;
    if applied {
        for action in &actions {
            if action.action_type == "skip" {
                continue;
            }
            let Some(content) = &action.content else {
                continue;
            };
            if let Some(parent) = action.path.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return InitReport {
                    status: "error".to_owned(),
                    exit_code: 2,
                    error: Some(format!("Failed to create {}: {e}", parent.display())),
                    applied: false,
                    cwd,
                    actions: Vec::new(),
                };
            }
            if action.action_type == "append" {
                let res = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&action.path)
                    .and_then(|mut f| f.write_all(content.as_bytes()));
                if let Err(e) = res {
                    return InitReport {
                        status: "error".to_owned(),
                        exit_code: 2,
                        error: Some(format!("Failed to append {}: {e}", action.path.display())),
                        applied: false,
                        cwd,
                        actions: Vec::new(),
                    };
                }
            } else if let Err(e) = fs::write(&action.path, content) {
                return InitReport {
                    status: "error".to_owned(),
                    exit_code: 2,
                    error: Some(format!("Failed to write {}: {e}", action.path.display())),
                    applied: false,
                    cwd,
                    actions: Vec::new(),
                };
            }
            #[cfg(unix)]
            if action.path.ends_with("pre-commit") || action.path.ends_with("post-edit.sh") {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(&action.path) {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o755);
                    if let Err(e) = fs::set_permissions(&action.path, perms) {
                        return InitReport {
                            status: "error".to_owned(),
                            exit_code: 2,
                            error: Some(format!("Failed to chmod {}: {e}", action.path.display())),
                            applied: false,
                            cwd,
                            actions: Vec::new(),
                        };
                    }
                }
            }
        }
    }

    InitReport {
        status: "ok".to_owned(),
        exit_code: 0,
        error: None,
        applied,
        cwd,
        actions,
    }
}

impl InitReport {
    /// Returns true if any planned init action would create, append, or modify a file.
    pub fn has_drift(&self) -> bool {
        self.actions.iter().any(|a| a.action_type != "skip")
    }

    pub fn to_json(&self) -> JsonValue {
        if let Some(err) = &self.error {
            return JsonValue::from_pairs(vec![
                ("status", JsonValue::String("error".to_owned())),
                ("exit_code", JsonValue::Integer(2)),
                ("error", JsonValue::String(err.clone())),
                ("actions", JsonValue::Array(Vec::new())),
            ]);
        }

        let actions_json: Vec<JsonValue> = self
            .actions
            .iter()
            .map(|a| {
                let mut pairs = vec![
                    ("type", JsonValue::String(a.action_type.clone())),
                    (
                        "path",
                        JsonValue::String(a.path.to_string_lossy().into_owned()),
                    ),
                ];
                if let Some(r) = &a.reason {
                    pairs.push(("reason", JsonValue::String(r.clone())));
                }
                JsonValue::from_pairs(pairs)
            })
            .collect();

        JsonValue::from_pairs(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            ("applied", JsonValue::Bool(self.applied)),
            (
                "cwd",
                JsonValue::String(self.cwd.to_string_lossy().into_owned()),
            ),
            ("actions", JsonValue::Array(actions_json)),
        ])
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd = resolve_cwd(None);
    let mut apply = ApplyMode::DryRun;
    let mut check_mode = false;
    let mut overwrite = OverwriteMode::Preserve;
    let mut mode = OutputMode::Human;
    let mut linker: Option<String> = None;
    let mut ci: Option<String> = None;
    let mut hooks = HooksMode::None;
    let mut bacon = false;
    let mut workspace_hack = false;

    let mut cur = ArgCursor::new(args);
    while let Some(arg) = cur.next_arg() {
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: ohmyrust init [--cwd <dir>] [--apply | --dry-run | --check] [--force] [--linker mold|lld] [--ci github|gitlab] [--bacon] [--workspace-hack] [--hooks] [--json]"
            );
            return 0;
        } else if arg == "--apply" {
            apply = ApplyMode::Apply;
        } else if arg == "--dry-run" {
            apply = ApplyMode::DryRun;
        } else if arg == "--check" {
            check_mode = true;
            apply = ApplyMode::DryRun;
        } else if arg == "--force" {
            overwrite = OverwriteMode::Force;
        } else if arg == "--hooks" {
            hooks = HooksMode::InstallPreCommit;
        } else if arg == "--bacon" {
            bacon = true;
        } else if arg == "--workspace-hack" {
            workspace_hack = true;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else if let Some(val) = cur.match_value(arg, "--cwd") {
            cwd = resolve_cwd(Some(Path::new(val)));
        } else if let Some(val) = cur.match_value(arg, "--linker") {
            linker = Some(val.to_owned());
        } else if let Some(val) = cur.match_value(arg, "--ci") {
            ci = Some(val.to_owned());
        }
    }

    if check_mode {
        apply = ApplyMode::DryRun;
    }

    let mut report = plan_init(&InitOptions {
        cwd: cwd.clone(),
        apply,
        overwrite,
        linker,
        ci,
        hooks,
        bacon,
        workspace_hack,
    });

    if check_mode && report.exit_code == 0 {
        report
            .actions
            .extend(templates::detect_template_drift(&cwd));
        if report.has_drift() {
            report.status = "drift".to_owned();
            report.exit_code = 2;
        }
    }

    match mode {
        OutputMode::Json => println!("{}", report.to_json().to_pretty_string()),
        OutputMode::Human => {
            if let Some(err) = &report.error {
                eprintln!("Error: {err}");
            } else {
                let label = if check_mode {
                    if report.exit_code == 2 {
                        "CHECK-DRIFT"
                    } else {
                        "CHECK-OK"
                    }
                } else if report.applied {
                    "APPLIED"
                } else {
                    "DRY-RUN"
                };
                println!("ohmyrust init ({label}) — {}", report.cwd.display());
                for a in &report.actions {
                    let suffix = a
                        .reason
                        .as_deref()
                        .map(|r| format!(" ({r})"))
                        .unwrap_or_default();
                    println!(
                        "  - {}: {}{}",
                        a.action_type.to_uppercase(),
                        a.path.display(),
                        suffix
                    );
                }
            }
        }
    }

    report.exit_code
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::run_cli;

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("ohmyrust-init-{tag}-{nanos}"))
    }

    #[test]
    fn init_check_exits_two_on_drift_and_zero_when_clean() {
        let dir = unique_temp_dir("check");
        fs::create_dir_all(&dir).expect("create temp project dir");
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write Cargo.toml");

        let cwd = dir.to_string_lossy().into_owned();
        let drift_code = run_cli(&["--cwd".to_owned(), cwd.clone(), "--check".to_owned()]);
        assert_eq!(drift_code, 2);

        let apply_code = run_cli(&["--cwd".to_owned(), cwd.clone(), "--apply".to_owned()]);
        assert_eq!(apply_code, 0);

        let clean_code = run_cli(&["--cwd".to_owned(), cwd, "--check".to_owned()]);
        assert_eq!(clean_code, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
