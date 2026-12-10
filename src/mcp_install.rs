use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::ApplyMode;
use crate::fs_util::{atomic_write, home_dir, resolve_cwd};
use crate::json::{JsonValue, parse_json};
use crate::toml_util::toml_bracket_delta;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpInstallAction {
    Install,
    Uninstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpInstallScope {
    Detected,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpConfigKind {
    /// Standard JSON `{ "mcpServers": { "ohmyrust": { "command": "ohmyrust", "args": ["mcp"] } } }`
    McpServersJson,
    /// OpenCode JSON `{ "mcp": { "ohmyrust": { "type": "local", "command": ["ohmyrust", "mcp"], "enabled": true } } }`
    OpenCodeJson,
    /// VS Code / Copilot JSON `{ "servers": { "ohmyrust": { "type": "stdio", "command": "ohmyrust", "args": ["mcp"] } } }`
    VsCodeServersJson,
    /// Codex TOML `[mcp_servers.ohmyrust]\ncommand = "ohmyrust"\nargs = ["mcp"]`
    CodexToml,
}

#[derive(Debug, Clone)]
pub struct McpTarget {
    pub name: &'static str,
    pub path: PathBuf,
    pub root_dir: PathBuf,
    pub kind: McpConfigKind,
}

fn global_mcp_targets() -> Vec<McpTarget> {
    let Some(home) = home_dir() else {
        return Vec::new();
    };
    vec![
        McpTarget {
            name: "claude",
            path: home.join(".claude.json"),
            root_dir: home.join(".claude"),
            kind: McpConfigKind::McpServersJson,
        },
        McpTarget {
            name: "codex",
            path: home.join(".codex").join("config.toml"),
            root_dir: home.join(".codex"),
            kind: McpConfigKind::CodexToml,
        },
        McpTarget {
            name: "gemini",
            path: home.join(".gemini").join("settings.json"),
            root_dir: home.join(".gemini"),
            kind: McpConfigKind::McpServersJson,
        },
        McpTarget {
            name: "antigravity",
            path: home
                .join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
            root_dir: home.join(".gemini").join("antigravity"),
            kind: McpConfigKind::McpServersJson,
        },
        McpTarget {
            name: "antigravity-cli",
            path: home
                .join(".gemini")
                .join("antigravity-cli")
                .join("mcp_config.json"),
            root_dir: home.join(".gemini").join("antigravity-cli"),
            kind: McpConfigKind::McpServersJson,
        },
        McpTarget {
            name: "cursor",
            path: home.join(".cursor").join("mcp.json"),
            root_dir: home.join(".cursor"),
            kind: McpConfigKind::McpServersJson,
        },
        McpTarget {
            name: "opencode",
            path: home.join(".config").join("opencode").join("opencode.json"),
            root_dir: home.join(".config").join("opencode"),
            kind: McpConfigKind::OpenCodeJson,
        },
    ]
}

fn project_mcp_targets(base_dir: &Path) -> Vec<McpTarget> {
    vec![
        McpTarget {
            name: "claude",
            path: base_dir.join(".mcp.json"),
            root_dir: base_dir.to_path_buf(),
            kind: McpConfigKind::McpServersJson,
        },
        McpTarget {
            name: "codex",
            path: base_dir.join(".codex").join("config.toml"),
            root_dir: base_dir.join(".codex"),
            kind: McpConfigKind::CodexToml,
        },
        McpTarget {
            name: "cursor",
            path: base_dir.join(".cursor").join("mcp.json"),
            root_dir: base_dir.join(".cursor"),
            kind: McpConfigKind::McpServersJson,
        },
        McpTarget {
            name: "opencode",
            path: base_dir.join("opencode.json"),
            root_dir: base_dir.to_path_buf(),
            kind: McpConfigKind::OpenCodeJson,
        },
        McpTarget {
            name: "copilot",
            path: base_dir.join(".vscode").join("mcp.json"),
            root_dir: base_dir.join(".vscode"),
            kind: McpConfigKind::VsCodeServersJson,
        },
    ]
}

fn server_entry(kind: McpConfigKind) -> (&'static str, JsonValue) {
    match kind {
        McpConfigKind::McpServersJson => (
            "mcpServers",
            JsonValue::from_pairs(vec![
                ("command", JsonValue::String("ohmyrust".to_owned())),
                (
                    "args",
                    JsonValue::Array(vec![JsonValue::String("mcp".to_owned())]),
                ),
            ]),
        ),
        McpConfigKind::OpenCodeJson => (
            "mcp",
            JsonValue::from_pairs(vec![
                ("type", JsonValue::String("local".to_owned())),
                (
                    "command",
                    JsonValue::Array(vec![
                        JsonValue::String("ohmyrust".to_owned()),
                        JsonValue::String("mcp".to_owned()),
                    ]),
                ),
                ("enabled", JsonValue::Bool(true)),
            ]),
        ),
        McpConfigKind::VsCodeServersJson => (
            "servers",
            JsonValue::from_pairs(vec![
                ("type", JsonValue::String("stdio".to_owned())),
                ("command", JsonValue::String("ohmyrust".to_owned())),
                (
                    "args",
                    JsonValue::Array(vec![JsonValue::String("mcp".to_owned())]),
                ),
            ]),
        ),
        McpConfigKind::CodexToml => ("mcp_servers", JsonValue::Null),
    }
}

fn update_json_config(
    path: &Path,
    kind: McpConfigKind,
    action: McpInstallAction,
    apply: ApplyMode,
) -> Result<bool, String> {
    let mut root = if path.exists() {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        if raw.trim().is_empty() {
            JsonValue::object()
        } else {
            parse_json(&raw).map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))?
        }
    } else {
        if action == McpInstallAction::Uninstall {
            return Ok(false);
        }
        JsonValue::object()
    };

    let (top_key, entry) = server_entry(kind);
    let Some(root_obj) = root.as_object_mut() else {
        return Err(format!("{} root must be a JSON object", path.display()));
    };

    match action {
        McpInstallAction::Install => {
            let section = root_obj
                .entry(top_key.to_owned())
                .or_insert_with(JsonValue::object);
            let Some(sec_obj) = section.as_object_mut() else {
                return Err(format!(
                    "'{top_key}' in {} must be a JSON object",
                    path.display()
                ));
            };
            sec_obj.insert("ohmyrust".to_owned(), entry);
        }
        McpInstallAction::Uninstall => {
            let Some(sec_obj) = root_obj.get_mut(top_key).and_then(JsonValue::as_object_mut) else {
                return Ok(false);
            };
            if sec_obj.remove("ohmyrust").is_none() {
                return Ok(false);
            }
        }
    }

    if apply == ApplyMode::Apply {
        atomic_write(path, format!("{}\n", root.to_pretty_string()).as_bytes())
            .map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
    }
    Ok(true)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn update_codex_toml(
    path: &Path,
    action: McpInstallAction,
    apply: ApplyMode,
) -> Result<bool, String> {
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?
    } else {
        if action == McpInstallAction::Uninstall {
            return Ok(false);
        }
        String::new()
    };

    let mut lines: Vec<String> = Vec::new();
    let mut skipping = false;
    let mut found = false;
    let mut array_depth = 0_usize;
    for line in existing.lines() {
        let trimmed = line.trim();
        let header_part = strip_toml_comment(trimmed).trim();
        if header_part == "[mcp_servers.ohmyrust]" || header_part == "[mcp_servers.\"ohmyrust\"]" {
            found = true;
            skipping = true;
            array_depth = 0;
            continue;
        }
        if skipping {
            if array_depth == 0
                && header_part.starts_with('[')
                && !header_part.starts_with("[mcp_servers.ohmyrust.")
                && !header_part.starts_with("[mcp_servers.\"ohmyrust\".")
            {
                skipping = false;
            } else {
                let (opens, closes) = toml_bracket_delta(header_part, '[', ']');
                array_depth = array_depth.saturating_add(opens).saturating_sub(closes);
                continue;
            }
        }
        lines.push(line.to_owned());
    }

    if action == McpInstallAction::Uninstall && !found {
        return Ok(false);
    }

    if action == McpInstallAction::Install {
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push("[mcp_servers.ohmyrust]".to_owned());
        lines.push("command = \"ohmyrust\"".to_owned());
        lines.push("args = [\"mcp\"]".to_owned());
    }

    if apply == ApplyMode::Apply {
        let body = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        atomic_write(path, body.as_bytes())
            .map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
    }
    Ok(true)
}

fn apply_target(
    target: &McpTarget,
    action: McpInstallAction,
    apply: ApplyMode,
) -> Result<bool, String> {
    match target.kind {
        McpConfigKind::CodexToml => update_codex_toml(&target.path, action, apply),
        _ => update_json_config(&target.path, target.kind, action, apply),
    }
}

pub fn run_mcp_install(
    project_dir: Option<Option<PathBuf>>,
    target_name: Option<&str>,
    scope: McpInstallScope,
    action: McpInstallAction,
    apply: ApplyMode,
) -> i32 {
    let prefix = if apply == ApplyMode::DryRun {
        "[dry-run] "
    } else {
        ""
    };

    let is_project_mode = project_dir.is_some();
    let targets = match project_dir {
        Some(ref dir_opt) => {
            let base = resolve_cwd(dir_opt.as_deref());
            project_mcp_targets(&base)
        }
        None => global_mcp_targets(),
    };

    if let Some(name) = target_name {
        let Some(target) = targets.iter().find(|t| t.name == name) else {
            let valid: Vec<&str> = targets.iter().map(|t| t.name).collect();
            eprintln!("Unknown MCP target '{name}'. Valid: {}", valid.join(", "));
            return 2;
        };
        match apply_target(target, action, apply) {
            Ok(changed) => {
                if changed || action == McpInstallAction::Install {
                    let verb = if action == McpInstallAction::Install {
                        "Configured MCP"
                    } else {
                        "Removed MCP"
                    };
                    println!(
                        "{prefix}{verb} ({}) -> {}",
                        target.name,
                        target.path.display()
                    );
                }
                return 0;
            }
            Err(e) => {
                eprintln!("Error: {e}");
                return 2;
            }
        }
    }

    let mut count = 0_usize;
    for target in &targets {
        let detected = if is_project_mode && (target.name == "claude" || target.name == "opencode")
        {
            target.path.exists()
        } else {
            target.root_dir.exists() || target.path.exists()
        };
        if scope != McpInstallScope::All && !detected {
            continue;
        }
        match apply_target(target, action, apply) {
            Ok(true) => {
                let verb = if action == McpInstallAction::Install {
                    "Configured MCP"
                } else {
                    "Removed MCP"
                };
                println!(
                    "{prefix}{verb} ({}) -> {}",
                    target.name,
                    target.path.display()
                );
                count += 1;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("Error ({}): {e}", target.name);
                return 2;
            }
        }
    }

    if count == 0 && action == McpInstallAction::Install {
        println!("{prefix}No MCP harness directories detected (pass --all or --target <name>).");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::strip_toml_comment;

    #[test]
    fn strip_toml_comment_preserves_hash_inside_strings() {
        assert_eq!(
            strip_toml_comment("url = \"https://a#b\" # trailing"),
            "url = \"https://a#b\" "
        );
        assert_eq!(
            strip_toml_comment("[mcp_servers.ohmyrust] # ok"),
            "[mcp_servers.ohmyrust] "
        );
    }
}
