use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::assets::{CLIPPY_TOML, DENY_TOML, JUSTFILE, LINTS_TOML};
use crate::cli::{ApplyMode, OutputMode, OverwriteMode};
use crate::fs_util::{iso8601_now, resolve_cwd};
use crate::init::{HooksMode, InitOptions, plan_init};
use crate::json::JsonValue;

pub const VALID_KINDS: &[&str] = &[
    "cli",
    "lib",
    "service",
    "workspace",
    "rune-gui",
    "gpui",
    "iced",
    "egui",
];

#[derive(Debug, Clone)]
pub struct ScaffoldOptions {
    pub kind: String,
    pub name: Option<String>,
    pub dir: PathBuf,
    pub apply: ApplyMode,
    pub member: bool,
}

#[derive(Debug, Clone)]
pub struct ScaffoldReport {
    pub status: String,
    pub exit_code: i32,
    pub error: Option<String>,
    pub kind: String,
    pub name: Option<String>,
    pub path: Option<PathBuf>,
    pub dry_run: bool,
    pub files: Vec<String>,
    pub workspace_manifest: Option<PathBuf>,
    pub workspace_member: Option<String>,
}

fn is_valid_crate_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn build_files(kind: &str, name: &str) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let crate_name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mod_name = crate_name.replace('-', "_");

    files.insert("clippy.toml".to_owned(), CLIPPY_TOML.to_owned());
    files.insert("deny.toml".to_owned(), DENY_TOML.to_owned());
    files.insert("justfile".to_owned(), JUSTFILE.to_owned());
    files.insert(".gitignore".to_owned(), "target/\n.ohmyrust/\n".to_owned());

    let project_meta = JsonValue::from_pairs(vec![
        ("kind", JsonValue::String(kind.to_owned())),
        ("name", JsonValue::String(crate_name.clone())),
        ("lints", JsonValue::String("beautiful-rust".to_owned())),
        (
            "gui",
            match kind {
                "rune-gui" => JsonValue::String("anomalyco/rune".to_owned()),
                "gpui" => JsonValue::String("gpui".to_owned()),
                "iced" => JsonValue::String("iced".to_owned()),
                "egui" => JsonValue::String("eframe/egui".to_owned()),
                _ => JsonValue::Null,
            },
        ),
        ("created_at", JsonValue::String(iso8601_now())),
    ]);
    files.insert(
        ".ohmyrust/project.json".to_owned(),
        format!("{}\n", project_meta.to_pretty_string()),
    );

    match kind {
        "cli" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     [dependencies]\nanyhow = \"1\"\nclap = {{ version = \"4\", features = [\"derive\"] }}\n\
                     tracing = \"0.1\"\ntracing-subscriber = {{ version = \"0.3\", features = [\"env-filter\"] }}\n\n{LINTS_TOML}"
                ),
            );
            files.insert(
                "src/main.rs".to_owned(),
                format!(
                    "use anyhow::Result;\nuse clap::Parser;\n\n#[derive(Debug, Parser)]\n\
                     #[command(name = \"{crate_name}\", about = \"CLI built with ohmyrust\")]\n\
                     struct Args {{\n    #[arg(short, long)]\n    verbose: bool,\n}}\n\n\
                     fn run(args: &Args) -> Result<()> {{\n    tracing::info!(verbose = args.verbose, \"starting\");\n    Ok(())\n}}\n\n\
                     fn main() -> Result<()> {{\n    tracing_subscriber::fmt::init();\n    let args = Args::parse();\n    run(&args)\n}}\n"
                ),
            );
        }
        "lib" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     [dependencies]\nthiserror = \"2\"\n\n{LINTS_TOML}"
                ),
            );
            files.insert(
                "src/lib.rs".to_owned(),
                "#[derive(Debug, thiserror::Error)]\npub enum Error {\n    #[error(\"invalid input: {0}\")]\n    InvalidInput(String),\n}\n\n\
                 pub fn greet(target: &str) -> Result<String, Error> {\n    if target.trim().is_empty() {\n        return Err(Error::InvalidInput(\"target must not be empty\".to_owned()));\n    }\n    Ok(format!(\"hello, {target}\"))\n}\n\n\
                 #[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn greet_rejects_empty() {\n        assert!(greet(\"  \").is_err());\n    }\n}\n"
                    .to_owned(),
            );
        }
        "service" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     [dependencies]\nanyhow = \"1\"\naxum = \"0.8\"\nserde = {{ version = \"1\", features = [\"derive\"] }}\n\
                     serde_json = \"1\"\nthiserror = \"2\"\ntokio = {{ version = \"1\", features = [\"macros\", \"rt-multi-thread\", \"signal\"] }}\n\
                     tracing = \"0.1\"\ntracing-subscriber = {{ version = \"0.3\", features = [\"env-filter\"] }}\n\n{LINTS_TOML}"
                ),
            );
            files.insert(
                "src/main.rs".to_owned(),
                "use anyhow::Result;\nuse axum::{Json, Router, routing::get};\nuse serde::Serialize;\n\n\
                 #[derive(Serialize)]\nstruct Health {\n    status: &'static str,\n}\n\n\
                 async fn health() -> Json<Health> {\n    Json(Health { status: \"ok\" })\n}\n\n\
                 #[tokio::main]\nasync fn main() -> Result<()> {\n    tracing_subscriber::fmt::init();\n    \
                 let app = Router::new().route(\"/health\", get(health));\n    \
                 let listener = tokio::net::TcpListener::bind(\"127.0.0.1:3000\").await?;\n    \
                 axum::serve(listener, app).await?;\n    Ok(())\n}\n"
                    .to_owned(),
            );
        }
        "workspace" => {
            let ws_lints = LINTS_TOML
                .replace("[lints.rust]", "[workspace.lints.rust]")
                .replace("[lints.clippy]", "[workspace.lints.clippy]");
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\"]\n\n\
                     [workspace.dependencies]\nthiserror = \"2\"\nserde = {{ version = \"1\", features = [\"derive\"] }}\n\n{ws_lints}"
                ),
            );
            files.insert(
                "crates/core/Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     [dependencies]\nthiserror = {{ workspace = true }}\n\n[lints]\nworkspace = true\n"
                ),
            );
            files.insert(
                "crates/core/src/lib.rs".to_owned(),
                "pub fn version() -> &'static str {\n    env!(\"CARGO_PKG_VERSION\")\n}\n\n\
                 #[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn version_is_present() {\n        assert!(!version().is_empty());\n    }\n}\n"
                    .to_owned(),
            );
        }
        "rune-gui" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     # Pin a concrete commit rev from anomalyco/rune dev branch before building.\n\
                     [dependencies]\n\
                     # rune = {{ git = \"https://github.com/anomalyco/rune\", rev = \"<pin-dev-commit>\" }}\n\
                     # rune-kit = {{ git = \"https://github.com/anomalyco/rune\", rev = \"<pin-dev-commit>\" }}\n\n{LINTS_TOML}"
                ),
            );
            files.insert(
                "src/main.rs".to_owned(),
                format!(
                    "// {mod_name}: wire anomalyco/rune App + headless PNG/AccessKit test harness here.\n\
                     fn greeting() -> &'static str {{\n    \"Pin anomalyco/rune dev rev in Cargo.toml to enable GPU + headless UI.\"\n}}\n\n\
                     fn main() {{\n    println!(\"{{}}\", greeting());\n}}\n\n\
                     #[cfg(test)]\nmod tests {{\n    use super::*;\n\n    #[test]\n    fn greeting_is_non_empty() {{\n        assert!(!greeting().is_empty());\n    }}\n}}\n"
                ),
            );
        }
        "gpui" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     [dependencies]\ngpui = \"0.2\"\ngpui-component = \"0.5\"\n\n{LINTS_TOML}"
                ),
            );
            files.insert(
                "src/main.rs".to_owned(),
                format!(
                    "// {mod_name}: Zed GPUI + gpui-component desktop app entrypoint.\n\
                     use gpui::{{\n    App, AppContext, Application, Context, IntoElement, ParentElement, Render, Styled, Window,\n    WindowOptions, div,\n}};\n\n\
                     struct RootView;\n\n\
                     impl Render for RootView {{\n    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {{\n        div().size_full().child(\"{crate_name} — GPUI\")\n    }}\n}}\n\n\
                     fn main() {{\n    Application::new().run(|cx: &mut App| {{\n        if let Err(err) =\n            cx.open_window(WindowOptions::default(), |_window, cx| cx.new(|_| RootView))\n        {{\n            eprintln!(\"Failed to open GPUI window: {{err}}\");\n        }}\n    }});\n}}\n"
                ),
            );
        }
        "iced" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     [dependencies]\niced = \"0.13\"\n\n{LINTS_TOML}"
                ),
            );
            files.insert(
                "src/main.rs".to_owned(),
                format!(
                    "// {mod_name}: Elm-architecture wgpu GUI using iced.\n\
                     use iced::Element;\n\
                     use iced::widget::{{button, column, text}};\n\n\
                     #[derive(Default)]\nstruct State {{\n    count: i64,\n}}\n\n\
                     #[derive(Debug, Clone, Copy)]\nenum Message {{\n    Increment,\n}}\n\n\
                     fn update(state: &mut State, message: Message) {{\n    match message {{\n        Message::Increment => state.count += 1,\n    }}\n}}\n\n\
                     fn view(state: &State) -> Element<'_, Message> {{\n    column![\n        text(format!(\"Count: {{}}\", state.count)),\n        button(\"Increment\").on_press(Message::Increment),\n    ]\n    .into()\n}}\n\n\
                     fn main() -> iced::Result {{\n    iced::run(\"{crate_name}\", update, view)\n}}\n"
                ),
            );
        }
        "egui" => {
            files.insert(
                "Cargo.toml".to_owned(),
                format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                     [dependencies]\neframe = \"0.31\"\n\n{LINTS_TOML}"
                ),
            );
            files.insert(
                "src/main.rs".to_owned(),
                format!(
                    "// {mod_name}: Immediate-mode GUI using eframe / egui.\n\
                     use eframe::egui;\n\n\
                     #[derive(Default)]\nstruct AppState {{\n    counter: i64,\n}}\n\n\
                     impl eframe::App for AppState {{\n    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {{\n        egui::CentralPanel::default().show(ctx, |ui| {{\n            ui.heading(\"{crate_name}\");\n            if ui.button(format!(\"Count: {{}}\", self.counter)).clicked() {{\n                self.counter += 1;\n            }}\n        }});\n    }}\n}}\n\n\
                     fn main() -> eframe::Result {{\n    eframe::run_native(\n        \"{crate_name}\",\n        eframe::NativeOptions::default(),\n        Box::new(|_cc| Ok(Box::<AppState>::default())),\n    )\n}}\n"
                ),
            );
        }
        _ => {}
    }

    files
}

fn error_report(kind: &str, name: Option<&str>, msg: String, apply: ApplyMode) -> ScaffoldReport {
    ScaffoldReport {
        status: "error".to_owned(),
        exit_code: 2,
        error: Some(msg),
        kind: kind.to_owned(),
        name: name.map(str::to_owned),
        path: None,
        dry_run: apply == ApplyMode::DryRun,
        files: Vec::new(),
        workspace_manifest: None,
        workspace_member: None,
    }
}

fn find_workspace_manifest(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        let candidate = ancestor.join("Cargo.toml");
        if let Ok(text) = fs::read_to_string(&candidate)
            && text.lines().any(|line| line.trim() == "[workspace]")
        {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn register_workspace_member(
    manifest: &str,
    rel_member: &str,
) -> Result<Option<String>, String> {
    let quoted = format!("\"{rel_member}\"");
    let lines: Vec<&str> = manifest.lines().collect();
    let Some(ws_idx) = lines.iter().position(|l| l.trim() == "[workspace]") else {
        return Err("Workspace Cargo.toml is missing [workspace] table".to_owned());
    };
    let section_end = lines
        .iter()
        .enumerate()
        .skip(ws_idx + 1)
        .find(|(_, l)| l.trim_start().starts_with('['))
        .map_or(lines.len(), |(i, _)| i);

    let members_start = lines[ws_idx + 1..section_end]
        .iter()
        .position(|l| {
            let trimmed = l.trim_start();
            trimmed.starts_with("members")
                && trimmed["members".len()..].trim_start().starts_with('=')
        })
        .map(|offset| ws_idx + 1 + offset);

    let Some(m_start) = members_start else {
        let mut out: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
        out.insert(ws_idx + 1, format!("members = [{quoted}]"));
        let mut joined = out.join("\n");
        if manifest.ends_with('\n') {
            joined.push('\n');
        }
        return Ok(Some(joined));
    };

    let mut m_end = m_start;
    let mut found_close = false;
    while m_end < section_end {
        if lines[m_end].contains(']') {
            found_close = true;
            break;
        }
        m_end += 1;
    }
    if !found_close {
        return Err("Unterminated [workspace].members array in Cargo.toml".to_owned());
    }

    let block = lines[m_start..=m_end].join("\n");
    if block.contains(&quoted) {
        return Ok(None);
    }

    let mut out: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
    if m_start == m_end {
        let line = &out[m_start];
        if let Some(close_pos) = line.rfind(']') {
            let before = line[..close_pos].trim_end();
            let sep = if before.ends_with('[') || before.ends_with(',') {
                ""
            } else {
                ", "
            };
            let updated = format!("{before}{sep}{quoted}{}", &line[close_pos..]);
            out[m_start] = updated;
        }
    } else {
        let indent = out[m_start + 1..m_end]
            .iter()
            .find(|l| !l.trim().is_empty())
            .map_or("    ", |l| {
                let count = l.len() - l.trim_start().len();
                &l[..count]
            })
            .to_owned();
        if m_end > m_start + 1 {
            let prev = out[m_end - 1].trim_end().to_owned();
            if !prev.ends_with(',') && !prev.ends_with('[') {
                out[m_end - 1] = format!("{prev},");
            }
        }
        out.insert(m_end, format!("{indent}{quoted},"));
    }

    let mut joined = out.join("\n");
    if manifest.ends_with('\n') {
        joined.push('\n');
    }
    Ok(Some(joined))
}

pub fn scaffold_project(opts: &ScaffoldOptions) -> ScaffoldReport {
    let dry_run = opts.apply == ApplyMode::DryRun;
    if !VALID_KINDS.contains(&opts.kind.as_str()) {
        return error_report(
            &opts.kind,
            opts.name.as_deref(),
            format!(
                "Invalid kind '{}'. Valid: {}",
                opts.kind,
                VALID_KINDS.join(", ")
            ),
            opts.apply,
        );
    }

    let Some(name) = opts.name.as_deref() else {
        return error_report(
            &opts.kind,
            None,
            "Project name required: ohmyrust new <kind> <name>".to_owned(),
            opts.apply,
        );
    };

    if !is_valid_crate_name(name) {
        return error_report(
            &opts.kind,
            Some(name),
            format!(
                "Invalid crate name '{name}'. Use letters, digits, '-' or '_', starting with a letter."
            ),
            opts.apply,
        );
    }

    let target_dir = resolve_cwd(Some(&opts.dir)).join(name);
    if target_dir.is_file() {
        return error_report(
            &opts.kind,
            Some(name),
            format!(
                "Target path already exists as a file: {}",
                target_dir.display()
            ),
            opts.apply,
        );
    }
    if target_dir.exists()
        && let Ok(mut entries) = fs::read_dir(&target_dir)
        && entries.next().is_some()
    {
        return error_report(
            &opts.kind,
            Some(name),
            format!(
                "Target directory already exists and is not empty: {}",
                target_dir.display()
            ),
            opts.apply,
        );
    }

    let workspace_plan = if opts.member {
        if opts.kind == "workspace" {
            return error_report(
                &opts.kind,
                Some(name),
                "Cannot register a workspace template as a --member of another workspace"
                    .to_owned(),
                opts.apply,
            );
        }
        let parent_dir = resolve_cwd(Some(&opts.dir));
        let Some(ws_manifest) = find_workspace_manifest(&parent_dir) else {
            return error_report(
                &opts.kind,
                Some(name),
                "No ancestor Cargo.toml with [workspace] found for --member".to_owned(),
                opts.apply,
            );
        };
        let ws_root = ws_manifest.parent().unwrap_or(&parent_dir);
        let rel_member = target_dir
            .strip_prefix(ws_root)
            .unwrap_or(&target_dir)
            .to_string_lossy()
            .replace('\\', "/");
        let manifest_text = match fs::read_to_string(&ws_manifest) {
            Ok(text) => text,
            Err(e) => {
                return error_report(
                    &opts.kind,
                    Some(name),
                    format!("Failed to read {}: {e}", ws_manifest.display()),
                    opts.apply,
                );
            }
        };
        let updated = match register_workspace_member(&manifest_text, &rel_member) {
            Ok(u) => u,
            Err(err) => return error_report(&opts.kind, Some(name), err, opts.apply),
        };
        Some((ws_manifest, rel_member, updated))
    } else {
        None
    };

    let files = build_files(&opts.kind, name);
    let created: Vec<String> = files.keys().cloned().collect();

    if !dry_run {
        for (rel, content) in &files {
            let dest = target_dir.join(rel);
            if let Some(parent) = dest.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return error_report(
                    &opts.kind,
                    Some(name),
                    format!("Failed to create {}: {e}", parent.display()),
                    opts.apply,
                );
            }
            if let Err(e) = fs::write(&dest, content) {
                return error_report(
                    &opts.kind,
                    Some(name),
                    format!("Failed to write {}: {e}", dest.display()),
                    opts.apply,
                );
            }
        }
        if let Some((ref ws_manifest, _, Some(ref updated))) = workspace_plan
            && let Err(e) = fs::write(ws_manifest, updated)
        {
            return error_report(
                &opts.kind,
                Some(name),
                format!("Failed to update {}: {e}", ws_manifest.display()),
                opts.apply,
            );
        }
    }

    let (workspace_manifest, workspace_member) = match workspace_plan {
        Some((ws, rel, _)) => (Some(ws), Some(rel)),
        None => (None, None),
    };

    ScaffoldReport {
        status: "ok".to_owned(),
        exit_code: 0,
        error: None,
        kind: opts.kind.clone(),
        name: Some(name.to_owned()),
        path: Some(target_dir),
        dry_run,
        files: created,
        workspace_manifest,
        workspace_member,
    }
}

impl ScaffoldReport {
    pub fn to_json(&self) -> JsonValue {
        let s = |v: &str| JsonValue::String(v.to_owned());
        if let Some(err) = &self.error {
            return JsonValue::from_pairs(vec![
                ("status", s("error")),
                ("exit_code", JsonValue::Integer(2)),
                ("error", s(err)),
            ]);
        }
        JsonValue::from_pairs(vec![
            ("status", s(&self.status)),
            ("exit_code", JsonValue::Integer(i64::from(self.exit_code))),
            ("kind", s(&self.kind)),
            ("name", self.name.as_deref().map_or(JsonValue::Null, s)),
            (
                "path",
                self.path.as_ref().map_or(JsonValue::Null, |p| {
                    JsonValue::String(p.to_string_lossy().into_owned())
                }),
            ),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            (
                "files",
                JsonValue::Array(self.files.iter().map(|f| s(f)).collect()),
            ),
            (
                "workspace_manifest",
                self.workspace_manifest
                    .as_ref()
                    .map_or(JsonValue::Null, |p| {
                        JsonValue::String(p.to_string_lossy().into_owned())
                    }),
            ),
            (
                "workspace_member",
                self.workspace_member.as_deref().map_or(JsonValue::Null, s),
            ),
        ])
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut mode = OutputMode::Human;
    let mut apply = ApplyMode::Apply;
    let mut dir = resolve_cwd(None);
    let mut linker: Option<String> = None;
    let mut ci: Option<String> = None;
    let mut hooks = HooksMode::None;
    let mut member = false;
    let mut bacon = false;
    let mut workspace_hack = false;
    let mut positional: Vec<String> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--json" {
            mode = OutputMode::Json;
        } else if arg == "--dry-run" {
            apply = ApplyMode::DryRun;
        } else if arg == "--member" {
            member = true;
        } else if arg == "--bacon" {
            bacon = true;
        } else if arg == "--workspace-hack" {
            workspace_hack = true;
        } else if arg == "--hooks" {
            hooks = HooksMode::InstallPreCommit;
        } else if arg == "--linker" && idx + 1 < args.len() {
            linker = Some(args[idx + 1].as_str().to_owned());
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--linker=") {
            linker = Some(val.to_owned());
        } else if arg == "--ci" && idx + 1 < args.len() {
            ci = Some(args[idx + 1].as_str().to_owned());
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--ci=") {
            ci = Some(val.to_owned());
        } else if (arg == "--dir" || arg == "--cwd") && idx + 1 < args.len() {
            dir = resolve_cwd(Some(Path::new(&args[idx + 1])));
            idx += 1;
        } else if let Some(val) = arg
            .strip_prefix("--dir=")
            .or_else(|| arg.strip_prefix("--cwd="))
        {
            dir = resolve_cwd(Some(Path::new(val)));
        } else if !arg.starts_with('-') {
            positional.push(arg.clone());
        }
        idx += 1;
    }

    let kind = positional
        .first()
        .cloned()
        .unwrap_or_else(|| "cli".to_owned());
    let name = positional.get(1).cloned();

    if let Err(err) = crate::init::validate_init_flags(linker.as_deref(), ci.as_deref()) {
        if mode == OutputMode::Json {
            let val = JsonValue::from_pairs(vec![
                ("status", JsonValue::String("error".to_owned())),
                ("exit_code", JsonValue::Integer(2)),
                ("error", JsonValue::String(err)),
            ]);
            println!("{}", val.to_pretty_string());
        } else {
            eprintln!("Error: {err}");
        }
        return 2;
    }

    let mut report = scaffold_project(&ScaffoldOptions {
        kind,
        name,
        dir,
        apply,
        member,
    });

    if report.exit_code == 0
        && apply == ApplyMode::Apply
        && (linker.is_some()
            || ci.is_some()
            || hooks == HooksMode::InstallPreCommit
            || bacon
            || workspace_hack)
        && let Some(proj_path) = &report.path
    {
        let init_rep = plan_init(&InitOptions {
            cwd: proj_path.as_path().to_owned(),
            apply,
            overwrite: OverwriteMode::Preserve,
            linker,
            ci,
            hooks,
            bacon,
            workspace_hack,
        });
        if init_rep.exit_code != 0 {
            if mode == OutputMode::Json {
                println!("{}", init_rep.to_json().to_pretty_string());
            } else if let Some(err) = init_rep.error {
                eprintln!("Error: {err}");
            }
            return init_rep.exit_code;
        }
        for action in &init_rep.actions {
            if action.action_type == "create"
                && let Ok(rel) = action.path.strip_prefix(proj_path)
            {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !report.files.contains(&rel_str) {
                    report.files.push(rel_str);
                }
            }
        }
    }

    match mode {
        OutputMode::Json => println!("{}", report.to_json().to_pretty_string()),
        OutputMode::Human => {
            if let Some(err) = &report.error {
                eprintln!("Error: {err}");
            } else {
                let path_str = report
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                println!(
                    "ohmyrust new ({}) -> {path_str} ({} files)",
                    report.kind,
                    report.files.len()
                );
                for f in &report.files {
                    println!("  + {f}");
                }
            }
        }
    }

    report.exit_code
}
