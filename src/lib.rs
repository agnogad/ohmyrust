pub mod assets;
pub mod audit;
mod audit_anti_cheat;
mod audit_async;
mod audit_cargo;
pub mod audit_cli;
mod audit_rules;
pub mod audit_scope;
pub mod audit_strip;
pub mod clean;
pub mod cli;
pub mod deps;
pub mod doctor;
pub mod fix;
pub mod fs_util;
pub mod gate;
pub mod improve;
pub mod init;
pub mod inspect;
pub mod install;
pub mod investigate;
pub mod json;
pub mod mcp;
pub mod mcp_install;
pub mod port;
pub mod prescribe;
pub mod receipt;
pub mod scaffold;
pub mod timings;
mod toml_util;
pub mod waive;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn help_text() -> &'static str {
    "ohmyrust — Rust AI-agent CLI toolkit (pure Rust, zero dependencies)\n\n\
     Usage: ohmyrust <command> [options]\n\n\
     Commands:\n  \
       install [--project [dir]] [--target <name>] [--all] [--mcp]  Install skill bundle (+ optional MCP)\n  \
       new <cli|lib|service|workspace|rune-gui|gpui|iced|egui> <name> [--linker mold] [--ci github]  Scaffold project\n  \
       doctor [--cwd <dir>] [--json]                         Audit toolchain, wrappers, and Cargo.toml\n  \
       init [--cwd <dir>] [--apply] [--linker mold] [--hooks] Scaffold clippy.toml, [lints], deny.toml, CI, hooks\n  \
       audit [--cwd <dir>] [--changed] [--strict] [--format sarif|github] Zero-compile 24-rule static scan\n  \
       investigate [--cwd DIR] [--rule R] [--finding ID] [--scope production|all] [--context N] [--save] [--json] Examine audit evidence\n  \
       prescribe [--cwd DIR] [--case ID] [--diagnoses FILE.json] [--json] Rank case-specific prescriptions\n  \
       improve --case ID [--plan|--apply|--verify] [--cwd DIR] [--gate] [--json] Plan or verify case improvements\n  \
       waive <RULE_ID> --reason \"...\" [--file <path>]        Record a justified rule waiver in .ohmyrust/project.json\n  \
       fix [--cwd <dir>] [--apply] [--resolve-wrapper kache] [--pin-git]  Auto-fix configs, fmt, clippy, wrapper, git\n  \
       deps [--cwd <dir>] [--json]                           Inspect Cargo.lock for duplicates and advisories\n  \
       timings [--cwd <dir>] [--run] [--json]                Analyze cargo build --timings slowest crates\n  \
       port [--cwd <dir>] [--json]                           Analyze non-Rust repo and recommend porting strategy\n  \
       clean [--cwd <dir>] [--apply] [--min-mb N]            Measure and compact ./target via cargo-gc/steward/fallback\n  \
       gate [--cwd <dir>] [--strict] [--fail-fast] [--skip s1,s2] [--verify-unsafe] [--receipt] Run verification gate + receipt\n  \
       inspect [<receipt.json> | --diff <base.json> <head.json>] [--json] Inspect or diff verification receipts\n  \
       mcp [install [--project [dir]] [--target <name>] [--all]]  Run stdio MCP server or install MCP configs\n\n\
     Options:\n  \
       -h, --help       Show this help message\n  \
       -v, --version    Show version"
}
