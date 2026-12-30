<p align="center">
  <img src="docs/logo.png" alt="ohmyrust" width="280">
</p>

<p align="center">
  <strong>Not a <code>clippy</code> replacement — a 10ms pre-compile AI-agent guardrail, anti-cheat linter, and TCB receipt layer.</strong><br>
  Stop coding agents from stacking conflicting wrappers, bloating <code>./target</code>, cloning around the borrow checker, or shipping <code>.unwrap()</code> in production.<br>
  <a href="https://agnogad.github.io/ohmyrust/"><strong>Live Docs →</strong></a> ·
  <a href="#install"><strong>Install</strong></a> ·
  <a href="#tool-matrix"><strong>Tool Matrix</strong></a> ·
  <a href="#standalone-cli-tools-zero-ai-required"><strong>CLI Tools</strong></a> ·
  <a href="#benchmarks"><strong>Benchmarks</strong></a> ·
  <a href="#hard-invariants"><strong>Invariants</strong></a> ·
  <a href="#repository-layout"><strong>Layout</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/deps-0-161614" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/pure-Rust-d9532f" alt="Pure Rust">
  <img src="https://img.shields.io/badge/audit%20rules-25-161614" alt="25 audit rules">
  <img src="https://img.shields.io/badge/references-7-d9532f" alt="7 reference guides">
  <img src="https://img.shields.io/badge/agents-6%20supported-161614" alt="6 coding agents">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-d9532f" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/Made%20in-T%C3%BCrkiye%20%F0%9F%87%B9%F0%9F%87%B7-E30A17" alt="Made in Türkiye">
</p>

<p align="center">
  <strong>Languages:</strong>
  <a href="README.md">English</a> ·
  <a href="README.tr.md">Türkçe</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.zh-CN.md">中文</a>
</p>

---

## Why `ohmyrust`?

AI coding agents can write Rust that compiles—yet still burn context and disk on slow rebuilds, conflicting `RUSTC_WRAPPER` configs, `tokio` executor stalls, and brittle `.unwrap()` panics. `ohmyrust` gives agents a deterministic **audit → scaffold → build → gate** loop in a single zero-dependency Rust binary:

| Failure Mode (Without `ohmyrust`) | Guardrail (With `ohmyrust`) |
|---|---|
| Stacking `kache`, `sccache`, and `cargo-steward` as `RUSTC_WRAPPER` | `ohmyrust doctor` detects wrapper conflicts upfront and exits `2` |
| `./target` swells to tens of GB across autonomous agent commits | Enforces `cargo-gc` (single worktree) or `cargo-steward` (multi-worktree) |
| `.unwrap()`, `bool` flags, silent `as` casts, `std::sync::Mutex` across `.await` | `ohmyrust init` scaffolds `BeautifulRust`-grade `clippy.toml` + `[lints]` + `deny.toml` |
| Agent claims "tests pass" while skipping `fmt`, `clippy`, or missing tools | `ohmyrust gate` runs all gates and explicitly marks missing tools as `degraded` |
| Blindly rewriting a whole app in Rust or guessing GUI/async crates | Routes to `fast-anything` / `rust-anything`, `crate-stack.md`, and `anomalyco/rune` |

---

## Tool Matrix

`ohmyrust` organizes the modern Rust AI-agent ecosystem into **5 non-conflicting layers**:

| Layer | Tools &amp; Repos | Role | Reference |
|---|---|---|---|
| **1. Build Cache &amp; `./target` Hygiene** | [`kunobi-ninja/kache`](https://github.com/kunobi-ninja/kache) · [`0xdoublesharp/cargo-steward`](https://github.com/0xdoublesharp/cargo-steward) · [`leostera/cargo-gc`](https://github.com/leostera/cargo-gc) · [`Swatinem/rust-cache`](https://github.com/Swatinem/rust-cache) · `mold` / `lld` | Content-addressed caching, multi-worktree CoW warm starts, `./target` compaction, CI cache, fast linking | [`build-and-cache.md`](skills/ohmyrust/references/build-and-cache.md) |
| **2. Fast Inner Loop &amp; Testing** | [`indexable-inc/blaze`](https://github.com/indexable-inc/blaze) (ex-`ra-jit`) · [`makepad/relax`](https://github.com/makepad/relax) · `rustc_codegen_cranelift` · `bacon` · `cargo-nextest` · `cargo-llvm-cov` · `cargo-mutants` · `cargo-hakari` | MIR/JIT incremental builds, live hot-patching, Cranelift dev codegen, isolated tests, coverage &amp; mutation feedback | [`fast-iteration.md`](skills/ohmyrust/references/fast-iteration.md) |
| **3. Idiomatic Rust, Pitfalls &amp; Lints** | [`morganlinton/BeautifulRust`](https://github.com/morganlinton/BeautifulRust) · `cargo-deny` · `cargo-audit` · `cargo-machete` · `miri` | `max-fn-params-bools = 0`, no prod `.unwrap()`, `// SAFETY:` &amp; `reason = "..."`, `await_holding_lock = "deny"`, UB &amp; supply-chain checks | [`idiomatic-and-lints.md`](skills/ohmyrust/references/idiomatic-and-lints.md) · [`agent-pitfalls.md`](skills/ohmyrust/references/agent-pitfalls.md) |
| **4. Porting to Rust** | [`EL4CTEO/fast-anything`](https://github.com/EL4CTEO/fast-anything) · [`erkamyaman/rust-anything`](https://github.com/erkamyaman/rust-anything) | Profile &amp; rewrite the slow 5% (`fast-anything`) or migrate modules piece-by-piece with recorded parity checks (`rust-anything`) | [`porting-to-rust.md`](skills/ohmyrust/references/porting-to-rust.md) |
| **5. Crate Stack, Blueprints &amp; GPU GUI** | `thiserror` / `anyhow` · `tokio` · `clap` · `serde` · `axum` · `reqwest` · `tracing` · `blake3` · `rayon` · [`anomalyco/rune`](https://github.com/anomalyco/rune) | Battle-tested ecosystem defaults, 5 starter blueprints, and headless-first GPU GUI (`rune-kit`, Metal/`wgpu`, AccessKit tree &amp; PNG verification) | [`crate-stack.md`](skills/ohmyrust/references/crate-stack.md) · [`project-templates.md`](skills/ohmyrust/references/project-templates.md) |

---

## Install

Pure Rust (`edition = "2024"`). Zero external crate dependencies.

```bash
cargo binstall ohmyrust   # prebuilt binary (fast)
# or: cargo install ohmyrust
ohmyrust install --mcp
```

Or use the **GitHub Action** in any CI workflow:

```yaml
- uses: agnogad/ohmyrust@v0.5.0
  with:
    strict: "true"
    receipt: "true"
```

Or install from GitHub / local source:

```bash
cargo install --git https://github.com/agnogad/ohmyrust
# or: cargo install --path .
```

The installer embeds the full `skills/ohmyrust/` bundle inside the binary, detects installed coding agents on your machine, and writes the skill into each one:

| Agent | Global Install Path |
|---|---|
| **Claude Code** | `~/.claude/skills/ohmyrust` |
| **Codex CLI** | `~/.codex/skills/ohmyrust` |
| **Google Antigravity / Gemini CLI** | `~/.gemini/skills/ohmyrust` |
| **Cursor** | `~/.cursor/skills/ohmyrust` |
| **OpenCode** | `~/.config/opencode/skills/ohmyrust` |
| **Shared `.agents`** | `~/.agents/skills/ohmyrust` |

```bash
ohmyrust install --mcp                 # install skills + auto-configure MCP across harnesses
ohmyrust mcp install                   # configure MCP only (claude, codex, gemini, antigravity, cursor, opencode)
ohmyrust mcp install --all             # configure MCP for all supported harnesses
ohmyrust install --target claude       # install for a specific agent
ohmyrust install --project /path/repo  # install into <repo>/.agents/skills/ohmyrust
ohmyrust install --all                 # install to all agent directories
```

---

## Standalone CLI Tools (Zero AI Required)

Every subcommand in `ohmyrust` supports `--json` and returns exit `0` (clean) or `2` (blocking issue / failure).

### 1. `new` — Bootstrap a Lint-Clean Rust Project

```bash
ohmyrust new cli my-app --cwd /path/to/parent --json
```

Scaffolds `cli`, `lib`, `service`, `workspace`, `rune-gui`, `gpui`, `iced`, or `egui` with `Cargo.toml`, `src/`, `clippy.toml`, `deny.toml`, `justfile`, and `.ohmyrust/project.json`.

### 2. `doctor` — Audit Toolchain &amp; Conflicts

```bash
ohmyrust doctor --json --cwd /path/to/rust-project
```

Checks `rustc`, `cargo`, `rustfmt`, `clippy`, installed ecosystem tools (`kache`, `cargo-gc`, `cargo-steward`, `cargo-hakari`, `blaze`, `relax`, `bacon`, `cargo-nextest`, `cargo-deny`, `cargo-audit`, `cargo-machete`, `cargo-llvm-cov`, `cargo-mutants`, `cargo-careful`, `cargo-kani`, `cargo-geiger`, `cargo-vet`, `cargo-miri`, `cargo-anneal`, `rust-analyzer`, `rust-anything`, `fast-anything`, `mold`, `lld`, `just`) in parallel, `RUSTC_WRAPPER` conflicts, edition, and project config files.

The text report shows detected versions alongside the yes/no status for optional tools. The JSON report continues to include each tool’s `installed` and `version` fields.

### 3. `init` — Scaffold Lints, `deny.toml`, `justfile`, CI &amp; Linker

```bash
ohmyrust init --cwd /path/to/rust-project --dry-run
ohmyrust init --cwd /path/to/rust-project --apply --linker mold --ci github
```

Idempotently adds [`clippy.toml`](skills/ohmyrust/assets/clippy.toml), [`deny.toml`](skills/ohmyrust/assets/deny.toml), [`justfile`](skills/ohmyrust/assets/justfile), `[lints]` / `[workspace.lints]` ([`lints.toml`](skills/ohmyrust/assets/lints.toml)) into `Cargo.toml`, optional `.github/workflows/ci.yml` ([`ci.yml`](skills/ohmyrust/assets/ci.yml)), optional `.cargo/config.toml` (`mold` or `lld`), and `.ohmyrust/project.json`.

### 4. `audit`, `waive` &amp; `fix` — Zero-Compile 25-Rule Static Scan &amp; Auto-Fix

```bash
ohmyrust audit --cwd /path/to/rust-project --exclude generated --json
ohmyrust audit --format sarif > results.sarif
ohmyrust audit --format github --min-score 80
ohmyrust audit --rule PROD_UNWRAP,MUTEX_ACROSS_AWAIT --strict
ohmyrust audit --summary
ohmyrust audit --summary --json
ohmyrust audit --list-rules --json
ohmyrust waive PRINTLN_IN_LIB --reason "CLI-facing library helper" --file src/lib.rs --expires 2027-01-31
ohmyrust fix --cwd /path/to/rust-project --apply --resolve-wrapper kache --pin-git
```

Scans `.rs` files and `Cargo.toml` in milliseconds for `PROD_UNWRAP`, `PROD_PANIC_MACRO`, `UNDOCUMENTED_UNSAFE`, `MISSING_SAFETY_DOC`, `ALLOW_WITHOUT_REASON`, `DBG_OR_TODO`, `RAW_BOOL_PARAM`, `BOX_DYN_ERROR_API`, `BLOCKING_IN_ASYNC_FILE`, `SILENT_ERROR_DROP`, `CLONE_DENSITY`, `UNPINNED_GIT_DEP`, `TOKIO_FULL_IN_LIB`, `MUTEX_ACROSS_AWAIT`, `WILDCARD_DEP_VERSION`, `PRINTLN_IN_LIB`, `LARGE_FILE_LOC`, `TRANSMUTE_USAGE`, `HARDCODED_SECRET`, `UNBOUNDED_CHANNEL`, `OPENSSL_SYS_DEP`, `BROAD_ALLOW_SUPPRESSION`, `TRIVIAL_WAIVER_REASON`, `WEAK_SAFETY_COMMENT`, `OVERFLOW_CHECKS_DISABLED`, `PROCESS_EXIT_IN_LIB`, `WORKSPACE_MSRV_DRIFT`, `WORKSPACE_DEP_DUPLICATION`, and `HEAVY_DEFAULT_FEATURES` (exempting `#[cfg(test)]` and `tests/`, with waiver support in `.ohmyrust/project.json`), returning both a raw `0–100` `score` and a size-normalized `normalized_score` derived from production finding density (`density_per_kloc`, floored at 1 KLOC so small repos stay on the same scale while large workspaces do not bottom out at `0`). `--min-score` continues to gate against the raw `score` for backward compatibility. `--summary` replaces the per-finding human listing with a compact per-rule table (rule, severity, count, production count) sorted by count descending, then rule id; with `--json` it adds a `summary` array and otherwise leaves the JSON unchanged. Exit codes are unaffected, and `--summary` is ignored by the `github` and `sarif` formats.

To persist workspace path exclusions without repeating `--exclude`, add an optional `.ohmyrustignore` file at the workspace root (one relative path prefix per line, ignoring blank lines and `#` comments; merged with `--exclude`, prefix matching rather than globs, symlinks ignored; absolute entries including a leading `/`, drive paths, and entries containing `..` are skipped).

### 5. `port` — Analyze Non-Rust Repos for Migration

```bash
ohmyrust port --cwd /path/to/repo --json
```

Counts files and lines by language, detects FFI/WASM bridges (`pyo3`, `maturin`, `napi`, `wasm-bindgen`, `cxx`), and recommends `fast-anything` vs `rust-anything`.

### 6. `clean` — Measure &amp; Compact `./target`

```bash
ohmyrust clean --cwd /path/to/rust-project --apply --min-mb 500 --json
```

Measures `./target` disk size and compacts stale build artifacts via `cargo-gc` or `cargo-steward`.

### 7. `gate` &amp; `inspect` — Run the Verification Gate &amp; TCB Receipt

```bash
ohmyrust gate --cwd /path/to/rust-project --strict --fail-fast --receipt --json
ohmyrust gate --skip deny,machete --verify-unsafe
ohmyrust inspect .ohmyrust/receipt.json --json
ohmyrust inspect --diff base-receipt.json head-receipt.json --json
```

Runs `audit`, `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo nextest run` + `cargo test --doc` (or `cargo test`), `cargo deny check`, `cargo machete`, and optional `--verify-unsafe` (`cargo anneal verify` → `cargo kani` → `cargo careful test` → `cargo miri test`)—reporting `pass`, `fail`, or `degraded` per gate, emitting a taint-tracked verification receipt (`.ohmyrust/receipt.json`), and honoring `fmt_args`, `clippy_args`, and `test_args` overrides in `.ohmyrust/project.json`.

---

### 8. `deps`, `timings` &amp; `mcp` — Lockfile Duplicates, Build Bottlenecks &amp; MCP Server

```bash
ohmyrust deps --cwd /path/to/rust-project --json
ohmyrust timings --cwd /path/to/rust-project --run --json
ohmyrust timings --diff base.html head.html --max-regression-pct 10 --json
ohmyrust timings --record --cwd /path/to/rust-project
ohmyrust timings --trend --limit 10 --json
ohmyrust clean --analyze --cwd /path/to/rust-project --json
ohmyrust mcp
```

- `deps`: Parses `Cargo.lock` for duplicate crate versions.
- `timings`: Parses `cargo build --timings` HTML to aggregate and list the slowest compiled crates (with duplicate-crate `cargo-hakari` hints).
- `timings --diff` compares two saved Cargo timing reports and shows up to 15 slower and 15 faster crates. A crate missing from one build counts as zero seconds there. The optional limit applies to Cargo's total elapsed time. A 10% limit allows exactly 10% growth and exits with code 2 above it. With a zero baseline, any increase exceeds the limit.
- `timings --record` appends the latest Cargo timing report, current Git commit, and slowest crates to `.ohmyrust/timings-history.jsonl`. `timings --trend` shows recorded totals, changes from the previous run, and the largest crate timing changes. Invalid history lines are skipped.
- `clean --analyze` reads the target directory that Cargo uses for the project, or `./target` if `cargo metadata` fails, without deleting files. It reports space by category, the largest artifacts, and dependency versions found in Cargo dep-info files that are absent from the workspace `Cargo.lock`. If projects share a target directory, another project can still need these versions. `clean` without `--analyze` continues to use `./target`. Use `--top N` to change the artifact limit and `--json` for structured output.
- `mcp`: Runs a zero-dependency stdio JSON-RPC 2.0 MCP server. Use `tools/list` to discover the available tools.

### 9. `investigate`, `prescribe` &amp; `improve` — Review an Audit Finding

From a Rust project's root, collect evidence, then use a `case_id` from the
report to review a proposed change and its acceptance criteria:

```bash
ohmyrust investigate --save --json
# Replace CASE_ID below with a case_id from the report.
ohmyrust prescribe --case CASE_ID --json
ohmyrust improve --case CASE_ID --plan --json
```

- `investigate` is read-only unless you pass `--save`, which replaces
  `.ohmyrust/cases.json` with the selected cases. Narrow the report with
  `--rule` or `--finding`; use `--scope all` to include non-production findings.
- `prescribe` ranks current findings without writing to the project. It can
  also read review notes with `--diagnoses FILE.json`. Narrow the output with
  `--severity error|warn` and `--scope production|test|bench|example|build-script`;
  filters combine with each other and with `--case`. If nothing matches, it
  prints zero cases, but exits 2 when `--case` is given and excluded.
- `improve --plan` does not edit sources. After an approved manual change,
  `improve --case CASE_ID --verify --json` compares current findings to the
  saved snapshot and writes an improvement receipt. Run the acceptance tests
  separately; clearing an audit finding is not proof that behavior is correct.

The corresponding MCP tools are `ohmyrust_investigate`,
`ohmyrust_prescribe`, and `ohmyrust_improve`. See the
[workflow reference](skills/ohmyrust/references/investigate-prescribe.md)
for the diagnosis format and details on reading the results.

---

## Hard Invariants

1. **One `RUSTC_WRAPPER` only:** Never stack `kache`, `sccache`, and `cargo-steward` in the same Cargo config.
2. **Bounded `./target`:** Wrap long agent build loops with `cargo gc` or `cargo steward`.
3. **No production panics:** `.unwrap()` / `.expect()` are allowed in `#[cfg(test)]` only.
4. **Explicit `unsafe` &amp; suppressions:** Every `unsafe` block needs `// SAFETY:`; every `#[allow(...)]` needs `reason = "..."`.
5. **Honest verification:** Missing tools are reported as `degraded`, never silently treated as passing.

---

## Repository Layout

```text
ohmyrust/
├── Cargo.toml               # Zero-dependency Rust crate with BeautifulRust lints
├── clippy.toml              # max-fn-params-bools = 0, test exemptions
├── deny.toml                # Supply-chain & license policy
├── justfile                 # Canonical task runner
├── src/                     # Pure-Rust CLI & library modules
├── tests/integration.rs     # Rust integration test suite
├── docs/                    # GitHub Pages site & logo.png
└── skills/ohmyrust/
    ├── SKILL.md             # Tier-2 core instructions & decision router
    ├── agents/openai.yaml   # Codex compatibility metadata
    ├── assets/              # clippy.toml, lints.toml, deny.toml, justfile, ci.yml
    └── references/          # Tier-3 deep guides (7 files)
```

## Tests

```bash
cargo test
```

---

## Benchmarks

Measured locally with `ohmyrust` (`v0.4.0`) on Linux (`rustc` warm cache):

### 1. Zero-Compile Static Scan Scaling

| Codebase | Files | Lines Scanned | `ohmyrust audit` Time | Throughput |
|---|---:|---:|---:|---:|
| `ohmyrust` | 27 | 10,763 | **10.7 ms** | ~1.01M lines/sec |
| `google/anneal` (`cargo-anneal` crate) | 15 | 31,265 | **51.0 ms** | ~613K lines/sec |
| `google/anneal` (full workspace) | 1,056 | 667,964 | **368.6 ms** | ~1.81M lines/sec |

### 2. Without `ohmyrust` vs. With `ohmyrust` (AI-Generated Rust Pitfall Corpus)

On a compiling Rust project containing typical AI-agent mistakes (`#![allow(clippy::all)]`, hardcoded `ghp_...` token, `bool` flag, `std::sync::Mutex` in `async fn`, `.unwrap()` with trivial `reason="fix"`, `let _ = std::fs::write(...)`, vague `// SAFETY: ok`, `overflow-checks = false`):

| Metric | Without `ohmyrust` (`cargo check` + default `clippy`) | With `ohmyrust` (`audit` + `gate --receipt`) |
|---|---|---|
| **Exit Code** | `0` (passes silently) | `2` (blocked) |
| **Latency** | `290.8 ms` (`check`) / `242.8 ms` (`clippy`) | **2.1 ms** (`audit`) |
| **Issues Caught** | **0 / 11** | **11 / 11** (6 errors, 5 warnings, score `0/100`) |
| **TCB Receipt** | None | `receipt.tainted = true` |

On an expanded 19-rule corpus (`transmute`, `Box<dyn Error>`, `openssl-sys`, unpinned `git` dep, wildcard `"*"` dep, `println!` in `lib.rs`, `panic!`, `dbg!`), `ohmyrust audit` caught **19 / 19** rule categories in **2.2 ms**.

### 3. Toolchain & Receipt Operations

| Operation | Latency | Notes |
|---|---:|---|
| `ohmyrust inspect --diff` | **2.4 ms** | Detects assumption/taint regressions between two receipts |
| `ohmyrust doctor --json` | **1,008.2 ms** | Probes 31 Rust/ecosystem tools in parallel |
| `cargo test --quiet` (warm) | **1,807.8 ms** | Full unit + integration test suite |

---

## Star History

<a href="https://www.star-history.com/#agnogad/ohmyrust&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=agnogad/ohmyrust&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=agnogad/ohmyrust&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=agnogad/ohmyrust&type=Date" />
  </picture>
</a>
