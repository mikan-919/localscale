<div align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="localscale logo">
  <h1>localscale</h1>
  <p><strong>Conflict-free multi-agent workspace governance, symbol-level CAS &amp; Tailscale OAuth 2.1 MCP server in zero-dependency Rust</strong></p>

  <p>
    <a href="https://github.com/mikan-919/localscale/actions/workflows/ci.yml">
      <img src="https://github.com/mikan-919/localscale/actions/workflows/ci.yml/badge.svg" alt="CI">
    </a>
    <a href="https://github.com/mikan-919/localscale/actions/workflows/release.yml">
      <img src="https://github.com/mikan-919/localscale/actions/workflows/release.yml/badge.svg" alt="Release">
    </a>
    <a href="https://github.com/mikan-919/localscale/releases/latest">
      <img src="https://img.shields.io/github/v/release/mikan-919/localscale?color=2563eb&label=release" alt="Latest Release">
    </a>
    <img src="https://img.shields.io/badge/dependencies-0-38bdf8" alt="Zero Dependencies">
    <img src="https://img.shields.io/badge/unsafe-forbid-10b981" alt="Forbid Unsafe">
    <img src="https://img.shields.io/badge/rust-2024%20edition-f97316" alt="Rust 2024">
  </p>

  <p><strong>English</strong> · <a href="README.ja.md">日本語</a></p>
</div>

**`localscale`** is a single-binary, zero-external-dependency (`[dependencies]` is empty; `#![forbid(unsafe_code)]` enforced across ~56.6K LOC of Rust 2024 `std`) **concurrency & governance engine for parallel AI coding agents**, exposing 20 workspace tools over both **local `--stdio` MCP** (Claude Code, Gemini CLI, Codex, Cursor) and **remote Streamable HTTP MCP with built-in Tailscale Funnel/Serve & OAuth 2.1**.

## Why `localscale`? (From 1 Assistant to Parallel Agent Swarms)

Standard filesystem MCP servers and raw shell harnesses work fine for a single chat thread, then break immediately when **3–16 parallel agents or subagents** operate on the same repository:

| Multi-Agent Failure Mode | How `localscale` Solves It |
| :--- | :--- |
| **Silent overwrites & file-SHA thrashing** when two agents edit different functions in the same file | **Hierarchical Scope Leases (`claim_scope`)** + **Per-Symbol SHA-256 CAS (`expected_symbol_sha256`)**: lock `dir/`, `src/a.rs`, or `src/a.rs::fn_name`, subdivide parent tokens to subagents (`parent_token`), fence out stale tokens, and merge disjoint symbol edits in the same file without spurious file-SHA aborts. |
| **Broken working trees & `cargo` lock contention** when one subagent introduces a compile error | **Zero-Worktree Git Object Staging (`git_space`) + Deferred Oracle Slots + Warm `/dev/shm` Cleanroom (`apply_transaction`)**: stage parallel waves directly into `.git/objects` under `refs/localscale/space/waves/<wave_id>` without mutating the live working tree, resolve cross-agent interface dependencies via `@@LS_ORACLE:<name>@@` fenced late-binding slots (`register_oracle` / `bind_oracle`), verify zero-dep crates lock-free via `fast_rmeta` (`rustc --emit=metadata` + 128-bit semantic token cache) or 32-candidate `verify_mux_candidates`, and **quarantine only the failing subagent's hunk** (`partial_promote`). |
| **Pre-wave numerical / buffer invariant violations & copy-pasted bug skeletons** | **Pre-Wave `What-If` & `i128` Difference-Logic `UNSAT` Gate + Bug-Pattern Skeleton Quarantine**: check scalar bounds (`RING_BYTES in 64..=4096`) and relational offsets (`HEAD + 8 <= TAIL`) via Bellman-Ford negative-cycle & Minimal Unsatisfiable Core (MUS) extraction *before* touching disk or spawning `rustc`, while positional-ID skeleton hashing (`$0[$1] = $0[$1 + $K]`) + exponential `Q16.16` repellent decay (`2^-dt/16`) suppresses renamed bug patterns across files and serves zero-JSON binary `LSMK` (`GET /mtp/bitmask.bin`) & `LSGF` (`POST /mtp/graft.bin`) frames to local decoders. |
| **Single-GPU CUDA OOM crashes** when parallel agents launch training or benchmark jobs together | **Deterministic Single-GPU FIFO Queue (`gpu_budget_secs` & `GET /gpu`)**: serializes GPU workloads with live VRAM/wattage telemetry and time-budget tracking while letting CPU builds/tests (`gpu_budget_secs: 0`) run immediately in parallel. |
| **10+ RTT context bloat** dumping entire files into model context | **1-RTT `code_mode` + Persistent `LSI1` Repo-Map**: run multi-tool JS-subset scripts (`await tools.<name>(...)`) or JSON pipelines in 1 RTT (with `--no-exec`, `--ro-root`, and lease fencing enforced on every inner call), backed by a centrality-ranked `budget_tokens` Repo-Map (`outline_symbols`), false-positive-free 1–2 hop `impact_check`, shell-free `git_inspect`, and Prefix-Cache-Safe Epistemic Push-MTP (`pack_context`). |
| **Cloud vs. local agent split** & fragile SSH tunnels | **Dual Transport + Built-in Tailscale & OAuth 2.1**: run `localscale --stdio` locally or `localscale` with zero config to auto-manage `tailscale funnel`/`serve` and self-contained OAuth 2.1 (RFC 9728 / 8414 / 7591 / 8707 + PKCE S256) with `SIGHUP`-immune disk-persisted background tasks. |

## Quick Start

### Install

```bash
# One-liner binary install (Linux & macOS -> ~/.local/bin/localscale; prebuilt 5-target binaries incl. Windows x86_64 on GitHub Releases)
curl -fsSL https://raw.githubusercontent.com/mikan-919/localscale/main/install.sh | sh

# From crates.io (0 external crates; compiles in seconds on Linux, macOS, Windows)
cargo install localscale

# Nix Flake
nix build
```

### Mode A: Local Agent Swarm (`--stdio` + Direct Zero-Daemon CLI)

```bash
# Non-destructively configure .mcp.json / .gemini/settings.json and scaffold AGENTS.md / CLAUDE.md
localscale setup ~/projects

# Run over stdio (auto-detects newline-delimited JSON-RPC and LSP Content-Length framing)
localscale --stdio --root ~/projects --require-lease

# Or invoke the zero-daemon CLI directly from scripts or agent hooks:
localscale outline --root ~/projects --budget 1500
localscale pack --root ~/projects "src/tx.rs::apply_transaction::audit CAS" --budget 2000
localscale impact --root ~/projects src/mcp.rs::dispatch_json_rpc_payload_with_hub --invariant "MAX_TX_OPERATIONS <= 64" --what-if "MAX_TX_OPERATIONS == 32"
localscale tx --root ~/projects --patch changes.blitz --cleanroom --fast-rmeta --invariant "RING_BYTES in 64..=4096"
localscale space --root ~/projects status
localscale anatomy --root ~/projects --json
```

```json
{
  "mcpServers": {
    "localscale": {
      "command": "localscale",
      "args": ["--stdio", "--root", "/path/to/workspace", "--require-lease"]
    }
  }
}
```

### Mode B: Cloud Agents via Managed Tailscale Funnel + OAuth 2.1

```bash
# Zero arguments or config files required: auto-starts Tailscale Funnel & persists OAuth 2.1 state
localscale
```

```text
[localscale v0.7.7] listening on http://127.0.0.1:8787/mcp
  mcp endpoint   : https://<machine>.<tailnet>.ts.net/mcp
  tailscale      : funnel (managed foreground; Ctrl-C stops both)
  workspace root : /path/to/workspace (read-write)
  oauth 2.1      : enabled (RFC 9728 / RFC 8414 / RFC 7591 / PKCE S256)
  passphrase     : <32-hex-chars> (generated & saved to ~/.local/state/localscale/secret)
  oauth state    : ~/.local/state/localscale/oauth_state.json (restored 0 client(s), 0 access, 0 refresh token(s))
  task state     : ~/.local/state/localscale/tasks (restored 0 task(s), 0 running; detached on exit)
```

Register `https://<machine>.<tailnet>.ts.net/mcp` in your cloud MCP client (e.g., Gemini, Claude Web) and approve the OAuth 2.1 prompt using the generated passphrase (`cat ~/.local/state/localscale/secret`).

## Parallel Multi-Agent Workflow Example

1. **Orchestrator claims a parent directory lease and subdivides disjoint symbol leases to two subagents editing the *same* file:**

```json
// Parent claims src/engine.rs
{ "tool": "claim_scope", "arguments": { "action": "claim", "owner": "orchestrator", "scopes": ["src/engine.rs"] } }
// -> returns parent lease_token: "own_1_a8f3..."

// Subdivide disjoint symbol leases inside src/engine.rs for Subagent A and Subagent B
{ "tool": "claim_scope", "arguments": { "action": "claim", "owner": "subagent-fwd", "parent_token": "own_1_a8f3...", "scopes": ["src/engine.rs::forward"] } }
{ "tool": "claim_scope", "arguments": { "action": "claim", "owner": "subagent-bwd", "parent_token": "own_1_a8f3...", "scopes": ["src/engine.rs::backward"] } }
```

2. **Commit parallel symbol edits in a single cleanroom-verified, fault-isolated transaction:**

```json
{
  "tool": "apply_transaction",
  "arguments": {
    "isolation": "cleanroom",
    "verify_command": "cargo check --all-targets",
    "partial_promote": true,
    "release_lease_on_commit": true,
    "operations": [
      {
        "op": "replace_symbol",
        "agent_id": "subagent-fwd",
        "lease_token": "own_2_c19d...",
        "path": "src/engine.rs",
        "symbol": "forward",
        "expected_symbol_sha256": "9f2a1c44",
        "new_code": "pub fn forward(x: &[f32]) -> f32 {\n    x.iter().copied().sum()\n}"
      },
      {
        "op": "replace_symbol",
        "agent_id": "subagent-bwd",
        "lease_token": "own_3_e70b...",
        "path": "src/engine.rs",
        "symbol": "backward",
        "expected_symbol_sha256": "4b81de02",
        "new_code": "pub fn backward(grad: f32, len: usize) -> Vec<f32> {\n    vec![grad; len]\n}"
      }
    ]
  }
}
```

## MCP Tool Catalog (20 Tools)

| Category | Tool | Capability |
| :--- | :--- | :--- |
| **Governance & Ownership** | `get_instructions` | Hot-reloads layered `AGENTS.md` / `CLAUDE.md` rules (`~/.config/localscale/AGENTS.md`, workspace, and project-scoped) + active mounts + live `Active Scope Leases` in 1 RTT. |
| | `claim_scope` | Hierarchical exclusive leases (`dir/`, `file.rs`, `file.rs::symbol`), `parent_token` subagent subdivision, capability fencing tokens, `renew` / `release` / `list` / `force_break`, persisted in `ownership.json`. |
| **Polyglot Repo-Map & Grounding** | `outline_symbols` | Parserless symbol, signature, line-range, and `[sym_sha]` extraction across **Rust, CUDA/C/C++, TypeScript/JS, Python, Go, Markdown, TOML, JSON, and YAML**, with centrality-ranked `budget_tokens` Repo-Map compression (`LSI1` index). |
| | `pack_context` | 1-RTT high-density context packet (`target_specs`, `budget_tokens`, `sym_sha256`, deduplicated imports, sibling signatures, 1-hop callers) + Prefix-Cache-Safe **Epistemic Push-MTP**, canonical bug-pattern skeleton quarantine, healed lookahead tree grafting (`mtp_branches`), and 25 KB quarantine bitmask DFA (plus zero-JSON `GET /mtp/bitmask.bin` `LSMK` & `POST /mtp/graft.bin` `LSGF` HTTP endpoints). |
| | `impact_check` | Comment- and string-literal-stripped 1–2 hop blast-radius analyzer backed by the incremental `LSI1` (Slice-by-8 CRC-32) index, plus counterfactual `what_if` & exact `i128` interval/difference-logic `invariants` checking with Minimal Unsatisfiable Core (MUS) extraction (also visualized at `GET /anatomy`). |
| | `git_inspect` | Shell-free read-only Git inspector (`brief`, `diff`, `log`, symbol-resolved `symbol_history` via `git log -L`, `blame`; works under `--no-exec` and `--ro-root`). |
| **Atomic Transactions, Zero-Worktree Git Space & 1-RTT Composition** | `apply_transaction` | 1..64 multi-file or same-file parallel symbol operations (`replace_symbol`, `insert_after_symbol`, `insert_before_symbol`, `edit`, `replace_lines`, `write`, `delete`, or pure-text Blitz `patch_text`), pre-wave `invariants` `UNSAT` gate, `expected_symbol_sha256` CAS, `/dev/shm` `cleanroom`, `fast_rmeta`, `verify_mux_candidates`, `partial_promote`, and `MicroRepairPacket` diagnostics. |
| | `git_space` | Zero-worktree Git object-store wave staging (`status`, `stage`, `list`, `integrate`, `abort`) via temporary `GIT_INDEX_FILE` + N-way `git merge-tree --write-tree` under `refs/localscale/space/waves/<wave_id>`, plus constant-time fenced **Deferred Oracle Slots** (`register_oracle`, `bind_oracle`, `abort_oracle`, `list_oracles`) with fail-closed `@@LS_ORACLE:<name>@@` resolution before HEAD promotion. |
| | `code_mode` | Gas-bounded in-process JS-subset VM (`code` calling `await tools.<name>(args)`) or declarative `${step_id.field}` pipeline (`steps`) compressing multi-step workflows into 1 RTT while enforcing every mount, `--no-exec`, and lease guard. |
| **Workspace I/O & Search** | `read_file` | UTF-8 text streaming reader (`offset_line`, `limit_lines`, `with_line_numbers`), native multimodal `ImageContent` (PNG/JPEG/GIF/WebP), and up to 16-path batch reads. |
| | `write_file` / `edit_file` | Atomic file creation and single/multi-hunk/line-range edits with `expected_sha256` CAS, `lease_token` fencing, and `dry_run` unified diffs. |
| | `list_dir` / `find_files` / `search_text` / `move_path` / `delete_path` | Fast `ripgrep`-accelerated (with built-in pure-Rust fallback) search and symlink-safe path operations across multi-root read-write (`--root`) and read-only (`--ro-root`) overlays. |
| **Async Tasks & Single-GPU Queue** | `run_command` | Synchronous timeout-bounded or detached disk-persisted (`background: true`) execution with process-group cleanup and deterministic single-GPU FIFO serialization (`gpu_budget_secs`). |
| | `collect_task` / `stop_task` | Incremental/tail output collection (`tail_lines`, `wait_secs`), 1-shot workspace + live GPU telemetry + queue briefing, and process-group termination with recorded `stop_reason` (plus `GET /gpu` dashboard). |

## CLI Options & Environment Variables

| Option | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--stdio` | - | `false` | Run MCP server over `stdin`/`stdout` (no TCP or Tailscale listener) |
| `--require-lease` | `LOCALSCALE_REQUIRE_LEASE` | `false` | Require an active `claim_scope` `lease_token` for all mutating file/transaction calls |
| `--bind <ADDR>` | - | `127.0.0.1:8787` | Local HTTP bind address |
| `--root <[NAME=]DIR>` | - | `.` | Writable workspace mount (repeatable for virtual multi-root) |
| `--ro-root <[NAME=]DIR>` | - | none | Read-only workspace or subdirectory overlay mount (repeatable) |
| `--read-only` | - | `false` | Force all mounts read-only |
| `--no-exec` | - | `false` | Disable `run_command` completely |
| `--tailscale <MODE>` | `LOCALSCALE_TAILSCALE` | `funnel` | Managed Tailscale mode (`funnel` / `serve` / `off`) |
| `--tailscale-https-port <N>` | - | `443` | External Tailscale HTTPS port |
| `--tailscale-bg` | - | `false` | Pass `--bg` to Tailscale so routes persist after exit |
| `--public-url <URL>` | `LOCALSCALE_PUBLIC_URL` | auto-detected | Explicit public base URL for OAuth 2.1 metadata |
| `--secret <PASS>` | `LOCALSCALE_SECRET` | auto-generated | Passphrase for the OAuth 2.1 approval screen (`0600` persisted) |
| `--state-dir <DIR>` | `LOCALSCALE_STATE_DIR` | `~/.local/state/localscale` | Persistence directory for `secret`, `oauth_state.json`, `ownership.json`, and `tasks/` |
| `--ephemeral` | - | `false` | In-memory state only; terminates background tasks on exit |
| `--kill-tasks-on-exit` | - | `false` | Stop background tasks on server exit even in persistent mode |
| `--allow-static-bearer` | - | `false` | Allow `--secret` directly as a static Bearer token |
| `--allow-ts-user <LOGIN>` | - | none | Restrict access by `Tailscale-User-Login` header (repeatable) |
| `--instructions-file <PATH>` | `LOCALSCALE_INSTRUCTIONS_FILE` | `~/.config/localscale/AGENTS.md` | Explicit host-level instructions file |
| `--no-instructions-file` | - | `false` | Disable automatic loading of `~/.config/localscale/AGENTS.md` |
| `--timeout` / `--max-timeout` | - | `30` / `120` | Default and maximum synchronous command timeout (seconds) |

## Security & Engineering Guarantees

- **Zero Supply-Chain Surface & Memory Safety**: `cargo tree` outputs 1 line (`localscale` itself) and `#![forbid(unsafe_code)]` is enforced crate-wide. HTTP/1.1 Keep-Alive & chunked SSE, JSON (RFC 8259), SHA-256, CSPRNG, PKCE S256, OAuth 2.1, `LSI1`/`LSM1` binary indexes, and the `code_mode` VM are implemented entirely in safe Rust `std`.
- **Hardened Sandbox & OAuth 2.1**: Canonicalized symlink-escape protection, single-use CSRF tokens, per-client LRU exponential backoff lockout (`429 Too Many Requests` without locking out legitimate `Tailscale-User-Login` users), CGNAT/Host header validation, `0700`/`0600` atomic file persistence, and structured `[audit]` / `[security]` logs with zero secret leakage.

## Verification

```bash
# Confirm zero external dependencies and run full lint, rustdoc, and 134-test suite
test "$(cargo tree --prefix none | wc -l | tr -d ' ')" = "1"
cargo fmt --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test --locked
```

## Acknowledgments

Certain architectural concepts in `localscale` were inspired by the following public projects and writings. All functionality in `localscale` is an independent, clean-room zero-dependency implementation written from scratch under `MIT OR Apache-2.0`, containing zero third-party source code:

- [deshihito/Lunasense](https://github.com/deshihito/Lunasense) / [Babelea](https://github.com/Babelea/Babelea): Conceptual inspiration for same-file parallel symbol composition, warm cleanroom verification, Epistemic Push-MTP, and healed lookahead tree grafting.
- Cloudflare "Code Mode": Inspiration for the 1-RTT sandboxed multi-tool composition pattern.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
