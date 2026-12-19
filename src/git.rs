#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, MAX_CMD_OUTPUT_BYTES};
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError};
use crate::symbols::{SourceLang, detect_source_lang, extract_symbols, find_matching_symbol};
#[cfg(unix)]
use crate::tailscale::kill_process_group;
use crate::tools::{ResolvedTarget, read_capped, resolve_config_real_path, resolve_config_target};

const DEFAULT_BRIEF_LIMIT: usize = 10;
const MAX_COMMIT_LIMIT: usize = 50;
const DEFAULT_MAX_LINES: usize = 300;
const HARD_MAX_LINES: usize = 2_000;
const MAX_STATUS_PATHS: usize = 100;
const MAX_SYMBOL_FILE_BYTES: u64 = 2 * 1024 * 1024;
const GIT_TIMEOUT_SECS: u64 = 15;

/// Returns the MCP JSON Schema definition for `git_inspect`.
pub(crate) fn git_inspect_tool_def() -> JsonValue {
    let props = JsonValue::object(vec![
        (
            "mode",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "enum",
                    JsonValue::Array(vec![
                        JsonValue::str("brief"),
                        JsonValue::str("diff"),
                        JsonValue::str("log"),
                        JsonValue::str("symbol_history"),
                        JsonValue::str("blame"),
                    ]),
                ),
                ("default", JsonValue::str("brief")),
                (
                    "description",
                    JsonValue::str(
                        "Inspection mode: 'brief' (branch + staged/unstaged/untracked + recent commits), 'diff', 'log', 'symbol_history' (git log -L resolved by symbol name), or 'blame'.",
                    ),
                ),
            ]),
        ),
        (
            "cwd",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                ("default", JsonValue::str(".")),
                (
                    "description",
                    JsonValue::str(
                        "Directory inside the target Git repository (read-only mounts allowed; default: '.').",
                    ),
                ),
            ]),
        ),
        (
            "path",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "description",
                    JsonValue::str(
                        "Workspace-relative file or directory path (required for 'symbol_history' and 'blame'; optional scope for 'diff' and 'log').",
                    ),
                ),
            ]),
        ),
        (
            "symbol",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "description",
                    JsonValue::str(
                        "Symbol name for 'symbol_history' or 'blame' (e.g. 'resolve_gpu_job_plan' or 'TaskManager::new'); resolves start_line..=end_line automatically.",
                    ),
                ),
            ]),
        ),
        (
            "start_line",
            JsonValue::object(vec![
                ("type", JsonValue::str("integer")),
                ("minimum", JsonValue::int(1)),
                (
                    "description",
                    JsonValue::str(
                        "1-based start line for 'symbol_history' or 'blame' when 'symbol' is omitted.",
                    ),
                ),
            ]),
        ),
        (
            "end_line",
            JsonValue::object(vec![
                ("type", JsonValue::str("integer")),
                ("minimum", JsonValue::int(1)),
                (
                    "description",
                    JsonValue::str(
                        "1-based inclusive end line for 'symbol_history' or 'blame' (defaults to start_line).",
                    ),
                ),
            ]),
        ),
        (
            "base_ref",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "description",
                    JsonValue::str(
                        "Optional comparison revision for 'diff' or 'log' (e.g. 'HEAD~3' or 'origin/main'; leading '-' is rejected).",
                    ),
                ),
            ]),
        ),
        (
            "staged",
            JsonValue::object(vec![
                ("type", JsonValue::str("boolean")),
                ("default", JsonValue::Bool(false)),
                (
                    "description",
                    JsonValue::str(
                        "Inspect staged (--cached) changes in 'diff' mode (default: false).",
                    ),
                ),
            ]),
        ),
        (
            "limit",
            JsonValue::object(vec![
                ("type", JsonValue::str("integer")),
                ("default", JsonValue::int(DEFAULT_BRIEF_LIMIT as i64)),
                ("minimum", JsonValue::int(1)),
                ("maximum", JsonValue::int(MAX_COMMIT_LIMIT as i64)),
                (
                    "description",
                    JsonValue::str(
                        "Maximum commits to show in 'brief', 'log', or 'symbol_history' (1..=50, default: 10).",
                    ),
                ),
            ]),
        ),
        (
            "max_lines",
            JsonValue::object(vec![
                ("type", JsonValue::str("integer")),
                ("default", JsonValue::int(DEFAULT_MAX_LINES as i64)),
                ("minimum", JsonValue::int(1)),
                ("maximum", JsonValue::int(HARD_MAX_LINES as i64)),
                (
                    "description",
                    JsonValue::str(
                        "Maximum output lines for 'diff', 'log', 'symbol_history', or 'blame' (1..=2000, default: 300).",
                    ),
                ),
            ]),
        ),
    ]);

    JsonValue::object(vec![
        ("name", JsonValue::str("git_inspect")),
        (
            "description",
            JsonValue::str(
                "Read-only shell-free Git inspector (works even under --no-exec and read-only mounts). Inspect repository status/recent commits ('brief'), bounded diffs ('diff'), commit logs ('log'), symbol evolution via git log -L ('symbol_history'), or line/symbol 'blame' in 1 RTT.",
            ),
        ),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                ("additionalProperties", JsonValue::Bool(false)),
                ("required", JsonValue::Array(vec![])),
                ("properties", props),
            ]),
        ),
    ])
}

struct GitOutput {
    status_code: Option<i32>,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
}

/// Executes the `git_inspect` MCP tool without invoking a shell.
pub(crate) fn tool_git_inspect_ctx(
    args: &JsonValue,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    check_cancelled(ctx)?;

    let mode = args
        .get("mode")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("brief");
    if !matches!(mode, "brief" | "diff" | "log" | "symbol_history" | "blame") {
        return Err(ToolError::Message(format!(
            "unsupported git_inspect mode '{mode}' (expected brief|diff|log|symbol_history|blame)"
        )));
    }

    let cwd_raw = args
        .get("cwd")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".");

    let path_opt = args
        .get("path")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let symbol_opt = args
        .get("symbol")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let start_line = parse_optional_positive_usize(args, "start_line")?;
    let end_line = parse_optional_positive_usize(args, "end_line")?;

    let base_ref = match args.get("base_ref") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let raw = v
                .as_str()
                .ok_or_else(|| ToolError::Message("'base_ref' must be a string".to_string()))?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(validate_git_ref(trimmed)?)
            }
        }
    };

    let staged = args
        .get("staged")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    let limit = match parse_optional_positive_usize(args, "limit")? {
        Some(n) => n.min(MAX_COMMIT_LIMIT),
        None => DEFAULT_BRIEF_LIMIT,
    };

    let max_lines = match parse_optional_positive_usize(args, "max_lines")? {
        Some(n) => n.min(HARD_MAX_LINES),
        None => DEFAULT_MAX_LINES,
    };

    let repo_root = match resolve_config_target(config, cwd_raw, true)
        .map_err(|e| ToolError::Message(format!("invalid cwd '{cwd_raw}': {e}")))?
    {
        ResolvedTarget::VirtualRoot => {
            if let Some(raw_p) = path_opt {
                let probe = resolve_config_real_path(config, raw_p, false)
                    .map_err(|e| ToolError::Message(format!("invalid path '{raw_p}': {e}")))?;
                let dir = if probe.is_dir() {
                    probe.as_path()
                } else {
                    probe.parent().unwrap_or(probe.as_path())
                };
                resolve_repo_root(dir, ctx)?
            } else {
                let mut mounts = config.effective_mounts();
                mounts.sort_by(|a, b| a.name.cmp(&b.name));
                if mounts.len() == 1 {
                    resolve_repo_root(&mounts[0].path, ctx)?
                } else if mode == "brief" {
                    let mount_paths: Vec<PathBuf> = mounts.into_iter().map(|m| m.path).collect();
                    return run_multi_root_brief(
                        mount_paths.iter().map(PathBuf::as_path),
                        limit,
                        ctx,
                    );
                } else {
                    let names: Vec<String> = mounts.into_iter().map(|m| m.name).collect();
                    return Err(ToolError::Message(format!(
                        "virtual multi-root workspace requires 'cwd' or 'path' for mode '{mode}' (mounts: {})",
                        names.join(", ")
                    )));
                }
            }
        }
        ResolvedTarget::Real { path, .. } => {
            let dir = if path.is_file() {
                path.parent().unwrap_or(path.as_path())
            } else {
                path.as_path()
            };
            resolve_repo_root(dir, ctx)?
        }
    };

    match mode {
        "brief" => run_brief(&repo_root, limit, ctx),
        "diff" => {
            let rel_path = match path_opt {
                Some(raw_p) => Some(resolve_repo_relative_path(
                    config, raw_p, &repo_root, false,
                )?),
                None => None,
            };
            run_diff(
                &repo_root,
                staged,
                base_ref.as_deref(),
                rel_path.as_deref(),
                max_lines,
                ctx,
            )
        }
        "log" => {
            let rel_path = match path_opt {
                Some(raw_p) => Some(resolve_repo_relative_path(
                    config, raw_p, &repo_root, false,
                )?),
                None => None,
            };
            run_log(
                &repo_root,
                base_ref.as_deref(),
                rel_path.as_deref(),
                limit,
                max_lines,
                ctx,
            )
        }
        "symbol_history" => {
            let raw_p = path_opt.ok_or_else(|| {
                ToolError::Message("mode 'symbol_history' requires 'path'".to_string())
            })?;
            let (abs_path, rel_path) = resolve_existing_repo_file(config, raw_p, &repo_root)?;
            run_symbol_history(
                &repo_root, &abs_path, &rel_path, symbol_opt, start_line, end_line, limit,
                max_lines, ctx,
            )
        }
        "blame" => {
            let raw_p = path_opt
                .ok_or_else(|| ToolError::Message("mode 'blame' requires 'path'".to_string()))?;
            let (abs_path, rel_path) = resolve_existing_repo_file(config, raw_p, &repo_root)?;
            run_blame(
                &repo_root, &abs_path, &rel_path, symbol_opt, start_line, end_line, max_lines, ctx,
            )
        }
        _ => unreachable!(),
    }
}

fn check_cancelled(ctx: &ExecContext<'_>) -> Result<(), ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    Ok(())
}

fn parse_optional_positive_usize(args: &JsonValue, key: &str) -> Result<Option<usize>, ToolError> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| ToolError::Message(format!("'{key}' must be a positive integer")))?;
            if n == 0 {
                return Err(ToolError::Message(format!("'{key}' must be >= 1")));
            }
            Ok(Some(n as usize))
        }
    }
}

fn validate_git_ref(raw: &str) -> Result<String, ToolError> {
    if raw.starts_with('-') {
        return Err(ToolError::Message(format!(
            "invalid base_ref '{raw}': leading '-' is forbidden"
        )));
    }
    if raw.len() > 256 {
        return Err(ToolError::Message(
            "invalid base_ref: exceeds 256 bytes".to_string(),
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\0')
    {
        return Err(ToolError::Message(format!(
            "invalid base_ref '{raw}': whitespace and control characters are forbidden"
        )));
    }
    Ok(raw.to_string())
}

fn resolve_repo_root(dir: &Path, ctx: &mut ExecContext<'_>) -> Result<PathBuf, ToolError> {
    let out = run_git(dir, &["rev-parse", "--show-toplevel"], ctx)?;
    let (stdout, _) = ensure_git_ok(out, "rev-parse --show-toplevel")?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(ToolError::Message(format!(
            "'{}' is not inside a git work tree",
            dir.display()
        )));
    }
    let root = PathBuf::from(trimmed);
    Ok(std::fs::canonicalize(&root).unwrap_or(root))
}

fn run_git(cwd: &Path, args: &[&str], ctx: &mut ExecContext<'_>) -> Result<GitOutput, ToolError> {
    check_cancelled(ctx)?;

    let mut cmd = Command::new("git");
    cmd.arg("--no-pager")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| ToolError::Message(format!("failed to spawn git: {e}")))?;

    let pid = child.id();
    ctx.set_pgid(pid as i32);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = thread::spawn(move || read_capped(stdout_pipe, MAX_CMD_OUTPUT_BYTES));
    let stderr_thread = thread::spawn(move || read_capped(stderr_pipe, MAX_CMD_OUTPUT_BYTES));

    let start = Instant::now();
    let timeout = Duration::from_secs(GIT_TIMEOUT_SECS);
    let mut timed_out = false;

    let status_code = loop {
        if ctx.is_cancelled() {
            #[cfg(unix)]
            {
                kill_process_group(pid as i32);
            }
            let _ = child.kill();
            let _ = child.wait();
            ctx.clear_pgid();
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    #[cfg(unix)]
                    {
                        kill_process_group(pid as i32);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                ctx.clear_pgid();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(ToolError::Message(format!("git wait failed: {e}")));
            }
        }
    };

    ctx.clear_pgid();
    let (stdout, stdout_truncated) = stdout_thread.join().unwrap_or_default();
    let (stderr, _) = stderr_thread.join().unwrap_or_default();

    if timed_out {
        return Err(ToolError::Message(format!(
            "git command timed out after {GIT_TIMEOUT_SECS}s"
        )));
    }

    Ok(GitOutput {
        status_code,
        stdout,
        stderr,
        stdout_truncated,
    })
}

fn ensure_git_ok(out: GitOutput, label: &str) -> Result<(String, bool), ToolError> {
    if out.status_code == Some(0) {
        Ok((out.stdout, out.stdout_truncated))
    } else {
        let detail = out.stderr.trim();
        let msg = if detail.is_empty() {
            out.stdout.trim()
        } else {
            detail
        };
        Err(ToolError::Message(format!(
            "git {label} failed (exit={:?}): {msg}",
            out.status_code
        )))
    }
}

fn resolve_repo_relative_path(
    config: &Config,
    raw_path: &str,
    repo_root: &Path,
    must_exist: bool,
) -> Result<String, ToolError> {
    let resolved = resolve_config_real_path(config, raw_path, must_exist)
        .map_err(|e| ToolError::Message(format!("invalid path '{raw_path}': {e}")))?;
    let canonical_repo =
        std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let canonical_target = match std::fs::canonicalize(&resolved) {
        Ok(p) => p,
        Err(_) if !must_exist => normalize_lexical_path(&resolved),
        Err(e) => {
            return Err(ToolError::Message(format!(
                "cannot resolve path '{raw_path}': {e}"
            )));
        }
    };
    let rel = canonical_target
        .strip_prefix(&canonical_repo)
        .map_err(|_| {
            ToolError::Message(format!(
                "path '{raw_path}' is outside git repository '{}'",
                canonical_repo.display()
            ))
        })?;
    let rel_str = path_to_git_slash(rel);
    if rel_str.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(rel_str)
    }
}

fn resolve_existing_repo_file(
    config: &Config,
    raw_path: &str,
    repo_root: &Path,
) -> Result<(PathBuf, String), ToolError> {
    let abs = resolve_config_real_path(config, raw_path, true)
        .map_err(|e| ToolError::Message(format!("invalid path '{raw_path}': {e}")))?;
    if !abs.is_file() {
        return Err(ToolError::Message(format!(
            "path '{raw_path}' is not a regular file"
        )));
    }
    let rel = resolve_repo_relative_path(config, raw_path, repo_root, true)?;
    Ok((abs, rel))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_to_git_slash(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn run_multi_root_brief<'a>(
    roots: impl Iterator<Item = &'a Path>,
    limit: usize,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let mut sections = Vec::new();
    for root in roots {
        check_cancelled(ctx)?;
        match resolve_repo_root(root, ctx) {
            Ok(repo_root) => {
                let brief = run_brief(&repo_root, limit.min(DEFAULT_BRIEF_LIMIT), ctx)?;
                sections.push(brief);
            }
            Err(_) => {
                sections.push(format!("repo: {} (not a git repository)", root.display()));
            }
        }
    }
    Ok(sections.join("\n\n---\n\n"))
}

fn run_brief(
    repo_root: &Path,
    limit: usize,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let status_out = run_git(repo_root, &["status", "--porcelain=v1", "-b"], ctx)?;
    let (status_stdout, _) = ensure_git_ok(status_out, "status")?;
    let parsed_status = parse_porcelain_status(&status_stdout);

    let head_out = run_git(
        repo_root,
        &[
            "log",
            "-n",
            "1",
            "--date=iso-strict",
            "--format=%H%x1f%h%x1f%ad%x1f%s",
        ],
        ctx,
    )?;
    let head_line = if head_out.status_code == Some(0) {
        let trimmed = head_out.stdout.trim();
        if trimmed.is_empty() {
            "(no commits yet)".to_string()
        } else {
            let mut parts = trimmed.split('\x1f');
            let _full = parts.next().unwrap_or("");
            let short = parts.next().unwrap_or("");
            let date = parts.next().unwrap_or("");
            let subj = parts.next().unwrap_or("");
            format!("{short} {date} {subj}")
        }
    } else {
        "(no commits yet)".to_string()
    };

    let limit_str = limit.to_string();
    let log_out = run_git(
        repo_root,
        &[
            "log",
            "-n",
            &limit_str,
            "--date=short",
            "--format=%h %ad %s",
            "--shortstat",
        ],
        ctx,
    )?;

    let mut out = String::new();
    out.push_str(&format!("repo: {}\n", repo_root.display()));
    out.push_str(&format!("branch: {}\n", parsed_status.branch_header));
    out.push_str(&format!("head: {head_line}\n"));
    out.push_str(&format!(
        "status: staged={}, unstaged={}, untracked={}\n",
        parsed_status.staged.len(),
        parsed_status.unstaged.len(),
        parsed_status.untracked.len()
    ));

    append_status_group(&mut out, "staged", &parsed_status.staged);
    append_status_group(&mut out, "unstaged", &parsed_status.unstaged);
    append_status_group(&mut out, "untracked", &parsed_status.untracked);

    out.push_str(&format!("\nrecent commits (up to {limit}):\n"));
    if log_out.status_code == Some(0) && !log_out.stdout.trim().is_empty() {
        out.push_str(&format_brief_log(&log_out.stdout));
    } else {
        out.push_str("  (none)\n");
    }

    Ok(out.trim_end().to_string())
}

struct ParsedStatus {
    branch_header: String,
    staged: Vec<String>,
    unstaged: Vec<String>,
    untracked: Vec<String>,
}

fn parse_porcelain_status(stdout: &str) -> ParsedStatus {
    let mut branch_header = "(unknown)".to_string();
    let mut staged = Vec::new();
    let mut unstaged = Vec::new();
    let mut untracked = Vec::new();

    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            branch_header = rest.to_string();
            continue;
        }
        if line.len() < 3 {
            continue;
        }
        let bytes = line.as_bytes();
        let x = bytes[0] as char;
        let y = bytes[1] as char;
        let path = line[3..].to_string();

        if x == '?' && y == '?' {
            untracked.push(path);
            continue;
        }
        if x != ' ' && x != '!' {
            staged.push(format!("{x} {path}"));
        }
        if y != ' ' && y != '!' {
            unstaged.push(format!("{y} {path}"));
        }
    }

    ParsedStatus {
        branch_header,
        staged,
        unstaged,
        untracked,
    }
}

fn append_status_group(out: &mut String, label: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    out.push_str(&format!("  {label} ({}):\n", items.len()));
    let shown = items.len().min(MAX_STATUS_PATHS);
    for item in &items[..shown] {
        out.push_str(&format!("    {item}\n"));
    }
    if items.len() > MAX_STATUS_PATHS {
        out.push_str(&format!(
            "    ... (truncated, {} more)\n",
            items.len() - MAX_STATUS_PATHS
        ));
    }
}

fn format_brief_log(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_commit: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if line.starts_with(' ') {
            if let Some(commit) = pending_commit.take() {
                out.push_str(&format!("  {commit}  [{trimmed}]\n"));
            }
        } else {
            if let Some(commit) = pending_commit.take() {
                out.push_str(&format!("  {commit}\n"));
            }
            pending_commit = Some(trimmed.to_string());
        }
    }
    if let Some(commit) = pending_commit.take() {
        out.push_str(&format!("  {commit}\n"));
    }
    out
}

fn run_diff(
    repo_root: &Path,
    staged: bool,
    base_ref: Option<&str>,
    rel_path: Option<&str>,
    max_lines: usize,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let mut stat_args = vec![
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--stat",
    ];
    let mut diff_args = vec![
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "-U3",
    ];

    if staged {
        stat_args.push("--cached");
        diff_args.push("--cached");
    }
    if let Some(r) = base_ref {
        stat_args.push(r);
        diff_args.push(r);
    }
    if let Some(p) = rel_path {
        stat_args.push("--");
        stat_args.push(p);
        diff_args.push("--");
        diff_args.push(p);
    }

    let stat_out = run_git(repo_root, &stat_args, ctx)?;
    let (stat_stdout, _) = ensure_git_ok(stat_out, "diff --stat")?;

    let diff_out = run_git(repo_root, &diff_args, ctx)?;
    let (diff_stdout, byte_truncated) = ensure_git_ok(diff_out, "diff")?;

    if stat_stdout.trim().is_empty() && diff_stdout.trim().is_empty() {
        return Ok(format!(
            "diff ({}): no changes",
            describe_diff_scope(staged, base_ref, rel_path)
        ));
    }

    let mut combined = String::new();
    combined.push_str(&format!(
        "diff ({})\n",
        describe_diff_scope(staged, base_ref, rel_path)
    ));
    if !stat_stdout.trim().is_empty() {
        combined.push_str(stat_stdout.trim_end());
        combined.push_str("\n\n");
    }
    combined.push_str(diff_stdout.trim_end());

    Ok(cap_lines(&combined, max_lines, byte_truncated))
}

fn describe_diff_scope(staged: bool, base_ref: Option<&str>, rel_path: Option<&str>) -> String {
    let mut parts = Vec::new();
    if staged {
        parts.push("staged".to_string());
    }
    if let Some(r) = base_ref {
        parts.push(format!("base={r}"));
    }
    if let Some(p) = rel_path {
        parts.push(format!("path={p}"));
    }
    if parts.is_empty() {
        "working tree".to_string()
    } else {
        parts.join(", ")
    }
}

fn run_log(
    repo_root: &Path,
    base_ref: Option<&str>,
    rel_path: Option<&str>,
    limit: usize,
    max_lines: usize,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let limit_str = limit.to_string();
    let range = base_ref.map(|r| {
        if r.contains("..") {
            r.to_string()
        } else {
            format!("{r}..HEAD")
        }
    });

    let mut args = vec![
        "log",
        "--no-color",
        "-n",
        &limit_str,
        "--date=iso-strict",
        "--stat",
    ];
    if let Some(ref rng) = range {
        args.push(rng.as_str());
    }
    if let Some(p) = rel_path {
        args.push("--");
        args.push(p);
    }

    let out = run_git(repo_root, &args, ctx)?;
    let (stdout, byte_truncated) = ensure_git_ok(out, "log")?;
    if stdout.trim().is_empty() {
        return Ok("log: no matching commits".to_string());
    }
    Ok(cap_lines(stdout.trim_end(), max_lines, byte_truncated))
}

#[allow(clippy::too_many_arguments)]
fn run_symbol_history(
    repo_root: &Path,
    abs_path: &Path,
    rel_path: &str,
    symbol: Option<&str>,
    start_line: Option<usize>,
    end_line: Option<usize>,
    limit: usize,
    max_lines: usize,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let (l1, l2, resolved_label) = resolve_line_range(
        abs_path, rel_path, symbol, start_line, end_line, false, max_lines,
    )?;
    let limit_str = limit.to_string();
    let line_spec = format!("{l1},{l2}:{rel_path}");

    let out = run_git(
        repo_root,
        &["log", "--no-color", "-n", &limit_str, "-L", &line_spec],
        ctx,
    )?;
    let (stdout, byte_truncated) = ensure_git_ok(out, "log -L")?;
    if stdout.trim().is_empty() {
        return Ok(format!(
            "symbol_history {rel_path} ({resolved_label}, L{l1}-L{l2}): no commits found"
        ));
    }
    let combined = format!(
        "symbol_history {rel_path} ({resolved_label}, L{l1}-L{l2}):\n{}",
        stdout.trim_end()
    );
    Ok(cap_lines(&combined, max_lines, byte_truncated))
}

#[allow(clippy::too_many_arguments)]
fn run_blame(
    repo_root: &Path,
    abs_path: &Path,
    rel_path: &str,
    symbol: Option<&str>,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_lines: usize,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let (l1, l2, resolved_label) = resolve_line_range(
        abs_path, rel_path, symbol, start_line, end_line, true, max_lines,
    )?;
    let line_spec = format!("{l1},{l2}");

    let out = run_git(
        repo_root,
        &["blame", "--date=short", "-L", &line_spec, "--", rel_path],
        ctx,
    )?;
    let (stdout, byte_truncated) = ensure_git_ok(out, "blame")?;
    let combined = format!(
        "blame {rel_path} ({resolved_label}, L{l1}-L{l2}):\n{}",
        stdout.trim_end()
    );
    Ok(cap_lines(&combined, max_lines, byte_truncated))
}

fn resolve_line_range(
    abs_path: &Path,
    rel_path: &str,
    symbol: Option<&str>,
    start_line: Option<usize>,
    end_line: Option<usize>,
    allow_default_full: bool,
    max_lines: usize,
) -> Result<(usize, usize, String), ToolError> {
    if let Some(sym) = symbol {
        let content = read_text_file_capped(abs_path, MAX_SYMBOL_FILE_BYTES)?;
        let lang: SourceLang = detect_source_lang(abs_path);
        let spans = extract_symbols(&content, lang);
        let matched = find_matching_symbol(&spans, sym)
            .map_err(|e| ToolError::Message(format!("symbol '{sym}' in '{rel_path}': {e}")))?;
        return Ok((
            matched.start_line.max(1),
            matched.end_line.max(matched.start_line.max(1)),
            format!("{} {}", matched.kind, matched.qualified_name),
        ));
    }

    if let Some(l1) = start_line {
        let l2 = end_line.unwrap_or(l1);
        if l2 < l1 {
            return Err(ToolError::Message(format!(
                "end_line ({l2}) must be >= start_line ({l1})"
            )));
        }
        return Ok((l1, l2, "lines".to_string()));
    }

    if allow_default_full {
        let content = read_text_file_capped(abs_path, MAX_SYMBOL_FILE_BYTES)?;
        let total = content.lines().count().max(1);
        let l2 = total.min(max_lines.max(1));
        return Ok((1, l2, format!("lines 1..={l2} of {total}")));
    }

    Err(ToolError::Message(
        "specify either 'symbol' or 'start_line' (with optional 'end_line')".to_string(),
    ))
}

fn read_text_file_capped(path: &Path, max_bytes: u64) -> Result<String, ToolError> {
    let meta = std::fs::metadata(path)
        .map_err(|e| ToolError::Message(format!("cannot stat '{}': {e}", path.display())))?;
    if meta.len() > max_bytes {
        return Err(ToolError::Message(format!(
            "file '{}' exceeds max readable size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }
    std::fs::read_to_string(path)
        .map_err(|e| ToolError::Message(format!("cannot read '{}': {e}", path.display())))
}

fn cap_lines(text: &str, max_lines: usize, byte_truncated: bool) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= max_lines {
        if byte_truncated {
            return format!(
                "{text}\n... (truncated at {MAX_CMD_OUTPUT_BYTES} bytes, showing {} lines)",
                lines.len()
            );
        }
        return text.to_string();
    }
    let mut out = lines[..max_lines].join("\n");
    out.push_str(&format!(
        "\n... (truncated, total {} lines{})",
        lines.len(),
        if byte_truncated {
            ", byte limit reached"
        } else {
            ""
        }
    ));
    out
}
