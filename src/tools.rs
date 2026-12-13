use std::fs;
use std::io::{self, BufRead, BufReader, Read};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, MAX_CMD_OUTPUT_BYTES, MAX_READ_BYTES};
use crate::json::JsonValue;
#[cfg(unix)]
use crate::tailscale::kill_process_group;

const MAX_SYMLINK_HOPS: usize = 32;

pub(crate) fn resolve_workspace_path(
    root: &Path,
    raw_path: &str,
    must_exist: bool,
) -> Result<PathBuf, String> {
    resolve_workspace_path_depth(root, Path::new(raw_path), must_exist, 0)
}

fn resolve_workspace_path_depth(
    root: &Path,
    input: &Path,
    must_exist: bool,
    depth: usize,
) -> Result<PathBuf, String> {
    if depth > MAX_SYMLINK_HOPS {
        return Err("access denied: too many levels of symbolic links".to_string());
    }
    let joined = if input.is_absolute() {
        input.to_path_buf()
    } else {
        root.join(input)
    };

    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err("path escapes workspace root".to_string());
                }
            }
            Component::Normal(c) => normalized.push(c),
        }
    }

    if must_exist {
        let canon = fs::canonicalize(&normalized)
            .map_err(|e| format!("path error ('{}'): {e}", input.display()))?;
        if !canon.starts_with(root) {
            return Err("access denied: path resolves outside workspace root".to_string());
        }
        return Ok(canon);
    }

    let mut ancestor = normalized.as_path();
    let mut tail = Vec::new();
    while fs::symlink_metadata(ancestor).is_err() {
        let file_name = ancestor
            .file_name()
            .ok_or_else(|| "invalid path".to_string())?;
        tail.push(file_name.to_os_string());
        ancestor = ancestor
            .parent()
            .ok_or_else(|| "path has no existing ancestor".to_string())?;
    }

    let meta =
        fs::symlink_metadata(ancestor).map_err(|e| format!("ancestor metadata error: {e}"))?;
    let mut resolved = if meta.file_type().is_symlink() && !ancestor.exists() {
        let link_target =
            fs::read_link(ancestor).map_err(|e| format!("symlink read_link error: {e}"))?;
        let rebased = if link_target.is_absolute() {
            link_target
        } else {
            ancestor.parent().unwrap_or(root).join(link_target)
        };
        resolve_workspace_path_depth(root, &rebased, false, depth + 1)?
    } else {
        fs::canonicalize(ancestor).map_err(|e| format!("ancestor canonicalize error: {e}"))?
    };

    if !resolved.starts_with(root) {
        return Err("access denied: path escapes workspace root".to_string());
    }
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    if !resolved.starts_with(root) {
        return Err("access denied: path escapes workspace root".to_string());
    }
    Ok(resolved)
}

pub(crate) fn tool_list_dir(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let dir = resolve_workspace_path(&config.root, raw, true)?;
    if !dir.is_dir() {
        return Err(format!("not a directory: {raw}"));
    }

    let mut entries = Vec::new();
    for item in fs::read_dir(&dir).map_err(|e| format!("read_dir failed: {e}"))? {
        let entry = item.map_err(|e| format!("dir entry error: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta =
            fs::symlink_metadata(entry.path()).map_err(|e| format!("metadata error: {e}"))?;
        let kind = if meta.is_dir() {
            "dir"
        } else if meta.is_symlink() {
            "symlink"
        } else {
            "file"
        };
        entries.push((name, kind, meta.len()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::new();
    for (name, kind, size) in entries {
        out.push_str(&format!("{kind:7} {size:>10}  {name}\n"));
    }
    if out.is_empty() {
        out.push_str("(empty directory)\n");
    }
    Ok(out)
}

pub(crate) fn tool_read_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let path = resolve_workspace_path(&config.root, raw, true)?;
    let meta = fs::metadata(&path).map_err(|e| format!("metadata failed: {e}"))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {raw}"));
    }
    if meta.len() as usize > MAX_READ_BYTES {
        return Err(format!(
            "file too large ({} bytes > limit {} bytes)",
            meta.len(),
            MAX_READ_BYTES
        ));
    }

    let content = fs::read_to_string(&path).map_err(|e| format!("read_file failed: {e}"))?;
    let offset = args
        .get("offset_line")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(1) as usize;
    let limit = args
        .get("limit_lines")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);
    let with_line_numbers = args
        .get("with_line_numbers")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if offset == 1 && limit.is_none() && !with_line_numbers {
        return Ok(content);
    }

    let lines: Vec<&str> = content.lines().collect();
    let total = lines.len();
    let start_idx = offset.saturating_sub(1).min(total);
    let end_idx = match limit {
        Some(lim) => start_idx.saturating_add(lim).min(total),
        None => total,
    };

    if !with_line_numbers {
        return Ok(lines[start_idx..end_idx].join("\n"));
    }

    let mut out = String::new();
    if start_idx < end_idx {
        out.push_str(&format!(
            "# {raw} (lines {}-{} of {total})\n",
            start_idx + 1,
            end_idx
        ));
        let width = end_idx.to_string().len().max(4);
        for (i, line) in lines[start_idx..end_idx].iter().enumerate() {
            out.push_str(&format!("{:>width$} | {line}\n", start_idx + i + 1));
        }
    } else {
        out.push_str(&format!("# {raw} (empty range; total {total} lines)\n"));
    }
    Ok(out)
}

pub(crate) fn tool_write_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: content")?;
    let create_dirs = args
        .get("create_dirs")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let path = resolve_workspace_path(&config.root, raw, false)?;
    if create_dirs && let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }
    fs::write(&path, content.as_bytes()).map_err(|e| format!("write_file failed: {e}"))?;
    Ok(format!("wrote {} bytes to {}", content.len(), raw))
}

pub(crate) fn tool_edit_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let old_text = args
        .get("old_text")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: old_text")?;
    let new_text = args
        .get("new_text")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: new_text")?;
    let replace_all = args
        .get("replace_all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if old_text.is_empty() {
        return Err("old_text must not be empty".to_string());
    }

    let path = resolve_workspace_path(&config.root, raw, true)?;
    let original = fs::read_to_string(&path).map_err(|e| format!("read failed: {e}"))?;
    let count = original.matches(old_text).count();
    if count == 0 {
        return Err("old_text not found in file".to_string());
    }
    if count > 1 && !replace_all {
        return Err(format!(
            "old_text matched {count} times; provide more context or set replace_all=true"
        ));
    }

    let updated = if replace_all {
        original.replace(old_text, new_text)
    } else {
        original.replacen(old_text, new_text, 1)
    };
    fs::write(&path, updated.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    Ok(format!(
        "replaced {} occurrence(s) in {}",
        if replace_all { count } else { 1 },
        raw
    ))
}

pub(crate) fn resolve_workspace_path_no_follow(
    root: &Path,
    raw_path: &str,
) -> Result<PathBuf, String> {
    let input = Path::new(raw_path);
    let joined = if input.is_absolute() {
        input.to_path_buf()
    } else {
        root.join(input)
    };

    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err("path escapes workspace root".to_string());
                }
            }
            Component::Normal(c) => normalized.push(c),
        }
    }

    if normalized == root {
        return Ok(root.to_path_buf());
    }
    let file_name = normalized
        .file_name()
        .ok_or_else(|| "invalid path".to_string())?;
    let parent = normalized
        .parent()
        .ok_or_else(|| "path escapes workspace root".to_string())?;
    let canon_parent =
        fs::canonicalize(parent).map_err(|e| format!("path error ('{raw_path}'): {e}"))?;
    if !canon_parent.starts_with(root) {
        return Err("access denied: path resolves outside workspace root".to_string());
    }
    let resolved = canon_parent.join(file_name);
    if !resolved.starts_with(root) {
        return Err("access denied: path escapes workspace root".to_string());
    }
    // Ensure target itself exists (including dangling symlinks)
    fs::symlink_metadata(&resolved).map_err(|e| format!("path error ('{raw_path}'): {e}"))?;
    Ok(resolved)
}

pub(crate) fn tool_delete_path(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let recursive = args
        .get("recursive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let path = resolve_workspace_path_no_follow(&config.root, raw)?;
    if path == config.root {
        return Err("refusing to delete workspace root".to_string());
    }
    let meta = fs::symlink_metadata(&path).map_err(|e| format!("metadata failed: {e}"))?;
    if meta.is_symlink() {
        fs::remove_file(&path).map_err(|e| format!("remove_file failed: {e}"))?;
    } else if meta.is_dir() {
        if recursive {
            fs::remove_dir_all(&path).map_err(|e| format!("remove_dir_all failed: {e}"))?;
        } else {
            fs::remove_dir(&path).map_err(|e| format!("remove_dir failed: {e}"))?;
        }
    } else {
        fs::remove_file(&path).map_err(|e| format!("remove_file failed: {e}"))?;
    }
    Ok(format!("deleted {raw}"))
}

pub(crate) fn tool_run_command(args: &JsonValue, config: &Config) -> Result<String, String> {
    let cmd_str = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: command")?;
    let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
    let cwd = resolve_workspace_path(&config.root, cwd_raw, true)?;
    if !cwd.is_dir() {
        return Err(format!("cwd is not a directory: {cwd_raw}"));
    }

    let timeout_secs = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(config.default_timeout_secs)
        .clamp(1, config.max_timeout_secs);

    let mut command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        #[cfg(unix)]
        {
            // Place child in its own process group so timeout kills the entire subtree
            c.process_group(0);
        }
        c
    };

    let mut child = command
        .current_dir(&cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn command: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = thread::spawn(move || read_capped(stdout_pipe, MAX_CMD_OUTPUT_BYTES));
    let stderr_thread = thread::spawn(move || read_capped(stderr_pipe, MAX_CMD_OUTPUT_BYTES));

    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;

    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    #[cfg(unix)]
                    {
                        kill_process_group(child.id() as i32);
                    }
                    let _ = child.kill();
                    let status = child.wait().ok();
                    break status.and_then(|s| s.code());
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("try_wait failed: {e}")),
        }
    };

    let (stdout, stdout_trunc) = stdout_thread.join().unwrap_or_default();
    let (stderr, stderr_trunc) = stderr_thread.join().unwrap_or_default();

    let mut report = String::new();
    report.push_str(&format!(
        "exit_code: {}\ntimed_out: {}\nelapsed_ms: {}\n",
        exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string()),
        timed_out,
        start.elapsed().as_millis()
    ));
    report.push_str("--- stdout ---\n");
    report.push_str(&stdout);
    if stdout_trunc {
        report.push_str("\n[stdout truncated]");
    }
    report.push_str("\n--- stderr ---\n");
    report.push_str(&stderr);
    if stderr_trunc {
        report.push_str("\n[stderr truncated]");
    }
    Ok(report)
}

pub(crate) fn read_capped<R: Read>(pipe: Option<R>, max_bytes: usize) -> (String, bool) {
    let Some(reader) = pipe else {
        return (String::new(), false);
    };
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let _ = limited.read_to_end(&mut buf);
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    (String::from_utf8_lossy(&buf).into_owned(), truncated)
}

// ============================================================================
// Native Search Tools (find_files & search_text)
// ============================================================================

const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".direnv",
];

const MAX_FIND_RESULTS_CAP: usize = 1000;
const MAX_SEARCH_MATCHES_CAP: usize = 500;
const MAX_SEARCH_LINE_CHARS: usize = 300;

pub(crate) fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        // `**/` can match zero or more directories
        let rest = if p.len() >= 3 && p[2] == '/' {
            &p[3..]
        } else {
            &p[2..]
        };
        if glob_match_slice(rest, t) {
            return true;
        }
        if !t.is_empty() {
            return glob_match_slice(p, &t[1..]);
        }
        return false;
    }
    if p[0] == '*' {
        // Single `*` matches anything except `/`
        if glob_match_slice(&p[1..], t) {
            return true;
        }
        if !t.is_empty() && t[0] != '/' {
            return glob_match_slice(p, &t[1..]);
        }
        return false;
    }
    if p[0] == '?' {
        if !t.is_empty() && t[0] != '/' {
            return glob_match_slice(&p[1..], &t[1..]);
        }
        return false;
    }
    if !t.is_empty() && p[0] == t[0] {
        return glob_match_slice(&p[1..], &t[1..]);
    }
    false
}

fn matches_file_pattern(pattern: &str, rel_path: &str, file_name: &str) -> bool {
    if pattern.contains('/') {
        glob_matches(pattern, rel_path)
    } else {
        glob_matches(pattern, file_name)
    }
}

fn should_skip_dir(name: &str, include_hidden: bool) -> bool {
    if DEFAULT_IGNORED_DIRS.contains(&name) {
        return true;
    }
    !include_hidden && name.starts_with('.')
}

fn collect_workspace_files(
    base: &Path,
    dir: &Path,
    include_hidden: bool,
    out: &mut Vec<(String, PathBuf)>,
    limit: usize,
) {
    if out.len() >= limit {
        return;
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(String, PathBuf)> = read_dir
        .filter_map(|e| e.ok())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        if out.len() >= limit {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if should_skip_dir(&name, include_hidden) {
                continue;
            }
            collect_workspace_files(base, &path, include_hidden, out, limit);
        } else if meta.is_file() {
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

pub(crate) fn tool_find_files(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw_dir = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let pattern = args.get("pattern").and_then(|v| v.as_str());
    let include_hidden = args
        .get("include_hidden")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let max_results = args
        .get("max_results")
        .and_then(|v| v.as_u64())
        .unwrap_or(200)
        .clamp(1, MAX_FIND_RESULTS_CAP as u64) as usize;

    let start_dir = resolve_workspace_path(&config.root, raw_dir, true)?;
    if !start_dir.is_dir() {
        return Err(format!("not a directory: {raw_dir}"));
    }

    if let Some(res) = try_rg_find_files(&start_dir, pattern, include_hidden, max_results) {
        return res;
    }

    let mut all_files = Vec::new();
    // Collect up to a generous internal cap so pattern filtering still finds matches
    collect_workspace_files(
        &start_dir,
        &start_dir,
        include_hidden,
        &mut all_files,
        20_000,
    );

    let mut matched = Vec::new();
    let mut truncated = false;
    for (rel, path) in all_files {
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ok = match pattern {
            Some(pat) if !pat.is_empty() => matches_file_pattern(pat, &rel, &fname),
            _ => true,
        };
        if ok {
            if matched.len() >= max_results {
                truncated = true;
                break;
            }
            matched.push(rel);
        }
    }

    if matched.is_empty() {
        return Ok("(no matching files)\n".to_string());
    }

    let mut out = matched.join("\n");
    out.push('\n');
    if truncated {
        out.push_str(&format!("... (truncated at {max_results} results)\n"));
    }
    Ok(out)
}

fn try_rg_find_files(
    start_dir: &Path,
    pattern: Option<&str>,
    include_hidden: bool,
    max_results: usize,
) -> Option<Result<String, String>> {
    let mut cmd = Command::new("rg");
    cmd.current_dir(start_dir)
        .args(["--files", "--color=never", "--sort=path"]);
    if include_hidden {
        cmd.arg("--hidden");
    }
    for ignored in DEFAULT_IGNORED_DIRS {
        cmd.args(["-g", &format!("!{ignored}")]);
    }
    if let Some(pat) = pattern
        && !pat.is_empty()
    {
        cmd.args(["-g", pat]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => return Some(Err(format!("failed to run rg: {e}"))),
    };

    let stdout = child.stdout.take()?;
    let mut matched = Vec::new();
    let mut truncated = false;
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        let clean = line.strip_prefix("./").unwrap_or(&line);
        if clean.is_empty() {
            continue;
        }
        if matched.len() >= max_results {
            truncated = true;
            let _ = child.kill();
            break;
        }
        matched.push(clean.replace('\\', "/"));
    }

    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => return Some(Err(format!("rg wait failed: {e}"))),
    };
    if !truncated && !status.success() && matched.is_empty() {
        let stderr = child
            .stderr
            .map(|s| read_capped(Some(s), 4096).0)
            .unwrap_or_default();
        if !stderr.trim().is_empty() {
            return Some(Err(format!("rg error: {}", stderr.trim())));
        }
    }

    if matched.is_empty() {
        return Some(Ok("(no matching files)\n".to_string()));
    }
    let mut out = matched.join("\n");
    out.push('\n');
    if truncated {
        out.push_str(&format!("... (truncated at {max_results} results)\n"));
    }
    Some(Ok(out))
}

fn try_rg_search_text(
    root: &Path,
    target: &Path,
    query: &str,
    glob: Option<&str>,
    case_sensitive: bool,
    regex: bool,
    max_matches: usize,
) -> Option<Result<String, String>> {
    let (work_dir, target_arg) = if target.is_file() {
        let rel = target
            .strip_prefix(root)
            .unwrap_or(target)
            .to_string_lossy()
            .replace('\\', "/");
        (root, rel)
    } else {
        (target, ".".to_string())
    };

    let mut cmd = Command::new("rg");
    cmd.current_dir(work_dir).args([
        "--line-number",
        "--no-heading",
        "--with-filename",
        "--color=never",
        "--max-filesize=1M",
        "--sort=path",
    ]);
    if !regex {
        cmd.arg("-F");
    }
    if !case_sensitive {
        cmd.arg("-i");
    }
    if target.is_dir() {
        for ignored in DEFAULT_IGNORED_DIRS {
            cmd.args(["-g", &format!("!{ignored}")]);
        }
    }
    if let Some(g) = glob
        && !g.is_empty()
    {
        cmd.args(["-g", g]);
    }
    cmd.arg("--").arg(query).arg(&target_arg);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => return Some(Err(format!("failed to run rg: {e}"))),
    };

    let stdout = child.stdout.take()?;
    let mut out = String::new();
    let mut match_count = 0usize;
    let mut truncated = false;

    for raw_line in BufReader::new(stdout).lines().map_while(Result::ok) {
        let clean = raw_line.strip_prefix("./").unwrap_or(&raw_line);
        if clean.is_empty() {
            continue;
        }
        if match_count >= max_matches {
            truncated = true;
            let _ = child.kill();
            break;
        }
        match_count += 1;
        if clean.chars().count() > MAX_SEARCH_LINE_CHARS + 64 {
            let mut s: String = clean.chars().take(MAX_SEARCH_LINE_CHARS + 64).collect();
            s.push_str("...");
            out.push_str(&s);
        } else {
            out.push_str(clean);
        }
        out.push('\n');
    }

    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => return Some(Err(format!("rg wait failed: {e}"))),
    };

    // rg exits with 0 = matches found, 1 = no matches, 2 = error
    if !truncated && status.code() == Some(2) {
        let stderr = child
            .stderr
            .map(|s| read_capped(Some(s), 4096).0)
            .unwrap_or_default();
        return Some(Err(format!("rg error: {}", stderr.trim())));
    }

    if match_count == 0 {
        return Some(Ok("(no matches)\n".to_string()));
    }
    if truncated {
        out.push_str(&format!("... (truncated at {max_matches} matches)\n"));
    }
    Some(Ok(out))
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    sample.contains(&0)
}

pub(crate) fn tool_search_text(args: &JsonValue, config: &Config) -> Result<String, String> {
    let query = args
        .get("query")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: query")?;
    if query.is_empty() {
        return Err("query must not be empty".to_string());
    }
    let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let glob = args.get("glob").and_then(|v| v.as_str());
    let case_sensitive = args
        .get("case_sensitive")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let regex = args.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_matches = args
        .get("max_matches")
        .and_then(|v| v.as_u64())
        .unwrap_or(100)
        .clamp(1, MAX_SEARCH_MATCHES_CAP as u64) as usize;

    let target = resolve_workspace_path(&config.root, raw_path, true)?;
    if !target.is_file() && !target.is_dir() {
        return Err(format!("not a file or directory: {raw_path}"));
    }

    if let Some(res) = try_rg_search_text(
        &config.root,
        &target,
        query,
        glob,
        case_sensitive,
        regex,
        max_matches,
    ) {
        return res;
    }

    if regex {
        return Err("regex search requires ripgrep (rg) installed in PATH".to_string());
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if target.is_file() {
        let rel = target
            .strip_prefix(&config.root)
            .unwrap_or(&target)
            .to_string_lossy()
            .replace('\\', "/");
        files.push((rel, target));
    } else if target.is_dir() {
        collect_workspace_files(&target, &target, false, &mut files, 20_000);
    } else {
        return Err(format!("not a file or directory: {raw_path}"));
    }

    let needle_lower = if case_sensitive {
        String::new()
    } else {
        query.to_lowercase()
    };

    let mut out = String::new();
    let mut match_count = 0usize;
    let mut truncated = false;

    'outer: for (rel, path) in files {
        if let Some(pat) = glob
            && !pat.is_empty()
        {
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !matches_file_pattern(pat, &rel, &fname) {
                continue;
            }
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() as usize > MAX_READ_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if is_probably_binary(&bytes) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };

        for (idx, line) in text.lines().enumerate() {
            let hit = if case_sensitive {
                line.contains(query)
            } else {
                line.to_lowercase().contains(&needle_lower)
            };
            if hit {
                if match_count >= max_matches {
                    truncated = true;
                    break 'outer;
                }
                match_count += 1;
                let display_line = if line.chars().count() > MAX_SEARCH_LINE_CHARS {
                    let mut s: String = line.chars().take(MAX_SEARCH_LINE_CHARS).collect();
                    s.push_str("...");
                    s
                } else {
                    line.to_string()
                };
                out.push_str(&format!("{rel}:{}: {display_line}\n", idx + 1));
            }
        }
    }

    if match_count == 0 {
        return Ok("(no matches)\n".to_string());
    }
    if truncated {
        out.push_str(&format!("... (truncated at {max_matches} matches)\n"));
    }
    Ok(out)
}
