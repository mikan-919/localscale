use std::fs;
use std::io::{self, BufRead, BufReader, Read};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, MAX_CMD_OUTPUT_BYTES, MAX_READ_BYTES, WorkspaceMount};
use crate::crypto::{base64_encode, sha256_hex_full, sha256_hex_short};
use crate::gpu::resolve_gpu_job_plan;
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError};
#[cfg(unix)]
use crate::tailscale::kill_process_group;
use crate::tasks::TaskManager;

const MAX_SYMLINK_HOPS: usize = 32;

pub(crate) enum ToolOutcome {
    Text(String),
    Image {
        text: String,
        mime_type: &'static str,
        base64_data: String,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct ExecEnvOpts {
    pub(crate) envs: Vec<(String, String)>,
    pub(crate) use_bash: bool,
}

pub(crate) fn parse_exec_env_opts(args: &JsonValue) -> Result<ExecEnvOpts, String> {
    let mut envs = Vec::new();
    if let Some(env_val) = args.get("env") {
        match env_val {
            JsonValue::String(raw) => {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let (k, v) = trimmed.split_once('=').ok_or_else(|| {
                        format!("invalid env entry '{trimmed}': expected KEY=VALUE")
                    })?;
                    let key = k.trim();
                    validate_env_key(key)?;
                    envs.push((key.to_string(), v.to_string()));
                }
            }
            JsonValue::Object(map) => {
                for (k, v) in map {
                    validate_env_key(k)?;
                    let val_str = match v {
                        JsonValue::String(s) => s.clone(),
                        JsonValue::Number(n) => n.clone(),
                        JsonValue::Bool(b) => b.to_string(),
                        _ => {
                            return Err(format!("env.{k} must be a string, number, or boolean"));
                        }
                    };
                    envs.push((k.clone(), val_str));
                }
            }
            _ => return Err("env must be a 'KEY=VALUE\\n...' string or object".to_string()),
        }
    }

    let use_bash = match args.get("shell").and_then(|v| v.as_str()) {
        None | Some("") | Some("sh") => false,
        Some("bash") => true,
        Some(other) => {
            return Err(format!(
                "unsupported shell '{other}' (expected 'sh' or 'bash')"
            ));
        }
    };

    Ok(ExecEnvOpts { envs, use_bash })
}

fn validate_env_key(key: &str) -> Result<(), String> {
    if key.is_empty()
        || key
            .bytes()
            .next()
            .map(|b| b.is_ascii_digit())
            .unwrap_or(true)
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("invalid environment variable name '{key}'"));
    }
    Ok(())
}

pub(crate) enum ResolvedTarget {
    VirtualRoot,
    Real {
        mount: WorkspaceMount,
        path: PathBuf,
    },
}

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
    fs::symlink_metadata(&resolved).map_err(|e| format!("path error ('{raw_path}'): {e}"))?;
    Ok(resolved)
}

fn split_virtual_mount_path(
    config: &Config,
    raw_path: &str,
) -> Result<Option<(WorkspaceMount, String)>, String> {
    let input = Path::new(raw_path);
    if input.is_absolute() {
        let mut normalized = PathBuf::new();
        for comp in input.components() {
            match comp {
                Component::Prefix(p) => normalized.push(p.as_os_str()),
                Component::RootDir => normalized.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    normalized.pop();
                }
                Component::Normal(c) => normalized.push(c),
            }
        }
        let mount = config
            .matching_mount(&normalized)
            .ok_or_else(|| "access denied: path resolves outside workspace mounts".to_string())?;
        return Ok(Some((mount, raw_path.to_string())));
    }

    let mut parts: Vec<String> = Vec::new();
    for comp in input.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err("path escapes workspace root".to_string());
                }
            }
            Component::Normal(c) => parts.push(c.to_string_lossy().into_owned()),
            _ => return Err(format!("invalid relative path: {raw_path}")),
        }
    }

    if parts.is_empty() {
        return Ok(None);
    }

    let mount_name = &parts[0];
    let mount = config.find_virtual_mount(mount_name).ok_or_else(|| {
        let available: Vec<String> = config
            .effective_mounts()
            .into_iter()
            .map(|m| m.name)
            .collect();
        format!(
            "unknown workspace mount '{mount_name}' (available mounts: {})",
            available.join(", ")
        )
    })?;

    let sub_rel = if parts.len() == 1 {
        ".".to_string()
    } else {
        parts[1..].join("/")
    };
    Ok(Some((mount, sub_rel)))
}

pub(crate) fn resolve_config_target(
    config: &Config,
    raw_path: &str,
    must_exist: bool,
) -> Result<ResolvedTarget, String> {
    if !config.is_virtual_multi_root() {
        let path = resolve_workspace_path(&config.root, raw_path, must_exist)?;
        let mount = config
            .matching_mount(&path)
            .ok_or_else(|| "access denied: path resolves outside workspace mounts".to_string())?;
        return Ok(ResolvedTarget::Real { mount, path });
    }

    match split_virtual_mount_path(config, raw_path)? {
        None => Ok(ResolvedTarget::VirtualRoot),
        Some((mount, sub_rel)) => {
            let path = resolve_workspace_path(&mount.path, &sub_rel, must_exist)?;
            Ok(ResolvedTarget::Real { mount, path })
        }
    }
}

pub(crate) fn resolve_config_real_path(
    config: &Config,
    raw_path: &str,
    must_exist: bool,
) -> Result<PathBuf, String> {
    match resolve_config_target(config, raw_path, must_exist)? {
        ResolvedTarget::VirtualRoot => Err(format!(
            "cannot target virtual workspace root directly ('{raw_path}'); specify '<mount>/path'"
        )),
        ResolvedTarget::Real { path, .. } => Ok(path),
    }
}

pub(crate) fn resolve_config_path_no_follow(
    config: &Config,
    raw_path: &str,
) -> Result<PathBuf, String> {
    if !config.is_virtual_multi_root() {
        return resolve_workspace_path_no_follow(&config.root, raw_path);
    }
    match split_virtual_mount_path(config, raw_path)? {
        None => {
            Err("refusing to modify virtual workspace root; specify '<mount>/path'".to_string())
        }
        Some((mount, sub_rel)) => resolve_workspace_path_no_follow(&mount.path, &sub_rel),
    }
}

pub(crate) fn resolve_command_cwd(config: &Config, cwd_raw: &str) -> Result<PathBuf, String> {
    match resolve_config_target(config, cwd_raw, true)? {
        ResolvedTarget::VirtualRoot => {
            let writable: Vec<WorkspaceMount> = config
                .effective_mounts()
                .into_iter()
                .filter(|m| !m.read_only)
                .collect();
            if writable.is_empty() {
                return Err("access denied: all workspace mounts are read-only".to_string());
            }
            if writable.len() == 1 {
                return Ok(writable[0].path.clone());
            }
            let names: Vec<String> = writable.into_iter().map(|m| m.name).collect();
            Err(format!(
                "cwd '{cwd_raw}' is ambiguous across multiple writable mounts; specify cwd as one of: {}",
                names.join(", ")
            ))
        }
        ResolvedTarget::Real { path, .. } => {
            if !path.is_dir() {
                return Err(format!("cwd is not a directory: {cwd_raw}"));
            }
            config.check_writable(&path)?;
            Ok(path)
        }
    }
}

pub(crate) fn tool_list_dir(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let dir = match resolve_config_target(config, raw, true)? {
        ResolvedTarget::VirtualRoot => {
            let mut mounts = config.effective_mounts();
            mounts.sort_by(|a, b| a.name.cmp(&b.name));
            let mut out = String::new();
            for m in mounts {
                let kind = if m.read_only { "dir(ro)" } else { "dir(rw)" };
                out.push_str(&format!("{kind:7} {:>10}  {}\n", 0, m.name));
            }
            return Ok(out);
        }
        ResolvedTarget::Real { path, .. } => path,
    };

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

const MAX_IMAGE_READ_BYTES: usize = 3 * 1024 * 1024; // 3 MiB max image size for multimodal MCP blocks

pub(crate) fn detect_image_mime(path: &Path, header: &[u8]) -> Option<&'static str> {
    if header.len() >= 8 && &header[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("image/png");
    }
    if header.len() >= 3 && &header[..3] == b"\xFF\xD8\xFF" {
        return Some("image/jpeg");
    }
    if header.len() >= 6 && (&header[..6] == b"GIF87a" || &header[..6] == b"GIF89a") {
        return Some("image/gif");
    }
    if header.len() >= 12 && &header[..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => Some("image/png"),
        Some("jpg" | "jpeg") => Some("image/jpeg"),
        Some("gif") => Some("image/gif"),
        Some("webp") => Some("image/webp"),
        _ => None,
    }
}

fn verify_expected_sha256(
    expected_raw: Option<&str>,
    actual_bytes: &[u8],
    raw_path: &str,
) -> Result<(), String> {
    let Some(exp) = expected_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let exp_low = exp.to_ascii_lowercase();
    if exp_low.len() < 6 || !exp_low.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "expected_sha256 '{exp}' must be at least 6 hex characters"
        ));
    }
    let full = sha256_hex_full(actual_bytes);
    if !full.starts_with(&exp_low) {
        let short_actual = &full[..12];
        return Err(format!(
            "CAS conflict on '{raw_path}': file changed on disk (expected sha256 prefix {exp_low}, actual {short_actual}); re-read the file before editing"
        ));
    }
    Ok(())
}

fn replace_line_range_preserving_endings(
    original: &str,
    start_line: usize,
    end_line: usize,
    new_text: &str,
) -> Result<String, String> {
    if start_line == 0 || end_line < start_line {
        return Err(format!(
            "invalid line range {start_line}..={end_line} (lines are 1-based and end_line >= start_line)"
        ));
    }
    let bytes = original.as_bytes();
    let mut line_starts: Vec<usize> = vec![0];
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && i + 1 < bytes.len() {
            line_starts.push(i + 1);
        }
    }
    let total_lines = if bytes.is_empty() {
        0
    } else {
        line_starts.len()
    };
    if start_line > total_lines.max(1) || (total_lines > 0 && end_line > total_lines) {
        return Err(format!(
            "line range {start_line}..={end_line} out of bounds (file has {total_lines} lines)"
        ));
    }
    if total_lines == 0 {
        if start_line == 1 && end_line == 1 {
            return Ok(new_text.to_string());
        }
        return Err("cannot replace line range > 1 in empty file".to_string());
    }

    let use_crlf = original.contains("\r\n");
    let slice_start = line_starts[start_line - 1];
    let (slice_end, had_trailing_newline) = if end_line < total_lines {
        (line_starts[end_line], true)
    } else {
        (bytes.len(), original.ends_with('\n'))
    };

    let mut out = String::with_capacity(original.len() + new_text.len());
    out.push_str(&original[..slice_start]);
    if !new_text.is_empty() {
        out.push_str(new_text);
        if had_trailing_newline && !new_text.ends_with('\n') {
            out.push_str(if use_crlf { "\r\n" } else { "\n" });
        }
    }
    out.push_str(&original[slice_end..]);
    Ok(out)
}

#[cfg(test)]
pub(crate) fn tool_read_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    match tool_read_file_outcome(args, config)? {
        ToolOutcome::Text(s) => Ok(s),
        ToolOutcome::Image {
            text, mime_type, ..
        } => Ok(format!("{text}\n[image content: {mime_type}]")),
    }
}

pub(crate) fn tool_read_file_outcome(
    args: &JsonValue,
    config: &Config,
) -> Result<ToolOutcome, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;

    // Multi-file batch mode when `path` contains newline-separated paths (saves multiple HTTP roundtrips)
    if raw.contains('\n') {
        let paths: Vec<&str> = raw
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if paths.is_empty() {
            return Err("path must not be empty".to_string());
        }
        if paths.len() > 16 {
            return Err(format!(
                "batch read_file supports at most 16 newline-separated paths (got {})",
                paths.len()
            ));
        }
        let mut combined = String::new();
        let mut total_bytes = 0usize;
        for (i, single) in paths.iter().enumerate() {
            if i > 0 {
                combined.push('\n');
            }
            let mut sub_fields = vec![
                ("path", JsonValue::str(single)),
                ("with_line_numbers", JsonValue::Bool(true)),
            ];
            if let Some(off) = args.get("offset_line") {
                sub_fields.push(("offset_line", off.clone()));
            }
            if let Some(lim) = args.get("limit_lines") {
                sub_fields.push(("limit_lines", lim.clone()));
            }
            let sub_args = JsonValue::object(sub_fields);
            match tool_read_file_outcome(&sub_args, config) {
                Ok(ToolOutcome::Text(t)) => {
                    total_bytes = total_bytes.saturating_add(t.len());
                    if total_bytes > MAX_READ_BYTES {
                        return Err(format!(
                            "batch read_file exceeded {MAX_READ_BYTES} bytes at '{single}'; read fewer files or pass limit_lines"
                        ));
                    }
                    combined.push_str(&t);
                    if !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                }
                Ok(ToolOutcome::Image {
                    text, mime_type, ..
                }) => {
                    combined.push_str(&format!("# {single} [{mime_type}] {text} (read single path to inspect image visually)\n"));
                }
                Err(e) => {
                    combined.push_str(&format!("# {single} [ERROR: {e}]\n"));
                }
            }
        }
        return Ok(ToolOutcome::Text(combined));
    }

    let path = resolve_config_real_path(config, raw, true)?;
    let meta = fs::metadata(&path).map_err(|e| format!("metadata failed: {e}"))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {raw}"));
    }

    let file_len = meta.len() as usize;

    // Check if the target is a supported raster image (PNG / JPEG / GIF / WebP) -> return native MCP ImageContent
    {
        let mut head = [0u8; 16];
        if let Ok(mut f) = fs::File::open(&path) {
            let n = f.read(&mut head).unwrap_or(0);
            if let Some(mime_type) = detect_image_mime(&path, &head[..n]) {
                if file_len > MAX_IMAGE_READ_BYTES {
                    return Err(format!(
                        "image '{raw}' is too large ({} bytes > {} bytes limit)",
                        file_len, MAX_IMAGE_READ_BYTES
                    ));
                }
                let bytes = fs::read(&path).map_err(|e| format!("read image failed: {e}"))?;
                let sha = sha256_hex_short(&bytes);
                let b64 = base64_encode(&bytes);
                return Ok(ToolOutcome::Image {
                    text: format!("# {raw} ({mime_type}, {file_len} bytes, sha256:{sha})"),
                    mime_type,
                    base64_data: b64,
                });
            }
        }
    }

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

    if file_len > MAX_READ_BYTES && limit.is_none() {
        return Err(format!(
            "file too large ({} bytes > limit {} bytes); pass offset_line and limit_lines to read a slice",
            meta.len(),
            MAX_READ_BYTES
        ));
    }

    let sha_opt = if file_len <= MAX_READ_BYTES {
        fs::read(&path).ok().map(|b| sha256_hex_short(&b))
    } else {
        None
    };

    if file_len <= MAX_READ_BYTES && offset == 1 && limit.is_none() && !with_line_numbers {
        let s = fs::read_to_string(&path).map_err(|e| format!("read_file failed: {e}"))?;
        return Ok(ToolOutcome::Text(s));
    }

    let file = fs::File::open(&path).map_err(|e| format!("read_file failed: {e}"))?;
    let mut reader = BufReader::new(file);
    let start_idx = offset.saturating_sub(1);
    let target_end = limit.map(|lim| start_idx.saturating_add(lim));

    let mut selected: Vec<String> = Vec::new();
    let mut selected_bytes = 0usize;
    let mut line_idx = 0usize;
    let mut buf = Vec::new();

    let reached_eof = loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read_file failed: {e}"))?;
        if n == 0 {
            break true;
        }
        if line_idx >= start_idx && target_end.map(|e| line_idx < e).unwrap_or(true) {
            if buf.ends_with(b"\n") {
                buf.pop();
                if buf.ends_with(b"\r") {
                    buf.pop();
                }
            }
            let s = std::str::from_utf8(&buf).map_err(|e| {
                format!(
                    "read_file failed: invalid UTF-8 at line {}: {e}",
                    line_idx + 1
                )
            })?;
            selected_bytes = selected_bytes.saturating_add(s.len() + 1);
            if selected_bytes > MAX_READ_BYTES {
                return Err(format!(
                    "requested line range exceeds output limit ({MAX_READ_BYTES} bytes); reduce limit_lines"
                ));
            }
            selected.push(s.to_string());
        } else if file_len <= MAX_READ_BYTES {
            std::str::from_utf8(&buf).map_err(|e| {
                format!(
                    "read_file failed: invalid UTF-8 at line {}: {e}",
                    line_idx + 1
                )
            })?;
        }
        line_idx += 1;
        if file_len > MAX_READ_BYTES
            && let Some(end) = target_end
            && line_idx >= end
        {
            let mut probe = [0u8; 1];
            let more = reader
                .read(&mut probe)
                .map_err(|e| format!("read_file failed: {e}"))?;
            break more == 0;
        }
    };

    if !with_line_numbers {
        return Ok(ToolOutcome::Text(selected.join("\n")));
    }

    let end_idx = start_idx + selected.len();
    let total_label = if reached_eof {
        line_idx.to_string()
    } else {
        format!("{line_idx}+")
    };
    let sha_tag = match sha_opt {
        Some(ref h) => format!(" sha256:{h}"),
        None => String::new(),
    };
    let mut out = String::new();
    if !selected.is_empty() {
        out.push_str(&format!(
            "# {raw} (lines {}-{} of {total_label}){sha_tag}\n",
            start_idx + 1,
            end_idx
        ));
        let width = end_idx.to_string().len().max(4);
        for (i, line) in selected.iter().enumerate() {
            out.push_str(&format!("{:>width$} | {line}\n", start_idx + i + 1));
        }
    } else {
        out.push_str(&format!(
            "# {raw} (empty range; total {total_label} lines){sha_tag}\n"
        ));
    }
    Ok(ToolOutcome::Text(out))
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
    let expected_sha = args.get("expected_sha256").and_then(|v| v.as_str());
    let lease_token = args
        .get("lease_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let path = resolve_config_real_path(config, raw, false)?;
    config.check_writable(&path)?;
    config
        .ownership
        .check_path_write(&path, false, lease_token, config.require_lease)?;
    if let Some(exp) = expected_sha.map(str::trim).filter(|s| !s.is_empty()) {
        let existing = fs::read(&path).map_err(|e| {
            format!("expected_sha256 provided for '{raw}', but reading existing file failed: {e}")
        })?;
        verify_expected_sha256(Some(exp), &existing, raw)?;
    }
    if create_dirs && let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }
    fs::write(&path, content.as_bytes()).map_err(|e| format!("write_file failed: {e}"))?;
    let new_sha = sha256_hex_short(content.as_bytes());
    Ok(format!(
        "wrote {} bytes to {} (sha256:{new_sha})",
        content.len(),
        raw
    ))
}

struct EditHunk {
    old_text: String,
    new_text: String,
    replace_all: bool,
}

pub(crate) fn tool_edit_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let expected_sha = args.get("expected_sha256").and_then(|v| v.as_str());
    let start_line_opt = args.get("start_line").and_then(|v| v.as_u64());
    let end_line_opt = args.get("end_line").and_then(|v| v.as_u64());

    if start_line_opt.is_some() != end_line_opt.is_some() {
        return Err("both start_line and end_line must be provided together".to_string());
    }

    let lease_token = args
        .get("lease_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let path = resolve_config_real_path(config, raw, true)?;
    config.check_writable(&path)?;
    config
        .ownership
        .check_path_write(&path, false, lease_token, config.require_lease)?;
    let dry_run = args
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let raw_bytes = fs::read(&path).map_err(|e| format!("read failed: {e}"))?;
    verify_expected_sha256(expected_sha, &raw_bytes, raw)?;
    let original_text =
        String::from_utf8(raw_bytes).map_err(|e| format!("invalid UTF-8 file: {e}"))?;
    let mut updated = original_text.clone();

    if let (Some(s_line), Some(e_line)) = (start_line_opt, end_line_opt) {
        let new_text = args
            .get("new_text")
            .and_then(|v| v.as_str())
            .ok_or("missing required argument: new_text (for line-range edit)")?;
        let replaced = replace_line_range_preserving_endings(
            &updated,
            s_line as usize,
            e_line as usize,
            new_text,
        )?;
        let new_sha = sha256_hex_short(replaced.as_bytes());
        if dry_run {
            let diff =
                crate::tx_engine::render_unified_diff(raw, &original_text, &replaced, 3, 200);
            return Ok(format!(
                "[dry_run] would replace lines {s_line}-{e_line} in {raw} (sha256:{new_sha})\n{diff}"
            ));
        }
        crate::tx_engine::atomic_write_file_bytes(&path, replaced.as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
        return Ok(format!(
            "replaced lines {s_line}-{e_line} in {raw} (sha256:{new_sha})"
        ));
    }

    let mut hunks: Vec<EditHunk> = Vec::new();
    if let Some(edits_val) = args.get("edits") {
        let arr = match edits_val {
            JsonValue::Array(a) if !a.is_empty() => a,
            JsonValue::Array(_) => return Err("edits array must not be empty".to_string()),
            _ => {
                return Err(
                    "edits must be an array of {old_text, new_text, replace_all?}".to_string(),
                );
            }
        };
        for (idx, item) in arr.iter().enumerate() {
            let old_text = item
                .get("old_text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("edits[{idx}] missing required string: old_text"))?;
            let new_text = item
                .get("new_text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("edits[{idx}] missing required string: new_text"))?;
            let replace_all = item
                .get("replace_all")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if old_text.is_empty() {
                return Err(format!("edits[{idx}].old_text must not be empty"));
            }
            hunks.push(EditHunk {
                old_text: old_text.to_string(),
                new_text: new_text.to_string(),
                replace_all,
            });
        }
    } else {
        let old_text = args
            .get("old_text")
            .and_then(|v| v.as_str())
            .ok_or("missing required argument: old_text (or start_line/end_line, or edits)")?;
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
        hunks.push(EditHunk {
            old_text: old_text.to_string(),
            new_text: new_text.to_string(),
            replace_all,
        });
    }

    let multi = hunks.len() > 1 || args.get("edits").is_some();
    let mut total_replaced = 0usize;

    for (idx, hunk) in hunks.iter().enumerate() {
        let count = updated.matches(&hunk.old_text).count();
        if count == 0 {
            return if multi {
                Err(format!("edits[{idx}]: old_text not found in file"))
            } else {
                Err("old_text not found in file".to_string())
            };
        }
        if count > 1 && !hunk.replace_all {
            return if multi {
                Err(format!(
                    "edits[{idx}]: old_text matched {count} times; provide more context or set replace_all=true"
                ))
            } else {
                Err(format!(
                    "old_text matched {count} times; provide more context or set replace_all=true"
                ))
            };
        }
        updated = if hunk.replace_all {
            total_replaced += count;
            updated.replace(&hunk.old_text, &hunk.new_text)
        } else {
            total_replaced += 1;
            updated.replacen(&hunk.old_text, &hunk.new_text, 1)
        };
    }

    let new_sha = sha256_hex_short(updated.as_bytes());
    if dry_run {
        let diff = crate::tx_engine::render_unified_diff(raw, &original_text, &updated, 3, 200);
        return Ok(format!(
            "[dry_run] would replace {total_replaced} occurrence(s) in {raw} (sha256:{new_sha})\n{diff}"
        ));
    }
    crate::tx_engine::atomic_write_file_bytes(&path, updated.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    if hunks.len() > 1 {
        Ok(format!(
            "applied {} edit hunks ({total_replaced} occurrence(s)) in {raw} (sha256:{new_sha})",
            hunks.len()
        ))
    } else {
        Ok(format!(
            "replaced {total_replaced} occurrence(s) in {raw} (sha256:{new_sha})"
        ))
    }
}

pub(crate) fn tool_move_path(args: &JsonValue, config: &Config) -> Result<String, String> {
    let from_raw = args
        .get("from")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: from")?;
    let to_raw = args
        .get("to")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: to")?;
    let overwrite = args
        .get("overwrite")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let create_dirs = args
        .get("create_dirs")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let lease_token = args
        .get("lease_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let src = resolve_config_path_no_follow(config, from_raw)?;
    config.check_deletable_or_movable(&src)?;
    config
        .ownership
        .check_path_write(&src, true, lease_token, config.require_lease)?;

    let dst = resolve_config_real_path(config, to_raw, false)?;
    if config.effective_mounts().iter().any(|m| m.path == dst) {
        return Err("refusing to overwrite workspace mount root".to_string());
    }
    config.check_writable(&dst)?;
    config
        .ownership
        .check_path_write(&dst, false, lease_token, config.require_lease)?;

    if src == dst {
        return Ok(format!(
            "no-op: {from_raw} and {to_raw} resolve to same path"
        ));
    }
    if src.is_dir() && dst.starts_with(&src) {
        return Err("cannot move a directory into a subdirectory of itself".to_string());
    }
    if fs::symlink_metadata(&dst).is_ok() {
        if !overwrite {
            return Err(format!(
                "destination '{to_raw}' already exists; set overwrite=true to replace"
            ));
        }
        config.check_deletable_or_movable(&dst)?;
    }
    if create_dirs && let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }
    fs::rename(&src, &dst).map_err(|e| format!("move_path failed: {e}"))?;
    Ok(format!("moved {from_raw} -> {to_raw}"))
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

    let lease_token = args
        .get("lease_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let path = resolve_config_path_no_follow(config, raw)?;
    config.check_deletable_or_movable(&path)?;

    let meta = fs::symlink_metadata(&path).map_err(|e| format!("metadata failed: {e}"))?;
    config
        .ownership
        .check_path_write(&path, meta.is_dir(), lease_token, config.require_lease)?;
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

#[cfg(test)]
pub(crate) fn tool_run_command(args: &JsonValue, config: &Config) -> Result<String, String> {
    let mut ctx = ExecContext::none();
    match tool_run_command_ctx(args, config, None, &mut ctx) {
        Ok(s) => Ok(s),
        Err(ToolError::Message(m) | ToolError::Cancelled(m)) => Err(m),
    }
}

pub(crate) fn tool_run_command_ctx(
    args: &JsonValue,
    config: &Config,
    tasks: Option<&Arc<TaskManager>>,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    let cmd_str = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ToolError::Message("missing required argument: command".to_string()))?;
    let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
    let cwd = resolve_command_cwd(config, cwd_raw).map_err(ToolError::Message)?;
    let env_opts = parse_exec_env_opts(args).map_err(ToolError::Message)?;

    let timeout_secs = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(config.default_timeout_secs)
        .clamp(1, config.max_timeout_secs);

    let explicit_budget = args.get("gpu_budget_secs").and_then(|v| v.as_u64());
    let explicit_label = args.get("gpu_label").and_then(|v| v.as_str());
    let gpu_plan = resolve_gpu_job_plan(cmd_str, explicit_budget, explicit_label);

    let gpu_lease = match (tasks, gpu_plan) {
        (Some(mgr), Some(plan)) => Some(mgr.acquire_sync_gpu_slot(cmd_str, cwd_raw, plan, ctx)?),
        _ => None,
    };

    let mut command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        c
    } else {
        let bin = if env_opts.use_bash { "bash" } else { "sh" };
        let mut c = Command::new(bin);
        c.args(["-c", cmd_str]);
        #[cfg(unix)]
        {
            c.process_group(0);
        }
        c
    };
    for (k, v) in &env_opts.envs {
        command.env(k, v);
    }

    let mut child = command
        .current_dir(&cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ToolError::Message(format!("failed to spawn command: {e}")))?;

    let pid = child.id();
    ctx.set_pgid(pid as i32);
    if let Some(ref lease) = gpu_lease {
        lease.register_pid(pid);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = thread::spawn(move || read_capped(stdout_pipe, MAX_CMD_OUTPUT_BYTES));
    let stderr_thread = thread::spawn(move || read_capped(stderr_pipe, MAX_CMD_OUTPUT_BYTES));

    let start = Instant::now();
    let mut last_progress = start;
    let total_ms = timeout_secs.saturating_mul(1000);
    ctx.report_progress(0, Some(total_ms), &format!("started pid {pid}"));

    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let mut manual_stop: Option<(String, Option<String>)> = None;

    let exit_code = loop {
        if let Some(ref lease) = gpu_lease
            && let Some(info) = lease.stop_info()
        {
            manual_stop = Some(info);
            #[cfg(unix)]
            {
                kill_process_group(pid as i32);
            }
            let _ = child.kill();
            let status = child.wait().ok();
            break status.and_then(|s| s.code());
        }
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
                    let status = child.wait().ok();
                    break status.and_then(|s| s.code());
                }
                if last_progress.elapsed() >= Duration::from_millis(250) {
                    let elapsed_ms = start.elapsed().as_millis() as u64;
                    ctx.report_progress(
                        elapsed_ms.min(total_ms),
                        Some(total_ms),
                        &format!("running pid {pid} ({elapsed_ms}ms elapsed)"),
                    );
                    last_progress = Instant::now();
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                ctx.clear_pgid();
                return Err(ToolError::Message(format!("try_wait failed: {e}")));
            }
        }
    };

    ctx.clear_pgid();
    let (stdout, stdout_trunc) = stdout_thread.join().unwrap_or_default();
    let (stderr, stderr_trunc) = stderr_thread.join().unwrap_or_default();

    if manual_stop.is_none()
        && let Some(ref lease) = gpu_lease
    {
        manual_stop = lease.stop_info();
    }

    let elapsed_ms = start.elapsed().as_millis() as u64;
    ctx.report_progress(elapsed_ms, Some(elapsed_ms.max(1)), "completed");

    let gpu_meta = if let Some(lease) = gpu_lease {
        let status_lbl = if manual_stop.is_some() {
            "stopped".to_string()
        } else if timed_out {
            "timed_out".to_string()
        } else {
            exit_code
                .map(|c| format!("exited({c})"))
                .unwrap_or_else(|| "exited(signal)".to_string())
        };
        let meta = (lease.job_id.clone(), lease.plan.clone(), lease.waited_ms);
        lease.finish(status_lbl);
        Some(meta)
    } else {
        None
    };

    let mut report = String::new();
    report.push_str(&format!(
        "exit_code: {}\ntimed_out: {}\nelapsed_ms: {}\n",
        exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string()),
        timed_out,
        elapsed_ms
    ));
    if let Some((jid, plan, waited_ms)) = gpu_meta {
        report.push_str(&format!(
            "gpu_job_id: {jid}\ngpu_budget_secs: {} ({})\ngpu_waited_ms: {waited_ms}\n",
            plan.budget_secs,
            if plan.auto_detected {
                "auto"
            } else {
                "explicit"
            },
        ));
    }
    if let Some((reason, by)) = manual_stop {
        match by.as_deref() {
            Some(who) if !who.is_empty() => {
                report.push_str(&format!(
                    "stopped: true\nstop_reason: {reason} (by {who})\n"
                ));
            }
            _ => {
                report.push_str(&format!("stopped: true\nstop_reason: {reason}\n"));
            }
        }
    }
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
    crate::tx_engine::read_capped_head_tail(pipe, max_bytes)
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

const MAX_GLOB_PATTERN_CHARS: usize = 4096;

pub(crate) fn glob_matches(pattern: &str, text: &str) -> bool {
    let mut p = Vec::new();
    for c in pattern.chars() {
        if p.len() >= MAX_GLOB_PATTERN_CHARS {
            return false;
        }
        p.push(c);
    }
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    if p.len() > MAX_GLOB_PATTERN_CHARS {
        return false;
    }
    let m = p.len();
    let n = t.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    let mut i = 0;
    while i < m {
        if i + 1 < m && p[i] == '*' && p[i + 1] == '*' {
            let step = if i + 2 < m && p[i + 2] == '/' { 3 } else { 2 };
            curr[0] = prev[0];
            for j in 1..=n {
                curr[j] = prev[j] || curr[j - 1];
            }
            i += step;
        } else if p[i] == '*' {
            curr[0] = prev[0];
            for j in 1..=n {
                curr[j] = prev[j] || (curr[j - 1] && t[j - 1] != '/');
            }
            i += 1;
        } else if p[i] == '?' {
            curr[0] = false;
            for j in 1..=n {
                curr[j] = prev[j - 1] && t[j - 1] != '/';
            }
            i += 1;
        } else {
            let ch = p[i];
            curr[0] = false;
            for j in 1..=n {
                curr[j] = prev[j - 1] && t[j - 1] == ch;
            }
            i += 1;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

pub(crate) fn matches_file_pattern(pattern: &str, rel_path: &str, file_name: &str) -> bool {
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

pub(crate) fn collect_workspace_files(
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

#[cfg(test)]
pub(crate) fn tool_find_files(args: &JsonValue, config: &Config) -> Result<String, String> {
    let mut ctx = ExecContext::none();
    match tool_find_files_ctx(args, config, &mut ctx) {
        Ok(s) => Ok(s),
        Err(ToolError::Message(m) | ToolError::Cancelled(m)) => Err(m),
    }
}

pub(crate) fn tool_find_files_ctx(
    args: &JsonValue,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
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

    let search_roots: Vec<(Option<String>, PathBuf)> =
        match resolve_config_target(config, raw_dir, true).map_err(ToolError::Message)? {
            ResolvedTarget::VirtualRoot => {
                let mut mounts = config.effective_mounts();
                mounts.sort_by(|a, b| a.name.cmp(&b.name));
                mounts.into_iter().map(|m| (Some(m.name), m.path)).collect()
            }
            ResolvedTarget::Real { path, .. } => {
                if !path.is_dir() {
                    return Err(ToolError::Message(format!("not a directory: {raw_dir}")));
                }
                vec![(None, path)]
            }
        };

    let mut matched = Vec::new();
    let mut truncated = false;

    for (prefix_opt, start_dir) in search_roots {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let rem = max_results.saturating_sub(matched.len());
        if rem == 0 {
            truncated = true;
            break;
        }
        let use_rg_pat =
            if prefix_opt.is_some() && pattern.map(|p| p.contains('/')).unwrap_or(false) {
                // Pattern with slash may include the virtual mount prefix, so filter after prefixing
                None
            } else {
                pattern
            };

        if use_rg_pat == pattern
            && let Some(res) = try_rg_find_files(&start_dir, pattern, include_hidden, rem, ctx)
        {
            let (items, hit_cap) = res?;
            for item in items {
                let full = match prefix_opt {
                    Some(ref p) => format!("{p}/{item}"),
                    None => item,
                };
                matched.push(full);
            }
            if hit_cap {
                truncated = true;
                break;
            }
            continue;
        }

        let mut all_files = Vec::new();
        collect_workspace_files(
            &start_dir,
            &start_dir,
            include_hidden,
            &mut all_files,
            20_000,
        );

        for (rel, path) in all_files {
            if ctx.is_cancelled() {
                return Err(ToolError::Cancelled(ctx.cancel_reason()));
            }
            let full_rel = match prefix_opt {
                Some(ref p) => format!("{p}/{rel}"),
                None => rel,
            };
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ok = match pattern {
                Some(pat) if !pat.is_empty() => matches_file_pattern(pat, &full_rel, &fname),
                _ => true,
            };
            if ok {
                if matched.len() >= max_results {
                    truncated = true;
                    break;
                }
                matched.push(full_rel);
            }
        }
        if truncated {
            break;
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
    ctx: &mut ExecContext<'_>,
) -> Option<Result<(Vec<String>, bool), ToolError>> {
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
        Err(e) => return Some(Err(ToolError::Message(format!("failed to run rg: {e}")))),
    };

    let stdout = child.stdout.take()?;
    let mut matched = Vec::new();
    let mut truncated = false;
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        if ctx.is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Some(Err(ToolError::Cancelled(ctx.cancel_reason())));
        }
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
        Err(e) => return Some(Err(ToolError::Message(format!("rg wait failed: {e}")))),
    };
    if !truncated && !status.success() && matched.is_empty() {
        let stderr = child
            .stderr
            .map(|s| read_capped(Some(s), 4096).0)
            .unwrap_or_default();
        if !stderr.trim().is_empty() {
            return Some(Err(ToolError::Message(format!(
                "rg error: {}",
                stderr.trim()
            ))));
        }
    }

    Some(Ok((matched, truncated)))
}

fn is_rg_match_line(line: &str) -> bool {
    if line == "--" {
        return false;
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let sep = bytes[i];
        if sep == b':' || sep == b'-' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == sep {
                return sep == b':';
            }
        }
        i += 1;
    }
    true
}

struct SearchOpts<'a> {
    query: &'a str,
    glob: Option<&'a str>,
    case_sensitive: bool,
    regex: bool,
    include_hidden: bool,
    context_lines: usize,
    max_matches: usize,
}

fn try_rg_search_text(
    root: &Path,
    target: &Path,
    prefix: Option<&str>,
    opts: &SearchOpts<'_>,
    ctx: &mut ExecContext<'_>,
) -> Option<Result<(String, usize, bool), ToolError>> {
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
    if !opts.regex {
        cmd.arg("-F");
    }
    if !opts.case_sensitive {
        cmd.arg("-i");
    }
    if opts.include_hidden {
        cmd.arg("--hidden");
    }
    if opts.context_lines > 0 {
        cmd.args(["-C", &opts.context_lines.to_string()]);
    }
    if target.is_dir() {
        for ignored in DEFAULT_IGNORED_DIRS {
            cmd.args(["-g", &format!("!{ignored}")]);
        }
    }
    if let Some(g) = opts.glob
        && !g.is_empty()
    {
        cmd.args(["-g", g]);
    }
    cmd.arg("--").arg(opts.query).arg(&target_arg);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => return Some(Err(ToolError::Message(format!("failed to run rg: {e}")))),
    };

    let stdout = child.stdout.take()?;
    let mut out = String::new();
    let mut match_count = 0usize;
    let mut trailing_after_cap = 0usize;
    let mut truncated = false;

    for raw_line in BufReader::new(stdout).lines().map_while(Result::ok) {
        if ctx.is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Some(Err(ToolError::Cancelled(ctx.cancel_reason())));
        }
        let clean = raw_line.strip_prefix("./").unwrap_or(&raw_line);
        if clean.is_empty() {
            continue;
        }
        let is_match = if opts.context_lines == 0 {
            true
        } else {
            is_rg_match_line(clean)
        };
        if match_count >= opts.max_matches {
            if opts.context_lines > 0
                && !is_match
                && clean != "--"
                && trailing_after_cap < opts.context_lines
            {
                trailing_after_cap += 1;
            } else {
                truncated = true;
                let _ = child.kill();
                break;
            }
        } else if is_match {
            match_count += 1;
        }
        let formatted = if let Some(pfx) = prefix
            && clean != "--"
        {
            format!("{pfx}/{clean}")
        } else {
            clean.to_string()
        };
        if formatted.chars().count() > MAX_SEARCH_LINE_CHARS + 64 {
            let mut s: String = formatted.chars().take(MAX_SEARCH_LINE_CHARS + 64).collect();
            s.push_str("...");
            out.push_str(&s);
        } else {
            out.push_str(&formatted);
        }
        out.push('\n');
    }

    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => return Some(Err(ToolError::Message(format!("rg wait failed: {e}")))),
    };

    if !truncated && status.code() == Some(2) {
        let stderr = child
            .stderr
            .map(|s| read_capped(Some(s), 4096).0)
            .unwrap_or_default();
        return Some(Err(ToolError::Message(format!(
            "rg error: {}",
            stderr.trim()
        ))));
    }

    Some(Ok((out, match_count, truncated)))
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    sample.contains(&0)
}

#[cfg(test)]
pub(crate) fn tool_search_text(args: &JsonValue, config: &Config) -> Result<String, String> {
    let mut ctx = ExecContext::none();
    match tool_search_text_ctx(args, config, &mut ctx) {
        Ok(s) => Ok(s),
        Err(ToolError::Message(m) | ToolError::Cancelled(m)) => Err(m),
    }
}

pub(crate) fn tool_search_text_ctx(
    args: &JsonValue,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    let query = args
        .get("query")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ToolError::Message("missing required argument: query".to_string()))?;
    if query.is_empty() {
        return Err(ToolError::Message("query must not be empty".to_string()));
    }
    let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let glob = args.get("glob").and_then(|v| v.as_str());
    let case_sensitive = args
        .get("case_sensitive")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let regex = args.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
    let include_hidden = args
        .get("include_hidden")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let context_lines = args
        .get("context_lines")
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .min(10) as usize;
    let max_matches = args
        .get("max_matches")
        .and_then(|v| v.as_u64())
        .unwrap_or(100)
        .clamp(1, MAX_SEARCH_MATCHES_CAP as u64) as usize;

    let targets: Vec<(Option<String>, PathBuf, PathBuf)> =
        match resolve_config_target(config, raw_path, true).map_err(ToolError::Message)? {
            ResolvedTarget::VirtualRoot => {
                let mut mounts = config.effective_mounts();
                mounts.sort_by(|a, b| a.name.cmp(&b.name));
                mounts
                    .into_iter()
                    .map(|m| (Some(m.name), m.path.clone(), m.path))
                    .collect()
            }
            ResolvedTarget::Real { mount, path } => {
                if !path.is_file() && !path.is_dir() {
                    return Err(ToolError::Message(format!(
                        "not a file or directory: {raw_path}"
                    )));
                }
                let prefix = if config.is_virtual_multi_root() && path.is_file() {
                    Some(mount.name)
                } else {
                    None
                };
                vec![(prefix, mount.path, path)]
            }
        };

    let mut total_out = String::new();
    let mut total_matches = 0usize;
    let mut truncated = false;
    let mut used_rg_all = true;

    for (prefix_opt, mount_root, target) in &targets {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let rem = max_matches.saturating_sub(total_matches);
        if rem == 0 {
            truncated = true;
            break;
        }
        let search_opts = SearchOpts {
            query,
            glob,
            case_sensitive,
            regex,
            include_hidden,
            context_lines,
            max_matches: rem,
        };
        if let Some(res) =
            try_rg_search_text(mount_root, target, prefix_opt.as_deref(), &search_opts, ctx)
        {
            let (chunk, count, hit_cap) = res?;
            if count > 0 {
                if context_lines > 0 && !total_out.is_empty() {
                    total_out.push_str("--\n");
                }
                total_out.push_str(&chunk);
                total_matches += count;
            }
            if hit_cap {
                truncated = true;
                break;
            }
        } else {
            used_rg_all = false;
            break;
        }
    }

    if used_rg_all {
        if total_matches == 0 {
            return Ok("(no matches)\n".to_string());
        }
        if truncated {
            total_out.push_str(&format!("... (truncated at {max_matches} matches)\n"));
        }
        return Ok(total_out);
    }

    if regex {
        return Err(ToolError::Message(
            "regex search requires ripgrep (rg) installed in PATH".to_string(),
        ));
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for (prefix_opt, mount_root, target) in targets {
        if target.is_file() {
            let rel = target
                .strip_prefix(&mount_root)
                .unwrap_or(&target)
                .to_string_lossy()
                .replace('\\', "/");
            let full = match prefix_opt {
                Some(ref p) => format!("{p}/{rel}"),
                None => rel,
            };
            files.push((full, target));
        } else if target.is_dir() {
            let mut local = Vec::new();
            collect_workspace_files(&target, &target, include_hidden, &mut local, 20_000);
            for (rel, p) in local {
                let full = match prefix_opt {
                    Some(ref pfx) => format!("{pfx}/{rel}"),
                    None => rel,
                };
                files.push((full, p));
            }
        }
    }

    let needle_lower = if case_sensitive {
        String::new()
    } else {
        query.to_lowercase()
    };

    let mut out = String::new();
    let mut match_count = 0usize;
    let mut emitted_any_group = false;
    truncated = false;

    'outer: for (rel, path) in files {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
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

        let all_lines: Vec<&str> = text.lines().collect();
        let mut hit_indices: Vec<usize> = Vec::new();
        for (idx, line) in all_lines.iter().enumerate() {
            let hit = if case_sensitive {
                line.contains(query)
            } else {
                line.to_lowercase().contains(&needle_lower)
            };
            if hit {
                if match_count + hit_indices.len() >= max_matches {
                    truncated = true;
                    break;
                }
                hit_indices.push(idx);
            }
        }
        if hit_indices.is_empty() {
            if truncated {
                break 'outer;
            }
            continue;
        }
        match_count += hit_indices.len();

        if context_lines == 0 {
            for idx in hit_indices {
                let line = all_lines[idx];
                let display_line = if line.chars().count() > MAX_SEARCH_LINE_CHARS {
                    let mut s: String = line.chars().take(MAX_SEARCH_LINE_CHARS).collect();
                    s.push_str("...");
                    s
                } else {
                    line.to_string()
                };
                out.push_str(&format!("{rel}:{}: {display_line}\n", idx + 1));
            }
        } else {
            let mut ranges: Vec<(usize, usize)> = Vec::new();
            for &idx in &hit_indices {
                let s = idx.saturating_sub(context_lines);
                let e = (idx + context_lines).min(all_lines.len().saturating_sub(1));
                if let Some(last) = ranges.last_mut()
                    && s <= last.1 + 1
                {
                    last.1 = last.1.max(e);
                } else {
                    ranges.push((s, e));
                }
            }
            for (s, e) in ranges {
                if emitted_any_group {
                    out.push_str("--\n");
                }
                emitted_any_group = true;
                for (offset_idx, &line) in all_lines[s..=e].iter().enumerate() {
                    let i = s + offset_idx;
                    let is_hit = hit_indices.binary_search(&i).is_ok();
                    let sep = if is_hit { ':' } else { '-' };
                    let display_line = if line.chars().count() > MAX_SEARCH_LINE_CHARS {
                        let mut tr: String = line.chars().take(MAX_SEARCH_LINE_CHARS).collect();
                        tr.push_str("...");
                        tr
                    } else {
                        line.to_string()
                    };
                    out.push_str(&format!("{rel}{sep}{}{sep}{display_line}\n", i + 1));
                }
            }
        }
        if truncated {
            break 'outer;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_standard_patterns() {
        assert!(glob_matches("*.rs", "main.rs"));
        assert!(!glob_matches("*.rs", "src/main.rs"));
        assert!(glob_matches("src/**/*.rs", "src/main.rs"));
        assert!(glob_matches("src/**/*.rs", "src/a/b/main.rs"));
        assert!(!glob_matches("src/**/*.rs", "other/main.rs"));
        assert!(glob_matches("a/**/b", "a/b"));
        assert!(glob_matches("a/**/b", "a/c/d/b"));
        assert!(glob_matches("foo?bar", "fooxbar"));
        assert!(!glob_matches("foo?bar", "foo/bar"));
        assert!(!glob_matches("foo?bar", "foobar"));
        assert!(glob_matches("a**b", "a/x/y/b"));
        assert!(glob_matches("", ""));
        assert!(!glob_matches("", "a"));
    }

    #[test]
    fn glob_matches_resists_exponential_backtracking_and_oversized_patterns() {
        let pattern = format!("{}b", "*a".repeat(25));
        let text = "a".repeat(60);
        assert!(!glob_matches(&pattern, &text));

        let huge_pattern = "a".repeat(MAX_GLOB_PATTERN_CHARS + 1);
        assert!(!glob_matches(&huge_pattern, &huge_pattern));
    }
}
