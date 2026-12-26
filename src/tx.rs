#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, MAX_CMD_OUTPUT_BYTES};
use crate::crypto::{sha256, sha256_hex_full, sha256_hex_short};
use crate::gpu::resolve_gpu_job_plan;
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError};
use crate::symbols::{SourceLang, detect_source_lang, extract_symbols, find_matching_symbol};
#[cfg(unix)]
use crate::tailscale::kill_process_group;
use crate::tasks::TaskManager;
use crate::tools::{
    read_capped, resolve_command_cwd, resolve_config_path_no_follow, resolve_config_real_path,
};

const MAX_TX_OPERATIONS: usize = 64;
const MAX_DIAGNOSTIC_LINES: usize = 64;
const MAX_FAST_RMETA_OUTPUT_BYTES: usize = 2 * 1024 * 1024; // 2 MiB per stream
const DEFAULT_FAST_RMETA_TIMEOUT_SECS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxIsolation {
    InPlace,
    Cleanroom,
}

impl TxIsolation {
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("in_place") => Ok(Self::InPlace),
            Some("cleanroom") => Ok(Self::Cleanroom),
            Some(other) => Err(format!(
                "invalid isolation mode '{other}' (expected 'in_place' or 'cleanroom')"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ZeroDepCrateInfo {
    pub(crate) crate_name: String,
    pub(crate) edition: String,
    pub(crate) has_lib: bool,
    pub(crate) has_main: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct FastRmetaResult {
    pub(crate) exit_code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) duration_ms: u128,
    pub(crate) timed_out: bool,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum FastRmetaOutcome {
    Executed(FastRmetaResult),
    Ineligible(String),
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct CleanroomWorkspace {
    pub(crate) root: PathBuf,
    pub(crate) staged_count: usize,
}

impl Drop for CleanroomWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg_attr(not(test), allow(dead_code))]
impl CleanroomWorkspace {
    pub(crate) fn create(
        source_root: &Path,
        staged_writes: &HashMap<PathBuf, Vec<u8>>,
        deleted_paths: &HashSet<PathBuf>,
    ) -> Result<Self, String> {
        let canon_source =
            fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
        let root = allocate_cleanroom_dir()?;
        let mut guard = Self {
            root,
            staged_count: 0,
        };

        let mut rel_writes: HashMap<PathBuf, &[u8]> = HashMap::with_capacity(staged_writes.len());
        for (k, bytes) in staged_writes {
            let rel = strip_root_flexible(k, source_root, &canon_source).ok_or_else(|| {
                format!(
                    "cleanroom staging error: modified path '{}' is outside verification root '{}'",
                    k.display(),
                    source_root.display()
                )
            })?;
            rel_writes.insert(rel, bytes.as_slice());
        }

        let mut rel_deletes: HashSet<PathBuf> = HashSet::with_capacity(deleted_paths.len());
        for k in deleted_paths {
            let rel = strip_root_flexible(k, source_root, &canon_source).ok_or_else(|| {
                format!(
                    "cleanroom staging error: deleted path '{}' is outside verification root '{}'",
                    k.display(),
                    source_root.display()
                )
            })?;
            rel_deletes.insert(rel);
        }

        mirror_cleanroom_tree(
            &canon_source,
            &canon_source,
            &guard.root,
            &rel_writes,
            &rel_deletes,
        )?;

        let mut staged_count = 0usize;
        for (rel, bytes) in &rel_writes {
            let dst = guard.root.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "cleanroom create_dir_all failed for '{}': {e}",
                        dst.display()
                    )
                })?;
            }
            if dst.exists() {
                let _ = fs::remove_file(&dst);
            }
            fs::write(&dst, bytes)
                .map_err(|e| format!("cleanroom write failed for '{}': {e}", dst.display()))?;
            staged_count += 1;
        }
        guard.staged_count = staged_count;
        Ok(guard)
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn allocate_cleanroom_dir() -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        let shm = Path::new("/dev/shm");
        if shm.is_dir()
            && let Ok(dir) = crate::config::create_private_temp_dir(shm, "localscale_cleanroom")
        {
            return Ok(dir);
        }
    }

    crate::config::create_private_temp_dir(&env::temp_dir(), "localscale_cleanroom")
}

fn strip_root_flexible(path: &Path, raw_root: &Path, canon_root: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(raw_root) {
        return Some(rel.to_path_buf());
    }
    if let Ok(rel) = path.strip_prefix(canon_root) {
        return Some(rel.to_path_buf());
    }
    if let Ok(canon_p) = fs::canonicalize(path)
        && let Ok(rel) = canon_p.strip_prefix(canon_root)
    {
        return Some(rel.to_path_buf());
    }
    let mut suffix_parts = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        suffix_parts.push(cur.file_name()?.to_os_string());
        cur = cur.parent()?;
    }
    let canon_existing = fs::canonicalize(cur).ok()?;
    let mut rel = canon_existing.strip_prefix(canon_root).ok()?.to_path_buf();
    for part in suffix_parts.into_iter().rev() {
        rel.push(part);
    }
    Some(rel)
}

#[cfg_attr(not(test), allow(dead_code))]
fn is_skipped_cleanroom_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".venv"
            | "__pycache__"
            | ".direnv"
            | ".rmeta_out"
            | ".mypy_cache"
            | ".pytest_cache"
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn mirror_cleanroom_tree(
    base_root: &Path,
    cur_src: &Path,
    dst_root: &Path,
    rel_writes: &HashMap<PathBuf, &[u8]>,
    rel_deletes: &HashSet<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur_src)
        .map_err(|e| format!("cleanroom read_dir failed on '{}': {e}", cur_src.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("cleanroom dir entry error: {e}"))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("cleanroom file_type error: {e}"))?;
        let src_path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if file_type.is_dir() {
            if is_skipped_cleanroom_dir(&name_str) {
                continue;
            }
            mirror_cleanroom_tree(base_root, &src_path, dst_root, rel_writes, rel_deletes)?;
        } else if file_type.is_file() {
            let Ok(rel) = src_path.strip_prefix(base_root) else {
                continue;
            };
            let rel_buf = rel.to_path_buf();
            if rel_deletes.contains(&rel_buf) || rel_writes.contains_key(&rel_buf) {
                continue;
            }
            let dst_path = dst_root.join(&rel_buf);
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "cleanroom create_dir_all failed for '{}': {e}",
                        parent.display()
                    )
                })?;
            }
            if fs::hard_link(&src_path, &dst_path).is_err() {
                fs::copy(&src_path, &dst_path).map_err(|e| {
                    format!(
                        "cleanroom copy fallback failed '{}' -> '{}': {e}",
                        src_path.display(),
                        dst_path.display()
                    )
                })?;
            }
        }
    }
    Ok(())
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\\' if in_double && !prev_escape => {
                prev_escape = true;
                continue;
            }
            '"' if !in_single && !prev_escape => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
        prev_escape = false;
    }
    line
}

fn unquote_toml_value(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner.to_string());
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(inner.to_string());
    }
    None
}

pub(crate) fn detect_zero_dep_crate(root: &Path) -> Result<ZeroDepCrateInfo, String> {
    let cargo_toml_path = root.join("Cargo.toml");
    if !cargo_toml_path.is_file() {
        return Err("missing Cargo.toml".to_string());
    }
    if root.join("build.rs").is_file() {
        return Err("has build.rs".to_string());
    }
    let content = fs::read_to_string(&cargo_toml_path)
        .map_err(|e| format!("failed to read Cargo.toml: {e}"))?;

    let mut section = String::new();
    let mut package_name: Option<String> = None;
    let mut edition = "2021".to_string();

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim().to_string();
            if section == "workspace" {
                return Err("workspace manifest not eligible for fast_rmeta".to_string());
            }
            if section.starts_with("dependencies.")
                || section.starts_with("build-dependencies.")
                || section.starts_with("target.")
            {
                return Err(format!("non-empty dependency table [{section}]"));
            }
            continue;
        }

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match section.as_str() {
                "package" => match key {
                    "name" => package_name = unquote_toml_value(val),
                    "edition" => {
                        if let Some(ed) = unquote_toml_value(val) {
                            edition = ed;
                        } else {
                            return Err(
                                "non-literal edition (e.g. workspace inheritance)".to_string()
                            );
                        }
                    }
                    "build" => return Err("custom build script declared".to_string()),
                    _ => {}
                },
                "dependencies" | "build-dependencies" => {
                    return Err(format!("has entry in [{section}]: {key}"));
                }
                _ => {}
            }
        }
    }

    let package_name =
        package_name.ok_or_else(|| "missing package.name in Cargo.toml".to_string())?;
    if !matches!(edition.as_str(), "2015" | "2018" | "2021" | "2024") {
        return Err(format!("unsupported rust edition: {edition}"));
    }
    let has_lib = root.join("src/lib.rs").is_file();
    let has_main = root.join("src/main.rs").is_file();
    if !has_lib && !has_main {
        return Err("neither src/lib.rs nor src/main.rs found".to_string());
    }
    let crate_name = package_name.replace('-', "_");

    Ok(ZeroDepCrateInfo {
        crate_name,
        edition,
        has_lib,
        has_main,
    })
}

fn collect_rust_semantic_entries(
    base: &Path,
    cur: &Path,
    acc: &mut Vec<(String, [u8; 32])>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur).map_err(|e| e.to_string())?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        paths.push(entry.path());
    }
    paths.sort();
    for p in paths {
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default();
            if is_skipped_cleanroom_dir(&name) {
                continue;
            }
            collect_rust_semantic_entries(base, &p, acc)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&p).map_err(|e| e.to_string())?;
            let digest = if p.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Ok(src) = std::str::from_utf8(&bytes)
            {
                let fp = crate::tx_engine::rust_semantic_fingerprint(src);
                let mut tagged = [0u8; 32];
                tagged[..16].copy_from_slice(&fp);
                tagged[16..].copy_from_slice(&fp);
                tagged
            } else {
                sha256(&bytes)
            };
            acc.push((rel, digest));
        }
    }
    Ok(())
}

fn compute_rust_semantic_cache_key(root: &Path, tag: &str) -> Option<[u8; 32]> {
    let cargo_toml = root.join("Cargo.toml");
    if !cargo_toml.is_file() {
        return None;
    }
    let manifest_bytes = fs::read(&cargo_toml).ok()?;
    let mut entries: Vec<(String, [u8; 32])> = Vec::new();
    for subdir in ["src", "tests", "benches", "examples"] {
        let dir = root.join(subdir);
        if dir.is_dir() {
            collect_rust_semantic_entries(root, &dir, &mut entries).ok()?;
        }
    }
    if entries.is_empty() {
        return None;
    }
    let mut buf = Vec::with_capacity(256 + entries.len() * 64);
    buf.extend_from_slice(b"localscale_sem_v1\0");
    buf.extend_from_slice(tag.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&sha256(&manifest_bytes));
    for (rel, digest) in entries {
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&digest);
    }
    Some(sha256(&buf))
}

struct BoundedRustcOutput {
    exit_code: i32,
    stdout: String,
    stdout_truncated: bool,
    stderr: String,
    stderr_truncated: bool,
    timed_out: bool,
}

enum BoundedRustcError {
    Spawn(String),
    Cancelled(String),
    Wait(String),
}

fn append_capped(
    dst: &mut String,
    truncated: &mut bool,
    chunk: &str,
    chunk_trunc: bool,
    max_bytes: usize,
) {
    if chunk_trunc {
        *truncated = true;
    }
    let remaining = max_bytes.saturating_sub(dst.len());
    if chunk.len() <= remaining {
        dst.push_str(chunk);
    } else {
        let mut end = remaining;
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&chunk[..end]);
        *truncated = true;
    }
}

fn run_bounded_rustc(
    mut cmd: Command,
    deadline: Instant,
    ctx: Option<&ExecContext<'_>>,
) -> Result<BoundedRustcOutput, BoundedRustcError> {
    if let Some(c) = ctx
        && c.is_cancelled()
    {
        return Err(BoundedRustcError::Cancelled(c.cancel_reason()));
    }
    if Instant::now() >= deadline {
        return Ok(BoundedRustcOutput {
            exit_code: 124,
            stdout: String::new(),
            stdout_truncated: false,
            stderr: "fast_rmeta timed out before spawning rustc".to_string(),
            stderr_truncated: false,
            timed_out: true,
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| BoundedRustcError::Spawn(format!("failed to spawn rustc: {e}")))?;

    let pid = child.id();
    if let Some(c) = ctx {
        c.set_pgid(pid as i32);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread =
        thread::spawn(move || read_capped(stdout_pipe, MAX_FAST_RMETA_OUTPUT_BYTES));
    let stderr_thread =
        thread::spawn(move || read_capped(stderr_pipe, MAX_FAST_RMETA_OUTPUT_BYTES));

    let mut timed_out = false;
    let exit_code = loop {
        if let Some(c) = ctx
            && c.is_cancelled()
        {
            #[cfg(unix)]
            {
                kill_process_group(pid as i32);
            }
            let _ = child.kill();
            let _ = child.wait();
            c.clear_pgid();
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            return Err(BoundedRustcError::Cancelled(c.cancel_reason()));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    #[cfg(unix)]
                    {
                        kill_process_group(pid as i32);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break 124;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                #[cfg(unix)]
                {
                    kill_process_group(pid as i32);
                }
                let _ = child.kill();
                let _ = child.wait();
                if let Some(c) = ctx {
                    c.clear_pgid();
                }
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(BoundedRustcError::Wait(format!("try_wait failed: {e}")));
            }
        }
    };

    if let Some(c) = ctx {
        c.clear_pgid();
    }
    let (stdout, stdout_truncated) = stdout_thread.join().unwrap_or_default();
    let (stderr, stderr_truncated) = stderr_thread.join().unwrap_or_default();

    Ok(BoundedRustcOutput {
        exit_code,
        stdout,
        stdout_truncated,
        stderr,
        stderr_truncated,
        timed_out,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn run_fast_rmeta(cleanroom_root: &Path) -> FastRmetaOutcome {
    run_fast_rmeta_with_incr(cleanroom_root, None)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn run_fast_rmeta_with_incr(
    cleanroom_root: &Path,
    incr_dir: Option<&Path>,
) -> FastRmetaOutcome {
    match run_fast_rmeta_with_options(
        cleanroom_root,
        incr_dir,
        DEFAULT_FAST_RMETA_TIMEOUT_SECS,
        None,
    ) {
        Ok(outcome) => outcome,
        Err(ToolError::Cancelled(reason)) | Err(ToolError::Message(reason)) => {
            FastRmetaOutcome::Ineligible(reason)
        }
    }
}

fn run_fast_rmeta_with_options(
    cleanroom_root: &Path,
    incr_dir: Option<&Path>,
    timeout_secs: u64,
    ctx: Option<&ExecContext<'_>>,
) -> Result<FastRmetaOutcome, ToolError> {
    if let Some(c) = ctx
        && c.is_cancelled()
    {
        return Err(ToolError::Cancelled(c.cancel_reason()));
    }

    let info = match detect_zero_dep_crate(cleanroom_root) {
        Ok(i) => i,
        Err(reason) => return Ok(FastRmetaOutcome::Ineligible(reason)),
    };

    let sem_key = compute_rust_semantic_cache_key(
        cleanroom_root,
        &format!("fast_rmeta:{}:{}", info.crate_name, info.edition),
    );
    if let Some(key) = sem_key
        && crate::tx_engine::check_semantic_verify_cache(key)
    {
        return Ok(FastRmetaOutcome::Executed(FastRmetaResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            duration_ms: 0,
            timed_out: false,
            stdout_truncated: false,
            stderr_truncated: false,
        }));
    }

    let out_dir = cleanroom_root.join(".rmeta_out");
    if let Err(e) = fs::create_dir_all(&out_dir) {
        return Ok(FastRmetaOutcome::Ineligible(format!(
            "failed to create .rmeta_out: {e}"
        )));
    }

    let start = Instant::now();
    let deadline = start + Duration::from_secs(timeout_secs.max(1));
    let mut combined_stdout = String::new();
    let mut combined_stderr = String::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut timed_out = false;
    let mut last_code = 0;

    let lib_rmeta = out_dir.join(format!("lib{}.rmeta", info.crate_name));
    if info.has_lib {
        let mut cmd = Command::new("rustc");
        cmd.arg("--edition")
            .arg(&info.edition)
            .arg("--crate-name")
            .arg(&info.crate_name)
            .arg("--crate-type")
            .arg("lib")
            .arg("--error-format=json")
            .arg("--emit=metadata");
        if let Some(incr) = incr_dir {
            cmd.arg("-C").arg(format!("incremental={}", incr.display()));
        }
        cmd.arg("-o")
            .arg(&lib_rmeta)
            .arg(cleanroom_root.join("src/lib.rs"))
            .current_dir(cleanroom_root);
        match run_bounded_rustc(cmd, deadline, ctx) {
            Ok(out) => {
                append_capped(
                    &mut combined_stdout,
                    &mut stdout_truncated,
                    &out.stdout,
                    out.stdout_truncated,
                    MAX_FAST_RMETA_OUTPUT_BYTES,
                );
                append_capped(
                    &mut combined_stderr,
                    &mut stderr_truncated,
                    &out.stderr,
                    out.stderr_truncated,
                    MAX_FAST_RMETA_OUTPUT_BYTES,
                );
                last_code = out.exit_code;
                timed_out = out.timed_out;
                if timed_out || last_code != 0 {
                    let _ = fs::remove_dir_all(&out_dir);
                    return Ok(FastRmetaOutcome::Executed(FastRmetaResult {
                        exit_code: last_code,
                        stdout: combined_stdout,
                        stderr: combined_stderr,
                        duration_ms: start.elapsed().as_millis(),
                        timed_out,
                        stdout_truncated,
                        stderr_truncated,
                    }));
                }
            }
            Err(BoundedRustcError::Cancelled(reason)) => {
                let _ = fs::remove_dir_all(&out_dir);
                return Err(ToolError::Cancelled(reason));
            }
            Err(BoundedRustcError::Wait(reason)) => {
                let _ = fs::remove_dir_all(&out_dir);
                return Err(ToolError::Message(reason));
            }
            Err(BoundedRustcError::Spawn(reason)) => {
                let _ = fs::remove_dir_all(&out_dir);
                return Ok(FastRmetaOutcome::Ineligible(reason));
            }
        }
    }

    if info.has_main {
        let bin_rmeta = out_dir.join(format!("{}.rmeta", info.crate_name));
        let mut cmd = Command::new("rustc");
        cmd.arg("--edition")
            .arg(&info.edition)
            .arg("--crate-name")
            .arg(&info.crate_name)
            .arg("--crate-type")
            .arg("bin")
            .arg("--error-format=json")
            .arg("--emit=metadata");
        if let Some(incr) = incr_dir {
            cmd.arg("-C").arg(format!("incremental={}", incr.display()));
        }
        if info.has_lib {
            cmd.arg("--extern")
                .arg(format!("{}={}", info.crate_name, lib_rmeta.display()));
        }
        cmd.arg("-o")
            .arg(&bin_rmeta)
            .arg(cleanroom_root.join("src/main.rs"))
            .current_dir(cleanroom_root);
        match run_bounded_rustc(cmd, deadline, ctx) {
            Ok(out) => {
                append_capped(
                    &mut combined_stdout,
                    &mut stdout_truncated,
                    &out.stdout,
                    out.stdout_truncated,
                    MAX_FAST_RMETA_OUTPUT_BYTES,
                );
                append_capped(
                    &mut combined_stderr,
                    &mut stderr_truncated,
                    &out.stderr,
                    out.stderr_truncated,
                    MAX_FAST_RMETA_OUTPUT_BYTES,
                );
                last_code = out.exit_code;
                timed_out = out.timed_out;
            }
            Err(BoundedRustcError::Cancelled(reason)) => {
                let _ = fs::remove_dir_all(&out_dir);
                return Err(ToolError::Cancelled(reason));
            }
            Err(BoundedRustcError::Wait(reason)) => {
                let _ = fs::remove_dir_all(&out_dir);
                return Err(ToolError::Message(reason));
            }
            Err(BoundedRustcError::Spawn(reason)) => {
                let _ = fs::remove_dir_all(&out_dir);
                return Ok(FastRmetaOutcome::Ineligible(reason));
            }
        }
    }

    let _ = fs::remove_dir_all(&out_dir);
    if !timed_out
        && last_code == 0
        && let Some(key) = sem_key
    {
        crate::tx_engine::record_semantic_verify_pass(key);
    }
    Ok(FastRmetaOutcome::Executed(FastRmetaResult {
        exit_code: last_code,
        stdout: combined_stdout,
        stderr: combined_stderr,
        duration_ms: start.elapsed().as_millis(),
        timed_out,
        stdout_truncated,
        stderr_truncated,
    }))
}

#[derive(Clone, Debug)]
struct EditHunk {
    old_text: String,
    new_text: String,
    replace_all: bool,
}

#[derive(Clone, Debug)]
enum TxOpKind {
    ReplaceSymbol {
        symbol: String,
        new_code: String,
        mode: crate::tx_engine::SymbolPatchMode,
    },
    Edit {
        hunks: Vec<EditHunk>,
    },
    ReplaceLines {
        start_line: usize,
        end_line: usize,
        new_text: String,
    },
    Write {
        content: String,
        create_dirs: bool,
    },
    Delete,
}

#[derive(Clone, Debug)]
struct TxOp {
    index: usize,
    agent_id: Option<String>,
    raw_path: String,
    expected_sha256: Option<String>,
    expected_symbol_sha256: Option<String>,
    lease_token: Option<String>,
    kind: TxOpKind,
}

#[derive(Clone, Debug)]
enum OriginalFileState {
    Existed(Vec<u8>),
    Missing { created_dirs: Vec<PathBuf> },
}

#[derive(Clone, Debug)]
struct LineAttribution {
    op_index: usize,
    agent_id: Option<String>,
    raw_path: String,
    canon_path: PathBuf,
    new_start_line: usize,
    new_end_line: usize,
}

#[derive(Clone, Debug)]
enum PlannedAction {
    Write { bytes: Vec<u8>, create_dirs: bool },
    Delete,
}

struct FilePlan {
    raw_path: String,
    canon_path: PathBuf,
    old_sha256: Option<String>,
    new_sha256: Option<String>,
    lines_before: usize,
    lines_after: usize,
    action: PlannedAction,
    original: OriginalFileState,
}

struct TxPlan {
    files: Vec<FilePlan>,
    attributions: Vec<LineAttribution>,
}

struct VerifyOutcome {
    exit_code: Option<i32>,
    timed_out: bool,
    elapsed_ms: u64,
    stdout: String,
    stdout_truncated: bool,
    stderr: String,
    stderr_truncated: bool,
}

#[derive(Clone, Debug)]
struct DiagnosticLoc {
    path: String,
    line: usize,
    message: String,
}

#[derive(Clone, Debug)]
struct SpanReplacement {
    op_index: usize,
    agent_id: Option<String>,
    start_byte: usize,
    end_byte: usize,
    replacement: String,
}

struct ParsedTxRequest {
    ops: Vec<TxOp>,
    verify_command: Option<String>,
    verify_cwd: String,
    verify_timeout_secs: u64,
    isolation: TxIsolation,
    fast_rmeta: bool,
    isolate_cargo_target: bool,
    rollback_on_failure: bool,
    partial_promote: bool,
    dry_run: bool,
    lease_token: Option<String>,
    release_lease_on_commit: bool,
    invariants: Vec<crate::unsat::ConstraintAtom>,
    what_if: Vec<crate::unsat::ConstraintAtom>,
}

struct QuarantinedOp {
    index: usize,
    agent_id: Option<String>,
    raw_path: String,
    reasons: Vec<String>,
}

fn str_prop(description: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("string")),
        ("description", JsonValue::str(description)),
    ])
}

fn bool_prop(description: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("boolean")),
        ("description", JsonValue::str(description)),
    ])
}

fn int_prop(description: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("integer")),
        ("description", JsonValue::str(description)),
    ])
}

pub(crate) fn apply_transaction_tool_def() -> JsonValue {
    let hunk_item = JsonValue::object(vec![
        ("type", JsonValue::str("object")),
        (
            "properties",
            JsonValue::object(vec![
                ("old_text", str_prop("Exact text to search for")),
                ("new_text", str_prop("Replacement text")),
                (
                    "replace_all",
                    bool_prop("Replace all occurrences instead of requiring a unique match"),
                ),
            ]),
        ),
        (
            "required",
            JsonValue::Array(vec![JsonValue::str("old_text"), JsonValue::str("new_text")]),
        ),
        ("additionalProperties", JsonValue::Bool(false)),
    ]);

    let op_item = JsonValue::object(vec![
        ("type", JsonValue::str("object")),
        (
            "properties",
            JsonValue::object(vec![
                (
                    "op",
                    JsonValue::object(vec![
                        ("type", JsonValue::str("string")),
                        (
                            "enum",
                            JsonValue::Array(vec![
                                JsonValue::str("replace_symbol"),
                                JsonValue::str("insert_after_symbol"),
                                JsonValue::str("insert_before_symbol"),
                                JsonValue::str("edit"),
                                JsonValue::str("replace_lines"),
                                JsonValue::str("write"),
                                JsonValue::str("delete"),
                            ]),
                        ),
                        ("description", JsonValue::str("Operation kind")),
                    ]),
                ),
                (
                    "path",
                    str_prop("Relative path inside a writable workspace mount"),
                ),
                (
                    "symbol",
                    str_prop("Symbol name for replace_symbol (e.g. 'foo' or 'Type::method')"),
                ),
                (
                    "new_code",
                    str_prop("Full replacement code for replace_symbol (including attributes)"),
                ),
                (
                    "old_text",
                    str_prop("Exact text to match (single edit mode)"),
                ),
                (
                    "new_text",
                    str_prop("Replacement text (edit or replace_lines)"),
                ),
                (
                    "replace_all",
                    bool_prop("Replace all occurrences in single edit mode (default: false)"),
                ),
                (
                    "edits",
                    JsonValue::object(vec![
                        ("type", JsonValue::str("array")),
                        (
                            "description",
                            JsonValue::str(
                                "Atomic list of {old_text, new_text, replace_all?} hunks",
                            ),
                        ),
                        ("items", hunk_item),
                    ]),
                ),
                (
                    "start_line",
                    int_prop("1-based inclusive start line for replace_lines"),
                ),
                (
                    "end_line",
                    int_prop("1-based inclusive end line for replace_lines"),
                ),
                ("content", str_prop("Full file content for write")),
                (
                    "create_dirs",
                    bool_prop("Create missing parent directories for write (default: true)"),
                ),
                (
                    "expected_sha256",
                    str_prop(
                        "Optional file-level CAS precondition: full or >=6-hex prefix SHA-256 digest",
                    ),
                ),
                (
                    "expected_symbol_sha256",
                    str_prop(
                        "Optional symbol-level CAS precondition (from outline_symbols/pack_context): allows concurrent sequential commits on disjoint symbols in the same file without spurious file-SHA conflicts",
                    ),
                ),
                (
                    "agent_id",
                    str_prop("Optional subagent label used in fault-isolation reports"),
                ),
                (
                    "lease_token",
                    str_prop(
                        "Optional per-operation capability lease_token from claim_scope (overrides top-level lease_token)",
                    ),
                ),
            ]),
        ),
        (
            "required",
            JsonValue::Array(vec![JsonValue::str("op"), JsonValue::str("path")]),
        ),
        ("additionalProperties", JsonValue::Bool(false)),
    ]);

    JsonValue::object(vec![
        ("name", JsonValue::str("apply_transaction")),
        (
            "description",
            JsonValue::str(
                "Apply 1..64 multi-file or parallel same-file symbol edits atomically in 1 RTT, optionally running a verification command with automatic rollback or partial promotion (fault isolation).",
            ),
        ),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "operations",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "List of 1..64 transactional file/symbol operations",
                                    ),
                                ),
                                ("minItems", JsonValue::int(1)),
                                ("maxItems", JsonValue::int(MAX_TX_OPERATIONS as i64)),
                                ("items", op_item),
                            ]),
                        ),
                        (
                            "verify_command",
                            str_prop(
                                "Optional shell command run after applying changes (e.g. 'cargo check --all-targets'; disabled under --no-exec)",
                            ),
                        ),
                        (
                            "verify_cwd",
                            str_prop("Working directory for verify_command (default: '.')"),
                        ),
                        (
                            "verify_timeout_secs",
                            int_prop("Timeout in seconds for verify_command"),
                        ),
                        (
                            "isolation",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "enum",
                                    JsonValue::Array(vec![
                                        JsonValue::str("in_place"),
                                        JsonValue::str("cleanroom"),
                                    ]),
                                ),
                                ("default", JsonValue::str("in_place")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Verification isolation mode: 'in_place' (default) or 'cleanroom' (stages hardlinks + edits in /dev/shm or temp_dir so live workspace files are untouched until verification succeeds).",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "fast_rmeta",
                            bool_prop(
                                "For zero-dependency Rust crates, run direct 'rustc --emit=metadata' without Cargo lock contention (auto-falls back to verify_command or 'cargo check --offline' if ineligible; default: false)",
                            ),
                        ),
                        (
                            "isolate_cargo_target",
                            bool_prop(
                                "Inject an isolated CARGO_TARGET_DIR to avoid cargo build-dir lock contention (default: false)",
                            ),
                        ),
                        (
                            "rollback_on_failure",
                            bool_prop(
                                "Restore all files to exact pre-transaction bytes if verification fails (default: true)",
                            ),
                        ),
                        (
                            "partial_promote",
                            bool_prop(
                                "On verification failure with multiple ops, quarantine blamed ops by compiler diagnostic line and re-verify healthy subset (default: false)",
                            ),
                        ),
                        (
                            "dry_run",
                            bool_prop(
                                "Validate paths, CAS, symbol matches, and in-memory merge without writing to disk (default: false)",
                            ),
                        ),
                        (
                            "lease_token",
                            str_prop(
                                "Optional capability lease_token from claim_scope applied to operations that omit per-operation lease_token",
                            ),
                        ),
                        (
                            "release_lease_on_commit",
                            bool_prop(
                                "Release provided lease_token(s) automatically once the transaction commits (kept on dry_run or rollback; default: false)",
                            ),
                        ),
                        (
                            "patch_text",
                            str_prop(
                                "Optional pure-text Blitz patch blocks (`@replace <path>::<symbol> ... @end`, `@insert_after`, `@insert_before`, `@new_file`) compiled into transaction operations",
                            ),
                        ),
                        (
                            "invariants",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "maxItems",
                                    JsonValue::int(crate::unsat::MAX_USER_CONSTRAINTS as i64),
                                ),
                                (
                                    "items",
                                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                                ),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional pre-wave integer/interval/difference-logic invariants (e.g., 'RING_BYTES in 64..=4096', 'HEAD + 8 <= TAIL') checked on post-edit code BEFORE touching disk or spawning rustc; aborts fail-closed with Minimal Unsatisfiable Core (MUS) if UNSAT.",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "what_if",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "maxItems",
                                    JsonValue::int(crate::unsat::MAX_USER_CONSTRAINTS as i64),
                                ),
                                (
                                    "items",
                                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                                ),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional counterfactual constant overrides or assumptions paired with invariants.",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "verify_mux_candidates",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional 1..32 Rust candidates `[{name, code}]` verified together in a single `rustc --emit=metadata` pass (multiplexed super-crate check; makes `operations` optional).",
                                    ),
                                ),
                                (
                                    "items",
                                    JsonValue::object(vec![
                                        ("type", JsonValue::str("object")),
                                        (
                                            "properties",
                                            JsonValue::object(vec![
                                                ("name", str_prop("Candidate identifier")),
                                                ("code", str_prop("Rust candidate module source")),
                                            ]),
                                        ),
                                        (
                                            "required",
                                            JsonValue::Array(vec![
                                                JsonValue::str("name"),
                                                JsonValue::str("code"),
                                            ]),
                                        ),
                                        ("additionalProperties", JsonValue::Bool(false)),
                                    ]),
                                ),
                            ]),
                        ),
                    ]),
                ),
                ("required", JsonValue::Array(vec![])),
                ("additionalProperties", JsonValue::Bool(false)),
            ]),
        ),
    ])
}

fn collect_target_paths_for_lock(
    config: &Config,
    req: &ParsedTxRequest,
    verify_cwd: Option<&Path>,
    has_in_place_verify: bool,
) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(req.ops.len() + 1);
    for op in &req.ops {
        let p = resolve_config_real_path(config, &op.raw_path, false)
            .or_else(|_| resolve_config_path_no_follow(config, &op.raw_path))
            .unwrap_or_else(|_| PathBuf::from(&op.raw_path));
        paths.push(p);
    }
    if has_in_place_verify
        && req.isolation == TxIsolation::InPlace
        && let Some(cwd) = verify_cwd
    {
        paths.push(cwd.to_path_buf());
    }
    paths
}

fn try_handle_verify_mux(args: &JsonValue, config: &Config) -> Result<Option<String>, ToolError> {
    let Some(mux_val) = args.get("verify_mux_candidates") else {
        return Ok(None);
    };
    if matches!(mux_val, JsonValue::Null) {
        return Ok(None);
    }
    if !config.allow_exec {
        return Err(ToolError::Message(
            "verify_mux_candidates is disabled by --no-exec".to_string(),
        ));
    }
    let arr = match mux_val {
        JsonValue::Array(a) => a,
        _ => {
            return Err(ToolError::Message(
                "verify_mux_candidates must be an array of {name, code}".to_string(),
            ));
        }
    };
    let mut candidates = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let name = item
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::Message(format!(
                    "verify_mux_candidates[{idx}] missing required string: name"
                ))
            })?;
        let code = item
            .get("code")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::Message(format!(
                    "verify_mux_candidates[{idx}] missing required string: code"
                ))
            })?;
        candidates.push((name.to_string(), code.to_string()));
    }

    let timeout_secs = args
        .get("verify_timeout_secs")
        .and_then(JsonValue::as_u64)
        .unwrap_or(config.default_timeout_secs)
        .clamp(1, config.max_timeout_secs.max(1));

    let raw_cwd = args
        .get("verify_cwd")
        .and_then(JsonValue::as_str)
        .unwrap_or(".");
    let edition = resolve_command_cwd(config, raw_cwd)
        .ok()
        .and_then(|cwd| detect_zero_dep_crate(&cwd).ok().map(|i| i.edition))
        .unwrap_or_else(|| "2024".to_string());

    let results = crate::tx_engine::run_verify_mux(&candidates, &edition, timeout_secs)
        .map_err(ToolError::Message)?;
    let passed_count = results.iter().filter(|r| r.passed).count();
    let mut out = format!(
        "status: verify_mux\ncandidates: {}\npassed: {}\nfailed: {}\n",
        results.len(),
        passed_count,
        results.len().saturating_sub(passed_count)
    );
    for r in &results {
        if r.passed {
            out.push_str(&format!("- [PASS] {}\n", r.name));
        } else {
            out.push_str(&format!(
                "- [FAIL] {} ({} diagnostic(s))\n",
                r.name,
                r.diagnostics.len()
            ));
            for d in &r.diagnostics {
                out.push_str(&format!("  diag: {d}\n"));
            }
        }
    }
    Ok(Some(out))
}

pub(crate) fn tool_apply_transaction_ctx(
    args: &JsonValue,
    config: &Config,
    tasks: Option<&Arc<TaskManager>>,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }

    let has_ops = args
        .get("operations")
        .is_some_and(|v| !matches!(v, JsonValue::Null));
    let has_patch = args
        .get("patch_text")
        .and_then(JsonValue::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !has_ops
        && !has_patch
        && let Some(mux_report) = try_handle_verify_mux(args, config)?
    {
        return Ok(mux_report);
    }

    let req = parse_request(args, config).map_err(ToolError::Message)?;
    let effective_verify = match req.verify_command.as_deref() {
        Some(cmd) => Some(cmd),
        None if req.fast_rmeta => Some("auto_rust"),
        None => None,
    };

    if effective_verify.is_some() && !config.allow_exec {
        return Err(ToolError::Message(
            "verify_command is disabled by --no-exec".to_string(),
        ));
    }

    let verify_cwd = if effective_verify.is_some() {
        Some(resolve_command_cwd(config, &req.verify_cwd).map_err(ToolError::Message)?)
    } else {
        None
    };

    if req.dry_run {
        let plan = synthesize_plan(config, &req.ops, req.lease_token.as_deref())
            .map_err(ToolError::Message)?;
        let unsat_note = enforce_pre_wave_unsat_gate(config, &req, &plan)?;
        let mut out = format_dry_run_report(&plan, &req.ops);
        if let Some(sec) = unsat_note {
            out.push('\n');
            out.push_str(&sec);
        }
        return Ok(out);
    }

    let lock_paths = collect_target_paths_for_lock(
        config,
        &req,
        verify_cwd.as_deref(),
        effective_verify.is_some(),
    );
    let _guard = crate::tx_engine::acquire_path_locks(&lock_paths);

    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }

    if req.isolation == TxIsolation::Cleanroom {
        return execute_cleanroom_transaction(
            &req,
            effective_verify,
            verify_cwd.as_deref(),
            config,
            tasks,
            ctx,
        );
    }

    let mut plan = synthesize_plan(config, &req.ops, req.lease_token.as_deref())
        .map_err(ToolError::Message)?;
    let unsat_note = enforce_pre_wave_unsat_gate(config, &req, &plan)?;
    apply_plan(&mut plan).map_err(|err| {
        let rb_err = rollback_plan(&plan);
        let suffix = match rb_err {
            Ok(()) => " (rolled back cleanly)".to_string(),
            Err(e) => format!(" (rollback errors: {e})"),
        };
        ToolError::Message(format!("apply failed: {err}{suffix}"))
    })?;

    let Some(verify_cmd) = effective_verify else {
        let _ = release_committed_leases(config, &req, &req.ops, &BTreeSet::new());
        let mut out = format_commit_report(&plan, None, &[]);
        if let Some(sec) = unsat_note {
            out.push('\n');
            out.push_str(&sec);
        }
        return Ok(out);
    };
    let cwd = verify_cwd
        .as_deref()
        .ok_or_else(|| ToolError::Message("internal error: missing verify_cwd".to_string()))?;

    let outcome = match run_verify_with_fast_rmeta(
        verify_cmd,
        &req.verify_cwd,
        cwd,
        cwd,
        config,
        tasks,
        req.verify_timeout_secs,
        req.isolate_cargo_target,
        req.fast_rmeta,
        None,
        &[],
        ctx,
    ) {
        Ok(o) => o,
        Err(ToolError::Cancelled(reason)) => {
            if req.rollback_on_failure {
                let _ = rollback_plan(&plan);
            }
            return Err(ToolError::Cancelled(reason));
        }
        Err(ToolError::Message(msg)) => {
            if req.rollback_on_failure {
                let _ = rollback_plan(&plan);
            }
            return Err(ToolError::Message(msg));
        }
    };

    if is_verify_success(&outcome) {
        notify_mtp_oracle_verified(config, &req.ops);
        let _ = release_committed_leases(config, &req, &req.ops, &BTreeSet::new());
        let mut out = format_commit_report(&plan, Some(&outcome), &[]);
        if let Some(sec) = unsat_note {
            out.push('\n');
            out.push_str(&sec);
        }
        return Ok(out);
    }

    let diagnostics = parse_diagnostics(&outcome.stdout, &outcome.stderr, cwd);
    let culprits = find_culprit_ops(&diagnostics, &plan.attributions);
    notify_mtp_oracle_quarantined(config, &req.ops, &culprits);

    if req.partial_promote
        && req.ops.len() > 1
        && let Some(promoted_report) = try_partial_promote(
            config,
            tasks,
            &req,
            &plan,
            &outcome,
            &diagnostics,
            &culprits,
            verify_cmd,
            cwd,
            ctx,
        )?
    {
        return Ok(promoted_report);
    }

    let rolled_back = if req.rollback_on_failure {
        match rollback_plan(&plan) {
            Ok(()) => "rolled_back: true".to_string(),
            Err(e) => format!("rolled_back: false (rollback_error: {e})"),
        }
    } else {
        "rolled_back: false (rollback_on_failure=false)".to_string()
    };

    Err(ToolError::Message(format_failure_report(
        "verify_failed",
        &rolled_back,
        &outcome,
        &diagnostics,
        &culprits,
        &plan.attributions,
        None,
        &[cwd],
        Some(&plan),
    )))
}

#[allow(clippy::too_many_arguments)]
fn try_partial_promote(
    config: &Config,
    tasks: Option<&Arc<TaskManager>>,
    req: &ParsedTxRequest,
    pass1_plan: &TxPlan,
    pass1_outcome: &VerifyOutcome,
    pass1_diags: &[DiagnosticLoc],
    culprits: &BTreeSet<usize>,
    verify_cmd: &str,
    cwd: &Path,
    ctx: &mut ExecContext<'_>,
) -> Result<Option<String>, ToolError> {
    if culprits.is_empty() || culprits.len() >= req.ops.len() {
        return Ok(None);
    }

    if let Err(e) = rollback_plan(pass1_plan) {
        return Err(ToolError::Message(format!(
            "partial_promote aborted: Pass 1 rollback failed: {e}"
        )));
    }

    let healthy_ops: Vec<TxOp> = req
        .ops
        .iter()
        .filter(|op| !culprits.contains(&op.index))
        .cloned()
        .collect();

    let mut pass2_plan = match synthesize_plan(config, &healthy_ops, req.lease_token.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            return Err(ToolError::Message(format_failure_report(
                "partial_promote_pass2_synthesis_failed",
                "rolled_back: true",
                pass1_outcome,
                pass1_diags,
                culprits,
                &pass1_plan.attributions,
                Some(&format!("Pass 2 synthesis failed: {e}")),
                &[cwd],
                Some(pass1_plan),
            )));
        }
    };

    if let Err(e) = apply_plan(&mut pass2_plan) {
        let _ = rollback_plan(&pass2_plan);
        return Err(ToolError::Message(format_failure_report(
            "partial_promote_pass2_apply_failed",
            "rolled_back: true",
            pass1_outcome,
            pass1_diags,
            culprits,
            &pass1_plan.attributions,
            Some(&format!("Pass 2 apply failed: {e}")),
            &[cwd],
            Some(pass1_plan),
        )));
    }

    let pass2_outcome = match run_verify_with_fast_rmeta(
        verify_cmd,
        &req.verify_cwd,
        cwd,
        cwd,
        config,
        tasks,
        req.verify_timeout_secs,
        req.isolate_cargo_target,
        req.fast_rmeta,
        None,
        &[],
        ctx,
    ) {
        Ok(o) => o,
        Err(e) => {
            let _ = rollback_plan(&pass2_plan);
            return Err(e);
        }
    };

    if is_verify_success(&pass2_outcome) {
        notify_mtp_oracle_verified(config, &healthy_ops);
        let _ = release_committed_leases(config, req, &healthy_ops, culprits);
        let quarantined: Vec<QuarantinedOp> = culprits
            .iter()
            .filter_map(|idx| req.ops.iter().find(|op| op.index == *idx))
            .map(|op| {
                let reasons =
                    collect_op_diagnostics(op.index, pass1_diags, &pass1_plan.attributions);
                QuarantinedOp {
                    index: op.index,
                    agent_id: op.agent_id.clone(),
                    raw_path: op.raw_path.clone(),
                    reasons,
                }
            })
            .collect();
        return Ok(Some(format_commit_report(
            &pass2_plan,
            Some(&pass2_outcome),
            &quarantined,
        )));
    }

    let rb_status = match rollback_plan(&pass2_plan) {
        Ok(()) => "rolled_back: true",
        Err(e) => {
            return Err(ToolError::Message(format!(
                "partial_promote Pass 2 failed and rollback errored: {e}"
            )));
        }
    };

    Err(ToolError::Message(format_failure_report(
        "partial_promote_pass2_failed",
        rb_status,
        &pass2_outcome,
        pass1_diags,
        culprits,
        &pass1_plan.attributions,
        Some("Pass 2 verification also failed; all changes rolled back"),
        &[cwd],
        Some(&pass2_plan),
    )))
}

fn parse_request(args: &JsonValue, config: &Config) -> Result<ParsedTxRequest, String> {
    let mut ops = Vec::new();

    match args.get("operations") {
        None | Some(JsonValue::Null) => {}
        Some(JsonValue::Array(ops_arr)) => {
            if ops_arr.is_empty() && args.get("patch_text").is_none() {
                return Err("operations array must contain at least 1 operation".to_string());
            }
            for item in ops_arr {
                let idx = ops.len();
                ops.push(parse_op(idx, item)?);
            }
        }
        Some(_) => return Err("operations must be an array".to_string()),
    }

    match args.get("patch_text") {
        None | Some(JsonValue::Null) => {}
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "patch_text must be a string".to_string())?;
            if !s.trim().is_empty() {
                let blocks = crate::tx_engine::parse_blitz_patch_text(s)?;
                for block in blocks {
                    let idx = ops.len();
                    let kind = match block.mode {
                        crate::tx_engine::BlitzBlockMode::ReplaceSymbol => {
                            let sym = block.symbol.ok_or_else(|| {
                                format!("patch_text block[{idx}] (@replace) missing symbol")
                            })?;
                            TxOpKind::ReplaceSymbol {
                                symbol: sym,
                                new_code: block.content,
                                mode: crate::tx_engine::SymbolPatchMode::Replace,
                            }
                        }
                        crate::tx_engine::BlitzBlockMode::InsertAfterSymbol => {
                            let sym = block.symbol.ok_or_else(|| {
                                format!("patch_text block[{idx}] (@insert_after) missing symbol")
                            })?;
                            TxOpKind::ReplaceSymbol {
                                symbol: sym,
                                new_code: block.content,
                                mode: crate::tx_engine::SymbolPatchMode::InsertAfter,
                            }
                        }
                        crate::tx_engine::BlitzBlockMode::InsertBeforeSymbol => {
                            let sym = block.symbol.ok_or_else(|| {
                                format!("patch_text block[{idx}] (@insert_before) missing symbol")
                            })?;
                            TxOpKind::ReplaceSymbol {
                                symbol: sym,
                                new_code: block.content,
                                mode: crate::tx_engine::SymbolPatchMode::InsertBefore,
                            }
                        }
                        crate::tx_engine::BlitzBlockMode::NewFile => TxOpKind::Write {
                            content: block.content,
                            create_dirs: true,
                        },
                    };
                    ops.push(TxOp {
                        index: idx,
                        agent_id: None,
                        raw_path: block.path,
                        expected_sha256: None,
                        expected_symbol_sha256: None,
                        lease_token: None,
                        kind,
                    });
                }
            }
        }
    }

    if ops.is_empty() {
        return Err("missing required argument: operations (or patch_text)".to_string());
    }
    if ops.len() > MAX_TX_OPERATIONS {
        return Err(format!(
            "operations array exceeds maximum of {MAX_TX_OPERATIONS} items (got {})",
            ops.len()
        ));
    }

    let verify_command = match args.get("verify_command") {
        Some(JsonValue::Null) | None => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "verify_command must be a string".to_string())?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    };

    let verify_cwd = args
        .get("verify_cwd")
        .and_then(JsonValue::as_str)
        .unwrap_or(".")
        .to_string();

    let verify_timeout_secs = args
        .get("verify_timeout_secs")
        .and_then(JsonValue::as_u64)
        .unwrap_or(config.default_timeout_secs)
        .clamp(1, config.max_timeout_secs.max(1));

    let isolation = match args.get("isolation") {
        None | Some(JsonValue::Null) => TxIsolation::InPlace,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                "isolation must be a string ('in_place' or 'cleanroom')".to_string()
            })?;
            TxIsolation::parse(Some(s))?
        }
    };
    let fast_rmeta = args
        .get("fast_rmeta")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let isolate_cargo_target = args
        .get("isolate_cargo_target")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let rollback_on_failure = args
        .get("rollback_on_failure")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let partial_promote = args
        .get("partial_promote")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let lease_token = args
        .get("lease_token")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let release_lease_on_commit = args
        .get("release_lease_on_commit")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let invariants = crate::unsat::parse_json_constraint_array(
        args.get("invariants"),
        "invariants",
        "invariant",
        crate::unsat::AtomPriority::UserInvariant,
    )?;
    let what_if = crate::unsat::parse_json_constraint_array(
        args.get("what_if"),
        "what_if",
        "what_if",
        crate::unsat::AtomPriority::UserWhatIf,
    )?;

    Ok(ParsedTxRequest {
        ops,
        verify_command,
        verify_cwd,
        verify_timeout_secs,
        isolation,
        fast_rmeta,
        isolate_cargo_target,
        rollback_on_failure,
        partial_promote,
        dry_run,
        lease_token,
        release_lease_on_commit,
        invariants,
        what_if,
    })
}

fn enforce_pre_wave_unsat_gate(
    config: &Config,
    req: &ParsedTxRequest,
    plan: &TxPlan,
) -> Result<Option<String>, ToolError> {
    if req.invariants.is_empty() && req.what_if.is_empty() {
        return Ok(None);
    }

    let mut referenced = BTreeSet::new();
    for a in &req.what_if {
        a.collect_referenced_names(&mut referenced);
    }
    for a in &req.invariants {
        a.collect_referenced_names(&mut referenced);
    }
    let leaf_needles: Vec<String> = referenced
        .iter()
        .map(|s| s.rsplit_once("::").map(|(_, l)| l).unwrap_or(s).to_owned())
        .collect();

    let mut planned_canon: HashSet<PathBuf> = HashSet::with_capacity(plan.files.len());
    let mut consts = Vec::new();
    let mut scan_roots: BTreeSet<PathBuf> = BTreeSet::new();

    for f in &plan.files {
        planned_canon.insert(f.canon_path.clone());
        if let Some(m) = config.matching_mount(&f.canon_path) {
            let mount_canon = fs::canonicalize(&m.path).unwrap_or_else(|_| m.path.clone());
            let mut probe = f.canon_path.parent().unwrap_or(&f.canon_path);
            let mut chosen = mount_canon.clone();
            loop {
                if probe.join(".git").exists() || probe.join("Cargo.toml").is_file() {
                    chosen = probe.to_path_buf();
                    break;
                }
                if probe == mount_canon {
                    break;
                }
                let Some(p) = probe.parent() else {
                    break;
                };
                probe = p;
            }
            scan_roots.insert(chosen);
        }

        if let PlannedAction::Write { bytes, .. } = &f.action
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            let lang = detect_source_lang(Path::new(&f.raw_path));
            let norm_rel = f.raw_path.replace('\\', "/");
            let clean_rel = norm_rel.trim_start_matches("./");
            consts.extend(crate::unsat::extract_workspace_scalar_constants(
                text,
                lang,
                clean_rel,
                crate::unsat::AtomPriority::Extracted,
            ));
        }
    }

    const MAX_BG_SCAN: usize = 2_000;
    const MAX_BG_FILE_BYTES: u64 = 1024 * 1024;
    for root in &scan_roots {
        let mut raw_files = Vec::new();
        crate::tools::collect_workspace_files(root, root, false, &mut raw_files, MAX_BG_SCAN);
        for (_rel_in_root, abs_path) in raw_files {
            let canon = fs::canonicalize(&abs_path).unwrap_or_else(|_| abs_path.clone());
            if planned_canon.contains(&canon) {
                continue;
            }
            let lang = detect_source_lang(&canon);
            if !matches!(
                lang,
                SourceLang::Rust
                    | SourceLang::CudaCpp
                    | SourceLang::TypeScript
                    | SourceLang::Python
                    | SourceLang::Go
            ) {
                continue;
            }
            let Ok(meta) = fs::metadata(&canon) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_BG_FILE_BYTES {
                continue;
            }
            let Ok(content) = fs::read_to_string(&canon) else {
                continue;
            };
            if !leaf_needles.iter().any(|n| content.contains(n)) {
                continue;
            }
            let display_rel = if let Some(m) = config.matching_mount(&canon) {
                let mc = fs::canonicalize(&m.path).unwrap_or_else(|_| m.path.clone());
                let rel = canon
                    .strip_prefix(&mc)
                    .unwrap_or(&canon)
                    .to_string_lossy()
                    .replace('\\', "/");
                if config.is_virtual_multi_root() {
                    format!("{}/{rel}", m.name)
                } else {
                    rel
                }
            } else {
                canon.to_string_lossy().replace('\\', "/")
            };
            consts.extend(crate::unsat::extract_workspace_scalar_constants(
                &content,
                lang,
                &display_rel,
                crate::unsat::AtomPriority::Background,
            ));
        }
    }

    let atoms = crate::unsat::assemble_pre_wave_atoms(&consts, &req.what_if, &req.invariants);
    let report = crate::unsat::solve_constraints(&atoms);
    let rendered = crate::unsat::format_unsat_report(&report);
    if !report.sat {
        return Err(ToolError::Message(format!(
            "status: unsat_rejected\nrolled_back: true (pre-wave gate: disk untouched)\n{rendered}"
        )));
    }
    Ok(Some(rendered))
}

fn rel_path_for_oracle(config: &Config, raw_path: &str) -> String {
    if let Ok(resolved) = resolve_config_real_path(config, raw_path, false)
        && let Some(m) = config.matching_mount(&resolved)
        && let Ok(rel) = resolved.strip_prefix(&m.path)
    {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if config.is_virtual_multi_root() {
            return format!("{}/{rel_s}", m.name);
        }
        return rel_s;
    }
    raw_path.replace('\\', "/")
}

fn op_symbol_and_identifiers(op: &TxOp) -> (Option<&str>, Vec<String>) {
    let lang = detect_source_lang(Path::new(&op.raw_path));
    match &op.kind {
        TxOpKind::ReplaceSymbol {
            symbol, new_code, ..
        } => (
            Some(symbol.as_str()),
            crate::mtp::extract_identifiers(new_code, lang),
        ),
        TxOpKind::ReplaceLines { new_text, .. } => {
            (None, crate::mtp::extract_identifiers(new_text, lang))
        }
        TxOpKind::Edit { hunks } => {
            let mut combined = String::new();
            for h in hunks {
                combined.push_str(&h.new_text);
                combined.push('\n');
            }
            (None, crate::mtp::extract_identifiers(&combined, lang))
        }
        TxOpKind::Write { content, .. } => (None, crate::mtp::extract_identifiers(content, lang)),
        TxOpKind::Delete => (None, Vec::new()),
    }
}

fn op_code_snippet(op: &TxOp) -> Option<(SourceLang, String)> {
    let lang = detect_source_lang(Path::new(&op.raw_path));
    match &op.kind {
        TxOpKind::ReplaceSymbol { new_code, .. } => Some((lang, new_code.clone())),
        TxOpKind::ReplaceLines { new_text, .. } => Some((lang, new_text.clone())),
        TxOpKind::Edit { hunks } => {
            let mut combined = String::new();
            for h in hunks {
                combined.push_str(&h.new_text);
                combined.push('\n');
            }
            Some((lang, combined))
        }
        TxOpKind::Write { content, .. } => Some((lang, content.clone())),
        TxOpKind::Delete => None,
    }
}

fn notify_mtp_oracle_verified(config: &Config, committed_ops: &[TxOp]) {
    for op in committed_ops {
        if matches!(op.kind, TxOpKind::Delete) {
            continue;
        }
        let rel = rel_path_for_oracle(config, &op.raw_path);
        let (sym, idents) = op_symbol_and_identifiers(op);
        crate::mtp::record_verified_commit(
            &config.root,
            config.state_dir.as_deref(),
            &rel,
            sym,
            &idents,
        );
        if let Some((lang, code)) = op_code_snippet(op) {
            crate::mtp::rehabilitate_verified_code_patterns(
                &config.root,
                config.state_dir.as_deref(),
                &code,
                lang,
            );
        }
    }
}

fn notify_mtp_oracle_quarantined(config: &Config, ops: &[TxOp], culprits: &BTreeSet<usize>) {
    if !culprits.is_empty() {
        for op in ops {
            if culprits.contains(&op.index) && !matches!(op.kind, TxOpKind::Delete) {
                let rel = rel_path_for_oracle(config, &op.raw_path);
                let (sym, idents) = op_symbol_and_identifiers(op);
                crate::mtp::record_quarantined_span(
                    &config.root,
                    config.state_dir.as_deref(),
                    &rel,
                    sym,
                    &idents,
                );
                if let Some((lang, code)) = op_code_snippet(op) {
                    crate::mtp::record_quarantined_code_patterns(
                        &config.root,
                        config.state_dir.as_deref(),
                        &rel,
                        sym,
                        &code,
                        lang,
                    );
                }
            }
        }
    } else if ops.len() == 1 && !matches!(ops[0].kind, TxOpKind::Delete) {
        let rel = rel_path_for_oracle(config, &ops[0].raw_path);
        let (sym, idents) = op_symbol_and_identifiers(&ops[0]);
        crate::mtp::record_quarantined_span(
            &config.root,
            config.state_dir.as_deref(),
            &rel,
            sym,
            &idents,
        );
        if let Some((lang, code)) = op_code_snippet(&ops[0]) {
            crate::mtp::record_quarantined_code_patterns(
                &config.root,
                config.state_dir.as_deref(),
                &rel,
                sym,
                &code,
                lang,
            );
        }
    }
}

fn release_committed_leases(
    config: &Config,
    req: &ParsedTxRequest,
    committed_ops: &[TxOp],
    culprits: &BTreeSet<usize>,
) -> usize {
    if !req.release_lease_on_commit {
        return 0;
    }
    let is_full_commit = culprits.is_empty();
    let culprit_tokens: BTreeSet<&str> = req
        .ops
        .iter()
        .filter(|op| culprits.contains(&op.index))
        .filter_map(|op| op.lease_token.as_deref())
        .collect();
    let mut seen = BTreeSet::new();
    let mut released = 0usize;
    for op in committed_ops {
        if let Some(tok) = op.lease_token.as_deref()
            && !culprit_tokens.contains(tok)
            && seen.insert(tok)
            && let Ok(n) = config.ownership.release_token(tok)
        {
            released += n;
        }
    }
    if is_full_commit
        && let Some(tok) = req.lease_token.as_deref()
        && seen.insert(tok)
        && let Ok(n) = config.ownership.release_token(tok)
    {
        released += n;
    }
    released
}

fn commit_plan_or_rollback(plan: &mut TxPlan) -> Result<(), ToolError> {
    apply_plan(plan).map_err(|err| {
        let rb_err = rollback_plan(plan);
        let suffix = match rb_err {
            Ok(()) => " (rolled back cleanly)".to_string(),
            Err(e) => format!(" (rollback errors: {e})"),
        };
        ToolError::Message(format!("apply failed: {err}{suffix}"))
    })
}

fn extract_cleanroom_mutations(plan: &TxPlan) -> (HashMap<PathBuf, Vec<u8>>, HashSet<PathBuf>) {
    let mut writes = HashMap::new();
    let mut deletes = HashSet::new();
    for f in &plan.files {
        match &f.action {
            PlannedAction::Write { bytes, .. } => {
                writes.insert(f.canon_path.clone(), bytes.clone());
            }
            PlannedAction::Delete => {
                deletes.insert(f.canon_path.clone());
            }
        }
    }
    (writes, deletes)
}

fn resolve_cleanroom_source_root(
    config: &Config,
    verify_cwd: &Path,
    plan: &TxPlan,
) -> Result<(PathBuf, PathBuf), ToolError> {
    let canon_cwd = fs::canonicalize(verify_cwd).unwrap_or_else(|_| verify_cwd.to_path_buf());
    let mount_bound = config
        .effective_mounts()
        .into_iter()
        .filter_map(|m| fs::canonicalize(&m.path).ok().or(Some(m.path)))
        .filter(|mp| canon_cwd.starts_with(mp))
        .max_by_key(|mp| mp.as_os_str().len())
        .unwrap_or_else(|| canon_cwd.clone());

    let mut source_root = canon_cwd.clone();
    let mut probe = canon_cwd.as_path();
    loop {
        if probe.join("Cargo.toml").is_file() || probe.join(".git").exists() {
            source_root = probe.to_path_buf();
            break;
        }
        if probe == mount_bound {
            break;
        }
        let Some(parent) = probe.parent() else {
            break;
        };
        probe = parent;
    }

    for f in &plan.files {
        while strip_root_flexible(&f.canon_path, &source_root, &source_root).is_none() {
            if source_root == mount_bound {
                return Err(ToolError::Message(format!(
                    "cleanroom isolation requires all transaction files ('{}') to share a common workspace mount with verify_cwd ('{}')",
                    f.raw_path,
                    verify_cwd.display()
                )));
            }
            let Some(parent) = source_root.parent() else {
                return Err(ToolError::Message(format!(
                    "cleanroom isolation could not find common ancestor for '{}'",
                    f.raw_path
                )));
            };
            source_root = parent.to_path_buf();
        }
    }

    let rel_cwd = canon_cwd
        .strip_prefix(&source_root)
        .map(Path::to_path_buf)
        .unwrap_or_default();
    Ok((source_root, rel_cwd))
}

fn execute_cleanroom_transaction(
    req: &ParsedTxRequest,
    effective_verify: Option<&str>,
    verify_cwd: Option<&Path>,
    config: &Config,
    tasks: Option<&Arc<TaskManager>>,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let mut plan = synthesize_plan(config, &req.ops, req.lease_token.as_deref())
        .map_err(ToolError::Message)?;
    let unsat_note = enforce_pre_wave_unsat_gate(config, req, &plan)?;

    let Some(verify_cmd) = effective_verify else {
        commit_plan_or_rollback(&mut plan)?;
        let _ = release_committed_leases(config, req, &req.ops, &BTreeSet::new());
        let mut out = format_commit_report(&plan, None, &[]);
        if let Some(sec) = unsat_note {
            out.push('\n');
            out.push_str(&sec);
        }
        return Ok(out);
    };
    let cwd = verify_cwd
        .ok_or_else(|| ToolError::Message("internal error: missing verify_cwd".to_string()))?;

    let (source_root, rel_cwd) = resolve_cleanroom_source_root(config, cwd, &plan)?;
    let (writes, deletes) = extract_cleanroom_mutations(&plan);
    let lease = crate::tx_engine::prepare_warm_cleanroom(
        &source_root,
        config.state_dir.as_deref(),
        &writes,
        &deletes,
    )
    .map_err(ToolError::Message)?;
    let cleanroom_cwd = if rel_cwd.as_os_str().is_empty() {
        lease.root_dir.clone()
    } else {
        lease.root_dir.join(&rel_cwd)
    };
    let warm_envs = lease.warm_cargo_env_pairs();

    let outcome = run_verify_with_fast_rmeta(
        verify_cmd,
        &req.verify_cwd,
        &cleanroom_cwd,
        cwd,
        config,
        tasks,
        req.verify_timeout_secs,
        true,
        req.fast_rmeta,
        Some(&lease.rustc_incr_dir),
        &warm_envs,
        ctx,
    )?;

    if is_verify_success(&outcome) {
        drop(lease);
        commit_plan_or_rollback(&mut plan)?;
        notify_mtp_oracle_verified(config, &req.ops);
        let _ = release_committed_leases(config, req, &req.ops, &BTreeSet::new());
        return Ok(format_commit_report(&plan, Some(&outcome), &[]));
    }

    let diagnostics = parse_diagnostics_multi_root(
        &outcome.stdout,
        &outcome.stderr,
        &[&cleanroom_cwd, &lease.root_dir, cwd],
    );
    let culprits = find_culprit_ops(&diagnostics, &plan.attributions);
    drop(lease);
    notify_mtp_oracle_quarantined(config, &req.ops, &culprits);

    if req.partial_promote
        && req.ops.len() > 1
        && !culprits.is_empty()
        && culprits.len() < req.ops.len()
    {
        let healthy_ops: Vec<TxOp> = req
            .ops
            .iter()
            .filter(|op| !culprits.contains(&op.index))
            .cloned()
            .collect();

        let mut pass2_plan = synthesize_plan(config, &healthy_ops, req.lease_token.as_deref())
            .map_err(|e| {
                ToolError::Message(format_failure_report(
                    "partial_promote_pass2_synthesis_failed",
                    "rolled_back: true (cleanroom: live workspace untouched)",
                    &outcome,
                    &diagnostics,
                    &culprits,
                    &plan.attributions,
                    Some(&format!("Pass 2 synthesis failed: {e}")),
                    &[cwd, &source_root],
                    Some(&plan),
                ))
            })?;

        let (p2_root, p2_rel_cwd) = resolve_cleanroom_source_root(config, cwd, &pass2_plan)?;
        let (p2_writes, p2_deletes) = extract_cleanroom_mutations(&pass2_plan);
        let lease2 = crate::tx_engine::prepare_warm_cleanroom(
            &p2_root,
            config.state_dir.as_deref(),
            &p2_writes,
            &p2_deletes,
        )
        .map_err(ToolError::Message)?;
        let p2_cleanroom_cwd = if p2_rel_cwd.as_os_str().is_empty() {
            lease2.root_dir.clone()
        } else {
            lease2.root_dir.join(&p2_rel_cwd)
        };
        let p2_warm_envs = lease2.warm_cargo_env_pairs();

        let pass2_outcome = run_verify_with_fast_rmeta(
            verify_cmd,
            &req.verify_cwd,
            &p2_cleanroom_cwd,
            cwd,
            config,
            tasks,
            req.verify_timeout_secs,
            true,
            req.fast_rmeta,
            Some(&lease2.rustc_incr_dir),
            &p2_warm_envs,
            ctx,
        )?;
        drop(lease2);

        if is_verify_success(&pass2_outcome) {
            commit_plan_or_rollback(&mut pass2_plan)?;
            notify_mtp_oracle_verified(config, &healthy_ops);
            let _ = release_committed_leases(config, req, &healthy_ops, &culprits);
            let quarantined: Vec<QuarantinedOp> = culprits
                .iter()
                .filter_map(|idx| req.ops.iter().find(|op| op.index == *idx))
                .map(|op| {
                    let reasons =
                        collect_op_diagnostics(op.index, &diagnostics, &plan.attributions);
                    QuarantinedOp {
                        index: op.index,
                        agent_id: op.agent_id.clone(),
                        raw_path: op.raw_path.clone(),
                        reasons,
                    }
                })
                .collect();
            return Ok(format_commit_report(
                &pass2_plan,
                Some(&pass2_outcome),
                &quarantined,
            ));
        }

        return Err(ToolError::Message(format_failure_report(
            "partial_promote_pass2_failed",
            "rolled_back: true (cleanroom: live workspace untouched)",
            &pass2_outcome,
            &diagnostics,
            &culprits,
            &plan.attributions,
            Some("Pass 2 cleanroom verification also failed; live workspace untouched"),
            &[cwd, &p2_root],
            Some(&pass2_plan),
        )));
    }

    let rb_line = if req.rollback_on_failure {
        "rolled_back: true (cleanroom: live workspace untouched)"
    } else {
        commit_plan_or_rollback(&mut plan)?;
        "rolled_back: false (rollback_on_failure=false)"
    };

    Err(ToolError::Message(format_failure_report(
        "verify_failed",
        rb_line,
        &outcome,
        &diagnostics,
        &culprits,
        &plan.attributions,
        None,
        &[cwd, &source_root],
        Some(&plan),
    )))
}

fn parse_op(idx: usize, item: &JsonValue) -> Result<TxOp, String> {
    if item.as_object().is_none() {
        return Err(format!("operations[{idx}] must be an object"));
    }
    let op_name = item
        .get("op")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("operations[{idx}] missing required string: op"))?;
    let raw_path = item
        .get("path")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("operations[{idx}] missing required string: path"))?;
    if raw_path.trim().is_empty() {
        return Err(format!("operations[{idx}].path must not be empty"));
    }

    let expected_sha256 = match item.get("expected_sha256") {
        Some(JsonValue::Null) | None => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| format!("operations[{idx}].expected_sha256 must be a string"))?;
            let normalized = s.trim().to_ascii_lowercase();
            if normalized.is_empty() {
                None
            } else if normalized.len() < 6 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "operations[{idx}].expected_sha256 must be at least 6 hex characters"
                ));
            } else {
                Some(normalized)
            }
        }
    };

    let expected_symbol_sha256 = match item.get("expected_symbol_sha256") {
        Some(JsonValue::Null) | None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                format!("operations[{idx}].expected_symbol_sha256 must be a string")
            })?;
            let normalized = s.trim().to_ascii_lowercase();
            if normalized.is_empty() {
                None
            } else if normalized.len() < 6 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "operations[{idx}].expected_symbol_sha256 must be at least 6 hex characters"
                ));
            } else {
                Some(normalized)
            }
        }
    };

    let agent_id = item
        .get("agent_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let lease_token = item
        .get("lease_token")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let kind = match op_name {
        "replace_symbol" | "insert_after_symbol" | "insert_before_symbol" => {
            let mode = match op_name {
                "insert_after_symbol" => crate::tx_engine::SymbolPatchMode::InsertAfter,
                "insert_before_symbol" => crate::tx_engine::SymbolPatchMode::InsertBefore,
                _ => crate::tx_engine::SymbolPatchMode::Replace,
            };
            let symbol = item
                .get("symbol")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}] ({op_name}) missing required string: symbol")
                })?;
            if symbol.trim().is_empty() {
                return Err(format!("operations[{idx}].symbol must not be empty"));
            }
            let new_code = item
                .get("new_code")
                .or_else(|| item.get("new_text"))
                .or_else(|| item.get("content"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}] ({op_name}) missing required string: new_code")
                })?;
            TxOpKind::ReplaceSymbol {
                symbol: symbol.to_string(),
                new_code: new_code.to_string(),
                mode,
            }
        }
        "edit" => {
            let hunks = parse_edit_hunks(idx, item)?;
            TxOpKind::Edit { hunks }
        }
        "replace_lines" => {
            let start_line = item
                .get("start_line")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    format!("operations[{idx}] (replace_lines) missing integer: start_line")
                })? as usize;
            let end_line = item
                .get("end_line")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    format!("operations[{idx}] (replace_lines) missing integer: end_line")
                })? as usize;
            if start_line == 0 || end_line < start_line {
                return Err(format!(
                    "operations[{idx}] invalid line range: start_line={start_line}, end_line={end_line}"
                ));
            }
            let new_text = item
                .get("new_text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}] (replace_lines) missing required string: new_text")
                })?;
            TxOpKind::ReplaceLines {
                start_line,
                end_line,
                new_text: new_text.to_string(),
            }
        }
        "write" => {
            let content = item
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}] (write) missing required string: content")
                })?;
            let create_dirs = item
                .get("create_dirs")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            TxOpKind::Write {
                content: content.to_string(),
                create_dirs,
            }
        }
        "delete" => TxOpKind::Delete,
        other => {
            return Err(format!(
                "operations[{idx}] unsupported op '{other}' (expected replace_symbol|insert_after_symbol|insert_before_symbol|edit|replace_lines|write|delete)"
            ));
        }
    };

    Ok(TxOp {
        index: idx,
        agent_id,
        raw_path: raw_path.to_string(),
        expected_sha256,
        expected_symbol_sha256,
        lease_token,
        kind,
    })
}

fn parse_edit_hunks(idx: usize, item: &JsonValue) -> Result<Vec<EditHunk>, String> {
    if let Some(edits_val) = item.get("edits") {
        let arr = match edits_val {
            JsonValue::Array(a) if !a.is_empty() => a,
            JsonValue::Array(_) => {
                return Err(format!("operations[{idx}].edits must not be empty"));
            }
            _ => {
                return Err(format!(
                    "operations[{idx}].edits must be an array of {{old_text, new_text, replace_all?}}"
                ));
            }
        };
        let mut hunks = Vec::with_capacity(arr.len());
        for (h_idx, h) in arr.iter().enumerate() {
            let old_text = h
                .get("old_text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}].edits[{h_idx}] missing required string: old_text")
                })?;
            let new_text = h
                .get("new_text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}].edits[{h_idx}] missing required string: new_text")
                })?;
            let replace_all = h
                .get("replace_all")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            if old_text.is_empty() {
                return Err(format!(
                    "operations[{idx}].edits[{h_idx}].old_text must not be empty"
                ));
            }
            hunks.push(EditHunk {
                old_text: old_text.to_string(),
                new_text: new_text.to_string(),
                replace_all,
            });
        }
        Ok(hunks)
    } else {
        let old_text = item
            .get("old_text")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                format!("operations[{idx}] (edit) missing required string: old_text (or edits)")
            })?;
        let new_text = item
            .get("new_text")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("operations[{idx}] (edit) missing required string: new_text"))?;
        let replace_all = item
            .get("replace_all")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if old_text.is_empty() {
            return Err(format!("operations[{idx}].old_text must not be empty"));
        }
        Ok(vec![EditHunk {
            old_text: old_text.to_string(),
            new_text: new_text.to_string(),
            replace_all,
        }])
    }
}

fn check_expected_sha(op: &TxOp, existing_bytes: Option<&[u8]>) -> Result<(), String> {
    let Some(expected) = op.expected_sha256.as_deref() else {
        return Ok(());
    };
    let Some(bytes) = existing_bytes else {
        return Err(format!(
            "operations[{}] CAS conflict on '{}': expected sha256 '{expected}', but file does not exist",
            op.index, op.raw_path
        ));
    };
    let actual_full = sha256_hex_full(bytes);
    let actual_short = sha256_hex_short(bytes);
    if !actual_full.starts_with(expected) {
        return Err(format!(
            "operations[{}] CAS conflict on '{}': expected sha256 prefix '{expected}', actual '{actual_short}'",
            op.index, op.raw_path
        ));
    }
    Ok(())
}

fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let count = text.bytes().filter(|&b| b == b'\n').count();
    if text.ends_with('\n') {
        count
    } else {
        count + 1
    }
}

fn line_range_byte_bounds(
    text: &str,
    start_line: usize,
    end_line: usize,
) -> Result<(usize, usize, bool), String> {
    if start_line == 0 || end_line < start_line {
        return Err(format!("invalid line range {start_line}..={end_line}"));
    }
    let mut line_starts = vec![0usize];
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' && idx + 1 < text.len() {
            line_starts.push(idx + 1);
        }
    }
    let total_lines = count_lines(text);
    if total_lines == 0 || start_line > total_lines || end_line > total_lines {
        return Err(format!(
            "line range {start_line}..={end_line} out of bounds (file has {total_lines} lines)"
        ));
    }
    let start_byte = line_starts[start_line - 1];
    let (end_byte, had_trailing_nl) = if end_line < total_lines {
        (line_starts[end_line], true)
    } else {
        (text.len(), text.ends_with('\n'))
    };
    Ok((start_byte, end_byte, had_trailing_nl))
}

fn line_number_at_byte(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

fn synthesize_plan(
    config: &Config,
    ops: &[TxOp],
    default_lease_token: Option<&str>,
) -> Result<TxPlan, String> {
    struct GroupedFile<'a> {
        raw_path: String,
        canon_path: PathBuf,
        ops: Vec<&'a TxOp>,
    }

    let mut groups: Vec<GroupedFile<'_>> = Vec::new();
    let mut group_idx_by_path: HashMap<PathBuf, usize> = HashMap::new();

    for op in ops {
        let eff_token = op.lease_token.as_deref().or(default_lease_token);
        let (canon_path, raw_path) = match &op.kind {
            TxOpKind::Write { .. } => {
                let p = resolve_config_real_path(config, &op.raw_path, false)?;
                config.check_writable(&p)?;
                config
                    .ownership
                    .check_path_write(&p, false, eff_token, config.require_lease)
                    .map_err(|e| format!("operations[{}]: {e}", op.index))?;
                (p, op.raw_path.clone())
            }
            TxOpKind::Delete => {
                let p = resolve_config_path_no_follow(config, &op.raw_path)?;
                let meta = fs::symlink_metadata(&p).map_err(|e| {
                    format!(
                        "operations[{}] delete target missing ({}): {e}",
                        op.index, op.raw_path
                    )
                })?;
                if meta.is_dir() {
                    return Err(format!(
                        "operations[{}] delete in apply_transaction only supports files, not directory: {}",
                        op.index, op.raw_path
                    ));
                }
                config.check_deletable_or_movable(&p)?;
                config
                    .ownership
                    .check_path_write(&p, false, eff_token, config.require_lease)
                    .map_err(|e| format!("operations[{}]: {e}", op.index))?;
                (p, op.raw_path.clone())
            }
            TxOpKind::ReplaceSymbol { symbol, .. } => {
                let p = resolve_config_real_path(config, &op.raw_path, true)?;
                config.check_writable(&p)?;
                config
                    .ownership
                    .check_symbol_write(&p, symbol, eff_token, config.require_lease)
                    .map_err(|e| format!("operations[{}]: {e}", op.index))?;
                (p, op.raw_path.clone())
            }
            TxOpKind::Edit { .. } | TxOpKind::ReplaceLines { .. } => {
                let p = resolve_config_real_path(config, &op.raw_path, true)?;
                config.check_writable(&p)?;
                config
                    .ownership
                    .check_path_write(&p, false, eff_token, config.require_lease)
                    .map_err(|e| format!("operations[{}]: {e}", op.index))?;
                (p, op.raw_path.clone())
            }
        };

        if let Some(&g_idx) = group_idx_by_path.get(&canon_path) {
            groups[g_idx].ops.push(op);
        } else {
            let g_idx = groups.len();
            group_idx_by_path.insert(canon_path.clone(), g_idx);
            groups.push(GroupedFile {
                raw_path,
                canon_path,
                ops: vec![op],
            });
        }
    }

    let mut files = Vec::with_capacity(groups.len());
    let mut attributions = Vec::new();

    for group in groups {
        let existing_bytes = if group.canon_path.exists() {
            Some(
                fs::read(&group.canon_path)
                    .map_err(|e| format!("failed to read {}: {e}", group.raw_path))?,
            )
        } else {
            None
        };

        for op in &group.ops {
            check_expected_sha(op, existing_bytes.as_deref())?;
        }

        let old_sha256 = existing_bytes.as_deref().map(sha256_hex_short);
        let original = match existing_bytes.clone() {
            Some(bytes) => OriginalFileState::Existed(bytes),
            None => OriginalFileState::Missing {
                created_dirs: Vec::new(),
            },
        };

        let has_delete = group
            .ops
            .iter()
            .any(|op| matches!(op.kind, TxOpKind::Delete));
        let has_write = group
            .ops
            .iter()
            .any(|op| matches!(op.kind, TxOpKind::Write { .. }));
        let has_patch = group.ops.iter().any(|op| {
            matches!(
                op.kind,
                TxOpKind::ReplaceSymbol { .. }
                    | TxOpKind::Edit { .. }
                    | TxOpKind::ReplaceLines { .. }
            )
        });

        if has_delete && group.ops.len() > 1 {
            return Err(format!(
                "conflicting operations on {}: cannot combine delete with other ops",
                group.raw_path
            ));
        }
        if has_write && has_patch {
            return Err(format!(
                "conflicting operations on {}: cannot combine write with patch ops in one transaction",
                group.raw_path
            ));
        }

        if has_delete {
            let op = group.ops[0];
            let base_text = existing_bytes
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .unwrap_or("");
            attributions.push(LineAttribution {
                op_index: op.index,
                agent_id: op.agent_id.clone(),
                raw_path: group.raw_path.clone(),
                canon_path: group.canon_path.clone(),
                new_start_line: 1,
                new_end_line: count_lines(base_text).max(1),
            });
            files.push(FilePlan {
                raw_path: group.raw_path,
                canon_path: group.canon_path,
                old_sha256,
                new_sha256: None,
                lines_before: count_lines(base_text),
                lines_after: 0,
                action: PlannedAction::Delete,
                original,
            });
            continue;
        }

        if has_write {
            if group.ops.len() > 1 {
                return Err(format!(
                    "conflicting operations on {}: multiple write ops target the same file",
                    group.raw_path
                ));
            }
            let op = group.ops[0];
            let (content, create_dirs) = match &op.kind {
                TxOpKind::Write {
                    content,
                    create_dirs,
                } => (content, *create_dirs),
                _ => unreachable!(),
            };
            let lines_before = existing_bytes
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(count_lines)
                .unwrap_or(0);
            let lines_after = count_lines(content);
            let new_bytes = content.as_bytes().to_vec();
            let new_sha256 = Some(sha256_hex_short(&new_bytes));
            attributions.push(LineAttribution {
                op_index: op.index,
                agent_id: op.agent_id.clone(),
                raw_path: group.raw_path.clone(),
                canon_path: group.canon_path.clone(),
                new_start_line: 1,
                new_end_line: lines_after.max(1),
            });
            files.push(FilePlan {
                raw_path: group.raw_path,
                canon_path: group.canon_path,
                old_sha256,
                new_sha256,
                lines_before,
                lines_after,
                action: PlannedAction::Write {
                    bytes: new_bytes,
                    create_dirs,
                },
                original,
            });
            continue;
        }

        let base_bytes = existing_bytes
            .ok_or_else(|| format!("target file does not exist: {}", group.raw_path))?;
        let base_text = std::str::from_utf8(&base_bytes)
            .map_err(|e| format!("file is not valid UTF-8 ({}): {e}", group.raw_path))?;
        let lines_before = count_lines(base_text);
        let use_crlf = base_text.contains("\r\n");

        let mut spans: Vec<SpanReplacement> = Vec::new();
        let mut edit_ops: Vec<&TxOp> = Vec::new();

        let cached_symbols = {
            let lang = detect_source_lang(&group.canon_path);
            if lang != SourceLang::Unknown
                && group
                    .ops
                    .iter()
                    .any(|op| matches!(op.kind, TxOpKind::ReplaceSymbol { .. }))
            {
                Some((lang, extract_symbols(base_text, lang)))
            } else {
                None
            }
        };

        for op in &group.ops {
            match &op.kind {
                TxOpKind::ReplaceSymbol {
                    symbol,
                    new_code,
                    mode,
                } => {
                    let Some((_, ref symbols)) = cached_symbols else {
                        return Err(format!(
                            "operations[{}]: unsupported source language for symbol patch on '{}'",
                            op.index, group.raw_path
                        ));
                    };
                    let matched = find_matching_symbol(symbols, symbol).map_err(|e| {
                        format!("operations[{}] ({}): {e}", op.index, group.raw_path)
                    })?;
                    if let Some(ref exp_sym_sha) = op.expected_symbol_sha256 {
                        crate::tx_engine::verify_expected_symbol_sha(
                            base_text,
                            matched,
                            exp_sym_sha,
                            op.index,
                            &group.raw_path,
                        )?;
                    }
                    let raw_start = matched.attr_start_byte;
                    let end = matched.end_byte;
                    if raw_start > end
                        || end > base_text.len()
                        || !base_text.is_char_boundary(raw_start)
                        || !base_text.is_char_boundary(end)
                    {
                        return Err(format!(
                            "operations[{}]: invalid symbol byte range [{raw_start}, {end}) in {}",
                            op.index, group.raw_path
                        ));
                    }
                    let line_start = base_text.as_bytes()[..raw_start]
                        .iter()
                        .rposition(|&b| b == b'\n')
                        .map_or(0, |idx| idx + 1);
                    let start = if base_text[line_start..raw_start]
                        .bytes()
                        .all(|b| b == b' ' || b == b'\t')
                    {
                        line_start
                    } else {
                        raw_start
                    };
                    let nl = if use_crlf { "\r\n" } else { "\n" };
                    let aligned =
                        crate::tx_engine::align_symbol_indentation(base_text, matched, new_code);
                    let aligned_trimmed = aligned.trim_end_matches(['\r', '\n']);
                    let span_ends_with_nl = end > start && base_text.as_bytes()[end - 1] == b'\n';
                    let (span_start, span_end, replacement) = match mode {
                        crate::tx_engine::SymbolPatchMode::Replace => {
                            let rep = if span_ends_with_nl && !aligned_trimmed.is_empty() {
                                format!("{aligned_trimmed}{nl}")
                            } else {
                                aligned_trimmed.to_string()
                            };
                            (start, end, rep)
                        }
                        crate::tx_engine::SymbolPatchMode::InsertBefore => {
                            (start, start, format!("{aligned_trimmed}{nl}{nl}"))
                        }
                        crate::tx_engine::SymbolPatchMode::InsertAfter => {
                            let rep = if span_ends_with_nl {
                                format!("{nl}{aligned_trimmed}{nl}")
                            } else {
                                format!("{nl}{nl}{aligned_trimmed}")
                            };
                            (end, end, rep)
                        }
                    };
                    spans.push(SpanReplacement {
                        op_index: op.index,
                        agent_id: op.agent_id.clone(),
                        start_byte: span_start,
                        end_byte: span_end,
                        replacement,
                    });
                }
                TxOpKind::ReplaceLines {
                    start_line,
                    end_line,
                    new_text,
                } => {
                    let (start, end, had_nl) =
                        line_range_byte_bounds(base_text, *start_line, *end_line).map_err(|e| {
                            format!("operations[{}] ({}): {e}", op.index, group.raw_path)
                        })?;
                    let mut rep = new_text.clone();
                    if had_nl && !rep.is_empty() && !rep.ends_with('\n') {
                        rep.push_str(if use_crlf { "\r\n" } else { "\n" });
                    }
                    spans.push(SpanReplacement {
                        op_index: op.index,
                        agent_id: op.agent_id.clone(),
                        start_byte: start,
                        end_byte: end,
                        replacement: rep,
                    });
                }
                TxOpKind::Edit { .. } => edit_ops.push(op),
                TxOpKind::Write { .. } | TxOpKind::Delete => unreachable!(),
            }
        }

        spans.sort_by_key(|s| (s.start_byte, s.end_byte));
        for pair in spans.windows(2) {
            if pair[0].end_byte > pair[1].start_byte {
                return Err(format!(
                    "overlapping spans in {}: operations[{}] [{}, {}) overlaps operations[{}] [{}, {})",
                    group.raw_path,
                    pair[0].op_index,
                    pair[0].start_byte,
                    pair[0].end_byte,
                    pair[1].op_index,
                    pair[1].start_byte,
                    pair[1].end_byte
                ));
            }
        }

        let mut merged = String::with_capacity(base_text.len());
        let mut cursor = 0usize;
        let mut file_attrs: Vec<LineAttribution> = Vec::new();

        for span in &spans {
            merged.push_str(&base_text[cursor..span.start_byte]);
            let start_line = line_number_at_byte(&merged, merged.len());
            merged.push_str(&span.replacement);
            let inserted_end = merged.len();
            let end_line = if span.replacement.is_empty() {
                start_line
            } else {
                let adj = if span.replacement.ends_with('\n') {
                    inserted_end.saturating_sub(1)
                } else {
                    inserted_end
                };
                line_number_at_byte(&merged, adj).max(start_line)
            };
            file_attrs.push(LineAttribution {
                op_index: span.op_index,
                agent_id: span.agent_id.clone(),
                raw_path: group.raw_path.clone(),
                canon_path: group.canon_path.clone(),
                new_start_line: start_line,
                new_end_line: end_line,
            });
            cursor = span.end_byte;
        }
        merged.push_str(&base_text[cursor..]);

        for op in edit_ops {
            let TxOpKind::Edit { hunks } = &op.kind else {
                continue;
            };
            let mut min_line = usize::MAX;
            let mut max_line = 0usize;
            for (h_idx, hunk) in hunks.iter().enumerate() {
                let count = merged.matches(&hunk.old_text).count();
                if count == 0 {
                    return Err(format!(
                        "operations[{}].edits[{h_idx}]: old_text not found in {}",
                        op.index, group.raw_path
                    ));
                }
                if count > 1 && !hunk.replace_all {
                    return Err(format!(
                        "operations[{}].edits[{h_idx}]: old_text matched {count} times in {}; provide more context or set replace_all=true",
                        op.index, group.raw_path
                    ));
                }
                if hunk.replace_all {
                    for (pos, _) in merged.match_indices(&hunk.old_text) {
                        let sl = line_number_at_byte(&merged, pos);
                        let el = sl + count_lines(&hunk.new_text).max(1) - 1;
                        min_line = min_line.min(sl);
                        max_line = max_line.max(el);
                    }
                    merged = merged.replace(&hunk.old_text, &hunk.new_text);
                } else {
                    let pos = merged.find(&hunk.old_text).unwrap_or(0);
                    let sl = line_number_at_byte(&merged, pos);
                    let el = sl + count_lines(&hunk.new_text).max(1) - 1;
                    min_line = min_line.min(sl);
                    max_line = max_line.max(el);
                    merged = merged.replacen(&hunk.old_text, &hunk.new_text, 1);
                }
            }
            if min_line <= max_line {
                file_attrs.push(LineAttribution {
                    op_index: op.index,
                    agent_id: op.agent_id.clone(),
                    raw_path: group.raw_path.clone(),
                    canon_path: group.canon_path.clone(),
                    new_start_line: min_line,
                    new_end_line: max_line.max(min_line),
                });
            }
        }

        let lines_after = count_lines(&merged);
        let new_bytes = merged.into_bytes();
        let new_sha256 = Some(sha256_hex_short(&new_bytes));
        attributions.extend(file_attrs);
        files.push(FilePlan {
            raw_path: group.raw_path,
            canon_path: group.canon_path,
            old_sha256,
            new_sha256,
            lines_before,
            lines_after,
            action: PlannedAction::Write {
                bytes: new_bytes,
                create_dirs: false,
            },
            original,
        });
    }

    Ok(TxPlan {
        files,
        attributions,
    })
}

fn collect_missing_dirs(parent: &Path) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    let mut cur = Some(parent);
    while let Some(dir) = cur {
        if dir.exists() {
            break;
        }
        missing.push(dir.to_path_buf());
        cur = dir.parent();
    }
    missing.reverse();
    missing
}

fn apply_plan(plan: &mut TxPlan) -> Result<(), String> {
    for file in &mut plan.files {
        match &file.action {
            PlannedAction::Write { bytes, create_dirs } => {
                if let Some(parent) = file.canon_path.parent()
                    && !parent.as_os_str().is_empty()
                    && !parent.exists()
                {
                    if !*create_dirs {
                        return Err(format!(
                            "parent directory does not exist for {} (create_dirs=false)",
                            file.raw_path
                        ));
                    }
                    let to_create = collect_missing_dirs(parent);
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("create_dir_all failed for {}: {e}", file.raw_path))?;
                    if let OriginalFileState::Missing { created_dirs } = &mut file.original {
                        created_dirs.extend(to_create);
                    }
                }
                crate::tx_engine::atomic_write_file_bytes(&file.canon_path, bytes)
                    .map_err(|e| format!("write failed for {}: {e}", file.raw_path))?;
            }
            PlannedAction::Delete => {
                fs::remove_file(&file.canon_path)
                    .map_err(|e| format!("delete failed for {}: {e}", file.raw_path))?;
            }
        }
    }
    Ok(())
}

fn rollback_plan(plan: &TxPlan) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut dirs_to_remove: Vec<PathBuf> = Vec::new();

    for file in plan.files.iter().rev() {
        match &file.original {
            OriginalFileState::Existed(bytes) => {
                if let Err(e) = crate::tx_engine::atomic_write_file_bytes(&file.canon_path, bytes) {
                    errors.push(format!("restore {} failed: {e}", file.raw_path));
                }
            }
            OriginalFileState::Missing { created_dirs } => {
                if file.canon_path.exists()
                    && let Err(e) = fs::remove_file(&file.canon_path)
                {
                    errors.push(format!("remove created file {} failed: {e}", file.raw_path));
                }
                dirs_to_remove.extend(created_dirs.iter().cloned());
            }
        }
    }

    dirs_to_remove.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
    dirs_to_remove.dedup();
    for dir in dirs_to_remove {
        let _ = fs::remove_dir(&dir);
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn is_verify_success(outcome: &VerifyOutcome) -> bool {
    !outcome.timed_out && outcome.exit_code == Some(0)
}

#[allow(clippy::too_many_arguments)]
fn run_verify_with_fast_rmeta(
    cmd_str: &str,
    cwd_raw: &str,
    exec_cwd: &Path,
    target_hash_cwd: &Path,
    config: &Config,
    tasks: Option<&Arc<TaskManager>>,
    timeout_secs: u64,
    isolate_cargo_target: bool,
    fast_rmeta: bool,
    incr_dir: Option<&Path>,
    extra_envs: &[(String, String)],
    ctx: &mut ExecContext<'_>,
) -> Result<VerifyOutcome, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }

    if fast_rmeta || cmd_str == "auto_rust" {
        let clamped_timeout = timeout_secs.clamp(1, config.max_timeout_secs.max(1));
        match run_fast_rmeta_with_options(exec_cwd, incr_dir, clamped_timeout, Some(ctx))? {
            FastRmetaOutcome::Executed(res) => {
                return Ok(VerifyOutcome {
                    exit_code: if res.timed_out {
                        None
                    } else {
                        Some(res.exit_code)
                    },
                    timed_out: res.timed_out,
                    elapsed_ms: res.duration_ms as u64,
                    stdout: res.stdout,
                    stdout_truncated: res.stdout_truncated,
                    stderr: res.stderr,
                    stderr_truncated: res.stderr_truncated,
                });
            }
            FastRmetaOutcome::Ineligible(_reason) => {}
        }
    }

    let fallback_cmd = if cmd_str == "auto_rust" {
        "cargo check --offline --message-format=json"
    } else {
        cmd_str
    };

    run_verify_command_with_hash_key(
        fallback_cmd,
        cwd_raw,
        exec_cwd,
        target_hash_cwd,
        config,
        tasks,
        timeout_secs,
        isolate_cargo_target,
        extra_envs,
        ctx,
    )
}

fn ephemeral_cargo_target_base() -> Result<PathBuf, String> {
    static BASE: std::sync::OnceLock<std::sync::Mutex<Option<PathBuf>>> =
        std::sync::OnceLock::new();
    let lock = BASE.get_or_init(|| std::sync::Mutex::new(None));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref existing) = *guard
        && fs::symlink_metadata(existing).is_ok()
        && crate::config::ensure_private_dir(existing).is_ok()
    {
        return Ok(existing.clone());
    }
    let dir =
        crate::config::create_private_temp_dir(&env::temp_dir(), "localscale_verify_targets")?;
    *guard = Some(dir.clone());
    Ok(dir)
}

#[allow(clippy::too_many_arguments)]
fn run_verify_command_with_hash_key(
    cmd_str: &str,
    cwd_raw: &str,
    cwd: &Path,
    target_hash_cwd: &Path,
    config: &Config,
    tasks: Option<&Arc<TaskManager>>,
    timeout_secs: u64,
    isolate_cargo_target: bool,
    extra_envs: &[(String, String)],
    ctx: &mut ExecContext<'_>,
) -> Result<VerifyOutcome, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }

    let trimmed_cmd = cmd_str.trim();
    let is_pure_cargo_check = trimmed_cmd == "cargo check"
        || trimmed_cmd.starts_with("cargo check ")
            && !trimmed_cmd.contains("&&")
            && !trimmed_cmd.contains(';');
    let sem_key = if is_pure_cargo_check {
        compute_rust_semantic_cache_key(cwd, &format!("cmd:{trimmed_cmd}"))
    } else {
        None
    };
    if let Some(key) = sem_key
        && crate::tx_engine::check_semantic_verify_cache(key)
    {
        return Ok(VerifyOutcome {
            exit_code: Some(0),
            timed_out: false,
            elapsed_ms: 0,
            stdout: String::new(),
            stdout_truncated: false,
            stderr: String::new(),
            stderr_truncated: false,
        });
    }

    let gpu_plan = resolve_gpu_job_plan(cmd_str, None, Some("tx verify"));
    let gpu_lease = match (tasks, gpu_plan) {
        (Some(mgr), Some(plan)) => Some(mgr.acquire_sync_gpu_slot(cmd_str, cwd_raw, plan, ctx)?),
        _ => None,
    };

    let mut command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            c.process_group(0);
        }
        c
    };

    if isolate_cargo_target {
        let root_hash = sha256_hex_short(target_hash_cwd.to_string_lossy().as_bytes());
        let base_dir = match config.state_dir {
            Some(ref sd) => {
                crate::config::ensure_private_dir(sd).map_err(ToolError::Message)?;
                sd.clone()
            }
            None => ephemeral_cargo_target_base().map_err(ToolError::Message)?,
        };
        let target_dir = base_dir.join(format!("localscale_verify_target_{root_hash}"));
        crate::config::ensure_private_dir(&target_dir).map_err(ToolError::Message)?;
        command.env("CARGO_TARGET_DIR", target_dir);
    }
    for (k, v) in extra_envs {
        command.env(k, v);
    }

    let mut child = command
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ToolError::Message(format!("failed to spawn verify_command: {e}")))?;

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
    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;

    let exit_code = loop {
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
            if let Some(lease) = gpu_lease {
                lease.finish("cancelled".to_string());
            }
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
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                ctx.clear_pgid();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                if let Some(lease) = gpu_lease {
                    lease.finish("error".to_string());
                }
                return Err(ToolError::Message(format!("try_wait failed: {e}")));
            }
        }
    };

    ctx.clear_pgid();
    let (stdout, stdout_truncated) = stdout_thread.join().unwrap_or_default();
    let (stderr, stderr_truncated) = stderr_thread.join().unwrap_or_default();

    if let Some(lease) = gpu_lease {
        let lbl = if timed_out {
            "timed_out".to_string()
        } else {
            exit_code
                .map(|c| format!("exited({c})"))
                .unwrap_or_else(|| "exited(signal)".to_string())
        };
        lease.finish(lbl);
    }

    if !timed_out
        && exit_code == Some(0)
        && let Some(key) = sem_key
    {
        crate::tx_engine::record_semantic_verify_pass(key);
    }

    Ok(VerifyOutcome {
        exit_code,
        timed_out,
        elapsed_ms: start.elapsed().as_millis() as u64,
        stdout,
        stdout_truncated,
        stderr,
        stderr_truncated,
    })
}

fn parse_diagnostics(stdout: &str, stderr: &str, root: &Path) -> Vec<DiagnosticLoc> {
    parse_diagnostics_multi_root(stdout, stderr, &[root])
}

fn parse_diagnostics_multi_root(stdout: &str, stderr: &str, roots: &[&Path]) -> Vec<DiagnosticLoc> {
    let mut diags = Vec::new();
    let mut seen: BTreeSet<(String, usize, String)> = BTreeSet::new();
    let root_strs: Vec<String> = roots
        .iter()
        .map(|r| r.to_string_lossy().replace('\\', "/"))
        .collect();

    let mut push_diag = |raw_path: &str, line: usize, message: &str| {
        if line == 0 || diags.len() >= MAX_DIAGNOSTIC_LINES {
            return;
        }
        let cleaned = raw_path
            .trim()
            .trim_start_matches("-->")
            .trim()
            .replace('\\', "/");
        let mut rel = cleaned.clone();
        for root_str in &root_strs {
            if let Some(stripped) = cleaned.strip_prefix(root_str) {
                rel = stripped.trim_start_matches('/').to_string();
                break;
            }
        }
        let msg = message.trim().to_string();
        if seen.insert((rel.clone(), line, msg.clone())) {
            diags.push(DiagnosticLoc {
                path: rel,
                line,
                message: msg,
            });
        }
    };

    for stream in [stderr, stdout] {
        let mut last_error_msg: Option<String> = None;
        for raw_line in stream.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("error")
                && let Some((_, msg)) = line.split_once(':')
            {
                last_error_msg = Some(msg.trim().to_string());
            }

            if line.starts_with('{')
                && let Ok(parsed) = JsonValue::parse(line)
                && let Some(map) = parsed.as_object()
            {
                let msg_obj_opt = if map.get("reason").and_then(JsonValue::as_str)
                    == Some("compiler-message")
                {
                    map.get("message")
                } else if map.get("$message_type").and_then(JsonValue::as_str) == Some("diagnostic")
                    || (map.contains_key("level") && map.contains_key("spans"))
                {
                    Some(&parsed)
                } else {
                    None
                };

                if let Some(msg_obj) = msg_obj_opt
                    && msg_obj.get("level").and_then(JsonValue::as_str) == Some("error")
                {
                    let rendered = msg_obj
                        .get("message")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("compiler error");
                    if let Some(JsonValue::Array(spans)) = msg_obj.get("spans") {
                        for span in spans {
                            if let (Some(fname), Some(line_start)) = (
                                span.get("file_name").and_then(JsonValue::as_str),
                                span.get("line_start").and_then(JsonValue::as_u64),
                            ) {
                                push_diag(fname, line_start as usize, rendered);
                            }
                        }
                    }
                }
                continue;
            }

            if let Some(rest) = line.strip_prefix("-->")
                && let Some((path, ln)) = parse_colon_path_line(rest.trim())
            {
                let msg = last_error_msg
                    .as_deref()
                    .unwrap_or("compiler error location");
                push_diag(path, ln, msg);
                continue;
            }

            if let Some((path, ln, msg)) = parse_paren_path_line(line) {
                push_diag(path, ln, msg);
                continue;
            }

            if let Some((path, ln, msg)) = parse_colon_path_line_with_msg(line) {
                push_diag(path, ln, msg);
            }
        }
    }

    diags
}

fn parse_colon_path_line(s: &str) -> Option<(&str, usize)> {
    let mut parts = s.rsplitn(3, ':');
    let col = parts.next()?;
    let line_or_path = parts.next()?;
    if let Some(path) = parts.next()
        && col.bytes().all(|b| b.is_ascii_digit())
        && !col.is_empty()
        && let Ok(ln) = line_or_path.parse::<usize>()
    {
        return Some((path, ln));
    }
    if let Ok(ln) = col.parse::<usize>() {
        return Some((line_or_path, ln));
    }
    None
}

fn parse_colon_path_line_with_msg(line: &str) -> Option<(&str, usize, &str)> {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' && i > 0 {
            let after = &line[i + 1..];
            let digit_end = after.bytes().take_while(|c| c.is_ascii_digit()).count();
            if digit_end == 0 {
                continue;
            }
            let ln = after[..digit_end].parse::<usize>().ok()?;
            let rest = &after[digit_end..];
            if rest.starts_with(':') {
                let path = line[..i].trim();
                if (path.contains('/') || path.contains('.')) && !path.contains(' ') {
                    return Some((path, ln, rest.trim_start_matches(':').trim()));
                }
            }
        }
    }
    None
}

fn parse_paren_path_line(line: &str) -> Option<(&str, usize, &str)> {
    let open = line.find('(')?;
    let close = line[open + 1..].find(')')? + open + 1;
    let inside = &line[open + 1..close];
    let line_str = inside.split(',').next()?.trim();
    let ln = line_str.parse::<usize>().ok()?;
    let path = line[..open].trim();
    if !(path.contains('/') || path.contains('.')) || path.contains(' ') {
        return None;
    }
    let msg = line[close + 1..].trim_start_matches(':').trim();
    Some((path, ln, msg))
}

fn paths_match(diag_path: &str, attr: &LineAttribution) -> bool {
    let dp = diag_path.replace('\\', "/");
    let rp = attr.raw_path.replace('\\', "/");
    let cp = attr.canon_path.to_string_lossy().replace('\\', "/");
    dp == rp
        || dp == cp
        || cp.ends_with(&format!("/{dp}"))
        || rp.ends_with(&format!("/{dp}"))
        || dp.ends_with(&format!("/{rp}"))
}

fn find_culprit_ops(diags: &[DiagnosticLoc], attrs: &[LineAttribution]) -> BTreeSet<usize> {
    let mut culprits = BTreeSet::new();
    for diag in diags {
        for attr in attrs {
            if paths_match(&diag.path, attr)
                && diag.line >= attr.new_start_line
                && diag.line <= attr.new_end_line
            {
                culprits.insert(attr.op_index);
            }
        }
    }
    culprits
}

fn collect_op_diagnostics(
    op_index: usize,
    diags: &[DiagnosticLoc],
    attrs: &[LineAttribution],
) -> Vec<String> {
    let mut out = Vec::new();
    for diag in diags {
        if attrs.iter().any(|a| {
            a.op_index == op_index
                && paths_match(&diag.path, a)
                && diag.line >= a.new_start_line
                && diag.line <= a.new_end_line
        }) {
            out.push(format!("{}:{}: {}", diag.path, diag.line, diag.message));
        }
    }
    out
}

fn format_dry_run_report(plan: &TxPlan, ops: &[TxOp]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "status: dry_run\noperations: {}\nfiles: {}\n",
        ops.len(),
        plan.files.len()
    ));
    for f in &plan.files {
        let old_s = f.old_sha256.as_deref().unwrap_or("<missing>");
        let new_s = f.new_sha256.as_deref().unwrap_or("<deleted>");
        let kind = match &f.action {
            PlannedAction::Write { .. } => "write",
            PlannedAction::Delete => "delete",
        };
        out.push_str(&format!(
            "- {kind} {} lines {}->{} sha256 {}->{}\n",
            f.raw_path, f.lines_before, f.lines_after, old_s, new_s
        ));
    }
    for attr in &plan.attributions {
        let agent = attr.agent_id.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "  op[{}] agent={agent} {}:{}-{}\n",
            attr.op_index, attr.raw_path, attr.new_start_line, attr.new_end_line
        ));
    }
    let mut diffs = String::new();
    for f in &plan.files {
        let old_text = match &f.original {
            OriginalFileState::Existed(bytes) => String::from_utf8_lossy(bytes),
            OriginalFileState::Missing { .. } => std::borrow::Cow::Borrowed(""),
        };
        let new_text = match &f.action {
            PlannedAction::Write { bytes, .. } => String::from_utf8_lossy(bytes),
            PlannedAction::Delete => std::borrow::Cow::Borrowed(""),
        };
        let diff = crate::tx_engine::render_unified_diff(&f.raw_path, &old_text, &new_text, 3, 200);
        if !diff.trim().is_empty() {
            if !diffs.is_empty() && !diffs.ends_with('\n') {
                diffs.push('\n');
            }
            diffs.push_str(&diff);
        }
    }
    if !diffs.is_empty() {
        out.push_str("--- diff ---\n");
        out.push_str(&diffs);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn format_commit_report(
    plan: &TxPlan,
    verify: Option<&VerifyOutcome>,
    quarantined: &[QuarantinedOp],
) -> String {
    let mut out = String::new();
    let status = if quarantined.is_empty() {
        "committed"
    } else {
        "partially_promoted"
    };
    out.push_str(&format!(
        "status: {status}\nfiles_committed: {}\n",
        plan.files.len()
    ));
    for f in &plan.files {
        let old_s = f.old_sha256.as_deref().unwrap_or("<missing>");
        let new_s = f.new_sha256.as_deref().unwrap_or("<deleted>");
        out.push_str(&format!(
            "- {} lines {}->{} sha256 {}->{}\n",
            f.raw_path, f.lines_before, f.lines_after, old_s, new_s
        ));
    }
    if let Some(v) = verify {
        out.push_str(&format!(
            "verify_exit_code: {}\nverify_elapsed_ms: {}\n",
            v.exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string()),
            v.elapsed_ms
        ));
    }
    if !quarantined.is_empty() {
        out.push_str(&format!("quarantined_ops: {}\n", quarantined.len()));
        for q in quarantined {
            let agent = q.agent_id.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "- op[{}] agent={agent} path={}\n",
                q.index, q.raw_path
            ));
            for r in &q.reasons {
                out.push_str(&format!("  reason: {r}\n"));
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn format_failure_report(
    status: &str,
    rollback_line: &str,
    outcome: &VerifyOutcome,
    diagnostics: &[DiagnosticLoc],
    culprits: &BTreeSet<usize>,
    attributions: &[LineAttribution],
    note: Option<&str>,
    roots: &[&Path],
    plan: Option<&TxPlan>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "status: {status}\n{rollback_line}\nexit_code: {}\ntimed_out: {}\nelapsed_ms: {}\n",
        outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string()),
        outcome.timed_out,
        outcome.elapsed_ms
    ));
    if let Some(n) = note {
        out.push_str(&format!("note: {n}\n"));
    }
    if !culprits.is_empty() {
        out.push_str("--- attribution ---\n");
        for idx in culprits {
            if let Some(attr) = attributions.iter().find(|a| a.op_index == *idx) {
                let agent = attr.agent_id.as_deref().unwrap_or("-");
                out.push_str(&format!(
                    "- op[{idx}] agent={agent} {}:{}-{}\n",
                    attr.raw_path, attr.new_start_line, attr.new_end_line
                ));
            } else {
                out.push_str(&format!("- op[{idx}]\n"));
            }
        }
    }
    if !diagnostics.is_empty() {
        out.push_str("--- diagnostics ---\n");
        for d in diagnostics {
            out.push_str(&format!("- {}:{}: {}\n", d.path, d.line, d.message));
        }
    }

    let mut overlay_buffers: HashMap<PathBuf, Vec<u8>> = HashMap::new();
    if let Some(p) = plan {
        for f in &p.files {
            if let PlannedAction::Write { bytes, .. } = &f.action {
                overlay_buffers.insert(f.canon_path.clone(), bytes.clone());
                overlay_buffers.insert(PathBuf::from(&f.raw_path), bytes.clone());
            }
        }
    }
    let combined_compiler_output = format!("{}\n{}", outcome.stdout, outcome.stderr);
    let micro_repair = crate::tx_engine::extract_micro_repair_packets(
        &combined_compiler_output,
        roots,
        &overlay_buffers,
        8,
    );
    if !micro_repair.trim().is_empty() {
        out.push_str("--- micro_repair ---\n");
        out.push_str(&micro_repair);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    if !outcome.stdout.is_empty() {
        out.push_str("--- stdout ---\n");
        out.push_str(&outcome.stdout);
        if outcome.stdout_truncated {
            out.push_str("\n[stdout truncated]");
        }
        out.push('\n');
    }
    if !outcome.stderr.is_empty() {
        out.push_str("--- stderr ---\n");
        out.push_str(&outcome.stderr);
        if outcome.stderr_truncated {
            out.push_str("\n[stderr truncated]");
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::CancelToken;

    #[test]
    fn allocate_cleanroom_dir_is_unique_and_0700() {
        let d1 = allocate_cleanroom_dir().unwrap();
        let d2 = allocate_cleanroom_dir().unwrap();
        assert_ne!(d1, d2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [&d1, &d2] {
                let meta = fs::symlink_metadata(d).unwrap();
                assert!(!meta.file_type().is_symlink());
                assert!(meta.is_dir());
                assert_eq!(meta.permissions().mode() & 0o777, 0o700);
            }
        }

        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn ephemeral_cargo_target_base_is_private_0700() {
        let base = ephemeral_cargo_target_base().unwrap();
        assert!(base.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::symlink_metadata(&base).unwrap();
            assert!(!meta.file_type().is_symlink());
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn run_fast_rmeta_with_options_honors_cancellation() {
        let dir = allocate_cleanroom_dir().unwrap();
        let cancel = CancelToken::new();
        cancel.cancel(Some("user cancelled".to_string()));
        let ctx = ExecContext::new(Some(cancel), None, None);

        let res = run_fast_rmeta_with_options(&dir, None, 10, Some(&ctx));
        let _ = fs::remove_dir_all(&dir);
        match res {
            Err(ToolError::Cancelled(msg)) => assert!(msg.contains("cancelled")),
            other => panic!("expected Cancelled error, got: {other:?}"),
        }
    }

    #[test]
    fn pre_wave_unsat_gate_rejects_contradiction_without_touching_disk() {
        let dir = allocate_cleanroom_dir().unwrap();
        let header_rs = dir.join("header.rs");
        let ring_rs = dir.join("ring.rs");
        fs::write(&header_rs, "pub const HEADER_BYTES: usize = 128;\n").unwrap();
        let orig_ring = "pub const RING_BYTES: usize = 1024;\n";
        fs::write(&ring_rs, orig_ring).unwrap();

        let cfg = crate::config::build_local_cli_config(Some(&dir), false).expect("test config");

        // Attempt to shrink RING_BYTES to 64 while invariant requires HEADER_BYTES + 64 <= RING_BYTES.
        let bad_args = JsonValue::object(vec![
            (
                "operations",
                JsonValue::Array(vec![JsonValue::object(vec![
                    ("op", JsonValue::str("write")),
                    ("path", JsonValue::str("ring.rs")),
                    (
                        "content",
                        JsonValue::str("pub const RING_BYTES: usize = 64;\n"),
                    ),
                ])]),
            ),
            (
                "invariants",
                JsonValue::Array(vec![
                    JsonValue::str("RING_BYTES in 32..=4096"),
                    JsonValue::str("HEADER_BYTES + 64 <= RING_BYTES"),
                ]),
            ),
        ]);
        let mut ctx = ExecContext::new(None, None, None);
        let err = tool_apply_transaction_ctx(&bad_args, &cfg, None, &mut ctx)
            .expect_err("expected UNSAT gate rejection");
        match err {
            ToolError::Message(msg) => {
                assert!(msg.contains("status: unsat_rejected"), "got: {msg}");
                assert!(msg.contains("Status: UNSAT"), "got: {msg}");
                assert!(
                    msg.contains("HEADER_BYTES + 64 <= RING_BYTES"),
                    "got: {msg}"
                );
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
        // Verify disk was NEVER touched!
        assert_eq!(fs::read_to_string(&ring_rs).unwrap(), orig_ring);

        // Now propose RING_BYTES = 512, which satisfies both invariants -> commits cleanly!
        let ok_args = JsonValue::object(vec![
            (
                "operations",
                JsonValue::Array(vec![JsonValue::object(vec![
                    ("op", JsonValue::str("write")),
                    ("path", JsonValue::str("ring.rs")),
                    (
                        "content",
                        JsonValue::str("pub const RING_BYTES: usize = 512;\n"),
                    ),
                ])]),
            ),
            (
                "invariants",
                JsonValue::Array(vec![
                    JsonValue::str("RING_BYTES in 32..=4096"),
                    JsonValue::str("HEADER_BYTES + 64 <= RING_BYTES"),
                ]),
            ),
        ]);
        let ok_out = tool_apply_transaction_ctx(&ok_args, &cfg, None, &mut ctx)
            .expect("expected SAT transaction to commit");
        assert!(ok_out.contains("status: committed"));
        assert!(ok_out.contains("Status: SAT"));
        assert_eq!(
            fs::read_to_string(&ring_rs).unwrap(),
            "pub const RING_BYTES: usize = 512;\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
