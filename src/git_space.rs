//! Zero-worktree Git object staging ("Git Space") for parallel multi-agent edits.
//!
//! Stage A (`v0.7.2`) stores wave state as Git blob objects referenced by
//! `refs/localscale/space/waves/<wave_id>` without creating untracked files or
//! touching `.git/index.lock` (`GIT_OPTIONAL_LOCKS=0`).

#![forbid(unsafe_code)]

use crate::config::{
    Config, MAX_CMD_OUTPUT_BYTES, build_local_cli_config, create_private_temp_dir, now_unix,
};
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError};
use crate::tools::resolve_config_real_path;
use crate::tx::{FastRmetaOutcome, run_fast_rmeta};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const WAVES_REF_PREFIX: &str = "refs/localscale/space/waves/";
const INTEGRATED_REF_PREFIX: &str = "refs/localscale/space/integrated/";
const LOCK_FILENAME: &str = "localscale_space.lock";
const LOCK_BACKOFF: Duration = Duration::from_millis(10);
const LOCK_TIMEOUT: Duration = Duration::from_secs(15);
const LOCK_STALE_AFTER: Duration = Duration::from_secs(60);
const MAX_ID_LEN: usize = 64;
const MAX_FILES_PER_STAGE: usize = 64;
const DEFAULT_WAVE_ID: &str = "default";
const DEFAULT_AGENT_ID: &str = "worker";
const DEFAULT_BASE_REF: &str = "HEAD";

/// RAII guard for `<git_common_dir>/localscale_space.lock`.
struct SpaceLockGuard {
    lock_path: PathBuf,
}

impl SpaceLockGuard {
    fn acquire(git_common_dir: &Path) -> Result<Self, String> {
        let lock_path = git_common_dir.join(LOCK_FILENAME);
        let deadline = Instant::now() + LOCK_TIMEOUT;

        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "pid={} ts={}", std::process::id(), now_unix());
                    return Ok(Self { lock_path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if is_stale_lock(&lock_path) {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "timed out acquiring git_space lock after {}s: {}",
                            LOCK_TIMEOUT.as_secs(),
                            lock_path.display()
                        ));
                    }
                    thread::sleep(LOCK_BACKOFF);
                }
                Err(err) => {
                    return Err(format!(
                        "failed to create git_space lock '{}': {err}",
                        lock_path.display()
                    ));
                }
            }
        }
    }
}

impl Drop for SpaceLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn is_stale_lock(lock_path: &Path) -> bool {
    let Ok(meta) = fs::metadata(lock_path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age > LOCK_STALE_AFTER)
        .unwrap_or(false)
}

/// RAII guard that removes a temporary directory on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Persisted wave state stored as a Git blob under `refs/localscale/space/waves/<wave_id>`.
#[derive(Clone, Debug)]
struct WaveState {
    wave_id: String,
    base_oid: String,
    created_at: u64,
    /// Map of `agent_id -> (repo_rel_path -> Option<blob_oid>)`.
    /// `None` represents a staged deletion.
    agents: BTreeMap<String, BTreeMap<String, Option<String>>>,
}

impl WaveState {
    fn new(wave_id: String, base_oid: String) -> Self {
        Self {
            wave_id,
            base_oid,
            created_at: now_unix(),
            agents: BTreeMap::new(),
        }
    }

    fn to_json(&self) -> JsonValue {
        let mut agents_entries = Vec::with_capacity(self.agents.len());
        for (agent_id, files) in &self.agents {
            let mut file_entries = Vec::with_capacity(files.len());
            for (rel_path, blob_opt) in files {
                let val = match blob_opt {
                    Some(oid) => JsonValue::String(oid.clone()),
                    None => JsonValue::Null,
                };
                file_entries.push((rel_path.as_str(), val));
            }
            agents_entries.push((agent_id.as_str(), JsonValue::object(file_entries)));
        }

        JsonValue::object(vec![
            ("wave_id", JsonValue::String(self.wave_id.clone())),
            ("base_oid", JsonValue::String(self.base_oid.clone())),
            ("created_at", JsonValue::int(self.created_at as i64)),
            ("agents", JsonValue::object(agents_entries)),
        ])
    }

    fn from_json(value: &JsonValue) -> Result<Self, String> {
        let wave_id = value
            .get("wave_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "wave state missing 'wave_id'".to_string())?
            .to_string();
        validate_id(&wave_id, "wave_id")?;

        let base_oid = value
            .get("base_oid")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "wave state missing 'base_oid'".to_string())?
            .to_string();
        validate_oid(&base_oid)?;

        let created_at = value
            .get("created_at")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);

        let mut agents = BTreeMap::new();
        if let Some(agents_obj) = value.get("agents").and_then(JsonValue::as_object) {
            for (agent_id, files_val) in agents_obj {
                let mut files = BTreeMap::new();
                let files_obj = files_val
                    .as_object()
                    .ok_or_else(|| format!("agent '{agent_id}' entry is not an object"))?;
                for (rel_path, oid_val) in files_obj {
                    let blob_opt = match oid_val {
                        JsonValue::Null => None,
                        JsonValue::String(s) => {
                            validate_oid(s)?;
                            Some(s.clone())
                        }
                        _ => {
                            return Err(format!(
                                "invalid blob oid for agent '{agent_id}' path '{rel_path}'"
                            ));
                        }
                    };
                    files.insert(rel_path.clone(), blob_opt);
                }
                agents.insert(agent_id.clone(), files);
            }
        }

        Ok(Self {
            wave_id,
            base_oid,
            created_at,
            agents,
        })
    }

    fn all_changed_paths(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for files in self.agents.values() {
            for path in files.keys() {
                set.insert(path.clone());
            }
        }
        set
    }
}

struct RepoContext {
    repo_root: PathBuf,
    git_common_dir: PathBuf,
}

impl RepoContext {
    fn discover(cwd: &Path) -> Result<Self, String> {
        let top = git_stdout(cwd, &["rev-parse", "--show-toplevel"], None)?;
        let repo_root = PathBuf::from(top.trim())
            .canonicalize()
            .map_err(|e| format!("failed to canonicalize repo root '{}': {e}", top.trim()))?;

        let common_raw = git_stdout(&repo_root, &["rev-parse", "--git-common-dir"], None)?;
        let common_path = PathBuf::from(common_raw.trim());
        let git_common_dir = if common_path.is_absolute() {
            common_path
        } else {
            repo_root.join(common_path)
        };
        let git_common_dir = git_common_dir
            .canonicalize()
            .map_err(|e| format!("failed to canonicalize git common dir: {e}"))?;

        Ok(Self {
            repo_root,
            git_common_dir,
        })
    }
}

fn validate_id(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_ID_LEN {
        return Err(format!("{label} must be 1..={MAX_ID_LEN} characters"));
    }
    if raw == "." || raw == ".." || raw.contains("..") || raw.starts_with('-') {
        return Err(format!("invalid {label} '{raw}'"));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("{label} '{raw}' must match [A-Za-z0-9._-] only"));
    }
    Ok(())
}

fn validate_oid(oid: &str) -> Result<(), String> {
    let valid_len = oid.len() == 40 || oid.len() == 64;
    if !valid_len || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid git object id '{oid}'"));
    }
    Ok(())
}

fn validate_target_ref(ref_name: &str) -> Result<(), String> {
    if !ref_name.starts_with("refs/localscale/") && !ref_name.starts_with("refs/heads/") {
        return Err(format!(
            "target_ref '{ref_name}' must start with 'refs/localscale/' or 'refs/heads/'"
        ));
    }
    if ref_name.contains("..") || ref_name.ends_with('/') || ref_name.ends_with(".lock") {
        return Err(format!("invalid target_ref '{ref_name}'"));
    }
    Ok(())
}

fn wave_ref(wave_id: &str) -> String {
    format!("{WAVES_REF_PREFIX}{wave_id}")
}

fn integrated_ref(wave_id: &str) -> String {
    format!("{INTEGRATED_REF_PREFIX}{wave_id}")
}

fn check_cancelled(ctx: &ExecContext<'_>) -> Result<(), ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    Ok(())
}

fn git_cmd(cwd: &Path, args: &[&str], index_file: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args);
    if let Some(idx) = index_file {
        cmd.env("GIT_INDEX_FILE", idx);
    }
    cmd
}

fn git_run_raw(
    cwd: &Path,
    args: &[&str],
    index_file: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
) -> Result<(i32, Vec<u8>, String), String> {
    let mut cmd = git_cmd(cwd, args, index_file);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn git {}: {e}", args.join(" ")))?;

    if let Some(data) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(data)
            .map_err(|e| format!("failed to write stdin to git {}: {e}", args.join(" ")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for git {}: {e}", args.join(" ")))?;
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Ok((code, output.stdout, stderr))
}

fn git_stdout(cwd: &Path, args: &[&str], index_file: Option<&Path>) -> Result<String, String> {
    let (code, stdout, stderr) = git_run_raw(cwd, args, index_file, None)?;
    if code != 0 {
        return Err(format!(
            "git {} failed (exit {code}): {stderr}",
            args.join(" ")
        ));
    }
    Ok(String::from_utf8_lossy(&stdout).to_string())
}

fn git_hash_object_blob(repo_root: &Path, bytes: &[u8]) -> Result<String, String> {
    let (code, stdout, stderr) = git_run_raw(
        repo_root,
        &["hash-object", "-w", "--stdin"],
        None,
        Some(bytes),
    )?;
    if code != 0 {
        return Err(format!(
            "git hash-object -w --stdin failed (exit {code}): {stderr}"
        ));
    }
    let oid = String::from_utf8_lossy(&stdout).trim().to_string();
    validate_oid(&oid)?;
    Ok(oid)
}

fn git_cat_file_blob(repo_root: &Path, oid: &str) -> Result<Vec<u8>, String> {
    validate_oid(oid)?;
    let (code, stdout, stderr) = git_run_raw(repo_root, &["cat-file", "blob", oid], None, None)?;
    if code != 0 {
        return Err(format!(
            "git cat-file blob {oid} failed (exit {code}): {stderr}"
        ));
    }
    Ok(stdout)
}

fn load_wave_state(repo_root: &Path, wave_id: &str) -> Result<Option<WaveState>, String> {
    let r = wave_ref(wave_id);
    let (code, stdout, stderr) =
        git_run_raw(repo_root, &["rev-parse", "--verify", &r], None, None)?;
    if code != 0 {
        if stderr.contains("Needed a single revision") || stderr.is_empty() {
            return Ok(None);
        }
        let (sc, _, _) = git_run_raw(
            repo_root,
            &["show-ref", "--verify", "--quiet", &r],
            None,
            None,
        )?;
        if sc != 0 {
            return Ok(None);
        }
        return Err(format!("failed to resolve wave ref '{r}': {stderr}"));
    }
    let blob_oid = String::from_utf8_lossy(&stdout).trim().to_string();
    let raw = git_cat_file_blob(repo_root, &blob_oid)?;
    let text = String::from_utf8(raw)
        .map_err(|e| format!("wave state for '{wave_id}' is not valid UTF-8: {e}"))?;
    let json = JsonValue::parse(&text)
        .map_err(|e| format!("wave state for '{wave_id}' is invalid JSON: {e}"))?;
    WaveState::from_json(&json).map(Some)
}

fn save_wave_state(repo_root: &Path, state: &WaveState) -> Result<String, String> {
    let serialized = state.to_json().to_json_string();
    let blob_oid = git_hash_object_blob(repo_root, serialized.as_bytes())?;
    let r = wave_ref(&state.wave_id);
    git_stdout(repo_root, &["update-ref", &r, &blob_oid], None)?;
    Ok(blob_oid)
}

fn delete_wave_ref(repo_root: &Path, wave_id: &str) -> Result<(), String> {
    let r = wave_ref(wave_id);
    let (code, _, stderr) = git_run_raw(repo_root, &["update-ref", "-d", &r], None, None)?;
    if code != 0 {
        return Err(format!("failed to delete wave ref '{r}': {stderr}"));
    }
    Ok(())
}

fn list_wave_ids(repo_root: &Path) -> Result<Vec<String>, String> {
    let (code, stdout, stderr) = git_run_raw(
        repo_root,
        &["for-each-ref", "--format=%(refname)", WAVES_REF_PREFIX],
        None,
        None,
    )?;
    if code != 0 {
        return Err(format!("git for-each-ref failed (exit {code}): {stderr}"));
    }
    let mut ids = Vec::new();
    for line in String::from_utf8_lossy(&stdout).lines() {
        let trimmed = line.trim();
        if let Some(id) = trimmed.strip_prefix(WAVES_REF_PREFIX)
            && !id.is_empty()
        {
            ids.push(id.to_string());
        }
    }
    ids.sort();
    Ok(ids)
}

fn normalize_repo_rel_path(canon_path: &Path, repo_root: &Path) -> Result<String, String> {
    let rel = canon_path.strip_prefix(repo_root).map_err(|_| {
        format!(
            "path '{}' is outside git repository root '{}'",
            canon_path.display(),
            repo_root.display()
        )
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let text = s
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path component in '{}'", rel.display()))?;
                parts.push(text);
            }
            Component::CurDir => {}
            _ => {
                return Err(format!(
                    "disallowed path component in repo-relative path '{}'",
                    rel.display()
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err("file path must not be the repository root".to_string());
    }
    let joined = parts.join("/");
    if joined == ".git" || joined.starts_with(".git/") {
        return Err(format!("refusing to stage path inside .git: '{joined}'"));
    }
    Ok(joined)
}

fn resolve_base_oid(repo_root: &Path, base_ref: &str) -> Result<String, String> {
    let rev = format!("{base_ref}^{{commit}}");
    let out = git_stdout(repo_root, &["rev-parse", "--verify", &rev], None)?;
    let oid = out.trim().to_string();
    validate_oid(&oid)?;
    Ok(oid)
}

fn build_agent_commit(
    repo: &RepoContext,
    base_oid: &str,
    agent_id: &str,
    files: &BTreeMap<String, Option<String>>,
) -> Result<String, String> {
    let idx_dir = create_private_temp_dir(&repo.git_common_dir, "ls_idx")
        .map_err(|e| format!("failed to create temp index dir: {e}"))?;
    let idx_guard = TempDirGuard::new(idx_dir);
    let idx_file = idx_guard.path().join("index");

    git_stdout(&repo.repo_root, &["read-tree", base_oid], Some(&idx_file))?;

    for (rel_path, blob_opt) in files {
        match blob_opt {
            Some(oid) => {
                let cacheinfo = format!("100644,{oid},{rel_path}");
                git_stdout(
                    &repo.repo_root,
                    &["update-index", "--add", "--cacheinfo", &cacheinfo],
                    Some(&idx_file),
                )?;
            }
            None => {
                git_stdout(
                    &repo.repo_root,
                    &["update-index", "--force-remove", "--", rel_path],
                    Some(&idx_file),
                )?;
            }
        }
    }

    let tree_oid = git_stdout(&repo.repo_root, &["write-tree"], Some(&idx_file))?
        .trim()
        .to_string();
    validate_oid(&tree_oid)?;

    let msg = format!("localscale git_space agent {agent_id}");
    let commit_oid = git_stdout(
        &repo.repo_root,
        &["commit-tree", &tree_oid, "-p", base_oid, "-m", &msg],
        None,
    )?
    .trim()
    .to_string();
    validate_oid(&commit_oid)?;
    Ok(commit_oid)
}

fn merge_two_commits_from_base(
    repo_root: &Path,
    base_oid: &str,
    acc_commit: &str,
    agent_commit: &str,
) -> Result<String, (String, Vec<String>)> {
    let merge_base_arg = format!("--merge-base={base_oid}");
    let (code, stdout, stderr) = git_run_raw(
        repo_root,
        &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            &merge_base_arg,
            acc_commit,
            agent_commit,
        ],
        None,
        None,
    )
    .map_err(|e| (e, Vec::new()))?;

    let (code, stdout, stderr) = if code != 0 && stderr.contains("unknown option") {
        git_run_raw(
            repo_root,
            &[
                "merge-tree",
                "--write-tree",
                "--name-only",
                acc_commit,
                agent_commit,
            ],
            None,
            None,
        )
        .map_err(|e| (e, Vec::new()))?
    } else {
        (code, stdout, stderr)
    };

    let out_str = String::from_utf8_lossy(&stdout);
    let mut lines = out_str.lines();
    if code == 0 {
        let tree_oid = lines.next().unwrap_or("").trim().to_string();
        if let Err(e) = validate_oid(&tree_oid) {
            return Err((format!("invalid merged tree oid: {e}"), Vec::new()));
        }
        return Ok(tree_oid);
    }

    let mut conflicts = Vec::new();
    let _tree_line = lines.next();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        conflicts.push(trimmed.to_string());
    }
    let msg = if stderr.is_empty() {
        "merge conflict".to_string()
    } else {
        stderr
    };
    Err((msg, conflicts))
}

fn run_cleanroom_verify(
    repo: &RepoContext,
    merged_tree_oid: &str,
    fast_rmeta: bool,
    verify_command: Option<&str>,
) -> Result<(), String> {
    let cleanroom = create_private_temp_dir(&std::env::temp_dir(), "ls_space_verify")
        .map_err(|e| format!("failed to create cleanroom dir: {e}"))?;
    let cleanroom_guard = TempDirGuard::new(cleanroom);

    let idx_dir = create_private_temp_dir(&repo.git_common_dir, "ls_idx_verify")
        .map_err(|e| format!("failed to create cleanroom temp index dir: {e}"))?;
    let idx_guard = TempDirGuard::new(idx_dir);
    let idx_file = idx_guard.path().join("index");

    git_stdout(
        &repo.repo_root,
        &["read-tree", merged_tree_oid],
        Some(&idx_file),
    )?;

    let mut prefix = cleanroom_guard.path().to_string_lossy().into_owned();
    if !prefix.ends_with(std::path::MAIN_SEPARATOR) {
        prefix.push(std::path::MAIN_SEPARATOR);
    }
    let prefix_arg = format!("--prefix={prefix}");
    git_stdout(
        &repo.repo_root,
        &["checkout-index", "-a", "-f", &prefix_arg],
        Some(&idx_file),
    )?;

    if fast_rmeta {
        match run_fast_rmeta(cleanroom_guard.path()) {
            FastRmetaOutcome::Executed(res) => {
                if res.timed_out || res.exit_code != 0 {
                    return Err(format!(
                        "fast_rmeta failed in cleanroom (exit={}, timed_out={}): {}",
                        res.exit_code,
                        res.timed_out,
                        res.stderr.trim()
                    ));
                }
            }
            FastRmetaOutcome::Ineligible(reason) => {
                return Err(format!("fast_rmeta ineligible in cleanroom: {reason}"));
            }
        }
    }

    if let Some(cmd_str) = verify_command {
        let output = Command::new("sh")
            .arg("-c")
            .arg(cmd_str)
            .current_dir(cleanroom_guard.path())
            .env("GIT_OPTIONAL_LOCKS", "0")
            .output()
            .map_err(|e| format!("failed to execute verify_command: {e}"))?;
        if !output.status.success() {
            let code = output.status.code().unwrap_or(-1);
            let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if stdout.len() > MAX_CMD_OUTPUT_BYTES {
                stdout.truncate(MAX_CMD_OUTPUT_BYTES);
            }
            if stderr.len() > MAX_CMD_OUTPUT_BYTES {
                stderr.truncate(MAX_CMD_OUTPUT_BYTES);
            }
            return Err(format!(
                "verify_command failed in cleanroom (exit {code})\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ));
        }
    }

    Ok(())
}

fn sync_worktree_from_tree(
    repo: &RepoContext,
    base_oid: &str,
    merged_tree_oid: &str,
) -> Result<(), String> {
    let diff_out = git_stdout(
        &repo.repo_root,
        &[
            "diff-tree",
            "-r",
            "--name-status",
            "--no-renames",
            base_oid,
            merged_tree_oid,
        ],
        None,
    )?;

    for line in diff_out.lines() {
        let Some((status, rel_path)) = line.split_once('\t') else {
            continue;
        };
        let target_path = repo.repo_root.join(rel_path);
        match status {
            "D" => {
                if target_path.exists() {
                    fs::remove_file(&target_path)
                        .map_err(|e| format!("failed to remove '{rel_path}': {e}"))?;
                }
            }
            _ => {
                let spec = format!("{merged_tree_oid}:{rel_path}");
                let (code, bytes, stderr) =
                    git_run_raw(&repo.repo_root, &["cat-file", "blob", &spec], None, None)?;
                if code != 0 {
                    return Err(format!("failed to read merged blob '{spec}': {stderr}"));
                }
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("failed to create parent dir for '{rel_path}': {e}")
                    })?;
                }
                let tmp_name = format!(".localscale_tmp_{}_{}", std::process::id(), now_unix());
                let tmp_path = target_path
                    .parent()
                    .unwrap_or(&repo.repo_root)
                    .join(tmp_name);
                fs::write(&tmp_path, &bytes)
                    .map_err(|e| format!("failed to write temp file for '{rel_path}': {e}"))?;
                fs::rename(&tmp_path, &target_path)
                    .map_err(|e| format!("failed to rename temp file to '{rel_path}': {e}"))?;
            }
        }
    }

    Ok(())
}

fn current_head_branch_ref(repo_root: &Path) -> Result<String, String> {
    let (code, stdout, stderr) =
        git_run_raw(repo_root, &["symbolic-ref", "-q", "HEAD"], None, None)?;
    if code != 0 {
        return Err(format!(
            "cannot promote_head when HEAD is detached or unreadable: {stderr}"
        ));
    }
    let branch_ref = String::from_utf8_lossy(&stdout).trim().to_string();
    validate_target_ref(&branch_ref)?;
    Ok(branch_ref)
}

fn handle_status(repo: &RepoContext, wave_id: Option<&str>) -> Result<String, String> {
    if let Some(id) = wave_id {
        validate_id(id, "wave_id")?;
        let Some(state) = load_wave_state(&repo.repo_root, id)? else {
            return Ok(JsonValue::object(vec![
                ("status", JsonValue::str("not_found")),
                ("wave_id", JsonValue::str(id)),
            ])
            .to_json_string());
        };
        let mut obj = state.to_json();
        if let JsonValue::Object(ref mut map) = obj {
            map.insert("status".to_string(), JsonValue::str("active"));
        }
        return Ok(obj.to_json_string());
    }

    handle_list(repo)
}

fn handle_list(repo: &RepoContext) -> Result<String, String> {
    let ids = list_wave_ids(&repo.repo_root)?;
    let mut waves = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(state) = load_wave_state(&repo.repo_root, &id)? {
            let changed: Vec<JsonValue> = state
                .all_changed_paths()
                .into_iter()
                .map(JsonValue::String)
                .collect();
            let agent_names: Vec<JsonValue> = state
                .agents
                .keys()
                .map(|a| JsonValue::String(a.clone()))
                .collect();
            waves.push(JsonValue::object(vec![
                ("wave_id", JsonValue::String(state.wave_id)),
                ("base_oid", JsonValue::String(state.base_oid)),
                ("created_at", JsonValue::int(state.created_at as i64)),
                ("agents", JsonValue::Array(agent_names)),
                ("files_changed", JsonValue::Array(changed)),
            ]));
        }
    }
    Ok(JsonValue::object(vec![
        ("status", JsonValue::str("ok")),
        ("waves", JsonValue::Array(waves)),
    ])
    .to_json_string())
}

fn handle_stage(args: &JsonValue, config: &Config, repo: &RepoContext) -> Result<String, String> {
    if let Err(e) = config.check_writable(&repo.repo_root) {
        return Err(format!("git_space stage rejected: {e}"));
    }

    let wave_id = args
        .get("wave_id")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_WAVE_ID);
    validate_id(wave_id, "wave_id")?;

    let agent_id = args
        .get("agent_id")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_AGENT_ID);
    validate_id(agent_id, "agent_id")?;

    let base_ref = args
        .get("base_ref")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_BASE_REF);
    let lease_token = args.get("lease_token").and_then(JsonValue::as_str);

    let files_arr = match args.get("files") {
        Some(JsonValue::Array(arr)) => arr,
        _ => return Err("stage requires 'files' array".to_string()),
    };
    if files_arr.is_empty() || files_arr.len() > MAX_FILES_PER_STAGE {
        return Err(format!(
            "stage 'files' must contain 1..={MAX_FILES_PER_STAGE} items"
        ));
    }

    let _lock = SpaceLockGuard::acquire(&repo.git_common_dir)?;

    let resolved_base_oid = resolve_base_oid(&repo.repo_root, base_ref)?;
    let mut state = match load_wave_state(&repo.repo_root, wave_id)? {
        Some(existing) => {
            if existing.base_oid != resolved_base_oid {
                return Err(format!(
                    "base_ref drift detected for wave '{wave_id}': wave pinned to {}, requested '{base_ref}' resolves to {}",
                    existing.base_oid, resolved_base_oid
                ));
            }
            existing
        }
        None => WaveState::new(wave_id.to_string(), resolved_base_oid),
    };

    let mut staged_entries = Vec::with_capacity(files_arr.len());
    for item in files_arr {
        let raw_path = item
            .get("path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "each item in 'files' must include string 'path'".to_string())?;
        let delete = item
            .get("delete")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let canon_path = resolve_config_real_path(config, raw_path, false)?;
        config.check_writable(&canon_path)?;
        config
            .ownership
            .check_path_write(&canon_path, false, lease_token, config.require_lease)?;

        let rel_path = normalize_repo_rel_path(&canon_path, &repo.repo_root)?;
        let blob_opt = if delete {
            None
        } else {
            let content = item
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("file '{raw_path}' must provide 'content' when delete is false")
                })?;
            let oid = git_hash_object_blob(&repo.repo_root, content.as_bytes())?;
            Some(oid)
        };

        state
            .agents
            .entry(agent_id.to_string())
            .or_default()
            .insert(rel_path.clone(), blob_opt.clone());

        staged_entries.push(JsonValue::object(vec![
            ("path", JsonValue::String(rel_path)),
            ("delete", JsonValue::Bool(delete)),
            (
                "blob_oid",
                match blob_opt {
                    Some(oid) => JsonValue::String(oid),
                    None => JsonValue::Null,
                },
            ),
        ]));
    }

    let state_blob_oid = save_wave_state(&repo.repo_root, &state)?;
    Ok(JsonValue::object(vec![
        ("status", JsonValue::str("staged")),
        ("wave_id", JsonValue::str(wave_id)),
        ("agent_id", JsonValue::str(agent_id)),
        ("base_oid", JsonValue::String(state.base_oid)),
        ("state_blob_oid", JsonValue::String(state_blob_oid)),
        ("files", JsonValue::Array(staged_entries)),
    ])
    .to_json_string())
}

fn handle_integrate(
    args: &JsonValue,
    config: &Config,
    repo: &RepoContext,
) -> Result<String, String> {
    let wave_id = args
        .get("wave_id")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_WAVE_ID);
    validate_id(wave_id, "wave_id")?;

    let default_msg = format!("localscale git_space wave {wave_id}");
    let message = args
        .get("message")
        .and_then(JsonValue::as_str)
        .unwrap_or(&default_msg);
    let verify_command = args.get("verify_command").and_then(JsonValue::as_str);
    let fast_rmeta = args
        .get("fast_rmeta")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let promote_head = args
        .get("promote_head")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let target_ref = args.get("target_ref").and_then(JsonValue::as_str);
    let sync_worktree = args
        .get("sync_worktree")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let keep_wave = args
        .get("keep_wave")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    if (verify_command.is_some() || fast_rmeta) && !config.allow_exec {
        return Err(
            "integrate with verify_command/fast_rmeta requires allow_exec (disabled by --no-exec)"
                .to_string(),
        );
    }
    if let Some(tr) = target_ref {
        validate_target_ref(tr)?;
    }
    if (promote_head || target_ref.is_some() || sync_worktree)
        && !dry_run
        && let Err(e) = config.check_writable(&repo.repo_root)
    {
        return Err(format!("git_space integrate mutation rejected: {e}"));
    }

    let _lock = SpaceLockGuard::acquire(&repo.git_common_dir)?;

    let state = load_wave_state(&repo.repo_root, wave_id)?
        .ok_or_else(|| format!("wave '{wave_id}' does not exist"))?;

    if state.agents.is_empty() {
        return Err(format!("wave '{wave_id}' has no staged agents"));
    }

    let mut agent_commits: Vec<(String, String)> = Vec::with_capacity(state.agents.len());
    for (agent_id, files) in &state.agents {
        let commit_oid = build_agent_commit(repo, &state.base_oid, agent_id, files)?;
        agent_commits.push((agent_id.clone(), commit_oid));
    }

    let mut agents_merged: Vec<JsonValue> = Vec::with_capacity(agent_commits.len());
    let (first_agent, mut acc_commit) = agent_commits[0].clone();
    agents_merged.push(JsonValue::String(first_agent));
    let mut merged_tree_oid = git_stdout(
        &repo.repo_root,
        &["rev-parse", &format!("{acc_commit}^{{tree}}")],
        None,
    )?
    .trim()
    .to_string();

    for (agent_id, agent_commit) in &agent_commits[1..] {
        match merge_two_commits_from_base(
            &repo.repo_root,
            &state.base_oid,
            &acc_commit,
            agent_commit,
        ) {
            Ok(tree_oid) => {
                merged_tree_oid = tree_oid;
                let wrap_msg = format!("localscale git_space merge {agent_id}");
                acc_commit = git_stdout(
                    &repo.repo_root,
                    &[
                        "commit-tree",
                        &merged_tree_oid,
                        "-p",
                        &state.base_oid,
                        "-m",
                        &wrap_msg,
                    ],
                    None,
                )?
                .trim()
                .to_string();
                validate_oid(&acc_commit)?;
                agents_merged.push(JsonValue::String(agent_id.clone()));
            }
            Err((err_msg, conflicts)) => {
                let conflict_list = if conflicts.is_empty() {
                    err_msg
                } else {
                    format!("{err_msg}; conflicting paths: {}", conflicts.join(", "))
                };
                return Err(format!(
                    "merge conflict integrating agent '{agent_id}' in wave '{wave_id}': {conflict_list}"
                ));
            }
        }
    }

    if fast_rmeta || verify_command.is_some() {
        run_cleanroom_verify(repo, &merged_tree_oid, fast_rmeta, verify_command)?;
    }

    let files_changed: Vec<JsonValue> = state
        .all_changed_paths()
        .into_iter()
        .map(JsonValue::String)
        .collect();

    if dry_run {
        return Ok(JsonValue::object(vec![
            ("status", JsonValue::str("dry_run_ok")),
            ("wave_id", JsonValue::str(wave_id)),
            ("base_oid", JsonValue::String(state.base_oid)),
            ("merged_tree_oid", JsonValue::String(merged_tree_oid)),
            ("agents_merged", JsonValue::Array(agents_merged)),
            ("files_changed", JsonValue::Array(files_changed)),
        ])
        .to_json_string());
    }

    let final_oid = git_stdout(
        &repo.repo_root,
        &[
            "commit-tree",
            &merged_tree_oid,
            "-p",
            &state.base_oid,
            "-m",
            message,
        ],
        None,
    )?
    .trim()
    .to_string();
    validate_oid(&final_oid)?;

    let int_ref = integrated_ref(wave_id);
    git_stdout(&repo.repo_root, &["update-ref", &int_ref, &final_oid], None)?;

    let promoted_ref = if let Some(tr) = target_ref {
        git_stdout(
            &repo.repo_root,
            &["update-ref", tr, &final_oid, &state.base_oid],
            None,
        )?;
        Some(tr.to_string())
    } else if promote_head {
        let branch_ref = current_head_branch_ref(&repo.repo_root)?;
        git_stdout(
            &repo.repo_root,
            &["update-ref", &branch_ref, &final_oid, &state.base_oid],
            None,
        )?;
        Some(branch_ref)
    } else {
        None
    };

    if sync_worktree {
        sync_worktree_from_tree(repo, &state.base_oid, &merged_tree_oid)?;
    }

    if !keep_wave {
        delete_wave_ref(&repo.repo_root, wave_id)?;
    }

    Ok(JsonValue::object(vec![
        ("status", JsonValue::str("integrated")),
        ("wave_id", JsonValue::str(wave_id)),
        ("base_oid", JsonValue::String(state.base_oid)),
        ("merged_tree_oid", JsonValue::String(merged_tree_oid)),
        ("commit_oid", JsonValue::String(final_oid)),
        ("integrated_ref", JsonValue::String(int_ref)),
        (
            "promoted_ref",
            match promoted_ref {
                Some(r) => JsonValue::String(r),
                None => JsonValue::Null,
            },
        ),
        ("synced_worktree", JsonValue::Bool(sync_worktree)),
        ("kept_wave", JsonValue::Bool(keep_wave)),
        ("agents_merged", JsonValue::Array(agents_merged)),
        ("files_changed", JsonValue::Array(files_changed)),
    ])
    .to_json_string())
}

fn handle_abort(args: &JsonValue, repo: &RepoContext) -> Result<String, String> {
    let wave_id = args
        .get("wave_id")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_WAVE_ID);
    validate_id(wave_id, "wave_id")?;

    let _lock = SpaceLockGuard::acquire(&repo.git_common_dir)?;
    let existed = load_wave_state(&repo.repo_root, wave_id)?.is_some();
    if existed {
        delete_wave_ref(&repo.repo_root, wave_id)?;
    }
    Ok(JsonValue::object(vec![
        ("status", JsonValue::str("aborted")),
        ("wave_id", JsonValue::str(wave_id)),
        ("existed", JsonValue::Bool(existed)),
    ])
    .to_json_string())
}

/// Returns the MCP tool definition schema for `"git_space"`.
pub(crate) fn git_space_tool_def() -> JsonValue {
    let file_item_schema = JsonValue::object(vec![
        ("type", JsonValue::str("object")),
        ("additionalProperties", JsonValue::Bool(false)),
        ("required", JsonValue::Array(vec![JsonValue::str("path")])),
        (
            "properties",
            JsonValue::object(vec![
                (
                    "path",
                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                ),
                (
                    "content",
                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                ),
                (
                    "delete",
                    JsonValue::object(vec![("type", JsonValue::str("boolean"))]),
                ),
            ]),
        ),
    ]);

    JsonValue::object(vec![
        ("name", JsonValue::str("git_space")),
        (
            "description",
            JsonValue::str(
                "Zero-worktree Git object staging for parallel multi-agent edits (status, stage, list, integrate, abort).",
            ),
        ),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                ("additionalProperties", JsonValue::Bool(false)),
                ("required", JsonValue::Array(vec![JsonValue::str("action")])),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "action",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "enum",
                                    JsonValue::Array(vec![
                                        JsonValue::str("status"),
                                        JsonValue::str("stage"),
                                        JsonValue::str("list"),
                                        JsonValue::str("integrate"),
                                        JsonValue::str("abort"),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "cwd",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "wave_id",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "agent_id",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "base_ref",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "lease_token",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "files",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                ("items", file_item_schema),
                            ]),
                        ),
                        (
                            "message",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "verify_command",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "fast_rmeta",
                            JsonValue::object(vec![("type", JsonValue::str("boolean"))]),
                        ),
                        (
                            "promote_head",
                            JsonValue::object(vec![("type", JsonValue::str("boolean"))]),
                        ),
                        (
                            "target_ref",
                            JsonValue::object(vec![("type", JsonValue::str("string"))]),
                        ),
                        (
                            "sync_worktree",
                            JsonValue::object(vec![("type", JsonValue::str("boolean"))]),
                        ),
                        (
                            "dry_run",
                            JsonValue::object(vec![("type", JsonValue::str("boolean"))]),
                        ),
                        (
                            "keep_wave",
                            JsonValue::object(vec![("type", JsonValue::str("boolean"))]),
                        ),
                    ]),
                ),
            ]),
        ),
    ])
}

/// Executes the `"git_space"` MCP tool with cancellation support.
pub(crate) fn tool_git_space_ctx(
    args: &JsonValue,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    check_cancelled(ctx)?;

    let action = args
        .get("action")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::Message("missing required 'action'".to_string()))?;

    let raw_cwd = args.get("cwd").and_then(JsonValue::as_str).unwrap_or(".");
    let cwd = resolve_config_real_path(config, raw_cwd, true).map_err(ToolError::Message)?;
    let repo = RepoContext::discover(&cwd).map_err(ToolError::Message)?;

    check_cancelled(ctx)?;

    let result = match action {
        "status" => {
            let wave_id = args.get("wave_id").and_then(JsonValue::as_str);
            handle_status(&repo, wave_id)
        }
        "list" => handle_list(&repo),
        "stage" => handle_stage(args, config, &repo),
        "integrate" => handle_integrate(args, config, &repo),
        "abort" => handle_abort(args, &repo),
        other => Err(format!("unknown git_space action '{other}'")),
    };

    result.map_err(ToolError::Message)
}

/// CLI entry point for `localscale space <status|stage|list|integrate|abort> ...`.
pub(crate) fn cmd_space_cli(args: &[String]) -> Result<i32, String> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let mut cwd_str = ".".to_string();
    let mut wave_id: Option<String> = None;
    let mut agent_id: Option<String> = None;
    let mut base_ref: Option<String> = None;
    let mut message: Option<String> = None;
    let mut verify_command: Option<String> = None;
    let mut target_ref: Option<String> = None;
    let mut lease_token: Option<String> = None;
    let mut fast_rmeta = false;
    let mut promote_head = false;
    let mut sync_worktree = false;
    let mut dry_run = false;
    let mut keep_wave = false;
    let mut files_json: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--cwd" => {
                i += 1;
                cwd_str = args
                    .get(i)
                    .cloned()
                    .ok_or_else(|| "--cwd requires a value".to_string())?;
            }
            "--wave" | "--wave-id" => {
                i += 1;
                wave_id = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--wave requires a value".to_string())?,
                );
            }
            "--agent" | "--agent-id" => {
                i += 1;
                agent_id = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--agent requires a value".to_string())?,
                );
            }
            "--base-ref" => {
                i += 1;
                base_ref = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--base-ref requires a value".to_string())?,
                );
            }
            "--message" | "-m" => {
                i += 1;
                message = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--message requires a value".to_string())?,
                );
            }
            "--verify-command" => {
                i += 1;
                verify_command = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--verify-command requires a value".to_string())?,
                );
            }
            "--target-ref" => {
                i += 1;
                target_ref = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--target-ref requires a value".to_string())?,
                );
            }
            "--lease-token" => {
                i += 1;
                lease_token = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--lease-token requires a value".to_string())?,
                );
            }
            "--files-json" => {
                i += 1;
                files_json = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "--files-json requires a value".to_string())?,
                );
            }
            "--fast-rmeta" => fast_rmeta = true,
            "--promote-head" => promote_head = true,
            "--sync-worktree" => sync_worktree = true,
            "--dry-run" => dry_run = true,
            "--keep-wave" => keep_wave = true,
            other => return Err(format!("unknown space CLI flag '{other}'")),
        }
        i += 1;
    }

    let cwd_canon = PathBuf::from(&cwd_str)
        .canonicalize()
        .map_err(|e| format!("cannot canonicalize cwd '{cwd_str}': {e}"))?;
    let repo = RepoContext::discover(&cwd_canon)?;

    let out = match sub {
        "status" => handle_status(&repo, wave_id.as_deref())?,
        "list" => handle_list(&repo)?,
        "abort" => {
            let mut entries = Vec::new();
            if let Some(w) = wave_id {
                entries.push(("wave_id", JsonValue::String(w)));
            }
            handle_abort(&JsonValue::object(entries), &repo)?
        }
        "stage" => {
            let raw_files = files_json.ok_or_else(|| "stage requires --files-json".to_string())?;
            let files_val = JsonValue::parse(&raw_files)?;
            let mut entries = vec![("files", files_val)];
            if let Some(w) = wave_id {
                entries.push(("wave_id", JsonValue::String(w)));
            }
            if let Some(a) = agent_id {
                entries.push(("agent_id", JsonValue::String(a)));
            }
            if let Some(b) = base_ref {
                entries.push(("base_ref", JsonValue::String(b)));
            }
            if let Some(l) = lease_token {
                entries.push(("lease_token", JsonValue::String(l)));
            }
            let config = build_local_cli_config(Some(&repo.repo_root), true)?;
            handle_stage(&JsonValue::object(entries), &config, &repo)?
        }
        "integrate" => {
            let mut entries = vec![
                ("fast_rmeta", JsonValue::Bool(fast_rmeta)),
                ("promote_head", JsonValue::Bool(promote_head)),
                ("sync_worktree", JsonValue::Bool(sync_worktree)),
                ("dry_run", JsonValue::Bool(dry_run)),
                ("keep_wave", JsonValue::Bool(keep_wave)),
            ];
            if let Some(w) = wave_id {
                entries.push(("wave_id", JsonValue::String(w)));
            }
            if let Some(m) = message {
                entries.push(("message", JsonValue::String(m)));
            }
            if let Some(v) = verify_command {
                entries.push(("verify_command", JsonValue::String(v)));
            }
            if let Some(t) = target_ref {
                entries.push(("target_ref", JsonValue::String(t)));
            }
            let config = build_local_cli_config(Some(&repo.repo_root), true)?;
            handle_integrate(&JsonValue::object(entries), &config, &repo)?
        }
        other => {
            return Err(format!(
                "unknown space subcommand '{other}' (expected status|stage|list|integrate|abort)"
            ));
        }
    };

    println!("{out}");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_temp_repo(prefix: &str) -> (TempDirGuard, Config) {
        let dir = create_private_temp_dir(&std::env::temp_dir(), prefix).expect("temp dir");
        let guard = TempDirGuard::new(dir.clone());
        let git = |args: &[&str]| {
            let (code, _, stderr) = git_run_raw(&dir, args, None, None).expect("git exec");
            assert_eq!(code, 0, "git {:?} failed: {stderr}", args);
        };
        git(&["init"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        fs::write(
            dir.join("shared.txt"),
            "line1\nline2\nline3\nline4\nline5\n",
        )
        .expect("write");
        fs::write(dir.join("keep.txt"), "unchanged\n").expect("write");
        git(&["add", "."]);
        git(&["commit", "-m", "initial commit"]);
        let canon = dir.canonicalize().expect("canon");
        let mut cfg = build_local_cli_config(Some(&canon), true).expect("test config");
        cfg.state_dir = None;
        cfg.ownership = std::sync::Arc::new(crate::ownership::OwnershipRegistry::new_in_memory());
        (guard, cfg)
    }

    fn call_tool(args: JsonValue, config: &Config) -> Result<String, ToolError> {
        let mut ctx = ExecContext::none();
        tool_git_space_ctx(&args, config, &mut ctx)
    }

    #[test]
    fn parallel_three_agent_disjoint_merge_without_worktree_mutation() {
        let (_guard, config) = init_temp_repo("gs_test_3agent");
        let orig_worktree = fs::read_to_string(config.root.join("shared.txt")).expect("read");

        for (agent, path, content) in [
            ("agent_a", "a.txt", "alpha\n"),
            ("agent_b", "b.txt", "beta\n"),
            ("agent_c", "c.txt", "gamma\n"),
        ] {
            let res = call_tool(
                JsonValue::object(vec![
                    ("action", JsonValue::str("stage")),
                    ("wave_id", JsonValue::str("w1")),
                    ("agent_id", JsonValue::str(agent)),
                    (
                        "files",
                        JsonValue::Array(vec![JsonValue::object(vec![
                            ("path", JsonValue::str(path)),
                            ("content", JsonValue::str(content)),
                        ])]),
                    ),
                ]),
                &config,
            )
            .expect("stage ok");
            let parsed = JsonValue::parse(&res).expect("json");
            assert_eq!(
                parsed.get("status").and_then(JsonValue::as_str),
                Some("staged")
            );
        }

        let status = git_stdout(&config.root, &["status", "--porcelain"], None).expect("status");
        assert!(
            status.trim().is_empty(),
            "worktree should stay clean: {status}"
        );

        let int_res = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("integrate")),
                ("wave_id", JsonValue::str("w1")),
                ("message", JsonValue::str("merge 3 agents")),
            ]),
            &config,
        )
        .expect("integrate ok");
        let parsed = JsonValue::parse(&int_res).expect("json");
        assert_eq!(
            parsed.get("status").and_then(JsonValue::as_str),
            Some("integrated")
        );
        let commit_oid = parsed
            .get("commit_oid")
            .and_then(JsonValue::as_str)
            .expect("commit_oid");

        for (path, expected) in [
            ("a.txt", "alpha\n"),
            ("b.txt", "beta\n"),
            ("c.txt", "gamma\n"),
        ] {
            let spec = format!("{commit_oid}:{path}");
            let body = git_stdout(&config.root, &["show", &spec], None).expect("show");
            assert_eq!(body, expected);
        }

        assert!(!config.root.join("a.txt").exists());
        assert_eq!(
            fs::read_to_string(config.root.join("shared.txt")).expect("read"),
            orig_worktree
        );
    }

    #[test]
    fn same_line_conflict_attributes_colliding_agent_and_path() {
        let (_guard, config) = init_temp_repo("gs_test_conflict");

        call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wc")),
                ("agent_id", JsonValue::str("agent_one")),
                (
                    "files",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("shared.txt")),
                        (
                            "content",
                            JsonValue::str("ONE\nline2\nline3\nline4\nline5\n"),
                        ),
                    ])]),
                ),
            ]),
            &config,
        )
        .expect("stage 1");

        call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wc")),
                ("agent_id", JsonValue::str("agent_two")),
                (
                    "files",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("shared.txt")),
                        (
                            "content",
                            JsonValue::str("TWO\nline2\nline3\nline4\nline5\n"),
                        ),
                    ])]),
                ),
            ]),
            &config,
        )
        .expect("stage 2");

        let err = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("integrate")),
                ("wave_id", JsonValue::str("wc")),
            ]),
            &config,
        )
        .expect_err("conflict expected");

        match err {
            ToolError::Message(msg) => {
                assert!(msg.contains("agent_two"), "expected agent_two in: {msg}");
                assert!(msg.contains("shared.txt"), "expected shared.txt in: {msg}");
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn cleanroom_verify_failure_preserves_wave_and_repo() {
        let (_guard, config) = init_temp_repo("gs_test_verify_fail");

        call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wv")),
                ("agent_id", JsonValue::str("worker")),
                (
                    "files",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("new.txt")),
                        ("content", JsonValue::str("broken\n")),
                    ])]),
                ),
            ]),
            &config,
        )
        .expect("stage");

        let head_before = git_stdout(&config.root, &["rev-parse", "HEAD"], None).expect("head");
        let err = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("integrate")),
                ("wave_id", JsonValue::str("wv")),
                ("verify_command", JsonValue::str("test -f does_not_exist")),
                ("promote_head", JsonValue::Bool(true)),
            ]),
            &config,
        )
        .expect_err("verify should fail");

        assert!(matches!(err, ToolError::Message(m) if m.contains("verify_command failed")));
        let head_after = git_stdout(&config.root, &["rev-parse", "HEAD"], None).expect("head");
        assert_eq!(head_before, head_after);

        let status = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("status")),
                ("wave_id", JsonValue::str("wv")),
            ]),
            &config,
        )
        .expect("status");
        let parsed = JsonValue::parse(&status).expect("json");
        assert_eq!(
            parsed.get("status").and_then(JsonValue::as_str),
            Some("active")
        );
    }

    #[test]
    fn promote_head_and_sync_worktree_atomic_update() {
        let (_guard, config) = init_temp_repo("gs_test_promote");

        call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wp")),
                ("agent_id", JsonValue::str("worker")),
                (
                    "files",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("path", JsonValue::str("created.txt")),
                            ("content", JsonValue::str("hello space\n")),
                        ]),
                        JsonValue::object(vec![
                            ("path", JsonValue::str("keep.txt")),
                            ("delete", JsonValue::Bool(true)),
                        ]),
                    ]),
                ),
            ]),
            &config,
        )
        .expect("stage");

        let int_res = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("integrate")),
                ("wave_id", JsonValue::str("wp")),
                ("promote_head", JsonValue::Bool(true)),
                ("sync_worktree", JsonValue::Bool(true)),
            ]),
            &config,
        )
        .expect("integrate");
        let parsed = JsonValue::parse(&int_res).expect("json");
        let commit_oid = parsed
            .get("commit_oid")
            .and_then(JsonValue::as_str)
            .expect("commit_oid");
        let head_after = git_stdout(&config.root, &["rev-parse", "HEAD"], None)
            .expect("head")
            .trim()
            .to_string();
        assert_eq!(head_after, commit_oid);
        assert_eq!(
            fs::read_to_string(config.root.join("created.txt")).expect("read"),
            "hello space\n"
        );
        assert!(!config.root.join("keep.txt").exists());
    }

    #[test]
    fn abort_removes_wave_ref_cleanly() {
        let (_guard, config) = init_temp_repo("gs_test_abort");

        call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wa")),
                ("agent_id", JsonValue::str("worker")),
                (
                    "files",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("tmp.txt")),
                        ("content", JsonValue::str("discard me\n")),
                    ])]),
                ),
            ]),
            &config,
        )
        .expect("stage");

        let abort_res = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("abort")),
                ("wave_id", JsonValue::str("wa")),
            ]),
            &config,
        )
        .expect("abort");
        let parsed = JsonValue::parse(&abort_res).expect("json");
        assert_eq!(
            parsed.get("existed").and_then(JsonValue::as_bool),
            Some(true)
        );

        let status_res = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("status")),
                ("wave_id", JsonValue::str("wa")),
            ]),
            &config,
        )
        .expect("status");
        let status_json = JsonValue::parse(&status_res).expect("json");
        assert_eq!(
            status_json.get("status").and_then(JsonValue::as_str),
            Some("not_found")
        );
    }

    #[test]
    fn stage_rejects_read_only_and_base_ref_drift() {
        let (_guard, mut config) = init_temp_repo("gs_test_drift");

        config.mounts[0].read_only = true;
        let ro_err = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wd")),
                (
                    "files",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("x.txt")),
                        ("content", JsonValue::str("x\n")),
                    ])]),
                ),
            ]),
            &config,
        )
        .expect_err("read-only should reject");
        assert!(matches!(ro_err, ToolError::Message(m) if m.contains("read-only")));

        config.mounts[0].read_only = false;
        call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wd")),
                (
                    "files",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("x.txt")),
                        ("content", JsonValue::str("x\n")),
                    ])]),
                ),
            ]),
            &config,
        )
        .expect("first stage ok");

        fs::write(config.root.join("advance.txt"), "new\n").expect("write");
        git_stdout(&config.root, &["add", "advance.txt"], None).expect("add");
        git_stdout(&config.root, &["commit", "-m", "advance head"], None).expect("commit");

        let drift_err = call_tool(
            JsonValue::object(vec![
                ("action", JsonValue::str("stage")),
                ("wave_id", JsonValue::str("wd")),
                (
                    "files",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("y.txt")),
                        ("content", JsonValue::str("y\n")),
                    ])]),
                ),
            ]),
            &config,
        )
        .expect_err("drift should reject");
        assert!(matches!(drift_err, ToolError::Message(m) if m.contains("base_ref drift")));
    }
}
