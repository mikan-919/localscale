use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, atomic_write_private_file, ensure_private_dir, now_unix_ms};
use crate::json::JsonValue;
use crate::logging::truncate_log_val;
use crate::mcp::{ExecContext, ToolError};
#[cfg(unix)]
use crate::tailscale::{kill, kill_process_group, terminate_process_group};
use crate::tools::resolve_command_cwd;

const MAX_RUNNING_TASKS: usize = 8;
const MAX_STORED_TASKS: usize = 32;
const TASK_OUTPUT_CAP_BYTES: usize = 1024 * 1024; // 1 MiB per stream window
const MAX_WAIT_SECS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TaskStatus {
    Running,
    Exited(Option<i32>),
    Stopped,
}

impl TaskStatus {
    pub(crate) fn label(self) -> String {
        match self {
            TaskStatus::Running => "running".to_string(),
            TaskStatus::Exited(Some(c)) => format!("exited({c})"),
            TaskStatus::Exited(None) => "exited(signal)".to_string(),
            TaskStatus::Stopped => "stopped".to_string(),
        }
    }

    fn to_json_fields(self) -> (&'static str, Option<i64>) {
        match self {
            TaskStatus::Running => ("running", None),
            TaskStatus::Exited(Some(c)) => ("exited", Some(c as i64)),
            TaskStatus::Exited(None) => ("exited_signal", None),
            TaskStatus::Stopped => ("stopped", None),
        }
    }

    fn from_json_fields(kind: &str, exit_code: Option<i64>) -> Self {
        match kind {
            "running" => TaskStatus::Running,
            "exited" => TaskStatus::Exited(exit_code.map(|c| c as i32)),
            "exited_signal" => TaskStatus::Exited(None),
            "stopped" => TaskStatus::Stopped,
            _ => TaskStatus::Exited(None),
        }
    }
}

#[derive(Default)]
pub(crate) struct OutputBuffer {
    bytes: Vec<u8>,
    base_offset: usize,
    truncated_head: bool,
}

pub(crate) fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    let max_back = len.min(3);
    for k in 1..=max_back {
        let b = bytes[len - k];
        if (b & 0x80) == 0 {
            break;
        }
        if (b & 0xC0) == 0xC0 {
            let expected = if b < 0xE0 {
                2
            } else if b < 0xF0 {
                3
            } else if b < 0xF5 {
                4
            } else {
                1
            };
            if k < expected && bytes[len - k + 1..].iter().all(|&c| (c & 0xC0) == 0x80) {
                return &bytes[..len - k];
            }
            break;
        }
    }
    bytes
}

impl OutputBuffer {
    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.bytes.extend_from_slice(chunk);
        if self.bytes.len() > TASK_OUTPUT_CAP_BYTES {
            let mut excess = self.bytes.len() - TASK_OUTPUT_CAP_BYTES;
            while excess < self.bytes.len() && (self.bytes[excess] & 0xC0) == 0x80 {
                excess += 1;
            }
            self.bytes.drain(..excess);
            self.base_offset = self.base_offset.saturating_add(excess);
            self.truncated_head = true;
        }
    }

    pub(crate) fn slice_from(
        &self,
        offset: usize,
        hold_incomplete_tail: bool,
    ) -> (String, usize, bool) {
        let skipped = offset < self.base_offset;
        let start = offset
            .saturating_sub(self.base_offset)
            .min(self.bytes.len());
        let raw_slice = &self.bytes[start..];
        let ready = if hold_incomplete_tail {
            trim_incomplete_utf8_tail(raw_slice)
        } else {
            raw_slice
        };
        let next_offset = self.base_offset.saturating_add(start + ready.len());
        let text = String::from_utf8_lossy(ready).into_owned();
        (text, next_offset, skipped)
    }
}

/// Reads up to `TASK_OUTPUT_CAP_BYTES` from a disk-backed task output stream starting at `offset`,
/// preserving UTF-8 codepoint boundaries at both head (if older bytes are skipped) and tail
/// (if the task is still running and mid-codepoint).
fn read_task_file_slice(
    path: &Path,
    offset: usize,
    hold_incomplete_tail: bool,
) -> (String, usize, bool) {
    let Ok(mut file) = File::open(path) else {
        return (String::new(), offset, false);
    };
    let file_len = match file.metadata() {
        Ok(m) => m.len() as usize,
        Err(_) => return (String::new(), offset, false),
    };
    if offset >= file_len {
        return (String::new(), file_len, false);
    }

    let unread = file_len - offset;
    let (mut read_start, skipped) = if unread > TASK_OUTPUT_CAP_BYTES {
        (file_len - TASK_OUTPUT_CAP_BYTES, true)
    } else {
        (offset, false)
    };

    if file.seek(SeekFrom::Start(read_start as u64)).is_err() {
        return (String::new(), offset, false);
    }
    let to_read = file_len - read_start;
    let mut raw = vec![0u8; to_read];
    let mut filled = 0usize;
    while filled < to_read {
        match file.read(&mut raw[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => break,
        }
    }
    raw.truncate(filled);

    let mut head_trim = 0usize;
    if skipped {
        while head_trim < raw.len().min(3) && (raw[head_trim] & 0xC0) == 0x80 {
            head_trim += 1;
        }
    }
    read_start += head_trim;
    let body = &raw[head_trim..];
    let ready = if hold_incomplete_tail {
        trim_incomplete_utf8_tail(body)
    } else {
        body
    };
    let next_offset = read_start + ready.len();
    let text = String::from_utf8_lossy(ready).into_owned();
    (text, next_offset, skipped)
}

#[cfg(unix)]
fn is_pid_or_pgid_alive(pid: u32) -> bool {
    const ESRCH: i32 = 3;
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let p = pid as i32;
    let rc_pg = unsafe { kill(-p, 0) };
    if rc_pg == 0 || std::io::Error::last_os_error().raw_os_error() != Some(ESRCH) {
        return true;
    }
    let rc_p = unsafe { kill(p, 0) };
    rc_p == 0 || std::io::Error::last_os_error().raw_os_error() != Some(ESRCH)
}

#[cfg(not(unix))]
fn is_pid_or_pgid_alive(_pid: u32) -> bool {
    false
}

fn read_exit_code_file(tasks_dir: &Path, task_id: &str) -> Option<i32> {
    let path = tasks_dir.join(format!("{task_id}.exit"));
    let raw = fs::read_to_string(path).ok()?;
    raw.trim().parse::<i32>().ok()
}

fn open_private_output_file(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| format!("failed to open task log '{}': {e}", path.display()))
}

struct TaskEntry {
    id: String,
    seq: u64,
    command: String,
    cwd: String,
    pid: u32,
    started_unix_ms: u64,
    finished_unix_ms: Option<u64>,
    status: TaskStatus,
    stop_requested: bool,
    persisted: bool,
    stdout: OutputBuffer,
    stderr: OutputBuffer,
}

impl TaskEntry {
    fn elapsed_ms(&self) -> u128 {
        let end = self.finished_unix_ms.unwrap_or_else(now_unix_ms);
        end.saturating_sub(self.started_unix_ms) as u128
    }

    fn to_json(&self) -> JsonValue {
        let (status_kind, exit_code) = self.status.to_json_fields();
        let mut fields = vec![
            ("id", JsonValue::String(self.id.clone())),
            ("seq", JsonValue::int(self.seq as i64)),
            ("command", JsonValue::String(self.command.clone())),
            ("cwd", JsonValue::String(self.cwd.clone())),
            ("pid", JsonValue::int(self.pid as i64)),
            (
                "started_unix_ms",
                JsonValue::int(self.started_unix_ms as i64),
            ),
            ("status", JsonValue::str(status_kind)),
            ("stop_requested", JsonValue::Bool(self.stop_requested)),
        ];
        if let Some(fin) = self.finished_unix_ms {
            fields.push(("finished_unix_ms", JsonValue::int(fin as i64)));
        }
        if let Some(code) = exit_code {
            fields.push(("exit_code", JsonValue::int(code)));
        }
        JsonValue::object(fields)
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let id = v.get("id")?.as_str()?.to_string();
        if !id.starts_with("task_") || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let seq = v.get("seq")?.as_u64()?;
        let command = v.get("command")?.as_str()?.to_string();
        let cwd = v.get("cwd")?.as_str()?.to_string();
        let pid = v.get("pid")?.as_u64()? as u32;
        let started_unix_ms = v.get("started_unix_ms")?.as_u64()?;
        let finished_unix_ms = v.get("finished_unix_ms").and_then(|x| x.as_u64());
        let status_kind = v.get("status")?.as_str()?;
        let exit_code = v.get("exit_code").and_then(|x| x.as_i64());
        let stop_requested = v
            .get("stop_requested")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);

        Some(Self {
            id,
            seq,
            command,
            cwd,
            pid,
            started_unix_ms,
            finished_unix_ms,
            status: TaskStatus::from_json_fields(status_kind, exit_code),
            stop_requested,
            persisted: true,
            stdout: OutputBuffer::default(),
            stderr: OutputBuffer::default(),
        })
    }
}

#[derive(Default)]
struct TaskStore {
    next_seq: u64,
    tasks: HashMap<String, TaskEntry>,
}

pub(crate) struct TaskManager {
    inner: Mutex<TaskStore>,
    cv: Condvar,
    tasks_dir: Option<PathBuf>,
    kill_on_shutdown: bool,
}

impl Default for TaskManager {
    fn default() -> Self {
        Self {
            inner: Mutex::new(TaskStore::default()),
            cv: Condvar::new(),
            tasks_dir: None,
            kill_on_shutdown: true,
        }
    }
}

impl TaskManager {
    pub(crate) fn new(
        tasks_dir: Option<PathBuf>,
        kill_on_shutdown: bool,
    ) -> Result<(Arc<Self>, usize, usize), String> {
        if let Some(ref dir) = tasks_dir {
            ensure_private_dir(dir)?;
        }

        let mut store = TaskStore::default();
        let mut still_running_ids = Vec::new();

        if let Some(ref dir) = tasks_dir
            && let Ok(entries) = fs::read_dir(dir)
        {
            for item in entries.flatten() {
                let path = item.path();
                let is_meta = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.starts_with("task_") && n.ends_with(".json"))
                    .unwrap_or(false);
                if !is_meta {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(parsed) = JsonValue::parse(&raw) else {
                    continue;
                };
                let Some(mut entry) = TaskEntry::from_json(&parsed) else {
                    continue;
                };
                store.next_seq = store.next_seq.max(entry.seq);

                if entry.status == TaskStatus::Running {
                    if let Some(code) = read_exit_code_file(dir, &entry.id) {
                        entry.status = if entry.stop_requested {
                            TaskStatus::Stopped
                        } else {
                            TaskStatus::Exited(Some(code))
                        };
                        entry.finished_unix_ms = Some(now_unix_ms());
                        let _ = save_task_metadata(dir, &entry);
                    } else if is_pid_or_pgid_alive(entry.pid) {
                        still_running_ids.push(entry.id.clone());
                    } else {
                        entry.status = if entry.stop_requested {
                            TaskStatus::Stopped
                        } else {
                            TaskStatus::Exited(None)
                        };
                        entry.finished_unix_ms = Some(now_unix_ms());
                        let _ = save_task_metadata(dir, &entry);
                    }
                }
                store.tasks.insert(entry.id.clone(), entry);
            }
        }

        // Prune oldest finished tasks if disk state exceeded MAX_STORED_TASKS
        while store.tasks.len() > MAX_STORED_TASKS {
            let oldest_done = store
                .tasks
                .values()
                .filter(|t| t.status != TaskStatus::Running)
                .min_by_key(|t| t.seq)
                .map(|t| t.id.clone());
            let Some(evict_id) = oldest_done else {
                break;
            };
            store.tasks.remove(&evict_id);
            if let Some(ref dir) = tasks_dir {
                remove_task_files(dir, &evict_id);
            }
        }

        let total_restored = store.tasks.len();
        let running_restored = still_running_ids.len();

        let mgr = Arc::new(Self {
            inner: Mutex::new(store),
            cv: Condvar::new(),
            tasks_dir,
            kill_on_shutdown,
        });

        for tid in still_running_ids {
            spawn_restored_watcher(Arc::clone(&mgr), tid);
        }

        Ok((mgr, total_restored, running_restored))
    }

    pub(crate) fn notify_waiters(&self) {
        self.cv.notify_all();
    }

    pub(crate) fn spawn_task(
        self: &Arc<Self>,
        cmd_str: &str,
        cwd: &Path,
        rel_cwd: &str,
    ) -> Result<(String, u32), String> {
        let task_id = {
            let mut store = self.inner.lock().unwrap();
            let running_count = store
                .tasks
                .values()
                .filter(|t| t.status == TaskStatus::Running)
                .count();
            if running_count >= MAX_RUNNING_TASKS {
                return Err(format!(
                    "too many running background tasks ({running_count}/{MAX_RUNNING_TASKS}); stop or collect existing tasks first"
                ));
            }

            while store.tasks.len() >= MAX_STORED_TASKS {
                let oldest_done = store
                    .tasks
                    .values()
                    .filter(|t| t.status != TaskStatus::Running)
                    .min_by_key(|t| t.seq)
                    .map(|t| t.id.clone());
                let Some(evict_id) = oldest_done else {
                    break;
                };
                store.tasks.remove(&evict_id);
                if let Some(ref dir) = self.tasks_dir {
                    remove_task_files(dir, &evict_id);
                }
            }

            store.next_seq += 1;
            format!("task_{}", store.next_seq)
        };

        if let Some(ref dir) = self.tasks_dir {
            self.spawn_persisted_task(dir, task_id, cmd_str, cwd, rel_cwd)
        } else {
            self.spawn_ephemeral_task(task_id, cmd_str, cwd, rel_cwd)
        }
    }

    fn spawn_persisted_task(
        self: &Arc<Self>,
        dir: &Path,
        task_id: String,
        cmd_str: &str,
        cwd: &Path,
        rel_cwd: &str,
    ) -> Result<(String, u32), String> {
        ensure_private_dir(dir)?;
        remove_task_files(dir, &task_id);

        let stdout_path = dir.join(format!("{task_id}.stdout"));
        let stderr_path = dir.join(format!("{task_id}.stderr"));
        let exit_path = dir.join(format!("{task_id}.exit"));

        let stdout_file = open_private_output_file(&stdout_path)?;
        let stderr_file = open_private_output_file(&stderr_path)?;

        let mut command = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", cmd_str]);
            c
        } else {
            // Detached file-backed wrapper: ignores SIGHUP, has no pipe readers (immune to SIGPIPE
            // across localscale restarts), and atomically records exact integer exit status on completion.
            let exit_arg = exit_path.to_string_lossy().into_owned();
            let mut c = Command::new("sh");
            c.args([
                "-c",
                r#"trap '' HUP; sh -c "$1"; __ls_ec=$?; printf '%s\n' "$__ls_ec" > "$2"; exit "$__ls_ec""#,
                "localscale-task",
                cmd_str,
                &exit_arg,
            ]);
            #[cfg(unix)]
            {
                c.process_group(0);
            }
            c
        };

        let mut child = command
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .map_err(|e| format!("failed to spawn background command: {e}"))?;

        let pid = child.id();
        let started_unix_ms = now_unix_ms();

        {
            let mut store = self.inner.lock().unwrap();
            let seq = store.next_seq;
            let entry = TaskEntry {
                id: task_id.clone(),
                seq,
                command: cmd_str.to_string(),
                cwd: rel_cwd.to_string(),
                pid,
                started_unix_ms,
                finished_unix_ms: None,
                status: TaskStatus::Running,
                stop_requested: false,
                persisted: true,
                stdout: OutputBuffer::default(),
                stderr: OutputBuffer::default(),
            };
            let _ = save_task_metadata(dir, &entry);
            store.tasks.insert(task_id.clone(), entry);
        }

        let mgr = Arc::clone(self);
        let tid = task_id.clone();
        thread::spawn(move || {
            let exit_res = child.wait();
            let mut store = mgr.inner.lock().unwrap();
            if let Some(entry) = store.tasks.get_mut(&tid) {
                entry.finished_unix_ms = Some(now_unix_ms());
                entry.status = if entry.stop_requested {
                    TaskStatus::Stopped
                } else {
                    match exit_res {
                        Ok(st) => {
                            let code = st.code().or_else(|| {
                                mgr.tasks_dir
                                    .as_deref()
                                    .and_then(|d| read_exit_code_file(d, &tid))
                            });
                            TaskStatus::Exited(code)
                        }
                        Err(_) => TaskStatus::Exited(None),
                    }
                };
                if let Some(ref d) = mgr.tasks_dir {
                    let _ = save_task_metadata(d, entry);
                }
            }
            mgr.cv.notify_all();
        });

        Ok((task_id, pid))
    }

    fn spawn_ephemeral_task(
        self: &Arc<Self>,
        task_id: String,
        cmd_str: &str,
        cwd: &Path,
        rel_cwd: &str,
    ) -> Result<(String, u32), String> {
        let mut command = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", cmd_str]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", cmd_str]);
            #[cfg(unix)]
            {
                c.process_group(0);
            }
            c
        };

        let mut child = command
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn background command: {e}"))?;

        let pid = child.id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let started_unix_ms = now_unix_ms();

        {
            let mut store = self.inner.lock().unwrap();
            let seq = store.next_seq;
            store.tasks.insert(
                task_id.clone(),
                TaskEntry {
                    id: task_id.clone(),
                    seq,
                    command: cmd_str.to_string(),
                    cwd: rel_cwd.to_string(),
                    pid,
                    started_unix_ms,
                    finished_unix_ms: None,
                    status: TaskStatus::Running,
                    stop_requested: false,
                    persisted: false,
                    stdout: OutputBuffer::default(),
                    stderr: OutputBuffer::default(),
                },
            );
        }

        let stdout_handle = stdout_pipe.map(|pipe| {
            let mgr = Arc::clone(self);
            let tid = task_id.clone();
            thread::spawn(move || pump_output(mgr, tid, pipe, true))
        });
        let stderr_handle = stderr_pipe.map(|pipe| {
            let mgr = Arc::clone(self);
            let tid = task_id.clone();
            thread::spawn(move || pump_output(mgr, tid, pipe, false))
        });

        {
            let mgr = Arc::clone(self);
            let tid = task_id.clone();
            thread::spawn(move || {
                let exit_res = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                let mut store = mgr.inner.lock().unwrap();
                if let Some(entry) = store.tasks.get_mut(&tid) {
                    entry.finished_unix_ms = Some(now_unix_ms());
                    entry.status = if entry.stop_requested {
                        TaskStatus::Stopped
                    } else {
                        match exit_res {
                            Ok(st) => TaskStatus::Exited(st.code()),
                            Err(_) => TaskStatus::Exited(None),
                        }
                    };
                }
                mgr.cv.notify_all();
            });
        }

        Ok((task_id, pid))
    }

    pub(crate) fn collect_with_ctx(
        &self,
        task_id: Option<&str>,
        wait_secs: u64,
        stdout_offset: usize,
        stderr_offset: usize,
        ctx: &mut ExecContext<'_>,
    ) -> Result<String, ToolError> {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let Some(tid) = task_id.filter(|s| !s.is_empty()) else {
            return Ok(self.format_list());
        };

        let clamped_wait = wait_secs.min(MAX_WAIT_SECS);
        let mut store = self.inner.lock().unwrap();
        if clamped_wait > 0 {
            let wait_start = Instant::now();
            let deadline = wait_start + Duration::from_secs(clamped_wait);
            let total_ms = clamped_wait * 1000;
            loop {
                if ctx.is_cancelled() {
                    return Err(ToolError::Cancelled(ctx.cancel_reason()));
                }
                let is_running = store
                    .tasks
                    .get(tid)
                    .map(|t| t.status == TaskStatus::Running)
                    .ok_or_else(|| ToolError::Message(format!("unknown task_id: {tid}")))?;
                if !is_running {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let step = (deadline - now).min(Duration::from_millis(250));
                let (guard, _) = self.cv.wait_timeout(store, step).unwrap();
                store = guard;
                let waited_ms = wait_start.elapsed().as_millis() as u64;
                drop(store);
                ctx.report_progress(
                    waited_ms.min(total_ms),
                    Some(total_ms),
                    &format!("waiting for {tid} ({waited_ms}ms)"),
                );
                store = self.inner.lock().unwrap();
            }
        }

        let entry = store
            .tasks
            .get(tid)
            .ok_or_else(|| ToolError::Message(format!("unknown task_id: {tid}")))?;

        let id = entry.id.clone();
        let status = entry.status;
        let pid = entry.pid;
        let elapsed_ms = entry.elapsed_ms();
        let cwd = entry.cwd.clone();
        let command = entry.command.clone();
        let persisted = entry.persisted;
        let is_running = status == TaskStatus::Running;

        let ((out_text, next_out, out_skipped), (err_text, next_err, err_skipped)) =
            if persisted && let Some(ref dir) = self.tasks_dir {
                let stdout_path = dir.join(format!("{id}.stdout"));
                let stderr_path = dir.join(format!("{id}.stderr"));
                drop(store);
                (
                    read_task_file_slice(&stdout_path, stdout_offset, is_running),
                    read_task_file_slice(&stderr_path, stderr_offset, is_running),
                )
            } else {
                let out = entry.stdout.slice_from(stdout_offset, is_running);
                let err = entry.stderr.slice_from(stderr_offset, is_running);
                drop(store);
                (out, err)
            };

        let mut report = String::new();
        report.push_str(&format!(
            "task_id: {}\nstatus: {}\npid: {}\nelapsed_ms: {}\ncwd: {}\npersisted: {}\ncommand: {}\nnext_stdout_offset: {}\nnext_stderr_offset: {}\n",
            id,
            status.label(),
            pid,
            elapsed_ms,
            cwd,
            persisted,
            truncate_log_val(&command, 200),
            next_out,
            next_err,
        ));
        report.push_str("--- stdout ---\n");
        if out_skipped {
            report.push_str("[older stdout truncated]\n");
        }
        report.push_str(&out_text);
        if !out_text.is_empty() && !out_text.ends_with('\n') {
            report.push('\n');
        }
        report.push_str("--- stderr ---\n");
        if err_skipped {
            report.push_str("[older stderr truncated]\n");
        }
        report.push_str(&err_text);
        if !err_text.is_empty() && !err_text.ends_with('\n') {
            report.push('\n');
        }
        Ok(report)
    }

    pub(crate) fn stop_task(&self, task_id: &str) -> Result<String, String> {
        let (pid, already_done) = {
            let mut store = self.inner.lock().unwrap();
            let entry = store
                .tasks
                .get_mut(task_id)
                .ok_or_else(|| format!("unknown task_id: {task_id}"))?;
            if entry.status != TaskStatus::Running {
                return Ok(format!(
                    "task {} is already finished ({})",
                    entry.id,
                    entry.status.label()
                ));
            }
            entry.stop_requested = true;
            if entry.persisted
                && let Some(ref dir) = self.tasks_dir
            {
                let _ = save_task_metadata(dir, entry);
            }
            (entry.pid, false)
        };

        if !already_done {
            #[cfg(unix)]
            {
                let pgid = pid as i32;
                terminate_process_group(pgid);
                let mut store = self.inner.lock().unwrap();
                let deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < deadline {
                    if store
                        .tasks
                        .get(task_id)
                        .map(|t| t.status != TaskStatus::Running)
                        .unwrap_or(true)
                    {
                        break;
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    let (guard, _) = self.cv.wait_timeout(store, rem).unwrap();
                    store = guard;
                }
                if store
                    .tasks
                    .get(task_id)
                    .map(|t| t.status == TaskStatus::Running)
                    .unwrap_or(false)
                {
                    drop(store);
                    kill_process_group(pgid);
                    // Wait briefly for waiter/watcher thread to observe termination
                    let mut store = self.inner.lock().unwrap();
                    let kill_deadline = Instant::now() + Duration::from_millis(300);
                    while Instant::now() < kill_deadline {
                        if !is_pid_or_pgid_alive(pid) {
                            if let Some(entry) = store.tasks.get_mut(task_id)
                                && entry.status == TaskStatus::Running
                            {
                                entry.status = TaskStatus::Stopped;
                                entry.finished_unix_ms = Some(now_unix_ms());
                                if entry.persisted
                                    && let Some(ref dir) = self.tasks_dir
                                {
                                    let _ = save_task_metadata(dir, entry);
                                }
                            }
                            break;
                        }
                        let rem = kill_deadline.saturating_duration_since(Instant::now());
                        let (guard, _) = self.cv.wait_timeout(store, rem).unwrap();
                        store = guard;
                    }
                }
            }
        }

        let store = self.inner.lock().unwrap();
        let status_label = store
            .tasks
            .get(task_id)
            .map(|t| t.status.label())
            .unwrap_or_else(|| "stopped".to_string());
        Ok(format!(
            "stopped {task_id} (pid {pid}, status: {status_label})"
        ))
    }

    pub(crate) fn shutdown_all(&self) {
        if !self.kill_on_shutdown {
            let running = self
                .inner
                .lock()
                .unwrap()
                .tasks
                .values()
                .filter(|t| t.status == TaskStatus::Running)
                .count();
            if running > 0
                && let Some(ref dir) = self.tasks_dir
            {
                eprintln!(
                    "[localscale] leaving {running} detached background task(s) running (persisted in {})",
                    dir.display()
                );
            }
            return;
        }

        let running_pids: Vec<u32> = {
            let mut store = self.inner.lock().unwrap();
            let mut pids = Vec::new();
            for entry in store.tasks.values_mut() {
                if entry.status == TaskStatus::Running {
                    entry.stop_requested = true;
                    if entry.persisted
                        && let Some(ref dir) = self.tasks_dir
                    {
                        let _ = save_task_metadata(dir, entry);
                    }
                    pids.push(entry.pid);
                }
            }
            pids
        };
        if running_pids.is_empty() {
            return;
        }
        eprintln!(
            "[localscale] stopping {} background task(s)...",
            running_pids.len()
        );
        #[cfg(unix)]
        for pid in running_pids {
            kill_process_group(pid as i32);
        }
    }

    fn format_list(&self) -> String {
        let store = self.inner.lock().unwrap();
        if store.tasks.is_empty() {
            return "(no background tasks)\n".to_string();
        }
        let mut items: Vec<&TaskEntry> = store.tasks.values().collect();
        items.sort_by_key(|t| t.seq);

        let mut out = String::new();
        for t in items {
            let elapsed_ms = t.elapsed_ms();
            out.push_str(&format!(
                "{}  {:14}  pid={:<7}  {:>7}ms  cwd={}  cmd={:?}\n",
                t.id,
                t.status.label(),
                t.pid,
                elapsed_ms,
                t.cwd,
                truncate_log_val(&t.command, 80)
            ));
        }
        out
    }
}

fn save_task_metadata(dir: &Path, entry: &TaskEntry) -> Result<(), String> {
    let path = dir.join(format!("{}.json", entry.id));
    let mut raw = entry.to_json().to_json_string();
    raw.push('\n');
    atomic_write_private_file(&path, raw.as_bytes())
}

fn remove_task_files(dir: &Path, task_id: &str) {
    for ext in ["json", "stdout", "stderr", "exit"] {
        let _ = fs::remove_file(dir.join(format!("{task_id}.{ext}")));
    }
}

fn spawn_restored_watcher(mgr: Arc<TaskManager>, task_id: String) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(150));
            let Some(ref dir) = mgr.tasks_dir else {
                return;
            };
            let (pid, stop_req) = {
                let store = mgr.inner.lock().unwrap();
                let Some(entry) = store.tasks.get(&task_id) else {
                    return;
                };
                if entry.status != TaskStatus::Running {
                    return;
                }
                (entry.pid, entry.stop_requested)
            };

            let exit_code = read_exit_code_file(dir, &task_id);
            let alive = exit_code.is_none() && is_pid_or_pgid_alive(pid);
            if alive {
                continue;
            }

            let mut store = mgr.inner.lock().unwrap();
            if let Some(entry) = store.tasks.get_mut(&task_id)
                && entry.status == TaskStatus::Running
            {
                entry.finished_unix_ms = Some(now_unix_ms());
                entry.status = if entry.stop_requested || stop_req {
                    TaskStatus::Stopped
                } else if let Some(c) = exit_code.or_else(|| read_exit_code_file(dir, &task_id)) {
                    TaskStatus::Exited(Some(c))
                } else {
                    TaskStatus::Exited(None)
                };
                let _ = save_task_metadata(dir, entry);
            }
            drop(store);
            mgr.cv.notify_all();
            return;
        }
    });
}

fn pump_output<R: Read>(mgr: Arc<TaskManager>, task_id: String, mut pipe: R, is_stdout: bool) {
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut store = mgr.inner.lock().unwrap();
                if let Some(entry) = store.tasks.get_mut(&task_id) {
                    if is_stdout {
                        entry.stdout.push(&buf[..n]);
                    } else {
                        entry.stderr.push(&buf[..n]);
                    }
                } else {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

pub(crate) fn tool_run_command_background(
    args: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
) -> Result<String, String> {
    let cmd_str = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: command")?;
    let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
    let cwd = resolve_command_cwd(config, cwd_raw)?;

    let (task_id, pid) = tasks.spawn_task(cmd_str, &cwd, cwd_raw)?;
    Ok(format!(
        "started background task\ntask_id: {task_id}\npid: {pid}\ncwd: {cwd_raw}\nUse collect_task with task_id=\"{task_id}\" to retrieve output or status."
    ))
}

#[cfg(test)]
pub(crate) fn tool_collect_task(args: &JsonValue, tasks: &TaskManager) -> Result<String, String> {
    let mut ctx = ExecContext::none();
    match tool_collect_task_ctx(args, tasks, &mut ctx) {
        Ok(s) => Ok(s),
        Err(ToolError::Message(m) | ToolError::Cancelled(m)) => Err(m),
    }
}

pub(crate) fn tool_collect_task_ctx(
    args: &JsonValue,
    tasks: &TaskManager,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let task_id = args.get("task_id").and_then(|v| v.as_str());
    let wait_secs = args.get("wait_secs").and_then(|v| v.as_u64()).unwrap_or(0);
    let stdout_offset = args
        .get("stdout_offset")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let stderr_offset = args
        .get("stderr_offset")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    tasks.collect_with_ctx(task_id, wait_secs, stdout_offset, stderr_offset, ctx)
}

pub(crate) fn tool_stop_task(args: &JsonValue, tasks: &TaskManager) -> Result<String, String> {
    let task_id = args
        .get("task_id")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: task_id")?;
    tasks.stop_task(task_id)
}
