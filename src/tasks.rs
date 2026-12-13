use std::collections::HashMap;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::json::JsonValue;
use crate::logging::truncate_log_val;
#[cfg(unix)]
use crate::tailscale::{kill_process_group, terminate_process_group};
use crate::tools::resolve_workspace_path;

const MAX_RUNNING_TASKS: usize = 8;
const MAX_STORED_TASKS: usize = 32;
const TASK_OUTPUT_CAP_BYTES: usize = 1024 * 1024; // 1 MiB per stream
const MAX_WAIT_SECS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TaskStatus {
    Running,
    Exited(Option<i32>),
    Stopped,
}

impl TaskStatus {
    fn label(self) -> String {
        match self {
            TaskStatus::Running => "running".to_string(),
            TaskStatus::Exited(Some(c)) => format!("exited({c})"),
            TaskStatus::Exited(None) => "exited(signal)".to_string(),
            TaskStatus::Stopped => "stopped".to_string(),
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

struct TaskEntry {
    id: String,
    seq: u64,
    command: String,
    cwd: String,
    pid: u32,
    started_at: Instant,
    finished_at: Option<Instant>,
    status: TaskStatus,
    stop_requested: bool,
    stdout: OutputBuffer,
    stderr: OutputBuffer,
}

#[derive(Default)]
struct TaskStore {
    next_seq: u64,
    tasks: HashMap<String, TaskEntry>,
}

pub(crate) struct TaskManager {
    inner: Mutex<TaskStore>,
    cv: Condvar,
}

impl Default for TaskManager {
    fn default() -> Self {
        Self {
            inner: Mutex::new(TaskStore::default()),
            cv: Condvar::new(),
        }
    }
}

impl TaskManager {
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

            // Prune oldest finished tasks if store exceeds cap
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
            }

            store.next_seq += 1;
            format!("task_{}", store.next_seq)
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
                    started_at: Instant::now(),
                    finished_at: None,
                    status: TaskStatus::Running,
                    stop_requested: false,
                    stdout: OutputBuffer::default(),
                    stderr: OutputBuffer::default(),
                },
            );
        }

        // Stdout reader thread
        let stdout_handle = stdout_pipe.map(|pipe| {
            let mgr = Arc::clone(self);
            let tid = task_id.clone();
            thread::spawn(move || pump_output(mgr, tid, pipe, true))
        });
        // Stderr reader thread
        let stderr_handle = stderr_pipe.map(|pipe| {
            let mgr = Arc::clone(self);
            let tid = task_id.clone();
            thread::spawn(move || pump_output(mgr, tid, pipe, false))
        });

        // Waiter thread (join output pumps before marking finished so collect sees complete output)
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
                    entry.finished_at = Some(Instant::now());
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

    pub(crate) fn collect(
        &self,
        task_id: Option<&str>,
        wait_secs: u64,
        stdout_offset: usize,
        stderr_offset: usize,
    ) -> Result<String, String> {
        let Some(tid) = task_id.filter(|s| !s.is_empty()) else {
            return Ok(self.format_list());
        };

        let clamped_wait = wait_secs.min(MAX_WAIT_SECS);
        let mut store = self.inner.lock().unwrap();
        if clamped_wait > 0 {
            let deadline = Instant::now() + Duration::from_secs(clamped_wait);
            loop {
                let is_running = store
                    .tasks
                    .get(tid)
                    .map(|t| t.status == TaskStatus::Running)
                    .ok_or_else(|| format!("unknown task_id: {tid}"))?;
                if !is_running {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (guard, timeout_res) = self.cv.wait_timeout(store, deadline - now).unwrap();
                store = guard;
                if timeout_res.timed_out() {
                    break;
                }
            }
        }

        let entry = store
            .tasks
            .get(tid)
            .ok_or_else(|| format!("unknown task_id: {tid}"))?;

        let elapsed_ms = entry
            .finished_at
            .unwrap_or_else(Instant::now)
            .duration_since(entry.started_at)
            .as_millis();

        let is_running = entry.status == TaskStatus::Running;
        let (out_text, next_out, out_skipped) = entry.stdout.slice_from(stdout_offset, is_running);
        let (err_text, next_err, err_skipped) = entry.stderr.slice_from(stderr_offset, is_running);

        let mut report = String::new();
        report.push_str(&format!(
            "task_id: {}\nstatus: {}\npid: {}\nelapsed_ms: {}\ncwd: {}\ncommand: {}\nnext_stdout_offset: {}\nnext_stderr_offset: {}\n",
            entry.id,
            entry.status.label(),
            entry.pid,
            elapsed_ms,
            entry.cwd,
            truncate_log_val(&entry.command, 200),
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
            (entry.pid, false)
        };

        if !already_done {
            #[cfg(unix)]
            {
                let pgid = pid as i32;
                terminate_process_group(pgid);
                // Wait briefly for graceful termination before SIGKILL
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
        let running_pids: Vec<u32> = {
            let mut store = self.inner.lock().unwrap();
            let mut pids = Vec::new();
            for entry in store.tasks.values_mut() {
                if entry.status == TaskStatus::Running {
                    entry.stop_requested = true;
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
            let elapsed_ms = t
                .finished_at
                .unwrap_or_else(Instant::now)
                .duration_since(t.started_at)
                .as_millis();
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
    let cwd = resolve_workspace_path(&config.root, cwd_raw, true)?;
    if !cwd.is_dir() {
        return Err(format!("cwd is not a directory: {cwd_raw}"));
    }

    let (task_id, pid) = tasks.spawn_task(cmd_str, &cwd, cwd_raw)?;
    Ok(format!(
        "started background task\ntask_id: {task_id}\npid: {pid}\ncwd: {cwd_raw}\nUse collect_task with task_id=\"{task_id}\" to retrieve output or status."
    ))
}

pub(crate) fn tool_collect_task(args: &JsonValue, tasks: &TaskManager) -> Result<String, String> {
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
    tasks.collect(task_id, wait_secs, stdout_offset, stderr_offset)
}

pub(crate) fn tool_stop_task(args: &JsonValue, tasks: &TaskManager) -> Result<String, String> {
    let task_id = args
        .get("task_id")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: task_id")?;
    tasks.stop_task(task_id)
}
