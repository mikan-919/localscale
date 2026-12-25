#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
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
use crate::gpu::{GpuJobPlan, LiveGpuProbe, resolve_gpu_job_plan};
use crate::json::JsonValue;
use crate::logging::truncate_log_val;
use crate::mcp::{CancelToken, ExecContext, ToolError};
use crate::tailscale::{kill_process_group, terminate_process_group};
use crate::tools::{ExecEnvOpts, parse_exec_env_opts, resolve_command_cwd};

const MAX_RUNNING_TASKS: usize = 16;
const MAX_STORED_TASKS: usize = 48;
const MAX_GPU_HISTORY_ENTRIES: usize = 64;
const TASK_OUTPUT_CAP_BYTES: usize = 1024 * 1024; // 1 MiB per stream window
const MAX_WAIT_SECS: u64 = 30;

pub(crate) type SpawnedTaskInfo = (String, TaskStatus, u32, Option<(usize, u64)>);

pub(crate) struct CollectQuery<'a> {
    pub(crate) task_id: Option<&'a str>,
    pub(crate) wait_secs: u64,
    pub(crate) stdout_offset: usize,
    pub(crate) stderr_offset: usize,
    pub(crate) tail_lines: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TaskStatus {
    Queued,
    Running,
    Exited(Option<i32>),
    Stopped,
}

impl TaskStatus {
    pub(crate) fn is_active(self) -> bool {
        matches!(self, TaskStatus::Queued | TaskStatus::Running)
    }

    pub(crate) fn label(self) -> String {
        match self {
            TaskStatus::Queued => "queued(gpu)".to_string(),
            TaskStatus::Running => "running".to_string(),
            TaskStatus::Exited(Some(c)) => format!("exited({c})"),
            TaskStatus::Exited(None) => "exited(signal)".to_string(),
            TaskStatus::Stopped => "stopped".to_string(),
        }
    }

    fn to_json_fields(self) -> (&'static str, Option<i64>) {
        match self {
            TaskStatus::Queued => ("queued", None),
            TaskStatus::Running => ("running", None),
            TaskStatus::Exited(Some(c)) => ("exited", Some(c as i64)),
            TaskStatus::Exited(None) => ("exited_signal", None),
            TaskStatus::Stopped => ("stopped", None),
        }
    }

    fn from_json_fields(kind: &str, exit_code: Option<i64>) -> Self {
        match kind {
            "queued" => TaskStatus::Queued,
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

    pub(crate) fn slice_tail_lines(
        &self,
        max_lines: usize,
        hold_incomplete_tail: bool,
    ) -> (String, usize, bool) {
        let ready = if hold_incomplete_tail {
            trim_incomplete_utf8_tail(&self.bytes)
        } else {
            &self.bytes
        };
        let next_offset = self.base_offset.saturating_add(ready.len());
        let (tail_slice, skipped_local) = tail_last_n_lines_bytes(ready, max_lines);
        let skipped = self.truncated_head || skipped_local;
        (
            String::from_utf8_lossy(tail_slice).into_owned(),
            next_offset,
            skipped,
        )
    }
}

fn tail_last_n_lines_bytes(buf: &[u8], max_lines: usize) -> (&[u8], bool) {
    if buf.is_empty() || max_lines == 0 {
        return (&[], !buf.is_empty());
    }
    let end = if buf.last() == Some(&b'\n') {
        buf.len() - 1
    } else {
        buf.len()
    };
    let mut newlines_found = 0usize;
    let mut cut = 0usize;
    for i in (0..end).rev() {
        if buf[i] == b'\n' {
            newlines_found += 1;
            if newlines_found == max_lines {
                cut = i + 1;
                break;
            }
        }
    }
    while cut < buf.len() && (buf[cut] & 0xC0) == 0x80 {
        cut += 1;
    }
    (&buf[cut..], cut > 0)
}

fn read_task_file_tail_lines(
    path: &Path,
    max_lines: usize,
    hold_incomplete_tail: bool,
) -> (String, usize, bool) {
    let Ok(mut file) = File::open(path) else {
        return (String::new(), 0, false);
    };
    let file_len = match file.metadata() {
        Ok(m) => m.len() as usize,
        Err(_) => return (String::new(), 0, false),
    };
    if file_len == 0 {
        return (String::new(), 0, false);
    }
    if max_lines == 0 {
        return (String::new(), file_len, true);
    }

    // Read at most a bounded tail window (up to 1 MiB, scaled to requested lines) from EOF
    let window = (max_lines.saturating_mul(512))
        .clamp(16 * 1024, TASK_OUTPUT_CAP_BYTES)
        .min(file_len);
    let read_start = file_len - window;
    if file.seek(SeekFrom::Start(read_start as u64)).is_err() {
        return (String::new(), 0, false);
    }
    let mut raw = vec![0u8; window];
    let mut filled = 0usize;
    while filled < window {
        match file.read(&mut raw[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => break,
        }
    }
    raw.truncate(filled);

    let mut head_trim = 0usize;
    if read_start > 0 {
        while head_trim < raw.len().min(3) && (raw[head_trim] & 0xC0) == 0x80 {
            head_trim += 1;
        }
    }
    let body = &raw[head_trim..];
    let ready = if hold_incomplete_tail {
        trim_incomplete_utf8_tail(body)
    } else {
        body
    };
    let next_offset = read_start + head_trim + ready.len();
    let (tail_slice, skipped_local) = tail_last_n_lines_bytes(ready, max_lines);
    let skipped = read_start > 0 || head_trim > 0 || skipped_local;
    (
        String::from_utf8_lossy(tail_slice).into_owned(),
        next_offset,
        skipped,
    )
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
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(stat_raw) = fs::read_to_string(&stat_path)
            && let Some(rparen) = stat_raw.rfind(')')
        {
            let after = stat_raw[rparen + 1..].trim_start();
            if !after.starts_with('Z') {
                return true;
            }
        }
    }
    let cmd = format!("kill -0 -{pid} 2>/dev/null || kill -0 {pid} 2>/dev/null");
    Command::new("sh")
        .args(["-c", &cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(unix))]
fn is_pid_or_pgid_alive(_pid: u32) -> bool {
    false
}

/// Parses Linux `/proc/{pid}/stat` field 22 (`starttime` in clock ticks).
/// Uses the LAST `')'` so process `comm` names containing spaces or parentheses parse cleanly.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat_start_time(stat_raw: &str) -> Option<u64> {
    let rparen = stat_raw.rfind(')')?;
    // Fields after ')': [0]=state(3), [1]=ppid(4), ..., [19]=starttime(22).
    stat_raw[rparen + 1..]
        .split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()
}

#[cfg(target_os = "linux")]
fn read_proc_start_time(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_start_time(&raw)
}

#[cfg(not(target_os = "linux"))]
fn read_proc_start_time(_pid: u32) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn read_boot_id() -> Option<String> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(not(target_os = "linux"))]
fn read_boot_id() -> Option<String> {
    None
}

fn process_identity_matches(
    recorded_start: Option<u64>,
    current_start: Option<u64>,
    recorded_boot_id: Option<&str>,
    current_boot_id: Option<&str>,
) -> bool {
    if let (Some(saved), Some(cur)) = (recorded_boot_id, current_boot_id)
        && saved != cur
    {
        return false;
    }
    if let (Some(saved_st), Some(cur_st)) = (recorded_start, current_start)
        && saved_st != cur_st
    {
        return false;
    }
    true
}

fn is_task_process_still_ours(
    entry_pid: u32,
    recorded_start: Option<u64>,
    recorded_boot_id: Option<&str>,
) -> bool {
    if entry_pid == 0 {
        return false;
    }
    let cur_boot_id = read_boot_id();
    let cur_start = read_proc_start_time(entry_pid);
    if !process_identity_matches(
        recorded_start,
        cur_start,
        recorded_boot_id,
        cur_boot_id.as_deref(),
    ) {
        return false;
    }
    is_pid_or_pgid_alive(entry_pid)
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
    resolved_cwd: Option<PathBuf>,
    envs: Vec<(String, String)>,
    use_bash: bool,
    pid: u32,
    pid_start_time: Option<u64>,
    boot_id: Option<String>,
    queued_unix_ms: u64,
    started_unix_ms: u64,
    finished_unix_ms: Option<u64>,
    status: TaskStatus,
    stop_requested: bool,
    stop_reason: Option<String>,
    stopped_by: Option<String>,
    gpu_plan: Option<GpuJobPlan>,
    persisted: bool,
    stdout: OutputBuffer,
    stderr: OutputBuffer,
}

impl TaskEntry {
    fn elapsed_ms(&self) -> u128 {
        if self.status == TaskStatus::Queued || self.started_unix_ms == 0 {
            return 0;
        }
        let end = self.finished_unix_ms.unwrap_or_else(now_unix_ms);
        end.saturating_sub(self.started_unix_ms) as u128
    }

    fn waited_ms(&self) -> u64 {
        if self.queued_unix_ms == 0 {
            return 0;
        }
        if self.status == TaskStatus::Queued {
            now_unix_ms().saturating_sub(self.queued_unix_ms)
        } else {
            self.started_unix_ms.saturating_sub(self.queued_unix_ms)
        }
    }

    fn to_json(&self) -> JsonValue {
        let (status_kind, exit_code) = self.status.to_json_fields();
        let mut fields = vec![
            ("id", JsonValue::String(self.id.clone())),
            ("seq", JsonValue::int(self.seq as i64)),
            ("command", JsonValue::String(self.command.clone())),
            ("cwd", JsonValue::String(self.cwd.clone())),
            ("pid", JsonValue::int(self.pid as i64)),
            ("queued_unix_ms", JsonValue::int(self.queued_unix_ms as i64)),
            (
                "started_unix_ms",
                JsonValue::int(self.started_unix_ms as i64),
            ),
            ("status", JsonValue::str(status_kind)),
            ("stop_requested", JsonValue::Bool(self.stop_requested)),
        ];
        if let Some(ref rcwd) = self.resolved_cwd {
            fields.push((
                "resolved_cwd",
                JsonValue::String(rcwd.to_string_lossy().into_owned()),
            ));
        }
        if self.use_bash {
            fields.push(("use_bash", JsonValue::Bool(true)));
        }
        if !self.envs.is_empty() {
            let env_obj: Vec<(&str, JsonValue)> = self
                .envs
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::String(v.clone())))
                .collect();
            fields.push(("envs", JsonValue::object(env_obj)));
        }
        if let Some(fin) = self.finished_unix_ms {
            fields.push(("finished_unix_ms", JsonValue::int(fin as i64)));
        }
        if let Some(code) = exit_code {
            fields.push(("exit_code", JsonValue::int(code)));
        }
        if let Some(ref r) = self.stop_reason {
            fields.push(("stop_reason", JsonValue::String(r.clone())));
        }
        if let Some(ref by) = self.stopped_by {
            fields.push(("stopped_by", JsonValue::String(by.clone())));
        }
        if let Some(st) = self.pid_start_time {
            fields.push(("pid_start_time", JsonValue::int(st as i64)));
        }
        if let Some(ref bid) = self.boot_id {
            fields.push(("boot_id", JsonValue::String(bid.clone())));
        }
        if let Some(ref plan) = self.gpu_plan {
            fields.push(("gpu_budget_secs", JsonValue::int(plan.budget_secs as i64)));
            fields.push(("gpu_label", JsonValue::String(plan.label.clone())));
            fields.push(("gpu_auto_detected", JsonValue::Bool(plan.auto_detected)));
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
        let resolved_cwd = v
            .get("resolved_cwd")
            .and_then(|x| x.as_str())
            .map(PathBuf::from);
        let use_bash = v.get("use_bash").and_then(|x| x.as_bool()).unwrap_or(false);
        let mut envs = Vec::new();
        if let Some(obj) = v.get("envs").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    envs.push((k.clone(), s.to_string()));
                }
            }
        }
        let pid = v.get("pid")?.as_u64()? as u32;
        let pid_start_time = v.get("pid_start_time").and_then(|x| x.as_u64());
        let boot_id = v
            .get("boot_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let started_unix_ms = v.get("started_unix_ms")?.as_u64()?;
        let queued_unix_ms = v
            .get("queued_unix_ms")
            .and_then(|x| x.as_u64())
            .unwrap_or(started_unix_ms);
        let finished_unix_ms = v.get("finished_unix_ms").and_then(|x| x.as_u64());
        let status_kind = v.get("status")?.as_str()?;
        let exit_code = v.get("exit_code").and_then(|x| x.as_i64());
        let stop_requested = v
            .get("stop_requested")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let stop_reason = v
            .get("stop_reason")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let stopped_by = v
            .get("stopped_by")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let gpu_plan = v
            .get("gpu_budget_secs")
            .and_then(|x| x.as_u64())
            .filter(|&b| b > 0)
            .map(|budget_secs| GpuJobPlan {
                budget_secs,
                label: v
                    .get("gpu_label")
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| crate::gpu::infer_gpu_label(&command)),
                auto_detected: v
                    .get("gpu_auto_detected")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false),
            });

        Some(Self {
            id,
            seq,
            command,
            cwd,
            resolved_cwd,
            envs,
            use_bash,
            pid,
            pid_start_time,
            boot_id,
            queued_unix_ms,
            started_unix_ms,
            finished_unix_ms,
            status: TaskStatus::from_json_fields(status_kind, exit_code),
            stop_requested,
            stop_reason,
            stopped_by,
            gpu_plan,
            persisted: true,
            stdout: OutputBuffer::default(),
            stderr: OutputBuffer::default(),
        })
    }
}

/// An in-flight or queued synchronous `run_command` that requested the single-GPU FIFO slot.
struct SyncGpuEntry {
    id: String,
    command: String,
    cwd: String,
    plan: GpuJobPlan,
    queued_unix_ms: u64,
    started_unix_ms: Option<u64>,
    pid: u32,
    stop_requested: bool,
    stop_reason: Option<String>,
    stopped_by: Option<String>,
    cancel_token: Option<Arc<CancelToken>>,
}

#[derive(Clone, Debug)]
struct GpuHistoryEntry {
    id: String,
    mode: String,
    label: String,
    command: String,
    cwd: String,
    budget_secs: u64,
    auto_detected: bool,
    queued_unix_ms: u64,
    started_unix_ms: u64,
    finished_unix_ms: u64,
    waited_ms: u64,
    actual_ms: u64,
    status: String,
    stop_reason: Option<String>,
    stopped_by: Option<String>,
}

impl GpuHistoryEntry {
    fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("id", JsonValue::String(self.id.clone())),
            ("mode", JsonValue::String(self.mode.clone())),
            ("label", JsonValue::String(self.label.clone())),
            ("command", JsonValue::String(self.command.clone())),
            ("cwd", JsonValue::String(self.cwd.clone())),
            ("budget_secs", JsonValue::int(self.budget_secs as i64)),
            ("auto_detected", JsonValue::Bool(self.auto_detected)),
            ("queued_unix_ms", JsonValue::int(self.queued_unix_ms as i64)),
            (
                "started_unix_ms",
                JsonValue::int(self.started_unix_ms as i64),
            ),
            (
                "finished_unix_ms",
                JsonValue::int(self.finished_unix_ms as i64),
            ),
            ("waited_ms", JsonValue::int(self.waited_ms as i64)),
            ("actual_ms", JsonValue::int(self.actual_ms as i64)),
            (
                "actual_secs",
                JsonValue::int(((self.actual_ms + 500) / 1000) as i64),
            ),
            ("status", JsonValue::String(self.status.clone())),
        ];
        if let Some(ref r) = self.stop_reason {
            fields.push(("stop_reason", JsonValue::String(r.clone())));
        }
        if let Some(ref by) = self.stopped_by {
            fields.push(("stopped_by", JsonValue::String(by.clone())));
        }
        JsonValue::object(fields)
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            id: v.get("id")?.as_str()?.to_string(),
            mode: v
                .get("mode")
                .and_then(|x| x.as_str())
                .unwrap_or("background")
                .to_string(),
            label: v.get("label")?.as_str()?.to_string(),
            command: v.get("command")?.as_str()?.to_string(),
            cwd: v
                .get("cwd")
                .and_then(|x| x.as_str())
                .unwrap_or(".")
                .to_string(),
            budget_secs: v.get("budget_secs")?.as_u64()?,
            auto_detected: v
                .get("auto_detected")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            queued_unix_ms: v
                .get("queued_unix_ms")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            started_unix_ms: v
                .get("started_unix_ms")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            finished_unix_ms: v.get("finished_unix_ms")?.as_u64()?,
            waited_ms: v.get("waited_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            actual_ms: v.get("actual_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            status: v
                .get("status")
                .and_then(|x| x.as_str())
                .unwrap_or("exited")
                .to_string(),
            stop_reason: v
                .get("stop_reason")
                .and_then(|x| x.as_str())
                .map(str::to_string),
            stopped_by: v
                .get("stopped_by")
                .and_then(|x| x.as_str())
                .map(str::to_string),
        })
    }
}

#[derive(Default)]
struct TaskStore {
    next_seq: u64,
    next_sync_seq: u64,
    tasks: HashMap<String, TaskEntry>,
    sync_gpu_jobs: HashMap<String, SyncGpuEntry>,
    gpu_active: Option<String>,
    gpu_queue: VecDeque<String>,
    gpu_history: VecDeque<GpuHistoryEntry>,
}

impl TaskStore {
    fn push_gpu_history(&mut self, entry: GpuHistoryEntry, tasks_dir: Option<&Path>) {
        if self.gpu_history.iter().any(|h| h.id == entry.id) {
            return;
        }
        while self.gpu_history.len() >= MAX_GPU_HISTORY_ENTRIES {
            self.gpu_history.pop_back();
        }
        self.gpu_history.push_front(entry);
        if let Some(dir) = tasks_dir {
            let _ = save_gpu_history(dir, &self.gpu_history);
        }
    }

    fn estimate_wait_ahead_secs(&self, target_id: Option<&str>, now_ms: u64) -> (usize, u64) {
        let mut total_secs = 0u64;
        if let Some(ref act_id) = self.gpu_active {
            if Some(act_id.as_str()) == target_id {
                return (0, 0);
            }
            if let Some((budget, started_ms)) = self.job_budget_and_started(act_id) {
                let elapsed_secs = now_ms.saturating_sub(started_ms) / 1000;
                total_secs = total_secs.saturating_add(budget.saturating_sub(elapsed_secs));
            }
        }
        let mut pos = 0usize;
        for qid in &self.gpu_queue {
            pos += 1;
            if Some(qid.as_str()) == target_id {
                return (pos, total_secs);
            }
            if let Some((budget, _)) = self.job_budget_and_started(qid) {
                total_secs = total_secs.saturating_add(budget);
            }
        }
        (pos + 1, total_secs)
    }

    fn job_budget_and_started(&self, id: &str) -> Option<(u64, u64)> {
        if let Some(t) = self.tasks.get(id) {
            let b = t.gpu_plan.as_ref()?.budget_secs;
            let st = if t.started_unix_ms > 0 {
                t.started_unix_ms
            } else {
                now_unix_ms()
            };
            return Some((b, st));
        }
        if let Some(s) = self.sync_gpu_jobs.get(id) {
            return Some((
                s.plan.budget_secs,
                s.started_unix_ms.unwrap_or(now_unix_ms()),
            ));
        }
        None
    }

    fn format_gpu_banner(&self, now_ms: u64) -> String {
        let active_desc = match self.gpu_active.as_deref() {
            None => "IDLE".to_string(),
            Some(id) => {
                if let Some(t) = self.tasks.get(id)
                    && let Some(ref p) = t.gpu_plan
                {
                    let el = if t.started_unix_ms > 0 {
                        now_ms.saturating_sub(t.started_unix_ms) / 1000
                    } else {
                        0
                    };
                    let over = if el > p.budget_secs {
                        format!(" (+{}s OVER)", el - p.budget_secs)
                    } else {
                        String::new()
                    };
                    format!("{id} [{}] {el}s/{}s{over}", p.label, p.budget_secs)
                } else if let Some(s) = self.sync_gpu_jobs.get(id) {
                    let el = s
                        .started_unix_ms
                        .map(|st| now_ms.saturating_sub(st) / 1000)
                        .unwrap_or(0);
                    let over = if el > s.plan.budget_secs {
                        format!(" (+{}s OVER)", el - s.plan.budget_secs)
                    } else {
                        String::new()
                    };
                    format!(
                        "{id} [{}] {el}s/{}s{over}",
                        s.plan.label, s.plan.budget_secs
                    )
                } else {
                    id.to_string()
                }
            }
        };

        if self.gpu_queue.is_empty() {
            format!("[GPU] active: {active_desc} | queue: 0")
        } else {
            let (_, drain_secs) = self.estimate_wait_ahead_secs(None, now_ms);
            let q_items: Vec<String> = self
                .gpu_queue
                .iter()
                .enumerate()
                .take(4)
                .map(|(i, qid)| {
                    let b = self
                        .job_budget_and_started(qid)
                        .map(|(b, _)| b)
                        .unwrap_or(0);
                    format!("#{} {qid}({b}s)", i + 1)
                })
                .collect();
            format!(
                "[GPU] active: {active_desc} | queue: {} [{}] (est drain ~{drain_secs}s)",
                self.gpu_queue.len(),
                q_items.join(", ")
            )
        }
    }
}

pub(crate) struct SyncGpuLeaseGuard {
    mgr: Arc<TaskManager>,
    pub(crate) job_id: String,
    pub(crate) plan: GpuJobPlan,
    pub(crate) waited_ms: u64,
    finished: bool,
}

impl SyncGpuLeaseGuard {
    pub(crate) fn register_pid(&self, pid: u32) {
        let mut store = self.mgr.inner.lock().unwrap();
        if let Some(s) = store.sync_gpu_jobs.get_mut(&self.job_id) {
            s.pid = pid;
            if s.stop_requested && pid > 0 {
                #[cfg(unix)]
                {
                    kill_process_group(pid as i32);
                }
            }
        }
    }

    pub(crate) fn stop_info(&self) -> Option<(String, Option<String>)> {
        let store = self.mgr.inner.lock().unwrap();
        let s = store.sync_gpu_jobs.get(&self.job_id)?;
        if s.stop_requested || s.stop_reason.is_some() {
            Some((
                s.stop_reason
                    .clone()
                    .unwrap_or_else(|| "Stopped manually".to_string()),
                s.stopped_by.clone(),
            ))
        } else {
            None
        }
    }

    pub(crate) fn finish(mut self, status_label: String) {
        self.finished = true;
        self.mgr.release_sync_gpu_slot(&self.job_id, status_label);
    }
}

impl Drop for SyncGpuLeaseGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.mgr
                .release_sync_gpu_slot(&self.job_id, "aborted".to_string());
        }
    }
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
        if let Some(ref dir) = tasks_dir {
            store.gpu_history = load_gpu_history(dir);
        }
        let mut still_running_ids = Vec::new();
        let mut restored_queued_ids: Vec<(u64, String)> = Vec::new();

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

                match entry.status {
                    TaskStatus::Queued => {
                        if entry
                            .resolved_cwd
                            .as_ref()
                            .map(|p| p.is_dir())
                            .unwrap_or(false)
                        {
                            restored_queued_ids.push((entry.seq, entry.id.clone()));
                        } else {
                            entry.status = TaskStatus::Stopped;
                            entry.stop_reason = Some(
                                "Queued task cancelled across restart (missing resolved cwd)"
                                    .to_string(),
                            );
                            entry.finished_unix_ms = Some(now_unix_ms());
                            let _ = save_task_metadata(dir, &entry);
                        }
                    }
                    TaskStatus::Running => {
                        if let Some(code) = read_exit_code_file(dir, &entry.id) {
                            entry.status = if entry.stop_requested {
                                TaskStatus::Stopped
                            } else {
                                TaskStatus::Exited(Some(code))
                            };
                            entry.finished_unix_ms = Some(now_unix_ms());
                            let _ = save_task_metadata(dir, &entry);
                            maybe_record_task_gpu_history(&mut store, &entry, Some(dir));
                        } else if is_task_process_still_ours(
                            entry.pid,
                            entry.pid_start_time,
                            entry.boot_id.as_deref(),
                        ) {
                            if entry.gpu_plan.is_some() && store.gpu_active.is_none() {
                                store.gpu_active = Some(entry.id.clone());
                            }
                            still_running_ids.push(entry.id.clone());
                        } else {
                            entry.status = if entry.stop_requested {
                                TaskStatus::Stopped
                            } else {
                                TaskStatus::Exited(None)
                            };
                            entry.finished_unix_ms = Some(now_unix_ms());
                            let _ = save_task_metadata(dir, &entry);
                            maybe_record_task_gpu_history(&mut store, &entry, Some(dir));
                        }
                    }
                    TaskStatus::Exited(_) | TaskStatus::Stopped => {}
                }
                store.tasks.insert(entry.id.clone(), entry);
            }
        }

        restored_queued_ids.sort_by_key(|(seq, _)| *seq);
        for (_, qid) in restored_queued_ids {
            store.gpu_queue.push_back(qid);
        }

        while store.tasks.len() > MAX_STORED_TASKS {
            let oldest_done = store
                .tasks
                .values()
                .filter(|t| !t.status.is_active())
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
        mgr.pump_gpu_queue();

        Ok((mgr, total_restored, running_restored))
    }

    pub(crate) fn notify_waiters(&self) {
        self.cv.notify_all();
    }

    pub(crate) fn gpu_banner_line(&self) -> String {
        let store = self.inner.lock().unwrap();
        store.format_gpu_banner(now_unix_ms())
    }

    /// Acquires the single-GPU FIFO slot for a synchronous `run_command`.
    /// Blocks in FIFO order until any preceding GPU job finishes (or until `ctx` is cancelled or
    /// the job is cancelled from the `/gpu` dashboard).
    pub(crate) fn acquire_sync_gpu_slot(
        self: &Arc<Self>,
        cmd_str: &str,
        rel_cwd: &str,
        plan: GpuJobPlan,
        ctx: &mut ExecContext<'_>,
    ) -> Result<SyncGpuLeaseGuard, ToolError> {
        let queued_ms = now_unix_ms();
        let (job_id, immediate) = {
            let mut store = self.inner.lock().unwrap();
            store.next_sync_seq += 1;
            let jid = format!("sync_{}", store.next_sync_seq);
            let immediate = store.gpu_active.is_none() && store.gpu_queue.is_empty();
            let started_unix_ms = if immediate { Some(queued_ms) } else { None };
            store.sync_gpu_jobs.insert(
                jid.clone(),
                SyncGpuEntry {
                    id: jid.clone(),
                    command: cmd_str.to_string(),
                    cwd: rel_cwd.to_string(),
                    plan: plan.clone(),
                    queued_unix_ms: queued_ms,
                    started_unix_ms,
                    pid: 0,
                    stop_requested: false,
                    stop_reason: None,
                    stopped_by: None,
                    cancel_token: ctx.cancel_arc(),
                },
            );
            if immediate {
                store.gpu_active = Some(jid.clone());
            } else {
                store.gpu_queue.push_back(jid.clone());
            }
            (jid, immediate)
        };

        if immediate {
            return Ok(SyncGpuLeaseGuard {
                mgr: Arc::clone(self),
                job_id,
                plan,
                waited_ms: 0,
                finished: false,
            });
        }

        let wait_start = Instant::now();
        let mut last_progress = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);

        loop {
            let mut store = self.inner.lock().unwrap();
            let cancelled_by_dashboard = store.sync_gpu_jobs.get(&job_id).and_then(|s| {
                if s.stop_requested {
                    Some(
                        s.stop_reason
                            .clone()
                            .unwrap_or_else(|| "Cancelled while queued on GPU".to_string()),
                    )
                } else {
                    None
                }
            });

            if let Some(reason) = cancelled_by_dashboard {
                self.remove_sync_job_locked(&mut store, &job_id, "stopped");
                drop(store);
                self.pump_gpu_queue();
                return Err(ToolError::Message(format!(
                    "GPU job {job_id} cancelled while queued: {reason}"
                )));
            }

            if ctx.is_cancelled() {
                if let Some(s) = store.sync_gpu_jobs.get_mut(&job_id) {
                    s.stop_requested = true;
                    s.stop_reason = Some(ctx.cancel_reason());
                    s.stopped_by = Some("mcp_cancel".to_string());
                }
                self.remove_sync_job_locked(&mut store, &job_id, "cancelled");
                drop(store);
                self.pump_gpu_queue();
                return Err(ToolError::Cancelled(ctx.cancel_reason()));
            }

            if store.gpu_active.as_deref() == Some(job_id.as_str()) {
                let started = store
                    .sync_gpu_jobs
                    .get_mut(&job_id)
                    .map(|s| {
                        let st = s.started_unix_ms.unwrap_or_else(now_unix_ms);
                        s.started_unix_ms = Some(st);
                        st.saturating_sub(s.queued_unix_ms)
                    })
                    .unwrap_or_else(|| wait_start.elapsed().as_millis() as u64);
                return Ok(SyncGpuLeaseGuard {
                    mgr: Arc::clone(self),
                    job_id,
                    plan,
                    waited_ms: started,
                    finished: false,
                });
            }

            let (pos, eta_secs) = store.estimate_wait_ahead_secs(Some(&job_id), now_unix_ms());
            let (guard, _) = self
                .cv
                .wait_timeout(store, Duration::from_millis(250))
                .unwrap();
            drop(guard);

            if last_progress.elapsed() >= Duration::from_millis(500) {
                let waited_ms = wait_start.elapsed().as_millis() as u64;
                ctx.report_progress(
                    0,
                    Some(plan.budget_secs.saturating_mul(1000)),
                    &format!(
                        "waiting for single GPU (#{pos} in queue, est ~{eta_secs}s ahead, waited {}s)",
                        waited_ms / 1000
                    ),
                );
                last_progress = Instant::now();
            }
        }
    }

    fn remove_sync_job_locked(&self, store: &mut TaskStore, job_id: &str, status_label: &str) {
        store.gpu_queue.retain(|q| q != job_id);
        if store.gpu_active.as_deref() == Some(job_id) {
            store.gpu_active = None;
        }
        if let Some(s) = store.sync_gpu_jobs.remove(job_id) {
            let now_ms = now_unix_ms();
            let started = s.started_unix_ms.unwrap_or(now_ms);
            let waited_ms = started.saturating_sub(s.queued_unix_ms);
            let actual_ms = if s.started_unix_ms.is_some() {
                now_ms.saturating_sub(started)
            } else {
                0
            };
            store.push_gpu_history(
                GpuHistoryEntry {
                    id: s.id,
                    mode: "sync".to_string(),
                    label: s.plan.label,
                    command: s.command,
                    cwd: s.cwd,
                    budget_secs: s.plan.budget_secs,
                    auto_detected: s.plan.auto_detected,
                    queued_unix_ms: s.queued_unix_ms,
                    started_unix_ms: started,
                    finished_unix_ms: now_ms,
                    waited_ms,
                    actual_ms,
                    status: status_label.to_string(),
                    stop_reason: s.stop_reason,
                    stopped_by: s.stopped_by,
                },
                self.tasks_dir.as_deref(),
            );
        }
    }

    fn release_sync_gpu_slot(self: &Arc<Self>, job_id: &str, status_label: String) {
        {
            let mut store = self.inner.lock().unwrap();
            self.remove_sync_job_locked(&mut store, job_id, &status_label);
        }
        self.pump_gpu_queue();
        self.cv.notify_all();
    }

    /// Promotes the next FIFO-queued GPU job (background `task_*` or synchronous `sync_*`)
    /// whenever `gpu_active` is idle.
    fn pump_gpu_queue(self: &Arc<Self>) {
        loop {
            enum NextAction {
                None,
                WakeSync,
                StartBackground {
                    task_id: String,
                    cmd_str: String,
                    cwd: PathBuf,
                    env_opts: ExecEnvOpts,
                },
            }

            let action = {
                let mut store = self.inner.lock().unwrap();
                if store.gpu_active.is_some() {
                    NextAction::None
                } else {
                    let mut chosen = NextAction::None;
                    while let Some(next_id) = store.gpu_queue.pop_front() {
                        if let Some(s) = store.sync_gpu_jobs.get_mut(&next_id) {
                            if s.stop_requested {
                                continue;
                            }
                            s.started_unix_ms = Some(now_unix_ms());
                            store.gpu_active = Some(next_id);
                            chosen = NextAction::WakeSync;
                            break;
                        }
                        let bg_candidate = store
                            .tasks
                            .get(&next_id)
                            .filter(|t| t.status == TaskStatus::Queued && !t.stop_requested)
                            .and_then(|t| {
                                t.resolved_cwd.as_ref().map(|cwd| {
                                    (
                                        t.command.clone(),
                                        cwd.clone(),
                                        ExecEnvOpts {
                                            envs: t.envs.clone(),
                                            use_bash: t.use_bash,
                                        },
                                    )
                                })
                            });
                        if let Some((cmd_str, cwd, env_opts)) = bg_candidate {
                            if let Some(t) = store.tasks.get_mut(&next_id) {
                                t.started_unix_ms = now_unix_ms();
                                t.status = TaskStatus::Running;
                            }
                            store.gpu_active = Some(next_id.clone());
                            chosen = NextAction::StartBackground {
                                task_id: next_id,
                                cmd_str,
                                cwd,
                                env_opts,
                            };
                            break;
                        }
                    }
                    chosen
                }
            };

            match action {
                NextAction::None => return,
                NextAction::WakeSync => {
                    self.cv.notify_all();
                    return;
                }
                NextAction::StartBackground {
                    task_id,
                    cmd_str,
                    cwd,
                    env_opts,
                } => {
                    let launch_res = if let Some(ref dir) = self.tasks_dir {
                        self.launch_persisted_child(dir, &task_id, &cmd_str, &cwd, &env_opts)
                    } else {
                        self.launch_ephemeral_child(&task_id, &cmd_str, &cwd, &env_opts)
                    };
                    if let Err(err) = launch_res {
                        let mut store = self.inner.lock().unwrap();
                        if store.gpu_active.as_deref() == Some(task_id.as_str()) {
                            store.gpu_active = None;
                        }
                        if let Some(entry) = store.tasks.get_mut(&task_id) {
                            entry.status = TaskStatus::Exited(Some(127));
                            entry.finished_unix_ms = Some(now_unix_ms());
                            entry.stop_reason = Some(format!("spawn failed: {err}"));
                            if let Some(ref dir) = self.tasks_dir {
                                let _ = save_task_metadata(dir, entry);
                            }
                            let entry_snap = entry_for_history(entry);
                            if let Some(h) = entry_snap {
                                store.push_gpu_history(h, self.tasks_dir.as_deref());
                            }
                        }
                        self.cv.notify_all();
                        // Loop around to launch the next queued GPU job
                        continue;
                    }
                    self.cv.notify_all();
                    return;
                }
            }
        }
    }

    pub(crate) fn spawn_task(
        self: &Arc<Self>,
        cmd_str: &str,
        cwd: &Path,
        rel_cwd: &str,
        gpu_plan: Option<GpuJobPlan>,
        env_opts: ExecEnvOpts,
    ) -> Result<SpawnedTaskInfo, String> {
        let now_ms = now_unix_ms();
        let (task_id, queue_immediately, queue_info) = {
            let mut store = self.inner.lock().unwrap();
            let active_count = store
                .tasks
                .values()
                .filter(|t| t.status.is_active())
                .count();
            if active_count >= MAX_RUNNING_TASKS {
                return Err(format!(
                    "too many active/queued background tasks ({active_count}/{MAX_RUNNING_TASKS}); stop or collect existing tasks first"
                ));
            }

            while store.tasks.len() >= MAX_STORED_TASKS {
                let oldest_done = store
                    .tasks
                    .values()
                    .filter(|t| !t.status.is_active())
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
            let seq = store.next_seq;
            let tid = format!("task_{seq}");

            let should_queue = if gpu_plan.is_some() {
                if store.gpu_active.is_none() && store.gpu_queue.is_empty() {
                    store.gpu_active = Some(tid.clone());
                    false
                } else {
                    store.gpu_queue.push_back(tid.clone());
                    true
                }
            } else {
                false
            };

            let q_info = if should_queue {
                Some(store.estimate_wait_ahead_secs(Some(&tid), now_ms))
            } else {
                None
            };

            let entry = TaskEntry {
                id: tid.clone(),
                seq,
                command: cmd_str.to_string(),
                cwd: rel_cwd.to_string(),
                resolved_cwd: Some(cwd.to_path_buf()),
                envs: env_opts.envs.clone(),
                use_bash: env_opts.use_bash,
                pid: 0,
                pid_start_time: None,
                boot_id: None,
                queued_unix_ms: now_ms,
                started_unix_ms: if should_queue { 0 } else { now_ms },
                finished_unix_ms: None,
                status: if should_queue {
                    TaskStatus::Queued
                } else {
                    TaskStatus::Running
                },
                stop_requested: false,
                stop_reason: None,
                stopped_by: None,
                gpu_plan,
                persisted: self.tasks_dir.is_some(),
                stdout: OutputBuffer::default(),
                stderr: OutputBuffer::default(),
            };
            if let Some(ref dir) = self.tasks_dir {
                let _ = save_task_metadata(dir, &entry);
            }
            store.tasks.insert(tid.clone(), entry);
            (tid, should_queue, q_info)
        };

        if queue_immediately {
            return Ok((task_id, TaskStatus::Queued, 0, queue_info));
        }

        let launch_res = if let Some(ref dir) = self.tasks_dir {
            self.launch_persisted_child(dir, &task_id, cmd_str, cwd, &env_opts)
        } else {
            self.launch_ephemeral_child(&task_id, cmd_str, cwd, &env_opts)
        };

        match launch_res {
            Ok(pid) => Ok((task_id, TaskStatus::Running, pid, None)),
            Err(e) => {
                {
                    let mut store = self.inner.lock().unwrap();
                    if store.gpu_active.as_deref() == Some(task_id.as_str()) {
                        store.gpu_active = None;
                    }
                    store.tasks.remove(&task_id);
                    if let Some(ref dir) = self.tasks_dir {
                        remove_task_files(dir, &task_id);
                    }
                }
                self.pump_gpu_queue();
                Err(e)
            }
        }
    }

    fn launch_persisted_child(
        self: &Arc<Self>,
        dir: &Path,
        task_id: &str,
        cmd_str: &str,
        cwd: &Path,
        env_opts: &ExecEnvOpts,
    ) -> Result<u32, String> {
        ensure_private_dir(dir)?;
        for ext in ["stdout", "stderr", "exit"] {
            let _ = fs::remove_file(dir.join(format!("{task_id}.{ext}")));
        }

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
            let exit_arg = exit_path.to_string_lossy().into_owned();
            let inner_shell = if env_opts.use_bash { "bash" } else { "sh" };
            let wrapper = format!(
                "trap '' HUP; {inner_shell} -c \"$1\"; __ls_ec=$?; printf '%s\\n' \"$__ls_ec\" > \"$2\"; exit \"$__ls_ec\""
            );
            let mut c = Command::new("sh");
            c.args(["-c", &wrapper, "localscale-task", cmd_str, &exit_arg]);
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
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .map_err(|e| format!("failed to spawn background command: {e}"))?;

        let pid = child.id();
        let pid_start_time = read_proc_start_time(pid);
        let boot_id = read_boot_id();
        let started_unix_ms = now_unix_ms();

        {
            let mut store = self.inner.lock().unwrap();
            if let Some(entry) = store.tasks.get_mut(task_id) {
                entry.pid = pid;
                entry.pid_start_time = pid_start_time;
                entry.boot_id = boot_id;
                entry.started_unix_ms = started_unix_ms;
                entry.status = TaskStatus::Running;
                let _ = save_task_metadata(dir, entry);
            }
        }

        let mgr = Arc::clone(self);
        let tid = task_id.to_string();
        thread::spawn(move || {
            let exit_res = child.wait();
            let need_pump = {
                let mut store = mgr.inner.lock().unwrap();
                let mut released_gpu = false;
                if store.gpu_active.as_deref() == Some(tid.as_str()) {
                    store.gpu_active = None;
                    released_gpu = true;
                }
                let mut hist_opt = None;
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
                    hist_opt = entry_for_history(entry);
                }
                if let Some(h) = hist_opt {
                    store.push_gpu_history(h, mgr.tasks_dir.as_deref());
                }
                released_gpu
            };
            if need_pump {
                mgr.pump_gpu_queue();
            }
            mgr.cv.notify_all();
        });

        Ok(pid)
    }

    fn launch_ephemeral_child(
        self: &Arc<Self>,
        task_id: &str,
        cmd_str: &str,
        cwd: &Path,
        env_opts: &ExecEnvOpts,
    ) -> Result<u32, String> {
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
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn background command: {e}"))?;

        let pid = child.id();
        let pid_start_time = read_proc_start_time(pid);
        let boot_id = read_boot_id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let started_unix_ms = now_unix_ms();

        {
            let mut store = self.inner.lock().unwrap();
            if let Some(entry) = store.tasks.get_mut(task_id) {
                entry.pid = pid;
                entry.pid_start_time = pid_start_time;
                entry.boot_id = boot_id;
                entry.started_unix_ms = started_unix_ms;
                entry.status = TaskStatus::Running;
            }
        }

        let stdout_handle = stdout_pipe.map(|pipe| {
            let mgr = Arc::clone(self);
            let tid = task_id.to_string();
            thread::spawn(move || pump_output(mgr, tid, pipe, true))
        });
        let stderr_handle = stderr_pipe.map(|pipe| {
            let mgr = Arc::clone(self);
            let tid = task_id.to_string();
            thread::spawn(move || pump_output(mgr, tid, pipe, false))
        });

        {
            let mgr = Arc::clone(self);
            let tid = task_id.to_string();
            thread::spawn(move || {
                let exit_res = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                let need_pump = {
                    let mut store = mgr.inner.lock().unwrap();
                    let mut released_gpu = false;
                    if store.gpu_active.as_deref() == Some(tid.as_str()) {
                        store.gpu_active = None;
                        released_gpu = true;
                    }
                    let mut hist_opt = None;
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
                        hist_opt = entry_for_history(entry);
                    }
                    if let Some(h) = hist_opt {
                        store.push_gpu_history(h, mgr.tasks_dir.as_deref());
                    }
                    released_gpu
                };
                if need_pump {
                    mgr.pump_gpu_queue();
                }
                mgr.cv.notify_all();
            });
        }

        Ok(pid)
    }

    pub(crate) fn collect_with_ctx(
        &self,
        q: CollectQuery<'_>,
        config: Option<&Config>,
        ctx: &mut ExecContext<'_>,
    ) -> Result<String, ToolError> {
        let CollectQuery {
            task_id,
            wait_secs,
            stdout_offset,
            stderr_offset,
            tail_lines,
        } = q;
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let Some(tid) = task_id.filter(|s| !s.is_empty()) else {
            return Ok(self.format_list_with_briefing(config));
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
                let status = store
                    .tasks
                    .get(tid)
                    .map(|t| t.status)
                    .ok_or_else(|| ToolError::Message(format!("unknown task_id: {tid}")))?;
                if !status.is_active() {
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
                let msg = if status == TaskStatus::Queued {
                    let (pos, eta) = store.estimate_wait_ahead_secs(Some(tid), now_unix_ms());
                    format!("queued on GPU (#{pos}, est ~{eta}s ahead)")
                } else {
                    format!("waiting for {tid} ({waited_ms}ms)")
                };
                drop(store);
                ctx.report_progress(waited_ms.min(total_ms), Some(total_ms), &msg);
                store = self.inner.lock().unwrap();
            }
        }

        let now_ms = now_unix_ms();
        let entry = store
            .tasks
            .get(tid)
            .ok_or_else(|| ToolError::Message(format!("unknown task_id: {tid}")))?;

        let id = entry.id.clone();
        let status = entry.status;
        let pid = entry.pid;
        let elapsed_ms = entry.elapsed_ms();
        let waited_ms = entry.waited_ms();
        let cwd = entry.cwd.clone();
        let command = entry.command.clone();
        let persisted = entry.persisted;
        let stop_reason = entry.stop_reason.clone();
        let stopped_by = entry.stopped_by.clone();
        let gpu_plan = entry.gpu_plan.clone();
        let queue_pos_eta = if status == TaskStatus::Queued {
            Some(store.estimate_wait_ahead_secs(Some(&id), now_ms))
        } else {
            None
        };
        let is_running = status == TaskStatus::Running;

        let ((out_text, next_out, out_skipped), (err_text, next_err, err_skipped)) =
            if status == TaskStatus::Queued {
                drop(store);
                ((String::new(), 0, false), (String::new(), 0, false))
            } else if persisted && let Some(ref dir) = self.tasks_dir {
                let stdout_path = dir.join(format!("{id}.stdout"));
                let stderr_path = dir.join(format!("{id}.stderr"));
                drop(store);
                if let Some(n_lines) = tail_lines {
                    (
                        read_task_file_tail_lines(&stdout_path, n_lines, is_running),
                        read_task_file_tail_lines(&stderr_path, n_lines, is_running),
                    )
                } else {
                    (
                        read_task_file_slice(&stdout_path, stdout_offset, is_running),
                        read_task_file_slice(&stderr_path, stderr_offset, is_running),
                    )
                }
            } else if let Some(n_lines) = tail_lines {
                let out = entry.stdout.slice_tail_lines(n_lines, is_running);
                let err = entry.stderr.slice_tail_lines(n_lines, is_running);
                drop(store);
                (out, err)
            } else {
                let out = entry.stdout.slice_from(stdout_offset, is_running);
                let err = entry.stderr.slice_from(stderr_offset, is_running);
                drop(store);
                (out, err)
            };

        let mut report = String::new();
        report.push_str(&format!(
            "task_id: {}\nstatus: {}\npid: {}\nelapsed_ms: {}\n",
            id,
            status.label(),
            pid,
            elapsed_ms,
        ));
        if let Some(ref plan) = gpu_plan {
            report.push_str(&format!(
                "gpu_budget_secs: {} ({})\ngpu_label: {}\ngpu_waited_ms: {}\n",
                plan.budget_secs,
                if plan.auto_detected {
                    "auto"
                } else {
                    "explicit"
                },
                plan.label,
                waited_ms,
            ));
            if let Some((pos, eta)) = queue_pos_eta {
                report.push_str(&format!(
                    "gpu_queue_position: #{pos} (estimated_wait_secs: ~{eta})\n"
                ));
            } else if status == TaskStatus::Running {
                let el_secs = (elapsed_ms / 1000) as u64;
                if el_secs > plan.budget_secs {
                    report.push_str(&format!(
                        "gpu_budget_status: OVER_BUDGET (+{}s)\n",
                        el_secs - plan.budget_secs
                    ));
                } else {
                    report.push_str(&format!(
                        "gpu_budget_status: {}s / {}s ({}s remaining)\n",
                        el_secs,
                        plan.budget_secs,
                        plan.budget_secs - el_secs
                    ));
                }
            }
        }
        if let Some(ref reason) = stop_reason {
            match stopped_by.as_deref() {
                Some(by) if !by.is_empty() => {
                    report.push_str(&format!("stop_reason: {reason} (by {by})\n"));
                }
                _ => {
                    report.push_str(&format!("stop_reason: {reason}\n"));
                }
            }
        }
        report.push_str(&format!(
            "cwd: {}\npersisted: {}\ncommand: {}\nnext_stdout_offset: {}\nnext_stderr_offset: {}\n",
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

    /// Stops either a background `task_*` (running or queued) or an active/queued synchronous
    /// GPU job `sync_*`, recording `reason` and `stopped_by` so `collect_task` / `run_command`
    /// surfaces the exact stop explanation to the agent.
    pub(crate) fn stop_any_job(
        self: &Arc<Self>,
        job_id: &str,
        reason: Option<String>,
        stopped_by: &str,
    ) -> Result<String, String> {
        if job_id.starts_with("sync_") {
            return self.stop_sync_gpu_job(job_id, reason, stopped_by);
        }
        self.stop_task_with_reason(job_id, reason, stopped_by)
    }

    fn stop_sync_gpu_job(
        &self,
        job_id: &str,
        reason: Option<String>,
        stopped_by: &str,
    ) -> Result<String, String> {
        let clean_reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| format!("Stopped via {stopped_by}"));
        let (pid, _tok_opt) = {
            let mut store = self.inner.lock().unwrap();
            let s = store
                .sync_gpu_jobs
                .get_mut(job_id)
                .ok_or_else(|| format!("unknown sync GPU job: {job_id}"))?;
            s.stop_requested = true;
            s.stop_reason = Some(clean_reason.clone());
            s.stopped_by = Some(stopped_by.to_string());
            (s.pid, s.cancel_token.clone())
        };
        #[cfg(unix)]
        if pid > 0 {
            terminate_process_group(pid as i32);
            thread::sleep(Duration::from_millis(120));
            kill_process_group(pid as i32);
        }
        self.cv.notify_all();
        Ok(format!(
            "stopped {job_id} (pid {pid}, reason: {clean_reason})"
        ))
    }

    pub(crate) fn stop_task_with_reason(
        self: &Arc<Self>,
        task_id: &str,
        reason: Option<String>,
        stopped_by: &str,
    ) -> Result<String, String> {
        let clean_reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());

        enum StopState {
            AlreadyDone(String),
            CancelledQueued,
            KillRunning(u32, Option<u64>, Option<String>),
        }

        let state = {
            let mut store = self.inner.lock().unwrap();
            let entry = store
                .tasks
                .get_mut(task_id)
                .ok_or_else(|| format!("unknown task_id: {task_id}"))?;
            match entry.status {
                TaskStatus::Exited(_) | TaskStatus::Stopped => {
                    StopState::AlreadyDone(entry.status.label())
                }
                TaskStatus::Queued => {
                    entry.stop_requested = true;
                    entry.status = TaskStatus::Stopped;
                    entry.finished_unix_ms = Some(now_unix_ms());
                    if let Some(ref r) = clean_reason {
                        entry.stop_reason = Some(r.clone());
                    } else if entry.stop_reason.is_none() {
                        entry.stop_reason = Some(format!("Cancelled from queue ({stopped_by})"));
                    }
                    entry.stopped_by = Some(stopped_by.to_string());
                    if entry.persisted
                        && let Some(ref dir) = self.tasks_dir
                    {
                        let _ = save_task_metadata(dir, entry);
                    }
                    let hist_opt = entry_for_history(entry);
                    store.gpu_queue.retain(|q| q != task_id);
                    if store.gpu_active.as_deref() == Some(task_id) {
                        store.gpu_active = None;
                    }
                    if let Some(h) = hist_opt {
                        store.push_gpu_history(h, self.tasks_dir.as_deref());
                    }
                    StopState::CancelledQueued
                }
                TaskStatus::Running => {
                    entry.stop_requested = true;
                    if let Some(ref r) = clean_reason {
                        entry.stop_reason = Some(r.clone());
                    }
                    entry.stopped_by = Some(stopped_by.to_string());
                    if entry.persisted
                        && let Some(ref dir) = self.tasks_dir
                    {
                        let _ = save_task_metadata(dir, entry);
                    }
                    StopState::KillRunning(entry.pid, entry.pid_start_time, entry.boot_id.clone())
                }
            }
        };

        match state {
            StopState::AlreadyDone(lbl) => {
                Ok(format!("task {task_id} is already finished ({lbl})"))
            }
            StopState::CancelledQueued => {
                self.pump_gpu_queue();
                self.cv.notify_all();
                match clean_reason {
                    Some(r) => Ok(format!(
                        "cancelled queued {task_id} (status: stopped, reason: {r})"
                    )),
                    None => Ok(format!("cancelled queued {task_id} (status: stopped)")),
                }
            }
            StopState::KillRunning(pid, pid_start_time, boot_id) => {
                #[cfg(unix)]
                if pid > 0 {
                    if !is_task_process_still_ours(pid, pid_start_time, boot_id.as_deref()) {
                        self.mark_running_stopped(task_id);
                    } else {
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
                            if !is_task_process_still_ours(pid, pid_start_time, boot_id.as_deref())
                            {
                                self.mark_running_stopped(task_id);
                            } else {
                                kill_process_group(pgid);
                                let mut store = self.inner.lock().unwrap();
                                let kill_deadline = Instant::now() + Duration::from_millis(300);
                                while Instant::now() < kill_deadline {
                                    if !is_task_process_still_ours(
                                        pid,
                                        pid_start_time,
                                        boot_id.as_deref(),
                                    ) {
                                        drop(store);
                                        self.mark_running_stopped(task_id);
                                        break;
                                    }
                                    let rem =
                                        kill_deadline.saturating_duration_since(Instant::now());
                                    let (guard, _) = self.cv.wait_timeout(store, rem).unwrap();
                                    store = guard;
                                }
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
                match clean_reason {
                    Some(r) => Ok(format!(
                        "stopped {task_id} (pid {pid}, status: {status_label}, reason: {r})"
                    )),
                    None => Ok(format!(
                        "stopped {task_id} (pid {pid}, status: {status_label})"
                    )),
                }
            }
        }
    }

    #[cfg(unix)]
    fn mark_running_stopped(self: &Arc<Self>, task_id: &str) {
        let mut store = self.inner.lock().unwrap();
        let mut released_gpu = false;
        if store.gpu_active.as_deref() == Some(task_id) {
            store.gpu_active = None;
            released_gpu = true;
        }
        let mut hist_opt = None;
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
            hist_opt = entry_for_history(entry);
        }
        if let Some(h) = hist_opt {
            store.push_gpu_history(h, self.tasks_dir.as_deref());
        }
        drop(store);
        if released_gpu {
            self.pump_gpu_queue();
        }
        self.cv.notify_all();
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

        let running_targets: Vec<(u32, Option<u64>, Option<String>)> = {
            let mut store = self.inner.lock().unwrap();
            store.gpu_queue.clear();
            let mut targets = Vec::new();
            for entry in store.tasks.values_mut() {
                if entry.status == TaskStatus::Queued {
                    entry.status = TaskStatus::Stopped;
                    entry.stop_reason = Some("Server shutdown".to_string());
                    entry.finished_unix_ms = Some(now_unix_ms());
                    if entry.persisted
                        && let Some(ref dir) = self.tasks_dir
                    {
                        let _ = save_task_metadata(dir, entry);
                    }
                } else if entry.status == TaskStatus::Running {
                    entry.stop_requested = true;
                    if entry.persisted
                        && let Some(ref dir) = self.tasks_dir
                    {
                        let _ = save_task_metadata(dir, entry);
                    }
                    if entry.pid > 0 {
                        targets.push((entry.pid, entry.pid_start_time, entry.boot_id.clone()));
                    }
                }
            }
            targets
        };
        if running_targets.is_empty() {
            return;
        }
        eprintln!(
            "[localscale] stopping {} background task(s)...",
            running_targets.len()
        );
        #[cfg(unix)]
        for (pid, pid_start_time, boot_id) in running_targets {
            if is_task_process_still_ours(pid, pid_start_time, boot_id.as_deref()) {
                kill_process_group(pid as i32);
            }
        }
    }

    fn format_list_with_briefing(&self, config: Option<&Config>) -> String {
        let now_ms = now_unix_ms();
        let mut out = String::new();

        if let Some(cfg) = config {
            let mounts = cfg.effective_mounts();
            let mount_desc: Vec<String> = mounts
                .iter()
                .map(|m| {
                    format!(
                        "{}={}({})",
                        m.name,
                        m.path.display(),
                        if m.read_only { "ro" } else { "rw" }
                    )
                })
                .collect();
            out.push_str(&format!("[Workspace] mounts: {}\n", mount_desc.join(", ")));
            if let Some(leases_md) = cfg.ownership.format_active_leases_section(cfg) {
                out.push_str(&leases_md);
                out.push('\n');
            }
        }

        let probe = crate::gpu::probe_nvidia_smi();
        if probe.available {
            out.push_str(&format!(
                "[GPU HW] {} | VRAM {} / {} MiB | Util {}% | {} W | {}°C\n",
                probe.name,
                probe.mem_used_mib,
                probe.mem_total_mib,
                probe.util_pct,
                probe.power_w,
                probe.temp_c
            ));
        }

        let store = self.inner.lock().unwrap();
        out.push_str(&store.format_gpu_banner(now_ms));
        out.push('\n');

        if store.tasks.is_empty() {
            out.push_str("(no background tasks)\n");
            return out;
        }
        let mut items: Vec<&TaskEntry> = store.tasks.values().collect();
        items.sort_by_key(|t| t.seq);

        for t in items {
            let elapsed_ms = t.elapsed_ms();
            let gpu_tag = match t.gpu_plan {
                Some(ref p) => {
                    if t.status == TaskStatus::Queued {
                        let (pos, eta) = store.estimate_wait_ahead_secs(Some(&t.id), now_ms);
                        format!("  gpu=#{pos}(budget {}s, eta ~{eta}s)", p.budget_secs)
                    } else {
                        format!("  gpu={}s/{}s", elapsed_ms / 1000, p.budget_secs)
                    }
                }
                None => String::new(),
            };
            let reason_tag = match t.stop_reason {
                Some(ref r) => format!("  reason={:?}", truncate_log_val(r, 60)),
                None => String::new(),
            };
            out.push_str(&format!(
                "{}  {:14}  pid={:<7}  {:>7}ms  cwd={}{}{}  cmd={:?}\n",
                t.id,
                t.status.label(),
                t.pid,
                elapsed_ms,
                t.cwd,
                gpu_tag,
                reason_tag,
                truncate_log_val(&t.command, 80)
            ));
        }
        out
    }

    pub(crate) fn gpu_dashboard_json(&self, now_ms: u64, probe: &LiveGpuProbe) -> JsonValue {
        let store = self.inner.lock().unwrap();

        let active_json = match store.gpu_active.as_deref() {
            None => JsonValue::Null,
            Some(id) => {
                if let Some(t) = store.tasks.get(id)
                    && let Some(ref plan) = t.gpu_plan
                {
                    let st = if t.started_unix_ms > 0 {
                        t.started_unix_ms
                    } else {
                        now_ms
                    };
                    let el_ms = now_ms.saturating_sub(st);
                    JsonValue::object(vec![
                        ("id", JsonValue::String(t.id.clone())),
                        ("mode", JsonValue::str("background")),
                        ("label", JsonValue::String(plan.label.clone())),
                        ("command", JsonValue::String(t.command.clone())),
                        ("cwd", JsonValue::String(t.cwd.clone())),
                        ("pid", JsonValue::int(t.pid as i64)),
                        ("budget_secs", JsonValue::int(plan.budget_secs as i64)),
                        ("auto_detected", JsonValue::Bool(plan.auto_detected)),
                        ("started_unix_ms", JsonValue::int(st as i64)),
                        ("elapsed_ms", JsonValue::int(el_ms as i64)),
                    ])
                } else if let Some(s) = store.sync_gpu_jobs.get(id) {
                    let st = s.started_unix_ms.unwrap_or(now_ms);
                    let el_ms = now_ms.saturating_sub(st);
                    JsonValue::object(vec![
                        ("id", JsonValue::String(s.id.clone())),
                        ("mode", JsonValue::str("sync")),
                        ("label", JsonValue::String(s.plan.label.clone())),
                        ("command", JsonValue::String(s.command.clone())),
                        ("cwd", JsonValue::String(s.cwd.clone())),
                        ("pid", JsonValue::int(s.pid as i64)),
                        ("budget_secs", JsonValue::int(s.plan.budget_secs as i64)),
                        ("auto_detected", JsonValue::Bool(s.plan.auto_detected)),
                        ("started_unix_ms", JsonValue::int(st as i64)),
                        ("elapsed_ms", JsonValue::int(el_ms as i64)),
                    ])
                } else {
                    JsonValue::Null
                }
            }
        };

        let mut queued_arr = Vec::new();
        for qid in &store.gpu_queue {
            if let Some(t) = store.tasks.get(qid)
                && let Some(ref plan) = t.gpu_plan
            {
                queued_arr.push(JsonValue::object(vec![
                    ("id", JsonValue::String(t.id.clone())),
                    ("mode", JsonValue::str("background")),
                    ("label", JsonValue::String(plan.label.clone())),
                    ("command", JsonValue::String(t.command.clone())),
                    ("cwd", JsonValue::String(t.cwd.clone())),
                    ("budget_secs", JsonValue::int(plan.budget_secs as i64)),
                    ("auto_detected", JsonValue::Bool(plan.auto_detected)),
                    (
                        "queued_elapsed_ms",
                        JsonValue::int(now_ms.saturating_sub(t.queued_unix_ms) as i64),
                    ),
                ]));
            } else if let Some(s) = store.sync_gpu_jobs.get(qid) {
                queued_arr.push(JsonValue::object(vec![
                    ("id", JsonValue::String(s.id.clone())),
                    ("mode", JsonValue::str("sync")),
                    ("label", JsonValue::String(s.plan.label.clone())),
                    ("command", JsonValue::String(s.command.clone())),
                    ("cwd", JsonValue::String(s.cwd.clone())),
                    ("budget_secs", JsonValue::int(s.plan.budget_secs as i64)),
                    ("auto_detected", JsonValue::Bool(s.plan.auto_detected)),
                    (
                        "queued_elapsed_ms",
                        JsonValue::int(now_ms.saturating_sub(s.queued_unix_ms) as i64),
                    ),
                ]));
            }
        }

        let active_running_ms: u64 = match store.gpu_active.as_deref() {
            Some(id) => store
                .tasks
                .get(id)
                .map(|t| {
                    if t.started_unix_ms > 0 {
                        now_ms.saturating_sub(t.started_unix_ms)
                    } else {
                        0
                    }
                })
                .or_else(|| {
                    store
                        .sync_gpu_jobs
                        .get(id)
                        .and_then(|s| s.started_unix_ms.map(|st| now_ms.saturating_sub(st)))
                })
                .unwrap_or(0),
            None => 0,
        };

        let cutoff_1h = now_ms.saturating_sub(3600 * 1000);
        let cutoff_24h = now_ms.saturating_sub(24 * 3600 * 1000);
        let mut used_1h_ms = active_running_ms.min(3600 * 1000);
        let mut used_24h_ms = active_running_ms.min(24 * 3600 * 1000);

        for h in &store.gpu_history {
            if h.actual_ms == 0 || h.finished_unix_ms < h.started_unix_ms {
                continue;
            }
            if h.finished_unix_ms > cutoff_1h {
                let overlap_start = h.started_unix_ms.max(cutoff_1h);
                used_1h_ms =
                    used_1h_ms.saturating_add(h.finished_unix_ms.saturating_sub(overlap_start));
            }
            if h.finished_unix_ms > cutoff_24h {
                let overlap_start = h.started_unix_ms.max(cutoff_24h);
                used_24h_ms =
                    used_24h_ms.saturating_add(h.finished_unix_ms.saturating_sub(overlap_start));
            }
        }

        let hist_json: Vec<JsonValue> = store.gpu_history.iter().map(|h| h.to_json()).collect();

        let hw_json = JsonValue::object(vec![
            ("available", JsonValue::Bool(probe.available)),
            ("name", JsonValue::String(probe.name.clone())),
            ("mem_used_mib", JsonValue::int(probe.mem_used_mib as i64)),
            ("mem_total_mib", JsonValue::int(probe.mem_total_mib as i64)),
            ("util_pct", JsonValue::int(probe.util_pct as i64)),
            ("power_w", JsonValue::String(probe.power_w.clone())),
            ("temp_c", JsonValue::int(probe.temp_c as i64)),
        ]);

        JsonValue::object(vec![
            ("now_unix_ms", JsonValue::int(now_ms as i64)),
            ("hw", hw_json),
            ("active", active_json),
            ("queued", JsonValue::Array(queued_arr)),
            ("history", JsonValue::Array(hist_json)),
            (
                "used_last_1h_secs",
                JsonValue::int((used_1h_ms / 1000) as i64),
            ),
            (
                "used_last_24h_secs",
                JsonValue::int((used_24h_ms / 1000) as i64),
            ),
        ])
    }
}

fn entry_for_history(entry: &TaskEntry) -> Option<GpuHistoryEntry> {
    let plan = entry.gpu_plan.as_ref()?;
    let fin = entry.finished_unix_ms.unwrap_or_else(now_unix_ms);
    let actual_ms = if entry.started_unix_ms > 0 {
        fin.saturating_sub(entry.started_unix_ms)
    } else {
        0
    };
    let waited_ms = if entry.started_unix_ms >= entry.queued_unix_ms && entry.started_unix_ms > 0 {
        entry.started_unix_ms - entry.queued_unix_ms
    } else {
        fin.saturating_sub(entry.queued_unix_ms)
    };
    Some(GpuHistoryEntry {
        id: entry.id.clone(),
        mode: "background".to_string(),
        label: plan.label.clone(),
        command: entry.command.clone(),
        cwd: entry.cwd.clone(),
        budget_secs: plan.budget_secs,
        auto_detected: plan.auto_detected,
        queued_unix_ms: entry.queued_unix_ms,
        started_unix_ms: entry.started_unix_ms,
        finished_unix_ms: fin,
        waited_ms,
        actual_ms,
        status: entry.status.label(),
        stop_reason: entry.stop_reason.clone(),
        stopped_by: entry.stopped_by.clone(),
    })
}

fn maybe_record_task_gpu_history(
    store: &mut TaskStore,
    entry: &TaskEntry,
    tasks_dir: Option<&Path>,
) {
    if let Some(h) = entry_for_history(entry) {
        store.push_gpu_history(h, tasks_dir);
    }
}

fn save_gpu_history(dir: &Path, history: &VecDeque<GpuHistoryEntry>) -> Result<(), String> {
    let path = dir.join("gpu_history.json");
    let arr: Vec<JsonValue> = history.iter().map(|h| h.to_json()).collect();
    let doc = JsonValue::object(vec![
        ("version", JsonValue::int(1)),
        ("entries", JsonValue::Array(arr)),
    ]);
    let mut raw = doc.to_json_string();
    raw.push('\n');
    atomic_write_private_file(&path, raw.as_bytes())
}

fn load_gpu_history(dir: &Path) -> VecDeque<GpuHistoryEntry> {
    let path = dir.join("gpu_history.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return VecDeque::new();
    };
    let Ok(parsed) = JsonValue::parse(&raw) else {
        return VecDeque::new();
    };
    let mut out = VecDeque::new();
    if let Some(JsonValue::Array(items)) = parsed.get("entries") {
        for item in items.iter().take(MAX_GPU_HISTORY_ENTRIES) {
            if let Some(h) = GpuHistoryEntry::from_json(item) {
                out.push_back(h);
            }
        }
    }
    out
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
            let (pid, pid_start_time, boot_id, stop_req) = {
                let store = mgr.inner.lock().unwrap();
                let Some(entry) = store.tasks.get(&task_id) else {
                    return;
                };
                if entry.status != TaskStatus::Running {
                    return;
                }
                (
                    entry.pid,
                    entry.pid_start_time,
                    entry.boot_id.clone(),
                    entry.stop_requested,
                )
            };

            let exit_code = read_exit_code_file(dir, &task_id);
            let alive = exit_code.is_none()
                && is_task_process_still_ours(pid, pid_start_time, boot_id.as_deref());
            if alive {
                continue;
            }

            let need_pump = {
                let mut store = mgr.inner.lock().unwrap();
                let mut released_gpu = false;
                if store.gpu_active.as_deref() == Some(task_id.as_str()) {
                    store.gpu_active = None;
                    released_gpu = true;
                }
                let mut hist_opt = None;
                if let Some(entry) = store.tasks.get_mut(&task_id)
                    && entry.status == TaskStatus::Running
                {
                    entry.finished_unix_ms = Some(now_unix_ms());
                    entry.status = if entry.stop_requested || stop_req {
                        TaskStatus::Stopped
                    } else if let Some(c) = exit_code.or_else(|| read_exit_code_file(dir, &task_id))
                    {
                        TaskStatus::Exited(Some(c))
                    } else {
                        TaskStatus::Exited(None)
                    };
                    let _ = save_task_metadata(dir, entry);
                    hist_opt = entry_for_history(entry);
                }
                if let Some(h) = hist_opt {
                    store.push_gpu_history(h, Some(dir));
                }
                released_gpu
            };
            if need_pump {
                mgr.pump_gpu_queue();
            }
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
    let env_opts = parse_exec_env_opts(args)?;

    let explicit_budget = args.get("gpu_budget_secs").and_then(|v| v.as_u64());
    let explicit_label = args.get("gpu_label").and_then(|v| v.as_str());
    let gpu_plan = resolve_gpu_job_plan(cmd_str, explicit_budget, explicit_label);

    let (task_id, status, pid, queue_info) =
        tasks.spawn_task(cmd_str, &cwd, cwd_raw, gpu_plan.clone(), env_opts)?;
    let banner = tasks.gpu_banner_line();

    let mut msg = String::new();
    match (status, gpu_plan, queue_info) {
        (TaskStatus::Queued, Some(plan), Some((pos, eta))) => {
            msg.push_str(&format!(
                "queued GPU background task (FIFO serialization active)\ntask_id: {task_id}\nstatus: queued(gpu)\nqueue_position: #{pos}\nestimated_wait_secs: ~{eta}\ngpu_budget_secs: {} ({})\ngpu_label: {}\ncwd: {cwd_raw}\n{banner}\nUse collect_task with task_id=\"{task_id}\" to retrieve output or status once started.",
                plan.budget_secs,
                if plan.auto_detected { "auto-detected" } else { "explicit" },
                plan.label,
            ));
        }
        (_, Some(plan), _) => {
            msg.push_str(&format!(
                "started GPU background task\ntask_id: {task_id}\npid: {pid}\ngpu_budget_secs: {} ({})\ngpu_label: {}\ncwd: {cwd_raw}\n{banner}\nUse collect_task with task_id=\"{task_id}\" to retrieve output or status.",
                plan.budget_secs,
                if plan.auto_detected { "auto-detected" } else { "explicit" },
                plan.label,
            ));
        }
        _ => {
            msg.push_str(&format!(
                "started background task\ntask_id: {task_id}\npid: {pid}\ncwd: {cwd_raw}\nUse collect_task with task_id=\"{task_id}\" to retrieve output or status."
            ));
        }
    }
    Ok(msg)
}

#[cfg(test)]
pub(crate) fn tool_collect_task(args: &JsonValue, tasks: &TaskManager) -> Result<String, String> {
    let mut ctx = ExecContext::none();
    match tool_collect_task_ctx(args, None, tasks, &mut ctx) {
        Ok(s) => Ok(s),
        Err(ToolError::Message(m) | ToolError::Cancelled(m)) => Err(m),
    }
}

pub(crate) fn tool_collect_task_ctx(
    args: &JsonValue,
    config: Option<&Config>,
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
    let tail_lines = args
        .get("tail_lines")
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| (n as usize).min(2000));
    tasks.collect_with_ctx(
        CollectQuery {
            task_id,
            wait_secs,
            stdout_offset,
            stderr_offset,
            tail_lines,
        },
        config,
        ctx,
    )
}

pub(crate) fn tool_stop_task(args: &JsonValue, tasks: &Arc<TaskManager>) -> Result<String, String> {
    let task_id = args
        .get("task_id")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: task_id")?;
    let reason = args
        .get("reason")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    tasks.stop_any_job(task_id, reason, "stop_task")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_stat_start_time_handles_spaces_and_parens() {
        // Synthetic /proc/{pid}/stat with comm containing spaces and nested parens.
        // Fields after ')': [0]=S [1]=1 [2]=2 [3]=3 [4]=4 [5]=5 [6]=6 [7]=7 [8]=8
        //   [9]=9 [10]=10 [11]=11 [12]=12 [13]=13 [14]=14 [15]=15 [16]=16 [17]=17
        //   [18]=18 [19]=987654 (starttime, field 22)
        let stat =
            "1234 (my (weird) proc) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21";
        assert_eq!(parse_proc_stat_start_time(stat), Some(987654));

        let simple = "42 (sh) R 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 50";
        assert_eq!(parse_proc_stat_start_time(simple), Some(12345));

        assert_eq!(parse_proc_stat_start_time("invalid"), None);
        assert_eq!(parse_proc_stat_start_time("1 (x) S 1 2"), None);
    }

    #[test]
    fn process_identity_matches_detects_boot_id_and_start_time_mismatch() {
        assert!(!process_identity_matches(
            Some(100),
            Some(100),
            Some("boot-a"),
            Some("boot-b"),
        ));
        assert!(!process_identity_matches(
            Some(100),
            Some(200),
            Some("boot-a"),
            Some("boot-a"),
        ));
        assert!(process_identity_matches(
            Some(100),
            Some(100),
            Some("boot-a"),
            Some("boot-a"),
        ));
        // Backward compatibility when recorded metadata is absent or current stat is unavailable
        assert!(process_identity_matches(
            None,
            Some(200),
            None,
            Some("boot-a")
        ));
        assert!(process_identity_matches(
            Some(100),
            None,
            Some("boot-a"),
            Some("boot-a")
        ));
    }

    #[test]
    fn task_entry_json_roundtrip_preserves_and_defaults_identity_fields() {
        let legacy_json = r#"{"id":"task_1","seq":1,"command":"echo hi","cwd":".","pid":4242,"started_unix_ms":1000,"status":"running","stop_requested":false}"#;
        let parsed = JsonValue::parse(legacy_json).unwrap();
        let entry = TaskEntry::from_json(&parsed).expect("legacy task should parse");
        assert_eq!(entry.pid_start_time, None);
        assert_eq!(entry.boot_id, None);

        let mut modern = entry;
        modern.pid_start_time = Some(778899);
        modern.boot_id = Some("01234567-89ab-cdef-0123-456789abcdef".to_string());
        let serialized = modern.to_json().to_json_string();
        let reparsed = JsonValue::parse(&serialized).unwrap();
        let roundtrip = TaskEntry::from_json(&reparsed).expect("modern task should parse");
        assert_eq!(roundtrip.pid_start_time, Some(778899));
        assert_eq!(
            roundtrip.boot_id.as_deref(),
            Some("01234567-89ab-cdef-0123-456789abcdef")
        );
    }
}
