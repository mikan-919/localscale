use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use crate::codemode::{code_mode_tool_def, tool_code_mode_ctx};
use crate::config::{
    Config, MAX_MCP_SESSIONS, SERVER_NAME, SERVER_VERSION, SUPPORTED_VERSIONS, now_unix,
};
use crate::crypto::random_hex;
use crate::git::{git_inspect_tool_def, tool_git_inspect_ctx};
use crate::git_space::{git_space_tool_def, tool_git_space_ctx};
use crate::impact::{impact_check_tool_def, tool_impact_check_ctx};
use crate::instructions::{
    get_instructions_tool_def, has_configured_instructions, tool_get_instructions,
};
use crate::json::JsonValue;
use crate::logging::{audit_log, summarize_tool_args, truncate_log_val};
use crate::ownership::{claim_scope_tool_def, tool_claim_scope};
use crate::pack::{pack_context_tool_def, tool_pack_context_ctx};
use crate::symbols::{outline_symbols_tool_def, tool_outline_symbols_ctx};
#[cfg(unix)]
use crate::tailscale::kill_process_group;
use crate::tasks::{
    TaskManager, tool_collect_task_ctx, tool_run_command_background, tool_stop_task,
};
use crate::tools::{
    ToolOutcome, tool_delete_path, tool_edit_file, tool_find_files_ctx, tool_list_dir,
    tool_move_path, tool_read_file_outcome, tool_run_command_ctx, tool_search_text_ctx,
    tool_write_file,
};
use crate::tx::{apply_transaction_tool_def, tool_apply_transaction_ctx};

pub(crate) const JSONRPC_ERR_CANCELLED: i64 = -32800;
const MAX_TERMINATED_SESSIONS: usize = 256;
const MAX_SESSION_OUTBOX: usize = 64;

#[derive(Debug)]
pub(crate) enum ToolError {
    Message(String),
    Cancelled(String),
}

pub(crate) struct CancelToken {
    cancelled: AtomicBool,
    pgid: AtomicI32,
    reason: Mutex<Option<String>>,
}

impl CancelToken {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            cancelled: AtomicBool::new(false),
            pgid: AtomicI32::new(0),
            reason: Mutex::new(None),
        })
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn set_pgid(&self, pgid: i32) {
        self.pgid.store(pgid, Ordering::Release);
        if pgid > 0 && self.is_cancelled() {
            #[cfg(unix)]
            {
                kill_process_group(pgid);
            }
        }
    }

    pub(crate) fn clear_pgid(&self) {
        self.pgid.store(0, Ordering::Release);
    }

    pub(crate) fn cancel(&self, reason: Option<String>) {
        if let Some(r) = reason
            && !r.trim().is_empty()
        {
            *self.reason.lock().unwrap() = Some(r);
        }
        self.cancelled.store(true, Ordering::Release);
        let pgid = self.pgid.load(Ordering::Acquire);
        if pgid > 0 {
            #[cfg(unix)]
            {
                kill_process_group(pgid);
            }
        }
    }

    pub(crate) fn reason_message(&self) -> String {
        self.reason
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "Request cancelled".to_string())
    }
}

pub(crate) struct ExecContext<'a> {
    pub(crate) cancel: Option<Arc<CancelToken>>,
    progress_token: Option<JsonValue>,
    emit_notif: Option<&'a mut dyn FnMut(JsonValue)>,
}

impl<'a> ExecContext<'a> {
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self {
            cancel: None,
            progress_token: None,
            emit_notif: None,
        }
    }

    pub(crate) fn new(
        cancel: Option<Arc<CancelToken>>,
        progress_token: Option<JsonValue>,
        emit_notif: Option<&'a mut dyn FnMut(JsonValue)>,
    ) -> Self {
        Self {
            cancel,
            progress_token,
            emit_notif,
        }
    }

    pub(crate) fn cancel_arc(&self) -> Option<Arc<CancelToken>> {
        self.cancel.clone()
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .map(|c| c.is_cancelled())
            .unwrap_or(false)
    }

    pub(crate) fn cancel_reason(&self) -> String {
        self.cancel
            .as_ref()
            .map(|c| c.reason_message())
            .unwrap_or_else(|| "Request cancelled".to_string())
    }

    pub(crate) fn set_pgid(&self, pgid: i32) {
        if let Some(ref c) = self.cancel {
            c.set_pgid(pgid);
        }
    }

    pub(crate) fn clear_pgid(&self) {
        if let Some(ref c) = self.cancel {
            c.clear_pgid();
        }
    }

    pub(crate) fn report_progress(&mut self, progress: u64, total: Option<u64>, message: &str) {
        let (Some(tok), Some(emit)) = (self.progress_token.as_ref(), self.emit_notif.as_mut())
        else {
            return;
        };
        let mut params = vec![
            ("progressToken", tok.clone()),
            ("progress", JsonValue::int(progress as i64)),
        ];
        if let Some(t) = total {
            params.push(("total", JsonValue::int(t as i64)));
        }
        if !message.is_empty() {
            params.push(("message", JsonValue::str(message)));
        }
        let notif = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("method", JsonValue::str("notifications/progress")),
            ("params", JsonValue::object(params)),
        ]);
        emit(notif);
    }
}

struct SessionEntry {
    last_active: u64,
    outbox: VecDeque<JsonValue>,
    closed: bool,
}

#[derive(Default)]
struct McpHubInner {
    sessions: HashMap<String, SessionEntry>,
    terminated: VecDeque<String>,
    in_flight: HashMap<(Option<String>, String), Arc<CancelToken>>,
}

#[derive(Default)]
pub(crate) struct McpSessionHub {
    inner: Mutex<McpHubInner>,
    pub(crate) cv: Condvar,
    pub(crate) active_sse_streams: AtomicUsize,
}

pub(crate) struct InFlightGuard {
    hub: Arc<McpSessionHub>,
    key: (Option<String>, String),
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut inner = self.hub.inner.lock().unwrap();
        inner.in_flight.remove(&self.key);
    }
}

impl McpSessionHub {
    pub(crate) fn create_session(&self) -> Result<String, String> {
        let sid = random_hex(16)?;
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        if inner.sessions.len() >= MAX_MCP_SESSIONS
            && let Some(oldest_key) = inner
                .sessions
                .iter()
                .min_by_key(|(_, v)| v.last_active)
                .map(|(k, _)| k.clone())
        {
            inner.sessions.remove(&oldest_key);
        }
        inner.terminated.retain(|t| t != &sid);
        inner.sessions.insert(
            sid.clone(),
            SessionEntry {
                last_active: now,
                outbox: VecDeque::new(),
                closed: false,
            },
        );
        Ok(sid)
    }

    pub(crate) fn is_terminated(&self, sid: &str) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.terminated.iter().any(|t| t == sid)
    }

    pub(crate) fn touch_session(&self, sid: &str) {
        let now = now_unix();
        let mut inner = self.inner.lock().unwrap();
        if inner.terminated.iter().any(|t| t == sid) {
            return;
        }
        if let Some(entry) = inner.sessions.get_mut(sid) {
            entry.last_active = now;
            return;
        }
        if inner.sessions.len() >= MAX_MCP_SESSIONS
            && let Some(oldest_key) = inner
                .sessions
                .iter()
                .min_by_key(|(_, v)| v.last_active)
                .map(|(k, _)| k.clone())
        {
            inner.sessions.remove(&oldest_key);
        }
        inner.sessions.insert(
            sid.to_string(),
            SessionEntry {
                last_active: now,
                outbox: VecDeque::new(),
                closed: false,
            },
        );
    }

    pub(crate) fn terminate_session(&self, sid: &str, tasks: &TaskManager) -> bool {
        let mut tokens_to_cancel = Vec::new();
        let existed = {
            let mut inner = self.inner.lock().unwrap();
            let already_term = inner.terminated.iter().any(|t| t == sid);
            if already_term {
                return false;
            }
            let mut removed = false;
            if let Some(mut entry) = inner.sessions.remove(sid) {
                entry.closed = true;
                removed = true;
            }
            if inner.terminated.len() >= MAX_TERMINATED_SESSIONS {
                inner.terminated.pop_front();
            }
            inner.terminated.push_back(sid.to_string());

            for ((s_opt, _), tok) in &inner.in_flight {
                if s_opt.as_deref() == Some(sid) {
                    tokens_to_cancel.push(Arc::clone(tok));
                }
            }
            removed || !tokens_to_cancel.is_empty()
        };

        for tok in tokens_to_cancel {
            tok.cancel(Some("Session terminated".to_string()));
        }
        tasks.notify_waiters();
        self.cv.notify_all();
        existed
    }

    pub(crate) fn push_session_notification(&self, sid: &str, notif: JsonValue) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.sessions.get_mut(sid)
            && !entry.closed
        {
            if entry.outbox.len() >= MAX_SESSION_OUTBOX {
                entry.outbox.pop_front();
            }
            entry.outbox.push_back(notif);
            drop(inner);
            self.cv.notify_all();
        }
    }

    /// Drains queued server-to-client notifications for `sid`, or returns `None` if `sid`
    /// has been terminated via `DELETE /mcp`.
    pub(crate) fn drain_session_notifications(&self, sid: Option<&str>) -> Option<Vec<JsonValue>> {
        let Some(sid) = sid else {
            return Some(Vec::new());
        };
        let mut inner = self.inner.lock().unwrap();
        if inner.terminated.iter().any(|t| t == sid) {
            return None;
        }
        let Some(entry) = inner.sessions.get_mut(sid) else {
            return Some(Vec::new());
        };
        if entry.closed {
            return None;
        }
        Some(entry.outbox.drain(..).collect())
    }

    pub(crate) fn wait_for_session_activity(&self, timeout_ms: u64) {
        let inner = self.inner.lock().unwrap();
        let _ = self
            .cv
            .wait_timeout(inner, std::time::Duration::from_millis(timeout_ms));
    }

    pub(crate) fn register_in_flight(
        self: &Arc<Self>,
        session_id: Option<&str>,
        req_key: String,
    ) -> (Arc<CancelToken>, InFlightGuard) {
        let tok = CancelToken::new();
        let key = (session_id.map(str::to_string), req_key);
        {
            let mut inner = self.inner.lock().unwrap();
            inner.in_flight.insert(key.clone(), Arc::clone(&tok));
        }
        (
            tok,
            InFlightGuard {
                hub: Arc::clone(self),
                key,
            },
        )
    }

    pub(crate) fn cancel_request(
        &self,
        session_id: Option<&str>,
        req_key: &str,
        reason: Option<String>,
        tasks: &TaskManager,
    ) -> bool {
        let matched: Vec<Arc<CancelToken>> = {
            let inner = self.inner.lock().unwrap();
            let exact_key = (session_id.map(str::to_string), req_key.to_string());
            if let Some(tok) = inner.in_flight.get(&exact_key) {
                vec![Arc::clone(tok)]
            } else if session_id.is_none() {
                inner
                    .in_flight
                    .iter()
                    .filter(|((_, rk), _)| rk == req_key)
                    .map(|(_, tok)| Arc::clone(tok))
                    .collect()
            } else if let Some(tok) = inner.in_flight.get(&(None, req_key.to_string())) {
                vec![Arc::clone(tok)]
            } else {
                Vec::new()
            }
        };

        if matched.is_empty() {
            return false;
        }
        for tok in matched {
            tok.cancel(reason.clone());
        }
        tasks.notify_waiters();
        self.cv.notify_all();
        true
    }
}

pub(crate) fn request_id_key(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::String(s) => Some(format!("s:{s}")),
        JsonValue::Number(n) => {
            if let Some(i) = v.as_i64() {
                Some(format!("n:{i}"))
            } else {
                Some(format!("n:{n}"))
            }
        }
        _ => None,
    }
}

fn item_is_initialize(item: &JsonValue) -> bool {
    item.as_object()
        .and_then(|o| o.get("method"))
        .and_then(|v| v.as_str())
        == Some("initialize")
        && item
            .as_object()
            .map(|o| o.contains_key("id"))
            .unwrap_or(false)
}

pub(crate) fn payload_contains_initialize(msg: &JsonValue) -> bool {
    match msg {
        JsonValue::Array(items) => items.iter().any(item_is_initialize),
        other => item_is_initialize(other),
    }
}

fn item_has_progress_token(item: &JsonValue) -> bool {
    item.as_object()
        .filter(|o| o.contains_key("id"))
        .and_then(|o| o.get("params"))
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("progressToken"))
        .map(|v| matches!(v, JsonValue::String(_) | JsonValue::Number(_)))
        .unwrap_or(false)
}

pub(crate) fn payload_has_progress_token(msg: &JsonValue) -> bool {
    match msg {
        JsonValue::Array(items) => items.iter().any(item_has_progress_token),
        other => item_has_progress_token(other),
    }
}

fn item_expects_response(item: &JsonValue) -> bool {
    let Some(obj) = item.as_object() else {
        return true; // malformed item produces -32600 error response
    };
    if !obj.contains_key("method") {
        // JSON-RPC response object is ignored; missing method without result/error produces -32600
        return !(obj.contains_key("id")
            && (obj.contains_key("result") || obj.contains_key("error")));
    }
    obj.contains_key("id")
}

pub(crate) fn payload_expects_response(msg: &JsonValue) -> bool {
    match msg {
        JsonValue::Array(items) => items.is_empty() || items.iter().any(item_expects_response),
        other => item_expects_response(other),
    }
}

#[cfg(test)]
pub(crate) fn dispatch_json_rpc_payload(
    msg: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
) -> Option<JsonValue> {
    let hub = Arc::new(McpSessionHub::default());
    let mut noop = |_notif: JsonValue| {};
    dispatch_json_rpc_payload_with_hub(msg, config, tasks, &hub, None, &mut noop)
}

pub(crate) fn dispatch_json_rpc_payload_with_hub(
    msg: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
    hub: &Arc<McpSessionHub>,
    session_id: Option<&str>,
    emit_notif: &mut dyn FnMut(JsonValue),
) -> Option<JsonValue> {
    if let JsonValue::Array(items) = msg {
        if items.is_empty() {
            return Some(json_rpc_error(
                JsonValue::Null,
                -32600,
                "Invalid Request: empty batch",
            ));
        }
        let mut responses = Vec::new();
        for item in items {
            if let Some(resp) =
                dispatch_json_rpc_with_hub(item, config, tasks, hub, session_id, emit_notif)
            {
                responses.push(resp);
            }
        }
        return if responses.is_empty() {
            None
        } else {
            Some(JsonValue::Array(responses))
        };
    }
    dispatch_json_rpc_with_hub(msg, config, tasks, hub, session_id, emit_notif)
}

pub(crate) fn dispatch_json_rpc_with_hub(
    msg: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
    hub: &Arc<McpSessionHub>,
    session_id: Option<&str>,
    emit_notif: &mut dyn FnMut(JsonValue),
) -> Option<JsonValue> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some(json_rpc_error(
                JsonValue::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ));
        }
    };

    let id = obj.get("id").cloned();
    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return if id.is_some() && (obj.contains_key("result") || obj.contains_key("error")) {
                None
            } else {
                Some(json_rpc_error(
                    id.unwrap_or(JsonValue::Null),
                    -32600,
                    "Invalid Request: missing method",
                ))
            };
        }
    };

    let params = obj.get("params");

    // Handle JSON-RPC notifications (messages without an `id` field)
    let Some(id) = id else {
        if method == "notifications/cancelled"
            && let Some(p) = params
            && let Some(req_key) = p.get("requestId").and_then(request_id_key)
        {
            let reason = p.get("reason").and_then(|v| v.as_str()).map(str::to_string);
            let hit = hub.cancel_request(session_id, &req_key, reason, tasks);
            audit_log(&format!(
                "notification=cancelled request_id={} matched={hit}",
                truncate_log_val(&req_key, 64)
            ));
        }
        return None;
    };

    let in_flight = request_id_key(&id).map(|rk| hub.register_in_flight(session_id, rk));
    let cancel_arc = in_flight.as_ref().map(|(tok, _)| Arc::clone(tok));
    let progress_token = params
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("progressToken"))
        .filter(|v| matches!(v, JsonValue::String(_) | JsonValue::Number(_)))
        .cloned();
    let mut ctx = ExecContext::new(cancel_arc, progress_token, Some(emit_notif));

    let result = match method {
        "initialize" => Ok(handle_initialize(params, config)),
        "ping" => Ok(JsonValue::object(vec![])),
        "tools/list" => Ok(handle_tools_list(config)),
        "tools/call" => handle_tools_call(params, config, tasks, &mut ctx),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    drop(in_flight);

    Some(match result {
        Ok(res) => json_rpc_result(id, res),
        Err((code, message)) => json_rpc_error(id, code, &message),
    })
}

pub(crate) fn json_rpc_result(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::object(vec![
        ("jsonrpc", JsonValue::str("2.0")),
        ("id", id),
        ("result", result),
    ])
}

pub(crate) fn json_rpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    JsonValue::object(vec![
        ("jsonrpc", JsonValue::str("2.0")),
        ("id", id),
        (
            "error",
            JsonValue::object(vec![
                ("code", JsonValue::int(code)),
                ("message", JsonValue::str(message)),
            ]),
        ),
    ])
}

fn build_instructions(config: &Config) -> String {
    let all_ro = config.effective_mounts().iter().all(|m| m.read_only);
    let first_line = if has_configured_instructions(config) {
        "- First: Custom host/workspace instructions are active — call `get_instructions` in 1 RTT before running Git, build, or edit tools.\n"
    } else {
        "- Instructions: Call `get_instructions` (optionally with `path`) to load host, workspace, or project `AGENTS.md` rules in 1 RTT.\n"
    };
    let own_line = if all_ro {
        ""
    } else if config.require_lease {
        "- Ownership (`--require-lease`): Call `claim_scope` first and pass `lease_token` to every write/edit/delete/tx (`parent_token` subdivides).\n"
    } else {
        "- Ownership: For multi-thread/subagent work, call `claim_scope` (dir/file/`file::symbol`, `parent_token`) and pass `lease_token` for fencing.\n"
    };
    let base = concat!(
        "- Explore & Git: Use `outline_symbols` first for a 1-RTT symbol/line map, then `pack_context` for target symbols + sibling signatures (or batch `read_file` with newline-separated paths). Use shell-free `git_inspect` (`brief`, `diff`, `log`, `symbol_history`, `blame`) for Git status/history.\n",
        "- Code Mode: Use `code_mode` (`steps` or JS `code`) to compose tools and filter intermediate outputs server-side in 1 RTT.\n",
        "- Impact & Edit: Run `impact_check` before breaking signature/type edits. Batch multi-file or parallel symbol edits in `apply_transaction` (`replace_symbol`, `edit`, `replace_lines`, `write`, `delete`; atomic rollback)."
    );
    let tail = match (all_ro, config.allow_exec) {
        (false, true) => concat!(
            " Use `verify_command` (or `fast_rmeta: true`), `isolation: \"cleanroom\"` for scratch verification, and `partial_promote: true` to quarantine bad symbols.\n",
            "- Async/GPU: Use `run_command(background=true, gpu_budget_secs=...)` and `collect_task(task_id=..., wait_secs=..., tail_lines=...)` (or `collect_task()` for a briefing).\n",
            "- Mode: Workspace is read-write with shell execution enabled."
        ),
        (false, false) => concat!(
            " (`verify_command`/`fast_rmeta` unavailable under `--no-exec`; `git_inspect` and `impact_check` work normally.)\n",
            "- Search: Use `find_files` and `search_text`.\n",
            "- Mode: Read-write with `--no-exec` (`run_command`, `collect_task`, `stop_task` disabled)."
        ),
        (true, true) => concat!(
            "\n- Mode: Workspace is read-only; mutations (`write_file`, `edit_file`, `move_path`, `delete_path`, `apply_transaction`) are blocked. ",
            "Use `get_instructions`, `claim_scope`, `code_mode`, `outline_symbols`, `pack_context`, `impact_check`, `git_inspect`, `read_file`, `find_files`, `search_text`, and `list_dir`."
        ),
        (true, false) => concat!(
            "\n- Mode: Workspace is read-only and shell execution is disabled (`--no-exec`). ",
            "Only `get_instructions`, `claim_scope`, `code_mode`, `outline_symbols`, `pack_context`, `impact_check`, `git_inspect`, `read_file`, `find_files`, `search_text`, and `list_dir` are permitted."
        ),
    };
    format!(
        "Localscale workspace MCP server. Minimize HTTP roundtrips by batching:\n{first_line}{own_line}{base}{tail}"
    )
}

pub(crate) fn handle_initialize(params: Option<&JsonValue>, config: &Config) -> JsonValue {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(|v| v.as_str())
        .unwrap_or("2025-11-25");

    let negotiated = if SUPPORTED_VERSIONS.contains(&requested) {
        requested
    } else {
        "2025-11-25"
    };

    JsonValue::object(vec![
        ("protocolVersion", JsonValue::str(negotiated)),
        (
            "capabilities",
            JsonValue::object(vec![(
                "tools",
                JsonValue::object(vec![("listChanged", JsonValue::Bool(false))]),
            )]),
        ),
        (
            "serverInfo",
            JsonValue::object(vec![
                ("name", JsonValue::str(SERVER_NAME)),
                ("version", JsonValue::str(SERVER_VERSION)),
            ]),
        ),
        (
            "instructions",
            JsonValue::String(build_instructions(config)),
        ),
    ])
}

pub(crate) fn handle_tools_list(config: &Config) -> JsonValue {
    let mut tools = vec![
        get_instructions_tool_def(),
        claim_scope_tool_def(),
        tool_def(
            "list_dir",
            "List files and directories inside the workspace root (or list mounted roots at '.' in multi-root mode).",
            vec![(
                "path",
                "string",
                "Relative path to directory (default: '.')",
            )],
            &[],
        ),
        tool_def(
            "read_file",
            "Read a UTF-8 text file (or raster image PNG/JPEG/GIF/WebP as native multimodal ImageContent; or newline-separated batch of up to 16 paths) inside the workspace root, with optional line range, line numbers, and sha256 header.",
            vec![
                (
                    "path",
                    "string",
                    "Relative path to file (or newline-separated list of up to 16 relative paths for batch read)",
                ),
                (
                    "offset_line",
                    "integer",
                    "1-based starting line number (optional)",
                ),
                (
                    "limit_lines",
                    "integer",
                    "Maximum number of lines to return (optional)",
                ),
                (
                    "with_line_numbers",
                    "boolean",
                    "Prefix lines with line numbers, total line count, and sha256 hash header (default: false)",
                ),
            ],
            &["path"],
        ),
        tool_def(
            "find_files",
            "Recursively find files inside the workspace root using optional glob patterns (auto-skips .git, target, node_modules).",
            vec![
                (
                    "path",
                    "string",
                    "Relative starting directory (default: '.')",
                ),
                (
                    "pattern",
                    "string",
                    "Optional glob pattern (e.g. '*.rs', 'src/**/*.toml')",
                ),
                (
                    "max_results",
                    "integer",
                    "Maximum number of files to return (default: 200, max: 1000)",
                ),
                (
                    "include_hidden",
                    "boolean",
                    "Include hidden dotfiles/directories (default: false)",
                ),
            ],
            &[],
        ),
        tool_def(
            "search_text",
            "Search for text across UTF-8 files inside the workspace root (powered by ripgrep when available; auto-skips binary files and .git/target/node_modules).",
            vec![
                (
                    "query",
                    "string",
                    "Text substring (or regex if regex=true) to search for",
                ),
                (
                    "path",
                    "string",
                    "Relative file or directory to search in (default: '.')",
                ),
                (
                    "glob",
                    "string",
                    "Optional filename or path glob filter (e.g. '*.rs', 'src/**/*.ts')",
                ),
                (
                    "case_sensitive",
                    "boolean",
                    "Case-sensitive search (default: true)",
                ),
                (
                    "regex",
                    "boolean",
                    "Treat query as a regular expression (requires ripgrep; default: false)",
                ),
                (
                    "include_hidden",
                    "boolean",
                    "Include hidden dotfiles/directories (default: false)",
                ),
                (
                    "context_lines",
                    "integer",
                    "Number of surrounding context lines before and after each match (0-10, default: 0)",
                ),
                (
                    "max_matches",
                    "integer",
                    "Maximum matching lines to return (default: 100, max: 500)",
                ),
            ],
            &["query"],
        ),
        outline_symbols_tool_def(),
        pack_context_tool_def(),
        impact_check_tool_def(),
        git_inspect_tool_def(),
        git_space_tool_def(),
        tool_def(
            "write_file",
            "Create or overwrite a UTF-8 text file inside a writable workspace mount, with optional CAS sha256 guard against concurrent edits.",
            vec![
                ("path", "string", "Relative path to file"),
                ("content", "string", "Full text content to write"),
                (
                    "create_dirs",
                    "boolean",
                    "Create parent directories if missing (default: true)",
                ),
                (
                    "expected_sha256",
                    "string",
                    "Optional sha256 hex prefix (from read_file) to prevent overwriting concurrent edits on disk",
                ),
                (
                    "lease_token",
                    "string",
                    "Optional capability lease_token from claim_scope for exclusive scope ownership & fencing",
                ),
            ],
            &["path", "content"],
        ),
        edit_file_tool_def(),
        tool_def(
            "move_path",
            "Move or rename a file or directory inside writable workspace mount(s).",
            vec![
                ("from", "string", "Source relative path"),
                ("to", "string", "Destination relative path"),
                (
                    "overwrite",
                    "boolean",
                    "Overwrite destination if it already exists (default: false)",
                ),
                (
                    "create_dirs",
                    "boolean",
                    "Create missing parent directories of destination (default: true)",
                ),
                (
                    "lease_token",
                    "string",
                    "Optional capability lease_token from claim_scope for exclusive scope ownership & fencing",
                ),
            ],
            &["from", "to"],
        ),
        tool_def(
            "delete_path",
            "Delete a file or directory inside a writable workspace mount.",
            vec![
                ("path", "string", "Relative path to delete"),
                (
                    "recursive",
                    "boolean",
                    "Required to delete a non-empty directory (default: false)",
                ),
                (
                    "lease_token",
                    "string",
                    "Optional capability lease_token from claim_scope for exclusive scope ownership & fencing",
                ),
            ],
            &["path"],
        ),
        apply_transaction_tool_def(),
        code_mode_tool_def(),
    ];

    if config.allow_exec {
        tools.push(tool_def(
            "run_command",
            "Run a shell command inside a writable workspace mount (synchronously with strict timeout, or detached & disk-persisted with background=true). GPU training/benchmark jobs are deterministically serialized in a single-GPU FIFO queue with time-budget tracking (visible at GET /gpu and in collect_task).",
            vec![
                ("command", "string", "Shell command to execute"),
                ("cwd", "string", "Working directory relative to workspace root (default: '.')"),
                ("timeout_secs", "integer", "Timeout in seconds for synchronous runs (clamped to server max; starts after any GPU queue wait)"),
                (
                    "background",
                    "boolean",
                    "Run asynchronously in the background (persisted across restarts unless --ephemeral) and return a task_id (default: false)",
                ),
                (
                    "env",
                    "string",
                    "Optional newline-separated 'KEY=VALUE' environment variables injected directly into the subprocess without shell-quoting issues",
                ),
                (
                    "shell",
                    "string",
                    "Optional shell interpreter: 'sh' (default) or 'bash'",
                ),
                (
                    "gpu_budget_secs",
                    "integer",
                    "Expected GPU usage duration in seconds for single-GPU FIFO serialization & timeline visualization (pass >0 to reserve GPU slot, 0 to explicitly declare CPU-only; omitted = auto-detected for GPU training/benchmark commands)",
                ),
                (
                    "gpu_label",
                    "string",
                    "Optional short label shown on the GPU budget timeline (e.g. 'bi_uice mini-8m 25s')",
                ),
            ],
            &["command"],
        ));
        tools.push(tool_def(
            "collect_task",
            "Check status (including GPU queue position, time budget progress, and stop_reason) and collect stdout/stderr (full slice or last tail_lines) from a background task, or omit task_id for a 1-shot workspace + GPU + tasks briefing.",
            vec![
                ("task_id", "string", "Task ID returned by run_command(background=true); omit to list workspace mounts, live GPU telemetry, GPU queue, and all tasks"),
                (
                    "wait_secs",
                    "integer",
                    "Wait up to N seconds for the task to finish before returning (0-30, default: 0)",
                ),
                (
                    "tail_lines",
                    "integer",
                    "Optional: return only the last N lines of stdout and stderr from EOF (1-2000) instead of reading from offset 0",
                ),
                (
                    "stdout_offset",
                    "integer",
                    "Byte offset for incremental stdout reading (default: 0; ignored if tail_lines is set)",
                ),
                (
                    "stderr_offset",
                    "integer",
                    "Byte offset for incremental stderr reading (default: 0; ignored if tail_lines is set)",
                ),
            ],
            &[],
        ));
        tools.push(tool_def(
            "stop_task",
            "Terminate a running or GPU-queued task and its subprocess tree, optionally recording a stop reason visible in collect_task.",
            vec![
                ("task_id", "string", "Task ID to stop"),
                (
                    "reason",
                    "string",
                    "Optional reason for stopping the task (recorded in collect_task stop_reason and GPU history)",
                ),
            ],
            &["task_id"],
        ));
    }

    JsonValue::object(vec![("tools", JsonValue::Array(tools))])
}

pub(crate) fn edit_file_tool_def() -> JsonValue {
    let hunk_item = JsonValue::object(vec![
        ("type", JsonValue::str("object")),
        (
            "properties",
            JsonValue::object(vec![
                (
                    "old_text",
                    JsonValue::object(vec![
                        ("type", JsonValue::str("string")),
                        ("description", JsonValue::str("Exact text to search for")),
                    ]),
                ),
                (
                    "new_text",
                    JsonValue::object(vec![
                        ("type", JsonValue::str("string")),
                        ("description", JsonValue::str("Replacement text")),
                    ]),
                ),
                (
                    "replace_all",
                    JsonValue::object(vec![
                        ("type", JsonValue::str("boolean")),
                        (
                            "description",
                            JsonValue::str(
                                "Replace all occurrences instead of requiring a single unique match (default: false)",
                            ),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            "required",
            JsonValue::Array(vec![JsonValue::str("old_text"), JsonValue::str("new_text")]),
        ),
        ("additionalProperties", JsonValue::Bool(false)),
    ]);

    JsonValue::object(vec![
        ("name", JsonValue::str("edit_file")),
        (
            "description",
            JsonValue::str(
                "Replace exact substring(s) in an existing text file inside a writable workspace mount (single old_text/new_text or atomic multi-hunk edits array).",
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
                            "path",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                ("description", JsonValue::str("Relative path to file")),
                            ]),
                        ),
                        (
                            "old_text",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "description",
                                    JsonValue::str("Exact text to search for (single-edit mode)"),
                                ),
                            ]),
                        ),
                        (
                            "new_text",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "description",
                                    JsonValue::str("Replacement text (single-edit mode)"),
                                ),
                            ]),
                        ),
                        (
                            "replace_all",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("boolean")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Replace all occurrences instead of requiring a single unique match (default: false)",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "start_line",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("integer")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional 1-based start line for line-range replacement (use with end_line + new_text instead of repeating a large old_text block)",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "end_line",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("integer")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional 1-based inclusive end line for line-range replacement (must be >= start_line)",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "expected_sha256",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional sha256 hex prefix (from read_file with_line_numbers=true) to guard against concurrent edits",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "lease_token",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional capability lease_token from claim_scope for exclusive scope ownership & fencing",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "dry_run",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("boolean")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Preview edit as a unified diff without modifying the file on disk (default: false)",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "edits",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Atomic list of sequential {old_text, new_text, replace_all?} hunks",
                                    ),
                                ),
                                ("items", hunk_item),
                            ]),
                        ),
                    ]),
                ),
                ("required", JsonValue::Array(vec![JsonValue::str("path")])),
                ("additionalProperties", JsonValue::Bool(false)),
            ]),
        ),
    ])
}

pub(crate) fn tool_def(
    name: &str,
    description: &str,
    props: Vec<(&str, &str, &str)>,
    required: &[&str],
) -> JsonValue {
    let mut prop_entries = Vec::with_capacity(props.len());
    for (pname, ptype, pdesc) in props {
        prop_entries.push((
            pname,
            JsonValue::object(vec![
                ("type", JsonValue::str(ptype)),
                ("description", JsonValue::str(pdesc)),
            ]),
        ));
    }
    let req_arr = required.iter().map(|s| JsonValue::str(s)).collect();
    JsonValue::object(vec![
        ("name", JsonValue::str(name)),
        ("description", JsonValue::str(description)),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                ("properties", JsonValue::object(prop_entries)),
                ("required", JsonValue::Array(req_arr)),
                ("additionalProperties", JsonValue::Bool(false)),
            ]),
        ),
    ])
}

pub(crate) fn tool_ok_outcome(out: ToolOutcome) -> JsonValue {
    match out {
        ToolOutcome::Text(text) => tool_ok(text),
        ToolOutcome::Image {
            text,
            mime_type,
            base64_data,
        } => JsonValue::object(vec![
            (
                "content",
                JsonValue::Array(vec![
                    JsonValue::object(vec![
                        ("type", JsonValue::str("text")),
                        ("text", JsonValue::String(text)),
                    ]),
                    JsonValue::object(vec![
                        ("type", JsonValue::str("image")),
                        ("data", JsonValue::String(base64_data)),
                        ("mimeType", JsonValue::str(mime_type)),
                    ]),
                ]),
            ),
            ("isError", JsonValue::Bool(false)),
        ]),
    }
}

pub(crate) fn tool_ok(text: String) -> JsonValue {
    JsonValue::object(vec![
        (
            "content",
            JsonValue::Array(vec![JsonValue::object(vec![
                ("type", JsonValue::str("text")),
                ("text", JsonValue::String(text)),
            ])]),
        ),
        ("isError", JsonValue::Bool(false)),
    ])
}

pub(crate) fn tool_err(text: String) -> JsonValue {
    JsonValue::object(vec![
        (
            "content",
            JsonValue::Array(vec![JsonValue::object(vec![
                ("type", JsonValue::str("text")),
                ("text", JsonValue::String(text)),
            ])]),
        ),
        ("isError", JsonValue::Bool(true)),
    ])
}

fn dispatch_core_tool(
    name: &str,
    args: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
    ctx: &mut ExecContext<'_>,
) -> Result<ToolOutcome, ToolError> {
    match name {
        "get_instructions" => tool_get_instructions(args, config)
            .map(ToolOutcome::Text)
            .map_err(ToolError::Message),
        "claim_scope" => tool_claim_scope(args, config)
            .map(ToolOutcome::Text)
            .map_err(ToolError::Message),
        "list_dir" => tool_list_dir(args, config)
            .map(ToolOutcome::Text)
            .map_err(ToolError::Message),
        "read_file" => tool_read_file_outcome(args, config).map_err(ToolError::Message),
        "find_files" => tool_find_files_ctx(args, config, ctx).map(ToolOutcome::Text),
        "search_text" => tool_search_text_ctx(args, config, ctx).map(ToolOutcome::Text),
        "outline_symbols" => tool_outline_symbols_ctx(args, config, ctx).map(ToolOutcome::Text),
        "pack_context" => tool_pack_context_ctx(args, config, ctx).map(ToolOutcome::Text),
        "impact_check" => tool_impact_check_ctx(args, config, ctx).map(ToolOutcome::Text),
        "git_inspect" => tool_git_inspect_ctx(args, config, ctx).map(ToolOutcome::Text),
        "git_space" => tool_git_space_ctx(args, config, ctx).map(ToolOutcome::Text),
        "write_file" => tool_write_file(args, config)
            .map(ToolOutcome::Text)
            .map_err(ToolError::Message),
        "edit_file" => tool_edit_file(args, config)
            .map(ToolOutcome::Text)
            .map_err(ToolError::Message),
        "move_path" => tool_move_path(args, config)
            .map(ToolOutcome::Text)
            .map_err(ToolError::Message),
        "delete_path" => tool_delete_path(args, config)
            .map(ToolOutcome::Text)
            .map_err(ToolError::Message),
        "apply_transaction" => {
            tool_apply_transaction_ctx(args, config, Some(tasks), ctx).map(ToolOutcome::Text)
        }
        "run_command" => {
            if !config.allow_exec {
                Err(ToolError::Message(
                    "run_command is disabled by --no-exec".to_string(),
                ))
            } else if args
                .get("background")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                tool_run_command_background(args, config, tasks)
                    .map(ToolOutcome::Text)
                    .map_err(ToolError::Message)
            } else {
                tool_run_command_ctx(args, config, Some(tasks), ctx).map(ToolOutcome::Text)
            }
        }
        "collect_task" => {
            if !config.allow_exec {
                Err(ToolError::Message(
                    "collect_task is disabled by --no-exec".to_string(),
                ))
            } else {
                tool_collect_task_ctx(args, Some(config), tasks, ctx).map(ToolOutcome::Text)
            }
        }
        "stop_task" => {
            if !config.allow_exec {
                Err(ToolError::Message(
                    "stop_task is disabled by --no-exec".to_string(),
                ))
            } else {
                tool_stop_task(args, tasks)
                    .map(ToolOutcome::Text)
                    .map_err(ToolError::Message)
            }
        }
        other => Err(ToolError::Message(format!("unknown tool: {other}"))),
    }
}

pub(crate) fn invoke_inner_tool(
    name: &str,
    args: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if name == "code_mode" {
        return Err(ToolError::Message(
            "recursive code_mode invocation is not permitted".to_string(),
        ));
    }
    let start = Instant::now();
    let arg_summary = summarize_tool_args(name, args);
    let res = dispatch_core_tool(name, args, config, tasks, ctx);
    let elapsed_ms = start.elapsed().as_millis();
    match res {
        Ok(ToolOutcome::Text(s)) => {
            audit_log(&format!(
                "inner_tool={name} status=ok elapsed={elapsed_ms}ms {arg_summary}"
            ));
            Ok(s)
        }
        Ok(ToolOutcome::Image {
            text, mime_type, ..
        }) => {
            audit_log(&format!(
                "inner_tool={name} status=ok elapsed={elapsed_ms}ms {arg_summary}"
            ));
            Ok(format!("{text} [image:{mime_type} omitted in code_mode]"))
        }
        Err(ToolError::Message(msg)) => {
            audit_log(&format!(
                "inner_tool={name} status=err elapsed={elapsed_ms}ms {arg_summary} err={:?}",
                truncate_log_val(&msg, 120)
            ));
            Err(ToolError::Message(msg))
        }
        Err(ToolError::Cancelled(reason)) => {
            audit_log(&format!(
                "inner_tool={name} status=cancelled elapsed={elapsed_ms}ms {arg_summary} reason={:?}",
                truncate_log_val(&reason, 120)
            ));
            Err(ToolError::Cancelled(reason))
        }
    }
}

pub(crate) fn handle_tools_call(
    params: Option<&JsonValue>,
    config: &Config,
    tasks: &Arc<TaskManager>,
    ctx: &mut ExecContext<'_>,
) -> Result<JsonValue, (i64, String)> {
    if ctx.is_cancelled() {
        return Err((JSONRPC_ERR_CANCELLED, ctx.cancel_reason()));
    }
    let params = params.ok_or((-32602, "missing params".to_string()))?;
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "missing tool name".to_string()))?;
    let empty_args = JsonValue::object(vec![]);
    let args = params.get("arguments").unwrap_or(&empty_args);

    let start = Instant::now();
    let arg_summary = summarize_tool_args(name, args);

    let outcome: Result<ToolOutcome, ToolError> = if name == "code_mode" {
        tool_code_mode_ctx(args, config, tasks, ctx).map(ToolOutcome::Text)
    } else {
        match dispatch_core_tool(name, args, config, tasks, ctx) {
            Err(ToolError::Message(ref msg)) if msg == &format!("unknown tool: {name}") => {
                return Err((-32602, format!("unknown tool: {name}")));
            }
            other => other,
        }
    };

    let elapsed_ms = start.elapsed().as_millis();
    match outcome {
        Ok(out) => {
            audit_log(&format!(
                "tool={name} status=ok elapsed={elapsed_ms}ms {arg_summary}"
            ));
            Ok(tool_ok_outcome(out))
        }
        Err(ToolError::Message(msg)) => {
            audit_log(&format!(
                "tool={name} status=err elapsed={elapsed_ms}ms {arg_summary} err={:?}",
                truncate_log_val(&msg, 120)
            ));
            Ok(tool_err(msg))
        }
        Err(ToolError::Cancelled(reason)) => {
            audit_log(&format!(
                "tool={name} status=cancelled elapsed={elapsed_ms}ms {arg_summary} reason={:?}",
                truncate_log_val(&reason, 120)
            ));
            Err((JSONRPC_ERR_CANCELLED, reason))
        }
    }
}
