#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, MAX_CMD_OUTPUT_BYTES};
use crate::crypto::{sha256_hex_full, sha256_hex_short};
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

/// Process-wide serializer so concurrent HTTP requests cannot race while
/// applying, verifying, or rolling back workspace transactions.
static TX_MUTEX: Mutex<()> = Mutex::new(());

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
    isolate_cargo_target: bool,
    rollback_on_failure: bool,
    partial_promote: bool,
    dry_run: bool,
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
                    str_prop("Optional CAS precondition: full or >=6-hex prefix SHA-256 digest"),
                ),
                (
                    "agent_id",
                    str_prop("Optional subagent label used in fault-isolation reports"),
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
                    ]),
                ),
                (
                    "required",
                    JsonValue::Array(vec![JsonValue::str("operations")]),
                ),
                ("additionalProperties", JsonValue::Bool(false)),
            ]),
        ),
    ])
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

    let req = parse_request(args, config).map_err(ToolError::Message)?;

    if req.verify_command.is_some() && !config.allow_exec {
        return Err(ToolError::Message(
            "verify_command is disabled by --no-exec".to_string(),
        ));
    }

    let verify_cwd = if req.verify_command.is_some() {
        Some(resolve_command_cwd(config, &req.verify_cwd).map_err(ToolError::Message)?)
    } else {
        None
    };

    if req.dry_run {
        let plan = synthesize_plan(config, &req.ops).map_err(ToolError::Message)?;
        return Ok(format_dry_run_report(&plan, &req.ops));
    }

    let _guard = TX_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }

    let mut plan = synthesize_plan(config, &req.ops).map_err(ToolError::Message)?;
    apply_plan(&mut plan).map_err(|err| {
        let rb_err = rollback_plan(&plan);
        let suffix = match rb_err {
            Ok(()) => " (rolled back cleanly)".to_string(),
            Err(e) => format!(" (rollback errors: {e})"),
        };
        ToolError::Message(format!("apply failed: {err}{suffix}"))
    })?;

    let Some(verify_cmd) = req.verify_command.as_deref() else {
        return Ok(format_commit_report(&plan, None, &[]));
    };
    let cwd = verify_cwd
        .as_deref()
        .ok_or_else(|| ToolError::Message("internal error: missing verify_cwd".to_string()))?;

    let outcome = match run_verify_command(
        verify_cmd,
        &req.verify_cwd,
        cwd,
        config,
        tasks,
        req.verify_timeout_secs,
        req.isolate_cargo_target,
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
        return Ok(format_commit_report(&plan, Some(&outcome), &[]));
    }

    let diagnostics = parse_diagnostics(&outcome.stdout, &outcome.stderr, cwd);
    let culprits = find_culprit_ops(&diagnostics, &plan.attributions);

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

    let mut pass2_plan = match synthesize_plan(config, &healthy_ops) {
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
        )));
    }

    let pass2_outcome = match run_verify_command(
        verify_cmd,
        &req.verify_cwd,
        cwd,
        config,
        tasks,
        req.verify_timeout_secs,
        req.isolate_cargo_target,
        ctx,
    ) {
        Ok(o) => o,
        Err(e) => {
            let _ = rollback_plan(&pass2_plan);
            return Err(e);
        }
    };

    if is_verify_success(&pass2_outcome) {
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
    )))
}

fn parse_request(args: &JsonValue, config: &Config) -> Result<ParsedTxRequest, String> {
    let ops_arr = args
        .get("operations")
        .and_then(|v| match v {
            JsonValue::Array(a) => Some(a),
            _ => None,
        })
        .ok_or_else(|| "missing required argument: operations".to_string())?;

    if ops_arr.is_empty() {
        return Err("operations array must contain at least 1 operation".to_string());
    }
    if ops_arr.len() > MAX_TX_OPERATIONS {
        return Err(format!(
            "operations array exceeds maximum of {MAX_TX_OPERATIONS} items (got {})",
            ops_arr.len()
        ));
    }

    let mut ops = Vec::with_capacity(ops_arr.len());
    for (idx, item) in ops_arr.iter().enumerate() {
        ops.push(parse_op(idx, item)?);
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

    Ok(ParsedTxRequest {
        ops,
        verify_command,
        verify_cwd,
        verify_timeout_secs,
        isolate_cargo_target,
        rollback_on_failure,
        partial_promote,
        dry_run,
    })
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

    let agent_id = item
        .get("agent_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let kind = match op_name {
        "replace_symbol" => {
            let symbol = item
                .get("symbol")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}] (replace_symbol) missing required string: symbol")
                })?;
            if symbol.trim().is_empty() {
                return Err(format!("operations[{idx}].symbol must not be empty"));
            }
            let new_code = item
                .get("new_code")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    format!("operations[{idx}] (replace_symbol) missing required string: new_code")
                })?;
            TxOpKind::ReplaceSymbol {
                symbol: symbol.to_string(),
                new_code: new_code.to_string(),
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
                "operations[{idx}] unsupported op '{other}' (expected replace_symbol|edit|replace_lines|write|delete)"
            ));
        }
    };

    Ok(TxOp {
        index: idx,
        agent_id,
        raw_path: raw_path.to_string(),
        expected_sha256,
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

fn synthesize_plan(config: &Config, ops: &[TxOp]) -> Result<TxPlan, String> {
    struct GroupedFile<'a> {
        raw_path: String,
        canon_path: PathBuf,
        ops: Vec<&'a TxOp>,
    }

    let mut groups: Vec<GroupedFile<'_>> = Vec::new();
    let mut group_idx_by_path: HashMap<PathBuf, usize> = HashMap::new();

    for op in ops {
        let (canon_path, raw_path) = match &op.kind {
            TxOpKind::Write { .. } => {
                let p = resolve_config_real_path(config, &op.raw_path, false)?;
                config.check_writable(&p)?;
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
                (p, op.raw_path.clone())
            }
            TxOpKind::ReplaceSymbol { .. }
            | TxOpKind::Edit { .. }
            | TxOpKind::ReplaceLines { .. } => {
                let p = resolve_config_real_path(config, &op.raw_path, true)?;
                config.check_writable(&p)?;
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
                TxOpKind::ReplaceSymbol { symbol, new_code } => {
                    let Some((_, ref symbols)) = cached_symbols else {
                        return Err(format!(
                            "operations[{}]: unsupported source language for replace_symbol on '{}'",
                            op.index, group.raw_path
                        ));
                    };
                    let matched = find_matching_symbol(symbols, symbol).map_err(|e| {
                        format!("operations[{}] ({}): {e}", op.index, group.raw_path)
                    })?;
                    let start = matched.attr_start_byte;
                    let end = matched.end_byte;
                    if start > end
                        || end > base_text.len()
                        || !base_text.is_char_boundary(start)
                        || !base_text.is_char_boundary(end)
                    {
                        return Err(format!(
                            "operations[{}]: invalid symbol byte range [{start}, {end}) in {}",
                            op.index, group.raw_path
                        ));
                    }
                    spans.push(SpanReplacement {
                        op_index: op.index,
                        agent_id: op.agent_id.clone(),
                        start_byte: start,
                        end_byte: end,
                        replacement: new_code
                            .trim_end_matches('\n')
                            .trim_end_matches('\r')
                            .to_string(),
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
                if *create_dirs
                    && let Some(parent) = file.canon_path.parent()
                    && !parent.exists()
                {
                    let to_create = collect_missing_dirs(parent);
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("create_dir_all failed for {}: {e}", file.raw_path))?;
                    if let OriginalFileState::Missing { created_dirs } = &mut file.original {
                        created_dirs.extend(to_create);
                    }
                }
                fs::write(&file.canon_path, bytes)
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
                if let Err(e) = fs::write(&file.canon_path, bytes) {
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
fn run_verify_command(
    cmd_str: &str,
    cwd_raw: &str,
    cwd: &Path,
    config: &Config,
    tasks: Option<&Arc<TaskManager>>,
    timeout_secs: u64,
    isolate_cargo_target: bool,
    ctx: &mut ExecContext<'_>,
) -> Result<VerifyOutcome, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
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
        let root_hash = sha256_hex_short(cwd.to_string_lossy().as_bytes());
        let base_dir = config.state_dir.clone().unwrap_or_else(std::env::temp_dir);
        let target_dir = base_dir.join(format!("localscale_verify_target_{root_hash}"));
        command.env("CARGO_TARGET_DIR", target_dir);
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
    let mut diags = Vec::new();
    let mut seen: BTreeSet<(String, usize, String)> = BTreeSet::new();

    let mut push_diag = |raw_path: &str, line: usize, message: &str| {
        if line == 0 || diags.len() >= MAX_DIAGNOSTIC_LINES {
            return;
        }
        let cleaned = raw_path
            .trim()
            .trim_start_matches("-->")
            .trim()
            .replace('\\', "/");
        let root_str = root.to_string_lossy().replace('\\', "/");
        let rel = cleaned
            .strip_prefix(&root_str)
            .map(|s| s.trim_start_matches('/').to_string())
            .unwrap_or(cleaned);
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

fn format_failure_report(
    status: &str,
    rollback_line: &str,
    outcome: &VerifyOutcome,
    diagnostics: &[DiagnosticLoc],
    culprits: &BTreeSet<usize>,
    attributions: &[LineAttribution],
    note: Option<&str>,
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
