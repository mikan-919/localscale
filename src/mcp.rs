use std::sync::Arc;
use std::time::Instant;

use crate::config::{Config, SERVER_NAME, SERVER_VERSION, SUPPORTED_VERSIONS};
use crate::json::JsonValue;
use crate::logging::{audit_log, summarize_tool_args, truncate_log_val};
use crate::tasks::{TaskManager, tool_collect_task, tool_run_command_background, tool_stop_task};
use crate::tools::{
    tool_delete_path, tool_edit_file, tool_find_files, tool_list_dir, tool_move_path,
    tool_read_file, tool_run_command, tool_search_text, tool_write_file,
};

pub(crate) fn dispatch_json_rpc_payload(
    msg: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
) -> Option<JsonValue> {
    if let JsonValue::Array(items) = msg {
        if items.is_empty() {
            return Some(json_rpc_error(
                JsonValue::Null,
                -32600,
                "Invalid Request: empty batch",
            ));
        }
        let responses: Vec<JsonValue> = items
            .iter()
            .filter_map(|item| dispatch_json_rpc(item, config, tasks))
            .collect();
        return if responses.is_empty() {
            None
        } else {
            Some(JsonValue::Array(responses))
        };
    }
    dispatch_json_rpc(msg, config, tasks)
}

pub(crate) fn dispatch_json_rpc(
    msg: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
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

    let id = id?;

    let params = obj.get("params");

    let result = match method {
        "initialize" => Ok(handle_initialize(params)),
        "ping" => Ok(JsonValue::object(vec![])),
        "tools/list" => Ok(handle_tools_list(config)),
        "tools/call" => handle_tools_call(params, config, tasks),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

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

pub(crate) fn handle_initialize(params: Option<&JsonValue>) -> JsonValue {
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
    ])
}

pub(crate) fn handle_tools_list(config: &Config) -> JsonValue {
    let mut tools = vec![
        tool_def(
            "list_dir",
            "List files and directories inside the workspace root.",
            vec![(
                "path",
                "string",
                "Relative path to directory (default: '.')",
            )],
            &[],
        ),
        tool_def(
            "read_file",
            "Read a UTF-8 text file inside the workspace root with optional line range and line numbers.",
            vec![
                ("path", "string", "Relative path to file"),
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
                    "Prefix lines with line numbers and total line count header (default: false)",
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
        tool_def(
            "write_file",
            "Create or overwrite a UTF-8 text file inside the workspace root.",
            vec![
                ("path", "string", "Relative path to file"),
                ("content", "string", "Full text content to write"),
                (
                    "create_dirs",
                    "boolean",
                    "Create parent directories if missing (default: true)",
                ),
            ],
            &["path", "content"],
        ),
        edit_file_tool_def(),
        tool_def(
            "move_path",
            "Move or rename a file or directory inside the workspace root.",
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
            ],
            &["from", "to"],
        ),
        tool_def(
            "delete_path",
            "Delete a file or directory inside the workspace root.",
            vec![
                ("path", "string", "Relative path to delete"),
                (
                    "recursive",
                    "boolean",
                    "Required to delete a non-empty directory (default: false)",
                ),
            ],
            &["path"],
        ),
    ];

    if config.allow_exec {
        tools.push(tool_def(
            "run_command",
            "Run a shell command inside the workspace root (synchronously with strict timeout, or asynchronously with background=true).",
            vec![
                ("command", "string", "Shell command to execute"),
                ("cwd", "string", "Working directory relative to workspace root (default: '.')"),
                ("timeout_secs", "integer", "Timeout in seconds for synchronous runs (clamped to server max)"),
                (
                    "background",
                    "boolean",
                    "Run asynchronously in the background and return a task_id (default: false)",
                ),
            ],
            &["command"],
        ));
        tools.push(tool_def(
            "collect_task",
            "Check status and collect stdout/stderr from a background task (or omit task_id to list all tasks).",
            vec![
                ("task_id", "string", "Task ID returned by run_command(background=true); omit to list all tasks"),
                (
                    "wait_secs",
                    "integer",
                    "Wait up to N seconds for the task to finish before returning (0-30, default: 0)",
                ),
                (
                    "stdout_offset",
                    "integer",
                    "Byte offset for incremental stdout reading (default: 0)",
                ),
                (
                    "stderr_offset",
                    "integer",
                    "Byte offset for incremental stderr reading (default: 0)",
                ),
            ],
            &[],
        ));
        tools.push(tool_def(
            "stop_task",
            "Terminate a running background task and its subprocess tree.",
            vec![("task_id", "string", "Task ID to stop")],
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
                "Replace exact substring(s) in an existing text file inside the workspace root (single old_text/new_text or atomic multi-hunk edits array).",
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

pub(crate) fn handle_tools_call(
    params: Option<&JsonValue>,
    config: &Config,
    tasks: &Arc<TaskManager>,
) -> Result<JsonValue, (i64, String)> {
    let params = params.ok_or((-32602, "missing params".to_string()))?;
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "missing tool name".to_string()))?;
    let empty_args = JsonValue::object(vec![]);
    let args = params.get("arguments").unwrap_or(&empty_args);

    let start = Instant::now();
    let arg_summary = summarize_tool_args(name, args);

    let outcome = match name {
        "list_dir" => tool_list_dir(args, config),
        "read_file" => tool_read_file(args, config),
        "find_files" => tool_find_files(args, config),
        "search_text" => tool_search_text(args, config),
        "write_file" => tool_write_file(args, config),
        "edit_file" => tool_edit_file(args, config),
        "move_path" => tool_move_path(args, config),
        "delete_path" => tool_delete_path(args, config),
        "run_command" => {
            if !config.allow_exec {
                Err("run_command is disabled by --no-exec".to_string())
            } else if args
                .get("background")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                tool_run_command_background(args, config, tasks)
            } else {
                tool_run_command(args, config)
            }
        }
        "collect_task" => {
            if !config.allow_exec {
                Err("collect_task is disabled by --no-exec".to_string())
            } else {
                tool_collect_task(args, tasks)
            }
        }
        "stop_task" => {
            if !config.allow_exec {
                Err("stop_task is disabled by --no-exec".to_string())
            } else {
                tool_stop_task(args, tasks)
            }
        }
        other => return Err((-32602, format!("unknown tool: {other}"))),
    };

    let elapsed_ms = start.elapsed().as_millis();
    match &outcome {
        Ok(_) => audit_log(&format!(
            "tool={name} status=ok elapsed={elapsed_ms}ms {arg_summary}"
        )),
        Err(msg) => audit_log(&format!(
            "tool={name} status=err elapsed={elapsed_ms}ms {arg_summary} err={:?}",
            truncate_log_val(msg, 120)
        )),
    }

    Ok(match outcome {
        Ok(text) => tool_ok(text),
        Err(msg) => tool_err(msg),
    })
}
