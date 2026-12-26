#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::{Config, build_local_cli_config};
use crate::impact::tool_impact_check_ctx;
use crate::json::{JsonValue, json_escape};
use crate::mcp::{
    ExecContext, McpSessionHub, ToolError, dispatch_json_rpc_payload_with_hub, json_rpc_error,
};
use crate::pack::tool_pack_context_ctx;
use crate::symbols::tool_outline_symbols_ctx;
use crate::tasks::TaskManager;
use crate::tx::tool_apply_transaction_ctx;

const MAX_STDIO_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Newline,
    ContentLength,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileAction {
    Created,
    Updated,
    Preserved,
}

impl FileAction {
    fn label(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Preserved => "preserved",
        }
    }
}

/// Runs the native `stdio` MCP transport server loop.
///
/// Reads JSON-RPC messages from `stdin` (auto-detecting newline-delimited JSON
/// and LSP `Content-Length` framing per message) and writes responses to `stdout`
/// using the matching framing with immediate flushing. Diagnostic logs are written
/// exclusively to `stderr`.
pub(crate) fn run_stdio_mcp_server(
    config: &Arc<Config>,
    tasks: &Arc<TaskManager>,
) -> Result<(), String> {
    eprintln!(
        "[localscale] stdio MCP transport ready (root={})",
        config.root.display()
    );
    let hub = Arc::new(McpSessionHub::default());
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    run_stdio_mcp_loop(&mut reader, &mut writer, config, tasks, &hub)
}

fn run_stdio_mcp_loop<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: &Arc<Config>,
    tasks: &Arc<TaskManager>,
    hub: &Arc<McpSessionHub>,
) -> Result<(), String> {
    while let Some((payload, framing)) = read_framed_message(reader)? {
        let parsed = match JsonValue::parse(&payload) {
            Ok(msg) => msg,
            Err(err) => {
                let err_resp =
                    json_rpc_error(JsonValue::Null, -32700, &format!("Parse error: {err}"));
                write_framed_message(writer, &err_resp.to_json_string(), framing)?;
                continue;
            }
        };
        let mut pending_notifs: Vec<JsonValue> = Vec::new();
        let response = {
            let mut emit_notif = |notif: JsonValue| {
                pending_notifs.push(notif);
            };
            dispatch_json_rpc_payload_with_hub(
                &parsed,
                config,
                tasks,
                hub,
                Some("stdio"),
                &mut emit_notif,
            )
        };
        for notif in pending_notifs {
            write_framed_message(writer, &notif.to_json_string(), framing)?;
        }
        if let Some(resp) = response {
            write_framed_message(writer, &resp.to_json_string(), framing)?;
        }
    }
    Ok(())
}

fn read_framed_message<R: BufRead>(reader: &mut R) -> Result<Option<(String, Framing)>, String> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("stdin read error: {e}"))?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "content-length:") {
            let content_len: usize = rest
                .trim()
                .parse()
                .map_err(|_| format!("invalid Content-Length header: {trimmed}"))?;
            if content_len > MAX_STDIO_MESSAGE_BYTES {
                return Err(format!(
                    "Content-Length {content_len} exceeds limit of {MAX_STDIO_MESSAGE_BYTES} bytes"
                ));
            }
            // Drain remaining headers until the blank separator line.
            loop {
                line.clear();
                let hn = reader
                    .read_line(&mut line)
                    .map_err(|e| format!("stdin header read error: {e}"))?;
                if hn == 0 {
                    return Err("unexpected EOF while reading MCP headers".to_string());
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0u8; content_len];
            reader
                .read_exact(&mut body)
                .map_err(|e| format!("stdin body read error: {e}"))?;
            let payload = String::from_utf8(body)
                .map_err(|e| format!("MCP payload is not valid UTF-8: {e}"))?;
            return Ok(Some((payload, Framing::ContentLength)));
        }
        if trimmed.len() > MAX_STDIO_MESSAGE_BYTES {
            return Err(format!(
                "stdio message exceeds limit of {MAX_STDIO_MESSAGE_BYTES} bytes"
            ));
        }
        return Ok(Some((trimmed.to_string(), Framing::Newline)));
    }
}

fn write_framed_message<W: Write>(
    writer: &mut W,
    json: &str,
    framing: Framing,
) -> Result<(), String> {
    match framing {
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n{}", json.len(), json)
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
        Framing::Newline => {
            writeln!(writer, "{json}").map_err(|e| format!("stdout write error: {e}"))?;
        }
    }
    writer
        .flush()
        .map_err(|e| format!("stdout flush error: {e}"))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Parses a pack target specification of the form:
/// - `<path>`
/// - `<path>::<symbol>`
/// - `<path>::<symbol>::<instruction>` (quoted or non-symbol trailing segment)
/// - `<path>[::<symbol>]||<instruction>`
///
/// Preserves Windows drive prefixes (e.g. `C:\dir\file.rs::sym`).
pub(crate) fn parse_pack_target_spec(
    spec: &str,
) -> Result<(String, Option<String>, Option<String>), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("target spec must not be empty".to_string());
    }

    if let Some((left, right)) = trimmed.split_once("||") {
        let note = {
            let n = right.trim();
            if n.is_empty() {
                None
            } else {
                Some(n.to_string())
            }
        };
        let (path, symbol) = split_path_and_symbol(left.trim())?;
        return Ok((path, symbol, note));
    }

    let Some((path_raw, rest_raw)) = trimmed.split_once("::") else {
        return Ok((trimmed.to_string(), None, None));
    };
    let path = path_raw.trim();
    if path.is_empty() {
        return Err(format!("missing file path in target spec: {spec}"));
    }
    let rest = rest_raw.trim();
    if rest.is_empty() {
        return Ok((path.to_string(), None, None));
    }

    if let Some((sym_part, note)) = split_trailing_quoted_instruction(rest) {
        let symbol = if sym_part.is_empty() {
            None
        } else {
            Some(sym_part.to_string())
        };
        return Ok((path.to_string(), symbol, Some(note)));
    }

    if let Some(unquoted) = parse_whole_quoted(rest) {
        return Ok((path.to_string(), None, Some(unquoted)));
    }

    if let Some((head, tail)) = rest.rsplit_once("::") {
        let tail_trimmed = tail.trim();
        let head_trimmed = head.trim();
        if !tail_trimmed.is_empty() && !head_trimmed.is_empty() && !is_symbol_segment(tail_trimmed)
        {
            return Ok((
                path.to_string(),
                Some(head_trimmed.to_string()),
                Some(tail_trimmed.to_string()),
            ));
        }
    }

    Ok((path.to_string(), Some(rest.to_string()), None))
}

fn split_path_and_symbol(left: &str) -> Result<(String, Option<String>), String> {
    if left.is_empty() {
        return Err("missing file path before '||' in target spec".to_string());
    }
    if let Some((path_raw, sym_raw)) = left.split_once("::") {
        let path = path_raw.trim();
        if path.is_empty() {
            return Err(format!("missing file path in target spec: {left}"));
        }
        let sym = sym_raw.trim();
        let symbol = if sym.is_empty() {
            None
        } else {
            Some(sym.to_string())
        };
        Ok((path.to_string(), symbol))
    } else {
        Ok((left.to_string(), None))
    }
}

fn is_symbol_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')' | '<' | '>' | '~' | '$')
        })
}

fn parse_whole_quoted(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let quote = bytes[0];
    if (quote != b'"' && quote != b'\'') || bytes[bytes.len() - 1] != quote {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    Some(unescape_quoted(inner, quote as char))
}

fn split_trailing_quoted_instruction(rest: &str) -> Option<(&str, String)> {
    let quote = match rest.chars().last()? {
        '"' => '"',
        '\'' => '\'',
        _ => return None,
    };
    let end = rest.len() - quote.len_utf8();
    let chars: Vec<(usize, char)> = rest[..end].char_indices().collect();
    let mut i = chars.len();
    while i > 0 {
        i -= 1;
        let (byte_idx, ch) = chars[i];
        if ch == quote {
            // Count consecutive preceding backslashes to distinguish escaped quotes.
            let mut backslashes = 0usize;
            let mut j = i;
            while j > 0 && chars[j - 1].1 == '\\' {
                backslashes += 1;
                j -= 1;
            }
            if backslashes.is_multiple_of(2) {
                let prefix = &rest[..byte_idx];
                if let Some(before_sep) = prefix.strip_suffix("::") {
                    let inner = &rest[byte_idx + quote.len_utf8()..end];
                    return Some((before_sep.trim(), unescape_quoted(inner, quote)));
                }
                return None;
            }
        }
    }
    None
}

fn unescape_quoted(inner: &str, quote: char) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some(next) if next == quote => out.push(quote),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Dispatches CLI subcommands (`setup`, `outline`, `pack`, `impact`, `tx`/`blitz`).
///
/// Returns `None` if `raw_args` is empty, starts with `-`, or is not a recognized
/// subcommand so the caller can proceed with normal server startup.
pub(crate) fn try_run_cli_subcommand(raw_args: &[String]) -> Option<Result<i32, String>> {
    let first = raw_args.first()?.as_str();
    if first.starts_with('-') {
        return None;
    }
    let rest = &raw_args[1..];
    match first {
        "setup" => Some(cmd_setup(rest)),
        "outline" => Some(cmd_outline(rest)),
        "pack" => Some(cmd_pack(rest)),
        "impact" => Some(cmd_impact(rest)),
        "tx" | "blitz" => Some(cmd_tx(rest)),
        "draft" => Some(cmd_draft(rest)),
        "graft" => Some(cmd_graft(rest)),
        "dfa-mask" => Some(cmd_dfa_mask(rest)),
        "anatomy" => Some(cmd_anatomy(rest)),
        "space" => Some(crate::git_space::cmd_space_cli(rest)),
        _ => None,
    }
}

fn cmd_setup(args: &[String]) -> Result<i32, String> {
    let mut repo: Option<PathBuf> = None;
    let mut url: Option<String> = None;
    let mut bin_path: Option<String> = None;
    let mut use_stdio = false;
    let mut no_exec = false;
    let mut require_lease = false;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                i += 1;
                let v = args.get(i).ok_or("--repo requires a directory path")?;
                repo = Some(PathBuf::from(v));
            }
            "--url" => {
                i += 1;
                let v = args.get(i).ok_or("--url requires an HTTP URL")?;
                url = Some(v.clone());
                use_stdio = false;
            }
            "--stdio" => {
                use_stdio = true;
                url = None;
            }
            "--bin" => {
                i += 1;
                let v = args.get(i).ok_or("--bin requires an executable path")?;
                bin_path = Some(v.clone());
            }
            "--no-exec" => no_exec = true,
            "--require-lease" => require_lease = true,
            "--force" => force = true,
            other => return Err(format!("unknown setup flag: {other}")),
        }
        i += 1;
    }

    let _ = use_stdio;
    let repo_dir = repo.unwrap_or_else(|| PathBuf::from("."));
    let canon_repo = fs::canonicalize(&repo_dir).map_err(|e| {
        format!(
            "failed to resolve repo directory '{}': {e}",
            repo_dir.display()
        )
    })?;

    let server_entry = if let Some(u) = url {
        JsonValue::object(vec![("url", JsonValue::str(&u))])
    } else {
        let bin = bin_path.unwrap_or_else(|| {
            std::env::current_exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "localscale".to_string())
        });
        let mut cmd_args = vec![
            JsonValue::str("--stdio"),
            JsonValue::str("--root"),
            JsonValue::str(&canon_repo.to_string_lossy()),
        ];
        if no_exec {
            cmd_args.push(JsonValue::str("--no-exec"));
        }
        if require_lease {
            cmd_args.push(JsonValue::str("--require-lease"));
        }
        JsonValue::object(vec![
            ("command", JsonValue::str(&bin)),
            ("args", JsonValue::Array(cmd_args)),
        ])
    };

    let summary = run_setup_in_dir(&canon_repo, &server_entry, force)?;
    for line in summary {
        println!("{line}");
    }
    Ok(0)
}

fn run_setup_in_dir(
    canon_repo: &Path,
    server_entry: &JsonValue,
    force: bool,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();

    let mcp_json_path = canon_repo.join(".mcp.json");
    let mcp_action = merge_mcp_config_file(&mcp_json_path, "localscale", server_entry, force)?;
    lines.push(format!(
        "[setup] {}: {}",
        mcp_action.label(),
        mcp_json_path.display()
    ));

    let gemini_settings_path = canon_repo.join(".gemini").join("settings.json");
    let gemini_action =
        merge_mcp_config_file(&gemini_settings_path, "localscale", server_entry, force)?;
    lines.push(format!(
        "[setup] {}: {}",
        gemini_action.label(),
        gemini_settings_path.display()
    ));

    let agents_path = canon_repo.join("AGENTS.md");
    let agents_action = write_text_file_if_needed(&agents_path, GENERIC_AGENTS_MD, force)?;
    lines.push(format!(
        "[setup] {}: {}",
        agents_action.label(),
        agents_path.display()
    ));

    let claude_path = canon_repo.join("CLAUDE.md");
    let claude_action = write_text_file_if_needed(&claude_path, "@AGENTS.md\n", force)?;
    lines.push(format!(
        "[setup] {}: {}",
        claude_action.label(),
        claude_path.display()
    ));

    Ok(lines)
}

fn merge_mcp_config_file(
    path: &Path,
    server_name: &str,
    entry: &JsonValue,
    force: bool,
) -> Result<FileAction, String> {
    let (mut root_map, existed) = if path.exists() {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let parsed = JsonValue::parse(&raw)
            .map_err(|e| format!("failed to parse JSON in '{}': {e}", path.display()))?;
        let map = match parsed {
            JsonValue::Object(m) => m,
            _ => {
                return Err(format!(
                    "existing config '{}' must be a JSON object",
                    path.display()
                ));
            }
        };
        (map, true)
    } else {
        (HashMap::new(), false)
    };

    let mut servers_map = match root_map.remove("mcpServers") {
        Some(JsonValue::Object(m)) => m,
        Some(_) => {
            return Err(format!(
                "'mcpServers' in '{}' must be a JSON object",
                path.display()
            ));
        }
        None => HashMap::new(),
    };

    if existed && servers_map.contains_key(server_name) && !force {
        return Ok(FileAction::Preserved);
    }

    servers_map.insert(server_name.to_string(), entry.clone());
    root_map.insert("mcpServers".to_string(), JsonValue::Object(servers_map));

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }

    let mut rendered = format_json_pretty(&JsonValue::Object(root_map), 0);
    rendered.push('\n');
    fs::write(path, rendered).map_err(|e| format!("failed to write '{}': {e}", path.display()))?;

    Ok(if existed {
        FileAction::Updated
    } else {
        FileAction::Created
    })
}

fn write_text_file_if_needed(
    path: &Path,
    content: &str,
    force: bool,
) -> Result<FileAction, String> {
    let existed = path.exists();
    if existed && !force {
        return Ok(FileAction::Preserved);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    fs::write(path, content).map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    Ok(if existed {
        FileAction::Updated
    } else {
        FileAction::Created
    })
}

fn format_json_pretty(value: &JsonValue, indent: usize) -> String {
    match value {
        JsonValue::Null => "null".to_string(),
        JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        JsonValue::Number(n) => n.clone(),
        JsonValue::String(s) => json_escape(s),
        JsonValue::Array(items) => {
            if items.is_empty() {
                return "[]".to_string();
            }
            let pad = "  ".repeat(indent + 1);
            let close_pad = "  ".repeat(indent);
            let mut out = String::from("[\n");
            for (idx, item) in items.iter().enumerate() {
                out.push_str(&pad);
                out.push_str(&format_json_pretty(item, indent + 1));
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&close_pad);
            out.push(']');
            out
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                return "{}".to_string();
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let pad = "  ".repeat(indent + 1);
            let close_pad = "  ".repeat(indent);
            let mut out = String::from("{\n");
            for (idx, k) in keys.iter().enumerate() {
                out.push_str(&pad);
                out.push_str(&json_escape(k));
                out.push_str(": ");
                out.push_str(&format_json_pretty(&map[*k], indent + 1));
                if idx + 1 < keys.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&close_pad);
            out.push('}');
            out
        }
    }
}

fn cmd_outline(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut query: Option<String> = None;
    let mut glob: Option<String> = None;
    let mut budget_tokens: Option<i64> = None;
    let mut max_files: Option<i64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i).ok_or("--root requires a directory path")?,
                ));
            }
            "--query" => {
                i += 1;
                query = Some(args.get(i).ok_or("--query requires a value")?.clone());
            }
            "--glob" => {
                i += 1;
                glob = Some(args.get(i).ok_or("--glob requires a value")?.clone());
            }
            "--budget-tokens" | "--budget" => {
                i += 1;
                let v = args.get(i).ok_or("--budget-tokens requires a number")?;
                budget_tokens = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --budget-tokens value: {v}"))?,
                );
            }
            "--max-files" => {
                i += 1;
                let v = args.get(i).ok_or("--max-files requires a number")?;
                max_files = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --max-files value: {v}"))?,
                );
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown outline flag: {flag}"));
            }
            path => paths.push(path.to_string()),
        }
        i += 1;
    }

    let config = build_local_cli_config(root.as_deref(), false)?;
    let mut fields: Vec<(&str, JsonValue)> = Vec::new();
    if paths.len() == 1 {
        fields.push(("path", JsonValue::str(&paths[0])));
    } else if paths.len() > 1 {
        fields.push((
            "paths",
            JsonValue::Array(paths.iter().map(|p| JsonValue::str(p)).collect()),
        ));
    }
    if let Some(q) = query {
        fields.push(("query", JsonValue::str(&q)));
    }
    if let Some(g) = glob {
        fields.push(("glob", JsonValue::str(&g)));
    }
    if let Some(b) = budget_tokens {
        fields.push(("budget_tokens", JsonValue::int(b)));
    }
    if let Some(m) = max_files {
        fields.push(("max_files", JsonValue::int(m)));
    }

    let payload = JsonValue::object(fields);
    let mut ctx = ExecContext::new(None, None, None);
    emit_tool_result(tool_outline_symbols_ctx(&payload, &config, &mut ctx))
}

fn cmd_pack(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut specs: Vec<String> = Vec::new();
    let mut budget_tokens: Option<i64> = None;
    let mut include_callers = false;
    let mut no_imports = false;
    let mut no_siblings = false;
    let mut no_draft = false;
    let mut draft_prefix: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i).ok_or("--root requires a directory path")?,
                ));
            }
            "--budget-tokens" | "--budget" => {
                i += 1;
                let v = args.get(i).ok_or("--budget-tokens requires a number")?;
                budget_tokens = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --budget-tokens value: {v}"))?,
                );
            }
            "--include-callers" => include_callers = true,
            "--no-imports" => no_imports = true,
            "--no-siblings" => no_siblings = true,
            "--no-draft" => no_draft = true,
            "--draft-prefix" => {
                i += 1;
                draft_prefix = Some(
                    args.get(i)
                        .ok_or("--draft-prefix requires a code prefix")?
                        .clone(),
                );
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown pack flag: {flag}"));
            }
            spec => specs.push(spec.to_string()),
        }
        i += 1;
    }

    if specs.is_empty() && draft_prefix.is_none() {
        return Err("pack requires at least one <target_spec>".to_string());
    }

    let mut targets = Vec::with_capacity(specs.len());
    for spec in &specs {
        let (path, symbol, note) = parse_pack_target_spec(spec)?;
        let mut obj = vec![("path", JsonValue::str(&path))];
        if let Some(sym) = symbol {
            obj.push(("symbol", JsonValue::str(&sym)));
        }
        if let Some(n) = note {
            obj.push(("note", JsonValue::str(&n)));
        }
        targets.push(JsonValue::object(obj));
    }

    let mut fields = Vec::new();
    if !targets.is_empty() {
        fields.push(("targets", JsonValue::Array(targets)));
    }
    if let Some(b) = budget_tokens {
        fields.push(("budget_tokens", JsonValue::int(b)));
    }
    if include_callers {
        fields.push(("include_callers", JsonValue::Bool(true)));
    }
    if no_imports {
        fields.push(("include_imports", JsonValue::Bool(false)));
    }
    if no_siblings {
        fields.push(("include_siblings", JsonValue::Bool(false)));
    }
    if no_draft {
        fields.push(("include_draft", JsonValue::Bool(false)));
    }
    if let Some(ref dp) = draft_prefix {
        fields.push(("draft_prefix", JsonValue::str(dp)));
    }

    let config = build_local_cli_config(root.as_deref(), false)?;
    let payload = JsonValue::object(fields);
    let mut ctx = ExecContext::new(None, None, None);
    emit_tool_result(tool_pack_context_ctx(&payload, &config, &mut ctx))
}

fn cmd_impact(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut specs: Vec<String> = Vec::new();
    let mut proposed_sig: Option<String> = None;
    let mut hops: Option<i64> = None;
    let mut budget_tokens: Option<i64> = None;
    let mut invariants: Vec<JsonValue> = Vec::new();
    let mut what_if: Vec<JsonValue> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i).ok_or("--root requires a directory path")?,
                ));
            }
            "--proposed-sig" => {
                i += 1;
                proposed_sig = Some(
                    args.get(i)
                        .ok_or("--proposed-sig requires a signature")?
                        .clone(),
                );
            }
            "--hops" => {
                i += 1;
                let v = args.get(i).ok_or("--hops requires 1 or 2")?;
                let parsed: i64 = v
                    .parse()
                    .map_err(|_| format!("invalid --hops value: {v}"))?;
                if parsed != 1 && parsed != 2 {
                    return Err(format!("--hops must be 1 or 2, got {parsed}"));
                }
                hops = Some(parsed);
            }
            "--budget-tokens" | "--budget" => {
                i += 1;
                let v = args.get(i).ok_or("--budget-tokens requires a number")?;
                budget_tokens = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --budget-tokens value: {v}"))?,
                );
            }
            "--invariant" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--invariant requires a constraint expression")?;
                invariants.push(JsonValue::str(v));
            }
            "--what-if" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--what-if requires a constraint expression")?;
                what_if.push(JsonValue::str(v));
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown impact flag: {flag}"));
            }
            spec => specs.push(spec.to_string()),
        }
        i += 1;
    }

    if specs.is_empty() {
        return Err("impact requires at least one <path::symbol>".to_string());
    }

    let mut symbols = Vec::with_capacity(specs.len());
    for spec in &specs {
        let Some((path_raw, sym_raw)) = spec.split_once("::") else {
            return Err(format!(
                "impact target must have the form <path::symbol>, got '{spec}'"
            ));
        };
        let path = path_raw.trim();
        let sym = sym_raw.trim();
        if path.is_empty() || sym.is_empty() {
            return Err(format!(
                "impact target must have non-empty path and symbol, got '{spec}'"
            ));
        }
        let mut obj = vec![
            ("path", JsonValue::str(path)),
            ("symbol", JsonValue::str(sym)),
        ];
        if let Some(ref sig) = proposed_sig {
            obj.push(("proposed_signature", JsonValue::str(sig)));
        }
        symbols.push(JsonValue::object(obj));
    }

    let mut fields = vec![("targets", JsonValue::Array(symbols))];
    if let Some(h) = hops {
        fields.push(("hops", JsonValue::int(h)));
    }
    if let Some(b) = budget_tokens {
        fields.push(("budget_tokens", JsonValue::int(b)));
    }
    if !invariants.is_empty() {
        fields.push(("invariants", JsonValue::Array(invariants)));
    }
    if !what_if.is_empty() {
        fields.push(("what_if", JsonValue::Array(what_if)));
    }

    let config = build_local_cli_config(root.as_deref(), false)?;
    let payload = JsonValue::object(fields);
    let mut ctx = ExecContext::new(None, None, None);
    emit_tool_result(tool_impact_check_ctx(&payload, &config, &mut ctx))
}

fn cmd_tx(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut spec_src: Option<String> = None;
    let mut patch_src: Option<String> = None;
    let mut verify_cmd: Option<String> = None;
    let mut cleanroom = false;
    let mut fast_rmeta = false;
    let mut partial = false;
    let mut dry_run = false;
    let mut lease_token: Option<String> = None;
    let mut invariants: Vec<JsonValue> = Vec::new();
    let mut what_if: Vec<JsonValue> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i).ok_or("--root requires a directory path")?,
                ));
            }
            "--spec" => {
                i += 1;
                spec_src = Some(
                    args.get(i)
                        .ok_or("--spec requires a file path or '-'")?
                        .clone(),
                );
            }
            "--patch" => {
                i += 1;
                patch_src = Some(
                    args.get(i)
                        .ok_or("--patch requires a file path or '-'")?
                        .clone(),
                );
            }
            "--verify" => {
                i += 1;
                verify_cmd = Some(args.get(i).ok_or("--verify requires a command")?.clone());
            }
            "--cleanroom" => cleanroom = true,
            "--fast-rmeta" => fast_rmeta = true,
            "--partial" => partial = true,
            "--dry-run" => dry_run = true,
            "--lease-token" => {
                i += 1;
                lease_token = Some(
                    args.get(i)
                        .ok_or("--lease-token requires a token value")?
                        .clone(),
                );
            }
            "--invariant" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--invariant requires a constraint expression")?;
                invariants.push(JsonValue::str(v));
            }
            "--what-if" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--what-if requires a constraint expression")?;
                what_if.push(JsonValue::str(v));
            }
            other => return Err(format!("unknown tx flag: {other}")),
        }
        i += 1;
    }

    let mut map = if let Some(src) = spec_src {
        let raw = read_file_or_stdin(&src)?;
        let parsed =
            JsonValue::parse(&raw).map_err(|e| format!("failed to parse tx --spec JSON: {e}"))?;
        match parsed {
            JsonValue::Object(m) => m,
            _ => return Err("tx --spec JSON must be an object".to_string()),
        }
    } else if let Some(src) = patch_src {
        let raw = read_file_or_stdin(&src)?;
        let mut m = HashMap::new();
        m.insert("patch_text".to_string(), JsonValue::str(&raw));
        m
    } else {
        return Err("tx requires either --spec <file|-> or --patch <file|->".to_string());
    };

    if cleanroom {
        map.insert("isolation".to_string(), JsonValue::str("cleanroom"));
    }
    if fast_rmeta {
        map.insert("fast_rmeta".to_string(), JsonValue::Bool(true));
    }
    if partial {
        map.insert("partial_promote".to_string(), JsonValue::Bool(true));
    }
    if dry_run {
        map.insert("dry_run".to_string(), JsonValue::Bool(true));
    }
    if let Some(cmd) = verify_cmd {
        map.insert("verify_command".to_string(), JsonValue::str(&cmd));
    }
    if let Some(tok) = lease_token {
        map.insert("lease_token".to_string(), JsonValue::str(&tok));
    }
    if !invariants.is_empty() {
        map.insert("invariants".to_string(), JsonValue::Array(invariants));
    }
    if !what_if.is_empty() {
        map.insert("what_if".to_string(), JsonValue::Array(what_if));
    }

    let config = build_local_cli_config(root.as_deref(), true)?;
    let payload = JsonValue::Object(map);
    let mut ctx = ExecContext::new(None, None, None);
    emit_tool_result(tool_apply_transaction_ctx(
        &payload, &config, None, &mut ctx,
    ))
}

fn cmd_draft(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut prefix: Option<String> = None;
    let mut instruction: Option<String> = None;
    let mut max_tokens: Option<i64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" | "--repo" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i).ok_or("--root requires a directory path")?,
                ));
            }
            "--prefix" => {
                i += 1;
                prefix = Some(
                    args.get(i)
                        .ok_or("--prefix requires a code prefix")?
                        .clone(),
                );
            }
            "--instruction" | "--goal" => {
                i += 1;
                instruction = Some(args.get(i).ok_or("--instruction requires a value")?.clone());
            }
            "--max-tokens" => {
                i += 1;
                let v = args.get(i).ok_or("--max-tokens requires a number")?;
                max_tokens = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --max-tokens value: {v}"))?,
                );
            }
            "--json" => json_out = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown draft flag: {flag}"));
            }
            pos if prefix.is_none() => prefix = Some(pos.to_string()),
            extra => return Err(format!("unexpected positional argument: {extra}")),
        }
        i += 1;
    }

    let prefix_str = prefix.ok_or("draft requires --prefix <code_prefix>")?;
    let mut fields = vec![
        ("draft_prefix", JsonValue::str(&prefix_str)),
        ("draft_json", JsonValue::Bool(json_out)),
    ];
    if let Some(ref inst) = instruction {
        fields.push(("draft_instruction", JsonValue::str(inst)));
    }
    if let Some(mt) = max_tokens {
        fields.push(("draft_max_tokens", JsonValue::int(mt)));
    }

    let config = build_local_cli_config(root.as_deref(), false)?;
    let payload = JsonValue::object(fields);
    let mut ctx = ExecContext::new(None, None, None);
    emit_tool_result(tool_pack_context_ctx(&payload, &config, &mut ctx))
}

fn cmd_graft(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut prefix: String = String::new();
    let mut branches: Vec<String> = Vec::new();
    let mut bvocab: Option<String> = None;
    let mut instruction: Option<String> = None;
    let mut max_tokens: Option<i64> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" | "--repo" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i).ok_or("--root requires a directory path")?,
                ));
            }
            "--prefix" => {
                i += 1;
                prefix = args
                    .get(i)
                    .ok_or("--prefix requires a code prefix")?
                    .clone();
            }
            "--mtp" => {
                i += 1;
                branches.push(
                    args.get(i)
                        .ok_or("--mtp requires a '<pieces:score>' spec")?
                        .clone(),
                );
            }
            "--bvocab" => {
                i += 1;
                bvocab = Some(args.get(i).ok_or("--bvocab requires a file path")?.clone());
            }
            "--instruction" | "--goal" => {
                i += 1;
                instruction = Some(args.get(i).ok_or("--instruction requires a value")?.clone());
            }
            "--max-tokens" => {
                i += 1;
                let v = args.get(i).ok_or("--max-tokens requires a number")?;
                max_tokens = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --max-tokens value: {v}"))?,
                );
            }
            "--json" => json_out = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown graft flag: {flag}"));
            }
            extra => return Err(format!("unexpected positional argument: {extra}")),
        }
        i += 1;
    }

    if branches.is_empty() {
        let _ = crate::mtp_graft::parse_score_q16("0.9")?;
        return Err("graft requires at least one --mtp '<pieces:score>' branch".to_string());
    }

    let mut fields = vec![
        ("draft_prefix", JsonValue::str(&prefix)),
        (
            "mtp_branches",
            JsonValue::Array(branches.iter().map(|b| JsonValue::str(b)).collect()),
        ),
        ("draft_json", JsonValue::Bool(json_out)),
    ];
    if let Some(ref bv) = bvocab {
        fields.push(("bvocab_path", JsonValue::str(bv)));
    }
    if let Some(ref inst) = instruction {
        fields.push(("draft_instruction", JsonValue::str(inst)));
    }
    if let Some(mt) = max_tokens {
        fields.push(("draft_max_tokens", JsonValue::int(mt)));
    }

    let config = build_local_cli_config(root.as_deref(), false)?;
    let payload = JsonValue::object(fields);
    let mut ctx = ExecContext::new(None, None, None);
    emit_tool_result(tool_pack_context_ctx(&payload, &config, &mut ctx))
}

fn cmd_dfa_mask(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut bvocab: Option<String> = None;
    let mut vocab_size_override: Option<usize> = None;
    let mut instruction: Option<String> = None;
    let mut out_bin: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" | "--repo" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i).ok_or("--root requires a directory path")?,
                ));
            }
            "--bvocab" => {
                i += 1;
                bvocab = Some(args.get(i).ok_or("--bvocab requires a file path")?.clone());
            }
            "--vocab-size" => {
                i += 1;
                let v = args.get(i).ok_or("--vocab-size requires an integer")?;
                vocab_size_override = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --vocab-size value: {v}"))?,
                );
            }
            "--instruction" | "--goal" => {
                i += 1;
                instruction = Some(args.get(i).ok_or("--instruction requires a value")?.clone());
            }
            "--out-bin" => {
                i += 1;
                out_bin = Some(PathBuf::from(
                    args.get(i).ok_or("--out-bin requires an output path")?,
                ));
            }
            "--json" => json_out = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown dfa-mask flag: {flag}"));
            }
            extra => return Err(format!("unexpected positional argument: {extra}")),
        }
        i += 1;
    }

    let config = build_local_cli_config(root.as_deref(), false)?;
    if let Some(ref bin_dest) = out_bin {
        let mut local_files = Vec::new();
        crate::tools::collect_workspace_files(
            &config.root,
            &config.root,
            false,
            &mut local_files,
            4_000,
        );
        let mtp_idx = crate::mtp::load_or_build_mtp_index(
            &config.root,
            config.state_dir.as_deref(),
            &local_files,
        );
        let override_bypass = instruction
            .as_deref()
            .is_some_and(crate::mtp::has_override_intent);
        let active_ids = mtp_idx.active_identifiers(&config.root, config.state_dir.as_deref());
        let forbidden = if override_bypass {
            Vec::new()
        } else {
            crate::mtp::active_forbidden_identifiers(
                &config.root,
                config.state_dir.as_deref(),
                &active_ids,
            )
        };
        let bridge = if let Some(ref bv_path) = bvocab {
            let bytes =
                fs::read(bv_path).map_err(|e| format!("failed to read bvocab '{bv_path}': {e}"))?;
            let tbl = crate::mtp_graft::BvocabTable::from_bytes(&bytes)?;
            crate::mtp_graft::VocabBridge::from_bvocab(tbl)
        } else {
            crate::mtp_graft::VocabBridge::from_dynamic_map(mtp_idx.tokenizer().piece_id_map())
        };
        let mut tids = std::collections::BTreeSet::new();
        for ident in &forbidden {
            for id in bridge.map_piece_to_decoder_ids(ident) {
                tids.insert(id);
            }
        }
        let tids_vec: Vec<u32> = tids.into_iter().collect();
        let vsz = vocab_size_override
            .unwrap_or_else(|| bridge.vocab_len().max(1))
            .min(crate::mtp_graft::MAX_BITMASK_VOCAB);
        let mask = crate::mtp_graft::compile_quarantine_bitmask(vsz, override_bypass, &tids_vec);
        crate::tx_engine::atomic_write_file_bytes(bin_dest, &mask.to_bytes_le())?;
        if json_out {
            println!(
                "{}",
                crate::mtp_graft::format_bitmask_json(&mask, &forbidden).to_json_string()
            );
        } else {
            println!(
                "wrote 25000-byte quarantine bitmask to {} (vocab_size={}, allowed={}, banned={})",
                bin_dest.display(),
                vsz,
                mask.allowed_count(),
                mask.banned_count()
            );
        }
        return Ok(0);
    }

    let mut fields = vec![
        ("include_dfa_mask", JsonValue::Bool(true)),
        ("draft_json", JsonValue::Bool(json_out)),
    ];
    if let Some(ref bv) = bvocab {
        fields.push(("bvocab_path", JsonValue::str(bv)));
    }
    if let Some(ref inst) = instruction {
        fields.push(("draft_instruction", JsonValue::str(inst)));
    }
    let payload = JsonValue::object(fields);
    let mut ctx = ExecContext::new(None, None, None);
    emit_tool_result(tool_pack_context_ctx(&payload, &config, &mut ctx))
}

fn probe_local_daemon_health(port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let req =
        format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.contains("200 OK") && head.contains("\"ok\"")
}

fn default_daemon_port() -> u16 {
    if let Ok(bind) = std::env::var("LOCALSCALE_BIND")
        && let Some((_, port_s)) = bind.rsplit_once(':')
        && let Ok(p) = port_s.parse::<u16>()
    {
        return p;
    }
    8787
}

fn cmd_anatomy(args: &[String]) -> Result<i32, String> {
    let mut root: Option<PathBuf> = None;
    let mut repo_arg: Option<String> = None;
    let mut port: u16 = default_daemon_port();
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let val = args.get(i).ok_or("--root requires a directory")?;
                root = Some(PathBuf::from(val));
            }
            "--repo" => {
                i += 1;
                let val = args.get(i).ok_or("--repo requires a repository path")?;
                repo_arg = Some(val.clone());
            }
            "--port" => {
                i += 1;
                let val = args.get(i).ok_or("--port requires a port number")?;
                port = val
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --port '{val}'"))?;
            }
            "--json" => json_out = true,
            "-h" | "--help" => {
                println!(
                    "Usage: localscale anatomy [--repo <REPO>] [--port <PORT>] [--root <DIR>] [--json]"
                );
                return Ok(0);
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag for `localscale anatomy`: {flag}"));
            }
            pos => {
                if repo_arg.is_none() {
                    repo_arg = Some(pos.to_string());
                } else {
                    return Err(format!("unexpected positional argument: {pos}"));
                }
            }
        }
        i += 1;
    }

    let (config, effective_repo_query) = if root.is_none()
        && let Some(ref r_str) = repo_arg
        && Path::new(r_str).is_dir()
        && build_local_cli_config(None, false)
            .ok()
            .and_then(|cfg| crate::anatomy::resolve_anatomy_repo(&cfg, Some(r_str)).ok())
            .is_none()
    {
        let cfg = build_local_cli_config(Some(Path::new(r_str)), false)?;
        (cfg, Some(".".to_string()))
    } else {
        let cfg = build_local_cli_config(root.as_deref(), false)?;
        (cfg, repo_arg.clone())
    };

    let daemon_running = probe_local_daemon_health(port);
    let url_repo_param = repo_arg.as_deref().filter(|s| !s.is_empty() && *s != ".");
    let url = match url_repo_param {
        Some(r) => format!(
            "http://127.0.0.1:{port}/anatomy?repo={}",
            crate::crypto::url_encode(r)
        ),
        None => format!("http://127.0.0.1:{port}/anatomy"),
    };

    let discovered = crate::anatomy::discover_workspace_repos(&config);
    let target_repo = if let Some(ref rq) = effective_repo_query {
        crate::anatomy::resolve_anatomy_repo(&config, Some(rq)).map_err(|(_, msg)| msg)?
    } else if let Some(first) = discovered.first() {
        first.clone()
    } else {
        crate::anatomy::resolve_anatomy_repo(&config, Some(".")).map_err(|(_, msg)| msg)?
    };

    let graph = crate::anatomy::build_graph_json(&config, &target_repo, "", "file")
        .map_err(|(_, msg)| msg)?;
    let repos_overview = crate::anatomy::build_repos_json(&config);

    if json_out {
        let out = JsonValue::object(vec![
            ("daemon_running", JsonValue::Bool(daemon_running)),
            ("port", JsonValue::int(port as i64)),
            ("url", JsonValue::str(&url)),
            ("discovered_repos", JsonValue::int(discovered.len() as i64)),
            ("repo_path", JsonValue::str(&target_repo.repo_path)),
            ("display_name", JsonValue::str(&target_repo.display_name)),
            (
                "summary",
                graph.get("summary").cloned().unwrap_or(JsonValue::Null),
            ),
            (
                "top_bloated_files",
                graph
                    .get("top_bloated_files")
                    .cloned()
                    .unwrap_or(JsonValue::Array(Vec::new())),
            ),
            (
                "top_bloated_symbols",
                graph
                    .get("top_bloated_symbols")
                    .cloned()
                    .unwrap_or(JsonValue::Array(Vec::new())),
            ),
            (
                "coupling_alerts",
                graph
                    .get("coupling_alerts")
                    .cloned()
                    .unwrap_or(JsonValue::Array(Vec::new())),
            ),
            (
                "repos",
                repos_overview
                    .get("repos")
                    .cloned()
                    .unwrap_or(JsonValue::Array(Vec::new())),
            ),
        ]);
        println!("{}", out.to_json_string());
        return Ok(0);
    }

    println!("Localscale Anatomy — 生きた設計図");
    if daemon_running {
        println!("  Daemon : RUNNING on 127.0.0.1:{port}");
        println!("  Open   : {url}");
    } else {
        println!("  Daemon : NOT DETECTED on 127.0.0.1:{port}");
        println!(
            "  URL    : {url}  (start daemon with `localscale --tailscale off --bind 127.0.0.1:{port}`)"
        );
    }
    println!(
        "  Repos  : {} discovered (analyzing `{}`)",
        discovered.len(),
        target_repo.display_name
    );

    if let Some(sum) = graph.get("summary") {
        let files = sum.get("total_files").and_then(|v| v.as_i64()).unwrap_or(0);
        let loc = sum.get("total_loc").and_then(|v| v.as_i64()).unwrap_or(0);
        let syms = sum
            .get("total_symbols")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let bf = sum
            .get("bloated_file_count")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let bs = sum
            .get("bloated_symbol_count")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let cyc = sum
            .get("cycle_edge_count")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let leases = sum
            .get("active_lease_count")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        println!(
            "  Stats  : {files} files, {loc} LOC, {syms} symbols | bloated: {bf} files / {bs} symbols | cycle edges: {cyc} | active leases: {leases}"
        );
    }

    if let Some(JsonValue::Array(bf)) = graph.get("top_bloated_files")
        && !bf.is_empty()
    {
        println!("\nTop Bloated Files:");
        for item in bf.iter().take(5) {
            let p = item.get("path").and_then(|v| v.as_str()).unwrap_or("?");
            let l = item.get("loc").and_then(|v| v.as_i64()).unwrap_or(0);
            let lvl = item
                .get("bloat_level")
                .and_then(|v| v.as_str())
                .unwrap_or("ok");
            println!("  [{lvl:<8}] {l:>6} LOC  {p}");
        }
    }

    if let Some(JsonValue::Array(ca)) = graph.get("coupling_alerts")
        && !ca.is_empty()
    {
        println!("\nTop Coupling / Cycle Alerts:");
        for item in ca.iter().take(5) {
            let from = item.get("from").and_then(|v| v.as_str()).unwrap_or("?");
            let to = item.get("to").and_then(|v| v.as_str()).unwrap_or("?");
            let w = item.get("weight").and_then(|v| v.as_i64()).unwrap_or(0);
            let rw = item
                .get("reverse_weight")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let cyc = item
                .get("is_cycle")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let arrow = if cyc { "<->" } else { " ->" };
            let tag = if cyc { "CYCLE" } else { "COUPLED" };
            println!("  [{tag:<7}] {from} {arrow} {to} (w={w}, rev={rw})");
        }
    }

    Ok(0)
}

fn read_file_or_stdin(src: &str) -> Result<String, String> {
    if src == "-" {
        let mut buf = String::new();
        io::stdin()
            .lock()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read_to_string(src).map_err(|e| format!("failed to read '{src}': {e}"))
    }
}

fn emit_tool_result(res: Result<String, ToolError>) -> Result<i32, String> {
    match res {
        Ok(output) => {
            println!("{output}");
            Ok(0)
        }
        Err(ToolError::Message(msg)) => {
            eprintln!("{msg}");
            Ok(1)
        }
        Err(ToolError::Cancelled(reason)) => {
            eprintln!("cancelled: {reason}");
            Ok(1)
        }
    }
}

const GENERIC_AGENTS_MD: &str = r#"# Localscale Agent Workflow

Use Localscale MCP tools to minimize round-trips and keep edits atomic:

1. **Orient once**: Call `get_instructions` at session start to load workspace conventions and active constraints.
2. **Claim scope when collaborating**: Use `claim_scope` to acquire a lease before editing shared files or modules; pass the returned `lease_token` to mutating calls when required.
3. **Explore compactly**: Call `outline_symbols(budget_tokens=...)` to map files and symbol signatures before reading full files.
4. **Bundle context**: Use `pack_context` with targeted specs (`path::symbol` or `path::symbol::note`) to fetch symbol bodies, imports, siblings, and optional callers in one round-trip.
5. **Check blast radius**: Call `impact_check` before changing public signatures or shared abstractions to inspect 1- or 2-hop dependents.
6. **Inspect history cheaply**: Use `git_inspect` for diffs, status, and recent commits without shelling out manually.
7. **Apply edits atomically**: Use `apply_transaction` with `expected_symbol_sha256` guards when refactoring. Prefer `isolation: "cleanroom"` and `fast_rmeta: true` for fast isolated verification before promotion.
8. **Batch scripted logic**: Use `code_mode` when you need to compose multiple read/analyze steps in a single round-trip.
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parse_target_spec_variants() {
        let (p, s, n) = parse_pack_target_spec("src/a.rs::Engine::run").unwrap();
        assert_eq!(p, "src/a.rs");
        assert_eq!(s.as_deref(), Some("Engine::run"));
        assert_eq!(n, None);

        let (p, s, n) =
            parse_pack_target_spec("src/a.rs::(Runner as Engine)::run::\"fix trait impl\"")
                .unwrap();
        assert_eq!(p, "src/a.rs");
        assert_eq!(s.as_deref(), Some("(Runner as Engine)::run"));
        assert_eq!(n.as_deref(), Some("fix trait impl"));

        let (p, s, n) = parse_pack_target_spec("src/a.rs::foo::日本語の指示").unwrap();
        assert_eq!(p, "src/a.rs");
        assert_eq!(s.as_deref(), Some("foo"));
        assert_eq!(n.as_deref(), Some("日本語の指示"));

        let (p, s, n) = parse_pack_target_spec(r"C:\dir\a.rs::bar||note").unwrap();
        assert_eq!(p, r"C:\dir\a.rs");
        assert_eq!(s.as_deref(), Some("bar"));
        assert_eq!(n.as_deref(), Some("note"));
    }

    #[test]
    fn stdio_loop_handles_both_framings() {
        let cfg = Arc::new(build_local_cli_config(None, false).unwrap());
        let tasks = Arc::new(TaskManager::default());
        let hub = Arc::new(McpSessionHub::default());

        let line_msg = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        let cl_body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";
        let input = format!(
            "\n{line_msg}Content-Length: {}\r\n\r\n{cl_body}",
            cl_body.len()
        );
        let mut reader = Cursor::new(input.into_bytes());
        let mut output = Vec::new();

        run_stdio_mcp_loop(&mut reader, &mut output, &cfg, &tasks, &hub).unwrap();
        let out_str = String::from_utf8(output).unwrap();
        assert!(out_str.contains("\"id\":1"));
        assert!(out_str.contains("Content-Length: "));
        assert!(out_str.contains("\"id\":2"));
    }

    #[test]
    fn setup_merges_existing_mcp_json_nondestructively() {
        let tmp = std::env::temp_dir().join(format!(
            "localscale_cli_setup_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();

        let mcp_path = tmp.join(".mcp.json");
        fs::write(
            &mcp_path,
            r#"{"mcpServers":{"other":{"command":"other-bin"}}}"#,
        )
        .unwrap();

        let entry = JsonValue::object(vec![
            ("command", JsonValue::str("localscale")),
            (
                "args",
                JsonValue::Array(vec![
                    JsonValue::str("--stdio"),
                    JsonValue::str("--root"),
                    JsonValue::str(&tmp.to_string_lossy()),
                ]),
            ),
        ]);

        let lines = run_setup_in_dir(&tmp, &entry, false).unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("updated:") && l.contains(".mcp.json"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("created:") && l.contains("settings.json"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("created:") && l.contains("AGENTS.md"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("created:") && l.contains("CLAUDE.md"))
        );

        let merged = JsonValue::parse(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
        let servers = merged.get("mcpServers").unwrap();
        assert!(servers.get("other").is_some());
        assert!(servers.get("localscale").is_some());

        let claude = fs::read_to_string(tmp.join("CLAUDE.md")).unwrap();
        assert_eq!(claude, "@AGENTS.md\n");

        let agents = fs::read_to_string(tmp.join("AGENTS.md")).unwrap();
        assert!(agents.contains("apply_transaction"));
        assert!(agents.contains("outline_symbols"));

        // Re-running without --force preserves existing localscale entry.
        let lines2 = run_setup_in_dir(&tmp, &entry, false).unwrap();
        assert!(lines2.iter().all(|l| l.contains("preserved:")));

        let _ = fs::remove_dir_all(&tmp);
    }
}
