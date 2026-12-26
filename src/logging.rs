use crate::config::now_unix;
use crate::json::JsonValue;

pub(crate) fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (UTC)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub(crate) fn audit_log(msg: &str) {
    let ts = format_utc_timestamp(now_unix());
    eprintln!("[{ts}] [audit] {msg}");
}

pub(crate) fn security_log(msg: &str) {
    let ts = format_utc_timestamp(now_unix());
    eprintln!("[{ts}] [security] {msg}");
}

pub(crate) fn truncate_log_val(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if cleaned.chars().count() <= max_chars {
        cleaned
    } else {
        let mut out: String = cleaned.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

pub(crate) fn summarize_tool_args(name: &str, args: &JsonValue) -> String {
    match name {
        "get_instructions" => match args.get("path").and_then(|v| v.as_str()) {
            Some(p) if !p.is_empty() => format!("path={}", truncate_log_val(p, 120)),
            _ => "scope=global".to_string(),
        },
        "claim_scope" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("claim");
            let owner = args.get("owner").and_then(|v| v.as_str()).unwrap_or("-");
            let scopes_count = match args.get("scopes") {
                Some(JsonValue::Array(a)) => a.len(),
                _ => 0,
            };
            let has_tok = args
                .get("lease_token")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());
            let has_parent = args
                .get("parent_token")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());
            format!(
                "action={} owner={} scopes={scopes_count} lease_token={} parent_token={}",
                truncate_log_val(action, 24),
                truncate_log_val(owner, 64),
                if has_tok { "[REDACTED]" } else { "none" },
                if has_parent { "[REDACTED]" } else { "none" }
            )
        }
        "list_dir" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            format!("path={}", truncate_log_val(p, 120))
        }
        "find_files" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let pat = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("*");
            format!(
                "path={} pattern={:?}",
                truncate_log_val(p, 80),
                truncate_log_val(pat, 80)
            )
        }
        "search_text" => {
            let q = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            format!(
                "path={} query={:?}",
                truncate_log_val(p, 80),
                truncate_log_val(q, 80)
            )
        }
        "read_file" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let off = args.get("offset_line").and_then(|v| v.as_u64());
            let lim = args.get("limit_lines").and_then(|v| v.as_u64());
            match (off, lim) {
                (Some(o), Some(l)) => format!("path={} lines={o}+{}", truncate_log_val(p, 120), l),
                (Some(o), None) => format!("path={} from={o}", truncate_log_val(p, 120)),
                (None, Some(l)) => format!("path={} limit={l}", truncate_log_val(p, 120)),
                (None, None) => format!("path={}", truncate_log_val(p, 120)),
            }
        }
        "write_file" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let bytes = args
                .get("content")
                .and_then(|v| v.as_str())
                .map(|s| s.len())
                .unwrap_or(0);
            format!("path={} content=<{bytes} bytes>", truncate_log_val(p, 120))
        }
        "edit_file" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if let (Some(s), Some(e)) = (
                args.get("start_line").and_then(|v| v.as_u64()),
                args.get("end_line").and_then(|v| v.as_u64()),
            ) {
                format!("path={} lines={s}..={e}", truncate_log_val(p, 120))
            } else if let Some(JsonValue::Array(edits)) = args.get("edits") {
                format!("path={} edits={}", truncate_log_val(p, 120), edits.len())
            } else {
                let old_len = args
                    .get("old_text")
                    .and_then(|v| v.as_str())
                    .map(|s| s.len())
                    .unwrap_or(0);
                let new_len = args
                    .get("new_text")
                    .and_then(|v| v.as_str())
                    .map(|s| s.len())
                    .unwrap_or(0);
                format!(
                    "path={} old=<{old_len}B> new=<{new_len}B>",
                    truncate_log_val(p, 120)
                )
            }
        }
        "move_path" => {
            let from = args.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let to = args.get("to").and_then(|v| v.as_str()).unwrap_or("");
            format!(
                "from={} to={}",
                truncate_log_val(from, 80),
                truncate_log_val(to, 80)
            )
        }
        "delete_path" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let rec = args
                .get("recursive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            format!("path={} recursive={rec}", truncate_log_val(p, 120))
        }
        "run_command" => {
            let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let cwd = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
            let bg = args
                .get("background")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match args.get("gpu_budget_secs").and_then(|v| v.as_u64()) {
                Some(b) => format!(
                    "cwd={} bg={bg} gpu_budget={b}s cmd={:?}",
                    truncate_log_val(cwd, 80),
                    truncate_log_val(cmd, 120)
                ),
                None => format!(
                    "cwd={} bg={bg} cmd={:?}",
                    truncate_log_val(cwd, 80),
                    truncate_log_val(cmd, 120)
                ),
            }
        }
        "collect_task" => {
            let tid = args
                .get("task_id")
                .and_then(|v| v.as_str())
                .unwrap_or("(list)");
            let wait = args.get("wait_secs").and_then(|v| v.as_u64()).unwrap_or(0);
            match args.get("tail_lines").and_then(|v| v.as_u64()) {
                Some(tl) => format!(
                    "task_id={} wait={wait}s tail={tl}",
                    truncate_log_val(tid, 64)
                ),
                None => format!("task_id={} wait={wait}s", truncate_log_val(tid, 64)),
            }
        }
        "stop_task" => {
            let tid = args.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
            match args.get("reason").and_then(|v| v.as_str()) {
                Some(r) if !r.is_empty() => format!(
                    "task_id={} reason={:?}",
                    truncate_log_val(tid, 64),
                    truncate_log_val(r, 80)
                ),
                _ => format!("task_id={}", truncate_log_val(tid, 64)),
            }
        }
        "outline_symbols" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let pub_only = args
                .get("public_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match args.get("glob").and_then(|v| v.as_str()) {
                Some(g) if !g.is_empty() => format!(
                    "path={} glob={:?} public_only={pub_only}",
                    truncate_log_val(p, 80),
                    truncate_log_val(g, 64)
                ),
                _ => format!("path={} public_only={pub_only}", truncate_log_val(p, 100)),
            }
        }
        "pack_context" => {
            let targets = match args.get("targets") {
                Some(JsonValue::Array(a)) => a.len(),
                _ => 0,
            };
            let sib = args
                .get("include_siblings")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let callers = args
                .get("include_callers")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            format!("targets={targets} siblings={sib} callers={callers}")
        }
        "apply_transaction" => {
            let ops = match args.get("operations") {
                Some(JsonValue::Array(a)) => a.len(),
                _ => 0,
            };
            let has_verify = args
                .get("verify_command")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let isolation = args
                .get("isolation")
                .and_then(|v| v.as_str())
                .unwrap_or("in_place");
            let fast_rmeta = args
                .get("fast_rmeta")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let partial = args
                .get("partial_promote")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let dry = args
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            format!(
                "operations={ops} isolation={} verify={has_verify} fast_rmeta={fast_rmeta} partial={partial} dry_run={dry}",
                truncate_log_val(isolation, 16)
            )
        }
        "git_space" => {
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("-");
            let wave = args
                .get("wave_id")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            let slot = args.get("slot_id").and_then(|v| v.as_str()).unwrap_or("-");
            let has_tok = args
                .get("lease_token")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());
            let has_fence = args
                .get("fencing_token")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());
            format!(
                "action={} wave={} slot={} lease_token={} fencing_token={}",
                truncate_log_val(action, 24),
                truncate_log_val(wave, 48),
                truncate_log_val(slot, 48),
                if has_tok { "[REDACTED]" } else { "none" },
                if has_fence { "[REDACTED]" } else { "none" }
            )
        }
        "git_inspect" => {
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("brief");
            let cwd = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
            match (
                args.get("path").and_then(|v| v.as_str()),
                args.get("symbol").and_then(|v| v.as_str()),
            ) {
                (Some(p), Some(s)) => format!(
                    "mode={} cwd={} path={} symbol={:?}",
                    truncate_log_val(mode, 24),
                    truncate_log_val(cwd, 60),
                    truncate_log_val(p, 80),
                    truncate_log_val(s, 64)
                ),
                (Some(p), None) => format!(
                    "mode={} cwd={} path={}",
                    truncate_log_val(mode, 24),
                    truncate_log_val(cwd, 60),
                    truncate_log_val(p, 80)
                ),
                _ => format!(
                    "mode={} cwd={}",
                    truncate_log_val(mode, 24),
                    truncate_log_val(cwd, 80)
                ),
            }
        }
        "impact_check" => {
            let targets = match args.get("targets") {
                Some(JsonValue::Array(a)) => a.len(),
                _ => 0,
            };
            let hops = args.get("hops").and_then(|v| v.as_u64()).unwrap_or(1);
            let scope = args
                .get("scope_path")
                .and_then(|v| v.as_str())
                .unwrap_or(".");
            format!(
                "targets={targets} hops={hops} scope={}",
                truncate_log_val(scope, 80)
            )
        }
        "code_mode" => {
            if let Some(code) = args.get("code").and_then(JsonValue::as_str) {
                format!("mode=code bytes={}", code.len())
            } else if let Some(JsonValue::Array(arr)) = args.get("steps") {
                format!("mode=steps count={}", arr.len())
            } else {
                "mode=unknown".to_string()
            }
        }
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_log_val_strips_control_and_escape_sequences() {
        let ansi = "ok\x1b[31mred\x1b[0m";
        let cleaned = truncate_log_val(ansi, 64);
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.chars().any(char::is_control));
        assert_eq!(cleaned, "ok [31mred [0m");

        let osc = "hdr\x1b]0;evil-title\x07end\r\n\0\u{9b}2J";
        let cleaned_osc = truncate_log_val(osc, 64);
        assert!(!cleaned_osc.contains('\x1b'));
        assert!(!cleaned_osc.contains('\x07'));
        assert!(!cleaned_osc.contains('\r'));
        assert!(!cleaned_osc.contains('\n'));
        assert!(!cleaned_osc.contains('\0'));
        assert!(!cleaned_osc.contains('\u{9b}'));
        assert!(!cleaned_osc.chars().any(char::is_control));

        assert_eq!(truncate_log_val("abcdef", 4), "abcd...");
    }
}
