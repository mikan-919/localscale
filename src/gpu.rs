use crate::config::{now_unix, now_unix_ms};
use crate::crypto::{constant_time_eq, html_escape, parse_form_urlencoded, random_hex};
use crate::http::{HttpConn, HttpRequest, parse_basic_auth, write_http_response};
use crate::json::JsonValue;
use crate::logging::{audit_log, security_log, truncate_log_val};
use crate::oauth::{AppState, check_mcp_auth};
use std::io;
use std::net::SocketAddr;
use std::process::Command;

pub(crate) const DEFAULT_GPU_BUDGET_SECS: u64 = 300;
pub(crate) const MAX_GPU_BUDGET_SECS: u64 = 24 * 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GpuJobPlan {
    pub(crate) budget_secs: u64,
    pub(crate) label: String,
    pub(crate) auto_detected: bool,
}

/// Resolves whether a command requires the single-GPU FIFO slot and what time budget it carries.
///
/// - `explicit_budget == Some(0)` explicitly opts out of GPU serialization (`None`).
/// - `explicit_budget == Some(n)` (`n > 0`) explicitly schedules on the GPU queue with `n` seconds.
/// - `explicit_budget == None` inspects `cmd_str` deterministically for GPU training/benchmark/CUDA
///   compile invocations so parallel agent threads cannot accidentally overlap on the single GPU.
pub(crate) fn resolve_gpu_job_plan(
    cmd_str: &str,
    explicit_budget: Option<u64>,
    explicit_label: Option<&str>,
) -> Option<GpuJobPlan> {
    let cleaned_label = explicit_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_log_val(s, 72));

    match explicit_budget {
        Some(0) => None,
        Some(secs) => {
            let clamped = secs.clamp(1, MAX_GPU_BUDGET_SECS);
            let label = cleaned_label.unwrap_or_else(|| infer_gpu_label(cmd_str));
            Some(GpuJobPlan {
                budget_secs: clamped,
                label,
                auto_detected: false,
            })
        }
        None => {
            if !looks_like_gpu_workload(cmd_str) {
                return None;
            }
            let inferred_secs = infer_budget_secs_from_command(cmd_str)
                .unwrap_or(DEFAULT_GPU_BUDGET_SECS)
                .clamp(1, MAX_GPU_BUDGET_SECS);
            let label = cleaned_label.unwrap_or_else(|| infer_gpu_label(cmd_str));
            Some(GpuJobPlan {
                budget_secs: inferred_secs,
                label,
                auto_detected: true,
            })
        }
    }
}

/// Heuristic detector for GPU training, arena benchmarks, and heavy CUDA kernel runs.
///
/// Deliberately excludes read-only inspection (`nvidia-smi` alone, `cargo check`, `cargo clippy`,
/// `rustfmt`, `git`, etc.) and long-lived web/chat servers (`--chat-web`, `studio`, `_serve`)
/// that do not represent bounded batch GPU jobs.
pub(crate) fn looks_like_gpu_workload(cmd_str: &str) -> bool {
    let trimmed = cmd_str.trim();
    if trimmed.is_empty() {
        return false;
    }

    let tokens = tokenize_command(trimmed);
    if tokens.is_empty() {
        return false;
    }

    // Long-lived web studios / inference servers should not block the batch training FIFO forever
    // unless the caller explicitly passed `gpu_budget_secs`.
    let has_server_mode = tokens.iter().any(|t| {
        let low = t.to_ascii_lowercase();
        low == "studio"
            || low == "serve"
            || low == "--chat-web"
            || low == "--v2-chat-web"
            || low.ends_with("_serve")
    });
    if has_server_mode {
        return false;
    }

    let mut has_compile_plus_run = false;
    let mut saw_nvcc = false;

    for (idx, raw_tok) in tokens.iter().enumerate() {
        let tok = strip_shell_punct(raw_tok);
        if tok.is_empty() {
            continue;
        }
        let base = tok.rsplit('/').next().unwrap_or(tok);
        let base_low = base.to_ascii_lowercase();

        if base_low == "nvcc" {
            saw_nvcc = true;
        }

        // Direct Rust/CUDA training & benchmark runners (e.g. zbt_runner, bi_uice_runner, galois_02_runner)
        if base_low.ends_with("_runner") || base_low.ends_with("-runner") {
            let next_arg = tokens
                .get(idx + 1)
                .map(|s| strip_shell_punct(s).to_ascii_lowercase())
                .unwrap_or_default();
            if next_arg != "--help" && next_arg != "-h" && next_arg != "--version" {
                return true;
            }
        }

        // Python / Torch / JAX / ML training invocations
        if matches!(base_low.as_str(), "torchrun" | "accelerate" | "deepspeed") {
            return true;
        }
        if (base_low.starts_with("python") || base_low == "uv")
            && tokens[idx + 1..].iter().any(|t| {
                let l = strip_shell_punct(t).to_ascii_lowercase();
                l.contains("train")
                    || l.contains("bench")
                    || l.contains("finetune")
                    || l.contains("arena")
            })
        {
            return true;
        }

        // `cargo run` / `cargo test` with `--features cuda` or targeting `*_runner`
        if base_low == "cargo" {
            let sub = tokens
                .get(idx + 1)
                .map(|s| strip_shell_punct(s).to_ascii_lowercase())
                .unwrap_or_default();
            if sub == "run" || sub == "bench" {
                let rest_has_cuda_or_runner = tokens[idx + 2..].iter().any(|t| {
                    let l = strip_shell_punct(t).to_ascii_lowercase();
                    l == "cuda"
                        || l.contains("features=cuda")
                        || l.ends_with("_runner")
                        || l.ends_with("-runner")
                        || l == "arena"
                        || l == "train"
                });
                if rest_has_cuda_or_runner {
                    return true;
                }
            }
        }

        if matches!(
            base_low.as_str(),
            "arena" | "train" | "pretrain" | "finetune"
        ) && idx > 0
            && !tokens[..idx].iter().any(|t| {
                let b = strip_shell_punct(t).rsplit('/').next().unwrap_or("");
                matches!(b, "git" | "rg" | "grep" | "schorl" | "echo")
            })
        {
            has_compile_plus_run = true;
        }
    }

    if has_compile_plus_run {
        return true;
    }

    // Pure `nvcc` compilation by itself uses CPU, except when chained with executing a binary in `/tmp/` or `./target/`
    if saw_nvcc
        && tokens.iter().any(|t| {
            let clean = strip_shell_punct(t);
            (clean.contains("/release/") || clean.starts_with("./"))
                && !clean.ends_with(".so")
                && !clean.ends_with(".cu")
                && !clean.ends_with(".o")
        })
    {
        return true;
    }

    false
}

/// Extracts an estimated GPU budget (in seconds) from CLI flags like `--secs 25`, `--seconds 60`,
/// `--budget-secs 300`, or `--duration 120`, adding a 20s cushion if preceded by `cargo build` or `nvcc`.
pub(crate) fn infer_budget_secs_from_command(cmd_str: &str) -> Option<u64> {
    let tokens = tokenize_command(cmd_str);
    let mut explicit_secs: Option<u64> = None;
    let mut has_build_step = false;

    let mut i = 0;
    while i < tokens.len() {
        let tok = strip_shell_punct(&tokens[i]);
        let base = tok.rsplit('/').next().unwrap_or(tok).to_ascii_lowercase();
        if base == "nvcc"
            || (base == "cargo"
                && tokens
                    .get(i + 1)
                    .map(|s| strip_shell_punct(s) == "build")
                    .unwrap_or(false))
        {
            has_build_step = true;
        }

        for flag in [
            "--secs",
            "--seconds",
            "--budget-secs",
            "--gpu-budget-secs",
            "--duration-secs",
            "--time-limit",
        ] {
            if tok == flag
                && let Some(val_tok) = tokens.get(i + 1)
                && let Ok(v) = strip_shell_punct(val_tok).parse::<f64>()
                && v > 0.0
            {
                let secs = (v.ceil() as u64).max(1);
                explicit_secs = Some(explicit_secs.map_or(secs, |acc| acc.saturating_add(secs)));
            } else if let Some(rest) = tok.strip_prefix(&format!("{flag}="))
                && let Ok(v) = rest.parse::<f64>()
                && v > 0.0
            {
                let secs = (v.ceil() as u64).max(1);
                explicit_secs = Some(explicit_secs.map_or(secs, |acc| acc.saturating_add(secs)));
            }
        }
        i += 1;
    }

    explicit_secs.map(|s| {
        // Add a modest startup / build cushion so the progress bar reflects actual wall time
        let cushion = if has_build_step { 45 } else { 10 };
        s.saturating_add(cushion)
    })
}

/// Builds a concise, human-readable label for timeline bars from a shell command.
pub(crate) fn infer_gpu_label(cmd_str: &str) -> String {
    let tokens = tokenize_command(cmd_str);
    for (idx, raw) in tokens.iter().enumerate() {
        let tok = strip_shell_punct(raw);
        let base = tok.rsplit('/').next().unwrap_or(tok);
        let low = base.to_ascii_lowercase();
        if low.ends_with("_runner") || low.ends_with("-runner") {
            let mut parts = vec![base.to_string()];
            for extra in tokens.iter().skip(idx + 1).take(6) {
                let c = strip_shell_punct(extra);
                if c.is_empty() || matches!(c, "&&" | "&" | ";" | "||" | "|" | "'") {
                    break;
                }
                parts.push(c.to_string());
            }
            return truncate_log_val(&parts.join(" "), 72);
        }
    }

    for (idx, raw) in tokens.iter().enumerate() {
        let tok = strip_shell_punct(raw);
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if matches!(base, "cargo" | "torchrun" | "python" | "python3") {
            let mut parts = vec![base.to_string()];
            for extra in tokens.iter().skip(idx + 1).take(5) {
                let c = strip_shell_punct(extra);
                if c.is_empty() || matches!(c, "&&" | "&" | ";" | "||" | "|") {
                    break;
                }
                parts.push(c.to_string());
            }
            return truncate_log_val(&parts.join(" "), 72);
        }
    }

    truncate_log_val(cmd_str.trim(), 64)
}

fn tokenize_command(cmd_str: &str) -> Vec<String> {
    cmd_str.split_whitespace().map(str::to_string).collect()
}

fn strip_shell_punct(s: &str) -> &str {
    s.trim_matches(&['\'', '"', ';', '(', ')', '`'][..])
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LiveGpuProbe {
    pub(crate) available: bool,
    pub(crate) name: String,
    pub(crate) mem_used_mib: u64,
    pub(crate) mem_total_mib: u64,
    pub(crate) util_pct: u64,
    pub(crate) power_w: String,
    pub(crate) temp_c: u64,
}

/// Fast best-effort `nvidia-smi` probe (~30-60ms) for the dashboard header.
pub(crate) fn probe_nvidia_smi() -> LiveGpuProbe {
    let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.used,memory.total,utilization.gpu,power.draw,temperature.gpu",
            "--format=csv,noheader,nounits",
        ])
        .output()
    else {
        return LiveGpuProbe::default();
    };
    if !out.status.success() {
        return LiveGpuProbe::default();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(line) = text.lines().next() else {
        return LiveGpuProbe::default();
    };
    let cols: Vec<&str> = line.split(',').map(str::trim).collect();
    if cols.len() < 6 {
        return LiveGpuProbe::default();
    }
    LiveGpuProbe {
        available: true,
        name: cols[0].to_string(),
        mem_used_mib: cols[1].parse().unwrap_or(0),
        mem_total_mib: cols[2].parse().unwrap_or(0),
        util_pct: cols[3].parse().unwrap_or(0),
        power_w: cols[4].to_string(),
        temp_c: cols[5].parse().unwrap_or(0),
    }
}

pub(crate) fn is_loopback_peer(peer: Option<SocketAddr>, req: &HttpRequest) -> bool {
    // If behind Tailscale Serve / Funnel or any reverse proxy forwarding headers, treat as remote
    if req.headers.contains_key("x-forwarded-for")
        || req.headers.contains_key("x-forwarded-host")
        || req.headers.contains_key("tailscale-user-login")
    {
        return false;
    }
    let host_is_local = req
        .headers
        .get("host")
        .map(|h| {
            let low = h.trim().to_ascii_lowercase();
            let hostname = if low.starts_with('[') {
                low.split(']').next().unwrap_or("").trim_start_matches('[')
            } else {
                low.split(':').next().unwrap_or("")
            };
            hostname == "127.0.0.1" || hostname == "localhost" || hostname == "::1"
        })
        .unwrap_or(false);
    peer.map(|p| p.ip().is_loopback()).unwrap_or(false) && host_is_local
}

/// Checks whether a dashboard HTTP request is authorized:
/// 1. Direct local loopback browser access (`http://127.0.0.1:8787/gpu`) is allowed directly.
/// 2. Remote Tailnet / Funnel requests accept either an OAuth Bearer token or HTTP Basic Auth
///    with any username and `--secret` passphrase.
type DashboardAuthErr = (u16, &'static str, Vec<(&'static str, String)>, &'static str);

pub(crate) fn check_gpu_dashboard_auth(
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> Result<(), DashboardAuthErr> {
    if is_loopback_peer(peer, req) {
        return Ok(());
    }

    if req.headers.contains_key("authorization") {
        if check_mcp_auth(&req.headers, base_url, state).is_ok() {
            return Ok(());
        }
        let (_user, pass_opt) = parse_basic_auth(req.headers.get("authorization"));
        if let Some(pass) = pass_opt {
            let now = now_unix();
            let rl_key = crate::oauth::extract_rate_limit_key(peer, req);
            {
                let limiter = state.rate_limiter.lock().unwrap();
                if limiter.check_locked_key(&rl_key, now).is_some() {
                    return Err((
                        429,
                        "Too Many Requests",
                        vec![],
                        "too many failed authentication attempts",
                    ));
                }
            }
            if constant_time_eq(pass.as_bytes(), state.config.secret.as_bytes()) {
                state
                    .rate_limiter
                    .lock()
                    .unwrap()
                    .record_success_key(&rl_key);
                if !state.config.allow_ts_users.is_empty() {
                    let login = req
                        .headers
                        .get("tailscale-user-login")
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    if !state.config.allow_ts_users.iter().any(|u| u == &login) {
                        return Err((403, "Forbidden", vec![], "Tailscale user is not allowed"));
                    }
                }
                return Ok(());
            }
            state
                .rate_limiter
                .lock()
                .unwrap()
                .record_failure_key(&rl_key, now);
        }
    }

    Err((
        401,
        "Unauthorized",
        vec![(
            "WWW-Authenticate",
            format!(
                "Basic realm=\"{} GPU Dashboard\", charset=\"UTF-8\"",
                crate::config::SERVER_NAME
            ),
        )],
        "authentication required (use localscale passphrase as password)",
    ))
}

fn verify_same_origin_post(req: &HttpRequest, config_public_url: Option<&str>) -> bool {
    if let Some(origin) = req.headers.get("origin") {
        let stripped = origin
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        return crate::http::is_allowed_host(stripped, config_public_url);
    }
    true
}

pub(crate) fn handle_gpu_dashboard_get(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    if let Err((status, reason, extra_owned, msg)) =
        check_gpu_dashboard_auth(peer, req, base_url, state)
    {
        security_log(&format!("rejected {status} GET /gpu reason={msg:?}"));
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let body = format!(r#"{{"error":{:?}}}"#, msg);
        return write_http_response(
            stream,
            status,
            reason,
            "application/json",
            &extra_refs,
            body.as_bytes(),
        );
    }

    let csrf = issue_dashboard_csrf(state);
    let html = render_gpu_dashboard_html(&csrf);
    write_http_response(
        stream,
        200,
        "OK",
        "text/html; charset=utf-8",
        &[("Cache-Control", "no-store"), ("X-Frame-Options", "DENY")],
        html.as_bytes(),
    )
}

pub(crate) fn handle_gpu_api_status(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    if let Err((status, reason, extra_owned, msg)) =
        check_gpu_dashboard_auth(peer, req, base_url, state)
    {
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let body = format!(r#"{{"error":{:?}}}"#, msg);
        return write_http_response(
            stream,
            status,
            reason,
            "application/json",
            &extra_refs,
            body.as_bytes(),
        );
    }

    let probe = probe_nvidia_smi();
    let payload = state.tasks.gpu_dashboard_json(now_unix_ms(), &probe);
    let body = payload.to_json_string();
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Cache-Control", "no-store")],
        body.as_bytes(),
    )
}

pub(crate) fn handle_gpu_api_stop(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    if let Err((status, reason, extra_owned, msg)) =
        check_gpu_dashboard_auth(peer, req, base_url, state)
    {
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let body = format!(r#"{{"error":{:?}}}"#, msg);
        return write_http_response(
            stream,
            status,
            reason,
            "application/json",
            &extra_refs,
            body.as_bytes(),
        );
    }

    if !verify_same_origin_post(req, state.config.public_url.as_deref()) {
        return write_http_response(
            stream,
            403,
            "Forbidden",
            "application/json",
            &[],
            br#"{"error":"cross-origin POST rejected"}"#,
        );
    }

    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[],
                br#"{"error":"invalid UTF-8"}"#,
            );
        }
    };

    let is_json = req
        .headers
        .get("content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(false);

    let (task_id, reason_raw, csrf_tok) = if is_json {
        let Ok(v) = JsonValue::parse(body_str) else {
            return write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[],
                br#"{"error":"invalid JSON"}"#,
            );
        };
        (
            v.get("task_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string(),
            v.get("reason")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string(),
            v.get("csrf_token")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string(),
        )
    } else {
        let form = parse_form_urlencoded(body_str);
        (
            form.get("task_id").cloned().unwrap_or_default(),
            form.get("reason").cloned().unwrap_or_default(),
            form.get("csrf_token").cloned().unwrap_or_default(),
        )
    };

    if !validate_dashboard_csrf(state, &csrf_tok) {
        return write_http_response(
            stream,
            403,
            "Forbidden",
            "application/json",
            &[],
            br#"{"error":"invalid or expired dashboard session token; reload /gpu"}"#,
        );
    }

    if task_id.is_empty() {
        return write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            &[],
            br#"{"error":"missing task_id"}"#,
        );
    }

    let final_reason = if reason_raw.is_empty() {
        "Stopped manually from GPU Dashboard".to_string()
    } else {
        truncate_log_val(&reason_raw, 240)
    };

    match state
        .tasks
        .stop_any_job(&task_id, Some(final_reason.clone()), "dashboard")
    {
        Ok(msg) => {
            audit_log(&format!(
                "gpu_dashboard=stop task_id={} reason={:?}",
                truncate_log_val(&task_id, 64),
                truncate_log_val(&final_reason, 120)
            ));
            let resp = JsonValue::object(vec![
                ("ok", JsonValue::Bool(true)),
                ("message", JsonValue::String(msg)),
                ("reason", JsonValue::String(final_reason)),
            ]);
            write_http_response(
                stream,
                200,
                "OK",
                "application/json",
                &[("Cache-Control", "no-store")],
                resp.to_json_string().as_bytes(),
            )
        }
        Err(err) => {
            let resp = JsonValue::object(vec![
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::String(err)),
            ]);
            write_http_response(
                stream,
                404,
                "Not Found",
                "application/json",
                &[("Cache-Control", "no-store")],
                resp.to_json_string().as_bytes(),
            )
        }
    }
}

fn issue_dashboard_csrf(state: &AppState) -> String {
    let tok = random_hex(16).unwrap_or_else(|_| "local-csrf".to_string());
    let now = now_unix();
    let mut store = state.oauth.lock().unwrap();
    store.csrf_tokens.retain(|_, exp| *exp > now);
    if store.csrf_tokens.len() < crate::config::MAX_PENDING_CSRF_TOKENS {
        // Dashboard page stays open for hours; keep CSRF token valid for 24h
        store.csrf_tokens.insert(tok.clone(), now + 24 * 3600);
    }
    tok
}

fn validate_dashboard_csrf(state: &AppState, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let now = now_unix();
    let mut store = state.oauth.lock().unwrap();
    store.csrf_tokens.retain(|_, exp| *exp > now);
    // Non-destructive check so multiple tasks can be stopped without reloading the page
    store
        .csrf_tokens
        .get(token)
        .map(|&exp| exp > now)
        .unwrap_or(false)
}

fn render_gpu_dashboard_html(csrf_token: &str) -> String {
    let escaped_csrf = html_escape(csrf_token);
    format!(
        r##"<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Localscale GPU Budget &amp; Queue</title>
<style>
  :root {{
    --bg: #0b0e14;
    --panel: #131822;
    --panel-2: #1a2130;
    --border: #263045;
    --text: #e6edf3;
    --muted: #8b9bb4;
    --accent: #4da3ff;
    --green: #2ea043;
    --amber: #d29922;
    --red: #f85149;
    --purple: #a371f7;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 20px;
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.45;
  }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding-bottom: 14px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 18px;
  }}
  h1 {{ font-size: 18px; margin: 0; font-weight: 650; letter-spacing: 0.2px; }}
  .sub {{ color: var(--muted); font-size: 12px; }}
  .hw-strip {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }}
  .pill {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
  }}
  .grid-kpi {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 16px;
  }}
  .kpi-label {{ color: var(--muted); font-size: 12px; margin-bottom: 4px; }}
  .kpi-val {{
    font-size: 22px;
    font-weight: 700;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }}
  .section-title {{
    font-size: 13px;
    font-weight: 600;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    margin: 0 0 12px 0;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .timeline-bar {{
    display: flex;
    width: 100%;
    height: 34px;
    background: #0d111a;
    border: 1px solid var(--border);
    border-radius: 7px;
    overflow: hidden;
    margin-bottom: 10px;
  }}
  .tl-seg {{
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 11px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    padding: 0 8px;
    border-right: 1px solid rgba(0,0,0,0.45);
    transition: width 0.25s ease;
  }}
  .tl-running {{ background: linear-gradient(90deg, #1f6feb, #388bfd); color: #fff; }}
  .tl-over {{ background: linear-gradient(90deg, #b62324, #f85149); color: #fff; }}
  .tl-queued {{ background: var(--panel-2); color: #c9d1d9; }}
  .job-row {{
    border: 1px solid var(--border);
    background: #0f141d;
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 10px;
  }}
  .job-top {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin-bottom: 8px;
  }}
  .job-title {{
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 13px;
    font-weight: 600;
  }}
  .badge {{
    display: inline-block;
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    margin-right: 6px;
  }}
  .b-run {{ background: rgba(56,139,253,0.2); color: #79c0ff; border: 1px solid #1f6feb; }}
  .b-over {{ background: rgba(248,81,73,0.2); color: #ff7b72; border: 1px solid #f85149; }}
  .b-queue {{ background: rgba(163,113,247,0.16); color: #d2a8ff; border: 1px solid #8957e5; }}
  .b-done {{ background: rgba(46,160,67,0.18); color: #56d364; border: 1px solid #2ea043; }}
  .b-stop {{ background: rgba(210,153,34,0.2); color: #e3b341; border: 1px solid #9e6a03; }}
  .b-fail {{ background: rgba(248,81,73,0.18); color: #ffa198; border: 1px solid #da3633; }}
  .prog-track {{
    width: 100%;
    height: 8px;
    background: #1b2230;
    border-radius: 4px;
    overflow: hidden;
    margin: 8px 0;
  }}
  .prog-fill {{ height: 100%; background: var(--accent); transition: width 0.3s ease; }}
  .prog-fill.over {{ background: var(--red); }}
  .meta {{
    color: var(--muted);
    font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    word-break: break-all;
  }}
  .reason-box {{
    margin-top: 6px;
    padding: 6px 9px;
    background: rgba(210,153,34,0.12);
    border-left: 3px solid var(--amber);
    color: #f0c674;
    font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }}
  .btn-stop {{
    background: rgba(248,81,73,0.14);
    color: #ff7b72;
    border: 1px solid #da3633;
    border-radius: 6px;
    padding: 5px 11px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }}
  .btn-stop:hover {{ background: #da3633; color: #fff; }}
  dialog {{
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px;
    width: min(460px, 92vw);
  }}
  dialog::backdrop {{ background: rgba(0,0,0,0.65); }}
  input[type="text"] {{
    width: 100%;
    padding: 8px 10px;
    background: #0b0e14;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 13px;
    margin-top: 6px;
  }}
  .preset-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
  .preset-btn {{
    background: var(--panel-2);
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    cursor: pointer;
  }}
  .preset-btn:hover {{ color: var(--text); border-color: var(--accent); }}
  .dlg-actions {{ display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }}
  .btn-cancel {{
    background: transparent;
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 12px;
    cursor: pointer;
  }}
  .empty {{ color: var(--muted); font-size: 13px; padding: 8px 0; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Localscale Single-GPU Queue &amp; Time Budget</h1>
      <div class="sub" id="updated-at">Connecting...</div>
    </div>
    <div class="hw-strip" id="hw-strip"></div>
  </header>

  <div class="grid-kpi">
    <div class="card" style="margin:0">
      <div class="kpi-label">現在のGPU状態</div>
      <div class="kpi-val" id="kpi-active">-</div>
    </div>
    <div class="card" style="margin:0">
      <div class="kpi-label">キュー待ち合計予定時間</div>
      <div class="kpi-val" id="kpi-queue-eta">0s</div>
    </div>
    <div class="card" style="margin:0">
      <div class="kpi-label">直近1時間のGPU占有</div>
      <div class="kpi-val" id="kpi-1h">0s</div>
    </div>
    <div class="card" style="margin:0">
      <div class="kpi-label">直近24時間のGPU累計</div>
      <div class="kpi-val" id="kpi-24h">0s</div>
    </div>
  </div>

  <div class="card">
    <div class="section-title">
      <span>予定予算タイムライン（実行中 ＋ FIFO待機列）</span>
      <span id="tl-total-label" style="font-family:monospace"></span>
    </div>
    <div class="timeline-bar" id="timeline-bar"></div>
    <div id="active-and-queue-list"></div>
  </div>

  <div class="card">
    <div class="section-title">
      <span>GPUジョブ履歴（予定予算 vs 実測利用時間・停止理由）</span>
    </div>
    <div id="history-list"></div>
  </div>
</div>

<dialog id="stop-dialog">
  <form method="dialog" id="stop-form">
    <div style="font-weight:650;margin-bottom:6px" id="stop-title">ジョブを停止</div>
    <div class="sub" style="margin-bottom:10px">
      ここに入力した停止理由は <code>collect_task</code>（および同期 <code>run_command</code> の返り値）の <code>stop_reason</code> にそのまま記録され、エージェントに伝わります。
    </div>
    <label style="font-size:12px;color:var(--muted)">停止理由</label>
    <input type="text" id="stop-reason-input" placeholder="例: 予算超過のため中断 / 別設定を優先" required>
    <div class="preset-row">
      <button type="button" class="preset-btn" data-r="時間予算超過のためダッシュボードから停止">予算超過</button>
      <button type="button" class="preset-btn" data-r="別スレッドの実験と重複したため停止">重複ジョブ</button>
      <button type="button" class="preset-btn" data-r="ハイパーパラメータ変更のため手動中断">設定変更・やり直し</button>
      <button type="button" class="preset-btn" data-r="優先ジョブにGPUを空けるためキャンセル">優先ジョブへ譲渡</button>
    </div>
    <div class="dlg-actions">
      <button type="button" class="btn-cancel" id="dlg-cancel">キャンセル</button>
      <button type="submit" class="btn-stop" id="dlg-confirm">停止を実行</button>
    </div>
  </form>
</dialog>

<script>
const CSRF_TOKEN = "{escaped_csrf}";
let targetTaskId = null;

function fmtDur(secs) {{
  secs = Math.max(0, Math.round(secs));
  if (secs < 60) return secs + "s";
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  if (m < 60) return s > 0 ? `${{m}}m ${{s}}s` : `${{m}}m`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  return `${{h}}h ${{rm}}m`;
}}

function esc(s) {{
  const d = document.createElement("div");
  d.textContent = s == null ? "" : String(s);
  return d.innerHTML;
}}

const dlg = document.getElementById("stop-dialog");
const reasonInput = document.getElementById("stop-reason-input");

document.querySelectorAll(".preset-btn").forEach(btn => {{
  btn.addEventListener("click", () => {{
    reasonInput.value = btn.getAttribute("data-r");
    reasonInput.focus();
  }});
}});

document.getElementById("dlg-cancel").addEventListener("click", () => dlg.close());

window.openStopModal = function(taskId, label, isQueued) {{
  targetTaskId = taskId;
  document.getElementById("stop-title").textContent =
    (isQueued ? "待機中ジョブを取り消し: " : "実行中GPUジョブを停止: ") + taskId + " (" + label + ")";
  reasonInput.value = isQueued
    ? "ダッシュボードからGPUキュー待機をキャンセル"
    : "ダッシュボードから手動停止";
  dlg.showModal();
  reasonInput.select();
}};

document.getElementById("stop-form").addEventListener("submit", async (ev) => {{
  ev.preventDefault();
  if (!targetTaskId) return;
  const reason = reasonInput.value.trim() || "Stopped from GPU Dashboard";
  const btn = document.getElementById("dlg-confirm");
  btn.disabled = true;
  try {{
    const res = await fetch("/gpu/api/stop", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json" }},
      body: JSON.stringify({{ task_id: targetTaskId, reason, csrf_token: CSRF_TOKEN }})
    }});
    const data = await res.json();
    if (!res.ok || !data.ok) {{
      alert("停止に失敗しました: " + (data.error || res.statusText));
    }}
  }} catch (e) {{
    alert("通信エラー: " + e);
  }} finally {{
    btn.disabled = false;
    dlg.close();
    refresh();
  }}
}});

async function refresh() {{
  try {{
    const res = await fetch("/gpu/api/status", {{ cache: "no-store" }});
    if (!res.ok) return;
    const d = await res.json();
    render(d);
  }} catch (_) {{}}
}}

function render(d) {{
  document.getElementById("updated-at").textContent =
    "自動更新 (2s) · 最終取得 " + new Date(d.now_unix_ms).toLocaleTimeString();

  const hw = document.getElementById("hw-strip");
  if (d.hw && d.hw.available) {{
    hw.innerHTML =
      `<span class="pill">${{esc(d.hw.name)}}</span>` +
      `<span class="pill">VRAM ${{d.hw.mem_used_mib}} / ${{d.hw.mem_total_mib}} MiB</span>` +
      `<span class="pill">Util ${{d.hw.util_pct}}%</span>` +
      `<span class="pill">${{esc(d.hw.power_w)}} W · ${{d.hw.temp_c}}°C</span>`;
  }} else {{
    hw.innerHTML = `<span class="pill">GPU Hardware Probe N/A</span>`;
  }}

  const active = d.active;
  const queue = d.queued || [];
  const history = d.history || [];

  let remActive = 0;
  if (active) {{
    const el = active.elapsed_ms / 1000;
    remActive = Math.max(0, active.budget_secs - el);
    document.getElementById("kpi-active").textContent =
      `${{active.id}} (${{fmtDur(el)}} / ${{fmtDur(active.budget_secs)}})`;
  }} else {{
    document.getElementById("kpi-active").textContent = "IDLE (空き)";
  }}

  const queueBudget = queue.reduce((a, q) => a + (q.budget_secs || 0), 0);
  const totalDrain = remActive + queueBudget;
  document.getElementById("kpi-queue-eta").textContent =
    queue.length > 0 ? `${{queue.length}}件 (${{fmtDur(totalDrain)}})` : "0件 (待ちなし)";
  document.getElementById("kpi-1h").textContent = fmtDur(d.used_last_1h_secs || 0);
  document.getElementById("kpi-24h").textContent = fmtDur(d.used_last_24h_secs || 0);

  // Timeline bar
  const tl = document.getElementById("timeline-bar");
  const segments = [];
  if (active) {{
    const el = active.elapsed_ms / 1000;
    const span = Math.max(el, active.budget_secs, 1);
    const over = el > active.budget_secs;
    segments.push({{
      cls: over ? "tl-seg tl-over" : "tl-seg tl-running",
      weight: span,
      text: `▶ ${{active.id}}: ${{active.label}} (${{fmtDur(el)}}/${{fmtDur(active.budget_secs)}})`
    }});
  }}
  queue.forEach((q, idx) => {{
    segments.push({{
      cls: "tl-seg tl-queued",
      weight: Math.max(q.budget_secs, 1),
      text: `#${{idx + 1}} ${{q.id}}: ${{q.label}} (${{fmtDur(q.budget_secs)}})`
    }});
  }});

  if (segments.length === 0) {{
    tl.innerHTML = `<div class="tl-seg" style="width:100%;color:var(--muted)">現在実行中・待機中のGPUジョブはありません</div>`;
    document.getElementById("tl-total-label").textContent = "";
  }} else {{
    const totalW = segments.reduce((a, s) => a + s.weight, 0);
    document.getElementById("tl-total-label").textContent =
      "完了見込みまで残り 約 " + fmtDur(totalDrain);
    tl.innerHTML = segments.map(s => {{
      const pct = Math.max(6, (s.weight / totalW) * 100);
      return `<div class="${{s.cls}}" style="width:${{pct}}%" title="${{esc(s.text)}}">${{esc(s.text)}}</div>`;
    }}).join("");
  }}

  // Active & Queue cards
  const aq = document.getElementById("active-and-queue-list");
  let aqHtml = "";
  if (active) {{
    const el = active.elapsed_ms / 1000;
    const over = el > active.budget_secs;
    const pct = Math.min(100, (el / Math.max(1, active.budget_secs)) * 100);
    const badge = over
      ? `<span class="badge b-over">OVER BUDGET +${{fmtDur(el - active.budget_secs)}}</span>`
      : `<span class="badge b-run">RUNNING (${{active.mode}})</span>`;
    aqHtml += `
      <div class="job-row">
        <div class="job-top">
          <div>${{badge}}<span class="job-title">${{esc(active.id)}} · ${{esc(active.label)}}</span></div>
          <button class="btn-stop" onclick='openStopModal(${{JSON.stringify(active.id)}}, ${{JSON.stringify(active.label)}}, false)'>停止 (理由を記録)</button>
        </div>
        <div class="prog-track"><div class="prog-fill ${{over ? "over" : ""}}" style="width:${{pct}}%"></div></div>
        <div class="meta">
          経過: <b>${{fmtDur(el)}}</b> / 予定予算: <b>${{fmtDur(active.budget_secs)}}</b>
          ${{active.auto_detected ? "(自動検知)" : "(明示指定)"}}
          · pid=${{active.pid}} · cwd=${{esc(active.cwd)}}
        </div>
        <div class="meta" style="margin-top:4px">cmd: ${{esc(active.command)}}</div>
      </div>`;
  }}

  let cumWait = remActive;
  queue.forEach((q, idx) => {{
    const waitSec = cumWait;
    cumWait += q.budget_secs;
    const waitedSoFar = q.queued_elapsed_ms / 1000;
    aqHtml += `
      <div class="job-row">
        <div class="job-top">
          <div>
            <span class="badge b-queue">QUEUED #${{idx + 1}} (${{q.mode}})</span>
            <span class="job-title">${{esc(q.id)}} · ${{esc(q.label)}}</span>
          </div>
          <button class="btn-stop" onclick='openStopModal(${{JSON.stringify(q.id)}}, ${{JSON.stringify(q.label)}}, true)'>待機キャンセル</button>
        </div>
        <div class="meta">
          予定予算: <b>${{fmtDur(q.budget_secs)}}</b> · 開始見込み: あと約 <b>${{fmtDur(waitSec)}}</b> (現在 ${{fmtDur(waitedSoFar)}} 待機中) · cwd=${{esc(q.cwd)}}
        </div>
        <div class="meta" style="margin-top:4px">cmd: ${{esc(q.command)}}</div>
      </div>`;
  }});

  if (!aqHtml) {{
    aqHtml = `<div class="empty">アクティブなGPUジョブはありません。</div>`;
  }}
  aq.innerHTML = aqHtml;

  // History
  const hl = document.getElementById("history-list");
  if (history.length === 0) {{
    hl.innerHTML = `<div class="empty">まだ完了・停止したGPUジョブの履歴はありません。</div>`;
  }} else {{
    const maxRef = Math.max(60, ...history.map(h => Math.max(h.actual_secs || 0, h.budget_secs || 0)));
    hl.innerHTML = history.map(h => {{
      let bCls = "b-done";
      if (h.status.startsWith("stopped")) bCls = "b-stop";
      else if (h.status !== "exited(0)") bCls = "b-fail";
      const actPct = Math.min(100, ((h.actual_secs || 0) / maxRef) * 100);
      const budPct = Math.min(100, ((h.budget_secs || 0) / maxRef) * 100);
      const finishedTime = h.finished_unix_ms ? new Date(h.finished_unix_ms).toLocaleTimeString() : "-";
      return `
        <div class="job-row">
          <div class="job-top">
            <div>
              <span class="badge ${{bCls}}">${{esc(h.status)}}</span>
              <span class="job-title">${{esc(h.id)}} · ${{esc(h.label)}}</span>
            </div>
            <div class="meta">完了 ${{finishedTime}} · 実測 <b>${{fmtDur(h.actual_secs)}}</b> / 予算 ${{fmtDur(h.budget_secs)}}</div>
          </div>
          <div style="position:relative;height:8px;background:#1b2230;border-radius:4px;overflow:hidden;margin:6px 0">
            <div style="position:absolute;left:0;top:0;bottom:0;width:${{budPct}}%;background:rgba(255,255,255,0.12)"></div>
            <div style="position:absolute;left:0;top:0;bottom:0;width:${{actPct}}%;background:${{bCls === 'b-stop' ? 'var(--amber)' : (bCls === 'b-fail' ? 'var(--red)' : 'var(--green)')}}"></div>
          </div>
          <div class="meta">cwd=${{esc(h.cwd)}} · キュー待機=${{fmtDur((h.waited_ms || 0) / 1000)}} · cmd: ${{esc(h.command)}}</div>
          ${{h.stop_reason ? `<div class="reason-box">停止理由 (stop_reason): ${{esc(h.stop_reason)}}</div>` : ""}}
        </div>`;
    }}).join("");
  }}
}}

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>"##
    )
}
