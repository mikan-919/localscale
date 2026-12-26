//! # localscale — Zero-Dependency Rust MCP Server with Built-in Tailscale (OAuth 2.1)
//!
//! 外部クレートを一切使わず（Rust `std` のみ）、Tailscale 経由で Gemini などの
//! クラウドエージェントから安全にローカルのファイル操作・コマンド実行を行える
//! Streamable HTTP MCP サーバーです。
//!
//! 起動時に `tailscale funnel`（または `tailscale serve`）を自動で立ち上げ、
//! 終了時（Ctrl-C / SIGTERM）にクリーンに停止するため、単一コマンドで完結します。
//!
//! MCP 標準の OAuth 2.1 認可フローを単一バイナリ内に自己完結実装しています:
//! - Protected Resource Metadata (RFC 9728): `/.well-known/oauth-protected-resource`
//! - Authorization Server Metadata (RFC 8414): `/.well-known/oauth-authorization-server`
//! - Dynamic Client Registration (RFC 7591): `POST /oauth/register`
//! - Authorization Code + PKCE S256 (OAuth 2.1 / RFC 7636): `GET/POST /oauth/authorize`, `POST /oauth/token`
//! - Resource Indicators (RFC 8707) & Issuer Identification (RFC 9207)

#![forbid(unsafe_code)]

mod anatomy;
mod anatomy_ui;
mod cli;
mod codemode;
mod config;
mod crypto;
mod git;
mod git_space;
mod gpu;
mod http;
mod impact;
mod index;
mod instructions;
mod json;
mod logging;
mod mcp;
mod mtp;
mod mtp_graft;
mod oauth;
mod ownership;
mod pack;
mod symbols;
mod tailscale;
mod tasks;
mod tools;
mod tx;
mod tx_engine;
mod unsat;

use std::io::{self, BufReader, IsTerminal};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::anatomy::{
    handle_anatomy_api_graph, handle_anatomy_api_impact, handle_anatomy_api_repos,
    handle_anatomy_get,
};
use crate::config::{
    DEFAULT_SCOPE, KEEPALIVE_IDLE_TIMEOUT_SECS, MAX_CONCURRENT_CONNECTIONS, MAX_KEEPALIVE_REQUESTS,
    MAX_SSE_STREAMS, SERVER_NAME, SERVER_VERSION, SecretSource, TailscaleMode, parse_args,
    print_usage,
};
use crate::gpu::{handle_gpu_api_status, handle_gpu_api_stop, handle_gpu_dashboard_get};
use crate::http::{
    ConnectionSlot, HttpConn, HttpReadError, HttpRequest, SseWriter, infer_base_url,
    is_allowed_host, read_http_request_buf, write_http_close_response, write_http_response,
};
use crate::json::{JsonValue, json_escape};
use crate::logging::{audit_log, security_log, truncate_log_val};
use crate::mcp::{
    McpSessionHub, dispatch_json_rpc_payload_with_hub, json_rpc_error, payload_contains_initialize,
    payload_expects_response, payload_has_progress_token,
};
use crate::mtp_graft::{handle_mtp_bitmask_bin, handle_mtp_graft_bin};
use crate::oauth::{
    AppState, AuthRateLimiter, OAuthStore, check_mcp_auth, handle_auth_server_metadata,
    handle_oauth_authorize_get, handle_oauth_authorize_post, handle_oauth_register,
    handle_oauth_token, handle_protected_resource_metadata, sanitize_www_auth_base_url,
};
use crate::tailscale::{
    SHUTDOWN_REQUESTED, TailscaleGuard, format_tailscale_public_url, inspect_tailscale_status,
    install_signal_handlers,
};
use crate::tasks::TaskManager;

/// CLI / daemon entry point for the `localscale` binary (`--stdio`, direct subcommands, or Streamable HTTP + Tailscale).
pub fn run_from_env() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(res) = cli::try_run_cli_subcommand(&raw_args) {
        match res {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
    }

    let mut config = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            print_usage();
            std::process::exit(2);
        }
    };

    if crate::config::is_stdio_flag_present(&raw_args) {
        let tasks_dir = config.state_dir.as_ref().map(|d| d.join("tasks"));
        let (tasks, _, _) = match TaskManager::new(tasks_dir, config.kill_tasks_on_exit) {
            Ok(res) => res,
            Err(e) => {
                eprintln!(
                    "[warn] failed to initialize persistent task dir ({e}); using in-memory tasks"
                );
                (Arc::new(TaskManager::default()), 0, 0)
            }
        };
        if let Err(err) = cli::run_stdio_mcp_server(&Arc::new(config), &tasks) {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if config.tailscale_mode != TailscaleMode::Off {
        match inspect_tailscale_status(&config.tailscale_bin) {
            Ok(info) => {
                if config.public_url.is_none() {
                    config.public_url = Some(format_tailscale_public_url(
                        &info.dns_name,
                        config.tailscale_https_port,
                    ));
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }

    let listener = match TcpListener::bind(&config.bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: failed to bind {}: {e}", config.bind);
            std::process::exit(1);
        }
    };
    let local_addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: failed to read local_addr: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("error: failed to set listener non-blocking: {e}");
        std::process::exit(1);
    }

    install_signal_handlers();

    let mut tailscale_guard = match TailscaleGuard::start(&config, local_addr) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    eprintln!("[{SERVER_NAME} v{SERVER_VERSION}] listening on http://{local_addr}/mcp");
    eprintln!("  gpu dashboard  : http://{local_addr}/gpu");
    if let Some(ref pub_url) = config.public_url {
        eprintln!("  mcp endpoint   : {pub_url}/mcp");
    } else {
        eprintln!("  public url     : (auto-detect from Host / X-Forwarded-Proto)");
    }
    eprintln!(
        "  tailscale      : {}",
        match (config.tailscale_mode, config.tailscale_bg) {
            (TailscaleMode::Off, _) => "off (manual / local only)".to_string(),
            (mode, false) => format!("{} (managed foreground; Ctrl-C stops both)", mode.as_str()),
            (mode, true) => format!("{} (background --bg)", mode.as_str()),
        }
    );

    let oauth_state_path = config
        .state_dir
        .as_ref()
        .map(|d| d.join("oauth_state.json"));
    let initial_oauth = match oauth_state_path.as_deref() {
        Some(p) => match OAuthStore::load_from_file(p) {
            Ok(store) => store,
            Err(e) => {
                eprintln!("[warn] failed to load OAuth state ({e}); starting fresh");
                OAuthStore::default()
            }
        },
        None => OAuthStore::default(),
    };
    let restored_clients = initial_oauth.clients.len();
    let restored_tokens = initial_oauth.access_tokens.len();
    let restored_refresh = initial_oauth.refresh_tokens.len();

    let tasks_dir = config.state_dir.as_ref().map(|d| d.join("tasks"));
    let (tasks, restored_tasks_total, restored_tasks_running) =
        match TaskManager::new(tasks_dir.clone(), config.kill_tasks_on_exit) {
            Ok(res) => res,
            Err(e) => {
                eprintln!(
                    "[warn] failed to initialize persistent task dir ({e}); using in-memory tasks"
                );
                (Arc::new(TaskManager::default()), 0, 0)
            }
        };

    let mounts = config.effective_mounts();
    if mounts.len() == 1 && !config.is_virtual_multi_root() {
        let m = &mounts[0];
        eprintln!(
            "  workspace root : {} ({})",
            m.path.display(),
            if m.read_only {
                "read-only"
            } else {
                "read-write"
            }
        );
    } else {
        eprintln!(
            "  workspace mode : {}",
            if config.is_virtual_multi_root() {
                "virtual multi-root"
            } else {
                "single-root with sub-mount overlays"
            }
        );
        for m in &mounts {
            eprintln!(
                "    mount {:8}: {} ({})",
                m.name,
                m.path.display(),
                if m.read_only { "ro" } else { "rw" }
            );
        }
    }

    eprintln!("  oauth 2.1      : enabled (RFC 9728 / RFC 8414 / RFC 7591 / PKCE S256)");
    if let Some(p) = crate::instructions::resolve_global_instructions_path(&config) {
        eprintln!("  instructions   : {}", p.display());
    }
    if config.require_lease {
        eprintln!("  ownership      : strict (--require-lease)");
    }
    match &config.secret_source {
        SecretSource::CliOrEnv => {
            eprintln!("  passphrase     : (configured via --secret / env)");
        }
        SecretSource::LoadedFromFile(p) => {
            eprintln!("  passphrase     : loaded from {}", p.display());
        }
        SecretSource::GeneratedAndSaved(p) => {
            if io::stderr().is_terminal() {
                eprintln!(
                    "  passphrase     : {} (generated & saved to {})",
                    config.secret,
                    p.display()
                );
            } else {
                eprintln!(
                    "  passphrase     : secret saved to {} (mode 0600); omitted from non-TTY logs",
                    p.display()
                );
            }
        }
        SecretSource::GeneratedEphemeral => {
            eprintln!(
                "  passphrase     : {} (ephemeral; not saved)",
                config.secret
            );
        }
    }
    if let Some(ref p) = oauth_state_path {
        eprintln!(
            "  oauth state    : {} (restored {} client(s), {} access, {} refresh token(s))",
            p.display(),
            restored_clients,
            restored_tokens,
            restored_refresh
        );
    } else {
        eprintln!("  oauth state    : ephemeral (in-memory only)");
    }
    if let Some(ref td) = tasks_dir {
        eprintln!(
            "  task state     : {} (restored {} task(s), {} running; {})",
            td.display(),
            restored_tasks_total,
            restored_tasks_running,
            if config.kill_tasks_on_exit {
                "kill on exit"
            } else {
                "detached on exit"
            }
        );
    } else {
        eprintln!("  task state     : ephemeral (in-memory; terminated on exit)");
    }
    if config.allow_static_bearer {
        eprintln!("  static bearer  : enabled (--allow-static-bearer)");
    }
    if !config.allow_ts_users.is_empty() {
        eprintln!("  tailscale users: {}", config.allow_ts_users.join(", "));
    }
    eprintln!(
        "  run_command    : {}",
        if config.allow_exec {
            format!(
                "enabled (default {}s, max {}s)",
                config.default_timeout_secs, config.max_timeout_secs
            )
        } else {
            "disabled (--no-exec)".to_string()
        }
    );

    let state = Arc::new(AppState {
        config,
        oauth: Mutex::new(initial_oauth),
        oauth_state_path,
        rate_limiter: Mutex::new(AuthRateLimiter::default()),
        active_conns: AtomicUsize::new(0),
        tasks,
        mcp_hub: Arc::new(McpSessionHub::default()),
    });

    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        if let Some(guard) = tailscale_guard.as_mut()
            && let Some(err_msg) = guard.check_exited()
        {
            eprintln!("[error] {err_msg}");
            std::process::exit(1);
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                if state.active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNECTIONS {
                    security_log("rejected 503: max concurrent connections reached");
                    let _ = write_http_close_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "application/json",
                        &[("Retry-After", "5")],
                        br#"{"error":"server busy"}"#,
                    );
                    continue;
                }
                let st = Arc::clone(&state);
                thread::spawn(move || {
                    let Some(_slot) =
                        ConnectionSlot::try_acquire(&st.active_conns, MAX_CONCURRENT_CONNECTIONS)
                    else {
                        let _ = write_http_close_response(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "application/json",
                            &[("Retry-After", "5")],
                            br#"{"error":"server busy"}"#,
                        );
                        return;
                    };
                    if let Err(e) = handle_connection(stream, &st) {
                        eprintln!("[warn] connection error: {e}");
                    }
                });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("[warn] accept error: {e}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    eprintln!("[{SERVER_NAME}] shutting down...");
    state.mcp_hub.cv.notify_all();
    state.tasks.shutdown_all();
    if let Some(mut guard) = tailscale_guard {
        guard.shutdown();
    }
}

fn handle_connection(mut write_stream: TcpStream, state: &AppState) -> io::Result<()> {
    let peer_addr = write_stream.peer_addr().ok();
    let read_stream = write_stream.try_clone()?;
    let _ = read_stream.set_read_timeout(Some(Duration::from_secs(30)));
    let write_timeout_secs = state.config.max_timeout_secs.saturating_add(30).max(60);
    let _ = write_stream.set_write_timeout(Some(Duration::from_secs(write_timeout_secs)));

    let mut reader = BufReader::new(read_stream);
    let mut requests_served = 0usize;

    loop {
        if requests_served > 0 {
            if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
                return Ok(());
            }
            let _ = reader
                .get_ref()
                .set_read_timeout(Some(Duration::from_secs(KEEPALIVE_IDLE_TIMEOUT_SECS)));
        }

        let req = match read_http_request_buf(&mut reader) {
            Ok(Some(r)) => r,
            Ok(None) | Err(HttpReadError::IdleTimeout) => return Ok(()),
            Err(HttpReadError::HeadersTooLarge) => {
                return write_http_close_response(
                    &mut write_stream,
                    431,
                    "Request Header Fields Too Large",
                    "application/json",
                    &[],
                    br#"{"error":"request header fields too large"}"#,
                );
            }
            Err(HttpReadError::PayloadTooLarge) => {
                return write_http_close_response(
                    &mut write_stream,
                    413,
                    "Payload Too Large",
                    "application/json",
                    &[],
                    br#"{"error":"payload too large"}"#,
                );
            }
            Err(HttpReadError::BadRequest(msg)) => {
                let body = format!(r#"{{"error":{}}}"#, json_escape(&msg));
                return write_http_close_response(
                    &mut write_stream,
                    400,
                    "Bad Request",
                    "application/json",
                    &[],
                    body.as_bytes(),
                );
            }
            Err(HttpReadError::Io(e)) => return Err(e),
        };

        requests_served += 1;
        let keep_alive = req.wants_keep_alive()
            && requests_served < MAX_KEEPALIVE_REQUESTS
            && !SHUTDOWN_REQUESTED.load(Ordering::Relaxed);

        let mut conn = HttpConn {
            writer: &mut write_stream,
            keep_alive,
        };
        handle_single_request(&mut conn, peer_addr, &req, state)?;
        if !conn.keep_alive {
            let _ = write_stream.shutdown(std::net::Shutdown::Write);
            return Ok(());
        }
    }
}

fn handle_single_request(
    stream: &mut HttpConn<'_>,
    peer_addr: Option<SocketAddr>,
    req: &HttpRequest,
    state: &AppState,
) -> io::Result<()> {
    // Host header validation against DNS rebinding
    let Some(host) = req
        .headers
        .get("host")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        security_log(&format!(
            "rejected 400 missing Host header path={}",
            truncate_log_val(&req.path, 80)
        ));
        return write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            &[],
            br#"{"error":"missing Host header"}"#,
        );
    };
    if !is_allowed_host(host, state.config.public_url.as_deref()) {
        security_log(&format!(
            "rejected 403 host={:?} path={}",
            truncate_log_val(host, 80),
            truncate_log_val(&req.path, 80)
        ));
        return write_http_response(
            stream,
            403,
            "Forbidden",
            "application/json",
            &[],
            br#"{"error":"forbidden host header"}"#,
        );
    }

    let trust_forwarded = peer_addr.is_some_and(|p| p.ip().is_loopback());
    if trust_forwarded
        && let Some(xfh) = req
            .headers
            .get("x-forwarded-host")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        && !is_allowed_host(xfh, state.config.public_url.as_deref())
    {
        security_log(&format!(
            "rejected 403 x-forwarded-host={:?} path={}",
            truncate_log_val(xfh, 80),
            truncate_log_val(&req.path, 80)
        ));
        return write_http_response(
            stream,
            403,
            "Forbidden",
            "application/json",
            &[],
            br#"{"error":"forbidden x-forwarded-host header"}"#,
        );
    }

    // CORS preflight
    if req.method == "OPTIONS" {
        return write_http_response(
            stream,
            204,
            "No Content",
            "text/plain",
            &[
                ("Allow", "GET, POST, DELETE, OPTIONS"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS"),
                (
                    "Access-Control-Allow-Headers",
                    "Content-Type, Authorization, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID",
                ),
                ("Access-Control-Expose-Headers", "Mcp-Session-Id"),
            ],
            b"",
        );
    }

    let base_url = infer_base_url(
        peer_addr,
        req,
        state.config.public_url.as_deref(),
        &state.config.bind,
    );

    // Health check
    if req.method == "GET" && req.path == "/health" {
        return write_http_response(
            stream,
            200,
            "OK",
            "application/json",
            &[],
            br#"{"status":"ok"}"#,
        );
    }

    // ------------------------------------------------------------------------
    // OAuth 2.1 Discovery & Endpoints
    // ------------------------------------------------------------------------
    if req.method == "GET"
        && (req.path == "/.well-known/oauth-protected-resource"
            || req.path == "/.well-known/oauth-protected-resource/mcp")
    {
        return handle_protected_resource_metadata(stream, &base_url);
    }

    if req.method == "GET"
        && (req.path == "/.well-known/oauth-authorization-server"
            || req.path == "/.well-known/oauth-authorization-server/mcp"
            || req.path == "/.well-known/openid-configuration")
    {
        return handle_auth_server_metadata(stream, &base_url);
    }

    if req.path == "/oauth/register" {
        if req.method != "POST" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "POST, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_oauth_register(stream, peer_addr, req, state);
    }

    if req.path == "/oauth/authorize" {
        return match req.method.as_str() {
            "GET" => handle_oauth_authorize_get(stream, peer_addr, req, &base_url, state),
            "POST" => handle_oauth_authorize_post(stream, peer_addr, req, &base_url, state),
            _ => write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, POST, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            ),
        };
    }

    if req.path == "/oauth/token" {
        if req.method != "POST" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "POST, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_oauth_token(stream, peer_addr, req, &base_url, state);
    }

    // ------------------------------------------------------------------------
    // Single-GPU Queue & Time Budget Dashboard (/gpu, /gpu/api/status, /gpu/api/stop)
    // ------------------------------------------------------------------------
    if req.path == "/gpu" || req.path == "/gpu/" {
        if req.method != "GET" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_gpu_dashboard_get(stream, peer_addr, req, &base_url, state);
    }

    if req.path == "/gpu/api/status" {
        if req.method != "GET" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_gpu_api_status(stream, peer_addr, req, &base_url, state);
    }

    if req.path == "/gpu/api/stop" {
        if req.method != "POST" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "POST, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_gpu_api_stop(stream, peer_addr, req, &base_url, state);
    }

    // ------------------------------------------------------------------------
    // Zero-Dependency Codebase Blueprint Dashboard (/anatomy, /api/anatomy/*)
    // ------------------------------------------------------------------------
    if req.path == "/anatomy" || req.path == "/anatomy/" {
        if req.method != "GET" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_anatomy_get(stream, peer_addr, req, &base_url, state);
    }

    if req.path == "/api/anatomy/repos" {
        if req.method != "GET" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_anatomy_api_repos(stream, peer_addr, req, &base_url, state);
    }

    if req.path == "/api/anatomy/graph" {
        if req.method != "GET" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_anatomy_api_graph(stream, peer_addr, req, &base_url, state);
    }

    if req.path == "/api/anatomy/impact" {
        if req.method != "GET" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_anatomy_api_impact(stream, peer_addr, req, &base_url, state);
    }

    // ------------------------------------------------------------------------
    // Zero-JSON Binary Mask & Graft HTTP IPC (/mtp/bitmask.bin, /mtp/graft.bin)
    // ------------------------------------------------------------------------
    if req.path == "/mtp/bitmask.bin" {
        if req.method != "GET" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "GET, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_mtp_bitmask_bin(stream, peer_addr, req, &base_url, state);
    }

    if req.path == "/mtp/graft.bin" {
        if req.method != "POST" {
            return write_http_response(
                stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "POST, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_mtp_graft_bin(stream, peer_addr, req, &base_url, state);
    }

    // ------------------------------------------------------------------------
    // MCP Endpoint (/mcp or /)
    // ------------------------------------------------------------------------
    if req.path != "/mcp" && req.path != "/" {
        return write_http_response(
            stream,
            404,
            "Not Found",
            "application/json",
            &[],
            br#"{"error":"not found; use POST /mcp"}"#,
        );
    }

    // Authenticate before processing MCP methods
    if let Err((status, reason, msg)) = check_mcp_auth(peer_addr, &req.headers, &base_url, state) {
        security_log(&format!(
            "rejected {status} method={} path={} reason={msg:?}",
            req.method,
            truncate_log_val(&req.path, 80)
        ));
        let body = format!(r#"{{"error":{}}}"#, json_escape(msg));
        let safe_base_url = sanitize_www_auth_base_url(&base_url);
        let www_auth = format!(
            r#"Bearer resource_metadata="{safe_base_url}/.well-known/oauth-protected-resource/mcp", scope="{DEFAULT_SCOPE}""#
        );
        let extra = if status == 401 {
            vec![("WWW-Authenticate", www_auth.as_str())]
        } else {
            vec![]
        };
        return write_http_response(
            stream,
            status,
            reason,
            "application/json",
            &extra,
            body.as_bytes(),
        );
    }

    let req_session_id = req
        .headers
        .get("mcp-session-id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    match req.method.as_str() {
        "DELETE" => handle_mcp_delete(stream, req_session_id, state),
        "GET" => handle_mcp_sse_get(stream, req, req_session_id, state),
        "POST" => handle_mcp_post(stream, req, req_session_id, state),
        _ => write_http_response(
            stream,
            405,
            "Method Not Allowed",
            "application/json",
            &[("Allow", "GET, POST, DELETE, OPTIONS")],
            br#"{"error":"method not allowed; use GET, POST, or DELETE /mcp"}"#,
        ),
    }
}

fn handle_mcp_delete(
    stream: &mut HttpConn<'_>,
    req_session_id: Option<&str>,
    state: &AppState,
) -> io::Result<()> {
    let Some(sid) = req_session_id else {
        return write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            &[],
            br#"{"error":"missing Mcp-Session-Id header"}"#,
        );
    };
    if state.mcp_hub.is_terminated(sid) {
        return write_http_response(
            stream,
            404,
            "Not Found",
            "application/json",
            &[],
            br#"{"error":"session not found"}"#,
        );
    }
    state.mcp_hub.terminate_session(sid, &state.tasks);
    audit_log(&format!(
        "mcp_session=terminated sid={}",
        truncate_log_val(sid, 64)
    ));
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[],
        br#"{"status":"terminated"}"#,
    )
}

fn handle_mcp_sse_get(
    stream: &mut HttpConn<'_>,
    req: &HttpRequest,
    req_session_id: Option<&str>,
    state: &AppState,
) -> io::Result<()> {
    let accepts_sse = req
        .headers
        .get("accept")
        .map(|a| a.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    if !accepts_sse {
        return write_http_response(
            stream,
            405,
            "Method Not Allowed",
            "application/json",
            &[("Allow", "GET, POST, DELETE, OPTIONS")],
            br#"{"error":"GET /mcp requires Accept: text/event-stream"}"#,
        );
    }

    if let Some(sid) = req_session_id {
        if state.mcp_hub.is_terminated(sid) {
            return write_http_response(
                stream,
                404,
                "Not Found",
                "application/json",
                &[],
                br#"{"error":"session terminated"}"#,
            );
        }
        state.mcp_hub.touch_session(sid);
    }

    let Some(_sse_slot) =
        ConnectionSlot::try_acquire(&state.mcp_hub.active_sse_streams, MAX_SSE_STREAMS)
    else {
        return write_http_response(
            stream,
            503,
            "Service Unavailable",
            "application/json",
            &[("Retry-After", "5")],
            br#"{"error":"too many concurrent SSE streams"}"#,
        );
    };

    stream.keep_alive = false;
    let extra: Vec<(&str, &str)> = match req_session_id {
        Some(sid) => vec![("Mcp-Session-Id", sid)],
        None => vec![],
    };
    let mut sse = SseWriter::start(stream, &extra)?;
    sse.send_comment("stream opened")?;

    let mut last_ping = Instant::now();
    while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
        match state.mcp_hub.drain_session_notifications(req_session_id) {
            None => break,
            Some(notifs) => {
                for notif in notifs {
                    if sse.send_message(&notif.to_json_string()).is_err() {
                        return Ok(());
                    }
                    last_ping = Instant::now();
                }
            }
        }
        if last_ping.elapsed() >= Duration::from_secs(KEEPALIVE_IDLE_TIMEOUT_SECS) {
            if sse.send_comment("keepalive").is_err() {
                return Ok(());
            }
            last_ping = Instant::now();
        }
        state.mcp_hub.wait_for_session_activity(1000);
    }

    let _ = sse.finish();
    Ok(())
}

fn handle_mcp_post(
    stream: &mut HttpConn<'_>,
    req: &HttpRequest,
    req_session_id: Option<&str>,
    state: &AppState,
) -> io::Result<()> {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[],
                br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Invalid UTF-8"}}"#,
            );
        }
    };

    let parsed = match JsonValue::parse(body_str) {
        Ok(v) => v,
        Err(e) => {
            let err_resp = json_rpc_error(JsonValue::Null, -32700, &format!("Parse error: {e}"));
            return write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[],
                err_resp.to_json_string().as_bytes(),
            );
        }
    };

    let is_init = payload_contains_initialize(&parsed);
    if let Some(sid) = req_session_id {
        if !is_init && state.mcp_hub.is_terminated(sid) {
            return write_http_response(
                stream,
                404,
                "Not Found",
                "application/json",
                &[],
                br#"{"error":"session terminated"}"#,
            );
        }
        if !state.mcp_hub.is_terminated(sid) {
            state.mcp_hub.touch_session(sid);
        }
    }

    let created_sid = if is_init {
        state.mcp_hub.create_session().ok()
    } else {
        None
    };
    let active_sid = created_sid.as_deref().or(req_session_id);
    let extra_headers: Vec<(&str, &str)> = match active_sid {
        Some(sid) => vec![("Mcp-Session-Id", sid)],
        None => vec![],
    };

    // Pure notifications (e.g. notifications/initialized, notifications/cancelled) return 202
    if !payload_expects_response(&parsed) {
        let mut noop = |_notif: JsonValue| {};
        let _ = dispatch_json_rpc_payload_with_hub(
            &parsed,
            &state.config,
            &state.tasks,
            &state.mcp_hub,
            active_sid,
            &mut noop,
        );
        return write_http_response(stream, 202, "Accepted", "text/plain", &extra_headers, b"");
    }

    let (accept_sse, accept_json) = match req.headers.get("accept") {
        Some(a) => {
            let low = a.to_ascii_lowercase();
            let sse = low.contains("text/event-stream");
            let json = low.contains("application/json") || low.contains("*/*");
            (sse, json)
        }
        None => (false, true),
    };
    let stream_sse =
        (accept_sse && !accept_json) || (accept_sse && payload_has_progress_token(&parsed));

    if stream_sse {
        let mut sse = SseWriter::start(stream, &extra_headers)?;
        let mut stream_err: Option<io::Error> = None;
        let resp_opt = {
            let mut emit = |notif: JsonValue| {
                if stream_err.is_none()
                    && let Err(e) = sse.send_message(&notif.to_json_string())
                {
                    stream_err = Some(e);
                }
            };
            dispatch_json_rpc_payload_with_hub(
                &parsed,
                &state.config,
                &state.tasks,
                &state.mcp_hub,
                active_sid,
                &mut emit,
            )
        };
        if let Some(e) = stream_err {
            return Err(e);
        }
        if let Some(resp_json) = resp_opt {
            match &resp_json {
                JsonValue::Array(items) => {
                    for item in items {
                        sse.send_message(&item.to_json_string())?;
                    }
                }
                other => {
                    sse.send_message(&other.to_json_string())?;
                }
            }
        }
        return sse.finish();
    }

    let mut emit_to_session = |notif: JsonValue| {
        if let Some(sid) = active_sid {
            state.mcp_hub.push_session_notification(sid, notif);
        }
    };
    match dispatch_json_rpc_payload_with_hub(
        &parsed,
        &state.config,
        &state.tasks,
        &state.mcp_hub,
        active_sid,
        &mut emit_to_session,
    ) {
        None => write_http_response(stream, 202, "Accepted", "text/plain", &extra_headers, b""),
        Some(resp_json) => {
            let serialized = resp_json.to_json_string();
            write_http_response(
                stream,
                200,
                "OK",
                "application/json",
                &extra_headers,
                serialized.as_bytes(),
            )
        }
    }
}

// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::net::SocketAddr;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use crate::config::*;
    use crate::crypto::*;
    use crate::http::*;
    use crate::json::*;
    use crate::logging::*;
    use crate::mcp::*;
    use crate::oauth::*;
    use crate::tailscale::*;
    use crate::tasks::*;
    use crate::tools::*;

    fn test_config(root: PathBuf, allow_exec: bool) -> Config {
        Config {
            bind: "127.0.0.1:0".to_string(),
            root,
            mounts: vec![],
            public_url: None,
            secret: "test".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            kill_tasks_on_exit: true,
            allow_ts_users: vec![],
            default_timeout_secs: 5,
            max_timeout_secs: 10,
            allow_exec,
            allow_static_bearer: false,
            tailscale_mode: TailscaleMode::Off,
            tailscale_https_port: 443,
            tailscale_bg: false,
            tailscale_bin: "tailscale".to_string(),
            instructions_file: None,
            load_global_instructions: false,
            require_lease: false,
            ownership: std::sync::Arc::new(crate::ownership::OwnershipRegistry::new_in_memory()),
        }
    }

    #[test]
    fn sha256_and_pkce_rfc7636_vector() {
        let digest = sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn json_roundtrip_unicode_and_escapes() {
        let raw = r#"{"msg":"こんにちは\n\"世界\"\u3042\uD83D\uDE80","n":-42.5,"ok":true,"arr":[null,1]}"#;
        let parsed = JsonValue::parse(raw).expect("parse failed");
        assert_eq!(
            parsed.get("msg").and_then(|v| v.as_str()),
            Some("こんにちは\n\"世界\"あ🚀")
        );
        let re = JsonValue::parse(&parsed.to_json_string()).expect("re-parse failed");
        assert_eq!(parsed, re);
    }

    #[test]
    fn path_sandbox_blocks_traversal() {
        let tmp = env::temp_dir().join(format!("localscale_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        assert!(resolve_workspace_path(&root, "hello.txt", false).is_ok());
        assert!(resolve_workspace_path(&root, "../escape.txt", false).is_err());
        assert!(resolve_workspace_path(&root, "/etc/passwd", true).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tailscale_status_and_args() {
        assert_eq!(
            TailscaleMode::parse("funnel").unwrap(),
            TailscaleMode::Funnel
        );
        assert_eq!(TailscaleMode::parse("SERVE").unwrap(), TailscaleMode::Serve);
        assert_eq!(TailscaleMode::parse("off").unwrap(), TailscaleMode::Off);
        assert!(TailscaleMode::parse("invalid").is_err());

        let running_json = r#"{"BackendState":"Running","Self":{"DNSName":"box.tail123.ts.net."}}"#;
        let info = parse_tailscale_status_json(running_json).unwrap();
        assert_eq!(info.dns_name, "box.tail123.ts.net");
        assert_eq!(
            format_tailscale_public_url(&info.dns_name, 443),
            "https://box.tail123.ts.net"
        );
        assert_eq!(
            format_tailscale_public_url(&info.dns_name, 8443),
            "https://box.tail123.ts.net:8443"
        );

        let stopped_json =
            r#"{"BackendState":"NeedsLogin","Self":{"DNSName":"box.tail123.ts.net."}}"#;
        assert!(parse_tailscale_status_json(stopped_json).is_err());

        let addr_lo: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        assert_eq!(tailscale_proxy_target(addr_lo), "http://127.0.0.1:8787");
        let addr_any: SocketAddr = "0.0.0.0:9000".parse().unwrap();
        assert_eq!(tailscale_proxy_target(addr_any), "http://127.0.0.1:9000");

        let fg_args =
            build_tailscale_args(TailscaleMode::Funnel, 443, false, "http://127.0.0.1:8787")
                .unwrap();
        assert_eq!(fg_args, vec!["funnel", "--yes", "http://127.0.0.1:8787"]);

        let bg_args =
            build_tailscale_args(TailscaleMode::Serve, 8443, true, "http://127.0.0.1:8787")
                .unwrap();
        assert_eq!(
            bg_args,
            vec![
                "serve",
                "--bg",
                "--yes",
                "--https=8443",
                "http://127.0.0.1:8787"
            ]
        );
    }

    #[test]
    fn secret_and_oauth_state_persistence() {
        let tmp = env::temp_dir().join(format!("localscale_state_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        let (sec1, src1) = load_or_create_secret(Some(&tmp)).unwrap();
        assert_eq!(sec1.len(), 32);
        assert!(matches!(src1, SecretSource::GeneratedAndSaved(_)));

        #[cfg(unix)]
        {
            let mode = fs::metadata(tmp.join("secret"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (sec2, src2) = load_or_create_secret(Some(&tmp)).unwrap();
        assert_eq!(sec1, sec2);
        assert!(matches!(src2, SecretSource::LoadedFromFile(_)));

        let now = now_unix();
        let mut store = OAuthStore::default();
        store.clients.insert(
            "mcp_abc".to_string(),
            RegisteredClient {
                client_secret: Some("sec_xyz".to_string()),
                client_name: "Gemini".to_string(),
                redirect_uris: vec!["https://example.com/cb".to_string()],
                registered_at: now,
            },
        );
        store.access_tokens.insert(
            "tok_valid".to_string(),
            TokenEntry {
                client_id: "mcp_abc".to_string(),
                scope: DEFAULT_SCOPE.to_string(),
                resource: Some("https://box.ts.net/mcp".to_string()),
                expires_at: now + 3600,
            },
        );
        store.access_tokens.insert(
            "tok_expired".to_string(),
            TokenEntry {
                client_id: "mcp_abc".to_string(),
                scope: DEFAULT_SCOPE.to_string(),
                resource: None,
                expires_at: now.saturating_sub(10),
            },
        );
        store.refresh_tokens.insert(
            "rt_valid".to_string(),
            TokenEntry {
                client_id: "mcp_abc".to_string(),
                scope: DEFAULT_SCOPE.to_string(),
                resource: Some("https://box.ts.net/mcp".to_string()),
                expires_at: now + 86400,
            },
        );

        let oauth_path = tmp.join("oauth_state.json");
        store.save_to_file(&oauth_path).unwrap();

        let loaded = OAuthStore::load_from_file(&oauth_path).unwrap();
        assert_eq!(loaded.clients.len(), 1);
        assert_eq!(loaded.clients["mcp_abc"].client_name, "Gemini");
        assert_eq!(
            loaded.clients["mcp_abc"].client_secret.as_deref(),
            Some("sec_xyz")
        );
        assert!(loaded.access_tokens.contains_key("tok_valid"));
        assert!(!loaded.access_tokens.contains_key("tok_expired"));
        assert!(loaded.refresh_tokens.contains_key("rt_valid"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rate_limiter_and_utc_timestamp() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_timestamp(1_765_195_200), "2025-12-08T12:00:00Z");

        let mut rl = AuthRateLimiter::default();
        let t = 1000;
        for _ in 0..(AUTH_FAIL_THRESHOLD - 1) {
            assert_eq!(rl.record_failure(t), None);
            assert_eq!(rl.check_locked(t), None);
        }
        assert_eq!(rl.record_failure(t), Some(AUTH_LOCKOUT_BASE_SECS));
        assert_eq!(rl.check_locked(t + 10), Some(AUTH_LOCKOUT_BASE_SECS - 10));
        assert_eq!(rl.check_locked(t + AUTH_LOCKOUT_BASE_SECS), None);

        assert_eq!(
            rl.record_failure(t + AUTH_LOCKOUT_BASE_SECS),
            Some(AUTH_LOCKOUT_BASE_SECS * 2)
        );
        rl.record_success();
        assert_eq!(rl.check_locked(t + AUTH_LOCKOUT_BASE_SECS), None);
    }

    #[cfg(unix)]
    #[test]
    fn delete_path_removes_symlink_not_target_and_timeout_kills_subtree() {
        use std::os::unix::fs::symlink;

        let tmp = env::temp_dir().join(format!("localscale_sec_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        let target = root.join("important.txt");
        fs::write(&target, b"keep me").unwrap();
        let link = root.join("alias.txt");
        symlink(&target, &link).unwrap();

        let mut cfg = test_config(root.clone(), true);
        cfg.default_timeout_secs = 1;
        cfg.max_timeout_secs = 5;

        let del_args = JsonValue::object(vec![("path", JsonValue::str("alias.txt"))]);
        assert!(tool_delete_path(&del_args, &cfg).is_ok());
        assert!(
            fs::symlink_metadata(&link).is_err(),
            "symlink should be removed"
        );
        assert!(target.exists(), "symlink target must remain intact");

        let cmd_args = JsonValue::object(vec![
            ("command", JsonValue::str("sh -c 'sleep 30' & wait")),
            ("timeout_secs", JsonValue::int(1)),
        ]);
        let start = Instant::now();
        let out = tool_run_command(&cmd_args, &cfg).unwrap();
        assert!(out.contains("timed_out: true"));
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "process group kill should prevent hanging on grandchild pipes"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn host_header_policy() {
        assert!(is_allowed_host("127.0.0.1:8787", None));
        assert!(is_allowed_host("[::1]:8787", None));
        assert!(is_allowed_host("my-box.tail12345.ts.net", None));
        assert!(is_allowed_host("100.64.0.1:8787", None));
        assert!(is_allowed_host("100.100.100.100", None));
        assert!(is_allowed_host("100.127.255.255", None));
        assert!(is_allowed_host("[fd7a:115c:a1e0::1]:8787", None));
        assert!(!is_allowed_host("100.evil.com", None));
        assert!(!is_allowed_host("100.64.evil.com", None));
        assert!(!is_allowed_host("100.63.255.255", None));
        assert!(!is_allowed_host("100.128.0.1", None));
        assert!(!is_allowed_host("100.0.0.1", None));
        assert!(!is_allowed_host("evil.example.com", None));
        assert!(is_allowed_host(
            "custom.example.com",
            Some("https://custom.example.com")
        ));
    }

    #[test]
    fn form_and_basic_auth_parsing() {
        let m = parse_form_urlencoded("a=hello+world&b=https%3A%2F%2Fexample.com%2Fcb");
        assert_eq!(m.get("a").map(String::as_str), Some("hello world"));
        assert_eq!(
            m.get("b").map(String::as_str),
            Some("https://example.com/cb")
        );

        let auth = "Basic Y2xpZW50X2lkOmNsaWVudF9zZWNyZXQ=".to_string();
        assert_eq!(
            parse_basic_auth(Some(&auth)),
            (Some("client_id".into()), Some("client_secret".into()))
        );
    }

    #[test]
    fn native_search_tools_and_numbered_read() {
        assert!(glob_matches("*.rs", "main.rs"));
        assert!(!glob_matches("*.rs", "src/main.rs"));
        assert!(glob_matches("src/**/*.rs", "src/a/b/main.rs"));
        assert!(glob_matches("src/**/*.rs", "src/main.rs"));
        assert!(glob_matches("file_?.txt", "file_1.txt"));
        assert!(!glob_matches("file_?.txt", "file_12.txt"));

        let tmp = env::temp_dir().join(format!("localscale_search_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::create_dir_all(tmp.join("target")).unwrap();
        fs::create_dir_all(tmp.join(".git")).unwrap();

        fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::write(
            tmp.join("src/lib.rs"),
            "pub fn hello() {\n    println!(\"Hello World\");\n}\n",
        )
        .unwrap();
        fs::write(tmp.join("src/bin.dat"), b"Hello\x00Binary").unwrap();
        fs::write(tmp.join("target/ignored.rs"), "Hello from target\n").unwrap();
        fs::write(tmp.join(".git/config"), "Hello from git\n").unwrap();

        let root = fs::canonicalize(&tmp).unwrap();
        let cfg = test_config(root, false);

        let found = tool_find_files(
            &JsonValue::object(vec![("pattern", JsonValue::str("*.rs"))]),
            &cfg,
        )
        .unwrap();
        assert_eq!(found.trim(), "src/lib.rs");

        let hits = tool_search_text(
            &JsonValue::object(vec![
                ("query", JsonValue::str("hello world")),
                ("case_sensitive", JsonValue::Bool(false)),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(hits.contains("src/lib.rs:2:"));
        assert!(!hits.contains("bin.dat"));
        assert!(!hits.contains("target/"));
        assert!(!hits.contains(".git/"));

        let regex_res = tool_search_text(
            &JsonValue::object(vec![
                ("query", JsonValue::str(r"println!\(.*World")),
                ("regex", JsonValue::Bool(true)),
            ]),
            &cfg,
        );
        match regex_res {
            Ok(regex_hits) => assert!(regex_hits.contains("src/lib.rs:2:")),
            Err(msg) => assert!(
                msg.contains("requires ripgrep"),
                "unexpected regex error: {msg}"
            ),
        }

        let numbered = tool_read_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("src/lib.rs")),
                ("offset_line", JsonValue::int(2)),
                ("limit_lines", JsonValue::int(1)),
                ("with_line_numbers", JsonValue::Bool(true)),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(numbered.contains("# src/lib.rs (lines 2-2 of 3)"));
        assert!(numbered.contains("2 |     println!(\"Hello World\");"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn background_tasks_collect_incremental_and_stop() {
        use std::sync::Arc;

        let tmp = env::temp_dir().join(format!("localscale_tasks_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        let cfg = test_config(root, true);
        let mgr = Arc::new(TaskManager::default());

        let start_out = tool_run_command_background(
            &JsonValue::object(vec![(
                "command",
                JsonValue::str("echo part1; sleep 0.1; echo part2"),
            )]),
            &cfg,
            &mgr,
        )
        .unwrap();
        assert!(start_out.contains("task_id: task_1"));

        let res1 = tool_collect_task(
            &JsonValue::object(vec![
                ("task_id", JsonValue::str("task_1")),
                ("wait_secs", JsonValue::int(5)),
            ]),
            &mgr,
        )
        .unwrap();
        assert!(res1.contains("status: exited(0)"));
        assert!(res1.contains("part1"));
        assert!(res1.contains("part2"));

        let next_off: usize = res1
            .lines()
            .find_map(|l| l.strip_prefix("next_stdout_offset: "))
            .unwrap()
            .parse()
            .unwrap();
        let res2 = tool_collect_task(
            &JsonValue::object(vec![
                ("task_id", JsonValue::str("task_1")),
                ("stdout_offset", JsonValue::int(next_off as i64)),
            ]),
            &mgr,
        )
        .unwrap();
        let res2_stdout_section = res2.split("--- stdout ---\n").nth(1).unwrap();
        assert!(!res2_stdout_section.contains("part1"));

        let start_long = tool_run_command_background(
            &JsonValue::object(vec![("command", JsonValue::str("sleep 30"))]),
            &cfg,
            &mgr,
        )
        .unwrap();
        assert!(start_long.contains("task_id: task_2"));

        let list = tool_collect_task(&JsonValue::object(vec![]), &mgr).unwrap();
        assert!(list.contains("task_1"));
        assert!(list.contains("task_2"));
        assert!(list.contains("running"));

        let stopped = tool_stop_task(
            &JsonValue::object(vec![("task_id", JsonValue::str("task_2"))]),
            &mgr,
        )
        .unwrap();
        assert!(stopped.contains("stopped task_2"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_cannot_escape_workspace_root() {
        use std::os::unix::fs::symlink;

        let base = env::temp_dir().join(format!("localscale_dangling_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let root = fs::canonicalize(&ws).unwrap();
        let outside_canon = fs::canonicalize(&outside).unwrap();

        symlink(
            outside_canon.join("nonexistent_pwn.txt"),
            root.join("escape.txt"),
        )
        .unwrap();
        assert!(resolve_workspace_path(&root, "escape.txt", false).is_err());

        symlink(outside_canon.join("missing_dir"), root.join("escape_dir")).unwrap();
        assert!(resolve_workspace_path(&root, "escape_dir/sub/new.txt", false).is_err());

        symlink("../../outside_rel_pwn.txt", root.join("rel_escape.txt")).unwrap();
        assert!(resolve_workspace_path(&root, "rel_escape.txt", false).is_err());

        symlink("loop_b", root.join("loop_a")).unwrap();
        symlink("loop_a", root.join("loop_b")).unwrap();
        assert!(resolve_workspace_path(&root, "loop_a", false).is_err());

        symlink("inside_sub/allowed.txt", root.join("valid_dangling.txt")).unwrap();
        let ok_path = resolve_workspace_path(&root, "valid_dangling.txt", false).unwrap();
        assert_eq!(ok_path, root.join("inside_sub/allowed.txt"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn http_header_bounds_enforced() {
        let valid = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nContent-Length: 2\r\n\r\n{}";
        let req = read_http_request_from(&valid[..]).unwrap().unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/mcp");
        assert_eq!(req.body, b"{}");

        let chunked =
            b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        let req_c = read_http_request_from(&chunked[..]).unwrap().unwrap();
        assert_eq!(req_c.body, b"{}");

        let huge_req_line = format!(
            "GET /{} HTTP/1.1\r\n\r\n",
            "a".repeat(MAX_REQUEST_LINE_BYTES)
        );
        assert!(matches!(
            read_http_request_from(huge_req_line.as_bytes()),
            Err(HttpReadError::HeadersTooLarge)
        ));

        let huge_header = format!(
            "GET /health HTTP/1.1\r\nX-Big: {}\r\n\r\n",
            "b".repeat(MAX_HEADER_LINE_BYTES)
        );
        assert!(matches!(
            read_http_request_from(huge_header.as_bytes()),
            Err(HttpReadError::HeadersTooLarge)
        ));

        let mut too_many = String::from("GET /health HTTP/1.1\r\n");
        for i in 0..=MAX_HEADERS {
            too_many.push_str(&format!("X-H{i}: v\r\n"));
        }
        too_many.push_str("\r\n");
        assert!(matches!(
            read_http_request_from(too_many.as_bytes()),
            Err(HttpReadError::HeadersTooLarge)
        ));
    }

    #[test]
    fn oauth_confidential_secret_and_unused_client_eviction() {
        let now = 10_000;
        let mut store = OAuthStore::default();
        store.clients.insert(
            "conf_client".to_string(),
            RegisteredClient {
                client_secret: Some("top_secret".to_string()),
                client_name: "Confidential".to_string(),
                redirect_uris: vec!["https://app.example/cb".to_string()],
                registered_at: 100,
            },
        );
        store.auth_codes.insert(
            "code_1".to_string(),
            AuthCodeEntry {
                client_id: "conf_client".to_string(),
                redirect_uri: "https://app.example/cb".to_string(),
                code_challenge: "ch".to_string(),
                scope: DEFAULT_SCOPE.to_string(),
                resource: None,
                expires_at: now + 300,
            },
        );
        store.refresh_tokens.insert(
            "rt_1".to_string(),
            TokenEntry {
                client_id: "conf_client".to_string(),
                scope: DEFAULT_SCOPE.to_string(),
                resource: None,
                expires_at: now + 3600,
            },
        );

        assert_eq!(
            store
                .consume_authorization_code("code_1", "", None, now)
                .unwrap_err()
                .0,
            401
        );
        assert!(store.auth_codes.contains_key("code_1"));
        assert!(
            store
                .consume_authorization_code("code_1", "", Some("top_secret"), now)
                .is_ok()
        );

        assert_eq!(
            store
                .consume_refresh_token("rt_1", "conf_client", Some("wrong"), now)
                .unwrap_err()
                .0,
            401
        );
        assert_eq!(
            store
                .consume_refresh_token("rt_1", "other_client", Some("top_secret"), now)
                .unwrap_err()
                .0,
            400
        );
        assert!(store.refresh_tokens.contains_key("rt_1"));
        assert!(
            store
                .consume_refresh_token("rt_1", "conf_client", Some("top_secret"), now)
                .is_ok()
        );
        assert!(!store.refresh_tokens.contains_key("rt_1"));

        store.access_tokens.insert(
            "at_active".to_string(),
            TokenEntry {
                client_id: "conf_client".to_string(),
                scope: DEFAULT_SCOPE.to_string(),
                resource: None,
                expires_at: now + 3600,
            },
        );
        store.clients.insert(
            "unused_old".to_string(),
            RegisteredClient {
                client_secret: None,
                client_name: "Spam1".to_string(),
                redirect_uris: vec!["http://127.0.0.1/cb".to_string()],
                registered_at: 50,
            },
        );
        store.clients.insert(
            "unused_new".to_string(),
            RegisteredClient {
                client_secret: None,
                client_name: "Spam2".to_string(),
                redirect_uris: vec!["http://127.0.0.1/cb".to_string()],
                registered_at: 200,
            },
        );
        assert_eq!(
            store.evict_oldest_unused_client(now).as_deref(),
            Some("unused_old")
        );
        assert!(store.clients.contains_key("conf_client"));
        assert!(store.clients.contains_key("unused_new"));
    }

    #[test]
    fn streaming_large_read_multi_edit_move_path_and_search_context() {
        let tmp = env::temp_dir().join(format!("localscale_dx_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let cfg = test_config(root.clone(), false);

        let mut big = String::with_capacity(MAX_READ_BYTES + 128 * 1024);
        for i in 1..=25_000 {
            big.push_str(&format!(
                "line_{i:05}_padding_0123456789abcdefghijklmnopqrstuvwxyz\n"
            ));
        }
        assert!(big.len() > MAX_READ_BYTES);
        fs::write(root.join("huge.log"), big.as_bytes()).unwrap();

        assert!(
            tool_read_file(
                &JsonValue::object(vec![("path", JsonValue::str("huge.log"))]),
                &cfg,
            )
            .is_err()
        );
        let sliced = tool_read_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("huge.log")),
                ("offset_line", JsonValue::int(10_000)),
                ("limit_lines", JsonValue::int(2)),
                ("with_line_numbers", JsonValue::Bool(true)),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(sliced.contains("# huge.log (lines 10000-10001 of 10001+)"));
        assert!(sliced.contains("10000 | line_10000_padding_"));
        assert!(sliced.contains("10001 | line_10001_padding_"));

        fs::write(root.join("code.rs"), "fn a() {}\nfn b() {}\nfn c() {}\n").unwrap();
        let failed_edit = tool_edit_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("code.rs")),
                (
                    "edits",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("old_text", JsonValue::str("fn a() {}")),
                            ("new_text", JsonValue::str("fn a() -> i32 { 1 }")),
                        ]),
                        JsonValue::object(vec![
                            ("old_text", JsonValue::str("fn missing() {}")),
                            ("new_text", JsonValue::str("noop")),
                        ]),
                    ]),
                ),
            ]),
            &cfg,
        );
        assert!(failed_edit.is_err());
        assert_eq!(
            fs::read_to_string(root.join("code.rs")).unwrap(),
            "fn a() {}\nfn b() {}\nfn c() {}\n"
        );

        let ok_edit = tool_edit_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("code.rs")),
                (
                    "edits",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("old_text", JsonValue::str("fn a() {}")),
                            ("new_text", JsonValue::str("fn a() -> i32 { 1 }")),
                        ]),
                        JsonValue::object(vec![
                            ("old_text", JsonValue::str("fn c() {}")),
                            ("new_text", JsonValue::str("fn c() -> i32 { 3 }")),
                        ]),
                    ]),
                ),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(ok_edit.contains("applied 2 edit hunks"));
        assert_eq!(
            fs::read_to_string(root.join("code.rs")).unwrap(),
            "fn a() -> i32 { 1 }\nfn b() {}\nfn c() -> i32 { 3 }\n"
        );

        tool_move_path(
            &JsonValue::object(vec![
                ("from", JsonValue::str("code.rs")),
                ("to", JsonValue::str("nested/moved.rs")),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(!root.join("code.rs").exists());
        assert!(root.join("nested/moved.rs").exists());

        fs::write(root.join("other.rs"), "// other\n").unwrap();
        assert!(
            tool_move_path(
                &JsonValue::object(vec![
                    ("from", JsonValue::str("other.rs")),
                    ("to", JsonValue::str("nested/moved.rs")),
                ]),
                &cfg,
            )
            .is_err()
        );
        tool_move_path(
            &JsonValue::object(vec![
                ("from", JsonValue::str("other.rs")),
                ("to", JsonValue::str("nested/moved.rs")),
                ("overwrite", JsonValue::Bool(true)),
            ]),
            &cfg,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.join("nested/moved.rs")).unwrap(),
            "// other\n"
        );

        fs::write(
            root.join(".hidden_cfg"),
            "alpha\nSECRET_MARKER=enabled\nomega\n",
        )
        .unwrap();
        let hidden_off = tool_search_text(
            &JsonValue::object(vec![("query", JsonValue::str("SECRET_MARKER"))]),
            &cfg,
        )
        .unwrap();
        assert!(hidden_off.contains("(no matches)"));

        let hidden_on = tool_search_text(
            &JsonValue::object(vec![
                ("query", JsonValue::str("SECRET_MARKER")),
                ("include_hidden", JsonValue::Bool(true)),
                ("context_lines", JsonValue::int(1)),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(hidden_on.contains(".hidden_cfg:2:"), "{hidden_on}");
        assert!(hidden_on.contains("alpha"), "{hidden_on}");
        assert!(hidden_on.contains("omega"), "{hidden_on}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn output_buffer_preserves_multibyte_utf8_across_chunk_splits() {
        let sample = "日本語テスト🚀完了\n";
        let bytes = sample.as_bytes();
        let mut buf = OutputBuffer::default();
        let mut offset = 0usize;
        let mut reconstructed = String::new();

        for &b in bytes {
            buf.push(&[b]);
            let (chunk, next_off, skipped) = buf.slice_from(offset, true);
            assert!(!skipped);
            assert!(
                !chunk.contains('\u{FFFD}'),
                "unexpected replacement char in chunk: {chunk:?}"
            );
            reconstructed.push_str(&chunk);
            offset = next_off;
        }
        assert_eq!(reconstructed, sample);
        assert_eq!(offset, bytes.len());
    }

    #[test]
    fn keepalive_connection_jsonrpc_batch_and_version() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        assert_eq!(
            format_version_line(),
            format!("localscale {}", env!("CARGO_PKG_VERSION"))
        );

        let tmp = env::temp_dir().join(format!("localscale_ka_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        let mut cfg = test_config(root, false);
        cfg.secret = "ka_secret".to_string();
        cfg.allow_static_bearer = true;
        let tasks = Arc::new(TaskManager::default());

        let empty_batch = JsonValue::parse("[]").unwrap();
        let err_empty = dispatch_json_rpc_payload(&empty_batch, &cfg, &tasks).unwrap();
        assert!(err_empty.to_json_string().contains("-32600"));

        let notif_only =
            JsonValue::parse(r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#)
                .unwrap();
        assert!(dispatch_json_rpc_payload(&notif_only, &cfg, &tasks).is_none());

        let state = Arc::new(AppState {
            config: cfg,
            oauth: Mutex::new(OAuthStore::default()),
            oauth_state_path: None,
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            active_conns: AtomicUsize::new(0),
            tasks,
            mcp_hub: Arc::new(McpSessionHub::default()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st = Arc::clone(&state);
        let server_thread = std::thread::spawn(move || {
            let (srv_stream, _) = listener.accept().unwrap();
            super::handle_connection(srv_stream, &st).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let batch_body = r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]"#;
        let pipelined = format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n\
             POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ka_secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{batch_body}\
             GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            batch_body.len()
        );
        client.write_all(pipelined.as_bytes()).unwrap();
        client.flush().unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);

        let mut raw_resp = String::new();
        client.read_to_string(&mut raw_resp).unwrap();
        server_thread.join().unwrap();

        assert_eq!(raw_resp.matches("HTTP/1.1 200 OK").count(), 3, "{raw_resp}");
        assert_eq!(
            raw_resp.matches("Connection: keep-alive").count(),
            2,
            "{raw_resp}"
        );
        assert_eq!(
            raw_resp.matches("Connection: close").count(),
            1,
            "{raw_resp}"
        );
        assert!(raw_resp.contains(r#""id":1"#), "{raw_resp}");
        assert!(raw_resp.contains(r#""id":2"#), "{raw_resp}");
        assert!(raw_resp.contains(r#""move_path""#), "{raw_resp}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn detached_persisted_tasks_survive_manager_restart() {
        let base = env::temp_dir().join(format!(
            "localscale_persist_tasks_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let tasks_dir = base.join("state").join("tasks");
        fs::create_dir_all(&ws).unwrap();
        let root = fs::canonicalize(&ws).unwrap();
        let mut cfg = test_config(root, true);
        cfg.kill_tasks_on_exit = false;

        // 1. Start detached running task + fast task, then shut down & drop first TaskManager
        {
            let (mgr1, restored, running) =
                TaskManager::new(Some(tasks_dir.clone()), false).unwrap();
            assert_eq!((restored, running), (0, 0));

            let out1 = tool_run_command_background(
                &JsonValue::object(vec![(
                    "command",
                    JsonValue::str(
                        "echo '日本語ログ前半'; sleep 0.4; echo '日本語ログ後半'; exit 7",
                    ),
                )]),
                &cfg,
                &mgr1,
            )
            .unwrap();
            assert!(out1.contains("task_id: task_1"));

            let out2 = tool_run_command_background(
                &JsonValue::object(vec![("command", JsonValue::str("echo 'fast_done'"))]),
                &cfg,
                &mgr1,
            )
            .unwrap();
            assert!(out2.contains("task_id: task_2"));

            let done2 = tool_collect_task(
                &JsonValue::object(vec![
                    ("task_id", JsonValue::str("task_2")),
                    ("wait_secs", JsonValue::int(5)),
                ]),
                &mgr1,
            )
            .unwrap();
            assert!(done2.contains("status: exited(0)"));

            // Detached shutdown MUST leave task_1 alive without SIGPIPE
            mgr1.shutdown_all();
        }

        // 2. Reload new TaskManager from disk while task_1 finishes
        {
            let (mgr2, restored, _running) =
                TaskManager::new(Some(tasks_dir.clone()), false).unwrap();
            assert_eq!(restored, 2);

            let res1 = tool_collect_task(
                &JsonValue::object(vec![
                    ("task_id", JsonValue::str("task_1")),
                    ("wait_secs", JsonValue::int(5)),
                ]),
                &mgr2,
            )
            .unwrap();
            assert!(res1.contains("status: exited(7)"), "{res1}");
            assert!(res1.contains("persisted: true"), "{res1}");
            assert!(res1.contains("日本語ログ前半"), "{res1}");
            assert!(res1.contains("日本語ログ後半"), "{res1}");

            // Sequence numbering continues monotonically -> task_3
            let out3 = tool_run_command_background(
                &JsonValue::object(vec![("command", JsonValue::str("sleep 30"))]),
                &cfg,
                &mgr2,
            )
            .unwrap();
            assert!(out3.contains("task_id: task_3"), "{out3}");
            mgr2.shutdown_all();
        }

        // 3. Reload a third TaskManager and stop the restored still-running task_3
        {
            let (mgr3, restored, running) =
                TaskManager::new(Some(tasks_dir.clone()), true).unwrap();
            assert_eq!(restored, 3);
            assert_eq!(running, 1);

            let stopped = tool_stop_task(
                &JsonValue::object(vec![("task_id", JsonValue::str("task_3"))]),
                &mgr3,
            )
            .unwrap();
            assert!(stopped.contains("stopped task_3"), "{stopped}");
            mgr3.shutdown_all();
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn multi_root_and_read_only_mount_overlays() {
        let base = env::temp_dir().join(format!("localscale_mounts_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let app_dir = base.join("app");
        let docs_dir = base.join("docs");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&docs_dir).unwrap();
        fs::write(app_dir.join("main.rs"), "fn main() { /* NEEDLE */ }\n").unwrap();
        fs::write(docs_dir.join("guide.md"), "# Guide\nNEEDLE in docs\n").unwrap();

        // 1. Virtual multi-root mode (`app` rw + `docs` ro)
        let m_app =
            WorkspaceMount::parse_spec(&format!("app={}", app_dir.display()), false).unwrap();
        let m_docs =
            WorkspaceMount::parse_spec(&format!("docs={}", docs_dir.display()), true).unwrap();
        let (primary, mounts) = finalize_mounts(vec![m_app, m_docs]).unwrap();
        let mut vcfg = test_config(primary, true);
        vcfg.mounts = mounts;
        assert!(vcfg.is_virtual_multi_root());

        let root_listing = tool_list_dir(&JsonValue::object(vec![]), &vcfg).unwrap();
        assert!(root_listing.contains("dir(rw)"), "{root_listing}");
        assert!(root_listing.contains("app"), "{root_listing}");
        assert!(root_listing.contains("dir(ro)"), "{root_listing}");
        assert!(root_listing.contains("docs"), "{root_listing}");

        let found = tool_find_files(&JsonValue::object(vec![]), &vcfg).unwrap();
        assert!(found.contains("app/main.rs"), "{found}");
        assert!(found.contains("docs/guide.md"), "{found}");

        let searched = tool_search_text(
            &JsonValue::object(vec![("query", JsonValue::str("NEEDLE"))]),
            &vcfg,
        )
        .unwrap();
        assert!(searched.contains("app/main.rs:1:"), "{searched}");
        assert!(searched.contains("docs/guide.md:2:"), "{searched}");

        // Reads on ro mount succeed; writes/edits/deletes/moves/exec on ro mount fail
        assert!(
            tool_read_file(
                &JsonValue::object(vec![("path", JsonValue::str("docs/guide.md"))]),
                &vcfg
            )
            .is_ok()
        );
        assert!(
            tool_write_file(
                &JsonValue::object(vec![
                    ("path", JsonValue::str("docs/new.md")),
                    ("content", JsonValue::str("blocked")),
                ]),
                &vcfg
            )
            .unwrap_err()
            .contains("read-only")
        );
        assert!(
            tool_edit_file(
                &JsonValue::object(vec![
                    ("path", JsonValue::str("docs/guide.md")),
                    ("old_text", JsonValue::str("Guide")),
                    ("new_text", JsonValue::str("Hacked")),
                ]),
                &vcfg
            )
            .unwrap_err()
            .contains("read-only")
        );
        assert!(
            tool_delete_path(
                &JsonValue::object(vec![("path", JsonValue::str("docs/guide.md"))]),
                &vcfg
            )
            .unwrap_err()
            .contains("read-only")
        );
        assert!(
            tool_move_path(
                &JsonValue::object(vec![
                    ("from", JsonValue::str("app/main.rs")),
                    ("to", JsonValue::str("docs/main.rs")),
                ]),
                &vcfg
            )
            .unwrap_err()
            .contains("read-only")
        );
        assert!(
            tool_run_command(
                &JsonValue::object(vec![
                    ("command", JsonValue::str("pwd")),
                    ("cwd", JsonValue::str("docs")),
                ]),
                &vcfg
            )
            .unwrap_err()
            .contains("read-only")
        );

        // Writable mount operations and auto-selected unique writable cwd="." succeed
        tool_write_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("app/added.txt")),
                ("content", JsonValue::str("ok")),
            ]),
            &vcfg,
        )
        .unwrap();
        let pwd_out = tool_run_command(
            &JsonValue::object(vec![("command", JsonValue::str("ls main.rs"))]),
            &vcfg,
        )
        .unwrap();
        assert!(pwd_out.contains("exit_code: 0"), "{pwd_out}");

        // 2. Single-root with nested `--ro-root` overlay (`base` rw, `base/sub/locked` ro)
        let sub_locked = base.join("sub").join("locked");
        fs::create_dir_all(&sub_locked).unwrap();
        fs::write(sub_locked.join("weights.bin"), "immutable").unwrap();
        let m_root = WorkspaceMount::parse_spec(&base.to_string_lossy(), false).unwrap();
        let m_sub_ro = WorkspaceMount::parse_spec(&sub_locked.to_string_lossy(), true).unwrap();
        let (o_primary, o_mounts) = finalize_mounts(vec![m_root, m_sub_ro]).unwrap();
        let mut ocfg = test_config(o_primary, true);
        ocfg.mounts = o_mounts;
        assert!(!ocfg.is_virtual_multi_root());

        assert!(
            tool_write_file(
                &JsonValue::object(vec![
                    ("path", JsonValue::str("sub/locked/pwn.txt")),
                    ("content", JsonValue::str("no")),
                ]),
                &ocfg
            )
            .unwrap_err()
            .contains("read-only")
        );
        // Deleting or renaming ancestor `sub` that contains read-only sub-mount `sub/locked` is also blocked
        assert!(
            tool_delete_path(
                &JsonValue::object(vec![
                    ("path", JsonValue::str("sub")),
                    ("recursive", JsonValue::Bool(true)),
                ]),
                &ocfg
            )
            .is_err()
        );
        assert!(
            tool_move_path(
                &JsonValue::object(vec![
                    ("from", JsonValue::str("sub")),
                    ("to", JsonValue::str("sub_moved")),
                ]),
                &ocfg
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn streamable_http_sse_progress_cancellation_and_sessions() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        let tmp = env::temp_dir().join(format!("localscale_sse_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        let mut cfg = test_config(root, true);
        cfg.secret = "sse_secret".to_string();
        cfg.allow_static_bearer = true;

        let state = Arc::new(AppState {
            config: cfg,
            oauth: Mutex::new(OAuthStore::default()),
            oauth_state_path: None,
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            active_conns: AtomicUsize::new(0),
            tasks: Arc::new(TaskManager::default()),
            mcp_hub: Arc::new(McpSessionHub::default()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Spawn small connection dispatcher for 7 requests
        let st_srv = Arc::clone(&state);
        let accept_thread = std::thread::spawn(move || {
            let mut handles = Vec::new();
            for _ in 0..7 {
                let (srv_stream, _) = listener.accept().unwrap();
                let st = Arc::clone(&st_srv);
                handles.push(std::thread::spawn(move || {
                    let _ = super::handle_connection(srv_stream, &st);
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });

        let send_raw = |raw: &str| -> String {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(raw.as_bytes()).unwrap();
            c.flush().unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            resp
        };

        // 1. Initialize -> extract Mcp-Session-Id header
        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
        let init_resp = send_raw(&format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sse_secret\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ));
        assert!(init_resp.contains("HTTP/1.1 200 OK"), "{init_resp}");
        let sid = init_resp
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("mcp-session-id") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .expect("missing Mcp-Session-Id header");
        assert_eq!(sid.len(), 32);

        // 2. Open GET /mcp SSE listener on background client thread
        let sid_get = sid.clone();
        let get_sse_handle = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let req = format!(
                "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sse_secret\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid_get}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            c.flush().unwrap();
            let mut rdr = BufReader::new(c);
            let mut collected = String::new();
            loop {
                let mut line = String::new();
                match rdr.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => collected.push_str(&line),
                }
            }
            collected
        });
        std::thread::sleep(Duration::from_millis(80));

        // 3. POST /mcp with Accept: application/json, text/event-stream + _meta.progressToken
        let prog_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"sleep 0.35; echo sse_done"},"_meta":{"progressToken":"tok-42"}}}"#;
        let prog_resp = send_raw(&format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sse_secret\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{prog_body}",
            prog_body.len()
        ));
        assert!(
            prog_resp.contains("Content-Type: text/event-stream"),
            "{prog_resp}"
        );
        assert!(prog_resp.contains("notifications/progress"), "{prog_resp}");
        assert!(
            prog_resp.contains(r#""progressToken":"tok-42""#),
            "{prog_resp}"
        );
        assert!(prog_resp.contains("sse_done"), "{prog_resp}");

        // 4. Concurrent cancellation via notifications/cancelled
        let sid_slow = sid.clone();
        let slow_start = Instant::now();
        let slow_handle = std::thread::spawn(move || {
            let slow_body = r#"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"sleep 30"}}}"#;
            let mut c = TcpStream::connect(addr).unwrap();
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sse_secret\r\nMcp-Session-Id: {sid_slow}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{slow_body}",
                slow_body.len()
            );
            c.write_all(req.as_bytes()).unwrap();
            c.flush().unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            resp
        });

        std::thread::sleep(Duration::from_millis(120));
        let cancel_body = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99,"reason":"user aborted"}}"#;
        let cancel_resp = send_raw(&format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sse_secret\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{cancel_body}",
            cancel_body.len()
        ));
        assert!(
            cancel_resp.contains("HTTP/1.1 202 Accepted"),
            "{cancel_resp}"
        );

        let slow_resp = slow_handle.join().unwrap();
        assert!(
            slow_start.elapsed() < Duration::from_secs(3),
            "cancelled command should abort immediately"
        );
        assert!(slow_resp.contains("-32800"), "{slow_resp}");
        assert!(slow_resp.contains("user aborted"), "{slow_resp}");

        // 5. DELETE /mcp terminates session (closing GET /mcp SSE stream) & 6. subsequent POST gets 404
        let del_resp = send_raw(&format!(
            "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sse_secret\r\nMcp-Session-Id: {sid}\r\nConnection: close\r\n\r\n"
        ));
        assert!(del_resp.contains("HTTP/1.1 200 OK"), "{del_resp}");

        let get_sse_out = get_sse_handle.join().unwrap();
        assert!(get_sse_out.contains(": stream opened"), "{get_sse_out}");

        let after_del_body = r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#;
        let after_del_resp = send_raw(&format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sse_secret\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{after_del_body}",
            after_del_body.len()
        ));
        assert!(
            after_del_resp.contains("HTTP/1.1 404 Not Found"),
            "{after_del_resp}"
        );

        accept_thread.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn gpu_workload_auto_detection_and_budget_inference() {
        use crate::gpu::{looks_like_gpu_workload, resolve_gpu_job_plan};

        // Galois / CUDA arena & training runners are automatically serialized
        let p1 = resolve_gpu_job_plan(
            "nix develop -c /tmp/galois_bi_uice_target/release/bi_uice_runner arena --preset mini-8m --secs 25",
            None,
            None,
        )
        .expect("bi_uice_runner should be auto-detected");
        assert!(p1.auto_detected);
        assert_eq!(p1.budget_secs, 35); // 25s + 10s startup cushion
        assert!(p1.label.contains("bi_uice_runner"));

        let p2 = resolve_gpu_job_plan(
            "cargo build --release --features cuda --bin zbt_runner && /tmp/galois_zbt_target/release/zbt_runner arena --scale 100m",
            None,
            None,
        )
        .expect("zbt_runner should be auto-detected");
        assert!(p2.auto_detected);
        assert_eq!(p2.budget_secs, 300);

        // Long-lived chat / studio servers and plain CPU commands must NOT block the batch GPU queue
        assert!(!looks_like_gpu_workload(
            "./target/release/galois waterfall-1m --chat-web --port 8082"
        ));
        assert!(!looks_like_gpu_workload(
            "/tmp/galois_02_target/release/galois_02_runner studio --port 8084"
        ));
        assert!(!looks_like_gpu_workload(
            "nvidia-smi --query-gpu=memory.used --format=csv"
        ));
        assert!(!looks_like_gpu_workload("cargo test"));
        assert!(!looks_like_gpu_workload("git status -sb"));

        // Explicit gpu_budget_secs=0 opts out even for a *_runner command
        assert!(resolve_gpu_job_plan("/tmp/foo_runner arena --secs 60", Some(0), None).is_none());

        // Explicit gpu_budget_secs>0 opts in even for an arbitrary command
        let p_exp = resolve_gpu_job_plan("sh run_exp.sh", Some(180), Some("custom-exp")).unwrap();
        assert!(!p_exp.auto_detected);
        assert_eq!(p_exp.budget_secs, 180);
        assert_eq!(p_exp.label, "custom-exp");
    }

    #[cfg(unix)]
    #[test]
    fn gpu_fifo_serialization_and_dashboard_stop_reason_in_collect_task() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        let tmp = env::temp_dir().join(format!("localscale_gpu_q_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        let tasks_dir = tmp.join("tasks");
        fs::create_dir_all(&ws).unwrap();
        let root = fs::canonicalize(&ws).unwrap();

        let mut cfg = test_config(root.clone(), true);
        cfg.secret = "gpu_secret".to_string();
        let (mgr, _, _) = TaskManager::new(Some(tasks_dir), true).unwrap();

        // 1. Launch two overlapping GPU background jobs + one CPU job simultaneously.
        //    Job 1 gets the GPU immediately; Job 2 must enter `queued(gpu)` without overlapping;
        //    Job 3 (CPU) runs immediately without waiting on the GPU queue.
        let out1 = tool_run_command_background(
            &JsonValue::object(vec![
                (
                    "command",
                    JsonValue::str("echo job1_start; sleep 2.0; echo job1_end"),
                ),
                ("gpu_budget_secs", JsonValue::int(60)),
                ("gpu_label", JsonValue::str("job1-train")),
            ]),
            &cfg,
            &mgr,
        )
        .unwrap();
        assert!(out1.contains("started GPU background task"), "{out1}");
        assert!(out1.contains("task_id: task_1"), "{out1}");

        let out2 = tool_run_command_background(
            &JsonValue::object(vec![
                (
                    "command",
                    JsonValue::str("echo job2_ran_after_job1; sleep 0.1"),
                ),
                ("gpu_budget_secs", JsonValue::int(45)),
                ("gpu_label", JsonValue::str("job2-bench")),
            ]),
            &cfg,
            &mgr,
        )
        .unwrap();
        assert!(out2.contains("status: queued(gpu)"), "{out2}");
        assert!(out2.contains("queue_position: #1"), "{out2}");

        let out3_cpu = tool_run_command_background(
            &JsonValue::object(vec![("command", JsonValue::str("echo cpu_parallel_ok"))]),
            &cfg,
            &mgr,
        )
        .unwrap();
        assert!(out3_cpu.contains("started background task"), "{out3_cpu}");

        let done_cpu = tool_collect_task(
            &JsonValue::object(vec![
                ("task_id", JsonValue::str("task_3")),
                ("wait_secs", JsonValue::int(3)),
            ]),
            &mgr,
        )
        .unwrap();
        assert!(done_cpu.contains("cpu_parallel_ok"), "{done_cpu}");

        // While task_1 is still sleeping, task_2 is still queued
        let mid_list = tool_collect_task(&JsonValue::object(vec![]), &mgr).unwrap();
        assert!(mid_list.contains("[GPU] active: task_1"), "{mid_list}");
        assert!(mid_list.contains("queued(gpu)"), "{mid_list}");

        // Wait for both task_1 and task_2 to finish sequentially
        let done1 = tool_collect_task(
            &JsonValue::object(vec![
                ("task_id", JsonValue::str("task_1")),
                ("wait_secs", JsonValue::int(5)),
            ]),
            &mgr,
        )
        .unwrap();
        assert!(done1.contains("status: exited(0)"), "{done1}");

        let done2 = tool_collect_task(
            &JsonValue::object(vec![
                ("task_id", JsonValue::str("task_2")),
                ("wait_secs", JsonValue::int(5)),
            ]),
            &mgr,
        )
        .unwrap();
        assert!(done2.contains("status: exited(0)"), "{done2}");
        assert!(done2.contains("job2_ran_after_job1"), "{done2}");

        // 2. Test stopping an active GPU job AND a queued GPU job from the HTTP `/gpu` dashboard
        //    with custom stop reasons, and verify `collect_task` surfaces `stop_reason`.
        let _long1 = tool_run_command_background(
            &JsonValue::object(vec![
                ("command", JsonValue::str("sleep 30")),
                ("gpu_budget_secs", JsonValue::int(120)),
                ("gpu_label", JsonValue::str("long-active")),
            ]),
            &cfg,
            &mgr,
        )
        .unwrap();
        let _long2 = tool_run_command_background(
            &JsonValue::object(vec![
                ("command", JsonValue::str("sleep 30")),
                ("gpu_budget_secs", JsonValue::int(90)),
                ("gpu_label", JsonValue::str("long-queued")),
            ]),
            &cfg,
            &mgr,
        )
        .unwrap();

        let state = Arc::new(AppState {
            config: cfg,
            oauth: Mutex::new(OAuthStore::default()),
            oauth_state_path: None,
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            active_conns: AtomicUsize::new(0),
            tasks: Arc::clone(&mgr),
            mcp_hub: Arc::new(McpSessionHub::default()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");
        let basic_auth = base64_encode(b"localscale:gpu_secret");
        let st_srv = Arc::clone(&state);
        let srv_handle = std::thread::spawn(move || {
            for _ in 0..6 {
                let (srv_stream, _) = listener.accept().unwrap();
                let _ = super::handle_connection(srv_stream, &st_srv);
            }
        });

        let send_http = |raw: &str| -> String {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(raw.as_bytes()).unwrap();
            c.flush().unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            resp
        };

        // Remote forwarded request without auth must be rejected with 401
        let unauth = send_http(&format!(
            "GET /gpu HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n"
        ));
        assert!(unauth.contains("HTTP/1.1 401 Unauthorized"), "{unauth}");

        // Direct loopback GET /gpu without auth must also be rejected with 401
        let unauth_loopback = send_http(&format!(
            "GET /gpu HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        ));
        assert!(
            unauth_loopback.contains("HTTP/1.1 401 Unauthorized"),
            "{unauth_loopback}"
        );

        // Authenticated loopback GET /gpu succeeds and embeds CSRF token + Set-Cookie
        let html_resp = send_http(&format!(
            "GET /gpu HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {basic_auth}\r\nConnection: close\r\n\r\n"
        ));
        assert!(html_resp.contains("HTTP/1.1 200 OK"), "{html_resp}");
        let csrf_cookie = html_resp
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if !k.trim().eq_ignore_ascii_case("set-cookie") {
                    return None;
                }
                let nv = v.trim().split(';').next()?.trim();
                nv.strip_prefix("localscale_gpu_csrf=").map(str::to_string)
            })
            .expect("localscale_gpu_csrf cookie in /gpu response");
        let csrf = html_resp
            .lines()
            .find_map(|l| {
                let rest = l.trim().strip_prefix("const CSRF_TOKEN = \"")?;
                Some(rest.trim_end_matches("\";").to_string())
            })
            .expect("CSRF token in /gpu HTML");

        // Cancel queued task_5 first from dashboard with reason
        let stop_q_body = JsonValue::object(vec![
            ("task_id", JsonValue::str("task_5")),
            (
                "reason",
                JsonValue::str("別スレッドの重複ジョブのため待機キャンセル"),
            ),
            ("csrf_token", JsonValue::String(csrf.clone())),
        ])
        .to_json_string();
        let stop_q_resp = send_http(&format!(
            "POST /gpu/api/stop HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {basic_auth}\r\nOrigin: {origin}\r\nCookie: localscale_gpu_csrf={csrf_cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{stop_q_body}",
            stop_q_body.len()
        ));
        assert!(stop_q_resp.contains(r#""ok":true"#), "{stop_q_resp}");

        // Stop running task_4 from dashboard with reason
        let stop_r_body = JsonValue::object(vec![
            ("task_id", JsonValue::str("task_4")),
            (
                "reason",
                JsonValue::str("時間予算超過のためダッシュボードから手動停止"),
            ),
            ("csrf_token", JsonValue::String(csrf.clone())),
        ])
        .to_json_string();
        let stop_r_resp = send_http(&format!(
            "POST /gpu/api/stop HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {basic_auth}\r\nOrigin: {origin}\r\nCookie: localscale_gpu_csrf={csrf_cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{stop_r_body}",
            stop_r_body.len()
        ));
        assert!(stop_r_resp.contains(r#""ok":true"#), "{stop_r_resp}");

        // Verify status API reflects history + reasons
        let api_resp = send_http(&format!(
            "GET /gpu/api/status HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {basic_auth}\r\nConnection: close\r\n\r\n"
        ));
        assert!(api_resp.contains("HTTP/1.1 200 OK"), "{api_resp}");
        assert!(
            api_resp.contains("時間予算超過のためダッシュボードから手動停止"),
            "{api_resp}"
        );

        srv_handle.join().unwrap();

        // Verify collect_task exposes the exact stop_reason to the agent!
        let c4 = tool_collect_task(
            &JsonValue::object(vec![("task_id", JsonValue::str("task_4"))]),
            &mgr,
        )
        .unwrap();
        assert!(c4.contains("status: stopped"), "{c4}");
        assert!(
            c4.contains("stop_reason: 時間予算超過のためダッシュボードから手動停止 (by dashboard)"),
            "{c4}"
        );

        let c5 = tool_collect_task(
            &JsonValue::object(vec![("task_id", JsonValue::str("task_5"))]),
            &mgr,
        )
        .unwrap();
        assert!(c5.contains("status: stopped"), "{c5}");
        assert!(
            c5.contains("stop_reason: 別スレッドの重複ジョブのため待機キャンセル (by dashboard)"),
            "{c5}"
        );

        mgr.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn agent_ergonomics_tail_lines_multimodal_image_cas_line_edit_batch_read_and_env() {
        let tmp = env::temp_dir().join(format!("localscale_ergo_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        let tasks_dir = tmp.join("tasks");
        fs::create_dir_all(&ws).unwrap();
        let root = fs::canonicalize(&ws).unwrap();
        let cfg = test_config(root.clone(), true);
        let (mgr, _, _) = TaskManager::new(Some(tasks_dir), true).unwrap();

        // 1. collect_task with tail_lines returns only the final N lines + exact EOF offset
        let _ = tool_run_command_background(
            &JsonValue::object(vec![
                (
                    "command",
                    JsonValue::str("for i in $(seq 1 50); do echo \"step_$i val=$MY_LR\"; done"),
                ),
                ("env", JsonValue::str("MY_LR=0.025\nOTHER_VAR=hello")),
                ("shell", JsonValue::str("bash")),
            ]),
            &cfg,
            &mgr,
        )
        .unwrap();

        let _ = tool_collect_task(
            &JsonValue::object(vec![
                ("task_id", JsonValue::str("task_1")),
                ("wait_secs", JsonValue::int(5)),
            ]),
            &mgr,
        )
        .unwrap();

        let tailed = tool_collect_task(
            &JsonValue::object(vec![
                ("task_id", JsonValue::str("task_1")),
                ("tail_lines", JsonValue::int(3)),
            ]),
            &mgr,
        )
        .unwrap();
        let stdout_part = tailed
            .split("--- stdout ---\n")
            .nth(1)
            .unwrap()
            .split("--- stderr ---")
            .next()
            .unwrap();
        assert!(stdout_part.contains("[older stdout truncated]"), "{tailed}");
        assert!(!stdout_part.contains("step_47 "), "{stdout_part}");
        assert!(stdout_part.contains("step_48 val=0.025"), "{stdout_part}");
        assert!(stdout_part.contains("step_50 val=0.025"), "{stdout_part}");

        // 2. Synchronous run_command with env + shell="bash" (supports bash arrays/[[ ]])
        let sync_bash = dispatch_json_rpc_payload(
            &JsonValue::parse(
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"arr=(alpha beta); [[ ${arr[1]} == beta ]] && echo \"ok:$GREET\"","shell":"bash","env":"GREET=world"}}}"#,
            )
            .unwrap(),
            &cfg,
            &mgr,
        )
        .unwrap()
        .to_json_string();
        assert!(sync_bash.contains("ok:world"), "{sync_bash}");

        // 3. Multimodal PNG ImageContent via read_file
        let tiny_png: [u8; 68] = [
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, b'I', b'D', b'A', b'T', 0x08,
            0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xdd, 0x8d,
            0xb0, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60,
        ];
        fs::write(root.join("plot.png"), tiny_png).unwrap();
        let img_rpc = dispatch_json_rpc_payload(
            &JsonValue::parse(
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"plot.png"}}}"#,
            )
            .unwrap(),
            &cfg,
            &mgr,
        )
        .unwrap();
        let content_arr = img_rpc
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(|c| match c {
                JsonValue::Array(a) => Some(a),
                _ => None,
            })
            .expect("MCP content array");
        assert_eq!(content_arr.len(), 2);
        assert_eq!(
            content_arr[1].get("type").and_then(|v| v.as_str()),
            Some("image")
        );
        assert_eq!(
            content_arr[1].get("mimeType").and_then(|v| v.as_str()),
            Some("image/png")
        );
        let decoded = base64_decode(content_arr[1].get("data").unwrap().as_str().unwrap()).unwrap();
        assert_eq!(decoded, tiny_png);

        // 4. CAS expected_sha256 + line-range edit_file + newline batch read_file
        tool_write_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("a.rs")),
                ("content", JsonValue::str("line1\nline2\nline3\nline4\n")),
            ]),
            &cfg,
        )
        .unwrap();
        tool_write_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("b.rs")),
                ("content", JsonValue::str("fn b() {}\n")),
            ]),
            &cfg,
        )
        .unwrap();

        let batch = tool_read_file(
            &JsonValue::object(vec![("path", JsonValue::str("a.rs\nb.rs"))]),
            &cfg,
        )
        .unwrap();
        assert!(batch.contains("# a.rs (lines 1-4 of 4) sha256:"), "{batch}");
        assert!(batch.contains("# b.rs (lines 1-1 of 1) sha256:"), "{batch}");

        let sha_a = batch
            .lines()
            .next()
            .unwrap()
            .split("sha256:")
            .nth(1)
            .unwrap()
            .trim()
            .to_string();

        // Stale sha256 must fail with CAS conflict
        let cas_err = tool_edit_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("a.rs")),
                ("start_line", JsonValue::int(2)),
                ("end_line", JsonValue::int(3)),
                ("new_text", JsonValue::str("replaced_2_3")),
                ("expected_sha256", JsonValue::str("000000000000")),
            ]),
            &cfg,
        )
        .unwrap_err();
        assert!(cas_err.contains("CAS conflict"), "{cas_err}");

        // Matching sha256 + line-range replacement succeeds without old_text
        let edit_ok = tool_edit_file(
            &JsonValue::object(vec![
                ("path", JsonValue::str("a.rs")),
                ("start_line", JsonValue::int(2)),
                ("end_line", JsonValue::int(3)),
                ("new_text", JsonValue::str("new2\nnew3")),
                ("expected_sha256", JsonValue::String(sha_a)),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(edit_ok.contains("replaced lines 2-3"), "{edit_ok}");
        let after_a = fs::read_to_string(root.join("a.rs")).unwrap();
        assert_eq!(after_a, "line1\nnew2\nnew3\nline4\n");

        // 5. collect_task() with no task_id includes [Workspace] mounts briefing
        let brief = dispatch_json_rpc_payload(
            &JsonValue::parse(
                r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"collect_task","arguments":{}}}"#,
            )
            .unwrap(),
            &cfg,
            &mgr,
        )
        .unwrap()
        .to_json_string();
        assert!(brief.contains("[Workspace] mounts:"), "{brief}");

        mgr.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn initialize_instructions_and_tools_list_schemas() {
        let tmp =
            env::temp_dir().join(format!("localscale_init_tools_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();

        // 1. Standard read-write + exec mode
        let cfg_rw = test_config(root.clone(), true);
        let init_req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("id", JsonValue::int(1)),
            ("method", JsonValue::str("initialize")),
            (
                "params",
                JsonValue::object(vec![("protocolVersion", JsonValue::str("2025-11-25"))]),
            ),
        ]);
        let init_resp = dispatch_json_rpc_payload(&init_req, &cfg_rw, &tasks).unwrap();
        let inst = init_resp
            .get("result")
            .and_then(|r| r.get("instructions"))
            .and_then(|v| v.as_str())
            .expect("initialize must return instructions");
        assert!(
            (700..=1400).contains(&inst.len()),
            "instructions byte len out of range: {}",
            inst.len()
        );
        for needle in [
            "get_instructions",
            "claim_scope",
            "code_mode",
            "outline_symbols",
            "pack_context",
            "impact_check",
            "git_inspect",
            "apply_transaction",
            "cleanroom",
            "partial_promote",
            "gpu_budget_secs",
            "collect_task()",
        ] {
            assert!(
                inst.contains(needle),
                "missing {needle} in instructions: {inst}"
            );
        }

        // 2. --no-exec mode instructions
        let cfg_noexec = test_config(root.clone(), false);
        let init_noexec = dispatch_json_rpc_payload(&init_req, &cfg_noexec, &tasks).unwrap();
        let inst_noexec = init_noexec
            .get("result")
            .and_then(|r| r.get("instructions"))
            .and_then(|v| v.as_str())
            .expect("initialize(--no-exec) must return instructions");
        assert!(inst_noexec.contains("--no-exec"), "{inst_noexec}");

        // 3. Read-only mode instructions
        let mut cfg_ro = test_config(root.clone(), false);
        cfg_ro.mounts = vec![WorkspaceMount::parse_spec(&root.to_string_lossy(), true).unwrap()];
        let init_ro = dispatch_json_rpc_payload(&init_req, &cfg_ro, &tasks).unwrap();
        let inst_ro = init_ro
            .get("result")
            .and_then(|r| r.get("instructions"))
            .and_then(|v| v.as_str())
            .expect("initialize(read-only) must return instructions");
        assert!(inst_ro.contains("read-only"), "{inst_ro}");

        // 4. tools/list: 19 tools with exec, 16 tools with --no-exec; verify strict non-empty inputSchema
        let list_req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("id", JsonValue::int(2)),
            ("method", JsonValue::str("tools/list")),
        ]);
        for (cfg, expected_len) in [(&cfg_rw, 20usize), (&cfg_noexec, 17usize)] {
            let list_resp = dispatch_json_rpc_payload(&list_req, cfg, &tasks).unwrap();
            let tools = list_resp
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(|v| match v {
                    JsonValue::Array(a) => Some(a),
                    _ => None,
                })
                .expect("tools/list must return tools array");
            assert_eq!(tools.len(), expected_len, "unexpected tool count");
            assert_eq!(
                tools[0].get("name").and_then(|v| v.as_str()),
                Some("get_instructions"),
                "get_instructions must be listed first in tools/list"
            );
            assert_eq!(
                tools[1].get("name").and_then(|v| v.as_str()),
                Some("claim_scope"),
                "claim_scope must be listed second in tools/list"
            );
            for t in tools {
                let name = t.get("name").and_then(|v| v.as_str()).unwrap();
                let schema = t.get("inputSchema").expect("missing inputSchema");
                assert_eq!(
                    schema.get("type").and_then(|v| v.as_str()),
                    Some("object"),
                    "tool {name} inputSchema.type"
                );
                let props = schema
                    .get("properties")
                    .and_then(|v| v.as_object())
                    .unwrap_or_else(|| panic!("tool {name} missing inputSchema.properties"));
                assert!(
                    !props.is_empty(),
                    "tool {name} must not have empty properties schema"
                );
                assert!(
                    matches!(schema.get("required"), Some(JsonValue::Array(_))),
                    "tool {name} inputSchema.required"
                );
                assert_eq!(
                    schema.get("additionalProperties").and_then(|v| v.as_bool()),
                    Some(false),
                    "tool {name} inputSchema.additionalProperties"
                );
            }
            for core_tool in [
                "get_instructions",
                "claim_scope",
                "code_mode",
                "outline_symbols",
                "pack_context",
                "impact_check",
                "git_inspect",
                "git_space",
                "apply_transaction",
            ] {
                assert!(
                    tools
                        .iter()
                        .any(|t| t.get("name").and_then(|v| v.as_str()) == Some(core_tool)),
                    "missing tool {core_tool}"
                );
            }
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn polyglot_symbol_scanner_rust_lexing_cuda_ts_and_python() {
        use crate::symbols::{
            SourceLang, detect_source_lang, extract_symbols, find_matching_symbol,
        };
        use std::path::Path;

        assert_eq!(detect_source_lang(Path::new("a.rs")), SourceLang::Rust);
        assert_eq!(detect_source_lang(Path::new("k.cu")), SourceLang::CudaCpp);
        assert_eq!(
            detect_source_lang(Path::new("u.tsx")),
            SourceLang::TypeScript
        );
        assert_eq!(detect_source_lang(Path::new("m.py")), SourceLang::Python);

        // Complex Rust lexing: lifetimes vs char literals, raw strings with braces, nested block comments, attributes
        let rust_tricky = r##"
/* outer /* nested { fn fake_in_comment() {} } */ still comment */
pub struct Engine<'a> {
    tag: &'a str,
}

impl<'a> Engine<'a> {
    #[inline]
    pub fn quote_and_raw(&self, c: char) -> &'static str {
        let ch = '\'';
        let other = 'x';
        let raw = r#"pub fn fake_inside_raw_string() {}"#;
        fn inner_helper_ignored() {}
        if c == ch || c == other { raw } else { "ok" }
    }
}
"##;
        let rs_syms = extract_symbols(rust_tricky, SourceLang::Rust);
        let names: Vec<&str> = rs_syms.iter().map(|s| s.qualified_name.as_str()).collect();
        assert!(names.contains(&"Engine"), "{names:?}");
        assert!(names.contains(&"Engine::quote_and_raw"), "{names:?}");
        assert!(
            !names
                .iter()
                .any(|n| n.contains("fake") || n.contains("inner_helper")),
            "{names:?}"
        );

        let matched = find_matching_symbol(&rs_syms, "Engine::quote_and_raw").unwrap();
        assert!(
            rust_tricky[matched.attr_start_byte..matched.end_byte].contains("#[inline]"),
            "attr_start_byte must include preceding #[inline]"
        );

        let py_tricky = r#"
class Trainer:
    """
    def fake_in_docstring():
        pass
    """
    @staticmethod
    def step(x: int) -> int:
        return x + 1
"#;
        let py_syms = extract_symbols(py_tricky, SourceLang::Python);
        let py_names: Vec<&str> = py_syms.iter().map(|s| s.qualified_name.as_str()).collect();
        assert_eq!(py_names, vec!["Trainer", "Trainer::step"]);
    }

    #[cfg(unix)]
    #[test]
    fn p0_pipeline_outline_pack_and_apply_transaction_e2e() {
        let tmp = env::temp_dir().join(format!("localscale_p0_e2e_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        let rs_orig = r#"use std::fmt::Display;

pub struct Params {
    pub scale: i32,
}

pub fn alpha(x: i32) -> i32 {
    x + 1
}

pub fn beta(x: i32) -> i32 {
    x * 2
}

pub fn gamma(x: i32) -> i32 {
    x - 1
}
"#;
        let main_rs = r#"mod math;
fn main() {
    let v = math::alpha(10) + math::beta(2) + math::gamma(5);
    println!("{v}");
}
"#;
        let cu_src = r#"template <typename T>
__global__ void saxpy_kernel(int n, T a, const T* x, T* y) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) y[i] = a * x[i] + y[i];
}
"#;
        let ts_src = r#"export interface Config {
    retries: number;
}

export const formatTag = (name: string): string => {
    return `[${name}]`;
};
"#;
        let py_src = r#"class Runner:
    def run(self, value: int) -> int:
        return value + 42
"#;
        fs::write(root.join("src/math.rs"), rs_orig).unwrap();
        fs::write(root.join("src/main.rs"), main_rs).unwrap();
        fs::write(root.join("src/kernel.cu"), cu_src).unwrap();
        fs::write(root.join("src/util.ts"), ts_src).unwrap();
        fs::write(root.join("src/runner.py"), py_src).unwrap();

        let cfg = test_config(root.clone(), true);
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();

        let call_tool = |id: i64, name: &str, args: JsonValue| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(id)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, &cfg, &tasks).unwrap();
            let res = resp.get("result").expect("expected JSON-RPC result");
            let is_err = res
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|c| c.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (is_err, text)
        };

        // 1. outline_symbols across mixed-language workspace
        let (is_err, outline) = call_tool(
            1,
            "outline_symbols",
            JsonValue::object(vec![("path", JsonValue::str("src"))]),
        );
        assert!(!is_err, "outline_symbols failed: {outline}");
        for sym in [
            "alpha",
            "beta",
            "gamma",
            "saxpy_kernel",
            "formatTag",
            "Runner::run",
        ] {
            assert!(outline.contains(sym), "missing symbol {sym} in:\n{outline}");
        }

        // 2. pack_context extracting multiple symbols from same file + callers + small struct inline
        let (is_err, packed) = call_tool(
            2,
            "pack_context",
            JsonValue::object(vec![
                (
                    "targets",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("path", JsonValue::str("src/math.rs")),
                            ("symbol", JsonValue::str("alpha, beta")),
                            ("note", JsonValue::str("scale constants")),
                        ]),
                        JsonValue::object(vec![
                            ("path", JsonValue::str("src/kernel.cu")),
                            ("symbol", JsonValue::str("saxpy_kernel")),
                        ]),
                    ]),
                ),
                ("include_siblings", JsonValue::Bool(true)),
                ("include_callers", JsonValue::Bool(true)),
            ]),
        );
        assert!(!is_err, "pack_context failed: {packed}");
        assert!(
            packed.contains("pub scale: i32"),
            "small struct Params should be inlined:\n{packed}"
        );
        assert!(
            packed.contains("pub fn gamma"),
            "sibling gamma signature expected:\n{packed}"
        );
        assert!(
            packed.contains("src/main.rs:3"),
            "1-hop caller in main.rs expected:\n{packed}"
        );
        assert!(packed.contains("saxpy_kernel"), "{packed}");

        // 3. apply_transaction: 3 parallel subagent replace_symbol merges on same file + real rustc check!
        let (is_err, merge_out) = call_tool(
            3,
            "apply_transaction",
            JsonValue::object(vec![
                (
                    "operations",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("op", JsonValue::str("replace_symbol")),
                            ("agent_id", JsonValue::str("worker_a")),
                            ("path", JsonValue::str("src/math.rs")),
                            ("symbol", JsonValue::str("alpha")),
                            (
                                "new_code",
                                JsonValue::str(
                                    "pub fn alpha(x: i32) -> i32 {\n    let step = 10;\n    x + step\n}",
                                ),
                            ),
                        ]),
                        JsonValue::object(vec![
                            ("op", JsonValue::str("replace_symbol")),
                            ("agent_id", JsonValue::str("worker_b")),
                            ("path", JsonValue::str("src/math.rs")),
                            ("symbol", JsonValue::str("gamma")),
                            (
                                "new_code",
                                JsonValue::str("pub fn gamma(x: i32) -> i32 {\n    x - 5\n}"),
                            ),
                        ]),
                    ]),
                ),
                (
                    "verify_command",
                    JsonValue::str(
                        "rustc --edition 2024 --crate-type bin --emit=metadata src/main.rs -o /tmp/ls_p0_test.rmeta && rm -f /tmp/ls_p0_test.rmeta",
                    ),
                ),
            ]),
        );
        assert!(!is_err, "parallel replace_symbol merge failed: {merge_out}");
        let after_merge = fs::read_to_string(root.join("src/math.rs")).unwrap();
        assert!(after_merge.contains("let step = 10;"), "{after_merge}");
        assert!(after_merge.contains("x - 5"), "{after_merge}");
        assert!(
            after_merge.contains("x * 2"),
            "untouched beta must remain intact:\n{after_merge}"
        );

        // 4. apply_transaction: verify_command failure rolls back modified AND newly created files
        let (is_err, rb_out) = call_tool(
            4,
            "apply_transaction",
            JsonValue::object(vec![
                (
                    "operations",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("op", JsonValue::str("replace_symbol")),
                            ("agent_id", JsonValue::str("bad_worker")),
                            ("path", JsonValue::str("src/math.rs")),
                            ("symbol", JsonValue::str("beta")),
                            (
                                "new_code",
                                JsonValue::str(
                                    "pub fn beta(x: i32) -> i32 {\n    \"type_mismatch\"\n}",
                                ),
                            ),
                        ]),
                        JsonValue::object(vec![
                            ("op", JsonValue::str("write")),
                            ("path", JsonValue::str("src/new_helper/extra.rs")),
                            ("content", JsonValue::str("pub fn extra() {}\n")),
                        ]),
                    ]),
                ),
                (
                    "verify_command",
                    JsonValue::str(
                        "rustc --edition 2024 --crate-type bin --emit=metadata src/main.rs -o /tmp/ls_p0_rb.rmeta",
                    ),
                ),
            ]),
        );
        assert!(is_err, "expected verify failure rollback, got ok: {rb_out}");
        assert!(rb_out.contains("rolled_back: true"), "{rb_out}");
        assert!(
            rb_out.contains("bad_worker"),
            "attribution must identify bad_worker:\n{rb_out}"
        );
        assert_eq!(
            fs::read_to_string(root.join("src/math.rs")).unwrap(),
            after_merge,
            "src/math.rs must be byte-identical after rollback"
        );
        assert!(
            !root.join("src/new_helper").exists(),
            "created directory and file must be removed on rollback"
        );

        // 5. apply_transaction with partial_promote=true: 2 healthy workers + 1 broken worker on same file
        // -> rustc diagnostic pinpoints broken worker_2, quarantines it, and promotes worker_1 + worker_3!
        let (is_err, pp_out) = call_tool(
            5,
            "apply_transaction",
            JsonValue::object(vec![
                (
                    "operations",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("op", JsonValue::str("replace_symbol")),
                            ("agent_id", JsonValue::str("worker_1")),
                            ("path", JsonValue::str("src/math.rs")),
                            ("symbol", JsonValue::str("alpha")),
                            (
                                "new_code",
                                JsonValue::str("pub fn alpha(x: i32) -> i32 {\n    x + 100\n}"),
                            ),
                        ]),
                        JsonValue::object(vec![
                            ("op", JsonValue::str("replace_symbol")),
                            ("agent_id", JsonValue::str("worker_2_broken")),
                            ("path", JsonValue::str("src/math.rs")),
                            ("symbol", JsonValue::str("beta")),
                            (
                                "new_code",
                                JsonValue::str(
                                    "pub fn beta(x: i32) -> i32 {\n    undefined_symbol_xyz + 1\n}",
                                ),
                            ),
                        ]),
                        JsonValue::object(vec![
                            ("op", JsonValue::str("replace_symbol")),
                            ("agent_id", JsonValue::str("worker_3")),
                            ("path", JsonValue::str("src/math.rs")),
                            ("symbol", JsonValue::str("gamma")),
                            (
                                "new_code",
                                JsonValue::str("pub fn gamma(x: i32) -> i32 {\n    x - 50\n}"),
                            ),
                        ]),
                    ]),
                ),
                (
                    "verify_command",
                    JsonValue::str(
                        "rustc --edition 2024 --error-format=json --crate-type bin --emit=metadata src/main.rs -o /tmp/ls_p0_pp.rmeta && rm -f /tmp/ls_p0_pp.rmeta",
                    ),
                ),
                ("partial_promote", JsonValue::Bool(true)),
            ]),
        );
        assert!(
            !is_err,
            "partial_promote should succeed with healthy subset: {pp_out}"
        );
        assert!(pp_out.contains("status: partially_promoted"), "{pp_out}");
        assert!(pp_out.contains("worker_2_broken"), "{pp_out}");
        let after_pp = fs::read_to_string(root.join("src/math.rs")).unwrap();
        assert!(
            after_pp.contains("x + 100"),
            "worker_1 must be promoted:\n{after_pp}"
        );
        assert!(
            after_pp.contains("x - 50"),
            "worker_3 must be promoted:\n{after_pp}"
        );
        assert!(
            after_pp.contains("x * 2"),
            "broken beta must stay at original:\n{after_pp}"
        );
        assert!(!after_pp.contains("undefined_symbol_xyz"), "{after_pp}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cleanroom_isolation_and_per_ip_rate_limiter() {
        use crate::oauth::{MAX_RATE_LIMIT_BUCKETS, extract_rate_limit_key};
        use crate::tx::{
            CleanroomWorkspace, FastRmetaOutcome, TxIsolation, detect_zero_dep_crate,
            run_fast_rmeta,
        };
        use std::collections::{HashMap, HashSet};
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
        use std::time::{SystemTime, UNIX_EPOCH};

        // Part A: Backward-compatible global API
        let mut rl = AuthRateLimiter::default();
        let t = 1_000;
        for _ in 0..(AUTH_FAIL_THRESHOLD - 1) {
            assert_eq!(rl.record_failure(t), None);
            assert_eq!(rl.check_locked(t), None);
        }
        assert_eq!(rl.record_failure(t), Some(AUTH_LOCKOUT_BASE_SECS));
        assert_eq!(rl.check_locked(t + 5), Some(AUTH_LOCKOUT_BASE_SECS - 5));
        rl.record_success();
        assert_eq!(rl.check_locked(t), None);

        // Part A: Per-client bucket isolation
        let client_a = "ip:203.0.113.99";
        let client_b = "ts:alice@example.com";
        for _ in 0..AUTH_FAIL_THRESHOLD {
            rl.record_failure_key(client_a, t);
        }
        assert_eq!(
            rl.check_locked_key(client_a, t),
            Some(AUTH_LOCKOUT_BASE_SECS)
        );
        assert_eq!(rl.check_locked_key(client_b, t), None);
        assert_eq!(rl.check_locked_key("loopback", t), None);

        // Part A: Header trust boundary (only trust proxy headers when TCP peer is loopback)
        let mut req_headers = HttpRequest::default();
        req_headers
            .headers
            .insert("x-forwarded-for".into(), "1.2.3.4, 5.6.7.8".into());
        req_headers
            .headers
            .insert("tailscale-user-login".into(), "User@Example.com".into());

        let direct_peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 43210));
        assert_eq!(
            extract_rate_limit_key(Some(direct_peer), &req_headers),
            "198.51.100.7"
        );

        let loopback_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50000));
        assert_eq!(
            extract_rate_limit_key(Some(loopback_v4), &req_headers),
            "ts:user@example.com"
        );

        let loopback_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 50001, 0, 0));
        let mut req_xff = HttpRequest::default();
        req_xff.headers.insert(
            "x-forwarded-for".into(),
            "198.51.100.1, [2001:0db8::0001]:443".into(),
        );
        assert_eq!(
            extract_rate_limit_key(Some(loopback_v6), &req_xff),
            "ip:2001:db8::1"
        );
        req_xff.headers.insert(
            "x-forwarded-for".into(),
            "[2001:0db8::0001]:443, 10.0.0.1".into(),
        );
        assert_eq!(
            extract_rate_limit_key(Some(loopback_v6), &req_xff),
            "ip:10.0.0.1"
        );

        assert_eq!(
            extract_rate_limit_key(Some(loopback_v4), &HttpRequest::default()),
            "loopback"
        );

        // Part A: Bounded 256-bucket LRU eviction preserves active locked buckets
        let mut lru = AuthRateLimiter::default();
        let locked_key = "ip:10.0.0.1";
        for _ in 0..AUTH_FAIL_THRESHOLD {
            lru.record_failure_key(locked_key, 100);
        }
        for i in 1..MAX_RATE_LIMIT_BUCKETS {
            lru.record_failure_key(&format!("ip:192.0.2.{i}"), 100);
        }
        assert_eq!(lru.bucket_count(), MAX_RATE_LIMIT_BUCKETS);
        lru.record_failure_key("ip:198.51.100.250", 110);
        assert_eq!(lru.bucket_count(), MAX_RATE_LIMIT_BUCKETS);
        assert!(lru.check_locked_key(locked_key, 110).is_some());
        assert!(!lru.buckets.contains_key("ip:192.0.2.1"));

        // Part A: Cycling >256 locked buckets triggers global cooldown instead of evicting locked buckets
        let mut flood = AuthRateLimiter::default();
        for i in 0..MAX_RATE_LIMIT_BUCKETS {
            let k = format!("ip:203.0.113.{i}");
            for _ in 0..AUTH_FAIL_THRESHOLD {
                flood.record_failure_key(&k, 200);
            }
        }
        assert_eq!(flood.bucket_count(), MAX_RATE_LIMIT_BUCKETS);
        assert!(flood.record_failure_key("ip:198.51.100.254", 205).is_some());
        assert_eq!(flood.bucket_count(), MAX_RATE_LIMIT_BUCKETS);
        assert!(flood.check_locked_key("ip:203.0.113.0", 205).is_some());
        assert!(flood.check_locked_key("ip:198.51.100.254", 205).is_some());

        // Part B: Cleanroom staging & fast_rmeta + full apply_transaction E2E
        let base = env::temp_dir().join(format!(
            "localscale_tx_cleanroom_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("target/debug")).unwrap();
        fs::write(base.join("target/debug/should_skip"), b"skip").unwrap();
        let root = fs::canonicalize(&base).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n",
        )
        .unwrap();
        let orig_lib = b"pub fn greet() -> &'static str {\n    \"ok\"\n}\n\npub fn add_one(v: i32) -> i32 {\n    v + 1\n}\n";
        let orig_main = b"fn main() {\n    let _ = (demo_app::greet(), demo_app::add_one(1));\n}\n";
        fs::write(root.join("src/lib.rs"), orig_lib).unwrap();
        fs::write(root.join("src/main.rs"), orig_main).unwrap();

        let mut bad_writes = HashMap::new();
        bad_writes.insert(
            root.join("src/lib.rs"),
            b"pub fn greet() -> u32 { \"not_a_u32\" }\n".to_vec(),
        );
        let cleanroom_path;
        {
            let ws = CleanroomWorkspace::create(&root, &bad_writes, &HashSet::new()).unwrap();
            cleanroom_path = ws.root.clone();
            assert!(!ws.root.join("target").exists());
            assert_eq!(ws.staged_count, 1);
            match run_fast_rmeta(&ws.root) {
                FastRmetaOutcome::Executed(res) => assert_ne!(res.exit_code, 0),
                FastRmetaOutcome::Ineligible(r) => panic!("expected eligible, got: {r}"),
            }
        }
        assert!(!cleanroom_path.exists());
        assert_eq!(fs::read(root.join("src/lib.rs")).unwrap(), orig_lib);

        // E2E apply_transaction in cleanroom + fast_rmeta mode:
        // 1) Failed edit never touches live src/lib.rs (mtime & bytes unchanged)
        let mtime_before = fs::metadata(root.join("src/lib.rs"))
            .unwrap()
            .modified()
            .unwrap();
        let cfg = test_config(root.clone(), true);
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();

        let fail_req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("id", JsonValue::int(1)),
            ("method", JsonValue::str("tools/call")),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::str("apply_transaction")),
                    (
                        "arguments",
                        JsonValue::object(vec![
                            (
                                "operations",
                                JsonValue::Array(vec![JsonValue::object(vec![
                                    ("op", JsonValue::str("replace_symbol")),
                                    ("path", JsonValue::str("src/lib.rs")),
                                    ("symbol", JsonValue::str("greet")),
                                    (
                                        "new_code",
                                        JsonValue::str("pub fn greet() -> u32 {\n    \"bad\"\n}"),
                                    ),
                                ])]),
                            ),
                            ("isolation", JsonValue::str("cleanroom")),
                            ("fast_rmeta", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
        ]);
        let fail_resp = dispatch_json_rpc_payload(&fail_req, &cfg, &tasks).unwrap();
        let fail_res = fail_resp.get("result").unwrap();
        assert_eq!(
            fail_res.get("isError").and_then(|v| v.as_bool()),
            Some(true)
        );
        let mtime_after = fs::metadata(root.join("src/lib.rs"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            mtime_before, mtime_after,
            "cleanroom failure must not touch live file mtime"
        );
        assert_eq!(fs::read(root.join("src/lib.rs")).unwrap(), orig_lib);

        // 2) Cleanroom + fast_rmeta + partial_promote: healthy add_one promoted, broken greet quarantined
        let pp_req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("id", JsonValue::int(2)),
            ("method", JsonValue::str("tools/call")),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::str("apply_transaction")),
                    (
                        "arguments",
                        JsonValue::object(vec![
                            (
                                "operations",
                                JsonValue::Array(vec![
                                    JsonValue::object(vec![
                                        ("op", JsonValue::str("replace_symbol")),
                                        ("agent_id", JsonValue::str("bad_greet")),
                                        ("path", JsonValue::str("src/lib.rs")),
                                        ("symbol", JsonValue::str("greet")),
                                        (
                                            "new_code",
                                            JsonValue::str(
                                                "pub fn greet() -> &'static str {\n    missing_ident_999\n}",
                                            ),
                                        ),
                                    ]),
                                    JsonValue::object(vec![
                                        ("op", JsonValue::str("replace_symbol")),
                                        ("agent_id", JsonValue::str("good_add")),
                                        ("path", JsonValue::str("src/lib.rs")),
                                        ("symbol", JsonValue::str("add_one")),
                                        (
                                            "new_code",
                                            JsonValue::str(
                                                "pub fn add_one(v: i32) -> i32 {\n    v + 10\n}",
                                            ),
                                        ),
                                    ]),
                                ]),
                            ),
                            ("isolation", JsonValue::str("cleanroom")),
                            ("fast_rmeta", JsonValue::Bool(true)),
                            ("partial_promote", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
        ]);
        let pp_resp = dispatch_json_rpc_payload(&pp_req, &cfg, &tasks).unwrap();
        let pp_res = pp_resp.get("result").unwrap();
        assert_eq!(
            pp_res.get("isError").and_then(|v| v.as_bool()),
            Some(false),
            "cleanroom partial_promote failed: {:?}",
            pp_res
        );
        let updated_lib = fs::read_to_string(root.join("src/lib.rs")).unwrap();
        assert!(updated_lib.contains("v + 10"), "{updated_lib}");
        assert!(updated_lib.contains("\"ok\""), "{updated_lib}");
        assert!(!updated_lib.contains("missing_ident_999"), "{updated_lib}");

        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nedition = \"2024\"\n\n[dependencies]\nserde = \"1\"\n",
        )
        .unwrap();
        assert!(detect_zero_dep_crate(&root).is_err());
        assert_eq!(TxIsolation::parse(None).unwrap(), TxIsolation::InPlace);
        assert_eq!(
            TxIsolation::parse(Some("in_place")).unwrap(),
            TxIsolation::InPlace
        );
        assert_eq!(
            TxIsolation::parse(Some("cleanroom")).unwrap(),
            TxIsolation::Cleanroom
        );
        assert!(TxIsolation::parse(Some("bogus")).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn p1_git_inspect_and_impact_check_e2e() {
        use std::process::Command;

        let tmp = env::temp_dir().join(format!("localscale_p1_e2e_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let repo_a = tmp.join("repo_a");
        let repo_b = tmp.join("repo_b");
        fs::create_dir_all(repo_a.join("src")).unwrap();
        fs::create_dir_all(repo_b.join("src")).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let repo_a = root.join("repo_a");
        let repo_b = root.join("repo_b");

        let run_git = |dir: &std::path::Path, args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .expect("git must be installed");
            assert!(status.success(), "git {args:?} failed");
        };

        run_git(&repo_a, &["init", "-b", "main"]);
        fs::write(
            repo_a.join("src/core.rs"),
            "pub fn compute_score(x: i32) -> i32 {\n    x + 1\n}\n\npub fn helper_tag() -> &'static str {\n    \"v1\"\n}\n",
        )
        .unwrap();
        fs::write(
            repo_a.join("src/service.rs"),
            "use crate::core::compute_score;\n\n// Mention compute_score in a doc comment\npub fn run_pipeline(v: i32) -> i32 {\n    compute_score(v) * 2\n}\n",
        )
        .unwrap();
        fs::write(
            repo_a.join("src/api.rs"),
            "use crate::service::run_pipeline;\n\npub fn dispatch_request(input: i32) -> i32 {\n    run_pipeline(input)\n}\n\n#[cfg(test)]\nmod tests {\n    use crate::core::compute_score;\n    #[test]\n    fn test_score() {\n        assert_eq!(compute_score(3), 4);\n    }\n}\n",
        )
        .unwrap();
        run_git(&repo_a, &["add", "."]);
        run_git(&repo_a, &["commit", "-m", "initial commit"]);

        // Second commit modifying compute_score so symbol_history has 2 commits
        fs::write(
            repo_a.join("src/core.rs"),
            "pub fn compute_score(x: i32) -> i32 {\n    x + 10\n}\n\npub fn helper_tag() -> &'static str {\n    \"v1\"\n}\n",
        )
        .unwrap();
        run_git(&repo_a, &["add", "src/core.rs"]);
        run_git(&repo_a, &["commit", "-m", "bump compute_score offset"]);

        // Unstaged working tree modification + untracked file
        fs::write(
            repo_a.join("src/core.rs"),
            "pub fn compute_score(x: i32) -> i32 {\n    x + 20\n}\n\npub fn helper_tag() -> &'static str {\n    \"v2\"\n}\n",
        )
        .unwrap();
        fs::write(repo_a.join("NOTES.txt"), "scratch\n").unwrap();

        // Sibling repo_b with same symbol name to verify .git auto-scoping isolation
        run_git(&repo_b, &["init", "-b", "main"]);
        fs::write(
            repo_b.join("src/other.rs"),
            "pub fn unrelated_repo_b() -> i32 {\n    compute_score(999)\n}\n",
        )
        .unwrap();

        // Configure read-only + --no-exec to prove both tools work safely under maximum lockdown
        let mut cfg_ro_noexec = test_config(root.clone(), false);
        cfg_ro_noexec.mounts =
            vec![WorkspaceMount::parse_spec(&root.to_string_lossy(), true).unwrap()];
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();

        let call_tool = |id: i64, name: &str, args: JsonValue| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(id)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, &cfg_ro_noexec, &tasks).unwrap();
            let res = resp.get("result").expect("expected JSON-RPC result");
            let is_err = res
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|c| c.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (is_err, text)
        };

        // 1. git_inspect brief under --no-exec + read-only mount
        let (is_err, brief) = call_tool(
            1,
            "git_inspect",
            JsonValue::object(vec![
                ("mode", JsonValue::str("brief")),
                ("cwd", JsonValue::str("repo_a")),
            ]),
        );
        assert!(!is_err, "git_inspect brief failed: {brief}");
        assert!(brief.contains("branch: main"), "{brief}");
        assert!(brief.contains("bump compute_score offset"), "{brief}");
        assert!(brief.contains("unstaged=1"), "{brief}");
        assert!(brief.contains("untracked=1"), "{brief}");

        // 2. git_inspect diff
        let (is_err, diff) = call_tool(
            2,
            "git_inspect",
            JsonValue::object(vec![
                ("mode", JsonValue::str("diff")),
                ("cwd", JsonValue::str("repo_a")),
                ("path", JsonValue::str("repo_a/src/core.rs")),
            ]),
        );
        assert!(!is_err, "git_inspect diff failed: {diff}");
        assert!(diff.contains("+    x + 20"), "{diff}");

        // 3. git_inspect symbol_history by symbol name (auto-resolves compute_score lines -> git log -L)
        let (is_err, hist) = call_tool(
            3,
            "git_inspect",
            JsonValue::object(vec![
                ("mode", JsonValue::str("symbol_history")),
                ("cwd", JsonValue::str("repo_a")),
                ("path", JsonValue::str("repo_a/src/core.rs")),
                ("symbol", JsonValue::str("compute_score")),
            ]),
        );
        assert!(!is_err, "git_inspect symbol_history failed: {hist}");
        assert!(hist.contains("fn compute_score"), "{hist}");
        assert!(hist.contains("bump compute_score offset"), "{hist}");
        assert!(hist.contains("initial commit"), "{hist}");

        // 4. git_inspect blame by symbol name
        let (is_err, blame) = call_tool(
            4,
            "git_inspect",
            JsonValue::object(vec![
                ("mode", JsonValue::str("blame")),
                ("cwd", JsonValue::str("repo_a")),
                ("path", JsonValue::str("repo_a/src/core.rs")),
                ("symbol", JsonValue::str("helper_tag")),
            ]),
        );
        assert!(!is_err, "git_inspect blame failed: {blame}");
        assert!(blame.contains("fn helper_tag"), "{blame}");

        // 5. git_inspect rejects option injection on base_ref
        let (is_err, bad_ref) = call_tool(
            5,
            "git_inspect",
            JsonValue::object(vec![
                ("mode", JsonValue::str("log")),
                ("cwd", JsonValue::str("repo_a")),
                ("base_ref", JsonValue::str("--output=/tmp/pwn")),
            ]),
        );
        assert!(
            is_err,
            "leading '-' in base_ref must be rejected: {bad_ref}"
        );
        assert!(bad_ref.contains("leading '-' is forbidden"), "{bad_ref}");

        // 6. impact_check 2-hop blast radius + .git auto-scoping + signature arity warning
        let (is_err, impact) = call_tool(
            6,
            "impact_check",
            JsonValue::object(vec![
                (
                    "targets",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("path", JsonValue::str("repo_a/src/core.rs")),
                        ("symbol", JsonValue::str("compute_score")),
                        (
                            "proposed_signature",
                            JsonValue::str("pub fn compute_score(x: i32, weight: i32) -> i32"),
                        ),
                    ])]),
                ),
                ("hops", JsonValue::int(2)),
            ]),
        );
        assert!(!is_err, "impact_check failed: {impact}");
        assert!(
            impact.contains("Signature Warning"),
            "expected parameter count change warning:\n{impact}"
        );
        assert!(
            impact.contains("run_pipeline"),
            "expected Hop 1 caller run_pipeline:\n{impact}"
        );
        assert!(
            impact.contains("[Imports]"),
            "expected Imports classification:\n{impact}"
        );
        assert!(
            impact.contains("[Test Callers]") && impact.contains("tests::test_score"),
            "expected Test Callers classification:\n{impact}"
        );
        assert!(
            impact.contains("[Transitive Impact (Hop 2)]") && impact.contains("dispatch_request"),
            "expected Hop 2 transitive caller dispatch_request:\n{impact}"
        );
        assert!(
            !impact.contains("unrelated_repo_b"),
            "auto-scoping to repo_a/.git must exclude sibling repo_b:\n{impact}"
        );
        assert!(
            impact.contains("[Recommended pack_context / apply_transaction Targets]"),
            "{impact}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn get_instructions_layered_global_workspace_and_project_e2e() {
        let tmp = env::temp_dir().join(format!(
            "localscale_instructions_e2e_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        let global_path = root.join("global_agents.md");
        let ws_dir = root.join(".config").join("localscale");
        let ws_path = ws_dir.join("AGENTS.md");
        let repo_dir = root.join("repo_x");
        let proj_path = repo_dir.join("AGENTS.md");
        let proj_src = repo_dir.join("src");

        fs::create_dir_all(&ws_dir).unwrap();
        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::create_dir_all(&proj_src).unwrap();

        fs::write(&global_path, "GLOBAL_RULE_V1\n").unwrap();
        fs::write(&ws_path, "WORKSPACE_RULE_V1\n").unwrap();
        fs::write(&proj_path, "PROJECT_RULE_V1\n").unwrap();

        let mut cfg = test_config(root.clone(), false);
        cfg.mounts = vec![WorkspaceMount {
            name: "ws".to_string(),
            path: root.clone(),
            read_only: true,
            explicit_name: false,
        }];
        cfg.instructions_file = Some(global_path.clone());
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();

        // 0. initialize with active instructions file stays within compact 700..=1400 byte budget
        let init_req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("id", JsonValue::int(0)),
            ("method", JsonValue::str("initialize")),
            (
                "params",
                JsonValue::object(vec![("protocolVersion", JsonValue::str("2025-11-25"))]),
            ),
        ]);
        let init_resp = dispatch_json_rpc_payload(&init_req, &cfg, &tasks).unwrap();
        let inst_active = init_resp
            .get("result")
            .and_then(|r| r.get("instructions"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(
            (700..=1400).contains(&inst_active.len()),
            "active instructions len out of range: {}",
            inst_active.len()
        );
        assert!(
            inst_active.contains("Custom host/workspace instructions are active"),
            "{inst_active}"
        );

        let extract_text = |resp: &JsonValue| -> String {
            let res = resp.get("result").unwrap();
            assert_eq!(res.get("isError").and_then(|v| v.as_bool()), Some(false));
            res.get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|c| c.get("text"))
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string()
        };

        // 1. Call with no args: returns global + workspace only
        let req_global = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("id", JsonValue::int(1)),
            ("method", JsonValue::str("tools/call")),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::str("get_instructions")),
                    ("arguments", JsonValue::object(vec![])),
                ]),
            ),
        ]);
        let text1 = extract_text(&dispatch_json_rpc_payload(&req_global, &cfg, &tasks).unwrap());
        let g1 = text1.find("GLOBAL_RULE_V1").expect("missing global rule");
        let w1 = text1
            .find("WORKSPACE_RULE_V1")
            .expect("missing workspace rule");
        assert!(g1 < w1, "global must precede workspace:\n{text1}");
        assert!(
            !text1.contains("PROJECT_RULE_V1"),
            "project rule must not appear without path:\n{text1}"
        );

        // 2. Call with path = "repo_x/src": returns global -> workspace -> project
        let req_proj = JsonValue::object(vec![
            ("jsonrpc", JsonValue::str("2.0")),
            ("id", JsonValue::int(2)),
            ("method", JsonValue::str("tools/call")),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::str("get_instructions")),
                    (
                        "arguments",
                        JsonValue::object(vec![("path", JsonValue::str("repo_x/src"))]),
                    ),
                ]),
            ),
        ]);
        let text2 = extract_text(&dispatch_json_rpc_payload(&req_proj, &cfg, &tasks).unwrap());
        let g2 = text2.find("GLOBAL_RULE_V1").unwrap();
        let w2 = text2.find("WORKSPACE_RULE_V1").unwrap();
        let p2 = text2.find("PROJECT_RULE_V1").unwrap();
        assert!(
            g2 < w2 && w2 < p2,
            "order must be global -> workspace -> project:\n{text2}"
        );
        assert_eq!(text2.matches("PROJECT_RULE_V1").count(), 1);
        let old_proj_sha = sha256_hex_short(b"PROJECT_RULE_V1\n");
        assert!(text2.contains(&old_proj_sha), "{text2}");

        // 3. Deduplication: when instructions_file points to workspace AGENTS.md
        let mut dedup_cfg = cfg.clone();
        dedup_cfg.instructions_file = Some(ws_path.clone());
        let text_dedup =
            extract_text(&dispatch_json_rpc_payload(&req_proj, &dedup_cfg, &tasks).unwrap());
        assert_eq!(
            text_dedup.matches("WORKSPACE_RULE_V1").count(),
            1,
            "duplicate canonical path must be emitted only once:\n{text_dedup}"
        );

        // 4. Hot-reload: overwrite repo_x/AGENTS.md and verify new content + sha256 immediately
        fs::write(&proj_path, "PROJECT_RULE_V2_RELOADED\n").unwrap();
        let text3 = extract_text(&dispatch_json_rpc_payload(&req_proj, &cfg, &tasks).unwrap());
        assert!(text3.contains("PROJECT_RULE_V2_RELOADED"), "{text3}");
        assert!(!text3.contains("PROJECT_RULE_V1"), "{text3}");
        let new_proj_sha = sha256_hex_short(b"PROJECT_RULE_V2_RELOADED\n");
        assert_ne!(old_proj_sha, new_proj_sha);
        assert!(text3.contains(&new_proj_sha), "{text3}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scope_ownership_fencing_subdivide_and_disjoint_symbol_leases_e2e() {
        let tmp = env::temp_dir().join(format!("localscale_ownership_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("pkg_a")).unwrap();
        fs::create_dir_all(tmp.join("pkg_b")).unwrap();
        fs::write(
            tmp.join("shared.rs"),
            "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n",
        )
        .unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();
        let mut cfg = test_config(root.clone(), true);

        let rpc_call = |name: &str, args: JsonValue, cfg_ref: &Config| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(1)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, cfg_ref, &tasks).unwrap();
            let res = resp.get("result").expect("missing tool result");
            let is_err = res
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|c| c.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (is_err, text)
        };

        // 1. Thread A claims directory pkg_a/
        let (err_a, claim_a_txt) = rpc_call(
            "claim_scope",
            JsonValue::parse(
                r#"{"action":"claim","owner":"thread-a","scopes":["pkg_a/"],"note":"refactoring pkg_a"}"#,
            )
            .unwrap(),
            &cfg,
        );
        assert!(!err_a, "claim_a failed: {claim_a_txt}");
        let claim_a_json = JsonValue::parse(&claim_a_txt).unwrap();
        let tok_a = claim_a_json
            .get("lease_token")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        assert_eq!(
            claim_a_json.get("lease_id").and_then(|v| v.as_str()),
            Some("L1")
        );

        // Audit log summarizer must redact lease_token and parent_token
        let log_sum = crate::logging::summarize_tool_args(
            "claim_scope",
            &JsonValue::object(vec![
                ("action", JsonValue::str("claim")),
                ("owner", JsonValue::str("sub-1")),
                ("lease_token", JsonValue::str(&tok_a)),
                ("parent_token", JsonValue::str(&tok_a)),
            ]),
        );
        assert!(log_sum.contains("[REDACTED]"), "{log_sum}");
        assert!(!log_sum.contains(&tok_a), "token leaked in log: {log_sum}");

        // Thread B (no token) blocked on pkg_a/lib.rs, allowed on disjoint pkg_b/lib.rs
        let (err_b_blocked, msg_b_blocked) = rpc_call(
            "write_file",
            JsonValue::parse(r#"{"path":"pkg_a/lib.rs","content":"// intrude\n"}"#).unwrap(),
            &cfg,
        );
        assert!(
            err_b_blocked && msg_b_blocked.contains("Ownership conflict"),
            "{msg_b_blocked}"
        );

        let (err_b_ok, _) = rpc_call(
            "write_file",
            JsonValue::parse(r#"{"path":"pkg_b/lib.rs","content":"// disjoint ok\n"}"#).unwrap(),
            &cfg,
        );
        assert!(!err_b_ok);

        // 2. get_instructions and collect_task() surface Active Scope Leases WITHOUT leaking tok_a
        let (err_inst, inst_txt) = rpc_call("get_instructions", JsonValue::object(vec![]), &cfg);
        assert!(!err_inst);
        assert!(inst_txt.contains("## Active Scope Leases"), "{inst_txt}");
        assert!(
            inst_txt.contains("L1") && inst_txt.contains("thread-a"),
            "{inst_txt}"
        );
        assert!(
            !inst_txt.contains(&tok_a),
            "secret token leaked in get_instructions"
        );

        let (err_brief, brief_txt) = rpc_call("collect_task", JsonValue::object(vec![]), &cfg);
        assert!(!err_brief);
        assert!(brief_txt.contains("## Active Scope Leases"), "{brief_txt}");
        assert!(
            !brief_txt.contains(&tok_a),
            "secret token leaked in collect_task"
        );

        // 3. Subdivide pkg_a/ via parent_token into pkg_a/m1.rs and pkg_a/m2.rs
        let (err_sub1, sub1_txt) = rpc_call(
            "claim_scope",
            JsonValue::object(vec![
                ("action", JsonValue::str("claim")),
                ("owner", JsonValue::str("subagent-1")),
                ("parent_token", JsonValue::str(&tok_a)),
                (
                    "scopes",
                    JsonValue::Array(vec![JsonValue::str("pkg_a/m1.rs")]),
                ),
            ]),
            &cfg,
        );
        assert!(!err_sub1, "{sub1_txt}");
        let tok_sub1 = JsonValue::parse(&sub1_txt)
            .unwrap()
            .get("lease_token")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        let (err_sub2, sub2_txt) = rpc_call(
            "claim_scope",
            JsonValue::object(vec![
                ("action", JsonValue::str("claim")),
                ("owner", JsonValue::str("subagent-2")),
                ("parent_token", JsonValue::str(&tok_a)),
                (
                    "scopes",
                    JsonValue::Array(vec![JsonValue::str("pkg_a/m2.rs")]),
                ),
            ]),
            &cfg,
        );
        assert!(!err_sub2, "{sub2_txt}");

        // Subagent 1 can write pkg_a/m1.rs, cannot write pkg_a/m2.rs, and parent cannot clobber delegated m1.rs
        let (err_m1, m1_msg) = rpc_call(
            "write_file",
            JsonValue::object(vec![
                ("path", JsonValue::str("pkg_a/m1.rs")),
                ("content", JsonValue::str("pub fn m1() {}\n")),
                ("lease_token", JsonValue::str(&tok_sub1)),
            ]),
            &cfg,
        );
        assert!(!err_m1, "{m1_msg}");

        let (err_cross, cross_msg) = rpc_call(
            "write_file",
            JsonValue::object(vec![
                ("path", JsonValue::str("pkg_a/m2.rs")),
                ("content", JsonValue::str("pub fn clobber() {}\n")),
                ("lease_token", JsonValue::str(&tok_sub1)),
            ]),
            &cfg,
        );
        assert!(
            err_cross && cross_msg.contains("Ownership scope violation"),
            "{cross_msg}"
        );

        let (err_parent_clobber, pclob_msg) = rpc_call(
            "write_file",
            JsonValue::object(vec![
                ("path", JsonValue::str("pkg_a/m1.rs")),
                ("content", JsonValue::str("pub fn parent_overwrite() {}\n")),
                ("lease_token", JsonValue::str(&tok_a)),
            ]),
            &cfg,
        );
        assert!(
            err_parent_clobber && pclob_msg.contains("Ownership conflict"),
            "{pclob_msg}"
        );

        // Recursive directory delete without ownership is blocked
        let (err_del_dir, del_msg) = rpc_call(
            "delete_path",
            JsonValue::parse(r#"{"path":"pkg_a","recursive":true}"#).unwrap(),
            &cfg,
        );
        assert!(
            err_del_dir && del_msg.contains("Ownership conflict"),
            "{del_msg}"
        );

        // 4. Disjoint symbol leases on the SAME file (shared.rs::alpha vs shared.rs::beta)
        let (err_w1, w1_txt) = rpc_call(
            "claim_scope",
            JsonValue::parse(
                r#"{"action":"claim","owner":"worker-alpha","scopes":["shared.rs::alpha"]}"#,
            )
            .unwrap(),
            &cfg,
        );
        assert!(!err_w1, "{w1_txt}");
        let tok_w1 = JsonValue::parse(&w1_txt)
            .unwrap()
            .get("lease_token")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        let (err_w2, w2_txt) = rpc_call(
            "claim_scope",
            JsonValue::parse(
                r#"{"action":"claim","owner":"worker-beta","scopes":["shared.rs::beta"]}"#,
            )
            .unwrap(),
            &cfg,
        );
        assert!(!err_w2, "{w2_txt}");
        let tok_w2 = JsonValue::parse(&w2_txt)
            .unwrap()
            .get("lease_token")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        // Whole-file edit_file on shared.rs is blocked even with symbol-only token tok_w1
        let (err_whole_edit, whole_msg) = rpc_call(
            "edit_file",
            JsonValue::object(vec![
                ("path", JsonValue::str("shared.rs")),
                ("old_text", JsonValue::str("1")),
                ("new_text", JsonValue::str("99")),
                ("lease_token", JsonValue::str(&tok_w1)),
            ]),
            &cfg,
        );
        assert!(err_whole_edit, "{whole_msg}");

        // Both workers commit replace_symbol with release_lease_on_commit = true
        let (err_tx1, tx1_msg) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                ("lease_token", JsonValue::str(&tok_w1)),
                ("release_lease_on_commit", JsonValue::Bool(true)),
                (
                    "operations",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("op", JsonValue::str("replace_symbol")),
                        ("path", JsonValue::str("shared.rs")),
                        ("symbol", JsonValue::str("alpha")),
                        (
                            "new_code",
                            JsonValue::str("pub fn alpha() -> i32 {\n    10\n}"),
                        ),
                    ])]),
                ),
            ]),
            &cfg,
        );
        assert!(!err_tx1, "{tx1_msg}");

        let (err_tx2, tx2_msg) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                ("lease_token", JsonValue::str(&tok_w2)),
                ("release_lease_on_commit", JsonValue::Bool(true)),
                (
                    "operations",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("op", JsonValue::str("replace_symbol")),
                        ("path", JsonValue::str("shared.rs")),
                        ("symbol", JsonValue::str("beta")),
                        (
                            "new_code",
                            JsonValue::str("pub fn beta() -> i32 {\n    20\n}"),
                        ),
                    ])]),
                ),
            ]),
            &cfg,
        );
        assert!(!err_tx2, "{tx2_msg}");

        let merged_shared = fs::read_to_string(root.join("shared.rs")).unwrap();
        assert!(
            merged_shared.contains("10") && merged_shared.contains("20"),
            "{merged_shared}"
        );

        // Reusing released tok_w1 must fail with Fencing error!
        let (err_stale_w1, stale_w1_msg) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                ("lease_token", JsonValue::str(&tok_w1)),
                (
                    "operations",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("op", JsonValue::str("replace_symbol")),
                        ("path", JsonValue::str("shared.rs")),
                        ("symbol", JsonValue::str("alpha")),
                        (
                            "new_code",
                            JsonValue::str("pub fn alpha() -> i32 {\n    999\n}"),
                        ),
                    ])]),
                ),
            ]),
            &cfg,
        );
        assert!(
            err_stale_w1 && stale_w1_msg.contains("Fencing error"),
            "{stale_w1_msg}"
        );

        // 5. force_break on L1 cascades to child sub-leases and fences stale tokens; --require-lease enforces lease
        let (err_fb, fb_txt) = rpc_call(
            "claim_scope",
            JsonValue::parse(
                r#"{"action":"force_break","lease_id":"L1","confirm_force":true,"reason":"test cascade"}"#,
            )
            .unwrap(),
            &cfg,
        );
        assert!(!err_fb, "{fb_txt}");

        let (err_fenced_child, fenced_msg) = rpc_call(
            "write_file",
            JsonValue::object(vec![
                ("path", JsonValue::str("pkg_a/m1.rs")),
                ("content", JsonValue::str("stale zombie write\n")),
                ("lease_token", JsonValue::str(&tok_sub1)),
            ]),
            &cfg,
        );
        assert!(
            err_fenced_child && fenced_msg.contains("Fencing error"),
            "{fenced_msg}"
        );

        cfg.require_lease = true;
        let (err_strict, strict_msg) = rpc_call(
            "write_file",
            JsonValue::parse(r#"{"path":"pkg_b/unleased.rs","content":"blocked\n"}"#).unwrap(),
            &cfg,
        );
        assert!(
            err_strict && strict_msg.contains("--require-lease"),
            "{strict_msg}"
        );

        tasks.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn symbol_inline_mod_and_trait_inherent_disambiguation_e2e() {
        let tmp = env::temp_dir().join(format!(
            "localscale_sym_disambig_e2e_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let lib_rs = tmp.join("lib.rs");
        fs::write(
            &lib_rs,
            concat!(
                "pub struct Local;\n",
                "impl Local {\n",
                "    pub fn encode(&self) -> i32 { 1 }\n",
                "}\n",
                "mod inner {\n",
                "    pub struct Remote;\n",
                "    impl Remote {\n",
                "        pub fn encode(&self) -> i32 { 2 }\n",
                "    }\n",
                "}\n",
                "pub trait Draw {\n",
                "    fn render(&self) -> i32;\n",
                "}\n",
                "pub struct Widget;\n",
                "impl Widget {\n",
                "    pub fn render(&self) -> i32 { 10 }\n",
                "}\n",
                "impl Draw for Widget {\n",
                "    fn render(&self) -> i32 { 20 }\n",
                "}\n",
            ),
        )
        .unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();
        let cfg = test_config(root.clone(), true);

        let rpc_call = |name: &str, args: JsonValue| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(1)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, &cfg, &tasks).unwrap();
            let res = resp.get("result").expect("missing tool result");
            let is_err = res
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|c| c.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (is_err, text)
        };

        let (err_out, outline) = rpc_call(
            "outline_symbols",
            JsonValue::parse(r#"{"path":"lib.rs"}"#).unwrap(),
        );
        assert!(!err_out, "{outline}");
        assert!(outline.contains("inner::Remote::encode"), "{outline}");
        assert!(outline.contains("(inherent Widget)::render"), "{outline}");
        assert!(outline.contains("(Draw as Widget)::render"), "{outline}");

        let (err_enc, ambig_encode) = rpc_call(
            "apply_transaction",
            JsonValue::parse(
                r#"{"operations":[{"op":"replace_symbol","path":"lib.rs","symbol":"encode","new_code":"pub fn encode(&self) -> i32 { 99 }"}]}"#,
            )
            .unwrap(),
        );
        assert!(
            err_enc && ambig_encode.contains("ambiguous symbol"),
            "{ambig_encode}"
        );
        assert!(
            ambig_encode.contains("inner::Remote::encode"),
            "{ambig_encode}"
        );

        let (err_ren, ambig_render) = rpc_call(
            "apply_transaction",
            JsonValue::parse(
                r#"{"operations":[{"op":"replace_symbol","path":"lib.rs","symbol":"Widget::render","new_code":"fn render(&self) -> i32 { 99 }"}]}"#,
            )
            .unwrap(),
        );
        assert!(
            err_ren && ambig_render.contains("ambiguous symbol"),
            "{ambig_render}"
        );
        assert!(
            ambig_render.contains("(inherent Widget)::render"),
            "{ambig_render}"
        );
        assert!(
            ambig_render.contains("(Draw as Widget)::render"),
            "{ambig_render}"
        );

        let (err_ok, tx_ok) = rpc_call(
            "apply_transaction",
            JsonValue::parse(
                r#"{"operations":[
                    {"op":"replace_symbol","path":"lib.rs","symbol":"inner::Remote::encode","new_code":"    pub fn encode(&self) -> i32 { 200 }"},
                    {"op":"replace_symbol","path":"lib.rs","symbol":"(inherent Widget)::render","new_code":"    pub fn render(&self) -> i32 { 100 }"},
                    {"op":"replace_symbol","path":"lib.rs","symbol":"<Widget as Draw>::render","new_code":"    fn render(&self) -> i32 { 300 }"}
                ]}"#,
            )
            .unwrap(),
        );
        assert!(!err_ok, "{tx_ok}");

        let updated = fs::read_to_string(root.join("lib.rs")).unwrap();
        assert!(
            updated.contains("pub fn encode(&self) -> i32 { 1 }"),
            "{updated}"
        );
        assert!(
            updated.contains("pub fn encode(&self) -> i32 { 200 }"),
            "{updated}"
        );
        assert!(
            updated.contains("pub fn render(&self) -> i32 { 100 }"),
            "{updated}"
        );
        assert!(
            updated.contains("fn render(&self) -> i32 { 300 }"),
            "{updated}"
        );

        tasks.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn code_mode_js_sandbox_pipeline_ownership_and_no_exec_e2e() {
        let tmp = env::temp_dir().join(format!("localscale_code_mode_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("target.txt"), "needle one\nother\nneedle two\n").unwrap();
        fs::write(tmp.join("locked.txt"), "original\n").unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();
        let cfg = test_config(root.clone(), true);
        let cfg_noexec = test_config(root.clone(), false);

        let rpc_call = |name: &str, args: JsonValue, c: &Config| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(1)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, c, &tasks).unwrap();
            let res = resp.get("result").expect("missing tool result");
            let is_err = res
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|c| c.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (is_err, text)
        };

        // (a) 1-RTT declarative steps pipeline: claim_scope -> ${lease.lease_token} -> apply_transaction(release_lease_on_commit)
        let (err_steps, steps_out) = rpc_call(
            "code_mode",
            JsonValue::parse(
                r#"{"steps":[
                    {"id":"lease","tool":"claim_scope","arguments":{"action":"claim","owner":"pipe-1","scopes":["target.txt"]}},
                    {"tool":"apply_transaction","arguments":{
                        "lease_token":"${lease.lease_token}",
                        "release_lease_on_commit":true,
                        "operations":[{"op":"edit","path":"target.txt","old_text":"needle one","new_text":"needle ONE"}]
                    }}
                ]}"#,
            )
            .unwrap(),
            &cfg,
        );
        assert!(!err_steps, "{steps_out}");
        assert!(
            fs::read_to_string(root.join("target.txt"))
                .unwrap()
                .contains("needle ONE")
        );

        let (err_list, list_out) = rpc_call(
            "claim_scope",
            JsonValue::parse(r#"{"action":"list"}"#).unwrap(),
            &cfg,
        );
        assert!(
            !err_list && list_out.contains("\"active_count\":0"),
            "{list_out}"
        );

        // (b) JS subset Code Mode: await tools.*, .split/.filter/.map, destructuring, template literals, console.log, return
        let js_script = r#"
            const hits = await tools.search_text({ query: "needle", path: "target.txt" });
            const lines = hits.split("\n").filter(l => l.includes("needle")).map(l => l.trim());
            const { active_count } = JSON.parse(await tools.claim_scope({ action: "list" }));
            console.log(`matched=${lines.length}`);
            return { count: lines.length, active_count };
        "#;
        let (err_js, js_out) = rpc_call(
            "code_mode",
            JsonValue::object(vec![("code", JsonValue::str(js_script))]),
            &cfg,
        );
        assert!(!err_js, "{js_out}");
        assert!(js_out.contains("matched=2"), "{js_out}");
        assert!(js_out.contains("\"count\":2"), "{js_out}");
        assert!(js_out.contains("\"active_count\":0"), "{js_out}");

        // (c) Ownership conflict enforced inside code_mode JS
        let (err_lock, _) = rpc_call(
            "claim_scope",
            JsonValue::parse(r#"{"action":"claim","owner":"holder-b","scopes":["locked.txt"]}"#)
                .unwrap(),
            &cfg,
        );
        assert!(!err_lock);

        let (err_blocked, blocked_msg) = rpc_call(
            "code_mode",
            JsonValue::object(vec![(
                "code",
                JsonValue::str(
                    r#"await tools.write_file({ path: "locked.txt", content: "unauthorized" });"#,
                ),
            )]),
            &cfg,
        );
        assert!(
            err_blocked && blocked_msg.contains("Ownership conflict"),
            "{blocked_msg}"
        );
        assert_eq!(
            fs::read_to_string(root.join("locked.txt")).unwrap(),
            "original\n"
        );

        // (d) --no-exec allows code_mode safe tools, blocks inner run_command, and gas limit stops infinite loop
        let (err_noexec_ok, noexec_ok_out) = rpc_call(
            "code_mode",
            JsonValue::object(vec![(
                "code",
                JsonValue::str(
                    r#"const txt = await tools.read_file({ path: "locked.txt" }); return txt.trim();"#,
                ),
            )]),
            &cfg_noexec,
        );
        assert!(
            !err_noexec_ok && noexec_ok_out.contains("original"),
            "{noexec_ok_out}"
        );

        let (err_noexec_cmd, noexec_cmd_msg) = rpc_call(
            "code_mode",
            JsonValue::object(vec![(
                "code",
                JsonValue::str(r#"await tools.run_command({ command: "true" });"#),
            )]),
            &cfg_noexec,
        );
        assert!(
            err_noexec_cmd && noexec_cmd_msg.contains("disabled by --no-exec"),
            "{noexec_cmd_msg}"
        );

        let (err_gas, gas_msg) = rpc_call(
            "code_mode",
            JsonValue::object(vec![("code", JsonValue::str("while (true) {}"))]),
            &cfg_noexec,
        );
        assert!(err_gas && gas_msg.contains("gas limit"), "{gas_msg}");

        tasks.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tx_symbol_cas_blitz_patch_warm_cleanroom_verify_mux_and_micro_repair_e2e() {
        let tmp = env::temp_dir().join(format!("localscale_tx_gap235_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::write(
            tmp.join("Cargo.toml"),
            "[package]\nname = \"demo_gap_crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/lib.rs"),
            "pub struct Engine;\n\nimpl Engine {\n    pub fn alpha() -> i32 {\n        1\n    }\n\n    pub fn beta() -> i32 {\n        2\n    }\n}\n",
        )
        .unwrap();

        let state_dir = tmp.join(".state");
        fs::create_dir_all(&state_dir).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();
        let mut cfg = test_config(root.clone(), true);
        cfg.state_dir = Some(state_dir);

        let rpc_call = |name: &str, args: JsonValue| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(1)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, &cfg, &tasks).unwrap();
            let res = resp.get("result").expect("missing tool result");
            let is_err = res
                .get("isError")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let txt = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|first| first.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            (is_err, txt)
        };

        // 1. pack_context with target_specs + instruction notes + sym_sha256 extraction
        let (err_pack, pack_out) = rpc_call(
            "pack_context",
            JsonValue::parse(
                r#"{"target_specs":["src/lib.rs::Engine::alpha::update alpha return","src/lib.rs::Engine::beta"],"budget_tokens":1200}"#,
            )
            .unwrap(),
        );
        assert!(!err_pack, "{pack_out}");
        assert!(pack_out.contains("update alpha return"), "{pack_out}");
        assert!(pack_out.contains("sym_sha256:"), "{pack_out}");

        let extract_sym_sha = |text: &str, sym_label: &str| -> String {
            for line in text.lines() {
                if line.contains(sym_label)
                    && let Some(pos) = line.find("sym_sha256:")
                {
                    let rest = &line[pos + "sym_sha256:".len()..];
                    let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                    if hex.len() >= 6 {
                        return hex;
                    }
                }
            }
            panic!("sym_sha256 not found for {sym_label} in:\n{text}");
        };
        let alpha_sha = extract_sym_sha(&pack_out, "Engine::alpha");
        let beta_sha = extract_sym_sha(&pack_out, "Engine::beta");

        // 2. Commit 1: replace Engine::alpha with col-0 unindented source (auto-indented!) + warm cleanroom fast_rmeta
        let (err_tx1, tx1_out) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                (
                    "operations",
                    JsonValue::Array(vec![JsonValue::object(vec![
                        ("op", JsonValue::str("replace_symbol")),
                        ("path", JsonValue::str("src/lib.rs")),
                        ("symbol", JsonValue::str("Engine::alpha")),
                        ("expected_symbol_sha256", JsonValue::str(&alpha_sha)),
                        (
                            "new_code",
                            JsonValue::str("pub fn alpha() -> i32 {\n    10\n}"),
                        ),
                    ])]),
                ),
                ("isolation", JsonValue::str("cleanroom")),
                ("fast_rmeta", JsonValue::Bool(true)),
            ]),
        );
        assert!(!err_tx1, "{tx1_out}");
        let after_tx1 = fs::read_to_string(root.join("src/lib.rs")).unwrap();
        assert!(
            after_tx1.contains("    pub fn alpha() -> i32 {\n        10\n    }"),
            "{after_tx1}"
        );

        // 3. Commit 2: sequential disjoint commit on Engine::beta using ORIGINAL beta_sha + insert_after_symbol
        let (err_tx2, tx2_out) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                (
                    "operations",
                    JsonValue::Array(vec![
                        JsonValue::object(vec![
                            ("op", JsonValue::str("replace_symbol")),
                            ("path", JsonValue::str("src/lib.rs")),
                            ("symbol", JsonValue::str("Engine::beta")),
                            ("expected_symbol_sha256", JsonValue::str(&beta_sha)),
                            (
                                "new_code",
                                JsonValue::str("pub fn beta() -> i32 {\n    20\n}"),
                            ),
                        ]),
                        JsonValue::object(vec![
                            ("op", JsonValue::str("insert_after_symbol")),
                            ("path", JsonValue::str("src/lib.rs")),
                            ("symbol", JsonValue::str("Engine::beta")),
                            (
                                "new_code",
                                JsonValue::str("pub fn gamma() -> i32 {\n    30\n}"),
                            ),
                        ]),
                    ]),
                ),
                ("isolation", JsonValue::str("cleanroom")),
                ("fast_rmeta", JsonValue::Bool(true)),
            ]),
        );
        assert!(!err_tx2, "{tx2_out}");
        let after_tx2 = fs::read_to_string(root.join("src/lib.rs")).unwrap();
        assert!(
            after_tx2.contains("    pub fn gamma() -> i32 {\n        30\n    }"),
            "{after_tx2}"
        );

        // Stale symbol SHA on Engine::beta must now reject cleanly
        let (err_stale, stale_out) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![(
                "operations",
                JsonValue::Array(vec![JsonValue::object(vec![
                    ("op", JsonValue::str("replace_symbol")),
                    ("path", JsonValue::str("src/lib.rs")),
                    ("symbol", JsonValue::str("Engine::beta")),
                    ("expected_symbol_sha256", JsonValue::str(&beta_sha)),
                    ("new_code", JsonValue::str("pub fn beta() -> i32 { 999 }")),
                ])]),
            )]),
        );
        assert!(
            err_stale && stale_out.contains("CAS mismatch"),
            "{stale_out}"
        );

        // 4. Blitz patch_text dry_run unified diff preview + live commit
        let blitz =
            "@replace src/lib.rs::Engine::gamma\npub fn gamma() -> i32 {\n    300\n}\n@end\n";
        let (err_dry, dry_out) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                ("patch_text", JsonValue::str(blitz)),
                ("dry_run", JsonValue::Bool(true)),
            ]),
        );
        assert!(!err_dry, "{dry_out}");
        assert!(
            dry_out.contains("--- diff ---") && dry_out.contains("+        300"),
            "{dry_out}"
        );

        let (err_blitz, blitz_out) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                ("patch_text", JsonValue::str(blitz)),
                ("isolation", JsonValue::str("cleanroom")),
                ("fast_rmeta", JsonValue::Bool(true)),
            ]),
        );
        assert!(!err_blitz, "{blitz_out}");
        assert!(
            fs::read_to_string(root.join("src/lib.rs"))
                .unwrap()
                .contains("300")
        );

        // 5. Broken edit in cleanroom surfaces MicroRepairPacket while leaving live file untouched
        let (err_fail, fail_out) = rpc_call(
            "apply_transaction",
            JsonValue::object(vec![
                (
                    "patch_text",
                    JsonValue::str(
                        "@replace src/lib.rs::Engine::gamma\npub fn gamma() -> i32 {\n    \"not_an_i32\"\n}\n@end\n",
                    ),
                ),
                ("isolation", JsonValue::str("cleanroom")),
                ("fast_rmeta", JsonValue::Bool(true)),
            ]),
        );
        assert!(err_fail, "{fail_out}");
        assert!(fail_out.contains("--- micro_repair ---"), "{fail_out}");
        assert!(fail_out.contains("not_an_i32"), "{fail_out}");
        assert!(
            fs::read_to_string(root.join("src/lib.rs"))
                .unwrap()
                .contains("300")
        );

        // 6. verify_mux_candidates verifies multiple candidates in 1 rustc pass
        let (err_mux, mux_out) = rpc_call(
            "apply_transaction",
            JsonValue::parse(
                r#"{"verify_mux_candidates":[{"name":"cand_a","code":"pub fn f() -> i32 { 42 }"},{"name":"cand_b","code":"pub fn f() -> i32 { \"wrong\" }"},{"name":"cand_c","code":"pub fn f() -> i32 { 7 * 6 }"}]}"#,
            )
            .unwrap(),
        );
        assert!(!err_mux, "{mux_out}");
        assert!(
            mux_out.contains("passed: 2") && mux_out.contains("failed: 1"),
            "{mux_out}"
        );
        assert!(
            mux_out.contains("[PASS] cand_a") && mux_out.contains("[FAIL] cand_b"),
            "{mux_out}"
        );

        tasks.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn polyglot_outline_repo_map_pack_budget_and_comment_stripped_impact_e2e() {
        let tmp = env::temp_dir().join(format!(
            "localscale_polyglot_gap46_e2e_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        fs::write(
            tmp.join("service.go"),
            "package main\n\ntype Worker struct {\n    ID int\n}\n\nfunc (w *Worker) Run(ctx string) error {\n    return nil\n}\n",
        )
        .unwrap();
        fs::write(
            tmp.join("GUIDE.md"),
            "# Architecture\nIntro text.\n\n```bash\n# NotAHeading inside code fence\necho hi\n```\n\n## Storage\nDetails.\n",
        )
        .unwrap();
        fs::write(
            tmp.join("nested.py"),
            "class Outer:\n    class Inner:\n        @deco(\n            flag=True\n        )\n        def execute(self) -> int:\n            return 7\n",
        )
        .unwrap();
        fs::write(
            tmp.join("core.rs"),
            "pub fn compute_magic(x: i32) -> i32 {\n    x + 1\n}\n",
        )
        .unwrap();
        fs::write(
            tmp.join("caller_real.rs"),
            "pub fn run_all() -> i32 {\n    crate::core::compute_magic(41)\n}\n",
        )
        .unwrap();
        fs::write(
            tmp.join("comment_only.rs"),
            "/*\n   compute_magic(999)\n*/\npub fn unrelated() -> &'static str {\n    \"compute_magic(123)\"\n}\n",
        )
        .unwrap();

        let state_dir = tmp.join(".state");
        fs::create_dir_all(&state_dir).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();
        let mut cfg = test_config(root.clone(), false);
        cfg.state_dir = Some(state_dir);

        let rpc_call = |name: &str, args: JsonValue| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(1)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, &cfg, &tasks).unwrap();
            let res = resp.get("result").expect("missing tool result");
            let is_err = res
                .get("isError")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let txt = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|first| first.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            (is_err, txt)
        };

        // Go, Markdown, and depth-2 Python outline_symbols
        let (e_go, out_go) = rpc_call(
            "outline_symbols",
            JsonValue::parse(r#"{"path":"service.go"}"#).unwrap(),
        );
        assert!(!e_go && out_go.contains("Worker::Run"), "{out_go}");

        let (e_md, out_md) = rpc_call(
            "outline_symbols",
            JsonValue::parse(r#"{"path":"GUIDE.md"}"#).unwrap(),
        );
        assert!(
            !e_md && out_md.contains("Architecture") && out_md.contains("Storage"),
            "{out_md}"
        );
        assert!(!out_md.contains("NotAHeading"), "{out_md}");

        let (e_py, out_py) = rpc_call(
            "outline_symbols",
            JsonValue::parse(r#"{"path":"nested.py"}"#).unwrap(),
        );
        assert!(
            !e_py && out_py.contains("Outer::Inner::execute"),
            "{out_py}"
        );

        // Repo-Map mode with budget_tokens
        let (e_map, out_map) = rpc_call(
            "outline_symbols",
            JsonValue::parse(r#"{"budget_tokens":400}"#).unwrap(),
        );
        assert!(!e_map && out_map.contains("core.rs"), "{out_map}");

        // LSI1-backed comment-stripped impact_check: finds caller_real.rs, ignores comment_only.rs
        let (e_imp, out_imp) = rpc_call(
            "impact_check",
            JsonValue::parse(
                r#"{"targets":[{"path":"core.rs","symbol":"compute_magic"}],"budget_tokens":800}"#,
            )
            .unwrap(),
        );
        assert!(!e_imp, "{out_imp}");
        assert!(out_imp.contains("caller_real.rs"), "{out_imp}");
        assert!(!out_imp.contains("comment_only.rs"), "{out_imp}");

        // edit_file dry_run unified diff preview leaves disk unmodified
        let (e_ed, out_ed) = rpc_call(
            "edit_file",
            JsonValue::parse(
                r#"{"path":"core.rs","old_text":"x + 1","new_text":"x + 42","dry_run":true}"#,
            )
            .unwrap(),
        );
        assert!(!e_ed && out_ed.contains("+    x + 42"), "{out_ed}");
        assert!(
            fs::read_to_string(root.join("core.rs"))
                .unwrap()
                .contains("x + 1")
        );

        tasks.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cli_direct_subcommands_and_stdio_flag_e2e() {
        let tmp = env::temp_dir().join(format!("localscale_cli_gap1_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(
            tmp.join("lib.rs"),
            "pub fn greet() -> &'static str {\n    \"hi\"\n}\n",
        )
        .unwrap();
        let root_str = tmp.to_string_lossy().to_string();

        let outline_args = vec![
            "outline".to_string(),
            "--root".to_string(),
            root_str.clone(),
            "lib.rs".to_string(),
        ];
        assert_eq!(
            crate::cli::try_run_cli_subcommand(&outline_args),
            Some(Ok(0))
        );

        let pack_args = vec![
            "pack".to_string(),
            "--root".to_string(),
            root_str.clone(),
            "lib.rs::greet::verify greeting".to_string(),
        ];
        assert_eq!(crate::cli::try_run_cli_subcommand(&pack_args), Some(Ok(0)));

        let impact_args = vec![
            "impact".to_string(),
            "--root".to_string(),
            root_str.clone(),
            "lib.rs::greet".to_string(),
        ];
        assert_eq!(
            crate::cli::try_run_cli_subcommand(&impact_args),
            Some(Ok(0))
        );

        assert!(crate::config::is_stdio_flag_present(&[
            "mcp".to_string(),
            "--stdio".to_string()
        ]));
        assert!(!crate::config::is_stdio_flag_present(&[
            "--no-tailscale".to_string()
        ]));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn epistemic_push_mtp_tx_oracle_feedback_graft_and_dfa_e2e() {
        let tmp = env::temp_dir().join(format!("localscale_mtp_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::write(
            tmp.join("Cargo.toml"),
            "[package]\nname = \"mtp_e2e_crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/lib.rs"),
            "pub struct Receipt(pub u64);\n\npub fn process_payment(amount: u64) -> Result<Receipt, &'static str> {\n    Ok(Receipt(amount))\n}\n\npub fn refund_payment(amount: u64) -> Result<Receipt, &'static str> {\n    Ok(Receipt(amount))\n}\n",
        )
        .unwrap();

        let state_dir = tmp.join(".state");
        fs::create_dir_all(&state_dir).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();
        let mut cfg = test_config(root.clone(), true);
        cfg.state_dir = Some(state_dir);

        let rpc_call = |name: &str, args: JsonValue| -> (bool, String) {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::str("2.0")),
                ("id", JsonValue::int(1)),
                ("method", JsonValue::str("tools/call")),
                (
                    "params",
                    JsonValue::object(vec![("name", JsonValue::str(name)), ("arguments", args)]),
                ),
            ]);
            let resp = dispatch_json_rpc_payload(&req, &cfg, &tasks).unwrap();
            let res = resp.get("result").expect("missing tool result");
            let is_err = res
                .get("isError")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let txt = res
                .get("content")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|first| first.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            (is_err, txt)
        };

        // 1. Verified transaction commit promotes process_payment to Verified tier in ValidityOracle
        let (err_ok, ok_out) = rpc_call(
            "apply_transaction",
            JsonValue::parse(
                r#"{"patch_text":"@replace src/lib.rs::process_payment\npub fn process_payment(amount: u64) -> Result<Receipt, &'static str> {\n    Ok(Receipt(amount + 1))\n}\n@end\n","isolation":"cleanroom","fast_rmeta":true}"#,
            )
            .unwrap(),
        );
        assert!(!err_ok, "{ok_out}");

        // 2. Failed transaction quarantines broken hallucinated identifier `ghost_broken_helper`
        let (err_bad, _bad_out) = rpc_call(
            "apply_transaction",
            JsonValue::parse(
                r#"{"patch_text":"@replace src/lib.rs::refund_payment\npub fn refund_payment(amount: u64) -> Result<Receipt, &'static str> {\n    ghost_broken_helper(amount)\n}\n@end\n","isolation":"cleanroom","fast_rmeta":true}"#,
            )
            .unwrap(),
        );
        assert!(err_bad);

        // 3. Cloud-penetrating pack_context automatically appends Prefix-Cache-Safe Epistemic Push-MTP
        //    tail block (with 1-token subword boundary healing on `process_pay`) AND Quarantine Guard!
        let (err_pack, pack_out) = rpc_call(
            "pack_context",
            JsonValue::parse(
                r#"{"target_specs":["src/lib.rs::process_payment::add telemetry"],"draft_prefix":"process_pay"}"#,
            )
            .unwrap(),
        );
        assert!(!err_pack, "{pack_out}");
        assert!(
            pack_out.contains("[Epistemic Push-MTP — Verified Corpus Continuations]"),
            "{pack_out}"
        );
        assert!(
            pack_out.contains("ment(amount: u64)") && pack_out.contains("healed=true"),
            "{pack_out}"
        );
        assert!(
            pack_out.contains("ghost_broken_helper"),
            "expected quarantined identifier in tail guard:\n{pack_out}"
        );

        // 4. G4 Override-Intent guard bypasses Push-MTP when breaking redesign is requested
        let (err_ovr, ovr_out) = rpc_call(
            "pack_context",
            JsonValue::parse(
                r#"{"draft_prefix":"process_pay","draft_instruction":"シグネチャ変更して一から再設計","draft_json":true}"#,
            )
            .unwrap(),
        );
        assert!(!err_ovr, "{ovr_out}");
        assert!(ovr_out.contains("bypassed_override_intent"), "{ovr_out}");

        // 5. Standalone Healed Lookahead Tree Grafting + 128-bit causal masks via MCP & CLI
        let (err_graft, graft_out) = rpc_call(
            "pack_context",
            JsonValue::parse(
                r#"{"draft_prefix":"pub fn ","mtp_branches":["process_payment:0.90","custom_fn:0.50"],"draft_json":true}"#,
            )
            .unwrap(),
        );
        assert!(!err_graft, "{graft_out}");
        assert!(
            graft_out.contains("\"healed_graft_nodes\"")
                && graft_out.contains("\"causal_mask_lo\""),
            "{graft_out}"
        );

        // 6. 25,000-byte Quarantine Bitmask DFA query
        let (err_dfa, dfa_out) = rpc_call(
            "pack_context",
            JsonValue::parse(r#"{"include_dfa_mask":true,"draft_json":true}"#).unwrap(),
        );
        assert!(!err_dfa, "{dfa_out}");
        assert!(
            dfa_out.contains("\"byte_len\":25000") && dfa_out.contains("ghost_broken_helper"),
            "{dfa_out}"
        );

        // 7. Direct CLI subcommands (`draft`, `graft`, `dfa-mask`)
        let root_str = root.to_string_lossy().to_string();
        assert_eq!(
            crate::cli::try_run_cli_subcommand(&[
                "draft".into(),
                "--root".into(),
                root_str.clone(),
                "--prefix".into(),
                "process_pay".into(),
                "--json".into(),
            ]),
            Some(Ok(0))
        );
        assert_eq!(
            crate::cli::try_run_cli_subcommand(&[
                "graft".into(),
                "--root".into(),
                root_str.clone(),
                "--prefix".into(),
                "pub fn ".into(),
                "--mtp".into(),
                "process_payment:0.9".into(),
                "--json".into(),
            ]),
            Some(Ok(0))
        );
        assert_eq!(
            crate::cli::try_run_cli_subcommand(&[
                "dfa-mask".into(),
                "--root".into(),
                root_str,
                "--json".into(),
            ]),
            Some(Ok(0))
        );

        tasks.shutdown_all();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn missing_host_returns_400_and_poisoned_xfh_returns_403() {
        use std::io::Read;
        use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        let cfg = test_config(PathBuf::from("."), false);
        let state = AppState {
            config: cfg,
            oauth: Mutex::new(OAuthStore::default()),
            oauth_state_path: None,
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            active_conns: AtomicUsize::new(0),
            tasks: Arc::new(TaskManager::default()),
            mcp_hub: Arc::new(McpSessionHub::default()),
        };
        let loopback = Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            50000,
        )));
        let run = |req: &HttpRequest| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).unwrap();
            let (mut srv, _) = listener.accept().unwrap();
            {
                let mut conn = HttpConn {
                    writer: &mut srv,
                    keep_alive: false,
                };
                super::handle_single_request(&mut conn, loopback, req, &state).unwrap();
            }
            let _ = srv.shutdown(std::net::Shutdown::Write);
            drop(srv);
            let mut out = String::new();
            client.read_to_string(&mut out).unwrap();
            out
        };

        let no_host = HttpRequest {
            method: "GET".into(),
            path: "/health".into(),
            ..Default::default()
        };
        let resp_400 = run(&no_host);
        assert!(
            resp_400.starts_with("HTTP/1.1 400 Bad Request"),
            "{resp_400}"
        );

        let mut bad_xfh = HttpRequest {
            method: "GET".into(),
            path: "/health".into(),
            ..Default::default()
        };
        bad_xfh
            .headers
            .insert("host".into(), "127.0.0.1:8787".into());
        bad_xfh
            .headers
            .insert("x-forwarded-host".into(), "evil.example.com".into());
        let resp_403 = run(&bad_xfh);
        assert!(resp_403.starts_with("HTTP/1.1 403 Forbidden"), "{resp_403}");
    }
}
