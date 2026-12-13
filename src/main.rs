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
//!
//! ## ビルド & テスト（依存ゼロ・単一バイナリ）
//! ```bash
//! cargo build --release
//! cargo test
//! ```
//!
//! ## 起動方法（単一コマンドでシークレット生成〜Tailscale Funnel まで自動起動）
//! ```bash
//! # 引数なしで起動（ワンタイムパスフレーズ自動生成 + Tailscale Funnel 自動起動）
//! localscale --root "$PWD"
//!
//! # 固定パスフレーズを使いたい場合:
//! LOCALSCALE_SECRET="your-secret" localscale --root "$PWD"
//!
//! # Tailnet 内限定にしたい場合:
//! localscale --root "$PWD" --tailscale serve
//!
//! # Tailscale を手動管理 / ローカルのみで使いたい場合:
//! localscale --root "$PWD" --tailscale off
//!
//! # 表示された URL（https://<マシン名>.<tailnet>.ts.net/mcp）を MCP クライアントに登録し、
//! # ブラウザの承認画面で表示されたパスフレーズを入力して Approve を押すと接続完了！
//! ```

mod config;
mod crypto;
mod http;
mod json;
mod logging;
mod mcp;
mod oauth;
mod tailscale;
mod tasks;
mod tools;

use std::io::{self, BufReader};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::config::{
    DEFAULT_SCOPE, KEEPALIVE_IDLE_TIMEOUT_SECS, MAX_CONCURRENT_CONNECTIONS, MAX_KEEPALIVE_REQUESTS,
    SERVER_NAME, SERVER_VERSION, SecretSource, TailscaleMode, parse_args, print_usage,
};
use crate::http::{
    ConnectionSlot, HttpConn, HttpReadError, HttpRequest, infer_base_url, is_allowed_host,
    read_http_request_buf, write_http_close_response, write_http_response,
};
use crate::json::{JsonValue, json_escape};
use crate::logging::{security_log, truncate_log_val};
use crate::mcp::{dispatch_json_rpc_payload, json_rpc_error};
use crate::oauth::{
    AppState, AuthRateLimiter, OAuthStore, check_mcp_auth, handle_auth_server_metadata,
    handle_oauth_authorize_get, handle_oauth_authorize_post, handle_oauth_register,
    handle_oauth_token, handle_protected_resource_metadata,
};
use crate::tailscale::{
    SHUTDOWN_REQUESTED, TailscaleGuard, format_tailscale_public_url, inspect_tailscale_status,
    install_signal_handlers,
};
use crate::tasks::TaskManager;

fn main() {
    let mut config = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            print_usage();
            std::process::exit(2);
        }
    };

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

    eprintln!("  workspace root : {}", config.root.display());
    eprintln!("  oauth 2.1      : enabled (RFC 9728 / RFC 8414 / RFC 7591 / PKCE S256)");
    match &config.secret_source {
        SecretSource::CliOrEnv => {
            eprintln!("  passphrase     : (configured via --secret / env)");
        }
        SecretSource::LoadedFromFile(p) => {
            eprintln!("  passphrase     : loaded from {}", p.display());
        }
        SecretSource::GeneratedAndSaved(p) => {
            eprintln!(
                "  passphrase     : {} (generated & saved to {})",
                config.secret,
                p.display()
            );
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
        tasks: Arc::new(TaskManager::default()),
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
    state.tasks.shutdown_all();
    if let Some(mut guard) = tailscale_guard {
        guard.shutdown();
    }
}

fn handle_connection(mut write_stream: TcpStream, state: &AppState) -> io::Result<()> {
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
        handle_single_request(&mut conn, &req, state)?;
        if !conn.keep_alive {
            return Ok(());
        }
    }
}

fn handle_single_request(
    stream: &mut HttpConn<'_>,
    req: &HttpRequest,
    state: &AppState,
) -> io::Result<()> {
    // Host header validation against DNS rebinding
    if let Some(host) = req.headers.get("host")
        && !is_allowed_host(host, state.config.public_url.as_deref())
    {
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

    // CORS preflight
    if req.method == "OPTIONS" {
        return write_http_response(
            stream,
            204,
            "No Content",
            "text/plain",
            &[
                ("Allow", "GET, POST, OPTIONS"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
                (
                    "Access-Control-Allow-Headers",
                    "Content-Type, Authorization, Accept, MCP-Protocol-Version, Mcp-Session-Id",
                ),
            ],
            b"",
        );
    }

    let base_url = infer_base_url(req, &state.config);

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
        return handle_oauth_register(stream, req, state);
    }

    if req.path == "/oauth/authorize" {
        return match req.method.as_str() {
            "GET" => handle_oauth_authorize_get(stream, req, state),
            "POST" => handle_oauth_authorize_post(stream, req, &base_url, state),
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
        return handle_oauth_token(stream, req, &base_url, state);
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
    if let Err((status, reason, msg)) = check_mcp_auth(&req.headers, &base_url, state) {
        security_log(&format!(
            "rejected {status} method={} path={} reason={msg:?}",
            req.method,
            truncate_log_val(&req.path, 80)
        ));
        let body = format!(r#"{{"error":{}}}"#, json_escape(msg));
        let www_auth = format!(
            r#"Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource/mcp", scope="{DEFAULT_SCOPE}""#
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

    if req.method != "POST" {
        return write_http_response(
            stream,
            405,
            "Method Not Allowed",
            "application/json",
            &[("Allow", "POST, OPTIONS")],
            br#"{"error":"method not allowed; use POST /mcp"}"#,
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

    let wants_sse_only = req
        .headers
        .get("accept")
        .map(|a| {
            let low = a.to_ascii_lowercase();
            low.contains("text/event-stream")
                && !low.contains("application/json")
                && !low.contains("*/*")
        })
        .unwrap_or(false);

    match dispatch_json_rpc_payload(&parsed, &state.config, &state.tasks) {
        None => write_http_response(stream, 202, "Accepted", "text/plain", &[], b""),
        Some(resp_json) => {
            if wants_sse_only {
                let mut sse = String::new();
                match &resp_json {
                    JsonValue::Array(items) => {
                        for item in items {
                            sse.push_str("event: message\ndata: ");
                            sse.push_str(&item.to_json_string());
                            sse.push_str("\n\n");
                        }
                    }
                    other => {
                        sse.push_str("event: message\ndata: ");
                        sse.push_str(&other.to_json_string());
                        sse.push_str("\n\n");
                    }
                }
                write_http_response(
                    stream,
                    200,
                    "OK",
                    "text/event-stream",
                    &[("Cache-Control", "no-cache")],
                    sse.as_bytes(),
                )
            } else {
                let serialized = resp_json.to_json_string();
                write_http_response(
                    stream,
                    200,
                    "OK",
                    "application/json",
                    &[],
                    serialized.as_bytes(),
                )
            }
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
    use std::time::{Duration, Instant};

    use crate::config::*;
    use crate::crypto::*;
    use crate::http::*;
    use crate::json::*;
    use crate::logging::*;
    use crate::oauth::*;
    use crate::tailscale::*;
    use crate::tasks::*;
    use crate::tools::*;

    #[test]
    fn sha256_and_pkce_rfc7636_vector() {
        // FIPS 180-4 "abc"
        let digest = sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // RFC 7636 Appendix B test vector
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

        // 1. First run creates secret file with 0600 permissions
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

        // 2. Second run reloads the exact same secret
        let (sec2, src2) = load_or_create_secret(Some(&tmp)).unwrap();
        assert_eq!(sec1, sec2);
        assert!(matches!(src2, SecretSource::LoadedFromFile(_)));

        // 3. OAuthStore save & reload roundtrip (prunes expired tokens)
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

        // Next failure doubles lockout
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

        let cfg = Config {
            bind: "127.0.0.1:0".to_string(),
            root: root.clone(),
            public_url: None,
            secret: "test".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            allow_ts_users: vec![],
            default_timeout_secs: 1,
            max_timeout_secs: 5,
            allow_exec: true,
            allow_static_bearer: false,
            tailscale_mode: TailscaleMode::Off,
            tailscale_https_port: 443,
            tailscale_bg: false,
            tailscale_bin: "tailscale".to_string(),
        };

        let del_args = JsonValue::object(vec![("path", JsonValue::str("alias.txt"))]);
        assert!(tool_delete_path(&del_args, &cfg).is_ok());
        assert!(
            fs::symlink_metadata(&link).is_err(),
            "symlink should be removed"
        );
        assert!(target.exists(), "symlink target must remain intact");

        // Subprocess tree timeout test: grandchild sleep should be killed with process group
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
        let cfg = Config {
            bind: "127.0.0.1:0".to_string(),
            root,
            public_url: None,
            secret: "test".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            allow_ts_users: vec![],
            default_timeout_secs: 5,
            max_timeout_secs: 10,
            allow_exec: false,
            allow_static_bearer: false,
            tailscale_mode: TailscaleMode::Off,
            tailscale_https_port: 443,
            tailscale_bg: false,
            tailscale_bin: "tailscale".to_string(),
        };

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

        let cfg = Config {
            bind: "127.0.0.1:0".to_string(),
            root,
            public_url: None,
            secret: "test".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            allow_ts_users: vec![],
            default_timeout_secs: 5,
            max_timeout_secs: 10,
            allow_exec: true,
            allow_static_bearer: false,
            tailscale_mode: TailscaleMode::Off,
            tailscale_https_port: 443,
            tailscale_bg: false,
            tailscale_bin: "tailscale".to_string(),
        };
        let mgr = Arc::new(TaskManager::default());

        // 1. Spawn fast task and wait_secs=5 to collect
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

        // Incremental offset read from end should return empty stdout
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

        // 2. Spawn long-running task and stop_task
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

        // 1. Direct dangling file symlink pointing outside workspace
        symlink(
            outside_canon.join("nonexistent_pwn.txt"),
            root.join("escape.txt"),
        )
        .unwrap();
        assert!(resolve_workspace_path(&root, "escape.txt", false).is_err());

        // 2. Dangling directory symlink pointing outside workspace + nested child path
        symlink(outside_canon.join("missing_dir"), root.join("escape_dir")).unwrap();
        assert!(resolve_workspace_path(&root, "escape_dir/sub/new.txt", false).is_err());

        // 3. Relative ../.. dangling symlink escaping workspace
        symlink("../../outside_rel_pwn.txt", root.join("rel_escape.txt")).unwrap();
        assert!(resolve_workspace_path(&root, "rel_escape.txt", false).is_err());

        // 4. Symlink loop terminates cleanly without stack overflow
        symlink("loop_b", root.join("loop_a")).unwrap();
        symlink("loop_a", root.join("loop_b")).unwrap();
        assert!(resolve_workspace_path(&root, "loop_a", false).is_err());

        // 5. Legitimate in-workspace dangling symlink remains allowed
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

        // Omitting client_id in body must still enforce confidential client_secret without burning code_1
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

        // Wrong/missing secret or wrong client_id must NOT burn single-use refresh_token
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

        // Re-add active token for conf_client and two unused DCR clients; oldest unused should be evicted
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

        let cfg = Config {
            bind: "127.0.0.1:0".to_string(),
            root: root.clone(),
            public_url: None,
            secret: "test".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            allow_ts_users: vec![],
            default_timeout_secs: 5,
            max_timeout_secs: 10,
            allow_exec: false,
            allow_static_bearer: false,
            tailscale_mode: TailscaleMode::Off,
            tailscale_https_port: 443,
            tailscale_bg: false,
            tailscale_bin: "tailscale".to_string(),
        };

        // 1. Streaming read_file on a > MAX_READ_BYTES file (> 1 MiB)
        let mut big = String::with_capacity(MAX_READ_BYTES + 128 * 1024);
        for i in 1..=25_000 {
            big.push_str(&format!(
                "line_{i:05}_padding_0123456789abcdefghijklmnopqrstuvwxyz\n"
            ));
        }
        assert!(big.len() > MAX_READ_BYTES);
        fs::write(root.join("huge.log"), big.as_bytes()).unwrap();

        // Unbounded read still rejected
        assert!(
            tool_read_file(
                &JsonValue::object(vec![("path", JsonValue::str("huge.log"))]),
                &cfg,
            )
            .is_err()
        );
        // Sliced read succeeds without loading whole file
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

        // 2. Multi-hunk atomic edit_file
        fs::write(root.join("code.rs"), "fn a() {}\nfn b() {}\nfn c() {}\n").unwrap();
        // Failing second hunk must leave file completely untouched on disk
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

        // 3. move_path with overwrite protection & directory creation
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

        // 4. search_text with include_hidden and context_lines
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

        // Feed 1 byte at a time while "running" (hold_incomplete_tail = true)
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

        let cfg = Config {
            bind: "127.0.0.1:0".to_string(),
            root: root.clone(),
            public_url: None,
            secret: "ka_secret".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            allow_ts_users: vec![],
            default_timeout_secs: 5,
            max_timeout_secs: 10,
            allow_exec: false,
            allow_static_bearer: true,
            tailscale_mode: TailscaleMode::Off,
            tailscale_https_port: 443,
            tailscale_bg: false,
            tailscale_bin: "tailscale".to_string(),
        };
        let tasks = Arc::new(TaskManager::default());

        // 1. Direct JSON-RPC 2.0 batch unit checks
        let empty_batch = JsonValue::parse("[]").unwrap();
        let err_empty = crate::mcp::dispatch_json_rpc_payload(&empty_batch, &cfg, &tasks).unwrap();
        assert!(err_empty.to_json_string().contains("-32600"));

        let notif_only =
            JsonValue::parse(r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#)
                .unwrap();
        assert!(crate::mcp::dispatch_json_rpc_payload(&notif_only, &cfg, &tasks).is_none());

        // 2. End-to-end TCP Keep-Alive + pipelining + JSON-RPC batch over a single TcpStream
        let state = Arc::new(AppState {
            config: cfg,
            oauth: Mutex::new(OAuthStore::default()),
            oauth_state_path: None,
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            active_conns: AtomicUsize::new(0),
            tasks,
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
}
