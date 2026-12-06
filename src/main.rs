//! # ts-mcp-server — Zero-Dependency Rust MCP Server for Tailscale (OAuth 2.1)
//!
//! 外部クレートを一切使わず（Rust `std` のみ）、Tailscale 経由で Gemini などの
//! クラウドエージェントから安全にローカルのファイル操作・コマンド実行を行える
//! Streamable HTTP MCP サーバーです。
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
//! rustc --edition 2021 -O ts_mcp_server.rs -o ts-mcp-server
//! rustc --edition 2021 --test ts_mcp_server.rs -o ts-mcp-server-test && ./ts-mcp-server-test
//! ```
//!
//! ## 起動方法（Gemini 等のクラウドエージェント向け）
//! ```bash
//! # 1. OAuth 承認画面で入力するパスフレーズを設定して起動
//! export MCP_AUTH_SECRET="$(openssl rand -hex 16)"
//! ./ts-mcp-server --root "$PWD" --bind 127.0.0.1:8787
//!
//! # 2. Tailscale Funnel で HTTPS 公開（Tailnet 内限定なら `tailscale serve --bg 8787`）
//! tailscale funnel --bg 8787
//!
//! # 3. Gemini 等の MCP クライアントに以下を登録:
//! #    https://<マシン名>.<tailnet>.ts.net/mcp
//! #    ブラウザが開くので、MCP_AUTH_SECRET を入力して Approve を押すと接続完了！
//! ```

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SERVER_NAME: &str = "ts-mcp-server";
const SERVER_VERSION: &str = "0.2.0";
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const MAX_READ_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_CMD_OUTPUT_BYTES: usize = 256 * 1024; // 256 KiB per stream
const MAX_JSON_DEPTH: usize = 64;

const AUTH_CODE_TTL_SECS: u64 = 300; // 5 minutes
const ACCESS_TOKEN_TTL_SECS: u64 = 3600; // 1 hour
const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600; // 30 days
const DEFAULT_SCOPE: &str = "mcp:tools";

const SUPPORTED_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

// ============================================================================
// Configuration & State
// ============================================================================

#[derive(Clone, Debug)]
struct Config {
    bind: String,
    root: PathBuf,
    public_url: Option<String>,
    secret: String,
    allow_ts_users: Vec<String>,
    default_timeout_secs: u64,
    max_timeout_secs: u64,
    allow_exec: bool,
    allow_static_bearer: bool,
}

#[derive(Clone, Debug)]
struct RegisteredClient {
    client_secret: Option<String>,
    client_name: String,
    redirect_uris: Vec<String>,
}

#[derive(Clone, Debug)]
struct AuthCodeEntry {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    resource: Option<String>,
    expires_at: u64,
}

#[derive(Clone, Debug)]
struct TokenEntry {
    client_id: String,
    scope: String,
    resource: Option<String>,
    expires_at: u64,
}

#[derive(Default)]
struct OAuthStore {
    clients: HashMap<String, RegisteredClient>,
    auth_codes: HashMap<String, AuthCodeEntry>,
    access_tokens: HashMap<String, TokenEntry>,
    refresh_tokens: HashMap<String, TokenEntry>,
}

struct AppState {
    config: Config,
    oauth: Mutex<OAuthStore>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn print_usage() {
    eprintln!(
        "Usage: ts-mcp-server [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 --bind <ADDR>             Listen address (default: 127.0.0.1:8787)\n\
         \x20 --root <DIR>              Workspace root directory (default: current dir)\n\
         \x20 --public-url <URL>        Public HTTPS base URL (e.g. https://box.tailnet.ts.net)\n\
         \x20                           Auto-detected from Host/X-Forwarded-Proto if omitted\n\
         \x20 --secret <PASS>           OAuth approval passphrase (env: MCP_AUTH_SECRET or MCP_AUTH_TOKEN)\n\
         \x20 --allow-static-bearer     Also accept --secret directly as Bearer token (for curl/scripts)\n\
         \x20 --allow-ts-user <LOGIN>   Require Tailscale-User-Login header on /mcp (repeatable)\n\
         \x20 --timeout <SECS>          Default command timeout in secs (default: 30)\n\
         \x20 --max-timeout <SECS>      Max command timeout in secs (default: 120)\n\
         \x20 --no-exec                 Disable run_command tool (file tools only)\n\
         \x20 -h, --help                Show this help"
    );
}

fn parse_args() -> Result<Config, String> {
    let mut bind = "127.0.0.1:8787".to_string();
    let mut root_raw = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
    let mut public_url: Option<String> = env::var("MCP_PUBLIC_URL").ok().filter(|s| !s.is_empty());
    let mut secret = env::var("MCP_AUTH_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("MCP_AUTH_TOKEN").ok().filter(|s| !s.is_empty()));
    let mut allow_ts_users = Vec::new();
    let mut default_timeout_secs = 30u64;
    let mut max_timeout_secs = 120u64;
    let mut allow_exec = true;
    let mut allow_static_bearer = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => bind = args.next().ok_or("--bind requires a value")?,
            "--root" => root_raw = PathBuf::from(args.next().ok_or("--root requires a value")?),
            "--public-url" => {
                let u = args.next().ok_or("--public-url requires a value")?;
                public_url = Some(u.trim_end_matches('/').to_string());
            }
            "--secret" | "--token" => {
                secret = Some(args.next().ok_or("--secret requires a value")?);
            }
            "--allow-static-bearer" => allow_static_bearer = true,
            "--allow-ts-user" => {
                allow_ts_users.push(
                    args.next()
                        .ok_or("--allow-ts-user requires a value")?
                        .to_ascii_lowercase(),
                );
            }
            "--timeout" => {
                let v = args.next().ok_or("--timeout requires a value")?;
                default_timeout_secs = v.parse().map_err(|_| "invalid --timeout value")?;
            }
            "--max-timeout" => {
                let v = args.next().ok_or("--max-timeout requires a value")?;
                max_timeout_secs = v.parse().map_err(|_| "invalid --max-timeout value")?;
            }
            "--no-exec" => allow_exec = false,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let secret = secret.ok_or_else(|| {
        "OAuth approval passphrase is required: set MCP_AUTH_SECRET (or pass --secret <PASS>)"
            .to_string()
    })?;

    let root = fs::canonicalize(&root_raw)
        .map_err(|e| format!("failed to canonicalize --root '{}': {e}", root_raw.display()))?;
    if !root.is_dir() {
        return Err(format!("--root '{}' is not a directory", root.display()));
    }
    if default_timeout_secs == 0 || max_timeout_secs == 0 {
        return Err("timeout must be >= 1 second".to_string());
    }
    if default_timeout_secs > max_timeout_secs {
        default_timeout_secs = max_timeout_secs;
    }

    Ok(Config {
        bind,
        root,
        public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
        secret,
        allow_ts_users,
        default_timeout_secs,
        max_timeout_secs,
        allow_exec,
        allow_static_bearer,
    })
}

// ============================================================================
// Main Server Loop
// ============================================================================

fn main() {
    let config = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            print_usage();
            std::process::exit(2);
        }
    };

    let listener = match TcpListener::bind(&config.bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: failed to bind {}: {e}", config.bind);
            std::process::exit(1);
        }
    };

    eprintln!(
        "[{SERVER_NAME} v{SERVER_VERSION}] listening on http://{}/mcp",
        config.bind
    );
    eprintln!("  workspace root : {}", config.root.display());
    eprintln!(
        "  public url     : {}",
        config
            .public_url
            .as_deref()
            .unwrap_or("(auto-detect from Host / X-Forwarded-Proto)")
    );
    eprintln!("  oauth 2.1      : enabled (RFC 9728 / RFC 8414 / RFC 7591 / PKCE S256)");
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
        oauth: Mutex::new(OAuthStore::default()),
    });

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&state);
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, &st) {
                        eprintln!("[warn] connection error: {e}");
                    }
                });
            }
            Err(e) => eprintln!("[warn] accept error: {e}"),
        }
    }
}

// ============================================================================
// HTTP/1.1 Server & Router
// ============================================================================

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn infer_base_url(req: &HttpRequest, config: &Config) -> String {
    if let Some(ref u) = config.public_url {
        return u.clone();
    }
    let host = req
        .headers
        .get("x-forwarded-host")
        .or_else(|| req.headers.get("host"))
        .map(|s| s.trim())
        .unwrap_or(config.bind.as_str());
    let scheme = req
        .headers
        .get("x-forwarded-proto")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| {
            if host.to_ascii_lowercase().contains(".ts.net") {
                "https".to_string()
            } else {
                "http".to_string()
            }
        });
    format!("{scheme}://{host}")
}

fn handle_connection(mut stream: TcpStream, state: &AppState) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(HttpReadError::PayloadTooLarge) => {
            return write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/json",
                &[],
                br#"{"error":"payload too large"}"#,
            );
        }
        Err(HttpReadError::BadRequest(msg)) => {
            let body = format!(r#"{{"error":{}}}"#, json_escape(&msg));
            return write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                &[],
                body.as_bytes(),
            );
        }
        Err(HttpReadError::Io(e)) => return Err(e),
    };

    // Host header validation against DNS rebinding
    if let Some(host) = req.headers.get("host") {
        if !is_allowed_host(host, state.config.public_url.as_deref()) {
            return write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                &[],
                br#"{"error":"forbidden host header"}"#,
            );
        }
    }

    // CORS preflight
    if req.method == "OPTIONS" {
        return write_http_response(
            &mut stream,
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

    let base_url = infer_base_url(&req, &state.config);

    // Health check
    if req.method == "GET" && req.path == "/health" {
        return write_http_response(
            &mut stream,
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
        return handle_protected_resource_metadata(&mut stream, &base_url);
    }

    if req.method == "GET"
        && (req.path == "/.well-known/oauth-authorization-server"
            || req.path == "/.well-known/oauth-authorization-server/mcp"
            || req.path == "/.well-known/openid-configuration")
    {
        return handle_auth_server_metadata(&mut stream, &base_url);
    }

    if req.path == "/oauth/register" {
        if req.method != "POST" {
            return write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "POST, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_oauth_register(&mut stream, &req, state);
    }

    if req.path == "/oauth/authorize" {
        return match req.method.as_str() {
            "GET" => handle_oauth_authorize_get(&mut stream, &req, state),
            "POST" => handle_oauth_authorize_post(&mut stream, &req, &base_url, state),
            _ => write_http_response(
                &mut stream,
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
                &mut stream,
                405,
                "Method Not Allowed",
                "application/json",
                &[("Allow", "POST, OPTIONS")],
                br#"{"error":"method_not_allowed"}"#,
            );
        }
        return handle_oauth_token(&mut stream, &req, &base_url, state);
    }

    // ------------------------------------------------------------------------
    // MCP Endpoint (/mcp or /)
    // ------------------------------------------------------------------------
    if req.path != "/mcp" && req.path != "/" {
        return write_http_response(
            &mut stream,
            404,
            "Not Found",
            "application/json",
            &[],
            br#"{"error":"not found; use POST /mcp"}"#,
        );
    }

    // Authenticate before processing MCP methods
    if let Err((status, reason, msg)) = check_mcp_auth(&req.headers, &base_url, state) {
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
            &mut stream,
            status,
            reason,
            "application/json",
            &extra,
            body.as_bytes(),
        );
    }

    if req.method != "POST" {
        return write_http_response(
            &mut stream,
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
                &mut stream,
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
                &mut stream,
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

    match dispatch_json_rpc(&parsed, &state.config) {
        None => write_http_response(&mut stream, 202, "Accepted", "text/plain", &[], b""),
        Some(resp_json) => {
            let serialized = resp_json.to_json_string();
            if wants_sse_only {
                let sse = format!("event: message\ndata: {serialized}\n\n");
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/event-stream",
                    &[("Cache-Control", "no-cache")],
                    sse.as_bytes(),
                )
            } else {
                write_http_response(
                    &mut stream,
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

// ============================================================================
// OAuth 2.1 Handlers (RFC 9728, RFC 8414, RFC 7591, PKCE S256)
// ============================================================================

fn handle_protected_resource_metadata(stream: &mut TcpStream, base_url: &str) -> io::Result<()> {
    let meta = JsonValue::object(vec![
        ("resource", JsonValue::String(format!("{base_url}/mcp"))),
        (
            "authorization_servers",
            JsonValue::Array(vec![JsonValue::str(base_url)]),
        ),
        (
            "bearer_methods_supported",
            JsonValue::Array(vec![JsonValue::str("header")]),
        ),
        (
            "scopes_supported",
            JsonValue::Array(vec![JsonValue::str(DEFAULT_SCOPE)]),
        ),
        ("resource_name", JsonValue::str(SERVER_NAME)),
    ]);
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Cache-Control", "no-store")],
        meta.to_json_string().as_bytes(),
    )
}

fn handle_auth_server_metadata(stream: &mut TcpStream, base_url: &str) -> io::Result<()> {
    let meta = JsonValue::object(vec![
        ("issuer", JsonValue::str(base_url)),
        (
            "authorization_endpoint",
            JsonValue::String(format!("{base_url}/oauth/authorize")),
        ),
        (
            "token_endpoint",
            JsonValue::String(format!("{base_url}/oauth/token")),
        ),
        (
            "registration_endpoint",
            JsonValue::String(format!("{base_url}/oauth/register")),
        ),
        (
            "response_types_supported",
            JsonValue::Array(vec![JsonValue::str("code")]),
        ),
        (
            "grant_types_supported",
            JsonValue::Array(vec![
                JsonValue::str("authorization_code"),
                JsonValue::str("refresh_token"),
            ]),
        ),
        (
            "token_endpoint_auth_methods_supported",
            JsonValue::Array(vec![
                JsonValue::str("none"),
                JsonValue::str("client_secret_post"),
                JsonValue::str("client_secret_basic"),
            ]),
        ),
        (
            "code_challenge_methods_supported",
            JsonValue::Array(vec![JsonValue::str("S256")]),
        ),
        (
            "scopes_supported",
            JsonValue::Array(vec![JsonValue::str(DEFAULT_SCOPE)]),
        ),
        (
            "authorization_response_iss_parameter_supported",
            JsonValue::Bool(true),
        ),
        (
            "client_id_metadata_document_supported",
            JsonValue::Bool(true),
        ),
    ]);
    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Cache-Control", "no-store")],
        meta.to_json_string().as_bytes(),
    )
}

fn is_safe_redirect_uri(uri: &str) -> bool {
    let low = uri.to_ascii_lowercase();
    if low.starts_with("https://") {
        return uri.len() > 8 && !uri.contains('#') && !uri.chars().any(|c| c.is_control());
    }
    if low.starts_with("http://localhost:")
        || low.starts_with("http://localhost/")
        || low == "http://localhost"
        || low.starts_with("http://127.0.0.1:")
        || low.starts_with("http://127.0.0.1/")
        || low.starts_with("http://[::1]:")
    {
        return !uri.contains('#') && !uri.chars().any(|c| c.is_control());
    }
    false
}

fn handle_oauth_register(
    stream: &mut TcpStream,
    req: &HttpRequest,
    state: &AppState,
) -> io::Result<()> {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return oauth_json_error(stream, 400, "invalid_client_metadata", "invalid UTF-8"),
    };
    let parsed = match JsonValue::parse(body_str) {
        Ok(v) => v,
        Err(_) => return oauth_json_error(stream, 400, "invalid_client_metadata", "invalid JSON"),
    };

    let redirect_uris: Vec<String> = match parsed.get("redirect_uris") {
        Some(JsonValue::Array(arr)) if !arr.is_empty() => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(u) = item.as_str() else {
                    return oauth_json_error(
                        stream,
                        400,
                        "invalid_redirect_uri",
                        "redirect_uris must be strings",
                    );
                };
                if !is_safe_redirect_uri(u) {
                    return oauth_json_error(
                        stream,
                        400,
                        "invalid_redirect_uri",
                        "redirect_uri must be https:// or localhost http://",
                    );
                }
                out.push(u.to_string());
            }
            out
        }
        _ => {
            return oauth_json_error(
                stream,
                400,
                "invalid_redirect_uri",
                "redirect_uris is required",
            );
        }
    };

    let client_name = parsed
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("MCP Client")
        .to_string();

    let auth_method = parsed
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();

    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_json_error(
            stream,
            400,
            "invalid_client_metadata",
            "unsupported token_endpoint_auth_method",
        );
    }

    let client_id = match random_hex(16) {
        Ok(s) => format!("mcp_{s}"),
        Err(e) => return oauth_json_error(stream, 500, "server_error", &e),
    };
    let client_secret = if auth_method == "none" {
        None
    } else {
        match random_hex(32) {
            Ok(s) => Some(s),
            Err(e) => return oauth_json_error(stream, 500, "server_error", &e),
        }
    };

    let client = RegisteredClient {
        client_secret: client_secret.clone(),
        client_name: client_name.clone(),
        redirect_uris: redirect_uris.clone(),
    };

    if let Ok(mut store) = state.oauth.lock() {
        store.clients.insert(client_id.clone(), client);
    }

    let mut resp_fields = vec![
        ("client_id", JsonValue::String(client_id)),
        ("client_name", JsonValue::String(client_name)),
        (
            "redirect_uris",
            JsonValue::Array(redirect_uris.into_iter().map(JsonValue::String).collect()),
        ),
        (
            "grant_types",
            JsonValue::Array(vec![
                JsonValue::str("authorization_code"),
                JsonValue::str("refresh_token"),
            ]),
        ),
        (
            "response_types",
            JsonValue::Array(vec![JsonValue::str("code")]),
        ),
        (
            "token_endpoint_auth_method",
            JsonValue::String(auth_method),
        ),
        ("client_id_issued_at", JsonValue::int(now_unix() as i64)),
    ];
    if let Some(sec) = client_secret {
        resp_fields.push(("client_secret", JsonValue::String(sec)));
        resp_fields.push(("client_secret_expires_at", JsonValue::int(0)));
    }

    let resp = JsonValue::object(resp_fields);
    write_http_response(
        stream,
        201,
        "Created",
        "application/json",
        &[("Cache-Control", "no-store")],
        resp.to_json_string().as_bytes(),
    )
}

fn handle_oauth_authorize_get(
    stream: &mut TcpStream,
    req: &HttpRequest,
    state: &AppState,
) -> io::Result<()> {
    let params = parse_form_urlencoded(&req.query);
    let response_type = params.get("response_type").map(String::as_str).unwrap_or("");
    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let code_challenge = params.get("code_challenge").map(String::as_str).unwrap_or("");
    let code_challenge_method = params
        .get("code_challenge_method")
        .map(String::as_str)
        .unwrap_or("");
    let state_param = params.get("state").map(String::as_str).unwrap_or("");
    let scope = params
        .get("scope")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SCOPE);
    let resource = params.get("resource").map(String::as_str).unwrap_or("");

    if response_type != "code" {
        return write_html_error(stream, 400, "Unsupported response_type (must be 'code').");
    }
    if client_id.is_empty() || redirect_uri.is_empty() {
        return write_html_error(stream, 400, "Missing client_id or redirect_uri.");
    }
    if code_challenge.is_empty() || code_challenge_method != "S256" {
        return write_html_error(
            stream,
            400,
            "PKCE S256 is required (code_challenge and code_challenge_method=S256).",
        );
    }

    // Validate client_id and redirect_uri
    let client_label = {
        let store = state.oauth.lock().unwrap();
        if let Some(c) = store.clients.get(client_id) {
            if !c.redirect_uris.iter().any(|u| u == redirect_uri) {
                return write_html_error(
                    stream,
                    400,
                    "redirect_uri does not match registered client.",
                );
            }
            c.client_name.clone()
        } else if client_id.starts_with("https://") && is_safe_redirect_uri(redirect_uri) {
            // Client ID Metadata Document style client_id (user verifies redirect_uri on consent screen)
            client_id.to_string()
        } else {
            return write_html_error(
                stream,
                400,
                "Unknown client_id (register via POST /oauth/register first).",
            );
        }
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize {server}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 16px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; max-width: 460px; width: 100%; box-shadow: 0 10px 30px rgba(0,0,0,0.4); }}
  h1 {{ font-size: 1.25rem; margin: 0 0 12px; }}
  .meta {{ background: #0f172a; border-radius: 8px; padding: 12px; font-size: 0.85rem; margin-bottom: 16px; word-break: break-all; }}
  .meta div {{ margin: 4px 0; }}
  .label {{ color: #94a3b8; font-weight: 600; }}
  input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; margin-bottom: 14px; }}
  .actions {{ display: flex; gap: 10px; }}
  button {{ flex: 1; padding: 10px 14px; border: none; border-radius: 8px; font-size: 0.95rem; font-weight: 600; cursor: pointer; }}
  .approve {{ background: #2563eb; color: #fff; }}
  .deny {{ background: #334155; color: #e2e8f0; }}
</style>
</head>
<body>
<div class="card">
  <h1>Authorize MCP Access</h1>
  <div class="meta">
    <div><span class="label">Client:</span> {client_label}</div>
    <div><span class="label">Redirect URI:</span> {redirect_uri}</div>
    <div><span class="label">Scope:</span> {scope}</div>
    <div><span class="label">Workspace:</span> {workspace}</div>
  </div>
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="client_id" value="{client_id}">
    <input type="hidden" name="redirect_uri" value="{redirect_uri}">
    <input type="hidden" name="code_challenge" value="{code_challenge}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="state" value="{state_param}">
    <input type="hidden" name="scope" value="{scope}">
    <input type="hidden" name="resource" value="{resource}">
    <label for="secret" style="display:block;font-size:0.85rem;margin-bottom:6px;color:#cbd5e1;">Server Passphrase (MCP_AUTH_SECRET)</label>
    <input id="secret" type="password" name="secret" required autofocus autocomplete="current-password">
    <div class="actions">
      <button class="approve" type="submit" name="decision" value="approve">Approve</button>
      <button class="deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
    </div>
  </form>
</div>
</body>
</html>"#,
        server = html_escape(SERVER_NAME),
        client_label = html_escape(&client_label),
        redirect_uri = html_escape(redirect_uri),
        scope = html_escape(scope),
        workspace = html_escape(&state.config.root.display().to_string()),
        client_id = html_escape(client_id),
        code_challenge = html_escape(code_challenge),
        state_param = html_escape(state_param),
        resource = html_escape(resource),
    );

    write_http_response(
        stream,
        200,
        "OK",
        "text/html; charset=utf-8",
        &[
            ("Cache-Control", "no-store"),
            ("X-Frame-Options", "DENY"),
            ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"),
        ],
        html.as_bytes(),
    )
}

fn handle_oauth_authorize_post(
    stream: &mut TcpStream,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return write_html_error(stream, 400, "Invalid UTF-8 form body."),
    };
    let form = parse_form_urlencoded(body_str);
    let client_id = form.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = form.get("redirect_uri").map(String::as_str).unwrap_or("");
    let code_challenge = form.get("code_challenge").map(String::as_str).unwrap_or("");
    let state_param = form.get("state").map(String::as_str).unwrap_or("");
    let scope = form
        .get("scope")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SCOPE);
    let resource = form
        .get("resource")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let decision = form.get("decision").map(String::as_str).unwrap_or("deny");
    let secret = form.get("secret").map(String::as_str).unwrap_or("");

    // Re-validate client_id & redirect_uri
    {
        let store = state.oauth.lock().unwrap();
        let valid = if let Some(c) = store.clients.get(client_id) {
            c.redirect_uris.iter().any(|u| u == redirect_uri)
        } else {
            client_id.starts_with("https://") && is_safe_redirect_uri(redirect_uri)
        };
        if !valid {
            return write_html_error(stream, 400, "Invalid client_id or redirect_uri.");
        }
    }

    if decision != "approve" {
        let loc = build_redirect_url(
            redirect_uri,
            &[
                ("error", "access_denied"),
                ("state", state_param),
                ("iss", base_url),
            ],
        );
        return write_http_response(stream, 302, "Found", "text/plain", &[("Location", &loc)], b"");
    }

    if !constant_time_eq(secret.as_bytes(), state.config.secret.as_bytes()) {
        return write_html_error(stream, 403, "Invalid passphrase. Authorization denied.");
    }

    if code_challenge.is_empty() {
        return write_html_error(stream, 400, "Missing PKCE code_challenge.");
    }

    let code = match random_hex(32) {
        Ok(c) => c,
        Err(e) => return write_html_error(stream, 500, &e),
    };

    {
        let mut store = state.oauth.lock().unwrap();
        store.auth_codes.insert(
            code.clone(),
            AuthCodeEntry {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                code_challenge: code_challenge.to_string(),
                scope: scope.to_string(),
                resource,
                expires_at: now_unix() + AUTH_CODE_TTL_SECS,
            },
        );
    }

    let loc = build_redirect_url(
        redirect_uri,
        &[("code", &code), ("state", state_param), ("iss", base_url)],
    );
    write_http_response(stream, 302, "Found", "text/plain", &[("Location", &loc)], b"")
}

fn handle_oauth_token(
    stream: &mut TcpStream,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return oauth_json_error(stream, 400, "invalid_request", "invalid UTF-8"),
    };

    let is_json = req
        .headers
        .get("content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(false);

    let params: HashMap<String, String> = if is_json {
        match JsonValue::parse(body_str) {
            Ok(JsonValue::Object(map)) => map
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect(),
            _ => return oauth_json_error(stream, 400, "invalid_request", "invalid JSON body"),
        }
    } else {
        parse_form_urlencoded(body_str)
    };

    // Extract client credentials from Basic Auth header or body
    let (basic_id, basic_secret) = parse_basic_auth(req.headers.get("authorization"));
    let client_id = basic_id
        .or_else(|| params.get("client_id").cloned())
        .unwrap_or_default();
    let client_secret = basic_secret.or_else(|| params.get("client_secret").cloned());

    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
    let now = now_unix();

    match grant_type {
        "authorization_code" => {
            let code = params.get("code").map(String::as_str).unwrap_or("");
            let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
            let code_verifier = params.get("code_verifier").map(String::as_str).unwrap_or("");
            let req_resource = params.get("resource").map(String::as_str);

            if code.is_empty() || code_verifier.is_empty() {
                return oauth_json_error(
                    stream,
                    400,
                    "invalid_request",
                    "code and code_verifier are required",
                );
            }

            let entry = {
                let mut store = state.oauth.lock().unwrap();
                // Verify client secret if registered as confidential client
                if let Some(reg) = store.clients.get(&client_id) {
                    if let Some(ref expected_sec) = reg.client_secret {
                        let provided = client_secret.as_deref().unwrap_or("");
                        if !constant_time_eq(provided.as_bytes(), expected_sec.as_bytes()) {
                            return oauth_json_error(
                                stream,
                                401,
                                "invalid_client",
                                "invalid client_secret",
                            );
                        }
                    }
                }
                store.auth_codes.remove(code)
            };

            let Some(entry) = entry else {
                return oauth_json_error(
                    stream,
                    400,
                    "invalid_grant",
                    "unknown or already used authorization code",
                );
            };

            if now > entry.expires_at {
                return oauth_json_error(stream, 400, "invalid_grant", "authorization code expired");
            }
            if !client_id.is_empty() && entry.client_id != client_id {
                return oauth_json_error(stream, 400, "invalid_grant", "client_id mismatch");
            }
            if !redirect_uri.is_empty() && entry.redirect_uri != redirect_uri {
                return oauth_json_error(stream, 400, "invalid_grant", "redirect_uri mismatch");
            }

            // PKCE S256 verification
            let computed = pkce_s256(code_verifier);
            if !constant_time_eq(computed.as_bytes(), entry.code_challenge.as_bytes()) {
                return oauth_json_error(
                    stream,
                    400,
                    "invalid_grant",
                    "PKCE code_verifier verification failed",
                );
            }

            // RFC 8707 Resource Indicator check
            let effective_resource = req_resource
                .map(str::to_string)
                .or(entry.resource)
                .or_else(|| Some(format!("{base_url}/mcp")));
            if let Some(ref r) = effective_resource {
                if !is_matching_resource(r, base_url) {
                    return oauth_json_error(
                        stream,
                        400,
                        "invalid_target",
                        "resource parameter does not match this MCP server",
                    );
                }
            }

            issue_token_pair(stream, state, entry.client_id, entry.scope, effective_resource)
        }
        "refresh_token" => {
            let rt = params.get("refresh_token").map(String::as_str).unwrap_or("");
            if rt.is_empty() {
                return oauth_json_error(
                    stream,
                    400,
                    "invalid_request",
                    "refresh_token is required",
                );
            }
            let entry = {
                let mut store = state.oauth.lock().unwrap();
                store.refresh_tokens.remove(rt)
            };
            let Some(entry) = entry else {
                return oauth_json_error(stream, 400, "invalid_grant", "invalid refresh_token");
            };
            if now > entry.expires_at {
                return oauth_json_error(stream, 400, "invalid_grant", "refresh_token expired");
            }
            if !client_id.is_empty() && entry.client_id != client_id {
                return oauth_json_error(stream, 400, "invalid_grant", "client_id mismatch");
            }
            issue_token_pair(stream, state, entry.client_id, entry.scope, entry.resource)
        }
        _ => oauth_json_error(
            stream,
            400,
            "unsupported_grant_type",
            "supported grant_types: authorization_code, refresh_token",
        ),
    }
}

fn issue_token_pair(
    stream: &mut TcpStream,
    state: &AppState,
    client_id: String,
    scope: String,
    resource: Option<String>,
) -> io::Result<()> {
    let access_token = match random_hex(32) {
        Ok(t) => t,
        Err(e) => return oauth_json_error(stream, 500, "server_error", &e),
    };
    let refresh_token = match random_hex(32) {
        Ok(t) => t,
        Err(e) => return oauth_json_error(stream, 500, "server_error", &e),
    };
    let now = now_unix();

    {
        let mut store = state.oauth.lock().unwrap();
        // Prune expired tokens opportunistically
        store.access_tokens.retain(|_, v| v.expires_at > now);
        store.refresh_tokens.retain(|_, v| v.expires_at > now);
        store.auth_codes.retain(|_, v| v.expires_at > now);

        store.access_tokens.insert(
            access_token.clone(),
            TokenEntry {
                client_id: client_id.clone(),
                scope: scope.clone(),
                resource: resource.clone(),
                expires_at: now + ACCESS_TOKEN_TTL_SECS,
            },
        );
        store.refresh_tokens.insert(
            refresh_token.clone(),
            TokenEntry {
                client_id,
                scope: scope.clone(),
                resource,
                expires_at: now + REFRESH_TOKEN_TTL_SECS,
            },
        );
    }

    let resp = JsonValue::object(vec![
        ("access_token", JsonValue::String(access_token)),
        ("token_type", JsonValue::str("Bearer")),
        ("expires_in", JsonValue::int(ACCESS_TOKEN_TTL_SECS as i64)),
        ("refresh_token", JsonValue::String(refresh_token)),
        ("scope", JsonValue::String(scope)),
    ]);

    write_http_response(
        stream,
        200,
        "OK",
        "application/json",
        &[("Cache-Control", "no-store"), ("Pragma", "no-cache")],
        resp.to_json_string().as_bytes(),
    )
}

fn is_matching_resource(resource: &str, base_url: &str) -> bool {
    let r = resource.trim_end_matches('/');
    let b = base_url.trim_end_matches('/');
    r == b || r == format!("{b}/mcp")
}

fn oauth_json_error(
    stream: &mut TcpStream,
    status: u16,
    error: &str,
    description: &str,
) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Internal Server Error",
    };
    let body = JsonValue::object(vec![
        ("error", JsonValue::str(error)),
        ("error_description", JsonValue::str(description)),
    ]);
    write_http_response(
        stream,
        status,
        reason,
        "application/json",
        &[("Cache-Control", "no-store")],
        body.to_json_string().as_bytes(),
    )
}

fn write_html_error(stream: &mut TcpStream, status: u16, msg: &str) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        _ => "Internal Server Error",
    };
    let html = format!(
        "<!DOCTYPE html><html><body style=\"font-family:sans-serif;padding:24px\"><h2>Error ({status})</h2><p>{}</p></body></html>",
        html_escape(msg)
    );
    write_http_response(
        stream,
        status,
        reason,
        "text/html; charset=utf-8",
        &[("Cache-Control", "no-store")],
        html.as_bytes(),
    )
}

fn build_redirect_url(base: &str, params: &[(&str, &str)]) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut out = String::from(base);
    let mut first = true;
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        out.push(if first { sep } else { '&' });
        first = false;
        out.push_str(&url_encode(k));
        out.push('=');
        out.push_str(&url_encode(v));
    }
    out
}

// ============================================================================
// HTTP Parsing & Writing
// ============================================================================

enum HttpReadError {
    PayloadTooLarge,
    BadRequest(String),
    Io(io::Error),
}

fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, HttpReadError> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).map_err(HttpReadError::Io)?;
    if n == 0 {
        return Ok(None);
    }

    let parts: Vec<&str> = request_line
        .trim_end_matches(&['\r', '\n'][..])
        .split_whitespace()
        .collect();
    if parts.len() < 2 {
        return Err(HttpReadError::BadRequest("malformed request line".into()));
    }
    let method = parts[0].to_string();
    let raw_target = parts[1];
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(HttpReadError::Io)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len_str) = headers.get("content-length") {
        let len: usize = len_str
            .parse()
            .map_err(|_| HttpReadError::BadRequest("invalid Content-Length".into()))?;
        if len > MAX_BODY_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(HttpReadError::Io)?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpReadError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).map_err(HttpReadError::Io)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("unexpected EOF in chunked body".into()));
        }
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::BadRequest("invalid chunk size".into()))?;
        if chunk_size == 0 {
            loop {
                let mut trailer = String::new();
                let m = reader.read_line(&mut trailer).map_err(HttpReadError::Io)?;
                if m == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader.read_exact(&mut out[start..]).map_err(HttpReadError::Io)?;
        let mut crlf = String::new();
        reader.read_line(&mut crlf).map_err(HttpReadError::Io)?;
    }
    Ok(out)
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

// ============================================================================
// Auth & Host Validation
// ============================================================================

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_mcp_auth(
    headers: &HashMap<String, String>,
    base_url: &str,
    state: &AppState,
) -> Result<(), (u16, &'static str, &'static str)> {
    let auth = headers
        .get("authorization")
        .ok_or((401, "Unauthorized", "missing Authorization header"))?;
    let provided = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or((401, "Unauthorized", "expected Bearer token"))?;

    let mut authorized = false;

    // 1. Check OAuth 2.1 issued access tokens
    {
        let now = now_unix();
        let store = state.oauth.lock().unwrap();
        if let Some(entry) = store.access_tokens.get(provided) {
            if now <= entry.expires_at {
                let res_ok = entry
                    .resource
                    .as_deref()
                    .map(|r| is_matching_resource(r, base_url))
                    .unwrap_or(true);
                if res_ok {
                    authorized = true;
                }
            }
        }
    }

    // 2. Optional static Bearer fallback (--allow-static-bearer)
    if !authorized
        && state.config.allow_static_bearer
        && constant_time_eq(provided.as_bytes(), state.config.secret.as_bytes())
    {
        authorized = true;
    }

    if !authorized {
        return Err((401, "Unauthorized", "invalid or expired access token"));
    }

    if !state.config.allow_ts_users.is_empty() {
        let login = headers
            .get("tailscale-user-login")
            .map(|s| s.to_ascii_lowercase())
            .ok_or((403, "Forbidden", "missing Tailscale-User-Login header"))?;
        if !state.config.allow_ts_users.iter().any(|u| u == &login) {
            return Err((403, "Forbidden", "Tailscale user is not allowed"));
        }
    }

    Ok(())
}

fn is_allowed_host(host_header: &str, public_url: Option<&str>) -> bool {
    let host = host_header.trim().to_ascii_lowercase();
    let hostname = if host.starts_with('[') {
        host.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or("")
    };
    if hostname == "localhost"
        || hostname == "127.0.0.1"
        || hostname == "::1"
        || hostname.ends_with(".ts.net")
        || hostname.starts_with("100.")
    {
        return true;
    }
    if let Some(pub_url) = public_url {
        let stripped = pub_url
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        let pub_host = stripped
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !pub_host.is_empty() && hostname == pub_host {
            return true;
        }
    }
    false
}

fn parse_basic_auth(header: Option<&String>) -> (Option<String>, Option<String>) {
    let Some(h) = header else {
        return (None, None);
    };
    let Some(encoded) = h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic ")) else {
        return (None, None);
    };
    let Ok(bytes) = base64_decode(encoded.trim()) else {
        return (None, None);
    };
    let Ok(decoded) = String::from_utf8(bytes) else {
        return (None, None);
    };
    match decoded.split_once(':') {
        Some((id, sec)) => (Some(url_decode(id)), Some(url_decode(sec))),
        None => (None, None),
    }
}

// ============================================================================
// MCP JSON-RPC Dispatcher
// ============================================================================

fn dispatch_json_rpc(msg: &JsonValue, config: &Config) -> Option<JsonValue> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some(json_rpc_error(
                JsonValue::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ))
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

    let id = match id {
        Some(id_val) => id_val,
        None => return None,
    };

    let params = obj.get("params");

    let result = match method {
        "initialize" => Ok(handle_initialize(params)),
        "ping" => Ok(JsonValue::object(vec![])),
        "tools/list" => Ok(handle_tools_list(config)),
        "tools/call" => handle_tools_call(params, config),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => json_rpc_result(id, res),
        Err((code, message)) => json_rpc_error(id, code, &message),
    })
}

fn json_rpc_result(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::object(vec![
        ("jsonrpc", JsonValue::str("2.0")),
        ("id", id),
        ("result", result),
    ])
}

fn json_rpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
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

fn handle_initialize(params: Option<&JsonValue>) -> JsonValue {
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

fn handle_tools_list(config: &Config) -> JsonValue {
    let mut tools = vec![
        tool_def(
            "list_dir",
            "List files and directories inside the workspace root.",
            vec![("path", "string", "Relative path to directory (default: '.')")],
            &[],
        ),
        tool_def(
            "read_file",
            "Read a UTF-8 text file inside the workspace root with optional line range.",
            vec![
                ("path", "string", "Relative path to file"),
                ("offset_line", "integer", "1-based starting line number (optional)"),
                ("limit_lines", "integer", "Maximum number of lines to return (optional)"),
            ],
            &["path"],
        ),
        tool_def(
            "write_file",
            "Create or overwrite a UTF-8 text file inside the workspace root.",
            vec![
                ("path", "string", "Relative path to file"),
                ("content", "string", "Full text content to write"),
                ("create_dirs", "boolean", "Create parent directories if missing (default: true)"),
            ],
            &["path", "content"],
        ),
        tool_def(
            "edit_file",
            "Replace an exact substring in an existing text file inside the workspace root.",
            vec![
                ("path", "string", "Relative path to file"),
                ("old_text", "string", "Exact text to search for"),
                ("new_text", "string", "Replacement text"),
                (
                    "replace_all",
                    "boolean",
                    "Replace all occurrences instead of requiring a single unique match (default: false)",
                ),
            ],
            &["path", "old_text", "new_text"],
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
            "Run a shell command inside the workspace root with a strict timeout.",
            vec![
                ("command", "string", "Shell command to execute"),
                ("cwd", "string", "Working directory relative to workspace root (default: '.')"),
                ("timeout_secs", "integer", "Timeout in seconds (clamped to server max)"),
            ],
            &["command"],
        ));
    }

    JsonValue::object(vec![("tools", JsonValue::Array(tools))])
}

fn tool_def(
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

fn tool_ok(text: String) -> JsonValue {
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

fn tool_err(text: String) -> JsonValue {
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

fn handle_tools_call(
    params: Option<&JsonValue>,
    config: &Config,
) -> Result<JsonValue, (i64, String)> {
    let params = params.ok_or((-32602, "missing params".to_string()))?;
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "missing tool name".to_string()))?;
    let empty_args = JsonValue::object(vec![]);
    let args = params.get("arguments").unwrap_or(&empty_args);

    let outcome = match name {
        "list_dir" => tool_list_dir(args, config),
        "read_file" => tool_read_file(args, config),
        "write_file" => tool_write_file(args, config),
        "edit_file" => tool_edit_file(args, config),
        "delete_path" => tool_delete_path(args, config),
        "run_command" => {
            if !config.allow_exec {
                Err("run_command is disabled by --no-exec".to_string())
            } else {
                tool_run_command(args, config)
            }
        }
        other => return Err((-32602, format!("unknown tool: {other}"))),
    };

    Ok(match outcome {
        Ok(text) => tool_ok(text),
        Err(msg) => tool_err(msg),
    })
}

// ============================================================================
// Workspace Path Sandboxing & Tool Implementations
// ============================================================================

fn resolve_workspace_path(root: &Path, raw_path: &str, must_exist: bool) -> Result<PathBuf, String> {
    let input = Path::new(raw_path);
    let joined = if input.is_absolute() {
        input.to_path_buf()
    } else {
        root.join(input)
    };

    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err("path escapes workspace root".to_string());
                }
            }
            Component::Normal(c) => normalized.push(c),
        }
    }

    if must_exist {
        let canon = fs::canonicalize(&normalized)
            .map_err(|e| format!("path error ('{raw_path}'): {e}"))?;
        if !canon.starts_with(root) {
            return Err("access denied: path resolves outside workspace root".to_string());
        }
        return Ok(canon);
    }

    let mut ancestor = normalized.as_path();
    let mut tail = Vec::new();
    while !ancestor.exists() {
        let file_name = ancestor
            .file_name()
            .ok_or_else(|| "invalid path".to_string())?;
        tail.push(file_name.to_os_string());
        ancestor = ancestor
            .parent()
            .ok_or_else(|| "path has no existing ancestor".to_string())?;
    }

    let mut resolved = fs::canonicalize(ancestor)
        .map_err(|e| format!("ancestor canonicalize error: {e}"))?;
    if !resolved.starts_with(root) {
        return Err("access denied: path escapes workspace root".to_string());
    }
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    if !resolved.starts_with(root) {
        return Err("access denied: path escapes workspace root".to_string());
    }
    Ok(resolved)
}

fn tool_list_dir(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let dir = resolve_workspace_path(&config.root, raw, true)?;
    if !dir.is_dir() {
        return Err(format!("not a directory: {raw}"));
    }

    let mut entries = Vec::new();
    for item in fs::read_dir(&dir).map_err(|e| format!("read_dir failed: {e}"))? {
        let entry = item.map_err(|e| format!("dir entry error: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta =
            fs::symlink_metadata(entry.path()).map_err(|e| format!("metadata error: {e}"))?;
        let kind = if meta.is_dir() {
            "dir"
        } else if meta.is_symlink() {
            "symlink"
        } else {
            "file"
        };
        entries.push((name, kind, meta.len()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::new();
    for (name, kind, size) in entries {
        out.push_str(&format!("{kind:7} {size:>10}  {name}\n"));
    }
    if out.is_empty() {
        out.push_str("(empty directory)\n");
    }
    Ok(out)
}

fn tool_read_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let path = resolve_workspace_path(&config.root, raw, true)?;
    let meta = fs::metadata(&path).map_err(|e| format!("metadata failed: {e}"))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {raw}"));
    }
    if meta.len() as usize > MAX_READ_BYTES {
        return Err(format!(
            "file too large ({} bytes > limit {} bytes)",
            meta.len(),
            MAX_READ_BYTES
        ));
    }

    let content = fs::read_to_string(&path).map_err(|e| format!("read_file failed: {e}"))?;
    let offset = args
        .get("offset_line")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(1) as usize;
    let limit = args
        .get("limit_lines")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);

    if offset == 1 && limit.is_none() {
        return Ok(content);
    }

    let lines: Vec<&str> = content.lines().collect();
    let start_idx = offset.saturating_sub(1).min(lines.len());
    let end_idx = match limit {
        Some(lim) => start_idx.saturating_add(lim).min(lines.len()),
        None => lines.len(),
    };
    Ok(lines[start_idx..end_idx].join("\n"))
}

fn tool_write_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: content")?;
    let create_dirs = args
        .get("create_dirs")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let path = resolve_workspace_path(&config.root, raw, false)?;
    if create_dirs {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
        }
    }
    fs::write(&path, content.as_bytes()).map_err(|e| format!("write_file failed: {e}"))?;
    Ok(format!("wrote {} bytes to {}", content.len(), raw))
}

fn tool_edit_file(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let old_text = args
        .get("old_text")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: old_text")?;
    let new_text = args
        .get("new_text")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: new_text")?;
    let replace_all = args
        .get("replace_all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if old_text.is_empty() {
        return Err("old_text must not be empty".to_string());
    }

    let path = resolve_workspace_path(&config.root, raw, true)?;
    let original = fs::read_to_string(&path).map_err(|e| format!("read failed: {e}"))?;
    let count = original.matches(old_text).count();
    if count == 0 {
        return Err("old_text not found in file".to_string());
    }
    if count > 1 && !replace_all {
        return Err(format!(
            "old_text matched {count} times; provide more context or set replace_all=true"
        ));
    }

    let updated = if replace_all {
        original.replace(old_text, new_text)
    } else {
        original.replacen(old_text, new_text, 1)
    };
    fs::write(&path, updated.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    Ok(format!(
        "replaced {} occurrence(s) in {}",
        if replace_all { count } else { 1 },
        raw
    ))
}

fn tool_delete_path(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: path")?;
    let recursive = args
        .get("recursive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let path = resolve_workspace_path(&config.root, raw, true)?;
    if path == config.root {
        return Err("refusing to delete workspace root".to_string());
    }
    let meta = fs::symlink_metadata(&path).map_err(|e| format!("metadata failed: {e}"))?;
    if meta.is_dir() {
        if recursive {
            fs::remove_dir_all(&path).map_err(|e| format!("remove_dir_all failed: {e}"))?;
        } else {
            fs::remove_dir(&path).map_err(|e| format!("remove_dir failed: {e}"))?;
        }
    } else {
        fs::remove_file(&path).map_err(|e| format!("remove_file failed: {e}"))?;
    }
    Ok(format!("deleted {raw}"))
}

fn tool_run_command(args: &JsonValue, config: &Config) -> Result<String, String> {
    let cmd_str = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: command")?;
    let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
    let cwd = resolve_workspace_path(&config.root, cwd_raw, true)?;
    if !cwd.is_dir() {
        return Err(format!("cwd is not a directory: {cwd_raw}"));
    }

    let timeout_secs = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(config.default_timeout_secs)
        .clamp(1, config.max_timeout_secs);

    let mut command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        c
    };

    let mut child = command
        .current_dir(&cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn command: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = thread::spawn(move || read_capped(stdout_pipe, MAX_CMD_OUTPUT_BYTES));
    let stderr_thread = thread::spawn(move || read_capped(stderr_pipe, MAX_CMD_OUTPUT_BYTES));

    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;

    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let status = child.wait().ok();
                    break status.and_then(|s| s.code());
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("try_wait failed: {e}")),
        }
    };

    let (stdout, stdout_trunc) = stdout_thread.join().unwrap_or_default();
    let (stderr, stderr_trunc) = stderr_thread.join().unwrap_or_default();

    let mut report = String::new();
    report.push_str(&format!(
        "exit_code: {}\ntimed_out: {}\nelapsed_ms: {}\n",
        exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string()),
        timed_out,
        start.elapsed().as_millis()
    ));
    report.push_str("--- stdout ---\n");
    report.push_str(&stdout);
    if stdout_trunc {
        report.push_str("\n[stdout truncated]");
    }
    report.push_str("\n--- stderr ---\n");
    report.push_str(&stderr);
    if stderr_trunc {
        report.push_str("\n[stderr truncated]");
    }
    Ok(report)
}

fn read_capped<R: Read>(pipe: Option<R>, max_bytes: usize) -> (String, bool) {
    let Some(reader) = pipe else {
        return (String::new(), false);
    };
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let _ = limited.read_to_end(&mut buf);
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    (String::from_utf8_lossy(&buf).into_owned(), truncated)
}

// ============================================================================
// Zero-Dependency Crypto & Encoding (SHA-256, PKCE S256, Base64, CSPRNG, URL)
// ============================================================================

fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("failed to open /dev/urandom for CSPRNG: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("failed to read random bytes: {e}"))?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn pkce_s256(verifier: &str) -> String {
    let digest = sha256(verifier.as_bytes());
    base64url_encode(&digest)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4 + 2) / 3);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::with_capacity(input.len() * 3 / 4);
    let mut val = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let digit = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(()),
        };
        val = (val << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((val >> bits) & 0xFF) as u8);
        }
    }
    Ok(buf)
}

fn parse_form_urlencoded(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

// ============================================================================
// Zero-Dependency RFC 8259 JSON Parser & Serializer
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(HashMap<String, JsonValue>),
}

impl JsonValue {
    fn str(s: &str) -> Self {
        JsonValue::String(s.to_string())
    }

    fn int(n: i64) -> Self {
        JsonValue::Number(n.to_string())
    }

    fn object(entries: Vec<(&str, JsonValue)>) -> Self {
        let mut map = HashMap::with_capacity(entries.len());
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        JsonValue::Object(map)
    }

    fn as_object(&self) -> Option<&HashMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(n) => n.parse::<u64>().ok(),
            _ => None,
        }
    }

    fn parse(input: &str) -> Result<Self, String> {
        let mut parser = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        let val = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing characters at byte {}", parser.pos));
        }
        Ok(val)
    }

    fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(true) => out.push_str("true"),
            JsonValue::Bool(false) => out.push_str("false"),
            JsonValue::Number(n) => out.push_str(n),
            JsonValue::String(s) => out.push_str(&json_escape(s)),
            JsonValue::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_escape(k));
                    out.push(':');
                    map[*k].write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let b = self.peek().ok_or("unexpected EOF")?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or("unterminated escape")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err("missing low surrogate".to_string());
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate".to_string());
                                }
                                let combined = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch =
                                    char::from_u32(combined).ok_or("invalid unicode scalar")?;
                                out.push(ch);
                            } else {
                                let ch =
                                    char::from_u32(code as u32).ok_or("invalid unicode scalar")?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(format!("invalid escape '\\{}'", esc as char)),
                    }
                }
                c if c < 0x20 => return Err("unescaped control character in string".to_string()),
                first => {
                    let start = self.pos - 1;
                    let width = utf8_char_width(first).ok_or("invalid UTF-8 lead byte")?;
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err("truncated UTF-8 sequence".to_string());
                    }
                    let s = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| "invalid UTF-8 in string")?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid hex escape")?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| format!("invalid hex escape: {s}"))
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit after decimal point".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit in exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        self.pos += 1;
        let mut map = HashMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.pos));
            }
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Object(map))
    }
}

fn utf8_char_width(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7F => Some(1),
        0xC2..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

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
        let tmp = env::temp_dir().join(format!("ts_mcp_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let root = fs::canonicalize(&tmp).unwrap();

        assert!(resolve_workspace_path(&root, "hello.txt", false).is_ok());
        assert!(resolve_workspace_path(&root, "../escape.txt", false).is_err());
        assert!(resolve_workspace_path(&root, "/etc/passwd", true).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn host_header_policy() {
        assert!(is_allowed_host("127.0.0.1:8787", None));
        assert!(is_allowed_host("my-box.tail12345.ts.net", None));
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
}
