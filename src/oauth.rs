use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use crate::config::{
    ACCESS_TOKEN_TTL_SECS, AUTH_CODE_TTL_SECS, AUTH_FAIL_THRESHOLD, AUTH_LOCKOUT_BASE_SECS,
    AUTH_LOCKOUT_MAX_SECS, CSRF_TOKEN_TTL_SECS, Config, DEFAULT_SCOPE, MAX_PENDING_AUTH_CODES,
    MAX_PENDING_CSRF_TOKENS, MAX_REGISTERED_CLIENTS, REFRESH_TOKEN_TTL_SECS, SERVER_NAME,
    atomic_write_private_file, now_unix,
};
use crate::crypto::{
    constant_time_eq, html_escape, parse_form_urlencoded, pkce_s256, random_hex, url_encode,
};
use crate::http::{HttpConn, HttpRequest, parse_basic_auth, write_http_response};
use crate::json::JsonValue;
use crate::logging::{audit_log, security_log, truncate_log_val};
use crate::mcp::McpSessionHub;
use crate::tasks::TaskManager;

#[derive(Clone, Debug)]
pub(crate) struct RegisteredClient {
    pub(crate) client_secret: Option<String>,
    pub(crate) client_name: String,
    pub(crate) redirect_uris: Vec<String>,
    pub(crate) registered_at: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct AuthCodeEntry {
    pub(crate) client_id: String,
    pub(crate) redirect_uri: String,
    pub(crate) code_challenge: String,
    pub(crate) scope: String,
    pub(crate) resource: Option<String>,
    pub(crate) expires_at: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct TokenEntry {
    pub(crate) client_id: String,
    pub(crate) scope: String,
    pub(crate) resource: Option<String>,
    pub(crate) expires_at: u64,
}

#[derive(Default)]
pub(crate) struct OAuthStore {
    pub(crate) clients: HashMap<String, RegisteredClient>,
    pub(crate) auth_codes: HashMap<String, AuthCodeEntry>,
    pub(crate) csrf_tokens: HashMap<String, u64>,
    pub(crate) access_tokens: HashMap<String, TokenEntry>,
    pub(crate) refresh_tokens: HashMap<String, TokenEntry>,
}

pub(crate) const MAX_RATE_LIMIT_BUCKETS: usize = 256;

#[derive(Clone, Debug, Default)]
pub(crate) struct RateLimitBucket {
    pub(crate) consecutive_failures: u32,
    pub(crate) locked_until: u64,
    last_touch_seq: u64,
}

#[derive(Default)]
pub(crate) struct AuthRateLimiter {
    pub(crate) buckets: HashMap<String, RateLimitBucket>,
    touch_seq: u64,
}

impl AuthRateLimiter {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    pub(crate) fn check_locked_key(&self, key: &str, now: u64) -> Option<u64> {
        let bucket = self.buckets.get(key)?;
        if bucket.locked_until > now {
            Some(bucket.locked_until - now)
        } else {
            None
        }
    }

    pub(crate) fn record_failure_key(&mut self, key: &str, now: u64) -> Option<u64> {
        self.touch_seq = self.touch_seq.wrapping_add(1);
        let seq = self.touch_seq;

        if !self.buckets.contains_key(key) && self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            let unlocked_victim = self
                .buckets
                .iter()
                .filter(|(_, b)| b.locked_until <= now)
                .min_by(|(ka, ba), (kb, bb)| {
                    ba.last_touch_seq
                        .cmp(&bb.last_touch_seq)
                        .then_with(|| ka.cmp(kb))
                })
                .map(|(k, _)| k.clone());

            let victim = unlocked_victim.or_else(|| {
                self.buckets
                    .iter()
                    .min_by(|(ka, ba), (kb, bb)| {
                        ba.last_touch_seq
                            .cmp(&bb.last_touch_seq)
                            .then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, _)| k.clone())
            });

            if let Some(v) = victim {
                self.buckets.remove(&v);
            }
        }

        let bucket = self.buckets.entry(key.to_string()).or_default();
        bucket.last_touch_seq = seq;
        bucket.consecutive_failures = bucket.consecutive_failures.saturating_add(1);
        if bucket.consecutive_failures >= AUTH_FAIL_THRESHOLD {
            let exp = (bucket.consecutive_failures - AUTH_FAIL_THRESHOLD).min(4);
            let secs =
                (AUTH_LOCKOUT_BASE_SECS.saturating_mul(1u64 << exp)).min(AUTH_LOCKOUT_MAX_SECS);
            bucket.locked_until = now.saturating_add(secs);
            Some(secs)
        } else {
            None
        }
    }

    pub(crate) fn record_success_key(&mut self, key: &str) {
        self.buckets.remove(key);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn check_locked(&self, now: u64) -> Option<u64> {
        self.check_locked_key("global", now)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn record_failure(&mut self, now: u64) -> Option<u64> {
        self.record_failure_key("global", now)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn record_success(&mut self) {
        self.record_success_key("global");
    }
}

/// Extracts a spoofing-resistant per-client rate-limit bucket key.
///
/// Proxy-injected headers (`Tailscale-User-Login`, `X-Forwarded-For`) are trusted
/// **only** when the direct TCP peer is loopback (`127.0.0.1` / `::1`), i.e.,
/// forwarded by the local `tailscale funnel` / `tailscale serve` daemon.
pub(crate) fn extract_rate_limit_key(peer: Option<SocketAddr>, req: &HttpRequest) -> String {
    let Some(addr) = peer else {
        return "unknown".to_string();
    };
    if !addr.ip().is_loopback() {
        return addr.ip().to_string();
    }
    if let Some(login) = req
        .headers
        .get("tailscale-user-login")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return format!("ts:{}", truncate_log_val(&login.to_ascii_lowercase(), 96));
    }
    if let Some(xff) = req.headers.get("x-forwarded-for")
        && let Some(ip) = parse_xff_first_ip(xff)
    {
        return format!("ip:{ip}");
    }
    "loopback".to_string()
}

fn parse_xff_first_ip(xff: &str) -> Option<IpAddr> {
    let first = xff.split(',').next()?.trim();
    if first.is_empty() {
        return None;
    }
    if let Ok(sa) = first.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    if let Some(inner) = first.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<IpAddr>()
    {
        return Some(ip);
    }
    first.parse::<IpAddr>().ok()
}

pub(crate) struct AppState {
    pub(crate) config: Config,
    pub(crate) oauth: Mutex<OAuthStore>,
    pub(crate) oauth_state_path: Option<PathBuf>,
    pub(crate) rate_limiter: Mutex<AuthRateLimiter>,
    pub(crate) active_conns: AtomicUsize,
    pub(crate) tasks: Arc<TaskManager>,
    pub(crate) mcp_hub: Arc<McpSessionHub>,
}

impl OAuthStore {
    pub(crate) fn to_json(&self, now: u64) -> JsonValue {
        let mut clients_entries = Vec::with_capacity(self.clients.len());
        for (id, c) in &self.clients {
            let mut fields = vec![
                ("client_name", JsonValue::String(c.client_name.clone())),
                (
                    "redirect_uris",
                    JsonValue::Array(
                        c.redirect_uris
                            .iter()
                            .cloned()
                            .map(JsonValue::String)
                            .collect(),
                    ),
                ),
            ];
            if let Some(ref sec) = c.client_secret {
                fields.push(("client_secret", JsonValue::String(sec.clone())));
            }
            if c.registered_at > 0 {
                fields.push(("registered_at", JsonValue::int(c.registered_at as i64)));
            }
            clients_entries.push((id.as_str(), JsonValue::object(fields)));
        }

        let encode_tokens = |map: &HashMap<String, TokenEntry>| -> JsonValue {
            let mut entries = Vec::new();
            for (tok, entry) in map {
                if entry.expires_at <= now {
                    continue;
                }
                let mut fields = vec![
                    ("client_id", JsonValue::String(entry.client_id.clone())),
                    ("scope", JsonValue::String(entry.scope.clone())),
                    ("expires_at", JsonValue::int(entry.expires_at as i64)),
                ];
                if let Some(ref res) = entry.resource {
                    fields.push(("resource", JsonValue::String(res.clone())));
                }
                entries.push((tok.as_str(), JsonValue::object(fields)));
            }
            JsonValue::object(entries)
        };

        JsonValue::object(vec![
            ("version", JsonValue::int(1)),
            ("clients", JsonValue::object(clients_entries)),
            ("access_tokens", encode_tokens(&self.access_tokens)),
            ("refresh_tokens", encode_tokens(&self.refresh_tokens)),
        ])
    }

    pub(crate) fn from_json(val: &JsonValue, now: u64) -> Result<Self, String> {
        let mut store = OAuthStore::default();

        if let Some(clients_obj) = val.get("clients").and_then(|v| v.as_object()) {
            for (id, cval) in clients_obj {
                let client_name = cval
                    .get("client_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("MCP Client")
                    .to_string();
                let client_secret = cval
                    .get("client_secret")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let redirect_uris = match cval.get("redirect_uris") {
                    Some(JsonValue::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                    _ => Vec::new(),
                };
                let registered_at = cval
                    .get("registered_at")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if !redirect_uris.is_empty() {
                    store.clients.insert(
                        id.clone(),
                        RegisteredClient {
                            client_secret,
                            client_name,
                            redirect_uris,
                            registered_at,
                        },
                    );
                }
            }
        }

        let decode_tokens = |key: &str| -> HashMap<String, TokenEntry> {
            let mut map = HashMap::new();
            if let Some(obj) = val.get(key).and_then(|v| v.as_object()) {
                for (tok, tval) in obj {
                    let Some(client_id) = tval.get("client_id").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(expires_at) = tval.get("expires_at").and_then(|v| v.as_u64()) else {
                        continue;
                    };
                    if expires_at <= now {
                        continue;
                    }
                    let scope = tval
                        .get("scope")
                        .and_then(|v| v.as_str())
                        .unwrap_or(DEFAULT_SCOPE)
                        .to_string();
                    let resource = tval
                        .get("resource")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    map.insert(
                        tok.clone(),
                        TokenEntry {
                            client_id: client_id.to_string(),
                            scope,
                            resource,
                            expires_at,
                        },
                    );
                }
            }
            map
        };

        store.access_tokens = decode_tokens("access_tokens");
        store.refresh_tokens = decode_tokens("refresh_tokens");
        Ok(store)
    }

    pub(crate) fn load_from_file(path: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let parsed = JsonValue::parse(&raw)
            .map_err(|e| format!("failed to parse '{}': {e}", path.display()))?;
        Self::from_json(&parsed, now_unix())
    }

    pub(crate) fn save_to_file(&self, path: &Path) -> Result<(), String> {
        let json = self.to_json(now_unix()).to_json_string();
        atomic_write_private_file(path, json.as_bytes())
    }

    pub(crate) fn save_if_configured(&self, path: Option<&Path>) {
        if let Some(p) = path
            && let Err(e) = self.save_to_file(p)
        {
            eprintln!("[warn] failed to persist OAuth state: {e}");
        }
    }

    pub(crate) fn verify_client_secret(&self, client_id: &str, provided: Option<&str>) -> bool {
        if let Some(reg) = self.clients.get(client_id)
            && let Some(ref expected) = reg.client_secret
        {
            let given = provided.unwrap_or("");
            return constant_time_eq(given.as_bytes(), expected.as_bytes());
        }
        true
    }

    /// Prunes expired tokens/codes and evicts the oldest dynamically registered client
    /// that holds no active access token, refresh token, or pending authorization code.
    pub(crate) fn evict_oldest_unused_client(&mut self, now: u64) -> Option<String> {
        self.access_tokens.retain(|_, v| v.expires_at > now);
        self.refresh_tokens.retain(|_, v| v.expires_at > now);
        self.auth_codes.retain(|_, v| v.expires_at > now);

        let is_in_use = |cid: &str,
                         access: &HashMap<String, TokenEntry>,
                         refresh: &HashMap<String, TokenEntry>,
                         codes: &HashMap<String, AuthCodeEntry>| {
            access.values().any(|t| t.client_id == cid)
                || refresh.values().any(|t| t.client_id == cid)
                || codes.values().any(|c| c.client_id == cid)
        };

        let victim = self
            .clients
            .iter()
            .filter(|(cid, _)| {
                !is_in_use(
                    cid,
                    &self.access_tokens,
                    &self.refresh_tokens,
                    &self.auth_codes,
                )
            })
            .min_by(|(id_a, a), (id_b, b)| {
                a.registered_at
                    .cmp(&b.registered_at)
                    .then_with(|| id_a.cmp(id_b))
            })
            .map(|(cid, _)| cid.clone())?;

        self.clients.remove(&victim);
        Some(victim)
    }

    pub(crate) fn consume_authorization_code(
        &mut self,
        code: &str,
        req_client_id: &str,
        client_secret: Option<&str>,
        now: u64,
    ) -> Result<AuthCodeEntry, (u16, &'static str, &'static str)> {
        let Some(peek) = self.auth_codes.get(code) else {
            return Err((
                400,
                "invalid_grant",
                "unknown or already used authorization code",
            ));
        };
        if now > peek.expires_at {
            self.auth_codes.remove(code);
            return Err((400, "invalid_grant", "authorization code expired"));
        }
        if !req_client_id.is_empty() && peek.client_id != req_client_id {
            return Err((400, "invalid_grant", "client_id mismatch"));
        }
        if !self.verify_client_secret(&peek.client_id, client_secret) {
            return Err((401, "invalid_client", "invalid client_secret"));
        }
        Ok(self.auth_codes.remove(code).expect("auth_code existed"))
    }

    pub(crate) fn consume_refresh_token(
        &mut self,
        rt: &str,
        req_client_id: &str,
        client_secret: Option<&str>,
        now: u64,
    ) -> Result<TokenEntry, (u16, &'static str, &'static str)> {
        let Some(peek) = self.refresh_tokens.get(rt) else {
            return Err((400, "invalid_grant", "invalid refresh_token"));
        };
        if now > peek.expires_at {
            self.refresh_tokens.remove(rt);
            return Err((400, "invalid_grant", "refresh_token expired"));
        }
        if !req_client_id.is_empty() && peek.client_id != req_client_id {
            return Err((400, "invalid_grant", "client_id mismatch"));
        }
        if !self.verify_client_secret(&peek.client_id, client_secret) {
            return Err((401, "invalid_client", "invalid client_secret"));
        }
        Ok(self
            .refresh_tokens
            .remove(rt)
            .expect("refresh_token existed"))
    }
}

pub(crate) fn handle_protected_resource_metadata(
    stream: &mut HttpConn<'_>,
    base_url: &str,
) -> io::Result<()> {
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

pub(crate) fn handle_auth_server_metadata(
    stream: &mut HttpConn<'_>,
    base_url: &str,
) -> io::Result<()> {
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

pub(crate) fn is_safe_redirect_uri(uri: &str) -> bool {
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

pub(crate) fn handle_oauth_register(
    stream: &mut HttpConn<'_>,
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

    let issued_at = now_unix();
    let client = RegisteredClient {
        client_secret: client_secret.clone(),
        client_name: client_name.clone(),
        redirect_uris: redirect_uris.clone(),
        registered_at: issued_at,
    };

    if let Ok(mut store) = state.oauth.lock() {
        if store.clients.len() >= MAX_REGISTERED_CLIENTS
            && store.evict_oldest_unused_client(issued_at).is_none()
        {
            security_log("rejected /oauth/register: max registered clients reached");
            return oauth_json_error(
                stream,
                429,
                "invalid_client_metadata",
                "maximum number of registered clients reached",
            );
        }
        store.clients.insert(client_id.clone(), client);
        store.save_if_configured(state.oauth_state_path.as_deref());
    }
    audit_log(&format!(
        "oauth register client_id={client_id} name={:?}",
        truncate_log_val(&client_name, 80)
    ));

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
        ("token_endpoint_auth_method", JsonValue::String(auth_method)),
        ("client_id_issued_at", JsonValue::int(issued_at as i64)),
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

pub(crate) fn handle_oauth_authorize_get(
    stream: &mut HttpConn<'_>,
    req: &HttpRequest,
    state: &AppState,
) -> io::Result<()> {
    let params = parse_form_urlencoded(&req.query);
    let response_type = params
        .get("response_type")
        .map(String::as_str)
        .unwrap_or("");
    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let code_challenge = params
        .get("code_challenge")
        .map(String::as_str)
        .unwrap_or("");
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

    let csrf_token = match random_hex(16) {
        Ok(t) => t,
        Err(e) => return write_html_error(stream, 500, &e),
    };
    {
        let now = now_unix();
        let mut store = state.oauth.lock().unwrap();
        store.csrf_tokens.retain(|_, exp| *exp > now);
        if store.csrf_tokens.len() >= MAX_PENDING_CSRF_TOKENS {
            return write_html_error(
                stream,
                429,
                "Too many pending authorization sessions. Please retry shortly.",
            );
        }
        store
            .csrf_tokens
            .insert(csrf_token.clone(), now + CSRF_TOKEN_TTL_SECS);
    }

    const LOGO_SVG: &str = include_str!("../assets/logo.svg");

    let favicon_href = format!("data:image/svg+xml,{}", url_encode(LOGO_SVG));
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize {server}</title>
<link rel="icon" type="image/svg+xml" href="{favicon_href}">
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 16px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; max-width: 460px; width: 100%; box-shadow: 0 10px 30px rgba(0,0,0,0.4); }}
  .brand {{ display: flex; align-items: center; gap: 12px; margin-bottom: 14px; }}
  .brand svg {{ width: 32px; height: 32px; flex-shrink: 0; }}
  h1 {{ font-size: 1.25rem; margin: 0; }}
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
  <div class="brand">
    {logo_svg}
    <h1>Authorize {server}</h1>
  </div>
  <div class="meta">
    <div><span class="label">Client:</span> {client_label}</div>
    <div><span class="label">Redirect URI:</span> {redirect_uri}</div>
    <div><span class="label">Scope:</span> {scope}</div>
    <div><span class="label">Workspace:</span> {workspace}</div>
  </div>
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="{csrf_token}">
    <input type="hidden" name="client_id" value="{client_id}">
    <input type="hidden" name="redirect_uri" value="{redirect_uri}">
    <input type="hidden" name="code_challenge" value="{code_challenge}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="state" value="{state_param}">
    <input type="hidden" name="scope" value="{scope}">
    <input type="hidden" name="resource" value="{resource}">
    <label for="secret" style="display:block;font-size:0.85rem;margin-bottom:6px;color:#cbd5e1;">Server Passphrase (LOCALSCALE_SECRET)</label>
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
        favicon_href = html_escape(&favicon_href),
        logo_svg = LOGO_SVG,
        client_label = html_escape(&client_label),
        redirect_uri = html_escape(redirect_uri),
        scope = html_escape(scope),
        workspace = html_escape(&state.config.root.display().to_string()),
        csrf_token = html_escape(&csrf_token),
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
            (
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'",
            ),
        ],
        html.as_bytes(),
    )
}

pub(crate) fn handle_oauth_authorize_post(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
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
    let csrf_token = form.get("csrf_token").map(String::as_str).unwrap_or("");
    let now = now_unix();

    // Verify & consume one-time CSRF token
    {
        let mut store = state.oauth.lock().unwrap();
        store.csrf_tokens.retain(|_, exp| *exp > now);
        let csrf_valid = store
            .csrf_tokens
            .remove(csrf_token)
            .map(|exp| exp > now)
            .unwrap_or(false);
        if !csrf_valid {
            security_log(&format!(
                "rejected /oauth/authorize POST: invalid or expired CSRF token (client_id={})",
                truncate_log_val(client_id, 64)
            ));
            return write_html_error(
                stream,
                403,
                "Invalid or expired authorization session (CSRF check failed). Please retry from your MCP client.",
            );
        }
    }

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
        audit_log(&format!(
            "oauth authorize denied client_id={}",
            truncate_log_val(client_id, 64)
        ));
        let loc = build_redirect_url(
            redirect_uri,
            &[
                ("error", "access_denied"),
                ("state", state_param),
                ("iss", base_url),
            ],
        );
        return write_http_response(
            stream,
            302,
            "Found",
            "text/plain",
            &[("Location", &loc)],
            b"",
        );
    }

    // Rate-limit passphrase verification per client bucket against brute-force & Self-DoS
    let rl_key = extract_rate_limit_key(peer, req);
    {
        let limiter = state.rate_limiter.lock().unwrap();
        if let Some(retry_after) = limiter.check_locked_key(&rl_key, now) {
            security_log(&format!(
                "rate_limited /oauth/authorize key={} retry_after={retry_after}s client_id={}",
                truncate_log_val(&rl_key, 64),
                truncate_log_val(client_id, 64)
            ));
            let retry_hdr = retry_after.to_string();
            let html = format!(
                "<!DOCTYPE html><html><body style=\"font-family:sans-serif;padding:24px\"><h2>Error (429)</h2><p>Too many failed passphrase attempts. Please retry in {retry_after} seconds.</p></body></html>"
            );
            return write_http_response(
                stream,
                429,
                "Too Many Requests",
                "text/html; charset=utf-8",
                &[("Cache-Control", "no-store"), ("Retry-After", &retry_hdr)],
                html.as_bytes(),
            );
        }
    }

    if !constant_time_eq(secret.as_bytes(), state.config.secret.as_bytes()) {
        let lockout = {
            let mut limiter = state.rate_limiter.lock().unwrap();
            limiter.record_failure_key(&rl_key, now)
        };
        match lockout {
            Some(secs) => security_log(&format!(
                "invalid passphrase on /oauth/authorize key={} (locked for {secs}s) client_id={}",
                truncate_log_val(&rl_key, 64),
                truncate_log_val(client_id, 64)
            )),
            None => security_log(&format!(
                "invalid passphrase on /oauth/authorize key={} client_id={}",
                truncate_log_val(&rl_key, 64),
                truncate_log_val(client_id, 64)
            )),
        }
        return write_html_error(stream, 403, "Invalid passphrase. Authorization denied.");
    }

    {
        let mut limiter = state.rate_limiter.lock().unwrap();
        limiter.record_success_key(&rl_key);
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
        store.auth_codes.retain(|_, v| v.expires_at > now);
        if store.auth_codes.len() >= MAX_PENDING_AUTH_CODES {
            return write_html_error(stream, 429, "Too many pending authorization codes.");
        }
        store.auth_codes.insert(
            code.clone(),
            AuthCodeEntry {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                code_challenge: code_challenge.to_string(),
                scope: scope.to_string(),
                resource,
                expires_at: now + AUTH_CODE_TTL_SECS,
            },
        );
    }

    audit_log(&format!(
        "oauth authorize approved client_id={}",
        truncate_log_val(client_id, 64)
    ));

    let loc = build_redirect_url(
        redirect_uri,
        &[("code", &code), ("state", state_param), ("iss", base_url)],
    );
    write_http_response(
        stream,
        302,
        "Found",
        "text/plain",
        &[("Location", &loc)],
        b"",
    )
}

pub(crate) fn handle_oauth_token(
    stream: &mut HttpConn<'_>,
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
            let code_verifier = params
                .get("code_verifier")
                .map(String::as_str)
                .unwrap_or("");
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
                match store.consume_authorization_code(
                    code,
                    &client_id,
                    client_secret.as_deref(),
                    now,
                ) {
                    Ok(e) => e,
                    Err((status, err, desc)) => return oauth_json_error(stream, status, err, desc),
                }
            };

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
            if let Some(ref r) = effective_resource
                && !is_matching_resource(r, base_url)
            {
                return oauth_json_error(
                    stream,
                    400,
                    "invalid_target",
                    "resource parameter does not match this MCP server",
                );
            }

            audit_log(&format!(
                "oauth token issued grant=authorization_code client_id={}",
                truncate_log_val(&entry.client_id, 64)
            ));
            issue_token_pair(
                stream,
                state,
                entry.client_id,
                entry.scope,
                effective_resource,
            )
        }
        "refresh_token" => {
            let rt = params
                .get("refresh_token")
                .map(String::as_str)
                .unwrap_or("");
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
                match store.consume_refresh_token(rt, &client_id, client_secret.as_deref(), now) {
                    Ok(e) => e,
                    Err((status, err, desc)) => return oauth_json_error(stream, status, err, desc),
                }
            };
            audit_log(&format!(
                "oauth token issued grant=refresh_token client_id={}",
                truncate_log_val(&entry.client_id, 64)
            ));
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

pub(crate) fn issue_token_pair(
    stream: &mut HttpConn<'_>,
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
        store.save_if_configured(state.oauth_state_path.as_deref());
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

pub(crate) fn is_matching_resource(resource: &str, base_url: &str) -> bool {
    let r = resource.trim_end_matches('/');
    let b = base_url.trim_end_matches('/');
    r == b || r == format!("{b}/mcp")
}

pub(crate) fn oauth_json_error(
    stream: &mut HttpConn<'_>,
    status: u16,
    error: &str,
    description: &str,
) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        429 => "Too Many Requests",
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

pub(crate) fn write_html_error(
    stream: &mut HttpConn<'_>,
    status: u16,
    msg: &str,
) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        429 => "Too Many Requests",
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

pub(crate) fn build_redirect_url(base: &str, params: &[(&str, &str)]) -> String {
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

pub(crate) fn check_mcp_auth(
    headers: &HashMap<String, String>,
    base_url: &str,
    state: &AppState,
) -> Result<(), (u16, &'static str, &'static str)> {
    let auth = headers.get("authorization").ok_or((
        401,
        "Unauthorized",
        "missing Authorization header",
    ))?;
    let provided = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or((401, "Unauthorized", "expected Bearer token"))?;

    let mut authorized = false;

    // 1. Check OAuth 2.1 issued access tokens
    {
        let now = now_unix();
        let store = state.oauth.lock().unwrap();
        if let Some(entry) = store.access_tokens.get(provided)
            && now <= entry.expires_at
        {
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
