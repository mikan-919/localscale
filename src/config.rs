use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::random_hex;

pub(crate) const SERVER_NAME: &str = "localscale";
pub(crate) const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const MAX_REQUEST_LINE_BYTES: usize = 16 * 1024; // 16 KiB
pub(crate) const MAX_HEADER_LINE_BYTES: usize = 16 * 1024; // 16 KiB per header line
pub(crate) const MAX_TOTAL_HEADER_BYTES: usize = 64 * 1024; // 64 KiB total headers
pub(crate) const MAX_HEADERS: usize = 128;
pub(crate) const MAX_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub(crate) const MAX_READ_BYTES: usize = 1024 * 1024; // 1 MiB
pub(crate) const MAX_CMD_OUTPUT_BYTES: usize = 256 * 1024; // 256 KiB per stream
pub(crate) const MAX_JSON_DEPTH: usize = 64;
pub(crate) const MAX_CONCURRENT_CONNECTIONS: usize = 64;
pub(crate) const MAX_KEEPALIVE_REQUESTS: usize = 100;
pub(crate) const KEEPALIVE_IDLE_TIMEOUT_SECS: u64 = 15;
pub(crate) const MAX_REGISTERED_CLIENTS: usize = 128;
pub(crate) const MAX_PENDING_AUTH_CODES: usize = 256;
pub(crate) const MAX_PENDING_CSRF_TOKENS: usize = 256;

pub(crate) const AUTH_CODE_TTL_SECS: u64 = 300; // 5 minutes
pub(crate) const CSRF_TOKEN_TTL_SECS: u64 = 600; // 10 minutes
pub(crate) const ACCESS_TOKEN_TTL_SECS: u64 = 3600; // 1 hour
pub(crate) const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600; // 30 days
pub(crate) const AUTH_FAIL_THRESHOLD: u32 = 5;
pub(crate) const AUTH_LOCKOUT_BASE_SECS: u64 = 30;
pub(crate) const AUTH_LOCKOUT_MAX_SECS: u64 = 300;
pub(crate) const DEFAULT_SCOPE: &str = "mcp:tools";

pub(crate) const SUPPORTED_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TailscaleMode {
    Funnel,
    Serve,
    Off,
}

impl TailscaleMode {
    pub(crate) fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "funnel" => Ok(TailscaleMode::Funnel),
            "serve" => Ok(TailscaleMode::Serve),
            "off" | "none" | "false" => Ok(TailscaleMode::Off),
            other => Err(format!(
                "invalid --tailscale mode '{other}' (expected: funnel, serve, or off)"
            )),
        }
    }

    pub(crate) fn subcommand(self) -> Option<&'static str> {
        match self {
            TailscaleMode::Funnel => Some("funnel"),
            TailscaleMode::Serve => Some("serve"),
            TailscaleMode::Off => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            TailscaleMode::Funnel => "funnel",
            TailscaleMode::Serve => "serve",
            TailscaleMode::Off => "off",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum SecretSource {
    CliOrEnv,
    LoadedFromFile(PathBuf),
    GeneratedAndSaved(PathBuf),
    GeneratedEphemeral,
}

#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) bind: String,
    pub(crate) root: PathBuf,
    pub(crate) public_url: Option<String>,
    pub(crate) secret: String,
    pub(crate) secret_source: SecretSource,
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) allow_ts_users: Vec<String>,
    pub(crate) default_timeout_secs: u64,
    pub(crate) max_timeout_secs: u64,
    pub(crate) allow_exec: bool,
    pub(crate) allow_static_bearer: bool,
    pub(crate) tailscale_mode: TailscaleMode,
    pub(crate) tailscale_https_port: u16,
    pub(crate) tailscale_bg: bool,
    pub(crate) tailscale_bin: String,
}

pub(crate) fn default_state_dir() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("localscale");
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("localscale");
    }
    env::temp_dir().join("localscale-state")
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create state dir '{}': {e}", dir.display()))?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub(crate) fn atomic_write_private_file(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid file path '{}'", path.display()))?;
    ensure_private_dir(parent)?;

    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to open temp file '{}': {e}", tmp_path.display()))?;
    f.write_all(content)
        .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
    let _ = f.sync_all();
    drop(f);

    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to rename temp file to '{}': {e}", path.display())
    })
}

pub(crate) fn load_or_create_secret(
    state_dir: Option<&Path>,
) -> Result<(String, SecretSource), String> {
    let Some(dir) = state_dir else {
        return Ok((random_hex(16)?, SecretSource::GeneratedEphemeral));
    };

    let secret_path = dir.join("secret");
    if secret_path.is_file() {
        let raw = fs::read_to_string(&secret_path)
            .map_err(|e| format!("failed to read '{}': {e}", secret_path.display()))?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok((
                trimmed.to_string(),
                SecretSource::LoadedFromFile(secret_path),
            ));
        }
    }

    let generated = random_hex(16)?;
    let mut bytes = generated.as_bytes().to_vec();
    bytes.push(b'\n');
    atomic_write_private_file(&secret_path, &bytes)?;
    Ok((generated, SecretSource::GeneratedAndSaved(secret_path)))
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn format_version_line() -> String {
    format!("{SERVER_NAME} {SERVER_VERSION}")
}

pub(crate) fn print_usage() {
    eprintln!(
        "Usage: localscale [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 --bind <ADDR>                Listen address (default: 127.0.0.1:8787)\n\
         \x20 --root <DIR>                 Workspace root directory (default: current dir)\n\
         \x20 --tailscale <MODE>           Built-in Tailscale mode: funnel | serve | off (default: funnel, env: LOCALSCALE_TAILSCALE)\n\
         \x20 --tailscale-https-port <N>   External HTTPS port for Tailscale (default: 443)\n\
         \x20 --tailscale-bg               Use `tailscale funnel/serve --bg` (keep active after exit)\n\
         \x20 --tailscale-bin <PATH>       Path to tailscale CLI binary (default: tailscale, env: LOCALSCALE_TAILSCALE_BIN)\n\
         \x20 --public-url <URL>           Public HTTPS base URL (auto-detected from Tailscale or Host header)\n\
         \x20 --secret <PASS>              OAuth approval passphrase (auto-generated & persisted if omitted; env: LOCALSCALE_SECRET)\n\
         \x20 --state-dir <DIR>            Directory for persistent secret & OAuth tokens (default: ~/.local/state/localscale, env: LOCALSCALE_STATE_DIR)\n\
         \x20 --ephemeral                  Do not read or write persistent state files (in-memory only)\n\
         \x20 --allow-static-bearer        Also accept --secret directly as Bearer token (for curl/scripts)\n\
         \x20 --allow-ts-user <LOGIN>      Require Tailscale-User-Login header on /mcp (repeatable)\n\
         \x20 --timeout <SECS>             Default command timeout in secs (default: 30)\n\
         \x20 --max-timeout <SECS>         Max command timeout in secs (default: 120)\n\
         \x20 --no-exec                    Disable run_command tool (file tools only)\n\
         \x20 -V, --version                Show version information\n\
         \x20 -h, --help                   Show this help"
    );
}

pub(crate) fn parse_args() -> Result<Config, String> {
    let mut bind = "127.0.0.1:8787".to_string();
    let mut root_raw = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
    let mut public_url: Option<String> = env::var("LOCALSCALE_PUBLIC_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("MCP_PUBLIC_URL").ok().filter(|s| !s.is_empty()));
    let mut secret = env::var("LOCALSCALE_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("MCP_AUTH_SECRET").ok().filter(|s| !s.is_empty()))
        .or_else(|| env::var("MCP_AUTH_TOKEN").ok().filter(|s| !s.is_empty()));
    let mut allow_ts_users = Vec::new();
    let mut default_timeout_secs = 30u64;
    let mut max_timeout_secs = 120u64;
    let mut allow_exec = true;
    let mut allow_static_bearer = false;
    let mut tailscale_mode = match env::var("LOCALSCALE_TAILSCALE")
        .ok()
        .filter(|s| !s.is_empty())
    {
        Some(v) => TailscaleMode::parse(&v)?,
        None => TailscaleMode::Funnel,
    };
    let mut tailscale_https_port = 443u16;
    let mut tailscale_bg = false;
    let mut tailscale_bin = env::var("LOCALSCALE_TAILSCALE_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tailscale".to_string());
    let mut state_dir_raw: Option<PathBuf> = env::var_os("LOCALSCALE_STATE_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut ephemeral = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => bind = args.next().ok_or("--bind requires a value")?,
            "--root" => root_raw = PathBuf::from(args.next().ok_or("--root requires a value")?),
            "--tailscale" => {
                let v = args.next().ok_or("--tailscale requires a value")?;
                tailscale_mode = TailscaleMode::parse(&v)?;
            }
            "--tailscale-https-port" => {
                let v = args
                    .next()
                    .ok_or("--tailscale-https-port requires a value")?;
                tailscale_https_port = v
                    .parse()
                    .map_err(|_| "invalid --tailscale-https-port value")?;
                if tailscale_https_port == 0 {
                    return Err("--tailscale-https-port must be >= 1".to_string());
                }
            }
            "--tailscale-bg" => tailscale_bg = true,
            "--tailscale-bin" => {
                tailscale_bin = args.next().ok_or("--tailscale-bin requires a value")?;
            }
            "--public-url" => {
                let u = args.next().ok_or("--public-url requires a value")?;
                public_url = Some(u.trim_end_matches('/').to_string());
            }
            "--secret" | "--token" => {
                secret = Some(args.next().ok_or("--secret requires a value")?);
            }
            "--state-dir" => {
                state_dir_raw = Some(PathBuf::from(
                    args.next().ok_or("--state-dir requires a value")?,
                ));
            }
            "--ephemeral" => ephemeral = true,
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
            "-V" | "--version" => {
                println!("{}", format_version_line());
                std::process::exit(0);
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let state_dir = if ephemeral {
        None
    } else {
        Some(state_dir_raw.unwrap_or_else(default_state_dir))
    };

    let (secret, secret_source) = match secret {
        Some(s) => (s, SecretSource::CliOrEnv),
        None => load_or_create_secret(state_dir.as_deref())?,
    };

    let root = fs::canonicalize(&root_raw).map_err(|e| {
        format!(
            "failed to canonicalize --root '{}': {e}",
            root_raw.display()
        )
    })?;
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
        secret_source,
        state_dir,
        allow_ts_users,
        default_timeout_secs,
        max_timeout_secs,
        allow_exec,
        allow_static_bearer,
        tailscale_mode,
        tailscale_https_port,
        tailscale_bg,
        tailscale_bin,
    })
}
