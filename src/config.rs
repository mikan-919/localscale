use std::collections::HashSet;
use std::env;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::random_hex;
use crate::ownership::OwnershipRegistry;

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
pub(crate) const MAX_SSE_STREAMS: usize = 16;
pub(crate) const MAX_MCP_SESSIONS: usize = 128;
pub(crate) const MAX_KEEPALIVE_REQUESTS: usize = 100;
pub(crate) const KEEPALIVE_IDLE_TIMEOUT_SECS: u64 = 15;
pub(crate) const MAX_REGISTERED_CLIENTS: usize = 128;
pub(crate) const MAX_PENDING_AUTH_CODES: usize = 256;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorkspaceMount {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) read_only: bool,
    pub(crate) explicit_name: bool,
}

impl WorkspaceMount {
    pub(crate) fn parse_spec(spec: &str, read_only: bool) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("mount path specification must not be empty".to_string());
        }

        let (explicit_name, name_opt, raw_dir) = if let Some((lhs, rhs)) = trimmed.split_once('=')
            && is_valid_mount_name(lhs)
            && !rhs.is_empty()
            && !Path::new(trimmed).exists()
        {
            (true, Some(lhs.to_string()), rhs)
        } else {
            (false, None, trimmed)
        };

        let canon = fs::canonicalize(raw_dir).map_err(|e| {
            format!(
                "failed to canonicalize mount '{}': {e}",
                Path::new(raw_dir).display()
            )
        })?;
        if !canon.is_dir() {
            return Err(format!("mount '{}' is not a directory", canon.display()));
        }

        let name = match name_opt {
            Some(n) => n,
            None => canon
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                .unwrap_or("root")
                .to_string(),
        };

        Ok(Self {
            name,
            path: canon,
            read_only,
            explicit_name,
        })
    }
}

pub(crate) fn is_valid_mount_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) bind: String,
    pub(crate) root: PathBuf,
    pub(crate) mounts: Vec<WorkspaceMount>,
    pub(crate) public_url: Option<String>,
    pub(crate) secret: String,
    pub(crate) secret_source: SecretSource,
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) kill_tasks_on_exit: bool,
    pub(crate) allow_ts_users: Vec<String>,
    pub(crate) default_timeout_secs: u64,
    pub(crate) max_timeout_secs: u64,
    pub(crate) allow_exec: bool,
    pub(crate) allow_static_bearer: bool,
    pub(crate) tailscale_mode: TailscaleMode,
    pub(crate) tailscale_https_port: u16,
    pub(crate) tailscale_bg: bool,
    pub(crate) tailscale_bin: String,
    pub(crate) instructions_file: Option<PathBuf>,
    pub(crate) load_global_instructions: bool,
    pub(crate) require_lease: bool,
    pub(crate) ownership: Arc<OwnershipRegistry>,
}

impl Config {
    /// Returns effective mounts, falling back to a single read-write mount at `self.root`
    /// when `self.mounts` is empty (preserving compatibility with unit-test literals).
    pub(crate) fn effective_mounts(&self) -> Vec<WorkspaceMount> {
        if !self.mounts.is_empty() {
            return self.mounts.clone();
        }
        let name = self
            .root
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("root")
            .to_string();
        vec![WorkspaceMount {
            name,
            path: self.root.clone(),
            read_only: false,
            explicit_name: false,
        }]
    }

    /// True when tools should present a virtual top-level directory containing `<mount.name>/`
    /// entries rather than a single direct root directory.
    ///
    /// A single mount (without an explicit `name=DIR` alias) or a single primary root with
    /// nested sub-mount overlays (e.g. `--root ../ --ro-root ../galois`) uses direct root mode.
    pub(crate) fn is_virtual_multi_root(&self) -> bool {
        let mounts = self.effective_mounts();
        if mounts.len() <= 1 {
            return mounts.first().map(|m| m.explicit_name).unwrap_or(false);
        }
        if mounts.iter().any(|m| m.explicit_name) {
            return true;
        }
        // Check if mount[0] strictly contains all other mounts as sub-overlays
        let primary = &mounts[0];
        !mounts[1..]
            .iter()
            .all(|m| m.path != primary.path && m.path.starts_with(&primary.path))
    }

    pub(crate) fn find_virtual_mount(&self, name: &str) -> Option<WorkspaceMount> {
        self.effective_mounts().into_iter().find(|m| m.name == name)
    }

    /// Finds the most specific (longest canonical path prefix) mount containing `canon_path`.
    pub(crate) fn matching_mount(&self, canon_path: &Path) -> Option<WorkspaceMount> {
        self.effective_mounts()
            .into_iter()
            .filter(|m| canon_path.starts_with(&m.path))
            .max_by_key(|m| m.path.as_os_str().len())
    }

    pub(crate) fn check_writable(&self, canon_path: &Path) -> Result<(), String> {
        let Some(m) = self.matching_mount(canon_path) else {
            return Err("access denied: path resolves outside workspace mounts".to_string());
        };
        if m.read_only {
            return Err(format!(
                "access denied: mount '{}' ({}) is read-only",
                m.name,
                m.path.display()
            ));
        }
        Ok(())
    }

    pub(crate) fn check_deletable_or_movable(&self, canon_path: &Path) -> Result<(), String> {
        let mounts = self.effective_mounts();
        if mounts.iter().any(|m| m.path == canon_path) {
            return Err("refusing to delete or move workspace mount root".to_string());
        }
        self.check_writable(canon_path)?;
        if mounts
            .iter()
            .any(|m| m.path != canon_path && m.path.starts_with(canon_path))
        {
            return Err(
                "access denied: directory contains a mounted sub-root and cannot be moved or deleted"
                    .to_string(),
            );
        }
        Ok(())
    }
}

pub(crate) fn finalize_mounts(
    mut mounts: Vec<WorkspaceMount>,
) -> Result<(PathBuf, Vec<WorkspaceMount>), String> {
    if mounts.is_empty() {
        let cwd = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
        mounts.push(WorkspaceMount::parse_spec(&cwd.to_string_lossy(), false)?);
    }

    // Deduplicate identical canonical paths (last flag wins, e.g. `--root /a --ro-root /a` -> ro)
    let mut deduped: Vec<WorkspaceMount> = Vec::with_capacity(mounts.len());
    for m in mounts {
        if let Some(existing) = deduped
            .iter_mut()
            .find(|e| e.path == m.path && e.name == m.name)
        {
            *existing = m;
        } else {
            deduped.push(m);
        }
    }

    let primary_root = deduped[0].path.clone();

    // Verify virtual mount names are unique when virtual multi-root mode applies
    let temp_cfg_is_virtual = if deduped.len() <= 1 {
        deduped.first().map(|m| m.explicit_name).unwrap_or(false)
    } else if deduped.iter().any(|m| m.explicit_name) {
        true
    } else {
        !deduped[1..]
            .iter()
            .all(|m| m.path != primary_root && m.path.starts_with(&primary_root))
    };

    if temp_cfg_is_virtual {
        let mut seen = HashSet::new();
        for m in &deduped {
            if !seen.insert(m.name.clone()) {
                return Err(format!(
                    "duplicate mount name '{}'; pass explicit aliases such as --root name1=/path1 --ro-root name2=/path2",
                    m.name
                ));
            }
        }
    }

    Ok((primary_root, deduped))
}

fn current_euid_linux() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                // Fields are: real, effective, saved set, filesystem UIDs.
                let mut fields = rest.split_whitespace();
                let _real = fields.next()?;
                let effective = fields.next()?;
                return effective.parse::<u32>().ok();
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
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
    let suffix = current_euid_linux()
        .map(|uid| uid.to_string())
        .or_else(|| {
            env::var("USER")
                .ok()
                .map(|u| {
                    u.chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .collect::<String>()
                })
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| std::process::id().to_string());
    env::temp_dir().join(format!("localscale-state-{suffix}"))
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink for private dir '{}'",
                    dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "private dir path '{}' is not a directory",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .map_err(|e| format!("failed to create state dir '{}': {e}", dir.display()))?;
        }
        Err(e) => {
            return Err(format!(
                "failed to stat private dir '{}': {e}",
                dir.display()
            ));
        }
    }

    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("failed to inspect private dir '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink for private dir '{}'",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "private dir path '{}' is not a directory",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        if let Some(euid) = current_euid_linux()
            && meta.uid() != euid
        {
            return Err(format!(
                "refusing private dir '{}' owned by uid {} (expected {euid})",
                dir.display(),
                meta.uid()
            ));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "failed to set mode 0700 on private dir '{}': {e}",
                dir.display()
            )
        })?;
    }
    Ok(())
}

pub(crate) fn create_private_temp_dir(parent: &Path, prefix: &str) -> Result<PathBuf, String> {
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create temp parent dir '{}': {e}",
                parent.display()
            )
        })?;
    }
    let parent_meta = fs::metadata(parent).map_err(|e| {
        format!(
            "failed to inspect temp parent dir '{}': {e}",
            parent.display()
        )
    })?;
    if !parent_meta.is_dir() {
        return Err(format!(
            "temp parent '{}' is not a directory",
            parent.display()
        ));
    }

    let safe_prefix: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let safe_prefix = if safe_prefix.is_empty() {
        "localscale"
    } else {
        safe_prefix.as_str()
    };

    let mut last_err = String::new();
    for _ in 0..8 {
        let suffix = random_hex(12)?;
        let candidate = parent.join(format!("{safe_prefix}_{suffix}"));
        let mut builder = DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    let meta = fs::symlink_metadata(&candidate).map_err(|e| {
                        format!(
                            "failed to inspect private temp dir '{}': {e}",
                            candidate.display()
                        )
                    })?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(format!(
                            "refusing non-directory private temp dir '{}'",
                            candidate.display()
                        ));
                    }
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).map_err(
                        |e| {
                            let _ = fs::remove_dir(&candidate);
                            format!(
                                "failed to set mode 0700 on private temp dir '{}': {e}",
                                candidate.display()
                            )
                        },
                    )?;
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "failed to create private temp dir under '{}': {e}",
                    parent.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique private temp dir under '{}' after 8 attempts: {last_err}",
        parent.display()
    ))
}

pub(crate) fn atomic_write_private_file(path: &Path, content: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid file path '{}'", path.display()))?;
    if !parent.as_os_str().is_empty() {
        ensure_private_dir(parent)?;
    }

    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = random_hex(8)?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}.{rand}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to open temp file '{}': {e}", tmp_path.display()))?;
    let write_res = (|| -> Result<(), String> {
        f.write_all(content)
            .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
        let _ = f.sync_all();
        #[cfg(unix)]
        {
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    format!(
                        "failed to set mode 0600 on temp file '{}': {e}",
                        tmp_path.display()
                    )
                })?;
        }
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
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

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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
         \x20 --root <[NAME=]DIR>          Read-write workspace root mount (repeatable; default: current dir)\n\
         \x20 --ro-root <[NAME=]DIR>       Read-only workspace root or sub-directory mount (repeatable)\n\
         \x20 --read-only                  Mount workspace root(s) in read-only mode\n\
         \x20 --stdio                      Run MCP over stdin/stdout (newline JSON-RPC & Content-Length framing; disables Tailscale/TCP)\n\
         \x20 --tailscale <MODE>           Built-in Tailscale mode: funnel | serve | off (default: funnel, env: LOCALSCALE_TAILSCALE)\n\
         \x20 --tailscale-https-port <N>   External HTTPS port for Tailscale (default: 443)\n\
         \x20 --tailscale-bg               Use `tailscale funnel/serve --bg` (keep active after exit)\n\
         \x20 --tailscale-bin <PATH>       Path to tailscale CLI binary (default: tailscale, env: LOCALSCALE_TAILSCALE_BIN)\n\
         \x20 --public-url <URL>           Public HTTPS base URL (auto-detected from Tailscale or Host header)\n\
         \x20 --secret <PASS>              OAuth approval passphrase (auto-generated & persisted if omitted; env: LOCALSCALE_SECRET)\n\
         \x20 --state-dir <DIR>            Directory for persistent secret, OAuth & tasks (default: ~/.local/state/localscale, env: LOCALSCALE_STATE_DIR)\n\
         \x20 --ephemeral                  Do not read or write persistent state files (in-memory only)\n\
         \x20 --kill-tasks-on-exit         Terminate running background tasks when localscale exits\n\
         \x20 --allow-static-bearer        Also accept --secret directly as Bearer token (for curl/scripts)\n\
         \x20 --allow-ts-user <LOGIN>      Require Tailscale-User-Login header on /mcp (repeatable)\n\
         \x20 --timeout <SECS>             Default command timeout in secs (default: 30)\n\
         \x20 --max-timeout <SECS>         Max command timeout in secs (default: 120)\n\
         \x20 --no-exec                    Disable run_command tool (file tools only)\n\
         \x20 --instructions-file <PATH>   Path to global AGENTS.md instructions (env: LOCALSCALE_INSTRUCTIONS_FILE)\n\
         \x20 --no-instructions-file       Disable automatic ~/.config/localscale/AGENTS.md loading\n\
         \x20 --require-lease              Require a valid claim_scope lease_token on every write/edit/delete/tx (env: LOCALSCALE_REQUIRE_LEASE)\n\
         \x20 -V, --version                Show version information\n\
         \x20 -h, --help                   Show this help\n\n\
         Subcommands:\n\
         \x20 localscale setup [--repo <DIR>] [--stdio | --url <URL>] [--force]\n\
         \x20 localscale outline [<PATH>...] [--root <DIR>] [--query <Q>] [--budget-tokens <N>]\n\
         \x20 localscale pack <PATH[::SYMBOL][::NOTE]>... [--root <DIR>] [--budget-tokens <N>] [--include-callers] [--no-draft]\n\
         \x20 localscale impact <PATH::SYMBOL>... [--root <DIR>] [--proposed-sig <SIG>] [--hops <1|2>]\n\
         \x20 localscale tx (--spec <JSON|-> | --patch <PATCH|->) [--cleanroom] [--fast-rmeta] [--partial] [--dry-run]\n\
         \x20 localscale draft --prefix <CODE> [--root <DIR>] [--instruction <GOAL>] [--max-tokens <N>] [--json]\n\
         \x20 localscale graft --prefix <CODE> [--mtp <PIECES:SCORE>...] [--bvocab <FILE>] [--instruction <GOAL>] [--json]\n\
         \x20 localscale dfa-mask [--root <DIR>] [--bvocab <FILE>] [--vocab-size <N>] [--out-bin <FILE>] [--json]\n\
         \x20 localscale anatomy [--repo <REPO>] [--port <PORT>] [--root <DIR>] [--json]"
    );
}

pub(crate) fn parse_args() -> Result<Config, String> {
    let mut bind = "127.0.0.1:8787".to_string();
    let mut mount_specs: Vec<(String, bool)> = Vec::new();
    let mut force_read_only = false;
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
    let mut kill_tasks_on_exit_flag = false;
    let mut instructions_file: Option<PathBuf> = env::var_os("LOCALSCALE_INSTRUCTIONS_FILE")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut no_instructions_file = false;
    let mut require_lease = env::var("LOCALSCALE_REQUIRE_LEASE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut args = env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("mcp") {
        let _ = args.next();
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stdio" => {
                tailscale_mode = TailscaleMode::Off;
            }
            "--bind" => bind = args.next().ok_or("--bind requires a value")?,
            "--root" => {
                let spec = args.next().ok_or("--root requires a value")?;
                mount_specs.push((spec, false));
            }
            "--ro-root" => {
                let spec = args.next().ok_or("--ro-root requires a value")?;
                mount_specs.push((spec, true));
            }
            "--read-only" => force_read_only = true,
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
            "--kill-tasks-on-exit" => kill_tasks_on_exit_flag = true,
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
            "--instructions-file" => {
                let v = args.next().ok_or("--instructions-file requires a value")?;
                instructions_file = Some(PathBuf::from(v));
            }
            "--no-instructions-file" => {
                no_instructions_file = true;
            }
            "--require-lease" => {
                require_lease = true;
            }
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
    let kill_tasks_on_exit = ephemeral || kill_tasks_on_exit_flag;
    if let Some(ref p) = instructions_file
        && !p.is_file()
    {
        return Err(format!(
            "--instructions-file '{}' does not exist or is not a regular file",
            p.display()
        ));
    }
    let load_global_instructions = !ephemeral && !no_instructions_file;

    let (secret, secret_source) = match secret {
        Some(s) => (s, SecretSource::CliOrEnv),
        None => load_or_create_secret(state_dir.as_deref())?,
    };

    let mut raw_mounts = Vec::new();
    if mount_specs.is_empty() {
        let cwd = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
        raw_mounts.push(WorkspaceMount::parse_spec(
            &cwd.to_string_lossy(),
            force_read_only,
        )?);
    } else {
        for (spec, ro) in mount_specs {
            raw_mounts.push(WorkspaceMount::parse_spec(&spec, ro || force_read_only)?);
        }
    }
    let (root, mounts) = finalize_mounts(raw_mounts)?;

    if default_timeout_secs == 0 || max_timeout_secs == 0 {
        return Err("timeout must be >= 1 second".to_string());
    }
    if default_timeout_secs > max_timeout_secs {
        default_timeout_secs = max_timeout_secs;
    }

    let ownership_path = state_dir.as_ref().map(|d| d.join("ownership.json"));
    let ownership_reg = match OwnershipRegistry::load_or_new(ownership_path) {
        Ok((reg, _restored)) => reg,
        Err(err) => {
            eprintln!(
                "[warn] failed to load ownership lease store ({err}); starting with empty registry"
            );
            OwnershipRegistry::new_in_memory()
        }
    };

    Ok(Config {
        bind,
        root,
        mounts,
        public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
        secret,
        secret_source,
        state_dir,
        kill_tasks_on_exit,
        allow_ts_users,
        default_timeout_secs,
        max_timeout_secs,
        allow_exec,
        allow_static_bearer,
        tailscale_mode,
        tailscale_https_port,
        tailscale_bg,
        tailscale_bin,
        instructions_file,
        load_global_instructions,
        require_lease,
        ownership: Arc::new(ownership_reg),
    })
}

pub(crate) fn is_stdio_flag_present(raw_args: &[String]) -> bool {
    raw_args.iter().any(|a| a == "--stdio")
}

pub(crate) fn build_local_cli_config(
    root_opt: Option<&Path>,
    allow_exec: bool,
) -> Result<Config, String> {
    let base_dir = match root_opt {
        Some(p) => p.to_path_buf(),
        None => env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?,
    };
    let mount = WorkspaceMount::parse_spec(&base_dir.to_string_lossy(), false)?;
    let (root, mounts) = finalize_mounts(vec![mount])?;
    let state_dir = Some(default_state_dir());
    let ownership_path = state_dir.as_ref().map(|d| d.join("ownership.json"));
    let ownership_reg = match OwnershipRegistry::load_or_new(ownership_path) {
        Ok((reg, _)) => reg,
        Err(_) => OwnershipRegistry::new_in_memory(),
    };
    Ok(Config {
        bind: "127.0.0.1:0".to_string(),
        root,
        mounts,
        public_url: None,
        secret: "cli-local".to_string(),
        secret_source: SecretSource::CliOrEnv,
        state_dir,
        kill_tasks_on_exit: true,
        allow_ts_users: Vec::new(),
        default_timeout_secs: 30,
        max_timeout_secs: 120,
        allow_exec,
        allow_static_bearer: false,
        tailscale_mode: TailscaleMode::Off,
        tailscale_https_port: 443,
        tailscale_bg: false,
        tailscale_bin: "tailscale".to_string(),
        instructions_file: None,
        load_global_instructions: true,
        require_lease: false,
        ownership: Arc::new(ownership_reg),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn create_private_temp_dir_is_unique_and_0700() {
        let base = env::temp_dir().join(format!("localscale_cfg_test_{}", std::process::id()));
        let _guard = TempDirGuard(base.clone());

        let d1 = create_private_temp_dir(&base, "priv_test").unwrap();
        let d2 = create_private_temp_dir(&base, "priv_test").unwrap();
        assert_ne!(d1, d2);
        assert!(d1.is_dir());
        assert!(d2.is_dir());

        #[cfg(unix)]
        {
            for d in [&d1, &d2] {
                let meta = fs::symlink_metadata(d).unwrap();
                assert!(!meta.file_type().is_symlink());
                assert_eq!(meta.permissions().mode() & 0o777, 0o700);
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn ensure_private_dir_rejects_symlinks_and_enforces_0700() {
        let base = create_private_temp_dir(&env::temp_dir(), "localscale_sym_test").unwrap();
        let _guard = TempDirGuard(base.clone());

        let real_dir = base.join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&real_dir).unwrap();
        assert_eq!(
            fs::symlink_metadata(&real_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let link_to_dir = base.join("link_dir");
        std::os::unix::fs::symlink(&real_dir, &link_to_dir).unwrap();
        let err = ensure_private_dir(&link_to_dir).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");

        let dangling = base.join("dangling");
        std::os::unix::fs::symlink(base.join("nonexistent"), &dangling).unwrap();
        let err = ensure_private_dir(&dangling).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");
    }

    #[test]
    fn atomic_write_private_file_sets_0600_and_writes_content() {
        let base = create_private_temp_dir(&env::temp_dir(), "localscale_awp_test").unwrap();
        let _guard = TempDirGuard(base.clone());

        let target = base.join("nested").join("secret");
        atomic_write_private_file(&target, b"super-secret\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "super-secret\n");

        #[cfg(unix)]
        {
            assert_eq!(
                fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::symlink_metadata(target.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }
}
