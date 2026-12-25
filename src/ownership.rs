#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate::config::{Config, atomic_write_private_file, now_unix};
use crate::crypto::{constant_time_eq, random_hex};
use crate::json::JsonValue;
use crate::logging::{audit_log, security_log, truncate_log_val};
use crate::tools::resolve_config_real_path;

const MAX_SCOPES_PER_LEASE: usize = 32;
const MAX_ACTIVE_LEASES: usize = 256;
const DEFAULT_TTL_SECS: u64 = 900;
const MIN_TTL_SECS: u64 = 10;
const MAX_TTL_SECS: u64 = 14400;
const MAX_TEXT_LEN: usize = 256;
const LEASE_STATE_VERSION: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScopeTarget {
    Directory(PathBuf),
    File(PathBuf),
    Symbol { file: PathBuf, symbol: String },
}

impl ScopeTarget {
    fn to_json(&self) -> JsonValue {
        match self {
            ScopeTarget::Directory(p) => JsonValue::object(vec![
                ("kind", JsonValue::str("dir")),
                ("path", JsonValue::str(&p.to_string_lossy())),
            ]),
            ScopeTarget::File(p) => JsonValue::object(vec![
                ("kind", JsonValue::str("file")),
                ("path", JsonValue::str(&p.to_string_lossy())),
            ]),
            ScopeTarget::Symbol { file, symbol } => JsonValue::object(vec![
                ("kind", JsonValue::str("symbol")),
                ("file", JsonValue::str(&file.to_string_lossy())),
                ("symbol", JsonValue::str(symbol)),
            ]),
        }
    }

    fn from_json(v: &JsonValue) -> Result<Self, String> {
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .ok_or("missing scope kind")?;
        match kind {
            "dir" => Ok(ScopeTarget::Directory(PathBuf::from(
                v.get("path")
                    .and_then(|x| x.as_str())
                    .ok_or("missing dir path")?,
            ))),
            "file" => Ok(ScopeTarget::File(PathBuf::from(
                v.get("path")
                    .and_then(|x| x.as_str())
                    .ok_or("missing file path")?,
            ))),
            "symbol" => {
                let f = v
                    .get("file")
                    .and_then(|x| x.as_str())
                    .ok_or("missing symbol file")?;
                let s = v
                    .get("symbol")
                    .and_then(|x| x.as_str())
                    .ok_or("missing symbol name")?;
                let norm = normalize_symbol_key(s);
                if norm.is_empty() {
                    return Err("empty symbol name in persisted lease".to_string());
                }
                Ok(ScopeTarget::Symbol {
                    file: PathBuf::from(f),
                    symbol: norm,
                })
            }
            other => Err(format!("unknown scope kind '{other}'")),
        }
    }

    fn display_for(&self, config: &Config) -> String {
        match self {
            ScopeTarget::Directory(p) => format!("{}/", display_path(config, p)),
            ScopeTarget::File(p) => display_path(config, p),
            ScopeTarget::Symbol { file, symbol } => {
                format!("{}::{symbol}", display_path(config, file))
            }
        }
    }

    fn display_raw(&self) -> String {
        match self {
            ScopeTarget::Directory(p) => format!("{}/", p.display()),
            ScopeTarget::File(p) => p.display().to_string(),
            ScopeTarget::Symbol { file, symbol } => format!("{}::{symbol}", file.display()),
        }
    }
}

fn display_path(config: &Config, canon: &Path) -> String {
    let multi = config.is_virtual_multi_root();
    for mount in config.effective_mounts() {
        if let Ok(rel) = canon.strip_prefix(&mount.path) {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if multi {
                return if rel_s.is_empty() {
                    mount.name
                } else {
                    format!("{}/{rel_s}", mount.name)
                };
            }
            return if rel_s.is_empty() {
                ".".to_string()
            } else {
                rel_s
            };
        }
    }
    canon.to_string_lossy().replace('\\', "/")
}

fn normalize_symbol_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let canonical = if let Some(rest) = trimmed.strip_prefix('<')
        && let Some((inner, after)) = rest.split_once(">::")
        && let Some((ty, tr)) = inner.split_once(" as ")
    {
        format!("({} as {})::{}", tr.trim(), ty.trim(), after.trim())
    } else {
        trimmed.to_string()
    };
    canonical
        .replace(['.', '#'], "::")
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("::")
}

fn symbols_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.starts_with(&format!("{b}::"))
        || b.starts_with(&format!("{a}::"))
        || a.ends_with(&format!("::{b}"))
        || b.ends_with(&format!("::{a}"))
}

fn scopes_conflict(a: &ScopeTarget, b: &ScopeTarget) -> bool {
    match (a, b) {
        (ScopeTarget::Directory(d1), ScopeTarget::Directory(d2)) => {
            d1.starts_with(d2) || d2.starts_with(d1)
        }
        (ScopeTarget::Directory(d), ScopeTarget::File(f))
        | (ScopeTarget::File(f), ScopeTarget::Directory(d))
        | (ScopeTarget::Directory(d), ScopeTarget::Symbol { file: f, .. })
        | (ScopeTarget::Symbol { file: f, .. }, ScopeTarget::Directory(d)) => f.starts_with(d),
        (ScopeTarget::File(f1), ScopeTarget::File(f2))
        | (ScopeTarget::File(f1), ScopeTarget::Symbol { file: f2, .. })
        | (ScopeTarget::Symbol { file: f1, .. }, ScopeTarget::File(f2)) => f1 == f2,
        (
            ScopeTarget::Symbol {
                file: f1,
                symbol: s1,
            },
            ScopeTarget::Symbol {
                file: f2,
                symbol: s2,
            },
        ) => f1 == f2 && symbols_overlap(s1, s2),
    }
}

fn scope_covers(parent: &ScopeTarget, child: &ScopeTarget) -> bool {
    match (parent, child) {
        (ScopeTarget::Directory(d), ScopeTarget::Directory(c)) => c.starts_with(d),
        (ScopeTarget::Directory(d), ScopeTarget::File(f))
        | (ScopeTarget::Directory(d), ScopeTarget::Symbol { file: f, .. }) => f.starts_with(d),
        (ScopeTarget::File(f1), ScopeTarget::File(f2))
        | (ScopeTarget::File(f1), ScopeTarget::Symbol { file: f2, .. }) => f1 == f2,
        (
            ScopeTarget::Symbol {
                file: f1,
                symbol: s1,
            },
            ScopeTarget::Symbol {
                file: f2,
                symbol: s2,
            },
        ) => {
            f1 == f2
                && (s1 == s2
                    || s2.starts_with(&format!("{s1}::"))
                    || s1.ends_with(&format!("::{s2}"))
                    || s2.ends_with(&format!("::{s1}")))
        }
        _ => false,
    }
}

fn parse_scope_spec(config: &Config, raw_spec: &str) -> Result<ScopeTarget, String> {
    let spec = raw_spec.trim();
    if spec.is_empty() {
        return Err("scope specification must not be empty".to_string());
    }
    if let Some((file_part, sym_part)) = spec.split_once("::") {
        let symbol = normalize_symbol_key(sym_part);
        if symbol.is_empty() {
            return Err(format!("symbol name in scope '{spec}' must not be empty"));
        }
        let file_trimmed = file_part.trim();
        if file_trimmed.is_empty() {
            return Err(format!("file path in scope '{spec}' must not be empty"));
        }
        let canon_file = resolve_config_real_path(config, file_trimmed, false)?;
        config.check_writable(&canon_file)?;
        if canon_file.is_dir() {
            return Err(format!(
                "symbol scope '{spec}' must target a file, not a directory"
            ));
        }
        return Ok(ScopeTarget::Symbol {
            file: canon_file,
            symbol,
        });
    }
    let mut cleaned = spec;
    let mut explicit_dir = false;
    while let Some(s) = cleaned
        .strip_suffix("/**")
        .or_else(|| cleaned.strip_suffix("/*"))
        .or_else(|| cleaned.strip_suffix('/'))
    {
        cleaned = s;
        explicit_dir = true;
    }
    let lookup = if cleaned.is_empty() { "." } else { cleaned };
    let canon = resolve_config_real_path(config, lookup, false)?;
    config.check_writable(&canon)?;
    Ok(if explicit_dir || canon.is_dir() {
        ScopeTarget::Directory(canon)
    } else {
        ScopeTarget::File(canon)
    })
}

#[derive(Debug, Clone)]
struct Lease {
    epoch: u64,
    token: String,
    owner: String,
    note: String,
    scopes: Vec<ScopeTarget>,
    created_at: u64,
    expires_at: u64,
    parent_epoch: Option<u64>,
}

impl Lease {
    fn public_id(&self) -> String {
        format!("L{}", self.epoch)
    }

    fn public_json(&self, config: &Config, now: u64) -> JsonValue {
        let mut fields = vec![
            ("lease_id", JsonValue::str(&self.public_id())),
            ("owner", JsonValue::str(&self.owner)),
            ("note", JsonValue::str(&self.note)),
            ("created_at", JsonValue::int(self.created_at as i64)),
            ("expires_at", JsonValue::int(self.expires_at as i64)),
            (
                "expires_in_secs",
                JsonValue::int(self.expires_at.saturating_sub(now) as i64),
            ),
            (
                "scopes",
                JsonValue::Array(
                    self.scopes
                        .iter()
                        .map(|s| JsonValue::str(&s.display_for(config)))
                        .collect(),
                ),
            ),
        ];
        if let Some(pe) = self.parent_epoch {
            fields.push(("parent_lease_id", JsonValue::str(&format!("L{pe}"))));
        }
        JsonValue::object(fields)
    }

    fn persist_json(&self) -> JsonValue {
        let mut fields = vec![
            ("epoch", JsonValue::int(self.epoch as i64)),
            ("token", JsonValue::str(&self.token)),
            ("owner", JsonValue::str(&self.owner)),
            ("note", JsonValue::str(&self.note)),
            ("created_at", JsonValue::int(self.created_at as i64)),
            ("expires_at", JsonValue::int(self.expires_at as i64)),
            (
                "scopes",
                JsonValue::Array(self.scopes.iter().map(ScopeTarget::to_json).collect()),
            ),
        ];
        if let Some(pe) = self.parent_epoch {
            fields.push(("parent_epoch", JsonValue::int(pe as i64)));
        }
        JsonValue::object(fields)
    }

    fn from_json(v: &JsonValue) -> Result<Self, String> {
        let epoch = v
            .get("epoch")
            .and_then(|x| x.as_u64())
            .ok_or("missing epoch")?;
        if epoch == 0 {
            return Err("invalid epoch 0".to_string());
        }
        let token = v
            .get("token")
            .and_then(|x| x.as_str())
            .ok_or("missing token")?
            .to_string();
        if token.is_empty() {
            return Err("empty token".to_string());
        }
        let owner = v
            .get("owner")
            .and_then(|x| x.as_str())
            .ok_or("missing owner")?
            .to_string();
        let note = v
            .get("note")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let created_at = v.get("created_at").and_then(|x| x.as_u64()).unwrap_or(0);
        let expires_at = v
            .get("expires_at")
            .and_then(|x| x.as_u64())
            .ok_or("missing expires_at")?;
        let parent_epoch = v.get("parent_epoch").and_then(|x| x.as_u64());
        let Some(JsonValue::Array(scopes_arr)) = v.get("scopes") else {
            return Err("missing scopes array".to_string());
        };
        let scopes: Vec<ScopeTarget> = scopes_arr
            .iter()
            .map(ScopeTarget::from_json)
            .collect::<Result<_, _>>()?;
        if scopes.is_empty() || scopes.len() > MAX_SCOPES_PER_LEASE {
            return Err("invalid persisted scope count".to_string());
        }
        Ok(Self {
            epoch,
            token,
            owner,
            note,
            scopes,
            created_at,
            expires_at,
            parent_epoch,
        })
    }
}

#[derive(Debug)]
struct RegistryState {
    next_epoch: u64,
    leases: Vec<Lease>,
}

impl RegistryState {
    fn new() -> Self {
        Self {
            next_epoch: 1,
            leases: Vec::new(),
        }
    }

    fn prune_expired(&mut self, now: u64) -> bool {
        let before = self.leases.len();
        self.leases.retain(|l| l.expires_at > now);
        self.leases.len() != before
    }

    fn find_idx_by_token(&self, token: &str) -> Option<usize> {
        let mut found = None;
        for (i, lease) in self.leases.iter().enumerate() {
            if constant_time_eq(lease.token.as_bytes(), token.as_bytes()) {
                found = Some(i);
            }
        }
        found
    }

    fn find_idx_by_epoch(&self, epoch: u64) -> Option<usize> {
        self.leases.iter().position(|l| l.epoch == epoch)
    }

    fn is_ancestor(&self, candidate_epoch: u64, mut parent_epoch: Option<u64>) -> bool {
        for _ in 0..=self.leases.len() {
            let Some(pe) = parent_epoch else {
                return false;
            };
            if pe == candidate_epoch {
                return true;
            }
            parent_epoch = self
                .find_idx_by_epoch(pe)
                .and_then(|i| self.leases[i].parent_epoch);
        }
        false
    }

    fn collect_descendant_epochs(&self, root_epoch: u64) -> HashSet<u64> {
        let mut set = HashSet::from([root_epoch]);
        let mut changed = true;
        while changed {
            changed = false;
            for lease in &self.leases {
                if !set.contains(&lease.epoch)
                    && lease.parent_epoch.is_some_and(|pe| set.contains(&pe))
                {
                    set.insert(lease.epoch);
                    changed = true;
                }
            }
        }
        set
    }

    fn check_conflicts_against(
        &self,
        scopes: &[ScopeTarget],
        skip_epoch: Option<u64>,
        parent_epoch: Option<u64>,
        now: u64,
        fmt_scope: impl Fn(&ScopeTarget) -> String,
    ) -> Result<(), String> {
        for other in &self.leases {
            if skip_epoch == Some(other.epoch) || self.is_ancestor(other.epoch, parent_epoch) {
                continue;
            }
            for s in scopes {
                if other.scopes.iter().any(|os| scopes_conflict(os, s)) {
                    let rem = other.expires_at.saturating_sub(now);
                    return Err(format!(
                        "Ownership conflict on '{}': locked by lease {} (owner='{}', expires_in={}s, note='{}'). Claim a disjoint scope or pass the valid lease_token.",
                        fmt_scope(s),
                        other.public_id(),
                        other.owner,
                        rem,
                        truncate_log_val(&other.note, 80)
                    ));
                }
            }
        }
        Ok(())
    }

    fn to_persist_json(&self) -> String {
        JsonValue::object(vec![
            ("version", JsonValue::int(LEASE_STATE_VERSION)),
            ("next_epoch", JsonValue::int(self.next_epoch as i64)),
            (
                "leases",
                JsonValue::Array(self.leases.iter().map(Lease::persist_json).collect()),
            ),
        ])
        .to_json_string()
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ActiveScopeKind {
    Directory(PathBuf),
    File(PathBuf),
    Symbol { file: PathBuf, symbol: String },
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveScopeEntry {
    pub(crate) target: ActiveScopeKind,
    pub(crate) display: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveLeaseSnapshot {
    pub(crate) lease_id: String,
    pub(crate) parent_lease_id: Option<String>,
    pub(crate) owner: String,
    pub(crate) note: String,
    pub(crate) expires_in_secs: u64,
    pub(crate) scopes: Vec<ActiveScopeEntry>,
}

pub(crate) fn anatomy_symbols_overlap(a: &str, b: &str) -> bool {
    let na = normalize_symbol_key(a);
    let nb = normalize_symbol_key(b);
    symbols_overlap(&na, &nb)
}

#[derive(Debug)]
pub(crate) struct OwnershipRegistry {
    inner: Mutex<RegistryState>,
    persist_path: Option<PathBuf>,
}

impl OwnershipRegistry {
    pub(crate) fn new_in_memory() -> Self {
        Self {
            inner: Mutex::new(RegistryState::new()),
            persist_path: None,
        }
    }

    pub(crate) fn load_or_new(persist_path: Option<PathBuf>) -> Result<(Self, usize), String> {
        let Some(path) = persist_path else {
            return Ok((Self::new_in_memory(), 0));
        };
        if !path.exists() {
            return Ok((
                Self {
                    inner: Mutex::new(RegistryState::new()),
                    persist_path: Some(path),
                },
                0,
            ));
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            format!(
                "failed to read ownership lease store '{}': {e}",
                path.display()
            )
        })?;
        let parsed = JsonValue::parse(&raw).map_err(|e| {
            format!(
                "failed to parse ownership lease store '{}': {e}",
                path.display()
            )
        })?;
        let mut state = RegistryState::new();
        let now = now_unix();
        let mut max_epoch = 0u64;
        if let Some(ne) = parsed
            .get("next_epoch")
            .and_then(|x| x.as_u64())
            .filter(|&n| n > 0)
        {
            state.next_epoch = ne;
        }
        if let Some(JsonValue::Array(items)) = parsed.get("leases") {
            for item in items {
                let lease = Lease::from_json(item)?;
                max_epoch = max_epoch.max(lease.epoch);
                if lease.expires_at > now {
                    state.leases.push(lease);
                }
            }
        }
        if state.next_epoch <= max_epoch {
            state.next_epoch = max_epoch + 1;
        }
        let restored = state.leases.len();
        Ok((
            Self {
                inner: Mutex::new(state),
                persist_path: Some(path),
            },
            restored,
        ))
    }

    fn lock_state(&self) -> MutexGuard<'_, RegistryState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn persist_locked(&self, state: &RegistryState) -> Result<(), String> {
        match &self.persist_path {
            Some(path) => atomic_write_private_file(path, state.to_persist_json().as_bytes()),
            None => Ok(()),
        }
    }

    fn check_write_target(
        &self,
        target: &ScopeTarget,
        lease_token: Option<&str>,
        require_lease: bool,
    ) -> Result<(), String> {
        let now = now_unix();
        let mut state = self.lock_state();
        let _ = state.prune_expired(now);
        match lease_token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(tok) => {
                let Some(idx) = state.find_idx_by_token(tok) else {
                    return Err("Fencing error: lease_token is invalid, expired, or revoked; aborting stale write to prevent overwriting newer state".to_string());
                };
                let my = &state.leases[idx];
                if !my.scopes.iter().any(|s| scope_covers(s, target)) {
                    return Err(format!(
                        "Ownership scope violation: provided lease_token ({}) for owner '{}' does not cover target '{}'",
                        my.public_id(),
                        my.owner,
                        target.display_raw()
                    ));
                }
                let (my_epoch, my_parent) = (my.epoch, my.parent_epoch);
                state.check_conflicts_against(
                    std::slice::from_ref(target),
                    Some(my_epoch),
                    my_parent,
                    now,
                    ScopeTarget::display_raw,
                )
            }
            None => {
                state.check_conflicts_against(
                    std::slice::from_ref(target),
                    None,
                    None,
                    now,
                    ScopeTarget::display_raw,
                )?;
                if require_lease {
                    return Err("Strict ownership mode (--require-lease) is active: call claim_scope first and pass lease_token".to_string());
                }
                Ok(())
            }
        }
    }

    pub(crate) fn check_path_write(
        &self,
        canon_path: &Path,
        is_dir_recursive: bool,
        lease_token: Option<&str>,
        require_lease: bool,
    ) -> Result<(), String> {
        let target = if is_dir_recursive {
            ScopeTarget::Directory(canon_path.to_path_buf())
        } else {
            ScopeTarget::File(canon_path.to_path_buf())
        };
        self.check_write_target(&target, lease_token, require_lease)
    }

    pub(crate) fn check_symbol_write(
        &self,
        canon_file: &Path,
        symbol: &str,
        lease_token: Option<&str>,
        require_lease: bool,
    ) -> Result<(), String> {
        let sym = normalize_symbol_key(symbol);
        if sym.is_empty() {
            return self.check_path_write(canon_file, false, lease_token, require_lease);
        }
        self.check_write_target(
            &ScopeTarget::Symbol {
                file: canon_file.to_path_buf(),
                symbol: sym,
            },
            lease_token,
            require_lease,
        )
    }

    pub(crate) fn release_token(&self, lease_token: &str) -> Result<usize, String> {
        let tok = lease_token.trim();
        if tok.is_empty() {
            return Err("lease_token must not be empty".to_string());
        }
        let now = now_unix();
        let mut state = self.lock_state();
        let _ = state.prune_expired(now);
        let Some(idx) = state.find_idx_by_token(tok) else {
            return Err(
                "Fencing error: lease_token is invalid, expired, or already released".to_string(),
            );
        };
        let root_epoch = state.leases[idx].epoch;
        let to_remove = state.collect_descendant_epochs(root_epoch);
        let removed = to_remove.len();
        state.leases.retain(|l| !to_remove.contains(&l.epoch));
        self.persist_locked(&state)?;
        audit_log(&format!(
            "event=ownership_release lease=L{root_epoch} released_count={removed}"
        ));
        Ok(removed)
    }

    pub(crate) fn format_active_leases_section(&self, config: &Config) -> Option<String> {
        let now = now_unix();
        let mut state = self.lock_state();
        let _ = state.prune_expired(now);
        if state.leases.is_empty() {
            return None;
        }
        let mut lines = Vec::with_capacity(state.leases.len() + 1);
        lines.push("## Active Scope Leases".to_string());
        for lease in &state.leases {
            let scopes = lease
                .scopes
                .iter()
                .map(|s| s.display_for(config))
                .collect::<Vec<_>>()
                .join(", ");
            let parent = lease
                .parent_epoch
                .map(|pe| format!(" parent=L{pe}"))
                .unwrap_or_default();
            let note = if lease.note.is_empty() {
                String::new()
            } else {
                format!(" note=\"{}\"", truncate_log_val(&lease.note, 80))
            };
            lines.push(format!(
                "- {} owner={}{} expires_in={}s scopes=[{}]{}",
                lease.public_id(),
                sanitize_owner(&lease.owner, 128),
                parent,
                lease.expires_at.saturating_sub(now),
                scopes,
                note
            ));
        }
        Some(lines.join("\n"))
    }

    pub(crate) fn active_leases_snapshot(&self, config: &Config) -> Vec<ActiveLeaseSnapshot> {
        let now = now_unix();
        let mut state = self.lock_state();
        let _ = state.prune_expired(now);
        state
            .leases
            .iter()
            .map(|lease| ActiveLeaseSnapshot {
                lease_id: lease.public_id(),
                parent_lease_id: lease.parent_epoch.map(|pe| format!("L{pe}")),
                owner: lease.owner.clone(),
                note: lease.note.clone(),
                expires_in_secs: lease.expires_at.saturating_sub(now),
                scopes: lease
                    .scopes
                    .iter()
                    .map(|s| ActiveScopeEntry {
                        target: match s {
                            ScopeTarget::Directory(d) => ActiveScopeKind::Directory(d.clone()),
                            ScopeTarget::File(f) => ActiveScopeKind::File(f.clone()),
                            ScopeTarget::Symbol { file, symbol } => ActiveScopeKind::Symbol {
                                file: file.clone(),
                                symbol: symbol.clone(),
                            },
                        },
                        display: s.display_for(config),
                    })
                    .collect(),
            })
            .collect()
    }
}

fn non_empty_arg<'a>(args: &'a JsonValue, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn sanitize_text(raw: &str, max_len: usize) -> String {
    raw.trim().chars().take(max_len).collect()
}

fn sanitize_owner(raw: &str, max_len: usize) -> String {
    raw.trim()
        .chars()
        .map(|c| if c.is_control() || c == '`' { ' ' } else { c })
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_string()
}

fn parse_ttl(args: &JsonValue) -> Result<u64, String> {
    match args.get("ttl_secs") {
        None | Some(JsonValue::Null) => Ok(DEFAULT_TTL_SECS),
        Some(v) => {
            let ttl = v.as_u64().ok_or("ttl_secs must be a positive integer")?;
            if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl) {
                return Err(format!(
                    "ttl_secs must be between {MIN_TTL_SECS} and {MAX_TTL_SECS}"
                ));
            }
            Ok(ttl)
        }
    }
}

fn parse_scopes_arg(
    args: &JsonValue,
    config: &Config,
    required: bool,
) -> Result<Vec<ScopeTarget>, String> {
    let arr = match args.get("scopes") {
        None | Some(JsonValue::Null) => {
            return if required {
                Err("claim requires non-empty 'scopes' array".to_string())
            } else {
                Ok(Vec::new())
            };
        }
        Some(JsonValue::Array(a)) => a,
        Some(_) => return Err("'scopes' must be an array of strings".to_string()),
    };
    if arr.is_empty() {
        return if required {
            Err("claim requires non-empty 'scopes' array".to_string())
        } else {
            Ok(Vec::new())
        };
    }
    if arr.len() > MAX_SCOPES_PER_LEASE {
        return Err(format!(
            "too many scopes: max {MAX_SCOPES_PER_LEASE} per lease"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let target = parse_scope_spec(
            config,
            item.as_str()
                .ok_or("each item in 'scopes' must be a string")?,
        )?;
        if !out.contains(&target) {
            out.push(target);
        }
    }
    Ok(out)
}

fn parse_lease_id(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix('L')
        .or_else(|| trimmed.strip_prefix('l'))
        .unwrap_or(trimmed);
    let epoch: u64 = digits
        .parse()
        .map_err(|_| format!("invalid lease_id '{raw}' (expected e.g. 'L3' or '3')"))?;
    if epoch == 0 {
        return Err(format!("invalid lease_id '{raw}'"));
    }
    Ok(epoch)
}

fn prop_str(desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("string")),
        ("description", JsonValue::str(desc)),
    ])
}

pub(crate) fn claim_scope_tool_def() -> JsonValue {
    JsonValue::object(vec![
        ("name", JsonValue::str("claim_scope")),
        (
            "description",
            JsonValue::str(
                "Manage hierarchical exclusive ownership leases (directory, file, or symbol scope) with capability fencing tokens for concurrent threads and subagents.",
            ),
        ),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                ("additionalProperties", JsonValue::Bool(false)),
                ("required", JsonValue::Array(Vec::new())),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "action",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "enum",
                                    JsonValue::Array(vec![
                                        JsonValue::str("claim"),
                                        JsonValue::str("renew"),
                                        JsonValue::str("release"),
                                        JsonValue::str("list"),
                                        JsonValue::str("force_break"),
                                    ]),
                                ),
                                ("default", JsonValue::str("claim")),
                            ]),
                        ),
                        (
                            "scopes",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "items",
                                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                                ),
                                ("minItems", JsonValue::int(1)),
                                ("maxItems", JsonValue::int(MAX_SCOPES_PER_LEASE as i64)),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Relative directory ('dir/'), file ('src/a.rs'), or symbol ('src/a.rs::my_fn') scopes to claim exclusively.",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "owner",
                            prop_str(
                                "Agent or thread identifier (e.g. 'thread-auth' or 'subagent-parser-1'; required for 'claim').",
                            ),
                        ),
                        (
                            "ttl_secs",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("integer")),
                                ("default", JsonValue::int(DEFAULT_TTL_SECS as i64)),
                                ("minimum", JsonValue::int(MIN_TTL_SECS as i64)),
                                ("maximum", JsonValue::int(MAX_TTL_SECS as i64)),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Lease TTL in seconds (default: 900s = 15m, max: 14400s = 4h).",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "note",
                            prop_str(
                                "Short task intent shown to other threads in Active Scope Leases.",
                            ),
                        ),
                        (
                            "lease_token",
                            prop_str(
                                "Capability token returned by 'claim' (required for 'renew' and 'release'; pass to 'claim' to idempotently extend/expand an existing lease).",
                            ),
                        ),
                        (
                            "parent_token",
                            prop_str(
                                "Optional parent lease_token to subdivide a parent directory/file lease into disjoint child subagent leases.",
                            ),
                        ),
                        (
                            "lease_id",
                            prop_str(
                                "Public lease ID (e.g. 'L3' or '3') targeted by 'force_break'.",
                            ),
                        ),
                        (
                            "confirm_force",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("boolean")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Must be true to execute 'force_break' on a stale/abandoned lease.",
                                    ),
                                ),
                            ]),
                        ),
                        ("reason", prop_str("Audit reason for 'force_break'.")),
                    ]),
                ),
            ]),
        ),
    ])
}

fn with_extra_fields(mut v: JsonValue, extra: Vec<(&str, JsonValue)>) -> String {
    if let JsonValue::Object(ref mut m) = v {
        for (k, val) in extra {
            m.insert(k.to_string(), val);
        }
    }
    v.to_json_string()
}

pub(crate) fn tool_claim_scope(args: &JsonValue, config: &Config) -> Result<String, String> {
    let action = non_empty_arg(args, "action").unwrap_or("claim");
    let now = now_unix();
    let reg = &config.ownership;

    match action {
        "claim" => {
            let ttl_secs = parse_ttl(args)?;
            let existing_tok = non_empty_arg(args, "lease_token");
            let parent_tok = non_empty_arg(args, "parent_token");
            let requested = parse_scopes_arg(args, config, existing_tok.is_none())?;
            let note_opt = args
                .get("note")
                .and_then(|v| v.as_str())
                .map(|s| sanitize_text(s, MAX_TEXT_LEN));
            let mut state = reg.lock_state();
            let _ = state.prune_expired(now);

            if let Some(tok) = existing_tok {
                let idx = state
                    .find_idx_by_token(tok)
                    .ok_or("Fencing error: lease_token is invalid, expired, or revoked")?;
                let (self_epoch, parent_epoch) =
                    (state.leases[idx].epoch, state.leases[idx].parent_epoch);
                let mut merged = state.leases[idx].scopes.clone();
                for s in &requested {
                    if !merged.contains(s) {
                        merged.push(s.clone());
                    }
                }
                if merged.len() > MAX_SCOPES_PER_LEASE {
                    return Err(format!(
                        "expanded lease exceeds max {MAX_SCOPES_PER_LEASE} scopes"
                    ));
                }
                let mut new_expires = now.saturating_add(ttl_secs);
                if let Some(pe) = parent_epoch {
                    let p_idx = state
                        .find_idx_by_epoch(pe)
                        .ok_or("Fencing error: parent lease is no longer active")?;
                    let parent = &state.leases[p_idx];
                    if let Some(s) = merged
                        .iter()
                        .find(|s| !parent.scopes.iter().any(|ps| scope_covers(ps, s)))
                    {
                        return Err(format!(
                            "cannot expand lease L{self_epoch}: scope '{}' is outside parent lease {}",
                            s.display_for(config),
                            parent.public_id()
                        ));
                    }
                    new_expires = new_expires.min(parent.expires_at);
                }
                state.check_conflicts_against(
                    &merged,
                    Some(self_epoch),
                    parent_epoch,
                    now,
                    |s| s.display_for(config),
                )?;
                let lease = &mut state.leases[idx];
                lease.scopes = merged;
                lease.expires_at = new_expires;
                if let Some(n) = note_opt {
                    lease.note = n;
                }
                let (out_tok, resp) = (lease.token.clone(), lease.public_json(config, now));
                reg.persist_locked(&state)?;
                audit_log(&format!(
                    "event=ownership_extend lease=L{self_epoch} expires_at={new_expires}"
                ));
                return Ok(with_extra_fields(
                    resp,
                    vec![
                        ("lease_token", JsonValue::str(&out_tok)),
                        ("status", JsonValue::str("extended")),
                    ],
                ));
            }

            let owner = non_empty_arg(args, "owner")
                .map(|s| sanitize_owner(s, 128))
                .filter(|s| !s.is_empty())
                .ok_or("claim requires non-empty 'owner'")?;
            if state.leases.len() >= MAX_ACTIVE_LEASES {
                return Err(format!("active lease limit ({MAX_ACTIVE_LEASES}) reached"));
            }
            let mut new_expires = now.saturating_add(ttl_secs);
            let mut parent_epoch = None;
            if let Some(ptok) = parent_tok {
                let p_idx = state
                    .find_idx_by_token(ptok)
                    .ok_or("Fencing error: parent_token is invalid, expired, or revoked")?;
                let parent = &state.leases[p_idx];
                if let Some(s) = requested
                    .iter()
                    .find(|s| !parent.scopes.iter().any(|ps| scope_covers(ps, s)))
                {
                    return Err(format!(
                        "parent_token ({}) does not cover requested child scope '{}'",
                        parent.public_id(),
                        s.display_for(config)
                    ));
                }
                parent_epoch = Some(parent.epoch);
                new_expires = new_expires.min(parent.expires_at);
            }
            state.check_conflicts_against(&requested, None, parent_epoch, now, |s| {
                s.display_for(config)
            })?;
            let epoch = state.next_epoch;
            let secret = random_hex(8)?;
            state.next_epoch = epoch.checked_add(1).ok_or("lease epoch overflow")?;
            let token = format!("own_{epoch}_{secret}");
            let lease = Lease {
                epoch,
                token: token.clone(),
                owner,
                note: note_opt.unwrap_or_default(),
                scopes: requested,
                created_at: now,
                expires_at: new_expires,
                parent_epoch,
            };
            let resp = lease.public_json(config, now);
            state.leases.push(lease);
            reg.persist_locked(&state)?;
            audit_log(&format!(
                "event=ownership_claim lease=L{epoch} parent={parent_epoch:?}"
            ));
            Ok(with_extra_fields(
                resp,
                vec![
                    ("lease_token", JsonValue::str(&token)),
                    ("status", JsonValue::str("claimed")),
                ],
            ))
        }
        "renew" => {
            let tok = non_empty_arg(args, "lease_token").ok_or("renew requires 'lease_token'")?;
            let ttl_secs = parse_ttl(args)?;
            let mut state = reg.lock_state();
            let _ = state.prune_expired(now);
            let idx = state
                .find_idx_by_token(tok)
                .ok_or("Fencing error: lease_token is invalid, expired, or revoked")?;
            let mut new_expires = now.saturating_add(ttl_secs);
            if let Some(pe) = state.leases[idx].parent_epoch
                && let Some(p_idx) = state.find_idx_by_epoch(pe)
            {
                new_expires = new_expires.min(state.leases[p_idx].expires_at);
            }
            state.leases[idx].expires_at = new_expires;
            let resp = state.leases[idx].public_json(config, now);
            reg.persist_locked(&state)?;
            Ok(with_extra_fields(
                resp,
                vec![("status", JsonValue::str("renewed"))],
            ))
        }
        "release" => {
            let tok = non_empty_arg(args, "lease_token").ok_or("release requires 'lease_token'")?;
            let subset = parse_scopes_arg(args, config, false)?;
            if subset.is_empty() {
                let count = reg.release_token(tok)?;
                return Ok(JsonValue::object(vec![
                    ("status", JsonValue::str("released")),
                    ("released_count", JsonValue::int(count as i64)),
                ])
                .to_json_string());
            }
            let mut state = reg.lock_state();
            let _ = state.prune_expired(now);
            let idx = state
                .find_idx_by_token(tok)
                .ok_or("Fencing error: lease_token is invalid, expired, or revoked")?;
            let root_epoch = state.leases[idx].epoch;
            state.leases[idx].scopes.retain(|s| !subset.contains(s));
            let mut removed_count = 0usize;
            if state.leases[idx].scopes.is_empty() {
                let to_remove = state.collect_descendant_epochs(root_epoch);
                removed_count = to_remove.len();
                state.leases.retain(|l| !to_remove.contains(&l.epoch));
            }
            reg.persist_locked(&state)?;
            Ok(JsonValue::object(vec![
                ("status", JsonValue::str("released")),
                ("lease_id", JsonValue::str(&format!("L{root_epoch}"))),
                ("released_count", JsonValue::int(removed_count as i64)),
            ])
            .to_json_string())
        }
        "list" => {
            let mut state = reg.lock_state();
            let _ = state.prune_expired(now);
            let items: Vec<JsonValue> = state
                .leases
                .iter()
                .map(|l| l.public_json(config, now))
                .collect();
            Ok(JsonValue::object(vec![
                ("active_count", JsonValue::int(items.len() as i64)),
                ("leases", JsonValue::Array(items)),
            ])
            .to_json_string())
        }
        "force_break" => {
            if args.get("confirm_force").and_then(|v| v.as_bool()) != Some(true) {
                return Err("force_break requires 'confirm_force': true".to_string());
            }
            let epoch = parse_lease_id(
                args.get("lease_id")
                    .and_then(|v| v.as_str())
                    .ok_or("force_break requires 'lease_id'")?,
            )?;
            let breaker = non_empty_arg(args, "owner")
                .map(|s| sanitize_owner(s, 128))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let reason = non_empty_arg(args, "reason")
                .map(|s| sanitize_text(s, MAX_TEXT_LEN))
                .unwrap_or_else(|| "manual force_break".to_string());
            let mut state = reg.lock_state();
            let _ = state.prune_expired(now);
            let Some(target_idx) = state.find_idx_by_epoch(epoch) else {
                return Err(format!("lease L{epoch} not found or already expired"));
            };
            let broken_owner = state.leases[target_idx].owner.clone();
            let target_scopes = state.leases[target_idx]
                .scopes
                .iter()
                .map(|s| s.display_for(config))
                .collect::<Vec<_>>()
                .join(",");
            let to_remove = state.collect_descendant_epochs(epoch);
            let removed = to_remove.len();
            state.leases.retain(|l| !to_remove.contains(&l.epoch));
            reg.persist_locked(&state)?;
            security_log(&format!(
                "event=ownership_force_break lease=L{epoch} broken_owner={} by={} scopes=[{}] broken_count={removed} reason={}",
                truncate_log_val(&broken_owner, 64),
                truncate_log_val(&breaker, 64),
                truncate_log_val(&target_scopes, 160),
                truncate_log_val(&reason, 80)
            ));
            Ok(JsonValue::object(vec![
                ("status", JsonValue::str("force_broken")),
                ("lease_id", JsonValue::str(&format!("L{epoch}"))),
                ("removed_count", JsonValue::int(removed as i64)),
            ])
            .to_json_string())
        }
        other => Err(format!(
            "unknown claim_scope action '{other}' (expected claim, renew, release, list, force_break)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SecretSource, TailscaleMode};
    use std::sync::Arc;

    fn test_config(root: PathBuf) -> Config {
        Config {
            bind: "127.0.0.1:0".to_string(),
            root,
            mounts: Vec::new(),
            public_url: None,
            secret: "ownership-test-secret".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            kill_tasks_on_exit: true,
            allow_ts_users: Vec::new(),
            default_timeout_secs: 5,
            max_timeout_secs: 10,
            allow_exec: false,
            allow_static_bearer: false,
            tailscale_mode: TailscaleMode::Off,
            tailscale_https_port: 443,
            tailscale_bg: false,
            tailscale_bin: "tailscale".to_string(),
            instructions_file: None,
            load_global_instructions: false,
            require_lease: false,
            ownership: Arc::new(OwnershipRegistry::new_in_memory()),
        }
    }

    #[test]
    fn sanitize_owner_and_markdown_prevent_injection() {
        let dirty = "alice\n# Injected Heading\r\x1b[31m`cmd`\x07";
        let sanitized = sanitize_owner(dirty, 128);
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\x07'));
        assert!(!sanitized.contains('`'));
        assert!(!sanitized.chars().any(char::is_control));

        // Ensure defensive sanitization in format_active_leases_section even for raw dirty Lease
        let raw_root =
            std::env::temp_dir().join(format!("localscale_ownership_test_{}", std::process::id()));
        fs::create_dir_all(&raw_root).expect("create temp dir");
        let root = fs::canonicalize(&raw_root).expect("canonicalize temp dir");
        let cfg = test_config(root.clone());
        let now = now_unix();
        {
            let mut state = cfg.ownership.lock_state();
            state.leases.push(Lease {
                epoch: 1,
                token: "own_1_deadbeef".to_string(),
                owner: dirty.to_string(),
                note: "work".to_string(),
                scopes: vec![ScopeTarget::File(root.join("a.rs"))],
                created_at: now,
                expires_at: now + 600,
                parent_epoch: None,
            });
        }
        let section = cfg
            .ownership
            .format_active_leases_section(&cfg)
            .expect("active lease section");
        let lines: Vec<&str> = section.lines().collect();
        assert_eq!(lines.len(), 2, "unexpected injected line: {section:?}");
        assert_eq!(lines[0], "## Active Scope Leases");
        assert!(lines[1].starts_with("- L1 owner="));
        assert!(!lines[1].contains('\x1b'));
        assert!(!lines[1].contains('\x07'));
        assert!(!lines[1].contains('\r'));
        assert!(!lines[1].contains('`'));
        assert!(!lines[1].chars().any(char::is_control));

        // Also ensure claim_scope sanitizes owner on creation
        let claim_args = JsonValue::object(vec![
            ("action", JsonValue::str("claim")),
            ("owner", JsonValue::str(dirty)),
            ("scopes", JsonValue::Array(vec![JsonValue::str("b.rs")])),
        ]);
        let _ = fs::write(root.join("b.rs"), "fn main() {}\n");
        let resp = tool_claim_scope(&claim_args, &cfg).expect("claim should succeed");
        let parsed = JsonValue::parse(&resp).expect("valid json");
        let stored_owner = parsed.get("owner").and_then(|v| v.as_str()).unwrap();
        assert!(!stored_owner.contains('\n'));
        assert!(!stored_owner.contains('\r'));
        assert!(!stored_owner.contains('\x1b'));
        assert!(!stored_owner.contains('`'));

        // Owner consisting only of control chars/backticks is rejected
        let empty_after_sanitize = JsonValue::object(vec![
            ("action", JsonValue::str("claim")),
            ("owner", JsonValue::str("\x1b\n\r`")),
            ("scopes", JsonValue::Array(vec![JsonValue::str("c.rs")])),
        ]);
        let _ = fs::write(root.join("c.rs"), "fn c() {}\n");
        assert!(tool_claim_scope(&empty_after_sanitize, &cfg).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
