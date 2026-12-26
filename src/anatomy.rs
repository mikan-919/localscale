//! Repository auto-discovery, LSI1 graph/coupling/bloat aggregation, impact JSON API,
//! CLI `localscale anatomy`, and HTTP handlers for the zero-dependency `Anatomy` Web UI.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::anatomy_ui::render_anatomy_html;
use crate::config::{Config, WorkspaceMount, now_unix};
use crate::crypto::{parse_form_urlencoded, random_hex};
use crate::gpu::check_gpu_dashboard_auth;
use crate::http::{HttpConn, HttpRequest, write_http_response};
use crate::impact::compute_anatomy_impact_json;
use crate::index::{
    IndexedFileEntry, WorkspaceIndexSnapshot, extract_unique_code_idents,
    load_or_refresh_workspace_index,
};
use crate::json::{JsonValue, json_escape};
use crate::logging::{format_utc_timestamp, security_log, truncate_log_val};
use crate::mcp::ToolError;
use crate::mtp::{QuarantinedSpanInfo, active_quarantined_patterns, active_quarantined_spans};
use crate::oauth::AppState;
use crate::ownership::{ActiveLeaseSnapshot, ActiveScopeKind, anatomy_symbols_overlap};
use crate::symbols::{SourceLang, SymbolSpan, detect_source_lang};
use crate::tools::{ResolvedTarget, collect_workspace_files, resolve_config_target};

const MAX_REPO_DISCOVERY_DEPTH: usize = 5;
const MAX_REPOS_DISCOVERED: usize = 512;
const MAX_REPO_FILES_LIGHT: usize = 4_000;
const MAX_REPO_FILES_GRAPH: usize = 4_000;
const MAX_LOC_READ_BYTES: u64 = 2 * 1024 * 1024;

pub(crate) const FILE_BLOAT_WARN_LOC: usize = 800;
pub(crate) const FILE_BLOAT_CRITICAL_LOC: usize = 1500;
pub(crate) const SYMBOL_BLOAT_WARN_LOC: usize = 150;
pub(crate) const SYMBOL_BLOAT_CRITICAL_LOC: usize = 300;

const SKIPPED_REPO_SCAN_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".direnv",
    "dist",
    "build",
    "out",
    ".next",
    ".cache",
];

#[derive(Clone, Debug)]
pub(crate) struct DiscoveredRepo {
    pub(crate) repo_path: String,
    pub(crate) display_name: String,
    pub(crate) short_group: String,
    pub(crate) canon_path: PathBuf,
    pub(crate) read_only: bool,
}

fn format_workspace_rel_path(config: &Config, mount: &WorkspaceMount, canon: &Path) -> String {
    let rel = canon
        .strip_prefix(&mount.path)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    if config.is_virtual_multi_root() {
        if rel.is_empty() {
            mount.name.clone()
        } else {
            format!("{}/{rel}", mount.name)
        }
    } else if rel.is_empty() {
        ".".to_string()
    } else {
        rel
    }
}

fn derive_display_and_group(repo_path: &str, canon_path: &Path) -> (String, String) {
    if repo_path == "." || repo_path.is_empty() {
        let disp = canon_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("workspace")
            .to_string();
        let grp = canon_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        return (disp, grp);
    }
    let trimmed = repo_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((grp, name)) => (name.to_string(), grp.to_string()),
        None => (trimmed.to_string(), String::new()),
    }
}

fn has_dot_git(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(".git")).is_ok()
}

fn walk_for_git_repos(
    config: &Config,
    mount: &WorkspaceMount,
    dir: &Path,
    depth: usize,
    seen_canon: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredRepo>,
) {
    if out.len() >= MAX_REPOS_DISCOVERED {
        return;
    }
    if has_dot_git(dir) {
        let Ok(canon) = fs::canonicalize(dir) else {
            return;
        };
        if !canon.starts_with(&mount.path) || !seen_canon.insert(canon.clone()) {
            return;
        }
        let read_only = config
            .matching_mount(&canon)
            .map(|m| m.read_only)
            .unwrap_or(mount.read_only);
        let repo_path = format_workspace_rel_path(config, mount, &canon);
        let (display_name, short_group) = derive_display_and_group(&repo_path, &canon);
        out.push(DiscoveredRepo {
            repo_path,
            display_name,
            short_group,
            canon_path: canon,
            read_only,
        });
        return;
    }

    if depth >= MAX_REPO_DISCOVERY_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<(String, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, child_path) in children {
        if out.len() >= MAX_REPOS_DISCOVERED {
            break;
        }
        if name.starts_with('.') || SKIPPED_REPO_SCAN_DIRS.contains(&name.as_str()) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        if meta.is_symlink() || !meta.is_dir() {
            continue;
        }
        walk_for_git_repos(config, mount, &child_path, depth + 1, seen_canon, out);
    }
}

/// Discovers all Git repositories across active workspace mounts.
pub(crate) fn discover_workspace_repos(config: &Config) -> Vec<DiscoveredRepo> {
    let mut seen_canon = HashSet::new();
    let mut out = Vec::new();
    for mount in config.effective_mounts() {
        walk_for_git_repos(config, &mount, &mount.path, 0, &mut seen_canon, &mut out);
    }
    // Fallback: if no `.git` directories exist anywhere under the mounts, expose each mount root
    // as a workspace unit so `/anatomy` still works on non-Git directories.
    if out.is_empty() {
        for mount in config.effective_mounts() {
            if seen_canon.insert(mount.path.clone()) {
                let repo_path = format_workspace_rel_path(config, &mount, &mount.path);
                let (display_name, short_group) = derive_display_and_group(&repo_path, &mount.path);
                out.push(DiscoveredRepo {
                    repo_path,
                    display_name,
                    short_group,
                    canon_path: mount.path.clone(),
                    read_only: mount.read_only,
                });
            }
        }
    }
    out
}

/// Resolves and validates a user-supplied `repo` parameter strictly inside workspace mounts.
pub(crate) fn resolve_anatomy_repo(
    config: &Config,
    raw_repo: Option<&str>,
) -> Result<DiscoveredRepo, (u16, String)> {
    let repo_arg = raw_repo
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    if repo_arg.contains('\0') {
        return Err((400, "invalid NUL byte in repo path".to_string()));
    }
    // Reject obvious traversal segments up front with 400/403
    for seg in repo_arg.replace('\\', "/").split('/') {
        if seg == ".." {
            return Err((
                403,
                "access denied: path traversal '..' is not allowed".to_string(),
            ));
        }
    }

    let target = resolve_config_target(config, repo_arg, true).map_err(|e| {
        let code = if e.contains("outside workspace") || e.contains("access denied") {
            403
        } else {
            400
        };
        (code, e)
    })?;

    match target {
        ResolvedTarget::VirtualRoot => Err((
            400,
            "please specify a concrete repository path (e.g. ?repo=<mount>/<repo>)".to_string(),
        )),
        ResolvedTarget::Real { mount, path } => {
            if !path.is_dir() {
                return Err((400, format!("repo path '{repo_arg}' is not a directory")));
            }
            let Some(effective_mount) = config.matching_mount(&path) else {
                return Err((
                    403,
                    "access denied: repository resolves outside workspace mounts".to_string(),
                ));
            };
            let ws_rel = format_workspace_rel_path(config, &mount, &path);
            let (display_name, short_group) = derive_display_and_group(&ws_rel, &path);
            Ok(DiscoveredRepo {
                repo_path: ws_rel,
                display_name,
                short_group,
                canon_path: path,
                read_only: effective_mount.read_only,
            })
        }
    }
}

fn mtime_secs(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn git_head_mtime_secs(repo_dir: &Path) -> u64 {
    let git_dir = repo_dir.join(".git");
    let mut best = mtime_secs(&git_dir.join("HEAD"));
    best = best.max(mtime_secs(&git_dir.join("index")));
    best = best.max(mtime_secs(&git_dir.join("logs/HEAD")));
    best
}

fn scan_repo_light_stats(repo_dir: &Path) -> (usize, Vec<(String, usize)>, u64) {
    let mut raw_files = Vec::new();
    collect_workspace_files(
        repo_dir,
        repo_dir,
        false,
        &mut raw_files,
        MAX_REPO_FILES_LIGHT,
    );
    let mut lang_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut max_mtime = git_head_mtime_secs(repo_dir);
    let mut source_count = 0usize;

    for (_, abs) in &raw_files {
        let m = mtime_secs(abs);
        if m > max_mtime {
            max_mtime = m;
        }
        let lang = detect_source_lang(abs);
        if lang != SourceLang::Unknown {
            source_count += 1;
            *lang_counts.entry(lang.as_label()).or_insert(0) += 1;
        }
    }
    if source_count == 0 {
        source_count = raw_files.len();
    }

    let mut langs: Vec<(String, usize)> = lang_counts
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    langs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    (source_count, langs, max_mtime)
}

fn lease_overlaps_repo(lease: &ActiveLeaseSnapshot, repo_canon: &Path) -> bool {
    lease.scopes.iter().any(|s| match &s.target {
        ActiveScopeKind::Directory(d) => d.starts_with(repo_canon) || repo_canon.starts_with(d),
        ActiveScopeKind::File(f) | ActiveScopeKind::Symbol { file: f, .. } => {
            f.starts_with(repo_canon)
        }
    })
}

fn collect_repo_quarantines(
    config: &Config,
    repo: &DiscoveredRepo,
) -> Vec<(String, Option<String>, u32)> {
    // Check both workspace root oracle (used by `apply_transaction`) and repo-local oracle.
    let mut combined: BTreeMap<(String, Option<String>), u32> = BTreeMap::new();
    let ws_records: Vec<QuarantinedSpanInfo> =
        active_quarantined_spans(&config.root, config.state_dir.as_deref());
    let prefix = if repo.repo_path == "." || repo.repo_path.is_empty() {
        String::new()
    } else {
        format!("{}/", repo.repo_path.trim_end_matches('/'))
    };

    for rec in ws_records {
        let norm = rec.rel_path.replace('\\', "/");
        if prefix.is_empty() {
            combined
                .entry((norm, rec.symbol))
                .and_modify(|h| *h = (*h).max(rec.quarantine_hits))
                .or_insert(rec.quarantine_hits);
        } else if let Some(stripped) = norm.strip_prefix(&prefix) {
            combined
                .entry((stripped.to_string(), rec.symbol))
                .and_modify(|h| *h = (*h).max(rec.quarantine_hits))
                .or_insert(rec.quarantine_hits);
        }
    }

    if repo.canon_path != config.root {
        for rec in active_quarantined_spans(&repo.canon_path, config.state_dir.as_deref()) {
            let norm = rec.rel_path.replace('\\', "/");
            combined
                .entry((norm, rec.symbol))
                .and_modify(|h| *h = (*h).max(rec.quarantine_hits))
                .or_insert(rec.quarantine_hits);
        }
    }

    combined
        .into_iter()
        .map(|((p, s), hits)| (p, s, hits))
        .collect()
}

fn collect_repo_quarantined_pattern_count(config: &Config, repo: &DiscoveredRepo) -> usize {
    let mut hashes = BTreeSet::new();
    let prefix = if repo.repo_path == "." || repo.repo_path.is_empty() {
        String::new()
    } else {
        format!("{}/", repo.repo_path.trim_end_matches('/'))
    };

    for pat in active_quarantined_patterns(&config.root, config.state_dir.as_deref()) {
        let norm = pat.rel_path.replace('\\', "/");
        if prefix.is_empty() || norm.starts_with(&prefix) {
            hashes.insert(pat.pattern_hash_hex);
        }
    }
    if repo.canon_path != config.root {
        for pat in active_quarantined_patterns(&repo.canon_path, config.state_dir.as_deref()) {
            hashes.insert(pat.pattern_hash_hex);
        }
    }
    hashes.len()
}

/// Builds the `GET /api/anatomy/repos` JSON payload.
pub(crate) fn build_repos_json(config: &Config) -> JsonValue {
    let discovered = discover_workspace_repos(config);
    let leases = config.ownership.active_leases_snapshot(config);
    let now = now_unix();

    struct RepoRow {
        active_lease_count: usize,
        updated_at: u64,
        repo_path: String,
        json: JsonValue,
    }

    let mut rows: Vec<RepoRow> = Vec::with_capacity(discovered.len());
    for repo in discovered {
        let (source_file_count, langs, updated_at) = scan_repo_light_stats(&repo.canon_path);
        // Prefer primary code language over markdown/toml/json when code files exist.
        let primary_lang = langs
            .iter()
            .find(|(l, _)| !matches!(l.as_str(), "markdown" | "toml" | "json" | "yaml"))
            .or_else(|| langs.first())
            .map(|(l, _)| l.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let matching_leases: Vec<&ActiveLeaseSnapshot> = leases
            .iter()
            .filter(|l| lease_overlaps_repo(l, &repo.canon_path))
            .collect();
        let active_lease_count = matching_leases.len();
        let mut owners_seen = BTreeSet::new();
        let mut owners_vec = Vec::new();
        for l in &matching_leases {
            if owners_seen.insert(l.owner.clone()) {
                owners_vec.push(JsonValue::str(&l.owner));
            }
        }
        let leases_json: Vec<JsonValue> = matching_leases
            .iter()
            .map(|l| {
                let mut fields = vec![
                    ("lease_id", JsonValue::str(&l.lease_id)),
                    ("owner", JsonValue::str(&l.owner)),
                    ("note", JsonValue::str(&l.note)),
                    ("expires_in_secs", JsonValue::int(l.expires_in_secs as i64)),
                    (
                        "scopes",
                        JsonValue::Array(
                            l.scopes
                                .iter()
                                .map(|s| JsonValue::str(&s.display))
                                .collect(),
                        ),
                    ),
                ];
                if let Some(ref pid) = l.parent_lease_id {
                    fields.push(("parent_lease_id", JsonValue::str(pid)));
                }
                JsonValue::object(fields)
            })
            .collect();

        let quarantines = collect_repo_quarantines(config, &repo);
        let quarantined_count = quarantines.len();
        let quarantined_pattern_count = collect_repo_quarantined_pattern_count(config, &repo);
        let updated_iso = if updated_at > 0 {
            format_utc_timestamp(updated_at)
        } else {
            String::new()
        };

        let langs_json: Vec<JsonValue> = langs
            .into_iter()
            .map(|(lang, count)| {
                JsonValue::object(vec![
                    ("lang", JsonValue::str(&lang)),
                    ("files", JsonValue::int(count as i64)),
                ])
            })
            .collect();

        let json = JsonValue::object(vec![
            ("repo_path", JsonValue::str(&repo.repo_path)),
            ("display_name", JsonValue::str(&repo.display_name)),
            ("short_group", JsonValue::str(&repo.short_group)),
            ("read_only", JsonValue::Bool(repo.read_only)),
            (
                "source_file_count",
                JsonValue::int(source_file_count as i64),
            ),
            ("primary_lang", JsonValue::str(&primary_lang)),
            ("languages", JsonValue::Array(langs_json)),
            ("updated_at", JsonValue::int(updated_at as i64)),
            ("updated_iso", JsonValue::str(&updated_iso)),
            (
                "active_lease_count",
                JsonValue::int(active_lease_count as i64),
            ),
            ("lease_owners", JsonValue::Array(owners_vec)),
            ("leases", JsonValue::Array(leases_json)),
            (
                "quarantined_count",
                JsonValue::int(quarantined_count as i64),
            ),
            (
                "quarantined_pattern_count",
                JsonValue::int(quarantined_pattern_count as i64),
            ),
        ]);

        rows.push(RepoRow {
            active_lease_count,
            updated_at,
            repo_path: repo.repo_path,
            json,
        });
    }

    // Default sort: active leases ("工事中") first, then most recently updated, then repo_path.
    rows.sort_by(|a, b| {
        let a_active = a.active_lease_count > 0;
        let b_active = b.active_lease_count > 0;
        b_active
            .cmp(&a_active)
            .then_with(|| b.active_lease_count.cmp(&a.active_lease_count))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.repo_path.cmp(&b.repo_path))
    });

    let workspace_mode = if config.is_virtual_multi_root() {
        "multi_root"
    } else {
        "single_root"
    };
    let total = rows.len();
    JsonValue::object(vec![
        ("workspace_mode", JsonValue::str(workspace_mode)),
        ("generated_at", JsonValue::int(now as i64)),
        ("total_repos", JsonValue::int(total as i64)),
        (
            "repos",
            JsonValue::Array(rows.into_iter().map(|r| r.json).collect()),
        ),
    ])
}

// ============================================================================
// Graph, Bloat, Coupling & Tarjan SCC Cycle Detection
// ============================================================================

fn file_bloat_level(loc: usize) -> &'static str {
    if loc >= FILE_BLOAT_CRITICAL_LOC {
        "critical"
    } else if loc >= FILE_BLOAT_WARN_LOC {
        "warn"
    } else {
        "ok"
    }
}

fn symbol_bloat_level(loc: usize) -> &'static str {
    if loc >= SYMBOL_BLOAT_CRITICAL_LOC {
        "critical"
    } else if loc >= SYMBOL_BLOAT_WARN_LOC {
        "warn"
    } else {
        "ok"
    }
}

fn count_file_lines_fast(entry: &IndexedFileEntry) -> usize {
    if entry.size == 0 {
        return 0;
    }
    if entry.size <= MAX_LOC_READ_BYTES
        && let Ok(bytes) = fs::read(&entry.abs_path)
    {
        if bytes.is_empty() {
            return 0;
        }
        let nl = bytes.iter().filter(|&&b| b == b'\n').count();
        return if *bytes.last().unwrap_or(&b'\n') == b'\n' {
            nl
        } else {
            nl + 1
        };
    }
    let max_sym_line = entry.symbols.iter().map(|s| s.end_line).max().unwrap_or(0);
    max_sym_line.max((entry.size as usize) / 36 + 1)
}

#[derive(Clone, Debug, Default)]
struct EdgeAccum {
    weight: usize,
    samples: BTreeSet<String>,
}

/// Computes strongly connected components (Tarjan's algorithm) and returns the set of `(u, v)`
/// directed edges whose endpoints belong to the same non-trivial SCC (`size >= 2`).
fn detect_cycle_edges(num_nodes: usize, edges: &[(usize, usize)]) -> HashSet<(usize, usize)> {
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); num_nodes];
    for &(u, v) in edges {
        if u < num_nodes && v < num_nodes && u != v {
            adj[u].push(v);
        }
    }

    struct TarjanState {
        index_counter: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        scc_id: Vec<Option<usize>>,
        scc_sizes: Vec<usize>,
    }

    fn strongconnect(v: usize, adj: &[Vec<usize>], st: &mut TarjanState) {
        let idx = st.index_counter;
        st.index_counter += 1;
        st.indices[v] = Some(idx);
        st.lowlink[v] = idx;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, adj, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                let w_idx = st.indices[w].unwrap_or(idx);
                st.lowlink[v] = st.lowlink[v].min(w_idx);
            }
        }

        if Some(st.lowlink[v]) == st.indices[v] {
            let cid = st.scc_sizes.len();
            let mut count = 0usize;
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                st.scc_id[w] = Some(cid);
                count += 1;
                if w == v {
                    break;
                }
            }
            st.scc_sizes.push(count);
        }
    }

    let mut st = TarjanState {
        index_counter: 0,
        indices: vec![None; num_nodes],
        lowlink: vec![0; num_nodes],
        on_stack: vec![false; num_nodes],
        stack: Vec::new(),
        scc_id: vec![None; num_nodes],
        scc_sizes: Vec::new(),
    };

    for v in 0..num_nodes {
        if st.indices[v].is_none() {
            strongconnect(v, &adj, &mut st);
        }
    }

    let mut cycle_edges = HashSet::new();
    for &(u, v) in edges {
        if u != v
            && let (Some(cu), Some(cv)) = (st.scc_id[u], st.scc_id[v])
            && cu == cv
            && st.scc_sizes[cu] >= 2
        {
            cycle_edges.insert((u, v));
        }
    }
    cycle_edges
}

fn format_target_and_lease_specs(
    repo_path: &str,
    rel_in_repo: &str,
    symbol: Option<&str>,
    is_dir: bool,
) -> (String, String) {
    let clean_rel = rel_in_repo.trim_matches('/');
    let base = if repo_path == "." || repo_path.is_empty() {
        if clean_rel.is_empty() {
            ".".to_string()
        } else {
            clean_rel.to_string()
        }
    } else if clean_rel.is_empty() {
        repo_path.trim_end_matches('/').to_string()
    } else {
        format!("{}/{clean_rel}", repo_path.trim_end_matches('/'))
    };

    if let Some(sym) = symbol {
        let s = format!("{base}::{sym}");
        (s.clone(), s)
    } else if is_dir {
        let claim = if base == "." {
            "./".to_string()
        } else {
            format!("{}/", base.trim_end_matches('/'))
        };
        (base, claim)
    } else {
        (base.clone(), base)
    }
}

fn matching_leases_for_dir(leases: &[ActiveLeaseSnapshot], dir_canon: &Path) -> Vec<JsonValue> {
    let mut out = Vec::new();
    for l in leases {
        for s in &l.scopes {
            let hit = match &s.target {
                ActiveScopeKind::Directory(d) => {
                    d.starts_with(dir_canon) || dir_canon.starts_with(d)
                }
                ActiveScopeKind::File(f) | ActiveScopeKind::Symbol { file: f, .. } => {
                    f.starts_with(dir_canon)
                }
            };
            if hit {
                out.push(JsonValue::object(vec![
                    ("lease_id", JsonValue::str(&l.lease_id)),
                    ("owner", JsonValue::str(&l.owner)),
                    ("note", JsonValue::str(&l.note)),
                    ("expires_in_secs", JsonValue::int(l.expires_in_secs as i64)),
                    ("scope", JsonValue::str(&s.display)),
                ]));
                break;
            }
        }
    }
    out
}

fn matching_leases_for_file(leases: &[ActiveLeaseSnapshot], file_canon: &Path) -> Vec<JsonValue> {
    let mut out = Vec::new();
    for l in leases {
        for s in &l.scopes {
            let hit = match &s.target {
                ActiveScopeKind::Directory(d) => file_canon.starts_with(d),
                ActiveScopeKind::File(f) | ActiveScopeKind::Symbol { file: f, .. } => {
                    f == file_canon
                }
            };
            if hit {
                out.push(JsonValue::object(vec![
                    ("lease_id", JsonValue::str(&l.lease_id)),
                    ("owner", JsonValue::str(&l.owner)),
                    ("note", JsonValue::str(&l.note)),
                    ("expires_in_secs", JsonValue::int(l.expires_in_secs as i64)),
                    ("scope", JsonValue::str(&s.display)),
                ]));
                break;
            }
        }
    }
    out
}

fn matching_leases_for_symbol(
    leases: &[ActiveLeaseSnapshot],
    file_canon: &Path,
    sym: &SymbolSpan,
) -> Vec<JsonValue> {
    let mut out = Vec::new();
    for l in leases {
        for s in &l.scopes {
            let hit = match &s.target {
                ActiveScopeKind::Directory(d) => file_canon.starts_with(d),
                ActiveScopeKind::File(f) => f == file_canon,
                ActiveScopeKind::Symbol { file, symbol } => {
                    file == file_canon
                        && (anatomy_symbols_overlap(symbol, &sym.qualified_name)
                            || anatomy_symbols_overlap(symbol, &sym.name))
                }
            };
            if hit {
                out.push(JsonValue::object(vec![
                    ("lease_id", JsonValue::str(&l.lease_id)),
                    ("owner", JsonValue::str(&l.owner)),
                    ("note", JsonValue::str(&l.note)),
                    ("expires_in_secs", JsonValue::int(l.expires_in_secs as i64)),
                    ("scope", JsonValue::str(&s.display)),
                ]));
                break;
            }
        }
    }
    out
}

fn non_container_symbols(symbols: &[SymbolSpan]) -> Vec<&SymbolSpan> {
    // Exclude `impl` container wrappers when their methods are separately extracted as `fn` spans,
    // avoiding double LOC counting and cluttered box circuits.
    symbols
        .iter()
        .filter(|s| {
            if s.kind != "impl" {
                return true;
            }
            !symbols.iter().any(|other| {
                other.kind != "impl"
                    && other.start_line >= s.start_line
                    && other.end_line <= s.end_line
            })
        })
        .collect()
}

type FileEdgeGraph = (
    BTreeMap<(usize, usize), EdgeAccum>,
    Vec<usize>,
    Vec<usize>,
    Vec<f64>,
);

fn build_file_dependency_edges(snapshot: &WorkspaceIndexSnapshot) -> FileEdgeGraph {
    let n = snapshot.entries.len();
    let common_ref_cutoff = if n >= 6 { n / 2 } else { usize::MAX };
    // Map meaningful symbol identifier -> defining file indices
    let mut def_map: HashMap<&str, Vec<usize>> = HashMap::new();
    for (f_idx, entry) in snapshot.entries.iter().enumerate() {
        let mut seen_names_in_file = HashSet::new();
        for sym in &entry.symbols {
            if sym.kind == "impl" || sym.name.len() <= 2 {
                continue;
            }
            if seen_names_in_file.insert(sym.name.as_str()) {
                def_map.entry(sym.name.as_str()).or_default().push(f_idx);
            }
        }
    }

    let mut edges: BTreeMap<(usize, usize), EdgeAccum> = BTreeMap::new();
    for (src_idx, entry) in snapshot.entries.iter().enumerate() {
        for ident in &entry.unique_idents {
            if ident.len() <= 2 {
                continue;
            }
            let total_refs = snapshot
                .ident_to_file_indices
                .get(ident.as_str())
                .map_or(0, Vec::len);
            if total_refs > common_ref_cutoff {
                continue;
            }
            let Some(defs) = def_map.get(ident.as_str()) else {
                continue;
            };
            // Skip ultra-ambiguous method names like `new`, `from`, `default`, `parse` defined in > 4 files
            if defs.len() > 4 {
                continue;
            }
            for &dst_idx in defs {
                if src_idx != dst_idx {
                    let acc = edges.entry((src_idx, dst_idx)).or_default();
                    acc.weight += 1;
                    if acc.samples.len() < 6 {
                        acc.samples.insert(ident.clone());
                    }
                }
            }
        }
    }

    let mut in_deg = vec![0usize; n];
    let mut out_deg = vec![0usize; n];
    let mut raw_centrality = vec![0usize; n];
    for (&(u, v), acc) in &edges {
        out_deg[u] += 1;
        in_deg[v] += 1;
        raw_centrality[v] += acc.weight * 3;
        raw_centrality[u] += acc.weight;
    }
    let max_c = raw_centrality.iter().copied().max().unwrap_or(1).max(1) as f64;
    let norm_centrality: Vec<f64> = raw_centrality
        .into_iter()
        .map(|c| ((c as f64 / max_c) * 1000.0).round() / 1000.0)
        .collect();

    (edges, in_deg, out_deg, norm_centrality)
}

fn validate_subpath_in_repo(repo_canon: &Path, raw_subpath: &str) -> Result<String, (u16, String)> {
    let trimmed = raw_subpath.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "/" {
        return Ok(String::new());
    }
    if trimmed.contains('\0') {
        return Err((400, "invalid NUL byte in subpath".to_string()));
    }
    for seg in trimmed.replace('\\', "/").split('/') {
        if seg == ".." {
            return Err((
                403,
                "access denied: subpath traversal '..' is not allowed".to_string(),
            ));
        }
    }
    let rel_clean = trimmed.trim_matches('/').replace('\\', "/");
    let resolved =
        crate::tools::resolve_workspace_path(repo_canon, &rel_clean, true).map_err(|e| {
            let status = if e.contains("outside") || e.contains("access denied") {
                403
            } else {
                400
            };
            (status, e)
        })?;
    let norm = resolved
        .strip_prefix(repo_canon)
        .map_err(|_| (403, "access denied: subpath escapes repository".to_string()))?
        .to_string_lossy()
        .replace('\\', "/");
    Ok(norm)
}

fn build_breadcrumbs(repo_display: &str, subpath: &str, is_file: bool) -> Vec<JsonValue> {
    let mut crumbs = vec![JsonValue::object(vec![
        ("label", JsonValue::str(repo_display)),
        ("subpath", JsonValue::str("")),
        ("depth", JsonValue::str("file")),
    ])];
    if subpath.is_empty() {
        return crumbs;
    }
    let parts: Vec<&str> = subpath.split('/').filter(|s| !s.is_empty()).collect();
    let mut accum = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if !accum.is_empty() {
            accum.push('/');
        }
        accum.push_str(part);
        let is_last = idx + 1 == parts.len();
        let depth = if is_last && is_file { "symbol" } else { "file" };
        crumbs.push(JsonValue::object(vec![
            ("label", JsonValue::str(part)),
            ("subpath", JsonValue::str(&accum)),
            ("depth", JsonValue::str(depth)),
        ]));
    }
    crumbs
}

/// Builds the `GET /api/anatomy/graph` JSON payload for a repository and zoom stage.
pub(crate) fn build_graph_json(
    config: &Config,
    repo: &DiscoveredRepo,
    raw_subpath: &str,
    raw_depth: &str,
) -> Result<JsonValue, (u16, String)> {
    let subpath = validate_subpath_in_repo(&repo.canon_path, raw_subpath)?;
    let sub_abs = if subpath.is_empty() {
        repo.canon_path.clone()
    } else {
        repo.canon_path.join(&subpath)
    };
    let sub_is_file = sub_abs.is_file();

    let effective_depth = if sub_is_file {
        "symbol"
    } else {
        match raw_depth.trim() {
            "dir" => "dir",
            "symbol" => "file", // directory cannot render single-file symbol circuit without a file target
            _ => "file",
        }
    };

    let mut raw_files: Vec<(String, PathBuf)> = Vec::new();
    collect_workspace_files(
        &repo.canon_path,
        &repo.canon_path,
        false,
        &mut raw_files,
        MAX_REPO_FILES_GRAPH,
    );
    let snapshot =
        load_or_refresh_workspace_index(&repo.canon_path, config.state_dir.as_deref(), &raw_files);

    let all_leases = config.ownership.active_leases_snapshot(config);
    let repo_leases: Vec<ActiveLeaseSnapshot> = all_leases
        .into_iter()
        .filter(|l| lease_overlaps_repo(l, &repo.canon_path))
        .collect();
    let quarantines = collect_repo_quarantines(config, repo);

    // Precompute per-file LOC, estimated tokens, and quarantine hits
    let num_files = snapshot.entries.len();
    let mut file_locs = Vec::with_capacity(num_files);
    let mut file_tokens = Vec::with_capacity(num_files);
    let mut file_q_hits = Vec::with_capacity(num_files);

    let mut total_loc = 0usize;
    let mut total_tokens = 0usize;
    let mut total_symbols = 0usize;
    let mut bloated_file_count = 0usize;
    let mut bloated_symbol_count = 0usize;

    for entry in &snapshot.entries {
        let loc = count_file_lines_fast(entry);
        let tok = (entry.size as usize).div_ceil(4);
        if loc >= FILE_BLOAT_WARN_LOC {
            bloated_file_count += 1;
        }
        let non_impl = non_container_symbols(&entry.symbols);
        for sym in &non_impl {
            let sloc = sym.end_line.saturating_sub(sym.start_line) + 1;
            if sloc >= SYMBOL_BLOAT_WARN_LOC {
                bloated_symbol_count += 1;
            }
        }
        let q_hits: u32 = quarantines
            .iter()
            .filter(|(p, _, _)| p == &entry.rel_path)
            .map(|(_, _, h)| *h)
            .sum();

        total_loc += loc;
        total_tokens += tok;
        total_symbols += non_impl.len();
        file_locs.push(loc);
        file_tokens.push(tok);
        file_q_hits.push(q_hits);
    }

    let (file_edges, file_in_deg, file_out_deg, file_centrality) =
        build_file_dependency_edges(&snapshot);
    let raw_edge_pairs: Vec<(usize, usize)> = file_edges.keys().copied().collect();
    let file_cycle_set = detect_cycle_edges(num_files, &raw_edge_pairs);

    // Repo-wide Top 10 Bloated Files
    let mut file_order: Vec<usize> = (0..num_files).collect();
    file_order.sort_by(|&a, &b| {
        file_locs[b].cmp(&file_locs[a]).then_with(|| {
            snapshot.entries[a]
                .rel_path
                .cmp(&snapshot.entries[b].rel_path)
        })
    });
    let top_bloated_files: Vec<JsonValue> = file_order
        .iter()
        .copied()
        .filter(|&i| file_locs[i] > 0)
        .take(10)
        .map(|i| {
            let entry = &snapshot.entries[i];
            let non_impl = non_container_symbols(&entry.symbols);
            let max_sym_loc = non_impl
                .iter()
                .map(|s| s.end_line.saturating_sub(s.start_line) + 1)
                .max()
                .unwrap_or(0);
            let f_leases = matching_leases_for_file(&repo_leases, &entry.abs_path);
            JsonValue::object(vec![
                ("path", JsonValue::str(&entry.rel_path)),
                ("loc", JsonValue::int(file_locs[i] as i64)),
                ("estimated_tokens", JsonValue::int(file_tokens[i] as i64)),
                (
                    "bloat_level",
                    JsonValue::str(file_bloat_level(file_locs[i])),
                ),
                ("symbol_count", JsonValue::int(non_impl.len() as i64)),
                ("max_symbol_loc", JsonValue::int(max_sym_loc as i64)),
                ("quarantined", JsonValue::Bool(file_q_hits[i] > 0)),
                ("active_leases", JsonValue::int(f_leases.len() as i64)),
            ])
        })
        .collect();

    // Repo-wide Top 10 Bloated Symbols
    let mut all_syms_ranked: Vec<(&str, &SymbolSpan, usize)> = Vec::new();
    for entry in &snapshot.entries {
        for sym in non_container_symbols(&entry.symbols) {
            let sloc = sym.end_line.saturating_sub(sym.start_line) + 1;
            all_syms_ranked.push((entry.rel_path.as_str(), sym, sloc));
        }
    }
    all_syms_ranked.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(b.0))
            .then_with(|| a.1.start_line.cmp(&b.1.start_line))
    });
    let top_bloated_symbols: Vec<JsonValue> = all_syms_ranked
        .into_iter()
        .take(10)
        .map(|(path, sym, sloc)| {
            JsonValue::object(vec![
                ("path", JsonValue::str(path)),
                ("symbol", JsonValue::str(&sym.qualified_name)),
                ("qualified_name", JsonValue::str(&sym.qualified_name)),
                ("kind", JsonValue::str(sym.kind)),
                ("start_line", JsonValue::int(sym.start_line as i64)),
                ("end_line", JsonValue::int(sym.end_line as i64)),
                ("loc", JsonValue::int(sloc as i64)),
                ("bloat_level", JsonValue::str(symbol_bloat_level(sloc))),
                ("signature", JsonValue::str(&sym.signature)),
            ])
        })
        .collect();

    // Repo-wide Top 10 Coupling & Cycle Alerts (deduplicated undirected mutual pairs + top directed couplings)
    struct CouplingRow {
        mutual: bool,
        is_cycle: bool,
        combined_weight: usize,
        from_idx: usize,
        to_idx: usize,
        rev_weight: usize,
        samples: Vec<String>,
    }
    let mut alert_rows: Vec<CouplingRow> = Vec::new();
    let mut seen_mutual_pair: HashSet<(usize, usize)> = HashSet::new();
    for (&(u, v), acc) in &file_edges {
        let rev_w = file_edges.get(&(v, u)).map_or(0, |r| r.weight);
        let mutual = rev_w > 0;
        if mutual {
            let key = if u < v { (u, v) } else { (v, u) };
            if !seen_mutual_pair.insert(key) {
                continue;
            }
        }
        let is_cycle = mutual || file_cycle_set.contains(&(u, v));
        let mut samples: Vec<String> = acc.samples.iter().cloned().collect();
        if let Some(rev) = file_edges.get(&(v, u)) {
            for s in &rev.samples {
                if samples.len() < 6 && !samples.contains(s) {
                    samples.push(s.clone());
                }
            }
        }
        alert_rows.push(CouplingRow {
            mutual,
            is_cycle,
            combined_weight: acc.weight + rev_w,
            from_idx: u,
            to_idx: v,
            rev_weight: rev_w,
            samples,
        });
    }
    alert_rows.sort_by(|a, b| {
        b.is_cycle
            .cmp(&a.is_cycle)
            .then_with(|| b.mutual.cmp(&a.mutual))
            .then_with(|| b.combined_weight.cmp(&a.combined_weight))
    });
    let coupling_alerts: Vec<JsonValue> = alert_rows
        .into_iter()
        .take(10)
        .map(|row| {
            let w = file_edges
                .get(&(row.from_idx, row.to_idx))
                .map_or(0, |a| a.weight);
            JsonValue::object(vec![
                (
                    "from",
                    JsonValue::str(&snapshot.entries[row.from_idx].rel_path),
                ),
                ("to", JsonValue::str(&snapshot.entries[row.to_idx].rel_path)),
                ("weight", JsonValue::int(w as i64)),
                ("reverse_weight", JsonValue::int(row.rev_weight as i64)),
                ("mutual", JsonValue::Bool(row.mutual)),
                ("is_cycle", JsonValue::Bool(row.is_cycle)),
                (
                    "sample_symbols",
                    JsonValue::Array(
                        row.samples
                            .into_iter()
                            .map(|s| JsonValue::str(&s))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    // Build active stage nodes & edges
    let (nodes_json, edges_json) = match effective_depth {
        "dir" => build_dir_stage(
            repo,
            &subpath,
            &snapshot,
            &file_locs,
            &file_tokens,
            &file_q_hits,
            &file_edges,
            &repo_leases,
        ),
        "symbol" => build_symbol_stage(repo, &subpath, &snapshot, &quarantines, &repo_leases)?,
        _ => build_file_stage(
            repo,
            &subpath,
            &snapshot,
            &file_locs,
            &file_tokens,
            &file_q_hits,
            &file_edges,
            &file_in_deg,
            &file_out_deg,
            &file_centrality,
            &file_cycle_set,
            &repo_leases,
        ),
    };

    let breadcrumbs = build_breadcrumbs(&repo.display_name, &subpath, sub_is_file);
    let summary = JsonValue::object(vec![
        ("total_files", JsonValue::int(num_files as i64)),
        ("total_loc", JsonValue::int(total_loc as i64)),
        ("total_tokens", JsonValue::int(total_tokens as i64)),
        ("total_symbols", JsonValue::int(total_symbols as i64)),
        (
            "bloated_file_count",
            JsonValue::int(bloated_file_count as i64),
        ),
        (
            "bloated_symbol_count",
            JsonValue::int(bloated_symbol_count as i64),
        ),
        (
            "cycle_edge_count",
            JsonValue::int(file_cycle_set.len() as i64),
        ),
        (
            "active_lease_count",
            JsonValue::int(repo_leases.len() as i64),
        ),
        (
            "quarantined_count",
            JsonValue::int(quarantines.len() as i64),
        ),
    ]);

    Ok(JsonValue::object(vec![
        ("repo_path", JsonValue::str(&repo.repo_path)),
        ("display_name", JsonValue::str(&repo.display_name)),
        ("subpath", JsonValue::str(&subpath)),
        ("depth", JsonValue::str(effective_depth)),
        ("breadcrumbs", JsonValue::Array(breadcrumbs)),
        ("summary", summary),
        ("nodes", JsonValue::Array(nodes_json)),
        ("edges", JsonValue::Array(edges_json)),
        ("top_bloated_files", JsonValue::Array(top_bloated_files)),
        ("top_bloated_symbols", JsonValue::Array(top_bloated_symbols)),
        ("coupling_alerts", JsonValue::Array(coupling_alerts)),
    ]))
}

#[allow(clippy::too_many_arguments)]
fn build_dir_stage(
    repo: &DiscoveredRepo,
    subpath: &str,
    snapshot: &WorkspaceIndexSnapshot,
    file_locs: &[usize],
    file_tokens: &[usize],
    file_q_hits: &[u32],
    file_edges: &BTreeMap<(usize, usize), EdgeAccum>,
    repo_leases: &[ActiveLeaseSnapshot],
) -> (Vec<JsonValue>, Vec<JsonValue>) {
    #[derive(Default)]
    struct DirBucket {
        is_dir: bool,
        rel_path: String,
        label: String,
        loc: usize,
        tokens: usize,
        file_count: usize,
        symbol_count: usize,
        warn_files: usize,
        crit_files: usize,
        q_hits: u32,
        lang_counts: HashMap<&'static str, usize>,
    }

    let prefix = if subpath.is_empty() {
        String::new()
    } else {
        format!("{}/", subpath.trim_end_matches('/'))
    };

    let mut buckets: BTreeMap<String, DirBucket> = BTreeMap::new();
    let mut file_to_bucket: Vec<Option<String>> = vec![None; snapshot.entries.len()];

    for (idx, entry) in snapshot.entries.iter().enumerate() {
        let tail = if prefix.is_empty() {
            entry.rel_path.as_str()
        } else if let Some(t) = entry.rel_path.strip_prefix(&prefix) {
            t
        } else {
            continue;
        };

        let (bucket_id, label, is_dir) = match tail.split_once('/') {
            Some((first_seg, _)) => {
                let rel = if prefix.is_empty() {
                    first_seg.to_string()
                } else {
                    format!("{prefix}{first_seg}")
                };
                (rel, first_seg.to_string(), true)
            }
            None => (entry.rel_path.clone(), tail.to_string(), false),
        };

        file_to_bucket[idx] = Some(bucket_id.clone());
        let b = buckets
            .entry(bucket_id.clone())
            .or_insert_with(|| DirBucket {
                is_dir,
                rel_path: bucket_id,
                label,
                ..DirBucket::default()
            });
        b.loc += file_locs[idx];
        b.tokens += file_tokens[idx];
        b.file_count += 1;
        b.symbol_count += non_container_symbols(&entry.symbols).len();
        if file_locs[idx] >= FILE_BLOAT_CRITICAL_LOC {
            b.crit_files += 1;
        } else if file_locs[idx] >= FILE_BLOAT_WARN_LOC {
            b.warn_files += 1;
        }
        b.q_hits += file_q_hits[idx];
        if entry.lang != SourceLang::Unknown {
            *b.lang_counts.entry(entry.lang.as_label()).or_insert(0) += 1;
        }
    }

    let bucket_keys: Vec<String> = buckets.keys().cloned().collect();
    let key_to_idx: HashMap<&str, usize> = bucket_keys
        .iter()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();

    let mut agg_edges: BTreeMap<(usize, usize), EdgeAccum> = BTreeMap::new();
    for (&(u, v), acc) in file_edges {
        if let (Some(bu), Some(bv)) = (&file_to_bucket[u], &file_to_bucket[v])
            && bu != bv
            && let (Some(&iu), Some(&iv)) =
                (key_to_idx.get(bu.as_str()), key_to_idx.get(bv.as_str()))
        {
            let e = agg_edges.entry((iu, iv)).or_default();
            e.weight += acc.weight;
            for s in &acc.samples {
                if e.samples.len() < 6 {
                    e.samples.insert(s.clone());
                }
            }
        }
    }

    let pairs: Vec<(usize, usize)> = agg_edges.keys().copied().collect();
    let cycle_set = detect_cycle_edges(bucket_keys.len(), &pairs);
    let mut in_deg = vec![0usize; bucket_keys.len()];
    let mut out_deg = vec![0usize; bucket_keys.len()];
    for &(u, v) in &pairs {
        out_deg[u] += 1;
        in_deg[v] += 1;
    }

    let mut nodes_json = Vec::with_capacity(buckets.len());
    for (b_idx, key) in bucket_keys.iter().enumerate() {
        let b = &buckets[key];
        let bloat = if b.crit_files > 0 {
            "critical"
        } else if b.warn_files > 0 {
            "warn"
        } else {
            "ok"
        };
        let lang = b
            .lang_counts
            .iter()
            .max_by_key(|(_, c)| *c)
            .map(|(l, _)| *l)
            .unwrap_or("unknown");
        let abs_target = repo.canon_path.join(&b.rel_path);
        let leases_json = if b.is_dir {
            matching_leases_for_dir(repo_leases, &abs_target)
        } else {
            matching_leases_for_file(repo_leases, &abs_target)
        };
        let (target_spec, claim_scope_spec) =
            format_target_and_lease_specs(&repo.repo_path, &b.rel_path, None, b.is_dir);

        nodes_json.push(JsonValue::object(vec![
            ("id", JsonValue::str(&b.rel_path)),
            ("label", JsonValue::str(&b.label)),
            ("path", JsonValue::str(&b.rel_path)),
            ("symbol", JsonValue::Null),
            ("qualified_name", JsonValue::Null),
            ("parent_dir", JsonValue::str(subpath)),
            (
                "kind",
                JsonValue::str(if b.is_dir { "dir" } else { "file" }),
            ),
            ("lang", JsonValue::str(lang)),
            ("loc", JsonValue::int(b.loc as i64)),
            ("estimated_tokens", JsonValue::int(b.tokens as i64)),
            ("start_line", JsonValue::int(1)),
            ("end_line", JsonValue::int(b.loc as i64)),
            ("signature", JsonValue::Null),
            ("is_public", JsonValue::Bool(true)),
            ("file_count", JsonValue::int(b.file_count as i64)),
            ("symbol_count", JsonValue::int(b.symbol_count as i64)),
            ("centrality", JsonValue::Number("0.5".to_string())),
            ("in_degree", JsonValue::int(in_deg[b_idx] as i64)),
            ("out_degree", JsonValue::int(out_deg[b_idx] as i64)),
            ("bloat_level", JsonValue::str(bloat)),
            ("quarantined", JsonValue::Bool(b.q_hits > 0)),
            ("quarantine_hits", JsonValue::int(b.q_hits as i64)),
            ("leases", JsonValue::Array(leases_json)),
            ("target_spec", JsonValue::str(&target_spec)),
            ("claim_scope_spec", JsonValue::str(&claim_scope_spec)),
        ]));
    }

    let edges_json: Vec<JsonValue> = agg_edges
        .iter()
        .map(|(&(u, v), acc)| {
            let rev_w = agg_edges.get(&(v, u)).map_or(0, |r| r.weight);
            let mutual = rev_w > 0;
            let is_cycle = mutual || cycle_set.contains(&(u, v));
            JsonValue::object(vec![
                ("from", JsonValue::str(&bucket_keys[u])),
                ("to", JsonValue::str(&bucket_keys[v])),
                ("weight", JsonValue::int(acc.weight as i64)),
                ("reverse_weight", JsonValue::int(rev_w as i64)),
                ("mutual", JsonValue::Bool(mutual)),
                ("is_cycle", JsonValue::Bool(is_cycle)),
                (
                    "sample_symbols",
                    JsonValue::Array(acc.samples.iter().map(|s| JsonValue::str(s)).collect()),
                ),
            ])
        })
        .collect();

    (nodes_json, edges_json)
}

#[allow(clippy::too_many_arguments)]
fn build_file_stage(
    repo: &DiscoveredRepo,
    subpath: &str,
    snapshot: &WorkspaceIndexSnapshot,
    file_locs: &[usize],
    file_tokens: &[usize],
    file_q_hits: &[u32],
    file_edges: &BTreeMap<(usize, usize), EdgeAccum>,
    file_in_deg: &[usize],
    file_out_deg: &[usize],
    file_centrality: &[f64],
    file_cycle_set: &HashSet<(usize, usize)>,
    repo_leases: &[ActiveLeaseSnapshot],
) -> (Vec<JsonValue>, Vec<JsonValue>) {
    let prefix = if subpath.is_empty() {
        String::new()
    } else {
        format!("{}/", subpath.trim_end_matches('/'))
    };

    let mut included_indices: Vec<usize> = Vec::new();
    let mut included_set: HashSet<usize> = HashSet::new();

    for (idx, entry) in snapshot.entries.iter().enumerate() {
        if prefix.is_empty() || entry.rel_path.starts_with(&prefix) {
            included_indices.push(idx);
            included_set.insert(idx);
        }
    }

    // Sort files within districts by LOC descending so largest/bloated buildings stand out first
    included_indices.sort_by(|&a, &b| {
        file_locs[b].cmp(&file_locs[a]).then_with(|| {
            snapshot.entries[a]
                .rel_path
                .cmp(&snapshot.entries[b].rel_path)
        })
    });

    let nodes_json: Vec<JsonValue> = included_indices
        .iter()
        .map(|&idx| {
            let entry = &snapshot.entries[idx];
            let label = Path::new(&entry.rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&entry.rel_path);
            let parent_dir = Path::new(&entry.rel_path)
                .parent()
                .and_then(|p| p.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("(root)");
            let non_impl = non_container_symbols(&entry.symbols);
            let leases_json = matching_leases_for_file(repo_leases, &entry.abs_path);
            let (target_spec, claim_scope_spec) =
                format_target_and_lease_specs(&repo.repo_path, &entry.rel_path, None, false);

            JsonValue::object(vec![
                ("id", JsonValue::str(&entry.rel_path)),
                ("label", JsonValue::str(label)),
                ("path", JsonValue::str(&entry.rel_path)),
                ("symbol", JsonValue::Null),
                ("qualified_name", JsonValue::Null),
                ("parent_dir", JsonValue::str(parent_dir)),
                ("kind", JsonValue::str("file")),
                ("lang", JsonValue::str(entry.lang.as_label())),
                ("loc", JsonValue::int(file_locs[idx] as i64)),
                ("estimated_tokens", JsonValue::int(file_tokens[idx] as i64)),
                ("start_line", JsonValue::int(1)),
                ("end_line", JsonValue::int(file_locs[idx] as i64)),
                ("signature", JsonValue::Null),
                ("is_public", JsonValue::Bool(true)),
                ("file_count", JsonValue::int(1)),
                ("symbol_count", JsonValue::int(non_impl.len() as i64)),
                (
                    "centrality",
                    JsonValue::Number(format!("{:.3}", file_centrality[idx])),
                ),
                ("in_degree", JsonValue::int(file_in_deg[idx] as i64)),
                ("out_degree", JsonValue::int(file_out_deg[idx] as i64)),
                (
                    "bloat_level",
                    JsonValue::str(file_bloat_level(file_locs[idx])),
                ),
                ("quarantined", JsonValue::Bool(file_q_hits[idx] > 0)),
                ("quarantine_hits", JsonValue::int(file_q_hits[idx] as i64)),
                ("leases", JsonValue::Array(leases_json)),
                ("target_spec", JsonValue::str(&target_spec)),
                ("claim_scope_spec", JsonValue::str(&claim_scope_spec)),
            ])
        })
        .collect();

    let mut edges_vec: Vec<((usize, usize), &EdgeAccum)> = file_edges
        .iter()
        .filter(|&(&(u, v), _)| included_set.contains(&u) && included_set.contains(&v))
        .map(|(&k, v)| (k, v))
        .collect();
    edges_vec.sort_by(|a, b| {
        let cyc_a = file_cycle_set.contains(&a.0);
        let cyc_b = file_cycle_set.contains(&b.0);
        cyc_b.cmp(&cyc_a).then_with(|| b.1.weight.cmp(&a.1.weight))
    });

    let edges_json: Vec<JsonValue> = edges_vec
        .into_iter()
        .map(|((u, v), acc)| {
            let rev_w = file_edges.get(&(v, u)).map_or(0, |r| r.weight);
            let mutual = rev_w > 0;
            let is_cycle = mutual || file_cycle_set.contains(&(u, v));
            JsonValue::object(vec![
                ("from", JsonValue::str(&snapshot.entries[u].rel_path)),
                ("to", JsonValue::str(&snapshot.entries[v].rel_path)),
                ("weight", JsonValue::int(acc.weight as i64)),
                ("reverse_weight", JsonValue::int(rev_w as i64)),
                ("mutual", JsonValue::Bool(mutual)),
                ("is_cycle", JsonValue::Bool(is_cycle)),
                (
                    "sample_symbols",
                    JsonValue::Array(acc.samples.iter().map(|s| JsonValue::str(s)).collect()),
                ),
            ])
        })
        .collect();

    (nodes_json, edges_json)
}

fn build_symbol_stage(
    repo: &DiscoveredRepo,
    rel_file: &str,
    snapshot: &WorkspaceIndexSnapshot,
    quarantines: &[(String, Option<String>, u32)],
    repo_leases: &[ActiveLeaseSnapshot],
) -> Result<(Vec<JsonValue>, Vec<JsonValue>), (u16, String)> {
    let abs_file = repo.canon_path.join(rel_file);
    let bytes =
        fs::read(&abs_file).map_err(|e| (400, format!("failed to read file '{rel_file}': {e}")))?;
    let source = String::from_utf8_lossy(&bytes);
    let lang = detect_source_lang(&abs_file);

    let owned_syms;
    let syms_slice: &[SymbolSpan] =
        if let Some(entry) = snapshot.entries.iter().find(|e| e.rel_path == rel_file) {
            &entry.symbols
        } else {
            owned_syms = crate::symbols::extract_symbols(&source, lang);
            &owned_syms
        };

    let syms = non_container_symbols(syms_slice);
    let n = syms.len();

    // Map leaf name -> symbol index within this file for intra-file call circuit edges
    let mut name_to_indices: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, sym) in syms.iter().enumerate() {
        if sym.name.len() > 1 {
            name_to_indices
                .entry(sym.name.as_str())
                .or_default()
                .push(idx);
        }
    }

    let mut sym_edges: BTreeMap<(usize, usize), EdgeAccum> = BTreeMap::new();
    for (src_idx, sym) in syms.iter().enumerate() {
        let start = sym.item_start_byte.min(source.len());
        let end = sym.end_byte.min(source.len());
        if start < end
            && let Some(body_slice) = source.get(start..end)
        {
            let used_idents = extract_unique_code_idents(body_slice, lang);
            for ident in used_idents {
                if let Some(targets) = name_to_indices.get(ident.as_str())
                    && targets.len() <= 3
                {
                    for &dst_idx in targets {
                        if src_idx != dst_idx {
                            let acc = sym_edges.entry((src_idx, dst_idx)).or_default();
                            acc.weight += 1;
                            if acc.samples.len() < 4 {
                                acc.samples.insert(ident.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    let pairs: Vec<(usize, usize)> = sym_edges.keys().copied().collect();
    let cycle_set = detect_cycle_edges(n, &pairs);
    let mut in_deg = vec![0usize; n];
    let mut out_deg = vec![0usize; n];
    for &(u, v) in &pairs {
        out_deg[u] += 1;
        in_deg[v] += 1;
    }

    let sym_ids: Vec<String> = syms
        .iter()
        .map(|s| format!("{rel_file}::{}", s.qualified_name))
        .collect();

    let nodes_json: Vec<JsonValue> = syms
        .iter()
        .enumerate()
        .map(|(idx, sym)| {
            let loc = sym.end_line.saturating_sub(sym.start_line) + 1;
            let byte_len = sym.end_byte.saturating_sub(sym.attr_start_byte);
            let est_tokens = byte_len.div_ceil(4);
            let ext_refs = snapshot
                .ident_to_file_indices
                .get(&sym.name)
                .map_or(0, |v| v.len().saturating_sub(1));
            let centrality = (((in_deg[idx] + ext_refs) as f64) / 12.0).min(1.0);

            let q_hits: u32 = quarantines
                .iter()
                .filter(|(p, s_opt, _)| {
                    p == rel_file
                        && match s_opt {
                            None => true,
                            Some(qs) => {
                                anatomy_symbols_overlap(qs, &sym.qualified_name)
                                    || anatomy_symbols_overlap(qs, &sym.name)
                            }
                        }
                })
                .map(|(_, _, h)| *h)
                .sum();

            let leases_json = matching_leases_for_symbol(repo_leases, &abs_file, sym);
            let (target_spec, claim_scope_spec) = format_target_and_lease_specs(
                &repo.repo_path,
                rel_file,
                Some(&sym.qualified_name),
                false,
            );

            JsonValue::object(vec![
                ("id", JsonValue::str(&sym_ids[idx])),
                ("label", JsonValue::str(&sym.qualified_name)),
                ("path", JsonValue::str(rel_file)),
                ("symbol", JsonValue::str(&sym.qualified_name)),
                ("qualified_name", JsonValue::str(&sym.qualified_name)),
                (
                    "parent_dir",
                    JsonValue::str(sym.parent.as_deref().unwrap_or("(top-level)")),
                ),
                ("kind", JsonValue::str(sym.kind)),
                ("lang", JsonValue::str(lang.as_label())),
                ("loc", JsonValue::int(loc as i64)),
                ("estimated_tokens", JsonValue::int(est_tokens as i64)),
                ("start_line", JsonValue::int(sym.start_line as i64)),
                ("end_line", JsonValue::int(sym.end_line as i64)),
                ("signature", JsonValue::str(&sym.signature)),
                ("is_public", JsonValue::Bool(sym.is_public)),
                ("file_count", JsonValue::int(1)),
                ("symbol_count", JsonValue::int(1)),
                (
                    "centrality",
                    JsonValue::Number(format!("{:.3}", centrality)),
                ),
                ("in_degree", JsonValue::int((in_deg[idx] + ext_refs) as i64)),
                ("out_degree", JsonValue::int(out_deg[idx] as i64)),
                ("bloat_level", JsonValue::str(symbol_bloat_level(loc))),
                ("quarantined", JsonValue::Bool(q_hits > 0)),
                ("quarantine_hits", JsonValue::int(q_hits as i64)),
                ("leases", JsonValue::Array(leases_json)),
                ("target_spec", JsonValue::str(&target_spec)),
                ("claim_scope_spec", JsonValue::str(&claim_scope_spec)),
            ])
        })
        .collect();

    let edges_json: Vec<JsonValue> = sym_edges
        .iter()
        .map(|(&(u, v), acc)| {
            let rev_w = sym_edges.get(&(v, u)).map_or(0, |r| r.weight);
            let mutual = rev_w > 0;
            let is_cycle = mutual || cycle_set.contains(&(u, v));
            JsonValue::object(vec![
                ("from", JsonValue::str(&sym_ids[u])),
                ("to", JsonValue::str(&sym_ids[v])),
                ("weight", JsonValue::int(acc.weight as i64)),
                ("reverse_weight", JsonValue::int(rev_w as i64)),
                ("mutual", JsonValue::Bool(mutual)),
                ("is_cycle", JsonValue::Bool(is_cycle)),
                (
                    "sample_symbols",
                    JsonValue::Array(acc.samples.iter().map(|s| JsonValue::str(s)).collect()),
                ),
            ])
        })
        .collect();

    Ok((nodes_json, edges_json))
}

// ============================================================================
// HTTP Handlers (`/anatomy`, `/api/anatomy/repos`, `/api/anatomy/graph`, `/api/anatomy/impact`)
// ============================================================================

fn check_anatomy_http_auth(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<bool> {
    if let Err((status, reason, extra_owned, msg)) =
        check_gpu_dashboard_auth(peer, req, base_url, state)
    {
        security_log(&format!(
            "rejected {status} {} {} reason={msg:?}",
            req.method,
            truncate_log_val(&req.path, 80)
        ));
        let extra_refs: Vec<(&str, &str)> =
            extra_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let body = format!(r#"{{"error":{}}}"#, json_escape(msg));
        write_http_response(
            stream,
            status,
            reason,
            "application/json",
            &extra_refs,
            body.as_bytes(),
        )?;
        return Ok(false);
    }
    Ok(true)
}

fn write_json_err(stream: &mut HttpConn<'_>, status: u16, msg: &str) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let body = format!(r#"{{"error":{}}}"#, json_escape(msg));
    write_http_response(
        stream,
        status,
        reason,
        "application/json",
        &[("Cache-Control", "no-store")],
        body.as_bytes(),
    )
}

pub(crate) fn handle_anatomy_get(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    if !check_anatomy_http_auth(stream, peer, req, base_url, state)? {
        return Ok(());
    }
    let csp_nonce = match random_hex(16) {
        Ok(n) => n,
        Err(_) => return write_json_err(stream, 500, "failed to generate CSP nonce"),
    };
    let csp = format!(
        "default-src 'self'; script-src 'nonce-{csp_nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    let html = render_anatomy_html(&csp_nonce);
    write_http_response(
        stream,
        200,
        "OK",
        "text/html; charset=utf-8",
        &[
            ("Cache-Control", "no-store"),
            ("Content-Security-Policy", &csp),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ],
        html.as_bytes(),
    )
}

pub(crate) fn handle_anatomy_api_repos(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    if !check_anatomy_http_auth(stream, peer, req, base_url, state)? {
        return Ok(());
    }
    let payload = build_repos_json(&state.config);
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

pub(crate) fn handle_anatomy_api_graph(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    if !check_anatomy_http_auth(stream, peer, req, base_url, state)? {
        return Ok(());
    }
    let params = parse_form_urlencoded(&req.query);
    let repo = match resolve_anatomy_repo(&state.config, params.get("repo").map(String::as_str)) {
        Ok(r) => r,
        Err((status, msg)) => return write_json_err(stream, status, &msg),
    };
    let subpath = params.get("subpath").map(String::as_str).unwrap_or("");
    let depth = params.get("depth").map(String::as_str).unwrap_or("file");

    match build_graph_json(&state.config, &repo, subpath, depth) {
        Ok(payload) => {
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
        Err((status, msg)) => write_json_err(stream, status, &msg),
    }
}

pub(crate) fn handle_anatomy_api_impact(
    stream: &mut HttpConn<'_>,
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    base_url: &str,
    state: &AppState,
) -> io::Result<()> {
    if !check_anatomy_http_auth(stream, peer, req, base_url, state)? {
        return Ok(());
    }
    let params = parse_form_urlencoded(&req.query);
    let repo = match resolve_anatomy_repo(&state.config, params.get("repo").map(String::as_str)) {
        Ok(r) => r,
        Err((status, msg)) => return write_json_err(stream, status, &msg),
    };
    let Some(file_path) = params
        .get("path")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return write_json_err(stream, 400, "missing required query parameter 'path'");
    };
    let Some(symbol) = params
        .get("symbol")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return write_json_err(stream, 400, "missing required query parameter 'symbol'");
    };
    if file_path.contains('\0')
        || file_path
            .replace('\\', "/")
            .split('/')
            .any(|seg| seg == "..")
    {
        return write_json_err(stream, 403, "access denied: invalid file path");
    }
    let hops = params
        .get("hops")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(2)
        .clamp(1, 2);

    match compute_anatomy_impact_json(
        &repo.canon_path,
        &repo.repo_path,
        state.config.state_dir.as_deref(),
        file_path,
        symbol,
        hops,
    ) {
        Ok(payload) => {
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
        Err(ToolError::Message(msg)) => {
            let code = if msg.contains("outside") || msg.contains("access denied") {
                403
            } else {
                400
            };
            write_json_err(stream, code, &msg)
        }
        Err(ToolError::Cancelled(msg)) => write_json_err(stream, 400, &msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    use crate::config::{SecretSource, TailscaleMode, finalize_mounts};
    use crate::mcp::McpSessionHub;
    use crate::mtp::record_quarantined_span;
    use crate::oauth::{AuthRateLimiter, OAuthStore};
    use crate::ownership::{OwnershipRegistry, tool_claim_scope};
    use crate::tasks::TaskManager;

    fn make_temp_workspace(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "localscale_anatomy_test_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_ws_config(root: &Path, state_dir: &Path) -> Config {
        let mount = WorkspaceMount::parse_spec(&root.to_string_lossy(), false).unwrap();
        let (canon_root, mounts) = finalize_mounts(vec![mount]).unwrap();
        fs::create_dir_all(state_dir).unwrap();
        Config {
            bind: "127.0.0.1:0".to_string(),
            root: canon_root,
            mounts,
            public_url: None,
            secret: "anatomy-test-secret".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: Some(state_dir.to_path_buf()),
            kill_tasks_on_exit: true,
            allow_ts_users: Vec::new(),
            default_timeout_secs: 15,
            max_timeout_secs: 30,
            allow_exec: false,
            allow_static_bearer: true,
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

    fn parse_http_body(resp: &str) -> (&str, &str) {
        resp.split_once("\r\n\r\n").unwrap_or((resp, ""))
    }

    #[test]
    fn multi_repo_anatomy_discovery_lease_sort_graph_isolation_bloat_cycles_impact_and_http_e2e() {
        let ws = make_temp_workspace("multi_e2e");
        let state_dir = ws.join("_state");

        // Repository 1: org/alpha (no lease, has mutual cycle a.rs <-> b.rs + 1505-LOC bloated file + 310-LOC symbol)
        let alpha = ws.join("org/alpha");
        fs::create_dir_all(alpha.join(".git")).unwrap();
        fs::write(alpha.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(alpha.join("src")).unwrap();

        fs::write(
            alpha.join("src/a.rs"),
            "use crate::b::beta_entry;\npub fn alpha_core(x: i32) -> i32 {\n    beta_entry(x) + 1\n}\n",
        )
        .unwrap();
        fs::write(
            alpha.join("src/b.rs"),
            "use crate::a::alpha_core;\npub fn beta_entry(v: i32) -> i32 {\n    if v <= 0 { 0 } else { alpha_core(v - 1) }\n}\npub fn hop2_caller() -> i32 {\n    beta_entry(3)\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn verify_beta() {\n        assert_eq!(beta_entry(0), 0);\n    }\n}\n",
        )
        .unwrap();

        // Build a 1510-line critical-bloated file containing a 305-line critical-bloated function
        // and a 160-line warn-bloated function
        let mut monolith = String::new();
        monolith.push_str("pub fn huge_critical_fn() -> usize {\n");
        for idx in 0..304 {
            monolith.push_str(&format!("    let _v{idx} = {idx}usize;\n"));
        }
        monolith.push_str("    304\n}\n\n");
        monolith.push_str("pub fn medium_warn_fn() -> usize {\n");
        for idx in 0..158 {
            monolith.push_str(&format!("    let _w{idx} = {idx}usize;\n"));
        }
        monolith.push_str("    158\n}\n\n");
        while monolith.lines().count() < 1510 {
            monolith.push_str("// filler line for file bloat critical threshold verification\n");
        }
        fs::write(alpha.join("src/monolith.rs"), &monolith).unwrap();

        // Repository 2: org/beta (has active claim_scope lease + quarantined span -> must sort FIRST!)
        let beta = ws.join("org/beta");
        fs::create_dir_all(beta.join(".git")).unwrap();
        fs::write(beta.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(beta.join("src")).unwrap();
        // Warn-level file (820 lines)
        let mut beta_code = String::from("pub fn beta_only_worker() -> i32 {\n    42\n}\n");
        while beta_code.lines().count() < 820 {
            beta_code.push_str("// beta padding line\n");
        }
        fs::write(beta.join("src/worker.rs"), &beta_code).unwrap();

        let cfg = test_ws_config(&ws, &state_dir);

        // Claim an active scope lease on org/beta/src/worker.rs
        let claim_res = tool_claim_scope(
            &JsonValue::object(vec![
                ("action", JsonValue::str("claim")),
                ("owner", JsonValue::str("agent-beta-refactor")),
                ("note", JsonValue::str("splitting worker module")),
                (
                    "scopes",
                    JsonValue::Array(vec![JsonValue::str("org/beta/src/worker.rs")]),
                ),
            ]),
            &cfg,
        )
        .unwrap();
        assert!(claim_res.contains("claimed"), "{claim_res}");

        // Record a ValidityOracle quarantine span in org/beta/src/worker.rs
        record_quarantined_span(
            &cfg.root,
            cfg.state_dir.as_deref(),
            "org/beta/src/worker.rs",
            Some("beta_only_worker"),
            &["broken_sym_ident".to_string()],
        );

        // Start an ephemeral local HTTP server on 127.0.0.1:0 to exercise all Anatomy routes
        let (mgr, _, _) = TaskManager::new(None, true).unwrap();
        let state = Arc::new(AppState {
            config: cfg.clone(),
            oauth: Mutex::new(OAuthStore::default()),
            oauth_state_path: None,
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            active_conns: AtomicUsize::new(0),
            tasks: mgr,
            mcp_hub: Arc::new(McpSessionHub::default()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_thread = std::thread::spawn(move || {
            for _ in 0..11 {
                let (stream, peer) = listener.accept().unwrap();
                let _ = peer;
                let _ = crate::handle_connection(stream, &st_srv);
            }
        });

        let http_get = |target: &str, extra_hdr: &str| -> (String, String) {
            let mut stream = TcpStream::connect(addr).unwrap();
            let req = format!(
                "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra_hdr}Connection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut raw = String::new();
            stream.read_to_string(&mut raw).unwrap();
            let (h, b) = parse_http_body(&raw);
            (h.to_string(), b.to_string())
        };

        let basic_auth = format!(
            "Authorization: Basic {}\r\n",
            crate::crypto::base64_encode(b"user:anatomy-test-secret")
        );

        // 0. Unauthenticated loopback requests to /anatomy and /api/anatomy/repos are rejected with 401 (M-5)
        let (h_unauth_html, _) = http_get("/anatomy", "");
        assert!(
            h_unauth_html.contains("401 Unauthorized"),
            "{h_unauth_html}"
        );
        let (h_unauth_repos, _) = http_get("/api/anatomy/repos", "");
        assert!(
            h_unauth_repos.contains("401 Unauthorized"),
            "{h_unauth_repos}"
        );

        // 1. Authenticated GET /anatomy serves embedded zero-dep HTML with CSP nonce, security headers, and /gpu cross-link
        let (h_html, b_html) = http_get("/anatomy", &basic_auth);
        assert!(h_html.contains("200 OK"), "{h_html}");
        assert!(h_html.contains("text/html"), "{h_html}");
        assert!(h_html.contains("Content-Security-Policy:"), "{h_html}");
        assert!(h_html.contains("script-src 'nonce-"), "{h_html}");
        assert!(
            h_html.contains("X-Content-Type-Options: nosniff"),
            "{h_html}"
        );
        assert!(h_html.contains("X-Frame-Options: DENY"), "{h_html}");
        assert!(h_html.contains("Referrer-Policy: no-referrer"), "{h_html}");
        assert!(b_html.contains("<!DOCTYPE html>"));
        assert!(b_html.contains("<script nonce=\""));
        assert!(b_html.contains("href=\"/gpu\""));
        assert!(b_html.contains("/api/anatomy/repos"));

        // 2. Authenticated GET /gpu also includes CSP nonce and cross-link back to /anatomy
        let (h_gpu, b_gpu) = http_get("/gpu", &basic_auth);
        assert!(h_gpu.contains("200 OK"), "{h_gpu}");
        assert!(h_gpu.contains("Content-Security-Policy:"), "{h_gpu}");
        assert!(
            h_gpu.contains("Set-Cookie: localscale_gpu_csrf="),
            "{h_gpu}"
        );
        assert!(h_gpu.contains("Referrer-Policy: no-referrer"), "{h_gpu}");
        assert!(b_gpu.contains("href=\"/anatomy\""));

        // 3. Remote unauthenticated request is rejected with 401
        let (h_unauth, _) = http_get("/api/anatomy/repos", "X-Forwarded-For: 198.51.100.7\r\n");
        assert!(h_unauth.contains("401 Unauthorized"), "{h_unauth}");

        // 4. GET /api/anatomy/repos lists both Git repos, sorts leased org/beta FIRST, and surfaces lease & quarantine counts
        let (h_repos, b_repos) = http_get("/api/anatomy/repos", &basic_auth);
        assert!(h_repos.contains("200 OK"), "{h_repos}");
        let repos_json = JsonValue::parse(&b_repos).unwrap();
        assert_eq!(
            repos_json.get("total_repos").and_then(|v| v.as_i64()),
            Some(2)
        );
        let repos_arr = match repos_json.get("repos") {
            Some(JsonValue::Array(a)) => a,
            other => panic!("expected repos array, got {other:?}"),
        };
        assert_eq!(
            repos_arr[0].get("repo_path").and_then(|v| v.as_str()),
            Some("org/beta")
        );
        assert_eq!(
            repos_arr[0]
                .get("active_lease_count")
                .and_then(|v| v.as_i64()),
            Some(1)
        );
        assert_eq!(
            repos_arr[0]
                .get("quarantined_count")
                .and_then(|v| v.as_i64()),
            Some(1)
        );
        assert_eq!(
            repos_arr[1].get("repo_path").and_then(|v| v.as_str()),
            Some("org/alpha")
        );

        // 5. GET /api/anatomy/graph for org/alpha isolates files from org/beta, flags critical bloat + mutual cycle
        let (h_ga, b_ga) = http_get(
            "/api/anatomy/graph?repo=org%2Falpha&depth=file",
            &basic_auth,
        );
        assert!(h_ga.contains("200 OK"), "{h_ga}");
        let ga = JsonValue::parse(&b_ga).unwrap();
        let ga_nodes = match ga.get("nodes") {
            Some(JsonValue::Array(a)) => a,
            _ => panic!("missing nodes"),
        };
        assert_eq!(ga_nodes.len(), 3);
        assert!(
            ga_nodes
                .iter()
                .all(|n| n.get("path").and_then(|v| v.as_str()) != Some("src/worker.rs"))
        );
        let mono_node = ga_nodes
            .iter()
            .find(|n| n.get("path").and_then(|v| v.as_str()) == Some("src/monolith.rs"))
            .expect("monolith.rs node");
        assert_eq!(
            mono_node.get("bloat_level").and_then(|v| v.as_str()),
            Some("critical")
        );
        assert_eq!(
            mono_node.get("target_spec").and_then(|v| v.as_str()),
            Some("org/alpha/src/monolith.rs")
        );

        let ga_edges = match ga.get("edges") {
            Some(JsonValue::Array(a)) => a,
            _ => panic!("missing edges"),
        };
        assert!(
            ga_edges.iter().any(|e| {
                e.get("mutual").and_then(|v| v.as_bool()) == Some(true)
                    && e.get("is_cycle").and_then(|v| v.as_bool()) == Some(true)
            }),
            "expected mutual cycle edge between src/a.rs and src/b.rs: {b_ga}"
        );

        // 6. GET /api/anatomy/graph symbol circuit on org/alpha/src/monolith.rs flags critical (>=300) and warn (>=150) symbols
        let (h_sym, b_sym) = http_get(
            "/api/anatomy/graph?repo=org%2Falpha&subpath=src%2Fmonolith.rs&depth=symbol",
            &basic_auth,
        );
        assert!(h_sym.contains("200 OK"), "{h_sym}");
        let gsym = JsonValue::parse(&b_sym).unwrap();
        assert_eq!(gsym.get("depth").and_then(|v| v.as_str()), Some("symbol"));
        let sym_nodes = match gsym.get("nodes") {
            Some(JsonValue::Array(a)) => a,
            _ => panic!("missing symbol nodes"),
        };
        let crit_sym = sym_nodes
            .iter()
            .find(|n| n.get("symbol").and_then(|v| v.as_str()) == Some("huge_critical_fn"))
            .unwrap();
        assert_eq!(
            crit_sym.get("bloat_level").and_then(|v| v.as_str()),
            Some("critical")
        );
        let warn_sym = sym_nodes
            .iter()
            .find(|n| n.get("symbol").and_then(|v| v.as_str()) == Some("medium_warn_fn"))
            .unwrap();
        assert_eq!(
            warn_sym.get("bloat_level").and_then(|v| v.as_str()),
            Some("warn")
        );

        // 7. GET /api/anatomy/graph on org/beta reflects active lease & quarantine on src/worker.rs
        let (h_gb, b_gb) = http_get("/api/anatomy/graph?repo=org%2Fbeta&depth=file", &basic_auth);
        assert!(h_gb.contains("200 OK"), "{h_gb}");
        let gb = JsonValue::parse(&b_gb).unwrap();
        let gb_nodes = match gb.get("nodes") {
            Some(JsonValue::Array(a)) => a,
            _ => panic!("missing beta nodes"),
        };
        assert_eq!(gb_nodes.len(), 1);
        assert_eq!(
            gb_nodes[0].get("bloat_level").and_then(|v| v.as_str()),
            Some("warn")
        );
        assert_eq!(
            gb_nodes[0].get("quarantined").and_then(|v| v.as_bool()),
            Some(true)
        );
        let node_leases = match gb_nodes[0].get("leases") {
            Some(JsonValue::Array(a)) => a,
            _ => panic!("missing node leases"),
        };
        assert_eq!(node_leases.len(), 1);
        assert_eq!(
            node_leases[0].get("owner").and_then(|v| v.as_str()),
            Some("agent-beta-refactor")
        );

        // 8. GET /api/anatomy/impact classifies 1-hop, 2-hop, and test callers
        let (h_imp, b_imp) = http_get(
            "/api/anatomy/impact?repo=org%2Falpha&path=src%2Fb.rs&symbol=beta_entry&hops=2",
            &basic_auth,
        );
        assert!(h_imp.contains("200 OK"), "{h_imp}");
        let imp = JsonValue::parse(&b_imp).unwrap();
        let sum = imp.get("summary").expect("impact summary");
        assert!(
            sum.get("hop1_direct_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
                >= 2,
            "expected alpha_core and hop2_caller in 1-hop: {b_imp}"
        );
        assert!(
            sum.get("hop2_count").and_then(|v| v.as_i64()).unwrap_or(0) >= 1,
            "expected transitive hop2 caller via alpha_core -> beta_entry: {b_imp}"
        );
        assert!(
            sum.get("test_count").and_then(|v| v.as_i64()).unwrap_or(0) >= 1,
            "expected test caller verify_beta: {b_imp}"
        );

        // 9. Path traversal outside mount is strictly rejected with 403
        let (h_trav, _) = http_get("/api/anatomy/graph?repo=..%2F..%2Fetc", &basic_auth);
        assert!(h_trav.contains("403 Forbidden"), "{h_trav}");

        srv_thread.join().unwrap();

        // 10. CLI `localscale anatomy --root <ws> --repo org/alpha --json` works cleanly
        let cli_res = crate::cli::try_run_cli_subcommand(&[
            "anatomy".to_string(),
            "--root".to_string(),
            ws.to_string_lossy().into_owned(),
            "--repo".to_string(),
            "org/alpha".to_string(),
            "--port".to_string(),
            "9".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(cli_res, Some(Ok(0)));

        let _ = fs::remove_dir_all(&ws);
    }
}
