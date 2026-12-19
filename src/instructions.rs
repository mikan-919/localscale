#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::config::{Config, WorkspaceMount};
use crate::crypto::sha256_hex_short;
use crate::json::JsonValue;
use crate::tools::{ResolvedTarget, resolve_config_target};

const MAX_INSTRUCTION_FILE_BYTES: usize = 256 * 1024;
const MIN_MAX_CHARS: usize = 256;
const MAX_MAX_CHARS: usize = 524_288;

const LAYER_GLOBAL: &str = "Layer 1: Host Global Instructions";
const LAYER_WORKSPACE: &str = "Layer 2: Workspace Mount Instructions";
const LAYER_PROJECT: &str = "Layer 3: Project / Directory Instructions";

const SCOPED_AGENTS_REL: &str = ".config/localscale/AGENTS.md";
const AGENTS_MD: &str = "AGENTS.md";
const CLAUDE_MD: &str = "CLAUDE.md";

const NO_INSTRUCTIONS_MSG: &str = "No custom AGENTS.md instructions found. Place host-wide rules in ~/.config/localscale/AGENTS.md or workspace rules in ./.config/localscale/AGENTS.md.";

struct LoadedInstruction {
    layer: &'static str,
    display_label: String,
    sha256_short: String,
    line_count: usize,
    content: String,
}

/// Returns the default host-global instructions path:
/// `$XDG_CONFIG_HOME/localscale/AGENTS.md` if set and non-empty,
/// otherwise `$HOME/.config/localscale/AGENTS.md`.
pub(crate) fn default_global_instructions_path() -> Option<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("localscale").join(AGENTS_MD));
    }
    env::var_os("HOME").filter(|v| !v.is_empty()).map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("localscale")
            .join(AGENTS_MD)
    })
}

/// Resolves the active host-global instructions file path for `config`.
/// Explicit `config.instructions_file` takes precedence even if it does not yet exist
/// (so callers can surface a clear error). Auto-detected global path is returned only
/// when `config.load_global_instructions` is enabled and the file exists.
pub(crate) fn resolve_global_instructions_path(config: &Config) -> Option<PathBuf> {
    if let Some(ref explicit) = config.instructions_file {
        return Some(explicit.clone());
    }
    if config.load_global_instructions {
        return default_global_instructions_path().filter(|p| p.is_file());
    }
    None
}

/// Fast O(mounts) check for whether any global or mount-root instructions file exists.
/// Used by Turn-0 initialize instructions without performing recursive directory traversal.
pub(crate) fn has_configured_instructions(config: &Config) -> bool {
    if resolve_global_instructions_path(config).is_some_and(|p| p.is_file()) {
        return true;
    }
    config
        .effective_mounts()
        .into_iter()
        .any(|m| m.path.join(SCOPED_AGENTS_REL).is_file() || m.path.join(AGENTS_MD).is_file())
}

/// Returns the MCP JSON tool definition for `get_instructions`.
pub(crate) fn get_instructions_tool_def() -> JsonValue {
    JsonValue::object(vec![
        ("name", JsonValue::str("get_instructions")),
        (
            "description",
            JsonValue::str(
                "Fetch host-level and workspace/project-level agent instructions (AGENTS.md / .config/localscale/AGENTS.md), Git/build/GPU policies, and active mount status in 1 RTT. Call this FIRST at the start of a session before running Git, build, or edit commands.",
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
                            "path",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("string")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional workspace-relative project or subdirectory path (e.g. 'services/api') to also bundle project-specific AGENTS.md / CLAUDE.md instructions.",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "include_runtime",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("boolean")),
                                ("default", JsonValue::Bool(true)),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Include active workspace mounts and execution mode header (default: true).",
                                    ),
                                ),
                            ]),
                        ),
                        (
                            "max_chars",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("integer")),
                                ("minimum", JsonValue::int(MIN_MAX_CHARS as i64)),
                                ("maximum", JsonValue::int(MAX_MAX_CHARS as i64)),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional character cap for combined instructions output.",
                                    ),
                                ),
                            ]),
                        ),
                    ]),
                ),
            ]),
        ),
    ])
}

/// Hot-reloads and merges host-global, workspace-mount, and project/directory instruction
/// files into a single Markdown response with SHA-256 digests and deduplication.
pub(crate) fn tool_get_instructions(args: &JsonValue, config: &Config) -> Result<String, String> {
    let raw_path = args
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let include_runtime = args
        .get("include_runtime")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let max_chars = match args.get("max_chars").and_then(|v| v.as_u64()) {
        Some(n) => {
            let val = usize::try_from(n).unwrap_or(usize::MAX);
            if !(MIN_MAX_CHARS..=MAX_MAX_CHARS).contains(&val) {
                return Err(format!(
                    "max_chars must be between {MIN_MAX_CHARS} and {MAX_MAX_CHARS}"
                ));
            }
            Some(val)
        }
        None => None,
    };

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut loaded: Vec<LoadedInstruction> = Vec::new();

    // Layer 1: Host Global Instructions
    if let Some(ref explicit_path) = config.instructions_file {
        if !explicit_path.is_file() {
            return Err(format!(
                "Configured instructions file does not exist: {}",
                explicit_path.display()
            ));
        }
        try_load_instruction(
            explicit_path,
            LAYER_GLOBAL,
            explicit_path.display().to_string(),
            &mut seen,
            &mut loaded,
        )?;
    } else if config.load_global_instructions
        && let Some(global_path) = default_global_instructions_path()
        && global_path.is_file()
    {
        try_load_instruction(
            &global_path,
            LAYER_GLOBAL,
            global_path.display().to_string(),
            &mut seen,
            &mut loaded,
        )?;
    }

    // Layer 2 & Layer 3: Workspace Mount & Project / Directory Instructions
    match raw_path {
        None => collect_all_mounts_instructions(config, &mut seen, &mut loaded)?,
        Some(path_arg) => match resolve_config_target(config, path_arg, true)? {
            ResolvedTarget::VirtualRoot => {
                collect_all_mounts_instructions(config, &mut seen, &mut loaded)?;
            }
            ResolvedTarget::Real { mount: m, path } => {
                collect_scoped_mount_and_project(config, &m, &path, &mut seen, &mut loaded)?;
            }
        },
    }

    let mut output = String::new();
    if include_runtime {
        output.push_str(&format_runtime_header(config, loaded.len()));
    }
    if let Some(leases_md) = config.ownership.format_active_leases_section(config) {
        if !output.is_empty() {
            output.push_str("\n\n");
        }
        output.push_str(&leases_md);
    }

    if loaded.is_empty() {
        if !output.is_empty() {
            output.push('\n');
        }
        output.push_str(NO_INSTRUCTIONS_MSG);
    } else {
        for item in &loaded {
            if !output.is_empty() {
                output.push_str("\n\n");
            }
            output.push_str(&format!(
                "## [{}] {} (sha256: {}, {} lines)\n{}",
                item.layer, item.display_label, item.sha256_short, item.line_count, item.content
            ));
        }
    }

    if let Some(limit) = max_chars {
        output = truncate_chars(&output, limit);
    }

    Ok(output)
}

fn collect_all_mounts_instructions(
    config: &Config,
    seen: &mut HashSet<PathBuf>,
    loaded: &mut Vec<LoadedInstruction>,
) -> Result<(), String> {
    let single_root = !config.is_virtual_multi_root();
    for m in config.effective_mounts() {
        let scoped = m.path.join(SCOPED_AGENTS_REL);
        if scoped.is_file() {
            try_load_instruction(
                &scoped,
                LAYER_WORKSPACE,
                mount_display_label(&m, SCOPED_AGENTS_REL),
                seen,
                loaded,
            )?;
        }
        if single_root {
            collect_agents_or_claude(&m.path, &m, LAYER_WORKSPACE, seen, loaded)?;
        }
    }
    Ok(())
}

fn collect_scoped_mount_and_project(
    config: &Config,
    m: &WorkspaceMount,
    target_path: &Path,
    seen: &mut HashSet<PathBuf>,
    loaded: &mut Vec<LoadedInstruction>,
) -> Result<(), String> {
    let mount_scoped = m.path.join(SCOPED_AGENTS_REL);
    if mount_scoped.is_file() {
        try_load_instruction(
            &mount_scoped,
            LAYER_WORKSPACE,
            mount_display_label(m, SCOPED_AGENTS_REL),
            seen,
            loaded,
        )?;
    }

    let target_dir = if target_path.is_file() {
        target_path.parent().unwrap_or(&m.path)
    } else {
        target_path
    };

    let mount_canon = canonical_or_owned(&m.path);
    let target_canon = canonical_or_owned(target_dir);

    if !config.is_virtual_multi_root() && target_canon == mount_canon {
        collect_agents_or_claude(&m.path, m, LAYER_WORKSPACE, seen, loaded)?;
    }

    let repo_root = find_repo_root(target_dir, &mount_canon);
    if let Some(ref root) = repo_root {
        collect_dir_instructions(root, m, LAYER_PROJECT, seen, loaded)?;
    }

    let repo_canon = repo_root.as_deref().map(canonical_or_owned);
    let is_distinct_from_mount = target_canon != mount_canon;
    let is_distinct_from_repo = repo_canon.as_ref().is_none_or(|rc| *rc != target_canon);
    if is_distinct_from_mount && is_distinct_from_repo {
        collect_dir_instructions(target_dir, m, LAYER_PROJECT, seen, loaded)?;
    }

    Ok(())
}

fn collect_dir_instructions(
    dir: &Path,
    m: &WorkspaceMount,
    layer: &'static str,
    seen: &mut HashSet<PathBuf>,
    loaded: &mut Vec<LoadedInstruction>,
) -> Result<(), String> {
    let scoped = dir.join(SCOPED_AGENTS_REL);
    if scoped.is_file() {
        let rel = display_rel_path(m, &scoped);
        try_load_instruction(&scoped, layer, rel, seen, loaded)?;
    }
    collect_agents_or_claude(dir, m, layer, seen, loaded)
}

fn collect_agents_or_claude(
    dir: &Path,
    m: &WorkspaceMount,
    layer: &'static str,
    seen: &mut HashSet<PathBuf>,
    loaded: &mut Vec<LoadedInstruction>,
) -> Result<(), String> {
    let agents = dir.join(AGENTS_MD);
    if agents.is_file() {
        let rel = display_rel_path(m, &agents);
        return try_load_instruction(&agents, layer, rel, seen, loaded);
    }
    let claude = dir.join(CLAUDE_MD);
    if claude.is_file() {
        let rel = display_rel_path(m, &claude);
        return try_load_instruction(&claude, layer, rel, seen, loaded);
    }
    Ok(())
}

fn find_repo_root(start_dir: &Path, mount_canon: &Path) -> Option<PathBuf> {
    let mut current = start_dir;
    loop {
        if current.join(".git").exists() {
            return Some(current.to_path_buf());
        }
        let current_canon = canonical_or_owned(current);
        if current_canon == mount_canon || !current_canon.starts_with(mount_canon) {
            return None;
        }
        current = current.parent()?;
    }
}

fn try_load_instruction(
    path: &Path,
    layer: &'static str,
    display_label: String,
    seen: &mut HashSet<PathBuf>,
    loaded: &mut Vec<LoadedInstruction>,
) -> Result<(), String> {
    let canon = canonical_or_owned(path);
    if !seen.insert(canon) {
        return Ok(());
    }

    let bytes = read_bounded_utf8_bytes(path)?;
    let content = String::from_utf8(bytes.clone())
        .map_err(|_| format!("Instruction file is not valid UTF-8: {}", path.display()))?;
    let trimmed = content.trim_end().to_string();
    let line_count = content.lines().count();
    let digest = sha256_hex_short(&bytes);

    loaded.push(LoadedInstruction {
        layer,
        display_label,
        sha256_short: digest,
        line_count,
        content: trimmed,
    });
    Ok(())
}

fn read_bounded_utf8_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path)
        .map_err(|e| format!("Failed to open instruction file {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_INSTRUCTION_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read instruction file {}: {e}", path.display()))?;
    if buf.len() > MAX_INSTRUCTION_FILE_BYTES {
        return Err(format!(
            "Instruction file exceeds {MAX_INSTRUCTION_FILE_BYTES} byte limit: {}",
            path.display()
        ));
    }
    if buf.contains(&0) {
        return Err(format!(
            "Instruction file contains binary NUL byte: {}",
            path.display()
        ));
    }
    Ok(buf)
}

fn format_runtime_header(config: &Config, loaded_files: usize) -> String {
    let mut out = String::from("## Runtime Environment\n");
    out.push_str(&format!("- exec_enabled: {}\n", config.allow_exec));
    out.push_str(&format!("- require_lease: {}\n", config.require_lease));
    out.push_str(&format!(
        "- timeouts: default={}s, max={}s\n",
        config.default_timeout_secs, config.max_timeout_secs
    ));
    out.push_str(&format!("- loaded_files: {loaded_files}\n"));
    out.push_str("- mounts:\n");
    for m in config.effective_mounts() {
        let mode = if m.read_only { "ro" } else { "rw" };
        out.push_str(&format!(
            "  - {} -> {} ({})\n",
            m.name,
            m.path.display(),
            mode
        ));
    }
    out.trim_end().to_string()
}

fn mount_display_label(m: &WorkspaceMount, rel: &str) -> String {
    format!("{}:{rel}", m.name)
}

fn display_rel_path(m: &WorkspaceMount, full_path: &Path) -> String {
    if let Ok(rel) = full_path.strip_prefix(&m.path) {
        return mount_display_label(m, &rel.to_string_lossy());
    }
    let mount_canon = canonical_or_owned(&m.path);
    let full_canon = canonical_or_owned(full_path);
    if let Ok(rel) = full_canon.strip_prefix(&mount_canon) {
        return mount_display_label(m, &rel.to_string_lossy());
    }
    full_path.display().to_string()
}

fn canonical_or_owned(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        None => text.to_string(),
        Some((byte_idx, _)) => {
            format!(
                "{}\n... (truncated at {max_chars} chars)",
                &text[..byte_idx]
            )
        }
    }
}
