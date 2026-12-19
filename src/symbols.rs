#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{Config, MAX_READ_BYTES};
use crate::crypto::sha256_hex_short;
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError};
use crate::tools::{
    ResolvedTarget, collect_workspace_files, matches_file_pattern, resolve_config_target,
};

const MAX_SIGNATURE_CHARS: usize = 200;
const MAX_PATHS_PER_CALL: usize = 16;
const DEFAULT_MAX_FILES: usize = 50;
const HARD_MAX_FILES: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceLang {
    Rust,
    CudaCpp,
    TypeScript,
    Python,
    Go,
    Markdown,
    Toml,
    Json,
    Yaml,
    Unknown,
}

impl SourceLang {
    pub(crate) fn as_label(self) -> &'static str {
        match self {
            SourceLang::Rust => "rust",
            SourceLang::CudaCpp => "cuda/cpp",
            SourceLang::TypeScript => "typescript",
            SourceLang::Python => "python",
            SourceLang::Go => "go",
            SourceLang::Markdown => "markdown",
            SourceLang::Toml => "toml",
            SourceLang::Json => "json",
            SourceLang::Yaml => "yaml",
            SourceLang::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SymbolSpan {
    pub(crate) kind: &'static str,
    pub(crate) name: String,
    pub(crate) qualified_name: String,
    pub(crate) parent: Option<String>,
    pub(crate) signature: String,
    pub(crate) is_public: bool,
    pub(crate) attr_start_byte: usize,
    pub(crate) item_start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) start_line: usize,
    pub(crate) decl_line: usize,
    pub(crate) end_line: usize,
}

pub(crate) fn detect_source_lang(path: &Path) -> SourceLang {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return SourceLang::Unknown;
    };
    match ext.to_ascii_lowercase().as_str() {
        "rs" => SourceLang::Rust,
        "cu" | "cuh" | "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hxx" => SourceLang::CudaCpp,
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => SourceLang::TypeScript,
        "py" | "pyi" => SourceLang::Python,
        "go" => SourceLang::Go,
        "md" | "markdown" => SourceLang::Markdown,
        "toml" => SourceLang::Toml,
        "json" | "jsonc" => SourceLang::Json,
        "yaml" | "yml" => SourceLang::Yaml,
        _ => SourceLang::Unknown,
    }
}

pub(crate) fn extract_symbols(source: &str, lang: SourceLang) -> Vec<SymbolSpan> {
    if source.is_empty() {
        return Vec::new();
    }
    let lines = LineIndex::new(source);
    let mut symbols = match lang {
        SourceLang::Rust => extract_rust_symbols(source, &lines),
        SourceLang::CudaCpp => extract_cudacpp_symbols(source, &lines),
        SourceLang::TypeScript => extract_typescript_symbols(source, &lines),
        SourceLang::Python => extract_python_symbols(source, &lines),
        SourceLang::Go => crate::index::extract_go_symbols(source),
        SourceLang::Markdown => crate::index::extract_markdown_symbols(source),
        SourceLang::Toml => crate::index::extract_toml_symbols(source),
        SourceLang::Json => crate::index::extract_json_symbols(source),
        SourceLang::Yaml => crate::index::extract_yaml_symbols(source),
        SourceLang::Unknown => Vec::new(),
    };
    symbols.sort_by_key(|s| (s.start_line, s.attr_start_byte, s.end_byte));
    symbols
}

fn normalize_query_selector(query: &str) -> String {
    let trimmed = query.trim();
    if let Some(rest) = trimmed.strip_prefix('<')
        && let Some((inner, after)) = rest.split_once(">::")
        && let Some((ty, tr)) = inner.split_once(" as ")
    {
        let ty = ty.trim();
        let tr = tr.trim();
        let after = after.trim();
        if !ty.is_empty() && !tr.is_empty() && !after.is_empty() {
            return format!("({tr} as {ty})::{}", normalize_sep(after));
        }
    }
    normalize_sep(trimmed)
}

pub(crate) fn find_matching_symbol<'a>(
    symbols: &'a [SymbolSpan],
    query: &str,
) -> Result<&'a SymbolSpan, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("symbol query must not be empty".to_string());
    }
    let normalized_query = normalize_query_selector(trimmed);
    let is_qualified_query = normalized_query.contains("::");

    // 1. Exact qualified_name match (prefer non-impl if ambiguous).
    let mut exact_qualified: Vec<&'a SymbolSpan> = symbols
        .iter()
        .filter(|s| normalize_sep(&s.qualified_name) == normalized_query)
        .collect();
    if exact_qualified.len() > 1 {
        let non_impl: Vec<&'a SymbolSpan> = exact_qualified
            .iter()
            .copied()
            .filter(|s| s.kind != "impl")
            .collect();
        if !non_impl.is_empty() {
            exact_qualified = non_impl;
        }
    }
    if exact_qualified.len() == 1 {
        return Ok(exact_qualified[0]);
    }
    if exact_qualified.len() > 1 {
        return Err(format_ambiguous(trimmed, &exact_qualified));
    }

    // 2. Qualified query matching aliases like Trait::method, Type::method, or (Trait as Type)::method.
    if is_qualified_query {
        let alias_matches: Vec<&'a SymbolSpan> = symbols
            .iter()
            .filter(|s| {
                s.kind != "impl" && qualified_aliases(s).iter().any(|a| a == &normalized_query)
            })
            .collect();
        if alias_matches.len() == 1 {
            return Ok(alias_matches[0]);
        }
        if alias_matches.len() > 1 {
            return Err(format_ambiguous(trimmed, &alias_matches));
        }
    }

    // 3. Exact simple name match (excluding `impl` if any concrete symbol exists).
    let mut name_matches: Vec<&'a SymbolSpan> =
        symbols.iter().filter(|s| s.name == trimmed).collect();
    if name_matches.len() > 1 {
        let non_impl: Vec<&'a SymbolSpan> = name_matches
            .iter()
            .copied()
            .filter(|s| s.kind != "impl")
            .collect();
        if !non_impl.is_empty() {
            name_matches = non_impl;
        }
    }
    if name_matches.len() == 1 {
        return Ok(name_matches[0]);
    }
    if name_matches.len() > 1 {
        return Err(format_ambiguous(trimmed, &name_matches));
    }

    // 4. Not found: suggest close candidates.
    let q_lower = normalized_query.to_ascii_lowercase();
    let mut suggestions: Vec<(&'a SymbolSpan, usize)> = Vec::new();
    for s in symbols {
        if s.kind == "impl" {
            continue;
        }
        let qn_lower = normalize_sep(&s.qualified_name).to_ascii_lowercase();
        let name_lower = s.name.to_ascii_lowercase();
        let score = if qn_lower.contains(&q_lower) || name_lower.contains(&q_lower) {
            0
        } else {
            let d1 = edit_distance(&q_lower, &name_lower);
            let d2 = edit_distance(&q_lower, &qn_lower);
            d1.min(d2)
        };
        let threshold = q_lower.len().max(3) / 2 + 2;
        if score == 0 || score <= threshold {
            suggestions.push((s, score));
        }
    }
    suggestions.sort_by_key(|(s, score)| (*score, s.start_line));
    suggestions.truncate(8);

    if suggestions.is_empty() {
        Err(format!("symbol '{trimmed}' not found"))
    } else {
        let list = suggestions
            .into_iter()
            .map(|(s, _)| {
                format!(
                    "{} {} (lines {}-{})",
                    s.kind, s.qualified_name, s.start_line, s.end_line
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        Err(format!(
            "symbol '{trimmed}' not found; close matches: {list}"
        ))
    }
}

pub(crate) fn outline_symbols_tool_def() -> JsonValue {
    let mut def = crate::mcp::tool_def(
        "outline_symbols",
        "Extract a compact symbol outline (line ranges, file & per-symbol sha256, and normalized signatures) across Rust, CUDA/C/C++, TypeScript/JS, Python, Go, Markdown, TOML, JSON, and YAML files in 1 RTT, with optional centrality-ranked `budget_tokens` Repo-Map compression.",
        vec![
            (
                "path",
                "string",
                "Single file, directory, or newline-separated list of up to 16 relative paths (default: '.')",
            ),
            (
                "query",
                "string",
                "Optional case-insensitive substring filter on symbol names, signatures, or file paths",
            ),
            (
                "glob",
                "string",
                "Optional filename or path glob filter when scanning directories (e.g. '*.rs', 'kernels/**/*.cu')",
            ),
            (
                "public_only",
                "boolean",
                "When true, only show public/exported symbols (and impl/class blocks containing public methods) (default: false)",
            ),
            (
                "budget_tokens",
                "integer",
                "Optional token budget: builds/refreshes the persistent LSI1 workspace index and renders a centrality-ranked Repo-Map guaranteed to fit within `budget_tokens`",
            ),
            (
                "max_files",
                "integer",
                "Maximum number of source files to inspect (default: 50, max: 200; raised to 2000 when budget_tokens is set)",
            ),
        ],
        &[],
    );
    if let Some(JsonValue::Object(schema)) =
        def.as_object_mut().and_then(|m| m.get_mut("inputSchema"))
        && let Some(JsonValue::Object(props)) = schema.get_mut("properties")
    {
        props.insert(
            "paths".to_string(),
            JsonValue::object(vec![
                ("type", JsonValue::str("array")),
                (
                    "description",
                    JsonValue::str("Optional array of up to 16 relative file or directory paths"),
                ),
                (
                    "items",
                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                ),
            ]),
        );
    }
    def
}

pub(crate) fn tool_outline_symbols_ctx(
    args: &JsonValue,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    let raw_path = args.get("path").and_then(JsonValue::as_str).unwrap_or(".");
    let query_filter = args
        .get("query")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let budget_tokens = match args.get("budget_tokens").and_then(JsonValue::as_i64) {
        Some(n) if n <= 0 => {
            return Err(ToolError::Message("budget_tokens must be >= 1".to_string()));
        }
        Some(n) => Some(n as usize),
        None => None,
    };
    let glob_pattern = args
        .get("glob")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let public_only = args
        .get("public_only")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let hard_cap = if budget_tokens.is_some() {
        2_000usize
    } else {
        HARD_MAX_FILES
    };
    let default_cap = if budget_tokens.is_some() {
        2_000usize
    } else {
        DEFAULT_MAX_FILES
    };
    let max_files = match args.get("max_files").and_then(JsonValue::as_u64) {
        Some(0) => {
            return Err(ToolError::Message("max_files must be >= 1".to_string()));
        }
        Some(n) => (n as usize).min(hard_cap),
        None => default_cap,
    };

    let requested_paths: Vec<String> = if let Some(JsonValue::Array(arr)) = args.get("paths") {
        arr.iter()
            .filter_map(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    } else {
        raw_path
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    if requested_paths.is_empty() {
        return Err(ToolError::Message("path must not be empty".to_string()));
    }
    if requested_paths.len() > MAX_PATHS_PER_CALL {
        return Err(ToolError::Message(format!(
            "too many paths ({}); maximum is {MAX_PATHS_PER_CALL}",
            requested_paths.len()
        )));
    }

    let mut targets: Vec<(PathBuf, String)> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut truncated = false;

    for req in &requested_paths {
        let req = req.as_str();
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let scan_roots: Vec<(Option<String>, PathBuf, PathBuf)> =
            match resolve_config_target(config, req, true).map_err(ToolError::Message)? {
                ResolvedTarget::VirtualRoot => {
                    let mut mounts = config.effective_mounts();
                    mounts.sort_by(|a, b| a.name.cmp(&b.name));
                    mounts
                        .into_iter()
                        .map(|m| (Some(m.name), m.path.clone(), m.path))
                        .collect()
                }
                ResolvedTarget::Real { mount, path } => {
                    let prefix = if config.is_virtual_multi_root() {
                        Some(mount.name)
                    } else {
                        None
                    };
                    vec![(prefix, mount.path, path)]
                }
            };

        for (prefix_opt, mount_root, path) in scan_roots {
            if ctx.is_cancelled() {
                return Err(ToolError::Cancelled(ctx.cancel_reason()));
            }
            if path.is_file() {
                let rel = path
                    .strip_prefix(&mount_root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let display = match prefix_opt {
                    Some(ref pfx) => format!("{pfx}/{rel}"),
                    None => rel,
                };
                let fname = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if let Some(pat) = glob_pattern
                    && !matches_file_pattern(pat, &display, &fname)
                {
                    continue;
                }
                if detect_source_lang(&path) == SourceLang::Unknown {
                    continue;
                }
                if seen.insert(path.clone()) {
                    if targets.len() >= max_files {
                        truncated = true;
                        break;
                    }
                    targets.push((path, display));
                }
            } else if path.is_dir() {
                let mut local_files = Vec::new();
                collect_workspace_files(&mount_root, &path, false, &mut local_files, 20_000);
                for (rel, abs) in local_files {
                    if ctx.is_cancelled() {
                        return Err(ToolError::Cancelled(ctx.cancel_reason()));
                    }
                    if detect_source_lang(&abs) == SourceLang::Unknown {
                        continue;
                    }
                    let display = match prefix_opt {
                        Some(ref pfx) => format!("{pfx}/{rel}"),
                        None => rel,
                    };
                    let fname = abs
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if let Some(pat) = glob_pattern
                        && !matches_file_pattern(pat, &display, &fname)
                    {
                        continue;
                    }
                    if seen.insert(abs.clone()) {
                        if targets.len() >= max_files {
                            truncated = true;
                            break;
                        }
                        targets.push((abs, display));
                    }
                }
                if truncated {
                    break;
                }
            } else {
                return Err(ToolError::Message(format!("path not found: {req}")));
            }
        }
        if truncated {
            break;
        }
    }

    if targets.is_empty() {
        return Ok("(no supported source files matched)\n".to_string());
    }

    if let Some(budget) = budget_tokens {
        let idx_files: Vec<(String, PathBuf)> = targets
            .iter()
            .map(|(abs, disp)| (disp.clone(), abs.clone()))
            .collect();
        let snap = crate::index::load_or_refresh_workspace_index(
            &config.root,
            config.state_dir.as_deref(),
            &idx_files,
        );
        let rendered = crate::index::format_budgeted_repo_map(&snap, budget, query_filter);
        return Ok(if rendered.is_empty() {
            "(no symbols matched within budget_tokens)\n".to_string()
        } else {
            format!("{rendered}\n")
        });
    }

    let query_lower = query_filter.map(str::to_ascii_lowercase);
    let mut out = String::new();
    let mut emitted_files = 0usize;
    for (abs_path, display_path) in &targets {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let Ok(meta) = fs::metadata(abs_path) else {
            continue;
        };
        if meta.len() as usize > MAX_READ_BYTES * 4 {
            if emitted_files > 0 {
                out.push('\n');
            }
            out.push_str(&format!(
                "# {display_path} (skipped: {} bytes exceeds 4 MiB outline cap)\n",
                meta.len()
            ));
            emitted_files += 1;
            continue;
        }
        let content = match fs::read_to_string(abs_path) {
            Ok(s) => s,
            Err(err) => {
                if emitted_files > 0 {
                    out.push('\n');
                }
                out.push_str(&format!("# {display_path} (error reading file: {err})\n"));
                emitted_files += 1;
                continue;
            }
        };
        let lang = detect_source_lang(abs_path);
        let all_symbols = extract_symbols(&content, lang);
        let mut display_symbols = filter_symbols_for_outline(&all_symbols, public_only);
        if let Some(ref ql) = query_lower {
            let path_matches = display_path.to_ascii_lowercase().contains(ql);
            if !path_matches {
                display_symbols.retain(|s| {
                    s.name.to_ascii_lowercase().contains(ql)
                        || s.qualified_name.to_ascii_lowercase().contains(ql)
                        || s.signature.to_ascii_lowercase().contains(ql)
                });
                if display_symbols.is_empty() {
                    continue;
                }
            }
        }
        let line_count = count_lines(&content);
        let hash = sha256_hex_short(content.as_bytes());

        if emitted_files > 0 {
            out.push('\n');
        }
        emitted_files += 1;
        out.push_str(&format!(
            "# {display_path} ({line_count} lines, sha256:{hash}, {}, {} symbols)\n",
            lang.as_label(),
            display_symbols.len()
        ));
        for sym in display_symbols {
            let range = format!("{}..{}", sym.start_line, sym.end_line);
            let sym_sha = crate::index::compute_symbol_sha256(&content, sym);
            let line_sig = format_outline_signature(sym);
            out.push_str(&format!("  {range:<10} [{sym_sha}] {line_sig}\n"));
        }
    }

    if truncated {
        out.push_str(&format!("\n... (truncated at max_files={max_files})\n"));
    }

    Ok(out)
}

fn filter_symbols_for_outline(symbols: &[SymbolSpan], public_only: bool) -> Vec<&SymbolSpan> {
    if !public_only {
        return symbols.iter().collect();
    }
    symbols
        .iter()
        .filter(|sym| {
            if sym.is_public {
                return true;
            }
            if matches!(sym.kind, "impl" | "class") {
                return symbols.iter().any(|child| {
                    child.is_public
                        && child.parent.is_some()
                        && child.kind != sym.kind
                        && child.start_line >= sym.start_line
                        && child.end_line <= sym.end_line
                });
            }
            false
        })
        .collect()
}

fn format_outline_signature(sym: &SymbolSpan) -> String {
    if sym.parent.is_some() && !matches!(sym.kind, "impl" | "class") {
        let needle = format!("{} ", sym.name);
        let needle_paren = format!("{}(", sym.name);
        let needle_generic = format!("{}<", sym.name);
        if let Some(pos) = find_ident_token(&sym.signature, &sym.name) {
            let before = &sym.signature[..pos];
            let after = &sym.signature[pos + sym.name.len()..];
            if !before.ends_with("::")
                && (sym.signature[pos..].starts_with(&needle_paren)
                    || sym.signature[pos..].starts_with(&needle_generic)
                    || sym.signature[pos..].starts_with(&needle)
                    || sym.signature[pos..] == sym.name)
            {
                return format!("{before}{}{after}", sym.qualified_name);
            }
        }
    }
    sym.signature.clone()
}

pub(crate) fn find_ident_token(haystack: &str, ident: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(ident) {
        let pos = start + rel;
        let end = pos + ident.len();
        let left_ok = pos == 0 || !is_ident_continue(bytes[pos - 1]);
        let right_ok = end == bytes.len() || !is_ident_continue(bytes[end]);
        if left_ok && right_ok {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

// ============================================================================
// Shared lexical & text helpers
// ============================================================================

struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(source: &str) -> Self {
        let mut starts = vec![0];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                starts.push(idx + 1);
            }
        }
        Self { starts }
    }

    fn line_of_byte(&self, byte: usize) -> usize {
        self.starts.partition_point(|&s| s <= byte).max(1)
    }

    fn end_line_of_span(&self, start_byte: usize, end_byte: usize) -> usize {
        let probe = if end_byte > start_byte {
            end_byte - 1
        } else {
            start_byte
        };
        self.line_of_byte(probe).max(self.line_of_byte(start_byte))
    }

    fn line_start_of(&self, byte: usize) -> usize {
        let line = self.line_of_byte(byte);
        self.starts[line - 1]
    }
}

fn count_lines(source: &str) -> usize {
    if source.is_empty() {
        return 0;
    }
    let newlines = source.bytes().filter(|&b| b == b'\n').count();
    if source.ends_with('\n') {
        newlines
    } else {
        newlines + 1
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn normalize_signature(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    let trimmed = out
        .trim()
        .trim_end_matches('{')
        .trim_end_matches(';')
        .trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let limit = max_chars.saturating_sub(3);
    let mut s: String = trimmed.chars().take(limit).collect();
    s.push_str("...");
    s
}

fn normalize_sep(s: &str) -> String {
    s.replace('.', "::")
}

fn qualified_aliases(sym: &SymbolSpan) -> Vec<String> {
    let mut aliases = Vec::new();
    if let Some(parent) = &sym.parent {
        aliases.push(format!("{parent}::{}", sym.name));
    }
    if let Some(rest) = sym.qualified_name.strip_prefix("(inherent ")
        && let Some((ty, method)) = rest.split_once(")::")
    {
        let ty = ty.trim();
        if !ty.is_empty() && !method.is_empty() {
            aliases.push(format!("{ty}::{method}"));
            aliases.push(format!("{ty}::inherent::{method}"));
            if let Some(short_ty) = ty.rsplit("::").next()
                && short_ty != ty
            {
                aliases.push(format!("{short_ty}::{method}"));
                aliases.push(format!("(inherent {short_ty})::{method}"));
            }
        }
    } else if let Some(rest) = sym.qualified_name.strip_prefix('(')
        && let Some((pair, method)) = rest.split_once(")::")
        && let Some((tr, ty)) = pair.split_once(" as ")
    {
        let tr = tr.trim();
        let ty = ty.trim();
        aliases.push(format!("{tr}::{method}"));
        aliases.push(format!("{ty}::{method}"));
        if let Some(short_ty) = ty.rsplit("::").next()
            && short_ty != ty
        {
            aliases.push(format!("{short_ty}::{method}"));
            aliases.push(format!("({tr} as {short_ty})::{method}"));
        }
    }
    aliases
}

fn format_ambiguous(query: &str, matches: &[&SymbolSpan]) -> String {
    let items = matches
        .iter()
        .take(8)
        .map(|s| {
            format!(
                "{} {} (lines {}-{})",
                s.kind, s.qualified_name, s.start_line, s.end_line
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let suffix = if matches.len() > 8 {
        format!(", ... (+{} more)", matches.len() - 8)
    } else {
        String::new()
    };
    format!("ambiguous symbol '{query}'; matches: {items}{suffix}")
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0; b_chars.len() + 1];
    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn read_ident(source: &str, i: usize) -> Option<(&str, usize)> {
    let bytes = source.as_bytes();
    if i >= bytes.len() || !is_ident_start(bytes[i]) {
        return None;
    }
    let mut end = i + 1;
    while end < bytes.len() && is_ident_continue(bytes[end]) {
        end += 1;
    }
    Some((&source[i..end], end))
}

fn skip_c_string(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    i += 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            c if c == quote => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize, nested: bool) -> usize {
    i += 2;
    let mut depth = 1usize;
    while i < bytes.len() {
        if nested && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    bytes.len()
}

// ============================================================================
// Rust extractor
// ============================================================================

#[derive(Clone, Debug)]
struct RustImplContext {
    target_type: String,
    trait_name: Option<String>,
    enter_depth: usize,
}

#[derive(Clone, Debug)]
struct RustModContext {
    name: String,
    enter_depth: usize,
}

fn skip_rust_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
    if prev_is_ident {
        return None;
    }
    let start = if bytes[i] == b'r' {
        i + 1
    } else if (bytes[i] == b'b' || bytes[i] == b'c') && bytes.get(i + 1) == Some(&b'r') {
        i + 2
    } else {
        return None;
    };
    let mut j = start;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut ok = true;
            for k in 0..hashes {
                if bytes.get(j + 1 + k) != Some(&b'#') {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    Some(bytes.len())
}

fn skip_rust_char_or_lifetime(source: &str, i: usize) -> usize {
    let bytes = source.as_bytes();
    if bytes.get(i) != Some(&b'\'') {
        return i + 1;
    }
    let next = match bytes.get(i + 1) {
        Some(&b) => b,
        None => return i + 1,
    };
    if next == b'\\' {
        let mut j = i + 2;
        if j < bytes.len() {
            j += 1;
        }
        while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
            if bytes[j] == b'\\' {
                j = (j + 2).min(bytes.len());
            } else {
                j += 1;
            }
        }
        return if bytes.get(j) == Some(&b'\'') {
            j + 1
        } else {
            j
        };
    }
    let rest = &source[i + 1..];
    if let Some(ch) = rest.chars().next() {
        let after = i + 1 + ch.len_utf8();
        if bytes.get(after) == Some(&b'\'') {
            return after + 1;
        }
    }
    i + 1
}

fn skip_rust_token(source: &str, i: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let b = *bytes.get(i)?;
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        return Some(skip_line_comment(bytes, i + 2));
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(skip_block_comment(bytes, i, true));
    }
    if let Some(end) = skip_rust_raw_string(bytes, i) {
        return Some(end);
    }
    let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
    if !prev_is_ident && (b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"') {
        return Some(skip_c_string(bytes, i + 1, b'"'));
    }
    if !prev_is_ident && b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
        return Some(skip_rust_char_or_lifetime(source, i + 1));
    }
    if b == b'"' {
        return Some(skip_c_string(bytes, i, b'"'));
    }
    if b == b'\'' {
        let end = skip_rust_char_or_lifetime(source, i);
        if end > i + 1 {
            return Some(end);
        }
    }
    None
}

fn skip_rust_balanced(source: &str, start: usize, open: u8, close: u8) -> usize {
    let bytes = source.as_bytes();
    let mut i = start;
    let mut depth = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_rust_token(source, i) {
            i = next;
            continue;
        }
        let b = bytes[i];
        if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_rust_ws_and_comments(source: &str, mut i: usize) -> usize {
    let bytes = source.as_bytes();
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i = skip_line_comment(bytes, i + 2);
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_block_comment(bytes, i, true);
            continue;
        }
        break;
    }
    i
}

fn find_rust_item_end(source: &str, start: usize) -> (usize, usize) {
    let bytes = source.as_bytes();
    let mut i = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut angle = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_rust_token(source, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'<' if paren == 0 && bracket == 0 => angle += 1,
            b'>' if paren == 0 && bracket == 0 => {
                if i == 0 || bytes[i - 1] != b'-' {
                    angle = angle.saturating_sub(1);
                }
            }
            b'{' if paren == 0 && bracket == 0 && angle == 0 => {
                let end = skip_rust_balanced(source, i, b'{', b'}');
                return (i, end);
            }
            b';' if paren == 0 && bracket == 0 && angle == 0 => {
                return (i, i + 1);
            }
            _ => {}
        }
        i += 1;
    }
    (bytes.len(), bytes.len())
}

fn find_rust_macro_end(source: &str, start: usize) -> (usize, usize) {
    let bytes = source.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        if let Some(next) = skip_rust_token(source, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'{' => {
                let end = skip_rust_balanced(source, i, b'{', b'}');
                return (i, end);
            }
            b'(' => {
                let end = skip_rust_balanced(source, i, b'(', b')');
                let after = skip_rust_ws_and_comments(source, end);
                if bytes.get(after) == Some(&b';') {
                    return (i, after + 1);
                }
                return (i, end);
            }
            b'[' => {
                let end = skip_rust_balanced(source, i, b'[', b']');
                let after = skip_rust_ws_and_comments(source, end);
                if bytes.get(after) == Some(&b';') {
                    return (i, after + 1);
                }
                return (i, end);
            }
            b';' => return (i, i + 1),
            _ => i += 1,
        }
    }
    (bytes.len(), bytes.len())
}

fn parse_rust_type_head(raw: &str) -> String {
    let s = raw.trim();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut last_ident = String::new();
    let mut angle = 0usize;
    let mut paren = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' => angle = angle.saturating_sub(1),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b if angle == 0 && paren == 0 && is_ident_start(b) => {
                if let Some((id, next)) = read_ident(s, i) {
                    last_ident = id.to_string();
                    i = next;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if last_ident.is_empty() {
        s.to_string()
    } else {
        last_ident
    }
}

fn parse_rust_impl_target(header: &str) -> (Option<String>, String) {
    let bytes = header.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) == Some(&b'<') {
        i = skip_rust_balanced(header, i, b'<', b'>');
    }
    let rest = header[i..].trim();
    let rest = rest.split(" where ").next().unwrap_or(rest).trim();
    let rb = rest.as_bytes();
    let mut j = 0usize;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut for_pos = None;
    while j < rb.len() {
        match rb[j] {
            b'<' => angle += 1,
            b'>' => angle = angle.saturating_sub(1),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'f' if angle == 0 && paren == 0 && rest[j..].starts_with("for") => {
                let left_ok = j == 0 || !is_ident_continue(rb[j - 1]);
                let right_ok = j + 3 == rb.len() || !is_ident_continue(rb[j + 3]);
                if left_ok && right_ok {
                    for_pos = Some(j);
                    break;
                }
            }
            _ => {}
        }
        j += 1;
    }
    if let Some(fp) = for_pos {
        let trait_part = rest[..fp].trim();
        let type_part = rest[fp + 3..].trim();
        let trait_name = parse_rust_type_head(trait_part);
        let type_name = parse_rust_type_head(type_part);
        (Some(trait_name), type_name)
    } else {
        (None, parse_rust_type_head(rest))
    }
}

fn extract_rust_symbols(source: &str, lines: &LineIndex) -> Vec<SymbolSpan> {
    let bytes = source.as_bytes();
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    let mut trait_collision_meta: Vec<Option<String>> = Vec::new();
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut impl_stack: Vec<RustImplContext> = Vec::new();
    let mut mod_stack: Vec<RustModContext> = Vec::new();
    let mut pending_attr_start: Option<usize> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(next) = skip_rust_token(source, i) {
            i = next;
            continue;
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        if b == b'#' && paren_depth == 0 && bracket_depth == 0 {
            let after_hash = skip_rust_ws_and_comments(source, i + 1);
            if bytes.get(after_hash) == Some(&b'[') {
                if pending_attr_start.is_none() {
                    pending_attr_start = Some(lines.line_start_of(i));
                }
                i = skip_rust_balanced(source, after_hash, b'[', b']');
                continue;
            }
            if bytes.get(after_hash) == Some(&b'!') {
                let after_bang = skip_rust_ws_and_comments(source, after_hash + 1);
                if bytes.get(after_bang) == Some(&b'[') {
                    i = skip_rust_balanced(source, after_bang, b'[', b']');
                    continue;
                }
            }
        }

        if b == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b'[' {
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            pending_attr_start = None;
            i += 1;
            continue;
        }
        if b == b'}' {
            if let Some(top) = impl_stack.last()
                && brace_depth == top.enter_depth
            {
                impl_stack.pop();
            } else if let Some(top_mod) = mod_stack.last()
                && brace_depth == top_mod.enter_depth
            {
                mod_stack.pop();
            }
            brace_depth = brace_depth.saturating_sub(1);
            pending_attr_start = None;
            i += 1;
            continue;
        }

        let active_impl = impl_stack
            .last()
            .filter(|ctx| brace_depth == ctx.enter_depth && paren_depth == 0 && bracket_depth == 0)
            .cloned();
        let in_mod_scope = paren_depth == 0
            && bracket_depth == 0
            && active_impl.is_none()
            && (brace_depth == 0
                || mod_stack
                    .last()
                    .is_some_and(|m| brace_depth == m.enter_depth));

        if (in_mod_scope || active_impl.is_some()) && is_ident_start(b) {
            let item_start = i;
            let attr_start = pending_attr_start.unwrap_or(lines.line_start_of(item_start));
            let mut j = i;
            let mut is_public = false;
            let mut matched_kw: Option<(&'static str, usize)> = None;

            loop {
                j = skip_rust_ws_and_comments(source, j);
                let Some((word, next)) = read_ident(source, j) else {
                    break;
                };
                match word {
                    "pub" => {
                        is_public = true;
                        let after_pub = skip_rust_ws_and_comments(source, next);
                        if bytes.get(after_pub) == Some(&b'(') {
                            j = skip_rust_balanced(source, after_pub, b'(', b')');
                        } else {
                            j = next;
                        }
                    }
                    "default" | "async" | "unsafe" => {
                        j = next;
                    }
                    "extern" => {
                        let after_ext = skip_rust_ws_and_comments(source, next);
                        if bytes.get(after_ext) == Some(&b'"') {
                            j = skip_c_string(bytes, after_ext, b'"');
                        } else {
                            j = next;
                        }
                    }
                    "const" => {
                        let la = skip_rust_ws_and_comments(source, next);
                        if let Some((la_word, _)) = read_ident(source, la)
                            && matches!(la_word, "fn" | "unsafe" | "extern")
                        {
                            j = next;
                        } else {
                            matched_kw = Some(("const", next));
                            break;
                        }
                    }
                    "fn" => {
                        matched_kw = Some(("fn", next));
                        break;
                    }
                    "struct" => {
                        matched_kw = Some(("struct", next));
                        break;
                    }
                    "enum" => {
                        matched_kw = Some(("enum", next));
                        break;
                    }
                    "trait" => {
                        matched_kw = Some(("trait", next));
                        break;
                    }
                    "type" => {
                        matched_kw = Some(("type", next));
                        break;
                    }
                    "static" => {
                        matched_kw = Some(("static", next));
                        break;
                    }
                    "mod" => {
                        matched_kw = Some(("mod", next));
                        break;
                    }
                    "impl" => {
                        matched_kw = Some(("impl", next));
                        break;
                    }
                    "macro_rules" => {
                        let after = skip_rust_ws_and_comments(source, next);
                        if bytes.get(after) == Some(&b'!') {
                            matched_kw = Some(("macro", after + 1));
                        }
                        break;
                    }
                    _ => break,
                }
            }

            if let Some((kind, after_kw)) = matched_kw {
                let mod_prefix = mod_stack
                    .iter()
                    .map(|m| m.name.as_str())
                    .collect::<Vec<_>>()
                    .join("::");

                if kind == "impl" && in_mod_scope {
                    let (sig_end, end_byte) = find_rust_item_end(source, after_kw);
                    let header = &source[after_kw..sig_end];
                    let (trait_name, raw_target_type) = parse_rust_impl_target(header);
                    let target_type = if mod_prefix.is_empty() {
                        raw_target_type
                    } else {
                        format!("{mod_prefix}::{raw_target_type}")
                    };
                    let qn = match &trait_name {
                        Some(tr) => format!("{tr} for {target_type}"),
                        None => target_type.clone(),
                    };
                    let signature =
                        normalize_signature(&source[item_start..sig_end], MAX_SIGNATURE_CHARS);
                    symbols.push(SymbolSpan {
                        kind: "impl",
                        name: target_type.clone(),
                        qualified_name: qn,
                        parent: Some(target_type.clone()),
                        signature,
                        is_public: false,
                        attr_start_byte: attr_start,
                        item_start_byte: item_start,
                        end_byte,
                        start_line: lines.line_of_byte(attr_start),
                        decl_line: lines.line_of_byte(item_start),
                        end_line: lines.end_line_of_span(attr_start, end_byte),
                    });
                    trait_collision_meta.push(None);

                    if bytes.get(sig_end) == Some(&b'{') {
                        impl_stack.push(RustImplContext {
                            target_type,
                            trait_name,
                            enter_depth: brace_depth + 1,
                        });
                        brace_depth += 1;
                        pending_attr_start = None;
                        i = sig_end + 1;
                        continue;
                    }
                    pending_attr_start = None;
                    i = end_byte;
                    continue;
                }

                let mut name_pos = skip_rust_ws_and_comments(source, after_kw);
                if kind == "static"
                    && let Some((w, next_w)) = read_ident(source, name_pos)
                    && w == "mut"
                {
                    name_pos = skip_rust_ws_and_comments(source, next_w);
                }

                if (in_mod_scope || matches!(kind, "fn" | "const" | "type"))
                    && let Some((name, _)) = read_ident(source, name_pos)
                {
                    let (sig_end, end_byte) = if kind == "macro" {
                        find_rust_macro_end(source, name_pos)
                    } else {
                        find_rust_item_end(source, name_pos)
                    };
                    let signature =
                        normalize_signature(&source[item_start..sig_end], MAX_SIGNATURE_CHARS);

                    if kind == "mod" && in_mod_scope && bytes.get(sig_end) == Some(&b'{') {
                        let (parent, qualified_name) = if mod_prefix.is_empty() {
                            (None, name.to_string())
                        } else {
                            (Some(mod_prefix.clone()), format!("{mod_prefix}::{name}"))
                        };
                        symbols.push(SymbolSpan {
                            kind: "mod",
                            name: name.to_string(),
                            qualified_name,
                            parent,
                            signature,
                            is_public,
                            attr_start_byte: attr_start,
                            item_start_byte: item_start,
                            end_byte,
                            start_line: lines.line_of_byte(attr_start),
                            decl_line: lines.line_of_byte(item_start),
                            end_line: lines.end_line_of_span(attr_start, end_byte),
                        });
                        trait_collision_meta.push(None);
                        mod_stack.push(RustModContext {
                            name: name.to_string(),
                            enter_depth: brace_depth + 1,
                        });
                        brace_depth += 1;
                        pending_attr_start = None;
                        i = sig_end + 1;
                        continue;
                    }

                    let (parent, qualified_name, trait_opt) = if let Some(ref ctx) = active_impl {
                        (
                            Some(ctx.target_type.clone()),
                            format!("{}::{name}", ctx.target_type),
                            ctx.trait_name.clone(),
                        )
                    } else if !mod_prefix.is_empty() {
                        (
                            Some(mod_prefix.clone()),
                            format!("{mod_prefix}::{name}"),
                            None,
                        )
                    } else {
                        (None, name.to_string(), None)
                    };
                    symbols.push(SymbolSpan {
                        kind,
                        name: name.to_string(),
                        qualified_name,
                        parent,
                        signature,
                        is_public,
                        attr_start_byte: attr_start,
                        item_start_byte: item_start,
                        end_byte,
                        start_line: lines.line_of_byte(attr_start),
                        decl_line: lines.line_of_byte(item_start),
                        end_line: lines.end_line_of_span(attr_start, end_byte),
                    });
                    trait_collision_meta.push(trait_opt);
                    pending_attr_start = None;
                    i = end_byte;
                    continue;
                }
            }

            if let Some((_, next)) = read_ident(source, i) {
                i = next;
            } else {
                i += 1;
            }
            pending_attr_start = None;
            continue;
        }

        if b == b';' {
            pending_attr_start = None;
        }
        i += 1;
    }

    let mut counts = HashMap::<String, usize>::new();
    for s in &symbols {
        if s.kind != "impl" {
            *counts.entry(s.qualified_name.clone()).or_insert(0) += 1;
        }
    }
    for (sym, trait_opt) in symbols.iter_mut().zip(trait_collision_meta) {
        if sym.kind != "impl"
            && counts.get(&sym.qualified_name).copied().unwrap_or(0) > 1
            && let Some(parent) = sym.parent.as_ref()
        {
            if let Some(tr) = trait_opt {
                sym.qualified_name = format!("({tr} as {parent})::{}", sym.name);
            } else if matches!(sym.kind, "fn" | "const" | "type") {
                sym.qualified_name = format!("(inherent {parent})::{}", sym.name);
            }
        }
    }

    symbols
}

// ============================================================================
// CUDA / C / C++ extractor
// ============================================================================

#[derive(Clone, Debug)]
struct CppScope {
    name: String,
    is_type: bool,
    is_public_default: bool,
    enter_depth: usize,
}

fn skip_cpp_preprocessor(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return i + 1;
        }
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_cpp_token(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        return Some(skip_line_comment(bytes, i + 2));
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(skip_block_comment(bytes, i, false));
    }
    if b == b'"' {
        return Some(skip_c_string(bytes, i, b'"'));
    }
    if b == b'\'' {
        return Some(skip_c_string(bytes, i, b'\''));
    }
    None
}

fn skip_cpp_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut i = start;
    let mut depth = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_cpp_token(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn extract_cudacpp_symbols(source: &str, lines: &LineIndex) -> Vec<SymbolSpan> {
    let bytes = source.as_bytes();
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    let mut scopes: Vec<CppScope> = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    let mut stmt_start: Option<usize> = None;
    let mut pending_attr_start: Option<usize> = None;

    while i < bytes.len() {
        if let Some(next) = skip_cpp_token(bytes, i) {
            i = next;
            continue;
        }
        let b = bytes[i];
        if b == b'#' {
            let ls = lines.line_start_of(i);
            if source[ls..i].bytes().all(|c| c == b' ' || c == b'\t') {
                i = skip_cpp_preprocessor(bytes, i);
                stmt_start = None;
                continue;
            }
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        if b == b'}' {
            if let Some(top) = scopes.last()
                && brace_depth == top.enter_depth
            {
                scopes.pop();
            }
            brace_depth = brace_depth.saturating_sub(1);
            stmt_start = None;
            pending_attr_start = None;
            i += 1;
            continue;
        }
        if b == b';' {
            stmt_start = None;
            pending_attr_start = None;
            i += 1;
            continue;
        }

        let at_decl_depth =
            brace_depth == 0 || scopes.last().is_some_and(|s| brace_depth == s.enter_depth);
        if !at_decl_depth {
            if b == b'{' {
                brace_depth += 1;
            }
            i += 1;
            continue;
        }

        if let Some(scope) = scopes.last_mut()
            && scope.is_type
            && brace_depth == scope.enter_depth
            && let Some((w, next_w)) = read_ident(source, i)
            && matches!(w, "public" | "private" | "protected")
        {
            let after = skip_ws(bytes, next_w);
            if bytes.get(after) == Some(&b':') {
                scope.is_public_default = w == "public";
                stmt_start = None;
                pending_attr_start = None;
                i = after + 1;
                continue;
            }
        }

        if stmt_start.is_none() {
            stmt_start = Some(i);
        }

        if let Some((w, next_w)) = read_ident(source, i)
            && w == "template"
        {
            if pending_attr_start.is_none() {
                pending_attr_start = Some(lines.line_start_of(i));
            }
            let after = skip_ws(bytes, next_w);
            if bytes.get(after) == Some(&b'<') {
                i = skip_cpp_balanced(bytes, after, b'<', b'>');
                stmt_start = None;
                continue;
            }
        }

        if let Some((w, next_w)) = read_ident(source, i)
            && matches!(w, "struct" | "class" | "enum" | "namespace")
        {
            let item_start = i;
            let attr_start = pending_attr_start.unwrap_or(lines.line_start_of(item_start));
            let mut name_pos = skip_ws(bytes, next_w);
            if w == "enum"
                && let Some((kw, next_kw)) = read_ident(source, name_pos)
                && (kw == "class" || kw == "struct")
            {
                name_pos = skip_ws(bytes, next_kw);
            }
            if let Some((name, after_name)) = read_ident(source, name_pos) {
                let mut k = after_name;
                let mut found_brace = None;
                let mut found_semi = None;
                while k < bytes.len() {
                    if let Some(next) = skip_cpp_token(bytes, k) {
                        k = next;
                        continue;
                    }
                    match bytes[k] {
                        b'{' => {
                            found_brace = Some(k);
                            break;
                        }
                        b';' => {
                            found_semi = Some(k);
                            break;
                        }
                        b'(' => break,
                        _ => k += 1,
                    }
                }
                if let Some(brace_pos) = found_brace {
                    let close_end = skip_cpp_balanced(bytes, brace_pos, b'{', b'}');
                    let after_close = skip_ws(bytes, close_end);
                    let end_byte = if bytes.get(after_close) == Some(&b';') {
                        after_close + 1
                    } else {
                        close_end
                    };
                    let signature =
                        normalize_signature(&source[item_start..brace_pos], MAX_SIGNATURE_CHARS);
                    let parent = scopes.last().filter(|s| s.is_type).map(|s| s.name.clone());
                    let qn = match &parent {
                        Some(p) => format!("{p}::{name}"),
                        None => name.to_string(),
                    };
                    let is_public = scopes.last().is_none_or(|s| s.is_public_default);
                    let kind = match w {
                        "struct" => "struct",
                        "class" => "class",
                        "enum" => "enum",
                        "namespace" => "namespace",
                        _ => "type",
                    };
                    symbols.push(SymbolSpan {
                        kind,
                        name: name.to_string(),
                        qualified_name: qn,
                        parent,
                        signature,
                        is_public,
                        attr_start_byte: attr_start,
                        item_start_byte: item_start,
                        end_byte,
                        start_line: lines.line_of_byte(attr_start),
                        decl_line: lines.line_of_byte(item_start),
                        end_line: lines.end_line_of_span(attr_start, end_byte),
                    });

                    if matches!(w, "struct" | "class" | "namespace") {
                        scopes.push(CppScope {
                            name: name.to_string(),
                            is_type: w != "namespace",
                            is_public_default: w != "class",
                            enter_depth: brace_depth + 1,
                        });
                        brace_depth += 1;
                        stmt_start = None;
                        pending_attr_start = None;
                        i = brace_pos + 1;
                        continue;
                    }
                    stmt_start = None;
                    pending_attr_start = None;
                    i = end_byte;
                    continue;
                }
                if let Some(semi) = found_semi {
                    stmt_start = None;
                    pending_attr_start = None;
                    i = semi + 1;
                    continue;
                }
            }
        }

        if b == b'('
            && let Some(st) = stmt_start
        {
            let close_paren = skip_cpp_balanced(bytes, i, b'(', b')');
            let mut k = skip_ws(bytes, close_paren);
            while k < bytes.len() {
                if let Some(next) = skip_cpp_token(bytes, k) {
                    k = next;
                    continue;
                }
                if bytes[k] == b'{' || bytes[k] == b';' || bytes[k] == b'=' {
                    break;
                }
                k += 1;
            }
            if bytes.get(k) == Some(&b'{') {
                let raw_prefix = source[st..i].trim();
                let is_kernel = raw_prefix.contains("__global__");
                let has_static = has_word(raw_prefix, "static");
                if let Some((parent_opt, fn_name)) = extract_cpp_fn_name(raw_prefix)
                    && !matches!(
                        fn_name.as_str(),
                        "if" | "for" | "while" | "switch" | "catch" | "return" | "sizeof"
                    )
                {
                    let end_byte = skip_cpp_balanced(bytes, k, b'{', b'}');
                    let attr_start = pending_attr_start.unwrap_or(lines.line_start_of(st));
                    let sig_raw = &source[st..k];
                    let signature = normalize_signature(sig_raw, MAX_SIGNATURE_CHARS);
                    let parent = parent_opt
                        .or_else(|| scopes.last().filter(|s| s.is_type).map(|s| s.name.clone()));
                    let qn = match &parent {
                        Some(p) => format!("{p}::{fn_name}"),
                        None => fn_name.clone(),
                    };
                    let is_public = if let Some(scope) = scopes.last().filter(|s| s.is_type) {
                        scope.is_public_default
                    } else {
                        !has_static
                    };
                    symbols.push(SymbolSpan {
                        kind: if is_kernel { "kernel" } else { "fn" },
                        name: fn_name,
                        qualified_name: qn,
                        parent,
                        signature,
                        is_public,
                        attr_start_byte: attr_start,
                        item_start_byte: st,
                        end_byte,
                        start_line: lines.line_of_byte(attr_start),
                        decl_line: lines.line_of_byte(st),
                        end_line: lines.end_line_of_span(attr_start, end_byte),
                    });
                    stmt_start = None;
                    pending_attr_start = None;
                    i = end_byte;
                    continue;
                }
                brace_depth += 1;
                stmt_start = None;
                pending_attr_start = None;
                i = k + 1;
                continue;
            }
            i = close_paren;
            continue;
        }

        if b == b'{' {
            brace_depth += 1;
            stmt_start = None;
            pending_attr_start = None;
            i += 1;
            continue;
        }

        i += 1;
    }

    symbols
}

fn has_word(haystack: &str, word: &str) -> bool {
    find_ident_token(haystack, word).is_some()
}

fn extract_cpp_fn_name(prefix: &str) -> Option<(Option<String>, String)> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_ident_continue(bytes[start - 1]) {
        start -= 1;
    }
    if start == end {
        return None;
    }
    let fn_name = trimmed[start..end].to_string();
    let before = trimmed[..start].trim_end();
    if let Some(before_colons) = before.strip_suffix("::") {
        let cb = before_colons.trim_end().as_bytes();
        let mut cend = cb.len();
        while cend > 0 && cb[cend - 1].is_ascii_whitespace() {
            cend -= 1;
        }
        let mut cstart = cend;
        while cstart > 0 && is_ident_continue(cb[cstart - 1]) {
            cstart -= 1;
        }
        if cstart < cend {
            let parent = String::from_utf8_lossy(&cb[cstart..cend]).to_string();
            return Some((Some(parent), fn_name));
        }
    }
    Some((None, fn_name))
}

// ============================================================================
// TypeScript / JavaScript extractor
// ============================================================================

fn skip_ts_template(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            b'`' => return i + 1,
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                i = skip_ts_balanced(bytes, i + 1, b'{', b'}');
            }
            _ => i += 1,
        }
    }
    bytes.len()
}

fn skip_ts_token(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        return Some(skip_line_comment(bytes, i + 2));
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(skip_block_comment(bytes, i, false));
    }
    if b == b'"' {
        return Some(skip_c_string(bytes, i, b'"'));
    }
    if b == b'\'' {
        return Some(skip_c_string(bytes, i, b'\''));
    }
    if b == b'`' {
        return Some(skip_ts_template(bytes, i));
    }
    None
}

fn skip_ts_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut i = start;
    let mut depth = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_ts_token(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn find_ts_stmt_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_ts_token(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => {
                brace = brace.saturating_sub(1);
                if brace == 0 && paren == 0 && bracket == 0 {
                    return i + 1;
                }
            }
            b';' if paren == 0 && bracket == 0 && brace == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

fn extract_typescript_symbols(source: &str, lines: &LineIndex) -> Vec<SymbolSpan> {
    let bytes = source.as_bytes();
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    let mut brace_depth = 0usize;
    let mut active_class: Option<(String, usize)> = None;
    let mut pending_attr_start: Option<usize> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(next) = skip_ts_token(bytes, i) {
            i = next;
            continue;
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        if b == b'@'
            && (brace_depth == 0
                || active_class
                    .as_ref()
                    .is_some_and(|(_, d)| brace_depth == *d))
        {
            if pending_attr_start.is_none() {
                pending_attr_start = Some(lines.line_start_of(i));
            }
            i += 1;
            while i < bytes.len() && (is_ident_continue(bytes[i]) || bytes[i] == b'.') {
                i += 1;
            }
            let after = skip_ws(bytes, i);
            if bytes.get(after) == Some(&b'(') {
                i = skip_ts_balanced(bytes, after, b'(', b')');
            }
            continue;
        }

        if b == b'{' {
            brace_depth += 1;
            pending_attr_start = None;
            i += 1;
            continue;
        }
        if b == b'}' {
            if active_class
                .as_ref()
                .is_some_and(|(_, d)| brace_depth == *d)
            {
                active_class = None;
            }
            brace_depth = brace_depth.saturating_sub(1);
            pending_attr_start = None;
            i += 1;
            continue;
        }

        if let Some((ref class_name, class_depth)) = active_class
            && brace_depth == class_depth
            && is_ident_start(b)
        {
            let item_start = i;
            let attr_start = pending_attr_start.unwrap_or(lines.line_start_of(item_start));
            let mut j = i;
            let mut is_public = true;
            let mut method_name: Option<(String, usize)> = None;
            while let Some((word, next)) = read_ident(source, j) {
                match word {
                    "public" | "static" | "readonly" | "abstract" | "override" | "async"
                    | "get" | "set" => {
                        j = skip_ws(bytes, next);
                    }
                    "private" | "protected" => {
                        is_public = false;
                        j = skip_ws(bytes, next);
                    }
                    "if" | "for" | "while" | "switch" | "catch" | "return" => {
                        break;
                    }
                    _ => {
                        method_name = Some((word.to_string(), next));
                        break;
                    }
                }
            }
            if let Some((name, after_name)) = method_name {
                let mut k = skip_ws(bytes, after_name);
                if bytes.get(k) == Some(&b'<') {
                    k = skip_ts_balanced(bytes, k, b'<', b'>');
                    k = skip_ws(bytes, k);
                }
                if bytes.get(k) == Some(&b'(') {
                    let close_paren = skip_ts_balanced(bytes, k, b'(', b')');
                    let mut m = close_paren;
                    while m < bytes.len() {
                        if let Some(next) = skip_ts_token(bytes, m) {
                            m = next;
                            continue;
                        }
                        if bytes[m] == b'{' || bytes[m] == b';' {
                            break;
                        }
                        m += 1;
                    }
                    if bytes.get(m) == Some(&b'{') {
                        let end_byte = skip_ts_balanced(bytes, m, b'{', b'}');
                        let signature =
                            normalize_signature(&source[item_start..m], MAX_SIGNATURE_CHARS);
                        symbols.push(SymbolSpan {
                            kind: "fn",
                            name: name.clone(),
                            qualified_name: format!("{class_name}::{name}"),
                            parent: Some(class_name.clone()),
                            signature,
                            is_public: is_public && !name.starts_with('_'),
                            attr_start_byte: attr_start,
                            item_start_byte: item_start,
                            end_byte,
                            start_line: lines.line_of_byte(attr_start),
                            decl_line: lines.line_of_byte(item_start),
                            end_line: lines.end_line_of_span(attr_start, end_byte),
                        });
                        pending_attr_start = None;
                        i = end_byte;
                        continue;
                    }
                }
            }
            pending_attr_start = None;
            if let Some((_, next)) = read_ident(source, i) {
                i = next;
            } else {
                i += 1;
            }
            continue;
        }

        if brace_depth == 0 && is_ident_start(b) {
            let item_start = i;
            let attr_start = pending_attr_start.unwrap_or(lines.line_start_of(item_start));
            let mut j = i;
            let mut is_public = false;
            let mut matched_kind: Option<(&'static str, usize)> = None;

            while let Some((word, next)) = read_ident(source, j) {
                match word {
                    "export" => {
                        is_public = true;
                        j = skip_ws(bytes, next);
                    }
                    "default" | "declare" | "abstract" | "async" => {
                        j = skip_ws(bytes, next);
                    }
                    "function" => {
                        let mut k = skip_ws(bytes, next);
                        if bytes.get(k) == Some(&b'*') {
                            k = skip_ws(bytes, k + 1);
                        }
                        matched_kind = Some(("fn", k));
                        break;
                    }
                    "class" => {
                        matched_kind = Some(("class", skip_ws(bytes, next)));
                        break;
                    }
                    "interface" => {
                        matched_kind = Some(("interface", skip_ws(bytes, next)));
                        break;
                    }
                    "type" => {
                        matched_kind = Some(("type", skip_ws(bytes, next)));
                        break;
                    }
                    "enum" => {
                        matched_kind = Some(("enum", skip_ws(bytes, next)));
                        break;
                    }
                    "const" | "let" | "var" => {
                        let la = skip_ws(bytes, next);
                        if let Some((la_w, la_next)) = read_ident(source, la) {
                            if word == "const" && la_w == "enum" {
                                matched_kind = Some(("enum", skip_ws(bytes, la_next)));
                            } else {
                                matched_kind = Some(("const_arrow", la));
                            }
                        }
                        break;
                    }
                    _ => break,
                }
            }

            if let Some((kind, name_pos)) = matched_kind
                && let Some((name, after_name)) = read_ident(source, name_pos)
            {
                if kind == "const_arrow" {
                    let mut k = after_name;
                    let mut eq_pos = None;
                    while k < bytes.len() && bytes[k] != b';' && bytes[k] != b'\n' {
                        if let Some(next) = skip_ts_token(bytes, k) {
                            k = next;
                            continue;
                        }
                        if bytes[k] == b'=' && bytes.get(k + 1) != Some(&b'>') {
                            eq_pos = Some(k + 1);
                            break;
                        }
                        k += 1;
                    }
                    if let Some(rhs) = eq_pos {
                        let end_byte = find_ts_stmt_end(bytes, rhs);
                        let rhs_slice = &source[rhs..end_byte];
                        if rhs_slice.contains("=>")
                            || rhs_slice.trim_start().starts_with("function")
                        {
                            let sig_end = rhs_slice
                                .find("=>")
                                .map(|p| rhs + p + 2)
                                .unwrap_or(end_byte);
                            let signature = normalize_signature(
                                &source[item_start..sig_end],
                                MAX_SIGNATURE_CHARS,
                            );
                            symbols.push(SymbolSpan {
                                kind: "fn",
                                name: name.to_string(),
                                qualified_name: name.to_string(),
                                parent: None,
                                signature,
                                is_public,
                                attr_start_byte: attr_start,
                                item_start_byte: item_start,
                                end_byte,
                                start_line: lines.line_of_byte(attr_start),
                                decl_line: lines.line_of_byte(item_start),
                                end_line: lines.end_line_of_span(attr_start, end_byte),
                            });
                            pending_attr_start = None;
                            i = end_byte;
                            continue;
                        }
                    }
                } else if kind == "type" {
                    let end_byte = find_ts_stmt_end(bytes, after_name);
                    let signature =
                        normalize_signature(&source[item_start..end_byte], MAX_SIGNATURE_CHARS);
                    symbols.push(SymbolSpan {
                        kind: "type",
                        name: name.to_string(),
                        qualified_name: name.to_string(),
                        parent: None,
                        signature,
                        is_public,
                        attr_start_byte: attr_start,
                        item_start_byte: item_start,
                        end_byte,
                        start_line: lines.line_of_byte(attr_start),
                        decl_line: lines.line_of_byte(item_start),
                        end_line: lines.end_line_of_span(attr_start, end_byte),
                    });
                    pending_attr_start = None;
                    i = end_byte;
                    continue;
                } else {
                    let mut k = after_name;
                    while k < bytes.len() {
                        if let Some(next) = skip_ts_token(bytes, k) {
                            k = next;
                            continue;
                        }
                        if bytes[k] == b'{' || bytes[k] == b';' {
                            break;
                        }
                        k += 1;
                    }
                    let (sig_end, end_byte) = if bytes.get(k) == Some(&b'{') {
                        (k, skip_ts_balanced(bytes, k, b'{', b'}'))
                    } else if bytes.get(k) == Some(&b';') {
                        (k, k + 1)
                    } else {
                        (k, k)
                    };
                    let signature =
                        normalize_signature(&source[item_start..sig_end], MAX_SIGNATURE_CHARS);
                    symbols.push(SymbolSpan {
                        kind,
                        name: name.to_string(),
                        qualified_name: name.to_string(),
                        parent: None,
                        signature,
                        is_public,
                        attr_start_byte: attr_start,
                        item_start_byte: item_start,
                        end_byte,
                        start_line: lines.line_of_byte(attr_start),
                        decl_line: lines.line_of_byte(item_start),
                        end_line: lines.end_line_of_span(attr_start, end_byte),
                    });
                    if kind == "class" && bytes.get(k) == Some(&b'{') {
                        active_class = Some((name.to_string(), brace_depth + 1));
                        brace_depth += 1;
                        pending_attr_start = None;
                        i = k + 1;
                        continue;
                    }
                    pending_attr_start = None;
                    i = end_byte;
                    continue;
                }
            }

            pending_attr_start = None;
            if let Some((_, next)) = read_ident(source, i) {
                i = next;
            } else {
                i += 1;
            }
            continue;
        }

        i += 1;
    }

    symbols
}

// ============================================================================
// Python extractor
// ============================================================================

struct PyFrame {
    sym_idx: usize,
    indent: usize,
    is_class: bool,
    class_name: String,
    last_body_end: usize,
}

fn measure_indent(line: &str) -> usize {
    let mut indent = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => indent += 1,
            b'\t' => indent += 4,
            _ => break,
        }
    }
    indent
}

fn scan_py_triple_quotes_in_line(bytes: &[u8], start: usize, end: usize, active: &mut Option<u8>) {
    let mut i = start;
    while i < end {
        if let Some(q) = *active {
            if bytes[i] == b'\\' {
                i = (i + 2).min(end);
                continue;
            }
            if i + 2 < end && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                *active = None;
                i += 3;
                continue;
            }
            i += 1;
        } else {
            let b = bytes[i];
            if b == b'#' {
                break;
            }
            if (b == b'"' || b == b'\'') && i + 2 < end && bytes[i + 1] == b && bytes[i + 2] == b {
                *active = Some(b);
                i += 3;
                continue;
            }
            if b == b'"' || b == b'\'' {
                i += 1;
                while i < end {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(end);
                    } else if bytes[i] == b {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            i += 1;
        }
    }
}

fn extract_python_symbols(source: &str, lines: &LineIndex) -> Vec<SymbolSpan> {
    let bytes = source.as_bytes();
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    let mut stack: Vec<PyFrame> = Vec::new();
    let mut pending_attr: Option<(usize, usize)> = None;
    let mut in_triple: Option<u8> = None;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let line_start = pos;
        let mut line_end = pos;
        while line_end < bytes.len() && bytes[line_end] != b'\n' {
            line_end += 1;
        }
        let next_pos = if line_end < bytes.len() {
            line_end + 1
        } else {
            line_end
        };
        let raw_line = &source[line_start..line_end];

        if in_triple.is_some() {
            scan_py_triple_quotes_in_line(bytes, line_start, line_end, &mut in_triple);
            for frame in &mut stack {
                frame.last_body_end = line_end;
            }
            pos = next_pos;
            continue;
        }

        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            pos = next_pos;
            continue;
        }

        let indent = measure_indent(raw_line);

        // Close any frames whose indent >= current non-empty line's indent
        // (unless we are reading a decorator at the same indent, which still closes prior sibling).
        while let Some(top) = stack.last() {
            if indent <= top.indent {
                let finished = stack.pop().unwrap();
                let sym = &mut symbols[finished.sym_idx];
                sym.end_byte = finished.last_body_end.max(sym.end_byte);
                sym.end_line = lines.end_line_of_span(sym.attr_start_byte, sym.end_byte);
            } else {
                break;
            }
        }

        for frame in &mut stack {
            frame.last_body_end = line_end;
        }

        if trimmed.starts_with('@') {
            match pending_attr {
                Some((p_ind, _)) if p_ind == indent => {}
                _ => pending_attr = Some((indent, line_start)),
            }
            // Advance across multiline `@decorator(\n  arg=1\n)` arguments if needed
            let mut dec_end = line_end;
            let mut dec_next = next_pos;
            let mut p_bal = 0isize;
            let mut sp = line_start + (raw_line.len() - raw_line.trim_start().len());
            while sp < bytes.len() {
                let b = bytes[sp];
                if b == b'#' {
                    while sp < bytes.len() && bytes[sp] != b'\n' {
                        sp += 1;
                    }
                    continue;
                }
                if b == b'(' || b == b'[' || b == b'{' {
                    p_bal += 1;
                } else if b == b')' || b == b']' || b == b'}' {
                    p_bal -= 1;
                } else if b == b'\n' && p_bal <= 0 {
                    dec_end = sp;
                    dec_next = sp + 1;
                    break;
                }
                sp += 1;
                if sp == bytes.len() {
                    dec_end = sp;
                    dec_next = sp;
                }
            }
            for frame in &mut stack {
                frame.last_body_end = dec_end;
            }
            scan_py_triple_quotes_in_line(bytes, line_start, dec_end, &mut in_triple);
            pos = dec_next;
            continue;
        }

        let parent_class = if stack.is_empty() && indent == 0 {
            None
        } else if !stack.is_empty()
            && stack.iter().all(|f| f.is_class)
            && indent > stack.last().unwrap().indent
        {
            Some(
                stack
                    .iter()
                    .map(|f| f.class_name.as_str())
                    .collect::<Vec<_>>()
                    .join("::"),
            )
        } else {
            pending_attr = None;
            scan_py_triple_quotes_in_line(bytes, line_start, line_end, &mut in_triple);
            pos = next_pos;
            continue;
        };

        let decl_offset_in_line = raw_line.len() - raw_line.trim_start().len();
        let item_start = line_start + decl_offset_in_line;

        let (kind_opt, kw_rest) = if let Some(r) = trimmed.strip_prefix("async def ") {
            (Some("fn"), r)
        } else if let Some(r) = trimmed.strip_prefix("def ") {
            (Some("fn"), r)
        } else if let Some(r) = trimmed.strip_prefix("class ") {
            (Some("class"), r)
        } else {
            (None, "")
        };

        if let Some(kind) = kind_opt
            && let Some((name, _)) = read_ident(kw_rest.trim_start(), 0)
        {
            let attr_start = match pending_attr {
                Some((p_ind, a_byte)) if p_ind == indent => a_byte,
                _ => line_start,
            };
            pending_attr = None;

            // Advance across multiline `( ... ):` signature if needed
            let mut sig_end_line_end = line_end;
            let mut sig_next_pos = next_pos;
            let mut paren_balance = 0isize;
            let mut scan_p = item_start;
            let mut found_colon = false;
            while scan_p < bytes.len() {
                let b = bytes[scan_p];
                if b == b'#' {
                    while scan_p < bytes.len() && bytes[scan_p] != b'\n' {
                        scan_p += 1;
                    }
                    continue;
                }
                if b == b'(' || b == b'[' {
                    paren_balance += 1;
                } else if b == b')' || b == b']' {
                    paren_balance -= 1;
                } else if b == b':' && paren_balance <= 0 {
                    found_colon = true;
                    let mut le = scan_p;
                    while le < bytes.len() && bytes[le] != b'\n' {
                        le += 1;
                    }
                    sig_end_line_end = le;
                    sig_next_pos = if le < bytes.len() { le + 1 } else { le };
                    break;
                } else if b == b'\n' && paren_balance <= 0 {
                    break;
                }
                scan_p += 1;
            }
            let sig_end_byte = if found_colon {
                scan_p
            } else {
                sig_end_line_end
            };
            let signature =
                normalize_signature(&source[item_start..sig_end_byte], MAX_SIGNATURE_CHARS);
            let qn = match &parent_class {
                Some(cls) => format!("{cls}::{name}"),
                None => name.to_string(),
            };
            let is_public =
                !name.starts_with('_') || (name.starts_with("__") && name.ends_with("__"));
            let sym_idx = symbols.len();
            symbols.push(SymbolSpan {
                kind,
                name: name.to_string(),
                qualified_name: qn,
                parent: parent_class,
                signature,
                is_public,
                attr_start_byte: attr_start,
                item_start_byte: item_start,
                end_byte: sig_end_line_end,
                start_line: lines.line_of_byte(attr_start),
                decl_line: lines.line_of_byte(item_start),
                end_line: lines.end_line_of_span(attr_start, sig_end_line_end),
            });
            for frame in &mut stack {
                frame.last_body_end = sig_end_line_end;
            }
            stack.push(PyFrame {
                sym_idx,
                indent,
                is_class: kind == "class",
                class_name: name.to_string(),
                last_body_end: sig_end_line_end,
            });
            scan_py_triple_quotes_in_line(bytes, line_start, sig_end_line_end, &mut in_triple);
            pos = sig_next_pos;
            continue;
        }

        pending_attr = None;
        scan_py_triple_quotes_in_line(bytes, line_start, line_end, &mut in_triple);
        pos = next_pos;
    }

    while let Some(finished) = stack.pop() {
        let sym = &mut symbols[finished.sym_idx];
        sym.end_byte = finished.last_body_end.max(sym.end_byte);
        sym.end_line = lines.end_line_of_span(sym.attr_start_byte, sym.end_byte);
    }

    symbols
}
