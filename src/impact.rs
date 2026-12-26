#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{Config, MAX_READ_BYTES};
use crate::crypto::sha256_hex_short;
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError};
use crate::symbols::{
    SourceLang, SymbolSpan, detect_source_lang, extract_symbols, find_matching_symbol,
};
use crate::tools::{
    ResolvedTarget, collect_workspace_files, matches_file_pattern, resolve_config_real_path,
    resolve_config_target,
};

const MAX_TARGETS: usize = 16;
const MAX_SCAN_FILES: usize = 4_000;
const DEFAULT_HOPS: usize = 1;
const MAX_HOPS: usize = 2;
const DEFAULT_MAX_HITS_PER_SYMBOL: usize = 40;
const MAX_HITS_PER_SYMBOL: usize = 200;
const MAX_HOP2_SEEDS: usize = 16;
const MAX_LINE_PREVIEW_CHARS: usize = 160;
const MAX_COMMENT_MENTIONS_SHOWN: usize = 8;

/// Returns the MCP tool definition schema for `impact_check`.
pub(crate) fn impact_check_tool_def() -> JsonValue {
    let target_props = JsonValue::object(vec![
        (
            "path",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "description",
                    JsonValue::str("Relative path to the file defining the target symbol."),
                ),
            ]),
        ),
        (
            "symbol",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "description",
                    JsonValue::str(
                        "Symbol name to analyze (e.g., 'resolve_gpu_job_plan', 'TaskManager::new', or comma-separated 'alpha, beta').",
                    ),
                ),
            ]),
        ),
        (
            "proposed_signature",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "description",
                    JsonValue::str(
                        "Optional planned signature after modification for Current vs Proposed diff and arity warning.",
                    ),
                ),
            ]),
        ),
    ]);

    let target_item = JsonValue::object(vec![
        ("type", JsonValue::str("object")),
        ("additionalProperties", JsonValue::Bool(false)),
        (
            "required",
            JsonValue::Array(vec![JsonValue::str("path"), JsonValue::str("symbol")]),
        ),
        ("properties", target_props),
    ]);

    let props = JsonValue::object(vec![
        (
            "targets",
            JsonValue::object(vec![
                ("type", JsonValue::str("array")),
                ("minItems", JsonValue::int(1)),
                ("maxItems", JsonValue::int(MAX_TARGETS as i64)),
                ("items", target_item),
                (
                    "description",
                    JsonValue::str(
                        "Symbols whose blast radius should be checked (1 to 16 entries).",
                    ),
                ),
            ]),
        ),
        (
            "scope_path",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                ("default", JsonValue::str(".")),
                (
                    "description",
                    JsonValue::str(
                        "Optional directory or mount path to restrict the scan. When omitted or '.', auto-scopes to each target's Git repository root (or mount root).",
                    ),
                ),
            ]),
        ),
        (
            "glob",
            JsonValue::object(vec![
                ("type", JsonValue::str("string")),
                (
                    "description",
                    JsonValue::str("Optional glob filter for scanned files (e.g., '*.rs')."),
                ),
            ]),
        ),
        (
            "hops",
            JsonValue::object(vec![
                ("type", JsonValue::str("integer")),
                ("default", JsonValue::int(DEFAULT_HOPS as i64)),
                ("minimum", JsonValue::int(1)),
                ("maximum", JsonValue::int(MAX_HOPS as i64)),
                (
                    "description",
                    JsonValue::str(
                        "Transitive caller tracking depth: 1 (direct callers/refs) or 2 (callers of callers).",
                    ),
                ),
            ]),
        ),
        (
            "max_hits_per_symbol",
            JsonValue::object(vec![
                ("type", JsonValue::str("integer")),
                (
                    "default",
                    JsonValue::int(DEFAULT_MAX_HITS_PER_SYMBOL as i64),
                ),
                ("minimum", JsonValue::int(1)),
                ("maximum", JsonValue::int(MAX_HITS_PER_SYMBOL as i64)),
                (
                    "description",
                    JsonValue::str("Maximum number of reference hits collected per symbol."),
                ),
            ]),
        ),
        (
            "budget_tokens",
            JsonValue::object(vec![
                ("type", JsonValue::str("integer")),
                ("minimum", JsonValue::int(1)),
                (
                    "description",
                    JsonValue::str(
                        "Optional token budget cap for the rendered blast-radius report.",
                    ),
                ),
            ]),
        ),
        (
            "invariants",
            JsonValue::object(vec![
                ("type", JsonValue::str("array")),
                (
                    "maxItems",
                    JsonValue::int(crate::unsat::MAX_USER_CONSTRAINTS as i64),
                ),
                (
                    "items",
                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                ),
                (
                    "description",
                    JsonValue::str(
                        "Optional pre-wave integer/interval/difference-logic invariants (e.g., 'RING_BYTES in 64..=4096', 'HEAD + 8 <= TAIL', 'BATCH <= MAX_BATCH') verified against workspace constants and what_if overrides.",
                    ),
                ),
            ]),
        ),
        (
            "what_if",
            JsonValue::object(vec![
                ("type", JsonValue::str("array")),
                (
                    "maxItems",
                    JsonValue::int(crate::unsat::MAX_USER_CONSTRAINTS as i64),
                ),
                (
                    "items",
                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                ),
                (
                    "description",
                    JsonValue::str(
                        "Optional counterfactual constant overrides or interval assumptions (e.g., 'MAX_BATCH == 128', 'RING_BYTES == 8192') substituted before checking invariants.",
                    ),
                ),
            ]),
        ),
    ]);

    JsonValue::object(vec![
        ("name", JsonValue::str("impact_check")),
        (
            "description",
            JsonValue::str(
                "Compute 1-2 hop blast radius for one or more symbols before making breaking edits. Classifies direct calls/type refs, imports, test callers, and comment mentions with enclosing symbol reverse lookup and an actionable edit checklist.",
            ),
        ),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                ("additionalProperties", JsonValue::Bool(false)),
                (
                    "required",
                    JsonValue::Array(vec![JsonValue::str("targets")]),
                ),
                ("properties", props),
            ]),
        ),
    ])
}

#[derive(Debug)]
struct TargetSpec {
    path: String,
    symbols: Vec<String>,
    proposed_signature: Option<String>,
}

#[derive(Debug)]
struct ImpactArgs {
    targets: Vec<TargetSpec>,
    scope_path: String,
    glob: Option<String>,
    hops: usize,
    max_hits_per_symbol: usize,
    budget_tokens: Option<usize>,
    invariants: Vec<crate::unsat::ConstraintAtom>,
    what_if: Vec<crate::unsat::ConstraintAtom>,
}

#[derive(Debug, Clone)]
struct ResolvedTargetDef {
    rel_path: String,
    abs_path: PathBuf,
    query: String,
    proposed_signature: Option<String>,
    qualified_name: String,
    leaf_name: String,
    kind: &'static str,
    signature: String,
    span_lines: Option<(usize, usize)>,
    decl_line: Option<usize>,
    found_definition: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefCategory {
    DirectCall,
    Import,
    TestCall,
    Comment,
}

#[derive(Debug, Clone)]
struct RefHit {
    rel_path: String,
    line_no: usize,
    preview: String,
    enclosing_label: String,
    enclosing_leaf: Option<String>,
    enclosing_kind: Option<&'static str>,
    enclosing_key: String,
    category: RefCategory,
}

#[derive(Debug)]
struct FileCacheEntry {
    rel_path: String,
    sha_short: String,
    lang: SourceLang,
    content: String,
    symbols: Option<Vec<SymbolSpan>>,
}

#[derive(Debug, Default)]
struct ChecklistEntry {
    sha_short: String,
    symbols: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct Hop2Seed {
    leaf: String,
    source_rel_path: String,
    source_line: usize,
    source_enclosing: String,
}

/// Executes the `impact_check` MCP tool with cancellation support.
pub(crate) fn tool_impact_check_ctx(
    args: &JsonValue,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    check_cancelled(ctx)?;

    let parsed = parse_args(args)?;
    let mut cache: HashMap<PathBuf, FileCacheEntry> = HashMap::new();
    let mut resolved_targets: Vec<ResolvedTargetDef> = Vec::new();
    let mut target_scope_roots: BTreeMap<PathBuf, String> = BTreeMap::new();

    // Step 1: Resolve target files and locate symbol definitions.
    for spec in &parsed.targets {
        check_cancelled(ctx)?;

        let target = resolve_config_target(config, &spec.path, true).map_err(ToolError::Message)?;
        let abs_path =
            resolve_config_real_path(config, &spec.path, true).map_err(ToolError::Message)?;
        let display_path = target_display_path(&target, &spec.path);

        let entry = load_file_into_cache(&mut cache, &abs_path, &display_path)?;
        let symbols_ref = ensure_symbols_extracted(entry);

        if parsed.scope_path == "." || parsed.scope_path.is_empty() {
            let scope_root = auto_scope_root_for_target(&abs_path, &target, &spec.path);
            let scope_label = derive_scope_label(&scope_root, &abs_path, &display_path);
            target_scope_roots.entry(scope_root).or_insert(scope_label);
        }

        for sym_query in &spec.symbols {
            let matched = find_matching_symbol(symbols_ref, sym_query).ok();
            let leaf = leaf_ident(
                matched
                    .map(|s| s.name.as_str())
                    .unwrap_or(sym_query.as_str()),
            )
            .to_string();

            let def = if let Some(span) = matched {
                ResolvedTargetDef {
                    rel_path: display_path.clone(),
                    abs_path: abs_path.clone(),
                    query: sym_query.clone(),
                    proposed_signature: spec.proposed_signature.clone(),
                    qualified_name: span.qualified_name.clone(),
                    leaf_name: leaf,
                    kind: span.kind,
                    signature: span.signature.trim().to_string(),
                    span_lines: Some((span.start_line, span.end_line)),
                    decl_line: Some(span.decl_line),
                    found_definition: true,
                }
            } else {
                ResolvedTargetDef {
                    rel_path: display_path.clone(),
                    abs_path: abs_path.clone(),
                    query: sym_query.clone(),
                    proposed_signature: spec.proposed_signature.clone(),
                    qualified_name: sym_query.clone(),
                    leaf_name: leaf,
                    kind: "symbol",
                    signature: String::new(),
                    span_lines: None,
                    decl_line: None,
                    found_definition: false,
                }
            };
            resolved_targets.push(def);
        }
    }

    // Step 2: Determine scan scopes and collect workspace files.
    let explicit_scope = parsed.scope_path != "." && !parsed.scope_path.is_empty();
    let scopes: Vec<(PathBuf, String)> = if explicit_scope {
        let abs = resolve_config_real_path(config, &parsed.scope_path, true)
            .map_err(ToolError::Message)?;
        let root_dir = if abs.is_file() {
            abs.parent().map(Path::to_path_buf).unwrap_or(abs)
        } else {
            abs
        };
        vec![(root_dir, normalize_rel_path(&parsed.scope_path))]
    } else if target_scope_roots.is_empty() {
        let abs = resolve_config_real_path(config, ".", true).map_err(ToolError::Message)?;
        vec![(abs, ".".to_string())]
    } else {
        target_scope_roots.into_iter().collect()
    };

    let mut scanned_files: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_abs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut scan_truncated = false;

    for (scope_root, scope_label) in &scopes {
        check_cancelled(ctx)?;
        if scanned_files.len() >= MAX_SCAN_FILES {
            scan_truncated = true;
            break;
        }
        let remaining = MAX_SCAN_FILES - scanned_files.len();
        let mut raw_files: Vec<(String, PathBuf)> = Vec::new();
        collect_workspace_files(scope_root, scope_root, false, &mut raw_files, remaining + 1);
        if raw_files.len() > remaining {
            scan_truncated = true;
            raw_files.truncate(remaining);
        }

        for (rel_in_scope, abs_path) in raw_files {
            if !seen_abs.insert(abs_path.clone()) {
                continue;
            }
            let display_rel = if scope_label == "." || scope_label.is_empty() {
                normalize_rel_path(&rel_in_scope)
            } else {
                format!(
                    "{}/{}",
                    scope_label.trim_end_matches('/'),
                    normalize_rel_path(&rel_in_scope).trim_start_matches('/')
                )
            };
            let file_name = abs_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Some(ref glob_pat) = parsed.glob
                && !matches_file_pattern(glob_pat, &display_rel, &file_name)
                && !matches_file_pattern(glob_pat, &rel_in_scope, &file_name)
            {
                continue;
            }
            if !is_candidate_source_file(&abs_path) {
                continue;
            }
            scanned_files.push((display_rel, abs_path));
        }
    }

    // Ensure all target files themselves are present in scanned_files even if glob excluded them.
    for def in &resolved_targets {
        if seen_abs.insert(def.abs_path.clone()) {
            scanned_files.push((def.rel_path.clone(), def.abs_path.clone()));
        }
    }

    let total_files_scanned = scanned_files.len();
    let idx_snapshot = crate::index::load_or_refresh_workspace_index(
        &config.root,
        config.state_dir.as_deref(),
        &scanned_files,
    );

    // Step 3: Hop 1 scan with lazy symbol extraction per hit file.
    let mut checklist: BTreeMap<String, ChecklistEntry> = BTreeMap::new();
    for def in &resolved_targets {
        if let Some(entry) = cache.get(&def.abs_path) {
            let ce = checklist
                .entry(def.rel_path.clone())
                .or_insert_with(|| ChecklistEntry {
                    sha_short: entry.sha_short.clone(),
                    symbols: BTreeSet::new(),
                });
            ce.symbols.insert(def.qualified_name.clone());
        }
    }

    let mut hop1_results: Vec<(ResolvedTargetDef, Vec<RefHit>, bool)> = Vec::new();
    let mut hop2_seeds: Vec<Hop2Seed> = Vec::new();
    let mut seen_hop2_leaves: BTreeSet<String> = BTreeSet::new();

    for def in resolved_targets {
        check_cancelled(ctx)?;
        let target_leaf = def.leaf_name.clone();
        let (hits, hit_truncated) = scan_references_for_ident(
            &scanned_files,
            Some(&idx_snapshot),
            &target_leaf,
            Some(&def),
            parsed.max_hits_per_symbol,
            &mut cache,
            ctx,
        )?;

        for hit in &hits {
            if hit.category != RefCategory::Comment {
                let sha = cache
                    .values()
                    .find(|e| e.rel_path == hit.rel_path)
                    .map(|e| e.sha_short.clone())
                    .unwrap_or_default();
                let ce = checklist
                    .entry(hit.rel_path.clone())
                    .or_insert_with(|| ChecklistEntry {
                        sha_short: sha,
                        symbols: BTreeSet::new(),
                    });
                ce.symbols.insert(hit.enclosing_key.clone());
            }

            if parsed.hops >= 2
                && hit.category == RefCategory::DirectCall
                && hop2_seeds.len() < MAX_HOP2_SEEDS
                && let Some(ref enc_leaf) = hit.enclosing_leaf
                && enc_leaf != &target_leaf
                && !is_trivial_enclosing_kind(hit.enclosing_kind)
                && seen_hop2_leaves.insert(enc_leaf.clone())
            {
                hop2_seeds.push(Hop2Seed {
                    leaf: enc_leaf.clone(),
                    source_rel_path: hit.rel_path.clone(),
                    source_line: hit.line_no,
                    source_enclosing: hit.enclosing_label.clone(),
                });
            }
        }

        hop1_results.push((def, hits, hit_truncated));
    }

    // Step 4: Hop 2 transitive caller tracking (when hops == 2).
    let mut hop2_results: Vec<(Hop2Seed, Vec<RefHit>, bool)> = Vec::new();
    if parsed.hops >= 2 {
        for seed in hop2_seeds {
            check_cancelled(ctx)?;
            let (hits, hit_truncated) = scan_references_for_ident(
                &scanned_files,
                Some(&idx_snapshot),
                &seed.leaf,
                None,
                parsed.max_hits_per_symbol,
                &mut cache,
                ctx,
            )?;

            // Exclude the seed's own declaration line and comments from transitive callers.
            let filtered: Vec<RefHit> = hits
                .into_iter()
                .filter(|h| {
                    if h.category == RefCategory::Comment {
                        return false;
                    }
                    if h.rel_path == seed.source_rel_path
                        && h.enclosing_leaf.as_deref() == Some(seed.leaf.as_str())
                    {
                        return false;
                    }
                    true
                })
                .collect();

            for hit in &filtered {
                let sha = cache
                    .values()
                    .find(|e| e.rel_path == hit.rel_path)
                    .map(|e| e.sha_short.clone())
                    .unwrap_or_default();
                let ce = checklist
                    .entry(hit.rel_path.clone())
                    .or_insert_with(|| ChecklistEntry {
                        sha_short: sha,
                        symbols: BTreeSet::new(),
                    });
                ce.symbols.insert(hit.enclosing_key.clone());
            }

            if !filtered.is_empty() {
                hop2_results.push((seed, filtered, hit_truncated));
            }
        }
    }

    // Step 5: Format compact Markdown report (plus optional Pre-Wave What-If & UNSAT section).
    let unsat_section = if !parsed.invariants.is_empty() || !parsed.what_if.is_empty() {
        Some(evaluate_impact_unsat(
            &hop1_results,
            &scanned_files,
            &cache,
            &parsed.what_if,
            &parsed.invariants,
        ))
    } else {
        None
    };

    let scope_display: Vec<&str> = scopes.iter().map(|(_, label)| label.as_str()).collect();
    let mut report = format_report(
        &scope_display,
        total_files_scanned,
        scan_truncated,
        parsed.hops,
        parsed.glob.as_deref(),
        &hop1_results,
        &hop2_results,
        &checklist,
    );
    if let Some(ref sec) = unsat_section {
        if !report.ends_with('\n') {
            report.push('\n');
        }
        report.push('\n');
        report.push_str(sec);
    }
    if let Some(budget) = parsed.budget_tokens
        && crate::index::estimate_tokens(&report) > budget
    {
        let approx_bytes = budget.saturating_mul(4).max(64);
        let (trimmed, _) = crate::tx_engine::truncate_head_tail_utf8(&report, approx_bytes);
        report = format!("{trimmed}\n[... trimmed to fit budget_tokens={budget} ...]");
    }

    Ok(report)
}

fn check_cancelled(ctx: &ExecContext<'_>) -> Result<(), ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    Ok(())
}

fn parse_args(args: &JsonValue) -> Result<ImpactArgs, ToolError> {
    let raw_targets = args
        .get("targets")
        .ok_or_else(|| ToolError::Message("missing required argument 'targets'".to_string()))?;

    let target_items = match raw_targets {
        JsonValue::Array(items) => items,
        _ => {
            return Err(ToolError::Message(
                "'targets' must be an array of {path, symbol, proposed_signature?}".to_string(),
            ));
        }
    };

    if target_items.is_empty() {
        return Err(ToolError::Message(
            "'targets' must contain at least 1 entry".to_string(),
        ));
    }
    if target_items.len() > MAX_TARGETS {
        return Err(ToolError::Message(format!(
            "'targets' exceeds maximum of {MAX_TARGETS} entries"
        )));
    }

    let mut targets = Vec::with_capacity(target_items.len());
    for (idx, item) in target_items.iter().enumerate() {
        let path = item
            .get("path")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::Message(format!("targets[{idx}].path must be a non-empty string"))
            })?
            .to_string();

        let symbol_raw = item
            .get("symbol")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::Message(format!("targets[{idx}].symbol must be a non-empty string"))
            })?;

        let symbols: Vec<String> = symbol_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();

        if symbols.is_empty() {
            return Err(ToolError::Message(format!(
                "targets[{idx}].symbol must contain at least one symbol name"
            )));
        }

        let proposed_signature = item
            .get("proposed_signature")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        targets.push(TargetSpec {
            path,
            symbols,
            proposed_signature,
        });
    }

    let scope_path = args
        .get("scope_path")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".")
        .to_string();

    let glob = args
        .get("glob")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let hops = match args.get("hops") {
        None | Some(JsonValue::Null) => DEFAULT_HOPS,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                ToolError::Message("'hops' must be an integer (1 or 2)".to_string())
            })? as usize;
            if !(1..=MAX_HOPS).contains(&n) {
                return Err(ToolError::Message(format!(
                    "'hops' must be between 1 and {MAX_HOPS}"
                )));
            }
            n
        }
    };

    let max_hits_per_symbol = match args.get("max_hits_per_symbol") {
        None | Some(JsonValue::Null) => DEFAULT_MAX_HITS_PER_SYMBOL,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                ToolError::Message("'max_hits_per_symbol' must be a positive integer".to_string())
            })? as usize;
            if n == 0 {
                return Err(ToolError::Message(
                    "'max_hits_per_symbol' must be at least 1".to_string(),
                ));
            }
            n.min(MAX_HITS_PER_SYMBOL)
        }
    };

    let budget_tokens = match args.get("budget_tokens") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                ToolError::Message("'budget_tokens' must be a positive integer".to_string())
            })? as usize;
            if n == 0 {
                return Err(ToolError::Message(
                    "'budget_tokens' must be at least 1".to_string(),
                ));
            }
            Some(n)
        }
    };

    let invariants = crate::unsat::parse_json_constraint_array(
        args.get("invariants"),
        "invariants",
        "invariant",
        crate::unsat::AtomPriority::UserInvariant,
    )
    .map_err(ToolError::Message)?;

    let what_if = crate::unsat::parse_json_constraint_array(
        args.get("what_if"),
        "what_if",
        "what_if",
        crate::unsat::AtomPriority::UserWhatIf,
    )
    .map_err(ToolError::Message)?;

    Ok(ImpactArgs {
        targets,
        scope_path,
        glob,
        hops,
        max_hits_per_symbol,
        budget_tokens,
        invariants,
        what_if,
    })
}

fn evaluate_impact_unsat(
    hop1_results: &[(ResolvedTargetDef, Vec<RefHit>, bool)],
    scanned_files: &[(String, PathBuf)],
    cache: &HashMap<PathBuf, FileCacheEntry>,
    what_if: &[crate::unsat::ConstraintAtom],
    invariants: &[crate::unsat::ConstraintAtom],
) -> String {
    let mut referenced = BTreeSet::new();
    for a in what_if {
        a.collect_referenced_names(&mut referenced);
    }
    for a in invariants {
        a.collect_referenced_names(&mut referenced);
    }
    let leaf_needles: Vec<String> = referenced
        .iter()
        .map(|s| s.rsplit_once("::").map(|(_, l)| l).unwrap_or(s).to_owned())
        .collect();

    let target_abs: std::collections::HashSet<&Path> = hop1_results
        .iter()
        .map(|(def, _, _)| def.abs_path.as_path())
        .collect();

    let mut consts = Vec::new();
    for (display_rel, abs_path) in scanned_files {
        let lang = detect_source_lang(abs_path);
        if !matches!(
            lang,
            SourceLang::Rust
                | SourceLang::CudaCpp
                | SourceLang::TypeScript
                | SourceLang::Python
                | SourceLang::Go
        ) {
            continue;
        }
        let priority = if target_abs.contains(abs_path.as_path()) {
            crate::unsat::AtomPriority::Extracted
        } else {
            crate::unsat::AtomPriority::Background
        };

        if let Some(cached) = cache.get(abs_path) {
            if leaf_needles.iter().any(|n| cached.content.contains(n)) {
                consts.extend(crate::unsat::extract_workspace_scalar_constants(
                    &cached.content,
                    cached.lang,
                    display_rel,
                    priority,
                ));
            }
            continue;
        }

        let Ok(meta) = fs::metadata(abs_path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_READ_BYTES as u64 {
            continue;
        }
        let Ok(content) = fs::read_to_string(abs_path) else {
            continue;
        };
        if leaf_needles.iter().any(|n| content.contains(n)) {
            consts.extend(crate::unsat::extract_workspace_scalar_constants(
                &content,
                lang,
                display_rel,
                priority,
            ));
        }
    }

    let atoms = crate::unsat::assemble_pre_wave_atoms(&consts, what_if, invariants);
    let report = crate::unsat::solve_constraints(&atoms);
    crate::unsat::format_unsat_report(&report)
}

fn target_display_path(_target: &ResolvedTarget, raw_path: &str) -> String {
    normalize_rel_path(raw_path)
}

fn auto_scope_root_for_target(
    abs_file: &Path,
    _target: &ResolvedTarget,
    raw_path: &str,
) -> PathBuf {
    let start_dir = abs_file.parent().unwrap_or(abs_file);
    let stop_at = infer_mount_root(abs_file, raw_path);

    if let Some(git_root) = find_git_root(start_dir, stop_at.as_deref()) {
        return git_root;
    }

    stop_at.unwrap_or_else(|| start_dir.to_path_buf())
}

fn infer_mount_root(abs_file: &Path, raw_path: &str) -> Option<PathBuf> {
    let rel_components = normalize_rel_path(raw_path)
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .count();
    let mut cur = abs_file.to_path_buf();
    for _ in 0..rel_components {
        cur = cur.parent()?.to_path_buf();
    }
    Some(cur)
}

/// Walks upward from `start_dir` (stopping at `stop_at` if provided) to find a `.git` entry.
fn find_git_root(start_dir: &Path, stop_at: Option<&Path>) -> Option<PathBuf> {
    let mut cur = start_dir;
    loop {
        let candidate = cur.join(".git");
        if candidate.exists() {
            return Some(cur.to_path_buf());
        }
        if let Some(bound) = stop_at
            && cur == bound
        {
            break;
        }
        cur = cur.parent()?;
    }
    None
}

fn derive_scope_label(scope_root: &Path, abs_file: &Path, display_path: &str) -> String {
    let normalized_display = normalize_rel_path(display_path);
    if let Ok(rel_from_scope) = abs_file.strip_prefix(scope_root) {
        let rel_str = normalize_rel_path(&rel_from_scope.to_string_lossy());
        if normalized_display == rel_str {
            return ".".to_string();
        }
        if let Some(prefix) = normalized_display.strip_suffix(&rel_str) {
            let trimmed = prefix.trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    scope_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| ".".to_string())
}

fn normalize_rel_path(p: &str) -> String {
    p.replace('\\', "/")
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_string()
}

fn load_file_into_cache<'a>(
    cache: &'a mut HashMap<PathBuf, FileCacheEntry>,
    abs_path: &Path,
    rel_path: &str,
) -> Result<&'a mut FileCacheEntry, ToolError> {
    if !cache.contains_key(abs_path) {
        let meta = fs::metadata(abs_path)
            .map_err(|e| ToolError::Message(format!("failed to stat '{rel_path}': {e}")))?;
        if meta.len() > MAX_READ_BYTES as u64 {
            return Err(ToolError::Message(format!(
                "file '{rel_path}' exceeds MAX_READ_BYTES ({MAX_READ_BYTES})"
            )));
        }
        let bytes = fs::read(abs_path)
            .map_err(|e| ToolError::Message(format!("failed to read '{rel_path}': {e}")))?;
        if is_binary_bytes(&bytes) {
            return Err(ToolError::Message(format!(
                "file '{rel_path}' appears to be binary"
            )));
        }
        let content = String::from_utf8(bytes)
            .map_err(|_| ToolError::Message(format!("file '{rel_path}' is not valid UTF-8")))?;
        let sha_short = sha256_hex_short(content.as_bytes());
        let lang = detect_source_lang(abs_path);
        cache.insert(
            abs_path.to_path_buf(),
            FileCacheEntry {
                rel_path: rel_path.to_string(),
                sha_short,
                lang,
                content,
                symbols: None,
            },
        );
    }

    Ok(cache
        .get_mut(abs_path)
        .expect("entry was just inserted or already existed"))
}

fn try_load_file_for_scan(
    cache: &mut HashMap<PathBuf, FileCacheEntry>,
    abs_path: &Path,
    rel_path: &str,
) -> bool {
    if cache.contains_key(abs_path) {
        return true;
    }
    let Ok(meta) = fs::metadata(abs_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_READ_BYTES as u64 {
        return false;
    }
    let Ok(bytes) = fs::read(abs_path) else {
        return false;
    };
    if is_binary_bytes(&bytes) {
        return false;
    }
    let Ok(content) = String::from_utf8(bytes) else {
        return false;
    };
    let sha_short = sha256_hex_short(content.as_bytes());
    let lang = detect_source_lang(abs_path);
    cache.insert(
        abs_path.to_path_buf(),
        FileCacheEntry {
            rel_path: rel_path.to_string(),
            sha_short,
            lang,
            content,
            symbols: None,
        },
    );
    true
}

fn ensure_symbols_extracted(entry: &mut FileCacheEntry) -> &[SymbolSpan] {
    if entry.symbols.is_none() {
        let extracted = if entry.lang != SourceLang::Unknown {
            extract_symbols(&entry.content, entry.lang)
        } else {
            Vec::new()
        };
        entry.symbols = Some(extracted);
    }
    entry.symbols.as_deref().unwrap_or(&[])
}

fn is_binary_bytes(bytes: &[u8]) -> bool {
    let sample_len = bytes.len().min(8_192);
    bytes[..sample_len].contains(&0)
}

fn is_candidate_source_file(path: &Path) -> bool {
    if detect_source_lang(path) != SourceLang::Unknown {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some(
            "rs" | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
                | "py"
                | "go"
                | "java"
                | "kt"
                | "kts"
                | "c"
                | "cc"
                | "cpp"
                | "cxx"
                | "h"
                | "hh"
                | "hpp"
                | "cu"
                | "cuh"
                | "cs"
                | "rb"
                | "swift"
        )
    )
}

fn scan_references_for_ident(
    files: &[(String, PathBuf)],
    idx_snap: Option<&std::sync::Arc<crate::index::WorkspaceIndexSnapshot>>,
    ident: &str,
    self_def: Option<&ResolvedTargetDef>,
    max_hits: usize,
    cache: &mut HashMap<PathBuf, FileCacheEntry>,
    ctx: &ExecContext<'_>,
) -> Result<(Vec<RefHit>, bool), ToolError> {
    if ident.is_empty() {
        return Ok((Vec::new(), false));
    }

    let mut hits: Vec<RefHit> = Vec::new();
    let mut truncated = false;

    let candidate_files: Vec<(String, PathBuf)> = if let Some(snap) = idx_snap {
        let mut out = Vec::new();
        if let Some(indices) = snap.ident_to_file_indices.get(ident) {
            for &i in indices {
                if let Some(entry) = snap.entries.get(i as usize) {
                    out.push((entry.rel_path.clone(), entry.abs_path.clone()));
                }
            }
        }
        out
    } else {
        files.to_vec()
    };

    for (rel_path, abs_path) in &candidate_files {
        check_cancelled(ctx)?;
        if hits.len() >= max_hits {
            truncated = true;
            break;
        }

        if !try_load_file_for_scan(cache, abs_path, rel_path) {
            continue;
        }

        // Use comment & string-literal-stripping tokenizer to eliminate comment/string false positives!
        let matching_lines: Vec<(usize, crate::index::IdentContext)> = {
            let entry = cache.get(abs_path).expect("loaded into cache");
            if !entry.content.contains(ident) {
                continue;
            }
            let code_map = crate::index::scan_code_identifiers(&entry.content, entry.lang);
            let mut per_line: Vec<(usize, crate::index::IdentContext)> = Vec::new();
            if let Some(occ_list) = code_map.get(ident) {
                let mut seen_ln = BTreeSet::new();
                for occ in occ_list {
                    if occ.line > 0 && seen_ln.insert(occ.line) {
                        per_line.push((occ.line - 1, occ.context));
                    }
                }
            }
            per_line
        };

        if matching_lines.is_empty() {
            continue;
        }

        // Lazily run extract_symbols at most once per hit file.
        let entry = cache.get_mut(abs_path).expect("loaded into cache");
        let lang = entry.lang;
        let display_rel = entry.rel_path.clone();
        ensure_symbols_extracted(entry);

        let lines: Vec<&str> = entry.content.lines().collect();
        let symbols: &[SymbolSpan] = entry.symbols.as_deref().unwrap_or(&[]);

        for (line_idx, ident_ctx) in matching_lines {
            if line_idx >= lines.len() {
                continue;
            }
            if hits.len() >= max_hits {
                truncated = true;
                break;
            }
            let line_no = line_idx + 1;
            let raw_line = lines[line_idx];
            let trimmed = raw_line.trim();

            // Skip the exact declaration line of the target itself.
            if let Some(def) = self_def
                && def.abs_path == *abs_path
                && def.decl_line == Some(line_no)
            {
                continue;
            }

            let enclosing = find_enclosing_symbol(symbols, line_no);
            let category = if is_comment_line(trimmed, lang) {
                RefCategory::Comment
            } else if ident_ctx == crate::index::IdentContext::ImportOrUse
                || is_import_line(trimmed, lang)
            {
                RefCategory::Import
            } else if is_test_context(&display_rel, line_idx, &lines, enclosing) {
                RefCategory::TestCall
            } else {
                RefCategory::DirectCall
            };

            let (enclosing_label, enclosing_leaf, enclosing_kind, enclosing_key) =
                if let Some(span) = enclosing {
                    let label = format!(
                        "{} {} (L{}-L{})",
                        span.kind, span.qualified_name, span.start_line, span.end_line
                    );
                    let leaf = leaf_ident(&span.name).to_string();
                    let key = span.qualified_name.clone();
                    (label, Some(leaf), Some(span.kind), key)
                } else {
                    (
                        "<top-level>".to_string(),
                        None,
                        None,
                        "<top-level>".to_string(),
                    )
                };

            hits.push(RefHit {
                rel_path: display_rel.clone(),
                line_no,
                preview: truncate_preview(trimmed, MAX_LINE_PREVIEW_CHARS),
                enclosing_label,
                enclosing_leaf,
                enclosing_kind,
                enclosing_key,
                category,
            });
        }
    }

    Ok((hits, truncated))
}

fn find_enclosing_symbol(symbols: &[SymbolSpan], line_no: usize) -> Option<&SymbolSpan> {
    let mut best_non_impl: Option<&SymbolSpan> = None;
    let mut best_impl: Option<&SymbolSpan> = None;

    for span in symbols {
        if span.start_line <= line_no && line_no <= span.end_line {
            let len = span.end_line.saturating_sub(span.start_line);
            if span.kind == "impl" {
                if best_impl.is_none_or(|b| len < b.end_line.saturating_sub(b.start_line)) {
                    best_impl = Some(span);
                }
            } else if best_non_impl.is_none_or(|b| len < b.end_line.saturating_sub(b.start_line)) {
                best_non_impl = Some(span);
            }
        }
    }

    best_non_impl.or(best_impl)
}

fn is_trivial_enclosing_kind(kind: Option<&'static str>) -> bool {
    matches!(
        kind,
        None | Some("impl" | "mod" | "struct" | "enum" | "trait" | "interface")
    )
}

fn is_comment_line(trimmed: &str, lang: SourceLang) -> bool {
    if trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with("* ")
        || trimmed == "*"
        || trimmed.starts_with("*/")
    {
        return true;
    }

    if trimmed.starts_with('#') {
        // Rust attributes (#[...], #![...]) and C/C++/CUDA preprocessor directives are code, not comments.
        if lang == SourceLang::Rust
            || trimmed.starts_with("#[")
            || trimmed.starts_with("#![")
            || trimmed.starts_with("#include")
            || trimmed.starts_with("#define")
            || trimmed.starts_with("#ifdef")
            || trimmed.starts_with("#ifndef")
            || trimmed.starts_with("#if ")
            || trimmed.starts_with("#endif")
            || trimmed.starts_with("#pragma")
        {
            return false;
        }
        return true;
    }

    false
}

fn is_import_line(trimmed: &str, lang: SourceLang) -> bool {
    if trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
        || trimmed.starts_with("pub(crate) use ")
        || trimmed.starts_with("pub(super) use ")
        || trimmed.starts_with("extern crate ")
        || trimmed.starts_with("import ")
        || trimmed.starts_with("import{")
        || trimmed.starts_with("import(")
        || trimmed.starts_with("export type ")
        || trimmed.starts_with("#include ")
        || trimmed.starts_with("#include\"")
        || trimmed.starts_with("#include<")
    {
        return true;
    }

    if trimmed.starts_with("from ") && trimmed.contains(" import ") {
        return true;
    }
    if (trimmed.starts_with("export {") || trimmed.starts_with("export * "))
        && trimmed.contains(" from ")
    {
        return true;
    }
    if lang != SourceLang::Rust
        && trimmed.contains("require(")
        && (trimmed.starts_with("const ")
            || trimmed.starts_with("let ")
            || trimmed.starts_with("var "))
    {
        return true;
    }

    false
}

fn is_test_context(
    rel_path: &str,
    line_idx: usize,
    lines: &[&str],
    enclosing: Option<&SymbolSpan>,
) -> bool {
    if let Some(span) = enclosing {
        let lower_name = span.name.to_ascii_lowercase();
        let lower_qname = span.qualified_name.to_ascii_lowercase();
        if lower_name == "tests"
            || lower_name == "test"
            || lower_name.starts_with("test_")
            || lower_name.ends_with("_test")
            || lower_qname == "tests"
            || lower_qname.contains("tests::")
            || lower_qname.ends_with("::tests")
            || span.parent.as_deref().is_some_and(|p| {
                p.eq_ignore_ascii_case("tests") || p.to_ascii_lowercase().ends_with("::tests")
            })
        {
            return true;
        }

        // Check attribute lines above and within span.start_line..=span.decl_line (e.g. #[test], #[tokio::test], #[cfg(test)], @Test).
        let start_0 = span.start_line.saturating_sub(1);
        let check_from = start_0.saturating_sub(5);
        let check_to = span.decl_line.max(span.start_line).min(lines.len());
        for &prev in &lines[check_from..check_to] {
            let t = prev.trim();
            if t.contains("#[test]")
                || t.contains("#[tokio::test")
                || t.contains("#[cfg(test)]")
                || t.starts_with("@Test")
            {
                return true;
            }
        }
    }

    // Check immediate line or enclosing block hint for JS/TS tests like `test("...", ...)` or `it("...", ...)`.
    let current = lines[line_idx].trim();
    if current.starts_with("test(")
        || current.starts_with("it(")
        || current.starts_with("describe(")
    {
        return true;
    }

    let path_lower = rel_path.to_ascii_lowercase();
    path_lower.starts_with("tests/")
        || path_lower.contains("/tests/")
        || path_lower.ends_with("_test.rs")
        || path_lower.ends_with("_test.go")
        || path_lower.ends_with("_test.py")
        || path_lower.contains("/test_")
        || path_lower.ends_with(".test.ts")
        || path_lower.ends_with(".test.tsx")
        || path_lower.ends_with(".test.js")
        || path_lower.ends_with(".spec.ts")
        || path_lower.ends_with(".spec.tsx")
        || path_lower.ends_with(".spec.js")
}

fn leaf_ident(sym: &str) -> &str {
    sym.rsplit("::")
        .next()
        .and_then(|s| s.rsplit('.').next())
        .and_then(|s| s.rsplit('#').next())
        .unwrap_or(sym)
}

fn count_params(signature: &str) -> Option<usize> {
    let open = signature.find('(')?;
    let bytes = signature.as_bytes();
    let mut depth_paren = 0usize;
    let mut close = None;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'(' => depth_paren += 1,
            b')' => {
                depth_paren -= 1;
                if depth_paren == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let inner = signature[open + 1..close].trim();
    if inner.is_empty() {
        return Some(0);
    }

    let mut count = 1usize;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    for ch in inner.chars() {
        match ch {
            '<' => angle += 1,
            '>' => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            ',' if angle == 0 && paren == 0 && bracket == 0 && brace == 0 => count += 1,
            _ => {}
        }
    }
    Some(count)
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let preview: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{preview}...")
    } else {
        preview
    }
}

#[allow(clippy::too_many_arguments)]
fn format_report(
    scopes: &[&str],
    total_files_scanned: usize,
    scan_truncated: bool,
    hops: usize,
    glob: Option<&str>,
    hop1_results: &[(ResolvedTargetDef, Vec<RefHit>, bool)],
    hop2_results: &[(Hop2Seed, Vec<RefHit>, bool)],
    checklist: &BTreeMap<String, ChecklistEntry>,
) -> String {
    let mut out = String::new();
    out.push_str("# Impact Check\n");
    out.push_str(&format!(
        "- Scope: {}\n- Scanned files: {}{}\n- Hops: {hops}",
        scopes.join(", "),
        total_files_scanned,
        if scan_truncated {
            " (truncated at limit)"
        } else {
            ""
        }
    ));
    if let Some(g) = glob {
        out.push_str(&format!(" | Glob: `{g}`"));
    }
    out.push('\n');

    for (def, hits, hit_truncated) in hop1_results {
        out.push('\n');
        out.push_str(&format!(
            "## Target: `{}` ({})\n",
            def.qualified_name, def.kind
        ));
        if def.found_definition {
            if let Some((s, e)) = def.span_lines {
                out.push_str(&format!("- Defined: `{}` (L{s}-L{e})\n", def.rel_path));
            } else {
                out.push_str(&format!("- Defined: `{}`\n", def.rel_path));
            }
            if !def.signature.is_empty() {
                out.push_str(&format!("- Current: `{}`\n", def.signature));
            }
        } else {
            out.push_str(&format!(
                "- Defined: `{}` (definition span not matched for `{}`; scanned by identifier `{}`)\n",
                def.rel_path, def.query, def.leaf_name
            ));
        }

        if let Some(ref proposed) = def.proposed_signature {
            out.push_str(&format!("- Proposed: `{proposed}`\n"));
            if let (Some(cur_n), Some(new_n)) =
                (count_params(&def.signature), count_params(proposed))
                && cur_n != new_n
            {
                out.push_str(&format!(
                    "- **Signature Warning**: parameter count changes from `{cur_n}` to `{new_n}` — all direct callers must be updated.\n"
                ));
            }
        }

        let mut direct = Vec::new();
        let mut imports = Vec::new();
        let mut tests = Vec::new();
        let mut comments = Vec::new();

        for h in hits {
            match h.category {
                RefCategory::DirectCall => direct.push(h),
                RefCategory::Import => imports.push(h),
                RefCategory::TestCall => tests.push(h),
                RefCategory::Comment => comments.push(h),
            }
        }

        if *hit_truncated {
            out.push_str("- **Note**: hit limit reached; showing partial references.\n");
        }

        out.push_str(&format!(
            "\n### [Direct Callers / Type Refs (Hop 1)] ({})\n",
            direct.len()
        ));
        if direct.is_empty() {
            out.push_str("- (none)\n");
        } else {
            for h in &direct {
                out.push_str(&format!(
                    "- `{}:{}` [{}] — `{}`\n",
                    h.rel_path, h.line_no, h.enclosing_label, h.preview
                ));
            }
        }

        if !imports.is_empty() {
            out.push_str(&format!("\n### [Imports] ({})\n", imports.len()));
            for h in &imports {
                out.push_str(&format!(
                    "- `{}:{}` — `{}`\n",
                    h.rel_path, h.line_no, h.preview
                ));
            }
        }

        if !tests.is_empty() {
            out.push_str(&format!("\n### [Test Callers] ({})\n", tests.len()));
            for h in &tests {
                out.push_str(&format!(
                    "- `{}:{}` [{}] — `{}`\n",
                    h.rel_path, h.line_no, h.enclosing_label, h.preview
                ));
            }
        }

        if !comments.is_empty() {
            out.push_str(&format!(
                "\n### [Comments / Mentions] ({})\n",
                comments.len()
            ));
            for h in comments.iter().take(MAX_COMMENT_MENTIONS_SHOWN) {
                out.push_str(&format!(
                    "- `{}:{}` — `{}`\n",
                    h.rel_path, h.line_no, h.preview
                ));
            }
            if comments.len() > MAX_COMMENT_MENTIONS_SHOWN {
                out.push_str(&format!(
                    "- ... ({} more comment mentions omitted)\n",
                    comments.len() - MAX_COMMENT_MENTIONS_SHOWN
                ));
            }
        }
    }

    if hops >= 2 {
        out.push_str("\n## [Transitive Impact (Hop 2)]\n");
        if hop2_results.is_empty() {
            out.push_str("- (no additional transitive callers found)\n");
        } else {
            for (seed, hits, trunc) in hop2_results {
                out.push_str(&format!(
                    "- `{}` (via `{}:{}` [{}]){}\n",
                    seed.leaf,
                    seed.source_rel_path,
                    seed.source_line,
                    seed.source_enclosing,
                    if *trunc { " [truncated]" } else { "" }
                ));
                for h in hits {
                    out.push_str(&format!(
                        "  - `{}:{}` [{}] — `{}`\n",
                        h.rel_path, h.line_no, h.enclosing_label, h.preview
                    ));
                }
            }
        }
    }

    out.push_str("\n## [Recommended pack_context / apply_transaction Targets]\n");
    if checklist.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for (path, entry) in checklist {
            let syms: Vec<&str> = entry.symbols.iter().map(String::as_str).collect();
            out.push_str(&format!(
                "- `{path}` (sha256: `{}`) — {}\n",
                entry.sha_short,
                syms.join(", ")
            ));
        }
    }

    out
}

/// Computes a structured JSON 1-hop / 2-hop / test blast-radius analysis scoped strictly to `repo_canon`.
pub(crate) fn compute_anatomy_impact_json(
    repo_canon: &Path,
    repo_ws_prefix: &str,
    state_dir: Option<&Path>,
    rel_file_in_repo: &str,
    symbol_query: &str,
    hops: usize,
) -> Result<JsonValue, ToolError> {
    let clamped_hops = hops.clamp(1, MAX_HOPS);
    let target_abs = crate::tools::resolve_workspace_path(repo_canon, rel_file_in_repo, true)
        .map_err(ToolError::Message)?;
    if !target_abs.is_file() {
        return Err(ToolError::Message(format!(
            "target path '{}' is not a file",
            rel_file_in_repo
        )));
    }
    let norm_target_rel = target_abs
        .strip_prefix(repo_canon)
        .unwrap_or(&target_abs)
        .to_string_lossy()
        .replace('\\', "/");

    let mut cache: HashMap<PathBuf, FileCacheEntry> = HashMap::new();
    let entry = load_file_into_cache(&mut cache, &target_abs, &norm_target_rel)?;
    let symbols_ref = ensure_symbols_extracted(entry);
    let matched = find_matching_symbol(symbols_ref, symbol_query).ok();
    let leaf = leaf_ident(matched.map(|s| s.name.as_str()).unwrap_or(symbol_query)).to_string();

    let def = if let Some(span) = matched {
        ResolvedTargetDef {
            rel_path: norm_target_rel.clone(),
            abs_path: target_abs.clone(),
            query: symbol_query.to_string(),
            proposed_signature: None,
            qualified_name: span.qualified_name.clone(),
            leaf_name: leaf,
            kind: span.kind,
            signature: span.signature.trim().to_string(),
            span_lines: Some((span.start_line, span.end_line)),
            decl_line: Some(span.decl_line),
            found_definition: true,
        }
    } else {
        ResolvedTargetDef {
            rel_path: norm_target_rel.clone(),
            abs_path: target_abs.clone(),
            query: symbol_query.to_string(),
            proposed_signature: None,
            qualified_name: symbol_query.to_string(),
            leaf_name: leaf,
            kind: "symbol",
            signature: String::new(),
            span_lines: None,
            decl_line: None,
            found_definition: false,
        }
    };

    let mut raw_files: Vec<(String, PathBuf)> = Vec::new();
    collect_workspace_files(
        repo_canon,
        repo_canon,
        false,
        &mut raw_files,
        MAX_SCAN_FILES,
    );
    let mut scanned_files: Vec<(String, PathBuf)> = raw_files
        .into_iter()
        .filter(|(_, abs)| is_candidate_source_file(abs))
        .map(|(rel, abs)| (normalize_rel_path(&rel), abs))
        .collect();
    if !scanned_files.iter().any(|(_, abs)| abs == &def.abs_path) {
        scanned_files.push((def.rel_path.clone(), def.abs_path.clone()));
    }

    let idx_snapshot =
        crate::index::load_or_refresh_workspace_index(repo_canon, state_dir, &scanned_files);

    let ctx = ExecContext::new(None, None, None);
    let target_leaf = def.leaf_name.clone();
    let (hop1_hits, _) = scan_references_for_ident(
        &scanned_files,
        Some(&idx_snapshot),
        &target_leaf,
        Some(&def),
        DEFAULT_MAX_HITS_PER_SYMBOL,
        &mut cache,
        &ctx,
    )?;

    let fmt_ws_spec = |rel_file: &str, sym_opt: Option<&str>| -> String {
        let base = if repo_ws_prefix.is_empty() || repo_ws_prefix == "." {
            rel_file.to_string()
        } else {
            format!("{}/{}", repo_ws_prefix.trim_end_matches('/'), rel_file)
        };
        match sym_opt.filter(|s| !s.is_empty() && *s != "<top-level>") {
            Some(s) => format!("{base}::{s}"),
            None => base,
        }
    };

    let target_node_id = format!("{}::{}", def.rel_path, def.qualified_name);
    let mut hop1_direct_count = 0usize;
    let mut hop1_import_count = 0usize;
    let mut test_count = 0usize;
    let mut hop2_count = 0usize;
    let mut affected_files: BTreeSet<String> = BTreeSet::new();
    let mut file_stats: BTreeMap<String, (usize, usize, usize, usize, BTreeSet<String>)> =
        BTreeMap::new();
    let mut nodes_json: Vec<JsonValue> = Vec::new();
    let mut edges_json: Vec<JsonValue> = Vec::new();
    let mut seen_node_keys: BTreeSet<(String, String, &'static str)> = BTreeSet::new();
    let mut hop2_seeds: Vec<(Hop2Seed, String)> = Vec::new();
    let mut seen_hop2_leaves: BTreeSet<String> = BTreeSet::new();

    for hit in &hop1_hits {
        if hit.category == RefCategory::Comment {
            continue;
        }
        let tier = match hit.category {
            RefCategory::DirectCall => {
                hop1_direct_count += 1;
                "hop1"
            }
            RefCategory::TestCall => {
                test_count += 1;
                "test"
            }
            RefCategory::Import => {
                hop1_import_count += 1;
                "import"
            }
            RefCategory::Comment => continue,
        };
        affected_files.insert(hit.rel_path.clone());
        let st = file_stats.entry(hit.rel_path.clone()).or_default();
        match tier {
            "hop1" => st.0 += 1,
            "test" => st.2 += 1,
            "import" => st.3 += 1,
            _ => {}
        }
        let sym_opt = if hit.enclosing_key != "<top-level>" && !hit.enclosing_key.is_empty() {
            st.4.insert(hit.enclosing_key.clone());
            Some(hit.enclosing_key.as_str())
        } else {
            None
        };
        let caller_id = match sym_opt {
            Some(s) => format!("{}::{s}", hit.rel_path),
            None => hit.rel_path.clone(),
        };
        let spec = fmt_ws_spec(&hit.rel_path, sym_opt);
        if tier != "import" {
            if seen_node_keys.insert((hit.rel_path.clone(), hit.enclosing_key.clone(), tier)) {
                nodes_json.push(JsonValue::object(vec![
                    ("id", JsonValue::str(&caller_id)),
                    ("file_id", JsonValue::str(&hit.rel_path)),
                    ("path", JsonValue::str(&hit.rel_path)),
                    (
                        "symbol",
                        sym_opt.map(JsonValue::str).unwrap_or(JsonValue::Null),
                    ),
                    ("kind", JsonValue::str(hit.enclosing_kind.unwrap_or("file"))),
                    ("tier", JsonValue::str(tier)),
                    ("line", JsonValue::int(hit.line_no as i64)),
                    ("preview", JsonValue::str(&hit.preview)),
                    ("target_spec", JsonValue::str(&spec)),
                    ("claim_scope_spec", JsonValue::str(&spec)),
                ]));
            }
            edges_json.push(JsonValue::object(vec![
                ("from", JsonValue::str(&caller_id)),
                ("to", JsonValue::str(&target_node_id)),
                ("from_file", JsonValue::str(&hit.rel_path)),
                ("to_file", JsonValue::str(&def.rel_path)),
                ("tier", JsonValue::str(tier)),
                ("line", JsonValue::int(hit.line_no as i64)),
                ("preview", JsonValue::str(&hit.preview)),
            ]));
        }

        if clamped_hops >= 2
            && hit.category == RefCategory::DirectCall
            && hop2_seeds.len() < MAX_HOP2_SEEDS
            && let Some(ref enc_leaf) = hit.enclosing_leaf
            && enc_leaf != &target_leaf
            && !is_trivial_enclosing_kind(hit.enclosing_kind)
            && seen_hop2_leaves.insert(enc_leaf.clone())
        {
            hop2_seeds.push((
                Hop2Seed {
                    leaf: enc_leaf.clone(),
                    source_rel_path: hit.rel_path.clone(),
                    source_line: hit.line_no,
                    source_enclosing: hit.enclosing_label.clone(),
                },
                caller_id,
            ));
        }
    }

    if clamped_hops >= 2 {
        for (seed, seed_node_id) in hop2_seeds {
            let (hits, _) = scan_references_for_ident(
                &scanned_files,
                Some(&idx_snapshot),
                &seed.leaf,
                None,
                DEFAULT_MAX_HITS_PER_SYMBOL,
                &mut cache,
                &ctx,
            )?;
            for hit in hits {
                if hit.category == RefCategory::Comment || hit.category == RefCategory::Import {
                    continue;
                }
                if hit.rel_path == seed.source_rel_path
                    && hit.enclosing_leaf.as_deref() == Some(seed.leaf.as_str())
                {
                    continue;
                }
                let tier = if hit.category == RefCategory::TestCall {
                    test_count += 1;
                    "test"
                } else {
                    hop2_count += 1;
                    "hop2"
                };
                affected_files.insert(hit.rel_path.clone());
                let st = file_stats.entry(hit.rel_path.clone()).or_default();
                if tier == "test" {
                    st.2 += 1;
                } else {
                    st.1 += 1;
                }
                let sym_opt = if hit.enclosing_key != "<top-level>" && !hit.enclosing_key.is_empty()
                {
                    st.4.insert(hit.enclosing_key.clone());
                    Some(hit.enclosing_key.as_str())
                } else {
                    None
                };
                let caller_id = match sym_opt {
                    Some(s) => format!("{}::{s}", hit.rel_path),
                    None => hit.rel_path.clone(),
                };
                let spec = fmt_ws_spec(&hit.rel_path, sym_opt);
                if seen_node_keys.insert((hit.rel_path.clone(), hit.enclosing_key.clone(), tier)) {
                    nodes_json.push(JsonValue::object(vec![
                        ("id", JsonValue::str(&caller_id)),
                        ("file_id", JsonValue::str(&hit.rel_path)),
                        ("path", JsonValue::str(&hit.rel_path)),
                        (
                            "symbol",
                            sym_opt.map(JsonValue::str).unwrap_or(JsonValue::Null),
                        ),
                        ("kind", JsonValue::str(hit.enclosing_kind.unwrap_or("file"))),
                        ("tier", JsonValue::str(tier)),
                        ("line", JsonValue::int(hit.line_no as i64)),
                        ("preview", JsonValue::str(&hit.preview)),
                        ("target_spec", JsonValue::str(&spec)),
                        ("claim_scope_spec", JsonValue::str(&spec)),
                    ]));
                }
                edges_json.push(JsonValue::object(vec![
                    ("from", JsonValue::str(&caller_id)),
                    ("to", JsonValue::str(&seed_node_id)),
                    ("from_file", JsonValue::str(&hit.rel_path)),
                    ("to_file", JsonValue::str(&seed.source_rel_path)),
                    ("tier", JsonValue::str(tier)),
                    ("line", JsonValue::int(hit.line_no as i64)),
                    ("preview", JsonValue::str(&hit.preview)),
                ]));
            }
        }
    }

    let file_impacts_json: Vec<JsonValue> = file_stats
        .into_iter()
        .map(|(path, (d1, d2, tst, imp, syms))| {
            let tier = if d1 > 0 {
                "hop1"
            } else if d2 > 0 {
                "hop2"
            } else if tst > 0 {
                "test"
            } else {
                "import"
            };
            JsonValue::object(vec![
                ("path", JsonValue::str(&path)),
                ("tier", JsonValue::str(tier)),
                ("direct_hits", JsonValue::int(d1 as i64)),
                ("hop2_hits", JsonValue::int(d2 as i64)),
                ("test_hits", JsonValue::int(tst as i64)),
                ("import_hits", JsonValue::int(imp as i64)),
                (
                    "symbols",
                    JsonValue::Array(syms.into_iter().map(|s| JsonValue::str(&s)).collect()),
                ),
            ])
        })
        .collect();

    let (start_line, end_line, loc) = def
        .span_lines
        .map(|(s, e)| (s, e, e.saturating_sub(s) + 1))
        .unwrap_or((0, 0, 0));
    let target_spec = fmt_ws_spec(&def.rel_path, Some(&def.qualified_name));

    Ok(JsonValue::object(vec![
        (
            "target",
            JsonValue::object(vec![
                ("repo_path", JsonValue::str(repo_ws_prefix)),
                ("path", JsonValue::str(&def.rel_path)),
                ("symbol", JsonValue::str(&def.qualified_name)),
                ("qualified_name", JsonValue::str(&def.qualified_name)),
                ("kind", JsonValue::str(def.kind)),
                ("signature", JsonValue::str(&def.signature)),
                ("start_line", JsonValue::int(start_line as i64)),
                ("end_line", JsonValue::int(end_line as i64)),
                ("loc", JsonValue::int(loc as i64)),
                ("found_definition", JsonValue::Bool(def.found_definition)),
                ("target_spec", JsonValue::str(&target_spec)),
                ("claim_scope_spec", JsonValue::str(&target_spec)),
            ]),
        ),
        ("hops", JsonValue::int(clamped_hops as i64)),
        (
            "summary",
            JsonValue::object(vec![
                (
                    "hop1_direct_count",
                    JsonValue::int(hop1_direct_count as i64),
                ),
                (
                    "hop1_import_count",
                    JsonValue::int(hop1_import_count as i64),
                ),
                ("test_count", JsonValue::int(test_count as i64)),
                ("hop2_count", JsonValue::int(hop2_count as i64)),
                (
                    "affected_file_count",
                    JsonValue::int(affected_files.len() as i64),
                ),
            ]),
        ),
        ("nodes", JsonValue::Array(nodes_json)),
        ("file_impacts", JsonValue::Array(file_impacts_json)),
        ("edges", JsonValue::Array(edges_json)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impact_check_evaluates_counterfactual_what_if_and_unsat_core() {
        let dir = crate::config::create_private_temp_dir(&std::env::temp_dir(), "impact_unsat")
            .expect("create temp dir");
        fs::write(
            dir.join("limits.rs"),
            "pub const MAX_RING_BYTES: usize = 4096;\npub const HEADER_BYTES: usize = 128;\npub fn alloc_ring() -> usize { MAX_RING_BYTES }\n",
        )
        .unwrap();
        let cfg = crate::config::build_local_cli_config(Some(&dir), false).expect("test config");
        let mut ctx = ExecContext::new(None, None, None);

        let sat_args = JsonValue::object(vec![
            (
                "targets",
                JsonValue::Array(vec![JsonValue::object(vec![
                    ("path", JsonValue::str("limits.rs")),
                    ("symbol", JsonValue::str("alloc_ring")),
                ])]),
            ),
            (
                "invariants",
                JsonValue::Array(vec![
                    JsonValue::str("HEADER_BYTES + 256 <= MAX_RING_BYTES"),
                    JsonValue::str("MAX_RING_BYTES in 512..=8192"),
                ]),
            ),
        ]);
        let sat_out = tool_impact_check_ctx(&sat_args, &cfg, &mut ctx).unwrap();
        assert!(sat_out.contains("Status: SAT"), "got: {sat_out}");

        let unsat_args = JsonValue::object(vec![
            (
                "targets",
                JsonValue::Array(vec![JsonValue::object(vec![
                    ("path", JsonValue::str("limits.rs")),
                    ("symbol", JsonValue::str("alloc_ring")),
                ])]),
            ),
            (
                "what_if",
                JsonValue::Array(vec![JsonValue::str("MAX_RING_BYTES == 256")]),
            ),
            (
                "invariants",
                JsonValue::Array(vec![
                    JsonValue::str("HEADER_BYTES + 256 <= MAX_RING_BYTES"),
                    JsonValue::str("MAX_RING_BYTES in 64..=8192"),
                ]),
            ),
        ]);
        let unsat_out = tool_impact_check_ctx(&unsat_args, &cfg, &mut ctx).unwrap();
        assert!(unsat_out.contains("Status: UNSAT"), "got: {unsat_out}");
        assert!(
            unsat_out.contains("MAX_RING_BYTES == 256"),
            "got: {unsat_out}"
        );
        assert!(
            unsat_out.contains("HEADER_BYTES + 256 <= MAX_RING_BYTES"),
            "got: {unsat_out}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
