#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{Config, MAX_READ_BYTES};
use crate::crypto::sha256_hex_short;
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError};
use crate::symbols::{
    SourceLang, SymbolSpan, detect_source_lang, extract_symbols, find_matching_symbol,
};
use crate::tools::{collect_workspace_files, resolve_config_real_path};

const MAX_TARGETS: usize = 32;
const MAX_IMPORT_LINES: usize = 40;
const MAX_SIBLING_SIGNATURES: usize = 32;
const MAX_INLINE_TYPE_LINES: usize = 30;
const MAX_FALLBACK_LINES: usize = 100;
const MAX_CALLERS_PER_SYMBOL: usize = 12;
const MAX_CALLER_FILES_SCANNED: usize = 4_000;

fn str_prop(desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("string")),
        ("description", JsonValue::str(desc)),
    ])
}

fn int_prop(desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("integer")),
        ("description", JsonValue::str(desc)),
    ])
}

fn bool_prop(desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("boolean")),
        ("description", JsonValue::str(desc)),
    ])
}

/// Returns the MCP JSON Schema definition for the `pack_context` tool.
pub(crate) fn pack_context_tool_def() -> JsonValue {
    let target_item = JsonValue::object(vec![
        ("type", JsonValue::str("object")),
        (
            "properties",
            JsonValue::object(vec![
                ("path", str_prop("Workspace-relative file path")),
                (
                    "symbol",
                    str_prop(
                        "Symbol name to extract (supports qualified names like 'Type::method' and comma-separated multiple symbols like 'fn_a, fn_b')",
                    ),
                ),
                (
                    "start_line",
                    int_prop(
                        "1-based start line for line-range extraction (used when 'symbol' is omitted)",
                    ),
                ),
                (
                    "end_line",
                    int_prop(
                        "1-based inclusive end line for line-range extraction (used with 'start_line')",
                    ),
                ),
                (
                    "note",
                    str_prop("Optional task note printed in the extracted section header"),
                ),
            ]),
        ),
        ("required", JsonValue::Array(vec![JsonValue::str("path")])),
        ("additionalProperties", JsonValue::Bool(false)),
    ]);

    JsonValue::object(vec![
        ("name", JsonValue::str("pack_context")),
        (
            "description",
            JsonValue::str(
                "Extract a high-density context packet covering 1..32 files/symbols in 1 RTT, bundling exact symbol bodies, file sha256, line numbers, deduplicated imports, sibling signatures/small types, and optional 1-hop workspace callers.",
            ),
        ),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "targets",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "1 to 32 extraction targets. Targets sharing the same file are grouped and deduplicated.",
                                    ),
                                ),
                                ("minItems", JsonValue::int(1)),
                                ("maxItems", JsonValue::int(MAX_TARGETS as i64)),
                                ("items", target_item),
                            ]),
                        ),
                        (
                            "target_specs",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Shorthand target strings '<path>[::<symbol>][::<instruction>]' (alternative or supplement to `targets`).",
                                    ),
                                ),
                                ("minItems", JsonValue::int(1)),
                                ("maxItems", JsonValue::int(MAX_TARGETS as i64)),
                                (
                                    "items",
                                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                                ),
                            ]),
                        ),
                        (
                            "budget_tokens",
                            int_prop(
                                "Optional global token budget: adaptively trims low-priority callers/siblings/tail to fit within `budget_tokens` instead of failing on size",
                            ),
                        ),
                        (
                            "include_imports",
                            bool_prop(
                                "Attach file-head import/use/#include lines (up to 40 lines) once per file (default: true)",
                            ),
                        ),
                        (
                            "include_siblings",
                            bool_prop(
                                "Attach sibling symbol signatures (and inline small <=30-line struct/enum definitions) once per file (default: true)",
                            ),
                        ),
                        (
                            "include_callers",
                            bool_prop(
                                "Search workspace for 1-hop callers/references of extracted symbols (up to 12 per symbol, default: false)",
                            ),
                        ),
                        (
                            "with_line_numbers",
                            bool_prop(
                                "Prefix extracted code lines with right-aligned '123 | ' line numbers (default: true)",
                            ),
                        ),
                        (
                            "include_draft",
                            bool_prop(
                                "Append Prefix-Cache-Safe Epistemic Push-MTP verified continuations and quarantine identifier guards at the tail of the packet (default: true)",
                            ),
                        ),
                        (
                            "draft_prefix",
                            str_prop(
                                "Optional code prefix for Epistemic Push-MTP / Tree Grafting (can be used standalone when `targets` and `target_specs` are omitted)",
                            ),
                        ),
                        (
                            "draft_instruction",
                            str_prop(
                                "Optional edit instruction checked by the G4 Override-Intent safety gate (auto-bypasses corpus push on breaking redesigns)",
                            ),
                        ),
                        (
                            "draft_max_tokens",
                            int_prop(
                                "Maximum continuation tokens for Epistemic Push-MTP balanced closure (default: 48)",
                            ),
                        ),
                        (
                            "mtp_branches",
                            JsonValue::object(vec![
                                ("type", JsonValue::str("array")),
                                (
                                    "description",
                                    JsonValue::str(
                                        "Optional 1..8 MTP lookahead branch specs ('<piece1,piece2:score>') for Healed Lookahead Tree Grafting (<= 128 nodes + 128-bit causal masks)",
                                    ),
                                ),
                                (
                                    "items",
                                    JsonValue::object(vec![("type", JsonValue::str("string"))]),
                                ),
                            ]),
                        ),
                        (
                            "include_dfa_mask",
                            bool_prop(
                                "Include 25,000-byte (200,000-token) quarantine bitmask summary for active forbidden/superseded identifiers (default: false)",
                            ),
                        ),
                        (
                            "bvocab_path",
                            str_prop(
                                "Optional workspace-relative `.bvocab` binary vocabulary table for decoder token-ID bridging",
                            ),
                        ),
                        (
                            "draft_json",
                            bool_prop(
                                "Return structured JSON when running standalone Push-MTP draft/graft/dfa-mask queries (default: false)",
                            ),
                        ),
                    ]),
                ),
                ("required", JsonValue::Array(vec![])),
                ("additionalProperties", JsonValue::Bool(false)),
            ]),
        ),
    ])
}

struct PackRequest {
    targets: Vec<PackTarget>,
    include_imports: bool,
    include_siblings: bool,
    include_callers: bool,
    with_line_numbers: bool,
    budget_tokens: Option<usize>,
    include_draft: bool,
    draft_prefix: Option<String>,
    draft_instruction: Option<String>,
    draft_max_tokens: usize,
    mtp_branches: Vec<String>,
    include_dfa_mask: bool,
    bvocab_path: Option<String>,
    draft_json: bool,
}

struct DraftProbe {
    label: String,
    prefix: String,
    note: Option<String>,
    exclude_path: String,
    exclude_sym: String,
}

struct PackTarget {
    path: String,
    symbol: Option<String>,
    start_line: Option<usize>,
    end_line: Option<usize>,
    note: Option<String>,
}

struct FileGroup {
    abs_path: PathBuf,
    display_path: String,
    targets: Vec<PackTarget>,
}

struct AnalyzedFile {
    content: String,
    sha256_short: String,
    lang: SourceLang,
    symbols: Vec<SymbolSpan>,
}

struct ExtractedBlock {
    header: String,
    note: Option<String>,
    start_line: usize,
    end_line: usize,
    exact_slice: Option<String>,
}

#[derive(Clone)]
struct CallerHit {
    rel_path: String,
    line_no: usize,
    snippet: String,
}

pub(crate) fn tool_pack_context_ctx(
    args: &JsonValue,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    let mut req = parse_request(args).map_err(ToolError::Message)?;
    if req.targets.is_empty() {
        return execute_standalone_mtp(&req, config, ctx);
    }

    let mut groups: Vec<FileGroup> = Vec::new();
    let mut group_index: BTreeMap<PathBuf, usize> = BTreeMap::new();

    for target in std::mem::take(&mut req.targets) {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let resolved =
            resolve_config_real_path(config, &target.path, true).map_err(ToolError::Message)?;
        if !resolved.is_file() {
            return Err(ToolError::Message(format!(
                "target '{}' is not a regular file",
                target.path
            )));
        }
        let display_path = format_display_path(config, &resolved, &target.path);
        let idx = match group_index.get(&resolved).copied() {
            Some(i) => i,
            None => {
                let i = groups.len();
                group_index.insert(resolved.clone(), i);
                groups.push(FileGroup {
                    abs_path: resolved,
                    display_path,
                    targets: Vec::new(),
                });
                i
            }
        };
        groups[idx].targets.push(target);
    }

    let workspace_files = if req.include_callers || req.include_draft {
        Some(collect_all_mounted_files(config, ctx)?)
    } else {
        None
    };

    let mut out = String::new();
    let mut caller_cache: BTreeMap<String, Vec<CallerHit>> = BTreeMap::new();
    let mut draft_probes: Vec<DraftProbe> = Vec::new();

    for (g_idx, group) in groups.iter().enumerate() {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }

        let file = read_and_analyze_file(&group.abs_path, &group.display_path)
            .map_err(ToolError::Message)?;
        let lines: Vec<&str> = file.content.lines().collect();
        let total_lines = lines.len();

        let mut extracted_blocks: Vec<ExtractedBlock> = Vec::new();
        let mut extracted_ranges: Vec<(usize, usize)> = Vec::new();
        let mut caller_symbols: Vec<(String, usize, usize)> = Vec::new();
        let mut needs_overview_fallback = false;
        let mut overview_notes: Vec<String> = Vec::new();

        for target in &group.targets {
            if ctx.is_cancelled() {
                return Err(ToolError::Cancelled(ctx.cancel_reason()));
            }
            if let Some(ref sym_raw) = target.symbol {
                let queries: Vec<&str> = sym_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if queries.is_empty() {
                    return Err(ToolError::Message(format!(
                        "target '{}' has empty 'symbol' value",
                        group.display_path
                    )));
                }
                for query in queries {
                    let sym = find_matching_symbol(&file.symbols, query).map_err(|e| {
                        ToolError::Message(format!(
                            "symbol '{query}' in '{}': {e}",
                            group.display_path
                        ))
                    })?;
                    let start = sym.start_line.max(1);
                    let end = sym.end_line.min(total_lines.max(1)).max(start);
                    let sym_sha = crate::index::compute_symbol_sha256(&file.content, sym);
                    let shared_single_line = start == end
                        && file
                            .symbols
                            .iter()
                            .filter(|s| s.start_line == start && s.end_line == end)
                            .count()
                            > 1;
                    let exact_slice = if shared_single_line {
                        file.content
                            .get(sym.attr_start_byte..sym.end_byte.min(file.content.len()))
                            .map(str::to_string)
                    } else {
                        None
                    };
                    extracted_ranges.push((start, end));
                    caller_symbols.push((sym.qualified_name.clone(), start, end));
                    if req.include_draft
                        && let Some(probe_prefix) = derive_symbol_draft_prefix(&sym.signature)
                    {
                        draft_probes.push(DraftProbe {
                            label: format!("{}::{}", group.display_path, sym.qualified_name),
                            prefix: probe_prefix,
                            note: target
                                .note
                                .clone()
                                .or_else(|| req.draft_instruction.clone()),
                            exclude_path: group.display_path.clone(),
                            exclude_sym: sym.qualified_name.clone(),
                        });
                    }
                    extracted_blocks.push(ExtractedBlock {
                        header: format!(
                            "## {} `{}` (L{}-L{}, sym_sha256:{sym_sha})",
                            sym.kind, sym.qualified_name, start, end
                        ),
                        note: target.note.clone(),
                        start_line: start,
                        end_line: end,
                        exact_slice,
                    });
                }
            } else if let Some(start_req) = target.start_line {
                if total_lines == 0 {
                    return Err(ToolError::Message(format!(
                        "file '{}' is empty; cannot extract line range starting at {start_req}",
                        group.display_path
                    )));
                }
                if start_req == 0 || start_req > total_lines {
                    return Err(ToolError::Message(format!(
                        "start_line {start_req} out of bounds for '{}' (1..={total_lines})",
                        group.display_path
                    )));
                }
                let end_req = target.end_line.unwrap_or(total_lines);
                if end_req < start_req {
                    return Err(ToolError::Message(format!(
                        "end_line {end_req} is smaller than start_line {start_req} for '{}'",
                        group.display_path
                    )));
                }
                let end_clamped = end_req.min(total_lines);
                extracted_ranges.push((start_req, end_clamped));
                extracted_blocks.push(ExtractedBlock {
                    header: format!("## lines L{start_req}-L{end_clamped}"),
                    note: target.note.clone(),
                    start_line: start_req,
                    end_line: end_clamped,
                    exact_slice: None,
                });
            } else {
                needs_overview_fallback = true;
                if let Some(ref note) = target.note {
                    overview_notes.push(note.clone());
                }
            }
        }

        if g_idx > 0 {
            push_checked(&mut out, "\n").map_err(ToolError::Message)?;
        }

        let header = format!(
            "# === {} (total {} lines, sha256:{}, {}) ===\n",
            group.display_path,
            total_lines,
            file.sha256_short,
            file.lang.as_label()
        );
        push_checked(&mut out, &header).map_err(ToolError::Message)?;

        if req.include_imports {
            let import_lines = collect_import_lines(&lines, file.lang);
            if !import_lines.is_empty() {
                push_checked(&mut out, "[Imports]\n").map_err(ToolError::Message)?;
                for (line_no, text) in import_lines {
                    let formatted = if req.with_line_numbers {
                        format!("{line_no:>4} | {text}\n")
                    } else {
                        format!("{text}\n")
                    };
                    push_checked(&mut out, &formatted).map_err(ToolError::Message)?;
                }
                push_checked(&mut out, "\n").map_err(ToolError::Message)?;
            }
        }

        if req.include_siblings && !file.symbols.is_empty() {
            let sibling_section = format_sibling_section(
                &file.symbols,
                &lines,
                &extracted_ranges,
                needs_overview_fallback,
                req.with_line_numbers,
            );
            if !sibling_section.is_empty() {
                push_checked(&mut out, "[Siblings / Contracts]\n").map_err(ToolError::Message)?;
                push_checked(&mut out, &sibling_section).map_err(ToolError::Message)?;
                push_checked(&mut out, "\n").map_err(ToolError::Message)?;
            }
        }

        if needs_overview_fallback {
            push_checked(&mut out, "## file overview").map_err(ToolError::Message)?;
            if !overview_notes.is_empty() {
                let note_line = format!(" — {}", overview_notes.join("; "));
                push_checked(&mut out, &note_line).map_err(ToolError::Message)?;
            }
            push_checked(&mut out, "\n").map_err(ToolError::Message)?;

            if !req.include_siblings && !file.symbols.is_empty() {
                push_checked(&mut out, "[Symbols]\n").map_err(ToolError::Message)?;
                for sym in file.symbols.iter().take(MAX_SIBLING_SIGNATURES) {
                    let line = format!(
                        "- {} `{}` (L{}-L{}): {}\n",
                        sym.kind, sym.qualified_name, sym.start_line, sym.end_line, sym.signature
                    );
                    push_checked(&mut out, &line).map_err(ToolError::Message)?;
                }
                push_checked(&mut out, "\n").map_err(ToolError::Message)?;
            }

            if total_lines > 0 {
                let preview_end = total_lines.min(MAX_FALLBACK_LINES);
                let label = format!("[Head L1-L{preview_end}]\n");
                push_checked(&mut out, &label).map_err(ToolError::Message)?;
                append_code_slice(&mut out, &lines, 1, preview_end, req.with_line_numbers)
                    .map_err(ToolError::Message)?;
                if preview_end < total_lines {
                    let more = format!("... ({} more lines omitted)\n", total_lines - preview_end);
                    push_checked(&mut out, &more).map_err(ToolError::Message)?;
                }
            }
        }

        for block in &extracted_blocks {
            push_checked(&mut out, &block.header).map_err(ToolError::Message)?;
            if let Some(ref note) = block.note {
                let note_text = format!(" — note: {note}");
                push_checked(&mut out, &note_text).map_err(ToolError::Message)?;
            }
            push_checked(&mut out, "\n").map_err(ToolError::Message)?;
            if let Some(ref exact) = block.exact_slice {
                let formatted = if req.with_line_numbers {
                    format!(
                        "{:>4} | {}\n",
                        block.start_line,
                        exact.trim_end_matches('\n')
                    )
                } else {
                    format!("{}\n", exact.trim_end_matches('\n'))
                };
                push_checked(&mut out, &formatted).map_err(ToolError::Message)?;
            } else if total_lines > 0 {
                append_code_slice(
                    &mut out,
                    &lines,
                    block.start_line,
                    block.end_line,
                    req.with_line_numbers,
                )
                .map_err(ToolError::Message)?;
            }
            push_checked(&mut out, "\n").map_err(ToolError::Message)?;
        }

        if req.include_callers && !caller_symbols.is_empty() {
            let files = workspace_files.as_deref().unwrap_or(&[]);
            let mut seen_sym: BTreeSet<String> = BTreeSet::new();
            let mut any_caller_header = false;

            for (sym_name, def_start, def_end) in &caller_symbols {
                let search_token = leaf_identifier(sym_name);
                if search_token.is_empty() || !seen_sym.insert(search_token.to_string()) {
                    continue;
                }
                if !any_caller_header {
                    push_checked(&mut out, "[Callers / References]\n")
                        .map_err(ToolError::Message)?;
                    any_caller_header = true;
                }

                let hits = if let Some(cached) = caller_cache.get(search_token) {
                    cached.clone()
                } else {
                    let found = search_callers(config, files, search_token, ctx)?;
                    caller_cache.insert(search_token.to_string(), found.clone());
                    found
                };

                let filtered: Vec<&CallerHit> = hits
                    .iter()
                    .filter(|h| {
                        !(h.rel_path == group.display_path
                            && h.line_no >= *def_start
                            && h.line_no <= *def_end)
                    })
                    .take(MAX_CALLERS_PER_SYMBOL)
                    .collect();

                if filtered.is_empty() {
                    let line = format!("- `{sym_name}`: (no external callers found)\n");
                    push_checked(&mut out, &line).map_err(ToolError::Message)?;
                } else {
                    let line = format!("- `{sym_name}`:\n");
                    push_checked(&mut out, &line).map_err(ToolError::Message)?;
                    for hit in filtered {
                        let entry = format!(
                            "  - {}:{} | {}\n",
                            hit.rel_path,
                            hit.line_no,
                            hit.snippet.trim()
                        );
                        push_checked(&mut out, &entry).map_err(ToolError::Message)?;
                    }
                }
            }
        }
    }

    if req.include_draft {
        let tail_section = build_pack_mtp_tail(
            &req,
            config,
            workspace_files.as_deref().unwrap_or(&[]),
            &draft_probes,
        )?;
        if !tail_section.is_empty()
            && out
                .len()
                .saturating_add(tail_section.len())
                .saturating_add(2)
                <= MAX_READ_BYTES
        {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
            out.push_str(&tail_section);
        }
    }

    let mut final_out = out.trim_end_matches('\n').to_string();
    if let Some(budget) = req.budget_tokens
        && crate::index::estimate_tokens(&final_out) > budget
    {
        let approx_bytes = budget.saturating_mul(4).max(64);
        let (trimmed, _) = crate::tx_engine::truncate_head_tail_utf8(&final_out, approx_bytes);
        final_out = format!("{trimmed}\n[... trimmed to fit budget_tokens={budget} ...]");
    }
    Ok(final_out)
}

fn parse_request(args: &JsonValue) -> Result<PackRequest, String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "arguments must be a JSON object".to_string())?;

    let mut targets = Vec::new();
    if let Some(targets_val) = obj.get("targets").filter(|v| !matches!(v, JsonValue::Null)) {
        let targets_arr = match targets_val {
            JsonValue::Array(arr) => arr,
            _ => return Err("targets must be an array".to_string()),
        };
        for (idx, item) in targets_arr.iter().enumerate() {
            targets.push(parse_target(item, idx)?);
        }
    }
    if let Some(specs_val) = obj
        .get("target_specs")
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        let specs_arr = match specs_val {
            JsonValue::Array(arr) => arr,
            _ => return Err("target_specs must be an array of strings".to_string()),
        };
        for (idx, item) in specs_arr.iter().enumerate() {
            let raw = item
                .as_str()
                .ok_or_else(|| format!("target_specs[{idx}] must be a string"))?;
            let (path, symbol, note) = crate::cli::parse_pack_target_spec(raw)?;
            targets.push(PackTarget {
                path,
                symbol,
                start_line: None,
                end_line: None,
                note,
            });
        }
    }
    let include_draft = obj
        .get("include_draft")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let draft_prefix = obj
        .get("draft_prefix")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let draft_instruction = obj
        .get("draft_instruction")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let draft_max_tokens = obj
        .get("draft_max_tokens")
        .and_then(JsonValue::as_u64)
        .map(|n| (n as usize).clamp(1, 256))
        .unwrap_or(48);
    let mut mtp_branches = Vec::new();
    if let Some(branches_val) = obj
        .get("mtp_branches")
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        let arr = match branches_val {
            JsonValue::Array(a) => a,
            _ => return Err("mtp_branches must be an array of strings".to_string()),
        };
        for (idx, b) in arr.iter().enumerate() {
            let s = b
                .as_str()
                .ok_or_else(|| format!("mtp_branches[{idx}] must be a string"))?;
            if !s.trim().is_empty() {
                mtp_branches.push(s.trim().to_string());
            }
        }
    }
    let include_dfa_mask = obj
        .get("include_dfa_mask")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let bvocab_path = obj
        .get("bvocab_path")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let draft_json = obj
        .get("draft_json")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    let has_standalone_mtp = draft_prefix.is_some() || !mtp_branches.is_empty() || include_dfa_mask;
    if targets.is_empty() && !has_standalone_mtp {
        return Err(
            "pack_context requires at least 1 entry in `targets` or `target_specs`".to_string(),
        );
    }
    if targets.len() > MAX_TARGETS {
        return Err(format!(
            "targets supports at most {MAX_TARGETS} items (got {})",
            targets.len()
        ));
    }

    let budget_tokens = match obj.get("budget_tokens").and_then(JsonValue::as_i64) {
        Some(n) if n <= 0 => return Err("budget_tokens must be >= 1".to_string()),
        Some(n) => Some(n as usize),
        None => None,
    };

    let include_imports = obj
        .get("include_imports")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let include_siblings = obj
        .get("include_siblings")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let include_callers = obj
        .get("include_callers")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let with_line_numbers = obj
        .get("with_line_numbers")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);

    Ok(PackRequest {
        targets,
        include_imports,
        include_siblings,
        include_callers,
        with_line_numbers,
        budget_tokens,
        include_draft,
        draft_prefix,
        draft_instruction,
        draft_max_tokens,
        mtp_branches,
        include_dfa_mask,
        bvocab_path,
        draft_json,
    })
}

fn parse_target(val: &JsonValue, idx: usize) -> Result<PackTarget, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("targets[{idx}] must be an object"))?;

    let path = obj
        .get("path")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("targets[{idx}].path must be a non-empty string"))?
        .to_string();

    let symbol = obj
        .get("symbol")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let start_line = obj
        .get("start_line")
        .and_then(JsonValue::as_u64)
        .map(|n| n as usize);
    let end_line = obj
        .get("end_line")
        .and_then(JsonValue::as_u64)
        .map(|n| n as usize);
    let note = obj
        .get("note")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if end_line.is_some() && start_line.is_none() {
        return Err(format!("targets[{idx}].end_line requires start_line"));
    }
    if let (Some(s), Some(e)) = (start_line, end_line)
        && e < s
    {
        return Err(format!(
            "targets[{idx}].end_line ({e}) must be >= start_line ({s})"
        ));
    }

    Ok(PackTarget {
        path,
        symbol,
        start_line,
        end_line,
        note,
    })
}

fn format_display_path(config: &Config, canon: &Path, fallback: &str) -> String {
    if let Some(m) = config.matching_mount(canon)
        && let Ok(rel) = canon.strip_prefix(&m.path)
    {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if config.is_virtual_multi_root() {
            return format!("{}/{rel_s}", m.name);
        }
        return rel_s;
    }
    fallback.replace('\\', "/")
}

fn read_and_analyze_file(abs_path: &Path, display_path: &str) -> Result<AnalyzedFile, String> {
    let meta =
        fs::metadata(abs_path).map_err(|e| format!("failed to stat '{display_path}': {e}"))?;
    if meta.len() as usize > MAX_READ_BYTES * 2 {
        return Err(format!(
            "file '{display_path}' exceeds 2 MiB pack limit ({} bytes)",
            meta.len()
        ));
    }
    let bytes = fs::read(abs_path).map_err(|e| format!("failed to read '{display_path}': {e}"))?;
    let sha256_short = sha256_hex_short(&bytes);
    let content = String::from_utf8(bytes)
        .map_err(|e| format!("file '{display_path}' is not valid UTF-8: {e}"))?;
    let lang = detect_source_lang(abs_path);
    let symbols = extract_symbols(&content, lang);
    Ok(AnalyzedFile {
        content,
        sha256_short,
        lang,
        symbols,
    })
}

fn collect_import_lines<'a>(lines: &[&'a str], lang: SourceLang) -> Vec<(usize, &'a str)> {
    let mut result = Vec::new();
    let mut in_rust_use_block = false;

    for (idx, &raw) in lines.iter().enumerate() {
        if result.len() >= MAX_IMPORT_LINES {
            break;
        }
        let trimmed = raw.trim();
        let line_no = idx + 1;

        if in_rust_use_block {
            result.push((line_no, raw));
            if trimmed.ends_with(';') {
                in_rust_use_block = false;
            }
            continue;
        }

        if is_import_line(trimmed, lang) {
            result.push((line_no, raw));
            if matches!(lang, SourceLang::Rust) && !trimmed.ends_with(';') {
                in_rust_use_block = true;
            }
        }
    }

    result
}

fn is_import_line(trimmed: &str, lang: SourceLang) -> bool {
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return false;
    }
    match lang {
        SourceLang::Rust => {
            trimmed.starts_with("use ")
                || trimmed.starts_with("pub use ")
                || trimmed.starts_with("pub(crate) use ")
                || trimmed.starts_with("extern crate ")
        }
        SourceLang::Python => trimmed.starts_with("import ") || trimmed.starts_with("from "),
        SourceLang::TypeScript => {
            trimmed.starts_with("import ")
                || (trimmed.starts_with("export ") && trimmed.contains(" from "))
        }
        SourceLang::Go => trimmed.starts_with("import ") || trimmed == "import (",
        SourceLang::CudaCpp => trimmed.starts_with("#include "),
        SourceLang::Markdown | SourceLang::Toml | SourceLang::Json | SourceLang::Yaml => false,
        SourceLang::Unknown => {
            trimmed.starts_with("use ")
                || trimmed.starts_with("import ")
                || trimmed.starts_with("#include ")
                || trimmed.starts_with("from ")
        }
    }
}

fn format_sibling_section(
    symbols: &[SymbolSpan],
    lines: &[&str],
    extracted_ranges: &[(usize, usize)],
    is_overview: bool,
    with_line_numbers: bool,
) -> String {
    let mut out = String::new();
    let mut emitted = 0usize;

    for sym in symbols {
        if sym.kind == "impl" {
            continue;
        }
        if emitted >= MAX_SIBLING_SIGNATURES {
            let _ = writeln!(out, "... (truncated at {MAX_SIBLING_SIGNATURES} siblings)");
            break;
        }

        if !is_overview
            && extracted_ranges
                .iter()
                .any(|&(s, e)| s <= sym.start_line && e >= sym.end_line)
        {
            continue;
        }

        let span_len = sym.end_line.saturating_sub(sym.start_line) + 1;
        let is_small_type = matches!(sym.kind, "struct" | "enum" | "interface")
            && span_len <= MAX_INLINE_TYPE_LINES
            && sym.start_line >= 1
            && sym.end_line <= lines.len();

        if is_small_type {
            let _ = writeln!(
                out,
                "- {} `{}` (L{}-L{}):",
                sym.kind, sym.qualified_name, sym.start_line, sym.end_line
            );
            let width = sym.end_line.to_string().len().max(4);
            for line_no in sym.start_line..=sym.end_line {
                let text = lines[line_no - 1];
                if with_line_numbers {
                    let _ = writeln!(out, "  {line_no:>width$} | {text}");
                } else {
                    let _ = writeln!(out, "  {text}");
                }
            }
        } else {
            let _ = writeln!(
                out,
                "- {} `{}` (L{}-L{}): {}",
                sym.kind, sym.qualified_name, sym.start_line, sym.end_line, sym.signature
            );
        }
        emitted += 1;
    }

    out
}

fn append_code_slice(
    out: &mut String,
    lines: &[&str],
    start_line: usize,
    end_line: usize,
    with_line_numbers: bool,
) -> Result<(), String> {
    let clamped_start = start_line.max(1);
    let clamped_end = end_line.min(lines.len());
    if clamped_start > clamped_end {
        return Ok(());
    }

    let width = clamped_end.to_string().len().max(4);
    for line_no in clamped_start..=clamped_end {
        let text = lines[line_no - 1];
        if with_line_numbers {
            let line = format!("{line_no:>width$} | {text}\n");
            push_checked(out, &line)?;
        } else {
            push_checked(out, text)?;
            push_checked(out, "\n")?;
        }
    }
    Ok(())
}

fn push_checked(out: &mut String, chunk: &str) -> Result<(), String> {
    if out.len().saturating_add(chunk.len()) > MAX_READ_BYTES {
        return Err(format!(
            "pack_context output exceeds {MAX_READ_BYTES} bytes; reduce targets or disable include_siblings/include_callers"
        ));
    }
    out.push_str(chunk);
    Ok(())
}

fn collect_all_mounted_files(
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<Vec<(PathBuf, String)>, ToolError> {
    let mut mounts = config.effective_mounts();
    mounts.sort_by(|a, b| a.name.cmp(&b.name));
    let is_virtual = config.is_virtual_multi_root();
    let mut out = Vec::new();

    for m in mounts {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        let rem = MAX_CALLER_FILES_SCANNED.saturating_sub(out.len());
        if rem == 0 {
            break;
        }
        let mut local = Vec::new();
        collect_workspace_files(&m.path, &m.path, false, &mut local, rem);
        for (rel, abs) in local {
            let display = if is_virtual {
                format!("{}/{rel}", m.name)
            } else {
                rel
            };
            out.push((abs, display));
        }
    }
    Ok(out)
}

fn search_callers(
    config: &Config,
    files: &[(PathBuf, String)],
    token: &str,
    ctx: &mut ExecContext<'_>,
) -> Result<Vec<CallerHit>, ToolError> {
    let mut hits = Vec::new();
    let idx_pairs: Vec<(String, PathBuf)> = files
        .iter()
        .map(|(abs, rel)| (rel.clone(), abs.clone()))
        .collect();
    let snap = crate::index::load_or_refresh_workspace_index(
        &config.root,
        config.state_dir.as_deref(),
        &idx_pairs,
    );
    let Some(cand_indices) = snap.ident_to_file_indices.get(token) else {
        return Ok(hits);
    };

    for &f_idx in cand_indices {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        if hits.len() >= MAX_CALLERS_PER_SYMBOL * 2 {
            break;
        }
        let Some(entry) = snap.entries.get(f_idx as usize) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&entry.abs_path) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        let code_hits = crate::index::scan_code_identifiers(&text, entry.lang);
        if let Some(occurrences) = code_hits.get(token) {
            let mut seen_lines = BTreeSet::new();
            for occ in occurrences {
                if occ.line > 0 && occ.line <= lines.len() && seen_lines.insert(occ.line) {
                    hits.push(CallerHit {
                        rel_path: entry.rel_path.clone(),
                        line_no: occ.line,
                        snippet: lines[occ.line - 1].to_string(),
                    });
                    if hits.len() >= MAX_CALLERS_PER_SYMBOL * 2 {
                        break;
                    }
                }
            }
        }
    }

    Ok(hits)
}

fn leaf_identifier(sym: &str) -> &str {
    sym.rsplit("::")
        .next()
        .unwrap_or(sym)
        .rsplit('.')
        .next()
        .unwrap_or(sym)
        .trim()
}

fn derive_symbol_draft_prefix(signature: &str) -> Option<String> {
    let trimmed = signature.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(arrow_pos) = trimmed.find("->") {
        let up_to_arrow = &trimmed[..arrow_pos + 2];
        return Some(format!("{up_to_arrow} "));
    }
    if let Some(paren_pos) = trimmed.find('(') {
        return Some(trimmed[..=paren_pos].to_string());
    }
    None
}

fn resolve_vocab_bridge(
    config: &Config,
    bvocab_path: Option<&str>,
    mtp_idx: &crate::mtp::MtpSuffixIndex,
) -> Result<crate::mtp_graft::VocabBridge, ToolError> {
    if let Some(raw_p) = bvocab_path {
        let resolved = resolve_config_real_path(config, raw_p, true).map_err(ToolError::Message)?;
        let bytes = fs::read(&resolved)
            .map_err(|e| ToolError::Message(format!("failed to read bvocab '{raw_p}': {e}")))?;
        let table =
            crate::mtp_graft::BvocabTable::from_bytes(&bytes).map_err(ToolError::Message)?;
        Ok(crate::mtp_graft::VocabBridge::from_bvocab(table))
    } else {
        Ok(crate::mtp_graft::VocabBridge::from_dynamic_map(
            mtp_idx.tokenizer().piece_id_map(),
        ))
    }
}

fn collect_forbidden_token_ids(
    bridge: &crate::mtp_graft::VocabBridge,
    forbidden_identifiers: &[String],
) -> Vec<u32> {
    let mut ids = BTreeSet::new();
    for ident in forbidden_identifiers {
        let mapped = bridge.map_piece_to_decoder_ids(ident);
        if mapped.len() == 1 {
            ids.insert(mapped[0]);
        } else {
            let mut subs = Vec::new();
            crate::mtp::split_identifier_subwords(ident, &mut subs);
            if subs.len() == 1 {
                for id in mapped {
                    ids.insert(id);
                }
            }
        }
    }
    ids.into_iter().collect()
}

fn build_pack_mtp_tail(
    req: &PackRequest,
    config: &Config,
    files: &[(PathBuf, String)],
    probes: &[DraftProbe],
) -> Result<String, ToolError> {
    let idx_pairs: Vec<(String, PathBuf)> = files
        .iter()
        .map(|(abs, rel)| (rel.clone(), abs.clone()))
        .collect();
    if idx_pairs.is_empty() {
        return Ok(String::new());
    }
    let mtp_idx =
        crate::mtp::load_or_build_mtp_index(&config.root, config.state_dir.as_deref(), &idx_pairs);

    let global_override = req
        .draft_instruction
        .as_deref()
        .is_some_and(crate::mtp::has_override_intent);
    let all_probes_override = !probes.is_empty()
        && probes.iter().all(|p| {
            p.note
                .as_deref()
                .is_some_and(crate::mtp::has_override_intent)
        });
    if global_override || all_probes_override {
        return Ok(String::new());
    }

    let mut pushed = Vec::new();
    if let Some(ref explicit_prefix) = req.draft_prefix {
        let disp = crate::mtp::evaluate_epistemic_push_mtp(
            &mtp_idx,
            &config.root,
            config.state_dir.as_deref(),
            explicit_prefix,
            req.draft_instruction.as_deref(),
            None,
            crate::mtp::DEFAULT_MIN_PUSH_LCB_Q16,
            req.draft_max_tokens,
        );
        if let crate::mtp::PushDisposition::Pushed(cand) = disp {
            pushed.push((explicit_prefix.clone(), cand));
        }
    }

    for probe in probes {
        let disp = crate::mtp::evaluate_epistemic_push_mtp(
            &mtp_idx,
            &config.root,
            config.state_dir.as_deref(),
            &probe.prefix,
            probe.note.as_deref(),
            Some((
                probe.exclude_path.as_str(),
                Some(probe.exclude_sym.as_str()),
            )),
            crate::mtp::DEFAULT_MIN_PUSH_LCB_Q16,
            req.draft_max_tokens,
        );
        if let crate::mtp::PushDisposition::Pushed(cand) = disp {
            pushed.push((probe.label.clone(), cand));
        }
    }

    let active_ids = mtp_idx.active_identifiers(&config.root, config.state_dir.as_deref());
    let forbidden = crate::mtp::active_forbidden_identifiers(
        &config.root,
        config.state_dir.as_deref(),
        &active_ids,
    );
    let quar_patterns =
        crate::mtp::active_quarantined_patterns(&config.root, config.state_dir.as_deref());

    let mut tail =
        crate::mtp::format_push_mtp_tail_block_with_patterns(&pushed, &forbidden, &quar_patterns);
    if req.include_dfa_mask {
        let bridge = resolve_vocab_bridge(config, req.bvocab_path.as_deref(), &mtp_idx)?;
        let forbidden_tids = collect_forbidden_token_ids(&bridge, &forbidden);
        let vocab_sz = bridge.vocab_len().max(1);
        let mask = crate::mtp_graft::compile_quarantine_bitmask(vocab_sz, false, &forbidden_tids);
        let mask_json = crate::mtp_graft::format_bitmask_json(&mask, &forbidden).to_json_string();
        if !tail.is_empty() && !tail.ends_with('\n') {
            tail.push('\n');
        }
        tail.push_str(&format!(
            "=== [Epistemic Contract Bitmask DFA] ===\n{mask_json}\n"
        ));
    }
    Ok(tail)
}

fn execute_standalone_mtp(
    req: &PackRequest,
    config: &Config,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let files = collect_all_mounted_files(config, ctx)?;
    let idx_pairs: Vec<(String, PathBuf)> = files
        .iter()
        .map(|(abs, rel)| (rel.clone(), abs.clone()))
        .collect();
    let mtp_idx =
        crate::mtp::load_or_build_mtp_index(&config.root, config.state_dir.as_deref(), &idx_pairs);
    let override_bypass = req
        .draft_instruction
        .as_deref()
        .is_some_and(crate::mtp::has_override_intent);
    let active_ids = mtp_idx.active_identifiers(&config.root, config.state_dir.as_deref());
    let forbidden = if override_bypass {
        Vec::new()
    } else {
        crate::mtp::active_forbidden_identifiers(
            &config.root,
            config.state_dir.as_deref(),
            &active_ids,
        )
    };
    let bridge = resolve_vocab_bridge(config, req.bvocab_path.as_deref(), &mtp_idx)?;

    if !req.mtp_branches.is_empty() {
        let prefix = req.draft_prefix.as_deref().unwrap_or("");
        let mut parsed_branches = Vec::with_capacity(req.mtp_branches.len());
        for raw_b in &req.mtp_branches {
            let mut b =
                crate::mtp_graft::parse_mtp_branch_spec(raw_b).map_err(ToolError::Message)?;
            b.token_ids = b
                .pieces
                .iter()
                .map(|p| {
                    bridge
                        .map_piece_to_decoder_ids(p)
                        .into_iter()
                        .next()
                        .unwrap_or(0)
                })
                .collect();
            parsed_branches.push(b);
        }

        let to_chains = |cands: Vec<crate::mtp::MtpContinuationCandidate>| {
            cands
                .into_iter()
                .map(|c| {
                    let pieces = crate::mtp::tokenize_pieces(&c.continuation, SourceLang::Rust);
                    let tids = pieces
                        .iter()
                        .map(|p| {
                            bridge
                                .map_piece_to_decoder_ids(p)
                                .into_iter()
                                .next()
                                .unwrap_or(0)
                        })
                        .collect();
                    crate::mtp_graft::CorpusChainInput {
                        pieces,
                        token_ids: tids,
                        score_q16: c.confidence_lcb_q16,
                    }
                })
                .collect::<Vec<_>>()
        };

        let direct_cands = if override_bypass || prefix.is_empty() {
            Vec::new()
        } else {
            crate::mtp::propose_continuations(
                &mtp_idx,
                &config.root,
                config.state_dir.as_deref(),
                prefix,
                None,
                req.draft_max_tokens,
                4,
            )
        };
        let direct_chains = to_chains(direct_cands);

        let tree = crate::mtp_graft::synthesize_grafted_tree(
            prefix,
            override_bypass,
            &direct_chains,
            &parsed_branches,
            crate::mtp_graft::DEFAULT_MIN_GRAFT_CONF_Q16,
            |ext_prefix| {
                let cands = crate::mtp::propose_continuations(
                    &mtp_idx,
                    &config.root,
                    config.state_dir.as_deref(),
                    ext_prefix,
                    None,
                    req.draft_max_tokens,
                    3,
                );
                to_chains(cands)
            },
        );

        if req.draft_json {
            return Ok(crate::mtp_graft::format_grafted_tree_json(&tree).to_json_string());
        }
        return Ok(crate::mtp_graft::format_grafted_tree_text(&tree));
    }

    if req.include_dfa_mask && req.draft_prefix.is_none() {
        let forbidden_tids = collect_forbidden_token_ids(&bridge, &forbidden);
        let vocab_sz = bridge.vocab_len().max(1);
        let mask = crate::mtp_graft::compile_quarantine_bitmask(
            vocab_sz,
            override_bypass,
            &forbidden_tids,
        );
        return Ok(crate::mtp_graft::format_bitmask_json(&mask, &forbidden).to_json_string());
    }

    let prefix = req.draft_prefix.as_deref().unwrap_or("");
    let disp = crate::mtp::evaluate_epistemic_push_mtp(
        &mtp_idx,
        &config.root,
        config.state_dir.as_deref(),
        prefix,
        req.draft_instruction.as_deref(),
        None,
        crate::mtp::DEFAULT_MIN_PUSH_LCB_Q16,
        req.draft_max_tokens,
    );
    let cands = if override_bypass {
        Vec::new()
    } else {
        crate::mtp::propose_continuations(
            &mtp_idx,
            &config.root,
            config.state_dir.as_deref(),
            prefix,
            None,
            req.draft_max_tokens,
            5,
        )
    };
    let epoch = crate::mtp::current_oracle_epoch(&config.root, config.state_dir.as_deref());

    if req.draft_json {
        return Ok(
            crate::mtp::format_draft_json(&disp, &cands, &forbidden, epoch).to_json_string(),
        );
    }

    let mut pushed = Vec::new();
    if let crate::mtp::PushDisposition::Pushed(ref c) = disp {
        pushed.push((prefix.to_string(), c.clone()));
    }
    let tail = crate::mtp::format_push_mtp_tail_block(&pushed, &forbidden);
    if !tail.is_empty() {
        Ok(tail.trim_end_matches('\n').to_string())
    } else {
        Ok(crate::mtp::format_draft_json(&disp, &cands, &forbidden, epoch).to_json_string())
    }
}
