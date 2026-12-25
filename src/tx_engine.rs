#![forbid(unsafe_code)]

//! Transaction engine utilities for `localscale`.
//!
//! Provides:
//! 1. Deadlock-free fine-grained path-set locking ([`PathLockGuard`], [`acquire_path_locks`]).
//! 2. Per-symbol CAS verification, indentation alignment, pure-text Blitz patch parsing,
//!    atomic temp+rename writes, and bounded unified diff rendering.
//! 3. 128-bit Rust semantic token-stream fingerprinting, bounded semantic verify cache,
//!    persistent warm delta cleanroom management, and multi-candidate `verify_mux`.
//! 4. UTF-8-safe head+tail capped stream reading and `MicroRepairPacket` diagnostic extraction.

use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::crypto::{sha256, sha256_hex_full, sha256_hex_short};
use crate::json::JsonValue;
use crate::symbols::SymbolSpan;

// ---------------------------------------------------------------------------
// 1. Deadlock-Free Fine-Grained Path-Set Lock Table
// ---------------------------------------------------------------------------

fn path_lock_table() -> &'static (Mutex<HashSet<PathBuf>>, Condvar) {
    static TABLE: OnceLock<(Mutex<HashSet<PathBuf>>, Condvar)> = OnceLock::new();
    TABLE.get_or_init(|| (Mutex::new(HashSet::new()), Condvar::new()))
}

/// RAII guard that releases a sorted, deduplicated set of locked paths on drop.
#[derive(Debug)]
pub(crate) struct PathLockGuard {
    paths: Vec<PathBuf>,
}

impl Drop for PathLockGuard {
    fn drop(&mut self) {
        if self.paths.is_empty() {
            return;
        }
        let (lock, cvar) = path_lock_table();
        let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
        for p in &self.paths {
            active.remove(p);
        }
        cvar.notify_all();
    }
}

/// Acquires exclusive locks on all `paths` atomically and deadlock-free.
///
/// Paths are deduplicated and sorted lexicographically before acquisition.
/// Disjoint path sets proceed in parallel; overlapping sets serialize cleanly.
pub(crate) fn acquire_path_locks(paths: &[PathBuf]) -> PathLockGuard {
    let mut normalized: Vec<PathBuf> = paths.to_vec();
    normalized.sort();
    normalized.dedup();

    if normalized.is_empty() {
        return PathLockGuard { paths: normalized };
    }

    let (lock, cvar) = path_lock_table();
    let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
    while normalized.iter().any(|p| active.contains(p)) {
        active = cvar.wait(active).unwrap_or_else(|e| e.into_inner());
    }
    for p in &normalized {
        active.insert(p.clone());
    }
    drop(active);

    PathLockGuard { paths: normalized }
}

// ---------------------------------------------------------------------------
// 2. Per-Symbol CAS, Indentation, Blitz Patch Parser, Atomic Write, Diff
// ---------------------------------------------------------------------------

/// How a symbol-targeted patch should be applied relative to a [`SymbolSpan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SymbolPatchMode {
    Replace,
    InsertBefore,
    InsertAfter,
}

/// Verifies that the SHA-256 hex digest of `sym` in `existing_source` starts with
/// `expected_prefix` (case-insensitive).
pub(crate) fn verify_expected_symbol_sha(
    existing_source: &str,
    sym: &SymbolSpan,
    expected_prefix: &str,
    op_idx: usize,
    raw_path: &str,
) -> Result<(), String> {
    let trimmed = expected_prefix.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "op[{op_idx}] on {raw_path} ({}): expected_symbol_sha256 must not be empty",
            sym.qualified_name
        ));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "op[{op_idx}] on {raw_path} ({}): expected_symbol_sha256 '{trimmed}' is not valid hex",
            sym.qualified_name
        ));
    }

    let bytes = existing_source.as_bytes();
    let start = sym.attr_start_byte.min(bytes.len());
    let end = sym.end_byte.min(bytes.len()).max(start);
    let slice = &bytes[start..end];

    let actual_full = sha256_hex_full(slice);
    let expected_lower = trimmed.to_ascii_lowercase();
    if !actual_full.starts_with(&expected_lower) {
        let actual_short = sha256_hex_short(slice);
        return Err(format!(
            "CAS mismatch at op[{op_idx}] for {raw_path}::{}: expected_symbol_sha256='{expected_lower}', actual_symbol_sha256='{actual_short}'",
            sym.qualified_name
        ));
    }
    Ok(())
}

/// Aligns `new_code` indentation to match the leading horizontal whitespace of
/// the line containing `sym.attr_start_byte` (falling back to `sym.item_start_byte`).
///
/// If the target line indent is non-empty and either every non-empty line in
/// `new_code` starts at column 0 or the first line starts at column 0 and the
/// minimum indent of remaining non-empty lines is 0, prepends the target indent
/// to every non-empty line. Otherwise preserves `new_code` verbatim.
///
/// Also strips a single trailing newline mismatch when the replaced span does
/// not end with a newline.
pub(crate) fn align_symbol_indentation(
    existing_source: &str,
    sym: &SymbolSpan,
    new_code: &str,
) -> String {
    let bytes = existing_source.as_bytes();
    let anchor = if sym.attr_start_byte <= bytes.len() {
        sym.attr_start_byte
    } else {
        sym.item_start_byte.min(bytes.len())
    };

    let line_start = bytes[..anchor]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |idx| idx + 1);
    let indent_end = bytes[line_start..]
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .map_or(bytes.len(), |off| line_start + off);
    let target_indent = &existing_source[line_start..indent_end];

    let span_start = sym.attr_start_byte.min(bytes.len());
    let span_end = sym.end_byte.min(bytes.len()).max(span_start);
    let span_ends_with_nl = span_end > span_start && bytes[span_end - 1] == b'\n';

    let mut adjusted = new_code;
    if !span_ends_with_nl && adjusted.ends_with('\n') {
        adjusted = &adjusted[..adjusted.len() - 1];
        if adjusted.ends_with('\r') {
            adjusted = &adjusted[..adjusted.len() - 1];
        }
    }

    if target_indent.is_empty() || adjusted.is_empty() {
        return adjusted.to_string();
    }

    let non_empty_lines: Vec<&str> = adjusted
        .split('\n')
        .filter(|line| !line.trim_end_matches('\r').trim().is_empty())
        .collect();
    if non_empty_lines.is_empty() {
        return adjusted.to_string();
    }

    let leading_ws_len = |line: &str| -> usize {
        line.bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count()
    };

    let first_at_col0 = leading_ws_len(non_empty_lines[0]) == 0;
    let all_at_col0 = non_empty_lines.iter().all(|l| leading_ws_len(l) == 0);
    let min_rest_indent = non_empty_lines[1..]
        .iter()
        .map(|l| leading_ws_len(l))
        .min()
        .unwrap_or(0);

    if !(all_at_col0 || (first_at_col0 && min_rest_indent == 0)) {
        return adjusted.to_string();
    }

    let mut out =
        String::with_capacity(adjusted.len() + target_indent.len() * non_empty_lines.len());
    for (idx, line) in adjusted.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if !line.trim_end_matches('\r').trim().is_empty() {
            out.push_str(target_indent);
        }
        out.push_str(line);
    }
    out
}

/// Directive kind for a pure-text Blitz patch block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlitzBlockMode {
    ReplaceSymbol,
    InsertAfterSymbol,
    InsertBeforeSymbol,
    NewFile,
}

/// A parsed block from pure-text multi-agent Blitz patch output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlitzPatchBlock {
    pub(crate) mode: BlitzBlockMode,
    pub(crate) path: String,
    pub(crate) symbol: Option<String>,
    pub(crate) content: String,
}

/// Splits `<path>::<symbol>` at the first `::` while ignoring a Windows drive
/// colon prefix such as `C:\...` or `C:/...`.
fn split_blitz_path_and_symbol(target: &str) -> Result<(String, String), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("blitz directive target is empty".to_string());
    }

    let bytes = trimmed.as_bytes();
    let search_from = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        3
    } else {
        0
    };

    let rel_pos = trimmed[search_from..]
        .find("::")
        .ok_or_else(|| format!("blitz directive target '{trimmed}' is missing '::' separator"))?;
    let split_at = search_from + rel_pos;

    let path = trimmed[..split_at].trim();
    let symbol = trimmed[split_at + 2..].trim();
    if path.is_empty() {
        return Err(format!("blitz directive target '{trimmed}' has empty path"));
    }
    if symbol.is_empty() {
        return Err(format!(
            "blitz directive target '{trimmed}' has empty symbol"
        ));
    }

    Ok((path.to_string(), symbol.to_string()))
}

/// Strips a single outer markdown code fence wrapper if present.
fn strip_outer_markdown_fence(input: &str) -> &str {
    let trimmed = input.trim();
    let Some(first_nl) = trimmed.find('\n') else {
        return input;
    };
    let first_line = trimmed[..first_nl].trim();
    if !first_line.starts_with("```") {
        return input;
    }
    let body = &trimmed[first_nl + 1..];
    if let Some(last_nl) = body.rfind('\n') {
        if body[last_nl + 1..].trim() == "```" {
            return &body[..last_nl];
        }
    } else if body.trim() == "```" {
        return "";
    }
    input
}

/// Parses pure-text Blitz patch blocks:
/// - `@replace <path>::<symbol>\n<body>\n@end`
/// - `@insert_after <path>::<symbol>\n<body>\n@end`
/// - `@insert_before <path>::<symbol>\n<body>\n@end`
/// - `@new_file <path>\n<body>\n@end`
///
/// Supports optional outer markdown code fences and fails closed on unclosed
/// blocks or empty path/symbol selectors.
pub(crate) fn parse_blitz_patch_text(patch_text: &str) -> Result<Vec<BlitzPatchBlock>, String> {
    let unwrapped = strip_outer_markdown_fence(patch_text);
    let mut blocks = Vec::new();
    let mut current: Option<(BlitzBlockMode, String, Option<String>, String)> = None;

    for (idx, raw_line) in unwrapped.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();

        if let Some((_, _, _, ref mut body)) = current {
            if trimmed == "@end" {
                if let Some((mode, path, symbol, content)) = current.take() {
                    blocks.push(BlitzPatchBlock {
                        mode,
                        path,
                        symbol,
                        content,
                    });
                }
            } else {
                if !body.is_empty() {
                    body.push('\n');
                }
                body.push_str(line);
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with("```") {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("@replace ") {
            let (path, symbol) = split_blitz_path_and_symbol(rest)
                .map_err(|e| format!("line {line_no}: @replace {e}"))?;
            current = Some((
                BlitzBlockMode::ReplaceSymbol,
                path,
                Some(symbol),
                String::new(),
            ));
        } else if let Some(rest) = trimmed.strip_prefix("@insert_after ") {
            let (path, symbol) = split_blitz_path_and_symbol(rest)
                .map_err(|e| format!("line {line_no}: @insert_after {e}"))?;
            current = Some((
                BlitzBlockMode::InsertAfterSymbol,
                path,
                Some(symbol),
                String::new(),
            ));
        } else if let Some(rest) = trimmed.strip_prefix("@insert_before ") {
            let (path, symbol) = split_blitz_path_and_symbol(rest)
                .map_err(|e| format!("line {line_no}: @insert_before {e}"))?;
            current = Some((
                BlitzBlockMode::InsertBeforeSymbol,
                path,
                Some(symbol),
                String::new(),
            ));
        } else if let Some(rest) = trimmed.strip_prefix("@new_file ") {
            let path = rest.trim();
            if path.is_empty() {
                return Err(format!("line {line_no}: @new_file has empty path"));
            }
            current = Some((
                BlitzBlockMode::NewFile,
                path.to_string(),
                None,
                String::new(),
            ));
        } else if matches!(
            trimmed,
            "@replace" | "@insert_after" | "@insert_before" | "@new_file"
        ) {
            return Err(format!(
                "line {line_no}: blitz directive '{trimmed}' is missing target"
            ));
        } else if trimmed == "@end" {
            return Err(format!(
                "line {line_no}: unexpected '@end' outside of a blitz block"
            ));
        }
    }

    if let Some((_, path, symbol, _)) = current {
        let desc = match symbol {
            Some(sym) => format!("{path}::{sym}"),
            None => path,
        };
        return Err(format!("unclosed blitz block for '{desc}': missing '@end'"));
    }

    Ok(blocks)
}

/// Atomically writes `bytes` to `path` via a unique sibling temp file and rename.
///
/// Creates parent directories if missing, preserves existing file permissions when
/// `path` already exists, calls `flush()` and `sync_data()`, and removes the temp
/// file if any step fails.
pub(crate) fn atomic_write_file_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create parent dir '{}': {e}", parent.display()))?;
    }

    let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.localscale_tmp_{pid}_{seq}");
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;

        file.write_all(bytes)
            .map_err(|e| format!("failed to write temp file '{}': {e}", tmp_path.display()))?;
        file.flush()
            .map_err(|e| format!("failed to flush temp file '{}': {e}", tmp_path.display()))?;
        file.sync_data()
            .map_err(|e| format!("failed to sync temp file '{}': {e}", tmp_path.display()))?;

        if let Some(perms) = existing_perms {
            file.set_permissions(perms).map_err(|e| {
                format!(
                    "failed to preserve permissions on '{}': {e}",
                    tmp_path.display()
                )
            })?;
        }
        drop(file);

        fs::rename(&tmp_path, path).map_err(|e| {
            format!(
                "failed to rename '{}' -> '{}': {e}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiffOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

fn split_diff_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    trimmed
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

/// Renders a compact, bounded unified diff between `old_text` and `new_text`.
///
/// Uses prefix/suffix trimming plus an LCS DP over the changed window when
/// `changed_lines <= 4000` (and `m * n <= 4_000_000`), falling back to a single
/// bounded replacement hunk for huge diffs so `dry_run` never hangs.
pub(crate) fn render_unified_diff(
    rel_path: &str,
    old_text: &str,
    new_text: &str,
    context_lines: usize,
    max_diff_lines: usize,
) -> String {
    if old_text == new_text {
        return String::new();
    }

    let old_lines = split_diff_lines(old_text);
    let new_lines = split_diff_lines(new_text);

    let mut prefix = 0usize;
    let min_len = old_lines.len().min(new_lines.len());
    while prefix < min_len && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    let max_suffix = min_len - prefix;
    while suffix < max_suffix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid_end = old_lines.len() - suffix;
    let new_mid_end = new_lines.len() - suffix;
    let m = old_mid_end - prefix;
    let n = new_mid_end - prefix;

    let mut out_lines: Vec<String> = Vec::new();
    out_lines.push(format!("--- a/{rel_path}"));
    out_lines.push(format!("+++ b/{rel_path}"));

    if m + n > 4_000 || m.saturating_mul(n) > 4_000_000 {
        let ctx_start = prefix.saturating_sub(context_lines);
        let ctx_end_old = (old_mid_end + context_lines).min(old_lines.len());
        let ctx_end_new = (new_mid_end + context_lines).min(new_lines.len());
        let old_count = ctx_end_old - ctx_start;
        let new_count = ctx_end_new - ctx_start;
        out_lines.push(format!(
            "@@ -{},{} +{},{} @@ (large diff fallback)",
            if old_count == 0 {
                ctx_start
            } else {
                ctx_start + 1
            },
            old_count,
            if new_count == 0 {
                ctx_start
            } else {
                ctx_start + 1
            },
            new_count
        ));
        for line in &old_lines[ctx_start..prefix] {
            out_lines.push(format!(" {line}"));
        }
        for line in &old_lines[prefix..old_mid_end] {
            out_lines.push(format!("-{line}"));
            if out_lines.len() >= max_diff_lines.saturating_sub(2) {
                out_lines.push(format!(
                    "... [diff truncated at {max_diff_lines} lines; {m} removed, {n} added]"
                ));
                return out_lines.join("\n");
            }
        }
        for line in &new_lines[prefix..new_mid_end] {
            out_lines.push(format!("+{line}"));
            if out_lines.len() >= max_diff_lines.saturating_sub(2) {
                out_lines.push(format!(
                    "... [diff truncated at {max_diff_lines} lines; {m} removed, {n} added]"
                ));
                return out_lines.join("\n");
            }
        }
        for line in &old_lines[old_mid_end..ctx_end_old] {
            out_lines.push(format!(" {line}"));
        }
        return out_lines.join("\n");
    }

    // Build LCS table over old_lines[prefix..old_mid_end] x new_lines[prefix..new_mid_end].
    let cols = n + 1;
    let mut dp = vec![0u32; (m + 1) * cols];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * cols + j] = if old_lines[prefix + i] == new_lines[prefix + j] {
                dp[(i + 1) * cols + (j + 1)] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }

    let mut ops: Vec<DiffOp> = Vec::with_capacity(old_lines.len() + new_lines.len());
    for i in 0..prefix {
        ops.push(DiffOp::Equal(i, i));
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if old_lines[prefix + i] == new_lines[prefix + j] {
            ops.push(DiffOp::Equal(prefix + i, prefix + j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            ops.push(DiffOp::Delete(prefix + i));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(prefix + j));
            j += 1;
        }
    }
    while i < m {
        ops.push(DiffOp::Delete(prefix + i));
        i += 1;
    }
    while j < n {
        ops.push(DiffOp::Insert(prefix + j));
        j += 1;
    }
    for s in 0..suffix {
        ops.push(DiffOp::Equal(old_mid_end + s, new_mid_end + s));
    }

    // Group non-equal ops into hunks with `context_lines` padding.
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_, _))).then_some(idx))
        .collect();

    if change_indices.is_empty() {
        return String::new();
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut h_start = change_indices[0].saturating_sub(context_lines);
    let mut h_end = (change_indices[0] + context_lines + 1).min(ops.len());

    for &cidx in &change_indices[1..] {
        let next_start = cidx.saturating_sub(context_lines);
        let next_end = (cidx + context_lines + 1).min(ops.len());
        if next_start <= h_end {
            h_end = next_end;
        } else {
            hunks.push((h_start, h_end));
            h_start = next_start;
            h_end = next_end;
        }
    }
    hunks.push((h_start, h_end));

    let mut truncated = false;
    for (start, end) in hunks {
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut first_old: Option<usize> = None;
        let mut first_new: Option<usize> = None;
        for &op in &ops[start..end] {
            match op {
                DiffOp::Equal(oi, ni) => {
                    first_old.get_or_insert(oi);
                    first_new.get_or_insert(ni);
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(oi) => {
                    first_old.get_or_insert(oi);
                    old_count += 1;
                }
                DiffOp::Insert(ni) => {
                    first_new.get_or_insert(ni);
                    new_count += 1;
                }
            }
        }
        let o_start = first_old.unwrap_or(0);
        let n_start = first_new.unwrap_or(0);
        let o_hdr = if old_count == 0 { o_start } else { o_start + 1 };
        let n_hdr = if new_count == 0 { n_start } else { n_start + 1 };

        out_lines.push(format!("@@ -{o_hdr},{old_count} +{n_hdr},{new_count} @@"));
        for &op in &ops[start..end] {
            if out_lines.len() >= max_diff_lines {
                truncated = true;
                break;
            }
            match op {
                DiffOp::Equal(oi, _) => out_lines.push(format!(" {}", old_lines[oi])),
                DiffOp::Delete(oi) => out_lines.push(format!("-{}", old_lines[oi])),
                DiffOp::Insert(ni) => out_lines.push(format!("+{}", new_lines[ni])),
            }
        }
        if truncated {
            out_lines.push(format!("... [diff truncated at {max_diff_lines} lines]"));
            break;
        }
    }

    out_lines.join("\n")
}

// ---------------------------------------------------------------------------
// 3. Semantic Fingerprint, Verify Cache, Warm Cleanroom & verify_mux
// ---------------------------------------------------------------------------

/// Computes a 128-bit fingerprint of a Rust source file's semantic token stream.
///
/// Strips non-doc line comments (`//` not `///` or `//!`, and `////+`) and
/// non-doc block comments (`/*` not `/**` or `/*!`, and `/***+`, supporting
/// nesting), collapses whitespace runs outside string/raw-string/char literals
/// to a single separator, and preserves doc comments, attributes, identifiers,
/// punctuation, and literals.
pub(crate) fn rust_semantic_fingerprint(source: &str) -> [u8; 16] {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut normalized = Vec::with_capacity(len);
    let mut i = 0usize;
    let mut pending_ws = false;

    let flush_ws = |buf: &mut Vec<u8>, pending: &mut bool| {
        if *pending && !buf.is_empty() {
            buf.push(b' ');
        }
        *pending = false;
    };

    while i < len {
        let b = bytes[i];

        // Whitespace outside literals
        if b.is_ascii_whitespace() {
            pending_ws = true;
            i += 1;
            continue;
        }

        // Line comments: //, ///, //!, ////+
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let is_doc = if i + 2 < len {
                let c = bytes[i + 2];
                if c == b'!' {
                    true
                } else if c == b'/' {
                    // `///` is doc comment, `////` (4+ slashes) is NOT a doc comment.
                    !(i + 3 < len && bytes[i + 3] == b'/')
                } else {
                    false
                }
            } else {
                false
            };

            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if is_doc {
                flush_ws(&mut normalized, &mut pending_ws);
                normalized.extend_from_slice(&bytes[start..i]);
                pending_ws = true;
            }
            // Non-doc line comment is stripped completely.
            continue;
        }

        // Block comments: /*, /**, /*!, /***+ (with nesting)
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let is_doc = if i + 2 < len {
                let c = bytes[i + 2];
                if c == b'!' {
                    true
                } else if c == b'*' {
                    // `/**` is doc comment, unless `/**/` (empty) or `/***` (3+ stars).
                    !(i + 3 < len && (bytes[i + 3] == b'*' || bytes[i + 3] == b'/'))
                } else {
                    false
                }
            } else {
                false
            };

            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if is_doc {
                flush_ws(&mut normalized, &mut pending_ws);
                normalized.extend_from_slice(&bytes[start..i]);
                pending_ws = true;
            }
            // Non-doc block comment is stripped completely.
            continue;
        }

        // Raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        let raw_prefix_len = if b == b'r' {
            Some(1)
        } else if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
            Some(2)
        } else {
            None
        };
        if let Some(plen) = raw_prefix_len {
            let mut j = i + plen;
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                flush_ws(&mut normalized, &mut pending_ws);
                j += 1;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && j + 1 + h < len && bytes[j + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                normalized.extend_from_slice(&bytes[i..j]);
                i = j;
                continue;
            }
        }

        // Quoted strings: "...", b"...", c"..."
        let str_prefix_len = if b == b'"' {
            Some(0)
        } else if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"' {
            Some(1)
        } else {
            None
        };
        if let Some(plen) = str_prefix_len {
            flush_ws(&mut normalized, &mut pending_ws);
            let start = i;
            i += plen + 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            normalized.extend_from_slice(&bytes[start..i]);
            continue;
        }

        // Char literals: 'a', '\n', '\x41', '\u{1234}' (and avoid swallowing lifetimes `'a`)
        let char_prefix_len = if b == b'\'' {
            Some(0)
        } else if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            Some(1)
        } else {
            None
        };
        if let Some(plen) = char_prefix_len {
            let start = i;
            let q = i + plen;
            if q + 1 < len {
                let mut end = None;
                if bytes[q + 1] == b'\\' {
                    let mut k = q + 2;
                    while k < len && bytes[k] != b'\'' && bytes[k] != b'\n' && k - q < 12 {
                        k += 1;
                    }
                    if k < len && bytes[k] == b'\'' {
                        end = Some(k + 1);
                    }
                } else {
                    // Decode single UTF-8 scalar after opening quote.
                    let rest = &source[q + 1..];
                    if let Some(ch) = rest.chars().next() {
                        let next_pos = q + 1 + ch.len_utf8();
                        if next_pos < len && bytes[next_pos] == b'\'' {
                            end = Some(next_pos + 1);
                        }
                    }
                }
                if let Some(end_pos) = end {
                    flush_ws(&mut normalized, &mut pending_ws);
                    normalized.extend_from_slice(&bytes[start..end_pos]);
                    i = end_pos;
                    continue;
                }
            }
        }

        // Normal token byte (preserve multi-byte UTF-8 contiguously).
        flush_ws(&mut normalized, &mut pending_ws);
        let ch_len = source[i..].chars().next().map_or(1, char::len_utf8);
        normalized.extend_from_slice(&bytes[i..i + ch_len]);
        i += ch_len;
    }

    let digest = sha256(&normalized);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

const SEMANTIC_CACHE_CAP: usize = 128;

fn semantic_verify_cache() -> &'static Mutex<VecDeque<[u8; 32]>> {
    static CACHE: OnceLock<Mutex<VecDeque<[u8; 32]>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(SEMANTIC_CACHE_CAP)))
}

/// Returns `true` if `key_hash` is present in the bounded 128-entry LRU verify cache.
pub(crate) fn check_semantic_verify_cache(key_hash: [u8; 32]) -> bool {
    let mut cache = semantic_verify_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = cache.iter().position(|h| *h == key_hash) {
        if let Some(entry) = cache.remove(pos) {
            cache.push_back(entry);
        }
        return true;
    }
    false
}

/// Inserts `key_hash` into the bounded 128-entry LRU verify cache.
pub(crate) fn record_semantic_verify_pass(key_hash: [u8; 32]) {
    let mut cache = semantic_verify_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = cache.iter().position(|h| *h == key_hash) {
        cache.remove(pos);
    }
    if cache.len() >= SEMANTIC_CACHE_CAP {
        cache.pop_front();
    }
    cache.push_back(key_hash);
}

const DIRTY_MANIFEST_NAME: &str = ".localscale_dirty_paths";

fn warm_cleanroom_locks() -> &'static Mutex<HashSet<PathBuf>> {
    static LOCKS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Exclusive lease on a persistent warm delta cleanroom directory.
#[derive(Debug)]
pub(crate) struct WarmCleanroomLease {
    pub(crate) root_dir: PathBuf,
    pub(crate) target_dir: PathBuf,
    pub(crate) rustc_incr_dir: PathBuf,
}

impl WarmCleanroomLease {
    /// Returns cargo environment overrides for incremental builds inside this warm cleanroom.
    pub(crate) fn warm_cargo_env_pairs(&self) -> Vec<(String, String)> {
        vec![
            (
                "CARGO_TARGET_DIR".to_string(),
                self.target_dir.to_string_lossy().into_owned(),
            ),
            ("CARGO_PROFILE_DEV_DEBUG".to_string(), "0".to_string()),
            ("CARGO_BUILD_INCREMENTAL".to_string(), "1".to_string()),
        ]
    }
}

impl Drop for WarmCleanroomLease {
    fn drop(&mut self) {
        let mut active = warm_cleanroom_locks()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active.remove(&self.root_dir);
    }
}

fn should_skip_cleanroom_entry(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".venv"
            | "__pycache__"
            | ".direnv"
            | ".rmeta_out"
            | DIRTY_MANIFEST_NAME
    )
}

fn collect_relative_files(
    root: &Path,
    current: &Path,
    out: &mut HashMap<PathBuf, (u64, Option<SystemTime>)>,
) -> Result<(), String> {
    let entries = fs::read_dir(current)
        .map_err(|e| format!("failed to read dir '{}': {e}", current.display()))?;
    for entry in entries {
        let entry = entry
            .map_err(|e| format!("failed to read dir entry in '{}': {e}", current.display()))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if should_skip_cleanroom_entry(&name_str) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
        if meta.file_type().is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix failed for '{}': {e}", path.display()))?
                .to_path_buf();
            out.insert(rel, (meta.len(), meta.modified().ok()));
        }
    }
    Ok(())
}

fn normalize_rel_path(path: &Path, source_root: &Path) -> PathBuf {
    if let Ok(rel) = path.strip_prefix(source_root) {
        return rel.to_path_buf();
    }
    let mut cleaned = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(c) => cleaned.push(c),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                cleaned.pop();
            }
        }
    }
    cleaned
}

fn load_dirty_manifest(warm_root: &Path) -> HashSet<PathBuf> {
    let manifest_path = warm_root.join(DIRTY_MANIFEST_NAME);
    let Ok(content) = fs::read_to_string(manifest_path) else {
        return HashSet::new();
    };
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn save_dirty_manifest(warm_root: &Path, paths: &HashSet<PathBuf>) -> Result<(), String> {
    let mut sorted: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    sorted.sort();
    let content = sorted.join("\n");
    atomic_write_file_bytes(&warm_root.join(DIRTY_MANIFEST_NAME), content.as_bytes())
}

fn ephemeral_warm_cleanroom_base() -> Result<PathBuf, String> {
    static BASE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    let lock = BASE.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref existing) = *guard
        && fs::symlink_metadata(existing).is_ok()
        && crate::config::ensure_private_dir(existing).is_ok()
    {
        return Ok(existing.clone());
    }
    let parent = if Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        env::temp_dir()
    };
    let dir = crate::config::create_private_temp_dir(&parent, "localscale_warm_cr")?;
    *guard = Some(dir.clone());
    Ok(dir)
}

/// Allocates and delta-syncs a persistent warm cleanroom for `source_root`.
///
/// Unmodified files whose `(len, mtime)` are unchanged and were not touched by
/// the previous run's overlay manifest are left untouched to preserve mtimes for
/// incremental `cargo` / `rustc` builds.
pub(crate) fn prepare_warm_cleanroom(
    source_root: &Path,
    state_dir: Option<&Path>,
    writes: &HashMap<PathBuf, Vec<u8>>,
    deletes: &HashSet<PathBuf>,
) -> Result<WarmCleanroomLease, String> {
    let base_dir = if let Some(dir) = state_dir {
        crate::config::ensure_private_dir(dir)?;
        dir.to_path_buf()
    } else {
        ephemeral_warm_cleanroom_base()?
    };

    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let root_sha = sha256_hex_short(canon_root.to_string_lossy().as_bytes());

    let (root_dir, target_dir, rustc_incr_dir) = {
        let mut active = warm_cleanroom_locks()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut chosen = None;
        for slot in 0u32..32 {
            let suffix = if slot == 0 {
                root_sha.clone()
            } else {
                format!("{root_sha}_{slot}")
            };
            let cand_root = base_dir.join(format!("localscale_warm_cr_{suffix}"));
            if !active.contains(&cand_root) {
                active.insert(cand_root.clone());
                let cand_target = base_dir.join(format!("warm_target_{suffix}"));
                let cand_incr = base_dir.join(format!("warm_rustc_incr_{suffix}"));
                chosen = Some((cand_root, cand_target, cand_incr));
                break;
            }
        }
        chosen.ok_or_else(|| "all 32 warm cleanroom slots are busy for this root".to_string())?
    };

    let lease = WarmCleanroomLease {
        root_dir: root_dir.clone(),
        target_dir: target_dir.clone(),
        rustc_incr_dir: rustc_incr_dir.clone(),
    };

    crate::config::ensure_private_dir(&root_dir)
        .map_err(|e| format!("failed to create warm root '{}': {e}", root_dir.display()))?;
    crate::config::ensure_private_dir(&target_dir).map_err(|e| {
        format!(
            "failed to create warm target '{}': {e}",
            target_dir.display()
        )
    })?;
    crate::config::ensure_private_dir(&rustc_incr_dir).map_err(|e| {
        format!(
            "failed to create warm incr dir '{}': {e}",
            rustc_incr_dir.display()
        )
    })?;

    let prev_dirty = load_dirty_manifest(&root_dir);

    let mut norm_writes: HashMap<PathBuf, &[u8]> = HashMap::new();
    for (p, bytes) in writes {
        norm_writes.insert(normalize_rel_path(p, source_root), bytes.as_slice());
    }
    let norm_deletes: HashSet<PathBuf> = deletes
        .iter()
        .map(|p| normalize_rel_path(p, source_root))
        .collect();

    let mut src_files = HashMap::new();
    collect_relative_files(source_root, source_root, &mut src_files)?;
    let mut dst_files = HashMap::new();
    collect_relative_files(&root_dir, &root_dir, &mut dst_files)?;

    // Copy new, modified, or previously overlaid files from source_root -> warm_root.
    for (rel, (src_len, src_mtime)) in &src_files {
        if norm_writes.contains_key(rel) {
            continue;
        }
        let dst_path = root_dir.join(rel);
        if norm_deletes.contains(rel) {
            if dst_path.exists() {
                let _ = fs::remove_file(&dst_path);
            }
            continue;
        }

        let needs_copy = if prev_dirty.contains(rel) {
            true
        } else if let Some((dst_len, dst_mtime)) = dst_files.get(rel) {
            if dst_len != src_len {
                true
            } else {
                match (src_mtime, dst_mtime) {
                    (Some(sm), Some(dm)) => sm > dm,
                    _ => true,
                }
            }
        } else {
            true
        };

        if needs_copy {
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create parent dir '{}': {e}", parent.display())
                })?;
            }
            let src_path = source_root.join(rel);
            fs::copy(&src_path, &dst_path).map_err(|e| {
                format!(
                    "failed to copy '{}' -> '{}': {e}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
        }
    }

    // Remove stale files no longer in source_root (and not in current writes).
    for rel in dst_files.keys() {
        if (!src_files.contains_key(rel) && !norm_writes.contains_key(rel))
            || norm_deletes.contains(rel)
        {
            let _ = fs::remove_file(root_dir.join(rel));
        }
    }

    // Apply in-memory overlay writes.
    for (rel, bytes) in &norm_writes {
        atomic_write_file_bytes(&root_dir.join(rel), bytes)?;
    }

    // Record current overlay paths so the next run always restores them from source_root.
    let mut new_dirty: HashSet<PathBuf> = HashSet::new();
    for rel in norm_writes.keys() {
        new_dirty.insert(rel.clone());
    }
    for rel in &norm_deletes {
        new_dirty.insert(rel.clone());
    }
    save_dirty_manifest(&root_dir, &new_dirty)?;

    Ok(lease)
}

/// Per-candidate outcome from [`run_verify_mux`].
#[derive(Clone, Debug)]
pub(crate) struct VerifyMuxCandidateResult {
    pub(crate) name: String,
    pub(crate) passed: bool,
    pub(crate) diagnostics: Vec<String>,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Verifies `1..=32` Rust candidates in a single `rustc --emit=metadata --error-format=json`
/// invocation, attributing diagnostics back to each candidate by filename.
pub(crate) fn run_verify_mux(
    candidates: &[(String, String)],
    edition: &str,
    timeout_secs: u64,
) -> Result<Vec<VerifyMuxCandidateResult>, String> {
    if candidates.is_empty() {
        return Err("run_verify_mux requires at least 1 candidate".to_string());
    }
    if candidates.len() > 32 {
        return Err(format!(
            "run_verify_mux supports at most 32 candidates, got {}",
            candidates.len()
        ));
    }

    let tmp_dir =
        crate::config::create_private_temp_dir(&env::temp_dir(), "localscale_verify_mux")?;
    let _guard = TempDirGuard(tmp_dir.clone());

    let mut wrapper = String::from("#![allow(dead_code, unused_imports, unused_variables)]\n");
    for (idx, (_, src)) in candidates.iter().enumerate() {
        let cand_file = format!("cand_{idx}.rs");
        fs::write(tmp_dir.join(&cand_file), src.as_bytes())
            .map_err(|e| format!("failed to write {cand_file}: {e}"))?;
        wrapper.push_str(&format!("#[path = \"{cand_file}\"]\nmod cand_{idx};\n"));
    }

    let mux_lib = tmp_dir.join("mux_lib.rs");
    let mux_rmeta = tmp_dir.join("libmux.rmeta");
    fs::write(&mux_lib, wrapper.as_bytes())
        .map_err(|e| format!("failed to write mux_lib.rs: {e}"))?;

    let mut child = Command::new("rustc")
        .arg("--edition")
        .arg(edition)
        .arg("--crate-type")
        .arg("lib")
        .arg("--emit=metadata")
        .arg("--error-format=json")
        .arg("-o")
        .arg(&mux_rmeta)
        .arg(&mux_lib)
        .current_dir(&tmp_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn rustc for verify_mux: {e}"))?;

    let stderr_pipe = child.stderr.take();
    let stderr_thread = thread::spawn(move || read_capped_head_tail(stderr_pipe, 512 * 1024));

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("verify_mux timed out after {timeout_secs}s"));
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(format!("failed waiting on rustc verify_mux: {e}")),
        }
    }

    let (stderr_text, _) = stderr_thread
        .join()
        .unwrap_or_else(|_| (String::new(), false));

    let mut results: Vec<VerifyMuxCandidateResult> = candidates
        .iter()
        .map(|(name, _)| VerifyMuxCandidateResult {
            name: name.clone(),
            passed: true,
            diagnostics: Vec::new(),
        })
        .collect();

    for line in stderr_text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(json) = JsonValue::parse(trimmed) else {
            continue;
        };
        let level = json.get("level").and_then(JsonValue::as_str).unwrap_or("");
        if level != "error" {
            continue;
        }
        let msg = json
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or("compiler error");
        let code = json
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(JsonValue::as_str);

        let mut matched_indices: Vec<usize> = Vec::new();
        let mut rendered_locs: Vec<String> = Vec::new();

        if let Some(JsonValue::Array(spans)) = json.get("spans") {
            for sp in spans {
                let file_name = sp
                    .get("file_name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let line_start = sp
                    .get("line_start")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                let col_start = sp
                    .get("column_start")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);

                for idx in 0..candidates.len() {
                    let needle = format!("cand_{idx}.rs");
                    if file_name == needle
                        || file_name.ends_with(&format!("/{needle}"))
                        || file_name.ends_with(&format!("\\{needle}"))
                    {
                        if !matched_indices.contains(&idx) {
                            matched_indices.push(idx);
                        }
                        if line_start > 0 {
                            rendered_locs.push(format!("{line_start}:{col_start}"));
                        }
                    }
                }
            }
        }

        let formatted = match code {
            Some(c) if !rendered_locs.is_empty() => {
                format!("[{c}] {} ({})", msg, rendered_locs.join(", "))
            }
            Some(c) => format!("[{c}] {msg}"),
            None if !rendered_locs.is_empty() => format!("{} ({})", msg, rendered_locs.join(", ")),
            None => msg.to_string(),
        };

        for idx in matched_indices {
            results[idx].passed = false;
            results[idx].diagnostics.push(formatted.clone());
        }
    }

    Ok(results)
}

// ---------------------------------------------------------------------------
// 4. UTF-8-Safe Head+Tail Reader & MicroRepairPacket Builder
// ---------------------------------------------------------------------------

fn floor_char_boundary_idx(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary_idx(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Truncates `text` to approximately `max_bytes`, keeping the first 40% (head)
/// and last 60% (tail) snapped cleanly to UTF-8 char boundaries.
pub(crate) fn truncate_head_tail_utf8(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    if max_bytes == 0 {
        let omitted = text.len();
        return (
            format!("\n... [omitted {omitted} bytes; head+tail preserved] ...\n"),
            true,
        );
    }

    let head_budget = (max_bytes * 2) / 5;
    let tail_budget = max_bytes - head_budget;

    let head_end = floor_char_boundary_idx(text, head_budget);
    let tail_start =
        ceil_char_boundary_idx(text, text.len().saturating_sub(tail_budget)).max(head_end);
    let omitted = tail_start.saturating_sub(head_end);

    let mut out = String::with_capacity(head_end + (text.len() - tail_start) + 64);
    out.push_str(&text[..head_end]);
    out.push_str(&format!(
        "\n... [omitted {omitted} bytes; head+tail preserved] ...\n"
    ));
    out.push_str(&text[tail_start..]);
    (out, true)
}

fn trim_trailing_incomplete_utf8(buf: &[u8]) -> &[u8] {
    let len = buf.len();
    if len == 0 {
        return buf;
    }
    // Check up to the last 3 bytes for an incomplete multi-byte lead.
    let start = len.saturating_sub(4);
    for idx in (start..len).rev() {
        let b = buf[idx];
        if b & 0b1000_0000 == 0 {
            // ASCII byte completes cleanly.
            return buf;
        }
        if b & 0b1100_0000 == 0b1100_0000 {
            let expected_len = if b & 0b1110_0000 == 0b1100_0000 {
                2
            } else if b & 0b1111_0000 == 0b1110_0000 {
                3
            } else {
                4
            };
            if idx + expected_len > len {
                return &buf[..idx];
            }
            return buf;
        }
    }
    buf
}

fn trim_leading_utf8_continuations(buf: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < buf.len() && (buf[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    &buf[start..]
}

/// Streams `pipe` in 8 KiB chunks with bounded memory, keeping the first 40%
/// (head) and last 60% (tail) of bytes.
pub(crate) fn read_capped_head_tail<R: Read>(pipe: Option<R>, max_bytes: usize) -> (String, bool) {
    let Some(mut reader) = pipe else {
        return (String::new(), false);
    };

    let head_cap = (max_bytes * 2) / 5;
    let tail_cap = max_bytes - head_cap;
    let mut head: Vec<u8> = Vec::with_capacity(head_cap.min(64 * 1024));
    let mut tail: VecDeque<u8> = VecDeque::with_capacity(tail_cap.min(64 * 1024));
    let mut total_read = 0usize;
    let mut chunk = [0u8; 8192];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                total_read += n;
                let mut slice = &chunk[..n];

                if head.len() < head_cap {
                    let take = (head_cap - head.len()).min(slice.len());
                    head.extend_from_slice(&slice[..take]);
                    slice = &slice[take..];
                }

                if !slice.is_empty() && tail_cap > 0 {
                    if slice.len() >= tail_cap {
                        tail.clear();
                        tail.extend(&slice[slice.len() - tail_cap..]);
                    } else {
                        let overflow = (tail.len() + slice.len()).saturating_sub(tail_cap);
                        for _ in 0..overflow {
                            tail.pop_front();
                        }
                        tail.extend(slice);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    if total_read <= max_bytes {
        let mut all = Vec::with_capacity(head.len() + tail.len());
        all.extend_from_slice(&head);
        let (t1, t2) = tail.as_slices();
        all.extend_from_slice(t1);
        all.extend_from_slice(t2);
        return (String::from_utf8_lossy(&all).into_owned(), false);
    }

    let kept_bytes = head.len() + tail.len();
    let omitted = total_read.saturating_sub(kept_bytes);

    let head_clean = trim_trailing_incomplete_utf8(&head);
    let mut tail_vec = Vec::with_capacity(tail.len());
    let (t1, t2) = tail.as_slices();
    tail_vec.extend_from_slice(t1);
    tail_vec.extend_from_slice(t2);
    let tail_clean = trim_leading_utf8_continuations(&tail_vec);

    let mut out = String::with_capacity(head_clean.len() + tail_clean.len() + 64);
    out.push_str(&String::from_utf8_lossy(head_clean));
    out.push_str(&format!(
        "\n... [omitted {omitted} bytes; head+tail preserved] ...\n"
    ));
    out.push_str(&String::from_utf8_lossy(tail_clean));
    (out, true)
}

#[derive(Debug)]
struct RepairPacket {
    file_name: String,
    line_start: usize,
    col_start: usize,
    code: Option<String>,
    message: String,
    label: Option<String>,
    helps: Vec<String>,
    suggestions: Vec<String>,
}

fn resolve_source_for_packet(
    file_name: &str,
    workspace_roots: &[&Path],
    overlay_buffers: &HashMap<PathBuf, Vec<u8>>,
) -> Option<String> {
    let raw = Path::new(file_name);
    let norm_needle = file_name.replace('\\', "/");

    // 1. Check in-flight overlay buffers first.
    if let Some(bytes) = overlay_buffers.get(raw) {
        return Some(String::from_utf8_lossy(bytes).into_owned());
    }
    for (k, bytes) in overlay_buffers {
        let ks = k.to_string_lossy().replace('\\', "/");
        if ks == norm_needle || ks.ends_with(&format!("/{norm_needle}")) {
            return Some(String::from_utf8_lossy(bytes).into_owned());
        }
    }
    for root in workspace_roots {
        let joined = root.join(raw);
        if let Some(bytes) = overlay_buffers.get(&joined) {
            return Some(String::from_utf8_lossy(bytes).into_owned());
        }
    }

    // 2. Fallback to disk, strictly confined to canonicalized workspace_roots.
    let canon_roots: Vec<PathBuf> = workspace_roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .collect();
    if canon_roots.is_empty() {
        return None;
    }

    let is_inside_allowed_root =
        |canon: &Path| -> bool { canon_roots.iter().any(|root| canon.starts_with(root)) };

    if raw.is_absolute() {
        if let Ok(canon) = fs::canonicalize(raw)
            && is_inside_allowed_root(&canon)
            && canon.is_file()
            && let Ok(text) = fs::read_to_string(&canon)
        {
            return Some(text);
        }
        return None;
    }
    for root in workspace_roots {
        let candidate = root.join(raw);
        if let Ok(canon) = fs::canonicalize(&candidate)
            && is_inside_allowed_root(&canon)
            && canon.is_file()
            && let Ok(text) = fs::read_to_string(&canon)
        {
            return Some(text);
        }
    }
    None
}

fn parse_plain_text_error_line(line: &str) -> Option<RepairPacket> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('{') {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let search_from = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        3
    } else {
        0
    };

    let c1 = search_from + trimmed[search_from..].find(':')?;
    let file_name = trimmed[..c1].trim();
    if file_name.is_empty() {
        return None;
    }

    let rest1 = &trimmed[c1 + 1..];
    let c2 = rest1.find(':')?;
    let line_start: usize = rest1[..c2].trim().parse().ok()?;

    let rest2 = &rest1[c2 + 1..];
    let c3 = rest2.find(':')?;
    let col_start: usize = rest2[..c3].trim().parse().ok()?;

    let rest3 = rest2[c3 + 1..].trim();
    if !rest3.starts_with("error") {
        return None;
    }

    let msg = rest3
        .split_once(':')
        .map_or(rest3, |(_, after)| after.trim());

    Some(RepairPacket {
        file_name: file_name.to_string(),
        line_start,
        col_start,
        code: None,
        message: msg.to_string(),
        label: None,
        helps: Vec::new(),
        suggestions: Vec::new(),
    })
}

/// Extracts compact `MicroRepairPacket` diagnostics from `rustc`/`cargo` JSON
/// output (with plain-text `file:line:col: error: msg` fallback), enriched with
/// `±2` lines of source context from `overlay_buffers` first, then `workspace_roots`.
pub(crate) fn extract_micro_repair_packets(
    compiler_output: &str,
    workspace_roots: &[&Path],
    overlay_buffers: &HashMap<PathBuf, Vec<u8>>,
    max_packets: usize,
) -> String {
    if max_packets == 0 {
        return String::new();
    }

    let mut packets: Vec<RepairPacket> = Vec::new();

    for line in compiler_output.lines() {
        if packets.len() >= max_packets {
            break;
        }
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(root_json) = JsonValue::parse(trimmed) else {
            continue;
        };

        let msg_obj =
            if root_json.get("reason").and_then(JsonValue::as_str) == Some("compiler-message") {
                match root_json.get("message") {
                    Some(m) => m,
                    None => continue,
                }
            } else {
                &root_json
            };

        let level = msg_obj
            .get("level")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if level != "error" {
            continue;
        }

        let message = msg_obj
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or("compiler error")
            .to_string();
        let code = msg_obj
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(JsonValue::as_str)
            .map(str::to_string);

        let mut file_name = String::new();
        let mut line_start = 0usize;
        let mut col_start = 0usize;
        let mut label = None;

        if let Some(JsonValue::Array(spans)) = msg_obj.get("spans") {
            let chosen = spans
                .iter()
                .find(|s| s.get("is_primary").and_then(JsonValue::as_bool) == Some(true))
                .or_else(|| spans.first());
            if let Some(sp) = chosen {
                file_name = sp
                    .get("file_name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                line_start = sp
                    .get("line_start")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as usize;
                col_start = sp
                    .get("column_start")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as usize;
                label = sp
                    .get("label")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string);
            }
        }

        if file_name.is_empty() && message.starts_with("aborting due to ") {
            continue;
        }

        let mut helps = Vec::new();
        let mut suggestions = Vec::new();
        if let Some(JsonValue::Array(children)) = msg_obj.get("children") {
            for child in children {
                let clevel = child.get("level").and_then(JsonValue::as_str).unwrap_or("");
                let cmsg = child
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                if (clevel == "help" || clevel == "note") && !cmsg.is_empty() {
                    helps.push(format!("{clevel}: {cmsg}"));
                }
                if let Some(JsonValue::Array(cspans)) = child.get("spans") {
                    for csp in cspans {
                        if let Some(rep) =
                            csp.get("suggested_replacement").and_then(JsonValue::as_str)
                        {
                            let rep_clean = rep.trim_end_matches('\n');
                            if !rep_clean.is_empty() {
                                suggestions.push(rep_clean.to_string());
                            }
                        }
                    }
                }
            }
        }

        packets.push(RepairPacket {
            file_name,
            line_start,
            col_start,
            code,
            message,
            label,
            helps,
            suggestions,
        });
    }

    // Plain-text fallback if no JSON error packets were parsed.
    if packets.is_empty() {
        for line in compiler_output.lines() {
            if packets.len() >= max_packets {
                break;
            }
            if let Some(pkt) = parse_plain_text_error_line(line) {
                packets.push(pkt);
            }
        }
    }

    if packets.is_empty() {
        return String::new();
    }

    let mut out = format!("### [MicroRepairPacket] ({} error(s))\n", packets.len());
    for pkt in &packets {
        let loc = if pkt.file_name.is_empty() {
            "<unknown>".to_string()
        } else if pkt.line_start > 0 {
            format!("{}:{}:{}", pkt.file_name, pkt.line_start, pkt.col_start)
        } else {
            pkt.file_name.clone()
        };
        let code_tag = match &pkt.code {
            Some(c) => format!(" [{c}]"),
            None => String::new(),
        };
        out.push_str(&format!("\n- **{loc}**{code_tag}: {}\n", pkt.message));
        if let Some(lbl) = &pkt.label
            && !lbl.is_empty()
        {
            out.push_str(&format!("  label: {lbl}\n"));
        }

        if pkt.line_start > 0
            && !pkt.file_name.is_empty()
            && let Some(src) =
                resolve_source_for_packet(&pkt.file_name, workspace_roots, overlay_buffers)
        {
            let lines: Vec<&str> = src.lines().collect();
            let lo = pkt.line_start.saturating_sub(2).max(1);
            let hi = (pkt.line_start + 2).min(lines.len());
            if lo <= hi && !lines.is_empty() {
                out.push_str("  ```rust\n");
                for ln in lo..=hi {
                    let marker = if ln == pkt.line_start { ">" } else { " " };
                    out.push_str(&format!("  {marker} {ln} | {}\n", lines[ln - 1]));
                }
                out.push_str("  ```\n");
            }
        }

        for h in &pkt.helps {
            out.push_str(&format!("  {h}\n"));
        }
        for s in &pkt.suggestions {
            out.push_str(&format!("  fix suggestion: `{s}`\n"));
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn dummy_span(attr_start: usize, item_start: usize, end: usize) -> SymbolSpan {
        SymbolSpan {
            kind: "fn",
            name: "demo".to_string(),
            qualified_name: "Demo::demo".to_string(),
            parent: Some("Demo".to_string()),
            signature: "fn demo()".to_string(),
            is_public: true,
            attr_start_byte: attr_start,
            item_start_byte: item_start,
            end_byte: end,
            start_line: 1,
            decl_line: 1,
            end_line: 1,
        }
    }

    #[test]
    fn path_lock_guard_disjoint_parallel_and_overlapping_serial() {
        let a = PathBuf::from("/tmp/ls_lock_a");
        let b = PathBuf::from("/tmp/ls_lock_b");
        let barrier = Arc::new(Barrier::new(2));

        let b1 = Arc::clone(&barrier);
        let a1 = a.clone();
        let t1 = thread::spawn(move || {
            let _g = acquire_path_locks(&[a1]);
            b1.wait();
        });

        let b2 = Arc::clone(&barrier);
        let b_path = b.clone();
        let t2 = thread::spawn(move || {
            let _g = acquire_path_locks(&[b_path]);
            b2.wait();
        });

        // If disjoint locks blocked each other, this barrier would deadlock.
        t1.join().unwrap();
        t2.join().unwrap();

        // Overlapping locks must serialize cleanly.
        let order = Arc::new(Mutex::new(Vec::new()));
        let g = acquire_path_locks(&[a.clone(), a.clone(), b.clone()]);
        let o2 = Arc::clone(&order);
        let a_wait = a.clone();
        let waiter = thread::spawn(move || {
            let _g2 = acquire_path_locks(&[a_wait]);
            o2.lock().unwrap().push("second");
        });
        thread::sleep(Duration::from_millis(30));
        order.lock().unwrap().push("first");
        drop(g);
        waiter.join().unwrap();
        assert_eq!(*order.lock().unwrap(), vec!["first", "second"]);
    }

    #[test]
    fn verify_cas_and_align_indentation() {
        let src = "impl Foo {\n    fn bar() {\n        let x = 1;\n    }\n}\n";
        let start = src.find("fn bar").unwrap();
        let end = src.find("    }\n}").unwrap() + 5;
        let sym = dummy_span(start, start, end);
        let slice = &src.as_bytes()[start..end];
        let short = sha256_hex_short(slice);

        assert!(verify_expected_symbol_sha(src, &sym, &short.to_uppercase(), 0, "lib.rs").is_ok());
        let err = verify_expected_symbol_sha(src, &sym, "deadbeef", 1, "lib.rs").unwrap_err();
        assert!(
            err.contains(&short),
            "error should include actual sha: {err}"
        );

        let unindented = "fn bar() {\n    let x = 2;\n}\n";
        let aligned = align_symbol_indentation(src, &sym, unindented);
        assert_eq!(aligned, "    fn bar() {\n        let x = 2;\n    }");

        let already = "    fn bar() {\n        let x = 3;\n    }";
        assert_eq!(align_symbol_indentation(src, &sym, already), already);
    }

    #[test]
    fn parse_blitz_patch_blocks_and_errors() {
        let text = "\
```blitz
@replace src/lib.rs::Engine::run
fn run() {}
@end
@insert_after C:\\repo\\mod.rs::(Runner as Engine)::run
fn after() {}
@end
@insert_before src/a.rs::top
fn before() {}
@end
@new_file src/new.rs
pub const X: u32 = 1;
@end
```";
        let blocks = parse_blitz_patch_text(text).unwrap();
        assert_eq!(blocks.len(), 4);
        assert_eq!(blocks[0].mode, BlitzBlockMode::ReplaceSymbol);
        assert_eq!(blocks[0].path, "src/lib.rs");
        assert_eq!(blocks[0].symbol.as_deref(), Some("Engine::run"));
        assert_eq!(blocks[1].mode, BlitzBlockMode::InsertAfterSymbol);
        assert_eq!(blocks[1].path, "C:\\repo\\mod.rs");
        assert_eq!(blocks[1].symbol.as_deref(), Some("(Runner as Engine)::run"));
        assert_eq!(blocks[2].mode, BlitzBlockMode::InsertBeforeSymbol);
        assert_eq!(blocks[3].mode, BlitzBlockMode::NewFile);
        assert_eq!(blocks[3].symbol, None);

        assert!(parse_blitz_patch_text("@replace src/lib.rs::foo\nfn foo() {}\n").is_err());
        assert!(parse_blitz_patch_text("@replace src/lib.rs::\n@end\n").is_err());
    }

    #[test]
    fn atomic_write_and_unified_diff() {
        let tmp = env::temp_dir().join(format!("ls_tx_atomic_{}", std::process::id()));
        let _guard = TempDirGuard(tmp.clone());
        let target = tmp.join("sub/file.rs");

        atomic_write_file_bytes(&target, b"line1\nline2\nline3\n").unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "line1\nline2\nline3\n"
        );

        atomic_write_file_bytes(&target, b"line1\nline2_mod\nline3\n").unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "line1\nline2_mod\nline3\n"
        );

        let diff = render_unified_diff(
            "sub/file.rs",
            "line1\nline2\nline3\n",
            "line1\nline2_mod\nline3\n",
            1,
            100,
        );
        assert!(diff.contains("--- a/sub/file.rs"));
        assert!(diff.contains("+++ b/sub/file.rs"));
        assert!(diff.contains("-line2"));
        assert!(diff.contains("+line2_mod"));
    }

    #[test]
    fn semantic_fingerprint_and_cache() {
        let base = "pub fn add(a: i32, b: i32) -> i32 { a + b }";
        let with_nondoc = "/* header */ pub fn add(a: i32, b: i32) -> i32 { // sum\n a + b }";
        let with_nested = "/* outer /* inner */ end */ pub fn add(a: i32, b: i32) -> i32 { a + b }";
        let with_four_slash = "//// decorative\npub fn add(a: i32, b: i32) -> i32 { a + b }";
        let with_doc = "/// Adds two numbers\npub fn add(a: i32, b: i32) -> i32 { a + b }";
        let with_literal_change = "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }";

        let fp_base = rust_semantic_fingerprint(base);
        assert_eq!(fp_base, rust_semantic_fingerprint(with_nondoc));
        assert_eq!(fp_base, rust_semantic_fingerprint(with_nested));
        assert_eq!(fp_base, rust_semantic_fingerprint(with_four_slash));
        assert_ne!(fp_base, rust_semantic_fingerprint(with_doc));
        assert_ne!(fp_base, rust_semantic_fingerprint(with_literal_change));

        let key = sha256(b"verify_cache_test_key");
        assert!(!check_semantic_verify_cache(key));
        record_semantic_verify_pass(key);
        assert!(check_semantic_verify_cache(key));
    }

    #[test]
    fn warm_cleanroom_restores_dirty_overlay_paths() {
        let tmp = env::temp_dir().join(format!("ls_warm_cr_test_{}", std::process::id()));
        let src_root = tmp.join("repo");
        let state_root = tmp.join("state");
        let _guard = TempDirGuard(tmp.clone());

        fs::create_dir_all(src_root.join("src")).unwrap();
        fs::write(src_root.join("src/lib.rs"), b"pub fn a() -> u32 { 1 }\n").unwrap();
        fs::write(src_root.join("src/keep.rs"), b"pub fn k() -> u32 { 9 }\n").unwrap();

        let mut writes = HashMap::new();
        writes.insert(
            PathBuf::from("src/lib.rs"),
            b"pub fn a() -> u32 { 2 }\n".to_vec(),
        );
        let lease1 =
            prepare_warm_cleanroom(&src_root, Some(&state_root), &writes, &HashSet::new()).unwrap();
        assert_eq!(
            fs::read_to_string(lease1.root_dir.join("src/lib.rs")).unwrap(),
            "pub fn a() -> u32 { 2 }\n"
        );
        assert!(lease1.rustc_incr_dir.is_dir());
        assert!(!lease1.warm_cargo_env_pairs().is_empty());
        drop(lease1);

        // Second run with empty writes must restore src/lib.rs from source_root
        // even though the byte length is identical.
        let lease2 = prepare_warm_cleanroom(
            &src_root,
            Some(&state_root),
            &HashMap::new(),
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(lease2.root_dir.join("src/lib.rs")).unwrap(),
            "pub fn a() -> u32 { 1 }\n"
        );
        assert_eq!(
            fs::read_to_string(lease2.root_dir.join("src/keep.rs")).unwrap(),
            "pub fn k() -> u32 { 9 }\n"
        );
    }

    #[test]
    fn verify_mux_isolates_one_broken_candidate() {
        let candidates = vec![
            ("ok_a".to_string(), "pub fn a() -> i32 { 1 }".to_string()),
            (
                "broken".to_string(),
                "pub fn bad() -> i32 { \"not_an_int\" }".to_string(),
            ),
            (
                "ok_b".to_string(),
                "pub fn b() -> bool { true }".to_string(),
            ),
            ("ok_c".to_string(), "pub struct C(pub u8);".to_string()),
        ];

        let res = run_verify_mux(&candidates, "2024", 30).unwrap();
        assert_eq!(res.len(), 4);
        assert_eq!(res[0].name, "ok_a");
        assert!(res[0].passed, "ok_a should pass: {:?}", res[0].diagnostics);
        assert_eq!(res[1].name, "broken");
        assert!(!res[1].passed, "broken should fail");
        assert!(!res[1].diagnostics.is_empty());
        assert_eq!(res[2].name, "ok_b");
        assert!(res[2].passed, "ok_b should pass: {:?}", res[2].diagnostics);
        assert_eq!(res[3].name, "ok_c");
        assert!(res[3].passed, "ok_c should pass: {:?}", res[3].diagnostics);
    }

    #[test]
    fn truncate_and_read_capped_head_tail_utf8_and_modes() {
        let modes = [
            SymbolPatchMode::Replace,
            SymbolPatchMode::InsertBefore,
            SymbolPatchMode::InsertAfter,
        ];
        assert_ne!(modes[0], modes[1]);
        assert_ne!(modes[1], modes[2]);

        let utf8_text = "日本語テスト🚀".repeat(50);
        let (short_out, was_trunc) = truncate_head_tail_utf8(&utf8_text, 120);
        assert!(was_trunc);
        assert!(short_out.contains("omitted "));
        assert!(short_out.starts_with("日本"));

        let mut log = String::with_capacity(1_050_000);
        log.push_str("HEAD_MARKER_LINE\n");
        while log.len() < 1_048_576 {
            log.push_str("compiling crate noise line 0123456789abcdef\n");
        }
        log.push_str("TAIL_ERROR_MARKER: E0308 mismatched types\n");

        let (capped, truncated) = read_capped_head_tail(Some(log.as_bytes()), 4096);
        assert!(truncated);
        assert!(capped.contains("HEAD_MARKER_LINE"));
        assert!(capped.contains("TAIL_ERROR_MARKER: E0308 mismatched types"));
        assert!(capped.contains("omitted "));
    }

    #[test]
    fn extract_micro_repair_packets_with_overlay_and_suggestion() {
        let fake_json = r#"{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0308"},"message":"mismatched types","spans":[{"file_name":"src/app.rs","line_start":3,"line_end":3,"column_start":18,"is_primary":true,"label":"expected `i32`, found `&str`"}],"children":[{"level":"help","message":"try removing quotes","spans":[{"suggested_replacement":"42"}]}]}}"#;

        let mut overlay = HashMap::new();
        overlay.insert(
            PathBuf::from("src/app.rs"),
            b"fn f() {\n    let a = 1;\n    let x: i32 = \"42\";\n    let _ = (a, x);\n}\n"
                .to_vec(),
        );

        let rendered = extract_micro_repair_packets(fake_json, &[], &overlay, 5);
        assert!(rendered.contains("[MicroRepairPacket] (1 error(s))"));
        assert!(rendered.contains("src/app.rs:3:18"));
        assert!(rendered.contains("[E0308]"));
        assert!(rendered.contains("> 3 |     let x: i32 = \"42\";"));
        assert!(rendered.contains("fix suggestion: `42`"));
    }

    #[test]
    fn resolve_source_for_packet_confines_reads_to_workspace_roots() {
        let base =
            crate::config::create_private_temp_dir(&env::temp_dir(), "ls_pkt_confine").unwrap();
        let _guard = TempDirGuard(base.clone());
        let repo = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let inside_file = repo.join("src/ok.rs");
        let secret_file = outside.join("secret.txt");
        fs::write(&inside_file, b"pub fn ok() {}\n").unwrap();
        fs::write(&secret_file, b"TOP_SECRET_VALUE\n").unwrap();

        let roots: Vec<&Path> = vec![repo.as_path()];
        let overlay = HashMap::new();

        // Legitimate relative and absolute paths inside workspace root are allowed.
        assert_eq!(
            resolve_source_for_packet("src/ok.rs", &roots, &overlay).as_deref(),
            Some("pub fn ok() {}\n")
        );
        assert_eq!(
            resolve_source_for_packet(&inside_file.to_string_lossy(), &roots, &overlay).as_deref(),
            Some("pub fn ok() {}\n")
        );

        // Absolute paths outside roots are rejected.
        assert!(
            resolve_source_for_packet(&secret_file.to_string_lossy(), &roots, &overlay).is_none()
        );
        assert!(resolve_source_for_packet("/etc/hosts", &roots, &overlay).is_none());

        // Relative traversal escaping roots is rejected.
        assert!(resolve_source_for_packet("../outside/secret.txt", &roots, &overlay).is_none());
        assert!(
            resolve_source_for_packet("src/../../outside/secret.txt", &roots, &overlay).is_none()
        );

        // Empty roots refuse disk reads.
        assert!(resolve_source_for_packet(&inside_file.to_string_lossy(), &[], &overlay).is_none());

        // Symlink inside root pointing outside root is rejected.
        #[cfg(unix)]
        {
            let link = repo.join("src/escape_link.rs");
            std::os::unix::fs::symlink(&secret_file, &link).unwrap();
            assert!(resolve_source_for_packet("src/escape_link.rs", &roots, &overlay).is_none());
        }
    }

    #[test]
    fn ephemeral_warm_cleanroom_uses_private_0700_base_dir() {
        let base =
            crate::config::create_private_temp_dir(&env::temp_dir(), "ls_warm_eph_test").unwrap();
        let _guard = TempDirGuard(base.clone());
        let src_root = base.join("repo");
        fs::create_dir_all(src_root.join("src")).unwrap();
        fs::write(src_root.join("src/lib.rs"), b"pub fn hi() {}\n").unwrap();

        let lease =
            prepare_warm_cleanroom(&src_root, None, &HashMap::new(), &HashSet::new()).unwrap();
        let warm_base = lease.root_dir.parent().unwrap();
        assert!(warm_base.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(warm_base)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(&lease.root_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }
}
