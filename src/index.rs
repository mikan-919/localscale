#![forbid(unsafe_code)]

//! Workspace symbol indexing, identifier scanning, CRC-32/SHA-256 helpers,
//! budgeted repo-map formatting, and Go/Markdown/TOML/JSON/YAML symbol scanners.
//!
//! Pure `std` implementation with `#![forbid(unsafe_code)]`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::sha256_hex_short;
use crate::symbols::{SourceLang, SymbolSpan, detect_source_lang, extract_symbols};

const LSI_MAGIC: &[u8; 4] = b"LSI1";
const LSI_VERSION: u32 = 1;
const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8192;

// ---------------------------------------------------------------------------
// 1. Slice-by-8 IEEE 802.3 CRC-32, Symbol SHA-256, and Token Estimator
// ---------------------------------------------------------------------------

const CRC32_POLY: u32 = 0xEDB8_8320;

const fn build_crc32_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = CRC32_POLY ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        tables[0][i] = c;
        i += 1;
    }

    let mut t = 1usize;
    while t < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = tables[t - 1][i];
            tables[t][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
}

const CRC32_TABLES: [[u32; 256]; 8] = build_crc32_tables();

/// Computes the IEEE 802.3 CRC-32 checksum using a slice-by-8 lookup table.
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let (chunks, rem) = data.as_chunks::<8>();
    for chunk in chunks {
        crc ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = CRC32_TABLES[7][(crc & 0xFF) as usize]
            ^ CRC32_TABLES[6][((crc >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES[5][((crc >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES[4][((crc >> 24) & 0xFF) as usize]
            ^ CRC32_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES[0][((hi >> 24) & 0xFF) as usize];
    }
    for &b in rem {
        crc = CRC32_TABLES[0][((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Computes the short SHA-256 hex digest for a symbol span (`attr_start_byte..end_byte`).
pub(crate) fn compute_symbol_sha256(source: &str, sym: &SymbolSpan) -> String {
    let end = sym.end_byte.min(source.len());
    let start = sym.attr_start_byte.min(end);
    let slice = source.as_bytes().get(start..end).unwrap_or(&[]);
    sha256_hex_short(slice)
}

/// Estimates token count (~4 ASCII bytes/token, ~1.5 non-ASCII chars/token).
/// Returns `0` for empty input and at least `1` for any non-empty string.
pub(crate) fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut ascii_bytes = 0usize;
    let mut non_ascii_chars = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii_bytes += 1;
        } else {
            non_ascii_chars += 1;
        }
    }
    let ascii_tokens = ascii_bytes.div_ceil(4);
    let non_ascii_tokens = (non_ascii_chars * 2).div_ceil(3);
    (ascii_tokens + non_ascii_tokens).max(1)
}

// ---------------------------------------------------------------------------
// 2. Comment & String-Literal Stripping Code Identifier Scanner
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentContext {
    ImportOrUse,
    QualifiedPath,
    MethodReceiver,
    DirectCall,
    PlainIdent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeIdentHit {
    pub(crate) line: usize,
    pub(crate) col_byte: usize,
    pub(crate) qualifier: Option<String>,
    pub(crate) context: IdentContext,
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn blank_preserving_newlines(out: &mut [u8], from: usize, to: usize) {
    let end = to.min(out.len());
    for byte in &mut out[from..end] {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}

/// Replaces comments and string/char literals with ASCII spaces while
/// preserving exact byte offsets and all `\n` characters.
fn strip_comments_and_strings(source: &str, lang: SourceLang) -> Vec<u8> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0usize;

    match lang {
        SourceLang::Rust => {
            while i < len {
                let b = bytes[i];
                // Line comment //
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    let start = i;
                    i += 2;
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Nested block comment /* ... */
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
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
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Raw string: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
                let at_word_boundary = i == 0 || !is_ident_cont(bytes[i - 1]);
                if at_word_boundary
                    && (b == b'r'
                        || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r'))
                {
                    let r_pos = if b == b'r' { i } else { i + 1 };
                    let mut j = r_pos + 1;
                    let mut hashes = 0usize;
                    while j < len && bytes[j] == b'#' {
                        hashes += 1;
                        j += 1;
                    }
                    if j < len && bytes[j] == b'"' {
                        let start = i;
                        i = j + 1;
                        while i < len {
                            if bytes[i] == b'"' {
                                let mut matched = 0usize;
                                while matched < hashes
                                    && i + 1 + matched < len
                                    && bytes[i + 1 + matched] == b'#'
                                {
                                    matched += 1;
                                }
                                if matched == hashes {
                                    i += 1 + hashes;
                                    break;
                                }
                            }
                            i += 1;
                        }
                        blank_preserving_newlines(&mut out, start, i);
                        continue;
                    }
                }
                // Byte / C string prefix b"..." / c"..."
                if at_word_boundary
                    && (b == b'b' || b == b'c')
                    && i + 1 < len
                    && bytes[i + 1] == b'"'
                {
                    let start = i;
                    i += 2;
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
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Normal string "..."
                if b == b'"' {
                    let start = i;
                    i += 1;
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
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Byte char literal b'x' or char literal 'x' (avoid Rust lifetimes 'a)
                let is_byte_char =
                    at_word_boundary && b == b'b' && i + 1 < len && bytes[i + 1] == b'\'';
                if b == b'\'' || is_byte_char {
                    let q_pos = if is_byte_char { i + 1 } else { i };
                    if q_pos + 1 < len {
                        if bytes[q_pos + 1] == b'\\' {
                            let start = i;
                            let mut j = q_pos + 2;
                            while j < len
                                && bytes[j] != b'\''
                                && bytes[j] != b'\n'
                                && j - q_pos <= 12
                            {
                                j += 1;
                            }
                            if j < len && bytes[j] == b'\'' {
                                i = j + 1;
                                blank_preserving_newlines(&mut out, start, i);
                                continue;
                            }
                        } else if let Some(ch) = source[q_pos + 1..].chars().next() {
                            let after = q_pos + 1 + ch.len_utf8();
                            if after < len && bytes[after] == b'\'' {
                                let start = i;
                                i = after + 1;
                                blank_preserving_newlines(&mut out, start, i);
                                continue;
                            }
                        }
                    }
                }
                i += 1;
            }
        }
        SourceLang::CudaCpp | SourceLang::Go | SourceLang::TypeScript => {
            let allow_cpp_raw = matches!(lang, SourceLang::CudaCpp);
            let allow_backtick = matches!(lang, SourceLang::Go | SourceLang::TypeScript);
            let allow_digit_sep = matches!(lang, SourceLang::CudaCpp);
            let single_quote_is_string = matches!(lang, SourceLang::TypeScript);

            while i < len {
                let b = bytes[i];
                // Line comment //
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    let start = i;
                    i += 2;
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Block comment /* ... */
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    let start = i;
                    i += 2;
                    while i < len {
                        if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // C++ raw string R"delim(...)delim"
                if allow_cpp_raw
                    && b == b'R'
                    && (i == 0 || !is_ident_cont(bytes[i - 1]))
                    && i + 1 < len
                    && bytes[i + 1] == b'"'
                {
                    let delim_start = i + 2;
                    if let Some(rel_paren) = bytes[delim_start..].iter().position(|&c| c == b'(') {
                        let delim = &bytes[delim_start..delim_start + rel_paren];
                        if delim.len() <= 16
                            && !delim.iter().any(|&c| c == b' ' || c == b'\n' || c == b'\\')
                        {
                            let start = i;
                            let mut j = delim_start + rel_paren + 1;
                            let mut found = false;
                            while j < len {
                                if bytes[j] == b')'
                                    && j + 1 + delim.len() < len
                                    && &bytes[j + 1..j + 1 + delim.len()] == delim
                                    && bytes[j + 1 + delim.len()] == b'"'
                                {
                                    i = j + 2 + delim.len();
                                    found = true;
                                    break;
                                }
                                j += 1;
                            }
                            if !found {
                                i = len;
                            }
                            blank_preserving_newlines(&mut out, start, i);
                            continue;
                        }
                    }
                }
                // Go / TS / JS backtick string `...`
                if allow_backtick && b == b'`' {
                    let start = i;
                    i += 1;
                    while i < len {
                        if bytes[i] == b'`' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Normal string "..."
                if b == b'"' {
                    let start = i;
                    i += 1;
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
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Char literal / JS-TS single-quoted string (skip C++14 digit separator 1'000'000)
                if b == b'\'' {
                    let prev_is_digit =
                        allow_digit_sep && i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                    if prev_is_digit && i + 1 < len && bytes[i + 1].is_ascii_alphanumeric() {
                        i += 1;
                        continue;
                    }
                    if single_quote_is_string {
                        let start = i;
                        i += 1;
                        while i < len {
                            if bytes[i] == b'\\' && i + 1 < len {
                                i += 2;
                                continue;
                            }
                            if bytes[i] == b'\'' {
                                i += 1;
                                break;
                            }
                            i += 1;
                        }
                        blank_preserving_newlines(&mut out, start, i);
                        continue;
                    } else {
                        let start = i;
                        i += 1;
                        while i < len && bytes[i] != b'\n' {
                            if bytes[i] == b'\\' && i + 1 < len {
                                i += 2;
                                continue;
                            }
                            if bytes[i] == b'\'' {
                                i += 1;
                                break;
                            }
                            i += 1;
                        }
                        blank_preserving_newlines(&mut out, start, i);
                        continue;
                    }
                }
                i += 1;
            }
        }
        SourceLang::Python | SourceLang::Toml | SourceLang::Yaml => {
            let allow_triple = matches!(lang, SourceLang::Python | SourceLang::Toml);
            let single_allows_escape = !matches!(lang, SourceLang::Toml);

            while i < len {
                let b = bytes[i];
                // Hash line comment #
                if b == b'#' {
                    let start = i;
                    i += 1;
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Triple-quoted strings """...""" or '''...'''
                if allow_triple
                    && (b == b'"' || b == b'\'')
                    && i + 2 < len
                    && bytes[i + 1] == b
                    && bytes[i + 2] == b
                {
                    let quote = b;
                    let start = i;
                    i += 3;
                    while i < len {
                        if (quote == b'"' || single_allows_escape)
                            && bytes[i] == b'\\'
                            && i + 1 < len
                        {
                            i += 2;
                            continue;
                        }
                        if i + 2 < len
                            && bytes[i] == quote
                            && bytes[i + 1] == quote
                            && bytes[i + 2] == quote
                        {
                            i += 3;
                            break;
                        }
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Double-quoted string "..."
                if b == b'"' {
                    let start = i;
                    i += 1;
                    while i < len {
                        if bytes[i] == b'\\' && i + 1 < len {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            i += 1;
                            break;
                        }
                        if bytes[i] == b'\n' {
                            break;
                        }
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                // Single-quoted string '...'
                if b == b'\'' {
                    let start = i;
                    i += 1;
                    while i < len {
                        if single_allows_escape && bytes[i] == b'\\' && i + 1 < len {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'\'' {
                            i += 1;
                            break;
                        }
                        if bytes[i] == b'\n' {
                            break;
                        }
                        i += 1;
                    }
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                i += 1;
            }
        }
        SourceLang::Json => {
            while i < len {
                if bytes[i] == b'"' {
                    let start = i;
                    i += 1;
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
                    blank_preserving_newlines(&mut out, start, i);
                    continue;
                }
                i += 1;
            }
        }
        _ => {}
    }

    out
}

fn is_import_or_include_line(line: &[u8]) -> bool {
    let mut start = 0usize;
    while start < line.len() && (line[start] == b' ' || line[start] == b'\t') {
        start += 1;
    }
    let trimmed = &line[start..];
    if trimmed.starts_with(b"use ")
        || trimmed.starts_with(b"pub use ")
        || trimmed.starts_with(b"pub(crate) use ")
        || trimmed.starts_with(b"import ")
        || trimmed.starts_with(b"import(")
        || trimmed.starts_with(b"import{")
        || trimmed.starts_with(b"#include")
    {
        return true;
    }
    if trimmed.starts_with(b"from ") {
        return trimmed.windows(8).any(|w| w == b" import ");
    }
    false
}

fn prev_ident_before(line: &[u8], end_excl: usize) -> Option<String> {
    let mut end = end_excl;
    while end > 0 && (line[end - 1] == b' ' || line[end - 1] == b'\t') {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_ident_cont(line[start - 1]) {
        start -= 1;
    }
    if start < end && is_ident_start(line[start]) {
        std::str::from_utf8(&line[start..end])
            .ok()
            .map(String::from)
    } else {
        None
    }
}

/// Scans source code after stripping comments and string/char literals,
/// classifying each identifier occurrence into its syntactic context.
pub(crate) fn scan_code_identifiers(
    source: &str,
    lang: SourceLang,
) -> HashMap<String, Vec<CodeIdentHit>> {
    let stripped = strip_comments_and_strings(source, lang);
    let mut hits: HashMap<String, Vec<CodeIdentHit>> = HashMap::new();

    for (line_idx, line) in stripped.split(|&b| b == b'\n').enumerate() {
        let line_no = line_idx + 1;
        let is_import_line = is_import_or_include_line(line);
        let len = line.len();
        let mut i = 0usize;

        while i < len {
            if is_ident_start(line[i]) {
                let start = i;
                i += 1;
                while i < len && is_ident_cont(line[i]) {
                    i += 1;
                }
                let Ok(ident) = std::str::from_utf8(&line[start..i]) else {
                    continue;
                };

                // Look backwards past whitespace for `::` or `.`
                let mut prev = start;
                while prev > 0 && (line[prev - 1] == b' ' || line[prev - 1] == b'\t') {
                    prev -= 1;
                }

                // Look forwards past whitespace for `(`, `!(`, `!<`
                let mut next = i;
                while next < len && (line[next] == b' ' || line[next] == b'\t') {
                    next += 1;
                }
                let followed_by_call = next < len
                    && (line[next] == b'('
                        || (line[next] == b'!'
                            && next + 1 < len
                            && (line[next + 1] == b'(' || line[next + 1] == b'<')));

                let (context, qualifier) =
                    if prev >= 2 && line[prev - 2] == b':' && line[prev - 1] == b':' {
                        let q = prev_ident_before(line, prev - 2);
                        let ctx = if is_import_line {
                            IdentContext::ImportOrUse
                        } else {
                            IdentContext::QualifiedPath
                        };
                        (ctx, q)
                    } else if is_import_line {
                        (IdentContext::ImportOrUse, None)
                    } else if prev >= 1 && line[prev - 1] == b'.' && followed_by_call {
                        let q = prev_ident_before(line, prev - 1);
                        (IdentContext::MethodReceiver, q)
                    } else if followed_by_call {
                        (IdentContext::DirectCall, None)
                    } else {
                        (IdentContext::PlainIdent, None)
                    };

                hits.entry(ident.to_string())
                    .or_default()
                    .push(CodeIdentHit {
                        line: line_no,
                        col_byte: start,
                        qualifier,
                        context,
                    });
            } else {
                i += 1;
            }
        }
    }

    hits
}

/// Fast sorted, deduplicated list of unique code identifiers for the persistent index.
pub(crate) fn extract_unique_code_idents(source: &str, lang: SourceLang) -> Vec<String> {
    let stripped = strip_comments_and_strings(source, lang);
    let mut set: HashSet<String> = HashSet::new();
    let len = stripped.len();
    let mut i = 0usize;

    while i < len {
        if is_ident_start(stripped[i]) {
            let start = i;
            i += 1;
            while i < len && is_ident_cont(stripped[i]) {
                i += 1;
            }
            if let Ok(ident) = std::str::from_utf8(&stripped[start..i])
                && !set.contains(ident)
            {
                set.insert(ident.to_string());
            }
        } else {
            i += 1;
        }
    }

    let mut idents: Vec<String> = set.into_iter().collect();
    idents.sort_unstable();
    idents
}

// ---------------------------------------------------------------------------
// 3. Persistent Incremental Workspace Index (`LSI1` binary format)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct IndexedFileEntry {
    pub(crate) rel_path: String,
    pub(crate) abs_path: PathBuf,
    pub(crate) mtime_ns: u128,
    pub(crate) size: u64,
    pub(crate) sha256_short: String,
    pub(crate) lang: SourceLang,
    pub(crate) symbols: Vec<SymbolSpan>,
    pub(crate) unique_idents: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct WorkspaceIndexSnapshot {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) root: PathBuf,
    pub(crate) entries: Vec<IndexedFileEntry>,
    pub(crate) ident_to_file_indices: HashMap<String, Vec<u32>>,
}

static WORKSPACE_INDEX_CACHE: OnceLock<RwLock<HashMap<PathBuf, Arc<WorkspaceIndexSnapshot>>>> =
    OnceLock::new();

fn cache_map() -> &'static RwLock<HashMap<PathBuf, Arc<WorkspaceIndexSnapshot>>> {
    WORKSPACE_INDEX_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn lang_to_tag(lang: SourceLang) -> u8 {
    match lang {
        SourceLang::Rust => 1,
        SourceLang::Python => 2,
        SourceLang::CudaCpp => 3,
        SourceLang::TypeScript => 6,
        SourceLang::Go => 8,
        SourceLang::Markdown => 9,
        SourceLang::Toml => 10,
        SourceLang::Json => 11,
        SourceLang::Yaml => 12,
        _ => 0,
    }
}

fn tag_to_lang(tag: u8, abs_path: &Path) -> SourceLang {
    match tag {
        1 => SourceLang::Rust,
        2 => SourceLang::Python,
        3..=5 => SourceLang::CudaCpp,
        6 | 7 => SourceLang::TypeScript,
        8 => SourceLang::Go,
        9 => SourceLang::Markdown,
        10 => SourceLang::Toml,
        11 => SourceLang::Json,
        12 => SourceLang::Yaml,
        _ => detect_source_lang(abs_path),
    }
}

fn intern_symbol_kind(kind: &str) -> &'static str {
    match kind {
        "fn" => "fn",
        "method" => "method",
        "struct" => "struct",
        "enum" => "enum",
        "trait" => "trait",
        "impl" => "impl",
        "interface" => "interface",
        "type" => "type",
        "const" => "const",
        "static" => "static",
        "var" => "var",
        "mod" => "mod",
        "macro" => "macro",
        "class" => "class",
        "section" => "section",
        "table" => "table",
        "array_table" => "array_table",
        "key" => "key",
        _ => "symbol",
    }
}

fn write_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&bytes[..len as usize]);
}

struct SliceReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_exact(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        Some(self.read_exact(1)?[0])
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b = self.read_exact(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let b = self.read_exact(8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_u128(&mut self) -> Option<u128> {
        let b = self.read_exact(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(b);
        Some(u128::from_le_bytes(arr))
    }

    fn read_string(&mut self) -> Option<String> {
        let len = self.read_u32()? as usize;
        let b = self.read_exact(len)?;
        std::str::from_utf8(b).ok().map(String::from)
    }
}

fn encode_lsi(entries: &[IndexedFileEntry]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(entries.len() * 256 + 16);
    buf.extend_from_slice(LSI_MAGIC);
    buf.extend_from_slice(&LSI_VERSION.to_le_bytes());
    let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&count.to_le_bytes());

    for entry in entries.iter().take(count as usize) {
        write_str(&mut buf, &entry.rel_path);
        write_str(&mut buf, &entry.abs_path.to_string_lossy());
        buf.extend_from_slice(&entry.mtime_ns.to_le_bytes());
        buf.extend_from_slice(&entry.size.to_le_bytes());
        write_str(&mut buf, &entry.sha256_short);
        buf.push(lang_to_tag(entry.lang));

        let sym_count = u32::try_from(entry.symbols.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&sym_count.to_le_bytes());
        for sym in entry.symbols.iter().take(sym_count as usize) {
            write_str(&mut buf, sym.kind);
            write_str(&mut buf, &sym.name);
            write_str(&mut buf, &sym.qualified_name);
            match &sym.parent {
                None => buf.push(0),
                Some(p) => {
                    buf.push(1);
                    write_str(&mut buf, p);
                }
            }
            write_str(&mut buf, &sym.signature);
            buf.push(u8::from(sym.is_public));
            buf.extend_from_slice(&(sym.attr_start_byte as u64).to_le_bytes());
            buf.extend_from_slice(&(sym.item_start_byte as u64).to_le_bytes());
            buf.extend_from_slice(&(sym.end_byte as u64).to_le_bytes());
            buf.extend_from_slice(&(sym.start_line as u64).to_le_bytes());
            buf.extend_from_slice(&(sym.decl_line as u64).to_le_bytes());
            buf.extend_from_slice(&(sym.end_line as u64).to_le_bytes());
        }

        let ident_count = u32::try_from(entry.unique_idents.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&ident_count.to_le_bytes());
        for ident in entry.unique_idents.iter().take(ident_count as usize) {
            write_str(&mut buf, ident);
        }
    }

    let crc = crc32_ieee(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf
}

fn decode_lsi(bytes: &[u8]) -> Option<Vec<IndexedFileEntry>> {
    if bytes.len() < 16 {
        return None;
    }
    let payload_end = bytes.len() - 4;
    let stored_crc = u32::from_le_bytes([
        bytes[payload_end],
        bytes[payload_end + 1],
        bytes[payload_end + 2],
        bytes[payload_end + 3],
    ]);
    if crc32_ieee(&bytes[..payload_end]) != stored_crc {
        return None;
    }

    let mut r = SliceReader::new(&bytes[..payload_end]);
    let magic = r.read_exact(4)?;
    if magic != LSI_MAGIC {
        return None;
    }
    let version = r.read_u32()?;
    if version != LSI_VERSION {
        return None;
    }
    let count = r.read_u32()? as usize;
    let mut entries = Vec::with_capacity(count.min(4096));

    for _ in 0..count {
        let rel_path = r.read_string()?;
        let abs_path = PathBuf::from(r.read_string()?);
        let mtime_ns = r.read_u128()?;
        let size = r.read_u64()?;
        let sha256_short = r.read_string()?;
        let lang_tag = r.read_u8()?;
        let lang = tag_to_lang(lang_tag, &abs_path);

        let sym_count = r.read_u32()? as usize;
        let mut symbols = Vec::with_capacity(sym_count.min(256));
        for _ in 0..sym_count {
            let kind = intern_symbol_kind(&r.read_string()?);
            let name = r.read_string()?;
            let qualified_name = r.read_string()?;
            let parent = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_string()?),
                _ => return None,
            };
            let signature = r.read_string()?;
            let is_public = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let attr_start_byte = usize::try_from(r.read_u64()?).ok()?;
            let item_start_byte = usize::try_from(r.read_u64()?).ok()?;
            let end_byte = usize::try_from(r.read_u64()?).ok()?;
            let start_line = usize::try_from(r.read_u64()?).ok()?;
            let decl_line = usize::try_from(r.read_u64()?).ok()?;
            let end_line = usize::try_from(r.read_u64()?).ok()?;
            symbols.push(SymbolSpan {
                kind,
                name,
                qualified_name,
                parent,
                signature,
                is_public,
                attr_start_byte,
                item_start_byte,
                end_byte,
                start_line,
                decl_line,
                end_line,
            });
        }

        let ident_count = r.read_u32()? as usize;
        let mut unique_idents = Vec::with_capacity(ident_count.min(512));
        for _ in 0..ident_count {
            unique_idents.push(r.read_string()?);
        }

        entries.push(IndexedFileEntry {
            rel_path,
            abs_path,
            mtime_ns,
            size,
            sha256_short,
            lang,
            symbols,
            unique_idents,
        });
    }

    if r.pos != payload_end {
        return None;
    }

    Some(entries)
}

fn lsi_path(state_dir: &Path, root: &Path) -> PathBuf {
    let root_sha = sha256_hex_short(root.to_string_lossy().as_bytes());
    state_dir.join(format!("symbol_index_{root_sha}.lsi"))
}

fn load_lsi_from_disk(state_dir: &Path, root: &Path) -> Option<Vec<IndexedFileEntry>> {
    let path = lsi_path(state_dir, root);
    let bytes = fs::read(path).ok()?;
    decode_lsi(&bytes)
}

fn save_lsi_atomic(state_dir: &Path, root: &Path, entries: &[IndexedFileEntry]) {
    if fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let target = lsi_path(state_dir, root);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = state_dir.join(format!(
        "symbol_index_{}_{pid}_{nanos}.lsi.tmp",
        sha256_hex_short(root.to_string_lossy().as_bytes())
    ));
    let encoded = encode_lsi(entries);
    if fs::write(&tmp, &encoded).is_ok() {
        if fs::rename(&tmp, &target).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

fn file_mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn build_inverted_index(entries: &[IndexedFileEntry]) -> HashMap<String, Vec<u32>> {
    let mut map: HashMap<String, Vec<u32>> = HashMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        let Ok(file_idx) = u32::try_from(idx) else {
            break;
        };
        for ident in &entry.unique_idents {
            map.entry(ident.clone()).or_default().push(file_idx);
        }
    }
    map
}

/// Loads or incrementally refreshes the workspace symbol index.
///
/// Reuses cached entries when `(mtime_ns, size)` match, skips binary files
/// (containing NUL in the first 8 KiB) and files larger than `MAX_READ_BYTES`,
/// builds an `O(1)` inverted identifier map, and persists `.lsi` atomically
/// to `state_dir` when at least one entry changes.
pub(crate) fn load_or_refresh_workspace_index(
    root: &Path,
    state_dir: Option<&Path>,
    files: &[(String, PathBuf)],
) -> Arc<WorkspaceIndexSnapshot> {
    let cached_entries: Option<Vec<IndexedFileEntry>> = cache_map()
        .read()
        .ok()
        .and_then(|m| m.get(root).map(|s| s.entries.clone()))
        .or_else(|| state_dir.and_then(|d| load_lsi_from_disk(d, root)));

    let old_entries = cached_entries.unwrap_or_default();
    let old_len = old_entries.len();
    let mut old_by_rel: HashMap<&str, &IndexedFileEntry> = HashMap::with_capacity(old_len);
    for e in &old_entries {
        old_by_rel.insert(e.rel_path.as_str(), e);
    }

    let mut new_entries = Vec::with_capacity(files.len());
    let mut changed = false;

    for (rel_path, abs_path) in files {
        let Ok(meta) = fs::metadata(abs_path) else {
            changed = true;
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_READ_BYTES {
            continue;
        }
        let mtime_ns = file_mtime_ns(&meta);
        let size = meta.len();

        if let Some(prev) = old_by_rel.get(rel_path.as_str())
            && prev.mtime_ns == mtime_ns
            && prev.size == size
        {
            let mut reused = (*prev).clone();
            reused.abs_path = abs_path.clone();
            new_entries.push(reused);
            continue;
        }

        changed = true;
        let Ok(bytes) = fs::read(abs_path) else {
            continue;
        };
        let sniff_len = bytes.len().min(BINARY_SNIFF_BYTES);
        if bytes[..sniff_len].contains(&0) {
            continue;
        }
        let Ok(source) = std::str::from_utf8(&bytes) else {
            continue;
        };

        let lang = detect_source_lang(abs_path);
        let symbols = extract_symbols(source, lang);
        let unique_idents = extract_unique_code_idents(source, lang);
        let sha = sha256_hex_short(&bytes);

        new_entries.push(IndexedFileEntry {
            rel_path: rel_path.clone(),
            abs_path: abs_path.clone(),
            mtime_ns,
            size,
            sha256_short: sha,
            lang,
            symbols,
            unique_idents,
        });
    }

    if new_entries.len() != old_len {
        changed = true;
    }

    new_entries.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let ident_to_file_indices = build_inverted_index(&new_entries);

    let snapshot = Arc::new(WorkspaceIndexSnapshot {
        root: root.to_path_buf(),
        entries: new_entries,
        ident_to_file_indices,
    });

    if changed && let Some(dir) = state_dir {
        save_lsi_atomic(dir, root, &snapshot.entries);
    }

    if let Ok(mut guard) = cache_map().write() {
        guard.insert(root.to_path_buf(), Arc::clone(&snapshot));
    }

    snapshot
}

// ---------------------------------------------------------------------------
// 4. Budgeted Repo-Map Formatter
// ---------------------------------------------------------------------------

struct RankedSymbol<'a> {
    sym: &'a SymbolSpan,
    score: usize,
    sym_sha: String,
    external_refs: usize,
}

struct RankedFile<'a> {
    entry: &'a IndexedFileEntry,
    score: usize,
    symbols: Vec<RankedSymbol<'a>>,
}

fn symbol_map_sha(file_sha: &str, sym: &SymbolSpan) -> String {
    let key = format!(
        "{file_sha}:{}:{}:{}:{}",
        sym.qualified_name, sym.attr_start_byte, sym.end_byte, sym.signature
    );
    sha256_hex_short(key.as_bytes())
}

fn truncate_to_tokens(text: &str, budget_tokens: usize) -> String {
    if budget_tokens == 0 {
        return String::new();
    }
    if estimate_tokens(text) <= budget_tokens {
        return text.to_string();
    }
    let mut kept = String::new();
    for line in text.lines() {
        let candidate = if kept.is_empty() {
            line.to_string()
        } else {
            format!("{kept}\n{line}")
        };
        if estimate_tokens(&candidate) <= budget_tokens {
            kept = candidate;
        } else {
            break;
        }
    }
    if !kept.is_empty() {
        return kept;
    }
    // Single line longer than budget: trim by characters
    let mut out = String::new();
    for ch in text.chars() {
        out.push(ch);
        if estimate_tokens(&out) > budget_tokens {
            out.pop();
            break;
        }
    }
    out
}

/// Renders a centrality-ranked, token-budgeted hierarchical Repo-Map with
/// 3-tier adaptive degradation so `estimate_tokens(&output) <= budget_tokens`.
pub(crate) fn format_budgeted_repo_map(
    snapshot: &WorkspaceIndexSnapshot,
    budget_tokens: usize,
    query: Option<&str>,
) -> String {
    if budget_tokens == 0 || snapshot.entries.is_empty() {
        return String::new();
    }

    let total_files = snapshot.entries.len();
    let common_cutoff = if total_files >= 4 {
        total_files / 2
    } else {
        usize::MAX
    };
    let query_lower = query
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_ascii_lowercase);

    let mut ranked_files: Vec<RankedFile<'_>> = Vec::with_capacity(total_files);

    for (file_idx, entry) in snapshot.entries.iter().enumerate() {
        let file_idx_u32 = u32::try_from(file_idx).unwrap_or(u32::MAX);
        let path_match = query_lower
            .as_deref()
            .is_some_and(|q| entry.rel_path.to_ascii_lowercase().contains(q));

        let mut ranked_syms = Vec::with_capacity(entry.symbols.len());
        let mut file_score = usize::from(path_match) * 50;

        for sym in &entry.symbols {
            let ref_list = snapshot.ident_to_file_indices.get(&sym.name);
            let total_ref_files = ref_list.map_or(0, Vec::len);
            let external_refs =
                ref_list.map_or(0, |v| v.iter().filter(|&&idx| idx != file_idx_u32).count());

            // IDF-style dampening for ultra-common identifiers (> 50% of files)
            let effective_refs = if total_ref_files > common_cutoff {
                1
            } else {
                external_refs
            };
            let pub_weight = if sym.is_public { 3 } else { 1 };
            let mut sym_score = effective_refs * pub_weight + usize::from(sym.is_public);

            if let Some(q) = query_lower.as_deref()
                && (sym.name.to_ascii_lowercase().contains(q)
                    || sym.qualified_name.to_ascii_lowercase().contains(q)
                    || sym.signature.to_ascii_lowercase().contains(q))
            {
                sym_score += 40;
            }

            file_score += sym_score;
            ranked_syms.push(RankedSymbol {
                sym,
                score: sym_score,
                sym_sha: symbol_map_sha(&entry.sha256_short, sym),
                external_refs,
            });
        }

        ranked_syms.sort_unstable_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.sym.start_line.cmp(&b.sym.start_line))
        });

        ranked_files.push(RankedFile {
            entry,
            score: file_score,
            symbols: ranked_syms,
        });
    }

    ranked_files.sort_unstable_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.entry.rel_path.cmp(&b.entry.rel_path))
    });

    // Tier 1: All files + public & externally-referenced symbols with signatures
    let mut tier1 = String::new();
    for rf in &ranked_files {
        tier1.push_str(&format!(
            "{} [{}]\n",
            rf.entry.rel_path, rf.entry.sha256_short
        ));
        for rs in &rf.symbols {
            if rs.sym.is_public || rs.external_refs > 0 {
                let sig = rs.sym.signature.replace('\n', " ");
                tier1.push_str(&format!(
                    "  L{}-L{} [{}] {}\n",
                    rs.sym.start_line, rs.sym.end_line, rs.sym_sha, sig
                ));
            }
        }
    }
    let tier1 = tier1.trim_end().to_string();
    if estimate_tokens(&tier1) <= budget_tokens {
        return tier1;
    }

    // Tier 2: Top-ranked files + public symbol names/line ranges
    let mut tier2 = String::new();
    for (idx, rf) in ranked_files.iter().enumerate() {
        let mut block = format!("{} [{}]\n", rf.entry.rel_path, rf.entry.sha256_short);
        for rs in &rf.symbols {
            if rs.sym.is_public {
                block.push_str(&format!(
                    "  L{}-L{} {} {}\n",
                    rs.sym.start_line, rs.sym.end_line, rs.sym.kind, rs.sym.qualified_name
                ));
            }
        }
        let omitted = ranked_files.len().saturating_sub(idx + 1);
        let footer = if omitted > 0 {
            format!("[... {omitted} low-centrality files omitted to fit budget_tokens ...]")
        } else {
            String::new()
        };
        let candidate = if footer.is_empty() {
            format!("{tier2}{block}").trim_end().to_string()
        } else {
            format!("{tier2}{block}{footer}")
        };
        if estimate_tokens(&candidate) <= budget_tokens {
            tier2.push_str(&block);
        } else if idx == 0 {
            break;
        } else {
            let final_omitted = ranked_files.len() - idx;
            let final_footer = format!(
                "[... {final_omitted} low-centrality files omitted to fit budget_tokens ...]"
            );
            let out = format!("{tier2}{final_footer}");
            if estimate_tokens(&out) <= budget_tokens {
                return out;
            }
            break;
        }
    }
    let tier2 = tier2.trim_end().to_string();
    if !tier2.is_empty() && estimate_tokens(&tier2) <= budget_tokens {
        return tier2;
    }

    // Tier 3: Directory & top-ranked file summary with symbol counts
    let mut dirs: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for rf in &ranked_files {
        let dir = Path::new(&rf.entry.rel_path)
            .parent()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(".");
        let slot = dirs.entry(dir.to_string()).or_insert((0, 0));
        slot.0 += 1;
        slot.1 += rf.entry.symbols.len();
    }

    let mut tier3 = String::new();
    let dir_header = "Directories:\n";
    if estimate_tokens(dir_header) < budget_tokens {
        tier3.push_str(dir_header);
        for (dir, (f_count, s_count)) in &dirs {
            let line = format!("  {dir}/ ({f_count} files, {s_count} symbols)\n");
            if estimate_tokens(&format!("{tier3}{line}")) <= budget_tokens {
                tier3.push_str(&line);
            } else {
                break;
            }
        }
    }

    let mut included_files = 0usize;
    for rf in &ranked_files {
        let line = format!(
            "{} [{}] ({} syms)\n",
            rf.entry.rel_path,
            rf.entry.sha256_short,
            rf.entry.symbols.len()
        );
        let remaining = ranked_files.len().saturating_sub(included_files + 1);
        let footer = if remaining > 0 {
            format!("[... {remaining} low-centrality files omitted to fit budget_tokens ...]")
        } else {
            String::new()
        };
        let candidate = format!("{tier3}{line}{footer}");
        if estimate_tokens(&candidate) <= budget_tokens {
            tier3.push_str(&line);
            included_files += 1;
        } else {
            break;
        }
    }

    let remaining = ranked_files.len().saturating_sub(included_files);
    if remaining > 0 {
        let footer =
            format!("[... {remaining} low-centrality files omitted to fit budget_tokens ...]");
        let with_footer = format!("{tier3}{footer}");
        if estimate_tokens(&with_footer) <= budget_tokens {
            return with_footer;
        }
    }

    truncate_to_tokens(tier3.trim_end(), budget_tokens)
}

// ---------------------------------------------------------------------------
// 5. Shared Line Offset Helper
// ---------------------------------------------------------------------------

struct LineIndex {
    starts: Vec<usize>,
    total_len: usize,
}

impl LineIndex {
    fn new(source: &str) -> Self {
        let mut starts = vec![0usize];
        for (i, b) in source.bytes().enumerate() {
            if b == b'\n' && i < source.len() {
                starts.push(i + 1);
            }
        }
        Self {
            starts,
            total_len: source.len(),
        }
    }

    /// 1-indexed line number for a byte offset.
    fn line_of(&self, byte: usize) -> usize {
        let clamped = byte.min(self.total_len);
        match self.starts.binary_search(&clamped) {
            Ok(idx) => idx + 1,
            Err(idx) => idx.max(1),
        }
    }

    /// Total 1-indexed line count.
    fn line_count(&self) -> usize {
        if self.total_len == 0 {
            1
        } else {
            self.starts.len()
        }
    }
}

fn first_char_is_upper(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

// ---------------------------------------------------------------------------
// 5a. Go Symbol Scanner
// ---------------------------------------------------------------------------

fn find_matching_brace(bytes: &[u8], open_idx: usize) -> usize {
    let len = bytes.len();
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    while i < len && depth > 0 {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i < len {
                if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            i += 1;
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
            continue;
        }
        if b == b'`' {
            i += 1;
            while i < len {
                if bytes[i] == b'`' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\'' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    len
}

fn find_matching_paren(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    while i < len && depth > 0 {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            i += 1;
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
            continue;
        }
        if b == b'`' {
            i += 1;
            while i < len {
                if bytes[i] == b'`' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn extract_go_receiver_type(receiver: &str) -> Option<String> {
    let inner = receiver.trim().strip_prefix('(')?.strip_suffix(')')?;
    let last_token = inner.split_whitespace().last()?;
    let stripped = last_token.trim_start_matches('*');
    let base = stripped.split('[').next()?.trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn parse_go_ident(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !is_ident_start(bytes[0]) {
        return None;
    }
    let mut end = 1usize;
    while end < bytes.len() && is_ident_cont(bytes[end]) {
        end += 1;
    }
    Some(&s[..end])
}

/// Clean-room Go symbol scanner (`func`, receiver methods, `type`, `const`, `var`).
pub(crate) fn extract_go_symbols(source: &str) -> Vec<SymbolSpan> {
    let bytes = source.as_bytes();
    let lines = LineIndex::new(source);
    let mut symbols = Vec::new();
    let mut doc_start: Option<usize> = None;

    let mut pos = 0usize;
    while pos < source.len() {
        let line_end = source[pos..]
            .find('\n')
            .map_or(source.len(), |off| pos + off);
        let raw_line = &source[pos..line_end];
        let trimmed = raw_line.trim_start();
        let next_pos = (line_end + 1).min(source.len());

        if trimmed.is_empty() {
            doc_start = None;
            pos = next_pos;
            continue;
        }
        if trimmed.starts_with("//") {
            if doc_start.is_none() {
                doc_start = Some(pos);
            }
            pos = next_pos;
            continue;
        }
        if trimmed.starts_with("/*") {
            if doc_start.is_none() {
                doc_start = Some(pos);
            }
            if let Some(close) = source[pos..].find("*/") {
                let end_comment = pos + close + 2;
                pos = source[end_comment..]
                    .find('\n')
                    .map_or(source.len(), |off| end_comment + off + 1);
            } else {
                break;
            }
            continue;
        }

        let leading_ws = raw_line.len() - trimmed.len();
        let item_start = pos + leading_ws;
        let attr_start = doc_start.unwrap_or(item_start);
        doc_start = None;

        // func ...
        if let Some(rest) = trimmed.strip_prefix("func ") {
            let rest = rest.trim_start();
            let (kind, parent, name) = if rest.starts_with('(') {
                let abs_open = item_start + (trimmed.len() - rest.len());
                if let Some(abs_close) = find_matching_paren(bytes, abs_open) {
                    let recv = &source[abs_open..abs_close];
                    let after_recv = source[abs_close..].trim_start();
                    let parent = extract_go_receiver_type(recv);
                    let m_name = parse_go_ident(after_recv).map(String::from);
                    ("method", parent, m_name)
                } else {
                    ("method", None, None)
                }
            } else {
                ("fn", None, parse_go_ident(rest).map(String::from))
            };

            if let Some(name) = name {
                let qualified_name = match &parent {
                    Some(p) => format!("{p}::{name}"),
                    None => name.clone(),
                };
                let is_public = first_char_is_upper(&name);
                let brace_pos = source[item_start..line_end]
                    .find('{')
                    .map(|o| item_start + o);
                let end_byte = brace_pos.map_or(line_end, |bp| find_matching_brace(bytes, bp));
                let sig = raw_line
                    .split('{')
                    .next()
                    .unwrap_or(raw_line)
                    .trim()
                    .to_string();

                symbols.push(SymbolSpan {
                    kind,
                    name,
                    qualified_name,
                    parent,
                    signature: sig,
                    is_public,
                    attr_start_byte: attr_start,
                    item_start_byte: item_start,
                    end_byte,
                    start_line: lines.line_of(attr_start),
                    decl_line: lines.line_of(item_start),
                    end_line: lines.line_of(end_byte.saturating_sub(1).max(item_start)),
                });

                pos = if brace_pos.is_some() {
                    source[end_byte..]
                        .find('\n')
                        .map_or(source.len(), |off| end_byte + off + 1)
                } else {
                    next_pos
                };
                continue;
            }
        }

        // type Name ...
        if let Some(rest) = trimmed.strip_prefix("type ") {
            let rest = rest.trim_start();
            if let Some(name) = parse_go_ident(rest).map(String::from) {
                let after = rest[name.len()..].trim_start();
                let kind = if after.starts_with("struct") {
                    "struct"
                } else if after.starts_with("interface") {
                    "interface"
                } else {
                    "type"
                };
                let is_public = first_char_is_upper(&name);
                let brace_pos = source[item_start..line_end]
                    .find('{')
                    .map(|o| item_start + o);
                let end_byte = brace_pos.map_or(line_end, |bp| find_matching_brace(bytes, bp));
                let sig = raw_line
                    .split('{')
                    .next()
                    .unwrap_or(raw_line)
                    .trim()
                    .to_string();

                symbols.push(SymbolSpan {
                    kind,
                    name: name.clone(),
                    qualified_name: name,
                    parent: None,
                    signature: sig,
                    is_public,
                    attr_start_byte: attr_start,
                    item_start_byte: item_start,
                    end_byte,
                    start_line: lines.line_of(attr_start),
                    decl_line: lines.line_of(item_start),
                    end_line: lines.line_of(end_byte.saturating_sub(1).max(item_start)),
                });

                pos = if brace_pos.is_some() {
                    source[end_byte..]
                        .find('\n')
                        .map_or(source.len(), |off| end_byte + off + 1)
                } else {
                    next_pos
                };
                continue;
            }
        }

        // const / var single or block declaration
        for (kw, kind) in [("const", "const"), ("var", "var")] {
            if let Some(rest) = trimmed.strip_prefix(kw)
                && (rest.starts_with(' ') || rest.starts_with('\t') || rest.starts_with('('))
            {
                let rest = rest.trim_start();
                if rest.starts_with('(') {
                    let abs_open = item_start + (trimmed.len() - rest.len());
                    if let Some(abs_close) = find_matching_paren(bytes, abs_open) {
                        let block = &source[abs_open + 1..abs_close - 1];
                        let mut b_off = 0usize;
                        for bline in block.split('\n') {
                            let btrim = bline.trim_start();
                            if !btrim.is_empty()
                                && !btrim.starts_with("//")
                                && !btrim.starts_with("/*")
                                && let Some(name) = parse_go_ident(btrim).map(String::from)
                            {
                                let bline_start =
                                    abs_open + 1 + b_off + (bline.len() - btrim.len());
                                let bline_end = abs_open + 1 + b_off + bline.len();
                                let line_no = lines.line_of(bline_start);
                                symbols.push(SymbolSpan {
                                    kind,
                                    name: name.clone(),
                                    qualified_name: name.clone(),
                                    parent: None,
                                    signature: format!("{kw} {}", btrim.trim()),
                                    is_public: first_char_is_upper(&name),
                                    attr_start_byte: bline_start,
                                    item_start_byte: bline_start,
                                    end_byte: bline_end,
                                    start_line: line_no,
                                    decl_line: line_no,
                                    end_line: line_no,
                                });
                            }
                            b_off += bline.len() + 1;
                        }
                        pos = source[abs_close..]
                            .find('\n')
                            .map_or(source.len(), |off| abs_close + off + 1);
                        break;
                    }
                } else if let Some(name) = parse_go_ident(rest).map(String::from) {
                    symbols.push(SymbolSpan {
                        kind,
                        name: name.clone(),
                        qualified_name: name.clone(),
                        parent: None,
                        signature: trimmed.trim().to_string(),
                        is_public: first_char_is_upper(&name),
                        attr_start_byte: attr_start,
                        item_start_byte: item_start,
                        end_byte: line_end,
                        start_line: lines.line_of(attr_start),
                        decl_line: lines.line_of(item_start),
                        end_line: lines.line_of(line_end.saturating_sub(1).max(item_start)),
                    });
                    pos = next_pos;
                    break;
                }
            }
        }

        if pos < next_pos {
            pos = next_pos;
        }
    }

    symbols
}

// ---------------------------------------------------------------------------
// 5b. Markdown Heading/Section Scanner
// ---------------------------------------------------------------------------

fn parse_fence_marker(line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if indent > 3 {
        return None;
    }
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

fn parse_atx_heading(line: &str) -> Option<(usize, String)> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if indent > 3 {
        return None;
    }
    let level = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &trimmed[level..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let mut title = rest.trim();
    // Strip optional closing sequence of `#` preceded by whitespace
    let without_hashes = title.trim_end_matches('#');
    if without_hashes.len() < title.len()
        && (without_hashes.is_empty()
            || without_hashes.ends_with(' ')
            || without_hashes.ends_with('\t'))
    {
        title = without_hashes.trim();
    }
    Some((level, title.to_string()))
}

/// Clean-room Markdown section scanner parsing ATX headings (`#`–`######`),
/// ignoring fenced code blocks (` ``` ` / `~~~`) and multi-line HTML comments.
pub(crate) fn extract_markdown_symbols(source: &str) -> Vec<SymbolSpan> {
    let lines = LineIndex::new(source);
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    // (level, title, symbol_index)
    let mut stack: Vec<(usize, String, usize)> = Vec::new();
    let mut active_fence: Option<(u8, usize)> = None;
    let mut in_html_comment = false;

    let mut pos = 0usize;
    while pos < source.len() {
        let line_end = source[pos..]
            .find('\n')
            .map_or(source.len(), |off| pos + off);
        let raw_line = &source[pos..line_end];
        let next_pos = (line_end + 1).min(source.len());

        // Handle multi-line HTML comment state
        if in_html_comment {
            if raw_line.contains("-->") {
                in_html_comment = false;
            }
            pos = next_pos;
            continue;
        }

        // Check fenced code blocks
        if let Some((fence_ch, fence_len)) = active_fence {
            if let Some((ch, count)) = parse_fence_marker(raw_line) {
                let after = raw_line.trim_start()[count..].trim();
                if ch == fence_ch && count >= fence_len && after.is_empty() {
                    active_fence = None;
                }
            }
            pos = next_pos;
            continue;
        }

        if let Some(fence) = parse_fence_marker(raw_line) {
            active_fence = Some(fence);
            pos = next_pos;
            continue;
        }

        // Check start of HTML comment
        let trimmed = raw_line.trim_start();
        if let Some(open_off) = trimmed.find("<!--") {
            let after_open = &trimmed[open_off + 4..];
            if !after_open.contains("-->") {
                in_html_comment = true;
                pos = next_pos;
                continue;
            }
            // Single-line comment covering the heading start
            if open_off == 0 {
                pos = next_pos;
                continue;
            }
        }

        if let Some((level, title)) = parse_atx_heading(raw_line) {
            let close_end_byte = pos;
            let close_end_line = lines.line_of(pos.saturating_sub(1)).max(1);

            while let Some((top_level, _, sym_idx)) = stack.last().cloned() {
                if top_level >= level {
                    stack.pop();
                    let sym = &mut symbols[sym_idx];
                    sym.end_byte = close_end_byte.max(sym.item_start_byte);
                    sym.end_line = close_end_line.max(sym.start_line);
                } else {
                    break;
                }
            }

            let parent = stack.last().map(|(_, t, _)| t.clone());
            let qualified_name = if stack.is_empty() {
                title.clone()
            } else {
                let mut parts: Vec<&str> = stack.iter().map(|(_, t, _)| t.as_str()).collect();
                parts.push(&title);
                parts.join("::")
            };

            let start_line = lines.line_of(pos);
            let sym_idx = symbols.len();
            symbols.push(SymbolSpan {
                kind: "section",
                name: title.clone(),
                qualified_name,
                parent,
                signature: raw_line.trim().to_string(),
                is_public: true,
                attr_start_byte: pos,
                item_start_byte: pos,
                end_byte: source.len(),
                start_line,
                decl_line: start_line,
                end_line: lines.line_count(),
            });
            stack.push((level, title, sym_idx));
        }

        pos = next_pos;
    }

    let eof_line = lines.line_count();
    for (_, _, sym_idx) in stack {
        symbols[sym_idx].end_byte = source.len();
        symbols[sym_idx].end_line = eof_line.max(symbols[sym_idx].start_line);
    }

    symbols
}

// ---------------------------------------------------------------------------
// 5c. TOML Table / Key Symbol Scanner
// ---------------------------------------------------------------------------

fn update_toml_multiline_string(line: &str, state: &mut Option<u8>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = *state {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && b == q && bytes[i + 1] == q && bytes[i + 2] == q {
                *state = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            return;
        }
        if (b == b'"' || b == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            *state = Some(b);
            i += 3;
            continue;
        }
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
}

/// Clean-room TOML symbol scanner (`[table]`, `[[array_table]]`, and top-level keys).
pub(crate) fn extract_toml_symbols(source: &str) -> Vec<SymbolSpan> {
    let lines = LineIndex::new(source);
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    let mut open_table_idx: Option<usize> = None;
    let mut multiline_quote: Option<u8> = None;
    let mut seen_table = false;

    let mut pos = 0usize;
    while pos < source.len() {
        let line_end = source[pos..]
            .find('\n')
            .map_or(source.len(), |off| pos + off);
        let raw_line = &source[pos..line_end];
        let next_pos = (line_end + 1).min(source.len());

        if multiline_quote.is_some() {
            update_toml_multiline_string(raw_line, &mut multiline_quote);
            pos = next_pos;
            continue;
        }

        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            pos = next_pos;
            continue;
        }

        // [[array.table]]
        if let Some(after) = trimmed.strip_prefix("[[")
            && let Some(close) = after.find("]]")
        {
            let name = after[..close].trim().to_string();
            let trailing = after[close + 2..].trim();
            if !name.is_empty() && (trailing.is_empty() || trailing.starts_with('#')) {
                if let Some(prev_idx) = open_table_idx.take() {
                    symbols[prev_idx].end_byte = pos;
                    symbols[prev_idx].end_line = lines
                        .line_of(pos.saturating_sub(1))
                        .max(symbols[prev_idx].start_line);
                }
                seen_table = true;
                let line_no = lines.line_of(pos);
                let parent = name.rsplit_once('.').map(|(p, _)| p.to_string());
                open_table_idx = Some(symbols.len());
                symbols.push(SymbolSpan {
                    kind: "array_table",
                    name: name.clone(),
                    qualified_name: name,
                    parent,
                    signature: format!("[[{}]]", after[..close].trim()),
                    is_public: true,
                    attr_start_byte: pos,
                    item_start_byte: pos,
                    end_byte: source.len(),
                    start_line: line_no,
                    decl_line: line_no,
                    end_line: lines.line_count(),
                });
                pos = next_pos;
                continue;
            }
        }

        // [table.path]
        if let Some(after) = trimmed.strip_prefix('[')
            && !after.starts_with('[')
            && let Some(close) = after.find(']')
        {
            let name = after[..close].trim().to_string();
            let trailing = after[close + 1..].trim();
            if !name.is_empty() && (trailing.is_empty() || trailing.starts_with('#')) {
                if let Some(prev_idx) = open_table_idx.take() {
                    symbols[prev_idx].end_byte = pos;
                    symbols[prev_idx].end_line = lines
                        .line_of(pos.saturating_sub(1))
                        .max(symbols[prev_idx].start_line);
                }
                seen_table = true;
                let line_no = lines.line_of(pos);
                let parent = name.rsplit_once('.').map(|(p, _)| p.to_string());
                open_table_idx = Some(symbols.len());
                symbols.push(SymbolSpan {
                    kind: "table",
                    name: name.clone(),
                    qualified_name: name,
                    parent,
                    signature: format!("[{}]", after[..close].trim()),
                    is_public: true,
                    attr_start_byte: pos,
                    item_start_byte: pos,
                    end_byte: source.len(),
                    start_line: line_no,
                    decl_line: line_no,
                    end_line: lines.line_count(),
                });
                pos = next_pos;
                continue;
            }
        }

        // Top-level keys before the first table header
        if !seen_table && let Some((lhs, _)) = trimmed.split_once('=') {
            let key = lhs.trim().trim_matches('"').trim_matches('\'');
            if !key.is_empty() {
                let line_no = lines.line_of(pos);
                symbols.push(SymbolSpan {
                    kind: "key",
                    name: key.to_string(),
                    qualified_name: key.to_string(),
                    parent: None,
                    signature: trimmed.to_string(),
                    is_public: true,
                    attr_start_byte: pos,
                    item_start_byte: pos,
                    end_byte: line_end,
                    start_line: line_no,
                    decl_line: line_no,
                    end_line: line_no,
                });
            }
        }

        update_toml_multiline_string(raw_line, &mut multiline_quote);
        pos = next_pos;
    }

    if let Some(prev_idx) = open_table_idx {
        symbols[prev_idx].end_byte = source.len();
        symbols[prev_idx].end_line = lines.line_count().max(symbols[prev_idx].start_line);
    }

    symbols
}

// ---------------------------------------------------------------------------
// 5d. JSON Key/Value Symbol Scanner
// ---------------------------------------------------------------------------

fn json_skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn json_parse_string(source: &str, i: usize) -> Option<(usize, String)> {
    let bytes = source.as_bytes();
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    let start = i + 1;
    let mut j = start;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j += 2;
            continue;
        }
        if bytes[j] == b'"' {
            let s = source.get(start..j)?.to_string();
            return Some((j + 1, s));
        }
        j += 1;
    }
    None
}

fn json_skip_value(bytes: &[u8], start: usize) -> Option<usize> {
    let i = json_skip_ws(bytes, start);
    let b = *bytes.get(i)?;
    match b {
        b'"' => {
            let mut j = i + 1;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'"' {
                    return Some(j + 1);
                }
                j += 1;
            }
            None
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while j < bytes.len() {
                match bytes[j] {
                    b'"' => {
                        j += 1;
                        while j < bytes.len() {
                            if bytes[j] == b'\\' {
                                j += 2;
                                continue;
                            }
                            if bytes[j] == b'"' {
                                j += 1;
                                break;
                            }
                            j += 1;
                        }
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            None
        }
        _ => {
            let mut j = i;
            while j < bytes.len()
                && !matches!(bytes[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                j += 1;
            }
            if j > i { Some(j) } else { None }
        }
    }
}

fn json_extract_object_keys(
    source: &str,
    obj_start: usize,
    lines: &LineIndex,
    parent: Option<&str>,
    recurse_children: bool,
    out: &mut Vec<SymbolSpan>,
) {
    let bytes = source.as_bytes();
    let mut i = json_skip_ws(bytes, obj_start);
    if bytes.get(i) != Some(&b'{') {
        return;
    }
    i = json_skip_ws(bytes, i + 1);

    while i < bytes.len() && bytes[i] != b'}' {
        let key_start = i;
        let Some((after_key, key)) = json_parse_string(source, i) else {
            break;
        };
        i = json_skip_ws(bytes, after_key);
        if bytes.get(i) != Some(&b':') {
            break;
        }
        let val_start = json_skip_ws(bytes, i + 1);
        let Some(val_end) = json_skip_value(bytes, val_start) else {
            break;
        };

        let qualified_name = match parent {
            Some(p) => format!("{p}::{key}"),
            None => key.clone(),
        };
        let preview = match bytes.get(val_start) {
            Some(b'{') => "{ ... }".to_string(),
            Some(b'[') => "[ ... ]".to_string(),
            _ => source
                .get(val_start..val_end)
                .unwrap_or("")
                .trim()
                .chars()
                .take(48)
                .collect(),
        };

        out.push(SymbolSpan {
            kind: "key",
            name: key.clone(),
            qualified_name,
            parent: parent.map(String::from),
            signature: format!("\"{key}\": {preview}"),
            is_public: true,
            attr_start_byte: key_start,
            item_start_byte: key_start,
            end_byte: val_end,
            start_line: lines.line_of(key_start),
            decl_line: lines.line_of(key_start),
            end_line: lines.line_of(val_end.saturating_sub(1).max(key_start)),
        });

        if recurse_children && bytes.get(val_start) == Some(&b'{') {
            json_extract_object_keys(source, val_start, lines, Some(&key), false, out);
        }

        i = json_skip_ws(bytes, val_end);
        if bytes.get(i) == Some(&b',') {
            i = json_skip_ws(bytes, i + 1);
        } else {
            break;
        }
    }
}

/// Clean-room JSON scanner extracting top-level and 2nd-level object keys
/// with exact value byte/line ranges.
pub(crate) fn extract_json_symbols(source: &str) -> Vec<SymbolSpan> {
    let lines = LineIndex::new(source);
    let mut symbols = Vec::new();
    json_extract_object_keys(source, 0, &lines, None, true, &mut symbols);
    symbols
}

// ---------------------------------------------------------------------------
// 5e. YAML Key Symbol Scanner
// ---------------------------------------------------------------------------

fn parse_yaml_key(trimmed: &str) -> Option<(String, &str)> {
    if trimmed.starts_with('-') || trimmed.starts_with('#') || trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let q = bytes[0];
        let mut i = 1usize;
        while i < bytes.len() {
            if q == b'"' && bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                let after = &trimmed[i + 1..];
                if let Some(rest) = after.strip_prefix(':')
                    && (rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t'))
                {
                    return Some((trimmed[1..i].to_string(), rest.trim()));
                }
                return None;
            }
            i += 1;
        }
        return None;
    }

    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let after = &trimmed[i + 1..];
            if after.is_empty() || after.starts_with(' ') || after.starts_with('\t') {
                let key = trimmed[..i].trim();
                if !key.is_empty() {
                    return Some((key.to_string(), after.trim()));
                }
            }
            return None;
        }
        if bytes[i] == b'#' {
            return None;
        }
        i += 1;
    }
    None
}

fn yaml_starts_block_scalar(value: &str) -> bool {
    let val = value.trim();
    if let Some(rest) = val.strip_prefix('|').or_else(|| val.strip_prefix('>')) {
        let header = rest.split('#').next().unwrap_or("").trim();
        header.is_empty()
            || header
                .bytes()
                .all(|b| matches!(b, b'-' | b'+' | b'0'..=b'9'))
    } else {
        false
    }
}

/// Clean-room YAML scanner extracting top-level (indent 0) and 2nd-level keys,
/// ignoring `#` comments and block scalars (`|` / `>`).
pub(crate) fn extract_yaml_symbols(source: &str) -> Vec<SymbolSpan> {
    let lines = LineIndex::new(source);
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    // (indent, key, symbol_index)
    let mut open_stack: Vec<(usize, String, usize)> = Vec::new();
    let mut block_scalar_indent: Option<usize> = None;

    let mut pos = 0usize;
    while pos < source.len() {
        let line_end = source[pos..]
            .find('\n')
            .map_or(source.len(), |off| pos + off);
        let raw_line = &source[pos..line_end];
        let next_pos = (line_end + 1).min(source.len());

        let trimmed_start = raw_line.trim_start();
        if trimmed_start.is_empty() {
            pos = next_pos;
            continue;
        }
        let indent = raw_line.len() - trimmed_start.len();

        // Skip lines inside an active block scalar (| or >)
        if let Some(owner_indent) = block_scalar_indent {
            if indent > owner_indent {
                pos = next_pos;
                continue;
            }
            block_scalar_indent = None;
        }

        if trimmed_start.starts_with('#') {
            pos = next_pos;
            continue;
        }

        // Document separator closes all open symbols
        if indent == 0 && (trimmed_start == "---" || trimmed_start == "...") {
            let close_line = lines.line_of(pos.saturating_sub(1)).max(1);
            while let Some((_, _, idx)) = open_stack.pop() {
                symbols[idx].end_byte = pos.max(symbols[idx].item_start_byte);
                symbols[idx].end_line = close_line.max(symbols[idx].start_line);
            }
            pos = next_pos;
            continue;
        }

        if let Some((key, value)) = parse_yaml_key(trimmed_start) {
            let is_top = indent == 0;
            let is_child = !is_top
                && open_stack
                    .first()
                    .is_some_and(|(top_ind, _, _)| *top_ind == 0)
                && (open_stack.len() == 1 || indent <= open_stack[1].0);

            if is_top || is_child {
                let close_line = lines.line_of(pos.saturating_sub(1)).max(1);
                while let Some((open_ind, _, idx)) = open_stack.last().cloned() {
                    if open_ind >= indent {
                        open_stack.pop();
                        symbols[idx].end_byte = pos.max(symbols[idx].item_start_byte);
                        symbols[idx].end_line = close_line.max(symbols[idx].start_line);
                    } else {
                        break;
                    }
                }

                let parent = if is_child {
                    open_stack.first().map(|(_, p, _)| p.clone())
                } else {
                    None
                };
                let qualified_name = match &parent {
                    Some(p) => format!("{p}::{key}"),
                    None => key.clone(),
                };
                let start_line = lines.line_of(pos);
                let sym_idx = symbols.len();
                symbols.push(SymbolSpan {
                    kind: "key",
                    name: key.clone(),
                    qualified_name,
                    parent,
                    signature: trimmed_start.trim_end().to_string(),
                    is_public: true,
                    attr_start_byte: pos,
                    item_start_byte: pos,
                    end_byte: source.len(),
                    start_line,
                    decl_line: start_line,
                    end_line: lines.line_count(),
                });
                open_stack.push((indent, key, sym_idx));
            }

            if yaml_starts_block_scalar(value) {
                block_scalar_indent = Some(indent);
            }
        }

        pos = next_pos;
    }

    let eof_line = lines.line_count();
    while let Some((_, _, idx)) = open_stack.pop() {
        symbols[idx].end_byte = source.len();
        symbols[idx].end_line = eof_line.max(symbols[idx].start_line);
    }

    symbols
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "localscale_index_test_{name}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn crc32_ieee_matches_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        let longer = b"The quick brown fox jumps over the lazy dog";
        assert_eq!(crc32_ieee(longer), 0x414F_A339);
    }

    #[test]
    fn token_estimator_and_symbol_sha() {
        assert_eq!(estimate_tokens(""), 0);
        assert!(estimate_tokens("a") >= 1);
        assert!(estimate_tokens("abcdefgh") == 2);
        assert!(estimate_tokens("日本語テスト") >= 1);

        let src = "pub fn hello() -> usize { 42 }\n";
        let sym = SymbolSpan {
            kind: "fn",
            name: "hello".into(),
            qualified_name: "hello".into(),
            parent: None,
            signature: "pub fn hello() -> usize".into(),
            is_public: true,
            attr_start_byte: 0,
            item_start_byte: 0,
            end_byte: src.len() - 1,
            start_line: 1,
            decl_line: 1,
            end_line: 1,
        };
        let sha = compute_symbol_sha256(src, &sym);
        assert_eq!(sha.len(), 12);
        assert_eq!(sha, sha256_hex_short(src.trim_end().as_bytes()));
    }

    #[test]
    fn lsi1_roundtrip_crc_corruption_and_incremental_cache() {
        let dir = temp_dir("lsi");
        let root = dir.join("repo");
        let state = dir.join("state");
        fs::create_dir_all(&root).unwrap();

        let go_path = root.join("main.go");
        fs::write(
            &go_path,
            "package main\n\n// Run starts the server.\nfunc Run() {}\n",
        )
        .unwrap();

        let files = vec![("main.go".to_string(), go_path.clone())];
        let snap1 = load_or_refresh_workspace_index(&root, Some(&state), &files);
        assert_eq!(snap1.root, root);
        assert_eq!(snap1.entries.len(), 1);
        assert!(snap1.ident_to_file_indices.contains_key("Run"));

        let lsi_file = lsi_path(&state, &root);
        let bytes = fs::read(&lsi_file).unwrap();
        assert_eq!(&bytes[..4], b"LSI1");

        // Roundtrip decode succeeds
        let decoded = decode_lsi(&bytes).expect("valid LSI1 must decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].rel_path, "main.go");

        // Flip a byte -> CRC-32 corruption MUST fail closed
        let mut corrupted = bytes.clone();
        corrupted[10] ^= 0xFF;
        assert!(decode_lsi(&corrupted).is_none());

        // Incremental cache hit: same mtime & size
        let snap2 = load_or_refresh_workspace_index(&root, Some(&state), &files);
        assert_eq!(snap2.entries[0].sha256_short, snap1.entries[0].sha256_short);
        assert_eq!(snap2.entries[0].mtime_ns, snap1.entries[0].mtime_ns);

        // Truncated file fails closed cleanly
        assert!(decode_lsi(&bytes[..bytes.len() / 2]).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_identifiers_strips_comments_and_strings() {
        let rust_src = r##"
use crate::engine::Engine;

/* outer /* nested ghost_nested() */ still comment ghost_outer() */
fn caller<'a>(s: &'a str) {
    let _raw = r#"raw_ghost()"#;
    let _b = br#"braw_ghost()"#;
    let _c = 'x';
    // line_ghost()
    Engine::run();
    other.run();
    helper();
}
"##;
        let hits = scan_code_identifiers(rust_src, SourceLang::Rust);
        assert!(!hits.contains_key("ghost_nested"));
        assert!(!hits.contains_key("ghost_outer"));
        assert!(!hits.contains_key("raw_ghost"));
        assert!(!hits.contains_key("braw_ghost"));
        assert!(!hits.contains_key("line_ghost"));
        assert!(hits.contains_key("caller"));

        let run_hits = hits.get("run").expect("run hits expected");
        assert!(run_hits.iter().any(|h| {
            h.context == IdentContext::QualifiedPath && h.qualifier.as_deref() == Some("Engine")
        }));
        assert!(run_hits.iter().any(|h| {
            h.context == IdentContext::MethodReceiver && h.qualifier.as_deref() == Some("other")
        }));

        let helper_hits = hits.get("helper").expect("helper hit expected");
        assert!(
            helper_hits
                .iter()
                .any(|h| h.context == IdentContext::DirectCall)
        );

        let eng_hits = hits.get("Engine").expect("Engine hits expected");
        assert!(
            eng_hits
                .iter()
                .any(|h| h.context == IdentContext::ImportOrUse)
        );

        let py_src = "import os\n\"\"\"\nbar()\n\"\"\"\n# baz()\nreal_call()\n";
        let py_hits = scan_code_identifiers(py_src, SourceLang::Python);
        assert!(!py_hits.contains_key("bar"));
        assert!(!py_hits.contains_key("baz"));
        assert!(py_hits.contains_key("real_call"));
        assert!(
            py_hits["os"]
                .iter()
                .any(|h| h.context == IdentContext::ImportOrUse)
        );
    }

    #[test]
    fn extract_go_symbols_handles_methods_types_consts() {
        let src = r#"package srv

// Server handles requests.
type Server struct {
    addr string
}

type Handler interface {
    Handle()
}

const (
    DefaultPort = 8080
    internalTag = "x"
)

func NewServer() *Server {
    return &Server{}
}

// ServeHTTP serves HTTP traffic.
func (s *Server) ServeHTTP(w int) {
    _ = w
}
"#;
        let syms = extract_go_symbols(src);
        let names: Vec<(&str, &str, bool)> = syms
            .iter()
            .map(|s| (s.kind, s.qualified_name.as_str(), s.is_public))
            .collect();
        assert!(names.contains(&("struct", "Server", true)));
        assert!(names.contains(&("interface", "Handler", true)));
        assert!(names.contains(&("const", "DefaultPort", true)));
        assert!(names.contains(&("const", "internalTag", false)));
        assert!(names.contains(&("fn", "NewServer", true)));
        assert!(names.contains(&("method", "Server::ServeHTTP", true)));
    }

    #[test]
    fn extract_markdown_ignores_fences_and_comments() {
        let src = r#"# Architecture
Intro text.

```bash
# not a heading
echo ok
```

<!--
# commented heading
-->

## Security
Details here.

### Tokens
Token notes.

## Storage
Storage notes.
"#;
        let syms = extract_markdown_symbols(src);
        let qnames: Vec<&str> = syms.iter().map(|s| s.qualified_name.as_str()).collect();
        assert_eq!(
            qnames,
            vec![
                "Architecture",
                "Architecture::Security",
                "Architecture::Security::Tokens",
                "Architecture::Storage",
            ]
        );
        // Architecture spans all the way to EOF
        assert_eq!(syms[0].end_byte, src.len());
    }

    #[test]
    fn extract_toml_json_yaml_symbols() {
        let toml_src = r#"name = "demo"
# [ignored.comment]
[package]
version = "0.1.0"
desc = """
[not.a.table]
"""
[[bin]]
path = "src/main.rs"
"#;
        let t_syms = extract_toml_symbols(toml_src);
        let t_names: Vec<(&str, &str)> = t_syms
            .iter()
            .map(|s| (s.kind, s.qualified_name.as_str()))
            .collect();
        assert_eq!(
            t_names,
            vec![
                ("key", "name"),
                ("table", "package"),
                ("array_table", "bin")
            ]
        );

        let json_src = r#"{
  "name": "localscale",
  "scripts": {
    "build": "cargo build",
    "test": "cargo test"
  }
}"#;
        let j_syms = extract_json_symbols(json_src);
        let j_names: Vec<&str> = j_syms.iter().map(|s| s.qualified_name.as_str()).collect();
        assert_eq!(
            j_names,
            vec!["name", "scripts", "scripts::build", "scripts::test"]
        );

        let yaml_src = r#"name: demo
notes: |
  fake_key: should_be_ignored
server:
  host: localhost
  port: 8080
"#;
        let y_syms = extract_yaml_symbols(yaml_src);
        let y_names: Vec<&str> = y_syms.iter().map(|s| s.qualified_name.as_str()).collect();
        assert_eq!(
            y_names,
            vec!["name", "notes", "server", "server::host", "server::port"]
        );
    }

    #[test]
    fn budgeted_repo_map_respects_budget_tiers() {
        let make_entry = |idx: usize, name: &str, idents: Vec<String>| IndexedFileEntry {
            rel_path: format!("src/mod_{idx}.rs"),
            abs_path: PathBuf::from(format!("/repo/src/mod_{idx}.rs")),
            mtime_ns: 1,
            size: 100,
            sha256_short: format!("{idx:012x}"),
            lang: SourceLang::Rust,
            symbols: vec![SymbolSpan {
                kind: "fn",
                name: name.to_string(),
                qualified_name: name.to_string(),
                parent: None,
                signature: format!("pub fn {name}(arg: usize) -> Result<usize, Error>"),
                is_public: true,
                attr_start_byte: 0,
                item_start_byte: 0,
                end_byte: 60,
                start_line: 1,
                decl_line: 1,
                end_line: 10,
            }],
            unique_idents: idents,
        };

        let mut entries = Vec::new();
        for i in 0..12 {
            let mut idents = vec![format!("fn_{i}"), "common_new".to_string()];
            if i > 0 {
                idents.push("core_entry".to_string());
            }
            entries.push(make_entry(
                i,
                if i == 0 { "core_entry" } else { "helper_fn" },
                idents,
            ));
        }

        let inv = build_inverted_index(&entries);
        let snap = WorkspaceIndexSnapshot {
            root: PathBuf::from("/repo"),
            entries,
            ident_to_file_indices: inv,
        };

        // Generous budget fits Tier 1 and ranks core_entry first
        let large = format_budgeted_repo_map(&snap, 2000, None);
        assert!(estimate_tokens(&large) <= 2000);
        assert!(large.starts_with("src/mod_0.rs"));

        // Tight budget forces degradation while strictly honoring budget_tokens
        let tight = format_budgeted_repo_map(&snap, 60, None);
        assert!(!tight.is_empty());
        assert!(estimate_tokens(&tight) <= 60);
    }
}
