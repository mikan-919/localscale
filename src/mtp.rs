#![forbid(unsafe_code)]

//! Clean-room, zero-dependency Epistemic Push-MTP Engine for `localscale`.
//!
//! Provides:
//! - Bi-temporal & quarantine `ValidityOracle` with atomic JSON persistence.
//! - Deterministic subword code tokenizer (`MtpTokenizer`) with comment stripping.
//! - Persistent incremental reversed-context suffix index (`MtpSuffixIndex`, `LSM1` + CRC-32).
//! - `G4` safety gate, override-intent guard, Q16.16 Laplace LCB scoring, and
//!   prefix-cache-safe tail framing.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use crate::crypto::{sha256, sha256_hex_short};
use crate::index::crc32_ieee;
use crate::json::JsonValue;
use crate::symbols::{SourceLang, detect_source_lang, extract_symbols};

const Q16_ONE: u64 = 65_536;
const ALPHA_0_Q16: u64 = 32_768; // 0.5 prior pseudo-count in Q16.16
const MAX_TOKEN_ID: u32 = 0x00FF_FFFF; // u24-compatible limit
const MAX_CONTEXT_TOKENS: usize = 16;
const NGRAM_WINDOWS: [usize; 4] = [6, 4, 3, 2];
const LSM1_MAGIC: &[u8; 4] = b"LSM1";
const LSM1_VERSION: u32 = 1;
const MAX_PERSIST_BYTES: usize = 256 * 1024 * 1024;
const DEFAULT_MAX_CONTINUATION_TOKENS: usize = 48;

/// Default minimum Q16.16 Laplace lower confidence bound required to push (`~0.70`).
pub(crate) const DEFAULT_MIN_PUSH_LCB_Q16: u32 = 45_875;

/// Initial repellent pheromone deposit in Q16.16 (`1.5`).
const DELTA_ANTI_ETA_Q16: u32 = 98_304;
/// Maximum capped repellent pheromone in Q16.16 (`8.0`).
const MAX_ANTI_ETA_Q16: u32 = 524_288;
/// Minimum active repellent threshold in Q16.16 (`0.125`).
const MIN_ACTIVE_ANTI_ETA_Q16: u32 = 8_192;
/// Maximum number of retained quarantined code patterns per workspace.
const MAX_QUARANTINED_PATTERNS: usize = 256;
/// Multiplicative decay factor per verified epoch (`floor(0.90 * 65536)`).
const ANTI_ETA_DECAY_NUM_Q16: u64 = 58_982;
/// Maximum epoch delta before unconditional evaporation.
const MAX_DECAY_EPOCHS: u64 = 64;
/// Maximum length of stored skeleton preview in ASCII bytes.
const MAX_SKELETON_PREVIEW_LEN: usize = 96;
/// Minimum normalized token count for a clause to be eligible for quarantine.
const MIN_PATTERN_TOKENS: usize = 5;
/// `log2(e)` in Q32.32 fixed-point (`1.4426950408889634 * 2^32`).
const LOG2E_Q32: u128 = 6_196_328_019;
/// `ln(2)` in Q32.32 fixed-point (`0.6931471805599453 * 2^32`).
const LN2_Q32: u128 = 2_977_044_472;

#[cfg(test)]
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// 1. Bi-Temporal & Quarantine ValidityOracle
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerificationTier {
    Quarantined,
    Neutral,
    Verified,
}

impl VerificationTier {
    fn as_str(self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::Neutral => "neutral",
            Self::Verified => "verified",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "verified" => Self::Verified,
            "quarantined" => Self::Quarantined,
            _ => Self::Neutral,
        }
    }
}

#[derive(Clone, Debug)]
struct OracleSpanRecord {
    rel_path: String,
    symbol: Option<String>,
    tier: VerificationTier,
    valid_from_epoch: u64,
    invalid_at_epoch: Option<u64>,
    quarantine_hits: u32,
    identifiers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QuarantinedPatternRecord {
    pattern_hash: u64,
    skeleton: String,
    anti_eta_q16: u32,
    hits: u32,
    last_epoch: u64,
    rel_path: String,
    symbol: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuarantinedPatternInfo {
    pub(crate) pattern_hash_hex: String,
    pub(crate) skeleton: String,
    pub(crate) hits: u32,
    pub(crate) effective_anti_eta_q16: u32,
    pub(crate) rel_path: String,
    pub(crate) symbol: Option<String>,
}

#[derive(Default)]
struct OracleWorkspaceState {
    loaded_from_disk: bool,
    epoch: u64,
    records: Vec<OracleSpanRecord>,
    superseded_identifiers: HashSet<String>,
    quarantined_identifiers: HashSet<String>,
    quarantined_patterns: Vec<QuarantinedPatternRecord>,
}

fn oracle_registry() -> &'static Mutex<HashMap<PathBuf, OracleWorkspaceState>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, OracleWorkspaceState>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn canonicalize_root(workspace_root: &Path) -> PathBuf {
    fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf())
}

fn root_hash_hex(canon_root: &Path) -> String {
    sha256_hex_short(canon_root.to_string_lossy().as_bytes())
}

fn oracle_state_path(canon_root: &Path, state_dir: &Path) -> PathBuf {
    state_dir.join(format!("mtp_oracle_{}.json", root_hash_hex(canon_root)))
}

fn index_state_path(canon_root: &Path, state_dir: &Path) -> PathBuf {
    state_dir.join(format!("mtp_suffix_{}.lsm1", root_hash_hex(canon_root)))
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::config::atomic_write_private_file(path, bytes).map_err(std::io::Error::other)
}

fn load_oracle_from_disk(canon_root: &Path, state_dir: &Path) -> Option<OracleWorkspaceState> {
    let path = oracle_state_path(canon_root, state_dir);
    let text = fs::read_to_string(path).ok()?;
    let root = JsonValue::parse(&text).ok()?;
    let epoch = root.get("epoch").and_then(JsonValue::as_u64).unwrap_or(0);

    let mut records = Vec::new();
    if let Some(JsonValue::Array(arr)) = root.get("records") {
        for item in arr {
            let Some(rel_path) = item.get("rel_path").and_then(JsonValue::as_str) else {
                continue;
            };
            let symbol = item
                .get("symbol")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned);
            let tier = item
                .get("tier")
                .and_then(JsonValue::as_str)
                .map(VerificationTier::from_str)
                .unwrap_or(VerificationTier::Neutral);
            let valid_from_epoch = item
                .get("valid_from_epoch")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let invalid_at_epoch = item.get("invalid_at_epoch").and_then(JsonValue::as_u64);
            let quarantine_hits = item
                .get("quarantine_hits")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            let mut identifiers = Vec::new();
            if let Some(JsonValue::Array(ids)) = item.get("identifiers") {
                for idv in ids {
                    if let Some(s) = idv.as_str() {
                        identifiers.push(s.to_owned());
                    }
                }
            }
            records.push(OracleSpanRecord {
                rel_path: rel_path.to_owned(),
                symbol,
                tier,
                valid_from_epoch,
                invalid_at_epoch,
                quarantine_hits,
                identifiers,
            });
        }
    }

    let mut superseded_identifiers = HashSet::new();
    if let Some(JsonValue::Array(arr)) = root.get("superseded_identifiers") {
        for idv in arr {
            if let Some(s) = idv.as_str() {
                superseded_identifiers.insert(s.to_owned());
            }
        }
    }

    let mut quarantined_identifiers = HashSet::new();
    if let Some(JsonValue::Array(arr)) = root.get("quarantined_identifiers") {
        for idv in arr {
            if let Some(s) = idv.as_str() {
                quarantined_identifiers.insert(s.to_owned());
            }
        }
    }

    let quarantined_patterns = deserialize_quarantined_patterns(root.get("quarantined_patterns"));

    Some(OracleWorkspaceState {
        loaded_from_disk: true,
        epoch,
        records,
        superseded_identifiers,
        quarantined_identifiers,
        quarantined_patterns,
    })
}

fn save_oracle_to_disk(canon_root: &Path, state_dir: &Path, state: &OracleWorkspaceState) {
    let mut rec_values = Vec::with_capacity(state.records.len());
    for rec in &state.records {
        let sym_val = match rec.symbol.as_deref() {
            Some(s) => JsonValue::str(s),
            None => JsonValue::Null,
        };
        let invalid_val = match rec.invalid_at_epoch {
            Some(e) => JsonValue::int(e.min(i64::MAX as u64) as i64),
            None => JsonValue::Null,
        };
        let ids_val = JsonValue::Array(rec.identifiers.iter().map(|s| JsonValue::str(s)).collect());
        rec_values.push(JsonValue::object(vec![
            ("rel_path", JsonValue::str(&rec.rel_path)),
            ("symbol", sym_val),
            ("tier", JsonValue::str(rec.tier.as_str())),
            (
                "valid_from_epoch",
                JsonValue::int(rec.valid_from_epoch.min(i64::MAX as u64) as i64),
            ),
            ("invalid_at_epoch", invalid_val),
            (
                "quarantine_hits",
                JsonValue::int(i64::from(rec.quarantine_hits)),
            ),
            ("identifiers", ids_val),
        ]));
    }

    let mut sup_sorted: Vec<&String> = state.superseded_identifiers.iter().collect();
    sup_sorted.sort();
    let mut quar_sorted: Vec<&String> = state.quarantined_identifiers.iter().collect();
    quar_sorted.sort();

    let doc = JsonValue::object(vec![
        ("version", JsonValue::int(1)),
        (
            "epoch",
            JsonValue::int(state.epoch.min(i64::MAX as u64) as i64),
        ),
        ("records", JsonValue::Array(rec_values)),
        (
            "superseded_identifiers",
            JsonValue::Array(sup_sorted.into_iter().map(|s| JsonValue::str(s)).collect()),
        ),
        (
            "quarantined_identifiers",
            JsonValue::Array(quar_sorted.into_iter().map(|s| JsonValue::str(s)).collect()),
        ),
        (
            "quarantined_patterns",
            serialize_quarantined_patterns(&state.quarantined_patterns),
        ),
    ]);

    let path = oracle_state_path(canon_root, state_dir);
    let _ = atomic_write_bytes(&path, doc.to_json_string().as_bytes());
}

fn ensure_oracle_loaded<'a>(
    guard: &'a mut HashMap<PathBuf, OracleWorkspaceState>,
    canon_root: &Path,
    state_dir: Option<&Path>,
) -> &'a mut OracleWorkspaceState {
    let entry = guard.entry(canon_root.to_path_buf()).or_default();
    if !entry.loaded_from_disk {
        if let Some(dir) = state_dir
            && let Some(loaded) = load_oracle_from_disk(canon_root, dir)
        {
            *entry = loaded;
        } else {
            entry.loaded_from_disk = true;
        }
    }
    entry
}

fn normalize_identifiers(ids: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for id in ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_owned());
        }
    }
    set.into_iter().collect()
}

pub(crate) fn record_verified_commit(
    workspace_root: &Path,
    state_dir: Option<&Path>,
    rel_path: &str,
    symbol: Option<&str>,
    new_identifiers: &[String],
) {
    let canon_root = canonicalize_root(workspace_root);
    let norm_new = normalize_identifiers(new_identifiers);
    let new_set: HashSet<&str> = norm_new.iter().map(String::as_str).collect();

    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);

    state.epoch = state.epoch.saturating_add(1);
    let epoch = state.epoch;

    for rec in &mut state.records {
        if rec.invalid_at_epoch.is_none()
            && rec.rel_path == rel_path
            && rec.symbol.as_deref() == symbol
        {
            rec.invalid_at_epoch = Some(epoch);
            for old_id in &rec.identifiers {
                if !new_set.contains(old_id.as_str()) {
                    state.superseded_identifiers.insert(old_id.clone());
                }
            }
        }
    }

    for id in &norm_new {
        state.quarantined_identifiers.remove(id);
        state.superseded_identifiers.remove(id);
    }

    state.records.push(OracleSpanRecord {
        rel_path: rel_path.to_owned(),
        symbol: symbol.map(ToOwned::to_owned),
        tier: VerificationTier::Verified,
        valid_from_epoch: epoch,
        invalid_at_epoch: None,
        quarantine_hits: 0,
        identifiers: norm_new,
    });

    if let Some(dir) = state_dir {
        save_oracle_to_disk(&canon_root, dir, state);
    }
}

pub(crate) fn record_quarantined_span(
    workspace_root: &Path,
    state_dir: Option<&Path>,
    rel_path: &str,
    symbol: Option<&str>,
    suspect_identifiers: &[String],
) {
    let canon_root = canonicalize_root(workspace_root);
    let norm_suspect = normalize_identifiers(suspect_identifiers);

    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);

    for id in &norm_suspect {
        state.quarantined_identifiers.insert(id.clone());
    }

    if let Some(rec) = state.records.iter_mut().rev().find(|r| {
        r.invalid_at_epoch.is_none() && r.rel_path == rel_path && r.symbol.as_deref() == symbol
    }) {
        rec.tier = VerificationTier::Quarantined;
        rec.quarantine_hits = rec.quarantine_hits.saturating_add(1);
        let mut merged: BTreeSet<String> = rec.identifiers.iter().cloned().collect();
        for id in norm_suspect {
            merged.insert(id);
        }
        rec.identifiers = merged.into_iter().collect();
    } else {
        state.records.push(OracleSpanRecord {
            rel_path: rel_path.to_owned(),
            symbol: symbol.map(ToOwned::to_owned),
            tier: VerificationTier::Quarantined,
            valid_from_epoch: state.epoch,
            invalid_at_epoch: None,
            quarantine_hits: 1,
            identifiers: norm_suspect,
        });
    }

    if let Some(dir) = state_dir {
        save_oracle_to_disk(&canon_root, dir, state);
    }
}

pub(crate) fn current_oracle_epoch(workspace_root: &Path, state_dir: Option<&Path>) -> u64 {
    let canon_root = canonicalize_root(workspace_root);
    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);
    state.epoch
}

pub(crate) fn active_forbidden_identifiers(
    workspace_root: &Path,
    state_dir: Option<&Path>,
    active_valid_identifiers: &HashSet<String>,
) -> Vec<String> {
    let canon_root = canonicalize_root(workspace_root);
    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);

    let mut forbidden = BTreeSet::new();
    for id in &state.superseded_identifiers {
        if !active_valid_identifiers.contains(id) {
            forbidden.insert(id.clone());
        }
    }
    for id in &state.quarantined_identifiers {
        if !active_valid_identifiers.contains(id) {
            forbidden.insert(id.clone());
        }
    }
    for rec in &state.records {
        if rec.tier == VerificationTier::Quarantined || rec.invalid_at_epoch.is_some() {
            for id in &rec.identifiers {
                if !active_valid_identifiers.contains(id) {
                    forbidden.insert(id.clone());
                }
            }
        }
    }

    forbidden.into_iter().collect()
}

#[derive(Clone, Debug)]
pub(crate) struct QuarantinedSpanInfo {
    pub(crate) rel_path: String,
    pub(crate) symbol: Option<String>,
    pub(crate) quarantine_hits: u32,
}

pub(crate) fn active_quarantined_spans(
    workspace_root: &Path,
    state_dir: Option<&Path>,
) -> Vec<QuarantinedSpanInfo> {
    let canon_root = canonicalize_root(workspace_root);
    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);
    let mut latest_by_key: HashMap<(String, Option<String>), &OracleSpanRecord> = HashMap::new();
    for rec in &state.records {
        if rec.invalid_at_epoch.is_none() {
            latest_by_key.insert((rec.rel_path.clone(), rec.symbol.clone()), rec);
        }
    }
    let mut out: Vec<QuarantinedSpanInfo> = latest_by_key
        .into_values()
        .filter(|r| r.tier == VerificationTier::Quarantined)
        .map(|r| QuarantinedSpanInfo {
            rel_path: r.rel_path.clone(),
            symbol: r.symbol.clone(),
            quarantine_hits: r.quarantine_hits,
        })
        .collect();
    out.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    out
}

fn is_preserved_token(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "return"
            | "break"
            | "continue"
            | "let"
            | "mut"
            | "const"
            | "static"
            | "unsafe"
            | "await"
            | "async"
            | "try"
            | "catch"
            | "throw"
            | "raise"
            | "def"
            | "fn"
            | "pub"
            | "impl"
            | "as"
            | "in"
            | "true"
            | "false"
            | "None"
            | "Some"
            | "Ok"
            | "Err"
            | "null"
            | "undefined"
            | "unwrap"
            | "expect"
            | "unreachable"
            | "todo"
            | "transmute"
            | "get_unchecked"
            | "set_len"
            | "from_raw_parts"
            | "panic"
    )
}

fn is_complexity_delimiter_or_op(tok: &str) -> bool {
    matches!(
        tok,
        "[" | "(" | "+" | "-" | "*" | "/" | "%" | "<<" | ">>" | "==" | "!=" | "<" | ">" | "?" | "!"
    )
}

fn is_pattern_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_pattern_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn rust_char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 2 >= len || bytes[start] != b'\'' {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        let mut j = start + 2;
        while j < len && j < start + 12 && bytes[j] != b'\n' {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        None
    } else if bytes[start + 2] == b'\'' {
        Some(start + 3)
    } else {
        None
    }
}

fn tokenize_code_clauses(code: &str, lang: SourceLang) -> Vec<Vec<String>> {
    let bytes = code.as_bytes();
    let len = bytes.len();
    let hash_comments = is_hash_comment_lang(lang);
    let is_rust = matches!(lang, SourceLang::Rust);
    let mut clauses: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut i = 0;

    let flush_clause = |clauses: &mut Vec<Vec<String>>, current: &mut Vec<String>| {
        if !current.is_empty() {
            clauses.push(std::mem::take(current));
        }
    };

    while i < len {
        let b = bytes[i];
        if b == b';' || b == b'{' || b == b'}' || (lang == SourceLang::Python && b == b'\n') {
            flush_clause(&mut clauses, &mut current);
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if hash_comments && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !hash_comments && b == b'/' && i + 1 < len {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                let mut depth = 1usize;
                while i < len && depth > 0 {
                    if is_rust && bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
        }
        if is_rust && (b == b'r' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'r')) {
            let mut j = if b == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                let mut closed = false;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut matched_hashes = 0usize;
                        while matched_hashes < hashes
                            && j + 1 + matched_hashes < len
                            && bytes[j + 1 + matched_hashes] == b'#'
                        {
                            matched_hashes += 1;
                        }
                        if matched_hashes == hashes {
                            j += 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    j += 1;
                }
                current.push("$str".to_owned());
                i = if closed { j } else { len };
                continue;
            }
        }
        if b == b'"' || (is_rust && b == b'b' && i + 1 < len && bytes[i + 1] == b'"') {
            i = if b == b'b' { i + 2 } else { i + 1 };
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
            current.push("$str".to_owned());
            continue;
        }
        if b == b'\'' {
            if is_rust {
                if let Some(end) = rust_char_literal_end(bytes, i) {
                    current.push("$str".to_owned());
                    i = end;
                    continue;
                }
                current.push("'".to_owned());
                i += 1;
                continue;
            }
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
            current.push("$str".to_owned());
            continue;
        }
        if b.is_ascii_digit() {
            if b == b'0'
                && i + 1 < len
                && matches!(bytes[i + 1], b'x' | b'X' | b'b' | b'B' | b'o' | b'O')
            {
                i += 2;
                while i < len && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
                if i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                        i += 1;
                    }
                }
                if i < len && matches!(bytes[i], b'e' | b'E') {
                    let mut exp = i + 1;
                    if exp < len && matches!(bytes[exp], b'+' | b'-') {
                        exp += 1;
                    }
                    if exp < len && bytes[exp].is_ascii_digit() {
                        i = exp;
                        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                            i += 1;
                        }
                    }
                }
            }
            if i < len && is_pattern_ident_start(bytes[i]) {
                while i < len && is_pattern_ident_cont(bytes[i]) {
                    i += 1;
                }
            }
            current.push("$num".to_owned());
            continue;
        }
        if is_pattern_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_pattern_ident_cont(bytes[i]) {
                i += 1;
            }
            let ident = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
            current.push(ident.to_owned());
            continue;
        }
        if b == b'(' && i + 1 < len && bytes[i + 1] == b')' {
            current.push("()".to_owned());
            i += 2;
            continue;
        }
        if i + 1 < len {
            let op = match &bytes[i..i + 2] {
                b"==" => Some("=="),
                b"!=" => Some("!="),
                b"<=" => Some("<="),
                b">=" => Some(">="),
                b"=>" => Some("=>"),
                b"->" => Some("->"),
                b"<<" => Some("<<"),
                b">>" => Some(">>"),
                b"&&" => Some("&&"),
                b"||" => Some("||"),
                b"::" => Some("::"),
                b"+=" => Some("+="),
                b"-=" => Some("-="),
                b"*=" => Some("*="),
                b"/=" => Some("/="),
                b"%=" => Some("%="),
                _ => None,
            };
            if let Some(tok) = op {
                current.push(tok.to_owned());
                i += 2;
                continue;
            }
        }
        if b.is_ascii_graphic() {
            current.push((b as char).to_string());
        }
        i += 1;
    }

    flush_clause(&mut clauses, &mut current);
    clauses
}

fn normalize_clause_tokens(tokens: &[String]) -> Option<(u64, String)> {
    if tokens.len() < MIN_PATTERN_TOKENS || !tokens.iter().any(|t| is_complexity_delimiter_or_op(t))
    {
        return None;
    }

    let mut id_map: Vec<&str> = Vec::new();
    let mut normalized: Vec<String> = Vec::with_capacity(tokens.len());

    for tok in tokens {
        let first = tok.as_bytes().first().copied().unwrap_or(0);
        if tok == "$str"
            || tok == "$num"
            || !is_pattern_ident_start(first)
            || is_preserved_token(tok)
        {
            normalized.push(tok.clone());
        } else {
            let slot = if let Some(pos) = id_map.iter().position(|&seen| seen == tok.as_str()) {
                pos
            } else {
                let pos = id_map.len();
                id_map.push(tok.as_str());
                pos
            };
            normalized.push(format!("$id{slot}"));
        }
    }

    let skeleton = normalized.join(" ");
    let digest = sha256(skeleton.as_bytes());
    let hash = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);

    let preview = if skeleton.len() > MAX_SKELETON_PREVIEW_LEN {
        let mut end = MAX_SKELETON_PREVIEW_LEN;
        while end > 0 && !skeleton.is_char_boundary(end) {
            end -= 1;
        }
        skeleton[..end].to_owned()
    } else {
        skeleton
    };

    Some((hash, preview))
}

pub(crate) fn extract_normalized_code_patterns(code: &str, lang: SourceLang) -> Vec<(u64, String)> {
    let clauses = tokenize_code_clauses(code, lang);
    let mut seen: HashSet<u64> = HashSet::new();
    let mut out: Vec<(u64, String)> = Vec::new();

    for tokens in &clauses {
        if let Some((h, skel)) = normalize_clause_tokens(tokens)
            && seen.insert(h)
        {
            out.push((h, skel));
        }
        if let Some(eq_idx) = tokens.iter().position(|t| t == "=")
            && eq_idx + 1 < tokens.len()
            && let Some((h, skel)) = normalize_clause_tokens(&tokens[eq_idx + 1..])
            && seen.insert(h)
        {
            out.push((h, skel));
        }
    }

    out
}

pub(crate) fn exp_neg_q16(eta_q16: u32) -> u32 {
    if eta_q16 == 0 {
        return Q16_ONE as u32;
    }
    let t_q16 = (u128::from(eta_q16) * LOG2E_Q32) >> 32;
    let k = t_q16 >> 16;
    if k >= 16 {
        return 1;
    }
    let frac_q16 = t_q16 & 0xFFFF;
    let u_q24 = ((frac_q16 * LN2_Q32) >> 24) as u64;
    let one_q24: u64 = 1 << 24;

    let term1 = u_q24;
    let term2 = ((u128::from(term1) * u128::from(u_q24)) >> 24) as u64 / 2;
    let term3 = ((u128::from(term2) * u128::from(u_q24)) >> 24) as u64 / 3;
    let term4 = ((u128::from(term3) * u128::from(u_q24)) >> 24) as u64 / 4;
    let term5 = ((u128::from(term4) * u128::from(u_q24)) >> 24) as u64 / 5;
    let term6 = ((u128::from(term5) * u128::from(u_q24)) >> 24) as u64 / 6;

    let pos = one_q24 + term2 + term4 + term6;
    let neg = term1 + term3 + term5;
    let exp_frac_q16 = (pos.saturating_sub(neg) + (1 << 7)) >> 8;
    (exp_frac_q16 >> (k as u32)).clamp(1, Q16_ONE) as u32
}

fn effective_anti_eta_q16(rec: &QuarantinedPatternRecord, current_epoch: u64) -> u32 {
    let dt = current_epoch.saturating_sub(rec.last_epoch);
    if dt > MAX_DECAY_EPOCHS {
        return 0;
    }
    let mut eta = u64::from(rec.anti_eta_q16);
    for _ in 0..dt {
        eta = (eta * ANTI_ETA_DECAY_NUM_Q16) >> 16;
        if eta < u64::from(MIN_ACTIVE_ANTI_ETA_Q16) {
            return 0;
        }
    }
    if eta < u64::from(MIN_ACTIVE_ANTI_ETA_Q16) {
        0
    } else {
        eta.min(u64::from(u32::MAX)) as u32
    }
}

fn apply_pattern_repellent_weight(
    state: &OracleWorkspaceState,
    candidate_text: &str,
    lang: SourceLang,
    raw_weight_q16: u64,
) -> u64 {
    if state.quarantined_patterns.is_empty() || raw_weight_q16 == 0 {
        return raw_weight_q16;
    }
    let patterns = extract_normalized_code_patterns(candidate_text, lang);
    if patterns.is_empty() {
        return raw_weight_q16;
    }
    let mut max_anti_eta = 0u32;
    for (hash, _) in patterns {
        if let Some(rec) = state
            .quarantined_patterns
            .iter()
            .find(|r| r.pattern_hash == hash)
        {
            let eff = effective_anti_eta_q16(rec, state.epoch);
            if eff > max_anti_eta {
                max_anti_eta = eff;
            }
        }
    }
    if max_anti_eta == 0 {
        return raw_weight_q16;
    }
    let decay_q16 = u64::from(exp_neg_q16(max_anti_eta));
    ((u128::from(raw_weight_q16) * u128::from(decay_q16)) >> 16) as u64
}

fn apply_quarantined_patterns(
    state: &mut OracleWorkspaceState,
    rel_path: &str,
    symbol: Option<&str>,
    code: &str,
    lang: SourceLang,
) {
    let patterns = extract_normalized_code_patterns(code, lang);
    if patterns.is_empty() {
        return;
    }
    let current_epoch = state.epoch;
    for (hash, skeleton) in patterns {
        if let Some(rec) = state
            .quarantined_patterns
            .iter_mut()
            .find(|r| r.pattern_hash == hash)
        {
            let base = effective_anti_eta_q16(rec, current_epoch);
            rec.anti_eta_q16 = base
                .saturating_add(DELTA_ANTI_ETA_Q16)
                .min(MAX_ANTI_ETA_Q16);
            rec.hits = rec.hits.saturating_add(1);
            rec.last_epoch = current_epoch;
            rec.rel_path = rel_path.to_owned();
            if symbol.is_some() {
                rec.symbol = symbol.map(ToOwned::to_owned);
            }
            if !skeleton.is_empty() {
                rec.skeleton = skeleton;
            }
        } else {
            state.quarantined_patterns.push(QuarantinedPatternRecord {
                pattern_hash: hash,
                skeleton,
                anti_eta_q16: DELTA_ANTI_ETA_Q16,
                hits: 1,
                last_epoch: current_epoch,
                rel_path: rel_path.to_owned(),
                symbol: symbol.map(ToOwned::to_owned),
            });
        }
    }

    while state.quarantined_patterns.len() > MAX_QUARANTINED_PATTERNS {
        if let Some((evict_idx, _)) =
            state
                .quarantined_patterns
                .iter()
                .enumerate()
                .min_by_key(|(_, rec)| {
                    (
                        effective_anti_eta_q16(rec, current_epoch),
                        rec.last_epoch,
                        rec.hits,
                    )
                })
        {
            state.quarantined_patterns.swap_remove(evict_idx);
        } else {
            break;
        }
    }
}

fn apply_rehabilitate_patterns(state: &mut OracleWorkspaceState, code: &str, lang: SourceLang) {
    let patterns = extract_normalized_code_patterns(code, lang);
    if patterns.is_empty() || state.quarantined_patterns.is_empty() {
        return;
    }
    let hashes: HashSet<u64> = patterns.into_iter().map(|(h, _)| h).collect();
    let current_epoch = state.epoch;
    state.quarantined_patterns.retain_mut(|rec| {
        if hashes.contains(&rec.pattern_hash) {
            let eff = effective_anti_eta_q16(rec, current_epoch) / 2;
            if eff < MIN_ACTIVE_ANTI_ETA_Q16 {
                return false;
            }
            rec.anti_eta_q16 = eff;
            rec.last_epoch = current_epoch;
            true
        } else {
            effective_anti_eta_q16(rec, current_epoch) >= MIN_ACTIVE_ANTI_ETA_Q16
        }
    });
}

fn collect_active_quarantined_patterns(
    state: &OracleWorkspaceState,
) -> Vec<QuarantinedPatternInfo> {
    let mut active: Vec<QuarantinedPatternInfo> = state
        .quarantined_patterns
        .iter()
        .filter_map(|rec| {
            let eff = effective_anti_eta_q16(rec, state.epoch);
            if eff < MIN_ACTIVE_ANTI_ETA_Q16 {
                return None;
            }
            Some(QuarantinedPatternInfo {
                pattern_hash_hex: format!("{:016x}", rec.pattern_hash),
                skeleton: rec.skeleton.clone(),
                hits: rec.hits,
                effective_anti_eta_q16: eff,
                rel_path: rec.rel_path.clone(),
                symbol: rec.symbol.clone(),
            })
        })
        .collect();
    active.sort_by(|a, b| {
        b.effective_anti_eta_q16
            .cmp(&a.effective_anti_eta_q16)
            .then_with(|| b.hits.cmp(&a.hits))
            .then_with(|| a.pattern_hash_hex.cmp(&b.pattern_hash_hex))
    });
    active
}

fn serialize_quarantined_patterns(patterns: &[QuarantinedPatternRecord]) -> JsonValue {
    let items = patterns
        .iter()
        .map(|rec| {
            let sym_val = match rec.symbol.as_deref() {
                Some(s) => JsonValue::str(s),
                None => JsonValue::Null,
            };
            JsonValue::object(vec![
                (
                    "pattern_hash",
                    JsonValue::String(format!("{:016x}", rec.pattern_hash)),
                ),
                ("skeleton", JsonValue::str(&rec.skeleton)),
                ("anti_eta_q16", JsonValue::int(i64::from(rec.anti_eta_q16))),
                ("hits", JsonValue::int(i64::from(rec.hits))),
                (
                    "last_epoch",
                    JsonValue::int(rec.last_epoch.min(i64::MAX as u64) as i64),
                ),
                ("rel_path", JsonValue::str(&rec.rel_path)),
                ("symbol", sym_val),
            ])
        })
        .collect();
    JsonValue::Array(items)
}

fn deserialize_quarantined_patterns(val: Option<&JsonValue>) -> Vec<QuarantinedPatternRecord> {
    let Some(JsonValue::Array(arr)) = val else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(hash_hex) = item.get("pattern_hash").and_then(JsonValue::as_str) else {
            continue;
        };
        let Ok(pattern_hash) = u64::from_str_radix(hash_hex, 16) else {
            continue;
        };
        let skeleton = item
            .get("skeleton")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let anti_eta_q16 = item
            .get("anti_eta_q16")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            .min(u64::from(MAX_ANTI_ETA_Q16)) as u32;
        let hits = item
            .get("hits")
            .and_then(JsonValue::as_u64)
            .unwrap_or(1)
            .min(u64::from(u32::MAX)) as u32;
        let last_epoch = item
            .get("last_epoch")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let rel_path = item
            .get("rel_path")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let symbol = item
            .get("symbol")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        out.push(QuarantinedPatternRecord {
            pattern_hash,
            skeleton,
            anti_eta_q16,
            hits,
            last_epoch,
            rel_path,
            symbol,
        });
    }
    out
}

pub(crate) fn record_quarantined_code_patterns(
    workspace_root: &Path,
    state_dir: Option<&Path>,
    rel_path: &str,
    symbol: Option<&str>,
    code: &str,
    lang: SourceLang,
) {
    let canon_root = canonicalize_root(workspace_root);
    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);
    apply_quarantined_patterns(state, rel_path, symbol, code, lang);
    if let Some(dir) = state_dir {
        save_oracle_to_disk(&canon_root, dir, state);
    }
}

pub(crate) fn rehabilitate_verified_code_patterns(
    workspace_root: &Path,
    state_dir: Option<&Path>,
    code: &str,
    lang: SourceLang,
) {
    let canon_root = canonicalize_root(workspace_root);
    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);
    apply_rehabilitate_patterns(state, code, lang);
    if let Some(dir) = state_dir {
        save_oracle_to_disk(&canon_root, dir, state);
    }
}

pub(crate) fn active_quarantined_patterns(
    workspace_root: &Path,
    state_dir: Option<&Path>,
) -> Vec<QuarantinedPatternInfo> {
    let canon_root = canonicalize_root(workspace_root);
    let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);
    collect_active_quarantined_patterns(state)
}

fn oracle_span_status(
    state: &OracleWorkspaceState,
    rel_path: &str,
    symbol: Option<&str>,
) -> (VerificationTier, u32, bool) {
    if let Some(active) = state.records.iter().rev().find(|r| {
        r.invalid_at_epoch.is_none() && r.rel_path == rel_path && r.symbol.as_deref() == symbol
    }) {
        return (active.tier, active.quarantine_hits, false);
    }
    if let Some(superseded) = state.records.iter().rev().find(|r| {
        r.invalid_at_epoch.is_some() && r.rel_path == rel_path && r.symbol.as_deref() == symbol
    }) {
        return (superseded.tier, superseded.quarantine_hits, true);
    }
    (VerificationTier::Neutral, 0, false)
}

// ============================================================================
// 2. Deterministic Subword Code Tokenizer
// ============================================================================

#[derive(Clone, Debug)]
pub(crate) struct MtpTokenizer {
    vocab: Vec<String>,
    piece_to_id: HashMap<String, u32>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl MtpTokenizer {
    fn from_vocab(vocab: Vec<String>) -> Self {
        let mut piece_to_id = HashMap::with_capacity(vocab.len());
        for (idx, piece) in vocab.iter().enumerate() {
            if idx as u32 <= MAX_TOKEN_ID {
                piece_to_id.insert(piece.clone(), idx as u32);
            }
        }
        Self { vocab, piece_to_id }
    }

    pub(crate) fn vocab_len(&self) -> usize {
        self.vocab.len()
    }

    pub(crate) fn piece_id_map(&self) -> HashMap<String, u32> {
        self.piece_to_id.clone()
    }

    pub(crate) fn token_piece(&self, id: u32) -> Option<&str> {
        self.vocab.get(id as usize).map(String::as_str)
    }

    pub(crate) fn find_token_id(&self, piece: &str) -> Option<u32> {
        self.piece_to_id.get(piece).copied()
    }

    pub(crate) fn encode(&self, text: &str) -> Vec<u32> {
        let pieces = tokenize_pieces(text, SourceLang::Rust);
        let mut out = Vec::with_capacity(pieces.len());
        for p in pieces {
            if let Some(&id) = self.piece_to_id.get(&p) {
                out.push(id);
            }
        }
        out
    }

    pub(crate) fn decode_tokens(&self, ids: &[u32]) -> String {
        let mut out = String::new();
        for &id in ids {
            if let Some(piece) = self.token_piece(id) {
                out.push_str(piece);
            }
        }
        out
    }
}

struct MtpVocabBuilder {
    vocab: Vec<String>,
    piece_to_id: HashMap<String, u32>,
}

impl MtpVocabBuilder {
    fn new() -> Self {
        Self {
            vocab: Vec::new(),
            piece_to_id: HashMap::new(),
        }
    }

    fn intern(&mut self, piece: &str) -> Option<u32> {
        if let Some(&id) = self.piece_to_id.get(piece) {
            return Some(id);
        }
        let id = u32::try_from(self.vocab.len()).ok()?;
        if id > MAX_TOKEN_ID {
            return None;
        }
        self.vocab.push(piece.to_owned());
        self.piece_to_id.insert(piece.to_owned(), id);
        Some(id)
    }

    fn finish(self) -> MtpTokenizer {
        MtpTokenizer {
            vocab: self.vocab,
            piece_to_id: self.piece_to_id,
        }
    }
}

fn is_hash_comment_lang(lang: SourceLang) -> bool {
    matches!(
        lang,
        SourceLang::Python | SourceLang::Toml | SourceLang::Yaml
    )
}

fn is_c_comment_lang(lang: SourceLang) -> bool {
    !is_hash_comment_lang(lang)
}

fn strip_comments(text: &str, lang: SourceLang) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let hash_comments = is_hash_comment_lang(lang);
    let c_comments = is_c_comment_lang(lang);

    while i < len {
        let b = bytes[i];

        if b == b'"' {
            out.push('"');
            i += 1;
            while i < len {
                let sb = bytes[i];
                if sb == b'\\' && i + 1 < len {
                    let s = &text[i..];
                    let ch = s.chars().next().unwrap_or('\\');
                    out.push(ch);
                    i += ch.len_utf8();
                    if i < len {
                        let next_ch = text[i..].chars().next().unwrap_or(' ');
                        out.push(next_ch);
                        i += next_ch.len_utf8();
                    }
                    continue;
                }
                let ch = text[i..].chars().next().unwrap_or('"');
                out.push(ch);
                i += ch.len_utf8();
                if ch == '"' {
                    break;
                }
            }
            continue;
        }

        if hash_comments && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }

        if c_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }

        if c_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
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
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }

        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_ws_piece(piece: &str) -> bool {
    !piece.is_empty() && piece.chars().all(char::is_whitespace)
}

pub(crate) fn split_identifier_subwords(ident: &str, out: &mut Vec<String>) {
    let bytes = ident.as_bytes();
    let len = bytes.len();
    let mut start = 0usize;
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b'_' {
            i += 1;
            out.push(ident[start..i].to_owned());
            start = i;
            continue;
        }
        if i > start && b.is_ascii_uppercase() {
            let prev = bytes[i - 1];
            let next_is_lower = bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase);
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower)
            {
                out.push(ident[start..i].to_owned());
                start = i;
            }
        }
        i += 1;
    }

    if start < len {
        out.push(ident[start..len].to_owned());
    }
}

pub(crate) fn tokenize_pieces(raw_text: &str, lang: SourceLang) -> Vec<String> {
    let text = strip_comments(raw_text, lang);
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];

        if b == b'\n' {
            out.push("\n".to_owned());
            i += 1;
            continue;
        }
        if b == b'\r' {
            i += 1;
            continue;
        }

        if b == b' ' || b == b'\t' {
            let start = i;
            while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            out.push(text[start..i].to_owned());
            continue;
        }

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
                let ch = text[i..].chars().next().unwrap_or('"');
                i += ch.len_utf8();
            }
            out.push(text[start..i].to_owned());
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            split_identifier_subwords(&text[start..i], &mut out);
            continue;
        }

        if b.is_ascii_digit() {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                if bytes[i] == b'.' && bytes.get(i + 1) == Some(&b'.') {
                    break;
                }
                i += 1;
            }
            out.push(text[start..i].to_owned());
            continue;
        }

        if let Some(two) = text.get(i..i + 2)
            && matches!(
                two,
                "::" | "->"
                    | "=>"
                    | "=="
                    | "!="
                    | "<="
                    | ">="
                    | "&&"
                    | "||"
                    | "+="
                    | "-="
                    | "*="
                    | "/="
                    | ".."
                    | "<<"
                    | ">>"
            )
        {
            if two == ".." && bytes.get(i + 2) == Some(&b'=') {
                out.push("..=".to_owned());
                i += 3;
            } else {
                out.push(two.to_owned());
                i += 2;
            }
            continue;
        }

        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch.to_string());
        i += ch.len_utf8();
    }

    out
}

pub(crate) fn extract_identifiers(raw_text: &str, lang: SourceLang) -> Vec<String> {
    let text = strip_comments(raw_text, lang);
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut set = BTreeSet::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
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
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &text[start..i];
            if ident.len() >= 2 && !is_common_keyword(ident) {
                set.insert(ident.to_owned());
            }
            continue;
        }
        i += 1;
    }

    set.into_iter().collect()
}

fn is_common_keyword(s: &str) -> bool {
    matches!(
        s,
        "fn" | "pub"
            | "let"
            | "mut"
            | "const"
            | "static"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "type"
            | "where"
            | "for"
            | "in"
            | "if"
            | "else"
            | "match"
            | "while"
            | "loop"
            | "break"
            | "continue"
            | "return"
            | "use"
            | "mod"
            | "crate"
            | "self"
            | "Self"
            | "super"
            | "async"
            | "await"
            | "move"
            | "ref"
            | "as"
            | "true"
            | "false"
            | "def"
            | "class"
            | "import"
            | "from"
            | "None"
            | "True"
            | "False"
    )
}

// ============================================================================
// 3. Persistent Incremental Reversed-Context Suffix Index (LSM1 + CRC-32)
// ============================================================================

#[derive(Clone, Debug)]
struct FileManifestEntry {
    rel_path: String,
    mtime_ns: u128,
    size: u64,
}

#[derive(Clone, Debug)]
struct IndexedSpan {
    rel_path: String,
    symbol: Option<String>,
    start_line: usize,
    end_line: usize,
    token_start: usize,
    token_len: usize,
    identifiers: Vec<String>,
}

/// Persistent reversed-context suffix index backed by `LSM1` binary snapshots.
pub(crate) struct MtpSuffixIndex {
    tokenizer: MtpTokenizer,
    files: Vec<FileManifestEntry>,
    spans: Vec<IndexedSpan>,
    tokens: Vec<u32>,
    is_ws_token: Vec<bool>,
    nw_positions: Vec<usize>,
    token_span_idx: Vec<u32>,
    ngram_index: HashMap<u64, Vec<u32>>,
    token_positions: HashMap<u32, Vec<u32>>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl MtpSuffixIndex {
    pub(crate) fn tokenizer(&self) -> &MtpTokenizer {
        &self.tokenizer
    }

    pub(crate) fn span_count(&self) -> usize {
        self.spans.len()
    }

    pub(crate) fn token_count(&self) -> usize {
        self.tokens.len()
    }

    pub(crate) fn active_identifiers(
        &self,
        workspace_root: &Path,
        state_dir: Option<&Path>,
    ) -> HashSet<String> {
        let canon_root = canonicalize_root(workspace_root);
        let mut guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
        let state = ensure_oracle_loaded(&mut guard, &canon_root, state_dir);

        let mut active = HashSet::new();
        for span in &self.spans {
            let (tier, _, is_superseded) =
                oracle_span_status(state, &span.rel_path, span.symbol.as_deref());
            if tier != VerificationTier::Quarantined && !is_superseded {
                for id in &span.identifiers {
                    active.insert(id.clone());
                }
            }
        }
        active
    }

    fn build_derived_indices(
        tokenizer: MtpTokenizer,
        files: Vec<FileManifestEntry>,
        spans: Vec<IndexedSpan>,
        tokens: Vec<u32>,
    ) -> Self {
        let is_ws_token: Vec<bool> = (0..tokenizer.vocab_len())
            .map(|id| tokenizer.token_piece(id as u32).is_none_or(is_ws_piece))
            .collect();

        let mut token_span_idx = vec![0u32; tokens.len()];
        let mut nw_positions = Vec::with_capacity(tokens.len());
        let mut token_positions: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut ngram_index: HashMap<u64, Vec<u32>> = HashMap::new();

        for (span_idx, span) in spans.iter().enumerate() {
            let end = span
                .token_start
                .saturating_add(span.token_len)
                .min(tokens.len());
            let mut span_nw_tokens: Vec<u32> = Vec::new();
            for pos in span.token_start..end {
                token_span_idx[pos] = span_idx as u32;
                let tid = tokens[pos];
                let ws = is_ws_token.get(tid as usize).copied().unwrap_or(true);
                if !ws {
                    let nw_idx = nw_positions.len() as u32;
                    nw_positions.push(pos);
                    token_positions.entry(tid).or_default().push(nw_idx);
                    span_nw_tokens.push(tid);

                    let cur_len = span_nw_tokens.len();
                    for n in NGRAM_WINDOWS {
                        if cur_len >= n {
                            let h = hash_token_window(&span_nw_tokens[cur_len - n..cur_len]);
                            ngram_index.entry(h).or_default().push(nw_idx);
                        }
                    }
                }
            }
        }

        Self {
            tokenizer,
            files,
            spans,
            tokens,
            is_ws_token,
            nw_positions,
            token_span_idx,
            ngram_index,
            token_positions,
        }
    }

    fn is_ws_id(&self, id: u32) -> bool {
        self.is_ws_token.get(id as usize).copied().unwrap_or(true)
    }

    fn serialize_lsm1(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1024 + self.tokens.len() * 4);
        buf.extend_from_slice(LSM1_MAGIC);
        write_u32(&mut buf, LSM1_VERSION);

        write_u32(&mut buf, self.tokenizer.vocab_len() as u32);
        for piece in &self.tokenizer.vocab {
            write_str(&mut buf, piece);
        }

        write_u32(&mut buf, self.files.len() as u32);
        let mut file_idx_map: HashMap<&str, u32> = HashMap::with_capacity(self.files.len());
        for (i, f) in self.files.iter().enumerate() {
            file_idx_map.insert(f.rel_path.as_str(), i as u32);
            write_str(&mut buf, &f.rel_path);
            buf.extend_from_slice(&f.mtime_ns.to_le_bytes());
            buf.extend_from_slice(&f.size.to_le_bytes());
        }

        write_u32(&mut buf, self.spans.len() as u32);
        for span in &self.spans {
            let fidx = file_idx_map
                .get(span.rel_path.as_str())
                .copied()
                .unwrap_or(0);
            write_u32(&mut buf, fidx);
            match span.symbol.as_deref() {
                Some(sym) => {
                    buf.push(1);
                    write_str(&mut buf, sym);
                }
                None => buf.push(0),
            }
            write_u32(&mut buf, span.start_line as u32);
            write_u32(&mut buf, span.end_line as u32);
            write_u32(&mut buf, span.token_start as u32);
            write_u32(&mut buf, span.token_len as u32);
            write_u32(&mut buf, span.identifiers.len() as u32);
            for id in &span.identifiers {
                write_str(&mut buf, id);
            }
        }

        write_u32(&mut buf, self.tokens.len() as u32);
        for &tid in &self.tokens {
            write_u32(&mut buf, tid);
        }

        let crc = crc32_ieee(&buf);
        write_u32(&mut buf, crc);
        buf
    }

    fn deserialize_lsm1(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 12 || bytes.len() > MAX_PERSIST_BYTES {
            return None;
        }
        if &bytes[..4] != LSM1_MAGIC {
            return None;
        }
        let payload = &bytes[..bytes.len() - 4];
        let stored_crc = u32::from_le_bytes([
            bytes[bytes.len() - 4],
            bytes[bytes.len() - 3],
            bytes[bytes.len() - 2],
            bytes[bytes.len() - 1],
        ]);
        if crc32_ieee(payload) != stored_crc {
            return None;
        }

        let mut cur = 4usize;
        let version = read_u32(payload, &mut cur)?;
        if version != LSM1_VERSION {
            return None;
        }

        let vocab_count = read_u32(payload, &mut cur)? as usize;
        if vocab_count > (MAX_TOKEN_ID as usize) + 1 {
            return None;
        }
        let mut vocab = Vec::with_capacity(vocab_count.min(4096));
        for _ in 0..vocab_count {
            vocab.push(read_str(payload, &mut cur)?);
        }

        let file_count = read_u32(payload, &mut cur)? as usize;
        if file_count > 1_000_000 {
            return None;
        }
        let mut files = Vec::with_capacity(file_count.min(1024));
        for _ in 0..file_count {
            let rel_path = read_str(payload, &mut cur)?;
            let mtime_ns = read_u128(payload, &mut cur)?;
            let size = read_u64(payload, &mut cur)?;
            files.push(FileManifestEntry {
                rel_path,
                mtime_ns,
                size,
            });
        }

        let span_count = read_u32(payload, &mut cur)? as usize;
        if span_count > 5_000_000 {
            return None;
        }
        let mut spans = Vec::with_capacity(span_count.min(4096));
        for _ in 0..span_count {
            let fidx = read_u32(payload, &mut cur)? as usize;
            let rel_path = files.get(fidx)?.rel_path.clone();
            let has_sym = read_u8(payload, &mut cur)?;
            let symbol = match has_sym {
                0 => None,
                1 => Some(read_str(payload, &mut cur)?),
                _ => return None,
            };
            let start_line = read_u32(payload, &mut cur)? as usize;
            let end_line = read_u32(payload, &mut cur)? as usize;
            let token_start = read_u32(payload, &mut cur)? as usize;
            let token_len = read_u32(payload, &mut cur)? as usize;
            let id_count = read_u32(payload, &mut cur)? as usize;
            if id_count > 500_000 {
                return None;
            }
            let mut identifiers = Vec::with_capacity(id_count.min(64));
            for _ in 0..id_count {
                identifiers.push(read_str(payload, &mut cur)?);
            }
            spans.push(IndexedSpan {
                rel_path,
                symbol,
                start_line,
                end_line,
                token_start,
                token_len,
                identifiers,
            });
        }

        let token_count = read_u32(payload, &mut cur)? as usize;
        if token_count > (payload.len().saturating_sub(cur)) / 4 {
            return None;
        }
        let mut tokens = Vec::with_capacity(token_count);
        for _ in 0..token_count {
            let tid = read_u32(payload, &mut cur)?;
            if tid as usize >= vocab.len() {
                return None;
            }
            tokens.push(tid);
        }

        if cur != payload.len() {
            return None;
        }

        for span in &spans {
            if span.token_start.checked_add(span.token_len)? > tokens.len() {
                return None;
            }
        }

        let tokenizer = MtpTokenizer::from_vocab(vocab);
        Some(Self::build_derived_indices(tokenizer, files, spans, tokens))
    }
}

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_str(buf: &mut Vec<u8>, s: &str) {
    write_u32(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
}

fn read_u8(buf: &[u8], cur: &mut usize) -> Option<u8> {
    let b = *buf.get(*cur)?;
    *cur += 1;
    Some(b)
}

fn read_u32(buf: &[u8], cur: &mut usize) -> Option<u32> {
    let slice = buf.get(*cur..cur.checked_add(4)?)?;
    *cur += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(buf: &[u8], cur: &mut usize) -> Option<u64> {
    let slice = buf.get(*cur..cur.checked_add(8)?)?;
    *cur += 8;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_u128(buf: &[u8], cur: &mut usize) -> Option<u128> {
    let slice = buf.get(*cur..cur.checked_add(16)?)?;
    *cur += 16;
    let mut arr = [0u8; 16];
    arr.copy_from_slice(slice);
    Some(u128::from_le_bytes(arr))
}

fn read_str(buf: &[u8], cur: &mut usize) -> Option<String> {
    let len = read_u32(buf, cur)? as usize;
    let end = cur.checked_add(len)?;
    let slice = buf.get(*cur..end)?;
    *cur = end;
    std::str::from_utf8(slice).ok().map(ToOwned::to_owned)
}

fn hash_token_window(window: &[u32]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (window.len() as u64);
    for &tid in window {
        h ^= u64::from(tid);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn manifest_from_files(files: &[(String, PathBuf)]) -> Vec<FileManifestEntry> {
    let mut out = Vec::with_capacity(files.len());
    for (rel_path, abs_path) in files {
        let (mtime_ns, size) = match fs::metadata(abs_path) {
            Ok(meta) => {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                (mtime_ns, meta.len())
            }
            Err(_) => (0, 0),
        };
        out.push(FileManifestEntry {
            rel_path: rel_path.clone(),
            mtime_ns,
            size,
        });
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out
}

fn manifest_fingerprint(manifest: &[FileManifestEntry]) -> u64 {
    let mut buf = Vec::with_capacity(manifest.len() * 32);
    for entry in manifest {
        buf.extend_from_slice(entry.rel_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&entry.mtime_ns.to_le_bytes());
        buf.extend_from_slice(&entry.size.to_le_bytes());
    }
    let digest = sha256(&buf);
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn manifest_eq(a: &[FileManifestEntry], b: &[FileManifestEntry]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .all(|(x, y)| x.rel_path == y.rel_path && x.mtime_ns == y.mtime_ns && x.size == y.size)
}

type IndexCacheMap = HashMap<PathBuf, (u64, Arc<MtpSuffixIndex>)>;

fn index_cache() -> &'static Mutex<IndexCacheMap> {
    static CACHE: OnceLock<Mutex<IndexCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn load_or_build_mtp_index(
    workspace_root: &Path,
    state_dir: Option<&Path>,
    files: &[(String, PathBuf)],
) -> Arc<MtpSuffixIndex> {
    let canon_root = canonicalize_root(workspace_root);
    let manifest = manifest_from_files(files);
    let fp = manifest_fingerprint(&manifest);

    {
        let cache = index_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_fp, cached_idx)) = cache.get(&canon_root)
            && *cached_fp == fp
        {
            return Arc::clone(cached_idx);
        }
    }

    if let Some(dir) = state_dir {
        let path = index_state_path(&canon_root, dir);
        if let Ok(bytes) = fs::read(&path)
            && let Some(loaded) = MtpSuffixIndex::deserialize_lsm1(&bytes)
            && manifest_eq(&loaded.files, &manifest)
        {
            let arc = Arc::new(loaded);
            let mut cache = index_cache().lock().unwrap_or_else(|e| e.into_inner());
            cache.insert(canon_root, (fp, Arc::clone(&arc)));
            return arc;
        }
    }

    let mut vocab_builder = MtpVocabBuilder::new();
    let mut spans = Vec::new();
    let mut tokens = Vec::new();

    let mut path_map: HashMap<&str, &PathBuf> = HashMap::with_capacity(files.len());
    for (rel, abs) in files {
        path_map.insert(rel.as_str(), abs);
    }

    for entry in &manifest {
        let Some(&abs_path) = path_map.get(entry.rel_path.as_str()) else {
            continue;
        };
        let Ok(content) = fs::read_to_string(abs_path) else {
            continue;
        };
        let lang = detect_source_lang(Path::new(&entry.rel_path));
        let extracted = extract_symbols(&content, lang);

        if extracted.is_empty() {
            let pieces = tokenize_pieces(&content, lang);
            let token_start = tokens.len();
            for p in &pieces {
                if let Some(id) = vocab_builder.intern(p) {
                    tokens.push(id);
                }
            }
            let token_len = tokens.len().saturating_sub(token_start);
            let line_count = content.lines().count().max(1);
            spans.push(IndexedSpan {
                rel_path: entry.rel_path.clone(),
                symbol: None,
                start_line: 1,
                end_line: line_count,
                token_start,
                token_len,
                identifiers: extract_identifiers(&content, lang),
            });
        } else {
            for sym in extracted {
                let start = sym.item_start_byte.min(content.len());
                let end = sym.end_byte.min(content.len());
                if end <= start {
                    continue;
                }
                let slice = &content[start..end];
                let pieces = tokenize_pieces(slice, lang);
                let token_start = tokens.len();
                for p in &pieces {
                    if let Some(id) = vocab_builder.intern(p) {
                        tokens.push(id);
                    }
                }
                let token_len = tokens.len().saturating_sub(token_start);
                spans.push(IndexedSpan {
                    rel_path: entry.rel_path.clone(),
                    symbol: Some(sym.qualified_name),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    token_start,
                    token_len,
                    identifiers: extract_identifiers(slice, lang),
                });
            }
        }
    }

    let built =
        MtpSuffixIndex::build_derived_indices(vocab_builder.finish(), manifest, spans, tokens);

    if let Some(dir) = state_dir {
        let path = index_state_path(&canon_root, dir);
        let bytes = built.serialize_lsm1();
        let _ = atomic_write_bytes(&path, &bytes);
    }

    let arc = Arc::new(built);
    let mut cache = index_cache().lock().unwrap_or_else(|e| e.into_inner());
    cache.insert(canon_root, (fp, Arc::clone(&arc)));
    arc
}

// ============================================================================
// 4. G4 Safety Gate, Override-Intent Guard & Prefix-Cache-Safe Tail Framing
// ============================================================================

#[derive(Clone, Debug)]
pub(crate) struct MtpContinuationCandidate {
    pub(crate) continuation: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) continuation_token_ids: Vec<u32>,
    pub(crate) confidence_lcb_q16: u32,
    pub(crate) raw_share_q16: u32,
    pub(crate) support_spans: usize,
    pub(crate) matched_context_tokens: usize,
    pub(crate) healed_boundary: bool,
    pub(crate) source_exemplar: String,
}

#[derive(Clone, Debug)]
pub(crate) enum PushDisposition {
    Pushed(MtpContinuationCandidate),
    BypassedOverrideIntent,
    BelowConfidence { best_lcb_q16: u32 },
    NoMatch,
}

fn contains_ascii_icase(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

pub(crate) fn has_override_intent(text: &str) -> bool {
    const ASCII_PATTERNS: [&str; 9] = [
        "redesign",
        "rewrite",
        "breaking",
        "from scratch",
        "replace algorithm",
        "change signature",
        "deprecate",
        "remove ",
        "overhaul",
    ];
    const JA_PATTERNS: [&str; 7] = [
        "刷新",
        "再設計",
        "全面書き換え",
        "破壊的",
        "一から",
        "廃止",
        "シグネチャ変更",
    ];

    for pat in ASCII_PATTERNS {
        if contains_ascii_icase(text, pat) {
            return true;
        }
    }
    for pat in JA_PATTERNS {
        if text.contains(pat) {
            return true;
        }
    }
    false
}

fn trailing_ident_fragment(prefix: &str) -> Option<&str> {
    let last_ch = prefix.chars().next_back()?;
    if !is_ident_char(last_ch) || last_ch == '_' {
        return None;
    }
    let pieces = tokenize_pieces(prefix, SourceLang::Rust);
    let last_piece = pieces.last()?;
    if last_piece.is_empty() || !last_piece.chars().all(is_ident_char) || last_piece.ends_with('_')
    {
        return None;
    }
    if prefix.ends_with(last_piece.as_str()) {
        Some(&prefix[prefix.len() - last_piece.len()..])
    } else {
        None
    }
}

fn extract_balanced_continuation(
    index: &MtpSuffixIndex,
    start_pos: usize,
    span_end: usize,
    max_tokens: usize,
) -> (Vec<u32>, String) {
    let limit = max_tokens.max(1);
    let mut out_ids = Vec::with_capacity(limit.min(64));
    let mut out_str = String::new();

    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut meaningful_seen = false;
    let mut last_clean_len = 0usize;
    let mut last_clean_str_len = 0usize;

    let end = span_end.min(index.tokens.len());
    let mut pos = start_pos;
    while pos < end && out_ids.len() < limit {
        let tid = index.tokens[pos];
        let piece = index.tokenizer.token_piece(tid).unwrap_or("");
        let mut next_paren = paren;
        let mut next_bracket = bracket;
        let mut next_brace = brace;
        let mut went_negative = false;

        if piece.len() == 1 {
            match piece {
                "(" => next_paren += 1,
                ")" => {
                    next_paren -= 1;
                    if next_paren < 0 {
                        went_negative = true;
                    }
                }
                "[" => next_bracket += 1,
                "]" => {
                    next_bracket -= 1;
                    if next_bracket < 0 {
                        went_negative = true;
                    }
                }
                "{" => next_brace += 1,
                "}" => {
                    next_brace -= 1;
                    if next_brace < 0 {
                        went_negative = true;
                    }
                }
                _ => {}
            }
        }

        if went_negative {
            break;
        }

        if piece == "{" && meaningful_seen && paren == 0 && bracket == 0 && brace == 0 {
            let trimmed_len = out_str.trim_end().len();
            if trimmed_len > 0 && last_clean_str_len == 0 {
                out_str.truncate(trimmed_len);
                while out_ids.last().is_some_and(|&id| index.is_ws_id(id)) {
                    out_ids.pop();
                }
                return (out_ids, out_str);
            }
        }

        out_ids.push(tid);
        out_str.push_str(piece);
        paren = next_paren;
        bracket = next_bracket;
        brace = next_brace;

        if !is_ws_piece(piece) {
            meaningful_seen = true;
        }

        if meaningful_seen && paren == 0 && bracket == 0 && brace == 0 {
            if matches!(piece, ";" | "}") {
                last_clean_len = out_ids.len();
                last_clean_str_len = out_str.len();
                break;
            }
            if piece == "\n" {
                last_clean_len = out_ids.len();
                last_clean_str_len = out_str.len();
                break;
            }
            if piece == ")" {
                last_clean_len = out_ids.len();
                last_clean_str_len = out_str.len();
            }
        }

        pos += 1;
    }

    if paren != 0 || bracket != 0 || brace != 0 {
        if last_clean_len > 0 {
            out_ids.truncate(last_clean_len);
            out_str.truncate(last_clean_str_len);
        } else {
            while let Some(&last_id) = out_ids.last() {
                let p = index.tokenizer.token_piece(last_id).unwrap_or("");
                match p {
                    "(" => paren -= 1,
                    ")" => paren += 1,
                    "[" => bracket -= 1,
                    "]" => bracket += 1,
                    "{" => brace -= 1,
                    "}" => brace += 1,
                    _ => {}
                }
                out_ids.pop();
                out_str.truncate(out_str.len().saturating_sub(p.len()));
                if paren == 0 && bracket == 0 && brace == 0 {
                    break;
                }
            }
        }
    }

    let trimmed = out_str.trim_end();
    if trimmed.len() != out_str.len() {
        out_str.truncate(trimmed.len());
    }

    (out_ids, out_str)
}

fn match_reversed_context(
    index: &MtpSuffixIndex,
    query_nw_ids: &[u32],
    nw_idx: usize,
    span_start: usize,
) -> usize {
    let mut matched = 0usize;
    let mut qi = query_nw_ids.len();
    let mut ci = nw_idx;

    while qi > 0 && matched < MAX_CONTEXT_TOKENS {
        let q_id = query_nw_ids[qi - 1];
        let c_pos = index.nw_positions[ci];
        if c_pos < span_start || index.tokens[c_pos] != q_id {
            break;
        }
        matched += 1;
        qi -= 1;
        if ci == 0 {
            break;
        }
        ci -= 1;
    }

    matched
}

fn collect_candidate_nw_indices(index: &MtpSuffixIndex, query_nw_ids: &[u32]) -> Vec<u32> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let qlen = query_nw_ids.len();

    for n in NGRAM_WINDOWS {
        if qlen >= n {
            let h = hash_token_window(&query_nw_ids[qlen - n..qlen]);
            if let Some(positions) = index.ngram_index.get(&h) {
                for &nw_idx in positions {
                    if seen.insert(nw_idx) {
                        out.push(nw_idx);
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    if let Some(&last_id) = query_nw_ids.last()
        && let Some(positions) = index.token_positions.get(&last_id)
    {
        for &nw_idx in positions {
            if seen.insert(nw_idx) {
                out.push(nw_idx);
            }
        }
    }

    out
}

fn encode_non_ws_query(index: &MtpSuffixIndex, text: &str) -> Vec<u32> {
    let pieces = tokenize_pieces(text, SourceLang::Rust);
    let mut ids = Vec::with_capacity(pieces.len());
    for p in pieces {
        if is_ws_piece(&p) {
            continue;
        }
        match index.tokenizer.find_token_id(&p) {
            Some(id) => ids.push(id),
            None => return Vec::new(),
        }
    }
    ids
}

struct EquivalenceGroup {
    continuation: String,
    continuation_token_ids: Vec<u32>,
    weight_q16: u64,
    support_spans: HashSet<usize>,
    max_matched_context: usize,
    healed_boundary: bool,
    best_exemplar_weight: u64,
    source_exemplar: String,
}

#[allow(clippy::too_many_arguments)]
fn record_match_into_groups(
    groups: &mut HashMap<String, EquivalenceGroup>,
    continuation: String,
    continuation_token_ids: Vec<u32>,
    span_idx: usize,
    span_weight_q16: u64,
    matched_context: usize,
    healed_boundary: bool,
    source_exemplar: String,
) {
    if continuation.is_empty() {
        return;
    }

    let entry = groups
        .entry(continuation.clone())
        .or_insert_with(|| EquivalenceGroup {
            continuation,
            continuation_token_ids,
            weight_q16: 0,
            support_spans: HashSet::new(),
            max_matched_context: 0,
            healed_boundary,
            best_exemplar_weight: 0,
            source_exemplar: source_exemplar.clone(),
        });

    if entry.support_spans.insert(span_idx) {
        entry.weight_q16 = entry.weight_q16.saturating_add(span_weight_q16);
    }
    if matched_context > entry.max_matched_context {
        entry.max_matched_context = matched_context;
    }
    if healed_boundary {
        entry.healed_boundary = true;
    }
    if span_weight_q16 > entry.best_exemplar_weight {
        entry.best_exemplar_weight = span_weight_q16;
        entry.source_exemplar = source_exemplar;
    }
}

pub(crate) fn propose_continuations(
    index: &MtpSuffixIndex,
    workspace_root: &Path,
    state_dir: Option<&Path>,
    prefix: &str,
    exclude_span: Option<(&str, Option<&str>)>,
    max_tokens: usize,
    max_candidates: usize,
) -> Vec<MtpContinuationCandidate> {
    if prefix.is_empty() || max_candidates == 0 {
        return Vec::new();
    }
    let effective_max_tokens = if max_tokens == 0 {
        DEFAULT_MAX_CONTINUATION_TOKENS
    } else {
        max_tokens
    };

    let canon_root = canonicalize_root(workspace_root);
    let mut oracle_guard = oracle_registry().lock().unwrap_or_else(|e| e.into_inner());
    let oracle_state = ensure_oracle_loaded(&mut oracle_guard, &canon_root, state_dir);

    let mut groups: HashMap<String, EquivalenceGroup> = HashMap::new();

    let exact_query = encode_non_ws_query(index, prefix);
    if !exact_query.is_empty() {
        for nw_idx in collect_candidate_nw_indices(index, &exact_query) {
            let nw_idx_usize = nw_idx as usize;
            let pos = index.nw_positions[nw_idx_usize];
            let span_idx = index.token_span_idx[pos] as usize;
            let span = &index.spans[span_idx];

            if let Some((ex_path, ex_sym)) = exclude_span
                && span.rel_path == ex_path
                && span.symbol.as_deref() == ex_sym
            {
                continue;
            }

            let (tier, quarantine_hits, is_superseded) =
                oracle_span_status(oracle_state, &span.rel_path, span.symbol.as_deref());
            if tier == VerificationTier::Quarantined || is_superseded {
                continue;
            }

            let matched =
                match_reversed_context(index, &exact_query, nw_idx_usize, span.token_start);
            if matched == 0 {
                continue;
            }

            let base_w = match tier {
                VerificationTier::Verified => 4 * Q16_ONE,
                VerificationTier::Neutral => Q16_ONE,
                VerificationTier::Quarantined => continue,
            };
            let span_w = base_w / (1 + u64::from(quarantine_hits));
            let span_end = span.token_start.saturating_add(span.token_len);
            let (cont_ids, cont_str) =
                extract_balanced_continuation(index, pos + 1, span_end, effective_max_tokens);
            if cont_str.is_empty() {
                continue;
            }
            let exemplar = format!("{}:{}", span.rel_path, span.start_line);
            record_match_into_groups(
                &mut groups,
                cont_str,
                cont_ids,
                span_idx,
                span_w,
                matched,
                false,
                exemplar,
            );
        }
    }

    if let Some(frag) = trailing_ident_fragment(prefix) {
        let backoff_prefix = &prefix[..prefix.len() - frag.len()];
        let backoff_query = encode_non_ws_query(index, backoff_prefix);

        if !backoff_query.is_empty() {
            for nw_idx in collect_candidate_nw_indices(index, &backoff_query) {
                let nw_idx_usize = nw_idx as usize;
                let pos = index.nw_positions[nw_idx_usize];
                let span_idx = index.token_span_idx[pos] as usize;
                let span = &index.spans[span_idx];

                if let Some((ex_path, ex_sym)) = exclude_span
                    && span.rel_path == ex_path
                    && span.symbol.as_deref() == ex_sym
                {
                    continue;
                }

                let (tier, quarantine_hits, is_superseded) =
                    oracle_span_status(oracle_state, &span.rel_path, span.symbol.as_deref());
                if tier == VerificationTier::Quarantined || is_superseded {
                    continue;
                }

                let matched =
                    match_reversed_context(index, &backoff_query, nw_idx_usize, span.token_start);
                if matched == 0 {
                    continue;
                }

                let span_end = span.token_start.saturating_add(span.token_len);
                let next_pos = pos + 1;
                if next_pos >= span_end {
                    continue;
                }
                let next_tid = index.tokens[next_pos];
                let Some(next_piece) = index.tokenizer.token_piece(next_tid) else {
                    continue;
                };
                if !next_piece.starts_with(frag) || next_piece.len() <= frag.len() {
                    continue;
                }

                let base_w = match tier {
                    VerificationTier::Verified => 4 * Q16_ONE,
                    VerificationTier::Neutral => Q16_ONE,
                    VerificationTier::Quarantined => continue,
                };
                let span_w = base_w / (1 + u64::from(quarantine_hits));

                let (cont_ids, full_cont) =
                    extract_balanced_continuation(index, next_pos, span_end, effective_max_tokens);
                if !full_cont.starts_with(frag) || full_cont.len() <= frag.len() {
                    continue;
                }
                let healed = full_cont[frag.len()..].to_owned();
                if healed.is_empty() {
                    continue;
                }
                let exemplar = format!("{}:{}", span.rel_path, span.start_line);
                record_match_into_groups(
                    &mut groups,
                    healed,
                    cont_ids,
                    span_idx,
                    span_w,
                    matched,
                    true,
                    exemplar,
                );
            }
        }
    }

    if groups.is_empty() {
        return Vec::new();
    }

    let total_unpenalized_weight: u64 = groups.values().map(|g| g.weight_q16).sum();
    if total_unpenalized_weight == 0 {
        return Vec::new();
    }

    for g in groups.values_mut() {
        let combined_clause = format!("{prefix}{}", g.continuation);
        let pen_full = apply_pattern_repellent_weight(
            oracle_state,
            &combined_clause,
            SourceLang::Rust,
            g.weight_q16,
        );
        let pen_cont = apply_pattern_repellent_weight(
            oracle_state,
            &g.continuation,
            SourceLang::Rust,
            g.weight_q16,
        );
        g.weight_q16 = pen_full.min(pen_cont);
    }

    drop(oracle_guard);

    let mut candidates: Vec<MtpContinuationCandidate> = groups
        .into_values()
        .map(|g| {
            let raw_share = ((g.weight_q16.saturating_mul(Q16_ONE)) / total_unpenalized_weight)
                .min(Q16_ONE) as u32;
            let lcb_denom = total_unpenalized_weight.saturating_add(ALPHA_0_Q16);
            let lcb = ((g.weight_q16.saturating_mul(Q16_ONE)) / lcb_denom).min(Q16_ONE) as u32;
            MtpContinuationCandidate {
                continuation: g.continuation,
                continuation_token_ids: g.continuation_token_ids,
                confidence_lcb_q16: lcb,
                raw_share_q16: raw_share,
                support_spans: g.support_spans.len(),
                matched_context_tokens: g.max_matched_context,
                healed_boundary: g.healed_boundary,
                source_exemplar: g.source_exemplar,
            }
        })
        .collect();

    candidates.sort_by(|a, b| {
        let ctx_a = if a.matched_context_tokens >= 4 {
            a.matched_context_tokens
        } else {
            0
        };
        let ctx_b = if b.matched_context_tokens >= 4 {
            b.matched_context_tokens
        } else {
            0
        };
        b.confidence_lcb_q16
            .cmp(&a.confidence_lcb_q16)
            .then_with(|| ctx_b.cmp(&ctx_a))
            .then_with(|| b.support_spans.cmp(&a.support_spans))
            .then_with(|| a.continuation.cmp(&b.continuation))
    });

    candidates.truncate(max_candidates);
    candidates
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_epistemic_push_mtp(
    index: &MtpSuffixIndex,
    workspace_root: &Path,
    state_dir: Option<&Path>,
    prefix: &str,
    instruction: Option<&str>,
    exclude_span: Option<(&str, Option<&str>)>,
    min_lcb_q16: u32,
    max_tokens: usize,
) -> PushDisposition {
    if instruction.is_some_and(has_override_intent) {
        return PushDisposition::BypassedOverrideIntent;
    }

    let candidates = propose_continuations(
        index,
        workspace_root,
        state_dir,
        prefix,
        exclude_span,
        max_tokens,
        5,
    );

    let Some(best) = candidates.into_iter().next() else {
        return PushDisposition::NoMatch;
    };

    if best.confidence_lcb_q16 >= min_lcb_q16 {
        PushDisposition::Pushed(best)
    } else {
        PushDisposition::BelowConfidence {
            best_lcb_q16: best.confidence_lcb_q16,
        }
    }
}

fn format_q16_two_decimals(q16: u32) -> String {
    let pct = (u64::from(q16).saturating_mul(100).saturating_add(32_768)) / Q16_ONE;
    format!("{}.{:02}", pct / 100, pct % 100)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_push_mtp_tail_block(
    pushed: &[(String, MtpContinuationCandidate)],
    forbidden_identifiers: &[String],
) -> String {
    format_push_mtp_tail_block_with_patterns(pushed, forbidden_identifiers, &[])
}

pub(crate) fn format_push_mtp_tail_block_with_patterns(
    pushed: &[(String, MtpContinuationCandidate)],
    forbidden_identifiers: &[String],
    quarantined_patterns: &[QuarantinedPatternInfo],
) -> String {
    if pushed.is_empty() && forbidden_identifiers.is_empty() && quarantined_patterns.is_empty() {
        return String::new();
    }

    let mut out = String::new();

    if !pushed.is_empty() {
        out.push_str("=== [Epistemic Push-MTP — Verified Corpus Continuations] ===\n");
        out.push_str("Adopt verified continuation patterns below directly when aligned with your edit goal (skipping redundant signature deliberation):\n");
        for (label, cand) in pushed {
            let lcb_str = format_q16_two_decimals(cand.confidence_lcb_q16);
            out.push_str(&format!(
                "- target `{label}` (lcb={lcb_str}, spans={}, healed={}, ref={}):\n  `{}`\n",
                cand.support_spans, cand.healed_boundary, cand.source_exemplar, cand.continuation
            ));
        }
    }

    if !forbidden_identifiers.is_empty() {
        out.push_str(
            "=== [Epistemic Quarantine Guard — Do Not Emit Stale/Quarantined Identifiers] ===\n",
        );
        out.push_str("Superseded or compile-quarantined identifiers: ");
        for (i, id) in forbidden_identifiers.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push('`');
            out.push_str(id);
            out.push('`');
        }
        out.push('\n');
    }

    if !quarantined_patterns.is_empty() {
        out.push_str("=== [Epistemic Pattern Quarantine — Avoid Renamed Bug Skeletons] ===\n");
        for pat in quarantined_patterns.iter().take(8) {
            let loc = pat.symbol.as_deref().map_or_else(
                || pat.rel_path.clone(),
                |s| format!("{}::{s}", pat.rel_path),
            );
            let eta_str = format_q16_two_decimals(pat.effective_anti_eta_q16);
            out.push_str(&format!(
                "- [{}] `{}` (hits={}, anti_eta={eta_str}, src={loc})\n",
                pat.pattern_hash_hex, pat.skeleton, pat.hits
            ));
        }
    }

    out
}

pub(crate) fn format_draft_json(
    disposition: &PushDisposition,
    candidates: &[MtpContinuationCandidate],
    forbidden_identifiers: &[String],
    epoch: u64,
) -> JsonValue {
    let disp_val = match disposition {
        PushDisposition::Pushed(c) => JsonValue::object(vec![
            ("status", JsonValue::str("pushed")),
            ("continuation", JsonValue::str(&c.continuation)),
            (
                "confidence_lcb_q16",
                JsonValue::int(i64::from(c.confidence_lcb_q16)),
            ),
            ("healed_boundary", JsonValue::Bool(c.healed_boundary)),
            ("source_exemplar", JsonValue::str(&c.source_exemplar)),
        ]),
        PushDisposition::BypassedOverrideIntent => {
            JsonValue::object(vec![("status", JsonValue::str("bypassed_override_intent"))])
        }
        PushDisposition::BelowConfidence { best_lcb_q16 } => JsonValue::object(vec![
            ("status", JsonValue::str("below_confidence")),
            ("best_lcb_q16", JsonValue::int(i64::from(*best_lcb_q16))),
        ]),
        PushDisposition::NoMatch => JsonValue::object(vec![("status", JsonValue::str("no_match"))]),
    };

    let cand_vals = JsonValue::Array(
        candidates
            .iter()
            .map(|c| {
                JsonValue::object(vec![
                    ("continuation", JsonValue::str(&c.continuation)),
                    (
                        "confidence_lcb_q16",
                        JsonValue::int(i64::from(c.confidence_lcb_q16)),
                    ),
                    ("raw_share_q16", JsonValue::int(i64::from(c.raw_share_q16))),
                    (
                        "support_spans",
                        JsonValue::int(c.support_spans.min(i64::MAX as usize) as i64),
                    ),
                    (
                        "matched_context_tokens",
                        JsonValue::int(c.matched_context_tokens.min(i64::MAX as usize) as i64),
                    ),
                    ("healed_boundary", JsonValue::Bool(c.healed_boundary)),
                    ("source_exemplar", JsonValue::str(&c.source_exemplar)),
                ])
            })
            .collect(),
    );

    let forb_vals = JsonValue::Array(
        forbidden_identifiers
            .iter()
            .map(|id| JsonValue::str(id))
            .collect(),
    );

    JsonValue::object(vec![
        ("disposition", disp_val),
        ("candidates", cand_vals),
        ("forbidden_identifiers", forb_vals),
        ("epoch", JsonValue::int(epoch.min(i64::MAX as u64) as i64)),
    ])
}

// ============================================================================
// 5. Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "localscale_mtp_test_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn tokenizer_strips_nested_comments_and_roundtrips_cleanly() {
        let src = r#"/* outer /* nested */ comment */
// line comment
pub fn process_payment(amount: u64) -> Result<Receipt, Error> {
    let ok = true;
}
"#;
        let stripped = strip_comments(src, SourceLang::Rust);
        assert!(!stripped.contains("outer"));
        assert!(!stripped.contains("nested"));
        assert!(!stripped.contains("line comment"));
        assert!(stripped.contains("process_payment"));

        let mut builder = MtpVocabBuilder::new();
        let pieces = tokenize_pieces(src, SourceLang::Rust);
        let ids: Vec<u32> = pieces.iter().filter_map(|p| builder.intern(p)).collect();
        let tok = builder.finish();
        assert!(tok.vocab_len() > 0);
        assert!(tok.find_token_id("process_").is_some());
        assert!(tok.find_token_id("payment").is_some());
        let decoded = tok.decode_tokens(&ids);
        assert!(decoded.contains("pub fn process_payment(amount: u64) -> Result<Receipt, Error>"));
        for id in ids {
            assert!(id <= MAX_TOKEN_ID);
        }
    }

    #[test]
    fn subword_boundary_healing_completes_mid_identifier_prefix() {
        let root = make_temp_dir("heal");
        let state_dir = root.join("state");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let file_a = src_dir.join("payments.rs");
        fs::write(
            &file_a,
            "pub fn process_payment(amount: u64) -> Result<Receipt, Error> {\n    Ok(Receipt { amount })\n}\n",
        )
        .unwrap();

        let files = vec![("src/payments.rs".to_owned(), file_a)];
        record_verified_commit(
            &root,
            Some(&state_dir),
            "src/payments.rs",
            Some("process_payment"),
            &["process_payment".to_owned(), "Receipt".to_owned()],
        );

        let idx = load_or_build_mtp_index(&root, Some(&state_dir), &files);
        let encoded = idx.tokenizer().encode("process_payment");
        assert!(!encoded.is_empty());
        assert_eq!(idx.tokenizer().decode_tokens(&encoded), "process_payment");

        let disp = evaluate_epistemic_push_mtp(
            &idx,
            &root,
            Some(&state_dir),
            "process_pay",
            None,
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            48,
        );

        match disp {
            PushDisposition::Pushed(cand) => {
                assert!(cand.healed_boundary, "expected healed_boundary=true");
                assert!(!cand.continuation_token_ids.is_empty());
                assert!(
                    cand.continuation
                        .starts_with("ment(amount: u64) -> Result<Receipt, Error>"),
                    "unexpected continuation: {}",
                    cand.continuation
                );
                assert!(cand.confidence_lcb_q16 >= DEFAULT_MIN_PUSH_LCB_Q16);
            }
            other => panic!("expected PushDisposition::Pushed, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn high_conflict_disambiguation_pushes_only_verified_and_forbids_stale() {
        let root = make_temp_dir("conflict");
        let state_dir = root.join("state");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let file_stale = src_dir.join("stale.rs");
        let file_good = src_dir.join("good.rs");

        fs::write(
            &file_stale,
            "pub fn charge_card(id: u64) -> LegacyStatus { legacy_helper(id) }\n",
        )
        .unwrap();
        fs::write(
            &file_good,
            "pub fn charge_card(id: u64) -> Result<Receipt, Error> { settle_card(id) }\n",
        )
        .unwrap();

        let files = vec![
            ("src/stale.rs".to_owned(), file_stale),
            ("src/good.rs".to_owned(), file_good),
        ];

        record_quarantined_span(
            &root,
            Some(&state_dir),
            "src/stale.rs",
            Some("charge_card"),
            &["LegacyStatus".to_owned(), "legacy_helper".to_owned()],
        );
        record_verified_commit(
            &root,
            Some(&state_dir),
            "src/good.rs",
            Some("charge_card"),
            &[
                "Result".to_owned(),
                "Receipt".to_owned(),
                "settle_card".to_owned(),
            ],
        );

        let idx = load_or_build_mtp_index(&root, Some(&state_dir), &files);
        let disp = evaluate_epistemic_push_mtp(
            &idx,
            &root,
            Some(&state_dir),
            "pub fn charge_card(id: u64) -> ",
            None,
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            48,
        );

        match disp {
            PushDisposition::Pushed(cand) => {
                assert!(
                    cand.continuation.contains("Result<Receipt, Error>"),
                    "unexpected continuation: {}",
                    cand.continuation
                );
                assert!(!cand.continuation.contains("LegacyStatus"));
                assert!(cand.confidence_lcb_q16 >= DEFAULT_MIN_PUSH_LCB_Q16);
            }
            other => panic!("expected Pushed verified continuation, got {other:?}"),
        }

        let active_ids = idx.active_identifiers(&root, Some(&state_dir));
        let forbidden = active_forbidden_identifiers(&root, Some(&state_dir), &active_ids);
        assert!(forbidden.contains(&"LegacyStatus".to_owned()));
        assert!(forbidden.contains(&"legacy_helper".to_owned()));
        assert!(!forbidden.contains(&"Receipt".to_owned()));
        assert!(current_oracle_epoch(&root, Some(&state_dir)) >= 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn override_intent_bypasses_push_for_english_and_japanese() {
        let root = make_temp_dir("override");
        let state_dir = root.join("state");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let file_a = src_dir.join("lib.rs");
        fs::write(&file_a, "pub fn execute_job(id: u64) -> bool { true }\n").unwrap();
        let files = vec![("src/lib.rs".to_owned(), file_a)];
        record_verified_commit(
            &root,
            Some(&state_dir),
            "src/lib.rs",
            Some("execute_job"),
            &["execute_job".to_owned()],
        );

        let idx = load_or_build_mtp_index(&root, Some(&state_dir), &files);

        assert!(has_override_intent("breaking redesign from scratch"));
        assert!(has_override_intent("シグネチャ変更して一から再設計"));
        assert!(!has_override_intent("add logging around execute_job"));

        let d_en = evaluate_epistemic_push_mtp(
            &idx,
            &root,
            Some(&state_dir),
            "pub fn execute_job(id: u64) -> ",
            Some("breaking redesign from scratch"),
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            48,
        );
        assert!(matches!(d_en, PushDisposition::BypassedOverrideIntent));

        let d_ja = evaluate_epistemic_push_mtp(
            &idx,
            &root,
            Some(&state_dir),
            "pub fn execute_job(id: u64) -> ",
            Some("シグネチャ変更して一から再設計"),
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            48,
        );
        assert!(matches!(d_ja, PushDisposition::BypassedOverrideIntent));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn balanced_delimiter_closure_never_emits_unmatched_parens() {
        let root = make_temp_dir("delims");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let file_a = src_dir.join("delim.rs");
        fs::write(
            &file_a,
            "pub fn compute(a: u64, b: u64) -> u64 {\n    let x = helper(a, b, 1, 2, 3);\n    x\n}\n",
        )
        .unwrap();
        let files = vec![("src/delim.rs".to_owned(), file_a)];
        let idx = load_or_build_mtp_index(&root, None, &files);

        let cands = propose_continuations(&idx, &root, None, "helper(a, b", None, 48, 3);
        for c in &cands {
            let mut depth = 0i32;
            for ch in c.continuation.chars() {
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    assert!(depth >= 0, "unmatched ')' in {:?}", c.continuation);
                }
            }
            assert_eq!(depth, 0, "unclosed '(' in {:?}", c.continuation);
        }

        let short_cands = propose_continuations(&idx, &root, None, "let x = ", None, 3, 3);
        for c in &short_cands {
            let opens = c.continuation.chars().filter(|&ch| ch == '(').count();
            let closes = c.continuation.chars().filter(|&ch| ch == ')').count();
            assert_eq!(opens, closes, "unbalanced parens in {:?}", c.continuation);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lsm1_persistence_roundtrip_and_crc32_corruption_rejection() {
        let root = make_temp_dir("lsm1");
        let state_dir = root.join("state");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let file_a = src_dir.join("persist.rs");
        fs::write(&file_a, "pub fn alpha(x: i32) -> i32 { x + 1 }\n").unwrap();
        let files = vec![("src/persist.rs".to_owned(), file_a)];

        let idx1 = load_or_build_mtp_index(&root, Some(&state_dir), &files);
        assert!(idx1.span_count() >= 1);
        assert!(idx1.token_count() > 0);

        let canon_root = canonicalize_root(&root);
        let lsm_path = index_state_path(&canon_root, &state_dir);
        assert!(lsm_path.exists());

        let bytes = fs::read(&lsm_path).unwrap();
        assert_eq!(&bytes[..4], b"LSM1");
        let loaded = MtpSuffixIndex::deserialize_lsm1(&bytes).expect("valid LSM1 deserialize");
        assert_eq!(loaded.span_count(), idx1.span_count());
        assert_eq!(loaded.token_count(), idx1.token_count());

        let mut corrupted = bytes.clone();
        let mid = corrupted.len() / 2;
        corrupted[mid] ^= 0x5A;
        assert!(MtpSuffixIndex::deserialize_lsm1(&corrupted).is_none());

        fs::write(&lsm_path, &corrupted).unwrap();
        {
            let mut cache = index_cache().lock().unwrap_or_else(|e| e.into_inner());
            cache.remove(&canon_root);
        }
        let idx2 = load_or_build_mtp_index(&root, Some(&state_dir), &files);
        assert_eq!(idx2.span_count(), idx1.span_count());
        assert_eq!(idx2.token_count(), idx1.token_count());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn single_neutral_span_below_threshold_while_three_agreeing_pass() {
        let root = make_temp_dir("lcb");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let f1 = src_dir.join("a.rs");
        fs::write(
            &f1,
            "pub fn fetch_item(id: u64) -> Option<String> { None }\n",
        )
        .unwrap();
        let idx1 = load_or_build_mtp_index(&root, None, &[("src/a.rs".to_owned(), f1.clone())]);

        let d1 = evaluate_epistemic_push_mtp(
            &idx1,
            &root,
            None,
            "pub fn fetch_item(id: u64) -> ",
            None,
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            48,
        );
        match d1 {
            PushDisposition::BelowConfidence { best_lcb_q16 } => {
                assert!(best_lcb_q16 < DEFAULT_MIN_PUSH_LCB_Q16);
                assert_eq!(best_lcb_q16, 43_690);
            }
            other => panic!("expected BelowConfidence for single neutral span, got {other:?}"),
        }

        let f2 = src_dir.join("b.rs");
        let f3 = src_dir.join("c.rs");
        fs::write(
            &f2,
            "pub fn fetch_item(id: u64) -> Option<String> { None }\n",
        )
        .unwrap();
        fs::write(
            &f3,
            "pub fn fetch_item(id: u64) -> Option<String> { None }\n",
        )
        .unwrap();
        let idx3 = load_or_build_mtp_index(
            &root,
            None,
            &[
                ("src/a.rs".to_owned(), f1),
                ("src/b.rs".to_owned(), f2),
                ("src/c.rs".to_owned(), f3),
            ],
        );

        let d3 = evaluate_epistemic_push_mtp(
            &idx3,
            &root,
            None,
            "pub fn fetch_item(id: u64) -> ",
            None,
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            48,
        );
        match d3 {
            PushDisposition::Pushed(cand) => {
                assert_eq!(cand.support_spans, 3);
                assert!(cand.confidence_lcb_q16 >= DEFAULT_MIN_PUSH_LCB_Q16);
            }
            other => panic!("expected Pushed for 3 agreeing neutral spans, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tail_block_and_draft_json_formatting() {
        assert_eq!(format_push_mtp_tail_block(&[], &[]), "");

        let cand = MtpContinuationCandidate {
            continuation: "ment(amount: u64) -> Result<Receipt, Error>".to_owned(),
            continuation_token_ids: vec![1, 2, 3],
            confidence_lcb_q16: 58_254,
            raw_share_q16: 65_536,
            support_spans: 2,
            matched_context_tokens: 4,
            healed_boundary: true,
            source_exemplar: "src/foo.rs:12".to_owned(),
        };
        let tail = format_push_mtp_tail_block(
            &[("process_pay".to_owned(), cand.clone())],
            &["old_fn".to_owned(), "broken_helper".to_owned()],
        );
        assert!(tail.contains("=== [Epistemic Push-MTP — Verified Corpus Continuations] ==="));
        assert!(
            tail.contains(
                "target `process_pay` (lcb=0.89, spans=2, healed=true, ref=src/foo.rs:12):"
            )
        );
        assert!(tail.contains(
            "=== [Epistemic Quarantine Guard — Do Not Emit Stale/Quarantined Identifiers] ==="
        ));
        assert!(tail.contains("`old_fn`, `broken_helper`"));

        let json_val = format_draft_json(
            &PushDisposition::Pushed(cand.clone()),
            &[cand],
            &["old_fn".to_owned()],
            7,
        );
        let serialized = json_val.to_json_string();
        let parsed = JsonValue::parse(&serialized).expect("valid JSON");
        assert_eq!(parsed.get("epoch").and_then(JsonValue::as_u64), Some(7));
    }

    #[test]
    fn pattern_positional_id_rename_invariance_and_relational_distinction() {
        let code_a = "arr[idx] = arr[idx + 1];";
        let code_b = "buf[pos] = buf[pos + 99];";
        let pa = extract_normalized_code_patterns(code_a, SourceLang::Rust);
        let pb = extract_normalized_code_patterns(code_b, SourceLang::Rust);
        assert!(!pa.is_empty(), "expected patterns for code_a");
        assert_eq!(pa, pb, "variable renames and numeric changes must collide");

        let code_diff = "arr[idx] = other[j + 1];";
        let pd = extract_normalized_code_patterns(code_diff, SourceLang::Rust);
        assert_ne!(
            pa[0].0, pd[0].0,
            "a[i] = a[i+1] and a[i] = b[j+1] must have distinct skeleton hashes"
        );
    }

    #[test]
    fn pattern_trivial_clause_rejection_and_hazard_preservation() {
        assert!(extract_normalized_code_patterns("Ok(())", SourceLang::Rust).is_empty());
        assert!(extract_normalized_code_patterns("foo();", SourceLang::Rust).is_empty());
        assert!(extract_normalized_code_patterns("let x = 1;", SourceLang::Rust).is_empty());
        assert!(
            extract_normalized_code_patterns("// a[i] = a[i + 1];\n", SourceLang::Rust).is_empty()
        );
        assert!(
            extract_normalized_code_patterns("# a[i] = a[i + 1]\n", SourceLang::Python).is_empty()
        );

        let p_unwrap =
            extract_normalized_code_patterns("let x = foo.get(i).unwrap();", SourceLang::Rust);
        let p_expect = extract_normalized_code_patterns(
            "let x = foo.get(i).expect(\"msg\");",
            SourceLang::Rust,
        );
        assert_ne!(p_unwrap[0].0, p_expect[0].0);
        assert!(p_unwrap[0].1.contains("unwrap"));
        assert!(p_expect[0].1.contains("expect"));
    }

    #[test]
    fn exp_neg_q16_accuracy_monotonicity_and_lcb_suppression() {
        assert_eq!(exp_neg_q16(0), 65_536);
        let e1 = exp_neg_q16(65_536);
        assert!((i64::from(e1) - 24_109).abs() <= 2, "exp(-1) got {e1}");
        let e15 = exp_neg_q16(DELTA_ANTI_ETA_Q16);
        assert!((i64::from(e15) - 14_623).abs() <= 2, "exp(-1.5) got {e15}");
        let e8 = exp_neg_q16(MAX_ANTI_ETA_Q16);
        assert!((i64::from(e8) - 22).abs() <= 2, "exp(-8) got {e8}");

        let mut prev = exp_neg_q16(0);
        for x in (1_000..=MAX_ANTI_ETA_Q16).step_by(4_096) {
            let cur = exp_neg_q16(x);
            assert!(cur <= prev, "non-monotonic at x={x}: {cur} > {prev}");
            prev = cur;
        }

        let mut state = OracleWorkspaceState::default();
        let bad_code = "let v = items[idx + 1];";
        apply_quarantined_patterns(
            &mut state,
            "src/lib.rs",
            Some("f"),
            bad_code,
            SourceLang::Rust,
        );

        for spans in [1u64, 10u64] {
            let raw = spans * 4 * Q16_ONE;
            let pen = apply_pattern_repellent_weight(&state, bad_code, SourceLang::Rust, raw);
            let lcb = ((pen * Q16_ONE) / (raw + ALPHA_0_Q16)) as u32;
            assert!(
                lcb < DEFAULT_MIN_PUSH_LCB_Q16,
                "quarantined LCB {lcb} for {spans} spans must drop below {DEFAULT_MIN_PUSH_LCB_Q16}"
            );
        }
    }

    #[test]
    fn pattern_rehabilitation_evaporation_and_json_roundtrip() {
        let mut state = OracleWorkspaceState {
            epoch: 3,
            ..Default::default()
        };
        let code = "arr[idx] = arr[idx + 1];";
        apply_quarantined_patterns(&mut state, "src/a.rs", Some("step"), code, SourceLang::Rust);
        let json_val = serialize_quarantined_patterns(&state.quarantined_patterns);
        let restored = deserialize_quarantined_patterns(Some(&json_val));
        assert_eq!(restored, state.quarantined_patterns);

        apply_rehabilitate_patterns(&mut state, code, SourceLang::Rust);
        let after_one = collect_active_quarantined_patterns(&state);
        assert_eq!(after_one[0].effective_anti_eta_q16, DELTA_ANTI_ETA_Q16 / 2);

        state.epoch += 64;
        assert!(collect_active_quarantined_patterns(&state).is_empty());
    }

    #[test]
    fn propose_continuations_demotes_renamed_bug_pattern_below_push_gate() {
        let tmp = make_temp_dir("mtp_pat_demote");
        let state_dir = tmp.join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let src_a =
            "pub fn step_a(buf: &mut [u32], idx: usize) {\n    buf[idx] = buf[idx + 1];\n}\n";
        let src_b =
            "pub fn step_b(buf: &mut [u32], idx: usize) {\n    buf[idx] = buf[idx + 1];\n}\n";
        let src_c =
            "pub fn step_c(buf: &mut [u32], idx: usize) {\n    buf[idx] = buf[idx + 1];\n}\n";
        let fa = tmp.join("a.rs");
        let fb = tmp.join("b.rs");
        let fc = tmp.join("c.rs");
        fs::write(&fa, src_a).unwrap();
        fs::write(&fb, src_b).unwrap();
        fs::write(&fc, src_c).unwrap();

        let files = vec![
            ("a.rs".to_owned(), fa),
            ("b.rs".to_owned(), fb),
            ("c.rs".to_owned(), fc),
        ];
        let idx = load_or_build_mtp_index(&tmp, Some(&state_dir), &files);

        let before = evaluate_epistemic_push_mtp(
            &idx,
            &tmp,
            Some(&state_dir),
            "(buf: &mut [u32], idx: usize) {\n    buf[idx] = ",
            None,
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            24,
        );
        assert!(
            matches!(before, PushDisposition::Pushed(_)),
            "expected push before pattern quarantine, got {before:?}"
        );

        // Quarantine the same bug skeleton in an unrelated file with renamed variables!
        record_quarantined_code_patterns(
            &tmp,
            Some(&state_dir),
            "other.rs",
            Some("broken_shift"),
            "arr[pos] = arr[pos + 99];",
            SourceLang::Rust,
        );

        let after = evaluate_epistemic_push_mtp(
            &idx,
            &tmp,
            Some(&state_dir),
            "(buf: &mut [u32], idx: usize) {\n    buf[idx] = ",
            None,
            None,
            DEFAULT_MIN_PUSH_LCB_Q16,
            24,
        );
        assert!(
            matches!(after, PushDisposition::BelowConfidence { .. }),
            "expected renamed bug skeleton to demote below confidence gate, got {after:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
