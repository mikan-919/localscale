//! Exact `i128` interval and difference-logic UNSAT solver for pre-wave checks.
//!
//! Unifies unary scalar bounds (`X <= hi`, `X >= lo`, `X in lo..=hi`) and
//! binary difference constraints (`X - Y <= c`) into a single Bellman-Ford
//! potential graph rooted at a virtual node `ZERO = 0`, followed by exact
//! disequality (`!=`) checking and deterministic deletion-based minimal
//! unsatisfiable core (MUS) extraction.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::symbols::SourceLang;

/// Maximum number of constraint atoms for which full deletion-based MUS
/// minimization is executed. Above this threshold, the solver still reports
/// SAT/UNSAT and returns the raw active set or first conflict witness.
pub(crate) const MUS_MAX_ATOMS: usize = 512;

/// Maximum number of user-supplied `invariants` or `what_if` strings per call.
pub(crate) const MAX_USER_CONSTRAINTS: usize = 64;

/// Priority tier used during deletion-based MUS extraction.
///
/// Lower-priority atoms are attempted for deletion first so user-supplied
/// `invariants` and `what_if` overrides stay intact in the minimal witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum AtomPriority {
    /// Background auto-extracted constants from untouched files.
    Background = 0,
    /// Auto-extracted constants from files directly under edit/impact analysis.
    Extracted = 1,
    /// User-supplied `what_if` override assignments.
    UserWhatIf = 2,
    /// User-supplied `invariants` that must hold.
    UserInvariant = 3,
}

/// Logical relation operator supported by the constraint grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `<=`
    Le,
    /// `<`
    Lt,
    /// `>=`
    Ge,
    /// `>`
    Gt,
}

impl RelOp {
    fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Le => "<=",
            Self::Lt => "<",
            Self::Ge => ">=",
            Self::Gt => ">",
        }
    }
}

/// Normalized AST representation of a single parsed constraint atom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConstraintKind {
    /// Unary scalar constraint `var <op> value`.
    Unary { var: String, op: RelOp, value: i128 },
    /// Closed integer interval `var in lo..=hi`.
    Range { var: String, lo: i128, hi: i128 },
    /// Binary variable relation `lhs <op> rhs`.
    VarRel { lhs: String, op: RelOp, rhs: String },
    /// Difference constraint `x - y <op> c` (also encodes `x + c <op> y`).
    Diff {
        x: String,
        y: String,
        op: RelOp,
        c: i128,
    },
}

/// A parsed constraint atom paired with provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConstraintAtom {
    /// Original constraint specification text.
    pub(crate) raw: String,
    /// Source provenance (e.g. `src/buf.rs:12`, `what_if`, `invariant`).
    pub(crate) origin: String,
    /// MUS deletion priority tier.
    pub(crate) priority: AtomPriority,
    /// Parsed logical constraint payload.
    pub(crate) kind: ConstraintKind,
}

impl ConstraintAtom {
    /// Appends every variable name referenced by this atom into `out`,
    /// along with unqualified leaf identifiers when `path::NAME` is used.
    pub(crate) fn collect_referenced_names(&self, out: &mut BTreeSet<String>) {
        let mut push_var = |v: &str| {
            out.insert(v.to_owned());
            if let Some((_, leaf)) = v.rsplit_once("::")
                && !leaf.is_empty()
            {
                out.insert(leaf.to_owned());
            }
        };
        match &self.kind {
            ConstraintKind::Unary { var, .. } | ConstraintKind::Range { var, .. } => {
                push_var(var);
            }
            ConstraintKind::VarRel { lhs, rhs, .. } => {
                push_var(lhs);
                push_var(rhs);
            }
            ConstraintKind::Diff { x, y, .. } => {
                push_var(x);
                push_var(y);
            }
        }
    }
}

/// A scalar integer constant extracted from workspace source code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtractedConst {
    /// Unqualified identifier name (e.g. `MAX_RING_BYTES`).
    pub(crate) name: String,
    /// File-qualified identifier name (e.g. `src/ring.rs::MAX_RING_BYTES`).
    pub(crate) qualified_name: String,
    /// Evaluated exact `i128` scalar value.
    pub(crate) value: i128,
    /// Repository-relative file path.
    pub(crate) rel_path: String,
    /// 1-based source line number where the constant was defined.
    pub(crate) line: usize,
    /// Priority tier (`Extracted` for target/edited files, `Background` for untouched files).
    pub(crate) priority: AtomPriority,
}

/// Closed interval inferred for a variable relative to `ZERO = 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Interval {
    /// Tightest proven lower bound (`None` means unbounded below).
    pub(crate) lo: Option<i128>,
    /// Tightest proven upper bound (`None` means unbounded above).
    pub(crate) hi: Option<i128>,
}

impl Interval {
    /// Formats the interval as human-readable math notation.
    pub(crate) fn format(self) -> String {
        match (self.lo, self.hi) {
            (Some(lo), Some(hi)) if lo == hi => format!("== {lo}"),
            (Some(lo), Some(hi)) => format!("[{lo}, {hi}]"),
            (Some(lo), None) => format!("[{lo}, +inf)"),
            (None, Some(hi)) => format!("(-inf, {hi}]"),
            (None, None) => "(-inf, +inf)".to_owned(),
        }
    }
}

/// Minimal witness explaining why a constraint set is unsatisfiable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsatWitness {
    /// Minimal unsatisfiable subset (MUS) when `checked_atoms <= MUS_MAX_ATOMS`.
    pub(crate) core: Vec<ConstraintAtom>,
    /// Sum of edge weights around the detected negative cycle, if cyclic.
    pub(crate) cycle_weight: Option<i128>,
    /// Concise human-readable explanation of the contradiction.
    pub(crate) reason: String,
}

/// Result returned by [`solve_constraints`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsatCheckReport {
    /// `true` if all constraints are simultaneously satisfiable.
    pub(crate) sat: bool,
    /// Tightest proven intervals for every variable in the constraint system.
    pub(crate) intervals: BTreeMap<String, Interval>,
    /// Populated when `sat == false`.
    pub(crate) witness: Option<UnsatWitness>,
    /// Total number of input atoms checked.
    pub(crate) checked_atoms: usize,
}

// ---------------------------------------------------------------------------
// Constant integer expression evaluator (`i128` checked arithmetic)
// ---------------------------------------------------------------------------

/// Evaluates a constant integer expression using checked `i128` arithmetic.
///
/// Supports decimal, hexadecimal (`0x`), binary (`0b`), and octal (`0o`)
/// literals, `_` digit separators, common Rust/C integer type suffixes
/// (`usize`, `isize`, `u8`..`u128`, `i8`..`i128`, `u`, `ul`, `ull`, `l`, `ll`,
/// `z`, `uz`), unary `+`/`-`, parentheses, and binary `+`, `-`, `*`, `/`,
/// `<<`, `>>`.
pub(crate) fn eval_const_int_expr(expr: &str) -> Option<i128> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parser = ExprParser {
        bytes: trimmed.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_shift()?;
    parser.skip_ws();
    if parser.pos == parser.bytes.len() {
        Some(val)
    } else {
        None
    }
}

struct ExprParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ExprParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_shift(&mut self) -> Option<i128> {
        let mut lhs = self.parse_add()?;
        loop {
            self.skip_ws();
            if self.bytes[self.pos..].starts_with(b"<<") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let shift: u32 = rhs.try_into().ok()?;
                if shift >= 128 {
                    return None;
                }
                lhs = lhs.checked_shl(shift)?;
            } else if self.bytes[self.pos..].starts_with(b">>") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let shift: u32 = rhs.try_into().ok()?;
                if shift >= 128 {
                    return None;
                }
                lhs = lhs.checked_shr(shift)?;
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<i128> {
        let mut lhs = self.parse_mul()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.checked_add(rhs)?;
                }
                Some(b'-') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.checked_sub(rhs)?;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<i128> {
        let mut lhs = self.parse_unary()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = lhs.checked_mul(rhs)?;
                }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = lhs.checked_div(rhs)?;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<i128> {
        self.skip_ws();
        match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(b'-') => {
                self.pos += 1;
                let val = self.parse_unary()?;
                val.checked_neg()
            }
            Some(b'(') => {
                self.pos += 1;
                let val = self.parse_shift()?;
                self.skip_ws();
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    Some(val)
                } else {
                    None
                }
            }
            Some(b'0'..=b'9') => self.parse_literal(),
            _ => None,
        }
    }

    fn parse_literal(&mut self) -> Option<i128> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let token = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        parse_int_literal(token)
    }
}

fn strip_int_suffix(s: &str) -> &str {
    const SUFFIXES: &[&str] = &[
        "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
        "ULL", "ull", "LL", "ll", "UL", "ul", "UZ", "uz", "U", "u", "L", "l", "Z", "z",
    ];
    for suf in SUFFIXES {
        if let Some(stem) = s.strip_suffix(suf)
            && !stem.is_empty()
        {
            return stem.trim_end_matches('_');
        }
    }
    s
}

fn parse_int_literal(raw: &str) -> Option<i128> {
    if raw.is_empty() {
        return None;
    }
    let (radix, digits_with_suffix) =
        if let Some(r) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (16u32, r)
        } else if let Some(r) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
            (2u32, r)
        } else if let Some(r) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
            (8u32, r)
        } else {
            (10u32, raw)
        };

    let digits_raw = strip_int_suffix(digits_with_suffix);
    let cleaned: String = digits_raw.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    i128::from_str_radix(&cleaned, radix).ok()
}

// ---------------------------------------------------------------------------
// Constraint grammar parser
// ---------------------------------------------------------------------------

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'/' | b'-')
}

fn is_valid_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !is_ident_start(bytes[0]) {
        return false;
    }
    bytes[1..].iter().all(|&b| is_ident_continue(b))
}

fn split_rel_op(s: &str) -> Option<(&str, RelOp, &str)> {
    const OPS: &[(&str, RelOp)] = &[
        ("==", RelOp::Eq),
        ("!=", RelOp::Ne),
        ("<=", RelOp::Le),
        (">=", RelOp::Ge),
        ("<", RelOp::Lt),
        (">", RelOp::Gt),
    ];
    for &(tok, op) in OPS {
        if let Some(pos) = s.find(tok) {
            let lhs = s[..pos].trim();
            let rhs = s[pos + tok.len()..].trim();
            return Some((lhs, op, rhs));
        }
    }
    None
}

/// Parses a list of JSON string constraints with an explicit [`AtomPriority`].
pub(crate) fn parse_json_constraint_array(
    val: Option<&crate::json::JsonValue>,
    field_name: &str,
    origin: &str,
    priority: AtomPriority,
) -> Result<Vec<ConstraintAtom>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if matches!(v, crate::json::JsonValue::Null) {
        return Ok(Vec::new());
    }
    let crate::json::JsonValue::Array(items) = v else {
        return Err(format!(
            "'{field_name}' must be an array of constraint strings"
        ));
    };
    if items.len() > MAX_USER_CONSTRAINTS {
        return Err(format!(
            "'{field_name}' exceeds maximum of {MAX_USER_CONSTRAINTS} entries"
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let raw = item
            .as_str()
            .ok_or_else(|| format!("'{field_name}[{idx}]' must be a string"))?;
        let atom = parse_constraint_spec_with_priority(raw, &format!("{origin}[{idx}]"), priority)
            .map_err(|e| format!("invalid {field_name}[{idx}]: {e}"))?;
        out.push(atom);
    }
    Ok(out)
}

/// Parses a constraint specification string using default `UserInvariant` priority.
#[cfg(test)]
pub(crate) fn parse_constraint_spec(raw: &str, origin: &str) -> Result<ConstraintAtom, String> {
    parse_constraint_spec_with_priority(raw, origin, AtomPriority::UserInvariant)
}

/// Parses a constraint specification string with an explicit [`AtomPriority`].
///
/// Supported forms:
/// - Unary: `X == C`, `X != C`, `X <= C`, `X < C`, `X >= C`, `X > C`
/// - Range: `X in LO..=HI`, `X in LO..HI`
/// - Variable relation: `X <= Y`, `X < Y`, `X >= Y`, `X > Y`, `X == Y`, `X != Y`
/// - Difference: `X - Y <= C`, `X - Y < C`, `X - Y >= C`, `X - Y > C`, `X - Y == C`
/// - Offset: `X + C <= Y`, `X + C < Y`, `X + C == Y`
pub(crate) fn parse_constraint_spec_with_priority(
    raw: &str,
    origin: &str,
    priority: AtomPriority,
) -> Result<ConstraintAtom, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("empty constraint specification".to_owned());
    }

    // 1. Check `X in LO..=HI` / `X in LO..HI`
    if let Some((var_part, rest)) = text.split_once(" in ") {
        let var = var_part.trim();
        if !is_valid_ident(var) {
            return Err(format!(
                "invalid identifier '{var}' in range constraint '{text}'"
            ));
        }
        let range_str = rest.trim();
        let (lo_str, hi_str, inclusive) = if let Some((l, h)) = range_str.split_once("..=") {
            (l.trim(), h.trim(), true)
        } else if let Some((l, h)) = range_str.split_once("..") {
            (l.trim(), h.trim(), false)
        } else {
            return Err(format!("invalid range syntax '{range_str}' in '{text}'"));
        };
        let lo = eval_const_int_expr(lo_str)
            .ok_or_else(|| format!("invalid lower bound '{lo_str}' in '{text}'"))?;
        let raw_hi = eval_const_int_expr(hi_str)
            .ok_or_else(|| format!("invalid upper bound '{hi_str}' in '{text}'"))?;
        let hi = if inclusive {
            raw_hi
        } else {
            raw_hi.checked_sub(1).ok_or_else(|| {
                format!("i128 underflow computing exclusive upper bound in '{text}'")
            })?
        };
        return Ok(ConstraintAtom {
            raw: text.to_owned(),
            origin: origin.to_owned(),
            priority,
            kind: ConstraintKind::Range {
                var: var.to_owned(),
                lo,
                hi,
            },
        });
    }

    // 2. Relational operators
    let (lhs, op, rhs) =
        split_rel_op(text).ok_or_else(|| format!("missing relational operator in '{text}'"))?;

    // 2a. Difference LHS: `X - Y <op> C`
    if let Some((x_raw, y_raw)) = split_binary_ident_op(lhs, " - ") {
        let x = x_raw.trim();
        let y = y_raw.trim();
        if !is_valid_ident(x) || !is_valid_ident(y) {
            return Err(format!(
                "difference constraint LHS must be `IDENT - IDENT`, got '{lhs}'"
            ));
        }
        if op == RelOp::Ne {
            return Err(format!(
                "operator `!=` is not supported for difference constraint '{text}'"
            ));
        }
        let c = eval_const_int_expr(rhs)
            .ok_or_else(|| format!("invalid constant RHS '{rhs}' in '{text}'"))?;
        return Ok(ConstraintAtom {
            raw: text.to_owned(),
            origin: origin.to_owned(),
            priority,
            kind: ConstraintKind::Diff {
                x: x.to_owned(),
                y: y.to_owned(),
                op,
                c,
            },
        });
    }

    // 2b. Offset LHS: `X + C <op> Y` (normalized to `X - Y <op> -C`)
    if let Some((x_raw, c_raw)) = split_top_level_binop(lhs, '+') {
        let x = x_raw.trim();
        let y = rhs.trim();
        if !is_valid_ident(x) || !is_valid_ident(y) {
            return Err(format!(
                "offset constraint must have form `IDENT + CONST <op> IDENT`, got '{text}'"
            ));
        }
        if !matches!(op, RelOp::Le | RelOp::Lt | RelOp::Eq) {
            return Err(format!(
                "operator `{}` is not supported for offset constraint '{text}'",
                op.as_str()
            ));
        }
        let offset = eval_const_int_expr(c_raw.trim())
            .ok_or_else(|| format!("invalid constant offset '{c_raw}' in '{text}'"))?;
        let neg_c = offset
            .checked_neg()
            .ok_or_else(|| format!("i128 overflow negating offset in '{text}'"))?;
        return Ok(ConstraintAtom {
            raw: text.to_owned(),
            origin: origin.to_owned(),
            priority,
            kind: ConstraintKind::Diff {
                x: x.to_owned(),
                y: y.to_owned(),
                op,
                c: neg_c,
            },
        });
    }

    // 2c. Simple `IDENT <op> (IDENT | CONST)`
    if !is_valid_ident(lhs) {
        return Err(format!("invalid LHS identifier '{lhs}' in '{text}'"));
    }
    if is_valid_ident(rhs) {
        return Ok(ConstraintAtom {
            raw: text.to_owned(),
            origin: origin.to_owned(),
            priority,
            kind: ConstraintKind::VarRel {
                lhs: lhs.to_owned(),
                op,
                rhs: rhs.to_owned(),
            },
        });
    }
    let value = eval_const_int_expr(rhs)
        .ok_or_else(|| format!("invalid RHS constant or identifier '{rhs}' in '{text}'"))?;
    Ok(ConstraintAtom {
        raw: text.to_owned(),
        origin: origin.to_owned(),
        priority,
        kind: ConstraintKind::Unary {
            var: lhs.to_owned(),
            op,
            value,
        },
    })
}

fn split_binary_ident_op<'a>(s: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    s.split_once(sep)
}

fn split_top_level_binop(s: &str, op: char) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            c if c == op && depth == 0 && idx > 0 => {
                return Some((&s[..idx], &s[idx + c.len_utf8()..]));
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Workspace scalar constant extractor
// ---------------------------------------------------------------------------

/// Strips comments and string/char literals from source text while preserving
/// newline characters so line numbers remain exact.
fn strip_comments_and_strings(source: &str, lang: SourceLang) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let is_hash_comment = matches!(
        lang,
        SourceLang::Python | SourceLang::Toml | SourceLang::Yaml
    );

    while i < bytes.len() {
        let b = bytes[i];
        if !is_hash_comment && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if is_hash_comment && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !is_hash_comment && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        out.push('\n');
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn is_all_caps_const(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_uppercase() || bytes[0] == b'_') {
        return false;
    }
    bytes.iter().any(u8::is_ascii_uppercase)
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn split_ident_prefix(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut end = 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    Some((&s[..end], &s[end..]))
}

/// Extracts top-level/module scalar integer constants from `source`.
pub(crate) fn extract_workspace_scalar_constants(
    source: &str,
    lang: SourceLang,
    rel_path: &str,
    priority: AtomPriority,
) -> Vec<ExtractedConst> {
    let cleaned = strip_comments_and_strings(source, lang);
    let mut out = Vec::new();
    let mut in_go_const_block = false;

    for (idx, raw_line) in cleaned.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let extracted = match lang {
            SourceLang::Rust => extract_rust_const(line),
            SourceLang::CudaCpp => extract_c_like_const(line),
            SourceLang::TypeScript => extract_ts_js_const(line),
            SourceLang::Python => extract_python_const(raw_line),
            SourceLang::Go => {
                if line == "const (" || line.starts_with("const(") {
                    in_go_const_block = true;
                    None
                } else if in_go_const_block && line == ")" {
                    in_go_const_block = false;
                    None
                } else if in_go_const_block {
                    extract_go_const_body(line)
                } else {
                    extract_go_const_line(line)
                }
            }
            SourceLang::Markdown
            | SourceLang::Toml
            | SourceLang::Json
            | SourceLang::Yaml
            | SourceLang::Unknown => None,
        };

        if let Some((name, value)) = extracted {
            out.push(ExtractedConst {
                qualified_name: format!("{rel_path}::{name}"),
                name,
                value,
                rel_path: rel_path.to_owned(),
                line: line_no,
                priority,
            });
        }
    }

    out
}

fn extract_rust_const(line: &str) -> Option<(String, i128)> {
    let mut rest = line;
    if let Some(after_pub) = rest.strip_prefix("pub") {
        let after_pub = after_pub.trim_start();
        if let Some(after_paren) = after_pub.strip_prefix('(') {
            let close = after_paren.find(')')?;
            rest = after_paren[close + 1..].trim_start();
        } else {
            rest = after_pub;
        }
    }
    let after_const = rest
        .strip_prefix("const")?
        .strip_prefix(char::is_whitespace)?;
    let (name, after_name) = split_ident_prefix(after_const.trim_start())?;
    let after_colon = after_name.trim_start().strip_prefix(':')?;
    let (_ty, after_eq) = after_colon.split_once('=')?;
    let expr = after_eq.split(';').next()?.trim();
    let value = eval_const_int_expr(expr)?;
    Some((name.to_owned(), value))
}

fn extract_c_like_const(line: &str) -> Option<(String, i128)> {
    if let Some(after_hash) = line.strip_prefix('#') {
        let after_def = after_hash
            .trim_start()
            .strip_prefix("define")?
            .strip_prefix(char::is_whitespace)?;
        let (name, rest) = split_ident_prefix(after_def.trim_start())?;
        if rest.starts_with('(') {
            return None;
        }
        let expr = rest.trim();
        let value = eval_const_int_expr(expr)?;
        return Some((name.to_owned(), value));
    }

    let mut rest = line;
    loop {
        if let Some(r) = rest
            .strip_prefix("static")
            .and_then(|s| s.strip_prefix(char::is_whitespace))
        {
            rest = r.trim_start();
        } else if let Some(r) = rest
            .strip_prefix("inline")
            .and_then(|s| s.strip_prefix(char::is_whitespace))
        {
            rest = r.trim_start();
        } else {
            break;
        }
    }
    let after_constexpr = rest
        .strip_prefix("constexpr")?
        .strip_prefix(char::is_whitespace)?;
    let (lhs, rhs) = after_constexpr.split_once('=')?;
    let name = lhs.split_whitespace().last()?;
    if !is_valid_ident(name) {
        return None;
    }
    let expr = rhs.split(';').next()?.trim();
    let value = eval_const_int_expr(expr)?;
    Some((name.to_owned(), value))
}

fn extract_ts_js_const(line: &str) -> Option<(String, i128)> {
    let rest = line
        .strip_prefix("export ")
        .map(str::trim_start)
        .unwrap_or(line);
    let after_const = rest.strip_prefix("const ")?;
    let (name, after_name) = split_ident_prefix(after_const.trim_start())?;
    let (_maybe_ty, rhs) = after_name.split_once('=')?;
    let expr = rhs.split(';').next()?.trim();
    let value = eval_const_int_expr(expr)?;
    Some((name.to_owned(), value))
}

fn extract_python_const(raw_line: &str) -> Option<(String, i128)> {
    if raw_line.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let line = raw_line.trim();
    let (name, rest) = split_ident_prefix(line)?;
    if !is_all_caps_const(name) {
        return None;
    }
    let (_maybe_ty, rhs) = rest.split_once('=')?;
    let expr = rhs.trim();
    if expr.starts_with('=') {
        return None;
    }
    let value = eval_const_int_expr(expr)?;
    Some((name.to_owned(), value))
}

fn extract_go_const_line(line: &str) -> Option<(String, i128)> {
    let after_const = line
        .strip_prefix("const")?
        .strip_prefix(char::is_whitespace)?;
    extract_go_const_body(after_const.trim_start())
}

fn extract_go_const_body(line: &str) -> Option<(String, i128)> {
    let (name, rest) = split_ident_prefix(line)?;
    let (_maybe_ty, rhs) = rest.split_once('=')?;
    let expr = rhs.trim();
    let value = eval_const_int_expr(expr)?;
    Some((name.to_owned(), value))
}

/// Collects variable identifiers targeted by counterfactual `what_if` unary or range overrides.
pub(crate) fn collect_overridden_var_names(what_if_atoms: &[ConstraintAtom]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for atom in what_if_atoms {
        match &atom.kind {
            ConstraintKind::Unary { var, .. } | ConstraintKind::Range { var, .. } => {
                set.insert(var.clone());
            }
            ConstraintKind::VarRel { .. } | ConstraintKind::Diff { .. } => {}
        }
    }
    set
}

/// Assembles extracted workspace constants, `what_if` overrides, and `invariants`
/// into a sound, minimal [`ConstraintAtom`] vector ready for [`solve_constraints`].
pub(crate) fn assemble_pre_wave_atoms(
    consts: &[ExtractedConst],
    what_if_atoms: &[ConstraintAtom],
    invariant_atoms: &[ConstraintAtom],
) -> Vec<ConstraintAtom> {
    let mut referenced = BTreeSet::new();
    for a in what_if_atoms {
        a.collect_referenced_names(&mut referenced);
    }
    for a in invariant_atoms {
        a.collect_referenced_names(&mut referenced);
    }

    let overridden = collect_overridden_var_names(what_if_atoms);
    let mut name_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for c in consts {
        *name_counts.entry(c.name.as_str()).or_insert(0) += 1;
    }

    let mut atoms = Vec::new();
    for c in consts {
        let is_relevant = referenced.contains(&c.name) || referenced.contains(&c.qualified_name);
        if !is_relevant {
            continue;
        }
        let unambiguous = name_counts.get(c.name.as_str()).copied().unwrap_or(0) == 1;
        let is_overridden =
            overridden.contains(&c.qualified_name) || (unambiguous && overridden.contains(&c.name));
        let origin = format!("{}:{}", c.rel_path, c.line);

        if !is_overridden {
            if referenced.contains(&c.qualified_name) {
                atoms.push(ConstraintAtom {
                    raw: format!("{} == {}", c.qualified_name, c.value),
                    origin: origin.clone(),
                    priority: c.priority,
                    kind: ConstraintKind::Unary {
                        var: c.qualified_name.clone(),
                        op: RelOp::Eq,
                        value: c.value,
                    },
                });
            }
            if unambiguous && referenced.contains(&c.name) {
                atoms.push(ConstraintAtom {
                    raw: format!("{} == {}", c.name, c.value),
                    origin,
                    priority: c.priority,
                    kind: ConstraintKind::Unary {
                        var: c.name.clone(),
                        op: RelOp::Eq,
                        value: c.value,
                    },
                });
            }
        } else if unambiguous
            && referenced.contains(&c.qualified_name)
            && referenced.contains(&c.name)
        {
            atoms.push(ConstraintAtom {
                raw: format!("{} == {}", c.name, c.qualified_name),
                origin,
                priority: c.priority,
                kind: ConstraintKind::VarRel {
                    lhs: c.name.clone(),
                    op: RelOp::Eq,
                    rhs: c.qualified_name.clone(),
                },
            });
        }
    }

    atoms.extend(what_if_atoms.iter().cloned());
    atoms.extend(invariant_atoms.iter().cloned());
    atoms
}

// ---------------------------------------------------------------------------
// Unified Difference-Logic Bellman-Ford Solver & Deletion-Based MUS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Edge {
    /// Edge `from -> to` enforces `pot[to] - pot[from] <= weight`.
    from: usize,
    to: usize,
    weight: i128,
}

#[derive(Debug, Clone)]
struct Diseq {
    lhs: usize,
    rhs: usize,
    /// If `rhs == 0`, compares `var` against `const_val` (`pot[lhs] != const_val`).
    const_val: Option<i128>,
    atom_idx: usize,
}

enum InternalSolveResult {
    Sat(BTreeMap<String, Interval>),
    Unsat {
        cycle_weight: Option<i128>,
        reason: String,
    },
}

fn intern_var(vars: &mut BTreeMap<String, usize>, names: &mut Vec<String>, name: &str) -> usize {
    if let Some(&id) = vars.get(name) {
        return id;
    }
    let id = names.len();
    names.push(name.to_owned());
    vars.insert(name.to_owned(), id);
    id
}

struct DiffGraph {
    names: Vec<String>,
    edges: Vec<Edge>,
    diseqs: Vec<Diseq>,
}

fn build_graph(
    atoms: &[ConstraintAtom],
    active: &[usize],
) -> Result<DiffGraph, (Option<i128>, String)> {
    let mut vars: BTreeMap<String, usize> = BTreeMap::new();
    let mut names: Vec<String> = vec!["ZERO".to_owned()];
    let mut edges: Vec<Edge> = Vec::new();
    let mut diseqs: Vec<Diseq> = Vec::new();

    for &idx in active {
        let atom = &atoms[idx];
        match &atom.kind {
            ConstraintKind::Unary { var, op, value } => {
                let u = intern_var(&mut vars, &mut names, var);
                let v = *value;
                match op {
                    RelOp::Eq => {
                        let neg = v
                            .checked_neg()
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: 0,
                            to: u,
                            weight: v,
                        });
                        edges.push(Edge {
                            from: u,
                            to: 0,
                            weight: neg,
                        });
                    }
                    RelOp::Le => edges.push(Edge {
                        from: 0,
                        to: u,
                        weight: v,
                    }),
                    RelOp::Lt => {
                        let hi = v
                            .checked_sub(1)
                            .ok_or_else(|| (None, format!("i128 underflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: 0,
                            to: u,
                            weight: hi,
                        });
                    }
                    RelOp::Ge => {
                        let neg = v
                            .checked_neg()
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: u,
                            to: 0,
                            weight: neg,
                        });
                    }
                    RelOp::Gt => {
                        let lo = v
                            .checked_add(1)
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        let neg = lo
                            .checked_neg()
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: u,
                            to: 0,
                            weight: neg,
                        });
                    }
                    RelOp::Ne => diseqs.push(Diseq {
                        lhs: u,
                        rhs: 0,
                        const_val: Some(v),
                        atom_idx: idx,
                    }),
                }
            }
            ConstraintKind::Range { var, lo, hi } => {
                if lo > hi {
                    return Err((
                        hi.checked_sub(*lo),
                        format!("empty interval `{var}` in {lo}..={hi}"),
                    ));
                }
                let u = intern_var(&mut vars, &mut names, var);
                let neg_lo = lo
                    .checked_neg()
                    .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                edges.push(Edge {
                    from: 0,
                    to: u,
                    weight: *hi,
                });
                edges.push(Edge {
                    from: u,
                    to: 0,
                    weight: neg_lo,
                });
            }
            ConstraintKind::VarRel { lhs, op, rhs } => {
                let x = intern_var(&mut vars, &mut names, lhs);
                let y = intern_var(&mut vars, &mut names, rhs);
                match op {
                    RelOp::Eq => {
                        edges.push(Edge {
                            from: y,
                            to: x,
                            weight: 0,
                        });
                        edges.push(Edge {
                            from: x,
                            to: y,
                            weight: 0,
                        });
                    }
                    RelOp::Le => edges.push(Edge {
                        from: y,
                        to: x,
                        weight: 0,
                    }),
                    RelOp::Lt => edges.push(Edge {
                        from: y,
                        to: x,
                        weight: -1,
                    }),
                    RelOp::Ge => edges.push(Edge {
                        from: x,
                        to: y,
                        weight: 0,
                    }),
                    RelOp::Gt => edges.push(Edge {
                        from: x,
                        to: y,
                        weight: -1,
                    }),
                    RelOp::Ne => diseqs.push(Diseq {
                        lhs: x,
                        rhs: y,
                        const_val: None,
                        atom_idx: idx,
                    }),
                }
            }
            ConstraintKind::Diff { x, y, op, c } => {
                let u = intern_var(&mut vars, &mut names, x);
                let v = intern_var(&mut vars, &mut names, y);
                match op {
                    RelOp::Eq => {
                        let neg = c
                            .checked_neg()
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: v,
                            to: u,
                            weight: *c,
                        });
                        edges.push(Edge {
                            from: u,
                            to: v,
                            weight: neg,
                        });
                    }
                    RelOp::Le => edges.push(Edge {
                        from: v,
                        to: u,
                        weight: *c,
                    }),
                    RelOp::Lt => {
                        let w = c
                            .checked_sub(1)
                            .ok_or_else(|| (None, format!("i128 underflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: v,
                            to: u,
                            weight: w,
                        });
                    }
                    RelOp::Ge => {
                        let neg = c
                            .checked_neg()
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: u,
                            to: v,
                            weight: neg,
                        });
                    }
                    RelOp::Gt => {
                        let lo = c
                            .checked_add(1)
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        let neg = lo
                            .checked_neg()
                            .ok_or_else(|| (None, format!("i128 overflow in '{}'", atom.raw)))?;
                        edges.push(Edge {
                            from: u,
                            to: v,
                            weight: neg,
                        });
                    }
                    RelOp::Ne => {
                        return Err((
                            None,
                            format!("unsupported difference disequality '{}'", atom.raw),
                        ));
                    }
                }
            }
        }
    }

    Ok(DiffGraph {
        names,
        edges,
        diseqs,
    })
}

fn solve_subset(atoms: &[ConstraintAtom], active: &[usize]) -> InternalSolveResult {
    let DiffGraph {
        names,
        edges,
        diseqs,
    } = match build_graph(atoms, active) {
        Ok(g) => g,
        Err((w, reason)) => {
            return InternalSolveResult::Unsat {
                cycle_weight: w,
                reason,
            };
        }
    };

    let n = names.len();

    // Pass 1: Detect any negative cycle anywhere in the graph (init all dist = 0).
    let mut dist = vec![0i128; n];
    let mut parent: Vec<Option<(usize, i128)>> = vec![None; n];
    for iter in 0..n {
        let mut changed = false;
        let mut last_updated: Option<usize> = None;
        for &e in &edges {
            if let Some(cand) = dist[e.from].checked_add(e.weight)
                && cand < dist[e.to]
            {
                dist[e.to] = cand;
                parent[e.to] = Some((e.from, e.weight));
                changed = true;
                last_updated = Some(e.to);
            }
        }
        if !changed {
            break;
        }
        if iter + 1 == n
            && let Some(start_node) = last_updated
        {
            let (cycle_w, cycle_desc) = extract_cycle_info(start_node, &names, &parent);
            return InternalSolveResult::Unsat {
                cycle_weight: Some(cycle_w),
                reason: format!("negative cycle (weight {cycle_w}): {cycle_desc}"),
            };
        }
    }

    // Pass 2: Shortest paths from ZERO (0 -> u) give tightest upper bounds `hi[u]`.
    let hi = shortest_paths(n, 0, &edges, false);
    // Pass 3: Shortest paths to ZERO (u -> 0, reversed edges from 0) give `-lo[u]`.
    let neg_lo = shortest_paths(n, 0, &edges, true);

    let mut intervals = BTreeMap::new();
    for (u, name) in names.iter().enumerate().skip(1) {
        let lo = neg_lo[u].and_then(i128::checked_neg);
        intervals.insert(name.clone(), Interval { lo, hi: hi[u] });
    }

    // Pass 4: Exact disequality (`!=`) check.
    for d in &diseqs {
        if let Some(c) = d.const_val {
            if hi[d.lhs] == Some(c) && neg_lo[d.lhs].and_then(i128::checked_neg) == Some(c) {
                return InternalSolveResult::Unsat {
                    cycle_weight: None,
                    reason: format!(
                        "forced equality violates '{}': {} == {c}",
                        atoms[d.atom_idx].raw, names[d.lhs]
                    ),
                };
            }
        } else {
            if d.lhs == d.rhs {
                return InternalSolveResult::Unsat {
                    cycle_weight: None,
                    reason: format!("reflexive contradiction '{}'", atoms[d.atom_idx].raw),
                };
            }
            let x_val = hi[d.lhs]
                .zip(neg_lo[d.lhs].and_then(i128::checked_neg))
                .and_then(|(h, l)| if h == l { Some(h) } else { None });
            let y_val = hi[d.rhs]
                .zip(neg_lo[d.rhs].and_then(i128::checked_neg))
                .and_then(|(h, l)| if h == l { Some(h) } else { None });
            if let (Some(xv), Some(yv)) = (x_val, y_val)
                && xv == yv
            {
                return InternalSolveResult::Unsat {
                    cycle_weight: None,
                    reason: format!(
                        "forced equality violates '{}': {} == {} == {xv}",
                        atoms[d.atom_idx].raw, names[d.lhs], names[d.rhs]
                    ),
                };
            }
            let from_y = shortest_paths(n, d.rhs, &edges, false);
            let from_x = shortest_paths(n, d.lhs, &edges, false);
            if from_y[d.lhs].is_some_and(|w| w <= 0) && from_x[d.rhs].is_some_and(|w| w <= 0) {
                return InternalSolveResult::Unsat {
                    cycle_weight: Some(0),
                    reason: format!(
                        "transitive equality forces {} == {}, violating '{}'",
                        names[d.lhs], names[d.rhs], atoms[d.atom_idx].raw
                    ),
                };
            }
        }
    }

    InternalSolveResult::Sat(intervals)
}

fn shortest_paths(n: usize, src: usize, edges: &[Edge], reverse: bool) -> Vec<Option<i128>> {
    let mut dist: Vec<Option<i128>> = vec![None; n];
    dist[src] = Some(0);
    for _ in 0..n.saturating_sub(1) {
        let mut changed = false;
        for &e in edges {
            let (from, to) = if reverse {
                (e.to, e.from)
            } else {
                (e.from, e.to)
            };
            if let Some(d_from) = dist[from]
                && let Some(cand) = d_from.checked_add(e.weight)
                && dist[to].is_none_or(|cur| cand < cur)
            {
                dist[to] = Some(cand);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    dist
}

fn extract_cycle_info(
    start: usize,
    names: &[String],
    parent: &[Option<(usize, i128)>],
) -> (i128, String) {
    let n = names.len();
    let mut cur = start;
    for _ in 0..n {
        if let Some((prev, _)) = parent[cur] {
            cur = prev;
        } else {
            break;
        }
    }
    let entry = cur;
    let mut cycle_nodes = vec![names[entry].clone()];
    let mut weight = 0i128;
    for _ in 0..=n {
        let Some((prev, w)) = parent[cur] else {
            break;
        };
        weight = weight.saturating_add(w);
        cycle_nodes.push(names[prev].clone());
        cur = prev;
        if cur == entry {
            break;
        }
    }
    cycle_nodes.reverse();
    (weight, cycle_nodes.join(" -> "))
}

/// Solves a slice of [`ConstraintAtom`]s and extracts a deterministic minimal
/// unsatisfiable core (MUS) whenever the system is UNSAT and `atoms.len() <= 512`.
pub(crate) fn solve_constraints(atoms: &[ConstraintAtom]) -> UnsatCheckReport {
    let all_active: Vec<usize> = (0..atoms.len()).collect();
    match solve_subset(atoms, &all_active) {
        InternalSolveResult::Sat(intervals) => UnsatCheckReport {
            sat: true,
            intervals,
            witness: None,
            checked_atoms: atoms.len(),
        },
        InternalSolveResult::Unsat {
            cycle_weight,
            reason,
        } => {
            let core_indices = if atoms.len() <= MUS_MAX_ATOMS {
                extract_minimal_unsat_core(atoms)
            } else {
                all_active
            };
            let (final_weight, final_reason) = match solve_subset(atoms, &core_indices) {
                InternalSolveResult::Unsat {
                    cycle_weight: cw,
                    reason: r,
                } => (cw, r),
                InternalSolveResult::Sat(_) => (cycle_weight, reason),
            };
            let core = core_indices.into_iter().map(|i| atoms[i].clone()).collect();
            UnsatCheckReport {
                sat: false,
                intervals: BTreeMap::new(),
                witness: Some(UnsatWitness {
                    core,
                    cycle_weight: final_weight,
                    reason: final_reason,
                }),
                checked_atoms: atoms.len(),
            }
        }
    }
}

/// Deterministic deletion-based MUS minimization.
///
/// Attempts to drop atoms in ascending [`AtomPriority`] order (removing
/// background/extracted constants before user `what_if` and `invariants`).
pub(crate) fn extract_minimal_unsat_core(atoms: &[ConstraintAtom]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..atoms.len()).collect();
    order.sort_by_key(|&i| (atoms[i].priority, std::cmp::Reverse(i)));

    let mut active: BTreeSet<usize> = (0..atoms.len()).collect();
    for idx in order {
        active.remove(&idx);
        let probe: Vec<usize> = active.iter().copied().collect();
        if matches!(solve_subset(atoms, &probe), InternalSolveResult::Sat(_)) {
            active.insert(idx);
        }
    }
    active.into_iter().collect()
}

/// Formats an [`UnsatCheckReport`] as the pre-wave report section appended by
/// `impact_check` and included in `apply_transaction` error messages.
pub(crate) fn format_unsat_report(report: &UnsatCheckReport) -> String {
    let mut out = String::new();
    out.push_str("=== [Pre-Wave What-If & UNSAT Check] ===\n");
    if report.sat {
        out.push_str(&format!(
            "Status: SAT ({} constraint atoms verified)\n",
            report.checked_atoms
        ));
        if !report.intervals.is_empty() {
            out.push_str("Tightened intervals:\n");
            for (name, iv) in &report.intervals {
                out.push_str(&format!("  - {name}: {}\n", iv.format()));
            }
        }
    } else if let Some(w) = &report.witness {
        out.push_str(&format!(
            "Status: UNSAT ({} atoms checked; minimal core size = {})\n",
            report.checked_atoms,
            w.core.len()
        ));
        if let Some(cw) = w.cycle_weight {
            out.push_str(&format!("Cycle weight: {cw}\n"));
        }
        out.push_str(&format!("Reason: {}\n", w.reason));
        out.push_str("Minimal unsatisfiable core:\n");
        for atom in &w.core {
            out.push_str(&format!("  - {}  [{}]\n", atom.raw, atom.origin));
        }
    } else {
        out.push_str("Status: UNSAT\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eval_const_int_expr_formats_and_ops() {
        assert_eq!(eval_const_int_expr("16_384"), Some(16_384));
        assert_eq!(eval_const_int_expr("16 * 1024"), Some(16_384));
        assert_eq!(eval_const_int_expr("1 << 16"), Some(65_536));
        assert_eq!(eval_const_int_expr("4 * 1024 * 1024"), Some(4_194_304));
        assert_eq!(eval_const_int_expr("0x100usize"), Some(256));
        assert_eq!(eval_const_int_expr("0b1010_0101u8"), Some(165));
        assert_eq!(eval_const_int_expr("0o755"), Some(493));
        assert_eq!(eval_const_int_expr("((64 + 16) * 2) >> 1"), Some(80));
        assert_eq!(eval_const_int_expr("-42i64"), Some(-42));
        assert_eq!(eval_const_int_expr("10 / 0"), None);
        assert_eq!(eval_const_int_expr("1 << 128"), None);
    }

    #[test]
    fn test_parse_constraint_grammar() {
        let a = parse_constraint_spec("RING_BYTES in 64..=4096", "invariant").unwrap();
        assert_eq!(
            a.kind,
            ConstraintKind::Range {
                var: "RING_BYTES".to_owned(),
                lo: 64,
                hi: 4096
            }
        );

        let b = parse_constraint_spec("IDX in 0..10", "invariant").unwrap();
        assert_eq!(
            b.kind,
            ConstraintKind::Range {
                var: "IDX".to_owned(),
                lo: 0,
                hi: 9
            }
        );

        let c = parse_constraint_spec("A - B <= 16", "invariant").unwrap();
        assert_eq!(
            c.kind,
            ConstraintKind::Diff {
                x: "A".to_owned(),
                y: "B".to_owned(),
                op: RelOp::Le,
                c: 16
            }
        );

        let d = parse_constraint_spec("HEAD + 8 <= TAIL", "invariant").unwrap();
        assert_eq!(
            d.kind,
            ConstraintKind::Diff {
                x: "HEAD".to_owned(),
                y: "TAIL".to_owned(),
                op: RelOp::Le,
                c: -8
            }
        );
    }

    #[test]
    fn test_extract_constants_multilang() {
        let rust_src = r#"
            // const IGNORED: usize = 999;
            pub const BUF_SIZE: usize = 16 * 1024;
            pub(crate) const MAX_SLOTS: u32 = 1 << 6;
            const TAG: &str = "const FAKE: usize = 1;";
        "#;
        let rs = extract_workspace_scalar_constants(
            rust_src,
            SourceLang::Rust,
            "src/buf.rs",
            AtomPriority::Extracted,
        );
        assert_eq!(rs.len(), 2);
        assert_eq!(rs[0].name, "BUF_SIZE");
        assert_eq!(rs[0].value, 16_384);
        assert_eq!(rs[1].name, "MAX_SLOTS");
        assert_eq!(rs[1].value, 64);

        let cuda_src = r#"
            #define BLOCK_DIM 256
            #define ADD(a, b) ((a) + (b))
            static constexpr size_t SHARED_BYTES = 4 * 1024;
        "#;
        let cu = extract_workspace_scalar_constants(
            cuda_src,
            SourceLang::CudaCpp,
            "kernels/gemm.cu",
            AtomPriority::Extracted,
        );
        assert_eq!(cu.len(), 2);
        assert_eq!(cu[0].name, "BLOCK_DIM");
        assert_eq!(cu[0].value, 256);
        assert_eq!(cu[1].name, "SHARED_BYTES");
        assert_eq!(cu[1].value, 4_096);

        let py_src = "MAX_BATCH = 32\n# FOO = 1\nlower = 5\n";
        let py = extract_workspace_scalar_constants(
            py_src,
            SourceLang::Python,
            "train.py",
            AtomPriority::Extracted,
        );
        assert_eq!(py.len(), 1);
        assert_eq!(py[0].name, "MAX_BATCH");
        assert_eq!(py[0].value, 32);

        let go_src = "const (\n  PORT = 8080\n  TIMEOUT = 30\n)\n";
        let go = extract_workspace_scalar_constants(
            go_src,
            SourceLang::Go,
            "srv.go",
            AtomPriority::Extracted,
        );
        assert_eq!(go.len(), 2);
        assert_eq!(go[0].name, "PORT");
        assert_eq!(go[0].value, 8080);

        let ts_src = "export const PAGE_SIZE = 4096;\n";
        let ts = extract_workspace_scalar_constants(
            ts_src,
            SourceLang::TypeScript,
            "cfg.ts",
            AtomPriority::Extracted,
        );
        assert_eq!(ts.len(), 1);
        assert_eq!(ts[0].value, 4096);
    }

    #[test]
    fn test_solve_sat_tightened_intervals() {
        let atoms = vec![
            parse_constraint_spec("A in 10..=50", "inv").unwrap(),
            parse_constraint_spec("B <= 30", "inv").unwrap(),
            parse_constraint_spec("A <= B", "inv").unwrap(),
        ];
        let report = solve_constraints(&atoms);
        assert!(report.sat);
        assert_eq!(
            report.intervals.get("A").copied(),
            Some(Interval {
                lo: Some(10),
                hi: Some(30)
            })
        );
        assert_eq!(
            report.intervals.get("B").copied(),
            Some(Interval {
                lo: Some(10),
                hi: Some(30)
            })
        );
    }

    #[test]
    fn test_solve_unsat_transitive_difference_and_mus() {
        let atoms = vec![
            parse_constraint_spec_with_priority(
                "UNRELATED == 999",
                "bg.rs:1",
                AtomPriority::Background,
            )
            .unwrap(),
            parse_constraint_spec_with_priority("A >= 100", "a.rs:1", AtomPriority::Extracted)
                .unwrap(),
            parse_constraint_spec_with_priority(
                "A - B <= -20",
                "inv1",
                AtomPriority::UserInvariant,
            )
            .unwrap(),
            parse_constraint_spec_with_priority("B <= 110", "inv2", AtomPriority::UserInvariant)
                .unwrap(),
        ];
        let report = solve_constraints(&atoms);
        assert!(!report.sat);
        let witness = report.witness.expect("expected witness");
        assert_eq!(witness.core.len(), 3);
        assert_eq!(witness.cycle_weight, Some(-10));
        assert!(witness.core.iter().all(|a| a.raw != "UNRELATED == 999"));
    }

    #[test]
    fn test_solve_unsat_negative_cycle_unanchored() {
        let atoms = vec![
            parse_constraint_spec("X < Y", "inv1").unwrap(),
            parse_constraint_spec("Y < Z", "inv2").unwrap(),
            parse_constraint_spec("Z < X", "inv3").unwrap(),
        ];
        let report = solve_constraints(&atoms);
        assert!(!report.sat);
        let w = report.witness.unwrap();
        assert_eq!(w.core.len(), 3);
        assert_eq!(w.cycle_weight, Some(-3));
    }

    #[test]
    fn test_solve_unsat_disequality_unary_and_relational() {
        let unary = vec![
            parse_constraint_spec("X == 42", "src.rs:1").unwrap(),
            parse_constraint_spec("X != 42", "inv").unwrap(),
        ];
        let r1 = solve_constraints(&unary);
        assert!(!r1.sat);
        assert_eq!(r1.witness.unwrap().core.len(), 2);

        let rel = vec![
            parse_constraint_spec("X == Y", "inv1").unwrap(),
            parse_constraint_spec("X != Y", "inv2").unwrap(),
        ];
        let r2 = solve_constraints(&rel);
        assert!(!r2.sat);
        assert_eq!(r2.witness.unwrap().core.len(), 2);
    }

    #[test]
    fn test_what_if_override_replaces_extracted_constant() {
        let consts = vec![ExtractedConst {
            name: "BUF".to_owned(),
            qualified_name: "src/buf.rs::BUF".to_owned(),
            value: 1024,
            rel_path: "src/buf.rs".to_owned(),
            line: 3,
            priority: AtomPriority::Extracted,
        }];
        let what_if = vec![
            parse_constraint_spec_with_priority(
                "BUF == 2048",
                "what_if[0]",
                AtomPriority::UserWhatIf,
            )
            .unwrap(),
        ];
        let invs = vec![
            parse_constraint_spec_with_priority(
                "BUF <= 1500",
                "invariant[0]",
                AtomPriority::UserInvariant,
            )
            .unwrap(),
        ];
        let atoms = assemble_pre_wave_atoms(&consts, &what_if, &invs);

        let report = solve_constraints(&atoms);
        assert!(!report.sat);
        let text = format_unsat_report(&report);
        assert!(text.contains("=== [Pre-Wave What-If & UNSAT Check] ==="));
        assert!(text.contains("Status: UNSAT"));
        assert!(text.contains("BUF == 2048"));
    }
}
