#![forbid(unsafe_code)]
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use crate::config::Config;
use crate::json::JsonValue;
use crate::mcp::{ExecContext, ToolError, invoke_inner_tool};
use crate::tasks::TaskManager;

const MAX_CODE_BYTES: usize = 65_536;
const MAX_GAS_STEPS: usize = 50_000;
const MAX_TOOL_CALLS: usize = 32;
const MAX_STRING_BYTES: usize = 1_048_576;
const MAX_CALL_DEPTH: usize = 32;
const MAX_OUTPUT_BYTES: usize = 65_536;
const CANCEL_CHECK_INTERVAL: usize = 256;
const MAX_SERIALIZE_DEPTH: usize = 64;
const MAX_SERIALIZE_NODES: usize = 50_000;
const MAX_SERIALIZE_STR_BYTES: usize = MAX_OUTPUT_BYTES * 2;
const MAX_ARRAY_LEN: usize = 65_536;
const MAX_OBJECT_KEYS: usize = 16_384;
const MAX_VM_ALLOC_ELEMS: usize = 200_000;
const MAX_PARSE_DEPTH: usize = 128;
const MAX_EVAL_DEPTH: usize = 128;

fn jstr_prop(desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::str("string")),
        ("description", JsonValue::str(desc)),
    ])
}

pub(crate) fn code_mode_tool_def() -> JsonValue {
    let any_obj = JsonValue::object(vec![
        ("type", JsonValue::str("object")),
        ("additionalProperties", JsonValue::Bool(true)),
    ]);
    let step_props = JsonValue::object(vec![
        (
            "id",
            JsonValue::object(vec![("type", JsonValue::str("string"))]),
        ),
        (
            "tool",
            JsonValue::object(vec![("type", JsonValue::str("string"))]),
        ),
        ("arguments", any_obj.clone()),
        ("args", any_obj),
        (
            "continue_on_error",
            JsonValue::object(vec![("type", JsonValue::str("boolean"))]),
        ),
    ]);
    let steps_schema = JsonValue::object(vec![
        ("type", JsonValue::str("array")),
        ("minItems", JsonValue::int(1)),
        ("maxItems", JsonValue::int(MAX_TOOL_CALLS as i64)),
        (
            "description",
            JsonValue::str(
                "Declarative 1-RTT tool pipeline; string values in `arguments` may interpolate prior outputs via `${0.lease_token}` or `${step_id.field}`.",
            ),
        ),
        (
            "items",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                ("additionalProperties", JsonValue::Bool(false)),
                ("required", JsonValue::Array(vec![JsonValue::str("tool")])),
                ("properties", step_props),
            ]),
        ),
    ]);
    JsonValue::object(vec![
        ("name", JsonValue::str("code_mode")),
        (
            "description",
            JsonValue::str(
                "Execute a multi-tool workflow in 1 RTT inside an in-process sandboxed interpreter (`code` JavaScript subset calling `tools.<name>(args)`) or a declarative JSON pipeline (`steps` with `${step_id.field}` interpolation). Enforces all workspace mount, `--no-exec`, and `claim_scope` ownership guards without dumping intermediate outputs into model context.",
            ),
        ),
        (
            "inputSchema",
            JsonValue::object(vec![
                ("type", JsonValue::str("object")),
                ("additionalProperties", JsonValue::Bool(false)),
                ("required", JsonValue::Array(vec![])),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "code",
                            jstr_prop(
                                "Sandboxed JavaScript-subset script calling `tools.<tool_name>(argsObj)` (supports `const`/`let`, `await`, objects/arrays, template literals, `for..of`, `if/else`, `while`, `try/catch`, arrow callbacks with `.map`/`.filter`/`.find`, `JSON.parse`/`stringify`, `console.log`, and `return`).",
                            ),
                        ),
                        ("steps", steps_schema),
                    ]),
                ),
            ]),
        ),
    ])
}

pub(crate) fn tool_code_mode_ctx(
    args: &JsonValue,
    config: &Config,
    tasks: &Arc<TaskManager>,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if ctx.is_cancelled() {
        return Err(ToolError::Cancelled(ctx.cancel_reason()));
    }
    if args.as_object().is_none() {
        return Err(ToolError::Message(
            "code_mode arguments must be an object".into(),
        ));
    }
    let code_arg = args.get("code").filter(|v| !matches!(v, JsonValue::Null));
    let steps_arg = args.get("steps").filter(|v| !matches!(v, JsonValue::Null));
    match (code_arg, steps_arg) {
        (Some(_), Some(_)) => Err(ToolError::Message(
            "code_mode accepts either `code` or `steps`, not both".into(),
        )),
        (None, None) => Err(ToolError::Message(
            "code_mode requires either `code` or `steps`".into(),
        )),
        (Some(v), None) => {
            let code = v
                .as_str()
                .ok_or_else(|| ToolError::Message("`code` must be a string".into()))?;
            if code.len() > MAX_CODE_BYTES {
                return Err(ToolError::Message(format!(
                    "code exceeds maximum size ({MAX_CODE_BYTES} bytes)"
                )));
            }
            run_js_mode(code, config, tasks, ctx)
        }
        (None, Some(JsonValue::Array(steps))) => run_steps_mode(steps, config, tasks, ctx),
        (None, Some(_)) => Err(ToolError::Message("`steps` must be an array".into())),
    }
}

fn cap_utf8(s: String, max_bytes: usize) -> String {
    crate::tx_engine::truncate_head_tail_utf8(&s, max_bytes).0
}

// ---------- Mode A: Declarative JSON pipeline ----------

struct StepRec {
    id: Option<String>,
    ok: bool,
    output: String,
    parsed: Option<JsonValue>,
}

fn run_steps_mode(
    steps: &[JsonValue],
    config: &Config,
    tasks: &Arc<TaskManager>,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    if steps.is_empty() {
        return Err(ToolError::Message(
            "`steps` must contain at least 1 step".into(),
        ));
    }
    if steps.len() > MAX_TOOL_CALLS {
        return Err(ToolError::Message(format!(
            "`steps` exceeds maximum of {MAX_TOOL_CALLS} steps"
        )));
    }
    let mut history: Vec<StepRec> = Vec::with_capacity(steps.len());
    let mut results: Vec<JsonValue> = Vec::with_capacity(steps.len());
    for (i, step) in steps.iter().enumerate() {
        if ctx.is_cancelled() {
            return Err(ToolError::Cancelled(ctx.cancel_reason()));
        }
        if step.as_object().is_none() {
            return Err(ToolError::Message(format!("step[{i}] must be an object")));
        }
        let tool = step
            .get("tool")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolError::Message(format!("step[{i}] requires non-empty `tool`")))?;
        let id = step
            .get("id")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let cont = step
            .get("continue_on_error")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let raw_args = step
            .get("arguments")
            .or_else(|| step.get("args"))
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(HashMap::new()));
        if raw_args.as_object().is_none() {
            return Err(ToolError::Message(format!(
                "step[{i}] `arguments` must be an object"
            )));
        }
        let resolved = interpolate_json(&raw_args, &history).map_err(|e| {
            ToolError::Message(format!("step[{i}] ({tool}) interpolation error: {e}"))
        })?;
        match invoke_inner_tool(tool, &resolved, config, tasks, ctx) {
            Ok(out) => {
                let mut e = vec![
                    ("index", JsonValue::int(i as i64)),
                    ("tool", JsonValue::str(tool)),
                    ("ok", JsonValue::Bool(true)),
                    ("output", JsonValue::str(&out)),
                ];
                if let Some(ref sid) = id {
                    e.push(("id", JsonValue::str(sid)));
                }
                results.push(JsonValue::object(e));
                let parsed = JsonValue::parse(&out).ok();
                history.push(StepRec {
                    id,
                    ok: true,
                    output: out,
                    parsed,
                });
            }
            Err(ToolError::Cancelled(r)) => return Err(ToolError::Cancelled(r)),
            Err(ToolError::Message(m)) => {
                if !cont {
                    return Err(ToolError::Message(format!(
                        "step[{i}] ({tool}) failed: {m}"
                    )));
                }
                let mut e = vec![
                    ("index", JsonValue::int(i as i64)),
                    ("tool", JsonValue::str(tool)),
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::str(&m)),
                ];
                if let Some(ref sid) = id {
                    e.push(("id", JsonValue::str(sid)));
                }
                results.push(JsonValue::object(e));
                history.push(StepRec {
                    id,
                    ok: false,
                    output: m,
                    parsed: None,
                });
            }
        }
    }
    let out = JsonValue::object(vec![
        ("status", JsonValue::str("ok")),
        ("steps_executed", JsonValue::int(results.len() as i64)),
        ("results", JsonValue::Array(results)),
    ])
    .to_json_string();
    Ok(cap_utf8(out, MAX_OUTPUT_BYTES))
}

fn interpolate_json(val: &JsonValue, history: &[StepRec]) -> Result<JsonValue, String> {
    match val {
        JsonValue::String(s) => Ok(JsonValue::String(interpolate_str(s, history)?)),
        JsonValue::Array(arr) => arr
            .iter()
            .map(|v| interpolate_json(v, history))
            .collect::<Result<Vec<_>, _>>()
            .map(JsonValue::Array),
        JsonValue::Object(map) => {
            let mut out = HashMap::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), interpolate_json(v, history)?);
            }
            Ok(JsonValue::Object(out))
        }
        other => Ok(other.clone()),
    }
}

fn interpolate_str(s: &str, history: &[StepRec]) -> Result<String, String> {
    let (mut out, mut rest) = (String::with_capacity(s.len()), s);
    while let Some(pos) = rest.find("${") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| "unclosed `${...}` template".to_string())?;
        let resolved = resolve_step_ref(after[..end].trim(), history)?;
        if out.len().saturating_add(resolved.len()) > MAX_STRING_BYTES {
            return Err("interpolated string exceeds maximum size".into());
        }
        out.push_str(&resolved);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn resolve_step_ref(expr: &str, history: &[StepRec]) -> Result<String, String> {
    if expr.is_empty() {
        return Err("empty `${}` reference".into());
    }
    let mut parts = expr.split('.');
    let head = parts.next().unwrap_or("");
    let rec = if let Ok(idx) = head.parse::<usize>() {
        history
            .get(idx)
            .ok_or_else(|| format!("step index `{idx}` not found"))?
    } else {
        history
            .iter()
            .rev()
            .find(|r| r.id.as_deref() == Some(head))
            .ok_or_else(|| format!("step id `{head}` not found"))?
    };
    if !rec.ok {
        return Err(format!("referenced step `{head}` failed"));
    }
    let path: Vec<&str> = parts.collect();
    if path.is_empty() {
        return Ok(rec.output.clone());
    }
    let mut cur = rec
        .parsed
        .as_ref()
        .ok_or_else(|| format!("step `{head}` output is not valid JSON"))?;
    for seg in path {
        cur = match cur {
            JsonValue::Object(m) => m
                .get(seg)
                .ok_or_else(|| format!("field `{seg}` missing in `{expr}`"))?,
            JsonValue::Array(a) => {
                let idx = seg
                    .parse::<usize>()
                    .map_err(|_| format!("invalid array index `{seg}` in `{expr}`"))?;
                a.get(idx)
                    .ok_or_else(|| format!("array index `{idx}` out of bounds in `{expr}`"))?
            }
            _ => return Err(format!("cannot traverse `{seg}` in `{expr}`")),
        };
    }
    Ok(match cur {
        JsonValue::String(s) => s.clone(),
        other => other.to_json_string(),
    })
}

// ---------- Mode B: Gas-limited JS-subset VM ----------
#[derive(Debug, Clone, PartialEq)]
enum TmplPart {
    Lit(String),
    Expr(String),
}
#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    Template(Vec<TmplPart>),
    Ident(String),
    Const,
    Let,
    Var,
    Function,
    Async,
    Await,
    Return,
    If,
    Else,
    While,
    For,
    Of,
    Break,
    Continue,
    Try,
    Catch,
    Throw,
    True,
    False,
    Null,
    Undef,
    Typeof,
    Arrow,
    EqEqEq,
    NotEqEq,
    EqEq,
    NotEq,
    Le,
    Ge,
    And,
    Or,
    Nullish,
    OptChain,
    PlusEq,
    MinusEq,
    PlusPlus,
    MinusMinus,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Lt,
    Gt,
    Bang,
    Eq,
    Question,
    Colon,
    Dot,
    Comma,
    Semi,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Eof,
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let b = src.as_bytes();
    let (mut i, mut toks) = (0usize, Vec::new());
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            let rel = src[i..]
                .find("*/")
                .ok_or_else(|| "unterminated block comment".to_string())?;
            i += rel + 2;
            continue;
        }
        if c == b'"' || c == b'\'' {
            let (s, n) = lex_str(src, i, c)?;
            i = n;
            toks.push(Tok::Str(s));
            continue;
        }
        if c == b'`' {
            let (p, n) = lex_tmpl(src, i, 0)?;
            i = n;
            toks.push(Tok::Template(p));
            continue;
        }
        if c.is_ascii_digit() {
            let st = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() {
                i += 1;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
            }
            toks.push(Tok::Num(
                src[st..i]
                    .parse()
                    .map_err(|_| format!("invalid number `{}`", &src[st..i]))?,
            ));
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            toks.push(match &src[st..i] {
                "const" => Tok::Const,
                "let" => Tok::Let,
                "var" => Tok::Var,
                "function" => Tok::Function,
                "async" => Tok::Async,
                "await" => Tok::Await,
                "return" => Tok::Return,
                "if" => Tok::If,
                "else" => Tok::Else,
                "while" => Tok::While,
                "for" => Tok::For,
                "of" => Tok::Of,
                "break" => Tok::Break,
                "continue" => Tok::Continue,
                "try" => Tok::Try,
                "catch" => Tok::Catch,
                "throw" => Tok::Throw,
                "true" => Tok::True,
                "false" => Tok::False,
                "null" => Tok::Null,
                "undefined" => Tok::Undef,
                "typeof" => Tok::Typeof,
                w => Tok::Ident(w.to_string()),
            });
            continue;
        }
        let r = &src[i..];
        let multi: &[(&str, Tok)] = &[
            ("===", Tok::EqEqEq),
            ("!==", Tok::NotEqEq),
            ("=>", Tok::Arrow),
            ("==", Tok::EqEq),
            ("!=", Tok::NotEq),
            ("<=", Tok::Le),
            (">=", Tok::Ge),
            ("&&", Tok::And),
            ("||", Tok::Or),
            ("??", Tok::Nullish),
            ("?.", Tok::OptChain),
            ("+=", Tok::PlusEq),
            ("-=", Tok::MinusEq),
            ("++", Tok::PlusPlus),
            ("--", Tok::MinusMinus),
        ];
        if let Some((pat, tok)) = multi.iter().find(|(p, _)| r.starts_with(p)) {
            toks.push(tok.clone());
            i += pat.len();
            continue;
        }
        toks.push(match c {
            b'+' => Tok::Plus,
            b'-' => Tok::Minus,
            b'*' => Tok::Star,
            b'/' => Tok::Slash,
            b'%' => Tok::Percent,
            b'<' => Tok::Lt,
            b'>' => Tok::Gt,
            b'!' => Tok::Bang,
            b'=' => Tok::Eq,
            b'?' => Tok::Question,
            b':' => Tok::Colon,
            b'.' => Tok::Dot,
            b',' => Tok::Comma,
            b';' => Tok::Semi,
            b'(' => Tok::LParen,
            b')' => Tok::RParen,
            b'{' => Tok::LBrace,
            b'}' => Tok::RBrace,
            b'[' => Tok::LBracket,
            b']' => Tok::RBracket,
            _ => return Err(format!("unexpected character `{}`", c as char)),
        });
        i += 1;
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

fn unesc(ch: char) -> char {
    match ch {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        other => other,
    }
}

fn lex_str(src: &str, start: usize, quote: u8) -> Result<(String, usize), String> {
    let (mut i, mut out) = (start + 1, String::new());
    while i < src.len() {
        let ch = src[i..].chars().next().unwrap();
        if ch as u32 == quote as u32 {
            return Ok((out, i + 1));
        }
        i += ch.len_utf8();
        if ch == '\\' {
            let esc = src[i..]
                .chars()
                .next()
                .ok_or_else(|| "unterminated escape".to_string())?;
            i += esc.len_utf8();
            out.push(unesc(esc));
        } else {
            out.push(ch);
        }
    }
    Err("unterminated string literal".into())
}

fn lex_tmpl(src: &str, start: usize, tmpl_depth: usize) -> Result<(Vec<TmplPart>, usize), String> {
    if tmpl_depth >= MAX_PARSE_DEPTH {
        return Err(format!(
            "maximum template nesting depth exceeded ({MAX_PARSE_DEPTH})"
        ));
    }
    let b = src.as_bytes();
    let (mut i, mut parts, mut lit) = (start + 1, Vec::new(), String::new());
    while i < b.len() {
        if b[i] == b'`' {
            if !lit.is_empty() {
                parts.push(TmplPart::Lit(lit));
            }
            return Ok((parts, i + 1));
        }
        if b[i] == b'$' && i + 1 < b.len() && b[i + 1] == b'{' {
            if !lit.is_empty() {
                parts.push(TmplPart::Lit(std::mem::take(&mut lit)));
            }
            i += 2;
            let st = i;
            let mut depth = 1usize;
            while i < b.len() && depth > 0 {
                match b[i] {
                    b'{' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' => {
                        depth -= 1;
                        if depth > 0 {
                            i += 1;
                        }
                    }
                    b'"' | b'\'' => {
                        i = lex_str(src, i, b[i])?.1;
                    }
                    b'`' => {
                        i = lex_tmpl(src, i, tmpl_depth + 1)?.1;
                    }
                    _ => {
                        i += src[i..].chars().next().unwrap().len_utf8();
                    }
                }
            }
            if depth != 0 {
                return Err("unterminated template expression".into());
            }
            parts.push(TmplPart::Expr(src[st..i].to_string()));
            i += 1;
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
        if ch == '\\' {
            let esc = src[i..]
                .chars()
                .next()
                .ok_or_else(|| "unterminated escape".to_string())?;
            i += esc.len_utf8();
            lit.push(unesc(esc));
        } else {
            lit.push(ch);
        }
    }
    Err("unterminated template literal".into())
}

#[derive(Debug, Clone)]
enum Pat {
    Ident(String),
    Obj(Vec<(String, String)>),
    Arr(Vec<String>),
}
#[derive(Debug, Clone, Copy)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Lt,
    Le,
    Gt,
    Ge,
    EqEq,
    NotEq,
    StrictEq,
    StrictNe,
    And,
    Or,
    Nullish,
}
#[derive(Debug, Clone, Copy)]
enum UnOp {
    Neg,
    Pos,
    Not,
    Typeof,
}
#[derive(Debug, Clone)]
enum Stmt {
    Block(Vec<Stmt>),
    Decl(Pat, Expr),
    Expr(Expr),
    Return(Option<Expr>),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    ForOf(String, Expr, Box<Stmt>),
    ForC(Option<Box<Stmt>>, Option<Expr>, Option<Expr>, Box<Stmt>),
    Break,
    Continue,
    TryCatch(Vec<Stmt>, Option<String>, Vec<Stmt>),
    Throw(Expr),
    FnDecl(String, Vec<String>, Vec<Stmt>),
}
#[derive(Debug, Clone)]
enum Expr {
    Null,
    Undef,
    Bool(bool),
    Num(f64),
    Str(String),
    Template(Vec<TmplPart>),
    Ident(String),
    Array(Vec<Expr>),
    Object(Vec<(String, Expr)>),
    Fn(Vec<String>, Vec<Stmt>),
    Unary(UnOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Member(Box<Expr>, String, bool),
    Index(Box<Expr>, Box<Expr>, bool),
    Call(Box<Expr>, Vec<Expr>, bool),
    Assign(Box<Expr>, Option<BinOp>, Box<Expr>),
    Update(Box<Expr>, bool, bool),
}

fn bin_prec(t: &Tok) -> Option<(u8, BinOp)> {
    Some(match t {
        Tok::Nullish => (1, BinOp::Nullish),
        Tok::Or => (2, BinOp::Or),
        Tok::And => (3, BinOp::And),
        Tok::EqEqEq => (4, BinOp::StrictEq),
        Tok::NotEqEq => (4, BinOp::StrictNe),
        Tok::EqEq => (4, BinOp::EqEq),
        Tok::NotEq => (4, BinOp::NotEq),
        Tok::Lt => (5, BinOp::Lt),
        Tok::Le => (5, BinOp::Le),
        Tok::Gt => (5, BinOp::Gt),
        Tok::Ge => (5, BinOp::Ge),
        Tok::Plus => (6, BinOp::Add),
        Tok::Minus => (6, BinOp::Sub),
        Tok::Star => (7, BinOp::Mul),
        Tok::Slash => (7, BinOp::Div),
        Tok::Percent => (7, BinOp::Mod),
        _ => return None,
    })
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn with_depth<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            self.depth -= 1;
            return Err(format!(
                "maximum parse nesting depth exceeded ({MAX_PARSE_DEPTH})"
            ));
        }
        let res = f(self);
        self.depth -= 1;
        res
    }
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }
    fn peek_at(&self, o: usize) -> &Tok {
        self.toks.get(self.pos + o).unwrap_or(&Tok::Eof)
    }
    fn bump(&mut self) -> Tok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(Tok::Eof);
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn eat(&mut self, exp: &Tok) -> bool {
        if self.peek() == exp {
            self.bump();
            true
        } else {
            false
        }
    }
    fn expect(&mut self, exp: &Tok) -> Result<(), String> {
        if self.eat(exp) {
            Ok(())
        } else {
            Err(format!("expected {exp:?}, got {:?}", self.peek()))
        }
    }
    fn expect_ident(&mut self) -> Result<String, String> {
        match self.bump() {
            Tok::Ident(s) => Ok(s),
            o => Err(format!("expected identifier, got {o:?}")),
        }
    }
    fn expect_prop(&mut self) -> Result<String, String> {
        match self.bump() {
            Tok::Ident(s) | Tok::Str(s) => Ok(s),
            Tok::Of => Ok("of".into()),
            Tok::Null => Ok("null".into()),
            Tok::True => Ok("true".into()),
            Tok::False => Ok("false".into()),
            Tok::Catch => Ok("catch".into()),
            Tok::Return => Ok("return".into()),
            o => Err(format!("expected property name, got {o:?}")),
        }
    }
    fn parse_list<T>(
        &mut self,
        close: &Tok,
        mut f: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        let mut out = Vec::new();
        while self.peek() != close && !matches!(self.peek(), Tok::Eof) {
            out.push(f(self)?);
            if !self.eat(&Tok::Comma) {
                break;
            }
        }
        self.expect(close)?;
        Ok(out)
    }
    fn parse_program(&mut self) -> Result<Vec<Stmt>, String> {
        let mut out = Vec::new();
        while !matches!(self.peek(), Tok::Eof) {
            if self.eat(&Tok::Semi) {
                continue;
            }
            out.push(self.parse_stmt()?);
        }
        Ok(out)
    }
    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.with_depth(|p| {
            p.expect(&Tok::LBrace)?;
            let mut out = Vec::new();
            while !matches!(p.peek(), Tok::RBrace | Tok::Eof) {
                if p.eat(&Tok::Semi) {
                    continue;
                }
                out.push(p.parse_stmt()?);
            }
            p.expect(&Tok::RBrace)?;
            Ok(out)
        })
    }
    fn parse_params(&mut self) -> Result<Vec<String>, String> {
        self.expect(&Tok::LParen)?;
        self.parse_list(&Tok::RParen, Self::expect_ident)
    }
    fn parse_pat(&mut self) -> Result<Pat, String> {
        match self.peek() {
            Tok::LBrace => {
                self.bump();
                Ok(Pat::Obj(self.parse_list(&Tok::RBrace, |p| {
                    let k = p.expect_ident()?;
                    let local = if p.eat(&Tok::Colon) {
                        p.expect_ident()?
                    } else {
                        k.clone()
                    };
                    Ok((k, local))
                })?))
            }
            Tok::LBracket => {
                self.bump();
                Ok(Pat::Arr(
                    self.parse_list(&Tok::RBracket, Self::expect_ident)?,
                ))
            }
            _ => Ok(Pat::Ident(self.expect_ident()?)),
        }
    }
    fn parse_fn_decl(&mut self) -> Result<Stmt, String> {
        self.expect(&Tok::Function)?;
        Ok(Stmt::FnDecl(
            self.expect_ident()?,
            self.parse_params()?,
            self.parse_block()?,
        ))
    }
    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        self.with_depth(Self::parse_stmt_inner)
    }
    fn parse_stmt_inner(&mut self) -> Result<Stmt, String> {
        let s = match self.peek().clone() {
            Tok::LBrace => return Ok(Stmt::Block(self.parse_block()?)),
            Tok::Const | Tok::Let | Tok::Var => {
                self.bump();
                let pat = self.parse_pat()?;
                self.expect(&Tok::Eq)?;
                Stmt::Decl(pat, self.parse_expr()?)
            }
            Tok::Async if matches!(self.peek_at(1), Tok::Function) => {
                self.bump();
                return self.parse_fn_decl();
            }
            Tok::Function => return self.parse_fn_decl(),
            Tok::Return => {
                self.bump();
                let v = if matches!(self.peek(), Tok::Semi | Tok::RBrace | Tok::Eof) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                Stmt::Return(v)
            }
            Tok::If => {
                self.bump();
                self.expect(&Tok::LParen)?;
                let c = self.parse_expr()?;
                self.expect(&Tok::RParen)?;
                let t = Box::new(self.parse_stmt()?);
                let e = if self.eat(&Tok::Else) {
                    Some(Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                return Ok(Stmt::If(c, t, e));
            }
            Tok::While => {
                self.bump();
                self.expect(&Tok::LParen)?;
                let c = self.parse_expr()?;
                self.expect(&Tok::RParen)?;
                return Ok(Stmt::While(c, Box::new(self.parse_stmt()?)));
            }
            Tok::For => return self.parse_for(),
            Tok::Break => {
                self.bump();
                Stmt::Break
            }
            Tok::Continue => {
                self.bump();
                Stmt::Continue
            }
            Tok::Try => {
                self.bump();
                let tb = self.parse_block()?;
                self.expect(&Tok::Catch)?;
                let err = if self.eat(&Tok::LParen) {
                    let n = self.expect_ident()?;
                    self.expect(&Tok::RParen)?;
                    Some(n)
                } else {
                    None
                };
                return Ok(Stmt::TryCatch(tb, err, self.parse_block()?));
            }
            Tok::Throw => {
                self.bump();
                Stmt::Throw(self.parse_expr()?)
            }
            _ => Stmt::Expr(self.parse_expr()?),
        };
        self.eat(&Tok::Semi);
        Ok(s)
    }
    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.expect(&Tok::For)?;
        self.expect(&Tok::LParen)?;
        if matches!(self.peek(), Tok::Const | Tok::Let | Tok::Var)
            && matches!(self.peek_at(1), Tok::Ident(_))
            && matches!(self.peek_at(2), Tok::Of)
        {
            self.bump();
            let name = self.expect_ident()?;
            self.expect(&Tok::Of)?;
            let iter = self.parse_expr()?;
            self.expect(&Tok::RParen)?;
            return Ok(Stmt::ForOf(name, iter, Box::new(self.parse_stmt()?)));
        }
        let init = if self.eat(&Tok::Semi) {
            None
        } else if matches!(self.peek(), Tok::Const | Tok::Let | Tok::Var) {
            self.bump();
            let pat = self.parse_pat()?;
            self.expect(&Tok::Eq)?;
            let e = self.parse_expr()?;
            self.expect(&Tok::Semi)?;
            Some(Box::new(Stmt::Decl(pat, e)))
        } else {
            let e = self.parse_expr()?;
            self.expect(&Tok::Semi)?;
            Some(Box::new(Stmt::Expr(e)))
        };
        let cond = if self.eat(&Tok::Semi) {
            None
        } else {
            let e = self.parse_expr()?;
            self.expect(&Tok::Semi)?;
            Some(e)
        };
        let step = if self.eat(&Tok::RParen) {
            None
        } else {
            let e = self.parse_expr()?;
            self.expect(&Tok::RParen)?;
            Some(e)
        };
        Ok(Stmt::ForC(init, cond, step, Box::new(self.parse_stmt()?)))
    }
    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_assign()
    }
    fn parse_assign(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_ternary()?;
        let op = if self.eat(&Tok::Eq) {
            None
        } else if self.eat(&Tok::PlusEq) {
            Some(Some(BinOp::Add))
        } else if self.eat(&Tok::MinusEq) {
            Some(Some(BinOp::Sub))
        } else {
            return Ok(lhs);
        };
        let rhs = self.with_depth(Self::parse_assign)?;
        Ok(Expr::Assign(Box::new(lhs), op.flatten(), Box::new(rhs)))
    }
    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let c = self.parse_bin(1)?;
        if !self.eat(&Tok::Question) {
            return Ok(c);
        }
        let t = self.with_depth(Self::parse_assign)?;
        self.expect(&Tok::Colon)?;
        let f = self.with_depth(Self::parse_assign)?;
        Ok(Expr::Ternary(Box::new(c), Box::new(t), Box::new(f)))
    }
    fn parse_bin(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut lhs = self.parse_unary()?;
        while let Some((prec, op)) = bin_prec(self.peek()) {
            if prec < min_prec {
                break;
            }
            self.bump();
            let rhs = self.with_depth(|p| p.parse_bin(prec + 1))?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }
    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Tok::Await => {
                self.bump();
                self.with_depth(Self::parse_unary)
            }
            Tok::Bang => {
                self.bump();
                Ok(Expr::Unary(
                    UnOp::Not,
                    Box::new(self.with_depth(Self::parse_unary)?),
                ))
            }
            Tok::Minus => {
                self.bump();
                Ok(Expr::Unary(
                    UnOp::Neg,
                    Box::new(self.with_depth(Self::parse_unary)?),
                ))
            }
            Tok::Plus => {
                self.bump();
                Ok(Expr::Unary(
                    UnOp::Pos,
                    Box::new(self.with_depth(Self::parse_unary)?),
                ))
            }
            Tok::Typeof => {
                self.bump();
                Ok(Expr::Unary(
                    UnOp::Typeof,
                    Box::new(self.with_depth(Self::parse_unary)?),
                ))
            }
            Tok::PlusPlus => {
                self.bump();
                Ok(Expr::Update(Box::new(self.parse_postfix()?), true, true))
            }
            Tok::MinusMinus => {
                self.bump();
                Ok(Expr::Update(Box::new(self.parse_postfix()?), false, true))
            }
            _ => self.parse_postfix(),
        }
    }
    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_primary()?;
        loop {
            if self.eat(&Tok::Dot) {
                e = Expr::Member(Box::new(e), self.expect_prop()?, false);
            } else if self.eat(&Tok::OptChain) {
                e = if self.eat(&Tok::LBracket) {
                    let idx = self.with_depth(Self::parse_expr)?;
                    self.expect(&Tok::RBracket)?;
                    Expr::Index(Box::new(e), Box::new(idx), true)
                } else if matches!(self.peek(), Tok::LParen) {
                    self.bump();
                    Expr::Call(
                        Box::new(e),
                        self.with_depth(|p| p.parse_list(&Tok::RParen, Self::parse_expr))?,
                        true,
                    )
                } else {
                    Expr::Member(Box::new(e), self.expect_prop()?, true)
                };
            } else if self.eat(&Tok::LBracket) {
                let idx = self.with_depth(Self::parse_expr)?;
                self.expect(&Tok::RBracket)?;
                e = Expr::Index(Box::new(e), Box::new(idx), false);
            } else if self.eat(&Tok::LParen) {
                e = Expr::Call(
                    Box::new(e),
                    self.with_depth(|p| p.parse_list(&Tok::RParen, Self::parse_expr))?,
                    false,
                );
            } else if self.eat(&Tok::PlusPlus) {
                e = Expr::Update(Box::new(e), true, false);
            } else if self.eat(&Tok::MinusMinus) {
                e = Expr::Update(Box::new(e), false, false);
            } else {
                break;
            }
        }
        Ok(e)
    }
    fn is_arrow_parens(&self) -> bool {
        if !matches!(self.peek(), Tok::LParen) {
            return false;
        }
        let mut j = self.pos + 1;
        while let Some(t) = self.toks.get(j) {
            match t {
                Tok::RParen => return matches!(self.toks.get(j + 1), Some(Tok::Arrow)),
                Tok::Ident(_) | Tok::Comma => j += 1,
                _ => return false,
            }
        }
        false
    }
    fn parse_arrow_body(&mut self) -> Result<Vec<Stmt>, String> {
        if matches!(self.peek(), Tok::LBrace) {
            self.parse_block()
        } else {
            Ok(vec![Stmt::Return(Some(
                self.with_depth(Self::parse_assign)?,
            ))])
        }
    }
    fn parse_primary(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), Tok::Async) {
            if matches!(self.peek_at(1), Tok::Function)
                || (matches!(self.peek_at(1), Tok::Ident(_))
                    && matches!(self.peek_at(2), Tok::Arrow))
            {
                self.bump();
            } else if matches!(self.peek_at(1), Tok::LParen) {
                self.bump();
                if self.is_arrow_parens() {
                    let p = self.parse_params()?;
                    self.expect(&Tok::Arrow)?;
                    return Ok(Expr::Fn(p, self.parse_arrow_body()?));
                }
                return Err("unexpected `async (`".into());
            }
        }
        match self.peek().clone() {
            Tok::Null => {
                self.bump();
                Ok(Expr::Null)
            }
            Tok::Undef => {
                self.bump();
                Ok(Expr::Undef)
            }
            Tok::True => {
                self.bump();
                Ok(Expr::Bool(true))
            }
            Tok::False => {
                self.bump();
                Ok(Expr::Bool(false))
            }
            Tok::Num(n) => {
                self.bump();
                Ok(Expr::Num(n))
            }
            Tok::Str(s) => {
                self.bump();
                Ok(Expr::Str(s))
            }
            Tok::Template(p) => {
                self.bump();
                Ok(Expr::Template(p))
            }
            Tok::Ident(s) => {
                self.bump();
                if self.eat(&Tok::Arrow) {
                    Ok(Expr::Fn(vec![s], self.parse_arrow_body()?))
                } else {
                    Ok(Expr::Ident(s))
                }
            }
            Tok::Function => {
                self.bump();
                if matches!(self.peek(), Tok::Ident(_)) {
                    let _ = self.expect_ident()?;
                }
                Ok(Expr::Fn(self.parse_params()?, self.parse_block()?))
            }
            Tok::LParen => {
                if self.is_arrow_parens() {
                    let p = self.parse_params()?;
                    self.expect(&Tok::Arrow)?;
                    Ok(Expr::Fn(p, self.parse_arrow_body()?))
                } else {
                    self.bump();
                    let e = self.with_depth(Self::parse_expr)?;
                    self.expect(&Tok::RParen)?;
                    Ok(e)
                }
            }
            Tok::LBracket => {
                self.bump();
                Ok(Expr::Array(self.with_depth(|p| {
                    p.parse_list(&Tok::RBracket, Self::parse_expr)
                })?))
            }
            Tok::LBrace => {
                self.bump();
                Ok(Expr::Object(self.with_depth(|p| {
                    p.parse_list(&Tok::RBrace, |p| {
                        let k = p.expect_prop()?;
                        let v = if p.eat(&Tok::Colon) {
                            p.parse_expr()?
                        } else {
                            Expr::Ident(k.clone())
                        };
                        Ok((k, v))
                    })
                })?))
            }
            o => Err(format!("unexpected token {o:?}")),
        }
    }
}

// ---------- Runtime ----------
type ArrRef = Rc<RefCell<Vec<Val>>>;
type ObjRef = Rc<RefCell<HashMap<String, Val>>>;
type Scope = Rc<RefCell<EnvFrame>>;

struct EnvFrame {
    vars: HashMap<String, Val>,
    parent: Option<Scope>,
}

impl EnvFrame {
    fn new(parent: Option<Scope>) -> Scope {
        Rc::new(RefCell::new(Self {
            vars: HashMap::new(),
            parent,
        }))
    }
    fn get(scope: &Scope, name: &str) -> Option<Val> {
        let mut cur = Some(Rc::clone(scope));
        while let Some(s) = cur {
            let b = s.borrow();
            if let Some(v) = b.vars.get(name) {
                return Some(v.clone());
            }
            cur = b.parent.clone();
        }
        None
    }
    fn set(scope: &Scope, name: &str, val: Val) -> bool {
        let mut cur = Some(Rc::clone(scope));
        while let Some(s) = cur {
            if s.borrow().vars.contains_key(name) {
                s.borrow_mut().vars.insert(name.to_string(), val);
                return true;
            }
            let next = s.borrow().parent.clone();
            cur = next;
        }
        false
    }
}

#[derive(Clone)]
struct Closure {
    params: Vec<String>,
    body: Vec<Stmt>,
    env: Scope,
}
#[derive(Clone)]
enum Native {
    Tool(String),
    ToolCallJson,
    ToolTryCall,
    JsonParse,
    JsonStringify,
    ConsoleLog,
    ObjKeys,
    ObjValues,
    ObjEntries,
    ArrIsArray,
    CastStr,
    CastNum,
    CastBool,
    ParseInt,
    MathMin,
    MathMax,
    MathFloor,
    MathCeil,
    MathAbs,
    StrMethod(String, &'static str),
    ArrMethod(ArrRef, &'static str),
}
#[derive(Clone)]
enum Val {
    Null,
    Undef,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(ArrRef),
    Obj(ObjRef),
    Fn(Rc<Closure>),
    Native(Native),
    Ns(&'static str),
}

struct SerState {
    ancestors: HashSet<usize>,
    nodes: usize,
    bytes: usize,
    max_bytes: usize,
}

impl SerState {
    fn new(max_bytes: usize) -> Self {
        Self {
            ancestors: HashSet::new(),
            nodes: 0,
            bytes: 0,
            max_bytes,
        }
    }
    fn visit_node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_SERIALIZE_NODES {
            return Err(format!(
                "serialization node limit exceeded ({MAX_SERIALIZE_NODES})"
            ));
        }
        Ok(())
    }
    fn add_bytes(&mut self, n: usize) -> Result<(), String> {
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > self.max_bytes {
            return Err(format!(
                "serialization byte limit exceeded ({} bytes)",
                self.max_bytes
            ));
        }
        Ok(())
    }
}

impl Val {
    fn truthy(&self) -> bool {
        match self {
            Val::Null | Val::Undef => false,
            Val::Bool(b) => *b,
            Val::Num(n) => *n != 0.0 && !n.is_nan(),
            Val::Str(s) => !s.is_empty(),
            _ => true,
        }
    }
    fn to_num(&self) -> f64 {
        match self {
            Val::Null => 0.0,
            Val::Undef => f64::NAN,
            Val::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Val::Num(n) => *n,
            Val::Str(s) => {
                let t = s.trim();
                if t.is_empty() {
                    0.0
                } else {
                    t.parse().unwrap_or(f64::NAN)
                }
            }
            _ => f64::NAN,
        }
    }
    fn to_str_checked(&self) -> Result<String, String> {
        if let Val::Str(s) = self {
            return Ok(s.clone());
        }
        let mut state = SerState::new(MAX_SERIALIZE_STR_BYTES);
        self.to_str_inner(0, &mut state)
    }
    fn to_str_inner(&self, depth: usize, state: &mut SerState) -> Result<String, String> {
        state.visit_node()?;
        let s = match self {
            Val::Null => "null".into(),
            Val::Undef => "undefined".into(),
            Val::Bool(b) => b.to_string(),
            Val::Num(n) if n.is_nan() => "NaN".into(),
            Val::Num(n) if n.is_infinite() => {
                if *n > 0.0 { "Infinity" } else { "-Infinity" }.into()
            }
            Val::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => format!("{}", *n as i64),
            Val::Num(n) => n.to_string(),
            Val::Str(s) => s.clone(),
            Val::Arr(a) => {
                if depth >= MAX_SERIALIZE_DEPTH {
                    return Err(format!(
                        "serialization depth limit exceeded ({MAX_SERIALIZE_DEPTH})"
                    ));
                }
                let ptr = Rc::as_ptr(a) as usize;
                if !state.ancestors.insert(ptr) {
                    return Err("cyclic reference detected during serialization".into());
                }
                let res = (|| {
                    let borrowed = a.borrow();
                    let mut out = String::new();
                    for (i, item) in borrowed.iter().enumerate() {
                        if i > 0 {
                            state.add_bytes(1)?;
                            out.push(',');
                        }
                        let part = item.to_str_inner(depth + 1, state)?;
                        out.push_str(&part);
                    }
                    Ok(out)
                })();
                state.ancestors.remove(&ptr);
                return res;
            }
            Val::Obj(_) => "[object Object]".into(),
            Val::Fn(_) | Val::Native(_) => "[Function]".into(),
            Val::Ns(n) => format!("[object {n}]"),
        };
        state.add_bytes(s.len())?;
        Ok(s)
    }
    fn type_of(&self) -> &'static str {
        match self {
            Val::Undef => "undefined",
            Val::Bool(_) => "boolean",
            Val::Num(_) => "number",
            Val::Str(_) => "string",
            Val::Fn(_) | Val::Native(_) => "function",
            _ => "object",
        }
    }
    fn strict_eq(&self, o: &Val) -> bool {
        match (self, o) {
            (Val::Null, Val::Null) | (Val::Undef, Val::Undef) => true,
            (Val::Bool(a), Val::Bool(b)) => a == b,
            (Val::Num(a), Val::Num(b)) => a == b,
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Arr(a), Val::Arr(b)) => Rc::ptr_eq(a, b),
            (Val::Obj(a), Val::Obj(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
    fn loose_eq(&self, o: &Val) -> bool {
        self.strict_eq(o)
            || match (self, o) {
                (Val::Null, Val::Undef) | (Val::Undef, Val::Null) => true,
                (Val::Num(_), Val::Str(_))
                | (Val::Str(_), Val::Num(_))
                | (Val::Bool(_), _)
                | (_, Val::Bool(_)) => self.to_num() == o.to_num(),
                _ => false,
            }
    }
    fn to_json_checked(&self) -> Result<JsonValue, String> {
        self.to_json_with_budget(MAX_SERIALIZE_STR_BYTES)
    }
    fn to_json_with_budget(&self, max_bytes: usize) -> Result<JsonValue, String> {
        let mut state = SerState::new(max_bytes);
        self.to_json_inner(0, &mut state)
    }
    fn to_json_inner(&self, depth: usize, state: &mut SerState) -> Result<JsonValue, String> {
        state.visit_node()?;
        match self {
            Val::Null | Val::Undef | Val::Fn(_) | Val::Native(_) | Val::Ns(_) => {
                state.add_bytes(4)?;
                Ok(JsonValue::Null)
            }
            Val::Bool(b) => {
                state.add_bytes(if *b { 4 } else { 5 })?;
                Ok(JsonValue::Bool(*b))
            }
            Val::Num(n) if n.is_finite() => {
                let jv = if n.fract() == 0.0 && n.abs() < 1e15 {
                    JsonValue::int(*n as i64)
                } else {
                    JsonValue::Number(n.to_string())
                };
                if let JsonValue::Number(ref s) = jv {
                    state.add_bytes(s.len())?;
                }
                Ok(jv)
            }
            Val::Num(_) => {
                state.add_bytes(4)?;
                Ok(JsonValue::Null)
            }
            Val::Str(s) => {
                state.add_bytes(s.len().saturating_add(2))?;
                Ok(JsonValue::String(s.clone()))
            }
            Val::Arr(a) => {
                if depth >= MAX_SERIALIZE_DEPTH {
                    return Err(format!(
                        "serialization depth limit exceeded ({MAX_SERIALIZE_DEPTH})"
                    ));
                }
                let ptr = Rc::as_ptr(a) as usize;
                if !state.ancestors.insert(ptr) {
                    return Err("cyclic reference detected during serialization".into());
                }
                let res = (|| {
                    let borrowed = a.borrow();
                    let mut out = Vec::with_capacity(borrowed.len());
                    state.add_bytes(2)?;
                    for item in borrowed.iter() {
                        out.push(item.to_json_inner(depth + 1, state)?);
                    }
                    Ok(JsonValue::Array(out))
                })();
                state.ancestors.remove(&ptr);
                res
            }
            Val::Obj(o) => {
                if depth >= MAX_SERIALIZE_DEPTH {
                    return Err(format!(
                        "serialization depth limit exceeded ({MAX_SERIALIZE_DEPTH})"
                    ));
                }
                let ptr = Rc::as_ptr(o) as usize;
                if !state.ancestors.insert(ptr) {
                    return Err("cyclic reference detected during serialization".into());
                }
                let res = (|| {
                    let borrowed = o.borrow();
                    let mut out = HashMap::with_capacity(borrowed.len());
                    state.add_bytes(2)?;
                    for (k, v) in borrowed.iter() {
                        if matches!(v, Val::Undef | Val::Fn(_) | Val::Native(_)) {
                            continue;
                        }
                        state.add_bytes(k.len().saturating_add(3))?;
                        out.insert(k.clone(), v.to_json_inner(depth + 1, state)?);
                    }
                    Ok(JsonValue::Object(out))
                })();
                state.ancestors.remove(&ptr);
                res
            }
        }
    }
    fn from_json_checked(j: &JsonValue, alloc_elems: &mut usize) -> Result<Val, String> {
        match j {
            JsonValue::Null => Ok(Val::Null),
            JsonValue::Bool(b) => Ok(Val::Bool(*b)),
            JsonValue::Number(s) => Ok(Val::Num(s.parse().unwrap_or(f64::NAN))),
            JsonValue::String(s) => Ok(Val::Str(s.clone())),
            JsonValue::Array(a) => {
                if a.len() > MAX_ARRAY_LEN {
                    return Err(format!("array length limit exceeded ({MAX_ARRAY_LEN})"));
                }
                *alloc_elems = alloc_elems.saturating_add(a.len());
                if *alloc_elems > MAX_VM_ALLOC_ELEMS {
                    return Err(format!(
                        "Code Mode allocation limit exceeded ({MAX_VM_ALLOC_ELEMS} elements)"
                    ));
                }
                let mut out = Vec::with_capacity(a.len());
                for item in a {
                    out.push(Val::from_json_checked(item, alloc_elems)?);
                }
                Ok(Val::Arr(Rc::new(RefCell::new(out))))
            }
            JsonValue::Object(o) => {
                if o.len() > MAX_OBJECT_KEYS {
                    return Err(format!("object key limit exceeded ({MAX_OBJECT_KEYS})"));
                }
                *alloc_elems = alloc_elems.saturating_add(o.len());
                if *alloc_elems > MAX_VM_ALLOC_ELEMS {
                    return Err(format!(
                        "Code Mode allocation limit exceeded ({MAX_VM_ALLOC_ELEMS} elements)"
                    ));
                }
                let mut out = HashMap::with_capacity(o.len());
                for (k, v) in o {
                    out.insert(k.clone(), Val::from_json_checked(v, alloc_elems)?);
                }
                Ok(Val::Obj(Rc::new(RefCell::new(out))))
            }
        }
    }
}

enum Flow {
    Next(Val),
    Return(Val),
    Break,
    Continue,
    Throw(Val),
    Fatal(ToolError),
}

struct Vm<'a, 'b> {
    config: &'a Config,
    tasks: &'a Arc<TaskManager>,
    ctx: &'a mut ExecContext<'b>,
    gas: usize,
    tool_calls: usize,
    depth: usize,
    eval_depth: usize,
    total_alloc_elems: usize,
    logs: Vec<String>,
}

fn ser_fatal(e: String) -> Flow {
    Flow::Fatal(ToolError::Message(format!(
        "Code Mode serialization error: {e}"
    )))
}

impl<'a, 'b> Vm<'a, 'b> {
    fn reserve_elems(&mut self, count: usize) -> Result<(), Flow> {
        self.total_alloc_elems = self.total_alloc_elems.saturating_add(count);
        if self.total_alloc_elems > MAX_VM_ALLOC_ELEMS {
            return Err(Flow::Fatal(ToolError::Message(format!(
                "Code Mode allocation limit exceeded ({MAX_VM_ALLOC_ELEMS} elements)"
            ))));
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<(), Flow> {
        self.gas += 1;
        if self.gas.is_multiple_of(CANCEL_CHECK_INTERVAL) && self.ctx.is_cancelled() {
            return Err(Flow::Fatal(ToolError::Cancelled(self.ctx.cancel_reason())));
        }
        if self.gas > MAX_GAS_STEPS {
            return Err(Flow::Fatal(ToolError::Message(format!(
                "Code Mode gas limit exceeded ({MAX_GAS_STEPS} steps); simplify loop or narrow query"
            ))));
        }
        Ok(())
    }
    fn exec_block(&mut self, stmts: &[Stmt], scope: &Scope) -> Flow {
        for s in stmts {
            match self.exec_stmt(s, scope) {
                Flow::Next(_) => {}
                other => return other,
            }
        }
        Flow::Next(Val::Undef)
    }
    fn bind_pat(&self, scope: &Scope, pat: &Pat, val: Val) {
        let mut b = scope.borrow_mut();
        match pat {
            Pat::Ident(n) => {
                b.vars.insert(n.clone(), val);
            }
            Pat::Obj(fs) => {
                for (k, local) in fs {
                    let fv = match &val {
                        Val::Obj(o) => o.borrow().get(k).cloned().unwrap_or(Val::Undef),
                        _ => Val::Undef,
                    };
                    b.vars.insert(local.clone(), fv);
                }
            }
            Pat::Arr(ns) => {
                for (i, n) in ns.iter().enumerate() {
                    let iv = match &val {
                        Val::Arr(a) => a.borrow().get(i).cloned().unwrap_or(Val::Undef),
                        _ => Val::Undef,
                    };
                    b.vars.insert(n.clone(), iv);
                }
            }
        }
    }
    fn exec_stmt(&mut self, stmt: &Stmt, scope: &Scope) -> Flow {
        if let Err(f) = self.tick() {
            return f;
        }
        if self.eval_depth >= MAX_EVAL_DEPTH {
            return Flow::Fatal(ToolError::Message(format!(
                "Code Mode max evaluation depth exceeded ({MAX_EVAL_DEPTH})"
            )));
        }
        self.eval_depth += 1;
        let res = self.exec_stmt_inner(stmt, scope);
        self.eval_depth -= 1;
        res
    }
    fn exec_stmt_inner(&mut self, stmt: &Stmt, scope: &Scope) -> Flow {
        match stmt {
            Stmt::Block(ss) => self.exec_block(ss, &EnvFrame::new(Some(Rc::clone(scope)))),
            Stmt::Decl(pat, init) => match self.eval(init, scope) {
                Flow::Next(v) => {
                    self.bind_pat(scope, pat, v);
                    Flow::Next(Val::Undef)
                }
                other => other,
            },
            Stmt::Expr(e) => self.eval(e, scope),
            Stmt::Return(Some(e)) => match self.eval(e, scope) {
                Flow::Next(v) => Flow::Return(v),
                other => other,
            },
            Stmt::Return(None) => Flow::Return(Val::Undef),
            Stmt::If(c, t, e) => match self.eval(c, scope) {
                Flow::Next(v) => {
                    if v.truthy() {
                        self.exec_stmt(t, scope)
                    } else if let Some(eb) = e {
                        self.exec_stmt(eb, scope)
                    } else {
                        Flow::Next(Val::Undef)
                    }
                }
                other => other,
            },
            Stmt::While(c, body) => {
                loop {
                    if let Err(f) = self.tick() {
                        return f;
                    }
                    match self.eval(c, scope) {
                        Flow::Next(v) if v.truthy() => {}
                        Flow::Next(_) => break,
                        other => return other,
                    }
                    match self.exec_stmt(body, scope) {
                        Flow::Next(_) | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                }
                Flow::Next(Val::Undef)
            }
            Stmt::ForOf(name, iter_e, body) => {
                let items = match self.eval(iter_e, scope) {
                    Flow::Next(Val::Arr(a)) => a.borrow().clone(),
                    Flow::Next(Val::Str(s)) => s.chars().map(|c| Val::Str(c.to_string())).collect(),
                    Flow::Next(_) => return Flow::Throw(Val::Str("value is not iterable".into())),
                    other => return other,
                };
                for item in items {
                    if let Err(f) = self.tick() {
                        return f;
                    }
                    let inner = EnvFrame::new(Some(Rc::clone(scope)));
                    inner.borrow_mut().vars.insert(name.clone(), item);
                    match self.exec_stmt(body, &inner) {
                        Flow::Next(_) | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                }
                Flow::Next(Val::Undef)
            }
            Stmt::ForC(init, cond, step, body) => {
                let ls = EnvFrame::new(Some(Rc::clone(scope)));
                if let Some(i) = init {
                    match self.exec_stmt(i, &ls) {
                        Flow::Next(_) => {}
                        other => return other,
                    }
                }
                loop {
                    if let Err(f) = self.tick() {
                        return f;
                    }
                    if let Some(c) = cond {
                        match self.eval(c, &ls) {
                            Flow::Next(v) if v.truthy() => {}
                            Flow::Next(_) => break,
                            other => return other,
                        }
                    }
                    match self.exec_stmt(body, &ls) {
                        Flow::Next(_) | Flow::Continue => {}
                        Flow::Break => break,
                        other => return other,
                    }
                    if let Some(st) = step {
                        match self.eval(st, &ls) {
                            Flow::Next(_) => {}
                            other => return other,
                        }
                    }
                }
                Flow::Next(Val::Undef)
            }
            Stmt::Break => Flow::Break,
            Stmt::Continue => Flow::Continue,
            Stmt::TryCatch(tb, err_name, cb) => {
                match self.exec_block(tb, &EnvFrame::new(Some(Rc::clone(scope)))) {
                    Flow::Throw(err) => {
                        let cs = EnvFrame::new(Some(Rc::clone(scope)));
                        if let Some(n) = err_name {
                            cs.borrow_mut().vars.insert(n.clone(), err);
                        }
                        self.exec_block(cb, &cs)
                    }
                    other => other,
                }
            }
            Stmt::Throw(e) => match self.eval(e, scope) {
                Flow::Next(v) => Flow::Throw(v),
                other => other,
            },
            Stmt::FnDecl(name, params, body) => {
                let f = Val::Fn(Rc::new(Closure {
                    params: params.clone(),
                    body: body.clone(),
                    env: Rc::clone(scope),
                }));
                scope.borrow_mut().vars.insert(name.clone(), f);
                Flow::Next(Val::Undef)
            }
        }
    }
    fn eval(&mut self, expr: &Expr, scope: &Scope) -> Flow {
        if let Err(f) = self.tick() {
            return f;
        }
        if self.eval_depth >= MAX_EVAL_DEPTH {
            return Flow::Fatal(ToolError::Message(format!(
                "Code Mode max evaluation depth exceeded ({MAX_EVAL_DEPTH})"
            )));
        }
        self.eval_depth += 1;
        let res = self.eval_inner(expr, scope);
        self.eval_depth -= 1;
        res
    }
    fn eval_inner(&mut self, expr: &Expr, scope: &Scope) -> Flow {
        match expr {
            Expr::Null => Flow::Next(Val::Null),
            Expr::Undef => Flow::Next(Val::Undef),
            Expr::Bool(b) => Flow::Next(Val::Bool(*b)),
            Expr::Num(n) => Flow::Next(Val::Num(*n)),
            Expr::Str(s) => Flow::Next(Val::Str(s.clone())),
            Expr::Ident(n) => Flow::Next(EnvFrame::get(scope, n).unwrap_or(Val::Undef)),
            Expr::Template(parts) => {
                let mut out = String::new();
                for p in parts {
                    match p {
                        TmplPart::Lit(s) => out.push_str(s),
                        TmplPart::Expr(src) => {
                            let toks = match lex(src) {
                                Ok(t) => t,
                                Err(e) => return Flow::Throw(Val::Str(e)),
                            };
                            let e = match (Parser {
                                toks,
                                pos: 0,
                                depth: 0,
                            })
                            .parse_expr()
                            {
                                Ok(e) => e,
                                Err(e) => return Flow::Throw(Val::Str(e)),
                            };
                            match self.eval(&e, scope) {
                                Flow::Next(v) => match v.to_str_checked() {
                                    Ok(s) => out.push_str(&s),
                                    Err(e) => return ser_fatal(e),
                                },
                                other => return other,
                            }
                        }
                    }
                    if out.len() > MAX_STRING_BYTES {
                        return Flow::Fatal(ToolError::Message(
                            "string size limit exceeded".into(),
                        ));
                    }
                }
                Flow::Next(Val::Str(out))
            }
            Expr::Array(items) => {
                if items.len() > MAX_ARRAY_LEN {
                    return Flow::Fatal(ToolError::Message(format!(
                        "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                    )));
                }
                if let Err(f) = self.reserve_elems(items.len()) {
                    return f;
                }
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    match self.eval(it, scope) {
                        Flow::Next(v) => out.push(v),
                        other => return other,
                    }
                }
                Flow::Next(Val::Arr(Rc::new(RefCell::new(out))))
            }
            Expr::Object(entries) => {
                if entries.len() > MAX_OBJECT_KEYS {
                    return Flow::Fatal(ToolError::Message(format!(
                        "Code Mode object key limit exceeded ({MAX_OBJECT_KEYS})"
                    )));
                }
                if let Err(f) = self.reserve_elems(entries.len()) {
                    return f;
                }
                let mut out = HashMap::with_capacity(entries.len());
                for (k, v) in entries {
                    match self.eval(v, scope) {
                        Flow::Next(val) => {
                            out.insert(k.clone(), val);
                        }
                        other => return other,
                    }
                }
                Flow::Next(Val::Obj(Rc::new(RefCell::new(out))))
            }
            Expr::Fn(params, body) => Flow::Next(Val::Fn(Rc::new(Closure {
                params: params.clone(),
                body: body.clone(),
                env: Rc::clone(scope),
            }))),
            Expr::Unary(op, inner) => match self.eval(inner, scope) {
                Flow::Next(v) => Flow::Next(match op {
                    UnOp::Neg => Val::Num(-v.to_num()),
                    UnOp::Pos => Val::Num(v.to_num()),
                    UnOp::Not => Val::Bool(!v.truthy()),
                    UnOp::Typeof => Val::Str(v.type_of().into()),
                }),
                other => other,
            },
            Expr::Binary(op, l, r) => {
                let lv = match self.eval(l, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                match op {
                    BinOp::And => {
                        return if !lv.truthy() {
                            Flow::Next(lv)
                        } else {
                            self.eval(r, scope)
                        };
                    }
                    BinOp::Or => {
                        return if lv.truthy() {
                            Flow::Next(lv)
                        } else {
                            self.eval(r, scope)
                        };
                    }
                    BinOp::Nullish => {
                        return if !matches!(lv, Val::Null | Val::Undef) {
                            Flow::Next(lv)
                        } else {
                            self.eval(r, scope)
                        };
                    }
                    _ => {}
                }
                let rv = match self.eval(r, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                match op {
                    BinOp::Add => add_vals(&lv, &rv),
                    BinOp::Sub => Flow::Next(Val::Num(lv.to_num() - rv.to_num())),
                    BinOp::Mul => Flow::Next(Val::Num(lv.to_num() * rv.to_num())),
                    BinOp::Div => Flow::Next(Val::Num(lv.to_num() / rv.to_num())),
                    BinOp::Mod => Flow::Next(Val::Num(lv.to_num() % rv.to_num())),
                    BinOp::Lt => Flow::Next(Val::Bool(cmp_lt(&lv, &rv))),
                    BinOp::Le => Flow::Next(Val::Bool(cmp_lt(&lv, &rv) || lv.loose_eq(&rv))),
                    BinOp::Gt => Flow::Next(Val::Bool(cmp_lt(&rv, &lv))),
                    BinOp::Ge => Flow::Next(Val::Bool(cmp_lt(&rv, &lv) || lv.loose_eq(&rv))),
                    BinOp::StrictEq => Flow::Next(Val::Bool(lv.strict_eq(&rv))),
                    BinOp::StrictNe => Flow::Next(Val::Bool(!lv.strict_eq(&rv))),
                    BinOp::EqEq => Flow::Next(Val::Bool(lv.loose_eq(&rv))),
                    BinOp::NotEq => Flow::Next(Val::Bool(!lv.loose_eq(&rv))),
                    _ => unreachable!(),
                }
            }
            Expr::Ternary(c, t, f) => match self.eval(c, scope) {
                Flow::Next(v) => {
                    if v.truthy() {
                        self.eval(t, scope)
                    } else {
                        self.eval(f, scope)
                    }
                }
                other => other,
            },
            Expr::Member(obj, prop, opt) => match self.eval(obj, scope) {
                Flow::Next(v) if *opt && matches!(v, Val::Null | Val::Undef) => {
                    Flow::Next(Val::Undef)
                }
                Flow::Next(v) => Flow::Next(get_prop(&v, prop)),
                other => other,
            },
            Expr::Index(obj, idx, opt) => {
                let ov = match self.eval(obj, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                if *opt && matches!(ov, Val::Null | Val::Undef) {
                    return Flow::Next(Val::Undef);
                }
                let iv = match self.eval(idx, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                Flow::Next(match ov {
                    Val::Arr(a) => {
                        let k = iv.to_num();
                        if k.is_finite() && k >= 0.0 && k.fract() == 0.0 && k < usize::MAX as f64 {
                            a.borrow().get(k as usize).cloned().unwrap_or(Val::Undef)
                        } else {
                            let key = match iv.to_str_checked() {
                                Ok(s) => s,
                                Err(e) => return ser_fatal(e),
                            };
                            get_prop(&Val::Arr(a), &key)
                        }
                    }
                    Val::Obj(o) => {
                        let key = match iv.to_str_checked() {
                            Ok(s) => s,
                            Err(e) => return ser_fatal(e),
                        };
                        o.borrow().get(&key).cloned().unwrap_or(Val::Undef)
                    }
                    Val::Str(s) => {
                        let k = iv.to_num();
                        if k.is_finite() && k >= 0.0 && k.fract() == 0.0 && k < usize::MAX as f64 {
                            s.chars()
                                .nth(k as usize)
                                .map(|c| Val::Str(c.to_string()))
                                .unwrap_or(Val::Undef)
                        } else {
                            Val::Undef
                        }
                    }
                    _ => Val::Undef,
                })
            }
            Expr::Call(callee, args_e, opt) => {
                let fv = match self.eval(callee, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                if *opt && matches!(fv, Val::Null | Val::Undef) {
                    return Flow::Next(Val::Undef);
                }
                let mut args = Vec::with_capacity(args_e.len());
                for a in args_e {
                    match self.eval(a, scope) {
                        Flow::Next(v) => args.push(v),
                        other => return other,
                    }
                }
                self.call_val(&fv, &args)
            }
            Expr::Assign(t, op, rhs) => {
                let rv = match self.eval(rhs, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                self.assign_target(t, *op, rv, scope)
            }
            Expr::Update(t, inc, pre) => {
                let old = match self.eval(t, scope) {
                    Flow::Next(v) => v.to_num(),
                    other => return other,
                };
                let nv = Val::Num(old + if *inc { 1.0 } else { -1.0 });
                match self.assign_target(t, None, nv.clone(), scope) {
                    Flow::Next(_) => Flow::Next(if *pre { nv } else { Val::Num(old) }),
                    other => other,
                }
            }
        }
    }
    fn assign_target(&mut self, target: &Expr, op: Option<BinOp>, rhs: Val, scope: &Scope) -> Flow {
        let comb = |cur: Val, r: Val| -> Result<Val, Flow> {
            match op {
                None => Ok(r),
                Some(BinOp::Add) => match add_vals(&cur, &r) {
                    Flow::Next(v) => Ok(v),
                    f => Err(f),
                },
                Some(BinOp::Sub) => Ok(Val::Num(cur.to_num() - r.to_num())),
                _ => Ok(r),
            }
        };
        match target {
            Expr::Ident(n) => {
                let nv = match comb(EnvFrame::get(scope, n).unwrap_or(Val::Undef), rhs) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                if !EnvFrame::set(scope, n, nv.clone()) {
                    scope.borrow_mut().vars.insert(n.clone(), nv.clone());
                }
                Flow::Next(nv)
            }
            Expr::Member(obj, p, _) => match self.eval(obj, scope) {
                Flow::Next(Val::Obj(o)) => {
                    let exists = o.borrow().contains_key(p);
                    if !exists {
                        if o.borrow().len() >= MAX_OBJECT_KEYS {
                            return Flow::Fatal(ToolError::Message(format!(
                                "Code Mode object key limit exceeded ({MAX_OBJECT_KEYS})"
                            )));
                        }
                        if let Err(f) = self.reserve_elems(1) {
                            return f;
                        }
                    }
                    let cur = o.borrow().get(p).cloned().unwrap_or(Val::Undef);
                    let nv = match comb(cur, rhs) {
                        Ok(v) => v,
                        Err(f) => return f,
                    };
                    o.borrow_mut().insert(p.clone(), nv.clone());
                    Flow::Next(nv)
                }
                Flow::Next(_) => {
                    Flow::Throw(Val::Str("cannot assign property on non-object".into()))
                }
                other => other,
            },
            Expr::Index(obj, idx, _) => {
                let ov = match self.eval(obj, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                let iv = match self.eval(idx, scope) {
                    Flow::Next(v) => v,
                    other => return other,
                };
                match ov {
                    Val::Obj(o) => {
                        let k = match iv.to_str_checked() {
                            Ok(s) => s,
                            Err(e) => return ser_fatal(e),
                        };
                        let exists = o.borrow().contains_key(&k);
                        if !exists {
                            if o.borrow().len() >= MAX_OBJECT_KEYS {
                                return Flow::Fatal(ToolError::Message(format!(
                                    "Code Mode object key limit exceeded ({MAX_OBJECT_KEYS})"
                                )));
                            }
                            if let Err(f) = self.reserve_elems(1) {
                                return f;
                            }
                        }
                        let cur = o.borrow().get(&k).cloned().unwrap_or(Val::Undef);
                        let nv = match comb(cur, rhs) {
                            Ok(v) => v,
                            Err(f) => return f,
                        };
                        o.borrow_mut().insert(k, nv.clone());
                        Flow::Next(nv)
                    }
                    Val::Arr(a) => {
                        let k_num = iv.to_num();
                        if !k_num.is_finite()
                            || k_num < 0.0
                            || k_num.fract() != 0.0
                            || k_num >= MAX_ARRAY_LEN as f64
                        {
                            return Flow::Fatal(ToolError::Message(format!(
                                "Code Mode array index out of bounds or invalid (max {MAX_ARRAY_LEN})"
                            )));
                        }
                        let k = k_num as usize;
                        let cur_len = a.borrow().len();
                        if k >= cur_len {
                            let grow = (k + 1) - cur_len;
                            if let Err(f) = self.reserve_elems(grow) {
                                return f;
                            }
                        }
                        let cur = a.borrow().get(k).cloned().unwrap_or(Val::Undef);
                        let nv = match comb(cur, rhs) {
                            Ok(v) => v,
                            Err(f) => return f,
                        };
                        let mut b = a.borrow_mut();
                        if k >= b.len() {
                            b.resize(k + 1, Val::Undef);
                        }
                        b[k] = nv.clone();
                        Flow::Next(nv)
                    }
                    _ => Flow::Throw(Val::Str("cannot assign index on non-object".into())),
                }
            }
            _ => Flow::Throw(Val::Str("invalid assignment target".into())),
        }
    }
    fn invoke_tool(&mut self, name: &str, arg: Option<&Val>) -> Result<String, Flow> {
        if self.ctx.is_cancelled() {
            return Err(Flow::Fatal(ToolError::Cancelled(self.ctx.cancel_reason())));
        }
        self.tool_calls += 1;
        if self.tool_calls > MAX_TOOL_CALLS {
            return Err(Flow::Fatal(ToolError::Message(format!(
                "Code Mode tool call limit exceeded ({MAX_TOOL_CALLS})"
            ))));
        }
        let jargs = match arg {
            Some(Val::Obj(_)) => match arg.unwrap().to_json_with_budget(MAX_STRING_BYTES) {
                Ok(j) => j,
                Err(e) => return Err(ser_fatal(e)),
            },
            Some(Val::Undef) | Some(Val::Null) | None => JsonValue::Object(HashMap::new()),
            Some(_) => {
                return Err(Flow::Throw(Val::Str(
                    "tool arguments must be an object".into(),
                )));
            }
        };
        match invoke_inner_tool(name, &jargs, self.config, self.tasks, self.ctx) {
            Ok(out) => Ok(out),
            Err(ToolError::Cancelled(r)) => Err(Flow::Fatal(ToolError::Cancelled(r))),
            Err(ToolError::Message(m)) => Err(Flow::Throw(Val::Str(m))),
        }
    }
    fn call_val(&mut self, fv: &Val, args: &[Val]) -> Flow {
        match fv {
            Val::Fn(c) => {
                if self.depth >= MAX_CALL_DEPTH {
                    return Flow::Fatal(ToolError::Message(
                        "Code Mode max call depth exceeded".into(),
                    ));
                }
                self.depth += 1;
                let frame = EnvFrame::new(Some(Rc::clone(&c.env)));
                for (i, p) in c.params.iter().enumerate() {
                    frame
                        .borrow_mut()
                        .vars
                        .insert(p.clone(), args.get(i).cloned().unwrap_or(Val::Undef));
                }
                let res = self.exec_block(&c.body, &frame);
                self.depth -= 1;
                match res {
                    Flow::Return(v) | Flow::Next(v) => Flow::Next(v),
                    other => other,
                }
            }
            Val::Native(n) => self.call_native(n, args),
            _ => Flow::Throw(Val::Str("value is not a function".into())),
        }
    }
    fn call_native(&mut self, n: &Native, args: &[Val]) -> Flow {
        let a0 = args.first();
        match n {
            Native::Tool(name) => match self.invoke_tool(name, a0) {
                Ok(s) => Flow::Next(Val::Str(s)),
                Err(f) => f,
            },
            Native::ToolCallJson => {
                let tool_name = match a0 {
                    Some(v) => match v.to_str_checked() {
                        Ok(s) => s,
                        Err(e) => return ser_fatal(e),
                    },
                    None => String::new(),
                };
                match self.invoke_tool(&tool_name, args.get(1)) {
                    Ok(s) => match JsonValue::parse(&s) {
                        Ok(j) => match Val::from_json_checked(&j, &mut self.total_alloc_elems) {
                            Ok(v) => Flow::Next(v),
                            Err(e) => Flow::Fatal(ToolError::Message(e)),
                        },
                        Err(e) => Flow::Throw(Val::Str(format!("JSON parse failed: {e}"))),
                    },
                    Err(f) => f,
                }
            }
            Native::ToolTryCall => {
                let tool_name = match a0 {
                    Some(v) => match v.to_str_checked() {
                        Ok(s) => s,
                        Err(e) => return ser_fatal(e),
                    },
                    None => String::new(),
                };
                let mut m = HashMap::new();
                match self.invoke_tool(&tool_name, args.get(1)) {
                    Ok(s) => {
                        m.insert("ok".into(), Val::Bool(true));
                        m.insert("output".into(), Val::Str(s));
                    }
                    Err(Flow::Throw(e)) => {
                        m.insert("ok".into(), Val::Bool(false));
                        m.insert("error".into(), e);
                    }
                    Err(fatal) => return fatal,
                }
                Flow::Next(Val::Obj(Rc::new(RefCell::new(m))))
            }
            Native::JsonParse => {
                let raw = match a0 {
                    Some(v) => match v.to_str_checked() {
                        Ok(s) => s,
                        Err(e) => return ser_fatal(e),
                    },
                    None => String::new(),
                };
                match JsonValue::parse(&raw) {
                    Ok(j) => match Val::from_json_checked(&j, &mut self.total_alloc_elems) {
                        Ok(v) => Flow::Next(v),
                        Err(e) => Flow::Fatal(ToolError::Message(e)),
                    },
                    Err(e) => Flow::Throw(Val::Str(format!("JSON.parse error: {e}"))),
                }
            }
            Native::JsonStringify => match a0 {
                Some(v) => match v.to_json_checked() {
                    Ok(j) => Flow::Next(Val::Str(j.to_json_string())),
                    Err(e) => ser_fatal(e),
                },
                None => Flow::Next(Val::Str("undefined".into())),
            },
            Native::ConsoleLog => {
                let mut parts = Vec::with_capacity(args.len());
                for a in args {
                    match a.to_str_checked() {
                        Ok(s) => parts.push(s),
                        Err(e) => return ser_fatal(e),
                    }
                }
                if self.logs.len() < 256 {
                    self.logs.push(cap_utf8(parts.join(" "), 2048));
                }
                Flow::Next(Val::Undef)
            }
            Native::ObjKeys => {
                let items = match a0 {
                    Some(Val::Obj(o)) => {
                        let b = o.borrow();
                        if b.len() > MAX_ARRAY_LEN {
                            return Flow::Fatal(ToolError::Message(format!(
                                "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                            )));
                        }
                        if let Err(f) = self.reserve_elems(b.len()) {
                            return f;
                        }
                        b.keys().map(|k| Val::Str(k.clone())).collect()
                    }
                    _ => vec![],
                };
                Flow::Next(Val::Arr(Rc::new(RefCell::new(items))))
            }
            Native::ObjValues => {
                let items = match a0 {
                    Some(Val::Obj(o)) => {
                        let b = o.borrow();
                        if b.len() > MAX_ARRAY_LEN {
                            return Flow::Fatal(ToolError::Message(format!(
                                "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                            )));
                        }
                        if let Err(f) = self.reserve_elems(b.len()) {
                            return f;
                        }
                        b.values().cloned().collect()
                    }
                    _ => vec![],
                };
                Flow::Next(Val::Arr(Rc::new(RefCell::new(items))))
            }
            Native::ObjEntries => {
                let items = match a0 {
                    Some(Val::Obj(o)) => {
                        let b = o.borrow();
                        if b.len() > MAX_ARRAY_LEN {
                            return Flow::Fatal(ToolError::Message(format!(
                                "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                            )));
                        }
                        if let Err(f) = self.reserve_elems(b.len().saturating_mul(3)) {
                            return f;
                        }
                        b.iter()
                            .map(|(k, v)| {
                                Val::Arr(Rc::new(RefCell::new(vec![
                                    Val::Str(k.clone()),
                                    v.clone(),
                                ])))
                            })
                            .collect()
                    }
                    _ => vec![],
                };
                Flow::Next(Val::Arr(Rc::new(RefCell::new(items))))
            }
            Native::ArrIsArray => Flow::Next(Val::Bool(matches!(a0, Some(Val::Arr(_))))),
            Native::CastStr => match a0 {
                Some(v) => match v.to_str_checked() {
                    Ok(s) => Flow::Next(Val::Str(s)),
                    Err(e) => ser_fatal(e),
                },
                None => Flow::Next(Val::Str(String::new())),
            },
            Native::CastNum => Flow::Next(Val::Num(a0.map(Val::to_num).unwrap_or(0.0))),
            Native::CastBool => Flow::Next(Val::Bool(a0.map(Val::truthy).unwrap_or(false))),
            Native::ParseInt => {
                let r = args
                    .get(1)
                    .map(|v| v.to_num() as u32)
                    .filter(|&r| (2..=36).contains(&r))
                    .unwrap_or(10);
                let s = match a0 {
                    Some(v) => match v.to_str_checked() {
                        Ok(s) => s,
                        Err(e) => return ser_fatal(e),
                    },
                    None => String::new(),
                };
                Flow::Next(Val::Num(
                    i64::from_str_radix(s.trim(), r)
                        .map(|x| x as f64)
                        .unwrap_or(f64::NAN),
                ))
            }
            Native::MathMin => Flow::Next(Val::Num(
                args.iter().map(Val::to_num).fold(f64::INFINITY, f64::min),
            )),
            Native::MathMax => Flow::Next(Val::Num(
                args.iter()
                    .map(Val::to_num)
                    .fold(f64::NEG_INFINITY, f64::max),
            )),
            Native::MathFloor => {
                Flow::Next(Val::Num(a0.map(|v| v.to_num().floor()).unwrap_or(f64::NAN)))
            }
            Native::MathCeil => {
                Flow::Next(Val::Num(a0.map(|v| v.to_num().ceil()).unwrap_or(f64::NAN)))
            }
            Native::MathAbs => {
                Flow::Next(Val::Num(a0.map(|v| v.to_num().abs()).unwrap_or(f64::NAN)))
            }
            Native::StrMethod(s, m) => self.eval_str_method(s, m, args),
            Native::ArrMethod(arr, m) => self.eval_arr_method(arr, m, args),
        }
    }
    fn eval_arr_method(&mut self, arr: &ArrRef, m: &str, args: &[Val]) -> Flow {
        let a0 = args.first();
        match m {
            "push" => {
                let cur_len = arr.borrow().len();
                let new_len = cur_len.saturating_add(args.len());
                if new_len > MAX_ARRAY_LEN {
                    return Flow::Fatal(ToolError::Message(format!(
                        "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                    )));
                }
                if let Err(f) = self.reserve_elems(args.len()) {
                    return f;
                }
                let mut b = arr.borrow_mut();
                b.extend(args.iter().cloned());
                Flow::Next(Val::Num(b.len() as f64))
            }
            "pop" => Flow::Next(arr.borrow_mut().pop().unwrap_or(Val::Undef)),
            "join" => {
                let sep = match a0 {
                    Some(v) => match v.to_str_checked() {
                        Ok(s) => s,
                        Err(e) => return ser_fatal(e),
                    },
                    None => ",".into(),
                };
                let mut state = SerState::new(MAX_SERIALIZE_STR_BYTES);
                state.ancestors.insert(Rc::as_ptr(arr) as usize);
                let borrowed = arr.borrow();
                let mut out = String::new();
                for (i, item) in borrowed.iter().enumerate() {
                    if i > 0 {
                        if let Err(e) = state.add_bytes(sep.len()) {
                            return ser_fatal(e);
                        }
                        out.push_str(&sep);
                    }
                    let part = match item.to_str_inner(1, &mut state) {
                        Ok(s) => s,
                        Err(e) => return ser_fatal(e),
                    };
                    out.push_str(&part);
                }
                Flow::Next(Val::Str(out))
            }
            "includes" => Flow::Next(Val::Bool(
                a0.is_some_and(|t| arr.borrow().iter().any(|x| x.strict_eq(t))),
            )),
            "indexOf" => Flow::Next(Val::Num(
                a0.and_then(|t| arr.borrow().iter().position(|x| x.strict_eq(t)))
                    .map(|i| i as f64)
                    .unwrap_or(-1.0),
            )),
            "slice" => {
                let b = arr.borrow();
                let (s, e) = norm_slice(b.len(), a0, args.get(1));
                let slice_len = e.saturating_sub(s);
                if slice_len > MAX_ARRAY_LEN {
                    return Flow::Fatal(ToolError::Message(format!(
                        "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                    )));
                }
                if let Err(f) = self.reserve_elems(slice_len) {
                    return f;
                }
                Flow::Next(Val::Arr(Rc::new(RefCell::new(b[s..e].to_vec()))))
            }
            "concat" => {
                let base_len = arr.borrow().len();
                let mut total = base_len;
                for a in args {
                    let add = match a {
                        Val::Arr(x) => x.borrow().len(),
                        _ => 1,
                    };
                    total = total.saturating_add(add);
                    if total > MAX_ARRAY_LEN {
                        return Flow::Fatal(ToolError::Message(format!(
                            "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                        )));
                    }
                }
                if let Err(f) = self.reserve_elems(total) {
                    return f;
                }
                let mut out = arr.borrow().clone();
                for a in args {
                    match a {
                        Val::Arr(x) => out.extend(x.borrow().iter().cloned()),
                        o => out.push(o.clone()),
                    }
                }
                Flow::Next(Val::Arr(Rc::new(RefCell::new(out))))
            }
            "flat" => {
                let mut total = 0usize;
                for x in arr.borrow().iter() {
                    let add = match x {
                        Val::Arr(i) => i.borrow().len(),
                        _ => 1,
                    };
                    total = total.saturating_add(add);
                    if total > MAX_ARRAY_LEN {
                        return Flow::Fatal(ToolError::Message(format!(
                            "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                        )));
                    }
                }
                if let Err(f) = self.reserve_elems(total) {
                    return f;
                }
                let mut out = Vec::with_capacity(total);
                for x in arr.borrow().iter() {
                    match x {
                        Val::Arr(i) => out.extend(i.borrow().iter().cloned()),
                        o => out.push(o.clone()),
                    }
                }
                Flow::Next(Val::Arr(Rc::new(RefCell::new(out))))
            }
            "map" | "filter" | "find" | "some" | "every" | "forEach" => {
                let cb = match a0 {
                    Some(v) => v,
                    None => return Flow::Throw(Val::Str("callback required".into())),
                };
                let mut out = Vec::new();
                for (i, item) in arr.borrow().clone().into_iter().enumerate() {
                    let res = match self.call_val(cb, &[item.clone(), Val::Num(i as f64)]) {
                        Flow::Next(v) => v,
                        other => return other,
                    };
                    match m {
                        "map" => {
                            if out.len() >= MAX_ARRAY_LEN {
                                return Flow::Fatal(ToolError::Message(format!(
                                    "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                                )));
                            }
                            if let Err(f) = self.reserve_elems(1) {
                                return f;
                            }
                            out.push(res);
                        }
                        "filter" if res.truthy() => {
                            if out.len() >= MAX_ARRAY_LEN {
                                return Flow::Fatal(ToolError::Message(format!(
                                    "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                                )));
                            }
                            if let Err(f) = self.reserve_elems(1) {
                                return f;
                            }
                            out.push(item);
                        }
                        "find" if res.truthy() => return Flow::Next(item),
                        "some" if res.truthy() => return Flow::Next(Val::Bool(true)),
                        "every" if !res.truthy() => return Flow::Next(Val::Bool(false)),
                        _ => {}
                    }
                }
                Flow::Next(match m {
                    "map" | "filter" => Val::Arr(Rc::new(RefCell::new(out))),
                    "some" => Val::Bool(false),
                    "every" => Val::Bool(true),
                    _ => Val::Undef,
                })
            }
            "reduce" => {
                let cb = match a0 {
                    Some(v) => v,
                    None => return Flow::Throw(Val::Str("callback required".into())),
                };
                let items = arr.borrow().clone();
                let (mut acc, st) = if let Some(init) = args.get(1) {
                    (init.clone(), 0)
                } else if let Some(first) = items.first() {
                    (first.clone(), 1)
                } else {
                    return Flow::Throw(Val::Str(
                        "reduce of empty array with no initial value".into(),
                    ));
                };
                for (i, item) in items.into_iter().enumerate().skip(st) {
                    acc = match self.call_val(cb, &[acc, item, Val::Num(i as f64)]) {
                        Flow::Next(v) => v,
                        other => return other,
                    };
                }
                Flow::Next(acc)
            }
            _ => Flow::Next(Val::Undef),
        }
    }
}

fn add_vals(lv: &Val, rv: &Val) -> Flow {
    if matches!(lv, Val::Str(_)) || matches!(rv, Val::Str(_)) {
        let ls = match lv.to_str_checked() {
            Ok(s) => s,
            Err(e) => return ser_fatal(e),
        };
        let rs = match rv.to_str_checked() {
            Ok(s) => s,
            Err(e) => return ser_fatal(e),
        };
        if ls.len().saturating_add(rs.len()) > MAX_STRING_BYTES {
            return Flow::Fatal(ToolError::Message("string size limit exceeded".into()));
        }
        let mut s = String::with_capacity(ls.len() + rs.len());
        s.push_str(&ls);
        s.push_str(&rs);
        Flow::Next(Val::Str(s))
    } else {
        Flow::Next(Val::Num(lv.to_num() + rv.to_num()))
    }
}

fn norm_slice(len: usize, start: Option<&Val>, end: Option<&Val>) -> (usize, usize) {
    let conv = |v: &Val| {
        let n = v.to_num();
        if n.is_nan() {
            return 0;
        }
        let i = n as isize;
        if i < 0 {
            (len as isize + i).max(0) as usize
        } else {
            (i as usize).min(len)
        }
    };
    let s = start.map(conv).unwrap_or(0);
    (s, end.map(conv).unwrap_or(len).max(s))
}

impl<'a, 'b> Vm<'a, 'b> {
    fn eval_str_method(&mut self, s: &str, m: &str, args: &[Val]) -> Flow {
        let a0 = args.first();
        let opt_str = |v: Option<&Val>| -> Result<String, Flow> {
            match v {
                Some(x) => x.to_str_checked().map_err(ser_fatal),
                None => Ok(String::new()),
            }
        };
        Flow::Next(match m {
            "split" => {
                let sep = match opt_str(a0) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                let mut v = Vec::new();
                if sep.is_empty() {
                    for c in s.chars() {
                        if v.len() >= MAX_ARRAY_LEN {
                            return Flow::Fatal(ToolError::Message(format!(
                                "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                            )));
                        }
                        v.push(Val::Str(c.to_string()));
                    }
                } else {
                    for p in s.split(&sep) {
                        if v.len() >= MAX_ARRAY_LEN {
                            return Flow::Fatal(ToolError::Message(format!(
                                "Code Mode array length limit exceeded ({MAX_ARRAY_LEN})"
                            )));
                        }
                        v.push(Val::Str(p.to_string()));
                    }
                }
                if let Err(f) = self.reserve_elems(v.len()) {
                    return f;
                }
                Val::Arr(Rc::new(RefCell::new(v)))
            }
            "trim" => Val::Str(s.trim().into()),
            "trimStart" => Val::Str(s.trim_start().into()),
            "trimEnd" => Val::Str(s.trim_end().into()),
            "includes" => {
                let needle = match opt_str(a0) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                Val::Bool(s.contains(&needle))
            }
            "startsWith" => {
                let needle = match opt_str(a0) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                Val::Bool(s.starts_with(&needle))
            }
            "endsWith" => {
                let needle = match opt_str(a0) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                Val::Bool(s.ends_with(&needle))
            }
            "indexOf" => {
                let needle = match opt_str(a0) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                Val::Num(
                    s.find(&needle)
                        .map(|b| s[..b].chars().count() as f64)
                        .unwrap_or(-1.0),
                )
            }
            "slice" | "substring" => {
                let c: Vec<char> = s.chars().collect();
                let (st, en) = norm_slice(c.len(), a0, args.get(1));
                Val::Str(c[st..en].iter().collect())
            }
            "replace" => {
                let from = match opt_str(a0) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                let to = match opt_str(args.get(1)) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                Val::Str(s.replacen(&from, &to, 1))
            }
            "replaceAll" => {
                let from = match opt_str(a0) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                let to = match opt_str(args.get(1)) {
                    Ok(v) => v,
                    Err(f) => return f,
                };
                let replaced = s.replace(&from, &to);
                if replaced.len() > MAX_STRING_BYTES {
                    return Flow::Fatal(ToolError::Message("string size limit exceeded".into()));
                }
                Val::Str(replaced)
            }
            "toLowerCase" => Val::Str(s.to_lowercase()),
            "toUpperCase" => Val::Str(s.to_uppercase()),
            _ => Val::Undef,
        })
    }
}

fn cmp_lt(a: &Val, b: &Val) -> bool {
    match (a, b) {
        (Val::Str(x), Val::Str(y)) => x < y,
        _ => a.to_num() < b.to_num(),
    }
}

const STR_METHODS: &[&str] = &[
    "split",
    "trim",
    "trimStart",
    "trimEnd",
    "includes",
    "startsWith",
    "endsWith",
    "indexOf",
    "slice",
    "substring",
    "replace",
    "replaceAll",
    "toLowerCase",
    "toUpperCase",
];
const ARR_METHODS: &[&str] = &[
    "push", "pop", "join", "includes", "indexOf", "slice", "concat", "flat", "map", "filter",
    "find", "some", "every", "forEach", "reduce",
];

fn get_prop(v: &Val, prop: &str) -> Val {
    match v {
        Val::Obj(o) => o.borrow().get(prop).cloned().unwrap_or(Val::Undef),
        Val::Str(s) if prop == "length" => Val::Num(s.chars().count() as f64),
        Val::Str(s) => STR_METHODS
            .iter()
            .find(|&&m| m == prop)
            .map(|&m| Val::Native(Native::StrMethod(s.clone(), m)))
            .unwrap_or(Val::Undef),
        Val::Arr(a) if prop == "length" => Val::Num(a.borrow().len() as f64),
        Val::Arr(a) => ARR_METHODS
            .iter()
            .find(|&&m| m == prop)
            .map(|&m| Val::Native(Native::ArrMethod(Rc::clone(a), m)))
            .unwrap_or(Val::Undef),
        Val::Ns("tools") => match prop {
            "call_json" => Val::Native(Native::ToolCallJson),
            "try_call" => Val::Native(Native::ToolTryCall),
            name => Val::Native(Native::Tool(name.to_string())),
        },
        Val::Ns("json") => match prop {
            "parse" => Val::Native(Native::JsonParse),
            "stringify" => Val::Native(Native::JsonStringify),
            _ => Val::Undef,
        },
        Val::Ns("console") if matches!(prop, "log" | "error") => Val::Native(Native::ConsoleLog),
        Val::Ns("object") => match prop {
            "keys" => Val::Native(Native::ObjKeys),
            "values" => Val::Native(Native::ObjValues),
            "entries" => Val::Native(Native::ObjEntries),
            _ => Val::Undef,
        },
        Val::Ns("array") if prop == "isArray" => Val::Native(Native::ArrIsArray),
        Val::Ns("math") => match prop {
            "min" => Val::Native(Native::MathMin),
            "max" => Val::Native(Native::MathMax),
            "floor" => Val::Native(Native::MathFloor),
            "ceil" => Val::Native(Native::MathCeil),
            "abs" => Val::Native(Native::MathAbs),
            _ => Val::Undef,
        },
        _ => Val::Undef,
    }
}

fn init_globals() -> Scope {
    let scope = EnvFrame::new(None);
    let mut v = scope.borrow_mut();
    for (k, val) in [
        ("tools", Val::Ns("tools")),
        ("JSON", Val::Ns("json")),
        ("console", Val::Ns("console")),
        ("Object", Val::Ns("object")),
        ("Array", Val::Ns("array")),
        ("Math", Val::Ns("math")),
        ("String", Val::Native(Native::CastStr)),
        ("Number", Val::Native(Native::CastNum)),
        ("Boolean", Val::Native(Native::CastBool)),
        ("parseInt", Val::Native(Native::ParseInt)),
    ] {
        v.vars.insert(k.into(), val);
    }
    drop(v);
    scope
}

fn run_js_mode(
    code: &str,
    config: &Config,
    tasks: &Arc<TaskManager>,
    ctx: &mut ExecContext<'_>,
) -> Result<String, ToolError> {
    let toks = lex(code).map_err(|e| ToolError::Message(format!("Code Mode syntax error: {e}")))?;
    let stmts = (Parser {
        toks,
        pos: 0,
        depth: 0,
    })
    .parse_program()
    .map_err(|e| ToolError::Message(format!("Code Mode parse error: {e}")))?;
    let globals = init_globals();
    let mut vm = Vm {
        config,
        tasks,
        ctx,
        gas: 0,
        tool_calls: 0,
        depth: 0,
        eval_depth: 0,
        total_alloc_elems: 0,
        logs: Vec::new(),
    };
    let ret = match vm.exec_block(&stmts, &globals) {
        Flow::Return(v) | Flow::Next(v) => v,
        Flow::Throw(e) => {
            let msg = e
                .to_str_checked()
                .unwrap_or_else(|err| format!("<unserializable error: {err}>"));
            return Err(ToolError::Message(format!("Code Mode error: {msg}")));
        }
        Flow::Fatal(e) => return Err(e),
        Flow::Break => {
            return Err(ToolError::Message(
                "Code Mode error: illegal `break`".into(),
            ));
        }
        Flow::Continue => {
            return Err(ToolError::Message(
                "Code Mode error: illegal `continue`".into(),
            ));
        }
    };
    let result_json = ret
        .to_json_checked()
        .map_err(|e| ToolError::Message(format!("Code Mode serialization error: {e}")))?;
    let out = JsonValue::object(vec![
        ("status", JsonValue::str("ok")),
        ("tool_calls", JsonValue::int(vm.tool_calls as i64)),
        ("gas_used", JsonValue::int(vm.gas as i64)),
        (
            "logs",
            JsonValue::Array(vm.logs.into_iter().map(JsonValue::String).collect()),
        ),
        ("result", result_json),
    ])
    .to_json_string();
    Ok(cap_utf8(out, MAX_OUTPUT_BYTES))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SecretSource, TailscaleMode, WorkspaceMount, finalize_mounts};
    use crate::ownership::OwnershipRegistry;

    fn eval_code(code: &str) -> Result<String, ToolError> {
        let cwd = std::env::temp_dir();
        let mount = WorkspaceMount::parse_spec(&cwd.to_string_lossy(), true).unwrap();
        let (root, mounts) = finalize_mounts(vec![mount]).unwrap();
        let cfg = Config {
            bind: "127.0.0.1:0".to_string(),
            root,
            mounts,
            public_url: None,
            secret: "test-secret".to_string(),
            secret_source: SecretSource::CliOrEnv,
            state_dir: None,
            kill_tasks_on_exit: true,
            allow_ts_users: Vec::new(),
            default_timeout_secs: 5,
            max_timeout_secs: 10,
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
        };
        let (tasks, _, _) = TaskManager::new(None, true).unwrap();
        let mut ctx = ExecContext::none();
        tool_code_mode_ctx(
            &JsonValue::object(vec![("code", JsonValue::str(code))]),
            &cfg,
            &tasks,
            &mut ctx,
        )
    }

    fn err_msg(res: Result<String, ToolError>) -> String {
        match res {
            Ok(v) => panic!("expected Err, got Ok({v})"),
            Err(ToolError::Message(m)) => m,
            Err(other) => panic!("expected ToolError::Message, got {other:?}"),
        }
    }

    #[test]
    fn cyclic_array_and_object_return_clean_error() {
        let m1 = err_msg(eval_code("const a = []; a.push(a); return a;"));
        assert!(m1.contains("cyclic"), "unexpected msg: {m1}");

        let m2 = err_msg(eval_code("const o = {}; o.self = o; return o;"));
        assert!(m2.contains("cyclic"), "unexpected msg: {m2}");

        let m3 = err_msg(eval_code(
            "const a = []; a.push(a); return JSON.stringify(a);",
        ));
        assert!(m3.contains("cyclic"), "unexpected msg: {m3}");

        let m4 = err_msg(eval_code(
            "const o = {}; o.self = o; return JSON.stringify(o);",
        ));
        assert!(m4.contains("cyclic"), "unexpected msg: {m4}");

        let m5 = err_msg(eval_code(
            "const a = []; a.push(a); console.log(a); return 1;",
        ));
        assert!(m5.contains("cyclic"), "unexpected msg: {m5}");

        let m6 = err_msg(eval_code("const a = []; a.push(a); return a.join(',');"));
        assert!(m6.contains("cyclic"), "unexpected msg: {m6}");
    }

    #[test]
    fn dag_exponential_blowup_rejected() {
        let m1 = err_msg(eval_code(
            "let x = [1]; for (let i = 0; i < 30; i++) { x = [x, x]; } return x;",
        ));
        assert!(m1.contains("limit"), "unexpected msg: {m1}");

        let m2 = err_msg(eval_code(
            "let x = [1]; for (let i = 0; i < 30; i++) { x = [x, x]; } return JSON.stringify(x);",
        ));
        assert!(m2.contains("limit"), "unexpected msg: {m2}");

        let m3 = err_msg(eval_code(
            "let x = [1]; for (let i = 0; i < 30; i++) { x = [x, x]; } console.log(x); return 1;",
        ));
        assert!(m3.contains("limit"), "unexpected msg: {m3}");
    }

    #[test]
    fn sparse_and_invalid_array_index_rejected() {
        let m1 = err_msg(eval_code(
            "const a = []; a[1000000000] = 1; return a.length;",
        ));
        assert!(m1.contains("array index"), "unexpected msg: {m1}");

        let m2 = err_msg(eval_code("const a = []; a[-1] = 1; return a.length;"));
        assert!(m2.contains("array index"), "unexpected msg: {m2}");

        let m3 = err_msg(eval_code("const a = []; a[1.5] = 1; return a.length;"));
        assert!(m3.contains("array index"), "unexpected msg: {m3}");

        let m4 = err_msg(eval_code("const a = []; a[NaN] = 1; return a.length;"));
        assert!(m4.contains("array index"), "unexpected msg: {m4}");
    }

    #[test]
    fn deep_nesting_parse_and_template_rejected() {
        let parens = format!("return {}1{};", "(".repeat(2000), ")".repeat(2000));
        let m1 = err_msg(eval_code(&parens));
        assert!(m1.contains("depth"), "unexpected msg: {m1}");

        let brackets = format!("return {}{};", "[".repeat(500), "]".repeat(500));
        let m2 = err_msg(eval_code(&brackets));
        assert!(m2.contains("depth"), "unexpected msg: {m2}");

        let bangs = format!("return {}true;", "!".repeat(500));
        let m3 = err_msg(eval_code(&bangs));
        assert!(m3.contains("depth"), "unexpected msg: {m3}");

        let tmpl = format!("return {};", "`${".repeat(300) + "1" + &"}`".repeat(300));
        let m4 = err_msg(eval_code(&tmpl));
        assert!(m4.contains("depth"), "unexpected msg: {m4}");
    }

    #[test]
    fn shared_non_cyclic_array_and_normal_scripts_still_work() {
        let ok = eval_code(
            "const s = [1, 2]; const a = [s, s]; return { a, j: JSON.stringify(a), str: String(s) };",
        )
        .expect("shared non-cyclic array should succeed");
        assert!(ok.contains("\"status\":\"ok\""), "unexpected output: {ok}");
        assert!(ok.contains("[[1,2],[1,2]]"), "unexpected output: {ok}");
    }

    #[test]
    fn self_referencing_compound_assign_does_not_panic() {
        let m = err_msg(eval_code("const a = []; a.push(a); a[0] += 'x'; return a;"));
        assert!(m.contains("cyclic"), "unexpected msg: {m}");
    }
}
