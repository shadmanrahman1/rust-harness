//! Safe, bounded CEL expression parser and evaluator.
//!
//! Mirrors `omnigent/policies/builtins/cel.py` with deterministic step and
//! allocation budgets, bounded AST depth, and a bounded compiled-program cache.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use regex::Regex;
use rh_core::Phase;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};
use thiserror::Error;

/// Maximum CEL source length accepted during validation (16 KiB).
pub const MAX_CEL_SOURCE_LENGTH: usize = 16_384;

/// Maximum AST nesting depth permitted by the parser.
pub const MAX_CEL_AST_DEPTH: usize = 64;

/// Default evaluation step limit matching `omnigent/policies/builtins/cel.py`.
pub const DEFAULT_MAX_STEPS: usize = 50_000;

/// Default intermediate value-work budget matching `omnigent/policies/builtins/cel.py`.
pub const DEFAULT_MAX_VALUE_WORK: usize = 500_000;

/// Bounded compiled-program cache capacity.
pub const PROGRAM_CACHE_CAPACITY: usize = 64;

/// Maximum regex pattern length allowed in `.matches(...)`.
const MAX_REGEX_PATTERN_LEN: usize = 4_096;

/// Errors returned by CEL compilation, validation, and evaluation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CelError {
    #[error("CEL policy: expression exceeds {max} characters")]
    SourceTooLong { max: usize },

    #[error("CEL policy: compile error in expression: {message}")]
    Compile { message: String },

    #[error("CEL policy: nesting depth exceeds {max}")]
    DepthExceeded { max: usize },

    #[error("CEL evaluation error: {message}")]
    Eval { message: String },

    #[error("CEL policy: execution budget exceeded ({kind})")]
    BudgetExceeded { kind: &'static str },

    #[error("CEL policy: state_updates must be a list of maps")]
    InvalidStateUpdates { message: String },

    #[error("CEL policy: state_updates cannot change reserved keys")]
    ReservedStateKey,
}

impl CelError {
    fn compile(msg: impl Into<String>) -> Self {
        Self::Compile {
            message: msg.into(),
        }
    }

    fn eval(msg: impl Into<String>) -> Self {
        Self::Eval {
            message: msg.into(),
        }
    }
}

/// Resource limits for CEL compilation and evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CelLimits {
    pub max_source_len: usize,
    pub max_ast_depth: usize,
    pub max_steps: usize,
    pub max_value_work: usize,
}

impl Default for CelLimits {
    fn default() -> Self {
        Self {
            max_source_len: MAX_CEL_SOURCE_LENGTH,
            max_ast_depth: MAX_CEL_AST_DEPTH,
            max_steps: DEFAULT_MAX_STEPS,
            max_value_work: DEFAULT_MAX_VALUE_WORK,
        }
    }
}

/// Map key types supported in CEL maps.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CelMapKey {
    Bool(bool),
    Int(i64),
    Uint(u64),
    String(String),
}

impl CelMapKey {
    fn from_value(val: &CelValue) -> Result<Self, CelError> {
        match val {
            CelValue::Bool(b) => Ok(Self::Bool(*b)),
            CelValue::Int(i) => Ok(Self::Int(*i)),
            CelValue::Uint(u) => Ok(Self::Uint(*u)),
            CelValue::String(s) => Ok(Self::String(s.clone())),
            other => Err(CelError::eval(format!(
                "unsupported map key type {}",
                other.type_name()
            ))),
        }
    }

    fn to_value(&self) -> CelValue {
        match self {
            Self::Bool(b) => CelValue::Bool(*b),
            Self::Int(i) => CelValue::Int(*i),
            Self::Uint(u) => CelValue::Uint(*u),
            Self::String(s) => CelValue::String(s.clone()),
        }
    }

    fn as_json_key(&self) -> String {
        match self {
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Uint(u) => u.to_string(),
            Self::String(s) => s.clone(),
        }
    }
}

/// Runtime value in the CEL evaluator.
#[derive(Debug, Clone, PartialEq)]
pub enum CelValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Double(f64),
    String(String),
    Bytes(Vec<u8>),
    List(Vec<CelValue>),
    Map(BTreeMap<CelMapKey, CelValue>),
}

impl CelValue {
    /// Human-readable CEL type name.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null_type",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Uint(_) => "uint",
            Self::Double(_) => "double",
            Self::String(_) => "string",
            Self::Bytes(_) => "bytes",
            Self::List(_) => "list",
            Self::Map(_) => "map",
        }
    }

    /// Build a `CelValue::Map` from string-keyed entries.
    pub fn map_from_str_pairs<I, K>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, CelValue)>,
        K: Into<String>,
    {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(CelMapKey::String(k.into()), v);
        }
        Self::Map(map)
    }

    /// Convert from a `serde_json::Value`.
    pub fn from_json(value: &JsonValue) -> Self {
        match value {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Self::Uint(u)
                } else {
                    Self::Double(n.as_f64().unwrap_or(0.0))
                }
            }
            JsonValue::String(s) => Self::String(s.clone()),
            JsonValue::Array(items) => Self::List(items.iter().map(Self::from_json).collect()),
            JsonValue::Object(obj) => {
                let mut map = BTreeMap::new();
                for (k, v) in obj {
                    map.insert(CelMapKey::String(k.clone()), Self::from_json(v));
                }
                Self::Map(map)
            }
        }
    }

    /// Convert to a `serde_json::Value`.
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Int(i) => JsonValue::Number((*i).into()),
            Self::Uint(u) => JsonValue::Number((*u).into()),
            Self::Double(f) => JsonNumber::from_f64(*f)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null),
            Self::String(s) => JsonValue::String(s.clone()),
            Self::Bytes(b) => {
                // Match JSON representation of bytes when converted to JSON.
                JsonValue::String(String::from_utf8_lossy(b).into_owned())
            }
            Self::List(items) => JsonValue::Array(items.iter().map(Self::to_json).collect()),
            Self::Map(map) => {
                let mut obj = JsonMap::new();
                for (k, v) in map {
                    obj.insert(k.as_json_key(), v.to_json());
                }
                JsonValue::Object(obj)
            }
        }
    }

    /// Look up a string field on a map.
    pub fn get_field(&self, name: &str) -> Option<&CelValue> {
        match self {
            Self::Map(map) => map.get(&CelMapKey::String(name.to_owned())),
            _ => None,
        }
    }

    /// Exact or numeric cross-type CEL equality.
    pub fn cel_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::List(a), Self::List(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.cel_eq(y))
            }
            (Self::Map(a), Self::Map(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, v)| b.get(k).is_some_and(|ov| v.cel_eq(ov)))
            }
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Uint(a), Self::Uint(b)) => a == b,
            (Self::Double(a), Self::Double(b)) => a == b,
            (Self::Int(a), Self::Uint(b)) => *a >= 0 && (*a as u64) == *b,
            (Self::Uint(a), Self::Int(b)) => *b >= 0 && *a == (*b as u64),
            (Self::Int(a), Self::Double(b)) => (*a as f64) == *b,
            (Self::Double(a), Self::Int(b)) => *a == (*b as f64),
            (Self::Uint(a), Self::Double(b)) => (*a as f64) == *b,
            (Self::Double(a), Self::Uint(b)) => *a == (*b as f64),
            _ => false,
        }
    }
}

impl fmt::Display for CelValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(i) => write!(f, "{i}"),
            Self::Uint(u) => write!(f, "{u}"),
            Self::Double(d) => write!(f, "{d}"),
            Self::String(s) => f.write_str(s),
            Self::Bytes(b) => f.write_str(&String::from_utf8_lossy(b)),
            Self::List(_) | Self::Map(_) => f.write_str(&self.to_json().to_string()),
        }
    }
}

// ── Lexer ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Int(i64),
    Uint(u64),
    Double(f64),
    Str(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Null,
    In,
    AndAnd,
    OrOr,
    EqEq,
    NotEq,
    LtEq,
    GtEq,
    Lt,
    Gt,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    Question,
    Colon,
    Dot,
    Comma,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'/' && self.peek_at(1) == Some(b'/') {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn tokenize(&mut self) -> Result<Vec<Token>, CelError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws_and_comments();
            let Some(b) = self.peek() else {
                break;
            };
            let tok = match b {
                b'&' if self.peek_at(1) == Some(b'&') => {
                    self.pos += 2;
                    Token::AndAnd
                }
                b'|' if self.peek_at(1) == Some(b'|') => {
                    self.pos += 2;
                    Token::OrOr
                }
                b'=' if self.peek_at(1) == Some(b'=') => {
                    self.pos += 2;
                    Token::EqEq
                }
                b'!' if self.peek_at(1) == Some(b'=') => {
                    self.pos += 2;
                    Token::NotEq
                }
                b'<' if self.peek_at(1) == Some(b'=') => {
                    self.pos += 2;
                    Token::LtEq
                }
                b'>' if self.peek_at(1) == Some(b'=') => {
                    self.pos += 2;
                    Token::GtEq
                }
                b'<' => {
                    self.pos += 1;
                    Token::Lt
                }
                b'>' => {
                    self.pos += 1;
                    Token::Gt
                }
                b'+' => {
                    self.pos += 1;
                    Token::Plus
                }
                b'-' => {
                    self.pos += 1;
                    Token::Minus
                }
                b'*' => {
                    self.pos += 1;
                    Token::Star
                }
                b'/' => {
                    self.pos += 1;
                    Token::Slash
                }
                b'%' => {
                    self.pos += 1;
                    Token::Percent
                }
                b'!' => {
                    self.pos += 1;
                    Token::Bang
                }
                b'?' => {
                    self.pos += 1;
                    Token::Question
                }
                b':' => {
                    self.pos += 1;
                    Token::Colon
                }
                b'.' => {
                    if self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
                        self.lex_number()?
                    } else {
                        self.pos += 1;
                        Token::Dot
                    }
                }
                b',' => {
                    self.pos += 1;
                    Token::Comma
                }
                b'(' => {
                    self.pos += 1;
                    Token::LParen
                }
                b')' => {
                    self.pos += 1;
                    Token::RParen
                }
                b'[' => {
                    self.pos += 1;
                    Token::LBracket
                }
                b']' => {
                    self.pos += 1;
                    Token::RBracket
                }
                b'{' => {
                    self.pos += 1;
                    Token::LBrace
                }
                b'}' => {
                    self.pos += 1;
                    Token::RBrace
                }
                b'"' | b'\'' => self.lex_quoted(false, false)?,
                b'r' | b'R' if matches!(self.peek_at(1), Some(b'"' | b'\'')) => {
                    self.pos += 1;
                    self.lex_quoted(true, false)?
                }
                b'b' | b'B' if matches!(self.peek_at(1), Some(b'"' | b'\'')) => {
                    self.pos += 1;
                    self.lex_quoted(false, true)?
                }
                b'r' | b'R'
                    if matches!(self.peek_at(1), Some(b'b' | b'B'))
                        && matches!(self.peek_at(2), Some(b'"' | b'\'')) =>
                {
                    self.pos += 2;
                    self.lex_quoted(true, true)?
                }
                b'b' | b'B'
                    if matches!(self.peek_at(1), Some(b'r' | b'R'))
                        && matches!(self.peek_at(2), Some(b'"' | b'\'')) =>
                {
                    self.pos += 2;
                    self.lex_quoted(true, true)?
                }
                c if c.is_ascii_digit() => self.lex_number()?,
                c if c.is_ascii_alphabetic() || c == b'_' => self.lex_ident(),
                other => {
                    return Err(CelError::compile(format!(
                        "unexpected character '{}' at byte {}",
                        other as char, self.pos
                    )));
                }
            };
            tokens.push(tok);
        }
        Ok(tokens)
    }

    fn lex_ident(&mut self) -> Token {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let word = &self.src[start..self.pos];
        match word {
            "true" => Token::Bool(true),
            "false" => Token::Bool(false),
            "null" => Token::Null,
            "in" => Token::In,
            _ => Token::Ident(word.to_owned()),
        }
    }

    fn lex_number(&mut self) -> Result<Token, CelError> {
        let start = self.pos;
        if self.peek() == Some(b'0') && matches!(self.peek_at(1), Some(b'x' | b'X')) {
            self.pos += 2;
            let hex_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_hexdigit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == hex_start {
                return Err(CelError::compile("invalid hex literal"));
            }
            let hex_str = &self.src[hex_start..self.pos];
            if matches!(self.peek(), Some(b'u' | b'U')) {
                self.pos += 1;
                let u = u64::from_str_radix(hex_str, 16)
                    .map_err(|e| CelError::compile(format!("invalid uint hex literal: {e}")))?;
                return Ok(Token::Uint(u));
            }
            let i = i64::from_str_radix(hex_str, 16)
                .map_err(|e| CelError::compile(format!("invalid int hex literal: {e}")))?;
            return Ok(Token::Int(i));
        }

        let mut is_float = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
            is_float = true;
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == exp_start {
                return Err(CelError::compile("invalid float exponent"));
            }
        }
        if !is_float && matches!(self.peek(), Some(b'u' | b'U')) {
            let num_str = &self.src[start..self.pos];
            self.pos += 1;
            let u = num_str
                .parse::<u64>()
                .map_err(|e| CelError::compile(format!("invalid uint literal: {e}")))?;
            return Ok(Token::Uint(u));
        }
        let num_str = &self.src[start..self.pos];
        if is_float {
            let f = num_str
                .parse::<f64>()
                .map_err(|e| CelError::compile(format!("invalid double literal: {e}")))?;
            Ok(Token::Double(f))
        } else {
            let i = num_str
                .parse::<i64>()
                .map_err(|e| CelError::compile(format!("invalid int literal: {e}")))?;
            Ok(Token::Int(i))
        }
    }

    fn lex_quoted(&mut self, raw: bool, is_bytes: bool) -> Result<Token, CelError> {
        let quote = self
            .peek()
            .ok_or_else(|| CelError::compile("missing quote"))?;
        let triple = self.peek_at(1) == Some(quote) && self.peek_at(2) == Some(quote);
        self.pos += if triple { 3 } else { 1 };

        let mut out_bytes = Vec::new();
        loop {
            if self.pos >= self.bytes.len() {
                return Err(CelError::compile("unterminated string literal"));
            }
            if triple {
                if self.peek() == Some(quote)
                    && self.peek_at(1) == Some(quote)
                    && self.peek_at(2) == Some(quote)
                {
                    self.pos += 3;
                    break;
                }
            } else {
                let b = self.bytes[self.pos];
                if b == quote {
                    self.pos += 1;
                    break;
                }
                if b == b'\n' || b == b'\r' {
                    return Err(CelError::compile("newline inside single-line string"));
                }
            }

            let b = self.bytes[self.pos];
            if !raw && b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| CelError::compile("unterminated escape sequence"))?;
                self.pos += 1;
                match esc {
                    b'a' => out_bytes.push(0x07),
                    b'b' => out_bytes.push(0x08),
                    b'f' => out_bytes.push(0x0c),
                    b'n' => out_bytes.push(b'\n'),
                    b'r' => out_bytes.push(b'\r'),
                    b't' => out_bytes.push(b'\t'),
                    b'v' => out_bytes.push(0x0b),
                    b'\\' => out_bytes.push(b'\\'),
                    b'\'' => out_bytes.push(b'\''),
                    b'"' => out_bytes.push(b'"'),
                    b'`' => out_bytes.push(b'`'),
                    b'?' => out_bytes.push(b'?'),
                    b'x' | b'X' => {
                        let hex_slice = self
                            .src
                            .get(self.pos..self.pos + 2)
                            .ok_or_else(|| CelError::compile("short \\x escape"))?;
                        self.pos += 2;
                        let val = u8::from_str_radix(hex_slice, 16)
                            .map_err(|_| CelError::compile("invalid \\x escape"))?;
                        if is_bytes {
                            out_bytes.push(val);
                        } else {
                            let ch = char::from(val);
                            let mut buf = [0u8; 4];
                            out_bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                    }
                    b'u' => {
                        if is_bytes {
                            return Err(CelError::compile("\\u not allowed in bytes literal"));
                        }
                        let hex_slice = self
                            .src
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| CelError::compile("short \\u escape"))?;
                        self.pos += 4;
                        let cp = u32::from_str_radix(hex_slice, 16)
                            .map_err(|_| CelError::compile("invalid \\u escape"))?;
                        let ch = char::from_u32(cp)
                            .ok_or_else(|| CelError::compile("invalid unicode scalar"))?;
                        let mut buf = [0u8; 4];
                        out_bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    b'0'..=b'3' => {
                        let oct_slice = self
                            .src
                            .get(self.pos - 1..self.pos + 2)
                            .ok_or_else(|| CelError::compile("short octal escape"))?;
                        if !oct_slice.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
                            return Err(CelError::compile("invalid octal escape"));
                        }
                        self.pos += 2;
                        let val = u8::from_str_radix(oct_slice, 8)
                            .map_err(|_| CelError::compile("invalid octal escape"))?;
                        out_bytes.push(val);
                    }
                    _ => return Err(CelError::compile("invalid escape sequence")),
                }
            } else {
                // Copy UTF-8 char or raw byte.
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| CelError::compile("invalid utf-8 in string"))?;
                let len = ch.len_utf8();
                out_bytes.extend_from_slice(&self.bytes[self.pos..self.pos + len]);
                self.pos += len;
            }
        }

        if is_bytes {
            Ok(Token::Bytes(out_bytes))
        } else {
            let s = String::from_utf8(out_bytes)
                .map_err(|_| CelError::compile("invalid UTF-8 in string literal"))?;
            Ok(Token::Str(s))
        }
    }
}

// ── AST & Parser ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnaryOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Debug, Clone)]
enum Expr {
    Literal(CelValue),
    Ident(String),
    List(Vec<Expr>),
    Map(Vec<(Expr, Expr)>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Ternary {
        cond: Box<Expr>,
        when_true: Box<Expr>,
        when_false: Box<Expr>,
    },
    Field {
        target: Box<Expr>,
        field: String,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    Has {
        target: Box<Expr>,
        field: String,
    },
    Call {
        target: Option<Box<Expr>>,
        name: String,
        args: Vec<Expr>,
    },
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    max_depth: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>, max_depth: usize) -> Self {
        Self {
            tokens,
            pos: 0,
            max_depth,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Token) -> Result<(), CelError> {
        match self.next() {
            Some(ref t) if t == expected => Ok(()),
            Some(other) => Err(CelError::compile(format!(
                "expected {expected:?}, got {other:?}"
            ))),
            None => Err(CelError::compile(format!(
                "expected {expected:?}, got end of input"
            ))),
        }
    }

    fn parse(&mut self) -> Result<Expr, CelError> {
        let expr = self.parse_ternary(0)?;
        if let Some(extra) = self.peek() {
            return Err(CelError::compile(format!(
                "unexpected trailing token {extra:?}"
            )));
        }
        Ok(expr)
    }

    fn check_depth(&self, depth: usize) -> Result<(), CelError> {
        if depth > self.max_depth {
            return Err(CelError::DepthExceeded {
                max: self.max_depth,
            });
        }
        Ok(())
    }

    fn parse_ternary(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let cond = self.parse_or(depth + 1)?;
        if matches!(self.peek(), Some(Token::Question)) {
            self.pos += 1;
            let when_true = self.parse_ternary(depth + 1)?;
            self.expect(&Token::Colon)?;
            let when_false = self.parse_ternary(depth + 1)?;
            return Ok(Expr::Ternary {
                cond: Box::new(cond),
                when_true: Box::new(when_true),
                when_false: Box::new(when_false),
            });
        }
        Ok(cond)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let mut left = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.pos += 1;
            let right = self.parse_and(depth + 1)?;
            left = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let mut left = self.parse_rel(depth + 1)?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.pos += 1;
            let right = self.parse_rel(depth + 1)?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_rel(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let mut left = self.parse_add(depth + 1)?;
        while let Some(op) = match self.peek() {
            Some(Token::EqEq) => Some(BinaryOp::Eq),
            Some(Token::NotEq) => Some(BinaryOp::Ne),
            Some(Token::Lt) => Some(BinaryOp::Lt),
            Some(Token::LtEq) => Some(BinaryOp::Le),
            Some(Token::Gt) => Some(BinaryOp::Gt),
            Some(Token::GtEq) => Some(BinaryOp::Ge),
            Some(Token::In) => Some(BinaryOp::In),
            _ => None,
        } {
            self.pos += 1;
            let right = self.parse_add(depth + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_add(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let mut left = self.parse_mul(depth + 1)?;
        while let Some(op) = match self.peek() {
            Some(Token::Plus) => Some(BinaryOp::Add),
            Some(Token::Minus) => Some(BinaryOp::Sub),
            _ => None,
        } {
            self.pos += 1;
            let right = self.parse_mul(depth + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_mul(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let mut left = self.parse_unary(depth + 1)?;
        while let Some(op) = match self.peek() {
            Some(Token::Star) => Some(BinaryOp::Mul),
            Some(Token::Slash) => Some(BinaryOp::Div),
            Some(Token::Percent) => Some(BinaryOp::Rem),
            _ => None,
        } {
            self.pos += 1;
            let right = self.parse_unary(depth + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        match self.peek() {
            Some(Token::Bang) => {
                self.pos += 1;
                let expr = self.parse_unary(depth + 1)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                })
            }
            Some(Token::Minus) => {
                self.pos += 1;
                let expr = self.parse_unary(depth + 1)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                })
            }
            _ => self.parse_postfix(depth + 1),
        }
    }

    fn parse_postfix(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let mut expr = self.parse_primary(depth + 1)?;
        loop {
            match self.peek() {
                Some(Token::Dot) => {
                    self.pos += 1;
                    let field = match self.next() {
                        Some(Token::Ident(name)) => name,
                        Some(Token::In) => "in".to_owned(),
                        other => {
                            return Err(CelError::compile(format!(
                                "expected identifier after '.', got {other:?}"
                            )));
                        }
                    };
                    if matches!(self.peek(), Some(Token::LParen)) {
                        let args = self.parse_arg_list(depth + 1)?;
                        expr = Expr::Call {
                            target: Some(Box::new(expr)),
                            name: field,
                            args,
                        };
                    } else {
                        expr = Expr::Field {
                            target: Box::new(expr),
                            field,
                        };
                    }
                }
                Some(Token::LBracket) => {
                    self.pos += 1;
                    let index = self.parse_ternary(depth + 1)?;
                    self.expect(&Token::RBracket)?;
                    expr = Expr::Index {
                        target: Box::new(expr),
                        index: Box::new(index),
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, CelError> {
        self.check_depth(depth)?;
        let tok = self
            .next()
            .ok_or_else(|| CelError::compile("unexpected end of expression"))?;
        match tok {
            Token::Null => Ok(Expr::Literal(CelValue::Null)),
            Token::Bool(b) => Ok(Expr::Literal(CelValue::Bool(b))),
            Token::Int(i) => Ok(Expr::Literal(CelValue::Int(i))),
            Token::Uint(u) => Ok(Expr::Literal(CelValue::Uint(u))),
            Token::Double(d) => Ok(Expr::Literal(CelValue::Double(d))),
            Token::Str(s) => Ok(Expr::Literal(CelValue::String(s))),
            Token::Bytes(b) => Ok(Expr::Literal(CelValue::Bytes(b))),
            Token::Ident(name) => {
                if matches!(self.peek(), Some(Token::LParen)) {
                    let args = self.parse_arg_list(depth + 1)?;
                    if name == "has" {
                        if args.len() != 1 {
                            return Err(CelError::compile("has() expects exactly 1 argument"));
                        }
                        let arg = args.into_iter().next().expect("checked len 1");
                        if let Expr::Field { target, field } = arg {
                            return Ok(Expr::Has { target, field });
                        }
                        return Err(CelError::compile(
                            "has() argument must be a field selection (e.g. has(a.b))",
                        ));
                    }
                    Ok(Expr::Call {
                        target: None,
                        name,
                        args,
                    })
                } else {
                    Ok(Expr::Ident(name))
                }
            }
            Token::LParen => {
                let inner = self.parse_ternary(depth + 1)?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Token::LBracket => {
                let mut items = Vec::new();
                if !matches!(self.peek(), Some(Token::RBracket)) {
                    loop {
                        items.push(self.parse_ternary(depth + 1)?);
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.pos += 1;
                            if matches!(self.peek(), Some(Token::RBracket)) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(Expr::List(items))
            }
            Token::LBrace => {
                let mut entries = Vec::new();
                if !matches!(self.peek(), Some(Token::RBrace)) {
                    loop {
                        let key = self.parse_ternary(depth + 1)?;
                        self.expect(&Token::Colon)?;
                        let val = self.parse_ternary(depth + 1)?;
                        entries.push((key, val));
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.pos += 1;
                            if matches!(self.peek(), Some(Token::RBrace)) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBrace)?;
                Ok(Expr::Map(entries))
            }
            other => Err(CelError::compile(format!("unexpected token {other:?}"))),
        }
    }

    fn parse_arg_list(&mut self, depth: usize) -> Result<Vec<Expr>, CelError> {
        self.expect(&Token::LParen)?;
        let mut args = Vec::new();
        if !matches!(self.peek(), Some(Token::RParen)) {
            loop {
                args.push(self.parse_ternary(depth + 1)?);
                if matches!(self.peek(), Some(Token::Comma)) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        self.expect(&Token::RParen)?;
        Ok(args)
    }
}

// ── Compiled Program & Evaluator ──────────────────────────────────────────────

/// A compiled CEL expression AST ready for repeated thread-safe evaluation.
#[derive(Debug, Clone)]
pub struct CelProgram {
    source: String,
    ast: Expr,
}

impl CelProgram {
    /// Original CEL source text.
    pub fn source(&self) -> &str {
        &self.source
    }
}

struct EvalBudget {
    steps: usize,
    value_work: usize,
}

impl EvalBudget {
    fn new(limits: CelLimits) -> Self {
        Self {
            steps: limits.max_steps,
            value_work: limits.max_value_work,
        }
    }

    fn step(&mut self) -> Result<(), CelError> {
        if self.steps == 0 {
            return Err(CelError::BudgetExceeded { kind: "steps" });
        }
        self.steps -= 1;
        Ok(())
    }

    fn charge_value(&mut self, val: &CelValue) -> Result<(), CelError> {
        let extra = match val {
            CelValue::String(s) => s.len(),
            CelValue::Bytes(b) => b.len(),
            _ => 0,
        };
        let cost = 1usize.saturating_add(extra);
        if self.value_work < cost {
            return Err(CelError::BudgetExceeded { kind: "value_work" });
        }
        self.value_work -= cost;
        match val {
            CelValue::List(items) => {
                for item in items {
                    self.charge_value(item)?;
                }
            }
            CelValue::Map(map) => {
                for (k, v) in map {
                    self.charge_value(&k.to_value())?;
                    self.charge_value(v)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Outcome returned when evaluating a CEL policy expression against an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CelPolicyOutcome {
    /// `"ALLOW"`, `"DENY"`, or `"ASK"`.
    pub result: String,
    /// Optional human-readable reason (filled from fallback for non-ALLOW).
    pub reason: Option<String>,
    /// Optional state updates emitted by the CEL expression.
    pub state_updates: Vec<JsonValue>,
}

/// Safe, bounded CEL compiler & evaluator with a bounded compiled-program cache.
#[derive(Debug)]
pub struct CelEvaluator {
    limits: CelLimits,
    cache: Mutex<ProgramCache>,
}

#[derive(Debug)]
struct ProgramCache {
    capacity: usize,
    order: VecDeque<String>,
    entries: HashMap<String, Arc<CelProgram>>,
}

impl ProgramCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity),
            entries: HashMap::with_capacity(capacity),
        }
    }

    fn get(&mut self, key: &str) -> Option<Arc<CelProgram>> {
        let prog = self.entries.get(key).cloned()?;
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
            self.order.push_back(key.to_owned());
        }
        Some(prog)
    }

    fn insert(&mut self, key: String, program: Arc<CelProgram>) {
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = program;
            return;
        }
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, program);
    }
}

impl Default for CelEvaluator {
    fn default() -> Self {
        Self::new(CelLimits::default())
    }
}

impl CelEvaluator {
    /// Create a CEL evaluator with explicit execution bounds.
    pub fn new(limits: CelLimits) -> Self {
        Self {
            limits,
            cache: Mutex::new(ProgramCache::new(PROGRAM_CACHE_CAPACITY)),
        }
    }

    /// Return the configured limits.
    pub fn limits(&self) -> CelLimits {
        self.limits
    }

    /// Compile a CEL expression, using the bounded cache for valid programs.
    /// Compile errors are never cached.
    pub fn compile(&self, expression: &str) -> Result<Arc<CelProgram>, CelError> {
        if expression.len() > self.limits.max_source_len {
            return Err(CelError::SourceTooLong {
                max: self.limits.max_source_len,
            });
        }
        if let Ok(mut guard) = self.cache.lock()
            && let Some(cached) = guard.get(expression)
        {
            return Ok(cached);
        }
        let tokens = Lexer::new(expression).tokenize()?;
        let mut parser = Parser::new(tokens, self.limits.max_ast_depth);
        let ast = parser.parse()?;
        let program = Arc::new(CelProgram {
            source: expression.to_owned(),
            ast,
        });
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(expression.to_owned(), Arc::clone(&program));
        }
        Ok(program)
    }

    /// Compile (or look up) and evaluate an expression with explicit variable bindings.
    pub fn evaluate(
        &self,
        expression: &str,
        bindings: &BTreeMap<String, CelValue>,
    ) -> Result<CelValue, CelError> {
        let program = self.compile(expression)?;
        self.evaluate_program(&program, bindings)
    }

    /// Evaluate a pre-compiled CEL program with explicit variable bindings.
    pub fn evaluate_program(
        &self,
        program: &CelProgram,
        bindings: &BTreeMap<String, CelValue>,
    ) -> Result<CelValue, CelError> {
        let mut budget = EvalBudget::new(self.limits);
        eval_expr(
            &program.ast,
            bindings,
            &mut budget,
            0,
            self.limits.max_ast_depth,
        )
    }

    /// Validate a CEL expression across all six enforcement phases matching
    /// `validate_cel_policy_params` in `omnigent/policies/builtins/cel.py`.
    pub fn validate_for_all_phases(&self, expression: &str) -> Result<(), CelError> {
        let program = self.compile(expression)?;
        let mut budget = EvalBudget::new(self.limits);
        for phase in [
            Phase::Request,
            Phase::ToolCall,
            Phase::ToolResult,
            Phase::Response,
            Phase::LlmRequest,
            Phase::LlmResponse,
        ] {
            let bindings = dry_run_bindings(phase);
            let val = eval_expr(
                &program.ast,
                &bindings,
                &mut budget,
                0,
                self.limits.max_ast_depth,
            )?;
            budget.charge_value(&val)?;
        }
        Ok(())
    }

    /// Evaluate a compiled CEL policy program against an event payload and
    /// coerce the decision map according to `cel.py` rules.
    ///
    /// Evaluation errors and non-decision values abstain (`Ok(None)`), while
    /// malformed `state_updates` or writes to reserved runtime keys return `Err`.
    pub fn evaluate_policy(
        &self,
        program: &CelProgram,
        event: &JsonValue,
        fallback_reason: &str,
    ) -> Result<Option<CelPolicyOutcome>, CelError> {
        let bindings = bindings_from_event_json(event);
        let value = match self.evaluate_program(program, &bindings) {
            Ok(v) => v,
            Err(CelError::BudgetExceeded { .. }) => {
                // Budget exhaustion still abstains on runtime evaluation (fail-open
                // parity with cel.py catching eval errors) unless caught at validate.
                return Ok(None);
            }
            Err(_) => return Ok(None),
        };

        let CelValue::Map(map) = value else {
            return Ok(None);
        };

        let Some(raw_result) = map.get(&CelMapKey::String("result".to_owned())) else {
            return Ok(None);
        };
        let verdict = raw_result.to_string().to_uppercase();
        if !matches!(verdict.as_str(), "ALLOW" | "DENY" | "ASK") {
            return Ok(None);
        }

        let reason = match map.get(&CelMapKey::String("reason".to_owned())) {
            Some(r) => Some(r.to_string()),
            None if verdict != "ALLOW" => Some(fallback_reason.to_owned()),
            None => None,
        };

        let mut state_updates = Vec::new();
        if let Some(raw_updates) = map.get(&CelMapKey::String("state_updates".to_owned())) {
            let CelValue::List(items) = raw_updates else {
                return Err(CelError::InvalidStateUpdates {
                    message: "expected list".to_owned(),
                });
            };
            for item in items {
                let json_item = item.to_json();
                if let Some(key) = json_item.get("key").and_then(JsonValue::as_str)
                    && is_reserved_state_key(key)
                {
                    return Err(CelError::ReservedStateKey);
                }
                state_updates.push(json_item);
            }
        }

        Ok(Some(CelPolicyOutcome {
            result: verdict,
            reason,
            state_updates,
        }))
    }
}

/// Reserved policy state keys matching `omnigent/policies/schema.py`.
pub fn is_reserved_state_key(key: &str) -> bool {
    key.starts_with("_policy_")
        || matches!(
            key,
            "subagent_cost_ask_approved_usd" | "subagent_cost_over_budget_approved_usd"
        )
}

/// Project a `PolicyEvent` JSON object into CEL bindings:
/// - `event` (dropping `llm_client`, projecting `request` `data` to `user_content`)
/// - top-level tool-call context bindings: `tool`, `args`, `path`, `command`, `session`, `user`.
pub fn bindings_from_event_json(event: &JsonValue) -> BTreeMap<String, CelValue> {
    let mut projected = match event.as_object() {
        Some(obj) => obj.clone(),
        None => JsonMap::new(),
    };
    projected.remove("llm_client");

    let event_type = projected
        .get("type")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if event_type == "request"
        && let Some(data) = projected.get("data")
    {
        let text = extract_request_user_text(data);
        projected.insert("data".to_owned(), JsonValue::String(text));
    }

    let data_obj = projected.get("data").and_then(JsonValue::as_object);
    let target = projected
        .get("target")
        .and_then(JsonValue::as_str)
        .or_else(|| {
            data_obj
                .and_then(|d| d.get("name"))
                .and_then(JsonValue::as_str)
        })
        .unwrap_or("");
    let args_val = data_obj
        .and_then(|d| d.get("arguments"))
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| JsonValue::Object(JsonMap::new()));
    let args_obj = args_val.as_object();
    let path_str = args_obj
        .and_then(|a| {
            a.get("path")
                .or_else(|| a.get("file_path"))
                .or_else(|| a.get("notebook_path"))
        })
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let command_str = args_obj
        .and_then(|a| a.get("command"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    let context_obj = projected.get("context").and_then(JsonValue::as_object);
    let session_id = context_obj
        .and_then(|c| c.get("conversation_id"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let user_id = context_obj
        .and_then(|c| c.get("actor"))
        .and_then(JsonValue::as_object)
        .and_then(|a| a.get("run_as"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    let mut bindings = BTreeMap::new();
    let target_owned = target.to_owned();
    let path_owned = path_str.to_owned();
    let command_owned = command_str.to_owned();
    let session_owned = session_id.to_owned();
    let user_owned = user_id.to_owned();
    bindings.insert(
        "event".to_owned(),
        CelValue::from_json(&JsonValue::Object(projected)),
    );
    bindings.insert("tool".to_owned(), CelValue::String(target_owned));
    bindings.insert("args".to_owned(), CelValue::from_json(&args_val));
    bindings.insert("path".to_owned(), CelValue::String(path_owned));
    bindings.insert("command".to_owned(), CelValue::String(command_owned));
    bindings.insert("session".to_owned(), CelValue::String(session_owned));
    bindings.insert("user".to_owned(), CelValue::String(user_owned));
    bindings
}

/// Extract typed user text from a `request`-phase `data` payload.
pub fn extract_request_user_text(data: &JsonValue) -> String {
    match data {
        JsonValue::String(s) => s.clone(),
        JsonValue::Object(obj) => obj
            .get("user_content")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned(),
        JsonValue::Array(items) => items
            .iter()
            .filter_map(|item| item.as_object()?.get("text")?.as_str())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn dry_run_bindings(phase: Phase) -> BTreeMap<String, CelValue> {
    let is_tool = matches!(phase, Phase::ToolCall | Phase::ToolResult);
    let tool_call_payload = serde_json::json!({"name": "", "arguments": {}});
    let content = match phase {
        Phase::Request => serde_json::json!({"user_content": "", "attachments": []}),
        Phase::ToolCall => tool_call_payload.clone(),
        Phase::ToolResult => serde_json::json!({"result": ""}),
        Phase::Response => JsonValue::String(String::new()),
        Phase::LlmRequest => serde_json::json!({
            "model": "",
            "messages_count": 0,
            "tools_count": 0,
            "system_prompt_preview": "",
            "last_user_message": ""
        }),
        Phase::LlmResponse => serde_json::json!({
            "model": "",
            "text_preview": "",
            "tool_calls_count": 0
        }),
    };
    let mut event = serde_json::json!({
        "type": phase.as_str(),
        "target": if is_tool { JsonValue::String(String::new()) } else { JsonValue::Null },
        "data": content,
        "context": {
            "actor": {"run_as": "", "client_id": ""},
            "usage": {
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "cache_read_input_tokens": 0,
                "cache_creation_input_tokens": 0,
                "total_cost_usd": 0.0
            },
            "user_daily_cost": [],
            "model": "",
            "harness": JsonValue::Null,
            "labels": {},
            "subtree_usage": {},
            "conversation_id": "",
            "conversation_title": JsonValue::Null,
            "turn_final": JsonValue::Null
        },
        "session_state": {}
    });
    if phase == Phase::ToolResult
        && let Some(obj) = event.as_object_mut()
    {
        obj.insert("request_data".to_owned(), tool_call_payload);
    }
    bindings_from_event_json(&event)
}

// ── AST Evaluation ────────────────────────────────────────────────────────────

fn eval_expr(
    expr: &Expr,
    bindings: &BTreeMap<String, CelValue>,
    budget: &mut EvalBudget,
    depth: usize,
    max_depth: usize,
) -> Result<CelValue, CelError> {
    if depth > max_depth {
        return Err(CelError::DepthExceeded { max: max_depth });
    }
    budget.step()?;

    let val = match expr {
        Expr::Literal(v) => v.clone(),
        Expr::Ident(name) => bindings
            .get(name)
            .cloned()
            .ok_or_else(|| CelError::eval(format!("undeclared reference '{name}'")))?,
        Expr::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_expr(item, bindings, budget, depth + 1, max_depth)?);
            }
            CelValue::List(out)
        }
        Expr::Map(entries) => {
            let mut map = BTreeMap::new();
            for (k_expr, v_expr) in entries {
                let k_val = eval_expr(k_expr, bindings, budget, depth + 1, max_depth)?;
                let key = CelMapKey::from_value(&k_val)?;
                let val = eval_expr(v_expr, bindings, budget, depth + 1, max_depth)?;
                map.insert(key, val);
            }
            CelValue::Map(map)
        }
        Expr::Unary { op, expr } => {
            let v = eval_expr(expr, bindings, budget, depth + 1, max_depth)?;
            match op {
                UnaryOp::Not => match v {
                    CelValue::Bool(b) => CelValue::Bool(!b),
                    other => {
                        return Err(CelError::eval(format!(
                            "operator '!' requires bool, got {}",
                            other.type_name()
                        )));
                    }
                },
                UnaryOp::Neg => match v {
                    CelValue::Int(i) => i
                        .checked_neg()
                        .map(CelValue::Int)
                        .ok_or_else(|| CelError::eval("integer overflow on negation"))?,
                    CelValue::Double(d) => CelValue::Double(-d),
                    other => {
                        return Err(CelError::eval(format!(
                            "unary '-' not supported for {}",
                            other.type_name()
                        )));
                    }
                },
            }
        }
        Expr::Binary { op, left, right } => match op {
            BinaryOp::And => eval_logical_and(left, right, bindings, budget, depth + 1, max_depth)?,
            BinaryOp::Or => eval_logical_or(left, right, bindings, budget, depth + 1, max_depth)?,
            _ => {
                let lhs = eval_expr(left, bindings, budget, depth + 1, max_depth)?;
                let rhs = eval_expr(right, bindings, budget, depth + 1, max_depth)?;
                eval_binary(*op, lhs, rhs)?
            }
        },
        Expr::Ternary {
            cond,
            when_true,
            when_false,
        } => {
            let c = eval_expr(cond, bindings, budget, depth + 1, max_depth)?;
            match c {
                CelValue::Bool(true) => {
                    eval_expr(when_true, bindings, budget, depth + 1, max_depth)?
                }
                CelValue::Bool(false) => {
                    eval_expr(when_false, bindings, budget, depth + 1, max_depth)?
                }
                other => {
                    return Err(CelError::eval(format!(
                        "ternary condition must be bool, got {}",
                        other.type_name()
                    )));
                }
            }
        }
        Expr::Field { target, field } => {
            let recv = eval_expr(target, bindings, budget, depth + 1, max_depth)?;
            match recv {
                CelValue::Map(map) => map
                    .get(&CelMapKey::String(field.clone()))
                    .cloned()
                    .ok_or_else(|| CelError::eval(format!("no such key: {field}")))?,
                other => {
                    return Err(CelError::eval(format!(
                        "cannot select field '{field}' on {}",
                        other.type_name()
                    )));
                }
            }
        }
        Expr::Has { target, field } => {
            let recv = eval_expr(target, bindings, budget, depth + 1, max_depth)?;
            match recv {
                CelValue::Map(map) => {
                    CelValue::Bool(map.contains_key(&CelMapKey::String(field.clone())))
                }
                other => {
                    return Err(CelError::eval(format!(
                        "has() requires map, got {}",
                        other.type_name()
                    )));
                }
            }
        }
        Expr::Index { target, index } => {
            let recv = eval_expr(target, bindings, budget, depth + 1, max_depth)?;
            let idx = eval_expr(index, bindings, budget, depth + 1, max_depth)?;
            match (recv, idx) {
                (CelValue::List(items), CelValue::Int(i)) => {
                    let pos = usize::try_from(i)
                        .map_err(|_| CelError::eval("list index out of range"))?;
                    items
                        .get(pos)
                        .cloned()
                        .ok_or_else(|| CelError::eval("list index out of range"))?
                }
                (CelValue::List(items), CelValue::Uint(u)) => {
                    let pos = usize::try_from(u)
                        .map_err(|_| CelError::eval("list index out of range"))?;
                    items
                        .get(pos)
                        .cloned()
                        .ok_or_else(|| CelError::eval("list index out of range"))?
                }
                (CelValue::Map(map), key_val) => {
                    let key = CelMapKey::from_value(&key_val)?;
                    map.get(&key)
                        .cloned()
                        .ok_or_else(|| CelError::eval("no such key in map"))?
                }
                (other, _) => {
                    return Err(CelError::eval(format!(
                        "indexing not supported on {}",
                        other.type_name()
                    )));
                }
            }
        }
        Expr::Call { target, name, args } => eval_call(
            target.as_deref(),
            name,
            args,
            bindings,
            budget,
            depth,
            max_depth,
        )?,
    };

    budget.charge_value(&val)?;
    Ok(val)
}

fn eval_logical_and(
    left: &Expr,
    right: &Expr,
    bindings: &BTreeMap<String, CelValue>,
    budget: &mut EvalBudget,
    depth: usize,
    max_depth: usize,
) -> Result<CelValue, CelError> {
    let lhs = eval_expr(left, bindings, budget, depth, max_depth);
    match lhs {
        Ok(CelValue::Bool(false)) => Ok(CelValue::Bool(false)),
        Ok(CelValue::Bool(true)) => match eval_expr(right, bindings, budget, depth, max_depth)? {
            CelValue::Bool(b) => Ok(CelValue::Bool(b)),
            other => Err(CelError::eval(format!(
                "operator '&&' requires bool, got {}",
                other.type_name()
            ))),
        },
        Ok(other) => Err(CelError::eval(format!(
            "operator '&&' requires bool, got {}",
            other.type_name()
        ))),
        Err(err @ CelError::BudgetExceeded { .. }) => Err(err),
        Err(left_err) => match eval_expr(right, bindings, budget, depth, max_depth) {
            Ok(CelValue::Bool(false)) => Ok(CelValue::Bool(false)),
            Err(err @ CelError::BudgetExceeded { .. }) => Err(err),
            _ => Err(left_err),
        },
    }
}

fn eval_logical_or(
    left: &Expr,
    right: &Expr,
    bindings: &BTreeMap<String, CelValue>,
    budget: &mut EvalBudget,
    depth: usize,
    max_depth: usize,
) -> Result<CelValue, CelError> {
    let lhs = eval_expr(left, bindings, budget, depth, max_depth);
    match lhs {
        Ok(CelValue::Bool(true)) => Ok(CelValue::Bool(true)),
        Ok(CelValue::Bool(false)) => match eval_expr(right, bindings, budget, depth, max_depth)? {
            CelValue::Bool(b) => Ok(CelValue::Bool(b)),
            other => Err(CelError::eval(format!(
                "operator '||' requires bool, got {}",
                other.type_name()
            ))),
        },
        Ok(other) => Err(CelError::eval(format!(
            "operator '||' requires bool, got {}",
            other.type_name()
        ))),
        Err(err @ CelError::BudgetExceeded { .. }) => Err(err),
        Err(left_err) => match eval_expr(right, bindings, budget, depth, max_depth) {
            Ok(CelValue::Bool(true)) => Ok(CelValue::Bool(true)),
            Err(err @ CelError::BudgetExceeded { .. }) => Err(err),
            _ => Err(left_err),
        },
    }
}

fn eval_binary(op: BinaryOp, lhs: CelValue, rhs: CelValue) -> Result<CelValue, CelError> {
    match op {
        BinaryOp::Eq => Ok(CelValue::Bool(lhs.cel_eq(&rhs))),
        BinaryOp::Ne => Ok(CelValue::Bool(!lhs.cel_eq(&rhs))),
        BinaryOp::Lt => compare_values(&lhs, &rhs).map(|o| CelValue::Bool(o.is_lt())),
        BinaryOp::Le => compare_values(&lhs, &rhs).map(|o| CelValue::Bool(o.is_le())),
        BinaryOp::Gt => compare_values(&lhs, &rhs).map(|o| CelValue::Bool(o.is_gt())),
        BinaryOp::Ge => compare_values(&lhs, &rhs).map(|o| CelValue::Bool(o.is_ge())),
        BinaryOp::In => match rhs {
            CelValue::List(items) => Ok(CelValue::Bool(items.iter().any(|item| lhs.cel_eq(item)))),
            CelValue::Map(map) => {
                let key = CelMapKey::from_value(&lhs)?;
                Ok(CelValue::Bool(map.contains_key(&key)))
            }
            other => Err(CelError::eval(format!(
                "operator 'in' requires list or map, got {}",
                other.type_name()
            ))),
        },
        BinaryOp::Add => match (lhs, rhs) {
            (CelValue::Int(a), CelValue::Int(b)) => a
                .checked_add(b)
                .map(CelValue::Int)
                .ok_or_else(|| CelError::eval("integer overflow")),
            (CelValue::Uint(a), CelValue::Uint(b)) => a
                .checked_add(b)
                .map(CelValue::Uint)
                .ok_or_else(|| CelError::eval("unsigned integer overflow")),
            (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(a + b)),
            (CelValue::Int(a), CelValue::Double(b)) => Ok(CelValue::Double(a as f64 + b)),
            (CelValue::Double(a), CelValue::Int(b)) => Ok(CelValue::Double(a + b as f64)),
            (CelValue::String(mut a), CelValue::String(b)) => {
                a.push_str(&b);
                Ok(CelValue::String(a))
            }
            (CelValue::Bytes(mut a), CelValue::Bytes(b)) => {
                a.extend_from_slice(&b);
                Ok(CelValue::Bytes(a))
            }
            (CelValue::List(mut a), CelValue::List(b)) => {
                a.extend(b);
                Ok(CelValue::List(a))
            }
            (a, b) => Err(CelError::eval(format!(
                "unsupported '+' operands: {} and {}",
                a.type_name(),
                b.type_name()
            ))),
        },
        BinaryOp::Sub => match (lhs, rhs) {
            (CelValue::Int(a), CelValue::Int(b)) => a
                .checked_sub(b)
                .map(CelValue::Int)
                .ok_or_else(|| CelError::eval("integer overflow")),
            (CelValue::Uint(a), CelValue::Uint(b)) => a
                .checked_sub(b)
                .map(CelValue::Uint)
                .ok_or_else(|| CelError::eval("unsigned integer underflow")),
            (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(a - b)),
            (CelValue::Int(a), CelValue::Double(b)) => Ok(CelValue::Double(a as f64 - b)),
            (CelValue::Double(a), CelValue::Int(b)) => Ok(CelValue::Double(a - b as f64)),
            (a, b) => Err(CelError::eval(format!(
                "unsupported '-' operands: {} and {}",
                a.type_name(),
                b.type_name()
            ))),
        },
        BinaryOp::Mul => match (lhs, rhs) {
            (CelValue::Int(a), CelValue::Int(b)) => a
                .checked_mul(b)
                .map(CelValue::Int)
                .ok_or_else(|| CelError::eval("integer overflow")),
            (CelValue::Uint(a), CelValue::Uint(b)) => a
                .checked_mul(b)
                .map(CelValue::Uint)
                .ok_or_else(|| CelError::eval("unsigned integer overflow")),
            (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(a * b)),
            (CelValue::Int(a), CelValue::Double(b)) => Ok(CelValue::Double(a as f64 * b)),
            (CelValue::Double(a), CelValue::Int(b)) => Ok(CelValue::Double(a * b as f64)),
            (a, b) => Err(CelError::eval(format!(
                "unsupported '*' operands: {} and {}",
                a.type_name(),
                b.type_name()
            ))),
        },
        BinaryOp::Div => match (lhs, rhs) {
            (CelValue::Int(_), CelValue::Int(0)) | (CelValue::Uint(_), CelValue::Uint(0)) => {
                Err(CelError::eval("division by zero"))
            }
            (CelValue::Int(a), CelValue::Int(b)) => a
                .checked_div(b)
                .map(CelValue::Int)
                .ok_or_else(|| CelError::eval("integer overflow")),
            (CelValue::Uint(a), CelValue::Uint(b)) => Ok(CelValue::Uint(a / b)),
            (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(a / b)),
            (CelValue::Int(a), CelValue::Double(b)) => Ok(CelValue::Double(a as f64 / b)),
            (CelValue::Double(a), CelValue::Int(b)) => Ok(CelValue::Double(a / b as f64)),
            (a, b) => Err(CelError::eval(format!(
                "unsupported '/' operands: {} and {}",
                a.type_name(),
                b.type_name()
            ))),
        },
        BinaryOp::Rem => match (lhs, rhs) {
            (CelValue::Int(_), CelValue::Int(0)) | (CelValue::Uint(_), CelValue::Uint(0)) => {
                Err(CelError::eval("modulo by zero"))
            }
            (CelValue::Int(a), CelValue::Int(b)) => a
                .checked_rem(b)
                .map(CelValue::Int)
                .ok_or_else(|| CelError::eval("integer overflow")),
            (CelValue::Uint(a), CelValue::Uint(b)) => Ok(CelValue::Uint(a % b)),
            (a, b) => Err(CelError::eval(format!(
                "CEL remainder requires integers, got {} and {}",
                a.type_name(),
                b.type_name()
            ))),
        },
        BinaryOp::And | BinaryOp::Or => unreachable!("handled by short-circuit logical evaluator"),
    }
}

fn compare_values(lhs: &CelValue, rhs: &CelValue) -> Result<std::cmp::Ordering, CelError> {
    use std::cmp::Ordering;
    match (lhs, rhs) {
        (CelValue::Bool(a), CelValue::Bool(b)) => Ok(a.cmp(b)),
        (CelValue::String(a), CelValue::String(b)) => Ok(a.cmp(b)),
        (CelValue::Bytes(a), CelValue::Bytes(b)) => Ok(a.cmp(b)),
        (CelValue::Int(a), CelValue::Int(b)) => Ok(a.cmp(b)),
        (CelValue::Uint(a), CelValue::Uint(b)) => Ok(a.cmp(b)),
        (CelValue::Double(a), CelValue::Double(b)) => a
            .partial_cmp(b)
            .ok_or_else(|| CelError::eval("NaN in comparison")),
        (CelValue::Int(a), CelValue::Uint(b)) => {
            if *a < 0 {
                Ok(Ordering::Less)
            } else {
                Ok((*a as u64).cmp(b))
            }
        }
        (CelValue::Uint(a), CelValue::Int(b)) => {
            if *b < 0 {
                Ok(Ordering::Greater)
            } else {
                Ok(a.cmp(&(*b as u64)))
            }
        }
        (CelValue::Int(a), CelValue::Double(b)) => (*a as f64)
            .partial_cmp(b)
            .ok_or_else(|| CelError::eval("NaN in comparison")),
        (CelValue::Double(a), CelValue::Int(b)) => a
            .partial_cmp(&(*b as f64))
            .ok_or_else(|| CelError::eval("NaN in comparison")),
        (CelValue::Uint(a), CelValue::Double(b)) => (*a as f64)
            .partial_cmp(b)
            .ok_or_else(|| CelError::eval("NaN in comparison")),
        (CelValue::Double(a), CelValue::Uint(b)) => a
            .partial_cmp(&(*b as f64))
            .ok_or_else(|| CelError::eval("NaN in comparison")),
        (a, b) => Err(CelError::eval(format!(
            "cannot compare {} and {}",
            a.type_name(),
            b.type_name()
        ))),
    }
}

fn eval_call(
    target: Option<&Expr>,
    name: &str,
    args: &[Expr],
    bindings: &BTreeMap<String, CelValue>,
    budget: &mut EvalBudget,
    depth: usize,
    max_depth: usize,
) -> Result<CelValue, CelError> {
    // Handle comprehension macros first (`list.all(x, pred)`, etc.).
    if let Some(recv_expr) = target
        && matches!(name, "all" | "exists" | "exists_one" | "filter" | "map")
    {
        return eval_macro(
            recv_expr,
            name,
            args,
            bindings,
            budget,
            depth + 1,
            max_depth,
        );
    }

    let recv = match target {
        Some(t) => Some(eval_expr(t, bindings, budget, depth + 1, max_depth)?),
        None => None,
    };
    let mut eval_args = Vec::with_capacity(args.len());
    for arg in args {
        eval_args.push(eval_expr(arg, bindings, budget, depth + 1, max_depth)?);
    }

    match (recv, name) {
        (Some(CelValue::String(s)), "startsWith") => {
            let pat = expect_one_str(&eval_args, "startsWith")?;
            Ok(CelValue::Bool(s.starts_with(pat)))
        }
        (Some(CelValue::String(s)), "endsWith") => {
            let pat = expect_one_str(&eval_args, "endsWith")?;
            Ok(CelValue::Bool(s.ends_with(pat)))
        }
        (Some(CelValue::String(s)), "contains") => {
            let pat = expect_one_str(&eval_args, "contains")?;
            Ok(CelValue::Bool(s.contains(pat)))
        }
        (Some(CelValue::String(s)), "matches") => {
            let pat = expect_one_str(&eval_args, "matches")?;
            eval_regex_matches(&s, pat)
        }
        (None, "matches") => {
            if eval_args.len() != 2 {
                return Err(CelError::eval("matches() expects 2 arguments"));
            }
            let (CelValue::String(s), CelValue::String(pat)) = (&eval_args[0], &eval_args[1])
            else {
                return Err(CelError::eval("matches() requires string arguments"));
            };
            eval_regex_matches(s, pat)
        }
        (Some(val), "size") => {
            if !eval_args.is_empty() {
                return Err(CelError::eval("size() method expects 0 arguments"));
            }
            cel_size(&val)
        }
        (None, "size") => {
            if eval_args.len() != 1 {
                return Err(CelError::eval("size() expects 1 argument"));
            }
            cel_size(&eval_args[0])
        }
        (None, "int") => {
            if eval_args.len() != 1 {
                return Err(CelError::eval("int() expects 1 argument"));
            }
            match &eval_args[0] {
                CelValue::Int(i) => Ok(CelValue::Int(*i)),
                CelValue::Uint(u) => i64::try_from(*u)
                    .map(CelValue::Int)
                    .map_err(|_| CelError::eval("uint out of i64 range")),
                CelValue::Double(d) => Ok(CelValue::Int(*d as i64)),
                CelValue::String(s) => s
                    .parse::<i64>()
                    .map(CelValue::Int)
                    .map_err(|_| CelError::eval("invalid int conversion")),
                other => Err(CelError::eval(format!(
                    "cannot convert {} to int",
                    other.type_name()
                ))),
            }
        }
        (None, "uint") => {
            if eval_args.len() != 1 {
                return Err(CelError::eval("uint() expects 1 argument"));
            }
            match &eval_args[0] {
                CelValue::Uint(u) => Ok(CelValue::Uint(*u)),
                CelValue::Int(i) => u64::try_from(*i)
                    .map(CelValue::Uint)
                    .map_err(|_| CelError::eval("negative int cannot convert to uint")),
                CelValue::Double(d) if *d >= 0.0 => Ok(CelValue::Uint(*d as u64)),
                CelValue::String(s) => s
                    .parse::<u64>()
                    .map(CelValue::Uint)
                    .map_err(|_| CelError::eval("invalid uint conversion")),
                other => Err(CelError::eval(format!(
                    "cannot convert {} to uint",
                    other.type_name()
                ))),
            }
        }
        (None, "double") => {
            if eval_args.len() != 1 {
                return Err(CelError::eval("double() expects 1 argument"));
            }
            match &eval_args[0] {
                CelValue::Double(d) => Ok(CelValue::Double(*d)),
                CelValue::Int(i) => Ok(CelValue::Double(*i as f64)),
                CelValue::Uint(u) => Ok(CelValue::Double(*u as f64)),
                CelValue::String(s) => s
                    .parse::<f64>()
                    .map(CelValue::Double)
                    .map_err(|_| CelError::eval("invalid double conversion")),
                other => Err(CelError::eval(format!(
                    "cannot convert {} to double",
                    other.type_name()
                ))),
            }
        }
        (None, "string") => {
            if eval_args.len() != 1 {
                return Err(CelError::eval("string() expects 1 argument"));
            }
            Ok(CelValue::String(eval_args[0].to_string()))
        }
        (None, "bool") => {
            if eval_args.len() != 1 {
                return Err(CelError::eval("bool() expects 1 argument"));
            }
            match &eval_args[0] {
                CelValue::Bool(b) => Ok(CelValue::Bool(*b)),
                CelValue::String(s) => match s.as_str() {
                    "true" | "1" | "t" | "T" | "TRUE" | "True" => Ok(CelValue::Bool(true)),
                    "false" | "0" | "f" | "F" | "FALSE" | "False" => Ok(CelValue::Bool(false)),
                    _ => Err(CelError::eval("invalid bool conversion")),
                },
                other => Err(CelError::eval(format!(
                    "cannot convert {} to bool",
                    other.type_name()
                ))),
            }
        }
        (None, "type") => {
            if eval_args.len() != 1 {
                return Err(CelError::eval("type() expects 1 argument"));
            }
            Ok(CelValue::String(eval_args[0].type_name().to_owned()))
        }
        (Some(recv), _) => Err(CelError::eval(format!(
            "unknown method '{name}' on {}",
            recv.type_name()
        ))),
        (None, _) => Err(CelError::eval(format!("unknown function '{name}'"))),
    }
}

fn eval_macro(
    recv_expr: &Expr,
    name: &str,
    args: &[Expr],
    bindings: &BTreeMap<String, CelValue>,
    budget: &mut EvalBudget,
    depth: usize,
    max_depth: usize,
) -> Result<CelValue, CelError> {
    if args.len() != 2 {
        return Err(CelError::eval(format!(
            "{name}() macro expects 2 arguments"
        )));
    }
    let Expr::Ident(var_name) = &args[0] else {
        return Err(CelError::eval(format!(
            "{name}() first argument must be an identifier"
        )));
    };
    let body = &args[1];
    let recv = eval_expr(recv_expr, bindings, budget, depth, max_depth)?;
    let items: Vec<CelValue> = match recv {
        CelValue::List(v) => v,
        CelValue::Map(m) => m.keys().map(CelMapKey::to_value).collect(),
        other => {
            return Err(CelError::eval(format!(
                "{name}() requires list or map, got {}",
                other.type_name()
            )));
        }
    };

    let mut local_bindings = bindings.clone();
    match name {
        "all" => {
            let mut result = true;
            let mut first_err: Option<CelError> = None;
            for item in items {
                local_bindings.insert(var_name.clone(), item);
                match eval_expr(body, &local_bindings, budget, depth, max_depth) {
                    Ok(CelValue::Bool(false)) => return Ok(CelValue::Bool(false)),
                    Ok(CelValue::Bool(true)) => {}
                    Ok(other) => {
                        return Err(CelError::eval(format!(
                            "all() predicate must return bool, got {}",
                            other.type_name()
                        )));
                    }
                    Err(err @ CelError::BudgetExceeded { .. }) => return Err(err),
                    Err(e) => {
                        result = false;
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            if result {
                Ok(CelValue::Bool(true))
            } else {
                Err(first_err.unwrap_or_else(|| CelError::eval("all() failed")))
            }
        }
        "exists" => {
            let mut first_err: Option<CelError> = None;
            for item in items {
                local_bindings.insert(var_name.clone(), item);
                match eval_expr(body, &local_bindings, budget, depth, max_depth) {
                    Ok(CelValue::Bool(true)) => return Ok(CelValue::Bool(true)),
                    Ok(CelValue::Bool(false)) => {}
                    Ok(other) => {
                        return Err(CelError::eval(format!(
                            "exists() predicate must return bool, got {}",
                            other.type_name()
                        )));
                    }
                    Err(err @ CelError::BudgetExceeded { .. }) => return Err(err),
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                Err(err)
            } else {
                Ok(CelValue::Bool(false))
            }
        }
        "exists_one" => {
            let mut count = 0usize;
            for item in items {
                local_bindings.insert(var_name.clone(), item);
                match eval_expr(body, &local_bindings, budget, depth, max_depth)? {
                    CelValue::Bool(true) => count += 1,
                    CelValue::Bool(false) => {}
                    other => {
                        return Err(CelError::eval(format!(
                            "exists_one() predicate must return bool, got {}",
                            other.type_name()
                        )));
                    }
                }
            }
            Ok(CelValue::Bool(count == 1))
        }
        "filter" => {
            let mut out = Vec::new();
            for item in items {
                local_bindings.insert(var_name.clone(), item.clone());
                match eval_expr(body, &local_bindings, budget, depth, max_depth)? {
                    CelValue::Bool(true) => out.push(item),
                    CelValue::Bool(false) => {}
                    other => {
                        return Err(CelError::eval(format!(
                            "filter() predicate must return bool, got {}",
                            other.type_name()
                        )));
                    }
                }
            }
            Ok(CelValue::List(out))
        }
        "map" => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                local_bindings.insert(var_name.clone(), item);
                out.push(eval_expr(body, &local_bindings, budget, depth, max_depth)?);
            }
            Ok(CelValue::List(out))
        }
        _ => unreachable!(),
    }
}

fn expect_one_str<'a>(args: &'a [CelValue], name: &str) -> Result<&'a str, CelError> {
    if args.len() != 1 {
        return Err(CelError::eval(format!("{name}() expects 1 argument")));
    }
    match &args[0] {
        CelValue::String(s) => Ok(s.as_str()),
        other => Err(CelError::eval(format!(
            "{name}() requires string argument, got {}",
            other.type_name()
        ))),
    }
}

fn eval_regex_matches(text: &str, pattern: &str) -> Result<CelValue, CelError> {
    if pattern.len() > MAX_REGEX_PATTERN_LEN {
        return Err(CelError::eval("regex pattern exceeds maximum length"));
    }
    let re = Regex::new(pattern)
        .map_err(|e| CelError::eval(format!("invalid regex in matches(): {e}")))?;
    Ok(CelValue::Bool(re.is_match(text)))
}

fn cel_size(val: &CelValue) -> Result<CelValue, CelError> {
    let n = match val {
        CelValue::String(s) => s.chars().count() as i64,
        CelValue::Bytes(b) => b.len() as i64,
        CelValue::List(l) => l.len() as i64,
        CelValue::Map(m) => m.len() as i64,
        other => {
            return Err(CelError::eval(format!(
                "size() not supported for {}",
                other.type_name()
            )));
        }
    };
    Ok(CelValue::Int(n))
}
