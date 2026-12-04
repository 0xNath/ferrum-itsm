#![forbid(unsafe_code)]

//! Deterministic, zero-`eval` typed expression lexer, recursive-descent AST parser,
//! and evaluator with variable resolution trace capture for dry-run debugging.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExprError {
    #[error("empty expression")]
    Empty,
    #[error("unexpected character '{0}' at byte {1}")]
    UnexpectedChar(char, usize),
    #[error("unterminated string literal starting at byte {0}")]
    UnterminatedString(usize),
    #[error("invalid number literal '{0}'")]
    InvalidNumber(String),
    #[error("unexpected token '{0}'")]
    UnexpectedToken(String),
    #[error("unexpected end of expression")]
    UnexpectedEof,
    #[error("trailing tokens starting at '{0}'")]
    TrailingTokens(String),
    #[error("type error: {0}")]
    TypeError(String),
    #[error("expression nesting too deep (max 64)")]
    TooDeep,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Number(f64),
    Str(String),
    Bool(bool),
    Eq,       // ==
    Ne,       // !=
    Lt,       // <
    Le,       // <=
    Gt,       // >
    Ge,       // >=
    And,      // &&
    Or,       // ||
    Not,      // !
    In,       // in
    Contains, // contains
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Literal(Value),
    Path(String),
    List(Vec<Expr>),
    Not(Box<Expr>),
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    In,
    Contains,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalTrace {
    pub expr: String,
    pub resolved_vars: BTreeMap<String, Value>,
    pub result: bool,
}

fn tokenize(input: &str) -> Result<Vec<Token>, ExprError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        match ch {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            ']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            ',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            '=' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Eq);
                i += 2;
            }
            '!' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Ne);
                    i += 2;
                } else {
                    tokens.push(Token::Not);
                    i += 1;
                }
            }
            '<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Le);
                    i += 2;
                } else {
                    tokens.push(Token::Lt);
                    i += 1;
                }
            }
            '>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Ge);
                    i += 2;
                } else {
                    tokens.push(Token::Gt);
                    i += 1;
                }
            }
            '&' if bytes.get(i + 1) == Some(&b'&') => {
                tokens.push(Token::And);
                i += 2;
            }
            '|' if bytes.get(i + 1) == Some(&b'|') => {
                tokens.push(Token::Or);
                i += 2;
            }
            '"' | '\'' => {
                let quote = ch;
                let start = i;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = input[i..].chars().next().unwrap();
                    i += c.len_utf8();
                    if c == '\\' && i < bytes.len() {
                        let esc = input[i..].chars().next().unwrap();
                        i += esc.len_utf8();
                        match esc {
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            '\'' => s.push('\''),
                            other => s.push(other),
                        }
                    } else if c == quote {
                        closed = true;
                        break;
                    } else {
                        s.push(c);
                    }
                }
                if !closed {
                    return Err(ExprError::UnterminatedString(start));
                }
                tokens.push(Token::Str(s));
            }
            c if c.is_ascii_digit()
                || (c == '-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) =>
            {
                let start = i;
                if c == '-' {
                    i += 1;
                }
                let mut has_dot = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b.is_ascii_digit() {
                        i += 1;
                    } else if b == b'.' && !has_dot {
                        has_dot = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                let raw = &input[start..i];
                let num: f64 = raw
                    .parse()
                    .map_err(|_| ExprError::InvalidNumber(raw.to_string()))?;
                tokens.push(Token::Number(num));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-' {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let word = &input[start..i];
                match word {
                    "true" => tokens.push(Token::Bool(true)),
                    "false" => tokens.push(Token::Bool(false)),
                    "in" => tokens.push(Token::In),
                    "contains" => tokens.push(Token::Contains),
                    other => tokens.push(Token::Ident(other.to_string())),
                }
            }
            other => return Err(ExprError::UnexpectedChar(other, i)),
        }
    }

    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn parse_or(&mut self) -> Result<Expr, ExprError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, ExprError> {
        let mut left = self.parse_unary()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op: BinOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, ExprError> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.depth += 1;
            if self.depth > 64 {
                return Err(ExprError::TooDeep);
            }
            self.next();
            let inner = self.parse_unary()?;
            self.depth -= 1;
            Ok(Expr::Not(Box::new(inner)))
        } else {
            self.parse_comparison()
        }
    }

    fn parse_comparison(&mut self) -> Result<Expr, ExprError> {
        let left = self.parse_primary()?;
        let op = match self.peek() {
            Some(Token::Eq) => Some(BinOp::Eq),
            Some(Token::Ne) => Some(BinOp::Ne),
            Some(Token::Lt) => Some(BinOp::Lt),
            Some(Token::Le) => Some(BinOp::Le),
            Some(Token::Gt) => Some(BinOp::Gt),
            Some(Token::Ge) => Some(BinOp::Ge),
            Some(Token::In) => Some(BinOp::In),
            Some(Token::Contains) => Some(BinOp::Contains),
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let right = self.parse_primary()?;
            Ok(Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            })
        } else {
            Ok(left)
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, ExprError> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(ExprError::TooDeep);
        }
        let res = match self.next() {
            Some(Token::Bool(b)) => Ok(Expr::Literal(Value::Bool(b))),
            Some(Token::Number(n)) => {
                let num = serde_json::Number::from_f64(n)
                    .ok_or_else(|| ExprError::InvalidNumber(n.to_string()))?;
                Ok(Expr::Literal(Value::Number(num)))
            }
            Some(Token::Str(s)) => Ok(Expr::Literal(Value::String(s))),
            Some(Token::Ident(path)) => Ok(Expr::Path(path)),
            Some(Token::LParen) => {
                let inner = self.parse_or()?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    Some(tok) => Err(ExprError::UnexpectedToken(format!("{tok:?}"))),
                    None => Err(ExprError::UnexpectedEof),
                }
            }
            Some(Token::LBracket) => {
                let mut items = Vec::new();
                if !matches!(self.peek(), Some(Token::RBracket)) {
                    loop {
                        items.push(self.parse_primary()?);
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.next();
                        } else {
                            break;
                        }
                    }
                }
                match self.next() {
                    Some(Token::RBracket) => Ok(Expr::List(items)),
                    Some(tok) => Err(ExprError::UnexpectedToken(format!("{tok:?}"))),
                    None => Err(ExprError::UnexpectedEof),
                }
            }
            Some(tok) => Err(ExprError::UnexpectedToken(format!("{tok:?}"))),
            None => Err(ExprError::UnexpectedEof),
        };
        self.depth -= 1;
        res
    }
}

pub fn parse_expr(input: &str) -> Result<Expr, ExprError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ExprError::Empty);
    }
    let tokens = tokenize(trimmed)?;
    if tokens.is_empty() {
        return Err(ExprError::Empty);
    }
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let expr = parser.parse_or()?;
    if let Some(tok) = parser.peek() {
        return Err(ExprError::TrailingTokens(format!("{tok:?}")));
    }
    Ok(expr)
}

pub fn resolve_path(context: &Value, path: &str) -> Value {
    let mut current = context;
    for segment in path.split('.') {
        match current {
            Value::Object(map) => {
                if let Some(next) = map.get(segment) {
                    current = next;
                } else {
                    return Value::Null;
                }
            }
            _ => return Value::Null,
        }
    }
    current.clone()
}

fn eval_value(
    expr: &Expr,
    context: &Value,
    resolved: &mut BTreeMap<String, Value>,
) -> Result<Value, ExprError> {
    match expr {
        Expr::Literal(v) => Ok(v.clone()),
        Expr::Path(p) => {
            let v = resolve_path(context, p);
            resolved.insert(p.clone(), v.clone());
            Ok(v)
        }
        Expr::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_value(item, context, resolved)?);
            }
            Ok(Value::Array(out))
        }
        Expr::Not(inner) => {
            let v = eval_value(inner, context, resolved)?;
            Ok(Value::Bool(!as_bool(&v)))
        }
        Expr::Binary { op, left, right } => match op {
            BinOp::And => {
                let l = as_bool(&eval_value(left, context, resolved)?);
                if !l {
                    return Ok(Value::Bool(false));
                }
                let r = as_bool(&eval_value(right, context, resolved)?);
                Ok(Value::Bool(r))
            }
            BinOp::Or => {
                let l = as_bool(&eval_value(left, context, resolved)?);
                if l {
                    return Ok(Value::Bool(true));
                }
                let r = as_bool(&eval_value(right, context, resolved)?);
                Ok(Value::Bool(r))
            }
            BinOp::Eq => {
                let l = eval_value(left, context, resolved)?;
                let r = eval_value(right, context, resolved)?;
                Ok(Value::Bool(values_equal(&l, &r)))
            }
            BinOp::Ne => {
                let l = eval_value(left, context, resolved)?;
                let r = eval_value(right, context, resolved)?;
                Ok(Value::Bool(!values_equal(&l, &r)))
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let l = eval_value(left, context, resolved)?;
                let r = eval_value(right, context, resolved)?;
                let ord = compare_values(&l, &r)?;
                let res = match op {
                    BinOp::Lt => ord.is_lt(),
                    BinOp::Le => ord.is_le(),
                    BinOp::Gt => ord.is_gt(),
                    BinOp::Ge => ord.is_ge(),
                    _ => unreachable!(),
                };
                Ok(Value::Bool(res))
            }
            BinOp::In => {
                let needle = eval_value(left, context, resolved)?;
                let haystack = eval_value(right, context, resolved)?;
                match haystack {
                    Value::Array(arr) => {
                        Ok(Value::Bool(arr.iter().any(|x| values_equal(&needle, x))))
                    }
                    Value::String(s) => match needle {
                        Value::String(n) => Ok(Value::Bool(s.contains(&n))),
                        _ => Ok(Value::Bool(false)),
                    },
                    _ => Ok(Value::Bool(false)),
                }
            }
            BinOp::Contains => {
                let haystack = eval_value(left, context, resolved)?;
                let needle = eval_value(right, context, resolved)?;
                match haystack {
                    Value::Array(arr) => {
                        Ok(Value::Bool(arr.iter().any(|x| values_equal(&needle, x))))
                    }
                    Value::String(s) => match needle {
                        Value::String(n) => Ok(Value::Bool(s.contains(&n))),
                        _ => Ok(Value::Bool(false)),
                    },
                    _ => Ok(Value::Bool(false)),
                }
            }
        },
    }
}

fn as_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    if let (Some(fa), Some(fb)) = (a.as_f64(), b.as_f64()) {
        (fa - fb).abs() < f64::EPSILON
    } else {
        a == b
    }
}

fn compare_values(a: &Value, b: &Value) -> Result<std::cmp::Ordering, ExprError> {
    if let (Some(fa), Some(fb)) = (a.as_f64(), b.as_f64()) {
        fa.partial_cmp(&fb)
            .ok_or_else(|| ExprError::TypeError("cannot compare NaN".into()))
    } else if let (Some(sa), Some(sb)) = (a.as_str(), b.as_str()) {
        Ok(sa.cmp(sb))
    } else {
        Err(ExprError::TypeError(format!(
            "cannot order-compare {a} and {b}"
        )))
    }
}

/// Evaluates a boolean expression against `context` and captures every resolved variable
/// for dry-run debugging.
pub fn evaluate_condition(expr_str: &str, context: &Value) -> Result<EvalTrace, ExprError> {
    let ast = parse_expr(expr_str)?;
    let mut resolved_vars = BTreeMap::new();
    let val = eval_value(&ast, context, &mut resolved_vars)?;
    Ok(EvalTrace {
        expr: expr_str.to_string(),
        resolved_vars,
        result: as_bool(&val),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evaluates_comparisons_boolean_logic_and_dotted_paths() {
        let ctx = json!({
            "ticket": { "priority": "High", "tags": ["prod", "db"] },
            "change": { "risk_score": 78, "in_freeze": true },
            "form": { "amount": 2500.0, "environment": "production" },
            "cmdb": { "impact_score": 92 }
        });

        let t1 = evaluate_condition(
            "change.risk_score >= 60 && (change.in_freeze == true || cmdb.impact_score > 80)",
            &ctx,
        )
        .unwrap();
        assert!(t1.result);
        assert_eq!(t1.resolved_vars.get("change.risk_score"), Some(&json!(78)));
        assert_eq!(t1.resolved_vars.get("change.in_freeze"), Some(&json!(true)));

        let t2 = evaluate_condition("ticket.priority in [\"High\", \"Critical\"]", &ctx).unwrap();
        assert!(t2.result);

        let t3 = evaluate_condition("ticket.tags contains \"db\" && !false", &ctx).unwrap();
        assert!(t3.result);

        let t4 = evaluate_condition("form.amount < 1000", &ctx).unwrap();
        assert!(!t4.result);

        let t5 = evaluate_condition("form.environment contains \"prod\"", &ctx).unwrap();
        assert!(t5.result);
    }

    #[test]
    fn rejects_invalid_syntax() {
        assert!(parse_expr("").is_err());
        assert!(parse_expr("form.amount >=").is_err());
        assert!(parse_expr("form.amount == \"unterminated").is_err());
        assert!(parse_expr("a == 1 b == 2").is_err());
    }
}
