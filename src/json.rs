use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

/// Minimal JSON value representation for zero-dependency serialization and parsing.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    Integer(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn object() -> Self {
        Self::Object(BTreeMap::new())
    }

    pub fn from_pairs(pairs: Vec<(&str, JsonValue)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(k.to_owned(), v);
        }
        Self::Object(map)
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<JsonValue>> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        write_pretty(self, 0, &mut out);
        out
    }

    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out);
        out
    }
}

/// JSON object builder that keeps entries in insertion order.
#[derive(Debug, Clone, Default)]
pub struct JsonObject {
    entries: Vec<(String, JsonValue)>,
}

impl JsonObject {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn insert(&mut self, key: impl Into<String>, value: JsonValue) {
        let key_str = key.into();
        if let Some(existing) = self.entries.iter_mut().find(|(k, _)| k == &key_str) {
            existing.1 = value;
        } else {
            self.entries.push((key_str, value));
        }
    }

    /// Converts the builder into a JSON value with keys sorted by its `BTreeMap`.
    pub fn into_value(self) -> JsonValue {
        let mut map = BTreeMap::new();
        for (k, v) in self.entries {
            map.insert(k, v);
        }
        JsonValue::Object(map)
    }

    /// Serializes this object's keys in insertion order. Replacing a key keeps
    /// its original position. Nested objects retain `JsonValue`'s sorted order.
    ///
    /// ```
    /// use ohmyrust::json::{JsonObject, JsonValue};
    ///
    /// let mut object = JsonObject::new();
    /// object.insert("name", JsonValue::String("example".to_owned()));
    /// object.insert("enabled", JsonValue::Bool(true));
    /// assert_eq!(object.to_compact_string(), r#"{"name":"example","enabled":true}"#);
    /// ```
    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        write_compact_object(self.entries.iter().map(|(k, v)| (k, v)), &mut out);
        out
    }
}

pub fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_indent(depth: usize, out: &mut String) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_pretty(value: &JsonValue, depth: usize, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Integer(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::Number(n) => {
            if n.is_finite() {
                if n.fract() == 0.0
                    && *n >= -9_223_372_036_854_775_808.0
                    && *n < 9_223_372_036_854_775_808.0
                {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "checked finite and within i64 bounds"
                    )]
                    let as_int = *n as i64;
                    let _ = write!(out, "{as_int}");
                } else {
                    let _ = write!(out, "{n}");
                }
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => out.push_str(&escape_json_string(s)),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (idx, item) in items.iter().enumerate() {
                write_indent(depth + 1, out);
                write_pretty(item, depth + 1, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            write_indent(depth, out);
            out.push(']');
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let len = map.len();
            for (idx, (k, v)) in map.iter().enumerate() {
                write_indent(depth + 1, out);
                out.push_str(&escape_json_string(k));
                out.push_str(": ");
                write_pretty(v, depth + 1, out);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push('\n');
            }
            write_indent(depth, out);
            out.push('}');
        }
    }
}

fn write_compact(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Integer(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::Number(n) => {
            if n.is_finite() {
                if n.fract() == 0.0
                    && *n >= -9_223_372_036_854_775_808.0
                    && *n < 9_223_372_036_854_775_808.0
                {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "checked finite and within i64 bounds"
                    )]
                    let as_int = *n as i64;
                    let _ = write!(out, "{as_int}");
                } else {
                    let _ = write!(out, "{n}");
                }
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => out.push_str(&escape_json_string(s)),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => write_compact_object(map, out),
    }
}

fn write_compact_object<'a>(
    entries: impl IntoIterator<Item = (&'a String, &'a JsonValue)>,
    out: &mut String,
) {
    out.push('{');
    for (idx, (key, value)) in entries.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&escape_json_string(key));
        out.push(':');
        write_compact(value, out);
    }
    out.push('}');
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonParseError {
    pub message: String,
    pub offset: usize,
}

impl fmt::Display for JsonParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "JSON parse error at byte {}: {}",
            self.offset, self.message
        )
    }
}

impl std::error::Error for JsonParseError {}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn err(&self, msg: &str) -> JsonParseError {
        JsonParseError {
            message: msg.to_owned(),
            offset: self.pos,
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonParseError> {
        const MAX_DEPTH: usize = 128;
        if depth > MAX_DEPTH {
            return Err(self.err("JSON nesting exceeds maximum depth"));
        }
        self.skip_ws();
        let ch = self.peek().ok_or_else(|| self.err("unexpected EOF"))?;
        match ch {
            b'n' => self.parse_null(),
            b't' | b'f' => self.parse_bool(),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.err("unexpected character")),
        }
    }

    fn parse_null(&mut self) -> Result<JsonValue, JsonParseError> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            Err(self.err("expected null"))
        }
    }

    fn parse_bool(&mut self) -> Result<JsonValue, JsonParseError> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            Err(self.err("expected boolean"))
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonParseError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(self.err("unpaired high UTF-16 surrogate"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low UTF-16 surrogate"));
                            }
                            let scalar = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(scalar)
                                .ok_or_else(|| self.err("invalid surrogate scalar"))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(self.err("unexpected low UTF-16 surrogate"));
                        } else {
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid char code"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("unknown escape sequence")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            } else {
                let chunk_start = self.pos;
                while self.pos < self.bytes.len() {
                    let nb = self.bytes[self.pos];
                    if nb == b'"' || nb == b'\\' || nb < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                    .map_err(|_| self.err("invalid utf8 in string"))?;
                out.push_str(chunk);
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u32, JsonParseError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("incomplete unicode escape"));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid utf8 in unicode escape"))?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.err("invalid hex in unicode escape"));
        }
        let code =
            u32::from_str_radix(hex, 16).map_err(|_| self.err("invalid hex in unicode escape"))?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("expected digit in number")),
        }
        if self.pos == int_start {
            return Err(self.err("expected digit in number"));
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(self.err("expected digit after decimal point"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(self.err("expected digit in exponent"));
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid utf8 in number"))?;
        if is_float {
            let val: f64 = slice.parse().map_err(|_| self.err("invalid float"))?;
            if !val.is_finite() {
                return Err(self.err("non-finite float"));
            }
            Ok(JsonValue::Number(val))
        } else if let Ok(val) = slice.parse::<i64>() {
            Ok(JsonValue::Integer(val))
        } else {
            let val: f64 = slice.parse().map_err(|_| self.err("invalid number"))?;
            if !val.is_finite() {
                return Err(self.err("non-finite number"));
            }
            Ok(JsonValue::Number(val))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonParseError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonParseError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':'"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, JsonParseError> {
    let mut parser = Parser::new(input);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing characters after JSON value"));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_object_preserves_insertion_order_on_overwrite() {
        let mut object = JsonObject::new();
        object.insert("z", JsonValue::Integer(1));
        object.insert("a", JsonValue::Bool(true));
        object.insert("z", JsonValue::Integer(2));

        assert_eq!(object.to_compact_string(), r#"{"z":2,"a":true}"#);
        assert_eq!(
            object.into_value().to_compact_string(),
            r#"{"a":true,"z":2}"#
        );
    }

    #[test]
    fn compact_object_uses_standard_json_writers_for_keys_and_values() {
        assert_eq!(JsonObject::new().to_compact_string(), "{}");

        let nested = JsonValue::from_pairs(vec![
            ("second", JsonValue::String("line\n".to_owned())),
            ("first", JsonValue::Null),
        ]);
        let mut object = JsonObject::new();
        object.insert("a\"b", nested);

        let compact = object.to_compact_string();
        assert_eq!(compact, r#"{"a\"b":{"first":null,"second":"line\n"}}"#);
        assert_eq!(parse_json(&compact).ok(), Some(object.into_value()));
    }

    #[test]
    fn float_at_2_pow_63_does_not_saturate_to_i64_max() {
        let val = JsonValue::Number(9_223_372_036_854_775_808.0);
        let serialized = val.to_compact_string();
        assert_ne!(serialized, "9223372036854775807");
    }

    #[test]
    fn unicode_escape_rejects_plus_sign() {
        assert!(parse_json(r#""\u+041""#).is_err());
        assert_eq!(
            parse_json(r#""\u0041""#)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned)),
            Some("A".to_owned())
        );
    }
}
