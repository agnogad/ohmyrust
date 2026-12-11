//! Locate named async functions and their lock references in stripped source.

use std::collections::BTreeSet;
use std::ops::Range;

use crate::audit_strip::contains_word;

#[derive(Default)]
pub(crate) struct AsyncFunctions {
    pub(crate) has_async_fn: bool,
    pub(crate) lock_lines: BTreeSet<usize>,
}

impl AsyncFunctions {
    pub(crate) fn scan(
        lines: &[String],
        comments: &[(usize, usize)],
        is_production: impl Fn(usize) -> bool,
    ) -> Self {
        let mut result = Self::default();
        if !lines
            .iter()
            .enumerate()
            .any(|(i, code)| is_production(i) && contains_word(code, "async"))
        {
            return result;
        }
        let tokens = tokenize(lines, comments);
        let mut functions: Vec<Function> = Vec::new();
        let mut async_keyword = None;
        for (i, token) in tokens.iter().enumerate() {
            while functions.last().is_some_and(|item| item.body.end <= i) {
                functions.pop();
            }
            if token.text == "async" {
                // The audit recognizes the keywords together on one stripped source line.
                let rest = &lines[token.line][token.column + "async".len()..];
                if rest.starts_with(is_rust_whitespace) || rest.starts_with('$') {
                    async_keyword = qualified_fn(&tokens, i);
                }
            }
            let is_async = async_keyword == Some(i) && is_production(token.line);
            if token.text == "fn"
                && (is_async || !functions.is_empty())
                && let Some((parameters, body)) = function_ranges(&tokens, i)
            {
                result.has_async_fn |= is_async;
                let params = is_async.then(|| lock_params(&tokens, parameters));
                functions.push(Function { body, params });
            }
            let Some(item) = functions.last_mut() else {
                continue;
            };
            let Some(params) = &mut item.params else {
                continue;
            };
            if i < item.body.start || !is_production(token.line) {
                continue;
            }
            let rest = &lines[token.line][token.column..];
            if ident_name(token.text) == "std" && is_sync_lock_path(ident_name(rest)) {
                result.lock_lines.insert(token.line);
            }
            if params.is_empty() {
                continue;
            }
            if token.text == "await" && tokens[i - 1].text == "." {
                result.lock_lines.extend(
                    params
                        .iter()
                        .filter(|param| param.may_hold_guard && is_production(param.line))
                        .map(|param| param.line),
                );
            } else if let Some(receiver) = lock_receiver(&tokens, i, item.body.start) {
                for param in params {
                    param.may_hold_guard |= receiver.clone().any(|j| {
                        ident_name(tokens[j].text) == param.name
                            && !matches!(tokens[j - 1].text, "." | "::")
                    });
                }
            } else if !matches!(tokens[i - 1].text, "." | "::")
                && tokens
                    .get(i + 1)
                    .is_some_and(|next| matches!(next.text, "," | ")" | ";" | "]" | "}"))
            {
                // A lock passed to a helper or bound to a local can yield a guard there.
                for param in params {
                    param.may_hold_guard |= ident_name(token.text) == param.name;
                }
            }
        }
        result
    }
}

fn is_sync_lock_path(code: &str) -> bool {
    code.starts_with("std::sync::Mutex") || code.starts_with("std::sync::RwLock")
}

struct Token<'a> {
    text: &'a str,
    line: usize,
    column: usize,
    // Index after this token, or after the entire (), [] or {} group it opens.
    next: usize,
}

// Rust's fixed Pattern_White_Space set includes the left/right direction marks.
fn is_rust_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\t'..='\r' | ' ' | '\u{85}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}'
    )
}

fn ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || (!ch.is_ascii() && !is_rust_whitespace(ch))
}

fn tokenize<'a>(lines: &'a [String], comments: &[(usize, usize)]) -> Vec<Token<'a>> {
    let mut tokens: Vec<Token> = Vec::new();
    let mut groups: Vec<usize> = Vec::new();
    let mut comments = comments.iter().copied().peekable();
    for (line, code) in lines.iter().enumerate() {
        let mut column = 0;
        let ends = std::iter::from_fn(|| {
            comments
                .next_if(|&(row, _)| row == line)
                .map(|(_, col)| col)
        })
        .chain([code.len()]);
        for end in ends {
            while let Some(ch) = code[column..end].chars().next() {
                let rest = &code[column..end];
                if is_rust_whitespace(ch) {
                    column += ch.len_utf8();
                    continue;
                }
                let len = if ident_char(ch) {
                    // Keep raw identifiers such as r#async distinct from keywords.
                    let word = rest.strip_prefix("r#").unwrap_or(rest);
                    rest.len() - word.len() + word.find(|c| !ident_char(c)).unwrap_or(word.len())
                } else if rest.starts_with("::")
                    || rest.starts_with("->")
                    || rest.starts_with("\"\"")
                {
                    2
                } else {
                    ch.len_utf8()
                };
                let text = &rest[..len];
                let next = tokens.len() + 1;
                match text {
                    "(" | "[" | "{" => groups.push(tokens.len()),
                    ")" | "]" | "}" => {
                        if let Some(open) = groups.pop() {
                            tokens[open].next = next;
                        }
                    }
                    _ => {}
                }
                tokens.push(Token {
                    text,
                    line,
                    column,
                    next,
                });
                column += len;
            }
        }
    }
    tokens
}

fn ident_name(text: &str) -> &str {
    text.strip_prefix("r#").unwrap_or(text)
}

fn qualified_fn(tokens: &[Token<'_>], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while tokens.get(i)?.line == tokens[start].line {
        match tokens[i].text {
            "fn" => return Some(i),
            "unsafe" => i += 1,
            "extern" => {
                i += 1;
                if tokens.get(i)?.text == "\"\"" {
                    i += 1;
                }
            }
            "$" => i = after_metavariable(tokens, i)?,
            _ => return None,
        }
    }
    None
}

// A macro transcriber may splice a single token or repeat a group with a separator.
fn after_metavariable(tokens: &[Token<'_>], dollar: usize) -> Option<usize> {
    let variable = tokens.get(dollar + 1)?;
    if variable.text != "(" {
        return variable.text.starts_with(ident_char).then_some(dollar + 2);
    }
    let mut i = variable.next;
    if !matches!(tokens.get(i)?.text, "*" | "+" | "?") {
        i += 1;
    }
    matches!(tokens.get(i)?.text, "*" | "+" | "?").then_some(i + 1)
}

fn after_generics(tokens: &[Token<'_>], mut i: usize) -> Option<usize> {
    let mut depth = 0;
    loop {
        let token = tokens.get(i)?;
        match token.text {
            "<" => depth += 1,
            ">" => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            ")" | "]" | "}" | ";" | "pub" => return None,
            "fn" if tokens.get(i + 1).is_some_and(|t| t.text != "(") => return None,
            _ => {}
        }
        i = token.next;
    }
}

struct Function<'a> {
    body: Range<usize>,
    // A local synchronous item masks the enclosing async context.
    params: Option<Vec<LockParam<'a>>>,
}

fn function_ranges(tokens: &[Token<'_>], keyword: usize) -> Option<(Range<usize>, Range<usize>)> {
    let mut i = keyword + 1;
    if tokens.get(i)?.text == "$" {
        i += 1;
    }
    if !tokens.get(i)?.text.starts_with(ident_char) {
        return None;
    }
    i += 1;
    // Metavariables may supply generics or the whole parenthesized parameter list.
    let mut spliced = false;
    while let Some(token) = tokens.get(i) {
        match token.text {
            "<" => i = after_generics(tokens, i)?,
            "$" => {
                i = after_metavariable(tokens, i)?;
                spliced = true;
            }
            _ => break,
        }
    }
    let open = tokens.get(i)?;
    let parameters = if open.text == "(" && open.next > i + 1 {
        let range = i + 1..open.next - 1;
        i = open.next;
        range
    } else if spliced {
        i..i
    } else {
        return None;
    };
    if !matches!(tokens.get(i)?.text, "{" | ";" | "->" | "where" | "$") {
        return None;
    }
    loop {
        let token = tokens.get(i)?;
        match token.text {
            // Braces after a macro name and bang belong to the signature.
            "{" if tokens[i - 1].text == "!" && tokens[i - 2].text.starts_with(ident_char) => {}
            "{" | ";" => {
                return Some((parameters, i + 1..token.next));
            }
            "<" => {
                i = after_generics(tokens, i)?;
                continue;
            }
            ")" | "]" | "}" | "pub" => return None,
            "fn" if tokens.get(i + 1).is_some_and(|t| t.text != "(") => return None,
            "$" => {
                i = after_metavariable(tokens, i)?;
                continue;
            }
            _ => {}
        }
        i = token.next;
    }
}

// The receiver can be a parenthesized dereference or a chain such as lock.as_ref().
// In associated-function syntax the receiver is the argument to Mutex::lock, etc.
fn lock_receiver(tokens: &[Token<'_>], i: usize, body: usize) -> Option<Range<usize>> {
    if !matches!(
        ident_name(tokens[i].text),
        "lock" | "try_lock" | "read" | "try_read" | "write" | "try_write"
    ) {
        return None;
    }
    let args = tokens.get(i + 1)?;
    if args.text != "(" {
        return None;
    }
    match tokens[i - 1].text {
        "::" => Some(i + 2..args.next.saturating_sub(1)),
        "." => {
            let mut start = i - 1;
            let mut depth = 0;
            while start > body {
                match tokens[start - 1].text {
                    ")" | "]" => depth += 1,
                    "(" | "[" if depth > 0 => depth -= 1,
                    _ if depth > 0 => {}
                    "." | "::" | "?" => {}
                    word if word.starts_with(ident_char) => {}
                    _ => break,
                }
                start -= 1;
            }
            Some(start..i - 1)
        }
        _ => None,
    }
}

struct LockParam<'a> {
    name: &'a str,
    line: usize,
    may_hold_guard: bool,
}

fn lock_params<'a>(tokens: &[Token<'a>], range: Range<usize>) -> Vec<LockParam<'a>> {
    let mut params = Vec::new();
    let mut i = range.start;
    let mut name = None;
    let mut angles = 0_usize;
    let mut type_parens = 0_usize;
    while i < range.end {
        let token = &tokens[i];
        match token.text {
            ":" if angles == 0 && type_parens == 0 && i > range.start => {
                let binding = tokens[range.start..i]
                    .iter()
                    .rev()
                    .find(|t| t.text != ")")
                    .map_or("", |t| t.text);
                name = (binding != "_" && binding.starts_with(ident_char)).then_some(binding);
            }
            "," if angles == 0 && type_parens == 0 => name = None,
            "(" if name.is_some()
                && (matches!(tokens[i - 1].text, ":" | "&" | "mut" | "(" | "<" | ",")
                    || tokens[i - 2].text == "'") =>
            {
                // Parentheses in a type may wrap the lock. A fn pointer or a macro
                // instead takes an argument group, which we skip with token.next.
                type_parens += 1;
                i += 1;
                continue;
            }
            ")" => type_parens = type_parens.saturating_sub(1),
            "<" => angles += 1,
            ">" => angles = angles.saturating_sub(1),
            "std" | "r#std"
                if let Some(binding) = name
                    && tokens.get(i + 1..i + 5).is_some_and(|path| {
                        path[0].text == "::"
                            && path[1].text == "sync"
                            && path[2].text == "::"
                            && matches!(path[3].text, "Mutex" | "RwLock")
                    }) =>
            {
                params.push(LockParam {
                    name: ident_name(binding),
                    line: token.line,
                    may_hold_guard: false,
                });
                name = None;
            }
            _ => {}
        }
        // A lock mentioned only in a const block or array length isn't a lock parameter.
        i = token.next;
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn async_fn_keyword_separators_follow_rust_lexing() {
        for (source, expected) in [
            ("async\nfn f() {}", true),
            ("async\u{a0}fn f() {}", false),
            ("async \u{2003}fn f() {}", false),
        ] {
            let functions = AsyncFunctions::scan(&[source.to_owned()], &[], |_| true);
            assert_eq!(functions.has_async_fn, expected);
        }
    }
}
