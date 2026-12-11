pub fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Strip comments (`//` and nested `/* ... */`) plus string/char literals per line.
pub fn strip_comments_and_strings(lines: &[&str]) -> Vec<String> {
    strip_with_comment_boundaries(lines, |_, _| {})
}

pub(crate) fn strip_with_comment_boundaries(
    lines: &[&str],
    mut block_comment: impl FnMut(usize, usize),
) -> Vec<String> {
    let mut result = Vec::with_capacity(lines.len());
    let mut block_depth: usize = 0;
    let mut in_string = false;
    let mut string_escape = false;
    let mut raw_hashes: Option<usize> = None;

    for line in lines {
        let bytes = line.as_bytes();
        let mut out = String::with_capacity(line.len());
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            let next = bytes.get(i + 1).copied();

            if block_depth > 0 {
                if b == b'/' && next == Some(b'*') {
                    block_depth += 1;
                    i += 2;
                    continue;
                }
                if b == b'*' && next == Some(b'/') {
                    block_depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }

            if let Some(needed_hashes) = raw_hashes {
                if b == b'"' {
                    let mut hashes = 0;
                    while hashes < needed_hashes && bytes.get(i + 1 + hashes) == Some(&b'#') {
                        hashes += 1;
                    }
                    if hashes == needed_hashes {
                        raw_hashes = None;
                        out.push('"');
                        i += 1 + hashes;
                        continue;
                    }
                }
                i += 1;
                continue;
            }

            if in_string {
                if string_escape {
                    string_escape = false;
                } else if b == b'\\' {
                    string_escape = true;
                } else if b == b'"' {
                    in_string = false;
                    out.push('"');
                }
                i += 1;
                continue;
            }

            if b == b'/' && next == Some(b'/') {
                break;
            }
            if b == b'/' && next == Some(b'*') {
                block_comment(result.len(), out.len());
                block_depth += 1;
                i += 2;
                continue;
            }

            // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
            let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
            let prev2 = if i > 1 { Some(bytes[i - 2]) } else { None };
            let is_raw_prefix = match prev {
                None => true,
                Some(p) if !is_ident_byte(p) => true,
                Some(b'b' | b'c') => prev2.is_none_or(|p2| !is_ident_byte(p2)),
                _ => false,
            };
            if b == b'r' && is_raw_prefix {
                let mut j = i + 1;
                while bytes.get(j) == Some(&b'#') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'"') {
                    raw_hashes = Some(j - (i + 1));
                    out.push('"');
                    i = j + 1;
                    continue;
                }
            }

            // Char literal: 'x', '🦀', or '\...' (avoid matching lifetimes like 'a)
            if b == b'\'' {
                if next == Some(b'\\') {
                    let search_start = (i + 3).min(bytes.len());
                    let search_end = (i + 13).min(bytes.len());
                    if let Some(rel_end) = bytes[search_start..search_end]
                        .iter()
                        .position(|&c| c == b'\'')
                    {
                        out.push_str("''");
                        i = search_start + rel_end + 1;
                        continue;
                    }
                } else if let Some(rest_char) = line.get(i + 1..).and_then(|s| s.chars().next())
                    && rest_char != '\''
                {
                    let close_idx = i + 1 + rest_char.len_utf8();
                    if bytes.get(close_idx) == Some(&b'\'') {
                        out.push_str("''");
                        i = close_idx + 1;
                        continue;
                    }
                }
            }

            if b == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }

            let rest = &line[i..];
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
        }
        result.push(out);
    }

    result
}

pub fn contains_word(haystack: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let after_ok = abs + wlen >= bytes.len() || !is_ident_byte(bytes[abs + wlen]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + wlen;
    }
    false
}

pub fn contains_word_at_start(s: &str, word: &str) -> bool {
    if let Some(rest) = s.strip_prefix(word) {
        rest.is_empty() || !is_ident_byte(rest.as_bytes()[0])
    } else {
        false
    }
}

pub fn has_method_call(code: &str, method: &str) -> bool {
    let mut start = 0;
    while let Some(dot) = code[start..].find('.') {
        let after_dot = &code[start + dot + 1..];
        if let Some(rest) = after_dot.strip_prefix(method)
            && rest.trim_start().starts_with('(')
        {
            return true;
        }
        start += dot + 1;
    }
    false
}

pub fn count_clone_calls(code: &str) -> usize {
    let mut count = 0;
    let mut start = 0;
    while let Some(pos) = code[start..].find(".clone") {
        let after = &code[start + pos + 6..];
        let trimmed = after.trim_start();
        if let Some(inner) = trimmed.strip_prefix('(')
            && inner.trim_start().starts_with(')')
        {
            count += 1;
        }
        start += pos + 6;
    }
    count
}

pub fn has_macro_call(code: &str, macro_name: &str) -> bool {
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(pos) = code[start..].find(macro_name) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let after_name = &code[abs + macro_name.len()..];
        if before_ok
            && let Some(after_bang) = after_name.strip_prefix('!')
            && matches!(
                after_bang.trim_start().as_bytes().first(),
                Some(b'(' | b'[' | b'{')
            )
        {
            return true;
        }
        start = abs + macro_name.len();
    }
    false
}

pub fn has_hardcoded_secret(raw_line: &str) -> bool {
    const PREFIXES: &[&str] = &["AKIA", "ghp_", "github_pat_", "sk-proj-"];
    let trimmed = raw_line.trim();
    if trimmed.starts_with("//") {
        return false;
    }
    for pat in PREFIXES {
        let mut start = 0;
        while let Some(pos) = raw_line[start..].find(pat) {
            let abs = start + pos;
            let after = &raw_line[abs + pat.len()..];
            let token_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if token_len >= 12 && (raw_line.contains('"') || raw_line.contains('\'')) {
                return true;
            }
            start = abs + pat.len();
        }
    }
    let has_pem_begin = raw_line.contains("-----BEGIN ");
    let has_pem_key = raw_line.contains("PRIVATE KEY-----");
    has_pem_begin && has_pem_key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_and_macro_checks_match_without_false_positives() {
        assert!(has_method_call("foo.unwrap()", "unwrap"));
        assert!(!has_method_call("foo.unwrap_or(0)", "unwrap"));
        assert!(has_macro_call("panic![\"boom\"]", "panic"));
        assert!(!has_macro_call("my_panic!()", "panic"));
    }
}
