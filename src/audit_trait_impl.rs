//! Trait impl block detection for the RAW_BOOL_PARAM rule.

use crate::audit_rules::collect_multiline_span;
use crate::audit_strip::contains_word;

pub(super) fn is_trait_impl_header(header: &str) -> bool {
    let bytes = header.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut angle_depth: i32 = 0;
    let mut seen_impl = false;
    while i < len {
        let b = bytes[i];
        if b == b'{' || b == b';' {
            break;
        }
        if b == b'<' {
            angle_depth += 1;
            i += 1;
            continue;
        }
        if b == b'>' {
            if angle_depth > 0 {
                angle_depth -= 1;
            }
            i += 1;
            continue;
        }
        if angle_depth == 0 && (b.is_ascii_alphabetic() || b == b'_') {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &header[start..i];
            if !seen_impl {
                if word == "impl" {
                    seen_impl = true;
                }
            } else if word == "where" {
                break;
            } else if word == "for" {
                let rest = header[i..].trim_start();
                if !rest.starts_with('<') {
                    return true;
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

pub(super) fn trait_impl_lines(stripped: &[String]) -> Vec<bool> {
    let mut in_trait_impl = vec![false; stripped.len()];
    let mut pending = false;
    let mut active = false;
    let mut depth = 0_i32;

    for (idx, code) in stripped.iter().enumerate() {
        let trimmed = code.trim();
        if !active && !pending && contains_word(trimmed, "impl") {
            let span = if code.contains('{') || code.contains(';') {
                code.clone()
            } else {
                collect_multiline_span(stripped, idx, &['{', ';'], 12)
            };
            if is_trait_impl_header(&span) {
                pending = true;
            }
        }

        if active {
            in_trait_impl[idx] = true;
        }

        if pending || active {
            let mut saw_brace = false;
            for ch in code.chars() {
                if ch == '{' {
                    depth += 1;
                    active = true;
                    pending = false;
                    saw_brace = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            if active && saw_brace {
                in_trait_impl[idx] = true;
            }
            if pending && !saw_brace && trimmed.ends_with(';') {
                pending = false;
            }
            if active && depth <= 0 {
                active = false;
                depth = 0;
            }
        }
    }

    in_trait_impl
}
