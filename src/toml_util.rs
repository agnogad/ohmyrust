/// Count unquoted `open` and `close` delimiters on one TOML line.
///
/// Characters inside basic (`"..."`) and literal (`'...'`) strings are skipped,
/// and `\"` does not end a basic string. Strip `#` comments before calling.
pub(crate) fn toml_bracket_delta(line: &str, open: char, close: char) -> (usize, usize) {
    let mut opens = 0_usize;
    let mut closes = 0_usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            _ if ch == open && !in_double && !in_single => opens += 1,
            _ if ch == close && !in_double && !in_single => closes += 1,
            _ => {}
        }
    }
    (opens, closes)
}

#[cfg(test)]
mod tests {
    use super::toml_bracket_delta;

    #[test]
    fn toml_bracket_delta_skips_delimiters_inside_strings() {
        assert_eq!(toml_bracket_delta("a = { b = [", '{', '}'), (1, 0));
        assert_eq!(toml_bracket_delta("a = { b = [", '[', ']'), (1, 0));
        assert_eq!(
            toml_bracket_delta(r#"description = "half-open [start, end)""#, '[', ']'),
            (0, 0)
        );
        assert_eq!(
            toml_bracket_delta(r#"description = "say \"[hi\" [""#, '[', ']'),
            (0, 0)
        );
        assert_eq!(
            toml_bracket_delta(r"paths = ['C:\dir\', '[draft]']", '[', ']'),
            (1, 1)
        );
        assert_eq!(
            toml_bracket_delta(r#"fmt = { open = "{", close = '}' }"#, '{', '}'),
            (1, 1)
        );
    }
}
