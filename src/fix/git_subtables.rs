use std::path::Path;

use crate::cli::ApplyMode;

use super::{extract_git_url, git_head, strip_toml_line_comment};

// A TOML multiline string may contain lines that look exactly like dependency headers.
fn toml_multiline_delimiter(line: &str, mut multiline: Option<u8>) -> Option<u8> {
    let mut bytes = line.bytes().peekable();
    let mut single = None;
    while let Some(byte) = bytes.next() {
        let quote = multiline.or(single);
        if byte == b'\\' && quote == Some(b'"') {
            bytes.next();
        } else if byte == b'#' && quote.is_none() {
            break;
        } else if matches!(byte, b'"' | b'\'') && quote.is_none_or(|q| q == byte) {
            if single.take().is_some() {
                continue;
            }
            let mut count = 1;
            while bytes.next_if_eq(&byte).is_some() {
                count += 1;
            }
            if count >= 3 {
                multiline = if multiline.is_some() {
                    None
                } else {
                    Some(byte)
                };
            } else if count == 1 && multiline.is_none() {
                single = Some(byte);
            }
        }
    }
    multiline
}

fn is_dependency_subtable(header: &str) -> bool {
    [
        "dependencies.",
        "dev-dependencies.",
        "build-dependencies.",
        "workspace.dependencies.",
    ]
    .iter()
    .find_map(|prefix| header.strip_prefix(*prefix))
    .is_some_and(|name| {
        let name = name.trim().trim_matches(['"', '\'']);
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

pub(super) fn pin_git_subtables(
    cwd: &Path,
    lines: &mut [String],
    apply: ApplyMode,
    newline: &str,
) -> usize {
    let mut multiline = None;
    let code: Vec<_> = lines
        .iter()
        .map(|line| {
            let before = multiline;
            multiline = toml_multiline_delimiter(line, multiline);
            if before.is_some() || multiline.is_some() {
                None
            } else {
                Some(strip_toml_line_comment(line).trim().to_owned())
            }
        })
        .collect();
    let mut headings = code
        .iter()
        .enumerate()
        .filter_map(|(i, line)| Some((i, line.as_deref()?.strip_prefix('[')?.strip_suffix(']')?)))
        .peekable();
    let mut pinned = 0;
    while let Some((start, header)) = headings.next() {
        if !is_dependency_subtable(header) {
            continue;
        }
        let end = headings.peek().map_or(lines.len(), |(line, _)| *line);
        if code[start + 1..end].iter().any(Option::is_none) {
            continue;
        }
        let mut git = None;
        let mut branch = None;
        let mut already_pinned = false;
        for (offset, line) in code[start + 1..end].iter().flatten().enumerate() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let index = start + 1 + offset;
            match key.trim().trim_matches(['"', '\'']) {
                "git" => git = extract_git_url(&format!("git = {value}")).map(|url| (index, url)),
                "branch" => branch = Some(index),
                "rev" | "tag" => already_pinned = true,
                _ => {}
            }
        }
        let Some((index, url)) = git.filter(|_| !already_pinned) else {
            continue;
        };
        if apply == ApplyMode::DryRun {
            pinned += 1;
        } else if let Some(sha) = git_head(cwd, &url) {
            let rev = format!("rev = \"{sha}\"");
            if let Some(branch) = branch {
                let line = &lines[branch];
                let code = strip_toml_line_comment(line);
                let indent = &line[..line.len() - line.trim_start().len()];
                let comment = &line[code.trim_end().len()..];
                lines[branch] = format!("{indent}{rev}{comment}");
            } else {
                let line = &lines[index];
                let indent = &line[..line.len() - line.trim_start().len()];
                lines[index] = format!("{line}{newline}{indent}{rev}");
            }
            pinned += 1;
        }
    }
    pinned
}
