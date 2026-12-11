#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    DryRun,
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StrictMode {
    #[default]
    Normal,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwriteMode {
    Preserve,
    Force,
}

/// Zero-dependency CLI argument cursor supporting `--flag val` and `--flag=val`.
#[derive(Debug)]
pub struct ArgCursor<'a> {
    args: &'a [String],
    idx: usize,
}

impl<'a> ArgCursor<'a> {
    pub fn new(args: &'a [String]) -> Self {
        Self { args, idx: 0 }
    }

    pub fn next_arg(&mut self) -> Option<&'a str> {
        let arg = self.args.get(self.idx)?;
        self.idx += 1;
        Some(arg.as_str())
    }

    /// Parses `--flag value` or `--flag=value`, returning `Some(value)` if matched.
    pub fn match_value(&mut self, arg: &'a str, flag: &str) -> Option<&'a str> {
        if arg == flag {
            let val = self.args.get(self.idx)?;
            self.idx += 1;
            return Some(val.as_str());
        }
        arg.strip_prefix(flag)?.strip_prefix('=')
    }

    /// Consumes the next argument only if it does not look like a flag (`-...`).
    pub fn take_optional_positional(&mut self) -> Option<&'a str> {
        let next = self.args.get(self.idx)?;
        if next.starts_with('-') {
            return None;
        }
        self.idx += 1;
        Some(next.as_str())
    }
}

/// Parses one named option without swallowing a following flag as its value.
pub(crate) fn required_value<'a>(
    cur: &mut ArgCursor<'a>,
    arg: &'a str,
    flag: &str,
) -> Result<Option<&'a str>, String> {
    let value = if arg == flag {
        cur.take_optional_positional()
    } else if let Some(value) = arg.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        Some(value)
    } else {
        return Ok(None);
    };
    value
        .filter(|s| !s.is_empty())
        .map(Some)
        .ok_or_else(|| format!("{flag} requires a value"))
}

pub(crate) fn case_command_output(
    args: &[String],
    help: &str,
    run: impl FnOnce(&[String]) -> Result<(crate::json::JsonValue, String, i32), String>,
) -> i32 {
    use crate::fs_util::{sanitize_terminal_text, write_stdout_line};
    use crate::json::JsonValue;

    let json = args.iter().any(|a| a == "--json");
    let result = if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        Ok((
            JsonValue::from_pairs(vec![("usage", JsonValue::String(help.to_owned()))]),
            help.to_owned(),
            0,
        ))
    } else {
        run(args)
    };
    match result {
        Ok((value, text, code)) => {
            if json {
                write_stdout_line(&value.to_pretty_string());
            } else {
                write_stdout_line(&sanitize_terminal_text(&text));
            }
            code
        }
        Err(error) => {
            if json {
                write_stdout_line(
                    &JsonValue::from_pairs(vec![
                        ("status", JsonValue::String("error".to_owned())),
                        ("exit_code", JsonValue::Integer(2)),
                        ("error", JsonValue::String(error)),
                    ])
                    .to_pretty_string(),
                );
            } else {
                eprintln!("Error: {}", sanitize_terminal_text(&error));
            }
            2
        }
    }
}

/// Prints a CLI usage error in the requested output mode and returns exit code 2.
pub(crate) fn cli_error(mode: OutputMode, msg: &str) -> i32 {
    use crate::fs_util::sanitize_terminal_text;
    use crate::json::JsonValue;

    let msg = sanitize_terminal_text(msg);
    match mode {
        OutputMode::Json => {
            let err = JsonValue::from_pairs(vec![
                ("status", JsonValue::String("error".to_owned())),
                ("exit_code", JsonValue::Integer(2)),
                ("error", JsonValue::String(msg)),
            ]);
            println!("{}", err.to_pretty_string());
        }
        OutputMode::Human => eprintln!("Error: {msg}"),
    }
    2
}

pub fn push_csv(target: &mut Vec<String>, csv: &str) {
    for part in csv.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            target.push(trimmed.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ArgCursor, case_command_output, push_csv, required_value};
    use crate::json::JsonValue;

    #[test]
    fn required_value_parses_nonempty_values_without_consuming_the_next_flag() {
        for (input, expected) in [
            (&["--cwd", "project", "--json"][..], Ok(Some("project"))),
            (&["--cwd=project", "--json"][..], Ok(Some("project"))),
            (&["--cwd=", "--json"][..], Err("--cwd requires a value")),
            (&["--cwd", "--json"][..], Err("--cwd requires a value")),
            (&["--cwd-extra=project", "--json"][..], Ok(None)),
        ] {
            let args: Vec<_> = input.iter().map(|arg| (*arg).to_owned()).collect();
            let mut cur = ArgCursor::new(&args);
            let arg = cur.next_arg().expect("test case includes an option");
            assert_eq!(
                required_value(&mut cur, arg, "--cwd"),
                expected.map_err(str::to_owned)
            );
            assert_eq!(cur.next_arg(), Some("--json"));
        }

        let mut cur = ArgCursor::new(&[]);
        assert_eq!(
            required_value(&mut cur, "--cwd", "--cwd"),
            Err("--cwd requires a value".to_owned())
        );
    }

    #[test]
    fn case_command_help_skips_the_handler() {
        for input in [&["-h"][..], &["--json", "--help"][..]] {
            let args: Vec<_> = input.iter().map(|arg| (*arg).to_owned()).collect();
            let status = case_command_output(&args, "Usage: example", |_| {
                Err("help unexpectedly ran the handler".to_owned())
            });
            assert_eq!(status, 0);
        }
    }

    #[test]
    fn case_command_output_preserves_handler_status_and_maps_errors() {
        for args in [Vec::new(), vec!["--json".to_owned()]] {
            let success = case_command_output(&args, "Usage: example", |received| {
                assert_eq!(received, args);
                Ok((JsonValue::Null, "example result".to_owned(), 7))
            });
            assert_eq!(success, 7);
            let error =
                case_command_output(&args, "Usage: example", |_| Err("example error".to_owned()));
            assert_eq!(error, 2);
        }
    }

    #[test]
    fn arg_cursor_handles_split_and_equals_flags() {
        let args = vec![
            "--cwd".to_owned(),
            "/tmp/a".to_owned(),
            "--skip=fmt,clippy".to_owned(),
            "--receipt".to_owned(),
            "--strict".to_owned(),
        ];
        let mut cur = ArgCursor::new(&args);
        let mut cwd = None;
        let mut skip = Vec::new();
        let mut receipt = None;
        let mut strict = false;
        while let Some(arg) = cur.next_arg() {
            if let Some(v) = cur.match_value(arg, "--cwd") {
                cwd = Some(v.to_owned());
            } else if let Some(v) = cur.match_value(arg, "--skip") {
                push_csv(&mut skip, v);
            } else if arg == "--receipt" {
                receipt = Some(cur.take_optional_positional().unwrap_or("default"));
            } else if arg == "--strict" {
                strict = true;
            }
        }
        assert_eq!(cwd.as_deref(), Some("/tmp/a"));
        assert_eq!(skip, vec!["fmt", "clippy"]);
        assert_eq!(receipt, Some("default"));
        assert!(strict);
    }
}
