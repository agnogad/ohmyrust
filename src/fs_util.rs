use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct CommandResult {
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
}

pub fn resolve_cwd(raw: Option<&Path>) -> PathBuf {
    let base = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match raw {
        Some(p) => normalize_path(&base.join(p)),
        None => normalize_path(&base),
    }
}

pub fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    let _ = out.pop();
                }
                Some(Component::RootDir) => {}
                Some(Component::Prefix(_))
                | None
                | Some(Component::ParentDir | Component::CurDir) => out.push(comp),
            },
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

pub fn atomic_write(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Refusing to overwrite symlink {}", path.display()),
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{nanos}.{seq}",
        std::process::id()
    ));
    fs::write(&tmp_path, content)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        drop(fs::remove_file(&tmp_path));
        return Err(err);
    }
    Ok(())
}

pub fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(root_meta) = fs::symlink_metadata(dir) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return 0;
    }
    let mut total: u64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub fn iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Civil date from unix timestamp (Howard Hinnant's algorithm).
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn probe_command(cmd: &str, args: &[&str]) -> Option<String> {
    let res = run_command_with_timeout(cmd, args, None, Duration::from_secs(4));
    match res {
        Ok(r) if r.exit_code == 0 => {
            let line = r
                .stdout
                .lines()
                .map(str::trim)
                .find(|s| !s.is_empty())
                .or_else(|| r.stderr.lines().map(str::trim).find(|s| !s.is_empty()))
                .unwrap_or("installed");
            Some(line.to_owned())
        }
        _ => None,
    }
}

fn read_pipe_bounded(pipe_opt: Option<impl Read>, max_bytes: usize) -> String {
    let Some(mut pipe) = pipe_opt else {
        return String::new();
    };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let take = n.min(max_bytes - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

pub fn run_command_with_timeout(
    cmd: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
) -> std::io::Result<CommandResult> {
    const MAX_PIPE_BYTES: usize = 8 * 1024 * 1024;
    let start = Instant::now();
    let mut command = Command::new(cmd);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }

    let mut child = command.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || read_pipe_bounded(stdout_pipe, MAX_PIPE_BYTES));
    let stderr_handle = thread::spawn(move || read_pipe_bounded(stderr_pipe, MAX_PIPE_BYTES));

    let mut timed_out = false;
    let status = loop {
        let wait_res = match child.try_wait() {
            Ok(res) => res,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };
        match wait_res {
            Some(st) => break Some(st),
            None => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    };

    let (stdout, stderr) = if timed_out {
        // Avoid hanging forever if a grandchild holds stdout/stderr open.
        let deadline = Instant::now() + Duration::from_millis(250);
        while (!stdout_handle.is_finished() || !stderr_handle.is_finished())
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        let out = if stdout_handle.is_finished() {
            stdout_handle.join().unwrap_or_default()
        } else {
            String::new()
        };
        let err = if stderr_handle.is_finished() {
            stderr_handle.join().unwrap_or_default()
        } else {
            String::new()
        };
        (out, err)
    } else {
        (
            stdout_handle.join().unwrap_or_default(),
            stderr_handle.join().unwrap_or_default(),
        )
    };
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let exit_code = status.and_then(|s| s.code()).unwrap_or(1);

    Ok(CommandResult {
        exit_code,
        timed_out,
        duration_ms,
        stdout,
        stderr,
    })
}

pub fn tail_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_owned();
    }
    trimmed
        .chars()
        .skip(count.saturating_sub(max_chars))
        .collect()
}

pub fn head_chars(s: &str, max_chars: usize) -> String {
    s.trim().chars().take(max_chars).collect()
}

/// Strips ANSI CSI/OSC escapes, carriage returns, and Unicode bidi/format spoofing controls.
pub fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' || (c == '\x1b' && chars.peek() == Some(&'\\')) {
                            if c == '\x1b' {
                                chars.next();
                            }
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\r' {
            out.push(' ');
            continue;
        }
        if matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        ) {
            continue;
        }
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Writes a single line to stdout, returning `false` on `BrokenPipe` instead of panicking.
pub fn write_stdout_line(line: &str) -> bool {
    use std::io::{ErrorKind, Write as _};
    let mut out = std::io::stdout().lock();
    match writeln!(out, "{line}") {
        Ok(()) => true,
        Err(err) if err.kind() == ErrorKind::BrokenPipe => false,
        Err(err) => {
            drop(writeln!(
                std::io::stderr().lock(),
                "ohmyrust: stdout write error: {err}"
            ));
            false
        }
    }
}

pub fn has_gitignore_entry(content: &str, entry: &str) -> bool {
    let bare = entry.trim_end_matches('/');
    content.lines().any(|line| {
        let t = line.trim();
        t == entry || t == bare
    })
}

pub fn ensure_gitignore_entry(cwd: &Path, entry: &str) -> std::io::Result<bool> {
    let gitignore_path = cwd.join(".gitignore");
    if gitignore_path.exists() {
        let content = fs::read_to_string(&gitignore_path)?;
        if has_gitignore_entry(&content, entry) {
            return Ok(false);
        }
        let mut updated = content;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(entry);
        updated.push('\n');
        atomic_write(&gitignore_path, updated.as_bytes())?;
        Ok(true)
    } else {
        atomic_write(&gitignore_path, format!("{entry}\n").as_bytes())?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_path_removes_dot_and_resolves_parents() {
        for (input, expected) in [
            ("", "."),
            ("./dir/..", "."),
            ("a/../..", ".."),
            ("../one/../two/.", "../two"),
            ("a//b/../c/", "a/c"),
        ] {
            assert_eq!(normalize_path(Path::new(input)), PathBuf::from(expected));
        }
    }

    #[cfg(unix)]
    #[test]
    fn normalize_path_keeps_the_root_when_parents_exhaust_components() {
        assert_eq!(normalize_path(Path::new("/a/../..")), PathBuf::from("/"));
    }

    #[cfg(windows)]
    #[test]
    fn normalize_path_distinguishes_drive_relative_and_rooted_paths() {
        for (input, expected) in [
            (r"C:a\..", r"C:"),
            (r"C:a\..\..\logs", r"C:..\logs"),
            (r"C:\a\..\..\logs", r"C:\logs"),
        ] {
            assert_eq!(normalize_path(Path::new(input)), PathBuf::from(expected));
        }
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_concurrent_replacements_leave_one_complete_payload() {
        use std::sync::Barrier;

        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                drop(fs::remove_dir_all(&self.0));
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ohmyrust-atomic-write-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let dir = TempDir(dir);
        let path = dir.0.join("output");
        let payloads: Vec<_> = (0_u8..8).map(|byte| vec![byte; 16 * 1024]).collect();
        let barrier = Barrier::new(payloads.len());

        thread::scope(|scope| {
            let writers: Vec<_> = payloads
                .iter()
                .map(|payload| {
                    let path = &path;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        atomic_write(path, payload)
                    })
                })
                .collect();
            for writer in writers {
                writer.join().unwrap().unwrap();
            }
        });

        assert!(payloads.contains(&fs::read(&path).unwrap()));
        let entries = fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, [path.file_name().unwrap()]);
    }

    #[test]
    fn sanitize_strips_ansi_and_bidi() {
        let raw = "\x1b[31mwarn\x1b[0m\x1b]0;title\x07\u{202E}txt\r";
        assert_eq!(sanitize_terminal_text(raw), "warntxt ");
    }

    #[test]
    fn read_pipe_bounded_drains_beyond_cap() {
        let data = vec![b'x'; 20_000];
        let out = read_pipe_bounded(Some(std::io::Cursor::new(data)), 128);
        assert_eq!(out.len(), 128);
    }
}
