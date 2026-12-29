//! Request one pinned object at a time. Paths never enter the Git protocol.

use super::batch_proto::{finish, read_response};
use super::{BinaryPath, BlobInspection, Change, git_cmd};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Stdio};

pub(super) fn inspect_staged_paths(
    repo_dir: Option<&Path>,
    paths: &[BinaryPath],
    mut visit: impl FnMut(&str, BlobInspection) -> Result<(), String>,
) -> Result<(), String> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut child = git_cmd(repo_dir)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // A filled diagnostic pipe must never block a response.
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to run git cat-file --batch: {e}"))?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        kill_and_reap(&mut child);
        return Err("git cat-file --batch pipes unavailable".into());
    };
    let reader = BufReader::with_capacity(64 * 1024, stdout);
    if let Err(error) = exchange(paths, stdin, reader, &mut visit) {
        kill_and_reap(&mut child);
        return Err(error);
    }
    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for git cat-file: {e}"))?;
    if !status.success() {
        return Err("git cat-file --batch failed".into());
    }
    Ok(())
}

fn exchange(
    paths: &[BinaryPath],
    mut writer: impl Write,
    mut reader: impl BufRead,
    mut visit: impl FnMut(&str, BlobInspection) -> Result<(), String>,
) -> Result<(), String> {
    for entry in paths {
        let item = match &entry.change {
            Change::Deleted => BlobInspection::GenuineBinary,
            Change::Present(oid) => {
                writeln!(writer, "{oid}")
                    .and_then(|()| writer.flush())
                    .map_err(|e| format!("failed to request staged blob: {e}"))?;
                read_response(&mut reader, oid, &entry.path)?
            }
        };
        visit(&entry.path, item)?;
    }
    // Signal EOF before checking that Git has no unrequested replies.
    drop(writer);
    finish(reader)
}

fn kill_and_reap(child: &mut Child) {
    let _killed = child.kill();
    let _reaped = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn delivers_in_order_and_stops_before_requesting_another_file() {
        let paths = ["a", "b", "c"].map(|name| BinaryPath {
            path: name.to_owned(),
            change: Change::Present("a".repeat(40)),
        });
        let header = "a".repeat(40);
        let data = format!("{header} blob 1\nA\n{header} blob 1\nB\n");
        let mut sent = Vec::new();
        let mut values = Vec::new();
        let result = exchange(&paths, &mut sent, Cursor::new(data), |path, item| {
            if let BlobInspection::DisguisedText(bytes) = item {
                values.push((path.to_owned(), bytes));
            }
            if path == "b" {
                return Err("stop here".into());
            }
            Ok(())
        });
        assert_eq!(result, Err("stop here".to_owned()));
        assert_eq!(values, [("a".into(), vec![b'A']), ("b".into(), vec![b'B'])]);
        assert_eq!(sent, format!("{header}\n{header}\n").as_bytes());
    }

    #[test]
    fn never_delivers_a_partial_file_or_accepts_trailing_output() {
        let header = "b".repeat(40);
        for (body, delivered) in [("abc", 0), ("abc\nextra\n", 1)] {
            let data = format!("{header} blob 3\n{body}");
            let mut seen = 0;
            let result = exchange(
                &[BinaryPath {
                    path: "x".into(),
                    change: Change::Present(header.to_owned()),
                }],
                Vec::new(),
                Cursor::new(data),
                |_, _| {
                    seen += 1;
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(seen, delivered);
        }
    }

    #[test]
    fn missing_is_not_a_deletion_in_single_or_multi_file_checks() {
        let oid = "c".repeat(40);
        for deleted_first in [false, true] {
            let mut paths = Vec::new();
            if deleted_first {
                paths.push(BinaryPath {
                    path: "gone".into(),
                    change: Change::Deleted,
                });
            }
            paths.push(BinaryPath {
                path: "present".into(),
                change: Change::Present(oid.clone()),
            });
            let mut seen = Vec::new();
            let result = exchange(
                &paths,
                Vec::new(),
                Cursor::new(format!("{oid} missing\n")),
                |name, _| {
                    seen.push(name.to_owned());
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(seen.len(), usize::from(deleted_first));
            assert!(seen.iter().all(|name| name == "gone"));
        }
    }
}
