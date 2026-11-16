//! Bounded reads, and the excerpts of them that reach a log line:
//! what an answer from a url, the Kubernetes API or a container
//! engine, or a file someone else may write (a hook's `file:`
//! value, a pidfile, a token), can make Periphery read, and how
//! much of it is shown. One copy of each, so the properties that
//! matter (a bound on what is read, never blocking on a FIFO,
//! escaping what is logged) cannot drift between the callers; each
//! caller keeps its own limits.

use std::{io::Read as _, path::Path};

use anyhow::anyhow;
use cicada_client::reqwest;

/// The start of `response`'s body, at most `limit` bytes of it, as
/// text (invalid UTF-8 replaced). Empty when it cannot be read. A
/// url answering with something large is never read into memory
/// whole.
pub async fn body_start(
  mut response: reqwest::Response,
  limit: usize,
) -> String {
  let mut body = Vec::new();
  while body.len() < limit {
    match response.chunk().await {
      Ok(Some(chunk)) => {
        let room = limit - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
      }
      Ok(None) | Err(_) => break,
    }
  }
  String::from_utf8_lossy(&body).into_owned()
}

/// `text` trimmed, then cut to at most `max` bytes on a character
/// boundary, and whether anything was cut.
pub fn prefix(text: &str, max: usize) -> (&str, bool) {
  let text = text.trim();
  let mut end = text.len().min(max);
  while !text.is_char_boundary(end) {
    end -= 1;
  }
  (&text[..end], end < text.len())
}

/// The start of an answer for one log line (or a hook run's
/// report sent to Core): its [prefix] of at most `max` bytes,
/// escaped as `{:?}` writes it (quotes, control characters: no
/// forged log lines), `…` marking a cut.
pub fn excerpt(text: &str, max: usize) -> String {
  let (start, cut) = prefix(text, max);
  if cut {
    format!("{start:?}…")
  } else {
    format!("{start:?}")
  }
}

/// The contents of the regular file at `path`, at most `limit`
/// bytes, with its metadata (the owner of a pidfile matters). The
/// file may be written by someone else: anything but a regular
/// file is refused, the open never waits (a FIFO swapped in would
/// block a blocking-pool thread for good), and a symlink at the
/// last component is followed only with `follow_symlink` (an
/// operator's path may go through one, a Kubernetes token does; a
/// path an application's user controls must not). Over the limit
/// is an error, at most `limit + 1` bytes read to tell.
pub fn read_regular_file(
  path: &Path,
  limit: usize,
  follow_symlink: bool,
) -> anyhow::Result<(Vec<u8>, std::fs::Metadata)> {
  use std::os::unix::fs::OpenOptionsExt as _;
  let mut flags = libc::O_NONBLOCK;
  if !follow_symlink {
    flags |= libc::O_NOFOLLOW;
  }
  let file = std::fs::OpenOptions::new()
    .read(true)
    .custom_flags(flags)
    .open(path)?;
  let metadata = file.metadata()?;
  if !metadata.is_file() {
    return Err(anyhow!("not a regular file"));
  }
  let mut contents =
    Vec::with_capacity((metadata.len() as usize).min(limit));
  file.take(limit as u64 + 1).read_to_end(&mut contents)?;
  if contents.len() > limit {
    return Err(anyhow!("larger than {limit} bytes"));
  }
  Ok((contents, metadata))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn prefixes_cut_on_character_boundaries() {
    assert_eq!(prefix("  hi\n", 10), ("hi", false));
    assert_eq!(prefix("abc", 2), ("ab", true));
    // 'é' is two bytes: never cut in half.
    assert_eq!(prefix("éé", 3), ("é", true));
    assert_eq!(excerpt("a\u{0}b", 10), "\"a\\0b\"");
    assert_eq!(excerpt("abc\n", 2), "\"ab\"…");
  }

  /// Only a regular file is read, never waiting, at most the
  /// limit; a symlink only when the caller follows one.
  #[test]
  fn reads_small_regular_files_only() {
    let dir = crate::tests::util::temp_root("bounded-read");
    let file = dir.join("file");
    std::fs::write(&file, "1234").unwrap();
    assert_eq!(
      read_regular_file(&file, 4, false).unwrap().0,
      b"1234"
    );
    let err = read_regular_file(&file, 3, false).unwrap_err();
    assert!(err.to_string().contains("larger than 3"), "{err}");

    let link = dir.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(read_regular_file(&link, 4, true).unwrap().0, b"1234");
    assert!(read_regular_file(&link, 4, false).is_err());

    assert!(read_regular_file(&dir, 4, true).is_err());
    let fifo = dir.join("fifo");
    let path =
      std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
        .unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
      tx.send(read_regular_file(&fifo, 4, true).is_err()).unwrap()
    });
    assert!(
      rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("reading a FIFO blocked")
    );
    std::fs::remove_dir_all(&dir).unwrap();
  }
}
