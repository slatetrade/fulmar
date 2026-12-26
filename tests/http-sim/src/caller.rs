use crate::End;
use futures_util::{AsyncReadExt, AsyncWriteExt};
use std::{fmt, io};

/// How a simulated peer observed the server close the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ending {
  /// Clean EOF (`Ok(0)`).
  Fin,
  /// Transport reset or I/O error.
  Reset,
}

/// One parsed HTTP/1.1 response received by [`Caller`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
  status: u16,
  head: Vec<u8>,
  body: Vec<u8>,
  trailers: Vec<u8>,
}

impl Answer {
  /// The 3-digit HTTP status code.
  pub const fn status(&self) -> u16 {
    self.status
  }

  /// The raw response head bytes as received on the wire (including `\r\n\r\n`).
  pub fn head(&self) -> &[u8] {
    &self.head
  }

  /// The decoded response body payload.
  pub fn body(&self) -> &[u8] {
    &self.body
  }

  /// The raw trailer field lines behind a chunked body, empty if none.
  pub fn trailers(&self) -> &[u8] {
    &self.trailers
  }
}

/// A standalone HTTP/1.1 client by hand, without any HTTP code from the workspace.
///
/// Sends raw request bytes over an [`End`], reads and decodes HTTP/1.1
/// responses (counted, chunked with trailers, close-delimited, interim, and
/// bodiless), and reports whether the server ended with a clean FIN or a reset.
pub struct Caller {
  end: End,
  rx: Vec<u8>,
  eof: bool,
  reset: bool,
}

impl fmt::Debug for Caller {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Caller")
      .field("buffered", &self.rx.len())
      .field("eof", &self.eof)
      .field("reset", &self.reset)
      .finish_non_exhaustive()
  }
}

impl Caller {
  /// Wraps `end` in a standalone HTTP/1.1 client harness.
  pub fn new(end: End) -> Self {
    Self {
      end,
      rx: Vec::new(),
      eof: false,
      reset: false,
    }
  }

  /// Writes all of `bytes` to the underlying simulated link and flushes.
  pub async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
    if let Err(err) = self.end.write_all(bytes).await {
      if err.kind() == io::ErrorKind::ConnectionReset {
        self.reset = true;
      }
      return Err(err);
    }
    if let Err(err) = self.end.flush().await {
      if err.kind() == io::ErrorKind::ConnectionReset {
        self.reset = true;
      }
      return Err(err);
    }
    Ok(())
  }

  /// Shuts down the client's write side (sending FIN).
  pub async fn finish(&mut self) -> io::Result<()> {
    if let Err(err) = self.end.close().await {
      if err.kind() == io::ErrorKind::ConnectionReset {
        self.reset = true;
      }
      return Err(err);
    }
    Ok(())
  }

  /// Borrows the underlying [`End`] directly (for byte-at-a-time pacing tests).
  pub fn end_mut(&mut self) -> &mut End {
    &mut self.end
  }

  /// Unwraps the underlying [`End`] and any unread buffered bytes (for upgraded streams).
  pub fn into_parts(self) -> (End, Vec<u8>) {
    (self.end, self.rx)
  }

  /// Reads the next complete HTTP/1.1 response, or `None` if the peer closes
  /// or resets before a whole response arrives.
  ///
  /// Pass `to_head = true` when the request was `HEAD` so no body is expected.
  pub async fn answer(&mut self, to_head: bool) -> Option<Answer> {
    let head_end = loop {
      if let Some(pos) = find_subslice(&self.rx, b"\r\n\r\n") {
        break pos + 4;
      }
      if !self.read_more().await {
        return None;
      }
    };

    let head: Vec<u8> = self.rx.drain(..head_end).collect();
    let status = parse_status(&head)?;
    let (chunked, content_length) = parse_framing(&head);

    if to_head || (100..200).contains(&status) || status == 204 || status == 304 {
      return Some(Answer {
        status,
        head,
        body: Vec::new(),
        trailers: Vec::new(),
      });
    }

    if chunked {
      let mut body = Vec::new();
      let mut trailers = Vec::new();
      loop {
        let line_end = loop {
          if let Some(pos) = find_subslice(&self.rx, b"\r\n") {
            break pos;
          }
          if !self.read_more().await {
            return None;
          }
        };
        let line: Vec<u8> = self.rx.drain(..line_end + 2).collect();
        let size_line = &line[..line_end];
        let size_part = match size_line.iter().position(|&b| b == b';') {
          Some(semi) => &size_line[..semi],
          None => size_line,
        };
        let size_str = std::str::from_utf8(trim_ows(size_part)).ok()?;
        let chunk_len = usize::from_str_radix(size_str, 16).ok()?;

        if chunk_len == 0 {
          loop {
            let tr_end = loop {
              if let Some(pos) = find_subslice(&self.rx, b"\r\n") {
                break pos;
              }
              if !self.read_more().await {
                return None;
              }
            };
            let tr_line: Vec<u8> = self.rx.drain(..tr_end + 2).collect();
            if tr_end == 0 {
              return Some(Answer {
                status,
                head,
                body,
                trailers,
              });
            }
            trailers.extend_from_slice(&tr_line);
          }
        }

        let need = chunk_len.checked_add(2)?;
        while self.rx.len() < need {
          if !self.read_more().await {
            return None;
          }
        }
        body.extend_from_slice(&self.rx[..chunk_len]);
        if &self.rx[chunk_len..need] != b"\r\n" {
          return None;
        }
        self.rx.drain(..need);
      }
    }

    if let Some(cl) = content_length {
      while self.rx.len() < cl {
        if !self.read_more().await {
          return None;
        }
      }
      let body: Vec<u8> = self.rx.drain(..cl).collect();
      return Some(Answer {
        status,
        head,
        body,
        trailers: Vec::new(),
      });
    }

    // Close-delimited response body: read until FIN.
    loop {
      if !self.read_more().await {
        if self.reset {
          return None;
        }
        let body = std::mem::take(&mut self.rx);
        return Some(Answer {
          status,
          head,
          body,
          trailers: Vec::new(),
        });
      }
    }
  }

  /// Waits until the server ends the connection and reports [`Ending::Fin`] or
  /// [`Ending::Reset`].
  pub async fn end(mut self) -> Ending {
    if self.reset {
      return Ending::Reset;
    }
    if self.eof {
      return Ending::Fin;
    }
    let mut buf = [0u8; 4096];
    loop {
      match self.end.read(&mut buf).await {
        Ok(0) => {
          self.eof = true;
          return Ending::Fin;
        }
        Ok(_) => {}
        Err(_) => {
          self.reset = true;
          self.eof = true;
          return Ending::Reset;
        }
      }
    }
  }

  async fn read_more(&mut self) -> bool {
    if self.eof || self.reset {
      return false;
    }
    let mut buf = [0u8; 16 * 1024];
    match self.end.read(&mut buf).await {
      Ok(0) => {
        self.eof = true;
        false
      }
      Ok(n) => {
        self.rx.extend_from_slice(&buf[..n]);
        true
      }
      Err(_) => {
        self.reset = true;
        self.eof = true;
        false
      }
    }
  }
}

fn parse_status(head: &[u8]) -> Option<u16> {
  let first_end = find_subslice(head, b"\r\n")?;
  let line = &head[..first_end];
  let sp1 = line.iter().position(|&b| b == b' ')?;
  let rest = &line[sp1 + 1..];
  if rest.len() < 3 {
    return None;
  }
  std::str::from_utf8(&rest[..3]).ok()?.parse().ok()
}

fn parse_framing(head: &[u8]) -> (bool, Option<usize>) {
  let mut chunked = false;
  let mut content_length = None;
  let Some(first_crlf) = find_subslice(head, b"\r\n") else {
    return (false, None);
  };
  let mut pos = first_crlf + 2;
  while pos + 2 <= head.len() {
    let Some(line_rel) = find_subslice(&head[pos..], b"\r\n") else {
      break;
    };
    let line = &head[pos..pos + line_rel];
    pos += line_rel + 2;
    if line.is_empty() {
      break;
    }
    if let Some(colon) = line.iter().position(|&b| b == b':') {
      let name = &line[..colon];
      let val = trim_ows(&line[colon + 1..]);
      if name.eq_ignore_ascii_case(b"transfer-encoding") {
        if contains_ascii_ignore_case(val, b"chunked") {
          chunked = true;
        }
      } else if name.eq_ignore_ascii_case(b"content-length")
        && let Ok(s) = std::str::from_utf8(val)
        && let Ok(n) = s.parse::<usize>()
      {
        content_length = Some(n);
      }
    }
  }
  (chunked, content_length)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
  haystack
    .windows(needle.len())
    .position(|window| window == needle)
}

fn trim_ows(mut slice: &[u8]) -> &[u8] {
  while let Some(&first) = slice.first() {
    if first == b' ' || first == b'\t' {
      slice = &slice[1..];
    } else {
      break;
    }
  }
  while let Some(&last) = slice.last() {
    if last == b' ' || last == b'\t' {
      slice = &slice[..slice.len() - 1];
    } else {
      break;
    }
  }
  slice
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
  haystack
    .windows(needle.len())
    .any(|window| window.eq_ignore_ascii_case(needle))
}
