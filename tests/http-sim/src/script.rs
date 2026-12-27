use crate::End;
use futures_util::{AsyncRead, AsyncWrite};
use std::{collections::VecDeque, fmt, future::poll_fn, pin::Pin, task::Poll};

/// Trigger rule for an exchange's final answer.
enum AnswerTrigger {
  /// Queue the answer once the whole request (head and body) has arrived.
  Whole(Vec<u8>),
  /// Queue the answer as soon as `bytes_in` bytes of this request have arrived.
  After { bytes_in: u64, bytes: Vec<u8> },
}

/// Scripted responses for one incoming HTTP/1.1 request.
struct ExchangePlan {
  interims: Vec<(u64, Vec<u8>, bool)>,
  answer: Option<AnswerTrigger>,
  answered: bool,
}

/// A server by hand, without any HTTP code from the workspace.
///
/// Reads HTTP/1.1 requests off an [`End`] (heads, counted bodies, and chunked
/// bodies with trailers) and writes answers from its scripted list while
/// concurrently reading and writing so full-duplex exchanges never deadlock.
pub struct Script {
  end: End,
  exchanges: Vec<ExchangePlan>,
  pending_interims: Vec<(u64, Vec<u8>, bool)>,
  then_close: bool,
}

impl fmt::Debug for Script {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Script")
      .field("exchanges", &self.exchanges.len())
      .field("pending_interims", &self.pending_interims.len())
      .field("then_close", &self.then_close)
      .finish()
  }
}

impl Script {
  /// Starts a script reading from and writing to `end`.
  pub fn new(end: End) -> Self {
    Self {
      end,
      exchanges: Vec::new(),
      pending_interims: Vec::new(),
      then_close: false,
    }
  }

  /// Sends `bytes` once the next request has arrived whole (head and body).
  #[must_use]
  pub fn answer(mut self, bytes: impl Into<Vec<u8>>) -> Self {
    let interims = std::mem::take(&mut self.pending_interims);
    self.exchanges.push(ExchangePlan {
      interims,
      answer: Some(AnswerTrigger::Whole(bytes.into())),
      answered: false,
    });
    self
  }

  /// Sends `bytes` once `bytes_in` bytes of the next request (its head included)
  /// have arrived.
  #[must_use]
  pub fn answer_after(mut self, bytes_in: u64, bytes: impl Into<Vec<u8>>) -> Self {
    let interims = std::mem::take(&mut self.pending_interims);
    self.exchanges.push(ExchangePlan {
      interims,
      answer: Some(AnswerTrigger::After {
        bytes_in,
        bytes: bytes.into(),
      }),
      answered: false,
    });
    self
  }

  /// Sends an interim response once `bytes_in` bytes of the next request have
  /// arrived; the request still receives its answer afterwards.
  #[must_use]
  pub fn interim_after(mut self, bytes_in: u64, bytes: impl Into<Vec<u8>>) -> Self {
    self.pending_interims.push((bytes_in, bytes.into(), false));
    self
  }

  /// Closes the server's write side behind the last answer. Without this, the
  /// script keeps reading until the peer closes.
  #[must_use]
  pub fn then_close(mut self) -> Self {
    self.then_close = true;
    self
  }

  /// Drives the scripted peer to completion and returns every request received.
  pub async fn run(mut self) -> Vec<Vec<u8>> {
    if !self.pending_interims.is_empty() {
      let interims = std::mem::take(&mut self.pending_interims);
      self.exchanges.push(ExchangePlan {
        interims,
        answer: None,
        answered: false,
      });
    }

    let mut end = self.end;
    let mut exchanges = self.exchanges;
    let then_close = self.then_close;

    let mut requests: Vec<Vec<u8>> = Vec::new();
    let mut rx_buf: Vec<u8> = Vec::new();
    let mut pending_out: VecDeque<u8> = VecDeque::new();
    let mut idx: usize = 0;
    let mut read_done = false;
    let mut write_failed = false;
    let mut scratch = [0u8; 16 * 1024];

    // Trigger any 0-byte rules on exchange 0 immediately.
    trigger_threshold_rules(&mut exchanges, idx, rx_buf.len() as u64, &mut pending_out);

    poll_fn(|cx| {
      loop {
        let mut progressed = false;

        // 1. Write any queued answer bytes.
        if !write_failed && !pending_out.is_empty() {
          let (front, _) = pending_out.as_slices();
          if !front.is_empty() {
            match Pin::new(&mut end).poll_write(cx, front) {
              Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                write_failed = true;
                pending_out.clear();
                progressed = true;
              }
              Poll::Ready(Ok(n)) => {
                pending_out.drain(..n);
                progressed = true;
              }
              Poll::Pending => {}
            }
          }
        }

        // 2. Check whether `then_close` should now close the server end.
        let all_answers_triggered = idx >= exchanges.len()
          || (idx + 1 == exchanges.len()
            && exchanges[idx].answered
            && matches!(exchanges[idx].answer, Some(AnswerTrigger::After { .. })));

        if then_close && all_answers_triggered && (pending_out.is_empty() || write_failed) {
          if write_failed {
            return Poll::Ready(());
          }
          match Pin::new(&mut end).poll_close(cx) {
            Poll::Ready(_) => return Poll::Ready(()),
            Poll::Pending => return Poll::Pending,
          }
        }

        // 3. Read incoming request bytes while peer has not ended.
        if !read_done {
          match Pin::new(&mut end).poll_read(cx, &mut scratch) {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
              read_done = true;
              progressed = true;
            }
            Poll::Ready(Ok(n)) => {
              rx_buf.extend_from_slice(&scratch[..n]);
              progressed = true;

              loop {
                trigger_threshold_rules(&mut exchanges, idx, rx_buf.len() as u64, &mut pending_out);

                let Some(req_len) = complete_request_len(&rx_buf) else {
                  break;
                };
                let rest = rx_buf.split_off(req_len);
                let req = std::mem::replace(&mut rx_buf, rest);
                requests.push(req);

                if let Some(plan) = exchanges.get_mut(idx)
                  && !plan.answered
                  && let Some(AnswerTrigger::Whole(bytes)) = &plan.answer
                {
                  pending_out.extend(bytes.iter().copied());
                  plan.answered = true;
                }
                idx += 1;

                if !rx_buf.is_empty() {
                  trigger_threshold_rules(
                    &mut exchanges,
                    idx,
                    rx_buf.len() as u64,
                    &mut pending_out,
                  );
                } else {
                  break;
                }
              }
            }
            Poll::Pending => {}
          }
        }

        if read_done && (pending_out.is_empty() || write_failed) {
          return Poll::Ready(());
        }

        if !progressed {
          return Poll::Pending;
        }
      }
    })
    .await;

    if !rx_buf.is_empty() {
      requests.push(rx_buf);
    }
    requests
  }
}

fn trigger_threshold_rules(
  exchanges: &mut [ExchangePlan],
  idx: usize,
  bytes_in: u64,
  pending_out: &mut VecDeque<u8>,
) {
  let Some(plan) = exchanges.get_mut(idx) else {
    return;
  };
  for (at, bytes, sent) in &mut plan.interims {
    if !*sent && bytes_in >= *at {
      pending_out.extend(bytes.iter().copied());
      *sent = true;
    }
  }
  if !plan.answered
    && let Some(AnswerTrigger::After {
      bytes_in: at,
      bytes,
    }) = &plan.answer
    && bytes_in >= *at
  {
    pending_out.extend(bytes.iter().copied());
    plan.answered = true;
  }
}

/// Minimal standalone HTTP/1.1 request boundary finder (head + counted/chunked body).
fn complete_request_len(buf: &[u8]) -> Option<usize> {
  let head_end = find_subslice(buf, b"\r\n\r\n")? + 4;
  let head = &buf[..head_end];

  let mut chunked = false;
  let mut content_length: Option<usize> = None;

  // Skip request line.
  let first_crlf = find_subslice(head, b"\r\n")?;
  let mut pos = first_crlf + 2;
  while pos + 2 <= head.len() {
    let line_rel = find_subslice(&head[pos..], b"\r\n")?;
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

  if chunked {
    parse_chunked_end(buf, head_end)
  } else if let Some(cl) = content_length {
    let total = head_end.checked_add(cl)?;
    (buf.len() >= total).then_some(total)
  } else {
    Some(head_end)
  }
}

fn parse_chunked_end(buf: &[u8], mut pos: usize) -> Option<usize> {
  loop {
    let line_end = find_subslice(&buf[pos..], b"\r\n")?;
    let size_line = &buf[pos..pos + line_end];
    pos += line_end + 2;
    let size_part = match size_line.iter().position(|&b| b == b';') {
      Some(semi) => &size_line[..semi],
      None => size_line,
    };
    let size_str = std::str::from_utf8(trim_ows(size_part)).ok()?;
    let chunk_len = usize::from_str_radix(size_str, 16).ok()?;
    if chunk_len == 0 {
      // Trailer section ends with an empty line.
      loop {
        let trailer_end = find_subslice(&buf[pos..], b"\r\n")?;
        pos += trailer_end + 2;
        if trailer_end == 0 {
          return Some(pos);
        }
      }
    }
    pos = pos.checked_add(chunk_len)?.checked_add(2)?;
    if buf.len() < pos {
      return None;
    }
  }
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
