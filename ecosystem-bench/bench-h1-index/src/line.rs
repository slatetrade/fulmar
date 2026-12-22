//! The start line, and the checks that main makes on a head whose lines are all well formed.

use memspan::Scanner;

use crate::{
  masks::{self, ORIGIN, REG_NAME},
  variant::Variant,
};

const SP_HTTP_1: u64 = u64::from_le_bytes(*b" HTTP/1.");
const HTTP_1_0: u64 = u64::from_le_bytes(*b"HTTP/1.0");

/// The method is `data[..method_len]`, and the target follows one byte behind it.
pub(crate) struct RequestLine {
  pub(crate) method_len: usize,
  pub(crate) target_len: usize,
  pub(crate) minor: u8,
}

/// Pair 0 of a request. `delimiter` is the first byte that is not a `tchar`, and `end` is the CR.
/// Only a path is accepted as the target, and only HTTP/1.1 and HTTP/1.0 as the version.
#[inline(always)]
pub(crate) fn request_line<S: Scanner, V: Variant>(
  scan: S,
  data: &[u8],
  delimiter: usize,
  end: usize,
) -> Option<RequestLine> {
  let version_at = end.checked_sub(9)?;
  if delimiter == 0 || version_at <= delimiter {
    return None;
  }
  let [version @ .., minor] = data.get(version_at..)?.first_chunk::<9>()?;
  let minor = digit(*minor);
  if u64::from_le_bytes(*version) != SP_HTTP_1 || minor > 1 {
    return None;
  }
  let target_at = delimiter + 1;
  if data.get(delimiter..)?.first_chunk() != Some(b" /") {
    return None;
  }
  // Main refuses CONNECT with a path. It is the one method with a rule of its own.
  if delimiter == 7 && data.first_chunk() == Some(b"CONNECT") {
    return None;
  }
  let tail_at = target_at + 1;
  let tail_len = version_at - tail_at;
  if masks::run::<S, V>(scan, &ORIGIN, data, tail_at, tail_len) != tail_len
    && !is_origin_form(data.get(target_at..version_at)?)
  {
    return None;
  }
  Some(RequestLine {
    method_len: delimiter,
    target_len: version_at - target_at,
    minor,
  })
}

/// The class mask leaves only a `%` open.
#[inline(never)]
fn is_origin_form(target: &[u8]) -> bool {
  core::str::from_utf8(target).is_ok_and(|s| uri_proto::validate::origin_form(s).is_ok())
}

/// The reason is `data[13..13 + reason_len]`.
pub(crate) struct StatusLine {
  pub(crate) code: u16,
  pub(crate) reason_len: usize,
  pub(crate) minor: u8,
}

/// Where a status line's reason begins: `HTTP/1.1 200 `.
pub(crate) const REASON_AT: usize = 13;

/// Pair 0 of a response. The reason needs no test: every byte in front of the CR is in `P`.
#[inline(always)]
pub(crate) fn status_line(data: &[u8], end: usize) -> Option<StatusLine> {
  let reason_len = end.checked_sub(REASON_AT)?;
  let &[version @ .., before, a, b, c, behind] = data.first_chunk::<REASON_AT>()?;
  // Only the last of the eight bytes may differ from `HTTP/1.0`, and by no more than one.
  let above = u64::from_le_bytes(version).wrapping_sub(HTTP_1_0);
  let (a, b, c) = (digit(a), digit(b), digit(c));
  if above & !(1 << 56) != 0 || (before != b' ') | (behind != b' ') | (a > 9) | (b > 9) | (c > 9) {
    return None;
  }
  let code = 100 * u16::from(a) + 10 * u16::from(b) + u16::from(c);
  // No request here offers an upgrade, and main refuses a switch that nobody asked for.
  if code == 101 {
    return None;
  }
  Some(StatusLine {
    code,
    reason_len,
    minor: (above >> 56) as u8,
  })
}

/// 0 to 9 for a digit, and more for every other byte.
#[inline(always)]
const fn digit(b: u8) -> u8 {
  b.wrapping_sub(b'0')
}

/// The value of `Host`: empty, or a host with an optional port.
#[inline(always)]
pub(crate) fn is_host<S: Scanner, V: Variant>(scan: S, data: &[u8], at: usize, len: usize) -> bool {
  let name = masks::run::<S, V>(scan, &REG_NAME, data, at, len);
  name == len || is_host_with_more(data, at, len, name)
}

/// Something stands behind the first `name` bytes: a port, or a host that the class mask cannot
/// answer for, such as one with a `%` or an IP address in brackets.
#[inline(never)]
fn is_host_with_more(data: &[u8], at: usize, len: usize, name: usize) -> bool {
  let Some(value) = data.get(at..at + len) else {
    return false;
  };
  if name > 0
    && let Some((b':', port)) = value.get(name..).and_then(<[u8]>::split_first)
    && port.iter().all(u8::is_ascii_digit)
  {
    return true;
  }
  core::str::from_utf8(value).is_ok_and(|s| uri_proto::validate::host_port(s).is_ok())
}

/// The value of `Content-Length`: 1 to 19 digits, which always fit into 64 bits.
#[inline(always)]
pub(crate) fn is_length(data: &[u8], at: usize, len: usize) -> bool {
  (1..=19).contains(&len)
    && data
      .get(at..at + len)
      .is_some_and(|value| value.iter().all(u8::is_ascii_digit))
}
