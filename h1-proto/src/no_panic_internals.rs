//! Leaf-path forwarders for the `no-panic` link-time test (`tests/no_panic.rs`).
//!
//! Gated behind `test-no-panic`, doc-hidden, and exempt from semver: these
//! `pub` forwarders expose the crate's leaf entry points so the test can wrap
//! them in `#[no_panic]` shims — `find_head_end`, `parse_request_line`,
//! `parse_status_line`, `parse_chunk_size`, `head_digest` and the body budget's
//! four leaves (`overruns`, `charge`, `widen`, `headroom`) — or run them as
//! plain smoke tests, which is what `encode_request_head` and `scan_head` get.
//! The test file records why those two cannot be link-checked; the reasons are
//! properties of `no-panic` and of the call trees, not of the code's
//! panic-freedom.
//!
//! No `parse_qvalue` forwarder: the §12.4.2 `qvalue` reader lives in
//! `http-semantics` and is link-checked by that crate's own
//! `tests/no_panic.rs`, through a forwarder of the same shape there. Its
//! absence here is what lets `http_semantics::media::parse_qvalue` be
//! `pub(crate)` rather than `pub`.
//!
//! A `pub use` of a `pub(crate)` item is illegal (E0364/E0365), so these are
//! thin forwarders rather than re-exports. Being `#[inline]` keeps the
//! forwarder itself out of the way; what actually carries the leaf bodies
//! across the crate boundary is the fat LTO the test's documented invocation
//! turns on, since a shim is only provable over code the optimizer can inline
//! into it.
//!
//! Names here are plain code spans rather than intra-doc links on purpose. This
//! doc block is merged with the outer doc on the `lib.rs` declaration and
//! resolved in the crate root's scope, and every target below is `pub(crate)`,
//! which `rustdoc::private_intra_doc_links` refuses under `-D warnings`.

use crate::{
  Error, H1Error, HeadView, HeaderSlots, ParseOptions, ParsedRequestHead, ParsedResponseHead,
  RequestLine, StatusLine, Target,
};

/// The request parser with the index-first reader in front of it. A build without
/// `index` has the public parser here, so that the shim over this exists, and is
/// called, in every build.
#[inline]
pub fn parse_request_head_indexed<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  #[cfg(feature = "index")]
  {
    let mut scratch = crate::__index::Scratch::new();
    crate::__index::parse_request_head_into(input, slots, &mut scratch, options)
  }
  #[cfg(not(feature = "index"))]
  {
    crate::parse_request_head_into(input, slots, options)
  }
}

/// The response parser, as `parse_request_head_indexed`.
#[inline]
pub fn parse_response_head_indexed<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  #[cfg(feature = "index")]
  {
    let mut scratch = crate::__index::Scratch::new();
    crate::__index::parse_response_head_into(input, slots, &mut scratch, options)
  }
  #[cfg(not(feature = "index"))]
  {
    crate::parse_response_head_into(input, slots, options)
  }
}

/// Forwards to `crate::head::find_head_end` — the incremental head-terminator
/// scan.
#[inline]
pub fn find_head_end(input: &[u8], from: usize) -> Result<Option<usize>, H1Error> {
  crate::head::find_head_end(input, from)
}

/// Forwards to `crate::head::swar::validate_field_value` — the pure-safe SWAR
/// field-value and reason-phrase validator.
#[inline]
pub fn validate_field_value(bytes: &[u8]) -> Result<(), usize> {
  crate::head::swar::validate_field_value(bytes)
}

/// Forwards to `crate::head::parse_request_line` — the RFC 9112 §3
/// request-line codec.
#[inline]
pub fn parse_request_line(line: &[u8]) -> Result<RequestLine<'_>, H1Error> {
  crate::head::parse_request_line(line)
}

/// Forwards to `crate::head::parse_status_line` — the RFC 9112 §4 status-line
/// codec.
#[inline]
pub fn parse_status_line(line: &[u8]) -> Result<StatusLine<'_>, H1Error> {
  crate::head::parse_status_line(line)
}

/// Forwards to `crate::body::chunked::parse_chunk_size` — the RFC 9112 §7.1
/// `chunk-size = 1*HEXDIG` reader, the leaf of the chunk-size line path.
///
/// The line is already delimited here: delimiting is `delimit_line`'s job, and
/// `parse_size_line_slow` combines the two.
#[inline]
pub fn parse_chunk_size(line: &[u8]) -> Result<(u64, usize), H1Error> {
  crate::body::chunked::parse_chunk_size(line)
}

/// Forwards to `crate::head::encode::encode_request_head`, monomorphized over
/// the `[(&str, &[u8])]` field supplier.
///
/// The encoder is generic over `Headers`, and a forwarder cannot be: the
/// instantiation the test exercises is pinned here — the slice impl, which is
/// the one every caller in the crate's own tests uses.
///
/// The expected field-section digest is taken from the supplier itself, as it is
/// in the crate's own encoder tests; in production it travels from the send
/// side's framing reduction, which is what makes it a cross-walk check.
#[inline]
pub fn encode_request_head(
  method: &str,
  target: &Target<'_>,
  headers: &[(&str, &[u8])],
  out: &mut [u8],
) -> Result<usize, Error> {
  let expect = crate::head::encode::field_digest(headers)?;
  crate::head::encode::encode_request_head(method, target, headers, expect, out)
}

/// Forwards to `crate::head::encode::encode_status_head_slice` over a
/// slice-backed header supplier prepared in one pass.
#[inline]
pub fn encode_status_head_slice(
  code: u16,
  reason: &[u8],
  headers: &[(&str, &[u8])],
  out: &mut [u8],
) -> Result<usize, Error> {
  let Some(slice) = crate::head::Headers::__as_slice(headers, crate::head::SliceSeal(())) else {
    return Err(Error::InvalidState("not a slice"));
  };
  struct PrepareSlice<'a> {
    slice: crate::head::HeaderSlice<'a>,
  }

  impl<'a> crate::head::swar::WithScan for PrepareSlice<'a> {
    type Output = crate::head::encode::PreparedSlice<'a>;

    #[inline(always)]
    fn call<S: crate::head::swar::Scan>(self, scan: S) -> Self::Output {
      let mut fault = None;
      let mut fields_len = 0usize;
      self.slice.for_each_pair(|name, value| {
        let name_bytes = name.as_bytes();
        if fault.is_none()
          && let Err(detail) =
            crate::head::encode::validate_outbound_field_scan(scan, name_bytes, value)
        {
          fault = Some(detail);
        }
        fields_len = fields_len.saturating_add(crate::head::encode::field_line_wire_len(
          name_bytes.len(),
          value.len(),
        ));
      });
      crate::head::encode::PreparedSlice {
        slice: self.slice,
        fault,
        fields_len,
      }
    }
  }

  let prepared = crate::head::swar::dispatch(PrepareSlice { slice });
  crate::head::encode::encode_status_head_slice(code, reason, prepared, out)
}

/// Forwards to `crate::head::scan_head` — the bounded one-pass field-section
/// scan.
///
/// Smoke only, never link-checked: see the module doc.
#[inline]
pub fn scan_head(head: &[u8]) -> Result<HeadView<'_>, H1Error> {
  crate::head::scan_head(head)
}

/// Forwards to `crate::body::overruns` — the one spelling of the early-exit
/// test a count the peer DECLARED is measured against.
#[inline]
pub fn overruns(declared: u64, headroom: u64) -> bool {
  crate::body::overruns(declared, headroom)
}

/// Forwards to `crate::body::charge` — the checked accumulation that IS the
/// body bound: every payload octet the crate hands over passes through it, so a
/// panic edge here would be one on the path of every message with content.
#[inline]
pub fn charge(received: u64, n: u64, limit: u64) -> Option<u64> {
  crate::body::charge(received, n, limit)
}

/// Forwards to `crate::body::widen` — the saturating conversion that puts a
/// slice length into the budget's unit.
#[inline]
pub fn widen(n: usize) -> u64 {
  crate::body::widen(n)
}

/// Forwards to `crate::body::headroom` — what is left of a limit after what has
/// already been received.
#[inline]
pub fn headroom(received: u64, limit: u64) -> u64 {
  crate::body::headroom(received, limit)
}

/// Forwards to `crate::connection::head_digest` — the FNV-1a fold a connection
/// keeps of the head that armed it, and the crate's one unbounded-length
/// arithmetic loop over borrowed bytes.
///
/// A true leaf: no call tree at all, so unlike `scan_head` it inlines whole
/// into a shim and is LINK-CHECKED rather than smoke-tested. What the check is
/// worth is the loop itself — the XOR and the wrapping multiply over every byte
/// of a block that may be `MAX_HEAD_BYTES` long — since a bounds check or an
/// overflow check surviving there would be a panic edge on a path every upgrade
/// request takes.
#[inline]
pub fn head_digest(block: &[u8]) -> u64 {
  crate::connection::head_digest(block)
}
