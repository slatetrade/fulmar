//! The workloads the perf lane reads (peak allocation, wall clock and instruction counts), the
//! two sizes each declares, and the plumbing the two bench targets share.
//!
//! Ported from smear's `smear/benches/solo/perf/mod.rs` (commit `2e5535b9`). What came over
//! unchanged is the shape `ci/perf/` reads: a [`Workload`] is a named function of a size with a
//! measured region inside it, `--list` prints the rows, `--only` runs one row alone, and the JSON
//! is the schema `ci/perf/compare.py` compares. What changed is the corpus: smear's schema,
//! validate, parse and lex rows are gone, and the rows below are the hot paths of the step-1 design
//! for fulmar, W1 to W8.
//!
//! # The rows
//!
//! | Family | Rows | What one region does |
//! |---|---|---|
//! | W1 | `h1_recv_*`, `h1_parse_*` | a server or client connection, or the stateless parsers read a head, then walk every field |
//! | W2 | `h1_send_*` | a connection writes the same head back |
//! | W3 | `field_value_long`, `accept_ranges`, `cache_control`, `content_type` | field grammar |
//! | W4 | `multipart_binary` | the multipart framer over a binary upload |
//! | W5 | `form_dispositions`, `form_fields_and_file` | formdata-proto reads a whole form |
//! | W6 | `ws_recv_*`, `ws_assemble_*`, `ws_send_*`, `ws_send_in_place_*` | WebSocket frames read (unmasked), assembled into owned messages, or written (copying or in place) |
//! | W7 | `ws_inflate`, `ws_deflate` | permessage-deflate over a JSON-like corpus |
//! | W8 | `qpack_request`, `qpack_response`, `qpack_static_lookup`, `h3_stream_data_1b`, `h3_request_head`, `h3_exchange`, `h3_exchange_ring`, `h3_head_waits` | QPACK field sections, h3-proto stream reads, and a client and a server connection that exchange requests |
//! | W9 | `uri_endpoint_parse`, `pct_encode_unreserved`, `pct_encode_to_cow`, `endpoint_join`, `request_target_write`, `uri_resolve_into`, `uri_normalize_into`, `uri_eq_normalized` | uri-proto endpoint parsing, joining, target writing, percent-encoding, resolution, and normalisation |
//! | W10 | `h2_frame_decode`, `h2_hpack_request`, `h2_hpack_response`, `h2_hpack_literals`, `h2_exchange`, `h2_upload`, `h2_download` | h2-proto framing, HPACK decoding, and a client and a server connection that exchange requests and bodies |
//! | W11 | `proto_head_lent`, `proto_target_look`, `proto_field_look` | fulmar-proto builds a head out of checked parts, and is asked for its target and for fields |
//! | W12 | `quic_short_header`, `quic_stream_frame`, `quic_ack_1`, `quic_ack_8`, `quic_ack_64`, `quic_recovery_ack_1000`, `quic_received_in_order` | quic-proto short header decode, STREAM frame decode, ACK decode + range walk, 1,000-packet recovery ACK, and in-order received + ACK write |
//!
//! The family is the design's own id, so a delta reads straight against its table. Each
//! submodule's header says what its rows hold fixed and what their `n` counts.
//!
//! # Why two sizes, and what the ratio says
//!
//! Every workload is a function of a size `n` and declares `lo` and `hi = 2 * lo`.
//! `ci/perf/compare.py` gates each size and also the ratio `hi / lo`: about 2 where the work is
//! linear in `n`, about 4 where it is quadratic. The absolute catches a constant-factor change; the
//! ratio catches a change of law while the absolute is still small. The axis each row doubles is
//! the one its workload can double: field lines, list members, payload bytes, parts, frames,
//! messages. Where `n` counts independent units (frames on one connection, messages), the ratio is
//! near 2 by construction, and what it watches is cost that grows across units in one region.
//!
//! # The measured region
//!
//! A workload builds its inputs, runs its subject once outside the region and checks what came
//! back, then hands `region` a closure holding the subject and nothing else. The check is what keeps
//! a fixture the library refuses from reading as a fast row, and the run outside the region settles
//! anything a first call initialises, so no row is charged for another's warm-up. The closure must
//! be re-runnable, because the wall clock and the count mode call it many times, and it must
//! allocate nothing of its own, because the peak-bytes reading charges it everything it allocates.
//!
//! # Fixtures
//!
//! Every input is a committed file under `perf/fixtures/`, reached through `include_bytes!` or
//! `include_str!`, so `ci/perf/sides.py` finds it and lays it over the merge-base with the sources.
//! Text fixtures are committed with LF line ends and given CRLF where a wire format needs it; the
//! binary block is tiled where a row needs more bytes than it holds.

#![allow(dead_code)]

mod formdata;
mod h1;
mod h2;
mod h3;
mod proto;
mod qpack;
mod quic;
mod semantics;
mod uri;
mod websocket;

use std::fmt::Write as _;

/// A closure the instrument wraps: it is handed the subject and decides what to read around it.
///
/// The peak-bytes instrument arms its counter and runs it once; the wall-clock instrument runs it
/// many times and keeps the fastest; the count mode runs it `n` times under callgrind. None knows
/// what is inside, and the workload does not know which is calling.
pub type Region<'a> = dyn FnMut(&mut dyn FnMut()) + 'a;

/// Which W-row of the step-1 design a workload belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
  /// W1: h1-proto reads a head.
  H1Recv,
  /// W2: h1-proto writes a head.
  H1Send,
  /// W3: http-semantics' field grammar.
  FieldGrammar,
  /// W4: http-semantics' multipart framer.
  Multipart,
  /// W5: formdata-proto reads a form.
  FormData,
  /// W6: websocket-proto's frames, read and written.
  WsFrames,
  /// W7: websocket-proto's permessage-deflate.
  WsDeflate,
  /// W8: h3-proto's QPACK, and a whole connection.
  Qpack,
  /// W9: uri-proto's endpoint parser and percent-encoder.
  Uri,
  /// W10: h2-proto's framing, HPACK, and a whole connection.
  H2,
  /// W11: fulmar-proto's heads.
  Proto,
  /// W12: quic-proto's wire-format decoders.
  Quic,
}

impl Family {
  /// The design's id for the row, which is what the tables print.
  pub fn name(self) -> &'static str {
    match self {
      Self::H1Recv => "W1",
      Self::H1Send => "W2",
      Self::FieldGrammar => "W3",
      Self::Multipart => "W4",
      Self::FormData => "W5",
      Self::WsFrames => "W6",
      Self::WsDeflate => "W7",
      Self::Qpack => "W8",
      Self::Uri => "W9",
      Self::H2 => "W10",
      Self::Proto => "W11",
      Self::Quic => "W12",
    }
  }
}

pub struct Workload {
  pub name: &'static str,
  pub family: Family,
  /// The small size. Reported on its own and as the denominator of the ratio.
  pub lo: usize,
  /// The large size. **Always `2 * lo`**: the ratio is read as per doubling and stops meaning
  /// that the moment the two stop being a doubling.
  pub hi: usize,
  pub run: fn(usize, &mut Region<'_>),
}

pub const WORKLOADS: &[Workload] = &[
  // ── W1 and W2: h1-proto, three heads, n field lines ──
  Workload {
    name: "h1_recv_get",
    family: Family::H1Recv,
    lo: 7,
    hi: 14,
    run: h1::recv_get,
  },
  Workload {
    name: "h1_recv_fields",
    family: Family::H1Recv,
    lo: 20,
    hi: 40,
    run: h1::recv_fields,
  },
  Workload {
    name: "h1_recv_response",
    family: Family::H1Recv,
    lo: 6,
    hi: 12,
    run: h1::recv_response,
  },
  Workload {
    name: "h1_parse_get_strict",
    family: Family::H1Recv,
    lo: 7,
    hi: 14,
    run: h1::parse_get_strict,
  },
  Workload {
    name: "h1_parse_fields_strict",
    family: Family::H1Recv,
    lo: 20,
    hi: 40,
    run: h1::parse_fields_strict,
  },
  Workload {
    name: "h1_parse_response_strict",
    family: Family::H1Recv,
    lo: 2,
    hi: 4,
    run: h1::parse_response_strict,
  },
  Workload {
    name: "h1_parse_short_get",
    family: Family::H1Recv,
    lo: 8,
    hi: 16,
    run: h1::parse_short_get,
  },
  Workload {
    name: "h1_parse_get_and_next",
    family: Family::H1Recv,
    lo: 7,
    hi: 14,
    run: h1::parse_get_and_next,
  },
  Workload {
    name: "h1_parse_get_incomplete",
    family: Family::H1Recv,
    lo: 7,
    hi: 14,
    run: h1::parse_get_incomplete,
  },
  Workload {
    name: "h1_send_get",
    family: Family::H1Send,
    lo: 7,
    hi: 14,
    run: h1::send_get,
  },
  Workload {
    name: "h1_send_fields",
    family: Family::H1Send,
    lo: 20,
    hi: 40,
    run: h1::send_fields,
  },
  Workload {
    name: "h1_send_response",
    family: Family::H1Send,
    lo: 6,
    hi: 12,
    run: h1::send_response,
  },
  // ── W3: http-semantics' field grammar ──
  Workload {
    name: "field_value_long",
    family: Family::FieldGrammar,
    lo: 2048,
    hi: 4096,
    run: semantics::field_value_long,
  },
  Workload {
    name: "accept_ranges",
    family: Family::FieldGrammar,
    lo: 8,
    hi: 16,
    run: semantics::accept_ranges,
  },
  Workload {
    name: "cache_control",
    family: Family::FieldGrammar,
    lo: 8,
    hi: 16,
    run: semantics::cache_control,
  },
  Workload {
    name: "content_type",
    family: Family::FieldGrammar,
    lo: 8,
    hi: 16,
    run: semantics::content_type,
  },
  // ── W4: the multipart framer, n payload bytes ──
  Workload {
    name: "multipart_binary",
    family: Family::Multipart,
    lo: 512 * 1024,
    hi: 1024 * 1024,
    run: semantics::multipart_binary,
  },
  // ── W5: formdata-proto ──
  Workload {
    name: "form_dispositions",
    family: Family::FormData,
    lo: 8,
    hi: 16,
    run: formdata::form_dispositions,
  },
  Workload {
    name: "form_fields_and_file",
    family: Family::FormData,
    lo: 8,
    hi: 16,
    run: formdata::form_fields_and_file,
  },
  // ── W6: WebSocket frames; the name is the payload size, n is frames ──
  Workload {
    name: "ws_recv_text_16",
    family: Family::WsFrames,
    lo: 64,
    hi: 128,
    run: websocket::recv_text::<16>,
  },
  Workload {
    name: "ws_recv_text_125",
    family: Family::WsFrames,
    lo: 16,
    hi: 32,
    run: websocket::recv_text::<125>,
  },
  Workload {
    name: "ws_recv_text_1k",
    family: Family::WsFrames,
    lo: 2,
    hi: 4,
    run: websocket::recv_text::<1024>,
  },
  Workload {
    name: "ws_recv_text_64k",
    family: Family::WsFrames,
    lo: 1,
    hi: 2,
    run: websocket::recv_text::<65536>,
  },
  Workload {
    name: "ws_recv_binary_16",
    family: Family::WsFrames,
    lo: 64,
    hi: 128,
    run: websocket::recv_binary::<16>,
  },
  Workload {
    name: "ws_recv_binary_125",
    family: Family::WsFrames,
    lo: 16,
    hi: 32,
    run: websocket::recv_binary::<125>,
  },
  Workload {
    name: "ws_recv_binary_1k",
    family: Family::WsFrames,
    lo: 2,
    hi: 4,
    run: websocket::recv_binary::<1024>,
  },
  Workload {
    name: "ws_recv_binary_64k",
    family: Family::WsFrames,
    lo: 1,
    hi: 2,
    run: websocket::recv_binary::<65536>,
  },
  Workload {
    name: "ws_recv_utf8_1k",
    family: Family::WsFrames,
    lo: 2,
    hi: 4,
    run: websocket::recv_utf8::<1024>,
  },
  Workload {
    name: "ws_recv_utf8_64k",
    family: Family::WsFrames,
    lo: 1,
    hi: 2,
    run: websocket::recv_utf8::<65536>,
  },
  Workload {
    name: "ws_assemble_text_1k",
    family: Family::WsFrames,
    lo: 2,
    hi: 4,
    run: websocket::assemble_text::<1024>,
  },
  Workload {
    name: "ws_assemble_utf8_1k",
    family: Family::WsFrames,
    lo: 2,
    hi: 4,
    run: websocket::assemble_utf8::<1024>,
  },
  Workload {
    name: "ws_assemble_binary_1k",
    family: Family::WsFrames,
    lo: 2,
    hi: 4,
    run: websocket::assemble_binary::<1024>,
  },
  Workload {
    name: "ws_send_text_16",
    family: Family::WsFrames,
    lo: 64,
    hi: 128,
    run: websocket::send_text::<16>,
  },
  Workload {
    name: "ws_send_text_125",
    family: Family::WsFrames,
    lo: 16,
    hi: 32,
    run: websocket::send_text::<125>,
  },
  Workload {
    name: "ws_send_text_1k",
    family: Family::WsFrames,
    lo: 4,
    hi: 8,
    run: websocket::send_text::<1024>,
  },
  Workload {
    name: "ws_send_text_64k",
    family: Family::WsFrames,
    lo: 1,
    hi: 2,
    run: websocket::send_text::<65536>,
  },
  Workload {
    name: "ws_send_binary_16",
    family: Family::WsFrames,
    lo: 64,
    hi: 128,
    run: websocket::send_binary::<16>,
  },
  Workload {
    name: "ws_send_binary_125",
    family: Family::WsFrames,
    lo: 16,
    hi: 32,
    run: websocket::send_binary::<125>,
  },
  Workload {
    name: "ws_send_binary_1k",
    family: Family::WsFrames,
    lo: 4,
    hi: 8,
    run: websocket::send_binary::<1024>,
  },
  Workload {
    name: "ws_send_binary_64k",
    family: Family::WsFrames,
    lo: 1,
    hi: 2,
    run: websocket::send_binary::<65536>,
  },
  Workload {
    name: "ws_send_in_place_text_1k",
    family: Family::WsFrames,
    lo: 4,
    hi: 8,
    run: websocket::send_in_place_text::<1024>,
  },
  Workload {
    name: "ws_send_in_place_text_64k",
    family: Family::WsFrames,
    lo: 1,
    hi: 2,
    run: websocket::send_in_place_text::<65536>,
  },
  Workload {
    name: "ws_send_in_place_binary_1k",
    family: Family::WsFrames,
    lo: 4,
    hi: 8,
    run: websocket::send_in_place_binary::<1024>,
  },
  Workload {
    name: "ws_send_in_place_binary_64k",
    family: Family::WsFrames,
    lo: 1,
    hi: 2,
    run: websocket::send_in_place_binary::<65536>,
  },
  // ── W7: permessage-deflate, n messages ──
  Workload {
    name: "ws_inflate",
    family: Family::WsDeflate,
    lo: 8,
    hi: 16,
    run: websocket::inflate,
  },
  Workload {
    name: "ws_deflate",
    family: Family::WsDeflate,
    lo: 8,
    hi: 16,
    run: websocket::deflate,
  },
  // ── W8: QPACK, n field lines or lookups ──
  Workload {
    name: "qpack_request",
    family: Family::Qpack,
    lo: 9,
    hi: 18,
    run: qpack::request,
  },
  Workload {
    name: "qpack_response",
    family: Family::Qpack,
    lo: 6,
    hi: 12,
    run: qpack::response,
  },
  Workload {
    name: "qpack_static_lookup",
    family: Family::Qpack,
    lo: 7,
    hi: 14,
    run: qpack::static_lookup,
  },
  Workload {
    name: "h3_stream_data_1b",
    family: Family::Qpack,
    lo: 2048,
    hi: 4096,
    run: h3::stream_data_1b,
  },
  Workload {
    name: "h3_request_head",
    family: Family::Qpack,
    lo: 9,
    hi: 18,
    run: h3::request_head,
  },
  Workload {
    name: "h3_exchange",
    family: Family::Qpack,
    lo: 8,
    hi: 16,
    run: h3::exchange,
  },
  Workload {
    name: "h3_exchange_ring",
    family: Family::Qpack,
    lo: 8,
    hi: 16,
    run: h3::exchange_ring,
  },
  Workload {
    name: "h3_head_waits",
    family: Family::Qpack,
    lo: 8_192,
    hi: 16_384,
    run: h3::head_waits,
  },
  // ── W9: uri-proto, n endpoints, references, URIs, or query values ──
  Workload {
    name: "uri_endpoint_parse",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::endpoint_parse,
  },
  Workload {
    name: "pct_encode_unreserved",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::pct_encode_unreserved,
  },
  Workload {
    name: "pct_encode_to_cow",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::pct_encode_to_cow,
  },
  Workload {
    name: "endpoint_join",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::endpoint_join,
  },
  Workload {
    name: "request_target_write",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::request_target_write,
  },
  Workload {
    name: "uri_resolve_into",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::resolve_into,
  },
  Workload {
    name: "uri_normalize_into",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::normalize_into,
  },
  Workload {
    name: "uri_eq_normalized",
    family: Family::Uri,
    lo: 16,
    hi: 32,
    run: uri::eq_normalized,
  },
  // ── W10: h2-proto, n frames, header fields or exchanges ──
  Workload {
    name: "h2_frame_decode",
    family: Family::H2,
    lo: 32,
    hi: 64,
    run: h2::frame_decode,
  },
  Workload {
    name: "h2_hpack_request",
    family: Family::H2,
    lo: 8,
    hi: 16,
    run: h2::hpack_request,
  },
  Workload {
    name: "h2_hpack_response",
    family: Family::H2,
    lo: 6,
    hi: 12,
    run: h2::hpack_response,
  },
  Workload {
    name: "h2_hpack_literals",
    family: Family::H2,
    lo: 8,
    hi: 16,
    run: h2::hpack_literals,
  },
  Workload {
    name: "h2_exchange",
    family: Family::H2,
    lo: 8,
    hi: 16,
    run: h2::exchange,
  },
  Workload {
    name: "h2_upload",
    family: Family::H2,
    lo: 32,
    hi: 64,
    run: h2::upload,
  },
  Workload {
    name: "h2_download",
    family: Family::H2,
    lo: 32,
    hi: 64,
    run: h2::download,
  },
  // ── W11: fulmar-proto, n heads ──
  Workload {
    name: "proto_head_lent",
    family: Family::Proto,
    lo: 8,
    hi: 16,
    run: proto::head_lent,
  },
  Workload {
    name: "proto_target_look",
    family: Family::Proto,
    lo: 32,
    hi: 64,
    run: proto::target_look,
  },
  Workload {
    name: "proto_field_look",
    family: Family::Proto,
    lo: 32,
    hi: 64,
    run: proto::field_look,
  },
  // ── W12: quic-proto, n packets or frames ──
  Workload {
    name: "quic_short_header",
    family: Family::Quic,
    lo: 32,
    hi: 64,
    run: quic::short_header,
  },
  Workload {
    name: "quic_stream_frame",
    family: Family::Quic,
    lo: 32,
    hi: 64,
    run: quic::stream_frame,
  },
  Workload {
    name: "quic_ack_1",
    family: Family::Quic,
    lo: 32,
    hi: 64,
    run: quic::ack_1,
  },
  Workload {
    name: "quic_ack_8",
    family: Family::Quic,
    lo: 32,
    hi: 64,
    run: quic::ack_8,
  },
  Workload {
    name: "quic_ack_64",
    family: Family::Quic,
    lo: 16,
    hi: 32,
    run: quic::ack_64,
  },
  Workload {
    name: "quic_recovery_ack_1000",
    family: Family::Quic,
    lo: 500,
    hi: 1_000,
    run: quic::recovery_ack_1000,
  },
  Workload {
    name: "quic_received_in_order",
    family: Family::Quic,
    lo: 32,
    hi: 64,
    run: quic::received_in_order,
  },
];

// ---------------------------------------------------------------------------------------------
// fixtures, shared by the submodules
// ---------------------------------------------------------------------------------------------

/// 4096 pseudo-random bytes, fixed: about one CR in every 256 bytes, as in any compressed or
/// encrypted upload, and no CRLF followed by two hyphens anywhere, nor across the seam where two
/// copies are tiled end to end.
pub(crate) const BINARY: &[u8] = include_bytes!("../../fixtures/binary.bin");

/// `seed` repeated, then cut, to exactly `len` bytes.
pub(crate) fn tile(seed: &[u8], len: usize) -> Vec<u8> {
  seed.iter().copied().cycle().take(len).collect()
}

/// A fixture's lines, empty ones skipped.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> {
  text.lines().filter(|line| !line.is_empty())
}

/// The first `n` lines of `list`, joined with `separator`.
pub(crate) fn join(list: &str, n: usize, separator: &str) -> Vec<u8> {
  let items: Vec<&str> = lines(list).take(n).collect();
  assert_eq!(items.len(), n, "the fixture holds fewer than {n} lines");
  items.join(separator).into_bytes()
}

// ---------------------------------------------------------------------------------------------
// the reading, and how it is written down
// ---------------------------------------------------------------------------------------------

/// One workload's pair of readings, in whatever unit the instrument works in.
pub struct Reading {
  pub name: &'static str,
  pub family: Family,
  pub lo_size: usize,
  pub hi_size: usize,
  pub lo: f64,
  pub hi: f64,
}

impl Reading {
  /// `hi / lo`, the per-doubling ratio the gate reads as an exponent base.
  ///
  /// A zero `lo` has no ratio rather than an infinite one; the comparator prints it as `-` and
  /// declines to gate on it, because a workload that allocates nothing at the small size is a
  /// workload whose law this instrument cannot see.
  pub fn ratio(&self) -> Option<f64> {
    if self.lo > 0.0 {
      Some(self.hi / self.lo)
    } else {
      None
    }
  }
}

/// Writes the readings as JSON, for `ci/perf/compare.py`.
///
/// Hand-written rather than serialised: the peak-bytes binary installs a counting allocator over
/// its own process, so every dependency it links is one whose allocations the instrument has to
/// stay out of the way of. A few dozen numbers do not need a crate.
pub fn emit_json(instrument: &str, unit: &str, rounds: usize, readings: &[Reading]) -> String {
  let mut out = String::with_capacity(readings.len() * 160 + 128);
  let _ = writeln!(
    out,
    "{{\n  \"instrument\": \"{instrument}\",\n  \"unit\": \"{unit}\",\n  \"rounds\": {rounds},\n  \"workloads\": {{"
  );
  for (index, reading) in readings.iter().enumerate() {
    let comma = if index + 1 == readings.len() { "" } else { "," };
    let _ = writeln!(
      out,
      "    \"{name}\": {{ \"family\": \"{family}\", \"lo_size\": {lo_size}, \"hi_size\": {hi_size}, \"lo\": {lo:.6}, \"hi\": {hi:.6} }}{comma}",
      name = reading.name,
      family = reading.family.name(),
      lo_size = reading.lo_size,
      hi_size = reading.hi_size,
      lo = reading.lo,
      hi = reading.hi,
    );
  }
  out.push_str("  }\n}\n");
  out
}

/// Prints the same readings as a table, so a local run says something without a comparator.
pub fn print_table(unit: &str, readings: &[Reading]) {
  let width = readings.iter().map(|r| r.name.len()).max().unwrap_or(8);
  let (workload, family, ratio) = ("workload", "family", "hi/lo");
  let (lo, hi) = (format!("lo ({unit})"), format!("hi ({unit})"));
  println!("\n{workload:<width$}  {family:>8}  {lo:>16}  {hi:>16}  {ratio:>7}");
  println!("{}", "-".repeat(width + 56));
  for reading in readings {
    let ratio = match reading.ratio() {
      Some(value) => format!("{value:.3}"),
      None => "-".to_owned(),
    };
    println!(
      "{:<width$}  {:>8}  {:>16.0}  {:>16.0}  {ratio:>7}",
      reading.name,
      reading.family.name(),
      reading.lo,
      reading.hi,
    );
  }
  println!();
}

/// One of a workload's two sizes, as the count mode names it on its command line.
#[derive(Clone, Copy)]
pub enum Size {
  Lo,
  Hi,
}

impl Size {
  pub fn name(self) -> &'static str {
    match self {
      Self::Lo => "lo",
      Self::Hi => "hi",
    }
  }

  /// The `n` this size stands for in `workload`.
  pub fn of(self, workload: &Workload) -> usize {
    match self {
      Self::Lo => workload.lo,
      Self::Hi => workload.hi,
    }
  }
}

/// What one run of a perf binary was asked to do.
pub enum Request {
  /// Every workload at both sizes, read by the binary's own instrument. The JSON goes to `json`
  /// when one is named; `rounds` is the wall clock's batch count.
  Measure {
    json: Option<String>,
    rounds: Option<usize>,
  },
  /// `--list`: every workload, one a line, as `<name> <family> <lo> <hi>`. `ci/perf/icount.py`
  /// takes its rows from here and keeps no list of its own, so a row added to the table is counted
  /// from the run that adds it.
  List,
  /// `--only <name> --size lo|hi --iterations <n>`: one workload's measured region, run `n` times
  /// at one of its sizes, with nothing timed. The instrument is outside the process: callgrind
  /// reads the run at three values of `n`, and the difference of two totals is the count of the
  /// iterations between them.
  Count {
    workload: &'static Workload,
    size: Size,
    iterations: u64,
  },
}

/// Reads a perf binary's arguments.
///
/// `rows` is the rows the binary offers the count mode over, `--list` and `--only`, or `None`
/// where it offers no count mode. `wall_clock` offers it, over [`WORKLOADS`]; `peak_alloc` does
/// not, because its counting allocator would add its own bookkeeping to every count. Where the mode
/// is not offered, its flags are refused like any other unknown one.
///
/// `--bench` is accepted and ignored: `cargo bench` passes it to every `harness = false` target,
/// and a binary that rejected it would fail the moment somebody ran `cargo bench` rather than the
/// gate. Anything else unrecognised is an error, because a mistyped flag that is silently dropped
/// is a run that measured something other than what was asked for. For the same reason a row name
/// the rows do not hold is refused, and so is a count flag without `--only`, or `--only` beside a
/// flag of the measuring mode.
pub fn request(args: &[String], rows: Option<&[&'static Workload]>) -> Request {
  let counting = rows.is_some();
  let mut json = None;
  let mut rounds = None;
  let mut list = false;
  let mut only = None;
  let mut size = None;
  let mut iterations = None;
  let mut index = 0;
  while index < args.len() {
    let flag = args[index].as_str();
    match flag {
      "--json" => json = Some(value(args, &mut index, flag).to_owned()),
      "--rounds" => {
        rounds = Some(
          value(args, &mut index, flag)
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--rounds needs a positive integer")),
        );
      }
      "--bench" | "--nocapture" => {}
      "--list" if counting => list = true,
      "--only" if counting => only = Some(value(args, &mut index, flag)),
      "--size" if counting => {
        size = Some(match value(args, &mut index, flag) {
          "lo" => Size::Lo,
          "hi" => Size::Hi,
          other => panic!("--size takes `lo` or `hi`, not `{other}`"),
        });
      }
      "--iterations" if counting => {
        iterations = Some(
          value(args, &mut index, flag)
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--iterations needs a positive integer")),
        );
      }
      other => panic!("unrecognised argument: {other}"),
    }
    index += 1;
  }

  let measuring = json.is_some() || rounds.is_some();
  if list {
    assert!(
      !measuring && only.is_none() && size.is_none() && iterations.is_none(),
      "--list takes no other argument"
    );
    return Request::List;
  }
  let Some(name) = only else {
    assert!(
      size.is_none() && iterations.is_none(),
      "--size and --iterations belong to the count mode, which --only <name> selects"
    );
    return Request::Measure { json, rounds };
  };
  assert!(
    !measuring,
    "--only counts one workload; --json and --rounds belong to the measuring mode"
  );
  let workload = rows
    .into_iter()
    .flatten()
    .copied()
    .find(|workload| workload.name == name)
    .unwrap_or_else(|| panic!("--only: no workload is named `{name}`; --list names them"));
  Request::Count {
    workload,
    size: size.unwrap_or_else(|| panic!("--only needs --size lo|hi")),
    iterations: iterations.unwrap_or_else(|| panic!("--only needs --iterations <n>")),
  }
}

/// The value after `args[*index]`, which is `flag`; `index` is left on it.
fn value<'a>(args: &'a [String], index: &mut usize, flag: &str) -> &'a str {
  *index += 1;
  match args.get(*index) {
    Some(value) => value.as_str(),
    None => panic!("{flag} needs a value"),
  }
}

/// Where to write the JSON, read out of `--json <path>`, for a binary with no count mode.
pub fn json_destination(args: &[String]) -> Option<String> {
  match request(args, None) {
    Request::Measure { json, .. } => json,
    Request::List | Request::Count { .. } => {
      unreachable!("`request` refuses the count mode's flags where the mode is not offered")
    }
  }
}

/// Panics unless `workload`'s two sizes are a doubling, which is what makes `hi / lo` a
/// per-doubling ratio.
pub fn assert_doubling(workload: &Workload) {
  assert_eq!(
    workload.hi,
    workload.lo * 2,
    "`{}` declares sizes that are not a doubling, so its ratio would not be a per-doubling \
     reading",
    workload.name
  );
}

/// Prints every one of `rows` for `--list`, one a line: `<name> <family> <lo> <hi>`.
pub fn list(rows: &[&'static Workload]) {
  for &workload in rows {
    assert_doubling(workload);
    println!(
      "{} {} {} {}",
      workload.name,
      workload.family.name(),
      workload.lo,
      workload.hi
    );
  }
}
