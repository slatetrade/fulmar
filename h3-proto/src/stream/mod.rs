//! The inbound stream FSM: parses the RFC 9114 §4.1 sequence
//! `HEADERS(interim)* HEADERS(final) DATA* HEADERS(trailers)?` off a bidirectional
//! request/response stream, handling split reads, enforcing frame placement
//! (RFC 9114 §7.1/§7.2), and yielding placement-tagged decoded headers + data
//! chunks. Read-side only; the connection builds the outbound frames.

pub(crate) mod heads;

use std::vec::Vec;

use derive_more::IsVariant;
use heads::{HeadBuffer, HeadBuffers, Slot};

use crate::{
  HeaderSet,
  error::H3Error,
  frame::{self, FrameError, FrameKind},
  qpack::{self, SectionLimits},
};

// The largest a frame header (type varint + length varint) can be on the wire:
// two 8-byte varints.
const MAX_HEADER_LEN: usize = 16;

/// Which placement a decoded HEADERS section occupies in the RFC 9114 §4.1
/// request-stream sequence `HEADERS(interim)* HEADERS(final) DATA* HEADERS(trailers)?`.
///
/// The recv FSM classifies by *placement* only: the leading HEADERS section(s) are
/// [`Initial`](Self::Initial) (the connection/validator decide interim-vs-final by
/// `:status`); a HEADERS section that arrives after the leading message completed — after
/// any DATA frame, OR after the connection signals leading-complete via the FSM's
/// `complete_leading` with no DATA in between (bodyless trailers) — is
/// [`Trailers`](Self::Trailers). The request/response direction is decided by the
/// connection from its role, not here.
#[derive(Debug, Clone, Copy, Eq, PartialEq, IsVariant)]
#[non_exhaustive]
pub(crate) enum HeadersKind {
  /// A leading HEADERS section (request, final response, or an interim 1xx —
  /// disambiguated by `:status` at a higher layer). Repeats are allowed (interim
  /// responses) until the connection signals the leading message complete (the FSM's
  /// `complete_leading`) or the first DATA frame.
  Initial,
  /// A trailing HEADERS section after the leading message (trailers), whether after the
  /// body or directly after a bodyless leading message. At most one; nothing may follow
  /// it.
  Trailers,
}

/// Phase of the read (recv) side, tracking the RFC 9114 §4.1 sequence.
enum Phase {
  /// Awaiting the leading message: repeated leading HEADERS (interim 1xx) keep the
  /// FSM here. The FSM cannot decode `:status`, so it does NOT itself know when the
  /// leading message is complete (the server's single request, or the client's FINAL
  /// non-interim response); the connection signals that via `complete_leading`, which
  /// moves to [`LeadingDone`](Self::LeadingDone). The first DATA frame seen while still
  /// here (the connection has not signalled yet — e.g. DATA after only interims) moves
  /// to [`Body`](Self::Body) directly; the connection's premature-DATA gate rejects DATA
  /// that arrives before the leading message completed.
  Headers,
  /// The leading message is complete (signalled by the connection via
  /// `complete_leading`) but no DATA frame has arrived yet. The post-leading, pre-DATA
  /// state: a DATA frame moves to [`Body`](Self::Body); a HEADERS section here is the
  /// trailing section (bodyless trailers — trailers that follow the leading message with
  /// NO intervening DATA, RFC 9114 §4.1-legal) and moves to [`Trailers`](Self::Trailers).
  /// A frame-boundary FIN here is a clean half-close (a bodyless final response / request
  /// then FIN).
  LeadingDone,
  /// At least one HEADERS section seen and at least one DATA frame seen (the body has
  /// begun): DATA frames and an optional trailing HEADERS are allowed.
  Body,
  /// A trailing HEADERS (trailers) section was seen: the recv message is complete;
  /// nothing further may arrive on the recv half.
  Trailers,
}

/// The frame currently being consumed (after its header has been parsed).
enum Cur {
  /// At a frame boundary; the next bytes begin a frame header.
  None,
  /// Taking a HEADERS field section, of which `remaining` octets are still to come. Those
  /// of earlier calls are in [`Stream::held`]. A section that waits for the peer's QPACK
  /// encoder stream lies there whole, with `remaining` 0. Of one that waits for a buffer
  /// nothing has been taken.
  /// `trailers` records whether the placement match classified this section as a
  /// trailing HEADERS (after the body, or after the leading message completed with no
  /// DATA — bodyless trailers), so the completion arm reports the right [`HeadersKind`]
  /// and enters the right [`Phase`].
  Headers { remaining: u64, trailers: bool },
  /// Taking a `PUSH_PROMISE` payload (`[push_id varint][field section]`) in the same way,
  /// on an enabled client `General` request stream.
  PushPromise { remaining: u64 },
  /// Streaming a DATA payload.
  Data { remaining: u64 },
  /// Discarding an unknown (GREASE / extension) frame's payload.
  Skip { remaining: u64 },
}

/// Parses inbound frames on a bidirectional request/response stream. Feed bytes
/// via [`handle`] and on the QUIC stream FIN call [`fin`].
///
/// The read side models the RFC 9114 §4.1 sequence
/// `HEADERS(interim 1xx)* HEADERS(final) DATA* HEADERS(trailers)?`: one or more
/// leading HEADERS sections (the CONNECT request / response, plus any interim 1xx
/// responses), then a sequence of DATA frames, then an optional trailing HEADERS
/// (trailers). Each decoded section is tagged with a [`HeadersKind`] by placement
/// (leading vs trailing); interim-vs-final is decided at a higher layer by `:status`.
/// The CONNECT tunnel is the specialization: one leading HEADERS, then DATA. Unknown
/// frame types are skipped (RFC 9114 §9); DATA before any HEADERS, a frame after
/// trailers, PUSH_PROMISE, or control-stream frames are protocol violations.
///
/// The FSM cannot decode `:status`, so it does not by itself know which leading
/// HEADERS section COMPLETES the leading message (the single request, or the FINAL
/// non-interim response — not an interim 1xx). The connection signals that via the
/// crate-internal `complete_leading`, moving the FSM from its leading phase to the
/// post-leading, pre-DATA `LeadingDone` phase. The next HEADERS section after that
/// signal is the trailing section EVEN IF no DATA arrived in between (bodyless
/// trailers — a bodyless final response / request then trailers, which is
/// RFC 9114-legal). Without the signal a further HEADERS is another leading section
/// (an interim 1xx repeat).
///
/// A field section that lies in one input whole is read where it lies. The octets of one
/// that comes in pieces are held until it is whole, so the caller's `scratch` is needed
/// only as transient Huffman-decode space and may be a fresh buffer on every [`handle`]
/// call.
///
/// [`handle`]: Stream::handle
/// [`fin`]: Stream::fin
pub(crate) struct Stream {
  phase: Phase,
  cur: Cur,
  /// Whether at least one HEADERS section has completed. Gates the leading-phase
  /// premature-DATA transition (a DATA frame is legal only once a leading HEADERS
  /// section exists, RFC 9114 §4.1) and the connection's "exactly one HEADERS
  /// exchange" tunnel rule via [`headers_seen`](Self::headers_seen). It does NOT by
  /// itself decide a clean FIN: an interim 1xx sets this yet leaves the leading
  /// message incomplete, so [`fin`](Self::fin) keys on the PHASE (the leading message
  /// completed) instead.
  headers_seen: bool,
  /// First terminal framing / protocol error latched on this stream.
  /// Once set, every subsequent `Items::advance` / `Stream::fin` call returns this
  /// error rather than reinterpreting remaining payload bytes as fresh frames.
  failed: Option<H3Error>,
  /// Partial frame-header bytes (type varint + length varint, `<= 16`).
  hdr_buf: [u8; MAX_HEADER_LEN],
  hdr_len: usize,
  /// What has arrived of a field section that does not lie in one input whole, or a whole
  /// one that waits for the peer's QPACK encoder stream. It grows with what arrives, never
  /// with what a frame header announces, and holds no memory while no section is under way.
  held: Vec<u8>,
  /// What the stream has of the buffers that the streams share: `held` has octets only with
  /// one of them.
  buffer: HeadBuffer,
}

/// The items produced by one [`Stream::handle`] call. Drive it with
/// [`Items::advance`] until it returns `Ok(None)`.
pub(crate) struct Items<'a> {
  fsm: &'a mut Stream,
  input: &'a [u8],
  pos: usize,
  scratch: &'a mut [u8],
  hdr_cache: qpack::SectionCache,
  limits: SectionLimits,
  heads: &'a mut HeadBuffers,
}

/// Where the octets of a completed field section lie until the next
/// [`Items::advance`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Section {
  /// `start..end` of the input: it came whole.
  Input { start: usize, end: usize },
  /// From `start` on in what the stream holds: it came in pieces, or had to wait.
  Held { start: usize },
}

impl Section {
  fn octets<'b>(self, input: &'b [u8], held: &'b [u8]) -> &'b [u8] {
    match self {
      Self::Input { start, end } => input.get(start..end),
      Self::Held { start } => held.get(start..),
    }
    .unwrap_or(&[])
  }

  /// The section without its first `n` octets.
  const fn skip(self, n: usize) -> Self {
    match self {
      Self::Input { start, end } => Self::Input {
        start: start.saturating_add(n),
        end,
      },
      Self::Held { start } => Self::Held {
        start: start.saturating_add(n),
      },
    }
  }
}

/// Byte progress for a body-bearing HTTP/3 message carrying an optional
/// `Content-Length` (RFC 9114 §4.1.2 / RFC 9110 §8.6).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct BodyProgress {
  expected_content_length: Option<u64>,
  transferred: u64,
}

impl BodyProgress {
  /// Creates a fresh body-progress tracker.
  #[inline]
  pub(crate) const fn new(expected_content_length: Option<u64>) -> Self {
    Self {
      expected_content_length,
      transferred: 0,
    }
  }

  /// Advances by `frame_len` DATA octets, failing with [`H3Error::MessageError`]
  /// if `transferred + frame_len` overflows `u64` or exceeds
  /// `expected_content_length`.
  #[inline]
  pub(crate) const fn advance(self, frame_len: u64) -> Result<Self, H3Error> {
    let Some(next) = self.transferred.checked_add(frame_len) else {
      return Err(H3Error::MessageError);
    };
    if let Some(expected) = self.expected_content_length
      && next > expected
    {
      return Err(H3Error::MessageError);
    }
    Ok(Self {
      expected_content_length: self.expected_content_length,
      transferred: next,
    })
  }

  /// Checks at end-of-body (stream FIN or trailing HEADERS) that `transferred`
  /// equals `expected_content_length` when declared.
  #[inline]
  pub(crate) const fn check_complete(self) -> Result<(), H3Error> {
    if let Some(expected) = self.expected_content_length
      && self.transferred != expected
    {
      return Err(H3Error::MessageError);
    }
    Ok(())
  }
}

/// Per-direction HTTP/3 message body framing phase (RFC 9114 §4.1.2 /
/// RFC 9110 §6.4.1 / §8.6 / §9.3.6).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum BodyPhase {
  /// Waiting for the initial request or final response `HEADERS` section.
  AwaitingHeaders,
  /// Body-bearing message enforcing optional `Content-Length` across `DATA`
  /// frames, trailing `HEADERS`, and stream `FIN`.
  Body(BodyProgress),
  /// Final response to a `HEAD` request with a status other than `204`/`304`:
  /// non-empty `DATA` is malformed (`H3_MESSAGE_ERROR`); 0-length `DATA`,
  /// trailers, or `FIN` may close the stream regardless of `Content-Length`.
  BodilessBody,
  /// Final `204 No Content` or `304 Not Modified` response: both non-empty
  /// `DATA` and trailing `HEADERS` are malformed (`H3_MESSAGE_ERROR`); only
  /// 0-length `DATA` or `FIN` may close the stream regardless of
  /// `Content-Length`.
  NoContentNoTrailers,
  /// Accepted `CONNECT` / Extended `CONNECT` tunnel stream: arbitrary `DATA`
  /// octets with no `Content-Length` framing.
  Tunnel,
  /// Message body completed (trailers observed/sent or stream finished).
  Done,
}

impl BodyPhase {
  /// Body phase entered when a request leading `HEADERS` section completes.
  #[inline]
  pub(crate) const fn for_request(is_connect: bool, content_length: Option<u64>) -> Self {
    if is_connect {
      Self::Tunnel
    } else {
      Self::Body(BodyProgress::new(content_length))
    }
  }

  /// Body phase entered when a final response `HEADERS` section completes.
  #[inline]
  pub(crate) const fn for_response(
    status_code: u16,
    req_method_head: bool,
    req_connect: bool,
    content_length: Option<u64>,
  ) -> Self {
    if req_connect && matches!(status_code, 200..=299) {
      Self::Tunnel
    } else if matches!(status_code, 204 | 304) {
      Self::NoContentNoTrailers
    } else if req_method_head {
      Self::BodilessBody
    } else {
      Self::Body(BodyProgress::new(content_length))
    }
  }

  /// Purely checks a `DATA` frame of `frame_len` octets (without mutating
  /// `self`), returning the next phase or [`H3Error::MessageError`].
  #[inline]
  pub(crate) const fn check_data(self, frame_len: u64) -> Result<Self, H3Error> {
    match self {
      Self::Body(progress) => match progress.advance(frame_len) {
        Ok(next) => Ok(Self::Body(next)),
        Err(e) => Err(e),
      },
      Self::BodilessBody | Self::NoContentNoTrailers => {
        if frame_len > 0 {
          Err(H3Error::MessageError)
        } else {
          Ok(self)
        }
      }
      Self::Tunnel => Ok(Self::Tunnel),
      Self::AwaitingHeaders | Self::Done => Err(H3Error::MessageError),
    }
  }

  /// Mutating twin of [`check_data`](Self::check_data) for inbound `DATA`
  /// frame headers.
  #[inline]
  pub(crate) fn advance_data(&mut self, frame_len: u64) -> Result<(), H3Error> {
    *self = self.check_data(frame_len)?;
    Ok(())
  }

  /// Checks whether trailing `HEADERS` are allowed in this phase and that any
  /// declared `Content-Length` has been satisfied, returning `Self::Done` on
  /// success.
  #[inline]
  pub(crate) const fn check_trailers(self) -> Result<Self, H3Error> {
    match self {
      Self::Body(progress) => match progress.check_complete() {
        Ok(()) => Ok(Self::Done),
        Err(e) => Err(e),
      },
      Self::BodilessBody => Ok(Self::Done),
      Self::NoContentNoTrailers | Self::Tunnel | Self::AwaitingHeaders | Self::Done => {
        Err(H3Error::MessageError)
      }
    }
  }

  /// Mutating twin of [`check_trailers`](Self::check_trailers) for inbound
  /// trailing `HEADERS`.
  #[inline]
  pub(crate) fn on_trailers(&mut self) -> Result<(), H3Error> {
    *self = self.check_trailers()?;
    Ok(())
  }

  /// Checks at end-of-stream (`FIN`) that any declared `Content-Length` has
  /// been satisfied.
  #[inline]
  pub(crate) const fn check_complete(self) -> Result<(), H3Error> {
    match self {
      Self::Body(progress) => progress.check_complete(),
      Self::BodilessBody | Self::NoContentNoTrailers | Self::Tunnel | Self::Done => Ok(()),
      Self::AwaitingHeaders => Err(H3Error::MessageError),
    }
  }

  /// Whether this is a body-bearing phase that has not counted a single `DATA`
  /// octet yet.
  #[inline]
  pub(crate) const fn body_without_octets(self) -> bool {
    matches!(self, Self::Body(progress) if progress.transferred == 0)
  }
}

/// One advance of the FSM, described WITHOUT borrowing `self` — offsets into the
/// fed input (a DATA chunk) or the place of a completed section (a HEADERS frame). This
/// is the borrow-free shape [`Items::advance`] returns so a caller can loop over the
/// items (e.g. to skip an established-but-empty DATA frame) without a returned-borrow
/// crossing the loop back-edge, then re-derive the actual borrow once it stops. The
/// FSM has already advanced past the described item when this is returned.
pub(crate) enum Advanced {
  /// A completed HEADERS field section, tagged by placement; decode it with
  /// [`Items::decode_section`].
  Headers { section: Section, kind: HeadersKind },
  /// A completed dynamically decoded HEADERS field section whose UTF-8 pairs
  /// have already been written into the caller's dynamic decoded buffer.
  DynamicHeaders { kind: HeadersKind },
  /// A completed `PUSH_PROMISE` frame (`0x05`), with its QPACK encoding already
  /// validated.
  PushPromise { push_id: u64, section: Section },
  /// A completed dynamically decoded `PUSH_PROMISE` frame (`0x05`) whose UTF-8
  /// pairs have already been written into the caller's dynamic decoded buffer.
  DynamicPushPromise { push_id: u64 },
  /// A DATA-frame header declaring `length` payload octets was just parsed
  /// (reported before any payload chunk of that frame is handed out so the
  /// connection enforces premature-DATA and `Content-Length` limits from the
  /// frame header alone).
  DataHeader(u64),
  /// A DATA-frame payload chunk occupies `input[start..end]`. Re-slice it with
  /// [`Items::input`].
  Data { start: usize, end: usize },
}

/// Outcome error from [`Items::advance`], separating local resource limits,
/// non-UTF-8 field names, and role-dependent `PUSH_PROMISE` placement from
/// wire-framing / protocol violations so the connection layer can keep local
/// buffer exhaustion and malformed field names stream-scoped in `General` mode
/// (RFC 9114 §4.1.2 / §4.2.2) while treating malformed wire framing (RFC 9114
/// §7.1), misplaced frames (RFC 9114 §7.2), and peer QPACK decoding violations
/// (RFC 9204 §3.1 / §7.4) as connection-fatal.
pub(crate) enum AdvanceError {
  /// A wire-framing, placement, or peer QPACK decoding protocol error.
  Protocol(H3Error),
  /// A `PUSH_PROMISE` frame on a request stream (RFC 9114 §7.2.5: `H3_FRAME_UNEXPECTED`
  /// on a server, `H3_ID_ERROR` on a client that never enabled server push).
  PushPromise,
  /// A field section that is larger than this connection takes (RFC 9114 §4.2.2), or
  /// that has a line whose Huffman-coded strings do not fit into the caller's `scratch`.
  /// `leading` says that it is no trailing section and no promised request.
  TooLarge { leading: bool },
  /// A QPACK field line carried a non-UTF-8 field name (malformed HTTP field
  /// name, `H3_MESSAGE_ERROR`, with no wire QPACK error anywhere in the section).
  InvalidFieldName,
  /// A dynamic QPACK field section requires `insert_count >= ric` before it can
  /// be decoded (RFC 9204 §2.1.2). The stream holds the section, and the cursor stands
  /// behind it.
  Blocked(u64),
  /// A field section that does not lie in the input whole, or that would be
  /// [`Blocked`](Self::Blocked), finds no buffer. Nothing of it is taken: the cursor stands
  /// in front of its first octet. `leading` as in [`TooLarge`](Self::TooLarge).
  NoBuffer { leading: bool },
}

/// Dynamic QPACK decoding context passed by a `Connection` whose `Limits` ask for a
/// dynamic table.
pub(crate) struct DynamicDecodeCtx<'q> {
  pub(crate) stream_id: crate::event::StreamId,
  pub(crate) decoder: &'q mut qpack::QpackDecoder,
  pub(crate) decoded: &'q mut Vec<qpack::OwnedHeaderField>,
  pub(crate) replay_prefix: &'q mut Option<qpack::DynamicPrefix>,
  pub(crate) second_initial_illegal: bool,
}

/// Whether `section` begins with the canonical static-only QPACK prefix
/// (`[0x00, 0x00]`, i.e., `EncodedInsertCount == 0` and `DeltaBase == 0`,
/// RFC 9204 §4.5.1), so it can take the zero-allocation static-table
/// decode/cache fast path. Sections with non-zero `DeltaBase` or `RIC > 0`
/// route through the full dynamic decoder.
#[inline]
fn is_static_qpack_prefix(section: &[u8]) -> bool {
  matches!(section.get(..2), Some([0, 0]))
}

/// Decodes the field section `octets` with the dynamic table of `ctx`.
fn decode_dynamic(
  ctx: &mut DynamicDecodeCtx<'_>,
  octets: &[u8],
  leading: bool,
) -> Result<(), AdvanceError> {
  let prefix = ctx.replay_prefix.take();
  ctx
    .decoder
    .decode_section_replayed(ctx.stream_id, octets, prefix, ctx.decoded)
    .map_err(|e| match e {
      qpack::DynamicDecodeError::Blocked(ric) => AdvanceError::Blocked(ric),
      qpack::DynamicDecodeError::LocalLimit => AdvanceError::TooLarge { leading },
      qpack::DynamicDecodeError::InvalidFieldName => AdvanceError::InvalidFieldName,
      qpack::DynamicDecodeError::Protocol(e) => AdvanceError::Protocol(e.to_h3()),
    })
}

/// Validates every line of the static field section `octets`, and keeps in `cache` where
/// each lies.
fn decode_static(
  octets: &[u8],
  scratch: &mut [u8],
  cache: &mut qpack::SectionCache,
  limits: SectionLimits,
  leading: bool,
) -> Result<(), AdvanceError> {
  qpack::decode_and_cache(octets, scratch, cache, limits).map_err(|e| match e {
    qpack::DecodeSectionError::LocalLimit => AdvanceError::TooLarge { leading },
    qpack::DecodeSectionError::InvalidFieldName => AdvanceError::InvalidFieldName,
    qpack::DecodeSectionError::Protocol(e) => AdvanceError::Protocol(e.to_h3()),
  })
}

/// Where the octets of a field section go that have to wait for others.
struct Hold<'s> {
  held: &'s mut Vec<u8>,
  buffer: &'s mut HeadBuffer,
  heads: &'s mut HeadBuffers,
}

impl Hold<'_> {
  /// Puts `octets` behind those that are held. Returns `false`, with nothing changed, if
  /// there is no buffer for them.
  fn keep(&mut self, octets: &[u8]) -> bool {
    let has_one = self.heads.take(self.buffer);
    if has_one {
      self.held.extend_from_slice(octets);
    }
    has_one
  }

  /// Sees to it that the whole `payload`, which has to wait, is held. Returns `false`, with
  /// nothing changed, if there is no buffer for it.
  fn keep_whole(&mut self, input: &[u8], payload: Section) -> bool {
    match payload {
      Section::Input { .. } => self.keep(payload.octets(input, &[])),
      Section::Held { .. } => true,
    }
  }

  /// The section has been read: gives the buffer back, also one that was not needed.
  fn let_go(&mut self) {
    if !matches!(self.buffer, HeadBuffer::None) {
      *self.held = Vec::new();
      self
        .heads
        .give_back(core::mem::replace(self.buffer, HeadBuffer::None));
    }
  }
}

/// What [`take_section`] has found of a frame payload.
enum Taken {
  /// All of it, there.
  Whole(Section),
  /// More has to come.
  Part,
  /// More has to come, and there is no buffer for what is here, none of which is taken.
  NoBuffer,
}

/// Takes from `input` what has arrived of the frame payload under way, `remaining` octets
/// of which are still to come. Once it is whole, says where it lies: in the input, if all
/// of it is there; else in what `hold` has, which gets every octet that has to wait for
/// others.
fn take_section(hold: &mut Hold<'_>, input: &[u8], pos: &mut usize, remaining: &mut u64) -> Taken {
  let start = *pos;
  let arrived = input.get(start..).unwrap_or(&[]);
  let whole = usize::try_from(*remaining)
    .ok()
    .and_then(|len| arrived.get(..len));
  let octets = whole.unwrap_or(arrived);
  let end = start.saturating_add(octets.len());
  if hold.held.is_empty() {
    if whole.is_some() {
      *pos = end;
      *remaining = 0;
      return Taken::Whole(Section::Input { start, end });
    }
    // The header of a frame alone needs no buffer.
    if octets.is_empty() {
      return Taken::Part;
    }
  }
  if !hold.keep(octets) {
    return Taken::NoBuffer;
  }
  *pos = end;
  *remaining = remaining.saturating_sub(u64::try_from(octets.len()).unwrap_or(u64::MAX));
  if whole.is_some() {
    Taken::Whole(Section::Held { start: 0 })
  } else {
    Taken::Part
  }
}

/// Whether a payload of `length` octets is longer than `bytes`.
fn is_longer(length: u64, bytes: usize) -> bool {
  !usize::try_from(length).is_ok_and(|length| length <= bytes)
}

impl Stream {
  /// A fresh read FSM expecting a HEADERS frame first. It takes no memory yet.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      phase: Phase::Headers,
      cur: Cur::None,
      headers_seen: false,
      failed: None,
      hdr_buf: [0u8; MAX_HEADER_LEN],
      hdr_len: 0,
      held: Vec::new(),
      buffer: HeadBuffer::None,
    }
  }

  /// Gives back the memory of a field section under way, for a stream that is not read any
  /// more. The answer is what the stream had of the buffers for heads, which the caller
  /// gives back.
  #[must_use]
  pub(crate) fn release(&mut self) -> HeadBuffer {
    self.held = Vec::new();
    core::mem::replace(&mut self.buffer, HeadBuffer::None)
  }

  /// What the stream has of the buffers for heads.
  pub(crate) const fn buffer(&self) -> HeadBuffer {
    self.buffer
  }

  pub(crate) const fn buffer_mut(&mut self) -> &mut HeadBuffer {
    &mut self.buffer
  }

  /// Feed inbound stream bytes, those of `bytes` from `at` on. Returns a lending iterator
  /// over the items they complete, whose places count from the front of `bytes`.
  ///
  /// `scratch` is transient Huffman-decode space: when a HEADERS field section
  /// completes, its QPACK decode writes each Huffman-coded field line's
  /// name+value here. What has to be kept of a section is held by the FSM, so `scratch`
  /// need NOT be preserved across calls — it MAY be a fresh (even zeroed) buffer on every
  /// call. It must outlive the returned [`Items`] and be large enough for the longest
  /// single field line's decoded name+value. A section over `limits` is refused, and one
  /// that has to be held takes a buffer of `heads`.
  #[inline]
  pub(crate) fn handle<'a>(
    &'a mut self,
    bytes: &'a [u8],
    at: usize,
    scratch: &'a mut [u8],
    limits: SectionLimits,
    heads: &'a mut HeadBuffers,
  ) -> Items<'a> {
    Items {
      fsm: self,
      input: bytes,
      pos: at,
      scratch,
      hdr_cache: qpack::SectionCache::empty(),
      limits,
      heads,
    }
  }

  /// Signal the QUIC stream FIN.
  ///
  /// - `Ok(())` — a clean half-close at a frame boundary once the LEADING MESSAGE has
  ///   COMPLETED (the recv half of the message is well-formed): after the body has
  ///   begun, after a trailing section, or after the leading message completed even
  ///   before any DATA (a body-less final response / request, or the CONNECT 2xx
  ///   before any DATA). The peer ended its send side (RFC 9114 §7.1).
  /// - `Err(`[`H3Error::RequestIncomplete`]`)` — a frame-boundary FIN while still in
  ///   the leading-HEADERS phase, i.e. the leading message never completed: either no
  ///   HEADERS at all, or ONLY interim 1xx leading sections (the final response /
  ///   request never arrived). The message is incomplete (RFC 9114 §8.1). Completion
  ///   is the FSM leaving `Phase::Headers` — which the connection signals via
  ///   `complete_leading` ONLY on the final response / request, NEVER on an interim —
  ///   not merely `headers_seen` (an interim 1xx completes a section but NOT the
  ///   message, so a `103`-then-FIN must NOT read as a clean half-close).
  /// - `Err(`[`H3Error::FrameError`]`)` — a FIN mid-frame (a header or payload was
  ///   cut off), which is malformed framing.
  #[inline]
  pub(crate) fn fin(&self) -> Result<(), H3Error> {
    if let Some(err) = self.failed {
      return Err(err);
    }
    match (self.hdr_len, &self.cur) {
      (0, Cur::None) => match self.phase {
        // The leading message completed (the FSM left `Phase::Headers`): a bodyless
        // final response / request (LeadingDone), the body began (Body), or trailers
        // arrived (Trailers) — all clean half-closes.
        Phase::LeadingDone | Phase::Body | Phase::Trailers => Ok(()),
        // Still in the leading-HEADERS phase: the leading message never completed — no
        // HEADERS, or only interim 1xx sections (`complete_leading` fires only on the
        // final response / request, so an interim leaves the FSM here). Either way the
        // message is incomplete (RFC 9114 §8.1); `headers_seen` (set by an interim too)
        // is NOT sufficient.
        Phase::Headers => Err(H3Error::RequestIncomplete),
      },
      // Mid-frame: a header or payload was truncated by the FIN (malformed).
      _ => Err(H3Error::FrameError),
    }
  }

  /// Whether at least one HEADERS section has completed on the recv half.
  ///
  /// The connection uses this to enforce the CONNECT-tunnel "exactly one HEADERS
  /// exchange" rule: a HEADERS that arrives once a prior section already completed
  /// is a frame-placement violation at the tunnel layer (the general per-stream
  /// interim/trailers acceptance is wired in a later task). The recv FSM itself
  /// allows repeated leading HEADERS (interim 1xx) and a trailing section.
  #[inline]
  pub(crate) fn headers_seen(&self) -> bool {
    self.headers_seen
  }

  /// How much memory waits for the rest of a field section.
  #[cfg(test)]
  pub(crate) const fn held_capacity(&self) -> usize {
    self.held.capacity()
  }

  /// Whether the LEADING message has completed on the recv half — the FSM has left the
  /// leading-HEADERS phase (`Phase::Headers`).
  ///
  /// True once the connection signalled the leading section complete via
  /// [`complete_leading`](Self::complete_leading) (the SERVER's single request or the
  /// CLIENT's FINAL non-interim response), OR a DATA frame began the body, OR trailers
  /// arrived. It is the same "left `Phase::Headers`" predicate [`fin`](Self::fin) keys on
  /// for a clean half-close, exposed for the connection's role/mode-aware
  /// premature-DATA gate: a SERVER's `General` request body legitimately follows the
  /// request HEADERS once the leading section is complete, with no `:status`-derived
  /// response establishment to wait for. An interim 1xx does NOT complete the leading
  /// message (the connection withholds `complete_leading`), so this stays `false` after
  /// interims only — a body before the final still reads as premature.
  #[inline]
  pub(crate) fn leading_complete(&self) -> bool {
    !matches!(self.phase, Phase::Headers)
  }

  /// Signal that the leading message is complete: the connection classified the
  /// just-completed leading HEADERS section as the SERVER's single request or the
  /// CLIENT's FINAL (non-interim) response — NOT an interim 1xx. The FSM cannot decode
  /// `:status`, so this is how it learns the leading message is over and the NEXT
  /// HEADERS section is the trailing section EVEN WITH no intervening DATA (bodyless
  /// trailers, RFC 9114 §4.1). Moves `Phase::Headers → Phase::LeadingDone` (the
  /// post-leading, pre-DATA state); from there a DATA frame begins the body and a
  /// HEADERS section is trailers.
  ///
  /// The connection MUST NOT call this for an interim 1xx leading section (several may
  /// precede the final response): leaving the FSM in `Phase::Headers` keeps a subsequent
  /// interim / the final classified as another leading section.
  ///
  /// Idempotent and frame-boundary-only in practice: the connection signals it right
  /// after a leading section completes, when `cur` is `Cur::None`. It is a no-op in any
  /// phase but `Headers` (a DATA frame may already have moved the FSM to `Body`, e.g.
  /// `[final response][DATA][late signal]` — though the connection signals before the
  /// DATA is processed; and after `LeadingDone` / `Trailers` there is nothing to do), so
  /// it can never reopen a trailing or body phase.
  #[inline]
  pub(crate) fn complete_leading(&mut self) {
    if matches!(self.phase, Phase::Headers) {
      self.phase = Phase::LeadingDone;
    }
  }
}

impl<'a> Items<'a> {
  /// The fed input slice (input lifetime), so a caller that drove the FSM with
  /// [`advance`](Self::advance) can re-derive a DATA chunk's bytes from the reported
  /// offsets independently of any `&mut self` borrow.
  pub(crate) fn input(&self) -> &'a [u8] {
    self.input
  }

  /// How many octets of the input are taken: where the cursor stands.
  pub(crate) const fn taken(&self) -> usize {
    self.pos
  }

  /// Takes the rest of the input unseen, and gives back what the FSM holds: the stream is
  /// not read any more.
  pub(crate) fn give_up(&mut self) {
    self.pos = self.input.len();
    self.hdr_cache.clear();
    let buffer = self.fsm.release();
    self.heads.give_back(buffer);
  }

  /// The stream, which lies in `slot`, waits for a buffer, since
  /// [`advance`](Self::advance) has found none. Its place in the line it gets later: from
  /// here the others are out of reach.
  pub(crate) fn wait(&mut self, slot: Slot) {
    self.fsm.buffer = HeadBuffer::Waits {
      before: None,
      behind: None,
    };
    self.heads.newcomer = Some(slot);
  }

  /// Signal the driven FSM that the leading message is complete (see
  /// [`Stream::complete_leading`]). The connection calls this through the [`Items`] it
  /// already holds (the FSM is borrowed by it), after classifying a completed leading
  /// section as the request / FINAL response, so the next HEADERS section is the trailing
  /// section even with no intervening DATA. A no-op outside the FSM's leading phase.
  pub(crate) fn complete_leading(&mut self) {
    self.fsm.complete_leading();
  }

  /// Whether the driven FSM's leading message has completed (see
  /// [`Stream::leading_complete`]). The connection reads this through the [`Items`] it
  /// already holds (the FSM is borrowed by it) for its role/mode-aware premature-DATA
  /// gate, so it need not re-borrow the FSM separately.
  pub(crate) fn leading_complete(&self) -> bool {
    self.fsm.leading_complete()
  }

  /// Yields a [`HeaderSet`] over the completed field `section` that
  /// [`advance`](Self::advance) reported last.
  ///
  /// When [`advance`](Self::advance) already populated `hdr_cache` for it (the first
  /// HEADERS section, and every promise), returns a cached iterator backed by the section
  /// itself and the append-only Huffman regions in `scratch` without re-running QPACK
  /// parsing or Huffman decoding. Otherwise (non-first sections or sections exceeding
  /// cache or cumulative `scratch` capacity) clears any stale cache entry and falls back
  /// transparently to a fresh streaming decode.
  pub(crate) fn decode_section(&mut self, section: Section) -> Result<HeaderSet<'_>, H3Error> {
    let Self {
      fsm,
      input,
      scratch,
      hdr_cache,
      ..
    } = self;
    let scratch: &mut [u8] = scratch;
    let fs = section.octets(input, &fsm.held);
    if hdr_cache.has_lines_for(fs.len()) {
      let lines = hdr_cache.lines_for(fs.len()).unwrap_or(&[]);
      Ok(qpack::field_lines_from_cache(fs, scratch, lines))
    } else {
      hdr_cache.clear();
      qpack::decode_field_section_into(fs, scratch).map_err(|e| e.to_h3())
    }
  }

  #[cfg(test)]
  pub(crate) fn headers_cached_for(&self, len: usize) -> bool {
    self.hdr_cache.has_lines_for(len)
  }

  #[cfg(test)]
  pub(crate) fn cache_is_empty(&self) -> bool {
    self.hdr_cache.is_empty()
  }

  /// Advances the FSM by one item, returning a borrow-free [`Advanced`] (offsets /
  /// the place of a completed section) rather than a borrowing item. The FSM
  /// state is left positioned PAST the returned item; `Ok(None)` means the fed bytes
  /// are exhausted. Skipped frames (a Huffman/GREASE payload, RFC 9114 §9) are
  /// consumed internally so the caller only ever sees a real HEADERS / DATA item.
  ///
  /// Returning offsets (not borrows) lets a caller loop over items — e.g. to skip an
  /// established-but-empty DATA frame while still passing every DATA frame through the
  /// connection's establishment gate — without a returned borrow crossing the loop
  /// back-edge (which stable NLL rejects); the caller re-derives the borrow via
  /// [`input`](Self::input) / [`decode_section`](Self::decode_section)
  /// once it stops. A completed HEADERS section is fully validated here (the throwaway
  /// QPACK pass), so a malformed section surfaces as `Err` from `advance` regardless of
  /// how the caller re-decodes.
  ///
  /// Enforces the RFC 9114 §4.4 restrictions of an established CONNECT tunnel when
  /// `connect_tunnel_open` is `true`, accepts RFC 9114 §7.2.5 `PUSH_PROMISE` frames
  /// when `allow_push_promise` is `true` (a client's `General` request stream with
  /// server push enabled), and decodes with the RFC 9204 dynamic table that `dyn_ctx`
  /// brings.
  pub(crate) fn advance(
    &mut self,
    connect_tunnel_open: bool,
    allow_push_promise: bool,
    mut dyn_ctx: Option<DynamicDecodeCtx<'_>>,
  ) -> Result<Option<Advanced>, AdvanceError> {
    if let Some(err) = self.fsm.failed {
      return Err(AdvanceError::Protocol(err));
    }
    let res = self.advance_step(connect_tunnel_open, allow_push_promise, dyn_ctx.as_mut());
    let latched = match res {
      Ok(_) | Err(AdvanceError::Blocked(_) | AdvanceError::NoBuffer { .. }) => return res,
      Err(AdvanceError::Protocol(e)) => e,
      Err(AdvanceError::PushPromise) => H3Error::IdError,
      Err(AdvanceError::TooLarge { .. }) => H3Error::ExcessiveLoad,
      Err(AdvanceError::InvalidFieldName) => H3Error::QpackDecompressionFailed,
    };
    self.fsm.failed = Some(latched);
    res
  }

  fn advance_step(
    &mut self,
    connect_tunnel_open: bool,
    allow_push_promise: bool,
    mut dyn_ctx: Option<&mut DynamicDecodeCtx<'_>>,
  ) -> Result<Option<Advanced>, AdvanceError> {
    // Destructure into disjoint field borrows so the borrow checker can see that
    // the input and scratch are separate from the FSM's own state, mirroring the
    // technique in `qpack/decode.rs`.
    let Self {
      fsm,
      input,
      pos,
      scratch,
      hdr_cache,
      limits,
      heads,
    } = self;
    let Stream {
      phase,
      cur,
      headers_seen,
      failed: _,
      hdr_buf,
      hdr_len,
      held,
      buffer,
    } = &mut **fsm;
    let (input, limits) = (*input, *limits);
    let mut hold = Hold {
      held,
      buffer,
      heads,
    };
    loop {
      match *cur {
        Cur::None => {
          // The section before has been read.
          hold.let_go();
          // Assemble a frame header byte-by-byte into `hdr_buf` so a header
          // straddling two reads reassembles and we never over-consume the
          // payload that follows it.
          loop {
            let Some(&b) = input.get(*pos) else {
              return Ok(None); // need more bytes
            };
            *pos = pos.saturating_add(1);
            let slot = hdr_buf
              .get_mut(*hdr_len)
              .ok_or(AdvanceError::Protocol(H3Error::FrameError))?;
            *slot = b;
            *hdr_len = hdr_len.saturating_add(1);
            match frame::decode_header(hdr_buf.get(..*hdr_len).unwrap_or(&[])) {
              // Need another byte to complete the type+length varints.
              Err(FrameError::Truncated(_)) => {
                if *hdr_len >= MAX_HEADER_LEN {
                  // Two 8-byte varints already buffered yet still truncated: the
                  // header is malformed (a varint claims more than 8 bytes).
                  return Err(AdvanceError::Protocol(H3Error::FrameError));
                }
                continue;
              }
              // A malformed varint.
              Err(_) => return Err(AdvanceError::Protocol(H3Error::FrameError)),
              Ok((_, hdr)) => {
                *hdr_len = 0;
                match (&*phase, hdr.kind()) {
                  // A leading HEADERS section: stays in Headers (interim 1xx repeat)
                  // until the connection signals the leading message complete
                  // (`complete_leading` → LeadingDone) or the first DATA frame begins the
                  // body. The connection re-tags each completed leading section by
                  // `:status`, so the FSM keeps reporting `Initial` here.
                  (Phase::Headers, FrameKind::Headers) => {
                    hdr_cache.clear();
                    if is_longer(hdr.length(), limits.bytes) {
                      return Err(AdvanceError::TooLarge { leading: true });
                    }
                    *cur = Cur::Headers {
                      remaining: hdr.length(),
                      trailers: false,
                    };
                  }
                  // First DATA while still in the leading phase (the connection has not
                  // signalled the leading message complete — e.g. DATA arriving after only
                  // interim 1xx responses): the body has begun. DATA before ANY HEADERS is
                  // illegal — guarded by `headers_seen`, since a completed leading HEADERS
                  // keeps the phase in `Headers` until this transition. The connection's
                  // premature-DATA gate separately rejects DATA before the leading message
                  // completed (it never established), so this only ever yields DATA the
                  // gate then judges.
                  (Phase::Headers, FrameKind::Data) if *headers_seen => {
                    let len = hdr.length();
                    *phase = Phase::Body;
                    *cur = if len == 0 {
                      Cur::None
                    } else {
                      Cur::Data { remaining: len }
                    };
                    return Ok(Some(Advanced::DataHeader(len)));
                  }
                  // First DATA after the leading message completed (`complete_leading`):
                  // the body has begun.
                  (Phase::LeadingDone, FrameKind::Data) => {
                    let len = hdr.length();
                    *phase = Phase::Body;
                    *cur = if len == 0 {
                      Cur::None
                    } else {
                      Cur::Data { remaining: len }
                    };
                    return Ok(Some(Advanced::DataHeader(len)));
                  }
                  (Phase::Body, FrameKind::Data) => {
                    let len = hdr.length();
                    *cur = if len == 0 {
                      Cur::None
                    } else {
                      Cur::Data { remaining: len }
                    };
                    return Ok(Some(Advanced::DataHeader(len)));
                  }
                  // RFC 9114 §4.4: once a CONNECT tunnel is established, only DATA
                  // frames are permitted on the stream; any subsequent HEADERS
                  // (including trailers) is connection-fatal H3_FRAME_UNEXPECTED.
                  (_, FrameKind::Headers) if connect_tunnel_open => {
                    return Err(AdvanceError::Protocol(H3Error::FrameUnexpected));
                  }
                  // A HEADERS section after the leading message completed but before any
                  // DATA: BODYLESS trailers (RFC 9114 §4.1 — trailers may follow with no
                  // body). At most one; the LeadingDone→Trailers transition on completion
                  // guards a second one.
                  (Phase::LeadingDone, FrameKind::Headers)
                  // A HEADERS section after the body has begun: trailers (at most one;
                  // the Body→Trailers transition on completion guards a second one).
                  | (Phase::Body, FrameKind::Headers) => {
                    hdr_cache.clear();
                    if is_longer(hdr.length(), limits.bytes) {
                      return Err(AdvanceError::TooLarge { leading: false });
                    }
                    *cur = Cur::Headers {
                      remaining: hdr.length(),
                      trailers: true,
                    };
                  }
                  // DATA before any HEADERS (RFC 9114 §4.1), and nothing may follow
                  // trailers: both are frame-placement violations.
                  (Phase::Headers, FrameKind::Data)
                  | (Phase::Trailers, FrameKind::Headers | FrameKind::Data) => {
                    return Err(AdvanceError::Protocol(H3Error::FrameUnexpected));
                  }
                  // RFC 9114 §4.4: once a CONNECT tunnel is established, known
                  // non-DATA frames such as ORIGIN are H3_FRAME_UNEXPECTED.
                  (_, FrameKind::Origin) if connect_tunnel_open => {
                    return Err(AdvanceError::Protocol(H3Error::FrameUnexpected));
                  }
                  // GREASE / unknown extension frames are ignored (RFC 9114 §9).
                  // RFC 9412 §2.1 / RFC 8336 §2.2: ORIGIN frames on an ordinary
                  // request stream MUST be ignored.
                  (_, FrameKind::Unknown | FrameKind::Origin) => {
                    *cur = Cur::Skip {
                      remaining: hdr.length(),
                    };
                  }
                  // PUSH_PROMISE (RFC 9114 §7.2.5): permitted anywhere on a client
                  // `General` request stream when server push is enabled (and not an
                  // established CONNECT tunnel). Otherwise rejected role-dependently
                  // via `AdvanceError::PushPromise` (`FrameUnexpected` on server /
                  // push stream / CONNECT tunnel; `IdError` when push is disabled).
                  (_, FrameKind::PushPromise) if allow_push_promise && !connect_tunnel_open => {
                    if hdr.length() == 0 {
                      return Err(AdvanceError::Protocol(H3Error::FrameError));
                    }
                    hdr_cache.clear();
                    // The Push ID in front of the section takes up to 8 octets.
                    if is_longer(hdr.length(), limits.bytes.saturating_add(8)) {
                      return Err(AdvanceError::TooLarge { leading: false });
                    }
                    *cur = Cur::PushPromise {
                      remaining: hdr.length(),
                    };
                  }
                  (_, FrameKind::PushPromise) => {
                    return Err(AdvanceError::PushPromise);
                  }
                  // Every remaining type is forbidden on the request stream
                  // (RFC 9114 §7.2 frame placement): SETTINGS / CANCEL_PUSH / GOAWAY
                  // / MAX_PUSH_ID (control-stream frames); PRIORITY_UPDATE
                  // (RFC 9218 §7.2); and the HTTP/2-reserved types (§7.2.8). All
                  // are H3_FRAME_UNEXPECTED.
                  (
                    _,
                    FrameKind::Settings
                    | FrameKind::CancelPush
                    | FrameKind::GoAway
                    | FrameKind::MaxPushId
                    | FrameKind::PriorityUpdateRequest
                    | FrameKind::PriorityUpdatePush
                    | FrameKind::Reserved,
                  ) => {
                    return Err(AdvanceError::Protocol(H3Error::FrameUnexpected));
                  }
                }
                break; // proceed to process `cur`
              }
            }
          }
        }
        Cur::Headers {
          mut remaining,
          trailers,
        } => {
          hdr_cache.clear();
          let start = *pos;
          let section = match take_section(&mut hold, input, pos, &mut remaining) {
            Taken::Whole(section) => section,
            Taken::Part => {
              *cur = Cur::Headers {
                remaining,
                trailers,
              };
              return Ok(None); // need more
            }
            Taken::NoBuffer => return Err(AdvanceError::NoBuffer { leading: !trailers }),
          };
          let fs = section.octets(input, hold.held);
          if let Some(ctx) = dyn_ctx.as_deref_mut()
            && (trailers || !ctx.second_initial_illegal)
            && !is_static_qpack_prefix(fs)
          {
            if let Err(e) = decode_dynamic(ctx, fs, !trailers) {
              if matches!(e, AdvanceError::Blocked(_)) {
                if !hold.keep_whole(input, section) {
                  *pos = start;
                  return Err(AdvanceError::NoBuffer { leading: !trailers });
                }
                *cur = Cur::Headers {
                  remaining: 0,
                  trailers,
                };
              }
              return Err(e);
            }
            *cur = Cur::None;
            *headers_seen = true;
            let kind = if trailers {
              *phase = Phase::Trailers;
              HeadersKind::Trailers
            } else {
              HeadersKind::Initial
            };
            return Ok(Some(Advanced::DynamicHeaders { kind }));
          }
          // Eager-validate and cache the FIRST field section in one pass: the yielded
          // `HeaderSet` is a lazy lending iterator, so a QPACK error in a LATER field
          // line (e.g. a dynamic/post-base reference after a valid `:status`) would
          // otherwise surface only if the driver fully drains it — a driver that reads
          // one field and stops could act on a malformed section. `decode_and_cache`
          // validates every field line up front and records the decoded descriptors into
          // `hdr_cache` (with Huffman bytes appended into `scratch`), so subsequent
          // `decode_section` calls serve from the cache without re-running
          // QPACK parsing or Huffman decoding (falling back seamlessly to streaming if
          // the section exceeds cache capacity or cumulative `scratch` space).
          //
          // A NON-first section (a repeated leading / interim or a trailing HEADERS,
          // i.e. `headers_seen` already set) is NOT eager-validated here: it is
          // reported by placement first, so the caller can apply its own placement
          // policy (the CONNECT tunnel rejects any second HEADERS as
          // `FrameUnexpected`) BEFORE a body decode — matching the legacy
          // reject-on-frame-kind ordering. Such a caller decodes/validates the section
          // itself (via `decode_section` / the validator) only if it accepts
          // the placement.
          if !*headers_seen {
            decode_static(fs, scratch, hdr_cache, limits, !trailers)?;
          }
          // Validation passed (or was deferred): only now commit the phase transition
          // and report where the completed section lies + its placement. It stays there
          // until the next call, so the caller's fresh decode reads it back. A trailing
          // section ends the recv message (Phase::Trailers); a
          // leading section keeps us in Phase::Headers (a later interim 1xx repeats)
          // until the connection signals the leading message complete
          // (`complete_leading` → LeadingDone) or the first DATA frame moves us to
          // Phase::Body.
          *cur = Cur::None;
          *headers_seen = true;
          let kind = if trailers {
            *phase = Phase::Trailers;
            HeadersKind::Trailers
          } else {
            HeadersKind::Initial
          };
          return Ok(Some(Advanced::Headers { section, kind }));
        }
        Cur::PushPromise { mut remaining } => {
          hdr_cache.clear();
          let start = *pos;
          let payload = match take_section(&mut hold, input, pos, &mut remaining) {
            Taken::Whole(payload) => payload,
            Taken::Part => {
              *cur = Cur::PushPromise { remaining };
              return Ok(None);
            }
            Taken::NoBuffer => return Err(AdvanceError::NoBuffer { leading: false }),
          };
          let octets = payload.octets(input, hold.held);
          let (push_id, fs) = frame::split_push_promise(octets).map_err(AdvanceError::Protocol)?;
          if let Some(ctx) = dyn_ctx.as_deref_mut()
            && !is_static_qpack_prefix(fs)
          {
            if let Err(e) = decode_dynamic(ctx, fs, false) {
              if matches!(e, AdvanceError::Blocked(_)) {
                if !hold.keep_whole(input, payload) {
                  *pos = start;
                  return Err(AdvanceError::NoBuffer { leading: false });
                }
                *cur = Cur::PushPromise { remaining: 0 };
              }
              return Err(e);
            }
            *cur = Cur::None;
            return Ok(Some(Advanced::DynamicPushPromise { push_id }));
          }
          decode_static(fs, scratch, hdr_cache, limits, false)?;
          let section = payload.skip(octets.len().saturating_sub(fs.len()));
          *cur = Cur::None;
          return Ok(Some(Advanced::PushPromise { push_id, section }));
        }
        Cur::Data { remaining } => {
          // A zero-length DATA frame yields ONE empty occurrence, then advances.
          // The non-empty path sets `cur` to `Cur::None` directly once a payload
          // completes, so this branch is reached only for a length-0 DATA header.
          // Reporting an empty `Data { start == end }` here (rather than silently
          // skipping) makes every DATA frame — even an empty one — a real DATA
          // occurrence the connection's establishment gate sees exactly once;
          // advancing `cur` to `Cur::None` first means the next call resumes at a
          // frame boundary, so a zero-length DATA on an empty buffer never sticks at
          // `Cur::Data { remaining: 0 }`.
          if remaining == 0 {
            *cur = Cur::None;
            return Ok(Some(Advanced::Data {
              start: *pos,
              end: *pos,
            }));
          }
          let avail = input.len().saturating_sub(*pos);
          if avail == 0 {
            return Ok(None);
          }
          let take = usize::try_from(remaining).unwrap_or(usize::MAX).min(avail);
          let start = *pos;
          let end = pos
            .checked_add(take)
            .ok_or(AdvanceError::Protocol(H3Error::FrameError))?;
          // Bounds-check the chunk range now so the caller's `input.get(start..end)`
          // re-slice cannot fail.
          let _ = input
            .get(start..end)
            .ok_or(AdvanceError::Protocol(H3Error::FrameError))?;
          *pos = end;
          let taken = u64::try_from(take).unwrap_or(u64::MAX);
          let remaining = remaining.saturating_sub(taken);
          *cur = if remaining == 0 {
            Cur::None
          } else {
            Cur::Data { remaining }
          };
          return Ok(Some(Advanced::Data { start, end }));
        }
        Cur::Skip { remaining } => {
          let avail = input.len().saturating_sub(*pos);
          let take = usize::try_from(remaining).unwrap_or(usize::MAX).min(avail);
          let end = pos
            .checked_add(take)
            .ok_or(AdvanceError::Protocol(H3Error::FrameError))?;
          *pos = end;
          let taken = u64::try_from(take).unwrap_or(u64::MAX);
          let remaining = remaining.saturating_sub(taken);
          if remaining == 0 {
            *cur = Cur::None; // loop to the next frame
          } else {
            *cur = Cur::Skip { remaining };
            return Ok(None);
          }
        }
      }
    }
  }
}

#[cfg(test)]
mod tests;
