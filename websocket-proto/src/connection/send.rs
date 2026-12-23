//! The send side: zero-queue application encodes plus the inline queue for
//! protocol-generated control frames.

use super::{Connection, Lifecycle, role::Role};
use crate::{
  constants::MAX_CONTROL_PAYLOAD,
  error::BufferTooSmallDetail,
  frame::{CloseCode, FrameHeader, Opcode, encode_close_payload, mask},
  time::Instant,
};
use core::ops::Range;
use derive_more::{Display, IsVariant, TryUnwrap};

/// Detail payload: the bytes before an in-place payload cannot hold the frame
/// header it needs.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Display)]
#[display(
  "headroom too small: the frame header needs {needed} bytes before the payload, had {have}"
)]
pub struct HeadroomTooSmallDetail {
  needed: usize,
  have: usize,
}

impl HeadroomTooSmallDetail {
  /// Creates a new detail from the header length and the headroom there was.
  #[inline(always)]
  pub const fn new(needed: usize, have: usize) -> Self {
    Self { needed, have }
  }

  /// Bytes the frame header needs before the payload (2–14).
  #[inline(always)]
  pub const fn needed(&self) -> usize {
    self.needed
  }

  /// Bytes there were before the payload: the payload range's start.
  #[inline(always)]
  pub const fn have(&self) -> usize {
    self.have
  }
}

/// Errors from the application-send encoders.
#[derive(Debug, Clone, Eq, PartialEq, IsVariant, TryUnwrap, thiserror::Error)]
#[try_unwrap(ref)]
#[non_exhaustive]
pub enum EncodeError {
  /// The output buffer cannot hold the frame. From an in-place encoder, the
  /// payload range ends past the end of the buffer.
  #[error("{0}")]
  BufferTooSmall(BufferTooSmallDetail),

  /// An in-place encoder was given too little room before the payload for the
  /// frame header. Growing the buffer does not help; moving the payload, or
  /// staging it behind [`MAX_FRAME_HEADER`](crate::constants::MAX_FRAME_HEADER)
  /// bytes, does.
  #[error("{0}")]
  HeadroomTooSmall(HeadroomTooSmallDetail),

  /// An in-place encoder was given a payload range that starts after it ends.
  #[error("payload range starts after it ends")]
  InvalidPayloadRange,

  /// Control payloads are capped at 125 bytes (RFC 6455 §5.5).
  #[error("control payload exceeds 125 bytes")]
  ControlTooLong,

  /// A continuation was encoded with no fragmented message in progress, or
  /// a new data message started mid-fragmentation.
  #[error("fragmentation sequence violation")]
  FragmentSequence,

  /// Outbound text payload bytes are not valid UTF-8 (RFC 6455 §8.1). A single
  /// fragment may legally end mid-codepoint (§5.6 splits a character across
  /// frames), but the assembled message must be valid: a `fin` fragment is
  /// rejected unless it lands on a character boundary. The fragmentation state
  /// is left unchanged, so the caller may retry the same fragment with
  /// corrected bytes.
  #[error("outbound text payload is not valid UTF-8")]
  InvalidUtf8,

  /// The close handshake is underway (or done); data sends are over.
  #[error("connection is closing or closed")]
  Closing,

  /// The close code is not sendable on the wire.
  #[error("close code is not sendable")]
  InvalidCloseCode,

  /// The close reason exceeds 123 bytes.
  #[error("close reason too long")]
  ReasonTooLong,

  /// `now` is earlier than an instant this connection has already been given.
  /// See [`Connection::poll_transmit`].
  #[error("`now` is earlier than an instant this connection has already been given")]
  ClockWentBackwards,

  /// Compressed send was requested but permessage-deflate was not negotiated,
  /// or the outbound window-bits negotiated below 15 (miniz_oxide cannot bound
  /// its 32 KiB compression window to fewer bits — RFC-legal to send plain
  /// instead).
  ///
  /// Also returned if the compressor fails, which happens only when the buffer
  /// for its output cannot grow. Nothing was sent and the compressor was
  /// dropped, so the next compressed message starts a fresh one with no
  /// history; this one may be sent plain.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  #[error(
    "permessage-deflate unavailable: not negotiated, window bits < 15, or compressor failure"
  )]
  CompressionUnavailable,
}

/// Outbound fragmentation state.
///
/// Text carries the streaming UTF-8 validator (the same one the receive path
/// uses) across the fragments of one message: §5.6 lets a fragment end
/// mid-codepoint, so only the assembled message must be valid, and the
/// incremental validator is exactly the right shape — feed each fragment, and
/// require a character boundary at `fin`.
#[derive(Debug, Clone)]
pub(crate) enum SendMessageState {
  /// Between messages.
  Idle,
  /// Inside a text message, validating its payload bytes as UTF-8.
  InText(crate::utf8::Utf8Validator),
  /// Inside a binary message (arbitrary bytes; no validation).
  InBinary,
}

/// The outbound control frames awaiting [`Connection::poll_transmit`].
///
/// **Two slots, not one, and the second is a conformance requirement rather
/// than a convenience.** An earlier revision of this crate merged them, on the
/// reasoning that `poll_transmit` drained a queued close first and answered
/// `None` for ever after, so an owed pong could never reach the wire anyway.
/// That reasoning described the code and not RFC 6455: §5.5.2 (line 2042 of
/// `.rfc-cache/rfc6455.txt`) makes the Pong a MUST that runs until *this*
/// endpoint "already received a Close frame", and a close this endpoint SENT is
/// not one it received. §5.5.3 (line 2064) permits answering only the most
/// recently processed Ping; it does not permit answering none. So the machine
/// has to be able to hold a queued close and an owed pong at the same time, and
/// two slots is what that costs — 254 bytes rather than 127. A smaller
/// `Connection` does not license a nonconformance.
///
/// Application-sent control frames do not come through here at all:
/// `encode_ping` / `encode_pong` serialize straight into the caller's buffer.
///
/// `Debug` is derived for tests alone, as the whole-state oracle a refused call
/// is compared against. It prints the queued close's and the owed pong's
/// payloads, so no build outside the tests has it: `Connection`'s own `Debug`
/// reads the flags out of this state itself.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct SendState {
  pub(crate) message: SendMessageState,
  /// The close frame queued by the protocol or the application. Ordered against
  /// [`Self::pending_pong`] by QUEUE TIME, not by priority — see
  /// [`Connection::poll_transmit`] and [`Self::pongs_before_close`].
  pub(crate) pending_close: Option<([u8; MAX_CONTROL_PAYLOAD], u8)>,
  /// The pong owed for the most recently processed ping (§5.5.3). On the heap
  /// tiers `RecvState::pong_overflow` queues the ones behind it.
  pub(crate) pending_pong: Option<([u8; MAX_CONTROL_PAYLOAD], u8)>,
  /// How many owed pongs were queued BEFORE the close was, and so drain ahead
  /// of it. Frozen by `queue_close` and only decremented from there — by drains
  /// and by shedding — so a Ping arriving after the close cannot join the group
  /// on its own, which is what bounds the close. The one exception is the
  /// epoch boundary: the peer's Close arriving with ours still queued
  /// recomputes this ONCE from the live queue and turns the connection
  /// terminal, so it cannot grow again. See [`Connection::poll_transmit`] for
  /// the ordering it implements, both epochs' bounds, and why a counter rather
  /// than a flag.
  pub(crate) pongs_before_close: u8,
  pub(crate) close_sent: bool,
  /// The close code from the first `queue_close` call (for `handle_timeout`).
  pub(crate) queued_code: Option<CloseCode>,
  /// A keepalive ping is pending (empty payload).
  pub(crate) pending_ping: bool,
  /// Outbound permessage-deflate compressor, created lazily on the first
  /// compressed send. Boxed to keep `SendState` small.
  #[cfg(feature = "deflate")]
  pub(crate) deflate: Option<std::boxed::Box<compress::CompressorBox>>,
}

impl SendState {
  pub(crate) fn new() -> Self {
    Self {
      message: SendMessageState::Idle,
      pending_close: None,
      pending_pong: None,
      pongs_before_close: 0,
      close_sent: false,
      queued_code: None,
      pending_ping: false,
      #[cfg(feature = "deflate")]
      deflate: None,
    }
  }

  /// Queues a close frame payload (best effort; oversized reasons are
  /// truncated at a char boundary by the caller before queueing). The first
  /// queued close wins — a later one (e.g. an echo after we already sent our
  /// own close) is dropped.
  ///
  /// It does not touch the pong slot. The two frames are independent
  /// obligations: §5.5.1 (line 2002) bans further *data* frames after a Close,
  /// not control frames, and §5.5.2's Pong MUST runs until a Close is
  /// RECEIVED.
  pub(crate) fn queue_close(&mut self, code: CloseCode, reason: &str, queued_behind: usize) {
    if self.pending_close.is_some() {
      return;
    }
    // Freeze the pongs already owed. They drain ahead of this close; anything a
    // later Ping owes drains behind it. `queued_behind` is what
    // `RecvState::queued_pongs` reports — zero on the bare tier, which has no
    // queue — and the slot itself is the `+1`.
    let owed = usize::from(self.pending_pong.is_some()).saturating_add(queued_behind);
    self.pongs_before_close = u8::try_from(owed).unwrap_or(u8::MAX);
    let mut payload = [0u8; MAX_CONTROL_PAYLOAD];
    let len = match encode_close_payload(code, reason, &mut payload) {
      Ok(n) => n,
      Err(_) => encode_close_payload(code, "", &mut payload).unwrap_or_default(),
    };
    self.pending_close = Some((payload, u8::try_from(len).unwrap_or(0)));
    self.queued_code = Some(code);
  }

  /// Replaces an EARLIER queued close with this failure close. The receive
  /// path's `fail` is the only caller: the failure code is what must reach the
  /// wire, or a peer would see the benign close of a connection we are failing.
  ///
  /// Nothing is left queued ahead of it: the receive path's `fail` clears the
  /// owed pongs first, because §7.1.7 (line 2399 of `.rfc-cache/rfc6455.txt`)
  /// has an endpoint instructed to _Fail the WebSocket Connection_ proceed to
  /// close it and "MUST NOT continue to attempt to process data". Passing `0`
  /// here says the same thing about the ordering group.
  pub(crate) fn force_close(&mut self, code: CloseCode) {
    self.pending_close = None;
    self.queued_code = None;
    self.queue_close(code, "", 0);
  }

  /// Records the pong owed for a received ping, replacing one already owed —
  /// §5.5.3 (line 2064) permits answering "only the most recently processed
  /// Ping frame", which is what the single slot does on the bare tier. A queued
  /// close is not consulted: it is a different frame with its own slot.
  pub(crate) fn offer_pong(&mut self, payload: [u8; MAX_CONTROL_PAYLOAD], len: u8) {
    // Replacing an occupied slot SHEDS drain position 0. If a close is queued,
    // position 0 is inside the frozen prefix whenever that prefix is non-empty,
    // so the prefix loses an entry and must shrink with it — otherwise the
    // replacement (a post-close pong by identity) inherits the departed one's
    // place ahead of the close. `saturating_sub` IS the "iff the prefix is
    // non-empty" condition; a separate `>= 1` guard would restate it and be a
    // guard with no subject.
    //
    // On the heap tiers this branch never fires: `queue_pong` reaches
    // `offer_pong` only with an empty slot. One site serves both tiers with no
    // `cfg`, and a decrement outside a close window is harmless — `queue_close`
    // recomputes the count from the live queue, and `poll_transmit` reads it
    // only while a close is waiting.
    if self.pending_pong.replace((payload, len)).is_some() {
      self.pongs_before_close = self.pongs_before_close.saturating_sub(1);
    }
  }
}

/// The kind of data frame being encoded by [`Connection::encode_fragment`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, derive_more::IsVariant)]
#[non_exhaustive]
pub enum FragmentKind {
  /// The first fragment of a text message.
  TextStart,
  /// The first fragment of a binary message.
  BinaryStart,
  /// A middle/final continuation fragment.
  Continue,
}

impl FragmentKind {
  /// Stable lowercase name.
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::TextStart => "text_start",
      Self::BinaryStart => "binary_start",
      Self::Continue => "continue",
    }
  }

  /// The wire opcode plus whether this fragment STARTS a message.
  const fn into_parts(self) -> (Opcode, bool) {
    match self {
      Self::TextStart => (Opcode::Text, true),
      Self::BinaryStart => (Opcode::Binary, true),
      Self::Continue => (Opcode::Continuation, false),
    }
  }
}

/// A serialized frame header for vectored writes
/// (`writev([header.as_slice(), payload])`).
///
/// `Debug` prints the header's length and never its bytes, which end in a
/// client's masking key.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct EncodedHeader {
  buf: [u8; crate::constants::MAX_FRAME_HEADER],
  len: u8,
}

impl core::fmt::Debug for EncodedHeader {
  /// The header's length; never its bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("EncodedHeader")
      .field("len", &self.len)
      .finish_non_exhaustive()
  }
}

impl EncodedHeader {
  /// The header bytes (2–14).
  pub fn as_slice(&self) -> &[u8] {
    self.buf.get(..usize::from(self.len)).unwrap_or(&self.buf)
  }
}

impl<I, Ro> Connection<I, Ro>
where
  Ro: Role,
{
  /// Exact canonical frame-header length (2–14 bytes) for this role and
  /// `payload_len` (RFC 6455 §5.2).
  ///
  /// Use this when the payload size is known ahead of time to reserve the exact
  /// minimum headroom before calling [`encode_binary_in_place`],
  /// [`encode_text_in_place`], [`encode_fragment_in_place`],
  /// [`encode_ping_in_place`], or [`encode_pong_in_place`]. When the payload
  /// size is not known up front, reserve
  /// [`MAX_FRAME_HEADER`](crate::constants::MAX_FRAME_HEADER) (14 bytes), which
  /// always suffices for any role and length.
  ///
  /// [`encode_binary_in_place`]: Connection::encode_binary_in_place
  /// [`encode_text_in_place`]: Connection::encode_text_in_place
  /// [`encode_fragment_in_place`]: Connection::encode_fragment_in_place
  /// [`encode_ping_in_place`]: Connection::encode_ping_in_place
  /// [`encode_pong_in_place`]: Connection::encode_pong_in_place
  #[inline]
  pub const fn frame_header_len(payload_len: usize) -> usize {
    let ext: usize = if payload_len <= 125 {
      0
    } else if payload_len <= 65_535 {
      2
    } else {
      8
    };
    let mask: usize = if Ro::EXPECT_MASKED_INBOUND { 0 } else { 4 };
    2usize.saturating_add(ext).saturating_add(mask)
  }
}

impl<I, Ro> Connection<I, Ro>
where
  I: Instant,
  Ro: Role,
{
  /// Encodes a whole unfragmented text message into `out`.
  pub fn encode_text(&mut self, payload: &str, out: &mut [u8]) -> Result<usize, EncodeError> {
    self.encode_data(Opcode::Text, true, true, payload.as_bytes(), out)
  }

  /// Encodes a whole unfragmented binary message into `out`.
  pub fn encode_binary(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, EncodeError> {
    self.encode_data(Opcode::Binary, true, true, payload, out)
  }

  /// Encodes one fragment. Sequencing is tracked: a `*Start` requires no
  /// message in progress; `Continue` requires one; `fin` ends it.
  pub fn encode_fragment(
    &mut self,
    kind: FragmentKind,
    fin: bool,
    payload: &[u8],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    let (opcode, starting) = kind.into_parts();
    self.encode_data(opcode, starting, fin, payload, out)
  }

  /// The vectored-write twin of [`encode_fragment`]: masks `payload` **in
  /// place** (clients; servers leave it untouched) and returns the frame
  /// header for the driver to write first —
  /// `writev([header.as_slice(), payload])`. Same lifecycle and sequencing
  /// rules.
  ///
  /// [`encode_fragment`]: Connection::encode_fragment
  // `#[inline]` here is load-bearing for `tests/no_panic.rs`, not a codegen
  // guess. This crate's `no-panic` step runs WITHOUT fat LTO on purpose (see
  // that file's LTO section and the `no-panic` job): its shims wrap leaves that
  // inline into the shim under the default profile, and the missing LTO is what
  // the lie-check's reason-grep stands on. The `prepare_*` shims wrap a
  // GENERIC method whose tree spans several functions, and without this
  // annotation the release link reds with `ERROR[no-panic]: detected panic in
  // function `shim_prepare_text`` and the same for `shim_prepare_binary` —
  // core's panic paths are still separate codegen units. MEASURED, by bisecting
  // the set: `plan_data_send` alone still reds both shims; `prepare_fragment` +
  // `plan_data_send` links clean; so those two are the minimum and the two
  // one-line forwarders below carry it as well, because a proof that depends on
  // the optimizer's CGU placement for a one-liner is a proof on a knife edge.
  // (`CARGO_PROFILE_RELEASE_LTO=fat` also links clean, which is how the failure
  // was identified as cross-CGU opacity rather than a real panic edge — but
  // moving this crate's step to fat LTO is exactly what its comments forbid.)
  #[inline]
  pub fn prepare_fragment(
    &mut self,
    kind: FragmentKind,
    fin: bool,
    payload: &mut [u8],
  ) -> Result<EncodedHeader, EncodeError> {
    let (opcode, starting) = kind.into_parts();
    // Validate (lifecycle, sequencing, and outbound text UTF-8) BEFORE writing
    // any header bytes or masking the payload in place: on rejection the
    // payload buffer stays byte-identical and the fragmentation state unchanged,
    // so the caller can retry the same fragment with corrected bytes.
    let next = self.plan_data_send(opcode, starting, fin, payload)?;

    let key = self.role.next_mask();
    let header = FrameHeader::new(opcode, u64::try_from(payload.len()).unwrap_or(u64::MAX))
      .with_fin(fin)
      .with_mask(key);
    let mut buf = [0u8; crate::constants::MAX_FRAME_HEADER];
    let len = match header.encode(&mut buf) {
      Ok(n) => n,
      // Unreachable: the buffer is MAX_FRAME_HEADER and the length is a
      // usize (never exceeds the §5.2 maximum).
      Err(_) => {
        return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
          crate::constants::MAX_FRAME_HEADER,
          0,
        )));
      }
    };
    if let Some(k) = key {
      mask(payload, k, 0);
    }
    self.send.message = next;
    Ok(EncodedHeader {
      buf,
      len: u8::try_from(len).unwrap_or(0),
    })
  }

  /// A whole unfragmented **binary** message with no payload copy: the
  /// zero-copy twin of [`encode_binary`](Connection::encode_binary).
  ///
  /// This is the path a vectored driver wants. `encode_binary` copies the
  /// payload into `out` behind the header; this masks `payload` **in place**
  /// (clients; servers leave it untouched) and hands back the header for the
  /// driver to write first — `writev([header.as_slice(), payload])`, or an
  /// `io_uring` `IORING_OP_WRITEV` over the same two iovecs. For a 64 KiB
  /// message that is 64 KiB of `memcpy` per send that does not happen.
  ///
  /// It is exactly `prepare_fragment(FragmentKind::BinaryStart, true, payload)`
  /// and exists because that spelling reads like fragmentation when what it
  /// says is "one whole message". The lifecycle and sequencing rules are
  /// [`prepare_fragment`](Connection::prepare_fragment)'s, unchanged: a whole
  /// message is a `*Start` that is also `fin`, so it requires no message in
  /// progress and leaves none.
  ///
  /// Rejection leaves `payload` byte-identical and the fragmentation state
  /// unchanged — everything fallible is checked before a byte is masked — so
  /// the same buffer can be retried.
  #[inline]
  pub fn prepare_binary(&mut self, payload: &mut [u8]) -> Result<EncodedHeader, EncodeError> {
    self.prepare_fragment(FragmentKind::BinaryStart, true, payload)
  }

  /// A whole unfragmented **text** message with no payload copy: the zero-copy
  /// twin of [`encode_text`](Connection::encode_text). See
  /// [`prepare_binary`](Connection::prepare_binary) for what "no copy" buys and
  /// how the header is written.
  ///
  /// **The payload is `&mut [u8]`, not `&str`**, and the difference is forced
  /// rather than chosen: masking rewrites the bytes in place, and a masked
  /// UTF-8 string is not UTF-8 — writing those bytes through a `&mut str` would
  /// break the type's invariant, which this crate cannot do at all
  /// (`forbid(unsafe_code)`) and should not do in any case. Validity is checked
  /// instead: the bytes must be valid UTF-8 (RFC 6455 §8.1) and the message
  /// must end on a character boundary, both BEFORE anything is masked, so a
  /// rejected send leaves the buffer byte-identical for a retry. Pass
  /// `some_string.as_bytes()` through a mutable buffer you own.
  #[inline]
  pub fn prepare_text(&mut self, payload: &mut [u8]) -> Result<EncodedHeader, EncodeError> {
    self.prepare_fragment(FragmentKind::TextStart, true, payload)
  }

  /// Frames one data fragment **in place** inside `buf` with zero payload copy
  /// and returns the contiguous wire-frame byte range `start..payload.end`.
  ///
  /// The caller stages the unframed payload in `buf[payload]` and leaves at
  /// least [`frame_header_len`](Connection::frame_header_len)`(payload.len())`
  /// bytes of headroom in `buf[..payload.start]` (or
  /// [`MAX_FRAME_HEADER`](crate::constants::MAX_FRAME_HEADER) when the payload
  /// length is not known ahead of time). On success, the canonical 2–14 byte
  /// header is written into `buf[start..payload.start]` and client payloads are
  /// masked in place (servers leave the payload untouched).
  ///
  /// **Only `buf[payload]` is payload.** Bytes before `start`, and bytes from
  /// `payload.end` on, are never read, changed or sent, and the returned range
  /// ends at `payload.end`. A fixed slot that still holds an earlier message
  /// past this one keeps those bytes, and none of them reaches the wire.
  ///
  /// This is the single-buffer zero-copy counterpart to [`prepare_fragment`]:
  /// unlike vectored `writev`, it produces one contiguous slice suited to
  /// completion-based transports (`io_uring` fixed/registered buffers) and
  /// ring-buffer or TLS writers.
  ///
  /// # The headroom must be free
  ///
  /// The header overwrites the bytes just before `payload.start`, so those
  /// bytes must hold nothing still to be sent. That matters when one staged
  /// message goes out as several fragments of the same buffer: the second
  /// fragment's header lands on the last bytes of the first fragment's
  /// payload. A sent fragment's bytes are not free until its send has
  /// completed (for `io_uring`'s `SEND_ZC`, until the notification arrives).
  ///
  /// # On a client, a success uses the payload up
  ///
  /// A client masks `buf[payload]` in place with a fresh key. Keep the
  /// returned range until those bytes are sent, and send them from there. To
  /// encode the same message again, after a send that wrote nothing for
  /// instance, put the plain payload back in `buf[payload]` first: encoding the
  /// masked bytes masks them twice, and the peer receives a valid frame with
  /// the wrong payload.
  ///
  /// # Errors
  ///
  /// Always emits an uncompressed frame (RSV1 cleared). Lifecycle, fragmentation
  /// sequencing, and RFC 6455 §8.1 UTF-8 rules match [`encode_fragment`]. The
  /// range is checked right after the lifecycle, and the headroom once the
  /// sequencing and the UTF-8 have passed:
  ///
  /// - [`EncodeError::InvalidPayloadRange`] when `payload.start > payload.end`;
  /// - [`EncodeError::BufferTooSmall`] with `(payload.end, buf.len())` when the
  ///   range ends past the buffer;
  /// - [`EncodeError::HeadroomTooSmall`] with `(header_len, payload.start)`
  ///   when the bytes before the payload are fewer than the header needs.
  ///
  /// On any error, `buf` is left byte-identical, the masking-key RNG is not
  /// advanced, and the fragmentation state is unchanged so the caller may
  /// retry.
  ///
  /// [`prepare_fragment`]: Connection::prepare_fragment
  /// [`encode_fragment`]: Connection::encode_fragment
  #[inline]
  pub fn encode_fragment_in_place(
    &mut self,
    kind: FragmentKind,
    fin: bool,
    buf: &mut [u8],
    payload: Range<usize>,
  ) -> Result<Range<usize>, EncodeError> {
    if !matches!(self.lifecycle, Lifecycle::Open) {
      return Err(EncodeError::Closing);
    }
    let staged = in_place_payload(buf, &payload)?;
    let (opcode, starting) = kind.into_parts();
    let next = self.plan_data_send(opcode, starting, fin, staged)?;
    let range = self.write_frame_in_place(opcode, fin, buf, payload)?;
    self.send.message = next;
    Ok(range)
  }

  /// A whole unfragmented **binary** message framed **in place** inside `buf`
  /// with zero payload copy: the single-buffer twin of [`prepare_binary`] and
  /// [`encode_binary`].
  ///
  /// Equivalent to
  /// `encode_fragment_in_place(FragmentKind::BinaryStart, true, buf, payload)`.
  /// See [`encode_fragment_in_place`] for headroom sizing, what the returned
  /// range covers, what a client must keep, and the errors, each of which
  /// leaves `buf`, the masking-key RNG and the fragmentation state as they
  /// were.
  ///
  /// [`prepare_binary`]: Connection::prepare_binary
  /// [`encode_binary`]: Connection::encode_binary
  /// [`encode_fragment_in_place`]: Connection::encode_fragment_in_place
  #[inline]
  pub fn encode_binary_in_place(
    &mut self,
    buf: &mut [u8],
    payload: Range<usize>,
  ) -> Result<Range<usize>, EncodeError> {
    self.encode_fragment_in_place(FragmentKind::BinaryStart, true, buf, payload)
  }

  /// A whole unfragmented **text** message framed **in place** inside `buf`
  /// with zero payload copy: the single-buffer twin of [`prepare_text`] and
  /// [`encode_text`].
  ///
  /// Equivalent to
  /// `encode_fragment_in_place(FragmentKind::TextStart, true, buf, payload)`.
  /// Validates UTF-8 on `buf[payload]` (RFC 6455 §8.1) before writing the
  /// header or masking; on rejection `buf` is left byte-identical. See
  /// [`encode_fragment_in_place`] for headroom sizing, what the returned range
  /// covers, what a client must keep, and the other errors.
  ///
  /// [`prepare_text`]: Connection::prepare_text
  /// [`encode_text`]: Connection::encode_text
  /// [`encode_fragment_in_place`]: Connection::encode_fragment_in_place
  #[inline]
  pub fn encode_text_in_place(
    &mut self,
    buf: &mut [u8],
    payload: Range<usize>,
  ) -> Result<Range<usize>, EncodeError> {
    self.encode_fragment_in_place(FragmentKind::TextStart, true, buf, payload)
  }

  /// Encodes a ping with an application payload (≤ 125 bytes).
  pub fn encode_ping(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, EncodeError> {
    self.encode_control(Opcode::Ping, payload, out)
  }

  /// Encodes an unsolicited pong (§5.5.3 allows them).
  pub fn encode_pong(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, EncodeError> {
    self.encode_control(Opcode::Pong, payload, out)
  }

  /// Encodes a ping with an application payload (≤ 125 bytes) **in place**
  /// inside `buf`: the payload is `buf[payload]`, and `buf[..payload.start]`
  /// provides headroom (at least 2 bytes for servers, 6 bytes for clients).
  ///
  /// Returns the contiguous wire-frame byte range `start..payload.end`; bytes
  /// from `payload.end` on are never read, changed or sent. Allowed
  /// mid-fragmentation and in `CloseSent`, refused with [`EncodeError::Closing`]
  /// once terminal. The range errors, and what a client must keep, are
  /// [`encode_fragment_in_place`](Connection::encode_fragment_in_place)'s. On
  /// any error, `buf` and the masking-key RNG are untouched.
  #[inline]
  pub fn encode_ping_in_place(
    &mut self,
    buf: &mut [u8],
    payload: Range<usize>,
  ) -> Result<Range<usize>, EncodeError> {
    self.encode_control_in_place(Opcode::Ping, buf, payload)
  }

  /// Encodes an unsolicited pong (§5.5.3 allows them; ≤ 125 bytes) **in place**
  /// inside `buf`: the payload is `buf[payload]`, and `buf[..payload.start]`
  /// provides headroom (at least 2 bytes for servers, 6 bytes for clients).
  ///
  /// Returns the contiguous wire-frame byte range `start..payload.end`; bytes
  /// from `payload.end` on are never read, changed or sent. Allowed
  /// mid-fragmentation and in `CloseSent`, refused with [`EncodeError::Closing`]
  /// once terminal. The range errors, and what a client must keep, are
  /// [`encode_fragment_in_place`](Connection::encode_fragment_in_place)'s. On
  /// any error, `buf` and the masking-key RNG are untouched.
  #[inline]
  pub fn encode_pong_in_place(
    &mut self,
    buf: &mut [u8],
    payload: Range<usize>,
  ) -> Result<Range<usize>, EncodeError> {
    self.encode_control_in_place(Opcode::Pong, buf, payload)
  }

  /// Drains one queued protocol frame (owed pong → close → keepalive ping) into
  /// `out`. Returns the byte count, or `None` when nothing is pending. Arms
  /// `close_deadline` at the moment the close frame actually drains.
  ///
  /// Answers [`EncodeError::ClockWentBackwards`] when `now` is EARLIER than an
  /// instant already handed to this connection; an equal instant is fine, and
  /// the refusal writes nothing and dequeues nothing. The rule, and the
  /// `assert-contracts` exception to "returns rather than panics", is on
  /// [`crate::time::Instant`].
  ///
  /// # The order, derived
  ///
  /// **Queue-time first-in-first-out between the two slots.** Whichever of the
  /// owed pong and the queued close was queued first drains first, and a Ping
  /// that arrives after `close()` cannot overtake the Close — until the peer's
  /// own Close arrives with ours still queued, which promotes every surviving
  /// echo ahead of it exactly once (see the two-epoch bound below). Neither
  /// RFC 6455 clause forbids either order — §5.5.1 (line 2002 of
  /// `.rfc-cache/rfc6455.txt`) bans only further *data* frames after a Close —
  /// so the order is chosen, and it is chosen for liveness:
  ///
  /// * §5.5.2 (line 2043) asks for the Pong "as soon as is practical", and for
  ///   a Ping received while our Close was queued but not yet on the wire, the
  ///   next frame written IS the earliest practical one. So a pre-close pong
  ///   goes first.
  /// * But **unconditional** pong priority permits unbounded Close starvation.
  ///   A driver that alternates one inbound Ping with exactly one
  ///   `poll_transmit` emits a Pong every time and never reaches its Close, so
  ///   `close_deadline` never arms. The queue cap does not help: only one pong
  ///   is outstanding at a time. This crate cannot assume a drain-to-`None`
  ///   schedule — the public API neither enforces nor can express one.
  ///
  /// # The invariant, on every tier
  ///
  /// While a close is queued and undrained, **the first `pongs_before_close`
  /// entries in drain order are exactly the surviving pongs that were queued
  /// before it.** Drain order is the slot (position 0), then `pong_overflow`
  /// front to back (positions 1..). Three things maintain it, and the third is
  /// the one an earlier revision was missing:
  ///
  /// * `queue_close` FREEZES the count from the live queue;
  /// * a drain DECREMENTS it;
  /// * and SHEDDING an entry that lies inside the prefix decrements it too —
  ///   `offer_pong` when it replaces an occupied slot (position 0, the bare
  ///   tier), and `queue_pong` when a full overflow queue evicts its front
  ///   (position 1, the heap tiers). Without that, the replacement inherits the
  ///   departed entry's place ahead of the close, and the invariant is false
  ///   exactly on the tiers capable of replacement. §5.5.3 (line 2064) permits
  ///   dropping the older echo; it does not permit the newer one to overtake
  ///   the close.
  ///
  /// # The bound, in two epochs
  ///
  /// The count is frozen at `close()` and only SHRINKS — by drains and by
  /// shedding — while ours is the only Close in play. It is NOT monotone over
  /// the connection's life, and a bound stated as if it were is false:
  /// `Events::step` RECOMPUTES it once, from the live queue, when the peer's
  /// Close arrives with our close still queued. `close(); 17 Pings; peer Close`
  /// takes it from 0 to 17 and moves the Close from poll 1 to poll 18. The
  /// promotion is deliberate — those echoes were owed for Pings that arrived
  /// before the peer's Close, §5.5.2 does not let a later Close cancel an
  /// obligation that already existed, and there is still a frame ahead of them
  /// to be written — so the bound is stated from each epoch's start instead:
  ///
  /// * **Before any peer Close:** the Close is emitted within
  ///   `pongs_before_close + 1` polls of `close()` — at most
  ///   `MAX_PENDING_PONGS + 1 + 1` = 18 on the heap tiers, at most 2 on the
  ///   bare one, and exactly 1 when nothing was owed.
  /// * **After the promotion:** within the recomputed count + 1 polls of the
  ///   peer's Close. The recomputation reads the live queue, which holds at
  ///   most `MAX_PENDING_PONGS + 1` entries (the slot plus the capped
  ///   overflow), so that is 18 again.
  ///
  /// There is no third epoch: the same branch turns the connection terminal,
  /// and `Events::queue_pong` refuses every Ping from there on, so the count
  /// cannot grow a second time. The LIFETIME bound is therefore the sum —
  /// `2 * (MAX_PENDING_PONGS + 1) + 1` = 35 polls on the heap tiers, and, the
  /// bare tier having only the slot to promote, `2 * 1 + 1` = 3.
  ///
  /// A counter rather than a flag because the heap tiers can owe several at
  /// that instant (`MAX_PENDING_PONGS` behind the slot), and all of them
  /// precede the close.
  ///
  /// # Which frames stop, and when
  ///
  /// The close drains ONCE (`close_sent`). Pongs keep draining after it, because
  /// §5.5.2's MUST is discharged only by a Close this endpoint has **received**.
  /// That question is settled where the Ping lands, in
  /// `Events::queue_pong` — a Ping received after a Close owes nothing, and a
  /// pong already owed when the Close arrives is not cancelled by it — so there
  /// is no lifecycle gate here at all.
  pub fn poll_transmit(&mut self, now: I, out: &mut [u8]) -> Result<Option<usize>, EncodeError> {
    // Before anything is written or dequeued, so a refusal leaves the queue and
    // the lifecycle exactly as they were and the call is retryable.
    if !self.accept_now(now) {
      return Err(crate::contract::contract_violation(
        EncodeError::ClockWentBackwards,
        crate::contract::CLOCK_IS_MONOTONIC,
      ));
    }
    // One pong arm, one condition: it goes now unless a close is queued and
    // undrained AND this pong was queued behind it. See "The order, derived".
    let close_waiting = !self.send.close_sent && self.send.pending_close.is_some();
    if (!close_waiting || self.send.pongs_before_close > 0)
      && let Some((payload, len)) = self.send.pending_pong
    {
      let len = usize::from(len);
      let n = self.write_frame(
        Opcode::Pong,
        true,
        false,
        payload.get(..len).unwrap_or(&[]),
        out,
      )?;
      self.send.pongs_before_close = self.send.pongs_before_close.saturating_sub(1);
      // Refill the slot from the overflow queue so the next `poll_transmit`
      // emits the following pong (every ping answered where a heap exists).
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      {
        self.send.pending_pong = self.recv.pong_overflow.pop_front();
      }
      #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
      {
        self.send.pending_pong = None;
      }
      return Ok(Some(n));
    }
    // The close, once.
    if !self.send.close_sent
      && let Some((payload, len)) = self.send.pending_close
    {
      let len = usize::from(len);
      let n = self.write_frame(
        Opcode::Close,
        true,
        false,
        payload.get(..len).unwrap_or(&[]),
        out,
      )?;
      self.send.close_sent = true;
      self.send.pending_close = None;
      // Arm the close deadline NOW (at drain time, not at close() time).
      self.close_deadline = now.checked_add_duration(self.config.close_timeout);
      return Ok(Some(n));
    }
    // Keepalive ping (empty payload, no mask key for server; masked for client).
    // Only while `Open`: a ping armed before `close()` must not follow the close
    // onto the wire, and there is no keepalive to keep alive once we are closing.
    if matches!(self.lifecycle, Lifecycle::Open) && self.send.pending_ping {
      let n = self.write_frame(Opcode::Ping, true, false, &[], out)?;
      self.send.pending_ping = false;
      return Ok(Some(n));
    }
    Ok(None)
  }

  fn encode_data(
    &mut self,
    opcode: Opcode,
    starting: bool,
    fin: bool,
    payload: &[u8],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    let next = self.plan_data_send(opcode, starting, fin, payload)?;
    let n = self.write_frame(opcode, fin, false, payload, out)?;
    self.send.message = next;
    Ok(n)
  }

  fn encode_control(
    &mut self,
    opcode: Opcode,
    payload: &[u8],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    // TERMINAL, not "not Open". A control frame after our own Close is
    // permitted — §5.5.1 (line 2002) bans further *data* frames only — and
    // refusing one in `CloseSent` made this crate's own documented workaround
    // impossible: the caller was told to answer a post-close Ping with
    // `encode_pong` and then handed `EncodeError::Closing` when it tried.
    // §5.5.2 (line 2043) keeps the Pong owed until a Close is RECEIVED, and
    // §5.5.2 (line 2047) lets an endpoint send a Ping "any time after the
    // connection is established and before the connection is closed" — which
    // §7.1.4 makes the TCP close, not our Close frame.
    if matches!(self.lifecycle, Lifecycle::Terminal) {
      return Err(EncodeError::Closing);
    }
    if payload.len() > MAX_CONTROL_PAYLOAD {
      return Err(EncodeError::ControlTooLong);
    }
    self.write_frame(opcode, true, false, payload, out)
  }

  /// Serializes one frame: header + (masked) payload copy.
  fn write_frame(
    &mut self,
    opcode: Opcode,
    fin: bool,
    rsv1: bool,
    payload: &[u8],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    let key = self.role.next_mask();
    let header = FrameHeader::new(opcode, u64::try_from(payload.len()).unwrap_or(u64::MAX))
      .with_fin(fin)
      .with_rsv1(rsv1)
      .with_mask(key);
    let header_len = header.header_len();
    let total = header_len.saturating_add(payload.len());
    let Some(dst) = out.get_mut(..total) else {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        total,
        out.len(),
      )));
    };
    let (head, body) = dst.split_at_mut(header_len);
    match header.encode(head) {
      Ok(_) => {}
      Err(_) => {
        return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
          total,
          out.len(),
        )));
      }
    }
    for (d, s) in body.iter_mut().zip(payload) {
      *d = *s;
    }
    if let Some(k) = key {
      mask(body, k, 0);
    }
    Ok(total)
  }

  #[inline]
  fn encode_control_in_place(
    &mut self,
    opcode: Opcode,
    buf: &mut [u8],
    payload: Range<usize>,
  ) -> Result<Range<usize>, EncodeError> {
    if matches!(self.lifecycle, Lifecycle::Terminal) {
      return Err(EncodeError::Closing);
    }
    if in_place_payload(buf, &payload)?.len() > MAX_CONTROL_PAYLOAD {
      return Err(EncodeError::ControlTooLong);
    }
    self.write_frame_in_place(opcode, true, buf, payload)
  }

  /// Writes one uncompressed frame header directly ahead of `buf[payload]`
  /// and, for clients, masks `buf[payload]` in place. Returns
  /// `start..payload.end`, and touches no byte outside it.
  ///
  /// All fallible checks (the range, the headroom, and the §5.2 63-bit length
  /// cap) and the slicing complete before `self.role.next_mask()` is drawn or
  /// any byte of `buf` is modified.
  #[inline]
  fn write_frame_in_place(
    &mut self,
    opcode: Opcode,
    fin: bool,
    buf: &mut [u8],
    payload: Range<usize>,
  ) -> Result<Range<usize>, EncodeError> {
    let payload_len = in_place_payload(buf, &payload)?.len();
    let header_len = Self::frame_header_len(payload_len);
    let Some(start) = payload.start.checked_sub(header_len) else {
      return Err(EncodeError::HeadroomTooSmall(HeadroomTooSmallDetail::new(
        header_len,
        payload.start,
      )));
    };
    let payload_len_u64 = u64::try_from(payload_len).unwrap_or(u64::MAX);
    // Reject lengths above RFC 6455 §5.2's 63-bit cap before drawing a mask key.
    if payload_len_u64 & 0x8000_0000_0000_0000 != 0 {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        usize::MAX,
        buf.len(),
      )));
    }
    let buf_len = buf.len();
    let Some(frame) = buf.get_mut(start..payload.end) else {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        payload.end,
        buf_len,
      )));
    };
    let Some((head_slot, body)) = frame.split_at_mut_checked(header_len) else {
      return Err(EncodeError::HeadroomTooSmall(HeadroomTooSmallDetail::new(
        header_len,
        payload.start,
      )));
    };

    let key = self.role.next_mask();
    let header = FrameHeader::new(opcode, payload_len_u64)
      .with_fin(fin)
      .with_mask(key);
    // `head_slot` is exactly `header_len` long, and `header_len` is this
    // header's length: `Role` is sealed, and its two impls agree on
    // `EXPECT_MASKED_INBOUND` and `next_mask`. So this arm is not reached.
    if header.encode(head_slot).is_err() {
      return Err(EncodeError::HeadroomTooSmall(HeadroomTooSmallDetail::new(
        header_len,
        payload.start,
      )));
    }
    if let Some(k) = key {
      mask(body, k, 0);
    }
    Ok(start..payload.end)
  }
}

/// `buf[payload]`, the payload an in-place encoder was handed, after the two
/// checks every in-place encoder makes of its range: it must not start after it
/// ends, and it must end within `buf`.
#[inline]
fn in_place_payload<'b>(buf: &'b [u8], payload: &Range<usize>) -> Result<&'b [u8], EncodeError> {
  if payload.start > payload.end {
    return Err(EncodeError::InvalidPayloadRange);
  }
  let Some(staged) = buf.get(payload.start..payload.end) else {
    return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
      payload.end,
      buf.len(),
    )));
  };
  Ok(staged)
}

impl<I, Ro> Connection<I, Ro>
where
  I: Instant,
{
  /// Starts the close handshake from this side: validates and queues the
  /// close frame for [`poll_transmit`](Connection::poll_transmit) and stops
  /// further data sends. The reason is capped at 123 bytes (truncate at a
  /// char boundary before calling, or it is rejected).
  ///
  /// **The close is not the last frame this side sends.** A Ping that arrives
  /// between this call and the peer's Close is still answered: §5.5.2 (line
  /// 2042 of `.rfc-cache/rfc6455.txt`) makes the Pong a MUST "unless it already
  /// received a Close frame", and a Close this endpoint SENT is not one it
  /// received. That echo drains from
  /// [`poll_transmit`](Connection::poll_transmit) **behind** this close, because
  /// it was queued behind it — a Ping arriving after `close()` cannot overtake
  /// the Close, which is what stops a peer starving it. A pong already owed when
  /// this is called goes first, for the same queue-time reason. The caller may
  /// also answer by hand with [`encode_pong`](Connection::encode_pong), which
  /// works in this state.
  ///
  /// Data sends do stop here, and that half IS §5.5.1's (line 2002): "The
  /// application MUST NOT send any more data frames after sending a Close
  /// frame."
  pub fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), EncodeError> {
    if !matches!(self.lifecycle, Lifecycle::Open) {
      return Err(EncodeError::Closing);
    }
    if !code.is_valid_on_wire() {
      return Err(EncodeError::InvalidCloseCode);
    }
    if reason.len() > MAX_CONTROL_PAYLOAD.saturating_sub(2) {
      return Err(EncodeError::ReasonTooLong);
    }
    let queued_behind = self.recv.queued_pongs();
    self.send.queue_close(code, reason, queued_behind);
    self.lifecycle = Lifecycle::CloseSent;
    Ok(())
  }

  /// Lifecycle + fragmentation-sequencing check WITHOUT payload validation.
  /// Used by the compressed-send path, whose payload bytes are a DEFLATE stream
  /// (validated post-inflation on the receive side), never raw UTF-8 — hence
  /// the gate: without `deflate` it has no caller.
  #[cfg(feature = "deflate")]
  fn check_data_send(&self, starting: bool) -> Result<(), EncodeError> {
    if !matches!(self.lifecycle, Lifecycle::Open) {
      return Err(EncodeError::Closing);
    }
    match (starting, &self.send.message) {
      (true, SendMessageState::Idle) => Ok(()),
      (false, SendMessageState::InText(_) | SendMessageState::InBinary) => Ok(()),
      _ => Err(EncodeError::FragmentSequence),
    }
  }

  /// Computes the fragmentation state to commit AFTER a (plaintext) data frame
  /// is successfully written, validating lifecycle, sequencing, and — for text
  /// — that the payload keeps the assembled message valid UTF-8 (RFC 6455
  /// §8.1). Reads state only; the caller commits the returned state once all
  /// fallible work (the write, and for `prepare_fragment` the in-place mask)
  /// has succeeded, so a rejected send leaves the fragmentation state — and the
  /// payload buffer — untouched for a retry.
  ///
  /// §5.6 allows a single fragment to split a codepoint, so a non-`fin`
  /// fragment may end mid-character; only a `fin` fragment must land on a
  /// character boundary.
  #[inline]
  fn plan_data_send(
    &self,
    opcode: Opcode,
    starting: bool,
    fin: bool,
    payload: &[u8],
  ) -> Result<SendMessageState, EncodeError> {
    if !matches!(self.lifecycle, Lifecycle::Open) {
      return Err(EncodeError::Closing);
    }
    match (starting, &self.send.message) {
      (true, SendMessageState::Idle) => {
        if matches!(opcode, Opcode::Text) {
          let mut validator = crate::utf8::Utf8Validator::new();
          Self::validate_text_fragment(&mut validator, fin, payload)?;
          Ok(if fin {
            SendMessageState::Idle
          } else {
            SendMessageState::InText(validator)
          })
        } else {
          Ok(if fin {
            SendMessageState::Idle
          } else {
            SendMessageState::InBinary
          })
        }
      }
      (false, SendMessageState::InText(validator)) => {
        let mut validator = validator.clone();
        Self::validate_text_fragment(&mut validator, fin, payload)?;
        Ok(if fin {
          SendMessageState::Idle
        } else {
          SendMessageState::InText(validator)
        })
      }
      (false, SendMessageState::InBinary) => Ok(if fin {
        SendMessageState::Idle
      } else {
        SendMessageState::InBinary
      }),
      _ => Err(EncodeError::FragmentSequence),
    }
  }

  /// Feeds one text fragment's bytes through the message's UTF-8 validator. A
  /// `fin` fragment additionally requires a character boundary (the message
  /// may not end mid-codepoint).
  fn validate_text_fragment(
    validator: &mut crate::utf8::Utf8Validator,
    fin: bool,
    payload: &[u8],
  ) -> Result<(), EncodeError> {
    if validator.feed(payload).is_err() {
      return Err(EncodeError::InvalidUtf8);
    }
    if fin && !validator.is_boundary() {
      return Err(EncodeError::InvalidUtf8);
    }
    Ok(())
  }
}

/// Outbound permessage-deflate compression (RFC 7692 §7.2.1).
///
/// Compress with a raw-DEFLATE sync-flush and strip the trailing `00 00 FF FF`
/// boundary before framing (RFC 7692 §7.2.1). The compressor is kept across
/// messages for context takeover; reset per message when the outbound direction
/// negotiated `no_context_takeover`.
#[cfg(feature = "deflate")]
pub(crate) mod compress {

  use super::EncodeError;
  use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output, create_comp_flags_from_zip_params,
  };
  use std::{boxed::Box, vec::Vec};

  /// RFC 7692 §7.2.1: the four trailing bytes a DEFLATE sync-flush always
  /// appends; these are stripped before putting the compressed bytes on the wire.
  const SYNC_TAIL: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];

  /// The input bytes after which miniz_oxide cuts a literal-dense block: its
  /// compressor ends a block once `total_bytes > 31 * 1024`. Incompressible
  /// input is therefore emitted as stored blocks of 31 745 bytes, well short
  /// of DEFLATE's 65 535-byte maximum.
  const MINIZ_BLOCK_CUT: usize = 31 * 1024;

  /// An upper bound on the sync-flushed DEFLATE output for `len` input bytes,
  /// once the trailing `00 00 FF FF` is stripped. DEFLATE's worst case is
  /// stored (uncompressed) blocks: 5 bytes of header for every
  /// `MINIZ_BLOCK_CUT` input bytes and one more block for the remainder, plus
  /// 64 bytes of slack for the final bit alignment and the sync flush's own
  /// empty block. Dividing by 31 744 where a block holds 31 745 can only
  /// over-count, which is the safe side.
  ///
  /// The bound assumes no material Huffman expansion. Only a literal-dense
  /// block is cut at `MINIZ_BLOCK_CUT`; a block with matches can run past the
  /// 32 KiB window, and miniz_oxide has no stored fallback for a block whose
  /// input has left the window, so its Huffman-coded size is what goes out.
  /// `worst_case_len_bounds_actual_output` pins the bound empirically against
  /// incompressible input up to 1 MiB.
  pub(crate) const fn worst_case_len(len: usize) -> usize {
    let blocks = len.div_euclid(MINIZ_BLOCK_CUT).saturating_add(1);
    len
      .saturating_add(blocks.saturating_mul(5))
      .saturating_add(64)
  }

  /// Outbound compressor plus its scratch output buffer. Boxed inside
  /// `SendState` so the large internal state does not inflate the struct.
  pub(crate) struct CompressorBox {
    inner: Box<CompressorOxide>,
    /// Scratch buffer reused across messages; grows as needed but never shrinks.
    buf: Vec<u8>,
  }

  impl CompressorBox {
    /// A fresh raw-DEFLATE compressor (level 6, default strategy).
    pub(crate) fn new() -> Box<Self> {
      // window_bits=0 → raw DEFLATE (no zlib wrapper); level 6, strategy 0.
      let flags = create_comp_flags_from_zip_params(6, 0, 0);
      Box::new(Self {
        inner: Box::new(CompressorOxide::new(flags)),
        buf: Vec::new(),
      })
    }

    /// Reset the compressor context for `no_context_takeover`: the next
    /// message starts with a clean window.
    pub(crate) fn reset(&mut self) {
      self.inner.reset();
    }

    /// Compresses `data` as one message with a DEFLATE sync flush, strips the
    /// trailing `00 00 FF FF` boundary (RFC 7692 §7.2.1), and returns a slice
    /// into the internal scratch buffer, valid until the next call.
    ///
    /// The message is ONE `compress_to_output` call. With an output callback,
    /// miniz_oxide hands each block to the callback whole, so no call returns
    /// with a block half delivered: it compresses all of the input and the
    /// lookahead under `Sync`, then performs the flush. A loop of `compress`
    /// calls into a fixed window has to infer from a partial window that the
    /// flush is done, and a block cut inside the flush defeats that inference.
    /// `compress` is never called on this compressor: a call into a buffer
    /// that left output pending would turn every later callback call into a
    /// drain that only a buffer can receive. `reset` clears that state.
    ///
    /// # Errors
    ///
    /// [`EncodeError::CompressionUnavailable`] when miniz_oxide reports
    /// anything but success over the whole input. The callback refuses a block
    /// only when the scratch buffer cannot grow to hold it, and miniz_oxide
    /// then reports `PutBufFailed`. The compressor is left mid-stream, and the
    /// caller must DROP it rather than use or reset it: a reset rebuilds the
    /// compressor's code buffer, which on wasm32 is a 64 KiB allocation that
    /// cannot fail softly, at the moment the heap has just refused one. A
    /// fresh compressor in its place references nothing, so a peer that keeps
    /// its window still decodes the next message.
    pub(crate) fn compress_message(&mut self, data: &[u8]) -> Result<&[u8], EncodeError> {
      self.buf.clear();
      // The callback appends to the scratch buffer while the compressor is
      // borrowed mutably: two disjoint fields of `self`. It reserves room for
      // each block fallibly before appending it, and refuses the block rather
      // than panic when the buffer cannot grow.
      let buf = &mut self.buf;
      let (status, consumed) =
        compress_to_output(&mut self.inner, data, TDEFLFlush::Sync, |block| {
          if buf.try_reserve(block.len()).is_err() {
            return false;
          }
          buf.extend_from_slice(block);
          true
        });
      if status != TDEFLStatus::Okay || consumed != data.len() {
        // Nothing is repaired here: anything that allocates could fail the
        // same way. The caller drops this compressor.
        return Err(EncodeError::CompressionUnavailable);
      }

      // Strip the sync-flush boundary (RFC 7692 §7.2.1), which a performed
      // sync flush always leaves last.
      if self.buf.ends_with(&SYNC_TAIL) {
        let new_len = self.buf.len().saturating_sub(SYNC_TAIL.len());
        self.buf.truncate(new_len);
      }

      Ok(self.buf.as_slice())
    }
  }

  impl core::fmt::Debug for CompressorBox {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
      f.debug_struct("CompressorBox")
        .field("scratch_len", &self.buf.len())
        .finish_non_exhaustive()
    }
  }
}

impl<I, Ro> Connection<I, Ro>
where
  I: Instant,
  Ro: Role,
{
  /// Encodes a whole compressed text message (RSV1 set) into `out`.
  ///
  /// Requires permessage-deflate to have been negotiated **and** the outbound
  /// window bits to be 15 (the `miniz_oxide` compressor always uses a 32 KiB
  /// window; emitting a smaller-window stream requires clamp support that
  /// miniz_oxide does not provide — RFC-legal to send plain in that case).
  /// Returns [`EncodeError::CompressionUnavailable`] otherwise, and also if
  /// the compressor fails because the buffer for its output cannot grow: the
  /// compressor is then dropped and the next compressed message starts a fresh
  /// one with no history.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub fn encode_text_compressed(
    &mut self,
    payload: &str,
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    self.encode_compressed(crate::frame::Opcode::Text, payload.as_bytes(), out)
  }

  /// Encodes a whole compressed binary message (RSV1 set) into `out`.
  ///
  /// Same availability conditions as [`encode_text_compressed`].
  ///
  /// [`encode_text_compressed`]: Connection::encode_text_compressed
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub fn encode_binary_compressed(
    &mut self,
    payload: &[u8],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    self.encode_compressed(crate::frame::Opcode::Binary, payload, out)
  }

  /// Shared implementation for compressed whole-message sends.
  #[cfg(feature = "deflate")]
  fn encode_compressed(
    &mut self,
    opcode: crate::frame::Opcode,
    payload: &[u8],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    use crate::negotiation::DeflateParams;

    // Guard: deflate must be negotiated.
    let params: DeflateParams = match self.deflate {
      Some(p) => p,
      None => return Err(EncodeError::CompressionUnavailable),
    };

    // Guard: outbound window bits must be 15 (miniz_oxide limitation).
    let outbound_bits = if Ro::EXPECT_MASKED_INBOUND {
      // Server receives masked (i.e. client role sends outbound) — but wait:
      // EXPECT_MASKED_INBOUND is true for SERVER (it expects clients to mask).
      // So: server sends on server→client direction = server_max_window_bits.
      // client sends on client→server direction = client_max_window_bits.
      // Ro::EXPECT_MASKED_INBOUND == true means WE ARE THE SERVER.
      params.server_max_window_bits()
    } else {
      params.client_max_window_bits()
    };
    if outbound_bits < 15 {
      return Err(EncodeError::CompressionUnavailable);
    }

    // Lifecycle + sequencing check (whole message → starting=true).
    self.check_data_send(true)?;

    // TRANSACTIONALITY: every fallible check must precede the compressor
    // mutation. Under context takeover the compressor's sliding window is
    // shared peer-visible state — once `compress_message` succeeds, the
    // message is committed to that history, and a retry after a late failure
    // would compress against bytes the peer's inflater never received. So the
    // output buffer is preflighted against the worst-case encoded size; the
    // actual frame then fits (on the assumption `worst_case_len` states) and
    // `write_frame` cannot fail. `compress_message`'s own failure (its output
    // buffer could not grow) commits nothing either: the compressor is
    // dropped, and the next compressed message starts a fresh one, whose
    // stream references no history the peer could lack.
    let needed_worst =
      crate::constants::MAX_FRAME_HEADER.saturating_add(compress::worst_case_len(payload.len()));
    if out.len() < needed_worst {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        needed_worst,
        out.len(),
      )));
    }

    // Determine whether to reset the compressor for this message.
    let no_takeover = if Ro::EXPECT_MASKED_INBOUND {
      params.server_no_context_takeover()
    } else {
      params.client_no_context_takeover()
    };

    // Lazily create the compressor, then compress. The box is TAKEN out of
    // `self` for the duration of the write so the scratch slice borrows a
    // local, not `self` — `write_frame` then borrows `self` disjointly and
    // no copy of the compressed payload is needed (a `to_vec` here would
    // duplicate an unbounded buffer after the takeover history had already
    // advanced).
    let had_compressor = self.send.deflate.is_some();
    let mut compressor = self
      .send
      .deflate
      .take()
      .unwrap_or_else(compress::CompressorBox::new);
    if no_takeover && had_compressor {
      compressor.reset();
    }
    // A failed compression returns here, and the `?` DROPS the compressor
    // instead of restoring it: the failure means an allocation was just
    // refused, and dropping allocates nothing, where a reset would rebuild
    // the compressor's code buffer, on wasm32 a fresh 64 KiB allocation that
    // cannot fail softly. `self.send.deflate` stays `None`, so the next
    // compressed send creates a fresh compressor, whose stream references no
    // history the peer could lack, in either takeover mode.
    let compressed = compressor.compress_message(payload)?;
    let written = self.write_frame(opcode, true, true, compressed, out);
    // Restore the compressor (and its takeover history) whether or not the
    // write succeeded, before surfacing its result.
    self.send.deflate = Some(compressor);
    let n = written?;
    self.send.message = SendMessageState::Idle;
    Ok(n)
  }
}

#[cfg(all(test, feature = "std", feature = "deflate"))]
mod deflate_tests {
  use super::*;
  use crate::{
    connection::{
      Connection, ConnectionConfig, Events,
      events::{Event, MessageKind},
      role::{Client, Server},
      tests::CountingRng,
    },
    frame::{Decoded, FrameHeader, Opcode},
    negotiation::{DeflateParams, Negotiated, ServerDeflateConfig, accept_deflate_offer},
    time::testing::TestInstant,
  };

  // ── helpers ────────────────────────────────────────────────────────────────

  fn deflate_server(params: DeflateParams) -> Connection<TestInstant, Server> {
    let negotiated = Negotiated::none().with_deflate(Some(params));
    Connection::new(
      &negotiated,
      ConnectionConfig::default(),
      Server::new(),
      TestInstant(0),
    )
  }

  fn deflate_client(params: DeflateParams) -> Connection<TestInstant, Client<CountingRng>> {
    let negotiated = Negotiated::none().with_deflate(Some(params));
    Connection::new(
      &negotiated,
      ConnectionConfig::default(),
      Client::new(CountingRng(0)),
      TestInstant(0),
    )
  }

  fn default_params() -> DeflateParams {
    DeflateParams::default()
  }

  /// Drain all events from an Events cursor into an owned summary vec.
  fn drain_events<I, Ro>(events: &mut Events<'_, '_, I, Ro>) -> Vec<DrainEv>
  where
    I: crate::time::Instant,
    Ro: crate::connection::role::Role,
  {
    let mut out = Vec::new();
    while let Some(e) = events.next() {
      match e {
        Event::MessageStart(s) => out.push(DrainEv::Start(s.kind())),
        Event::TextChunk(t) => {
          let mut s = t.prefix().to_string();
          s.push_str(t.body());
          out.push(DrainEv::Text(s));
        }
        Event::BinaryChunk(b) => out.push(DrainEv::Bin(b.to_vec())),
        Event::MessageEnd => out.push(DrainEv::End),
        _ => {}
      }
    }
    out
  }

  /// Fold adjacent Text/Bin chunks.
  fn fold(evs: Vec<DrainEv>) -> Vec<DrainEv> {
    let mut out: Vec<DrainEv> = Vec::new();
    for e in evs {
      match (out.last_mut(), e) {
        (Some(DrainEv::Text(acc)), DrainEv::Text(t)) => acc.push_str(&t),
        (Some(DrainEv::Bin(acc)), DrainEv::Bin(b)) => acc.extend_from_slice(&b),
        (_, e) => out.push(e),
      }
    }
    out
  }

  #[derive(Debug, PartialEq, Eq)]
  enum DrainEv {
    Start(MessageKind),
    Text(String),
    Bin(Vec<u8>),
    End,
  }

  // ── tests ──────────────────────────────────────────────────────────────────

  /// A client compresses a text message; a server connection inflates it
  /// and recovers the original text.
  #[test]
  fn compressed_text_round_trips_through_recv() {
    let params = default_params();
    let mut client = deflate_client(params);
    let mut server = deflate_server(params);

    let mut wire = vec![0u8; 4096];
    let n = client
      .encode_text_compressed("Hello, deflate!", &mut wire)
      .unwrap();
    wire.truncate(n);

    let mut events = server.handle(TestInstant(0), &mut wire).unwrap();
    let evs = fold(drain_events(&mut events));
    assert_eq!(
      evs,
      [
        DrainEv::Start(MessageKind::Text),
        DrainEv::Text("Hello, deflate!".into()),
        DrainEv::End,
      ]
    );
  }

  /// A client compresses a binary message; a server connection inflates it
  /// and recovers the original bytes.
  #[test]
  fn compressed_binary_round_trips_through_recv() {
    let params = default_params();
    let mut client = deflate_client(params);
    let mut server = deflate_server(params);

    let data: Vec<u8> = (0u8..128).collect();
    let mut wire = vec![0u8; 4096];
    let n = client.encode_binary_compressed(&data, &mut wire).unwrap();
    wire.truncate(n);

    let mut events = server.handle(TestInstant(0), &mut wire).unwrap();
    let evs = fold(drain_events(&mut events));
    assert_eq!(
      evs,
      [
        DrainEv::Start(MessageKind::Binary),
        DrainEv::Bin(data),
        DrainEv::End,
      ]
    );
  }

  /// The RSV1 bit must be set on a compressed send.
  #[test]
  fn compressed_send_sets_rsv1_on_the_wire() {
    let mut conn = deflate_server(default_params());
    let mut out = vec![0u8; 4096];
    let n = conn.encode_text_compressed("test", &mut out).unwrap();

    let wire = &out[..n];
    let decoded = match FrameHeader::decode(wire).unwrap() {
      Decoded::Complete(d) => d,
      _ => panic!("expected a complete frame header"),
    };
    assert!(
      decoded.header().rsv1(),
      "RSV1 must be set on a compressed frame"
    );
    assert_eq!(decoded.header().opcode(), Opcode::Text);
    assert!(decoded.header().fin());
  }

  /// `encode_text_compressed` returns `EncodeError::CompressionUnavailable`
  /// when deflate is not negotiated.
  #[test]
  fn not_negotiated_returns_compression_unavailable() {
    let mut conn: Connection<TestInstant, Server> = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      TestInstant(0),
    );
    let mut out = [0u8; 64];
    assert!(matches!(
      conn.encode_text_compressed("hello", &mut out),
      Err(EncodeError::CompressionUnavailable)
    ));
    assert!(matches!(
      conn.encode_binary_compressed(b"hi", &mut out),
      Err(EncodeError::CompressionUnavailable)
    ));
  }

  /// When the server's outbound window bits < 15, `encode_text_compressed`
  /// returns `EncodeError::CompressionUnavailable` (miniz_oxide cannot honor the
  /// window constraint).
  #[test]
  fn outbound_bits_below_15_returns_compression_unavailable() {
    // Our SERVER declines sub-15 server-window offers outright, so
    // server-side params can no longer carry them — but a CLIENT can
    // still end up capped below 15: its valueless client_max_window_bits
    // hint lets a remote server pick e.g. 10. The client's outbound
    // direction uses client_max_window_bits → CompressionUnavailable.
    let offer = crate::negotiation::DeflateOffer::new();
    let params = crate::negotiation::parse_deflate_response(
      [b"permessage-deflate; client_max_window_bits=10".as_slice()],
      &offer,
    )
    .expect("a remote server may pick a smaller client window");
    assert_eq!(params.client_max_window_bits(), 10);

    let mut client = deflate_client(params);
    let mut out = [0u8; 128];
    assert!(matches!(
      client.encode_text_compressed("hello", &mut out),
      Err(EncodeError::CompressionUnavailable)
    ));
    assert!(matches!(
      client.encode_binary_compressed(b"hi", &mut out),
      Err(EncodeError::CompressionUnavailable)
    ));
  }

  /// With `no_context_takeover` on the send direction, two successive
  /// compressed messages are each independently decodable by a fresh-context
  /// inflater — verified by decoding both with a server that also negotiated
  /// no_context_takeover on the inbound side.
  #[test]
  fn no_context_takeover_reset_each_message_independently_decodable() {
    // Negotiate server_no_context_takeover: the server's outbound context
    // resets per message. The receiving client must also reset per message.
    let (params, _) = accept_deflate_offer(
      [b"permessage-deflate; server_no_context_takeover".as_slice()],
      &ServerDeflateConfig::new(),
    )
    .expect("offer must be accepted");
    assert!(params.server_no_context_takeover());

    let mut server = deflate_server(params);
    let mut wire1 = vec![0u8; 4096];
    let n1 = server
      .encode_text_compressed("the quick brown fox", &mut wire1)
      .unwrap();
    wire1.truncate(n1);

    let mut wire2 = vec![0u8; 4096];
    let n2 = server
      .encode_text_compressed("the quick brown fox jumps over", &mut wire2)
      .unwrap();
    wire2.truncate(n2);

    // Each message must decode independently with a client that has matching
    // no_context_takeover (each context is fresh).
    let mut client1 = deflate_client(params);
    let evs1 = fold(drain_events(
      &mut client1.handle(TestInstant(0), &mut wire1).unwrap(),
    ));
    assert_eq!(evs1[1], DrainEv::Text("the quick brown fox".into()));

    let mut client2 = deflate_client(params);
    let evs2 = fold(drain_events(
      &mut client2.handle(TestInstant(0), &mut wire2).unwrap(),
    ));
    assert_eq!(
      evs2[1],
      DrainEv::Text("the quick brown fox jumps over".into())
    );
  }

  /// Regression (Autobahn 12.1.*/13.1.*): compressed sends of LARGE,
  /// INCOMPRESSIBLE payloads must round-trip through an *independent*
  /// reference decoder, across many context-takeover messages.
  ///
  /// The original `compress_message` sized its sync-flush output window at a
  /// fixed 512 bytes and exited the feed loop the moment all input was
  /// consumed — so when the compressor still held buffered output (the common
  /// case for incompressible data), the frame was silently truncated *and* the
  /// leftover flush state poisoned every subsequent message in the takeover
  /// stream. Our own inflater agreed with the broken encoder (same bug, both
  /// sides), so this test decodes with a fresh `miniz_oxide` stream instead.
  #[test]
  fn large_incompressible_compressed_sends_round_trip_via_reference_decoder() {
    use miniz_oxide::{
      DataFormat, MZFlush,
      inflate::stream::{InflateState, inflate},
    };

    // A 16 KiB payload that DEFLATE cannot shrink (LCG-spread bytes — high
    // entropy at the byte level), matching the Autobahn 12.1.7 case size.
    let mut data = vec![0u8; 16 * 1024];
    let mut x: u32 = 0x1234_5678;
    for b in &mut data {
      x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
      *b = (x >> 24) as u8;
    }

    let mut server = deflate_server(default_params());
    // One reference inflate stream, context kept across messages (no Finish),
    // mirroring a conformant peer with permessage-deflate context takeover.
    let mut ref_state = InflateState::new_boxed(DataFormat::Raw);

    for msg in 0..8 {
      let mut wire = vec![0u8; 64 * 1024];
      let n = server
        .encode_binary_compressed(&data, &mut wire)
        .expect("compressed send");
      wire.truncate(n);

      // Pull the (unmasked, server-role) compressed payload out of the frame.
      let decoded = match FrameHeader::decode(&wire).expect("decode header") {
        Decoded::Complete(d) => d,
        _ => panic!("incomplete frame header"),
      };
      assert!(decoded.header().rsv1(), "msg {msg}: RSV1 must be set");
      let mut payload = wire[decoded.consumed()..].to_vec();
      // RFC 7692 §7.2.2: the sender stripped the sync tail; restore it.
      payload.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);

      let mut out = vec![0u8; 64 * 1024];
      let result = inflate(&mut ref_state, &payload, &mut out, MZFlush::None);
      assert_eq!(
        result.bytes_written,
        data.len(),
        "msg {msg}: reference decoder inflated {} bytes, expected {} (status {:?})",
        result.bytes_written,
        data.len(),
        result.status,
      );
      assert_eq!(
        &out[..result.bytes_written],
        &data[..],
        "msg {msg}: content"
      );
    }
  }

  /// Regression (Autobahn 12.2.9/12.2.14 and 12.5.10/12.5.15-18): every
  /// message ends in a performed sync flush, also when a DEFLATE block
  /// boundary falls inside that flush.
  ///
  /// miniz cuts incompressible input into stored blocks of 31 745 bytes. With
  /// no flush requested it compresses a position only once 258 bytes of
  /// lookahead are buffered, so a message's last 257 positions wait for the
  /// `Sync` call. A cut among them makes that call emit a whole block, and
  /// when the block does not fit the caller's output window the call returns
  /// early without performing the flush; the calls after it only drain, and
  /// the last drain fills less than a window. The rule that a partial window
  /// means the flush is done (a flush loop that stops at the first `Sync`
  /// call writing less than its 8 KiB window) reds this test: the message
  /// comes out short by up to 257 bytes and without its sync marker, and the
  /// next message starts with the missing bytes. At 31 745 the cut is the
  /// message's last position, so all of its bytes arrive and only its marker
  /// is lost: the failure shows at the 100-byte message after it.
  ///
  /// So the lengths straddle the first two cuts: 31 745..=32 001 and
  /// 63 490..=63 746 put a cut inside the flush, and 31 740..=31 744, 32 002
  /// and 63 747 sit just outside it (a 3-byte match in LCG data can move a cut
  /// by up to 2 bytes). Every message goes through one context-takeover
  /// compressor, and one independent reference inflater, context kept,
  /// decodes each in one call into a buffer one byte longer than the message,
  /// which catches a message that comes out long as well as one that comes
  /// out short.
  #[test]
  #[cfg_attr(
    miri,
    ignore = "a byte-exact round trip over 0.7 MB; the interpreter cannot change what the compressor emits"
  )]
  fn messages_round_trip_when_a_block_boundary_falls_inside_the_sync_flush() {
    use miniz_oxide::{
      DataFormat, MZFlush, MZStatus,
      inflate::stream::{InflateState, inflate},
    };

    let lengths = (31_740..=31_750).chain([
      31_800, 31_999, 32_001, 32_002, 63_490, 63_600, 63_746, 63_747,
    ]);
    let mut server = deflate_server(default_params());
    let mut reference = InflateState::new_boxed(DataFormat::Raw);
    let mut x: u32 = 0x1234_5678;

    for len in lengths {
      for (msg_len, follower) in [(len, false), (100, true)] {
        let what = if follower {
          format!("the 100-byte message after {len}")
        } else {
          format!("the {len}-byte message")
        };
        let mut data = vec![0u8; msg_len];
        for b in &mut data {
          x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
          *b = (x >> 24) as u8;
        }

        let mut wire = vec![0u8; msg_len + 4096];
        let n = server
          .encode_binary_compressed(&data, &mut wire)
          .expect("compressed send");
        let decoded = match FrameHeader::decode(&wire[..n]).expect("decode header") {
          Decoded::Complete(d) => d,
          _ => panic!("{what}: incomplete frame header"),
        };
        // RFC 7692 §7.2.2: the sender stripped the sync tail; restore it.
        let mut payload = wire[decoded.consumed()..n].to_vec();
        payload.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);

        let mut out = vec![0u8; msg_len + 1];
        let result = inflate(&mut reference, &payload, &mut out, MZFlush::None);
        assert_eq!(
          (result.status, result.bytes_consumed, result.bytes_written),
          (Ok(MZStatus::Ok), payload.len(), msg_len),
          "{what}: the reference call's (status, consumed, written)"
        );
        assert!(out[..msg_len] == data[..], "{what}: content");
      }
    }
  }

  /// Regression: a compressed send rejected for a too-small output
  /// buffer must NOT advance the compressor's context-takeover history — the
  /// retry with an adequate buffer must produce a stream a conformant peer
  /// inflater (which never saw the failed attempt) still decodes.
  #[test]
  fn buffer_too_small_compressed_send_is_retry_safe() {
    use miniz_oxide::{
      DataFormat, MZFlush,
      inflate::stream::{InflateState, inflate},
    };

    let mut server = deflate_server(default_params());
    let mut ref_state = InflateState::new_boxed(DataFormat::Raw);

    let mut decode = |wire: &[u8], expect: &[u8], label: &str| {
      let decoded = match FrameHeader::decode(wire).expect("decode header") {
        Decoded::Complete(d) => d,
        _ => panic!("incomplete frame header"),
      };
      let mut payload = wire[decoded.consumed()..].to_vec();
      payload.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
      let mut out = vec![0u8; 4096];
      let result = inflate(&mut ref_state, &payload, &mut out, MZFlush::None);
      assert_eq!(result.bytes_written, expect.len(), "{label}: length");
      assert_eq!(&out[..result.bytes_written], expect, "{label}: content");
    };

    // Seed the takeover history with one successful message.
    let mut wire = vec![0u8; 1024];
    let n = server
      .encode_text_compressed("first message", &mut wire)
      .unwrap();
    decode(&wire[..n], b"first message", "seed");

    // Fail a send on buffer size — repeatedly, to prove no cumulative damage.
    for _ in 0..3 {
      let mut tiny = [0u8; 8];
      let err = server
        .encode_text_compressed("second message", &mut tiny)
        .unwrap_err();
      assert!(matches!(err, EncodeError::BufferTooSmall(_)));
    }

    // Retry with room: the reference inflater (which saw only the seed) must
    // decode this and a follow-up cleanly — proving the failed attempts left
    // no trace in the shared compression context.
    let n = server
      .encode_text_compressed("second message", &mut wire)
      .unwrap();
    decode(&wire[..n], b"second message", "retry");
    let n = server
      .encode_text_compressed("third message", &mut wire)
      .unwrap();
    decode(&wire[..n], b"third message", "follow-up");
  }

  /// `worst_case_len` must dominate the actual sync-flushed output for
  /// incompressible inputs at and around block boundaries, and at 1 MiB.
  ///
  /// miniz emits incompressible input as stored blocks of 31 745 bytes, each
  /// with a 5-byte header, so the output grows by 5 bytes per 31 745 input
  /// bytes rather than per 65 535. A bound that assumes 65 535-byte blocks,
  /// `len + 5 * (len / 65_535 + 1) + 64`, falls below the output from about
  /// 760 KB on: at 1 MiB the output is 1 048 747 bytes against a bound of
  /// 1 048 725, so that bound reds the 1 MiB case by 22 bytes.
  #[test]
  #[cfg_attr(
    miri,
    ignore = "a byte count over 1.4 MB of compressor output; the interpreter cannot change it"
  )]
  fn worst_case_len_bounds_actual_output() {
    let mut compressor = compress::CompressorBox::new();
    let mut x: u32 = 0x9E37_79B9;
    for len in [
      0usize, 1, 64, 4096, 65_534, 65_535, 65_536, 131_072, 1_048_576,
    ] {
      let mut data = vec![0u8; len];
      for b in &mut data {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (x >> 24) as u8;
      }
      compressor.reset();
      let actual = compressor
        .compress_message(&data)
        .expect("compress a message")
        .len();
      let bound = compress::worst_case_len(len);
      assert!(
        actual <= bound,
        "len {len}: actual {actual} > bound {bound}"
      );
    }
  }

  #[test]
  fn in_place_send_emits_uncompressed_rsv1_zero_and_shares_fragmentation_state() {
    use crate::constants::MAX_FRAME_HEADER;

    let mut srv = deflate_server(default_params());
    let mut cli = deflate_client(default_params());

    // Starting a fragmented plain message in place blocks compressed sends
    // until the final continuation completes.
    let mut part1 = vec![0u8; MAX_FRAME_HEADER + 5];
    part1[MAX_FRAME_HEADER..].copy_from_slice(b"hello");
    let part1_end = part1.len();
    let r1 = srv
      .encode_fragment_in_place(
        FragmentKind::TextStart,
        false,
        &mut part1,
        MAX_FRAME_HEADER..part1_end,
      )
      .unwrap();
    let Decoded::Complete(d1) = FrameHeader::decode(&part1[r1.clone()]).unwrap() else {
      panic!("complete header");
    };
    assert!(!d1.header().rsv1());

    let mut comp_out = vec![0u8; 256];
    assert!(matches!(
      srv.encode_text_compressed("blocked", &mut comp_out),
      Err(EncodeError::FragmentSequence)
    ));
    assert!(matches!(
      srv.encode_binary_compressed(b"blocked", &mut comp_out),
      Err(EncodeError::FragmentSequence)
    ));

    let mut part2 = vec![0u8; MAX_FRAME_HEADER + 6];
    part2[MAX_FRAME_HEADER..].copy_from_slice(b" world");
    let part2_end = part2.len();
    let r2 = srv
      .encode_fragment_in_place(
        FragmentKind::Continue,
        true,
        &mut part2,
        MAX_FRAME_HEADER..part2_end,
      )
      .unwrap();

    // Once Idle again, compressed sends succeed on the same connection.
    let comp_len = srv
      .encode_text_compressed("compressed after in-place", &mut comp_out)
      .unwrap();

    let mut wire = Vec::new();
    wire.extend_from_slice(&part1[r1]);
    wire.extend_from_slice(&part2[r2]);
    wire.extend_from_slice(&comp_out[..comp_len]);

    let evs = {
      let mut ev = cli.handle(TestInstant(0), &mut wire).unwrap();
      fold(drain_events(&mut ev))
    };
    assert_eq!(
      evs,
      vec![
        DrainEv::Start(MessageKind::Text),
        DrainEv::Text("hello world".to_string()),
        DrainEv::End,
        DrainEv::Start(MessageKind::Text),
        DrainEv::Text("compressed after in-place".to_string()),
        DrainEv::End,
      ]
    );
  }
}

/// Bare-tier regressions — the ONLY tests `cargo test -p websocket-proto
/// --no-default-features` executes, because every other test module in this
/// crate is gated on `std`.
///
/// It has to be its own module rather than a `cfg` inside the `std` one: the
/// behaviour under test differs by tier, and on the bare tier there is no
/// allocator, so no `Vec`, no `format!`, and no `time::testing::TestInstant`
/// (which is itself `std`-gated). Everything here is fixed-size.
#[cfg(all(
  test,
  not(any(feature = "alloc", feature = "std", feature = "no-atomic"))
))]
mod bare_tests {
  use crate::{
    connection::{Connection, ConnectionConfig, role::Server},
    frame::{CloseCode, FrameHeader, Opcode, mask as apply_mask},
    negotiation::Negotiated,
    time::Instant,
  };

  /// A microsecond counter — the bare tier's stand-in for `TestInstant`.
  #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
  struct Tick(u64);

  impl Instant for Tick {
    fn checked_add_duration(self, dur: core::time::Duration) -> Option<Self> {
      u64::try_from(dur.as_micros())
        .ok()
        .and_then(|micros| self.0.checked_add(micros))
        .map(Tick)
    }

    fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
      self
        .0
        .checked_sub(earlier.0)
        .map(core::time::Duration::from_micros)
    }
  }

  /// One masked client→server ping, written into a caller-owned buffer.
  fn masked_ping<'b>(buf: &'b mut [u8; 16], payload: &[u8]) -> &'b mut [u8] {
    const KEY: [u8; 4] = [3, 1, 4, 1];
    let header = FrameHeader::new(Opcode::Ping, payload.len() as u64).with_mask(Some(KEY));
    let n = header.encode(buf).unwrap();
    let end = n + payload.len();
    buf[n..end].copy_from_slice(payload);
    apply_mask(&mut buf[n..end], KEY, 0);
    &mut buf[..end]
  }

  fn server() -> Connection<Tick, Server> {
    Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      Tick(0),
    )
  }

  /// F2, bare tier: replacing the slot sheds drain position 0, so the frozen
  /// pre-close prefix must shrink and the survivor lands BEHIND the close.
  ///
  /// There is no overflow queue here, so a second ping replaces the first —
  /// RFC 6455 §5.5.3 (line 2064 of `.rfc-cache/rfc6455.txt`) permits answering
  /// "only the most recently processed Ping frame". But the survivor is
  /// post-close BY IDENTITY, so it must not inherit the departed pong's place
  /// ahead of the close. Before the fix this emitted Pong(B) then the Close.
  #[test]
  fn a_replaced_pre_close_pong_leaves_the_prefix_and_lands_behind_the_close() {
    let mut conn = server();

    let mut a_buf = [0u8; 16];
    let a = masked_ping(&mut a_buf, b"A");
    {
      let mut ev = conn.handle(Tick(0), a).unwrap();
      while ev.next().is_some() {}
    }

    conn.close(CloseCode::GoingAway, "").unwrap();

    let mut b_buf = [0u8; 16];
    let b = masked_ping(&mut b_buf, b"B");
    {
      let mut ev = conn.handle(Tick(0), b).unwrap();
      while ev.next().is_some() {}
    }

    let mut out = [0u8; 32];
    let n = conn.poll_transmit(Tick(0), &mut out).unwrap().unwrap();
    assert_eq!(
      &out[..n],
      &[0x88, 0x02, 0x03, 0xE9],
      "poll 1 must be the close: B replaced A in the slot, so the frozen prefix \
       lost its only entry and must shrink to 0"
    );
    let n = conn.poll_transmit(Tick(0), &mut out).unwrap().unwrap();
    assert_eq!(
      &out[..n],
      &[0x8A, 0x01, b'B'],
      "poll 2 is the surviving pong, behind the close it was queued after"
    );
    assert!(conn.poll_transmit(Tick(0), &mut out).unwrap().is_none());
  }

  #[test]
  fn in_place_encoders_work_on_bare_no_alloc_tier() {
    use crate::{
      connection::role::{Client, tests::Counter},
      constants::MAX_FRAME_HEADER,
    };

    let mut srv = server();
    let mut buf = [0xAAu8; MAX_FRAME_HEADER + 5];
    buf[MAX_FRAME_HEADER..].copy_from_slice(b"Hello");
    let buf_end = buf.len();
    let range = srv
      .encode_text_in_place(&mut buf, MAX_FRAME_HEADER..buf_end)
      .unwrap();
    assert_eq!(range, 12..19);
    assert_eq!(&buf[..12], &[0xAAu8; 12]);
    assert_eq!(&buf[range], &[0x81, 0x05, b'H', b'e', b'l', b'l', b'o']);

    let mut cli: Connection<Tick, Client<Counter>> = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Client::new(Counter(1)),
      Tick(0),
    );
    let mut ping_buf = [0x55u8; MAX_FRAME_HEADER + 2];
    ping_buf[MAX_FRAME_HEADER..].copy_from_slice(b"ok");
    let ping_buf_end = ping_buf.len();
    let ping_range = cli
      .encode_ping_in_place(&mut ping_buf, MAX_FRAME_HEADER..ping_buf_end)
      .unwrap();
    assert_eq!(
      ping_range.len(),
      Connection::<Tick, Client<Counter>>::frame_header_len(2) + 2
    );
    assert_eq!(&ping_buf[..ping_range.start], &[0x55u8; 8]);
  }
}

#[cfg(all(test, feature = "std"))]
mod tests {
  use super::*;
  use crate::{
    connection::{
      Connection, ConnectionConfig,
      role::{Client, Server},
      tests::CountingRng,
    },
    frame::{CloseCode, Decoded, FrameHeader},
    negotiation::Negotiated,
    time::testing::TestInstant,
  };

  fn client() -> Connection<TestInstant, Client<CountingRng>> {
    Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Client::new(CountingRng(0)),
      TestInstant(0),
    )
  }

  fn server() -> Connection<TestInstant, Server> {
    Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      TestInstant(0),
    )
  }

  #[test]
  fn server_text_is_unmasked_and_canonical() {
    let mut conn = server();
    let mut out = [0u8; 32];
    let n = conn.encode_text("Hello", &mut out).unwrap();
    assert_eq!(&out[..n], &[0x81, 0x05, b'H', b'e', b'l', b'l', b'o']);
  }

  #[test]
  fn client_frames_are_masked_with_fresh_keys() {
    let mut conn = client();
    let mut out = [0u8; 32];
    let n1 = conn.encode_text("Hi", &mut out).unwrap();
    let first = out[..n1].to_vec();
    let n2 = conn.encode_text("Hi", &mut out).unwrap();
    let second = out[..n2].to_vec();

    // Both decode as masked text frames with DIFFERENT keys.
    let d1 = match FrameHeader::decode(&first).unwrap() {
      Decoded::Complete(d) => d,
      _ => panic!(),
    };
    let d2 = match FrameHeader::decode(&second).unwrap() {
      Decoded::Complete(d) => d,
      _ => panic!(),
    };
    assert!(d1.header().mask().is_some());
    assert_ne!(d1.header().mask(), d2.header().mask());
    // Unmasking restores the payload.
    let mut payload = first[d1.consumed()..].to_vec();
    crate::frame::mask(&mut payload, d1.header().mask().unwrap(), 0);
    assert_eq!(&payload, b"Hi");
  }

  // A client's frame header ends in its masking key, so `Debug` of the header
  // prints its length and never its bytes.
  #[test]
  fn encoded_header_debug_prints_the_length_and_never_the_key() {
    use crate::debug_probe::shows_bytes;

    let mut conn = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Client::new(CountingRng(200)),
      TestInstant(0),
    );
    let mut payload = *b"Hi";
    let header = conn.prepare_text(&mut payload).unwrap();
    // Two header bytes, then the key.
    let key = header.as_slice()[2..6].to_vec();
    assert_eq!(key, [200u8, 201, 202, 203]);

    assert_eq!(format!("{header:?}"), "EncodedHeader { len: 6, .. }");
    assert!(!shows_bytes(&header, &key));
    assert!(
      shows_bytes(&header.buf, &key),
      "the control: the key is in the buffer a derived `Debug` prints"
    );
  }

  #[test]
  fn fragmentation_sequencing_is_enforced() {
    let mut conn = server();
    let mut out = [0u8; 64];

    assert!(matches!(
      conn.encode_fragment(FragmentKind::Continue, true, b"x", &mut out),
      Err(EncodeError::FragmentSequence)
    ));

    conn
      .encode_fragment(FragmentKind::TextStart, false, b"He", &mut out)
      .unwrap();
    assert!(matches!(
      conn.encode_text("nope", &mut out),
      Err(EncodeError::FragmentSequence)
    ));
    // Control frames are fine mid-message.
    conn.encode_ping(b"k", &mut out).unwrap();
    conn
      .encode_fragment(FragmentKind::Continue, true, b"y", &mut out)
      .unwrap();
    // Sequence complete: a new message may start.
    conn.encode_text("ok", &mut out).unwrap();
  }

  #[test]
  fn control_length_cap() {
    let mut conn = server();
    let mut out = [0u8; 256];
    let big = [0u8; 126];
    assert!(matches!(
      conn.encode_ping(&big, &mut out),
      Err(EncodeError::ControlTooLong)
    ));
    assert!(conn.encode_ping(&big[..125], &mut out).is_ok());
  }

  #[test]
  fn close_initiation_and_send_blocking() {
    let mut conn = server();
    let mut out = [0u8; 64];

    assert!(matches!(
      conn.close(CloseCode::NoStatusReceived, ""),
      Err(EncodeError::InvalidCloseCode)
    ));
    conn.close(CloseCode::Normal, "done").unwrap();
    assert!(matches!(
      conn.encode_text("late", &mut out),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      conn.close(CloseCode::Normal, ""),
      Err(EncodeError::Closing)
    ));

    // poll_transmit emits exactly one close frame, then nothing.
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .unwrap();
    assert_eq!(&out[..n], &[0x88, 0x06, 0x03, 0xE8, b'd', b'o', b'n', b'e']);
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none()
    );
  }

  #[test]
  fn prepare_fragment_masks_in_place_and_returns_the_header() {
    let mut conn = client();
    let mut payload = *b"Hello";
    let header = conn
      .prepare_fragment(FragmentKind::TextStart, true, &mut payload)
      .unwrap();

    // Reassemble header ++ payload: must decode as one masked text frame
    // whose unmasked payload is the original.
    let mut wire = header.as_slice().to_vec();
    wire.extend_from_slice(&payload);
    let d = match crate::frame::FrameHeader::decode(&wire).unwrap() {
      crate::frame::Decoded::Complete(d) => d,
      _ => panic!(),
    };
    assert_eq!(d.header().opcode(), crate::frame::Opcode::Text);
    let key = d.header().mask().unwrap();
    let mut p = wire[d.consumed()..].to_vec();
    crate::frame::mask(&mut p, key, 0);
    assert_eq!(&p, b"Hello");

    // Server side: no mask, payload untouched.
    let mut conn = server();
    let mut payload = *b"Hi";
    let header = conn
      .prepare_fragment(FragmentKind::BinaryStart, true, &mut payload)
      .unwrap();
    assert_eq!(header.as_slice(), &[0x82, 0x02]);
    assert_eq!(&payload, b"Hi");

    // Sequencing shares state with encode_fragment.
    let mut conn = server();
    let mut p = *b"a";
    conn
      .prepare_fragment(FragmentKind::TextStart, false, &mut p)
      .unwrap();
    let mut out = [0u8; 16];
    assert!(matches!(
      conn.encode_text("nope", &mut out),
      Err(EncodeError::FragmentSequence)
    ));
    conn
      .prepare_fragment(FragmentKind::Continue, true, &mut p)
      .unwrap();
  }

  /// The two whole-message aliases, checked against the copying encoders they
  /// are the no-copy twin of: the same bytes on the wire, and the same
  /// fragmentation state left behind.
  ///
  /// The comparison is the assertion. `prepare_binary` reading like the main
  /// path is the whole reason it exists, so what has to hold is that it IS the
  /// main path — a driver that switches `encode_binary` for it must not have
  /// changed what the peer receives.
  #[test]
  fn prepare_binary_and_text_are_the_copying_encoders_without_the_copy() {
    for text in [false, true] {
      let body: &[u8] = if text { b"Hello" } else { &[0x00, 0xFF, 0x7F] };

      // The copying encoder, into its own buffer.
      let mut copying = client();
      let mut out = [0u8; 32];
      let n = if text {
        copying.encode_text("Hello", &mut out).unwrap()
      } else {
        copying.encode_binary(body, &mut out).unwrap()
      };
      let copied = out[..n].to_vec();

      // The no-copy twin, from an identically-seeded client so the mask keys
      // match frame for frame.
      let mut preparing = client();
      let mut payload = body.to_vec();
      let header = if text {
        preparing.prepare_text(&mut payload).unwrap()
      } else {
        preparing.prepare_binary(&mut payload).unwrap()
      };
      let mut vectored = header.as_slice().to_vec();
      vectored.extend_from_slice(&payload);

      assert_eq!(vectored, copied, "text={text}");

      // Both left the connection between messages, so a second whole message
      // is accepted by either.
      preparing.encode_binary(b"next", &mut out).unwrap();
      copying.encode_binary(b"next", &mut out).unwrap();
    }
  }

  /// `prepare_text` is `encode_text`'s §8.1 gate too, and it refuses BEFORE it
  /// masks: the rejected buffer is byte-identical, so the caller may fix the
  /// bytes and retry the same allocation. That ordering is what makes the
  /// no-copy path safe to offer as the default — a driver that masked first
  /// would hand back a buffer it had already scrambled.
  #[test]
  fn prepare_text_refuses_invalid_utf8_without_touching_the_buffer() {
    let mut conn = client();
    let mut payload = [0xFFu8, 0xFE];
    assert!(matches!(
      conn.prepare_text(&mut payload),
      Err(EncodeError::InvalidUtf8)
    ));
    assert_eq!(&payload, &[0xFF, 0xFE], "a refused send masks nothing");

    // Binary takes the same bytes, since §8.1 governs text alone.
    conn
      .prepare_binary(&mut payload)
      .expect("binary accepts arbitrary bytes");

    // And the connection is still usable for a text message afterwards.
    let mut good = *b"ok";
    conn.prepare_text(&mut good).expect("text after a refusal");
  }

  /// RFC 6455 §5.6: a fragment may split a codepoint — only the assembled
  /// message must be valid UTF-8. "é" (0xC3 0xA9) sent as TextStart(0xC3,
  /// fin=false) + Continue(0xA9, fin=true) is LEGAL and must keep working.
  #[test]
  fn text_fragments_may_split_mid_codepoint() {
    let mut conn = server();
    let mut out = [0u8; 32];
    conn
      .encode_fragment(FragmentKind::TextStart, false, &[0xC3], &mut out)
      .expect("a lead byte alone is a legal non-final fragment");
    conn
      .encode_fragment(FragmentKind::Continue, true, &[0xA9], &mut out)
      .expect("the continuation completes 'é' on a boundary");

    // The message reassembles to valid UTF-8 ("é") through a peer's recv path.
    use crate::connection::tests::{Ev, drain, fold_events, masked_frame, server as ref_server};
    let mut srv = ref_server();
    let start = masked_frame(crate::frame::Opcode::Text, false, &[0xC3]);
    let cont = masked_frame(crate::frame::Opcode::Continuation, true, &[0xA9]);
    let mut evs = drain(&mut srv, &start);
    evs.extend(drain(&mut srv, &cont));
    assert_eq!(
      fold_events(evs),
      [
        Ev::Start(crate::connection::MessageKind::Text, false),
        Ev::Text("é".into()),
        Ev::End,
      ]
    );
  }

  /// Invalid UTF-8 text bytes are rejected, and the fragmentation state is left
  /// unchanged: a failed START stays Idle (a fresh start still works); a failed
  /// CONTINUE stays in the text message (a valid continue still works).
  #[test]
  fn invalid_utf8_text_fragment_is_rejected() {
    let mut out = [0u8; 32];

    // Failed START → still Idle: a following valid TextStart succeeds.
    let mut conn = server();
    assert!(matches!(
      conn.encode_fragment(FragmentKind::TextStart, true, &[0xFF], &mut out),
      Err(EncodeError::InvalidUtf8)
    ));
    conn
      .encode_text("recovered", &mut out)
      .expect("a failed start left the connection Idle");

    // Failed CONTINUE → still InText: a following valid continue succeeds and
    // closes the message cleanly.
    let mut conn = server();
    conn
      .encode_fragment(FragmentKind::TextStart, false, b"ab", &mut out)
      .unwrap();
    assert!(matches!(
      conn.encode_fragment(FragmentKind::Continue, false, &[0xFF], &mut out),
      Err(EncodeError::InvalidUtf8)
    ));
    conn
      .encode_fragment(FragmentKind::Continue, true, b"cd", &mut out)
      .expect("the failed continue left the text message in progress");
    // Message done: a new message may start.
    conn.encode_text("next", &mut out).unwrap();
  }

  /// A `fin` fragment that ends mid-codepoint is rejected (the message may not
  /// end mid-character), but the state is preserved so the remaining byte may
  /// be sent to finish the codepoint.
  #[test]
  fn fin_mid_codepoint_is_rejected() {
    let mut conn = server();
    let mut out = [0u8; 32];
    // Start "é" but stop after the lead byte.
    conn
      .encode_fragment(FragmentKind::TextStart, false, &[0xC3], &mut out)
      .unwrap();
    // fin on the lead byte alone (empty continuation) leaves a character in
    // flight → rejected.
    assert!(matches!(
      conn.encode_fragment(FragmentKind::Continue, true, &[], &mut out),
      Err(EncodeError::InvalidUtf8)
    ));
    // State preserved: supplying the trailing byte with fin completes "é".
    conn
      .encode_fragment(FragmentKind::Continue, true, &[0xA9], &mut out)
      .expect("the rejected fin left the in-flight codepoint intact");
  }

  /// `prepare_fragment` must reject invalid outbound text BEFORE it masks the
  /// payload in place: on rejection the buffer is byte-identical (unmasked).
  #[test]
  fn prepare_fragment_validates_before_masking() {
    let mut conn = client();
    let mut payload = [0xFFu8, 0x00, 0xC0];
    let before = payload;
    assert!(matches!(
      conn.prepare_fragment(FragmentKind::TextStart, true, &mut payload),
      Err(EncodeError::InvalidUtf8)
    ));
    assert_eq!(payload, before, "rejected payload must be left unmasked");

    // And the fragmentation state is untouched: a valid whole text send works.
    let mut out = [0u8; 32];
    conn
      .encode_text("ok", &mut out)
      .expect("a rejected prepare_fragment left the connection Idle");
  }

  /// Binary fragments carry arbitrary bytes — no UTF-8 constraint (§5.6 only
  /// governs text).
  #[test]
  fn binary_fragments_accept_arbitrary_bytes() {
    let mut conn = server();
    let mut out = [0u8; 32];
    conn
      .encode_fragment(FragmentKind::BinaryStart, false, &[0xFF, 0xFE], &mut out)
      .expect("binary start accepts non-UTF-8 bytes");
    conn
      .encode_fragment(FragmentKind::Continue, true, &[0x80, 0xC0], &mut out)
      .expect("binary continuation accepts non-UTF-8 bytes");

    // prepare_fragment (client) masks arbitrary binary bytes without validation.
    let mut conn = client();
    let mut payload = [0xFFu8, 0xC0];
    conn
      .prepare_fragment(FragmentKind::BinaryStart, true, &mut payload)
      .expect("binary prepare_fragment accepts non-UTF-8 bytes");
  }

  #[test]
  fn pong_echo_drains_after_ping() {
    use crate::{
      connection::role::Server as Srv,
      frame::{Opcode, mask as apply_mask},
    };
    let mut conn = server();
    // Receive a masked ping (client→server) with payload "abc".
    let key = [9, 9, 9, 9];
    let header = FrameHeader::new(Opcode::Ping, 3).with_mask(Some(key));
    let mut bytes = vec![0u8; header.header_len() + 3];
    let n = header.encode(&mut bytes).unwrap();
    bytes[n..].copy_from_slice(b"abc");
    apply_mask(&mut bytes[n..], key, 0);
    {
      let mut events = conn.handle(TestInstant(0), &mut bytes).unwrap();
      while events.next().is_some() {}
    }
    let mut out = [0u8; 64];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .unwrap();
    // Server pong: unmasked, opcode A, payload "abc".
    assert_eq!(&out[..n], &[0x8A, 0x03, b'a', b'b', b'c']);
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none()
    );
    let _ = Srv::new();
  }

  #[test]
  fn a_pong_owed_before_the_peer_close_still_drains_ahead_of_the_echo() {
    use crate::frame::{Opcode, encode_close_payload, mask as apply_mask};
    let mut conn = server();
    // Peer ping then close in one buffer. THIS TEST PINNED THE DEFECT: it used
    // to assert the echo was the only frame that drained, reading §5.5.2's
    // exemption (line 2043, "unless it already received a Close frame") as
    // though a later Close cancelled an obligation that already existed. It does
    // not. The exemption is a property of the moment the PING arrives, and when
    // this ping arrived no Close had been received — so the pong is owed, and it
    // is queued before the close, so queue-time order puts it first.
    let key = [1, 2, 3, 4];
    let mut bytes = Vec::new();
    let h = FrameHeader::new(Opcode::Ping, 1).with_mask(Some(key));
    let mut f = vec![0u8; h.header_len() + 1];
    let n = h.encode(&mut f).unwrap();
    f[n] = b'p';
    apply_mask(&mut f[n..], key, 0);
    bytes.extend(f);
    let mut payload = [0u8; 8];
    let pn = encode_close_payload(CloseCode::Normal, "", &mut payload).unwrap();
    let h =
      FrameHeader::new(Opcode::Close, u64::try_from(pn).unwrap_or(u64::MAX)).with_mask(Some(key));
    let mut f = vec![0u8; h.header_len() + pn];
    let n = h.encode(&mut f).unwrap();
    f[n..].copy_from_slice(&payload[..pn]);
    apply_mask(&mut f[n..], key, 0);
    bytes.extend(f);

    {
      let mut events = conn.handle(TestInstant(0), &mut bytes).unwrap();
      while events.next().is_some() {}
    }
    let mut out = [0u8; 64];
    // First drain: the owed pong.
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .unwrap();
    assert_eq!(out[0], 0x8A, "the owed pong, not the echo");
    assert_eq!(&out[..n], &[0x8A, 0x01, b'p']);
    // Then the close echo.
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("the close echo");
    assert_eq!(out[0], 0x88);
    let _ = n;
    // And nothing behind it.
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none()
    );
  }

  /// `SendState`'s slot rules, asserted on the state directly rather than
  /// through a `Connection`, because one of them has no reachable sequence.
  ///
  /// "The first queued close wins" is guarded in `queue_close`, and every path
  /// that reaches it is ALREADY guarded elsewhere: `Connection::close` refuses
  /// unless the lifecycle is `Open`, the peer-close echo is behind
  /// `if !matches!(lifecycle, CloseSent)`, and `fail` goes through
  /// `force_close`, which clears the slot first. Deleting the guard therefore
  /// reds nothing at the `Connection` level — measured, not assumed — and an
  /// unreachable guard with no subject is one a later caller can walk past
  /// without a single test disagreeing. Naming it here is what keeps the rule
  /// stated: a fourth writer that queues a second close must not silently
  /// replace the first, because `queued_code` is what `handle_timeout` reports
  /// and the payload is what the peer reads.
  ///
  /// The other half is the INDEPENDENCE of the two slots, which is what the
  /// conformance fix turns on: neither erases the other, in either order.
  #[test]
  fn the_close_slot_and_the_pong_slot_do_not_erase_each_other() {
    let mut send = SendState::new();

    // A pong owed, then a close: BOTH are held. An earlier revision merged
    // these into one tagged slot, and the close displaced the pong; §5.5.2
    // (line 2042) owes that pong until a Close is RECEIVED, so displacing it
    // dropped a frame the RFC requires.
    send.offer_pong([b'p'; MAX_CONTROL_PAYLOAD], 1);
    send.queue_close(CloseCode::GoingAway, "first", 0);
    assert_eq!(send.queued_code, Some(CloseCode::GoingAway));
    // And the queue-order group is frozen at what was owed: the slot's one pong.
    assert_eq!(send.pongs_before_close, 1);
    let (close, close_len) = send.pending_close.expect("a close is queued");
    assert_eq!(&close[..usize::from(close_len)], b"\x03\xE9first");
    let (pong, pong_len) = send.pending_pong.expect("the pong is still owed");
    assert_eq!(&pong[..usize::from(pong_len)], b"p");

    // A SECOND close does not replace the first — neither its code nor its
    // payload — and does not touch the pong.
    send.queue_close(CloseCode::PolicyViolation, "second", 7);
    assert_eq!(send.queued_code, Some(CloseCode::GoingAway));
    let (still, still_len) = send.pending_close.expect("the first close is still queued");
    assert_eq!(&still[..usize::from(still_len)], b"\x03\xE9first");
    assert!(send.pending_pong.is_some());

    assert_eq!(
      send.pongs_before_close, 1,
      "a refused second close must not re-freeze the ordering group either"
    );

    // And the other direction: a pong owed AFTER the close replaces only the
    // pong (§5.5.3's most-recent rule), leaving the close alone. It does NOT
    // join the pre-close group — that is what bounds the close.
    //
    // This assertion USED TO SAY the count was unchanged, and that was the
    // defect: replacing an occupied slot sheds drain position 0, which is
    // inside the frozen prefix, so the prefix must shrink WITH it. Leaving the
    // count alone let the replacement inherit the departed entry's place ahead
    // of the close. The rule the test was reaching for holds more strongly
    // now — the later pong does not join the group, and the one it displaced
    // leaves it.
    let before = send.pongs_before_close;
    send.offer_pong([b'q'; MAX_CONTROL_PAYLOAD], 1);
    let (newer, newer_len) = send.pending_pong.expect("the newer pong is owed");
    assert_eq!(&newer[..usize::from(newer_len)], b"q");
    let (after, after_len) = send.pending_close.expect("the first close is still queued");
    assert_eq!(&after[..usize::from(after_len)], b"\x03\xE9first");
    assert_eq!(
      send.pongs_before_close,
      before - 1,
      "the replaced entry left the frozen prefix, so the prefix shrank with it"
    );

    // `force_close` is the one door that DOES replace a queued close: the
    // failure code is what has to reach the wire. It leaves the pong alone —
    // `poll_transmit`'s terminal gate is what silences that, in one place.
    send.force_close(CloseCode::ProtocolError);
    assert_eq!(send.queued_code, Some(CloseCode::ProtocolError));
    let (failed, failed_len) = send.pending_close.expect("the failure close is queued");
    assert_eq!(&failed[..usize::from(failed_len)], b"\x03\xEA");
    assert!(send.pending_pong.is_some());
  }

  /// Builds one masked client→server ping frame with `payload`.
  fn masked_ping(payload: &[u8]) -> Vec<u8> {
    use crate::frame::{Opcode, mask as apply_mask};
    const KEY: [u8; 4] = [7, 6, 5, 4];
    let h = FrameHeader::new(Opcode::Ping, payload.len() as u64).with_mask(Some(KEY));
    let mut f = vec![0u8; h.header_len() + payload.len()];
    let n = h.encode(&mut f).unwrap();
    f[n..].copy_from_slice(payload);
    apply_mask(&mut f[n..], KEY, 0);
    f
  }

  /// Drains every frame `poll_transmit` will give, as `(opcode_byte, body)`.
  fn drain_all(conn: &mut Connection<TestInstant, Server>) -> Vec<(u8, Vec<u8>)> {
    let mut out = [0u8; 64];
    let mut got = Vec::new();
    while let Some(n) = conn.poll_transmit(TestInstant(0), &mut out).unwrap() {
      let decoded = match FrameHeader::decode(&out[..n]).unwrap() {
        Decoded::Complete(d) => d,
        _ => panic!("incomplete frame"),
      };
      got.push((out[0], out[decoded.consumed()..n].to_vec()));
    }
    got
  }

  /// **Conformance regression 1: `Ping → close() → Ping → drain`.**
  ///
  /// RFC 6455 §5.5.2 (line 2042 of `.rfc-cache/rfc6455.txt`) makes a Pong a MUST
  /// "unless it already received a Close frame". A Close this endpoint SENT is
  /// not one it received, so BOTH pings are owed a pong here — the second as
  /// much as the first, since neither arrived after a received Close.
  ///
  /// **The ORDER is queue-time, and that is what this pins.** The pong owed
  /// before `close()` precedes the close; the pong owed after it follows. An
  /// earlier revision put every pong first unconditionally, which let a peer
  /// alternating Pings with single `poll_transmit` calls starve the close
  /// forever — see `a_close_cannot_be_starved_by_a_ping_per_poll`.
  ///
  /// Both echoes exist because a heap is available (Autobahn §2.10's rule); on
  /// the bare tier the single slot coalesces to the most recent by §5.5.3 (line
  /// 2064), and the close still emerges after exactly one pong.
  #[test]
  fn a_ping_before_a_local_close_precedes_it_and_one_after_follows_it() {
    let mut conn = server();

    let mut before = masked_ping(b"before");
    {
      let mut ev = conn.handle(TestInstant(0), &mut before).unwrap();
      while ev.next().is_some() {}
    }
    conn.close(CloseCode::GoingAway, "bye").unwrap();
    let mut after = masked_ping(b"after");
    {
      let mut ev = conn
        .handle(TestInstant(0), &mut after)
        .expect("input is still accepted in CloseSent");
      while ev.next().is_some() {}
    }

    let got = drain_all(&mut conn);
    let shape: Vec<(u8, &[u8])> = got.iter().map(|(op, b)| (*op, b.as_slice())).collect();
    assert_eq!(
      shape,
      vec![
        (0x8A, b"before".as_slice()),
        (0x88, b"\x03\xE9bye".as_slice()),
        (0x8A, b"after".as_slice()),
      ],
      "the pong queued before the close, then the close, then the one queued after"
    );
  }

  /// `CloseSent → Ping → peer Close`, in its four public shapes.
  ///
  /// A Ping received after our own `close()` is queued BEHIND that close by
  /// queue-time order. When the peer's Close then arrives the branch must say
  /// what becomes of it, and the answer turns on whether our close already
  /// LEFT — the same `close_sent` marker `poll_transmit` and `fail` use:
  ///
  /// * still queued → every owed pong can still be discharged ahead of it, so
  ///   they are promoted into the pre-close prefix;
  /// * already gone → both Close frames are exchanged and §5.5.1 (line 2023 of
  ///   `.rfc-cache/rfc6455.txt`) says the endpoint "MUST close the underlying
  ///   TCP connection". Nothing more goes out; the echoes are dropped.
  ///
  /// Before the fix (a) emitted the Close and then the Pong, and (b) emitted a
  /// Pong after BOTH Close frames had been exchanged.
  #[test]
  fn a_peer_close_in_close_sent_promotes_owed_pongs_or_drops_them() {
    fn peer_close(code: CloseCode) -> Vec<u8> {
      use crate::frame::{Opcode, encode_close_payload, mask as apply_mask};
      const KEY: [u8; 4] = [8, 6, 7, 5];
      let mut payload = [0u8; 8];
      let pn = encode_close_payload(code, "", &mut payload).unwrap();
      let h = FrameHeader::new(Opcode::Close, pn as u64).with_mask(Some(KEY));
      let mut f = vec![0u8; h.header_len() + pn];
      let n = h.encode(&mut f).unwrap();
      f[n..].copy_from_slice(&payload[..pn]);
      apply_mask(&mut f[n..], KEY, 0);
      f
    }
    fn feed(conn: &mut Connection<TestInstant, Server>, bytes: &mut [u8]) {
      let mut ev = conn.handle(TestInstant(0), bytes).unwrap();
      while ev.next().is_some() {}
    }
    fn shape(got: &[(u8, Vec<u8>)]) -> Vec<(u8, &[u8])> {
      got.iter().map(|(op, b)| (*op, b.as_slice())).collect()
    }

    // (a) our close still queued: the owed pong is promoted ahead of it.
    let mut conn = server();
    conn.close(CloseCode::GoingAway, "").unwrap();
    feed(&mut conn, &mut masked_ping(b"P"));
    feed(&mut conn, &mut peer_close(CloseCode::Normal));
    assert!(conn.is_terminal());
    let got = drain_all(&mut conn);
    assert_eq!(
      shape(&got),
      vec![(0x8A, b"P".as_slice()), (0x88, b"\x03\xE9".as_slice())],
      "(a) our close had not left, so the owed pong is discharged ahead of it"
    );

    // (b) our close already left: both Closes are exchanged, nothing follows.
    let mut conn = server();
    conn.close(CloseCode::GoingAway, "").unwrap();
    assert_eq!(
      drain_all(&mut conn).len(),
      1,
      "(b) the close goes out first"
    );
    feed(&mut conn, &mut masked_ping(b"P"));
    feed(&mut conn, &mut peer_close(CloseCode::Normal));
    assert!(
      drain_all(&mut conn).is_empty(),
      "(b) §5.5.1 line 2023: after both Close frames are exchanged the endpoint \
       MUST close the connection — no pong may follow"
    );

    // (c) the same ping, drained BEFORE the peer's close arrives: it goes out.
    let mut conn = server();
    conn.close(CloseCode::GoingAway, "").unwrap();
    assert_eq!(drain_all(&mut conn).len(), 1);
    feed(&mut conn, &mut masked_ping(b"P"));
    let got = drain_all(&mut conn);
    assert_eq!(
      shape(&got),
      vec![(0x8A, b"P".as_slice())],
      "(c) still owed while only OUR close has been sent"
    );
    feed(&mut conn, &mut peer_close(CloseCode::Normal));
    assert!(drain_all(&mut conn).is_empty(), "(c) and nothing after");

    // (d) mixed: one pong owed before the close, one after, then the peer's.
    let mut conn = server();
    feed(&mut conn, &mut masked_ping(b"A"));
    conn.close(CloseCode::GoingAway, "").unwrap();
    feed(&mut conn, &mut masked_ping(b"B"));
    feed(&mut conn, &mut peer_close(CloseCode::Normal));
    let got = drain_all(&mut conn);
    assert_eq!(
      shape(&got),
      vec![
        (0x8A, b"A".as_slice()),
        (0x8A, b"B".as_slice()),
        (0x88, b"\x03\xE9".as_slice()),
      ],
      "(d) both pongs promoted ahead of the close that ends the handshake"
    );
  }

  /// **The starvation bound, on the schedule that exposes it.** With
  /// unconditional pong priority a driver that alternates one inbound Ping with
  /// exactly ONE `poll_transmit` emits a Pong every time and never reaches its
  /// Close, so `close_deadline` never arms. The queue cap does not help — only
  /// one pong is outstanding at a time — and this crate cannot assume a
  /// drain-to-`None` schedule, because the public API neither enforces nor can
  /// express one.
  ///
  /// The bound queue-time order gives is exact within an epoch:
  /// `pongs_before_close` is frozen when the close is queued and only shrinks
  /// while ours is the only Close in play, so the close is emitted **within
  /// `pongs_before_close + 1` polls**. No peer Close arrives here, so this is
  /// that first epoch; the promotion that opens the second one, and the
  /// lifetime bound over both, are on `poll_transmit`. Here one pong was owed
  /// at `close()`, so the budget is **2**, and the test fails if it takes more —
  /// under the old rule it never arrived at all. `close_deadline` must arm on
  /// that drain, which is the whole reason the bound matters.
  #[test]
  fn a_close_cannot_be_starved_by_a_ping_per_poll() {
    use core::time::Duration;
    let config = ConnectionConfig::new().with_close_timeout(Duration::from_secs(3));
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));

    // One pong owed when the close is queued: the budget is 1 + 1 = 2 polls.
    let mut first = masked_ping(b"p0");
    {
      let mut ev = conn.handle(TestInstant(0), &mut first).unwrap();
      while ev.next().is_some() {}
    }
    conn.close(CloseCode::GoingAway, "").unwrap();
    assert_eq!(conn.poll_timeout(), None, "the deadline arms on the drain");

    // The adversarial schedule: one Ping in, exactly one poll out, forever.
    let mut out = [0u8; 64];
    let mut polls = 0usize;
    let mut close_at = None;
    for round in 0..64u32 {
      let mut ping = masked_ping(format!("p{round}").as_bytes());
      {
        let mut ev = conn.handle(TestInstant(0), &mut ping).unwrap();
        while ev.next().is_some() {}
      }
      let n = conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .expect("something is always owed on this schedule");
      polls += 1;
      if out[0] == 0x88 {
        close_at = Some(polls);
        let _ = n;
        break;
      }
    }
    assert_eq!(
      close_at,
      Some(2),
      "the close must emerge within `pongs_before_close + 1` = 2 polls"
    );
    // And it armed the deadline as it went out.
    assert_eq!(conn.poll_timeout(), Some(TestInstant(3_000_000)));
  }

  /// **Conformance regression 2: `close() → drain → Ping → drain`.**
  ///
  /// The `CloseSent` path. Two things were broken here and both are §5.5.2's
  /// (line 2042) Pong MUST, which runs until a Close is RECEIVED:
  ///
  /// * the machine answered nothing after its own close had drained, because
  ///   `poll_transmit` returned `None` for the life of the connection;
  /// * and `encode_pong` — the workaround this crate's own docs pointed a
  ///   caller at — answered `EncodeError::Closing`, because `encode_control`
  ///   refused every non-`Open` lifecycle. The documented escape hatch was shut.
  ///
  /// Both are asserted, because a caller may reasonably use either.
  #[test]
  fn a_ping_after_our_close_has_drained_is_still_answered() {
    let mut conn = server();
    conn.close(CloseCode::Normal, "").unwrap();

    let drained = drain_all(&mut conn);
    assert_eq!(drained.len(), 1, "just the close");
    assert_eq!(drained[0].0, 0x88);

    let mut ping = masked_ping(b"late");
    {
      let mut ev = conn
        .handle(TestInstant(0), &mut ping)
        .expect("input is still accepted in CloseSent");
      while ev.next().is_some() {}
    }

    // (a) The machine answers it, after the close rather than before — the
    // close has already gone, so "as soon as is practical" is now.
    let got = drain_all(&mut conn);
    let shape: Vec<(u8, &[u8])> = got.iter().map(|(op, b)| (*op, b.as_slice())).collect();
    assert_eq!(shape, vec![(0x8A, b"late".as_slice())]);

    // (b) And the by-hand path works in `CloseSent` too. A Ping is legal here
    // as well: §5.5.2 (line 2047) allows one "any time after the connection is
    // established and before the connection is closed", and §7.1.4 makes that
    // the TCP close.
    let mut out = [0u8; 32];
    let n = conn
      .encode_pong(b"manual", &mut out)
      .expect("encode_pong must work while awaiting the peer's close");
    assert_eq!(&out[..n], b"\x8A\x06manual");
    conn
      .encode_ping(b"", &mut out)
      .expect("encode_ping too, by the same clause");

    // Data sends are still refused — that half IS §5.5.1 (line 2002).
    assert!(matches!(
      conn.encode_text("nope", &mut out),
      Err(EncodeError::Closing)
    ));
  }

  /// The boundary, and the SECOND thing this test used to get wrong. §5.5.2's
  /// exemption (line 2043, "unless it already received a Close frame") is a
  /// property of the moment a PING arrives, so it splits into two halves that
  /// this test now pins separately:
  ///
  /// * a pong owed BEFORE the peer's Close still drains — ahead of the echo,
  ///   by queue-time order — because a later Close does not cancel an
  ///   obligation that already existed. This test asserted the opposite;
  /// * a Ping arriving AFTER the Close owes nothing, and `encode_pong` is
  ///   refused, because by then a Close has been received.
  ///
  /// Without the second half, "keep answering pings" would have had no end.
  #[test]
  fn a_received_close_splits_the_pong_obligation_at_the_moment_of_arrival() {
    use crate::frame::{Opcode, encode_close_payload, mask as apply_mask};
    let mut conn = server();

    // One ping (pong owed), then the peer's close, in one batch.
    let mut bytes = masked_ping(b"owed");
    const KEY: [u8; 4] = [2, 4, 6, 8];
    let mut payload = [0u8; 8];
    let pn = encode_close_payload(CloseCode::Normal, "", &mut payload).unwrap();
    let h = FrameHeader::new(Opcode::Close, pn as u64).with_mask(Some(KEY));
    let mut f = vec![0u8; h.header_len() + pn];
    let n = h.encode(&mut f).unwrap();
    f[n..].copy_from_slice(&payload[..pn]);
    apply_mask(&mut f[n..], KEY, 0);
    bytes.extend(f);

    {
      let mut ev = conn.handle(TestInstant(0), &mut bytes).unwrap();
      while ev.next().is_some() {}
    }
    assert!(conn.is_terminal());

    let got = drain_all(&mut conn);
    let shape: Vec<(u8, &[u8])> = got.iter().map(|(op, b)| (*op, b.as_slice())).collect();
    assert_eq!(
      shape,
      vec![(0x8A, b"owed".as_slice()), (0x88, b"\x03\xE8".as_slice()),],
      "the pong owed before the Close arrived, then the echo"
    );

    // The other half: a Ping that arrives after a Close was received owes
    // nothing. `handle` refuses input once terminal, so the machine can never
    // even be offered one — and the by-hand path is shut for the same reason.
    let mut late = masked_ping(b"late");
    assert!(matches!(
      conn.handle(TestInstant(0), &mut late),
      Err(crate::connection::HandleError::Terminal)
    ));
    let mut out = [0u8; 32];
    assert!(matches!(
      conn.encode_pong(b"x", &mut out),
      Err(EncodeError::Closing)
    ));
  }

  /// Regression (Autobahn 2.10): several pings arriving in one `handle` batch
  /// each get their own pong (where `alloc` is available — every tier the
  /// suite runs on). The single-slot design coalesced all but the last.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[test]
  fn ping_flood_in_one_batch_pongs_every_ping_in_order() {
    use crate::frame::{Opcode, mask as apply_mask};
    let mut conn = server();

    // Ten masked pings with distinct payloads, glued into one buffer.
    let key = [9, 8, 7, 6];
    let mut bytes = Vec::new();
    let payloads: Vec<Vec<u8>> = (0..10)
      .map(|i| format!("payload-{i}").into_bytes())
      .collect();
    for p in &payloads {
      let h = FrameHeader::new(Opcode::Ping, p.len() as u64).with_mask(Some(key));
      let mut f = vec![0u8; h.header_len() + p.len()];
      let n = h.encode(&mut f).unwrap();
      f[n..].copy_from_slice(p);
      apply_mask(&mut f[n..], key, 0);
      bytes.extend(f);
    }

    {
      let mut events = conn.handle(TestInstant(0), &mut bytes).unwrap();
      while events.next().is_some() {}
    }

    // Drain every queued pong: ten frames, payloads in arrival order, unmasked.
    let mut out = [0u8; 64];
    let mut got: Vec<Vec<u8>> = Vec::new();
    while let Some(n) = conn.poll_transmit(TestInstant(0), &mut out).unwrap() {
      let decoded = match FrameHeader::decode(&out[..n]).unwrap() {
        Decoded::Complete(d) => d,
        _ => panic!("incomplete pong frame"),
      };
      assert_eq!(decoded.header().opcode(), Opcode::Pong);
      assert!(
        decoded.header().mask().is_none(),
        "server pongs are unmasked"
      );
      got.push(out[decoded.consumed()..n].to_vec());
    }
    assert_eq!(got, payloads, "every ping must be answered, in order");
  }

  /// Regression: a ping FLOOD must not grow memory without bound.
  /// Past the overflow cap the oldest queued echoes are shed (RFC 6455 §5.5.3
  /// lets an endpoint answer only the most recent ping), so draining after a
  /// 100-ping flood yields a bounded pong count whose LAST echo answers the
  /// LAST ping.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[test]
  fn ping_flood_beyond_the_cap_sheds_oldest_and_stays_bounded() {
    use crate::frame::{Opcode, mask as apply_mask};
    let mut conn = server();

    let key = [1, 3, 5, 7];
    let mut bytes = Vec::new();
    let payloads: Vec<Vec<u8>> = (0..100).map(|i| format!("p{i:03}").into_bytes()).collect();
    for p in &payloads {
      let h = FrameHeader::new(Opcode::Ping, p.len() as u64).with_mask(Some(key));
      let mut f = vec![0u8; h.header_len() + p.len()];
      let n = h.encode(&mut f).unwrap();
      f[n..].copy_from_slice(p);
      apply_mask(&mut f[n..], key, 0);
      bytes.extend(f);
    }

    {
      let mut events = conn.handle(TestInstant(0), &mut bytes).unwrap();
      while events.next().is_some() {}
    }

    let mut out = [0u8; 64];
    let mut got: Vec<Vec<u8>> = Vec::new();
    while let Some(n) = conn.poll_transmit(TestInstant(0), &mut out).unwrap() {
      let decoded = match FrameHeader::decode(&out[..n]).unwrap() {
        Decoded::Complete(d) => d,
        _ => panic!("incomplete pong frame"),
      };
      assert_eq!(decoded.header().opcode(), Opcode::Pong);
      got.push(out[decoded.consumed()..n].to_vec());
    }

    // Bounded: one pending slot + the capped overflow queue.
    assert!(
      got.len() <= 17,
      "flood must shed past the cap; drained {} pongs",
      got.len()
    );
    // The most recent ping is always answered (§5.5.3), and answered last.
    assert_eq!(
      got.last().map(Vec::as_slice),
      Some(b"p099".as_slice()),
      "the newest ping's echo must survive the shed"
    );
  }

  /// Exclusion (#14): `poll_transmit` drains an armed keepalive `pending_ping`
  /// only while `Lifecycle::Open`; once `close()` or a peer Close moves the
  /// connection out of `Open`, a previously armed keepalive ping is suppressed.
  #[test]
  fn armed_keepalive_ping_is_suppressed_after_close_and_terminal() {
    use crate::frame::{Opcode, encode_close_payload, mask as apply_mask};
    use core::time::Duration;

    let config = ConnectionConfig::new().with_keepalive(Some(Duration::from_secs(5)));

    // Case A: keepalive armed, then local `close()` before `poll_transmit`.
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));
    assert!(
      conn
        .handle_timeout(TestInstant(5_000_000))
        .unwrap()
        .is_none()
    );
    conn.close(CloseCode::Normal, "").unwrap();
    let mut out = [0u8; 32];
    let n = conn
      .poll_transmit(TestInstant(5_000_000), &mut out)
      .unwrap()
      .expect("our close drains");
    assert_eq!(out[0], 0x88);
    let _ = n;
    assert!(
      conn
        .poll_transmit(TestInstant(5_000_000), &mut out)
        .unwrap()
        .is_none(),
      "armed keepalive ping must not drain after local close"
    );

    // Case B: keepalive armed, then peer Close arrives before `poll_transmit`.
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));
    assert!(
      conn
        .handle_timeout(TestInstant(5_000_000))
        .unwrap()
        .is_none()
    );
    let key = [1, 2, 3, 4];
    let mut payload = [0u8; 4];
    let pn = encode_close_payload(CloseCode::Normal, "", &mut payload).unwrap();
    let h = FrameHeader::new(Opcode::Close, pn as u64).with_mask(Some(key));
    let mut peer_close = vec![0u8; h.header_len() + pn];
    let hn = h.encode(&mut peer_close).unwrap();
    peer_close[hn..].copy_from_slice(&payload[..pn]);
    apply_mask(&mut peer_close[hn..], key, 0);
    {
      let mut ev = conn
        .handle(TestInstant(5_000_000), &mut peer_close)
        .unwrap();
      while ev.next().is_some() {}
    }
    assert!(conn.is_terminal());
    let n = conn
      .poll_transmit(TestInstant(5_000_000), &mut out)
      .unwrap()
      .expect("close echo drains");
    assert_eq!(out[0], 0x88);
    let _ = n;
    assert!(
      conn
        .poll_transmit(TestInstant(5_000_000), &mut out)
        .unwrap()
        .is_none(),
      "armed keepalive ping must not drain after peer close"
    );
  }

  /// Exclusion (#14): mid-fragmentation (`InText` and `InBinary`), control
  /// frames (`encode_ping`, `encode_pong`) and `close()` are excluded from the
  /// fragmentation-sequence ban (RFC 6455 §5.4, §5.5, §5.5.1).
  #[test]
  fn control_frames_and_close_are_allowed_mid_fragmentation() {
    let mut out = [0u8; 64];

    for kind in [FragmentKind::TextStart, FragmentKind::BinaryStart] {
      // Interleaving both Ping and Pong mid-fragmentation keeps the message alive.
      let mut conn = server();
      conn
        .encode_fragment(kind, false, b"head", &mut out)
        .unwrap();
      let pn = conn.encode_ping(b"pi", &mut out).unwrap();
      assert_eq!(&out[..pn], &[0x89, 0x02, b'p', b'i']);
      let pn = conn.encode_pong(b"po", &mut out).unwrap();
      assert_eq!(&out[..pn], &[0x8A, 0x02, b'p', b'o']);
      conn
        .encode_fragment(FragmentKind::Continue, true, b"tail", &mut out)
        .expect("control frames must not disrupt fragmentation state");

      // Starting a Close handshake mid-fragmentation is permitted, and blocks
      // subsequent continuation data frames with `Closing`.
      let mut conn = server();
      conn
        .encode_fragment(kind, false, b"head", &mut out)
        .unwrap();
      conn
        .close(CloseCode::Normal, "bye")
        .expect("close is allowed mid-fragmentation");
      assert!(matches!(
        conn.encode_fragment(FragmentKind::Continue, true, b"tail", &mut out),
        Err(EncodeError::Closing)
      ));
    }
  }

  #[test]
  fn frame_header_len_matches_rfc6455_boundaries_without_instant_bound() {
    struct NotAnInstant;

    let cases = [
      (0usize, 2usize, 6usize),
      (1, 2, 6),
      (125, 2, 6),
      (126, 4, 8),
      (65_535, 4, 8),
      (65_536, 10, 14),
      (1_000_000, 10, 14),
    ];
    for (len, srv_expected, cli_expected) in cases {
      let srv_len = Connection::<NotAnInstant, Server>::frame_header_len(len);
      let cli_len = Connection::<NotAnInstant, Client<CountingRng>>::frame_header_len(len);
      assert_eq!(srv_len, srv_expected, "server len={len}");
      assert_eq!(cli_len, cli_expected, "client len={len}");
      assert_eq!(
        srv_len,
        FrameHeader::new(crate::frame::Opcode::Binary, len as u64).header_len()
      );
      assert_eq!(
        cli_len,
        FrameHeader::new(crate::frame::Opcode::Binary, len as u64)
          .with_mask(Some([1, 2, 3, 4]))
          .header_len()
      );
    }
  }

  #[test]
  fn in_place_binary_and_text_match_encode_byte_for_byte_across_length_boundaries() {
    use crate::constants::MAX_FRAME_HEADER;

    const SENTINEL: u8 = 0xA5;

    for (len, offsets) in [
      (0usize, &[0usize, MAX_FRAME_HEADER, 64][..]),
      (1, &[0, MAX_FRAME_HEADER, 64]),
      (125, &[0, MAX_FRAME_HEADER, 64]),
      (126, &[0, MAX_FRAME_HEADER, 64]),
      (256, &[0, MAX_FRAME_HEADER, 64]),
      (65_535, &[MAX_FRAME_HEADER]),
      (65_536, &[0, MAX_FRAME_HEADER]),
    ] {
      let bin_payload: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
        .collect();
      let text_payload: String = (0..len)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();

      for &offset_spec in offsets {
        // Server: binary + text.
        let srv_offset = if offset_spec == 0 {
          Connection::<TestInstant, Server>::frame_header_len(len)
        } else {
          offset_spec
        };
        let mut srv_ip = server();
        let mut srv_ref = server();
        let mut ref_out = vec![0u8; len + MAX_FRAME_HEADER];

        let ref_n = srv_ref.encode_binary(&bin_payload, &mut ref_out).unwrap();
        let mut buf = vec![SENTINEL; srv_offset + len];
        buf[srv_offset..].copy_from_slice(&bin_payload);
        let buf_end = buf.len();
        let range = srv_ip
          .encode_binary_in_place(&mut buf, srv_offset..buf_end)
          .unwrap();
        assert_eq!(range.end, buf.len());
        assert_eq!(&buf[range.clone()], &ref_out[..ref_n]);
        assert!(buf[..range.start].iter().all(|&b| b == SENTINEL));

        let ref_n = srv_ref.encode_text(&text_payload, &mut ref_out).unwrap();
        let mut buf = vec![SENTINEL; srv_offset + len];
        buf[srv_offset..].copy_from_slice(text_payload.as_bytes());
        let buf_end = buf.len();
        let range = srv_ip
          .encode_text_in_place(&mut buf, srv_offset..buf_end)
          .unwrap();
        assert_eq!(range.end, buf.len());
        assert_eq!(&buf[range.clone()], &ref_out[..ref_n]);
        assert!(buf[..range.start].iter().all(|&b| b == SENTINEL));

        // Client: binary + text with identical seeded RNG.
        let cli_offset = if offset_spec == 0 {
          Connection::<TestInstant, Client<CountingRng>>::frame_header_len(len)
        } else {
          offset_spec
        };
        let mut cli_ip = client();
        let mut cli_ref = client();

        let ref_n = cli_ref.encode_binary(&bin_payload, &mut ref_out).unwrap();
        let mut buf = vec![SENTINEL; cli_offset + len];
        buf[cli_offset..].copy_from_slice(&bin_payload);
        let buf_end = buf.len();
        let range = cli_ip
          .encode_binary_in_place(&mut buf, cli_offset..buf_end)
          .unwrap();
        assert_eq!(range.end, buf.len());
        assert_eq!(&buf[range.clone()], &ref_out[..ref_n]);
        assert!(buf[..range.start].iter().all(|&b| b == SENTINEL));

        let ref_n = cli_ref.encode_text(&text_payload, &mut ref_out).unwrap();
        let mut buf = vec![SENTINEL; cli_offset + len];
        buf[cli_offset..].copy_from_slice(text_payload.as_bytes());
        let buf_end = buf.len();
        let range = cli_ip
          .encode_text_in_place(&mut buf, cli_offset..buf_end)
          .unwrap();
        assert_eq!(range.end, buf.len());
        assert_eq!(&buf[range.clone()], &ref_out[..ref_n]);
        assert!(buf[..range.start].iter().all(|&b| b == SENTINEL));
      }
    }
  }

  #[test]
  fn in_place_errors_are_transactional_leaving_buf_rng_and_state_untouched() {
    use crate::constants::MAX_FRAME_HEADER;

    let mut conn = client();

    // 1. payload.end > buf.len() -> BufferTooSmall(payload.end, buf.len()),
    // and payload.start > payload.end -> InvalidPayloadRange, on the data and
    // the control path alike.
    let mut small = [0x11u8, 0x22, 0x33];
    let snap = small;
    let err = conn.encode_binary_in_place(&mut small, 10..10).unwrap_err();
    assert_eq!(
      err,
      EncodeError::BufferTooSmall(BufferTooSmallDetail::new(10, 3))
    );
    assert_eq!(small, snap);

    let err = conn.encode_ping_in_place(&mut small, 1..4).unwrap_err();
    assert_eq!(
      err,
      EncodeError::BufferTooSmall(BufferTooSmallDetail::new(4, 3))
    );
    assert_eq!(small, snap);

    // Written as a struct so no lint reads it as a mistake: it is the input.
    let inverted = Range { start: 2, end: 1 };
    let err = conn
      .encode_binary_in_place(&mut small, inverted.clone())
      .unwrap_err();
    assert_eq!(err, EncodeError::InvalidPayloadRange);
    assert_eq!(small, snap);
    let err = conn
      .encode_pong_in_place(&mut small, inverted.clone())
      .unwrap_err();
    assert_eq!(err, EncodeError::InvalidPayloadRange);
    assert_eq!(small, snap);
    // An inverted range that also ends past the buffer is reported as inverted.
    let inverted_and_long = Range { start: 9, end: 5 };
    assert_eq!(
      conn
        .encode_text_in_place(&mut small, inverted_and_long)
        .unwrap_err(),
      EncodeError::InvalidPayloadRange
    );
    assert_eq!(small, snap);

    // 2. Insufficient headroom across short (6B), 16-bit (8B), and 64-bit
    // (14B) client tiers: HeadroomTooSmall(header_len, payload.start), with
    // and without bytes behind the payload.
    for (payload_len, header_len) in [(5usize, 6usize), (126, 8), (65_536, 14)] {
      let short_offset = header_len - 1;
      for trailing in [0usize, 7] {
        let mut buf = vec![0x7Au8; short_offset + payload_len + trailing];
        let snap = buf.clone();
        let err = conn
          .encode_binary_in_place(&mut buf, short_offset..short_offset + payload_len)
          .unwrap_err();
        assert_eq!(
          err,
          EncodeError::HeadroomTooSmall(HeadroomTooSmallDetail::new(header_len, short_offset))
        );
        assert_eq!(buf, snap);
      }
    }

    // 3. Invalid UTF-8 and truncated multibyte with fin=true.
    let mut invalid_utf8 = vec![0x33u8; MAX_FRAME_HEADER + 2];
    invalid_utf8[MAX_FRAME_HEADER..].copy_from_slice(&[0xFF, 0xFE]);
    let snap = invalid_utf8.clone();
    let invalid_utf8_end = invalid_utf8.len();
    assert_eq!(
      conn
        .encode_text_in_place(&mut invalid_utf8, MAX_FRAME_HEADER..invalid_utf8_end)
        .unwrap_err(),
      EncodeError::InvalidUtf8
    );
    assert_eq!(invalid_utf8, snap);

    let mut truncated_utf8 = vec![0x44u8; MAX_FRAME_HEADER + 2];
    truncated_utf8[MAX_FRAME_HEADER..].copy_from_slice(&[0xE2, 0x82]);
    let snap = truncated_utf8.clone();
    let truncated_utf8_end = truncated_utf8.len();
    assert_eq!(
      conn
        .encode_text_in_place(&mut truncated_utf8, MAX_FRAME_HEADER..truncated_utf8_end)
        .unwrap_err(),
      EncodeError::InvalidUtf8
    );
    assert_eq!(truncated_utf8, snap);

    // 4. FragmentSequence (Continue while Idle).
    let mut cont = vec![0x55u8; MAX_FRAME_HEADER + 3];
    cont[MAX_FRAME_HEADER..].copy_from_slice(b"abc");
    let snap = cont.clone();
    let cont_end = cont.len();
    assert_eq!(
      conn
        .encode_fragment_in_place(
          FragmentKind::Continue,
          true,
          &mut cont,
          MAX_FRAME_HEADER..cont_end
        )
        .unwrap_err(),
      EncodeError::FragmentSequence
    );
    assert_eq!(cont, snap);

    // 5. ControlTooLong (126 B ping/pong) and insufficient control headroom (5 B for client).
    let mut big_ping = vec![0x66u8; MAX_FRAME_HEADER + 126];
    let snap = big_ping.clone();
    let big_ping_end = big_ping.len();
    assert_eq!(
      conn
        .encode_ping_in_place(&mut big_ping, MAX_FRAME_HEADER..big_ping_end)
        .unwrap_err(),
      EncodeError::ControlTooLong
    );
    assert_eq!(big_ping, snap);

    let mut tight_pong = vec![0x77u8; 5 + 2];
    let snap = tight_pong.clone();
    let err = conn
      .encode_pong_in_place(&mut tight_pong, 5..7)
      .unwrap_err();
    let detail = err
      .try_unwrap_headroom_too_small_ref()
      .expect("HeadroomTooSmall variant");
    assert_eq!(detail.needed(), 6);
    assert_eq!(detail.have(), 5);
    assert_eq!(
      err.to_string(),
      "headroom too small: the frame header needs 6 bytes before the payload, had 5"
    );
    assert_eq!(
      EncodeError::InvalidPayloadRange.to_string(),
      "payload range starts after it ends"
    );
    assert_eq!(tight_pong, snap);

    // Verify RNG never advanced across any of the rejections above: the first
    // valid client frame must draw mask key [0, 1, 2, 3] from CountingRng(0).
    let mut ok_buf = vec![0x99u8; MAX_FRAME_HEADER + 2];
    ok_buf[MAX_FRAME_HEADER..].copy_from_slice(b"ok");
    let ok_buf_end = ok_buf.len();
    let r = conn
      .encode_text_in_place(&mut ok_buf, MAX_FRAME_HEADER..ok_buf_end)
      .unwrap();
    let Decoded::Complete(d) = FrameHeader::decode(&ok_buf[r]).unwrap() else {
      panic!("complete header");
    };
    assert_eq!(d.header().mask(), Some([0, 1, 2, 3]));

    // 6. Closing beats BufferTooSmall even on an empty buffer for data frames,
    // while control frames remain permitted in CloseSent and return Closing in Terminal.
    conn.close(CloseCode::Normal, "bye").unwrap();
    let mut empty: [u8; 0] = [];
    assert_eq!(
      conn
        .encode_binary_in_place(&mut empty, MAX_FRAME_HEADER..MAX_FRAME_HEADER)
        .unwrap_err(),
      EncodeError::Closing
    );
    let mut ping_in_close_sent = vec![0u8; MAX_FRAME_HEADER + 2];
    ping_in_close_sent[MAX_FRAME_HEADER..].copy_from_slice(b"hi");
    let ping_in_close_sent_end = ping_in_close_sent.len();
    assert!(
      conn
        .encode_ping_in_place(
          &mut ping_in_close_sent,
          MAX_FRAME_HEADER..ping_in_close_sent_end
        )
        .is_ok()
    );
    let mut pong_in_close_sent = vec![0u8; MAX_FRAME_HEADER + 2];
    pong_in_close_sent[MAX_FRAME_HEADER..].copy_from_slice(b"yo");
    let pong_in_close_sent_end = pong_in_close_sent.len();
    assert!(
      conn
        .encode_pong_in_place(
          &mut pong_in_close_sent,
          MAX_FRAME_HEADER..pong_in_close_sent_end
        )
        .is_ok()
    );

    // Transition to Terminal via server Close frame -> control frames now fail with Closing.
    let mut peer_close = [0x88u8, 0x02, 0x03, 0xE8];
    {
      let mut ev = conn.handle(TestInstant(0), &mut peer_close).unwrap();
      while ev.next().is_some() {}
    }
    assert!(conn.is_terminal());
    assert_eq!(
      conn
        .encode_ping_in_place(&mut empty, MAX_FRAME_HEADER..MAX_FRAME_HEADER)
        .unwrap_err(),
      EncodeError::Closing
    );
    assert_eq!(
      conn
        .encode_pong_in_place(&mut empty, MAX_FRAME_HEADER..MAX_FRAME_HEADER)
        .unwrap_err(),
      EncodeError::Closing
    );
  }

  #[test]
  fn in_place_fragmentation_utf8_and_cross_api_interoperability() {
    use crate::{
      connection::events::{Event, MessageKind},
      constants::MAX_FRAME_HEADER,
    };

    // Split 4-byte emoji U+1F600 (F0 9F 98 80) across three fragments mixing
    // encode_fragment_in_place and prepare_fragment, interleaved with in-place
    // Ping and Pong control frames.
    let mut cli = client();
    let mut wire = Vec::new();

    // Fragment 1 (in-place): first 2 bytes of emoji, non-fin.
    let mut f1 = vec![0u8; MAX_FRAME_HEADER + 2];
    f1[MAX_FRAME_HEADER..].copy_from_slice(&[0xF0, 0x9F]);
    let f1_end = f1.len();
    let r1 = cli
      .encode_fragment_in_place(
        FragmentKind::TextStart,
        false,
        &mut f1,
        MAX_FRAME_HEADER..f1_end,
      )
      .unwrap();
    wire.extend_from_slice(&f1[r1]);

    // Starting a new message mid-fragmentation is rejected without touching buffer.
    let mut bad_start = vec![0xCCu8; MAX_FRAME_HEADER + 1];
    bad_start[MAX_FRAME_HEADER] = b'x';
    let snap = bad_start.clone();
    let bad_start_end = bad_start.len();
    assert_eq!(
      cli
        .encode_text_in_place(&mut bad_start, MAX_FRAME_HEADER..bad_start_end)
        .unwrap_err(),
      EncodeError::FragmentSequence
    );
    assert_eq!(bad_start, snap);

    // A continuation refused for its range or for its headroom changes
    // neither the buffer nor the fragmentation state: the message is still
    // open, as the fragments below show. Its one byte is the emoji's third,
    // so the sequencing and UTF-8 checks pass and the headroom is what fails.
    let mut bad_cont = [0xC1u8, 0x98];
    let snap = bad_cont;
    assert_eq!(
      cli
        .encode_fragment_in_place(
          FragmentKind::Continue,
          false,
          &mut bad_cont,
          Range { start: 2, end: 1 },
        )
        .unwrap_err(),
      EncodeError::InvalidPayloadRange
    );
    assert_eq!(
      cli
        .encode_fragment_in_place(FragmentKind::Continue, false, &mut bad_cont, 1..2)
        .unwrap_err(),
      EncodeError::HeadroomTooSmall(HeadroomTooSmallDetail::new(6, 1))
    );
    assert_eq!(bad_cont, snap);

    // Interleaved Ping & Pong in place mid-fragmentation.
    let mut ping_buf = vec![0u8; MAX_FRAME_HEADER + 2];
    ping_buf[MAX_FRAME_HEADER..].copy_from_slice(b"pi");
    let ping_buf_end = ping_buf.len();
    let rp = cli
      .encode_ping_in_place(&mut ping_buf, MAX_FRAME_HEADER..ping_buf_end)
      .unwrap();
    wire.extend_from_slice(&ping_buf[rp]);

    let mut pong_buf = vec![0u8; MAX_FRAME_HEADER + 2];
    pong_buf[MAX_FRAME_HEADER..].copy_from_slice(b"po");
    let pong_buf_end = pong_buf.len();
    let rpo = cli
      .encode_pong_in_place(&mut pong_buf, MAX_FRAME_HEADER..pong_buf_end)
      .unwrap();
    wire.extend_from_slice(&pong_buf[rpo]);

    // Fragment 2 (vectored prepare_fragment): 3rd byte of emoji, non-fin.
    let mut f2_payload = [0x98u8];
    let f2_hdr = cli
      .prepare_fragment(FragmentKind::Continue, false, &mut f2_payload)
      .unwrap();
    wire.extend_from_slice(f2_hdr.as_slice());
    wire.extend_from_slice(&f2_payload);

    // Attempting fin with incomplete UTF-8 fails without mutating state.
    let mut bad_fin = vec![0xDDu8; MAX_FRAME_HEADER];
    let snap = bad_fin.clone();
    let bad_fin_end = bad_fin.len();
    assert_eq!(
      cli
        .encode_fragment_in_place(
          FragmentKind::Continue,
          true,
          &mut bad_fin,
          MAX_FRAME_HEADER..bad_fin_end
        )
        .unwrap_err(),
      EncodeError::InvalidUtf8
    );
    assert_eq!(bad_fin, snap);

    // Fragment 3 (in-place): final byte of emoji, fin=true.
    let mut f3 = vec![0u8; MAX_FRAME_HEADER + 1];
    f3[MAX_FRAME_HEADER] = 0x80;
    let f3_end = f3.len();
    let r3 = cli
      .encode_fragment_in_place(
        FragmentKind::Continue,
        true,
        &mut f3,
        MAX_FRAME_HEADER..f3_end,
      )
      .unwrap();
    wire.extend_from_slice(&f3[r3]);

    // Feed the combined wire stream into a Server and verify exact delivery.
    let mut srv = server();
    let mut kind = None;
    let mut text = String::new();
    let mut pings = Vec::new();
    let mut pongs = Vec::new();
    let mut ended = false;
    {
      let mut ev = srv.handle(TestInstant(0), &mut wire).unwrap();
      while let Some(e) = ev.next() {
        match e {
          Event::MessageStart(s) => kind = Some(s.kind()),
          Event::TextChunk(t) => {
            text.push_str(t.prefix());
            text.push_str(t.body());
          }
          Event::Ping(p) => pings.push(p.as_slice().to_vec()),
          Event::Pong(p) => pongs.push(p.as_slice().to_vec()),
          Event::MessageEnd => ended = true,
          other => panic!("unexpected event: {other:?}"),
        }
      }
    }
    assert_eq!(kind, Some(MessageKind::Text));
    assert_eq!(text, "😀");
    assert_eq!(pings, vec![b"pi".to_vec()]);
    assert_eq!(pongs, vec![b"po".to_vec()]);
    assert!(ended);
  }

  // A fixed 4,096-byte slot that still holds an earlier message, with a short
  // message staged at 14: the frame is the message and nothing else, and every
  // old byte behind it stays as it was, on both roles and on the data and
  // control paths. Only the range counts toward the control cap, and only the
  // range is validated as UTF-8.
  #[test]
  fn in_place_encoders_send_only_the_payload_range_of_a_stale_slot() {
    use crate::{connection::events::Event, constants::MAX_FRAME_HEADER};

    const OLD: u8 = 0xEE;
    const SLOT: usize = 4096;
    let message = b"hello";
    let payload = MAX_FRAME_HEADER..MAX_FRAME_HEADER + message.len();
    let staged = |fill: u8| {
      let mut slot = vec![fill; SLOT];
      slot[payload.clone()].copy_from_slice(message);
      slot
    };

    // Server binary: byte-identical to the copying encoder.
    let mut slot = staged(OLD);
    let range = server()
      .encode_binary_in_place(&mut slot, payload.clone())
      .unwrap();
    assert_eq!(range.end, payload.end);
    let mut reference = [0u8; 16];
    let n = server().encode_binary(message, &mut reference).unwrap();
    assert_eq!(&slot[range.clone()], &reference[..n]);
    assert!(slot[..range.start].iter().all(|&b| b == OLD));
    assert!(slot[payload.end..].iter().all(|&b| b == OLD));

    // Client binary: masked, and the peer reads the message and nothing more.
    let mut slot = staged(OLD);
    let range = client()
      .encode_binary_in_place(&mut slot, payload.clone())
      .unwrap();
    assert_eq!(range.end, payload.end);
    assert!(slot[..range.start].iter().all(|&b| b == OLD));
    assert!(slot[payload.end..].iter().all(|&b| b == OLD));
    let mut frame = slot[range].to_vec();
    let mut delivered = Vec::new();
    let mut srv = server();
    {
      let mut ev = srv.handle(TestInstant(0), &mut frame).unwrap();
      while let Some(e) = ev.next() {
        if let Event::BinaryChunk(chunk) = e {
          delivered.extend_from_slice(chunk);
        }
      }
    }
    assert_eq!(delivered, message);

    // Text: the old bytes are not UTF-8, and are never read.
    let mut slot = staged(0xFF);
    let range = server()
      .encode_text_in_place(&mut slot, payload.clone())
      .unwrap();
    assert_eq!(range, payload.start - 2..payload.end);
    assert!(slot[payload.end..].iter().all(|&b| b == 0xFF));

    // A fragment staged mid-slot.
    let mut slot = staged(OLD);
    let range = server()
      .encode_fragment_in_place(FragmentKind::BinaryStart, false, &mut slot, payload.clone())
      .unwrap();
    assert_eq!(range, payload.start - 2..payload.end);
    assert!(slot[payload.end..].iter().all(|&b| b == OLD));

    // Ping and pong: the slot is far over 125 bytes, the range is not.
    let mut slot = staged(OLD);
    let range = client()
      .encode_ping_in_place(&mut slot, payload.clone())
      .unwrap();
    assert_eq!(range, payload.start - 6..payload.end);
    assert!(slot[payload.end..].iter().all(|&b| b == OLD));
    let mut slot = staged(OLD);
    let range = client()
      .encode_pong_in_place(&mut slot, payload.clone())
      .unwrap();
    assert_eq!(range, payload.start - 6..payload.end);
    assert!(slot[payload.end..].iter().all(|&b| b == OLD));
  }

  mod in_place_properties {
    use super::*;
    use crate::{connection::events::Event, constants::MAX_FRAME_HEADER};
    use proptest::prelude::*;

    proptest! {
      #[test]
      fn in_place_binary_matches_encode_and_round_trips(
        payload in proptest::collection::vec(any::<u8>(), 0..300),
        extra_headroom in 0usize..=48,
        trailing in 0usize..=48,
        sentinel in any::<u8>(),
        seed in any::<u8>(),
      ) {
        let offset = MAX_FRAME_HEADER + extra_headroom;
        let end = offset + payload.len();

        // Client -> Server
        let mut cli_ip = Connection::new(
          &Negotiated::none(),
          ConnectionConfig::default(),
          Client::new(CountingRng(seed)),
          TestInstant(0),
        );
        let mut cli_ref = Connection::new(
          &Negotiated::none(),
          ConnectionConfig::default(),
          Client::new(CountingRng(seed)),
          TestInstant(0),
        );
        let mut ref_out = vec![0u8; payload.len() + MAX_FRAME_HEADER];
        let ref_n = cli_ref.encode_binary(&payload, &mut ref_out).unwrap();

        let mut buf = vec![sentinel; end + trailing];
        buf[offset..end].copy_from_slice(&payload);
        let range = cli_ip.encode_binary_in_place(&mut buf, offset..end).unwrap();
        prop_assert_eq!(range.end, end);
        prop_assert_eq!(&buf[range.clone()], &ref_out[..ref_n]);
        prop_assert!(buf[..range.start].iter().all(|&b| b == sentinel));
        prop_assert!(buf[end..].iter().all(|&b| b == sentinel));

        // Round-trip through peer Server::handle.
        let mut srv = server();
        let mut delivered = Vec::new();
        let mut ended = false;
        {
          let mut ev = srv.handle(TestInstant(0), &mut buf[range]).unwrap();
          while let Some(e) = ev.next() {
            match e {
              Event::BinaryChunk(chunk) => delivered.extend_from_slice(chunk),
              Event::MessageEnd => ended = true,
              Event::MessageStart(_) => {}
              other => return Err(proptest::test_runner::TestCaseError::fail(format!("unexpected: {other:?}"))),
            }
          }
        }
        prop_assert!(ended);
        prop_assert_eq!(delivered, payload);
      }
    }
  }
}
