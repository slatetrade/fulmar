//! The receive state machine: incremental header assembly, policy, in-place
//! unmasking, chunked delivery.
//!
//! ## Cursor mechanics
//!
//! [`Events`] holds the input as `Option<&'a mut [u8]>` and never indexes a
//! fixed position into it. Each step splits the *front* off that slice with
//! [`slice::split_at_mut`]: header and consumed-control bytes are split off
//! and dropped, payload bytes are split off, unmasked in place, then handed
//! out as a shared reborrow while the tail is kept for the next step. All
//! offsets are therefore relative to the current tail, and yielded chunks
//! never alias the bytes still owned by the cursor — the safe replacement for
//! the unsafe reborrow the sketch warned against.
//!
//! [`Events::next`] is a **lending iterator**: each event borrows the cursor
//! and is valid only until the next `next()` call. Uncompressed chunks point
//! into the input slice with no copy (the split-off `&'a mut [u8]` reborrows
//! to a shared slice at the shorter `&mut self` lifetime); compressed chunks
//! point into the cursor's internal inflate buffer (same lifetime). Narrowing
//! both to the `&mut self` borrow lets one signature cover both without
//! copying the uncompressed path.

use super::{Connection, Lifecycle, events::*, role::Role};
use crate::{
  constants::{MAX_CONTROL_PAYLOAD, MAX_FRAME_HEADER},
  frame::{CloseCode, Decoded, FrameHeader, Opcode, decode_close_payload, mask},
  time::Instant,
  utf8::Utf8Validator,
};

/// Caller-contract errors from [`Connection::handle`] and
/// [`Connection::observe`] — two entry points over one refusal site, since
/// both are the same `feed`. Protocol violations are NOT errors — they surface
/// as a final [`Event::Closed`].
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HandleError {
  /// The connection is terminal; feeding more input is a caller bug.
  #[error("connection is terminal")]
  Terminal,

  /// `now` is earlier than an instant this connection has already been given
  /// through any of its four `now`-taking entry points. See
  /// [`Connection::handle`] and [`Connection::observe`].
  #[error("`now` is earlier than an instant this connection has already been given")]
  ClockWentBackwards,
}

/// Where the receive machine is within the byte stream.
///
/// `Debug` is derived for tests alone, as the whole-state oracle a refused call
/// is compared against. It prints the header bytes accumulated so far and the
/// masking key, so no build outside the tests has it: `Connection`'s own `Debug`
/// reaches this state through `FrameDebug`.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum FrameState {
  /// Accumulating a (possibly split) header.
  Header {
    buf: [u8; MAX_FRAME_HEADER],
    len: usize,
  },
  /// Streaming a data-frame payload.
  DataPayload {
    remaining: u64,
    mask: Option<[u8; 4]>,
    offset: u64,
    fin: bool,
  },
  /// Accumulating a control-frame payload (≤ 125 bytes, never split-yielded).
  ControlPayload {
    opcode: Opcode,
    remaining: u64,
    mask: Option<[u8; 4]>,
    offset: u64,
  },
}

/// A `FrameState` as `Connection`'s `Debug` prints it: the variant, the payload
/// bytes that remain and the flags, and whether the frame is masked. Never the
/// header bytes accumulated so far and never the masking key.
pub(crate) struct FrameDebug<'a>(pub(crate) &'a FrameState);

impl core::fmt::Debug for FrameDebug<'_> {
  /// The variant, the header bytes held so far as a count, or the payload
  /// bytes that remain, and whether the frame is masked; never a header byte
  /// or the key.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    // Exhaustive, with no `..`: a field added to `FrameState` does not compile
    // here until it is printed or this impl says why it is not.
    match self.0 {
      FrameState::Header { buf: _, len } => f
        .debug_struct("Header")
        .field("len", len)
        .finish_non_exhaustive(),
      FrameState::DataPayload {
        remaining,
        mask,
        offset,
        fin,
      } => f
        .debug_struct("DataPayload")
        .field("remaining", remaining)
        .field("offset", offset)
        .field("fin", fin)
        .field("masked", &mask.is_some())
        .finish_non_exhaustive(),
      FrameState::ControlPayload {
        opcode,
        remaining,
        mask,
        offset,
      } => f
        .debug_struct("ControlPayload")
        .field("opcode", opcode)
        .field("remaining", remaining)
        .field("offset", offset)
        .field("masked", &mask.is_some())
        .finish_non_exhaustive(),
    }
  }
}

/// An in-progress fragmented message.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum MessageState {
  /// Between messages.
  Idle,
  /// Inside a message.
  InMessage {
    kind: MessageKind,
    compressed: bool,
    received: u64,
    /// This message's payload is being SKIPPED — no unmask, no UTF-8
    /// validation, no inflate, no size accounting — and only
    /// `MessageStart`/`MessageEnd` are surfaced for it. Set at the message's
    /// start when the cursor is in observation mode
    /// ([`Connection::observe`]) or when the inbound inflate context is
    /// poisoned, and at any run a cursor skips.
    ///
    /// It is per-MESSAGE rather than per-call because the two entry points
    /// can feed one message between them: a message half of which was never
    /// decoded must not be decoded from the middle. The UTF-8 validator is
    /// the sharpest reason — its carry is seeded at `MessageStart`, so
    /// validating a tail whose head was skipped can split a multi-byte
    /// character and fail a conforming peer with 1007 — and the inflater is
    /// the same shape one layer down.
    skipped: bool,
  },
}

/// The receive half of a connection's state.
///
/// `Debug` is derived for tests alone, for the reason `FrameState`'s is: it
/// prints the control buffer, the queued pong payloads and the carried
/// character, which are the peer's bytes. `Connection`'s own `Debug` reads the
/// counts and flags out of this state itself.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct RecvState {
  pub(crate) frame: FrameState,
  pub(crate) message: MessageState,
  pub(crate) utf8: Utf8Validator,
  /// Carry bytes of a char split across `handle` calls (len ≤ 3).
  pub(crate) text_carry: ([u8; 4], u8),
  /// Additional pongs owed when several pings arrive before `poll_transmit`
  /// drains the first. The FIRST echo does not live here — it goes in the
  /// outbound pong slot,
  /// [`SendState::pending_pong`](super::send::SendState::pending_pong), which
  /// is its own buffer beside the queued close rather than shared with it (see
  /// [`SendState`](super::send::SendState) for why one slot could not serve
  /// both). RFC 6455 §5.5.3 permits answering only the most
  /// recent ping, so on the bare (`no_alloc`) tier that one slot is the whole
  /// story and later pings coalesce into it; where a heap is available we echo
  /// every ping (Autobahn §2.10) up to [`MAX_PENDING_PONGS`] — past that, the
  /// OLDEST queued echo is shed (the §5.5.3 most-recent rule makes shedding
  /// conformant), so a ping flood cannot grow memory without bound.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  pub(crate) pong_overflow: std::collections::VecDeque<([u8; MAX_CONTROL_PAYLOAD], u8)>,
  /// Close/ping/pong payload accumulator (control frames may split across
  /// reads).
  pub(crate) control_buf: [u8; MAX_CONTROL_PAYLOAD],
  pub(crate) control_len: usize,
  /// Inbound permessage-deflate decompressor, created lazily at the first
  /// compressed message. Boxed to keep `RecvState` small (the raw inflate
  /// dictionary alone is ~32 KiB).
  #[cfg(feature = "deflate")]
  pub(crate) inflate: Option<std::boxed::Box<inflate::InflateBox>>,
  /// The inbound DEFLATE stream can no longer be decoded: a compressed
  /// message was SKIPPED (by [`Connection::observe`]) while the inbound
  /// direction kept its context, so the sliding window is missing that
  /// message's output and every later compressed message would back-reference
  /// bytes this endpoint never produced. From here on, compressed data frames
  /// are skipped the way observation skips them — `MessageStart`/`MessageEnd`
  /// and no chunks — rather than inflated into garbage or failed as 1007:
  /// the connection has already sent its Close, the application has said it
  /// is done, and a dictionary that cannot be rebuilt is not an error the
  /// peer caused. Uncompressed messages are unaffected.
  ///
  /// **Beside the `Option` rather than inside the box**, which the box could
  /// not do: the very first compressed message of a connection can be the one
  /// observation skips, and at that moment `inflate` is `None` — creating the
  /// box to hold the flag would allocate the ~32 KiB dictionary that skipping
  /// exists to avoid. Measured to cost nothing: `Connection<Nanos, Server>`
  /// stays at 600 bytes with `deflate` (it lands in existing padding), which
  /// is what [`CONNECTION_SIZE_BUDGET`](super::CONNECTION_SIZE_BUDGET)
  /// asserts.
  #[cfg(feature = "deflate")]
  pub(crate) inflate_poisoned: bool,
}

impl RecvState {
  /// How many pong echoes are queued BEHIND the outbound slot. Zero on the bare
  /// tier, which has no queue. `SendState::queue_close` needs it to size the
  /// group of pongs that precede a close.
  pub(crate) fn queued_pongs(&self) -> usize {
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      self.pong_overflow.len()
    }
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    {
      0
    }
  }

  pub(crate) const fn new() -> Self {
    Self {
      frame: FrameState::Header {
        buf: [0; MAX_FRAME_HEADER],
        len: 0,
      },
      message: MessageState::Idle,
      utf8: Utf8Validator::new(),
      text_carry: ([0; 4], 0),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      pong_overflow: std::collections::VecDeque::new(),
      control_buf: [0; MAX_CONTROL_PAYLOAD],
      control_len: 0,
      #[cfg(feature = "deflate")]
      inflate: None,
      #[cfg(feature = "deflate")]
      inflate_poisoned: false,
    }
  }
}

#[cfg(feature = "deflate")]
pub(crate) mod inflate {
  //! Inbound permessage-deflate decompression (RFC 7692 §7.2.2).
  //!
  //! A compressed message is a run of DEFLATE blocks whose last one is an
  //! empty stored block. The sender strips that block's `00 00 FF FF` before
  //! sending, so the receiver appends those four octets to the message's
  //! final frame before inflating, and requires that they produce no output
  //! and leave the decoder between two blocks on a byte boundary. Each
  //! unmasked frame run is decoded with [`decompress`] over a 32 KiB sliding
  //! window this crate owns — non-wrapping until it first fills so any
  //! back-reference past the history produced so far is rejected (RFC 1951
  //! §3.2.3), and wrapping over the same buffer thereafter — and copied into
  //! a reused output buffer. The window carries over from one message to the
  //! next under context takeover, and is reset per message only when the
  //! inbound direction negotiated `no_context_takeover`.
  //!
  //! A block with BFINAL set ends a raw-DEFLATE stream, but not the message
  //! and not the window. RFC 7692 §7.2.1 lets a sender flush with such
  //! blocks, and after one "The next DEFLATE block follows the padded data if
  //! any". So the decoder is re-armed at the next byte with its window kept,
  //! and what follows is decoded as further blocks, of this message or of the
  //! next one. A payload that ends exactly where a final block ends is
  //! complete as it is, and the tail is not appended to it.

  use miniz_oxide::inflate::{
    TINFLStatus,
    core::{
      DecompressorOxide, decompress,
      inflate_flags::{
        TINFL_FLAG_HAS_MORE_INPUT, TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY,
        TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
      },
    },
  };
  use std::{boxed::Box, vec::Vec};

  /// RFC 7692 §7.2.2: the four octets appended to the last frame's data
  /// before inflating (the deflate sync-flush boundary the sender removed).
  const SYNC_TAIL: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];

  /// The 32 KiB LZ77 sliding window (RFC 1951 §3.2.5). [`decompress`] writes
  /// straight into it, and what each call wrote is copied from here into the
  /// run's output buffer.
  const WINDOW: usize = 32 * 1024;

  /// Why an inflate run could not complete. Both map to a close code at the
  /// call site (1007 for a corrupt stream, 1009 for an over-cap message).
  pub(crate) enum InflateFail {
    /// The DEFLATE stream is malformed (RFC: fail the connection, 1007).
    Corrupt,
    /// The inflated message exceeded `max_message_size`, or the output
    /// buffer could not grow to hold it (1009).
    TooLarge,
  }

  /// A lazily-created inbound decompressor, the 32 KiB sliding window it
  /// decodes into, and the run's output buffer. Boxed inside `RecvState` so
  /// the decompressor and window never inflate the connection's inline size.
  pub(crate) struct InflateBox {
    decompressor: DecompressorOxide,
    /// The 32 KiB LZ77 sliding window. Non-wrapping until it first fills, so
    /// distances beyond `pos` are rejected; wrapping over the same buffer
    /// once `full` is set. Output is copied straight from `window` into `buf`
    /// after each call, so a call that produces nothing never grows `buf`.
    window: [u8; WINDOW],
    /// Next write offset in `window`, always strictly less than [`WINDOW`].
    pos: usize,
    /// Whether `window` has filled at least once since creation or the last
    /// [`reset`](Self::reset). While false, [`decompress`] runs in
    /// non-wrapping mode; once true, in wrapping mode.
    full: bool,
    /// Whether the most recent [`TINFLStatus::BlockBoundary`] left zero bits
    /// in the bit buffer. Cleared whenever an input octet is consumed, and on
    /// [`reset`](Self::reset).
    at_aligned_boundary: bool,
    /// Inflated output of the CURRENT frame run; reborrowed by the yielded
    /// chunk event and overwritten on the next run. It grows only by what a
    /// call produced, and fallibly.
    buf: Vec<u8>,
    /// Inflated bytes accumulated for the in-progress message (reset when a
    /// message completes), checked against `max_message_size`.
    inflated_total: u64,
    /// The message's payload, as far as it has been fed, ends exactly where a
    /// block with BFINAL set ended: the call that ended that block is the
    /// last one to have consumed any of it. Set by that call, cleared by any
    /// octet consumed after it, and cleared when a message starts. When the
    /// message ends here, `run` does not append the tail.
    at_stream_end: bool,
    /// Test-only: inflated bytes across the connection's whole life, never
    /// reset. See [`inflated_ever`](Self::inflated_ever).
    ///
    /// Gated to the tier its READERS are on, not to `test` alone: the only
    /// reader is `inflated_ever`, whose only callers are in the `std`-gated
    /// test module, so on a `--no-default-features --features deflate` build
    /// a `#[cfg(test)]` field is written by `run` and read by nobody.
    #[cfg(all(test, feature = "std"))]
    inflated_ever: u64,
  }

  impl InflateBox {
    /// A fresh raw-DEFLATE decompressor with an empty 32 KiB sliding window.
    ///
    /// Distances past the output history produced so far are always rejected
    /// (RFC 1951 §3.2.3) because `window` starts non-wrapping (`!full`,
    /// `pos` at zero). Within that history, the inbound `max_window_bits`
    /// negotiation does not narrow `window` below 32 KiB: a 32 KiB window
    /// decodes every stream a peer produced under an equal-or-smaller window,
    /// and the negotiated bits govern the SEND side (RFC 7692 §7.1.2 places
    /// the window-size cap on the sender; a smaller fixed array is not
    /// selected at runtime).
    #[cold]
    #[inline(never)]
    pub(crate) fn new() -> Box<Self> {
      Box::new(Self {
        decompressor: DecompressorOxide::new(),
        window: [0; WINDOW],
        pos: 0,
        full: false,
        at_aligned_boundary: false,
        buf: Vec::new(),
        inflated_total: 0,
        at_stream_end: false,
        #[cfg(all(test, feature = "std"))]
        inflated_ever: 0,
      })
    }

    /// The inflated output of the most recent [`run`](Self::run).
    pub(crate) fn output(&self) -> &[u8] {
      &self.buf
    }

    /// The output buffer's CAPACITY, which is its high-water mark by
    /// construction: `run` clears the buffer rather than shrinking it and
    /// `Vec` never gives capacity back, so this is the largest single run
    /// this connection has ever inflated, rounded up to the growth step.
    /// The measurement behind the observation regressions.
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn buf_capacity(&self) -> usize {
      self.buf.capacity()
    }

    /// Every byte this decompressor has ever produced, across all messages.
    /// `inflated_total` is per-message and resets; this does not, which is
    /// what makes it the oracle for "how much work did a discarded message
    /// cost" — the buffer's capacity only shows the largest single frame.
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn inflated_ever(&self) -> u64 {
      self.inflated_ever
    }

    /// Resets the decompressor and drops the sliding window's history for a
    /// new message (inbound `no_context_takeover`). `window` does not need to
    /// be zeroed: rewinding `pos` to zero and clearing `full` puts
    /// [`decompress`] back in non-wrapping mode, where every back-reference
    /// past `pos` is rejected before any byte of `window` is read.
    pub(crate) fn reset(&mut self) {
      self.decompressor.init();
      self.pos = 0;
      self.full = false;
      self.at_stream_end = false;
      self.at_aligned_boundary = false;
    }

    /// Marks the start of a new message: clears the per-message inflated-byte
    /// counter. The window persists unless [`reset`](Self::reset) is called,
    /// and that holds after a message whose blocks had BFINAL set as much as
    /// after any other: RFC 7692 §7.2.2 says that without
    /// `no_context_takeover` the receiver "MUST decompress each new message
    /// using the LZ77 sliding window used to process the last compressed
    /// message". A sender that flushes with final blocks may still take over
    /// its window (a preset dictionary does it), and resetting ours would
    /// reject its back-references into the previous message as out of bounds.
    ///
    /// `at_stream_end` is cleared as well: it describes this message's
    /// payload, and nothing of it has been fed yet.
    pub(crate) fn begin_message(&mut self) {
      self.inflated_total = 0;
      self.at_stream_end = false;
    }

    /// Inflates one frame run into `buf` (cleared first). On the message's
    /// final frame, unless the payload ended exactly where a final block did,
    /// appends [`SYNC_TAIL`], requires that those four octets produce no
    /// output of their own, and requires the decoder to finish either at a
    /// stream end or at a byte-aligned block boundary. Accumulates
    /// `inflated_total` and enforces `max`.
    ///
    /// A conforming sender ends a message with an empty stored block and
    /// strips its four trailing `LEN` and `NLEN` octets (`00 00 FF FF`, RFC
    /// 7692 §7.2.1). Appending [`SYNC_TAIL`] supplies those four octets,
    /// writes zero output bytes, and finishes that stored block on a byte
    /// boundary — yielding `at_aligned_boundary` when its `BFINAL` bit was
    /// clear, or `at_stream_end` when `BFINAL` was set (§7.2.1 fixes only
    /// `BTYPE`). Requiring `buf` not to grow across the tail stops a peer
    /// from ending a payload right after a non-empty stored block's `LEN` and
    /// `NLEN` and having [`SYNC_TAIL`] delivered as four bytes of application
    /// data; requiring a stream end or an aligned block boundary afterwards
    /// rejects any payload cut short inside a block before the next message
    /// can inherit that unfinished block state.
    ///
    /// A payload that ends exactly where a final block ends is complete
    /// without the tail, and is accepted as it is: a raw-DEFLATE stream a
    /// sender finished and sent whole. It lacks the stored-block octet of
    /// which §7.2.3.4 says "This octet is necessary to allow the payload to
    /// be decompressed in the same manner" as other messages, and appended
    /// after it the tail would be read as the start of a stored block that
    /// never ends. Skipping the tail leaves `at_stream_end` set and the
    /// decoder re-armed at the next block header, so the boundary check holds
    /// and the next message starts cleanly. Because `at_stream_end` spans the
    /// message's runs, the same answer holds whether the final block ends
    /// this run or an earlier one followed by empty continuation frames.
    pub(crate) fn run(
      &mut self,
      data: &[u8],
      final_frame: bool,
      max: u64,
    ) -> Result<(), InflateFail> {
      self.buf.clear();
      self.feed(data, max)?;
      if final_frame {
        if !self.at_stream_end {
          let before = self.buf.len();
          self.feed(&SYNC_TAIL, max)?;
          if self.buf.len() != before {
            return Err(InflateFail::Corrupt);
          }
        }
        if !(self.at_stream_end || self.at_aligned_boundary) {
          return Err(InflateFail::Corrupt);
        }
      }
      Ok(())
    }

    /// Drives [`decompress`] over `input` with
    /// [`TINFL_FLAG_HAS_MORE_INPUT`] and
    /// [`TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY`], copying each call's slice of
    /// `window` into `buf`, until [`TINFLStatus::NeedsMoreInput`] is reached
    /// with `input` drained.
    ///
    /// While `!full`, [`TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF`] is set on
    /// each call so distances past `pos` fail in the decoder; as soon as a
    /// call fills `window`, `pos` wraps to zero and `full` is set before the
    /// next call derives its flags.
    ///
    /// Termination: `pos` is eagerly wrapped to zero whenever it reaches
    /// [`WINDOW`], so every call enters [`decompress`] with `pos < WINDOW`
    /// and room to write. Each call the loop continues past is one of:
    /// - [`TINFLStatus::BlockBoundary`], after which at most 7 bits remain in
    ///   the bit buffer (`miniz_oxide` 0.9.1 `core.rs:365`);
    /// - [`TINFLStatus::Done`], which re-arms the decoder to its initial
    ///   state with zero bits held (`core.rs:1463-1464`);
    /// - [`TINFLStatus::HasMoreOutput`] from a call entered with
    ///   `pos < WINDOW`, which wrote at least one byte before filling
    ///   `window`.
    ///
    /// Because the shortest valid DEFLATE block is 10 bits (3 header bits and
    /// a 7-bit fixed-Huffman end-of-block symbol), neither a 7-bit carry nor
    /// an empty bit buffer can reach another block boundary without consuming
    /// at least one input octet from finite `input` (or writing pending
    /// output capped by `max`), and the final no-progress guard turns any
    /// call that neither consumed input nor wrote output into
    /// [`InflateFail::Corrupt`] independently of `miniz_oxide`.
    ///
    /// Output is accounted against `max` and reserved fallibly in `buf`
    /// before `buf` grows; a refused reservation returns
    /// [`InflateFail::TooLarge`], never a panic.
    fn feed(&mut self, input: &[u8], max: u64) -> Result<(), InflateFail> {
      let mut cursor = input;
      loop {
        // At every call: pos < WINDOW, and NON_WRAPPING is set exactly while
        // !full. Derive the flags here, at the call, never hoisted out of the
        // loop.
        let mut flags = TINFL_FLAG_HAS_MORE_INPUT | TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY;
        if !self.full {
          flags |= TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
        }
        let (status, consumed, written) = decompress(
          &mut self.decompressor,
          cursor,
          &mut self.window,
          self.pos,
          flags,
        );

        let Some(end) = self.pos.checked_add(written) else {
          return Err(InflateFail::Corrupt);
        };
        let Some(produced) = self.window.get(self.pos..end) else {
          return Err(InflateFail::Corrupt);
        };

        // Advance, and wrap at once, right after `decompress` returns and
        // before any `TooLarge` exit below (`max` check or `try_reserve`):
        // re-entering `run` after `TooLarge` must see `pos` and `full`
        // matching the decoder's `window` state so a pending match cannot
        // compute an out-of-range source position in non-wrapping mode.
        // `window.get(pos..end)` above proved `end <= WINDOW`.
        //
        // Switching from non-wrapping to wrapping mid-stream over the same
        // 32 KiB buffer is not a mode miniz documents (`core.rs:3-26`
        // documents each mode separately); it rests on miniz_oxide 0.9.1's
        // `core.rs`:
        // - `DecompressorOxide` keeps no output position, buffer length, mask
        //   or mode;
        // - a pending match is a distance plus a remaining length, and its
        //   source is recomputed from `out_pos` and the current call's mask on
        //   every call (`core.rs:1943-1944`; the persisted state is at
        //   `2053-2058`).
        self.pos = end;
        if self.pos == WINDOW {
          self.pos = 0;
          self.full = true;
        }

        // An octet consumed moves the decoder off any boundary it sat on.
        if consumed > 0 {
          self.at_stream_end = false;
          self.at_aligned_boundary = false;
        }

        // Accounted BEFORE the status is read: a call that returns
        // `NeedsMoreInput` or `HasMoreOutput` can carry output bytes that the
        // decoder does not hand over a second time. Checked against `max`
        // BEFORE anything is appended, so an over-cap call grows nothing.
        self.inflated_total = self
          .inflated_total
          .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        #[cfg(all(test, feature = "std"))]
        {
          self.inflated_ever = self
            .inflated_ever
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        }
        if self.inflated_total > max {
          return Err(InflateFail::TooLarge);
        }
        if self.buf.try_reserve(produced.len()).is_err() {
          return Err(InflateFail::TooLarge);
        }
        self.buf.extend_from_slice(produced);

        cursor = cursor.get(consumed..).unwrap_or(&[]);

        match status {
          // A block with BFINAL set has ended on a byte boundary with zero
          // bits owed. RFC 7692 §7.2.1: "The next DEFLATE block follows the
          // padded data if any". Re-arm only the block parser so `window`,
          // `pos` and `full` carry on across the boundary, and record that
          // the last octet consumed so far ended a final block.
          TINFLStatus::Done => {
            self.decompressor.init();
            self.at_stream_end = true;
          }
          // The documented state in which `block_boundary_state` is valid.
          TINFLStatus::BlockBoundary => {
            self.at_aligned_boundary = self
              .decompressor
              .block_boundary_state()
              .is_some_and(|boundary| boundary.num_bits == 0);
          }
          TINFLStatus::HasMoreOutput => {}
          TINFLStatus::NeedsMoreInput => {
            return if cursor.is_empty() {
              Ok(())
            } else {
              Err(InflateFail::Corrupt)
            };
          }
          _ => return Err(InflateFail::Corrupt),
        }

        // A call the loop continues past made progress. miniz 0.9.1 never
        // fails this with the eager wrap above; the guard makes termination
        // independent of miniz.
        if consumed == 0 && written == 0 {
          return Err(InflateFail::Corrupt);
        }
      }
    }
  }

  impl core::fmt::Debug for InflateBox {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
      f.debug_struct("InflateBox")
        .field("buffered", &self.buf.len())
        .field("inflated_total", &self.inflated_total)
        .finish_non_exhaustive()
    }
  }
}

/// A lending-iterator cursor over the events produced by one `handle` call.
/// Each [`next`](Events::next) event borrows the cursor and is valid only
/// until the following `next()` call; fold it into owned storage before
/// advancing. Drop the cursor (or drain it) before calling `handle` again.
///
/// Dropping the cursor EARLY is safe: `Drop` runs the unread tail through
/// the state machine so the connection never desynchronizes — control
/// frames are still answered, the close handshake still progresses, and
/// protocol violations still fail the connection. What early drop discards
/// is the borrowed DATA events themselves (the chunks the caller chose not
/// to read); a driver that needs every byte must drain with
/// `while let Some(event) = events.next()`.
///
/// `Debug` prints how many input bytes are unread, the owed `MessageEnd` and
/// `Closed`, and whether the cursor observes. It prints no input byte and not
/// the connection behind the cursor: the input is the peer's.
// The struct-level bounds are STRUCTURAL (an exception to the
// bounds-on-methods convention): `Drop` must be implemented for exactly the
// struct's generics, and the drain it performs needs the same `Instant`/
// `Role` capabilities as `next` — a bound-free `Events` cannot exist anyway
// (`handle` is the only constructor and requires both).
pub struct Events<'a, 'c, I, Ro>
where
  I: Instant,
  Ro: Role,
{
  pub(crate) conn: &'c mut Connection<I, Ro>,
  /// The unconsumed tail of the input. `None` only transiently while a step
  /// splits it; always `Some` between `next` calls.
  pub(crate) data: Option<&'a mut [u8]>,
  /// A `MessageEnd` owed after the final chunk of a message was yielded.
  pub(crate) pending_message_end: bool,
  /// A terminal `Closed` owed after a `CloseReceived` was yielded.
  pub(crate) pending_closed: Option<Closed>,
  /// This cursor is in OBSERVATION mode ([`Connection::observe`]): data
  /// payload bytes are advanced over and never decoded. A field on the
  /// CURSOR and not on the connection, because the mode is a property of the
  /// bytes being fed — where they came from — and not of the connection: a
  /// driver that has both kinds of input must not be able to leave a mode
  /// set. (It is also why the mode cannot cost a `Connection` field; that
  /// struct's size is const-asserted.)
  pub(crate) observing: bool,
}

impl<I, Ro> core::fmt::Debug for Events<'_, '_, I, Ro>
where
  I: Instant,
  Ro: Role,
{
  /// The unread input's length and the cursor's flags; never the input.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Events")
      .field("data_len", &self.data.as_ref().map_or(0, |data| data.len()))
      .field("pending_message_end", &self.pending_message_end)
      .field("pending_closed", &self.pending_closed)
      .field("observing", &self.observing)
      .finish_non_exhaustive()
  }
}

impl<I, Ro> Drop for Events<'_, '_, I, Ro>
where
  I: Instant,
  Ro: Role,
{
  fn drop(&mut self) {
    // Regression: an early-dropped cursor that discards the unread tail
    // while the frame state has already advanced past its header leaves the
    // machine waiting forever for payload bytes the transport will never
    // resend. Draining here keeps the PROTOCOL
    // consistent on every drop path; only the data views are lost, which
    // dropping the cursor opts into. (`next` makes progress on every call
    // — it consumes input or returns `None` — so this terminates.)
    while self.next().is_some() {}
  }
}

impl<I, Ro> Connection<I, Ro>
where
  I: Instant,
  Ro: Role,
{
  /// Feeds inbound transport bytes. Payload bytes are unmasked in place; the
  /// returned [`Events`] cursor is a lending iterator over borrowed events
  /// (each valid until the next `next()` call).
  pub fn handle<'a, 'c>(
    &'c mut self,
    now: I,
    data: &'a mut [u8],
  ) -> Result<Events<'a, 'c, I, Ro>, HandleError> {
    self.feed(now, data, false)
  }

  /// Feeds inbound transport bytes as an OBSERVER: everything `handle` does,
  /// except that data payload bytes are advanced over instead of decoded.
  ///
  /// For a caller that has stopped consuming — it has sent its Close and is
  /// now only waiting to see the peer's — and must still be a conforming
  /// endpoint while it waits. Framing is unchanged in every respect: opcode
  /// and RSV validation, the mask-bit rule, fragment sequencing, the
  /// control-frame length rule, the clock check and the terminal
  /// short-circuit all apply, and a framing violation still fails the
  /// connection exactly as it would under `handle`. Control frames are
  /// processed identically — a Ping still queues its Pong into the outbound
  /// slots, a Pong still surfaces, and the peer's Close still echoes and
  /// terminates. [`Event::MessageStart`] and [`Event::MessageEnd`] are still
  /// emitted, so a caller's assembler can keep tracking message boundaries.
  ///
  /// What it does NOT do is any work on the data payload: the bytes are not
  /// unmasked, not validated as UTF-8, not inflated, and not counted against
  /// [`ConnectionConfig::max_message_size`](super::ConnectionConfig::max_message_size),
  /// and no chunk event is yielded for them. Skipping the UTF-8 check is not
  /// a relaxation of RFC 6455 §8.1 (line 2643 of `.rfc-cache/rfc6455.txt`).
  /// That obligation is conditioned on interpreting the bytes: "When an
  /// endpoint is to interpret a byte stream as UTF-8 but finds that the byte
  /// stream is not, in fact, a valid UTF-8 stream, that endpoint MUST _Fail
  /// the WebSocket Connection_." An observer is not interpreting them. The
  /// specific clause was checked rather than the general one: §5.6 (line
  /// 2098) says of a text frame that "the whole message MUST contain valid
  /// UTF-8", which is a rule on what a SENDER may put on the wire, and it
  /// routes the receiver's handling to §8.1 rather than stating a second
  /// obligation of its own.
  ///
  /// **A message is skipped whole.** The mode is per-CALL, but the fact that
  /// a message's bytes were skipped is remembered on the connection until
  /// that message's final frame: half a message must never be decoded from
  /// the middle, whether its remaining frames arrive through this method or
  /// through [`handle`](Connection::handle). Assembly resumes at the next
  /// message.
  ///
  /// # What a consumer is told, and when
  ///
  /// **Everything it needs is in the events; there is nothing to remember
  /// across calls.** Two of them carry the fact that a message's payload is
  /// not being delivered, and between them they cover both ways a message can
  /// come to be skipped:
  ///
  /// - A message that STARTS here says so in its own start:
  ///   [`MessageStart::skipped`] is set, so a folder discards to the boundary
  ///   instead of opening an accumulator.
  /// - A message already IN PROGRESS when observation begins cannot say it in
  ///   its start — that start was emitted under
  ///   [`handle`](Connection::handle), before this decision existed — so it is
  ///   said once, at the first run skipped, as
  ///   [`Event::MessageAbandoned`]: drop what you hold for it. Its
  ///   `MessageEnd` still arrives at the boundary, possibly through `handle`
  ///   long afterwards, and would otherwise seal what a folder is holding as
  ///   a complete, TRUNCATED message.
  ///
  /// That second event is why this is not a pairing obligation on the caller:
  /// **a whole `observe` call can yield NO other events at all** — an observed
  /// read whose every byte is continuation payload produces nothing else — so
  /// there is no moment a caller could have been asked to react to instead.
  /// Both assemblers in this crate act on both events in `push`.
  ///
  /// # permessage-deflate and context takeover
  ///
  /// Skipping a compressed message's bytes means the inflater never saw them.
  /// With `no_context_takeover` on the inbound direction that costs nothing —
  /// each message is its own DEFLATE stream, and the next one resets. **With
  /// context takeover it is not recoverable**: the sliding window is now
  /// missing that message's output, so every later compressed message would
  /// back-reference bytes this endpoint never produced. Observing a
  /// compressed data frame under context takeover therefore POISONS the
  /// inbound inflate context, and from then on `handle` treats compressed
  /// data frames exactly as this method does — skipped, `MessageStart` and
  /// `MessageEnd` only, no chunks, and no error. Uncompressed messages are
  /// unaffected. It is not an error because the peer did not cause it: this
  /// endpoint has sent its Close and its application has said it is done, and
  /// a dictionary that cannot be rebuilt is a consequence of that decision.
  pub fn observe<'a, 'c>(
    &'c mut self,
    now: I,
    data: &'a mut [u8],
  ) -> Result<Events<'a, 'c, I, Ro>, HandleError> {
    self.feed(now, data, true)
  }

  /// The body of both entry points; `observing` is the single difference and
  /// it is carried by the cursor.
  fn feed<'a, 'c>(
    &'c mut self,
    now: I,
    data: &'a mut [u8],
    observing: bool,
  ) -> Result<Events<'a, 'c, I, Ro>, HandleError> {
    // The clock check comes FIRST, before the state-dependent refusal below,
    // because it is a statement about this call's ARGUMENT rather than about
    // the connection: a driver validating its own timekeeping gets the same
    // answer whether or not the connection has since gone terminal. It touches
    // nothing on refusal, so `data` is unread and the cursor is never built.
    if !self.accept_now(now) {
      return Err(crate::contract::contract_violation(
        HandleError::ClockWentBackwards,
        crate::contract::CLOCK_IS_MONOTONIC,
      ));
    }
    if self.is_terminal() {
      return Err(HandleError::Terminal);
    }
    // Non-empty inbound input re-arms the keepalive timer (measures liveness).
    if !data.is_empty()
      && let Some(interval) = self.config.keepalive
    {
      self.next_keepalive = now.checked_add_duration(interval);
    }
    Ok(Events {
      conn: self,
      data: Some(data),
      pending_message_end: false,
      pending_closed: None,
      observing,
    })
  }
}

/// Test-only windows onto the inbound decompressor: what it has retained and
/// what it has done. Both are what the observation regressions assert on, and
/// neither is a public API — the crate publishes no way to ask, and should
/// not.
///
/// **The cfg is the UNION of what the CALLERS carry, not `test` plus the
/// feature the code is about.** All three are called only from
/// `tests::deflate`, a `#[cfg(feature = "deflate")]` module nested inside
/// `#[cfg(all(test, feature = "std"))] mod tests`. Gated on `deflate` alone
/// they compile with no caller at all on
/// `--no-default-features --features deflate`, and `-D warnings` fails that
/// build on `dead_code` — which is what CI's `cargo hack test --each-feature`
/// found and the local gate list did not run. Widen this only together with
/// the tests that call it.
#[cfg(all(test, feature = "std", feature = "deflate"))]
impl<I, Ro> Connection<I, Ro> {
  /// The inflate output buffer's capacity, or 0 when no decompressor was ever
  /// created. See [`InflateBox::buf_capacity`](inflate::InflateBox::buf_capacity).
  pub(crate) fn inflate_buf_capacity(&self) -> usize {
    self
      .recv
      .inflate
      .as_deref()
      .map_or(0, inflate::InflateBox::buf_capacity)
  }

  /// Every byte the decompressor has produced on this connection.
  pub(crate) fn inflated_ever(&self) -> u64 {
    self
      .recv
      .inflate
      .as_deref()
      .map_or(0, inflate::InflateBox::inflated_ever)
  }

  /// Whether the inbound inflate context has been poisoned by a skipped
  /// compressed message.
  pub(crate) fn inflate_is_poisoned(&self) -> bool {
    self.recv.inflate_poisoned
  }
}

impl<'a, I, Ro> Events<'a, '_, I, Ro>
where
  I: Instant,
  Ro: Role,
{
  /// The next event, or `None` when this input is exhausted.
  ///
  /// This is a **lending iterator**: each event borrows `self` and is only
  /// valid until the next `next()` call (or until the cursor is dropped).
  /// Uncompressed payload chunks still point directly into the input slice
  /// with no copy; compressed chunks point into the cursor's internal
  /// inflate buffer — both are reborrowed at the shorter `&mut self`
  /// lifetime so a single signature covers them. Fold each event into owned
  /// storage before calling `next()` again. The intended call shape is a
  /// `while let Some(event) = events.next()` loop.
  // A lending iterator: `Iterator` cannot express items that borrow `self`
  // (`Item` has no access to the `&mut self` lifetime of `next`), so this
  // stays an inherent method.
  #[allow(clippy::should_implement_trait)]
  pub fn next(&mut self) -> Option<Event<'_>> {
    if self.pending_message_end {
      self.pending_message_end = false;
      return Some(Event::MessageEnd);
    }
    if let Some(closed) = self.pending_closed.take() {
      self.conn.lifecycle = Lifecycle::Terminal;
      return Some(Event::Closed(closed));
    }

    loop {
      // Terminal also covers the peer-close case (RFC 6455 §1.4): the rest of
      // the input is ignored — no further frames are expected after a close.
      if self.conn.is_terminal() {
        return None;
      }

      match self.conn.recv.frame {
        FrameState::Header { .. } => {
          // A new frame needs at least one byte; without input we are done.
          // (A zero-length payload frame is NOT pending here — its header
          // already transitioned us into a payload state, handled below, so
          // it completes even when the input is exhausted.)
          if self.remaining() == 0 {
            return None;
          }
          if let Some(event) = self.step_header() {
            return Some(event);
          }
        }
        FrameState::DataPayload { .. } => match self.advance_data_payload() {
          // Borrow phase: build the event after the mutating `advance` borrow
          // has ended. A builder yielding `None` means this run produced no
          // visible event (e.g. an incomplete UTF-8 char folded into the
          // carry) — keep looping rather than ending the cursor.
          DataStep::YieldInput {
            chunk,
            kind,
            message_done,
          } => {
            if let Some(event) = self.build_input_event(chunk, kind, message_done) {
              return Some(event);
            }
          }
          #[cfg(feature = "deflate")]
          DataStep::YieldInflated {
            chunk,
            kind,
            message_done,
          } => match self.decide_inflated(chunk, kind, message_done) {
            // Tail return: build the event (borrows the inflate buffer) only
            // after the owned decision is in hand.
            InflateDecision::Yield(yielded) => return Some(self.build_inflated_event(yielded)),
            InflateDecision::MessageEnd => return Some(Event::MessageEnd),
            InflateDecision::Fail(code) => return Some(self.fail(code)),
            InflateDecision::Nothing => {}
          },
          // Observed (or otherwise skipped) payload: no chunk, and the
          // message's boundary still surfaces so a caller's assembler can
          // track it.
          DataStep::Skipped { message_done } => {
            if message_done {
              return Some(Event::MessageEnd);
            }
          }
          // The same, plus the one-time notice that a message already in
          // progress is being given up on.
          DataStep::Abandoned => return Some(Event::MessageAbandoned),
          DataStep::Fail(code) => return Some(self.fail(code)),
          DataStep::NeedMore => return None,
          DataStep::Continue => {}
        },
        FrameState::ControlPayload { .. } => match self.step_control_payload() {
          StepOutcome::Event(event) => return Some(event),
          StepOutcome::NeedMore => return None,
          StepOutcome::Continue => {}
        },
      }
    }
  }

  /// Length of the unconsumed tail.
  fn remaining(&self) -> usize {
    self.data.as_deref().map_or(0, <[u8]>::len)
  }

  /// Splits the first `n` bytes off the front of the tail, keeps the rest as
  /// the new tail, and returns the split-off head (empty if the tail is
  /// gone). `n` is clamped to the tail length.
  fn take_front(&mut self, n: usize) -> &'a mut [u8] {
    match self.data.take() {
      Some(buf) => {
        let at = n.min(buf.len());
        let (head, tail) = buf.split_at_mut(at);
        self.data = Some(tail);
        head
      }
      None => &mut [],
    }
  }

  /// Accumulates header bytes from the tail and, once a full header is
  /// parsed, applies policy. Returns an event to surface immediately, or
  /// `None` to keep parsing (more state or more input).
  fn step_header(&mut self) -> Option<Event<'a>> {
    let FrameState::Header { mut buf, len } = self.conn.recv.frame else {
      return None;
    };

    // Peek-copy new bytes into the accumulator without consuming them yet;
    // we only know how many the header actually needs after decoding.
    let available = self.remaining();
    let room = MAX_FRAME_HEADER.saturating_sub(len);
    let take = available.min(room);
    {
      let tail = self.data.as_deref().unwrap_or(&[]);
      let src = tail.get(..take).unwrap_or(&[]);
      let dst = buf
        .get_mut(len..len.saturating_add(take))
        .unwrap_or(&mut []);
      for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
      }
    }
    let staged = len.saturating_add(take);

    match FrameHeader::decode(buf.get(..staged).unwrap_or(&[])) {
      Err(_) => {
        // Length-grammar violation (non-canonical / oversized).
        Some(self.fail(CloseCode::ProtocolError))
      }
      Ok(Decoded::Incomplete(_)) => {
        // Consume everything we staged; the rest of the header arrives in a
        // later call.
        let _ = self.take_front(take);
        self.conn.recv.frame = FrameState::Header { buf, len: staged };
        None
      }
      Ok(Decoded::Complete(decoded)) => {
        // Consume only the header bytes that came from THIS tail; bytes
        // staged from prior calls already left the buffer, and any extra we
        // peeked are payload that must stay.
        let header_bytes = decoded.consumed();
        let new_consumed = header_bytes.saturating_sub(len);
        let _ = self.take_front(new_consumed);
        self.conn.recv.frame = FrameState::Header {
          buf: [0; MAX_FRAME_HEADER],
          len: 0,
        };
        self.on_header(decoded.header())
      }
    }
  }

  /// Header-complete policy. Returns an event to surface immediately
  /// (failure or `MessageStart`) or `None` to continue parsing.
  fn on_header(&mut self, header: FrameHeader) -> Option<Event<'a>> {
    let masked = header.mask().is_some();
    if masked != Ro::EXPECT_MASKED_INBOUND {
      return Some(self.fail(CloseCode::ProtocolError));
    }
    if header.rsv2() || header.rsv3() {
      return Some(self.fail(CloseCode::ProtocolError));
    }
    let opcode = header.opcode();
    if opcode.is_reserved() {
      return Some(self.fail(CloseCode::ProtocolError));
    }
    if header.payload_len() > self.conn.config.max_frame_payload() {
      return Some(self.fail(CloseCode::MessageTooBig));
    }

    if opcode.is_control() {
      if !header.fin() || header.payload_len() > control_cap() {
        return Some(self.fail(CloseCode::ProtocolError));
      }
      if header.rsv1() {
        return Some(self.fail(CloseCode::ProtocolError));
      }
      self.conn.recv.control_len = 0;
      self.conn.recv.frame = FrameState::ControlPayload {
        opcode,
        remaining: header.payload_len(),
        mask: header.mask(),
        offset: 0,
      };
      return None;
    }

    // Data frames.
    match (opcode, self.conn.recv.message) {
      (Opcode::Continuation, MessageState::Idle) => Some(self.fail(CloseCode::ProtocolError)),
      (Opcode::Continuation, MessageState::InMessage { .. }) => {
        if header.rsv1() {
          return Some(self.fail(CloseCode::ProtocolError));
        }
        self.begin_data_payload(header);
        None
      }
      (Opcode::Text | Opcode::Binary, MessageState::InMessage { .. }) => {
        Some(self.fail(CloseCode::ProtocolError))
      }
      (Opcode::Text | Opcode::Binary, MessageState::Idle) => {
        let compressed = if header.rsv1() {
          #[cfg(feature = "deflate")]
          {
            if self.conn.deflate.is_none() {
              return Some(self.fail(CloseCode::ProtocolError));
            }
            true
          }
          #[cfg(not(feature = "deflate"))]
          {
            return Some(self.fail(CloseCode::ProtocolError));
          }
        } else {
          false
        };
        let kind = if matches!(opcode, Opcode::Text) {
          MessageKind::Text
        } else {
          MessageKind::Binary
        };
        self.conn.recv.message = MessageState::InMessage {
          kind,
          compressed,
          received: 0,
          skipped: false,
        };
        self.conn.recv.utf8.reset();
        self.conn.recv.text_carry = ([0; 4], 0);
        // Whether this message will be decoded at all is settled HERE, once,
        // for the whole message — an observed message, and a compressed one
        // arriving after the inflate context was poisoned, are both skipped
        // to their final frame however their later frames are fed. Deciding
        // it per RUN instead would let a message be decoded from the middle,
        // which is what the `skipped` flag exists to prevent.
        let skipping = self.observing || (compressed && self.inflate_poisoned());
        if skipping {
          self.mark_message_skipped();
        }
        #[cfg(feature = "deflate")]
        if compressed && !skipping {
          // Deliberately NOT run for a skipped message: it would create the
          // ~32 KiB decompressor for bytes nobody will inflate. Nothing later
          // needs the per-message bookkeeping it does, because the next
          // message this connection actually decodes runs it again — and with
          // `no_context_takeover` that call resets the window, while with
          // takeover the context is poisoned and no such message exists.
          self.begin_inflate_message();
        }
        self.begin_data_payload(header);
        // The event carries the fact. A consumer that opens an accumulator for
        // a message whose payload is skipped delivers an EMPTY message where
        // the peer sent bytes, and no later event can tell it otherwise — the
        // only other event this message produces is its `MessageEnd`.
        Some(Event::MessageStart(MessageStart::new(
          kind, compressed, skipping,
        )))
      }
      _ => Some(self.fail(CloseCode::ProtocolError)),
    }
  }

  fn begin_data_payload(&mut self, header: FrameHeader) {
    self.conn.recv.frame = FrameState::DataPayload {
      remaining: header.payload_len(),
      mask: header.mask(),
      offset: 0,
      fin: header.fin(),
    };
  }

  /// Whether the inbound direction negotiated `no_context_takeover` — the
  /// direction the peer SENDS on: client→server for a server connection,
  /// server→client for a client connection.
  ///
  /// The negotiated parameters are the record: they are stored on the
  /// connection as `Connection::deflate` at
  /// [`Connection::new`](Connection::new) from
  /// [`Negotiated::deflate`](crate::negotiation::Negotiated::deflate), and
  /// read back through
  /// [`DeflateParams::client_no_context_takeover`](crate::negotiation::DeflateParams::client_no_context_takeover)
  /// / [`server_no_context_takeover`](crate::negotiation::DeflateParams::server_no_context_takeover).
  /// Nothing else records takeover, and nothing mutates it after the
  /// handshake.
  #[cfg(feature = "deflate")]
  fn inbound_no_context_takeover(&self) -> bool {
    self.conn.deflate.is_some_and(|params| {
      if Ro::EXPECT_MASKED_INBOUND {
        params.client_no_context_takeover()
      } else {
        params.server_no_context_takeover()
      }
    })
  }

  /// Whether the inbound inflate context has been poisoned by a skipped
  /// compressed message (see [`Connection::observe`]). Always `false` without
  /// the `deflate` feature, where no compressed message can be accepted at
  /// all.
  fn inflate_poisoned(&self) -> bool {
    #[cfg(feature = "deflate")]
    {
      self.conn.recv.inflate_poisoned
    }
    #[cfg(not(feature = "deflate"))]
    {
      false
    }
  }

  /// Records that the in-progress message's payload is NOT being decoded, and
  /// — when that message is compressed and the inbound direction kept its
  /// context — that the inflate context is now unusable.
  ///
  /// **The single writer of both facts.** Two sites decide to skip (a message
  /// that starts under observation or under a poisoned context, and a run an
  /// observing cursor walks past mid-message), and routing both through one
  /// function is what keeps "a skipped compressed message poisons the
  /// context" from being true at one of them and not the other.
  ///
  /// The poison is set for ANY skipped compressed run, including an empty
  /// one. DEFLATE is a bit stream, so what a skipped frame costs the inflater
  /// is not measured in the bytes it carried — an endpoint that resumed
  /// mid-stream would be reading at the wrong bit offset — and a rule that
  /// asked "did this frame carry payload" would be a second, weaker rule.
  fn mark_message_skipped(&mut self) {
    let MessageState::InMessage {
      kind,
      compressed,
      received,
      ..
    } = self.conn.recv.message
    else {
      return;
    };
    self.conn.recv.message = MessageState::InMessage {
      kind,
      compressed,
      received,
      skipped: true,
    };
    #[cfg(feature = "deflate")]
    if compressed && !self.inbound_no_context_takeover() {
      self.conn.recv.inflate_poisoned = true;
    }
  }

  /// Prepares the inbound decompressor for a new compressed message: create
  /// it lazily, reset its window when the inbound direction negotiated
  /// `no_context_takeover`, and clear the per-message inflated-byte counter.
  #[cfg(feature = "deflate")]
  fn begin_inflate_message(&mut self) {
    let no_takeover = self.inbound_no_context_takeover();
    let had_context = self.conn.recv.inflate.is_some();
    let inflate = self
      .conn
      .recv
      .inflate
      .get_or_insert_with(inflate::InflateBox::new);
    // Reset only an EXISTING context; a freshly created one needs none.
    if no_takeover && had_context {
      inflate.reset();
    }
    inflate.begin_message();
  }

  /// Advances the current data payload by one run: splits off the available
  /// bytes, unmasks them in place, applies the per-frame/per-message state
  /// transitions and the raw size cap, and reports what to yield. The borrow
  /// of `self` ends with this call — the returned [`DataStep`] only borrows
  /// the input (`'a`), never `self`, so the event itself is built afterward
  /// in [`next`](Self::next) (the lending-iterator split that keeps the
  /// borrow checker happy across the loop).
  fn advance_data_payload(&mut self) -> DataStep<'a> {
    let FrameState::DataPayload {
      remaining,
      mask: key,
      offset,
      fin,
    } = self.conn.recv.frame
    else {
      return DataStep::Continue;
    };

    // The message state is read BEFORE any byte is touched, because whether
    // this run is decoded decides whether the input is written to at all: an
    // observed run is not unmasked, so the caller's buffer comes back as the
    // wire had it.
    let MessageState::InMessage {
      kind,
      compressed,
      received,
      skipped,
    } = self.conn.recv.message
    else {
      return DataStep::Fail(CloseCode::ProtocolError);
    };
    let skip = self.observing || skipped;

    let available = self.remaining();
    let take = clamp_to_usize(remaining, available);
    if take == 0 && remaining > 0 {
      return DataStep::NeedMore;
    }

    let head = self.take_front(take);
    if let Some(k) = key
      && !skip
    {
      mask(head, k, offset);
    }
    // `head` borrows the input (`'a`), which is disjoint from `self`.
    let chunk: &'a [u8] = head;

    let next_remaining = remaining.saturating_sub(widen(take));
    let frame_done = next_remaining == 0;
    if frame_done {
      self.conn.recv.frame = FrameState::Header {
        buf: [0; MAX_FRAME_HEADER],
        len: 0,
      };
    } else {
      self.conn.recv.frame = FrameState::DataPayload {
        remaining: next_remaining,
        mask: key,
        offset: offset.saturating_add(widen(take)),
        fin,
      };
    }

    let message_done = frame_done && fin;

    // Skipped: the cursor has advanced over the payload and that is all it
    // does with it. No unmask (above), no UTF-8 validation, no inflate, and
    // no size accounting — `received` is deliberately left where it was,
    // because a cap on bytes this endpoint never looked at bounds nothing.
    if skip {
      // The FIRST skipped run of a message whose start said otherwise. That
      // start was emitted before this decision existed, so the fact travels
      // as its own event — once, here, and never for a message whose start
      // already carried `skipped`.
      //
      // `self.observing && !skipped` is the whole condition, and the inflate
      // poison adds no second cause: the poison is written only by
      // `mark_message_skipped`, which acts on the message in flight, and only
      // one message is ever in flight (a Text or Binary frame inside an open
      // message fails the connection in `on_header`). So the poison is set at
      // the same instant that message is marked skipped — by this branch —
      // and every LATER compressed message meets it at its own `on_header`,
      // where it is marked skipped at the start and its `MessageStart` says
      // so. A poisoned message in flight is unreachable, so there is no
      // second emission site to write and no untestable branch guarding one.
      let abandons = !skipped;
      self.mark_message_skipped();
      if message_done {
        self.conn.recv.message = MessageState::Idle;
      }
      if abandons {
        // The boundary, if this same run carried it, follows the abandon.
        self.pending_message_end = message_done;
        return DataStep::Abandoned;
      }
      return DataStep::Skipped { message_done };
    }

    #[cfg(feature = "deflate")]
    if compressed {
      // The inflated-byte cap is enforced during inflation, in `decide_inflated`.
      if message_done {
        self.conn.recv.message = MessageState::Idle;
      }
      return DataStep::YieldInflated {
        chunk,
        kind,
        message_done,
      };
    }

    // Uncompressed: cap on the bytes received here.
    let received = received.saturating_add(widen(chunk.len()));
    if received > self.conn.config.max_message_size() {
      return DataStep::Fail(CloseCode::MessageTooBig);
    }
    self.conn.recv.message = if message_done {
      MessageState::Idle
    } else {
      MessageState::InMessage {
        kind,
        compressed,
        received,
        skipped: false,
      }
    };
    DataStep::YieldInput {
      chunk,
      kind,
      message_done,
    }
  }

  /// Builds the event for an uncompressed data run (the borrow phase of the
  /// lending split). `chunk` borrows the input. Sets the pending `MessageEnd`
  /// flag when the chunk both yields and ends the message.
  fn build_input_event(
    &mut self,
    chunk: &'a [u8],
    kind: MessageKind,
    message_done: bool,
  ) -> Option<Event<'a>> {
    let event = match kind {
      MessageKind::Binary => (!chunk.is_empty()).then_some(Event::BinaryChunk(chunk)),
      MessageKind::Text => {
        match validate_text_ranges(
          &mut self.conn.recv.utf8,
          &mut self.conn.recv.text_carry,
          chunk,
          message_done,
        ) {
          Ok(y) => y.map(|y| Event::TextChunk(text_chunk(chunk, y))),
          Err(code) => return Some(self.fail(code)),
        }
      }
    };
    self.finish_data_event(event, message_done)
  }

  /// Inflates a compressed data run (RFC 7692 §7.2.2) and DECIDES what to
  /// yield, returning an OWNED [`InflateDecision`] — no borrow of `self`
  /// outlives this call. The decompressed bytes stay in the inflate buffer;
  /// [`build_inflated_event`](Self::build_inflated_event) slices them
  /// afterward. Splitting the mutation (inflate + validate + state) from the
  /// borrow (slicing the buffer) is what lets the lending iterator type-check:
  /// when this run yields nothing, `next` keeps looping with no borrow held.
  /// Text is validated post-inflation through the same UTF-8 machinery as
  /// uncompressed text. Sets the pending `MessageEnd` flag when a yielded
  /// chunk also ends the message.
  #[cfg(feature = "deflate")]
  fn decide_inflated(
    &mut self,
    chunk: &[u8],
    kind: MessageKind,
    message_done: bool,
  ) -> InflateDecision {
    use inflate::InflateFail;
    let max = self.conn.config.max_message_size();

    let recv = &mut self.conn.recv;
    let Some(inflate) = recv.inflate.as_mut() else {
      // A compressed message always created its decompressor in on_header.
      return InflateDecision::Fail(CloseCode::ProtocolError);
    };
    // The RFC 7692 §7.2.2 sync-flush tail is appended once, after the message's
    // FINAL frame — keyed on `message_done`, NOT on each frame's completion.
    match inflate.run(chunk, message_done, max) {
      Ok(()) => {}
      Err(InflateFail::Corrupt) => return InflateDecision::Fail(CloseCode::InvalidFramePayload),
      Err(InflateFail::TooLarge) => return InflateDecision::Fail(CloseCode::MessageTooBig),
    }

    // Decide what (if anything) to yield. Binary yields the whole inflated
    // run; text validates it (split borrow: the buffer is read while
    // `utf8`/`text_carry`, disjoint fields, are mutated) and yields the
    // validated body range.
    let yielded = match kind {
      MessageKind::Binary => {
        let inflated = recv.inflate.as_deref().map(inflate::InflateBox::output);
        match inflated {
          Some(bytes) if !bytes.is_empty() => Some(Yielded::Binary),
          Some(_) => None,
          None => return InflateDecision::Fail(CloseCode::ProtocolError),
        }
      }
      MessageKind::Text => {
        let Some(inflated) = recv.inflate.as_deref().map(inflate::InflateBox::output) else {
          return InflateDecision::Fail(CloseCode::ProtocolError);
        };
        match validate_text_ranges(&mut recv.utf8, &mut recv.text_carry, inflated, message_done) {
          Ok(Some(y)) => Some(Yielded::Text(y)),
          Ok(None) => None,
          Err(code) => return InflateDecision::Fail(code),
        }
      }
    };

    match yielded {
      Some(y) => {
        if message_done {
          self.pending_message_end = true;
        }
        InflateDecision::Yield(y)
      }
      None if message_done => InflateDecision::MessageEnd,
      None => InflateDecision::Nothing,
    }
  }

  /// Borrow-phase tail of [`decide_inflated`](Self::decide_inflated): slices
  /// the just-produced inflate buffer to build the yielded chunk event. Called
  /// from `next` only when the decision was [`InflateDecision::Yield`], so the
  /// `'s` borrow of `self` here is the cursor's final tail return.
  #[cfg(feature = "deflate")]
  fn build_inflated_event(&mut self, yielded: Yielded) -> Event<'_> {
    let inflated = self
      .conn
      .recv
      .inflate
      .as_deref()
      .map_or(&[][..], inflate::InflateBox::output);
    match yielded {
      Yielded::Binary => Event::BinaryChunk(inflated),
      Yielded::Text(y) => Event::TextChunk(text_chunk(inflated, y)),
    }
  }

  /// Sequences a just-built data chunk with its trailing `MessageEnd`: when
  /// the chunk yields and the message is done, stash the pending end; when the
  /// chunk is empty but the message is done, surface `MessageEnd` now.
  fn finish_data_event<'s>(
    &mut self,
    event: Option<Event<'s>>,
    message_done: bool,
  ) -> Option<Event<'s>> {
    match event {
      Some(e) => {
        if message_done {
          self.pending_message_end = true;
        }
        Some(e)
      }
      None if message_done => Some(Event::MessageEnd),
      None => None,
    }
  }

  /// Consumes (part of) the current control payload: split off the available
  /// run, unmask it in place, copy it into the accumulator, and once the
  /// frame is complete dispatch the control opcode.
  fn step_control_payload(&mut self) -> StepOutcome<'a> {
    let FrameState::ControlPayload {
      opcode,
      remaining,
      mask: key,
      offset,
    } = self.conn.recv.frame
    else {
      return StepOutcome::Continue;
    };

    let available = self.remaining();
    let take = clamp_to_usize(remaining, available);
    if take == 0 && remaining > 0 {
      return StepOutcome::NeedMore;
    }

    let at = self.conn.recv.control_len;
    let head = self.take_front(take);
    if let Some(k) = key {
      mask(head, k, offset);
    }
    if let Some(dst) = self
      .conn
      .recv
      .control_buf
      .get_mut(at..at.saturating_add(head.len()))
    {
      for (d, s) in dst.iter_mut().zip(head.iter()) {
        *d = *s;
      }
    }
    self.conn.recv.control_len = at.saturating_add(head.len());

    let next_remaining = remaining.saturating_sub(widen(take));
    if next_remaining > 0 {
      self.conn.recv.frame = FrameState::ControlPayload {
        opcode,
        remaining: next_remaining,
        mask: key,
        offset: offset.saturating_add(widen(take)),
      };
      return StepOutcome::Continue;
    }
    self.conn.recv.frame = FrameState::Header {
      buf: [0; MAX_FRAME_HEADER],
      len: 0,
    };
    match self.finish_control(opcode) {
      Ok(event) => StepOutcome::Event(event),
      Err(code) => StepOutcome::Event(self.fail(code)),
    }
  }

  /// Dispatches a fully-accumulated control frame from `control_buf`.
  fn finish_control(&mut self, opcode: Opcode) -> Result<Event<'a>, CloseCode> {
    let len = self.conn.recv.control_len.min(MAX_CONTROL_PAYLOAD);
    let mut payload_buf = [0u8; MAX_CONTROL_PAYLOAD];
    for (d, s) in payload_buf
      .iter_mut()
      .zip(self.conn.recv.control_buf.iter().take(len))
    {
      *d = *s;
    }
    let len_u8 = u8::try_from(len).unwrap_or(MAX_CONTROL_PAYLOAD_U8);
    let payload = ControlPayload::new(payload_buf, len_u8);
    self.conn.recv.control_len = 0;

    match opcode {
      Opcode::Ping => {
        self.queue_pong(payload_buf, len_u8);
        Ok(Event::Ping(payload))
      }
      Opcode::Pong => Ok(Event::Pong(payload)),
      Opcode::Close => {
        let decoded = match decode_close_payload(payload.as_slice()) {
          Ok(d) => d,
          // A malformed-UTF-8 REASON is invalid payload DATA (1007) — the
          // same failure class as invalid text, RFC 6455 §8.1 — while the
          // structural shapes (a one-byte code) stay protocol errors (1002).
          Err(crate::frame::ClosePayloadError::InvalidReasonUtf8) => {
            return Err(CloseCode::InvalidFramePayload);
          }
          Err(_) => return Err(CloseCode::ProtocolError),
        };
        let code = decoded.code();
        // An ABSENT code (empty body → synthetic NoStatusReceived) is a clean
        // close; an explicit code must be valid on the wire. 1005/1006/1015
        // are reserved signalling codes that are never valid ON the wire, so
        // sending one explicitly (e.g. `03 ED` = 1005) fails 1002 per Autobahn
        // 7.x — only the empty-body synthesis of NoStatusReceived is accepted.
        let absent = payload.as_slice().is_empty();
        if !absent && !code.is_valid_on_wire() {
          return Err(CloseCode::ProtocolError);
        }
        // Echo (RFC 6455 §5.5.1): respond with the same code (Normal when
        // none was received), unless we already sent our own close.
        let echo = if absent { CloseCode::Normal } else { code };
        if !matches!(self.conn.lifecycle, Lifecycle::CloseSent) {
          let queued_behind = self.conn.recv.queued_pongs();
          self.conn.send.queue_close(echo, "", queued_behind);
        } else if self.conn.send.close_sent {
          // Our close ALREADY LEFT, so both Close frames are now exchanged.
          // §5.5.1 (line 2023 of `.rfc-cache/rfc6455.txt`): "After both sending
          // and receiving a Close message, an endpoint considers the WebSocket
          // connection closed and MUST close the underlying TCP connection."
          // Nothing more may go out. The §5.5.2 Pong obligation was real when
          // those Pings arrived, but it cannot be discharged on a connection
          // the RFC says MUST now close — the MUST-close wins, and the echoes
          // are dropped rather than written after the handshake completed.
          self.conn.send.pending_pong = None;
          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          self.conn.recv.pong_overflow.clear();
          self.conn.send.pongs_before_close = 0;
        } else {
          // Our close is queued and has NOT gone out. Every pong still queued
          // was owed for a Ping that arrived before this Close (one arriving
          // after it is refused in `queue_pong`), and there is still a frame
          // ahead of them to be written — so all of them can be discharged
          // first. Promote the whole queue into the pre-close prefix; the drain
          // then yields every pong and finally the close that ends the
          // handshake. Bounded at `MAX_PENDING_PONGS + 1` pongs plus the close.
          // This is the ONE site that raises the count, and it is the epoch
          // boundary `poll_transmit`'s two-epoch bound states its second half
          // from: `lifecycle` goes Terminal just below, so
          // `queue_pong` refuses every later Ping and there is no third epoch.
          let owed = usize::from(self.conn.send.pending_pong.is_some())
            .saturating_add(self.conn.recv.queued_pongs());
          self.conn.send.pongs_before_close = u8::try_from(owed).unwrap_or(u8::MAX);
        }
        // Peer echo clears the close deadline (handshake complete).
        self.conn.close_deadline = None;
        // Terminal IMMEDIATELY (on the connection, not the cursor): a consumer
        // that handles `CloseReceived` and drops the cursor without asking for
        // the trailing `Closed` event must still observe `is_terminal()` and
        // get `HandleError::Terminal` on the next feed — otherwise the
        // connection wedges in a never-terminal limbo. The in-flight cursor
        // still delivers `Closed` because `pending_closed` is popped before
        // the terminal check in `next`.
        self.conn.lifecycle = Lifecycle::Terminal;

        let mut reason_buf = [0u8; MAX_CONTROL_PAYLOAD];
        let rbytes = decoded.reason().as_bytes();
        for (d, s) in reason_buf.iter_mut().zip(rbytes) {
          *d = *s;
        }
        let rlen = u8::try_from(rbytes.len()).unwrap_or(MAX_CONTROL_PAYLOAD_U8);
        let received = CloseReceived::new(code, ControlPayload::new(reason_buf, rlen));
        self.pending_closed = Some(Closed::new(code, true));
        Ok(Event::CloseReceived(received))
      }
      _ => Err(CloseCode::ProtocolError),
    }
  }

  /// Records the pong owed for a received ping (RFC 6455 §5.5.2).
  ///
  /// The first echo fills the single outbound control slot; later pings in the
  /// same batch go BEHIND it in the overflow queue where a heap is available,
  /// so every ping of a batch gets its own pong (Autobahn §2.10). That queue is
  /// CAPPED: once full, the oldest queued echo is shed, so a peer flooding
  /// pings faster than the application drains `poll_transmit` cannot grow
  /// memory without bound — §5.5.3 expressly allows answering "only the most
  /// recently processed Ping frame", which is what makes shedding the OLDEST
  /// conformant. On the bare tier there is no queue and the slot simply
  /// coalesces to the most recent ping, by the same clause.
  ///
  /// **The §5.5.2 question is settled HERE, where the Ping lands, not at drain
  /// time.** Line 2042 of `.rfc-cache/rfc6455.txt` reads "Upon receipt of a Ping
  /// frame, an endpoint MUST send a Pong frame in response, unless it already
  /// received a Close frame" — the exemption is a property of the moment the
  /// Ping ARRIVES. So a Ping that arrives after a Close was received owes
  /// nothing and is dropped right here; and, the other half of the same
  /// sentence, a pong owed BEFORE that Close arrived is **not** cancelled by it.
  /// Nothing in §5.5.2 says a later Close discharges an obligation that already
  /// existed, and an earlier revision of this crate read it that way and
  /// silently dropped the echo.
  ///
  /// The terminal check covers the failure path too: §7.1.7 (line 2399) has an
  /// endpoint instructed to _Fail the WebSocket Connection_ stop processing, and
  /// `fail` additionally clears what was already owed.
  ///
  /// **It is the second half of a pair, and cannot fire today.** The first half
  /// is [`Events::next`]'s opening `if self.conn.is_terminal() { return None; }`:
  /// once a Close is parsed the cursor stops consuming, so a Ping later in the
  /// same batch is never decoded and this function is never reached with a
  /// terminal connection. `handle` refuses a subsequent call outright. Which
  /// means deleting the check reds nothing that goes through `handle` — the
  /// shape this crate has twice mistaken for coverage.
  ///
  /// So the pairing is pinned rather than asserted:
  /// `tests::a_post_close_ping_owes_no_pong_even_past_the_cursor_short_circuit`
  /// bypasses the short-circuit and drives this function directly, and
  /// `tests::dropping_events_after_close_received_is_still_terminal` covers the
  /// half that is live. Keep both: the short-circuit is about ignoring the rest
  /// of the input (§1.4), this check is about §5.5.2's obligation, and a
  /// refactor that separated them would otherwise reintroduce the defect
  /// silently.
  ///
  /// A queued CLOSE is not consulted. It is a different frame in a different
  /// slot; which of the two drains first is queue-time order, decided in
  /// `poll_transmit`.
  fn queue_pong(&mut self, payload: [u8; MAX_CONTROL_PAYLOAD], len: u8) {
    if self.conn.is_terminal() {
      return;
    }
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    if self.conn.send.pending_pong.is_some() {
      if self.conn.recv.pong_overflow.len() >= MAX_PENDING_PONGS {
        self.conn.recv.pong_overflow.pop_front();
        // The shed entry is drain position 1 — the slot is 0, the overflow
        // front is 1. It lies inside the frozen pre-close prefix only when that
        // prefix reaches past the slot, i.e. `>= 2`; at exactly 1 the prefix is
        // the slot alone and what was shed was already behind the close. Unlike
        // `offer_pong`'s position 0, `saturating_sub` alone would be wrong here,
        // so the comparison is load-bearing rather than restated.
        if self.conn.send.pongs_before_close >= 2 {
          self.conn.send.pongs_before_close = self.conn.send.pongs_before_close.saturating_sub(1);
        }
      }
      self.conn.recv.pong_overflow.push_back((payload, len));
      return;
    }
    self.conn.send.offer_pong(payload, len);
  }

  /// Queues the failure close, transitions to Terminal, and produces the
  /// terminal event. Stops consuming the rest of the input.
  fn fail(&mut self, code: CloseCode) -> Event<'a> {
    // Only a close that actually went out (drained by `poll_transmit`)
    // suppresses the failure close. A close that is merely QUEUED — `close()`
    // ran but the driver has not drained yet — is superseded: the failure
    // code is what must reach the wire, or the peer would see a benign close
    // for a connection we are failing.
    // §7.1.7 (line 2399): an endpoint instructed to _Fail the WebSocket
    // Connection_ proceeds to close it and "MUST NOT continue to attempt to
    // process data". So every owed pong goes, here at §7.1.7's own entrance,
    // rather than being filtered out at drain time by a second rule.
    // The count is "pre-close pongs currently queued", and a cleared queue has
    // none — so it goes with them. The CloseSent discard arm already does
    // this; now every site that empties the queue does.
    //
    // MEASURED to be a no-op today, and kept anyway: two arguments about other
    // sites already hold the count at 0 on both paths, so deleting this line
    // reds no test (they are named on
    // `failing_the_connection_clears_the_pre_close_count_with_the_pongs`). It
    // stays because it makes the rule true AT the site that empties the queue,
    // and because the second of those arguments is one line of `poll_transmit`
    // away from being false.
    self.conn.send.pending_pong = None;
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    self.conn.recv.pong_overflow.clear();
    self.conn.send.pongs_before_close = 0;
    if !self.conn.send.close_sent {
      self.conn.send.force_close(code);
    }
    self.conn.lifecycle = Lifecycle::Terminal;
    self.data = None;
    Event::Closed(Closed::new(code, false))
  }
}

/// Outcome of one payload step.
enum StepOutcome<'a> {
  /// Surface this event to the caller.
  Event(Event<'a>),
  /// The current frame is not finished and the input is exhausted.
  NeedMore,
  /// Keep looping (more bytes or a new frame await in the same input).
  Continue,
}

/// What [`advance_data_payload`](Events::advance_data_payload) decided to do
/// with one payload run. Carries only input-borrowed data (`'a`), never a
/// borrow of `self`, so [`next`](Events::next) can build the actual event
/// after the mutating borrow ends — the split that makes the lending
/// iterator type-check across the `next` loop.
enum DataStep<'a> {
  /// Yield an uncompressed run (already unmasked, borrowing the input).
  YieldInput {
    chunk: &'a [u8],
    kind: MessageKind,
    message_done: bool,
  },
  /// Inflate and yield a compressed run (output lands in the inflate buffer).
  #[cfg(feature = "deflate")]
  YieldInflated {
    chunk: &'a [u8],
    kind: MessageKind,
    message_done: bool,
  },
  /// The run was advanced over and not decoded (see
  /// [`Connection::observe`]): nothing to yield but the message's `End`.
  Skipped { message_done: bool },
  /// The first run skipped of a message whose `MessageStart` said otherwise:
  /// yield [`Event::MessageAbandoned`]. A `MessageEnd` owed by the same run is
  /// left pending on the cursor and follows it.
  Abandoned,
  /// Fail the connection with this close code.
  Fail(CloseCode),
  /// The current frame is not finished and the input is exhausted.
  NeedMore,
  /// Nothing to yield from this run; keep looping.
  Continue,
}

/// What inflating one compressed run decided to do. Owned (no borrow of
/// `self`), so the buffer-slicing event build happens afterward in `next`.
#[cfg(feature = "deflate")]
enum InflateDecision {
  /// Yield a chunk built from the inflate buffer (see [`Yielded`]).
  Yield(Yielded),
  /// The run ended the message and produced no chunk: yield `MessageEnd`.
  MessageEnd,
  /// Nothing to yield from this run; keep looping.
  Nothing,
  /// Fail the connection with this close code.
  Fail(CloseCode),
}

/// Which kind of chunk an inflated run yields; the bytes live in the inflate
/// buffer and are sliced in the borrow phase.
#[cfg(feature = "deflate")]
enum Yielded {
  /// The whole inflated run, as a binary chunk.
  Binary,
  /// A validated text body (with its carry prefix) over the inflated run.
  Text(TextYield),
}

/// The §5.5 control-payload cap as a `u64` for header comparisons.
fn control_cap() -> u64 {
  widen(MAX_CONTROL_PAYLOAD)
}

const MAX_CONTROL_PAYLOAD_U8: u8 = 125;

/// Cap on the pong-echo overflow queue (heap tiers): one pending slot plus
/// this many queued echoes bounds a ping flood at ~2 KiB of retained payload
/// while still answering every ping of any realistic batch (Autobahn §2.10
/// sends ten). Past the cap the oldest echo is shed — conformant per RFC 6455
/// §5.5.3, which lets an endpoint answer only the most recent ping.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
const MAX_PENDING_PONGS: usize = 16;

/// Widens a `usize` to `u64` (lossless on supported targets; the saturating
/// fallback keeps the no-narrowing lint wall satisfied uniformly).
fn widen(value: usize) -> u64 {
  u64::try_from(value).unwrap_or(u64::MAX)
}

/// `min(remaining, available)` as a `usize` — `available` already bounds it,
/// so the conversion never saturates in practice.
fn clamp_to_usize(remaining: u64, available: usize) -> usize {
  usize::try_from(remaining.min(widen(available))).unwrap_or(available)
}

/// The yield of one text-chunk validation: the carried-character prefix plus
/// the byte range of the chunk that forms the body. Owned (no borrow), so the
/// validator's borrow of `utf8`/`text_carry` ends before the caller slices the
/// chunk — letting the body slice borrow a *different* `RecvState` field (the
/// inflate buffer) than the one validation mutated.
struct TextYield {
  prefix: ([u8; 4], u8),
  body: core::ops::Range<usize>,
}

/// Runs the incremental validator over a text chunk, assembling the carry
/// prefix. Returns what to yield (or `None` when the chunk is fully absorbed
/// into the carry / produced nothing), or the close code on invalid UTF-8.
///
/// Free function over the specific fields (not `&mut self`) so the caller can
/// borrow `utf8`/`text_carry` while `chunk` borrows a different field of the
/// same `RecvState` — the split borrow a `&mut self` method could not express.
fn validate_text_ranges(
  utf8: &mut Utf8Validator,
  text_carry: &mut ([u8; 4], u8),
  chunk: &[u8],
  message_done: bool,
) -> Result<Option<TextYield>, CloseCode> {
  let needed_before = usize::from(utf8.pending_needed());
  let complete = match utf8.feed(chunk) {
    Ok(c) => c,
    Err(_) => return Err(CloseCode::InvalidFramePayload),
  };
  if message_done && !utf8.is_boundary() {
    return Err(CloseCode::InvalidFramePayload);
  }

  // Prefix: finish the carried char with the first `needed_before` bytes (if
  // this chunk supplied them all — otherwise everything joins the carry and
  // nothing is yielded).
  let (mut carry_buf, carry_len) = *text_carry;
  let mut prefix = ([0u8; 4], 0u8);
  let body_start = if carry_len > 0 {
    if chunk.len() < needed_before {
      // Char still incomplete: extend the carry.
      for (i, b) in chunk.iter().enumerate() {
        if let Some(slot) = carry_buf.get_mut(usize::from(carry_len).saturating_add(i)) {
          *slot = *b;
        }
      }
      let new_len = carry_len.saturating_add(u8::try_from(chunk.len()).unwrap_or(0));
      *text_carry = (carry_buf, new_len);
      return Ok(None);
    }
    // Char completes: prefix = carry + needed_before bytes.
    let mut prefix_buf = [0u8; 4];
    let mut n = 0u8;
    for b in carry_buf.iter().take(usize::from(carry_len)) {
      if let Some(slot) = prefix_buf.get_mut(usize::from(n)) {
        *slot = *b;
        n = n.saturating_add(1);
      }
    }
    for b in chunk.iter().take(needed_before) {
      if let Some(slot) = prefix_buf.get_mut(usize::from(n)) {
        *slot = *b;
        n = n.saturating_add(1);
      }
    }
    prefix = (prefix_buf, n);
    *text_carry = ([0; 4], 0);
    needed_before
  } else {
    0
  };

  // New carry: bytes past the last char boundary in THIS chunk.
  let new_carry = chunk.get(complete..).unwrap_or(&[]);
  if !new_carry.is_empty() {
    let mut carry = [0u8; 4];
    let mut n = 0u8;
    for b in new_carry.iter().take(3) {
      if let Some(slot) = carry.get_mut(usize::from(n)) {
        *slot = *b;
        n = n.saturating_add(1);
      }
    }
    *text_carry = (carry, n);
  }

  let body = body_start.min(complete)..complete;
  if prefix.1 == 0 && body.is_empty() {
    return Ok(None);
  }
  Ok(Some(TextYield { prefix, body }))
}

/// Builds a [`TextChunk`] from a validated yield over `chunk`. The body range
/// is validated UTF-8 by construction (the validator confirmed it).
fn text_chunk<'s>(chunk: &'s [u8], y: TextYield) -> TextChunk<'s> {
  let body_bytes = chunk.get(y.body).unwrap_or(&[]);
  let body = core::str::from_utf8(body_bytes).unwrap_or("");
  TextChunk::new(y.prefix, body)
}

#[cfg(all(test, feature = "std"))]
mod tests {
  use super::*;
  use crate::{
    connection::{
      Connection, ConnectionConfig,
      role::Server,
      tests::{Ev, drain, drain_observed, fold_events, server},
    },
    frame::{CloseCode, FrameHeader, Opcode, encode_close_payload, mask as apply_mask},
    negotiation::Negotiated,
    time::testing::TestInstant,
  };

  const KEY: [u8; 4] = [0x37, 0xFA, 0x21, 0x3D];

  /// Builds one masked frame (client→server direction) into a Vec.
  fn frame(opcode: Opcode, fin: bool, rsv1: bool, payload: &[u8]) -> Vec<u8> {
    let header = FrameHeader::new(opcode, payload.len() as u64)
      .with_fin(fin)
      .with_rsv1(rsv1)
      .with_mask(Some(KEY));
    let mut out = vec![0u8; header.header_len() + payload.len()];
    let n = header.encode(&mut out).unwrap();
    out[n..].copy_from_slice(payload);
    apply_mask(&mut out[n..], KEY, 0);
    out
  }

  fn fold(events: Vec<Ev>) -> Vec<Ev> {
    fold_events(events)
  }

  // The cursor prints how much input is unread and its flags, and none of the
  // input: the unread bytes are the peer's, and the cursor holds them as a slice
  // that a derived `Debug` prints whole. The wire is a client's view of a server,
  // unmasked, so the marker sits in it as written.
  #[test]
  fn events_debug_prints_the_unread_length_and_no_input_byte() {
    use crate::{
      connection::tests::{client, unmasked_frame},
      debug_probe::assert_withholds_all,
    };

    let wire = unmasked_frame(Opcode::Text, true, b"INPUT-MARKER");
    let mut input = wire.clone();
    let mut conn = client();
    let mut events = conn.handle(TestInstant(0), &mut input).unwrap();
    assert_withholds_all(&events, &wire, &["INPUT-MARKER"]);
    assert_eq!(
      format!("{events:?}"),
      format!(
        "Events {{ data_len: {}, pending_message_end: false, pending_closed: None, \
         observing: false, .. }}",
        wire.len()
      )
    );

    // The start, then the chunk that ends the message: the whole input is read
    // and the `MessageEnd` it owes is the flag that says so.
    assert!(matches!(events.next(), Some(Event::MessageStart(_))));
    assert!(matches!(events.next(), Some(Event::TextChunk(_))));
    assert_eq!(
      format!("{events:?}"),
      "Events { data_len: 0, pending_message_end: true, pending_closed: None, \
       observing: false, .. }"
    );
    assert!(matches!(events.next(), Some(Event::MessageEnd)));
    drop(events);

    // An observing cursor says so.
    let mut input = wire.clone();
    let events = conn.observe(TestInstant(0), &mut input).unwrap();
    assert!(
      format!("{events:?}").ends_with("observing: true, .. }"),
      "{events:?}"
    );
    assert_withholds_all(&events, &wire, &["INPUT-MARKER"]);
  }

  #[test]
  fn single_text_message() {
    let mut conn = server();
    let bytes = frame(Opcode::Text, true, false, "Hello".as_bytes());
    let got = fold(drain(&mut conn, &bytes));
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Text, false),
        Ev::Text("Hello".into()),
        Ev::End
      ]
    );
  }

  #[test]
  fn fragmented_text_with_interleaved_ping() {
    let mut conn = server();
    let mut bytes = frame(Opcode::Text, false, false, b"Hel");
    bytes.extend(frame(Opcode::Ping, true, false, b"k"));
    bytes.extend(frame(Opcode::Continuation, true, false, b"lo"));
    let got = fold(drain(&mut conn, &bytes));
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Text, false),
        Ev::Text("Hel".into()),
        Ev::Ping(b"k".to_vec()),
        Ev::Text("lo".into()),
        Ev::End,
      ]
    );
  }

  #[test]
  fn split_anywhere_yields_identical_folded_events() {
    // The 4a smoke version of the invariance property (full proptest in 4b):
    // a fixed multi-frame stream cut at EVERY byte boundary.
    let mut whole = frame(Opcode::Text, false, false, "Héllo ".as_bytes());
    whole.extend(frame(
      Opcode::Continuation,
      true,
      false,
      "wörld 𐍈".as_bytes(),
    ));
    whole.extend(frame(Opcode::Binary, true, false, &[1, 2, 3]));

    let mut reference = server();
    let expected = fold(drain(&mut reference, &whole));

    for cut in 0..=whole.len() {
      let mut conn = server();
      let mut got = drain(&mut conn, &whole[..cut]);
      got.extend(drain(&mut conn, &whole[cut..]));
      assert_eq!(fold(got), expected, "cut at {cut}");
    }
  }

  #[test]
  fn unmasked_client_frame_fails_1002() {
    let mut conn = server();
    let header = FrameHeader::new(Opcode::Text, 2);
    let mut bytes = vec![0u8; 4];
    let n = header.encode(&mut bytes).unwrap();
    bytes.truncate(n);
    bytes.extend(b"hi");
    let got = drain(&mut conn, &bytes);
    assert_eq!(got, [Ev::Closed(1002, false)]);
    assert!(conn.is_terminal());
    // Feeding a terminal connection is a caller error.
    let mut more = [0u8; 1];
    assert!(matches!(
      conn.handle(TestInstant(0), &mut more).unwrap_err(),
      HandleError::Terminal
    ));
  }

  /// Regression: a close frame with a VALID two-byte code but a
  /// malformed-UTF-8 reason fails as invalid payload DATA (1007), the same
  /// class as invalid text — only the STRUCTURAL close-payload shapes (a
  /// one-byte code) are protocol errors (1002).
  #[test]
  fn invalid_utf8_close_reason_fails_1007() {
    let mut conn = server();
    // Code 1000 + invalid reason byte.
    let payload = [0x03, 0xE8, 0xFF];
    let got = drain(&mut conn, &frame(Opcode::Close, true, false, &payload));
    assert_eq!(got, [Ev::Closed(1007, false)]);

    // The one-byte structural shape stays 1002.
    let mut conn = server();
    let got = drain(&mut conn, &frame(Opcode::Close, true, false, &[0x03]));
    assert_eq!(got, [Ev::Closed(1002, false)]);
  }

  #[test]
  fn policy_violations_fail_1002() {
    // Reserved opcode.
    let mut conn = server();
    assert_eq!(
      drain(&mut conn, &frame(Opcode::Reserved(0x3), true, false, b"")),
      [Ev::Closed(1002, false)]
    );

    // RSV1 without deflate.
    let mut conn = server();
    assert_eq!(
      drain(&mut conn, &frame(Opcode::Text, true, true, b"")),
      [Ev::Closed(1002, false)]
    );

    // Fragmented control frame.
    let mut conn = server();
    assert_eq!(
      drain(&mut conn, &frame(Opcode::Ping, false, false, b"")),
      [Ev::Closed(1002, false)]
    );

    // Oversized control frame: 126-byte ping.
    let mut conn = server();
    let big = vec![0u8; 126];
    assert_eq!(
      drain(&mut conn, &frame(Opcode::Ping, true, false, &big)),
      [Ev::Closed(1002, false)]
    );

    // Continuation with no message.
    let mut conn = server();
    assert_eq!(
      drain(&mut conn, &frame(Opcode::Continuation, true, false, b"x")),
      [Ev::Closed(1002, false)]
    );

    // New data opcode mid-message.
    let mut conn = server();
    let mut bytes = frame(Opcode::Text, false, false, b"a");
    bytes.extend(frame(Opcode::Text, true, false, b"b"));
    let got = drain(&mut conn, &bytes);
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Text, false),
        Ev::Text("a".into()),
        Ev::Closed(1002, false)
      ]
    );
  }

  #[test]
  fn invalid_utf8_fails_fast_1007() {
    let mut conn = server();
    let got = drain(&mut conn, &frame(Opcode::Text, true, false, &[0xC0, 0xAF]));
    assert_eq!(
      got,
      [Ev::Start(MessageKind::Text, false), Ev::Closed(1007, false)]
    );

    // Truncated char at message end.
    let mut conn = server();
    let got = drain(&mut conn, &frame(Opcode::Text, true, false, &[0xF0, 0x9F]));
    assert_eq!(
      got,
      [Ev::Start(MessageKind::Text, false), Ev::Closed(1007, false)]
    );

    // Char split across FRAMES of one message is fine.
    let mut conn = server();
    let e = "é".as_bytes(); // C3 A9
    let mut bytes = frame(Opcode::Text, false, false, &e[..1]);
    bytes.extend(frame(Opcode::Continuation, true, false, &e[1..]));
    let got = fold(drain(&mut conn, &bytes));
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Text, false),
        Ev::Text("é".into()),
        Ev::End
      ]
    );
  }

  #[test]
  fn size_limits_fail_1009() {
    let small = ConnectionConfig::new()
      .with_max_frame_payload(4)
      .with_max_message_size(6);
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), small, Server::new(), TestInstant(0));
    assert_eq!(
      drain(&mut conn, &frame(Opcode::Binary, true, false, b"12345")),
      [Ev::Closed(1009, false)]
    );

    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), small, Server::new(), TestInstant(0));
    let mut bytes = frame(Opcode::Binary, false, false, b"1234");
    bytes.extend(frame(Opcode::Continuation, true, false, b"567"));
    let got = fold(drain(&mut conn, &bytes));
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Binary, false),
        Ev::Bin(b"1234".to_vec()),
        Ev::Closed(1009, false)
      ]
    );
  }

  #[test]
  fn close_handshake_from_peer() {
    let mut conn = server();
    let mut payload = [0u8; 16];
    let n = encode_close_payload(CloseCode::Normal, "bye", &mut payload).unwrap();
    let bytes = frame(Opcode::Close, true, false, &payload[..n]);
    let got = drain(&mut conn, &bytes);
    assert_eq!(
      got,
      [Ev::CloseRecv(1000, "bye".into()), Ev::Closed(1000, true)]
    );
    assert!(conn.is_terminal());

    // Invalid close code on the wire.
    let mut conn = server();
    let bytes = frame(Opcode::Close, true, false, &[0x03, 0xED]); // 1005
    assert_eq!(drain(&mut conn, &bytes), [Ev::Closed(1002, false)]);

    // One-byte close body.
    let mut conn = server();
    let bytes = frame(Opcode::Close, true, false, &[0x03]);
    assert_eq!(drain(&mut conn, &bytes), [Ev::Closed(1002, false)]);

    // Empty close body: NoStatusReceived, clean.
    let mut conn = server();
    let bytes = frame(Opcode::Close, true, false, b"");
    assert_eq!(
      drain(&mut conn, &bytes),
      [Ev::CloseRecv(1005, "".into()), Ev::Closed(1005, true)]
    );
  }

  /// Regression: a protocol failure arriving AFTER `close()` but
  /// BEFORE the queued close drains must put the FAILURE code on the wire —
  /// only a close that actually went out suppresses the failure close.
  #[test]
  fn failure_supersedes_a_queued_but_unsent_close() {
    let mut conn = server();
    conn.close(crate::frame::CloseCode::Normal, "bye").unwrap();
    // No poll_transmit drain: the Normal close is queued, not sent.

    // A malformed inbound frame (unmasked client frame) fails the connection.
    let header = FrameHeader::new(Opcode::Text, 2);
    let mut bytes = vec![0u8; 8];
    let n = header.encode(&mut bytes).unwrap();
    bytes.truncate(n);
    bytes.extend(b"hi");
    let got = drain(&mut conn, &bytes);
    assert_eq!(got, [Ev::Closed(1002, false)]);

    // The wire close must carry 1002, not the stale queued 1000.
    let mut out = [0u8; 32];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("failure close pending");
    assert_eq!(out[0], 0x88);
    assert_eq!(
      &out[2..4],
      &[0x03, 0xEA],
      "the failure code 1002 must reach the wire"
    );
    let _ = n;
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none()
    );
  }

  /// Companion to the supersede rule: once the close has actually DRAINED,
  /// a later failure must NOT emit a second close frame.
  #[test]
  fn failure_after_a_sent_close_emits_no_second_close() {
    let mut conn = server();
    conn.close(crate::frame::CloseCode::Normal, "").unwrap();
    let mut out = [0u8; 32];
    conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("close drains");

    let header = FrameHeader::new(Opcode::Text, 1);
    let mut bytes = vec![0u8; 8];
    let n = header.encode(&mut bytes).unwrap();
    bytes.truncate(n);
    bytes.extend(b"x");
    let got = drain(&mut conn, &bytes);
    assert_eq!(got, [Ev::Closed(1002, false)]);
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none(),
      "nothing may follow a sent close"
    );
  }

  /// Regression: dropping the cursor after the FIRST event of a
  /// complete frame must not desynchronize the machine — `Drop` drains the
  /// unread tail for its protocol effects, so a ping later in the same read
  /// is still answered and the next `handle` call starts at a frame
  /// boundary instead of waiting for payload bytes the transport will never
  /// resend.
  #[test]
  fn dropping_events_mid_read_keeps_the_machine_in_sync() {
    let mut conn = server();

    // One read containing a complete masked text frame AND a masked ping.
    let mut bytes = frame(Opcode::Text, true, false, b"hello");
    bytes.extend(frame(Opcode::Ping, true, false, b"pp"));

    {
      let mut events = conn.handle(TestInstant(0), &mut bytes).unwrap();
      let first = events.next().expect("first event");
      assert!(matches!(first, Event::MessageStart { .. }));
      // Drop with the text payload, MessageEnd, AND the ping unread.
    }

    // The dropped tail was still processed: the ping got its echo queued.
    let mut out = [0u8; 32];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("pong queued by the drained tail");
    assert_eq!(out[0], 0x8A, "pong opcode");
    assert_eq!(&out[2..n], b"pp");

    // And the machine is at a frame boundary: a fresh read parses cleanly.
    let bytes = frame(Opcode::Text, true, false, b"again");
    let got = drain(&mut conn, &bytes);
    assert!(
      matches!(got.first(), Some(Ev::Start(..))),
      "next read must start a fresh message, got {got:?}"
    );
  }

  /// Failing the connection leaves no pong, and no count describing one.
  ///
  /// **This test pins the behaviour, not the new line.** `fail` clears the queue
  /// — §7.1.7 (line 2399 of `.rfc-cache/rfc6455.txt`) has an endpoint told to
  /// _Fail the WebSocket Connection_ stop processing — and the count reaching 0
  /// is currently guaranteed twice over: `force_close` recomputes it through
  /// `queue_close(code, "", 0)` on the `!close_sent` path, and on the
  /// `close_sent` path no reachable sequence leaves it positive. Reverting the
  /// explicit zeroing in `fail` therefore does NOT red this test — measured, not
  /// assumed — so what it holds is the observable rule: a failed connection
  /// drains its failure close first and owes nothing.
  #[test]
  fn failing_the_connection_clears_the_pre_close_count_with_the_pongs() {
    let mut conn = server();

    // One pong owed, then our own close: the prefix freezes at 1.
    let mut ping = crate::connection::tests::masked_frame(Opcode::Ping, true, b"A");
    {
      let mut ev = conn.handle(TestInstant(0), &mut ping).unwrap();
      while ev.next().is_some() {}
    }
    conn.close(CloseCode::GoingAway, "").unwrap();
    assert_eq!(
      conn.send.pongs_before_close, 1,
      "the prefix froze at the slot"
    );

    // A reserved opcode fails the connection (§5.2), reaching `fail`.
    let mut bad = frame(Opcode::Reserved(0xB), true, false, b"");
    {
      let mut ev = conn.handle(TestInstant(0), &mut bad).unwrap();
      while ev.next().is_some() {}
    }
    assert!(conn.is_terminal());
    assert_eq!(
      conn.send.pongs_before_close, 0,
      "a failed connection owes no pre-close pongs — held today by both \
       `force_close`'s recompute and `fail`'s explicit zeroing"
    );

    // And the failure close drains first, with no pong ahead of it.
    let mut out = [0u8; 32];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("the failure close");
    assert_eq!(out[0], 0x88, "poll 1 is the close, not a pong");
    let _ = n;
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none(),
      "and nothing behind it"
    );
  }

  /// The public half of the post-Close-Ping rule — one batch carrying
  /// `[Close, Ping]`.
  ///
  /// `Events::next` returns `None` once the connection is terminal, so the
  /// trailing Ping is never decoded: it is not surfaced as an event and it owes
  /// no Pong. RFC 6455 §5.5.2 (line 2042 of `.rfc-cache/rfc6455.txt`) is the
  /// reason it owes nothing — "unless it already received a Close frame" — and
  /// the short-circuit is the mechanism. The helper test above proves the
  /// second-line guard; only this one protects the public behaviour, which a
  /// refactor could change without touching that helper.
  #[test]
  fn a_ping_behind_a_close_in_one_batch_is_neither_surfaced_nor_answered() {
    let mut conn = server();

    let mut payload = [0u8; 8];
    let pn = encode_close_payload(CloseCode::Normal, "", &mut payload).unwrap();
    let mut bytes = crate::connection::tests::masked_frame(Opcode::Close, true, &payload[..pn]);
    bytes.extend(crate::connection::tests::masked_frame(
      Opcode::Ping,
      true,
      b"late",
    ));

    {
      let mut ev = conn.handle(TestInstant(0), &mut bytes).unwrap();
      assert!(matches!(ev.next(), Some(Event::CloseReceived(_))));
      assert!(matches!(ev.next(), Some(Event::Closed(_))));
      assert!(
        ev.next().is_none(),
        "the Ping behind the Close is never decoded: §5.5.2 line 2042 exempts a \
         Ping that arrives after a Close was received, and `Events::next`'s \
         terminal short-circuit is what stops it being surfaced"
      );
    }
    assert!(conn.is_terminal());

    let mut out = [0u8; 64];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("the close echo");
    assert_eq!(
      &out[..n],
      &[0x88, 0x02, 0x03, 0xE8],
      "the echo, whole: FIN Close, len 2, code 1000"
    );
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none(),
      "no Pong was queued for a Ping that arrived after the Close"
    );
    assert!(conn.send.pending_pong.is_none());
  }

  /// Shedding an entry that lies inside the frozen pre-close prefix must
  /// shrink the prefix with it.
  ///
  /// At capacity the overflow queue evicts its front to make room. That entry
  /// is drain position 1 and — with a full queue — inside the prefix, so if the
  /// count does not shrink, the post-close pong pushed in its place inherits its
  /// place AHEAD of the close. RFC 6455 §5.5.3 (line 2064 of
  /// `.rfc-cache/rfc6455.txt`) permits dropping the older echo; it does not
  /// permit the replacement to overtake the close.
  ///
  /// The prefix here is `1 + MAX_PENDING_PONGS` — the slot plus the queue — so
  /// the close lands on poll `1 + MAX_PENDING_PONGS`, one earlier than the
  /// number of pongs queued, because A2 was shed.
  #[test]
  fn a_shed_pre_close_pong_shrinks_the_frozen_prefix() {
    use crate::frame::Decoded;
    let mut conn = server();
    let prefix = 1 + MAX_PENDING_PONGS;

    for i in 1..=prefix {
      let payload = format!("A{i}");
      let mut f = crate::connection::tests::masked_frame(Opcode::Ping, true, payload.as_bytes());
      let mut ev = conn.handle(TestInstant(0), &mut f).unwrap();
      while ev.next().is_some() {}
    }
    conn.close(CloseCode::GoingAway, "").unwrap();

    // The queue is full, so this evicts A2 — drain position 1.
    let mut b = crate::connection::tests::masked_frame(Opcode::Ping, true, b"B");
    {
      let mut ev = conn.handle(TestInstant(0), &mut b).unwrap();
      while ev.next().is_some() {}
    }

    let mut out = [0u8; 64];
    let mut got: Vec<(u8, Vec<u8>)> = Vec::new();
    while let Some(n) = conn.poll_transmit(TestInstant(0), &mut out).unwrap() {
      let decoded = match FrameHeader::decode(&out[..n]).unwrap() {
        Decoded::Complete(d) => d,
        _ => panic!("incomplete frame"),
      };
      got.push((out[0], out[decoded.consumed()..n].to_vec()));
    }

    let mut expect: Vec<(u8, Vec<u8>)> = Vec::new();
    expect.push((0x8A, b"A1".to_vec()));
    for i in 3..=prefix {
      expect.push((0x8A, format!("A{i}").into_bytes()));
    }
    expect.push((0x88, vec![0x03, 0xE9]));
    expect.push((0x8A, b"B".to_vec()));
    assert_eq!(
      got,
      expect,
      "A2 was shed from inside the frozen prefix, so the prefix must shrink to \
       {} and the close must land on poll {} — B is a POST-close pong and may \
       not inherit A2's place ahead of it",
      prefix - 1,
      prefix
    );
  }

  /// The pair of `Events::next`'s terminal short-circuit, driven past it.
  ///
  /// `queue_pong`'s own terminal refusal is unreachable through `handle`,
  /// because the cursor stops consuming once a Close is parsed — so nothing
  /// that goes through the public API can show the guard working, and deleting
  /// it would red no test. This reaches the state a refactor of `next` could
  /// reach — terminal, with a Ping still to decode — and shows the refusal.
  ///
  /// Its PARTNER is
  /// `a_ping_behind_a_close_in_one_batch_is_neither_surfaced_nor_answered`,
  /// which asserts the same outcome through the public API only. This one
  /// proves the helper's guard; that one protects `Events::next`'s behaviour,
  /// which a refactor could change while this test kept passing.
  #[test]
  fn a_post_close_ping_owes_no_pong_even_past_the_cursor_short_circuit() {
    use crate::connection::Lifecycle;
    let mut conn = server();
    let mut ping = crate::connection::tests::masked_frame(Opcode::Ping, true, b"late");
    let mut events = conn.handle(TestInstant(0), &mut ping).unwrap();

    // The state `next` refuses to walk into: a Close has been received, and a
    // Ping is still in the buffer. Set directly, because the short-circuit is
    // exactly what stops the public API from producing it.
    events.conn.lifecycle = Lifecycle::Terminal;
    events.queue_pong([b'x'; MAX_CONTROL_PAYLOAD], 4);

    assert!(
      events.conn.send.pending_pong.is_none(),
      "a Ping received after a Close owes nothing (§5.5.2, line 2043)"
    );
    assert_eq!(events.conn.recv.pong_overflow.len(), 0);
  }

  /// Regression: a consumer that handles `CloseReceived` and DROPS
  /// the cursor without asking for the trailing `Closed` event must still
  /// observe a terminal connection — the clean-close transition lives on the
  /// connection, not the cursor.
  #[test]
  fn dropping_events_after_close_received_is_still_terminal() {
    let mut conn = server();
    let mut payload = [0u8; 16];
    let n = encode_close_payload(CloseCode::Normal, "bye", &mut payload).unwrap();
    let mut bytes = frame(Opcode::Close, true, false, &payload[..n]);

    {
      let mut events = conn.handle(TestInstant(0), &mut bytes).unwrap();
      assert!(matches!(events.next(), Some(Event::CloseReceived(_))));
      // Drop WITHOUT consuming the pending `Closed`.
    }
    assert!(
      conn.is_terminal(),
      "early cursor drop must not strand the lifecycle"
    );
    assert_eq!(conn.poll_timeout(), None);

    // The close echo still drains, exactly once.
    let mut out = [0u8; 32];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("close echo pending");
    assert_eq!(out[0], 0x88, "echo is a close frame");
    let _ = n;
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none()
    );

    // Feeding a terminal connection is a caller error.
    let mut more = [0u8; 1];
    assert!(matches!(
      conn.handle(TestInstant(0), &mut more).unwrap_err(),
      HandleError::Terminal
    ));
  }

  #[test]
  fn observation_yields_boundaries_without_payload_and_still_answers_control() {
    // The whole contract of `observe` in one feed: the message's boundaries
    // are surfaced and its payload is not, while control frames are processed
    // exactly as `handle` processes them — the Ping's echo is queued and the
    // peer's Close terminates.
    let mut conn = server();
    let mut bytes = frame(Opcode::Text, false, false, b"Hel");
    bytes.extend(frame(Opcode::Ping, true, false, b"k"));
    bytes.extend(frame(Opcode::Continuation, true, false, b"lo"));
    let got = fold(drain_observed(&mut conn, &bytes));
    assert_eq!(
      got,
      [
        Ev::SkippedStart(MessageKind::Text, false),
        Ev::Ping(b"k".to_vec()),
        Ev::End
      ],
      "no chunk between Start and End, and the start says so"
    );

    // The Pong is queued, not skipped along with the payload.
    let mut out = [0u8; 64];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("the ping's echo is owed");
    assert_eq!(&out[..n], &[0x8A, 0x01, b'k'], "an unmasked pong for `k`");

    let mut payload = [0u8; MAX_CONTROL_PAYLOAD];
    let n = encode_close_payload(CloseCode::Normal, "", &mut payload).unwrap();
    let close = frame(Opcode::Close, true, false, &payload[..n]);
    let got = drain_observed(&mut conn, &close);
    assert_eq!(
      got,
      [Ev::CloseRecv(1000, String::new()), Ev::Closed(1000, true)],
      "the close handshake completes under observation"
    );
    assert!(conn.is_terminal());
  }

  #[test]
  fn observation_leaves_the_input_buffer_unmasked() {
    // Not unmasking is the point rather than an accident: an observer does no
    // work on the payload, and the caller's buffer therefore comes back as
    // the wire had it.
    let mut conn = server();
    let bytes = frame(Opcode::Binary, true, false, b"payload");
    let mut data = bytes.clone();
    drop(conn.observe(TestInstant(0), &mut data).unwrap());
    assert_eq!(data, bytes, "the observed payload was not written to");
  }

  #[test]
  fn a_framing_violation_still_fails_the_connection_under_observation() {
    // Every header-level rule is unchanged: an unmasked client frame is a
    // 1002 whether the cursor is observing or receiving.
    let mut conn = server();
    let unmasked = [0x82u8, 0x01, 0x00];
    let got = drain_observed(&mut conn, &unmasked);
    assert_eq!(got, [Ev::Closed(1002, false)]);
    assert!(conn.is_terminal());
  }

  #[test]
  fn a_message_half_observed_is_skipped_to_its_end_by_handle() {
    // The mode is per CALL; which message is being skipped is state the
    // connection keeps. Feeding the tail of an observed message through
    // `handle` must not decode it from the middle — for text that would run
    // the UTF-8 validator over a tail whose head it never saw, splitting a
    // multi-byte character and failing a CONFORMING peer with 1007.
    let mut conn = server();
    // "€" is E2 82 AC; the split lands inside it.
    let head = frame(Opcode::Text, false, false, &[0xE2]);
    let tail = frame(Opcode::Continuation, true, false, &[0x82, 0xAC]);

    let got = drain_observed(&mut conn, &head);
    assert_eq!(got, [Ev::SkippedStart(MessageKind::Text, false)]);
    let got = drain(&mut conn, &tail);
    assert_eq!(got, [Ev::End], "the tail is skipped, not validated");
    assert!(!conn.is_terminal(), "and the peer is not blamed for it");

    // The NEXT message assembles normally: skipping ends at the boundary.
    let got = fold(drain(&mut conn, &frame(Opcode::Text, true, false, b"ok")));
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Text, false),
        Ev::Text("ok".into()),
        Ev::End
      ]
    );
  }

  #[test]
  fn a_message_in_flight_is_abandoned_once_when_observation_takes_over() {
    // The event the caller used to owe as an action. It fires at the FIRST run
    // skipped of a message whose `MessageStart` was already emitted saying
    // otherwise, once, and its `MessageEnd` still arrives at the boundary.
    let mut conn = server();
    let got = drain(&mut conn, &frame(Opcode::Binary, false, false, b"head"));
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Binary, false),
        Ev::Bin(b"head".to_vec())
      ],
      "the message begins under `handle` and its start says nothing about skipping"
    );

    let got = drain_observed(
      &mut conn,
      &frame(Opcode::Continuation, false, false, b"one"),
    );
    assert_eq!(got, [Ev::Abandoned], "the notice, and no chunk");
    let got = drain_observed(
      &mut conn,
      &frame(Opcode::Continuation, false, false, b"two"),
    );
    assert_eq!(
      got,
      [],
      "exactly once: the second observed run says nothing"
    );

    // The boundary still arrives, and through `handle` — which is where the
    // truncation happened: a folder that had not been told would seal here.
    let got = drain(&mut conn, &frame(Opcode::Continuation, true, false, b"end"));
    assert_eq!(
      got,
      [Ev::End],
      "the boundary, with no chunk and no second notice"
    );
    assert!(!conn.is_terminal());

    // And the next message is unaffected.
    let got = fold(drain(
      &mut conn,
      &frame(Opcode::Text, true, false, b"after"),
    ));
    assert_eq!(
      got,
      [
        Ev::Start(MessageKind::Text, false),
        Ev::Text("after".into()),
        Ev::End
      ]
    );
  }

  #[test]
  fn a_message_observed_from_its_start_is_never_abandoned() {
    // The other half of "exactly once": a message whose start already said
    // `skipped` gets no notice, because its start carried the same fact and
    // nothing was ever accumulated for it to drop.
    let mut conn = server();
    let mut bytes = frame(Opcode::Binary, false, false, b"one");
    bytes.extend(frame(Opcode::Continuation, false, false, b"two"));
    bytes.extend(frame(Opcode::Continuation, true, false, b"three"));
    let got = drain_observed(&mut conn, &bytes);
    assert_eq!(
      got,
      [Ev::SkippedStart(MessageKind::Binary, false), Ev::End],
      "a skipped start and its boundary, and no abandon notice between them"
    );
  }

  #[test]
  fn observed_payload_is_not_counted_against_the_message_cap() {
    // No size accounting on bytes this endpoint never looked at: a cap on
    // them would bound nothing, and tripping 1009 on a discarded message
    // would blame the peer for our own decision to stop reading.
    let config = ConnectionConfig::new().with_max_message_size(8);
    let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));
    let bytes = frame(Opcode::Binary, true, false, &[0xAB; 4096]);
    let got = drain_observed(&mut conn, &bytes);
    assert_eq!(got, [Ev::SkippedStart(MessageKind::Binary, false), Ev::End]);
    assert!(!conn.is_terminal(), "4 KiB observed under an 8-byte cap");
  }

  /// Exclusion (#14): `Connection::observe` skips UTF-8 validation on text
  /// payloads (RFC 6455 §8.1 applies only when interpreting bytes as UTF-8),
  /// while `Connection::handle` rejects the exact same bytes with 1007.
  #[test]
  fn observed_invalid_utf8_text_is_not_validated() {
    for bad in [&[0xFFu8, 0xFE, 0xC0, 0xAF][..], &[0xE2][..]] {
      let bytes = frame(Opcode::Text, true, false, bad);

      let mut observed = server();
      let got = drain_observed(&mut observed, &bytes);
      assert_eq!(
        got,
        [Ev::SkippedStart(MessageKind::Text, false), Ev::End],
        "observe skips UTF-8 validation for {bad:02x?}"
      );
      assert!(!observed.is_terminal());

      // Positive control: `handle` rejects the same frame with 1007.
      let mut handled = server();
      let got = drain(&mut handled, &bytes);
      assert_eq!(
        got,
        [Ev::Start(MessageKind::Text, false), Ev::Closed(1007, false)],
        "handle must still fail 1007 for {bad:02x?}"
      );
      assert!(handled.is_terminal());
    }
  }

  /// Non-exclusion boundary (#14): `Connection::observe` excludes
  /// `max_message_size` accounting on payload bytes, but header-level
  /// `max_frame_payload` is NOT excluded and still fails with 1009.
  #[test]
  fn observed_frame_still_enforces_max_frame_payload() {
    let config = ConnectionConfig::new()
      .with_max_frame_payload(8)
      .with_max_message_size(8);
    let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));
    let bytes = frame(Opcode::Binary, true, false, &[0xAB; 16]);
    let got = drain_observed(&mut conn, &bytes);
    assert_eq!(got, [Ev::Closed(1009, false)]);
    assert!(conn.is_terminal());
  }

  /// Exclusion (#14): `Events::fail` replaces a merely-queued close via
  /// `force_close`, EXCEPT once our own Close has already drained onto the
  /// wire (`close_sent == true`), where no second Close frame may be queued
  /// and any post-close owed pong is cleared.
  #[test]
  fn failing_after_close_already_sent_does_not_queue_second_close() {
    let mut conn = server();
    conn.close(CloseCode::Normal, "bye").unwrap();
    let mut out = [0u8; 32];
    let n = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("our close drains once");
    assert_eq!(out[0], 0x88);
    let _ = n;
    assert!(conn.close_sent());

    // A Ping after our Close drained still owes a Pong until a peer Close arrives.
    let ping = frame(Opcode::Ping, true, false, b"p");
    let got = drain(&mut conn, &ping);
    assert_eq!(got, [Ev::Ping(b"p".to_vec())]);

    // Now a protocol violation fails the connection: Terminal, unclean 1002,
    // cleared pong, and NO second Close frame queued.
    let bad = frame(Opcode::Reserved(0xB), true, false, b"");
    let got = drain(&mut conn, &bad);
    assert_eq!(got, [Ev::Closed(1002, false)]);
    assert!(conn.is_terminal());
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_none(),
      "neither a second Close nor a stale Pong may drain after close_sent failure"
    );
  }

  #[cfg(feature = "deflate")]
  mod deflate {
    use super::*;
    use crate::{connection::role::Server, negotiation::DeflateParams};
    use miniz_oxide::deflate::core::{
      CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output,
      create_comp_flags_from_zip_params,
    };

    /// A permessage-deflate reference COMPRESSOR mirroring real WebSocket peers
    /// (tungstenite, browsers): each message is emitted with a DEFLATE
    /// **sync flush** (`Z_SYNC_FLUSH`), which ends every message with the
    /// `00 00 FF FF` boundary; per RFC 7692 §7.2.1 the sender then strips that
    /// trailing boundary. The receiver re-appends it (§7.2.2) before inflating.
    /// One compressor instance models one peer with context takeover across
    /// messages; `reset` models `no_context_takeover`.
    struct RefCompressor {
      inner: CompressorOxide,
    }

    impl RefCompressor {
      fn new() -> Self {
        Self::with_level(6)
      }

      fn with_level(level: i32) -> Self {
        // Raw DEFLATE (window_bits is 0 so no zlib wrapper), default strategy.
        let flags = create_comp_flags_from_zip_params(level, 0, 0);
        Self {
          inner: CompressorOxide::new(flags),
        }
      }

      /// Reset the compressor context (no_context_takeover between messages).
      fn reset(&mut self) {
        self.inner.reset();
      }

      /// Compress one whole message, sync-flush, and strip the trailing
      /// `00 00 FF FF` — the bytes a real peer puts on the wire as the RSV1
      /// payload.
      fn compress(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 64);
        let (status, consumed) =
          compress_to_output(&mut self.inner, data, TDEFLFlush::Sync, |block| {
            out.extend_from_slice(block);
            true
          });
        assert_eq!((status, consumed), (TDEFLStatus::Okay, data.len()));
        assert!(out.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
        // Strip the trailing sync-flush boundary (RFC 7692 §7.2.1).
        out.truncate(out.len() - 4);
        out
      }
    }

    /// A server connection that negotiated permessage-deflate with `params`.
    fn deflate_server(params: DeflateParams) -> Connection<TestInstant, Server> {
      let negotiated = Negotiated::none().with_deflate(Some(params));
      Connection::new(
        &negotiated,
        ConnectionConfig::default(),
        Server::new(),
        TestInstant(0),
      )
    }

    /// A server connection with a custom config and negotiated deflate.
    fn deflate_server_cfg(
      params: DeflateParams,
      config: ConnectionConfig,
    ) -> Connection<TestInstant, Server> {
      let negotiated = Negotiated::none().with_deflate(Some(params));
      Connection::new(&negotiated, config, Server::new(), TestInstant(0))
    }

    /// The params a default offer/accept lands on (context takeover both ways,
    /// 15-bit windows) — exactly `DeflateParams::default`.
    fn default_params() -> DeflateParams {
      DeflateParams::default()
    }

    /// REWRITE of the cycle-1 4a `rsv1_passthrough_when_deflate_negotiated`
    /// test: RSV1 payloads are now INFLATED (RFC 7692 §7.2.2), not passed
    /// through as raw DEFLATE bytes. A compressed text frame decodes to the
    /// original text.
    #[test]
    fn rsv1_inflates_when_deflate_negotiated() {
      let mut peer = RefCompressor::new();
      let payload = peer.compress(b"Hello");
      let mut conn = deflate_server(default_params());
      let bytes = frame(Opcode::Text, true, true, &payload);
      let got = fold(drain(&mut conn, &bytes));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Text, true),
          Ev::Text("Hello".into()),
          Ev::End
        ]
      );

      // RSV1 on a continuation still fails (RSV1 is a per-message, first-frame
      // flag — §7.2.3.1).
      let mut conn = deflate_server(default_params());
      let mut bytes = frame(Opcode::Text, false, true, b"x");
      bytes.extend(frame(Opcode::Continuation, true, true, b"y"));
      let got = drain(&mut conn, &bytes);
      assert_eq!(got.last(), Some(&Ev::Closed(1002, false)));
    }

    #[test]
    fn binary_message_round_trips_through_reference_compressor() {
      let data: Vec<u8> = (0u8..200).collect();
      let mut peer = RefCompressor::new();
      let payload = peer.compress(&data);
      let mut conn = deflate_server(default_params());
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &payload),
      ));
      assert_eq!(
        got,
        [Ev::Start(MessageKind::Binary, true), Ev::Bin(data), Ev::End]
      );

      // Regression: the output buffer grows only by what the inflater
      // produced. A buffer sized ahead of each call by an inflate window
      // (`INFLATE_CHUNK`, 4 KiB) would hold at least a window after any run,
      // since the run's closing call, which produces nothing, would grow it
      // first and find that out afterwards.
      let capacity = conn.inflate_buf_capacity();
      assert!(
        (200..4 * 1024).contains(&capacity),
        "{capacity} bytes of capacity for 200 inflated"
      );
    }

    #[test]
    fn context_takeover_across_two_messages() {
      // One compressor (context takeover): the second message's stream
      // back-references the first's window. The decoder must keep its window
      // across messages to decode the second.
      let mut peer = RefCompressor::new();
      let m1 = b"the quick brown fox";
      let m2 = b"the quick brown fox jumps over"; // shares a long prefix
      let p1 = peer.compress(m1);
      let p2 = peer.compress(m2);

      let mut conn = deflate_server(default_params());
      let got1 = fold(drain(&mut conn, &frame(Opcode::Text, true, true, &p1)));
      assert_eq!(
        got1,
        [
          Ev::Start(MessageKind::Text, true),
          Ev::Text(String::from_utf8(m1.to_vec()).unwrap()),
          Ev::End
        ]
      );
      let got2 = fold(drain(&mut conn, &frame(Opcode::Text, true, true, &p2)));
      assert_eq!(
        got2,
        [
          Ev::Start(MessageKind::Text, true),
          Ev::Text(String::from_utf8(m2.to_vec()).unwrap()),
          Ev::End
        ]
      );
    }

    #[test]
    fn final_block_messages_decode_and_recover_across_messages() {
      // Regression: a peer may end a message with a FINAL
      // DEFLATE block instead of a sync flush. The message decodes — and
      // the ENDED inflater must not poison the next message under context
      // takeover: a final block terminated the stream, so the next message
      // starts a fresh one.
      let mut conn = deflate_server(default_params());
      let p1 = miniz_oxide::deflate::compress_to_vec(b"first", 6);
      let got1 = fold(drain(&mut conn, &frame(Opcode::Text, true, true, &p1)));
      assert_eq!(
        got1,
        [
          Ev::Start(MessageKind::Text, true),
          Ev::Text("first".into()),
          Ev::End
        ]
      );
      let p2 = miniz_oxide::deflate::compress_to_vec(b"second", 6);
      let got2 = fold(drain(&mut conn, &frame(Opcode::Text, true, true, &p2)));
      assert_eq!(
        got2,
        [
          Ev::Start(MessageKind::Text, true),
          Ev::Text("second".into()),
          Ev::End
        ]
      );
    }

    /// RFC 7692 §7.2.3.4's payload, verbatim: "Hello" in one fixed-Huffman
    /// block with BFINAL set (the first 7 octets), then one octet holding an
    /// empty stored block's header bits (BFINAL = 0, BTYPE = 00) and 5 padding
    /// bits. The receiver's `00 00 FF FF` completes that stored block.
    const RFC_FINAL_BLOCK_HELLO: [u8; 8] = [0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00];

    /// RFC 7692 §7.2.3.2's second "Hello" under context takeover, verbatim:
    /// the literal `H` and a match of length 4 at distance 5, which reaches
    /// back into the previous message's output, then a sync flush.
    const RFC_TAKEOVER_HELLO: [u8; 5] = [0xf2, 0x00, 0x11, 0x00, 0x00];

    /// RFC 7692 §7.2.3.1's "Hello", verbatim, which §7.2.3.2 also gives as the
    /// second message without context takeover: one fixed-Huffman block with
    /// BFINAL = 0, then a sync flush.
    const RFC_SYNC_HELLO: [u8; 7] = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];

    /// The events of one compressed text message that inflates to "Hello".
    fn hello_text() -> [Ev; 3] {
      [
        Ev::Start(MessageKind::Text, true),
        Ev::Text("Hello".into()),
        Ev::End,
      ]
    }

    /// Regression: RFC 7692 §7.2.3.4's own example decodes. Its payload is a
    /// final block and then one more octet, which the decoder has to read as
    /// the next block's header rather than refuse as bytes after the end of a
    /// stream (the 1007 this used to get).
    #[test]
    fn the_rfc_final_block_example_decodes() {
      let mut conn = deflate_server(default_params());
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Text, true, true, &RFC_FINAL_BLOCK_HELLO),
      ));
      assert_eq!(got, hello_text());
    }

    /// Under context takeover, the message after a final block is decoded
    /// with the window that block left. Every second payload is RFC 7692
    /// §7.2.3.2's takeover "Hello", whose match copies 4 bytes from 5 back,
    /// out of the message before it: a window emptied at the final block (what
    /// a fresh raw-DEFLATE stream would start with) decodes it as `H` and four
    /// zero bytes, with no error. Twice, so the decoder is re-armed after a
    /// final block more than once.
    #[test]
    fn a_final_block_keeps_the_window_under_context_takeover() {
      let mut conn = deflate_server(default_params());
      for payload in [
        &RFC_FINAL_BLOCK_HELLO[..],
        &RFC_TAKEOVER_HELLO[..],
        &RFC_FINAL_BLOCK_HELLO[..],
        &RFC_TAKEOVER_HELLO[..],
      ] {
        let got = fold(drain(&mut conn, &frame(Opcode::Text, true, true, payload)));
        assert_eq!(got, hello_text(), "{payload:02x?}");
      }
    }

    /// Without context takeover, a final-block message and the ones after it
    /// decode too: the window is emptied per message, so the second payload is
    /// the one RFC 7692 §7.2.3.2 gives for that case, the same bytes as a
    /// first message.
    #[test]
    fn a_final_block_message_without_context_takeover() {
      use crate::negotiation::{ServerDeflateConfig, accept_deflate_offer};
      let params = match accept_deflate_offer(
        [b"permessage-deflate; client_no_context_takeover".as_slice()],
        &ServerDeflateConfig::new(),
      ) {
        Some((params, _)) => params,
        None => panic!("offer must be accepted"),
      };
      assert!(params.client_no_context_takeover());

      let mut conn = deflate_server(params);
      for payload in [
        &RFC_FINAL_BLOCK_HELLO[..],
        &RFC_SYNC_HELLO[..],
        &RFC_FINAL_BLOCK_HELLO[..],
      ] {
        let got = fold(drain(&mut conn, &frame(Opcode::Text, true, true, payload)));
        assert_eq!(got, hello_text(), "{payload:02x?}");
      }
    }

    /// One octet after a final block, every value of it. RFC 7692 §7.2.1 makes
    /// it the next block's header, and with the receiver's tail after it the
    /// message ends between blocks only when that block is an empty stored
    /// one: the octet's BTYPE bits are 00, as the RFC's own `0x00` has them.
    /// Its BFINAL bit may be either, and its five padding bits are ignored, as
    /// DEFLATE ignores the bits that pad a stored block's header to the byte.
    /// Every other value is no block at all, or begins one the tail cannot
    /// finish, and fails the connection.
    #[test]
    fn one_octet_after_a_final_block_is_the_next_block_header() {
      let final_block = &RFC_FINAL_BLOCK_HELLO[..7];
      for octet in 0..=u8::MAX {
        let mut payload = final_block.to_vec();
        payload.push(octet);
        let mut conn = deflate_server(default_params());
        let got = fold(drain(
          &mut conn,
          &frame(Opcode::Binary, true, true, &payload),
        ));
        if octet & 0b110 == 0 {
          assert_eq!(
            got,
            [
              Ev::Start(MessageKind::Binary, true),
              Ev::Bin(b"Hello".to_vec()),
              Ev::End
            ],
            "{octet:#04x}"
          );
        } else {
          assert_eq!(
            got,
            [
              Ev::Start(MessageKind::Binary, true),
              Ev::Closed(1007, false)
            ],
            "{octet:#04x}"
          );
        }
      }
    }

    /// Bytes after a final block are decoded, never skipped, so garbage there
    /// still fails the connection, at the point where it stops being DEFLATE.
    /// Each payload is RFC 7692 §7.2.3.4's final block and something else,
    /// sent as a non-final frame and then an empty final frame, so the events
    /// show which of the two runs failed.
    #[test]
    fn trailing_bytes_after_a_final_block_fail_where_they_stop_being_deflate() {
      let final_block = &RFC_FINAL_BLOCK_HELLO[..7];
      let first_run_fails = [
        Ev::Start(MessageKind::Binary, true),
        Ev::Closed(1007, false),
      ];
      let message_end_fails = [
        Ev::Start(MessageKind::Binary, true),
        Ev::Bin(b"Hello".to_vec()),
        Ev::Closed(1007, false),
      ];
      for (after, expected) in [
        // BTYPE = 11 is no block at all. The decoder refuses it in the first
        // run, and that run yields nothing, its "Hello" included.
        (&[0x07_u8][..], &first_run_fails[..]),
        // The start of a fixed-Huffman block. The first run decodes it as far
        // as it goes; the tail ends that block and starts a stored one it
        // cannot finish, so the message does not end between blocks.
        (&[0x02][..], &message_end_fails[..]),
      ] {
        let mut payload = final_block.to_vec();
        payload.extend_from_slice(after);
        let mut wire = frame(Opcode::Binary, false, true, &payload);
        wire.extend(frame(Opcode::Continuation, true, false, &[]));
        let mut conn = deflate_server(default_params());
        let got = fold(drain(&mut conn, &wire));
        assert_eq!(got, expected, "{after:02x?}");
      }

      // Arbitrary garbage: a whole raw-DEFLATE stream that ends in a final
      // block, and then three bytes no conforming sender writes.
      let mut payload = miniz_oxide::deflate::compress_to_vec(b"hello", 6);
      payload.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
      let mut conn = deflate_server(default_params());
      let got = fold(drain(&mut conn, &frame(Opcode::Text, true, true, &payload)));
      assert_eq!(
        got,
        [Ev::Start(MessageKind::Text, true), Ev::Closed(1007, false)]
      );
    }

    /// Regression: a message whose payload ends exactly at the end of a block
    /// with BFINAL set, with no octet after it, is delivered intact, and
    /// nothing closes the connection. The payload is a raw-DEFLATE stream sent
    /// whole, so the tail is not appended to it; appended, it would be read
    /// as the start of a stored block that never ends, a 1007.
    ///
    /// It arrives every way a payload can: split into a first and a final
    /// frame at every offset (an empty frame at either end included, so the
    /// block ends in the final run or in an earlier one followed by an empty
    /// frame), with the wire cut at every byte, and as one frame alone. A
    /// takeover message follows it, and decodes only if the block left the
    /// decoder between blocks with its window kept.
    #[test]
    fn a_payload_ending_exactly_at_a_final_block_is_delivered_intact() {
      // RFC 7692 §7.2.3.4's final block, without the octet that follows it.
      let example = RFC_FINAL_BLOCK_HELLO;
      let payload = &example[..7];
      let hello = [
        Ev::Start(MessageKind::Binary, true),
        Ev::Bin(b"Hello".to_vec()),
        Ev::End,
      ];
      let mut expected = hello.to_vec();
      expected.extend_from_slice(&hello);
      for at in 0..=payload.len() {
        let (head, rest) = payload.split_at(at);
        let mut wire = frame(Opcode::Binary, false, true, head);
        wire.extend(frame(Opcode::Continuation, true, false, rest));
        wire.extend(frame(Opcode::Binary, true, true, &RFC_TAKEOVER_HELLO));
        for cut in 0..=wire.len() {
          let mut conn = deflate_server(default_params());
          let mut got = drain(&mut conn, &wire[..cut]);
          got.extend(drain(&mut conn, &wire[cut..]));
          let got = fold(got);
          assert!(
            !got
              .iter()
              .any(|event| matches!(event, Ev::Closed(..) | Ev::CloseRecv(..))),
            "no close and no 1007 (split at {at}, cut at {cut}): {got:?}"
          );
          assert_eq!(got, expected, "split at {at}, cut at {cut}");
          assert!(!conn.is_terminal(), "split at {at}, cut at {cut}");
        }
      }

      let mut conn = deflate_server(default_params());
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, payload),
      ));
      assert_eq!(got, hello, "one frame");
      assert!(!conn.is_terminal(), "one frame");
    }

    /// Regression: a payload of two whole raw-DEFLATE streams, each ending in
    /// a block with BFINAL set and nothing after the second, is delivered
    /// intact, and nothing closes the connection. The first stream's end
    /// re-arms the decoder for the second, and the second ends the payload
    /// exactly where a final block ends, so the tail is not appended. A
    /// sender that compresses each fragment as its own complete stream writes
    /// this shape. It arrives as one final frame, and as two frames with one
    /// stream in each.
    #[test]
    fn a_payload_of_two_whole_streams_is_delivered_intact() {
      let first = miniz_oxide::deflate::compress_to_vec(b"first", 6);
      let second = miniz_oxide::deflate::compress_to_vec(b"second", 6);
      let payload = [first.as_slice(), second.as_slice()].concat();

      let one_frame = frame(Opcode::Binary, true, true, &payload);
      let mut two_frames = frame(Opcode::Binary, false, true, &first);
      two_frames.extend(frame(Opcode::Continuation, true, false, &second));
      for (shape, wire) in [("one frame", one_frame), ("two frames", two_frames)] {
        let mut conn = deflate_server(default_params());
        let got = fold(drain(&mut conn, &wire));
        assert!(
          !got
            .iter()
            .any(|event| matches!(event, Ev::Closed(..) | Ev::CloseRecv(..))),
          "no close and no 1007 ({shape}): {got:?}"
        );
        assert_eq!(
          got,
          [
            Ev::Start(MessageKind::Binary, true),
            Ev::Bin(b"firstsecond".to_vec()),
            Ev::End
          ],
          "{shape}"
        );
        assert!(!conn.is_terminal(), "{shape}");
      }
    }

    /// The final-block messages decode the same however they arrive: the
    /// first payload is split into a first and a final frame at every offset
    /// (an empty frame at either end included), and the wire of it and a
    /// takeover message after it is cut at every byte.
    #[test]
    fn split_anywhere_over_final_block_messages() {
      let mut expected = hello_text().to_vec();
      expected.extend(hello_text());
      let payload = RFC_FINAL_BLOCK_HELLO;
      for at in 0..=payload.len() {
        let (head, rest) = payload.split_at(at);
        let mut wire = frame(Opcode::Text, false, true, head);
        wire.extend(frame(Opcode::Continuation, true, false, rest));
        wire.extend(frame(Opcode::Text, true, true, &RFC_TAKEOVER_HELLO));
        for cut in 0..=wire.len() {
          let mut conn = deflate_server(default_params());
          let mut got = drain(&mut conn, &wire[..cut]);
          got.extend(drain(&mut conn, &wire[cut..]));
          assert_eq!(
            fold(got),
            expected,
            "payload split at {at}, wire cut at {cut}"
          );
        }
      }
    }

    #[test]
    fn no_context_takeover_resets_between_messages() {
      use crate::negotiation::{ServerDeflateConfig, accept_deflate_offer};
      // Negotiate client_no_context_takeover: the inbound (client→server)
      // direction resets per message, so the peer compresses each message with
      // a fresh context and the decoder must reset to match.
      let params = match accept_deflate_offer(
        [b"permessage-deflate; client_no_context_takeover".as_slice()],
        &ServerDeflateConfig::new(),
      ) {
        Some((params, _)) => params,
        None => panic!("offer must be accepted"),
      };
      assert!(params.client_no_context_takeover());

      let mut peer = RefCompressor::new();
      let m1 = b"the quick brown fox";
      let m2 = b"the quick brown fox jumps over";
      let p1 = peer.compress(m1);
      peer.reset(); // peer resets its context per message
      let p2 = peer.compress(m2);

      let mut conn = deflate_server(params);
      let got1 = fold(drain(&mut conn, &frame(Opcode::Text, true, true, &p1)));
      assert_eq!(got1[1], Ev::Text(String::from_utf8(m1.to_vec()).unwrap()));
      let got2 = fold(drain(&mut conn, &frame(Opcode::Text, true, true, &p2)));
      assert_eq!(got2[1], Ev::Text(String::from_utf8(m2.to_vec()).unwrap()));
    }

    #[test]
    fn fragmented_compressed_message() {
      // RSV1 only on the FIRST frame; the compressed stream is split across a
      // text-start + continuation. The tail is appended only after the final
      // frame, internally.
      let data = b"aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeee";
      let mut peer = RefCompressor::new();
      let payload = peer.compress(data);
      let mid = payload.len() / 2;

      let mut conn = deflate_server(default_params());
      let mut bytes = frame(Opcode::Text, false, true, &payload[..mid]);
      bytes.extend(frame(Opcode::Continuation, true, false, &payload[mid..]));
      let got = fold(drain(&mut conn, &bytes));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Text, true),
          Ev::Text(String::from_utf8(data.to_vec()).unwrap()),
          Ev::End
        ]
      );
    }

    #[test]
    fn malformed_deflate_fails_1007() {
      // RSV1 set, but the payload is not a valid DEFLATE stream.
      let mut conn = deflate_server(default_params());
      let garbage = [0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
      let got = drain(&mut conn, &frame(Opcode::Binary, true, true, &garbage));
      assert_eq!(got.last(), Some(&Ev::Closed(1007, false)));
      assert_eq!(got.first(), Some(&Ev::Start(MessageKind::Binary, true)));
    }

    #[test]
    fn inflated_size_cap_fails_1009() {
      // A highly compressible "bomb": a few KiB compressed inflate to far more
      // than a tiny max_message_size, which must trip 1009 on inflated bytes.
      let bomb = vec![0u8; 64 * 1024];
      let mut peer = RefCompressor::new();
      let payload = peer.compress(&bomb);
      assert!(payload.len() < 1024, "bomb should compress small");

      let config = ConnectionConfig::new()
        .with_max_frame_payload(1 << 20)
        .with_max_message_size(1024);
      let mut conn = deflate_server_cfg(default_params(), config);
      let got = drain(&mut conn, &frame(Opcode::Binary, true, true, &payload));
      assert_eq!(got.last(), Some(&Ev::Closed(1009, false)));
    }

    #[test]
    fn split_anywhere_over_a_compressed_stream() {
      // Smoke version of the invariance property for a compressed message:
      // cut the wire at every byte boundary; the folded events must match.
      let mut peer = RefCompressor::new();
      let payload = peer.compress("héllo wörld 𐍈 deflate".as_bytes());
      let whole = frame(Opcode::Text, true, true, &payload);

      let mut reference = deflate_server(default_params());
      let expected = fold(drain(&mut reference, &whole));
      assert_eq!(expected.first(), Some(&Ev::Start(MessageKind::Text, true)));

      for cut in 0..=whole.len() {
        let mut conn = deflate_server(default_params());
        let mut got = drain(&mut conn, &whole[..cut]);
        got.extend(drain(&mut conn, &whole[cut..]));
        assert_eq!(fold(got), expected, "cut at {cut}");
      }
    }

    /// One compressed "bomb" message on the wire: `FRAGMENTS` frames, whose
    /// concatenated payload inflates to `BOMB_BYTES` of a repeated byte.
    /// Compressed by `peer`, so it continues that peer's DEFLATE stream.
    fn compressed_bomb(peer: &mut RefCompressor) -> Vec<u8> {
      let payload = peer.compress(&vec![b'A'; BOMB_BYTES]);
      let per_frame = payload.len().div_ceil(FRAGMENTS);
      let mut wire = Vec::new();
      let mut chunks = payload.chunks(per_frame).peekable();
      let mut first = true;
      while let Some(chunk) = chunks.next() {
        let fin = chunks.peek().is_none();
        let opcode = if first {
          Opcode::Binary
        } else {
          Opcode::Continuation
        };
        wire.extend(frame(opcode, fin, first, chunk));
        first = false;
      }
      wire
    }

    /// Hundreds of frames, each inflating to tens of KiB — the shape a peer
    /// that keeps sending after our Close can produce from one read chunk.
    #[cfg(not(miri))]
    const FRAGMENTS: usize = 256;
    #[cfg(not(miri))]
    const BOMB_BYTES: usize = 8 * 1024 * 1024;

    /// The same SHAPE at 1/512th the bytes, for the interpreter.
    ///
    /// Only one test builds a bomb under miri —
    /// `no_context_takeover_survives_an_observed_message`, whose subject is
    /// semantic (nothing is poisoned, the next message still arrives) and
    /// which those two assertions reach at any size. The one whose subject IS
    /// the magnitude is `#[cfg_attr(miri, ignore = ...)]` instead, because
    /// shrinking it would delete the thing it measures.
    ///
    /// 8 fragments still exercises the fragmented path (a first frame, a
    /// final frame and continuations between), and 16 KiB is four times
    /// `INFLATE_CHUNK` (4 KiB), so a bomb this size would still grow the
    /// output buffer several times over if it were HANDLED. That is what
    /// makes the two assertions — capacity and `inflated_ever` both unmoved —
    /// say something under the interpreter rather than pass vacuously.
    #[cfg(miri)]
    const FRAGMENTS: usize = 8;
    #[cfg(miri)]
    const BOMB_BYTES: usize = 16 * 1024;

    // MEASURED on CI at 1934.5 s inside the interpreter, against the 3600 s
    // per-test and 4000 s per-crate budgets `xtask miri-test` held then (2400 s
    // and 3200 s now) — this test and the one below it were 3859.8 s of the
    // crate's 3956.6 s and the wrapper killed the run. What it asserts is that
    // observation inflates NOTHING: the output buffer's capacity and
    // `inflated_ever` are unmoved across a bomb. Miri cannot make an allocation
    // bound wrong — it runs the same `Vec` growth the same way, only slower —
    // and the bound is the whole subject, so shrinking the bomb would delete
    // what is being measured rather than make it cheaper to measure.
    #[test]
    #[cfg_attr(
      miri,
      ignore = "an allocation bound over megabytes; miri cannot make it wrong"
    )]
    fn observation_skips_a_compressed_bomb_and_poisons_the_context() {
      // The finding this exists for: with `deflate`, discarding the EVENT is
      // one layer too late — the payload has already been inflated into the
      // decompressor's buffer, and one read of a fragmented bomb costs
      // megabytes of output for a message nobody will ever see.
      let mut peer = RefCompressor::new();
      let mut conn = deflate_server(default_params());

      // Baseline: one complete compressed message through `handle`, which is
      // what an ordinary receive costs.
      let baseline = peer.compress(b"the quick brown fox");
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &baseline),
      ));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(b"the quick brown fox".to_vec()),
          Ev::End
        ]
      );
      let capacity = conn.inflate_buf_capacity();
      let inflated = conn.inflated_ever();
      assert!(capacity > 0, "the baseline created the decompressor");

      // The bomb, observed. Boundaries and nothing else.
      let bomb = compressed_bomb(&mut peer);
      let got = fold(drain_observed(&mut conn, &bomb));
      assert_eq!(
        got,
        [Ev::SkippedStart(MessageKind::Binary, true), Ev::End],
        "no chunk is yielded for {FRAGMENTS} observed frames, and the start says so"
      );
      assert_eq!(
        conn.inflate_buf_capacity(),
        capacity,
        "the inflate buffer did not grow for a message nobody reads"
      );
      assert_eq!(
        conn.inflated_ever(),
        inflated,
        "and not one byte of the {BOMB_BYTES}-byte bomb was inflated"
      );
      assert!(!conn.is_terminal(), "skipping is not a failure");

      // Context takeover was in effect, so the window is now missing that
      // message: every later compressed message is skipped too, silently.
      assert!(conn.inflate_is_poisoned());
      let after = peer.compress(b"the quick brown fox jumps over");
      let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, &after)));
      assert_eq!(
        got,
        [Ev::SkippedStart(MessageKind::Binary, true), Ev::End],
        "a compressed message after the poison is skipped, not decoded — and its \
         MessageStart says `skipped`, so a folder discards it instead of sealing an \
         EMPTY message at the MessageEnd"
      );
      assert!(
        !conn.is_terminal(),
        "and it is not an error: the peer did not cause it"
      );
      assert_eq!(conn.inflated_ever(), inflated, "nothing more was inflated");

      // Uncompressed messages are unaffected by the poison.
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Text, true, false, b"plain"),
      ));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Text, false),
          Ev::Text("plain".into()),
          Ev::End
        ]
      );
    }

    #[test]
    fn no_context_takeover_survives_an_observed_message() {
      // The other half of the ruling: with `no_context_takeover` on the
      // inbound direction each message is its own DEFLATE stream, so skipping
      // one costs the next nothing and there is nothing to poison.
      use crate::negotiation::{ServerDeflateConfig, accept_deflate_offer};
      let params = match accept_deflate_offer(
        [b"permessage-deflate; client_no_context_takeover".as_slice()],
        &ServerDeflateConfig::new(),
      ) {
        Some((params, _)) => params,
        None => panic!("offer must be accepted"),
      };
      assert!(params.client_no_context_takeover());

      let mut peer = RefCompressor::new();
      let mut conn = deflate_server(params);
      let baseline = peer.compress(b"the quick brown fox");
      peer.reset();
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &baseline),
      ));
      assert_eq!(got[1], Ev::Bin(b"the quick brown fox".to_vec()));
      let capacity = conn.inflate_buf_capacity();
      let inflated = conn.inflated_ever();

      let bomb = compressed_bomb(&mut peer);
      peer.reset();
      let got = fold(drain_observed(&mut conn, &bomb));
      assert_eq!(got, [Ev::SkippedStart(MessageKind::Binary, true), Ev::End]);
      assert_eq!(conn.inflate_buf_capacity(), capacity);
      assert_eq!(conn.inflated_ever(), inflated);
      assert!(
        !conn.inflate_is_poisoned(),
        "each message resets the stream, so nothing was lost"
      );

      let after = peer.compress(b"delivered after the skipped one");
      let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, &after)));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(b"delivered after the skipped one".to_vec()),
          Ev::End
        ],
        "the message after an observed one is still delivered"
      );
    }

    #[test]
    fn a_compressed_message_half_observed_is_skipped_to_its_end() {
      // The per-message rule under `deflate`: a message the inflater stopped
      // following cannot be resumed from the middle of its stream. `handle`
      // finishes swallowing it, with no chunk and no 1007.
      let mut peer = RefCompressor::new();
      let mut conn = deflate_server(default_params());
      let payload = peer.compress(b"aaaaaaaaaabbbbbbbbbbcccccccccc");
      let mid = payload.len() / 2;

      let got = drain(
        &mut conn,
        &frame(Opcode::Binary, false, true, &payload[..mid]),
      );
      assert!(
        matches!(got.first(), Some(Ev::Start(MessageKind::Binary, true))),
        "{got:?}"
      );
      let observed = drain_observed(&mut conn, &frame(Opcode::Continuation, false, false, &[]));
      assert_eq!(
        observed,
        [Ev::Abandoned],
        "even an empty observed run of a message in flight yields the notice — \
         what it abandons is the message, not the bytes"
      );
      assert!(conn.inflate_is_poisoned());
      let got = drain(
        &mut conn,
        &frame(Opcode::Continuation, true, false, &payload[mid..]),
      );
      assert_eq!(got, [Ev::End], "the rest is skipped, not inflated");
      assert!(!conn.is_terminal());
    }

    #[test]
    fn empty_compressed_message_yields_empty() {
      // An empty payload, compressed, must inflate to nothing: Start then End
      // with no chunk.
      let mut peer = RefCompressor::new();
      let payload = peer.compress(b"");
      let mut conn = deflate_server(default_params());
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &payload),
      ));
      assert_eq!(got, [Ev::Start(MessageKind::Binary, true), Ev::End]);
    }

    /// Inflated output that leaves miniz's 32 KiB inflate ring 8 bytes short
    /// of its end. The streaming inflater decodes into that ring and returns
    /// when it reaches the end, so the next message's output wraps after 8
    /// bytes.
    const RING_FILL: u16 = 32_760;

    /// A compressed message that inflates to `RING_FILL` bytes of `b'B'`, as a
    /// peer's sync flush leaves it on the wire: one stored block, then the
    /// empty stored block the flush appends, whose `00 00 FF FF` the sender
    /// strips (RFC 7692 §7.2.1). The next message starts on a byte boundary
    /// with nothing pending.
    fn ring_filler() -> Vec<u8> {
      // BFINAL = 0 and BTYPE = 00 (stored) in the low 3 bits, then padding.
      let mut payload: Vec<u8> = vec![0x00];
      payload.extend_from_slice(&RING_FILL.to_le_bytes());
      payload.extend_from_slice(&(!RING_FILL).to_le_bytes());
      payload.resize(payload.len() + usize::from(RING_FILL), b'B');
      // The flush's empty stored block: its 3 header bits and the padding.
      payload.push(0x00);
      payload
    }

    /// One fixed-Huffman block (RFC 1951 §3.2.6) of exactly 32 bits that
    /// inflates to 20 × `b'A'`: the literal, then a match of length 19 at
    /// distance 1. In stream order, each byte filled from its low bit, with
    /// Huffman codes high bit first and the other fields low bit first:
    ///
    /// ```text
    /// bit  0      BFINAL        the argument
    /// bits 1-2    BTYPE         01, fixed Huffman
    /// bits 3-10   literal 65    0111 0001
    /// bits 11-17  length 269    000 1101 (lengths 19 to 22)
    /// bits 18-19  extra bits    00, so length 19
    /// bits 20-24  distance 0    0 0000 (distance 1)
    /// bits 25-31  256           000 0000 (end of block)
    /// ```
    ///
    /// So the bytes are `0x72 | bfinal`, `0xC4`, `0x02` and `0x00`. After
    /// `ring_filler`, the literal and the first 7 bytes of the match reach the
    /// ring's end. The call that reads the block returns there with the other
    /// 12 bytes owed and only the 7 end-of-block bits unread, which is less
    /// than a byte, so it counts all 4 input bytes as consumed.
    fn block_of_twenty_a(bfinal: bool) -> [u8; 4] {
      [0x72 | u8::from(bfinal), 0xC4, 0x02, 0x00]
    }

    /// An independent miniz inflater in the state the connection's is in after
    /// `ring_filler`: all of it inflated, the sync tail consumed, nothing
    /// owed, and the next output byte at ring offset `RING_FILL`.
    fn reference_after_ring_filler() -> Box<miniz_oxide::inflate::stream::InflateState> {
      use miniz_oxide::{
        DataFormat, MZFlush, MZStatus,
        inflate::stream::{InflateState, inflate},
      };

      let mut reference = InflateState::new_boxed(DataFormat::Raw);
      let mut input = ring_filler();
      input.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
      let mut out = vec![0u8; usize::from(RING_FILL)];
      let result = inflate(&mut reference, &input, &mut out, MZFlush::None);
      assert_eq!(
        (result.status, result.bytes_consumed, result.bytes_written),
        (Ok(MZStatus::Ok), input.len(), usize::from(RING_FILL)),
        "the reference inflates the filler whole"
      );
      reference
    }

    /// Regression: a message whose final block (BFINAL = 1) crosses the end of
    /// the inflate ring decodes whole, and is not failed with 1007.
    ///
    /// miniz inflates into a 32 KiB ring and returns when it reaches the end.
    /// After `ring_filler`, the block's 19-byte match reaches it 7 bytes in, so
    /// the call that consumes the block's last byte writes 8 bytes and returns
    /// `Ok` with 12 still owed. Treating that partial window as all the output
    /// the input determines (`feed` returning once the cursor is empty and a
    /// call wrote less than `INFLATE_CHUNK`) reds this test: `run` then feeds
    /// the sync tail, the decoder writes the 12 bytes and ends the stream
    /// without consuming the tail, and the unconsumed tail fails the
    /// connection with 1007.
    ///
    /// The connection does not expose its inner calls, so the premise is
    /// asserted on an independent miniz inflater fed the same input; the
    /// outcome goes through `Connection::handle`.
    #[test]
    fn a_final_block_across_the_ring_end_is_not_a_1007() {
      use miniz_oxide::{
        MZFlush, MZStatus,
        inflate::{TINFLStatus, stream::inflate},
      };

      let mut conn = deflate_server(default_params());
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &ring_filler()),
      ));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(vec![b'B'; usize::from(RING_FILL)]),
          Ev::End
        ]
      );

      let block = block_of_twenty_a(true);
      let mut reference = reference_after_ring_filler();
      // The window the inflater steps through, `INFLATE_CHUNK`.
      let mut window = [0u8; 4 * 1024];
      let first = inflate(&mut reference, &block, &mut window, MZFlush::None);
      assert_eq!(
        (first.status, first.bytes_consumed, first.bytes_written),
        (Ok(MZStatus::Ok), block.len(), 8),
        "premise: the first call stops at the ring's end with its input consumed"
      );
      assert_eq!(
        reference.last_status(),
        TINFLStatus::HasMoreOutput,
        "premise: with output still owed"
      );

      let got = drain(&mut conn, &frame(Opcode::Binary, true, true, &block));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(vec![b'A'; 20]),
          Ev::End
        ],
        "the whole message, and no 1007"
      );
    }

    /// Regression: a run that ends where the inflate ring wraps yields all the
    /// output its input determines, in that run.
    ///
    /// The symbols of `a_final_block_across_the_ring_end_is_not_a_1007` with
    /// BFINAL = 0, closed by a sync flush, and sent as a 4-byte non-final frame
    /// and then a 1-byte final frame that holds the flush's empty stored block
    /// header. Run 1's first call writes 8 bytes with 12 owed; a second call,
    /// with no input, writes the 12 and returns `Err(MZError::Buf)`, because
    /// the block has ended and no input is left for the next block header.
    /// Two rules red this test: `feed` returning after the first call because
    /// the cursor is empty and the call wrote less than `INFLATE_CHUNK`, which
    /// moves the 12 bytes into run 2; and dropping the output of a call that
    /// returned `Err(MZError::Buf)`, which loses them.
    #[test]
    fn a_run_ending_at_the_ring_end_yields_all_its_output() {
      use miniz_oxide::{MZError, MZFlush, MZStatus, inflate::stream::inflate};

      let mut conn = deflate_server(default_params());
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &ring_filler()),
      ));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(vec![b'B'; usize::from(RING_FILL)]),
          Ev::End
        ]
      );

      let block = block_of_twenty_a(false);
      let mut reference = reference_after_ring_filler();
      // The window the inflater steps through, `INFLATE_CHUNK`.
      let mut window = [0u8; 4 * 1024];
      let first = inflate(&mut reference, &block, &mut window, MZFlush::None);
      assert_eq!(
        (first.status, first.bytes_consumed, first.bytes_written),
        (Ok(MZStatus::Ok), block.len(), 8),
        "premise: the first call stops at the ring's end with its input consumed"
      );
      let second = inflate(&mut reference, &[], &mut window, MZFlush::None);
      assert_eq!(
        (second.status, second.bytes_consumed, second.bytes_written),
        (Err(MZError::Buf), 0, 12),
        "premise: the call that finds no input left still carries the 12 owed bytes"
      );

      let run1 = drain(&mut conn, &frame(Opcode::Binary, false, true, &block));
      assert_eq!(
        run1,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(vec![b'A'; 20])
        ],
        "run 1 yields all 20 bytes its input determines"
      );
      // The flush's empty stored block: BFINAL = 0, BTYPE = 00, then padding.
      let run2 = drain(
        &mut conn,
        &frame(Opcode::Continuation, true, false, &[0x00]),
      );
      let mut message = run1;
      message.extend(run2);
      assert_eq!(
        fold(message),
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(vec![b'A'; 20]),
          Ev::End
        ],
        "the message is 20 × b'A'"
      );
    }

    /// Non-periodic history pattern `H[i]` used by the window-boundary and
    /// wrap vectors: `(7 * i + (i >> 8)) mod 256`.
    fn h_bytes(len: usize) -> Vec<u8> {
      let mut out = vec![0u8; len];
      for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((7 * i + (i >> 8)) & 0xFF) as u8;
      }
      out
    }

    /// Encodes `data` (`len <= u16::MAX`) as a stored-block WebSocket DEFLATE
    /// payload: a non-final stored block (`0x00`, `LEN`, `NLEN`, `data`)
    /// followed by the trailing empty stored block's header octet (`0x00`)
    /// with its `00 00 FF FF` tail stripped (RFC 7692 §7.2.1).
    fn stored_message(data: &[u8]) -> Vec<u8> {
      let len = u16::try_from(data.len()).expect("stored block fits in u16");
      let mut out = Vec::with_capacity(data.len() + 6);
      out.push(0x00);
      out.extend_from_slice(&len.to_le_bytes());
      out.extend_from_slice(&(!len).to_le_bytes());
      out.extend_from_slice(data);
      out.push(0x00);
      out
    }

    /// Negotiates `permessage-deflate; client_no_context_takeover` for an
    /// inbound-resetting server connection.
    fn client_no_takeover_params() -> DeflateParams {
      use crate::negotiation::{ServerDeflateConfig, accept_deflate_offer};

      let (params, _) = accept_deflate_offer(
        [b"permessage-deflate; client_no_context_takeover".as_slice()],
        &ServerDeflateConfig::new(),
      )
      .expect("offer must be accepted");
      assert!(params.client_no_context_takeover());
      params
    }

    /// Drives `miniz_oxide`'s stream-API `inflate` (re-arming on `StreamEnd`)
    /// over `payload` plus the `00 00 FF FF` sync tail, asserting that the
    /// stream API decodes all of it with no error. Used as the premise check
    /// for the 1007 regressions.
    fn stream_api_decodes_message(
      reference: &mut miniz_oxide::inflate::stream::InflateState,
      payload: &[u8],
    ) -> Vec<u8> {
      use miniz_oxide::{MZError, MZFlush, MZStatus, inflate::stream::inflate};

      let mut input = Vec::with_capacity(payload.len() + 4);
      input.extend_from_slice(payload);
      input.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
      let mut cursor = input.as_slice();
      let mut scratch = [0u8; 4 * 1024];
      let mut out = Vec::new();
      loop {
        let result = inflate(reference, cursor, &mut scratch, MZFlush::None);
        out.extend_from_slice(&scratch[..result.bytes_written]);
        cursor = &cursor[result.bytes_consumed..];
        let progressed = result.bytes_written > 0 || result.bytes_consumed > 0;
        match result.status {
          Ok(MZStatus::StreamEnd) => reference.decompressor().init(),
          Ok(MZStatus::Ok) if progressed => {}
          Ok(MZStatus::Ok) | Err(MZError::Buf) => {
            assert!(
              cursor.is_empty(),
              "reference inflater left bytes unconsumed"
            );
            return out;
          }
          other => panic!("reference inflater failed unexpectedly: {other:?}"),
        }
      }
    }

    /// Test 1: after an empty final block (`03 00`), a block that copies 3
    /// bytes at distance 1 with zero history (`02 02 00 00`) must close with
    /// 1007 (RFC 1951 §3.2.3) instead of reading zeros out of the window.
    #[test]
    fn back_reference_past_history_after_a_final_block_closes_1007() {
      use miniz_oxide::{DataFormat, inflate::stream::InflateState};

      let bad = [0x03u8, 0x00, 0x02, 0x02, 0x00, 0x00];
      let mut reference = InflateState::new_boxed(DataFormat::Raw);
      assert_eq!(stream_api_decodes_message(&mut reference, &bad), [0u8; 3]);

      let mut conn = deflate_server(default_params());
      let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, &bad)));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Closed(1007, false)
        ]
      );

      // Positive twin: one literal `A` precedes the length-3 distance-1 match.
      let twin = [0x03u8, 0x00, 0x72, 0x04, 0x02, 0x00, 0x00];
      let mut conn = deflate_server(default_params());
      let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, &twin)));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(b"AAAA".to_vec()),
          Ev::End
        ]
      );
    }

    /// Test 2a: at the start of a fresh connection's window, a distance-1
    /// match with zero history (`02 02 00 00`) must close with 1007 (RFC 1951
    /// §3.2.3).
    #[test]
    fn back_reference_at_window_start_closes_1007() {
      use miniz_oxide::{DataFormat, inflate::stream::InflateState};

      let bad = [0x02u8, 0x02, 0x00, 0x00];
      let mut reference = InflateState::new_boxed(DataFormat::Raw);
      assert_eq!(stream_api_decodes_message(&mut reference, &bad), [0u8; 3]);

      let mut conn = deflate_server(default_params());
      let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, &bad)));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Closed(1007, false)
        ]
      );

      // Positive twin: one literal `A` precedes the distance-1 match.
      let twin = [0x72u8, 0x04, 0x02, 0x00, 0x00];
      let mut conn = deflate_server(default_params());
      let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, &twin)));
      assert_eq!(
        got,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(b"AAAA".to_vec()),
          Ev::End
        ]
      );
    }

    /// Test 2b: under `no_context_takeover`, a second message that
    /// back-references the first message's output closes with 1007 instead of
    /// decoding zero bytes.
    #[test]
    fn no_context_takeover_rejects_back_reference_into_previous_message() {
      use miniz_oxide::{DataFormat, inflate::stream::InflateState};

      let mut reference = InflateState::new_boxed(DataFormat::Raw);
      assert_eq!(
        stream_api_decodes_message(&mut reference, &RFC_SYNC_HELLO),
        b"Hello"
      );
      reference.reset(DataFormat::Raw);
      assert_eq!(
        stream_api_decodes_message(&mut reference, &RFC_TAKEOVER_HELLO),
        [b'H', 0, 0, 0, 0]
      );

      let hello_bin = [
        Ev::Start(MessageKind::Binary, true),
        Ev::Bin(b"Hello".to_vec()),
        Ev::End,
      ];
      let params = client_no_takeover_params();
      let mut conn = deflate_server(params);
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &RFC_SYNC_HELLO),
      ));
      assert_eq!(first, hello_bin);
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &RFC_TAKEOVER_HELLO),
      ));
      assert_eq!(
        second,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Closed(1007, false)
        ]
      );

      // Positive twin: the self-contained second message under the same
      // `client_no_context_takeover` negotiation decodes cleanly (and test 3a
      // below checks the same `RFC_TAKEOVER_HELLO` bytes with takeover kept).
      let mut conn = deflate_server(params);
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &RFC_SYNC_HELLO),
      ));
      assert_eq!(first, hello_bin);
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &RFC_SYNC_HELLO),
      ));
      assert_eq!(second, hello_bin);
    }

    /// Test 2c: after the window has wrapped (`full` set by a 40 000-byte
    /// stored message), `reset` under `client_no_context_takeover` returns the
    /// window to non-wrapping empty state (`pos` at zero, `!full`) without
    /// needing to zero it, rejecting a distance-5 back-reference with 1007.
    #[test]
    fn no_context_takeover_reset_after_a_full_window_rejects_back_reference() {
      use miniz_oxide::{DataFormat, inflate::stream::InflateState};

      let plain = h_bytes(40_000);
      let stored = stored_message(&plain);
      assert_eq!(&stored[..5], &[0x00, 0x40, 0x9c, 0xbf, 0x63]);

      let mut reference = InflateState::new_boxed(DataFormat::Raw);
      assert_eq!(stream_api_decodes_message(&mut reference, &stored), plain);
      reference.reset(DataFormat::Raw);
      assert_eq!(
        stream_api_decodes_message(&mut reference, &RFC_TAKEOVER_HELLO),
        [b'H', 0, 0, 0, 0]
      );

      let params = client_no_takeover_params();
      let mut conn = deflate_server(params);
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &stored),
      ));
      assert_eq!(
        first,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(plain.clone()),
          Ev::End
        ]
      );
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &RFC_TAKEOVER_HELLO),
      ));
      assert_eq!(
        second,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Closed(1007, false)
        ]
      );

      // Positive twin: second run with `RFC_SYNC_HELLO` after the 40 000-byte
      // reset decodes to `Hello`.
      let mut conn = deflate_server(params);
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &stored),
      ));
      assert_eq!(
        first,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(plain),
          Ev::End
        ]
      );
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &RFC_SYNC_HELLO),
      ));
      assert_eq!(
        second,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(b"Hello".to_vec()),
          Ev::End
        ]
      );
    }

    /// Test 3a: under context takeover, Binary history is preserved across
    /// messages both for an ordinary sync-flushed first message and across a
    /// final block inside the first message.
    #[test]
    fn binary_history_is_kept_under_takeover_including_across_a_final_block() {
      let hello_bin = [
        Ev::Start(MessageKind::Binary, true),
        Ev::Bin(b"Hello".to_vec()),
        Ev::End,
      ];

      for first_payload in [&RFC_SYNC_HELLO[..], &RFC_FINAL_BLOCK_HELLO[..]] {
        let mut conn = deflate_server(default_params());
        let first = fold(drain(
          &mut conn,
          &frame(Opcode::Binary, true, true, first_payload),
        ));
        assert_eq!(first, hello_bin);
        let second = fold(drain(
          &mut conn,
          &frame(Opcode::Binary, true, true, &RFC_TAKEOVER_HELLO),
        ));
        assert_eq!(second, hello_bin);
      }
    }

    /// Test 3b: once 32 768 bytes of history exist (`window` has filled and
    /// wrapped to wrapping mode), a match at the maximum DEFLATE distance
    /// 32 768 (`02 de ff 0f 00`) decodes the first three bytes `H[0..3]`.
    #[test]
    fn distance_32768_decodes_once_32768_bytes_of_history_exist() {
      let plain = h_bytes(32_768);
      let first_payload = stored_message(&plain);
      assert_eq!(&first_payload[..5], &[0x00, 0x00, 0x80, 0xff, 0x7f]);

      let mut conn = deflate_server(default_params());
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &first_payload),
      ));
      assert_eq!(
        first,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(plain),
          Ev::End
        ]
      );

      let match_32768 = [0x02u8, 0xde, 0xff, 0x0f, 0x00];
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &match_32768),
      ));
      assert_eq!(
        second,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(vec![0x00, 0x07, 0x0e]),
          Ev::End
        ]
      );
    }

    /// Test 4: with 32 767 bytes of history (one byte short of a full 32 KiB
    /// window, so still non-wrapping), distance 32 768 (`02 de ff 0f 00`) is
    /// past the start of output and closes with 1007 (RFC 1951 §3.2.3).
    #[test]
    fn distance_32768_with_32767_bytes_of_history_closes_1007() {
      use miniz_oxide::{DataFormat, inflate::stream::InflateState};

      let plain_32767 = h_bytes(32_767);
      let stored_32767 = stored_message(&plain_32767);
      assert_eq!(&stored_32767[..5], &[0x00, 0xff, 0x7f, 0x00, 0x80]);
      let match_32768 = [0x02u8, 0xde, 0xff, 0x0f, 0x00];

      let mut reference = InflateState::new_boxed(DataFormat::Raw);
      assert_eq!(
        stream_api_decodes_message(&mut reference, &stored_32767),
        plain_32767
      );
      assert_eq!(
        stream_api_decodes_message(&mut reference, &match_32768),
        [0x00, 0x00, 0x07]
      );

      let mut conn = deflate_server(default_params());
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &stored_32767),
      ));
      assert_eq!(
        first,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(plain_32767),
          Ev::End
        ]
      );
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &match_32768),
      ));
      assert_eq!(
        second,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Closed(1007, false)
        ]
      );

      // Positive twin: one more byte of history (32 768 bytes) makes the same
      // distance-32768 block valid.
      let plain_32768 = h_bytes(32_768);
      let stored_32768 = stored_message(&plain_32768);
      let mut conn = deflate_server(default_params());
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &stored_32768),
      ));
      assert_eq!(
        first,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(plain_32768),
          Ev::End
        ]
      );
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &match_32768),
      ));
      assert_eq!(
        second,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(vec![0x00, 0x07, 0x0e]),
          Ev::End
        ]
      );
    }

    /// Test 5a: a 19-byte match at distance 1000 (`c2 92 cf 01 00`) starting 8
    /// bytes before the first wrap (`stored H[0..32760]`) crosses the
    /// non-wrapping-to-wrapping transition mid-match and decodes all 19
    /// non-uniform bytes `H[31760..31779]`.
    #[test]
    fn a_match_split_by_the_first_window_wrap_decodes() {
      let plain = h_bytes(32_760);
      let first_payload = stored_message(&plain);

      let mut conn = deflate_server(default_params());
      let first = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &first_payload),
      ));
      assert_eq!(
        first,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(plain),
          Ev::End
        ]
      );

      let split_match = [0xc2u8, 0x92, 0xcf, 0x01, 0x00];
      let expected = vec![
        0xec, 0xf3, 0xfa, 0x01, 0x08, 0x0f, 0x16, 0x1d, 0x24, 0x2b, 0x32, 0x39, 0x40, 0x47, 0x4e,
        0x55, 0x5c, 0x63, 0x6a,
      ];
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &split_match),
      ));
      assert_eq!(
        second,
        [
          Ev::Start(MessageKind::Binary, true),
          Ev::Bin(expected),
          Ev::End
        ]
      );
    }

    /// Test 5b: messages of 32 767, 32 768, 32 769 and 100 000 bytes of `H`
    /// compressed at levels 0, 1, 6 and 9 over one connection per level under
    /// context takeover all round-trip to their exact plaintext. Level 0
    /// exercises stored blocks across the wrap.
    #[test]
    #[cfg_attr(
      miri,
      ignore = "compressor-driven volume across 32 KiB wraps; hand-built wrap vectors run under miri"
    )]
    fn window_wrap_at_volume_across_sizes_and_levels() {
      let h = h_bytes(100_000);
      for level in [0, 1, 6, 9] {
        let mut peer = RefCompressor::with_level(level);
        let mut conn = deflate_server(default_params());
        for size in [32_767, 32_768, 32_769, 100_000] {
          let plain = &h[..size];
          let payload = peer.compress(plain);
          let got = fold(drain(
            &mut conn,
            &frame(Opcode::Binary, true, true, &payload),
          ));
          assert_eq!(
            got,
            [
              Ev::Start(MessageKind::Binary, true),
              Ev::Bin(plain.to_vec()),
              Ev::End
            ],
            "level {level}, size {size}"
          );
        }
      }
    }

    /// Test 6: a payload that ends right after a 4-byte stored block's `LEN`
    /// and `NLEN` (`04 00 fb ff`) — whether preceded by a final block or a
    /// non-final block — cannot consume the receiver's `00 00 FF FF` sync tail
    /// as application data, and closes with 1007.
    #[test]
    fn sync_tail_cannot_be_delivered_as_stored_block_data() {
      use miniz_oxide::{DataFormat, inflate::stream::InflateState};

      let bad_final = [
        0xf3u8, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00, 0x04, 0x00, 0xfb, 0xff,
      ];
      let bad_non_final = [
        0xf2u8, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x04, 0x00, 0xfb, 0xff,
      ];
      let twin_final = [
        0xf3u8, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00, 0x04, 0x00, 0xfb, 0xff, 0x00, 0x00, 0xff,
        0xff, 0x00,
      ];
      let twin_non_final = [
        0xf2u8, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x04, 0x00, 0xfb, 0xff, 0x00, 0x00, 0xff, 0xff,
        0x00,
      ];

      for (bad, twin) in [
        (&bad_final[..], &twin_final[..]),
        (&bad_non_final[..], &twin_non_final[..]),
      ] {
        let mut reference = InflateState::new_boxed(DataFormat::Raw);
        assert_eq!(
          stream_api_decodes_message(&mut reference, bad),
          b"Hello\x00\x00\xff\xff"
        );

        let mut conn = deflate_server(default_params());
        let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, bad)));
        assert_eq!(
          got,
          [
            Ev::Start(MessageKind::Binary, true),
            Ev::Closed(1007, false)
          ],
          "{bad:02x?}"
        );

        // Positive twin: when those four payload bytes are actually present on
        // the wire followed by the empty sync-flush header octet, the message
        // decodes.
        let mut conn = deflate_server(default_params());
        let got = fold(drain(&mut conn, &frame(Opcode::Binary, true, true, twin)));
        assert_eq!(
          got,
          [
            Ev::Start(MessageKind::Binary, true),
            Ev::Bin(b"Hello\x00\x00\xff\xff".to_vec()),
            Ev::End
          ],
          "{twin:02x?}"
        );
      }
    }

    /// Test 7: a final empty stored block (`BFINAL` set, `BTYPE` stored) whose
    /// `LEN` and `NLEN` come from the receiver's `00 00 FF FF` sync tail
    /// finishes with `TINFLStatus::Done` and is accepted, both alone (`01`)
    /// and after a non-final block (`f2 48 cd c9 c9 07 04`) followed by a
    /// takeover message.
    #[test]
    fn final_empty_stored_block_completed_by_sync_tail_decodes() {
      let mut conn = deflate_server(default_params());
      let got = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &[0x01]),
      ));
      assert_eq!(got, [Ev::Start(MessageKind::Binary, true), Ev::End]);
      assert!(!conn.is_terminal());

      let hello_bin = [
        Ev::Start(MessageKind::Binary, true),
        Ev::Bin(b"Hello".to_vec()),
        Ev::End,
      ];
      let mut conn = deflate_server(default_params());
      let first = fold(drain(
        &mut conn,
        &frame(
          Opcode::Binary,
          true,
          true,
          &[0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x04],
        ),
      ));
      assert_eq!(first, hello_bin);
      let second = fold(drain(
        &mut conn,
        &frame(Opcode::Binary, true, true, &RFC_TAKEOVER_HELLO),
      ));
      assert_eq!(second, hello_bin);
      assert!(!conn.is_terminal());
    }

    /// Builds the 214-octet RFC 7692 fixed-block payload used by the
    /// `run`-after-`TooLarge` regression: one literal `A` followed by 130
    /// matches of length 258 at distance 1 (33 541 bytes total) and a trailing
    /// empty non-final stored-block header. At byte 32 768 (`WINDOW`), miniz
    /// pauses mid-match inside `WriteLenBytesToEnd` with 257 bytes still owed.
    fn fixed_block_33541_a() -> Vec<u8> {
      struct BitWriter {
        out: Vec<u8>,
        acc: u32,
        bits: u8,
      }

      impl BitWriter {
        fn new() -> Self {
          Self {
            out: Vec::with_capacity(214),
            acc: 0,
            bits: 0,
          }
        }

        fn push_bits(&mut self, value: u32, count: u8) {
          let mask = (1u32 << count) - 1;
          self.acc |= (value & mask) << self.bits;
          self.bits += count;
          while self.bits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.bits -= 8;
          }
        }

        fn push_huff(&mut self, code: u32, count: u8) {
          for shift in (0..count).rev() {
            self.push_bits((code >> shift) & 1, 1);
          }
        }

        fn push_litlen(&mut self, symbol: u16) {
          match symbol {
            0..=143 => self.push_huff(0x30 + u32::from(symbol), 8),
            144..=255 => self.push_huff(0x190 + u32::from(symbol - 144), 9),
            256..=279 => self.push_huff(u32::from(symbol - 256), 7),
            280..=287 => self.push_huff(0xC0 + u32::from(symbol - 280), 8),
            _ => unreachable!("valid fixed-Huffman litlen symbol"),
          }
        }

        fn align(&mut self) {
          if self.bits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc = 0;
            self.bits = 0;
          }
        }
      }

      let mut w = BitWriter::new();
      // BFINAL = 0, BTYPE = 01 (fixed Huffman), then literal 'A'.
      w.push_bits(0, 1);
      w.push_bits(1, 2);
      w.push_litlen(u16::from(b'A'));
      // 130 matches of length 258 (symbol 285, 0 extra bits) at distance 1
      // (code 0, 5 Huffman bits, 0 extra bits).
      for _ in 0..130 {
        w.push_litlen(285);
        w.push_huff(0, 5);
      }
      // End-of-block (256), then an empty non-final stored-block header (000)
      // padded to a byte boundary.
      w.push_litlen(256);
      w.push_bits(0, 3);
      w.align();
      w.out
    }

    /// Regression (L1): re-entering `InflateBox::run` after `TooLarge` returns
    /// an `Err` without panicking inside miniz.
    ///
    /// At `max_message_size <= 32 767`, the 214-octet payload fills the 32 KiB
    /// window (`written == 32 768`) and stops in `WriteLenBytesToEnd` with 257
    /// bytes still owed. Advancing `pos` and `full` before returning `TooLarge`
    /// transitions the box to wrapping mode so a second `run` (even with empty
    /// data) cannot compute `source_pos = 0 - 1` in non-wrapping mode.
    #[test]
    fn inflate_box_run_after_too_large_returns_err_without_panicking() {
      use miniz_oxide::{DataFormat, inflate::stream::InflateState};

      let payload = fixed_block_33541_a();
      assert_eq!(payload.len(), 214);
      assert_eq!(
        &payload[..12],
        &[
          0x72, 0x1c, 0x05, 0xa3, 0x60, 0x14, 0x8c, 0x82, 0x51, 0x30, 0x0a, 0x46
        ]
      );

      let mut reference = InflateState::new_boxed(DataFormat::Raw);
      let decoded = stream_api_decodes_message(&mut reference, &payload);
      assert_eq!(decoded.len(), 1 + 130 * 258);
      assert!(decoded.iter().all(|&b| b == b'A'));

      for max in [32_767_u64, 20_u64] {
        let mut infl = inflate::InflateBox::new();
        infl.begin_message();
        assert!(matches!(
          infl.run(&payload, true, max),
          Err(inflate::InflateFail::TooLarge)
        ));
        assert!(
          matches!(
            infl.run(&[], false, max),
            Err(inflate::InflateFail::TooLarge)
          ),
          "second run with empty non-final data at max={max} must return TooLarge"
        );

        let mut infl_final = inflate::InflateBox::new();
        infl_final.begin_message();
        assert!(matches!(
          infl_final.run(&payload, false, max),
          Err(inflate::InflateFail::TooLarge)
        ));
        assert!(
          matches!(
            infl_final.run(&[], true, max),
            Err(inflate::InflateFail::TooLarge)
          ),
          "second run with empty final data at max={max} must return TooLarge"
        );
      }

      // Even if a second final-frame call raised `max` past the overflow,
      // `run` still returns `Err` cleanly without panicking in miniz.
      let mut infl = inflate::InflateBox::new();
      infl.begin_message();
      assert!(matches!(
        infl.run(&payload, true, 32_767),
        Err(inflate::InflateFail::TooLarge)
      ));
      assert!(infl.run(&[], true, u64::MAX).is_err());
    }
  }
}
