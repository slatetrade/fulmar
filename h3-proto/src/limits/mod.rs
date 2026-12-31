//! What a connection takes from its peer, and what it holds until its driver has taken
//! it ([`Limits`]).

use crate::qpack::{MAX_DYNAMIC_TABLE_CAPACITY, MAX_QPACK_BLOCKED_STREAMS, SectionLimits};

/// The most pushes that can be under way at once.
pub(crate) const MAX_PUSHES: usize = 64;

/// The bounds of a [`Connection`](crate::Connection), given to it when it is made.
///
/// Every `with_` function takes a number that cannot be for the nearest one that can.
///
/// ```
/// use h3_proto::Limits;
///
/// let limits = Limits::new().with_max_field_section(16_384, 128);
/// assert_eq!(limits.max_field_section_bytes(), 16_384);
/// ```
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Limits {
  section: SectionLimits,
  qpack_table: usize,
  qpack_blocked: u64,
  qpack_encoder: usize,
  max_streams: u32,
  max_held_heads: usize,
  max_pushes: usize,
  max_events: usize,
  max_aborts: usize,
}

impl Limits {
  /// Field sections of up to 65,536 octets and 512 lines, no dynamic table, 100 streams,
  /// 16 held heads, no server push, 8 events and 4 aborts.
  #[inline]
  pub const fn new() -> Self {
    Self {
      section: SectionLimits::DEFAULT,
      qpack_table: 0,
      qpack_blocked: 0,
      qpack_encoder: 0,
      max_streams: 100,
      max_held_heads: 16,
      max_pushes: 0,
      max_events: 8,
      max_aborts: 4,
    }
  }

  /// The largest field section that is taken from the peer: `bytes` as RFC 9114 §4.2.2
  /// counts them, the name, the value and 32 for each line, from 1,024 to 1,048,576; and
  /// `lines`, from 16 to 4,096.
  ///
  /// `bytes` is announced as `SETTINGS_MAX_FIELD_SECTION_SIZE`, and it is what is enforced: on
  /// the section once it is decoded, and on the length that its frame announces, before any of
  /// it is held.
  #[inline]
  pub const fn with_max_field_section(mut self, bytes: usize, lines: usize) -> Self {
    self.section = SectionLimits {
      bytes: between(bytes, 1_024, 1_048_576),
      lines: between(lines, 16, 4_096),
    };
    self
  }

  /// QPACK with a dynamic table (RFC 9204): `table` octets of it for the peer's encoder,
  /// `blocked` streams that may wait for one of its entries, and `encoder` octets for our
  /// own encoder, which takes no more than the peer allows. Up to
  /// [`MAX_DYNAMIC_TABLE_CAPACITY`] octets for each table and
  /// [`MAX_QPACK_BLOCKED_STREAMS`] streams.
  ///
  /// `table` and `blocked` are announced as `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and
  /// `SETTINGS_QPACK_BLOCKED_STREAMS`. With `(0, 0, 0)` there is no dynamic table in either
  /// direction, and it costs nothing. A stream that waits holds the field section that
  /// waits, in one of the [buffers for heads](Self::with_max_held_heads), and nothing that
  /// comes behind it.
  #[inline]
  pub const fn with_qpack(mut self, table: usize, blocked: u64, encoder: usize) -> Self {
    self.qpack_table = between(table, 0, MAX_DYNAMIC_TABLE_CAPACITY);
    self.qpack_blocked = if blocked > MAX_QPACK_BLOCKED_STREAMS {
      MAX_QPACK_BLOCKED_STREAMS
    } else {
      blocked
    };
    self.qpack_encoder = between(encoder, 0, MAX_DYNAMIC_TABLE_CAPACITY);
    self
  }

  /// How many requests may be open at once, at least one: those of the peer on a server,
  /// and our own on a client.
  ///
  /// **The transport must not allow the peer more than this.** HTTP/3 has no setting that
  /// tells it; QUIC does, with the number of bidirectional streams that the peer may have
  /// open (`MAX_STREAMS`). One that comes all the same is turned away with
  /// `H3_REQUEST_REJECTED` ([`Provided::Rejected`](crate::event::Provided::Rejected)). A
  /// client that opens one more of its own gets
  /// [`Error::TooManyStreams`](crate::Error::TooManyStreams).
  ///
  /// A request counts until both halves of its stream are over, and an abort that waits for
  /// [`poll_transmit`](crate::Connection::poll_transmit) since the peer gave the request up
  /// counts too.
  #[inline]
  pub const fn with_max_streams(mut self, streams: u32) -> Self {
    self.max_streams = if streams == 0 { 1 } else { streams };
    self
  }

  /// How many heads, trailers and promises can be held at once, at least one. A field
  /// section has a buffer from its first octet on until it has been read, if it does not
  /// come whole in one call of [`handle_stream`](crate::Connection::handle_stream), or if
  /// it waits for the peer's QPACK encoder stream. One that is read where it lies needs
  /// none.
  ///
  /// With a dynamic table there is always one more than streams may wait for it
  /// ([`with_qpack`](Self::with_qpack)), whatever number is given here.
  ///
  /// **A section that finds no buffer waits,** and nothing is refused: the connection takes
  /// none of its octets ([`Frames::taken`](crate::Frames::taken)), and
  /// [`Event::StreamUnblocked`](crate::Event::StreamUnblocked) says that it is its turn.
  /// Buffers go round in the order in which the streams came. What such a stream has sent
  /// stays with the driver and keeps its part of the connection's flow control, so give a
  /// head that does not come whole a time to live.
  #[inline]
  pub const fn with_max_held_heads(mut self, heads: usize) -> Self {
    self.max_held_heads = between(heads, 1, usize::MAX);
    self
  }

  /// How many server pushes may be under way at once (RFC 9114 §4.6), up to 64. Without a
  /// number there is no push: it is 0, a client cannot allow one with
  /// [`set_max_push_id`](crate::Connection::set_max_push_id), and a server cannot promise
  /// one with [`send_push_promise`](crate::Connection::send_push_promise).
  ///
  /// A client allows push IDs up to so many above those that are over, and a server has so
  /// many promised that are not over. One more is
  /// [`H3Error::ExcessiveLoad`](crate::H3Error::ExcessiveLoad) for the caller. Pushes do not
  /// count as [streams](Self::with_max_streams).
  #[inline]
  pub const fn with_max_pushes(mut self, pushes: usize) -> Self {
    self.max_pushes = between(pushes, 0, MAX_PUSHES);
    self
  }

  /// How many events may wait for [`poll_event`](crate::Connection::poll_event), at least
  /// one. A connection stops in front of a frame whose event finds no place, and takes it
  /// when the driver has made one (see [`Frames::taken`](crate::Frames::taken)).
  ///
  /// Only a server's [`Event::PriorityUpdate`](crate::Event::PriorityUpdate) can find none:
  /// every other event comes once, or has a place of its own.
  #[inline]
  pub const fn with_max_events(mut self, places: usize) -> Self {
    self.max_events = between(places, 1, usize::MAX);
    self
  }

  /// How many streams may wait for their `RESET_STREAM` or `STOP_SENDING` to be polled, at
  /// least four. One more fails the connection with
  /// [`H3Error::ExcessiveLoad`](crate::H3Error::ExcessiveLoad).
  #[inline]
  pub const fn with_max_aborts(mut self, places: usize) -> Self {
    self.max_aborts = between(places, 4, usize::MAX);
    self
  }

  /// The octets of the largest field section that is taken.
  #[inline]
  pub const fn max_field_section_bytes(&self) -> usize {
    self.section.bytes
  }

  /// The lines of the largest field section that is taken.
  #[inline]
  pub const fn max_field_section_lines(&self) -> usize {
    self.section.lines
  }

  /// The octets of the dynamic table that the peer's encoder may fill.
  #[inline]
  pub const fn qpack_table(&self) -> usize {
    self.qpack_table
  }

  /// How many streams may wait for an entry of the dynamic table.
  #[inline]
  pub const fn qpack_blocked(&self) -> u64 {
    self.qpack_blocked
  }

  /// The octets of the dynamic table that our own encoder may fill.
  #[inline]
  pub const fn qpack_encoder(&self) -> usize {
    self.qpack_encoder
  }

  /// How many requests may be open at once.
  #[inline]
  pub const fn max_streams(&self) -> u32 {
    self.max_streams
  }

  /// How many heads, trailers and promises can be held at once.
  #[inline]
  pub const fn max_held_heads(&self) -> usize {
    // Streams that wait for the table must not have every buffer.
    let least = if self.qpack_table > 0 {
      (self.qpack_blocked as usize).saturating_add(1)
    } else {
      1
    };
    between(self.max_held_heads, least, usize::MAX)
  }

  /// How many server pushes may be under way at once.
  #[inline]
  pub const fn max_pushes(&self) -> usize {
    self.max_pushes
  }

  /// How many events may wait.
  #[inline]
  pub const fn max_events(&self) -> usize {
    self.max_events
  }

  /// How many aborts may wait.
  #[inline]
  pub const fn max_aborts(&self) -> usize {
    self.max_aborts
  }

  pub(crate) const fn section(&self) -> SectionLimits {
    self.section
  }
}

impl Default for Limits {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

/// The number from `least` to `most` that is nearest to `n`.
const fn between(n: usize, least: usize, most: usize) -> usize {
  if n < least {
    least
  } else if n > most {
    most
  } else {
    n
  }
}

#[cfg(test)]
mod tests;
