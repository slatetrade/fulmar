//! Tracks frame boundaries in the outbound byte stream from `h2-proto` to locate the exact byte
//! offset behind each request header block.

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, StreamId,
  frame::{Flags, FrameType, decode_header},
};

/// Follows the frames in what the core gives, however it is cut, and finds where header blocks end.
pub(crate) struct Walk {
  /// What is left of a payload, or of the client's preface, which is no frame.
  left: usize,
  header: [u8; FRAME_HEADER_LEN],
  have: usize,
  /// The stream whose header block ends with this payload.
  block: Option<StreamId>,
  /// Whether the `HEADERS` frame that opened the current header block carried `END_STREAM`.
  block_ends_stream: bool,
}

impl Walk {
  /// Creates a frame walker starting at the beginning of a connection.
  pub(crate) const fn new(is_client: bool) -> Self {
    let left = if is_client {
      CLIENT_CONNECTION_PREFACE.len()
    } else {
      0
    };
    Self {
      left,
      header: [0; FRAME_HEADER_LEN],
      have: 0,
      block: None,
      block_ends_stream: false,
    }
  }

  /// `octets` go out at the position `at`. `found` hears of each header block that ends in them,
  /// with the position behind its last octet (not behind the last one of `octets`, where another
  /// frame may stand) and whether its opening `HEADERS` frame carried `END_STREAM`.
  pub(crate) fn go(
    &mut self,
    mut at: u64,
    mut octets: &[u8],
    mut found: impl FnMut(StreamId, u64, bool),
  ) {
    while !octets.is_empty() {
      if self.left == 0 {
        let need = FRAME_HEADER_LEN.saturating_sub(self.have).min(octets.len());
        let (part, rest) = octets.split_at_checked(need).unwrap_or((octets, &[]));
        if let Some(place) = self
          .header
          .get_mut(self.have..self.have.saturating_add(part.len()))
        {
          place.copy_from_slice(part);
        }
        self.have = self.have.saturating_add(part.len());
        at = at.saturating_add(part.len() as u64);
        octets = rest;
        if self.have < FRAME_HEADER_LEN {
          return;
        }
        self.have = 0;
        let Ok(header) = decode_header(&self.header) else {
          return;
        };
        self.left = header.length() as usize;
        match header.frame_type() {
          FrameType::Headers => {
            self.block_ends_stream = header.flags().contains(Flags::END_STREAM);
          }
          FrameType::Continuation => {}
          _ => {
            self.block_ends_stream = false;
          }
        }
        let ends_block = matches!(
          header.frame_type(),
          FrameType::Headers | FrameType::Continuation
        ) && header.flags().contains(Flags::END_HEADERS);
        self.block = ends_block.then_some(header.stream_id());
      }
      let (part, rest) = octets
        .split_at_checked(self.left.min(octets.len()))
        .unwrap_or((octets, &[]));
      self.left = self.left.saturating_sub(part.len());
      at = at.saturating_add(part.len() as u64);
      octets = rest;
      if self.left == 0
        && let Some(id) = self.block.take()
      {
        let ends_stream = self.block_ends_stream;
        self.block_ends_stream = false;
        found(id, at, ends_stream);
      }
    }
  }
}
