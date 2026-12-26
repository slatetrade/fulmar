//! Five-octet gRPC length-prefixed message framing.

use fulmar_proto::{Body, Bytes, Error};
use std::fmt;

/// Size of the gRPC message prefix: 1 compression flag octet + 4 big-endian length octets.
pub const PREFIX_LEN: usize = 5;

/// Default upper bound for a single decoded gRPC message (64 MiB).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Encodes one uncompressed gRPC length-prefixed message.
pub fn encode_message(payload: &[u8]) -> Result<Vec<u8>, String> {
  let len = u32::try_from(payload.len())
    .map_err(|_| format!("message length {} exceeds u32::MAX", payload.len()))?;
  let mut out = Vec::with_capacity(PREFIX_LEN + payload.len());
  out.push(0);
  out.extend_from_slice(&len.to_be_bytes());
  out.extend_from_slice(payload);
  Ok(out)
}

/// Encodes one uncompressed gRPC length-prefixed message directly into [`Bytes`].
pub fn encode_message_bytes(payload: &[u8]) -> Result<Bytes, String> {
  encode_message(payload).map(Bytes::from)
}

/// Incremental gRPC frame decoder that joins partial chunks and extracts multiple messages
/// out of a single chunk.
#[derive(Debug)]
pub struct FrameDecoder {
  buf: Vec<u8>,
  pos: usize,
  max_size: usize,
}

impl FrameDecoder {
  /// Creates a decoder accepting uncompressed messages up to `max_size` octets.
  pub fn new(max_size: usize) -> Self {
    Self {
      buf: Vec::new(),
      pos: 0,
      max_size,
    }
  }

  /// Appends raw body octets from the transport.
  pub fn push(&mut self, chunk: &[u8]) {
    if chunk.is_empty() {
      return;
    }
    if self.pos == self.buf.len() {
      self.buf.clear();
      self.pos = 0;
    } else if self.pos >= 64 * 1024 && self.pos >= self.buf.len() / 2 {
      self.buf.drain(..self.pos);
      self.pos = 0;
    }
    self.buf.extend_from_slice(chunk);
  }

  /// Extracts the next complete message if all of its octets have arrived.
  pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, String> {
    let avail = &self.buf[self.pos..];
    if avail.len() < PREFIX_LEN {
      return Ok(None);
    }
    let compressed = avail[0];
    if compressed != 0 {
      return Err(format!("unsupported gRPC compression flag {compressed}"));
    }
    let msg_len = u32::from_be_bytes([avail[1], avail[2], avail[3], avail[4]]) as usize;
    if msg_len > self.max_size {
      return Err(format!(
        "gRPC message size {msg_len} exceeds limit {}",
        self.max_size
      ));
    }
    let frame_len = PREFIX_LEN
      .checked_add(msg_len)
      .ok_or_else(|| "gRPC frame size overflow".to_owned())?;
    if avail.len() < frame_len {
      return Ok(None);
    }
    let payload = avail[PREFIX_LEN..frame_len].to_vec();
    self.pos += frame_len;
    if self.pos == self.buf.len() {
      self.buf.clear();
      self.pos = 0;
    }
    Ok(Some(payload))
  }

  /// Checks at EOF that no partial frame remains buffered.
  pub fn finish(&self) -> Result<(), String> {
    let rem = self.buf.len().saturating_sub(self.pos);
    if rem > 0 {
      return Err(format!("truncated gRPC message: {rem} trailing octets"));
    }
    Ok(())
  }
}

/// Failure produced while reading framed gRPC messages from a [`Body`].
#[derive(Debug)]
pub enum ReadError {
  /// Underlying HTTP/2 transport or stream error.
  Transport(Error),
  /// Invalid or truncated gRPC framing.
  Frame(String),
}

impl fmt::Display for ReadError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Transport(err) => write!(f, "transport error: {err}"),
      Self::Frame(msg) => write!(f, "gRPC framing error: {msg}"),
    }
  }
}

impl std::error::Error for ReadError {}

/// Async gRPC message reader borrowing a [`Body`] so the caller can read [`Body::trailers`]
/// once the body reaches EOF.
pub struct MessageReader<'a> {
  body: &'a mut Body,
  decoder: FrameDecoder,
}

impl<'a> MessageReader<'a> {
  /// Wraps `body` with [`DEFAULT_MAX_MESSAGE_SIZE`].
  pub fn new(body: &'a mut Body) -> Self {
    Self::with_limit(body, DEFAULT_MAX_MESSAGE_SIZE)
  }

  /// Wraps `body` with an explicit maximum message size in octets.
  pub fn with_limit(body: &'a mut Body, max_size: usize) -> Self {
    Self {
      body,
      decoder: FrameDecoder::new(max_size),
    }
  }

  /// Reads the next complete gRPC message, or `Ok(None)` at clean EOF.
  pub async fn next_message(&mut self) -> Result<Option<Vec<u8>>, ReadError> {
    loop {
      if let Some(msg) = self.decoder.next_message().map_err(ReadError::Frame)? {
        return Ok(Some(msg));
      }
      match self.body.data().await {
        Some(Ok(chunk)) => self.decoder.push(&chunk),
        Some(Err(err)) => return Err(ReadError::Transport(err)),
        None => {
          self.decoder.finish().map_err(ReadError::Frame)?;
          return Ok(None);
        }
      }
    }
  }
}
