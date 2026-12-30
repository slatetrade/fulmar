//! Buffered HTTP/1.1 opening handshake (RFC 6455 §4.1–§4.2) for heap tiers.
//!
//! [`ClientExchange`] and [`ServerExchange`] wrap [`ClientHandshake`] /
//! [`PendingClientHandshake`] and [`ServerHandshake`] together with their
//! inbound and outbound byte buffers, head-size enforcement
//! ([`MAX_HEAD_BYTES`]), interim-response compaction and counting
//! ([`MAX_INTERIM_RESPONSES`]), and RFC 6455 §4.2.1 refusal encoding.
//!
//! Both types are synchronous, runtime-free, and fallible on allocation:
//! every buffer reservation uses `try_reserve` / `try_reserve_exact` and
//! reports [`ClientHandshakeError::NoMemory`] or
//! [`ServerHandshakeError::NoMemory`] instead of aborting.

use core::alloc::Allocator;
use std::{alloc::Global, vec::Vec};

use h1_proto::{MAX_HEAD_BYTES, OwnedHead};
use rand_core::Rng as RngCore;

use super::{
  ClientHandshake, ClientHandshakeError, ClientOptions, ClientProgress, PendingClientHandshake,
  Rejection, ServerHandshake, ServerHandshakeError, ServerProgress,
};
use crate::{error::BufferTooSmallDetail, handshake::ExtraHeaders, negotiation::Negotiated};

/// How many interim (`1xx`) responses a client reads before giving up on a
/// final answer.
///
/// RFC 9110 §15.2 makes parsing "one or more 1xx responses received prior to a
/// final response" a client MUST and places no upper bound on how many may
/// arrive, so a peer that streams `1xx` heads forever would otherwise keep a
/// client reading forever. Dropping each consumed head immediately bounds
/// memory; this cap bounds work.
///
/// 32 leaves an order of magnitude above real exchanges (RFC 9110 §10.1.1 gives
/// a request at most one `100 Continue`, and RFC 8297's `103 Early Hints` is
/// sent once or a handful of times) while bounding a stalled handshake to at
/// most 32 heads of [`MAX_HEAD_BYTES`] each.
pub const MAX_INTERIM_RESPONSES: usize = 32;

/// Drops the first `consumed` octets of `acc`, keeping any unread suffix.
fn drop_consumed<A: Allocator>(acc: &mut Vec<u8, A>, consumed: usize) {
  let len = acc.len();
  let n = consumed.min(len);
  if n == 0 {
    return;
  }
  let rem = len.saturating_sub(n);
  if rem > 0 {
    acc.copy_within(n.., 0);
  }
  acc.truncate(rem);
}

/// Outcome of feeding inbound bytes into [`ClientExchange::handle`].
///
/// `Debug` redacts the negotiated subprotocol name and any pipelined leftover
/// bytes, printing only flags, counts, and [`OwnedHead`]'s redacted summary.
pub enum ClientStep<A: Allocator = Global> {
  /// Read more bytes from the transport and feed them to
  /// [`ClientExchange::handle`].
  NeedMore,
  /// The connection is a WebSocket. `leftover` came behind the `101` response
  /// head and belongs to the WebSocket connection.
  Complete {
    /// Negotiated subprotocol and extensions for the WebSocket connection.
    negotiated: Negotiated,
    /// The `101 Switching Protocols` response head.
    head: OwnedHead<A>,
    /// Bytes that arrived behind the response head and belong to the
    /// WebSocket connection.
    leftover: Vec<u8, A>,
  },
  /// The server answered, and the answer is not a protocol switch.
  Refused {
    /// The HTTP status code the server answered with.
    status: u16,
    /// The refusing response head.
    head: OwnedHead<A>,
  },
}

impl<A: Allocator> core::fmt::Debug for ClientStep<A> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::NeedMore => f.write_str("NeedMore"),
      Self::Complete {
        negotiated,
        head,
        leftover,
      } => {
        let mut debug = f.debug_struct("Complete");
        debug.field("subprotocol_selected", &negotiated.subprotocol().is_some());
        #[cfg(feature = "deflate")]
        debug.field("deflate", &negotiated.deflate());
        debug
          .field("head", head)
          .field("leftover_len", &leftover.len())
          .finish_non_exhaustive()
      }
      Self::Refused { status, head } => f
        .debug_struct("Refused")
        .field("status", status)
        .field("head", head)
        .finish_non_exhaustive(),
    }
  }
}

/// Errors returned by [`ClientExchange::handle`].
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum ClientExchangeError {
  /// The underlying handshake validation or allocator failed.
  #[error(transparent)]
  Handshake(#[from] ClientHandshakeError),
  /// The server sent more interim (`1xx`) responses than
  /// [`MAX_INTERIM_RESPONSES`].
  #[error("server sent more than {limit} interim responses before answering")]
  TooManyInterimResponses {
    /// The interim-response limit that was exceeded.
    limit: usize,
  },
}

/// A client's opening handshake together with its outbound and inbound buffers.
///
/// Construct with [`new`](Self::new) or [`new_in`](Self::new_in), drain
/// [`output`](Self::output) via [`wrote`](Self::wrote), and feed incoming peer
/// bytes to [`handle`](Self::handle) until it returns [`ClientStep::Complete`]
/// or [`ClientStep::Refused`]. Calling [`handle`](Self::handle) before
/// [`output`](Self::output) is empty is allowed: a peer may answer early.
///
/// `Debug` prints counts and flags only, never buffered octets or keys.
pub struct ClientExchange<A: Allocator = Global> {
  handshake: PendingClientHandshake,
  output: Vec<u8, A>,
  output_pos: usize,
  input: Vec<u8, A>,
  interims: usize,
  alloc: A,
}

impl<A: Allocator> core::fmt::Debug for ClientExchange<A> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ClientExchange")
      .field("handshake", &self.handshake)
      .field("output_len", &self.output().len())
      .field("input_len", &self.input.len())
      .field("interims", &self.interims)
      .finish_non_exhaustive()
  }
}

impl ClientExchange {
  /// Validates `options`, draws the WebSocket key from `rng`, and encodes the
  /// opening HTTP/1.1 upgrade request into the exchange's outbound buffer.
  pub fn new<R: RngCore>(
    options: ClientOptions<'_>,
    rng: &mut R,
  ) -> Result<Self, ClientHandshakeError> {
    Self::new_in(options, rng, Global)
  }
}

impl<A: Allocator> ClientExchange<A> {
  /// What is still to be written. Empty when all of it is.
  pub fn output(&self) -> &[u8] {
    self.output.get(self.output_pos..).unwrap_or_default()
  }

  /// Marks the first `n` octets of [`output`](Self::output) as written.
  pub fn wrote(&mut self, n: usize) {
    self.output_pos = self.output_pos.saturating_add(n).min(self.output.len());
    if self.output_pos == self.output.len() {
      self.output.clear();
      self.output_pos = 0;
    }
  }
}

impl<A: Allocator + Clone> ClientExchange<A> {
  /// Validates `options`, draws the WebSocket key from `rng`, and encodes the
  /// opening HTTP/1.1 upgrade request using `alloc`.
  pub fn new_in<R: RngCore>(
    options: ClientOptions<'_>,
    rng: &mut R,
    alloc: A,
  ) -> Result<Self, ClientHandshakeError> {
    let hs = ClientHandshake::new(options, rng)?;
    let (hs, needed) = match hs.encode_request(&mut []) {
      Ok((written, handshake)) => {
        let _ = written;
        return Ok(Self {
          handshake,
          output: Vec::new_in(alloc.clone()),
          output_pos: 0,
          input: Vec::new_in(alloc.clone()),
          interims: 0,
          alloc,
        });
      }
      Err((hs, ClientHandshakeError::BufferTooSmall(detail))) => {
        if detail.needed() > MAX_HEAD_BYTES {
          return Err(ClientHandshakeError::BufferTooSmall(
            BufferTooSmallDetail::new(detail.needed(), MAX_HEAD_BYTES),
          ));
        }
        (hs, detail.needed())
      }
      Err((_, error)) => return Err(error),
    };

    let mut output = Vec::new_in(alloc.clone());
    output
      .try_reserve_exact(needed)
      .map_err(|_| ClientHandshakeError::NoMemory)?;
    output.resize(needed, 0);
    let (written, handshake) = hs.encode_request(&mut output).map_err(|(_, error)| error)?;
    output.truncate(written);
    Ok(Self {
      handshake,
      output,
      output_pos: 0,
      input: Vec::new_in(alloc.clone()),
      interims: 0,
      alloc,
    })
  }

  /// Takes all incoming bytes in `input` and advances the client handshake.
  ///
  /// Consumed interim (`1xx`) heads are dropped immediately before returning
  /// or inspecting any glued response behind them, so the inbound buffer never
  /// retains answered heads. Calling `handle` before [`output`](Self::output)
  /// has been drained is allowed.
  pub fn handle(&mut self, input: &[u8]) -> Result<ClientStep<A>, ClientExchangeError> {
    if !input.is_empty() {
      self
        .input
        .try_reserve(input.len())
        .map_err(|_| ClientHandshakeError::NoMemory)?;
      self.input.extend_from_slice(input);
    }

    loop {
      let progress = match self.handshake.handle(&self.input) {
        Ok(progress) => progress,
        Err(error) => {
          self.input.clear();
          return Err(ClientExchangeError::Handshake(error));
        }
      };
      match progress {
        ClientProgress::NeedMore => return Ok(ClientStep::NeedMore),
        ClientProgress::Interim { consumed, .. } => {
          self.interims = self.interims.saturating_add(1);
          drop_consumed(&mut self.input, consumed);
          if self.interims > MAX_INTERIM_RESPONSES {
            self.input.clear();
            return Err(ClientExchangeError::TooManyInterimResponses {
              limit: MAX_INTERIM_RESPONSES,
            });
          }
        }
        ClientProgress::Complete { complete, head } => {
          let consumed = complete.consumed();
          let head = head
            .to_owned_in(self.alloc.clone())
            .map_err(|_| ClientHandshakeError::NoMemory)?;
          let rest = self.input.get(consumed..).unwrap_or_default();
          let mut leftover = Vec::new_in(self.alloc.clone());
          if !rest.is_empty() {
            leftover
              .try_reserve_exact(rest.len())
              .map_err(|_| ClientHandshakeError::NoMemory)?;
            leftover.extend_from_slice(rest);
          }
          self.input.clear();
          return Ok(ClientStep::Complete {
            negotiated: complete.into_negotiated(),
            head,
            leftover,
          });
        }
        ClientProgress::Refused {
          status,
          head,
          consumed,
        } => {
          let code = status.code;
          let head = head
            .to_owned_in(self.alloc.clone())
            .map_err(|_| ClientHandshakeError::NoMemory)?;
          drop_consumed(&mut self.input, consumed);
          return Ok(ClientStep::Refused { status: code, head });
        }
      }
    }
  }
}

/// A server's opening handshake together with its inbound and outbound buffers.
///
/// Feed incoming request bytes to [`handle`](Self::handle). When it yields
/// [`ServerProgress::Upgrade`], inspect the request and settle the answer with
/// [`PendingUpgrade::validate_accept`](super::PendingUpgrade::validate_accept)
/// before calling [`take_leftover`](Self::take_leftover),
/// [`accept`](Self::accept), or [`reject`](Self::reject). If
/// [`handle`](Self::handle) fails on a peer request, call
/// [`refuse`](Self::refuse) to encode the RFC 6455 §4.2.1 error response into
/// [`output`](Self::output).
///
/// `Debug` prints counts and flags only, never buffered octets or keys.
pub struct ServerExchange<A: Allocator = Global> {
  handshake: ServerHandshake,
  output: Vec<u8, A>,
  output_pos: usize,
  input: Vec<u8, A>,
  leftover_start: usize,
  has_leftover: bool,
  alloc: A,
}

impl<A: Allocator> core::fmt::Debug for ServerExchange<A> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ServerExchange")
      .field("handshake", &self.handshake)
      .field("output_len", &self.output().len())
      .field("input_len", &self.input.len())
      .finish_non_exhaustive()
  }
}

impl Default for ServerExchange {
  fn default() -> Self {
    Self::new()
  }
}

impl ServerExchange {
  /// Creates a server handshake exchange using the global allocator.
  pub fn new() -> Self {
    Self::new_in(Global)
  }
}

impl<A: Allocator> ServerExchange<A> {
  /// What is still to be written. Empty when all of it is.
  pub fn output(&self) -> &[u8] {
    self.output.get(self.output_pos..).unwrap_or_default()
  }

  /// Marks the first `n` octets of [`output`](Self::output) as written.
  pub fn wrote(&mut self, n: usize) {
    self.output_pos = self.output_pos.saturating_add(n).min(self.output.len());
    if self.output_pos == self.output.len() {
      self.output.clear();
      self.output_pos = 0;
    }
  }

  fn clear_input(&mut self) {
    self.input.clear();
    self.leftover_start = 0;
    self.has_leftover = false;
  }
}

impl<A: Allocator + Clone> ServerExchange<A> {
  /// Creates a server handshake exchange backed by `alloc`.
  pub fn new_in(alloc: A) -> Self {
    Self {
      handshake: ServerHandshake::new(),
      output: Vec::new_in(alloc.clone()),
      output_pos: 0,
      input: Vec::new_in(alloc.clone()),
      leftover_start: 0,
      has_leftover: false,
      alloc,
    }
  }

  /// Takes incoming request bytes and advances the server handshake.
  ///
  /// [`ServerProgress::Upgrade`] lends the classified request; inspect it and
  /// settle the answer with
  /// [`validate_accept`](super::PendingUpgrade::validate_accept) before calling
  /// any other method on this exchange.
  pub fn handle(&mut self, input: &[u8]) -> Result<ServerProgress<'_, '_>, ServerHandshakeError> {
    if !input.is_empty() {
      self
        .input
        .try_reserve(input.len())
        .map_err(|_| ServerHandshakeError::NoMemory)?;
      self.input.extend_from_slice(input);
    }

    let progress = self.handshake.handle(&self.input)?;
    if let ServerProgress::Upgrade(ref pending) = progress {
      self.leftover_start = self
        .input
        .len()
        .saturating_sub(pending.leftover().len());
      self.has_leftover = true;
    }
    Ok(progress)
  }

  /// Returns any bytes that arrived behind the request head and clears the
  /// inbound handshake buffer.
  ///
  /// Allocates nothing: when no bytes followed the head, an empty vector with
  /// zero capacity is returned; otherwise the consumed request prefix is
  /// dropped in place and the buffer is handed out.
  pub fn take_leftover(&mut self) -> Vec<u8, A> {
    if !self.has_leftover {
      return Vec::new_in(self.alloc.clone());
    }
    self.has_leftover = false;
    let start = self.leftover_start.min(self.input.len());
    self.leftover_start = 0;
    if start >= self.input.len() {
      self.input.clear();
      return Vec::new_in(self.alloc.clone());
    }
    drop_consumed(&mut self.input, start);
    core::mem::replace(&mut self.input, Vec::new_in(self.alloc.clone()))
  }

  /// Encodes the `101 Switching Protocols` response (preceded by `100 Continue`
  /// when RFC 9110 §7.8 requires it) for the validated answer into
  /// [`output`](Self::output).
  pub fn accept(&mut self, extra: &ExtraHeaders<'_, '_>) -> Result<Negotiated, ServerHandshakeError> {
    // Drop the consumed request head if `take_leftover` has not run yet, while
    // keeping any pipelined bytes intact for a later `take_leftover`.
    if self.has_leftover && self.leftover_start > 0 {
      drop_consumed(&mut self.input, self.leftover_start);
      self.leftover_start = 0;
    }

    // Probe and encode. When `Expect: 100-continue` is owed, a zero-length
    // probe measures the `100` head and the next probe measures `100 + 101`;
    // otherwise the first probe measures the exact `101` length.
    let mut cap = 0usize;
    for _ in 0..3 {
      let base = self.output.len();
      if cap > 0 {
        self
          .output
          .try_reserve_exact(cap)
          .map_err(|_| ServerHandshakeError::NoMemory)?;
        self.output.resize(base.saturating_add(cap), 0);
      }
      let slice = self.output.get_mut(base..).unwrap_or_default();
      match self.handshake.encode_response(extra, slice) {
        Ok((written, negotiated)) => {
          self.output.truncate(base.saturating_add(written));
          return Ok(negotiated);
        }
        Err(ServerHandshakeError::BufferTooSmall(detail)) => {
          self.output.truncate(base);
          let needed = detail.needed();
          if needed > MAX_HEAD_BYTES {
            return Err(ServerHandshakeError::BufferTooSmall(
              BufferTooSmallDetail::new(needed, MAX_HEAD_BYTES),
            ));
          }
          if needed <= cap {
            return Err(ServerHandshakeError::BufferTooSmall(detail));
          }
          cap = needed;
        }
        Err(error) => {
          self.output.truncate(base);
          return Err(error);
        }
      }
    }
    Err(ServerHandshakeError::BufferTooSmall(
      BufferTooSmallDetail::new(cap, MAX_HEAD_BYTES),
    ))
  }

  /// Encodes a non-101 rejection into [`output`](Self::output).
  pub fn reject(&mut self, rejection: &Rejection<'_>) -> Result<(), ServerHandshakeError> {
    let base = self.output.len();
    let needed = match self.handshake.encode_rejection(rejection, &mut []) {
      Ok(written) => {
        let _ = written;
        self.clear_input();
        return Ok(());
      }
      Err(ServerHandshakeError::BufferTooSmall(detail)) => {
        let needed = detail.needed();
        if needed > MAX_HEAD_BYTES {
          return Err(ServerHandshakeError::BufferTooSmall(
            BufferTooSmallDetail::new(needed, MAX_HEAD_BYTES),
          ));
        }
        needed
      }
      Err(error) => return Err(error),
    };

    self
      .output
      .try_reserve_exact(needed)
      .map_err(|_| ServerHandshakeError::NoMemory)?;
    self.output.resize(base.saturating_add(needed), 0);
    let slice = self.output.get_mut(base..).unwrap_or_default();
    match self.handshake.encode_rejection(rejection, slice) {
      Ok(written) => {
        self.output.truncate(base.saturating_add(written));
        self.clear_input();
        Ok(())
      }
      Err(error) => {
        self.output.truncate(base);
        Err(error)
      }
    }
  }

  /// Encodes the HTTP error response RFC 6455 §4.2.1 requires for a request
  /// that ended in `error` into [`output`](Self::output), returning the status
  /// code written or `None` if no response can be encoded.
  pub fn refuse(&mut self, error: &ServerHandshakeError) -> Option<u16> {
    let (status, rejection) = if error.is_unsupported_version() {
      (426, Rejection::unsupported_version())
    } else {
      let suggested = match error {
        ServerHandshakeError::Http(fault) => fault.suggested_status(),
        _ => None,
      };
      let (status, reason) = match suggested {
        Some(status) => (status.code(), status.reason()),
        None => (400, "Bad Request"),
      };
      (status, Rejection::new(status, reason))
    };
    self.reject(&rejection).ok().map(|()| status)
  }
}

#[cfg(all(test, feature = "std"))]
mod tests {
  use proptest::prelude::*;

  use super::*;
  use crate::{
    debug_probe::assert_withholds_all,
    handshake::h1::Accept,
    negotiation::select_subprotocol,
  };

  struct CountingRng(u8);

  impl rand_core::TryRng for CountingRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
      let mut b = [0u8; 4];
      self.try_fill_bytes(&mut b)?;
      Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
      let mut b = [0u8; 8];
      self.try_fill_bytes(&mut b)?;
      Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
      for d in dest {
        *d = self.0;
        self.0 = self.0.wrapping_add(1);
      }
      Ok(())
    }
  }

  fn drain_client(client: &mut ClientExchange) -> Vec<u8> {
    let bytes = client.output().to_vec();
    client.wrote(bytes.len());
    bytes
  }

  /// Regression moved from the drivers: dropping consumed interim prefixes
  /// bounds retained accumulator capacity across far more rounds than
  /// `MAX_INTERIM_RESPONSES`.
  #[test]
  fn consumed_interim_bytes_leave_the_accumulator() {
    const CHUNK: usize = 4096;
    let mut acc: Vec<u8> = Vec::with_capacity(CHUNK);
    let head = vec![b'x'; CHUNK];
    for _ in 0..1024 {
      acc.extend_from_slice(&head);
      drop_consumed(&mut acc, head.len());
    }
    assert!(acc.is_empty());
    assert!(
      acc.capacity() <= CHUNK * 2,
      "accumulator retained {} bytes across 1024 interim responses",
      acc.capacity()
    );

    // Suffix glued behind the consumed head survives intact.
    let mut acc = b"interim-headHTTP/1.1 101 ...".to_vec();
    drop_consumed(&mut acc, "interim-head".len());
    assert_eq!(acc, b"HTTP/1.1 101 ...");

    // Edges: nothing consumed, everything consumed, and past-end count.
    let mut acc = b"abc".to_vec();
    drop_consumed(&mut acc, 0);
    assert_eq!(acc, b"abc");
    let len = acc.len();
    drop_consumed(&mut acc, len);
    assert!(acc.is_empty());
    let mut acc = b"abc".to_vec();
    drop_consumed(&mut acc, 99);
    assert!(acc.is_empty());
  }

  #[test]
  fn request_and_response_cut_at_every_octet() {
    let mut rng = CountingRng(7);
    let subs = ["chat", "superchat"];
    let extras = [("X-Trace", "cut-test")];
    let mut client = ClientExchange::new(
      ClientOptions::new("example.com", "/ws?room=1")
        .with_subprotocols(&subs)
        .with_extra_headers(extras.as_slice()),
      &mut rng,
    )
    .expect("valid client options");

    let req = client.output().to_vec();
    assert!(!req.is_empty());
    client.wrote(req.len());
    assert!(client.output().is_empty());

    let client_trailer = b"\x81\x83\x37\xfa\x21\x3d\x56\x98\x42";
    let mut full_req = req.clone();
    full_req.extend_from_slice(client_trailer);

    // Cut the request at every single octet boundary.
    let mut server_response = Vec::new();
    for cut in 0..=req.len() {
      let mut server = ServerExchange::new();
      let mut upgraded = false;
      let mut fed = 0usize;
      for piece in [&full_req[..cut], &full_req[cut..]] {
        fed += piece.len();
        match server.handle(piece).expect("valid request piece") {
          ServerProgress::NeedMore => {}
          ServerProgress::Upgrade(mut pending) => {
            assert_eq!(pending.request().path(), "/ws");
            assert_eq!(pending.request().query(), Some("room=1"));
            assert_eq!(pending.request().host(), "example.com");
            let chosen = select_subprotocol(pending.request().subprotocols(), &["superchat"]);
            pending
              .validate_accept(&Accept::new().with_subprotocol(chosen))
              .expect("valid accept");
            upgraded = true;
            break;
          }
          other => panic!("unexpected server progress at cut {cut}: {other:?}"),
        }
      }
      assert!(upgraded, "server must upgrade for cut {cut}");
      let mut got_leftover = server.take_leftover();
      got_leftover.extend_from_slice(&full_req[fed..]);
      assert_eq!(got_leftover, client_trailer);
      assert!(server.take_leftover().is_empty());
      let resp_extras = [("Set-Cookie", "sid=ok")];
      let server_neg = server
        .accept(&ExtraHeaders::from(resp_extras.as_slice()))
        .expect("accept succeeds");
      assert_eq!(server_neg.subprotocol(), Some("superchat"));
      let resp = server.output().to_vec();
      server.wrote(resp.len());
      assert!(server.output().is_empty());
      if server_response.is_empty() {
        server_response = resp;
      } else {
        assert_eq!(server_response, resp);
      }
    }

    // Cut the response at every single octet boundary.
    let server_trailer = b"\x81\x02hi";
    let mut full_resp = server_response.clone();
    full_resp.extend_from_slice(server_trailer);
    for cut in 0..=server_response.len() {
      let mut rng = CountingRng(7);
      let mut c = ClientExchange::new(
        ClientOptions::new("example.com", "/ws?room=1")
          .with_subprotocols(&subs)
          .with_extra_headers(extras.as_slice()),
        &mut rng,
      )
      .expect("valid client options");
      let out_len = c.output().len();
      c.wrote(out_len);

      let mut completed = None;
      let mut fed = 0usize;
      for piece in [&full_resp[..cut], &full_resp[cut..]] {
        fed += piece.len();
        match c.handle(piece).expect("valid response piece") {
          ClientStep::NeedMore => {}
          ClientStep::Complete {
            negotiated,
            head,
            leftover,
          } => {
            completed = Some((negotiated, head, leftover));
            break;
          }
          ClientStep::Refused { status, .. } => panic!("unexpected refusal {status} at cut {cut}"),
        }
      }
      let (neg, head, mut leftover) = completed.expect("client must complete");
      leftover.extend_from_slice(&full_resp[fed..]);
      assert_eq!(neg.subprotocol(), Some("superchat"));
      assert_eq!(head.view().header("set-cookie"), Some(b"sid=ok".as_slice()));
      assert_eq!(leftover, server_trailer);
    }
  }

  #[test]
  fn three_glued_interims_complete_and_thirty_three_fail() {
    let mut rng = CountingRng(11);
    let mut client =
      ClientExchange::new(ClientOptions::new("example.com", "/"), &mut rng).expect("client");
    let req = drain_client(&mut client);

    let mut server = ServerExchange::new();
    match server.handle(&req).expect("server handle") {
      ServerProgress::Upgrade(mut pending) => {
        pending.validate_accept(&Accept::new()).expect("accept");
      }
      other => panic!("expected upgrade, got {other:?}"),
    }
    server.accept(&ExtraHeaders::new()).expect("encode 101");
    let resp = server.output().to_vec();

    // Three interims glued directly ahead of the 101 + a trailing frame.
    let mut glued = Vec::new();
    glued.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    glued.extend_from_slice(b"HTTP/1.1 102 Processing\r\n\r\n");
    glued.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>; rel=preload\r\n\r\n");
    glued.extend_from_slice(&resp);
    glued.extend_from_slice(b"TAIL");

    match client.handle(&glued).expect("three interims succeed") {
      ClientStep::Complete {
        negotiated,
        leftover,
        ..
      } => {
        assert_eq!(negotiated.subprotocol(), None);
        assert_eq!(leftover, b"TAIL");
      }
      other => panic!("expected Complete, got {other:?}"),
    }

    // Exactly 32 interims + 101 succeeds; 33 interims fails with limit 32.
    let mut rng = CountingRng(11);
    let mut ok_client =
      ClientExchange::new(ClientOptions::new("example.com", "/"), &mut rng).expect("client");
    for _ in 0..MAX_INTERIM_RESPONSES {
      assert!(matches!(
        ok_client.handle(b"HTTP/1.1 103 Early Hints\r\n\r\n"),
        Ok(ClientStep::NeedMore)
      ));
    }
    assert!(matches!(
      ok_client.handle(&resp),
      Ok(ClientStep::Complete { .. })
    ));

    let mut rng = CountingRng(11);
    let mut over_client =
      ClientExchange::new(ClientOptions::new("example.com", "/"), &mut rng).expect("client");
    for _ in 0..MAX_INTERIM_RESPONSES {
      assert!(matches!(
        over_client.handle(b"HTTP/1.1 103 Early Hints\r\n\r\n"),
        Ok(ClientStep::NeedMore)
      ));
    }
    let err = over_client
      .handle(b"HTTP/1.1 103 Early Hints\r\n\r\n")
      .expect_err("33rd interim must fail");
    assert_eq!(
      err,
      ClientExchangeError::TooManyInterimResponses {
        limit: MAX_INTERIM_RESPONSES,
      }
    );
  }

  #[test]
  fn refusal_with_trailing_body_and_handle_before_output_empty() {
    let mut rng = CountingRng(3);
    let mut client =
      ClientExchange::new(ClientOptions::new("example.com", "/"), &mut rng).expect("client");
    // Deliberately do NOT drain `client.output()`: Rule 3 allows an early answer.
    assert!(!client.output().is_empty());

    let raw = b"HTTP/1.1 401 Unauthorized\r\n\
WWW-Authenticate: Bearer realm=\"ws\"\r\n\
Content-Length: 13\r\n\
Connection: close\r\n\r\n\
denied body!!";

    match client.handle(raw).expect("refusal is an outcome") {
      ClientStep::Refused { status, head } => {
        assert_eq!(status, 401);
        assert_eq!(
          head.view().header("www-authenticate"),
          Some(b"Bearer realm=\"ws\"".as_slice())
        );
        assert_eq!(head.view().header("content-length"), Some(b"13".as_slice()));
      }
      other => panic!("expected Refused, got {other:?}"),
    }
    // `output` is untouched by `handle`.
    assert!(!client.output().is_empty());
  }

  #[test]
  fn server_refuse_maps_every_error_to_its_status() {
    let cases: &[(&str, &[u8], u16, &[&str])] = &[
      (
        "unsupported version -> 426 with Sec-WebSocket-Version: 13",
        b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n",
        426,
        &[
          "HTTP/1.1 426 Upgrade Required\r\n",
          "\r\nSec-WebSocket-Version: 13\r\n",
          "\r\nUpgrade: websocket\r\n",
        ],
      ),
      (
        "malformed field line -> 400",
        b"GET /chat HTTP/1.1\r\nHost : h\r\n\r\n",
        400,
        &["HTTP/1.1 400 Bad Request\r\n", "\r\nConnection: close\r\n"],
      ),
      (
        "non-GET (CONNECT) -> 400",
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        400,
        &["HTTP/1.1 400 Bad Request\r\n"],
      ),
      (
        "missing Sec-WebSocket-Key -> 400",
        b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Version: 13\r\n\r\n",
        400,
        &["HTTP/1.1 400 Bad Request\r\n"],
      ),
      (
        "duplicate Sec-WebSocket-Key -> 400",
        b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n",
        400,
        &["HTTP/1.1 400 Bad Request\r\n"],
      ),
      (
        "malformed Sec-WebSocket-Protocol (duplicate) -> 400",
        b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Protocol: chat, chat\r\n\r\n",
        400,
        &["HTTP/1.1 400 Bad Request\r\n"],
      ),
      (
        "malformed Sec-WebSocket-Extensions -> 400",
        b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Extensions: bad==value\r\n\r\n",
        400,
        &["HTTP/1.1 400 Bad Request\r\n"],
      ),
      (
        "unsupported HTTP version -> 505",
        b"GET /chat HTTP/2.0\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        505,
        &["HTTP/1.1 505 HTTP Version Not Supported\r\n"],
      ),
    ];

    for (label, raw, expected_status, expected_fragments) in cases {
      let mut server = ServerExchange::new();
      let err = server
        .handle(raw)
        .expect_err(&format!("{label}: expected handshake error"));
      let status = server
        .refuse(&err)
        .unwrap_or_else(|| panic!("{label}: refuse returned None for {err:?}"));
      assert_eq!(status, *expected_status, "{label}: {err:?}");
      let out = core::str::from_utf8(server.output()).expect("ASCII rejection");
      for frag in *expected_fragments {
        assert!(out.contains(frag), "{label}: missing {frag:?} in {out:?}");
      }
      // Second refuse cannot answer again.
      assert_eq!(server.refuse(&err), None, "{label}: second refuse must be None");
    }

    // Over-long request line -> 414 URI Too Long.
    {
      let mut raw = b"GET /".to_vec();
      raw.extend(core::iter::repeat_n(b'a', MAX_HEAD_BYTES + 16));
      raw.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n\r\n");
      let mut server = ServerExchange::new();
      let err = server.handle(&raw).expect_err("over-long target");
      assert_eq!(server.refuse(&err), Some(414), "{err:?}");
      let out = core::str::from_utf8(server.output()).expect("ASCII rejection");
      assert!(out.starts_with("HTTP/1.1 414 "), "{out:?}");
    }

    // Over-large head -> 431 Request Header Fields Too Large.
    {
      let mut raw = b"GET / HTTP/1.1\r\nHost: h\r\nX-Big: ".to_vec();
      raw.extend(core::iter::repeat_n(b'b', MAX_HEAD_BYTES + 16));
      raw.extend_from_slice(b"\r\n\r\n");
      let mut server = ServerExchange::new();
      let err = server.handle(&raw).expect_err("over-large head");
      assert_eq!(server.refuse(&err), Some(431), "{err:?}");
      let out = core::str::from_utf8(server.output()).expect("ASCII rejection");
      assert!(out.starts_with("HTTP/1.1 431 "), "{out:?}");
    }

    // Too many headers (> 64) -> 431 Request Header Fields Too Large.
    {
      let mut raw = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
      for i in 0..70 {
        raw.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
      }
      raw.extend_from_slice(b"\r\n");
      let mut server = ServerExchange::new();
      let err = server.handle(&raw).expect_err("too many headers");
      assert_eq!(server.refuse(&err), Some(431), "{err:?}");
      let out = core::str::from_utf8(server.output()).expect("ASCII rejection");
      assert!(out.starts_with("HTTP/1.1 431 "), "{out:?}");
    }

    // Fresh exchange (no request read) cannot encode a refusal -> None.
    let mut fresh = ServerExchange::new();
    assert_eq!(fresh.refuse(&ServerHandshakeError::NotAnUpgrade), None);
    assert_eq!(fresh.refuse(&ServerHandshakeError::NoMemory), None);
  }

  #[test]
  fn expect_100_continue_writes_100_then_101_in_output() {
    let mut rng = CountingRng(21);
    let mut client =
      ClientExchange::new(ClientOptions::new("example.com", "/chat"), &mut rng).expect("client");
    let mut req = drain_client(&mut client);
    assert!(req.ends_with(b"\r\n\r\n"));
    req.truncate(req.len() - 2);
    req.extend_from_slice(b"Expect: 100-continue\r\n\r\n");

    let mut server = ServerExchange::new();
    match server.handle(&req).expect("server") {
      ServerProgress::Upgrade(mut pending) => {
        pending.validate_accept(&Accept::new()).expect("accept");
      }
      other => panic!("expected upgrade, got {other:?}"),
    }
    server
      .accept(&ExtraHeaders::new())
      .expect("encode 100 + 101");
    let out = server.output().to_vec();
    let text = core::str::from_utf8(&out).expect("ASCII");
    assert!(text.starts_with("HTTP/1.1 100 "), "{text:?}");
    assert!(text.contains("HTTP/1.1 101 Switching Protocols\r\n"), "{text:?}");

    // Client consumes the 100 and completes on the 101 in one handle call.
    match client.handle(&out).expect("client handles 100 + 101") {
      ClientStep::Complete { leftover, .. } => assert!(leftover.is_empty()),
      other => panic!("expected Complete, got {other:?}"),
    }
  }

  #[test]
  fn debug_redacts_octets_headers_and_leftover() {
    let mut rng = CountingRng(5);
    let extras = [
      ("Authorization", "Bearer AUTH-SECRET"),
      ("Cookie", "sid=COOKIE-SECRET"),
    ];
    let subs = ["SUBPROTO-SECRET"];
    let mut client = ClientExchange::new(
      ClientOptions::new("HOST-SECRET.example", "/PATH-SECRET?k=QUERY-SECRET")
        .with_subprotocols(&subs)
        .with_extra_headers(extras.as_slice()),
      &mut rng,
    )
    .expect("client");

    let req = client.output().to_vec();
    let client_markers = [
      "HOST-SECRET",
      "PATH-SECRET",
      "QUERY-SECRET",
      "AUTH-SECRET",
      "COOKIE-SECRET",
      "SUBPROTO-SECRET",
    ];
    assert_withholds_all(&client, &req, &client_markers);

    let mut server = ServerExchange::new();
    let mut wire = req.clone();
    wire.extend_from_slice(b"LEFTOVER-SECRET");
    match server.handle(&wire).expect("server") {
      ServerProgress::Upgrade(mut pending) => {
        pending
          .validate_accept(&Accept::new().with_subprotocol(Some("SUBPROTO-SECRET")))
          .expect("accept");
      }
      other => panic!("expected upgrade, got {other:?}"),
    }
    let server_in_markers = [
      "HOST-SECRET",
      "PATH-SECRET",
      "QUERY-SECRET",
      "AUTH-SECRET",
      "COOKIE-SECRET",
      "SUBPROTO-SECRET",
      "LEFTOVER-SECRET",
    ];
    assert_withholds_all(&server, &wire, &server_in_markers);
    let resp_extras = [("Set-Cookie", "s=SET-COOKIE-SECRET")];
    server
      .accept(&ExtraHeaders::from(resp_extras.as_slice()))
      .expect("accept");
    let resp = server.output().to_vec();
    let resp_head_markers = ["SUBPROTO-SECRET", "SET-COOKIE-SECRET"];
    assert_withholds_all(&server, &resp, &resp_head_markers);

    let mut resp_wire = resp.clone();
    resp_wire.extend_from_slice(b"LEFTOVER-SECRET");
    let step = client.handle(&resp_wire).expect("complete");
    let step_markers = ["SUBPROTO-SECRET", "SET-COOKIE-SECRET", "LEFTOVER-SECRET"];
    assert_withholds_all(&step, &resp_wire, &step_markers);
  }

  fn cut_chunks<'a>(bytes: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut at = 0usize;
    let mut idx = 0usize;
    while at < bytes.len() {
      let step = sizes.get(idx).copied().unwrap_or(1).max(1);
      idx += 1;
      let end = (at + step).min(bytes.len());
      parts.push(&bytes[at..end]);
      at = end;
    }
    if parts.is_empty() {
      parts.push(&[]);
    }
    parts
  }

  #[test]
  fn proptest_client_vs_server_random_options_and_cuts() {
    const POOL: [&str; 5] = ["alpha", "beta", "gamma", "delta", "epsilon"];

    let subset = Just(POOL.to_vec())
      .prop_shuffle()
      .prop_flat_map(|shuffled| (0..=shuffled.len()).prop_map(move |n| shuffled[..n].to_vec()));

    #[cfg(feature = "deflate")]
    let deflate_strat = {
      let bits = || prop_oneof![Just(None), Just(Some(15u8)), Just(Some(12u8)), Just(Some(9u8))];
      let client = prop::option::of((any::<bool>(), any::<bool>(), bits(), bits()));
      let server = prop::option::of((any::<bool>(), any::<bool>()));
      (client, server)
    };
    #[cfg(not(feature = "deflate"))]
    let deflate_strat = Just(());

    let strategy = (
      any::<u8>(),
      subset.clone(),
      subset,
      deflate_strat,
      prop::collection::vec(1usize..=32, 1..=32),
      prop::collection::vec(1usize..=32, 1..=32),
      prop::collection::vec(any::<u8>(), 0..=64),
      prop::collection::vec(any::<u8>(), 0..=64),
      0usize..=4,
    );

    let mut runner = proptest::test_runner::TestRunner::default();
    runner
      .run(
        &strategy,
        |(
          seed,
          client_subs,
          server_subs,
          deflate_cfg,
          req_cuts,
          resp_cuts,
          c_leftover,
          s_leftover,
          interim_count,
        )| {
          let mut rng = CountingRng(seed);
          #[allow(unused_mut)]
          let mut opts = ClientOptions::new("example.com", "/ws").with_subprotocols(&client_subs);

          #[cfg(feature = "deflate")]
          let server_deflate = {
            use crate::negotiation::{DeflateOffer, ServerDeflateConfig};
            let (c_cfg, s_cfg) = deflate_cfg;
            if let Some((s_nct, c_nct, s_bits, c_bits)) = c_cfg {
              opts = opts.with_deflate(
                DeflateOffer::new()
                  .with_server_no_context_takeover(s_nct)
                  .with_client_no_context_takeover(c_nct)
                  .with_server_max_window_bits(s_bits)
                  .with_client_max_window_bits(c_bits),
              );
            }
            s_cfg.map(|(s_nct, c_nct)| {
              ServerDeflateConfig::new()
                .with_server_no_context_takeover(s_nct)
                .with_require_client_no_context_takeover(c_nct)
            })
          };
          #[cfg(not(feature = "deflate"))]
          let _ = deflate_cfg;

          let mut client = ClientExchange::new(opts, &mut rng).expect("valid options");
          let mut req_wire = Vec::new();
          while !client.output().is_empty() {
            let take = req_cuts[0].min(client.output().len());
            req_wire.extend_from_slice(&client.output()[..take]);
            client.wrote(take);
          }
          req_wire.extend_from_slice(&c_leftover);

          let mut server = ServerExchange::new();
          let mut offset = 0usize;
          let mut upgraded = false;
          for chunk in cut_chunks(&req_wire, &req_cuts) {
            offset += chunk.len();
            match server.handle(chunk).expect("valid request") {
              ServerProgress::NeedMore => {}
              ServerProgress::Upgrade(mut pending) => {
                let view = pending.request();
                let chosen = select_subprotocol(view.subprotocols(), &server_subs);
                #[allow(unused_mut)]
                let mut accept = Accept::new().with_subprotocol(chosen);
                #[cfg(feature = "deflate")]
                if let Some(ref cfg) = server_deflate {
                  let granted =
                    crate::negotiation::accept_deflate_offer(view.extensions(), cfg);
                  accept = accept.with_deflate(granted.map(|(_, response)| response));
                }
                pending.validate_accept(&accept).expect("valid accept");
                upgraded = true;
                break;
              }
              other => prop_assert!(false, "unexpected server progress: {other:?}"),
            }
          }
          prop_assert!(upgraded);
          let mut got_c_leftover = server.take_leftover();
          got_c_leftover.extend_from_slice(&req_wire[offset..]);
          prop_assert_eq!(got_c_leftover, c_leftover);

          let server_neg = server.accept(&ExtraHeaders::new()).expect("server accept");

          let mut resp_wire = Vec::new();
          for _ in 0..interim_count {
            resp_wire.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
          }
          while !server.output().is_empty() {
            let take = resp_cuts[0].min(server.output().len());
            resp_wire.extend_from_slice(&server.output()[..take]);
            server.wrote(take);
          }
          resp_wire.extend_from_slice(&s_leftover);

          let mut resp_offset = 0usize;
          let mut client_done = None;
          for chunk in cut_chunks(&resp_wire, &resp_cuts) {
            resp_offset += chunk.len();
            match client.handle(chunk).expect("valid response") {
              ClientStep::NeedMore => {}
              ClientStep::Complete {
                negotiated,
                leftover,
                ..
              } => {
                client_done = Some((negotiated, leftover));
                break;
              }
              ClientStep::Refused { status, .. } => {
                prop_assert!(false, "unexpected refusal {status}");
              }
            }
          }
          let (c_neg, mut got_s_leftover) = client_done.expect("client must complete");
          got_s_leftover.extend_from_slice(&resp_wire[resp_offset..]);
          prop_assert_eq!(c_neg, server_neg);
          prop_assert_eq!(got_s_leftover, s_leftover);
          Ok(())
        },
      )
      .expect("proptest client vs server");
  }
}
