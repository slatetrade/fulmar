//! What stands at the other end of a stream under test: a wire in memory, and plain rustls.
//!
//! The unit tests and the integration tests both include this file, and each uses a part of it.
#![allow(dead_code)]

use fulmar_tls::{
  harness::peer,
  rustls::{
    ClientConfig, ClientSide, Connection, Error, ServerConfig, ServerSide, SideData, SliceInput,
    SupportedCipherSuite, Tcp,
    crypto::{CipherSuite, CryptoProvider, cipher::OutboundPlain},
    pki_types::ServerName,
  },
};
use futures_util::io::{AsyncRead, AsyncWrite};
use std::{
  collections::VecDeque,
  io, mem,
  pin::Pin,
  sync::{Arc, Mutex, MutexGuard},
  task::{Context, Poll, Waker},
};

/// The crypto providers of this build.
// A build has one of the two or both, which `vec!` cannot say.
#[allow(clippy::vec_init_then_push)]
pub fn providers() -> Vec<CryptoProvider> {
  let mut providers = Vec::new();
  #[cfg(feature = "tls-ring")]
  providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
  #[cfg(feature = "tls-aws-lc-rs")]
  providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
  providers
}

/// A provider with one cipher suite and nothing random, and the version of TLS that it speaks.
#[derive(Clone)]
pub struct Suite {
  pub is_tls13: bool,
  pub provider: CryptoProvider,
}

/// Every provider of this build with a suite for each record format: the first of the three is TLS
/// 1.3, and the others are TLS 1.2 with and without a nonce in the record.
pub fn suites() -> Vec<Suite> {
  let mut suites = Vec::new();
  for provider in providers() {
    let tls13 = provider.tls13_cipher_suites.iter().copied();
    let tls12 = provider.tls12_cipher_suites.iter().copied();
    for suite in tls13
      .map(SupportedCipherSuite::Tls13)
      .chain(tls12.map(SupportedCipherSuite::Tls12))
    {
      if matches!(
        suite.suite(),
        CipherSuite::TLS13_AES_128_GCM_SHA256
          | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
          | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
      ) {
        suites.push(Suite {
          is_tls13: matches!(suite, SupportedCipherSuite::Tls13(_)),
          provider: peer::frozen(&provider, suite),
        });
      }
    }
  }
  suites
}

/// Every provider of this build, once with TLS 1.3 alone and once with TLS 1.2 alone. Their key
/// exchanges and signatures are real.
pub fn versions() -> Vec<Suite> {
  let mut versions = Vec::new();
  #[cfg(feature = "tls-ring")]
  versions.extend([
    (true, fulmar_tls::rustls_ring::DEFAULT_TLS13_PROVIDER),
    (false, fulmar_tls::rustls_ring::DEFAULT_TLS12_PROVIDER),
  ]);
  #[cfg(feature = "tls-aws-lc-rs")]
  versions.extend([
    (true, fulmar_tls::rustls_aws_lc_rs::DEFAULT_TLS13_PROVIDER),
    (false, fulmar_tls::rustls_aws_lc_rs::DEFAULT_TLS12_PROVIDER),
  ]);
  versions
    .into_iter()
    .map(|(is_tls13, provider)| Suite { is_tls13, provider })
    .collect()
}

/// The part that the stream under test has in a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
  Client,
  Server,
}

pub const ROLES: [Role; 2] = [Role::Client, Role::Server];

/// Decisions that only look arbitrary. The seed gives them all.
pub struct Random(pub u64);

impl Random {
  /// A number below `bound`, which is not 0.
  pub fn below(&mut self, bound: usize) -> usize {
    // SplitMix64.
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut bits = self.0;
    bits = (bits ^ (bits >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    bits = (bits ^ (bits >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((bits ^ (bits >> 31)) % bound as u64) as usize
  }
}

/// Bytes that do not repeat within a record, so that one in the wrong place shows. Another `seed`
/// gives others.
pub fn data(seed: u32, len: usize) -> Vec<u8> {
  let mut state = seed ^ 0x9e37_79b9;
  (0..len)
    .map(|_| {
      state = state.wrapping_mul(0x0019_660d).wrapping_add(0x3c6e_f35f);
      (state >> 24) as u8
    })
    .collect()
}

/// How the bytes of one direction are cut into pieces. A piece of 0 bytes is a `Pending`.
#[derive(Default)]
struct Pieces {
  lens: Vec<usize>,
  /// After the last piece the first one follows. Otherwise the rest is one piece.
  repeats: bool,
  at: usize,
  /// How much of the present piece has passed.
  passed: usize,
}

impl Pieces {
  /// How many of the next `len` bytes pass in one call. `None`: a `Pending`.
  fn pass(&mut self, len: usize) -> Option<usize> {
    let Some(&piece) = self.lens.get(self.at) else {
      return Some(len);
    };
    let len = len.min(piece - self.passed);
    self.passed += len;
    if self.passed == piece {
      self.passed = 0;
      self.at += 1;
      if self.repeats && self.at == self.lens.len() {
        self.at = 0;
      }
    }
    (piece != 0).then_some(len)
  }
}

/// A transport in memory. Every clone is the same one, so a test keeps one and gives one away.
#[derive(Clone, Default)]
pub struct Link(Arc<Mutex<Wire>>);

#[derive(Default)]
struct Wire {
  /// What the peer has sent, and the stream has not read.
  inbound: VecDeque<u8>,
  /// Nothing follows what is in `inbound`: the peer has closed its side, or the read fails.
  inbound_end: Option<Result<(), io::ErrorKind>>,
  /// What the stream has sent, and the peer has not taken.
  outbound: Vec<u8>,
  /// What the stream has written and not flushed, if the transport keeps such bytes back.
  held: Option<Vec<u8>>,
  is_shut: bool,
  /// Nothing more is taken, and nobody is woken for it.
  is_stuck: bool,
  reads: Pieces,
  writes: Pieces,
  /// The write that goes past this many bytes more hands on those before it, and fails.
  breaks_after: Option<usize>,
  /// Who waits for the peer's bytes.
  waker: Option<Waker>,
  /// Who waits for the transport to take more bytes. Cleared on any successful write or flush,
  /// matching transports that attempt the syscall before checking their reactor.
  write_waker: Option<Waker>,
  /// Where each read has put its bytes, and how many, one entry for a call that did something.
  reads_at: Vec<(usize, usize)>,
  /// How many bytes each write has taken.
  write_lens: Vec<usize>,
}

impl Link {
  pub fn new() -> Self {
    Self::default()
  }

  /// The bytes that the stream reads come in pieces of these lengths, over and over if `repeats`.
  pub fn cut_reads(&self, lens: &[usize], repeats: bool) {
    self.wire().reads = Pieces {
      lens: lens.to_vec(),
      repeats,
      ..Pieces::default()
    };
  }

  /// The same for those that it writes.
  pub fn cut_writes(&self, lens: &[usize], repeats: bool) {
    self.wire().writes = Pieces {
      lens: lens.to_vec(),
      repeats,
      ..Pieces::default()
    };
  }

  /// Nothing that is written goes out before it is flushed.
  pub fn hold_until_flush(&self) {
    self.wire().held = Some(Vec::new());
  }

  /// The write that goes past `len` bytes more fails. It hands on those before it, and does not say
  /// so.
  pub fn break_after(&self, len: usize) {
    self.wire().breaks_after = Some(len);
  }

  /// From now on the transport takes nothing, or it goes on.
  pub fn set_stuck(&self, yes: bool) {
    self.wire().is_stuck = yes;
  }

  /// The peer sends `bytes`.
  pub fn deliver(&self, bytes: &[u8]) {
    let mut wire = self.wire();
    wire.inbound.extend(bytes);
    wake(&mut wire);
  }

  /// The peer closes its side behind what it has sent.
  pub fn end(&self) {
    self.end_with(Ok(()));
  }

  /// The same, or the transport fails there.
  pub fn end_with(&self, end: Result<(), io::ErrorKind>) {
    let mut wire = self.wire();
    wire.inbound_end = Some(end);
    wake(&mut wire);
  }

  /// What the stream has sent since the last call.
  pub fn take_sent(&self) -> Vec<u8> {
    mem::take(&mut self.wire().outbound)
  }

  /// Whether the stream has closed its side.
  pub fn is_shut(&self) -> bool {
    self.wire().is_shut
  }

  /// Notes the next reads without asking for memory.
  pub fn reserve_reads(&self, count: usize) {
    self.wire().reads_at = Vec::with_capacity(count);
  }

  /// Where each read since the last call has put its bytes, and how many.
  pub fn take_reads(&self) -> Vec<(usize, usize)> {
    mem::take(&mut self.wire().reads_at)
  }

  /// What each write has taken since the last call.
  pub fn take_write_lens(&self) -> Vec<usize> {
    mem::take(&mut self.wire().write_lens)
  }

  /// Whether a write waker is currently registered on the transport.
  pub fn has_write_waker(&self) -> bool {
    self.wire().write_waker.is_some()
  }

  /// Takes the registered write waker, if any.
  pub fn take_write_waker(&self) -> Option<Waker> {
    self.wire().write_waker.take()
  }

  fn wire(&self) -> MutexGuard<'_, Wire> {
    self.0.lock().unwrap()
  }
}

fn wake(wire: &mut Wire) {
  if let Some(waker) = wire.waker.take() {
    waker.wake();
  }
}

impl AsyncRead for Link {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    assert!(!buf.is_empty(), "a read without room says 0, as at the end");
    let wire = &mut *self.wire();
    if wire.inbound.is_empty() {
      return match wire.inbound_end {
        Some(Ok(())) => Poll::Ready(Ok(0)),
        Some(Err(kind)) => Poll::Ready(Err(kind.into())),
        None => {
          wire.waker = Some(cx.waker().clone());
          Poll::Pending
        }
      };
    }
    let Some(len) = wire.reads.pass(buf.len().min(wire.inbound.len())) else {
      cx.waker().wake_by_ref();
      return Poll::Pending;
    };
    wire.reads_at.push((buf.as_ptr().addr(), len));
    let (read, rest) = buf.split_at_mut(len);
    for (to, byte) in read.iter_mut().zip(wire.inbound.drain(..len)) {
      *to = byte;
    }
    // Whoever takes more than was read finds these.
    for byte in rest.iter_mut().take(40) {
      *byte = 0xEE;
    }
    Poll::Ready(Ok(len))
  }
}

impl AsyncWrite for Link {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    assert!(!buf.is_empty(), "nothing is written");
    let wire = &mut *self.wire();
    assert!(
      !wire.is_shut,
      "{} bytes are written behind the end",
      buf.len()
    );
    if wire.is_stuck {
      wire.write_waker = Some(cx.waker().clone());
      return Poll::Pending;
    }
    let Some(len) = wire.writes.pass(buf.len()) else {
      wire.write_waker = Some(cx.waker().clone());
      cx.waker().wake_by_ref();
      return Poll::Pending;
    };
    wire.write_waker = None;
    if let Some(left) = &mut wire.breaks_after {
      if len > *left {
        wire.outbound.extend_from_slice(&buf[..*left]);
        *left = 0;
        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
      }
      *left -= len;
    }
    let to = wire.held.as_mut().unwrap_or(&mut wire.outbound);
    to.extend_from_slice(&buf[..len]);
    wire.write_lens.push(len);
    Poll::Ready(Ok(len))
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    let wire = &mut *self.wire();
    wire.write_waker = None;
    if let Some(held) = &mut wire.held {
      wire.outbound.append(held);
    }
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.wire().is_shut = true;
    self.poll_flush(cx)
  }
}

/// The other end of a connection: plain rustls, which knows nothing of the stream under test.
pub trait Peer: Send {
  /// Reads what has arrived, and gives the answer. Once it has refused something it reads nothing.
  fn read(&mut self, bytes: &[u8]) -> Vec<u8>;
  /// Seals `data`.
  fn write(&mut self, data: &[u8]) -> Vec<u8>;
  /// Renews its keys, and asks for the same in return. Nothing under TLS 1.2.
  fn refresh_keys(&mut self) -> Vec<u8>;
  /// Its closure alert.
  fn close(&mut self) -> Vec<u8>;
  /// All the application data that it could open.
  fn opened(&self) -> &[u8];
  /// Whether a closure alert has arrived.
  fn is_closed(&self) -> bool;
  fn is_handshaking(&self) -> bool;
  fn error(&self) -> Option<&Error>;
}

struct Plain<S: SideData> {
  conn: Connection<S, Tcp>,
  /// The hello of a client, which it gives with its first answer.
  hello: Vec<u8>,
  input: Vec<u8>,
  opened: Vec<u8>,
  is_closed: bool,
  error: Option<Error>,
}

impl<S: SideData> Plain<S> {
  fn new(conn: Connection<S, Tcp>, hello: Vec<u8>) -> Self {
    Self {
      conn,
      hello,
      input: Vec::new(),
      opened: Vec::new(),
      is_closed: false,
      error: None,
    }
  }
}

impl<S: SideData> Peer for Plain<S>
where
  Connection<S, Tcp>: Send,
{
  fn read(&mut self, bytes: &[u8]) -> Vec<u8> {
    let mut answer = mem::take(&mut self.hello);
    if self.error.is_some() {
      return answer;
    }
    self.input.extend_from_slice(bytes);
    let mut input = SliceInput::new(&mut self.input);
    let state = self
      .conn
      .read_tls(&mut input, &mut answer)
      .handle_all(&mut self.opened);
    let used = input.into_used();
    self.input.drain(..used);
    match state {
      Ok(state) => self.is_closed |= state.peer_has_closed(),
      Err(error) => self.error = Some(error),
    }
    answer
  }

  fn write(&mut self, data: &[u8]) -> Vec<u8> {
    let mut sealed = Vec::new();
    let plaintext = OutboundPlain::from(data);
    self.conn.write(plaintext, &mut sealed).unwrap();
    sealed
  }

  fn refresh_keys(&mut self) -> Vec<u8> {
    let mut sealed = Vec::new();
    match self.conn.refresh_traffic_keys(&mut sealed) {
      Ok(()) | Err(Error::HandshakeNotComplete) => sealed,
      Err(error) => panic!("{error}"),
    }
  }

  fn close(&mut self) -> Vec<u8> {
    let mut sealed = Vec::new();
    self.conn.send_close_notify(&mut sealed).unwrap();
    sealed
  }

  fn opened(&self) -> &[u8] {
    &self.opened
  }

  fn is_closed(&self) -> bool {
    self.is_closed
  }

  fn is_handshaking(&self) -> bool {
    self.conn.is_handshaking()
  }

  fn error(&self) -> Option<&Error> {
    self.error.as_ref()
  }
}

/// A server of plain rustls.
pub fn server(config: ServerConfig) -> Box<dyn Peer> {
  let conn = Connection::<ServerSide, Tcp>::new(Arc::new(config)).unwrap();
  Box::new(Plain::new(conn, Vec::new()))
}

/// A client of plain rustls that asks for the server `name`.
pub fn client(config: ClientConfig, name: ServerName<'static>) -> Box<dyn Peer> {
  let mut hello = Vec::new();
  let conn: Connection<ClientSide, Tcp> = Arc::new(config).connect(name).build(&mut hello).unwrap();
  Box::new(Plain::new(conn, hello))
}
