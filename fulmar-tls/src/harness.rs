//! A test bench for receive windows.
//!
//! Code that implements [`RxBuf`], or moves such a window, decides which bytes a
//! connection takes for authenticated plaintext. This module plays recorded TLS
//! servers to a client whose window is the one under test. It cuts what the
//! server sent at every byte, and moves the window and consumes the plaintext at
//! arbitrary moments. The plaintext, and what the client sends, must not depend
//! on any of that.
//!
//! ```text
//! impl Manager for MyWindow { ... }
//!
//! let sessions = Session::record_all(&fulmar_tls::rustls_ring::DEFAULT_PROVIDER)?;
//! check(&sessions, MyWindow::new)?;
//! ```

pub mod peer;

use crate::{
  error::RecordIoError,
  record_io::RecordIo,
  rx::{Eof, RxBuf, RxEvent},
  wire,
};
use core::{fmt, mem};
use peer::pump;
use rustls::{
  ClientConfig, Connection, Error, ServerSide, SupportedCipherSuite, Tcp,
  crypto::{CipherSuite, CryptoProvider, cipher::OutboundPlain},
};
use std::{format, string::String, sync::Arc, vec::Vec};

/// The window under test, and what its driver does to it between two calls.
pub trait Manager: RxBuf {
  /// Appends received bytes at the window's end, and makes room for them first
  /// when it has to.
  fn receive(&mut self, bytes: &[u8]);

  /// Notes that the transport reported the end of the stream.
  fn finish(&mut self);

  /// Moves the window in one of the ways that this manager has: compact,
  /// relocate, carry into another buffer, and so on. Any `choice` must do.
  fn rearrange(&mut self, choice: u32);
}

/// What a driver decides while one session is played.
pub trait Script: fmt::Debug {
  /// How many bytes arrive next, of the `left` that are still to come. At least
  /// one does. `missing` is how many the next record needs, when that is known.
  fn receive(&mut self, missing: Option<usize>, left: usize) -> usize;

  /// How many of the `len` plaintext bytes the protocol core consumes.
  fn consume(&mut self, len: usize) -> usize;

  /// Whether the window moves now, and the choice for [`Manager::rearrange`].
  fn rearrange(&mut self) -> Option<u32>;
}

/// Scripts that consume everything at once, and never move the window.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum Pace {
  /// Everything arrives in one piece.
  Whole,
  /// The first piece has this many bytes, and the second has the rest.
  Split(usize),
  /// Every piece has this many bytes.
  Pieces(usize),
  /// Every piece is what the next record needs, or one byte when that is not
  /// known.
  Exact,
}

impl Script for Pace {
  fn receive(&mut self, missing: Option<usize>, left: usize) -> usize {
    match self {
      Self::Whole => left,
      Self::Split(first) => mem::replace(first, left),
      Self::Pieces(len) => *len,
      Self::Exact => missing.unwrap_or(1),
    }
  }

  fn consume(&mut self, len: usize) -> usize {
    len
  }

  fn rearrange(&mut self) -> Option<u32> {
    None
  }
}

/// A script of arbitrary decisions. The seed gives them all.
#[derive(Clone, Debug)]
pub struct Random {
  seed: u64,
  state: u64,
}

impl Random {
  /// The script of `seed`.
  pub const fn new(seed: u64) -> Self {
    Self { seed, state: seed }
  }

  /// SplitMix64.
  fn next(&mut self) -> u64 {
    self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut bits = self.state;
    bits = (bits ^ (bits >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    bits = (bits ^ (bits >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    bits ^ (bits >> 31)
  }

  /// A number below `bound`, and 0 when there is none.
  fn below(&mut self, bound: usize) -> usize {
    let bound = u64::try_from(bound).unwrap_or(u64::MAX);
    let number = self.next().checked_rem(bound).unwrap_or(0);
    usize::try_from(number).unwrap_or(0)
  }
}

impl Script for Random {
  fn receive(&mut self, missing: Option<usize>, left: usize) -> usize {
    // One size for the whole session, so that some see single bytes only and
    // others several records in each piece. While much is left, the pieces are
    // larger: `Pace::Pieces` plays the long sessions byte by byte, and once is
    // enough.
    let most = match self.seed.checked_rem(7) {
      Some(0) => 1,
      Some(1) => 4,
      Some(2) => 40,
      Some(3) => 600,
      Some(4) => 1_500,
      Some(5) => 20_000,
      _ => missing.unwrap_or(9),
    };
    self.below(most.max(left / 2_000)).saturating_add(1)
  }

  fn consume(&mut self, len: usize) -> usize {
    match self.below(4) {
      0 => 0,
      1 => self.below(len),
      _ => len,
    }
  }

  fn rearrange(&mut self) -> Option<u32> {
    let choice = self.next();
    choice.is_multiple_of(4).then_some((choice >> 32) as u32)
  }
}

/// One recorded conversation: what a server sent, and what that comes to.
///
/// The recording is made by a client and a server of plain rustls, so what is
/// expected of `RecordIo` does not come from `RecordIo`.
pub struct Session {
  name: String,
  /// The ciphers of the recorded server, which nobody uses any more. Some of them
  /// live for ever, and a leak checker reports what nobody points to.
  _ciphers: CryptoProvider,
  config: Arc<ClientConfig>,
  wire: Vec<u8>,
  plaintext: Vec<u8>,
  out: Vec<u8>,
  end: Eof,
}

/// What playing a session came to.
#[derive(Debug)]
pub struct Outcome {
  /// The plaintext, in the order in which it was consumed.
  pub plaintext: Vec<u8>,
  /// All that the client wrote, its ClientHello first.
  pub out: Vec<u8>,
  /// How it ended.
  pub end: End,
}

/// How playing a session ended.
#[non_exhaustive]
#[derive(Debug, PartialEq)]
pub enum End {
  /// The stream ended.
  Eof(Eof),
  /// `RecordIo` refused.
  Failed(RecordIoError),
  /// `RecordIo` broke a promise.
  Broken(&'static str),
}

/// A session that came to something else than was recorded.
pub struct Failure(String);

impl fmt::Display for Failure {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

/// The same text as `Display`, because that is what a test prints when it
/// returns an error.
impl fmt::Debug for Failure {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl core::error::Error for Failure {}

/// What the server of a recording does after the handshake.
enum Act {
  /// Seals this many bytes in one call.
  Data(usize),
  /// Renews its keys, and asks the client to do the same. Nothing under TLS 1.2.
  KeyUpdate,
  /// Sends a close_notify.
  Close,
}

/// What a recording is made of.
struct Shape {
  name: &'static str,
  /// The lengths of the server's certificates.
  chain: &'static [usize],
  /// The server's largest record.
  record: Option<usize>,
  /// Whether the server sends empty records and padding.
  chatty: bool,
  acts: &'static [Act],
  end: Eof,
}

/// The first three are short enough to be cut at every byte.
const SHAPES: &[Shape] = &[
  Shape {
    name: "messages",
    chain: &[64],
    record: None,
    chatty: true,
    acts: &[
      Act::Data(1),
      Act::Data(2),
      Act::Data(17),
      Act::Data(40),
      Act::KeyUpdate,
      Act::Data(300),
      Act::Data(5),
      Act::Data(700),
      Act::Data(3),
      Act::Close,
    ],
    end: Eof::CloseNotify,
  },
  // Every handshake message spans records, and several share one.
  Shape {
    name: "small records",
    chain: &[500, 90],
    record: Some(64),
    chatty: false,
    acts: &[Act::Data(150), Act::KeyUpdate, Act::Data(30), Act::Close],
    end: Eof::CloseNotify,
  },
  Shape {
    name: "truncated",
    chain: &[64],
    record: None,
    chatty: false,
    acts: &[Act::Data(50), Act::Data(9)],
    end: Eof::Truncated,
  },
  Shape {
    name: "bulk",
    chain: &[40_000, 3_000],
    record: None,
    chatty: true,
    acts: &[
      Act::Data(16_367),
      Act::Data(16_384),
      Act::Data(40_000),
      Act::Data(100),
      Act::Data(1),
      Act::KeyUpdate,
      Act::Data(33_000),
      Act::Close,
    ],
    end: Eof::CloseNotify,
  },
];

/// One suite for each record format that the first-party providers have.
const SUITES: [CipherSuite; 3] = [
  CipherSuite::TLS13_AES_128_GCM_SHA256,
  CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
  CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// A recording of up to this many bytes is cut at every one of them.
const CUT_EVERYWHERE: usize = 8_192;

/// How many arbitrary scripts each session is played with.
const RANDOM_SCRIPTS: u64 = 98;

impl Session {
  /// Records every session, with the ciphers of `provider`.
  ///
  /// The key exchange and the random source are replaced by fixed ones, because
  /// a recorded server can only be played to a client that says the same as the
  /// recorded one.
  ///
  /// # Errors
  ///
  /// The error of rustls, when one side refuses the other.
  pub fn record_all(provider: &CryptoProvider) -> Result<Vec<Self>, Error> {
    let tls13 = provider
      .tls13_cipher_suites
      .iter()
      .copied()
      .map(SupportedCipherSuite::Tls13);
    let tls12 = provider
      .tls12_cipher_suites
      .iter()
      .copied()
      .map(SupportedCipherSuite::Tls12);

    let mut sessions = Vec::new();
    for suite in tls13.chain(tls12) {
      if SUITES.contains(&suite.suite()) {
        for shape in SHAPES {
          sessions.push(Self::record(shape, provider, suite)?);
        }
      }
    }
    Ok(sessions)
  }

  fn record(
    shape: &Shape,
    provider: &CryptoProvider,
    suite: SupportedCipherSuite,
  ) -> Result<Self, Error> {
    let provider = peer::frozen(provider, suite);
    let config = Arc::new(peer::client_config(provider.clone())?);
    let ciphers = if shape.chatty {
      peer::chatty(&provider)
    } else {
      provider
    };
    let mut server = peer::server_config(ciphers.clone(), shape.chain)?;
    server.max_fragment_size = shape.record;

    let mut out = Vec::new();
    let mut client = config.connect(peer::server_name()).build(&mut out)?;
    let mut server = Connection::<ServerSide, Tcp>::new(Arc::new(server))?;

    let mut wire = Vec::new();
    let mut plaintext = Vec::new();
    let mut to_server = out.clone();
    let mut to_client = Vec::new();

    // A full handshake takes two turns.
    for _ in 0..2 {
      let sent = pump(&mut server, &mut to_server, &mut Vec::new())?;
      wire.extend_from_slice(&sent);
      to_client.extend_from_slice(&sent);
      let answer = pump(&mut client, &mut to_client, &mut plaintext)?;
      out.extend_from_slice(&answer);
      to_server.extend_from_slice(&answer);
    }
    if client.is_handshaking() || server.is_handshaking() {
      return Err(Error::HandshakeNotComplete);
    }

    let mut source = Random::new(1);
    let mut written = Vec::new();
    for act in shape.acts {
      let mut sent = Vec::new();
      match act {
        Act::Data(len) => {
          let data: Vec<u8> = (0..*len).map(|_| source.next() as u8).collect();
          server.write(OutboundPlain::from(&data), &mut sent)?;
          written.extend_from_slice(&data);
        }
        Act::KeyUpdate if matches!(suite, SupportedCipherSuite::Tls13(_)) => {
          server.refresh_traffic_keys(&mut sent)?;
        }
        Act::KeyUpdate => {}
        Act::Close => server.send_close_notify(&mut sent)?,
      }
      wire.extend_from_slice(&sent);
      to_client.extend_from_slice(&sent);
      let answer = pump(&mut client, &mut to_client, &mut plaintext)?;
      out.extend_from_slice(&answer);
    }
    if plaintext != written {
      return Err(Error::Unreachable("rustls lost application data"));
    }

    Ok(Self {
      name: format!("{} under {:?}", shape.name, suite.suite()),
      _ciphers: ciphers,
      config,
      wire,
      plaintext,
      out,
      end: shape.end,
    })
  }

  /// What the session is, for a message.
  pub fn name(&self) -> &str {
    &self.name
  }

  /// All that the server sent.
  pub fn wire(&self) -> &[u8] {
    &self.wire
  }

  /// All the application data that the server sent.
  pub fn plaintext(&self) -> &[u8] {
    &self.plaintext
  }

  /// Plays `wire` to a fresh client whose window is `window`, as `script` says.
  ///
  /// `wire` need not be the recorded one. Whatever a changed one comes to, its
  /// plaintext must be the beginning of the recorded plaintext: nobody without
  /// the keys can make a client accept anything else.
  pub fn play<M, S>(&self, wire: &[u8], window: &mut M, script: &mut S) -> Outcome
  where
    M: Manager + ?Sized,
    S: Script + ?Sized,
  {
    let mut plaintext = Vec::new();
    let mut out = Vec::new();
    let end = match self.run(wire, window, script, &mut plaintext, &mut out) {
      Ok(end) => end,
      Err(error) => End::Failed(error),
    };
    Outcome {
      plaintext,
      out,
      end,
    }
  }

  fn run<M, S>(
    &self,
    mut wire: &[u8],
    window: &mut M,
    script: &mut S,
    plaintext: &mut Vec<u8>,
    out: &mut Vec<u8>,
  ) -> Result<End, RecordIoError>
  where
    M: Manager + ?Sized,
    S: Script + ?Sized,
  {
    let mut client = RecordIo::client(&self.config, peer::server_name(), None, out)?;
    // Each turn takes in a byte or a record, except a few at both ends.
    for _ in 0..wire.len().saturating_mul(2).saturating_add(64) {
      let event = client.process(window, out)?;
      if !wire::is_whole(out) {
        return Ok(End::Broken("`out` does not end with a whole record"));
      }

      let len = window.window().len();
      let asks = match event {
        RxEvent::NeedInput(need) => Some(need.min_window()),
        RxEvent::PeerClosed => Some(None),
        _ => None,
      };
      let ended = matches!(event, RxEvent::Eof(_));

      let available = client.plaintext_len();
      let taken = if ended {
        available
      } else {
        script.consume(available).min(available)
      };
      let Some(consumed) = client.plaintext_mut(window).get(..taken) else {
        return Ok(End::Broken("the window is shorter than its plaintext"));
      };
      plaintext.extend_from_slice(consumed);
      client.consume(window, taken)?;

      if let RxEvent::Eof(end) = event {
        return Ok(End::Eof(end));
      }
      if let Some(choice) = script.rearrange() {
        window.rearrange(choice);
      }
      if let Some(min_window) = asks {
        if wire.is_empty() {
          window.finish();
          continue;
        }
        if min_window.is_some_and(|min_window| min_window <= len) {
          return Ok(End::Broken("`min_window` asks for no more than there is"));
        }
        let missing = min_window.map(|min_window| min_window.saturating_sub(len));
        let count = script.receive(missing, wire.len()).max(1);
        let (now, later) = wire.split_at_checked(count).unwrap_or((wire, &[]));
        window.receive(now);
        wire = later;
      }
    }
    Ok(End::Broken("no progress"))
  }

  /// Plays the recorded server, and compares what that comes to with the
  /// recording.
  ///
  /// # Errors
  ///
  /// [`Failure`], which names the session and the script.
  pub fn check<M, S>(&self, window: &mut M, script: &mut S) -> Result<(), Failure>
  where
    M: Manager + ?Sized,
    S: Script + ?Sized,
  {
    let description = format!("{script:?}");
    let outcome = self.play(&self.wire, window, script);
    let wrong = if outcome.end != End::Eof(self.end) {
      format!("ended with {:?} and not {:?}", outcome.end, self.end)
    } else if outcome.plaintext != self.plaintext {
      let same = outcome
        .plaintext
        .iter()
        .zip(&self.plaintext)
        .take_while(|(got, expected)| got == expected)
        .count();
      format!(
        "came to {} plaintext bytes, of which {same} are right, and not {}",
        outcome.plaintext.len(),
        self.plaintext.len()
      )
    } else if outcome.out != self.out {
      format!(
        "sent {} bytes that are not the {} recorded ones",
        outcome.out.len(),
        self.out.len()
      )
    } else {
      return Ok(());
    };
    Err(Failure(format!(
      "session `{}`, script {description}: {wrong}",
      self.name
    )))
  }
}

/// Plays every session with every script to a window that `fresh` makes.
///
/// - In one piece, byte by byte, and in pieces of what the next record needs.
/// - In two pieces, cut at every byte, when the recording is short.
/// - With arbitrary pieces, moves of the window and amounts consumed.
///
/// # Errors
///
/// The first [`Failure`].
pub fn check<M: Manager>(
  sessions: &[Session],
  mut fresh: impl FnMut() -> M,
) -> Result<(), Failure> {
  for session in sessions {
    for mut pace in [Pace::Whole, Pace::Pieces(1), Pace::Exact] {
      session.check(&mut fresh(), &mut pace)?;
    }
    if session.wire.len() <= CUT_EVERYWHERE {
      for first in 1..session.wire.len() {
        session.check(&mut fresh(), &mut Pace::Split(first))?;
      }
    }
    for seed in 0..RANDOM_SCRIPTS {
      session.check(&mut fresh(), &mut Random::new(seed))?;
    }
  }
  Ok(())
}
