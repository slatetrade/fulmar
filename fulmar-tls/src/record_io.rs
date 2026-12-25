//! The record layer of one connection, and the step that carries out the
//! cursor's plans.

#[cfg(feature = "rustls")]
use crate::tls::Tls;
use crate::{
  cursor::{Plan, Shift, Span},
  error::{ConsumeOverrun, RecordIoError, Refusal, WindowShrunk},
  rx::{AdvanceRefused, Eof, NeedInput, RxBuf, RxEvent},
  wire::WholeRecords,
};
use core::fmt;
use std::vec::Vec;
#[cfg(feature = "rustls")]
use std::{boxed::Box, sync::Arc};

/// The record layer of one connection.
///
/// It touches no socket. The driver receives into a window ([`RxBuf`]), and
/// sends what `out` gains.
///
/// # The receive side
///
/// 1. Append received bytes to the window.
/// 2. Call [`process`](Self::process) until it answers
///    [`NeedInput`](RxEvent::NeedInput). It opens at most one record of
///    application data for each call.
/// 3. On [`Plaintext`](RxEvent::Plaintext), offer
///    [`plaintext_mut`](Self::plaintext_mut) to the protocol core, and
///    [`consume`](Self::consume) what the core took. The rest stays, and the
///    next record's plaintext joins it.
///
/// # The sending side
///
/// [`seal`](Self::seal) appends records to the caller's `out`. `process`
/// appends to it as well: a handshake, and alerts. So **send what `out` gained
/// after every call, also after one that failed,** and send it in order. After
/// every call, `out` ends with a whole record.
///
/// # Closing
///
/// - Dropping a `RecordIo` writes nothing, at any moment. A driver that must
///   abort drops it and resets the socket.
/// - After [`send_close_notify`](Self::send_close_notify) the `RecordIo` may be
///   dropped while the socket lives on. What the peer still sends can be read
///   and thrown away without opening it.
#[non_exhaustive]
pub enum RecordIo {
  /// Plaintext: the window's bytes are the application's bytes.
  Passthrough(Passthrough),
  /// TLS over rustls.
  #[cfg(feature = "rustls")]
  #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
  Tls(Box<Tls>),
}

impl RecordIo {
  /// A plaintext connection.
  #[inline]
  pub const fn passthrough() -> Self {
    Self::Passthrough(Passthrough {
      len: 0,
      refused: None,
    })
  }

  /// Starts a TLS client, and appends its ClientHello to `out`.
  ///
  /// `alpn` is the list of protocols to offer on this connection. `None` offers
  /// the list of `config`, and an empty list offers none.
  ///
  /// The certificate is verified inside [`process`](Self::process), with the
  /// verifier of `config`.
  ///
  /// # A crypto provider of your own
  ///
  /// When a provider's `RecordEncrypter::encrypt` fails, whatever it had
  /// appended is still in `out`, and the driver sends `out` even after an error.
  /// So **an `encrypt` that fails must leave nothing readable in the buffer.**
  ///
  /// `RecordIo` removes and wipes what it can recognise: a record that is not
  /// complete, and the last record of a failed [`seal`](Self::seal). Two kinds of
  /// leftover look like sealed records, and stay:
  ///
  /// - in a handshake, a record of full length, when `encrypt` fails with any
  ///   error but `EncryptError`;
  /// - in a `seal`, a record of full length with further bytes behind it.
  ///
  /// The two providers that this crate re-exports are not known to fail at all.
  ///
  /// # Errors
  ///
  /// - [`InvalidAlpn`](RecordIoError::InvalidAlpn) when an id has no bytes or
  ///   more than 255, or when the list exceeds
  ///   [`MAX_ALPN_BYTES`](crate::MAX_ALPN_BYTES). This covers the list of
  ///   `config` as well.
  /// - [`Tls`](RecordIoError::Tls) when rustls refuses the configuration or the
  ///   name.
  ///
  /// `out` is then as it was.
  #[cfg(feature = "rustls")]
  #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
  pub fn client(
    config: &Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
    alpn: Option<&[&[u8]]>,
    out: &mut Vec<u8>,
  ) -> Result<Self, RecordIoError> {
    let tls = Tls::client(config, name, alpn, out)?;
    Ok(Self::Tls(Box::new(tls)))
  }

  /// Starts a TLS server. It appends nothing, because the client speaks first.
  ///
  /// The certificate, the protocols, the verifier of client certificates and the
  /// sessions are those of `config`. [`process`](Self::process) answers the
  /// client's messages.
  ///
  /// - **At [`Established`](RxEvent::Established), send what `out` gained before
  ///   you do anything else.** A client of TLS 1.2 waits for it.
  /// - A client that nobody knows yet costs a key exchange, a signature, and a
  ///   window of up to
  ///   [`MAX_TLS_PENDING_SERVER`](crate::MAX_TLS_PENDING_SERVER) bytes and one
  ///   record more. The driver limits how many handshakes run at a time, and how
  ///   long each may take.
  ///
  /// # Who the client is
  ///
  /// `Established` means that the client is who a configuration demanded: this
  /// one in a full handshake, and in a resumed one **the configuration that made
  /// the session.** rustls takes up a session from every configuration that
  /// shares `session_storage` or `ticketer` with this one, and checks only that
  /// the session has an identity where one is demanded. So **configurations with
  /// different verifiers, or with different certificates, never share a store or
  /// a ticketer.** `ServerConfig::clone` shares both. A clone that gets another
  /// verifier or another certificate gets a store and a ticketer of its own too.
  ///
  /// **The verifier does not run again when a session is resumed.** The identity
  /// is that of the first handshake. A resumed handshake makes new sessions with
  /// a new life, and they carry the same identity. So a certificate that was
  /// revoked since the first handshake gets in for as long as its client comes
  /// back before its newest session ends (24 hours in a store), until the
  /// certificate itself expires. With a verifier that gives the identity no
  /// `expiry`, it gets in without end. Only a session of TLS 1.2 is not made anew
  /// if the configuration has no `ticketer`, and ends 24 hours after its first
  /// handshake.
  ///
  /// If you cannot accept that, do one of two things:
  ///
  /// - turn resumption off, with
  ///   `session_storage = Arc::new(NoServerSessionStorage {})` and no `ticketer`;
  /// - let your verifier give the identity a shorter `expiry`, which every later
  ///   session keeps.
  ///
  /// # Which protocol
  ///
  /// Under `AlpnPolicy::Lax`, which is the default, a client that offers no
  /// protocol is let in, and [`alpn`](Self::alpn) is then `None`. Do not take
  /// that for one of your protocols. A listener that speaks one protocol alone
  /// sets `AlpnPolicy::Strict`.
  ///
  /// # A crypto provider of your own
  ///
  /// What [`client`](Self::client) says under this heading holds here too.
  ///
  /// # Errors
  ///
  /// - [`EarlyDataEnabled`](RecordIoError::EarlyDataEnabled) when
  ///   `max_early_data_size` is not 0.
  /// - [`InvalidAlpn`](RecordIoError::InvalidAlpn) for a list of `config` that
  ///   `client` would refuse as well.
  /// - [`Tls`](RecordIoError::Tls) when rustls refuses the configuration.
  #[cfg(feature = "rustls")]
  #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
  pub fn server(config: &Arc<rustls::ServerConfig>) -> Result<Self, RecordIoError> {
    Ok(Self::Tls(Box::new(Tls::server(config)?)))
  }

  /// Opens what the window holds, up to the next record of application data.
  ///
  /// It may append to `out`: the next flight of a handshake, or an alert.
  ///
  /// # Errors
  ///
  /// - `Tls` when rustls refuses what the peer sent, or when an answer to it
  ///   cannot be sealed. This ends the receive side. Plaintext that was placed
  ///   before stays, and can be consumed.
  /// - Any other error means that the window is not the one that the last call
  ///   left, or that the peer sent too much without completing a message. From
  ///   then on [`plaintext_len`](Self::plaintext_len) is 0, and
  ///   [`consume`](Self::consume) fails in the same way.
  ///
  /// Every error repeats in later calls.
  pub fn process<B: RxBuf + ?Sized>(
    &mut self,
    buf: &mut B,
    out: &mut Vec<u8>,
  ) -> Result<RxEvent, RecordIoError> {
    match self {
      Self::Passthrough(plain) => {
        let _ = out;
        plain.process(buf)
      }
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.process(buf, out),
    }
  }

  /// How many plaintext bytes are at the window's front.
  #[inline]
  pub fn plaintext_len(&self) -> usize {
    match self {
      Self::Passthrough(plain) => plain.plaintext_len(),
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.plaintext_len(),
    }
  }

  /// The plaintext at the front of `buf`'s window.
  ///
  /// The slice is empty when the window is not the one that the last call left.
  /// The next call then says why.
  #[inline]
  pub fn plaintext_mut<'b, B: RxBuf + ?Sized>(&self, buf: &'b mut B) -> &'b mut [u8] {
    match self {
      Self::Passthrough(plain) => plain.plaintext_mut(buf),
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.plaintext_mut(buf),
    }
  }

  /// Drops the first `n` plaintext bytes from the window.
  ///
  /// # Errors
  ///
  /// [`ConsumeOverrun`](RecordIoError::ConsumeOverrun) when there are fewer, and
  /// the errors of [`process`](Self::process) that concern the window. They
  /// repeat in later calls.
  pub fn consume<B: RxBuf + ?Sized>(&mut self, buf: &mut B, n: usize) -> Result<(), RecordIoError> {
    match self {
      Self::Passthrough(plain) => plain.consume(buf, n),
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.consume(buf, n),
    }
  }

  /// Seals the slices of `plaintext`, one after the other, into records at the
  /// end of `out`.
  ///
  /// The slices are gathered: a record may hold the end of one and the beginning
  /// of the next. An empty plaintext appends nothing.
  ///
  /// `out` does not grow when it has
  /// [`sealed_capacity`](crate::sealed_capacity)`(n)` bytes to spare for `n`
  /// bytes of plaintext. Two rare records are not in that number: the answer to
  /// the peer's key update, and a key update of our own near the limit of a key.
  ///
  /// # Errors
  ///
  /// `Tls`. A call before [`Established`](RxEvent::Established), or after
  /// `send_close_notify`, is refused and changes nothing. So is one after rustls
  /// ended the receive side, and one whose records no `Vec` could hold. A server
  /// whose configuration has `send_half_rtt_data` is the exception: rustls lets it
  /// seal after its first flight already, when the client has not proven yet who it
  /// is.
  ///
  /// Every other failure ends the sending side, and repeats in later calls. What the
  /// failed record left in `out` is removed and wiped. So `out` holds only
  /// records that are sealed, if the crypto provider keeps the rule that
  /// `RecordIo::client` sets for one of your own.
  pub fn seal(&mut self, plaintext: &[&[u8]], out: &mut Vec<u8>) -> Result<Sealed, RecordIoError> {
    match self {
      Self::Passthrough(_) => {
        let _ = (plaintext, out);
        Ok(Sealed::Passthrough)
      }
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.seal(plaintext, out),
    }
  }

  /// Appends a close_notify alert to `out`, which ends our side of the stream.
  ///
  /// The peer may go on sending, and `process` goes on reading. A passthrough
  /// appends nothing.
  ///
  /// # Errors
  ///
  /// `Tls` when the sending side has failed.
  pub fn send_close_notify(&mut self, out: &mut Vec<u8>) -> Result<(), RecordIoError> {
    match self {
      Self::Passthrough(_) => {
        let _ = out;
        Ok(())
      }
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.send_close_notify(out),
    }
  }

  /// Appends a key update to `out`, which renews the keys of both directions.
  ///
  /// rustls renews keys by itself before their limit, so this is only for a
  /// connection that will be idle for long. A passthrough appends nothing.
  ///
  /// Call it before [`send_close_notify`](Self::send_close_notify): the peer
  /// ignores whatever follows a close_notify.
  ///
  /// # Errors
  ///
  /// `Tls`. Under TLS 1.2, and before the handshake is complete, the call is
  /// refused and changes nothing. Every other failure ends the sending side.
  pub fn refresh_keys(&mut self, out: &mut Vec<u8>) -> Result<(), RecordIoError> {
    match self {
      Self::Passthrough(_) => {
        let _ = out;
        Ok(())
      }
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.refresh_keys(out),
    }
  }

  /// How much application data the peer can have read out of `sealed`.
  ///
  /// `sealed` is what the transport took so far, of the bytes that
  /// [`seal`](Self::seal) appended. It has to begin with a record: the first of a
  /// `seal`, or the one that follows an earlier answer's
  /// [`wire_len`](WholeRecords::wire_len). **Leave out what `client` and
  /// [`process`](Self::process) appended.** The records of a handshake would
  /// count as if they were data.
  ///
  /// Only whole records count, because nobody can open a part of one. The answer
  /// is never too small. So when it is 0, no request in `sealed` has been read,
  /// and each may be sent again on another connection.
  ///
  /// It can be too large. A key update counts as if it were data, and `seal`
  /// puts one in front of the data when the peer has asked for it. Under a cipher
  /// suite that this crate does not know, the tags count too. Once all of a
  /// `seal` has been sent, the caller knows the right number by itself.
  ///
  /// For a passthrough, every byte of `sealed` counts.
  #[inline]
  pub fn plaintext_in(&self, sealed: &[u8]) -> WholeRecords {
    match self {
      Self::Passthrough(_) => WholeRecords::unsealed(sealed.len()),
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.plaintext_in(sealed),
    }
  }

  /// How much plaintext one full record of this connection carries.
  ///
  /// With the default fragment size this is 16 367 bytes under TLS 1.3, 16 360
  /// under TLS 1.2 with AES-GCM, and 16 368 under TLS 1.2 with
  /// ChaCha20-Poly1305. A driver that seals bulk data in multiples of it leaves
  /// no short record.
  ///
  /// `None` before the handshake is complete, for a passthrough, and for any
  /// other cipher suite.
  #[inline]
  pub fn record_plaintext_limit(&self) -> Option<usize> {
    match self {
      Self::Passthrough(_) => None,
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.record_plaintext_limit(),
    }
  }

  /// Whether the handshake is still going on. Never for a passthrough.
  #[inline]
  pub fn is_handshaking(&self) -> bool {
    match self {
      Self::Passthrough(_) => false,
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.is_handshaking(),
    }
  }

  /// The protocol that both sides agreed on.
  ///
  /// `None` when they agreed on none, for a passthrough, and as long as the
  /// handshake goes on: until then the answer could be an attacker's.
  #[inline]
  pub fn alpn(&self) -> Option<&[u8]> {
    match self {
      Self::Passthrough(_) => None,
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.alpn(),
    }
  }

  /// Whether the peer's close_notify arrived. Never for a passthrough.
  #[inline]
  pub fn peer_closed(&self) -> bool {
    match self {
      Self::Passthrough(_) => false,
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.peer_closed(),
    }
  }

  /// The TLS connection, if this is one.
  #[cfg(feature = "rustls")]
  #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
  #[inline]
  pub fn as_tls(&self) -> Option<&Tls> {
    match self {
      Self::Passthrough(_) => None,
      Self::Tls(tls) => Some(tls),
    }
  }
}

/// Offsets and flags, and never a byte of the connection.
impl fmt::Debug for RecordIo {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Passthrough(plain) => plain.fmt(f),
      #[cfg(feature = "rustls")]
      Self::Tls(tls) => tls.fmt(f),
    }
  }
}

/// Where a sealed plaintext went.
#[must_use]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealed {
  /// The connection is plaintext, and nothing was written. Send the slices as
  /// they are.
  Passthrough,
  /// The records are at the end of `out`.
  Encrypted,
}

/// A plaintext connection: every byte of the window is plaintext.
pub struct Passthrough {
  /// The window's length, as the last call left it.
  len: usize,
  /// The first refusal, which sticks.
  refused: Option<Refusal>,
}

impl Passthrough {
  fn process<B: RxBuf + ?Sized>(&mut self, buf: &mut B) -> Result<RxEvent, RecordIoError> {
    let len = self.enter(buf)?;
    if len > self.len {
      self.len = len;
      return Ok(RxEvent::Plaintext);
    }
    Ok(if buf.eof() {
      RxEvent::Eof(Eof::Plain)
    } else {
      RxEvent::NeedInput(NeedInput::new(None))
    })
  }

  #[inline]
  fn plaintext_len(&self) -> usize {
    if self.refused.is_some() { 0 } else { self.len }
  }

  #[inline]
  fn plaintext_mut<'b, B: RxBuf + ?Sized>(&self, buf: &'b mut B) -> &'b mut [u8] {
    buf
      .window()
      .get_mut(..self.plaintext_len())
      .unwrap_or_default()
  }

  fn consume<B: RxBuf + ?Sized>(&mut self, buf: &mut B, n: usize) -> Result<(), RecordIoError> {
    let len = self.enter(buf)?;
    let Some(left) = self.len.checked_sub(n) else {
      return Err(self.refuse(Refusal::ConsumeOverrun(ConsumeOverrun::new(n, self.len))));
    };
    if let Err(refusal) = apply(buf, Plan::advance(n)) {
      return Err(self.refuse(refusal));
    }
    if buf.window().len() != len.saturating_sub(n) {
      return Err(self.refuse(Refusal::AdvanceRefused));
    }
    self.len = left;
    Ok(())
  }

  /// Checks the window that a call begins with, and returns its length.
  #[inline]
  fn enter<B: RxBuf + ?Sized>(&mut self, buf: &mut B) -> Result<usize, RecordIoError> {
    if let Some(refusal) = self.refused {
      return Err(refusal.into());
    }
    let len = buf.window().len();
    if len < self.len {
      return Err(self.refuse(Refusal::WindowShrunk(WindowShrunk::new(self.len, len))));
    }
    Ok(len)
  }

  fn refuse(&mut self, refusal: Refusal) -> RecordIoError {
    self.refused = Some(refusal);
    refusal.into()
  }
}

impl fmt::Debug for Passthrough {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Passthrough")
      .field("len", &self.len)
      .field("refused", &self.refused)
      .finish()
  }
}

/// Carries out a plan of the cursor: the move, then the advance.
///
/// A move that does not lie in the window is refused. The cursor plans none, so
/// it takes a buffer whose window changes from one look to the next.
#[inline]
pub(crate) fn apply<B: RxBuf + ?Sized>(buf: &mut B, plan: Plan) -> Result<(), Refusal> {
  if let Some(shift) = plan.shift {
    let window = buf.window();
    let len = window.len();
    let (Shift::ToEnd(Span { start, end, count }) | Shift::ToFront(Span { start, end, count })) =
      shift;
    let outside = Refusal::WindowShrunk(WindowShrunk::new(end, len));
    let bytes = window.get_mut(start..end).ok_or(outside)?;
    let far = bytes.len().checked_sub(count).ok_or(outside)?;
    // `copy_within` panics outside the slice. Here `count` bytes move from one
    // end of it to the other, and `far` is the front of its last `count` bytes.
    match shift {
      Shift::ToEnd(_) => bytes.copy_within(..count, far),
      Shift::ToFront(_) => bytes.copy_within(far.., 0),
    }
  }
  if plan.advance != 0 {
    buf
      .advance(plan.advance)
      .map_err(|AdvanceRefused| Refusal::AdvanceRefused)?;
  }
  Ok(())
}

#[cfg(test)]
mod tests;
