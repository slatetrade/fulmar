//! A TLS connection: rustls, and where its bytes lie in the receive window.

use crate::{
  MAX_ALPN_BYTES, MAX_TLS_PENDING_CLIENT, MAX_TLS_PENDING_SERVER,
  cursor::{Cursor, Plan},
  error::{InvalidAlpn, RecordIoError, Refusal, TlsPendingTooLarge},
  input::Input,
  record_io::{Sealed, apply},
  rx::{Eof, NeedInput, RxBuf, RxEvent},
  wire::{self, Front, WholeRecords},
};
use core::{fmt, mem};
use rustls::{
  ClientConfig, ClientSide, Connection, ConnectionOutputs, Error, ServerConfig, ServerSide,
  SideData, Tcp,
  crypto::{
    CipherSuite,
    cipher::{OutboundPlain, Payload},
  },
  enums::ApplicationProtocol,
  error::ApiMisuse,
  pki_types::ServerName,
};
use std::{sync::Arc, vec::Vec};
use zeroize::Zeroize;

/// The largest payload of a record that rustls sends, unless the configuration
/// asks for less.
const MAX_FRAGMENT: usize = 16_384;

/// The length of a record's header.
const HEADER: usize = 5;

/// The most that a suite may add to a plaintext: 2048 bytes under TLS 1.2 (RFC 5246
/// section 6.2.3), and less under TLS 1.3 (RFC 9846 section 5.2).
const MOST_OVERHEAD: usize = 2_048;

/// The TLS connection inside a [`RecordIo`](crate::RecordIo).
pub struct Tls {
  conn: Conn,
  cursor: Cursor,
  /// The payload of a full record, which the plaintext and the suite's overhead
  /// share.
  fragment: usize,
  /// Plaintext came in the call that completed the handshake, and no call has
  /// reported it yet.
  unreported: bool,
  /// The peer's close_notify arrived.
  peer_closed: bool,
  /// The first refusal of the receive side that is not rustls's. It sticks.
  refused: Option<Refusal>,
  /// The error that ended rustls's receive side. rustls repeats it by itself.
  rx_error: Option<Error>,
  /// The error that ended the sending side. It sticks, because the failed record
  /// used up a sequence number: the peer could open nothing that follows it.
  tx_error: Option<Error>,
}

/// The rustls connection of either side.
///
/// What rustls does is the same for both, so the functions below are generic
/// over its side, and a side only adds an arm here.
enum Conn {
  Client(Connection<ClientSide, Tcp>),
  Server(Connection<ServerSide, Tcp>),
}

/// What one run of rustls over the TLS region came to.
enum Step {
  /// A record of application data that is not empty.
  Payload(Place),
  /// Application data that rustls holds outside the region.
  Foreign,
  /// No complete record is left.
  Drained,
  /// rustls refused what the peer sent.
  Failed(Error),
}

/// The address and the length of a plaintext, which outlive the borrow of the
/// region it lies in.
struct Place {
  address: usize,
  len: usize,
}

impl Conn {
  /// The most bytes that rustls may hold while it makes no progress.
  const fn pending_cap(&self) -> usize {
    match self {
      Self::Client(_) => MAX_TLS_PENDING_CLIENT,
      Self::Server(_) => MAX_TLS_PENDING_SERVER,
    }
  }

  fn read(&mut self, input: &mut Input<'_>, out: &mut Vec<u8>) -> Step {
    match self {
      Self::Client(conn) => read(conn, input, out),
      Self::Server(conn) => read(conn, input, out),
    }
  }

  fn write(&mut self, plaintext: &[&[u8]], out: &mut Vec<u8>) -> Result<(), Error> {
    match self {
      Self::Client(conn) => conn.write(OutboundPlain::new(plaintext), out),
      Self::Server(conn) => conn.write(OutboundPlain::new(plaintext), out),
    }
  }

  fn send_close_notify(&mut self, out: &mut Vec<u8>) -> Result<(), Error> {
    match self {
      Self::Client(conn) => conn.send_close_notify(out),
      Self::Server(conn) => conn.send_close_notify(out),
    }
  }

  fn refresh_keys(&mut self, out: &mut Vec<u8>) -> Result<(), Error> {
    match self {
      Self::Client(conn) => conn.refresh_traffic_keys(out),
      Self::Server(conn) => conn.refresh_traffic_keys(out),
    }
  }

  fn is_handshaking(&self) -> bool {
    match self {
      Self::Client(conn) => conn.is_handshaking(),
      Self::Server(conn) => conn.is_handshaking(),
    }
  }

  fn outputs(&self) -> &ConnectionOutputs {
    match self {
      Self::Client(conn) => conn,
      Self::Server(conn) => conn,
    }
  }
}

/// Runs rustls over the region, up to the first record of application data that
/// is not empty.
///
/// A peer may send empty records (RFC 9846 section 5.1). They are skipped here,
/// and rustls refuses the 33rd in a row.
fn read<S: SideData>(
  conn: &mut Connection<S, Tcp>,
  input: &mut Input<'_>,
  out: &mut Vec<u8>,
) -> Step {
  // The bytes that rustls releases reach `input` when the handler is dropped.
  let mut handler = conn.read_tls(input, out);
  loop {
    match handler.next_payload() {
      None => return Step::Drained,
      Some(Err(error)) => return Step::Failed(error),
      Some(Ok(Payload::Borrowed([]))) => {}
      Some(Ok(Payload::Borrowed(bytes))) => {
        return Step::Payload(Place {
          address: bytes.as_ptr().addr(),
          len: bytes.len(),
        });
      }
      Some(Ok(_)) => return Step::Foreign,
    }
  }
}

impl Tls {
  /// What the handshake established: the version, the cipher suite, the
  /// protocol, the peer's identity, and whether the session was resumed.
  ///
  /// **Provisional until the handshake is complete.** The version and the
  /// protocol are recorded before the peer is authenticated, so until then they
  /// may be an attacker's.
  #[inline]
  pub fn outputs(&self) -> &ConnectionOutputs {
    self.conn.outputs()
  }

  /// The name that the client asked this server for (SNI).
  ///
  /// `None` as long as the handshake goes on, and when the client named none or
  /// an address. On a client it is always `None`.
  ///
  /// rustls has checked the name's form and nothing else, and a configuration
  /// with one certificate answers every name. So **a driver that routes by this
  /// name compares it with the names that it serves.**
  pub fn server_name(&self) -> Option<&str> {
    match &self.conn {
      Conn::Server(conn) if !conn.is_handshaking() => {
        conn.side().server_name().map(|name| name.as_ref())
      }
      Conn::Client(_) | Conn::Server(_) => None,
    }
  }

  pub(crate) fn client(
    config: &Arc<ClientConfig>,
    name: ServerName<'static>,
    alpn: Option<&[&[u8]]>,
    out: &mut Vec<u8>,
  ) -> Result<Self, RecordIoError> {
    let mut builder = config.connect(name);
    match alpn {
      Some(ids) => {
        check_alpn(ids.iter().copied())?;
        let ids = ids
          .iter()
          .map(|id| ApplicationProtocol::from(*id).to_owned())
          .collect();
        builder = builder.with_alpn(ids);
      }
      None => check_alpn(config.alpn_protocols.iter().map(|id| id.as_ref()))?,
    }

    let start = out.len();
    match builder.build(out) {
      Ok(conn) => Ok(Self::new(Conn::Client(conn), config.max_fragment_size)),
      Err(error) => {
        cut(out, start);
        Err(RecordIoError::Tls(error))
      }
    }
  }

  pub(crate) fn server(config: &Arc<ServerConfig>) -> Result<Self, RecordIoError> {
    // `next_payload` drops early data without a word. A request that came in it
    // would be gone, and both sides would wait.
    if config.max_early_data_size != 0 {
      return Err(RecordIoError::EarlyDataEnabled);
    }
    check_alpn(config.alpn_protocols.iter().map(|id| id.as_ref()))?;
    match Connection::<ServerSide, Tcp>::new(Arc::clone(config)) {
      Ok(conn) => Ok(Self::new(Conn::Server(conn), config.max_fragment_size)),
      Err(error) => Err(RecordIoError::Tls(error)),
    }
  }

  /// `max_fragment_size` is the configuration's: the size of a whole record,
  /// its header of five bytes included.
  fn new(conn: Conn, max_fragment_size: Option<usize>) -> Self {
    Self {
      conn,
      cursor: Cursor::new(),
      fragment: max_fragment_size.map_or(MAX_FRAGMENT, |size| size.saturating_sub(HEADER)),
      unreported: false,
      peer_closed: false,
      refused: None,
      rx_error: None,
      tx_error: None,
    }
  }

  pub(crate) fn process<B: RxBuf + ?Sized>(
    &mut self,
    buf: &mut B,
    out: &mut Vec<u8>,
  ) -> Result<RxEvent, RecordIoError> {
    self.enter(buf)?;
    if mem::take(&mut self.unreported) && self.cursor.plaintext() != 0 {
      return Ok(RxEvent::Plaintext);
    }
    if self.peer_closed {
      // What the peer sends after its close_notify is ignored (RFC 9846 section
      // 6.1), but it must not fill the window.
      let plan = self.cursor.settle(self.cursor.pending());
      self.follow(buf, plan)?;
      return Ok(if buf.eof() {
        RxEvent::Eof(Eof::CloseNotify)
      } else {
        RxEvent::PeerClosed
      });
    }

    let handshaking = self.conn.is_handshaking();
    let start = out.len();
    let eof = buf.eof();
    let region = buf
      .window()
      .get_mut(self.cursor.tls()..)
      .unwrap_or_default();
    let mut input = Input::new(region, eof);
    let step = self.conn.read(&mut input, out);
    let released = input.released();
    let established = handshaking && !self.conn.is_handshaking();

    match step {
      Step::Payload(place) => {
        // rustls hands out application data only after the handshake. Without
        // that it would not be authenticated, so it is not taken on trust.
        let plan = match input.locate(place.address, place.len) {
          Some(payload) if !self.conn.is_handshaking() => self.cursor.place(payload, released),
          _ => Err(Refusal::ForeignPayload),
        };
        self.follow(buf, plan)?;
        self.unreported = established;
        Ok(if established {
          RxEvent::Established
        } else {
          RxEvent::Plaintext
        })
      }
      Step::Foreign => Err(self.refuse(Refusal::ForeignPayload)),
      Step::Failed(error) => {
        self.discard_unsealed(out, start, &error);
        self.rx_error = Some(error.clone());
        // The plaintext of earlier records stays readable, so the cursor goes on
        // describing the window. When that fails, the next call says so: this
        // one has rustls's error to report.
        let plan = self.cursor.settle(released);
        let _ = self.follow(buf, plan);
        Err(RecordIoError::Tls(error))
      }
      Step::Drained => {
        self.peer_closed = input.closed();
        let plan = self.cursor.settle(released);
        self.follow(buf, plan)?;
        if established {
          Ok(RxEvent::Established)
        } else if self.peer_closed {
          Ok(RxEvent::PeerClosed)
        } else if eof {
          Ok(RxEvent::Eof(if self.conn.is_handshaking() {
            Eof::MidHandshake
          } else {
            Eof::Truncated
          }))
        } else {
          self.need_input(buf)
        }
      }
    }
  }

  /// Asks for more bytes, unless too many are pending already.
  fn need_input<B: RxBuf + ?Sized>(&mut self, buf: &mut B) -> Result<RxEvent, RecordIoError> {
    let pending = self.cursor.pending();
    let cap = self.conn.pending_cap();
    if pending > cap {
      return Err(
        self.refuse(Refusal::TlsPendingTooLarge(TlsPendingTooLarge::new(
          pending, cap,
        ))),
      );
    }

    let region = buf.window().get(self.cursor.tls()..).unwrap_or_default();
    Ok(RxEvent::NeedInput(NeedInput::new(
      match wire::front(region) {
        Front::Partial(len) => Some(self.cursor.tls().saturating_add(len)),
        // The front record is complete, and rustls kept it: it is joining a
        // handshake message, and does not say how long that is.
        Front::Whole(_) | Front::Foreign => None,
      },
    )))
  }

  #[inline]
  pub(crate) fn plaintext_len(&self) -> usize {
    if self.refused.is_some() {
      0
    } else {
      self.cursor.plaintext()
    }
  }

  /// The window is checked here as well as in every call that takes `&mut self`,
  /// so that the bytes of a window that was replaced never reach a parser.
  #[inline]
  pub(crate) fn plaintext_mut<'b, B: RxBuf + ?Sized>(&self, buf: &'b mut B) -> &'b mut [u8] {
    let window = buf.window();
    if self.cursor.check(window).is_err() {
      return &mut [];
    }
    window.get_mut(..self.plaintext_len()).unwrap_or_default()
  }

  pub(crate) fn consume<B: RxBuf + ?Sized>(
    &mut self,
    buf: &mut B,
    n: usize,
  ) -> Result<(), RecordIoError> {
    self.enter(buf)?;
    let plan = self.cursor.consume(n);
    self.follow(buf, plan)
  }

  /// Begins a call of the receive side.
  #[inline]
  fn enter<B: RxBuf + ?Sized>(&mut self, buf: &mut B) -> Result<(), RecordIoError> {
    if let Some(refusal) = self.refused {
      return Err(refusal.into());
    }
    let entered = self.cursor.enter(buf.window());
    entered.map_err(|refusal| self.refuse(refusal))
  }

  /// Carries out a plan, and ends the call for the cursor.
  #[inline]
  fn follow<B: RxBuf + ?Sized>(
    &mut self,
    buf: &mut B,
    plan: Result<Plan, Refusal>,
  ) -> Result<(), RecordIoError> {
    let done = plan
      .and_then(|plan| apply(buf, plan))
      .and_then(|()| self.cursor.leave(buf.window()));
    done.map_err(|refusal| self.refuse(refusal))
  }

  fn refuse(&mut self, refusal: Refusal) -> RecordIoError {
    self.refused = Some(refusal);
    refusal.into()
  }

  pub(crate) fn seal(
    &mut self,
    plaintext: &[&[u8]],
    out: &mut Vec<u8>,
  ) -> Result<Sealed, RecordIoError> {
    if let Some(error) = self.tx_error.as_ref().or(self.rx_error.as_ref()) {
      // After an error of the receive side, rustls refuses to write as well. It
      // has not touched the sending side, which can still send a close_notify.
      return Err(RecordIoError::Tls(error.clone()));
    }
    // rustls adds the lengths up unchecked.
    let len = plaintext
      .iter()
      .fold(0usize, |len, part| len.saturating_add(part.len()));
    let overhead = self.overhead().unwrap_or(MOST_OVERHEAD);
    if !has_room(out.len(), len, self.fragment, overhead) {
      return Err(RecordIoError::Tls(Error::EncryptError));
    }
    self.send(out, true, |conn, out| conn.write(plaintext, out))?;
    Ok(Sealed::Encrypted)
  }

  pub(crate) fn send_close_notify(&mut self, out: &mut Vec<u8>) -> Result<(), RecordIoError> {
    self.send(out, false, Conn::send_close_notify)
  }

  pub(crate) fn refresh_keys(&mut self, out: &mut Vec<u8>) -> Result<(), RecordIoError> {
    self.send(out, false, Conn::refresh_keys)
  }

  /// Runs a call of the sending side.
  ///
  /// When it fails, only sealed records stay in `out`, and the sending side is
  /// at its end. `closes` is that of [`wire::sealed_prefix`].
  fn send(
    &mut self,
    out: &mut Vec<u8>,
    closes: bool,
    call: impl FnOnce(&mut Conn, &mut Vec<u8>) -> Result<(), Error>,
  ) -> Result<(), RecordIoError> {
    if let Some(error) = &self.tx_error {
      return Err(RecordIoError::Tls(error.clone()));
    }
    let start = out.len();
    let Err(error) = call(&mut self.conn, out) else {
      return Ok(());
    };
    let appended = out.get(start..).unwrap_or_default();
    if !appended.is_empty() || !is_refusal(&error) {
      let sealed = wire::sealed_prefix(appended, closes);
      cut(out, start.saturating_add(sealed));
      self.tx_error = Some(error.clone());
    }
    Err(RecordIoError::Tls(error))
  }

  /// After a failed run of rustls, removes what a failed `encrypt` left in `out`.
  ///
  /// Most errors are about what the peer sent, and `out` gained an alert, which
  /// is sealed and stays. When our own encryption failed, the alert may stand
  /// behind the record that failed, where a walk over the headers would take it
  /// for the end of that record. So all that the run appended goes. The
  /// connection is dead either way.
  fn discard_unsealed(&mut self, out: &mut Vec<u8>, start: usize, error: &Error) {
    let appended = out.get(start..).unwrap_or_default();
    if !wire::is_whole(appended) || matches!(error, Error::EncryptError) {
      cut(out, start);
      self.tx_error.get_or_insert_with(|| error.clone());
    }
  }

  #[inline]
  pub(crate) fn plaintext_in(&self, sealed: &[u8]) -> WholeRecords {
    wire::plaintext_in(sealed, self.overhead().unwrap_or(0))
  }

  #[inline]
  pub(crate) fn record_plaintext_limit(&self) -> Option<usize> {
    if self.conn.is_handshaking() {
      return None;
    }
    Some(full_record(self.fragment, self.overhead()?))
  }

  /// How much of a record's payload the negotiated suite takes for itself.
  ///
  /// The wire format of each suite fixes this number, for every provider that
  /// adds no padding. The table goes by the suite and not by the version, because
  /// tags differ within one: TLS_AES_128_CCM_8_SHA256 has 8 bytes. Too large a
  /// number here would hide plaintext that the peer has read, so any suite that
  /// is not in the table answers `None`.
  fn overhead(&self) -> Option<usize> {
    let suite = self.outputs().negotiated_cipher_suite()?.suite();
    match suite {
      // The type of the record and a tag (RFC 9846 section 5.2).
      CipherSuite::TLS13_AES_128_GCM_SHA256
      | CipherSuite::TLS13_AES_256_GCM_SHA384
      | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => Some(1 + 16),
      // An explicit nonce and a tag (RFC 5288 section 3).
      CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
      | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
      | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
      | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Some(8 + 16),
      // A tag (RFC 7905 section 2).
      CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
      | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => Some(16),
      _ => None,
    }
  }

  #[inline]
  pub(crate) fn is_handshaking(&self) -> bool {
    self.conn.is_handshaking()
  }

  #[inline]
  pub(crate) fn alpn(&self) -> Option<&[u8]> {
    if self.conn.is_handshaking() {
      return None;
    }
    self.outputs().alpn_protocol().map(|id| id.as_ref())
  }

  #[inline]
  pub(crate) const fn peer_closed(&self) -> bool {
    self.peer_closed
  }
}

/// Offsets and flags, and never a byte of the connection.
impl fmt::Debug for Tls {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Tls")
      .field("handshaking", &self.conn.is_handshaking())
      .field("cursor", &self.cursor)
      .field("unreported", &self.unreported)
      .field("peer_closed", &self.peer_closed)
      .field("refused", &self.refused)
      .field("rx_failed", &self.rx_error.is_some())
      .field("tx_failed", &self.tx_error.is_some())
      .finish()
  }
}

/// Whether rustls refused a call of the sending side before it touched anything,
/// so that a later call may succeed.
///
/// A provider could fail with one of these errors too. That failure is told
/// apart only when it appended something.
fn is_refusal(error: &Error) -> bool {
  matches!(
    error,
    Error::HandshakeNotComplete
      | Error::ApiMisuse(
        ApiMisuse::WriteBeforeHandshakeComplete | ApiMisuse::WriteAfterSendPathClosed
      )
  )
}

/// Refuses a list of protocols that rustls would encode wrongly.
///
/// Its encoders check these lengths in debug builds only. In release they write
/// a truncated length.
fn check_alpn<'a>(ids: impl Iterator<Item = &'a [u8]>) -> Result<(), RecordIoError> {
  let mut encoded = 0usize;
  for (index, id) in ids.enumerate() {
    encoded = encoded.saturating_add(id.len()).saturating_add(1);
    if !(1..=255).contains(&id.len()) || encoded > MAX_ALPN_BYTES {
      return Err(RecordIoError::InvalidAlpn(InvalidAlpn::new(
        index,
        id.len(),
      )));
    }
  }
  Ok(())
}

/// The plaintext in a full record, whose payload has `fragment` bytes, of which
/// the suite takes `overhead`. rustls puts at least one byte into a record.
fn full_record(fragment: usize, overhead: usize) -> usize {
  fragment.saturating_sub(overhead).max(1)
}

/// Whether a `Vec` of `len` bytes can take the records of `plaintext_len` more.
///
/// rustls reserves room for all of them at once, and a reservation beyond
/// `isize::MAX` bytes panics. The slices of a plaintext may overlap, so their sum
/// has no bound of its own.
fn has_room(len: usize, plaintext_len: usize, fragment: usize, overhead: usize) -> bool {
  let full = full_record(fragment, overhead);
  let record = full.saturating_add(overhead).saturating_add(HEADER);
  let records = plaintext_len.div_ceil(full);
  records.saturating_mul(record).saturating_add(len) <= isize::MAX.unsigned_abs()
}

/// Shortens `out` to `keep` bytes, and wipes what it loses, which may be
/// plaintext.
#[inline]
pub(crate) fn cut(out: &mut Vec<u8>, keep: usize) {
  if let Some(lost) = out.get_mut(keep..) {
    lost.zeroize();
  }
  out.truncate(keep);
}

#[cfg(test)]
mod tests;
