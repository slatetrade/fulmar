//! A provider that fails to seal a record, when a test tells it to.

use super::{Local, Peer, Server, connected, serving};
use fulmar_tls::{
  harness::peer::{client_config, server_config, with_encrypter},
  rustls::{
    ClientSide, Error,
    crypto::{
      CryptoProvider,
      cipher::{OutboundPlain, Record, RecordEncrypter, encode_record_header},
    },
    enums::ContentType,
  },
};
use std::cell::{Cell, RefCell};

/// What `encrypt` has appended when it fails.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
  /// Nothing.
  Nothing,
  /// The header and the plaintext, and no tag. The providers over ring and
  /// aws-lc-rs seal in this order.
  Part,
  /// A record of full length, which holds the plaintext.
  Whole,
}

pub const FAULTS: [Fault; 3] = [Fault::Nothing, Fault::Part, Fault::Whole];

thread_local! {
  /// The next fault, and how many records are sealed before it.
  static NEXT: Cell<Option<(usize, Fault)>> = const { Cell::new(None) };
  /// Whether every later record fails as well.
  static STAYS: Cell<bool> = const { Cell::new(true) };
  /// The error that the fault is reported with.
  static ERROR: RefCell<Error> = const { RefCell::new(Error::EncryptError) };
  /// The plaintext of the record that failed.
  static LOST: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Lets the encrypters fail after `sealed` more records.
pub fn fail_after(sealed: usize, fault: Fault) {
  NEXT.set(Some((sealed, fault)));
}

/// Lets every record succeed until `fail_after`, and every later one fail with
/// `EncryptError`. With one test thread, all tests share these.
pub fn reset() {
  NEXT.set(None);
  STAYS.set(true);
  ERROR.set(Error::EncryptError);
}

pub struct Failing {
  inner: Box<dyn RecordEncrypter>,
  tls13: bool,
}

impl Failing {
  pub fn wrap(inner: Box<dyn RecordEncrypter>, tls13: bool) -> Box<dyn RecordEncrypter> {
    Box::new(Self { inner, tls13 })
  }
}

impl RecordEncrypter for Failing {
  fn encrypt(
    &mut self,
    record: Record<OutboundPlain<'_>>,
    seq: u64,
    out: &mut Vec<u8>,
  ) -> Result<(), Error> {
    let fault = match NEXT.get() {
      Some((0, fault)) => fault,
      next => {
        NEXT.set(next.map(|(sealed, fault)| (sealed - 1, fault)));
        return self.inner.encrypt(record, seq, out);
      }
    };
    if !STAYS.get() {
      NEXT.set(None);
    }
    LOST.set(record.payload.to_vec());

    let len = self.encrypted_payload_len(record.payload.len());
    let end = out.len() + 5 + len;
    if fault != Fault::Nothing {
      let typ = if self.tls13 {
        ContentType::ApplicationData
      } else {
        record.typ
      };
      out.extend_from_slice(&encode_record_header(typ, record.version, len as u16));
      record.payload.copy_to_vec(out);
    }
    if fault == Fault::Whole {
      out.resize(end, 0);
    }
    Err(ERROR.with_borrow(Error::clone))
  }

  fn encrypted_payload_len(&self, payload_len: usize) -> usize {
    self.inner.encrypted_payload_len(payload_len)
  }
}

/// Whether `part` occurs in `bytes`.
pub fn contains(bytes: &[u8], part: &[u8]) -> bool {
  assert!(!part.is_empty());
  bytes.windows(part.len()).any(|window| window == part)
}

/// Eight bytes that every record of `secret` holds many times over.
pub const SECRET: &[u8] = b"PASSWORD";

pub fn secret(len: usize) -> Vec<u8> {
  SECRET.iter().copied().cycle().take(len).collect()
}

/// A client whose provider can fail, and its server, which has another one.
pub fn failing(provider: &CryptoProvider) -> (Local, Server) {
  reset();
  let client = client_config(with_encrypter(provider, Failing::wrap)).unwrap();
  let server = server_config(provider.clone(), &[64]).unwrap();
  connected(client, server)
}

/// A server whose provider can fail, and its client, which has another one.
pub fn failing_server(provider: &CryptoProvider) -> (Local, Peer<ClientSide>) {
  reset();
  let server = server_config(with_encrypter(provider, Failing::wrap), &[64]).unwrap();
  let client = client_config(provider.clone()).unwrap();
  serving(server, client)
}

/// Lets one record fail with `error`, and every later one succeed.
pub fn fail_once(fault: Fault, error: Error) {
  STAYS.set(false);
  ERROR.set(error);
  fail_after(0, fault);
}

/// Lets the provider work again.
pub fn repair() {
  NEXT.set(None);
}

/// The plaintext of the record that failed last.
pub fn lost() -> Vec<u8> {
  LOST.take()
}
