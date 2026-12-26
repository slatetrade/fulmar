//! Both ends of a conversation of plain rustls with nothing random in it, and
//! with nothing secret either.

use core::{hash::Hasher, time::Duration};
use rustls::{
  CipherSuiteCommon, ClientConfig, ConfigBuilder, Connection, ConnectionTrafficSecrets,
  DistinguishedName, Error, ServerConfig, SideData, SliceInput, SupportedCipherSuite, Tcp,
  Tls12CipherSuite, Tls13CipherSuite,
  client::{
    Resumption, WantsClientCert,
    danger::{HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput},
  },
  crypto::{
    Credentials, CryptoProvider, GetRandomFailed, Identity, SecureRandom, SignatureScheme, Signer,
    SigningKey, SingleCredential, VerifiedIdentity,
    cipher::{
      AeadKey, Iv, KeyBlockShape, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
      Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError,
    },
    kx::{ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup},
  },
  enums::ContentType,
  pki_types::{CertificateDer, IpAddr, Ipv4Addr, ServerName, SubjectPublicKeyInfoDer, UnixTime},
  server::danger::{ClientIdentity, ClientVerifier},
  time_provider::TimeProvider,
};
use std::{borrow::Cow, boxed::Box, sync::Arc, vec, vec::Vec};

/// The name of the server. It has no DNS name, so a client sends none.
pub fn server_name() -> ServerName<'static> {
  ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from([127, 0, 0, 1])))
}

/// Reads all of `input` on one side of a conversation, puts the application
/// data at the end of `plaintext`, and returns the answer.
///
/// # Errors
///
/// The error of rustls.
pub fn pump<S: SideData>(
  conn: &mut Connection<S, Tcp>,
  input: &mut Vec<u8>,
  plaintext: &mut Vec<u8>,
) -> Result<Vec<u8>, Error> {
  let mut answer = Vec::new();
  let mut slice = SliceInput::new(input);
  conn
    .read_tls(&mut slice, &mut answer)
    .handle_all(plaintext)?;
  let used = slice.into_used().min(input.len());
  input.drain(..used);
  Ok(answer)
}

/// `provider` with the one cipher suite `suite`, a fixed key exchange and a fixed
/// random source.
///
/// The same calls then write the same bytes.
pub fn frozen(provider: &CryptoProvider, suite: SupportedCipherSuite) -> CryptoProvider {
  let mut tls12_cipher_suites = Vec::new();
  let mut tls13_cipher_suites = Vec::new();
  match suite {
    SupportedCipherSuite::Tls12(suite) => tls12_cipher_suites.push(suite),
    SupportedCipherSuite::Tls13(suite) => tls13_cipher_suites.push(suite),
    _ => {}
  }
  CryptoProvider {
    tls12_cipher_suites: Cow::Owned(tls12_cipher_suites),
    tls13_cipher_suites: Cow::Owned(tls13_cipher_suites),
    kx_groups: Cow::Borrowed(FROZEN_GROUPS),
    secure_random: &FrozenRandom,
    ..provider.clone()
  }
}

/// A client that takes every server for the right one, and remembers no session.
///
/// # Errors
///
/// The error of rustls, when it refuses `provider`.
pub fn client_config(provider: CryptoProvider) -> Result<ClientConfig, Error> {
  Ok(forgetful(client_builder(provider).with_no_client_auth()?))
}

/// The same client. When a server asks for certificates, it shows some with the
/// lengths in `chain`, which are none.
///
/// # Errors
///
/// The error of rustls, when it refuses `provider` or an empty `chain`.
pub fn client_config_with(
  provider: CryptoProvider,
  chain: &[usize],
) -> Result<ClientConfig, Error> {
  let credentials = SingleCredential::from(credentials(chain)?);
  let builder = client_builder(provider);
  Ok(forgetful(
    builder.with_client_credential_resolver(Arc::new(credentials))?,
  ))
}

fn client_builder(provider: CryptoProvider) -> ConfigBuilder<ClientConfig, WantsClientCert> {
  ClientConfig::builder_with_details(Arc::new(provider), Arc::new(FrozenClock))
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyServer))
}

/// A session remembered from one client would change the next ClientHello.
fn forgetful(mut config: ClientConfig) -> ClientConfig {
  config.resumption = Resumption::disabled();
  config
}

/// A server whose certificates have the lengths in `chain`, and are none.
///
/// # Errors
///
/// The error of rustls, when it refuses `provider` or an empty `chain`.
pub fn server_config(provider: CryptoProvider, chain: &[usize]) -> Result<ServerConfig, Error> {
  ServerConfig::builder_with_details(Arc::new(provider), Arc::new(FrozenClock))
    .with_no_client_auth()
    .with_server_credential_resolver(Arc::new(SingleCredential::from(credentials(chain)?)))
}

/// The same server, which demands a certificate from its client, and takes any.
///
/// # Errors
///
/// Those of [`server_config`].
pub fn asking_server_config(
  provider: CryptoProvider,
  chain: &[usize],
) -> Result<ServerConfig, Error> {
  ServerConfig::builder_with_details(Arc::new(provider), Arc::new(FrozenClock))
    .with_client_cert_verifier(Arc::new(AnyClient))
    .with_server_credential_resolver(Arc::new(SingleCredential::from(credentials(chain)?)))
}

/// Certificates of these lengths, and a key that signs for them.
fn credentials(chain: &[usize]) -> Result<Credentials, Error> {
  let chain = chain
    .iter()
    .map(|len| CertificateDer::from(vec![0x30; *len]))
    .collect();
  let identity = Arc::new(Identity::from_cert_chain(chain)?);
  Ok(Credentials::new_unchecked(identity, Box::new(AnyKey)))
}

/// `provider`, whose sender makes use of what the record layer allows: an empty
/// record comes before every record of application data, and under TLS 1.3 short
/// records are padded (RFC 9846 section 5.4).
pub fn chatty(provider: &CryptoProvider) -> CryptoProvider {
  with_encrypter(provider, |inner, tls13| {
    Box::new(Chatty {
      inner,
      padding: if tls13 { 50 } else { 0 },
      seq: 0,
    })
  })
}

/// Makes an encrypter out of a suite's own. The flag is whether that is a suite
/// of TLS 1.3.
pub type Wrap = fn(Box<dyn RecordEncrypter>, bool) -> Box<dyn RecordEncrypter>;

/// `provider`, with every encrypter wrapped by `wrap`.
///
/// rustls asks for suites that live for ever, so each call leaks a few hundred
/// bytes.
pub fn with_encrypter(provider: &CryptoProvider, wrap: Wrap) -> CryptoProvider {
  let tls12: Vec<&'static Tls12CipherSuite> = provider
    .tls12_cipher_suites
    .iter()
    .map(|suite| {
      let aead_alg: &'static Wrapped12 = Box::leak(Box::new(Wrapped12 {
        inner: suite.aead_alg,
        wrap,
      }));
      let suite: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
        common: common(&suite.common),
        protocol_version: suite.protocol_version,
        prf_provider: suite.prf_provider,
        kx: suite.kx,
        sign: suite.sign,
        aead_alg,
      }));
      suite
    })
    .collect();
  let tls13: Vec<&'static Tls13CipherSuite> = provider
    .tls13_cipher_suites
    .iter()
    .map(|suite| {
      let aead_alg: &'static Wrapped13 = Box::leak(Box::new(Wrapped13 {
        inner: suite.aead_alg,
        wrap,
      }));
      let suite: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
        common: common(&suite.common),
        protocol_version: suite.protocol_version,
        hkdf_provider: suite.hkdf_provider,
        aead_alg,
        quic: None,
      }));
      suite
    })
    .collect();
  CryptoProvider {
    tls12_cipher_suites: Cow::Owned(tls12),
    tls13_cipher_suites: Cow::Owned(tls13),
    ..provider.clone()
  }
}

fn common(suite: &CipherSuiteCommon) -> CipherSuiteCommon {
  CipherSuiteCommon {
    suite: suite.suite,
    hash_provider: suite.hash_provider,
    confidentiality_limit: suite.confidentiality_limit,
  }
}

struct Wrapped12 {
  inner: &'static dyn Tls12AeadAlgorithm,
  wrap: Wrap,
}

impl Tls12AeadAlgorithm for Wrapped12 {
  fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn RecordEncrypter> {
    (self.wrap)(self.inner.encrypter(key, iv, extra), false)
  }

  fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn RecordDecrypter> {
    self.inner.decrypter(key, iv)
  }

  fn key_block_shape(&self) -> KeyBlockShape {
    self.inner.key_block_shape()
  }

  fn extract_keys(
    &self,
    key: AeadKey,
    iv: &[u8],
    explicit: &[u8],
  ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
    self.inner.extract_keys(key, iv, explicit)
  }
}

struct Wrapped13 {
  inner: &'static dyn Tls13AeadAlgorithm,
  wrap: Wrap,
}

impl Tls13AeadAlgorithm for Wrapped13 {
  fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
    (self.wrap)(self.inner.encrypter(key, iv), true)
  }

  fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
    self.inner.decrypter(key, iv)
  }

  fn key_len(&self) -> usize {
    self.inner.key_len()
  }

  fn iv_len(&self) -> usize {
    self.inner.iv_len()
  }

  fn extract_keys(
    &self,
    key: AeadKey,
    iv: Iv,
  ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
    self.inner.extract_keys(key, iv)
  }
}

/// A sender that puts more records on the wire than rustls asked for, so it
/// counts them itself.
struct Chatty {
  inner: Box<dyn RecordEncrypter>,
  padding: usize,
  seq: u64,
}

impl Chatty {
  fn seal(&mut self, record: Record<OutboundPlain<'_>>, out: &mut Vec<u8>) -> Result<(), Error> {
    let seq = self.seq;
    self.seq = seq.wrapping_add(1);
    self.inner.encrypt(record, seq, out)
  }
}

impl RecordEncrypter for Chatty {
  fn encrypt(
    &mut self,
    record: Record<OutboundPlain<'_>>,
    _: u64,
    out: &mut Vec<u8>,
  ) -> Result<(), Error> {
    if record.typ != ContentType::ApplicationData {
      return self.seal(record, out);
    }
    self.seal(
      Record::new(record.typ, record.version, OutboundPlain::new_empty()),
      out,
    )?;
    // The padding of a full record would make it too large.
    if self.padding == 0 || record.payload.len() > 1_000 {
      return self.seal(record, out);
    }
    // The inner plaintext of TLS 1.3 is the data, its type, and zeros. The
    // encrypter puts the type it is given last, so that is one of the zeros.
    let data = record.payload.to_vec();
    let mut tail = vec![u8::from(record.typ)];
    tail.resize(self.padding, 0);
    let parts = [data.as_slice(), tail.as_slice()];
    self.seal(
      Record::new(ContentType(0), record.version, OutboundPlain::new(&parts)),
      out,
    )
  }

  fn encrypted_payload_len(&self, payload_len: usize) -> usize {
    self.inner.encrypted_payload_len(payload_len)
  }
}

/// A random source that is none.
#[derive(Debug)]
struct FrozenRandom;

impl SecureRandom for FrozenRandom {
  fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
    buf.fill(0x5a);
    Ok(())
  }
}

static FROZEN_GROUPS: &[&dyn SupportedKxGroup] = &[&FrozenGroup];

/// A number for private use (RFC 8422 section 5.1.1).
const FROZEN_NAME: NamedGroup = NamedGroup(0xfe00);

/// A key exchange that always comes to the same secret.
#[derive(Debug)]
struct FrozenGroup;

impl SupportedKxGroup for FrozenGroup {
  fn start(&self) -> Result<StartedKeyExchange, Error> {
    Ok(StartedKeyExchange::Single(Box::new(FrozenGroup)))
  }

  fn name(&self) -> NamedGroup {
    FROZEN_NAME
  }
}

impl ActiveKeyExchange for FrozenGroup {
  fn complete(self: Box<Self>, _: &[u8]) -> Result<SharedSecret, Error> {
    Ok(SharedSecret::from(&[7; 32][..]))
  }

  fn pub_key(&self) -> &[u8] {
    &[9; 32]
  }

  fn group(&self) -> NamedGroup {
    FROZEN_NAME
  }
}

/// A clock that stands still.
#[derive(Debug)]
struct FrozenClock;

impl TimeProvider for FrozenClock {
  fn current_time(&self) -> Option<UnixTime> {
    Some(UnixTime::since_unix_epoch(Duration::from_secs(
      1_800_000_000,
    )))
  }
}

/// A verifier that accepts everything.
#[derive(Debug)]
struct AnyServer;

impl ServerVerifier for AnyServer {
  fn verify_identity<'a>(
    &self,
    identity: &ServerIdentity<'a, '_>,
  ) -> Result<VerifiedIdentity<'a>, Error> {
    Ok(VerifiedIdentity::assertion(identity.identity.clone(), None))
  }

  fn verify_tls12_signature(
    &self,
    _: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, Error> {
    Ok(HandshakeSignatureValid::assertion())
  }

  fn verify_tls13_signature(
    &self,
    _: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, Error> {
    Ok(HandshakeSignatureValid::assertion())
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    schemes()
  }

  fn request_ocsp_response(&self) -> bool {
    false
  }

  fn hash_config(&self, _: &mut dyn Hasher) {}
}

/// A verifier that demands a certificate, and accepts any.
#[derive(Debug)]
struct AnyClient;

impl ClientVerifier for AnyClient {
  fn verify_identity<'a>(
    &self,
    identity: &ClientIdentity<'a, '_>,
  ) -> Result<VerifiedIdentity<'a>, Error> {
    Ok(VerifiedIdentity::assertion(identity.identity.clone(), None))
  }

  fn verify_tls12_signature(
    &self,
    _: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, Error> {
    Ok(HandshakeSignatureValid::assertion())
  }

  fn verify_tls13_signature(
    &self,
    _: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, Error> {
    Ok(HandshakeSignatureValid::assertion())
  }

  fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
    Arc::new([])
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    schemes()
  }
}

/// One scheme for each kind of key that a suite of TLS 1.2 may name.
fn schemes() -> Vec<SignatureScheme> {
  vec![
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
  ]
}

/// A key that signs with whatever scheme the other side likes best.
#[derive(Debug)]
struct AnyKey;

impl SigningKey for AnyKey {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    let scheme = *offered.first()?;
    Some(Box::new(AnySigner(scheme)))
  }

  fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
    None
  }
}

#[derive(Debug)]
struct AnySigner(SignatureScheme);

impl Signer for AnySigner {
  fn sign(self: Box<Self>, _: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(vec![0x51; 64])
  }

  fn scheme(&self) -> SignatureScheme {
    self.0
  }
}
