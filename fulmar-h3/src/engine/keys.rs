//! The keys that an endpoint makes from one secret. The first signs connection IDs
//! and hides the shard number in them. The second signs the tokens of stateless
//! resets.
//!
//! **Whoever knows the token of a connection ID can end its connection** (RFC 9000
//! section 10.3). So neither key gives the other one away, nor the secret, and an ID comes
//! again under the same secret by chance alone (section 10.3.2).
//!
//! The labels and the layout of an ID are a format. While one version of a program
//! takes the place of another, both run with the same secret, and each has to read
//! what the other one has made. **Whoever runs both must not let the new one send
//! stateless resets while the old one has connections:** it knows none of them, and
//! would end them all (section 21.11).

use core::{fmt, hint::black_box};
use fulmar_tls::rustls::crypto::{
  GetRandomFailed, SecureRandom,
  tls13::{Hkdf, OkmBlock},
};
use zeroize::Zeroizing;

/// 32 octets, from the caller or from the provider's random source. Wiped when it
/// is dropped.
pub(crate) struct Secret(Zeroizing<[u8; 32]>);

impl Secret {
  pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
    Self(Zeroizing::new(bytes))
  }

  pub(crate) fn random(random: &dyn SecureRandom) -> Result<Self, GetRandomFailed> {
    let mut secret = Self::from_bytes([0; 32]);
    random.fill(secret.0.as_mut_slice())?;
    Ok(secret)
  }

  /// HKDF-Expand (RFC 5869 section 2.3) of the secret with `label`.
  fn expand(&self, hkdf: &'static dyn Hkdf, label: &[u8]) -> OkmBlock {
    hkdf
      .expander_for_okm(&OkmBlock::new(self.0.as_slice()))
      .expand_block(&[label])
  }
}

impl fmt::Debug for Secret {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Secret(..)")
  }
}

/// SipHash-2-4 with a key from the secret: makes and reads connection IDs of 12
/// octets.
///
/// ```text
/// nonce (8 octets) | s (1 octet) | tag (3 octets)
/// s:   shard XOR the first octet of H(0, nonce)
/// tag: the first 3 octets of H(1, nonce, s)
/// ```
///
/// The octets of a hash are in the little-endian order in which SipHash gives them.
/// With a random nonce for each ID nobody without the key can tell which IDs belong
/// together (RFC 9000 section 5.1), nor on which shard a connection is.
///
/// **The nonce has 8 octets so that an ID hardly ever comes again,** because its reset
/// token would come with it. It is a matter of chance: one in about six billion IDs of a
/// shard does. Of a nonce of 4 a peer that asks for new IDs again and again could collect
/// a good part, and end the connections of others.
pub(crate) struct CidKey(Zeroizing<[u8; 16]>);

impl CidKey {
  /// The length of an ID.
  pub(crate) const LEN: usize = 12;

  pub(crate) fn new(secret: &Secret, hkdf: &'static dyn Hkdf) -> Self {
    let block = secret.expand(hkdf, b"fulmar-h3 connection id");
    let mut key = Zeroizing::new([0; 16]);
    for (to, from) in key.iter_mut().zip(block.as_ref()) {
      *to = *from;
    }
    Self(key)
  }

  /// `nonce` is random, and a new one for each ID.
  pub(crate) fn make(&self, nonce: [u8; 8], shard: u8) -> [u8; Self::LEN] {
    let [a, b, c, d, e, f, g, h] = nonce;
    let s = shard ^ self.mask(nonce);
    let [x, y, z] = self.tag(nonce, s);
    [a, b, c, d, e, f, g, h, s, x, y, z]
  }

  /// The shard number in `id`. `None`: `id` has another length than 12 octets, or
  /// was not made with this key.
  pub(crate) fn shard(&self, id: &[u8]) -> Option<u8> {
    let [a, b, c, d, e, f, g, h, s, x, y, z] = <[u8; Self::LEN]>::try_from(id).ok()?;
    let nonce = [a, b, c, d, e, f, g, h];
    // Not in constant time: the tag is no secret from the one who sent the ID, and
    // whoever guesses one gains nothing. It spares us the work for invented IDs.
    (self.tag(nonce, s) == [x, y, z]).then(|| s ^ self.mask(nonce))
  }

  fn mask(&self, [a, b, c, d, e, f, g, h]: [u8; 8]) -> u8 {
    let [first, ..] = siphash24(&self.0, &[0, a, b, c, d, e, f, g, h]).to_le_bytes();
    first
  }

  fn tag(&self, [a, b, c, d, e, f, g, h]: [u8; 8], s: u8) -> [u8; 3] {
    let [x, y, z, ..] = siphash24(&self.0, &[1, a, b, c, d, e, f, g, h, s]).to_le_bytes();
    [x, y, z]
  }
}

impl fmt::Debug for CidKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("CidKey(..)")
  }
}

/// HMAC-SHA-256 with a key from the secret. The first 16 octets of a connection
/// ID's signature are the token that resets its connection.
pub(crate) struct ResetKey {
  key: OkmBlock,
  hkdf: &'static dyn Hkdf,
}

impl ResetKey {
  /// The length of a signature.
  pub(crate) const LEN: usize = 32;

  /// `hkdf` is that of a suite with SHA-256.
  pub(crate) fn new(secret: &Secret, hkdf: &'static dyn Hkdf) -> Self {
    Self {
      key: secret.expand(hkdf, b"fulmar-h3 stateless reset"),
      hkdf,
    }
  }

  pub(crate) fn sign(&self, data: &[u8]) -> [u8; Self::LEN] {
    let mut signature = [0; Self::LEN];
    let tag = self.hkdf.hmac_sign(&self.key, data);
    for (to, from) in signature.iter_mut().zip(tag.as_ref()) {
      *to = *from;
    }
    signature
  }

  /// Whether `signature` is that of `data`, all of it.
  ///
  /// **In constant time.** Whoever could see how many octets of a guess are right
  /// would find the token of somebody else's connection, one octet after the other.
  pub(crate) fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
    let expected = self.sign(data);
    signature.len() == expected.len() && difference(&expected, signature) == 0
  }
}

impl fmt::Debug for ResetKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("ResetKey(..)")
  }
}

/// 0 if `a` and `b`, which have one length, are equal. It looks at every octet of
/// both, whatever it finds.
// `black_box` hides the sum from the optimizer, which could leave the loop at the
// first difference. Not inlined, so that it does not see the comparison with 0.
#[inline(never)]
fn difference(a: &[u8], b: &[u8]) -> u8 {
  let mut sum = 0;
  for (a, b) in a.iter().zip(b) {
    sum = black_box(sum | (a ^ b));
  }
  sum
}

/// SipHash-2-4 (Aumasson and Bernstein, "SipHash: a fast short-input PRF"). The
/// hasher of the standard library takes no key.
fn siphash24(key: &[u8; 16], message: &[u8]) -> u64 {
  let key = u128::from_le_bytes(*key);
  let (k0, k1) = (key as u64, (key >> 64) as u64);
  let mut state = [
    k0 ^ 0x736f_6d65_7073_6575,
    k1 ^ 0x646f_7261_6e64_6f6d,
    k0 ^ 0x6c79_6765_6e65_7261,
    k1 ^ 0x7465_6462_7974_6573,
  ];

  let (words, rest) = message.as_chunks::<8>();
  // The last word is what is left of the message, zeros, and in its highest octet
  // the length of the message modulo 256.
  let mut last = [0; 8];
  for (to, from) in last.iter_mut().zip(rest) {
    *to = *from;
  }
  let [.., length] = &mut last;
  *length = message.len() as u8;

  for word in words.iter().chain([&last]) {
    let word = u64::from_le_bytes(*word);
    let [a, b, c, d] = state;
    let [a, b, c, d] = sip_rounds::<2>([a, b, c, d ^ word]);
    state = [a ^ word, b, c, d];
  }
  let [a, b, c, d] = state;
  let [a, b, c, d] = sip_rounds::<4>([a, b, c ^ 0xff, d]);
  a ^ b ^ c ^ d
}

/// `N` times SipRound.
fn sip_rounds<const N: usize>([mut a, mut b, mut c, mut d]: [u64; 4]) -> [u64; 4] {
  for _ in 0..N {
    a = a.wrapping_add(b);
    b = b.rotate_left(13) ^ a;
    a = a.rotate_left(32);
    c = c.wrapping_add(d);
    d = d.rotate_left(16) ^ c;
    a = a.wrapping_add(d);
    d = d.rotate_left(21) ^ a;
    c = c.wrapping_add(b);
    b = b.rotate_left(17) ^ c;
    c = c.rotate_left(32);
  }
  [a, b, c, d]
}

#[cfg(test)]
mod tests;
