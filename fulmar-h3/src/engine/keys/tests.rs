use super::*;
use crate::testing::{for_each_provider, hex, hkdf};
use fulmar_tls::rustls::crypto::CryptoProvider;
use std::collections::HashSet;

for_each_provider! {
  the_format_is_pinned
  connection_ids
  no_id_comes_again
  reset_tokens
  a_random_secret_is_random
}

/// `vectors_sip64` in `vectors.h` of github.com/veorq/SipHash, whose authors are
/// those of SipHash. The key is 00 01 .. 0f, and the message of row n is 00 01 .. n-1.
const VECTORS: [&str; 64] = [
  "310e0edd47db6f72",
  "fd67dc93c539f874",
  "5a4fa9d909806c0d",
  "2d7efbd796666785",
  "b7877127e09427cf",
  "8da699cd64557618",
  "cee3fe586e46c9cb",
  "37d1018bf50002ab",
  "6224939a79f5f593",
  "b0e4a90bdf82009e",
  "f3b9dd94c5bb5d7a",
  "a7ad6b22462fb3f4",
  "fbe50e86bc8f1e75",
  "903d84c02756ea14",
  "eef27a8e90ca23f7",
  "e545be4961ca29a1",
  "db9bc2577fcc2a3f",
  "9447be2cf5e99a69",
  "9cd38d96f0b3c14b",
  "bd6179a71dc96dbb",
  "98eea21af25cd6be",
  "c7673b2eb0cbf2d0",
  "883ea3e395675393",
  "c8ce5ccd8c030ca8",
  "94af49f6c650adb8",
  "eab8858ade92e1bc",
  "f315bb5bb835d817",
  "adcf6b0763612e2f",
  "a5c91da7acaa4dde",
  "716595876650a2a6",
  "28ef495c53a387ad",
  "42c341d8fa92d832",
  "ce7cf2722f512771",
  "e37859f94623f3a7",
  "381205bb1ab0e012",
  "ae97a10fd434e015",
  "b4a31508beff4d31",
  "81396229f0907902",
  "4d0cf49ee5d4dcca",
  "5c73336a76d8bf9a",
  "d0a704536ba93e0e",
  "925958fcd6420cad",
  "a915c29bc8067318",
  "952b79f3bc0aa6d4",
  "f21df2e41d4535f9",
  "87577519048f53a9",
  "10a56cf5dfcd9adb",
  "eb75095ccd986cd0",
  "51a9cb9ecba312e6",
  "96afadfc2ce666c7",
  "72fe52975a4364ee",
  "5a1645b276d592a1",
  "b274cb8ebf87870a",
  "6f9bb4203de7b381",
  "eaecb2a30b22a87f",
  "9924a43cc1315724",
  "bd838d3aafbf8db7",
  "0b1a2a3265d51aea",
  "135079a3231ce660",
  "932b2846e4d70666",
  "e1915f5cb1eca46c",
  "f325965ca16d629f",
  "575ff28e60381be5",
  "724506eb4c328a95",
];

#[test]
fn siphash_vectors() {
  let message: [u8; 64] = core::array::from_fn(|n| n as u8);
  let key: [u8; 16] = *message.first_chunk().unwrap();
  for (n, expected) in VECTORS.iter().enumerate() {
    let hash = siphash24(&key, &message[..n]);
    assert_eq!(hash.to_le_bytes().as_slice(), hex(expected), "{n} octets");
  }
}

/// The octets 00 01 .. 1f.
fn secret() -> Secret {
  Secret::from_bytes(core::array::from_fn(|n| n as u8))
}

/// The expected values come from a program in Python that has nothing in common with
/// this crate, and that finds all of `VECTORS`. If this test fails, an endpoint with the
/// new code does not read what one with the old code has made.
fn the_format_is_pinned(provider: &CryptoProvider) {
  let cids = CidKey::new(&secret(), hkdf(provider));
  let resets = ResetKey::new(&secret(), hkdf(provider));
  assert_eq!(cids.0.as_slice(), hex("51e7aaa78f12fb9ffcb9cb44b659f493"));
  let reset_key: &[u8] = resets.key.as_ref();
  assert_eq!(
    reset_key,
    hex("6b807ee621410c9fcb3b641cff8d64b715e0c555bff91bbbbb6e89a0ee463a1d")
  );

  for (nonce, shard, id, token) in [
    (
      [0; 8],
      0,
      "0000000000000000ab82a745",
      "df8968f19ef1a340f84632cf517a13c2",
    ),
    (
      [1, 2, 3, 4, 5, 6, 7, 8],
      1,
      "010203040506070850469ee3",
      "7d1be724769e097396a85d4abf162e84",
    ),
    (
      [0xff; 8],
      255,
      "ffffffffffffffff82d66fd7",
      "f63224aa9484e6c4391d4f031ad58757",
    ),
  ] {
    let made = cids.make(nonce, shard);
    assert_eq!(made.as_slice(), hex(id));
    assert_eq!(cids.shard(&made), Some(shard));
    assert_eq!(resets.sign(&made)[..16], hex(token));

    for bit in 0..CidKey::LEN * 8 {
      let mut changed = made;
      changed[bit / 8] ^= 1 << (bit % 8);
      assert_eq!(cids.shard(&changed), None, "bit {bit} of {id}");
    }
  }
}

fn connection_ids(provider: &CryptoProvider) {
  let key = CidKey::new(&secret(), hkdf(provider));
  for shard in 0..=255 {
    let id = key.make([9, shard, 7, 200, 0, 1, shard, 3], shard);
    assert_eq!(key.shard(&id), Some(shard));
    // What was made with another key is nobody's.
    let other = CidKey::new(&Secret::from_bytes([shard; 32]), hkdf(provider));
    assert_eq!(other.shard(&id), None);
    // Nor is what has another length, whatever it begins with.
    let longer = [id.as_slice(), &[0; 8]].concat();
    for len in (0..=longer.len()).filter(|len| *len != id.len()) {
      assert_eq!(key.shard(&longer[..len]), None, "{len} octets");
    }
  }

  // One shard makes all of them, and nobody can see that it is one.
  let mut seen = [0; 256];
  for nonce in 0..100_000_u64 {
    let [.., s, _, _, _] = key.make(nonce.to_be_bytes(), 3);
    seen[usize::from(s)] += 1;
  }
  let (least, most) = (seen.iter().min().unwrap(), seen.iter().max().unwrap());
  assert!((260..=530).contains(least), "{least}");
  assert!((260..=530).contains(most), "{most}");
}

/// The token of an ID that came again would be known to whoever had it first. Of 300,000
/// random nonces with 4 octets some ten are not the first of their kind. With 8 octets that
/// happens in one run of 400 million.
fn no_id_comes_again(provider: &CryptoProvider) {
  let key = CidKey::new(&secret(), hkdf(provider));
  let mut octets = vec![0; 300_000 * 8];
  provider.secure_random.fill(&mut octets).unwrap();
  let ids: HashSet<_> = octets
    .as_chunks()
    .0
    .iter()
    .map(|nonce| key.make(*nonce, 3))
    .collect();
  assert_eq!(ids.len(), 300_000);
}

fn reset_tokens(provider: &CryptoProvider) {
  let id = CidKey::new(&secret(), hkdf(provider)).make([1, 2, 3, 4, 5, 6, 7, 8], 9);
  let key = ResetKey::new(&secret(), hkdf(provider));
  let signature = key.sign(&id);
  assert!(key.verify(&id, &signature));

  // The same secret in the next process, and another one.
  assert_eq!(
    ResetKey::new(&secret(), hkdf(provider)).sign(&id),
    signature
  );
  let other = ResetKey::new(&Secret::from_bytes([1; 32]), hkdf(provider));
  assert_ne!(other.sign(&id)[..16], signature[..16]);
  assert!(!other.verify(&id, &signature));
  // Another ID.
  assert!(!key.verify(&id[..11], &signature));

  for bit in 0..ResetKey::LEN * 8 {
    let mut changed = signature;
    changed[bit / 8] ^= 1 << (bit % 8);
    assert!(!key.verify(&id, &changed), "bit {bit}");
  }
  for len in 0..signature.len() {
    assert!(!key.verify(&id, &signature[..len]), "{len} octets");
  }
  let mut longer = signature.to_vec();
  longer.push(0);
  assert!(!key.verify(&id, &longer));
}

fn a_random_secret_is_random(provider: &CryptoProvider) {
  let mut seen = HashSet::new();
  for _ in 0..100 {
    let secret = Secret::random(provider.secure_random).unwrap();
    assert!(seen.insert(*secret.0));
  }

  // A source that fails gives no secret, and in particular not one of zeros.
  #[derive(Debug)]
  struct Broken;

  impl SecureRandom for Broken {
    fn fill(&self, _: &mut [u8]) -> Result<(), GetRandomFailed> {
      Err(GetRandomFailed)
    }
  }

  assert!(Secret::random(&Broken).is_err());
}

#[test]
fn the_names_of_the_types_are_all_that_is_printed() {
  assert_eq!(format!("{:?}", secret()), "Secret(..)");
}
