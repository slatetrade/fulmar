//! What the unit tests of this crate share.

use fulmar_tls::rustls::crypto::{CipherSuite, CryptoProvider, tls13::Hkdf};

/// Makes a test for each provider of this build out of each function, which is given
/// the provider.
macro_rules! for_each_provider {
  ($($name:ident)+) => {
    #[cfg(feature = "tls-ring")]
    mod ring {
      $(
        #[test]
        fn $name() {
          super::$name(&fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
        }
      )+
    }

    #[cfg(feature = "tls-aws-lc-rs")]
    mod aws_lc_rs {
      $(
        #[test]
        fn $name() {
          super::$name(&fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
        }
      )+
    }
  };
}
pub(crate) use for_each_provider;

/// The octets that `text` spells, whatever stands between two of them.
pub(crate) fn hex(text: &str) -> Vec<u8> {
  let digits: Vec<u32> = text
    .chars()
    .filter_map(|digit| digit.to_digit(16))
    .collect();
  let (pairs, rest) = digits.as_chunks::<2>();
  assert!(rest.is_empty(), "half an octet in {text}");
  pairs
    .iter()
    .map(|[high, low]| (high * 16 + low) as u8)
    .collect()
}

/// A starting instant for tests that advance a simulated clock.
pub(crate) fn epoch() -> std::time::Instant {
  std::time::Instant::now()
}

/// That of the suite for Initial packets.
pub(crate) fn hkdf(provider: &CryptoProvider) -> &'static dyn Hkdf {
  let suite = provider
    .tls13_cipher_suites
    .iter()
    .find(|suite| suite.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256)
    .unwrap();
  suite.hkdf_provider
}
