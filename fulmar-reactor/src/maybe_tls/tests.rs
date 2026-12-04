use super::*;
use crate::debug_probe::{assert_withholds_all, shows};

/// A transport that prints, as a caller's wrapper can, what it holds.
struct Leaky;

impl core::fmt::Debug for Leaky {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("STREAM-MARKER")
  }
}

/// A transport with no `Debug` impl at all.
struct Opaque;

// The variant is all it prints. A transport that prints its buffers is not
// asked, and one with no `Debug` prints too, so the impl asks nothing of `S`.
#[test]
fn debug_prints_the_variant_and_never_the_stream() {
  let plain = MaybeTls::Plain(Leaky);
  assert!(
    shows(&Leaky, "STREAM-MARKER"),
    "the control: the stream prints it"
  );
  assert_withholds_all(&plain, b"STREAM-MARKER", &["STREAM-MARKER"]);
  assert_eq!(format!("{plain:?}"), "Plain { .. }");
  assert_eq!(format!("{:?}", MaybeTls::Plain(Opaque)), "Plain { .. }");
}
