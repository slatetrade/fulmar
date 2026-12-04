//! Connection roles, fixed at the type level. The client masks outbound
//! frames with a fresh unpredictable key per frame (RFC 6455 §5.3, §10.3)
//! and requires unmasked inbound; the server is the mirror image. Reserved
//! for this crate: the trait is sealed.

use rand_core::Rng as RngCore;

mod sealed {
  pub trait Sealed {}
}

/// A connection role: [`Client`] or [`Server`]. Sealed — drivers stay
/// role-generic by bounding on this trait.
pub trait Role: sealed::Sealed {
  /// Whether inbound frames MUST be masked (server) or MUST NOT (client).
  const EXPECT_MASKED_INBOUND: bool;

  /// The masking key for the next outbound frame (`None` for servers).
  fn next_mask(&mut self) -> Option<[u8; 4]>;
}

/// The client role: owns the masking-key RNG. RFC 6455 §10.3 requires keys
/// be unpredictable — supply a CSPRNG-quality source for public-internet
/// connections.
///
/// `Debug` prints `Client { .. }` and asks nothing of `R`: the RNG is the
/// masking-key source, and what a caller-supplied one prints of its state is not
/// this crate's to decide.
pub struct Client<R> {
  rng: R,
}

impl<R> core::fmt::Debug for Client<R> {
  /// The role's name alone; never the RNG, and no `R: Debug` bound.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Client").finish_non_exhaustive()
  }
}

impl<R> Client<R> {
  /// A client role drawing mask keys from `rng`.
  pub const fn new(rng: R) -> Self {
    Self { rng }
  }

  /// The RNG that draws the mask keys.
  ///
  /// It lets an owner share the stream: draw the next handshake's nonce from
  /// it (`ClientHandshake::new` takes `&mut R`) while the connection that owns
  /// this role is still open, reached through
  /// [`Connection::role_mut`](super::Connection::role_mut). Every draw advances
  /// the stream, so the connection's next mask key is the one after it.
  ///
  /// Sharing is sound under RFC 6455 §5.3's condition, which binds the RNG
  /// whether or not it is shared: "the masking key MUST be derived from a
  /// strong source of entropy, and the masking key for a given frame MUST NOT
  /// make it simple for a server/proxy to predict the masking key for a
  /// subsequent frame." A strong generator's published outputs, a nonce among
  /// them, do not predict its later ones. A generator that is not strong
  /// already fails §5.3 on the connection alone.
  pub fn rng_mut(&mut self) -> &mut R {
    &mut self.rng
  }

  /// Gives the RNG back, in the state the last mask key left it, so a stream
  /// seeded once can serve the next connection.
  pub fn into_rng(self) -> R {
    self.rng
  }
}

impl<R> sealed::Sealed for Client<R> {}

impl<R: RngCore> Role for Client<R> {
  const EXPECT_MASKED_INBOUND: bool = false;

  fn next_mask(&mut self) -> Option<[u8; 4]> {
    let mut key = [0u8; 4];
    self.rng.fill_bytes(&mut key);
    Some(key)
  }
}

/// The server role: no RNG, no mask state.
#[derive(Debug, Copy, Clone, Default)]
pub struct Server;

impl Server {
  /// The server role.
  pub const fn new() -> Self {
    Self
  }
}

impl sealed::Sealed for Server {}

impl Role for Server {
  const EXPECT_MASKED_INBOUND: bool = true;

  fn next_mask(&mut self) -> Option<[u8; 4]> {
    None
  }
}

/// Plain `core` code on fixed buffers, so these run on every tier.
#[cfg(test)]
pub(crate) mod tests {
  use super::{Client, Role};
  use rand_core::Rng as _;

  /// A seeded, deterministic RNG: it fills with a byte counter that starts at
  /// the seed and wraps. One `fill_bytes` of `n` bytes advances it by `n`.
  #[derive(Debug)]
  pub(crate) struct Counter(pub(crate) u8);

  impl rand_core::TryRng for Counter {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
      let mut b = [0u8; 4];
      self.try_fill_bytes(&mut b)?;
      Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
      let mut b = [0u8; 8];
      self.try_fill_bytes(&mut b)?;
      Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
      for d in dest {
        *d = self.0;
        self.0 = self.0.wrapping_add(1);
      }
      Ok(())
    }
  }

  /// A fixed buffer to format into, so the check below runs on every tier.
  struct Out {
    bytes: [u8; 64],
    len: usize,
  }

  impl Out {
    fn new() -> Self {
      Self {
        bytes: [0; 64],
        len: 0,
      }
    }

    fn as_str(&self) -> &str {
      core::str::from_utf8(&self.bytes[..self.len]).unwrap()
    }
  }

  impl core::fmt::Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
      let end = self.len + s.len();
      self
        .bytes
        .get_mut(self.len..end)
        .ok_or(core::fmt::Error)?
        .copy_from_slice(s.as_bytes());
      self.len = end;
      Ok(())
    }
  }

  // The RNG is the masking-key source, so `Debug` of the role names the role and
  // nothing the RNG holds, compact or pretty. `Counter` is `Debug` and prints
  // its state, which is what makes the second half a control: the same RNG,
  // printed itself, shows the byte the first half must not. And the role is
  // printable over an RNG that is not `Debug` at all.
  #[test]
  fn debug_prints_the_role_and_never_the_rng() {
    use core::fmt::Write as _;

    /// An RNG with no `Debug` impl.
    struct Opaque;

    impl rand_core::TryRng for Opaque {
      type Error = core::convert::Infallible;

      fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
      }

      fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
      }

      fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        dest.fill(0);
        Ok(())
      }
    }

    let mut compact = Out::new();
    write!(compact, "{:?}", Client::new(Counter(195))).unwrap();
    assert_eq!(compact.as_str(), "Client { .. }");

    let mut pretty = Out::new();
    write!(pretty, "{:#?}", Client::new(Counter(195))).unwrap();
    assert_eq!(pretty.as_str(), "Client { .. }");

    let mut opaque = Out::new();
    write!(opaque, "{:?}", Client::new(Opaque)).unwrap();
    assert_eq!(opaque.as_str(), "Client { .. }");

    let mut control = Out::new();
    write!(control, "{:?}", Counter(195)).unwrap();
    assert!(control.as_str().contains("195"), "{}", control.as_str());
  }

  #[test]
  fn rng_mut_is_the_stream_the_mask_keys_come_from() {
    let mut client = Client::new(Counter(0));
    let mut drawn = [0u8; 4];
    // A draw through `rng_mut` takes bytes 0..4 of the stream ...
    client.rng_mut().fill_bytes(&mut drawn);
    assert_eq!(drawn, [0, 1, 2, 3]);
    // ... and the role's own next mask key is the four after them.
    assert_eq!(client.next_mask(), Some([4, 5, 6, 7]));
  }

  #[test]
  fn into_rng_continues_where_the_last_mask_key_left_off() {
    let mut client = Client::new(Counter(0));
    // One mask key is one `fill_bytes` of 4 bytes: the stream stands at 4.
    assert_eq!(client.next_mask(), Some([0, 1, 2, 3]));
    let mut rng = client.into_rng();
    let mut next = [0u8; 4];
    rng.fill_bytes(&mut next);
    assert_eq!(next, [4, 5, 6, 7]);
  }
}
