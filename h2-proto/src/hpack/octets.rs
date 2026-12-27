//! Names and values are short. Here they are read by their two ends, which overlap, and
//! without a call or a loop.

/// Both ends of `octets`, or all of them, in numbers. Another string of the same length
/// has other numbers. There may be 16 octets at most.
#[inline]
pub(super) fn ends(octets: &[u8]) -> (u64, u64) {
  if let (Some(first), Some(last)) = (octets.first_chunk(), octets.last_chunk()) {
    return (u64::from_le_bytes(*first), u64::from_le_bytes(*last));
  }
  if let (Some(first), Some(last)) = (octets.first_chunk(), octets.last_chunk()) {
    let first = u32::from_le_bytes(*first);
    return (u64::from(first), u64::from(u32::from_le_bytes(*last)));
  }
  let middle = octets.get(octets.len().wrapping_shr(1));
  match (octets.first(), middle, octets.last()) {
    (Some(&first), Some(&middle), Some(&last)) => {
      let all = u32::from_le_bytes([first, middle, last, 0]);
      (u64::from(all), 0)
    }
    _ => (0, 0),
  }
}

/// Whether both strings are the same.
#[inline]
pub(super) fn same(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  if a.len() <= 16 {
    return ends(a) == ends(b);
  }
  if a.len() <= 32
    && let (Some(a), Some(z)) = (a.first_chunk::<16>(), a.last_chunk::<16>())
    && let (Some(b), Some(y)) = (b.first_chunk::<16>(), b.last_chunk::<16>())
  {
    let first = u128::from_le_bytes(*a) ^ u128::from_le_bytes(*b);
    let last = u128::from_le_bytes(*z) ^ u128::from_le_bytes(*y);
    return first | last == 0;
  }
  a == b
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn every_octet_counts() {
    let mut a = [0u8; 40];
    for (octet, i) in a.iter_mut().zip(b'0'..) {
      *octet = i;
    }
    let mut b = a;
    for len in 0..=a.len() {
      assert!(same(&a[..len], &b[..len]), "{len}");
      for at in 0..len {
        b[at] ^= 1;
        assert!(!same(&a[..len], &b[..len]), "{at} of {len}");
        if len <= 16 {
          assert_ne!(ends(&a[..len]), ends(&b[..len]), "{at} of {len}");
        }
        b[at] ^= 1;
      }
      if len > 0 {
        assert!(!same(&a[..len], &b[..len - 1]), "{len}");
      }
    }
  }
}
