//! What goes into the encoder's table when the caller leaves that to the encoder
//! ([`IndexingPolicy::Auto`](super::IndexingPolicy::Auto)).
//!
//! An entry that nobody uses costs the work of putting it in, and pushes another one
//! out. So a value that changes with each message stays out: ids, signatures and
//! times, whatever their field is called. It gives itself away by the value before
//! it, which went in and was never used.

use super::static_table;

/// What is done with a field when the encoder may choose.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum Choice {
  /// It goes in, whatever became of the value before it, if there is room for it at
  /// all.
  Always,
  /// It goes in if the value before it was of use, or if it comes back itself.
  ByUse,
  /// It does not go in.
  Never,
  /// It is marked, so that nobody on the way puts it in either (RFC 7541, section
  /// 7.1.3).
  Secret,
}

impl Choice {
  /// The choice for a name with this index in the static table, `0` for one that is
  /// not there.
  #[inline]
  pub(super) const fn by_name(index: usize) -> Self {
    match index {
      // `authorization`, `proxy-authorization`
      23 | 49 => Self::Secret,
      // `cookie`. A client may send each of its cookies as a field of its own (RFC
      // 9113, section 8.2.3), so the value before it says nothing.
      32 => Self::Always,
      // `age`, `etag`, `if-modified-since`, `if-none-match`, `last-modified`,
      // `location`, `set-cookie`: they belong to one resource or one user.
      21 | 34 | 40 | 41 | 44 | 46 | 55 => Self::Never,
      _ => Self::ByUse,
    }
  }

  /// Whether the choice for a field with this name is [`Secret`](Self::Secret).
  #[inline]
  pub(super) fn is_secret(name: &[u8]) -> bool {
    // Both names have a length that few others have.
    matches!(name.len(), 13 | 19)
      && static_table::find_name(name).is_some_and(|index| Self::by_name(index) == Self::Secret)
  }
}

/// What an entry remembers of its use, and of the values with the same name that came
/// after it and stayed out.
///
/// The number is 0 for an entry that was put in and no more, and 1 for one that was
/// used. Otherwise its upper twelve bits are the hash of a value that stayed out, and
/// the lower four count from 2 how many came after that one.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub(super) struct Seen(u16);

impl Seen {
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  pub(super) const EMPTY: Self = Self(0);

  pub(super) const USED: Self = Self(1);

  /// The hash has the upper bits.
  const HASH: u16 = 0xfff0;
  const FIRST: u16 = 2;
  const LAST: u16 = 15;

  /// Whether another value, with this `hash`, goes in. If not, what the entry
  /// remembers from now on.
  ///
  /// One value is remembered at a time, for thirteen that come after it. So values
  /// that take turns are found out too.
  #[inline]
  pub(super) const fn admits(self, hash: u64) -> Result<(), Self> {
    // The upper bits say where the entry is looked for. These are others.
    let hash = (hash & Self::HASH as u64) as u16;
    let Self(seen) = self;
    if seen == Self::USED.0 || (seen >= Self::FIRST && seen & Self::HASH == hash) {
      Ok(())
    } else if seen == 0 || seen & !Self::HASH == Self::LAST {
      Err(Self(hash | Self::FIRST))
    } else {
      Err(Self(seen.wrapping_add(1)))
    }
  }
}

#[cfg(test)]
mod tests;
