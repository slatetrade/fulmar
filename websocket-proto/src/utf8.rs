//! Incremental, fail-fast UTF-8 validation for streaming text payloads.
//!
//! RFC 6455 §8.1 requires text messages to be valid UTF-8, and §5.4 lets a
//! message arrive as arbitrarily-split fragments and frames; Autobahn
//! section 6 additionally requires *fail-fast* behaviour — the connection
//! fails (1007) as soon as a byte makes the text invalid, without waiting
//! for the message to end.
//!
//! State is the explicit well-formed byte-range table from the Unicode
//! standard (TUS Table 3-7), not a DFA lookup table, so the code can be
//! checked against the standard by eye:
//!
//! | lead       | continuation bounds                  |
//! |------------|--------------------------------------|
//! | 00..=7F    | —                                    |
//! | C2..=DF    | 80..=BF                              |
//! | E0         | A0..=BF, then 80..=BF                |
//! | E1..=EC    | 80..=BF ×2                           |
//! | ED         | 80..=9F, then 80..=BF (no surrogates)|
//! | EE..=EF    | 80..=BF ×2                           |
//! | F0         | 90..=BF, then 80..=BF ×2             |
//! | F1..=F3    | 80..=BF ×3                           |
//! | F4         | 80..=8F, then 80..=BF ×2 (≤ U+10FFFF)|
//!
//! C0, C1, F5..=FF, and a continuation byte in lead position are invalid.

/// A byte made the text invalid.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct InvalidUtf8 {
  at: usize,
}

impl InvalidUtf8 {
  /// Index of the offending byte within the input slice of the
  /// [`Utf8Validator::feed`] call that detected it (chunk-relative, not
  /// absolute within the message).
  // The connection's receive path discards the error detail (it only needs
  // the fail-fast verdict to close 1007), so this accessor is exercised only
  // by this module's own tests; kept for diagnostics and oracle assertions.
  #[allow(dead_code)]
  #[inline(always)]
  pub(crate) const fn at(&self) -> usize {
    self.at
  }
}

/// Streaming UTF-8 validator. Feed payload chunks in arrival order; the
/// validator carries in-flight character state across feeds.
#[derive(Debug, Clone)]
pub(crate) struct Utf8Validator {
  /// Continuation bytes still expected for the in-flight character
  /// (0 = at a character boundary).
  need: u8,
  /// Inclusive bounds for the *next* continuation byte. After the
  /// (possibly constrained) second byte is consumed these reset to 80..=BF.
  lower: u8,
  upper: u8,
}

impl Utf8Validator {
  /// A fresh validator, at a character boundary.
  pub(crate) const fn new() -> Self {
    Self {
      need: 0,
      lower: 0x80,
      upper: 0xBF,
    }
  }

  /// True when no character is in flight — a text message may legally end
  /// here (RFC 6455 §8.1: a message truncated mid-character is invalid).
  pub(crate) const fn is_boundary(&self) -> bool {
    self.need == 0
  }

  /// Continuation bytes still required to finish the in-flight character.
  pub(crate) const fn pending_needed(&self) -> u8 {
    self.need
  }

  /// Forgets any in-flight character (for reuse across messages).
  pub(crate) fn reset(&mut self) {
    *self = Self::new();
  }

  /// Validates `input`, advancing the streaming state across all of it.
  ///
  /// Returns the length of the longest prefix of `input` that ends at a
  /// character boundary (the `&str`-sliceable part once any carried prefix
  /// is accounted for). Bytes past that boundary belong to an in-flight
  /// character continued on the next feed.
  ///
  /// After an error the in-flight state is unspecified: call [`reset`] before
  /// reuse, and treat [`is_boundary`] as meaningless until then.
  ///
  /// [`reset`]: Utf8Validator::reset
  /// [`is_boundary`]: Utf8Validator::is_boundary
  // `#[inline]`: per-chunk hot path on the text receive path, and inlining lets
  // the `no-panic` link test prove panic-freedom at the call site.
  #[inline]
  pub(crate) fn feed(&mut self, input: &[u8]) -> Result<usize, InvalidUtf8> {
    const ASCII_MASK_16: u128 = 0x8080_8080_8080_8080_8080_8080_8080_8080;
    const ASCII_MASK_8: u64 = 0x8080_8080_8080_8080;

    let mut complete = 0usize;
    let mut pos = 0usize;
    let mut rest = input;

    let mut need = self.need;
    if need != 0 {
      let mut lower = self.lower;
      let mut upper = self.upper;
      while let Some((&b, tail)) = rest.split_first() {
        if b < lower || b > upper {
          return Err(InvalidUtf8 { at: pos });
        }
        pos = pos.wrapping_add(1);
        rest = tail;
        need = need.saturating_sub(1);
        lower = 0x80;
        upper = 0xBF;
        if need == 0 {
          complete = pos;
          break;
        }
      }
      self.need = need;
      self.lower = lower;
      self.upper = upper;
      if need != 0 {
        return Ok(complete);
      }
    }

    while let Some(&b0) = rest.first() {
      if b0 < 0x80 {
        while let Some((chunk, tail)) = rest.split_first_chunk::<16>() {
          if u128::from_ne_bytes(*chunk) & ASCII_MASK_16 == 0 {
            pos = pos.wrapping_add(16);
            rest = tail;
          } else {
            break;
          }
        }
        if let Some((chunk, tail)) = rest.split_first_chunk::<8>()
          && u64::from_ne_bytes(*chunk) & ASCII_MASK_8 == 0
        {
          pos = pos.wrapping_add(8);
          rest = tail;
        }
        while let Some((&b, tail)) = rest.split_first() {
          if b < 0x80 {
            pos = pos.wrapping_add(1);
            rest = tail;
          } else {
            break;
          }
        }
        complete = pos;
        continue;
      }

      match b0 {
        0xC2..=0xDF => {
          if let Some((&[_, b1], tail)) = rest.split_first_chunk::<2>() {
            if b1 & 0xC0 != 0x80 {
              return Err(InvalidUtf8 {
                at: pos.wrapping_add(1),
              });
            }
            pos = pos.wrapping_add(2);
            complete = pos;
            rest = tail;
          } else {
            self.start(1, 0x80, 0xBF);
            return Ok(complete);
          }
        }
        0xE0..=0xEF => {
          let (lower, upper) = match b0 {
            0xE0 => (0xA0, 0xBF),
            0xED => (0x80, 0x9F),
            _ => (0x80, 0xBF),
          };
          if let Some((&[_, b1, b2], tail)) = rest.split_first_chunk::<3>() {
            if b1 < lower || b1 > upper {
              return Err(InvalidUtf8 {
                at: pos.wrapping_add(1),
              });
            }
            if b2 & 0xC0 != 0x80 {
              return Err(InvalidUtf8 {
                at: pos.wrapping_add(2),
              });
            }
            pos = pos.wrapping_add(3);
            complete = pos;
            rest = tail;
          } else {
            return self.feed_tail(rest, pos, complete);
          }
        }
        0xF0..=0xF4 => {
          let (lower, upper) = match b0 {
            0xF0 => (0x90, 0xBF),
            0xF4 => (0x80, 0x8F),
            _ => (0x80, 0xBF),
          };
          if let Some((&[_, b1, b2, b3], tail)) = rest.split_first_chunk::<4>() {
            if b1 < lower || b1 > upper {
              return Err(InvalidUtf8 {
                at: pos.wrapping_add(1),
              });
            }
            if b2 & 0xC0 != 0x80 {
              return Err(InvalidUtf8 {
                at: pos.wrapping_add(2),
              });
            }
            if b3 & 0xC0 != 0x80 {
              return Err(InvalidUtf8 {
                at: pos.wrapping_add(3),
              });
            }
            pos = pos.wrapping_add(4);
            complete = pos;
            rest = tail;
          } else {
            return self.feed_tail(rest, pos, complete);
          }
        }
        _ => return Err(InvalidUtf8 { at: pos }),
      }
    }
    Ok(complete)
  }

  /// Validates the 1-to-3 trailing bytes of a truncated multibyte sequence at a
  /// character boundary, preserving fail-fast offsets and carrying remaining
  /// continuation bounds into `self`.
  #[inline]
  fn feed_tail(
    &mut self,
    tail: &[u8],
    mut pos: usize,
    complete: usize,
  ) -> Result<usize, InvalidUtf8> {
    for &b in tail {
      if self.need == 0 {
        match b {
          0xE0 => self.start(2, 0xA0, 0xBF),
          0xE1..=0xEC | 0xEE..=0xEF => self.start(2, 0x80, 0xBF),
          0xED => self.start(2, 0x80, 0x9F),
          0xF0 => self.start(3, 0x90, 0xBF),
          0xF1..=0xF3 => self.start(3, 0x80, 0xBF),
          0xF4 => self.start(3, 0x80, 0x8F),
          _ => return Err(InvalidUtf8 { at: pos }),
        }
      } else {
        if b < self.lower || b > self.upper {
          return Err(InvalidUtf8 { at: pos });
        }
        self.need = self.need.saturating_sub(1);
        self.lower = 0x80;
        self.upper = 0xBF;
      }
      pos = pos.wrapping_add(1);
    }
    Ok(complete)
  }

  #[inline]
  fn start(&mut self, need: u8, lower: u8, upper: u8) {
    self.need = need;
    self.lower = lower;
    self.upper = upper;
  }
}

#[cfg(all(test, feature = "std"))]
mod tests {
  use super::*;

  fn feed_all(chunks: &[&[u8]]) -> Result<(), usize> {
    let mut v = Utf8Validator::new();
    for chunk in chunks {
      v.feed(chunk).map_err(|e| e.at())?;
    }
    if v.is_boundary() {
      Ok(())
    } else {
      Err(usize::MAX)
    }
  }

  #[test]
  fn ascii_and_multibyte_whole() {
    assert_eq!(feed_all(&[b"hello"]), Ok(()));
    assert_eq!(feed_all(&["héllo wörld".as_bytes()]), Ok(()));
    assert_eq!(feed_all(&["日本語 𐍈".as_bytes()]), Ok(()));
  }

  #[test]
  fn split_at_every_position_is_accepted() {
    let s = "aé日𐍈z".as_bytes(); // 1-, 2-, 3-, 4-byte chars
    for cut in 0..=s.len() {
      let (l, r) = s.split_at(cut);
      assert_eq!(feed_all(&[l, r]), Ok(()), "cut at {cut}");
    }
  }

  #[test]
  fn complete_boundary_tracks_last_char_end() {
    let mut v = Utf8Validator::new();
    // "é" = C3 A9. Feed "aéb" split mid-é.
    assert_eq!(v.feed(b"a\xC3").unwrap(), 1); // boundary after 'a'
    assert!(!v.is_boundary());
    assert_eq!(v.pending_needed(), 1);
    assert_eq!(v.feed(b"\xA9b").unwrap(), 2); // é completes at 1, 'b' at 2
    assert!(v.is_boundary());
  }

  #[test]
  fn invalid_sequences_fail_fast_at_the_offending_byte() {
    // Overlong "/" (C0 AF): C0 is never a valid lead.
    let mut v = Utf8Validator::new();
    assert_eq!(v.feed(b"\xC0\xAF").unwrap_err().at(), 0);

    // Overlong NUL (E0 80 80): second byte must be A0..=BF.
    let mut v = Utf8Validator::new();
    assert_eq!(v.feed(b"\xE0\x80\x80").unwrap_err().at(), 1);

    // CESU-8 surrogate (ED A0 80): second byte must be 80..=9F.
    let mut v = Utf8Validator::new();
    assert_eq!(v.feed(b"\xED\xA0\x80").unwrap_err().at(), 1);

    // Above U+10FFFF (F4 90 80 80): second byte must be 80..=8F.
    let mut v = Utf8Validator::new();
    assert_eq!(v.feed(b"\xF4\x90\x80\x80").unwrap_err().at(), 1);

    // Overlong (F0 80 ..): F0's second byte must be 90..=BF.
    let mut v = Utf8Validator::new();
    assert_eq!(v.feed(b"\xF0\x80\x80\x80").unwrap_err().at(), 1);

    // F5..FF are never valid leads.
    let mut v = Utf8Validator::new();
    assert_eq!(v.feed(b"a\xF5").unwrap_err().at(), 1);

    // A bare continuation byte is never a valid lead.
    let mut v = Utf8Validator::new();
    assert_eq!(v.feed(b"\x80").unwrap_err().at(), 0);

    // A lead followed by a non-continuation fails at the second byte —
    // including when the split hides it across feeds.
    let mut v = Utf8Validator::new();
    v.feed(b"\xC2").unwrap();
    assert_eq!(v.feed(b"A").unwrap_err().at(), 0);
  }

  #[test]
  fn truncated_message_is_not_a_boundary() {
    let mut v = Utf8Validator::new();
    v.feed(b"\xF0\x9F").unwrap(); // first half of a 4-byte char
    assert!(!v.is_boundary());
    assert_eq!(v.pending_needed(), 2);
    v.reset();
    assert!(v.is_boundary());
  }

  #[test]
  fn accepts_boundary_adjacent_valid_scalars() {
    // The valid mirrors of every constrained bound in the table — the values
    // a narrowed range would silently reject. Each row is self-checked
    // against core::str so the table cannot rot.
    let table: &[(&[u8], char)] = &[
      (b"\xC2\x80", '\u{0080}'),           // first 2-byte
      (b"\xDF\xBF", '\u{07FF}'),           // last 2-byte
      (b"\xE0\xA0\x80", '\u{0800}'),       // first past E0's A0 bound
      (b"\xED\x9F\xBF", '\u{D7FF}'),       // last before surrogates
      (b"\xEE\x80\x80", '\u{E000}'),       // first after surrogates
      (b"\xF0\x90\x80\x80", '\u{10000}'),  // first past F0's 90 bound
      (b"\xF4\x8F\xBF\xBF", '\u{10FFFF}'), // last scalar; F4's 8F bound
    ];
    for &(bytes, ch) in table {
      assert_eq!(
        core::str::from_utf8(bytes).unwrap().chars().next(),
        Some(ch)
      );
      let mut v = Utf8Validator::new();
      assert_eq!(v.feed(bytes).unwrap(), bytes.len(), "{ch:?}");
      assert!(v.is_boundary(), "{ch:?}");
    }
  }

  mod properties {
    use super::*;
    use proptest::{prelude::*, test_runner::TestCaseError};

    /// Single-shot verdict mapping shared by the oracle properties:
    /// Ok ⇔ (no error AND ends at a boundary); a trailing incomplete char
    /// (from_utf8 `error_len() == None`) is pending, not an error; on
    /// invalid input the fail-fast index lands within the invalid sequence.
    fn oracle_agrees(bytes: &[u8]) -> Result<(), TestCaseError> {
      let mut v = Utf8Validator::new();
      let ours = v.feed(bytes);
      match core::str::from_utf8(bytes) {
        Ok(_) => {
          prop_assert!(ours.is_ok());
          prop_assert!(v.is_boundary());
          prop_assert_eq!(ours.unwrap(), bytes.len());
        }
        Err(e) => match e.error_len() {
          None => {
            prop_assert!(ours.is_ok());
            prop_assert!(!v.is_boundary());
            prop_assert_eq!(ours.unwrap(), e.valid_up_to());
          }
          Some(_) => {
            let at = ours.unwrap_err().at();
            prop_assert!(at >= e.valid_up_to());
            prop_assert!(at <= e.valid_up_to() + 3);
          }
        },
      }
      Ok(())
    }

    proptest! {
      /// Any valid string, chunked arbitrarily, validates with boundaries
      /// that line up with `char` boundaries.
      ///
      /// `complete == 0` means "no char boundary inside THIS chunk" (the
      /// chunk may sit wholly inside one multi-byte char), so the absolute
      /// last-known boundary is tracked across feeds, and the validator's
      /// `is_boundary()` must agree with it after every feed.
      #[test]
      fn valid_strings_chunked_anywhere(s in ".*", cuts in proptest::collection::vec(any::<u16>(), 0..8)) {
        let bytes = s.as_bytes();
        let mut points: Vec<usize> =
          cuts.iter().map(|&c| usize::from(c) % (bytes.len() + 1)).collect();
        points.sort_unstable();
        points.dedup();

        let mut v = Utf8Validator::new();
        let mut start = 0;
        let mut last_boundary = 0;
        for &p in points.iter().chain(core::iter::once(&bytes.len())) {
          let complete = v.feed(&bytes[start..p]).unwrap();
          if complete > 0 {
            last_boundary = start + complete;
          }
          // Every reported boundary is a real char boundary in the original.
          prop_assert!(s.is_char_boundary(last_boundary));
          // The validator is at a boundary exactly when the last boundary
          // coincides with the total bytes fed so far.
          prop_assert_eq!(v.is_boundary(), last_boundary == p);
          start = p;
        }
        prop_assert!(v.is_boundary());
        prop_assert_eq!(last_boundary, bytes.len());
      }

      /// Single-shot verdict agrees with `core::str::from_utf8` on
      /// unconstrained random bytes.
      #[test]
      fn verdict_matches_core(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        oracle_agrees(&bytes)?;
      }

      /// Boundary-targeted oracle: a lead from every class (including the
      /// invalid C0/C1/F5..=FF and bare continuations) followed by bytes
      /// straddling the constrained bounds (8F/90/9F/A0). Plain random
      /// bytes almost never exercise a range boundary — this generator
      /// exists so a mutated bound is actually killed by the suite.
      #[test]
      fn boundary_targeted_verdict_matches_core(
        lead in 0x80u8..=0xFF,
        tail in proptest::collection::vec(0x70u8..=0xCF, 0..=3),
      ) {
        let mut seq = vec![lead];
        seq.extend_from_slice(&tail);
        oracle_agrees(&seq)?;
      }
    }
  }
}
