//! The variants of the parser that one build holds, so that one machine times them side by side. The
//! first ones differ from [`Base`] in one thing each. [`Candidate`] has what won among them, and the
//! last ones are the candidate with one thing more.

use memspan::TierKind;

/// What a variant does. The defaults are [`Base`].
pub trait Variant: Copy + 'static {
  const NAME: &'static str;

  /// Whether `P` has the bytes above 0x7F, which RFC 9110 section 5.5 allows in a field value.
  const OBS_TEXT: bool = false;
  /// Whether `P` has the tab as well. Only together with `OBS_TEXT`.
  const TAB: bool = false;

  /// How many positions stage 1 writes for each block without a branch: 4, 6 or 8. A loop writes the
  /// others.
  const WRITES: usize = 8;
  /// How many it writes for each half of a block instead: 3 or 4, or 0 for the whole block at once.
  /// NEON always takes the whole block.
  const HALVES: usize = 0;
  /// On AVX-512, how many positions one compression stores instead: 16, 32 or 64, or 0 for the writes.
  const COMPRESSED: usize = 0;
  /// Up to how many bytes of input keep the writes there all the same. The first position of a
  /// compression comes later than that of a write, and a short head has to wait for it.
  const SHORT: usize = 0;
  /// On AVX-512, whether every check of a line is made on masks, as in `mask_space`.
  const MASK_SPACE: bool = false;
  /// Whether a carry into a block joins the starts of its lines, so that one addition does for two.
  const ONE_ADDITION: bool = false;

  /// Whether volatile stores keep the writes apart, and not an empty `asm!`. Miri can run them.
  const VOLATILE: bool = false;
  /// Whether each head starts with zeros in the index, as an array on the stack would have to.
  const FRESH_INDEX: bool = false;

  /// How many bytes of the target and of `Host` one look-up takes: 16, 32 or 64. AVX-512 takes 64.
  const STEP: usize = 64;
  /// Whether stage 2 reads what stands around a line's two positions with two loads instead of four.
  const TWO_LOADS: bool = false;
  /// Whether stage 2 looks at a name's first letter before it compares the name.
  const FIRST_LETTER: bool = false;
  /// Whether each check of a field line is made once: stage 1 refuses an empty name, for a whole block
  /// at a time, and stage 2 cuts the line out of the input with one check of its bounds.
  const LEAN: bool = false;
}

macro_rules! variants {
  ($($name:literal => $variant:ident { $($constant:ident: $type:ty = $value:expr),* $(,)? })*) => {
    $(
      #[doc = $name]
      #[derive(Clone, Copy, Debug)]
      pub struct $variant;

      impl Variant for $variant {
        const NAME: &'static str = $name;
        $(const $constant: $type = $value;)*
      }
    )*
  };
}

variants! {
  "base" => Base {}
  "6 writes" => SixWrites { WRITES: usize = 6 }
  "4 writes" => FourWrites { WRITES: usize = 4 }
  "4 writes for each half" => Halves4 { HALVES: usize = 4 }
  "3 writes for each half" => Halves3 { HALVES: usize = 3 }
  "one compression, 64 positions" => Compressed64 { COMPRESSED: usize = 64 }
  "one compression, 32 positions" => Compressed32 { COMPRESSED: usize = 32 }
  "one compression, 16 positions" => Compressed16 { COMPRESSED: usize = 16 }
  "one compression, 32 positions, from 193 bytes on" => CompressedLong {
    COMPRESSED: usize = 32,
    SHORT: usize = 192,
  }
  "checks on masks" => MaskSpace { MASK_SPACE: bool = true }
  "one addition" => OneAddition { ONE_ADDITION: bool = true }
  "look-ups of 32 bytes" => Steps32 { STEP: usize = 32 }
  "look-ups of 16 bytes" => Steps16 { STEP: usize = 16 }
  "two loads" => TwoLoads { TWO_LOADS: bool = true }
  "first letter" => FirstLetter { FIRST_LETTER: bool = true }
  "P with bytes above 0x7F" => ObsText { OBS_TEXT: bool = true }
  "P with bytes above 0x7F and the tab" => ObsTextAndTab { OBS_TEXT: bool = true, TAB: bool = true }
  "candidate" => Candidate { WRITES: usize = 6, COMPRESSED: usize = 16 }
  "candidate, each check once" => CandidateLean {
    WRITES: usize = 6,
    COMPRESSED: usize = 16,
    LEAN: bool = true,
  }
  "candidate, P with bytes above 0x7F" => CandidateObsText {
    WRITES: usize = 6,
    COMPRESSED: usize = 16,
    OBS_TEXT: bool = true,
  }
  "candidate, look-ups of 32 bytes" => CandidateSteps32 {
    WRITES: usize = 6,
    COMPRESSED: usize = 16,
    STEP: usize = 32,
  }
  "candidate, 4 writes for each half" => CandidateHalves {
    WRITES: usize = 6,
    COMPRESSED: usize = 16,
    HALVES: usize = 4,
  }
  "candidate, volatile stores" => CandidateVolatile {
    WRITES: usize = 6,
    COMPRESSED: usize = 16,
    VOLATILE: bool = true,
  }
  "candidate, a fresh index" => CandidateFresh {
    WRITES: usize = 6,
    COMPRESSED: usize = 16,
    FRESH_INDEX: bool = true,
  }
}

/// What to do with a variant.
pub trait Visit {
  fn visit<V: Variant>(&mut self);
}

/// Visits every variant whose code on this tier is not the base's, the base first.
pub fn visit_all(kind: TierKind, visitor: &mut impl Visit) {
  visitor.visit::<Base>();
  visitor.visit::<SixWrites>();
  visitor.visit::<FourWrites>();
  if kind != TierKind::Neon {
    visitor.visit::<Halves4>();
    visitor.visit::<Halves3>();
  }
  if kind == TierKind::Avx512 {
    visitor.visit::<Compressed64>();
    visitor.visit::<Compressed32>();
    visitor.visit::<Compressed16>();
    visitor.visit::<CompressedLong>();
    visitor.visit::<MaskSpace>();
  } else {
    visitor.visit::<Steps32>();
    visitor.visit::<Steps16>();
  }
  visitor.visit::<OneAddition>();
  visitor.visit::<TwoLoads>();
  visitor.visit::<FirstLetter>();
  visitor.visit::<ObsText>();
  visitor.visit::<ObsTextAndTab>();
  visit_candidates(kind, visitor);
}

/// Visits the candidate, and what is made from it where that changes the tier's code.
pub fn visit_candidates(kind: TierKind, visitor: &mut impl Visit) {
  visitor.visit::<Candidate>();
  visitor.visit::<CandidateLean>();
  visitor.visit::<CandidateObsText>();
  visitor.visit::<CandidateFresh>();
  if kind != TierKind::Avx512 {
    visitor.visit::<CandidateSteps32>();
    visitor.visit::<CandidateVolatile>();
    if kind != TierKind::Neon {
      visitor.visit::<CandidateHalves>();
    }
  }
}
