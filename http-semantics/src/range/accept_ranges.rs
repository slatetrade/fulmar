//! RFC 9110 §14.3's `Accept-Ranges`, read.

use super::RangeError;
use crate::grammar::{eq_ignore_ascii, is_token, list_elements};

/// RFC 9110 §14.1.2's unit, the one this crate reads range specifiers under.
const BYTES: &str = "bytes";

/// The unit RFC 9110 §14.3 reserves to say that no range request is supported.
const NONE: &str = "none";

/// RFC 9110 §14.3's `Accept-Ranges`, read across every field line it arrived
/// on.
///
/// ```text
/// Accept-Ranges     = acceptable-ranges
/// acceptable-ranges = 1#range-unit
/// range-unit       = token
/// ```
///
/// RFC 9110 §14.3: "The `Accept-Ranges` field in a response indicates whether
/// an upstream server supports range requests for the target resource." Two
/// units carry a meaning this crate can state, and each has an accessor:
/// [`accepts_bytes`](Self::accepts_bytes) for §14.1.2's `bytes`, and
/// [`names_none`](Self::names_none) for the unit §14.3 reserves — "The range
/// unit `none` is reserved for this purpose." Every unit the field names,
/// those two included, comes back from [`units`](Self::units) in wire order.
///
/// # A list, and walked as one
///
/// `range-unit` is a §5.6.2 `token`, which admits no DQUOTE, so every comma in
/// the value is §5.6.1's separator and RFC 9110 §5.2's join is one more of
/// them: the elements are split by [`list_elements`], the crate's entrance for
/// a recipient list whose elements that split can delimit, line by line. The
/// empty elements §5.6.1.2 makes a recipient ignore are dropped there, and
/// `bytes,` on one line and `none` on the next is the two-unit list it reads
/// as.
///
/// # Advice, and the caller's to weigh
///
/// Neither accessor is a promise, and §14.3 says so in both directions. "A
/// client MAY generate range requests regardless of having received an
/// Accept-Ranges field." And: "Conversely, a client MUST NOT assume that
/// receiving an Accept-Ranges field means that future range requests will
/// return partial responses." That MUST NOT is the caller's, since only the
/// caller decides what to send next. A value naming `none` beside `bytes` is
/// one §14.3 gives no reading of, so both accessors answer `true` for it and
/// the reconciling is the caller's too.
///
/// # No `PartialEq`
///
/// For the reason [`RangesSpecifier`](super::RangesSpecifier) carries none: RFC
/// 9110 §14.1 says "All range unit names are case-insensitive", and the units
/// are kept as the sender spelled them. Compare a unit with
/// [`eq_ignore_ascii`].
#[derive(Clone, Copy)]
pub struct AcceptRanges<L> {
  /// The field lines, kept so [`units`](Self::units) can walk them again
  /// rather than copying a list this crate has nowhere to put.
  lines: L,
  /// Some element is `bytes`, in any case.
  bytes: bool,
  /// Some element is `none`, in any case.
  none: bool,
}

impl<'a, L> AcceptRanges<L>
where
  L: IntoIterator<Item = &'a [u8]> + Clone,
{
  /// Reads an `Accept-Ranges` field's LINES, in wire order. Pass one line as
  /// `[value]`.
  ///
  /// Each unit is matched without regard to case, because RFC 9110 §14.1 says
  /// "All range unit names are case-insensitive" — so `Accept-Ranges: BYTES` is
  /// §14.1.2's unit. [`units`](Self::units) hands back the sender's own bytes.
  ///
  /// `Clone` on `L` is what lets [`units`](Self::units) walk the lines a second
  /// time instead of storing what the first walk found, and it carries a
  /// CONTRACT the bound cannot state: every clone of `lines` yields the same
  /// lines, in the same order. This check walks one clone and every later
  /// [`units`](Self::units) walks another, so a source whose clones share state
  /// — a `core::iter::from_fn` over a `Cell`, say — hands each walk whatever
  /// the walk before it left, and [`units`](Self::units) then reports a list
  /// other than the one checked here, a unit short. An array of lines keeps the
  /// contract, so does a slice's `iter().copied()`, and so does `h1-proto`'s
  /// `HeadView::header_all`, which is `Clone` for the same reason.
  ///
  /// # Errors
  ///
  /// [`RangeError::MalformedAcceptRanges`] when an element is not a `token`, or
  /// when no element is there at all — `acceptable-ranges = 1#range-unit` names
  /// at least one, and lines holding nothing but empty elements, or no line,
  /// name none. An ABSENT field is not this error's to report: a caller holding
  /// no `Accept-Ranges` line has received no advice, and asks nothing here.
  pub fn parse(lines: L) -> Result<Self, RangeError> {
    let mut named = false;
    let mut bytes = false;
    let mut none = false;
    for unit in lines.clone().into_iter().flat_map(list_elements) {
      if !is_token(unit) {
        return Err(RangeError::MalformedAcceptRanges);
      }
      named = true;
      bytes |= eq_ignore_ascii(unit, BYTES);
      none |= eq_ignore_ascii(unit, NONE);
    }
    if !named {
      return Err(RangeError::MalformedAcceptRanges);
    }
    Ok(Self { lines, bytes, none })
  }

  /// Every `range-unit` the field names, in wire order and as the sender wrote
  /// it, OWS-trimmed and with the empty elements dropped.
  ///
  /// Each is a §5.6.2 `token`, which [`parse`](Self::parse) checked, so a unit
  /// is a NAME rather than a span whose grammar is left to someone else: what
  /// a unit this crate does not read MEANS is its own specification's, and
  /// what it may be spelled in is not.
  ///
  /// The walk is over a fresh clone of the lines, so these are the units
  /// [`parse`](Self::parse) checked only when the line source keeps the contract
  /// stated there: every clone yields the same lines.
  pub fn units(&self) -> impl Iterator<Item = &'a [u8]> + use<'a, L> {
    self.lines.clone().into_iter().flat_map(list_elements)
  }
}

impl<L> AcceptRanges<L> {
  /// Whether the field names §14.1.2's `bytes` — the example RFC 9110 §14.3
  /// gives of a server that supports byte-range requests, `Accept-Ranges:
  /// bytes`.
  #[inline]
  pub const fn accepts_bytes(&self) -> bool {
    self.bytes
  }

  /// Whether the field names `none`, the unit §14.3 reserves for a server that
  /// supports no range request at all, "to advise the client not to attempt a
  /// range request on the same request path".
  #[inline]
  pub const fn names_none(&self) -> bool {
    self.none
  }
}

impl<L> core::fmt::Debug for AcceptRanges<L> {
  /// The two facts the accessors report, and never the field lines, which are
  /// the peer's bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("AcceptRanges")
      .field("accepts_bytes", &self.bytes)
      .field("names_none", &self.none)
      .finish_non_exhaustive()
  }
}
