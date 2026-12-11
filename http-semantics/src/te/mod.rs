//! RFC 9110 §10.1.4's `TE`, read as a SENDER may write it.
//!
//! ```text
//! TE                 = #t-codings
//! t-codings          = "trailers" / ( transfer-coding [ weight ] )
//! transfer-coding    = token *( OWS ";" OWS transfer-parameter )
//! transfer-parameter = token BWS "=" BWS ( token / quoted-string )
//! weight = OWS ";" OWS "q=" qvalue
//! qvalue = ( "0" [ "." 0*3DIGIT ] )
//!        / ( "1" [ "." 0*3("0") ] )
//! ```
//!
//! # A sender's reading, not a recipient's
//!
//! A recipient reads `TE` with the tolerance the production builds in: the
//! `BWS` around a `transfer-parameter`'s `=` is parsed and removed, and a `q`
//! among a coding's parameters derives as a `transfer-parameter` like any
//! other. A sender is held to four rules the production alone does not state,
//! and [`SenderTe`] refuses each by name ([`TeError`]):
//!
//! - **`trailers` stands alone.** §10.1.4 makes the keyword the one member that
//!   is no transfer coding: "The TE field value is a list of members, with each
//!   member (aside from `trailers`) consisting of a transfer coding name token
//!   with an optional weight indicating the client's relative preference for
//!   that transfer coding (Section 12.4.2) and optional parameters for that
//!   transfer coding." A parameter or a weight behind it belongs to nothing.
//! - **No whitespace around a parameter's `=`.** The production writes `BWS`
//!   there, and RFC 9110 §5.6.3 says: "A sender MUST NOT generate BWS in
//!   messages."
//! - **A weight is a `qvalue`.** RFC 9110 §12.4.2 names the weight's parameter
//!   "q" without regard to case, so `Q=` is the same weight. Its value is the
//!   `qvalue` production and never a quoted-string, and §12.4.2 bounds it:
//!   "A sender of qvalue MUST NOT generate more than three digits after the
//!   decimal point."
//! - **A weight comes last.** `transfer-coding [ weight ]` puts the weight
//!   behind the whole coding, parameters included, so a parameter written
//!   behind a `q` makes that `q` an ordinary `transfer-parameter` to one
//!   recipient and a misplaced weight to another.
//!
//! # The list around the members
//!
//! RFC 9110 §5.6.1.1 forbids a sender to generate an empty list element, and
//! [`SenderTe::stray_comma`] says whether the value holds one. The empty VALUE
//! is not one: §5.6.1.1 writes a sender's list as `[ 1#element ]`, and RFC 9112
//! §7.4 prints `TE:` among its examples of TE use.
//!
//! The field's lines are ONE value, joined as RFC 9110 §5.2 joins them, so a
//! quoted parameter value opened on one line legitimately continues on the
//! next. Every rule above holds behind that join as well as in front of it.
//!
//! # What is left to the caller
//!
//! RFC 9112 §7.4's two sender MUSTs are about the message rather than the
//! value: a client names no `chunked` in `TE`, and sends the `TE` connection
//! option beside the field. [`SenderTe::names_chunked`] answers the first;
//! the second is a question about the `Connection` field, which this does not
//! read.
//!
//! # Panic-freedom
//!
//! Nothing is indexed and no operator can overflow: the cursor moves with
//! `saturating_add` over offsets that never pass a line's length, and a member
//! name is read with a checked `get`.

use crate::{
  grammar::{
    QuotedScan, eq_ignore_ascii, is_token_byte, scan_quoted, scan_quoted_after_join, skip_ows,
    token_end,
  },
  media::parse_qvalue,
};

/// RFC 9110 §10.1.4's keyword, the one member of a `TE` list that is no
/// transfer coding.
const TRAILERS: &str = "trailers";

/// RFC 9112 §7.1's transfer coding, the one RFC 9112 §7.4 forbids a client to
/// name in `TE`.
const CHUNKED: &str = "chunked";

/// RFC 9110 §12.4.2's weight parameter, compared without regard to case.
const WEIGHT: &str = "q";

/// Why a `TE` field value is not one a sender may write.
///
/// One variant per rule that can refuse, so a caller can name the REASON
/// rather than the refusal. The empty list element RFC 9110 §5.6.1.1 forbids a
/// sender is not among them: it is a question about the list rather than about
/// a member, and [`SenderTe::stray_comma`] answers it.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum TeError {
  /// The value is not RFC 9110 §10.1.4's `#t-codings` at all: a member that
  /// is no `token`, a `;` that introduces no `transfer-parameter`, a parameter
  /// with no `=` or no value, a quoted-string that never closes, or bytes
  /// behind a member that are not the separator.
  #[error("not a TE field value")]
  Malformed,
  /// Whitespace on either side of a `transfer-parameter`'s `=` — the `BWS` the
  /// production writes there, which RFC 9110 §5.6.3 forbids a sender to
  /// generate.
  #[error("whitespace around the = of a TE parameter")]
  BadWhitespace,
  /// `trailers` with a parameter or a weight behind it, neither of which RFC
  /// 9110 §10.1.4 gives the keyword.
  #[error("trailers takes no parameter or weight")]
  TrailersNotBare,
  /// A `q` parameter whose value is not RFC 9110 §12.4.2's `qvalue`: more
  /// than three decimals, a value outside 0 through 1, a quoted-string, or no
  /// value.
  #[error("a TE weight is not a qvalue")]
  NotAQvalue,
  /// A parameter behind the weight, which `transfer-coding [ weight ]` puts
  /// after every parameter of its coding.
  #[error("a TE weight is not the last parameter of its coding")]
  WeightNotLast,
}

/// RFC 9110 §10.1.4's `TE`, as a sender may write it, read as ONE value across
/// every field line of a section.
///
/// Push each line's value in wire order with [`push`](Self::push), then ask
/// [`fault`](Self::fault) for a value no sender may write,
/// [`stray_comma`](Self::stray_comma) for an empty list element, and
/// [`names_chunked`](Self::names_chunked) for RFC 9112 §7.1's coding. A line is
/// pushed rather than an iterator taken, because a sender is itself handed its
/// fields one at a time.
///
/// Every answer is PROVISIONAL until the last line is in: a quoted-string open
/// at the end of one line continues on the next, through the comma RFC 9110
/// §5.2 joins them with, and a `chunked` is reported only from a value whose
/// every member parsed.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SenderTe {
  /// A coding whose quoted parameter value was still open when a field line
  /// ended, waiting for the next line to continue it.
  open: Option<OpenCoding>,
  /// The first rule the value broke. Latched: nothing is derived from a value
  /// past its first fault.
  fault: Option<TeError>,
  /// PROVISIONAL: some member parsed whole and is named `chunked`.
  chunked: bool,
  /// Some element of the combined list is empty.
  saw_empty: bool,
  /// The parse is positioned where an element must appear: at the start, and
  /// after every separator comma. Still true when the last line ends means a
  /// trailing empty element, if anything was named before it.
  expecting: bool,
  /// Some field line was pushed, so the field is PRESENT.
  present: bool,
  /// Some member was named.
  any: bool,
}

/// A transfer coding whose quoted parameter value is still open at the end of a
/// field line.
///
/// Its facts travel with it because they come from a NAME on an earlier line:
/// a token never spans RFC 9110 §5.2's join, whose comma ends it, so only the
/// string and the coding it belongs to can be in flight at a boundary — and no
/// weight, which is a token, and no `trailers`, which takes no parameter.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct OpenCoding {
  /// The coding is named `chunked`.
  chunked: bool,
  /// The line ended on a backslash whose escaped byte has not arrived.
  escape: bool,
}

/// How far one member got.
enum Step {
  /// It ended at this offset, and its facts are committed.
  Ended(usize),
  /// A quoted parameter value is still open; the next line continues it.
  Suspended,
  /// It broke a rule.
  Fault(TeError),
}

impl Default for SenderTe {
  /// [`new`](Self::new), and not a field-wise zero: `expecting` starts TRUE.
  fn default() -> Self {
    Self::new()
  }
}

impl SenderTe {
  /// A value no field line has been pushed into yet — no `TE` field at all.
  pub const fn new() -> Self {
    Self {
      open: None,
      fault: None,
      chunked: false,
      saw_empty: false,
      // A `#` list begins where an element may appear.
      expecting: true,
      present: false,
      any: false,
    }
  }

  /// The first rule the combined value breaks, or `None` for a value a sender
  /// may write. A quoted-string still open when the last line ended is
  /// [`TeError::Malformed`]: RFC 9110 §5.2 has no further line to close it.
  pub const fn fault(&self) -> Option<TeError> {
    if self.fault.is_none() && self.open.is_some() {
      return Some(TeError::Malformed);
    }
    self.fault
  }

  /// Whether the combined value holds an empty list element — a comma, or the
  /// one RFC 9110 §5.2's join puts between two lines, with no element on one
  /// side of it — which §5.6.1.1 forbids a sender to generate.
  ///
  /// The empty VALUE answers `false`: it holds no comma, and RFC 9112 §7.4
  /// prints `TE:` among its examples. So does a value with a [`fault`]: an
  /// element boundary is a fact about a value that parsed.
  ///
  /// [`fault`]: Self::fault
  pub const fn stray_comma(&self) -> bool {
    self.present && self.parsed() && (self.saw_empty || (self.expecting && self.any))
  }

  /// Whether some member is RFC 9112 §7.1's `chunked`, compared without regard
  /// to case — the coding RFC 9112 §7.4 forbids a client to name in `TE`.
  ///
  /// A member's NAME and nothing else: a `chunked` inside a parameter value
  /// opens no member, so `gzip;p=chunked` names `gzip` alone. A value with a
  /// [`fault`](Self::fault) answers `false`, since nothing is concluded from it.
  pub const fn names_chunked(&self) -> bool {
    self.parsed() && self.chunked
  }

  /// Whether every member parsed and no string is left open.
  const fn parsed(&self) -> bool {
    self.fault.is_none() && self.open.is_none()
  }

  /// Folds one `TE` field line's value into the combined value.
  pub fn push(&mut self, value: &[u8]) {
    if self.fault.is_some() {
      return;
    }
    let joined = self.present;
    self.present = true;
    let mut at = 0usize;
    match self.open.take() {
      // §5.2's comma is DATA inside a string, so the open value resumes here,
      // with the join's comma as one of its characters.
      Some(open) => {
        let step = match scan_quoted_after_join(value, open.escape) {
          QuotedScan::Open { escape } => {
            self.open = Some(OpenCoding { escape, ..open });
            return;
          }
          QuotedScan::Invalid => Step::Fault(TeError::Malformed),
          QuotedScan::Closed(end) => self.parameters(value, end, open.chunked),
        };
        match self.settle(value, step) {
          Some(next) => at = next,
          None => return,
        }
      }
      // Outside a string the join's comma is the SEPARATOR, so it opens a new
      // element — and if one was already expected, the element between the two
      // commas is empty.
      None if joined => {
        self.saw_empty |= self.expecting;
        self.expecting = true;
      }
      None => {}
    }

    loop {
      at = skip_ows(value, at);
      match value.get(at) {
        None => return,
        Some(b',') => {
          self.saw_empty |= self.expecting;
          self.expecting = true;
          at = at.saturating_add(1);
          continue;
        }
        Some(_) => {}
      }
      let Some(name_end) = token_end(value, at) else {
        self.fault = Some(TeError::Malformed);
        return;
      };
      self.expecting = false;
      let name = value.get(at..name_end).unwrap_or_default();
      let step = if eq_ignore_ascii(name, TRAILERS) {
        self.trailers(value, name_end)
      } else {
        self.parameters(value, name_end, eq_ignore_ascii(name, CHUNKED))
      };
      match self.settle(value, step) {
        Some(next) => at = next,
        None => return,
      }
    }
  }

  /// Applies how a member ended, returning where the walk resumes on this line,
  /// or `None` where it stops.
  ///
  /// A member that ended is followed by OWS, then a separator comma or the end
  /// of the line, and by nothing else. The comma is left for the walk's own
  /// separator arm, the one place that records the element it opens.
  fn settle(&mut self, value: &[u8], step: Step) -> Option<usize> {
    match step {
      Step::Ended(end) => {
        let next = skip_ows(value, end);
        if matches!(value.get(next), None | Some(b',')) {
          Some(next)
        } else {
          self.fault = Some(TeError::Malformed);
          None
        }
      }
      Step::Suspended => None,
      Step::Fault(fault) => {
        self.fault = Some(fault);
        None
      }
    }
  }

  /// `"trailers"`, which takes nothing behind it: a `;` there would open a
  /// parameter or a weight RFC 9110 §10.1.4 does not give the keyword.
  fn trailers(&mut self, value: &[u8], end: usize) -> Step {
    if value.get(skip_ows(value, end)) == Some(&b';') {
      return Step::Fault(TeError::TrailersNotBare);
    }
    self.any = true;
    Step::Ended(end)
  }

  /// A transfer coding's `*( OWS ";" OWS transfer-parameter )` and its optional
  /// weight, from just past its name, committing the coding once it ends.
  ///
  /// Every `;` introduces a whole parameter: the production brackets nothing,
  /// so `gzip;` is malformed. A `q` is the weight, wherever it stands, and
  /// nothing may follow it.
  fn parameters(&mut self, value: &[u8], at: usize, chunked: bool) -> Step {
    let mut at = at;
    let mut weighted = false;
    loop {
      let semicolon = skip_ows(value, at);
      if value.get(semicolon) != Some(&b';') {
        self.any = true;
        self.chunked |= chunked;
        return Step::Ended(at);
      }
      if weighted {
        return Step::Fault(TeError::WeightNotLast);
      }
      let name_at = skip_ows(value, semicolon.saturating_add(1));
      let Some(name_end) = token_end(value, name_at) else {
        return Step::Fault(TeError::Malformed);
      };
      let argument = match value_at(value, name_end) {
        Ok(start) => start,
        Err(fault) => return Step::Fault(fault),
      };
      if eq_ignore_ascii(value.get(name_at..name_end).unwrap_or_default(), WEIGHT) {
        // §12.4.2's `"q=" qvalue`: digits and a dot, which a token holds, and
        // never a quoted-string.
        let Some(end) = token_end(value, argument) else {
          return Step::Fault(TeError::NotAQvalue);
        };
        if parse_qvalue(value.get(argument..end).unwrap_or_default()).is_none() {
          return Step::Fault(TeError::NotAQvalue);
        }
        weighted = true;
        at = end;
        continue;
      }
      if value.get(argument) == Some(&b'"') {
        match scan_quoted(value, argument.saturating_add(1), false) {
          QuotedScan::Closed(end) => at = end,
          QuotedScan::Open { escape } => {
            self.open = Some(OpenCoding { chunked, escape });
            return Step::Suspended;
          }
          QuotedScan::Invalid => return Step::Fault(TeError::Malformed),
        }
      } else {
        match token_end(value, argument) {
          Some(end) => at = end,
          None => return Step::Fault(TeError::Malformed),
        }
      }
    }
  }
}

/// Where a parameter's value begins, given where its name ended: just past an
/// `=` that stands immediately behind the name and immediately in front of the
/// value.
///
/// Whitespace on either side, with an `=` and a value it separates, is the
/// `BWS` §10.1.4 writes there and §5.6.3 forbids a sender, so it is
/// [`TeError::BadWhitespace`]. A parameter with no `=` at all, or no value
/// behind one, is [`TeError::Malformed`] whatever whitespace it carries.
fn value_at(value: &[u8], name_end: usize) -> Result<usize, TeError> {
  let equals = skip_ows(value, name_end);
  if value.get(equals) != Some(&b'=') {
    return Err(TeError::Malformed);
  }
  let behind = equals.saturating_add(1);
  let start = skip_ows(value, behind);
  if equals == name_end && start == behind {
    return Ok(behind);
  }
  let starts_a_value = value
    .get(start)
    .is_some_and(|&byte| byte == b'"' || is_token_byte(byte));
  Err(if starts_a_value {
    TeError::BadWhitespace
  } else {
    TeError::Malformed
  })
}

#[cfg(test)]
mod tests;
