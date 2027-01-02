//! RFC 9110 §7.6's forwarding fields, read for an intermediary: §7.6.1's
//! `Connection`, as the fields that it keeps out of a message sent on, §7.6.2's
//! `Max-Forwards`, with the rule that section sets for forwarding a request that
//! carries one, and §7.6.3's `Via`.
//!
//! # The part of an intermediary this crate serves
//!
//! The README's roles section rules an intermediary out of this crate's scope
//! and names this module as the exception. What a proxy READS on the way
//! through is read here, and a rule RFC 9110 settles as a function of what was
//! read — §7.6.2's decrement — is computed here. What a proxy WRITES stays its
//! own: nothing here formats a field, so the `Max-Forwards` a forwarded request
//! carries, and the `Via` member a proxy appends for itself, are the caller's
//! to put on the wire.
//!
//! # `Connection`
//!
//! RFC 9110 §7.6.1: "Intermediaries MUST parse a received Connection header
//! field before a message is forwarded and, for each connection-option in this
//! field, remove any header or trailer field(s) from the message with the same
//! name as the connection-option, and then remove the Connection header field
//! itself". [`is_connection_specific`] says which field lines those are, with
//! the ones that belong to a connection whether or not they are listed.
//!
//! Its other reader is whoever writes an HTTP/2 or HTTP/3 message out of fields
//! that were meant for HTTP/1.1, an intermediary or not. RFC 9113 §8.2.2: "An
//! endpoint MUST NOT generate an HTTP/2 message containing connection-specific
//! header fields." RFC 9114 §4.2 says the same of HTTP/3.
//!
//! # `Max-Forwards`
//!
//! RFC 9110 §7.6.2: "The `Max-Forwards` header field provides a mechanism with
//! the TRACE (Section 9.3.8) and OPTIONS (Section 9.3.7) request methods to
//! limit the number of times that the request is forwarded by proxies."
//! [`parse_max_forwards`] reads the value, and [`MaxForwards::decide`] is what
//! the section tells an intermediary to do with it.
//!
//! One rule about the field is not a function of the value, and it is stated
//! here rather than enforced, for a caller that forwards. RFC 9110 §9.3.7: "A
//! proxy MUST NOT generate a Max-Forwards header field while forwarding a
//! request unless that request was received with a Max-Forwards field."
//!
//! # `Via`
//!
//! RFC 9110 §7.6.3: "Each member of the Via field value represents a proxy or
//! gateway that has forwarded the message." [`via`] walks the members in wire
//! order, each as a [`ViaMember`] holding the received protocol, the
//! `received-by`, and the comment if one was written.
//!
//! # Panic-freedom
//!
//! Nothing is indexed and no operator can overflow: the value is folded with
//! `checked_mul` and `checked_add`, where an overflow is a value of its own
//! rather than a fault, the decrement is a `checked_sub`, and the
//! `Via` walk moves its cursor with `saturating_add` over offsets that never
//! pass a line's length. `tests/no_panic.rs` holds the link-time proof, over
//! [`is_connection_specific`], [`parse_max_forwards`], [`MaxForwards::decide`]
//! and [`via`].

use crate::{
  grammar::{
    CommentError, comment_end, eq_ignore_ascii, skip_ows, token_end, token_list_contains, trim_ows,
  },
  media::ascii,
};

/// Which message a field line stands in, for [`is_connection_specific`].
///
/// Not `#[non_exhaustive]`: an HTTP message is one or the other.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum MessageSide {
  /// A request.
  Request,
  /// A response.
  Response,
}

/// Whether a field line belongs to the connection it came over, and so is left
/// out of an HTTP/2 or HTTP/3 message and out of a message that is sent on.
///
/// `connection` holds the values of this message's own `Connection` lines, one
/// item for each line; none at all is a message that has no such field. Names
/// are compared without regard to case, as RFC 9110 §5.1 and §7.6.1 have it.
///
/// - `Connection`, `Proxy-Connection`, `Keep-Alive`, `Transfer-Encoding` and
///   `Upgrade` are always connection-specific: RFC 9113 §8.2.2 names these five.
/// - `TE` stays in a request whose value is `trailers`, in any case, and is left
///   out otherwise. RFC 9113 §8.2.2: "The only exception to this is the TE
///   header field, which MAY be present in an HTTP/2 request; when it is, it
///   MUST NOT contain any value other than "trailers"." **What `connection`
///   lists does not count here,** because RFC 9110 §10.1.4 makes every sender of
///   the field list it: "A sender of TE MUST also send a "TE" connection option
///   within the Connection header field (Section 7.6.1) to inform intermediaries
///   not to forward this field." So a proxy that sends a request on asks for the
///   rest here, and takes the sender's `TE` out itself, `trailers` or not.
/// - Any other field is connection-specific if one of `connection` lists it.
///
/// The answer is about one line. A request with two `TE` lines is asked about
/// twice, and a line that says `trailers` stays though the other is left out.
pub fn is_connection_specific<'a, I>(
  side: MessageSide,
  name: &str,
  value: &[u8],
  connection: I,
) -> bool
where
  I: IntoIterator<Item = &'a [u8]>,
{
  // This is asked for every field of a message, so the length decides first
  // which name is worth comparing.
  let is_always = match name.len() {
    2 if name.eq_ignore_ascii_case("te") => {
      return match side {
        MessageSide::Request => !eq_ignore_ascii(trim_ows(value), "trailers"),
        MessageSide::Response => true,
      };
    }
    7 => name.eq_ignore_ascii_case("upgrade"),
    10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
    16 => name.eq_ignore_ascii_case("proxy-connection"),
    17 => name.eq_ignore_ascii_case("transfer-encoding"),
    _ => false,
  };
  is_always
    || connection
      .into_iter()
      .any(|options| core::str::from_utf8(options).is_ok() && token_list_contains(options, name))
}

/// RFC 9110 §9.3.8's method, one of the two §7.6.2 names.
const TRACE: &str = "TRACE";

/// RFC 9110 §9.3.7's method, the other of the two §7.6.2 names.
const OPTIONS: &str = "OPTIONS";

/// Why a byte string is not an RFC 9110 §7.6.2 `Max-Forwards` value.
///
/// One variant per rule that can refuse, so a test can assert the REASON
/// rather than the refusal. There is one rule today: a digit run of any length
/// is a value, so no count is refused for its size (see [`MaxForwardsValue`]).
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum MaxForwardsError {
  /// The value is not `1*DIGIT`: empty, or holding a byte that is no ASCII
  /// digit — a sign, a space, or the comma two field lines join into.
  #[error("Max-Forwards value is not 1*DIGIT")]
  NotDigits,
}

/// A received `Max-Forwards` value, as [`parse_max_forwards`] read it.
///
/// RFC 9110 §7.6.2's grammar is `Max-Forwards = 1*DIGIT`, with no bound on the
/// digits, so a run naming more than [`u64::MAX`] forwards is grammatical and
/// is no error. It is a value of its own rather than a clamp to the largest
/// count, because a clamp would hand the caller a number the sender did not
/// write; [`MaxForwards::decide`] answers it exactly.
///
/// Not `#[non_exhaustive]`: a `1*DIGIT` value either fits in a `u64` or does
/// not.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum MaxForwardsValue {
  /// The value, which fits in a `u64`.
  Count(u64),
  /// All digits, and naming more than [`u64::MAX`] forwards.
  AboveU64,
}

/// Reads an RFC 9110 §7.6.2 `Max-Forwards` value: `Max-Forwards = 1*DIGIT`.
///
/// RFC 9110 §7.6.2: "The Max-Forwards value is a decimal integer indicating the
/// remaining number of times this request message can be forwarded." Leading
/// zeros keep the sum where it was and cost nothing, so `007` is 7, and a value
/// is never refused for its length: digits naming more than [`u64::MAX`] read
/// as [`MaxForwardsValue::AboveU64`].
///
/// `value` is one field line's value with its OWS already trimmed, as
/// `h1-proto` hands each of them; [`trim_ows`] does that for a caller holding a
/// raw line. `Max-Forwards` is not a list field, since §7.6.2's grammar has no
/// `#`, so a request carrying it on two field lines is the caller's to refuse:
/// joined as RFC 9110 §5.2 joins them, the two values read as one holding a
/// comma, which is not `1*DIGIT`.
///
/// # Errors
///
/// [`MaxForwardsError::NotDigits`] for a value that is not `1*DIGIT`, the empty
/// one included. Digits naming more than [`u64::MAX`] are not an error.
pub fn parse_max_forwards(value: &[u8]) -> Result<MaxForwardsValue, MaxForwardsError> {
  // Emptiness is checked as a digit rule rather than on its own, because an
  // empty slice is vacuously all digits and would otherwise fold to zero.
  if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
    return Err(MaxForwardsError::NotDigits);
  }
  // Every byte is a digit by now, which is what makes `wrapping_sub` the
  // digit's value rather than a guess at one.
  Ok(
    value
      .iter()
      .try_fold(0u64, |count, &digit| {
        count
          .checked_mul(10)?
          .checked_add(u64::from(digit.wrapping_sub(b'0')))
      })
      .map_or(MaxForwardsValue::AboveU64, MaxForwardsValue::Count),
  )
}

/// What RFC 9110 §7.6.2 tells an intermediary to do with a request that
/// carries a `Max-Forwards` — [`decide`](Self::decide)'s answer.
///
/// RFC 9110 §7.6.2: "Each intermediary that receives a TRACE or OPTIONS request
/// containing a Max-Forwards header field MUST check and update its value prior
/// to forwarding the request." Its two outcomes are the first two variants.
/// The third is the section's last sentence, for every other method.
///
/// Not `#[non_exhaustive]`: §7.6.2 closes the set. A request either is or is
/// not TRACE or OPTIONS, and one that is carries a count that is zero or is
/// not.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum MaxForwards {
  /// Forward the request, carrying an updated `Max-Forwards` of this value.
  ///
  /// RFC 9110 §7.6.2: "If the received Max-Forwards value is greater than zero,
  /// the intermediary MUST generate an updated Max-Forwards field in the
  /// forwarded message with a field value that is the lesser of a) the
  /// received value decremented by one (1) or b) the recipient's maximum
  /// supported value for Max-Forwards."
  Forward(u64),
  /// Do not forward the request; answer it as its final recipient.
  ///
  /// RFC 9110 §7.6.2: "If the received value is zero (0), the intermediary
  /// MUST NOT forward the request; instead, the intermediary MUST respond as
  /// the final recipient." RFC 9110 §9.3.8 says the same from TRACE's side:
  /// "The final recipient is either the origin server or the first server to
  /// receive a Max-Forwards value of zero (0) in the request".
  RespondAsFinal,
  /// The method is neither TRACE nor OPTIONS, so §7.6.2's two MUSTs do not bind
  /// it. RFC 9110 §7.6.2: "A recipient MAY ignore a Max-Forwards header field
  /// received with any other request methods." Whether to ignore it, or to
  /// apply the same rule anyway, is the caller's choice.
  MayIgnore,
}

impl MaxForwards {
  /// RFC 9110 §7.6.2's rule, for a request of `method` received carrying a
  /// `Max-Forwards` of `received`, at an intermediary whose own maximum
  /// supported value for the field is `maximum`.
  ///
  /// The two methods §7.6.2 names are TRACE and OPTIONS, compared
  /// case-sensitively, because RFC 9110 §9.1 says "The method token is
  /// case-sensitive": `trace` is no method the section names, and answers
  /// [`MayIgnore`](Self::MayIgnore). For those two, a `received` of zero
  /// answers [`RespondAsFinal`](Self::RespondAsFinal), and any other answers
  /// [`Forward`](Self::Forward) with the lesser of `received - 1` and
  /// `maximum`.
  ///
  /// `received` is what [`parse_max_forwards`] read; a request that carried no
  /// `Max-Forwards` at all is not this function's, since §7.6.2 binds a request
  /// "containing a Max-Forwards header field".
  ///
  /// [`MaxForwardsValue::AboveU64`] answers [`Forward`](Self::Forward) with
  /// `maximum`, exactly: the received value decremented by one is at least
  /// [`u64::MAX`], which is at least `maximum`, so the lesser of the two is
  /// `maximum`.
  pub fn decide(method: &str, received: MaxForwardsValue, maximum: u64) -> Self {
    if method != TRACE && method != OPTIONS {
      return Self::MayIgnore;
    }
    match received {
      MaxForwardsValue::AboveU64 => Self::Forward(maximum),
      MaxForwardsValue::Count(count) => match count.checked_sub(1) {
        None => Self::RespondAsFinal,
        Some(decremented) => Self::Forward(decremented.min(maximum)),
      },
    }
  }
}

/// One member of a `Via` field: one intermediary the message passed through.
///
/// RFC 9110 §7.6.3, with §7.8's two halves of a protocol, §5.6.3's `RWS` and
/// RFC 3986 §3.2.3's `port`:
///
/// ```text
/// Via = #( received-protocol RWS received-by [ RWS comment ] )
/// received-protocol = [ protocol-name "/" ] protocol-version
/// received-by       = pseudonym [ ":" port ]
/// pseudonym         = token
/// protocol-name    = token
/// protocol-version = token
/// RWS            = 1*( SP / HTAB )
/// port        = *DIGIT
/// ```
///
/// Borrows the field line it was read from; nothing is copied.
///
/// # A host is a `pseudonym` here
///
/// RFC 9110 §7.6.3 describes the `received-by` by what it usually holds: "The
/// received-by portion is normally the host and optional port number of a
/// recipient server or client that subsequently forwarded the message.
/// However, if the real host is considered to be sensitive information, a
/// sender MAY replace it with a pseudonym." Its grammar holds either one as a
/// `pseudonym`, and RFC 9110 says why in its list of changes: "For simplicity,
/// we have removed uri-host from the received-by production because it can be
/// encompassed by the existing grammar for pseudonym." So a host name or an
/// IPv4 address reads as a [`pseudonym`](Self::pseudonym), and a bracketed IPv6
/// literal, which no `token` spells, is no `received-by` at all.
///
/// # No `PartialEq`
///
/// A derive would compare every part byte for byte, and the parts do not all
/// compare that way: RFC 9110 §16.7 says "A protocol-name token is
/// case-insensitive", and a `pseudonym` holding a host name compares as a host
/// name does. Compare the accessors one by one, under the rule each part takes.
#[derive(Copy, Clone)]
pub struct ViaMember<'a> {
  /// `protocol-name`, absent where the member wrote only a version.
  protocol_name: Option<&'a str>,
  /// `protocol-version`.
  protocol_version: &'a str,
  /// `pseudonym`: the host, or the name standing in for it.
  pseudonym: &'a str,
  /// `port`, absent where no `:` was written.
  port: Option<&'a str>,
  /// The comment, parentheses included, absent where none was written.
  comment: Option<&'a [u8]>,
}

impl<'a> ViaMember<'a> {
  /// The `protocol-name`, or `None` where the member wrote only a version.
  ///
  /// RFC 9110 §7.6.3: "For brevity, the protocol-name is omitted when the
  /// received protocol is HTTP." So `None` is HTTP, and the RFC's own examples
  /// write it that way.
  #[inline]
  pub const fn protocol_name(&self) -> Option<&'a str> {
    self.protocol_name
  }

  /// The `protocol-version`: what the upstream sender spoke, `1.1` in
  /// `1.1 p.example.net`.
  #[inline]
  pub const fn protocol_version(&self) -> &'a str {
    self.protocol_version
  }

  /// The `pseudonym` of the `received-by`: the host the message was received
  /// by, or the name that sender put in its place.
  #[inline]
  pub const fn pseudonym(&self) -> &'a str {
    self.pseudonym
  }

  /// The `port` of the `received-by`, as written, or `None` where no `:` was.
  ///
  /// RFC 3986 §3.2.3's `port = *DIGIT`, so `Some("")` is a `:` with no digits
  /// behind it, and what number the digits name — or whether one fits a TCP
  /// port — is not this reader's question. RFC 9110 §7.6.3 says what an absent
  /// one means: "If a port is not provided, a recipient MAY interpret that as
  /// meaning it was received on the default port, if any, for the
  /// received-protocol."
  #[inline]
  pub const fn port(&self) -> Option<&'a str> {
    self.port
  }

  /// The member's comment, from its `(` to its `)` and with every escape in
  /// place, or `None` where none was written — so the slice IS the comment's
  /// extent, read by [`comment_end`].
  ///
  /// RFC 9110 §7.6.3: "A sender MAY generate comments to identify the software
  /// of each recipient, analogous to the User-Agent and Server header fields.
  /// However, comments in Via are optional, and a recipient MAY remove them
  /// prior to forwarding the message." What the text says is not this
  /// reader's, and its bytes need not be UTF-8: `obs-text` is `ctext`.
  #[inline]
  pub const fn comment(&self) -> Option<&'a [u8]> {
    self.comment
  }
}

impl core::fmt::Debug for ViaMember<'_> {
  /// The protocol, which is `token`s and names no host, and the lengths of the
  /// rest; never the `received-by` or the comment. RFC 9110 §17.12 asks a
  /// proxy at a firewall to guard "header information that might identify
  /// hosts behind the firewall", and the comment names software.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ViaMember")
      .field("protocol_name", &self.protocol_name)
      .field("protocol_version", &self.protocol_version)
      .field("pseudonym_len", &self.pseudonym.len())
      .field("port_len", &self.port.map(str::len))
      .field("comment_len", &self.comment.map(<[u8]>::len))
      .finish()
  }
}

/// Why a [`via`] walk stopped.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ViaError {
  /// The member is not `received-protocol RWS received-by [ RWS comment ]`: a
  /// part that is not the `token` it must be, a missing `RWS`, a port that is
  /// not digits, a comment with no `RWS` in front of it, or anything but the
  /// list's own comma behind the member.
  #[error("not a Via member")]
  NotAMember,
  /// The member's comment does not read as RFC 9110 §5.6.5's `comment`, for
  /// the reason this carries.
  #[error(transparent)]
  Comment(CommentError),
  /// The member's comment is still open where its field line ends, and a
  /// further `Via` line follows.
  ///
  /// RFC 9110 §5.2 joins the lines with a comma, and inside a comment that
  /// comma is `ctext`, so the comment may well close on the next line — and a
  /// comment that does is not one contiguous slice. A limit of this reader,
  /// which hands every part back borrowed, rather than a fault in the field:
  /// the same limit [`ListError::ValueSpansFieldLines`] names for a
  /// quoted-string.
  ///
  /// [`ListError::ValueSpansFieldLines`]: crate::grammar::ListError::ValueSpansFieldLines
  #[error("a comment spans a field-line join and is not one contiguous slice")]
  CommentSpansFieldLines,
}

/// Walks a `Via` field's members (RFC 9110 §7.6.3), in wire order.
///
/// Takes the field's LINES, and walks them as the one list RFC 9110 §5.2 makes
/// of them. Every part of a member but the comment is a `token` or digits,
/// which hold no comma, so the comma §5.2 joins two lines with is §5.6.1's
/// separator wherever a comment is not open — and inside a member, a comment
/// is read to its close by [`comment_end`], so a
/// comma in its text separates nothing. Empty elements are skipped, as
/// §5.6.1.2 makes a recipient do, and an empty field is a list of none, which
/// `#` admits.
///
/// Latches on the first fault, as this crate's other list readers do: a
/// recipient that read on past a malformed member would be acting on the
/// well-formed rest of a field another recipient refused.
///
/// # Errors
///
/// Each item is a [`ViaError`]; nothing is yielded after the first.
pub fn via<'a, I>(lines: I) -> impl Iterator<Item = Result<ViaMember<'a>, ViaError>>
where
  I: IntoIterator<Item = &'a [u8]>,
{
  Via {
    lines: lines.into_iter(),
    // No line in hand is the same position as a line that has been spent:
    // the next member comes from the next line.
    line: &[],
    at: 0,
    done: false,
  }
}

/// The walk [`via`] hands out: the lines still to come, the one being walked,
/// and where in it the next member starts.
struct Via<'a, I> {
  lines: I,
  line: &'a [u8],
  at: usize,
  /// A fault was reported, or the lines ran out. An `Iterator` is not required
  /// to keep answering `None` once it has, so the walk asks `lines` no more.
  done: bool,
}

impl<'a, I> Iterator for Via<'a, I>
where
  I: Iterator<Item = &'a [u8]>,
{
  type Item = Result<ViaMember<'a>, ViaError>;

  fn next(&mut self) -> Option<Self::Item> {
    loop {
      if self.done {
        return None;
      }
      self.at = skip_ows(self.line, self.at);
      match self.line.get(self.at) {
        // RFC 9110 §5.6.1.2: an empty element, parsed and ignored — or the
        // separator behind a member, which leaves the cursor in front of it.
        Some(&b',') => self.at = self.at.saturating_add(1),
        // The line is spent outside any comment, so §5.2's join is the
        // separator it looks like and the next line opens a new element.
        None => match self.lines.next() {
          Some(line) => {
            self.line = line;
            self.at = 0;
          }
          None => self.done = true,
        },
        Some(_) => {
          let read = member(self.line, self.at);
          return Some(match read {
            Ok((member, end)) => {
              self.at = end;
              Ok(member)
            }
            Err(error) => {
              self.done = true;
              // A comment still open at the end of a line that another line
              // follows is not unterminated: the join may continue it.
              let continued = matches!(error, ViaError::Comment(CommentError::Unterminated))
                && self.lines.next().is_some();
              Err(if continued {
                ViaError::CommentSpansFieldLines
              } else {
                error
              })
            }
          });
        }
      }
    }
  }
}

/// Reads the member that starts at `at` in `line`, and where it ends: at the
/// comma that separates it from the next, or at the end of the line.
fn member(line: &[u8], at: usize) -> Result<(ViaMember<'_>, usize), ViaError> {
  // `received-protocol = [ protocol-name "/" ] protocol-version`. Both halves
  // are `token`s, and a `token` holds no `/`, so the first `/` is the one
  // between them, and a member without one wrote only the version.
  let first_end = token_end(line, at).ok_or(ViaError::NotAMember)?;
  let first = ascii(line.get(at..first_end).unwrap_or_default());
  let (protocol_name, protocol_version, protocol_end) = if line.get(first_end) == Some(&b'/') {
    let version_at = first_end.saturating_add(1);
    let version_end = token_end(line, version_at).ok_or(ViaError::NotAMember)?;
    let version = ascii(line.get(version_at..version_end).unwrap_or_default());
    (Some(first), version, version_end)
  } else {
    (None, first, first_end)
  };

  // `RWS`, which is required: `1.1p.example.net` is one token, not two.
  let by_at = skip_ows(line, protocol_end);
  if by_at == protocol_end {
    return Err(ViaError::NotAMember);
  }

  // `received-by = pseudonym [ ":" port ]`, and `port = *DIGIT`.
  let pseudonym_end = token_end(line, by_at).ok_or(ViaError::NotAMember)?;
  let pseudonym = ascii(line.get(by_at..pseudonym_end).unwrap_or_default());
  let (port, by_end) = if line.get(pseudonym_end) == Some(&b':') {
    let port_at = pseudonym_end.saturating_add(1);
    let port_end = digits_end(line, port_at);
    (
      Some(ascii(line.get(port_at..port_end).unwrap_or_default())),
      port_end,
    )
  } else {
    (None, pseudonym_end)
  };

  // `[ RWS comment ]`: a comment only behind whitespace, and then read to its
  // own close, so the commas inside it are its text.
  let after = skip_ows(line, by_end);
  let (comment, end) = if after > by_end && line.get(after) == Some(&b'(') {
    let close = comment_end(line, after).map_err(ViaError::Comment)?;
    (line.get(after..close), skip_ows(line, close))
  } else {
    (None, after)
  };

  // Behind a member there is the list's comma or the end of the line, and
  // nothing else: a second comment, a stray token or a `(` with no whitespace
  // in front of it is not a `Via` member.
  if !matches!(line.get(end), None | Some(b',')) {
    return Err(ViaError::NotAMember);
  }
  Ok((
    ViaMember {
      protocol_name,
      protocol_version,
      pseudonym,
      port,
      comment,
    },
    end,
  ))
}

/// Where the run of ASCII digits starting at `at` ends — RFC 3986's
/// `*DIGIT`, so possibly where it starts.
fn digits_end(value: &[u8], at: usize) -> usize {
  let mut end = at;
  while value.get(end).is_some_and(u8::is_ascii_digit) {
    end = end.saturating_add(1);
  }
  end
}

#[cfg(test)]
mod tests;
