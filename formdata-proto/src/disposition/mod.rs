//! A part's `Content-Disposition` value, read by a small scanner of its own.
//!
//! The scanner is not the RFC 9110 `quoted-string` of `http-semantics`, which
//! undoes every `quoted-pair`. A quoted value here ends by its own rule, which
//! knows two escape pairs, because those are the two that the backslash
//! encoders write. [`DispositionValue`] states the rule, and
//! [`Part`](crate::Part) states the grammar this module reads.
//!
//! A `filename` beside a `filename*` is admitted only as .NET's template,
//! `filename=<plain>; filename*=utf-8''<attr-chars and %XX>`, the one spelling
//! that every reader following RFC 8187 and RFC 7578 reads alike:
//!
//! 1. `filename` comes before `filename*`;
//! 2. both names are in lowercase, with no OWS on either side of their `=`;
//! 3. `;` or the end of the field as received stands straight behind each
//!    value;
//! 4. the `filename`'s value is printable US-ASCII, 0x20 to 0x7E, with no `%`
//!    and no backslash, quoted or a token;
//! 5. the `filename*` decodes to exactly the `filename`'s bytes;
//! 6. the `filename*` is the parameter straight behind the `filename`;
//! 7. the `filename*`'s value, behind its charset and language, holds only
//!    RFC 8187 `attr-char` bytes and `%XX` escapes;
//! 8. the `filename*` has no language, as in `utf-8''`, with the charset in
//!    any case;
//! 9. the name is not empty;
//! 10. the `filename`'s value holds no `/`, so that its basename is itself.
//!
//! Any other pair is [`FormDataError::FilenameMismatch`]. A reader that decodes
//! `filename*` against RFC 8187 can still name another file, as
//! [`Part::filename`](crate::Part::filename) says.

// gate-exempt: filename=<plain>; filename*=utf-8''<attr-chars and %XX> — a shape example with placeholders, not RFC grammar; no spec spells this string

use crate::{DispositionValue, Flavour, FormDataError, ValueForm};

/// The disposition type RFC 7578 §4.2 requires of a form's part.
const FORM_DATA: &[u8] = b"form-data";

/// The base of the `name` group.
const NAME: &[u8] = b"name";

/// The base of the `filename` group.
const FILENAME: &[u8] = b"filename";

/// `filename*`, spelled as .NET spells it.
const FILENAME_STAR: &[u8] = b"filename*";

/// The one charset a `name*` or a `filename*` may name.
const UTF_8: &[u8] = b"UTF-8";

/// RFC 2045 §5.1's fifteen `tspecials`, which an RFC 2045 `token` excludes.
const TSPECIALS: &[u8] = b"()<>@,;:\\\"/[]?=";

/// RFC 8187 §3.2.1's `mime-charsetc`, beyond ALPHA and DIGIT.
const CHARSET_SYMBOLS: &[u8] = b"!#$%&+-^_`{}~";

/// RFC 8187 §3.2.1's `attr-char`, beyond ALPHA and DIGIT.
const ATTR_SYMBOLS: &[u8] = b"!#$&+-.^_`|~";

/// The eleven bytes reqwest's percent-encode set leaves as they are beyond
/// `attr-char`, which a `name*` or a `filename*` value admits as themselves.
/// The twelfth, `;`, ends the value.
const REQWEST_SYMBOLS: &[u8] = b"'()*,:=@[\\]";

/// What a `Content-Disposition` value gives a part: its name and its filename,
/// when it carries them.
pub(crate) struct Disposition<'e> {
  /// The value of the `name` or `name*` parameter.
  pub(crate) name: Option<DispositionValue<'e>>,
  /// The value of the `filename` parameter.
  pub(crate) filename: Option<DispositionValue<'e>>,
}

/// A parameter, by the part its name plays in the `name` and `filename`
/// groups.
///
/// A group is its base together with every parameter named after the base
/// with a `*`, matched ASCII case-insensitively, so two members of one group
/// are a repeat whatever their forms. The one exception is a `filename` and a
/// `filename*` together, which [`read`] admits as a pair when it is spelled as
/// the module documentation lists.
#[derive(Clone, Copy)]
enum Parameter {
  /// `name`, read as the name.
  Name,
  /// `name*`, read as the name in RFC 8187 §3.2.1's `ext-value`.
  NameExtended,
  /// Any other member of the `name` group, such as RFC 2231's `name*0` or
  /// `name*0*`: skipped.
  NameStarred,
  /// `filename`, read as the filename.
  Filename,
  /// `filename*`, read in RFC 8187 §3.2.1's `ext-value` and never as the
  /// filename. Beside a `filename`, the pair must be spelled as the module
  /// documentation lists.
  FilenameExtended,
  /// Any other member of the `filename` group, such as RFC 2231's
  /// `filename*0` or `filename*0*`: skipped.
  FilenameStarred,
  /// Any other parameter: skipped.
  Other,
}

impl Parameter {
  /// The part a parameter named `attribute` plays.
  fn of(attribute: &[u8]) -> Self {
    if let Some(rest) = member(attribute, NAME) {
      match rest {
        [] => Self::Name,
        [b'*'] => Self::NameExtended,
        _ => Self::NameStarred,
      }
    } else if let Some(rest) = member(attribute, FILENAME) {
      match rest {
        [] => Self::Filename,
        [b'*'] => Self::FilenameExtended,
        _ => Self::FilenameStarred,
      }
    } else {
      Self::Other
    }
  }
}

/// What follows `base` in `attribute` when the attribute names a member of
/// the group built on `base`: nothing for the base itself, and a `*` and
/// anything after it for a starred member. `None` for any other attribute,
/// one whose name merely begins with `base` included.
fn member<'a>(attribute: &'a [u8], base: &[u8]) -> Option<&'a [u8]> {
  let (head, rest) = attribute.split_at_checked(base.len())?;
  let starred_or_plain = matches!(rest, [] | [b'*', ..]);
  (head.eq_ignore_ascii_case(base) && starred_or_plain).then_some(rest)
}

/// Reads a `Content-Disposition` value as received, every byte behind its
/// line's colon, under `flavour`'s rules, and refuses it at the first byte at
/// fault.
///
/// The value arrives untrimmed. OWS at its front is skipped here, and OWS at
/// its end as OWS behind any value is, so the `filename` pair's third rule
/// sees where the field really ends.
///
/// In byte order, so the first fault met answers:
///
/// - the disposition type: the bytes before the first OWS or `;`, which must
///   be an RFC 2045 `token`, and `form-data` in [`Flavour::Form`];
/// - then, behind the type and behind every value, OWS and then `;` or the
///   end;
/// - behind each `;`, OWS and then the end, or
///   `attribute OWS "=" OWS value`. A member of the `name` or the `filename`
///   group that its group does not admit is refused at its attribute, before
///   anything behind it is read;
/// - the second of a `filename` and a `filename*`, at the end of its value,
///   when the pair is not spelled as the module documentation lists.
///
/// The `name` group admits one member. The `filename` group admits one member,
/// or one `filename` and one `filename*` together.
///
/// With `refuse_extended_filename` set, a `filename*` and an RFC 2231
/// continuation such as `filename*0` or `filename*0*` are refused at their
/// attribute with [`FormDataError::ExtendedFilename`], alone or beside any
/// other member, before their value is read. The `filename` group then admits
/// only a lone `filename`.
///
/// The caller holds a [`Flavour::Form`] part to having a name.
pub(crate) fn read<'e>(
  value: &'e [u8],
  flavour: Flavour,
  refuse_extended_filename: bool,
) -> Result<Disposition<'e>, FormDataError> {
  let value = skip_ows(value);
  let end = value
    .iter()
    .position(|byte| matches!(*byte, b' ' | b'\t' | b';'))
    .unwrap_or(value.len());
  let (ty, mut rest) = value
    .split_at_checked(end)
    .ok_or(FormDataError::MalformedDisposition)?;
  if !is_token(ty) {
    return Err(FormDataError::MalformedDisposition);
  }
  if flavour == Flavour::Form && !ty.eq_ignore_ascii_case(FORM_DATA) {
    return Err(FormDataError::NotFormDataDisposition);
  }
  let mut disposition = Disposition {
    name: None,
    filename: None,
  };
  let mut name_seen = false;
  // The `filename` group's members other than the `filename` itself, which is
  // `disposition.filename`: whether a `filename*` has been met, and whether a
  // continuation has.
  let mut filename_extended = false;
  let mut filename_starred = false;
  // Whether the parameter just read is a `filename` that a `filename*` straight
  // behind it may pair with: one written as the pair's first member must be,
  // by its own part of the module documentation's rules 2 to 4, 9 and 10.
  let mut pair_open = false;
  loop {
    // Behind the type, and behind every value: OWS, then `;` or the end.
    rest = skip_ows(rest);
    let Some(after) = rest.strip_prefix(b";") else {
      return if rest.is_empty() {
        Ok(disposition)
      } else {
        Err(FormDataError::MalformedDisposition)
      };
    };
    // Behind a `;`: OWS, then the end, or a parameter. A `;` with nothing but
    // OWS behind it ends the list, after the type as after any parameter.
    let after = skip_ows(after);
    if after.is_empty() {
      return Ok(disposition);
    }
    let (attribute, behind_attribute) = token(after).ok_or(FormDataError::MalformedDisposition)?;
    let parameter = Parameter::of(attribute);
    match parameter {
      Parameter::Name | Parameter::NameExtended | Parameter::NameStarred => {
        if name_seen {
          return Err(FormDataError::RepeatedName);
        }
        name_seen = true;
      }
      // A `filename` and a `filename*` may stand together, each once. A
      // continuation stands only alone. With `refuse_extended_filename`, every
      // starred member is refused by its name alone, so the group can hold
      // only a lone `filename`.
      Parameter::FilenameExtended | Parameter::FilenameStarred if refuse_extended_filename => {
        return Err(FormDataError::ExtendedFilename);
      }
      Parameter::Filename => {
        if disposition.filename.is_some() || filename_starred {
          return Err(FormDataError::RepeatedFilename);
        }
      }
      Parameter::FilenameExtended => {
        if filename_extended || filename_starred {
          return Err(FormDataError::RepeatedFilename);
        }
      }
      Parameter::FilenameStarred => {
        if disposition.filename.is_some() || filename_extended || filename_starred {
          return Err(FormDataError::RepeatedFilename);
        }
        filename_starred = true;
      }
      Parameter::Other => {}
    }
    // OWS on both sides of the `=`, which RFC 822's notation, the one RFC 2183
    // §2 defines the field in, admits between lexical tokens.
    let equals = skip_ows(behind_attribute);
    let behind_equals = equals
      .strip_prefix(b"=")
      .ok_or(FormDataError::MalformedDisposition)?;
    let at_value = skip_ows(behind_equals);
    let (parsed, after) = match parameter {
      Parameter::NameExtended | Parameter::FilenameExtended => extended(at_value)?,
      Parameter::Name
      | Parameter::NameStarred
      | Parameter::Filename
      | Parameter::FilenameStarred
      | Parameter::Other => plain(at_value)?,
    };
    // How the parameter is written, which only the `filename` pair asks about:
    // with no OWS on either side of its `=`, and with `;` or the end of the
    // field straight behind its value.
    let tight = equals.len() == behind_attribute.len() && at_value.len() == behind_equals.len();
    let closed = matches!(after, [] | [b';', ..]);
    // The pair is held to its spelling at the end of its second member's value,
    // before anything behind it is read.
    match parameter {
      Parameter::Name | Parameter::NameExtended => disposition.name = Some(parsed),
      Parameter::Filename => {
        // A `filename` behind the `filename*` breaks rule 1.
        if filename_extended {
          return Err(FormDataError::FilenameMismatch);
        }
        if attribute == FILENAME {
          disposition.filename = Some(parsed);
        }
      }
      Parameter::FilenameExtended => {
        // `pair_open` still speaks of the parameter straight before this one,
        // which rule 6 holds to being the `filename`.
        let admitted = disposition.filename.is_none_or(|filename| {
          pair_open
            && attribute == FILENAME_STAR
            && tight
            && closed
            && extended_reads_alike(parsed.raw())
            && agree(&filename, &parsed)
        });
        if !admitted {
          return Err(FormDataError::FilenameMismatch);
        }
        filename_extended = true;
      }
      Parameter::NameStarred | Parameter::FilenameStarred | Parameter::Other => {}
    }
    // Only the `filename` itself leaves the pair open, and only when it is
    // written as the pair's first member must be. Every other parameter closes
    // it, so a parameter between the two members breaks rule 6.
    pair_open = attribute == FILENAME && tight && closed && plain_reads_alike(parsed.raw());
    rest = after;
  }
}

/// Whether a `filename`'s value reads the same to every reader: one or more
/// bytes of printable US-ASCII, 0x20 to 0x7E, with no `%`, no backslash and no
/// `/`.
///
/// No reader then decodes anything in it, and its basename is itself, which
/// matters to a reader that takes the basename of one member and not of the
/// other. An empty value is refused because a reader can skip a part whose
/// empty `filename*` ends the field.
fn plain_reads_alike(raw: &[u8]) -> bool {
  !raw.is_empty()
    && raw
      .iter()
      .all(|byte| matches!(*byte, 0x20..=0x7E) && !matches!(*byte, b'%' | b'\\' | b'/'))
}

/// Whether a `filename*`'s `ext-value`, which [`extended`] has read, reads the
/// same to every reader: it has no language, and its value holds only RFC 8187
/// `attr-char` bytes and `%XX` escapes, which is what HttpClient's encoder
/// writes.
///
/// Go reads that value as an RFC 2045 `token`, and refuses the whole field at
/// any other byte `extended` admits, such as `(`. actix-web refuses a language
/// that is not a BCP 47 tag. `extended` has held each `%` to two hex digits,
/// which are `attr-char` bytes themselves.
fn extended_reads_alike(raw: &[u8]) -> bool {
  // Neither the charset nor the language holds a `'`, so the language is what
  // stands between the first two, and the value is everything behind them.
  let mut parts = raw.splitn(3, |byte| *byte == b'\'');
  let language = parts.nth(1);
  let value = parts.next();
  matches!(language, Some([]))
    && value.is_some_and(|value| {
      value
        .iter()
        .all(|byte| is_attr_char(*byte) || *byte == b'%')
    })
}

/// Whether two values' decoded views are the same bytes.
///
/// The two views are walked in step, a byte of each at a time, up to the first
/// byte that differs or the end of either, so nothing is copied and nothing is
/// allocated.
fn agree(one: &DispositionValue<'_>, other: &DispositionValue<'_>) -> bool {
  one.decoded().flatten().eq(other.decoded().flatten())
}

/// A quoted value, or an RFC 2045 `token`, at the front of `rest`, and what
/// follows it.
///
/// Every parameter but `name*` and `filename*` takes its value this way, a
/// parameter that is skipped included, so that the next parameter is found
/// where it begins.
fn plain(rest: &[u8]) -> Result<(DispositionValue<'_>, &[u8]), FormDataError> {
  if let Some(inner) = rest.strip_prefix(b"\"") {
    let (raw, after) = quoted(inner).ok_or(FormDataError::MalformedDisposition)?;
    return Ok((DispositionValue::new(raw, ValueForm::Quoted), after));
  }
  let (raw, after) = token(rest).ok_or(FormDataError::MalformedDisposition)?;
  Ok((DispositionValue::new(raw, ValueForm::Token), after))
}

/// The quoted value whose opening DQUOTE stands just before `inner`: its bytes
/// up to the closing DQUOTE, and what follows that DQUOTE. `None` when no
/// DQUOTE closes it.
///
/// From left to right, a backslash and the byte behind it form an escape pair
/// when that byte is DQUOTE or a backslash, and the value ends at the first
/// DQUOTE that no pair took. Any other backslash is a literal byte, and so is
/// every other byte, NUL, the other controls and every octet above 0x7F
/// included.
fn quoted(inner: &[u8]) -> Option<(&[u8], &[u8])> {
  let mut rest = inner;
  loop {
    rest = match rest {
      [] => return None,
      [b'"', after @ ..] => {
        let raw = inner.get(..inner.len().saturating_sub(rest.len()))?;
        return Some((raw, after));
      }
      [b'\\', b'"' | b'\\', after @ ..] => after,
      [_, after @ ..] => after,
    };
  }
}

/// A `name*` or a `filename*` value at the front of `rest`, RFC 8187 §3.2.1's
/// `ext-value`, and what follows it.
///
/// - The charset is one or more `mime-charsetc` bytes closed by a `'`, and it
///   must be `UTF-8`, matched ASCII case-insensitively.
/// - The language is skipped, but its bytes are held to ALPHA, DIGIT and `-`,
///   and a `'` closes it.
/// - The value runs to OWS, `;` or the end. A `%` must have two hex digits
///   behind it, in either case, and every other byte must be an `attr-char` or
///   one of the eleven that reqwest leaves as they are beyond it.
///
/// The raw view is the whole `ext-value`. A quoted value opens with a DQUOTE,
/// which no charset holds, so it is refused as malformed.
fn extended(rest: &[u8]) -> Result<(DispositionValue<'_>, &[u8]), FormDataError> {
  let end = rest
    .iter()
    .position(|byte| !is_charset_byte(*byte))
    .unwrap_or(rest.len());
  let (charset, after) = rest
    .split_at_checked(end)
    .ok_or(FormDataError::MalformedDisposition)?;
  let after = after
    .strip_prefix(b"'")
    .ok_or(FormDataError::MalformedDisposition)?;
  if charset.is_empty() {
    return Err(FormDataError::MalformedDisposition);
  }
  if !charset.eq_ignore_ascii_case(UTF_8) {
    return Err(FormDataError::UnsupportedCharset);
  }
  let end = after
    .iter()
    .position(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'-'))
    .unwrap_or(after.len());
  let mut value = after
    .get(end..)
    .and_then(|after| after.strip_prefix(b"'"))
    .ok_or(FormDataError::MalformedDisposition)?;
  loop {
    value = match value {
      [] | [b' ' | b'\t' | b';', ..] => break,
      [b'%', high, low, after @ ..] if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => after,
      [byte, after @ ..] if is_value_byte(*byte) => after,
      _ => return Err(FormDataError::MalformedDisposition),
    };
  }
  let raw = rest
    .get(..rest.len().saturating_sub(value.len()))
    .ok_or(FormDataError::MalformedDisposition)?;
  Ok((DispositionValue::new(raw, ValueForm::Extended), value))
}

/// `rest` with the OWS at its front skipped: SP and HTAB, and nothing else.
fn skip_ows(mut rest: &[u8]) -> &[u8] {
  while let [b' ' | b'\t', after @ ..] = rest {
    rest = after;
  }
  rest
}

/// The RFC 2045 `token` at the front of `rest`, and what follows it, or `None`
/// when `rest` does not open with a token byte.
fn token(rest: &[u8]) -> Option<(&[u8], &[u8])> {
  let end = rest
    .iter()
    .position(|byte| !is_token_byte(*byte))
    .unwrap_or(rest.len());
  let (token, after) = rest.split_at_checked(end)?;
  (!token.is_empty()).then_some((token, after))
}

/// Whether `bytes` is an RFC 2045 `token`: one or more token bytes.
fn is_token(bytes: &[u8]) -> bool {
  !bytes.is_empty() && bytes.iter().all(|byte| is_token_byte(*byte))
}

/// One byte of RFC 2045 §5.1's `token`: `%x21-7E` minus the fifteen
/// `tspecials`.
///
/// `http-semantics` holds the same rule for a part's `Content-Type`, and keeps
/// it private, so this crate keeps its own copy. It is not RFC 9110's `tchar`:
/// `{` and `}` are token bytes here.
fn is_token_byte(byte: u8) -> bool {
  matches!(byte, 0x21..=0x7E) && !TSPECIALS.contains(&byte)
}

/// One byte of RFC 8187 §3.2.1's `mime-charsetc`.
fn is_charset_byte(byte: u8) -> bool {
  byte.is_ascii_alphanumeric() || CHARSET_SYMBOLS.contains(&byte)
}

/// One byte of RFC 8187 §3.2.1's `attr-char`.
fn is_attr_char(byte: u8) -> bool {
  byte.is_ascii_alphanumeric() || ATTR_SYMBOLS.contains(&byte)
}

/// One byte a `name*` or a `filename*` value admits as itself: an RFC 8187
/// `attr-char`, or one of the eleven reqwest leaves as they are beyond it.
fn is_value_byte(byte: u8) -> bool {
  is_attr_char(byte) || REQWEST_SYMBOLS.contains(&byte)
}

#[cfg(test)]
mod tests;
