//! A part's `Content-Disposition` value, read by a small scanner of its own.
//!
//! The scanner is not the RFC 9110 `quoted-string` of `http-semantics`, which
//! undoes every `quoted-pair`. A quoted value here ends by its own rule, which
//! knows two escape pairs, because those are the two that the backslash
//! encoders write. [`DispositionValue`] states the rule, and
//! [`Part`](crate::Part) states the grammar this module reads.

use crate::{DispositionValue, Flavour, FormDataError, ValueForm};

/// The disposition type RFC 7578 §4.2 requires of a form's part.
const FORM_DATA: &[u8] = b"form-data";

/// The base of the `name` group.
const NAME: &[u8] = b"name";

/// The base of the `filename` group.
const FILENAME: &[u8] = b"filename";

/// The one charset a `name*` may name.
const UTF_8: &[u8] = b"UTF-8";

/// RFC 2045 §5.1's fifteen `tspecials`, which an RFC 2045 `token` excludes.
const TSPECIALS: &[u8] = b"()<>@,;:\\\"/[]?=";

/// RFC 8187 §3.2.1's `mime-charsetc`, beyond ALPHA and DIGIT.
const CHARSET_SYMBOLS: &[u8] = b"!#$%&+-^_`{}~";

/// RFC 8187 §3.2.1's `attr-char`, beyond ALPHA and DIGIT.
const ATTR_SYMBOLS: &[u8] = b"!#$&+-.^_`|~";

/// The eleven bytes reqwest's percent-encode set leaves as they are beyond
/// `attr-char`, which a `name*` value admits as themselves. The twelfth, `;`,
/// ends the value.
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
/// are a repeat whatever their forms.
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
  /// `filename*`, or any other starred member of the `filename` group:
  /// skipped.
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
      if rest.is_empty() {
        Self::Filename
      } else {
        Self::FilenameStarred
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

/// Reads a `Content-Disposition` value, with its OWS already trimmed from both
/// ends, under `flavour`'s rules, and refuses it at the first byte at fault.
///
/// In byte order, so the first fault met answers:
///
/// - the disposition type: the bytes before the first OWS or `;`, which must
///   be an RFC 2045 `token`, and `form-data` in [`Flavour::Form`];
/// - then, behind the type and behind every value, OWS and then `;` or the
///   end;
/// - behind each `;`, OWS and then the end, or
///   `attribute OWS "=" OWS value`. A second member of the `name` or the
///   `filename` group is refused at its attribute, before anything behind it
///   is read.
///
/// The caller holds a [`Flavour::Form`] part to having a name.
pub(crate) fn read<'e>(
  value: &'e [u8],
  flavour: Flavour,
) -> Result<Disposition<'e>, FormDataError> {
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
  let mut filename_seen = false;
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
    let (attribute, after) = token(after).ok_or(FormDataError::MalformedDisposition)?;
    let parameter = Parameter::of(attribute);
    match parameter {
      Parameter::Name | Parameter::NameExtended | Parameter::NameStarred => {
        if name_seen {
          return Err(FormDataError::RepeatedName);
        }
        name_seen = true;
      }
      Parameter::Filename | Parameter::FilenameStarred => {
        if filename_seen {
          return Err(FormDataError::RepeatedFilename);
        }
        filename_seen = true;
      }
      Parameter::Other => {}
    }
    // OWS on both sides of the `=`, which RFC 822's notation, the one RFC 2183
    // §2 defines the field in, admits between lexical tokens.
    let after = skip_ows(after)
      .strip_prefix(b"=")
      .ok_or(FormDataError::MalformedDisposition)?;
    let after = skip_ows(after);
    let (parsed, after) = match parameter {
      Parameter::NameExtended => extended(after)?,
      Parameter::Name
      | Parameter::NameStarred
      | Parameter::Filename
      | Parameter::FilenameStarred
      | Parameter::Other => plain(after)?,
    };
    match parameter {
      Parameter::Name | Parameter::NameExtended => disposition.name = Some(parsed),
      Parameter::Filename => disposition.filename = Some(parsed),
      Parameter::NameStarred | Parameter::FilenameStarred | Parameter::Other => {}
    }
    rest = after;
  }
}

/// A quoted value, or an RFC 2045 `token`, at the front of `rest`, and what
/// follows it.
///
/// Every parameter but `name*` takes its value this way, a parameter that is
/// skipped included, so that the next parameter is found where it begins.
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

/// A `name*` value at the front of `rest`, RFC 8187 §3.2.1's `ext-value`, and
/// what follows it.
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

/// One byte a `name*` value admits as itself: an RFC 8187 `attr-char`, or one
/// of the eleven reqwest leaves as they are beyond it.
fn is_value_byte(byte: u8) -> bool {
  byte.is_ascii_alphanumeric() || ATTR_SYMBOLS.contains(&byte) || REQWEST_SYMBOLS.contains(&byte)
}

#[cfg(test)]
mod tests;
