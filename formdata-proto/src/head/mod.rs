//! A part's head, read into a [`Part`]: its name, its filename, its
//! `Content-Type` and its `Content-Transfer-Encoding`.

use http_semantics::{
  grammar::trim_ows,
  media::{MediaType, mime_content_type},
  multipart::PartHead,
};

use crate::{DispositionValue, Flavour, FormDataError, PartField};

/// The field that carries a part's name and filename.
const DISPOSITION: &[u8] = b"Content-Disposition";

/// The field that carries a part's media type.
const CONTENT_TYPE: &[u8] = b"Content-Type";

/// The field that names a part's transfer encoding.
const TRANSFER_ENCODING: &[u8] = b"Content-Transfer-Encoding";

/// One part's head, read: its name, its filename, its `Content-Type` and its
/// `Content-Transfer-Encoding`.
///
/// RFC 7578 §4.8 lets a part carry those three fields, and says of every
/// other: "Other header fields MUST NOT be included and MUST be ignored." So
/// any other field is skipped.
///
/// # The head's lines
///
/// The head is read one line at a time, and every line is read before any
/// field's value is interpreted. A line refuses the part when:
///
/// 1. it holds a CR or an LF, which is [`FormDataError::LineBreak`];
/// 2. it opens with SP or HTAB, and so continues the line above. That is
///    [`FormDataError::FoldedField`] when the line above belongs to one of the
///    three fields read here, and when there is no line above. A continuation
///    of any other field is skipped with that field;
/// 3. it has no colon, the field name before its first colon is empty, or that
///    name holds a byte outside RFC 822's `field-name`, which is every
///    printable US-ASCII byte but the colon. That is
///    [`FormDataError::MalformedFieldName`];
/// 4. it is a second line of one of the three fields read here, which is
///    [`FormDataError::RepeatedField`].
///
/// The first line with a fault answers, with the first of these four that
/// holds of it. Field names are matched ASCII case-insensitively: RFC 7578
/// §4.5's own example writes `content-disposition:`, and a second
/// `Content-Disposition` line in another case is a repeated field.
///
/// Inside a line, every octet but CR and LF is admitted, 0x80 to 0xFF
/// included, in a field's value and in a continuation line, though never in a
/// field name. RFC 7578 §4.2: "Some commonly deployed systems use
/// multipart/form-data with file names directly encoded including octets
/// outside the US-ASCII range."
///
/// A field's value is every byte behind its line's first colon, with SP and
/// HTAB trimmed from both ends, except that `Content-Disposition`'s value goes
/// to its reader untrimmed. That reader skips the OWS itself, so that the
/// `filename` pair can be held to ending where the field ends.
///
/// # `Content-Disposition`
///
/// RFC 7578 §4.2 requires the field, with the disposition type `form-data`
/// and a `name` parameter, and RFC 2183 §2 defines it. It is read in this
/// grammar, which settles every edge those two leave open:
///
/// - OWS is SP and HTAB.
/// - The disposition type is an RFC 2045 `token`, matched ASCII
///   case-insensitively, so `Form-Data` is `form-data`. The bytes before the
///   first OWS or `;` must be one, or the field is malformed.
/// - Behind the type, and behind every parameter's value, stand OWS and then
///   `;` or the end of the value. Anything else refuses the field, so
///   `form-data; name=a b` is refused.
/// - Behind a `;` stand OWS and then the end of the value, or a parameter,
///   `attribute OWS "=" OWS value`. A `;` with nothing but OWS behind it ends
///   the list, straight after the type as after any parameter, so
///   `form-data; name="a";` is read.
/// - The attribute is an RFC 2045 `token`, matched ASCII case-insensitively.
/// - OWS is admitted on both sides of the `=`, as
///   [`DispositionValue`] says. A comment is admitted nowhere.
/// - A value is a quoted value or an RFC 2045 `token`, read as
///   [`DispositionValue`] says. Every parameter's value is read, a skipped
///   one's included, so that the next parameter is found where it begins.
///
/// Each of these faults is [`FormDataError::MalformedDisposition`].
///
/// ## The `name` and `filename` groups
///
/// `name` counts as one parameter together with every parameter named `name`
/// and then `*` and anything after it: `name*`, and RFC 2231's continuations
/// `name*0`, `name*0*` and so on, matched ASCII case-insensitively. `filename`
/// and its starred forms make the `filename` group the same way.
///
/// - Two members of the `name` group are [`FormDataError::RepeatedName`],
///   whatever their values and their forms, so `name` beside `name*` is
///   refused, in either order.
/// - The `filename` group admits one pair: a `filename` and a `filename*`. Any
///   other two members of it are [`FormDataError::RepeatedFilename`], whatever
///   their values: a second `filename`, a second `filename*`, or a
///   continuation beside any other member.
/// - With [`Limits::with_refuse_extended_filename`](crate::Limits::with_refuse_extended_filename)
///   set, a `filename*` and every continuation are
///   [`FormDataError::ExtendedFilename`], alone or beside another member, so
///   the group admits only a lone `filename`. Two plain `filename` parameters
///   are still [`FormDataError::RepeatedFilename`].
/// - A member its group does not admit is refused at its attribute, before
///   anything behind it is read.
/// - `name` and `name*` are each read as the name, [`Part::name`].
/// - `filename` is read as the filename, [`Part::filename`].
/// - `filename*` is read as a `name*` is, with the same refusals, and is never
///   the filename. Beside a `filename`, the pair must be spelled as .NET
///   writes it, which [`FormDataError::FilenameMismatch`] lists, or the head
///   is refused with that error at the end of the second value.
/// - A continuation of either group that is the only member of its group is
///   skipped, and so is every other parameter.
///
/// # The flavours
///
/// [`Flavour::Form`] holds a part to RFC 7578 §4.2: `Content-Disposition` is
/// required, its type is `form-data`, and it carries a name.
///
/// [`Flavour::Nested`] reads the inner parts of RFC 7578 §4.3's nested
/// `multipart/mixed`, which carry `Content-Disposition: file` with a
/// `filename` and no name. In it:
///
/// - `Content-Disposition` is optional, since RFC 2046 does not require it of
///   a `multipart/mixed` part;
/// - its disposition type is not compared, since `file`, `attachment` and
///   `form-data` all occur, but it is still a `token`;
/// - the name is optional, and the filename is read when present;
/// - everything else above applies unchanged: the lines, the grammar, the two
///   views of a value, and the rules of the two groups.
///
/// # The order of refusals
///
/// Every line is walked first, so the first line with a fault answers,
/// wherever a fault of a value stands, and a folded `Content-Disposition` is
/// [`FormDataError::FoldedField`] whatever its first line holds. Then:
///
/// 1. [`FormDataError::MissingDisposition`], when a [`Flavour::Form`] head has
///    no `Content-Disposition`;
/// 2. that field's own faults, in byte order, so the first byte at fault
///    answers: [`FormDataError::MalformedDisposition`],
///    [`FormDataError::NotFormDataDisposition`],
///    [`FormDataError::RepeatedName`], [`FormDataError::RepeatedFilename`],
///    [`FormDataError::FilenameMismatch`] or
///    [`FormDataError::UnsupportedCharset`];
/// 3. [`FormDataError::MissingName`], when a [`Flavour::Form`] head read no
///    member of the `name` group.
///
/// A `Content-Type` value never refuses a part, for the reasons
/// [`PartContentType`] gives, and a `Content-Transfer-Encoding` value is never
/// read past its bytes. Only their lines can refuse one, as any line can.
#[derive(Clone, Copy)]
pub struct Part<'e> {
  /// The value of the `name` or `name*` parameter.
  name: Option<DispositionValue<'e>>,
  /// The value of the `filename` parameter.
  filename: Option<DispositionValue<'e>>,
  /// The `Content-Type`, in one of its three states.
  content_type: PartContentType<'e>,
  /// The `Content-Transfer-Encoding` value, raw.
  transfer_encoding: Option<&'e [u8]>,
}

impl core::fmt::Debug for Part<'_> {
  /// Whether the part has a name, a filename and a transfer encoding, and
  /// whether its content type is absent, parsed or unreadable; never a name, a
  /// filename, a type or an encoding, which are the sender's.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let content_type = match self.content_type {
      PartContentType::Absent => "Absent",
      PartContentType::Parsed(_) => "Parsed",
      PartContentType::Unreadable(_) => "Unreadable",
    };
    f.debug_struct("Part")
      .field("has_name", &self.name.is_some())
      .field("has_filename", &self.filename.is_some())
      .field("content_type", &format_args!("{content_type}"))
      .field("has_transfer_encoding", &self.transfer_encoding.is_some())
      .finish_non_exhaustive()
  }
}

impl<'e> Part<'e> {
  /// The part's name: the value of its `name` parameter, or of its `name*`.
  ///
  /// It is always `Some` in a [`Flavour::Form`] part, whose head is refused
  /// with [`FormDataError::MissingName`] when it carries neither. A
  /// [`Flavour::Nested`] part may have none.
  ///
  /// A `name*` is read as RFC 8187 §3.2.1's `ext-value`, because reqwest
  /// writes one, with no `name` beside it, for any name its percent-encode set
  /// has to escape. [`DispositionValue`] says how each form is read.
  #[must_use]
  pub const fn name(&self) -> Option<DispositionValue<'e>> {
    self.name
  }

  /// The part's filename: the value of its `filename` parameter, when it
  /// carries one.
  ///
  /// `filename=""` gives `Some`, with both views empty, which is not the same
  /// as no filename: an HTML form sends it for a file input left empty.
  ///
  /// # Never use a filename as a path
  ///
  /// A filename is the sender's, and it is untrusted.
  ///
  /// - RFC 7578 §4.2 holds the receiver of a form to RFC 2183 §2.3's rules for
  ///   a receiving mail agent: "do not use the file name blindly, check and
  ///   possibly change to match local file system conventions if applicable,
  ///   and do not use directory path information that may be present."
  /// - RFC 2183 §2.3: "The receiving MUA SHOULD NOT respect any directory path
  ///   information that may seem to be present in the filename parameter."
  /// - RFC 7578 §7: "It is important when interpreting the filename of the
  ///   Content-Disposition header field to not inadvertently overwrite files
  ///   in the recipient's file space."
  ///
  /// Neither view strips a directory path: `/`, `\` and `..` pass through
  /// both. [`DispositionValue`] says what else each view can hold, a NUL and a
  /// line break among them.
  ///
  /// # `filename*` and continuations
  ///
  /// The filename is only ever a plain `filename`. A `filename*`, or an
  /// RFC 2231 continuation such as `filename*0` or `filename*0*`, that is the
  /// only member of the `filename` group gives no filename. RFC 7578 §4.2 says
  /// that a sender MUST NOT use `filename*`. Other readers differ here:
  ///
  /// - Go reads a lone `filename*`, and a lone continuation, as the filename;
  /// - undici reads a lone `filename*`, and throws on a continuation.
  ///
  /// A lone `filename*` is nonetheless read as a `name*` is, so a value that a
  /// `name*` could not hold refuses the head. With
  /// [`Limits::with_refuse_extended_filename`](crate::Limits::with_refuse_extended_filename)
  /// set, a lone `filename*` or continuation is refused as
  /// [`FormDataError::ExtendedFilename`] instead of giving no filename.
  ///
  /// # .NET's `filename` beside `filename*`
  ///
  /// .NET's `MultipartFormDataContent` writes a `filename` and a `filename*`
  /// on every file part, as `filename=test.txt; filename*=utf-8''test.txt`.
  /// Such a part is read only in the spelling .NET writes, the one that every
  /// reader following RFC 8187 and RFC 7578 reads alike, which
  /// [`FormDataError::FilenameMismatch`] lists. Its filename is then the
  /// `filename`, so [`raw`](DispositionValue::raw) is what multer and
  /// actix-web report, and the `filename*` is not handed out.
  ///
  /// Any other pair is [`FormDataError::FilenameMismatch`]. Go and undici
  /// prefer `filename*`, and multer and actix-web keep `filename`, so a pair
  /// spelled otherwise could name a different file to each. Any other two
  /// members of the group are [`FormDataError::RepeatedFilename`].
  ///
  /// A .NET filename that holds a `%`, a backslash or a character outside
  /// US-ASCII is refused. For a name outside US-ASCII, .NET writes its
  /// `filename` as an RFC 2047 encoded-word, such as `"=?utf-8?B?…?="`.
  ///
  /// ## What remains
  ///
  /// An admitted pair names the same file to every reader that follows
  /// RFC 8187. A reader that decodes `filename*` otherwise can see another
  /// name: Netty, which reads a `+` in it as a space, is the known case. And a
  /// lone `filename*` or continuation, which gives no filename here, is a
  /// filename to Go, and a lone `filename*` is one to undici.
  ///
  /// So a deployment that forwards the body to another reader should pass on the
  /// filename this part reports.
  /// [`Limits::with_refuse_extended_filename`](crate::Limits::with_refuse_extended_filename)
  /// narrows what it forwards: every `filename*` and every continuation is
  /// refused, alone or in a pair, and a lone `filename` is the only member of
  /// the group left. The other differences between readers, which
  /// [`DispositionValue`] lists, remain.
  #[must_use]
  pub const fn filename(&self) -> Option<DispositionValue<'e>> {
    self.filename
  }

  /// The part's `Content-Type`: [`PartContentType::Absent`] when the head
  /// carries none, which RFC 7578 §4.4 defaults to `text/plain`.
  #[must_use]
  pub const fn content_type(&self) -> PartContentType<'e> {
    self.content_type
  }

  /// The part's `Content-Transfer-Encoding` value, as sent, with SP and HTAB
  /// trimmed from both ends, when the head carries one.
  ///
  /// It is never checked and never decoded. RFC 7578 §4.7 deprecates the
  /// field, and the part's content comes out as sent.
  #[must_use]
  pub const fn transfer_encoding(&self) -> Option<&'e [u8]> {
    self.transfer_encoding
  }
}

/// A part's `Content-Type`, read in RFC 2045 §5.1's grammar, because a part's
/// head is a MIME header block and not an HTTP field section.
///
/// A value that grammar cannot read is kept raw, as
/// [`Unreadable`](Self::Unreadable), and never refuses the part:
///
/// - a browser's File API sets a part's type to any printable US-ASCII string,
///   such as `Content-Type: jpeg`;
/// - RFC 2045's grammar refuses `text/plain;`;
/// - that grammar reads US-ASCII only, so a value holding an octet above 0x7F
///   is unreadable, although a part's head admits one;
/// - no reader surveyed refuses a body for this field: multer drops the value,
///   and undici and the WHATWG parser draft keep it raw.
#[derive(Debug, Clone, Copy)]
pub enum PartContentType<'e> {
  /// The head carries no `Content-Type`. RFC 7578 §4.4 defaults the type to
  /// `text/plain`.
  Absent,
  /// The value, as [`mime_content_type`] reads it.
  Parsed(MediaType<'e>),
  /// A value [`mime_content_type`] cannot read: the field's value as sent,
  /// with SP and HTAB trimmed from both ends.
  Unreadable(&'e [u8]),
}

/// Reads one part head into a [`Part`], under `flavour`'s rules.
///
/// [`Part`] states the rules and the order of the refusals. Every line is
/// walked first, and only the values of the three fields read here are kept,
/// so that no value is interpreted before the line below it has said that it
/// is not that value's continuation. `http-semantics` reads a byteranges part
/// head the same way, for the same reason.
pub(crate) fn interpret<'e>(
  head: PartHead<'e>,
  flavour: Flavour,
  refuse_extended_filename: bool,
) -> Result<Part<'e>, FormDataError> {
  let mut disposition = None;
  let mut content_type = None;
  let mut transfer_encoding = None;
  // Whether a continuation here continues a field that is skipped. It is false
  // before the first line, so a continuation there is refused.
  let mut in_skipped_field = false;
  for line in head.fields() {
    if line.iter().any(|byte| matches!(*byte, b'\r' | b'\n')) {
      return Err(FormDataError::LineBreak);
    }
    if matches!(line, [b' ' | b'\t', ..]) {
      if in_skipped_field {
        continue;
      }
      return Err(FormDataError::FoldedField);
    }
    let Some(colon) = line.iter().position(|byte| *byte == b':') else {
      return Err(FormDataError::MalformedFieldName);
    };
    let (Some(name), Some(value)) = (line.get(..colon), line.get(colon.saturating_add(1)..)) else {
      return Err(FormDataError::MalformedFieldName);
    };
    if !is_field_name(name) {
      return Err(FormDataError::MalformedFieldName);
    }
    let (field, slot) = if name.eq_ignore_ascii_case(DISPOSITION) {
      (PartField::Disposition, &mut disposition)
    } else if name.eq_ignore_ascii_case(CONTENT_TYPE) {
      (PartField::ContentType, &mut content_type)
    } else if name.eq_ignore_ascii_case(TRANSFER_ENCODING) {
      (PartField::TransferEncoding, &mut transfer_encoding)
    } else {
      in_skipped_field = true;
      continue;
    };
    if slot.is_some() {
      return Err(FormDataError::RepeatedField(field));
    }
    // `Content-Disposition` is kept as received: its reader skips the OWS at
    // either end itself, and needs to see what stands at the field's end.
    *slot = Some(if field == PartField::Disposition {
      value
    } else {
      trim_ows(value)
    });
    in_skipped_field = false;
  }
  let (name, filename) = match disposition {
    Some(value) => {
      let read = crate::disposition::read(value, flavour, refuse_extended_filename)?;
      (read.name, read.filename)
    }
    None if flavour == Flavour::Form => return Err(FormDataError::MissingDisposition),
    None => (None, None),
  };
  if flavour == Flavour::Form && name.is_none() {
    return Err(FormDataError::MissingName);
  }
  let content_type = match content_type {
    None => PartContentType::Absent,
    Some(value) => match mime_content_type(value) {
      Some(media) => PartContentType::Parsed(media),
      None => PartContentType::Unreadable(value),
    },
  };
  Ok(Part {
    name,
    filename,
    content_type,
    transfer_encoding,
  })
}

/// Whether `name` is RFC 822's `field-name`: one or more printable US-ASCII
/// bytes other than the colon, `%x21-39 / %x3B-7E`. A byte above 0x7F is not
/// one, although a field's value admits it.
///
/// `http-semantics` holds the same rule for a byteranges part head, and keeps
/// it private, so this crate keeps its own copy.
fn is_field_name(name: &[u8]) -> bool {
  !name.is_empty()
    && name
      .iter()
      .all(|byte| matches!(*byte, 0x21..=0x39 | 0x3B..=0x7E))
}

#[cfg(test)]
mod tests;
