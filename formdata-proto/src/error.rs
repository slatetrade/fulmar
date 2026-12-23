//! The errors the reader answers with.

// gate-exempt: filename=<plain>; filename*=utf-8''<attr-chars and %XX> — a shape example with placeholders, not RFC grammar; no spec spells this string

use core::fmt;

use http_semantics::multipart::MultipartError;

/// Why a form could not be read: a refused `Content-Type`, a refused part
/// head, a framing fault, or a limit.
///
/// - [`ContentType`](Self::ContentType), [`NotFormData`](Self::NotFormData),
///   [`MissingBoundary`](Self::MissingBoundary) and
///   [`RepeatedBoundary`](Self::RepeatedBoundary) refuse to build a reader, and
///   so does [`Framing`](Self::Framing) when it carries the framer's
///   [`InvalidBoundary`](MultipartError::InvalidBoundary) or
///   [`ScratchTooShort`](MultipartError::ScratchTooShort).
/// - Every other error ends the body, [`Framing`](Self::Framing)'s other
///   refusals included. A reader that has yielded one yields nothing more, on
///   the cursor that yielded it and on every later one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FormDataError {
  /// The `Content-Type` value cannot be read as an RFC 9110 §8.3.1 media type.
  #[error("the Content-Type value is not a media type")]
  ContentType,
  /// The media type is not `multipart/form-data`, with its type and subtype
  /// compared ASCII case-insensitively.
  #[error("the media type is not multipart/form-data")]
  NotFormData,
  /// The `Content-Type` has no `boundary` parameter, or has exactly one
  /// starred member of the group (`boundary*`, `boundary*0` and so on) and no
  /// plain one.
  #[error("the Content-Type has no boundary parameter")]
  MissingBoundary,
  /// The `Content-Type` has two members of the `boundary` group, whatever
  /// their values and whether or not either is starred.
  ///
  /// The group is every parameter named `boundary`, or `boundary` followed by
  /// `*` and anything else, with names matched ASCII case-insensitively. A
  /// reader that picked one of two boundaries would frame the same body
  /// differently from a reader that picked the other.
  #[error("the Content-Type has more than one boundary parameter")]
  RepeatedBoundary,
  /// The multipart framer refused the body or the boundary, and says why.
  ///
  /// The framer's refusal is carried unchanged, so a part head longer than
  /// [`Limits::max_part_head_bytes`](crate::Limits::max_part_head_bytes) is
  /// [`HeadTooLarge`](MultipartError::HeadTooLarge). A boundary longer than 70
  /// bytes once unescaped is carried as
  /// [`InvalidBoundary`](MultipartError::InvalidBoundary) too.
  #[error("multipart framing refused: {0}")]
  Framing(MultipartError),
  /// A part head has no `Content-Disposition` field, in a form that requires
  /// one.
  #[error("the part head has no Content-Disposition field")]
  MissingDisposition,
  /// A part head's disposition type is a token other than `form-data`,
  /// compared ASCII case-insensitively, in a form that requires that type.
  #[error("the disposition type is not form-data")]
  NotFormDataDisposition,
  /// A part head has no `name` parameter and no `name*`, in a form that
  /// requires a name.
  #[error("the part head has no name parameter")]
  MissingName,
  /// A part head holds two members of the `name` group.
  ///
  /// The group is `name` together with every parameter named after it with a
  /// `*`, matched ASCII case-insensitively. `name` and `name*` together are
  /// two members.
  #[error("the part head names its name parameter more than once")]
  RepeatedName,
  /// A part head holds two members of the `filename` group, formed as the
  /// `name` group is, other than the one pair the group admits.
  ///
  /// The group admits one `filename` and one `filename*` together, and
  /// [`FilenameMismatch`](Self::FilenameMismatch) refuses that pair when it is
  /// not spelled as .NET writes it. A second `filename`, a second `filename*`,
  /// and an RFC 2231 continuation such as `filename*0` beside any other member
  /// are each refused here. When
  /// [`Limits::with_refuse_extended_filename`](crate::Limits::with_refuse_extended_filename)
  /// is set, every starred member is
  /// [`ExtendedFilename`](Self::ExtendedFilename) instead, so only two plain
  /// `filename` parameters are refused here.
  #[error("the part head names its filename parameter more than once")]
  RepeatedFilename,
  /// A part head holds a `filename*`, or an RFC 2231 continuation of the
  /// `filename` group such as `filename*0` or `filename*0*`, and
  /// [`Limits::with_refuse_extended_filename`](crate::Limits::with_refuse_extended_filename)
  /// is set.
  ///
  /// It is refused at its attribute, before its value is read, whether it
  /// stands alone or beside another member of the group. RFC 7578 §4.2 says
  /// that a sender MUST NOT use the RFC 5987 encoding that adds a `filename*`,
  /// so no conforming sender writes one.
  #[error("the part head carries a filename* or a filename continuation")]
  ExtendedFilename,
  /// A part head holds a `filename` and a `filename*` that are not spelled as
  /// .NET writes them.
  ///
  /// .NET's `MultipartFormDataContent` writes both on every file part, as
  /// `filename=test.txt; filename*=utf-8''test.txt`. The `filename` group
  /// admits that pair only as .NET's template,
  /// `filename=<plain>; filename*=utf-8''<attr-chars and %XX>`, the one
  /// spelling that every reader following RFC 8187 and RFC 7578 reads alike:
  ///
  /// 1. `filename` comes before `filename*`;
  /// 2. both names are in lowercase, with no OWS on either side of their `=`;
  /// 3. `;` or the end of the field as received stands straight behind each
  ///    value;
  /// 4. the `filename`'s value is printable US-ASCII, 0x20 to 0x7E, with no `%`
  ///    and no backslash, quoted or a token;
  /// 5. the `filename*` decodes to exactly the `filename`'s bytes;
  /// 6. the `filename*` is the parameter straight behind the `filename`;
  /// 7. the `filename*`'s value, behind its charset and language, holds only
  ///    RFC 8187 `attr-char` bytes and `%XX` escapes;
  /// 8. the `filename*` has no language, as in `utf-8''`, with the charset in
  ///    any case;
  /// 9. the name is not empty;
  /// 10. the `filename`'s value holds no `/`, so that its basename is itself.
  ///
  /// The filename is then the `filename`. Any other pair is refused here, at
  /// the end of its second value. Readers part ways on every other spelling: Go
  /// and undici prefer `filename*`, multer and actix-web keep `filename`, and
  /// they end, unescape and validate values differently. So a pair such as
  /// `filename="evil.php"; filename*=UTF-8''safe.jpg` could name a different
  /// file to each. [`Part::filename`](crate::Part::filename) says what remains
  /// for a reader that departs from RFC 8187.
  ///
  /// A .NET filename that holds a `%`, a backslash or a character outside
  /// US-ASCII is therefore refused. For a name outside US-ASCII, .NET writes
  /// the `filename` as an RFC 2047 encoded-word, `"=?utf-8?B?…?="`. .NET
  /// refuses an empty file name itself, and a file name holds no `/`.
  ///
  /// Like the field's other refusals, this one is reported where it is first
  /// known, reading from left to right, so a refusal later in the field is
  /// never reached. When
  /// [`Limits::with_refuse_extended_filename`](crate::Limits::with_refuse_extended_filename)
  /// is set, the `filename*` of every pair is refused as
  /// [`ExtendedFilename`](Self::ExtendedFilename) at its attribute before this
  /// error is reached.
  #[error("the part head's filename and filename* parameters are not spelled as one pair")]
  FilenameMismatch,
  /// A part head holds a second line of a field the reader interprets.
  #[error("the part head holds more than one {0} field")]
  RepeatedField(PartField),
  /// A `Content-Disposition` value does not follow the grammar the reader
  /// implements: its disposition type is missing or not a token, a parameter
  /// is malformed, or something other than whitespace and `;` follows a value.
  #[error("the Content-Disposition value is malformed")]
  MalformedDisposition,
  /// A `name*` or a `filename*` value names a character set other than UTF-8.
  #[error("an extended parameter value is not in UTF-8")]
  UnsupportedCharset,
  /// A bare CR or LF stands inside a field line of a part head.
  #[error("a part head line holds a bare CR or LF")]
  LineBreak,
  /// A line of a part head continues a field the reader interprets, or is
  /// the head's first line and continues nothing.
  ///
  /// A continuation of any other field is skipped with that field.
  #[error("a field the reader interprets is folded over more than one line")]
  FoldedField,
  /// A line of a part head has no colon, an empty field name, or a byte
  /// outside RFC 822's `field-name` in its name.
  #[error("a part head line has no valid field name")]
  MalformedFieldName,
  /// The form has more parts than [`Limits::max_parts`](crate::Limits::max_parts)
  /// allows.
  ///
  /// The limit is the caller's, and the form's syntax is not at fault.
  #[error("the form has more parts than the limit allows")]
  TooManyParts,
  /// The form is longer than
  /// [`Limits::max_total_bytes`](crate::Limits::max_total_bytes) allows.
  ///
  /// The limit is the caller's, and the form's syntax is not at fault.
  #[error("the form is longer than the limit allows")]
  TotalTooLarge,
}

/// A part-head field the reader interprets, as [`FormDataError::RepeatedField`]
/// names it.
///
/// RFC 7578 §4.8 lets a part carry these three, and says that any other field
/// is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartField {
  /// `Content-Disposition`.
  Disposition,
  /// `Content-Type`.
  ContentType,
  /// `Content-Transfer-Encoding`.
  TransferEncoding,
}

impl fmt::Display for PartField {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Disposition => "Content-Disposition",
      Self::ContentType => "Content-Type",
      Self::TransferEncoding => "Content-Transfer-Encoding",
    })
  }
}

/// The decoded form of a `name` or `filename` value is longer than the buffer
/// it was to be copied into.
///
/// It carries the decoded length, so a caller can size a buffer and ask again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the decoded value is {len} bytes, longer than the buffer")]
pub struct DecodeTooLong {
  /// The decoded length, in bytes.
  pub(crate) len: usize,
}

impl DecodeTooLong {
  /// The decoded length, in bytes: the least buffer the value fits.
  #[must_use]
  pub const fn decoded_len(&self) -> usize {
    self.len
  }
}
