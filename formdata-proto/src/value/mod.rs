//! A `name` or `filename` value, and its two views: the bytes as sent, and
//! the decoded bytes.

use crate::DecodeTooLong;

/// Items that need a heap allocator: the `alloc`, `std` and `no-atomic` tiers,
/// and not bare `no_std`. Each item gets the gate and its matching docs.rs
/// badge together, so the two cannot drift apart.
macro_rules! cfg_heap {
  ($($item:item)*) => {
    $(
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
      )]
      $item
    )*
  };
}

/// Every byte value, each at its own index.
///
/// An escape decodes to one byte, and [`Decoded`] hands that byte out as a
/// one-byte slice of this table, so that the slice outlives the call that
/// decoded it. The table holds all 256 values because a `%XX` in a `name*` can
/// decode to any byte.
#[rustfmt::skip]
static BYTES: [u8; 256] = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
  32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
  48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
  64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
  80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
  96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
  112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127,
  128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
  144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
  160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175,
  176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191,
  192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207,
  208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223,
  224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
  240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255,
];

/// Which of its three forms a `name` or `filename` value took.
///
/// [`DispositionValue`] says how each form is read. The enum is
/// `#[non_exhaustive]`, so that a later version may read a form this one does
/// not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueForm {
  /// An RFC 2045 `token`, unquoted.
  Token,
  /// A quoted value, between DQUOTEs.
  Quoted,
  /// A `name*` value, in RFC 8187 §3.2.1's `ext-value`.
  Extended,
}

/// A `name` or `filename` value: the bytes as sent, and a decoded view that
/// undoes every encoder in use, except in the residual cases below.
///
/// It derives no `PartialEq`: equality over the raw bytes would call
/// `name="a"` and `name=a` unequal. The media types of `http-semantics` derive
/// none for the same reason.
///
/// # The two views
///
/// [`raw`](Self::raw) is the value exactly as sent:
///
/// - for a quoted value, the bytes between its DQUOTEs, every escape still in
///   them;
/// - for a token, the token;
/// - for a `name*`, the whole `ext-value`, with its charset and its language.
///
/// [`decoded`](Self::decoded), [`decode_into`](Self::decode_into) and, on the
/// heap tiers, `to_decoded` give the decoded view:
///
/// - **A quoted value** is read once, from left to right. `\"` becomes DQUOTE
///   and `\\` becomes one backslash. `%22` becomes DQUOTE, `%0D` becomes CR,
///   and `%0A` becomes LF. Every other byte is itself.
///   - The percent escapes match only in the uppercase that curl and the HTML
///     encoder write, as the WHATWG parser draft matches them.
///   - No other `%XX` is decoded. The percent encoders never escape `%`, so
///     decoding `%25` would corrupt a filename that holds `%25`.
/// - **A token** is itself. No encoder in use writes an unquoted value, and
///   neither convention below defines an escape outside quotes.
/// - **A `name*`** is its value with each `%XX`, in either case, decoded to its
///   byte. The decoded bytes are not checked to be UTF-8.
///
/// A quoted value with no backslash and no `%` in it decodes to itself under
/// both conventions, so ordinary names and filenames are untouched.
///
/// # What each view can hold
///
/// The raw view holds no CR and no LF, and holds DQUOTE only as the second byte
/// of a `\"` pair. Otherwise it holds any octet the head carries: NUL, every
/// other control byte and every octet above 0x7F included. So
/// `filename="a.php<NUL>.jpg"`, with a NUL byte in it, is read as it stands.
///
/// The decoded view holds what the raw view holds, plus CR, LF and DQUOTE from
/// the escapes. Through `name*`, a name can hold any byte, NUL included.
///
/// - Echoing a decoded value into a header, such as a download's
///   `Content-Disposition`, therefore needs the caller's own escaping.
/// - Neither view strips a directory path: `/`, `\` and `..` pass through
///   both. [`Part::filename`](crate::Part::filename) says why a filename is
///   never a path.
///
/// # The encoders this undoes
///
/// The encoders in use follow two conventions:
///
/// - **Percent escapes.** The WHATWG HTML algorithm, and curl from 7.81 by
///   default, write DQUOTE as `%22`, CR as `%0D` and LF as `%0A`, and leave a
///   backslash as it is.
/// - **Backslash escapes.** Go's `mime/multipart`, reqwest for a filename, and
///   curl with `CURLMIMEOPT_FORMESCAPE` or before 7.81, write DQUOTE as `\"`
///   and a backslash as `\\`. Go writes CR and LF as `%0D` and `%0A`.
///
/// reqwest writes a name that its percent-encode set has to escape as a
/// `name*` with the charset `utf-8`, with no `name` beside it. Any other name
/// it writes as a quoted value, with nothing escaped.
///
/// # Where a quoted value ends
///
/// Scanning from left to right behind the opening DQUOTE, a backslash and the
/// byte behind it form an escape pair when that byte is DQUOTE or a backslash.
/// The value ends at the first DQUOTE that no pair took. So `"x\\"` ends at its
/// last DQUOTE, and `"x\"` does not end there.
///
/// Those two bytes are exactly the two that the backslash encoders escape. Any
/// other backslash is a literal byte, so `C:\dir\f.txt` and the Shift_JIS
/// `表.txt` (0x95 0x5C 0x2E) stay intact. Go's reader takes a backslash before
/// any `tspecials` byte as an escape, but no encoder in use escapes the
/// others, and the narrower set misreads fewer literal backslashes.
///
/// # `name*`
///
/// A `name*` is read as RFC 8187 §3.2.1's `ext-value`: a charset, `'`, a
/// language, `'`, and the value.
///
/// - **The charset** must be `UTF-8`, matched ASCII case-insensitively, since
///   RFC 8187 §3.2.1 reserves every other charset for future use. Any other is
///   [`UnsupportedCharset`](crate::FormDataError::UnsupportedCharset). A
///   charset that is empty, or holds a byte outside RFC 8187's `mime-charset`
///   alphabet, is no charset at all, and the field is malformed.
/// - **The language** is skipped, but its bytes are held to RFC 5646's
///   `Language-Tag` alphabet: ALPHA, DIGIT and `-`.
/// - **The value** runs to OWS, `;` or the end of the field's value.
///   - A `%` with two hex digits behind it, in either case, decodes to that
///     byte. A `%` without them refuses the field, as a malformed parameter
///     does.
///   - Every other byte must be an RFC 8187 `attr-char`, or one of the eleven
///     that reqwest's percent-encode set leaves as they are beyond `attr-char`:
///     `'`, `(`, `)`, `*`, `,`, `:`, `=`, `@`, `[`, `\` and `]`. Those bytes
///     are themselves.
///   - Any other byte refuses the field: a DQUOTE, a control byte, an octet
///     above 0x7F, or any of `/`, `<`, `>`, `?`, `{` and `}`. No sender in use
///     writes one there.
/// - **A quoted `name*`** refuses the field, because RFC 8187 has no quoted
///   form.
///
/// Every refusal here but the charset's is
/// [`MalformedDisposition`](crate::FormDataError::MalformedDisposition).
///
/// A `filename*` is read by the same rules, with the same refusals, though it
/// is never handed out: [`Part::filename`](crate::Part::filename) says what it
/// is read for.
///
/// # Residual cases
///
/// These are the cases where the decoded view is not the sender's value. In
/// the second, the third and the fifth, the raw view keeps the bytes as sent.
///
/// 1. **A value that ends in an odd run of backslashes is refused.**
///    - Such a value comes from an encoder that leaves a backslash as it is:
///      HTML, curl's default, and reqwest's plain `name`. Its last `\"` reads
///      as a pair, so no DQUOTE closes it.
///    - That includes a name whose last character's trail byte is 0x5C in
///      Shift_JIS, Big5 or GBK.
///    - Go's reader, actix-web and multer refuse or mangle such a value the
///      same way.
/// 2. **A doubled backslash halves.** A literal `\\` from those same encoders
///    decodes to one backslash, and so does each pair of an even run at the
///    end.
/// 3. **A literal percent escape decodes, whoever sent it.** No encoder in use
///    escapes `%` inside quotes, so a literal `%22`, `%0D` or `%0A` in a name
///    or a filename decodes to DQUOTE, CR or LF, whether a browser or Go sent
///    it. The WHATWG parser draft and undici read it the same way.
/// 4. **A `;` cuts a `name*`.** reqwest's percent-encode set leaves `;` as it
///    is, although RFC 8187's `attr-char` excludes it, so a reqwest `name*`
///    whose name holds a `;` is cut there.
///    - What follows the `;` is read as another parameter, so the field is
///      refused unless it happens to parse as one.
///    - When the `;` is the name's last byte, nothing follows it, and a `;`
///      with only OWS behind it ends the parameter list, so the cut name is
///      read. reqwest's `é;` arrives as `name*=utf-8''%C3%A9;` and reads as
///      `é`, as Go and undici read it.
/// 5. **reqwest's one-byte name.**
///    - reqwest sends a `name*` only when its percent-encoding returns an owned
///      string, and a single escaped byte comes back borrowed.
///    - So a name of exactly one byte that its percent-encode set escapes
///      arrives as a quoted `%XX`.
///    - Its decoded view keeps the `%XX`, except for `%22`, `%0D` and `%0A`.
///
/// # Reader differentials that remain by design
///
/// Readers of `multipart/form-data` read some bodies differently, and these
/// are the differences known to remain. The list is what is known, not a proof
/// that there are no others. This reader is the origin's parser, not a
/// filter's, and [`FormData`](crate::FormData) says what follows from that.
///
/// 1. **A value that carries `\"` ends later here** than in undici and the
///    WHATWG parser draft, which end it at the first DQUOTE.
///    - Both then refuse the head, because what follows their early end does
///      not parse to the end of the line.
///    - So `form-data; name=f; filename="safe.jpg\"; filename=x; y=.php"`
///      holds one filename here, decoded `safe.jpg"; filename=x; y=.php`, as Go,
///      actix-web and multer read it, and undici and the draft refuse it.
///    - Each `\"` pair here is a closing DQUOTE there, so the two readers are
///      inside and outside a value in opposite turns, and one of them always
///      refuses the head. No single end rule satisfies both families.
/// 2. **A head whose only name is a `name*`** has a name here, in Go and in
///    undici. multer and actix-web read no name. So the refusal of two members
///    of one group closes the difference only on heads that both readers parse
///    alike.
/// 3. **Where the first delimiter line is.** This reader takes it only at the
///    start of a line, and multer and undici take the first dash-boundary
///    anywhere in the body. A body that opens with `x--B` and a CRLF, then
///    holds part a, a delimiter line and part b, is parts a and b in multer,
///    and part b alone here, where part a is preamble.
/// 4. **A dash-boundary at the start of a part's content** is the next
///    delimiter here, so the part is empty. multer ends a part only at a CRLF
///    and a dash-boundary, so it reads that delimiter line, and the part behind
///    it, as the first part's content.
/// 5. **Where multer looks for a parameter.** multer finds `name` and
///    `filename` by searching the whole field value, another parameter's
///    quoted value included. `form-data; name="a"; x="; filename=g"` is a text
///    field here, and a file named `g"` there.
/// 6. **A filename in `Content-Type`.** Python's `email` takes the `name`
///    parameter of a part's `Content-Type` as its filename when the disposition
///    has none. This reader reads no filename there.
///
/// The differences at the level of a value that the sections above already
/// state are not on this list: undici's lowercase percent escapes, Go's
/// backslash before any `tspecials` byte, actix-web's unescaping of every
/// backslash pair, and multer's doubled backslash.
///
/// # White space around `=`
///
/// OWS is admitted on both sides of a parameter's `=`, so
/// `form-data; name = "a"` gives the name `a`. Go, multer and actix-web read
/// such a head the same way. RFC 2183 §2 defines the field in RFC 822's
/// notation, whose structured fields admit white space between lexical tokens.
/// A fold is still refused, and a comment is not admitted.
#[derive(Debug, Clone, Copy)]
pub struct DispositionValue<'e> {
  /// The value as sent.
  raw: &'e [u8],
  /// The form it took, which says how it decodes.
  form: ValueForm,
}

impl<'e> DispositionValue<'e> {
  /// A value of `form` whose raw view is `raw`.
  pub(crate) const fn new(raw: &'e [u8], form: ValueForm) -> Self {
    Self { raw, form }
  }

  /// The value as sent: the bytes between a quoted value's DQUOTEs, the token,
  /// or the whole `ext-value` of a `name*`, with its charset and its language.
  #[must_use]
  pub const fn raw(&self) -> &'e [u8] {
    self.raw
  }

  /// Which of the three forms the value took.
  #[must_use]
  pub const fn form(&self) -> ValueForm {
    self.form
  }

  /// The decoded view, as chunks borrowed from [`raw`](Self::raw) or from a
  /// static table of the bytes an escape decodes to. It copies nothing and
  /// allocates nothing.
  #[must_use]
  pub fn decoded(&self) -> Decoded<'e> {
    Decoded {
      rest: self.encoded(),
      form: self.form,
    }
  }

  /// The decoded view, copied into the front of `out`, which is returned.
  ///
  /// Writes into the caller's slice and never asks for memory; on the heap
  /// tiers, `to_decoded` asks the global allocator for memory when the value
  /// holds an escape.
  ///
  /// An `out` as long as [`raw`](Self::raw) always suffices, because every
  /// escape takes at least two bytes and decodes to one.
  ///
  /// # Errors
  ///
  /// [`DecodeTooLong`] when `out` is shorter than the decoded view. It carries
  /// the decoded length, and nothing is written into `out`.
  pub fn decode_into<'o>(&self, out: &'o mut [u8]) -> Result<&'o [u8], DecodeTooLong> {
    let len = self.decoded_len();
    // Measured before anything is written, so a short `out` is left as it was.
    let Some(out) = out.get_mut(..len) else {
      return Err(DecodeTooLong { len });
    };
    for (slot, byte) in out.iter_mut().zip(self.decoded().flatten()) {
      *slot = *byte;
    }
    Ok(out)
  }

  /// The bytes the decoded view is read from: the whole of the raw view for a
  /// token or a quoted value, and the value of a `name*`, behind its second
  /// `'`.
  ///
  /// Neither a charset nor a language can hold a `'`, so the value is
  /// everything behind the second one, its own `'` bytes included.
  fn encoded(&self) -> &'e [u8] {
    match self.form {
      ValueForm::Token | ValueForm::Quoted => self.raw,
      ValueForm::Extended => self
        .raw
        .splitn(3, |byte| *byte == b'\'')
        .nth(2)
        .unwrap_or_default(),
    }
  }

  /// How many bytes the decoded view holds.
  fn decoded_len(&self) -> usize {
    self
      .decoded()
      .fold(0_usize, |len, chunk| len.saturating_add(chunk.len()))
  }
}

cfg_heap! {
  impl<'e> DispositionValue<'e> {
    /// The decoded view: borrowed from [`raw`](Self::raw) when the value holds
    /// no escape, which is the common case, and copied into a new allocation
    /// when it holds one.
    ///
    /// Asks the global allocator for memory when the value holds an escape;
    /// [`decode_into`](Self::decode_into) writes into the caller's slice and
    /// never asks for memory.
    ///
    /// # Allocation failure
    ///
    /// The copy allocates as many bytes as the decoded view holds. If that
    /// allocation fails, the global allocation-error handler runs: it aborts
    /// on `std`, and the default `no_std` handler panics. That is the caveat
    /// this method adds to the crate's panic-free claim, and it is confined to
    /// this method: [`decoded`](Self::decoded) and
    /// [`decode_into`](Self::decode_into) allocate nothing.
    // `&self`, as `raw`, `decoded` and `decode_into` take it.
    #[must_use]
    pub fn to_decoded(&self) -> std::borrow::Cow<'e, [u8]> {
      let encoded = self.encoded();
      // Every escape takes at least two bytes and decodes to one, so the two
      // lengths are equal exactly when there is no escape, and the decoded
      // view is then the encoded bytes themselves.
      let len = self.decoded_len();
      if len == encoded.len() {
        return std::borrow::Cow::Borrowed(encoded);
      }
      let mut out = std::vec::Vec::with_capacity(len);
      for chunk in self.decoded() {
        out.extend_from_slice(chunk);
      }
      std::borrow::Cow::Owned(out)
    }
  }
}

/// The decoded view of a [`DispositionValue`], as chunks.
///
/// Returned by [`DispositionValue::decoded`]. Each chunk is either a run of
/// the value's bytes that holds no escape, as long as it can be and borrowed
/// from [`raw`](DispositionValue::raw), or the one byte an escape decodes to,
/// borrowed from a static table. Joined in order, the chunks are the decoded
/// view. No chunk is empty, so a value whose decoded view is empty yields
/// none.
#[derive(Debug, Clone)]
pub struct Decoded<'e> {
  /// The bytes not decoded yet.
  rest: &'e [u8],
  /// The value's form, which says which escapes it can hold.
  form: ValueForm,
}

impl<'e> Iterator for Decoded<'e> {
  type Item = &'e [u8];

  fn next(&mut self) -> Option<&'e [u8]> {
    let rest = self.rest;
    if rest.is_empty() {
      return None;
    }
    if let Some((byte, len)) = escape_at(self.form, rest) {
      self.rest = rest.get(len..).unwrap_or_default();
      return BYTES.get(usize::from(byte)).map(core::slice::from_ref);
    }
    // A run of literal bytes, to the next escape or to the end. The first byte
    // opens no escape, so the run is never empty.
    let mut end = 1_usize;
    while let Some(tail) = rest.get(end..) {
      if tail.is_empty() || escape_at(self.form, tail).is_some() {
        break;
      }
      end = end.saturating_add(1);
    }
    let (run, tail) = rest.split_at_checked(end)?;
    self.rest = tail;
    Some(run)
  }
}

/// The byte the escape at the front of `bytes` decodes to, and how many bytes
/// the escape takes, or `None` when `bytes` does not open with an escape of
/// `form`.
///
/// - A token has no escapes.
/// - A quoted value has the two escape pairs `\"` and `\\`, and the three
///   uppercase percent escapes `%22`, `%0D` and `%0A`. Called on the bytes
///   behind the previous chunk, from left to right, this reads every pair
///   the way the quoted value's end rule read it.
/// - A `name*` value has `%` and two hex digits, in either case. The scanner
///   admitted no other `%`; one that is not an escape is a literal byte here,
///   which keeps this total.
fn escape_at(form: ValueForm, bytes: &[u8]) -> Option<(u8, usize)> {
  match form {
    ValueForm::Token => None,
    ValueForm::Quoted => match bytes {
      [b'\\', escaped @ (b'"' | b'\\'), ..] => Some((*escaped, 2)),
      [b'%', b'2', b'2', ..] => Some((b'"', 3)),
      [b'%', b'0', b'D', ..] => Some((b'\r', 3)),
      [b'%', b'0', b'A', ..] => Some((b'\n', 3)),
      _ => None,
    },
    ValueForm::Extended => match bytes {
      [b'%', high, low, ..] => {
        let byte = hex_digit(*high)?
          .checked_mul(16)?
          .checked_add(hex_digit(*low)?)?;
        Some((byte, 3))
      }
      _ => None,
    },
  }
}

/// The value of one hex digit, in either case, or `None` for a byte that is
/// not one.
fn hex_digit(byte: u8) -> Option<u8> {
  // Each arm bounds its own subtraction, so the wrapping forms are exact here;
  // they stand in for the plain operators the crate denies.
  match byte {
    b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
    b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
    b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
    _ => None,
  }
}

#[cfg(test)]
mod tests;
