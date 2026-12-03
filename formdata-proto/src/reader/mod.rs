//! The reader, and how one is built from a request's `Content-Type` or from a
//! bare boundary.

use http_semantics::{media::media_type, multipart::Framer};

use crate::{FormDataError, Limits, MAX_BOUNDARY, read_boundary};

/// An incremental `multipart/form-data` reader (RFC 7578), with no heap.
///
/// It is built around one RFC 2046 [`Framer`], and holds a form to the
/// caller's [`Limits`].
///
/// `S` is the reader's scratch, which it owns, as the framer does. So an
/// embedder can hold the reader as an ordinary field, beside its other state.
/// `FormData<S>` is `Clone` whenever `S` is.
///
/// - [`FormData::from_content_type`] and [`FormData::from_boundary`] build a
///   reader for a caller that keeps its input in one buffer. It is a
///   `FormData<[u8; 0]>`, because that feed keeps no part head of its own.
/// - [`FormData::from_content_type_with_scratch`] and
///   [`FormData::from_boundary_with_scratch`] build one for a caller whose
///   inputs are separate buffers, such as the chunks of a chunked body. That
///   feed copies each part head into `S`, so `S` holds at least
///   [`Limits::max_part_head_bytes`] bytes. It is an owned `[u8; N]` on every
///   tier, a `Box<[u8]>` or a `Vec<u8>` on the heap tiers, or a borrowed
///   `&mut [u8]`, and [`into_scratch`](FormData::into_scratch) gives it back.
///
/// # The origin's parser, not a filter's
///
/// `FormData` is written to be the parser of the origin that acts on a form,
/// not a filter in front of another parser. Readers of `multipart/form-data`
/// disagree about some bodies, and
/// [`DispositionValue`](crate::DispositionValue) lists the differences known
/// to remain. A filter that read a body as this reader does could pass one
/// that the parser behind it reads otherwise.
#[derive(Debug, Clone)]
pub struct FormData<S = [u8; 0]> {
  /// The multipart framer, which owns the scratch and bounds each part head
  /// by `max_part_head_bytes`.
  framer: Framer<S>,
  /// The limits the form is held to.
  #[expect(
    dead_code,
    reason = "the feed cuts its window to max_total_bytes; the cursor caps parts at max_parts"
  )]
  limits: Limits,
  /// Which parts the reader reads.
  #[expect(
    dead_code,
    reason = "the cursor reads each part head under this flavour's rules"
  )]
  flavour: Flavour,
  /// How many parts have begun.
  #[expect(
    dead_code,
    reason = "the cursor counts each part that begins against max_parts"
  )]
  parts: usize,
  /// How many bytes of the body the feeds have charged against
  /// `max_total_bytes`.
  #[expect(
    dead_code,
    reason = "each feed charges its window here, and its cursor settles the charge when dropped"
  )]
  total: u64,
  /// Whether an error has been yielded. After one, nothing is: not by the
  /// cursor that yielded it, and not by any later feed or finish.
  #[expect(
    dead_code,
    reason = "every cursor reads this before anything else, and yields nothing once it is set"
  )]
  failed: bool,
}

/// Which parts a reader reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
  /// The parts of a `multipart/form-data` body (RFC 7578), which is what
  /// [`FormData::from_content_type`] reads.
  Form,
  /// The inner parts of a `multipart/mixed` part nested in a form: RFC 7578
  /// §4.3's older way to send several files for one form field.
  ///
  /// [`read_boundary`] reads the inner boundary out of that part's media
  /// type.
  Nested,
}

impl FormData {
  /// Builds a reader from the request's `Content-Type` value, such as
  /// `multipart/form-data; boundary=x`, for a caller that keeps its input in
  /// one buffer.
  ///
  /// - The value is read with RFC 9110 §8.3.1's grammar, because it is the
  ///   message's own HTTP field.
  /// - Its type and subtype must be `multipart` and `form-data`, matched ASCII
  ///   case-insensitively.
  /// - Its boundary is read by [`read_boundary`], which says how the `boundary`
  ///   parameter is found and unescaped. Every other parameter is ignored.
  ///
  /// The reader reads [`Flavour::Form`] parts, and bounds each part head by
  /// [`Limits::max_part_head_bytes`].
  ///
  /// # Errors
  ///
  /// In the order they are checked:
  ///
  /// - [`FormDataError::ContentType`] when the value is not an RFC 9110 §8.3.1
  ///   media type.
  /// - [`FormDataError::NotFormData`] when it is not `multipart/form-data`.
  /// - [`FormDataError::RepeatedBoundary`] or
  ///   [`FormDataError::MissingBoundary`], as [`read_boundary`] gives them.
  /// - [`FormDataError::Framing`] with
  ///   [`InvalidBoundary`](http_semantics::multipart::MultipartError::InvalidBoundary)
  ///   when the boundary is not RFC 2046 §5.1.1's
  ///   `boundary := 0*69<bchars> bcharsnospace`: it is empty, longer than 70
  ///   bytes once its escapes are undone, ends in a space, or holds a byte
  ///   outside `bchars`.
  pub fn from_content_type(value: &[u8], limits: Limits) -> Result<Self, FormDataError> {
    let mut out = [0; MAX_BOUNDARY];
    let boundary = content_type_boundary(value, &mut out)?;
    Self::from_boundary(boundary, Flavour::Form, limits)
  }

  /// Builds a reader from a bare boundary, for a caller that keeps its input
  /// in one buffer.
  ///
  /// It is for a caller with no HTTP `Content-Type` to read the boundary from,
  /// or one that holds a nested part's whole content in one buffer.
  /// `boundary` has its quotes and escapes off already, as [`read_boundary`]
  /// writes it. `flavour` says which parts the reader reads, and each part head
  /// is bounded by [`Limits::max_part_head_bytes`].
  ///
  /// # Errors
  ///
  /// [`FormDataError::Framing`] with
  /// [`InvalidBoundary`](http_semantics::multipart::MultipartError::InvalidBoundary)
  /// when `boundary` is not RFC 2046 §5.1.1's
  /// `boundary := 0*69<bchars> bcharsnospace`.
  pub fn from_boundary(
    boundary: &[u8],
    flavour: Flavour,
    limits: Limits,
  ) -> Result<Self, FormDataError> {
    let framer =
      Framer::new(boundary, limits.max_part_head_bytes()).map_err(FormDataError::Framing)?;
    Ok(Self::new(framer, flavour, limits))
  }
}

impl<S: AsMut<[u8]>> FormData<S> {
  /// Builds a reader from the request's `Content-Type` value, as
  /// [`FormData::from_content_type`] does, for a caller whose inputs are
  /// separate buffers.
  ///
  /// The reader owns `scratch`, and copies each part head into it. The framer
  /// is built with [`Limits::max_part_head_bytes`] as its bound on a part head,
  /// so a scratch shorter than that is refused, and a longer one is used only
  /// up to it. An empty scratch is refused unless the limit is 0. The scratch's
  /// length is read once, here, and [`Framer::with_scratch`] says what `S`'s
  /// `as_mut` must give from then on.
  ///
  /// # Errors
  ///
  /// [`FormData::from_content_type`]'s errors, and then
  /// [`FormDataError::Framing`] with
  /// [`ScratchTooShort`](http_semantics::multipart::MultipartError::ScratchTooShort)
  /// when `scratch` is shorter than [`Limits::max_part_head_bytes`]. The value
  /// is read first, so a value that is refused for itself gets its own error
  /// whatever the scratch.
  pub fn from_content_type_with_scratch(
    value: &[u8],
    scratch: S,
    limits: Limits,
  ) -> Result<Self, FormDataError> {
    let mut out = [0; MAX_BOUNDARY];
    let boundary = content_type_boundary(value, &mut out)?;
    Self::from_boundary_with_scratch(boundary, Flavour::Form, scratch, limits)
  }

  /// Builds a reader from a bare boundary, as [`FormData::from_boundary`] does,
  /// for a caller whose inputs are separate buffers.
  ///
  /// The scratch is held to the rule
  /// [`FormData::from_content_type_with_scratch`] states. A nested
  /// `multipart/mixed` part (RFC 7578 §4.3) is read this way, with
  /// [`Flavour::Nested`] and the inner boundary that [`read_boundary`] reads
  /// out of the part's media type, because the outer part's content reaches
  /// its caller as separate pieces.
  ///
  /// # Errors
  ///
  /// [`FormDataError::Framing`] with
  /// [`InvalidBoundary`](http_semantics::multipart::MultipartError::InvalidBoundary)
  /// when `boundary` is not RFC 2046 §5.1.1's
  /// `boundary := 0*69<bchars> bcharsnospace`, and then with
  /// [`ScratchTooShort`](http_semantics::multipart::MultipartError::ScratchTooShort)
  /// when `scratch` is shorter than [`Limits::max_part_head_bytes`].
  pub fn from_boundary_with_scratch(
    boundary: &[u8],
    flavour: Flavour,
    scratch: S,
    limits: Limits,
  ) -> Result<Self, FormDataError> {
    let framer = Framer::with_scratch(boundary, scratch, limits.max_part_head_bytes())
      .map_err(FormDataError::Framing)?;
    Ok(Self::new(framer, flavour, limits))
  }

  /// Gives the scratch back, so an embedder can reuse one buffer across
  /// bodies.
  pub fn into_scratch(self) -> S {
    self.framer.into_scratch()
  }
}

impl<S> FormData<S> {
  /// A reader at the start of a body, around a framer built for it.
  fn new(framer: Framer<S>, flavour: Flavour, limits: Limits) -> Self {
    Self {
      framer,
      limits,
      flavour,
      parts: 0,
      total: 0,
      failed: false,
    }
  }
}

/// The request's `Content-Type` value read as an RFC 9110 §8.3.1 media type,
/// held to `multipart/form-data`, and its boundary written into `out` by
/// [`read_boundary`].
fn content_type_boundary<'o>(
  value: &[u8],
  out: &'o mut [u8; MAX_BOUNDARY],
) -> Result<&'o [u8], FormDataError> {
  let media = media_type(value).map_err(|_| FormDataError::ContentType)?;
  let form_data = media.ty().eq_ignore_ascii_case("multipart")
    && media.subtype().eq_ignore_ascii_case("form-data");
  if !form_data {
    return Err(FormDataError::NotFormData);
  }
  read_boundary(&media, out)
}

#[cfg(test)]
mod tests;
