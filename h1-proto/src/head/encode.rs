//! Outbound heads: the RFC 9112 §3 request-line or §4 status-line, the §5 field
//! lines that follow it, and the empty line that closes the section — written
//! into a slice the caller owns.
//!
//! Sans-I/O and no-alloc: an encoder never owns the bytes it produces, and it
//! never writes a byte the caller did not make room for. When the slice is too
//! small the call reports the EXACT size the message needs and writes NOTHING —
//! `out` comes back untouched — so a caller sizes its buffer from the error and
//! retries, instead of having to unsend a half-written message.
//!
//! TWO PASSES OVER ONE ROUTINE is what buys that. Every encoder here hands the
//! same emit closure a [`Sink`] twice: a `Measure` that counts the bytes, then a
//! `Writer` that writes them. The size a caller is quoted and the bytes it
//! sends are therefore produced by the same code rather than by a length
//! calculation kept in step with a writer by hand, and the capacity check
//! happens BETWEEN the passes, before a byte moves. The one input that can
//! still differ between the two is the caller's own [`Headers`] supplier, whose
//! idempotence is a documented contract — and one this module verifies rather
//! than trusts (see [`two_pass`]).
//!
//! REJECT, NEVER MANGLE. Every element an encoder is handed is validated
//! against the same grammar the parsers enforce, by the same functions: the
//! method and the request-target through the §3 codec's own `parse_method` and
//! `parse_target`, field names and values through [`crate::grammar`], the
//! reason-phrase through the §4 codec's own byte rule. Nothing is escaped,
//! trimmed, or dropped to make it fit — a value carrying a CRLF is a second
//! message the caller did not mean to send (RFC 9112 §11.1 response splitting,
//! §11.2 request smuggling), so it is refused rather than repaired.
//!
//! ELEMENTS ONLY. What an encoder checks is the grammar of the pieces it is
//! handed. Everything about the MESSAGE they form — which target form suits
//! which method, what framing fields the head may hold, whether a request
//! carries the `Host` RFC 9112 §3.2 requires — belongs to the layer that owns
//! the message: `crate::validate` on the way in, and on the way out
//! `connection::outbound`'s `declared` reduction and the rules stated over it.
//! That reduction is one walk of the supplier AHEAD of the two below, so a
//! request that owes a `Host` is refused before a byte of it is measured.
//!
//! NO SIZE CAP either. `MAX_HEAD_BYTES` bounds a head this core RECEIVES,
//! because bytes a peer sends are work this core did not ask for; an outbound
//! head is bounded by the caller's own buffer, and its exact size is what
//! [`Error::BufferTooSmall`] reports. Refusing to write a head that a peer
//! would accept, on the strength of this core's receive-side limit, would be a
//! rule no RFC has.
//!
//! OFFSETS. A `MalformedDetail` from an encoder is positioned within the
//! ELEMENT the caller supplied — that method, that target, that field name,
//! that field value — and not within a message, since the message it would have
//! gone into was never produced.

use super::{
  Target, malformed,
  request_line::{parse_method, parse_target},
  swar,
};
use crate::error::{Error, H1Error, MalformedDetail};
use http_semantics::uri::validate;

/// RFC 9112 §2.2's line terminator, and the only one this core writes.
///
/// The outbound counterpart of [`super::delimit_line`], which is the single
/// place the inbound rule lives: one definition per direction, so neither can
/// drift into accepting — or emitting — a bare CR or a bare LF.
pub(crate) const CRLF: &[u8] = b"\r\n";

/// The single SP that separates the fields of both start lines (RFC 9112 §3,
/// §4). Single, never "any amount of whitespace": the leniency the parsers
/// refuse to accept is leniency this side has no business producing.
const SP: &[u8] = b" ";

/// RFC 9112 §5 `field-line = field-name ":" OWS field-value OWS`: the colon and
/// the one OWS byte this core writes after it.
const COLON_SP: &[u8] = b": ";

/// The version every outbound message announces (RFC 9112 §2.3).
///
/// Always [`Version::Http11`](super::Version::Http11). A client of this core
/// speaks 1.1 only, and a server answers 1.1 even to a 1.0 request — §2.3 makes
/// the version a recipient sends its own, not an echo. What the peer's version
/// changes is the FRAMING and connection rules, and `crate::validate` has
/// already applied those by the time a head is encoded.
const OUTBOUND_VERSION: &[u8] = b"HTTP/1.1";

/// Fixed-width `COLON_SP` array for direct array writes on the slice fast path.
const COLON_SP_ARRAY: &[u8; 2] = b": ";

/// Fixed-width `CRLF` array for direct array writes on the slice fast path.
const CRLF_ARRAY: &[u8; 2] = b"\r\n";

/// Fixed-width tail of every outbound request-line (`SP HTTP/1.1 CRLF`).
const SP_VERSION_CRLF: &[u8; 11] = b" HTTP/1.1\r\n";

/// Fixed-width literal for the overwhelmingly common `HTTP/1.1 200 OK\r\n`
/// status-line.
const STATUS_200_OK_LINE: &[u8; 17] = b"HTTP/1.1 200 OK\r\n";

/// Private capability token sealing [`Headers::__as_slice`] on the open
/// [`Headers`] trait so external implementations inherit `None` and can
/// neither invoke nor override it.
#[derive(Copy, Clone)]
pub(crate) struct SliceSeal(pub(crate) ());

/// Sealed view of an immutable slice-backed `Headers` supplier.
///
/// Only this crate's own slice implementations construct this type, so the
/// outbound encoders know by Rust's aliasing rules that the sequence cannot
/// change between validation and writing and can skip cross-pass digesting.
#[derive(Copy, Clone)]
pub(crate) struct HeaderSlice<'a>(HeaderSliceInner<'a>);

/// The two immutable slice shapes this crate implements `Headers` for.
#[derive(Copy, Clone)]
enum HeaderSliceInner<'a> {
  /// Byte-valued header slice.
  Bytes(&'a [(&'a str, &'a [u8])]),
  /// String-valued header slice.
  Str(&'a [(&'a str, &'a str)]),
}

impl<'a> HeaderSlice<'a> {
  /// Number of `(name, value)` pairs in this header slice.
  #[inline]
  pub(crate) const fn count(self) -> usize {
    match self.0 {
      HeaderSliceInner::Bytes(pairs) => pairs.len(),
      HeaderSliceInner::Str(pairs) => pairs.len(),
    }
  }

  /// Visits every `(name, value)` pair in order using a monomorphized closure.
  #[inline]
  pub(crate) fn for_each_pair(self, mut f: impl FnMut(&'a str, &'a [u8])) {
    match self.0 {
      HeaderSliceInner::Bytes(pairs) => {
        for &(name, value) in pairs {
          f(name, value);
        }
      }
      HeaderSliceInner::Str(pairs) => {
        for &(name, value) in pairs {
          f(name, value.as_bytes());
        }
      }
    }
  }
}

/// Pre-validated, pre-measured immutable slice headers ready for single-pass
/// writing without cross-pass digesting.
#[derive(Copy, Clone)]
pub(crate) struct PreparedSlice<'a> {
  /// The immutable slice of `(name, value)` pairs.
  pub(crate) slice: HeaderSlice<'a>,
  /// First field-name or field-value grammar violation found during Pass 1,
  /// deferred until after message-level and start-line checks so error
  /// precedence matches two-pass encoding.
  pub(crate) fault: Option<MalformedDetail>,
  /// Exact encoded byte length of every field line in `slice`.
  pub(crate) fields_len: usize,
}

/// An outbound field section, supplied by the caller and visited by the
/// encoders.
///
/// Push style, as in this workspace's HTTP/3 core: a supplier hands each pair
/// to a callback instead of returning an iterator, so a section assembled on
/// the fly can lend `&str` / `&[u8]` it does not own, and no encoder needs a
/// collection to walk.
///
/// Names are `&str` because RFC 9110 §5.6.2 `token`s are ASCII by definition;
/// values are `&[u8]` because `obs-text` (§5.5) is legal field content and need
/// not be UTF-8. That byte-typed value is the one difference from the h3 trait.
///
/// # Contract: `for_each` must be IDEMPOTENT
///
/// A section is walked THREE times on the way out — once by the send side's own
/// reduction (`connection::outbound`'s `declared`, which decides how the message
/// is framed), then once to measure the exact size of the message (which is what
/// makes [`Error::BufferTooSmall`]'s `need` exact and keeps a short buffer from
/// being discovered halfway through a write), then once to write it. A supplier
/// that yields a different section on a later walk — a draining iterator is the
/// easy way to write one — would put a message on the wire that the framing
/// decision does not describe.
///
/// The encoders do not take that on trust, and what they compare is the
/// CONTENT rather than the byte count. Every walk mixes each `(name, value)`
/// pair into a `FieldDigest`, and the digest the framing decision was made
/// over must equal the one each encoder pass produces; a mismatch is
/// [`Error::InvalidState`] (`DRIFTED`) and the message is not sent.
///
/// **Same-length drift is caught too**, which is the point of a digest rather
/// than a length: a supplier that shows `Content-Length: 5` to the reduction and
/// `Content-Length: 6` to both encoder passes produces identical byte counts,
/// and a length-only check would let the FSM commit to a body of 5 octets while
/// the wire announced 6. The digest is over the name and value bytes with their
/// lengths, so no substitution of equal size survives it.
///
/// The check is a backstop, not a licence — a supplier whose output varies has
/// no defined encoding, and this reports that rather than diagnosing which field
/// moved.
///
/// **A drift found in the WRITING pass is the one error path that may leave
/// bytes in the caller's `out`.** Every other refusal — the reduction's, the
/// grammar's, and a drift the measuring pass already exposes — is found before a
/// byte is written. The rule is the same for all of them either way: on `Err`,
/// `out` holds nothing a caller may send.
///
/// # Passing a slice
///
/// Both impls below are on the UNSIZED slice type `[T]`, not on `&[T]`, which
/// is why the encoders take `&(impl Headers + ?Sized)`: an unsized `[T]` cannot
/// become a `&dyn Headers`, since a trait object needs a thin data pointer.
/// A caller therefore passes the slice itself:
///
/// ```text
/// let hdrs: &[(&str, &[u8])] = &[("Host", b"example.com")];
/// encode_request_head("GET", &target, hdrs, &mut out)?;   // `hdrs`, not `&hdrs`
/// ```
///
/// `&hdrs` is a `&&[T]`, which implements nothing here. A supplier of the
/// caller's own type is sized, so that one is passed by reference as usual.
pub trait Headers {
  /// Visits each `(name, value)` pair in order.
  ///
  /// Returning `Err` aborts the encode with that error. The visitor itself
  /// returns `()`, so it cannot stop the walk: an encoder that rejects a field
  /// records the first fault and turns the rest of the walk into a no-op.
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), crate::Error>;

  /// Returns the underlying immutable slice when this supplier is one of this
  /// crate's built-in slice implementations.
  // Intentionally sealed with a `pub(crate)` argument on an open trait so
  // external `Headers` implementations cannot override or forward `__as_slice`.
  #[doc(hidden)]
  #[allow(private_interfaces)]
  #[inline]
  fn __as_slice(&self, _seal: SliceSeal) -> Option<HeaderSlice<'_>> {
    None
  }
}

impl<'a> Headers for [(&'a str, &'a [u8])] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
    for &(name, value) in self {
      f(name, value);
    }
    Ok(())
  }

  // Sealed open-trait method uses crate-private SliceSeal and HeaderSlice.
  #[allow(private_interfaces)]
  #[inline]
  fn __as_slice(&self, _seal: SliceSeal) -> Option<HeaderSlice<'_>> {
    Some(HeaderSlice(HeaderSliceInner::Bytes(self)))
  }
}

/// The same over `&str` values, for the many fields whose value a caller
/// already holds as text (`Host`, `Sec-WebSocket-Key`, a token list). A
/// distinct type from the slice above, so the two impls cannot overlap.
impl<'a> Headers for [(&'a str, &'a str)] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
    for &(name, value) in self {
      f(name, value.as_bytes());
    }
    Ok(())
  }

  // Sealed open-trait method uses crate-private SliceSeal and HeaderSlice.
  #[allow(private_interfaces)]
  #[inline]
  fn __as_slice(&self, _seal: SliceSeal) -> Option<HeaderSlice<'_>> {
    Some(HeaderSlice(HeaderSliceInner::Str(self)))
  }
}

/// What a supplier that yields a different section on a later walk is told.
/// One message, because there is nothing more to say about it: the encoding of
/// a section that is not the same every time is undefined, and this is the
/// refusal rather than a diagnosis of which field moved.
pub(crate) const DRIFTED: &str =
  "outbound headers changed between the walks that frame and write them";

/// RFC 1950-era FNV-1a's 64-bit offset basis and prime.
///
/// FNV-1a rather than anything stronger, and the choice is a scoping decision:
/// what this defends against is a BUGGY supplier — a draining iterator, a cell
/// read twice, a section rebuilt from mutable state — not an adversary who
/// controls both walks and is choosing collisions. A caller that wanted to lie
/// to this core about its own message can simply state the message it means; the
/// digest exists so that an accident cannot commit the FSM to one framing while
/// the wire carries another. It is allocation-free, `no_std`, and one multiply
/// per byte.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// The 64-bit FNV prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// A running signature of the `(name, value)` pairs a [`Headers`] supplier
/// produced, in order.
///
/// The cross-walk consistency check, and what makes it a check on CONTENT rather
/// than on size: the send side's framing reduction computes one, each encoder
/// pass computes one, and [`two_pass`] refuses a message whose digests disagree.
///
/// Each pair is mixed as `len(name) name len(value) value`, which is an
/// injective encoding of the sequence — so `("AB", "C")` and `("A", "BC")` differ
/// here even though their bytes and their total length do not, and neither can a
/// pair be dropped and another added to compensate.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct FieldDigest(u64);

impl FieldDigest {
  /// The digest of a section with no field lines in it.
  pub(crate) const fn new() -> Self {
    Self(FNV_OFFSET)
  }

  /// Folds one field line into the digest.
  pub(crate) fn mix(&mut self, name: &[u8], value: &[u8]) {
    self.length(name.len());
    self.bytes(name);
    self.length(value.len());
    self.bytes(value);
  }

  /// Folds a run of bytes in.
  fn bytes(&mut self, bytes: &[u8]) {
    for &byte in bytes {
      // XOR then `wrapping_mul`: FNV-1a is defined over a wrapping multiply, and
      // neither operation is one the crate's arithmetic lint wall forbids —
      // there is no overflow to answer, because wrapping IS the algorithm.
      self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(FNV_PRIME);
    }
  }

  /// Folds a length in, so that where one element ends and the next begins is
  /// part of what is being signed.
  fn length(&mut self, length: usize) {
    // A `usize` past `u64::MAX` cannot be the length of a slice in memory; the
    // fallback is unreachable and saturates rather than wrapping two different
    // lengths onto one value.
    self.bytes(&u64::try_from(length).unwrap_or(u64::MAX).to_le_bytes());
  }
}

/// Walks a section once and returns its [`FieldDigest`].
///
/// TEST SUPPORT, and gated as such. Every production path already walks the
/// section to decide something — `connection::outbound`'s framing reduction, or
/// `body::encode`'s forbidden-trailer check — and carries the digest out of THAT
/// walk, which is what makes the comparison a cross-walk one. A production
/// caller reaching for this would be adding a walk whose only purpose was to
/// agree with itself.
///
/// What is left needing it is the code that calls an encoder with no decision
/// behind it: this module's own tests, and the `no-panic` forwarder.
#[cfg(any(test, feature = "test-no-panic"))]
pub(crate) fn field_digest<H: Headers + ?Sized>(headers: &H) -> Result<FieldDigest, Error> {
  let mut digest = FieldDigest::new();
  headers.for_each(&mut |name, value| digest.mix(name.as_bytes(), value))?;
  Ok(digest)
}

/// Where one pass of an encoder puts the bytes it produces.
///
/// Two implementations and one caller: an encoder's emit routine is written
/// once against this trait and run twice by [`two_pass`], so the bytes
/// [`Measure`] counts are by construction the bytes [`Writer`] writes. Nothing
/// in an encoder may branch on which sink it holds.
pub(crate) trait Sink {
  /// Appends `bytes` to whatever this sink is accumulating.
  ///
  /// Infallible on purpose. A sink that cannot take the bytes records the fact
  /// and keeps going, so an emit routine has no error path of its own to get
  /// wrong and every output fault is decided in one place ([`two_pass`]).
  fn put(&mut self, bytes: &[u8]);

  /// Folds one caller-supplied field line into this pass's [`FieldDigest`].
  ///
  /// Separate from [`put`](Self::put) because the digest is over what the
  /// SUPPLIER said, not over the bytes a head is made of: the start line, the
  /// colons and the CRLFs are this core's own and are identical on every walk,
  /// while the pairs are the only thing a supplier can change between them.
  fn mix_field(&mut self, name: &[u8], value: &[u8]);
}

/// Pass one: counts the bytes a message needs and writes none of them.
struct Measure {
  /// Bytes counted so far.
  need: usize,
  /// The signature of the field lines this pass was handed.
  digest: FieldDigest,
}

/// Monomorphized emission routine run by [`two_pass`] against both [`Measure`]
/// and [`Writer`] without dynamic dispatch on [`Sink`].
pub(crate) trait Emit {
  /// Emits the full message into `sink`.
  fn emit<S: Sink>(&self, sink: &mut S) -> Result<(), Error>;
}

impl Sink for Measure {
  #[inline]
  fn mix_field(&mut self, name: &[u8], value: &[u8]) {
    self.digest.mix(name, value);
  }

  #[inline]
  fn put(&mut self, bytes: &[u8]) {
    // Saturating rather than checked, and the difference matters only in a case
    // that cannot arise: the lengths summed here belong to slices that all
    // exist in memory at once, so their total is below `usize::MAX` already.
    // Were a pathological supplier ever to drive it there, `usize::MAX` is the
    // fail-CLOSED answer — it exceeds every real buffer, so the call reports
    // `BufferTooSmall` and writes nothing. A wrapping sum is the opposite: it
    // would quote a small `need` for a huge message and then aim the writing
    // pass at a buffer that cannot hold it.
    self.need = self.need.saturating_add(bytes.len());
  }
}

/// Pass two: writes into the caller's slice.
struct Writer<'a> {
  /// The caller's buffer.
  out: &'a mut [u8],
  /// Bytes written so far, which is where the next one goes.
  written: usize,
  /// Set by a `put` that did not fit. Unreachable unless the supplier broke the
  /// [`Headers`] idempotence contract, since [`two_pass`] sized the buffer from
  /// the measuring pass before this one began.
  overflow: bool,
  /// The signature of the field lines this pass was handed.
  digest: FieldDigest,
}

impl Sink for Writer<'_> {
  #[inline]
  fn mix_field(&mut self, name: &[u8], value: &[u8]) {
    self.digest.mix(name, value);
  }

  #[inline]
  fn put(&mut self, bytes: &[u8]) {
    let Some(end) = self.written.checked_add(bytes.len()) else {
      self.overflow = true;
      return;
    };
    // The bound is enforced HERE, by `get_mut`, and not by trusting what the
    // measuring pass concluded: this is the last line between a caller's buffer
    // and a supplier that yields more on the second walk than on the first.
    let Some(destination) = self.out.get_mut(self.written..end) else {
      self.overflow = true;
      return;
    };
    if destination.len() != bytes.len() {
      self.overflow = true;
      return;
    }
    destination.copy_from_slice(bytes);
    self.written = end;
  }
}

/// Runs `emit` twice against `out`: once to size the message, once to write it.
/// Returns the bytes written.
///
/// `expect` is the [`FieldDigest`] of the section the CALLER's decisions were
/// made over — the framing reduction's walk, or the trailer encoder's own
/// pre-walk. Each pass recomputes it from what the supplier actually yielded,
/// and a pass that disagrees means the message about to go out is not the
/// message this core has committed to.
///
/// The ORDER is the contract. Pass one validates every element, counts the
/// bytes, and signs the field section, so an element the grammar refuses — or a
/// section that has already drifted away from what was framed — stops the call
/// before anything is written; the buffer is then checked against that exact
/// total, so a caller with too little room gets [`Error::BufferTooSmall`] whose
/// `need` is the size of the WHOLE message and an untouched `out`; only then
/// does pass two write.
///
/// A partial message therefore cannot reach `out` — with one exception, and it
/// is the caller's own: a [`Headers`] supplier that breaks its idempotence
/// contract by yielding a different section on the WRITING walk, having agreed
/// on the first two. That is detected (the digest, the byte count, and a `put`
/// that did not fit are all checked) and reported as [`Error::InvalidState`],
/// but bytes written before the divergence are in `out`. The rule for every
/// error path is the same either way: on `Err`, `out` holds nothing a caller may
/// send.
pub(crate) fn two_pass(
  out: &mut [u8],
  expect: FieldDigest,
  emit: &impl Emit,
) -> Result<usize, Error> {
  let mut measure = Measure {
    need: 0,
    digest: FieldDigest::new(),
  };
  emit.emit(&mut measure)?;
  // Before the size check, and therefore before any byte can move: a section
  // that no longer matches the one the framing was decided over has nothing to
  // be sized for.
  if measure.digest != expect {
    return Err(Error::InvalidState(DRIFTED));
  }
  let need = measure.need;
  let have = out.len();
  if need > have {
    return Err(Error::BufferTooSmall { need, have });
  }

  let mut writer = Writer {
    out,
    written: 0,
    overflow: false,
    digest: FieldDigest::new(),
  };
  emit.emit(&mut writer)?;
  if writer.overflow || writer.written != need || writer.digest != expect {
    return Err(Error::InvalidState(DRIFTED));
  }
  Ok(writer.written)
}

/// Validates one outbound field name and value inside an entered
/// [`swar::Scan`] SIMD region, returning the offending element-relative
/// [`MalformedDetail`] on error.
#[inline(always)]
pub(crate) fn validate_outbound_field_scan<S: swar::Scan>(
  scan: S,
  name_bytes: &[u8],
  value: &[u8],
) -> Result<(), MalformedDetail> {
  if !swar::is_outbound_tchar_fast(name_bytes) {
    if name_bytes.is_empty() {
      return Err(MalformedDetail::new(0, "empty field name"));
    }
    let name_ok = scan.skip_tchar(name_bytes);
    if name_ok != name_bytes.len() {
      return Err(MalformedDetail::new(name_ok, "field name is not a token"));
    }
  }
  // RFC 9110 §5.5: `field-vchar` / SP / HTAB, `obs-text` included and every CTL
  // out. The CR and the LF of an injected line break die here.
  if let Err(val_bad) = scan.validate_field_value(value) {
    return Err(MalformedDetail::new(
      val_bad,
      "control byte in the field value",
    ));
  }
  Ok(())
}

/// Exact encoded byte length of one outbound field line (`name: value\r\n`).
#[inline]
pub(crate) const fn field_line_wire_len(name_len: usize, value_len: usize) -> usize {
  name_len
    .saturating_add(COLON_SP.len())
    .saturating_add(value_len)
    .saturating_add(CRLF.len())
}

/// Pure-safe inline byte copy optimized for short HTTP header names, values,
/// and start-line elements (`0..=64` bytes), using overlapping fixed-width
/// chunk transfers to avoid per-element `memcpy` PLT calls while staying
/// link-provably panic-free.
#[inline(always)]
fn copy_bytes_fast(dst: &mut [u8], src: &[u8]) -> bool {
  let len = src.len();
  if dst.len() != len {
    return false;
  }
  if len <= 32 {
    if len >= 16 {
      if let (Some(&a), Some(&b)) = (src.first_chunk::<16>(), src.last_chunk::<16>()) {
        if let Some(d0) = dst.first_chunk_mut::<16>() {
          *d0 = a;
        }
        if let Some(d1) = dst.last_chunk_mut::<16>() {
          *d1 = b;
        }
        return true;
      }
    } else if len >= 8 {
      if let (Some(&a), Some(&b)) = (src.first_chunk::<8>(), src.last_chunk::<8>()) {
        if let Some(d0) = dst.first_chunk_mut::<8>() {
          *d0 = a;
        }
        if let Some(d1) = dst.last_chunk_mut::<8>() {
          *d1 = b;
        }
        return true;
      }
    } else if len >= 4 {
      if let (Some(&a), Some(&b)) = (src.first_chunk::<4>(), src.last_chunk::<4>()) {
        if let Some(d0) = dst.first_chunk_mut::<4>() {
          *d0 = a;
        }
        if let Some(d1) = dst.last_chunk_mut::<4>() {
          *d1 = b;
        }
        return true;
      }
    } else if len >= 2 {
      if let (Some(&a), Some(&b)) = (src.first_chunk::<2>(), src.last_chunk::<2>()) {
        if let Some(d0) = dst.first_chunk_mut::<2>() {
          *d0 = a;
        }
        if let Some(d1) = dst.last_chunk_mut::<2>() {
          *d1 = b;
        }
        return true;
      }
    } else if len == 1 {
      if let (Some(&b), Some(d)) = (src.first(), dst.first_mut()) {
        *d = b;
      }
      return true;
    } else {
      return true;
    }
  } else if len <= 64
    && let (Some(&a), Some(&b)) = (src.first_chunk::<32>(), src.last_chunk::<32>())
  {
    if let Some(d0) = dst.first_chunk_mut::<32>() {
      *d0 = a;
    }
    if let Some(d1) = dst.last_chunk_mut::<32>() {
      *d1 = b;
    }
    return true;
  }
  dst.copy_from_slice(src);
  true
}

/// Writes one pre-validated outbound field line (`name: value\r\n`) into `rest`
/// using register-resident splits and inline small-slice copies.
#[inline(always)]
fn write_field_line<'a>(rest: &'a mut [u8], name: &[u8], value: &[u8]) -> Option<&'a mut [u8]> {
  let (n_dst, rest) = rest.split_at_mut_checked(name.len())?;
  let (sep, rest) = rest.split_first_chunk_mut::<2>()?;
  let (v_dst, rest) = rest.split_at_mut_checked(value.len())?;
  let (end, rest) = rest.split_first_chunk_mut::<2>()?;
  if !copy_bytes_fast(n_dst, name) {
    return None;
  }
  *sep = *COLON_SP_ARRAY;
  if !copy_bytes_fast(v_dst, value) {
    return None;
  }
  *end = *CRLF_ARRAY;
  Some(rest)
}

/// Writes all pre-validated field lines in `slice` into `rest`, returning the
/// remaining unwritten tail.
#[inline]
fn write_header_slice<'a>(slice: HeaderSlice<'_>, mut rest: &'a mut [u8]) -> Option<&'a mut [u8]> {
  match slice.0 {
    HeaderSliceInner::Bytes(pairs) => {
      for &(name, value) in pairs {
        rest = write_field_line(rest, name.as_bytes(), value)?;
      }
    }
    HeaderSliceInner::Str(pairs) => {
      for &(name, value) in pairs {
        rest = write_field_line(rest, name.as_bytes(), value.as_bytes())?;
      }
    }
  }
  Some(rest)
}

/// Writes one field section: a `field-line` per pair, in the order supplied,
/// each terminated by CRLF (RFC 9112 §5).
///
/// Shared with `body::encode`, since RFC 9112 §7.1.2 gives a trailer section
/// "the same syntax as the header section" — the outbound half of the sharing
/// `body::chunked` already does with `head::validate_field_line` inbound. The
/// empty line that CLOSES a section is not written here: a head ends with one
/// and so does a trailer section, but a caller assembling either may have more
/// to say first.
pub(crate) fn emit_fields<H: Headers + ?Sized, S: Sink>(
  headers: &H,
  sink: &mut S,
) -> Result<(), Error> {
  struct EmitFields<'h, 'k, H: ?Sized, S> {
    headers: &'h H,
    sink: &'k mut S,
  }

  impl<H: Headers + ?Sized, S: Sink> swar::WithScan for EmitFields<'_, '_, H, S> {
    type Output = Result<(), Error>;

    #[inline(always)]
    fn call<Sc: swar::Scan>(self, scan: Sc) -> Result<(), Error> {
      let mut fault: Option<Error> = None;
      let sink = self.sink;
      self.headers.for_each(&mut |name, value| {
        // The visitor cannot stop the walk — it returns `()` — so a rejected
        // field turns the rest of the traversal into a no-op and the FIRST
        // fault is the one the caller hears about.
        if fault.is_some() {
          return;
        }
        if let Err(e) = emit_field_line(scan, name, value, sink) {
          fault = Some(e);
        }
      })?;
      match fault {
        Some(e) => Err(e),
        None => Ok(()),
      }
    }
  }

  swar::dispatch(EmitFields { headers, sink })
}

/// Validates and writes one RFC 9112 §5
/// `field-line = field-name ":" OWS field-value OWS`, in the single shape this
/// core sends it: `name ": " value CRLF`.
///
/// The value goes out exactly as it was handed over. OWS around a value is not
/// part of it (RFC 9110 §5.5), so a caller's untrimmed value reaches the peer
/// as the same field — trimming it here would be mangling, and refusing it
/// would invent a rule §5 does not have.
#[inline(always)]
fn emit_field_line<Sc: swar::Scan, S: Sink>(
  scan: Sc,
  name: &str,
  value: &[u8],
  sink: &mut S,
) -> Result<(), Error> {
  let name_bytes = name.as_bytes();
  validate_outbound_field_scan(scan, name_bytes, value).map_err(H1Error::Malformed)?;

  // Signed before it is written, and only once the grammar has passed: what the
  // digest covers is the section a caller SUPPLIED, which is the only part of a
  // head that can differ between the walks.
  sink.mix_field(name_bytes, value);
  sink.put(name_bytes);
  sink.put(COLON_SP);
  sink.put(value);
  sink.put(CRLF);
  Ok(())
}

/// Monomorphized request-head emission routine for [`two_pass`].
struct RequestEmit<'a, 't, H: ?Sized> {
  /// The request method.
  method: &'a str,
  /// The request target.
  target: &'a Target<'t>,
  /// The header supplier.
  headers: &'a H,
}

impl<H: Headers + ?Sized> Emit for RequestEmit<'_, '_, H> {
  #[inline]
  fn emit<S: Sink>(&self, sink: &mut S) -> Result<(), Error> {
    // RFC 9112 §3 `request-line = method SP request-target SP
    // HTTP-version`, validated by the very functions that parse one. The CRLF
    // below is §2.1's `start-line CRLF` rather than part of that rule — RFC
    // 7230 §3.1.1 ended the rule with one and RFC 9112 does not, which is the
    // difference a transcription of the older spelling hides.
    parse_method(self.method.as_bytes())?;
    let target_text = check_target(self.target)?;
    sink.put(self.method.as_bytes());
    sink.put(SP);
    sink.put(target_text.as_bytes());
    sink.put(SP);
    sink.put(OUTBOUND_VERSION);
    sink.put(CRLF);
    emit_fields(self.headers, sink)?;
    // RFC 9112 §2.1: the empty line that ends the field section, and with it
    // the head.
    sink.put(CRLF);
    Ok(())
  }
}

/// Encodes a complete RFC 9112 §3 request head — request-line, field lines, and
/// the empty line that ends them — into `out`, returning the bytes written.
///
/// Validates the method (RFC 9110 §9.1 `token`), the request-target against its
/// own form's grammar (§3.2), and every field line (§5), rejecting rather than
/// repairing. `Error::BufferTooSmall`'s `need` is the exact size of the whole
/// head, and a short `out` is left untouched — see [`two_pass`].
///
/// WHICH form goes with which method — authority-form for CONNECT (§3.2.3),
/// asterisk-form for server-wide OPTIONS (§3.2.4) — is a message-level rule
/// that `crate::validate` owns, exactly as on the receive side. This writes the
/// target it is given, in the form it is given.
pub(crate) fn encode_request_head<H: Headers + ?Sized>(
  method: &str,
  target: &Target<'_>,
  headers: &H,
  expect: FieldDigest,
  out: &mut [u8],
) -> Result<usize, Error> {
  two_pass(
    out,
    expect,
    &RequestEmit {
      method,
      target,
      headers,
    },
  )
}

/// Encodes a complete request head from a pre-validated, pre-measured immutable
/// header slice without re-validating fields or computing a cross-pass digest.
pub(crate) fn encode_request_head_slice(
  method: &str,
  target: &Target<'_>,
  prepared: PreparedSlice<'_>,
  out: &mut [u8],
) -> Result<usize, Error> {
  parse_method(method.as_bytes())?;
  let target_text = check_target(target)?;
  if let Some(detail) = prepared.fault {
    return Err(H1Error::Malformed(detail).into());
  }

  let method_bytes = method.as_bytes();
  let target_bytes = target_text.as_bytes();
  let start_len = method_bytes
    .len()
    .saturating_add(1)
    .saturating_add(target_bytes.len())
    .saturating_add(SP_VERSION_CRLF.len());
  let need = start_len
    .saturating_add(prepared.fields_len)
    .saturating_add(CRLF_ARRAY.len());
  let have = out.len();
  if need > have {
    return Err(Error::BufferTooSmall { need, have });
  }

  let Some(dst) = out.get_mut(..need) else {
    return Err(Error::BufferTooSmall { need, have });
  };
  let Some((start_dst, rest)) = dst.split_at_mut_checked(start_len) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((m_dst, after_m)) = start_dst.split_at_mut_checked(method_bytes.len()) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((sp_dst, after_sp)) = after_m.split_first_chunk_mut::<1>() else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((t_dst, after_t)) = after_sp.split_at_mut_checked(target_bytes.len()) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((ver_dst, _)) = after_t.split_first_chunk_mut::<11>() else {
    return Err(Error::InvalidState(DRIFTED));
  };
  if !copy_bytes_fast(m_dst, method_bytes) {
    return Err(Error::InvalidState(DRIFTED));
  }
  *sp_dst = *b" ";
  if !copy_bytes_fast(t_dst, target_bytes) {
    return Err(Error::InvalidState(DRIFTED));
  }
  *ver_dst = *SP_VERSION_CRLF;

  let Some(tail) = write_header_slice(prepared.slice, rest) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((end_crlf, left)) = tail.split_first_chunk_mut::<2>() else {
    return Err(Error::InvalidState(DRIFTED));
  };
  *end_crlf = *CRLF_ARRAY;
  if !left.is_empty() {
    return Err(Error::InvalidState(DRIFTED));
  }
  Ok(need)
}

/// Monomorphized response-head emission routine for [`two_pass`].
struct StatusEmit<'a, H: ?Sized> {
  /// The three ASCII status digits.
  digits: [u8; 3],
  /// The reason-phrase bytes.
  reason: &'a [u8],
  /// The header supplier.
  headers: &'a H,
}

impl<H: Headers + ?Sized> Emit for StatusEmit<'_, H> {
  #[inline]
  fn emit<S: Sink>(&self, sink: &mut S) -> Result<(), Error> {
    // RFC 9112 §4 `status-line = HTTP-version SP status-code SP
    // [ reason-phrase ]`.
    check_reason(self.reason)?;
    sink.put(OUTBOUND_VERSION);
    sink.put(SP);
    sink.put(&self.digits);
    sink.put(SP);
    sink.put(self.reason);
    sink.put(CRLF);
    emit_fields(self.headers, sink)?;
    sink.put(CRLF);
    Ok(())
  }
}

/// Encodes a complete RFC 9112 §4 response head — status-line, field lines, and
/// the empty line that ends them — into `out`, returning the bytes written.
///
/// `code` must be one §4 `3DIGIT` can spell (100 through 999); anything else is
/// [`Error::InvalidState`] rather than a `Malformed`, because a `u16` is not
/// bytes and there is no offending byte to point at — the fault is a caller
/// passing a value no status-line can carry, which is API misuse.
///
/// `reason` is written verbatim after the mandatory SP and may be empty (§4
/// makes that SP a MUST "even when the reason-phrase is absent"), but every
/// byte of it must be `HTAB / SP / VCHAR / obs-text`.
pub(crate) fn encode_status_head<H: Headers + ?Sized>(
  code: u16,
  reason: &[u8],
  headers: &H,
  expect: FieldDigest,
  out: &mut [u8],
) -> Result<usize, Error> {
  // Ahead of the two passes: an unrepresentable code is not a question about
  // how much room the message needs.
  let Some(digits) = status_digits(code) else {
    return Err(Error::InvalidState("status code out of range"));
  };

  two_pass(
    out,
    expect,
    &StatusEmit {
      digits,
      reason,
      headers,
    },
  )
}

/// Encodes a complete response head from a pre-validated, pre-measured
/// immutable header slice without re-validating fields or computing a
/// cross-pass digest.
pub(crate) fn encode_status_head_slice(
  code: u16,
  reason: &[u8],
  prepared: PreparedSlice<'_>,
  out: &mut [u8],
) -> Result<usize, Error> {
  if code == 200 && reason == b"OK" {
    if let Some(detail) = prepared.fault {
      return Err(H1Error::Malformed(detail).into());
    }
    let need = STATUS_200_OK_LINE
      .len()
      .saturating_add(prepared.fields_len)
      .saturating_add(CRLF_ARRAY.len());
    let have = out.len();
    if need > have {
      return Err(Error::BufferTooSmall { need, have });
    }
    let Some(dst) = out.get_mut(..need) else {
      return Err(Error::BufferTooSmall { need, have });
    };
    let Some((line_dst, rest)) = dst.split_first_chunk_mut::<17>() else {
      return Err(Error::InvalidState(DRIFTED));
    };
    *line_dst = *STATUS_200_OK_LINE;
    let Some(tail) = write_header_slice(prepared.slice, rest) else {
      return Err(Error::InvalidState(DRIFTED));
    };
    let Some((end_crlf, left)) = tail.split_first_chunk_mut::<2>() else {
      return Err(Error::InvalidState(DRIFTED));
    };
    *end_crlf = *CRLF_ARRAY;
    if !left.is_empty() {
      return Err(Error::InvalidState(DRIFTED));
    }
    return Ok(need);
  }

  let Some([d0, d1, d2]) = status_digits(code) else {
    return Err(Error::InvalidState("status code out of range"));
  };
  if !reason.is_empty() {
    check_reason(reason)?;
  }
  if let Some(detail) = prepared.fault {
    return Err(H1Error::Malformed(detail).into());
  }

  let status_prefix = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', d0, d1, d2, b' ',
  ];
  let start_len = status_prefix
    .len()
    .saturating_add(reason.len())
    .saturating_add(CRLF_ARRAY.len());
  let need = start_len
    .saturating_add(prepared.fields_len)
    .saturating_add(CRLF_ARRAY.len());
  let have = out.len();
  if need > have {
    return Err(Error::BufferTooSmall { need, have });
  }

  let Some(dst) = out.get_mut(..need) else {
    return Err(Error::BufferTooSmall { need, have });
  };
  let Some((prefix_dst, after_prefix)) = dst.split_first_chunk_mut::<13>() else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((reason_dst, after_reason)) = after_prefix.split_at_mut_checked(reason.len()) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((line_crlf, rest)) = after_reason.split_first_chunk_mut::<2>() else {
    return Err(Error::InvalidState(DRIFTED));
  };
  *prefix_dst = status_prefix;
  if !copy_bytes_fast(reason_dst, reason) {
    return Err(Error::InvalidState(DRIFTED));
  }
  *line_crlf = *CRLF_ARRAY;

  let Some(tail) = write_header_slice(prepared.slice, rest) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((end_crlf, left)) = tail.split_first_chunk_mut::<2>() else {
    return Err(Error::InvalidState(DRIFTED));
  };
  *end_crlf = *CRLF_ARRAY;
  if !left.is_empty() {
    return Err(Error::InvalidState(DRIFTED));
  }
  Ok(need)
}

/// Encodes a fixed prefix followed by a pre-validated immutable slice field
/// section and its terminating empty line (`\r\n`).
pub(crate) fn encode_prefixed_section_slice(
  prefix: &[u8],
  prepared: PreparedSlice<'_>,
  out: &mut [u8],
) -> Result<usize, Error> {
  if let Some(detail) = prepared.fault {
    return Err(H1Error::Malformed(detail).into());
  }
  let need = prefix
    .len()
    .saturating_add(prepared.fields_len)
    .saturating_add(CRLF_ARRAY.len());
  let have = out.len();
  if need > have {
    return Err(Error::BufferTooSmall { need, have });
  }

  let Some(dst) = out.get_mut(..need) else {
    return Err(Error::BufferTooSmall { need, have });
  };
  let Some((prefix_dst, rest)) = dst.split_at_mut_checked(prefix.len()) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  if !copy_bytes_fast(prefix_dst, prefix) {
    return Err(Error::InvalidState(DRIFTED));
  }

  let Some(tail) = write_header_slice(prepared.slice, rest) else {
    return Err(Error::InvalidState(DRIFTED));
  };
  let Some((end_crlf, left)) = tail.split_first_chunk_mut::<2>() else {
    return Err(Error::InvalidState(DRIFTED));
  };
  *end_crlf = *CRLF_ARRAY;
  if !left.is_empty() {
    return Err(Error::InvalidState(DRIFTED));
  }
  Ok(need)
}

/// The text of a request-target, checked against the form the caller declared.
///
/// The check is a round trip: the bytes about to be written are PARSED back by
/// §3.2's own classifier, and the form it reports must be the form that was
/// handed over. That covers both halves of the question in one step — the
/// target obeys its form's grammar, and the form it obeys is the one the sender
/// meant — using the reading every recipient of the message will make of those
/// same bytes rather than a second copy of the grammar to keep in step.
pub(crate) fn check_target<'a>(target: &Target<'a>) -> Result<&'a str, H1Error> {
  // Fast path for valid origin-form and asterisk-form targets: avoids redundant
  // UTF-8 validation on `&str` and self-comparison while falling through to
  // `parse_target` on every mismatch so every diagnostic stays identical.
  match *target {
    Target::Origin { path_and_query }
      if swar::is_origin_fast_bytes(path_and_query.as_bytes())
        || (path_and_query.as_bytes().first() == Some(&b'/')
          && validate::origin_form(path_and_query).is_ok()) =>
    {
      return Ok(path_and_query);
    }
    Target::Asterisk => return Ok("*"),
    _ => {}
  }
  let text = match *target {
    Target::Origin { path_and_query } => path_and_query,
    Target::Absolute { uri } => uri,
    Target::Authority { host_port } => host_port,
    // §3.2.4 asterisk-form has no payload to validate: it is this byte.
    Target::Asterisk => "*",
  };
  if parse_target(text.as_bytes(), 0)? != *target {
    // A target that parses as a DIFFERENT form — an `Absolute` holding a bare
    // authority, an `Origin` holding `*` — is not a grammar violation of the
    // bytes; it is a message that would address a different resource than the
    // sender named.
    return Err(malformed(0, "request-target does not match its form"));
  }
  Ok(text)
}

/// RFC 9112 §4 `reason-phrase = 1*( HTAB / SP / VCHAR / obs-text )`, which the
/// status-line makes optional — so an empty phrase passes, and a CRLF inside
/// one never does.
fn check_reason(reason: &[u8]) -> Result<(), H1Error> {
  match swar::validate_field_value(reason) {
    Err(at) => Err(malformed(at, "control byte in the reason-phrase")),
    Ok(()) => Ok(()),
  }
}

/// RFC 9112 §4 `status-code = 3DIGIT`, narrowed to the codes a SENDER may write:
/// the three ASCII digits of `code`, for `code` in 100..=599.
///
/// Two rules, and they belong to different roles. §4's grammar is what makes it
/// three digits — two would leave the status-line a byte short and four would
/// push one into the reason-phrase — while RFC 9110 §15 is what makes the range
/// 100 through 599: it defines exactly five classes and says "values outside
/// that range are invalid", naming 600-999 as codes HTTP does not have.
///
/// The asymmetry with the receive side is the sender/recipient split again, and
/// it is deliberate. A RECIPIENT keeps parsing any `3DIGIT`, because §15 also
/// tells it to treat an unrecognised code as the `x00` of its class and a
/// message it cannot classify is still a message it must frame correctly —
/// refusing to parse one would be inventing a framing fault out of a semantic
/// one. A SENDER has no such excuse: it chooses the number, and this core will
/// not put a code on the wire that no recipient can classify.
#[inline]
fn status_digits(code: u16) -> Option<[u8; 3]> {
  match code {
    100 => return Some(*b"100"),
    101 => return Some(*b"101"),
    200 => return Some(*b"200"),
    204 => return Some(*b"204"),
    304 => return Some(*b"304"),
    400 => return Some(*b"400"),
    404 => return Some(*b"404"),
    500 => return Some(*b"500"),
    _ => {}
  }
  if !(100..=599).contains(&code) {
    return None;
  }
  // Method forms, not `/` and `%`: the crate denies the operators outright
  // (`clippy::integer_division`, `clippy::arithmetic_side_effects`), and these
  // answer the divide-by-zero case instead of trusting a literal divisor.
  let hundreds = code.checked_div(100)?;
  let tens = code.checked_div(10)?.checked_rem(10)?;
  let ones = code.checked_rem(10)?;
  Some([
    ascii_digit(hundreds)?,
    ascii_digit(tens)?,
    ascii_digit(ones)?,
  ])
}

/// One decimal digit as ASCII, or `None` for a value that is not one.
fn ascii_digit(value: u16) -> Option<u8> {
  match u8::try_from(value) {
    Ok(digit @ 0..=9) => Some(b'0'.saturating_add(digit)),
    _ => None,
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::head::{Version, request_line::parse_request_line, scan::by_value::scan_head};
  use core::cell::Cell;

  /// The target most of these tests are not about.
  const ORIGIN: Target<'static> = Target::Origin {
    path_and_query: "/",
  };

  /// [`super::encode_request_head`] with the expected [`FieldDigest`] taken from
  /// the supplier itself.
  ///
  /// In production that digest comes from the send side's framing reduction,
  /// which walked the section to decide how the message is delimited; these
  /// tests are about the ENCODER and have no such decision to carry, so they
  /// walk once here. The shim shadows the outer name, so every call below reads
  /// as the four-argument encoder it is about.
  ///
  /// Note what this still proves for a DRIFTING supplier: the digest is taken
  /// from walk one and compared against walks two and three, which is exactly
  /// the production shape.
  fn encode_request_head<H: Headers + ?Sized>(
    method: &str,
    target: &Target<'_>,
    headers: &H,
    out: &mut [u8],
  ) -> Result<usize, Error> {
    let expect = field_digest(headers)?;
    super::encode_request_head(method, target, headers, expect, out)
  }

  /// The same for [`super::encode_status_head`].
  fn encode_status_head<H: Headers + ?Sized>(
    code: u16,
    reason: &[u8],
    headers: &H,
    out: &mut [u8],
  ) -> Result<usize, Error> {
    let expect = field_digest(headers)?;
    super::encode_status_head(code, reason, headers, expect, out)
  }

  // The impls live on the UNSIZED slice `[T]`, so a call site passes the `&[T]`
  // itself and never `&hdrs`, which is a `&&[T]` and implements nothing. A
  // `&[T]` does NOT unsize-coerce to `&dyn Headers` — `Unsize<dyn Trait>`
  // requires a SIZED source — which is why the encoders take
  // `&(impl Headers + ?Sized)` instead.
  //
  // RFC 9112 §3 (`method SP request-target SP HTTP-version CRLF`) and §5
  // (`field-line`s, then the empty line that ends the section).
  #[test]
  fn encodes_request_head_exactly() {
    let mut out = [0u8; 256];
    let hdrs: &[(&str, &[u8])] = &[("Host", b"example.com"), ("Upgrade", b"websocket")];
    let n = encode_request_head(
      "GET",
      &Target::Origin {
        path_and_query: "/chat",
      },
      hdrs,
      &mut out,
    )
    .unwrap();
    assert_eq!(
      &out[..n],
      b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n"
    );
  }

  // RFC 9112 §2.1: a head is one message, so a caller that cannot hold all of
  // it is told the whole size rather than handed a prefix of a message.
  #[test]
  fn buffer_too_small_reports_exact_need() {
    let mut tiny = [0u8; 8];
    let hdrs: &[(&str, &[u8])] = &[("Host", b"example.com")];
    let Err(Error::BufferTooSmall { need, have: 8 }) = encode_request_head(
      "GET",
      &Target::Origin {
        path_and_query: "/",
      },
      hdrs,
      &mut tiny,
    ) else {
      panic!()
    };
    assert_eq!(need, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".len());
  }

  // RFC 9110 §5.6.2 (`field-name = token`) and §5.5 (`field-value` is
  // `field-vchar`/SP/HTAB, CTLs excluded): a name with a space or a value with
  // a CRLF in it would be read by the peer as a different message — RFC 9112
  // §11.2's smuggling primitive — so neither is escaped or trimmed into shape.
  #[test]
  fn rejects_invalid_outbound_headers() {
    let mut out = [0u8; 256];
    let bad_name: &[(&str, &[u8])] = &[("Bad Name", b"v")];
    assert!(
      encode_request_head(
        "GET",
        &Target::Origin {
          path_and_query: "/"
        },
        bad_name,
        &mut out
      )
      .is_err()
    );
    let bad_value: &[(&str, &[u8])] = &[("X", b"a\r\nInjected: x")]; // CRLF injection
    assert!(
      encode_request_head(
        "GET",
        &Target::Origin {
          path_and_query: "/"
        },
        bad_value,
        &mut out
      )
      .is_err()
    );
  }

  // RFC 9112 §4: a server sends the SP that separates the status-code from the
  // reason-phrase "even when the reason-phrase is absent", so an empty phrase
  // still ends the line with `SP CRLF`.
  #[test]
  fn encodes_status_head_with_empty_reason() {
    let mut out = [0u8; 64];
    let empty: &[(&str, &[u8])] = &[];
    let n = encode_status_head(101, b"", empty, &mut out).unwrap();
    assert_eq!(&out[..n], b"HTTP/1.1 101 \r\n\r\n");
  }

  // RFC 9112 §3.2.1-§3.2.4: all four request-target forms go out in the form
  // the caller chose. Which form a given method may use is a message-level rule
  // (`crate::validate`), not a grammar one, so the encoder writes what it is
  // given.
  #[test]
  fn encodes_every_target_form() {
    let mut out = [0u8; 64];
    let none: &[(&str, &[u8])] = &[];
    let cases: [(&str, Target<'_>, &[u8]); 4] = [
      ("OPTIONS", Target::Asterisk, b"OPTIONS * HTTP/1.1\r\n\r\n"),
      (
        "CONNECT",
        Target::Authority {
          host_port: "example.com:443",
        },
        b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
      ),
      (
        "GET",
        Target::Absolute {
          uri: "http://example.com/p?q",
        },
        b"GET http://example.com/p?q HTTP/1.1\r\n\r\n",
      ),
      (
        "GET",
        Target::Origin {
          path_and_query: "/chat?x=1",
        },
        b"GET /chat?x=1 HTTP/1.1\r\n\r\n",
      ),
    ];
    for (method, target, expected) in cases {
      let n = encode_request_head(method, &target, none, &mut out).unwrap();
      assert_eq!(&out[..n], expected, "{target:?}");
    }
  }

  // RFC 9112 §3.2 + RFC 9110 §9.1: the encoder re-parses the bytes it is about
  // to write and requires the SAME form back, so a target whose text belongs to
  // another form (an `Absolute` holding an authority, an `Origin` holding `*`)
  // is refused instead of going out as that other form — the two peers would
  // otherwise disagree about what resource was addressed.
  #[test]
  fn refuses_targets_and_methods_the_parser_would_refuse() {
    let mut out = [0u8; 64];
    let none: &[(&str, &[u8])] = &[];
    for target in [
      Target::Origin {
        path_and_query: "chat",
      }, // no leading `/`
      Target::Origin {
        path_and_query: "/a b",
      }, // SP inside the target
      Target::Origin {
        path_and_query: "/a#f",
      }, // a fragment is never part of a target
      Target::Origin {
        path_and_query: "*",
      }, // asterisk-form text
      Target::Origin { path_and_query: "" },
      Target::Absolute { uri: "example.com" }, // authority-form text
      Target::Absolute {
        uri: "ftp://example.com/",
      }, // a scheme this core does not serve
      Target::Authority { host_port: "*" },
      Target::Authority {
        host_port: "http://example.com/",
      },
    ] {
      assert!(
        matches!(
          encode_request_head("GET", &target, none, &mut out),
          Err(Error::Protocol(H1Error::Malformed(_)))
        ),
        "{target:?}"
      );
    }
    for method in ["", "GE T", "G{}T", "GET\r\n"] {
      assert!(
        matches!(
          encode_request_head(method, &ORIGIN, none, &mut out),
          Err(Error::Protocol(H1Error::Malformed(_)))
        ),
        "{method:?}"
      );
    }
  }

  // RFC 9112 §2.1 with §11.1: a half-written head is a message a caller must
  // never send, so the size is settled BEFORE any byte moves and a short buffer
  // leaves `out` exactly as it was.
  #[test]
  fn a_short_buffer_leaves_the_output_untouched() {
    let mut out = [0xAAu8; 16];
    let hdrs: &[(&str, &[u8])] = &[("Host", b"example.com")];
    let err = encode_request_head("GET", &ORIGIN, hdrs, &mut out).unwrap_err();
    assert!(matches!(err, Error::BufferTooSmall { .. }));
    assert_eq!(out, [0xAAu8; 16]);
  }

  // RFC 9110 §5.5: `field-vchar` includes `obs-text` (0x80-0xFF), so an
  // outbound value is BYTES and a non-UTF-8 one goes out unchanged; a CTL —
  // NUL, VT, and above all a bare CR or LF — never does.
  #[test]
  fn field_values_carry_obs_text_but_never_control_bytes() {
    let mut out = [0u8; 64];
    let obs: &[(&str, &[u8])] = &[("X", b"caf\xC3\xA9\xFF")];
    let n = encode_request_head("GET", &ORIGIN, obs, &mut out).unwrap();
    assert_eq!(&out[..n], b"GET / HTTP/1.1\r\nX: caf\xC3\xA9\xFF\r\n\r\n");
    for bad in [b"a\x00b".as_slice(), b"a\rb", b"a\nb", b"a\x0Bb", b"a\x7Fb"] {
      let hdrs: &[(&str, &[u8])] = &[("X", bad)];
      // The offset names the offending byte within the VALUE, which is the only
      // input an outbound rejection has to position against.
      let Err(Error::Protocol(H1Error::Malformed(detail))) =
        encode_request_head("GET", &ORIGIN, hdrs, &mut out)
      else {
        panic!("{bad:?}")
      };
      assert_eq!(detail.at(), 1, "{bad:?}");
      assert_eq!(detail.what(), "control byte in the field value");
    }
  }

  // RFC 9110 §5.5 again: an empty field value is legal (`field-value` is
  // `*field-content`), and the encoder writes the line whole rather than
  // dropping a field it considers useless.
  #[test]
  fn an_empty_field_value_still_writes_its_line() {
    let mut out = [0u8; 64];
    let hdrs: &[(&str, &[u8])] = &[("X-Empty", b"")];
    let n = encode_request_head("GET", &ORIGIN, hdrs, &mut out).unwrap();
    assert_eq!(&out[..n], b"GET / HTTP/1.1\r\nX-Empty: \r\n\r\n");
  }

  // RFC 9110 §5.5: a value is bytes either way, so the `&str` impl and the
  // `&[u8]` impl differ only in what the caller happens to hold.
  #[test]
  fn str_valued_and_byte_valued_sections_encode_identically() {
    let mut text = [0u8; 64];
    let mut bytes = [0u8; 64];
    let as_str: &[(&str, &str)] = &[("Host", "example.com"), ("Upgrade", "websocket")];
    let as_bytes: &[(&str, &[u8])] = &[("Host", b"example.com"), ("Upgrade", b"websocket")];
    let n = encode_request_head("GET", &ORIGIN, as_str, &mut text).unwrap();
    let m = encode_request_head("GET", &ORIGIN, as_bytes, &mut bytes).unwrap();
    assert_eq!(n, m);
    assert_eq!(&text[..n], &bytes[..m]);
  }

  // RFC 9112 §4 `status-code = 3DIGIT`: exactly three, so 99 has no status-line
  // to appear in and 1000 would push a digit into the reason-phrase. RFC 9110
  // §15 gives the codes meaning; the grammar takes any three digits.
  #[test]
  fn status_codes_outside_the_sendable_range_are_refused() {
    let mut out = [0u8; 32];
    let none: &[(&str, &[u8])] = &[];
    // Below §4's three digits, above them, and — the sender rule — inside the
    // grammar but outside the five classes RFC 9110 §15 defines. §15 says
    // "values outside that range are invalid", so 600-999 are codes HTTP does
    // not have and this core will not write one.
    for bad in [0u16, 99, 600, 700, 999, 1000, u16::MAX] {
      assert!(
        matches!(
          encode_status_head(bad, b"", none, &mut out),
          Err(Error::InvalidState(_))
        ),
        "{bad}"
      );
    }
    // The boundaries of the range that IS sendable.
    let n = encode_status_head(100, b"Continue", none, &mut out).unwrap();
    assert_eq!(&out[..n], b"HTTP/1.1 100 Continue\r\n\r\n");
    let n = encode_status_head(599, b"", none, &mut out).unwrap();
    assert_eq!(&out[..n], b"HTTP/1.1 599 \r\n\r\n");
  }

  // The RECIPIENT side keeps §4's grammar and nothing narrower, and the
  // asymmetry is the point: §15 tells a recipient to treat an unrecognised code
  // as the `x00` of its class, so a message it cannot classify is still one it
  // must FRAME correctly. Refusing to parse a 600 would invent a framing fault
  // out of a semantic one.
  #[test]
  fn the_recipient_still_parses_a_code_the_sender_may_not_write() {
    let view = scan_head(b"HTTP/1.1 600 Odd\r\n\r\n").unwrap();
    let status = crate::head::status_line::parse_status_line(view.start_line_bytes()).unwrap();
    assert_eq!(status.code, 600);
    let view = scan_head(b"HTTP/1.1 999 \r\n\r\n").unwrap();
    assert_eq!(
      crate::head::status_line::parse_status_line(view.start_line_bytes())
        .unwrap()
        .code,
      999
    );
  }

  // RFC 9112 §4 `reason-phrase = 1*( HTAB / SP / VCHAR / obs-text )`: SP, HTAB
  // and obs-text are phrase CONTENT, while a CRLF would end the status-line
  // early and turn what follows into fields of a message the sender never wrote
  // (§11.1 response splitting).
  #[test]
  fn reason_phrases_take_text_but_never_a_line_break() {
    let mut out = [0u8; 64];
    let none: &[(&str, &[u8])] = &[];
    let n = encode_status_head(500, b"Erreur\tinterne \xC3\xA9", none, &mut out).unwrap();
    assert_eq!(&out[..n], b"HTTP/1.1 500 Erreur\tinterne \xC3\xA9\r\n\r\n");
    for bad in [
      b"OK\r\nX-Injected: y".as_slice(),
      b"OK\r",
      b"OK\n",
      b"Bad\x00",
    ] {
      assert!(
        encode_status_head(200, bad, none, &mut out).is_err(),
        "{bad:?}"
      );
    }
  }

  /// A supplier whose second walk yields a SHORTER section than its first — the
  /// draining-iterator shape the [`Headers`] contract warns about.
  struct Drifting {
    walked: Cell<bool>,
  }

  impl Headers for Drifting {
    fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
      if !self.walked.replace(true) {
        f("X-Once", b"1");
      }
      Ok(())
    }
  }

  /// A supplier that refuses to produce a section at all.
  struct Refusing;

  impl Headers for Refusing {
    fn for_each(&self, _f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
      Err(Error::InvalidState("supplier said no"))
    }
  }

  // The [`Headers`] idempotence contract, backstopped: the head is signed, then
  // measured, then written, so a supplier that changes between the walks would
  // put a head on the wire that is not the one this core framed (RFC 9112 §2.1).
  // Refused, not sent. (A supplier of the caller's own type is sized, so it is
  // passed as `&drifting` — the slice impls are the ones that must not be.)
  //
  // The refusal now lands in the MEASURING pass, so `out` is untouched: the
  // digest of the walk the decision was made over is compared before the size
  // check, and a section that has already changed has nothing to be sized for.
  #[test]
  fn a_supplier_that_changes_between_passes_is_refused() {
    let mut out = [0xAAu8; 64];
    let drifting = Drifting {
      walked: Cell::new(false),
    };
    assert_eq!(
      encode_request_head("GET", &ORIGIN, &drifting, &mut out),
      Err(Error::InvalidState(DRIFTED))
    );
    assert_eq!(out, [0xAAu8; 64]);
  }

  /// A supplier whose walks are the SAME LENGTH and different bytes — the shape
  /// a byte-count check cannot see.
  ///
  /// Walk one states `Content-Length: 5`; every walk after it states
  /// `Content-Length: 6`. Both sections encode to the same number of bytes, so
  /// the pre-digest cross-pass check compared two equal totals and passed.
  struct SameLengthDrift {
    /// Whether the first walk has happened.
    walked: Cell<bool>,
  }

  impl Headers for SameLengthDrift {
    fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
      f("Host", b"h");
      if self.walked.replace(true) {
        f("Content-Length", b"6");
      } else {
        f("Content-Length", b"5");
      }
      Ok(())
    }
  }

  // The digest is over CONTENT, which is the whole reason it is a digest: two
  // sections of equal length that say different things about the message are
  // exactly the drift that matters, since what a length can hide is a framing
  // field's VALUE (RFC 9112 §6.3 item 6 — the peer reads the body at the length
  // the wire states, and this core would have committed to another).
  #[test]
  fn a_same_length_drift_is_refused_too() {
    let mut out = [0xAAu8; 64];
    let drifting = SameLengthDrift {
      walked: Cell::new(false),
    };
    assert_eq!(
      encode_request_head("POST", &ORIGIN, &drifting, &mut out),
      Err(Error::InvalidState(DRIFTED))
    );
    assert_eq!(out, [0xAAu8; 64]);
  }

  // What the digest is built to distinguish: the same bytes, split differently
  // between a name and a value, and the same total length. A digest that mixed
  // the bytes without their boundaries would call these two sections equal.
  #[test]
  fn the_digest_separates_a_name_from_its_value() {
    let ab_c: &[(&str, &[u8])] = &[("AB", b"C")];
    let a_bc: &[(&str, &[u8])] = &[("A", b"BC")];
    assert_ne!(
      field_digest(ab_c).unwrap(),
      field_digest(a_bc).unwrap(),
      "a name/value boundary is part of what is signed"
    );
    // And order is part of it too: RFC 9110 §5.3 makes the order of same-named
    // field lines significant, so two orderings are two sections.
    let one_two: &[(&str, &[u8])] = &[("A", b"1"), ("A", b"2")];
    let two_one: &[(&str, &[u8])] = &[("A", b"2"), ("A", b"1")];
    assert_ne!(
      field_digest(one_two).unwrap(),
      field_digest(two_one).unwrap()
    );
    // A section really is equal to itself, so the check is not vacuous.
    assert_eq!(field_digest(ab_c).unwrap(), field_digest(ab_c).unwrap());
    let none: &[(&str, &[u8])] = &[];
    assert_eq!(field_digest(none).unwrap(), FieldDigest::new());
  }

  // A supplier error aborts the encode with that error, and it does so in the
  // measuring pass — so nothing is written, exactly as for a rejected field.
  #[test]
  fn a_supplier_error_aborts_the_encode() {
    let mut out = [0xAAu8; 64];
    assert_eq!(
      encode_request_head("GET", &ORIGIN, &Refusing, &mut out),
      Err(Error::InvalidState("supplier said no"))
    );
    assert_eq!(out, [0xAAu8; 64]);
  }

  // RFC 9112 §2.1: what this core writes, this core reads. The encoded head is
  // scanned back by the head scanner and its start line re-parsed by the §3
  // codec, so the two directions cannot disagree about the message.
  #[test]
  fn an_encoded_head_scans_back_to_the_same_message() {
    let mut out = [0u8; 128];
    let hdrs: &[(&str, &[u8])] = &[("Host", b"example.com"), ("X-Empty", b"")];
    let n = encode_request_head(
      "POST",
      &Target::Origin {
        path_and_query: "/a?b=c",
      },
      hdrs,
      &mut out,
    )
    .unwrap();

    let view = scan_head(&out[..n]).unwrap();
    assert_eq!(view.field_count(), 2);
    assert_eq!(view.header("host"), Some(b"example.com".as_slice()));
    assert_eq!(view.header("x-empty"), Some(b"".as_slice()));

    let request_line = parse_request_line(view.start_line_bytes()).unwrap();
    assert_eq!(request_line.method, "POST");
    assert_eq!(
      request_line.target,
      Target::Origin {
        path_and_query: "/a?b=c"
      }
    );
    assert_eq!(request_line.version, Version::Http11);
  }

  // RFC 9112 §4 with §2.1: the same round trip for a response head, whose
  // status-line the §4 codec reads back with its phrase intact.
  #[test]
  fn an_encoded_status_head_scans_back_to_the_same_message() {
    let mut out = [0u8; 128];
    let hdrs: &[(&str, &str)] = &[("Upgrade", "websocket"), ("Connection", "Upgrade")];
    let n = encode_status_head(101, b"Switching Protocols", hdrs, &mut out).unwrap();

    let view = scan_head(&out[..n]).unwrap();
    assert_eq!(view.field_count(), 2);
    assert_eq!(view.header("upgrade"), Some(b"websocket".as_slice()));

    let status_line = crate::head::status_line::parse_status_line(view.start_line_bytes()).unwrap();
    assert_eq!(status_line.code, 101);
    assert_eq!(status_line.reason, b"Switching Protocols".as_slice());
    assert_eq!(status_line.version, Version::Http11);
  }

  /// Dynamic wrapper around a byte header slice whose `__as_slice` stays `None`
  /// so tests can verify exact parity between the slice fast path and the
  /// digested two-pass path.
  struct DynamicHeaders<'a>(&'a [(&'a str, &'a [u8])]);

  impl Headers for DynamicHeaders<'_> {
    fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
      for &(name, value) in self.0 {
        f(name, value);
      }
      Ok(())
    }
  }

  #[test]
  fn slice_fast_path_matches_two_pass_for_requests_and_error_precedence() {
    use crate::{BodyPlan, Client, Connection, General};

    type FieldPairs<'a> = &'a [(&'a str, &'a [u8])];
    type RequestCase<'a> = (&'a str, Target<'a>, FieldPairs<'a>, usize);

    let cases: [RequestCase<'_>; 9] = [
      (
        "GET",
        Target::Origin {
          path_and_query: "/items?a=1&b=2",
        },
        &[
          ("Host", b"example.com".as_slice()),
          ("Connection", b"keep-alive".as_slice()),
          ("X-Empty", b"".as_slice()),
          ("X-Obs", b"caf\xC3\xA9\xFF".as_slice()),
        ],
        256,
      ),
      (
        "OPTIONS",
        Target::Asterisk,
        &[("Host", b"example.com".as_slice())],
        256,
      ),
      // Missing Host outranks malformed field name.
      ("GET", ORIGIN, &[("Bad Name", b"v".as_slice())], 256),
      // Invalid Host authority outranks control byte in Host value.
      ("GET", ORIGIN, &[("Host", b"bad\r\nhost".as_slice())], 256),
      // Bad method outranks malformed field name.
      (
        "BAD METHOD",
        ORIGIN,
        &[("Host", b"h".as_slice()), ("Bad Name", b"v".as_slice())],
        256,
      ),
      // Bad target outranks malformed field value.
      (
        "GET",
        Target::Origin {
          path_and_query: "no-slash",
        },
        &[("Host", b"h".as_slice()), ("X", b"a\rb".as_slice())],
        256,
      ),
      // Malformed field outranks BufferTooSmall and reports first fault.
      (
        "GET",
        ORIGIN,
        &[
          ("Host", b"h".as_slice()),
          ("Bad Name", b"ok".as_slice()),
          ("Y", b"a\nb".as_slice()),
        ],
        4,
      ),
      // Short buffer leaves destination untouched and reports exact need.
      ("GET", ORIGIN, &[("Host", b"example.com".as_slice())], 8),
      // Malformed Connection token list with valid token beside it.
      (
        "GET",
        ORIGIN,
        &[
          ("Host", b"h".as_slice()),
          ("Connection", b"close, bad token".as_slice()),
        ],
        256,
      ),
    ];

    for (method, target, fields, cap) in cases {
      let mut fast_conn = Connection::<Client, General>::new();
      let mut slow_conn = Connection::<Client, General>::new();
      let mut fast_out = [0xAAu8; 256];
      let mut slow_out = [0xAAu8; 256];
      let fast_res = fast_conn.open_request(
        method,
        &target,
        fields,
        BodyPlan::None,
        &mut fast_out[..cap],
      );
      let slow_res = slow_conn.open_request(
        method,
        &target,
        &DynamicHeaders(fields),
        BodyPlan::None,
        &mut slow_out[..cap],
      );
      assert_eq!(fast_res, slow_res, "{method} {target:?}");
      assert_eq!(fast_out, slow_out, "{method} {target:?}");
    }
  }

  #[test]
  fn slice_fast_path_matches_two_pass_for_responses_and_trailers() {
    use crate::{BodyPlan, Connection, General, Server};

    let req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    let make_server = || {
      let mut conn = Connection::<Server, General>::new();
      let mut items = conn.handle(req);
      while items.next().unwrap().is_some() {}
      conn
    };

    type FieldPairs<'a> = &'a [(&'a str, &'a [u8])];
    type ResponseCase<'a> = (u16, &'a [u8], FieldPairs<'a>, BodyPlan, usize);
    type TrailerCase<'a> = (FieldPairs<'a>, usize);

    let response_cases: [ResponseCase<'_>; 7] = [
      (
        200,
        b"OK".as_slice(),
        &[
          ("Content-Length", b"0".as_slice()),
          ("Connection", b"keep-alive".as_slice()),
          ("Server", b"fulmar".as_slice()),
        ],
        BodyPlan::None,
        256,
      ),
      (
        200,
        b"".as_slice(),
        &[
          ("Content-Length", b"0".as_slice()),
          ("Connection", b"close".as_slice()),
        ],
        BodyPlan::None,
        256,
      ),
      // Status code out of range outranks bad reason and bad field.
      (
        999,
        b"Bad\r\n".as_slice(),
        &[
          ("Content-Length", b"0".as_slice()),
          ("Bad Name", b"v".as_slice()),
        ],
        BodyPlan::None,
        256,
      ),
      // Bad reason outranks bad field and short buffer.
      (
        200,
        b"Bad\r\n".as_slice(),
        &[
          ("Content-Length", b"0".as_slice()),
          ("Bad Name", b"v".as_slice()),
        ],
        BodyPlan::None,
        4,
      ),
      // Bad field outranks short buffer.
      (
        200,
        b"OK".as_slice(),
        &[
          ("Content-Length", b"0".as_slice()),
          ("X", b"a\x00b".as_slice()),
        ],
        BodyPlan::None,
        4,
      ),
      // Short buffer leaves destination untouched.
      (
        200,
        b"OK".as_slice(),
        &[("Content-Length", b"0".as_slice())],
        BodyPlan::None,
        8,
      ),
      // Empty element in Connection is refused.
      (
        200,
        b"OK".as_slice(),
        &[
          ("Content-Length", b"0".as_slice()),
          ("Connection", b",close".as_slice()),
        ],
        BodyPlan::None,
        256,
      ),
    ];

    for (code, reason, fields, plan, cap) in response_cases {
      let mut fast_conn = make_server();
      let mut slow_conn = make_server();
      let mut fast_out = [0xAAu8; 256];
      let mut slow_out = [0xAAu8; 256];
      let fast_res = fast_conn.send_response(code, reason, fields, plan, &mut fast_out[..cap]);
      let slow_res = slow_conn.send_response(
        code,
        reason,
        &DynamicHeaders(fields),
        plan,
        &mut slow_out[..cap],
      );
      assert_eq!(fast_res, slow_res, "status {code}");
      assert_eq!(fast_out, slow_out, "status {code}");
    }

    // Chunked trailers: parity between slice fast path and dynamic path.
    let trailer_cases: [TrailerCase<'_>; 4] = [
      (&[("X-Checksum", b"deadbeef".as_slice())], 128),
      (
        &[
          ("Host", b"forbidden".as_slice()),
          ("Bad Name", b"v".as_slice()),
        ],
        4,
      ),
      (&[("Bad Name", b"v".as_slice())], 4),
      (&[("X-Checksum", b"deadbeef".as_slice())], 4),
    ];
    for (trailers, cap) in trailer_cases {
      let mut fast_conn = make_server();
      let mut slow_conn = make_server();
      let mut head = [0u8; 128];
      let chunked: &[(&str, &[u8])] = &[("Transfer-Encoding", b"chunked")];
      fast_conn
        .send_response(200, b"OK", chunked, BodyPlan::Chunked, &mut head)
        .unwrap();
      slow_conn
        .send_response(200, b"OK", chunked, BodyPlan::Chunked, &mut head)
        .unwrap();
      let mut fast_out = [0xAAu8; 128];
      let mut slow_out = [0xAAu8; 128];
      let fast_res = fast_conn.finish_body(Some(trailers), &mut fast_out[..cap]);
      let slow_res = slow_conn.finish_body(Some(&DynamicHeaders(trailers)), &mut slow_out[..cap]);
      assert_eq!(fast_res, slow_res, "trailers {trailers:?}");
      assert_eq!(fast_out, slow_out, "trailers {trailers:?}");
    }
  }

  #[test]
  fn custom_headers_impl_cannot_take_sealed_slice_fast_path_and_runs_digest_check() {
    use crate::{BodyPlan, Client, Connection, General};

    struct MutatingHeaders(core::cell::Cell<bool>);

    impl Headers for MutatingHeaders {
      fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
        let first = !self.0.replace(true);
        f(
          "Host",
          if first {
            b"first.example"
          } else {
            b"second.example"
          },
        );
        Ok(())
      }
    }

    let mut conn = Connection::<Client, General>::new();
    let mut out = [0xAAu8; 128];
    let res = conn.open_request(
      "GET",
      &ORIGIN,
      &MutatingHeaders(core::cell::Cell::new(false)),
      BodyPlan::None,
      &mut out,
    );
    assert_eq!(res, Err(Error::InvalidState(DRIFTED)));
    assert!(out.iter().all(|&b| b == 0xAA));
  }

  #[test]
  fn copy_bytes_fast_matches_copy_from_slice_across_all_lengths() {
    let mut src = [0u8; 130];
    for (i, b) in src.iter_mut().enumerate() {
      *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    for len in 0..=129 {
      let mut dst = [0xAAu8; 130];
      assert!(copy_bytes_fast(&mut dst[..len], &src[..len]), "len={len}");
      assert_eq!(&dst[..len], &src[..len], "payload len={len}");
      assert!(dst[len..].iter().all(|&b| b == 0xAA), "sentinel len={len}");
      if len > 0 {
        assert!(!copy_bytes_fast(&mut dst[..len - 1], &src[..len]));
      }
    }
  }
}
