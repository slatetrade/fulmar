//! The heads of requests and answers, and the builder that makes them out of what came in.

use crate::{
  Fields, Method, Origin, Scheme, StatusCode, Version,
  error::{InvalidFieldKind, InvalidRequest, InvalidRequestKind},
  fields::COOKIE,
  memory::{NoMemory, splice},
  origin::endpoint,
};
use std::{
  alloc::{Allocator, Global},
  fmt, mem,
  ops::Range,
};
use uri_proto::DefaultPort;

/// The head of a request: everything but its body.
///
/// The authority, the path and the query are kept byte for byte as they stood in the URI. Nothing
/// is decoded, brought into a normal form or put in order, because clients sign them.
///
/// **What it costs to look at them.** They lie in one block of memory from `A`, as bytes. Each call
/// that gives a part of them as a `str` goes over that part once, two machine words at a time while
/// it is ASCII, to show that it is one. Who needs a part more than once keeps the `str`.
///
/// `Debug` prints the method, the version, the scheme and counts. `Clone` aborts if there is no
/// memory, as that of a `Vec` does.
#[derive(Clone)]
pub struct RequestHead<A: Allocator = Global> {
  method: Method,
  version: Version,
  scheme: Scheme,
  /// The authority, the path with the query, and the protocol, one behind the other. Each of them
  /// is UTF-8.
  text: Vec<u8, A>,
  /// Where the path begins in `text`.
  path: usize,
  /// Where the protocol begins in `text`, if there is one.
  protocol: Option<usize>,
  fields: Fields<A>,
}

impl RequestHead {
  /// The head of a request to `uri`, without fields.
  pub(crate) fn new(method: Method, uri: &str) -> Result<Self, InvalidRequest> {
    if method == Method::CONNECT {
      return Err(InvalidRequest::new(InvalidRequestKind::Connect, 0));
    }
    let (scheme, endpoint) = endpoint(uri)?;
    let authority = endpoint.host_header(DefaultPort::Keep);
    let path_and_query = endpoint.path_and_query();
    let slash = if path_and_query.starts_with('/') {
      ""
    } else {
      "/"
    };

    let mut head = Self::blank_in(Version::Http11, Global);
    head.method = method;
    head.scheme = scheme;
    let parts = [authority, slash, path_and_query];
    let room = head
      .text
      .try_reserve_exact(parts.iter().map(|part| part.len()).sum());
    room.map_err(|_| NoMemory)?;
    for part in parts {
      head.text.extend_from_slice(part.as_bytes());
    }
    head.path = authority.len();
    Ok(head)
  }
}

impl<A: Allocator + Clone> RequestHead<A> {
  /// A head that nobody has written to yet.
  fn blank_in(version: Version, alloc: A) -> Self {
    Self {
      method: Method::GET,
      version,
      scheme: Scheme::Https,
      text: Vec::new_in(alloc.clone()),
      path: 0,
      protocol: None,
      fields: Fields::new_in(alloc),
    }
  }
}

impl<A: Allocator> RequestHead<A> {
  /// The method.
  pub const fn method(&self) -> &Method {
    &self.method
  }

  /// The version in which the request came. For a request that is still to be sent it says
  /// HTTP/1.1, and means nothing: the connection decides.
  pub const fn version(&self) -> Version {
    self.version
  }

  /// The scheme. HTTP/1.1 does not send it, so on a server it says whether the connection uses TLS.
  pub const fn scheme(&self) -> Scheme {
    self.scheme
  }

  /// The host as the URI has it, with a port if one was written. It is empty for a request that
  /// named none, which only HTTP/1.0 allows.
  pub fn authority(&self) -> &str {
    self.part(0..self.path)
  }

  /// Where the request goes. `None` without an authority, or with one that no client could
  /// connect to.
  ///
  /// Each call copies the host, and takes a block of the global heap for one of more than 23 bytes,
  /// whatever `A` is.
  pub fn origin(&self) -> Option<Origin> {
    Origin::from_authority(self.scheme, self.authority())
  }

  /// The path, without the query. It is `*` for an OPTIONS request that means the whole server,
  /// and empty for a CONNECT that asks for a tunnel.
  pub fn path(&self) -> &str {
    let target = self.path_and_query();
    target.split_once('?').map_or(target, |(path, _)| path)
  }

  /// What stands behind the first `?`. An empty query is not the same as none.
  pub fn query(&self) -> Option<&str> {
    let target = self.path_and_query();
    target.split_once('?').map(|(_, query)| query)
  }

  /// The path, and `?` and the query if there is one: what goes out as the target.
  pub fn path_and_query(&self) -> &str {
    self.part(self.path..self.path_end())
  }

  /// The protocol that this request wants to go over to: what an `upgrade` asks for over HTTP/1.1,
  /// and an extended CONNECT over HTTP/2 and HTTP/3.
  pub fn protocol(&self) -> Option<&str> {
    let begin = self.protocol?;
    Some(self.part(begin..self.text.len()))
  }

  /// The fields.
  pub const fn fields(&self) -> &Fields<A> {
    &self.fields
  }

  /// The fields, to change them. Nothing is refused here that
  /// [`Request::with_field`](crate::Request::with_field) would refuse as reserved: the driver looks
  /// for such a line when it sends the request, and refuses then.
  pub const fn fields_mut(&mut self) -> &mut Fields<A> {
    &mut self.fields
  }

  /// A part of the text. It is UTF-8, because only whole `str`s are written there.
  fn part(&self, range: Range<usize>) -> &str {
    let bytes = self.text.get(range).unwrap_or_default();
    str::from_utf8(bytes).unwrap_or_default()
  }

  fn path_end(&self) -> usize {
    self.protocol.unwrap_or(self.text.len())
  }

  #[cfg(feature = "http")]
  pub(crate) const fn set_version(&mut self, version: Version) {
    self.version = version;
  }

  // Each of the three puts a part into its place, whatever stands there and behind it already.

  fn set_authority(&mut self, authority: &str) -> Result<(), NoMemory> {
    splice(&mut self.text, 0..self.path, authority.as_bytes())?;
    let old = mem::replace(&mut self.path, authority.len());
    self.protocol = self
      .protocol
      .map(|begin| begin.saturating_sub(old).saturating_add(authority.len()));
    Ok(())
  }

  fn set_path(&mut self, path: &str) -> Result<(), NoMemory> {
    let old = self.path..self.path_end();
    let end = old.start.saturating_add(path.len());
    splice(&mut self.text, old, path.as_bytes())?;
    self.protocol = self.protocol.map(|_| end);
    Ok(())
  }

  pub(crate) fn set_protocol(&mut self, protocol: &str) -> Result<(), NoMemory> {
    let old = self.path_end()..self.text.len();
    let begin = old.start;
    splice(&mut self.text, old, protocol.as_bytes())?;
    self.protocol = Some(begin);
    Ok(())
  }
}

impl<A: Allocator> fmt::Debug for RequestHead<A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RequestHead")
      .field("method", &self.method)
      .field("version", &self.version)
      .field("scheme", &self.scheme)
      .field("authority_len", &self.path)
      .field("path_len", &self.path().len())
      .field("query_len", &self.query().map(str::len))
      .field("has_protocol", &self.protocol.is_some())
      .field("fields", &self.fields)
      .finish()
  }
}

/// The head of an answer: everything but its body.
///
/// The memory for its fields comes from `A`. `Debug` prints the status, the version and counts.
#[derive(Clone)]
pub struct ResponseHead<A: Allocator = Global> {
  status: StatusCode,
  version: Version,
  fields: Fields<A>,
}

impl ResponseHead {
  /// The head of an answer with this status, without fields.
  pub const fn new(status: StatusCode) -> Self {
    Self {
      status,
      version: Version::Http11,
      fields: Fields::new(),
    }
  }
}

impl<A: Allocator + Clone> ResponseHead<A> {
  /// [`new`](ResponseHead::new), and the memory for the fields will come from `alloc`.
  pub fn new_in(status: StatusCode, alloc: A) -> Self {
    Self {
      status,
      version: Version::Http11,
      fields: Fields::new_in(alloc),
    }
  }
}

impl<A: Allocator> ResponseHead<A> {
  /// The status.
  pub const fn status(&self) -> StatusCode {
    self.status
  }

  /// The version in which the answer came. For an answer that is still to be sent it says
  /// HTTP/1.1, and means nothing: the connection decides.
  pub const fn version(&self) -> Version {
    self.version
  }

  /// The fields.
  pub const fn fields(&self) -> &Fields<A> {
    &self.fields
  }

  /// The fields, to change them.
  pub const fn fields_mut(&mut self) -> &mut Fields<A> {
    &mut self.fields
  }

  #[cfg(feature = "http")]
  pub(crate) const fn set_version(&mut self, version: Version) {
    self.version = version;
  }
}

impl<A: Allocator> fmt::Debug for ResponseHead<A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResponseHead")
      .field("status", &self.status)
      .field("version", &self.version)
      .field("fields", &self.fields)
      .finish()
  }
}

/// The longest method that a builder takes. The name of a longer one would not lie in the head
/// itself, but take memory from the global heap, on the word of a peer.
const LONGEST_METHOD: usize = 23;

/// What a builder asks for when the first part of a target comes. Most targets fit into it,
/// whichever of the parts comes first.
const USUAL_TARGET: usize = 256;

/// Builds heads out of parts that a protocol core has checked, so that nobody checks them twice.
/// For drivers of every version.
///
/// The parts come one by one and in any order, as HPACK and QPACK give them. The builder trusts
/// its caller that a name is a token and a value a field value, and it lowers the names. What it
/// checks is whether the parts make a head: see [`request`](Self::request) and
/// [`response`](Self::response).
///
/// **It can lend a head or give it away.** What it lends stays in its own memory, and after
/// [`clear`](Self::clear) the next head of that size needs no allocation. What it gives away takes
/// its memory along, and the next head asks once for the room that
/// [`with_capacity`](Self::with_capacity) has named.
///
/// **All memory comes from `A`:** the global heap, or what [`new_in`](Self::new_in) was given. If
/// there is none for a part, the builder has a fault from then on, and does not lend a head that
/// lacks the part: the error is [`InvalidRequestKind::NoMemory`].
///
/// HTTP/2 and HTTP/3 may split a `cookie` field into several lines, and the application has to get
/// one (RFC 9113 §8.2.3, RFC 9114 §4.2.1). For these versions the builder joins them, in the place
/// of the first, when it lends the head or gives it away. That needs no memory.
pub struct HeadBuilder<A: Allocator = Global> {
  /// The head of a request, as far as it has come.
  request: RequestHead<A>,
  /// The head of an answer, as far as it has come.
  response: ResponseHead<A>,
  /// Which of the two has the fields at the moment. They move as a whole, with their memory.
  in_response: bool,
  has_method: bool,
  has_scheme: bool,
  has_status: bool,
  /// How many bytes and how many lines the fields get room for before the first line comes.
  room: (usize, usize),
  /// How many bytes the request target (authority, path, and protocol) gets room for before the
  /// first part comes.
  target_room: usize,
  /// How many lines of `cookie` are to become one.
  cookies: usize,
  /// The first part that could not be taken. It stays until `clear`.
  fault: Option<InvalidRequest>,
}

impl HeadBuilder {
  /// A builder for messages of this version, on the global heap.
  pub fn new(version: Version) -> Self {
    Self::new_in(version, Global)
  }
}

impl<A: Allocator + Clone> HeadBuilder<A> {
  /// A builder for messages of this version, without any memory yet. It will come from `alloc`.
  pub fn new_in(version: Version, alloc: A) -> Self {
    Self {
      request: RequestHead::blank_in(version, alloc.clone()),
      response: Self::blank_response(version, alloc),
      in_response: false,
      has_method: false,
      has_scheme: false,
      has_status: false,
      room: (0, 0),
      target_room: USUAL_TARGET,
      cookies: 0,
      fault: None,
    }
  }

  fn blank_response(version: Version, alloc: A) -> ResponseHead<A> {
    ResponseHead {
      version,
      ..ResponseHead::new_in(StatusCode::OK, alloc)
    }
  }

  /// Gives the head of a request away. Then the builder is empty.
  ///
  /// # Errors
  ///
  /// As [`request`](Self::request), and the builder is as it was.
  pub fn take_request(&mut self) -> Result<RequestHead<A>, InvalidRequest> {
    let alloc = self.request()?.fields.allocator().clone();
    let blank = RequestHead::blank_in(self.request.version, alloc);
    let head = mem::replace(&mut self.request, blank);
    self.clear();
    Ok(head)
  }

  /// Gives the head of an answer away. Then the builder is empty.
  ///
  /// # Errors
  ///
  /// As [`response`](Self::response), and the builder is as it was.
  pub fn take_response(&mut self) -> Result<ResponseHead<A>, InvalidRequest> {
    let alloc = self.response()?.fields.allocator().clone();
    let blank = Self::blank_response(self.response.version, alloc);
    let head = mem::replace(&mut self.response, blank);
    self.clear();
    Ok(head)
  }

  /// Gives the fields alone away, for trailers. Then the builder is empty.
  ///
  /// # Errors
  ///
  /// As [`fields`](Self::fields), and the builder is as it was.
  pub fn take_fields(&mut self) -> Result<Fields<A>, InvalidRequest> {
    let blank = Fields::new_in(self.fields()?.allocator().clone());
    let fields = mem::replace(self.fields_in_place(), blank);
    self.clear();
    Ok(fields)
  }
}

impl<A: Allocator> HeadBuilder<A> {
  /// Makes room for `fields` lines whose names and values have `bytes` bytes together. When a head
  /// has been given away, the next one gets as much with its first line.
  ///
  /// If the allocator does not have that much, there is less room or none, and the head that needs
  /// it will say so.
  #[must_use]
  pub fn with_capacity(mut self, bytes: usize, fields: usize) -> Self {
    self.room = (bytes, fields);
    self.fields_in_place().make_room(bytes, fields);
    self
  }

  /// Sets the room that the next head's fields ask for when the builder has none left, without
  /// allocating now.
  pub const fn set_capacity(&mut self, bytes: usize, fields: usize) {
    self.room = (bytes, fields);
  }

  /// Sets the room that the next request's target asks for when the builder has none left,
  /// without allocating now.
  pub const fn set_target_capacity(&mut self, bytes: usize) {
    self.target_room = bytes;
  }

  /// The method. One of more than 23 bytes is refused, which no registered method has: RFC 9112 §3
  /// has a server answer 501 to a method that is longer than any that it knows.
  pub fn method(&mut self, value: &[u8]) {
    if value.len() > LONGEST_METHOD {
      let error = InvalidRequest::new(InvalidRequestKind::Method, LONGEST_METHOD);
      return self.note(Err(error));
    }
    let method = Method::from_wire(value).map(|method| {
      self.request.method = method;
      self.has_method = true;
    });
    self.note(method);
  }

  /// The scheme, `http` or `https`. Where the version does not send one, it is up to the driver to
  /// say what its connection uses: over HTTP/1.1, and for a CONNECT over HTTP/2 and HTTP/3.
  pub fn scheme(&mut self, value: &[u8]) {
    self.request.scheme = if value.eq_ignore_ascii_case(b"http") {
      Scheme::Http
    } else if value.eq_ignore_ascii_case(b"https") {
      Scheme::Https
    } else {
      let error = InvalidRequest::new(InvalidRequestKind::Scheme, 0);
      return self.note(Err(error));
    };
    self.has_scheme = true;
  }

  /// The authority: the host, with a port if there is one.
  pub fn authority(&mut self, value: &[u8]) {
    self.write(
      value,
      InvalidRequestKind::Authority,
      RequestHead::set_authority,
    );
  }

  /// The path, with the query behind it.
  pub fn path(&mut self, value: &[u8]) {
    self.write(value, InvalidRequestKind::Path, RequestHead::set_path);
  }

  /// The protocol that an `upgrade` or an extended CONNECT asks for.
  pub fn protocol(&mut self, value: &[u8]) {
    let kind = InvalidRequestKind::Field(InvalidFieldKind::Value);
    self.write(value, kind, RequestHead::set_protocol);
  }

  /// The status of an answer, three digits.
  pub fn status(&mut self, value: &[u8]) {
    let status = str::from_utf8(value)
      .ok()
      .filter(|digits| digits.len() == 3)
      .and_then(|digits| StatusCode::new(digits.parse().ok()?));
    if let Some(status) = status {
      self.response.status = status;
      self.has_status = true;
    } else {
      self.note(Err(INCOMPLETE));
    }
  }

  /// One more line. `sensitive` marks this line and no other: a peer says it of each line that it
  /// sends (RFC 7541 §6.2.3), and it costs no memory. [`Fields::mark_sensitive`] marks a name.
  ///
  /// The caller vouches that `name` is a token and `value` a field value without spaces around it.
  pub fn field(&mut self, name: &[u8], value: &[u8], sensitive: bool) {
    if self.request.version >= Version::H2 && name.eq_ignore_ascii_case(COOKIE) {
      self.cookies = self.cookies.saturating_add(1);
    }
    let (bytes, lines) = self.room;
    let fields = self.fields_in_place();
    if fields.has_no_memory() {
      fields.make_room(bytes, lines);
    }
    let pushed = fields.push(name, value, sensitive);
    self.note(pushed.map_err(InvalidRequest::field));
  }

  /// Lends the head of a request.
  ///
  /// # Errors
  ///
  /// The first part that could not be taken, if there was one. Otherwise:
  ///
  /// - [`InvalidRequestKind::Incomplete`] without a method, a scheme or a path. A CONNECT without
  ///   [`protocol`](Self::protocol) needs an authority in the place of the path.
  /// - [`InvalidRequestKind::Path`] if the path does not begin with a slash. OPTIONS may have `*`,
  ///   and a CONNECT without a protocol has none.
  pub fn request(&mut self) -> Result<&RequestHead<A>, InvalidRequest> {
    self.finish()?;
    self.check_request()?;
    if mem::take(&mut self.in_response) {
      mem::swap(&mut self.request.fields, &mut self.response.fields);
    }
    Ok(&self.request)
  }

  /// Lends the head of an answer.
  ///
  /// # Errors
  ///
  /// The first part that could not be taken, if there was one, and
  /// [`InvalidRequestKind::Incomplete`] without a status.
  pub fn response(&mut self) -> Result<&ResponseHead<A>, InvalidRequest> {
    self.finish()?;
    if !self.has_status {
      return Err(INCOMPLETE);
    }
    if !mem::replace(&mut self.in_response, true) {
      mem::swap(&mut self.request.fields, &mut self.response.fields);
    }
    Ok(&self.response)
  }

  /// Lends the fields alone, for trailers.
  ///
  /// # Errors
  ///
  /// The first part that could not be taken, if there was one.
  pub fn fields(&mut self) -> Result<&Fields<A>, InvalidRequest> {
    self.finish()?;
    Ok(self.fields_in_place())
  }

  /// Forgets everything but the version, and keeps the memory.
  pub fn clear(&mut self) {
    self.request.text.clear();
    self.request.path = 0;
    self.request.protocol = None;
    self.fields_in_place().clear();
    self.has_method = false;
    self.has_scheme = false;
    self.has_status = false;
    self.cookies = 0;
    self.fault = None;
  }

  /// The fields, in whichever head they are.
  const fn fields_in_place(&mut self) -> &mut Fields<A> {
    if self.in_response {
      &mut self.response.fields
    } else {
      &mut self.request.fields
    }
  }

  /// Writes a part of the target with `set`, if it is text. `kind` is the error if it is none.
  fn write(
    &mut self,
    value: &[u8],
    kind: InvalidRequestKind,
    set: fn(&mut RequestHead<A>, &str) -> Result<(), NoMemory>,
  ) {
    if self.request.text.capacity() == 0 && self.target_room > 0 {
      // Without memory for so much the part itself may still fit.
      let _ = self.request.text.try_reserve_exact(self.target_room);
    }
    let written = match str::from_utf8(value) {
      Ok(part) => set(&mut self.request, part).map_err(InvalidRequest::from),
      Err(error) => Err(InvalidRequest::new(kind, error.valid_up_to())),
    };
    self.note(written);
  }

  /// Keeps the first error.
  fn note(&mut self, result: Result<(), InvalidRequest>) {
    self.fault = self.fault.or(result.err());
  }

  /// What every head needs before it leaves: one line of cookies, and no fault.
  fn finish(&mut self) -> Result<(), InvalidRequest> {
    if self.cookies > 1 {
      let joined = self.fields_in_place().join_cookies();
      self.note(joined.map_err(InvalidRequest::field));
      self.cookies = 1;
    }
    self.fault.map_or(Ok(()), Err)
  }

  /// Whether the parts of a request fit together.
  fn check_request(&self) -> Result<(), InvalidRequest> {
    let head = &self.request;
    let path = head.path_and_query();
    if !(self.has_method && self.has_scheme) {
      return Err(INCOMPLETE);
    }
    let is_tunnel = head.method == Method::CONNECT && head.protocol.is_none();
    let fits = if is_tunnel {
      path.is_empty()
    } else {
      path.starts_with('/') || (path == "*" && head.method == Method::OPTIONS)
    };
    // What a tunnel has in the place of a path is the authority, which the text begins with.
    match (fits, is_tunnel, path.is_empty()) {
      (true, true, _) if head.path == 0 => Err(INCOMPLETE),
      (true, ..) => Ok(()),
      (false, false, true) => Err(INCOMPLETE),
      (false, ..) => Err(InvalidRequest::new(InvalidRequestKind::Path, 0)),
    }
  }
}

const INCOMPLETE: InvalidRequest = InvalidRequest::new(InvalidRequestKind::Incomplete, 0);

impl<A: Allocator> fmt::Debug for HeadBuilder<A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let fields = if self.in_response {
      &self.response.fields
    } else {
      &self.request.fields
    };
    f.debug_struct("HeadBuilder")
      .field("version", &self.request.version)
      .field("has_method", &self.has_method)
      .field("has_scheme", &self.has_scheme)
      .field("has_status", &self.has_status)
      .field("target_len", &self.request.text.len())
      .field("fields", fields)
      .field("fault", &self.fault)
      .finish()
  }
}

#[cfg(test)]
mod tests;
