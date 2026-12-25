//! To the types of the crates `http` and `http-body`, and back.

use crate::{
  Body, BodyLength, BodySource, Bytes, ConnectInfo, Error, ErrorKind, Fields, InvalidField,
  InvalidRequest, Limit, Method, Request, RequestOptions, Response, ResponseHead, RetryClass,
  StatusCode, Version, body::adopt,
};
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_semantics::grammar::trim_ows;
use std::{
  error::Error as StdError,
  pin::Pin,
  sync::Arc,
  task::{Context, Poll, ready},
};

impl From<Method> for http::Method {
  fn from(method: Method) -> Self {
    // Every token is a method on both sides, so there is no error.
    Self::from_bytes(method.as_str().as_bytes()).unwrap_or_default()
  }
}

impl From<http::Method> for Method {
  fn from(method: http::Method) -> Self {
    // As above.
    Self::from_wire(method.as_str().as_bytes()).unwrap_or(Self::GET)
  }
}

impl From<StatusCode> for http::StatusCode {
  fn from(status: StatusCode) -> Self {
    // Both sides have 100 to 999, so there is no error.
    Self::from_u16(status.code()).unwrap_or_default()
  }
}

impl From<http::StatusCode> for StatusCode {
  fn from(status: http::StatusCode) -> Self {
    // As above.
    Self::new(status.as_u16()).unwrap_or(Self::OK)
  }
}

impl From<Version> for http::Version {
  fn from(version: Version) -> Self {
    match version {
      Version::Http10 => Self::HTTP_10,
      Version::Http11 => Self::HTTP_11,
      Version::H2 => Self::HTTP_2,
      Version::H3 => Self::HTTP_3,
    }
  }
}

impl From<http::Version> for Version {
  /// HTTP/0.9 becomes 1.0, which is the oldest that there is here.
  fn from(version: http::Version) -> Self {
    if version >= http::Version::HTTP_3 {
      Self::H3
    } else if version >= http::Version::HTTP_2 {
      Self::H2
    } else if version >= http::Version::HTTP_11 {
      Self::Http11
    } else {
      Self::Http10
    }
  }
}

/// The lines, with their sensitive marks. A `HeaderMap` has the lines of one name together, and room
/// for 24,576 names. More are an error.
impl TryFrom<&Fields> for HeaderMap {
  type Error = http::Error;

  fn try_from(fields: &Fields) -> Result<Self, http::Error> {
    // It is a hint: lines of one name share a place, so there may be more of them than the map has.
    let mut map = Self::try_with_capacity(fields.len()).unwrap_or_default();
    for line in fields.iter() {
      let name = HeaderName::from_lowercase(line.name().as_bytes())?;
      let mut value = HeaderValue::from_bytes(line.value())?;
      value.set_sensitive(line.is_sensitive());
      map.try_append(name, value)?;
    }
    Ok(map)
  }
}

/// The lines, each with the sensitive mark of its value. **A line whose value has 4 GiB or more is
/// left out,** because [`Fields`] cannot hold it and a `From` cannot refuse it.
///
/// Spaces and tabs around a value are no part of it (RFC 9110 §5.5), and are not taken over.
impl From<&HeaderMap> for Fields {
  fn from(map: &HeaderMap) -> Self {
    take_over(map).0
  }
}

/// The lines of a map, without those that [`Fields`] cannot hold. The error is that of the first of
/// them.
fn take_over(map: &HeaderMap) -> (Fields, Result<(), InvalidField>) {
  let bytes = map.iter().fold(0usize, |bytes, (name, value)| {
    let line = name.as_str().len().saturating_add(value.len());
    bytes.saturating_add(line)
  });
  let mut fields = Fields::with_room(bytes, map.len());
  let mut all = Ok(());
  for (name, value) in map {
    let (name, trimmed) = (name.as_str().as_bytes(), trim_ows(value.as_bytes()));
    all = all.and(fields.push(name, trimmed, value.is_sensitive()));
  }
  (fields, all)
}

/// A request to be sent, or one that came in with an absolute URI.
///
/// The version and the fields come along, `content-length` and the other reserved ones too, as with
/// [`RequestHead::fields_mut`](crate::RequestHead::fields_mut). So do [`RequestOptions`] that stand
/// in the extensions. The other extensions do not.
///
/// It is an error if [`Fields`] cannot hold a line, because its value has 4 GiB or more.
impl<B> TryFrom<http::Request<B>> for Request<B> {
  type Error = InvalidRequest;

  fn try_from(request: http::Request<B>) -> Result<Self, InvalidRequest> {
    let (mut parts, body) = request.into_parts();
    let request = Request::new(parts.method.into(), &parts.uri.to_string())?;
    let (fields, all) = take_over(&parts.headers);
    all.map_err(InvalidRequest::field)?;
    let (mut head, _, options) = request.into_parts();
    head.set_version(parts.version.into());
    *head.fields_mut() = fields;
    let named = parts.extensions.remove::<RequestOptions>();
    Ok(Self::from_parts(head, body, named.unwrap_or(options)))
  }
}

/// The URI is absolute, unless the request has no authority or is a CONNECT for a tunnel. The
/// [`RequestOptions`] go into the extensions. What [`with_upgrade`](Request::with_upgrade) has named
/// has no place on the other side, and does not come along.
///
/// It is an error if the other side cannot hold the target or the fields.
impl<B> TryFrom<Request<B>> for http::Request<B> {
  type Error = http::Error;

  fn try_from(request: Request<B>) -> Result<Self, http::Error> {
    let (head, body, options) = request.into_parts();
    let (authority, target) = (head.authority(), head.path_and_query());
    let mut uri = Uri::builder();
    if !authority.is_empty() {
      uri = uri.authority(authority);
    }
    if !target.is_empty() {
      uri = uri.path_and_query(target);
    }
    if !authority.is_empty() && !target.is_empty() {
      uri = uri.scheme(head.scheme().as_str());
    }
    let (uri, headers) = (uri.build()?, HeaderMap::try_from(head.fields())?);

    let mut request = Self::new(body);
    *request.uri_mut() = uri;
    *request.version_mut() = head.version().into();
    *request.headers_mut() = headers;
    *request.method_mut() = head.method().clone().into();
    request.extensions_mut().insert(options);
    Ok(request)
  }
}

/// An `Arc<ConnectInfo>` in the extensions becomes [`Response::info`]. The other extensions do not
/// come along, and **neither does a line whose value has 4 GiB or more,** as with
/// `Fields::from(&HeaderMap)`.
impl<B> From<http::Response<B>> for Response<B> {
  fn from(response: http::Response<B>) -> Self {
    let (mut parts, body) = response.into_parts();
    let mut head = ResponseHead::new(parts.status.into());
    head.set_version(parts.version.into());
    *head.fields_mut() = Fields::from(&parts.headers);
    let info = parts.extensions.remove::<Arc<ConnectInfo>>();
    Self::from_parts(head, body, info)
  }
}

/// [`Response::info`] goes into the extensions, as an `Arc<ConnectInfo>`, and
/// [`Response::redirected_to`] is lost. It is an error if the other side cannot hold the fields.
impl<B> TryFrom<Response<B>> for http::Response<B> {
  type Error = http::Error;

  fn try_from(response: Response<B>) -> Result<Self, http::Error> {
    let (head, body, info) = response.into_parts();
    let headers = HeaderMap::try_from(head.fields())?;
    let mut response = Self::new(body);
    *response.status_mut() = head.status().into();
    *response.version_mut() = head.version().into();
    *response.headers_mut() = headers;
    if let Some(info) = info {
      response.extensions_mut().insert(info);
    }
    Ok(response)
  }
}

/// The chunks are those of the crate `bytes`, because most bodies have them. Nothing is copied.
impl HttpBody for Body {
  type Data = bytes::Bytes;
  type Error = Error;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<bytes::Bytes>, Error>>> {
    let this = self.get_mut();
    Poll::Ready(match ready!(this.poll_data(cx)) {
      Some(data) => Some(data.map(|data| Frame::data(bytes::Bytes::from(data)))),
      None => this.trailers().map(|trailers| {
        HeaderMap::try_from(&trailers)
          .map(Frame::trailers)
          .map_err(|error| this.fail(too_large(error)))
      }),
    })
  }

  /// Not before the trailers were taken too.
  fn is_end_stream(&self) -> bool {
    self.is_over()
  }

  fn size_hint(&self) -> SizeHint {
    match self.length() {
      BodyLength::Exact(length) => SizeHint::with_exact(length),
      BodyLength::Unknown => SizeHint::new(),
    }
  }
}

impl Body {
  /// A body of the crate `http-body`.
  ///
  /// Its error becomes the [`source`](StdError::source) of one of the kind
  /// [`ErrorKind::BodySource`], unless it is an [`Error`] itself. Trailers that [`Fields`] cannot
  /// hold are an error of the kind [`Refused(Limit::Head)`](ErrorKind::Refused).
  pub fn from_http(
    body: impl HttpBody<Data = bytes::Bytes, Error: Into<Box<dyn StdError + Send + Sync>>>
    + Send
    + 'static,
  ) -> Self {
    Self::from_source(Box::new(FromHttp {
      body: Box::pin(body),
      trailers: None,
    }))
  }
}

struct FromHttp<B> {
  body: Pin<Box<B>>,
  trailers: Option<Fields>,
}

impl<B> BodySource for FromHttp<B>
where
  B: HttpBody<Data = bytes::Bytes, Error: Into<Box<dyn StdError + Send + Sync>>> + Send,
{
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    loop {
      let frame = match ready!(self.body.as_mut().poll_frame(cx)) {
        Some(Ok(frame)) => frame,
        Some(Err(error)) => return Poll::Ready(Some(Err(from_outside(error.into())))),
        None => return Poll::Ready(None),
      };
      match frame.into_data() {
        Ok(data) => return Poll::Ready(Some(Ok(adopt(data)))),
        // The end is still to come behind them. A frame of a kind that nobody knows yet is skipped.
        Err(frame) => {
          if let Ok(trailers) = frame.into_trailers() {
            let (fields, all) = take_over(&trailers);
            if let Err(error) = all {
              return Poll::Ready(Some(Err(too_large(error))));
            }
            self.trailers = Some(fields);
          }
        }
      }
    }
  }

  fn length(&self) -> BodyLength {
    let exact = self.body.size_hint().exact();
    exact.map_or(BodyLength::Unknown, BodyLength::Exact)
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }
}

/// Trailers that the other side cannot hold.
fn too_large(error: impl StdError + Send + Sync + 'static) -> Error {
  Error::new(ErrorKind::Refused(Limit::Head), RetryClass::Unknown).with_source(error)
}

/// The error of a body from outside. One of ours that has only gone through comes out as it was.
fn from_outside(error: Box<dyn StdError + Send + Sync>) -> Error {
  match error.downcast::<Error>() {
    Ok(error) => *error,
    Err(error) => {
      Error::new(ErrorKind::BodySource, RetryClass::Unknown).with_shared_source(error.into())
    }
  }
}

#[cfg(test)]
mod tests;
