//! WebSocket over HTTP/3 (RFC 9220) client and server helpers behind the `websocket` feature.

use crate::{
  ClientConnection, Responder, Switch, Tunnel, UpgradeError, driver::server::SuggestedStatus,
  engine::Code,
};
use agnostic_lite::RuntimeLite;
use fulmar_proto::{
  Body, Error, ErrorKind, HeadBuilder, Request, RequestHead, RequestOptions, Response,
  ResponseHead, RetryClass, SendError, StatusCode, Version,
};
use fulmar_reactor::{AcceptOptions, ClientOptions, ClientRole, ServerRole, WebSocket};
use websocket_proto::{
  Negotiated,
  handshake::{
    ExtraHeaders,
    connect::{
      ConnectRequest, ConnectRequestError, ConnectResponseError, Scheme as WsScheme,
      validate_connect_extras, validate_connect_request, validate_connect_response,
    },
  },
};

/// Returns `true` when `name` begins with `sec-websocket-` (ASCII case-insensitive).
fn is_sec_websocket_name(name: &str) -> bool {
  name
    .as_bytes()
    .get(..14)
    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"sec-websocket-"))
}

/// Validates a server extended-CONNECT request head and prepares the `200 OK` response head and
/// [`Negotiated`] state without borrowing `Responder` across the return.
fn prepare_websocket_accept(
  head: Option<&RequestHead>,
  options: &AcceptOptions,
) -> Result<(Response<()>, Negotiated), (SuggestedStatus, Error)> {
  let Some(head) = head else {
    return Err((
      SuggestedStatus::BadRequest,
      Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown),
    ));
  };
  let Some(protocol) = head.protocol() else {
    return Err((
      SuggestedStatus::BadRequest,
      Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown),
    ));
  };

  let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(head.fields().len().saturating_add(5));
  pairs.push((":method", head.method().as_str()));
  pairs.push((":protocol", protocol));
  pairs.push((":scheme", head.scheme().as_str()));
  pairs.push((":authority", head.authority()));
  pairs.push((":path", head.path_and_query()));
  for field in head.fields().iter() {
    let name = field.name();
    match std::str::from_utf8(field.value()) {
      Ok(val) => pairs.push((name, val)),
      Err(_) if is_sec_websocket_name(name) || name.eq_ignore_ascii_case("origin") => {
        return Err((
          SuggestedStatus::BadRequest,
          Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown),
        ));
      }
      Err(_) => {}
    }
  }

  let view = validate_connect_request(&pairs).map_err(|err| {
    let suggested = match err {
      ConnectRequestError::NotWebSocket => SuggestedStatus::NotImplemented,
      ConnectRequestError::UnsupportedVersion | ConnectRequestError::MissingVersion => {
        SuggestedStatus::BadVersion
      }
      _ => SuggestedStatus::BadRequest,
    };
    (
      suggested,
      Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(err),
    )
  })?;

  let extras: Vec<(&str, &str)> = options.extra_headers().collect();
  validate_connect_extras(ExtraHeaders::from(extras.as_slice())).map_err(|err| {
    (
      SuggestedStatus::BadRequest,
      Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(err),
    )
  })?;

  let accept = options.answer_to_connect(&view);
  let (accept_headers, negotiated) = accept.headers_for(&view).map_err(|err| {
    (
      SuggestedStatus::BadRequest,
      Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(err),
    )
  })?;

  let mut resp = Response::new(StatusCode::OK);
  for (name, value) in accept_headers.iter() {
    resp
      .head_mut()
      .fields_mut()
      .append(name, value)
      .map_err(|err| {
        (
          SuggestedStatus::BadRequest,
          Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(err),
        )
      })?;
  }
  for (name, value) in &extras {
    let lower = name.to_ascii_lowercase();
    resp
      .head_mut()
      .fields_mut()
      .append(&lower, *value)
      .map_err(|err| {
        (
          SuggestedStatus::BadRequest,
          Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(err),
        )
      })?;
  }

  Ok((resp.map_body(|_| ()), negotiated))
}

/// Validates response fields on an accepted WebSocket Extended `CONNECT` stream without keeping
/// a borrow on `resp_head` across error construction.
fn validate_ws_response(
  resp_head: &ResponseHead,
  connect_req: &ConnectRequest<'_>,
) -> Result<Negotiated, Option<ConnectResponseError>> {
  let mut resp_pairs: Vec<(&str, &str)> = Vec::with_capacity(resp_head.fields().len());
  for field in resp_head.fields().iter() {
    let name = field.name();
    match std::str::from_utf8(field.value()) {
      Ok(val) => resp_pairs.push((name, val)),
      Err(_) if is_sec_websocket_name(name) => return Err(None),
      Err(_) => {}
    }
  }
  validate_connect_response(&resp_pairs, connect_req).map_err(Some)
}

impl ClientConnection {
  /// Opens a WebSocket stream over this HTTP/3 connection using RFC 9220 Extended `CONNECT`.
  ///
  /// Accepts `wss:` URIs alone (`https` scheme); `ws:` and other schemes are refused with
  /// [`ErrorKind::InvalidMessage`]. Any final response that is not `2xx`, or whose WebSocket
  /// response headers do not validate against the offer, fails with [`ErrorKind::Protocol`]
  /// carrying the response head in [`Error::head`] (and resets any opened tunnel with
  /// [`Code::REQUEST_CANCELLED`]). Callers that want to read a non-`2xx` refusal body use
  /// [`open_tunnel`](Self::open_tunnel).
  ///
  /// # Errors
  ///
  /// Returns [`SendError`] with [`ErrorKind::InvalidMessage`] if `uri` or `options` cannot be
  /// sent, or if the server does not advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL`; with
  /// [`ErrorKind::Protocol`] if the server refuses or returns an invalid WebSocket handshake
  /// response; or with the underlying HTTP/3 connection or stream error.
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub async fn connect_websocket<R: RuntimeLite>(
    &self,
    uri: &str,
    options: ClientOptions,
  ) -> Result<(WebSocket<R, ClientRole, Tunnel>, ResponseHead), SendError> {
    let endpoint = uri_proto::Endpoint::parse(uri).map_err(|err| {
      SendError::new(
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(err),
        None,
      )
    })?;
    if endpoint.scheme() != uri_proto::Scheme::Wss {
      return Err(SendError::new(
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed),
        None,
      ));
    }
    let authority = endpoint.host_header(uri_proto::DefaultPort::Keep);
    let target = endpoint.request_target().to_cow();

    let extras: Vec<(&str, &str)> = options.extra_headers().collect();
    validate_connect_extras(ExtraHeaders::from(extras.as_slice())).map_err(|err| {
      SendError::new(
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(err),
        None,
      )
    })?;

    let subprotocols: Vec<&str> = options.subprotocols().collect();
    let connect_req =
      ConnectRequest::new(WsScheme::Https, authority, &target).with_subprotocols(&subprotocols);
    #[cfg(feature = "deflate")]
    let connect_req = match options.deflate() {
      Some(offer) => connect_req.with_deflate(offer),
      None => connect_req,
    };

    let req_headers = connect_req.headers().map_err(|err| {
      SendError::new(
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(err),
        None,
      )
    })?;

    let mut builder = HeadBuilder::new(Version::H3);
    builder.method(b"CONNECT");
    builder.scheme(b"https");
    builder.authority(authority.as_bytes());
    builder.path(target.as_bytes());
    builder.protocol(b"websocket");
    for (name, value) in req_headers.iter() {
      if !name.starts_with(':') {
        builder.field(name.as_bytes(), value.as_bytes(), false);
      }
    }
    let mut head = builder.take_request().map_err(|err| {
      SendError::new(
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(err),
        None,
      )
    })?;
    for (name, value) in &extras {
      let lower = name.to_ascii_lowercase();
      head.fields_mut().append(&lower, *value).map_err(|err| {
        SendError::new(
          Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(err),
          None,
        )
      })?;
    }

    let request = Request::from_parts(head, Body::empty(), RequestOptions::default());
    match self.open_tunnel(request).await? {
      Switch::Refused(response) => {
        let (resp_head, body, _info) = response.into_parts();
        drop(body);
        Err(SendError::new(
          Error::new(ErrorKind::Protocol, RetryClass::Unknown).with_head(resp_head),
          None,
        ))
      }
      Switch::Switched(resp_head, tunnel) => match validate_ws_response(&resp_head, &connect_req) {
        Ok(negotiated) => {
          let ws =
            WebSocket::<R, ClientRole, Tunnel>::after_handshake(tunnel, &negotiated, &options);
          Ok((ws, resp_head))
        }
        Err(maybe_err) => {
          tunnel.reset(Code::REQUEST_CANCELLED);
          let mut error = Error::new(ErrorKind::Protocol, RetryClass::Unknown).with_head(resp_head);
          if let Some(err) = maybe_err {
            error = error.with_source(err);
          }
          Err(SendError::new(error, None))
        }
      },
    }
  }
}

impl Responder {
  /// Validates an RFC 9220 WebSocket Extended `CONNECT` offer, answers `200 OK` with negotiated
  /// WebSocket headers, and returns the established [`WebSocket`].
  ///
  /// An offer that does not pass validation (or invalid server `options`) gives this responder
  /// back inside [`UpgradeError`] so the handler can still send an HTTP error response such as
  /// [`UpgradeError::suggested_response`].
  ///
  /// # Errors
  ///
  /// Returns [`UpgradeError`] with [`UpgradeError::into_responder`] yielding `Some(self)` when
  /// the request is not a valid WebSocket Extended `CONNECT` or `options` cannot be sent, and
  /// `None` when the connection or stream has already failed.
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub async fn into_websocket<R: RuntimeLite>(
    self,
    options: AcceptOptions,
  ) -> Result<WebSocket<R, ServerRole, Tunnel>, UpgradeError> {
    let (response, negotiated) = match prepare_websocket_accept(self.connect_head(), &options) {
      Ok(ok) => ok,
      Err((suggested, error)) => {
        return Err(UpgradeError::from_websocket(error, Some(self), suggested));
      }
    };
    let tunnel = self.upgrade(response).await?;
    Ok(WebSocket::<R, ServerRole, Tunnel>::after_handshake(
      tunnel,
      &negotiated,
      &options,
    ))
  }
}
