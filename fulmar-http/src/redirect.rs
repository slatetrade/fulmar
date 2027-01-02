//! Pure redirect resolution, origin checks, and field filtering shared by both clients.

#[cfg(feature = "blocking")]
use fulmar_h1::blocking::SendBody;
use fulmar_proto::{
  Body, BodyParts, Error, ErrorKind, Fields, Method, Origin, Request, RequestHead, RequestOptions,
  Response, RetryClass,
};
use http_semantics::{
  redirect::{NextMethod, keeps_field, method_after},
  uri::{Uri, UriRef},
};
#[cfg(feature = "blocking")]
use std::mem;

/// Snapshot of a request kept before sending a hop so a followable 3xx can build the next request.
///
/// For streaming bodies, `body` is `None`: the redirect can still be followed if the method
/// changes to `GET` (which carries no body), and otherwise the 3xx is returned to the caller.
pub(crate) struct SavedRequest<B> {
  pub(crate) head: RequestHead,
  pub(crate) origin: Origin,
  pub(crate) body: Option<B>,
  pub(crate) options: RequestOptions,
}

/// Next request built by [`decide`] when a 3xx redirect is followed.
pub(crate) struct FollowRequest<B> {
  pub(crate) request: Request<B>,
  pub(crate) origin: Origin,
  pub(crate) uri: String,
  pub(crate) rewrote_to_get: bool,
}

/// Outcome of inspecting a response against the redirect rules.
pub(crate) enum RedirectDecision<B, RB> {
  /// Return `response` to the caller without following.
  Return(Response<RB>),
  /// Drop the 3xx response and send the next request (boxed so the enum stays small).
  Follow(Box<FollowRequest<B>>),
  /// Abort the chain (for example, [`ErrorKind::TooManyRedirects`] with the 3xx head).
  Fail(Error),
}

/// Trait implemented by replayable request bodies so [`decide`] can filter sensitive or
/// disallowed trailer fields using the exact same rules as request headers.
pub(crate) trait RedirectBody: Default {
  fn filter_trailers(self, same_origin: bool, next_kind: NextMethod) -> Result<Self, Error>;
}

impl RedirectBody for Body {
  fn filter_trailers(self, same_origin: bool, next_kind: NextMethod) -> Result<Self, Error> {
    if same_origin && next_kind == NextMethod::Same {
      return Ok(self);
    }
    match self.into_parts() {
      BodyParts::Known { data, trailers } => match trailers {
        Some(trailers) => {
          let filtered = filter_fields(&trailers, same_origin, next_kind)?;
          if filtered.is_empty() {
            Ok(Body::full(data))
          } else {
            Ok(Body::full_with_trailers(data, filtered))
          }
        }
        None => Ok(Body::full(data)),
      },
      other => Ok(Body::from_source(other.into_source())),
    }
  }
}

#[cfg(feature = "blocking")]
impl RedirectBody for SendBody {
  fn filter_trailers(self, same_origin: bool, next_kind: NextMethod) -> Result<Self, Error> {
    if same_origin && next_kind == NextMethod::Same {
      return Ok(self);
    }
    match self {
      SendBody::Known(body) => body
        .filter_trailers(same_origin, next_kind)
        .map(SendBody::Known),
      reader @ SendBody::Reader(_, _) => Ok(reader),
    }
  }
}

/// Copies `source` into `dest`, preserving order and sensitive marks, dropping what
/// [`keeps_field`] rejects and every sensitive line on an origin change.
fn copy_filtered_fields(
  source: &Fields,
  dest: &mut Fields,
  same_origin: bool,
  next_kind: NextMethod,
) -> Result<(), Error> {
  for field in source.iter() {
    if !keeps_field(field.name(), same_origin, next_kind) {
      continue;
    }
    if !same_origin && field.is_sensitive() {
      continue;
    }
    dest
      .append(field.name(), field.value())
      .map_err(|err| Error::new(ErrorKind::Internal, RetryClass::Unknown).with_source(err))?;
    if field.is_sensitive() {
      dest
        .mark_sensitive(field.name())
        .map_err(|err| Error::new(ErrorKind::Internal, RetryClass::Unknown).with_source(err))?;
    }
  }
  Ok(())
}

/// Builds a filtered copy of `source` applying the redirect field policy.
fn filter_fields(
  source: &Fields,
  same_origin: bool,
  next_kind: NextMethod,
) -> Result<Fields, Error> {
  let mut out = Fields::new();
  copy_filtered_fields(source, &mut out, same_origin, next_kind)?;
  Ok(out)
}

/// Snapshots an async [`Request`] before sending a hop when redirects are enabled.
///
/// Known body bytes are shared without copying; streaming bodies yield `body: None`.
pub(crate) fn snapshot_async(request: &Request, origin: &Origin) -> SavedRequest<Body> {
  match request.try_clone() {
    Some(cloned) => {
      let (head, body, options) = cloned.into_parts();
      SavedRequest {
        head,
        origin: origin.clone(),
        body: Some(body),
        options,
      }
    }
    None => SavedRequest {
      head: request.head().clone(),
      origin: origin.clone(),
      body: None,
      options: request.options().clone(),
    },
  }
}

/// Clones a blocking [`SendBody`] when it is [`SendBody::Known`], leaving `body` intact.
///
/// Returns `None` for streaming [`SendBody::Reader`] bodies.
#[cfg(feature = "blocking")]
pub(crate) fn clone_send_body(body: &mut SendBody) -> Option<SendBody> {
  match mem::take(body) {
    SendBody::Known(known) => match known.into_parts() {
      BodyParts::Known { data, trailers } => {
        let copy_data = data.clone();
        let copy_trailers = trailers.clone();
        let rebuilt = match trailers {
          Some(trailers) => Body::full_with_trailers(data, trailers),
          None => Body::full(data),
        };
        let cloned = match copy_trailers {
          Some(trailers) => Body::full_with_trailers(copy_data, trailers),
          None => Body::full(copy_data),
        };
        *body = SendBody::Known(rebuilt);
        Some(SendBody::Known(cloned))
      }
      other => {
        *body = SendBody::Known(Body::from_source(other.into_source()));
        None
      }
    },
    reader @ SendBody::Reader(_, _) => {
      *body = reader;
      None
    }
  }
}

/// Snapshots a blocking `Request<SendBody>` before sending a hop when redirects are enabled.
#[cfg(feature = "blocking")]
pub(crate) fn snapshot_blocking(
  request: &mut Request<SendBody>,
  origin: &Origin,
) -> SavedRequest<SendBody> {
  let body = clone_send_body(request.body_mut());
  SavedRequest {
    head: request.head().clone(),
    origin: origin.clone(),
    body,
    options: request.options().clone(),
  }
}

/// Formats `head` as its effective request URI (`scheme://authority` + `path_and_query`).
pub(crate) fn request_uri(head: &RequestHead) -> String {
  let scheme = head.scheme().as_str();
  let authority = head.authority();
  let path_and_query = head.path_and_query();
  let mut out = String::with_capacity(
    scheme
      .len()
      .saturating_add(3)
      .saturating_add(authority.len())
      .saturating_add(path_and_query.len()),
  );
  out.push_str(scheme);
  out.push_str("://");
  out.push_str(authority);
  out.push_str(path_and_query);
  out
}

/// Decides what to do with `response` given the `saved` request that produced it, how many
/// redirects were already `followed`, and the configured limit `most`.
///
/// Shared by both the async and blocking client loops. Drops the 3xx response (and its body)
/// before returning [`RedirectDecision::Follow`] or [`RedirectDecision::Fail`] so a drained
/// connection returns to the pool before the next hop checks one out.
pub(crate) fn decide<B: RedirectBody, RB>(
  saved: SavedRequest<B>,
  response: Response<RB>,
  followed: u32,
  most: u32,
) -> RedirectDecision<B, RB> {
  if most == 0 {
    return RedirectDecision::Return(response);
  }

  // 1. Status and method rule (RFC 9110 §15.4).
  let Some(next_kind) = method_after(response.status().code(), saved.head.method().as_str()) else {
    return RedirectDecision::Return(response);
  };

  // 2. Keep the method only when the body can be sent again; a GET carries no body.
  let (next_method, next_body) = match next_kind {
    NextMethod::Get => (Method::GET, B::default()),
    NextMethod::Same => {
      let Some(body) = saved.body else {
        return RedirectDecision::Return(response);
      };
      (saved.head.method().clone(), body)
    }
  };

  // 3. Require exactly one `location` line that parses as an RFC 3986 URI reference.
  let Ok(Some(location_bytes)) = response.fields().get_single("location") else {
    return RedirectDecision::Return(response);
  };
  let Ok(location_str) = str::from_utf8(location_bytes) else {
    return RedirectDecision::Return(response);
  };
  let Ok(reference) = UriRef::parse(location_str) else {
    return RedirectDecision::Return(response);
  };

  // 4. Resolve against the request that was just answered and strip any `#fragment`.
  let base_str = request_uri(&saved.head);
  let Ok(base) = Uri::parse(&base_str) else {
    return RedirectDecision::Return(response);
  };
  let Ok(resolved) = base.resolve_to_string(reference) else {
    return RedirectDecision::Return(response);
  };
  let Ok(resolved_uri) = Uri::parse(&resolved) else {
    return RedirectDecision::Return(response);
  };
  let target_uri = resolved_uri.without_fragment().as_str();

  // 5. `Request::new` accepts only `http`/`https` with a valid host and no userinfo or fragment.
  let Ok(mut next_req) = Request::new(next_method, target_uri) else {
    return RedirectDecision::Return(response);
  };
  let Some(next_origin) = next_req.head().origin() else {
    return RedirectDecision::Return(response);
  };

  // 6. Never downgrade from https to http.
  if saved.origin.is_tls() && !next_origin.is_tls() {
    return RedirectDecision::Return(response);
  }

  // 7. Enforce the redirect hop bound, returning the 3xx head on `Error::head()`.
  if followed >= most {
    let (mut head, body, _info) = response.into_parts();
    let _ = head.fields_mut().remove("location");
    drop(body);
    return RedirectDecision::Fail(
      Error::new(ErrorKind::TooManyRedirects, RetryClass::Unknown).with_head(head),
    );
  }

  // Drop the 3xx response now so its body drains and parks the connection before the next hop.
  drop(response);

  // 8. Carry forward fields (and any replayable body trailers) from the request just answered,
  //    preserving order and sensitive marks, dropping what `keeps_field` rejects and every
  //    sensitive line on an origin change.
  let same_origin = saved.origin == next_origin;
  if let Err(err) = copy_filtered_fields(
    saved.head.fields(),
    next_req.head_mut().fields_mut(),
    same_origin,
    next_kind,
  ) {
    return RedirectDecision::Fail(err);
  }
  let next_body = match next_body.filter_trailers(same_origin, next_kind) {
    Ok(body) => body,
    Err(err) => return RedirectDecision::Fail(err),
  };

  // 9. Carry over request options; a redirected GET is repeatable and expects no 100-continue.
  let uri = request_uri(next_req.head());
  let (next_head, empty_body, _) = next_req.into_parts();
  let mut options = saved.options;
  options.set_after_refusal(false);
  let mut rebuilt = Request::from_parts(next_head, empty_body, options);
  if next_kind == NextMethod::Get {
    rebuilt = rebuilt.with_idempotent(true).with_expect_continue(false);
  }
  let request = rebuilt.map_body(|_| next_body);

  RedirectDecision::Follow(Box::new(FollowRequest {
    request,
    origin: next_origin,
    uri,
    rewrote_to_get: next_kind == NextMethod::Get,
  }))
}
