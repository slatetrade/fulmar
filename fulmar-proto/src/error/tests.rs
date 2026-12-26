use super::*;
use crate::{Body, StatusCode};
use std::io;

/// An error with an error behind it.
fn nested() -> OptionsError {
  let below = io::Error::new(io::ErrorKind::TimedOut, "below");
  OptionsError::new("max_idle").with_source(below)
}

#[test]
fn errors_carry_what_they_were_given() {
  let bare = Error::new(ErrorKind::Closed, RetryClass::IdleClosed);
  assert_eq!(bare.kind(), ErrorKind::Closed);
  assert_eq!(bare.retry_class(), RetryClass::IdleClosed);
  assert_eq!(bare.code(), None);
  assert!(bare.head().is_none() && bare.source().is_none());

  let mut head = ResponseHead::new(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
  head
    .fields_mut()
    .append("proxy-authenticate", "Basic")
    .unwrap();
  let error = Error::new(ErrorKind::ProxyRefused, RetryClass::Unprocessed)
    .with_code(7)
    .with_head(head)
    .with_source(nested());
  for error in [error.clone(), error] {
    assert_eq!(error.kind(), ErrorKind::ProxyRefused);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert_eq!(error.code(), Some(7));
    let head = error.head().unwrap();
    assert_eq!(head.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert_eq!(head.fields().len(), 1);

    let source = error.source().unwrap();
    let options: &OptionsError = source.downcast_ref().unwrap();
    assert_eq!(options.option(), "max_idle");
    let below: &io::Error = source.source().unwrap().downcast_ref().unwrap();
    assert_eq!(below.kind(), io::ErrorKind::TimedOut);
    assert!(below.source().is_none());
  }
}

#[test]
fn a_send_error_gives_the_request_back() {
  let error = || Error::new(ErrorKind::Io, RetryClass::Unprocessed).with_source(nested());
  let request = Request::post("https://h/a").unwrap().with_body("abc");
  let failed = SendError::new(error(), Some(Box::new(request)));
  assert_eq!(failed.error().kind(), ErrorKind::Io);
  assert_eq!(failed.to_string(), failed.error().to_string());
  assert!(failed.source().unwrap().is::<OptionsError>());
  let (error_back, request) = failed.into_parts();
  assert_eq!(error_back.retry_class(), RetryClass::Unprocessed);
  let request = request.unwrap();
  assert_eq!(request.head().path(), "/a");
  assert_eq!(request.body().length(), Body::from("abc").length());

  let failed = SendError::new(error(), None);
  assert!(failed.into_parts().1.is_none());
  assert_eq!(
    Error::from(SendError::new(error(), None)).kind(),
    ErrorKind::Io
  );
}

#[test]
fn an_error_prints_its_kind_and_its_class() {
  for (kind, class, text) in [
    (
      ErrorKind::Timeout(Phase::PoolWait),
      RetryClass::Unprocessed,
      "timed out waiting for a place in the pool (the request was not processed)",
    ),
    (
      ErrorKind::Refused(Limit::Head),
      RetryClass::Unknown,
      "over the limit for the head (the request may have been processed)",
    ),
    (
      ErrorKind::Closed,
      RetryClass::IdleClosed,
      "the connection is closed (an idle connection had ended)",
    ),
  ] {
    let error = Error::new(kind, class).with_source(nested());
    assert_eq!(error.to_string(), text);
  }
}

#[test]
fn a_refusal_says_where() {
  let field = InvalidField::new(InvalidFieldKind::Value, 3);
  assert_eq!(field.to_string(), "not a field value at byte 3");
  let request = InvalidRequest::field(field);
  assert_eq!(
    request.kind(),
    InvalidRequestKind::Field(InvalidFieldKind::Value)
  );
  assert_eq!((request.at(), request.to_string()), (3, field.to_string()));

  // Where no byte is to blame, none is named.
  let field = InvalidField::from(NoMemory);
  assert_eq!(field.to_string(), "no memory for a field");
  for error in [InvalidRequest::field(field), InvalidRequest::from(NoMemory)] {
    assert_eq!(error.kind(), InvalidRequestKind::NoMemory);
    assert_eq!(error.to_string(), "no memory for a part of the head");
  }

  let option = nested().to_string();
  assert_eq!(option, "the option `max_idle` cannot be used as it is set");
}

#[test]
fn with_worse_class_never_improves_and_preserves_fields() {
  use RetryClass::{IdleClosed, Unknown, Unprocessed};

  let cases = [
    (Unprocessed, Unprocessed, Unprocessed),
    (Unprocessed, IdleClosed, IdleClosed),
    (Unprocessed, Unknown, Unknown),
    (IdleClosed, Unprocessed, IdleClosed),
    (IdleClosed, IdleClosed, IdleClosed),
    (IdleClosed, Unknown, Unknown),
    (Unknown, Unprocessed, Unknown),
    (Unknown, IdleClosed, Unknown),
    (Unknown, Unknown, Unknown),
  ];

  for (initial, other, expected) in cases {
    let head = ResponseHead::new(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let err = Error::new(ErrorKind::Connect, initial)
      .with_code(42)
      .with_head(head)
      .with_source(nested())
      .with_worse_class(other);
    assert_eq!(err.retry_class(), expected);
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.code(), Some(42));
    assert_eq!(
      err.head().unwrap().status(),
      StatusCode::PROXY_AUTHENTICATION_REQUIRED
    );
    assert!(err.source().unwrap().is::<OptionsError>());
  }
}
