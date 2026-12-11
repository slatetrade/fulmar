use super::*;

fn kind(code: i64) -> ErrorCodeKind {
  ErrorCode::new(code).kind()
}

#[test]
fn every_constant_has_its_own_kind() {
  assert_eq!(ErrorCode::PARSE_ERROR.get(), -32700);
  assert_eq!(ErrorCode::INVALID_REQUEST.get(), -32600);
  assert_eq!(ErrorCode::METHOD_NOT_FOUND.get(), -32601);
  assert_eq!(ErrorCode::INVALID_PARAMS.get(), -32602);
  assert_eq!(ErrorCode::INTERNAL_ERROR.get(), -32603);
  assert_eq!(ErrorCode::PARSE_ERROR.kind(), ErrorCodeKind::ParseError);
  assert_eq!(
    ErrorCode::INVALID_REQUEST.kind(),
    ErrorCodeKind::InvalidRequest
  );
  assert_eq!(
    ErrorCode::METHOD_NOT_FOUND.kind(),
    ErrorCodeKind::MethodNotFound
  );
  assert_eq!(
    ErrorCode::INVALID_PARAMS.kind(),
    ErrorCodeKind::InvalidParams
  );
  assert_eq!(
    ErrorCode::INTERNAL_ERROR.kind(),
    ErrorCodeKind::InternalError
  );
}

#[test]
fn the_ends_of_each_range() {
  assert_eq!(kind(-32768), ErrorCodeKind::Reserved);
  assert_eq!(kind(-32769), ErrorCodeKind::Application);
  assert_eq!(kind(-32100), ErrorCodeKind::Reserved);
  assert_eq!(kind(-32099), ErrorCodeKind::Server);
  assert_eq!(kind(-32000), ErrorCodeKind::Server);
  assert_eq!(kind(-31999), ErrorCodeKind::Application);
}

#[test]
fn the_reserved_gaps_around_the_predefined_codes() {
  for code in [-32701, -32699, -32604, -32599, -32100] {
    assert_eq!(kind(code), ErrorCodeKind::Reserved);
  }
}

#[test]
fn the_extremes_and_zero_are_application_codes() {
  assert_eq!(kind(i64::MIN), ErrorCodeKind::Application);
  assert_eq!(kind(i64::MAX), ErrorCodeKind::Application);
  assert_eq!(kind(0), ErrorCodeKind::Application);
}
