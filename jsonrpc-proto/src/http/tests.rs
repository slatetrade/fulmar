use std::{format, string::String};

use super::*;
use crate::{
  SerdeJson,
  debug_probe::{assert_withholds_all, shows},
};

struct LeakyPayload<'a>(&'a str);

impl fmt::Debug for LeakyPayload<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.0)
  }
}

struct OpaquePayload;

struct GetString;

impl RpcMethod for GetString {
  const METHOD: &'static str = "get_string";
  type Params = ();
  type Output = String;
}

#[test]
fn reply_debug_redacts_result_and_error() {
  let leaky = LeakyPayload("REPLY-MARKER-1");
  assert!(
    shows(&leaky, "REPLY-MARKER-1"),
    "the control: the inner payload prints it"
  );
  let wrapped = Reply::Result(leaky);
  assert_withholds_all(&wrapped, b"REPLY-MARKER-1", &["REPLY-MARKER-1"]);
  assert_eq!(format!("{wrapped:?}"), "Reply::Result(..)");
  assert_eq!(format!("{wrapped:#?}"), "Reply::Result(..)");

  // `OpaquePayload` does not implement `Debug`, confirming no `T: Debug` bound.
  let opaque: Reply<'_, OpaquePayload> = Reply::Result(OpaquePayload);
  assert_eq!(format!("{opaque:?}"), "Reply::Result(..)");

  let result_body = br#"{"jsonrpc":"2.0","id":7,"result":"DECODED-RESULT-SECRET"}"#;
  let decoded_reply =
    decode_response::<GetString, SerdeJson>(7, result_body, &Limits::new()).expect("decodes");
  match &decoded_reply {
    Reply::Result(s) => assert!(shows(s, "DECODED-RESULT-SECRET")),
    other => panic!("expected Reply::Result, got {other:?}"),
  }
  assert_withholds_all(
    &decoded_reply,
    result_body,
    &["DECODED-RESULT-SECRET"],
  );

  let error_body = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"ERR-MSG-SECRET","data":"ERR-DATA-SECRET"}}"#;
  let error_reply =
    decode_response::<GetString, SerdeJson>(7, error_body, &Limits::new()).expect("error reply");
  assert!(matches!(
    error_reply,
    Reply::Error {
      correlated: true,
      ..
    }
  ));
  assert_withholds_all(
    &error_reply,
    error_body,
    &["ERR-MSG-SECRET", "ERR-DATA-SECRET"],
  );
}
