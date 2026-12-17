#![cfg(any(feature = "std", feature = "alloc"))]

#[macro_use]
mod common;

use core::error::Error as _;

use jsonrpc_proto::{Category, CodecError, DecodeError, JsonCodec, SerdeJson};
use serde::{Deserialize, Serialize, Serializer, ser::Error as _};
use serde_json::value::RawValue;

use common::refusing::RefusingSerdeJson;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Inner {
  flag: bool,
  items: Vec<u32>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Outer {
  name: String,
  count: u64,
  nested: Inner,
  note: Option<String>,
}

fn serde_json_round_trips_user_types<C: JsonCodec>() {
  let value = Outer {
    name: "fulmar".to_owned(),
    count: 42,
    nested: Inner {
      flag: true,
      items: vec![1, 2, 3],
    },
    note: Some("ok".to_owned()),
  };
  let mut out = Vec::new();
  C::encode(&value, &mut out).expect("encode succeeds");
  let json = core::str::from_utf8(&out).expect("utf-8");
  let decoded: Outer = C::decode(json).expect("decode succeeds");
  assert_eq!(decoded, value);

  let borrowed: &str = C::decode("\"borrowed\"").expect("borrowed decode succeeds");
  assert_eq!(borrowed, "borrowed");
}

both_codecs!(serde_json_round_trips_user_types);

#[test]
fn refusing_codec_refuses_raw_value_both_ways() {
  assert!(RefusingSerdeJson::decode::<Box<RawValue>>("1").is_err());

  #[derive(Deserialize)]
  struct NestedBorrowed<'a> {
    #[serde(borrow)]
    _raw: &'a RawValue,
  }
  assert!(RefusingSerdeJson::decode::<NestedBorrowed<'_>>("{\"_raw\":1}").is_err());

  #[derive(Serialize)]
  struct NestedOwned {
    raw: Box<RawValue>,
  }
  let value = NestedOwned {
    raw: RawValue::from_string("[1,2]".to_owned()).expect("valid raw json"),
  };

  let mut refused_out = Vec::new();
  assert!(RefusingSerdeJson::encode(&value, &mut refused_out).is_err());
  assert!(refused_out.is_empty());

  let mut control_out = Vec::new();
  SerdeJson::encode(&value, &mut control_out).expect("SerdeJson encodes RawValue");
  assert_eq!(control_out, br#"{"raw":[1,2]}"#);
}

#[test]
fn decode_error_keeps_no_message() {
  let err = SerdeJson::decode::<u8>("\"PEER-MARKER\"").expect_err("type mismatch must fail");
  let shown = err.to_string();
  assert!(!shown.contains("PEER-MARKER"), "unexpected leak: {shown}");
  assert_eq!(err.category(), Category::Data);
  assert!(err.source().is_none());

  let constructed = DecodeError::new(Category::Eof, 3, 7);
  assert_eq!(constructed.category(), Category::Eof);
  assert_eq!(constructed.line(), 3);
  assert_eq!(constructed.column(), 7);
  assert_eq!(
    constructed.to_string(),
    "a end of input error at line 3, column 7"
  );

  let codec_err = CodecError::new(Category::Syntax, 1, 2);
  assert_eq!(codec_err.category(), Category::Syntax);
  assert_eq!(codec_err.line(), 1);
  assert_eq!(codec_err.column(), 2);
  assert_eq!(codec_err.to_string(), "a syntax error at line 1, column 2");
  assert!(codec_err.source().is_none());
}

#[test]
fn alloc_encode_appends() {
  let mut out = b"xy".to_vec();
  SerdeJson::encode(&[1, 2], &mut out).expect("encode succeeds");
  assert_eq!(out, b"xy[1,2]");
}

#[test]
fn encode_error_leaves_out_unchanged() {
  struct Failing;

  impl Serialize for Failing {
    fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
      Err(S::Error::custom("FAIL"))
    }
  }

  let mut out = b"xy".to_vec();
  let err = SerdeJson::encode(&(1u8, Failing), &mut out).expect_err("encode must fail");
  assert_eq!(err.category(), Category::Data);
  assert_eq!(out, b"xy");
}
