#![allow(dead_code)]

pub mod refusing;

#[allow(unused_macros)]
macro_rules! both_codecs {
  ($name:ident) => {
    mod $name {
      #[test]
      fn serde_json() {
        super::$name::<jsonrpc_proto::SerdeJson>();
      }

      #[test]
      fn refusing() {
        super::$name::<crate::common::refusing::RefusingSerdeJson>();
      }
    }
  };
}
