use fulmar_jsonrpc::{
  ErrorCode, ErrorCodeKind, IdAllocator, RpcMethod,
  proto::{Inbound, Limits, Message, SerdeJson, classify, encode_call},
};

struct Ping;

impl RpcMethod for Ping {
  const METHOD: &'static str = "ping";
  const IS_IDEMPOTENT: bool = true;
  type Params = ();
  type Output = u64;
}

#[test]
fn root_and_proto_reexports_round_trip() {
  let mut ids = IdAllocator::new();
  let id = ids.next().expect("first id");
  assert_eq!(id, 1);
  assert_eq!(ids.next(), Some(2));
  assert_eq!(ErrorCode::new(-32602).kind(), ErrorCodeKind::InvalidParams);
  assert_eq!(ErrorCode::new(-32050).kind(), ErrorCodeKind::Server);
  assert_eq!(Ping::METHOD, "ping");
  const { assert!(Ping::IS_IDEMPOTENT) };

  let mut out = Vec::new();
  encode_call::<Ping, SerdeJson>(id, &(), &mut out).expect("encodes call");
  match classify(&out, &Limits::new()).expect("classifies call") {
    Inbound::Single(Message::Request {
      id: decoded_id,
      method,
      ..
    }) => {
      assert_eq!(decoded_id.as_u64(), Some(id));
      assert!(method.eq_str("ping"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }
}
