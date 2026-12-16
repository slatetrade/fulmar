#![cfg(any(feature = "std", feature = "alloc"))]

#[macro_use]
mod common;

use jsonrpc_proto::{
  BatchBuilder, BatchError, BatchReplyError, CallError, Category, IdAllocator, JsonCodec, Limits,
  Message, Refusal, Reply, RpcMethod,
};
use serde::{Serialize, Serializer, ser::Error as _};

struct Add;

impl RpcMethod for Add {
  const METHOD: &'static str = "add";
  const IS_IDEMPOTENT: bool = true;
  type Params = [i64; 2];
  type Output = i64;
}

struct Mutate;

impl RpcMethod for Mutate {
  const METHOD: &'static str = "mutate";
  const IS_IDEMPOTENT: bool = false;
  type Params = ();
  type Output = u64;
}

struct SecretParams;

impl RpcMethod for SecretParams {
  const METHOD: &'static str = "secret";
  type Params = [&'static str; 1];
  type Output = String;
}

struct ScalarMethod;

impl RpcMethod for ScalarMethod {
  const METHOD: &'static str = "scalar";
  type Params = u8;
  type Output = ();
}

struct FailingParams;

impl Serialize for FailingParams {
  fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
    Err(S::Error::custom("SERIALIZE-FAIL-SECRET"))
  }
}

struct FailingMethod;

impl RpcMethod for FailingMethod {
  const METHOD: &'static str = "fail";
  type Params = FailingParams;
  type Output = ();
}

fn each_row_of_the_table<C: JsonCodec>() {
  let limits = Limits::new();

  // Notification-only batch + whitespace reply -> Ok with nothing
  let mut nb = BatchBuilder::<C>::new(&limits);
  nb.push_notification::<Mutate>(&()).expect("push notif");
  let mut out = Vec::new();
  let ncorr = nb.finish(&mut out).expect("finish");
  let nres = ncorr
    .correlate(b" \t\n", &limits)
    .expect("empty ok for notifications");
  assert!(nres.uncorrelated().is_empty());
  assert!(nres.unexpected().is_empty());

  // Call batch + whitespace reply -> Empty
  let mut ids = IdAllocator::new();
  let mut b = BatchBuilder::<C>::new(&limits);
  let t1 = b.push::<Add>(&mut ids, &[1, 2]).expect("push 1");
  let mut out = Vec::new();
  let corr = b.finish(&mut out).expect("finish");
  assert!(matches!(
    corr.correlate(b" \r\n", &limits).unwrap_err(),
    BatchReplyError::Empty
  ));

  // Frame refusal -> Refused
  assert!(matches!(
    corr.correlate(b"{", &limits).unwrap_err(),
    BatchReplyError::Refused(Refusal::NotJson { .. })
  ));

  // Single object carrying error -> Rejected
  match corr
    .correlate(
      br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"bad batch"}}"#,
      &limits,
    )
    .unwrap_err()
  {
    BatchReplyError::Rejected(err) => assert_eq!(err.code().get(), -32600),
    other => panic!("expected Rejected, got {other:?}"),
  }

  // Single object otherwise -> NotABatch
  for single in [
    br#"{"jsonrpc":"2.0","id":1,"result":3}"#.as_slice(),
    br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#.as_slice(),
    br#"{"jsonrpc":"2.0","method":"m"}"#.as_slice(),
  ] {
    assert!(matches!(
      corr.correlate(single, &limits).unwrap_err(),
      BatchReplyError::NotABatch
    ));
  }

  // [] -> EmptyArray
  assert!(matches!(
    corr.correlate(b"[]", &limits).unwrap_err(),
    BatchReplyError::EmptyArray
  ));

  // More elements than items sent -> TooManyElements
  assert!(matches!(
    corr
      .correlate(
        br#"[{"jsonrpc":"2.0","id":1,"result":3},{"jsonrpc":"2.0","id":2,"result":4}]"#,
        &limits,
      )
      .unwrap_err(),
    BatchReplyError::TooManyElements { max: 1 }
  ));
  let _ = t1;

  // Mixed batch: 3 calls + 1 notification (4 items sent -> up to 4 elements allowed; wait test more elements)
  let mut ids = IdAllocator::new();
  let mut mb = BatchBuilder::<C>::new(&limits);
  let c1 = mb.push::<Add>(&mut ids, &[1, 2]).expect("c1");
  let c2 = mb.push::<Add>(&mut ids, &[3, 4]).expect("c2");
  let c3 = mb.push::<Add>(&mut ids, &[5, 6]).expect("c3");
  let c4 = mb.push::<Mutate>(&mut ids, &()).expect("c4");
  mb.push_notification::<Mutate>(&()).expect("notif 5");
  mb.push_notification::<Mutate>(&()).expect("notif 6");
  mb.push_notification::<Mutate>(&()).expect("notif 7");
  mb.push_notification::<Mutate>(&()).expect("notif 8");
  mb.push_notification::<Mutate>(&()).expect("notif 9");
  mb.push_notification::<Mutate>(&()).expect("notif 10");
  let mut req = Vec::new();
  let corr = mb.finish(&mut req).expect("finish");

  let reply = br#"[
    {"jsonrpc":"2.0","id":2,"result":7},
    {"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"fail-1"}},
    {"jsonrpc":"2.0","id":2,"result":999},
    {"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"uncorr"}},
    {"jsonrpc":"2.0","id":99,"result":1},
    {"jsonrpc":"2.0","id":1.0,"result":1},
    {"jsonrpc":"2.0","id":null,"result":1},
    {"jsonrpc":"2.0","id":1,"method":"m"},
    {"jsonrpc":"2.0","method":"m"},
    1
  ]"#;
  let correlated = corr
    .correlate(reply, &limits)
    .expect("mixed batch correlates");

  // Out-of-order first outcome kept for duplicated c2; c1 has correlated error; c3 and c4 are missing
  assert!(!correlated.is_duplicated(&c1));
  assert!(correlated.is_duplicated(&c2));
  assert!(!correlated.is_duplicated(&c3));

  match correlated.take::<Add, C>(c1).expect("c1 error") {
    Reply::Error {
      error,
      correlated: is_corr,
    } => {
      assert!(is_corr);
      assert_eq!(error.code().get(), -32001);
    }
    other => panic!("unexpected c1 reply: {other:?}"),
  }
  match correlated
    .take::<Add, C>(c2)
    .expect("c2 keeps first outcome")
  {
    Reply::Result(v) => assert_eq!(v, 7),
    other => panic!("unexpected c2 reply: {other:?}"),
  }
  assert!(matches!(
    correlated.take::<Add, C>(c3).unwrap_err(),
    CallError::Missing
  ));
  assert!(matches!(
    correlated.take::<Mutate, C>(c4).unwrap_err(),
    CallError::Missing
  ));

  assert_eq!(correlated.uncorrelated().len(), 1);
  assert_eq!(correlated.uncorrelated()[0].code().get(), -32600);

  assert_eq!(correlated.unexpected().len(), 6);
  assert!(matches!(
    correlated.unexpected()[0],
    Message::Response { .. }
  ));
  assert!(matches!(
    correlated.unexpected()[1],
    Message::Response { .. }
  ));
  assert!(matches!(
    correlated.unexpected()[2],
    Message::Response { .. }
  ));
  assert!(matches!(
    correlated.unexpected()[3],
    Message::Request { .. }
  ));
  assert!(matches!(
    correlated.unexpected()[4],
    Message::Notification { .. }
  ));
  assert!(matches!(
    correlated.unexpected()[5],
    Message::Invalid(Refusal::NotAnObject)
  ));
}

both_codecs!(each_row_of_the_table);

fn builder_bytes_exact<C: JsonCodec>() {
  let limits = Limits::new();
  let mut ids = IdAllocator::new();
  let mut builder = BatchBuilder::<C>::new(&limits);
  let t1 = builder.push::<Add>(&mut ids, &[1, 2]).expect("c1");
  let t2 = builder.push::<Add>(&mut ids, &[3, 4]).expect("c2");
  builder.push_notification::<Mutate>(&()).expect("n1");
  assert_eq!(t1.id(), 1);
  assert_eq!(t2.id(), 2);

  let mut out = Vec::new();
  let _ = builder.finish(&mut out).expect("finish");
  assert_eq!(
    out,
    br#"[{"jsonrpc":"2.0","id":1,"method":"add","params":[1,2]},{"jsonrpc":"2.0","id":2,"method":"add","params":[3,4]},{"jsonrpc":"2.0","method":"mutate"}]"#
  );
}

both_codecs!(builder_bytes_exact);

fn push_past_max_is_too_many<C: JsonCodec>() {
  let limits = Limits::new().with_max_batch(2);
  let mut ids = IdAllocator::new();
  let mut builder = BatchBuilder::<C>::new(&limits);
  let _ = builder.push::<Add>(&mut ids, &[1, 2]).expect("push 1");
  let _ = builder.push::<Add>(&mut ids, &[3, 4]).expect("push 2");

  assert!(matches!(
    builder.push::<Add>(&mut ids, &[5, 6]).unwrap_err(),
    BatchError::TooMany { max: 2 }
  ));
  assert!(matches!(
    builder.push_notification::<Mutate>(&()).unwrap_err(),
    BatchError::TooMany { max: 2 }
  ));
  // TooMany checked before drawing from ids, so next id is still 3.
  assert_eq!(ids.next(), Some(3));

  let mut out = Vec::new();
  let _ = builder.finish(&mut out).expect("finish");
  assert_eq!(
    out,
    br#"[{"jsonrpc":"2.0","id":1,"method":"add","params":[1,2]},{"jsonrpc":"2.0","id":2,"method":"add","params":[3,4]}]"#
  );
}

both_codecs!(push_past_max_is_too_many);

fn ids_out_of_order<C: JsonCodec>() {
  let limits = Limits::new();
  let mut ids1 = IdAllocator::new();
  let mut ids2 = IdAllocator::new();
  let mut builder = BatchBuilder::<C>::new(&limits);
  let _ = builder.push::<Add>(&mut ids1, &[1, 2]).expect("id 1");

  // Fresh allocator yields id 1 <= last_id (1) -> IdsOutOfOrder
  assert!(matches!(
    builder.push::<Add>(&mut ids2, &[3, 4]).unwrap_err(),
    BatchError::IdsOutOfOrder
  ));

  let mut out = Vec::new();
  let _ = builder.finish(&mut out).expect("finish");
  assert_eq!(
    out,
    br#"[{"jsonrpc":"2.0","id":1,"method":"add","params":[1,2]}]"#
  );
}

both_codecs!(ids_out_of_order);

fn finish_with_nothing_is_empty<C: JsonCodec>() {
  let builder = BatchBuilder::<C>::new(&Limits::new());
  let mut out = b"prefix".to_vec();
  assert!(matches!(
    builder.finish(&mut out).unwrap_err(),
    BatchError::Empty
  ));
  assert_eq!(out, b"prefix");
}

both_codecs!(finish_with_nothing_is_empty);

fn failed_push_restores_buffer<C: JsonCodec>() {
  let mut ids = IdAllocator::new();
  let mut builder = BatchBuilder::<C>::new(&Limits::new());
  let _ = builder.push::<Add>(&mut ids, &[1, 2]).expect("c1");

  assert!(matches!(
    builder.push::<ScalarMethod>(&mut ids, &5u8).unwrap_err(),
    BatchError::Encode(_)
  ));
  assert!(matches!(
    builder
      .push_notification::<FailingMethod>(&FailingParams)
      .unwrap_err(),
    BatchError::Encode(_)
  ));

  let mut out = Vec::new();
  let _ = builder.finish(&mut out).expect("finish");
  assert_eq!(
    out,
    br#"[{"jsonrpc":"2.0","id":1,"method":"add","params":[1,2]}]"#
  );
}

both_codecs!(failed_push_restores_buffer);

fn foreign_ticket<C: JsonCodec>() {
  let limits = Limits::new();
  let mut ids = IdAllocator::new();
  let mut ba = BatchBuilder::<C>::new(&limits);
  let ta = ba.push::<Add>(&mut ids, &[1, 2]).expect("a");
  let mut out_a = Vec::new();
  let ca = ba.finish(&mut out_a).expect("finish a");

  let mut bb = BatchBuilder::<C>::new(&limits);
  let _tb0 = bb.push::<Add>(&mut ids, &[3, 4]).expect("b0");
  let tb1 = bb.push::<Add>(&mut ids, &[5, 6]).expect("b1");
  let mut out_b = Vec::new();
  let cb = bb.finish(&mut out_b).expect("finish b");

  let cor_a = ca
    .correlate(br#"[{"jsonrpc":"2.0","id":1,"result":3}]"#, &limits)
    .expect("correlate a");
  let cor_b = cb
    .correlate(
      br#"[{"jsonrpc":"2.0","id":2,"result":7},{"jsonrpc":"2.0","id":3,"result":11}]"#,
      &limits,
    )
    .expect("correlate b");

  assert!(!cor_a.is_duplicated(&tb1));
  assert!(matches!(
    cor_a.take::<Add, C>(tb1).unwrap_err(),
    CallError::ForeignTicket
  ));
  assert!(matches!(
    cor_b.take::<Add, C>(ta).unwrap_err(),
    CallError::ForeignTicket
  ));
}

both_codecs!(foreign_ticket);

fn take_decode_failure<C: JsonCodec>() {
  let limits = Limits::new();
  let mut ids = IdAllocator::new();
  let mut builder = BatchBuilder::<C>::new(&limits);
  let t1 = builder.push::<Add>(&mut ids, &[1, 2]).expect("c1");
  let mut out = Vec::new();
  let corr = builder.finish(&mut out).expect("finish");
  let correlated = corr
    .correlate(br#"[{"jsonrpc":"2.0","id":1,"result":"bad"}]"#, &limits)
    .expect("correlate");
  match correlated.take::<Add, C>(t1).unwrap_err() {
    CallError::Decode(err) => assert_eq!(err.category(), Category::Data),
    other => panic!("expected CallError::Decode, got {other:?}"),
  }
}

both_codecs!(take_decode_failure);

fn all_notifications<C: JsonCodec>() {
  let limits = Limits::new();
  let mut builder = BatchBuilder::<C>::new(&limits);
  builder.push_notification::<Mutate>(&()).expect("n1");
  builder.push_notification::<Mutate>(&()).expect("n2");
  let mut out = Vec::new();
  let corr = builder.finish(&mut out).expect("finish");

  let correlated = corr.correlate(b"", &limits).expect("empty ok");
  assert!(correlated.uncorrelated().is_empty());
  assert!(correlated.unexpected().is_empty());
}

both_codecs!(all_notifications);

fn idempotency<C: JsonCodec>() {
  let limits = Limits::new();
  let mut ids = IdAllocator::new();

  let empty = BatchBuilder::<C>::new(&limits);
  assert!(empty.is_idempotent());

  let mut idem = BatchBuilder::<C>::new(&limits);
  let _ = idem.push::<Add>(&mut ids, &[1, 2]).expect("add");
  assert!(idem.is_idempotent());
  idem
    .push_notification::<Mutate>(&())
    .expect("notif flips idempotency");
  assert!(!idem.is_idempotent());

  let mut non_idem = BatchBuilder::<C>::new(&limits);
  let _ = non_idem.push::<Mutate>(&mut ids, &()).expect("mutate");
  assert!(!non_idem.is_idempotent());
}

both_codecs!(idempotency);

fn debug_redacts<C: JsonCodec>() {
  let limits = Limits::new();
  let mut ids = IdAllocator::new();
  let mut builder = BatchBuilder::<C>::new(&limits);
  let ticket = builder
    .push::<SecretParams>(&mut ids, &["SECRET-PARAM-1"])
    .expect("push");
  builder
    .push_notification::<SecretParams>(&["SECRET-NOTIF"])
    .expect("notif");

  for rendered in [
    format!("{builder:?}"),
    format!("{builder:#?}"),
    format!("{ticket:?}"),
    format!("{ticket:#?}"),
  ] {
    assert!(!rendered.contains("SECRET-PARAM-1"), "leaked: {rendered}");
    assert!(!rendered.contains("SECRET-NOTIF"), "leaked: {rendered}");
  }

  let mut out = Vec::new();
  let corr = builder.finish(&mut out).expect("finish");
  let body = br#"[{"jsonrpc":"2.0","id":1,"result":"SECRET-RES"},{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"SECRET-ERR-MSG","data":"SECRET-ERR-DATA"}}]"#;
  let correlated = corr.correlate(body, &limits).expect("correlates");
  for rendered in [format!("{correlated:?}"), format!("{correlated:#?}")] {
    for marker in ["SECRET-RES", "SECRET-ERR-MSG", "SECRET-ERR-DATA"] {
      assert!(!rendered.contains(marker), "{marker} leaked in {rendered}");
    }
  }

  let taken = correlated
    .take::<SecretParams, C>(ticket)
    .expect("takes string reply");
  assert!(matches!(&taken, Reply::Result(s) if s == "SECRET-RES"));
  for rendered in [format!("{taken:?}"), format!("{taken:#?}")] {
    assert!(!rendered.contains("SECRET-RES"), "leaked in {rendered}");
    assert_eq!(rendered, "Reply::Result(..)");
  }
}

both_codecs!(debug_redacts);
