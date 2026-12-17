use super::*;
use crate::{IdAllocator, Limits, RpcMethod, SerdeJson, debug_probe};

struct Echo;

impl RpcMethod for Echo {
  const METHOD: &'static str = "echo";
  type Params = [&'static str; 1];
  type Output = u64;
}

#[test]
fn ids_exhausted() {
  let mut ids = IdAllocator::starting_at(0);
  let mut builder = BatchBuilder::<SerdeJson>::new(&Limits::new());
  assert!(matches!(
    builder.push::<Echo>(&mut ids, &["ok"]).unwrap_err(),
    BatchError::IdsExhausted
  ));
}

#[test]
fn debug_redacts() {
  let mut ids = IdAllocator::new();
  let mut builder = BatchBuilder::<SerdeJson>::new(&Limits::new());
  let _t = builder
    .push::<Echo>(&mut ids, &["BUILDER-SECRET"])
    .expect("push succeeds");
  builder
    .push_notification::<Echo>(&["NOTIF-SECRET-1"])
    .expect("notif 1 succeeds");
  builder
    .push_notification::<Echo>(&["NOTIF-SECRET-2"])
    .expect("notif 2 succeeds");
  debug_probe::assert_withholds_all(
    &builder,
    builder.buf.as_slice(),
    &["BUILDER-SECRET", "NOTIF-SECRET-1", "NOTIF-SECRET-2"],
  );

  let mut out = std::vec::Vec::new();
  let correlator = builder.finish(&mut out).expect("finish succeeds");
  let body = br#"[{"jsonrpc":"2.0","id":1,"result":"RESULT-SECRET"},{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"UNCORR-SECRET","data":"UNCORR-DATA"}},{"jsonrpc":"2.0","method":"UNEXP-METHOD"}]"#;
  let correlated = correlator
    .correlate(body, &Limits::new())
    .expect("correlates");
  debug_probe::assert_withholds_all(
    &correlated,
    body,
    &[
      "RESULT-SECRET",
      "UNCORR-SECRET",
      "UNCORR-DATA",
      "UNEXP-METHOD",
    ],
  );
}

#[test]
fn batch_correlation_vector_capacities_are_bounded() {
  for max in [17usize, 65] {
    let limits = Limits::new().with_max_batch(max);
    let mut ids = IdAllocator::new();
    let mut builder = BatchBuilder::<SerdeJson>::new(&limits);
    for _ in 0..max {
      let _t = builder.push::<Echo>(&mut ids, &["ok"]).expect("within max_batch");
    }
    assert_eq!(builder.call_ids.len(), max);
    assert!(builder.call_ids.capacity() <= max);

    let mut out = std::vec::Vec::new();
    let correlator = builder.finish(&mut out).expect("non-empty");

    let mut uncorr_body = std::string::String::from("[");
    let mut unexp_body = std::string::String::from("[");
    for idx in 0..max {
      if idx > 0 {
        uncorr_body.push(',');
        unexp_body.push(',');
      }
      uncorr_body.push_str(r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"bad"}}"#);
      unexp_body.push_str(r#"{"jsonrpc":"2.0","method":"notify"}"#);
    }
    uncorr_body.push(']');
    unexp_body.push(']');

    let uncorr = correlator
      .correlate(uncorr_body.as_bytes(), &Limits::new())
      .expect("null-id errors correlate");
    assert_eq!(uncorr.uncorrelated.len(), max);
    assert!(uncorr.uncorrelated.capacity() <= max);
    assert_eq!(uncorr.unexpected.capacity(), 0);
    assert!(uncorr.slots.capacity() <= max);

    let unexp = correlator
      .correlate(unexp_body.as_bytes(), &Limits::new())
      .expect("notifications correlate as unexpected");
    assert_eq!(unexp.unexpected.len(), max);
    assert!(unexp.unexpected.capacity() <= max);
    assert_eq!(unexp.uncorrelated.capacity(), 0);
    assert!(unexp.slots.capacity() <= max);
  }
}
