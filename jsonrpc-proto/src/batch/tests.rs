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
