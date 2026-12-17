use std::{collections::BTreeSet, fs, path::Path};

use jsonrpc_proto::{
  BatchBuilder, ErrorCode, Id, IdAllocator, Inbound, Limits, Message, Outcome, Refusal, RpcMethod,
  SerdeJson, classify,
};
use serde_json::Value;

use crate::reference::{
  CorrelationSummary, Summary, reference_classify, reference_correlate, summarize,
  summarize_correlation,
};

struct AnyCall;

impl RpcMethod for AnyCall {
  const METHOD: &'static str = "m";
  type Params = ();
  type Output = Value;
}

fn read_sorted_vectors(dir: &Path) -> Vec<(String, Vec<u8>)> {
  let mut paths = Vec::new();
  for entry in fs::read_dir(dir).expect("read vectors dir") {
    let entry = entry.expect("dir entry");
    let path = entry.path();
    if path.is_file() {
      paths.push(path);
    }
  }
  paths.sort();
  paths
    .into_iter()
    .map(|path| {
      let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("utf-8 filename")
        .to_owned();
      let bytes = fs::read(&path).expect("read vector bytes");
      (name, bytes)
    })
    .collect()
}

#[test]
fn fixed_vectors_agree() {
  let dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/classify"));
  let vectors = read_sorted_vectors(dir);
  assert_eq!(vectors.len(), 149);

  let configs = [
    Limits::new(),
    Limits::new().with_reject_unknown_members(true),
    Limits::new().with_max_batch(2),
  ];

  let mut skipped = BTreeSet::new();
  for (name, bytes) in &vectors {
    for limits in &configs {
      let actual = classify(bytes, limits);
      let expected = reference_classify(bytes, limits);
      if expected == Summary::Skip {
        skipped.insert(name.clone());
      } else {
        assert_eq!(
          summarize(&actual),
          expected,
          "vector `{name}` disagreed under {limits:?}"
        );
      }
    }
  }

  let expected_skipped: BTreeSet<String> = [
    "skip_private_escaped",
    "skip_private_num_batch",
    "skip_private_num_single",
    "skip_private_raw_batch",
    "skip_private_raw_single",
    "skip_surrogate_batch_key",
    "skip_surrogate_env_key",
    "skip_surrogate_err_key",
    "skip_surrogate_id",
    "skip_surrogate_method",
    "skip_surrogate_msg",
  ]
  .into_iter()
  .map(str::to_owned)
  .collect();
  assert_eq!(skipped, expected_skipped);
}

#[test]
fn correlation_vectors_agree() {
  let dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/correlation"));
  let vectors = read_sorted_vectors(dir);
  assert_eq!(vectors.len(), 19);

  let configs = [
    Limits::new(),
    Limits::new().with_reject_unknown_members(true),
    Limits::new().with_max_batch(2),
  ];

  let mut skipped = BTreeSet::new();
  for (name, bytes) in &vectors {
    for limits in &configs {
      let mut ids = IdAllocator::new();
      let mut builder = BatchBuilder::<SerdeJson>::new(&Limits::new());
      let tickets = vec![
        builder.push::<AnyCall>(&mut ids, &()).expect("call 1"),
        builder.push::<AnyCall>(&mut ids, &()).expect("call 2"),
        builder.push::<AnyCall>(&mut ids, &()).expect("call 3"),
      ];
      builder.push_notification::<AnyCall>(&()).expect("notif 4");
      let mut out = Vec::new();
      let correlator = builder.finish(&mut out).expect("finish");
      let call_ids: Vec<u64> = tickets.iter().map(|t| t.id()).collect();

      let actual = correlator.correlate(bytes, limits);
      let expected = reference_correlate(&call_ids, 4, bytes, limits);
      if expected == CorrelationSummary::Skip {
        skipped.insert(name.clone());
      } else {
        assert_eq!(
          summarize_correlation::<AnyCall, SerdeJson>(&actual, tickets),
          expected,
          "correlation vector `{name}` disagreed under {limits:?}"
        );
      }
    }

    // 0-call notification-only batch configuration
    let mut nbuilder = BatchBuilder::<SerdeJson>::new(&Limits::new());
    nbuilder.push_notification::<AnyCall>(&()).expect("n1");
    nbuilder.push_notification::<AnyCall>(&()).expect("n2");
    let mut nout = Vec::new();
    let ncorr = nbuilder.finish(&mut nout).expect("finish");
    let actual_n = ncorr.correlate(bytes, &Limits::new());
    let expected_n = reference_correlate(&[], 2, bytes, &Limits::new());
    if expected_n != CorrelationSummary::Skip {
      assert_eq!(
        summarize_correlation::<AnyCall, SerdeJson>(&actual_n, Vec::new()),
        expected_n,
        "notification correlation vector `{name}` disagreed"
      );
    }
  }

  let expected_skipped: BTreeSet<String> = ["skip_private_key_reply", "skip_surrogate_reply"]
    .into_iter()
    .map(str::to_owned)
    .collect();
  assert_eq!(skipped, expected_skipped);
}

#[test]
fn arbitrary_precision_changes_no_answer() {
  let limits = Limits::new();

  for (token, expected_u64) in [
    ("-0", None),
    ("1.0", None),
    ("1e0", None),
    ("18446744073709551615", Some(u64::MAX)),
    ("18446744073709551616", None),
  ] {
    let input = format!(r#"{{"jsonrpc":"2.0","id":{token},"method":"m"}}"#);
    match classify(input.as_bytes(), &limits).expect("numeric id accepted") {
      Inbound::Single(Message::Request {
        id: Id::Number(num),
        ..
      }) => {
        assert_eq!(num.as_str(), token);
        assert_eq!(num.as_u64(), expected_u64);
      }
      other => panic!("unexpected for id {token}: {other:?}"),
    }
  }

  match classify(
    br#"{"jsonrpc":"2.0","id":1,"error":{"code":-9223372036854775808,"message":"m"}}"#,
    &limits,
  )
  .expect("i64::MIN code accepted")
  {
    Inbound::Single(Message::Response {
      outcome: Outcome::Error(err),
      ..
    }) => assert_eq!(err.code(), ErrorCode::new(i64::MIN)),
    other => panic!("unexpected: {other:?}"),
  }

  assert_eq!(
    classify(
      br#"{"jsonrpc":"2.0","id":1,"error":{"code":9223372036854775808,"message":"m"}}"#,
      &limits,
    )
    .unwrap_err(),
    Refusal::ErrorCodeNotInteger
  );

  match classify(
    br#"{"jsonrpc":"2.0","id":1,"error":{"code":-0,"message":"m"}}"#,
    &limits,
  )
  .expect("-0 code accepted")
  {
    Inbound::Single(Message::Response {
      outcome: Outcome::Error(err),
      ..
    }) => assert_eq!(err.code(), ErrorCode::new(0)),
    other => panic!("unexpected: {other:?}"),
  }

  assert_eq!(
    classify(
      br#"{"jsonrpc":"2.0","id":1,"error":{"code":1.0,"message":"m"}}"#,
      &limits,
    )
    .unwrap_err(),
    Refusal::ErrorCodeNotInteger
  );
}

#[test]
fn generated_inputs_agree() {
  let limits = Limits::new();

  // 100,000-level deep result: classifier succeeds, reference hits recursion limit -> Skip
  let prefix = br#"{"jsonrpc":"2.0","id":1,"result":"#;
  let mut deep = Vec::with_capacity(prefix.len() + 200_000 + 1);
  deep.extend_from_slice(prefix);
  deep.resize(deep.len() + 100_000, b'[');
  deep.resize(deep.len() + 100_000, b']');
  deep.push(b'}');
  assert!(matches!(
    classify(&deep, &limits),
    Ok(Inbound::Single(Message::Response { .. }))
  ));
  assert_eq!(reference_classify(&deep, &limits), Summary::Skip);

  let make_batch = |count: usize, suffix: &str| -> Vec<u8> {
    let mut s = String::from("[");
    for idx in 0..count {
      if idx > 0 {
        s.push(',');
      }
      if idx + 1 == count && !suffix.is_empty() {
        s.push_str(suffix);
      } else {
        s.push_str(r#"{"jsonrpc":"2.0","method":"m"}"#);
      }
    }
    s.push(']');
    s.into_bytes()
  };

  for batch in [
    make_batch(128, ""),
    make_batch(129, ""),
    make_batch(129, r#"{"jsonrpc":"#),
  ] {
    let actual = classify(&batch, &limits);
    let expected = reference_classify(&batch, &limits);
    assert_eq!(summarize(&actual), expected);
  }
}
