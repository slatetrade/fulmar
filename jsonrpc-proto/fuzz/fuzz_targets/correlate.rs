//! Fuzz: `Correlator::correlate` never panics and agrees with the independent
//! reference implementation across structured and raw reply shapes.
#![no_main]

#[allow(dead_code)]
#[path = "../../../tests/jsonrpc-oracle/src/reference.rs"]
mod reference;

use jsonrpc_proto::{BatchBuilder, IdAllocator, Limits, RpcMethod, SerdeJson};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};
use serde_json::Value;

struct AnyCall;

impl RpcMethod for AnyCall {
  const METHOD: &'static str = "m";
  type Params = ();
  type Output = Value;
}

fn pick_id_json(
  u: &mut Unstructured<'_>,
  call_ids: &[u64],
) -> libfuzzer_sys::arbitrary::Result<String> {
  if call_ids.is_empty() {
    return match u.int_in_range(0u8..=4)? {
      0 => Ok("null".to_owned()),
      1 => Ok("999".to_owned()),
      2 => Ok("\"1\"".to_owned()),
      3 => Ok("1.0".to_owned()),
      _ => Ok("1e0".to_owned()),
    };
  }
  let idx = u.choose_index(call_ids.len())?;
  let chosen = call_ids[idx];
  match u.int_in_range(0u8..=7)? {
    0 | 1 => Ok(chosen.to_string()),
    2 => Ok(format!("{chosen}.0")),
    3 => Ok(format!("{chosen}e0")),
    4 => Ok(format!("\"{chosen}\"")),
    5 => Ok("null".to_owned()),
    6 => Ok("999999".to_owned()),
    _ => Ok("\"other\"".to_owned()),
  }
}

fn build_element(
  u: &mut Unstructured<'_>,
  call_ids: &[u64],
) -> libfuzzer_sys::arbitrary::Result<String> {
  if u.int_in_range(0u8..=5)? == 0 {
    return match u.int_in_range(0u8..=2)? {
      0 => Ok("1".to_owned()),
      1 => Ok("\"str\"".to_owned()),
      _ => Ok("null".to_owned()),
    };
  }

  let mut fields = vec!["\"jsonrpc\":\"2.0\"".to_owned()];
  let has_id = u.arbitrary::<bool>()?;
  if has_id {
    let id_json = pick_id_json(u, call_ids)?;
    fields.push(format!("\"id\":{id_json}"));
  }
  if u.arbitrary::<bool>()? {
    fields.push("\"method\":\"m\"".to_owned());
  }
  match u.int_in_range(0u8..=3)? {
    0 => fields.push("\"result\":{\"ok\":1}".to_owned()),
    1 => fields.push("\"error\":{\"code\":-32000,\"message\":\"err\"}".to_owned()),
    2 => {
      fields.push("\"result\":1".to_owned());
      fields.push("\"error\":{\"code\":-32000,\"message\":\"err\"}".to_owned());
    }
    _ => {}
  }
  if u.arbitrary::<bool>()? {
    fields.push("\"x\":1".to_owned());
  }
  Ok(format!("{{{}}}", fields.join(",")))
}

fn build_body(
  u: &mut Unstructured<'_>,
  call_ids: &[u64],
  items: usize,
) -> libfuzzer_sys::arbitrary::Result<Vec<u8>> {
  if u.int_in_range(0u8..=3)? == 0 {
    let len = u.int_in_range(0usize..=256)?;
    return Ok(u.bytes(len)?.to_vec());
  }

  match u.int_in_range(0u8..=5)? {
    0 => Ok(Vec::new()),
    1 => Ok(b"[]".to_vec()),
    2 => {
      Ok(br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"rejected"}}"#.to_vec())
    }
    3 => Ok(br#"{"jsonrpc":"2.0","id":1,"result":1}"#.to_vec()),
    _ => {
      let max_elems = items.saturating_add(2).max(1);
      let count = u.int_in_range(1usize..=max_elems)?;
      let mut elems = Vec::with_capacity(count);
      for _ in 0..count {
        elems.push(build_element(u, call_ids)?);
      }
      Ok(format!("[{}]", elems.join(",")).into_bytes())
    }
  }
}

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  let Ok(calls) = u.int_in_range(0usize..=8) else {
    return;
  };
  let Ok(notifications) = u.int_in_range(0usize..=4) else {
    return;
  };
  let items = calls.saturating_add(notifications);
  if items == 0 {
    return;
  }

  let build_limits = Limits::new();
  let Ok(body) = build_body(&mut u, &call_ids_preview(calls), items) else {
    return;
  };

  for corr_limits in [
    Limits::new(),
    Limits::new().with_reject_unknown_members(true),
    Limits::new().with_max_batch(2),
  ] {
    let mut ids = IdAllocator::new();
    let mut builder = BatchBuilder::<SerdeJson>::new(&build_limits);
    let mut tickets = Vec::with_capacity(calls);
    for _ in 0..calls {
      tickets.push(
        builder
          .push::<AnyCall>(&mut ids, &())
          .expect("within max_batch"),
      );
    }
    for _ in 0..notifications {
      builder
        .push_notification::<AnyCall>(&())
        .expect("within max_batch");
    }
    let mut out = Vec::new();
    let correlator = builder.finish(&mut out).expect("non-empty batch");
    let call_ids: Vec<u64> = tickets.iter().map(|t| t.id()).collect();

    let actual = correlator.correlate(&body, &corr_limits);
    let expected = reference::reference_correlate(&call_ids, items, &body, &corr_limits);
    if expected != reference::CorrelationSummary::Skip {
      assert_eq!(
        reference::summarize_correlation::<AnyCall, SerdeJson>(&actual, tickets),
        expected
      );
    }
  }
});

fn call_ids_preview(calls: usize) -> Vec<u64> {
  (1..=u64::try_from(calls).unwrap_or(0)).collect()
}
