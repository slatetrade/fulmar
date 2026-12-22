//! `h1-proto` without `memspan`, on heads that vary. Each row parses and walks as its fixed row does.

use bench_common::{
  BenchCase,
  fixtures::{RequestOracle, ResponseOracle},
  varied::{self, Contender, Shape},
};
use h1_proto::{
  Connection, General, HeaderSlots, Item, ParseOptions, Server, StartLine, parse_request_head_into,
  parse_response_head_into,
};

use super::{check_conn_req, check_slots_req, check_slots_resp, target_bytes};

pub(crate) fn cases() -> Vec<BenchCase> {
  let mut out = Vec::new();
  for shape in varied::requests() {
    request_cases(&shape, &mut out);
  }
  response_cases(&varied::responses(), &mut out);
  out
}

fn request_cases(shape: &Shape, out: &mut Vec<BenchCase>) {
  let mut slots = HeaderSlots::<64>::new();
  out.push(varied::case(
    shape,
    Contender {
      id: "fulmar",
      implementation: "h1-proto HeaderSlots Strict (SWAR)",
      fulmar_variant: "swar_strict",
      scope_note: "",
    },
    |head| {
      check_slots_req(
        &RequestOracle::from_wire(head.to_vec()),
        ParseOptions::strict(),
      )
    },
    move |head| {
      let parsed = parse_request_head_into(head, &mut slots, ParseOptions::strict())
        .expect("slots strict")
        .expect("complete");
      let line = parsed.request_line();
      let mut acc = parsed.consumed() as u64
        + line.method.len() as u64
        + target_bytes(line.target).len() as u64;
      for f in parsed.headers() {
        acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
      }
      acc
    },
  ));

  out.push(varied::case(
    shape,
    Contender {
      id: "fulmar",
      implementation: "h1-proto Connection::handle + walk (SWAR)",
      fulmar_variant: "swar_conn_walk",
      scope_note: "stateful FSM + lazy walk",
    },
    |head| check_conn_req(&RequestOracle::from_wire(head.to_vec())),
    |head| {
      let mut connection = Connection::<Server, General>::new();
      let mut items = connection.handle(head);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Request(line),
          ..
        })) => {
          let mut acc = line.method.len() as u64 + target_bytes(line.target).len() as u64;
          for (k, v) in view.headers() {
            acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
          }
          acc
        }
        other => panic!("conn walk failed: {other:?}"),
      }
    },
  ));
}

fn response_cases(shape: &Shape, out: &mut Vec<BenchCase>) {
  let mut slots = HeaderSlots::<64>::new();
  out.push(varied::case(
    shape,
    Contender {
      id: "fulmar",
      implementation: "h1-proto HeaderSlots Strict (SWAR)",
      fulmar_variant: "swar_strict",
      scope_note: "",
    },
    |head| {
      check_slots_resp(
        &ResponseOracle::from_wire(head.to_vec()),
        ParseOptions::strict(),
      )
    },
    move |head| {
      let parsed = parse_response_head_into(head, &mut slots, ParseOptions::strict())
        .expect("slots resp strict")
        .expect("complete");
      let mut acc = parsed.consumed() as u64
        + u64::from(parsed.status_line().code)
        + parsed.status_line().reason.len() as u64;
      for f in parsed.headers() {
        acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
      }
      acc
    },
  ));
}
