//! What a driver gets from the parser on `main` today: `Connection`, at the revision that `Cargo.toml`
//! names. Requests only, because a client reads a response only after it has sent a request.

use std::hint::black_box;

use bench_common::{
  BenchCase, CaseMeta,
  fixtures::RequestOracle,
  varied::{self, Contender},
};
use h1_main::{Connection, General, Item, Server, StartLine, Target};

use super::{variants::requests, verify_ordered_headers};

const IMPLEMENTATION: &str = "main: Connection::handle + walk";
const VARIANT: &str = "main_conn_walk";
const SCOPE: &str = "stateful, validates the message as well";

fn path<'a>(target: &Target<'a>) -> &'a str {
  match target {
    Target::Origin { path_and_query } => *path_and_query,
    _ => "",
  }
}

#[inline(always)]
fn walk(input: &[u8]) -> u64 {
  let mut connection = Connection::<Server, General>::new();
  let mut items = connection.handle(input);
  let Ok(Some(Item::Head {
    view,
    line: StartLine::Request(line),
    ..
  })) = items.next()
  else {
    panic!("main refused the head");
  };
  let mut acc = line.method.len() as u64 + path(&line.target).len() as u64;
  for (name, value) in view.headers() {
    acc = acc.wrapping_add(name.len() as u64 + value.len() as u64);
  }
  acc
}

fn check(input: &[u8]) -> Result<(), String> {
  let oracle = RequestOracle::from_wire(input.to_vec());
  let mut connection = Connection::<Server, General>::new();
  let mut items = connection.handle(input);
  let Ok(Some(Item::Head {
    view,
    line: StartLine::Request(line),
    ..
  })) = items.next()
  else {
    return Err(String::from("main refused the head"));
  };
  if line.method != oracle.method.as_str() || path(&line.target) != oracle.target.as_str() {
    return Err(String::from("request line mismatch"));
  }
  verify_ordered_headers(
    oracle.headers.len(),
    oracle.ordered_hash,
    view.headers().map(|(name, value)| (name.as_bytes(), value)),
  )
}

pub(crate) fn cases() -> Vec<BenchCase> {
  let mut cases = Vec::new();
  for head in requests() {
    let input = head.input;
    cases.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: head.workload_id,
        workload_label: head.workload_label,
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes: input.len(),
        implementation: IMPLEMENTATION,
        is_fulmar: true,
        fulmar_variant: VARIANT,
        is_reference_floor: false,
        scope_note: SCOPE,
      },
      check: Box::new(move || check(input)),
      run: Box::new(move || walk(black_box(input))),
    });
  }
  for shape in &varied::requests() {
    let contender = Contender {
      id: "fulmar",
      implementation: IMPLEMENTATION,
      fulmar_variant: VARIANT,
      scope_note: SCOPE,
    };
    cases.push(varied::case(shape, contender, check, walk));
  }
  cases
}
