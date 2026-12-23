//! `httparse` without SIMD, on heads that vary. Each row parses and walks as its fixed row does.

use bench_common::{
  BenchCase,
  fixtures::{RequestOracle, ResponseOracle},
  notes,
  varied::{self, Contender},
};

use super::{check_httparse_req, check_httparse_resp};

const CONTENDER: Contender = Contender {
  id: "httparse",
  implementation: "httparse scalar/SWAR (parse + walk, no_std)",
  fulmar_variant: "",
  scope_note: notes::HTTPARSE,
};

pub(crate) fn cases() -> Vec<BenchCase> {
  let mut out = Vec::new();
  for shape in varied::requests() {
    let mut fields = [httparse::EMPTY_HEADER; 64];
    out.push(varied::case(
      &shape,
      CONTENDER,
      |head| check_httparse_req(&RequestOracle::from_wire(head.to_vec())),
      move |head| {
        let mut parsed = httparse::Request::new(&mut fields);
        match parsed.parse(head) {
          Ok(httparse::Status::Complete(end)) => {
            let mut acc = end as u64
              + parsed.method.map_or(0, str::len) as u64
              + parsed.path.map_or(0, str::len) as u64;
            for f in parsed.headers.iter() {
              acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
            }
            acc
          }
          other => panic!("httparse scalar req parse failed: {other:?}"),
        }
      },
    ));
  }

  let mut fields = [httparse::EMPTY_HEADER; 64];
  out.push(varied::case(
    &varied::responses(),
    CONTENDER,
    |head| check_httparse_resp(&ResponseOracle::from_wire(head.to_vec())),
    move |head| {
      let mut parsed = httparse::Response::new(&mut fields);
      match parsed.parse(head) {
        Ok(httparse::Status::Complete(end)) => {
          let mut acc = end as u64
            + u64::from(parsed.code.unwrap_or(0))
            + parsed.reason.map_or(0, str::len) as u64;
          for f in parsed.headers.iter() {
            acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
          }
          acc
        }
        other => panic!("httparse scalar resp parse failed: {other:?}"),
      }
    },
  ));
  out
}
