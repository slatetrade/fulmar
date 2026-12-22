//! The candidate and what is made from it, next to the base, on the fixed heads and on the varied
//! ones. No other contender stands in these two groups.

use std::hint::black_box;

use bench_common::{
  BenchCase,
  fixtures::{
    CLASSIC_HTTPARSE, GET_BROWSER_SRC, MINIMAL_API_GET, REQUEST_FIELDS_SRC, RESPONSE_SRC,
    normalize_crlf_head,
  },
  varied::{self, Shape},
};
use bench_h1_index::{
  Storage, Tier, TierKind,
  variant::{Base, Candidate, Variant, Visit, visit_candidates},
};

use super::index_first::{
  VARIANT, check_request, check_request_at, check_response, check_response_at, request_case,
  response_case, walk_request, walk_request_at, walk_response, walk_response_at,
};

pub(crate) struct Head {
  pub(crate) workload_id: &'static str,
  pub(crate) workload_label: &'static str,
  pub(crate) input: &'static [u8],
}

/// The four fixed requests.
pub(crate) fn requests() -> [Head; 4] {
  let head = |workload_id: &'static str, workload_label: &'static str, input: &'static [u8]| Head {
    workload_id,
    workload_label,
    input,
  };
  [
    head(
      "1a_get_browser",
      "1a. get_browser (658 B, 14h)",
      normalize_crlf_head(GET_BROWSER_SRC).leak(),
    ),
    head(
      "1b_request_fields",
      "1b. request_fields (4,096 B, 40h)",
      normalize_crlf_head(REQUEST_FIELDS_SRC).leak(),
    ),
    head(
      "1d_classic_httparse",
      "1d. Classic httparse (720 B, 9h)",
      CLASSIC_HTTPARSE,
    ),
    head(
      "1e_minimal_api_get",
      "1e. Minimal API GET (110 B, 4h)",
      MINIMAL_API_GET,
    ),
  ]
}

struct Rows {
  requests: [Head; 4],
  response: Head,
  varied_requests: [Shape; 4],
  varied_responses: Shape,
  cases: Vec<BenchCase>,
}

const FIXED: &str = "index_variants";
const VARIED: &str = "index_variants_varied";

impl Rows {
  fn add(&mut self, mut case: BenchCase, group: &'static str, name: &'static str) {
    case.meta.operation_group = group;
    case.meta.implementation = name;
    self.cases.push(case);
  }

  /// The candidate on the AVX2 tier of a CPU that has AVX-512: what the wider vectors are worth.
  fn add_narrow(&mut self) {
    let tier = Tier::current().at_most(TierKind::Avx2);
    if Tier::current().kind() != TierKind::Avx512 || tier.kind() != TierKind::Avx2 {
      return;
    }
    let name = "candidate on the AVX2 tier";
    let mut cases = Vec::new();
    for head in &self.requests {
      let input = head.input;
      let mut storage = Storage::new();
      let mut case = request_case::<Candidate>(head.workload_id, head.workload_label, input);
      case.check = Box::new(move || check_request_at::<Candidate>(tier, input));
      case.run =
        Box::new(move || walk_request_at::<Candidate>(tier, black_box(input), &mut storage));
      cases.push((case, FIXED));
    }
    let head = &self.response;
    let input = head.input;
    let mut storage = Storage::new();
    let mut case = response_case::<Candidate>(head.workload_id, head.workload_label, input);
    case.check = Box::new(move || check_response_at::<Candidate>(tier, input));
    case.run =
      Box::new(move || walk_response_at::<Candidate>(tier, black_box(input), &mut storage));
    cases.push((case, FIXED));
    for shape in &self.varied_requests {
      let mut storage = Storage::new();
      let case = varied::case(
        shape,
        super::varied::fulmar(name, VARIANT),
        move |head| check_request_at::<Candidate>(tier, head),
        move |head| walk_request_at::<Candidate>(tier, head, &mut storage),
      );
      cases.push((case, VARIED));
    }
    let mut storage = Storage::new();
    let case = varied::case(
      &self.varied_responses,
      super::varied::fulmar(name, VARIANT),
      move |head| check_response_at::<Candidate>(tier, head),
      move |head| walk_response_at::<Candidate>(tier, head, &mut storage),
    );
    cases.push((case, VARIED));
    for (case, group) in cases {
      self.add(case, group, name);
    }
  }
}

impl Visit for Rows {
  fn visit<V: Variant>(&mut self) {
    let mut fixed: Vec<_> = self
      .requests
      .iter()
      .map(|head| request_case::<V>(head.workload_id, head.workload_label, head.input))
      .collect();
    let head = &self.response;
    fixed.push(response_case::<V>(
      head.workload_id,
      head.workload_label,
      head.input,
    ));
    let mut on_varied: Vec<_> = self
      .varied_requests
      .iter()
      .map(|shape| {
        let mut storage = Storage::new();
        varied::case(
          shape,
          super::varied::fulmar(V::NAME, VARIANT),
          |head| check_request::<V>(head),
          move |head| walk_request::<V>(head, &mut storage),
        )
      })
      .collect();
    let mut storage = Storage::new();
    on_varied.push(varied::case(
      &self.varied_responses,
      super::varied::fulmar(V::NAME, VARIANT),
      |head| check_response::<V>(head),
      move |head| walk_response::<V>(head, &mut storage),
    ));
    for case in fixed {
      self.add(case, FIXED, V::NAME);
    }
    for case in on_varied {
      self.add(case, VARIED, V::NAME);
    }
  }
}

pub(crate) fn cases() -> Vec<BenchCase> {
  let mut rows = Rows {
    requests: requests(),
    response: Head {
      workload_id: "1c_response",
      workload_label: "1c. response (471 B, 12h)",
      input: normalize_crlf_head(RESPONSE_SRC).leak(),
    },
    varied_requests: varied::requests(),
    varied_responses: varied::responses(),
    cases: Vec::new(),
  };
  rows.visit::<Base>();
  visit_candidates(Tier::current().kind(), &mut rows);
  rows.add_narrow();
  rows.cases
}
