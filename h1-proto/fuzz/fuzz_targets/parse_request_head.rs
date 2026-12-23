//! Fuzz: `parse_request_head_into` must never panic, must clear slots on
//! `None`/`Err`, must match `Connection` across all inputs, must preserve
//! `Target::Absolute` accessor totality, and must hand out only bytes of its
//! input, also under arbitrary `ParseOptions`, reused slots and slot capacities
//! of 0, 4 and 64.
#![no_main]

use core::fmt::Write;
use std::hint::black_box;

use h1_proto::{
  BodyFraming, Connection, Error, General, H1Error, HeaderSlots, Item, MAX_HEADERS, ParseOptions,
  ParsedRequestHead, Server, ServerTunnelRequest, StartLine, Target, Tunnel,
  parse_request_head_into,
};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

/// Where the `Debug` renderings go: they run, and nothing is allocated.
struct Sink;

impl Write for Sink {
  fn write_str(&mut self, text: &str) -> core::fmt::Result {
    let _ = black_box(text.bytes().fold(0u8, |acc, b| acc.wrapping_add(b)));
    Ok(())
  }
}

fn assert_subslice(outer: &[u8], inner: &[u8]) {
  let outer_range = outer.as_ptr_range();
  let inner_range = inner.as_ptr_range();
  assert!(
    inner_range.start.addr() >= outer_range.start.addr()
      && inner_range.end.addr() <= outer_range.end.addr()
  );
}

fn check_target_invariants(target: Target<'_>) {
  if let Target::Absolute { uri } = target {
    let scheme = target.scheme().expect("Target::Absolute has scheme");
    let authority = target.authority().expect("Target::Absolute has authority");
    let pq = target
      .path_and_query()
      .expect("Target::Absolute has path_and_query");
    assert!(!scheme.is_empty());
    assert!(!authority.is_empty());
    assert_eq!(format!("{scheme}://{authority}{pq}"), uri);
  }
}

fn exercise_parsed(input: &[u8], head: &ParsedRequestHead<'_, '_>) {
  assert!(head.consumed() <= input.len());
  assert!(!matches!(head.framing(), BodyFraming::ReadToClose));

  let line = head.request_line();
  check_target_invariants(line.target);
  assert_subslice(input, line.method.as_bytes());
  match line.target {
    Target::Origin { path_and_query } => assert_subslice(input, path_and_query.as_bytes()),
    Target::Absolute { uri } => assert_subslice(input, uri.as_bytes()),
    Target::Authority { host_port } => assert_subslice(input, host_port.as_bytes()),
    Target::Asterisk => {}
  }

  let count = head.header_count();
  let mut walked = 0usize;
  for field in head.headers() {
    assert_eq!(field.name().as_bytes(), field.name_bytes());
    assert_subslice(input, field.name_bytes());
    assert_subslice(input, field.value());
    let _ = write!(Sink, "{field:?}");
    walked += 1;
  }
  assert_eq!(walked, count);
  assert_eq!(head.headers().rev().count(), count);
  assert!((0..count).all(|i| head.get(i).is_some()));
  assert!(head.get(count).is_none());
  let _ = black_box(head.header("host"));
  let _ = black_box(head.header_all("x-a").count());
  let _ = write!(Sink, "{head:?}");
}

/// Parses under `options`, where `Connection` has no say: its limits are fixed.
fn check_options<const N: usize>(input: &[u8], slots: &mut HeaderSlots<N>, options: ParseOptions) {
  match parse_request_head_into(input, slots, options) {
    Ok(Some(head)) => exercise_parsed(input, &head),
    Ok(None) | Err(_) => assert!(slots.is_empty()),
  }
  assert_eq!(slots.clone().len(), slots.len());
}

fn count_skipped_crlfs(input: &[u8]) -> usize {
  let mut at = 0usize;
  let mut lines = 0usize;
  while lines < 4 && input.get(at..at + 2) == Some(b"\r\n") {
    at += 2;
    lines += 1;
  }
  at
}

fn assert_rebased_err_matches(stateless_err: &H1Error, conn_err: &H1Error, skip: usize) {
  match (stateless_err, conn_err) {
    (H1Error::Malformed(sd), H1Error::Malformed(cd))
      if sd.what() != "too many empty lines before the start-line" =>
    {
      assert_eq!(sd.what(), cd.what());
      assert_eq!(sd.at(), cd.at() + skip);
    }
    _ => assert_eq!(stateless_err, conn_err),
  }
}

fuzz_target!(|data: &[u8]| {
  let skip = count_skipped_crlfs(data);
  let mut strict_slots = HeaderSlots::<MAX_HEADERS>::new();
  match parse_request_head_into(data, &mut strict_slots, ParseOptions::strict()) {
    Ok(Some(head)) => {
      exercise_parsed(data, &head);

      if head.request_line().method == "CONNECT" {
        let mut tunnel = Connection::<Server, Tunnel>::new();
        match tunnel.handle_request(data) {
          Ok(ServerTunnelRequest::Connect { leftover, .. }) => {
            assert_eq!(data.len() - leftover.len(), head.consumed());
          }
          other => panic!("Tunnel disagreed with Strict CONNECT head: {other:?}"),
        }
      } else {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle(data);
        match items.next() {
          Ok(Some(Item::Head {
            line: StartLine::Request(req),
            ..
          })) => {
            assert_eq!(items.consumed(), head.consumed());
            assert_eq!(req.method, head.request_line().method);
            assert_eq!(req.target, head.request_line().target);
            assert_eq!(req.version, head.request_line().version);
          }
          other => panic!("Connection disagreed with Strict request head: {other:?}"),
        }
      }
    }
    Ok(None) => {
      assert!(strict_slots.is_empty());
    }
    Err(err) => {
      assert!(strict_slots.is_empty());
      let mut conn = Connection::<Server, General>::new();
      let mut items = conn.handle(data);
      match items.next() {
        Err(Error::Protocol(conn_err)) => {
          if conn_err == H1Error::Framing("CONNECT requires a Tunnel-mode connection") {
            let mut tunnel = Connection::<Server, Tunnel>::new();
            match tunnel.handle_request(data) {
              Err(Error::Protocol(tunnel_err)) => {
                assert_rebased_err_matches(&err, &tunnel_err, skip);
              }
              other => panic!("Tunnel accepted CONNECT rejected by Strict ({err:?}): {other:?}"),
            }
          } else {
            assert_rebased_err_matches(&err, &conn_err, skip);
          }
        }
        other => {
          panic!("Connection accepted input rejected by stateless parser ({err:?}): {other:?}")
        }
      }
    }
  }
  assert_eq!(strict_slots.clone().len(), strict_slots.len());

  // A second input under arbitrary options, first into the slots the parse above
  // may have filled.
  let mut u = Unstructured::new(data);
  if let (Ok(max_head), Ok(max_headers), Ok(leading), Ok(payload)) = (
    u.int_in_range(0usize..=70_000),
    u.int_in_range(0usize..=80),
    u.int_in_range(0usize..=8),
    u.arbitrary::<&[u8]>(),
  ) {
    let options = ParseOptions::strict()
      .with_max_head_bytes(max_head)
      .with_max_headers(max_headers)
      .with_leading_empty_lines(leading);
    check_options(payload, &mut strict_slots, options);
    check_options(payload, &mut HeaderSlots::<4>::new(), options);
    check_options(payload, &mut HeaderSlots::<0>::new(), options);
  }
});
