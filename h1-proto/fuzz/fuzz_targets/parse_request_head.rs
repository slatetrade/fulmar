//! Fuzz: `parse_request_head_into` in both `Strict` and `Relaxed` modes must
//! never panic, must clear slots on `None`/`Err`, must match `Connection` in
//! `Strict` mode, and must preserve `Target::Absolute` accessor totality in
//! `Relaxed` mode.
#![no_main]

use h1_proto::{
  BodyFraming, Connection, Error, General, H1Error, HeadValidation, HeaderSlots, Item, MAX_HEADERS,
  ParseOptions, Server, ServerTunnelRequest, StartLine, Target, Tunnel, parse_request_head_into,
};
use libfuzzer_sys::fuzz_target;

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
      assert!(head.consumed() <= data.len());
      assert_eq!(head.validation(), HeadValidation::Strict);
      let framing = head.framing().expect("Strict request carries BodyFraming");
      assert!(!matches!(framing, BodyFraming::ReadToClose));
      check_target_invariants(head.request_line().target);
      assert_eq!(head.headers().count(), head.header_count());
      let _ = head.header("host");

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
        other => panic!("Connection accepted input rejected by Strict ({err:?}): {other:?}"),
      }
    }
  }

  let mut relaxed_slots = HeaderSlots::<MAX_HEADERS>::new();
  match parse_request_head_into(data, &mut relaxed_slots, ParseOptions::relaxed()) {
    Ok(Some(head)) => {
      assert!(head.consumed() <= data.len());
      assert_eq!(head.validation(), HeadValidation::Relaxed);
      assert_eq!(head.framing(), None);
      check_target_invariants(head.request_line().target);
      assert_eq!(head.headers().count(), head.header_count());
      let _ = head.header("host");
    }
    Ok(None) | Err(_) => {
      assert!(relaxed_slots.is_empty());
    }
  }
});
