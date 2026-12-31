use super::{NO_ERROR, REQUEST_REJECTED, VERSION_FALLBACK, judge};
use crate::engine::facts::{End, Facts};
use fulmar_proto::{ErrorKind, Limit, Phase, RetryClass};

const P: RetryClass = RetryClass::Unprocessed;
const U: RetryClass = RetryClass::Unknown;

/// What has ended the request; its name; the peer's code; and its class: when nothing of it had
/// left, when something had, and when a head of an answer had come too.
type Row = (End, ErrorKind, Option<u64>, [RetryClass; 3]);

#[rustfmt::skip]
const TABLE: [Row; 35] = [
  (End::HeadRefused, ErrorKind::InvalidMessage, None, [P, U, U]),
  (End::Clock(Phase::PoolWait), ErrorKind::Timeout(Phase::PoolWait), None, [P, U, U]),
  (End::Clock(Phase::Total), ErrorKind::Timeout(Phase::Total), None, [P, U, U]),
  (End::Clock(Phase::ResponseHead), ErrorKind::Timeout(Phase::ResponseHead), None, [P, U, U]),
  (End::Clock(Phase::Body), ErrorKind::Timeout(Phase::Body), None, [P, U, U]),
  (End::Clock(Phase::Write), ErrorKind::Timeout(Phase::Write), None, [P, U, U]),
  (End::Clock(Phase::Drain), ErrorKind::Timeout(Phase::Drain), None, [P, U, U]),
  (End::ShutDown, ErrorKind::ShutDown, None, [P, U, U]),
  (End::OwnReset, ErrorKind::Closed, None, [P, U, U]),
  (End::BodyWrong, ErrorKind::BodySource, None, [P, U, U]),
  (End::AnswerRefused(ErrorKind::Refused(Limit::Head)), ErrorKind::Refused(Limit::Head), None, [P, U, U]),
  (End::AnswerRefused(ErrorKind::Refused(Limit::Body)), ErrorKind::Refused(Limit::Body), None, [P, U, U]),
  (End::AnswerRefused(ErrorKind::Protocol), ErrorKind::Protocol, None, [P, U, U]),
  (End::AnswerRefused(ErrorKind::Internal), ErrorKind::Internal, None, [P, U, U]),
  // The peer's word about this request.
  (End::GoAway, ErrorKind::Closed, Some(NO_ERROR), [P, P, U]),
  (End::StreamReset(REQUEST_REJECTED), ErrorKind::Reset, Some(0x010b), [P, P, U]),
  // Any other word about it says nothing of what was done.
  (End::StreamReset(VERSION_FALLBACK), ErrorKind::OtherVersion, Some(0x0110), [P, U, U]),
  (End::StreamReset(NO_ERROR), ErrorKind::Reset, Some(0x0100), [P, U, U]),
  (End::StreamReset(0x0102), ErrorKind::Reset, Some(0x0102), [P, U, U]),
  (End::StreamReset(0x010c), ErrorKind::Reset, Some(0x010c), [P, U, U]),
  (End::StreamReset(0), ErrorKind::Reset, Some(0), [P, U, U]),
  (End::StreamReset((1 << 62) - 1), ErrorKind::Reset, Some((1 << 62) - 1), [P, U, U]),
  (End::Attempt(ErrorKind::Connect), ErrorKind::Connect, None, [P, U, U]),
  (End::Attempt(ErrorKind::Tls), ErrorKind::Tls, None, [P, U, U]),
  (End::Attempt(ErrorKind::Timeout(Phase::Connect)), ErrorKind::Timeout(Phase::Connect), None, [P, U, U]),
  // The same codes on the connection speak of no request in particular.
  (End::PeerClosed(NO_ERROR), ErrorKind::Closed, Some(0x0100), [P, U, U]),
  (End::PeerClosed(REQUEST_REJECTED), ErrorKind::Closed, Some(0x010b), [P, U, U]),
  (End::PeerClosed(VERSION_FALLBACK), ErrorKind::OtherVersion, Some(0x0110), [P, U, U]),
  (End::PeerClosed(0x0102), ErrorKind::Closed, Some(0x0102), [P, U, U]),
  (End::IdleTimeout, ErrorKind::Closed, None, [P, U, U]),
  (End::StatelessReset, ErrorKind::Closed, None, [P, U, U]),
  (End::Transport, ErrorKind::Closed, None, [P, U, U]),
  (End::OwnClose(ErrorKind::Protocol), ErrorKind::Protocol, None, [P, U, U]),
  (End::OwnClose(ErrorKind::Closed), ErrorKind::Closed, None, [P, U, U]),
  (End::OwnClose(ErrorKind::Internal), ErrorKind::Internal, None, [P, U, U]),
];

/// Every row with every combination of the four facts.
#[test]
fn every_combination() {
  for (end, kind, code, classes) in TABLE {
    for bits in 0..16_u8 {
      let facts = Facts {
        end,
        to_quic: bits & 1 != 0,
        answered: bits & 2 != 0,
        was_idle: bits & 4 != 0,
        heard: bits & 8 != 0,
      };
      let verdict = judge(&facts);
      assert_eq!((verdict.kind, verdict.code), (kind, code), "{facts:?}");

      let silent = matches!(end, End::IdleTimeout | End::StatelessReset);
      let was_forgotten = facts.was_idle && !facts.heard && !facts.answered;
      let class = match (facts.to_quic, facts.answered) {
        (false, _) => classes[0],
        (true, false) if silent && was_forgotten => RetryClass::IdleClosed,
        (true, false) => classes[1],
        (true, true) => classes[2],
      };
      assert_eq!(verdict.class, class, "{facts:?}");
    }
  }
}

use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    Client, ClientConfig, Code, Engine, Event, RequestSettings, Server, ServerConfig, ShardId,
    Stage, StreamKey,
    tests::{
      Ed25519Certs, SERVER_NAME, addr, client_addr, connect_pair, default_test_limits,
      deliver_arrival, drive_pair, fast_provider, flush_engine, make_req,
      peer::{
        BarePeer, connect_client_to_peer, drive_with_peer, encode_data, encode_frame,
        encode_headers_frame, encode_response_headers, push_varint,
      },
    },
  },
  quic::{IdleTimeout, VarInt},
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{BodyLength, Bytes, Method, Request, ResponseHead, StatusCode, Timeouts};
use h3_proto::Role;
use quic_sim::{Plan, SimNet};
use std::{
  collections::BTreeMap, error::Error as StdError, fs, net::SocketAddr, path::Path, sync::Arc,
  time::Instant,
};

fn encode_goaway(id: u64) -> Vec<u8> {
  let mut payload = Vec::new();
  push_varint(&mut payload, id);
  encode_frame(0x07, &payload)
}

fn make_client_cfg(
  certs: &Ed25519Certs,
  limits: Limits,
  timeouts: Timeouts,
  keep_alive: Option<Duration>,
) -> Arc<ClientConfig> {
  ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(limits)
      .with_timeouts(timeouts)
      .with_keep_alive(keep_alive)
      .isolate_panics(false),
  )
  .unwrap()
}

fn make_server_cfg(
  certs: &Ed25519Certs,
  limits: Limits,
  timeouts: Timeouts,
  secret: Option<[u8; 32]>,
) -> Arc<ServerConfig> {
  let mut opts = ServerOptions::new(Arc::new(certs.server.clone()))
    .with_limits(limits)
    .with_timeouts(timeouts)
    .isolate_panics(false);
  if let Some(s) = secret {
    opts = opts.with_secret(s).with_stateless_resets(true);
  }
  ServerConfig::new(opts).unwrap()
}

fn drive_to_time_with_peer<Ro: Role>(
  net: &mut SimNet,
  (engine, eng_addr): (&mut Engine<Ro>, SocketAddr),
  peer: &mut BarePeer,
  target: Instant,
  events: &mut Vec<Event>,
  mut stop: impl FnMut(&mut Engine<Ro>, &mut BarePeer, &[Event]) -> bool,
) {
  let mut buf = Vec::with_capacity(16_384);
  drive_with_peer(
    net,
    (engine, eng_addr),
    peer,
    target,
    events,
    |e, p, evs| stop(e, p, evs),
  );
  if stop(engine, peer, events) {
    return;
  }
  if net.now() < target {
    let arrivals = net.advance(target);
    for a in &arrivals {
      if a.to() == eng_addr {
        deliver_arrival(engine, target, a);
      } else if a.to() == peer.local {
        peer.handle_datagram(target, a.from(), a.data());
      }
    }
    if engine.poll_timeout().is_some_and(|t| t <= target) {
      engine.handle_timeout(target);
    }
    if peer.poll_timeout().is_some_and(|t| t <= target) {
      peer.handle_timeout(target);
    }
    flush_engine(engine, eng_addr, net, 10, &mut buf);
    peer.flush(net);
    while let Some(ev) = engine.poll_event() {
      events.push(ev);
    }
  }
}

fn drive_to_time_pair(
  net: &mut SimNet,
  (client, ca): (&mut Engine<Client>, SocketAddr),
  (server, sa): (&mut Engine<Server>, SocketAddr),
  target: Instant,
  (ce, se): (&mut Vec<Event>, &mut Vec<Event>),
  mut stop: impl FnMut(&mut Engine<Client>, &mut Engine<Server>, &[Event], &[Event]) -> bool,
) {
  let mut buf = Vec::with_capacity(16_384);
  drive_pair(
    net,
    (client, ca),
    (server, sa),
    target,
    (ce, se),
    |c, s, c_ev, s_ev| stop(c, s, c_ev, s_ev),
  );
  if stop(client, server, ce, se) {
    return;
  }
  if net.now() < target {
    let arrivals = net.advance(target);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(client, target, a);
      } else if a.to() == sa {
        deliver_arrival(server, target, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= target) {
      client.handle_timeout(target);
    }
    if server.poll_timeout().is_some_and(|t| t <= target) {
      server.handle_timeout(target);
    }
    flush_engine(client, ca, net, 10, &mut buf);
    flush_engine(server, sa, net, 10, &mut buf);
    while let Some(ev) = client.poll_event() {
      ce.push(ev);
    }
    while let Some(ev) = server.poll_event() {
      se.push(ev);
    }
  }
}

fn make_req_with_pad(uri: &str, pad_len: usize) -> fulmar_proto::RequestHead {
  Request::new(Method::GET, uri)
    .unwrap()
    .with_field("x-pad", "x".repeat(pad_len))
    .unwrap()
    .into_parts()
    .0
}

fn strip_line_comment(line: &str) -> &str {
  line.split("//").next().unwrap_or("")
}

fn extract_fn_name(code: &str) -> Option<&str> {
  let pos = code.find("fn ")?;
  let before = &code[..pos];
  // Ignore function pointer types (`fn(...)`) and strings.
  if before.ends_with(':') || before.ends_with('(') || before.ends_with(',') {
    return None;
  }
  let rest = &code[pos + 3..];
  let name = rest.split(['(', '<', ' ']).next()?;
  if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
    Some(name)
  } else {
    None
  }
}

/// Verifies source invariants: `class.rs` has no `_ =>`; across all other production files of
/// `src/engine`, `RetryClass::IdleClosed` appears nowhere and `RetryClass::Unprocessed` appears
/// only in `closed_error` (`Event::Closed`), `connect`, `request`, and `new`.
#[test]
fn one_place_judges() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let class_rs = fs::read_to_string(manifest_dir.join("src/engine/class.rs")).unwrap();
  for (idx, raw) in class_rs.lines().enumerate() {
    let code = strip_line_comment(raw);
    assert!(
      !code.contains("_ =>"),
      "class.rs:{} must not contain wildcard `_ =>`: {raw}",
      idx + 1
    );
  }

  let mut files = vec![manifest_dir.join("src/engine.rs")];
  for entry in fs::read_dir(manifest_dir.join("src/engine")).unwrap() {
    let path = entry.unwrap().path();
    if path.is_file()
      && path.extension().and_then(|e| e.to_str()) == Some("rs")
      && path.file_name().and_then(|n| n.to_str()) != Some("class.rs")
    {
      files.push(path);
    }
  }

  let allowed_fns = ["closed_error", "connect", "request", "new"];
  for path in files {
    let src = fs::read_to_string(&path).unwrap();
    let mut current_fn = String::new();
    for (idx, raw) in src.lines().enumerate() {
      let code = strip_line_comment(raw);
      if let Some(name) = extract_fn_name(code) {
        current_fn.clear();
        current_fn.push_str(name);
      }
      assert!(
        !code.contains("RetryClass::IdleClosed"),
        "{}:{} must not mention RetryClass::IdleClosed outside class.rs",
        path.display(),
        idx + 1
      );
      if code.contains("RetryClass::Unprocessed") {
        assert!(
          allowed_fns.contains(&current_fn.as_str()),
          "{}:{} has RetryClass::Unprocessed inside `{current_fn}` (allowed only in {allowed_fns:?})",
          path.display(),
          idx + 1
        );
      }
    }
  }
}

/// X1: no byte went to QUIC; a clock, limit, or head refusal ended the request -> `Unprocessed`.
#[test]
fn row_x1() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let c_limits = default_test_limits(false).with_max_queued(1);
  let c_timeouts = Timeouts::client().with_pool_wait(Some(Duration::from_secs(2)));
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, c_limits, c_timeouts, None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5001, start);
  let ca = client_addr(1);
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_concurrent_bidi_streams(VarInt::from_u32(1));
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[(0x06, 256)]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| c.get(cid).is_some_and(|conn| conn.peer_settings_received),
  );

  // 1a. Refused immediately by request() (past deadline).
  let past = net
    .now()
    .checked_sub(Duration::from_secs(1))
    .unwrap_or(start);
  let err_dl = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/past"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_deadline(past),
    )
    .unwrap_err();
  assert_eq!(
    (
      err_dl.error().kind(),
      err_dl.error().retry_class(),
      err_dl.error().code()
    ),
    (
      ErrorKind::Timeout(Phase::Total),
      RetryClass::Unprocessed,
      None
    )
  );

  // 1b. Open stream 0 to occupy the sole bidi slot, then queue k_wait (PoolWait) and overflow queue (PoolFull).
  let k0 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/hold"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi0 = peer.opened_bi.pop_front().unwrap();

  let k_wait = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/wait"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let err_full = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/full"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap_err();
  assert_eq!(
    (
      err_full.error().kind(),
      err_full.error().retry_class(),
      err_full.error().code()
    ),
    (ErrorKind::PoolFull, RetryClass::Unprocessed, None)
  );

  let target = net.now() + Duration::from_secs(3);
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    target,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_wait))
    },
  );
  let f_pw = client.failure(k_wait).unwrap();
  assert_eq!(
    (
      f_pw.error().kind(),
      f_pw.error().retry_class(),
      f_pw.error().code()
    ),
    (
      ErrorKind::Timeout(Phase::PoolWait),
      RetryClass::Unprocessed,
      None
    )
  );
  client.release(net.now(), k_wait);

  // 1c. Free stream 0 and send oversized head -> open_queued refuses head (HeadRefused -> InvalidMessage, Unprocessed).
  peer
    .write(bidi0, &encode_response_headers(b"200", Some(0)))
    .unwrap();
  peer.finish(bidi0);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == k0)),
  );
  let _ = client.take_response(k0);
  client.release(net.now(), k0);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| c.free_streams(cid) > 0,
  );

  let k_big = client
    .request(
      net.now(),
      cid,
      make_req_with_pad("https://localhost/big", 200),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_big))
    },
  );
  let f_hr = client.failure(k_big).unwrap();
  assert_eq!(
    (
      f_hr.error().kind(),
      f_hr.error().retry_class(),
      f_hr.error().code()
    ),
    (ErrorKind::InvalidMessage, RetryClass::Unprocessed, None)
  );
  assert!(f_hr.error().source().is_some());
  client.release(net.now(), k_big);
}

/// X2: no byte went to QUIC and the connection ended or takes no new request -> `Unprocessed`;
/// `H3_VERSION_FALLBACK` gives `OtherVersion`; `OwnClose(Protocol)` gives `Closed` with source.
#[test]
fn row_x2() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // 2a. Peer closes with H3_VERSION_FALLBACK while a request waits in the queue.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(5002, start);
    let ca = client_addr(2);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let k0 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x2-hold"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let k_q = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x2-queued"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    peer.close_app(net.now(), VERSION_FALLBACK);
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k_q))
      },
    );
    let fq = client.failure(k_q).unwrap();
    assert_eq!(
      (
        fq.error().kind(),
        fq.error().retry_class(),
        fq.error().code()
      ),
      (
        ErrorKind::OtherVersion,
        RetryClass::Unprocessed,
        Some(VERSION_FALLBACK)
      )
    );
    assert!(fq.error().source().is_some());

    // Subsequent request() while connection is closing/leaving also returns OtherVersion, Unprocessed!
    let ref_after = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x2-later"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap_err();
    assert_eq!(
      (
        ref_after.error().kind(),
        ref_after.error().retry_class(),
        ref_after.error().code()
      ),
      (
        ErrorKind::OtherVersion,
        RetryClass::Unprocessed,
        Some(VERSION_FALLBACK)
      )
    );
    assert!(ref_after.error().source().is_some());
    client.release(net.now(), k_q);
    client.release(net.now(), k0);
  }

  // 2b. We close on peer protocol violation (`OwnClose(Protocol)`) while a request waits:
  // substituted with `End::Transport` -> `(Closed, Unprocessed, None)` with connection source!
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(5012, start);
    let ca = client_addr(12);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let (ctrl_id, _, _) = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let k0 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x2-p-hold"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let k_q = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x2-p-queued"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    // Send DATA frame (0x00) on control stream -> RFC 9114 H3_FRAME_UNEXPECTED -> OwnClose(Protocol).
    peer.write(ctrl_id, &encode_data(b"illegal")).unwrap();
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k_q))
      },
    );
    let fq = client.failure(k_q).unwrap();
    assert_eq!(
      (
        fq.error().kind(),
        fq.error().retry_class(),
        fq.error().code()
      ),
      (ErrorKind::Closed, RetryClass::Unprocessed, None)
    );
    assert!(fq.error().source().is_some());

    let ref_after = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x2-p-later"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap_err();
    assert_eq!(
      (
        ref_after.error().kind(),
        ref_after.error().retry_class(),
        ref_after.error().code()
      ),
      (ErrorKind::Closed, RetryClass::Unprocessed, None)
    );
    assert!(ref_after.error().source().is_some());

    // Meanwhile the already-sent request k0 got `Protocol`, `Unknown` (not substituted)!
    let f0 = client.failure(k0).unwrap();
    assert_eq!(
      (
        f0.error().kind(),
        f0.error().retry_class(),
        f0.error().code()
      ),
      (ErrorKind::Protocol, RetryClass::Unknown, None)
    );
    client.release(net.now(), k_q);
    client.release(net.now(), k0);
  }
}

/// X3: connection never became `Ready`, no early data was sent -> `Unprocessed`, `Attempt` kind.
#[test]
fn row_x3() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let c_timeouts = Timeouts::client().with_connect(Some(Duration::from_secs(2)));
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
    false,
    start,
  )
  .unwrap();
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();
  assert_eq!(client.stage(cid), Stage::Handshake);

  let key = client
    .request(
      start,
      cid,
      make_req(Method::GET, "https://localhost/x3"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  // Connect timer fires at +2 s before handshake completes.
  client.handle_timeout(start + Duration::from_secs(2));
  let mut saw_failed = false;
  while let Some(ev) = client.poll_event() {
    if matches!(ev, Event::Failed(k) if k == key) {
      saw_failed = true;
    }
  }
  assert!(saw_failed);
  let fail = client.failure(key).unwrap();
  assert_eq!(
    (
      fail.error().kind(),
      fail.error().retry_class(),
      fail.error().code()
    ),
    (
      ErrorKind::Timeout(Phase::Connect),
      RetryClass::Unprocessed,
      None
    )
  );
  assert!(fail.error().source().is_some());
  client.release(start + Duration::from_secs(2), key);
}

/// X4: early data sent before `Connected`, connection ended before handshake finished -> `Unknown`.
#[test]
fn row_x4() {
  for kind in [
    ErrorKind::Connect,
    ErrorKind::Tls,
    ErrorKind::Timeout(Phase::Connect),
  ] {
    let v = judge(&Facts {
      end: End::Attempt(kind),
      to_quic: true,
      answered: false,
      was_idle: false,
      heard: false,
    });
    assert_eq!((v.kind, v.class, v.code), (kind, RetryClass::Unknown, None));
  }
}

/// X5: stream ID at or above GOAWAY ID -> `(Closed, Unprocessed, Some(0x0100))` if unanswered,
/// `(Closed, Unknown, Some(0x0100))` if answered in part (103).
#[test]
fn row_x5() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5005, start);
  let ca = client_addr(5);
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let (ctrl_id, _, _) = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();

  let k_unans = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/x5-unans"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k_ans = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/x5-ans"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let _b0 = peer.opened_bi.pop_front().unwrap();
  let b1 = peer.opened_bi.pop_front().unwrap();

  // Send 103 Early Hints on stream 4 (`k_ans`) so `answered == true`, then GOAWAY(0) excluding both!
  peer
    .write(b1, &encode_response_headers(b"103", None))
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Head(k) if *k == k_ans))
    },
  );
  let _ = client.take_response(k_ans);
  evs.clear();

  peer.write(ctrl_id, &encode_goaway(0)).unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_unans))
        && e
          .iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k_ans))
    },
  );

  let f0 = client.failure(k_unans).unwrap();
  assert_eq!(
    (
      f0.error().kind(),
      f0.error().retry_class(),
      f0.error().code()
    ),
    (ErrorKind::Closed, RetryClass::Unprocessed, Some(NO_ERROR))
  );
  let f1 = client.failure(k_ans).unwrap();
  assert_eq!(
    (
      f1.error().kind(),
      f1.error().retry_class(),
      f1.error().code()
    ),
    (ErrorKind::Closed, RetryClass::Unknown, Some(NO_ERROR))
  );
  client.release(net.now(), k_unans);
  client.release(net.now(), k_ans);
}

/// X6: server resets stream with `H3_REQUEST_REJECTED` -> `Unprocessed` if unanswered, `Unknown`
/// after a 103 interim head.
#[test]
fn row_x6() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5006, start);
  let ca = client_addr(6);
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();

  let k0 = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/x6-0"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k1 = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/x6-1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let b0 = peer.opened_bi.pop_front().unwrap();
  let b1 = peer.opened_bi.pop_front().unwrap();

  peer.reset(b0, REQUEST_REJECTED);
  peer
    .write(b1, &encode_response_headers(b"103", None))
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == k1)),
  );
  peer.reset(b1, REQUEST_REJECTED);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k0))
        && e
          .iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k1))
    },
  );

  let f0 = client.failure(k0).unwrap();
  assert_eq!(
    (
      f0.error().kind(),
      f0.error().retry_class(),
      f0.error().code()
    ),
    (
      ErrorKind::Reset,
      RetryClass::Unprocessed,
      Some(REQUEST_REJECTED)
    )
  );
  let f1 = client.failure(k1).unwrap();
  assert_eq!(
    (
      f1.error().kind(),
      f1.error().retry_class(),
      f1.error().code()
    ),
    (
      ErrorKind::Reset,
      RetryClass::Unknown,
      Some(REQUEST_REJECTED)
    )
  );
  client.release(net.now(), k0);
  client.release(net.now(), k1);
}

/// X7: server resets stream with `H3_VERSION_FALLBACK` -> `(OtherVersion, Unknown, 0x0110)`,
/// before any answer and after 103.
#[test]
fn row_x7() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5007, start);
  let ca = client_addr(7);
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();

  let k0 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x7-0"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k1 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x7-1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let b0 = peer.opened_bi.pop_front().unwrap();
  let b1 = peer.opened_bi.pop_front().unwrap();

  peer.reset(b0, VERSION_FALLBACK);
  peer
    .write(b1, &encode_response_headers(b"103", None))
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == k1)),
  );
  peer.reset(b1, VERSION_FALLBACK);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k0))
        && e
          .iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k1))
    },
  );

  let f0 = client.failure(k0).unwrap();
  assert_eq!(
    (
      f0.error().kind(),
      f0.error().retry_class(),
      f0.error().code()
    ),
    (
      ErrorKind::OtherVersion,
      RetryClass::Unknown,
      Some(VERSION_FALLBACK)
    )
  );
  let f1 = client.failure(k1).unwrap();
  assert_eq!(
    (
      f1.error().kind(),
      f1.error().retry_class(),
      f1.error().code()
    ),
    (
      ErrorKind::OtherVersion,
      RetryClass::Unknown,
      Some(VERSION_FALLBACK)
    )
  );
  client.release(net.now(), k0);
  client.release(net.now(), k1);
}

/// X8: server closes the connection with `H3_VERSION_FALLBACK` (or `H3_REQUEST_REJECTED`) ->
/// sent request is `Unknown` (`OtherVersion` / `Closed` with the peer's code).
#[test]
fn row_x8() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  for (code, expected_kind) in [
    (VERSION_FALLBACK, ErrorKind::OtherVersion),
    (REQUEST_REJECTED, ErrorKind::Closed),
  ] {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(5008 + code, start);
    let ca = client_addr(8);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/x8"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    peer.close_app(net.now(), code);
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let f = client.failure(key).unwrap();
    assert_eq!(
      (f.error().kind(), f.error().retry_class(), f.error().code()),
      (expected_kind, RetryClass::Unknown, Some(code))
    );
    assert!(f.error().source().is_some());
    client.release(net.now(), key);
  }
}

/// X9: idle connection -> silent idle timeout or stateless reset with nothing heard ->
/// `(Closed, IdleClosed, None)` on the request (`Event::Closed` still says `Timeout(Idle)`).
#[test]
fn row_x9() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // 9a. Idle timeout.
  {
    let start = epoch();
    let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(5)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(5009, start);
    let ca = client_addr(9);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(5)).unwrap()));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, _| false,
    );

    let quiet = net.now() + Duration::from_secs(2);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      quiet,
      &mut evs,
      |_, _, _| false,
    );

    // Cut the link before sending the request so nothing comes back until QUIC idle timeout.
    net.set_plan(Plan::new().with_down(true));
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x9-idle"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let end_at = net.now() + Duration::from_secs(10);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      end_at,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let f = client.failure(key).unwrap();
    assert_eq!(
      (f.error().kind(), f.error().retry_class(), f.error().code()),
      (ErrorKind::Closed, RetryClass::IdleClosed, None)
    );
    assert!(f.error().source().is_some());
    client.release(net.now(), key);
    let end_at = net.now() + Duration::from_secs(5);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      end_at,
      &mut evs,
      |c, _, _| c.is_empty(),
    );
    assert!(evs.iter().any(
      |e| matches!(e, Event::Closed(_, err) if err.kind() == ErrorKind::Timeout(Phase::Idle))
    ));
  }

  // 9b. Stateless reset from a restarted server after 2 s idle.
  {
    let start = epoch();
    let secret = [0x99u8; 32];
    let c_cfg = make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None);
    let s_cfg = make_server_cfg(
      &certs,
      default_test_limits(true),
      Timeouts::server(),
      Some(secret),
    );
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server1 = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(5019, start);
    let ca = client_addr(19);
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server1, sa);
    let (mut ce, mut se) = (Vec::new(), Vec::new());

    let settle = net.now() + Duration::from_millis(200);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server1, sa),
      settle,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    let quiet = net.now() + Duration::from_secs(2);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server1, sa),
      quiet,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );

    // Server restarts with same secret -> forgets connection, answers with Stateless Reset.
    let mut server2 = Engine::<Server>::new(s_cfg, ShardId::new(0), false, net.now()).unwrap();
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/x9-sr"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let end_at = net.now() + Duration::from_secs(5);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server2, sa),
      end_at,
      (&mut ce, &mut se),
      |_, _, c_ev, _| {
        c_ev
          .iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let f = client.failure(key).unwrap();
    assert_eq!(
      (f.error().kind(), f.error().retry_class(), f.error().code()),
      (ErrorKind::Closed, RetryClass::IdleClosed, None)
    );
    assert!(f.error().source().is_some());
    client.release(net.now(), key);
  }
}

/// X10: we refuse the answer (head too large, body too long, too many interim heads, cut answer) -> `Unknown`.
#[test]
fn row_x10() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let c_limits = default_test_limits(false).with_common(
    fulmar_proto::Limits::client()
      .with_max_head_bytes(256)
      .with_max_fields(4),
  );
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, c_limits, Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5010, start);
  let ca = client_addr(10);
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();

  // 10a. Head too large -> Refused(Limit::Head), Unknown, None.
  let k_head = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x10-head"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  // 10b. Body too long -> Refused(Limit::Body), Unknown, None.
  let k_body = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x10-body"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_max_body(Some(4)),
    )
    .unwrap();
  // 10c. Too many interim heads (17) -> Protocol, Unknown, None.
  let k_int = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x10-int"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  // 10d. Truncated FIN (Content-Length 10, only 2 bytes + FIN) -> Protocol, Unknown, None.
  let k_cut = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x10-cut"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();

  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 4,
  );
  let b_head = peer.opened_bi.pop_front().unwrap();
  let b_body = peer.opened_bi.pop_front().unwrap();
  let b_int = peer.opened_bi.pop_front().unwrap();
  let b_cut = peer.opened_bi.pop_front().unwrap();

  // 10a: oversized response head (> 256 bytes).
  let mut h_block = vec![0x00, 0x00, 0xd9];
  for i in 0..8_u8 {
    let name = format!("x-h{i}");
    h_block.push(0x20 | (name.len() as u8));
    h_block.extend_from_slice(name.as_bytes());
    h_block.push(48);
    h_block.extend_from_slice(&[b'a'; 48]);
  }
  peer.write(b_head, &encode_headers_frame(&h_block)).unwrap();
  peer.finish(b_head);

  // 10b: 200 + 5-byte body (> limit 4).
  let mut b_wire = encode_response_headers(b"200", Some(5));
  b_wire.extend_from_slice(&encode_data(b"12345"));
  peer.write(b_body, &b_wire).unwrap();
  peer.finish(b_body);

  // 10c: 17 x 103 interim heads.
  let mut i_wire = Vec::new();
  for _ in 0..17 {
    i_wire.extend_from_slice(&encode_response_headers(b"103", None));
  }
  peer.write(b_int, &i_wire).unwrap();

  // 10d: 200 Content-Length 10 with only 2 bytes + FIN.
  let mut c_wire = encode_response_headers(b"200", Some(10));
  c_wire.extend_from_slice(&encode_data(b"ab"));
  peer.write(b_cut, &c_wire).unwrap();
  peer.finish(b_cut);

  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| {
      let now = c.now;
      let _ = c.take_response(k_body);
      let _ = c.take_response(k_cut);
      let mut tmp = Vec::new();
      let _ = c.read_body_into(now, k_body, 64, &mut tmp);
      let _ = c.read_body_into(now, k_cut, 64, &mut tmp);
      false
    },
  );

  for (k, expected_kind) in [
    (k_head, ErrorKind::Refused(Limit::Head)),
    (k_body, ErrorKind::Refused(Limit::Body)),
    (k_int, ErrorKind::Protocol),
    (k_cut, ErrorKind::Protocol),
  ] {
    let f = client.failure(k).unwrap();
    assert_eq!(
      (f.error().kind(), f.error().retry_class(), f.error().code()),
      (expected_kind, RetryClass::Unknown, None)
    );
    client.release(net.now(), k);
  }
}

/// X11: we ended it ourselves after a byte went to QUIC (clock, reset, body wrong) -> `Unknown`.
#[test]
fn row_x11() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let c_timeouts = Timeouts::client().with_response_head(Some(Duration::from_secs(2)));
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5011, start);
  let ca = client_addr(11);
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();

  let k_clk = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x11-clk"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k_rst = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/x11-rst"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k_bw = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/x11-bw"),
      BodyLength::Exact(5),
      false,
      RequestSettings::default(),
    )
    .unwrap();

  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 3,
  );

  client.reset(net.now(), k_rst, Code::REQUEST_CANCELLED);
  assert!(client.finish(net.now(), k_bw, None).is_err());

  let target = net.now() + Duration::from_secs(3);
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    target,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_clk))
    },
  );

  let f_clk = client.failure(k_clk).unwrap();
  assert_eq!(
    (
      f_clk.error().kind(),
      f_clk.error().retry_class(),
      f_clk.error().code()
    ),
    (
      ErrorKind::Timeout(Phase::ResponseHead),
      RetryClass::Unknown,
      None
    )
  );
  let f_rst = client.failure(k_rst).unwrap();
  assert_eq!(
    (
      f_rst.error().kind(),
      f_rst.error().retry_class(),
      f_rst.error().code()
    ),
    (ErrorKind::Closed, RetryClass::Unknown, None)
  );
  let f_bw = client.failure(k_bw).unwrap();
  assert_eq!(
    (
      f_bw.error().kind(),
      f_bw.error().retry_class(),
      f_bw.error().code()
    ),
    (ErrorKind::BodySource, RetryClass::Unknown, None)
  );
  client.release(net.now(), k_clk);
  client.release(net.now(), k_rst);
  client.release(net.now(), k_bw);
}

/// X12: another stream reset code or connection close code -> `Unknown` with peer's code.
#[test]
fn row_x12() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5012, start);
  let ca = client_addr(12);
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();

  let k_sr = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/x12-sr"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k_pc = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/x12-pc"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let b0 = peer.opened_bi.pop_front().unwrap();
  let _b1 = peer.opened_bi.pop_front().unwrap();

  peer.reset(b0, Code::INTERNAL_ERROR.get());
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_sr))
    },
  );
  let f_sr = client.failure(k_sr).unwrap();
  assert_eq!(
    (
      f_sr.error().kind(),
      f_sr.error().retry_class(),
      f_sr.error().code()
    ),
    (
      ErrorKind::Reset,
      RetryClass::Unknown,
      Some(Code::INTERNAL_ERROR.get())
    )
  );

  peer.close_app(net.now(), Code::INTERNAL_ERROR.get());
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_pc))
    },
  );
  let f_pc = client.failure(k_pc).unwrap();
  assert_eq!(
    (
      f_pc.error().kind(),
      f_pc.error().retry_class(),
      f_pc.error().code()
    ),
    (
      ErrorKind::Closed,
      RetryClass::Unknown,
      Some(Code::INTERNAL_ERROR.get())
    )
  );
  assert!(f_pc.error().source().is_some());
  client.release(net.now(), k_sr);
  client.release(net.now(), k_pc);
}

/// Runs a retry of an `Unprocessed` POST on a fresh connection against a clean server,
/// recording the order in `acted` as soon as the server takes the whole request head.
fn retry_post_on_fresh_conn(
  certs: &Ed25519Certs,
  sa: SocketAddr,
  order_id: u64,
  body: &[u8],
  acted: &mut BTreeMap<u64, usize>,
) {
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut server = Engine::<Server>::new(
    make_server_cfg(certs, default_test_limits(true), Timeouts::server(), None),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(7000 + order_id, start);
  let ca = client_addr((order_id as usize) % 200 + 50);
  let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, &format!("https://localhost/order/{order_id}")),
      BodyLength::Exact(body.len() as u64),
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let _ = client
    .send(net.now(), key, Bytes::from(body.to_vec()))
    .unwrap();
  client.finish(net.now(), key, None).unwrap();

  let mut answered = false;
  let mut buf = Vec::with_capacity(16_384);
  let limit = net.now() + Duration::from_secs(5);
  while net.now() < limit && !answered {
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);
    while let Some(ev) = server.poll_event() {
      if let Event::Head(skey) = ev {
        let req = server.take_request(skey).unwrap();
        let id: u64 = req.head().path()[7..].parse().unwrap();
        *acted.entry(id).or_default() += 1;
        server
          .respond(
            net.now(),
            skey,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          )
          .unwrap();
        server.release(net.now(), skey);
      }
    }
    while let Some(ev) = client.poll_event() {
      if let Event::Head(k) = ev
        && k == key
      {
        let _ = client.take_response(k);
        answered = true;
      }
    }
    if answered {
      break;
    }
    let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    let arrivals = net.advance(at);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(&mut client, at, a);
      } else if a.to() == sa {
        deliver_arrival(&mut server, at, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
  }
  assert!(
    answered,
    "retry on fresh connection must complete for order {order_id}"
  );
  client.release(net.now(), key);
}

/// Core safety invariant: a server counts every POST order as soon as it receives the whole head;
/// the client retries any `Unprocessed` failure on a fresh connection. Across link cuts in every
/// direction at every datagram, one- and two-step GOAWAYs, stream/connection `H3_REQUEST_REJECTED`
/// & `H3_VERSION_FALLBACK` (with and without 103), own `reset`, and every clock, NO POST is ever
/// acted on twice, and each one is either acted on once or reported as failed.
#[test]
fn no_post_twice() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let post_body = vec![b'P'; 400];
  let mut acted: BTreeMap<u64, usize> = BTreeMap::new();
  let mut next_order_id: u64 = 1;
  let mut exchanges_played: usize = 0;

  let check_order = |id: u64, succeeded: bool, reported: bool, acted: &BTreeMap<u64, usize>| {
    let count = acted.get(&id).copied().unwrap_or(0);
    assert!(
      count <= 1,
      "ORDER {id} ACTED ON TWICE ({count} times)! succeeded={succeeded} reported={reported}"
    );
    assert!(
      count == 1 || reported,
      "order {id} was neither acted on nor reported!"
    );
    if succeeded {
      assert_eq!(
        count, 1,
        "succeeded order {id} must have been acted on once"
      );
    }
  };

  // 1. Link dies at datagram k (0..12), in c->s only, s->c only, and both directions (36 exchanges).
  for dir in 0..3_u8 {
    for kill_at in 0..12_usize {
      let id = next_order_id;
      next_order_id += 1;
      exchanges_played += 1;

      let start = epoch();
      let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(4)));
      let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(4)));
      let mut client = Engine::<Client>::new(
        make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
        false,
        start,
      )
      .unwrap();
      let mut server = Engine::<Server>::new(
        make_server_cfg(&certs, default_test_limits(true), s_timeouts, None),
        ShardId::new(0),
        false,
        start,
      )
      .unwrap();
      let mut net = SimNet::new(6000 + id, start);
      let ca = client_addr((id as usize) % 200);
      let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::POST, &format!("https://localhost/order/{id}")),
          BodyLength::Exact(post_body.len() as u64),
          false,
          RequestSettings::default(),
        )
        .unwrap();
      let _ = client
        .send(net.now(), key, Bytes::from(post_body.clone()))
        .unwrap();
      client.finish(net.now(), key, None).unwrap();

      let mut delivered = 0usize;
      let mut cut = false;
      let mut succeeded = false;
      let mut failed_class: Option<RetryClass> = None;
      let mut buf = Vec::with_capacity(16_384);
      let limit = net.now() + Duration::from_secs(15);

      while net.now() < limit && !succeeded && failed_class.is_none() {
        flush_engine(&mut client, ca, &mut net, 1, &mut buf);
        flush_engine(&mut server, sa, &mut net, 1, &mut buf);
        while let Some(ev) = server.poll_event() {
          if let Event::Head(skey) = ev {
            let req = server.take_request(skey).unwrap();
            let oid: u64 = req.head().path()[7..].parse().unwrap();
            *acted.entry(oid).or_default() += 1;
            server
              .respond(
                net.now(),
                skey,
                &ResponseHead::new(StatusCode::OK),
                BodyLength::Exact(0),
                true,
              )
              .unwrap();
            server.release(net.now(), skey);
          }
        }
        while let Some(ev) = client.poll_event() {
          match ev {
            Event::Head(k) if k == key => {
              let _ = client.take_response(k);
              succeeded = true;
            }
            Event::Failed(k) if k == key => {
              failed_class = Some(client.failure(k).unwrap().error().retry_class());
            }
            _ => {}
          }
        }
        if succeeded || failed_class.is_some() {
          break;
        }
        let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
          .into_iter()
          .flatten()
          .min()
        else {
          break;
        };
        if at > limit {
          break;
        }
        let arrivals = net.advance(at);
        for a in &arrivals {
          if !cut && delivered >= kill_at {
            cut = true;
          }
          let drop_pkt = cut
            && match dir {
              0 => a.to() == sa,
              1 => a.to() == ca,
              _ => true,
            };
          if drop_pkt {
            continue;
          }
          delivered += 1;
          if a.to() == ca {
            deliver_arrival(&mut client, at, a);
          } else if a.to() == sa {
            deliver_arrival(&mut server, at, a);
          }
        }
        if client.poll_timeout().is_some_and(|t| t <= at) {
          client.handle_timeout(at);
        }
        if server.poll_timeout().is_some_and(|t| t <= at) {
          server.handle_timeout(at);
        }
      }
      client.release(net.now(), key);

      let mut reported = failed_class.is_some();
      if failed_class == Some(RetryClass::Unprocessed) {
        retry_post_on_fresh_conn(&certs, sa, id, &post_body, &mut acted);
        succeeded = true;
        reported = false;
      }
      check_order(id, succeeded, reported, &acted);
    }
  }

  // 2. GOAWAY in one step (ID=0) and two steps (MAX then 0), before each datagram k, PLUS GOAWAY
  // behind the POST (ID=4 while POST is on stream 0) (13 exchanges).
  for &(two_step, behind) in &[(false, false), (true, false), (false, true)] {
    let ks: &[usize] = if behind { &[0] } else { &[0, 1, 2, 3, 4, 5] };
    for &goaway_at in ks {
      let id = next_order_id;
      next_order_id += 1;
      exchanges_played += 1;

      let start = epoch();
      let c_timeouts = Timeouts::client().with_response_head(Some(Duration::from_secs(3)));
      let mut client = Engine::<Client>::new(
        make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
        false,
        start,
      )
      .unwrap();
      let mut net = SimNet::new(6200 + id, start);
      let ca = client_addr((id as usize) % 200);
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        &certs,
        BarePeer::transport_from_limits(Limits::server()),
        &mut client,
        ca,
        sa,
      );
      let (ctrl_id, _, _) = peer.open_h3_critical(&[]);
      let mut evs = Vec::new();
      let dl = net.now() + Duration::from_millis(100);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |c, _, _| c.get(cid).is_some_and(|conn| conn.peer_settings_received),
      );

      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::POST, &format!("https://localhost/order/{id}")),
          BodyLength::Exact(post_body.len() as u64),
          false,
          RequestSettings::default(),
        )
        .unwrap();
      let _ = client
        .send(net.now(), key, Bytes::from(post_body.clone()))
        .unwrap();
      client.finish(net.now(), key, None).unwrap();

      let mut delivered = 0usize;
      let mut goaway_sent = false;
      let mut peer_acted = false;
      let mut failed_class: Option<RetryClass> = None;
      let mut buf = Vec::with_capacity(16_384);
      let limit = net.now() + Duration::from_secs(8);

      while net.now() < limit && failed_class.is_none() {
        if !goaway_sent && delivered >= goaway_at {
          goaway_sent = true;
          if behind {
            // GOAWAY(4) is BEHIND POST on stream 0: server acts on stream 0 and stays silent!
            peer.write(ctrl_id, &encode_goaway(4)).unwrap();
          } else if two_step {
            peer
              .write(ctrl_id, &encode_goaway((1u64 << 62) - 4))
              .unwrap();
            peer.write(ctrl_id, &encode_goaway(0)).unwrap();
          } else {
            peer.write(ctrl_id, &encode_goaway(0)).unwrap();
          }
        }
        flush_engine(&mut client, ca, &mut net, 1, &mut buf);
        peer.flush(&mut net);

        // If peer accepts stream 0 (only when `behind == true` because GOAWAY(0) rejects ID >= 0),
        // count it as acted once stream 0 arrives.
        if behind && !peer_acted && !peer.opened_bi.is_empty() {
          peer_acted = true;
          *acted.entry(id).or_default() += 1;
        }
        while let Some(ev) = client.poll_event() {
          if let Event::Failed(k) = ev
            && k == key
          {
            failed_class = Some(client.failure(k).unwrap().error().retry_class());
          }
        }
        if failed_class.is_some() {
          break;
        }
        let Some(at) = [net.next(), client.poll_timeout(), peer.poll_timeout()]
          .into_iter()
          .flatten()
          .min()
        else {
          break;
        };
        if at > limit {
          break;
        }
        let arrivals = net.advance(at);
        for a in &arrivals {
          delivered += 1;
          if a.to() == ca {
            deliver_arrival(&mut client, at, a);
          } else if a.to() == peer.local {
            peer.handle_datagram(at, a.from(), a.data());
          }
        }
        if client.poll_timeout().is_some_and(|t| t <= at) {
          client.handle_timeout(at);
        }
        if peer.poll_timeout().is_some_and(|t| t <= at) {
          peer.handle_timeout(at);
        }
      }
      client.release(net.now(), key);

      let mut succeeded = false;
      let mut reported = failed_class.is_some();
      if behind {
        // GOAWAY(4) behind stream 0 must NEVER classify stream 0 as Unprocessed!
        assert_eq!(failed_class, Some(RetryClass::Unknown));
      }
      if failed_class == Some(RetryClass::Unprocessed) {
        retry_post_on_fresh_conn(&certs, sa, id, &post_body, &mut acted);
        succeeded = true;
        reported = false;
      }
      check_order(id, succeeded, reported, &acted);
    }
  }

  // 3. H3_REQUEST_REJECTED (alone & after 103) and H3_VERSION_FALLBACK (stream, stream of a server
  // that has acted, stream after 103, and connection close) (6 exchanges).
  for case in 0..6_u8 {
    let id = next_order_id;
    next_order_id += 1;
    exchanges_played += 1;

    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(6400 + id, start);
    let ca = client_addr((id as usize) % 200);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, &format!("https://localhost/order/{id}")),
        BodyLength::Exact(post_body.len() as u64),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = client
      .send(net.now(), key, Bytes::from(post_body.clone()))
      .unwrap();
    client.finish(net.now(), key, None).unwrap();

    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();

    match case {
      0 => {
        // Honest H3_REQUEST_REJECTED without acting.
        peer.reset(bidi, REQUEST_REJECTED);
      }
      1 => {
        // Server acts, sends 103, then wrongly resets with H3_REQUEST_REJECTED.
        *acted.entry(id).or_default() += 1;
        peer
          .write(bidi, &encode_response_headers(b"103", None))
          .unwrap();
        let dl = net.now() + Duration::from_millis(200);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          dl,
          &mut evs,
          |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
        );
        peer.reset(bidi, REQUEST_REJECTED);
      }
      2 => {
        // Honest H3_VERSION_FALLBACK on stream without acting.
        peer.reset(bidi, VERSION_FALLBACK);
      }
      3 => {
        // Server acts, then resets with H3_VERSION_FALLBACK and without an answer. RFC 9114 §4.1.1
        // forbids that for H3_REQUEST_REJECTED alone.
        *acted.entry(id).or_default() += 1;
        peer.reset(bidi, VERSION_FALLBACK);
      }
      4 => {
        // Server acts, sends 103, then wrongly resets with H3_VERSION_FALLBACK.
        *acted.entry(id).or_default() += 1;
        peer
          .write(bidi, &encode_response_headers(b"103", None))
          .unwrap();
        let dl = net.now() + Duration::from_millis(200);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          dl,
          &mut evs,
          |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
        );
        peer.reset(bidi, VERSION_FALLBACK);
      }
      _ => {
        // Server acts, then closes the connection with H3_VERSION_FALLBACK.
        *acted.entry(id).or_default() += 1;
        peer.close_app(net.now(), VERSION_FALLBACK);
      }
    }

    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let class = client.failure(key).unwrap().error().retry_class();
    client.release(net.now(), key);

    let mut succeeded = false;
    let mut reported = true;
    if class == RetryClass::Unprocessed {
      retry_post_on_fresh_conn(&certs, sa, id, &post_body, &mut acted);
      succeeded = true;
      reported = false;
    }
    check_order(id, succeeded, reported, &acted);
  }

  // 4. Our own `reset` and each clock (`pool_wait`, `total`, `response_head`, `write`, `drain`)
  // before and after QUIC takes bytes (10 exchanges).
  for case in 0..10_u8 {
    let id = next_order_id;
    next_order_id += 1;
    exchanges_played += 1;

    let start = epoch();
    let c_timeouts = Timeouts::client()
      .with_pool_wait(Some(Duration::from_secs(1)))
      .with_response_head(Some(Duration::from_secs(2)))
      .with_write(Some(Duration::from_secs(2)))
      .with_drain(Some(Duration::from_secs(1)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(6600 + id, start);
    let ca = client_addr((id as usize) % 200);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    if matches!(case, 0 | 2 | 4) {
      t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    }
    if case == 7 {
      t.stream_receive_window(VarInt::from_u32(16));
    }
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    if case == 7 {
      peer.auto_read = false;
    }
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();

    // Cases 0, 2, 4: occupy sole stream slot first so our POST waits in queue (to_quic == false).
    let mut blocker = None;
    if matches!(case, 0 | 2 | 4) {
      let bk = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/block"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      peer.opened_bi.clear();
      blocker = Some(bk);
    }

    let settings = match case {
      4 | 5 => RequestSettings::default().with_deadline(net.now() + Duration::from_secs(1)),
      _ => RequestSettings::default(),
    };
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, &format!("https://localhost/order/{id}")),
        BodyLength::Exact(post_body.len() as u64),
        false,
        settings,
      )
      .unwrap();
    let _ = client
      .send(net.now(), key, Bytes::from(post_body.clone()))
      .unwrap();
    client.finish(net.now(), key, None).unwrap();

    if !matches!(case, 0 | 2 | 4) {
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      if !peer.opened_bi.is_empty() && case != 7 {
        *acted.entry(id).or_default() += 1;
      }
    }

    match case {
      0 | 1 => {
        // Own reset: queued (0 -> Unprocessed) vs sent (1 -> Unknown).
        client.reset(net.now(), key, Code::REQUEST_CANCELLED);
      }
      2 => {
        // pool_wait expires while queued -> Unprocessed.
        let target = net.now() + Duration::from_secs(2);
        drive_to_time_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          target,
          &mut evs,
          |_, _, e| {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          },
        );
      }
      3 => {
        // shutdown while sent -> drain expires -> Unknown.
        client.shutdown(net.now(), cid);
        let target = net.now() + Duration::from_secs(3);
        drive_to_time_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          target,
          &mut evs,
          |_, _, e| {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          },
        );
      }
      4 | 5 => {
        // total expires while queued (4 -> Unprocessed) vs sent (5 -> Unknown).
        let target = net.now() + Duration::from_secs(2);
        drive_to_time_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          target,
          &mut evs,
          |_, _, e| {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          },
        );
      }
      6 => {
        // response_head expires after sent -> Unknown.
        let target = net.now() + Duration::from_secs(3);
        drive_to_time_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          target,
          &mut evs,
          |_, _, e| {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          },
        );
      }
      7 => {
        // write clock expires with tiny 16-byte stream window (head partially in QUIC) -> Unknown.
        let target = net.now() + Duration::from_secs(3);
        drive_to_time_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          target,
          &mut evs,
          |_, _, e| {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          },
        );
      }
      8 => {
        // Own reset AFTER response head arrived -> Unknown.
        let bidi = peer.opened_bi[0];
        peer
          .write(bidi, &encode_response_headers(b"200", Some(10)))
          .unwrap();
        let dl = net.now() + Duration::from_millis(200);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          dl,
          &mut evs,
          |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
        );
        client.reset(net.now(), key, Code::REQUEST_CANCELLED);
      }
      _ => {
        // Drain expires AFTER partial response head arrived -> Unknown.
        let bidi = peer.opened_bi[0];
        peer
          .write(bidi, &encode_response_headers(b"200", Some(10)))
          .unwrap();
        let dl = net.now() + Duration::from_millis(200);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          dl,
          &mut evs,
          |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
        );
        client.shutdown(net.now(), cid);
        let target = net.now() + Duration::from_secs(3);
        drive_to_time_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          target,
          &mut evs,
          |_, _, e| {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          },
        );
      }
    }

    let class = client.failure(key).unwrap().error().retry_class();
    client.release(net.now(), key);
    if let Some(bk) = blocker {
      client.release(net.now(), bk);
    }

    let mut succeeded = false;
    let mut reported = true;
    if class == RetryClass::Unprocessed {
      retry_post_on_fresh_conn(&certs, sa, id, &post_body, &mut acted);
      succeeded = true;
      reported = false;
    }
    check_order(id, succeeded, reported, &acted);
  }

  assert_eq!(exchanges_played, 65);
}

/// Tests every boundary of `IdleClosed`: 0.5 s vs 2 s silence, with another request open,
/// stateless reset, silent peer gone, and single ACK before silence.
#[test]
fn idle_means_idle() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Helper for IdleTimeout scenarios (0: 0.5 s idle -> Unknown; 1: 2 s idle -> IdleClosed;
  // 2: 2 s idle with another request open -> Unknown; 3: 2 s idle + 1 ACK then silence -> Unknown).
  for mode in 0..4_u8 {
    let start = epoch();
    let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(5)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(5100 + u64::from(mode), start);
    let ca = client_addr(60 + usize::from(mode));
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(5)).unwrap()));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, _| false,
    );

    // For mode 2, open another request first and let it sit open during the 2 s quiet pause.
    let mut other_key: Option<StreamKey> = None;
    if mode == 2 {
      let ok = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/other-open"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(100);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      other_key = Some(ok);
    }

    // For mode 0, exchange a fresh packet so `last_heard_at` is right now, then wait only 500 ms.
    if mode == 0 {
      let warmup = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/warmup"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(100);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let bw = peer.opened_bi.pop_front().unwrap();
      peer
        .write(bw, &encode_response_headers(b"200", Some(0)))
        .unwrap();
      peer.finish(bw);
      let dl = net.now() + Duration::from_millis(100);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, _, e| {
          e.iter()
            .any(|ev| matches!(ev, Event::Head(k) if *k == warmup))
        },
      );
      let _ = client.take_response(warmup);
      client.release(net.now(), warmup);
    }

    let pause = if mode == 0 {
      Duration::from_millis(500)
    } else {
      Duration::from_secs(2)
    };
    let quiet_until = net.now() + pause;
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      quiet_until,
      &mut evs,
      |_, _, _| false,
    );

    if mode != 3 {
      // Peer is completely gone before our request leaves.
      net.set_plan(Plan::new().with_down(true));
    }

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/idle-check"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();

    if mode == 3 {
      // Let peer receive our request and send ONE ACK packet back to client, then cut the link!
      let mut buf = Vec::with_capacity(16_384);
      let ack_limit = net.now() + Duration::from_millis(200);
      let mut ack_delivered = false;
      while net.now() < ack_limit && !ack_delivered {
        flush_engine(&mut client, ca, &mut net, 10, &mut buf);
        peer.flush(&mut net);
        let Some(at) = [net.next(), client.poll_timeout(), peer.poll_timeout()]
          .into_iter()
          .flatten()
          .min()
        else {
          break;
        };
        if at > ack_limit {
          break;
        }
        let arrivals = net.advance(at);
        for a in &arrivals {
          if a.to() == ca {
            deliver_arrival(&mut client, at, a);
            ack_delivered = true;
          } else if a.to() == peer.local {
            peer.handle_datagram(at, a.from(), a.data());
          }
        }
        if client.poll_timeout().is_some_and(|t| t <= at) {
          client.handle_timeout(at);
        }
        if peer.poll_timeout().is_some_and(|t| t <= at) {
          peer.handle_timeout(at);
        }
      }
      assert!(
        ack_delivered,
        "mode 3 requires peer ACK to arrive before silence"
      );
      net.set_plan(Plan::new().with_down(true));
    }

    let end_at = net.now() + Duration::from_secs(10);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      end_at,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let f = client.failure(key).unwrap();
    let expected = if mode == 1 {
      RetryClass::IdleClosed
    } else {
      RetryClass::Unknown
    };
    assert_eq!(
      (f.error().kind(), f.error().retry_class(), f.error().code()),
      (ErrorKind::Closed, expected, None),
      "mode={mode}: unexpected verdict for {:?}",
      f.facts()
    );
    client.release(net.now(), key);
    if let Some(ok) = other_key {
      client.release(net.now(), ok);
    }
  }

  // Stateless reset after 2 s idle vs 0.5 s idle.
  for &(idle_ms, expected) in &[
    (500_u64, RetryClass::Unknown),
    (2_000_u64, RetryClass::IdleClosed),
  ] {
    let start = epoch();
    let secret = [0xaau8; 32];
    let c_cfg = make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None);
    let s_cfg = make_server_cfg(
      &certs,
      default_test_limits(true),
      Timeouts::server(),
      Some(secret),
    );
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server1 = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(5200 + idle_ms, start);
    let ca = client_addr(70 + (idle_ms as usize / 500));
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server1, sa);
    let (mut ce, mut se) = (Vec::new(), Vec::new());

    // Exchange one small request so `last_heard_at` is deterministic right before the quiet pause.
    let w = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/sr-warm"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let dl = net.now() + Duration::from_millis(200);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server1, sa),
      dl,
      (&mut ce, &mut se),
      |_, s, _, s_ev| {
        if let Some(sk) = s_ev.iter().find_map(|e| match *e {
          Event::Head(k) => Some(k),
          _ => None,
        }) {
          let now = s.now;
          let _ = s.take_request(sk);
          let _ = s.respond(
            now,
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          );
          s.release(now, sk);
          return true;
        }
        false
      },
    );
    let dl = net.now() + Duration::from_millis(200);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server1, sa),
      dl,
      (&mut ce, &mut se),
      |_, _, c_ev, _| c_ev.iter().any(|e| matches!(e, Event::Head(k) if *k == w)),
    );
    let _ = client.take_response(w);
    client.release(net.now(), w);
    ce.clear();
    se.clear();

    let quiet = net.now() + Duration::from_millis(idle_ms);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server1, sa),
      quiet,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );

    let mut server2 = Engine::<Server>::new(s_cfg, ShardId::new(0), false, net.now()).unwrap();
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/sr-after"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let dl = net.now() + Duration::from_secs(5);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server2, sa),
      dl,
      (&mut ce, &mut se),
      |_, _, c_ev, _| {
        c_ev
          .iter()
          .any(|e| matches!(e, Event::Failed(k) if *k == key))
      },
    );
    let f = client.failure(key).unwrap();
    assert_eq!(
      (f.error().kind(), f.error().retry_class(), f.error().code()),
      (ErrorKind::Closed, expected, None),
      "stateless reset idle_ms={idle_ms}: facts={:?}",
      f.facts()
    );
    client.release(net.now(), key);
  }
}

/// A finished client POST whose encoded frames have not yet left `s.queue` (`to_quic == false`,
/// `h3-proto` already in `SendState::Closed`) must drop its send queue on peer `RESET_STREAM`
/// so nothing is written to QUIC after reporting `RetryClass::Unprocessed`.
#[test]
fn peer_reset_drops_unsent_finished_request_queue() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5099, start);
  let ca = client_addr(99);
  let mut transport = BarePeer::transport_from_limits(Limits::server());
  transport
    .receive_window(VarInt::from_u32(32 * 1024))
    .stream_receive_window(VarInt::from_u32(32 * 1024));
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, transport, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_uni.len() >= 3,
  );

  // Stop granting new `MAX_DATA` and saturate the 32 KiB connection window with an urgency-0
  // stream (`StreamId(0)`), leaving another 32 KiB queued behind it at urgency 0.
  peer.auto_read = false;
  let high_prio = http_semantics::priority::Priority::new(0, true).unwrap();
  let low_prio = http_semantics::priority::Priority::new(7, true).unwrap();
  let k_fill = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/fill"),
      BodyLength::Exact(128 * 1024),
      false,
      RequestSettings::default().with_priority(Some(high_prio)),
    )
    .unwrap();
  for _ in 0..4 {
    let _ = client.send(net.now(), k_fill, Bytes::from(vec![b'f'; 8 * 1024]));
    let step = net.now() + Duration::from_millis(50);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      step,
      &mut evs,
      |_, _, _| false,
    );
  }
  while matches!(
    client.send(net.now(), k_fill, Bytes::from(vec![b'f'; 8 * 1024])),
    Ok(true)
  ) {}
  let dl = net.now() + Duration::from_millis(100);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let b_fill = peer.opened_bi[0];
  assert_eq!(u64::from(b_fill), 0);

  // Open an urgency-7 finished POST (`StreamId(4)`): flush so `open_queued` allocates
  // `StreamId(4)` before `k_opener` is queued; `finish()` runs immediately in `let_go`, while the
  // encoded HEADERS stay in `s.queue` with `to_quic == false` because `MAX_DATA` is full.
  let k_post = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/unsent-reset"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_priority(Some(low_prio)),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(20);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );

  // Open a second urgency-0 stream (`StreamId(8)`) with queued body, then release one 32 KiB
  // `MAX_DATA` window by draining `b_fill`. Urgency-0 round-robin (`k_fill` + `k_opener`) uses the
  // entire grant, implicitly opening `StreamId(4)` on `peer` while `k_post` writes zero bytes.
  let k_opener = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/opener"),
      BodyLength::Exact(128 * 1024),
      false,
      RequestSettings::default().with_priority(Some(high_prio)),
    )
    .unwrap();
  while matches!(
    client.send(net.now(), k_opener, Bytes::from(vec![b'o'; 8 * 1024])),
    Ok(true)
  ) {}
  peer.drain_stream(b_fill);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.iter().any(|id| u64::from(*id) == 8),
  );
  let b_post = *peer
    .opened_bi
    .iter()
    .find(|id| u64::from(**id) == 4)
    .expect("higher stream implicitly opens StreamId(4)");
  let b_opener = *peer
    .opened_bi
    .iter()
    .find(|id| u64::from(**id) == 8)
    .expect("urgency-0 opener stream opened");
  peer.drain_stream(b_post);
  assert!(
    peer.streams[&b_post].recv.is_empty() && !peer.streams[&b_post].fin,
    "k_post must still have sent zero bytes to QUIC before peer reset"
  );

  // Peer sends `RESET_STREAM(H3_NO_ERROR)` on `StreamId(4)` without `STOP_SENDING`.
  peer.reset(b_post, Code::NO_ERROR.get());
  evs.clear();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_post))
    },
  );
  let fail = client.failure(k_post).expect("k_post failure");
  assert_eq!(
    (
      fail.error().kind(),
      fail.error().retry_class(),
      fail.error().code(),
    ),
    (
      ErrorKind::Reset,
      RetryClass::Unprocessed,
      Some(Code::NO_ERROR.get()),
    )
  );
  assert!(
    !fail.facts().expect("facts").to_quic,
    "k_post must record to_quic == false"
  );

  // Re-open connection credit completely and drive: `k_post`'s send queue must have been dropped
  // so zero bytes of the POST ever arrive on the peer after `RetryClass::Unprocessed`.
  peer.auto_read = true;
  peer.drain_stream(b_fill);
  peer.drain_stream(b_opener);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  peer.drain_stream(b_post);
  let post_stream = &peer.streams[&b_post];
  assert!(
    post_stream.recv.is_empty() && !post_stream.fin,
    "unsent POST leaked to peer after RetryClass::Unprocessed: recv={} fin={}",
    post_stream.recv.len(),
    post_stream.fin
  );
  assert_eq!(post_stream.reset_code, Some(Code::REQUEST_CANCELLED.get()));

  client.release(net.now(), k_post);
  client.release(net.now(), k_fill);
  client.release(net.now(), k_opener);
}

/// Application-initiated `stop_reading` on an unsent request (`to_quic == false`) that already
/// received an early response head leaves the send half live and must surface `RetryClass::Unknown`
/// from `read_body_into`, never `RetryClass::Unprocessed`.
#[test]
fn stop_reading_on_unsent_request_reports_unknown_not_unprocessed() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(5100, start);
  let ca = client_addr(100);
  let mut transport = BarePeer::transport_from_limits(Limits::server());
  transport
    .receive_window(VarInt::from_u32(32 * 1024))
    .stream_receive_window(VarInt::from_u32(32 * 1024));
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, transport, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_uni.len() >= 3,
  );

  peer.auto_read = false;
  let high_prio = http_semantics::priority::Priority::new(0, true).unwrap();
  let low_prio = http_semantics::priority::Priority::new(7, true).unwrap();
  let k_fill = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/fill-sr"),
      BodyLength::Exact(128 * 1024),
      false,
      RequestSettings::default().with_priority(Some(high_prio)),
    )
    .unwrap();
  for _ in 0..4 {
    let _ = client.send(net.now(), k_fill, Bytes::from(vec![b'f'; 8 * 1024]));
    let step = net.now() + Duration::from_millis(50);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      step,
      &mut evs,
      |_, _, _| false,
    );
  }
  while matches!(
    client.send(net.now(), k_fill, Bytes::from(vec![b'f'; 8 * 1024])),
    Ok(true)
  ) {}
  let dl = net.now() + Duration::from_millis(100);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let b_fill = peer.opened_bi[0];

  let k_post = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/unsent-stop-reading"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_priority(Some(low_prio)),
    )
    .unwrap();
  let dl = net.now() + Duration::from_millis(20);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  let k_opener = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/opener-sr"),
      BodyLength::Exact(128 * 1024),
      false,
      RequestSettings::default().with_priority(Some(high_prio)),
    )
    .unwrap();
  while matches!(
    client.send(net.now(), k_opener, Bytes::from(vec![b'o'; 8 * 1024])),
    Ok(true)
  ) {}
  peer.drain_stream(b_fill);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.iter().any(|id| u64::from(*id) == 8),
  );
  let b_post = *peer
    .opened_bi
    .iter()
    .find(|id| u64::from(**id) == 4)
    .expect("StreamId(4) implicitly opened");
  let b_opener = *peer
    .opened_bi
    .iter()
    .find(|id| u64::from(**id) == 8)
    .expect("StreamId(8) opened");
  peer.drain_stream(b_post);
  assert!(peer.streams[&b_post].recv.is_empty() && !peer.streams[&b_post].fin);

  // Server sends an early final response head without FIN while `k_post` is still unsent.
  peer
    .write(b_post, &encode_response_headers(b"200", None))
    .unwrap();
  evs.clear();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Head(k) if *k == k_post))
    },
  );
  let _ = client.take_response(k_post).expect("early 200 head");

  // Application stops reading while the send half remains live; `read_body_into` must not return
  // `RetryClass::Unprocessed`.
  client.stop_reading(net.now(), k_post);
  let mut buf = Vec::new();
  let err = client
    .read_body_into(net.now(), k_post, 64, &mut buf)
    .unwrap_err();
  assert_eq!(err.kind(), ErrorKind::Closed);
  assert_eq!(err.retry_class(), RetryClass::Unknown);
  if let Some(f) = client.failure(k_post) {
    assert_eq!(f.error().kind(), ErrorKind::Closed);
    assert_eq!(f.error().retry_class(), RetryClass::Unknown);
  }

  // Restoring connection credit allows the live send half to transmit the POST.
  peer.auto_read = true;
  peer.drain_stream(b_fill);
  peer.drain_stream(b_opener);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  peer.drain_stream(b_post);
  assert!(
    !peer.streams[&b_post].recv.is_empty() && peer.streams[&b_post].fin,
    "live send half transmitted the POST after stop_reading"
  );

  client.release(net.now(), k_post);
  client.release(net.now(), k_fill);
  client.release(net.now(), k_opener);
}
