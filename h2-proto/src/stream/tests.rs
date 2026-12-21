use super::*;
use crate::{
  DEFAULT_INITIAL_WINDOW_SIZE,
  error::{ErrorScope, H2Error},
  flow::MAX_WINDOW_SIZE,
  stream_id::MAX_STREAM_ID,
  validate::{HeaderValidator, MessageKind, ValidationConfig},
};

fn sid(n: u32) -> StreamId {
  StreamId::new(n).expect("valid stream id")
}

fn meta_for(kind: MessageKind, fields: &[(&str, &str)]) -> ValidatedMeta {
  let cfg = ValidationConfig::inbound().with_enable_connect_protocol(true);
  let mut v = HeaderValidator::new(kind, cfg);
  for &(n, val) in fields {
    v.observe(n.as_bytes(), val.as_bytes());
  }
  v.finish().expect("valid headers")
}

#[test]
fn stream_id_tracker_parity_monotonicity_implicit_close_and_exhaustion() {
  let mut client = StreamIdTracker::new(true);
  assert_eq!(client.allocate_local(), Ok(sid(1)));
  assert_eq!(client.allocate_local(), Ok(sid(3)));
  assert_eq!(client.last_local_id(), sid(3));
  assert_eq!(
    client.classify_absent(StreamId::ZERO),
    AbsentStreamState::Connection
  );
  assert_eq!(client.classify_absent(sid(1)), AbsentStreamState::Closed);
  assert_eq!(client.classify_absent(sid(5)), AbsentStreamState::LocalIdle);

  // Client accepts server even stream IDs strictly increasing; skipping 2 closes 2 implicitly.
  assert_eq!(
    client.accept_peer_open(sid(1)),
    Err(StreamError::ProtocolError)
  );
  assert_eq!(
    client.accept_peer_open(StreamId::ZERO),
    Err(StreamError::ProtocolError)
  );
  assert_eq!(client.accept_peer_open(sid(4)), Ok(()));
  assert_eq!(client.classify_absent(sid(2)), AbsentStreamState::Closed);
  assert_eq!(client.classify_absent(sid(6)), AbsentStreamState::PeerIdle);
  assert_eq!(
    client.accept_peer_open(sid(2)),
    Err(StreamError::ProtocolError)
  );
  assert_eq!(
    client.accept_peer_open(sid(4)),
    Err(StreamError::ProtocolError)
  );

  // Server allocates even, accepts odd.
  let mut server = StreamIdTracker::new(false);
  assert_eq!(server.allocate_local(), Ok(sid(2)));
  assert_eq!(
    server.accept_peer_open(sid(2)),
    Err(StreamError::ProtocolError)
  );
  assert_eq!(server.accept_peer_open(sid(5)), Ok(()));
  assert_eq!(server.classify_absent(sid(1)), AbsentStreamState::Closed);
  assert_eq!(server.classify_absent(sid(3)), AbsentStreamState::Closed);
  assert_eq!(server.classify_absent(sid(7)), AbsentStreamState::PeerIdle);

  // 31-bit exhaustion detection.
  let mut near_end = StreamIdTracker::new(true);
  near_end.next_local_id = Some(StreamId::new(MAX_STREAM_ID).expect("max"));
  assert_eq!(near_end.allocate_local(), Ok(sid(MAX_STREAM_ID)));
  assert_eq!(near_end.peek_next_local(), None);
  assert_eq!(
    near_end.allocate_local(),
    Err(StreamError::StreamIdsExhausted)
  );
}

#[test]
fn concurrency_tracker_counts_open_and_half_closed_only() {
  let mut conc = ConcurrencyTracker::new(1, 2);
  conc.check_peer_open().expect("0 < 1");

  // Reserved does NOT count toward concurrency (RFC 9113 §5.1.2).
  conc.record_transition(true, StreamState::Idle, StreamState::ReservedRemote);
  assert_eq!(conc.peer_active(), 0);
  conc.check_peer_open().expect("reserved does not count");

  // Transitioning ReservedRemote -> HalfClosedLocal activates and counts.
  conc.record_transition(
    true,
    StreamState::ReservedRemote,
    StreamState::HalfClosedLocal,
  );
  assert_eq!(conc.peer_active(), 1);
  assert_eq!(conc.check_peer_open(), Err(StreamError::RefusedStream));

  // Closing decrements back to 0.
  conc.record_transition(
    true,
    StreamState::HalfClosedLocal,
    StreamState::Closed(ClosedReason::EndStream),
  );
  assert_eq!(conc.peer_active(), 0);
  conc.check_peer_open().expect("slot freed");

  // Local side independent from peer side.
  conc.record_transition(false, StreamState::Idle, StreamState::Open);
  conc.record_transition(false, StreamState::Idle, StreamState::HalfClosedLocal);
  assert_eq!(conc.local_active(), 2);
  assert_eq!(
    conc.check_local_open(),
    Err(StreamError::MaxConcurrentStreams)
  );
}

#[test]
fn full_request_response_interim_body_and_trailers_lifecycle() {
  let req_meta = meta_for(
    MessageKind::Request,
    &[
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/upload"),
      ("content-length", "5"),
    ],
  );
  let interim_meta = meta_for(MessageKind::Interim, &[(":status", "100")]);
  let resp_meta = meta_for(
    MessageKind::Response,
    &[(":status", "200"), ("content-length", "2")],
  );
  let trailers_meta = meta_for(MessageKind::Trailers, &[("x-digest", "abc")]);

  let mut client = StreamEntry::new_idle(
    false,
    DEFAULT_INITIAL_WINDOW_SIZE,
    DEFAULT_INITIAL_WINDOW_SIZE,
  )
  .expect("client entry");
  let mut server = StreamEntry::new_idle(
    true,
    DEFAULT_INITIAL_WINDOW_SIZE,
    DEFAULT_INITIAL_WINDOW_SIZE,
  )
  .expect("server entry");

  // Client sends POST headers (not END_STREAM); server receives.
  assert_eq!(
    client.on_send_headers(true, req_meta, false),
    Ok(StreamState::Open)
  );
  assert_eq!(
    server.on_recv_headers(false, req_meta, false),
    Ok(RecvDisposition::Process)
  );
  assert_eq!(server.state(), StreamState::Open);

  // Server sends 100 Continue (END_STREAM on 1xx MUST be rejected!).
  assert_eq!(
    server.on_send_headers(false, interim_meta, true),
    Err(StreamError::MalformedMessage)
  );
  assert_eq!(
    server.on_send_headers(false, interim_meta, false),
    Ok(StreamState::Open)
  );
  assert_eq!(
    client.on_recv_headers(true, interim_meta, true),
    Err(StreamError::MalformedMessage)
  );
  assert_eq!(
    client.on_recv_headers(true, interim_meta, false),
    Ok(RecvDisposition::Process)
  );

  // Client sends 5 bytes of DATA + trailers(END_STREAM).
  assert_eq!(client.on_send_data(true, 5, false), Ok(StreamState::Open));
  assert_eq!(
    server.on_recv_data(false, 5, 5, false),
    Ok(RecvDisposition::Process)
  );
  // Trailers without END_STREAM rejected.
  assert_eq!(
    client.on_send_headers(true, trailers_meta, false),
    Err(StreamError::MalformedMessage)
  );
  assert_eq!(
    client.on_send_headers(true, trailers_meta, true),
    Ok(StreamState::HalfClosedLocal)
  );
  assert_eq!(
    server.on_recv_headers(false, trailers_meta, true),
    Ok(RecvDisposition::Process)
  );
  assert_eq!(server.state(), StreamState::HalfClosedRemote);

  // Additional DATA on HalfClosedRemote is stream-scoped STREAM_CLOSED (RFC 9113 §5.1).
  let err = server.on_recv_data(false, 1, 1, false).unwrap_err();
  assert_eq!(err, StreamError::StreamClosed);
  assert_eq!(
    err.wire_error(sid(1)),
    Some((ErrorScope::Stream(sid(1)), H2Error::StreamClosed))
  );

  // Server sends final 200 OK + 2-byte DATA(END_STREAM) -> Closed(EndStream).
  assert_eq!(
    server.on_send_headers(false, resp_meta, false),
    Ok(StreamState::HalfClosedRemote)
  );
  assert_eq!(
    client.on_recv_headers(true, resp_meta, false),
    Ok(RecvDisposition::Process)
  );
  assert_eq!(
    server.on_send_data(false, 2, true),
    Ok(StreamState::Closed(ClosedReason::EndStream))
  );
  assert_eq!(
    client.on_recv_data(true, 2, 2, true),
    Ok(RecvDisposition::Process)
  );
  assert_eq!(client.state(), StreamState::Closed(ClosedReason::EndStream));

  // Racing WINDOW_UPDATE and RST_STREAM after Closed(EndStream) are ignored.
  assert_eq!(
    client.on_recv_window_update(100),
    Ok(RecvDisposition::Ignore)
  );
  assert_eq!(client.on_recv_rst(), Ok(RecvDisposition::Ignore));
  // DATA after Closed(EndStream) is connection-scoped STREAM_CLOSED.
  let err = client.on_recv_data(true, 1, 1, false).unwrap_err();
  assert_eq!(err, StreamError::StreamClosedConnection);
  assert_eq!(
    err.wire_error(sid(1)),
    Some((ErrorScope::Connection, H2Error::StreamClosed))
  );
}

#[test]
fn content_length_mismatch_bodiless_head_204_and_connect_tunnel_rules() {
  // Content-Length > 0 with END_STREAM on HEADERS -> MalformedMessage.
  let post_cl10 = meta_for(
    MessageKind::Request,
    &[
      (":method", "POST"),
      (":scheme", "https"),
      (":path", "/"),
      ("content-length", "10"),
    ],
  );
  let mut s = StreamEntry::new_idle(true, 65_535, 65_535).expect("entry");
  assert_eq!(
    s.on_recv_headers(false, post_cl10, true),
    Err(StreamError::MalformedMessage)
  );
  assert_eq!(s.state(), StreamState::Idle);

  // Content-Length underflow on DATA(END_STREAM) and overflow on DATA -> MalformedMessage.
  assert_eq!(
    s.on_recv_headers(false, post_cl10, false),
    Ok(RecvDisposition::Process)
  );
  assert_eq!(
    s.on_recv_data(false, 5, 5, true),
    Err(StreamError::MalformedMessage)
  );
  assert_eq!(
    s.on_recv_data(false, 11, 11, false),
    Err(StreamError::MalformedMessage)
  );

  // HEAD response with non-zero Content-Length: 0-byte DATA ok, non-zero DATA malformed.
  let head_req = meta_for(
    MessageKind::Request,
    &[(":method", "HEAD"), (":scheme", "https"), (":path", "/")],
  );
  let ok_cl500 = meta_for(
    MessageKind::Response,
    &[(":status", "200"), ("content-length", "500")],
  );
  let mut hc = StreamEntry::new_idle(false, 65_535, 65_535).expect("hc");
  hc.on_send_headers(true, head_req, true).expect("head");
  hc.on_recv_headers(true, ok_cl500, false).expect("200 head");
  assert_eq!(hc.resp_phase(), ResponsePhase::BodilessBody);
  assert_eq!(
    hc.on_recv_data(true, 1, 1, false),
    Err(StreamError::MalformedMessage)
  );
  hc.on_recv_data(true, 0, 0, true)
    .expect("empty DATA(ES) ok");
  assert_eq!(hc.state(), StreamState::Closed(ClosedReason::EndStream));

  // Extended CONNECT tunnel: DATA flows without Content-Length; trailers forbidden (RFC 9113 §8.5).
  let ext_req = meta_for(
    MessageKind::Request,
    &[
      (":method", "CONNECT"),
      (":protocol", "websocket"),
      (":scheme", "https"),
      (":path", "/ws"),
      (":authority", "example.com"),
    ],
  );
  let ok_200 = meta_for(MessageKind::Response, &[(":status", "200")]);
  let trailers = meta_for(MessageKind::Trailers, &[("x-t", "1")]);
  let mut tc = StreamEntry::new_idle(false, 65_535, 65_535).expect("tc");
  tc.on_send_headers(true, ext_req, false).expect("connect");
  assert!(tc.req_extended_connect());
  assert_eq!(tc.req_phase(), RequestPhase::Tunnel);
  assert_eq!(
    tc.on_send_headers(true, trailers, true),
    Err(StreamError::MalformedMessage)
  );
  tc.on_recv_headers(true, ok_200, false).expect("200 tunnel");
  assert_eq!(tc.resp_phase(), ResponsePhase::Tunnel);
  assert_eq!(
    tc.on_recv_headers(true, trailers, true),
    Err(StreamError::MalformedMessage)
  );
  tc.on_send_data(true, 16, false).expect("tunnel send");
  tc.on_recv_data(true, 16, 16, true).expect("tunnel recv");
}

#[test]
fn reserved_states_rst_races_and_settings_window_deltas() {
  let get_req = meta_for(
    MessageKind::Request,
    &[(":method", "GET"), (":scheme", "https"), (":path", "/push")],
  );
  let ok_200 = meta_for(MessageKind::Response, &[(":status", "200")]);

  // ReservedLocal permits WINDOW_UPDATE and SETTINGS_INITIAL_WINDOW_SIZE delta.
  let mut rl = StreamEntry::new_reserved_local(get_req, 65_535, 65_535).expect("rl");
  assert_eq!(rl.state(), StreamState::ReservedLocal);
  assert!(rl.state().has_active_send_window());
  rl.on_recv_window_update(1000)
    .expect("wu on reserved local");
  rl.apply_peer_initial_window_delta(65_535, 10_000)
    .expect("settings delta");
  assert_eq!(rl.send_window().size(), 11_000);
  // DATA on ReservedLocal is connection PROTOCOL_ERROR.
  assert_eq!(
    rl.on_recv_data(false, 1, 1, false),
    Err(StreamError::ProtocolError)
  );
  // Server opens ReservedLocal with HEADERS -> HalfClosedRemote.
  assert_eq!(
    rl.on_send_headers(false, ok_200, false),
    Ok(StreamState::HalfClosedRemote)
  );

  // ReservedRemote rejects WINDOW_UPDATE with connection PROTOCOL_ERROR (RFC 9113 §5.1).
  let mut rr = StreamEntry::new_reserved_remote(get_req, 65_535, 65_535).expect("rr");
  assert_eq!(
    rr.on_recv_window_update(100),
    Err(StreamError::ProtocolError)
  );
  assert_eq!(
    rr.on_recv_headers(true, ok_200, false),
    Ok(RecvDisposition::Process)
  );
  assert_eq!(rr.state(), StreamState::HalfClosedLocal);

  // ResetLocalWhileOpen tolerates racing DATA and HEADERS; ResetRemote rejects them.
  let mut open = StreamEntry::new_idle(false, 65_535, 65_535).expect("open");
  open.on_send_headers(true, get_req, false).expect("open");
  assert_eq!(
    open.on_send_rst(),
    Ok(StreamState::Closed(ClosedReason::ResetLocalWhileOpen))
  );
  assert_eq!(
    open.on_recv_data(true, 10, 10, false),
    Ok(RecvDisposition::Ignore)
  );
  assert_eq!(
    open.on_recv_headers(true, ok_200, true),
    Ok(RecvDisposition::Ignore)
  );

  let mut remote_rst = StreamEntry::new_idle(false, 65_535, 65_535).expect("rrst");
  remote_rst
    .on_send_headers(true, get_req, false)
    .expect("open");
  assert_eq!(remote_rst.on_recv_rst(), Ok(RecvDisposition::Process));
  assert_eq!(
    remote_rst.on_recv_data(true, 1, 1, false),
    Err(StreamError::StreamClosedConnection)
  );
  assert_eq!(
    remote_rst.on_recv_window_update(1),
    Err(StreamError::StreamClosedConnection)
  );

  // Closed streams ignore SETTINGS_INITIAL_WINDOW_SIZE deltas (even extreme ones).
  assert_eq!(
    remote_rst.apply_peer_initial_window_delta(0, MAX_WINDOW_SIZE),
    Ok(())
  );
}
