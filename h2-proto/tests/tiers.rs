//! Bare-tier smoke test: proves `h2-proto` builds and runs end-to-end client
//! and server HTTP/2 connections with `--no-default-features` (no `std`, no
//! `alloc`) using caller-provided stack buffers and [`StreamSlot`].
//!
//! Run as:
//! ```sh
//! cargo test -p h2-proto --no-default-features --test tiers
//! ```

use h2_proto::{
  BareBuffers, BareConnection, BareHpackBuffers, BareRxBuffers, BareTxBuffers, Client,
  DEFAULT_MAX_FRAME_SIZE, Event, H2Error, InboundItem, Limits, Priority, Server, StreamId,
  StreamSlot, hpack::EntryMeta,
};

fn drain_to_peer<RoA, RoB>(
  src: &mut BareConnection<'_, RoA>,
  dst: &mut BareConnection<'_, RoB>,
  wire_buf: &mut [u8],
  chunk_limit: usize,
  on_item: &mut impl FnMut(InboundItem<'_>),
) -> usize
where
  RoA: h2_proto::Role,
  RoB: h2_proto::Role,
{
  let mut total = 0usize;
  while let Some(tx) = src.poll_transmit() {
    let mut len = 0usize;
    for seg in tx.segments() {
      let avail = wire_buf.len().saturating_sub(len);
      let take = seg.len().min(avail).min(chunk_limit.saturating_sub(len));
      if take == 0 {
        break;
      }
      wire_buf[len..len + take].copy_from_slice(&seg[..take]);
      len += take;
    }
    assert!(len > 0, "bare transmit must make progress");
    src.consume_transmit(len).expect("consume_transmit");
    let fed = dst
      .handle_bytes(&wire_buf[..len], &mut *on_item)
      .expect("handle_bytes");
    assert_eq!(fed, len);
    total += len;
  }
  total
}

#[test]
fn bare_tier_client_server_end_to_end_zero_alloc_loopback() {
  let c_limits = Limits::for_client()
    .with_header_table_size(0)
    .with_max_concurrent_streams(4)
    .with_max_header_list_size(512)
    .with_auto_window_update_threshold(1);
  let s_limits = Limits::for_server()
    .with_header_table_size(0)
    .with_max_concurrent_streams(4)
    .with_max_header_list_size(512)
    .with_auto_window_update_threshold(1);

  let mut c_rx_frame = [0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut c_cont = [0u8; 512];
  let mut c_hpack_rx = [0u8; 4096];
  let mut c_tx_buf = [0u8; 1536];
  let mut c_tx_hpack = [0u8; 512];
  let mut c_dec_bytes = [0u8; 4096];
  let mut c_dec_meta = [EntryMeta::default(); 128];
  let mut c_streams = [StreamSlot::EMPTY; 4];

  let mut s_rx_frame = [0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_cont = [0u8; 512];
  let mut s_hpack_rx = [0u8; 4096];
  let mut s_tx_buf = [0u8; 1536];
  let mut s_tx_hpack = [0u8; 512];
  let mut s_dec_bytes = [0u8; 4096];
  let mut s_dec_meta = [EntryMeta::default(); 128];
  let mut s_streams = [StreamSlot::EMPTY; 4];

  let mut client = BareConnection::<Client>::with_buffers(
    c_limits,
    BareBuffers::new(
      BareRxBuffers::new(&mut c_rx_frame, &mut c_cont, &mut c_hpack_rx),
      BareTxBuffers::new(&mut c_tx_buf, &mut c_tx_hpack),
      BareHpackBuffers::decoder_only(&mut c_dec_bytes, &mut c_dec_meta),
      &mut c_streams,
    ),
  )
  .expect("bare client");

  let mut server = BareConnection::<Server>::with_buffers(
    s_limits,
    BareBuffers::new(
      BareRxBuffers::new(&mut s_rx_frame, &mut s_cont, &mut s_hpack_rx),
      BareTxBuffers::new(&mut s_tx_buf, &mut s_tx_hpack),
      BareHpackBuffers::decoder_only(&mut s_dec_bytes, &mut s_dec_meta),
      &mut s_streams,
    ),
  )
  .expect("bare server");

  client.start().expect("client start");
  server.start().expect("server start");

  let mut wire = [0u8; 512];
  // Handshake using tiny 7-byte chunks across preface + SETTINGS + ACKs.
  drain_to_peer(&mut client, &mut server, &mut wire, 7, &mut |_| {});
  drain_to_peer(&mut server, &mut client, &mut wire, 7, &mut |_| {});
  drain_to_peer(&mut client, &mut server, &mut wire, 7, &mut |_| {});
  drain_to_peer(&mut server, &mut client, &mut wire, 7, &mut |_| {});

  assert!(client.peer_settings_received());
  assert!(server.peer_settings_received());
  assert!(!client.peer_supports_connect_protocol());

  // Send RFC 9218 PRIORITY_UPDATE + POST request with body + trailers.
  let sid_expected = StreamId::new(1).expect("sid 1");
  client
    .send_priority_update(sid_expected, Priority::new(1, true).expect("prio"))
    .expect("priority update");
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "bare.example"),
        (":path", "/echo"),
        ("content-length", "11"),
      ],
      false,
    )
    .expect("send_request");
  assert_eq!(sid, sid_expected);
  let sent = client
    .send_data(sid, b"hello bare!", false)
    .expect("send_data");
  assert_eq!(sent, 11);
  client
    .send_trailers(sid, &[("x-req-trailer", "ok")])
    .expect("send_trailers");

  let mut server_req_done = false;
  let mut server_trailer_done = false;
  let mut body_buf = [0u8; 32];
  let mut body_len = 0usize;
  drain_to_peer(
    &mut client,
    &mut server,
    &mut wire,
    13,
    &mut |item| match item {
      InboundItem::HeadersComplete(hc) => {
        assert_eq!(hc.stream_id(), sid);
        if hc.is_trailers() {
          server_trailer_done = true;
          assert!(hc.end_stream());
        } else {
          server_req_done = true;
          assert_eq!(hc.meta().content_length(), Some(11));
        }
      }
      InboundItem::Data(d) => {
        let end = body_len + d.payload().len();
        body_buf[body_len..end].copy_from_slice(d.payload());
        body_len = end;
      }
      _ => {}
    },
  );
  assert!(server_req_done);
  assert!(server_trailer_done);
  assert_eq!(&body_buf[..body_len], b"hello bare!");
  server.release_data(sid, 11).expect("release_data");

  let mut saw_prio = false;
  while let Some(ev) = server.poll_event() {
    if let Event::PriorityUpdate(pu) = ev {
      assert_eq!(pu.stream_id(), sid);
      assert_eq!(pu.priority(), Priority::new(1, true).expect("prio"));
      saw_prio = true;
    }
  }
  assert!(saw_prio);

  // Server replies 200 OK + DATA(END_STREAM).
  server
    .send_response(sid, &[(":status", "200"), ("content-length", "4")], false)
    .expect("send_response");
  assert_eq!(server.send_data(sid, b"pong", true).expect("send_data"), 4);

  let mut client_status = None;
  let mut resp_buf = [0u8; 16];
  let mut resp_len = 0usize;
  let mut resp_end = false;
  drain_to_peer(
    &mut server,
    &mut client,
    &mut wire,
    11,
    &mut |item| match item {
      InboundItem::HeadersComplete(hc) => {
        client_status = hc.meta().status_code();
      }
      InboundItem::Data(d) => {
        let end = resp_len + d.payload().len();
        resp_buf[resp_len..end].copy_from_slice(d.payload());
        resp_len = end;
        resp_end = d.end_stream();
      }
      _ => {}
    },
  );
  assert_eq!(client_status, Some(200));
  assert_eq!(&resp_buf[..resp_len], b"pong");
  assert!(resp_end);
  client.release_data(sid, 4).expect("client release_data");
  assert_eq!(client.active_local_streams(), 0);
  assert_eq!(server.active_peer_streams(), 0);

  // Two-phase graceful GOAWAY over bare buffers.
  server
    .begin_graceful_shutdown(*b"BAREGOAW")
    .expect("begin_graceful_shutdown");
  drain_to_peer(&mut server, &mut client, &mut wire, 32, &mut |_| {});
  drain_to_peer(&mut client, &mut server, &mut wire, 32, &mut |_| {});
  drain_to_peer(&mut server, &mut client, &mut wire, 32, &mut |_| {});
  assert_eq!(client.peer_goaway_last_stream_id(), Some(sid));
  assert_eq!(
    client.send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "bare.example"),
        (":path", "/")
      ],
      true
    ),
    Err(h2_proto::Error::GoingAway)
  );
  assert_eq!(client.fatal_error(), None);
  assert_eq!(server.fatal_error(), None);
  assert_ne!(H2Error::NoError, H2Error::ProtocolError);
}
