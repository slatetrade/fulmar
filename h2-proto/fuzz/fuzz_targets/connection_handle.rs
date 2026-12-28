//! Fuzz target: arbitrary bytes and API sequences on `h2_proto::Connection`
//! (both `Client` and `Server` roles) must never panic, closed connections
//! remain terminal, and honest client/server exchanges preserve decoded headers.
#![no_main]

use std::collections::{BTreeMap, VecDeque};

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, Error, H2Error, HeaderField, InboundItem, Limits,
  Priority, Role, Server, SettingsUpdate, StreamId,
};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

/// Empty peer SETTINGS frame (`length = 0, type = 0x04, flags = 0x00, stream = 0`).
const PEER_EMPTY_SETTINGS: &[u8] = &[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];

fn drain_tx<Ro: Role>(conn: &mut Connection<Ro>, out: &mut VecDeque<u8>) {
  while let Some(tx) = conn.poll_transmit() {
    let bytes = tx.bytes();
    out.extend(bytes);
    let n = bytes.len();
    conn
      .consume_transmit(n)
      .expect("consume exact transmit len");
  }
}

fn drain_tx_discard<Ro: Role>(conn: &mut Connection<Ro>) {
  while let Some(tx) = conn.poll_transmit() {
    let n = tx.len();
    conn
      .consume_transmit(n)
      .expect("consume exact transmit len");
  }
}

fn feed_all<Ro: Role>(
  conn: &mut Connection<Ro>,
  mut bytes: &[u8],
  chunk_size: usize,
  mut on_item: impl FnMut(InboundItem<'_>),
) -> Result<(), Error> {
  let step = chunk_size.max(1);
  while !bytes.is_empty() {
    let take = bytes.len().min(step);
    let n = conn.handle_bytes(&bytes[..take], &mut on_item)?;
    assert!(n <= take, "handle_bytes consumed more than supplied");
    bytes = &bytes[n..];
    while conn.poll_event().is_some() {}
    if n == 0 {
      // Backpressure cleared by draining events above; retry once before stopping.
      let n2 = conn.handle_bytes(&bytes[..bytes.len().min(step)], &mut on_item)?;
      bytes = &bytes[n2..];
      while conn.poll_event().is_some() {}
      if n2 == 0 {
        break;
      }
    }
  }
  Ok(())
}

fuzz_target!(|data: &[u8]| {
  // ── 1) Adversarial bytes directly into Server (raw and post-preface/SETTINGS). ──
  {
    let mut server = Connection::<Server>::new(Limits::for_server());
    let _ = server.start();
    let _ = feed_all(&mut server, data, 19, |_| {});
    drain_tx_discard(&mut server);
    while server.poll_event().is_some() {}
  }
  {
    let mut server = Connection::<Server>::new(
      Limits::for_server()
        .with_max_concurrent_streams(8)
        .with_max_header_list_size(1_024)
        .with_enable_connect_protocol(true),
    );
    let _ = server.start();
    let mut open_streams = Vec::new();
    let _ = feed_all(&mut server, CLIENT_CONNECTION_PREFACE, 7, |_| {});
    let _ = feed_all(&mut server, PEER_EMPTY_SETTINGS, 9, |_| {});
    let res = feed_all(&mut server, data, 13, |item| match item {
      InboundItem::HeadersComplete(hc) => open_streams.push(hc.stream_id()),
      InboundItem::HeadersTooLarge(tl) => open_streams.push(tl.stream_id()),
      _ => {}
    });
    if matches!(res, Err(Error::Closed)) {
      // Terminal state must stay terminal.
      assert!(matches!(
        server.handle_bytes(&[0u8; 9], |_| {}),
        Err(Error::Closed)
      ));
    }
    let val = String::from_utf8_lossy(data);
    let resp_headers = [
      HeaderField::new(b":status", b"200"),
      HeaderField::new(b"x-fuzz", val.as_bytes()),
    ];
    for sid in open_streams.into_iter().take(2) {
      let _ = server.send_response(sid, &resp_headers, false);
      let _ = server.start_data(sid, 4, false);
      let _ = server.send_trailers(sid, &[("x-trailer", "ok")]);
    }
    let _ = server.handle_eof();
    drain_tx_discard(&mut server);
    while server.poll_event().is_some() {}
  }

  // ── 2) Adversarial bytes directly into Client (raw and post-SETTINGS). ─────────
  {
    let mut client = Connection::<Client>::new(
      Limits::for_client()
        .with_max_concurrent_streams(8)
        .with_max_header_list_size(1_024),
    );
    let _ = client.start();
    let val = String::from_utf8_lossy(data);
    let req_headers = [
      HeaderField::new(b":method", b"POST"),
      HeaderField::new(b":scheme", b"https"),
      HeaderField::new(b":authority", b"example.com"),
      HeaderField::new(b":path", b"/fuzz"),
      HeaderField::new(b"x-fuzz", val.as_bytes()),
      HeaderField::never_indexed(b"authorization", b"Bearer secret"),
    ];
    if let Ok(sid) = client.send_request(&req_headers, false) {
      let _ = client.start_data(sid, 8, true);
    }
    drain_tx_discard(&mut client);
    let _ = feed_all(&mut client, PEER_EMPTY_SETTINGS, 5, |_| {});
    let res = feed_all(&mut client, data, 11, |_| {});
    if matches!(res, Err(Error::Closed)) {
      assert!(matches!(
        client.handle_bytes(&[0u8; 9], |_| {}),
        Err(Error::Closed)
      ));
    }
    let _ = client.handle_eof();
    drain_tx_discard(&mut client);
    while client.poll_event().is_some() {}
  }

  // ── 3) Structured Client <-> Server loopback pair with table resizes & chunks. ──
  let mut u = Unstructured::new(data);
  let table_sizes: [u32; 4] = [0, 128, 512, 4_096];
  let c_enc = table_sizes[usize::from(u.arbitrary::<u8>().unwrap_or(3)) % table_sizes.len()];
  let s_enc = table_sizes[usize::from(u.arbitrary::<u8>().unwrap_or(3)) % table_sizes.len()];
  let c_dec = table_sizes[usize::from(u.arbitrary::<u8>().unwrap_or(3)) % table_sizes.len()];
  let s_dec = table_sizes[usize::from(u.arbitrary::<u8>().unwrap_or(3)) % table_sizes.len()];

  let mut client = Connection::<Client>::new(
    Limits::for_client()
      .with_encoder_table_size(c_enc)
      .with_header_table_size(c_dec)
      .with_max_concurrent_streams(8),
  );
  let mut server = Connection::<Server>::new(
    Limits::for_server()
      .with_encoder_table_size(s_enc)
      .with_header_table_size(s_dec)
      .with_max_concurrent_streams(8),
  );
  client.start().expect("client start");
  server.start().expect("server start");

  let mut c2s = VecDeque::new();
  let mut s2c = VecDeque::new();
  drain_tx(&mut client, &mut c2s);
  drain_tx(&mut server, &mut s2c);

  let mut expected_req: BTreeMap<StreamId, Vec<(Vec<u8>, Vec<u8>)>> = BTreeMap::new();
  let mut expected_resp: BTreeMap<StreamId, Vec<(Vec<u8>, Vec<u8>)>> = BTreeMap::new();
  let mut srv_buf: BTreeMap<StreamId, Vec<(Vec<u8>, Vec<u8>)>> = BTreeMap::new();
  let mut cli_buf: BTreeMap<StreamId, Vec<(Vec<u8>, Vec<u8>)>> = BTreeMap::new();
  let mut srv_open: Vec<StreamId> = Vec::new();
  let mut cli_open: Vec<StreamId> = Vec::new();

  let paths = ["/", "/items?a=1", "/orders?seq=42", "/assets/app.js"];
  let hosts = ["a.example", "b.example"];

  for _ in 0..48 {
    let Ok(op) = u.int_in_range(0u8..=10) else {
      break;
    };
    match op {
      0 | 1 => {
        // Deliver chunk from client -> server.
        if !c2s.is_empty() {
          let take = u.int_in_range(1usize..=c2s.len().min(64)).unwrap_or(1);
          let chunk: Vec<u8> = c2s.drain(..take).collect();
          let mut off = 0usize;
          while off < chunk.len() {
            let n = server
              .handle_bytes(&chunk[off..], |item| match item {
                InboundItem::HeaderField(hf) => {
                  srv_buf
                    .entry(hf.stream_id())
                    .or_default()
                    .push((hf.field().name().to_vec(), hf.field().value().to_vec()));
                }
                InboundItem::HeadersComplete(hc) => {
                  let sid = hc.stream_id();
                  let got = srv_buf.remove(&sid).unwrap_or_default();
                  if let Some(exp) = expected_req.remove(&sid) {
                    assert_eq!(got, exp, "request headers mismatch on {sid:?}");
                  }
                  if !srv_open.contains(&sid) {
                    srv_open.push(sid);
                  }
                }
                InboundItem::Data(d) => {
                  let _ = d.payload();
                }
                _ => {}
              })
              .expect("honest client bytes must not fail server");
            off += n;
            while server.poll_event().is_some() {}
            if n == 0 {
              break;
            }
          }
          drain_tx(&mut server, &mut s2c);
        }
      }
      2 | 3 => {
        // Deliver chunk from server -> client.
        if !s2c.is_empty() {
          let take = u.int_in_range(1usize..=s2c.len().min(64)).unwrap_or(1);
          let chunk: Vec<u8> = s2c.drain(..take).collect();
          let mut off = 0usize;
          while off < chunk.len() {
            let n = client
              .handle_bytes(&chunk[off..], |item| match item {
                InboundItem::HeaderField(hf) => {
                  cli_buf
                    .entry(hf.stream_id())
                    .or_default()
                    .push((hf.field().name().to_vec(), hf.field().value().to_vec()));
                }
                InboundItem::HeadersComplete(hc) => {
                  let sid = hc.stream_id();
                  let got = cli_buf.remove(&sid).unwrap_or_default();
                  if let Some(exp) = expected_resp.remove(&sid) {
                    assert_eq!(got, exp, "response headers mismatch on {sid:?}");
                  }
                }
                InboundItem::Data(d) => {
                  let _ = d.payload();
                }
                _ => {}
              })
              .expect("honest server bytes must not fail client");
            off += n;
            while client.poll_event().is_some() {}
            if n == 0 {
              break;
            }
          }
          drain_tx(&mut client, &mut c2s);
        }
      }
      4 | 5 => {
        // Client opens a request with varied headers.
        let p = paths[usize::from(u.arbitrary::<u8>().unwrap_or(0)) % paths.len()];
        let h = hosts[usize::from(u.arbitrary::<u8>().unwrap_or(0)) % hosts.len()];
        let tag = format!("v-{}", u.arbitrary::<u8>().unwrap_or(0) % 16);
        let tok = format!("tok-{}", u.arbitrary::<u16>().unwrap_or(0));
        let end = u.arbitrary::<bool>().unwrap_or(true);
        let fields = [
          HeaderField::new(b":method", b"GET"),
          HeaderField::new(b":scheme", b"https"),
          HeaderField::new(b":authority", h.as_bytes()),
          HeaderField::new(b":path", p.as_bytes()),
          HeaderField::new(b"x-tag", tag.as_bytes()),
          HeaderField::new(b"x-nonce", tok.as_bytes()),
          HeaderField::never_indexed(b"authorization", b"Bearer s3cr3t"),
        ];
        if let Ok(sid) = client.send_request(&fields, end) {
          let exp: Vec<(Vec<u8>, Vec<u8>)> = fields
            .iter()
            .map(|f| (f.name().to_vec(), f.value().to_vec()))
            .collect();
          expected_req.insert(sid, exp);
          if !end {
            cli_open.push(sid);
          }
          drain_tx(&mut client, &mut c2s);
        }
      }
      6 => {
        // Server responds to an open request.
        if let Some(sid) = srv_open.pop() {
          let etag = format!("\"e-{}\"", u.arbitrary::<u8>().unwrap_or(0) % 8);
          let fields = [
            HeaderField::new(b":status", b"200"),
            HeaderField::new(b"content-type", b"text/plain"),
            HeaderField::new(b"etag", etag.as_bytes()),
            HeaderField::new(b"cache-control", b"max-age=60"),
          ];
          if server.send_response(sid, &fields, true).is_ok() {
            let exp: Vec<(Vec<u8>, Vec<u8>)> = fields
              .iter()
              .map(|f| (f.name().to_vec(), f.value().to_vec()))
              .collect();
            expected_resp.insert(sid, exp);
            drain_tx(&mut server, &mut s2c);
          }
        }
      }
      7 => {
        // Dynamic table size update via SETTINGS on either side.
        let sz = table_sizes[usize::from(u.arbitrary::<u8>().unwrap_or(0)) % table_sizes.len()];
        let upd = SettingsUpdate::new().with_header_table_size(sz);
        if u.arbitrary::<bool>().unwrap_or(true) {
          let _ = client.update_settings(upd);
          drain_tx(&mut client, &mut c2s);
        } else {
          let _ = server.update_settings(upd);
          drain_tx(&mut server, &mut s2c);
        }
      }
      8 => {
        // Client sends DATA or finishes an open request stream.
        if let Some(sid) = cli_open.pop() {
          if let Ok(ds) = client.start_data(sid, 4, true) {
            c2s.extend(ds.header());
            c2s.extend(&b"body"[..ds.len()]);
          } else {
            let _ = client.reset_stream(sid, H2Error::Cancel);
          }
          drain_tx(&mut client, &mut c2s);
        }
      }
      9 => {
        let _ = client.send_ping([1, 2, 3, 4, 5, 6, 7, 8]);
        drain_tx(&mut client, &mut c2s);
      }
      _ => {
        if let Some(sid) = StreamId::new(1) {
          let _ = client.send_priority_update(sid, Priority::DEFAULT);
          drain_tx(&mut client, &mut c2s);
        }
      }
    }
  }
  let _ = client.go_away(H2Error::NoError, b"");
  let _ = server.begin_graceful_shutdown([0; 8]);
  let _ = server.finish_graceful_shutdown();
  drain_tx_discard(&mut client);
  drain_tx_discard(&mut server);
});
