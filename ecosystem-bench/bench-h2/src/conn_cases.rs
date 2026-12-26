//! Rows 6g, 6h, 6i: HTTP/2 connection cores (single exchange, 100 concurrent
//! streams, 1 MiB download and 1 MiB upload in 16 KiB frames with flow-control
//! credit).
//!
//! Compares sans-I/O cores (`h2-proto`, C `nghttp2`, `turnloop-http`) in the
//! headline group, and places async-runtime `h2` (over an in-memory
//! `tokio::io::duplex` pipe) in its own separate `operation_group` beside them.

use std::ffi::c_void;
use std::hint::black_box;
use std::ptr;

use bench_common::fixtures::{FNV_OFFSET, fnv1a_bytes, hash_header_ordered};
use bench_common::h2_h3::{
  BULK_BODY_LEN, EXCHANGE_BODY_LEN, FieldListOracle, H2_DATA_FRAME_LEN, bulk_body_1m,
  exchange_body_400, post_request_oracle, request_oracle, response_oracle_with_len,
};
use bench_common::{BenchCase, CaseMeta};
use bytes::Bytes;
use h2_proto::{
  Client, Connection as H2Conn, DEFAULT_INITIAL_WINDOW_SIZE, InboundItem, Limits, Role, Server,
  StreamId,
};
use libnghttp2_sys as ng;

use crate::c_ffi::{Ng2Headers, nghttp2_mem_table, to_nghttp2_nvs};

const CONCURRENT_STREAMS: usize = 100;
const MAX_CONCURRENT_SETTING: u32 = 256;

// ============================================================================
// fulmar h2-proto::Connection driver harness (real driver interface)
// ============================================================================

struct FulmarStats {
  hdr_count: usize,
  hdr_hash: u64,
  headers_complete: usize,
  data_len: usize,
  data_hash: u64,
  last_stream: Option<StreamId>,
  opened_streams: Vec<StreamId>,
}

impl FulmarStats {
  fn new() -> Self {
    Self {
      hdr_count: 0,
      hdr_hash: FNV_OFFSET,
      headers_complete: 0,
      data_len: 0,
      data_hash: FNV_OFFSET,
      last_stream: None,
      opened_streams: Vec::with_capacity(CONCURRENT_STREAMS),
    }
  }

  fn reset(&mut self) {
    self.hdr_count = 0;
    self.hdr_hash = FNV_OFFSET;
    self.headers_complete = 0;
    self.data_len = 0;
    self.data_hash = FNV_OFFSET;
    self.last_stream = None;
    self.opened_streams.clear();
  }
}

/// Zero-allocation `h2_proto::Headers` adapter over owned `(String, String)` pairs.
struct OwnedH2Headers<'a>(&'a [(String, String)]);

impl h2_proto::Headers for OwnedH2Headers<'_> {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(h2_proto::HeaderField<'_>)) -> Result<(), h2_proto::Error> {
    for (k, v) in self.0 {
      f(h2_proto::HeaderField::new(k.as_bytes(), v.as_bytes()));
    }
    Ok(())
  }
}

struct FulmarPair {
  client: H2Conn<Client>,
  server: H2Conn<Server>,
  wire: Vec<u8>,
}

impl FulmarPair {
  fn new() -> Self {
    // Match `fulmar-h2` engine defaults: RFC 9113 default 65,535-octet flow-control
    // windows with `window / 4` update threshold and 256 concurrent streams so 6h
    // runs 100 open streams and 6i exercises real WINDOW_UPDATE credit loops.
    let win = DEFAULT_INITIAL_WINDOW_SIZE;
    let thresh = win / 4;
    let c_limits = Limits::for_client()
      .with_enable_push(false)
      .with_max_local_streams(MAX_CONCURRENT_SETTING)
      .with_max_events(512)
      .with_stream_update_threshold(thresh)
      .with_connection_update_threshold(thresh)
      .with_initial_window_size(win)
      .expect("client stream window")
      .with_connection_window_size(win)
      .expect("client conn window");
    let s_limits = Limits::for_server()
      .with_max_concurrent_streams(MAX_CONCURRENT_SETTING)
      .with_max_events(512)
      .with_stream_update_threshold(thresh)
      .with_connection_update_threshold(thresh)
      .with_initial_window_size(win)
      .expect("server stream window")
      .with_connection_window_size(win)
      .expect("server conn window");

    let mut pair = Self {
      client: H2Conn::new(c_limits),
      server: H2Conn::new(s_limits),
      wire: Vec::with_capacity(32_768),
    };
    pair.client.start().expect("client start");
    pair.server.start().expect("server start");
    let mut dummy = FulmarStats::new();
    for _ in 0..4 {
      pair.pump_c2s(&mut dummy, false);
      pair.pump_s2c(&mut dummy, false);
    }
    assert!(pair.client.peer_settings_received() && pair.server.peer_settings_received());
    pair
  }

  fn feed_conn<Ro: Role>(
    dst: &mut H2Conn<Ro>,
    mut input: &[u8],
    stats: &mut FulmarStats,
    check_hashes: bool,
  ) {
    while !input.is_empty() {
      let taken = dst
        .handle_bytes(input, |item| match item {
          InboundItem::HeaderField(hf) => {
            let field = hf.field();
            stats.hdr_count += 1;
            if check_hashes {
              stats.hdr_hash = hash_header_ordered(stats.hdr_hash, field.name(), field.value());
            } else {
              stats.hdr_hash = stats
                .hdr_hash
                .wrapping_add(field.name().len() as u64 + field.value().len() as u64);
            }
          }
          InboundItem::HeadersComplete(hc) => {
            stats.headers_complete += 1;
            stats.last_stream = Some(hc.stream_id());
            stats.opened_streams.push(hc.stream_id());
          }
          InboundItem::Data(d) => {
            let p = d.payload();
            stats.data_len += p.len();
            if check_hashes {
              stats.data_hash = fnv1a_bytes(stats.data_hash, p);
            } else {
              stats.data_hash = stats.data_hash.wrapping_add(p.len() as u64);
            }
          }
          _ => {}
        })
        .expect("h2-proto handle_bytes");
      input = &input[taken..];
      while dst.poll_event().is_some() {}
    }
  }

  fn pump_c2s(&mut self, srv_stats: &mut FulmarStats, check_hashes: bool) {
    while let Some(tx) = self.client.poll_transmit() {
      let len = tx.len();
      self.wire.clear();
      self.wire.extend_from_slice(tx.bytes());
      self
        .client
        .consume_transmit(len)
        .expect("c consume_transmit");
      Self::feed_conn(&mut self.server, &self.wire, srv_stats, check_hashes);
    }
  }

  fn pump_s2c(&mut self, cli_stats: &mut FulmarStats, check_hashes: bool) {
    while let Some(tx) = self.server.poll_transmit() {
      let len = tx.len();
      self.wire.clear();
      self.wire.extend_from_slice(tx.bytes());
      self
        .server
        .consume_transmit(len)
        .expect("s consume_transmit");
      Self::feed_conn(&mut self.client, &self.wire, cli_stats, check_hashes);
    }
  }

  fn send_body_c2s(
    &mut self,
    sid: StreamId,
    body: &[u8],
    srv_stats: &mut FulmarStats,
    cli_stats: &mut FulmarStats,
    check_hashes: bool,
  ) {
    let mut off = 0usize;
    while off < body.len() {
      let rem = body.len() - off;
      let ask = rem.min(H2_DATA_FRAME_LEN);
      let is_last = off + ask == body.len();
      match self.client.start_data(sid, ask, is_last) {
        Ok(start) => {
          let n = start.len();
          Self::feed_conn(&mut self.server, start.header(), srv_stats, check_hashes);
          Self::feed_conn(
            &mut self.server,
            &body[off..off + n],
            srv_stats,
            check_hashes,
          );
          off += n;
          self
            .server
            .release_data(sid, n as u32)
            .expect("s release_data");
          let _ = self.server.flush_window_updates();
          self.pump_s2c(cli_stats, check_hashes);
        }
        Err(h2_proto::Error::FlowControlBlocked) => {
          let _ = self.server.flush_window_updates();
          self.pump_s2c(cli_stats, check_hashes);
        }
        Err(h2_proto::Error::WouldBlock) => {
          self.pump_c2s(srv_stats, check_hashes);
        }
        Err(e) => panic!("client start_data failed: {e:?}"),
      }
    }
  }

  fn send_body_s2c(
    &mut self,
    sid: StreamId,
    body: &[u8],
    cli_stats: &mut FulmarStats,
    srv_stats: &mut FulmarStats,
    check_hashes: bool,
  ) {
    let mut off = 0usize;
    while off < body.len() {
      let rem = body.len() - off;
      let ask = rem.min(H2_DATA_FRAME_LEN);
      let is_last = off + ask == body.len();
      match self.server.start_data(sid, ask, is_last) {
        Ok(start) => {
          let n = start.len();
          Self::feed_conn(&mut self.client, start.header(), cli_stats, check_hashes);
          Self::feed_conn(
            &mut self.client,
            &body[off..off + n],
            cli_stats,
            check_hashes,
          );
          off += n;
          self
            .client
            .release_data(sid, n as u32)
            .expect("c release_data");
          let _ = self.client.flush_window_updates();
          self.pump_c2s(srv_stats, check_hashes);
        }
        Err(h2_proto::Error::FlowControlBlocked) => {
          let _ = self.client.flush_window_updates();
          self.pump_c2s(srv_stats, check_hashes);
        }
        Err(h2_proto::Error::WouldBlock) => {
          self.pump_s2c(cli_stats, check_hashes);
        }
        Err(e) => panic!("server start_data failed: {e:?}"),
      }
    }
  }
}

// ============================================================================
// C nghttp2 session pair (`mem_recv2` / `mem_send2`)
// ============================================================================

struct NgDataCursor {
  ptr: *const u8,
  len: usize,
  off: usize,
}

struct NgRecvState {
  check_hashes: bool,
  hdr_count: usize,
  hdr_hash: u64,
  data_len: usize,
  data_hash: u64,
  completed_headers: Vec<i32>,
}

impl NgRecvState {
  fn new(check_hashes: bool) -> Self {
    Self {
      check_hashes,
      hdr_count: 0,
      hdr_hash: FNV_OFFSET,
      data_len: 0,
      data_hash: FNV_OFFSET,
      completed_headers: Vec::with_capacity(CONCURRENT_STREAMS),
    }
  }

  fn reset(&mut self, check_hashes: bool) {
    self.check_hashes = check_hashes;
    self.hdr_count = 0;
    self.hdr_hash = FNV_OFFSET;
    self.data_len = 0;
    self.data_hash = FNV_OFFSET;
    self.completed_headers.clear();
  }
}

unsafe extern "C" fn ng_on_header(
  _session: *mut ng::nghttp2_session,
  _frame: *const ng::nghttp2_frame,
  name: *const u8,
  namelen: usize,
  value: *const u8,
  valuelen: usize,
  _flags: u8,
  user_data: *mut c_void,
) -> libc::c_int {
  // SAFETY: `user_data` points to `NgRecvState` boxed on the heap for session lifetime.
  let st = unsafe { &mut *(user_data as *mut NgRecvState) };
  st.hdr_count += 1;
  if st.check_hashes {
    // SAFETY: Valid slices for the callback duration.
    let n = unsafe { std::slice::from_raw_parts(name, namelen) };
    let v = unsafe { std::slice::from_raw_parts(value, valuelen) };
    st.hdr_hash = hash_header_ordered(st.hdr_hash, n, v);
  } else {
    st.hdr_hash = st.hdr_hash.wrapping_add(namelen as u64 + valuelen as u64);
  }
  0
}

unsafe extern "C" fn ng_on_data_chunk(
  _session: *mut ng::nghttp2_session,
  _flags: u8,
  _stream_id: i32,
  data: *const u8,
  len: usize,
  user_data: *mut c_void,
) -> libc::c_int {
  // SAFETY: `user_data` points to `NgRecvState`.
  let st = unsafe { &mut *(user_data as *mut NgRecvState) };
  st.data_len += len;
  if st.check_hashes {
    // SAFETY: `data` is valid for `len` bytes.
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    st.data_hash = fnv1a_bytes(st.data_hash, slice);
  } else {
    st.data_hash = st.data_hash.wrapping_add(len as u64);
  }
  0
}

unsafe extern "C" fn ng_on_frame_recv(
  _session: *mut ng::nghttp2_session,
  frame: *const ng::nghttp2_frame,
  user_data: *mut c_void,
) -> libc::c_int {
  // SAFETY: `frame` and `user_data` are valid.
  let hd = unsafe { (*frame).hd };
  if hd.type_ == ng::NGHTTP2_HEADERS as u8 {
    let st = unsafe { &mut *(user_data as *mut NgRecvState) };
    st.completed_headers.push(hd.stream_id);
  }
  0
}

unsafe extern "C" fn ng_read_data(
  _session: *mut ng::nghttp2_session,
  _stream_id: i32,
  buf: *mut u8,
  length: usize,
  data_flags: *mut u32,
  source: *mut ng::nghttp2_data_source,
  _user_data: *mut c_void,
) -> ng::nghttp2_ssize {
  // SAFETY: `source.ptr` points to a live `NgDataCursor`.
  let cursor = unsafe { &mut *((*source).ptr as *mut NgDataCursor) };
  let rem = cursor.len - cursor.off;
  let take = rem.min(length);
  if take > 0 {
    // SAFETY: `cursor.ptr + off..off+take` and `buf..buf+take` are non-overlapping valid buffers.
    unsafe { ptr::copy_nonoverlapping(cursor.ptr.add(cursor.off), buf, take) };
    cursor.off += take;
  }
  if cursor.off == cursor.len {
    // SAFETY: `data_flags` is a valid out pointer.
    unsafe { *data_flags |= ng::NGHTTP2_DATA_FLAG_EOF };
  }
  take as ng::nghttp2_ssize
}

struct NgPair {
  client: *mut ng::nghttp2_session,
  server: *mut ng::nghttp2_session,
  cli_state: Box<NgRecvState>,
  srv_state: Box<NgRecvState>,
}

impl NgPair {
  fn new(track_allocs: bool) -> Self {
    let mut cli_state = Box::new(NgRecvState::new(false));
    let mut srv_state = Box::new(NgRecvState::new(false));
    let mut cbs = ptr::null_mut();
    // SAFETY: nghttp2 callback setup.
    unsafe {
      assert_eq!(ng::nghttp2_session_callbacks_new(&mut cbs), 0);
      ng::nghttp2_session_callbacks_set_on_header_callback(cbs, Some(ng_on_header));
      ng::nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, Some(ng_on_data_chunk));
      ng::nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, Some(ng_on_frame_recv));
    }

    let mut client = ptr::null_mut();
    let mut server = ptr::null_mut();
    // SAFETY: Create client and server sessions with optional tracked allocator.
    unsafe {
      if track_allocs {
        let mut mem = nghttp2_mem_table();
        assert_eq!(
          ng::nghttp2_session_client_new3(
            &mut client,
            cbs,
            (&mut *cli_state as *mut NgRecvState).cast(),
            ptr::null(),
            &mut mem,
          ),
          0
        );
        assert_eq!(
          ng::nghttp2_session_server_new3(
            &mut server,
            cbs,
            (&mut *srv_state as *mut NgRecvState).cast(),
            ptr::null(),
            &mut mem,
          ),
          0
        );
      } else {
        assert_eq!(
          ng::nghttp2_session_client_new(
            &mut client,
            cbs,
            (&mut *cli_state as *mut NgRecvState).cast(),
          ),
          0
        );
        assert_eq!(
          ng::nghttp2_session_server_new(
            &mut server,
            cbs,
            (&mut *srv_state as *mut NgRecvState).cast(),
          ),
          0
        );
      }
      ng::nghttp2_session_callbacks_del(cbs);

      let c_iv = [ng::nghttp2_settings_entry {
        settings_id: ng::NGHTTP2_SETTINGS_ENABLE_PUSH as i32,
        value: 0,
      }];
      let s_iv = [ng::nghttp2_settings_entry {
        settings_id: ng::NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS as i32,
        value: MAX_CONCURRENT_SETTING,
      }];
      assert_eq!(
        ng::nghttp2_submit_settings(
          client,
          ng::NGHTTP2_FLAG_NONE as u8,
          c_iv.as_ptr(),
          c_iv.len()
        ),
        0
      );
      assert_eq!(
        ng::nghttp2_submit_settings(
          server,
          ng::NGHTTP2_FLAG_NONE as u8,
          s_iv.as_ptr(),
          s_iv.len()
        ),
        0
      );
    }

    let mut pair = Self {
      client,
      server,
      cli_state,
      srv_state,
    };
    pair.pump_both();
    pair
  }

  fn pump_c2s(&mut self) -> bool {
    let mut moved = false;
    loop {
      let mut data_ptr: *const u8 = ptr::null();
      // SAFETY: Valid client session.
      let n = unsafe { ng::nghttp2_session_mem_send2(self.client, &mut data_ptr) };
      assert!(n >= 0, "nghttp2 client mem_send2 failed: {n}");
      if n == 0 {
        break;
      }
      moved = true;
      // SAFETY: `data_ptr` is valid for `n` bytes until next send call.
      let r = unsafe { ng::nghttp2_session_mem_recv2(self.server, data_ptr, n as usize) };
      assert_eq!(r, n, "nghttp2 server mem_recv2 failed: {r}");
    }
    moved
  }

  fn pump_s2c(&mut self) -> bool {
    let mut moved = false;
    loop {
      let mut data_ptr: *const u8 = ptr::null();
      // SAFETY: Valid server session.
      let n = unsafe { ng::nghttp2_session_mem_send2(self.server, &mut data_ptr) };
      assert!(n >= 0, "nghttp2 server mem_send2 failed: {n}");
      if n == 0 {
        break;
      }
      moved = true;
      // SAFETY: `data_ptr` is valid for `n` bytes until next send call.
      let r = unsafe { ng::nghttp2_session_mem_recv2(self.client, data_ptr, n as usize) };
      assert_eq!(r, n, "nghttp2 client mem_recv2 failed: {r}");
    }
    moved
  }

  fn pump_both(&mut self) {
    while self.pump_c2s() || self.pump_s2c() {}
  }
}

impl Drop for NgPair {
  fn drop(&mut self) {
    // SAFETY: Sessions were created in `NgPair::new`.
    unsafe {
      ng::nghttp2_session_del(self.client);
      ng::nghttp2_session_del(self.server);
    }
  }
}

// ============================================================================
// turnloop-http::http2::Connection pair (sans-I/O Rust)
// ============================================================================

struct TurnloopStats {
  hdr_count: usize,
  hdr_hash: u64,
  data_len: usize,
  data_hash: u64,
  opened_streams: Vec<u32>,
}

impl TurnloopStats {
  fn new() -> Self {
    Self {
      hdr_count: 0,
      hdr_hash: FNV_OFFSET,
      data_len: 0,
      data_hash: FNV_OFFSET,
      opened_streams: Vec::with_capacity(CONCURRENT_STREAMS),
    }
  }

  fn reset(&mut self) {
    self.hdr_count = 0;
    self.hdr_hash = FNV_OFFSET;
    self.data_len = 0;
    self.data_hash = FNV_OFFSET;
    self.opened_streams.clear();
  }
}

struct TurnloopPair {
  client: turnloop_http::http2::Connection,
  server: turnloop_http::http2::Connection,
  wire: Vec<u8>,
}

impl TurnloopPair {
  fn new() -> Self {
    let lim = turnloop_http::http2::Limits {
      streams: MAX_CONCURRENT_SETTING as usize,
      ..turnloop_http::http2::Limits::default()
    };
    let mut pair = Self {
      client: turnloop_http::http2::Connection::new(turnloop_http::http2::Role::Client, lim)
        .expect("turnloop client"),
      server: turnloop_http::http2::Connection::new(turnloop_http::http2::Role::Server, lim)
        .expect("turnloop server"),
      wire: Vec::with_capacity(32_768),
    };
    let mut dummy = TurnloopStats::new();
    for _ in 0..4 {
      pair.pump_c2s(&mut dummy, false);
      pair.pump_s2c(&mut dummy, false);
    }
    pair
  }

  fn feed(
    dst: &mut turnloop_http::http2::Connection,
    mut input: &[u8],
    stats: &mut TurnloopStats,
    check_hashes: bool,
  ) {
    while !input.is_empty() {
      let step = dst.receive(input).expect("turnloop receive");
      if step.consumed == 0 && step.event.is_none() {
        break;
      }
      input = &input[step.consumed..];
      if let Some(ev) = step.event {
        match ev {
          turnloop_http::http2::Event::Headers {
            stream, headers, ..
          } => {
            stats.opened_streams.push(stream);
            for h in &headers {
              stats.hdr_count += 1;
              if check_hashes {
                stats.hdr_hash =
                  hash_header_ordered(stats.hdr_hash, h.name.as_bytes(), h.value.as_slice());
              } else {
                stats.hdr_hash = stats
                  .hdr_hash
                  .wrapping_add(h.name.len() as u64 + h.value.len() as u64);
              }
            }
          }
          turnloop_http::http2::Event::Data { stream, bytes, .. } => {
            let n = bytes.len();
            stats.data_len += n;
            if check_hashes {
              stats.data_hash = fnv1a_bytes(stats.data_hash, bytes);
            } else {
              stats.data_hash = stats.data_hash.wrapping_add(n as u64);
            }
            if n > 0 {
              dst
                .release_capacity(stream, n as u32)
                .expect("turnloop release_capacity");
            }
          }
          _ => {}
        }
      }
    }
  }

  fn pump_c2s(&mut self, srv_stats: &mut TurnloopStats, check_hashes: bool) -> bool {
    let out = self.client.output();
    if out.is_empty() {
      return false;
    }
    self.wire.clear();
    self.wire.extend_from_slice(out);
    let n = self.wire.len();
    self.client.consume_output(n).expect("c consume_output");
    Self::feed(&mut self.server, &self.wire, srv_stats, check_hashes);
    true
  }

  fn pump_s2c(&mut self, cli_stats: &mut TurnloopStats, check_hashes: bool) -> bool {
    let out = self.server.output();
    if out.is_empty() {
      return false;
    }
    self.wire.clear();
    self.wire.extend_from_slice(out);
    let n = self.wire.len();
    self.server.consume_output(n).expect("s consume_output");
    Self::feed(&mut self.client, &self.wire, cli_stats, check_hashes);
    true
  }
}

fn to_turnloop_hdrs(oracle: &FieldListOracle) -> Vec<turnloop_http::http1::Header> {
  oracle
    .fields
    .iter()
    .map(|(n, v)| turnloop_http::http1::Header::new(n.as_str(), v.as_bytes()))
    .collect()
}

// ============================================================================
// Async `h2` (over in-memory `tokio::io::duplex`, current_thread runtime)
// ============================================================================

fn build_http_request(oracle: &FieldListOracle) -> http::Request<()> {
  let mut method = http::Method::GET;
  let mut scheme = "https";
  let mut authority = "www.example.com";
  let mut path = "/";
  let mut builder = http::Request::builder();
  for (n, v) in &oracle.fields {
    match n.as_str() {
      ":method" => method = http::Method::from_bytes(v.as_bytes()).expect("method"),
      ":scheme" => scheme = v.as_str(),
      ":authority" => authority = v.as_str(),
      ":path" => path = v.as_str(),
      _ => {
        builder = builder.header(n.as_str(), v.as_str());
      }
    }
  }
  let uri = format!("{scheme}://{authority}{path}");
  builder.method(method).uri(uri).body(()).expect("http req")
}

fn build_http_response(oracle: &FieldListOracle) -> http::Response<()> {
  let mut status = http::StatusCode::OK;
  let mut builder = http::Response::builder();
  for (n, v) in &oracle.fields {
    if n == ":status" {
      status = http::StatusCode::from_bytes(v.as_bytes()).expect("status");
    } else {
      builder = builder.header(n.as_str(), v.as_str());
    }
  }
  builder.status(status).body(()).expect("http resp")
}

fn verify_http_req_headers(
  req: &http::Request<h2::RecvStream>,
  oracle: &FieldListOracle,
) -> Result<(), String> {
  let mut h = FNV_OFFSET;
  let mut count = 0usize;
  let m = req.method().as_str().as_bytes();
  let sc = req.uri().scheme_str().unwrap_or("https").as_bytes();
  let auth = req
    .uri()
    .authority()
    .map(|a| a.as_str().as_bytes())
    .unwrap_or(b"");
  let path = req
    .uri()
    .path_and_query()
    .map(|p| p.as_str().as_bytes())
    .unwrap_or(b"/");
  for (n, v) in [
    (&b":method"[..], m),
    (&b":scheme"[..], sc),
    (&b":authority"[..], auth),
    (&b":path"[..], path),
  ] {
    h = hash_header_ordered(h, n, v);
    count += 1;
  }
  for (name, val) in req.headers() {
    h = hash_header_ordered(h, name.as_str().as_bytes(), val.as_bytes());
    count += 1;
  }
  if count != oracle.count || h != oracle.ordered_hash {
    return Err(format!(
      "h2 req mismatch: count={count} (exp {}), hash={h:#x} (exp {:#x})",
      oracle.count, oracle.ordered_hash
    ));
  }
  Ok(())
}

fn verify_http_resp_headers(
  resp: &http::Response<h2::RecvStream>,
  oracle: &FieldListOracle,
) -> Result<(), String> {
  let mut h = hash_header_ordered(FNV_OFFSET, b":status", resp.status().as_str().as_bytes());
  let mut count = 1usize;
  for (name, val) in resp.headers() {
    h = hash_header_ordered(h, name.as_str().as_bytes(), val.as_bytes());
    count += 1;
  }
  if count != oracle.count || h != oracle.ordered_hash {
    return Err(format!(
      "h2 resp mismatch: count={count} (exp {}), hash={h:#x} (exp {:#x})",
      oracle.count, oracle.ordered_hash
    ));
  }
  Ok(())
}

struct H2AsyncPair {
  rt: tokio::runtime::Runtime,
  client: h2::client::SendRequest<Bytes>,
  server_rx: tokio::sync::mpsc::UnboundedReceiver<(
    http::Request<h2::RecvStream>,
    h2::server::SendResponse<Bytes>,
  )>,
  client_driver: tokio::task::JoinHandle<()>,
  server_driver: tokio::task::JoinHandle<()>,
}

impl H2AsyncPair {
  fn new() -> Self {
    let rt = tokio::runtime::Builder::new_current_thread()
      .build()
      .expect("tokio current_thread runtime");
    let (client, server_rx, client_driver, server_driver) = rt.block_on(async {
      let (c_io, s_io) = tokio::io::duplex(262_144);
      let mut c_builder = h2::client::Builder::new();
      c_builder
        .initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
        .initial_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
        .enable_push(false);
      let mut s_builder = h2::server::Builder::new();
      s_builder
        .initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
        .initial_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
        .max_concurrent_streams(MAX_CONCURRENT_SETTING);

      let (c_res, s_res) = tokio::join!(c_builder.handshake(c_io), s_builder.handshake(s_io));
      let (send_req, c_conn) = c_res.expect("h2 client handshake");
      let mut s_conn = s_res.expect("h2 server handshake");
      let (tx, server_rx) = tokio::sync::mpsc::unbounded_channel();
      let client_driver = tokio::spawn(async move {
        let _ = c_conn.await;
      });
      // Keep polling `s_conn.accept()` in a background task so the `h2` server
      // connection flushes response HEADERS, DATA, and WINDOW_UPDATE frames.
      let server_driver = tokio::spawn(async move {
        while let Some(res) = s_conn.accept().await {
          match res {
            Ok(pair) => {
              if tx.send(pair).is_err() {
                break;
              }
            }
            Err(_) => break,
          }
        }
      });
      (send_req, server_rx, client_driver, server_driver)
    });
    Self {
      rt,
      client,
      server_rx,
      client_driver,
      server_driver,
    }
  }
}

impl Drop for H2AsyncPair {
  fn drop(&mut self) {
    self.client_driver.abort();
    self.server_driver.abort();
  }
}

// ============================================================================
// Row 6g: One exchange (18-hdr req, 12-hdr + 400 B resp, warm connection)
// ============================================================================

fn build_6g_cases(track_c_allocs: bool) -> Vec<BenchCase> {
  let req = request_oracle();
  let resp = response_oracle_with_len("400");
  let (body, body_hash) = exchange_body_400();
  let input_bytes = req.raw_bytes + resp.raw_bytes + body.len();
  let wid = "6g_exchange";
  let wlabel = "6g. H2 One Exchange (req + 400 B resp)";
  let mut out = Vec::new();

  // 1. fulmar h2-proto::Connection
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let req_r = req.clone();
    let resp_r = resp.clone();
    let body_r = body.clone();
    let mut pair = FulmarPair::new();
    let mut s_stats = FulmarStats::new();
    let mut c_stats = FulmarStats::new();
    // Warm HPACK dynamic tables on both ends so `run()` runs on a warm connection.
    {
      let rq = OwnedH2Headers(&req_r.fields);
      let rs = OwnedH2Headers(&resp_r.fields);
      for _ in 0..4 {
        let sid = pair.client.send_request(&rq, true).expect("warm req");
        pair.pump_c2s(&mut s_stats, false);
        pair
          .server
          .send_response(sid, &rs, false)
          .expect("warm resp");
        pair.pump_s2c(&mut c_stats, false);
        pair.send_body_s2c(sid, &body_r, &mut c_stats, &mut s_stats, false);
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_exchange_sans_io",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::Connection (Client + Server)",
        is_fulmar: true,
        fulmar_variant: "conn",
        is_reference_floor: false,
        scope_note: "sans-I/O real driver path: send_request, send_response, start_data, handle_bytes, release_data",
      },
      check: Box::new(move || {
        let mut p = FulmarPair::new();
        let mut ss = FulmarStats::new();
        let mut cs = FulmarStats::new();
        let rq = OwnedH2Headers(&req_c.fields);
        let rs = OwnedH2Headers(&resp_c.fields);
        let sid = p.client.send_request(&rq, true).map_err(|e| format!("req: {e:?}"))?;
        p.pump_c2s(&mut ss, true);
        if ss.hdr_count != req_c.count || ss.hdr_hash != req_c.ordered_hash {
          return Err(format!("fulmar 6g req headers mismatch: count={}", ss.hdr_count));
        }
        p.server.send_response(sid, &rs, false).map_err(|e| format!("resp: {e:?}"))?;
        p.pump_s2c(&mut cs, true);
        p.send_body_s2c(sid, &body_c, &mut cs, &mut ss, true);
        if cs.hdr_count != resp_c.count || cs.hdr_hash != resp_c.ordered_hash {
          return Err(format!("fulmar 6g resp headers mismatch: count={}", cs.hdr_count));
        }
        if cs.data_len != body_c.len() || cs.data_hash != body_hash {
          return Err(format!("fulmar 6g body mismatch: len={}", cs.data_len));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let rq = OwnedH2Headers(black_box(&req_r.fields));
        let rs = OwnedH2Headers(black_box(&resp_r.fields));
        s_stats.reset();
        c_stats.reset();
        let sid = pair.client.send_request(&rq, true).expect("req");
        pair.pump_c2s(&mut s_stats, false);
        pair.server.send_response(sid, &rs, false).expect("resp");
        pair.pump_s2c(&mut c_stats, false);
        pair.send_body_s2c(sid, black_box(&body_r), &mut c_stats, &mut s_stats, false);
        s_stats.hdr_hash ^ c_stats.hdr_hash ^ c_stats.data_hash
      }),
    });
  }

  // 2. nghttp2 (C sans-I/O)
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let req_r = Ng2Headers::from_oracle(&req);
    let resp_r = Ng2Headers::from_oracle(&resp);
    let body_r = body.clone();
    let mut pair = NgPair::new(track_c_allocs);
    // Warm HPACK tables on both sessions.
    {
      let rq = req_r.as_slice();
      let rs = resp_r.as_slice();
      for _ in 0..4 {
        pair.srv_state.reset(false);
        pair.cli_state.reset(false);
        let sid = unsafe {
          ng::nghttp2_submit_request2(
            pair.client,
            ptr::null(),
            rq.as_ptr(),
            rq.len(),
            ptr::null(),
            ptr::null_mut(),
          )
        };
        assert!(sid > 0);
        pair.pump_both();
        let mut cursor = NgDataCursor {
          ptr: body_r.as_ptr(),
          len: body_r.len(),
          off: 0,
        };
        let prd = ng::nghttp2_data_provider2 {
          source: ng::nghttp2_data_source {
            ptr: (&mut cursor as *mut NgDataCursor).cast(),
          },
          read_callback: Some(ng_read_data),
        };
        assert_eq!(
          unsafe { ng::nghttp2_submit_response2(pair.server, sid, rs.as_ptr(), rs.len(), &prd) },
          0
        );
        pair.pump_both();
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_exchange_sans_io",
        contender_id: "nghttp2",
        input_bytes,
        implementation: "nghttp2 (`mem_recv2` + `mem_send2`)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`libnghttp2-sys` 1.68.1); sans-I/O client+server, NO_COPY nv flags, C allocs tracked",
      },
      check: Box::new(move || {
        let mut p = NgPair::new(false);
        p.srv_state.reset(true);
        p.cli_state.reset(true);
        let rq = to_nghttp2_nvs(&req_c);
        let rs = to_nghttp2_nvs(&resp_c);
        let sid = unsafe {
          ng::nghttp2_submit_request2(
            p.client,
            ptr::null(),
            rq.as_ptr(),
            rq.len(),
            ptr::null(),
            ptr::null_mut(),
          )
        };
        if sid <= 0 {
          return Err(format!("nghttp2 submit_request2: {sid}"));
        }
        p.pump_both();
        if p.srv_state.hdr_count != req_c.count || p.srv_state.hdr_hash != req_c.ordered_hash {
          return Err(format!("nghttp2 6g req mismatch: count={}", p.srv_state.hdr_count));
        }
        let mut cursor = NgDataCursor {
          ptr: body_c.as_ptr(),
          len: body_c.len(),
          off: 0,
        };
        let prd = ng::nghttp2_data_provider2 {
          source: ng::nghttp2_data_source {
            ptr: (&mut cursor as *mut NgDataCursor).cast(),
          },
          read_callback: Some(ng_read_data),
        };
        let rc =
          unsafe { ng::nghttp2_submit_response2(p.server, sid, rs.as_ptr(), rs.len(), &prd) };
        if rc != 0 {
          return Err(format!("nghttp2 submit_response2: {rc}"));
        }
        p.pump_both();
        if p.cli_state.hdr_count != resp_c.count || p.cli_state.hdr_hash != resp_c.ordered_hash {
          return Err(format!("nghttp2 6g resp mismatch: count={}", p.cli_state.hdr_count));
        }
        if p.cli_state.data_len != body_c.len() || p.cli_state.data_hash != body_hash {
          return Err(format!("nghttp2 6g body mismatch: len={}", p.cli_state.data_len));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let rq = black_box(req_r.as_slice());
        let rs = black_box(resp_r.as_slice());
        pair.srv_state.reset(false);
        pair.cli_state.reset(false);
        let sid = unsafe {
          ng::nghttp2_submit_request2(
            pair.client,
            ptr::null(),
            rq.as_ptr(),
            rq.len(),
            ptr::null(),
            ptr::null_mut(),
          )
        };
        assert!(sid > 0);
        pair.pump_both();
        let mut cursor = NgDataCursor {
          ptr: body_r.as_ptr(),
          len: body_r.len(),
          off: 0,
        };
        let prd = ng::nghttp2_data_provider2 {
          source: ng::nghttp2_data_source {
            ptr: (&mut cursor as *mut NgDataCursor).cast(),
          },
          read_callback: Some(ng_read_data),
        };
        assert_eq!(
          unsafe { ng::nghttp2_submit_response2(pair.server, sid, rs.as_ptr(), rs.len(), &prd) },
          0
        );
        pair.pump_both();
        pair.srv_state.hdr_hash ^ pair.cli_state.hdr_hash ^ pair.cli_state.data_hash
      }),
    });
  }

  // 3. turnloop-http::http2::Connection (Rust sans-I/O)
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let rq_r = to_turnloop_hdrs(&req);
    let rs_r = to_turnloop_hdrs(&resp);
    let body_r = body.clone();
    let mut pair = TurnloopPair::new();
    let mut s_stats = TurnloopStats::new();
    let mut c_stats = TurnloopStats::new();
    for _ in 0..4 {
      let sid = pair.client.open(&rq_r, true).expect("tl warm req");
      pair.pump_c2s(&mut s_stats, false);
      pair
        .server
        .send_headers(sid, &rs_r, false)
        .expect("tl warm resp");
      let sent = pair
        .server
        .send_data(sid, &body_r, true)
        .expect("tl warm data");
      assert_eq!(sent, body_r.len());
      pair.pump_s2c(&mut c_stats, false);
      pair.pump_c2s(&mut s_stats, false);
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_exchange_sans_io",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::http2::Connection",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "sans-I/O Rust HTTP/2 client+server",
      },
      check: Box::new(move || {
        let mut p = TurnloopPair::new();
        let mut ss = TurnloopStats::new();
        let mut cs = TurnloopStats::new();
        let rq = to_turnloop_hdrs(&req_c);
        let rs = to_turnloop_hdrs(&resp_c);
        let sid = p
          .client
          .open(&rq, true)
          .map_err(|e| format!("tl req: {e:?}"))?;
        p.pump_c2s(&mut ss, true);
        if ss.hdr_count != req_c.count || ss.hdr_hash != req_c.ordered_hash {
          return Err(format!("turnloop 6g req mismatch: count={}", ss.hdr_count));
        }
        p.server
          .send_headers(sid, &rs, false)
          .map_err(|e| format!("tl resp: {e:?}"))?;
        let sent = p
          .server
          .send_data(sid, &body_c, true)
          .map_err(|e| format!("tl data: {e:?}"))?;
        if sent != body_c.len() {
          return Err(format!("turnloop 6g short send {sent}"));
        }
        p.pump_s2c(&mut cs, true);
        p.pump_c2s(&mut ss, true);
        if cs.hdr_count != resp_c.count || cs.hdr_hash != resp_c.ordered_hash {
          return Err(format!("turnloop 6g resp mismatch: count={}", cs.hdr_count));
        }
        if cs.data_len != body_c.len() || cs.data_hash != body_hash {
          return Err(format!("turnloop 6g body mismatch: len={}", cs.data_len));
        }
        Ok(())
      }),
      run: Box::new(move || {
        s_stats.reset();
        c_stats.reset();
        let sid = pair.client.open(black_box(&rq_r), true).expect("tl req");
        pair.pump_c2s(&mut s_stats, false);
        pair
          .server
          .send_headers(sid, black_box(&rs_r), false)
          .expect("tl resp");
        let sent = pair
          .server
          .send_data(sid, black_box(&body_r), true)
          .expect("tl data");
        debug_assert_eq!(sent, body_r.len());
        pair.pump_s2c(&mut c_stats, false);
        pair.pump_c2s(&mut s_stats, false);
        s_stats.hdr_hash ^ c_stats.hdr_hash ^ c_stats.data_hash
      }),
    });
  }

  // 4. Async `h2` over in-memory `tokio::io::duplex` (separate operation_group)
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = Bytes::from(body.clone());
    let req_template = build_http_request(&req);
    let resp_template = build_http_response(&resp);
    let body_r = Bytes::from(body);
    let mut pair = H2AsyncPair::new();
    // Warm HPACK tables.
    pair.rt.block_on(async {
      for _ in 0..4 {
        let mut ready_c = pair.client.clone().ready().await.expect("h2 ready");
        let (resp_fut, _send) = ready_c
          .send_request(req_template.clone(), true)
          .expect("h2 warm req");
        let (s_req, mut respond) = pair.server_rx.recv().await.expect("h2 accept");
        drop(s_req);
        let mut send_b = respond
          .send_response(resp_template.clone(), false)
          .expect("h2 warm resp");
        send_b
          .send_data(body_r.clone(), true)
          .expect("h2 warm data");
        let mut r = resp_fut.await.expect("h2 warm await");
        while let Some(chunk) = r.body_mut().data().await {
          let ch = chunk.expect("h2 chunk");
          let _ = r.body_mut().flow_control().release_capacity(ch.len());
        }
      }
    });
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_exchange_async",
        contender_id: "h2",
        input_bytes,
        implementation: "h2 (over tokio::io::duplex)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "async runtime (tokio current_thread + duplex pipe); separate group from sans-I/O cores",
      },
      check: Box::new(move || {
        let mut p = H2AsyncPair::new();
        let req_t = build_http_request(&req_c);
        let resp_t = build_http_response(&resp_c);
        let b = body_c.clone();
        p.rt.block_on(async {
          let mut ready_c = p
            .client
            .clone()
            .ready()
            .await
            .map_err(|e| format!("h2 ready: {e}"))?;
          let (resp_fut, _) = ready_c
            .send_request(req_t, true)
            .map_err(|e| format!("h2 send_request: {e}"))?;
          let (s_req, mut respond) = p.server_rx.recv().await.ok_or("h2 accept none")?;
          verify_http_req_headers(&s_req, &req_c)?;
          let mut send_b = respond
            .send_response(resp_t, false)
            .map_err(|e| format!("h2 send_response: {e}"))?;
          send_b
            .send_data(b, true)
            .map_err(|e| format!("h2 send_data: {e}"))?;
          let mut c_resp = resp_fut.await.map_err(|e| format!("h2 resp await: {e}"))?;
          verify_http_resp_headers(&c_resp, &resp_c)?;
          let mut dlen = 0usize;
          let mut dh = FNV_OFFSET;
          while let Some(chunk) = c_resp.body_mut().data().await {
            let ch = chunk.map_err(|e| format!("h2 data: {e}"))?;
            dlen += ch.len();
            dh = fnv1a_bytes(dh, &ch);
            let _ = c_resp.body_mut().flow_control().release_capacity(ch.len());
          }
          if dlen != EXCHANGE_BODY_LEN || dh != body_hash {
            return Err(format!("h2 6g body mismatch: len={dlen}"));
          }
          Ok(())
        })
      }),
      run: Box::new(move || {
        let req_t = black_box(&req_template).clone();
        let resp_t = black_box(&resp_template).clone();
        let b = black_box(&body_r).clone();
        pair.rt.block_on(async {
          let mut ready_c = pair.client.clone().ready().await.expect("ready");
          let (resp_fut, _) = ready_c.send_request(req_t, true).expect("send_request");
          let (s_req, mut respond) = pair.server_rx.recv().await.expect("accept");
          let mut acc = s_req.headers().len() as u64;
          let mut send_b = respond.send_response(resp_t, false).expect("send_response");
          send_b.send_data(b, true).expect("send_data");
          let mut c_resp = resp_fut.await.expect("resp await");
          acc += c_resp.headers().len() as u64;
          while let Some(chunk) = c_resp.body_mut().data().await {
            let ch = chunk.expect("chunk");
            acc += ch.len() as u64;
            let _ = c_resp.body_mut().flow_control().release_capacity(ch.len());
          }
          acc
        })
      }),
    });
  }

  out
}

// ============================================================================
// Row 6h: 100 concurrent open streams (batch of 100 exchanges)
// ============================================================================

fn build_6h_cases(track_c_allocs: bool) -> Vec<BenchCase> {
  let req = request_oracle();
  let resp = response_oracle_with_len("400");
  let (body, body_hash) = exchange_body_400();
  let input_bytes = (req.raw_bytes + resp.raw_bytes + body.len()) * CONCURRENT_STREAMS;
  let wid = "6h_hundred";
  let wlabel = "6h. H2 100 Concurrent (100 exchanges)";
  let mut out = Vec::new();

  // 1. fulmar h2-proto::Connection
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let req_r = req.clone();
    let resp_r = resp.clone();
    let body_r = body.clone();
    let mut pair = FulmarPair::new();
    let mut s_stats = FulmarStats::new();
    let mut c_stats = FulmarStats::new();
    let mut sids = Vec::with_capacity(CONCURRENT_STREAMS);
    // Warm up HPACK tables and buffers.
    {
      let rq = OwnedH2Headers(&req_r.fields);
      let rs = OwnedH2Headers(&resp_r.fields);
      for _ in 0..2 {
        sids.clear();
        for _ in 0..CONCURRENT_STREAMS {
          loop {
            match pair.client.send_request(&rq, true) {
              Ok(sid) => {
                sids.push(sid);
                break;
              }
              Err(h2_proto::Error::WouldBlock) => pair.pump_c2s(&mut s_stats, false),
              Err(e) => panic!("warm 6h req: {e:?}"),
            }
          }
        }
        pair.pump_c2s(&mut s_stats, false);
        for &sid in &sids {
          loop {
            match pair.server.send_response(sid, &rs, false) {
              Ok(()) => break,
              Err(h2_proto::Error::WouldBlock) => pair.pump_s2c(&mut c_stats, false),
              Err(e) => panic!("warm 6h resp: {e:?}"),
            }
          }
        }
        pair.pump_s2c(&mut c_stats, false);
        for &sid in &sids {
          pair.send_body_s2c(sid, &body_r, &mut c_stats, &mut s_stats, false);
        }
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_hundred_sans_io",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::Connection (Client + Server)",
        is_fulmar: true,
        fulmar_variant: "conn",
        is_reference_floor: false,
        scope_note: "sans-I/O; 100 streams opened concurrently before responses (divide ns/op by 100 for per-exchange)",
      },
      check: Box::new(move || {
        let mut p = FulmarPair::new();
        let mut ss = FulmarStats::new();
        let mut cs = FulmarStats::new();
        let rq = OwnedH2Headers(&req_c.fields);
        let rs = OwnedH2Headers(&resp_c.fields);
        let mut ids = Vec::with_capacity(CONCURRENT_STREAMS);
        for _ in 0..CONCURRENT_STREAMS {
          loop {
            match p.client.send_request(&rq, true) {
              Ok(sid) => {
                ids.push(sid);
                break;
              }
              Err(h2_proto::Error::WouldBlock) => p.pump_c2s(&mut ss, false),
              Err(e) => return Err(format!("6h req: {e:?}")),
            }
          }
        }
        p.pump_c2s(&mut ss, false);
        if ss.headers_complete != CONCURRENT_STREAMS || ss.hdr_count != req_c.count * CONCURRENT_STREAMS {
          return Err(format!("fulmar 6h server saw {} streams", ss.headers_complete));
        }
        for &sid in &ids {
          loop {
            match p.server.send_response(sid, &rs, false) {
              Ok(()) => break,
              Err(h2_proto::Error::WouldBlock) => p.pump_s2c(&mut cs, false),
              Err(e) => return Err(format!("6h resp: {e:?}")),
            }
          }
        }
        p.pump_s2c(&mut cs, false);
        for &sid in &ids {
          p.send_body_s2c(sid, &body_c, &mut cs, &mut ss, false);
        }
        if cs.headers_complete != CONCURRENT_STREAMS
          || cs.hdr_count != resp_c.count * CONCURRENT_STREAMS
          || cs.data_len != body_c.len() * CONCURRENT_STREAMS
        {
          return Err(format!(
            "fulmar 6h client mismatch: streams={} hdrs={} bytes={}",
            cs.headers_complete, cs.hdr_count, cs.data_len
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let rq = OwnedH2Headers(black_box(&req_r.fields));
        let rs = OwnedH2Headers(black_box(&resp_r.fields));
        s_stats.reset();
        c_stats.reset();
        sids.clear();
        for _ in 0..CONCURRENT_STREAMS {
          loop {
            match pair.client.send_request(&rq, true) {
              Ok(sid) => {
                sids.push(sid);
                break;
              }
              Err(h2_proto::Error::WouldBlock) => pair.pump_c2s(&mut s_stats, false),
              Err(e) => panic!("6h req: {e:?}"),
            }
          }
        }
        pair.pump_c2s(&mut s_stats, false);
        for &sid in &sids {
          loop {
            match pair.server.send_response(sid, &rs, false) {
              Ok(()) => break,
              Err(h2_proto::Error::WouldBlock) => pair.pump_s2c(&mut c_stats, false),
              Err(e) => panic!("6h resp: {e:?}"),
            }
          }
        }
        pair.pump_s2c(&mut c_stats, false);
        for &sid in &sids {
          pair.send_body_s2c(sid, black_box(&body_r), &mut c_stats, &mut s_stats, false);
        }
        s_stats.hdr_hash ^ c_stats.hdr_hash ^ c_stats.data_hash
      }),
    });
  }

  // 2. nghttp2 (C sans-I/O)
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let req_r = Ng2Headers::from_oracle(&req);
    let resp_r = Ng2Headers::from_oracle(&resp);
    let body_r = body.clone();
    let mut pair = NgPair::new(track_c_allocs);
    let mut sids = Vec::with_capacity(CONCURRENT_STREAMS);
    let mut cursors: Vec<NgDataCursor> = Vec::with_capacity(CONCURRENT_STREAMS);
    // Warm up.
    {
      let rq = req_r.as_slice();
      let rs = resp_r.as_slice();
      for _ in 0..2 {
        sids.clear();
        cursors.clear();
        for _ in 0..CONCURRENT_STREAMS {
          let sid = unsafe {
            ng::nghttp2_submit_request2(
              pair.client,
              ptr::null(),
              rq.as_ptr(),
              rq.len(),
              ptr::null(),
              ptr::null_mut(),
            )
          };
          assert!(sid > 0);
          sids.push(sid);
        }
        pair.pump_both();
        for _ in 0..CONCURRENT_STREAMS {
          cursors.push(NgDataCursor {
            ptr: body_r.as_ptr(),
            len: body_r.len(),
            off: 0,
          });
        }
        for (idx, &sid) in sids.iter().enumerate() {
          let prd = ng::nghttp2_data_provider2 {
            source: ng::nghttp2_data_source {
              ptr: (&mut cursors[idx] as *mut NgDataCursor).cast(),
            },
            read_callback: Some(ng_read_data),
          };
          assert_eq!(
            unsafe { ng::nghttp2_submit_response2(pair.server, sid, rs.as_ptr(), rs.len(), &prd) },
            0
          );
        }
        pair.pump_both();
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_hundred_sans_io",
        contender_id: "nghttp2",
        input_bytes,
        implementation: "nghttp2 (`mem_recv2` + `mem_send2`)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`libnghttp2-sys` 1.68.1); 100 concurrent streams, C allocs tracked",
      },
      check: Box::new(move || {
        let mut p = NgPair::new(false);
        p.srv_state.reset(false);
        p.cli_state.reset(false);
        let rq = to_nghttp2_nvs(&req_c);
        let rs = to_nghttp2_nvs(&resp_c);
        let mut ids = Vec::with_capacity(CONCURRENT_STREAMS);
        for _ in 0..CONCURRENT_STREAMS {
          let sid = unsafe {
            ng::nghttp2_submit_request2(
              p.client,
              ptr::null(),
              rq.as_ptr(),
              rq.len(),
              ptr::null(),
              ptr::null_mut(),
            )
          };
          if sid <= 0 {
            return Err(format!("ng 6h req: {sid}"));
          }
          ids.push(sid);
        }
        p.pump_both();
        if p.srv_state.hdr_count != req_c.count * CONCURRENT_STREAMS {
          return Err(format!("ng 6h req hdrs {}", p.srv_state.hdr_count));
        }
        let mut curs: Vec<NgDataCursor> = (0..CONCURRENT_STREAMS)
          .map(|_| NgDataCursor {
            ptr: body_c.as_ptr(),
            len: body_c.len(),
            off: 0,
          })
          .collect();
        for (i, &sid) in ids.iter().enumerate() {
          let prd = ng::nghttp2_data_provider2 {
            source: ng::nghttp2_data_source {
              ptr: (&mut curs[i] as *mut NgDataCursor).cast(),
            },
            read_callback: Some(ng_read_data),
          };
          let rc =
            unsafe { ng::nghttp2_submit_response2(p.server, sid, rs.as_ptr(), rs.len(), &prd) };
          if rc != 0 {
            return Err(format!("ng 6h resp: {rc}"));
          }
        }
        p.pump_both();
        if p.cli_state.hdr_count != resp_c.count * CONCURRENT_STREAMS
          || p.cli_state.data_len != body_c.len() * CONCURRENT_STREAMS
        {
          return Err(format!(
            "ng 6h cli mismatch: hdrs={} bytes={}",
            p.cli_state.hdr_count, p.cli_state.data_len
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let rq = black_box(req_r.as_slice());
        let rs = black_box(resp_r.as_slice());
        pair.srv_state.reset(false);
        pair.cli_state.reset(false);
        sids.clear();
        cursors.clear();
        for _ in 0..CONCURRENT_STREAMS {
          let sid = unsafe {
            ng::nghttp2_submit_request2(
              pair.client,
              ptr::null(),
              rq.as_ptr(),
              rq.len(),
              ptr::null(),
              ptr::null_mut(),
            )
          };
          assert!(sid > 0);
          sids.push(sid);
        }
        pair.pump_both();
        for _ in 0..CONCURRENT_STREAMS {
          cursors.push(NgDataCursor {
            ptr: body_r.as_ptr(),
            len: body_r.len(),
            off: 0,
          });
        }
        for (i, &sid) in sids.iter().enumerate() {
          let prd = ng::nghttp2_data_provider2 {
            source: ng::nghttp2_data_source {
              ptr: (&mut cursors[i] as *mut NgDataCursor).cast(),
            },
            read_callback: Some(ng_read_data),
          };
          assert_eq!(
            unsafe { ng::nghttp2_submit_response2(pair.server, sid, rs.as_ptr(), rs.len(), &prd) },
            0
          );
        }
        pair.pump_both();
        pair.srv_state.hdr_hash ^ pair.cli_state.hdr_hash ^ pair.cli_state.data_hash
      }),
    });
  }

  // 3. turnloop-http::http2::Connection
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let rq_r = to_turnloop_hdrs(&req);
    let rs_r = to_turnloop_hdrs(&resp);
    let body_r = body.clone();
    let mut pair = TurnloopPair::new();
    let mut s_stats = TurnloopStats::new();
    let mut c_stats = TurnloopStats::new();
    let mut sids = Vec::with_capacity(CONCURRENT_STREAMS);
    for _ in 0..2 {
      sids.clear();
      for _ in 0..CONCURRENT_STREAMS {
        sids.push(pair.client.open(&rq_r, true).expect("tl 6h warm"));
      }
      pair.pump_c2s(&mut s_stats, false);
      for &sid in &sids {
        pair
          .server
          .send_headers(sid, &rs_r, false)
          .expect("tl 6h warm resp");
      }
      pair.pump_s2c(&mut c_stats, false);
      for &sid in &sids {
        let mut off = 0;
        while off < body_r.len() {
          let n = pair
            .server
            .send_data(sid, &body_r[off..], true)
            .expect("tl 6h data");
          off += n;
          pair.pump_s2c(&mut c_stats, false);
          pair.pump_c2s(&mut s_stats, false);
        }
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_hundred_sans_io",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::http2::Connection",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "sans-I/O Rust HTTP/2; 100 concurrent streams",
      },
      check: Box::new(move || {
        let mut p = TurnloopPair::new();
        let mut ss = TurnloopStats::new();
        let mut cs = TurnloopStats::new();
        let rq = to_turnloop_hdrs(&req_c);
        let rs = to_turnloop_hdrs(&resp_c);
        let mut ids = Vec::with_capacity(CONCURRENT_STREAMS);
        for _ in 0..CONCURRENT_STREAMS {
          ids.push(
            p.client
              .open(&rq, true)
              .map_err(|e| format!("tl 6h: {e:?}"))?,
          );
        }
        p.pump_c2s(&mut ss, false);
        if ss.hdr_count != req_c.count * CONCURRENT_STREAMS {
          return Err(format!("tl 6h req hdrs {}", ss.hdr_count));
        }
        for &sid in &ids {
          p.server
            .send_headers(sid, &rs, false)
            .map_err(|e| format!("tl 6h resp: {e:?}"))?;
        }
        p.pump_s2c(&mut cs, false);
        for &sid in &ids {
          let mut off = 0;
          while off < body_c.len() {
            let n = p
              .server
              .send_data(sid, &body_c[off..], true)
              .map_err(|e| format!("tl 6h data: {e:?}"))?;
            off += n;
            p.pump_s2c(&mut cs, false);
            p.pump_c2s(&mut ss, false);
          }
        }
        if cs.hdr_count != resp_c.count * CONCURRENT_STREAMS
          || cs.data_len != body_c.len() * CONCURRENT_STREAMS
        {
          return Err(format!(
            "tl 6h cli mismatch: hdrs={} bytes={}",
            cs.hdr_count, cs.data_len
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        s_stats.reset();
        c_stats.reset();
        sids.clear();
        for _ in 0..CONCURRENT_STREAMS {
          sids.push(pair.client.open(black_box(&rq_r), true).expect("tl 6h req"));
        }
        pair.pump_c2s(&mut s_stats, false);
        for &sid in &sids {
          pair
            .server
            .send_headers(sid, black_box(&rs_r), false)
            .expect("tl 6h resp");
        }
        pair.pump_s2c(&mut c_stats, false);
        for &sid in &sids {
          let mut off = 0;
          while off < body_r.len() {
            let n = pair
              .server
              .send_data(sid, black_box(&body_r[off..]), true)
              .expect("tl 6h data");
            off += n;
            pair.pump_s2c(&mut c_stats, false);
            pair.pump_c2s(&mut s_stats, false);
          }
        }
        s_stats.hdr_hash ^ c_stats.hdr_hash ^ c_stats.data_hash
      }),
    });
  }

  // 4. Async `h2` over `tokio::io::duplex`
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = Bytes::from(body.clone());
    let req_template = build_http_request(&req);
    let resp_template = build_http_response(&resp);
    let body_r = Bytes::from(body);
    let mut pair = H2AsyncPair::new();
    let _ = body_hash;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_hundred_async",
        contender_id: "h2",
        input_bytes,
        implementation: "h2 (over tokio::io::duplex)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "async runtime (tokio current_thread + duplex pipe); 100 concurrent streams",
      },
      check: Box::new(move || {
        let mut p = H2AsyncPair::new();
        let req_t = build_http_request(&req_c);
        let resp_t = build_http_response(&resp_c);
        let b = body_c.clone();
        p.rt.block_on(async {
          let mut futs = Vec::with_capacity(CONCURRENT_STREAMS);
          for _ in 0..CONCURRENT_STREAMS {
            let mut ready_c = p.client.clone().ready().await.map_err(|e| format!("{e}"))?;
            let (rf, _) = ready_c
              .send_request(req_t.clone(), true)
              .map_err(|e| format!("{e}"))?;
            futs.push(rf);
          }
          let mut responds = Vec::with_capacity(CONCURRENT_STREAMS);
          for _ in 0..CONCURRENT_STREAMS {
            let (s_req, respond) = p.server_rx.recv().await.ok_or("accept none")?;
            verify_http_req_headers(&s_req, &req_c)?;
            responds.push(respond);
          }
          for mut respond in responds {
            let mut sb = respond
              .send_response(resp_t.clone(), false)
              .map_err(|e| format!("{e}"))?;
            sb.send_data(b.clone(), true).map_err(|e| format!("{e}"))?;
          }
          let mut total_bytes = 0usize;
          for rf in futs {
            let mut r = rf.await.map_err(|e| format!("{e}"))?;
            verify_http_resp_headers(&r, &resp_c)?;
            while let Some(chunk) = r.body_mut().data().await {
              let ch = chunk.map_err(|e| format!("{e}"))?;
              total_bytes += ch.len();
              let _ = r.body_mut().flow_control().release_capacity(ch.len());
            }
          }
          if total_bytes != EXCHANGE_BODY_LEN * CONCURRENT_STREAMS {
            return Err(format!("h2 6h bytes {total_bytes}"));
          }
          Ok(())
        })
      }),
      run: Box::new(move || {
        let req_t = black_box(&req_template);
        let resp_t = black_box(&resp_template);
        let b = black_box(&body_r);
        pair.rt.block_on(async {
          let mut futs = Vec::with_capacity(CONCURRENT_STREAMS);
          for _ in 0..CONCURRENT_STREAMS {
            let mut ready_c = pair.client.clone().ready().await.expect("ready");
            let (rf, _) = ready_c.send_request(req_t.clone(), true).expect("req");
            futs.push(rf);
          }
          let mut responds = Vec::with_capacity(CONCURRENT_STREAMS);
          let mut acc = 0u64;
          for _ in 0..CONCURRENT_STREAMS {
            let (s_req, respond) = pair.server_rx.recv().await.expect("accept");
            acc += s_req.headers().len() as u64;
            responds.push(respond);
          }
          for mut respond in responds {
            let mut sb = respond.send_response(resp_t.clone(), false).expect("resp");
            sb.send_data(b.clone(), true).expect("data");
          }
          for rf in futs {
            let mut r = rf.await.expect("await");
            acc += r.headers().len() as u64;
            while let Some(chunk) = r.body_mut().data().await {
              let ch = chunk.expect("chunk");
              acc += ch.len() as u64;
              let _ = r.body_mut().flow_control().release_capacity(ch.len());
            }
          }
          acc
        })
      }),
    });
  }

  out
}

// ============================================================================
// Row 6i: 1 MiB download and 1 MiB upload (16 KiB frames + WINDOW_UPDATE credit)
// ============================================================================

#[derive(Copy, Clone, Eq, PartialEq)]
enum BulkDir {
  Down,
  Up,
}

fn build_6i_dir_cases(dir: BulkDir, track_c_allocs: bool) -> Vec<BenchCase> {
  let (wid, wlabel) = match dir {
    BulkDir::Down => ("6i_body_down", "6i. H2 Body 1 MiB Down (16 KiB frames)"),
    BulkDir::Up => ("6i_body_up", "6i. H2 Body 1 MiB Up (16 KiB frames)"),
  };
  let (req, resp) = match dir {
    BulkDir::Down => (request_oracle(), response_oracle_with_len("1048576")),
    BulkDir::Up => (
      post_request_oracle("1048576"),
      response_oracle_with_len("0"),
    ),
  };
  let (body, body_hash) = bulk_body_1m();
  let input_bytes = BULK_BODY_LEN;
  let mut out = Vec::new();

  // 1. fulmar h2-proto::Connection
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let req_r = req.clone();
    let resp_r = resp.clone();
    let body_r = body.clone();
    let mut pair = FulmarPair::new();
    let mut s_stats = FulmarStats::new();
    let mut c_stats = FulmarStats::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_body_sans_io",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::Connection (Client + Server)",
        is_fulmar: true,
        fulmar_variant: "conn",
        is_reference_floor: false,
        scope_note: "sans-I/O; 65,535 B flow-control windows, 16 KiB DATA via start_data + WINDOW_UPDATE credit",
      },
      check: Box::new(move || {
        let mut p = FulmarPair::new();
        let mut ss = FulmarStats::new();
        let mut cs = FulmarStats::new();
        let rq = OwnedH2Headers(&req_c.fields);
        let rs = OwnedH2Headers(&resp_c.fields);
        match dir {
          BulkDir::Down => {
            let sid = p.client.send_request(&rq, true).map_err(|e| format!("{e:?}"))?;
            p.pump_c2s(&mut ss, true);
            p.server.send_response(sid, &rs, false).map_err(|e| format!("{e:?}"))?;
            p.pump_s2c(&mut cs, true);
            p.send_body_s2c(sid, &body_c, &mut cs, &mut ss, true);
            if cs.data_len != BULK_BODY_LEN || cs.data_hash != body_hash {
              return Err(format!("fulmar 6i down mismatch: len={}", cs.data_len));
            }
          }
          BulkDir::Up => {
            let sid = p.client.send_request(&rq, false).map_err(|e| format!("{e:?}"))?;
            p.pump_c2s(&mut ss, true);
            p.send_body_c2s(sid, &body_c, &mut ss, &mut cs, true);
            p.server.send_response(sid, &rs, true).map_err(|e| format!("{e:?}"))?;
            p.pump_s2c(&mut cs, true);
            if ss.data_len != BULK_BODY_LEN || ss.data_hash != body_hash {
              return Err(format!("fulmar 6i up mismatch: len={}", ss.data_len));
            }
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let rq = OwnedH2Headers(black_box(&req_r.fields));
        let rs = OwnedH2Headers(black_box(&resp_r.fields));
        s_stats.reset();
        c_stats.reset();
        match dir {
          BulkDir::Down => {
            let sid = pair.client.send_request(&rq, true).expect("req");
            pair.pump_c2s(&mut s_stats, false);
            pair.server.send_response(sid, &rs, false).expect("resp");
            pair.pump_s2c(&mut c_stats, false);
            pair.send_body_s2c(sid, black_box(&body_r), &mut c_stats, &mut s_stats, false);
            c_stats.data_hash
          }
          BulkDir::Up => {
            let sid = pair.client.send_request(&rq, false).expect("req");
            pair.pump_c2s(&mut s_stats, false);
            pair.send_body_c2s(sid, black_box(&body_r), &mut s_stats, &mut c_stats, false);
            pair.server.send_response(sid, &rs, true).expect("resp");
            pair.pump_s2c(&mut c_stats, false);
            s_stats.data_hash
          }
        }
      }),
    });
  }

  // 2. nghttp2 (C sans-I/O)
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let req_r = Ng2Headers::from_oracle(&req);
    let resp_r = Ng2Headers::from_oracle(&resp);
    let body_r = body.clone();
    let mut pair = NgPair::new(track_c_allocs);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_body_sans_io",
        contender_id: "nghttp2",
        input_bytes,
        implementation: "nghttp2 (`mem_recv2` + `mem_send2`)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`libnghttp2-sys` 1.68.1); 65,535 B windows, 16 KiB DATA + auto WINDOW_UPDATE, C allocs tracked",
      },
      check: Box::new(move || {
        let mut p = NgPair::new(false);
        p.srv_state.reset(true);
        p.cli_state.reset(true);
        let rq = to_nghttp2_nvs(&req_c);
        let rs = to_nghttp2_nvs(&resp_c);
        let mut cursor = NgDataCursor {
          ptr: body_c.as_ptr(),
          len: body_c.len(),
          off: 0,
        };
        let prd = ng::nghttp2_data_provider2 {
          source: ng::nghttp2_data_source {
            ptr: (&mut cursor as *mut NgDataCursor).cast(),
          },
          read_callback: Some(ng_read_data),
        };
        match dir {
          BulkDir::Down => {
            let sid = unsafe {
              ng::nghttp2_submit_request2(
                p.client,
                ptr::null(),
                rq.as_ptr(),
                rq.len(),
                ptr::null(),
                ptr::null_mut(),
              )
            };
            p.pump_both();
            assert_eq!(
              unsafe { ng::nghttp2_submit_response2(p.server, sid, rs.as_ptr(), rs.len(), &prd) },
              0
            );
            p.pump_both();
            if p.cli_state.data_len != BULK_BODY_LEN || p.cli_state.data_hash != body_hash {
              return Err(format!("ng 6i down mismatch: len={}", p.cli_state.data_len));
            }
          }
          BulkDir::Up => {
            let sid = unsafe {
              ng::nghttp2_submit_request2(
                p.client,
                ptr::null(),
                rq.as_ptr(),
                rq.len(),
                &prd,
                ptr::null_mut(),
              )
            };
            p.pump_both();
            assert_eq!(
              unsafe { ng::nghttp2_submit_response2(p.server, sid, rs.as_ptr(), rs.len(), ptr::null()) },
              0
            );
            p.pump_both();
            if p.srv_state.data_len != BULK_BODY_LEN || p.srv_state.data_hash != body_hash {
              return Err(format!("ng 6i up mismatch: len={}", p.srv_state.data_len));
            }
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let rq = black_box(req_r.as_slice());
        let rs = black_box(resp_r.as_slice());
        pair.srv_state.reset(false);
        pair.cli_state.reset(false);
        let mut cursor = NgDataCursor {
          ptr: body_r.as_ptr(),
          len: body_r.len(),
          off: 0,
        };
        let prd = ng::nghttp2_data_provider2 {
          source: ng::nghttp2_data_source {
            ptr: (&mut cursor as *mut NgDataCursor).cast(),
          },
          read_callback: Some(ng_read_data),
        };
        match dir {
          BulkDir::Down => {
            let sid = unsafe {
              ng::nghttp2_submit_request2(
                pair.client,
                ptr::null(),
                rq.as_ptr(),
                rq.len(),
                ptr::null(),
                ptr::null_mut(),
              )
            };
            pair.pump_both();
            assert_eq!(
              unsafe { ng::nghttp2_submit_response2(pair.server, sid, rs.as_ptr(), rs.len(), &prd) },
              0
            );
            pair.pump_both();
            pair.cli_state.data_hash
          }
          BulkDir::Up => {
            let sid = unsafe {
              ng::nghttp2_submit_request2(
                pair.client,
                ptr::null(),
                rq.as_ptr(),
                rq.len(),
                &prd,
                ptr::null_mut(),
              )
            };
            pair.pump_both();
            assert_eq!(
              unsafe {
                ng::nghttp2_submit_response2(pair.server, sid, rs.as_ptr(), rs.len(), ptr::null())
              },
              0
            );
            pair.pump_both();
            pair.srv_state.data_hash
          }
        }
      }),
    });
  }

  // 3. turnloop-http::http2::Connection
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = body.clone();
    let rq_r = to_turnloop_hdrs(&req);
    let rs_r = to_turnloop_hdrs(&resp);
    let body_r = body.clone();
    let mut pair = TurnloopPair::new();
    let mut s_stats = TurnloopStats::new();
    let mut c_stats = TurnloopStats::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_body_sans_io",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::http2::Connection",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "sans-I/O Rust HTTP/2; 65,535 B windows, 16 KiB DATA + release_capacity",
      },
      check: Box::new(move || {
        let mut p = TurnloopPair::new();
        let mut ss = TurnloopStats::new();
        let mut cs = TurnloopStats::new();
        let rq = to_turnloop_hdrs(&req_c);
        let rs = to_turnloop_hdrs(&resp_c);
        match dir {
          BulkDir::Down => {
            let sid = p.client.open(&rq, true).map_err(|e| format!("{e:?}"))?;
            p.pump_c2s(&mut ss, true);
            p.server
              .send_headers(sid, &rs, false)
              .map_err(|e| format!("{e:?}"))?;
            p.pump_s2c(&mut cs, true);
            let mut off = 0;
            while off < body_c.len() {
              let end = (off + H2_DATA_FRAME_LEN).min(body_c.len());
              let is_last = end == body_c.len();
              let n = p
                .server
                .send_data(sid, &body_c[off..end], is_last)
                .map_err(|e| format!("{e:?}"))?;
              off += n;
              p.pump_s2c(&mut cs, true);
              p.pump_c2s(&mut ss, true);
            }
            if cs.data_len != BULK_BODY_LEN || cs.data_hash != body_hash {
              return Err(format!("tl 6i down mismatch: len={}", cs.data_len));
            }
          }
          BulkDir::Up => {
            let sid = p.client.open(&rq, false).map_err(|e| format!("{e:?}"))?;
            p.pump_c2s(&mut ss, true);
            let mut off = 0;
            while off < body_c.len() {
              let end = (off + H2_DATA_FRAME_LEN).min(body_c.len());
              let is_last = end == body_c.len();
              let n = p
                .client
                .send_data(sid, &body_c[off..end], is_last)
                .map_err(|e| format!("{e:?}"))?;
              off += n;
              p.pump_c2s(&mut ss, true);
              p.pump_s2c(&mut cs, true);
            }
            p.server
              .send_headers(sid, &rs, true)
              .map_err(|e| format!("{e:?}"))?;
            p.pump_s2c(&mut cs, true);
            if ss.data_len != BULK_BODY_LEN || ss.data_hash != body_hash {
              return Err(format!("tl 6i up mismatch: len={}", ss.data_len));
            }
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        s_stats.reset();
        c_stats.reset();
        match dir {
          BulkDir::Down => {
            let sid = pair.client.open(black_box(&rq_r), true).expect("tl req");
            pair.pump_c2s(&mut s_stats, false);
            pair
              .server
              .send_headers(sid, black_box(&rs_r), false)
              .expect("tl resp");
            pair.pump_s2c(&mut c_stats, false);
            let mut off = 0;
            while off < body_r.len() {
              let end = (off + H2_DATA_FRAME_LEN).min(body_r.len());
              let is_last = end == body_r.len();
              let n = pair
                .server
                .send_data(sid, black_box(&body_r[off..end]), is_last)
                .expect("tl data");
              off += n;
              pair.pump_s2c(&mut c_stats, false);
              pair.pump_c2s(&mut s_stats, false);
            }
            c_stats.data_hash
          }
          BulkDir::Up => {
            let sid = pair.client.open(black_box(&rq_r), false).expect("tl req");
            pair.pump_c2s(&mut s_stats, false);
            let mut off = 0;
            while off < body_r.len() {
              let end = (off + H2_DATA_FRAME_LEN).min(body_r.len());
              let is_last = end == body_r.len();
              let n = pair
                .client
                .send_data(sid, black_box(&body_r[off..end]), is_last)
                .expect("tl data");
              off += n;
              pair.pump_c2s(&mut s_stats, false);
              pair.pump_s2c(&mut c_stats, false);
            }
            pair
              .server
              .send_headers(sid, black_box(&rs_r), true)
              .expect("tl resp");
            pair.pump_s2c(&mut c_stats, false);
            s_stats.data_hash
          }
        }
      }),
    });
  }

  // 4. Async `h2` over `tokio::io::duplex`
  {
    let req_c = req.clone();
    let resp_c = resp.clone();
    let body_c = Bytes::from(body.clone());
    let req_t = build_http_request(&req);
    let resp_t = build_http_response(&resp);
    let body_r = Bytes::from(body);
    let mut pair = H2AsyncPair::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_body_async",
        contender_id: "h2",
        input_bytes,
        implementation: "h2 (over tokio::io::duplex)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "async runtime (tokio current_thread + duplex pipe); 65,535 B windows, 16 KiB chunks",
      },
      check: Box::new(move || {
        let mut p = H2AsyncPair::new();
        let rqt = build_http_request(&req_c);
        let rst = build_http_response(&resp_c);
        let b = body_c.clone();
        p.rt.block_on(async {
          let mut ready_c = p.client.clone().ready().await.map_err(|e| format!("{e}"))?;
          match dir {
            BulkDir::Down => {
              let (resp_fut, _) = ready_c.send_request(rqt, true).map_err(|e| format!("{e}"))?;
              let (_s_req, mut respond) = p.server_rx.recv().await.ok_or("accept none")?;
              let mut send_b = respond
                .send_response(rst, false)
                .map_err(|e| format!("{e}"))?;
              let send_task = tokio::spawn(async move {
                let mut off = 0;
                while off < b.len() {
                  let ask = (b.len() - off).min(H2_DATA_FRAME_LEN);
                  send_b.reserve_capacity(ask);
                  let cap = std::future::poll_fn(|cx| send_b.poll_capacity(cx))
                    .await
                    .expect("cap")
                    .expect("cap ok");
                  let take = cap.min(b.len() - off).min(H2_DATA_FRAME_LEN);
                  let chunk = b.slice(off..off + take);
                  off += take;
                  send_b.send_data(chunk, off == b.len()).expect("send_data");
                }
              });
              let mut c_resp = resp_fut.await.map_err(|e| format!("{e}"))?;
              let mut dlen = 0usize;
              let mut dh = FNV_OFFSET;
              while let Some(chunk) = c_resp.body_mut().data().await {
                let ch = chunk.map_err(|e| format!("{e}"))?;
                dlen += ch.len();
                dh = fnv1a_bytes(dh, &ch);
                let _ = c_resp.body_mut().flow_control().release_capacity(ch.len());
              }
              send_task.await.map_err(|e| format!("{e}"))?;
              if dlen != BULK_BODY_LEN || dh != body_hash {
                return Err(format!("h2 6i down mismatch: len={dlen}"));
              }
            }
            BulkDir::Up => {
              let (resp_fut, mut send_b) =
                ready_c.send_request(rqt, false).map_err(|e| format!("{e}"))?;
              let (mut s_req, mut respond) = p.server_rx.recv().await.ok_or("accept none")?;
              let send_task = tokio::spawn(async move {
                let mut off = 0;
                while off < b.len() {
                  let ask = (b.len() - off).min(H2_DATA_FRAME_LEN);
                  send_b.reserve_capacity(ask);
                  let cap = std::future::poll_fn(|cx| send_b.poll_capacity(cx))
                    .await
                    .expect("cap")
                    .expect("cap ok");
                  let take = cap.min(b.len() - off).min(H2_DATA_FRAME_LEN);
                  let chunk = b.slice(off..off + take);
                  off += take;
                  send_b.send_data(chunk, off == b.len()).expect("send_data");
                }
              });
              let mut dlen = 0usize;
              let mut dh = FNV_OFFSET;
              while let Some(chunk) = s_req.body_mut().data().await {
                let ch = chunk.map_err(|e| format!("{e}"))?;
                dlen += ch.len();
                dh = fnv1a_bytes(dh, &ch);
                let _ = s_req.body_mut().flow_control().release_capacity(ch.len());
              }
              send_task.await.map_err(|e| format!("{e}"))?;
              let _ = respond.send_response(rst, true).map_err(|e| format!("{e}"))?;
              let _ = resp_fut.await.map_err(|e| format!("{e}"))?;
              if dlen != BULK_BODY_LEN || dh != body_hash {
                return Err(format!("h2 6i up mismatch: len={dlen}"));
              }
            }
          }
          Ok(())
        })
      }),
      run: Box::new(move || {
        let rqt = black_box(&req_t).clone();
        let rst = black_box(&resp_t).clone();
        let b = black_box(&body_r).clone();
        pair.rt.block_on(async {
          let mut ready_c = pair.client.clone().ready().await.expect("ready");
          match dir {
            BulkDir::Down => {
              let (resp_fut, _) = ready_c.send_request(rqt, true).expect("req");
              let (_s_req, mut respond) = pair.server_rx.recv().await.expect("accept");
              let mut send_b = respond.send_response(rst, false).expect("resp");
              let send_task = tokio::spawn(async move {
                let mut off = 0;
                while off < b.len() {
                  let ask = (b.len() - off).min(H2_DATA_FRAME_LEN);
                  send_b.reserve_capacity(ask);
                  let cap = std::future::poll_fn(|cx| send_b.poll_capacity(cx))
                    .await
                    .expect("cap")
                    .expect("cap ok");
                  let take = cap.min(b.len() - off).min(H2_DATA_FRAME_LEN);
                  let chunk = b.slice(off..off + take);
                  off += take;
                  send_b.send_data(chunk, off == b.len()).expect("send_data");
                }
              });
              let mut c_resp = resp_fut.await.expect("await");
              let mut total = 0u64;
              while let Some(chunk) = c_resp.body_mut().data().await {
                let ch = chunk.expect("chunk");
                total += ch.len() as u64;
                let _ = c_resp.body_mut().flow_control().release_capacity(ch.len());
              }
              send_task.await.expect("join");
              total
            }
            BulkDir::Up => {
              let (resp_fut, mut send_b) = ready_c.send_request(rqt, false).expect("req");
              let (mut s_req, mut respond) = pair.server_rx.recv().await.expect("accept");
              let send_task = tokio::spawn(async move {
                let mut off = 0;
                while off < b.len() {
                  let ask = (b.len() - off).min(H2_DATA_FRAME_LEN);
                  send_b.reserve_capacity(ask);
                  let cap = std::future::poll_fn(|cx| send_b.poll_capacity(cx))
                    .await
                    .expect("cap")
                    .expect("cap ok");
                  let take = cap.min(b.len() - off).min(H2_DATA_FRAME_LEN);
                  let chunk = b.slice(off..off + take);
                  off += take;
                  send_b.send_data(chunk, off == b.len()).expect("send_data");
                }
              });
              let mut total = 0u64;
              while let Some(chunk) = s_req.body_mut().data().await {
                let ch = chunk.expect("chunk");
                total += ch.len() as u64;
                let _ = s_req.body_mut().flow_control().release_capacity(ch.len());
              }
              send_task.await.expect("join");
              let _ = respond.send_response(rst, true).expect("resp");
              let _ = resp_fut.await.expect("await");
              total
            }
          }
        })
      }),
    });
  }

  out
}

pub fn build_conn_cases(track_c_allocs: bool) -> Vec<BenchCase> {
  let mut cases = Vec::new();
  cases.extend(build_6g_cases(track_c_allocs));
  cases.extend(build_6h_cases(track_c_allocs));
  cases.extend(build_6i_dir_cases(BulkDir::Down, track_c_allocs));
  cases.extend(build_6i_dir_cases(BulkDir::Up, track_c_allocs));
  cases
}
