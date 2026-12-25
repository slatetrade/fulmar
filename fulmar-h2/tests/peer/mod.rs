//! In-memory HTTP/2 server peer built over `h2_proto::Connection<Server>` for engine tests.
//!
//! All outbound response bodies use `Connection::start_data` and the peer's own payload slices.
#![allow(dead_code)]

use h2_proto::{
  Connection, Event, H2Error, HeaderField, Headers, InboundItem, Limits, Priority, Server,
  SettingsUpdate, StreamId,
};
use std::collections::BTreeMap;

/// Decoded header field stored by the test peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedField {
  pub name: Vec<u8>,
  pub value: Vec<u8>,
  pub never_index: bool,
}

/// Complete record of one client stream as observed by the server peer.
#[derive(Clone, Debug, Default)]
pub struct PeerStream {
  pub headers: Vec<DecodedField>,
  pub headers_complete: bool,
  pub headers_end_stream: bool,
  pub data: Vec<u8>,
  pub trailers: Vec<DecodedField>,
  pub trailers_complete: bool,
  pub end_stream: bool,
  pub reset_code: Option<H2Error>,
  pub priorities: Vec<Priority>,
}

/// One queued response body waiting to be sent with `start_data`.
#[derive(Clone, Debug)]
struct OutBody {
  data: Vec<u8>,
  pos: usize,
  trailers: Option<Vec<(Vec<u8>, Vec<u8>)>>,
  end_stream: bool,
}

/// Owned header list implementing `h2_proto::Headers` for test responses and trailers.
pub struct OwnedHeaders(pub Vec<(Vec<u8>, Vec<u8>)>);

impl Headers for OwnedHeaders {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
    for (name, value) in &self.0 {
      f(HeaderField::new(name, value));
    }
    Ok(())
  }
}

/// Scripted HTTP/2 server peer wrapping `h2_proto::Connection<Server>`.
pub struct Peer {
  pub conn: Connection<Server>,
  pub streams: BTreeMap<StreamId, PeerStream>,
  pub events: Vec<Event>,
  pub pings_received: Vec<([u8; 8], bool)>,
  pub goaways_received: Vec<(StreamId, H2Error)>,
  pub conn_error: Option<H2Error>,
  pub tx_buf: Vec<u8>,
  in_headers: BTreeMap<StreamId, Vec<DecodedField>>,
  out_bodies: BTreeMap<StreamId, OutBody>,
  pub auto_release: bool,
}

impl Peer {
  pub fn new() -> Self {
    Self::with_limits(Limits::for_server())
  }

  pub fn with_limits(limits: Limits) -> Self {
    let mut conn = Connection::<Server>::new(limits);
    conn.start().expect("server start");
    let mut peer = Self {
      conn,
      streams: BTreeMap::new(),
      events: Vec::new(),
      pings_received: Vec::new(),
      goaways_received: Vec::new(),
      conn_error: None,
      tx_buf: Vec::new(),
      in_headers: BTreeMap::new(),
      out_bodies: BTreeMap::new(),
      auto_release: true,
    };
    peer.drain_tx();
    peer
  }

  /// Feeds bytes from the client into the server core in rounds until consumed or error.
  pub fn feed(&mut self, input: &[u8]) -> Result<(), h2_proto::Error> {
    let mut pos = 0;
    while pos < input.len() {
      let mut newly_received_data: Vec<(StreamId, u32)> = Vec::new();
      let res = self.conn.handle_bytes(&input[pos..], |item| match item {
        InboundItem::HeaderField(hf) => {
          let f = hf.field();
          self
            .in_headers
            .entry(hf.stream_id())
            .or_default()
            .push(DecodedField {
              name: f.name().to_vec(),
              value: f.value().to_vec(),
              never_index: f.never_index(),
            });
        }
        InboundItem::HeadersComplete(hc) => {
          let sid = hc.stream_id();
          let fields = self.in_headers.remove(&sid).unwrap_or_default();
          let st = self.streams.entry(sid).or_default();
          if hc.is_trailers() {
            st.trailers = fields;
            st.trailers_complete = true;
            st.end_stream = true;
          } else {
            st.headers = fields;
            st.headers_complete = true;
            st.headers_end_stream = hc.end_stream();
            if hc.end_stream() {
              st.end_stream = true;
            }
          }
        }
        InboundItem::HeadersRejected(ev) => {
          self.in_headers.remove(&ev.stream_id());
        }
        InboundItem::Data(d) => {
          let sid = d.stream_id();
          let st = self.streams.entry(sid).or_default();
          st.data.extend_from_slice(d.payload());
          if d.end_stream() {
            st.end_stream = true;
          }
          if !d.payload().is_empty() {
            newly_received_data.push((sid, d.payload().len() as u32));
          }
        }
        InboundItem::GoAway(ga) => {
          self
            .goaways_received
            .push((ga.last_stream_id(), ga.error_code()));
        }
        _ => {}
      });

      if self.auto_release {
        for (sid, len) in newly_received_data {
          let _ = self.conn.release_data(sid, len);
        }
      }

      let mut took_events = 0usize;
      while let Some(ev) = self.conn.poll_event() {
        took_events += 1;
        match ev {
          Event::RstStream(r) => {
            self.streams.entry(r.stream_id()).or_default().reset_code = Some(r.error_code());
            self.out_bodies.remove(&r.stream_id());
          }
          Event::PriorityUpdate(pu) => {
            self
              .streams
              .entry(pu.stream_id())
              .or_default()
              .priorities
              .push(pu.priority());
          }
          Event::Ping(p) => {
            self.pings_received.push((*p.opaque_data(), p.is_ack()));
          }
          Event::ConnError(ce) => {
            self.conn_error = Some(ce.error_code());
          }
          _ => {}
        }
        self.events.push(ev);
      }

      match res {
        Ok(n) => {
          pos += n;
          if n == 0 && took_events == 0 {
            break;
          }
        }
        Err(e) => {
          self.drain_tx();
          return Err(e);
        }
      }
    }
    self.drain_tx();
    Ok(())
  }

  /// Sends an interim (1xx) response header block on `sid`.
  pub fn send_interim(&mut self, sid: StreamId, status: &str, extra: &[(&str, &str)]) {
    let mut hdrs = Vec::with_capacity(1 + extra.len());
    hdrs.push((b":status".to_vec(), status.as_bytes().to_vec()));
    for (k, v) in extra {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    self
      .conn
      .send_response(sid, &OwnedHeaders(hdrs), false)
      .expect("send_interim");
    self.drain_tx();
  }

  /// Sends a final response head, optional body (via `start_data`), and optional trailers.
  pub fn send_response(
    &mut self,
    sid: StreamId,
    status: &str,
    extra: &[(&str, &str)],
    body: &[u8],
    trailers: Option<&[(&str, &str)]>,
  ) {
    let mut hdrs = Vec::with_capacity(1 + extra.len());
    hdrs.push((b":status".to_vec(), status.as_bytes().to_vec()));
    for (k, v) in extra {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    let end_head = body.is_empty() && trailers.is_none();
    self
      .conn
      .send_response(sid, &OwnedHeaders(hdrs), end_head)
      .expect("send_response");
    self.drain_tx();
    if !end_head {
      self.out_bodies.insert(
        sid,
        OutBody {
          data: body.to_vec(),
          pos: 0,
          trailers: trailers.map(|t| {
            t.iter()
              .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
              .collect()
          }),
          end_stream: true,
        },
      );
      self.pump_bodies();
    }
  }

  /// Starts a streaming response head without ending the stream yet.
  pub fn send_response_head(&mut self, sid: StreamId, status: &str, extra: &[(&str, &str)]) {
    let mut hdrs = Vec::with_capacity(1 + extra.len());
    hdrs.push((b":status".to_vec(), status.as_bytes().to_vec()));
    for (k, v) in extra {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    self
      .conn
      .send_response(sid, &OwnedHeaders(hdrs), false)
      .expect("send_response_head");
    self.drain_tx();
  }

  /// Queues a single `DATA` piece (using `start_data`) onto `tx_buf`.
  pub fn send_data_chunk(
    &mut self,
    sid: StreamId,
    payload: &[u8],
    end_stream: bool,
  ) -> Result<usize, h2_proto::Error> {
    self.drain_tx();
    let start = self.conn.start_data(sid, payload.len(), end_stream)?;
    self.tx_buf.extend_from_slice(start.header());
    self.tx_buf.extend_from_slice(&payload[..start.len()]);
    Ok(start.len())
  }

  /// Sends trailers on `sid`.
  pub fn send_trailers(&mut self, sid: StreamId, trailers: &[(&str, &str)]) {
    let owned = OwnedHeaders(
      trailers
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect(),
    );
    self.conn.send_trailers(sid, &owned).expect("send_trailers");
    self.drain_tx();
  }

  /// Pumps any queued outbound response bodies into `tx_buf` using `start_data`.
  pub fn pump_bodies(&mut self) {
    self.drain_tx();
    let sids: Vec<StreamId> = self.out_bodies.keys().copied().collect();
    for sid in sids {
      loop {
        self.drain_tx();
        let Some(body) = self.out_bodies.get(&sid) else {
          break;
        };
        let rem = body.data.len().saturating_sub(body.pos);
        if rem == 0 {
          if let Some(trailers) = body.trailers.clone() {
            match self.conn.send_trailers(sid, &OwnedHeaders(trailers)) {
              Ok(()) => {
                self.out_bodies.remove(&sid);
                self.drain_tx();
              }
              Err(h2_proto::Error::Closed | h2_proto::Error::InvalidState(_)) => {
                self.out_bodies.remove(&sid);
              }
              Err(_) => {}
            }
          } else if body.end_stream {
            match self.conn.start_data(sid, 0, true) {
              Ok(start) => {
                self.tx_buf.extend_from_slice(start.header());
                self.out_bodies.remove(&sid);
              }
              Err(h2_proto::Error::Closed | h2_proto::Error::InvalidState(_)) => {
                self.out_bodies.remove(&sid);
              }
              Err(_) => {}
            }
          }
          break;
        }

        let chunk = rem.min(16_384);
        let end_here = body.end_stream && body.trailers.is_none() && chunk == rem;
        match self.conn.start_data(sid, chunk, end_here) {
          Ok(start) => {
            let n = start.len();
            self.tx_buf.extend_from_slice(start.header());
            if let Some(body) = self.out_bodies.get_mut(&sid) {
              self
                .tx_buf
                .extend_from_slice(&body.data[body.pos..body.pos + n]);
              body.pos += n;
            }
            if start.end_stream() {
              self.out_bodies.remove(&sid);
              break;
            }
            if n == 0 {
              break;
            }
          }
          Err(h2_proto::Error::FlowControlBlocked) => break,
          Err(h2_proto::Error::Closed | h2_proto::Error::InvalidState(_)) => {
            self.out_bodies.remove(&sid);
            break;
          }
          Err(_) => break,
        }
      }
    }
  }

  /// Sends a `RST_STREAM(sid, code)` from the server.
  pub fn reset(&mut self, sid: StreamId, code: H2Error) {
    self.out_bodies.remove(&sid);
    let _ = self.conn.reset_stream(sid, code);
    self.drain_tx();
  }

  /// Sends a `GOAWAY(code)` from the server.
  pub fn go_away(&mut self, code: H2Error) {
    let _ = self.conn.go_away(code, &[]);
    self.drain_tx();
  }

  /// Sends a `PING` from the server.
  pub fn send_ping(&mut self, opaque: [u8; 8]) {
    let _ = self.conn.send_ping(opaque);
    self.drain_tx();
  }

  /// Sends a `SETTINGS` update from the server.
  pub fn update_settings(&mut self, update: SettingsUpdate) {
    self
      .conn
      .update_settings(update)
      .expect("server update_settings");
    self.drain_tx();
  }

  /// Drains `conn.poll_transmit()` into `self.tx_buf`.
  pub fn drain_tx(&mut self) {
    while let Some(tx) = self.conn.poll_transmit() {
      let bytes = tx.bytes().to_vec();
      let len = bytes.len();
      self.tx_buf.extend_from_slice(&bytes);
      self.conn.consume_transmit(len).expect("consume_transmit");
    }
  }

  /// Takes all queued outbound bytes from the server.
  pub fn take_tx(&mut self) -> Vec<u8> {
    self.pump_bodies();
    self.drain_tx();
    std::mem::take(&mut self.tx_buf)
  }
}

/// Checks if a fresh server oracle sees `HeadersComplete` for `target_sid` when fed `exposed`.
pub fn oracle_knows_stream(exposed: &[u8], target_sid: StreamId) -> bool {
  let mut limits = Limits::for_server();
  limits = limits.with_enable_connect_protocol(true);
  let mut peer = Peer::with_limits(limits);
  let _ = peer.feed(exposed);
  peer
    .streams
    .get(&target_sid)
    .is_some_and(|st| st.headers_complete)
}

/// Encodes a raw `GOAWAY(last_stream_id, code)` frame.
pub fn raw_goaway(last_stream_id: StreamId, code: H2Error) -> Vec<u8> {
  let mut buf = [0u8; 32];
  let n = h2_proto::frame::encode_goaway(last_stream_id, code, &[], &mut buf).expect("goaway");
  buf[..n].to_vec()
}

/// Encodes a raw `WINDOW_UPDATE(stream_id, increment)` frame.
pub fn raw_window_update(stream_id: StreamId, increment: u32) -> Vec<u8> {
  let mut buf = [0u8; 32];
  let n =
    h2_proto::frame::encode_window_update(stream_id, increment, &mut buf).expect("window_update");
  buf[..n].to_vec()
}

/// Encodes a raw `PING(opaque, ack)` frame.
pub fn raw_ping(opaque: [u8; 8], ack: bool) -> Vec<u8> {
  let mut buf = [0u8; 32];
  let n = h2_proto::frame::encode_ping(&opaque, ack, &mut buf).expect("ping");
  buf[..n].to_vec()
}

/// Encodes a raw `RST_STREAM(stream_id, code)` frame.
pub fn raw_rst_stream(stream_id: StreamId, code: H2Error) -> Vec<u8> {
  let mut buf = [0u8; 32];
  let n = h2_proto::frame::encode_rst_stream(stream_id, code, &mut buf).expect("rst_stream");
  buf[..n].to_vec()
}

/// Encodes a raw empty `SETTINGS` frame (with optional `ACK`).
pub fn raw_settings_empty(ack: bool) -> Vec<u8> {
  let mut buf = [0u8; 16];
  let n = if ack {
    h2_proto::frame::encode_settings_ack(&mut buf).expect("settings_ack")
  } else {
    h2_proto::frame::encode_settings_params(&[], &mut buf).expect("settings")
  };
  buf[..n].to_vec()
}

/// Encodes a raw `SETTINGS` frame with explicit parameters.
pub fn raw_settings(params: &[h2_proto::Setting]) -> Vec<u8> {
  let mut buf = [0u8; 128];
  let n = h2_proto::frame::encode_settings_params(params, &mut buf).expect("settings_params");
  buf[..n].to_vec()
}
