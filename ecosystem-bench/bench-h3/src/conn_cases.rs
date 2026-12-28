//! Suite 7 row 7e: single HTTP/3 request/response exchange on a warm connection
//! (18-line GET request, no body + 12-line 200 response + 400-octet body).

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use bench_common::h2_h3::{
  FieldListOracle, exchange_body_400, request_oracle, response_oracle_with_len, verify_fields,
};
use bench_common::{BenchCase, CaseMeta};
use bytes::{Buf, Bytes, BytesMut};
use tokio::sync::mpsc;

use crate::c_ffi::{Ng3ConnPair, Ng3Headers, verify_recorded};
use crate::qpack_cases::FulmarH3Pair;

// ============================================================================
// In-memory QUIC stand-in for `h3` crate (`h3::quic::*`)
// ============================================================================

struct MemSendStream {
  id: h3::quic::StreamId,
  tx: mpsc::UnboundedSender<Option<Bytes>>,
  finished: bool,
}

impl h3::quic::SendStream<Bytes> for MemSendStream {
  fn poll_ready(
    &mut self,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
    Poll::Ready(Ok(()))
  }

  fn send_data<T: Into<h3::quic::WriteBuf<Bytes>>>(
    &mut self,
    data: T,
  ) -> Result<(), h3::quic::StreamErrorIncoming> {
    let mut wb = data.into();
    let rem = wb.remaining();
    if rem > 0 {
      let mut out = BytesMut::with_capacity(rem);
      while wb.has_remaining() {
        let chunk = wb.chunk();
        out.extend_from_slice(chunk);
        let len = chunk.len();
        wb.advance(len);
      }
      let _ = self.tx.send(Some(out.freeze()));
    }
    Ok(())
  }

  fn poll_finish(
    &mut self,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
    if !self.finished {
      self.finished = true;
      let _ = self.tx.send(None);
    }
    Poll::Ready(Ok(()))
  }

  fn reset(&mut self, _reset_code: u64) {
    if !self.finished {
      self.finished = true;
      let _ = self.tx.send(None);
    }
  }

  fn send_id(&self) -> h3::quic::StreamId {
    self.id
  }
}

struct MemRecvStream {
  id: h3::quic::StreamId,
  rx: mpsc::UnboundedReceiver<Option<Bytes>>,
  done: bool,
}

impl h3::quic::RecvStream for MemRecvStream {
  type Buf = Bytes;

  fn poll_data(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
    if self.done {
      return Poll::Ready(Ok(None));
    }
    match self.rx.poll_recv(cx) {
      Poll::Ready(Some(Some(b))) => Poll::Ready(Ok(Some(b))),
      Poll::Ready(Some(None)) | Poll::Ready(None) => {
        self.done = true;
        Poll::Ready(Ok(None))
      }
      Poll::Pending => Poll::Pending,
    }
  }

  fn stop_sending(&mut self, _error_code: u64) {
    self.done = true;
  }

  fn recv_id(&self) -> h3::quic::StreamId {
    self.id
  }
}

struct MemBidiStream {
  send: MemSendStream,
  recv: MemRecvStream,
}

impl h3::quic::SendStream<Bytes> for MemBidiStream {
  fn poll_ready(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
    self.send.poll_ready(cx)
  }

  fn send_data<T: Into<h3::quic::WriteBuf<Bytes>>>(
    &mut self,
    data: T,
  ) -> Result<(), h3::quic::StreamErrorIncoming> {
    self.send.send_data(data)
  }

  fn poll_finish(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
    self.send.poll_finish(cx)
  }

  fn reset(&mut self, reset_code: u64) {
    self.send.reset(reset_code);
  }

  fn send_id(&self) -> h3::quic::StreamId {
    self.send.send_id()
  }
}

impl h3::quic::RecvStream for MemBidiStream {
  type Buf = Bytes;

  fn poll_data(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
    self.recv.poll_data(cx)
  }

  fn stop_sending(&mut self, error_code: u64) {
    self.recv.stop_sending(error_code);
  }

  fn recv_id(&self) -> h3::quic::StreamId {
    self.recv.recv_id()
  }
}

impl h3::quic::BidiStream<Bytes> for MemBidiStream {
  type SendStream = MemSendStream;
  type RecvStream = MemRecvStream;

  fn split(self) -> (Self::SendStream, Self::RecvStream) {
    (self.send, self.recv)
  }
}

#[derive(Clone)]
struct MemOpener {
  next_uni: Arc<AtomicU64>,
  next_bidi: Arc<AtomicU64>,
  peer_uni_tx: mpsc::UnboundedSender<MemRecvStream>,
  peer_bidi_tx: mpsc::UnboundedSender<MemBidiStream>,
}

impl h3::quic::OpenStreams<Bytes> for MemOpener {
  type BidiStream = MemBidiStream;
  type SendStream = MemSendStream;

  fn poll_open_bidi(
    &mut self,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
    let raw = self.next_bidi.fetch_add(4, Ordering::Relaxed);
    let id = h3::quic::StreamId::try_from(raw).expect("valid bidi stream id");
    let (a2b_tx, a2b_rx) = mpsc::unbounded_channel();
    let (b2a_tx, b2a_rx) = mpsc::unbounded_channel();
    let peer = MemBidiStream {
      send: MemSendStream {
        id,
        tx: b2a_tx,
        finished: false,
      },
      recv: MemRecvStream {
        id,
        rx: a2b_rx,
        done: false,
      },
    };
    let _ = self.peer_bidi_tx.send(peer);
    Poll::Ready(Ok(MemBidiStream {
      send: MemSendStream {
        id,
        tx: a2b_tx,
        finished: false,
      },
      recv: MemRecvStream {
        id,
        rx: b2a_rx,
        done: false,
      },
    }))
  }

  fn poll_open_send(
    &mut self,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
    let raw = self.next_uni.fetch_add(4, Ordering::Relaxed);
    let id = h3::quic::StreamId::try_from(raw).expect("valid uni stream id");
    let (tx, rx) = mpsc::unbounded_channel();
    let _ = self.peer_uni_tx.send(MemRecvStream {
      id,
      rx,
      done: false,
    });
    Poll::Ready(Ok(MemSendStream {
      id,
      tx,
      finished: false,
    }))
  }

  fn close(&mut self, _code: h3::error::Code, _reason: &[u8]) {}
}

struct MemQuicConn {
  opener: MemOpener,
  uni_rx: mpsc::UnboundedReceiver<MemRecvStream>,
  bidi_rx: mpsc::UnboundedReceiver<MemBidiStream>,
}

impl h3::quic::OpenStreams<Bytes> for MemQuicConn {
  type BidiStream = MemBidiStream;
  type SendStream = MemSendStream;

  fn poll_open_bidi(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
    self.opener.poll_open_bidi(cx)
  }

  fn poll_open_send(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
    self.opener.poll_open_send(cx)
  }

  fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
    self.opener.close(code, reason);
  }
}

impl h3::quic::Connection<Bytes> for MemQuicConn {
  type RecvStream = MemRecvStream;
  type OpenStreams = MemOpener;

  fn poll_accept_recv(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>> {
    match self.uni_rx.poll_recv(cx) {
      Poll::Ready(Some(s)) => Poll::Ready(Ok(s)),
      Poll::Ready(None) => Poll::Ready(Err(h3::quic::ConnectionErrorIncoming::ConnectionClosed {
        error_code: 0,
      })),
      Poll::Pending => Poll::Pending,
    }
  }

  fn poll_accept_bidi(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>> {
    match self.bidi_rx.poll_recv(cx) {
      Poll::Ready(Some(s)) => Poll::Ready(Ok(s)),
      Poll::Ready(None) => Poll::Ready(Err(h3::quic::ConnectionErrorIncoming::ConnectionClosed {
        error_code: 0,
      })),
      Poll::Pending => Poll::Pending,
    }
  }

  fn opener(&self) -> Self::OpenStreams {
    self.opener.clone()
  }
}

fn mem_quic_pair() -> (MemQuicConn, MemQuicConn) {
  let (c2s_uni_tx, c2s_uni_rx) = mpsc::unbounded_channel();
  let (s2c_uni_tx, s2c_uni_rx) = mpsc::unbounded_channel();
  let (c2s_bidi_tx, c2s_bidi_rx) = mpsc::unbounded_channel();
  let (s2c_bidi_tx, s2c_bidi_rx) = mpsc::unbounded_channel();
  let client = MemQuicConn {
    opener: MemOpener {
      next_uni: Arc::new(AtomicU64::new(2)),
      next_bidi: Arc::new(AtomicU64::new(0)),
      peer_uni_tx: c2s_uni_tx,
      peer_bidi_tx: c2s_bidi_tx,
    },
    uni_rx: s2c_uni_rx,
    bidi_rx: s2c_bidi_rx,
  };
  let server = MemQuicConn {
    opener: MemOpener {
      next_uni: Arc::new(AtomicU64::new(3)),
      next_bidi: Arc::new(AtomicU64::new(1)),
      peer_uni_tx: s2c_uni_tx,
      peer_bidi_tx: s2c_bidi_tx,
    },
    uni_rx: c2s_uni_rx,
    bidi_rx: c2s_bidi_rx,
  };
  (client, server)
}

fn build_http_request(oracle: &FieldListOracle) -> http::Request<()> {
  let mut method = http::Method::GET;
  let mut scheme = "https";
  let mut authority = "www.example.com";
  let mut path = "/";
  let mut headers = http::HeaderMap::new();
  for (k, v) in &oracle.fields {
    match k.as_str() {
      ":method" => method = http::Method::from_bytes(v.as_bytes()).expect("method"),
      ":scheme" => scheme = v.as_str(),
      ":authority" => authority = v.as_str(),
      ":path" => path = v.as_str(),
      _ => {
        let name = http::header::HeaderName::from_bytes(k.as_bytes()).expect("header name");
        let val = http::header::HeaderValue::from_bytes(v.as_bytes()).expect("header val");
        headers.append(name, val);
      }
    }
  }
  let uri: http::Uri = format!("{scheme}://{authority}{path}")
    .parse()
    .expect("valid uri");
  let mut req = http::Request::builder()
    .method(method)
    .uri(uri)
    .body(())
    .expect("build request");
  *req.headers_mut() = headers;
  req
}

fn build_http_response(oracle: &FieldListOracle) -> http::Response<()> {
  let mut status = http::StatusCode::OK;
  let mut headers = http::HeaderMap::new();
  for (k, v) in &oracle.fields {
    if k == ":status" {
      status = http::StatusCode::from_bytes(v.as_bytes()).expect("status");
    } else {
      let name = http::header::HeaderName::from_bytes(k.as_bytes()).expect("header name");
      let val = http::header::HeaderValue::from_bytes(v.as_bytes()).expect("header val");
      headers.append(name, val);
    }
  }
  let mut resp = http::Response::builder()
    .status(status)
    .body(())
    .expect("build response");
  *resp.headers_mut() = headers;
  resp
}

struct H3AsyncPair {
  rt: tokio::runtime::Runtime,
  send_req: h3::client::SendRequest<MemOpener, Bytes>,
  server: h3::server::Connection<MemQuicConn, Bytes>,
  driver: tokio::task::JoinHandle<()>,
}

impl H3AsyncPair {
  fn new() -> Self {
    let rt = tokio::runtime::Builder::new_current_thread()
      .build()
      .expect("tokio current_thread rt");
    let (client_q, server_q) = mem_quic_pair();
    let (send_req, server, driver) = rt.block_on(async move {
      let mut cb = h3::client::builder();
      cb.send_grease(false);
      let mut sb = h3::server::builder();
      sb.send_grease(false);
      let (c_res, s_res) = tokio::join!(cb.build(client_q), sb.build(server_q));
      let (mut c_conn, send_req) = c_res.expect("h3 client build");
      let server = s_res.expect("h3 server build");
      let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| c_conn.poll_close(cx)).await;
      });
      tokio::task::yield_now().await;
      (send_req, server, driver)
    });
    Self {
      rt,
      send_req,
      server,
      driver,
    }
  }

  fn exchange(
    &mut self,
    req_tpl: &http::Request<()>,
    resp_tpl: &http::Response<()>,
    body: &Bytes,
    verify: Option<(&FieldListOracle, &FieldListOracle)>,
  ) -> Result<u64, String> {
    let req = req_tpl.clone();
    let resp = resp_tpl.clone();
    let body_send = body.clone();
    let send_req = &mut self.send_req;
    let server = &mut self.server;
    self.rt.block_on(async move {
      let client_fut = async {
        let mut stream = send_req
          .send_request(req)
          .await
          .map_err(|e| format!("h3 send_request failed: {e:?}"))?;
        stream
          .finish()
          .await
          .map_err(|e| format!("h3 client finish failed: {e:?}"))?;
        let got_resp = stream
          .recv_response()
          .await
          .map_err(|e| format!("h3 recv_response failed: {e:?}"))?;
        let mut got_body = Vec::new();
        let mut body_acc = 0u64;
        while let Some(mut chunk) = stream
          .recv_data()
          .await
          .map_err(|e| format!("h3 recv_data failed: {e:?}"))?
        {
          while chunk.has_remaining() {
            let s = chunk.chunk();
            if !s.is_empty() {
              body_acc = body_acc.wrapping_add(s[0] as u64 + s.len() as u64);
            }
            if verify.is_some() {
              got_body.extend_from_slice(s);
            }
            let len = s.len();
            chunk.advance(len);
          }
        }
        Ok::<_, String>((got_resp, got_body, body_acc))
      };

      let server_fut = async {
        let resolver = server
          .accept()
          .await
          .map_err(|e| format!("h3 server accept failed: {e:?}"))?
          .ok_or_else(|| String::from("h3 server accept returned None"))?;
        let (got_req, mut stream) = resolver
          .resolve_request()
          .await
          .map_err(|e| format!("h3 resolve_request failed: {e:?}"))?;
        stream
          .send_response(resp)
          .await
          .map_err(|e| format!("h3 send_response failed: {e:?}"))?;
        stream
          .send_data(body_send)
          .await
          .map_err(|e| format!("h3 send_data failed: {e:?}"))?;
        stream
          .finish()
          .await
          .map_err(|e| format!("h3 server finish failed: {e:?}"))?;
        Ok::<_, String>(got_req)
      };

      let (c_res, s_res) = tokio::join!(client_fut, server_fut);
      let (got_resp, got_body, body_acc) = c_res?;
      let got_req = s_res?;

      if let Some((req_orc, resp_orc)) = verify {
        let mut rq_fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        rq_fields.push((
          b":method".to_vec(),
          got_req.method().as_str().as_bytes().to_vec(),
        ));
        rq_fields.push((
          b":scheme".to_vec(),
          got_req.uri().scheme_str().unwrap_or("").as_bytes().to_vec(),
        ));
        rq_fields.push((
          b":authority".to_vec(),
          got_req
            .uri()
            .authority()
            .map(|a| a.as_str())
            .unwrap_or("")
            .as_bytes()
            .to_vec(),
        ));
        rq_fields.push((
          b":path".to_vec(),
          got_req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
            .as_bytes()
            .to_vec(),
        ));
        for (k, v) in got_req.headers() {
          rq_fields.push((k.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        verify_fields(
          req_orc,
          rq_fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        )?;

        let mut rs_fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        rs_fields.push((
          b":status".to_vec(),
          got_resp.status().as_str().as_bytes().to_vec(),
        ));
        for (k, v) in got_resp.headers() {
          rs_fields.push((k.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        verify_fields(
          resp_orc,
          rs_fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        )?;

        if got_body.as_slice() != body.as_ref() {
          return Err(format!(
            "h3 body mismatch: got {} bytes, expected {}",
            got_body.len(),
            body.len()
          ));
        }
      }

      Ok(
        (got_req.headers().len() as u64)
          .wrapping_add(got_resp.headers().len() as u64)
          .wrapping_add(body_acc),
      )
    })
  }
}

impl Drop for H3AsyncPair {
  fn drop(&mut self) {
    self.driver.abort();
  }
}

pub fn build_conn_cases(track_alloc: bool) -> Vec<BenchCase> {
  let req = request_oracle();
  let resp = response_oracle_with_len("400");
  let (body_vec, _body_hash) = exchange_body_400();
  let input_bytes = req.raw_bytes + resp.raw_bytes + body_vec.len();
  let mut out = Vec::new();

  // 1. fulmar h3-proto::Connection (sans-I/O, static QPACK)
  {
    let req_chk = req.clone();
    let resp_chk = resp.clone();
    let body_chk = body_vec.clone();
    let req_fields = req.fields.clone();
    let resp_fields = resp.fields.clone();
    let body_bytes = Bytes::from(body_vec.clone());
    let mut pair = FulmarH3Pair::new(0, 0);
    let mut d_req = Vec::new();
    let mut d_resp = Vec::new();
    let mut d_body = Vec::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7e_exchange",
        workload_label: "Single H3 exchange on warm conn (18-line GET + 12-line 200 + 400 B body)",
        operation_group: "h3_exchange_sans_io",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h3-proto::Connection (Client+Server, General)",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "sans-I/O client+server driver loop, static QPACK default, zero-copy Bytes body",
      },
      check: Box::new(move || {
        let mut p = FulmarH3Pair::new(0, 0);
        let mut rq = Vec::new();
        let mut rs = Vec::new();
        let mut bd = Vec::new();
        p.exchange(
          &req_chk.fields,
          &resp_chk.fields,
          Some(Bytes::from(body_chk.clone())),
          true,
          &mut rq,
          &mut rs,
          &mut bd,
        );
        verify_recorded(&rq, &req_chk)?;
        verify_recorded(&rs, &resp_chk)?;
        if bd != body_chk {
          return Err(format!(
            "fulmar H3 body mismatch: got {} bytes, expected {}",
            bd.len(),
            body_chk.len()
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        pair.exchange(
          black_box(&req_fields),
          black_box(&resp_fields),
          Some(black_box(body_bytes.clone())),
          false,
          &mut d_req,
          &mut d_resp,
          &mut d_body,
        )
      }),
    });
  }

  // 2. nghttp3_conn (sans-I/O C, static QPACK)
  {
    let req_chk = req.clone();
    let resp_chk = resp.clone();
    let body_chk = body_vec.clone();
    let req_nv = Ng3Headers::from_oracle(&req);
    let resp_nv = Ng3Headers::from_oracle(&resp);
    let body_run = body_vec.clone();
    let mut pair = Ng3ConnPair::new(0, 0, track_alloc);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7e_exchange",
        workload_label: "Single H3 exchange on warm conn (18-line GET + 12-line 200 + 400 B body)",
        operation_group: "h3_exchange_sans_io",
        contender_id: "nghttp3",
        input_bytes,
        implementation: "nghttp3_conn (Client+Server, static QPACK)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "sans-I/O C nghttp3 client+server over in-memory stream delivery",
      },
      check: Box::new(move || {
        let rq_nv = Ng3Headers::from_oracle(&req_chk);
        let rs_nv = Ng3Headers::from_oracle(&resp_chk);
        let mut p = Ng3ConnPair::new(0, 0, false);
        p.exchange(rq_nv.as_slice(), rs_nv.as_slice(), Some(&body_chk), true);
        verify_recorded(&p.server_state.recorded_headers, &req_chk)?;
        verify_recorded(&p.client_state.recorded_headers, &resp_chk)?;
        if p.client_state.recorded_body != body_chk {
          return Err(format!(
            "nghttp3 body mismatch: got {} bytes, expected {}",
            p.client_state.recorded_body.len(),
            body_chk.len()
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        pair.exchange(
          black_box(req_nv.as_slice()),
          black_box(resp_nv.as_slice()),
          Some(black_box(body_run.as_slice())),
          false,
        )
      }),
    });
  }

  // 3. h3 (async client+server over in-memory QUIC stand-in, separate group)
  {
    let req_chk = req.clone();
    let resp_chk = resp.clone();
    let req_tpl = build_http_request(&req);
    let resp_tpl = build_http_response(&resp);
    let body_bytes = Bytes::from(body_vec);
    let body_chk = body_bytes.clone();
    let mut pair = H3AsyncPair::new();
    // Warm up one exchange so control streams / SETTINGS are settled before timing.
    let _ = pair
      .exchange(&req_tpl, &resp_tpl, &body_bytes, None)
      .expect("h3 warmup exchange");
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7e_exchange",
        workload_label: "Single H3 exchange on warm conn (18-line GET + 12-line 200 + 400 B body)",
        operation_group: "h3_exchange_async",
        contender_id: "h3",
        input_bytes,
        implementation: "h3::client + h3::server (tokio current_thread + mem QUIC)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "requires async runtime; in-memory QUIC stand-in over unbounded channels (separate group)",
      },
      check: Box::new(move || {
        let mut p = H3AsyncPair::new();
        let rq = build_http_request(&req_chk);
        let rs = build_http_response(&resp_chk);
        let _ = p.exchange(&rq, &rs, &body_chk, Some((&req_chk, &resp_chk)))?;
        Ok(())
      }),
      run: Box::new(move || {
        pair
          .exchange(
            black_box(&req_tpl),
            black_box(&resp_tpl),
            black_box(&body_bytes),
            None,
          )
          .expect("h3 exchange")
      }),
    });
  }

  out
}
