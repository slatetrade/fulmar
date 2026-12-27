//! Suite 7 row 7d: HTTP/3 stream framing
//! (18-line HEADERS frame + 4 x 4 KiB DATA frames, sliced into 1,200-octet pieces).

use std::hint::black_box;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use bench_common::fixtures::{QPACK_REQUEST_SRC, QpackFixture};
use bench_common::h2_h3::{request_oracle, verify_fields};
use bench_common::{BenchCase, CaseMeta};
use bytes::{Buf, Bytes};
use h3_proto::{
  Frame, Stream, StreamId, StreamItem, StreamRole,
  frame::{FrameType, encode_header},
};

use crate::c_ffi::{Ng3ConnPair, verify_recorded};
use crate::qpack_cases::FulmarH3Pair;

const CHUNK_SIZE: usize = 1_200;
const DATA_FRAME_COUNT: usize = 4;
const DATA_FRAME_LEN: usize = 4_096;
const TOTAL_BODY_BYTES: usize = DATA_FRAME_COUNT * DATA_FRAME_LEN;

fn build_stream_wire() -> (Vec<u8>, Vec<u8>) {
  let req_fix = QpackFixture::build(QPACK_REQUEST_SRC);
  let mut wire = Vec::with_capacity(req_fix.wire.len() + TOTAL_BODY_BYTES + 64);

  // HEADERS frame header + static QPACK payload.
  let mut hdr_buf = [0u8; 16];
  let n = encode_header(FrameType::Headers, req_fix.wire.len() as u64, &mut hdr_buf)
    .expect("encode HEADERS frame header");
  wire.extend_from_slice(&hdr_buf[..n]);
  wire.extend_from_slice(&req_fix.wire);

  // 4 x 4 KiB DATA frames with deterministic payload.
  let mut expected_body = Vec::with_capacity(TOTAL_BODY_BYTES);
  for i in 0..DATA_FRAME_COUNT {
    let mut chunk = vec![0u8; DATA_FRAME_LEN];
    for (j, b) in chunk.iter_mut().enumerate() {
      *b = ((i * 31 + j * 17) & 0xff) as u8;
    }
    let dn = encode_header(FrameType::Data, DATA_FRAME_LEN as u64, &mut hdr_buf)
      .expect("encode DATA frame header");
    wire.extend_from_slice(&hdr_buf[..dn]);
    wire.extend_from_slice(&chunk);
    expected_body.extend_from_slice(&chunk);
  }

  (wire, expected_body)
}

// ============================================================================
// Synchronous 1,200-octet chunk RecvStream for h3::frame::FrameStream
// ============================================================================

struct ChunkRecvStream {
  chunks: Vec<Bytes>,
  idx: usize,
}

impl h3::quic::RecvStream for ChunkRecvStream {
  type Buf = Bytes;

  fn poll_data(
    &mut self,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
    if self.idx < self.chunks.len() {
      let c = self.chunks[self.idx].clone();
      self.idx += 1;
      Poll::Ready(Ok(Some(c)))
    } else {
      Poll::Ready(Ok(None))
    }
  }

  fn stop_sending(&mut self, _error_code: u64) {}

  fn recv_id(&self) -> h3::quic::StreamId {
    h3::quic::StreamId::try_from(0u64).expect("stream id 0")
  }
}

fn noop_waker() -> Waker {
  unsafe fn clone(_: *const ()) -> RawWaker {
    RawWaker::new(std::ptr::null(), &VTABLE)
  }
  unsafe fn wake(_: *const ()) {}
  unsafe fn wake_by_ref(_: *const ()) {}
  unsafe fn drop_waker(_: *const ()) {}
  static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_waker);
  unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

pub fn build_stream_cases(track_alloc: bool) -> Vec<BenchCase> {
  let (wire, expected_body) = build_stream_wire();
  let req_oracle = request_oracle();
  let input_bytes = wire.len();
  let mut out = Vec::new();

  // 1. fulmar h3-proto::Stream (reused accumulator buffer, 1,200 B chunks)
  {
    let wire_chk = wire.clone();
    let wire_run = wire.clone();
    let orc = req_oracle.clone();
    let exp_body = expected_body.clone();
    let mut hdr_acc = vec![0u8; h3_proto::stream::HDR_CAP];
    let mut scratch = vec![0u8; 4096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7d_stream_frames",
        workload_label: "H3 stream framing (HEADERS + 4x4 KiB DATA in 1,200 B pieces)",
        operation_group: "h3_stream_frames",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h3-proto::Stream::with_buffer",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "inbound stream FSM with caller-owned accumulator + Huffman scratch",
      },
      check: Box::new(move || {
        let mut acc_buf = vec![0u8; h3_proto::stream::HDR_CAP];
        let mut scr = vec![0u8; 4096];
        let mut s = Stream::with_buffer(acc_buf.as_mut_slice());
        let mut got_hdrs = Vec::new();
        let mut got_body = Vec::new();
        for piece in wire_chk.chunks(CHUNK_SIZE) {
          let mut items = s.handle(piece, &mut scr);
          while let Some(item) = items
            .next()
            .map_err(|e| format!("h3-proto Stream next failed: {e:?}"))?
          {
            match item {
              StreamItem::Headers { mut headers, .. } => {
                while let Some(p) = headers
                  .next()
                  .map_err(|e| format!("h3-proto header next failed: {e:?}"))?
                {
                  got_hdrs.push((p.name().as_bytes().to_vec(), p.value().to_vec()));
                }
              }
              StreamItem::Data(d) => got_body.extend_from_slice(d),
              _ => {}
            }
          }
        }
        s.fin()
          .map_err(|e| format!("h3-proto Stream fin failed: {e:?}"))?;
        verify_recorded(&got_hdrs, &orc)?;
        if got_body != exp_body {
          return Err(format!(
            "body mismatch: got {} bytes, expected {}",
            got_body.len(),
            exp_body.len()
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut s = Stream::with_buffer(hdr_acc.as_mut_slice());
        let mut acc = 0u64;
        for piece in black_box(&wire_run).chunks(CHUNK_SIZE) {
          let mut items = s.handle(piece, &mut scratch);
          while let Some(item) = items.next().expect("h3-proto Stream next") {
            match item {
              StreamItem::Headers { mut headers, .. } => {
                while let Some(p) = headers.next().expect("h3-proto header next") {
                  acc = acc.wrapping_add(
                    black_box(p.name().as_bytes()).len() as u64 + black_box(p.value()).len() as u64,
                  );
                }
              }
              StreamItem::Data(d) => {
                let d = black_box(d);
                if !d.is_empty() {
                  acc = acc.wrapping_add(d[0] as u64 + d.len() as u64);
                }
              }
              _ => {}
            }
          }
        }
        s.fin().expect("h3-proto Stream fin");
        acc
      }),
    });
  }

  // 2. fulmar h3-proto::Connection::handle_stream (full connection + HTTP validation, comparable to nghttp3_conn)
  {
    let wire_chk = wire.clone();
    let wire_run = wire.clone();
    let orc = req_oracle.clone();
    let exp_body = expected_body.clone();
    let mut pair = FulmarH3Pair::new(0, 0);
    let mut sid = 0u64;
    let mut scratch = vec![0u8; 4096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7d_stream_frames",
        workload_label: "H3 stream framing (HEADERS + 4x4 KiB DATA in 1,200 B pieces)",
        operation_group: "h3_stream_frames",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h3-proto::Connection::handle_stream",
        is_fulmar: true,
        fulmar_variant: "conn",
        is_reference_floor: false,
        scope_note: "full server Connection with RFC 9114 semantic validation (matches nghttp3_conn)",
      },
      check: Box::new(move || {
        let mut p = FulmarH3Pair::new(0, 0);
        let mut scr = vec![0u8; 4096];
        let id = StreamId::new(0);
        p.server.provide_stream(StreamRole::Request, id);
        let mut got_hdrs = Vec::new();
        let mut got_body = Vec::new();
        for piece in wire_chk.chunks(CHUNK_SIZE) {
          let mut frames = p
            .server
            .handle_stream(id, piece, &mut scr)
            .map_err(|e| format!("h3-proto Connection::handle_stream failed: {e:?}"))?;
          while let Some(frame) = frames
            .next()
            .map_err(|e| format!("h3-proto Frames::next failed: {e:?}"))?
          {
            match frame {
              Frame::Request(mut hs) => {
                while let Some(pair) = hs
                  .next()
                  .map_err(|e| format!("h3-proto req header failed: {e:?}"))?
                {
                  got_hdrs.push((pair.name().as_bytes().to_vec(), pair.value().to_vec()));
                }
              }
              Frame::Data(d) => got_body.extend_from_slice(d),
              _ => {}
            }
          }
        }
        p.server
          .handle_stream_fin(id)
          .map_err(|e| format!("h3-proto handle_stream_fin failed: {e:?}"))?;
        verify_recorded(&got_hdrs, &orc)?;
        if got_body != exp_body {
          return Err(format!(
            "body mismatch: got {} bytes, expected {}",
            got_body.len(),
            exp_body.len()
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let id = StreamId::new(sid);
        sid += 4;
        pair.server.provide_stream(StreamRole::Request, id);
        let mut acc = 0u64;
        for piece in black_box(&wire_run).chunks(CHUNK_SIZE) {
          let mut frames = pair
            .server
            .handle_stream(id, piece, &mut scratch)
            .expect("h3-proto Connection::handle_stream");
          while let Some(frame) = frames.next().expect("h3-proto Frames::next") {
            match frame {
              Frame::Request(mut hs) => {
                while let Some(p) = hs.next().expect("h3-proto req header") {
                  acc = acc.wrapping_add(
                    black_box(p.name().as_bytes()).len() as u64
                      + black_box(p.value()).len() as u64,
                  );
                }
              }
              Frame::Data(d) => {
                let d = black_box(d);
                if !d.is_empty() {
                  acc = acc.wrapping_add(d[0] as u64 + d.len() as u64);
                }
              }
              _ => {}
            }
          }
        }
        pair
          .server
          .handle_stream_fin(id)
          .expect("h3-proto handle_stream_fin");
        // Reset server-side stream slot without sending a response so the SlabStore stays bounded.
        pair.server.reset_stream(id, 0x0100);
        while pair.server.poll_transmit().is_some() {}
        while pair.server.poll_event().is_some() {}
        acc
      }),
    });
  }

  // 3. nghttp3_conn_read_stream (C)
  {
    let wire_chk = wire.clone();
    let wire_run = wire.clone();
    let orc = req_oracle.clone();
    let exp_body = expected_body.clone();
    let mut pair = Ng3ConnPair::new(0, 0, track_alloc);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7d_stream_frames",
        workload_label: "H3 stream framing (HEADERS + 4x4 KiB DATA in 1,200 B pieces)",
        operation_group: "h3_stream_frames",
        contender_id: "nghttp3",
        input_bytes,
        implementation: "nghttp3_conn_read_stream",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C nghttp3 server stream parser with HTTP/3 validation on 1,200 B chunks",
      },
      check: Box::new(move || {
        let mut p = Ng3ConnPair::new(0, 0, false);
        let _ = p.feed_server_stream_chunks(&wire_chk, CHUNK_SIZE, true);
        verify_recorded(&p.server_state.recorded_headers, &orc)?;
        if p.server_state.recorded_body != exp_body {
          return Err(format!(
            "nghttp3 body mismatch: got {} bytes, expected {}",
            p.server_state.recorded_body.len(),
            exp_body.len()
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        pair.feed_server_stream_chunks(black_box(&wire_run), CHUNK_SIZE, false)
      }),
    });
  }

  // 4. h3::frame::FrameStream + h3::qpack::decode_stateless (separate async-trait group)
  {
    let pieces: Vec<Bytes> = wire
      .chunks(CHUNK_SIZE)
      .map(Bytes::copy_from_slice)
      .collect();
    let pieces_chk = pieces.clone();
    let orc = req_oracle;
    let exp_body = expected_body;
    let waker = noop_waker();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7d_stream_frames",
        workload_label: "H3 stream framing (HEADERS + 4x4 KiB DATA in 1,200 B pieces)",
        operation_group: "h3_stream_frames_async",
        contender_id: "h3",
        input_bytes,
        implementation: "h3::frame::FrameStream + decode_stateless",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "async RecvStream polling FrameStream + stateless QPACK (separate group)",
      },
      check: Box::new(move || {
        let w = noop_waker();
        let mut cx = Context::from_waker(&w);
        let recv = ChunkRecvStream {
          chunks: pieces_chk.clone(),
          idx: 0,
        };
        let mut fs: h3::frame::FrameStream<ChunkRecvStream, Bytes> =
          h3::frame::FrameStream::new(h3::stream::BufRecvStream::new(recv));
        let mut got_hdrs: Option<Vec<h3::qpack::HeaderField>> = None;
        let mut got_body = Vec::new();
        loop {
          match fs.poll_next(&mut cx) {
            Poll::Ready(Ok(Some(h3::proto::frame::Frame::Headers(mut h)))) => {
              let dec = h3::qpack::decode_stateless(&mut h, 65_536)
                .map_err(|e| format!("h3 decode_stateless failed: {e:?}"))?;
              got_hdrs = Some(dec.fields);
            }
            Poll::Ready(Ok(Some(h3::proto::frame::Frame::Data(_)))) => loop {
              match fs.poll_data(&mut cx) {
                Poll::Ready(Ok(Some(mut d))) => {
                  while d.has_remaining() {
                    let s = d.chunk();
                    got_body.extend_from_slice(s);
                    let len = s.len();
                    d.advance(len);
                  }
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Ready(Err(e)) => return Err(format!("h3 poll_data failed: {e:?}")),
                Poll::Pending => continue,
              }
            },
            Poll::Ready(Ok(Some(_))) => {}
            Poll::Ready(Ok(None)) => break,
            Poll::Ready(Err(e)) => return Err(format!("h3 poll_next failed: {e:?}")),
            Poll::Pending => continue,
          }
        }
        let fields = got_hdrs.ok_or_else(|| String::from("h3 missing HEADERS frame"))?;
        verify_fields(
          &orc,
          fields.iter().map(|f| (f.name.as_ref(), f.value.as_ref())),
        )?;
        if got_body != exp_body {
          return Err(format!(
            "h3 body mismatch: got {} bytes, expected {}",
            got_body.len(),
            exp_body.len()
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cx = Context::from_waker(&waker);
        let recv = ChunkRecvStream {
          chunks: black_box(&pieces).clone(),
          idx: 0,
        };
        let mut fs: h3::frame::FrameStream<ChunkRecvStream, Bytes> =
          h3::frame::FrameStream::new(h3::stream::BufRecvStream::new(recv));
        let mut acc = 0u64;
        loop {
          match fs.poll_next(&mut cx) {
            Poll::Ready(Ok(Some(h3::proto::frame::Frame::Headers(mut h)))) => {
              let dec = h3::qpack::decode_stateless(&mut h, 65_536).expect("h3 decode_stateless");
              for f in &dec.fields {
                acc = acc.wrapping_add(
                  black_box(f.name.as_ref()).len() as u64
                    + black_box(f.value.as_ref()).len() as u64,
                );
              }
            }
            Poll::Ready(Ok(Some(h3::proto::frame::Frame::Data(_)))) => loop {
              match fs.poll_data(&mut cx) {
                Poll::Ready(Ok(Some(mut d))) => {
                  while d.has_remaining() {
                    let s = black_box(d.chunk());
                    if !s.is_empty() {
                      acc = acc.wrapping_add(s[0] as u64 + s.len() as u64);
                    }
                    let len = s.len();
                    d.advance(len);
                  }
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Ready(Err(e)) => panic!("h3 poll_data error: {e:?}"),
                Poll::Pending => continue,
              }
            },
            Poll::Ready(Ok(Some(_))) => {}
            Poll::Ready(Ok(None)) => break,
            Poll::Ready(Err(e)) => panic!("h3 poll_next error: {e:?}"),
            Poll::Pending => continue,
          }
        }
        acc
      }),
    });
  }

  out
}
