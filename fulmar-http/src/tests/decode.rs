//! Streaming response decompression tests (`gzip`, `deflate`, bombs, pass-throughs, and faults).

use crate::{
  ClientOptions, ConnectInfo, Error, ErrorKind, Limit, Limits, Origin, Phase, Request, Response,
  RetryClass, SendError, StatusCode, Timeouts, Version, client::Client, wire::Wire,
};
use agnostic_lite::tokio::TokioRuntime;
use fulmar_h1::{ClientOptions as H1ClientOptions, H1Connection};
use fulmar_net::{
  Change, ClientPool, Established, Home, Lease, NetStream, Protocol, SharedConnection,
};
use fulmar_proto::pool::Shared;
use http_sim::{End, Plan, Script, Side};
use proptest::prelude::*;
use std::{
  collections::VecDeque,
  future::Future,
  pin::Pin,
  sync::Mutex,
  task::{Context, Poll},
  time::Instant,
};

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = <TokioNet as agnostic_net::Net>::TcpStream;

#[derive(Clone)]
enum NoShared {}

impl Shared for NoShared {
  fn version(&self) -> Version {
    match *self {}
  }
  fn is_open(&self) -> bool {
    match *self {}
  }
  fn free_streams(&self) -> usize {
    match *self {}
  }
  fn queued(&self) -> usize {
    match *self {}
  }
}

impl SharedConnection for NoShared {
  fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
    match *self {}
  }
}

struct DecodeWire {
  ends: Mutex<VecDeque<End>>,
  h1_opts: H1ClientOptions,
}

impl DecodeWire {
  fn new(ends: impl IntoIterator<Item = End>, options: &ClientOptions) -> Self {
    Self {
      ends: Mutex::new(ends.into_iter().collect()),
      h1_opts: H1ClientOptions::new()
        .with_limits(*options.limits())
        .with_timeouts(*options.timeouts()),
    }
  }
}

impl Protocol for DecodeWire {
  type Exclusive = H1Connection<TokioNet, Home<Self>>;
  type Shared = NoShared;

  fn connect(
    &self,
    _to: &Origin,
    _at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let end = self.ends.lock().unwrap().pop_front();
    let opts = self.h1_opts.clone();
    Box::pin(async move {
      let end = end.ok_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed))?;
      let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
      Ok(Established::Exclusive(H1Connection::new(stream, &opts)))
    })
  }

  fn only_exclusive(&self, _to: &Origin) -> bool {
    true
  }
}

impl Wire for DecodeWire {
  type Runtime = TokioRuntime;

  async fn exchange(
    lease: Lease<Self>,
    request: Request,
    total: Option<Instant>,
  ) -> Result<Response, SendError> {
    match lease {
      Lease::Exclusive { connection, home } => connection.send_request(home, request, total).await,
      Lease::Shared { connection, .. } => match connection {},
    }
  }
}

fn make_client(ends: impl IntoIterator<Item = End>, options: ClientOptions) -> Client<DecodeWire> {
  let wire = DecodeWire::new(ends, &options);
  let split = options.validate_and_split().unwrap();
  let pool = ClientPool::new(wire, split.pool, &split.timeouts);
  Client::new(pool, split.config)
}

/// Standard IEEE CRC-32 for building RFC 1952 gzip test fixtures without external crates.
fn crc32(bytes: &[u8]) -> u32 {
  let mut crc = 0xffff_ffffu32;
  for &b in bytes {
    crc ^= u32::from(b);
    for _ in 0..8 {
      let mask = (crc & 1).wrapping_neg();
      crc = (crc >> 1) ^ (0xedb8_8320 & mask);
    }
  }
  !crc
}

/// Encodes one RFC 1952 gzip member and returns `(full_member, raw_deflate_payload_len)`.
fn gzip_member(data: &[u8]) -> (Vec<u8>, usize) {
  let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
  let payload_len = deflated.len();
  let mut out = Vec::with_capacity(10 + payload_len + 8);
  out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
  out.extend_from_slice(&deflated);
  out.extend_from_slice(&crc32(data).to_le_bytes());
  out.extend_from_slice(&(data.len() as u32).to_le_bytes());
  (out, payload_len)
}

/// Encodes a multi-member RFC 1952 gzip stream from slice parts.
fn gzip_members(parts: &[&[u8]]) -> Vec<u8> {
  let mut out = Vec::new();
  for part in parts {
    out.extend_from_slice(&gzip_member(part).0);
  }
  out
}

/// Encodes an RFC 1950 zlib stream (`Content-Encoding: deflate`).
fn zlib_encode(data: &[u8]) -> Vec<u8> {
  miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

fn coded_response(coding: &str, body: &[u8]) -> Vec<u8> {
  let mut raw = format!(
    "HTTP/1.1 200 OK\r\ncontent-encoding: {coding}\r\ncontent-length: {}\r\n\r\n",
    body.len()
  )
  .into_bytes();
  raw.extend_from_slice(body);
  raw
}

fn chunked_coded_response(
  coding: &str,
  chunks: &[&[u8]],
  trailer: Option<(&str, &str)>,
) -> Vec<u8> {
  let mut raw =
    format!("HTTP/1.1 200 OK\r\ncontent-encoding: {coding}\r\ntransfer-encoding: chunked\r\n\r\n")
      .into_bytes();
  for chunk in chunks {
    if chunk.is_empty() {
      continue;
    }
    raw.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
    raw.extend_from_slice(chunk);
    raw.extend_from_slice(b"\r\n");
  }
  raw.extend_from_slice(b"0\r\n");
  if let Some((name, val)) = trailer {
    raw.extend_from_slice(format!("{name}: {val}\r\n").as_bytes());
  }
  raw.extend_from_slice(b"\r\n");
  raw
}

#[derive(Clone, Copy, Debug)]
enum ReadMode {
  Collect,
  Data,
  Read(usize),
  Mixed(usize),
}

async fn read_body_with_mode(mut body: crate::Body, mode: ReadMode) -> Result<Vec<u8>, Error> {
  match mode {
    ReadMode::Collect => body.collect(1024 * 1024).await,
    ReadMode::Data => {
      let mut out = Vec::new();
      while let Some(chunk) = body.data().await {
        out.extend_from_slice(&chunk?);
      }
      Ok(out)
    }
    ReadMode::Read(buf_len) => {
      let mut out = Vec::new();
      let mut buf = vec![0u8; buf_len.max(1)];
      loop {
        let n = body.read(&mut buf).await?;
        if n == 0 {
          break;
        }
        out.extend_from_slice(&buf[..n]);
      }
      Ok(out)
    }
    ReadMode::Mixed(buf_len) => {
      let mut out = Vec::new();
      let mut buf = vec![0u8; buf_len.max(1)];
      let mut use_data = false;
      loop {
        if use_data {
          match body.data().await {
            Some(chunk) => out.extend_from_slice(&chunk?),
            None => break,
          }
        } else {
          let n = body.read(&mut buf).await?;
          if n == 0 {
            break;
          }
          out.extend_from_slice(&buf[..n]);
        }
        use_data = !use_data;
      }
      Ok(out)
    }
  }
}

#[test]
fn every_way_of_reading_decodes() {
  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .start_paused(true)
    .build()
    .unwrap();

  // Exhaustive byte-by-byte cut check for both multi-member gzip and zlib, across all read modes,
  // asserting the connection returns to idle behind every single decoded body.
  rt.block_on(async {
    let parts: [&[u8]; 3] = [
      b"member-one-",
      b"member-two-repeated-data-",
      b"member-three",
    ];
    let expected: Vec<u8> = parts.concat();
    let fixtures = [
      ("gzip", gzip_members(&parts)),
      ("deflate", zlib_encode(&expected)),
    ];

    for (coding, encoded) in fixtures {
      // Split the compressed payload into 1-byte chunks at every byte boundary, plus full.
      let chunks_1b: Vec<&[u8]> = encoded.chunks(1).collect();
      let chunked = chunked_coded_response(coding, &chunks_1b, Some(("x-tail", "ok")));
      let counted = coded_response(coding, &encoded);

      for (is_chunked, wire_answer) in [(false, counted), (true, chunked)] {
        for mode in [
          ReadMode::Collect,
          ReadMode::Data,
          ReadMode::Read(1),
          ReadMode::Read(7),
          ReadMode::Read(4096),
          ReadMode::Mixed(3),
        ] {
          let opts = ClientOptions::new().with_decompress(true);
          let (c, s) = http_sim::link(1, Plan::new().with_cuts());
          let follow_up = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec();
          let _srv = tokio::spawn(
            Script::new(s)
              .answer(wire_answer.clone())
              .answer(follow_up)
              .run(),
          );
          let client = make_client([c], opts);

          let resp = client
            .send_request(Request::get("http://h/d").unwrap())
            .await
            .unwrap();
          assert!(resp.fields().get("content-encoding").is_none());
          assert!(resp.fields().get("content-length").is_none());
          assert_eq!(resp.body().length(), crate::BodyLength::Unknown);

          let mut body = resp.into_body();
          let decoded = if is_chunked && matches!(mode, ReadMode::Data) {
            let mut out = Vec::new();
            while let Some(chunk) = body.data().await {
              out.extend_from_slice(&chunk.unwrap());
            }
            let trailers = body.trailers().expect("chunked trailers preserved");
            assert_eq!(trailers.get("x-tail"), Some(b"ok".as_slice()));
            out
          } else {
            read_body_with_mode(body, mode).await.unwrap()
          };
          assert_eq!(decoded, expected);

          // The connection MUST be idle in the pool behind the decoded body.
          let stats = client.stats();
          assert_eq!(
            stats.idle(),
            1,
            "connection did not return to idle after {coding} chunked={is_chunked} mode={mode:?}"
          );
          assert_eq!(stats.busy(), 0);

          // A follow-up request reuses that exact connection (only 1 connection was provided).
          let r2 = client
            .send_request(Request::get("http://h/next").unwrap())
            .await
            .unwrap();
          assert_eq!(r2.into_body().collect(64).await.unwrap(), b"ok");
        }
      }
    }
  });

  // Property test over arbitrary multi-member gzip / zlib payloads, seeds, and reading mixtures.
  let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
    cases: 64,
    ..ProptestConfig::default()
  });
  let strategy = (
    prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 1..=4),
    any::<bool>(),
    0u8..4,
    1usize..64,
    any::<u64>(),
  );
  runner
    .run(&strategy, |(parts, use_zlib, mode_id, read_size, seed)| {
      let expected: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
      let (coding, encoded) = if use_zlib {
        ("deflate", zlib_encode(&expected))
      } else {
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        ("gzip", gzip_members(&refs))
      };
      let mode = match mode_id {
        0 => ReadMode::Collect,
        1 => ReadMode::Data,
        2 => ReadMode::Read(read_size),
        _ => ReadMode::Mixed(read_size),
      };
      let answer = coded_response(coding, &encoded);
      let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\ny".to_vec();

      rt.block_on(async {
        let opts = ClientOptions::new().with_decompress(true);
        let (c, s) = http_sim::link(seed, Plan::new().with_cuts());
        let _srv = tokio::spawn(Script::new(s).answer(answer).answer(ok).run());
        let client = make_client([c], opts);

        let resp = client
          .send_request(Request::get("http://h/prop").unwrap())
          .await
          .unwrap();
        let got = read_body_with_mode(resp.into_body(), mode).await.unwrap();
        assert_eq!(got, expected);
        assert_eq!(client.stats().idle(), 1);
        assert_eq!(client.stats().busy(), 0);

        // Reuse check proves the connection truly returned cleanly.
        let r2 = client
          .send_request(Request::get("http://h/reuse").unwrap())
          .await
          .unwrap();
        assert_eq!(r2.into_body().collect(16).await.unwrap(), b"y");
      });
      Ok(())
    })
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn bombs() {
  // 1. `max_decoded_bytes`: n - 1 fails with `Refused(Decoded)`, n and n + 1 succeed.
  let n: u64 = 100_000;
  let plain_n = vec![b'a'; n as usize];
  let (gz_n, _) = gzip_member(&plain_n);
  let wire_n = coded_response("gzip", &gz_n);

  for (limit, should_pass) in [(n - 1, false), (n, true), (n + 1, true)] {
    let opts = ClientOptions::new().with_decompress(true).with_limits(
      Limits::client()
        .with_max_decoded_bytes(Some(limit))
        .with_max_expansion(None),
    );
    let (c, s) = http_sim::link(200, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(wire_n.clone()).run());
    let client = make_client([c], opts);

    let resp = client
      .send_request(Request::get("http://h/n").unwrap())
      .await
      .unwrap();
    let res = resp.into_body().collect(200_000).await;
    if should_pass {
      assert_eq!(res.unwrap().len(), n as usize);
      assert_eq!(client.stats().idle(), 1);
    } else {
      let err = res.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Refused(Limit::Decoded));
      assert!(std::error::Error::source(&err).is_some());
      assert_eq!(client.stats().busy(), 0);
    }
  }

  // 1b. A bomb whose unread wire body exceeds `max_drain_bytes` closes the connection immediately
  // upon hitting the limit, even before the caller drops the failed `Body`.
  {
    let mut big_payload = gz_n.clone();
    big_payload.resize(200_000, 0);
    let wire_big = coded_response("gzip", &big_payload);
    let opts = ClientOptions::new().with_decompress(true).with_limits(
      Limits::client()
        .with_max_decoded_bytes(Some(n - 1))
        .with_max_expansion(None),
    );
    let (c, s) = http_sim::link(205, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(wire_big).run());
    let client = make_client([c], opts);

    let resp = client
      .send_request(Request::get("http://h/big-bomb").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut scratch = [0u8; 4096];
    let err = loop {
      match body.read(&mut scratch).await {
        Ok(0) => panic!("expected Refused(Decoded) error"),
        Ok(_) => {}
        Err(err) => break err,
      }
    };
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Decoded));
    assert!(std::error::Error::source(&err).is_some());
    assert_eq!(client.stats().busy(), 0);
    assert_eq!(
      client.stats().idle(),
      0,
      "connection must close when decode bomb abandons unread wire bytes"
    );
    drop(body);
  }

  // 2. `max_expansion`: just met succeeds, just passed fails with `Refused(Decoded)`.
  // Use a two-member gzip stream whose first member contributes incompressible payload bytes
  // below the 64 KiB ratio floor, followed by a compressible member reaching 100,000 bytes.
  // Because member 1 finishes before member 2 begins, `payload_input` is already >= `payload1`
  // throughout member 2, so the instantaneous ratio never exceeds `ratio_met` mid-stream while
  // the final total exceeds `(ratio_met - 1) * total_payload`.
  {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut member1 = Vec::with_capacity(10_100);
    for _ in 0..10_100 {
      state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
      let mut z = state;
      z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
      z ^= z >> 31;
      member1.push((z & 0xff) as u8);
    }
    let member2 = vec![b'a'; 89_900];
    let total_out = member1.len() + member2.len();
    assert_eq!(total_out, 100_000);

    let (gz1, payload1) = gzip_member(&member1);
    let (gz2, payload2) = gzip_member(&member2);
    let total_payload = payload1 + payload2;
    let ratio_met = u32::try_from(total_out.div_ceil(total_payload)).unwrap();
    assert!(ratio_met >= 2, "two-member stream should exceed 2:1 ratio");
    assert!(
      usize::try_from(ratio_met).unwrap() * payload1 >= total_out,
      "first member payload must keep instantaneous ratio within ratio_met"
    );
    assert!(
      usize::try_from(ratio_met - 1).unwrap() * total_payload < total_out,
      "ratio_met - 1 must strictly reject the final decoded output"
    );

    let mut gz_ratio = Vec::with_capacity(gz1.len() + gz2.len());
    gz_ratio.extend_from_slice(&gz1);
    gz_ratio.extend_from_slice(&gz2);
    let wire_ratio = coded_response("gzip", &gz_ratio);

    for (ratio, should_pass) in [(ratio_met, true), (ratio_met - 1, false)] {
      let opts = ClientOptions::new().with_decompress(true).with_limits(
        Limits::client()
          .with_max_decoded_bytes(None)
          .with_max_expansion(Some(ratio)),
      );
      let (c, s) = http_sim::link(201, Plan::new());
      let _srv = tokio::spawn(Script::new(s).answer(wire_ratio.clone()).run());
      let client = make_client([c], opts);

      let resp = client
        .send_request(Request::get("http://h/ratio").unwrap())
        .await
        .unwrap();
      let res = resp.into_body().collect(200_000).await;
      if should_pass {
        assert_eq!(res.unwrap().len(), total_out);
        assert_eq!(client.stats().idle(), 1);
      } else {
        let err = res.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Decoded));
        assert!(std::error::Error::source(&err).is_some());
        assert_eq!(client.stats().busy(), 0);
      }
    }
  }

  // 3. `collect(limit)` counts decoded bytes, not compressed wire bytes.
  {
    let raw_20k = vec![0u8; 20_000];
    let (gz_20k, _) = gzip_member(&raw_20k);
    assert!(gz_20k.len() < 1000, "wire bytes far smaller than decoded");
    let wire_20k = coded_response("gzip", &gz_20k);

    let opts = ClientOptions::new()
      .with_decompress(true)
      .with_limits(Limits::client().with_max_expansion(None));
    let (c, s) = http_sim::link(202, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(wire_20k.clone()).run());
    let client = make_client([c], opts.clone());

    let resp = client
      .send_request(Request::get("http://h/collect").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(19_999).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Collect));

    let (c2, s2) = http_sim::link(203, Plan::new());
    let _srv2 = tokio::spawn(Script::new(s2).answer(wire_20k).run());
    let client2 = make_client([c2], opts);
    let resp2 = client2
      .send_request(Request::get("http://h/collect-ok").unwrap())
      .await
      .unwrap();
    assert_eq!(
      resp2.into_body().collect(20_000).await.unwrap().len(),
      20_000
    );
  }

  // 4. 20 MiB of zeros with both limits off: succeeds (proves `None` overrides 16 MiB default).
  {
    let twenty_mib = 20 * 1024 * 1024usize;
    let zeros = vec![0u8; twenty_mib];
    let (gz_20m, _) = gzip_member(&zeros);
    let wire_20m = coded_response("gzip", &gz_20m);

    let opts = ClientOptions::new().with_decompress(true).with_limits(
      Limits::client()
        .with_max_decoded_bytes(None)
        .with_max_expansion(None),
    );
    let (c, s) = http_sim::link(204, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(wire_20m).run());
    let client = make_client([c], opts);

    let resp = client
      .send_request(Request::get("http://h/20m").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut total = 0usize;
    let mut scratch = vec![0u8; 64 * 1024];
    loop {
      let read = body.read(&mut scratch).await.unwrap();
      if read == 0 {
        break;
      }
      assert!(scratch[..read].iter().all(|&b| b == 0));
      total += read;
    }
    assert_eq!(total, twenty_mib);
    assert_eq!(client.stats().idle(), 1);
  }
}

#[tokio::test(start_paused = true)]
async fn what_is_not_decoded() {
  let (gz_hello, _) = gzip_member(b"hello");
  let opts = ClientOptions::new().with_decompress(true);

  // 1. HEAD with content-encoding: gzip and content-length: 50.
  {
    let (c, s) = http_sim::link(210, Plan::new());
    let _srv = tokio::spawn(
      Script::new(s)
        .answer(b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 50\r\n\r\n".to_vec())
        .run(),
    );
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::new(crate::Method::HEAD, "http://h/").unwrap())
      .await
      .unwrap();
    assert_eq!(
      resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    assert_eq!(resp.fields().get("content-length"), Some(b"50".as_slice()));
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
  }

  // 2. 204 No Content and 304 Not Modified.
  for status in [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
    let (c, s) = http_sim::link(211, Plan::new());
    let ans = format!("HTTP/1.1 {status}\r\ncontent-encoding: gzip\r\n\r\n").into_bytes();
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), status);
    assert_eq!(
      resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
  }

  // 3. 206 Partial Content: preserves encoded bytes and headers.
  {
    let raw_partial = &gz_hello[..12];
    let mut ans = format!(
      "HTTP/1.1 206 Partial Content\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
      raw_partial.len()
    )
    .into_bytes();
    ans.extend_from_slice(raw_partial);
    let (c, s) = http_sim::link(212, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
      resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    assert_eq!(resp.into_body().collect(64).await.unwrap(), raw_partial);
  }

  // 4. Unknown coding (`br`), two codings (`gzip, deflate`), malformed field (`bad/token`).
  for header_val in ["br", "gzip, deflate", "bad/token"] {
    let raw = b"raw-opaque-bytes";
    let ans = coded_response(header_val, raw);
    let (c, s) = http_sim::link(213, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    assert_eq!(
      resp.fields().get("content-encoding"),
      Some(header_val.as_bytes())
    );
    assert_eq!(resp.into_body().collect(64).await.unwrap(), raw);
  }

  // 5. Caller's own `accept-encoding`: body stays encoded with headers intact.
  {
    let ans = coded_response("gzip", &gz_hello);
    let (c, s) = http_sim::link(214, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(
        Request::get("http://h/")
          .unwrap()
          .with_field("accept-encoding", "gzip")
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(
      resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    assert_eq!(resp.into_body().collect(128).await.unwrap(), gz_hello);
  }

  // 6. Empty body with `content-encoding: gzip` (both Content-Length: 0 and chunked 0):
  // returns empty body with no error, and parks the connection.
  for ans in [
    b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 0\r\n\r\n".to_vec(),
    b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
      .to_vec(),
  ] {
    let (c, s) = http_sim::link(215, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    assert!(resp.fields().get("content-encoding").is_none());
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
    assert_eq!(client.stats().idle(), 1);
  }
}

#[tokio::test(start_paused = true)]
async fn broken_bodies() {
  let opts = ClientOptions::new().with_decompress(true);

  // 1. Wrong gzip checksum -> `Decode`.
  {
    let (mut gz, _) = gzip_member(b"checksum-test");
    let crc_pos = gz.len() - 6;
    gz[crc_pos] ^= 0xff;
    let ans = coded_response("gzip", &gz);
    let (c, s) = http_sim::link(220, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Decode);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert!(std::error::Error::source(&err).is_some());
    assert_eq!(client.stats().busy(), 0);

    // When unread wire bytes exceed `max_drain_bytes`, dropping the inner body on decode error
    // closes the connection immediately even while the caller still holds the failed `Body`.
    let mut big_bad = gz;
    big_bad.resize(200_000, 0);
    let big_ans = coded_response("gzip", &big_bad);
    let (c2, s2) = http_sim::link(225, Plan::new());
    let _srv2 = tokio::spawn(Script::new(s2).answer(big_ans).run());
    let client2 = make_client([c2], opts.clone());
    let resp2 = client2
      .send_request(Request::get("http://h/bad-big").unwrap())
      .await
      .unwrap();
    let mut body2 = resp2.into_body();
    let mut scratch = [0u8; 4096];
    let err2 = loop {
      match body2.read(&mut scratch).await {
        Ok(0) => panic!("expected Decode error"),
        Ok(_) => {}
        Err(err) => break err,
      }
    };
    assert_eq!(err2.kind(), ErrorKind::Decode);
    assert!(std::error::Error::source(&err2).is_some());
    assert_eq!(client2.stats().busy(), 0);
    assert_eq!(client2.stats().idle(), 0);
    drop(body2);
  }

  // 2. Wrong zlib Adler-32 checksum -> `Decode`.
  {
    let mut zl = zlib_encode(b"adler-test");
    let last = zl.len() - 1;
    zl[last] ^= 0xff;
    let ans = coded_response("deflate", &zl);
    let (c, s) = http_sim::link(221, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Decode);
    assert!(std::error::Error::source(&err).is_some());
  }

  // 3. Trailing bytes behind the end of a zlib stream (both same chunk and second chunk) -> `Decode`.
  {
    let zl = zlib_encode(b"trailing");
    let mut with_tail = zl.clone();
    with_tail.extend_from_slice(b"junk");
    for ans in [
      coded_response("deflate", &with_tail),
      chunked_coded_response("deflate", &[&zl, b"junk"], None),
    ] {
      let (c, s) = http_sim::link(222, Plan::new());
      let _srv = tokio::spawn(Script::new(s).answer(ans).run());
      let client = make_client([c], opts.clone());
      let resp = client
        .send_request(Request::get("http://h/").unwrap())
        .await
        .unwrap();
      let err = resp.into_body().collect(1024).await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Decode);
      assert!(std::error::Error::source(&err).is_some());
    }
  }

  // 4. Stream that ends early inside valid framing -> `Decode`.
  {
    let (gz, _) = gzip_member(b"truncated-stream-data");
    let truncated = &gz[..gz.len() - 4];
    let ans = coded_response("gzip", truncated);
    let (c, s) = http_sim::link(223, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(ans).run());
    let client = make_client([c], opts.clone());
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Decode);
    assert!(std::error::Error::source(&err).is_some());
  }

  // 5. Connection that ends early mid-body -> `Closed`, NOT `Decode`.
  {
    let (gz, _) = gzip_member(b"connection-cut-early-payload");
    let full = coded_response("gzip", &gz);
    let cut_at = (full.len() - 5) as u64;
    let (c, s) = http_sim::link(224, Plan::new().with_close(Side::Right, cut_at));
    let _srv = tokio::spawn(Script::new(s).answer(full).run());
    let client = make_client([c], opts);
    let resp = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Closed);
  }
}

#[tokio::test(start_paused = true)]
async fn buffered_decode_honors_total_deadline() {
  use std::time::Duration;

  // Compress a payload larger than one chunk so bytes remain buffered inside the decoder after
  // reading the first byte or chunk.
  let plain = vec![b'z'; 96 * 1024];
  let (gz, _) = gzip_member(&plain);
  let wire = coded_response("gzip", &gz);

  let opts = ClientOptions::new()
    .with_decompress(true)
    .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(5))));

  // 1. `read()` after advancing past `total` must fail with `Timeout(Total)` (`Unknown`).
  {
    let (c, s) = http_sim::link(230, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(wire.clone()).run());
    let client = make_client([c], opts.clone());

    let resp = client
      .send_request(Request::get("http://h/total-read").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut one = [0u8; 1];
    assert_eq!(body.read(&mut one).await.unwrap(), 1);
    assert_eq!(one[0], b'z');

    tokio::time::advance(Duration::from_secs(6)).await;

    let mut more = [0u8; 1024];
    let err = body.read(&mut more).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
  }

  // 2. `data()` after advancing past `total` must also fail with `Timeout(Total)` (`Unknown`).
  {
    let (c, s) = http_sim::link(231, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(wire).run());
    let client = make_client([c], opts);

    let resp = client
      .send_request(Request::get("http://h/total-data").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let first = body.data().await.unwrap().unwrap();
    assert!(!first.is_empty());
    assert!(first.len() < plain.len());

    tokio::time::advance(Duration::from_secs(6)).await;

    let err = body.data().await.unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
  }
}

#[tokio::test(start_paused = true)]
async fn resubmitted_returned_request_still_decodes() {
  let plain = b"hello-resubmitted-gzip-body";
  let (gz, _) = gzip_member(plain);
  let wire = coded_response("gzip", &gz);

  let opts = ClientOptions::new().with_decompress(true);

  // First call fails on dial (no connection queued), returning the request inside `SendError`.
  let failing_client = make_client([], opts.clone());
  let send_err = failing_client
    .send_request(Request::get("http://h/retry-gzip").unwrap())
    .await
    .unwrap_err();
  assert_eq!(send_err.error().kind(), ErrorKind::Connect);
  let returned = send_err.into_parts().1.expect("request returned");
  assert!(
    returned.head().fields().get("accept-encoding").is_none(),
    "auto-inserted accept-encoding must be stripped from returned request"
  );

  // Resubmitting the returned request against a gzip server must still decode automatically.
  let (c, s) = http_sim::link(232, Plan::new());
  let _srv = tokio::spawn(Script::new(s).answer(wire).run());
  let working_client = make_client([c], opts);
  let resp = working_client.send_request(*returned).await.unwrap();
  assert!(resp.fields().get("content-encoding").is_none());
  assert_eq!(resp.into_body().collect(1024).await.unwrap(), plain);
}

#[tokio::test(start_paused = true)]
async fn resubmitted_returned_request_keeps_defaults_and_ua_without_duplicating() {
  use fulmar_proto::Fields;
  use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};

  let plain = b"hello-resubmitted-with-defaults";
  let (gz, _) = gzip_member(plain);
  let wire = coded_response("gzip", &gz);

  let mut defaults = Fields::new();
  defaults.append("x-secret", "top-secret").unwrap();
  defaults.mark_sensitive("x-secret").unwrap();

  let opts = ClientOptions::new()
    .with_default_fields(defaults)
    .with_user_agent("my-agent/1.0")
    .unwrap()
    .with_decompress(true);

  // First call fails on dial, returning the prepared request inside `SendError`.
  let failing_client = make_client([], opts.clone());
  let send_err = failing_client
    .send_request(Request::get("http://h/retry-defaults").unwrap())
    .await
    .unwrap_err();
  assert_eq!(send_err.error().kind(), ErrorKind::Connect);
  let returned = send_err.into_parts().1.expect("request returned");

  let secret_field = returned
    .head()
    .fields()
    .iter()
    .find(|f| f.name().eq_ignore_ascii_case("x-secret"))
    .expect("default field must remain on returned request");
  assert_eq!(secret_field.value(), b"top-secret");
  assert!(
    secret_field.is_sensitive(),
    "sensitive mark on default field must survive into returned request"
  );
  assert_eq!(
    returned.head().fields().get("user-agent"),
    Some(b"my-agent/1.0".as_slice())
  );
  assert!(
    returned.head().fields().get("accept-encoding").is_none(),
    "auto-inserted accept-encoding must be stripped from returned request"
  );

  // Resubmit the returned request and capture the exact wire request head.
  let (c, mut s) = http_sim::link(233, Plan::new());
  let srv = tokio::spawn(async move {
    let mut head = Vec::new();
    let mut buf = [0u8; 512];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
      let n = s.read(&mut buf).await.unwrap();
      assert!(n > 0, "unexpected EOF before request head");
      head.extend_from_slice(&buf[..n]);
    }
    s.write_all(&wire).await.unwrap();
    s.flush().await.unwrap();
    String::from_utf8(head).unwrap()
  });

  let working_client = make_client([c], opts);
  let resp = working_client.send_request(*returned).await.unwrap();
  assert!(resp.fields().get("content-encoding").is_none());
  assert_eq!(resp.into_body().collect(1024).await.unwrap(), plain);

  let raw_req = srv.await.unwrap().to_ascii_lowercase();
  assert_eq!(
    raw_req.matches("x-secret:").count(),
    1,
    "x-secret must not duplicate on resubmit: {raw_req:?}"
  );
  assert_eq!(
    raw_req.matches("user-agent:").count(),
    1,
    "user-agent must not duplicate on resubmit: {raw_req:?}"
  );
  assert_eq!(
    raw_req.matches("accept-encoding:").count(),
    1,
    "accept-encoding must be sent once on resubmit: {raw_req:?}"
  );
}
