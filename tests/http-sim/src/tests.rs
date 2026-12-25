use crate::{Caller, Ending, Plan, Script, Side, link};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::{
  future::poll_fn,
  io,
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::Duration,
};
use tokio::time::Instant;

fn counting_waker() -> (Waker, Arc<AtomicUsize>) {
  struct Counter(Arc<AtomicUsize>);
  impl Wake for Counter {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  let count = Arc::new(AtomicUsize::new(0));
  (Waker::from(Arc::new(Counter(Arc::clone(&count)))), count)
}

#[tokio::test(start_paused = true)]
async fn with_cuts_splits_and_yields_pending_with_wake() {
  let (mut left, mut right) = link(42, Plan::new().with_cuts());
  let trace_left = left.trace();
  let payload: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();

  let (waker, wakes) = counting_waker();
  let mut cx = Context::from_waker(&waker);
  let mut sent = 0usize;
  let mut pending_writes = 0usize;
  while sent < payload.len() {
    match Pin::new(&mut left).poll_write(&mut cx, &payload[sent..]) {
      Poll::Pending => {
        pending_writes += 1;
        assert!(wakes.load(Ordering::SeqCst) > 0);
      }
      Poll::Ready(Ok(n)) => {
        assert!(n >= 1);
        sent += n;
      }
      Poll::Ready(Err(err)) => panic!("unexpected write error: {err}"),
    }
  }
  assert!(pending_writes > 0);
  assert!(trace_left.writes().len() > 1);
  assert_eq!(trace_left.sent(), payload);

  let mut got = Vec::new();
  let mut buf = [0u8; 64];
  let mut pending_reads = 0usize;
  while got.len() < payload.len() {
    let before = wakes.load(Ordering::SeqCst);
    match Pin::new(&mut right).poll_read(&mut cx, &mut buf) {
      Poll::Pending => {
        pending_reads += 1;
        assert!(wakes.load(Ordering::SeqCst) > before);
      }
      Poll::Ready(Ok(n)) => {
        assert!(n >= 1);
        got.extend_from_slice(&buf[..n]);
      }
      Poll::Ready(Err(err)) => panic!("unexpected read error: {err}"),
    }
  }
  assert!(pending_reads > 0);
  assert_eq!(got, payload);
}

#[tokio::test(start_paused = true)]
async fn with_delays_preserves_order_and_timing() {
  let (mut left, mut right) = link(
    7,
    Plan::new().with_delays(Duration::from_millis(20)..Duration::from_millis(80)),
  );
  let t0 = Instant::now();
  left.write_all(b"first").await.unwrap();
  left.write_all(b"second").await.unwrap();
  left.write_all(b"third").await.unwrap();
  left.close().await.unwrap();

  let mut out = Vec::new();
  let mut buf = [0u8; 32];
  let mut first_arrival = None;
  loop {
    let n = right.read(&mut buf).await.unwrap();
    if n == 0 {
      break;
    }
    if first_arrival.is_none() {
      first_arrival = Some(Instant::now() - t0);
    }
    out.extend_from_slice(&buf[..n]);
  }
  let elapsed = first_arrival.unwrap();
  assert!(elapsed >= Duration::from_millis(20));
  assert!(elapsed <= Duration::from_millis(80));
  assert_eq!(out, b"firstsecondthird");
}

#[tokio::test(start_paused = true)]
async fn with_buffer_applies_backpressure() {
  let (mut left, mut right) = link(1, Plan::new().with_buffer(16));
  let (waker, wakes) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  let data = [b'a'; 32];
  let Poll::Ready(Ok(16)) = Pin::new(&mut left).poll_write(&mut cx, &data) else {
    panic!("expected initial 16 bytes written");
  };
  assert!(
    Pin::new(&mut left)
      .poll_write(&mut cx, &data[16..])
      .is_pending()
  );

  let mut buf = [0u8; 8];
  assert_eq!(right.read(&mut buf).await.unwrap(), 8);
  assert!(wakes.load(Ordering::SeqCst) > 0);

  let Poll::Ready(Ok(8)) = Pin::new(&mut left).poll_write(&mut cx, &data[16..]) else {
    panic!("expected 8 more bytes after reader drained 8");
  };
}

#[tokio::test(start_paused = true)]
async fn with_stall_blocks_at_exact_byte_for_duration() {
  let (mut left, mut right) = link(
    3,
    Plan::new().with_stall(Side::Left, 10, Duration::from_millis(500)),
  );
  let t0 = Instant::now();
  let first = left.write(b"0123456789abcdef").await.unwrap();
  assert_eq!(first, 10);
  assert_eq!(Instant::now() - t0, Duration::ZERO);

  let second = left.write(b"abcdef").await.unwrap();
  assert_eq!(second, 6);
  assert_eq!(Instant::now() - t0, Duration::from_millis(500));

  let mut got = [0u8; 16];
  right.read_exact(&mut got).await.unwrap();
  assert_eq!(&got, b"0123456789abcdef");
}

#[tokio::test(start_paused = true)]
async fn with_half_close_delivers_prefix_then_eof_while_peer_writes() {
  let (mut left, mut right) = link(5, Plan::new().with_half_close(Side::Left, 5));
  assert_eq!(left.write(b"hello world").await.unwrap(), 5);
  let err = left.write(b" world").await.unwrap_err();
  assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

  let mut got = Vec::new();
  right.read_to_end(&mut got).await.unwrap();
  assert_eq!(got, b"hello");

  // Right can still write back to Left after Left half-closed.
  right.write_all(b"reply").await.unwrap();
  right.close().await.unwrap();
  let mut back = Vec::new();
  left.read_to_end(&mut back).await.unwrap();
  assert_eq!(back, b"reply");
}

#[tokio::test(start_paused = true)]
async fn with_close_travels_behind_delayed_bytes() {
  let (mut left, mut right) = link(
    9,
    Plan::new()
      .with_delays(Duration::from_millis(50)..Duration::from_millis(50))
      .with_close(Side::Right, 12),
  );
  // Right writes 12 bytes, triggering clean close behind them (delivering at t = 50 ms).
  assert_eq!(right.write(b"413 TOO BIG!extra").await.unwrap(), 12);
  assert_eq!(
    right.write(b"more").await.unwrap_err().kind(),
    io::ErrorKind::BrokenPipe
  );

  // At t = 0 (< 50 ms), the close has not reached Left yet: writes are accepted and discarded.
  assert_eq!(left.write(b"discarded").await.unwrap(), 9);

  // Advance to t = 50 ms: the answer and close have reached Left.
  tokio::time::sleep(Duration::from_millis(50)).await;
  let err = left.write(b"after close").await.unwrap_err();
  assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

  // Left still reads the whole 12-byte answer, followed by clean EOF.
  let mut ans = Vec::new();
  left.read_to_end(&mut ans).await.unwrap();
  assert_eq!(ans, b"413 TOO BIG!");
}

#[tokio::test(start_paused = true)]
async fn with_reset_drops_unread_bytes_and_resets_both_ends() {
  let (mut left, mut right) = link(11, Plan::new().with_reset(Side::Left, 4));
  assert_eq!(left.write(b"abcdefgh").await.unwrap(), 4);

  assert_eq!(
    left.write(b"efgh").await.unwrap_err().kind(),
    io::ErrorKind::ConnectionReset
  );
  assert_eq!(
    left.flush().await.unwrap_err().kind(),
    io::ErrorKind::ConnectionReset
  );
  assert_eq!(
    left.close().await.unwrap_err().kind(),
    io::ErrorKind::ConnectionReset
  );
  let mut buf = [0u8; 8];
  assert_eq!(
    right.read(&mut buf).await.unwrap_err().kind(),
    io::ErrorKind::ConnectionReset
  );
  assert_eq!(
    right.write(b"x").await.unwrap_err().kind(),
    io::ErrorKind::ConnectionReset
  );
}

#[tokio::test(start_paused = true)]
async fn drop_closes_cleanly_or_resets_with_unread_bytes() {
  // No unread bytes for Left -> clean close behind Left's written bytes.
  let (mut left, mut right) = link(13, Plan::new());
  left.write_all(b"clean tail").await.unwrap();
  drop(left);
  let mut got = Vec::new();
  right.read_to_end(&mut got).await.unwrap();
  assert_eq!(got, b"clean tail");

  // Unread bytes for Left -> reset on drop, as TCP does.
  let (mut left, mut right) = link(14, Plan::new());
  left.write_all(b"req").await.unwrap();
  right.write_all(b"unread for left").await.unwrap();
  drop(left);
  let mut buf = [0u8; 16];
  assert_eq!(
    right.read(&mut buf).await.unwrap_err().kind(),
    io::ErrorKind::ConnectionReset
  );
}

#[tokio::test(start_paused = true)]
async fn poll_flush_always_ready_and_write_after_poll_close_is_broken_pipe() {
  let (mut left, mut right) = link(15, Plan::new());
  poll_fn(|cx| Pin::new(&mut left).poll_flush(cx))
    .await
    .unwrap();
  left.write_all(b"hi").await.unwrap();
  poll_fn(|cx| Pin::new(&mut left).poll_close(cx))
    .await
    .unwrap();
  assert_eq!(
    left.write(b"more").await.unwrap_err().kind(),
    io::ErrorKind::BrokenPipe
  );
  let mut got = Vec::new();
  right.read_to_end(&mut got).await.unwrap();
  assert_eq!(got, b"hi");
}

#[tokio::test(start_paused = true)]
async fn trace_tracks_sent_writes_and_read_into_live() {
  let (mut left, mut right) = link(17, Plan::new());
  let left_trace = left.trace();
  let right_trace = right.trace();

  left.write_all(b"abc").await.unwrap();
  left.write_all(b"defgh").await.unwrap();
  assert_eq!(left_trace.sent(), b"abcdefgh");
  assert_eq!(left_trace.writes(), vec![3, 5]);

  let mut buf = [0u8; 16];
  let expected_ptr = buf.as_ptr() as usize;
  let n = right.read(&mut buf).await.unwrap();
  assert_eq!(n, 8);
  assert_eq!(right_trace.read_into(), vec![(expected_ptr, 8)]);
}

#[tokio::test(start_paused = true)]
async fn script_handles_counted_chunked_interims_early_answers_and_close() {
  let (mut client, server) = link(19, Plan::new().with_buffer(64));
  let script = Script::new(server)
    .interim_after(10, b"HTTP/1.1 100 Continue\r\n\r\n")
    .answer(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    .answer_after(
      32,
      b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig",
    )
    .then_close();

  let server_task = tokio::spawn(script.run());

  // Exchange 1: chunked request with trailer.
  let req1 = b"POST /1 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n";
  client.write_all(req1).await.unwrap();
  let expected1 = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  let mut resp1 = vec![0u8; expected1.len()];
  client.read_exact(&mut resp1).await.unwrap();
  assert_eq!(resp1.as_slice(), expected1);

  // Exchange 2: early 413 answer after 32 bytes, followed by server close.
  let req2 = b"POST /2 HTTP/1.1\r\nHost: h\r\nContent-Length: 200\r\n\r\n";
  client.write_all(req2).await.unwrap();
  let mut resp2 = Vec::new();
  client.read_to_end(&mut resp2).await.unwrap();
  assert_eq!(
    resp2,
    b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig"
  );

  let seen = server_task.await.unwrap();
  assert_eq!(seen[0], req1);
}

#[tokio::test(start_paused = true)]
async fn caller_decodes_counted_chunked_trailers_head_and_endings() {
  let (client, mut server) = link(23, Plan::new().with_cuts());
  let mut caller = Caller::new(client);

  let server_task = tokio::spawn(async move {
    let mut buf = [0u8; 256];
    let _ = server.read(&mut buf).await.unwrap();
    server
      .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
      .await
      .unwrap();
    server
      .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
      .await
      .unwrap();
    server
      .write_all(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-End: yes\r\n\r\n",
      )
      .await
      .unwrap();
    server
      .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
      .await
      .unwrap();
    server.close().await.unwrap();
  });

  caller
    .send(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let a100 = caller.answer(false).await.unwrap();
  assert_eq!(a100.status(), 100);
  assert!(a100.body().is_empty());

  let a1 = caller.answer(false).await.unwrap();
  assert_eq!(a1.status(), 200);
  assert_eq!(a1.body(), b"hello");

  let a2 = caller.answer(false).await.unwrap();
  assert_eq!(a2.status(), 200);
  assert_eq!(a2.body(), b"abcde");
  assert_eq!(a2.trailers(), b"X-End: yes\r\n");

  let a3 = caller.answer(true).await.unwrap();
  assert_eq!(a3.status(), 200);
  assert!(a3.body().is_empty());

  assert!(caller.answer(false).await.is_none());
  assert_eq!(caller.end().await, Ending::Fin);
  server_task.await.unwrap();

  // Reset case.
  let (client, server) = link(29, Plan::new().with_reset(Side::Right, 10));
  let mut caller = Caller::new(client);
  let mut srv = server;
  let srv_task = tokio::spawn(async move {
    let _ = srv
      .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\npart")
      .await;
  });
  assert!(caller.answer(false).await.is_none());
  assert_eq!(caller.end().await, Ending::Reset);
  srv_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn with_stop_and_eof_pauses_writes_and_delivers_read_eof() {
  let (mut left, mut right) = link(21, Plan::new().with_stop_and_eof(Side::Left, 6));
  right.write_all(b"reply").await.unwrap();

  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);
  let Poll::Ready(Ok(6)) = Pin::new(&mut left).poll_write(&mut cx, b"0123456789") else {
    panic!("expected exact 6-byte write");
  };
  assert!(
    Pin::new(&mut left)
      .poll_write(&mut cx, b"6789")
      .is_pending()
  );

  // Left reads the buffered reply followed by clean EOF.
  let mut back = Vec::new();
  left.read_to_end(&mut back).await.unwrap();
  assert_eq!(back, b"reply");

  // Right reads all 6 accepted bytes followed by clean EOF.
  let mut got = Vec::new();
  right.read_to_end(&mut got).await.unwrap();
  assert_eq!(got, b"012345");
}

#[tokio::test(start_paused = true)]
async fn with_write_error_fails_writes_while_reads_continue() {
  let (mut left, mut right) = link(22, Plan::new().with_write_error(Side::Left, 4));
  assert_eq!(left.write(b"abcdefgh").await.unwrap(), 4);
  assert_eq!(
    left.write(b"efgh").await.unwrap_err().kind(),
    io::ErrorKind::BrokenPipe
  );

  right.write_all(b"413").await.unwrap();
  right.close().await.unwrap();
  let mut ans = Vec::new();
  left.read_to_end(&mut ans).await.unwrap();
  assert_eq!(ans, b"413");

  let mut got = [0u8; 4];
  right.read_exact(&mut got).await.unwrap();
  assert_eq!(&got, b"abcd");
}

#[cfg(feature = "h2")]
#[tokio::test(start_paused = true)]
async fn h2_peers_exchange_out_of_order_and_trailers() {
  use crate::h2::{H2Client, H2Server, PeerEvent, ScriptControl};
  use h2_proto::{H2Error, StreamId};

  let (c_end, s_end) = link(
    11,
    Plan::new()
      .with_cuts()
      .with_delays(Duration::from_millis(1)..Duration::from_millis(5)),
  );

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    let mut held: Vec<StreamId> = Vec::new();
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          held.push(sid);
          if held.len() == 2 {
            let second = held.pop().unwrap();
            let first = held.pop().unwrap();
            let b2 = peer.stream(second).unwrap().data.clone();
            peer
              .send_response(
                second,
                200,
                &[("x-order", "second")],
                b2,
                Some(vec![("x-tr".into(), "s2".into())]),
              )
              .unwrap();
            let b1 = peer.stream(first).unwrap().data.clone();
            peer
              .send_response(first, 200, &[("x-order", "first")], b1, None)
              .unwrap();
            return ScriptControl::FlushAndClose;
          }
        }
        ScriptControl::Continue
      })
      .await;
    server.into_report()
  });

  let mut client = H2Client::new(c_end);
  let s1 = client
    .send_request(
      "POST",
      "http",
      "sim.test",
      "/one",
      &[],
      b"alpha".to_vec(),
      None,
    )
    .unwrap();
  let s2 = client
    .send_request(
      "POST",
      "http",
      "sim.test",
      "/two",
      &[],
      b"beta".to_vec(),
      Some(vec![("x-req-tr".into(), "r2".into())]),
    )
    .unwrap();

  let mut order = Vec::new();
  client
    .run_script(|peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        order.push(sid);
        if order.len() == 2 {
          let _ = peer.send_goaway(H2Error::NoError, &[]);
          return ScriptControl::FlushAndClose;
        }
      }
      ScriptControl::Continue
    })
    .await;

  let c_rep = client.into_report();
  let s_rep = server_task.await.unwrap();
  assert_eq!(order, vec![s2, s1]);
  assert_eq!(c_rep.streams[&s1].data, b"alpha");
  assert_eq!(c_rep.streams[&s2].data, b"beta");
  assert_eq!(c_rep.streams[&s2].trailer("x-tr"), Some(b"s2".as_slice()));
  assert_eq!(
    s_rep.streams[&s2].trailer("x-req-tr"),
    Some(b"r2".as_slice())
  );
  assert_eq!(s_rep.open_streams, 0);
}
