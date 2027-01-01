use super::*;
use crate::testing::{MockDuplex, MockTcp, ReadStep, WriteStep, counting_waker};
use fulmar_proto::buf::Window;
use proptest::{collection::vec, prelude::*};

fn test_info() -> ConnectInfo {
  ConnectInfo::new(None)
}

#[derive(Clone, Debug)]
enum InputOp {
  Fill { room: usize, consume: usize },
  Read { buf_len: usize },
  Settle,
  EmptyRead,
}

fn input_op_strategy() -> impl Strategy<Value = InputOp> {
  let len_strat = prop_oneof![
    4 => 1..=64usize,
    3 => 65..=4_096usize,
    2 => 4_097..=20_000usize,
    1 => 20_001..=70_000usize,
  ];
  prop_oneof![
    5 => (len_strat.clone(), 0..=70_000usize).prop_map(|(room, consume)| InputOp::Fill { room, consume }),
    5 => len_strat.prop_map(|buf_len| InputOp::Read { buf_len }),
    2 => Just(InputOp::Settle),
    1 => Just(InputOp::EmptyRead),
  ]
}

fn run_input_sequence(mut stream: NetStream<MockTcp>, payload: &[u8], ops: &[InputOp]) {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);
  let mut got = Vec::with_capacity(payload.len());

  for op in ops {
    assert_eq!(stream.reads_directly(), stream.filled().is_empty());
    match *op {
      InputOp::Fill { room, consume } => {
        if stream.filled().len() < Window::LARGEST {
          match stream.poll_fill(&mut cx, room) {
            Poll::Pending => {}
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(err)) => {
              // Only possible if window reached LARGEST.
              assert_eq!(err.kind(), ErrorKind::Internal);
            }
          }
        }
        let take = consume.min(stream.filled().len());
        got.extend_from_slice(&stream.filled()[..take]);
        stream.consume(take);
      }
      InputOp::Read { buf_len } => {
        let mut buf = vec![0u8; buf_len];
        if let Poll::Ready(Ok(n)) = stream.poll_read(&mut cx, &mut buf) {
          got.extend_from_slice(&buf[..n]);
        }
      }
      InputOp::Settle => stream.settle(),
      InputOp::EmptyRead => {
        let res = stream.poll_read(&mut cx, &mut []);
        assert!(matches!(res, Poll::Ready(Ok(0))));
      }
    }
  }

  // Drain whatever remains (from window and stream) until clean EOF.
  loop {
    let mut buf = [0u8; 4096];
    match stream.poll_read(&mut cx, &mut buf) {
      Poll::Pending => {}
      Poll::Ready(Ok(0)) => break,
      Poll::Ready(Ok(n)) => got.extend_from_slice(&buf[..n]),
      Poll::Ready(Err(err)) => panic!("unexpected error while draining: {err:?}"),
    }
  }
  assert_eq!(stream.input_end(), Some(InputEnd::Clean));
  assert_eq!(got, payload);
  stream.settle();
  assert_eq!(stream.window_capacity(), 0);
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(64))]

  #[test]
  fn input_is_the_same_however_it_comes(
    payload_len in prop_oneof![3 => 0..=4_096usize, 1 => 65_000..=72_000usize],
    cuts in vec((1..=64usize, any::<bool>()), 0..128),
    ops in vec(input_op_strategy(), 1..80),
  ) {
    let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    let build_steps = |state: &mut crate::testing::MockState| {
      state.incoming.extend(&payload);
      let mut remaining = payload.len();
      for &(cut, inject_pending) in &cuts {
        if inject_pending {
          state.read_steps.push_back(ReadStep::Pending);
        }
        if remaining > 0 {
          let take = cut.min(remaining);
          state.read_steps.push_back(ReadStep::Data(take));
          remaining -= take;
        }
      }
      // Deliver remaining bytes in small cuts (1 byte at a time for smaller payloads, or 1-byte
      // prefix + chunked remainder for large payloads) with Pending interleaved.
      let single_byte_tail = remaining.min(256);
      for _ in 0..single_byte_tail {
        state.read_steps.push_back(ReadStep::Pending);
        state.read_steps.push_back(ReadStep::Data(1));
      }
      remaining -= single_byte_tail;
      while remaining > 0 {
        let step = remaining.min(1024);
        state.read_steps.push_back(ReadStep::Pending);
        state.read_steps.push_back(ReadStep::Data(step));
        remaining -= step;
      }
      // The end is no step of its own. One read spends a step, also when it has room for only a part
      // of it. Behind the last step the mock gives what is left, and only then the end.
      state.read_steps.push_back(ReadStep::Pending);
    };

    // Plain TCP stream.
    let (tcp, state) = MockTcp::new(true);
    build_steps(&mut state.lock().unwrap());
    run_input_sequence(NetStream::plain(tcp, test_info()), &payload, &ops);

    // Boxed stream.
    let (duplex, state) = MockDuplex::new();
    build_steps(&mut state.lock().unwrap());
    run_input_sequence(NetStream::boxed(duplex, test_info()), &payload, &ops);
  }
}

#[test]
fn a_direct_read_leaves_the_window_alone() {
  let (tcp, state) = MockTcp::new(true);
  state.lock().unwrap().incoming.extend(b"hello world!direct");
  let mut stream = NetStream::plain(tcp, test_info());

  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  assert!(stream.reads_directly());
  assert_eq!(stream.window_capacity(), 0);

  let mut caller_buf = [0u8; 5];
  let expected_ptr = caller_buf.as_mut_ptr() as usize;
  let Poll::Ready(Ok(n)) = stream.poll_read(&mut cx, &mut caller_buf) else {
    panic!("expected ready direct read");
  };
  assert_eq!(n, 5);
  assert_eq!(&caller_buf, b"hello");
  assert_eq!(state.lock().unwrap().last_read_ptr, Some(expected_ptr));
  assert_eq!(stream.window_capacity(), 0);
  assert!(stream.reads_directly());

  // Now fill 7 bytes into the window: `reads_directly` becomes false and `poll_read` copies out
  // of the window without asking the transport.
  let Poll::Ready(Ok(7)) = stream.poll_fill(&mut cx, 7) else {
    panic!("expected poll_fill of 7 bytes");
  };
  assert!(!stream.reads_directly());
  let calls_before = state.lock().unwrap().read_calls;

  let mut part = [0u8; 4];
  assert!(matches!(
    stream.poll_read(&mut cx, &mut part),
    Poll::Ready(Ok(4))
  ));
  assert_eq!(&part, b" wor");
  assert_eq!(state.lock().unwrap().read_calls, calls_before);
  assert!(!stream.reads_directly());

  let mut rest = [0u8; 4];
  assert!(matches!(
    stream.poll_read(&mut cx, &mut rest),
    Poll::Ready(Ok(3))
  ));
  assert_eq!(&rest[..3], b"ld!");
  assert_eq!(state.lock().unwrap().read_calls, calls_before);
  assert!(stream.reads_directly());

  // Next read goes directly into caller memory again.
  let mut tail = [0u8; 6];
  let tail_ptr = tail.as_mut_ptr() as usize;
  assert!(matches!(
    stream.poll_read(&mut cx, &mut tail),
    Poll::Ready(Ok(6))
  ));
  assert_eq!(&tail, b"direct");
  assert_eq!(state.lock().unwrap().last_read_ptr, Some(tail_ptr));
}

#[test]
fn the_traits_leave_nothing_behind() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  // 1. A read of 100 bytes out of 60,000 in the window copies nothing but those 100 bytes (does
  // not settle/reallocate the remaining 59,900 bytes), and a later `Pending` settles to 0.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.incoming.extend((0..60_000usize).map(|i| (i % 251) as u8));
    g.read_steps.push_back(ReadStep::Data(60_000));
    g.read_steps.push_back(ReadStep::Pending);
    g.read_steps.push_back(ReadStep::Eof);
  }
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(matches!(
    stream.poll_fill(&mut cx, 60_000),
    Poll::Ready(Ok(60_000))
  ));
  let ptr_before = stream.filled().as_ptr();
  let cap_before = stream.window_capacity();
  assert!(cap_before > 0);

  let mut small = [0u8; 100];
  let poll = AsyncRead::poll_read(Pin::new(&mut stream), &mut cx, &mut small);
  assert!(matches!(poll, Poll::Ready(Ok(100))));
  assert_eq!(stream.filled().len(), 59_900);
  assert_eq!(stream.window_capacity(), cap_before);
  assert_eq!(stream.filled().as_ptr(), ptr_before.wrapping_add(100));

  // Drain the remaining 59,900 bytes via AsyncRead, then hit Pending -> settled to 0 capacity.
  let mut drain = vec![0u8; 59_900];
  assert!(matches!(
    AsyncRead::poll_read(Pin::new(&mut stream), &mut cx, &mut drain),
    Poll::Ready(Ok(59_900))
  ));
  assert!(stream.filled().is_empty());
  assert!(stream.window_capacity() > 0);
  assert!(AsyncRead::poll_read(Pin::new(&mut stream), &mut cx, &mut small).is_pending());
  assert_eq!(stream.window_capacity(), 0);

  // 2. After a ready `AsyncWrite::poll_flush`, an empty window has 0 capacity.
  let (tcp, state) = MockTcp::new(true);
  state.lock().unwrap().incoming.extend(b"abc");
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(matches!(stream.poll_fill(&mut cx, 3), Poll::Ready(Ok(3))));
  stream.consume(3);
  assert!(stream.window_capacity() > 0);
  assert!(matches!(
    AsyncWrite::poll_flush(Pin::new(&mut stream), &mut cx),
    Poll::Ready(Ok(()))
  ));
  assert_eq!(stream.window_capacity(), 0);

  // 3. EOF and errors via `AsyncRead` also settle to 0 capacity.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.incoming.extend(b"z");
    g.read_steps.push_back(ReadStep::Data(1));
    g.read_steps
      .push_back(ReadStep::Err(io::ErrorKind::TimedOut));
  }
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(matches!(stream.poll_fill(&mut cx, 1), Poll::Ready(Ok(1))));
  stream.consume(1);
  assert!(stream.window_capacity() > 0);
  let err = match AsyncRead::poll_read(Pin::new(&mut stream), &mut cx, &mut small) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected error, got {other:?}"),
  };
  assert_eq!(err.kind(), io::ErrorKind::TimedOut);
  assert_eq!(stream.window_capacity(), 0);
}

#[test]
fn room_is_respected() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  // 1. A read never asks the transport for more than `room`.
  let (tcp, state) = MockTcp::new(true);
  state.lock().unwrap().incoming.extend([0xAB; 256]);
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(matches!(stream.poll_fill(&mut cx, 17), Poll::Ready(Ok(17))));
  assert_eq!(state.lock().unwrap().last_read_len, Some(17));
  assert_eq!(stream.filled().len(), 17);

  // 2. `room == 0` is `Internal` and never sets `input_end`, without asking the stream.
  let calls_before = state.lock().unwrap().read_calls;
  let err = match stream.poll_fill(&mut cx, 0) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal for room == 0, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  assert_eq!(stream.input_end(), None);
  assert_eq!(state.lock().unwrap().read_calls, calls_before);

  // 3. A full window of 132 KiB that nobody empties returns `Internal` and is not the end.
  let (tcp, state) = MockTcp::new(true);
  state
    .lock()
    .unwrap()
    .incoming
    .extend(std::iter::repeat_n(0x42u8, Window::LARGEST + 1024));
  let mut stream = NetStream::plain(tcp, test_info());
  while stream.filled().len() < Window::LARGEST {
    let Poll::Ready(Ok(n)) = stream.poll_fill(&mut cx, Window::LARGEST) else {
      panic!("expected fill progress up to Window::LARGEST");
    };
    assert!(n > 0);
  }
  assert_eq!(stream.filled().len(), Window::LARGEST);
  let calls_before = state.lock().unwrap().read_calls;
  let err = match stream.poll_fill(&mut cx, 1024) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal on full window, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  assert_eq!(stream.input_end(), None);
  assert_eq!(state.lock().unwrap().read_calls, calls_before);
}

#[test]
fn the_counts() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);
  let payload_100 = [b'a'; 100];
  let payload_40 = [b'b'; 40];

  // Plain TCP stream.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.write_steps.push_back(WriteStep::Take(60));
    g.write_steps.push_back(WriteStep::Pending);
    g.write_steps
      .push_back(WriteStep::Err(io::ErrorKind::BrokenPipe));
  }
  let mut tcp_stream = NetStream::plain(tcp, test_info());
  let p = tcp_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (0, 0, 0));

  assert!(matches!(
    tcp_stream.poll_write(&mut cx, &[IoSlice::new(&payload_100)]),
    Poll::Ready(Ok(60))
  ));
  let p = tcp_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (60, 60, 60));

  assert!(
    tcp_stream
      .poll_write(&mut cx, &[IoSlice::new(&payload_40)])
      .is_pending()
  );
  let p = tcp_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (60, 60, 60));

  let err = match tcp_stream.poll_write(&mut cx, &[IoSlice::new(&payload_40)]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected TCP write error, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Closed);
  let p = tcp_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (60, 60, 60));
  assert!(p.exposed() <= p.taken());
  assert_eq!(tcp_stream.waiting(), 0);
  assert_eq!(p.exposed(), p.taken());

  // Boxed stream: a failed write counts everything handed to it in `taken` and `exposed`.
  let (duplex, state) = MockDuplex::new();
  {
    let mut g = state.lock().unwrap();
    g.write_steps.push_back(WriteStep::Take(60));
    g.write_steps.push_back(WriteStep::Pending);
    g.write_steps
      .push_back(WriteStep::Err(io::ErrorKind::BrokenPipe));
  }
  let mut boxed_stream: NetStream<MockTcp> = NetStream::boxed(duplex, test_info());
  let p = boxed_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (0, 0, 0));

  assert!(matches!(
    boxed_stream.poll_write(&mut cx, &[IoSlice::new(&payload_100)]),
    Poll::Ready(Ok(60))
  ));
  let p = boxed_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (60, 60, 60));

  assert!(
    boxed_stream
      .poll_write(&mut cx, &[IoSlice::new(&payload_40)])
      .is_pending()
  );
  let p = boxed_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (60, 60, 60));

  let err = match boxed_stream.poll_write(&mut cx, &[IoSlice::new(&payload_40)]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected boxed write error, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Closed);
  let p = boxed_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (100, 100, 60));
  assert!(p.exposed() <= p.taken());
  assert_eq!(boxed_stream.waiting(), 0);
  assert_eq!(p.exposed(), p.taken());

  // Asking again after failure does not call the stream or bump counts a second time.
  assert!(matches!(
    boxed_stream.poll_write(&mut cx, &[IoSlice::new(&payload_40)]),
    Poll::Ready(Err(_))
  ));
  let p = boxed_stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (100, 100, 60));
}

#[test]
fn errors_and_the_end_stay() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  // EOF stays even if the underlying stream would deliver bytes next time.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.incoming.extend(b"late");
    g.read_steps.push_back(ReadStep::Eof);
    g.read_steps.push_back(ReadStep::Data(4));
  }
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(matches!(stream.poll_fill(&mut cx, 8), Poll::Ready(Ok(0))));
  assert_eq!(stream.input_end(), Some(InputEnd::Clean));
  assert_eq!(state.lock().unwrap().read_calls, 1);
  assert!(matches!(stream.poll_fill(&mut cx, 8), Poll::Ready(Ok(0))));
  assert!(matches!(
    stream.poll_read(&mut cx, &mut [0u8; 8]),
    Poll::Ready(Ok(0))
  ));
  assert_eq!(state.lock().unwrap().read_calls, 1);

  // Read error stays even if the stream would succeed next time.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.incoming.extend(b"later");
    g.read_steps
      .push_back(ReadStep::Err(io::ErrorKind::TimedOut));
    g.read_steps.push_back(ReadStep::Data(5));
  }
  let mut stream = NetStream::plain(tcp, test_info());
  let first = match stream.poll_fill(&mut cx, 8) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected read error, got {other:?}"),
  };
  assert_eq!(first.kind(), ErrorKind::Io);
  assert_eq!(state.lock().unwrap().read_calls, 1);
  let second = match stream.poll_read(&mut cx, &mut [0u8; 8]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky read error, got {other:?}"),
  };
  assert_eq!(second.kind(), first.kind());
  assert_eq!(state.lock().unwrap().read_calls, 1);

  // Write error stays even if the stream would succeed next time.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.write_steps
      .push_back(WriteStep::Err(io::ErrorKind::BrokenPipe));
    g.write_steps.push_back(WriteStep::Take(5));
  }
  let mut stream = NetStream::plain(tcp, test_info());
  let first = match stream.poll_write(&mut cx, &[IoSlice::new(b"hello")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected write error, got {other:?}"),
  };
  assert_eq!(first.kind(), ErrorKind::Closed);
  assert_eq!(state.lock().unwrap().write_calls, 1);
  let second = match stream.poll_write(&mut cx, &[IoSlice::new(b"hello")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky write error, got {other:?}"),
  };
  assert_eq!(second.kind(), ErrorKind::Closed);
  assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Err(_))));
  assert!(matches!(stream.poll_shutdown(&mut cx), Poll::Ready(Err(_))));
  assert_eq!(state.lock().unwrap().write_calls, 1);

  // Writing 0 bytes of non-empty input is `Closed` and stays.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.write_steps.push_back(WriteStep::Zero);
    g.write_steps.push_back(WriteStep::Take(5));
  }
  let mut stream = NetStream::plain(tcp, test_info());
  let err = match stream.poll_write(&mut cx, &[IoSlice::new(b"hello")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Closed on write-zero, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Closed);
  assert_eq!(state.lock().unwrap().write_calls, 1);
  assert!(matches!(
    stream.poll_write(&mut cx, &[IoSlice::new(b"hello")]),
    Poll::Ready(Err(_))
  ));
  assert_eq!(state.lock().unwrap().write_calls, 1);
}

#[test]
fn kinds_of_errors() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  let cases = [
    (io::ErrorKind::ConnectionReset, ErrorKind::Closed),
    (io::ErrorKind::ConnectionAborted, ErrorKind::Closed),
    (io::ErrorKind::BrokenPipe, ErrorKind::Closed),
    (io::ErrorKind::NotConnected, ErrorKind::Closed),
    (io::ErrorKind::UnexpectedEof, ErrorKind::Closed),
    (io::ErrorKind::TimedOut, ErrorKind::Io),
    (io::ErrorKind::PermissionDenied, ErrorKind::Io),
  ];

  for (io_kind, expected_kind) in cases {
    // Read direction + `AsyncRead` round-trip of the source `io::ErrorKind`.
    let (tcp, state) = MockTcp::new(true);
    state
      .lock()
      .unwrap()
      .read_steps
      .push_back(ReadStep::Err(io_kind));
    let mut stream = NetStream::plain(tcp, test_info());
    let err = match stream.poll_read(&mut cx, &mut [0u8; 4]) {
      Poll::Ready(Err(err)) => err,
      other => panic!("expected read error for {io_kind:?}, got {other:?}"),
    };
    assert_eq!(err.kind(), expected_kind, "{io_kind:?}");
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    let source = std::error::Error::source(&err)
      .and_then(|s| s.downcast_ref::<io::Error>())
      .expect("io::Error source");
    assert_eq!(source.kind(), io_kind);

    let trait_err = match AsyncRead::poll_read(Pin::new(&mut stream), &mut cx, &mut [0u8; 4]) {
      Poll::Ready(Err(err)) => err,
      other => panic!("expected AsyncRead error for {io_kind:?}, got {other:?}"),
    };
    assert_eq!(trait_err.kind(), io_kind);

    // Write direction + `AsyncWrite` round-trip of the source `io::ErrorKind`.
    let (tcp, state) = MockTcp::new(true);
    state
      .lock()
      .unwrap()
      .write_steps
      .push_back(WriteStep::Err(io_kind));
    let mut stream = NetStream::plain(tcp, test_info());
    let err = match stream.poll_write(&mut cx, &[IoSlice::new(b"x")]) {
      Poll::Ready(Err(err)) => err,
      other => panic!("expected write error for {io_kind:?}, got {other:?}"),
    };
    assert_eq!(err.kind(), expected_kind, "{io_kind:?}");
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    let source = std::error::Error::source(&err)
      .and_then(|s| s.downcast_ref::<io::Error>())
      .expect("io::Error source");
    assert_eq!(source.kind(), io_kind);

    let trait_err = match AsyncWrite::poll_write(Pin::new(&mut stream), &mut cx, b"x") {
      Poll::Ready(Err(err)) => err,
      other => panic!("expected AsyncWrite error for {io_kind:?}, got {other:?}"),
    };
    assert_eq!(trait_err.kind(), io_kind);
  }

  // An error without an `io::Error` source (such as after `abort`) becomes `io::ErrorKind::Other`.
  let (tcp, state) = MockTcp::new(true);
  let mut stream = NetStream::plain(tcp, test_info());
  stream.abort();
  assert_eq!(
    state.lock().unwrap().linger_calls,
    vec![Some(Duration::ZERO)]
  );
  let trait_err = match AsyncWrite::poll_write(Pin::new(&mut stream), &mut cx, b"x") {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected aborted write error, got {other:?}"),
  };
  assert_eq!(trait_err.kind(), io::ErrorKind::Other);
}

#[test]
fn many_parts() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  // 65 non-empty parts + empty parts mixed in.
  let data: Vec<[u8; 1]> = (0..65u8).map(|b| [b]).collect();
  let mut parts: Vec<IoSlice<'_>> = Vec::new();
  parts.push(IoSlice::new(&[]));
  for (idx, item) in data.iter().enumerate() {
    parts.push(IoSlice::new(item));
    if idx % 10 == 0 {
      parts.push(IoSlice::new(&[]));
    }
  }

  // Vectored TCP stream: at most 64 non-empty parts handed to `poll_write_vectored`.
  let (tcp, state) = MockTcp::new(true);
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(stream.is_write_vectored());
  assert!(matches!(
    stream.poll_write(&mut cx, &parts),
    Poll::Ready(Ok(64))
  ));
  assert_eq!(state.lock().unwrap().vectored_calls, 1);
  assert_eq!(state.lock().unwrap().last_vectored_count, Some(64));
  let expected: Vec<u8> = (0..64u8).collect();
  assert_eq!(state.lock().unwrap().written, expected);

  // All-empty parts return 0 without calling the stream.
  let calls_before = state.lock().unwrap().write_calls;
  assert!(matches!(
    stream.poll_write(&mut cx, &[IoSlice::new(&[]), IoSlice::new(&[])]),
    Poll::Ready(Ok(0))
  ));
  assert_eq!(state.lock().unwrap().write_calls, calls_before);

  // Non-vectored TCP stream: writes only the first non-empty part via `poll_write`.
  let (tcp, state) = MockTcp::new(false);
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(!stream.is_write_vectored());
  assert!(matches!(
    stream.poll_write(&mut cx, &parts),
    Poll::Ready(Ok(1))
  ));
  assert_eq!(state.lock().unwrap().vectored_calls, 0);
  assert_eq!(state.lock().unwrap().written, vec![0u8]);

  // Boxed stream: never vectored, writes only the first non-empty part via `poll_write`.
  let (duplex, state) = MockDuplex::new();
  let mut stream: NetStream<MockTcp> = NetStream::boxed(duplex, test_info());
  assert!(!stream.is_write_vectored());
  assert!(matches!(
    stream.poll_write(&mut cx, &parts),
    Poll::Ready(Ok(1))
  ));
  assert_eq!(state.lock().unwrap().vectored_calls, 0);
  assert_eq!(state.lock().unwrap().written, vec![0u8]);
}

#[test]
fn discard_begins_with_the_window() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.incoming.extend([b'x'; 120]);
    g.read_steps.push_back(ReadStep::Data(50));
    g.read_steps.push_back(ReadStep::Data(70));
    g.read_steps.push_back(ReadStep::Eof);
  }
  let mut stream = NetStream::plain(tcp, test_info());
  assert!(matches!(stream.poll_fill(&mut cx, 50), Poll::Ready(Ok(50))));
  stream.consume(10);
  assert_eq!(stream.filled().len(), 40);
  let calls_before = state.lock().unwrap().read_calls;

  // It comes after our own end.
  assert!(matches!(stream.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));

  // First discard counts and drops the 40 bytes in the window without reading the socket.
  assert!(matches!(stream.poll_discard(&mut cx), Poll::Ready(Ok(40))));
  assert!(stream.filled().is_empty());
  assert_eq!(stream.window_capacity(), 0);
  assert_eq!(state.lock().unwrap().read_calls, calls_before);

  // Second discard reads 70 bytes from the socket, commits nothing, and settles.
  assert!(matches!(stream.poll_discard(&mut cx), Poll::Ready(Ok(70))));
  assert!(stream.filled().is_empty());
  assert_eq!(stream.window_capacity(), 0);
  assert_eq!(state.lock().unwrap().read_calls, calls_before + 1);

  // Third discard observes clean EOF and settles.
  assert!(matches!(stream.poll_discard(&mut cx), Poll::Ready(Ok(0))));
  assert_eq!(stream.input_end(), Some(InputEnd::Clean));
  assert_eq!(stream.window_capacity(), 0);
  assert_eq!(state.lock().unwrap().read_calls, calls_before + 2);

  // Subsequent discard returns 0 without reading again.
  assert!(matches!(stream.poll_discard(&mut cx), Poll::Ready(Ok(0))));
  assert_eq!(state.lock().unwrap().read_calls, calls_before + 2);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn run_abort_vs_shutdown<N: agnostic_net::Net>() {
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use std::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
  };

  // Part 1: `poll_shutdown` sends FIN; peer reads 0 cleanly.
  let bind_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
  let listener = N::TcpListener::bind(bind_v4).await.unwrap();
  let addr = listener.local_addr().unwrap();
  let (client_tcp, (server_tcp, _)) =
    futures_util::future::try_join(N::TcpStream::connect(addr), listener.accept())
      .await
      .unwrap();
  let mut client = NetStream::plain(client_tcp, test_info());
  let mut server = NetStream::plain(server_tcp, test_info());

  poll_fn(|cx| client.poll_shutdown(cx)).await.unwrap();
  // Calling `poll_shutdown` again returns `Ok(())`; `poll_write` returns `Closed`.
  poll_fn(|cx| client.poll_shutdown(cx)).await.unwrap();
  let err = poll_fn(|cx| client.poll_write(cx, &[IoSlice::new(b"x")]))
    .await
    .unwrap_err();
  assert_eq!(err.kind(), ErrorKind::Closed);

  let mut buf = [0u8; 8];
  let n = poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap();
  assert_eq!(n, 0);
  assert_eq!(server.input_end(), Some(InputEnd::Clean));

  // Part 2: `abort` sets SO_LINGER(0) and does NOT shut down; dropping resets the connection so
  // the peer reads `ConnectionReset`.
  let (client_tcp, (server_tcp, _)) =
    futures_util::future::try_join(N::TcpStream::connect(addr), listener.accept())
      .await
      .unwrap();
  let mut client = NetStream::plain(client_tcp, test_info());
  let mut server = NetStream::plain(server_tcp, test_info());

  // Exchange one byte so the TCP handshake is established on both sides before aborting.
  let wrote = poll_fn(|cx| client.poll_write(cx, &[IoSlice::new(b"!")]))
    .await
    .unwrap();
  assert_eq!(wrote, 1);
  let read = poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap();
  assert_eq!(read, 1);

  client.abort();
  assert_eq!(
    poll_fn(|cx| client.poll_write(cx, &[IoSlice::new(b"x")]))
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::Closed
  );
  assert_eq!(
    poll_fn(|cx| client.poll_shutdown(cx))
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::Closed
  );
  drop(client);

  let err = poll_fn(|cx| server.poll_read(cx, &mut buf))
    .await
    .unwrap_err();
  assert_eq!(err.kind(), ErrorKind::Closed);
  let io_err = std::error::Error::source(&err)
    .and_then(|s| s.downcast_ref::<io::Error>())
    .expect("io::Error source on reset");
  #[cfg(unix)]
  assert_eq!(io_err.kind(), io::ErrorKind::ConnectionReset);
  #[cfg(windows)]
  assert!(matches!(
    io_err.kind(),
    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
  ));
}

#[test]
fn overcounted_io_is_internal_and_stays() {
  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  // Fill the thread-local receive buffer with a known pattern and settle it so the next stream on
  // this thread reuses the buffer.
  let (prev_duplex, prev_state) = MockDuplex::new();
  prev_state.lock().unwrap().incoming.extend([0xA5u8; 128]);
  let mut prev: NetStream<MockTcp> = NetStream::boxed(prev_duplex, test_info());
  assert!(matches!(prev.poll_fill(&mut cx, 128), Poll::Ready(Ok(128))));
  assert_eq!(prev.filled(), &[0xA5u8; 128]);
  prev.consume(128);
  prev.settle();
  drop(prev);

  // `poll_fill`: a boxed stream reporting `limit + 1` yields `Internal`, commits nothing, and
  // sticks on later calls without polling the stream again.
  let (duplex, state) = MockDuplex::new();
  {
    let mut g = state.lock().unwrap();
    g.incoming.extend([0x5Au8; 64]);
    g.read_steps.push_back(ReadStep::Overcount(1));
    g.read_steps.push_back(ReadStep::Data(64));
  }
  let mut stream: NetStream<MockTcp> = NetStream::boxed(duplex, test_info());
  let err = match stream.poll_fill(&mut cx, 64) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal on overcounted fill, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  assert!(stream.filled().is_empty());
  assert_eq!(state.lock().unwrap().read_calls, 1);

  let second = match stream.poll_fill(&mut cx, 64) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky Internal on second fill, got {other:?}"),
  };
  assert_eq!(second.kind(), ErrorKind::Internal);
  assert!(stream.filled().is_empty());
  let third = match stream.poll_read(&mut cx, &mut [0u8; 64]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky Internal on read, got {other:?}"),
  };
  assert_eq!(third.kind(), ErrorKind::Internal);
  assert_eq!(state.lock().unwrap().read_calls, 1);

  // `poll_read`: a boxed stream reporting `into.len() + 1` yields `Internal` and sticks.
  let (duplex, state) = MockDuplex::new();
  {
    let mut g = state.lock().unwrap();
    g.incoming.extend([0x11u8; 32]);
    g.read_steps.push_back(ReadStep::Overcount(1));
    g.read_steps.push_back(ReadStep::Data(32));
  }
  let mut stream: NetStream<MockTcp> = NetStream::boxed(duplex, test_info());
  let err = match stream.poll_read(&mut cx, &mut [0u8; 32]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal on overcounted read, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  assert_eq!(state.lock().unwrap().read_calls, 1);
  let again = match stream.poll_read(&mut cx, &mut [0u8; 32]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky Internal on second read, got {other:?}"),
  };
  assert_eq!(again.kind(), ErrorKind::Internal);
  assert_eq!(state.lock().unwrap().read_calls, 1);

  // `poll_discard`: an overcounted read yields `Internal` and sticks.
  let (duplex, state) = MockDuplex::new();
  {
    let mut g = state.lock().unwrap();
    g.read_steps.push_back(ReadStep::Overcount(1));
    g.read_steps.push_back(ReadStep::Eof);
  }
  let mut stream: NetStream<MockTcp> = NetStream::boxed(duplex, test_info());
  assert!(matches!(stream.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));
  let err = match stream.poll_discard(&mut cx) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal on overcounted discard, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  assert_eq!(state.lock().unwrap().read_calls, 1);
  let again = match stream.poll_discard(&mut cx) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky Internal on second discard, got {other:?}"),
  };
  assert_eq!(again.kind(), ErrorKind::Internal);
  assert_eq!(state.lock().unwrap().read_calls, 1);

  // `poll_write` on a boxed stream: overcounting yields `Internal`, counts the offered bytes as
  // taken/exposed (never wire), and ends the sending side.
  let (duplex, state) = MockDuplex::new();
  {
    let mut g = state.lock().unwrap();
    g.write_steps.push_back(WriteStep::Overcount(1));
    g.write_steps.push_back(WriteStep::Take(10));
  }
  let mut stream: NetStream<MockTcp> = NetStream::boxed(duplex, test_info());
  let err = match stream.poll_write(&mut cx, &[IoSlice::new(b"0123456789")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal on overcounted boxed write, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  let p = stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (10, 10, 0));
  assert_eq!(state.lock().unwrap().write_calls, 1);
  let again = match stream.poll_write(&mut cx, &[IoSlice::new(b"x")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky Internal on second boxed write, got {other:?}"),
  };
  assert_eq!(again.kind(), ErrorKind::Internal);
  assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Err(_))));
  assert!(matches!(stream.poll_shutdown(&mut cx), Poll::Ready(Err(_))));
  assert_eq!(state.lock().unwrap().write_calls, 1);

  // `poll_write` on a non-vectored TCP stream: overcounting yields `Internal` and ends writes.
  let (tcp, state) = MockTcp::new(false);
  {
    let mut g = state.lock().unwrap();
    g.write_steps.push_back(WriteStep::Overcount(1));
    g.write_steps.push_back(WriteStep::Take(5));
  }
  let mut stream = NetStream::plain(tcp, test_info());
  let err = match stream.poll_write(&mut cx, &[IoSlice::new(b"hello")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal on overcounted tcp write, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  let p = stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (0, 0, 0));
  assert_eq!(state.lock().unwrap().write_calls, 1);
  let again = match stream.poll_write(&mut cx, &[IoSlice::new(b"x")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky Internal on second tcp write, got {other:?}"),
  };
  assert_eq!(again.kind(), ErrorKind::Internal);
  assert_eq!(state.lock().unwrap().write_calls, 1);

  // `poll_write` on a vectored TCP stream: overcounting across parts yields `Internal` and sticks.
  let (tcp, state) = MockTcp::new(true);
  {
    let mut g = state.lock().unwrap();
    g.write_steps.push_back(WriteStep::Overcount(1));
    g.write_steps.push_back(WriteStep::Take(8));
  }
  let mut stream = NetStream::plain(tcp, test_info());
  let err = match stream.poll_write(&mut cx, &[IoSlice::new(b"ab"), IoSlice::new(b"cdef")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected Internal on overcounted vectored write, got {other:?}"),
  };
  assert_eq!(err.kind(), ErrorKind::Internal);
  let p = stream.progress();
  assert_eq!((p.taken(), p.exposed(), p.wire()), (0, 0, 0));
  assert_eq!(state.lock().unwrap().write_calls, 1);
  assert_eq!(state.lock().unwrap().vectored_calls, 1);
  let again = match stream.poll_write(&mut cx, &[IoSlice::new(b"x")]) {
    Poll::Ready(Err(err)) => err,
    other => panic!("expected sticky Internal on second vectored write, got {other:?}"),
  };
  assert_eq!(again.kind(), ErrorKind::Internal);
  assert_eq!(state.lock().unwrap().write_calls, 1);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn run_set_tcp_notsent_lowat<N: agnostic_net::Net>() {
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

  let (duplex, _) = MockDuplex::new();
  let boxed: NetStream<N::TcpStream> = NetStream::boxed(duplex, test_info());
  boxed.__set_tcp_notsent_lowat(131_072);

  let bind_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
  let listener = N::TcpListener::bind(bind_v4).await.unwrap();
  let addr = listener.local_addr().unwrap();
  let (client_tcp, (_server_tcp, _)) =
    futures_util::future::try_join(N::TcpStream::connect(addr), listener.accept())
      .await
      .unwrap();
  let stream = NetStream::plain(client_tcp, test_info());
  stream.__set_tcp_notsent_lowat(131_072);
  #[cfg(any(target_os = "linux", target_os = "android"))]
  {
    let Transport::Tcp(tcp) = &stream.transport else {
      panic!("expected Transport::Tcp");
    };
    assert_eq!(
      socket2::SockRef::from(tcp).tcp_notsent_lowat().unwrap(),
      131_072
    );
  }
}

#[cfg(feature = "tokio")]
mod tokio {
  use super::{run_abort_vs_shutdown, run_set_tcp_notsent_lowat};

  #[::tokio::test]
  async fn abort_is_a_reset_and_shutdown_is_not() {
    run_abort_vs_shutdown::<agnostic_net::tokio::Net>().await;
  }

  #[::tokio::test]
  async fn set_tcp_notsent_lowat_applies_to_tcp_and_ignores_boxed() {
    run_set_tcp_notsent_lowat::<agnostic_net::tokio::Net>().await;
  }
}

#[cfg(feature = "smol")]
mod smol {
  use super::{run_abort_vs_shutdown, run_set_tcp_notsent_lowat};

  #[test]
  fn abort_is_a_reset_and_shutdown_is_not() {
    ::smol::block_on(run_abort_vs_shutdown::<agnostic_net::smol::Net>());
  }

  #[test]
  fn set_tcp_notsent_lowat_applies_to_tcp_and_ignores_boxed() {
    ::smol::block_on(run_set_tcp_notsent_lowat::<agnostic_net::smol::Net>());
  }
}
