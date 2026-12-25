use super::*;
use crate::{
  error::H2Error,
  frame::{ContinuationFrame, DataFrame, HeadersFrame, PingFrame, PushPromiseFrame, RawFrame},
  stream_id::StreamId,
};

fn sid(n: u32) -> StreamId {
  StreamId::new(n).expect("valid stream id")
}

#[test]
fn single_frame_headers_zero_copy_on_bare_buffer() {
  let mut buf = [0u8; 0];
  let mut asm = ContinuationAssembler::from_buffer(&mut buf);
  let h = HeadersFrame::new(sid(1), b"abc", true, true).expect("valid headers");
  let out = asm.push_headers(&h).expect("complete");
  let blk = out.try_unwrap_complete().expect("complete variant");
  assert_eq!(blk.stream_id(), sid(1));
  assert_eq!(blk.kind(), HeadersKind::Headers);
  assert!(blk.end_stream());
  assert_eq!(blk.continuation_count(), 0);
  assert_eq!(blk.block(), b"abc");
  assert!(!asm.is_in_progress());
}

#[test]
fn bare_multi_frame_headers_and_continuations() {
  let mut buf = [0u8; 32];
  let mut asm = ContinuationAssembler::from_buffer(&mut buf);
  let h = HeadersFrame::new(sid(3), b"part1-", true, false).expect("headers");
  assert_eq!(asm.push_headers(&h), Ok(AssemblyOutput::InProgress));
  assert!(asm.is_in_progress());
  assert_eq!(asm.active_stream_id(), Some(sid(3)));
  assert_eq!(asm.buffered_len(), 6);

  let c1 = ContinuationFrame::new(sid(3), b"", false).expect("empty cont");
  assert_eq!(asm.push_continuation(&c1), Ok(AssemblyOutput::InProgress));

  let c2 = ContinuationFrame::new(sid(3), b"part2", true).expect("final cont");
  let out = asm.push_continuation(&c2).expect("complete");
  let blk = out.try_unwrap_complete().expect("complete");
  assert_eq!(blk.stream_id(), sid(3));
  assert_eq!(blk.kind(), HeadersKind::Headers);
  assert!(blk.end_stream());
  assert_eq!(blk.continuation_count(), 2);
  assert_eq!(blk.block(), b"part1-part2");
  assert!(!asm.is_in_progress());
  assert_eq!(asm.active_stream_id(), None);
  assert_eq!(asm.buffered_len(), 0);
}

#[test]
fn bare_push_promise_with_continuation() {
  let mut buf = [0u8; 32];
  let mut asm = ContinuationAssembler::from_buffer(&mut buf);
  let p = PushPromiseFrame::new(sid(1), sid(2), b"push-", false).expect("pp");
  assert_eq!(asm.push_promise(&p), Ok(AssemblyOutput::InProgress));

  let c = ContinuationFrame::new(sid(1), b"req", true).expect("cont");
  let blk = asm
    .push_continuation(&c)
    .expect("complete")
    .try_unwrap_complete()
    .expect("complete");
  assert_eq!(blk.stream_id(), sid(1));
  assert_eq!(blk.kind(), HeadersKind::PushPromise(sid(2)));
  assert!(!blk.end_stream());
  assert_eq!(blk.continuation_count(), 1);
  assert_eq!(blk.block(), b"push-req");
}

#[test]
fn stray_continuation_and_interleaved_frames_are_protocol_errors() {
  let mut buf = [0u8; 32];
  let mut asm = ContinuationAssembler::from_buffer(&mut buf);

  // Stray CONTINUATION while idle.
  let c_idle = ContinuationFrame::new(sid(1), b"x", true).expect("cont");
  let err = asm.push_continuation(&c_idle).unwrap_err();
  assert_eq!(err, ContinuationError::UnexpectedContinuation);
  assert_eq!(err.to_h2(), H2Error::ProtocolError);

  // Non-header frame passes through cleanly while idle.
  let ping = RawFrame::Ping(PingFrame::new(*b"12345678", false));
  assert_eq!(asm.push_frame(&ping), Ok(AssemblyOutput::NotHeaderFrame));

  // Start incomplete HEADERS on stream 5.
  let h = HeadersFrame::new(sid(5), b"ab", false, false).expect("headers");
  assert_eq!(asm.push_headers(&h), Ok(AssemblyOutput::InProgress));

  // Interleaved PING -> PROTOCOL_ERROR.
  let err = asm.push_frame(&ping).unwrap_err();
  assert_eq!(err, ContinuationError::UnexpectedFrame);
  assert_eq!(err.to_h2(), H2Error::ProtocolError);

  // Interleaved DATA on same stream -> PROTOCOL_ERROR.
  let data = RawFrame::Data(DataFrame::new(sid(5), b"x", false).expect("data"));
  assert_eq!(
    asm.push_frame(&data).unwrap_err(),
    ContinuationError::UnexpectedFrame
  );

  // Interleaved HEADERS on same or other stream -> PROTOCOL_ERROR.
  let h2 = HeadersFrame::new(sid(7), b"z", false, true).expect("headers");
  assert_eq!(
    asm.push_headers(&h2).unwrap_err(),
    ContinuationError::UnexpectedFrame
  );

  // Wrong stream ID on CONTINUATION -> PROTOCOL_ERROR.
  let c_wrong = ContinuationFrame::new(sid(7), b"cd", true).expect("cont");
  let err = asm.push_continuation(&c_wrong).unwrap_err();
  assert_eq!(err, ContinuationError::StreamMismatch);
  assert_eq!(err.to_h2(), H2Error::ProtocolError);

  // In-progress state remains latched until reset.
  assert!(asm.is_in_progress());
  asm.reset();
  assert!(!asm.is_in_progress());
}

#[test]
fn enforces_continuation_frame_cap_and_header_block_byte_cap() {
  let mut buf = [0u8; 64];
  let mut asm = ContinuationAssembler::from_buffer(&mut buf)
    .with_max_continuation_frames(2)
    .with_max_header_block_bytes(10);

  // Single-frame HEADERS over byte cap fails before buffering.
  let big = HeadersFrame::new(sid(1), &[b'a'; 11], false, true).expect("big");
  let err = asm.push_headers(&big).unwrap_err();
  assert_eq!(err, ContinuationError::HeaderBlockTooLarge(11));
  assert_eq!(err.to_h2(), H2Error::EnhanceYourCalm);

  // Empty CONTINUATION flood hits frame cap.
  let h = HeadersFrame::new(sid(1), b"", false, false).expect("h");
  assert_eq!(asm.push_headers(&h), Ok(AssemblyOutput::InProgress));
  let c = ContinuationFrame::new(sid(1), b"", false).expect("c");
  assert_eq!(asm.push_continuation(&c), Ok(AssemblyOutput::InProgress));
  assert_eq!(asm.push_continuation(&c), Ok(AssemblyOutput::InProgress));
  let err = asm.push_continuation(&c).unwrap_err();
  assert_eq!(err, ContinuationError::TooManyContinuations);
  assert_eq!(err.to_h2(), H2Error::EnhanceYourCalm);

  // Byte cap across fragments.
  asm.reset();
  let h2 = HeadersFrame::new(sid(3), b"123456", false, false).expect("h2");
  assert_eq!(asm.push_headers(&h2), Ok(AssemblyOutput::InProgress));
  let c_over = ContinuationFrame::new(sid(3), b"78901", true).expect("over");
  assert_eq!(
    asm.push_continuation(&c_over).unwrap_err(),
    ContinuationError::HeaderBlockTooLarge(11)
  );
}

#[test]
fn bare_buffer_too_small_checked_after_protocol_limits() {
  let mut buf = [0u8; 4];
  let mut asm = ContinuationAssembler::from_buffer(&mut buf);
  let h = HeadersFrame::new(sid(1), b"12345", false, false).expect("h");
  let err = asm.push_headers(&h).unwrap_err();
  assert_eq!(
    err,
    ContinuationError::Buffer(BufferTooSmallDetail::new(5, 4))
  );
  assert_eq!(err.to_h2(), H2Error::InternalError);
  assert!(!asm.is_in_progress());
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn a_block_grows_with_the_fragments_and_goes_back_when_it_is_large() {
  let mut asm = ContinuationAssembler::new(Block::<u8>::new(20_000));
  let h = HeadersFrame::new(sid(1), b"hello ", false, false).expect("h");
  assert_eq!(asm.push_headers(&h), Ok(AssemblyOutput::InProgress));
  let c = ContinuationFrame::new(sid(1), b"world", true).expect("c");
  let blk = asm
    .push_continuation(&c)
    .expect("complete")
    .try_unwrap_complete()
    .expect("complete");
  assert_eq!(blk.block(), b"hello world");
  assert_eq!(blk.continuation_count(), 1);
  let small = asm.store_len();
  asm.idle();
  assert_eq!(asm.store_len(), small);

  // A block in progress keeps what it has.
  let large = [b'l'; 10_000];
  let h = HeadersFrame::new(sid(3), &large, false, false).expect("h");
  assert_eq!(asm.push_headers(&h), Ok(AssemblyOutput::InProgress));
  asm.idle();
  assert!(asm.store_len() >= 10_000);
  // More than the block may have is refused, and does not come in pieces.
  let c = ContinuationFrame::new(sid(3), &large[..1], false).expect("c");
  assert_eq!(asm.push_continuation(&c), Ok(AssemblyOutput::InProgress));
  let c = ContinuationFrame::new(sid(3), &large, true).expect("c");
  assert_eq!(
    asm.push_continuation(&c),
    Err(ContinuationError::Buffer(BufferTooSmallDetail::new(
      20_001, 20_000
    )))
  );
  asm.reset();
  asm.idle();
  assert_eq!(asm.store_len(), 0);
}
