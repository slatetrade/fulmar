//! Heads of any size, in and out: the limits, sections that come in pieces or have to wait,
//! what is too large, and the ways out that leave the octets to the driver.

use super::*;

pub(super) const REQUEST: StreamId = StreamId::new(0);

/// The peer's SETTINGS: a dynamic table of 4,096 octets, and four streams that may block.
pub(super) const TABLE: [u8; 5] = [0x01, 0x50, 0x00, 0x07, 0x04];

/// A field that the peer's encoder puts into the table first, and one that it puts there
/// second.
pub(super) const FIRST: (&str, &str) = ("x-first", "in the table");
const SECOND: (&str, &str) = ("x-second", "in the table too");

/// A started connection that has sent its setup and has the peer's SETTINGS, which are
/// `settings`. The peer's QPACK encoder stream is open, and the table has the capacity that
/// we allow.
pub(super) fn started<Ro: Role>(limits: Limits, settings: &[u8]) -> Connection<Ro, General> {
  let mut c = Connection::<Ro, General>::new(limits);
  let _ = start_and_open_setup(&mut c, if Ro::IS_CLIENT { 2 } else { 3 });
  assert_eq!(
    feed_control(&mut c, &peer_control_settings(settings)),
    Ok(())
  );
  let mut encoder = std::vec![0x02];
  if limits.qpack_table() > 0 {
    qpack::push_set_capacity(&mut encoder, limits.qpack_table() as u64).expect("a capacity");
  }
  assert_eq!(
    read(&mut c, peer_encoder::<Ro>(), &encoder),
    Ok((Vec::new(), encoder.len()))
  );
  drain_transmits(&mut c);
  c
}

/// A server that has the peer's SETTINGS and knows the request stream.
fn serving(limits: Limits) -> Connection<Server, General> {
  let mut s = started::<Server>(limits, &[]);
  let _ = s.provide_stream(StreamRole::Request, REQUEST);
  s
}

/// The limits of `serving` with a dynamic table for the peer's encoder.
fn with_table(limits: Limits) -> Limits {
  limits.with_qpack(4096, 4, 0)
}

/// The peer's QPACK encoder stream, and our QPACK decoder stream.
pub(super) const fn peer_encoder<Ro: Role>() -> StreamId {
  StreamId::new(if Ro::IS_CLIENT { 7 } else { 6 })
}

pub(super) const fn our_decoder<Ro: Role>() -> StreamId {
  StreamId::new(if Ro::IS_CLIENT { 10 } else { 11 })
}

/// Lets the peer's encoder put `field` into the table.
fn insert<Ro: Role>(c: &mut Connection<Ro, General>, field: (&str, &str)) {
  let mut octets = Vec::new();
  qpack::push_insert_literal(&mut octets, field.0.as_bytes(), field.1.as_bytes())
    .expect("an insert");
  assert_eq!(
    read(c, peer_encoder::<Ro>(), &octets),
    Ok((Vec::new(), octets.len()))
  );
}

pub(super) type Fields = Vec<(String, Vec<u8>)>;

/// What a stream gave its driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Got {
  Request(Fields),
  Interim(Fields),
  Response(Fields),
  Trailers(Fields),
  Promise(u64, Fields),
  Data(Vec<u8>),
  TooLarge,
}

fn fields(headers: &mut HeaderSet<'_>) -> Fields {
  let mut fields = Vec::new();
  while let Some(pair) = headers.next().expect("a field") {
    fields.push((pair.name().to_string(), pair.value().to_vec()));
  }
  fields
}

pub(super) fn owned(fields: &[(&str, &str)]) -> Fields {
  fields
    .iter()
    .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
    .collect()
}

/// Gives `bytes` to stream `id`: what came out is put behind `got`, and the answer is how
/// many octets were taken. Every piece of a body has to be lent where it lies in `bytes`.
pub(super) fn read_into<Ro: Role, Mo: Mode>(
  c: &mut Connection<Ro, Mo>,
  id: StreamId,
  bytes: &[u8],
  scratch: &mut [u8],
  got: &mut Vec<Got>,
) -> Result<usize, Error> {
  let mut frames = c.handle_stream(id, bytes, scratch)?;
  while let Some(frame) = frames.next().map_err(Error::Protocol)? {
    let next = match frame {
      Frame::Request(mut headers) => Got::Request(fields(&mut headers)),
      Frame::Response {
        interim: true,
        mut headers,
      } => Got::Interim(fields(&mut headers)),
      Frame::Response {
        interim: false,
        mut headers,
      } => Got::Response(fields(&mut headers)),
      Frame::Trailers(mut headers) => Got::Trailers(fields(&mut headers)),
      Frame::PushPromise(mut promise) => {
        Got::Promise(promise.push_id(), fields(promise.headers_mut()))
      }
      Frame::Data(piece) => {
        let lent = bytes.get(piece.place()).expect("a place in the input");
        assert_eq!(lent.as_ptr(), piece.payload().as_ptr(), "lent, not copied");
        assert_eq!(lent.len(), piece.payload().len());
        if let Some(Got::Data(body)) = got.last_mut() {
          body.extend_from_slice(lent);
          continue;
        }
        Got::Data(lent.to_vec())
      }
      Frame::HeadersTooLarge => Got::TooLarge,
    };
    got.push(next);
  }
  Ok(frames.taken())
}

pub(super) fn read<Ro: Role, Mo: Mode>(
  c: &mut Connection<Ro, Mo>,
  id: StreamId,
  bytes: &[u8],
) -> Result<(Vec<Got>, usize), Error> {
  let mut scratch = std::vec![0u8; 4096];
  let mut got = Vec::new();
  let taken = read_into(c, id, bytes, &mut scratch, &mut got)?;
  Ok((got, taken))
}

/// What the connection sends now: the kind of each transmit, and its octets.
pub(super) fn sent<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>) -> Vec<(StreamKind, Vec<u8>)> {
  let mut out = Vec::new();
  while let Some(t) = c.poll_transmit() {
    out.push((t.kind(), transmit_all_bytes(&t)));
  }
  out
}

/// An integer of RFC 7541 §5.1 with a prefix of `bits` bits.
fn integer(out: &mut Vec<u8>, flags: u8, bits: u32, n: usize) {
  let max = (1usize << bits) - 1;
  if n < max {
    out.push(flags | n as u8);
    return;
  }
  out.push(flags | max as u8);
  let mut rest = n - max;
  while rest >= 128 {
    out.push((rest % 128) as u8 | 128);
    rest /= 128;
  }
  out.push(rest as u8);
}

/// `n` letters a, Huffman-coded: RFC 7541 gives the letter the bits 00011, and the last
/// octet is filled up with ones.
fn huffman_a(n: usize) -> Vec<u8> {
  let mut out = [0x18, 0xc6, 0x31, 0x8c, 0x63].repeat(n / 8);
  let (mut octet, mut free) = (0u8, 8u32);
  for _ in 0..n % 8 {
    for bit in [0u8, 0, 0, 1, 1] {
      free -= 1;
      octet |= bit << free;
      if free == 0 {
        out.push(octet);
        (octet, free) = (0, 8);
      }
    }
  }
  if free < 8 {
    out.push(octet | ((1u16 << free) - 1) as u8);
  }
  out
}

/// A request whose field section takes `bytes` octets in `lines` lines once it is decoded:
/// its HEADERS frame, and its fields. The last value is Huffman-coded if `huffman` says so,
/// and with `dynamic` one line is the first entry of the table.
fn sized_request(bytes: usize, lines: usize, huffman: bool, dynamic: bool) -> (Vec<u8>, Fields) {
  let mut section = std::vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a'];
  let mut fields = owned(&[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "a"),
  ]);
  if dynamic {
    // Required Insert Count 1 and Base 1, then the entry.
    section[0] = 0x02;
    section.push(0x80);
    fields.extend(owned(&[FIRST]));
  }
  while fields.len() + 1 < lines {
    section.extend_from_slice(&[0x23, b'x', b'-', b'b', 0x01, b'c']);
    fields.extend(owned(&[("x-b", "c")]));
  }
  let size = |fields: &Fields| -> usize {
    fields
      .iter()
      .map(|(name, value)| name.len() + value.len() + 32)
      .sum()
  };
  let rest = bytes - size(&fields) - ("x-a".len() + 32);
  section.extend_from_slice(&[0x23, b'x', b'-', b'a']);
  if huffman {
    let value = huffman_a(rest);
    integer(&mut section, 0x80, 7, value.len());
    section.extend_from_slice(&value);
  } else {
    integer(&mut section, 0x00, 7, rest);
    section.resize(section.len() + rest, b'a');
  }
  fields.push(("x-a".to_string(), std::vec![b'a'; rest]));
  assert_eq!((size(&fields), fields.len()), (bytes, lines));
  (headers_frame_from_qpack(&section), fields)
}

/// Reads `frame` on a fresh server in pieces of `step` octets.
fn serve_in_pieces(limits: Limits, dynamic: bool, frame: &[u8], step: usize) -> Vec<Got> {
  let mut s = serving(if dynamic { with_table(limits) } else { limits });
  if dynamic {
    insert(&mut s, FIRST);
    drain_transmits(&mut s);
  }
  let mut scratch = std::vec![0u8; limits.max_field_section_bytes()];
  let mut got = Vec::new();
  for piece in frame.chunks(step) {
    let taken = read_into(&mut s, REQUEST, piece, &mut scratch, &mut got);
    assert_eq!(taken, Ok(piece.len()));
  }
  assert!(!s.is_failed());
  let quiet = sent(&mut s).iter().all(|(kind, _)| {
    // The dynamic table has an acknowledgement or a cancellation to send.
    dynamic && *kind == StreamKind::Existing(our_decoder::<Server>())
  });
  assert!(quiet, "the driver ends the stream");
  got
}

#[test]
fn limits_are_exact() {
  let sizes: &[usize] = if cfg!(miri) {
    &[1_024]
  } else {
    &[1_024, 16_384, 65_536, 1_048_576]
  };
  for &bytes in sizes {
    let limits = Limits::new().with_max_field_section(bytes, 4_096);
    // One octet at a time takes a while for the largest.
    let step = if bytes > 65_536 { 4_093 } else { 1 };
    for size in [bytes - 1, bytes, bytes + 1] {
      for (huffman, dynamic) in [(false, false), (false, true), (true, false), (true, true)] {
        let (frame, fields) = sized_request(size, 8, huffman, dynamic);
        let want = if size > bytes {
          std::vec![Got::TooLarge]
        } else {
          std::vec![Got::Request(fields)]
        };
        for step in [frame.len(), step] {
          let got = serve_in_pieces(limits, dynamic, &frame, step);
          assert!(
            got == want,
            "{size} of {bytes} octets, huffman={huffman} dynamic={dynamic} step={step}"
          );
        }
      }
    }
  }
  let (counts, size): (&[usize], _) = if cfg!(miri) {
    (&[16], 2_000)
  } else {
    (&[16, 512, 4_096], 200_000)
  };
  for &lines in counts {
    let limits = Limits::new().with_max_field_section(1_048_576, lines);
    for count in [lines - 1, lines, lines + 1] {
      for (huffman, dynamic) in [(false, false), (true, true)] {
        let (frame, fields) = sized_request(size, count, huffman, dynamic);
        let got = serve_in_pieces(limits, dynamic, &frame, frame.len());
        let want = if count > lines {
          std::vec![Got::TooLarge]
        } else {
          std::vec![Got::Request(fields)]
        };
        assert!(got == want, "{count} of {lines} lines, dynamic={dynamic}");
      }
    }
  }
}

#[test]
fn a_scratch_that_is_too_short_makes_a_head_too_large() {
  let (frame, fields) = sized_request(1_000, 5, true, false);
  let value = fields.last().expect("the long field").1.len();
  for (scratch, fits) in [(value - 1, false), (value, true)] {
    let mut s = serving(Limits::new());
    let mut scratch = std::vec![0u8; scratch];
    let mut got = Vec::new();
    let taken = read_into(&mut s, REQUEST, &frame, &mut scratch, &mut got);
    assert_eq!(taken, Ok(frame.len()));
    let want = if fits {
      Got::Request(fields.clone())
    } else {
      Got::TooLarge
    };
    assert_eq!(got, [want]);
  }
}

/// A frame header.
fn header(ty: FrameType, len: u64) -> Vec<u8> {
  let mut buf = [0u8; 16];
  let n = crate::frame::encode_header(ty, len, &mut buf).expect("a frame header");
  buf.get(..n).expect("within the buffer").to_vec()
}

#[test]
fn a_length_is_no_promise() {
  for limits in [Limits::new(), with_table(Limits::new())] {
    // The whole limit is announced, and one octet of it comes.
    let mut s = serving(limits);
    let mut octets = header(FrameType::Headers, 65_536);
    octets.push(0);
    assert_eq!(
      read(&mut s, REQUEST, &octets),
      Ok((Vec::new(), octets.len()))
    );
    let held = s.stream_held_capacity(REQUEST).expect("a live stream");
    assert!(held <= 16, "{held} octets for one that has come");
    // One more is refused before a single octet of it is here.
    let mut s = serving(limits);
    let octets = header(FrameType::Headers, 65_537);
    assert_eq!(
      read(&mut s, REQUEST, &octets),
      Ok((std::vec![Got::TooLarge], octets.len()))
    );
    assert_eq!(s.stream_held_capacity(REQUEST), Some(0));
  }
}

#[test]
fn a_stream_holds_nothing_between_its_sections() {
  let mut c = started::<Client>(Limits::new(), &[]);
  c.open_request(REQUEST, &GET_REQUEST[..])
    .expect("a request");
  drain_transmits(&mut c);
  let mut stream = request_headers_frame(&[(":status", "103")]);
  stream.extend_from_slice(&request_headers_frame(&[(":status", "200")]));
  stream.extend_from_slice(&data_frame_bytes(b"body"));
  let trailers = request_headers_frame(&[("x-check", "ok")]);
  let mut got = Vec::new();
  let mut scratch = [0u8; 64];
  for octet in stream.iter().chain(&trailers) {
    let octet = core::slice::from_ref(octet);
    read_into(&mut c, REQUEST, octet, &mut scratch, &mut got).expect("a good stream");
    if matches!(got.last(), Some(Got::Data(_) | Got::Trailers(_))) {
      let sections = matches!(got.last(), Some(Got::Trailers(_)));
      let held = c.stream_held_capacity(REQUEST).expect("a live stream");
      assert!(held == 0 || (!sections && held <= 2 * trailers.len()));
    }
  }
  assert_eq!(
    got,
    [
      Got::Interim(owned(&[(":status", "103")])),
      Got::Response(owned(&[(":status", "200")])),
      Got::Data(b"body".to_vec()),
      Got::Trailers(owned(&[("x-check", "ok")])),
    ]
  );
  assert_eq!(c.stream_held_capacity(REQUEST), Some(0));
}

/// The announced limits are those that are enforced, and the default ones are the numbers
/// that a connection always had.
#[test]
fn what_is_announced_is_enforced() {
  for (limits, bytes) in [
    (Limits::new(), 65_536u64),
    (Limits::new().with_max_field_section(16_384, 100), 16_384),
    (Limits::new().with_max_field_section(1, 1), 1_024),
    (
      Limits::new().with_max_field_section(usize::MAX, 512),
      1_048_576,
    ),
  ] {
    let mut c = Connection::<Client, General>::new(limits);
    c.start().expect("start");
    let setup = c.poll_transmit().expect("the control stream");
    let settings = setup.bytes().get(3..).expect("a type, and a frame header");
    let settings = Settings::decode_payload(settings).expect("our SETTINGS");
    assert_eq!(settings.max_field_section_size(), Some(bytes));
    // The first section that is refused has one octet more.
    let bytes = usize::try_from(bytes).expect("up to a mebibyte");
    if bytes > 65_536 && cfg!(miri) {
      continue;
    }
    for size in [bytes, bytes + 1] {
      let (frame, _) = sized_request(size, 5, false, false);
      let got = serve_in_pieces(limits, false, &frame, frame.len());
      assert_eq!(got == [Got::TooLarge], size > bytes);
    }
  }
}

/// What a request can go on with after a head that was too large: the rest of the section,
/// and then anything.
fn tails() -> [Vec<u8>; 3] {
  let mut body = std::vec![0u8; 70_000];
  body.extend_from_slice(&data_frame_bytes(b"a body"));
  body.extend_from_slice(&request_headers_frame(&[("x-check", "ok")]));
  [Vec::new(), body, std::vec![0xff; 300]]
}

#[test]
fn a_server_can_answer_431() {
  for limits in [Limits::new(), with_table(Limits::new())] {
    for tail in tails() {
      for ends_first in [false, true] {
        let mut s = serving(limits);
        assert_eq!(
          read(&mut s, REQUEST, &header(FrameType::Headers, 65_537)).map(|(got, _)| got),
          Ok(std::vec![Got::TooLarge])
        );
        let rest = |s: &mut Connection<Server, General>| {
          for piece in tail.chunks(1_000) {
            assert_eq!(read(s, REQUEST, piece), Ok((Vec::new(), piece.len())));
          }
          assert_eq!(s.handle_stream_fin(REQUEST), Err(Error::Closed));
        };
        if ends_first {
          rest(&mut s);
        }
        let mut answer = Vec::new();
        assert_eq!(
          s.send_response_into(REQUEST, &[(":status", "431")][..], true, &mut answer),
          Ok(())
        );
        let end = s.start_data(REQUEST, 0, true).expect("the end");
        assert!(end.is_empty() && end.end_stream() && end.header().is_empty());
        if !ends_first {
          assert!(!s.stream_is_gone(REQUEST), "the request still comes");
          rest(&mut s);
        }
        assert!(s.stream_is_gone(REQUEST));
        assert!(!s.is_failed());

        let mut c = started::<Client>(Limits::new(), &[]);
        c.open_request(REQUEST, &GET_REQUEST[..])
          .expect("a request");
        assert_eq!(
          read(&mut c, REQUEST, &answer),
          Ok((
            std::vec![Got::Response(owned(&[(":status", "431")]))],
            answer.len()
          ))
        );
        assert_eq!(c.handle_stream_fin(REQUEST), Ok(()));
      }
    }
  }
}

/// Gives a connection a head that is too large on the request stream.
fn after_too_large<Ro: Role>(limits: Limits) -> Connection<Ro, General> {
  let mut c = started::<Ro>(limits, &[]);
  let _ = c.provide_stream(StreamRole::Request, REQUEST);
  let head = header(FrameType::Headers, 65_537);
  assert_eq!(
    read(&mut c, REQUEST, &head),
    Ok((std::vec![Got::TooLarge], head.len()))
  );
  c
}

fn nothing_comes_after_too_large<Ro: Role>() {
  for limits in [Limits::new(), with_table(Limits::new())] {
    // The peer's encoder learns that we read no more, once.
    let cancelled = if limits.qpack_table() > 0 {
      std::vec![(StreamKind::Existing(our_decoder::<Ro>()), std::vec![0x40u8])]
    } else {
      Vec::new()
    };
    let abort = |out: Vec<(StreamKind, Vec<u8>)>| -> Vec<StreamKind> {
      let decoder = StreamKind::Existing(our_decoder::<Ro>());
      let kinds = out.into_iter().map(|(kind, _)| kind);
      kinds.filter(|kind| *kind != decoder).collect()
    };
    for tail in tails() {
      let mut c = after_too_large::<Ro>(limits);
      for piece in tail.chunks(1_000) {
        assert_eq!(read(&mut c, REQUEST, piece), Ok((Vec::new(), piece.len())));
      }
      assert_eq!(c.poll_event(), None);
      assert_eq!(sent(&mut c), cancelled);
      // The end of the peer's half, and the reset of ours.
      assert_eq!(c.handle_stream_fin(REQUEST), Err(Error::Closed));
      assert_eq!(c.poll_event(), None);
      assert_eq!(sent(&mut c), Vec::new());
      c.reset_stream(REQUEST, 7);
      let reset = StreamKind::ResetStream {
        id: REQUEST,
        code: 7,
      };
      assert_eq!(sent(&mut c), std::vec![(reset, Vec::new())]);
      assert!(c.stream_is_gone(REQUEST) && !c.is_failed());
    }
    // The driver ends both halves.
    let mut c = after_too_large::<Ro>(limits);
    c.reset_stream(REQUEST, 7);
    let stop = StreamKind::StopSending {
      id: REQUEST,
      code: 7,
    };
    let reset = StreamKind::ResetStream {
      id: REQUEST,
      code: 7,
    };
    let out = sent(&mut c);
    assert_eq!(out.len(), 2 + cancelled.len(), "{out:?}");
    assert_eq!(abort(out), [reset, stop]);
    // Or the peer's half alone, and later its own.
    let mut c = after_too_large::<Ro>(limits);
    c.stop_receiving(REQUEST, 7);
    let out = sent(&mut c);
    assert_eq!(out.len(), 1 + cancelled.len(), "{out:?}");
    assert_eq!(abort(out), [stop]);
    c.reset_stream(REQUEST, 7);
    assert_eq!(sent(&mut c), std::vec![(reset, Vec::new())]);
    // The peer gives the request up: no event says so, and our half goes with it.
    let mut c = after_too_large::<Ro>(limits);
    c.handle_stream_reset(REQUEST, H3Error::RequestCancelled.code());
    assert_eq!(c.poll_event(), None);
    let out = sent(&mut c);
    assert_eq!(out.len(), 1 + cancelled.len(), "{out:?}");
    assert_eq!(
      abort(out),
      [StreamKind::ResetStream {
        id: REQUEST,
        code: H3Error::RequestCancelled.code(),
      }]
    );
    assert!(c.stream_is_gone(REQUEST) && !c.is_failed());
  }
}

#[test]
fn after_too_large_nothing_comes() {
  nothing_comes_after_too_large::<Server>();
  nothing_comes_after_too_large::<Client>();
}

#[test]
fn a_datagram_behind_a_large_head_is_dropped() {
  // Nobody knows whether the request had to do with datagrams.
  let mut s = Connection::<Server, General>::new(Limits::new());
  s.enable_h3_datagram(1200).expect("before start");
  s.set_peer_max_datagram_size(Some(1200));
  let _ = start_and_open_setup(&mut s, 3);
  let settings = peer_control_settings(&[0x33, 0x01]);
  assert_eq!(feed_control(&mut s, &settings), Ok(()));
  let _ = s.provide_stream(StreamRole::Request, REQUEST);
  let head = header(FrameType::Headers, 65_537);
  assert_eq!(
    read(&mut s, REQUEST, &head).map(|(got, _)| got),
    Ok(std::vec![Got::TooLarge])
  );
  drain_transmits(&mut s);
  let datagram = [0x00, b'x'];
  assert!(matches!(s.handle_datagram(&datagram), Ok(None)));
  let mut answer = Vec::new();
  s.send_response_into(REQUEST, &[(":status", "431")][..], true, &mut answer)
    .expect("an answer");
  assert!(matches!(s.handle_datagram(&datagram), Ok(None)));
  assert_eq!(sent(&mut s), Vec::new(), "the answer goes on");
  assert!(s.start_data(REQUEST, 0, true).is_ok());
}

#[test]
fn every_leading_section_can_be_too_large() {
  // The first section is read when it is whole, the later ones when they are validated.
  let large = |name: &str| {
    let mut section = std::vec![0x00, 0x00];
    let mut line = [0u8; 64];
    let n = qpack::encode_field_section([(":status", name)].into_iter(), &mut line).expect("fits");
    section.extend_from_slice(line.get(2..n).expect("behind the prefix"));
    for _ in 0..16 {
      section.extend_from_slice(&[0x23, b'x', b'-', b'b', 0x01, b'c']);
    }
    headers_frame_from_qpack(&section)
  };
  let limits = Limits::new().with_max_field_section(65_536, 16);
  let interim = request_headers_frame(&[(":status", "103")]);
  let read_before = Got::Interim(owned(&[(":status", "103")]));
  for (before, large) in [
    (0, large("200")),
    (0, large("103")),
    (1, large("200")),
    (2, large("103")),
  ] {
    let mut c = started::<Client>(limits, &[]);
    c.open_request(REQUEST, &GET_REQUEST[..])
      .expect("a request");
    drain_transmits(&mut c);
    let mut stream = interim.repeat(before);
    stream.extend_from_slice(&large);
    stream.extend_from_slice(b"anything");
    let mut want = std::vec![read_before.clone(); before];
    want.push(Got::TooLarge);
    assert_eq!(read(&mut c, REQUEST, &stream), Ok((want, stream.len())));
    assert_eq!(sent(&mut c), Vec::new());
    assert!(!c.is_failed());
  }
}

#[test]
fn a_large_head_that_nobody_reads_resets_the_stream() {
  let code = H3Error::ExcessiveLoad.code();
  let (large, _) = sized_request(1_025, 5, false, false);
  let limits = Limits::new().with_max_field_section(1_024, 100);
  for head in [header(FrameType::Headers, 1_025), large] {
    let mut s = serving(limits);
    let mut scratch = [0u8; 64];
    drop(
      s.handle_stream(REQUEST, &head, &mut scratch)
        .expect("frames"),
    );
    let kinds: Vec<_> = sent(&mut s).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(
      kinds,
      [
        StreamKind::ResetStream { id: REQUEST, code },
        StreamKind::StopSending { id: REQUEST, code },
      ]
    );
    assert!(s.stream_is_gone(REQUEST) && !s.is_failed());
  }
}

#[test]
fn other_sections_stay_as_they_are() {
  let too_large = Err(Error::Protocol(H3Error::ExcessiveLoad));
  let code = H3Error::ExcessiveLoad.code();
  let large = header(FrameType::Headers, 65_537);
  let aborted = |out: Vec<(StreamKind, Vec<u8>)>| -> Vec<StreamKind> {
    out.into_iter().map(|(kind, _)| kind).collect()
  };
  // Trailers.
  let mut s = serving(Limits::new());
  let mut request = request_headers_frame(&GET_REQUEST);
  request.extend_from_slice(&large);
  assert_eq!(read(&mut s, REQUEST, &request), too_large);
  assert_eq!(
    aborted(sent(&mut s)),
    [
      StreamKind::ResetStream { id: REQUEST, code },
      StreamKind::StopSending { id: REQUEST, code },
    ]
  );
  assert!(!s.is_failed());
  // A promise.
  let mut c = started::<Client>(Limits::new(), &[]);
  c.set_max_push_id(4).expect("push is on");
  c.open_request(REQUEST, &GET_REQUEST[..])
    .expect("a request");
  drain_transmits(&mut c);
  let mut promise = [0u8; 16];
  let n = crate::frame::encode_header_raw(0x05, 65_536 + 9, &mut promise).expect("a header");
  assert_eq!(
    read(&mut c, REQUEST, promise.get(..n).expect("within")),
    too_large
  );
  assert_eq!(
    aborted(sent(&mut c)),
    [
      StreamKind::ResetStream { id: REQUEST, code },
      StreamKind::StopSending { id: REQUEST, code },
    ]
  );
  // A pushed answer.
  let push = StreamId::new(15);
  let mut stream = std::vec![0x01, 0x00];
  stream.extend_from_slice(&large);
  assert_eq!(read(&mut c, push, &stream), too_large);
  assert_eq!(
    aborted(sent(&mut c)),
    [StreamKind::StopSending { id: push, code }]
  );
  assert!(!c.is_failed());
  // The tunnel.
  let mut s = Connection::<Server>::new(Limits::new());
  let _ = start_and_open_setup(&mut s, 3);
  let _ = s.provide_stream(StreamRole::Request, REQUEST);
  assert_eq!(read(&mut s, REQUEST, &large), too_large);
  assert!(s.is_failed());
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::ExcessiveLoad))
  );
}

/// A field section of the peer's encoder that refers to the first `entries` of its table:
/// `plain` lines, and then those entries.
fn section_with(plain: &[(&str, &str)], entries: u8) -> Vec<u8> {
  let mut buf = [0u8; 256];
  let n = qpack::encode_field_section(plain.iter().copied(), &mut buf).expect("a small section");
  let mut section = buf.get(..n).expect("within the buffer").to_vec();
  if entries > 0 {
    // The Base is the Required Insert Count, and the entries count back from it.
    section[0] = entries + 1;
    section.extend((0..entries).rev().map(|entry| 0x80 | entry));
  }
  headers_frame_from_qpack(&section)
}

/// The request stream of `a_section_that_waits_takes_nothing_behind_it`: a head and trailers
/// that refer to the table if `dynamic` says so, a body, and an extension frame behind. The
/// second value is where each section ends.
fn waiting_stream(body: &[u8], dynamic: bool) -> (Vec<u8>, [usize; 2]) {
  let table = |entries: u8, more: &[(&'static str, &'static str)]| {
    let mut plain = more.to_vec();
    if !dynamic {
      plain.extend([FIRST, SECOND].iter().take(usize::from(entries)));
    }
    section_with(&plain, if dynamic { entries } else { 0 })
  };
  let mut stream = table(1, &GET_REQUEST);
  let head = stream.len();
  stream.extend_from_slice(&data_frame_bytes(body));
  stream.extend_from_slice(&table(2, &[("x-check", "ok")]));
  let trailers = stream.len();
  stream.extend_from_slice(&[0x21, 0x03, 1, 2, 3]);
  (stream, [head, trailers])
}

#[test]
fn a_section_that_waits_takes_nothing_behind_it() {
  let sizes: &[usize] = if cfg!(miri) { &[3] } else { &[1, 100, 16_384] };
  for &size in sizes {
    let body: Vec<u8> = (0..size).map(|n| n as u8).collect();
    let (plain, _) = waiting_stream(&body, false);
    let mut static_core = serving(Limits::new());
    let (want, taken) = read(&mut static_core, REQUEST, &plain).expect("a good request");
    assert_eq!((want.len(), taken), (3, plain.len()));

    let (stream, ends) = waiting_stream(&body, true);
    for cut in (0..=stream.len()).filter(|cut| size < 1_000 || cut % 1_021 < 3) {
      let mut s = serving(with_table(Limits::new()));
      let mut table = [FIRST, SECOND].into_iter();
      let mut ends = ends.into_iter();
      let mut got = Vec::new();
      let mut scratch = [0u8; 256];
      // What the driver holds of the stream: from here on.
      let mut from = 0;
      let mut upto = cut;
      loop {
        let given = stream.get(from..upto).expect("within the stream");
        from += read_into(&mut s, REQUEST, given, &mut scratch, &mut got).expect("a good stream");
        if s.is_stream_blocked(REQUEST) {
          assert_eq!(
            Some(from),
            ends.next(),
            "taken up to the end of the section"
          );
          assert_eq!(
            read(&mut s, REQUEST, b"more"),
            Err(Error::Blocked),
            "nothing is taken while it waits"
          );
          assert_eq!(s.handle_stream_fin(REQUEST), Err(Error::Blocked));
          assert_eq!(s.poll_event(), None);
          insert(
            &mut s,
            table.next().expect("no more than two sections wait"),
          );
          assert_eq!(s.poll_event(), Some(Event::StreamUnblocked(REQUEST)));
          assert_eq!(s.poll_event(), None);
          assert!(!s.is_stream_blocked(REQUEST));
        } else if upto < stream.len() {
          assert_eq!(from, upto, "all is taken unless the stream waits");
          upto = stream.len();
        } else {
          break;
        }
      }
      assert_eq!((from, ends.next()), (stream.len(), None));
      assert_eq!(got, want, "cut at {cut}");
      assert_eq!(s.handle_stream_fin(REQUEST), Ok(()));
      assert_eq!(s.stream_held_capacity(REQUEST), Some(0));
    }
  }
}

#[test]
fn a_waiting_section_goes_on_with_nothing() {
  // The driver has no more octets, and the head comes out all the same.
  let mut s = serving(with_table(Limits::new()));
  let head = section_with(&GET_REQUEST, 1);
  assert_eq!(read(&mut s, REQUEST, &head), Ok((Vec::new(), head.len())));
  insert(&mut s, FIRST);
  let mut want = owned(&GET_REQUEST);
  want.extend(owned(&[FIRST]));
  assert_eq!(
    read(&mut s, REQUEST, &[]),
    Ok((std::vec![Got::Request(want)], 0))
  );
}

/// A PRIORITY_UPDATE of the peer for request stream `id`.
fn update(id: u64) -> (Vec<u8>, Event) {
  let update = PriorityUpdate::for_request(
    StreamId::new(id),
    Priority::new((id % 8) as u8, false).expect("an urgency"),
  );
  let mut buf = [0u8; 32];
  let n = frame::encode_priority_update(update.target(), update.priority(), &mut buf)
    .expect("a small frame");
  (
    buf.get(..n).expect("within the buffer").to_vec(),
    Event::PriorityUpdate(update),
  )
}

#[test]
fn an_event_without_a_place_keeps_its_frame_back() {
  let control = StreamId::new(2);
  // The client's control stream from its first octet: SETTINGS, nine updates, a GOAWAY that
  // has its own place, and one more update.
  let updates: Vec<_> = (0..10).map(|n| update(400 * n)).collect();
  let mut octets = peer_control_settings(&[]);
  let mut begins = Vec::new();
  for (n, (frame, _)) in updates.iter().enumerate() {
    if n == 9 {
      octets.extend_from_slice(&[0x07, 0x01, 0x03]);
    }
    begins.push(octets.len());
    octets.extend_from_slice(frame);
  }
  for places in [1, 2, 8, 9] {
    for cut in (0..=octets.len()).step_by(if cfg!(miri) { 11 } else { 1 }) {
      let mut s = Connection::<Server, General>::new(Limits::new().with_max_events(places));
      let _ = start_and_open_setup(&mut s, 3);
      let mut events = Vec::new();
      let (mut from, mut upto) = (0, cut);
      loop {
        let given = octets.get(from..upto).expect("within the stream");
        let (got, taken) = read(&mut s, control, given).expect("a good control stream");
        assert_eq!(got, Vec::new());
        from += taken;
        let full = from < upto;
        let before = events.len();
        while let Some(event) = s.poll_event() {
          events.push(event);
        }
        if full {
          // It stops in front of a frame, whose first octets may have come before.
          let stands = |begin: &usize| (*begin..begin + 5).contains(&from);
          assert!(begins.iter().any(stands), "{places} places, cut at {cut}");
          let is_update = |event: &&Event| matches!(event, Event::PriorityUpdate(_));
          assert_eq!(
            events.iter().skip(before).filter(is_update).count(),
            places,
            "it stops when every place is taken"
          );
        } else if upto < octets.len() {
          upto = octets.len();
        } else {
          break;
        }
      }
      // Every event has come once, and the updates in their order.
      assert_eq!(
        events
          .iter()
          .filter(|event| **event == Event::GoAway(3))
          .count(),
        1
      );
      events.retain(|event| *event != Event::GoAway(3));
      assert!(
        events.iter().eq(updates.iter().map(|(_, event)| event)),
        "{places} places, cut at {cut}: {events:?}"
      );
      assert!(s.peer_settings().is_some());
    }
  }
}

#[test]
fn aborts_have_their_places() {
  for places in [4u64, 9] {
    let limits = Limits::new().with_max_aborts(places as usize);
    for aborts in [places, places + 1] {
      let mut s = started::<Server>(limits, &[]);
      for n in 0..aborts {
        let id = StreamId::new(4 * n);
        let _ = s.provide_stream(StreamRole::Request, id);
        s.reset_stream(id, 7);
      }
      assert_eq!(s.is_failed(), aborts > places, "{aborts} of {places}");
      if aborts == places {
        assert_eq!(sent(&mut s).len() as u64, 2 * aborts);
      }
    }
  }
}

mod cut {
  use super::*;
  use proptest::prelude::*;

  /// A part of a request stream, legal there or not.
  #[derive(Debug, Clone)]
  enum Part {
    /// A HEADERS frame of a request, or of trailers, that refers to so many entries of the
    /// table and has a value of so many octets.
    Section {
      trailers: bool,
      entries: u8,
      fill: usize,
    },
    Data(usize),
    Extension(usize),
    Octets(Vec<u8>),
  }

  fn part() -> impl Strategy<Value = Part> {
    let fill = prop_oneof![0usize..200, 900usize..1_100, 1_800usize..2_200];
    prop_oneof![
      6 => (any::<bool>(), 0u8..=3, fill).prop_map(|(trailers, entries, fill)| Part::Section {
        trailers,
        entries,
        fill,
      }),
      4 => (0usize..300).prop_map(Part::Data),
      1 => (0usize..100).prop_map(Part::Extension),
      1 => proptest::collection::vec(any::<u8>(), 0..8).prop_map(Part::Octets),
    ]
  }

  fn stream(parts: &[Part]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
      match part {
        Part::Section {
          trailers,
          entries,
          fill,
        } => {
          let mut frame = section_with(if *trailers { &[] } else { &GET_REQUEST }, *entries);
          let (_, header) = crate::frame::decode_header(&frame).expect("a frame");
          let mut section = frame.split_off(frame.len() - header.length() as usize);
          section.extend_from_slice(&[0x23, b'x', b'-', b'a']);
          integer(&mut section, 0x00, 7, *fill);
          section.resize(section.len() + fill, b'a');
          out.extend_from_slice(&headers_frame_from_qpack(&section));
        }
        Part::Data(len) => out.extend_from_slice(&data_frame_bytes(&std::vec![b'd'; *len])),
        Part::Extension(len) => {
          out.push(0x21);
          out.extend_from_slice(&header(FrameType::Data, *len as u64)[1..]);
          out.resize(out.len() + len, 0);
        }
        Part::Octets(octets) => out.extend_from_slice(octets),
      }
    }
    out
  }

  /// What a server makes of `octets` in pieces of `step`: its driver gives again what was not
  /// taken, and the peer's encoder has two entries for it when it waits.
  fn outcome(limits: Limits, octets: &[u8], step: usize) -> (Vec<Got>, Option<Error>, usize) {
    let mut s = serving(limits);
    let mut table = [FIRST, SECOND].into_iter();
    let mut scratch = std::vec![0u8; limits.max_field_section_bytes()];
    let mut got = Vec::new();
    let (mut from, mut upto) = (0, 0);
    while from < octets.len() {
      if s.is_stream_blocked(REQUEST) {
        let Some(field) = table.next() else {
          break;
        };
        insert(&mut s, field);
        continue;
      }
      if from == upto {
        upto = octets.len().min(upto + step);
      }
      let given = octets.get(from..upto).expect("within the stream");
      match read_into(&mut s, REQUEST, given, &mut scratch, &mut got) {
        Ok(taken) => from += taken,
        Err(e) => return (got, Some(e), from),
      }
      assert!(from == upto || s.is_stream_blocked(REQUEST));
    }
    (got, None, from)
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 4 } else { 512 }))]

    /// How the octets of a stream are cut changes nothing of what comes out, whatever the
    /// limits are and however often a field section has to wait.
    #[test]
    fn the_cut_changes_nothing(
      parts in proptest::collection::vec(part(), 1..=(if cfg!(miri) { 3 } else { 6 })),
      bytes in prop_oneof![Just(1_024usize), 1_024usize..3_000],
      table in prop_oneof![Just(0usize), Just(4096)],
      blocked in 0u64..=2,
      step in 1usize..=40,
    ) {
      let limits = Limits::new()
        .with_max_field_section(bytes, 16)
        .with_qpack(table, blocked, 0);
      let octets = stream(&parts);
      let (whole, error, at) = outcome(limits, &octets, octets.len().max(1));
      let (pieces, same_error, same_at) = outcome(limits, &octets, step);
      prop_assert_eq!(&whole, &pieces);
      prop_assert_eq!(&error, &same_error);
      // Without an error both have taken the same octets.
      if error.is_none() {
        prop_assert_eq!(at, same_at);
      }
    }
  }
}
