//! Row 6f: HTTP/2 frame header and full-frame decoding across 1,000 consecutive
//! wire frames covering all RFC 9113 and RFC 9218 frame kinds.

use std::hint::black_box;

use bench_common::fixtures::{FNV_OFFSET, fnv1a_byte, fnv1a_bytes};
use bench_common::{BenchCase, CaseMeta};
use h2_proto::{
  DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN, Limits, StreamId,
  frame::{
    self, encode_continuation, encode_data, encode_goaway, encode_headers, encode_ping,
    encode_priority, encode_priority_update, encode_push_promise, encode_rst_stream,
    encode_settings, encode_settings_ack, encode_window_update,
  },
};

const FRAME_COUNT: usize = 1_000;

struct FrameCorpus {
  wire: Vec<u8>,
  header_hash: u64,
  header_hash_no_push_flags: u64,
  frame_count: usize,
}

#[inline]
fn hash_frame_header(mut h: u64, length: u32, frame_type: u8, flags: u8, stream_id: u32) -> u64 {
  h = fnv1a_bytes(h, &length.to_be_bytes());
  h = fnv1a_byte(h, frame_type);
  h = fnv1a_byte(h, flags);
  fnv1a_bytes(h, &stream_id.to_be_bytes())
}

fn build_frame_corpus() -> FrameCorpus {
  let mut wire = Vec::with_capacity(FRAME_COUNT * 40);
  let mut tmp = [0u8; 256];
  let sid = StreamId::new(1).expect("stream 1");
  let promised = StreamId::new(2).expect("stream 2");
  let dep = StreamId::new(3).expect("stream 3");
  let settings = Limits::for_server().to_settings(false);
  let prio = h2_proto::frame::PrioritySpec::new(false, dep, 15);
  let mut header_hash = FNV_OFFSET;
  let mut header_hash_no_push_flags = FNV_OFFSET;

  for i in 0..FRAME_COUNT {
    let n = match i % 12 {
      0 => encode_data(sid, b"0123456789abcdef0123456789abcdef", false, &mut tmp).expect("data"),
      1 => encode_headers(
        sid,
        &[0x82, 0x86, 0x84, 0x41, 0x03, b'a', b'p', b'i'],
        false,
        false,
        None,
        &mut tmp,
      )
      .expect("headers"),
      2 => encode_continuation(sid, &[0x82, 0x86], true, &mut tmp).expect("continuation"),
      3 => encode_priority(sid, prio, &mut tmp).expect("priority"),
      4 => encode_rst_stream(sid, h2_proto::H2Error::Cancel, &mut tmp).expect("rst_stream"),
      5 => encode_settings(&settings, &mut tmp).expect("settings"),
      6 => encode_settings_ack(&mut tmp).expect("settings_ack"),
      7 => encode_push_promise(sid, promised, &[0x82, 0x86, 0x84], true, &mut tmp)
        .expect("push_promise"),
      8 => encode_ping(b"PERFPING", false, &mut tmp).expect("ping"),
      9 => encode_goaway(sid, h2_proto::H2Error::NoError, b"bye", &mut tmp).expect("goaway"),
      10 => encode_window_update(sid, 16_384, &mut tmp).expect("window_update"),
      _ => encode_priority_update(sid, b"u=1, i", &mut tmp).expect("priority_update"),
    };
    let len = u32::from_be_bytes([0, tmp[0], tmp[1], tmp[2]]);
    let ty = tmp[3];
    let fl = tmp[4];
    let st = u32::from_be_bytes([tmp[5], tmp[6], tmp[7], tmp[8]]) & 0x7fff_ffff;
    header_hash = hash_frame_header(header_hash, len, ty, fl, st);
    let fl_no_push = if ty == 0x05 { 0 } else { fl };
    header_hash_no_push_flags =
      hash_frame_header(header_hash_no_push_flags, len, ty, fl_no_push, st);
    wire.extend_from_slice(&tmp[..n]);
  }

  FrameCorpus {
    wire,
    header_hash,
    header_hash_no_push_flags,
    frame_count: FRAME_COUNT,
  }
}

fn h2_kind_to_code(kind: h2::frame::Kind, raw_byte: u8) -> u8 {
  match kind {
    h2::frame::Kind::Data => 0x00,
    h2::frame::Kind::Headers => 0x01,
    h2::frame::Kind::Priority => 0x02,
    h2::frame::Kind::Reset => 0x03,
    h2::frame::Kind::Settings => 0x04,
    h2::frame::Kind::PushPromise => 0x05,
    h2::frame::Kind::Ping => 0x06,
    h2::frame::Kind::GoAway => 0x07,
    h2::frame::Kind::WindowUpdate => 0x08,
    h2::frame::Kind::Continuation => 0x09,
    h2::frame::Kind::Unknown => raw_byte,
  }
}

fn ntex_kind_to_code(kind: ntex_h2::frame::Kind, raw_byte: u8) -> u8 {
  match kind {
    ntex_h2::frame::Kind::Data => 0x00,
    ntex_h2::frame::Kind::Headers => 0x01,
    ntex_h2::frame::Kind::Priority => 0x02,
    ntex_h2::frame::Kind::Reset => 0x03,
    ntex_h2::frame::Kind::Settings => 0x04,
    ntex_h2::frame::Kind::Ping => 0x06,
    ntex_h2::frame::Kind::GoAway => 0x07,
    ntex_h2::frame::Kind::WindowUpdate => 0x08,
    ntex_h2::frame::Kind::Continuation => 0x09,
    ntex_h2::frame::Kind::Unknown => raw_byte,
  }
}

pub fn build_frame_cases() -> Vec<BenchCase> {
  let corpus = build_frame_corpus();
  let input_bytes = corpus.wire.len();
  let mut out = Vec::new();
  let wid = "6f_frames";
  let wlabel = "6f. H2 Frames (1,000 frame heads)";

  // 1. h2-proto::frame::decode_header (9-octet header)
  {
    let wire_check = corpus.wire.clone();
    let expected_hash = corpus.header_hash;
    let expected_count = corpus.frame_count;
    let wire_run = corpus.wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_frame_header",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::frame::decode_header",
        is_fulmar: true,
        fulmar_variant: "header",
        is_reference_floor: false,
        scope_note: "parses 9-byte header: 24-bit length, FrameType, flags, masked 31-bit stream id",
      },
      check: Box::new(move || {
        let mut cur = wire_check.as_slice();
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        while !cur.is_empty() {
          let hdr = frame::decode_header(cur).map_err(|e| format!("h2-proto header err: {e:?}"))?;
          h = hash_frame_header(
            h,
            hdr.length(),
            hdr.frame_type().code(),
            hdr.flags().bits(),
            hdr.stream_id().get(),
          );
          cur = &cur[FRAME_HEADER_LEN + hdr.length() as usize..];
          count += 1;
        }
        if count != expected_count || h != expected_hash {
          return Err(format!(
            "h2-proto header mismatch: count={count} hash={h:#x} != ({expected_count}, {expected_hash:#x})"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cur = black_box(wire_run.as_slice());
        let mut acc = 0u64;
        while !cur.is_empty() {
          let hdr = frame::decode_header(cur).expect("h2-proto decode_header");
          let len = hdr.length();
          acc = acc.wrapping_add(
            u64::from(len)
              + u64::from(hdr.frame_type().code())
              + u64::from(hdr.flags().bits())
              + u64::from(hdr.stream_id().get()),
          );
          cur = &cur[FRAME_HEADER_LEN + len as usize..];
        }
        acc
      }),
    });
  }

  // 2. h2::frame::Head::parse (+ 24-bit length read)
  {
    let wire_check = corpus.wire.clone();
    let expected_hash = corpus.header_hash;
    let expected_count = corpus.frame_count;
    let wire_run = corpus.wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_frame_header",
        contender_id: "h2",
        input_bytes,
        implementation: "h2::frame::Head::parse",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "parses type, flags, stream id (`Head::parse`) plus 24-bit length; unknown types map to Unknown",
      },
      check: Box::new(move || {
        let mut cur = wire_check.as_slice();
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        while !cur.is_empty() {
          let len = u32::from_be_bytes([0, cur[0], cur[1], cur[2]]);
          let head = h2::frame::Head::parse(cur);
          let ty = h2_kind_to_code(head.kind(), cur[3]);
          let sid: u32 = head.stream_id().into();
          h = hash_frame_header(h, len, ty, head.flag(), sid);
          cur = &cur[FRAME_HEADER_LEN + len as usize..];
          count += 1;
        }
        if count != expected_count || h != expected_hash {
          return Err(format!("h2 Head::parse mismatch: count={count} hash={h:#x}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cur = black_box(wire_run.as_slice());
        let mut acc = 0u64;
        while !cur.is_empty() {
          let len = u32::from_be_bytes([0, cur[0], cur[1], cur[2]]);
          let head = h2::frame::Head::parse(cur);
          let sid: u32 = head.stream_id().into();
          acc = acc.wrapping_add(
            u64::from(len) + u64::from(head.kind() as u8) + u64::from(head.flag()) + u64::from(sid),
          );
          cur = &cur[FRAME_HEADER_LEN + len as usize..];
        }
        acc
      }),
    });
  }

  // 3. ntex-h2::frame::Head::parse (+ 24-bit length read)
  {
    let wire_check = corpus.wire.clone();
    let expected_hash = corpus.header_hash;
    let expected_count = corpus.frame_count;
    let wire_run = corpus.wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_frame_header",
        contender_id: "ntex-h2",
        input_bytes,
        implementation: "ntex-h2::frame::Head::parse",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "parses type, flags, stream id (`Head::parse`) plus 24-bit length; PUSH_PROMISE/ext map to Unknown",
      },
      check: Box::new(move || {
        let mut cur = wire_check.as_slice();
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        while !cur.is_empty() {
          let len = u32::from_be_bytes([0, cur[0], cur[1], cur[2]]);
          let head = ntex_h2::frame::Head::parse(cur);
          let ty = ntex_kind_to_code(head.kind(), cur[3]);
          let sid: u32 = head.stream_id().into();
          h = hash_frame_header(h, len, ty, head.flag(), sid);
          cur = &cur[FRAME_HEADER_LEN + len as usize..];
          count += 1;
        }
        if count != expected_count || h != expected_hash {
          return Err(format!(
            "ntex-h2 Head::parse mismatch: count={count} hash={h:#x}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cur = black_box(wire_run.as_slice());
        let mut acc = 0u64;
        while !cur.is_empty() {
          let len = u32::from_be_bytes([0, cur[0], cur[1], cur[2]]);
          let head = ntex_h2::frame::Head::parse(cur);
          let sid: u32 = head.stream_id().into();
          acc = acc.wrapping_add(
            u64::from(len) + u64::from(head.kind() as u8) + u64::from(head.flag()) + u64::from(sid),
          );
          cur = &cur[FRAME_HEADER_LEN + len as usize..];
        }
        acc
      }),
    });
  }

  #[inline]
  fn fluke_type_flags(ft: fluke_h2_parse::FrameType) -> (u8, u8) {
    use fluke_h2_parse::FrameType as FT;
    match ft {
      FT::Data(f) => (0x0, f.bits()),
      FT::Headers(f) => (0x1, f.bits()),
      FT::Priority => (0x2, 0),
      FT::RstStream => (0x3, 0),
      FT::Settings(f) => (0x4, f.bits()),
      FT::PushPromise => (0x5, 0),
      FT::Ping(f) => (0x6, f.bits()),
      FT::GoAway => (0x7, 0),
      FT::WindowUpdate => (0x8, 0),
      FT::Continuation(f) => (0x9, f.bits()),
      FT::Unknown(u) => (u.ty, u.flags),
    }
  }

  #[inline]
  fn loona_type_flags(ft: loona_h2::FrameType) -> (u8, u8) {
    use loona_h2::FrameType as FT;
    match ft {
      FT::Data(f) => (0x0, f.bits()),
      FT::Headers(f) => (0x1, f.bits()),
      FT::Priority => (0x2, 0),
      FT::RstStream => (0x3, 0),
      FT::Settings(f) => (0x4, f.bits()),
      FT::PushPromise => (0x5, 0),
      FT::Ping(f) => (0x6, f.bits()),
      FT::GoAway => (0x7, 0),
      FT::WindowUpdate => (0x8, 0),
      FT::Continuation(f) => (0x9, f.bits()),
      FT::Unknown(u) => (u.ty, u.flags),
    }
  }

  // 4. fluke-h2-parse::Frame::parse
  {
    let wire_check = corpus.wire.clone();
    let expected_hash = corpus.header_hash_no_push_flags;
    let expected_count = corpus.frame_count;
    let mut rm = fluke_buffet::RollMut::alloc().expect("fluke_buffet RollMut::alloc");
    while rm.cap() < corpus.wire.len() {
      rm.grow();
    }
    rm.put(&corpus.wire).expect("fluke_buffet put");
    let roll_run = rm.take_all();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_frame_header",
        contender_id: "fluke-h2-parse",
        input_bytes,
        implementation: "fluke-h2-parse::Frame::parse",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "nom-based 9-byte header parser over `fluke-buffet::Roll` (`FrameType::PushPromise` drops flags byte)",
      },
      check: Box::new(move || {
        let mut rm = fluke_buffet::RollMut::alloc().map_err(|e| format!("alloc: {e:?}"))?;
        while rm.cap() < wire_check.len() {
          rm.grow();
        }
        rm.put(&wire_check).map_err(|e| format!("put: {e:?}"))?;
        let mut cur = rm.take_all();
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        while !cur.is_empty() {
          let (rest, f) =
            fluke_h2_parse::Frame::parse(cur).map_err(|e| format!("fluke-h2-parse err: {e:?}"))?;
          let (ty, flags) = fluke_type_flags(f.frame_type);
          h = hash_frame_header(h, f.len, ty, flags, f.stream_id.0);
          let (_, next) = rest.split_at(f.len as usize);
          cur = next;
          count += 1;
        }
        if count != expected_count || h != expected_hash {
          return Err(format!(
            "fluke-h2-parse mismatch: count={count} hash={h:#x}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cur = black_box(roll_run.clone());
        let mut acc = 0u64;
        while !cur.is_empty() {
          let (rest, f) = fluke_h2_parse::Frame::parse(cur).expect("fluke-h2-parse");
          let (ty, flags) = fluke_type_flags(f.frame_type);
          acc = acc.wrapping_add(
            u64::from(f.len) + u64::from(ty) + u64::from(flags) + u64::from(f.stream_id.0),
          );
          let (_, next) = rest.split_at(f.len as usize);
          cur = next;
        }
        acc
      }),
    });
  }

  // 5. loona-h2::Frame::parse
  {
    if !buffet::bufpool::is_allocator_initialized() {
      buffet::bufpool::initialize_allocator_with_num_bufs(64).expect("buffet pool init");
    }
    let wire_check = corpus.wire.clone();
    let expected_hash = corpus.header_hash_no_push_flags;
    let expected_count = corpus.frame_count;
    let mut rm = buffet::RollMut::alloc().expect("buffet RollMut::alloc");
    while rm.cap() < corpus.wire.len() {
      rm.grow();
    }
    rm.put(&corpus.wire).expect("buffet put");
    let roll_run = rm.take_all();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_frame_header",
        contender_id: "loona-h2",
        input_bytes,
        implementation: "loona-h2::Frame::parse",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "nom-based 9-byte header parser over `buffet::Roll` (`FrameType::PushPromise` drops flags byte)",
      },
      check: Box::new(move || {
        let mut rm = buffet::RollMut::alloc().map_err(|e| format!("alloc: {e:?}"))?;
        while rm.cap() < wire_check.len() {
          rm.grow();
        }
        rm.put(&wire_check).map_err(|e| format!("put: {e:?}"))?;
        let mut cur = rm.take_all();
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        while !cur.is_empty() {
          let (rest, f) =
            loona_h2::Frame::parse(cur).map_err(|e| format!("loona-h2 err: {e:?}"))?;
          let (ty, flags) = loona_type_flags(f.frame_type);
          h = hash_frame_header(h, f.len, ty, flags, f.stream_id.0);
          let (_, next) = rest.split_at(f.len as usize);
          cur = next;
          count += 1;
        }
        if count != expected_count || h != expected_hash {
          return Err(format!("loona-h2 mismatch: count={count} hash={h:#x}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cur = black_box(roll_run.clone());
        let mut acc = 0u64;
        while !cur.is_empty() {
          let (rest, f) = loona_h2::Frame::parse(cur).expect("loona-h2");
          let (ty, flags) = loona_type_flags(f.frame_type);
          acc = acc.wrapping_add(
            u64::from(f.len) + u64::from(ty) + u64::from(flags) + u64::from(f.stream_id.0),
          );
          let (_, next) = rest.split_at(f.len as usize);
          cur = next;
        }
        acc
      }),
    });
  }

  // Secondary group: full frame decode (header + payload validation/slicing)
  // 6. h2-proto::frame::decode_frame
  {
    let wire_check = corpus.wire.clone();
    let expected_hash = corpus.header_hash;
    let expected_count = corpus.frame_count;
    let wire_run = corpus.wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_frame_full",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::frame::decode_frame",
        is_fulmar: true,
        fulmar_variant: "full",
        is_reference_floor: false,
        scope_note: "decodes header AND validates/parses every RFC 9113 / RFC 9218 frame payload",
      },
      check: Box::new(move || {
        let mut cur = wire_check.as_slice();
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        while !cur.is_empty() {
          let hdr = frame::decode_header(cur).map_err(|e| format!("hdr: {e:?}"))?;
          let (consumed, raw) = frame::decode_frame(cur, DEFAULT_MAX_FRAME_SIZE)
            .map_err(|e| format!("decode_frame: {e:?}"))?;
          black_box(&raw);
          h = hash_frame_header(
            h,
            hdr.length(),
            hdr.frame_type().code(),
            hdr.flags().bits(),
            hdr.stream_id().get(),
          );
          cur = &cur[consumed..];
          count += 1;
        }
        if count != expected_count || h != expected_hash {
          return Err(format!("h2-proto decode_frame mismatch: count={count}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cur = black_box(wire_run.as_slice());
        let mut acc = 0u64;
        while !cur.is_empty() {
          let (consumed, raw) =
            frame::decode_frame(cur, DEFAULT_MAX_FRAME_SIZE).expect("decode_frame");
          acc = acc.wrapping_add(consumed as u64 + u64::from(raw.frame_type().code()));
          cur = &cur[consumed..];
        }
        acc
      }),
    });
  }

  // 7. turnloop-http::http2::decode_frame
  {
    let wire_check = corpus.wire.clone();
    let expected_hash = corpus.header_hash;
    let expected_count = corpus.frame_count;
    let wire_run = corpus.wire;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: wid,
        workload_label: wlabel,
        operation_group: "h2_frame_full",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::http2::decode_frame",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "parses 9-byte header, checks max frame size, and slices payload without per-type payload validation",
      },
      check: Box::new(move || {
        let mut cur = wire_check.as_slice();
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        while !cur.is_empty() {
          let f = turnloop_http::http2::decode_frame(cur, DEFAULT_MAX_FRAME_SIZE as usize)
            .map_err(|e| format!("turnloop decode_frame: {e:?}"))?
            .ok_or_else(|| String::from("turnloop decode_frame incomplete"))?;
          h = hash_frame_header(h, f.payload.len() as u32, f.kind, f.flags, f.stream);
          cur = &cur[FRAME_HEADER_LEN + f.payload.len()..];
          count += 1;
        }
        if count != expected_count || h != expected_hash {
          return Err(format!(
            "turnloop decode_frame mismatch: count={count} hash={h:#x}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut cur = black_box(wire_run.as_slice());
        let mut acc = 0u64;
        while !cur.is_empty() {
          let f = turnloop_http::http2::decode_frame(cur, DEFAULT_MAX_FRAME_SIZE as usize)
            .expect("turnloop")
            .expect("complete");
          acc = acc.wrapping_add(
            f.payload.len() as u64 + u64::from(f.kind) + u64::from(f.flags) + u64::from(f.stream),
          );
          cur = &cur[FRAME_HEADER_LEN + f.payload.len()..];
        }
        acc
      }),
    });
  }

  out
}
