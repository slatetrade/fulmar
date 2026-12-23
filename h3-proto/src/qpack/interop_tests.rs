//! Cross-implementation RFC 9204 QPACK conformance suite driven by the official
//! `qpackers/qifs` QPACK Offline Interop corpus.
//!
//! - Default tests verify decoding across all 6 independent QPACK encoders
//!   (`f5`, `ls-qpack`, `nghttp3`, `proxygen`, `qthingey`, `quinn`) on
//!   `draft-examples` and `netbsd` across dynamic table capacities (`0`, `256`,
//!   `4096`) and blocked-stream settings (`0`, `100`), plus `QpackEncoder` <->
//!   `QpackDecoder` round-trips (including out-of-order section-before-encoder
//!   delivery) and malformed QPACK wire error vectors.
//! - The `#[ignore]` full-corpus test runs every `.out.*` file across all 6
//!   encoders and all 7 `.qif` files when `QIFS_DIR` points at a checkout of
//!   `qpackers/qifs` (executed in `.github/workflows/h3-conformance.yml`).

use std::{
  collections::BTreeMap,
  env, fs,
  path::{Path, PathBuf},
};

use super::{DynamicDecodeError, OwnedHeaderField, QpackDecoder, QpackEncoder, push_set_capacity};
use crate::{H3Error, StreamId};

type HeaderBlock = Vec<(String, Vec<u8>)>;

fn into_header_block(fields: Vec<OwnedHeaderField>) -> HeaderBlock {
  fields.into_iter().map(|f| (f.name, f.value)).collect()
}

fn parse_qif(path: &Path) -> Vec<HeaderBlock> {
  let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
  let mut blocks = Vec::new();
  let mut cur = Vec::new();

  for line in text.lines() {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.starts_with('#') {
      continue;
    }
    if line.is_empty() {
      if !cur.is_empty() {
        blocks.push(core::mem::take(&mut cur));
      }
      continue;
    }
    let (name, value) = line
      .split_once('\t')
      .unwrap_or_else(|| panic!("invalid QIF line in {}: {line:?}", path.display()));
    cur.push((name.to_owned(), value.as_bytes().to_vec()));
  }
  if !cur.is_empty() {
    blocks.push(cur);
  }
  blocks
}

fn parse_offline_chunks(path: &Path) -> Vec<(u64, Vec<u8>)> {
  let raw = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
  let mut pos = 0usize;
  let mut chunks = Vec::new();
  while pos < raw.len() {
    assert!(
      pos + 12 <= raw.len(),
      "truncated QPACK interop header in {} at byte {pos}",
      path.display()
    );
    let sid = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
    let len = u32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
    pos += 12;
    assert!(
      pos + len <= raw.len(),
      "truncated QPACK interop payload in {} at byte {pos} (len={len})",
      path.display()
    );
    chunks.push((sid, raw[pos..pos + len].to_vec()));
    pos += len;
  }
  chunks
}

fn drain_decoder_stream(decoder: &mut QpackDecoder) {
  while decoder.poll_decoder_stream().is_some() {}
  decoder.ack_decoder_stream();
}

fn verify_decoder_file(
  out_path: &Path,
  expected_blocks: &[HeaderBlock],
  max_table_capacity: usize,
  max_blocked_streams: u64,
) -> usize {
  let chunks = parse_offline_chunks(out_path);
  let mut decoder = QpackDecoder::new(max_table_capacity, max_blocked_streams);
  if max_table_capacity > 0 {
    // `qpack-05` offline interop dumps initialize the decoder dynamic table
    // capacity to `max_table_capacity` from the filename, whereas final RFC
    // 9204 §3.2.1 starts at 0 until an explicit Set Dynamic Table Capacity
    // instruction arrives. Seed it via a standard RFC 9204 instruction;
    // encoders that also emit Set Dynamic Table Capacity (e.g. `proxygen` and
    // `draft-examples`) remain valid.
    let mut init_cap = Vec::with_capacity(10);
    push_set_capacity(&mut init_cap, max_table_capacity as u64)
      .expect("encode initial qpack-05 capacity");
    decoder
      .feed_encoder_stream(&init_cap, |_| {})
      .expect("seed initial qpack-05 capacity");
  }
  let mut pending_blocked: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
  let mut decoded_by_stream: BTreeMap<u64, HeaderBlock> = BTreeMap::new();

  for (chunk_idx, (sid, payload)) in chunks.into_iter().enumerate() {
    if sid == 0 {
      // When streams are parked waiting on inserts, feed encoder bytes one at
      // a time so each newly unblocked stream replays immediately at its exact
      // Required Insert Count before any later insert in the same chunk can
      // evict a referenced entry (required for immediate-ack `.out.*.*.1` dumps).
      let mut pos = 0usize;
      while pos < payload.len() {
        let step = if pending_blocked.is_empty() {
          payload.len() - pos
        } else {
          1
        };
        let slice = &payload[pos..pos + step];
        pos += step;
        let mut unblocked = Vec::new();
        decoder
          .feed_encoder_stream(slice, |id| unblocked.push(id.get()))
          .unwrap_or_else(|e| {
            panic!(
              "{} chunk {chunk_idx}: encoder stream failed: {e:?}",
              out_path.display()
            )
          });
        drain_decoder_stream(&mut decoder);

        for ready_sid in unblocked {
          let parked = pending_blocked.remove(&ready_sid).unwrap_or_else(|| {
            panic!(
              "{}: on_unblocked fired for non-parked stream {ready_sid}",
              out_path.display()
            )
          });
          let mut out = Vec::new();
          decoder
            .decode_section(StreamId::new(ready_sid), &parked, &mut out)
            .unwrap_or_else(|e| {
              panic!(
                "{}: replay of unblocked stream {ready_sid} failed: {e:?}",
                out_path.display()
              )
            });
          drain_decoder_stream(&mut decoder);
          let prev = decoded_by_stream.insert(ready_sid, into_header_block(out));
          assert!(prev.is_none(), "duplicate stream {ready_sid}");
        }
      }
    } else {
      let mut out = Vec::new();
      match decoder.decode_section(StreamId::new(sid), &payload, &mut out) {
        Ok(()) => {
          drain_decoder_stream(&mut decoder);
          let prev = decoded_by_stream.insert(sid, into_header_block(out));
          assert!(prev.is_none(), "duplicate stream {sid}");
        }
        Err(DynamicDecodeError::Blocked(_)) => {
          assert!(
            max_blocked_streams > 0,
            "{}: stream {sid} blocked despite max_blocked_streams=0",
            out_path.display()
          );
          let prev = pending_blocked.insert(sid, payload);
          assert!(prev.is_none(), "duplicate blocked stream {sid}");
        }
        Err(e) => {
          panic!(
            "{} chunk {chunk_idx} stream {sid}: decode_section failed: {e:?}",
            out_path.display()
          );
        }
      }
    }
  }

  assert!(
    pending_blocked.is_empty(),
    "{}: {} streams remained blocked at EOF",
    out_path.display(),
    pending_blocked.len()
  );

  let decoded: Vec<HeaderBlock> = decoded_by_stream.into_values().collect();
  assert_eq!(
    decoded.len(),
    expected_blocks.len(),
    "{}: block count mismatch",
    out_path.display()
  );
  for (i, (got, want)) in decoded.iter().zip(expected_blocks.iter()).enumerate() {
    assert_eq!(
      got,
      want,
      "{}: header mismatch at block {i}",
      out_path.display()
    );
  }
  decoded.len()
}

fn verify_roundtrip_qif(
  qif_path: &Path,
  configs: &[(usize, u64)],
  section_before_encoder_stream: bool,
) -> usize {
  let blocks = parse_qif(qif_path);
  let mut wire = vec![0u8; 65_536];

  for &(max_cap, max_blocked) in configs {
    let mut encoder = QpackEncoder::new(max_cap);
    encoder.configure_peer(max_cap as u64, max_blocked);
    let mut decoder = QpackDecoder::new(max_cap, max_blocked);

    // Deliver initial Set Dynamic Table Capacity instruction first.
    let mut init_enc = Vec::new();
    while let Some(chunk) = encoder.poll_encoder_stream() {
      init_enc.extend_from_slice(chunk);
    }
    encoder.ack_encoder_stream();
    if !init_enc.is_empty() {
      decoder
        .feed_encoder_stream(&init_enc, |_| {})
        .expect("initial capacity instruction");
    }

    for (idx, block) in blocks.iter().enumerate() {
      let sid = StreamId::new(4 * (idx as u64 + 1));
      let owned_block: Vec<OwnedHeaderField> = block
        .iter()
        .map(|(n, v)| OwnedHeaderField::new(n, v, false))
        .collect();
      let n = encoder
        .encode_pairs(Some(sid), &owned_block, &mut wire)
        .unwrap_or_else(|e| {
          panic!(
            "{} block {idx} (cap={max_cap}, blocked={max_blocked}): encode failed: {e:?}",
            qif_path.display()
          )
        });
      let section = &wire[..n];

      let mut enc_bytes = Vec::new();
      while let Some(chunk) = encoder.poll_encoder_stream() {
        enc_bytes.extend_from_slice(chunk);
      }
      encoder.ack_encoder_stream();

      let mut out = Vec::new();
      if section_before_encoder_stream {
        match decoder.decode_section(sid, section, &mut out) {
          Ok(()) => {
            if !enc_bytes.is_empty() {
              decoder
                .feed_encoder_stream(&enc_bytes, |_| {})
                .expect("late encoder bytes");
            }
          }
          Err(DynamicDecodeError::Blocked(_)) => {
            assert!(
              max_blocked > 0,
              "{} block {idx}: encoder emitted blocked reference when max_blocked=0",
              qif_path.display()
            );
            let mut unblocked = Vec::new();
            decoder
              .feed_encoder_stream(&enc_bytes, |id| unblocked.push(id))
              .expect("unblocking encoder bytes");
            assert_eq!(unblocked, vec![sid], "expected stream {sid:?} to unblock");
            decoder
              .decode_section(sid, section, &mut out)
              .expect("replayed decode after unblock");
          }
          Err(e) => panic!(
            "{} block {idx} (reversed): unexpected decode error: {e:?}",
            qif_path.display()
          ),
        }
      } else {
        if !enc_bytes.is_empty() {
          decoder
            .feed_encoder_stream(&enc_bytes, |_| {})
            .expect("in-order encoder bytes");
        }
        decoder
          .decode_section(sid, section, &mut out)
          .unwrap_or_else(|e| {
            panic!(
              "{} block {idx} (in-order): decode failed: {e:?}",
              qif_path.display()
            )
          });
      }

      let got = into_header_block(out);
      assert_eq!(
        &got,
        block,
        "{} block {idx} (cap={max_cap}, blocked={max_blocked}, reversed={section_before_encoder_stream}): mismatch",
        qif_path.display()
      );

      let mut dec_bytes = Vec::new();
      while let Some(chunk) = decoder.poll_decoder_stream() {
        dec_bytes.extend_from_slice(chunk);
      }
      decoder.ack_decoder_stream();
      if !dec_bytes.is_empty() {
        encoder.feed_decoder_stream(&dec_bytes).unwrap_or_else(|e| {
          panic!(
            "{} block {idx}: decoder stream ack failed: {e:?}",
            qif_path.display()
          )
        });
      }
    }
  }
  blocks.len()
}

fn fixtures_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qifs")
}

#[test]
fn curated_multi_encoder_qpack_interop() {
  let root = fixtures_root();
  let draft_qif = parse_qif(&root.join("qifs/draft-examples.qif"));
  let draft_blocks = verify_decoder_file(
    &root.join("encoded/qpack-05/draft-examples.out"),
    &draft_qif,
    4096,
    100,
  );
  assert_eq!(draft_blocks, 3);

  let netbsd_qif = parse_qif(&root.join("qifs/netbsd.qif"));
  assert_eq!(netbsd_qif.len(), 18);

  let cases: &[(&str, &str, usize, u64)] = if cfg!(miri) {
    &[
      ("nghttp3", "netbsd.out.4096.100.0", 4096, 100),
      ("quinn", "netbsd.out.4096.100.0", 4096, 100),
    ]
  } else {
    &[
      ("f5", "netbsd.out.4096.100.0", 4096, 100),
      ("f5", "netbsd.out.256.100.0", 256, 100),
      ("f5", "netbsd.out.4096.0.1", 4096, 0),
      ("ls-qpack", "netbsd.out.4096.100.0", 4096, 100),
      ("ls-qpack", "netbsd.out.256.100.0", 256, 100),
      ("ls-qpack", "netbsd.out.4096.0.1", 4096, 0),
      ("ls-qpack", "netbsd.out.0.0.0", 0, 0),
      ("nghttp3", "netbsd.out.4096.100.0", 4096, 100),
      ("nghttp3", "netbsd.out.256.100.0", 256, 100),
      ("nghttp3", "netbsd.out.4096.0.1", 4096, 0),
      ("nghttp3", "netbsd.out.0.0.0", 0, 0),
      ("proxygen", "netbsd.out.4096.100.0", 4096, 100),
      ("proxygen", "netbsd.out.256.100.0", 256, 100),
      ("proxygen", "netbsd.out.4096.0.1", 4096, 0),
      ("qthingey", "netbsd.out.4096.100.0", 4096, 100),
      ("qthingey", "netbsd.out.256.100.0", 256, 100),
      ("qthingey", "netbsd.out.4096.0.1", 4096, 0),
      ("quinn", "netbsd.out.4096.100.0", 4096, 100),
      ("quinn", "netbsd.out.256.100.0", 256, 100),
      ("quinn", "netbsd.out.4096.0.1", 4096, 0),
    ]
  };

  let mut total_blocks = draft_blocks;
  for &(enc, file, cap, blocked) in cases {
    let path = root.join("encoded/qpack-05").join(enc).join(file);
    total_blocks += verify_decoder_file(&path, &netbsd_qif, cap, blocked);
  }
  assert_eq!(total_blocks, 3 + cases.len() * 18);
}

#[test]
fn encoder_roundtrips_qif_across_capacities_and_blocked_streams() {
  let root = fixtures_root().join("qifs");
  let configs: &[(usize, u64)] = if cfg!(miri) {
    &[(0, 0), (512, 100)]
  } else {
    &[(0, 0), (256, 0), (256, 100), (512, 100), (4096, 100)]
  };

  for file in ["draft-examples.qif", "netbsd.qif"] {
    let path = root.join(file);
    verify_roundtrip_qif(&path, configs, false);
    verify_roundtrip_qif(&path, configs, true);
  }
}

#[test]
fn qpack_malformed_wire_error_vectors() {
  // RFC 9204 malformed field-section vectors (including qpackers/qifs err1..err8, err12).
  let section_errors: &[(&str, &[u8])] = &[
    ("err1 truncated RIC", &[0xff]),
    ("err2 missing DeltaBase", &[0x00]),
    ("err3 truncated DeltaBase", &[0x00, 0xff]),
    ("err4 negative Base underflow", &[0x00, 0x81]),
    ("err5 dynamic name-ref on empty table", &[0x00, 0x00, 0x41]),
    ("err6 truncated literal name len", &[0x00, 0x00, 0x27]),
    (
      "err7 truncated Huffman value len",
      &[0x00, 0x00, 0x51, 0xff],
    ),
    ("err8 truncated dynamic index", &[0x00, 0x00, 0xbf]),
    (
      "err12 overflowing RIC",
      &[0xff, 0x80, 0xff, 0xff, 0xff, 0xff, 0x01],
    ),
    ("static index 99 out of range", &[0x00, 0x00, 0xff, 0x24]),
    ("dynamic indexed 0 with RIC 0", &[0x00, 0x00, 0x80]),
    ("truncated raw value", &[0x00, 0x00, 0x52, 0x05, b'a', b'b']),
    (
      "invalid Huffman padding (0x00)",
      &[0x00, 0x00, 0x52, 0x81, 0x00],
    ),
    (
      "Huffman EOS symbol in value",
      &[0x00, 0x00, 0x52, 0x84, 0xff, 0xff, 0xff, 0xff],
    ),
  ];

  for &(name, wire) in section_errors {
    let mut decoder = QpackDecoder::new(4096, 100);
    let mut out = Vec::new();
    let res = decoder.decode_section(StreamId::new(4), wire, &mut out);
    assert!(
      matches!(res, Err(DynamicDecodeError::Protocol(_))),
      "{name}: expected DynamicDecodeError::Protocol, got {res:?}"
    );
  }

  // err11: encoder stream Duplicate(1) on an empty table -> QPACK_ENCODER_STREAM_ERROR.
  let mut decoder = QpackDecoder::new(4096, 100);
  assert_eq!(
    decoder.feed_encoder_stream(&[0x01], |_| {}),
    Err(H3Error::QpackEncoderStreamError)
  );

  // Exceeding SETTINGS_QPACK_BLOCKED_STREAMS (max_blocked = 1) -> Protocol(BlockedStreamsExceeded).
  let mut decoder = QpackDecoder::new(4096, 1);
  let mut out = Vec::new();
  // Encoded RIC = 2 (RIC = 1 > insert_count 0), S = 1, DeltaBase = 0, post-base index 0.
  let blocked_wire = [0x02, 0x80, 0x10];
  assert!(matches!(
    decoder.decode_section(StreamId::new(4), &blocked_wire, &mut out),
    Err(DynamicDecodeError::Blocked(1))
  ));
  assert!(matches!(
    decoder.decode_section(StreamId::new(8), &blocked_wire, &mut out),
    Err(DynamicDecodeError::Protocol(_))
  ));
}

#[test]
#[ignore = "full qpackers/qifs corpus; run with QIFS_DIR=<path>"]
fn full_qifs_corpus() {
  let dir =
    PathBuf::from(env::var("QIFS_DIR").expect("set QIFS_DIR to a checkout of qpackers/qifs"));
  let qifs_dir = dir.join("qifs");
  let qpack05_dir = dir.join("encoded/qpack-05");

  // Cache parsed QIF source files by base name (e.g. "fb-req", "netbsd").
  let mut qif_cache: BTreeMap<String, Vec<HeaderBlock>> = BTreeMap::new();
  let mut qif_paths: Vec<PathBuf> = fs::read_dir(&qifs_dir)
    .expect("read qifs/")
    .filter_map(|e| e.ok().map(|e| e.path()))
    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("qif"))
    .collect();
  qif_paths.sort();

  for p in &qif_paths {
    let stem = p.file_stem().unwrap().to_str().unwrap().to_owned();
    qif_cache.insert(stem, parse_qif(p));
  }

  let mut decoded_files = 0usize;
  let mut decoded_blocks = 0usize;

  // Decode draft-examples.out.
  decoded_blocks += verify_decoder_file(
    &qpack05_dir.join("draft-examples.out"),
    qif_cache.get("draft-examples").expect("draft-examples.qif"),
    4096,
    100,
  );
  decoded_files += 1;

  // Decode every encoder's .out.<cap>.<blocked>.<ack> corpus.
  let mut encoder_dirs: Vec<PathBuf> = fs::read_dir(&qpack05_dir)
    .expect("read encoded/qpack-05")
    .filter_map(|e| e.ok().map(|e| e.path()))
    .filter(|p| p.is_dir())
    .filter(|p| p.file_name().and_then(|n| n.to_str()) != Some("examples"))
    .collect();
  encoder_dirs.sort();

  for enc_dir in encoder_dirs {
    let mut files: Vec<PathBuf> = fs::read_dir(&enc_dir)
      .unwrap()
      .filter_map(|e| e.ok().map(|e| e.path()))
      .filter(|p| p.is_file())
      .collect();
    files.sort();

    for path in files {
      let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
        continue;
      };
      let Some((base, params)) = fname.split_once(".out.") else {
        continue;
      };
      let parts: Vec<&str> = params.split('.').collect();
      if parts.len() != 3 {
        continue;
      }
      let cap: usize = parts[0].parse().expect("table capacity");
      let blocked: u64 = parts[1].parse().expect("blocked streams");
      let expected = qif_cache
        .get(base)
        .unwrap_or_else(|| panic!("missing source QIF `{base}.qif` for {}", path.display()));
      decoded_blocks += verify_decoder_file(&path, expected, cap, blocked);
      decoded_files += 1;
    }
  }

  // Round-trip every QIF file through our own QpackEncoder <-> QpackDecoder.
  let mut roundtrip_blocks = 0usize;
  for p in &qif_paths {
    roundtrip_blocks += verify_roundtrip_qif(p, &[(0, 0), (256, 100), (4096, 100)], true);
  }

  println!(
    "QPACK full QIFS corpus verified: {decoded_files} cross-encoder files ({decoded_blocks} header blocks) + {} QIF roundtrips ({roundtrip_blocks} blocks)",
    qif_paths.len()
  );
  assert!(
    decoded_files >= 400,
    "expected >=400 QPACK interop files, saw {decoded_files}"
  );
}
