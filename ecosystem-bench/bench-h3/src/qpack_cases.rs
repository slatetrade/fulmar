//! Suite 7 rows 7a (QPACK static decode), 7b (QPACK static encode), and 7c (QPACK dynamic).

use std::hint::black_box;

use bench_common::fixtures::{QPACK_REQUEST_SRC, QPACK_RESPONSE_SRC, QpackFixture};
use bench_common::h2_h3::{
  FieldListOracle, changing_request_oracles, request_oracle, response_oracle,
  response_oracle_with_len, verify_fields,
};
use bench_common::{BenchCase, CaseMeta};
use bytes::{Bytes, BytesMut};
use h3_proto::{
  Client, Connection, Frame, General, Limits, Server, StreamId, StreamKind, StreamRole,
};
use quiche::h3::NameValue as _;

use crate::c_ffi::{
  LsqDecoder, LsqEncoder, LsqHeaders, Ng3ConnPair, Ng3Headers, Ng3QpackDecoder, Ng3QpackEncoder,
  verify_recorded,
};

fn decode_h3_proto_verify(wire: &[u8], oracle: &FieldListOracle) -> Result<(), String> {
  let mut scratch = vec![0u8; wire.len() * 4 + 256];
  let mut lines = h3_proto::qpack::decode_field_section_into(wire, &mut scratch)
    .map_err(|e| format!("h3-proto reference decode failed: {e:?}"))?;
  let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(oracle.fields.len());
  while let Some(pair) = lines
    .next()
    .map_err(|e| format!("h3-proto reference next failed: {e:?}"))?
  {
    got.push((pair.name().as_bytes().to_vec(), pair.value().to_vec()));
  }
  verify_fields(
    oracle,
    got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
  )
}

// ============================================================================
// Row 7a: QPACK static decode
// ============================================================================

fn build_7a_for(
  workload_id: &'static str,
  workload_label: &'static str,
  src: &'static str,
  oracle: FieldListOracle,
  track_alloc: bool,
) -> Vec<BenchCase> {
  let fixture = QpackFixture::build(src);
  let input_bytes = fixture.wire.len();
  let mut out = Vec::new();

  // 1. fulmar h3-proto::qpack::decode_field_section_into
  {
    let wire_chk = fixture.wire.clone();
    let wire_run = fixture.wire.clone();
    let orc = oracle.clone();
    let mut scratch = vec![0u8; wire_run.len() * 4 + 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_static",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h3-proto::qpack::decode_field_section_into",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "static QPACK; borrows input, decodes Huffman into caller scratch",
      },
      check: Box::new(move || decode_h3_proto_verify(&wire_chk, &orc)),
      run: Box::new(move || {
        let mut lines =
          h3_proto::qpack::decode_field_section_into(black_box(&wire_run), &mut scratch)
            .expect("h3-proto qpack decode");
        let mut acc = 0u64;
        while let Some(pair) = lines.next().expect("h3-proto qpack next") {
          let n = black_box(pair.name().as_bytes());
          let v = black_box(pair.value());
          acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
        }
        acc
      }),
    });
  }

  // 2. nghttp3 (C)
  {
    let wire_chk = fixture.wire.clone();
    let wire_run = fixture.wire.clone();
    let orc = oracle.clone();
    let mut dec = Ng3QpackDecoder::new(0, 0, track_alloc);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_static",
        contender_id: "nghttp3",
        input_bytes,
        implementation: "nghttp3_qpack_decoder_read_request",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C nghttp3 QPACK decoder (cap=0), custom nghttp3_mem in _alloc mode",
      },
      check: Box::new(move || {
        let mut d = Ng3QpackDecoder::new(0, 0, false);
        let mut got = Vec::new();
        d.decode_block(&wire_chk, |n, v| got.push((n.to_vec(), v.to_vec())));
        verify_recorded(&got, &orc)
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        dec.decode_block(black_box(&wire_run), |n, v| {
          let n = black_box(n);
          let v = black_box(v);
          acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
        });
        acc
      }),
    });
  }

  // 3. ls-qpack (C, direct FFI)
  {
    let wire_chk = fixture.wire.clone();
    let wire_run = fixture.wire.clone();
    let orc = oracle.clone();
    let mut dec = LsqDecoder::new(0, 0);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_static",
        contender_id: "ls-qpack",
        input_bytes,
        implementation: "lsqpack_dec_header_in",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C ls-qpack direct FFI (cap=0); C malloc untracked by Rust GlobalAlloc",
      },
      check: Box::new(move || {
        let mut d = LsqDecoder::new(0, 0);
        let _ = d.decode_block(0, &wire_chk, true);
        let got = d.take_recorded();
        verify_recorded(&got, &orc)
      }),
      run: Box::new(move || {
        let (acc, _) = dec.decode_block(0, black_box(&wire_run), false);
        acc
      }),
    });
  }

  // 4. verilith-qpack
  {
    let wire_chk = fixture.wire.clone();
    let wire_run = fixture.wire.clone();
    let orc = oracle.clone();
    let mut dec = verilith_qpack::Decoder::new(0, 0, 65_536).expect("verilith-qpack dec");
    let mut fields = verilith_qpack::Fields::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_static",
        contender_id: "verilith-qpack",
        input_bytes,
        implementation: "verilith_qpack::Decoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "reuses Fields output buffer across iterations",
      },
      check: Box::new(move || {
        let mut d = verilith_qpack::Decoder::new(0, 0, 65_536).expect("verilith-qpack dec");
        let mut f = verilith_qpack::Fields::new();
        let res = d.decode(0, &wire_chk, &mut f);
        if res != verilith_qpack::Res::Done {
          return Err(format!("verilith-qpack decode failed: {res:?}"));
        }
        verify_fields(
          &orc,
          (0..f.len()).map(|i| {
            let (n, v, _) = f.get(i);
            (n, v)
          }),
        )
      }),
      run: Box::new(move || {
        let res = dec.decode(0, black_box(&wire_run), &mut fields);
        assert_eq!(res, verilith_qpack::Res::Done);
        let mut acc = 0u64;
        for i in 0..fields.len() {
          let (n, v, _) = fields.get(i);
          acc = acc.wrapping_add(black_box(n).len() as u64 + black_box(v).len() as u64);
        }
        acc
      }),
    });
  }

  // 5. quiche::h3::qpack::Decoder
  {
    let wire_chk = fixture.wire.clone();
    let wire_run = fixture.wire.clone();
    let orc = oracle.clone();
    let mut dec = quiche::h3::qpack::Decoder::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_static",
        contender_id: "quiche",
        input_bytes,
        implementation: "quiche::h3::qpack::Decoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "static-only QPACK decoder returning owned Vec<Header>",
      },
      check: Box::new(move || {
        let mut d = quiche::h3::qpack::Decoder::new();
        let hdrs = d
          .decode(&wire_chk, 65_536)
          .map_err(|e| format!("quiche qpack decode failed: {e:?}"))?;
        verify_fields(&orc, hdrs.iter().map(|h| (h.name(), h.value())))
      }),
      run: Box::new(move || {
        let hdrs = dec
          .decode(black_box(&wire_run), 65_536)
          .expect("quiche qpack decode");
        let mut acc = 0u64;
        for h in &hdrs {
          acc =
            acc.wrapping_add(black_box(h.name()).len() as u64 + black_box(h.value()).len() as u64);
        }
        acc
      }),
    });
  }

  // 6. h3::qpack::decode_stateless
  {
    let wire_chk = Bytes::from(fixture.wire.clone());
    let wire_run = Bytes::from(fixture.wire.clone());
    let orc = oracle.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_static",
        contender_id: "h3",
        input_bytes,
        implementation: "h3::qpack::decode_stateless",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "static-only QPACK returning Vec<HeaderField>",
      },
      check: Box::new(move || {
        let mut cur = wire_chk.clone();
        let dec = h3::qpack::decode_stateless(&mut cur, 65_536)
          .map_err(|e| format!("h3 decode_stateless failed: {e:?}"))?;
        verify_fields(
          &orc,
          dec
            .fields
            .iter()
            .map(|f| (f.name.as_ref(), f.value.as_ref())),
        )
      }),
      run: Box::new(move || {
        let mut cur = black_box(wire_run.clone());
        let dec = h3::qpack::decode_stateless(&mut cur, 65_536).expect("h3 decode_stateless");
        let mut acc = 0u64;
        for f in &dec.fields {
          acc = acc.wrapping_add(
            black_box(f.name.as_ref()).len() as u64 + black_box(f.value.as_ref()).len() as u64,
          );
        }
        acc
      }),
    });
  }

  // 7. qpack::decode_stateless
  {
    let wire_chk = Bytes::from(fixture.wire.clone());
    let wire_run = Bytes::from(fixture.wire.clone());
    let orc = oracle;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_static",
        contender_id: "qpack",
        input_bytes,
        implementation: "qpack::decode_stateless",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "static-only QPACK returning Vec<HeaderField>",
      },
      check: Box::new(move || {
        let mut cur = wire_chk.clone();
        let dec = qpack::decode_stateless(&mut cur, 65_536)
          .map_err(|e| format!("qpack decode_stateless failed: {e:?}"))?;
        verify_fields(
          &orc,
          dec
            .fields
            .iter()
            .map(|f| (f.name.as_ref(), f.value.as_ref())),
        )
      }),
      run: Box::new(move || {
        let mut cur = black_box(wire_run.clone());
        let dec = qpack::decode_stateless(&mut cur, 65_536).expect("qpack decode_stateless");
        let mut acc = 0u64;
        for f in &dec.fields {
          acc = acc.wrapping_add(
            black_box(f.name.as_ref()).len() as u64 + black_box(f.value.as_ref()).len() as u64,
          );
        }
        acc
      }),
    });
  }

  out
}

// ============================================================================
// Row 7b: QPACK static encode
// ============================================================================

fn build_7b_for(
  workload_id: &'static str,
  workload_label: &'static str,
  oracle: FieldListOracle,
  track_alloc: bool,
) -> Vec<BenchCase> {
  let input_bytes = oracle.raw_bytes;
  let mut out = Vec::new();

  // 1. fulmar h3-proto::qpack::encode_field_section
  {
    let orc_chk = oracle.clone();
    let pairs_run: Vec<(String, String)> = oracle.fields.clone();
    let mut buf = vec![0u8; 4096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h3-proto::qpack::encode_field_section",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "static table; emits raw H=0 literal strings (no Huffman emission)",
      },
      check: Box::new(move || {
        let mut tmp = vec![0u8; 4096];
        let n = h3_proto::qpack::encode_field_section(
          orc_chk.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())),
          &mut tmp,
        )
        .map_err(|e| format!("h3-proto encode_field_section failed: {e:?}"))?;
        decode_h3_proto_verify(&tmp[..n], &orc_chk)
      }),
      run: Box::new(move || {
        let n = h3_proto::qpack::encode_field_section(
          black_box(&pairs_run)
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str())),
          &mut buf,
        )
        .expect("h3-proto encode_field_section");
        black_box(&buf[..n]);
        n as u64
      }),
    });
  }

  // 2. fulmar h3-proto::qpack::encode_field_section_from (real Connection path)
  {
    let orc_chk = oracle.clone();
    let pairs_run: Vec<(String, String)> = oracle.fields.clone();
    let mut buf = vec![0u8; 4096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h3-proto::qpack::encode_field_section_from",
        is_fulmar: true,
        fulmar_variant: "from",
        is_reference_floor: false,
        scope_note: "Headers-trait single-pass encode + RFC 9114 size check (Connection path)",
      },
      check: Box::new(move || {
        let mut tmp = vec![0u8; 4096];
        let refs: Vec<(&str, &str)> = orc_chk
          .fields
          .iter()
          .map(|(k, v)| (k.as_str(), v.as_str()))
          .collect();
        let (n, _) =
          h3_proto::qpack::encode_field_section_from(refs.as_slice(), &mut tmp, Some(65_536))
            .map_err(|e| format!("h3-proto encode_field_section_from failed: {e:?}"))?;
        decode_h3_proto_verify(&tmp[..n], &orc_chk)
      }),
      run: Box::new(move || {
        struct SliceHeaders<'a>(&'a [(String, String)]);
        impl h3_proto::Headers for SliceHeaders<'_> {
          #[inline]
          fn for_each(
            &self,
            f: &mut dyn FnMut(h3_proto::HeaderField<'_>),
          ) -> Result<(), h3_proto::Error> {
            for (k, v) in self.0 {
              f(h3_proto::HeaderField::new(k.as_str(), v.as_bytes()));
            }
            Ok(())
          }
        }
        let supplier = SliceHeaders(black_box(&pairs_run));
        let (n, _) = h3_proto::qpack::encode_field_section_from(&supplier, &mut buf, Some(65_536))
          .expect("h3-proto encode_field_section_from");
        black_box(&buf[..n]);
        n as u64
      }),
    });
  }

  // 3. nghttp3 (C)
  {
    let orc_chk = oracle.clone();
    let hdrs_run = Ng3Headers::from_oracle(&oracle);
    let mut enc = Ng3QpackEncoder::new(0, 0, track_alloc);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "nghttp3",
        input_bytes,
        implementation: "nghttp3_qpack_encoder_encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C nghttp3 QPACK encoder (cap=0), Huffman-encodes literals",
      },
      check: Box::new(move || {
        let hdrs = Ng3Headers::from_oracle(&orc_chk);
        let mut e = Ng3QpackEncoder::new(0, 0, false);
        e.encode(0, hdrs.as_slice());
        let mut wire = Vec::new();
        wire.extend_from_slice(e.prefix_slice());
        wire.extend_from_slice(e.block_slice());
        decode_h3_proto_verify(&wire, &orc_chk)
      }),
      run: Box::new(move || {
        enc.encode(0, black_box(hdrs_run.as_slice()));
        let p = black_box(enc.prefix_slice());
        let r = black_box(enc.block_slice());
        (p.len() + r.len()) as u64
      }),
    });
  }

  // 4. ls-qpack (C, direct FFI)
  {
    let orc_chk = oracle.clone();
    let hdrs_run = LsqHeaders::from_oracle(&oracle);
    let mut enc = LsqEncoder::new(0, 0, 0);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "ls-qpack",
        input_bytes,
        implementation: "lsqpack_enc_encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C ls-qpack direct FFI (cap=0), Huffman-encodes literals",
      },
      check: Box::new(move || {
        let hdrs = LsqHeaders::from_oracle(&orc_chk);
        let mut e = LsqEncoder::new(0, 0, 0);
        let (hlen, _) = e.encode_block(0, 0, hdrs.as_slice());
        decode_h3_proto_verify(&e.out_block[..hlen], &orc_chk)
      }),
      run: Box::new(move || {
        let (hlen, _) = enc.encode_block(0, 0, black_box(hdrs_run.as_slice()));
        black_box(&enc.out_block[..hlen]);
        hlen as u64
      }),
    });
  }

  // 5. verilith-qpack
  {
    let orc_chk = oracle.clone();
    let mut vfields = verilith_qpack::Fields::new();
    for (k, v) in &oracle.fields {
      vfields.push(k.as_bytes(), v.as_bytes(), false);
    }
    let mut enc = verilith_qpack::encoder::Encoder::new(0, 0, 0).expect("verilith-qpack enc");
    let mut buf = Vec::with_capacity(4096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "verilith-qpack",
        input_bytes,
        implementation: "verilith_qpack::encoder::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "static table (cap=0), Huffman-encodes literals into reused Vec",
      },
      check: Box::new(move || {
        let mut f = verilith_qpack::Fields::new();
        for (k, v) in &orc_chk.fields {
          f.push(k.as_bytes(), v.as_bytes(), false);
        }
        let mut e = verilith_qpack::encoder::Encoder::new(0, 0, 0).expect("verilith-qpack enc");
        let mut tmp = Vec::new();
        e.encode(0, &f, &mut tmp);
        decode_h3_proto_verify(&tmp, &orc_chk)
      }),
      run: Box::new(move || {
        buf.clear();
        enc.encode(0, black_box(&vfields), &mut buf);
        black_box(buf.as_slice());
        buf.len() as u64
      }),
    });
  }

  // 6. quiche::h3::qpack::Encoder
  {
    let orc_chk = oracle.clone();
    let qhdrs: Vec<quiche::h3::Header> = oracle
      .fields
      .iter()
      .map(|(k, v)| quiche::h3::Header::new(k.as_bytes(), v.as_bytes()))
      .collect();
    let mut enc = quiche::h3::qpack::Encoder::new();
    let mut buf = vec![0u8; 4096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "quiche",
        input_bytes,
        implementation: "quiche::h3::qpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "static table, encodes into caller slice",
      },
      check: Box::new(move || {
        let hdrs: Vec<quiche::h3::HeaderRef<'_>> = orc_chk
          .fields
          .iter()
          .map(|(k, v)| quiche::h3::HeaderRef::new(k.as_bytes(), v.as_bytes()))
          .collect();
        let mut e = quiche::h3::qpack::Encoder::new();
        let mut tmp = vec![0u8; 4096];
        let n = e
          .encode(&hdrs, &mut tmp)
          .map_err(|e| format!("quiche encode failed: {e:?}"))?;
        decode_h3_proto_verify(&tmp[..n], &orc_chk)
      }),
      run: Box::new(move || {
        let n = enc
          .encode(black_box(&qhdrs), &mut buf)
          .expect("quiche qpack encode");
        black_box(&buf[..n]);
        n as u64
      }),
    });
  }

  // 7. h3::qpack::encode_stateless
  {
    let orc_chk = oracle.clone();
    let fields: Vec<h3::qpack::HeaderField> = oracle
      .fields
      .iter()
      .map(|(k, v)| h3::qpack::HeaderField::new(k.as_bytes(), v.as_bytes()))
      .collect();
    let mut buf = BytesMut::with_capacity(4096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "h3",
        input_bytes,
        implementation: "h3::qpack::encode_stateless",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "static table, Huffman-encodes literals into reused BytesMut",
      },
      check: Box::new(move || {
        let f: Vec<h3::qpack::HeaderField> = orc_chk
          .fields
          .iter()
          .map(|(k, v)| h3::qpack::HeaderField::new(k.as_bytes(), v.as_bytes()))
          .collect();
        let mut tmp = BytesMut::new();
        h3::qpack::encode_stateless(&mut tmp, f.iter())
          .map_err(|e| format!("h3 encode_stateless failed: {e:?}"))?;
        decode_h3_proto_verify(&tmp, &orc_chk)
      }),
      run: Box::new(move || {
        buf.clear();
        let _ = h3::qpack::encode_stateless(&mut buf, black_box(&fields).iter())
          .expect("h3 encode_stateless");
        black_box(&buf[..]);
        buf.len() as u64
      }),
    });
  }

  // 8. qpack::encode_stateless
  {
    let orc_chk = oracle.clone();
    let fields: Vec<qpack::HeaderField> = oracle
      .fields
      .iter()
      .map(|(k, v)| qpack::HeaderField::new(k.as_bytes(), v.as_bytes()))
      .collect();
    let mut buf = BytesMut::with_capacity(4096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id,
        workload_label,
        operation_group: "qpack_encode_static",
        contender_id: "qpack",
        input_bytes,
        implementation: "qpack::encode_stateless",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "static table, Huffman-encodes literals into reused BytesMut",
      },
      check: Box::new(move || {
        let f: Vec<qpack::HeaderField> = orc_chk
          .fields
          .iter()
          .map(|(k, v)| qpack::HeaderField::new(k.as_bytes(), v.as_bytes()))
          .collect();
        let mut tmp = BytesMut::new();
        qpack::encode_stateless(&mut tmp, f.iter())
          .map_err(|e| format!("qpack encode_stateless failed: {e:?}"))?;
        decode_h3_proto_verify(&tmp, &orc_chk)
      }),
      run: Box::new(move || {
        buf.clear();
        let _ = qpack::encode_stateless(&mut buf, black_box(&fields).iter())
          .expect("qpack encode_stateless");
        black_box(&buf[..]);
        buf.len() as u64
      }),
    });
  }

  out
}

// ============================================================================
// Row 7c: QPACK dynamic (4 KiB table, 8 blocked streams)
// ============================================================================

/// Thin adapter passing a `&[(String, String)]` to `h3_proto::Headers` with zero allocs.
pub struct OwnedSliceHeaders<'a>(pub &'a [(String, String)]);

impl h3_proto::Headers for OwnedSliceHeaders<'_> {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(h3_proto::HeaderField<'_>)) -> Result<(), h3_proto::Error> {
    for (k, v) in self.0 {
      f(h3_proto::HeaderField::new(k.as_str(), v.as_bytes()));
    }
    Ok(())
  }
}

/// Reusable in-memory client+server `h3_proto::Connection<_, General>` pair.
pub struct FulmarH3Pair {
  pub client: Connection<Client, General>,
  pub server: Connection<Server, General>,
  client_next_uni: u64,
  server_next_uni: u64,
  next_bidi: u64,
  scratch: Vec<u8>,
  tx_stage: Vec<u8>,
}

impl FulmarH3Pair {
  pub fn new(qpack_cap: usize, qpack_blocked: u64) -> Self {
    let limits = Limits::new().with_qpack(qpack_cap, qpack_blocked, qpack_cap);
    let mut client = Connection::<Client, General>::new(limits);
    let mut server = Connection::<Server, General>::new(limits);
    client.start().expect("client start");
    server.start().expect("server start");
    let mut pair = Self {
      client,
      server,
      client_next_uni: 2,
      server_next_uni: 3,
      next_bidi: 0,
      scratch: vec![0u8; 65_536],
      tx_stage: Vec::with_capacity(8192),
    };
    pair.pump_handshake();
    pair
  }

  fn pump_handshake(&mut self) {
    let mut dummy_hdrs = Vec::new();
    let mut dummy_body = Vec::new();
    loop {
      let a = self
        .pump_client_to_server(false, &mut dummy_hdrs, &mut dummy_body)
        .0;
      let b = self
        .pump_server_to_client(false, &mut dummy_hdrs, &mut dummy_body)
        .0;
      if !a && !b {
        break;
      }
    }
  }

  fn pump_client_to_server(
    &mut self,
    record: bool,
    rec_hdrs: &mut Vec<(Vec<u8>, Vec<u8>)>,
    rec_body: &mut Vec<u8>,
  ) -> (bool, u64) {
    let mut moved = false;
    let mut acc = 0u64;
    while let Some(tx) = self.client.poll_transmit() {
      moved = true;
      let kind = tx.kind();
      let fin = tx.fin();
      self.tx_stage.clear();
      self.tx_stage.extend_from_slice(tx.bytes());
      let sid = match kind {
        StreamKind::OpenUni(role) => {
          let id = StreamId::new(self.client_next_uni);
          self.client_next_uni += 4;
          self.client.provide_stream(role, id);
          id
        }
        StreamKind::Existing(id) => id,
        other => panic!("unexpected client transmit kind: {other:?}"),
      };
      if !self.tx_stage.is_empty() {
        let mut frames = self
          .server
          .handle_stream(sid, &self.tx_stage, &mut self.scratch)
          .expect("server handle_stream");
        while let Some(frame) = frames.next().expect("server frames next") {
          match frame {
            Frame::Request(mut hs) => {
              while let Some(p) = hs.next().expect("server req header") {
                let n = p.name().as_bytes();
                let v = p.value();
                acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
                if record {
                  rec_hdrs.push((n.to_vec(), v.to_vec()));
                }
              }
            }
            Frame::Data(d) => {
              let d = d.payload();
              acc = acc.wrapping_add(d.len() as u64);
              if record {
                rec_body.extend_from_slice(d);
              }
            }
            _ => {}
          }
        }
      }
      if fin {
        self
          .server
          .handle_stream_fin(sid)
          .expect("server handle_stream_fin");
      }
    }
    while self.server.poll_event().is_some() {}
    (moved, acc)
  }

  fn pump_server_to_client(
    &mut self,
    record: bool,
    rec_hdrs: &mut Vec<(Vec<u8>, Vec<u8>)>,
    rec_body: &mut Vec<u8>,
  ) -> (bool, u64) {
    let mut moved = false;
    let mut acc = 0u64;
    while let Some(tx) = self.server.poll_transmit() {
      moved = true;
      let kind = tx.kind();
      let fin = tx.fin();
      self.tx_stage.clear();
      self.tx_stage.extend_from_slice(tx.bytes());
      let sid = match kind {
        StreamKind::OpenUni(role) => {
          let id = StreamId::new(self.server_next_uni);
          self.server_next_uni += 4;
          self.server.provide_stream(role, id);
          id
        }
        StreamKind::Existing(id) => id,
        other => panic!("unexpected server transmit kind: {other:?}"),
      };
      let read = self.client_reads(sid, record, rec_hdrs, rec_body);
      acc = acc.wrapping_add(read);
      if fin {
        self
          .client
          .handle_stream_fin(sid)
          .expect("client handle_stream_fin");
      }
    }
    while self.client.poll_event().is_some() {}
    (moved, acc)
  }

  /// The client reads what is staged for it on stream `sid`.
  fn client_reads(
    &mut self,
    sid: StreamId,
    record: bool,
    rec_hdrs: &mut Vec<(Vec<u8>, Vec<u8>)>,
    rec_body: &mut Vec<u8>,
  ) -> u64 {
    let mut acc = 0u64;
    if self.tx_stage.is_empty() {
      return acc;
    }
    let mut frames = self
      .client
      .handle_stream(sid, &self.tx_stage, &mut self.scratch)
      .expect("client handle_stream");
    while let Some(frame) = frames.next().expect("client frames next") {
      match frame {
        Frame::Response {
          headers: mut hs, ..
        } => {
          while let Some(p) = hs.next().expect("client resp header") {
            let n = p.name().as_bytes();
            let v = p.value();
            acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
            if record {
              rec_hdrs.push((n.to_vec(), v.to_vec()));
            }
          }
        }
        Frame::Data(d) => {
          let d = d.payload();
          if !d.is_empty() {
            acc = acc.wrapping_add(d[0] as u64 + d.len() as u64);
          }
          if record {
            rec_body.extend_from_slice(d);
          }
        }
        _ => {}
      }
    }
    acc
  }

  /// Runs one complete request -> response (+ optional body) exchange and retires the stream.
  pub fn exchange(
    &mut self,
    req: &[(String, String)],
    resp: &[(String, String)],
    resp_body: Option<Bytes>,
    record: bool,
    req_out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    resp_out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    body_out: &mut Vec<u8>,
  ) -> u64 {
    let sid = StreamId::new(self.next_bidi);
    self.next_bidi += 4;
    if record {
      req_out.clear();
      resp_out.clear();
      body_out.clear();
    }
    let mut dummy_body = Vec::new();
    let mut acc = 0u64;

    self
      .client
      .open_request(sid, &OwnedSliceHeaders(req))
      .expect("client open_request");
    self.client.finish(sid).expect("client finish");
    self.server.provide_stream(StreamRole::Request, sid);
    let (_, a) = self.pump_client_to_server(record, req_out, &mut dummy_body);
    acc = acc.wrapping_add(a);

    self
      .server
      .send_response(sid, &OwnedSliceHeaders(resp), true)
      .expect("server send_response");
    if let Some(body) = resp_body {
      // The head goes out before the body, whose payload the driver carries itself.
      let (_, head) = self.pump_server_to_client(record, resp_out, body_out);
      let start = self
        .server
        .start_data(sid, body.len(), false)
        .expect("server start_data");
      self.tx_stage.clear();
      self.tx_stage.extend_from_slice(start.header());
      self.tx_stage.extend_from_slice(&body);
      let read = self.client_reads(sid, record, resp_out, body_out);
      acc = acc.wrapping_add(head).wrapping_add(read);
    }
    self.server.finish(sid).expect("server finish");

    // Flush response and any QPACK decoder acknowledgments on both sides.
    loop {
      let (m1, a1) = self.pump_server_to_client(record, resp_out, body_out);
      let (m2, a2) = self.pump_client_to_server(false, req_out, &mut dummy_body);
      acc = acc.wrapping_add(a1).wrapping_add(a2);
      if !m1 && !m2 {
        break;
      }
    }
    acc
  }
}

fn build_7c_cases(track_alloc: bool) -> Vec<BenchCase> {
  let req = request_oracle();
  let resp0 = response_oracle_with_len("0");
  let changing = changing_request_oracles();
  let repeat_bytes = req.raw_bytes + resp0.raw_bytes;
  let changing_conn_bytes: usize = changing.iter().map(|o| o.raw_bytes + resp0.raw_bytes).sum();
  let changing_codec_bytes: usize = changing.iter().map(|o| o.raw_bytes).sum();

  let mut out = Vec::new();

  // ---- 7c repeat (headline group: qpack_dyn_via_conn) ----

  // fulmar h3-proto::Connection (configure_qpack 4096, 8, 4096)
  {
    let req_chk = req.clone();
    let resp_chk = resp0.clone();
    let req_fields = req.fields.clone();
    let resp_fields = resp0.fields.clone();
    let mut pair = FulmarH3Pair::new(4096, 8);
    let mut d_req = Vec::new();
    let mut d_resp = Vec::new();
    let mut d_body = Vec::new();
    for _ in 0..9 {
      pair.exchange(
        &req_fields,
        &resp_fields,
        None,
        false,
        &mut d_req,
        &mut d_resp,
        &mut d_body,
      );
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_repeat",
        workload_label: "QPACK dynamic repeat (10th block, 4 KiB table)",
        operation_group: "qpack_dyn_via_conn",
        contender_id: "fulmar",
        input_bytes: repeat_bytes,
        implementation: "h3-proto::Connection (configure_qpack 4 KiB)",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "DynamicQpack is pub(crate); measured via Connection (req+bodyless resp + QPACK streams)",
      },
      check: Box::new(move || {
        let mut p = FulmarH3Pair::new(4096, 8);
        let mut rq = Vec::new();
        let mut rs = Vec::new();
        let mut bd = Vec::new();
        for _ in 0..10 {
          p.exchange(
            &req_chk.fields,
            &resp_chk.fields,
            None,
            true,
            &mut rq,
            &mut rs,
            &mut bd,
          );
        }
        verify_recorded(&rq, &req_chk)?;
        verify_recorded(&rs, &resp_chk)
      }),
      run: Box::new(move || {
        pair.exchange(
          black_box(&req_fields),
          black_box(&resp_fields),
          None,
          false,
          &mut d_req,
          &mut d_resp,
          &mut d_body,
        )
      }),
    });
  }

  // nghttp3_conn (4096 cap, 8 blocked)
  {
    let req_chk = req.clone();
    let resp_chk = resp0.clone();
    let req_nv = Ng3Headers::from_oracle(&req);
    let resp_nv = Ng3Headers::from_oracle(&resp0);
    let mut pair = Ng3ConnPair::new(4096, 8, track_alloc);
    for _ in 0..9 {
      pair.exchange(req_nv.as_slice(), resp_nv.as_slice(), None, false);
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_repeat",
        workload_label: "QPACK dynamic repeat (10th block, 4 KiB table)",
        operation_group: "qpack_dyn_via_conn",
        contender_id: "nghttp3",
        input_bytes: repeat_bytes,
        implementation: "nghttp3_conn (4 KiB dynamic QPACK)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "same req+bodyless resp exchange over nghttp3_conn with 4 KiB QPACK",
      },
      check: Box::new(move || {
        let rq_nv = Ng3Headers::from_oracle(&req_chk);
        let rs_nv = Ng3Headers::from_oracle(&resp_chk);
        let mut p = Ng3ConnPair::new(4096, 8, false);
        for _ in 0..10 {
          p.exchange(rq_nv.as_slice(), rs_nv.as_slice(), None, true);
        }
        verify_recorded(&p.server_state.recorded_headers, &req_chk)?;
        verify_recorded(&p.client_state.recorded_headers, &resp_chk)
      }),
      run: Box::new(move || {
        pair.exchange(
          black_box(req_nv.as_slice()),
          black_box(resp_nv.as_slice()),
          None,
          false,
        )
      }),
    });
  }

  // ---- 7c changing (256 blocks, headline group: qpack_dyn_via_conn) ----

  // fulmar h3-proto::Connection
  {
    let changing_chk = changing.clone();
    let resp_chk = resp0.clone();
    let changing_fields: Vec<Vec<(String, String)>> =
      changing.iter().map(|o| o.fields.clone()).collect();
    let resp_fields = resp0.fields.clone();
    let mut pair = FulmarH3Pair::new(4096, 8);
    let mut d_req = Vec::new();
    let mut d_resp = Vec::new();
    let mut d_body = Vec::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_changing",
        workload_label: "QPACK dynamic changing (256 blocks, 4 KiB table)",
        operation_group: "qpack_dyn_via_conn",
        contender_id: "fulmar",
        input_bytes: changing_conn_bytes,
        implementation: "h3-proto::Connection (configure_qpack 4 KiB)",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "256 distinct req+bodyless resp exchanges through Connection with 4 KiB QPACK",
      },
      check: Box::new(move || {
        let mut p = FulmarH3Pair::new(4096, 8);
        let mut rq = Vec::new();
        let mut rs = Vec::new();
        let mut bd = Vec::new();
        for orc in &changing_chk {
          p.exchange(
            &orc.fields,
            &resp_chk.fields,
            None,
            true,
            &mut rq,
            &mut rs,
            &mut bd,
          );
          verify_recorded(&rq, orc)?;
          verify_recorded(&rs, &resp_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for f in black_box(&changing_fields) {
          acc = acc.wrapping_add(pair.exchange(
            f,
            black_box(&resp_fields),
            None,
            false,
            &mut d_req,
            &mut d_resp,
            &mut d_body,
          ));
        }
        acc
      }),
    });
  }

  // nghttp3_conn
  {
    let changing_chk = changing.clone();
    let resp_chk = resp0.clone();
    let changing_nvs: Vec<Ng3Headers> = changing.iter().map(Ng3Headers::from_oracle).collect();
    let resp_nv = Ng3Headers::from_oracle(&resp0);
    let mut pair = Ng3ConnPair::new(4096, 8, track_alloc);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_changing",
        workload_label: "QPACK dynamic changing (256 blocks, 4 KiB table)",
        operation_group: "qpack_dyn_via_conn",
        contender_id: "nghttp3",
        input_bytes: changing_conn_bytes,
        implementation: "nghttp3_conn (4 KiB dynamic QPACK)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "256 distinct req+bodyless resp exchanges through nghttp3_conn with 4 KiB QPACK",
      },
      check: Box::new(move || {
        let rs_nv = Ng3Headers::from_oracle(&resp_chk);
        let mut p = Ng3ConnPair::new(4096, 8, false);
        for orc in &changing_chk {
          let rq_nv = Ng3Headers::from_oracle(orc);
          p.exchange(rq_nv.as_slice(), rs_nv.as_slice(), None, true);
          verify_recorded(&p.server_state.recorded_headers, orc)?;
          verify_recorded(&p.client_state.recorded_headers, &resp_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for rq in black_box(&changing_nvs) {
          acc = acc.wrapping_add(pair.exchange(
            rq.as_slice(),
            black_box(resp_nv.as_slice()),
            None,
            false,
          ));
        }
        acc
      }),
    });
  }

  // ---- 7c repeat (reference standalone codec group: qpack_dyn_codec) ----

  // nghttp3 standalone dynamic QPACK (repeat)
  {
    let req_chk = req.clone();
    let resp_chk = resp0.clone();
    let req_nv = Ng3Headers::from_oracle(&req);
    let resp_nv = Ng3Headers::from_oracle(&resp0);
    let mut enc = Ng3QpackEncoder::new(4096, 8, track_alloc);
    let mut dec = Ng3QpackDecoder::new(4096, 8, track_alloc);
    let mut block = Vec::with_capacity(4096);
    let mut dbuf = [0u8; 256];
    let step = |e: &mut Ng3QpackEncoder,
                d: &mut Ng3QpackDecoder,
                nvs: &[nghttp3_sys::nghttp3_nv],
                blk: &mut Vec<u8>,
                db: &mut [u8]|
     -> u64 {
      e.encode(0, nvs);
      d.read_encoder(e.enc_stream_slice());
      blk.clear();
      blk.extend_from_slice(e.prefix_slice());
      blk.extend_from_slice(e.block_slice());
      let mut acc = 0u64;
      d.decode_block(blk, |n, v| {
        acc = acc.wrapping_add(black_box(n).len() as u64 + black_box(v).len() as u64);
      });
      let dn = d.write_decoder_stream(db);
      e.read_decoder(&db[..dn]);
      acc
    };
    for _ in 0..9 {
      step(&mut enc, &mut dec, req_nv.as_slice(), &mut block, &mut dbuf);
      step(
        &mut enc,
        &mut dec,
        resp_nv.as_slice(),
        &mut block,
        &mut dbuf,
      );
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_repeat",
        workload_label: "QPACK dynamic repeat (10th block, 4 KiB table)",
        operation_group: "qpack_dyn_codec",
        contender_id: "nghttp3",
        input_bytes: repeat_bytes,
        implementation: "nghttp3_qpack_encoder+decoder (4 KiB)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "standalone QPACK codec without HTTP/3 framing (reference)",
      },
      check: Box::new(move || {
        let rq_nv = Ng3Headers::from_oracle(&req_chk);
        let rs_nv = Ng3Headers::from_oracle(&resp_chk);
        let mut e = Ng3QpackEncoder::new(4096, 8, false);
        let mut d = Ng3QpackDecoder::new(4096, 8, false);
        let mut blk = Vec::new();
        let mut db = [0u8; 256];
        let mut got = Vec::new();
        for _ in 0..10 {
          for (nvs, orc) in [(rq_nv.as_slice(), &req_chk), (rs_nv.as_slice(), &resp_chk)] {
            e.encode(0, nvs);
            d.read_encoder(e.enc_stream_slice());
            blk.clear();
            blk.extend_from_slice(e.prefix_slice());
            blk.extend_from_slice(e.block_slice());
            got.clear();
            d.decode_block(&blk, |n, v| got.push((n.to_vec(), v.to_vec())));
            verify_recorded(&got, orc)?;
            let dn = d.write_decoder_stream(&mut db);
            e.read_decoder(&db[..dn]);
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let a = step(
          &mut enc,
          &mut dec,
          black_box(req_nv.as_slice()),
          &mut block,
          &mut dbuf,
        );
        let b = step(
          &mut enc,
          &mut dec,
          black_box(resp_nv.as_slice()),
          &mut block,
          &mut dbuf,
        );
        a.wrapping_add(b)
      }),
    });
  }

  // ls-qpack standalone dynamic QPACK (repeat)
  {
    let req_chk = req.clone();
    let resp_chk = resp0.clone();
    let req_h = LsqHeaders::from_oracle(&req);
    let resp_h = LsqHeaders::from_oracle(&resp0);
    let mut enc = LsqEncoder::new(4096, 4096, 8);
    let mut dec = LsqDecoder::new(4096, 8);
    dec.feed_encoder(&enc.sdtc);
    let mut sid = 0u64;
    let mut ici_buf = [0u8; 16];
    let step = |e: &mut LsqEncoder,
                d: &mut LsqDecoder,
                s: &mut u64,
                hdrs: &[ls_qpack_rs_sys::lsxpack_header],
                ici: &mut [u8]|
     -> u64 {
      let cur_sid = *s;
      *s += 4;
      let (hlen, elen) = e.encode_block(cur_sid, 0, hdrs);
      if elen > 0 {
        d.feed_encoder(&e.enc_buf[..elen]);
      }
      let (acc, ack_len) = d.decode_block(cur_sid, &e.out_block[..hlen], false);
      if ack_len > 0 {
        e.feed_decoder(d.ack_bytes(ack_len));
      }
      let ici_len = d.write_ici(ici);
      if ici_len > 0 {
        e.feed_decoder(&ici[..ici_len]);
      }
      acc
    };
    for _ in 0..9 {
      step(&mut enc, &mut dec, &mut sid, req_h.as_slice(), &mut ici_buf);
      step(
        &mut enc,
        &mut dec,
        &mut sid,
        resp_h.as_slice(),
        &mut ici_buf,
      );
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_repeat",
        workload_label: "QPACK dynamic repeat (10th block, 4 KiB table)",
        operation_group: "qpack_dyn_codec",
        contender_id: "ls-qpack",
        input_bytes: repeat_bytes,
        implementation: "lsqpack_enc+dec (4 KiB)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "standalone C ls-qpack dynamic codec without HTTP/3 framing (reference)",
      },
      check: Box::new(move || {
        let rq_h = LsqHeaders::from_oracle(&req_chk);
        let rs_h = LsqHeaders::from_oracle(&resp_chk);
        let mut e = LsqEncoder::new(4096, 4096, 8);
        let mut d = LsqDecoder::new(4096, 8);
        d.feed_encoder(&e.sdtc);
        let mut s = 0u64;
        let mut ici = [0u8; 16];
        for _ in 0..10 {
          for (hdrs, orc) in [(rq_h.as_slice(), &req_chk), (rs_h.as_slice(), &resp_chk)] {
            let cur_sid = s;
            s += 4;
            let (hlen, elen) = e.encode_block(cur_sid, 0, hdrs);
            if elen > 0 {
              d.feed_encoder(&e.enc_buf[..elen]);
            }
            let (_, ack_len) = d.decode_block(cur_sid, &e.out_block[..hlen], true);
            verify_recorded(&d.take_recorded(), orc)?;
            if ack_len > 0 {
              e.feed_decoder(d.ack_bytes(ack_len));
            }
            let ici_len = d.write_ici(&mut ici);
            if ici_len > 0 {
              e.feed_decoder(&ici[..ici_len]);
            }
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let a = step(
          &mut enc,
          &mut dec,
          &mut sid,
          black_box(req_h.as_slice()),
          &mut ici_buf,
        );
        let b = step(
          &mut enc,
          &mut dec,
          &mut sid,
          black_box(resp_h.as_slice()),
          &mut ici_buf,
        );
        a.wrapping_add(b)
      }),
    });
  }

  // verilith-qpack standalone dynamic QPACK (repeat)
  {
    let req_chk = req.clone();
    let resp_chk = resp0.clone();
    let mut rq_vf = verilith_qpack::Fields::new();
    for (k, v) in &req.fields {
      rq_vf.push(k.as_bytes(), v.as_bytes(), false);
    }
    let mut rs_vf = verilith_qpack::Fields::new();
    for (k, v) in &resp0.fields {
      rs_vf.push(k.as_bytes(), v.as_bytes(), false);
    }
    let mut enc = verilith_qpack::encoder::Encoder::new(4096, 8, 4096).expect("verilith enc");
    let mut dec = verilith_qpack::Decoder::new(4096, 8, 65_536).expect("verilith dec");
    let mut es = Vec::with_capacity(4096);
    let mut ds = Vec::with_capacity(256);
    let mut blk = Vec::with_capacity(4096);
    let mut ready = Vec::new();
    let mut dec_out = verilith_qpack::Fields::new();
    enc.take_output(&mut es);
    assert!(dec.feed_encoder(&es, &mut ready));
    es.clear();
    let mut sid = 0u64;
    let step = |e: &mut verilith_qpack::encoder::Encoder,
                d: &mut verilith_qpack::Decoder,
                s: &mut u64,
                f: &verilith_qpack::Fields,
                es_b: &mut Vec<u8>,
                ds_b: &mut Vec<u8>,
                blk_b: &mut Vec<u8>,
                rdy: &mut Vec<u64>,
                out_f: &mut verilith_qpack::Fields|
     -> u64 {
      let cur_sid = *s;
      *s += 4;
      blk_b.clear();
      e.encode(cur_sid, f, blk_b);
      es_b.clear();
      e.take_output(es_b);
      if !es_b.is_empty() {
        rdy.clear();
        assert!(d.feed_encoder(es_b, rdy));
      }
      assert_eq!(d.decode(cur_sid, blk_b, out_f), verilith_qpack::Res::Done);
      ds_b.clear();
      d.take_output(ds_b);
      if !ds_b.is_empty() {
        assert!(e.feed_decoder(ds_b));
      }
      let mut acc = 0u64;
      for i in 0..out_f.len() {
        let (n, v, _) = out_f.get(i);
        acc = acc.wrapping_add(black_box(n).len() as u64 + black_box(v).len() as u64);
      }
      acc
    };
    for _ in 0..9 {
      step(
        &mut enc,
        &mut dec,
        &mut sid,
        &rq_vf,
        &mut es,
        &mut ds,
        &mut blk,
        &mut ready,
        &mut dec_out,
      );
      step(
        &mut enc,
        &mut dec,
        &mut sid,
        &rs_vf,
        &mut es,
        &mut ds,
        &mut blk,
        &mut ready,
        &mut dec_out,
      );
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_repeat",
        workload_label: "QPACK dynamic repeat (10th block, 4 KiB table)",
        operation_group: "qpack_dyn_codec",
        contender_id: "verilith-qpack",
        input_bytes: repeat_bytes,
        implementation: "verilith_qpack::Encoder+Decoder (4 KiB)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "standalone verilith-qpack dynamic codec without HTTP/3 framing (reference)",
      },
      check: Box::new(move || {
        let mut rq_f = verilith_qpack::Fields::new();
        for (k, v) in &req_chk.fields {
          rq_f.push(k.as_bytes(), v.as_bytes(), false);
        }
        let mut rs_f = verilith_qpack::Fields::new();
        for (k, v) in &resp_chk.fields {
          rs_f.push(k.as_bytes(), v.as_bytes(), false);
        }
        let mut e = verilith_qpack::encoder::Encoder::new(4096, 8, 4096).expect("verilith enc");
        let mut d = verilith_qpack::Decoder::new(4096, 8, 65_536).expect("verilith dec");
        let mut es_b = Vec::new();
        let mut ds_b = Vec::new();
        let mut blk_b = Vec::new();
        let mut rdy = Vec::new();
        let mut out_f = verilith_qpack::Fields::new();
        e.take_output(&mut es_b);
        if !d.feed_encoder(&es_b, &mut rdy) {
          return Err(String::from("verilith-qpack SDTC feed failed"));
        }
        let mut s = 0u64;
        for _ in 0..10 {
          for (f, orc) in [(&rq_f, &req_chk), (&rs_f, &resp_chk)] {
            let cur_sid = s;
            s += 4;
            blk_b.clear();
            e.encode(cur_sid, f, &mut blk_b);
            es_b.clear();
            e.take_output(&mut es_b);
            if !es_b.is_empty() && !d.feed_encoder(&es_b, &mut rdy) {
              return Err(String::from("verilith-qpack feed_encoder failed"));
            }
            let res = d.decode(cur_sid, &blk_b, &mut out_f);
            if res != verilith_qpack::Res::Done {
              return Err(format!("verilith-qpack decode failed: {res:?}"));
            }
            verify_fields(
              orc,
              (0..out_f.len()).map(|i| {
                let (n, v, _) = out_f.get(i);
                (n, v)
              }),
            )?;
            ds_b.clear();
            d.take_output(&mut ds_b);
            if !ds_b.is_empty() && !e.feed_decoder(&ds_b) {
              return Err(String::from("verilith-qpack feed_decoder failed"));
            }
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let a = step(
          &mut enc,
          &mut dec,
          &mut sid,
          black_box(&rq_vf),
          &mut es,
          &mut ds,
          &mut blk,
          &mut ready,
          &mut dec_out,
        );
        let b = step(
          &mut enc,
          &mut dec,
          &mut sid,
          black_box(&rs_vf),
          &mut es,
          &mut ds,
          &mut blk,
          &mut ready,
          &mut dec_out,
        );
        a.wrapping_add(b)
      }),
    });
  }

  // ---- 7c changing (reference standalone codec group: qpack_dyn_codec) ----

  // nghttp3 standalone dynamic QPACK (256 changing blocks)
  {
    let changing_chk = changing.clone();
    let changing_nvs: Vec<Ng3Headers> = changing.iter().map(Ng3Headers::from_oracle).collect();
    let mut enc = Ng3QpackEncoder::new(4096, 8, track_alloc);
    let mut dec = Ng3QpackDecoder::new(4096, 8, track_alloc);
    let mut block = Vec::with_capacity(4096);
    let mut dbuf = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_changing",
        workload_label: "QPACK dynamic changing (256 blocks, 4 KiB table)",
        operation_group: "qpack_dyn_codec",
        contender_id: "nghttp3",
        input_bytes: changing_codec_bytes,
        implementation: "nghttp3_qpack_encoder+decoder (4 KiB)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "standalone QPACK codec over 256 changing blocks without HTTP/3 framing (reference)",
      },
      check: Box::new(move || {
        let mut e = Ng3QpackEncoder::new(4096, 8, false);
        let mut d = Ng3QpackDecoder::new(4096, 8, false);
        let mut blk = Vec::new();
        let mut db = [0u8; 256];
        let mut got = Vec::new();
        for orc in &changing_chk {
          let nv = Ng3Headers::from_oracle(orc);
          e.encode(0, nv.as_slice());
          d.read_encoder(e.enc_stream_slice());
          blk.clear();
          blk.extend_from_slice(e.prefix_slice());
          blk.extend_from_slice(e.block_slice());
          got.clear();
          d.decode_block(&blk, |n, v| got.push((n.to_vec(), v.to_vec())));
          verify_recorded(&got, orc)?;
          let dn = d.write_decoder_stream(&mut db);
          e.read_decoder(&db[..dn]);
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for nv in black_box(&changing_nvs) {
          enc.encode(0, nv.as_slice());
          dec.read_encoder(enc.enc_stream_slice());
          block.clear();
          block.extend_from_slice(enc.prefix_slice());
          block.extend_from_slice(enc.block_slice());
          dec.decode_block(&block, |n, v| {
            acc = acc.wrapping_add(black_box(n).len() as u64 + black_box(v).len() as u64);
          });
          let dn = dec.write_decoder_stream(&mut dbuf);
          enc.read_decoder(&dbuf[..dn]);
        }
        acc
      }),
    });
  }

  // ls-qpack standalone dynamic QPACK (256 changing blocks)
  {
    let changing_chk = changing.clone();
    let changing_hdrs: Vec<LsqHeaders> = changing.iter().map(LsqHeaders::from_oracle).collect();
    let mut enc = LsqEncoder::new(4096, 4096, 8);
    let mut dec = LsqDecoder::new(4096, 8);
    dec.feed_encoder(&enc.sdtc);
    let mut sid = 0u64;
    let mut ici = [0u8; 16];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_changing",
        workload_label: "QPACK dynamic changing (256 blocks, 4 KiB table)",
        operation_group: "qpack_dyn_codec",
        contender_id: "ls-qpack",
        input_bytes: changing_codec_bytes,
        implementation: "lsqpack_enc+dec (4 KiB)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "standalone C ls-qpack over 256 changing blocks without HTTP/3 framing (reference)",
      },
      check: Box::new(move || {
        let mut e = LsqEncoder::new(4096, 4096, 8);
        let mut d = LsqDecoder::new(4096, 8);
        d.feed_encoder(&e.sdtc);
        let mut s = 0u64;
        let mut ici_b = [0u8; 16];
        for orc in &changing_chk {
          let h = LsqHeaders::from_oracle(orc);
          let cur_sid = s;
          s += 4;
          let (hlen, elen) = e.encode_block(cur_sid, 0, h.as_slice());
          if elen > 0 {
            d.feed_encoder(&e.enc_buf[..elen]);
          }
          let (_, ack_len) = d.decode_block(cur_sid, &e.out_block[..hlen], true);
          verify_recorded(&d.take_recorded(), orc)?;
          if ack_len > 0 {
            e.feed_decoder(d.ack_bytes(ack_len));
          }
          let ici_len = d.write_ici(&mut ici_b);
          if ici_len > 0 {
            e.feed_decoder(&ici_b[..ici_len]);
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for h in black_box(&changing_hdrs) {
          let cur_sid = sid;
          sid += 4;
          let (hlen, elen) = enc.encode_block(cur_sid, 0, h.as_slice());
          if elen > 0 {
            dec.feed_encoder(&enc.enc_buf[..elen]);
          }
          let (a, ack_len) = dec.decode_block(cur_sid, &enc.out_block[..hlen], false);
          acc = acc.wrapping_add(a);
          if ack_len > 0 {
            enc.feed_decoder(dec.ack_bytes(ack_len));
          }
          let ici_len = dec.write_ici(&mut ici);
          if ici_len > 0 {
            enc.feed_decoder(&ici[..ici_len]);
          }
        }
        acc
      }),
    });
  }

  // verilith-qpack standalone dynamic QPACK (256 changing blocks)
  {
    let changing_chk = changing.clone();
    let changing_vf: Vec<verilith_qpack::Fields> = changing
      .iter()
      .map(|orc| {
        let mut f = verilith_qpack::Fields::new();
        for (k, v) in &orc.fields {
          f.push(k.as_bytes(), v.as_bytes(), false);
        }
        f
      })
      .collect();
    let mut enc = verilith_qpack::encoder::Encoder::new(4096, 8, 4096).expect("verilith enc");
    let mut dec = verilith_qpack::Decoder::new(4096, 8, 65_536).expect("verilith dec");
    let mut es = Vec::with_capacity(4096);
    let mut ds = Vec::with_capacity(256);
    let mut blk = Vec::with_capacity(4096);
    let mut ready = Vec::new();
    let mut dec_out = verilith_qpack::Fields::new();
    enc.take_output(&mut es);
    assert!(dec.feed_encoder(&es, &mut ready));
    es.clear();
    let mut sid = 0u64;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite7",
        workload_id: "7c_qpack_dyn_changing",
        workload_label: "QPACK dynamic changing (256 blocks, 4 KiB table)",
        operation_group: "qpack_dyn_codec",
        contender_id: "verilith-qpack",
        input_bytes: changing_codec_bytes,
        implementation: "verilith_qpack::Encoder+Decoder (4 KiB)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "standalone verilith-qpack over 256 changing blocks without HTTP/3 framing (reference)",
      },
      check: Box::new(move || {
        let mut e = verilith_qpack::encoder::Encoder::new(4096, 8, 4096).expect("verilith enc");
        let mut d = verilith_qpack::Decoder::new(4096, 8, 65_536).expect("verilith dec");
        let mut es_b = Vec::new();
        let mut ds_b = Vec::new();
        let mut blk_b = Vec::new();
        let mut rdy = Vec::new();
        let mut out_f = verilith_qpack::Fields::new();
        e.take_output(&mut es_b);
        if !d.feed_encoder(&es_b, &mut rdy) {
          return Err(String::from("verilith-qpack SDTC feed failed"));
        }
        let mut s = 0u64;
        for orc in &changing_chk {
          let mut f = verilith_qpack::Fields::new();
          for (k, v) in &orc.fields {
            f.push(k.as_bytes(), v.as_bytes(), false);
          }
          let cur_sid = s;
          s += 4;
          blk_b.clear();
          e.encode(cur_sid, &f, &mut blk_b);
          es_b.clear();
          e.take_output(&mut es_b);
          if !es_b.is_empty() && !d.feed_encoder(&es_b, &mut rdy) {
            return Err(String::from("verilith-qpack feed_encoder failed"));
          }
          let res = d.decode(cur_sid, &blk_b, &mut out_f);
          if res != verilith_qpack::Res::Done {
            return Err(format!("verilith-qpack decode failed: {res:?}"));
          }
          verify_fields(
            orc,
            (0..out_f.len()).map(|i| {
              let (n, v, _) = out_f.get(i);
              (n, v)
            }),
          )?;
          ds_b.clear();
          d.take_output(&mut ds_b);
          if !ds_b.is_empty() && !e.feed_decoder(&ds_b) {
            return Err(String::from("verilith-qpack feed_decoder failed"));
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for f in black_box(&changing_vf) {
          let cur_sid = sid;
          sid += 4;
          blk.clear();
          enc.encode(cur_sid, f, &mut blk);
          es.clear();
          enc.take_output(&mut es);
          if !es.is_empty() {
            ready.clear();
            assert!(dec.feed_encoder(&es, &mut ready));
          }
          assert_eq!(dec.decode(cur_sid, &blk, &mut dec_out), verilith_qpack::Res::Done);
          ds.clear();
          dec.take_output(&mut ds);
          if !ds.is_empty() {
            assert!(enc.feed_decoder(&ds));
          }
          for i in 0..dec_out.len() {
            let (n, v, _) = dec_out.get(i);
            acc = acc.wrapping_add(black_box(n).len() as u64 + black_box(v).len() as u64);
          }
        }
        acc
      }),
    });
  }

  out
}

pub fn build_qpack_cases(track_alloc: bool) -> Vec<BenchCase> {
  let req = request_oracle();
  let resp = response_oracle();
  let mut out = Vec::new();
  out.extend(build_7a_for(
    "7a_qpack_static_req",
    "QPACK static decode (18-line request)",
    QPACK_REQUEST_SRC,
    req.clone(),
    track_alloc,
  ));
  out.extend(build_7a_for(
    "7a_qpack_static_resp",
    "QPACK static decode (12-line response)",
    QPACK_RESPONSE_SRC,
    resp.clone(),
    track_alloc,
  ));
  out.extend(build_7b_for(
    "7b_qpack_static_enc_req",
    "QPACK static encode (18-line request)",
    req,
    track_alloc,
  ));
  out.extend(build_7b_for(
    "7b_qpack_static_enc_resp",
    "QPACK static encode (12-line response)",
    resp,
    track_alloc,
  ));
  out.extend(build_7c_cases(track_alloc));
  out
}
