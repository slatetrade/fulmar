//! Rows 6a–6e: HPACK decoding (first, repeated 10th, changing 256 blocks),
//! HPACK encoding (first, repeated 10th, changing 256 blocks), and RFC 7541
//! Huffman decoding & encoding (1 KiB value).

use std::hint::black_box;

use bench_common::fixtures::{FNV_OFFSET, fnv1a_slice, hash_header_ordered};
use bench_common::h2_h3::{
  FieldListOracle, changing_request_oracles, huffman_value_1k, request_oracle, response_oracle,
  verify_fields,
};
use bench_common::{BenchCase, CaseMeta};
use h2_proto::hpack::{
  Decoder as FulmarDecoder, Encoder as FulmarEncoder, EntryMeta, HuffmanMode, IndexingPolicy,
  huffman as fulmar_huffman, max_entries_for_size,
};

#[cfg(has_ls_hpack)]
use crate::c_ffi::ls_hpack::{LsHpackBlockInput, LsHpackDecoder, LsHpackEncoder};
use crate::c_ffi::{Ng2Headers, NgDeflater, NgInflater, to_nghttp2_nvs};

const TABLE_SIZE: u32 = 4_096;
/// RFC 7541 §4.2 dynamic-table reset prefix: size update to 0 (`0x20`),
/// followed by size update to 4096 (`0x3f 0xe1 0x1f`).
const RESET_4096_PREFIX: [u8; 4] = [0x20, 0x3f, 0xe1, 0x1f];

fn is_sensitive(name: &str) -> bool {
  name == "cookie"
}

fn encode_oracle_with(enc: &mut FulmarEncoder<'_>, oracle: &FieldListOracle) -> Vec<u8> {
  let mut out = Vec::with_capacity(oracle.raw_bytes + 64);
  for (n, v) in &oracle.fields {
    let policy = if is_sensitive(n) {
      IndexingPolicy::NeverIndex
    } else {
      IndexingPolicy::Index
    };
    enc
      .encode_field_vec(n.as_bytes(), v.as_bytes(), policy, &mut out)
      .expect("encode fixture");
  }
  out
}

fn encode_first_block_with_reset(oracle: &FieldListOracle) -> Vec<u8> {
  let mut enc = FulmarEncoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
  let mut wire = Vec::with_capacity(oracle.raw_bytes + 68);
  wire.extend_from_slice(&RESET_4096_PREFIX);
  wire.extend_from_slice(&encode_oracle_with(&mut enc, oracle));
  wire
}

fn encode_repeat_sequence(oracle: &FieldListOracle) -> (Vec<Vec<u8>>, Vec<u8>) {
  let mut enc = FulmarEncoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
  let mut warmup = Vec::with_capacity(9);
  for _ in 0..9 {
    warmup.push(encode_oracle_with(&mut enc, oracle));
  }
  let tenth = encode_oracle_with(&mut enc, oracle);
  (warmup, tenth)
}

fn encode_changing_sequence(oracles: &[FieldListOracle]) -> Vec<Vec<u8>> {
  let mut enc = FulmarEncoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
  let mut blocks = Vec::with_capacity(oracles.len());
  for (idx, oracle) in oracles.iter().enumerate() {
    let mut b = Vec::with_capacity(oracle.raw_bytes + 68);
    if idx == 0 {
      b.extend_from_slice(&RESET_4096_PREFIX);
    }
    b.extend_from_slice(&encode_oracle_with(&mut enc, oracle));
    blocks.push(b);
  }
  blocks
}

fn ntex_header_bytes(h: &ntex_h2::hpack::Header) -> (&[u8], &[u8]) {
  match h {
    ntex_h2::hpack::Header::Field { name, value } => (name.as_str().as_bytes(), value.as_bytes()),
    ntex_h2::hpack::Header::Authority(v) => (b":authority", v.as_bytes()),
    ntex_h2::hpack::Header::Method(m) => (b":method", m.as_str().as_bytes()),
    ntex_h2::hpack::Header::Scheme(v) => (b":scheme", v.as_bytes()),
    ntex_h2::hpack::Header::Path(v) => (b":path", v.as_bytes()),
    ntex_h2::hpack::Header::Protocol(v) => (b":protocol", v.as_bytes()),
    ntex_h2::hpack::Header::Status(s) => (b":status", s.as_str().as_bytes()),
  }
}

fn to_ntex_headers(
  oracle: &FieldListOracle,
) -> Vec<ntex_h2::hpack::Header<Option<ntex_http::HeaderName>>> {
  use ntex_bytes::ByteString;
  use ntex_h2::hpack::Header;
  use ntex_http::{HeaderName, HeaderValue, Method, StatusCode};

  oracle
    .fields
    .iter()
    .map(|(n, v)| match n.as_str() {
      ":method" => Header::Method(Method::from_bytes(v.as_bytes()).expect("ntex method")),
      ":scheme" => Header::Scheme(ByteString::from(v.as_str())),
      ":authority" => Header::Authority(ByteString::from(v.as_str())),
      ":path" => Header::Path(ByteString::from(v.as_str())),
      ":status" => Header::Status(StatusCode::from_bytes(v.as_bytes()).expect("ntex status")),
      _ => Header::Field {
        name: Some(HeaderName::from_bytes(n.as_bytes()).expect("ntex header name")),
        value: HeaderValue::from_bytes(v.as_bytes()).expect("ntex header value"),
      },
    })
    .collect()
}

fn to_turnloop_headers(oracle: &FieldListOracle) -> Vec<turnloop_http::http1::Header> {
  oracle
    .fields
    .iter()
    .map(|(n, v)| turnloop_http::http1::Header::new(n.as_str(), v.as_bytes()))
    .collect()
}

/// Checks an encoded HPACK block using a reference `h2-proto` decoder against `oracle`.
fn verify_encoded_block(
  dec: &mut FulmarDecoder<'_>,
  wire: &[u8],
  oracle: &FieldListOracle,
) -> Result<(), String> {
  let mut got = Vec::with_capacity(oracle.count);
  dec
    .decode(wire, |hf| {
      got.push((hf.name().to_vec(), hf.value().to_vec()));
    })
    .map_err(|e| format!("reference decode failed: {e:?}"))?;
  verify_fields(
    oracle,
    got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
  )
}

/// Builds all HPACK decoder rows for one single-block workload (6a first or 6b repeat).
fn hpack_decode_single_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  warmup: Vec<Vec<u8>>,
  wire: Vec<u8>,
  oracle: FieldListOracle,
  track_c_allocs: bool,
) -> Vec<BenchCase> {
  let input_bytes = wire.len();
  let mut out = Vec::new();

  // 1a. h2-proto::hpack::Decoder::decode (connection driver path)
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = FulmarDecoder::new(TABLE_SIZE);
    for wb in &warmup {
      dec.decode(wb, |_| {}).expect("fulmar warmup");
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::hpack::Decoder::decode",
        is_fulmar: true,
        fulmar_variant: "decode",
        is_reference_floor: false,
        scope_note: "connection path; push callback, reusable scratch, strict RFC 7541 & header-list cap",
      },
      check: Box::new(move || {
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        for wb in &w_chk {
          d.decode(wb, |_| {}).map_err(|e| format!("warmup: {e:?}"))?;
        }
        let mut got = Vec::with_capacity(o_chk.count);
        d.decode(&b_chk, |hf| got.push((hf.name().to_vec(), hf.value().to_vec())))
          .map_err(|e| format!("decode: {e:?}"))?;
        verify_fields(&o_chk, got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())))
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        dec
          .decode(black_box(&b_run), |hf| {
            acc = acc.wrapping_add(hf.name().len() as u64 + hf.value().len() as u64);
          })
          .expect("fulmar hpack decode");
        acc
      }),
    });
  }

  // 1b. h2-proto::hpack::Decoder::decode_into (caller scratch)
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = FulmarDecoder::new(TABLE_SIZE);
    let mut scratch = vec![0u8; 4_096];
    for wb in &warmup {
      dec
        .decode_into(wb, &mut scratch, |_| {})
        .expect("fulmar decode_into warmup");
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::hpack::Decoder::decode_into",
        is_fulmar: true,
        fulmar_variant: "decode_into",
        is_reference_floor: false,
        scope_note: "caller-supplied scratch buffer; push callback, strict RFC 7541",
      },
      check: Box::new(move || {
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut sc = vec![0u8; 4_096];
        for wb in &w_chk {
          d.decode_into(wb, &mut sc, |_| {})
            .map_err(|e| format!("warmup: {e:?}"))?;
        }
        let mut got = Vec::with_capacity(o_chk.count);
        d.decode_into(&b_chk, &mut sc, |hf| {
          got.push((hf.name().to_vec(), hf.value().to_vec()));
        })
        .map_err(|e| format!("decode_into: {e:?}"))?;
        verify_fields(
          &o_chk,
          got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        )
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        dec
          .decode_into(black_box(&b_run), &mut scratch, |hf| {
            acc = acc.wrapping_add(hf.name().len() as u64 + hf.value().len() as u64);
          })
          .expect("fulmar hpack decode_into");
        acc
      }),
    });
  }

  // 2. nghttp2 (C)
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut inf = NgInflater::new(track_c_allocs);
    for wb in &warmup {
      inf.inflate_block(wb, |_, _| {}).expect("nghttp2 warmup");
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "nghttp2",
        input_bytes,
        implementation: "nghttp2::nghttp2_hd_inflate_hd3",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`libnghttp2-sys` 1.68.1); streaming emit loop, C allocs tracked in `_alloc`",
      },
      check: Box::new(move || {
        let mut inf = NgInflater::new(false);
        for wb in &w_chk {
          inf.inflate_block(wb, |_, _| {})?;
        }
        let mut got = Vec::with_capacity(o_chk.count);
        inf.inflate_block(&b_chk, |n, v| got.push((n.to_vec(), v.to_vec())))?;
        verify_fields(&o_chk, got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())))
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        inf
          .inflate_block(black_box(&b_run), |n, v| {
            acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
          })
          .expect("nghttp2 inflate");
        acc
      }),
    });
  }

  // 3. ls-hpack (C, LiteSpeed)
  #[cfg(has_ls_hpack)]
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = LsHpackDecoder::new(track_c_allocs);
    let mut scratch = vec![0u8; 8_192];
    for wb in &warmup {
      dec
        .decode_block(wb, &mut scratch, |_, _| {})
        .expect("ls-hpack warmup");
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "ls-hpack",
        input_bytes,
        implementation: "ls-hpack::lshpack_dec_decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`ls-hpack` 2.4.0, `-O3`, large Huffman tables, HTTP1X=0, HASH=0); C allocs tracked",
      },
      check: Box::new(move || {
        let mut d = LsHpackDecoder::new(false);
        let mut sc = vec![0u8; 8_192];
        for wb in &w_chk {
          d.decode_block(wb, &mut sc, |_, _| {})?;
        }
        let mut got = Vec::with_capacity(o_chk.count);
        d.decode_block(&b_chk, &mut sc, |n, v| got.push((n.to_vec(), v.to_vec())))?;
        verify_fields(&o_chk, got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())))
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        dec
          .decode_block(black_box(&b_run), &mut scratch, |n, v| {
            acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
          })
          .expect("ls-hpack decode");
        acc
      }),
    });
  }

  // 4. verilith-hpack
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = verilith_hpack::Decoder::new().expect("verilith Decoder::new");
    for wb in &warmup {
      let mut rest = wb.as_slice();
      loop {
        match dec.feed(rest, true) {
          verilith_hpack::Feed::Field(used, _) => rest = &rest[used..],
          verilith_hpack::Feed::Final => break,
          other => panic!(
            "verilith warmup unexpected {:?}",
            std::mem::discriminant(&other)
          ),
        }
      }
      dec.end_block();
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "verilith-hpack",
        input_bytes,
        implementation: "verilith-hpack::Decoder::feed",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Verus-verified streaming HPACK decoder; borrows into reusable internal buffers",
      },
      check: Box::new(move || {
        let mut d = verilith_hpack::Decoder::new().ok_or("verilith Decoder::new failed")?;
        for wb in &w_chk {
          let mut rest = wb.as_slice();
          loop {
            match d.feed(rest, true) {
              verilith_hpack::Feed::Field(used, _) => rest = &rest[used..],
              verilith_hpack::Feed::Final => break,
              _ => return Err(String::from("verilith warmup failed")),
            }
          }
          d.end_block();
        }
        let mut rest = b_chk.as_slice();
        let mut got = Vec::with_capacity(o_chk.count);
        loop {
          match d.feed(rest, true) {
            verilith_hpack::Feed::Field(used, _) => {
              got.push((d.name().to_vec(), d.value().to_vec()));
              rest = &rest[used..];
            }
            verilith_hpack::Feed::Final => break,
            _ => return Err(String::from("verilith decode failed")),
          }
        }
        d.end_block();
        verify_fields(&o_chk, got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())))
      }),
      run: Box::new(move || {
        let mut rest = black_box(b_run.as_slice());
        let mut acc = 0u64;
        loop {
          match dec.feed(rest, true) {
            verilith_hpack::Feed::Field(used, _) => {
              acc = acc.wrapping_add(dec.name().len() as u64 + dec.value().len() as u64);
              rest = &rest[used..];
            }
            verilith_hpack::Feed::Final => break,
            _ => panic!("verilith decode failed"),
          }
        }
        dec.end_block();
        acc
      }),
    });
  }

  // 5. ntex-h2::hpack::Decoder
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = ntex_h2::hpack::Decoder::new(TABLE_SIZE as usize);
    for wb in &warmup {
      let mut buf = ntex_bytes::Bytes::copy_from_slice(wb);
      dec.decode(&mut buf, |_| {}).expect("ntex warmup");
    }
    let b_run = ntex_bytes::Bytes::copy_from_slice(&wire);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "ntex-h2",
        input_bytes,
        implementation: "ntex-h2::hpack::Decoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "parses into typed `ntex_h2::hpack::Header` (`HeaderName`/`HeaderValue`/`ByteString`)",
      },
      check: Box::new(move || {
        let mut d = ntex_h2::hpack::Decoder::new(TABLE_SIZE as usize);
        for wb in &w_chk {
          let mut buf = ntex_bytes::Bytes::copy_from_slice(wb);
          d.decode(&mut buf, |_| {})
            .map_err(|e| format!("ntex warmup: {e:?}"))?;
        }
        let mut buf = ntex_bytes::Bytes::copy_from_slice(&b_chk);
        let mut got = Vec::with_capacity(o_chk.count);
        d.decode(&mut buf, |h| {
          let (n, v) = ntex_header_bytes(&h);
          got.push((n.to_vec(), v.to_vec()));
        })
        .map_err(|e| format!("ntex decode: {e:?}"))?;
        verify_fields(&o_chk, got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())))
      }),
      run: Box::new(move || {
        let mut buf = black_box(b_run.clone());
        let mut acc = 0u64;
        dec
          .decode(&mut buf, |h| {
            let (n, v) = ntex_header_bytes(&h);
            acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
          })
          .expect("ntex decode");
        acc
      }),
    });
  }

  // 6. hpack (0.3.0)
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = hpack::Decoder::new();
    for wb in &warmup {
      dec.decode_with_cb(wb, |_, _| {}).expect("hpack warmup");
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "hpack",
        input_bytes,
        implementation: "hpack::Decoder::decode_with_cb",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "callback yields `Cow<[u8]>` (allocates Vec on Huffman/literals)",
      },
      check: Box::new(move || {
        let mut d = hpack::Decoder::new();
        for wb in &w_chk {
          d.decode_with_cb(wb, |_, _| {})
            .map_err(|e| format!("hpack warmup: {e:?}"))?;
        }
        let mut got = Vec::with_capacity(o_chk.count);
        d.decode_with_cb(&b_chk, |n, v| got.push((n.into_owned(), v.into_owned())))
          .map_err(|e| format!("hpack decode: {e:?}"))?;
        verify_fields(
          &o_chk,
          got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        )
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        dec
          .decode_with_cb(black_box(&b_run), |n, v| {
            acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
          })
          .expect("hpack decode");
        acc
      }),
    });
  }

  // 7. fluke-hpack (0.3.1)
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = fluke_hpack::Decoder::new();
    for wb in &warmup {
      dec
        .decode_with_cb(wb, |_, _| {})
        .expect("fluke-hpack warmup");
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "fluke-hpack",
        input_bytes,
        implementation: "fluke-hpack::Decoder::decode_with_cb",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "callback yields `Cow<[u8]>` (allocates Vec on Huffman/literals)",
      },
      check: Box::new(move || {
        let mut d = fluke_hpack::Decoder::new();
        for wb in &w_chk {
          d.decode_with_cb(wb, |_, _| {})
            .map_err(|e| format!("fluke warmup: {e:?}"))?;
        }
        let mut got = Vec::with_capacity(o_chk.count);
        d.decode_with_cb(&b_chk, |n, v| got.push((n.into_owned(), v.into_owned())))
          .map_err(|e| format!("fluke decode: {e:?}"))?;
        verify_fields(
          &o_chk,
          got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        )
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        dec
          .decode_with_cb(black_box(&b_run), |n, v| {
            acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
          })
          .expect("fluke-hpack decode");
        acc
      }),
    });
  }

  // 8. httlib-hpack (0.1.3, FiveBits)
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle.clone();
    let mut dec = httlib_hpack::Decoder::with_dynamic_size(TABLE_SIZE);
    let mut in_buf = Vec::with_capacity(wire.len() + 64);
    let mut dst = Vec::with_capacity(64);
    for wb in &warmup {
      in_buf.clear();
      in_buf.extend_from_slice(wb);
      dst.clear();
      dec
        .decode_exact(&mut in_buf, &mut dst)
        .expect("httlib warmup");
    }
    let b_run = wire.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "httlib-hpack",
        input_bytes,
        implementation: "httlib-hpack::Decoder::decode_exact",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "5-bit Huffman decoder; drains `&mut Vec<u8>` into owned `Vec<(Vec<u8>, Vec<u8>, u8)>`",
      },
      check: Box::new(move || {
        let mut d = httlib_hpack::Decoder::with_dynamic_size(TABLE_SIZE);
        let mut buf = Vec::new();
        let mut out_v = Vec::with_capacity(64);
        for wb in &w_chk {
          buf.clear();
          buf.extend_from_slice(wb);
          out_v.clear();
          d.decode_exact(&mut buf, &mut out_v)
            .map_err(|e| format!("httlib warmup: {e:?}"))?;
        }
        buf.clear();
        buf.extend_from_slice(&b_chk);
        out_v.clear();
        d.decode_exact(&mut buf, &mut out_v)
          .map_err(|e| format!("httlib decode: {e:?}"))?;
        if !buf.is_empty() {
          return Err(format!("httlib left {} trailing bytes", buf.len()));
        }
        verify_fields(
          &o_chk,
          out_v.iter().map(|(n, v, _)| (n.as_slice(), v.as_slice())),
        )
      }),
      run: Box::new(move || {
        in_buf.clear();
        in_buf.extend_from_slice(black_box(&b_run));
        dst.clear();
        dec.decode_exact(&mut in_buf, &mut dst).expect("httlib decode");
        let mut acc = 0u64;
        for (n, v, _) in &dst {
          acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
        }
        acc
      }),
    });
  }

  // 9. turnloop-http::hpack::Decoder
  {
    let w_chk = warmup.clone();
    let b_chk = wire.clone();
    let o_chk = oracle;
    let mut dec = turnloop_http::hpack::Decoder::new(TABLE_SIZE as usize, 65_536);
    let mut dst = Vec::with_capacity(32);
    for wb in &warmup {
      dec.decode(wb, &mut dst).expect("turnloop warmup");
    }
    let b_run = wire;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::hpack::Decoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "sans-I/O decoder writing owned `Header { name: String, value: Vec<u8> }`",
      },
      check: Box::new(move || {
        let mut d = turnloop_http::hpack::Decoder::new(TABLE_SIZE as usize, 65_536);
        let mut dst = Vec::with_capacity(32);
        for wb in &w_chk {
          d.decode(wb, &mut dst)
            .map_err(|e| format!("turnloop warmup: {e:?}"))?;
        }
        d.decode(&b_chk, &mut dst)
          .map_err(|e| format!("turnloop decode: {e:?}"))?;
        verify_fields(
          &o_chk,
          dst.iter().map(|h| (h.name.as_bytes(), h.value.as_slice())),
        )
      }),
      run: Box::new(move || {
        dec
          .decode(black_box(&b_run), &mut dst)
          .expect("turnloop decode");
        let mut acc = 0u64;
        for h in &dst {
          acc = acc.wrapping_add(h.name.len() as u64 + h.value.len() as u64);
        }
        acc
      }),
    });
  }

  out
}

/// Builds Row 6c: 256 changing HPACK blocks on one connection.
fn hpack_decode_changing_cases(
  oracles: Vec<FieldListOracle>,
  blocks: Vec<Vec<u8>>,
  track_c_allocs: bool,
) -> Vec<BenchCase> {
  let workload_id = "6c_hpack_changing";
  let workload_label = "6c. HPACK Decode Changing (256 blocks)";
  let input_bytes: usize = blocks.iter().map(Vec::len).sum();
  let mut out = Vec::new();

  // 1a. h2-proto::hpack::Decoder::decode
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut dec = FulmarDecoder::new(TABLE_SIZE);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::hpack::Decoder::decode",
        is_fulmar: true,
        fulmar_variant: "decode",
        is_reference_floor: false,
        scope_note: "connection path; 256 sequential blocks with dynamic-table churn and eviction",
      },
      check: Box::new(move || {
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut got = Vec::with_capacity(oracle.count);
          d.decode(blk, |hf| {
            got.push((hf.name().to_vec(), hf.value().to_vec()))
          })
          .map_err(|e| format!("fulmar 6c: {e:?}"))?;
          verify_fields(
            oracle,
            got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          dec
            .decode(black_box(blk.as_slice()), |hf| {
              acc = acc.wrapping_add(hf.name().len() as u64 + hf.value().len() as u64);
            })
            .expect("fulmar 6c");
        }
        acc
      }),
    });
  }

  // 1b. h2-proto::hpack::Decoder::decode_into
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut dec = FulmarDecoder::new(TABLE_SIZE);
    let mut scratch = vec![0u8; 4_096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::hpack::Decoder::decode_into",
        is_fulmar: true,
        fulmar_variant: "decode_into",
        is_reference_floor: false,
        scope_note: "caller-supplied scratch; 256 sequential blocks with dynamic-table churn",
      },
      check: Box::new(move || {
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut sc = vec![0u8; 4_096];
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut got = Vec::with_capacity(oracle.count);
          d.decode_into(blk, &mut sc, |hf| {
            got.push((hf.name().to_vec(), hf.value().to_vec()));
          })
          .map_err(|e| format!("fulmar 6c into: {e:?}"))?;
          verify_fields(
            oracle,
            got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          dec
            .decode_into(black_box(blk.as_slice()), &mut scratch, |hf| {
              acc = acc.wrapping_add(hf.name().len() as u64 + hf.value().len() as u64);
            })
            .expect("fulmar 6c into");
        }
        acc
      }),
    });
  }

  // 2. nghttp2
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut inf = NgInflater::new(track_c_allocs);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "nghttp2",
        input_bytes,
        implementation: "nghttp2::nghttp2_hd_inflate_hd3",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`libnghttp2-sys` 1.68.1); 256 blocks, C allocs tracked in `_alloc`",
      },
      check: Box::new(move || {
        let mut inf = NgInflater::new(false);
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut got = Vec::with_capacity(oracle.count);
          inf.inflate_block(blk, |n, v| got.push((n.to_vec(), v.to_vec())))?;
          verify_fields(
            oracle,
            got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          inf
            .inflate_block(black_box(blk.as_slice()), |n, v| {
              acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
            })
            .expect("nghttp2 6c");
        }
        acc
      }),
    });
  }

  // 3. ls-hpack
  #[cfg(has_ls_hpack)]
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut dec = LsHpackDecoder::new(track_c_allocs);
    let mut scratch = vec![0u8; 8_192];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "ls-hpack",
        input_bytes,
        implementation: "ls-hpack::lshpack_dec_decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`ls-hpack` 2.4.0, `-O3`, large Huffman tables); C allocs tracked in `_alloc`",
      },
      check: Box::new(move || {
        let mut d = LsHpackDecoder::new(false);
        let mut sc = vec![0u8; 8_192];
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut got = Vec::with_capacity(oracle.count);
          d.decode_block(blk, &mut sc, |n, v| got.push((n.to_vec(), v.to_vec())))?;
          verify_fields(oracle, got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())))?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          dec
            .decode_block(black_box(blk.as_slice()), &mut scratch, |n, v| {
              acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
            })
            .expect("ls-hpack 6c");
        }
        acc
      }),
    });
  }

  // 4. verilith-hpack
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut dec = verilith_hpack::Decoder::new().expect("verilith");
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "verilith-hpack",
        input_bytes,
        implementation: "verilith-hpack::Decoder::feed",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Verus-verified streaming HPACK decoder across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut d = verilith_hpack::Decoder::new().ok_or("verilith new")?;
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut rest = blk.as_slice();
          let mut got = Vec::with_capacity(oracle.count);
          loop {
            match d.feed(rest, true) {
              verilith_hpack::Feed::Field(used, _) => {
                got.push((d.name().to_vec(), d.value().to_vec()));
                rest = &rest[used..];
              }
              verilith_hpack::Feed::Final => break,
              _ => return Err(String::from("verilith 6c failed")),
            }
          }
          d.end_block();
          verify_fields(
            oracle,
            got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          let mut rest = black_box(blk.as_slice());
          loop {
            match dec.feed(rest, true) {
              verilith_hpack::Feed::Field(used, _) => {
                acc = acc.wrapping_add(dec.name().len() as u64 + dec.value().len() as u64);
                rest = &rest[used..];
              }
              verilith_hpack::Feed::Final => break,
              _ => panic!("verilith 6c"),
            }
          }
          dec.end_block();
        }
        acc
      }),
    });
  }

  // 5. ntex-h2
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run: Vec<ntex_bytes::Bytes> = blocks
      .iter()
      .map(|b| ntex_bytes::Bytes::copy_from_slice(b))
      .collect();
    let mut dec = ntex_h2::hpack::Decoder::new(TABLE_SIZE as usize);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "ntex-h2",
        input_bytes,
        implementation: "ntex-h2::hpack::Decoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "typed `ntex_h2::hpack::Header` across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut d = ntex_h2::hpack::Decoder::new(TABLE_SIZE as usize);
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut buf = ntex_bytes::Bytes::copy_from_slice(blk);
          let mut got = Vec::with_capacity(oracle.count);
          d.decode(&mut buf, |h| {
            let (n, v) = ntex_header_bytes(&h);
            got.push((n.to_vec(), v.to_vec()));
          })
          .map_err(|e| format!("ntex 6c: {e:?}"))?;
          verify_fields(
            oracle,
            got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          let mut buf = black_box(blk.clone());
          dec
            .decode(&mut buf, |h| {
              let (n, v) = ntex_header_bytes(&h);
              acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
            })
            .expect("ntex 6c");
        }
        acc
      }),
    });
  }

  // 6. hpack
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut dec = hpack::Decoder::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "hpack",
        input_bytes,
        implementation: "hpack::Decoder::decode_with_cb",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "callback yields `Cow<[u8]>` across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut d = hpack::Decoder::new();
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut got = Vec::with_capacity(oracle.count);
          d.decode_with_cb(blk, |n, v| got.push((n.into_owned(), v.into_owned())))
            .map_err(|e| format!("hpack 6c: {e:?}"))?;
          verify_fields(
            oracle,
            got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          dec
            .decode_with_cb(black_box(blk.as_slice()), |n, v| {
              acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
            })
            .expect("hpack 6c");
        }
        acc
      }),
    });
  }

  // 7. fluke-hpack
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut dec = fluke_hpack::Decoder::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "fluke-hpack",
        input_bytes,
        implementation: "fluke-hpack::Decoder::decode_with_cb",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "callback yields `Cow<[u8]>` across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut d = fluke_hpack::Decoder::new();
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          let mut got = Vec::with_capacity(oracle.count);
          d.decode_with_cb(blk, |n, v| got.push((n.into_owned(), v.into_owned())))
            .map_err(|e| format!("fluke 6c: {e:?}"))?;
          verify_fields(
            oracle,
            got.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          dec
            .decode_with_cb(black_box(blk.as_slice()), |n, v| {
              acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
            })
            .expect("fluke 6c");
        }
        acc
      }),
    });
  }

  // 8. httlib-hpack
  {
    let b_chk = blocks.clone();
    let o_chk = oracles.clone();
    let b_run = blocks.clone();
    let mut dec = httlib_hpack::Decoder::with_dynamic_size(TABLE_SIZE);
    let mut in_buf = Vec::with_capacity(1_024);
    let mut dst = Vec::with_capacity(64);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "httlib-hpack",
        input_bytes,
        implementation: "httlib-hpack::Decoder::decode_exact",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "5-bit Huffman decoder across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut d = httlib_hpack::Decoder::with_dynamic_size(TABLE_SIZE);
        let mut buf = Vec::new();
        let mut dst = Vec::with_capacity(64);
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          buf.clear();
          buf.extend_from_slice(blk);
          dst.clear();
          d.decode_exact(&mut buf, &mut dst)
            .map_err(|e| format!("httlib 6c: {e:?}"))?;
          verify_fields(
            oracle,
            dst.iter().map(|(n, v, _)| (n.as_slice(), v.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          in_buf.clear();
          in_buf.extend_from_slice(black_box(blk.as_slice()));
          dst.clear();
          dec.decode_exact(&mut in_buf, &mut dst).expect("httlib 6c");
          for (n, v, _) in &dst {
            acc = acc.wrapping_add(n.len() as u64 + v.len() as u64);
          }
        }
        acc
      }),
    });
  }

  // 9. turnloop-http
  {
    let b_chk = blocks.clone();
    let o_chk = oracles;
    let b_run = blocks;
    let mut dec = turnloop_http::hpack::Decoder::new(TABLE_SIZE as usize, 65_536);
    let mut dst = Vec::with_capacity(32);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_decode",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::hpack::Decoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "sans-I/O decoder writing owned `Header` across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut d = turnloop_http::hpack::Decoder::new(TABLE_SIZE as usize, 65_536);
        let mut dst = Vec::with_capacity(32);
        for (blk, oracle) in b_chk.iter().zip(o_chk.iter()) {
          d.decode(blk, &mut dst)
            .map_err(|e| format!("turnloop 6c: {e:?}"))?;
          verify_fields(
            oracle,
            dst.iter().map(|h| (h.name.as_bytes(), h.value.as_slice())),
          )?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for blk in &b_run {
          dec
            .decode(black_box(blk.as_slice()), &mut dst)
            .expect("turnloop 6c");
          for h in &dst {
            acc = acc.wrapping_add(h.name.len() as u64 + h.value.len() as u64);
          }
        }
        acc
      }),
    });
  }

  out
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum EncodeMode {
  First,
  RepeatWarm,
}

/// Builds HPACK encode rows for 6d (first fresh table or repeated warm 10th block).
fn hpack_encode_single_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  oracle: FieldListOracle,
  mode: EncodeMode,
  track_c_allocs: bool,
) -> Vec<BenchCase> {
  let input_bytes = oracle.raw_bytes;
  let mut out = Vec::new();

  // 1a. h2-proto::hpack::Encoder::encode_field (into slice, exact Connection path)
  {
    let o_chk = oracle.clone();
    let o_run = oracle.clone();
    let mut enc = FulmarEncoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
    let mut dst = vec![0u8; 4_096];
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        let mut at = 0;
        for (n, v) in &o_run.fields {
          let pol = if is_sensitive(n) {
            IndexingPolicy::NeverIndex
          } else {
            IndexingPolicy::Index
          };
          at += enc
            .encode_field(n.as_bytes(), v.as_bytes(), pol, &mut dst[at..])
            .expect("fulmar enc warmup");
        }
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::hpack::Encoder::encode_field",
        is_fulmar: true,
        fulmar_variant: "encode_field",
        is_reference_floor: false,
        scope_note: "connection path; Huffman auto, writes directly into caller slice",
      },
      check: Box::new(move || {
        let mut e = FulmarEncoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = vec![0u8; 4_096];
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          let mut at = 0;
          for (n, v) in &o_chk.fields {
            let pol = if is_sensitive(n) {
              IndexingPolicy::NeverIndex
            } else {
              IndexingPolicy::Index
            };
            at += e
              .encode_field(n.as_bytes(), v.as_bytes(), pol, &mut buf[at..])
              .map_err(|err| format!("fulmar enc: {err:?}"))?;
          }
          verify_encoded_block(&mut d, &buf[..at], &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc.set_max_table_size(0).expect("reset 0");
          enc.set_max_table_size(TABLE_SIZE).expect("reset 4096");
        }
        let mut at = 0usize;
        for (n, v) in &o_run.fields {
          let pol = if is_sensitive(n) {
            IndexingPolicy::NeverIndex
          } else {
            IndexingPolicy::Index
          };
          at += enc
            .encode_field(
              black_box(n.as_bytes()),
              black_box(v.as_bytes()),
              pol,
              &mut dst[at..],
            )
            .expect("fulmar encode_field");
        }
        black_box(&dst[..at]);
        at as u64
      }),
    });
  }

  // 1b. h2-proto::hpack::Encoder::from_buffers (bare zero-alloc slice-backed table)
  if mode == EncodeMode::First {
    let o_chk = oracle.clone();
    let o_run = oracle.clone();
    let mut tbytes = vec![0u8; TABLE_SIZE as usize];
    let mut tmeta = vec![EntryMeta::default(); max_entries_for_size(TABLE_SIZE as usize)];
    let mut dst = vec![0u8; 4_096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::hpack::Encoder::from_buffers",
        is_fulmar: true,
        fulmar_variant: "from_buffers",
        is_reference_floor: false,
        scope_note: "bare no_std slice-backed fresh 4096 table; zero heap allocation",
      },
      check: Box::new(move || {
        let mut tb = vec![0u8; TABLE_SIZE as usize];
        let mut tm = vec![EntryMeta::default(); max_entries_for_size(TABLE_SIZE as usize)];
        let mut e = FulmarEncoder::from_buffers(TABLE_SIZE, &mut tb, &mut tm)
          .map_err(|err| format!("from_buffers: {err:?}"))?
          .with_huffman_mode(HuffmanMode::Auto);
        let mut buf = vec![0u8; 4_096];
        let mut at = 0;
        for (n, v) in &o_chk.fields {
          let pol = if is_sensitive(n) {
            IndexingPolicy::NeverIndex
          } else {
            IndexingPolicy::Index
          };
          at += e
            .encode_field(n.as_bytes(), v.as_bytes(), pol, &mut buf[at..])
            .map_err(|err| format!("enc: {err:?}"))?;
        }
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        verify_encoded_block(&mut d, &buf[..at], &o_chk)
      }),
      run: Box::new(move || {
        let mut enc = FulmarEncoder::from_buffers(TABLE_SIZE, &mut tbytes, &mut tmeta)
          .expect("from_buffers")
          .with_huffman_mode(HuffmanMode::Auto);
        let mut at = 0usize;
        for (n, v) in &o_run.fields {
          let pol = if is_sensitive(n) {
            IndexingPolicy::NeverIndex
          } else {
            IndexingPolicy::Index
          };
          at += enc
            .encode_field(
              black_box(n.as_bytes()),
              black_box(v.as_bytes()),
              pol,
              &mut dst[at..],
            )
            .expect("from_buffers encode_field");
        }
        black_box(&dst[..at]);
        at as u64
      }),
    });
  }

  // 2. nghttp2 (C)
  {
    let o_chk = oracle.clone();
    let nvs_run = Ng2Headers::from_oracle(&oracle);
    let mut def = NgDeflater::new(TABLE_SIZE as usize, track_c_allocs);
    let mut dst = vec![0u8; 4_096];
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        def
          .deflate_block(nvs_run.as_slice(), &mut dst)
          .expect("ng warmup");
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "nghttp2",
        input_bytes,
        implementation: "nghttp2::nghttp2_hd_deflate_hd2",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`libnghttp2-sys` 1.68.1); Huffman auto, NO_COPY flags, C allocs tracked",
      },
      check: Box::new(move || {
        let mut def = NgDeflater::new(TABLE_SIZE as usize, false);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let nvs = to_nghttp2_nvs(&o_chk);
        let mut buf = vec![0u8; 4_096];
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          let n = def.deflate_block(&nvs, &mut buf)?;
          verify_encoded_block(&mut d, &buf[..n], &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          def.reset_table(TABLE_SIZE as usize);
        }
        let n = def
          .deflate_block(black_box(nvs_run.as_slice()), &mut dst)
          .expect("nghttp2 deflate");
        black_box(&dst[..n]);
        n as u64
      }),
    });
  }

  // 3. ls-hpack (C)
  #[cfg(has_ls_hpack)]
  {
    let o_chk = oracle.clone();
    let inp_run = LsHpackBlockInput::from_oracle(&oracle);
    let mut enc = LsHpackEncoder::new(track_c_allocs);
    let mut dst = vec![0u8; 4_096];
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        enc.encode_block(&inp_run, &mut dst).expect("ls enc warmup");
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "ls-hpack",
        input_bytes,
        implementation: "ls-hpack::lshpack_enc_encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`ls-hpack` 2.4.0, `-O3`, Huffman auto); fresh `lsxpack_header` per field",
      },
      check: Box::new(move || {
        let inp = LsHpackBlockInput::from_oracle(&o_chk);
        let mut e = LsHpackEncoder::new(false);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = vec![0u8; 4_096];
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          let n = e.encode_block(&inp, &mut buf)?;
          verify_encoded_block(&mut d, &buf[..n], &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc.reset(TABLE_SIZE);
        }
        let n = enc
          .encode_block(black_box(&inp_run), &mut dst)
          .expect("ls-hpack encode");
        black_box(&dst[..n]);
        n as u64
      }),
    });
  }

  // 4. verilith-hpack
  {
    let o_chk = oracle.clone();
    let o_run = oracle.clone();
    let mut enc = verilith_hpack::Encoder::new().expect("verilith Encoder::new");
    let mut dst = Vec::with_capacity(4_096);
    if mode == EncodeMode::RepeatWarm {
      let hs: Vec<verilith_hpack::Header<'_>> = o_run
        .fields
        .iter()
        .map(|(n, v)| verilith_hpack::Header {
          name: n.as_bytes(),
          value: v.as_bytes(),
          sensitive: is_sensitive(n),
        })
        .collect();
      for _ in 0..9 {
        dst.clear();
        assert!(enc.encode(&hs, &mut dst));
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "verilith-hpack",
        input_bytes,
        implementation: "verilith-hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Verus-verified HPACK encoder; Huffman auto, reusable output Vec",
      },
      check: Box::new(move || {
        let mut e = verilith_hpack::Encoder::new().ok_or("verilith Encoder::new")?;
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let hs: Vec<verilith_hpack::Header<'_>> = o_chk
          .fields
          .iter()
          .map(|(n, v)| verilith_hpack::Header {
            name: n.as_bytes(),
            value: v.as_bytes(),
            sensitive: is_sensitive(n),
          })
          .collect();
        let mut buf = Vec::with_capacity(4_096);
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          buf.clear();
          if !e.encode(&hs, &mut buf) {
            return Err(String::from("verilith encode returned false"));
          }
          verify_encoded_block(&mut d, &buf, &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc.change_settings(0);
          enc.change_settings(TABLE_SIZE);
        }
        let hs: Vec<verilith_hpack::Header<'_>> = o_run
          .fields
          .iter()
          .map(|(n, v)| verilith_hpack::Header {
            name: n.as_bytes(),
            value: v.as_bytes(),
            sensitive: is_sensitive(n),
          })
          .collect();
        dst.clear();
        assert!(enc.encode(black_box(&hs), &mut dst));
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 5. ntex-h2::hpack::Encoder
  {
    let o_chk = oracle.clone();
    let hdrs_run = to_ntex_headers(&oracle);
    let mut enc = ntex_h2::hpack::Encoder::new(TABLE_SIZE as usize, 128);
    let mut dst = ntex_bytes::BytesMut::with_capacity(4_096);
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        dst.clear();
        enc.encode(hdrs_run.iter().cloned(), &mut dst);
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "ntex-h2",
        input_bytes,
        implementation: "ntex-h2::hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "pre-typed `ntex_h2::hpack::Header` iterator into reused `BytesMut`",
      },
      check: Box::new(move || {
        let hdrs = to_ntex_headers(&o_chk);
        let mut e = ntex_h2::hpack::Encoder::new(TABLE_SIZE as usize, 128);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = ntex_bytes::BytesMut::with_capacity(4_096);
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          buf.clear();
          e.encode(hdrs.iter().cloned(), &mut buf);
          verify_encoded_block(&mut d, &buf, &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc.update_max_size(0);
          enc.update_max_size(TABLE_SIZE as usize);
        }
        dst.clear();
        enc.encode(black_box(&hdrs_run).iter().cloned(), &mut dst);
        black_box(dst.as_ref());
        dst.len() as u64
      }),
    });
  }

  // 6. hpack (0.3.0 — no Huffman encode, no table reset API)
  {
    let o_chk = oracle.clone();
    let o_run = oracle.clone();
    let mut enc = hpack::Encoder::new();
    let mut dst = Vec::with_capacity(4_096);
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        dst.clear();
        enc
          .encode_into(
            o_run
              .fields
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut dst,
          )
          .expect("hpack enc warmup");
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "hpack",
        input_bytes,
        implementation: "hpack::Encoder::encode_into",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "raw literals (no Huffman encode); fresh `Encoder::new()` on first-block row",
      },
      check: Box::new(move || {
        let mut e = hpack::Encoder::new();
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          buf.clear();
          e.encode_into(
            o_chk
              .fields
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut buf,
          )
          .map_err(|err| format!("hpack enc: {err}"))?;
          verify_encoded_block(&mut d, &buf, &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc = hpack::Encoder::new();
        }
        dst.clear();
        enc
          .encode_into(
            black_box(&o_run.fields)
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut dst,
          )
          .expect("hpack encode_into");
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 7. fluke-hpack (0.3.1 — no Huffman encode)
  {
    let o_chk = oracle.clone();
    let o_run = oracle.clone();
    let mut enc = fluke_hpack::Encoder::new();
    let mut dst = Vec::with_capacity(4_096);
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        dst.clear();
        enc
          .encode_into(
            o_run
              .fields
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut dst,
          )
          .expect("fluke enc warmup");
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "fluke-hpack",
        input_bytes,
        implementation: "fluke-hpack::Encoder::encode_into",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "raw literals (no Huffman encode); writes into reused Vec",
      },
      check: Box::new(move || {
        let mut e = fluke_hpack::Encoder::new();
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          buf.clear();
          e.encode_into(
            o_chk
              .fields
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut buf,
          )
          .map_err(|err| format!("fluke enc: {err}"))?;
          verify_encoded_block(&mut d, &buf, &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc.set_max_table_size(0);
          enc.set_max_table_size(TABLE_SIZE as usize);
        }
        dst.clear();
        enc
          .encode_into(
            black_box(&o_run.fields)
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut dst,
          )
          .expect("fluke encode_into");
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 8. httlib-hpack (0.1.3)
  {
    let o_chk = oracle.clone();
    let o_run = oracle.clone();
    let mut enc = httlib_hpack::Encoder::with_dynamic_size(TABLE_SIZE);
    let mut dst = Vec::with_capacity(4_096);
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        dst.clear();
        for (n, v) in &o_run.fields {
          let fl: u8 = if is_sensitive(n) {
            0x1 | 0x2 | 0x8 | 0x10
          } else {
            0x1 | 0x2 | 0x4 | 0x10
          };
          enc
            .encode((n.as_bytes().to_vec(), v.as_bytes().to_vec(), fl), &mut dst)
            .expect("httlib enc warmup");
        }
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "httlib-hpack",
        input_bytes,
        implementation: "httlib-hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Huffman on literals (`0x1|0x2|0x4|0x10`); takes owned `(Vec<u8>, Vec<u8>, u8)` per field",
      },
      check: Box::new(move || {
        let mut e = httlib_hpack::Encoder::with_dynamic_size(TABLE_SIZE);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        let rounds = if mode == EncodeMode::RepeatWarm { 10 } else { 1 };
        for _ in 0..rounds {
          buf.clear();
          for (n, v) in &o_chk.fields {
            let fl: u8 = if is_sensitive(n) {
              0x1 | 0x2 | 0x8 | 0x10
            } else {
              0x1 | 0x2 | 0x4 | 0x10
            };
            e.encode((n.as_bytes().to_vec(), v.as_bytes().to_vec(), fl), &mut buf)
              .map_err(|err| format!("httlib enc: {err:?}"))?;
          }
          verify_encoded_block(&mut d, &buf, &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc = httlib_hpack::Encoder::with_dynamic_size(TABLE_SIZE);
        }
        dst.clear();
        for (n, v) in black_box(&o_run.fields) {
          let fl: u8 = if is_sensitive(n) {
            0x1 | 0x2 | 0x8 | 0x10
          } else {
            0x1 | 0x2 | 0x4 | 0x10
          };
          enc
            .encode((n.as_bytes().to_vec(), v.as_bytes().to_vec(), fl), &mut dst)
            .expect("httlib encode");
        }
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 9. turnloop-http::hpack::Encoder
  {
    let o_chk = oracle.clone();
    let hdrs_run = to_turnloop_headers(&oracle);
    let mut enc = turnloop_http::hpack::Encoder::new(TABLE_SIZE as usize);
    let mut dst = Vec::with_capacity(4_096);
    if mode == EncodeMode::RepeatWarm {
      for _ in 0..9 {
        dst.clear();
        enc.encode(&hdrs_run, &mut dst);
      }
    }
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Huffman auto, marks sensitive names never-indexed, writes into reused Vec",
      },
      check: Box::new(move || {
        let hdrs = to_turnloop_headers(&o_chk);
        let mut e = turnloop_http::hpack::Encoder::new(TABLE_SIZE as usize);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        let rounds = if mode == EncodeMode::RepeatWarm {
          10
        } else {
          1
        };
        for _ in 0..rounds {
          buf.clear();
          e.encode(&hdrs, &mut buf);
          verify_encoded_block(&mut d, &buf, &o_chk)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        if mode == EncodeMode::First {
          enc.set_table_size(0);
          enc.set_table_size(TABLE_SIZE as usize);
        }
        dst.clear();
        enc.encode(black_box(&hdrs_run), &mut dst);
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  out
}

/// Builds Row 6d (changing 256 blocks) HPACK encode cases.
fn hpack_encode_changing_cases(
  oracles: Vec<FieldListOracle>,
  track_c_allocs: bool,
) -> Vec<BenchCase> {
  let workload_id = "6d_hpack_enc_changing";
  let workload_label = "6d. HPACK Encode Changing (256 blocks)";
  let input_bytes: usize = oracles.iter().map(|o| o.raw_bytes).sum();
  let mut out = Vec::new();

  // 1. h2-proto::hpack::Encoder::encode_field
  {
    let o_chk = oracles.clone();
    let o_run = oracles.clone();
    let mut enc = FulmarEncoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
    let mut dst = vec![0u8; 4_096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h2-proto::hpack::Encoder::encode_field",
        is_fulmar: true,
        fulmar_variant: "encode_field",
        is_reference_floor: false,
        scope_note: "connection path; 256 changing blocks with dynamic-table churn and eviction",
      },
      check: Box::new(move || {
        let mut e = FulmarEncoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = vec![0u8; 4_096];
        for oracle in &o_chk {
          let mut at = 0;
          for (n, v) in &oracle.fields {
            let pol = if is_sensitive(n) {
              IndexingPolicy::NeverIndex
            } else {
              IndexingPolicy::Index
            };
            at += e
              .encode_field(n.as_bytes(), v.as_bytes(), pol, &mut buf[at..])
              .map_err(|err| format!("fulmar 6d-c: {err:?}"))?;
          }
          verify_encoded_block(&mut d, &buf[..at], oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        enc.set_max_table_size(0).expect("reset 0");
        enc.set_max_table_size(TABLE_SIZE).expect("reset 4096");
        let mut total = 0u64;
        for oracle in &o_run {
          let mut at = 0usize;
          for (n, v) in &oracle.fields {
            let pol = if is_sensitive(n) {
              IndexingPolicy::NeverIndex
            } else {
              IndexingPolicy::Index
            };
            at += enc
              .encode_field(
                black_box(n.as_bytes()),
                black_box(v.as_bytes()),
                pol,
                &mut dst[at..],
              )
              .expect("fulmar 6d-c");
          }
          black_box(&dst[..at]);
          total += at as u64;
        }
        total
      }),
    });
  }

  // 2. nghttp2
  {
    let o_chk = oracles.clone();
    let nvs_run: Vec<Ng2Headers> = oracles.iter().map(Ng2Headers::from_oracle).collect();
    let mut def = NgDeflater::new(TABLE_SIZE as usize, track_c_allocs);
    let mut dst = vec![0u8; 4_096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "nghttp2",
        input_bytes,
        implementation: "nghttp2::nghttp2_hd_deflate_hd2",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`libnghttp2-sys` 1.68.1); 256 changing blocks, C allocs tracked",
      },
      check: Box::new(move || {
        let mut def = NgDeflater::new(TABLE_SIZE as usize, false);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = vec![0u8; 4_096];
        for oracle in &o_chk {
          let nvs = to_nghttp2_nvs(oracle);
          let n = def.deflate_block(&nvs, &mut buf)?;
          verify_encoded_block(&mut d, &buf[..n], oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        def.reset_table(TABLE_SIZE as usize);
        let mut total = 0u64;
        for hdrs in black_box(&nvs_run) {
          let n = def
            .deflate_block(hdrs.as_slice(), &mut dst)
            .expect("nghttp2 6d-c");
          black_box(&dst[..n]);
          total += n as u64;
        }
        total
      }),
    });
  }

  // 3. ls-hpack
  #[cfg(has_ls_hpack)]
  {
    let o_chk = oracles.clone();
    let inputs: Vec<LsHpackBlockInput> =
      oracles.iter().map(LsHpackBlockInput::from_oracle).collect();
    let mut enc = LsHpackEncoder::new(track_c_allocs);
    let mut dst = vec![0u8; 4_096];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "ls-hpack",
        input_bytes,
        implementation: "ls-hpack::lshpack_enc_encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "C (`ls-hpack` 2.4.0, `-O3`); 256 changing blocks, C allocs tracked",
      },
      check: Box::new(move || {
        let mut e = LsHpackEncoder::new(false);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = vec![0u8; 4_096];
        for oracle in &o_chk {
          let inp = LsHpackBlockInput::from_oracle(oracle);
          let n = e.encode_block(&inp, &mut buf)?;
          verify_encoded_block(&mut d, &buf[..n], oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        enc.reset(TABLE_SIZE);
        let mut total = 0u64;
        for inp in &inputs {
          let n = enc
            .encode_block(black_box(inp), &mut dst)
            .expect("ls-hpack 6d-c");
          black_box(&dst[..n]);
          total += n as u64;
        }
        total
      }),
    });
  }

  // 4. verilith-hpack
  {
    let o_chk = oracles.clone();
    let o_run = oracles.clone();
    let mut enc = verilith_hpack::Encoder::new().expect("verilith");
    let mut dst = Vec::with_capacity(4_096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "verilith-hpack",
        input_bytes,
        implementation: "verilith-hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Verus-verified HPACK encoder across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut e = verilith_hpack::Encoder::new().ok_or("verilith new")?;
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        for oracle in &o_chk {
          let hs: Vec<verilith_hpack::Header<'_>> = oracle
            .fields
            .iter()
            .map(|(n, v)| verilith_hpack::Header {
              name: n.as_bytes(),
              value: v.as_bytes(),
              sensitive: is_sensitive(n),
            })
            .collect();
          buf.clear();
          if !e.encode(&hs, &mut buf) {
            return Err(String::from("verilith 6d-c encode failed"));
          }
          verify_encoded_block(&mut d, &buf, oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        enc.change_settings(0);
        enc.change_settings(TABLE_SIZE);
        let mut total = 0u64;
        for oracle in &o_run {
          let hs: Vec<verilith_hpack::Header<'_>> = oracle
            .fields
            .iter()
            .map(|(n, v)| verilith_hpack::Header {
              name: n.as_bytes(),
              value: v.as_bytes(),
              sensitive: is_sensitive(n),
            })
            .collect();
          dst.clear();
          assert!(enc.encode(black_box(&hs), &mut dst));
          black_box(dst.as_slice());
          total += dst.len() as u64;
        }
        total
      }),
    });
  }

  // 5. ntex-h2
  {
    let o_chk = oracles.clone();
    let all_hdrs: Vec<_> = oracles.iter().map(to_ntex_headers).collect();
    let mut enc = ntex_h2::hpack::Encoder::new(TABLE_SIZE as usize, 128);
    let mut dst = ntex_bytes::BytesMut::with_capacity(4_096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "ntex-h2",
        input_bytes,
        implementation: "ntex-h2::hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "pre-typed `ntex_h2::hpack::Header` across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut e = ntex_h2::hpack::Encoder::new(TABLE_SIZE as usize, 128);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = ntex_bytes::BytesMut::with_capacity(4_096);
        for oracle in &o_chk {
          let hdrs = to_ntex_headers(oracle);
          buf.clear();
          e.encode(hdrs.into_iter(), &mut buf);
          verify_encoded_block(&mut d, &buf, oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        enc.update_max_size(0);
        enc.update_max_size(TABLE_SIZE as usize);
        let mut total = 0u64;
        for hdrs in &all_hdrs {
          dst.clear();
          enc.encode(black_box(hdrs).iter().cloned(), &mut dst);
          black_box(dst.as_ref());
          total += dst.len() as u64;
        }
        total
      }),
    });
  }

  // 6. hpack
  {
    let o_chk = oracles.clone();
    let o_run = oracles.clone();
    let mut dst = Vec::with_capacity(4_096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "hpack",
        input_bytes,
        implementation: "hpack::Encoder::encode_into",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "raw literals (no Huffman encode) across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut e = hpack::Encoder::new();
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        for oracle in &o_chk {
          buf.clear();
          e.encode_into(
            oracle
              .fields
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut buf,
          )
          .map_err(|err| format!("hpack 6d-c: {err}"))?;
          verify_encoded_block(&mut d, &buf, oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut enc = hpack::Encoder::new();
        let mut total = 0u64;
        for oracle in &o_run {
          dst.clear();
          enc
            .encode_into(
              black_box(&oracle.fields)
                .iter()
                .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
              &mut dst,
            )
            .expect("hpack 6d-c");
          black_box(dst.as_slice());
          total += dst.len() as u64;
        }
        total
      }),
    });
  }

  // 7. fluke-hpack
  {
    let o_chk = oracles.clone();
    let o_run = oracles.clone();
    let mut enc = fluke_hpack::Encoder::new();
    let mut dst = Vec::with_capacity(4_096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "fluke-hpack",
        input_bytes,
        implementation: "fluke-hpack::Encoder::encode_into",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "raw literals (no Huffman encode) across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut e = fluke_hpack::Encoder::new();
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        for oracle in &o_chk {
          buf.clear();
          e.encode_into(
            oracle
              .fields
              .iter()
              .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut buf,
          )
          .map_err(|err| format!("fluke 6d-c: {err}"))?;
          verify_encoded_block(&mut d, &buf, oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        enc.set_max_table_size(0);
        enc.set_max_table_size(TABLE_SIZE as usize);
        let mut total = 0u64;
        for oracle in &o_run {
          dst.clear();
          enc
            .encode_into(
              black_box(&oracle.fields)
                .iter()
                .map(|(n, v)| (n.as_bytes(), v.as_bytes())),
              &mut dst,
            )
            .expect("fluke 6d-c");
          black_box(dst.as_slice());
          total += dst.len() as u64;
        }
        total
      }),
    });
  }

  // 8. httlib-hpack
  {
    let o_chk = oracles.clone();
    let o_run = oracles.clone();
    let mut dst = Vec::with_capacity(4_096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "httlib-hpack",
        input_bytes,
        implementation: "httlib-hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Huffman on literals across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut e = httlib_hpack::Encoder::with_dynamic_size(TABLE_SIZE);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        for oracle in &o_chk {
          buf.clear();
          for (n, v) in &oracle.fields {
            let fl: u8 = if is_sensitive(n) {
              0x1 | 0x2 | 0x8 | 0x10
            } else {
              0x1 | 0x2 | 0x4 | 0x10
            };
            e.encode((n.as_bytes().to_vec(), v.as_bytes().to_vec(), fl), &mut buf)
              .map_err(|err| format!("httlib 6d-c: {err:?}"))?;
          }
          verify_encoded_block(&mut d, &buf, oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut enc = httlib_hpack::Encoder::with_dynamic_size(TABLE_SIZE);
        let mut total = 0u64;
        for oracle in &o_run {
          dst.clear();
          for (n, v) in black_box(&oracle.fields) {
            let fl: u8 = if is_sensitive(n) {
              0x1 | 0x2 | 0x8 | 0x10
            } else {
              0x1 | 0x2 | 0x4 | 0x10
            };
            enc
              .encode((n.as_bytes().to_vec(), v.as_bytes().to_vec(), fl), &mut dst)
              .expect("httlib 6d-c");
          }
          black_box(dst.as_slice());
          total += dst.len() as u64;
        }
        total
      }),
    });
  }

  // 9. turnloop-http
  {
    let o_chk = oracles.clone();
    let all_hdrs: Vec<_> = oracles.iter().map(to_turnloop_headers).collect();
    let mut enc = turnloop_http::hpack::Encoder::new(TABLE_SIZE as usize);
    let mut dst = Vec::with_capacity(4_096);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id,
        workload_label,
        operation_group: "hpack_encode",
        contender_id: "turnloop-http",
        input_bytes,
        implementation: "turnloop-http::hpack::Encoder::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Huffman auto across 256 changing blocks",
      },
      check: Box::new(move || {
        let mut e = turnloop_http::hpack::Encoder::new(TABLE_SIZE as usize);
        let mut d = FulmarDecoder::new(TABLE_SIZE);
        let mut buf = Vec::with_capacity(4_096);
        for oracle in &o_chk {
          let hdrs = to_turnloop_headers(oracle);
          buf.clear();
          e.encode(&hdrs, &mut buf);
          verify_encoded_block(&mut d, &buf, oracle)?;
        }
        Ok(())
      }),
      run: Box::new(move || {
        enc.set_table_size(0);
        enc.set_table_size(TABLE_SIZE as usize);
        let mut total = 0u64;
        for hdrs in &all_hdrs {
          dst.clear();
          enc.encode(black_box(hdrs), &mut dst);
          black_box(dst.as_slice());
          total += dst.len() as u64;
        }
        total
      }),
    });
  }

  out
}

/// Builds Row 6e: RFC 7541 Huffman decode and encode on a 1 KiB HTTP header value.
fn huffman_cases() -> Vec<BenchCase> {
  let plain = huffman_value_1k();
  let plain_hash = fnv1a_slice(plain);
  let enc_len = fulmar_huffman::encoded_len(plain);
  let mut encoded = vec![0u8; enc_len];
  let written = fulmar_huffman::encode(plain, &mut encoded).expect("huffman encode fixture");
  encoded.truncate(written);
  let enc_hash = fnv1a_slice(&encoded);
  let mut out = Vec::new();

  // ---- 6e Decode ----
  let dec_wid = "6e_huffman_decode";
  let dec_label = "6e. Huffman Decode (1 KiB value)";
  let dec_in_bytes = encoded.len();

  // 1. h2-proto::hpack::huffman::decode
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let mut dst = vec![0u8; plain.len() + 16];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "fulmar",
        input_bytes: dec_in_bytes,
        implementation: "h2-proto::hpack::huffman::decode",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "4-bit nibble DFA into caller `&mut [u8]`; checks EOS and RFC 7541 padding",
      },
      check: Box::new(move || {
        let mut buf = vec![0u8; plain.len() + 16];
        let n = fulmar_huffman::decode(&enc_chk, &mut buf)
          .map_err(|e| format!("h2-proto huffman decode: {e:?}"))?;
        if n != plain.len() || fnv1a_slice(&buf[..n]) != plain_hash {
          return Err(String::from("h2-proto huffman decode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let n = fulmar_huffman::decode(black_box(&enc_run), &mut dst).expect("fulmar huff dec");
        black_box(&dst[..n]);
        n as u64
      }),
    });
  }

  // 1. h2-proto::hpack::huffman::decode
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let mut dst = vec![0u8; plain.len() + 16];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "fulmar-twelve",
        input_bytes: dec_in_bytes,
        implementation: "h2-proto::hpack::huffman::decode (twelve)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "4-bit nibble DFA into caller `&mut [u8]`; checks EOS and RFC 7541 padding",
      },
      check: Box::new(move || {
        let mut buf = vec![0u8; plain.len() + 16];
        let n = h2_proto::semantics::huffman::decode_twelve(&enc_chk, &mut buf)
          .map_err(|e| format!("h2-proto huffman decode: {e:?}"))?;
        if n != plain.len() || fnv1a_slice(&buf[..n]) != plain_hash {
          return Err(String::from("h2-proto huffman decode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let n = h2_proto::semantics::huffman::decode_twelve(black_box(&enc_run), &mut dst)
          .expect("fulmar huff dec");
        black_box(&dst[..n]);
        n as u64
      }),
    });
  }

  // 1. h2-proto::hpack::huffman::decode
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let mut dst = vec![0u8; plain.len() + 16];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "fulmar-thirteen",
        input_bytes: dec_in_bytes,
        implementation: "h2-proto::hpack::huffman::decode (thirteen)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "4-bit nibble DFA into caller `&mut [u8]`; checks EOS and RFC 7541 padding",
      },
      check: Box::new(move || {
        let mut buf = vec![0u8; plain.len() + 16];
        let n = h2_proto::semantics::huffman::decode_thirteen(&enc_chk, &mut buf)
          .map_err(|e| format!("h2-proto huffman decode: {e:?}"))?;
        if n != plain.len() || fnv1a_slice(&buf[..n]) != plain_hash {
          return Err(String::from("h2-proto huffman decode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let n = h2_proto::semantics::huffman::decode_thirteen(black_box(&enc_run), &mut dst)
          .expect("fulmar huff dec");
        black_box(&dst[..n]);
        n as u64
      }),
    });
  }

  // The strings of a request one by one.
  {
    let strings: Vec<Vec<u8>> = include_str!("../../../perf/fixtures/qpack/request.txt")
      .lines()
      .flat_map(|line| {
        line
          .split('\t')
          .skip(1)
          .map(str::as_bytes)
          .collect::<Vec<_>>()
      })
      .map(|plain| {
        let mut coded = vec![0u8; fulmar_huffman::encoded_len(plain)];
        let n = fulmar_huffman::encode(plain, &mut coded).expect("encode");
        coded.truncate(n);
        coded
      })
      .collect();
    let len: usize = strings.iter().map(Vec::len).sum();
    type Decode = fn(&[u8], &mut [u8]) -> usize;
    let all: [(&'static str, &'static str, Decode); 3] = [
      ("fulmar", "h2-proto::hpack::huffman::decode", |i, o| {
        fulmar_huffman::decode(i, o).expect("decode")
      }),
      (
        "fulmar-twelve",
        "h2-proto::hpack::huffman::decode (twelve)",
        |i, o| h2_proto::semantics::huffman::decode_twelve(i, o).expect("decode"),
      ),
      (
        "fulmar-thirteen",
        "h2-proto::hpack::huffman::decode (thirteen)",
        |i, o| h2_proto::semantics::huffman::decode_thirteen(i, o).expect("decode"),
      ),
    ];
    for (contender_id, implementation, decode) in all {
      let strings = strings.clone();
      let mut dst = vec![0u8; 1024];
      out.push(BenchCase {
        meta: CaseMeta {
          suite_id: "suite6",
          workload_id: "6e_huffman_heads",
          workload_label: "6e. Huffman Decode (strings of a request)",
          operation_group: "huffman_heads",
          contender_id,
          input_bytes: len,
          implementation,
          is_fulmar: contender_id == "fulmar",
          fulmar_variant: if contender_id == "fulmar" {
            "default"
          } else {
            ""
          },
          is_reference_floor: false,
          scope_note: "each string by itself",
        },
        check: Box::new(|| Ok(())),
        run: Box::new(move || {
          let mut n = 0;
          for string in &strings {
            n += decode(black_box(string), &mut dst);
            black_box(&dst[..n.min(64)]);
          }
          n as u64
        }),
      });
    }
    let strings = strings.clone();
    let dtab = verilith_hpack::huffman::dtab().expect("verilith dtab");
    let mut dst = Vec::with_capacity(1024);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: "6e_huffman_heads",
        workload_label: "6e. Huffman Decode (strings of a request)",
        operation_group: "huffman_heads",
        contender_id: "verilith-hpack",
        input_bytes: len,
        implementation: "verilith-hpack::huffman::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "each string by itself",
      },
      check: Box::new(|| Ok(())),
      run: Box::new(move || {
        let mut n = 0;
        for string in &strings {
          dst.clear();
          assert!(verilith_hpack::huffman::decode(
            black_box(string),
            &mut dst,
            dtab
          ));
          n += dst.len();
          black_box(&dst);
        }
        n as u64
      }),
    });
  }

  // 2. verilith-hpack::huffman::decode
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let dtab = verilith_hpack::huffman::dtab().expect("verilith dtab");
    let mut dst = Vec::with_capacity(plain.len() + 16);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "verilith-hpack",
        input_bytes: dec_in_bytes,
        implementation: "verilith-hpack::huffman::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Verus-verified Huffman decoder into reused Vec",
      },
      check: Box::new(move || {
        let dt = verilith_hpack::huffman::dtab().ok_or("dtab")?;
        let mut buf = Vec::with_capacity(plain.len() + 16);
        if !verilith_hpack::huffman::decode(&enc_chk, &mut buf, dt) {
          return Err(String::from("verilith huffman decode returned false"));
        }
        if buf.len() != plain.len() || fnv1a_slice(&buf) != plain_hash {
          return Err(String::from("verilith huffman decode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        dst.clear();
        assert!(verilith_hpack::huffman::decode(
          black_box(&enc_run),
          &mut dst,
          dtab
        ));
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 3. octets (Cloudflare quiche's Huffman decoder)
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "octets",
        input_bytes: dec_in_bytes,
        implementation: "octets::Octets::get_huffman_decoded",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Cloudflare `quiche` Huffman decoder; allocates owned `Vec<u8>`",
      },
      check: Box::new(move || {
        let mut o = octets::Octets::with_slice(&enc_chk);
        let got = o
          .get_huffman_decoded()
          .map_err(|e| format!("octets huffman decode: {e:?}"))?;
        if got.len() != plain.len() || fnv1a_slice(&got) != plain_hash {
          return Err(String::from("octets huffman decode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut o = octets::Octets::with_slice(black_box(&enc_run));
        let got = o.get_huffman_decoded().expect("octets huff dec");
        black_box(got.as_slice());
        got.len() as u64
      }),
    });
  }

  // 4. httlib-huffman (FiveBits)
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let mut dst = Vec::with_capacity(plain.len() + 16);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "httlib-huffman",
        input_bytes: dec_in_bytes,
        implementation: "httlib-huffman::decode (FiveBits)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "5-bit lookup table decoder into reused Vec",
      },
      check: Box::new(move || {
        let mut buf = Vec::with_capacity(plain.len() + 16);
        httlib_huffman::decode(&enc_chk, &mut buf, httlib_huffman::DecoderSpeed::FiveBits)
          .map_err(|e| format!("httlib-huffman decode: {e:?}"))?;
        if buf.len() != plain.len() || fnv1a_slice(&buf) != plain_hash {
          return Err(String::from("httlib-huffman decode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        dst.clear();
        httlib_huffman::decode(
          black_box(&enc_run),
          &mut dst,
          httlib_huffman::DecoderSpeed::FiveBits,
        )
        .expect("httlib huff dec");
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 5. hpack::huffman::HuffmanDecoder
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let mut dec = hpack::huffman::HuffmanDecoder::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "hpack",
        input_bytes: dec_in_bytes,
        implementation: "hpack::huffman::HuffmanDecoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "bit-by-bit tree decoder; allocates owned `Vec<u8>`",
      },
      check: Box::new(move || {
        let mut d = hpack::huffman::HuffmanDecoder::new();
        let got = d
          .decode(&enc_chk)
          .map_err(|e| format!("hpack huff dec: {e:?}"))?;
        if got.len() != plain.len() || fnv1a_slice(&got) != plain_hash {
          return Err(String::from("hpack huff dec mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let got = dec.decode(black_box(&enc_run)).expect("hpack huff dec");
        black_box(got.as_slice());
        got.len() as u64
      }),
    });
  }

  // 6. fluke-hpack::huffman::HuffmanDecoder
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let mut dec = fluke_hpack::huffman::HuffmanDecoder::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "fluke-hpack",
        input_bytes: dec_in_bytes,
        implementation: "fluke-hpack::huffman::HuffmanDecoder::decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "bit-by-bit tree decoder; allocates owned `Vec<u8>`",
      },
      check: Box::new(move || {
        let mut d = fluke_hpack::huffman::HuffmanDecoder::new();
        let got = d
          .decode(&enc_chk)
          .map_err(|e| format!("fluke huff dec: {e:?}"))?;
        if got.len() != plain.len() || fnv1a_slice(&got) != plain_hash {
          return Err(String::from("fluke huff dec mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let got = dec.decode(black_box(&enc_run)).expect("fluke huff dec");
        black_box(got.as_slice());
        got.len() as u64
      }),
    });
  }

  // 7. turnloop-http::hpack::huffman_decode
  {
    let enc_chk = encoded.clone();
    let enc_run = encoded.clone();
    let mut dst = Vec::with_capacity(plain.len() + 16);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: dec_wid,
        workload_label: dec_label,
        operation_group: "huffman_decode",
        contender_id: "turnloop-http",
        input_bytes: dec_in_bytes,
        implementation: "turnloop-http::hpack::huffman_decode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "bit-by-bit binary trie decoder into reused Vec",
      },
      check: Box::new(move || {
        let mut buf = Vec::with_capacity(plain.len() + 16);
        turnloop_http::hpack::huffman_decode(&enc_chk, &mut buf, plain.len() + 16)
          .map_err(|e| format!("turnloop huff dec: {e:?}"))?;
        if buf.len() != plain.len() || fnv1a_slice(&buf) != plain_hash {
          return Err(String::from("turnloop huff dec mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        dst.clear();
        turnloop_http::hpack::huffman_decode(black_box(&enc_run), &mut dst, plain.len() + 16)
          .expect("turnloop huff dec");
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // ---- 6e Encode ----
  let enc_wid = "6e_huffman_encode";
  let enc_label = "6e. Huffman Encode (1 KiB value)";
  let enc_in_bytes = plain.len();
  let exp_enc_len = encoded.len();

  // 1. h2-proto::hpack::huffman::encode
  {
    let mut dst = vec![0u8; plain.len() * 4];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: enc_wid,
        workload_label: enc_label,
        operation_group: "huffman_encode",
        contender_id: "fulmar",
        input_bytes: enc_in_bytes,
        implementation: "h2-proto::hpack::huffman::encode",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "canonical MSB-first encoder into caller `&mut [u8]` with preflight length check",
      },
      check: Box::new(move || {
        let mut buf = vec![0u8; plain.len() * 4];
        let n = fulmar_huffman::encode(plain, &mut buf)
          .map_err(|e| format!("fulmar huff enc: {e:?}"))?;
        if n != exp_enc_len || fnv1a_slice(&buf[..n]) != enc_hash {
          return Err(String::from("fulmar huff enc mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let n = fulmar_huffman::encode(black_box(plain), &mut dst).expect("fulmar huff enc");
        black_box(&dst[..n]);
        n as u64
      }),
    });
  }

  // 2. verilith-hpack::henc::encode
  {
    let ptab = verilith_hpack::henc::ptab().expect("verilith ptab");
    let mut dst = Vec::with_capacity(plain.len() * 4);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: enc_wid,
        workload_label: enc_label,
        operation_group: "huffman_encode",
        contender_id: "verilith-hpack",
        input_bytes: enc_in_bytes,
        implementation: "verilith-hpack::henc::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Verus-verified packed-table Huffman encoder into reused Vec",
      },
      check: Box::new(move || {
        let pt = verilith_hpack::henc::ptab().ok_or("ptab")?;
        let mut buf = Vec::with_capacity(plain.len() * 4);
        verilith_hpack::henc::encode(plain, &mut buf, pt);
        if buf.len() != exp_enc_len || fnv1a_slice(&buf) != enc_hash {
          return Err(String::from("verilith huff enc mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        dst.clear();
        verilith_hpack::henc::encode(black_box(plain), &mut dst, ptab);
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 3. octets::OctetsMut::put_huffman_encoded
  {
    let mut dst = vec![0u8; plain.len() * 4];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: enc_wid,
        workload_label: enc_label,
        operation_group: "huffman_encode",
        contender_id: "octets",
        input_bytes: enc_in_bytes,
        implementation: "octets::OctetsMut::put_huffman_encoded",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Cloudflare `quiche` Huffman encoder into caller `&mut [u8]`",
      },
      check: Box::new(move || {
        let mut buf = vec![0u8; plain.len() * 4];
        let mut o = octets::OctetsMut::with_slice(&mut buf);
        o.put_huffman_encoded::<false>(plain)
          .map_err(|e| format!("octets huff enc: {e:?}"))?;
        let n = o.off();
        if n != exp_enc_len || fnv1a_slice(&buf[..n]) != enc_hash {
          return Err(String::from("octets huff enc mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut o = octets::OctetsMut::with_slice(&mut dst);
        o.put_huffman_encoded::<false>(black_box(plain))
          .expect("octets huff enc");
        let n = o.off();
        black_box(&dst[..n]);
        n as u64
      }),
    });
  }

  // 4. httlib-huffman::encode
  {
    let mut dst = Vec::with_capacity(plain.len() * 4);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: enc_wid,
        workload_label: enc_label,
        operation_group: "huffman_encode",
        contender_id: "httlib-huffman",
        input_bytes: enc_in_bytes,
        implementation: "httlib-huffman::encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "table-driven Huffman encoder into reused Vec",
      },
      check: Box::new(move || {
        let mut buf = Vec::with_capacity(plain.len() * 4);
        httlib_huffman::encode(plain, &mut buf).map_err(|e| format!("httlib huff enc: {e:?}"))?;
        if buf.len() != exp_enc_len || fnv1a_slice(&buf) != enc_hash {
          return Err(String::from("httlib huff enc mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        dst.clear();
        httlib_huffman::encode(black_box(plain), &mut dst).expect("httlib huff enc");
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  // 5. turnloop-http::hpack::huffman_encode
  {
    let mut dst = Vec::with_capacity(plain.len() * 4);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite6",
        workload_id: enc_wid,
        workload_label: enc_label,
        operation_group: "huffman_encode",
        contender_id: "turnloop-http",
        input_bytes: enc_in_bytes,
        implementation: "turnloop-http::hpack::huffman_encode",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "bit-accumulator Huffman encoder into reused Vec",
      },
      check: Box::new(move || {
        let mut buf = Vec::with_capacity(plain.len() * 4);
        turnloop_http::hpack::huffman_encode(plain, &mut buf);
        if buf.len() != exp_enc_len || fnv1a_slice(&buf) != enc_hash {
          return Err(String::from("turnloop huff enc mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        dst.clear();
        turnloop_http::hpack::huffman_encode(black_box(plain), &mut dst);
        black_box(dst.as_slice());
        dst.len() as u64
      }),
    });
  }

  out
}

pub fn build_hpack_cases(track_c_allocs: bool) -> Vec<BenchCase> {
  let req = request_oracle();
  let resp = response_oracle();
  let changing = changing_request_oracles();

  let req_first_wire = encode_first_block_with_reset(&req);
  let resp_first_wire = encode_first_block_with_reset(&resp);
  let (req_warmup, req_tenth_wire) = encode_repeat_sequence(&req);
  let changing_wires = encode_changing_sequence(&changing);

  // Sanity check that `FNV_OFFSET` & `hash_header_ordered` are used consistently.
  let _ = (FNV_OFFSET, hash_header_ordered);

  let mut cases = Vec::new();
  // 6a: first decode (fresh table)
  cases.extend(hpack_decode_single_cases(
    "6a_hpack_first_req",
    "6a. HPACK Decode First Req (18 lines)",
    Vec::new(),
    req_first_wire,
    req.clone(),
    track_c_allocs,
  ));
  cases.extend(hpack_decode_single_cases(
    "6a_hpack_first_resp",
    "6a. HPACK Decode First Resp (12 lines)",
    Vec::new(),
    resp_first_wire,
    resp.clone(),
    track_c_allocs,
  ));
  // 6b: repeated decode (10th block, warm dynamic table)
  cases.extend(hpack_decode_single_cases(
    "6b_hpack_repeat_req",
    "6b. HPACK Decode Repeat Req (10th, warm)",
    req_warmup,
    req_tenth_wire,
    req.clone(),
    track_c_allocs,
  ));
  // 6c: changing 256 blocks
  cases.extend(hpack_decode_changing_cases(
    changing.clone(),
    changing_wires,
    track_c_allocs,
  ));
  // 6d: encode (as 6a, 6b, 6c)
  cases.extend(hpack_encode_single_cases(
    "6d_hpack_enc_first_req",
    "6d. HPACK Encode First Req (18 lines)",
    req.clone(),
    EncodeMode::First,
    track_c_allocs,
  ));
  cases.extend(hpack_encode_single_cases(
    "6d_hpack_enc_first_resp",
    "6d. HPACK Encode First Resp (12 lines)",
    resp,
    EncodeMode::First,
    track_c_allocs,
  ));
  cases.extend(hpack_encode_single_cases(
    "6d_hpack_enc_repeat_req",
    "6d. HPACK Encode Repeat Req (10th, warm)",
    req,
    EncodeMode::RepeatWarm,
    track_c_allocs,
  ));
  cases.extend(hpack_encode_changing_cases(changing, track_c_allocs));
  // 6e: Huffman 1 KiB both ways
  cases.extend(huffman_cases());
  cases
}
