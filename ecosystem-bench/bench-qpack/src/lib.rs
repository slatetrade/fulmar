//! Suite 5: HTTP/3 QPACK static-table decoding (`h3-proto` vs `h3` & `qpack`).

use std::collections::BTreeMap;
use std::hint::black_box;

use bench_common::fixtures::{QPACK_REQUEST_SRC, QPACK_RESPONSE_SRC, QpackFixture};
use bench_common::{BenchCase, BuildProvenance, CaseMeta};
use bytes::Bytes;
use h3_proto::qpack as fulmar_qpack;

pub fn build_provenance() -> BuildProvenance {
  bench_common::crate_build_provenance!("none", "none")
}

pub fn crate_versions() -> BTreeMap<&'static str, &'static str> {
  let mut m = BTreeMap::new();
  m.insert("h3-proto", "workspace");
  m.insert("h3", "0.0.9");
  m.insert("qpack", "0.1.0");
  m
}

fn qpack_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  src: &'static str,
) -> Vec<BenchCase> {
  let fixture = QpackFixture::build(src);
  let input_bytes = fixture.wire.len();
  let mut out = Vec::new();

  // fulmar h3-proto::qpack::decode_field_section_into
  {
    let wire_check = fixture.wire.clone();
    let expected = fixture.expected.clone();
    let wire_run = fixture.wire.clone();
    let mut scratch = vec![0u8; wire_run.len() * 4 + 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite5",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_borrowed",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h3-proto::qpack::decode_field_section_into",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "zero-copy borrowed streaming",
      },
      check: Box::new(move || {
        let mut buf = vec![0u8; wire_check.len() * 4 + 64];
        let mut lines = fulmar_qpack::decode_field_section_into(&wire_check, &mut buf)
          .map_err(|e| format!("h3-proto decode failed: {e:?}"))?;
        for &(exp_name, exp_val) in &expected {
          let pair = lines
            .next()
            .map_err(|e| format!("h3-proto next failed: {e:?}"))?
            .ok_or_else(|| String::from("h3-proto ended early"))?;
          if pair.name() != exp_name || pair.value() != exp_val {
            return Err(format!(
              "pair mismatch: ({}, {}) != ({exp_name}, {exp_val})",
              pair.name(),
              pair.value()
            ));
          }
        }
        if lines
          .next()
          .map_err(|e| format!("h3-proto tail failed: {e:?}"))?
          .is_some()
        {
          return Err(String::from("h3-proto produced extra field line"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut lines = fulmar_qpack::decode_field_section_into(black_box(&wire_run), &mut scratch)
          .expect("h3-proto qpack decode");
        let mut acc = 0u64;
        while let Some(pair) = lines.next().expect("h3-proto qpack next") {
          let name = black_box(pair.name().as_bytes());
          let val = black_box(pair.value().as_bytes());
          acc = acc.wrapping_add(name.len() as u64 + val.len() as u64);
        }
        acc
      }),
    });
  }

  // h3::qpack::decode_stateless
  {
    let wire_check = Bytes::from(fixture.wire.clone());
    let expected = fixture.expected.clone();
    let wire_run = Bytes::from(fixture.wire.clone());
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite5",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_owned",
        contender_id: "h3",
        input_bytes,
        implementation: "h3::qpack::decode_stateless",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Bytes input -> owned Vec<HeaderField>",
      },
      check: Box::new(move || {
        let mut buf = wire_check.clone();
        let decoded = h3::qpack::decode_stateless(&mut buf, u64::MAX)
          .map_err(|e| format!("h3 qpack failed: {e:?}"))?;
        if decoded.fields.len() != expected.len() {
          return Err(format!(
            "h3 field count {} != {}",
            decoded.fields.len(),
            expected.len()
          ));
        }
        for (got, &(exp_name, exp_val)) in decoded.fields.iter().zip(expected.iter()) {
          if got.name.as_ref() != exp_name.as_bytes() || got.value.as_ref() != exp_val.as_bytes() {
            return Err(format!("h3 pair mismatch for {exp_name}"));
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut buf = black_box(wire_run.clone());
        let decoded =
          h3::qpack::decode_stateless(&mut buf, u64::MAX).expect("h3 qpack decode_stateless");
        let mut acc = 0u64;
        for f in &decoded.fields {
          let name = black_box(f.name.as_ref());
          let val = black_box(f.value.as_ref());
          acc = acc.wrapping_add(name.len() as u64 + val.len() as u64);
        }
        acc
      }),
    });
  }

  // qpack::decode_stateless
  {
    let wire_check = Bytes::from(fixture.wire.clone());
    let expected = fixture.expected;
    let wire_run = Bytes::from(fixture.wire);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite5",
        workload_id,
        workload_label,
        operation_group: "qpack_decode_owned",
        contender_id: "qpack",
        input_bytes,
        implementation: "qpack::decode_stateless",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "Bytes input -> owned Vec<HeaderField>",
      },
      check: Box::new(move || {
        let mut buf = wire_check.clone();
        let decoded = qpack::decode_stateless(&mut buf, u64::MAX)
          .map_err(|e| format!("qpack failed: {e:?}"))?;
        if decoded.fields.len() != expected.len() {
          return Err(format!(
            "qpack field count {} != {}",
            decoded.fields.len(),
            expected.len()
          ));
        }
        for (got, &(exp_name, exp_val)) in decoded.fields.iter().zip(expected.iter()) {
          if got.name.as_ref() != exp_name.as_bytes() || got.value.as_ref() != exp_val.as_bytes() {
            return Err(format!("qpack pair mismatch for {exp_name}"));
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut buf = black_box(wire_run.clone());
        let decoded = qpack::decode_stateless(&mut buf, u64::MAX).expect("qpack decode_stateless");
        let mut acc = 0u64;
        for f in &decoded.fields {
          let name = black_box(f.name.as_ref());
          let val = black_box(f.value.as_ref());
          acc = acc.wrapping_add(name.len() as u64 + val.len() as u64);
        }
        acc
      }),
    });
  }

  out
}

pub fn build_cases() -> Vec<BenchCase> {
  let mut cases = Vec::new();
  cases.extend(qpack_cases(
    "5a_qpack_request",
    "5a. QPACK Static Req (18 lines, 479 B)",
    QPACK_REQUEST_SRC,
  ));
  cases.extend(qpack_cases(
    "5b_qpack_response",
    "5b. QPACK Static Resp (12 lines, 136 B)",
    QPACK_RESPONSE_SRC,
  ));
  cases
}
