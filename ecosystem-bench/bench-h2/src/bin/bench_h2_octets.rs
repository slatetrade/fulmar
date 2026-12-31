//! Counts exact HPACK wire octets emitted by `h2-proto` versus `nghttp2`
//! across Suite 6 benchmark workloads (6a, 6b, 6c, 6d) and recorded
//! `http2jp/hpack-test-case` conformance stories, including per-field
//! attribution whenever `h2-proto` writes more octets than `nghttp2`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use bench_common::h2_h3::{changing_request_oracles, request_oracle, response_oracle};
use bench_h2::c_ffi::NgDeflater;
use h2_proto::hpack::{Decoder, Encoder, HuffmanMode, IndexingPolicy, int};

const TABLE_SIZE: u32 = 4_096;

#[derive(Debug)]
enum JsonVal {
  Null,
  Bool,
  Num(u64),
  Str(String),
  Arr(Vec<JsonVal>),
  Obj(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
  src: &'a str,
  pos: usize,
}

impl<'a> JsonParser<'a> {
  fn new(src: &'a str) -> Self {
    Self { src, pos: 0 }
  }

  fn bytes(&self) -> &'a [u8] {
    self.src.as_bytes()
  }

  fn skip_ws(&mut self) {
    let bytes = self.bytes();
    while let Some(&b) = bytes.get(self.pos) {
      if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
        self.pos += 1;
      } else {
        break;
      }
    }
  }

  fn peek(&mut self) -> Option<u8> {
    self.skip_ws();
    self.bytes().get(self.pos).copied()
  }

  fn expect_byte(&mut self, expected: u8) {
    self.skip_ws();
    let actual = self.bytes().get(self.pos).copied();
    assert_eq!(
      actual,
      Some(expected),
      "JSON expected {:?} at byte {}",
      expected as char,
      self.pos
    );
    self.pos += 1;
  }

  fn parse_value(&mut self) -> JsonVal {
    match self.peek().expect("unexpected EOF in JSON") {
      b'{' => self.parse_object(),
      b'[' => self.parse_array(),
      b'"' => JsonVal::Str(self.parse_string()),
      b't' => {
        assert_eq!(&self.bytes()[self.pos..self.pos + 4], b"true");
        self.pos += 4;
        JsonVal::Bool
      }
      b'f' => {
        assert_eq!(&self.bytes()[self.pos..self.pos + 5], b"false");
        self.pos += 5;
        JsonVal::Bool
      }
      b'n' => {
        assert_eq!(&self.bytes()[self.pos..self.pos + 4], b"null");
        self.pos += 4;
        JsonVal::Null
      }
      b'0'..=b'9' | b'-' => self.parse_number(),
      other => panic!("unexpected JSON byte 0x{other:02x} at {}", self.pos),
    }
  }

  fn parse_object(&mut self) -> JsonVal {
    self.expect_byte(b'{');
    let mut entries = Vec::new();
    if self.peek() == Some(b'}') {
      self.pos += 1;
      return JsonVal::Obj(entries);
    }
    loop {
      let key = self.parse_string();
      self.expect_byte(b':');
      let val = self.parse_value();
      entries.push((key, val));
      match self.peek() {
        Some(b',') => self.pos += 1,
        Some(b'}') => {
          self.pos += 1;
          break;
        }
        other => panic!("unexpected object delimiter {other:?} at {}", self.pos),
      }
    }
    JsonVal::Obj(entries)
  }

  fn parse_array(&mut self) -> JsonVal {
    self.expect_byte(b'[');
    let mut items = Vec::new();
    if self.peek() == Some(b']') {
      self.pos += 1;
      return JsonVal::Arr(items);
    }
    loop {
      items.push(self.parse_value());
      match self.peek() {
        Some(b',') => self.pos += 1,
        Some(b']') => {
          self.pos += 1;
          break;
        }
        other => panic!("unexpected array delimiter {other:?} at {}", self.pos),
      }
    }
    JsonVal::Arr(items)
  }

  fn parse_hex4(&mut self) -> u16 {
    let s = &self.src[self.pos..self.pos + 4];
    self.pos += 4;
    u16::from_str_radix(s, 16).expect("valid u16 hex escape")
  }

  fn parse_string(&mut self) -> String {
    self.expect_byte(b'"');
    let mut out = String::new();
    let bytes = self.bytes();
    while self.pos < bytes.len() {
      let b = bytes[self.pos];
      if b == b'"' {
        self.pos += 1;
        return out;
      }
      if b == b'\\' {
        self.pos += 1;
        let esc = bytes[self.pos];
        self.pos += 1;
        match esc {
          b'"' => out.push('"'),
          b'\\' => out.push('\\'),
          b'/' => out.push('/'),
          b'b' => out.push('\u{0008}'),
          b'f' => out.push('\u{000C}'),
          b'n' => out.push('\n'),
          b'r' => out.push('\r'),
          b't' => out.push('\t'),
          b'u' => {
            let code = self.parse_hex4();
            if (0xD800..=0xDBFF).contains(&code) {
              assert_eq!(&bytes[self.pos..self.pos + 2], b"\\u");
              self.pos += 2;
              let low = self.parse_hex4();
              let cp = 0x10000 + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
              out.push(char::from_u32(cp).expect("valid surrogate pair"));
            } else {
              out.push(char::from_u32(u32::from(code)).expect("valid BMP scalar"));
            }
          }
          other => panic!("invalid JSON escape 0x{other:02x}"),
        }
      } else if b < 0x80 {
        out.push(b as char);
        self.pos += 1;
      } else {
        let ch = self.src[self.pos..].chars().next().unwrap();
        out.push(ch);
        self.pos += ch.len_utf8();
      }
    }
    panic!("unterminated JSON string");
  }

  fn parse_number(&mut self) -> JsonVal {
    self.skip_ws();
    let start = self.pos;
    let bytes = self.bytes();
    if bytes.get(self.pos) == Some(&b'-') {
      self.pos += 1;
    }
    while let Some(&b) = bytes.get(self.pos) {
      if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
        self.pos += 1;
      } else {
        break;
      }
    }
    JsonVal::Num(self.src[start..self.pos].parse::<u64>().unwrap_or(0))
  }
}

struct StoryCase {
  header_table_size: Option<u32>,
  wire_len: Option<usize>,
  headers: Vec<(Vec<u8>, Vec<u8>)>,
}

fn parse_story(path: &Path) -> Vec<StoryCase> {
  let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
  let root = JsonParser::new(&text).parse_value();
  let JsonVal::Obj(entries) = root else {
    panic!("story root must be object: {}", path.display());
  };
  let cases_val = entries
    .into_iter()
    .find(|(k, _)| k == "cases")
    .map(|(_, v)| v)
    .expect("story must contain `cases`");
  let JsonVal::Arr(case_arr) = cases_val else {
    panic!("`cases` must be array");
  };

  let mut out = Vec::with_capacity(case_arr.len());
  for item in case_arr {
    let JsonVal::Obj(fields) = item else {
      panic!("case entry must be object");
    };
    let mut header_table_size = None;
    let mut wire_len = None;
    let mut headers = Vec::new();
    for (k, v) in fields {
      match (k.as_str(), v) {
        ("header_table_size", JsonVal::Num(n)) => header_table_size = Some(n as u32),
        ("wire", JsonVal::Str(s)) => {
          assert_eq!(s.len() % 2, 0, "odd wire hex length in {}", path.display());
          wire_len = Some(s.len() / 2);
        }
        ("headers", JsonVal::Arr(hdrs)) => {
          for h in hdrs {
            let JsonVal::Obj(pair) = h else {
              panic!("header entry must be single-pair object");
            };
            assert_eq!(pair.len(), 1);
            let (name, val) = pair.into_iter().next().unwrap();
            let JsonVal::Str(val_str) = val else {
              panic!("header value must be string");
            };
            headers.push((name.into_bytes(), val_str.into_bytes()));
          }
        }
        _ => {}
      }
    }
    out.push(StoryCase {
      header_table_size,
      wire_len,
      headers,
    });
  }
  out
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ReprKind {
  Indexed,
  IncIndex,
  WithoutIndex,
  NeverIndex,
}

#[derive(Copy, Clone, Debug)]
struct FieldWire {
  len: usize,
  kind: ReprKind,
}

/// Splits an encoded RFC 7541 header block into leading dynamic-table size-update
/// bytes and exact per-field representation lengths + kinds.
fn split_wire_block(block: &[u8]) -> Result<(usize, Vec<FieldWire>), String> {
  let mut pos = 0usize;
  let mut size_update_bytes = 0usize;
  let mut fields = Vec::new();
  while pos < block.len() {
    let start = pos;
    let b = block[pos];
    if (b & 0x80) != 0 {
      let (n, _) = int::decode(&block[pos..], 7).map_err(|e| format!("indexed int: {e:?}"))?;
      pos += n;
      fields.push(FieldWire {
        len: pos - start,
        kind: ReprKind::Indexed,
      });
    } else if (b & 0xe0) == 0x20 {
      let (n, _) = int::decode(&block[pos..], 5).map_err(|e| format!("size update int: {e:?}"))?;
      pos += n;
      size_update_bytes += pos - start;
    } else {
      let (prefix, kind) = if (b & 0xc0) == 0x40 {
        (6, ReprKind::IncIndex)
      } else if (b & 0xf0) == 0x10 {
        (4, ReprKind::NeverIndex)
      } else {
        (4, ReprKind::WithoutIndex)
      };
      let (n, name_idx) =
        int::decode(&block[pos..], prefix).map_err(|e| format!("literal name idx: {e:?}"))?;
      pos += n;
      if name_idx == 0 {
        let (ln, slen) =
          int::decode(&block[pos..], 7).map_err(|e| format!("name str len: {e:?}"))?;
        pos += ln + usize::try_from(slen).map_err(|_| String::from("name len overflow"))?;
      }
      let (ln, vlen) = int::decode(&block[pos..], 7).map_err(|e| format!("val str len: {e:?}"))?;
      pos += ln + usize::try_from(vlen).map_err(|_| String::from("val len overflow"))?;
      if pos > block.len() {
        return Err(String::from("wire block truncated inside literal"));
      }
      fields.push(FieldWire {
        len: pos - start,
        kind,
      });
    }
  }
  assert_eq!(
    size_update_bytes + fields.iter().map(|f| f.len).sum::<usize>(),
    block.len()
  );
  Ok((size_update_bytes, fields))
}

#[derive(Default, Clone)]
struct FieldStat {
  count: usize,
  ours_bytes: usize,
  ng_bytes: usize,
  ours_indexed: usize,
  ours_inc: usize,
  ours_plain: usize,
  ours_never: usize,
  ng_indexed: usize,
  ng_inc: usize,
  ng_plain: usize,
  ng_never: usize,
}

struct SequenceOutcome {
  blocks: usize,
  ours_auto_bytes: usize,
  ours_index_bytes: usize,
  ng_live_bytes: usize,
  ng_recorded_bytes: Option<usize>,
  ours_size_updates: usize,
  ng_size_updates: usize,
  /// Per-field comparison between `ours_auto` and `ng_live`.
  per_field: BTreeMap<String, FieldStat>,
  /// Last block octets (useful for 6b / 6d repeat 10th block).
  last_ours_auto: usize,
  last_ours_index: usize,
  last_ng_live: usize,
}

fn verify_decode(dec: &mut Decoder<'_>, wire: &[u8], expected: &[(&[u8], &[u8])]) {
  let mut got = Vec::with_capacity(expected.len());
  dec
    .decode(wire, |hf| {
      got.push((hf.name().to_vec(), hf.value().to_vec()));
    })
    .expect("reference decode must succeed");
  assert_eq!(got.len(), expected.len(), "decoded field count mismatch");
  for ((gn, gv), (en, ev)) in got.iter().zip(expected.iter()) {
    assert_eq!(gn.as_slice(), *en, "decoded field name mismatch");
    assert_eq!(gv.as_slice(), *ev, "decoded field value mismatch");
  }
}

fn measure_sequence(
  cases: &[StoryCase],
  never_index_cookie_ours: bool,
  no_index_cookie_ng: bool,
) -> SequenceOutcome {
  let mut enc_auto = Encoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
  let mut enc_index = Encoder::new(TABLE_SIZE).with_huffman_mode(HuffmanMode::Auto);
  let mut ng = NgDeflater::new(TABLE_SIZE as usize, false);

  let mut dec_auto = Decoder::new(TABLE_SIZE);
  dec_auto.set_max_header_list_size(None);
  let mut dec_index = Decoder::new(TABLE_SIZE);
  dec_index.set_max_header_list_size(None);
  let mut dec_ng = Decoder::new(TABLE_SIZE);
  dec_ng.set_max_header_list_size(None);

  let mut ours_auto_bytes = 0usize;
  let mut ours_index_bytes = 0usize;
  let mut ng_live_bytes = 0usize;
  let mut ng_recorded_sum = 0usize;
  let mut has_all_recorded = !cases.is_empty();
  let mut ours_size_updates = 0usize;
  let mut ng_size_updates = 0usize;
  let mut per_field: BTreeMap<String, FieldStat> = BTreeMap::new();
  let mut last_ours_auto = 0usize;
  let mut last_ours_index = 0usize;
  let mut last_ng_live = 0usize;

  let mut buf_auto = Vec::with_capacity(8_192);
  let mut buf_index = Vec::with_capacity(8_192);
  let mut buf_ng = vec![0u8; 65_536];

  for case in cases {
    if let Some(sz) = case.header_table_size {
      enc_auto
        .set_peer_max_table_size(sz)
        .expect("enc_auto resize");
      enc_index
        .set_peer_max_table_size(sz)
        .expect("enc_index resize");
      ng.change_table_size(sz as usize);
      dec_auto.set_protocol_max_size(sz).expect("dec_auto resize");
      dec_index
        .set_protocol_max_size(sz)
        .expect("dec_index resize");
      dec_ng.set_protocol_max_size(sz).expect("dec_ng resize");
    }

    let pairs: Vec<(&[u8], &[u8])> = case
      .headers
      .iter()
      .map(|(n, v)| (n.as_slice(), v.as_slice()))
      .collect();
    let raw_sum: usize = pairs.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
    if buf_ng.len() < raw_sum * 2 + 4_096 {
      buf_ng.resize(raw_sum * 2 + 4_096, 0);
    }

    buf_auto.clear();
    for &(n, v) in &pairs {
      let pol = if never_index_cookie_ours && n == b"cookie" {
        IndexingPolicy::NeverIndex
      } else {
        IndexingPolicy::Auto
      };
      enc_auto
        .encode_field_vec(n, v, pol, &mut buf_auto)
        .expect("enc_auto");
    }
    verify_decode(&mut dec_auto, &buf_auto, &pairs);

    buf_index.clear();
    for &(n, v) in &pairs {
      let pol = if never_index_cookie_ours && n == b"cookie" {
        IndexingPolicy::NeverIndex
      } else {
        IndexingPolicy::Index
      };
      enc_index
        .encode_field_vec(n, v, pol, &mut buf_index)
        .expect("enc_index");
    }
    verify_decode(&mut dec_index, &buf_index, &pairs);

    let ng_len = ng
      .deflate_pairs(&pairs, no_index_cookie_ng, &mut buf_ng)
      .expect("nghttp2 deflate");
    let ng_wire = &buf_ng[..ng_len];
    verify_decode(&mut dec_ng, ng_wire, &pairs);

    let (su_auto, fw_auto) = split_wire_block(&buf_auto).expect("split auto wire");
    let (su_ng, fw_ng) = split_wire_block(ng_wire).expect("split ng wire");
    assert_eq!(fw_auto.len(), pairs.len());
    assert_eq!(fw_ng.len(), pairs.len());

    ours_size_updates += su_auto;
    ng_size_updates += su_ng;
    ours_auto_bytes += buf_auto.len();
    ours_index_bytes += buf_index.len();
    ng_live_bytes += ng_len;
    last_ours_auto = buf_auto.len();
    last_ours_index = buf_index.len();
    last_ng_live = ng_len;

    if let Some(rec) = case.wire_len {
      ng_recorded_sum += rec;
    } else {
      has_all_recorded = false;
    }

    for ((&(n, _), fa), fn_) in pairs.iter().zip(fw_auto.iter()).zip(fw_ng.iter()) {
      let key = String::from_utf8_lossy(n).into_owned();
      let st = per_field.entry(key).or_default();
      st.count += 1;
      st.ours_bytes += fa.len;
      st.ng_bytes += fn_.len;
      match fa.kind {
        ReprKind::Indexed => st.ours_indexed += 1,
        ReprKind::IncIndex => st.ours_inc += 1,
        ReprKind::WithoutIndex => st.ours_plain += 1,
        ReprKind::NeverIndex => st.ours_never += 1,
      }
      match fn_.kind {
        ReprKind::Indexed => st.ng_indexed += 1,
        ReprKind::IncIndex => st.ng_inc += 1,
        ReprKind::WithoutIndex => st.ng_plain += 1,
        ReprKind::NeverIndex => st.ng_never += 1,
      }
    }
  }

  SequenceOutcome {
    blocks: cases.len(),
    ours_auto_bytes,
    ours_index_bytes,
    ng_live_bytes,
    ng_recorded_bytes: has_all_recorded.then_some(ng_recorded_sum),
    ours_size_updates,
    ng_size_updates,
    per_field,
    last_ours_auto,
    last_ours_index,
    last_ng_live,
  }
}

fn oracle_to_case(fields: &[(String, String)]) -> StoryCase {
  StoryCase {
    header_table_size: None,
    wire_len: None,
    headers: fields
      .iter()
      .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
      .collect(),
  }
}

fn pct_delta(ours: usize, base: usize) -> f64 {
  if base == 0 {
    return 0.0;
  }
  ((ours as f64) - (base as f64)) * 100.0 / (base as f64)
}

fn verdict(ours: usize, base: usize) -> &'static str {
  if ours * 100 > base * 102 {
    "NOT WON (>+2%)"
  } else {
    "ok (<=+2%)"
  }
}

fn format_field_breakdown(label: &str, outcome: &SequenceOutcome, out: &mut String) {
  let mut rows: Vec<(&String, &FieldStat, isize)> = outcome
    .per_field
    .iter()
    .map(|(k, v)| (k, v, (v.ours_bytes as isize) - (v.ng_bytes as isize)))
    .filter(|(_, _, delta)| *delta != 0)
    .collect();
  rows.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(b.0)));

  let _ = writeln!(out, "#### Field breakdown: `{label}`");
  if outcome.ours_size_updates != outcome.ng_size_updates {
    let _ = writeln!(
      out,
      "- Size-update octets: ours={}, nghttp2={} (delta={:+})",
      outcome.ours_size_updates,
      outcome.ng_size_updates,
      (outcome.ours_size_updates as isize) - (outcome.ng_size_updates as isize)
    );
  }
  if rows.is_empty() {
    let _ = writeln!(out, "- Every field wrote identical octet counts.\n");
    return;
  }
  let _ = writeln!(
    out,
    "| Field | count | ours (Auto), B | nghttp2, B | delta, B | ours repr (idx/inc/plain/never) | nghttp2 repr (idx/inc/plain/never) |"
  );
  let _ = writeln!(out, "|---|---:|---:|---:|---:|---|---|");
  for (name, st, delta) in rows {
    let _ = writeln!(
      out,
      "| `{name}` | {} | {} | {} | {:+} | {}/{}/{}/{} | {}/{}/{}/{} |",
      st.count,
      st.ours_bytes,
      st.ng_bytes,
      delta,
      st.ours_indexed,
      st.ours_inc,
      st.ours_plain,
      st.ours_never,
      st.ng_indexed,
      st.ng_inc,
      st.ng_plain,
      st.ng_never,
    );
  }
  let _ = writeln!(out);
}

fn json_escape(s: &str) -> String {
  let mut out = String::with_capacity(s.len() + 2);
  out.push('"');
  for ch in s.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c if (c as u32) < 0x20 => {
        let _ = write!(out, "\\u{:04x}", c as u32);
      }
      c => out.push(c),
    }
  }
  out.push('"');
  out
}

fn main() {
  let mut args = std::env::args().skip(1);
  let mut corpus_dir: Option<PathBuf> = None;
  let mut out_md: Option<PathBuf> = None;
  let mut out_json: Option<PathBuf> = None;

  while let Some(arg) = args.next() {
    match arg.as_str() {
      "--hpack-corpus" => corpus_dir = Some(PathBuf::from(args.next().expect("path"))),
      "--out-md" => out_md = Some(PathBuf::from(args.next().expect("path"))),
      "--out-json" => out_json = Some(PathBuf::from(args.next().expect("path"))),
      other => panic!("unknown argument: {other}"),
    }
  }

  let mut md = String::new();
  let mut json_rows: Vec<String> = Vec::new();
  let mut breakdowns = String::new();

  let _ = writeln!(md, "# HPACK Wire Octet Count: `h2-proto` vs `nghttp2`\n");
  let _ = writeln!(
    md,
    "Table size 4,096 (or per-case `header_table_size` in table-resize conformance stories), `HuffmanMode::Auto`, `libnghttp2-sys` 0.1.13 (`nghttp2` 1.68.1). Threshold: writing `> +2.00%` more octets than `nghttp2` is marked **NOT WON (>+2%)**.\n"
  );

  // ---- Part 1: Suite 6 benchmark workloads (6a, 6b, 6c, 6d) ----
  let req = request_oracle();
  let resp = response_oracle();
  let changing = changing_request_oracles();

  let req_one = vec![oracle_to_case(&req.fields)];
  let resp_one = vec![oracle_to_case(&resp.fields)];
  let req_ten: Vec<StoryCase> = (0..10).map(|_| oracle_to_case(&req.fields)).collect();
  let changing_cases: Vec<StoryCase> = changing.iter().map(|o| oracle_to_case(&o.fields)).collect();

  let bench_rows: Vec<(&str, &[StoryCase], bool, bool)> = vec![
    // Pure Auto (Connection default) vs nghttp2 (default bench-h2 flags, cookie indexed)
    (
      "6a/6d_first_req (pure Auto vs nghttp2)",
      &req_one,
      false,
      false,
    ),
    (
      "6a/6d_first_req (bench-h2 Auto cookie=NeverIndex vs nghttp2)",
      &req_one,
      true,
      false,
    ),
    (
      "6a/6d_first_req (Auto cookie=NeverIndex vs nghttp2 cookie=NO_INDEX)",
      &req_one,
      true,
      true,
    ),
    (
      "6a/6d_first_resp (Auto vs nghttp2)",
      &resp_one,
      false,
      false,
    ),
    (
      "6b/6d_repeat_req_10blocks (pure Auto vs nghttp2)",
      &req_ten,
      false,
      false,
    ),
    (
      "6b/6d_repeat_req_10blocks (bench-h2 Auto cookie=NeverIndex vs nghttp2)",
      &req_ten,
      true,
      false,
    ),
    (
      "6b/6d_repeat_req_10blocks (Auto cookie=NeverIndex vs nghttp2 cookie=NO_INDEX)",
      &req_ten,
      true,
      true,
    ),
    (
      "6c/6d_changing_256 (pure Auto vs nghttp2)",
      &changing_cases,
      false,
      false,
    ),
    (
      "6c/6d_changing_256 (bench-h2 Auto cookie=NeverIndex vs nghttp2)",
      &changing_cases,
      true,
      false,
    ),
    (
      "6c/6d_changing_256 (Auto cookie=NeverIndex vs nghttp2 cookie=NO_INDEX)",
      &changing_cases,
      true,
      true,
    ),
  ];

  let _ = writeln!(md, "## 1. Suite 6 Benchmark Rows (6a, 6b, 6c, 6d)\n");
  let _ = writeln!(
    md,
    "| Row | blocks | ours (`Auto`), B | ours (`Index`), B | nghttp2 1.68.1, B | Auto vs nghttp2 | Index vs nghttp2 | Verdict (Auto) |"
  );
  let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---|");

  for (label, cases, cookie_ni_ours, cookie_ni_ng) in bench_rows {
    let out = measure_sequence(cases, cookie_ni_ours, cookie_ni_ng);
    let d_auto = pct_delta(out.ours_auto_bytes, out.ng_live_bytes);
    let d_idx = pct_delta(out.ours_index_bytes, out.ng_live_bytes);
    let v = verdict(out.ours_auto_bytes, out.ng_live_bytes);
    let _ = writeln!(
      md,
      "| `{label}` | {} | {} | {} | {} | {:+.2}% | {:+.2}% | {} |",
      out.blocks, out.ours_auto_bytes, out.ours_index_bytes, out.ng_live_bytes, d_auto, d_idx, v,
    );
    json_rows.push(format!(
      "{{\"group\":\"bench\",\"label\":{},\"blocks\":{},\"ours_auto\":{},\"ours_index\":{},\"ng_live\":{},\"delta_pct\":{:.4},\"verdict\":{}}}",
      json_escape(label),
      out.blocks,
      out.ours_auto_bytes,
      out.ours_index_bytes,
      out.ng_live_bytes,
      d_auto,
      json_escape(v),
    ));
    if label.contains("repeat_req_10blocks") {
      let last_label = label.replace("10blocks", "10th_block_only");
      let d_last = pct_delta(out.last_ours_auto, out.last_ng_live);
      let d_last_idx = pct_delta(out.last_ours_index, out.last_ng_live);
      let v_last = verdict(out.last_ours_auto, out.last_ng_live);
      let _ = writeln!(
        md,
        "| `{last_label}` | 1 | {} | {} | {} | {:+.2}% | {:+.2}% | {} |",
        out.last_ours_auto, out.last_ours_index, out.last_ng_live, d_last, d_last_idx, v_last,
      );
    }
    if out.ours_auto_bytes > out.ng_live_bytes {
      format_field_breakdown(label, &out, &mut breakdowns);
    }
  }
  let _ = writeln!(md);

  // ---- Part 2: Conformance recorded stories ----
  let vendored_root =
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../h2-proto/tests/fixtures/hpack-test-case");
  let corpus_root = corpus_dir.unwrap_or(vendored_root);

  let suites = ["nghttp2", "nghttp2-change-table-size", "nghttp2-16384-4096"];
  let _ = writeln!(
    md,
    "## 2. Conformance Recorded Stories (`{}`)\n",
    corpus_root.display()
  );

  for suite in suites {
    let dir = corpus_root.join(suite);
    if !dir.is_dir() {
      continue;
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
      .expect("read suite dir")
      .filter_map(|e| e.ok().map(|e| e.path()))
      .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
      .collect();
    files.sort();

    let _ = writeln!(md, "### Suite: `{suite}` ({} stories)\n", files.len());
    let _ = writeln!(
      md,
      "| Story | cases | ours (`Auto`), B | ours (`Index`), B | nghttp2 1.68.1, B | recorded nghttp2, B | Auto vs live | Auto vs recorded | Verdict (vs live) |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|---|");

    let mut tot_cases = 0usize;
    let mut tot_auto = 0usize;
    let mut tot_index = 0usize;
    let mut tot_ng_live = 0usize;
    let mut tot_ng_rec = 0usize;
    let mut tot_per_field: BTreeMap<String, FieldStat> = BTreeMap::new();
    let mut over_2pct_stories = 0usize;

    for path in &files {
      let story_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("story");
      let cases = parse_story(path);
      let out = measure_sequence(&cases, false, false);
      let rec = out.ng_recorded_bytes.unwrap_or(0);
      let d_live = pct_delta(out.ours_auto_bytes, out.ng_live_bytes);
      let d_rec = pct_delta(out.ours_auto_bytes, rec);
      let v_live = verdict(out.ours_auto_bytes, out.ng_live_bytes);
      if out.ours_auto_bytes * 100 > out.ng_live_bytes * 102 {
        over_2pct_stories += 1;
        format_field_breakdown(&format!("{suite}/{story_name}"), &out, &mut breakdowns);
      }

      tot_cases += out.blocks;
      tot_auto += out.ours_auto_bytes;
      tot_index += out.ours_index_bytes;
      tot_ng_live += out.ng_live_bytes;
      tot_ng_rec += rec;
      for (k, v) in &out.per_field {
        let agg = tot_per_field.entry(k.clone()).or_default();
        agg.count += v.count;
        agg.ours_bytes += v.ours_bytes;
        agg.ng_bytes += v.ng_bytes;
        agg.ours_indexed += v.ours_indexed;
        agg.ours_inc += v.ours_inc;
        agg.ours_plain += v.ours_plain;
        agg.ours_never += v.ours_never;
        agg.ng_indexed += v.ng_indexed;
        agg.ng_inc += v.ng_inc;
        agg.ng_plain += v.ng_plain;
        agg.ng_never += v.ng_never;
      }

      let _ = writeln!(
        md,
        "| `{story_name}` | {} | {} | {} | {} | {} | {:+.2}% | {:+.2}% | {} |",
        out.blocks,
        out.ours_auto_bytes,
        out.ours_index_bytes,
        out.ng_live_bytes,
        rec,
        d_live,
        d_rec,
        v_live,
      );
      json_rows.push(format!(
        "{{\"group\":{},\"label\":{},\"blocks\":{},\"ours_auto\":{},\"ours_index\":{},\"ng_live\":{},\"ng_recorded\":{},\"delta_live_pct\":{:.4},\"delta_recorded_pct\":{:.4},\"verdict\":{}}}",
        json_escape(suite),
        json_escape(story_name),
        out.blocks,
        out.ours_auto_bytes,
        out.ours_index_bytes,
        out.ng_live_bytes,
        rec,
        d_live,
        d_rec,
        json_escape(v_live),
      ));
    }

    let d_tot_live = pct_delta(tot_auto, tot_ng_live);
    let d_tot_rec = pct_delta(tot_auto, tot_ng_rec);
    let v_tot = verdict(tot_auto, tot_ng_live);
    let _ = writeln!(
      md,
      "| **TOTAL (`{suite}`)** | **{tot_cases}** | **{tot_auto}** | **{tot_index}** | **{tot_ng_live}** | **{tot_ng_rec}** | **{d_tot_live:+.2}%** | **{d_tot_rec:+.2}%** | **{v_tot}** ({over_2pct_stories}/{} stories >+2%) |\n",
      files.len(),
    );

    let agg_outcome = SequenceOutcome {
      blocks: tot_cases,
      ours_auto_bytes: tot_auto,
      ours_index_bytes: tot_index,
      ng_live_bytes: tot_ng_live,
      ng_recorded_bytes: Some(tot_ng_rec),
      ours_size_updates: 0,
      ng_size_updates: 0,
      per_field: tot_per_field,
      last_ours_auto: 0,
      last_ours_index: 0,
      last_ng_live: 0,
    };
    format_field_breakdown(&format!("AGGREGATE {suite}"), &agg_outcome, &mut breakdowns);
  }

  let _ = writeln!(
    md,
    "## 3. Per-Field Attribution for Rows / Stories Where `h2-proto (Auto)` Wrote More Octets\n"
  );
  md.push_str(&breakdowns);

  print!("{md}");

  if let Some(p) = out_md {
    if let Some(parent) = p.parent() {
      let _ = fs::create_dir_all(parent);
    }
    fs::write(&p, &md).expect("write out_md");
  }
  if let Some(p) = out_json {
    if let Some(parent) = p.parent() {
      let _ = fs::create_dir_all(parent);
    }
    let json = format!("[\n{}\n]\n", json_rows.join(",\n"));
    fs::write(&p, json).expect("write out_json");
  }
}
