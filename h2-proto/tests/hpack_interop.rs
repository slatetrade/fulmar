//! Cross-implementation RFC 7541 HPACK conformance suite driven by the official
//! `http2jp/hpack-test-case` corpus.
//!
//! - Default tests run the curated vendored stories across 7 independent HPACK
//!   encoders (`nghttp2`, `nghttp2-16384-4096`, `nghttp2-change-table-size`,
//!   `go-hpack`, `haskell-http2-linear-huffman`, `python-hpack`,
//!   `swift-nio-hpack-huffman`) plus encoder round-trips over `raw-data` across
//!   Huffman modes and dynamic table size changes.
//! - The `#[ignore]` full-corpus test runs every encoder and story when
//!   `HPACK_TEST_CASE_DIR` points at a checkout of `http2jp/hpack-test-case`
//!   (executed in `.github/workflows/h2spec.yml`).

use std::{
  env, fs,
  path::{Path, PathBuf},
};

use h2_proto::{
  DEFAULT_HEADER_TABLE_SIZE, DecodeStatus, HuffmanMode, IndexingPolicy,
  hpack::{Decoder, Encoder},
};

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

fn decode_hex(hex: &str) -> Vec<u8> {
  assert_eq!(hex.len() % 2, 0, "odd hex length");
  let bytes = hex.as_bytes();
  let mut out = Vec::with_capacity(bytes.len() / 2);
  for pair in bytes.as_chunks::<2>().0 {
    let hi = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
    let lo = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
    out.push((hi << 4) | lo);
  }
  out
}

struct StoryCase {
  seqno: u64,
  header_table_size: Option<u32>,
  wire: Option<Vec<u8>>,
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
    let mut seqno = 0u64;
    let mut header_table_size = None;
    let mut wire = None;
    let mut headers = Vec::new();
    for (k, v) in fields {
      match (k.as_str(), v) {
        ("seqno", JsonVal::Num(n)) => seqno = n,
        ("header_table_size", JsonVal::Num(n)) => header_table_size = Some(n as u32),
        ("wire", JsonVal::Str(s)) => wire = Some(decode_hex(&s)),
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
        (
          _,
          JsonVal::Null
          | JsonVal::Bool
          | JsonVal::Num(_)
          | JsonVal::Str(_)
          | JsonVal::Arr(_)
          | JsonVal::Obj(_),
        ) => {}
      }
    }
    out.push(StoryCase {
      seqno,
      header_table_size,
      wire,
      headers,
    });
  }
  out
}

fn verify_decoder_story(path: &Path) -> usize {
  let cases = parse_story(path);
  let mut decoder = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
  decoder.set_max_header_list_size(None);

  for case in &cases {
    if let Some(sz) = case.header_table_size {
      decoder.set_protocol_max_size(sz).unwrap_or_else(|e| {
        panic!(
          "{} seqno={} set_protocol_max_size({sz}): {e:?}",
          path.display(),
          case.seqno
        )
      });
    }
    let wire = case
      .wire
      .as_deref()
      .unwrap_or_else(|| panic!("{} seqno={} missing wire", path.display(), case.seqno));
    let mut decoded = Vec::with_capacity(case.headers.len());
    let status = decoder
      .decode(wire, |field| {
        decoded.push((field.name().to_vec(), field.value().to_vec()));
      })
      .unwrap_or_else(|e| {
        panic!(
          "{} seqno={} decode failed: {e:?}",
          path.display(),
          case.seqno
        )
      });
    assert_eq!(
      status,
      DecodeStatus::Complete,
      "unexpected decode status in {} seqno={}",
      path.display(),
      case.seqno
    );
    assert_eq!(
      decoded,
      case.headers,
      "header mismatch in {} seqno={}",
      path.display(),
      case.seqno
    );
  }
  cases.len()
}

fn verify_roundtrip_story(path: &Path, table_sizes: &[u32], modes: &[HuffmanMode]) -> usize {
  let cases = parse_story(path);
  for &table_size in table_sizes {
    for &mode in modes {
      let mut encoder = Encoder::new(table_size);
      encoder.set_huffman_mode(mode);
      let mut decoder = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
      decoder.set_max_header_list_size(None);

      if table_size != DEFAULT_HEADER_TABLE_SIZE {
        encoder.set_peer_max_table_size(table_size).unwrap();
        encoder.set_max_table_size(table_size).unwrap();
        decoder.set_protocol_max_size(table_size).unwrap();
      }

      let mut wire = Vec::new();
      for (idx, case) in cases.iter().enumerate() {
        // Exercise mid-story shrink + growth on story cases when table_size >= 512.
        if table_size >= 512 && idx == 2 {
          let shrunk = table_size / 4;
          encoder.set_peer_max_table_size(shrunk).unwrap();
          encoder.set_max_table_size(shrunk).unwrap();
          decoder.set_protocol_max_size(shrunk).unwrap();
        } else if table_size >= 512 && idx == 4 {
          encoder.set_peer_max_table_size(table_size).unwrap();
          encoder.set_max_table_size(table_size).unwrap();
          decoder.set_protocol_max_size(table_size).unwrap();
        }

        wire.clear();
        let fields = case.headers.iter().enumerate().map(|(i, (n, v))| {
          let policy = if i % 7 == 0 {
            IndexingPolicy::NeverIndex
          } else if i % 5 == 0 {
            IndexingPolicy::WithoutIndexing
          } else if i % 2 == 0 {
            IndexingPolicy::Auto
          } else {
            IndexingPolicy::Index
          };
          (n.as_slice(), v.as_slice(), policy)
        });
        encoder.encode_block(fields, &mut wire).unwrap_or_else(|e| {
          panic!(
            "{} seqno={} encode failed: {e:?}",
            path.display(),
            case.seqno
          )
        });

        let mut decoded = Vec::with_capacity(case.headers.len());
        let status = decoder
          .decode(&wire, |field| {
            let field_idx = decoded.len();
            assert_eq!(
              field.never_index(),
              field_idx % 7 == 0,
              "never_index flag mismatch in {} seqno={} field {field_idx}",
              path.display(),
              case.seqno
            );
            decoded.push((field.name().to_vec(), field.value().to_vec()));
          })
          .unwrap_or_else(|e| {
            panic!(
              "{} seqno={} roundtrip decode failed: {e:?}",
              path.display(),
              case.seqno
            )
          });
        assert_eq!(
          status,
          DecodeStatus::Complete,
          "unexpected roundtrip decode status in {} seqno={} (table={table_size}, mode={mode:?})",
          path.display(),
          case.seqno
        );
        assert_eq!(
          decoded,
          case.headers,
          "roundtrip mismatch in {} seqno={} (table={table_size}, mode={mode:?})",
          path.display(),
          case.seqno
        );
      }
    }
  }
  cases.len()
}

fn fixtures_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hpack-test-case")
}

#[test]
fn curated_multi_encoder_hpack_interop() {
  let root = fixtures_root();
  let encoders = [
    "nghttp2",
    "nghttp2-16384-4096",
    "nghttp2-change-table-size",
    "go-hpack",
    "haskell-http2-linear-huffman",
    "python-hpack",
    "swift-nio-hpack-huffman",
  ];
  let stories: &[&str] = if cfg!(miri) {
    &["story_00.json"]
  } else {
    &["story_00.json", "story_01.json", "story_02.json"]
  };

  let mut total_cases = 0usize;
  for enc in encoders {
    for story in stories {
      let path = root.join(enc).join(story);
      total_cases += verify_decoder_story(&path);
    }
  }
  let expected_cases = if cfg!(miri) { 21 } else { 105 };
  assert_eq!(
    total_cases, expected_cases,
    "curated HPACK interop case count mismatch"
  );
}

#[test]
fn encoder_roundtrips_raw_data_stories_across_huffman_and_table_sizes() {
  let root = fixtures_root().join("raw-data");
  let (stories, sizes, modes): (&[&str], &[u32], &[HuffmanMode]) = if cfg!(miri) {
    (&["story_00.json"], &[0, 512], &[HuffmanMode::Auto])
  } else {
    (
      &["story_00.json", "story_01.json", "story_02.json"],
      &[0, 256, 4096, 16384],
      &[HuffmanMode::Never, HuffmanMode::Always, HuffmanMode::Auto],
    )
  };

  let mut total = 0usize;
  for story in stories {
    total += verify_roundtrip_story(&root.join(story), sizes, modes);
  }
  let expected = if cfg!(miri) { 3 } else { 15 };
  assert_eq!(
    total, expected,
    "curated raw-data story case count mismatch"
  );
}

#[test]
#[ignore = "full 68 MiB http2jp/hpack-test-case corpus; run with HPACK_TEST_CASE_DIR=<path>"]
fn full_hpack_test_case_corpus() {
  let dir = PathBuf::from(
    env::var("HPACK_TEST_CASE_DIR")
      .expect("set HPACK_TEST_CASE_DIR to a checkout of http2jp/hpack-test-case"),
  );
  let mut encoder_dirs: Vec<PathBuf> = fs::read_dir(&dir)
    .expect("read HPACK_TEST_CASE_DIR")
    .filter_map(|e| e.ok().map(|e| e.path()))
    .filter(|p| p.is_dir())
    .filter(|p| {
      let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
      !name.starts_with('.') && name != "util"
    })
    .collect();
  encoder_dirs.sort();

  let mut decoded_stories = 0usize;
  let mut decoded_cases = 0usize;
  let mut roundtrip_stories = 0usize;

  for enc_dir in encoder_dirs {
    let dir_name = enc_dir.file_name().unwrap().to_str().unwrap();
    let mut story_files: Vec<PathBuf> = fs::read_dir(&enc_dir)
      .unwrap()
      .filter_map(|e| e.ok().map(|e| e.path()))
      .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
      .collect();
    story_files.sort();

    if dir_name == "raw-data" {
      for sf in story_files {
        verify_roundtrip_story(
          &sf,
          &[0, 512, 4096],
          &[HuffmanMode::Auto, HuffmanMode::Never],
        );
        roundtrip_stories += 1;
      }
    } else {
      for sf in story_files {
        decoded_cases += verify_decoder_story(&sf);
        decoded_stories += 1;
      }
    }
  }

  println!(
    "HPACK full corpus verified: {decoded_stories} decoder stories ({decoded_cases} cases) across all encoders + {roundtrip_stories} raw-data roundtrip stories"
  );
  assert!(
    decoded_stories >= 400,
    "expected >=400 decoder stories, saw {decoded_stories}"
  );
  assert!(
    roundtrip_stories >= 20,
    "expected >=20 raw-data stories, saw {roundtrip_stories}"
  );
}
