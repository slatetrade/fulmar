//! RFC 8941 Structured Field Dictionary conformance suite driven by the
//! official IETF HTTPWG `httpwg/structured-field-tests` JSON test vectors
//! (`dictionary.json`, `param-dict.json`, `examples.json`, `key-generated.json`)
//! covering both [`http_semantics::priority::Priority`] and
//! [`http_semantics::priority::PriorityOverride`].
#![forbid(unsafe_code)]

use std::{fs, path::PathBuf};

use http_semantics::priority::{Priority, PriorityOverride};

#[derive(Debug)]
enum JsonVal {
  Null,
  Bool(bool),
  Int(i64),
  Float,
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

  fn expect(&mut self, b: u8) {
    self.skip_ws();
    assert_eq!(self.bytes().get(self.pos).copied(), Some(b));
    self.pos += 1;
  }

  fn parse_value(&mut self) -> JsonVal {
    match self.peek().expect("EOF") {
      b'{' => {
        self.expect(b'{');
        let mut out = Vec::new();
        if self.peek() == Some(b'}') {
          self.pos += 1;
          return JsonVal::Obj(out);
        }
        loop {
          let k = self.parse_string();
          self.expect(b':');
          let v = self.parse_value();
          out.push((k, v));
          match self.peek() {
            Some(b',') => self.pos += 1,
            Some(b'}') => {
              self.pos += 1;
              break;
            }
            other => panic!("unexpected object delim {other:?}"),
          }
        }
        JsonVal::Obj(out)
      }
      b'[' => {
        self.expect(b'[');
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
          self.pos += 1;
          return JsonVal::Arr(out);
        }
        loop {
          out.push(self.parse_value());
          match self.peek() {
            Some(b',') => self.pos += 1,
            Some(b']') => {
              self.pos += 1;
              break;
            }
            other => panic!("unexpected array delim {other:?}"),
          }
        }
        JsonVal::Arr(out)
      }
      b'"' => JsonVal::Str(self.parse_string()),
      b't' => {
        assert_eq!(&self.bytes()[self.pos..self.pos + 4], b"true");
        self.pos += 4;
        JsonVal::Bool(true)
      }
      b'f' => {
        assert_eq!(&self.bytes()[self.pos..self.pos + 5], b"false");
        self.pos += 5;
        JsonVal::Bool(false)
      }
      b'n' => {
        assert_eq!(&self.bytes()[self.pos..self.pos + 4], b"null");
        self.pos += 4;
        JsonVal::Null
      }
      b'0'..=b'9' | b'-' => {
        self.skip_ws();
        let start = self.pos;
        let bytes = self.bytes();
        let mut is_float = false;
        while let Some(&b) = bytes.get(self.pos) {
          if b.is_ascii_digit() || matches!(b, b'-' | b'+') {
            self.pos += 1;
          } else if matches!(b, b'.' | b'e' | b'E') {
            is_float = true;
            self.pos += 1;
          } else {
            break;
          }
        }
        if is_float {
          JsonVal::Float
        } else {
          JsonVal::Int(self.src[start..self.pos].parse::<i64>().unwrap())
        }
      }
      other => panic!("unexpected byte 0x{other:02x}"),
    }
  }

  fn parse_hex4(&mut self) -> u16 {
    let s = &self.src[self.pos..self.pos + 4];
    self.pos += 4;
    u16::from_str_radix(s, 16).unwrap()
  }

  fn parse_string(&mut self) -> String {
    self.expect(b'"');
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
              out.push(char::from_u32(cp).unwrap());
            } else {
              out.push(char::from_u32(u32::from(code)).unwrap());
            }
          }
          other => panic!("invalid escape 0x{other:02x}"),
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
    panic!("unterminated string");
  }
}

/// Derives the exact RFC 9218 §4 / §8 [`PriorityOverride`] from an RFC 8941
/// `httpwg/structured-field-tests` `"expected"` dictionary array (`[[key, [val, params]], ...]`).
fn derive_expected_override(expected: &[JsonVal]) -> PriorityOverride {
  let mut urgency: Option<u8> = None;
  let mut incremental: Option<bool> = None;

  for member in expected {
    let JsonVal::Arr(pair) = member else {
      panic!("dictionary expected member must be 2-element array");
    };
    let [JsonVal::Str(key), JsonVal::Arr(item_and_params)] = pair.as_slice() else {
      panic!("dictionary expected member shape mismatch");
    };
    let Some(bare_item) = item_and_params.first() else {
      panic!("dictionary member value must have [bare_item, params]");
    };
    match key.as_str() {
      "u" => {
        urgency = match bare_item {
          JsonVal::Int(n) if (0..=7).contains(n) => Some(*n as u8),
          _ => None,
        };
      }
      "i" => {
        incremental = match bare_item {
          JsonVal::Bool(b) => Some(*b),
          _ => None,
        };
      }
      _ => {}
    }
  }
  PriorityOverride::new(urgency, incremental).expect("derived urgency is in 0..=7")
}

fn run_sfv_file(file_name: &str) -> usize {
  let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("tests/fixtures/structured-field-tests")
    .join(file_name);
  let text = fs::read_to_string(&path).unwrap();
  let JsonVal::Arr(cases) = JsonParser::new(&text).parse_value() else {
    panic!("top-level JSON must be array");
  };

  let mut checked = 0usize;
  for case in cases {
    let JsonVal::Obj(fields) = case else {
      continue;
    };
    let mut name = String::new();
    let mut header_type = String::new();
    let mut raw: Vec<String> = Vec::new();
    let mut must_fail = false;
    let mut can_fail = false;
    let mut expected: Option<Vec<JsonVal>> = None;

    for (k, v) in fields {
      match (k.as_str(), v) {
        ("name", JsonVal::Str(s)) => name = s,
        ("header_type", JsonVal::Str(s)) => header_type = s,
        ("raw", JsonVal::Arr(arr)) => {
          for item in arr {
            if let JsonVal::Str(s) = item {
              raw.push(s);
            }
          }
        }
        ("must_fail", JsonVal::Bool(b)) => must_fail = b,
        ("can_fail", JsonVal::Bool(b)) => can_fail = b,
        ("expected", JsonVal::Arr(arr)) => expected = Some(arr),
        (
          _,
          JsonVal::Null
          | JsonVal::Bool(_)
          | JsonVal::Int(_)
          | JsonVal::Float
          | JsonVal::Str(_)
          | JsonVal::Arr(_)
          | JsonVal::Obj(_),
        ) => {}
      }
    }

    if header_type != "dictionary" {
      continue;
    }
    let combined = raw.join(", ");
    let prio_res = Priority::parse(combined.as_bytes());
    let over_res = PriorityOverride::parse(combined.as_bytes());
    assert_eq!(
      prio_res.is_ok(),
      over_res.is_ok(),
      "[{file_name} :: {name}] Priority vs PriorityOverride disagree"
    );
    if must_fail {
      assert!(
        prio_res.is_err(),
        "[{file_name} :: {name}] RFC 8941 must_fail dictionary unexpectedly accepted: {combined:?}"
      );
    } else if let Some(exp_arr) = expected {
      let want_over = derive_expected_override(&exp_arr);
      if !can_fail {
        assert_eq!(
          over_res,
          Ok(want_over),
          "[{file_name} :: {name}] decoded PriorityOverride mismatch for {combined:?}"
        );
        assert_eq!(
          prio_res,
          Ok(want_over.resolve()),
          "[{file_name} :: {name}] decoded Priority mismatch for {combined:?}"
        );
      } else if let (Ok(got_over), Ok(got_prio)) = (over_res, prio_res) {
        assert_eq!(
          got_over, want_over,
          "[{file_name} :: {name}] can_fail accepted PriorityOverride mismatch for {combined:?}"
        );
        assert_eq!(
          got_prio,
          want_over.resolve(),
          "[{file_name} :: {name}] can_fail accepted Priority mismatch for {combined:?}"
        );
      }
    } else if !can_fail {
      assert!(
        prio_res.is_ok(),
        "[{file_name} :: {name}] RFC 8941 valid dictionary unexpectedly rejected ({prio_res:?}): {combined:?}"
      );
    }
    checked += 1;
  }
  checked
}

#[test]
fn ietf_structured_field_priority_dictionary_conformance() {
  let mut total = 0usize;
  for file in ["dictionary.json", "param-dict.json", "examples.json"] {
    total += run_sfv_file(file);
  }
  assert_eq!(total, 47);
}

#[test]
#[cfg_attr(
  miri,
  ignore = "384 generated key cases run natively; core dictionary/param-dict/examples run under miri"
)]
fn ietf_structured_field_priority_generated_key_conformance() {
  let total = run_sfv_file("key-generated.json");
  assert_eq!(total, 384);
}
