//! Whatever the prototype accepts, main's strict parser accepts too, with the same end, the same
//! start line and the same spans. That holds for every variant on every tier of this CPU, and all
//! that have the same `P` agree.
//!
//! The other half: a plain head must be accepted. Without it, a parser that refuses everything
//! would pass. `reason_to_refuse` says what is not plain.
//!
//! Main is `h1-proto` at the revision that `Cargo.toml` pins, driven through its `Connection`. The
//! generators follow `inputs.py`, `check_exhaustive.py`, `check_limits.py`, `check_startline.py` and
//! `check_alignment.py` of the model. The model knows neither `Host` nor the framing fields, so the
//! generators for these are new.
//!
//!     cargo test --release --test oracle -- --nocapture

use std::{collections::BTreeMap, fmt::Write as _};

use bench_common::{
  fixtures::{
    CLASSIC_HTTPARSE, GET_BROWSER_SRC, MINIMAL_API_GET, REQUEST_FIELDS_SRC, RESPONSE_SRC,
    normalize_crlf_head,
  },
  varied::{self, FALLBACK_1A},
};
use bench_h1_index::{
  RequestHead, ResponseHead, Span, Storage, parse_request_at, parse_response_at,
  variant::{Variant, Visit, visit_all},
};
use h1_main::{
  BodyPlan, Client, Connection, General, HeadView, Item, RequestLine, Server, StartLine,
  StatusLine, Target, Version,
};
use memspan::{Tier, TierKind};

const MAX_HEAD_BYTES: usize = 16_384;

/// The tiers that this CPU has and the prototype has code for, the best one first.
fn tiers() -> Vec<Tier> {
  let best = Tier::current();
  [
    TierKind::Avx512,
    TierKind::Avx2,
    TierKind::Neon,
    TierKind::Scalar,
  ]
  .into_iter()
  .map(|kind| (kind, best.at_most(kind)))
  .filter(|(kind, tier)| tier.kind() == *kind)
  .map(|(_, tier)| tier)
  .collect()
}

/// One variant of the prototype on one tier.
struct Parser {
  variant: &'static str,
  tier: Tier,
  request: fn(Tier, &[u8], &mut Storage) -> Option<RequestHead>,
  response: fn(Tier, &[u8], &mut Storage) -> Option<ResponseHead>,
  inside: Inside,
}

/// Which bytes the variant's `P` has beside 0x20 to 0x7E.
#[derive(Clone, Copy)]
struct Inside {
  obs_text: bool,
  tab: bool,
}

impl Inside {
  fn has(self, b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || self.obs_text && b > 0x7F || self.tab && b == b'\t'
  }

  /// 0, 1 or 2.
  fn number(self) -> usize {
    usize::from(self.obs_text) + usize::from(self.tab)
  }
}

struct Collect {
  tier: Tier,
  parsers: Vec<Parser>,
}

impl Visit for Collect {
  fn visit<V: Variant>(&mut self) {
    self.parsers.push(Parser {
      variant: V::NAME,
      tier: self.tier,
      request: parse_request_at::<V>,
      response: parse_response_at::<V>,
      inside: Inside {
        obs_text: V::OBS_TEXT,
        tab: V::TAB,
      },
    });
  }
}

/// Every variant on every tier. The base on the best tier is the first.
fn parsers() -> Vec<Parser> {
  let mut collect = Collect {
    tier: Tier::current(),
    parsers: Vec::new(),
  };
  for tier in tiers() {
    collect.tier = tier;
    visit_all(tier.kind(), &mut collect);
  }
  collect.parsers
}

#[test]
fn the_best_tier_of_this_cpu_is_tested() {
  let kinds: Vec<_> = tiers().iter().map(|tier| tier.kind()).collect();
  let best = Tier::current().kind();
  println!("tiers that ran: {kinds:?}; the best of this CPU: {best:?}");
  for parser in parsers() {
    println!("  {:?}: {}", parser.tier.kind(), parser.variant);
  }
  assert!(kinds.contains(&best), "no code for {best:?} was tested");
}

/// Runs main and every variant on every input and keeps count.
struct Check {
  name: &'static str,
  parsers: Vec<Parser>,
  storage: Storage,
  inputs: u64,
  /// How many of them main accepts.
  valid: u64,
  /// How many of them the base accepts.
  accepted: u64,
  /// A variant accepts, and main refuses or reads the head in another way. Counted for each parser.
  different: u64,
  /// A variant refuses a plain head. Counted for each parser.
  needless: u64,
  /// Two parsers with the same `P` do not give the same answer.
  apart: u64,
  /// Why the base refused heads that main accepts.
  reasons: BTreeMap<&'static str, u64>,
}

impl Check {
  fn new(name: &'static str) -> Self {
    Self {
      name,
      parsers: parsers(),
      storage: Storage::new(),
      inputs: 0,
      valid: 0,
      accepted: 0,
      different: 0,
      needless: 0,
      apart: 0,
      reasons: BTreeMap::new(),
    }
  }

  fn request(&mut self, input: &[u8]) {
    let mut connection = Connection::<Server, General>::new();
    let mut items = connection.handle(input);
    let exact = match items.next() {
      Ok(Some(Item::Head {
        view,
        line: StartLine::Request(line),
        ..
      })) => Some((view, line)),
      _ => None,
    };
    let end = items.consumed();

    let mut first = [None; 3];
    for i in 0..self.parsers.len() {
      let Parser {
        tier,
        request,
        inside,
        ..
      } = self.parsers[i];
      let fast = request(tier, input, &mut self.storage);
      let agree = *first[inside.number()].get_or_insert(fast) == fast;
      let same = match (&fast, &exact) {
        (Some(head), Some((view, line))) => {
          head.end == end
            && is_same_request_line(input, line, head)
            && are_same_fields(input, view, self.storage.spans(head.fields))
        }
        (Some(_), None) => false,
        (None, _) => true,
      };
      let reason = match (&fast, &exact) {
        (None, Some((view, line))) => {
          let usual = has_usual_version(&input[..end]) && is_path(&line.target);
          reason_to_refuse(input, end, usual, inside, view)
        }
        _ => Some(""),
      };
      self.judge(input, i, agree, same, reason, fast.is_some());
    }
    self.count(exact.is_some(), first[0].flatten().is_some());
  }

  fn response(&mut self, input: &[u8]) {
    let mut connection = Connection::<Client, General>::new();
    let mut scratch = [0; 256];
    open_request(&mut connection, &mut scratch);
    let mut items = connection.handle(input);
    let exact = match items.next() {
      Ok(Some(Item::Head {
        view,
        line: StartLine::Status(line),
        ..
      })) => Some((view, line)),
      _ => None,
    };
    let end = items.consumed();

    let mut first = [None; 3];
    for i in 0..self.parsers.len() {
      let Parser {
        tier,
        response,
        inside,
        ..
      } = self.parsers[i];
      let fast = response(tier, input, &mut self.storage);
      let agree = *first[inside.number()].get_or_insert(fast) == fast;
      let same = match (&fast, &exact) {
        (Some(head), Some((view, line))) => {
          head.end == end
            && is_same_status_line(input, line, head)
            && are_same_fields(input, view, self.storage.spans(head.fields))
        }
        (Some(_), None) => false,
        (None, _) => true,
      };
      let reason = match (&fast, &exact) {
        (None, Some((view, _))) => {
          let usual = input.starts_with(b"HTTP/1.1") || input.starts_with(b"HTTP/1.0");
          reason_to_refuse(input, end, usual, inside, view)
        }
        _ => Some(""),
      };
      self.judge(input, i, agree, same, reason, fast.is_some());
    }
    self.count(exact.is_some(), first[0].flatten().is_some());
  }

  fn count(&mut self, valid: bool, accepted: bool) {
    self.inputs += 1;
    self.valid += u64::from(valid);
    self.accepted += u64::from(accepted);
  }

  fn judge(
    &mut self,
    input: &[u8],
    parser: usize,
    agree: bool,
    same: bool,
    reason: Option<&'static str>,
    accepted: bool,
  ) {
    let what = match reason {
      _ if !same && accepted => {
        self.different += 1;
        "DIFFERENT FROM MAIN"
      }
      _ if !agree => {
        self.apart += 1;
        "TWO PARSERS DO NOT AGREE"
      }
      None => {
        self.needless += 1;
        "NEEDLESS FALLBACK"
      }
      Some("") => return,
      Some(reason) => {
        if parser == 0 {
          *self.reasons.entry(reason).or_default() += 1;
        }
        return;
      }
    };
    if self.different + self.apart + self.needless <= 5 {
      let parser = &self.parsers[parser];
      println!(
        "{what} in {}, {:?}, {}, {} bytes:\n  {}",
        self.name,
        parser.tier.kind(),
        parser.variant,
        input.len(),
        input[..input.len().min(600)].escape_ascii()
      );
    }
  }

  /// Prints the counts and fails the test if anything was wrong.
  fn finish(self) -> Self {
    let mut line = format!(
      "{}: {} inputs, {} valid, {} accepted, {} different, {} needless fallbacks, {} apart",
      self.name, self.inputs, self.valid, self.accepted, self.different, self.needless, self.apart
    );
    for (reason, times) in &self.reasons {
      let _ = write!(
        line,
        "\n    {times} valid heads refused by the base: {reason}"
      );
    }
    println!("{line}");
    assert!(
      self.different == 0 && self.needless == 0 && self.apart == 0,
      "{line}"
    );
    self
  }

  /// For inputs that are all plain heads.
  fn finish_with_all_accepted(self) {
    let done = self.finish();
    assert_eq!(
      done.accepted, done.inputs,
      "{}: not all accepted",
      done.name
    );
  }
}

/// Main's client answers no response without a request.
fn open_request(connection: &mut Connection<Client, General>, scratch: &mut [u8]) {
  let target = Target::Origin {
    path_and_query: "/",
  };
  let host: &[(&str, &[u8])] = &[("Host", b"h")];
  connection
    .open_request("GET", &target, host, BodyPlan::None, scratch)
    .expect("a request that main may send");
}

/// Where a part of the input stands in it, and how long it is.
fn place(input: &[u8], part: &[u8]) -> (usize, usize) {
  let start = (part.as_ptr() as usize).wrapping_sub(input.as_ptr() as usize);
  (start, part.len())
}

fn minor(version: Version) -> u8 {
  match version {
    Version::Http10 => 0,
    Version::Http11 => 1,
  }
}

fn is_path(target: &Target<'_>) -> bool {
  matches!(target, Target::Origin { .. })
}

/// Main reads HTTP/1.2 as HTTP/1.1. The prototype leaves it to the exact path.
fn has_usual_version(block: &[u8]) -> bool {
  let line = block.split(|&b| b == b'\r').next().unwrap_or_default();
  line.ends_with(b"HTTP/1.1") || line.ends_with(b"HTTP/1.0")
}

fn is_same_request_line(input: &[u8], line: &RequestLine<'_>, head: &RequestHead) -> bool {
  let Target::Origin { path_and_query } = line.target else {
    return false;
  };
  place(input, line.method.as_bytes()) == (0, head.method_len)
    && place(input, path_and_query.as_bytes()) == (head.method_len + 1, head.target_len)
    && place(input, head.method(input)) == (0, head.method_len)
    && place(input, head.target(input)) == (head.method_len + 1, head.target_len)
    && minor(line.version) == head.minor
}

fn is_same_status_line(input: &[u8], line: &StatusLine<'_>, head: &ResponseHead) -> bool {
  line.code == head.code
    && minor(line.version) == head.minor
    && place(input, line.reason) == (13, head.reason_len)
    && place(input, head.reason(input)) == (13, head.reason_len)
}

fn are_same_fields(input: &[u8], view: &HeadView<'_>, spans: &[Span]) -> bool {
  let mut spans = spans.iter();
  for (name, value) in view.headers() {
    let Some(span) = spans.next() else {
      return false;
    };
    let (Some(fast_name), Some(fast_value)) = (span.name_in(input), span.value_in(input)) else {
      return false;
    };
    if place(input, name.as_bytes()) != place(input, fast_name)
      || place(input, value) != place(input, fast_value)
    {
      return false;
    }
  }
  spans.next().is_none()
}

/// Why the prototype may refuse a head that main accepts. `None` makes the refusal a needless one.
///
/// `usual` is false for a start line that the prototype leaves to main's codecs: a target other than
/// a path, or a version other than HTTP/1.1 and HTTP/1.0.
fn reason_to_refuse(
  input: &[u8],
  end: usize,
  usual: bool,
  inside: Inside,
  view: &HeadView<'_>,
) -> Option<&'static str> {
  if input.first() == Some(&b'\r') {
    return Some("an empty line in front of the start line");
  }
  // CR and LF stand only at the ends of the lines, because main accepted the head.
  if input[..end]
    .iter()
    .any(|&b| !inside.has(b) && b != b'\r' && b != b'\n')
  {
    return Some("a byte outside P");
  }
  if !usual {
    return Some("an unusual start line");
  }
  let mut lengths = 0;
  for (name, value) in view.headers() {
    let (name_at, name_len) = place(input, name.as_bytes());
    let (value_at, value_len) = place(input, value);
    let between = &input[name_at + name_len + 1..value_at];
    if !(between.is_empty() || between == b" ") || input[value_at + value_len] != b'\r' {
      return Some("whitespace other than one space after the colon");
    }
    if name.eq_ignore_ascii_case("transfer-encoding") {
      return Some("Transfer-Encoding");
    }
    if name.eq_ignore_ascii_case("content-length") {
      lengths += 1;
      if lengths > 1 || value.is_empty() || value_len > 19 || !value.iter().all(u8::is_ascii_digit)
      {
        return Some("Content-Length other than one plain number");
      }
    }
  }
  None
}

/// SplitMix64.
struct Random(u64);

impl Random {
  fn next(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let z = (self.0 ^ self.0 >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ z >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ z >> 31
  }

  fn below(&mut self, limit: usize) -> usize {
    ((self.next() >> 32) * limit as u64 >> 32) as usize
  }

  fn chance(&mut self, percent: usize) -> bool {
    self.below(100) < percent
  }

  fn pick<T: Copy>(&mut self, items: &[T]) -> T {
    items[self.below(items.len())]
  }
}

/// Every string of up to `longest` bytes from `alphabet`, the empty one first.
fn every_string(alphabet: &[u8], longest: usize, mut visit: impl FnMut(&[u8])) {
  let mut digits = [0; 16];
  let mut string = [alphabet[0]; 16];
  for length in 0..=longest {
    digits[..length].fill(0);
    string[..length].fill(alphabet[0]);
    loop {
      visit(&string[..length]);
      let Some(at) = (0..length).rev().find(|&i| digits[i] + 1 < alphabet.len()) else {
        break;
      };
      digits[at] += 1;
      string[at] = alphabet[digits[at]];
      digits[at + 1..length].fill(0);
      string[at + 1..length].fill(alphabet[0]);
    }
  }
}

fn join(parts: &[&[u8]]) -> Vec<u8> {
  parts.concat()
}

/// A request line of HTTP/1.0, which needs no `Host`, of exactly `length` bytes with its CRLF.
fn request_line_of(length: usize) -> Vec<u8> {
  let padding = vec![b'p'; length - b"GET / HTTP/1.0\r\n".len()];
  join(&[b"GET /", &padding, b" HTTP/1.0\r\n"])
}

/// A status line of exactly `length` bytes with its CRLF.
fn status_line_of(length: usize) -> Vec<u8> {
  let padding = vec![b'p'; length - b"HTTP/1.1 200 \r\n".len()];
  join(&[b"HTTP/1.1 200 ", &padding, b"\r\n"])
}

// ---- The benchmark's own heads ----

#[test]
fn the_fixtures_are_accepted() {
  let mut check = Check::new("the five fixtures");
  check.request(&normalize_crlf_head(GET_BROWSER_SRC));
  check.request(&normalize_crlf_head(REQUEST_FIELDS_SRC));
  check.response(&normalize_crlf_head(RESPONSE_SRC));
  check.request(CLASSIC_HTTPARSE);
  check.request(MINIMAL_API_GET);
  check.finish_with_all_accepted();
}

#[test]
fn the_varied_heads_are_accepted() {
  let mut check = Check::new("the varied heads");
  for shape in varied::requests() {
    for head in shape.heads {
      check.request(head);
    }
  }
  for head in varied::responses().heads {
    check.response(head);
  }
  check.finish_with_all_accepted();
}

#[test]
fn the_forced_fallback_is_one() {
  let mut check = Check::new("the head of the fallback row");
  check.request(FALLBACK_1A);
  let check = check.finish();
  assert_eq!((check.valid, check.accepted), (1, 0));
}

// ---- Random heads ----

const NAME_LENGTHS: &[usize] = &[
  1, 2, 3, 4, 7, 10, 14, 17, 31, 32, 33, 62, 63, 64, 65, 66, 127, 128, 129,
];
const VALUE_LENGTHS: &[usize] = &[
  0, 1, 2, 5, 12, 21, 30, 59, 60, 61, 62, 63, 64, 65, 66, 127, 128, 129, 200,
];
const TARGETS: &[&[u8]] = &[
  b"/",
  b"/v1/health",
  b"/a/b?x=1&y=2",
  b"/%41b?c=%2F",
  b"/search?q=sans-io+http",
];
const UNUSUAL_LINES: &[&[u8]] = &[
  b"CONNECT /a HTTP/1.1",
  b"OPTIONS * HTTP/1.1",
  b"GET http://h/p HTTP/1.1",
  b"CONNECT h:443 HTTP/1.1",
  b"GET /a HTTP/1.2",
  b"GET /a b HTTP/1.1",
  b"GET /a#b HTTP/1.1",
  b"GET  /a HTTP/1.1",
  b"GET /a HTTP/2.0",
  b"G(T /a HTTP/1.1",
];
/// The first three are for plain heads.
const STATUS_LINES: &[&[u8]] = &[
  b"HTTP/1.1 200 OK",
  b"HTTP/1.0 404 Not Found",
  b"HTTP/1.1 204 ",
  b"HTTP/1.1 500 Erreur interne \xc3\xa9",
  b"HTTP/1.1 101 Switching Protocols",
  b"HTTP/1.1 100 Continue",
  b"HTTP/1.1 200",
  b"HTTP/1.1 2000 OK",
  b"HTTP/1.2 200 OK",
  b"HTTP/1.1 200 \tOK",
];
/// What follows the head in the buffer.
const SUFFIXES: &[&[u8]] = &[
  b"",
  b"body",
  b"GET / HTTP/1.1\r\n\r\n",
  b"\x00\x00\x00",
  b"\r\n\r\n",
  b"\r",
  b"\r\n",
  b"\n",
  b"\x00",
  b":",
  b"a: b\r\n\r\n",
];
const DAMAGE: &[u8] = b"\r\n\t :\x00\x7f\x80\xffa\"\x0b";
/// The first five are for plain heads.
const HOSTS: &[&[u8]] = &[
  b"h",
  b"www.example.com",
  b"api.example.com:8080",
  b"a-rather-long-name-that-fills-more-than-one-block.of.sixty-four.bytes.example",
  b"",
  b"h:",
  b"[::1]",
  b"[2001:db8::1]:443",
  b"%41b",
  b"a%4",
  b":80",
  b"h:8x",
  b"u@h",
  b"h/p",
  b"h:80:80",
  b"[::1",
  b"h:123456789",
];
const FRAMING: &[&[u8]] = &[
  b"Content-Length: 0\r\n",
  b"content-length: 48213\r\n",
  b"CONTENT-LENGTH:7\r\n",
  b"Content-Length: 9999999999999999999\r\n",
  b"Content-Length: 18446744073709551615\r\n",
  b"Content-Length: 1, 1\r\n",
  b"Content-Length: +1\r\n",
  b"Content-Length: \r\n",
  b"Content-Length: 5\r\nContent-Length: 5\r\n",
  b"Content-Length: 5\r\nContent-Length: 6\r\n",
  b"Transfer-Encoding: chunked\r\n",
  b"transfer-encoding: gzip\r\n",
  b"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
];

fn field_line(random: &mut Random, plain: bool, wide: bool) -> Vec<u8> {
  let mut line = Vec::new();
  for _ in 0..random.pick(NAME_LENGTHS) {
    line.push(random.pick(b"abcXYZ-019_.~!"));
  }
  line.push(b':');
  let (before, after): (&[u8], &[u8]) = if !plain && random.chance(20) {
    (
      random.pick(&[b"  ".as_slice(), b"\t", b" \t", b""]),
      random.pick(&[b"".as_slice(), b" ", b"\t"]),
    )
  } else {
    (random.pick(&[b"".as_slice(), b" ", b" "]), b"")
  };
  line.extend_from_slice(before);
  let start = line.len();
  for _ in 0..random.pick(VALUE_LENGTHS) {
    line.push(0x21 + random.below(0x7F - 0x21) as u8);
  }
  let length = line.len() - start;
  if length > 2 && random.chance(40) {
    line[start + 1 + random.below(length - 2)] = b' ';
  }
  if wide && length > 0 && random.chance(50) {
    line[start + random.below(length)] = random.pick(b"\t\x80\xc3\xa9\xff");
  }
  line.extend_from_slice(after);
  line.extend_from_slice(b"\r\n");
  line
}

/// Up to six random field lines, and the fields that main looks at: in a plain head they are right.
fn field_lines(random: &mut Random, plain: bool, wide: bool, host: Option<bool>) -> Vec<u8> {
  let mut lines: Vec<Vec<u8>> = (0..random.below(7))
    .map(|_| field_line(random, plain, wide))
    .collect();
  let mut insert = |random: &mut Random, line: Vec<u8>| {
    let at = random.below(lines.len() + 1);
    lines.insert(at, line);
  };
  if let Some(needed) = host {
    let times = if plain {
      usize::from(needed || random.chance(50))
    } else {
      random.pick(&[0, 1, 1, 1, 1, 1, 1, 2])
    };
    for _ in 0..times {
      let name = random.pick(&[b"Host".as_slice(), b"host", b"HOST", b"hOsT"]);
      let value = random.pick(if plain { &HOSTS[..5] } else { HOSTS });
      let line = join(&[name, b": ", value, b"\r\n"]);
      insert(random, line);
    }
  }
  if random.chance(25) {
    let line = random.pick(if plain { &FRAMING[..4] } else { FRAMING });
    insert(random, line.to_vec());
  }
  lines.concat()
}

/// `count` heads, each with its end at a chosen place in its 64-byte block and with something behind
/// it, and five damaged copies of each.
fn random_heads(
  seed: u64,
  count: usize,
  response: bool,
  wide: bool,
  visit: &mut impl FnMut(&[u8]),
) {
  let mut random = Random(seed);
  let random = &mut random;
  for _ in 0..count {
    let plain = random.chance(60);
    let mut first;
    let lines;
    if response {
      first = random
        .pick(if plain {
          &STATUS_LINES[..3]
        } else {
          STATUS_LINES
        })
        .to_vec();
      if first.len() > 13 {
        first.resize(first.len() + random.below(130), b'.');
      }
      lines = field_lines(random, plain, wide, None);
    } else if plain || random.chance(70) {
      let version = random.pick(&[b" HTTP/1.1", b" HTTP/1.1", b" HTTP/1.0"]);
      lines = field_lines(random, plain, wide, Some(version[8] == b'1'));
      first = random
        .pick(&[b"GET ".as_slice(), b"POST ", b"M-SEARCH "])
        .to_vec();
      first.extend_from_slice(random.pick(TARGETS));
      let anywhere = random.below(64);
      let end = random.pick(&[0, 1, 2, 3, 4, 5, 59, 60, 61, 62, 63, anywhere]);
      let rest = first.len() + version.len() + 2 + lines.len() + 2;
      let padding = (end + 64 * rest - rest) % 64 + random.pick(&[0, 0, 0, 64]);
      first.resize(first.len() + padding, b'a');
      first.extend_from_slice(version);
    } else {
      first = random.pick(UNUSUAL_LINES).to_vec();
      lines = field_lines(random, plain, wide, Some(true));
    }
    let head = join(&[&first, b"\r\n", &lines, b"\r\n"]);
    visit(&join(&[&head, random.pick(SUFFIXES)]));

    let mut damaged = join(&[&head, random.pick(SUFFIXES)]);
    damaged[random.below(head.len())] = random.pick(DAMAGE);
    visit(&damaged);
    let mut damaged = head.clone();
    damaged.insert(random.below(head.len()), random.pick(DAMAGE));
    visit(&damaged);
    let mut damaged = head.clone();
    damaged.remove(random.below(head.len()));
    visit(&damaged);
    visit(&head[..head.len() - 1 - random.below(5)]);
    visit(&head[..random.below(head.len())]);
  }
}

#[test]
fn random_request_heads() {
  let mut check = Check::new("random request heads");
  random_heads(7, 60_000, false, false, &mut |input: &[u8]| {
    check.request(input)
  });
  check.finish();
}

#[test]
fn random_response_heads() {
  let mut check = Check::new("random response heads");
  random_heads(8, 30_000, true, false, &mut |input: &[u8]| {
    check.response(input)
  });
  check.finish();
}

#[test]
fn random_heads_with_tabs_and_bytes_above_ascii() {
  let mut check = Check::new("random heads with tabs and bytes above 0x7F in values");
  random_heads(12, 30_000, false, true, &mut |input: &[u8]| {
    check.request(input)
  });
  random_heads(13, 20_000, true, true, &mut |input: &[u8]| {
    check.response(input)
  });
  check.finish();
}

#[test]
fn byte_soup() {
  let mut check = Check::new("byte soup");
  let mut random = Random(14);
  let request = request_line_of(60);
  let status = status_line_of(60);
  for _ in 0..200_000 {
    let length = 1 + random.below(25);
    let tail: Vec<u8> = (0..length)
      .map(|_| random.pick(b"aZ-:: \t\r\n\r\n,/\x01\x7f\x80\"@"))
      .collect();
    let first: &[u8] = random.pick(&[b"".as_slice(), b"G / HTTP/1.0\r\n", &request]);
    check.request(&join(&[first, &tail]));
    let first: &[u8] = random.pick(&[b"".as_slice(), b"HTTP/1.1 200 \r\n", &status]);
    check.response(&join(&[first, &tail]));
  }
  check.finish();
}

// ---- Every short string at the places where a block's edge can hurt ----

const SYMBOLS: &[u8] = b"a: \r\n\t";
const ODD_SYMBOLS: &[u8] = b"a:\r\n\x00\x80\"\x7f";

/// Every string of up to `longest` symbols behind each prefix.
fn every_tail(
  name: &'static str,
  alphabet: &[u8],
  longest: usize,
  requests: &[Vec<u8>],
  responses: &[Vec<u8>],
) {
  let mut check = Check::new(name);
  let mut input = Vec::new();
  for (prefixes, response) in [(requests, false), (responses, true)] {
    for prefix in prefixes {
      every_string(alphabet, longest, |tail| {
        input.clear();
        input.extend_from_slice(prefix);
        input.extend_from_slice(tail);
        if response {
          check.response(&input);
        } else {
          check.request(&input);
        }
      });
    }
  }
  check.finish();
}

#[test]
fn every_short_head() {
  every_tail(
    "heads under 64 bytes, up to 7 symbols",
    SYMBOLS,
    7,
    &[
      b"GET / HTTP/1.0\r\n".to_vec(),
      b"GET / HTTP/1.0".to_vec(),
      Vec::new(),
    ],
    &[
      b"HTTP/1.1 200 \r\n".to_vec(),
      b"HTTP/1.1 200 ".to_vec(),
      Vec::new(),
    ],
  );
}

#[test]
fn every_line_at_the_first_edge() {
  let requests: Vec<_> = (58..=67).map(request_line_of).collect();
  let responses: Vec<_> = (58..=67).map(status_line_of).collect();
  every_tail(
    "lines at the edge of the first block, up to 6 symbols",
    SYMBOLS,
    6,
    &requests,
    &responses,
  );
  every_tail(
    "the same with NUL, 0x80, a quote and DEL, up to 5 symbols",
    ODD_SYMBOLS,
    5,
    &requests,
    &responses,
  );
}

#[test]
fn every_line_from_inside_a_field() {
  let middles: [&[u8]; 3] = [b"nn", b"nn:", b"nn: v"];
  let mut requests = Vec::new();
  let mut responses = Vec::new();
  for offset in 62..66 {
    for middle in middles {
      requests.push(join(&[&request_line_of(offset - middle.len()), middle]));
      responses.push(join(&[&status_line_of(offset - middle.len()), middle]));
    }
  }
  every_tail(
    "inside a name or a value at that edge, up to 7 symbols, requests",
    SYMBOLS,
    7,
    &requests,
    &[],
  );
  every_tail(
    "the same, up to 6 symbols, responses",
    SYMBOLS,
    6,
    &[],
    &responses,
  );
}

/// A value from the first block that reaches `offset`, its CRLF included. From offset 130 on, the
/// second block lies wholly inside it, and stage 1 skips that block.
fn behind_a_value(first: Vec<u8>, lead: &[u8], offset: usize) -> Vec<u8> {
  let value = vec![b'v'; offset - first.len() - lead.len() - 2];
  join(&[&first, lead, &value, b"\r\n"])
}

#[test]
fn every_line_behind_a_skipped_block() {
  let leads: [&[u8]; 2] = [b"h: ", b"h:"];
  let mut requests = Vec::new();
  let mut responses = Vec::new();
  for offset in (122..=131).chain(186..=195) {
    for lead in leads {
      requests.push(behind_a_value(request_line_of(16), lead, offset));
      responses.push(behind_a_value(status_line_of(15), lead, offset));
    }
  }
  every_tail(
    "behind a skipped block, up to 6 symbols",
    SYMBOLS,
    6,
    &requests,
    &responses,
  );
}

/// A start line that ends with a block, so that the next line begins where a block does, with a value
/// that fills that block. A skip path that does not look at the last block's last byte loses it.
#[test]
fn a_long_line_that_begins_with_its_block() {
  let mut check = Check::new("a long line that begins with its block");
  for blocks in 1..4 {
    for shift in 0..4 {
      for value in 40..200 {
        for (first, response) in [
          (request_line_of(64 * blocks + shift - 2), false),
          (status_line_of(64 * blocks + shift - 2), true),
        ] {
          let value = vec![b'v'; value];
          let head = join(&[&first, b"name:", &value, b"\r\nhost: h\r\n\r\n"]);
          if response {
            check.response(&head);
          } else {
            check.request(&head);
          }
        }
      }
    }
  }
  check.finish_with_all_accepted();
}

#[test]
fn every_name_and_value_length_at_every_alignment() {
  let mut check = Check::new("name and value lengths at every alignment");
  for name in [
    1, 2, 3, 15, 16, 17, 31, 32, 33, 61, 62, 63, 64, 65, 66, 127, 128, 129,
  ] {
    for value in [
      0, 1, 2, 3, 30, 31, 32, 33, 60, 61, 62, 63, 64, 65, 66, 67, 126, 127, 128, 129, 130, 191,
      192, 193,
    ] {
      let (name, value) = (vec![b'n'; name], vec![b'v'; value]);
      for shift in 0..64 {
        for space in [b"".as_slice(), b" "] {
          check.request(&join(&[
            b"GET /",
            &vec![b'a'; shift],
            b" HTTP/1.1\r\n",
            &name,
            b":",
            space,
            &value,
            b"\r\nHost: h\r\n\r\n",
          ]));
        }
      }
    }
  }
  check.finish_with_all_accepted();
}

// ---- Limits ----

const AFTER: &[&[u8]] = &[
  b"",
  b"zz",
  b"\r\n\r\n",
  b"\n\r\n",
  b"\x00\x00\x00\x00",
  b"a: b\r\n\r\n",
];

/// A request head of exactly `length` bytes, or a longer one if the lines do not fit.
fn head_of(length: usize, version: &[u8], lines: &[u8]) -> Vec<u8> {
  let rest = join(&[version, b"\r\n", lines, b"\r\n"]);
  let padding = vec![b'a'; length.saturating_sub(5 + rest.len())];
  join(&[b"GET /", &padding, &rest])
}

#[test]
fn heads_at_the_two_limits() {
  let mut check = Check::new("heads at 16,384 bytes and 64 fields");
  let mut random = Random(3);
  for length in MAX_HEAD_BYTES - 4..=MAX_HEAD_BYTES + 4 {
    for count in [0, 1, 2, 62, 63, 64, 65, 66] {
      for after in AFTER {
        for _ in 0..4 {
          let mut lines = Vec::new();
          for i in 0..count {
            if i == 0 {
              lines.extend_from_slice(b"Host: h\r\n");
              continue;
            }
            for _ in 0..1 + random.below(5) {
              lines.push(random.pick(b"abXY-"));
            }
            lines.extend_from_slice(random.pick(&[b":".as_slice(), b": "]));
            lines.resize(lines.len() + random.below(20), b'v');
            lines.extend_from_slice(b"\r\n");
          }
          let version: &[u8] = if count == 0 {
            b" HTTP/1.0"
          } else {
            b" HTTP/1.1"
          };
          // Once with the head's end at the limit, and once with a short head.
          check.request(&join(&[&head_of(length, version, &lines), after]));
          check.request(&join(&[&head_of(0, version, &lines), after]));
        }
      }
    }
  }
  let check = check.finish();
  assert!(check.accepted > 0);
}

/// Its last line would read as positions 0 to 1,022 in 16 bits.
#[test]
fn a_head_that_positions_of_16_bits_would_alias() {
  let mut check = Check::new("the aliasing head");
  let first = join(&[b"GET /aaaaa:", &[b'a'; 1002], b" HTTP/1.1\r\n"]);
  let line = join(&[b"nnnnnnnnnn: ", &[b'v'; 1010], b"\r\n"]);
  let mut head = first;
  for _ in 0..64 {
    head.extend_from_slice(&line);
  }
  head.extend_from_slice(b"\r\n");
  assert_eq!(head.len(), 66_562);
  check.request(&head);
  let check = check.finish();
  assert_eq!(check.accepted, 0);
}

/// Hostile input makes up to 64 positions in a block, and stage 1 has to stop by itself.
#[test]
fn floods_of_positions() {
  let mut check = Check::new("floods of positions");
  for pattern in [
    b" \x00".as_slice(),
    b"a:\r\n",
    b":\r\n",
    b"a\x00",
    b"\x00",
    b" ",
    b"a: b\r\n",
    b"a:\r",
    b"a:\n",
  ] {
    for lead in 0..70 {
      for times in [1, 7, 31, 32, 33, 62, 63, 64, 65, 66, 129, 130, 131, 4_000] {
        for end in [b"".as_slice(), b"\r\n", b"\r\n\r\n"] {
          let tail = join(&[&pattern.repeat(times), end]);
          check.request(&join(&[&request_line_of(16 + lead), &tail]));
          check.response(&join(&[&status_line_of(15 + lead), &tail]));
        }
      }
    }
  }
  check.finish();
}

#[test]
fn short_heads_and_every_prefix() {
  let mut check = Check::new("heads of 16 to 260 bytes, and every prefix");
  for length in 16..260 {
    let (version, lines): (&[u8], &[u8]) = if length > 40 {
      (b" HTTP/1.1", b"Host: h\r\n")
    } else {
      (b" HTTP/1.0", b"")
    };
    let head = head_of(length, version, lines);
    for after in AFTER {
      check.request(&join(&[&head, after]));
    }
    for cut in 0..head.len() {
      check.request(&head[..cut]);
    }
    let head = join(&[&status_line_of(length), b"\r\n"]);
    for after in AFTER {
      check.response(&join(&[&head, after]));
    }
    for cut in 0..head.len() {
      check.response(&head[..cut]);
    }
  }
  check.finish();
}

// ---- Start lines ----

const REQUEST_LINES: &[&[u8]] = &[
  b"GET /a/b?x=1 HTTP/1.1",
  b"POST /v1/health HTTP/1.0",
  b"GET / HTTP/1.1",
  b"OPTIONS * HTTP/1.1",
  b"GET /%41b?c=%2F HTTP/1.1",
  b"CONNECT /a HTTP/1.1",
  b"CONNECT h:443 HTTP/1.1",
  b"GET http://h/p HTTP/1.1",
  b"GET /a HTTP/1.2",
  b"GET /a?b?c#d HTTP/1.1",
  b"GET HTTP/1.1",
  b" /a HTTP/1.1",
  b"GET /HTTP/1.1",
];
const RESPONSE_LINES: &[&[u8]] = &[
  b"HTTP/1.1 200 OK",
  b"HTTP/1.0 404 Not Found",
  b"HTTP/1.1 204 ",
  b"HTTP/1.1 200",
  b"HTTP/2.0 200 OK",
  b"HTTP/1.2 200 OK",
  b"HTTP/1.1 101 OK",
  b"HTTP/1.1 100 OK",
  b"HTTP/1.1 2000 OK",
  b"HTTP/1.1  200 OK",
  b"HTTP/1.1 200 a: b",
];

/// Zero to three edits of one byte each.
fn edited(random: &mut Random, lines: &[&[u8]]) -> Vec<u8> {
  let mut line = random.pick(lines).to_vec();
  for _ in 0..random.below(4) {
    let at = random.below(line.len());
    let byte = random.pick(b" /?%#:@A1.HTP\"<~|^`{[]\\");
    match random.below(3) {
      0 => line[at] = byte,
      1 => line.insert(at, byte),
      _ if line.len() > 1 => {
        line.remove(at);
      }
      _ => {}
    }
  }
  line
}

#[test]
fn edited_request_lines() {
  let mut check = Check::new("edited request lines");
  let mut random = Random(9);
  for _ in 0..400_000 {
    let line = edited(&mut random, REQUEST_LINES);
    check.request(&join(&[&line, b"\r\nHost: h\r\n\r\n"]));
  }
  check.finish();
}

#[test]
fn edited_status_lines() {
  let mut check = Check::new("edited status lines");
  let mut random = Random(10);
  for _ in 0..200_000 {
    let line = edited(&mut random, RESPONSE_LINES);
    check.response(&join(&[&line, b"\r\nHost: h\r\n\r\n"]));
  }
  check.finish();
}

#[test]
fn every_short_target() {
  let mut check = Check::new("`/` and every string of up to 7 bytes from `G /%A1?`");
  let mut input = Vec::new();
  every_string(b"G /%A1?", 7, |tail| {
    input.clear();
    input.extend_from_slice(b"G /");
    input.extend_from_slice(tail);
    input.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n\r\n");
    check.request(&input);
  });
  check.finish();
}

// ---- The values that main looks at ----

/// One odd piece at every place in a value of every length up to two blocks and a bit.
fn with_one_odd_piece(odd: &[&[u8]], step: usize, mut visit: impl FnMut(&[u8])) {
  for length in 0..=140 {
    let value = vec![b'v'; length];
    visit(&value);
    for at in (0..=length).step_by(step) {
      for piece in odd {
        visit(&join(&[&value[..at], piece, &value[at..]]));
      }
    }
  }
}

#[test]
fn targets_of_every_length() {
  let mut check = Check::new("targets of 1 to 141 bytes with one odd piece");
  let odd: &[&[u8]] = &[
    b"%41", b"%4", b"%", b"#", b"\"", b"?", b" ", b"\x7f", b":", b"[",
  ];
  // With `Host` behind the target, and with the target near the end of the input.
  for lines in [
    b"Host: example.com\r\nAccept: text/html, application/xhtml+xml, */*\r\n".as_slice(),
    b"",
  ] {
    let version: &[u8] = if lines.is_empty() {
      b" HTTP/1.0"
    } else {
      b" HTTP/1.1"
    };
    with_one_odd_piece(odd, 1, |tail| {
      check.request(&join(&[b"GET /", tail, version, b"\r\n", lines, b"\r\n"]));
    });
  }
  check.finish();
}

#[test]
fn hosts_of_every_length() {
  let mut check = Check::new("Host values of 0 to 140 bytes with one odd piece");
  let odd: &[&[u8]] = &[
    b":80", b":", b"%41", b"%4", b"@", b"/", b"\"", b" ", b"[::1]",
  ];
  for shift in [0, 17, 40, 63] {
    for after in [
      b"".as_slice(),
      b"Accept: text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8\r\n",
    ] {
      let target = vec![b'a'; shift];
      with_one_odd_piece(odd, 1, |value| {
        check.request(&join(&[
          b"GET /",
          &target,
          b" HTTP/1.1\r\nHost: ",
          value,
          b"\r\n",
          after,
          b"\r\n",
        ]));
      });
    }
  }
  check.finish();
}

#[test]
fn every_short_host() {
  let mut check = Check::new("every Host value of up to 6 bytes from `a.:%4@[]1`");
  let mut input = Vec::new();
  every_string(b"a.:%4@[]1", 6, |value| {
    input.clear();
    input.extend_from_slice(b"GET / HTTP/1.1\r\nHost: ");
    input.extend_from_slice(value);
    input.extend_from_slice(b"\r\n\r\n");
    check.request(&input);
  });
  check.finish();
}

#[test]
fn how_often_the_key_fields_come() {
  let mut check = Check::new("zero to two of each key field, and names that are nearly one");
  let hosts: &[&[u8]] = &[
    b"",
    b"Host: h\r\n",
    b"hOST:h\r\n",
    b"Host: a\r\nHost: a\r\n",
    b"Host: a\r\nhost: b\r\n",
    b"Hosu: h\r\n",
    b"Hos: h\r\n",
    b"Hosts: h\r\n",
    b"H0st: h\r\n",
  ];
  let framings: &[&[u8]] = &[
    b"",
    b"Content-Lengtg: x\r\n",
    b"Content_Length: x\r\n",
    b"Contens-Length: x\r\n",
    b"Content-Lengths: x\r\n",
    b"Transfer-Encodinf: x\r\n",
    b"Transfer_Encoding: x\r\n",
    b"Transfes-Encoding: x\r\n",
    b"ransfer-Encoding: x\r\n",
  ];
  for host in hosts {
    for framing in framings.iter().chain(FRAMING) {
      for version in [b" HTTP/1.1".as_slice(), b" HTTP/1.0"] {
        for shift in 0..64 {
          let target = vec![b'a'; shift];
          let first = join(&[b"GET /", &target, version, b"\r\n"]);
          check.request(&join(&[&first, host, framing, b"\r\n"]));
          check.request(&join(&[&first, framing, host, b"a: b\r\n\r\n"]));
        }
      }
      for shift in 15..80 {
        check.response(&join(&[&status_line_of(shift), host, framing, b"\r\n"]));
      }
    }
  }
  check.finish();
}

#[test]
fn lengths_of_content() {
  let mut check = Check::new("Content-Length values");
  let mut visit = |value: &[u8]| {
    check.request(&join(&[
      b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: ",
      value,
      b"\r\n\r\n",
    ]));
    check.response(&join(&[
      b"HTTP/1.1 200 OK\r\ncontent-length:",
      value,
      b"\r\n\r\n",
    ]));
  };
  every_string(b"019,+ a", 5, &mut visit);
  for digits in 1..=25 {
    for digit in [b'0', b'1', b'9'] {
      visit(&vec![digit; digits]);
    }
  }
  check.finish();
}
