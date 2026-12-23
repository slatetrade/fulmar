//! Inputs for the comparison, most of them made for the places where a block of
//! 64 bytes ends.
//!
//! `H1_INDEX_FULL=1` runs all of them, some fourteen million, which is work for a
//! release build:
//!
//! ```sh
//! H1_INDEX_FULL=1 cargo test -p h1-proto --release --features memspan index_oracle
//! ```
//!
//! Otherwise a debug build runs some ten thousand. Miri would run a few hundred, and
//! skips them as long as none of its tiers has an index.

use super::{
  super::scan::{MAX_HEAD_BYTES, MAX_LEADING_EMPTY_LINES, by_value::scan_head},
  *,
};

/// How much of something to do: in full, in a debug build, and under Miri.
fn scale(full: usize, debug: usize, miri: usize) -> usize {
  if cfg!(miri) {
    miri
  } else if std::env::var_os("H1_INDEX_FULL").is_some() {
    full
  } else {
    debug
  }
}

fn request(input: &[u8]) {
  request_with(input, ParseOptions::strict());
}

fn request_with(input: &[u8], options: ParseOptions) {
  for tier in tiers() {
    assert_request_agrees(tier, input, options);
    if input.len() < MIN_LENGTH {
      assert_request_agrees(tier, &with_a_body(input), options);
    }
  }
}

fn response(input: &[u8]) {
  response_with(input, ParseOptions::strict());
}

fn response_with(input: &[u8], options: ParseOptions) {
  for tier in tiers() {
    assert_response_agrees(tier, input, options);
    if input.len() < MIN_LENGTH {
      assert_response_agrees(tier, &with_a_body(input), options);
    }
  }
}

/// A short input with so much behind it that the index takes it.
fn with_a_body(input: &[u8]) -> Vec<u8> {
  join(&[input, &[b'.'; MIN_LENGTH]])
}

/// How the first pass answers on the best tier.
fn first_pass_on(input: &[u8]) -> FirstPass {
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  first_pass::<PlainRequestLine>(
    Tier::current(),
    input,
    &mut Positions::poisoned(),
    slots.spans_mut(),
  )
}

/// SplitMix64.
struct Random(u64);

impl Random {
  fn next(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }

  fn below(&mut self, limit: usize) -> usize {
    (self.next() % limit as u64) as usize
  }

  fn chance(&mut self, percent: usize) -> bool {
    self.below(100) < percent
  }

  fn pick<T: Copy>(&mut self, items: &[T]) -> T {
    items[self.below(items.len())]
  }
}

fn join(parts: &[&[u8]]) -> Vec<u8> {
  parts.concat()
}

/// Every string of up to `longest` bytes from `alphabet`, the empty one first.
fn every_string(alphabet: &[u8], longest: usize, mut visit: impl FnMut(&[u8])) {
  for length in 0..=longest {
    let mut digits = vec![0; length];
    loop {
      let string: Vec<u8> = digits.iter().map(|&digit| alphabet[digit]).collect();
      visit(&string);
      let next = digits.iter().rposition(|&digit| digit + 1 < alphabet.len());
      let Some(at) = next else {
        break;
      };
      digits[at] += 1;
      digits[at + 1..].fill(0);
    }
  }
}

/// A request line of HTTP/1.0, which needs no `Host`, of `length` bytes with its
/// CRLF.
fn request_line_of(length: usize) -> Vec<u8> {
  let padding = vec![b'p'; length - b"GET / HTTP/1.0\r\n".len()];
  join(&[b"GET /", &padding, b" HTTP/1.0\r\n"])
}

/// A status line of `length` bytes with its CRLF.
fn status_line_of(length: usize) -> Vec<u8> {
  let padding = vec![b'p'; length - b"HTTP/1.1 200 \r\n".len()];
  join(&[b"HTTP/1.1 200 ", &padding, b"\r\n"])
}

/// A request head of `length` bytes, or a longer one where the lines need more.
fn head_of(length: usize, version: &[u8], lines: &[u8]) -> Vec<u8> {
  let rest = join(&[version, b"\r\n", lines, b"\r\n"]);
  let padding = vec![b'a'; length.saturating_sub(5 + rest.len())];
  join(&[b"GET /", &padding, &rest])
}

const BROWSER_GET: &[u8] = b"GET /catalogue/index.html?page=2&sort=price HTTP/1.1\r\n\
  Host: www.example.com:8443\r\n\
  Connection: keep-alive\r\n\
  sec-ch-ua: \"Chromium\";v=\"140\", \"Not=A?Brand\";v=\"24\"\r\n\
  Upgrade-Insecure-Requests: 1\r\n\
  User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140.0.0.0\r\n\
  Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
  Accept-Encoding: gzip, deflate, br, zstd\r\n\
  Accept-Language: en-US,en;q=0.9\r\n\
  Cookie: session=0123456789abcdef0123456789abcdef; theme=dark\r\n\r\n";

const UPGRADE_GET: &[u8] = b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n\
  Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
  Sec-WebSocket-Version: 13\r\n\r\n";

const CHUNKED_POST: &[u8] = b"POST /upload HTTP/1.1\r\nHost: [::1]:80\r\n\
  Transfer-Encoding: gzip;q=1, chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n5\r\n";

const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\
  Date: Thu, 24 Dec 2026 00:00:00 GMT\r\nContent-Type: text/html; charset=utf-8\r\n\
  Content-Length: 48213\r\nCache-Control: public, max-age=60\r\nVary: Accept-Encoding\r\n\
  ETag: \"5f3a-61b2c3d4e5f60\"\r\nConnection: keep-alive\r\n\r\n<!doctype html>";

/// For CI, whose job for this tier must not pass on a build without it.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
#[test]
fn this_build_has_simd128() {
  assert_eq!(Tier::current().kind(), TierKind::Simd128);
}

/// The first pass reads these by itself, at every tier that has one.
#[test]
fn heads_from_the_field() {
  for head in [BROWSER_GET, UPGRADE_GET, CHUNKED_POST] {
    request(head);
    let best = Tier::current().kind();
    if has_index(best) {
      assert_eq!(first_pass_on(head), FirstPass::Head, "{best:?}");
    }
  }
  response(RESPONSE);
}

/// A connection reads its heads by the index: those that arrive whole, and those
/// whose end it had to wait for.
#[test]
fn a_connection_reads_by_the_index() {
  fn check<'a, L: FirstLine<'a>>(head: &'a [u8]) {
    let mut whole = Received::<L>::empty();
    assert_eq!(whole.read(head, &mut FieldTable::none()), Ok(true));
    let mut measured = Received::<L>::empty();
    assert_eq!(measured.read_block(head, &mut FieldTable::none()), Ok(()));
    for received in [whole, measured] {
      assert_eq!(received.is_plain(), has_index(Tier::current().kind()));
      assert_eq!(received.view().block(), head);
    }
  }
  check::<RequestLine<'_>>(
    b"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\nAccept: text/html\r\n\r\n",
  );
  check::<StatusLine<'_>>(
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1256\r\n\r\n",
  );
}

/// The index stops behind the first head of a block, and the scanner refuses the rest.
#[test]
fn a_measured_head_is_the_whole_block() {
  let head = b"GET / HTTP/1.1\r\nHost: www.example.com\r\nAccept: text/html\r\n\r\n";
  let block = join(&[head, head]);
  let refused = Received::<RequestLine<'_>>::empty()
    .read_block(&block, &mut FieldTable::none())
    .err();
  assert!(refused.is_some());
  assert_eq!(refused, scan_head(&block).err());
}

/// A table that is one place too short gives what no table gives, and costs one pass more.
/// One that has just enough costs nothing.
#[test]
fn a_table_without_room_costs_one_pass() {
  fn read<'a, L: FirstLine<'a>>(
    tier: Tier,
    head: &'a [u8],
    mut table: FieldTable<'a>,
  ) -> (Option<Received<'a, L>>, usize) {
    let before = PASSES.get();
    let mut received = Received::<L>::empty();
    let is_read = received.read_at(tier, head, &mut table);
    (is_read.then_some(received), PASSES.get() - before)
  }

  /// For a head of three fields. `passes` is what it costs without a table, and `is_valid`
  /// whether it is read.
  fn check<'a, L: FirstLine<'a>>(
    tier: Tier,
    head: &'a [u8],
    (passes, is_valid): (usize, bool),
    (three, two): &'a mut (HeaderSlots<3>, HeaderSlots<2>),
  ) {
    let (want, without) = read::<L>(tier, head, FieldTable::none());
    let (placed, with_room) = read::<L>(tier, head, three.lend());
    let (got, too_short) = read::<L>(tier, head, two.lend());
    let has_index = has_index(tier.kind());
    let costs = if has_index {
      [passes, passes, passes + 1]
    } else {
      [0; 3]
    };
    assert_eq!(
      [without, with_room, too_short],
      costs,
      "{tier:?} on {head:?}"
    );

    assert_eq!(want.is_some(), has_index && is_valid);
    let places = |read: Option<Received<'a, L>>| read.map(|head| head.view().places());
    assert_eq!(places(want), want.map(|_| 0));
    assert_eq!(places(placed), want.map(|_| 3));
    assert_eq!(places(got), want.map(|_| 0));
    if let (Some(want), Some(got)) = (want, got) {
      assert_same_place(got.view().block(), want.view().block());
      oracle::assert_views_eq(head, got.view(), want.view());
      assert_received_agrees(&got, head);
    }
  }

  let last_fields: [(&[u8], (usize, bool)); 5] = [
    (b"X: 1\r\n", (1, true)),
    // Two blanks in front of a value are for the second pass.
    (b"X:  1\r\n", (2, true)),
    (b"X: \xc3\xa9\r\n", (2, true)),
    // Here the first pass counts a line more than there is.
    (b"X: a\tb:c\r\n", (2, true)),
    (b"X : 1\r\n", (2, false)),
  ];
  let others = b"Host: www.example.com\r\nAccept: text/html, text/plain;q=0.8\r\n";
  for tier in tiers() {
    for (last, want) in last_fields {
      let head = join(&[b"GET /index.html HTTP/1.1\r\n", others, last, b"\r\n"]);
      let slots = &mut (HeaderSlots::new(), HeaderSlots::new());
      check::<RequestLine<'_>>(tier, &head, want, slots);
      let head = join(&[b"HTTP/1.1 200 OK\r\n", others, last, b"\r\n"]);
      let slots = &mut (HeaderSlots::new(), HeaderSlots::new());
      check::<StatusLine<'_>>(tier, &head, want, slots);
    }
  }
}

/// A head in pieces: every cut of it is unfinished, and comes again with more behind
/// it. So none pays for the index, however it is cut.
#[test]
fn every_piece_of_a_head() {
  let step = scale(1, 1, 37);
  for head in [BROWSER_GET, UPGRADE_GET] {
    for cut in (0..head.len()).step_by(step) {
      let piece = &head[..cut];
      request(piece);
      let mut slots = HeaderSlots::<MAX_HEADERS>::new();
      let mut positions = Positions::poisoned();
      let tier = Tier::current();
      let answer = first_pass::<PlainRequestLine>(tier, piece, &mut positions, slots.spans_mut());
      assert_eq!(answer, FirstPass::Exact, "{cut} bytes");
      assert!(positions.is_poisoned(), "{cut} bytes have been indexed");
    }
  }
  for cut in (0..RESPONSE.len()).step_by(step) {
    response(&RESPONSE[..cut]);
  }
  // Short ones, with something behind them.
  for length in (16..scale(260, 140, 20)).step_by(scale(1, 1, 3)) {
    let (version, lines): (&[u8], &[u8]) = if length > 40 {
      (b" HTTP/1.1", b"Host: h\r\n")
    } else {
      (b" HTTP/1.0", b"")
    };
    let head = head_of(length, version, lines);
    for after in AFTER {
      request(&join(&[&head, after]));
      response(&join(&[&status_line_of(length), b"\r\n", after]));
    }
    for cut in (0..head.len()).step_by(scale(1, 7, 5)) {
      request(&head[..cut]);
    }
  }
}

/// The end of a head in every place of a block, with so much behind it that a look at
/// the last bytes of the input does not find it.
#[test]
fn a_long_body_behind_a_head() {
  let body = [b'.'; 2 * MIN_LENGTH];
  for length in (MIN_LENGTH..scale(400, 200, 80)).step_by(scale(1, 1, 2)) {
    let head = head_of(length, b" HTTP/1.1", b"Host: h\r\n");
    assert_eq!(head.len(), length);
    request(&join(&[&head, &body]));
    response(&join(&[&status_line_of(length), b"\r\n", &body]));
  }
}

// ---- Random heads ----

const NAME_LENGTHS: &[usize] = &[
  1, 2, 3, 4, 6, 7, 10, 14, 17, 31, 32, 33, 62, 63, 64, 65, 66, 127, 128, 129,
];
const VALUE_LENGTHS: &[usize] = &[
  0, 1, 2, 5, 12, 21, 30, 59, 60, 61, 62, 63, 64, 65, 66, 127, 128, 129, 200,
];
const REQUEST_LINES: &[&[u8]] = &[
  b"GET /a/b?x=1 HTTP/1.1",
  b"POST /v1/health HTTP/1.0",
  b"GET / HTTP/1.1",
  b"M-SEARCH /%41b?c=%2F HTTP/1.1",
  b"OPTIONS * HTTP/1.1",
  b"CONNECT /a HTTP/1.1",
  b"CONNECT h:443 HTTP/1.1",
  b"GET http://h/p HTTP/1.1",
  b"GET /a HTTP/1.2",
  b"GET /a?b?c#d HTTP/1.1",
  b"GET /a b HTTP/1.1",
  b"GET  /a HTTP/1.1",
  b"GET /a HTTP/2.0",
  b"GET HTTP/1.1",
  b" /a HTTP/1.1",
  b"GET /HTTP/1.1",
  b"G(T /a HTTP/1.1",
];
const STATUS_LINES: &[&[u8]] = &[
  b"HTTP/1.1 200 OK",
  b"HTTP/1.0 404 Not Found",
  b"HTTP/1.1 204 ",
  b"HTTP/1.1 500 Erreur interne \xc3\xa9",
  b"HTTP/1.1 101 Switching Protocols",
  b"HTTP/1.1 100 Continue",
  b"HTTP/1.1 200",
  b"HTTP/1.1 2000 OK",
  b"HTTP/1.1  200 OK",
  b"HTTP/1.2 200 OK",
  b"HTTP/2.0 200 OK",
  b"HTTP/1.1 200 \tOK",
  b"HTTP/1.1 200 a: b",
];
/// Lines of the fields that decide about a message.
const KEY_LINES: &[&[u8]] = &[
  b"Host: h\r\n",
  b"host: www.example.com\r\n",
  b"HOST: api.example.com:8080\r\n",
  b"hOsT:a-name-that-fills-more-than-one-block-of.sixty-four.bytes.in.an.example.com\r\n",
  b"Host: \r\n",
  b"Host: h:\r\n",
  b"Host: [2001:db8::1]:443\r\n",
  b"Host: %41b\r\n",
  b"Host: :80\r\n",
  b"Host: h:8x\r\n",
  b"Host: u@h\r\n",
  b"Hosu: h\r\n",
  b"Content-Length: 0\r\n",
  b"content-length:48213\r\n",
  b"Content-Length: 18446744073709551616\r\n",
  b"Content-Length: 1, 1\r\n",
  b"Content-Length: +1\r\n",
  b"Content-Lengtg: 5\r\n",
  b"Content\rLength: 5\r\n",
  b"Transfer-Encoding: chunked\r\n",
  b"transfer-encoding: gzip\r\n",
  b"Transfer-Encoding: gzip, chunked\r\n",
  b"Transfer_Encoding: chunked\r\n",
  b"Connection: close\r\n",
  b"connection:keep-alive\r\n",
  b"Connection: Upgrade, x-one\r\n",
  b"Connection: upgrade,@\r\n",
  b"Connection: ,, close ,\r\n",
  b"Upgrade: websocket\r\n",
  b"UPGRADE:\r\n",
  b"Expect: 100-continue\r\n",
  b"Expect: 100-continue, @\r\n",
  b"Expect: x-ext\r\n",
];
/// What follows a head in the buffer.
const AFTER: &[&[u8]] = &[
  b"",
  b"body",
  b"GET / HTTP/1.1\r\n\r\n",
  b"\x00\x00\x00",
  b"\r\n\r\n",
  b"\r",
  b"\n\r\n",
  b"a: b\r\n\r\n",
];
const DAMAGE: &[u8] = b"\r\n\t :\x00\x7f\x80\xffa\"\x0b";

/// `obs-text`, HTAB and blanks around the value come only where `wide` is set.
fn field_line(random: &mut Random, wide: bool) -> Vec<u8> {
  let mut line = Vec::new();
  for _ in 0..random.pick(NAME_LENGTHS) {
    line.push(random.pick(b"abcXYZ-019_.~!"));
  }
  line.push(b':');
  let blanks: &[&[u8]] = if wide {
    &[b"", b" ", b"  ", b"\t", b" \t ", b"          "]
  } else {
    &[b"", b" ", b" "]
  };
  line.extend_from_slice(random.pick(blanks));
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
  if wide {
    line.extend_from_slice(random.pick(blanks));
  }
  line.extend_from_slice(b"\r\n");
  line
}

/// A head with its end at a chosen place in its block and something behind it, and
/// five damaged copies of it.
fn random_head(random: &mut Random, lines: &[&[u8]], wide: bool, mut visit: impl FnMut(&[u8])) {
  let mut fields: Vec<Vec<u8>> = (0..random.below(6))
    .map(|_| field_line(random, wide))
    .collect();
  for _ in 0..random.below(4) {
    let line = random.pick(KEY_LINES).to_vec();
    let at = random.below(fields.len() + 1);
    fields.insert(at, line);
  }
  // A line that only pads, so that the head ends where a block has its edge.
  let first = random.pick(lines);
  let size = first.len() + fields.concat().len() + b"\r\nx:\r\n\r\n".len();
  let end = [0, 1, 2, 3, 4, 5, 59, 60, 61, 62, 63][random.below(11)];
  let padding = vec![b'p'; (end + 64 * size - size) % 64];
  let pad = join(&[b"x:", &padding, b"\r\n"]);
  fields.insert(random.below(fields.len() + 1), pad);
  let head = join(&[first, b"\r\n", &fields.concat(), b"\r\n"]);

  visit(&join(&[&head, random.pick(AFTER)]));
  let mut damaged = join(&[&head, random.pick(AFTER)]);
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

#[test]
fn random_heads() {
  let mut random = Random(7);
  for i in 0..scale(150_000, 400, 6) {
    let wide = i % 2 == 0;
    random_head(&mut random, REQUEST_LINES, wide, request);
    random_head(&mut random, STATUS_LINES, wide, response);
  }
}

#[test]
fn byte_soup() {
  let mut random = Random(14);
  let request_line = request_line_of(60);
  let status_line = status_line_of(60);
  for _ in 0..scale(400_000, 1_500, 15) {
    let length = 1 + random.below(25);
    let tail: Vec<u8> = (0..length)
      .map(|_| random.pick(b"aZ-:: \t\r\n\r\n,/\x01\x7f\x80\"@"))
      .collect();
    let first = random.pick(&[b"".as_slice(), b"G / HTTP/1.0\r\n", &request_line]);
    request(&join(&[first, &tail]));
    let first = random.pick(&[b"".as_slice(), b"HTTP/1.1 200 \r\n", &status_line]);
    response(&join(&[first, &tail]));
  }
}

// ---- Every short string at the places where a block's edge can hurt ----

/// Every string of up to `longest` symbols behind each prefix.
fn every_tail(alphabet: &[u8], longest: usize, requests: &[Vec<u8>], responses: &[Vec<u8>]) {
  for prefix in requests {
    every_string(alphabet, longest, |tail| request(&join(&[prefix, tail])));
  }
  for prefix in responses {
    every_string(alphabet, longest, |tail| response(&join(&[prefix, tail])));
  }
}

const SYMBOLS: &[u8] = b"a: \r\n\t";
const ODD_SYMBOLS: &[u8] = b"a:\r\n\x00\x80\"\x7f";

#[test]
fn every_short_head() {
  let requests = [
    b"GET / HTTP/1.0\r\n".to_vec(),
    b"GET / HTTP/1.0".to_vec(),
    Vec::new(),
  ];
  let responses = [
    b"HTTP/1.1 200 \r\n".to_vec(),
    b"HTTP/1.1 200 ".to_vec(),
    Vec::new(),
  ];
  every_tail(SYMBOLS, scale(7, 4, 1), &requests, &responses);
}

#[test]
fn every_line_at_the_first_edge() {
  let step = scale(1, 1, 5);
  let requests: Vec<_> = (58..=67).step_by(step).map(request_line_of).collect();
  let responses: Vec<_> = (58..=67).step_by(step).map(status_line_of).collect();
  every_tail(SYMBOLS, scale(6, 3, 1), &requests, &responses);
  every_tail(ODD_SYMBOLS, scale(5, 2, 1), &requests, &responses);
}

#[test]
fn every_line_from_inside_a_field() {
  let middles: [&[u8]; 3] = [b"nn", b"nn:", b"nn: v"];
  let mut requests = Vec::new();
  let mut responses = Vec::new();
  for offset in (62..66).step_by(scale(1, 1, 3)) {
    for middle in middles {
      requests.push(join(&[&request_line_of(offset - middle.len()), middle]));
      responses.push(join(&[&status_line_of(offset - middle.len()), middle]));
    }
  }
  every_tail(SYMBOLS, scale(6, 3, 1), &requests, &responses);
}

/// A value from the first block that reaches `offset`, its CRLF included. From
/// offset 130 on the second block lies inside it, and stage one skips that block.
#[test]
fn every_line_behind_a_skipped_block() {
  let mut requests = Vec::new();
  let mut responses = Vec::new();
  for offset in (122..=131).chain(186..=195).step_by(scale(1, 2, 9)) {
    let value = vec![b'v'; offset - 16 - 5];
    requests.push(join(&[&request_line_of(16), b"h: ", &value, b"\r\n"]));
    responses.push(join(&[&status_line_of(16), b"h: ", &value, b"\r\n"]));
  }
  every_tail(SYMBOLS, scale(6, 3, 1), &requests, &responses);
}

/// A line that begins with a block, with a value that fills it. A skip that does
/// not look at the byte in front of the block loses the line.
#[test]
fn a_long_line_that_begins_with_its_block() {
  for blocks in 1..scale(4, 3, 2) {
    for shift in 0..4 {
      for value in (40..200).step_by(scale(1, 3, 47)) {
        let lines = join(&[b"name:", &vec![b'v'; value], b"\r\nhost: h\r\n\r\n"]);
        let length = 64 * blocks + shift - 2;
        request(&join(&[&request_line_of(length), &lines]));
        response(&join(&[&status_line_of(length), &lines]));
      }
    }
  }
}

#[test]
fn every_name_and_value_length_at_every_alignment() {
  let names = [
    1, 2, 3, 4, 15, 16, 17, 31, 32, 33, 61, 62, 63, 64, 65, 66, 127, 128, 129,
  ];
  let values = [
    0, 1, 2, 3, 30, 31, 32, 33, 60, 61, 62, 63, 64, 65, 66, 67, 126, 127, 128, 129, 130, 193,
  ];
  let mut n = 0usize;
  for name in names {
    for value in values {
      for shift in 0..64 {
        n += 1;
        if !n.is_multiple_of(scale(1, 17, 1_999)) {
          continue;
        }
        let blank: &[u8] = [b"".as_slice(), b" ", b"  "][n % 3];
        request(&join(&[
          b"GET /",
          &vec![b'a'; shift],
          b" HTTP/1.1\r\n",
          &vec![b'n'; name],
          b":",
          blank,
          &vec![b'v'; value],
          b"\r\nHost: h\r\n\r\n",
        ]));
      }
    }
  }
}

// ---- Limits ----

#[test]
fn heads_at_the_limits() {
  let mut random = Random(3);
  let step = scale(1, 1, 4);
  for past in (0..9).step_by(step) {
    for count in [0, 1, 2, 62, 63, 64, 65, 66].into_iter().step_by(step) {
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
      let after = random.pick(AFTER);
      // The head's end at the default limit of bytes.
      if !cfg!(miri) {
        let head = head_of(MAX_HEAD_BYTES - 4 + past, version, &lines);
        request(&join(&[&head, after]));
      }
      // A short head, with the limits around its size and its count.
      let head = head_of(0, version, &lines);
      let input = join(&[&head, after]);
      request(&input);
      let options = ParseOptions::strict().with_max_head_bytes(head.len() - 4 + past);
      request_with(&input, options);
      let options = ParseOptions::strict().with_max_headers((count + past).saturating_sub(4));
      request_with(&input, options);
      response_with(
        &join(&[&status_line_of(20), &lines, b"\r\n", after]),
        options,
      );
    }
  }
}

/// The largest head that the options allow. In 16 bits, offsets behind it would
/// name bytes at its start.
#[test]
fn a_head_of_64_kib() {
  if cfg!(miri) {
    return;
  }
  let options = ParseOptions::strict().with_max_head_bytes(usize::MAX);
  let line = join(&[b"nnnnnnnnnn: ", &[b'v'; 1010], b"\r\n"]);
  for past in 0..scale(130, 8, 0) {
    let lines = join(&[b"Host: h\r\n", &line.repeat(62)]);
    let head = head_of(usize::from(u16::MAX) - 3 + past, b" HTTP/1.1", &lines);
    request_with(&head, options);
  }
  let first = join(&[b"GET /aaaaa:", &[b'a'; 1002], b" HTTP/1.1\r\n"]);
  let head = join(&[&first, &line.repeat(64), b"\r\n"]);
  assert_eq!(head.len(), 66_562);
  request_with(&head, options);
}

/// Stage one keeps its positions in 16 bits. Its callers bound what they hand it,
/// and a head that ends behind the last of them is left to the exact path anyway.
#[test]
fn a_head_beyond_16_bits() {
  if cfg!(miri) {
    return;
  }
  let most = usize::from(u16::MAX);
  let line = join(&[b"nnnnnnnnnn: ", &[b'v'; 1010], b"\r\n"]);
  let lines = join(&[b"Host: h\r\n", &line.repeat(62)]);
  for past in [0, 1, 2, 63, 64, 200] {
    let head = head_of(most + past, b" HTTP/1.1", &lines);
    let input = join(&[&head, b"body"]);
    for tier in tiers() {
      let mut slots = HeaderSlots::<MAX_HEADERS>::new();
      let read = read_head_if_room::<PlainRequestLine>(
        tier,
        &input,
        &mut Positions::poisoned(),
        slots.spans_mut(),
        &mut KeyFields::default(),
      );
      let end = (past == 0 && has_index(tier.kind())).then_some(most);
      let read = read.ok().flatten();
      assert_eq!(read.map(|head| head.end), end, "{tier:?}, {past} past");
    }
  }
}

/// Hostile input has a position in every byte.
#[test]
fn floods_of_positions() {
  let most = scale(4_000, 400, 200);
  let times = [1, 7, 31, 32, 33, 62, 63, 64, 65, 66, 129, 130, 131, most];
  let patterns: [&[u8]; 10] = [
    b" \x00",
    b":\x01",
    b"a:\r\n",
    b":\r\n",
    b"a\x00",
    b"\x00",
    b"\xc3\xa9",
    b"a: b\r\n",
    b"a:\r",
    b"a:\n",
  ];
  let mut n = 0usize;
  for pattern in patterns {
    for lead in 0..70 {
      for times in times {
        for end in [b"".as_slice(), b"\r\n", b"\r\n\r\n"] {
          n += 1;
          if !n.is_multiple_of(scale(1, 13, 1_009)) {
            continue;
          }
          let tail = join(&[&pattern.repeat(times), end]);
          request(&join(&[&request_line_of(16 + lead), &tail]));
          response(&join(&[&status_line_of(15 + lead), &tail]));
        }
      }
    }
  }
}

#[test]
fn empty_lines_in_front() {
  for lines in (0..7).step_by(scale(1, 1, 3)) {
    let input = join(&[&b"\r\n".repeat(lines), BROWSER_GET]);
    for allowed in [0, 1, MAX_LEADING_EMPTY_LINES, 6] {
      request_with(
        &input,
        ParseOptions::strict().with_leading_empty_lines(allowed),
      );
    }
    response(&join(&[&b"\r\n".repeat(lines), RESPONSE]));
  }
}

// ---- Start lines and the values that a message depends on ----

/// Zero to three edits of one byte each.
fn edited(random: &mut Random, lines: &[&[u8]]) -> Vec<u8> {
  let mut line = random.pick(lines).to_vec();
  for _ in 0..random.below(4) {
    let at = random.below(line.len());
    let byte = random.pick(b" /?%#:@A1.HTP\"<~|^`{[]\\\t\xc3");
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
fn edited_start_lines() {
  let mut random = Random(9);
  for _ in 0..scale(400_000, 2_000, 20) {
    let line = edited(&mut random, REQUEST_LINES);
    request(&join(&[&line, b"\r\nHost: h\r\n\r\n"]));
    let line = edited(&mut random, STATUS_LINES);
    response(&join(&[&line, b"\r\nHost: h\r\n\r\n"]));
  }
}

/// The text of a request line of every length, at every address within a word, with
/// bytes behind it that are no UTF-8.
#[test]
fn request_lines_at_every_address() {
  for shift in 0..8 {
    for length in (16..scale(120, 52, 34)).step_by(scale(1, 1, 5)) {
      for fields in [b"x: y\r\n".as_slice(), b"x:\xff\r\n", b"xyz: \xc3\xa9\r\n"] {
        let line = request_line_of(length);
        let head = join(&[&vec![b'#'; shift], &line, fields, b"\r\n"]);
        request(&head[shift..]);
      }
    }
  }
}

/// One odd piece at every place in a value of every length up to two blocks and a
/// bit.
fn with_one_odd_piece(odd: &[&[u8]], every: usize, mut visit: impl FnMut(&[u8])) {
  let mut n = 0usize;
  for length in 0..=140 {
    let value = vec![b'v'; length];
    if length % scale(1, 1, 33) == 0 {
      visit(&value);
    }
    for at in 0..=length {
      for piece in odd {
        n += 1;
        if n.is_multiple_of(every) {
          visit(&join(&[&value[..at], piece, &value[at..]]));
        }
      }
    }
  }
}

#[test]
fn targets_and_hosts() {
  let odd: &[&[u8]] = &[
    b"%41", b"%4", b"%", b"#", b"\"", b"?", b" ", b"\x7f", b":", b"[",
  ];
  with_one_odd_piece(odd, scale(1, 97, 9_973), |tail| {
    let line = join(&[b"GET /", tail, b" HTTP/1.1\r\n"]);
    request(&join(&[
      &line,
      b"Host: h\r\nAccept: text/html, */*;q=0.8\r\n\r\n",
    ]));
    // The target near the end of the input.
    request(&join(&[b"G /", tail, b" HTTP/1.0\r\n\r\n"]));
  });
  let odd: &[&[u8]] = &[
    b":80", b":", b"%41", b"%4", b"@", b"/", b"\"", b" ", b"[::1]",
  ];
  with_one_odd_piece(odd, scale(1, 97, 9_973), |host| {
    for after in [b"".as_slice(), b"Accept: text/html, */*;q=0.8\r\n"] {
      let line = b"GET / HTTP/1.1\r\nHost: ";
      request(&join(&[line, host, b"\r\n", after, b"\r\n"]));
    }
  });
  every_string(b"G /%A1?", scale(7, 3, 1), |tail| {
    request(&join(&[b"G /", tail, b" HTTP/1.1\r\nHost: h\r\n\r\n"]));
  });
  every_string(b"a.:%4@[]1", scale(6, 3, 1), |host| {
    let line = b"GET / HTTP/1.1\r\nHost: ";
    request(&join(&[line, host, b"\r\n\r\n"]));
  });
}

/// Pairs of key fields, in both orders and at several places in their block.
#[test]
fn how_often_the_key_fields_come() {
  let mut n = 0usize;
  for one in KEY_LINES {
    for other in KEY_LINES {
      for shift in (0..64).step_by(scale(1, 21, 63)) {
        n += 1;
        if !n.is_multiple_of(scale(1, 1, 97)) {
          continue;
        }
        let version: &[u8] = [b" HTTP/1.1".as_slice(), b" HTTP/1.0"][n % 2];
        let line = join(&[b"POST /", &vec![b'a'; shift], version, b"\r\n"]);
        request(&join(&[&line, one, other, b"\r\n"]));
        let line = status_line_of(15 + shift);
        response(&join(&[&line, one, b"a: b\r\n", other, b"\r\n"]));
      }
    }
  }
}

/// Every length of a name that a key field has, and each key field in every letter
/// case that one flipped bit makes.
#[test]
fn names_that_are_nearly_key_fields() {
  let names: [&[u8]; 6] = [
    b"Host",
    b"Expect",
    b"Upgrade",
    b"Connection",
    b"Content-Length",
    b"Transfer-Encoding",
  ];
  for name in names {
    for at in (0..name.len()).step_by(scale(1, 1, 3)) {
      for bit in (0..8).step_by(scale(1, 1, 5)) {
        let mut name = name.to_vec();
        name[at] ^= 1 << bit;
        let line = join(&[&name, b": 5\r\n"]);
        request(&join(&[b"GET / HTTP/1.0\r\n", &line, b"\r\n"]));
      }
    }
  }
}

/// Every head that one byte makes: replaced, removed, or put in front of another
/// one. The lines stand inside one block and across its edge.
#[test]
fn every_edit_of_one_byte() {
  let every_byte: Vec<u8> = (0..=u8::MAX).collect();
  let bytes: &[u8] = if scale(1, 0, 0) == 1 {
    &every_byte
  } else {
    DAMAGE
  };
  // A line without its colon is seen only where no other line follows it.
  let lines = b"Host: h\r\nab: c d\r\nx:\r\n\r\n";
  let mut n = 0usize;
  let mut edits = |head: &[u8], from: usize, check: fn(&[u8])| {
    for at in (from..head.len()).step_by(scale(1, 1, 7)) {
      let (before, behind) = (&head[..at], &head[at + 1..]);
      check(&join(&[before, behind]));
      for byte in bytes {
        n += 1;
        if n.is_multiple_of(scale(1, 1, 11)) {
          let byte = std::slice::from_ref(byte);
          check(&join(&[before, byte, behind]));
          check(&join(&[before, byte, &head[at..]]));
        }
      }
    }
  };
  edits(&join(&[&request_line_of(16), lines]), 0, request);
  edits(&join(&[&status_line_of(15), lines]), 0, response);
  for length in (42..64).step_by(scale(1, 7, 21)) {
    edits(&join(&[&request_line_of(length), lines]), length, request);
    edits(&join(&[&status_line_of(length), lines]), length, response);
  }
}

/// Every byte in the places around the edge of a block: once inside a value, and
/// once in a field line that crosses it.
#[test]
fn every_byte_at_the_edge() {
  let step = scale(1, 5, 85);
  for byte in (0..=255u8).step_by(step) {
    for place in 60..68usize {
      let mut head = join(&[
        &request_line_of(20),
        b"name: ",
        &[b'v'; 60],
        b"\r\nother: w\r\n\r\n",
      ]);
      head[place] = byte;
      request(&head);
      let mut head = join(&[&status_line_of(58), b"name: value\r\n\r\n"]);
      head[place] = byte;
      response(&head);
    }
  }
}
