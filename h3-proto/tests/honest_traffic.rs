//! Honest traffic: a client and a server joined in memory over a simulated QUIC.
//!
//! Streams overtake each other, every read and write has a random size, drivers
//! write a transmit whole, partly, or not at all (and sometimes leave a whole write
//! unreported), readers come late, the client cancels requests and pushes, the
//! server pushes, and both sides send GOAWAY at the end. Each side has its own number of
//! buffers for heads, from one on. The dynamic QPACK table is off in one test and on
//! (with random limits per side) in the other.
//!
//! Everybody is honest, so at the end: no connection error, every message that
//! nobody cancelled arrived whole on the other side (the core said so at its end of
//! stream, and the bytes match), and neither core still holds a place for any
//! stream.
#![cfg(feature = "std")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use h3_proto::{
  Client, Connection, Error, Event, Frame, General, Limits, Role, Server, StreamId, StreamKind,
  StreamRole,
};

type Conn<Ro> = Connection<Ro, General>;
type Fields = Vec<(String, String)>;

const CLIENT: usize = 0;
const SERVER: usize = 1;
/// `H3_REQUEST_CANCELLED`.
const CANCELLED: u64 = 0x010c;

#[cfg(miri)]
const SEEDS: u64 = 2;
#[cfg(not(miri))]
const SEEDS: u64 = 64;
#[cfg(miri)]
const MAX_STEPS: u64 = 40;
#[cfg(not(miri))]
const MAX_STEPS: u64 = 400;
/// Exchanges before the control streams arrive.
#[cfg(miri)]
const EARLY_EXCHANGES: usize = 10;
#[cfg(not(miri))]
const EARLY_EXCHANGES: usize = 1_000;
const SETTLE_ROUNDS: usize = 20_000;

/// SplitMix64: a small deterministic generator, so a failing seed replays exactly.
struct Rng(u64);

impl Rng {
  fn next(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn below(&mut self, n: usize) -> usize {
    if n == 0 {
      return 0;
    }
    usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
  }

  fn chance(&mut self, num: usize, den: usize) -> bool {
    self.below(den) < num
  }

  fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
    xs[self.below(xs.len())]
  }

  fn bytes(&mut self, n: usize) -> Vec<u8> {
    (0..n).map(|_| self.next() as u8).collect()
  }
}

/// One direction of one QUIC stream.
#[derive(Default)]
struct Half {
  buf: VecDeque<u8>,
  fin: bool,
  reset: Option<u64>,
  /// The receiver asked the sender to stop (`STOP_SENDING`): later writes are dropped,
  /// and the sender resets its own half when told.
  stopped: bool,
  stop_code: Option<u64>,
  stop_told: bool,
  /// The receiver has seen the end (FIN taken or reset delivered).
  done: bool,
}

struct Wire {
  halves: BTreeMap<(usize, u64), Half>,
  next_uni: [u64; 2],
}

impl Wire {
  fn new() -> Self {
    Self {
      halves: BTreeMap::new(),
      next_uni: [2, 3],
    }
  }

  fn half(&mut self, from: usize, id: u64) -> &mut Half {
    self.halves.entry((from, id)).or_default()
  }

  fn alloc_uni(&mut self, side: usize) -> u64 {
    let id = self.next_uni[side];
    self.next_uni[side] += 4;
    id
  }
}

/// The simulated network and the drivers' shared state.
struct Ctx {
  wire: Wire,
  rng: Rng,
  /// Request streams the server has been given (`provide_stream`).
  known: BTreeSet<u64>,
  /// Settling: every driver writes and reads whole, and nobody cancels.
  calm: bool,
  /// Unpolled local reset/stop requests per side (kept below the documented 4-slot
  /// `pending_resets` ceiling).
  unpolled_resets: [usize; 2],
}

/// What a reader saw on a stream.
#[derive(Debug)]
enum Rec {
  Head(Fields),
  Data(Vec<u8>),
  Trailers(Fields),
  End(Result<(), Error>),
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Message {
  heads: Vec<Fields>,
  body: Vec<u8>,
  trailers: Option<Fields>,
}

impl Message {
  fn apply(&mut self, rec: Rec) {
    match rec {
      Rec::Head(f) => self.heads.push(f),
      Rec::Data(d) => self.body.extend_from_slice(&d),
      Rec::Trailers(f) => self.trailers = Some(f),
      Rec::End(_) => {}
    }
  }
}

struct Exchange {
  sent: Message,
  method: &'static str,
  srv_got: Message,
  srv_whole: bool,
  answer: Option<Message>,
  cli_got: Message,
  cli_whole: bool,
  cancelled: bool,
}

struct Push {
  sid: u64,
  answer: Message,
  got: Message,
  whole: bool,
  cancelled: bool,
}

enum Act {
  Data(u64, Vec<u8>),
  Trailers(u64, Fields),
  Fin(u64),
  Resp(u64, Fields, bool),
  OpenPush(u64, u64),
}

impl Act {
  const fn stream(&self) -> u64 {
    match self {
      Self::Data(id, _)
      | Self::Trailers(id, _)
      | Self::Fin(id)
      | Self::Resp(id, _, _)
      | Self::OpenPush(id, _) => *id,
    }
  }
}

fn fields(pairs: &[(&str, &str)]) -> Fields {
  pairs
    .iter()
    .map(|&(n, v)| (n.to_owned(), v.to_owned()))
    .collect()
}

fn as_pairs(f: &Fields) -> Vec<(&str, &str)> {
  f.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect()
}

fn extra(rng: &mut Rng, max: usize) -> Fields {
  const NAMES: [&str; 6] = ["x-one", "x-two", "accept", "etag", "user-agent", "x-long"];
  const VALUES: [&str; 5] = [
    "v1",
    "value-two",
    "a longer value that repeats itself",
    "text/plain",
    "0123456789abcdef0123456789abcdef",
  ];
  let mut out = Fields::new();
  for _ in 0..rng.below(max + 1) {
    let name = rng.pick(&NAMES);
    if out.iter().all(|(n, _)| n != name) {
      out.push((name.to_owned(), rng.pick(&VALUES).to_owned()));
    }
  }
  out
}

/// Polls one transmit and writes it to the wire as this driver does: whole and
/// reported, or (when not `whole`) whole but unreported, in part, or not at all.
fn write_one<Ro: Role>(conn: &mut Conn<Ro>, side: usize, whole: bool, ctx: &mut Ctx) -> bool {
  let Ctx {
    wire,
    rng,
    unpolled_resets,
    ..
  } = ctx;
  let Some(tx) = conn.poll_transmit() else {
    return false;
  };
  let kind = tx.kind();
  let fin = tx.fin();
  let flat = tx.bytes().to_vec();
  match kind {
    StreamKind::Existing(id) => {
      let len = flat.len();
      let n = if whole || len == 0 {
        len
      } else {
        len.min(rng.pick(&[0, 1, 3, usize::MAX, usize::MAX, usize::MAX]))
      };
      let h = wire.half(side, id.get());
      if !h.stopped && h.reset.is_none() {
        h.buf.extend(&flat[..n]);
        if n == len && fin {
          h.fin = true;
        }
      }
      if n < len || (n > 0 && (whole || rng.chance(1, 2))) {
        conn.consume_transmit(n);
      }
    }
    StreamKind::OpenUni(role) => {
      let id = wire.alloc_uni(side);
      conn.provide_stream(role, StreamId::new(id));
      let h = wire.half(side, id);
      h.buf.extend(&flat);
      if fin {
        h.fin = true;
      }
    }
    StreamKind::ResetStream { id, code } => {
      let h = wire.half(side, id.get());
      if !h.done && h.reset.is_none() {
        h.reset = Some(code);
      }
      unpolled_resets[side] = unpolled_resets[side].saturating_sub(1);
    }
    StreamKind::StopSending { id, code } => {
      let h = wire.half(1 - side, id.get());
      if !h.done && h.stop_code.is_none() {
        h.stopped = true;
        h.stop_code = Some(code);
      }
      unpolled_resets[side] = unpolled_resets[side].saturating_sub(1);
    }
    other => panic!("side {side}: unexpected transmit {other:?}"),
  }
  true
}

/// Reads what the core yields for one call; panics on an error, since the peer is
/// honest.
macro_rules! read_frames {
  ($frames:expr, $side:expr, $id:expr, $recs:expr) => {{
    let frames = &mut $frames;
    loop {
      match frames.next() {
        Ok(Some(Frame::Request(mut hs)))
        | Ok(Some(Frame::Response {
          headers: mut hs, ..
        })) => {
          let mut f = Fields::new();
          while let Some(p) = hs.next().expect("honest field line") {
            f.push((
              p.name().to_owned(),
              String::from_utf8_lossy(p.value()).into_owned(),
            ));
          }
          $recs.push(Rec::Head(f));
        }
        Ok(Some(Frame::Trailers(mut hs))) => {
          let mut f = Fields::new();
          while let Some(p) = hs.next().expect("honest trailer line") {
            f.push((
              p.name().to_owned(),
              String::from_utf8_lossy(p.value()).into_owned(),
            ));
          }
          $recs.push(Rec::Trailers(f));
        }
        Ok(Some(Frame::PushPromise(mut pp))) => {
          while pp
            .headers_mut()
            .next()
            .expect("honest promise line")
            .is_some()
          {}
        }
        Ok(Some(Frame::Data(d))) => $recs.push(Rec::Data(d.payload().to_vec())),
        Ok(Some(_)) => {}
        Ok(None) => break,
        Err(e) => panic!(
          "side {}: honest bytes on stream {} refused: {e:?}",
          $side, $id
        ),
      }
    }
  }};
}

/// Delivers one piece of whatever is pending on the peer's half `id` to `conn`.
/// Returns the records and whether anything moved.
fn deliver<Ro: Role>(
  conn: &mut Conn<Ro>,
  side: usize,
  id: u64,
  ctx: &mut Ctx,
  scratch: &mut [u8],
) -> (Vec<Rec>, bool) {
  let Ctx {
    wire,
    rng,
    known,
    calm,
    ..
  } = ctx;
  let calm = *calm;
  let mut recs = Vec::new();
  let sid = StreamId::new(id);
  if side == SERVER && id & 3 == 0 && known.insert(id) {
    // The server learns of a request when its first bytes (or its reset) arrive.
    conn.provide_stream(StreamRole::Request, sid);
  }
  let Some(h) = wire.halves.get_mut(&(1 - side, id)) else {
    return (recs, false);
  };
  if h.done {
    return (recs, false);
  }
  if let Some(code) = h.reset
    && (h.buf.is_empty() || calm || rng.chance(1, 2))
  {
    h.buf.clear();
    h.done = true;
    conn.handle_stream_reset(sid, code);
    return (recs, true);
  }
  if !h.buf.is_empty() {
    let n = if calm {
      h.buf.len()
    } else {
      h.buf.len().min(rng.pick(&[1, 2, 5, 50, usize::MAX]))
    };
    let chunk: Vec<u8> = h.buf.iter().take(n).copied().collect();
    match conn.handle_stream(sid, &chunk, scratch) {
      Ok(mut frames) => {
        read_frames!(frames, side, id, recs);
        // What lies behind a field section that waits is given again.
        h.buf.drain(..frames.taken());
        return (recs, true);
      }
      Err(Error::Blocked) => return (recs, false),
      Err(e) => panic!("side {side}: honest bytes on stream {id} refused: {e:?}"),
    }
  }
  if h.fin {
    match conn.handle_stream_fin(sid) {
      Err(Error::Blocked) => return (recs, false),
      r => {
        h.done = true;
        recs.push(Rec::End(r));
        return (recs, true);
      }
    }
  }
  (recs, false)
}

/// Replays a stream after `Event::StreamUnblocked`.
fn replay<Ro: Role>(conn: &mut Conn<Ro>, side: usize, id: u64, scratch: &mut [u8]) -> Vec<Rec> {
  let mut recs = Vec::new();
  match conn.handle_stream(StreamId::new(id), &[], scratch) {
    Ok(mut frames) => read_frames!(frames, side, id, recs),
    Err(Error::Blocked) => {}
    Err(e) => panic!("side {side}: replay of stream {id} refused: {e:?}"),
  }
  recs
}

/// Drains the events of one side: panics on a connection error, and returns the
/// streams to replay and the pushes the peer cancelled.
fn events<Ro: Role>(conn: &mut Conn<Ro>, side: usize) -> (Vec<u64>, Vec<u64>) {
  let (mut unblocked, mut cancels) = (Vec::new(), Vec::new());
  while let Some(ev) = conn.poll_event() {
    match ev {
      Event::ConnError(e) => panic!("side {side}: connection error {e:?}"),
      Event::StreamUnblocked(id) => unblocked.push(id.get()),
      Event::CancelPush(p) => cancels.push(p),
      _ => {}
    }
  }
  (unblocked, cancels)
}

struct Sim {
  seed: u64,
  ctx: Ctx,
  client: Conn<Client>,
  server: Conn<Server>,
  whole: [bool; 2],
  todo: [VecDeque<Act>; 2],
  next_bidi: u64,
  next_push: u64,
  exchanges: BTreeMap<u64, Exchange>,
  pushes: BTreeMap<u64, Push>,
  push_of_sid: BTreeMap<u64, u64>,
  scratch: [Vec<u8>; 2],
  /// How many exchanges there may be.
  most: usize,
  /// The network keeps the control streams of both sides back.
  late_control: bool,
}

impl Sim {
  fn new(seed: u64, dynamic: bool) -> Self {
    let mut rng = Rng(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ u64::from(dynamic));
    let mut limits = [(); 2].map(|()| {
      let pushes = rng.pick(&[64, 64, 64, 3, 1, 0]);
      let heads = rng.pick(&[1, 2, 4, 16]);
      Limits::new()
        .with_max_pushes(pushes)
        .with_max_held_heads(heads)
    });
    if dynamic {
      for side in &mut limits {
        if rng.chance(4, 5) {
          let cap = rng.pick(&[0, 120, 256, 1024, 4096]);
          let blocked = rng.pick(&[0, 1, 2, 16]);
          let enc = rng.pick(&[0, 120, 400, 4096]);
          *side = side.with_qpack(cap, blocked, enc);
        }
      }
    }
    let mut client = Connection::<Client, General>::new(limits[CLIENT]);
    let mut server = Connection::<Server, General>::new(limits[SERVER]);
    client.start().expect("client start");
    server.start().expect("server start");
    let whole = [rng.chance(1, 2), rng.chance(1, 2)];
    Self {
      seed,
      ctx: Ctx {
        wire: Wire::new(),
        rng,
        known: BTreeSet::new(),
        calm: false,
        unpolled_resets: [0, 0],
      },
      client,
      server,
      whole,
      todo: [VecDeque::new(), VecDeque::new()],
      next_bidi: 0,
      next_push: 0,
      exchanges: BTreeMap::new(),
      pushes: BTreeMap::new(),
      push_of_sid: BTreeMap::new(),
      scratch: [std::vec![0u8; 4096], std::vec![0u8; 4096]],
      most: 48,
      late_control: false,
    }
  }

  // The client application ------------------------------------------------------

  fn new_request(&mut self) {
    if self.exchanges.len() >= self.most {
      return;
    }
    let id = self.next_bidi;
    let method = self.ctx.rng.pick(&["GET", "GET", "HEAD", "POST", "POST"]);
    let path = std::format!("/r{id}");
    let mut head = fields(&[
      (":method", method),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", path.as_str()),
    ]);
    head.extend(extra(&mut self.ctx.rng, 4));
    let mut parts = Vec::new();
    if method == "POST" {
      for _ in 0..self.ctx.rng.below(4) {
        let n = self.ctx.rng.pick(&[0, 1, 7, 60, 300]);
        parts.push(self.ctx.rng.bytes(n));
      }
    }
    let total: usize = parts.iter().map(Vec::len).sum();
    if method == "POST" && self.ctx.rng.chance(3, 5) {
      head.push(("content-length".to_owned(), total.to_string()));
    }
    let trailers =
      (method == "POST" && self.ctx.rng.chance(1, 3)).then(|| fields(&[("x-checksum", "ok")]));
    match self
      .client
      .open_request(StreamId::new(id), &as_pairs(&head)[..])
    {
      Ok(()) => {}
      Err(Error::WouldBlock) => return,
      Err(e) => panic!("seed {}: open_request {id}: {e:?}", self.seed),
    }
    self.next_bidi += 4;
    let sent = Message {
      heads: std::vec![head],
      body: parts.concat(),
      trailers: trailers.clone(),
    };
    for p in parts {
      self.todo[CLIENT].push_back(Act::Data(id, p));
    }
    if let Some(t) = trailers {
      self.todo[CLIENT].push_back(Act::Trailers(id, t));
    }
    self.todo[CLIENT].push_back(Act::Fin(id));
    self.exchanges.insert(
      id,
      Exchange {
        sent,
        method,
        srv_got: Message::default(),
        srv_whole: false,
        answer: None,
        cli_got: Message::default(),
        cli_whole: false,
        cancelled: false,
      },
    );
  }

  fn cancel_request(&mut self) {
    let open: Vec<u64> = self
      .exchanges
      .iter()
      .filter(|(_, x)| !x.cancelled && !x.cli_whole)
      .map(|(&id, _)| id)
      .collect();
    if open.is_empty() {
      return;
    }
    let id = self.ctx.rng.pick(&open);
    if let Some(x) = self.exchanges.get_mut(&id) {
      x.cancelled = true;
    }
    self.client.reset_stream(StreamId::new(id), CANCELLED);
    self.todo[CLIENT].retain(|a| a.stream() != id);
    self.note_reset(CLIENT);
  }

  fn client_push_ops(&mut self) {
    if self.ctx.rng.chance(1, 2) {
      let next = self.client.local_max_push_id().map_or(3, |m| m + 4);
      let _ = self.client.set_max_push_id(next);
      return;
    }
    let open: Vec<u64> = self
      .pushes
      .iter()
      .filter(|(_, p)| !p.cancelled && !p.whole)
      .map(|(&p, _)| p)
      .collect();
    if open.is_empty() {
      return;
    }
    let p = self.ctx.rng.pick(&open);
    if self.client.cancel_push(p).is_ok() {
      if let Some(x) = self.pushes.get_mut(&p) {
        x.cancelled = true;
      }
      self.note_reset(CLIENT);
    }
  }

  // The server application ------------------------------------------------------

  fn plan_answer(
    &mut self,
    method: &str,
    push: bool,
  ) -> (Vec<(Fields, bool)>, Vec<Vec<u8>>, Message) {
    let mut heads = Vec::new();
    if !push {
      for _ in 0..self.ctx.rng.pick(&[0, 0, 1, 2]) {
        let mut f = fields(&[(":status", "103")]);
        f.extend(extra(&mut self.ctx.rng, 2));
        heads.push((f, false));
      }
    }
    let status = if push {
      self.ctx.rng.pick(&["200", "200", "404"])
    } else {
      self
        .ctx
        .rng
        .pick(&["200", "200", "200", "404", "204", "304"])
    };
    let bodiless = method == "HEAD" || status == "204" || status == "304";
    let mut parts = Vec::new();
    if !bodiless {
      for _ in 0..self.ctx.rng.below(4) {
        let n = self.ctx.rng.pick(&[0, 1, 9, 80, 400]);
        parts.push(self.ctx.rng.bytes(n));
      }
    }
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut fin_head = fields(&[(":status", status)]);
    fin_head.extend(extra(&mut self.ctx.rng, 4));
    if status != "204" && self.ctx.rng.chance(3, 5) {
      let cl = if bodiless {
        self.ctx.rng.below(5000)
      } else {
        total
      };
      fin_head.push(("content-length".to_owned(), cl.to_string()));
    }
    heads.push((fin_head, true));
    let trailers = (status != "204" && status != "304" && self.ctx.rng.chance(1, 4))
      .then(|| fields(&[("x-served-by", "sim")]));
    let msg = Message {
      heads: heads.iter().map(|(f, _)| f.clone()).collect(),
      body: parts.concat(),
      trailers: trailers.clone(),
    };
    let mut acts_heads = heads;
    if let Some(t) = trailers {
      acts_heads.push((t, false));
    }
    (acts_heads, parts, msg)
  }

  fn queue_answer(
    &mut self,
    id: u64,
    heads: Vec<(Fields, bool)>,
    parts: Vec<Vec<u8>>,
    has_trailers: bool,
  ) {
    let mut heads = heads;
    let trailers = if has_trailers { heads.pop() } else { None };
    for (f, last) in heads {
      self.todo[SERVER].push_back(Act::Resp(id, f, last));
    }
    for p in parts {
      self.todo[SERVER].push_back(Act::Data(id, p));
    }
    if let Some((t, _)) = trailers {
      self.todo[SERVER].push_back(Act::Trailers(id, t));
    }
    self.todo[SERVER].push_back(Act::Fin(id));
  }

  /// The server saw a whole request on `id`: it may push, then answers.
  fn answer(&mut self, id: u64) {
    let Some(method) = self.exchanges.get(&id).map(|x| x.method) else {
      return;
    };
    if self
      .server
      .peer_max_push_id()
      .is_some_and(|max| self.next_push <= max)
      && self.ctx.rng.chance(1, 3)
    {
      self.push(id);
    }
    let (heads, parts, msg) = self.plan_answer(method, false);
    let has_trailers = msg.trailers.is_some();
    if let Some(x) = self.exchanges.get_mut(&id) {
      x.answer = Some(msg);
    }
    self.queue_answer(id, heads, parts, has_trailers);
  }

  fn push(&mut self, req: u64) {
    let p = self.next_push;
    let method = self.ctx.rng.pick(&["GET", "GET", "GET", "HEAD"]);
    let path = std::format!("/p{p}");
    let promise = fields(&[
      (":method", method),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", path.as_str()),
    ]);
    if self
      .server
      .send_push_promise(StreamId::new(req), p, &as_pairs(&promise)[..])
      .is_err()
    {
      return;
    }
    self.next_push += 1;
    let sid = self.ctx.wire.alloc_uni(SERVER);
    let (heads, parts, msg) = self.plan_answer(method, true);
    let has_trailers = msg.trailers.is_some();
    self.pushes.insert(
      p,
      Push {
        sid,
        answer: msg,
        got: Message::default(),
        whole: false,
        cancelled: false,
      },
    );
    self.push_of_sid.insert(sid, p);
    self.todo[SERVER].push_back(Act::OpenPush(sid, p));
    self.queue_answer(sid, heads, parts, has_trailers);
  }

  /// Runs one queued send of `side` (in order per stream). Returns whether one ran.
  fn app(&mut self, side: usize) -> bool {
    let mut seen = BTreeSet::new();
    for i in 0..self.todo[side].len() {
      let id = self.todo[side][i].stream();
      if !seen.insert(id) || (!self.ctx.calm && self.ctx.rng.chance(1, 2)) {
        continue;
      }
      let sid = StreamId::new(id);
      let res = match &self.todo[side][i] {
        Act::Data(_, d) => {
          let start = if side == CLIENT {
            self.client.start_data(sid, d.len(), false)
          } else {
            self.server.start_data(sid, d.len(), false)
          };
          start.map(|start| {
            let h = self.ctx.wire.half(side, id);
            if !h.stopped && h.reset.is_none() {
              h.buf.extend(start.header());
              h.buf.extend(d);
            }
          })
        }
        Act::Trailers(_, t) => {
          let t = as_pairs(t);
          if side == CLIENT {
            self.client.send_trailers(sid, &t[..])
          } else {
            self.server.send_trailers(sid, &t[..])
          }
        }
        Act::Fin(_) => {
          if side == CLIENT {
            self.client.finish(sid)
          } else {
            self.server.finish(sid)
          }
        }
        Act::Resp(_, f, last) => self.server.send_response(sid, &as_pairs(f)[..], *last),
        Act::OpenPush(_, p) => self.server.open_push_stream(sid, *p),
      };
      match res {
        Ok(()) => {
          self.todo[side].remove(i);
          return true;
        }
        Err(Error::WouldBlock) => {}
        Err(e) => {
          // The stream is gone: the peer cancelled it. An honest server cancels a
          // push it can no longer fulfil.
          self.todo[side].retain(|a| a.stream() != id);
          if side == SERVER
            && let Some(&p) = self.push_of_sid.get(&id)
          {
            if let Some(x) = self.pushes.get_mut(&p) {
              x.cancelled = true;
            }
            let _ = self.server.cancel_push(p);
          } else if side == SERVER {
            let cancelled = self.exchanges.get(&id).is_some_and(|x| x.cancelled);
            assert!(
              cancelled,
              "seed {}: server send on live stream {id} refused: {e:?}",
              self.seed
            );
          } else {
            panic!(
              "seed {}: client send on stream {id} refused: {e:?}",
              self.seed
            );
          }
          return true;
        }
      }
    }
    false
  }

  // Readers ---------------------------------------------------------------------

  fn take(&mut self, side: usize, id: u64, recs: Vec<Rec>) {
    for rec in recs {
      if let Rec::End(r) = rec {
        self.end(side, id, r);
        continue;
      }
      if side == SERVER {
        if let Some(x) = self.exchanges.get_mut(&id) {
          x.srv_got.apply(rec);
        }
      } else if let Some(x) = self.exchanges.get_mut(&id) {
        x.cli_got.apply(rec);
      } else {
        let p = self
          .client
          .push_id_of(StreamId::new(id))
          .or_else(|| self.push_of_sid.get(&id).copied())
          .unwrap_or_else(|| panic!("seed {}: frames on stream {id} with no push", self.seed));
        if let Some(x) = self.pushes.get_mut(&p) {
          x.got.apply(rec);
        }
      }
    }
  }

  fn end(&mut self, side: usize, id: u64, r: Result<(), Error>) {
    let seed = self.seed;
    if side == SERVER {
      let Some(x) = self.exchanges.get_mut(&id) else {
        return;
      };
      match r {
        Ok(()) => {
          x.srv_whole = true;
          if !x.cancelled {
            self.answer(id);
          }
        }
        Err(e) => assert!(
          x.cancelled,
          "seed {seed}: server refuses the honest end of {id}: {e:?}"
        ),
      }
      return;
    }
    if let Some(x) = self.exchanges.get_mut(&id) {
      match r {
        Ok(()) => x.cli_whole = true,
        Err(e) => assert!(
          x.cancelled,
          "seed {seed}: client refuses the honest end of {id}: {e:?}"
        ),
      }
    } else if let Some(&p) = self.push_of_sid.get(&id)
      && let Some(x) = self.pushes.get_mut(&p)
    {
      match r {
        Ok(()) => x.whole = true,
        Err(e) => assert!(
          x.cancelled,
          "seed {seed}: client refuses the honest end of push {p}: {e:?}"
        ),
      }
    }
  }

  fn pending(&self, side: usize) -> Vec<u64> {
    self
      .ctx
      .wire
      .halves
      .iter()
      .filter(|((from, id), h)| {
        // Each side opens its control stream first.
        let held_back = self.late_control && matches!(id, 2 | 3);
        *from == 1 - side && !h.done && !held_back
      })
      .filter(|(_, h)| !h.buf.is_empty() || h.fin || h.reset.is_some())
      .map(|(&(_, id), _)| id)
      .collect()
  }

  fn net_one(&mut self, side: usize, id: u64) -> bool {
    let (recs, moved) = if side == CLIENT {
      deliver(
        &mut self.client,
        side,
        id,
        &mut self.ctx,
        &mut self.scratch[side],
      )
    } else {
      deliver(
        &mut self.server,
        side,
        id,
        &mut self.ctx,
        &mut self.scratch[side],
      )
    };
    self.take(side, id, recs);
    moved
  }

  fn net(&mut self) -> bool {
    let side = self.ctx.rng.below(2);
    let ids = self.pending(side);
    if ids.is_empty() {
      return false;
    }
    let id = self.ctx.rng.pick(&ids);
    let moved = self.net_one(side, id);
    self.deliver_stops() || moved
  }

  /// Notifies a sender whose outbound half received `STOP_SENDING`, so its application
  /// abandons the stream through `reset_stream`.
  fn deliver_stops(&mut self) -> bool {
    let calm = self.ctx.calm;
    let keys: Vec<(usize, u64)> = self
      .ctx
      .wire
      .halves
      .iter()
      .filter(|(_, h)| h.stop_code.is_some() && !h.stop_told)
      .map(|(&k, _)| k)
      .collect();
    let mut moved = false;
    for (from, id) in keys {
      if !calm && !self.ctx.rng.chance(1, 4) {
        continue;
      }
      let Some(code) = self.ctx.wire.halves.get_mut(&(from, id)).and_then(|h| {
        h.stop_told = true;
        h.stop_code
      }) else {
        continue;
      };
      moved = true;
      self.todo[from].retain(|a| a.stream() != id);
      if from == SERVER {
        if let Some(&p) = self.push_of_sid.get(&id) {
          if let Some(x) = self.pushes.get_mut(&p) {
            x.cancelled = true;
          }
        } else if let Some(x) = self.exchanges.get_mut(&id) {
          x.cancelled = true;
        }
        self.server.reset_stream(StreamId::new(id), code);
      } else {
        if let Some(x) = self.exchanges.get_mut(&id) {
          x.cancelled = true;
        }
        self.client.reset_stream(StreamId::new(id), code);
      }
      self.note_reset(from);
    }
    moved
  }

  /// Keeps unpolled local resets below the documented 4-slot `pending_resets` bound.
  fn note_reset(&mut self, side: usize) {
    self.ctx.unpolled_resets[side] += 1;
    let mut guard = 0;
    while self.ctx.unpolled_resets[side] >= 2 && guard < 64 {
      if !self.out(side) {
        self.ctx.unpolled_resets[side] = 0;
        break;
      }
      guard += 1;
    }
  }

  fn out(&mut self, side: usize) -> bool {
    let whole = self.ctx.calm || self.whole[side];
    if side == CLIENT {
      write_one(&mut self.client, side, whole, &mut self.ctx)
    } else {
      write_one(&mut self.server, side, whole, &mut self.ctx)
    }
  }

  fn events(&mut self) -> bool {
    let mut any = false;
    for side in [CLIENT, SERVER] {
      let (unblocked, cancels) = if side == CLIENT {
        events(&mut self.client, side)
      } else {
        events(&mut self.server, side)
      };
      for p in cancels {
        any = true;
        if side == CLIENT
          && let Some(x) = self.pushes.get_mut(&p)
        {
          x.cancelled = true;
        }
      }
      for id in unblocked {
        any = true;
        let recs = if side == CLIENT {
          replay(&mut self.client, side, id, &mut self.scratch[side])
        } else {
          replay(&mut self.server, side, id, &mut self.scratch[side])
        };
        self.take(side, id, recs);
      }
    }
    any
  }

  // The run ---------------------------------------------------------------------

  fn step(&mut self) {
    match self.ctx.rng.below(16) {
      0 | 1 => self.new_request(),
      2 if self.ctx.rng.chance(1, 4) => self.cancel_request(),
      3 => self.client_push_ops(),
      4 | 5 => {
        let side = self.ctx.rng.below(2);
        let _ = self.app(side);
      }
      6..=8 => {
        let side = self.ctx.rng.below(2);
        for _ in 0..self.ctx.rng.pick(&[1, 1, 2, 40]) {
          let _ = self.out(side);
        }
      }
      _ => {
        for _ in 0..self.ctx.rng.pick(&[1, 2, 8]) {
          let _ = self.net();
        }
      }
    }
    let _ = self.events();
  }

  fn settle(&mut self) {
    self.ctx.calm = true;
    for _ in 0..SETTLE_ROUNDS {
      let mut moved = false;
      for side in [CLIENT, SERVER] {
        while self.app(side) {
          moved = true;
        }
        let mut n = 0;
        while self.out(side) {
          moved = true;
          n += 1;
          assert!(n < 100_000, "seed {}: poll_transmit never ends", self.seed);
        }
      }
      for side in [CLIENT, SERVER] {
        for id in self.pending(side) {
          while self.net_one(side, id) {
            moved = true;
          }
        }
      }
      moved |= self.deliver_stops();
      moved |= self.events();
      if !moved {
        return;
      }
    }
    panic!("seed {}: never settles", self.seed);
  }

  fn goaway(&mut self) {
    let _ = self.server.goaway().expect("server goaway");
    let _ = self.client.goaway().expect("client goaway");
  }

  fn check(&mut self) {
    let seed = self.seed;
    for (id, x) in &self.exchanges {
      if x.cancelled {
        continue;
      }
      assert!(x.srv_whole, "seed {seed}: request {id} never arrived whole");
      assert_eq!(x.srv_got, x.sent, "seed {seed}: request {id} differs");
      assert!(x.cli_whole, "seed {seed}: answer {id} never arrived whole");
      assert_eq!(
        Some(&x.cli_got),
        x.answer.as_ref(),
        "seed {seed}: answer {id} differs"
      );
    }
    for (p, x) in &self.pushes {
      if x.cancelled {
        continue;
      }
      assert!(x.whole, "seed {seed}: push {p} never arrived whole");
      assert_eq!(x.got, x.answer, "seed {seed}: push {p} differs");
    }
    assert_eq!(self.client.qpack_blocked_streams(), 0, "seed {seed}");
    assert_eq!(self.server.qpack_blocked_streams(), 0, "seed {seed}");
    assert!(
      self.client.poll_transmit().is_none(),
      "seed {seed}: client transmit left"
    );
    assert!(
      self.server.poll_transmit().is_none(),
      "seed {seed}: server transmit left"
    );
    // A stream the core still holds answers a late local reset with an abort to send;
    // a stream it has let go of does not.
    let mut ids: Vec<u64> = self.exchanges.keys().copied().collect();
    ids.extend(self.pushes.values().map(|x| x.sid));
    for id in ids {
      self.client.reset_stream(StreamId::new(id), CANCELLED);
      assert!(
        self.client.poll_transmit().is_none(),
        "seed {seed}: the client still holds stream {id}"
      );
      self.server.reset_stream(StreamId::new(id), CANCELLED);
      assert!(
        self.server.poll_transmit().is_none(),
        "seed {seed}: the server still holds stream {id}"
      );
    }
    let _ = self.events();
  }
}

fn run(seed: u64, dynamic: bool) {
  let mut sim = Sim::new(seed, dynamic);
  if sim.ctx.rng.chance(3, 4) {
    let _ = sim.client.set_max_push_id(sim.ctx.rng.pick(&[0, 3, 7]));
  }
  let steps = 40 + sim.ctx.rng.below(usize::try_from(MAX_STEPS).unwrap());
  for _ in 0..steps {
    sim.step();
  }
  sim.settle();
  sim.goaway();
  sim.settle();
  sim.check();
}

/// The packets with the SETTINGS of both sides are lost for a long time: everything else goes
/// on, and when they come nothing breaks.
#[test]
fn honest_traffic_before_the_settings_ends_whole_and_holds_nothing() {
  for dynamic in [false, true] {
    let mut sim = Sim::new(7, dynamic);
    sim.late_control = true;
    sim.most = EARLY_EXCHANGES;
    while sim.exchanges.len() < EARLY_EXCHANGES {
      sim.ctx.calm = false;
      for _ in 0..200 {
        sim.step();
      }
      sim.settle();
    }
    assert!(sim.client.peer_settings().is_none());
    assert!(sim.server.peer_settings().is_none());
    let whole = |sim: &Sim| {
      sim
        .exchanges
        .values()
        .filter(|x| !x.cancelled)
        .inspect(|x| assert!(x.srv_whole && x.cli_whole))
        .count()
    };
    assert!(whole(&sim) > EARLY_EXCHANGES / 4, "most are not cancelled");
    // The control streams come at last.
    sim.late_control = false;
    sim.ctx.calm = false;
    sim.most += 48;
    for _ in 0..MAX_STEPS {
      sim.step();
    }
    sim.settle();
    assert!(sim.client.peer_settings().is_some());
    assert!(sim.server.peer_settings().is_some());
    sim.goaway();
    sim.settle();
    sim.check();
  }
}

#[test]
fn honest_traffic_with_static_qpack_ends_whole_and_holds_nothing() {
  for seed in 0..SEEDS {
    run(seed, false);
  }
}

#[test]
fn honest_traffic_with_dynamic_qpack_ends_whole_and_holds_nothing() {
  for seed in 0..SEEDS {
    run(seed, true);
  }
}
