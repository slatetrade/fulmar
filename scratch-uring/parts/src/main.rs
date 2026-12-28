//! What the parts of a server cost without a driver around them: a TLS connection in
//! memory, a sealed record, a request of HTTP/1.1 and one of HTTP/2 through the engines.

use std::{
  alloc::{GlobalAlloc, Layout, System},
  hint::black_box,
  io::IoSlice,
  mem::size_of,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed},
  },
  time::{Duration, Instant},
};

use fulmar_h1::engine as h1;
use fulmar_h2::{Options, engine as h2, proto};
use fulmar_proto::{BodyLength, HeadBuilder, Limits, ResponseHead, StatusCode, Timeouts, Version};
use fulmar_tls::{
  RecordIo, RxEvent, VecRx, default_client_config, default_provider,
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::WebPkiServerVerifier,
    crypto::Identity,
    pki_types::{PrivateKeyDer, ServerName},
  },
  sealed_capacity, server_config_builder,
};

// ------------------------------------------------------------------ allocations

struct Counting;

static ON: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicU64 = AtomicU64::new(0);
static ASKED: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicI64 = AtomicI64::new(0);

// SAFETY: it hands everything on to the system's allocator.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    if ON.load(Relaxed) {
      COUNT.fetch_add(1, Relaxed);
      ASKED.fetch_add(layout.size() as u64, Relaxed);
      LIVE.fetch_add(layout.size() as i64, Relaxed);
    }
    // SAFETY: the caller's.
    unsafe { System.alloc(layout) }
  }
  unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
    if ON.load(Relaxed) {
      LIVE.fetch_sub(layout.size() as i64, Relaxed);
    }
    // SAFETY: the caller's.
    unsafe { System.dealloc(at, layout) }
  }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Runs a step of the server: its time and its allocations count.
fn mine<R>(spent: &mut Duration, step: impl FnOnce() -> R) -> R {
  ON.store(true, Relaxed);
  let start = Instant::now();
  let result = step();
  *spent += start.elapsed();
  ON.store(false, Relaxed);
  result
}

fn counted() -> (u64, u64, i64) {
  (COUNT.swap(0, Relaxed), ASKED.swap(0, Relaxed), LIVE.swap(0, Relaxed))
}

/// Everything that `malloc` has given out, also to C.
fn heap() -> usize {
  // SAFETY: the call has no conditions.
  let info = unsafe { libc::mallinfo2() };
  info.uordblks + info.hblkhd
}

// ------------------------------------------------------------------ TLS

fn configs() -> (Arc<ServerConfig>, Arc<ClientConfig>, ServerName<'static>) {
  const NAME: &str = "fulmar.example";
  let certified = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
  let key = PrivateKeyDer::from(certified.signing_key);
  let certificate = certified.cert.der().clone();
  let identity = Identity::from_cert_chain(vec![certificate.clone()]).unwrap();
  let server = server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), key)
    .unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(certificate).unwrap();
  let verifier = WebPkiServerVerifier::builder(Arc::new(roots), &default_provider()).build().unwrap();
  let mut client = ClientConfig::clone(&default_client_config().unwrap());
  client.dangerous().set_certificate_verifier(Arc::new(verifier));
  let name = ServerName::try_from(NAME).unwrap().to_owned();
  (Arc::new(server), Arc::new(client), name)
}

/// Opens everything that came. Says whether the handshake ended.
fn pump(io: &mut RecordIo, window: &mut VecRx, out: &mut Vec<u8>) -> bool {
  let mut established = false;
  loop {
    match io.process(window, out).unwrap() {
      RxEvent::Established => established = true,
      RxEvent::NeedInput(_) => return established,
      event => panic!("{event:?}"),
    }
  }
}

fn shake(
  server: &Arc<ServerConfig>,
  client: &Arc<ClientConfig>,
  name: &ServerName<'static>,
  spent: &mut Duration,
) -> (RecordIo, RecordIo) {
  let (mut to_server, mut to_client) = (Vec::with_capacity(8192), Vec::with_capacity(8192));
  let mut ours = mine(spent, || RecordIo::server(server).unwrap());
  let mut theirs = RecordIo::client(client, name.clone(), None, &mut to_server).unwrap();
  let (mut at_server, mut at_client) = (VecRx::new(), VecRx::new());
  let mut done = [false; 2];
  while done != [true; 2] || !to_server.is_empty() || !to_client.is_empty() {
    at_server.extend_from_slice(&to_server);
    to_server.clear();
    done[0] |= mine(spent, || pump(&mut ours, &mut at_server, &mut to_client));
    at_client.extend_from_slice(&to_client);
    to_client.clear();
    done[1] |= pump(&mut theirs, &mut at_client, &mut to_server);
  }
  (ours, theirs)
}

fn tls(provider: &str) {
  const CONNECTIONS: usize = 2000;
  let (server, client, name) = configs();
  let mut spent = Duration::ZERO;
  // The first ones fill the store of sessions and whatever is made only once.
  for _ in 0..300 {
    drop(shake(&server, &client, &name, &mut spent));
  }
  counted();
  let mut spent = Duration::ZERO;
  let before = heap();
  let mut ours = Vec::with_capacity(CONNECTIONS);
  let mut theirs = Vec::with_capacity(CONNECTIONS);
  for _ in 0..CONNECTIONS {
    let (our, their) = shake(&server, &client, &name, &mut spent);
    ours.push(our);
    theirs.push(their);
  }
  let (count, asked, live) = counted();
  let last = theirs.pop().unwrap();
  drop(theirs);
  let after = heap();
  let each = CONNECTIONS as f64;
  let suite = ours[0].as_tls().unwrap().outputs().negotiated_cipher_suite();
  println!("\n### TLS with {provider}, {:?}\n", suite.map(|suite| suite.suite()));
  println!("| Of a server's connection | |\n|---|---|");
  println!("| time of the handshake | {:.0} us |", spent.as_secs_f64() * 1e6 / each);
  println!("| allocations of the handshake | {:.0}, {:.0} bytes together |", count as f64 / each, asked as f64 / each);
  println!("| what it keeps, as Rust's allocator counts | {:.0} bytes |", live as f64 / each);
  println!("| what it keeps, as malloc counts, C included | {:.0} bytes |", (after - before) as f64 / each);

  println!("\n| Plaintext | On the wire | Sealed in turn for {CONNECTIONS} connections | For one alone | Allocations |");
  println!("|---|---|---|---|---|");
  let mut out = Vec::with_capacity(2 * sealed_capacity(16_000));
  for pieces in [vec![200], vec![1_000], vec![4_000], vec![16_000], vec![200; 20]] {
    let bytes: Vec<Vec<u8>> = pieces.iter().map(|len| vec![b'x'; *len]).collect();
    let slices: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let mut all = Duration::MAX;
    let mut alone = Duration::MAX;
    let mut wire = 0;
    counted();
    for _ in 0..9 {
      let mut spent = Duration::ZERO;
      mine(&mut spent, || {
        for io in &mut ours {
          out.clear();
          let _ = io.seal(&slices, &mut out).unwrap();
          black_box(out.as_slice());
        }
      });
      wire = out.len();
      all = all.min(spent);
      let mut spent = Duration::ZERO;
      mine(&mut spent, || {
        for _ in 0..CONNECTIONS {
          out.clear();
          let _ = ours[0].seal(&slices, &mut out).unwrap();
          black_box(out.as_slice());
        }
      });
      alone = alone.min(spent);
    }
    let (count, ..) = counted();
    let what = match pieces.len() {
      1 => format!("{}", pieces[0]),
      many => format!("{many} pieces of {}", pieces[0]),
    };
    println!("| {what} | {wire} | {:.0} ns | {:.0} ns | {count} |",
      all.as_secs_f64() * 1e9 / each, alone.as_secs_f64() * 1e9 / each);
  }

  // What a client says: small messages, each in a record of its own.
  let (mut our, mut their) = (ours.pop().unwrap(), last);
  println!("\n| Received | Opened |\n|---|---|");
  for len in [64, 1_000, 16_000] {
    let message = vec![b'y'; len];
    let mut best = Duration::MAX;
    let mut window = VecRx::new();
    let mut answer = Vec::new();
    for _ in 0..200 {
      let mut wire = Vec::new();
      for _ in 0..100 {
        let _ = their.seal(&[&message], &mut wire).unwrap();
      }
      window.extend_from_slice(&wire);
      let mut spent = Duration::ZERO;
      mine(&mut spent, || {
        loop {
          match our.process(&mut window, &mut answer).unwrap() {
            RxEvent::Plaintext => {
              let len = our.plaintext_len();
              black_box(our.plaintext_mut(&mut window));
              our.consume(&mut window, len).unwrap();
            }
            RxEvent::NeedInput(_) => break,
            event => panic!("{event:?}"),
          }
        }
      });
      best = best.min(spent);
    }
    println!("| {len} | {:.0} ns |", best.as_secs_f64() * 1e9 / 100.0);
  }
}

// ------------------------------------------------------------------ the engines

const BODY: &[u8] = &[b'b'; 400];
const DATE: &[u8; 29] = b"Mon, 28 Dec 2026 00:00:00 GMT";

fn http1() {
  let request = b"GET /v1/price?symbol=BTCUSDT HTTP/1.1\r\nhost: api.example.com\r\nuser-agent: probe/1.0\r\naccept: */*\r\n\r\n";
  let now = Instant::now();
  let mut server = h1::ServerConnection::new(&Limits::server(), &Timeouts::server(), now);
  let mut out = vec![0; 4096];
  let mut best = Duration::MAX;
  counted();
  for _ in 0..200 {
    let mut spent = Duration::ZERO;
    mine(&mut spent, || {
      for _ in 0..1000 {
        let step = server.handle(now, request).unwrap();
        assert_eq!(step.consumed(), request.len());
        let Some(h1::ServerEvent::Request(view)) = step.into_event() else { panic!("no request") };
        black_box((view.method(), view.target(), view.fields().count()));
        let fields: &[(&str, &[u8])] = &[("content-type", b"application/octet-stream")];
        let start = h1::ResponseStart::new(StatusCode::OK)
          .with_fields(fields.into())
          .with_body(BodyLength::Exact(BODY.len() as u64))
          .with_date(DATE);
        let mut len = server.respond(now, start, &mut out).unwrap();
        len += server.frame_data(BODY.len() as u64, &mut out[len..]).unwrap().prefix;
        out[len..len + BODY.len()].copy_from_slice(BODY);
        len += BODY.len();
        len += server.finish(now, h1::FieldList::default(), &mut out[len..]).unwrap();
        server.handle_sent(now, len, 0);
        black_box(&out[..len]);
      }
    });
    best = best.min(spent);
  }
  let (count, ..) = counted();
  println!("\n### The engine of HTTP/1.1\n\n{} bytes; a request and its answer of 400 bytes {:.0} ns, {} allocations in 200,000.",
    size_of::<h1::ServerConnection>(), best.as_secs_f64() * 1e9 / 1000.0, count);
}

type Body = &'static [u8];

/// Moves what one engine has to say into `wire`, as a driver copies it into a slot.
fn speak<Ro: h2::EngineRole>(engine: &mut h2::Engine<Ro, Body>, now: Instant, said: &mut u64, wire: &mut Vec<u8>) {
  loop {
    engine.fill(now);
    let mut slices = [IoSlice::new(&[]); 64];
    let count = engine.outbound().slices(&mut slices);
    let mut len = 0;
    for slice in &slices[..count] {
      wire.extend_from_slice(slice);
      len += slice.len();
    }
    if len == 0 {
      return;
    }
    engine.taken(len).unwrap();
    *said += len as u64;
    engine.written(now, *said, *said);
  }
}

fn http2(streams: usize, vectored: bool) {
  let now = Instant::now();
  let mut server = h2::Engine::<h2::Server, Body>::new(&Options::server(), now).unwrap();
  let mut client = h2::Engine::<h2::Client, Body>::new(&Options::client(), now).unwrap();
  server.set_vectored(vectored);
  server.set_date(*DATE);
  let (mut to_server, mut to_client) = (Vec::with_capacity(1 << 20), Vec::with_capacity(1 << 20));
  let (mut said, mut asked) = (0, 0);
  let mut keys = Vec::with_capacity(256);
  let mut best = Duration::MAX;
  let rounds = if streams == 1 { 20_000 } else { 2_000 };
  for round in 0..rounds {
    if round == rounds / 2 {
      counted();
    }
    if round > 2 {
      for _ in 0..streams {
        let mut head = HeadBuilder::new(Version::H2);
        head.method(b"GET");
        head.scheme(b"https");
        head.authority(b"api.example.com");
        head.path(b"/v1/price?symbol=BTCUSDT");
        head.field(b"user-agent", b"probe/1.0", false);
        head.field(b"accept", b"*/*", false);
        let head = head.take_request().unwrap();
        client.request(now, head, BodyLength::Exact(0), true, h2::RequestSettings::default()).unwrap();
      }
    }
    speak(&mut client, now, &mut asked, &mut to_server);
    let mut spent = Duration::ZERO;
    mine(&mut spent, || {
      server
        .receive(now, &to_server, |event| {
          if let h2::Inbound::Request(mut request) = event {
            black_box(request.head().map(|head| head.path().len()));
            keys.push(request.key());
          }
        })
        .unwrap();
      for key in keys.drain(..) {
        let mut head = ResponseHead::new(StatusCode::OK);
        head.fields_mut().append("content-type", "application/octet-stream").unwrap();
        server.respond(now, key, head, BodyLength::Exact(BODY.len() as u64), false).unwrap();
        server.send(now, key, BODY).unwrap();
        server.finish(now, key, None).unwrap();
        server.release(now, key);
      }
      speak(&mut server, now, &mut said, &mut to_client);
    });
    to_server.clear();
    if round > rounds / 2 {
      best = best.min(spent);
    }
    let mut ended = Vec::new();
    client
      .receive(now, &to_client, |event| {
        if let h2::Inbound::Data(data) = event {
          ended.push((data.key(), data.payload().len(), data.is_end()));
        }
      })
      .unwrap();
    to_client.clear();
    let answers = ended.iter().filter(|(.., end)| *end).count();
    assert!(round <= 2 || answers == streams, "{answers} answers in round {round}");
    for (key, len, end) in ended {
      client.consumed(now, key, len, true);
      if end {
        client.release(now, key);
      }
    }
  }
  let (count, asked, _) = counted();
  let each = (rounds / 2 * streams) as f64;
  println!("| {streams} | {} | {:.0} ns | {:.2} | {:.0} |", if vectored { "in slices" } else { "in one piece" },
    best.as_secs_f64() * 1e9 / streams as f64, count as f64 / each, asked as f64 / each);
}

fn sizes() {
  println!("\n### Memory of an HTTP/2 connection\n");
  println!("The engine itself: {} bytes. What the core can need:\n", size_of::<h2::Engine<h2::Server, Body>>());
  println!("| Streams | List of fields | Tables | Own octets | Reserved |\n|---|---|---|---|---|");
  for (streams, list, table, own) in [(128, 65_536, 4096, 65_536), (100, 16_384, 4096, 16_384), (100, 8_192, 4096, 16_384), (32, 8_192, 4096, 8_192)] {
    let limits = proto::Limits::for_server()
      .with_max_concurrent_streams(streams)
      .with_max_header_list_size(list)
      .with_header_table_size(table)
      .with_encoder_table_size(table)
      .with_max_outbound_octets(own);
    let limits = if list == 65_536 { limits } else { limits.with_max_header_block_bytes(list as usize).unwrap() };
    let reserved = limits.max_memory::<proto::Server>();
    println!("| {streams} | {list} | {table} | {own} | {} bytes in {} pieces |", reserved.octets(), reserved.pieces());
  }
}

fn main() {
  match std::env::args().nth(1).as_deref() {
    Some("h2") => return http2(100, true),
    Some("h1") => return http1(),
    _ => {}
  }
  tls(if cfg!(feature = "aws") { "aws-lc-rs" } else { "ring" });
  if cfg!(feature = "aws") {
    http1();
    println!("\n### The engine of HTTP/2\n\n| Requests at once | Output | A request and its answer of 400 bytes | Allocations | Bytes asked for |\n|---|---|---|---|---|");
    for streams in [1, 10, 100] {
      http2(streams, true);
    }
    http2(100, false);
    sizes();
  }
}
