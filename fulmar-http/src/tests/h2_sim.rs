//! Paused-clock HTTP/2 + HTTP/1.1 client, pool, retry, limits, and proxy tests over `http-sim`.

use crate::{
  AcceptorOptions, Body, BodyLength, ClientOptions, ConnectInfo, DialOptions, Error, ErrorKind,
  Exchange, Limit, Limits, Origin, Phase, PoolLimits, Request, Response, RetryClass, SendError,
  ServeOptions, ServerOptions, StatusCode, Timeouts, Version,
  client::Client,
  http1::{Connector, Http},
  server::{AcceptSource, Incoming, serve_with},
};
use agnostic_lite::tokio::TokioRuntime;
use fulmar_h2::{
  H2,
  proto::{H2Error, Limits as H2Limits, StreamId},
};
use fulmar_net::{ClientPool, Dialer, Forward, LazyTimer, NetStream};
use futures_util::future::{join_all, poll_fn};
use http_sim::{
  End, Plan, Side,
  h2::{H2Server, PeerEvent, ScriptControl, raw_goaway},
  link,
};
use std::{
  collections::{HashMap, VecDeque},
  future::{Future, pending},
  io,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
  time::Duration,
};
use tokio::sync::oneshot;

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = <TokioNet as agnostic_net::Net>::TcpStream;

type DialFuture = Pin<Box<dyn Future<Output = Result<NetStream<TokioTcp>, Error>> + Send>>;
type DialFn = Arc<dyn Fn(Origin, Vec<Version>) -> DialFuture + Send + Sync>;

/// Simulated [`Connector`] invoking a user-supplied async factory for each dial and recording
/// counts and offered ALPN lists.
#[derive(Clone)]
pub(super) struct SimConnector {
  dials: Arc<AtomicUsize>,
  offered: Arc<Mutex<Vec<Vec<Version>>>>,
  dial_fn: DialFn,
}

impl SimConnector {
  pub(super) fn new(
    f: impl Fn(Origin, Vec<Version>) -> DialFuture + Send + Sync + 'static,
  ) -> Self {
    Self {
      dials: Arc::new(AtomicUsize::new(0)),
      offered: Arc::new(Mutex::new(Vec::new())),
      dial_fn: Arc::new(f),
    }
  }

  fn dials(&self) -> Arc<AtomicUsize> {
    Arc::clone(&self.dials)
  }

  fn offered(&self) -> Arc<Mutex<Vec<Vec<Version>>>> {
    Arc::clone(&self.offered)
  }
}

impl Connector<TokioNet> for SimConnector {
  async fn dial(&self, origin: &Origin, alpn: &[Version]) -> Result<NetStream<TokioTcp>, Error> {
    self.dials.fetch_add(1, Ordering::SeqCst);
    self.offered.lock().unwrap().push(alpn.to_vec());
    (self.dial_fn)(origin.clone(), alpn.to_vec()).await
  }

  async fn dial_forward(&self, _origin: &Origin) -> Result<Option<Forward<TokioNet>>, Error> {
    Ok(None)
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn is_proxied(&self, _to: &Origin) -> bool {
    false
  }
}

fn plain_options() -> ClientOptions {
  #[cfg(feature = "decompress")]
  {
    ClientOptions::new().with_decompress(false)
  }
  #[cfg(not(feature = "decompress"))]
  {
    ClientOptions::new()
  }
}

fn make_client(
  connector: SimConnector,
  options: ClientOptions,
) -> (Client<Http<TokioNet, SimConnector>>, Arc<AtomicUsize>) {
  make_client_with(connector, options, |http| http)
}

/// As [`make_client`], with `more` in the protocol.
pub(super) fn make_client_with(
  connector: SimConnector,
  options: ClientOptions,
  more: impl FnOnce(Http<TokioNet, SimConnector>) -> Http<TokioNet, SimConnector>,
) -> (Client<Http<TokioNet, SimConnector>>, Arc<AtomicUsize>) {
  let dials = connector.dials();
  let split = options.validate_and_split().unwrap();
  let dummy_dialer = Dialer::<TokioNet>::new(DialOptions::new()).unwrap();
  let h2 = H2::new(dummy_dialer, split.h2).unwrap();
  let proto = Http::with_connector(
    connector,
    h2,
    split.limits,
    split.timeouts,
    split.config.versions,
    split.h2_prior_knowledge,
  );
  let pool = ClientPool::new(more(proto), split.pool, &split.timeouts);
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  crate::http1::offer_late_to(&pool);
  (Client::new(pool, split.config), dials)
}

pub(super) fn boxed_with_version(end: End, version: Option<Version>) -> NetStream<TokioTcp> {
  let mut info = ConnectInfo::new(None);
  if let Some(v) = version {
    info = info.with_version(v);
  }
  NetStream::<TokioTcp>::boxed(end, info)
}

fn ok_h1(body: &str, close: bool) -> Vec<u8> {
  let conn = if close { "connection: close\r\n" } else { "" };
  format!(
    "HTTP/1.1 200 OK\r\n{conn}content-length: {}\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

/// Deterministic SplitMix64 PRNG for seeded randomized tests.
struct Rng(u64);

impl Rng {
  fn new(seed: u64) -> Self {
    Self(seed ^ 0x9E37_79B9_7F4A_7C15)
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }

  fn next_bool(&mut self) -> bool {
    (self.next_u64() & 1) == 1
  }
}

/// Spawns a simple bare `H2Server` that answers every completed stream with `200 OK` and its path.
pub(super) fn spawn_h2_echo_server(end: End, max_streams: u32) -> tokio::task::JoinHandle<()> {
  tokio::spawn(async move {
    let mut server = H2Server::with_limits(
      end,
      H2Limits::for_server().with_max_concurrent_streams(max_streams),
    );
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = peer
            .stream(sid)
            .and_then(|s| s.path())
            .unwrap_or("/")
            .as_bytes()
            .to_vec();
          let _ = peer.send_response(sid, 200, &[], path, None);
        }
        ScriptControl::Continue
      })
      .await;
  })
}

/// Spawns a simple H1 server over an `End` answering up to `max_reqs` requests (closing on the
/// last one if `close_last` is true).
fn spawn_h1_echo_server(
  end: End,
  max_reqs: usize,
  close_last: bool,
  seen: Option<Arc<Mutex<HashMap<String, usize>>>>,
) -> tokio::task::JoinHandle<()> {
  tokio::spawn(async move {
    use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut sock = end;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    for req_idx in 0..max_reqs {
      let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break Some(pos + 4);
        }
        match sock.read(&mut tmp).await {
          Ok(0) | Err(_) => break None,
          Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
      };
      let Some(head_end) = head_end else {
        break;
      };
      let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
      let content_len: usize = head_str
        .lines()
        .skip(1)
        .find_map(|line| {
          let (k, v) = line.split_once(':')?;
          k.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse().ok())
            .flatten()
        })
        .unwrap_or(0);
      while buf.len() < head_end + content_len {
        match sock.read(&mut tmp).await {
          Ok(0) | Err(_) => return,
          Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
      }
      let first = head_str.lines().next().unwrap_or("");
      let path = first.split_whitespace().nth(1).unwrap_or("/").to_owned();
      if let Some(seen_map) = &seen {
        *seen_map.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
      }
      buf.drain(..head_end + content_len);
      let is_last = close_last && req_idx + 1 == max_reqs;
      let reply = ok_h1(&path, is_last);
      if sock.write_all(&reply).await.is_err() || sock.flush().await.is_err() {
        break;
      }
      if is_last {
        let _ = sock.close().await;
        break;
      }
    }
  })
}

async fn settle() {
  for _ in 0..64 {
    tokio::task::yield_now().await;
  }
}

async fn recv_opt(rx: &mut Option<oneshot::Receiver<()>>) {
  match rx.as_mut() {
    Some(r) => {
      let _ = r.await;
    }
    None => pending::<()>().await,
  }
}

#[tokio::test(start_paused = true)]
async fn one_dial_for_an_origin_that_nobody_knows() {
  // 1. HTTP/2 origin: 100 concurrent requests -> exactly 1 handshake, all 100 served on it.
  {
    let dial_delay = Duration::from_millis(10);
    let seed = Arc::new(AtomicUsize::new(1));
    let connector = SimConnector::new(move |_origin, alpn| {
      assert_eq!(alpn, [Version::H2, Version::Http11]);
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      Box::pin(async move {
        tokio::time::sleep(dial_delay).await;
        let (c, srv) = link(s, Plan::new());
        drop(spawn_h2_echo_server(srv, 128));
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });
    let (client, dials) = make_client(connector, plain_options());
    let client = Arc::new(client);

    let mut tasks = Vec::with_capacity(100);
    for i in 0..100usize {
      let c = Arc::clone(&client);
      tasks.push(tokio::spawn(async move {
        let path = format!("/h2/{i}");
        let resp = c
          .send_request(Request::get(&format!("https://h{path}")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
      }));
    }
    for task in tasks {
      task.await.unwrap();
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
  }

  // 2. HTTP/1.1 origin: 100 concurrent requests, 10 ms dial delay, 50 ms per response,
  //    max_connections_per_origin(100): first dial discovers H1 (10 ms), then remaining 99 dial
  //    in parallel (10 ms), so NO request waits for more than 2 dials (<= 20 ms dial wait + 50 ms
  //    answer = 70 ms total)!
  {
    let dial_delay = Duration::from_millis(10);
    let seed = Arc::new(AtomicUsize::new(100));
    let connector = SimConnector::new(move |_origin, _alpn| {
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      Box::pin(async move {
        tokio::time::sleep(dial_delay).await;
        let (c, srv) = link(
          s,
          Plan::new().with_delays(Duration::from_millis(50)..Duration::from_millis(51)),
        );
        drop(spawn_h1_echo_server(srv, 4, false, None));
        Ok(boxed_with_version(c, Some(Version::Http11)))
      })
    });
    let opts = plain_options().with_pool(
      PoolLimits::default()
        .with_max_connections_per_origin(100)
        .with_max_connections(100),
    );
    let (client, dials) = make_client(connector, opts);
    let client = Arc::new(client);
    let t0 = LazyTimer::<TokioRuntime>::now();

    let mut tasks = Vec::with_capacity(100);
    for i in 0..100usize {
      let c = Arc::clone(&client);
      tasks.push(tokio::spawn(async move {
        let path = format!("/h1/{i}");
        let resp = c
          .send_request(Request::get(&format!("https://h{path}")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
        LazyTimer::<TokioRuntime>::now().duration_since(t0)
      }));
    }
    let mut max_elapsed = Duration::ZERO;
    for task in tasks {
      max_elapsed = max_elapsed.max(task.await.unwrap());
    }
    assert_eq!(dials.load(Ordering::SeqCst), 100);
    // 1st dial (10 ms) + parallel 2nd wave of dials (10 ms) + 2*50 ms link RTT = ~120 ms,
    // strictly proving nobody waited for a 3rd sequential dial!
    assert!(
      max_elapsed <= Duration::from_millis(150),
      "requests serialized across more than two dials: max_elapsed={max_elapsed:?}"
    );
  }

  // 3. First dial fails: all 100 hear the error once, with exactly 1 dial.
  {
    let connector = SimConnector::new(move |_origin, _alpn| {
      Box::pin(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed))
      })
    });
    let (client, dials) = make_client(connector, plain_options());
    let client = Arc::new(client);

    let mut tasks = Vec::with_capacity(100);
    for i in 0..100usize {
      let c = Arc::clone(&client);
      tasks.push(tokio::spawn(async move {
        let err = c
          .send_request(Request::get(&format!("https://h/fail/{i}")).unwrap())
          .await
          .unwrap_err();
        assert_eq!(err.error().kind(), ErrorKind::Connect);
        assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      }));
    }
    for task in tasks {
      task.await.unwrap();
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
  }
}

/// Every caller waits for 80 ms, and that is less than a connection takes. A dial outlives its
/// request, so only the first few of 100 go without an answer.
#[tokio::test(start_paused = true)]
async fn callers_who_wait_for_less_than_a_connection_takes() {
  const fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
  }
  // How long a connection takes, whether the first dial hangs because its first packet is lost, how
  // long it is until the next caller comes, and how many go without an answer.
  for (takes, the_first_hangs, gap, lost) in [
    (5, true, 4, 3),
    // As across an ocean, and so that nothing else happens in the moment when it is there.
    (102, false, 4, 7),
    (102, false, 50, 2),
    // The next one comes when the one before it has gone.
    (102, false, 0, 2),
  ] {
    for version in [Version::Http11, Version::H2] {
      let label = format!("{version:?}, {takes} ms, one each {gap} ms");
      let begun = AtomicUsize::new(0);
      let connector = SimConnector::new(move |_to, _alpn| {
        let number = begun.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
          if the_first_hangs && number == 0 {
            pending::<()>().await;
          }
          tokio::time::sleep(ms(takes)).await;
          let (client, server) = link(number as u64, Plan::new());
          drop(match version {
            Version::H2 => spawn_h2_echo_server(server, 100),
            _ => spawn_h1_echo_server(server, 100, false, None),
          });
          Ok(boxed_with_version(client, Some(version)))
        })
      });
      let options = plain_options().with_total_timeout(ms(80));
      let (client, _) = make_client(connector, options);
      // Whoever has an answer reads it to its end. Over HTTP/1.1 the connection is free only then.
      let call = async || {
        let request = Request::get("https://far.example/").unwrap();
        let answer = client.send_request(request).await?;
        assert_eq!(answer.into_body().collect(64).await.unwrap(), &b"/"[..]);
        Ok::<(), SendError>(())
      };
      let answers = if gap == 0 {
        let mut answers = Vec::new();
        for _ in 0..100 {
          answers.push(call().await);
        }
        answers
      } else {
        let callers = (0..100).map(|caller| {
          let call = &call;
          async move {
            tokio::time::sleep(ms(caller * gap)).await;
            call().await
          }
        });
        join_all(callers).await
      };
      for (caller, answer) in answers.into_iter().enumerate() {
        match answer {
          Ok(()) => assert!(caller >= lost, "{label}: {caller}"),
          Err(failed) => {
            assert!(caller < lost, "{label}: {caller}, {failed:?}");
            let (error, request) = failed.into_parts();
            assert_eq!(error.kind(), ErrorKind::Timeout(Phase::Total), "{label}");
            assert_eq!(error.retry_class(), RetryClass::Unprocessed, "{label}");
            assert!(request.is_some(), "{label}: nothing of it was sent");
          }
        }
      }
    }
  }
}

#[tokio::test(start_paused = true)]
async fn a_version_that_changes() {
  // Part A: graceful transitions (GOAWAY on H2, `connection: close` on H1) across 10 flips ->
  // every single request succeeds, first new dial brings the new version into use, stats() all 0.
  {
    let is_h2 = Arc::new(AtomicBool::new(true));
    let active_h2_goaway: Arc<Mutex<Vec<oneshot::Sender<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let h1_close_flag = Arc::new(AtomicBool::new(false));
    let seed = Arc::new(AtomicUsize::new(2000));
    let versions_dialed = Arc::new(Mutex::new(Vec::<Version>::new()));

    let is_h2_c = Arc::clone(&is_h2);
    let goaways_c = Arc::clone(&active_h2_goaway);
    let h1_close_c = Arc::clone(&h1_close_flag);
    let versions_c = Arc::clone(&versions_dialed);

    let connector = SimConnector::new(move |_origin, _alpn| {
      let use_h2 = is_h2_c.load(Ordering::SeqCst);
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      let goaways = Arc::clone(&goaways_c);
      let h1_close = Arc::clone(&h1_close_c);
      let versions = Arc::clone(&versions_c);
      Box::pin(async move {
        let (c, srv) = link(s, Plan::new());
        if use_h2 {
          versions.lock().unwrap().push(Version::H2);
          let (tx, mut rx) = oneshot::channel::<()>();
          goaways.lock().unwrap().push(tx);
          tokio::spawn(async move {
            let mut server =
              H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(128));
            let mut sent_goaway = false;
            loop {
              tokio::select! {
                _ = &mut rx, if !sent_goaway => {
                  sent_goaway = true;
                  let _ = server.send_goaway(H2Error::NoError, b"flip");
                  let _ = server.flush().await;
                }
                events = server.next_events() => {
                  if events.is_empty() {
                    break;
                  }
                  for ev in events {
                    if let PeerEvent::StreamEnded(sid) = ev {
                      let path = server
                        .stream(sid)
                        .and_then(|s| s.path())
                        .unwrap_or("/")
                        .as_bytes()
                        .to_vec();
                      let _ = server.send_response(sid, 200, &[], path, None);
                    }
                  }
                  let _ = server.flush().await;
                }
              }
            }
          });
          Ok(boxed_with_version(c, Some(Version::H2)))
        } else {
          versions.lock().unwrap().push(Version::Http11);
          tokio::spawn(async move {
            use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut sock = srv;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
              let head_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                  break Some(pos + 4);
                }
                match sock.read(&mut tmp).await {
                  Ok(0) | Err(_) => break None,
                  Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
              };
              let Some(head_end) = head_end else { break };
              let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
              let cl: usize = head_str
                .lines()
                .skip(1)
                .find_map(|l| {
                  let (k, v) = l.split_once(':')?;
                  k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())
                    .flatten()
                })
                .unwrap_or(0);
              while buf.len() < head_end + cl {
                match sock.read(&mut tmp).await {
                  Ok(0) | Err(_) => return,
                  Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
              }
              let path = head_str
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_owned();
              buf.drain(..head_end + cl);
              let close = h1_close.load(Ordering::SeqCst);
              let reply = ok_h1(&path, close);
              if sock.write_all(&reply).await.is_err() || sock.flush().await.is_err() {
                break;
              }
              if close {
                let _ = sock.close().await;
                break;
              }
            }
          });
          Ok(boxed_with_version(c, Some(Version::Http11)))
        }
      })
    });

    let opts = plain_options().with_pool(PoolLimits::default().with_max_connections_per_origin(4));
    let (client, _dials) = make_client(connector, opts);
    let client = Arc::new(client);
    let mut rng = Rng::new(0xA1B2_C3D4);
    let mut req_id = 0usize;

    for flip in 0..10usize {
      let mut batch = Vec::new();
      for _ in 0..16 {
        req_id += 1;
        let path = format!("/g/{flip}/{req_id}");
        let is_post = rng.next_bool();
        let c = Arc::clone(&client);
        batch.push(tokio::spawn(async move {
          let url = format!("https://h{path}");
          let req = if is_post {
            Request::post(&url).unwrap().with_body("payload")
          } else {
            Request::get(&url).unwrap()
          };
          let resp = c.send_request(req).await.unwrap();
          assert_eq!(resp.status(), StatusCode::OK);
          assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
        }));
      }
      for t in batch {
        t.await.unwrap();
      }

      // Flip server version and gracefully retire existing connections.
      let was_h2 = is_h2.fetch_xor(true, Ordering::SeqCst);
      if was_h2 {
        for tx in active_h2_goaway.lock().unwrap().drain(..) {
          let _ = tx.send(());
        }
        settle().await;
      } else {
        // Tell H1 connections to send `connection: close` on their next answer, send 4 probes so
        // every idle H1 connection closes cleanly, then verify the next dial brings H2.
        h1_close_flag.store(true, Ordering::SeqCst);
        let mut drains = Vec::new();
        for d in 0..4usize {
          let c = Arc::clone(&client);
          let path = format!("/drain/{flip}/{d}");
          drains.push(tokio::spawn(async move {
            let resp = c
              .send_request(Request::get(&format!("https://h{path}")).unwrap())
              .await
              .unwrap();
            assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
          }));
        }
        for t in drains {
          t.await.unwrap();
        }
        h1_close_flag.store(false, Ordering::SeqCst);
      }

      // First new dial after the flip must bring the new version into use.
      let expected_ver = if was_h2 { Version::Http11 } else { Version::H2 };
      let before_len = versions_dialed.lock().unwrap().len();
      let probe = client
        .send_request(Request::get(&format!("https://h/probe/{flip}")).unwrap())
        .await
        .unwrap();
      assert_eq!(
        probe.into_body().collect(64).await.unwrap(),
        format!("/probe/{flip}").as_bytes()
      );
      let dialed = versions_dialed.lock().unwrap();
      assert!(
        dialed.len() > before_len,
        "flip {flip}: expected a new dial"
      );
      assert_eq!(
        dialed[before_len], expected_ver,
        "flip {flip}: first new dial must bring {expected_ver:?}"
      );
    }

    // Expire idle connections and verify `stats()` is all zeros.
    tokio::time::advance(Duration::from_secs(120)).await;
    settle().await;
    // Allow delayed FIN / orderly client linger (5 s) on any idle H2 connection to finish.
    tokio::time::advance(Duration::from_secs(10)).await;
    settle().await;
    let stats = client.stats();
    assert_eq!(stats.busy(), 0);
    assert_eq!(stats.dialing(), 0);
    assert_eq!(stats.waiting(), 0);
    assert_eq!(stats.draining(), 0);
  }

  // Part B: abrupt connection cuts across 10 flips -> unmarked POST served at most once,
  // anything called `Unprocessed` was NEVER seen by the server app, stats() all zeros at end.
  {
    let is_h2 = Arc::new(AtomicBool::new(true));
    let seen_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let cut_triggers: Arc<Mutex<Vec<oneshot::Sender<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let seed = Arc::new(AtomicUsize::new(3000));

    let is_h2_c = Arc::clone(&is_h2);
    let seen_c = Arc::clone(&seen_counts);
    let cuts_c = Arc::clone(&cut_triggers);

    let connector = SimConnector::new(move |_origin, _alpn| {
      let use_h2 = is_h2_c.load(Ordering::SeqCst);
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      let seen = Arc::clone(&seen_c);
      let cuts = Arc::clone(&cuts_c);
      Box::pin(async move {
        let (c, srv) = link(
          s,
          Plan::new().with_delays(Duration::from_millis(2)..Duration::from_millis(4)),
        );
        let (tx, mut rx) = oneshot::channel::<()>();
        cuts.lock().unwrap().push(tx);
        if use_h2 {
          tokio::spawn(async move {
            let mut server =
              H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(128));
            loop {
              tokio::select! {
                _ = &mut rx => break,
                events = server.next_events() => {
                  if events.is_empty() { break; }
                  for ev in events {
                    if let PeerEvent::StreamEnded(sid) = ev {
                      let path = server
                        .stream(sid)
                        .and_then(|s| s.path())
                        .unwrap_or("/")
                        .to_owned();
                      *seen.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                      let _ = server.send_response(sid, 200, &[], path.into_bytes(), None);
                    }
                  }
                  let _ = server.flush().await;
                }
              }
            }
          });
          Ok(boxed_with_version(c, Some(Version::H2)))
        } else {
          tokio::spawn(async move {
            use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut sock = srv;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
              let head_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                  break Some(pos + 4);
                }
                tokio::select! {
                  _ = &mut rx => return,
                  res = sock.read(&mut tmp) => match res {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                  }
                }
              };
              let Some(head_end) = head_end else { break };
              let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
              let cl: usize = head_str
                .lines()
                .skip(1)
                .find_map(|l| {
                  let (k, v) = l.split_once(':')?;
                  k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())
                    .flatten()
                })
                .unwrap_or(0);
              while buf.len() < head_end + cl {
                tokio::select! {
                  _ = &mut rx => return,
                  res = sock.read(&mut tmp) => match res {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                  }
                }
              }
              let path = head_str
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_owned();
              *seen.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
              buf.drain(..head_end + cl);
              let reply = ok_h1(&path, false);
              if sock.write_all(&reply).await.is_err() || sock.flush().await.is_err() {
                break;
              }
            }
          });
          Ok(boxed_with_version(c, Some(Version::Http11)))
        }
      })
    });

    let opts = plain_options().with_pool(PoolLimits::default().with_max_connections_per_origin(4));
    let (client, _dials) = make_client(connector, opts);
    let client = Arc::new(client);
    let mut rng = Rng::new(0xCAFE_BABE);
    let mut post_paths = Vec::new();
    let mut unprocessed_paths = Vec::new();
    let mut req_id = 0usize;

    for flip in 0..10usize {
      let mut tasks = Vec::new();
      for _ in 0..12 {
        req_id += 1;
        let is_post = rng.next_bool();
        let path = if is_post {
          let p = format!("/cut-post/{flip}/{req_id}");
          post_paths.push(p.clone());
          p
        } else {
          format!("/cut-get/{flip}/{req_id}")
        };
        let c = Arc::clone(&client);
        tasks.push(tokio::spawn(async move {
          let url = format!("https://h{path}");
          let req = if is_post {
            Request::post(&url).unwrap().with_body("ord")
          } else {
            Request::get(&url).unwrap()
          };
          match c.send_request(req).await {
            Ok(resp) => {
              let _ = resp.into_body().collect(64).await;
              None
            }
            Err(err) => (err.error().retry_class() == RetryClass::Unprocessed).then_some(path),
          }
        }));
      }

      // Cut active server links mid-flight and flip version.
      tokio::time::sleep(Duration::from_millis(1)).await;
      is_h2.fetch_xor(true, Ordering::SeqCst);
      for tx in cut_triggers.lock().unwrap().drain(..) {
        let _ = tx.send(());
      }
      for task in tasks {
        if let Some(p) = task.await.unwrap() {
          unprocessed_paths.push(p);
        }
      }
    }

    {
      let seen = seen_counts.lock().unwrap();
      for p in &post_paths {
        let count = seen.get(p).copied().unwrap_or(0);
        assert!(
          count <= 1,
          "unmarked POST `{p}` was served {count} times during version flips"
        );
      }
      for p in &unprocessed_paths {
        let count = seen.get(p).copied().unwrap_or(0);
        assert_eq!(
          count, 0,
          "request `{p}` reported Unprocessed was seen {count} times by server"
        );
      }
    }

    tokio::time::advance(Duration::from_secs(120)).await;
    settle().await;
    // Allow delayed FIN / orderly client linger (5 s) on any idle H2 connection to finish.
    tokio::time::advance(Duration::from_secs(10)).await;
    settle().await;
    let stats = client.stats();
    assert_eq!(stats.busy(), 0);
    assert_eq!(stats.dialing(), 0);
    assert_eq!(stats.waiting(), 0);
    assert_eq!(stats.draining(), 0);
  }
}

#[tokio::test(start_paused = true)]
async fn backends_that_differ() {
  const MAX_CONNS: usize = 8;
  let dial_num = Arc::new(AtomicUsize::new(0));
  let h2_served = Arc::new(AtomicUsize::new(0));
  let h1_served = Arc::new(AtomicUsize::new(0));

  let dial_c = Arc::clone(&dial_num);
  let h2_c = Arc::clone(&h2_served);
  let h1_c = Arc::clone(&h1_served);

  let connector = SimConnector::new(move |_origin, _alpn| {
    let n = dial_c.fetch_add(1, Ordering::SeqCst);
    let h2_cnt = Arc::clone(&h2_c);
    let h1_cnt = Arc::clone(&h1_c);
    Box::pin(async move {
      let (c, srv) = link(4000 + n as u64, Plan::new());
      if n.is_multiple_of(2) {
        // H2 backend serving 20 requests then sending GOAWAY so new dials keep alternating.
        tokio::spawn(async move {
          let mut server =
            H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(64));
          let mut handled = 0usize;
          let mut went_away = false;
          server
            .run_script(|peer, ev| {
              if let PeerEvent::StreamEnded(sid) = ev {
                handled += 1;
                h2_cnt.fetch_add(1, Ordering::Relaxed);
                let path = peer
                  .stream(sid)
                  .and_then(|s| s.path())
                  .unwrap_or("/")
                  .as_bytes()
                  .to_vec();
                let _ = peer.send_response(sid, 200, &[], path, None);
                if handled >= 20 && !went_away {
                  went_away = true;
                  let _ = peer.send_goaway(H2Error::NoError, b"rotate");
                }
              }
              ScriptControl::Continue
            })
            .await;
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      } else {
        // H1 backend serving 5 requests then closing.
        tokio::spawn(async move {
          let _ = spawn_h1_echo_server(srv, 5, true, None).await;
          h1_cnt.fetch_add(1, Ordering::Relaxed);
        });
        Ok(boxed_with_version(c, Some(Version::Http11)))
      }
    })
  });

  let opts = plain_options().with_pool(
    PoolLimits::default()
      .with_max_connections_per_origin(MAX_CONNS)
      .with_max_connections(MAX_CONNS),
  );
  let (client, _dials) = make_client(connector, opts);
  let client = Arc::new(client);

  // Send 500 requests in waves of 25 and assert pool limits are never exceeded.
  for wave in 0..20usize {
    let mut tasks = Vec::with_capacity(25);
    for j in 0..25usize {
      let id = wave * 25 + j;
      let c = Arc::clone(&client);
      tasks.push(tokio::spawn(async move {
        let path = format!("/diff/{id}");
        let resp = c
          .send_request(Request::get(&format!("https://h{path}")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
      }));
    }
    let st = client.stats();
    assert!(
      st.busy() + st.idle() + st.shared() + st.dialing() <= MAX_CONNS,
      "pool limit exceeded: {st:?}"
    );
    for task in tasks {
      task.await.unwrap();
    }
  }

  assert!(h2_served.load(Ordering::Relaxed) > 0);
  assert!(h1_served.load(Ordering::Relaxed) > 0);
  let st = client.stats();
  assert_eq!(st.busy(), 0);
  assert_eq!(st.dialing(), 0);
  assert_eq!(st.waiting(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_goaway_under_load() {
  let dial_idx = Arc::new(AtomicUsize::new(0));
  let seen_paths = Arc::new(Mutex::new(HashMap::<String, usize>::new()));

  let dial_c = Arc::clone(&dial_idx);
  let seen_c = Arc::clone(&seen_paths);

  let connector = SimConnector::new(move |_origin, _alpn| {
    let idx = dial_c.fetch_add(1, Ordering::SeqCst);
    let seen = Arc::clone(&seen_c);
    Box::pin(async move {
      let (c, srv) = link(5000 + idx as u64, Plan::new());
      if idx == 0 {
        // Server 1 accepts streams up to stream 199 (first 100 requests), then sends GOAWAY
        // with `last_stream_id = 199` leaving streams > 199 unprocessed.
        tokio::spawn(async move {
          let mut server =
            H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(256));
          let cutoff = StreamId::new(199).unwrap();
          let mut sent_goaway = false;
          let mut accepted: Vec<(StreamId, String)> = Vec::new();
          let mut total_seen_streams = 0usize;
          server
            .run_script(|peer, ev| {
              if let PeerEvent::StreamEnded(sid) = ev {
                total_seen_streams += 1;
                if sid <= cutoff {
                  let path = peer
                    .stream(sid)
                    .and_then(|s| s.path())
                    .unwrap_or("/")
                    .to_owned();
                  *seen.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                  accepted.push((sid, path));
                }
                if total_seen_streams >= 200 && !sent_goaway {
                  sent_goaway = true;
                  peer.send_raw(&raw_goaway(cutoff, H2Error::NoError));
                  for (ok_sid, ok_path) in accepted.drain(..) {
                    let _ = peer.send_response(ok_sid, 200, &[], ok_path.into_bytes(), None);
                  }
                }
              }
              ScriptControl::Continue
            })
            .await;
        });
      } else {
        // Server 2 answers all retried requests on one single new connection.
        tokio::spawn(async move {
          let mut server =
            H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(256));
          server
            .run_script(|peer, ev| {
              if let PeerEvent::StreamEnded(sid) = ev {
                let path = peer
                  .stream(sid)
                  .and_then(|s| s.path())
                  .unwrap_or("/")
                  .to_owned();
                *seen.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                let _ = peer.send_response(sid, 200, &[], path.into_bytes(), None);
              }
              ScriptControl::Continue
            })
            .await;
        });
      }
      Ok(boxed_with_version(c, Some(Version::H2)))
    })
  });

  let opts = plain_options().with_h2(fulmar_h2::Options::client().with_max_concurrent_streams(256));
  let (client, dials) = make_client(connector, opts);
  let client = Arc::new(client);

  let mut tasks = Vec::with_capacity(200);
  for i in 0..200usize {
    let c = Arc::clone(&client);
    tasks.push(tokio::spawn(async move {
      let path = format!("/load/{i}");
      let resp = c
        .send_request(Request::get(&format!("https://h{path}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
    }));
  }
  for task in tasks {
    task.await.unwrap();
  }

  assert_eq!(
    dials.load(Ordering::SeqCst),
    2,
    "all 100 left-out requests must share one single new dial"
  );
  let seen = seen_paths.lock().unwrap();
  assert_eq!(seen.len(), 200);
  for (path, count) in seen.iter() {
    assert_eq!(*count, 1, "server saw `{path}` {count} times");
  }
}

#[tokio::test(start_paused = true)]
async fn http_1_1_required() {
  // 1. RST_STREAM(HTTP_1_1_REQUIRED): GET retries over H1; unmarked POST fails with
  //    OtherVersion + Unknown; marked idempotent POST retries over H1.
  {
    let seed = Arc::new(AtomicUsize::new(6000));
    let connector = SimConnector::new(move |_origin, alpn| {
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      Box::pin(async move {
        let (c, srv) = link(s, Plan::new());
        if alpn.contains(&Version::H2) {
          tokio::spawn(async move {
            let mut server = H2Server::new(srv);
            server
              .run_script(|peer, ev| {
                if let PeerEvent::StreamEnded(sid) = ev {
                  let _ = peer.reset_stream(sid, H2Error::Http11Required);
                }
                ScriptControl::Continue
              })
              .await;
          });
          Ok(boxed_with_version(c, Some(Version::H2)))
        } else {
          drop(spawn_h1_echo_server(srv, 10, false, None));
          Ok(boxed_with_version(c, Some(Version::Http11)))
        }
      })
    });
    let offered = connector.offered();
    let (client, _dials) = make_client(connector, plain_options());

    // GET succeeds over HTTP/1.1.
    let resp = client
      .send_request(Request::get("https://h/get").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"/get");

    // Unmarked POST is NOT retried: reports OtherVersion + Unknown!
    let err = client
      .send_request(Request::post("https://h/order").unwrap().with_body("1"))
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::OtherVersion);
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert!(err.into_parts().1.is_some());

    // Idempotent POST retries over HTTP/1.1.
    let resp = client
      .send_request(
        Request::post("https://h/idem")
          .unwrap()
          .with_idempotent(true)
          .with_body("1"),
      )
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"/idem");

    // `with_retry(false)` reports directly without retrying.
    let err = client
      .send_request(Request::get("https://h/noretry").unwrap().with_retry(false))
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::OtherVersion);

    assert!(
      offered
        .lock()
        .unwrap()
        .iter()
        .any(|v| v.as_slice() == [Version::Http11])
    );
  }

  // 2. GOAWAY(HTTP_1_1_REQUIRED): requests left out (stream > last_stream_id) AND requests queued
  //    waiting for a free stream in the H2 connection (including unmarked POSTs!) all retry over
  //    HTTP/1.1 and succeed.
  {
    let seed = Arc::new(AtomicUsize::new(6100));
    let goaway_slot: Arc<Mutex<Option<oneshot::Sender<()>>>> = Arc::new(Mutex::new(None));
    let goaway_c = Arc::clone(&goaway_slot);
    let connector = SimConnector::new(move |_origin, alpn| {
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      let goaway = Arc::clone(&goaway_c);
      Box::pin(async move {
        let (c, srv) = link(s, Plan::new());
        if alpn.contains(&Version::H2) {
          let (tx, rx) = oneshot::channel::<()>();
          *goaway.lock().unwrap() = Some(tx);
          tokio::spawn(async move {
            // Announce 2 concurrent streams so after a warm-up exchange (stream 1), stream 3
            // (accepted) + stream 5 (left out) fill the connection while a 3rd request waits
            // queued inside the H2 connection.
            let mut server =
              H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(2));
            let mut goaway_rx = Some(rx);
            loop {
              tokio::select! {
                () = recv_opt(&mut goaway_rx) => {
                  goaway_rx = None;
                  server.send_raw(&raw_goaway(
                    StreamId::new(3).unwrap(),
                    H2Error::Http11Required,
                  ));
                  let _ =
                    server.send_response(StreamId::new(3).unwrap(), 200, &[], b"/s1".to_vec(), None);
                  let _ = server.flush().await;
                }
                events = server.next_events() => {
                  if events.is_empty() { break; }
                  for ev in events {
                    if let PeerEvent::StreamEnded(sid) = ev
                      && sid.get() == 1
                    {
                      let _ = server.send_response(sid, 200, &[], b"/warm".to_vec(), None);
                    }
                  }
                  let _ = server.flush().await;
                }
              }
            }
          });
          Ok(boxed_with_version(c, Some(Version::H2)))
        } else {
          drop(spawn_h1_echo_server(srv, 10, false, None));
          Ok(boxed_with_version(c, Some(Version::Http11)))
        }
      })
    });
    let opts = plain_options().with_pool(PoolLimits::default().with_max_shared_per_origin(1));
    let (client, dials) = make_client(connector, opts);
    let client = Arc::new(client);

    // Warm up stream 1 so the client receives server SETTINGS(max_concurrent_streams = 2).
    let warm = client
      .send_request(Request::get("https://h/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.into_body().collect(64).await.unwrap(), b"/warm");
    settle().await;

    let c1 = Arc::clone(&client);
    let t1 = tokio::spawn(async move {
      let r = c1
        .send_request(Request::get("https://h/s1").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    settle().await;

    let c2 = Arc::clone(&client);
    let t2 = tokio::spawn(async move {
      let r = c2
        .send_request(Request::post("https://h/leftout").unwrap().with_body("a"))
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    settle().await;

    let c3 = Arc::clone(&client);
    let t3 = tokio::spawn(async move {
      let r = c3
        .send_request(Request::post("https://h/queued").unwrap().with_body("b"))
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    settle().await;
    assert_eq!(
      dials.load(Ordering::SeqCst),
      1,
      "3rd request must queue inside the open H2 connection instead of opening a second dial"
    );

    let tx = goaway_slot.lock().unwrap().take().unwrap();
    let _ = tx.send(());

    assert_eq!(t1.await.unwrap(), b"/s1");
    assert_eq!(t2.await.unwrap(), b"/leftout");
    assert_eq!(t3.await.unwrap(), b"/queued");
  }

  // 3. Configured list with `[Version::H2]` alone -> `OtherVersion` is reported, never retried.
  {
    let seed = Arc::new(AtomicUsize::new(6200));
    let connector = SimConnector::new(move |_origin, _alpn| {
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      Box::pin(async move {
        let (c, srv) = link(s, Plan::new());
        tokio::spawn(async move {
          let mut server = H2Server::new(srv);
          server
            .run_script(|peer, ev| {
              if let PeerEvent::StreamEnded(_sid) = ev {
                peer.send_raw(&raw_goaway(StreamId::ZERO, H2Error::Http11Required));
              }
              ScriptControl::Continue
            })
            .await;
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });
    let opts = plain_options().with_versions(&[Version::H2]);
    let (client, dials) = make_client(connector, opts);

    let err = client
      .send_request(Request::get("https://h/only-h2").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::OtherVersion);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
  }
}

#[tokio::test(start_paused = true)]
async fn a_repeat_teaches_nothing() {
  let h2_dials = Arc::new(AtomicUsize::new(0));
  let h1_dials = Arc::new(AtomicUsize::new(0));
  let first_h2_end: Arc<Mutex<Option<oneshot::Sender<()>>>> = Arc::new(Mutex::new(None));
  let seed = Arc::new(AtomicUsize::new(7000));

  let h2_dials_c = Arc::clone(&h2_dials);
  let h1_dials_c = Arc::clone(&h1_dials);
  let end_c = Arc::clone(&first_h2_end);

  let connector = SimConnector::new(move |_origin, alpn| {
    let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
    let h2_d = Arc::clone(&h2_dials_c);
    let h1_d = Arc::clone(&h1_dials_c);
    let end_slot = Arc::clone(&end_c);
    Box::pin(async move {
      tokio::time::sleep(Duration::from_millis(5)).await;
      let (c, srv) = link(s, Plan::new());
      if alpn.contains(&Version::H2) {
        let idx = h2_d.fetch_add(1, Ordering::SeqCst);
        let mut rx = if idx == 0 {
          let (tx, rx) = oneshot::channel::<()>();
          *end_slot.lock().unwrap() = Some(tx);
          Some(rx)
        } else {
          None
        };
        tokio::spawn(async move {
          let mut server =
            H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(256));
          loop {
            tokio::select! {
              () = recv_opt(&mut rx) => {
                let _ = server.send_goaway(H2Error::NoError, b"done");
                let _ = server.close().await;
                break;
              }
              events = server.next_events() => {
                if events.is_empty() { break; }
                for ev in events {
                  if let PeerEvent::StreamEnded(sid) = ev {
                    let path = server
                      .stream(sid)
                      .and_then(|s| s.path())
                      .unwrap_or("/")
                      .to_owned();
                    if path.starts_with("/h1only") {
                      let _ = server.reset_stream(sid, H2Error::Http11Required);
                    } else {
                      let _ = server.send_response(sid, 200, &[], path.into_bytes(), None);
                    }
                  }
                }
                let _ = server.flush().await;
              }
            }
          }
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      } else {
        h1_d.fetch_add(1, Ordering::SeqCst);
        drop(spawn_h1_echo_server(srv, 50, false, None));
        Ok(boxed_with_version(c, Some(Version::Http11)))
      }
    })
  });

  let opts = plain_options().with_h2(fulmar_h2::Options::client().with_max_concurrent_streams(256));
  let (client, _dials) = make_client(connector, opts);
  let client = Arc::new(client);

  // 1. One GET repeated over HTTP/1.1 (must NOT teach the pool that the origin is exclusive).
  let r = client
    .send_request(Request::get("https://h/h1only/0").unwrap())
    .await
    .unwrap();
  assert_eq!(r.into_body().collect(64).await.unwrap(), b"/h1only/0");
  assert_eq!(h2_dials.load(Ordering::SeqCst), 1);
  assert_eq!(h1_dials.load(Ordering::SeqCst), 1);

  // 2. End the first H2 connection, then send 100 concurrent GETs -> ONE single H2 handshake!
  let tx = first_h2_end.lock().unwrap().take().unwrap();
  let _ = tx.send(());
  for _ in 0..32 {
    settle().await;
    if client.stats().shared() == 0 {
      break;
    }
  }
  assert_eq!(client.stats().shared(), 0);

  let mut tasks = Vec::with_capacity(100);
  for i in 0..100usize {
    let c = Arc::clone(&client);
    tasks.push(tokio::spawn(async move {
      let path = format!("/burst/{i}");
      let resp = c
        .send_request(Request::get(&format!("https://h{path}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
    }));
  }
  for task in tasks {
    task.await.unwrap();
  }
  assert_eq!(
    h2_dials.load(Ordering::SeqCst),
    2,
    "100 requests after an H1 repeat must open 1 H2 connection, not 100"
  );
  assert_eq!(h1_dials.load(Ordering::SeqCst), 1);

  // 3. Ten more sequential repeats -> all reuse the single idle HTTP/1.1 connection!
  for i in 1..=10usize {
    let path = format!("/h1only/{i}");
    let resp = client
      .send_request(Request::get(&format!("https://h{path}")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
  }
  assert_eq!(
    h1_dials.load(Ordering::SeqCst),
    1,
    "all 10 sequential repeats must reuse the single HTTP/1.1 connection"
  );
}

#[tokio::test(start_paused = true)]
async fn a_burst_on_a_dead_connection() {
  // Part A: idle H2 dies quietly after 10 concurrent GETs enter it -> all 10 GETs fail with
  // `IdleClosed` and succeed after ONE fresh dial (`dials == 2`).
  {
    let dial_idx = Arc::new(AtomicUsize::new(0));
    let dial_c = Arc::clone(&dial_idx);
    let kill_first: Arc<Mutex<Option<oneshot::Sender<()>>>> = Arc::new(Mutex::new(None));
    let kill_c = Arc::clone(&kill_first);
    let seen_reqs = Arc::new(AtomicUsize::new(0));
    let seen_c = Arc::clone(&seen_reqs);

    let connector = SimConnector::new(move |_origin, _alpn| {
      let idx = dial_c.fetch_add(1, Ordering::SeqCst);
      let kill = Arc::clone(&kill_c);
      let seen = Arc::clone(&seen_c);
      Box::pin(async move {
        if idx == 0 {
          let (c, srv) = link(8000, Plan::new());
          let (tx, mut rx) = oneshot::channel::<()>();
          *kill.lock().unwrap() = Some(tx);
          tokio::spawn(async move {
            let mut server = H2Server::new(srv);
            server.set_auto_release(false);
            loop {
              tokio::select! {
                _ = &mut rx => break,
                events = server.next_events() => {
                  if events.is_empty() { break; }
                  let mut answered = false;
                  for ev in events {
                    if let PeerEvent::StreamEnded(sid) = ev {
                      if sid.get() == 1 {
                        let _ = server.send_response(sid, 200, &[], b"warm".to_vec(), None);
                        answered = true;
                      } else {
                        seen.fetch_add(1, Ordering::SeqCst);
                      }
                    }
                  }
                  if answered {
                    let _ = server.flush().await;
                  }
                }
              }
            }
          });
          Ok(boxed_with_version(c, Some(Version::H2)))
        } else {
          tokio::time::sleep(Duration::from_millis(5)).await;
          let (c, srv) = link(8000 + idx as u64, Plan::new());
          drop(spawn_h2_echo_server(srv, 64));
          Ok(boxed_with_version(c, Some(Version::H2)))
        }
      })
    });

    let (client, dials) = make_client(connector, plain_options());
    let client = Arc::new(client);

    // Warm up the H2 connection so it becomes reused and idle.
    let warm = client
      .send_request(Request::get("https://h/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.into_body().collect(64).await.unwrap(), b"warm");
    settle().await;

    let mut tasks = Vec::with_capacity(10);
    for i in 0..10usize {
      let c = Arc::clone(&client);
      tasks.push(tokio::spawn(async move {
        let path = format!("/g/{i}");
        let resp = c
          .send_request(Request::get(&format!("https://h{path}")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
      }));
    }
    for _ in 0..32 {
      settle().await;
      if seen_reqs.load(Ordering::SeqCst) == 10 {
        break;
      }
    }
    assert_eq!(seen_reqs.load(Ordering::SeqCst), 10);

    // Close the silent idle server now that all 10 GETs have written their heads onto it.
    let tx = kill_first.lock().unwrap().take().unwrap();
    let _ = tx.send(());

    for task in tasks {
      task.await.unwrap();
    }
    assert_eq!(
      dials.load(Ordering::SeqCst),
      2,
      "all 10 GETs on the dead idle H2 connection must share one fresh dial"
    );
  }

  // Part B: same dying idle H2 connection with 10 unmarked POSTs -> all 10 report `IdleClosed`,
  // zero retry dials (`dials == 1`).
  {
    let dial_idx = Arc::new(AtomicUsize::new(0));
    let dial_c = Arc::clone(&dial_idx);
    let kill_first: Arc<Mutex<Option<oneshot::Sender<()>>>> = Arc::new(Mutex::new(None));
    let kill_c = Arc::clone(&kill_first);
    let seen_reqs = Arc::new(AtomicUsize::new(0));
    let seen_c = Arc::clone(&seen_reqs);

    let connector = SimConnector::new(move |_origin, _alpn| {
      let idx = dial_c.fetch_add(1, Ordering::SeqCst);
      let kill = Arc::clone(&kill_c);
      let seen = Arc::clone(&seen_c);
      Box::pin(async move {
        if idx > 0 {
          return Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
        }
        let (c, srv) = link(8100, Plan::new());
        let (tx, mut rx) = oneshot::channel::<()>();
        *kill.lock().unwrap() = Some(tx);
        tokio::spawn(async move {
          let mut server = H2Server::new(srv);
          server.set_auto_release(false);
          loop {
            tokio::select! {
              _ = &mut rx => break,
              events = server.next_events() => {
                if events.is_empty() { break; }
                let mut answered = false;
                for ev in events {
                  if let PeerEvent::StreamEnded(sid) = ev {
                    if sid.get() == 1 {
                      let _ = server.send_response(sid, 200, &[], b"warm".to_vec(), None);
                      answered = true;
                    } else {
                      seen.fetch_add(1, Ordering::SeqCst);
                    }
                  }
                }
                if answered {
                  let _ = server.flush().await;
                }
              }
            }
          }
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });

    let (client, dials) = make_client(connector, plain_options());
    let client = Arc::new(client);

    let warm = client
      .send_request(Request::get("https://h/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.into_body().collect(64).await.unwrap(), b"warm");
    settle().await;

    let mut tasks = Vec::with_capacity(10);
    for i in 0..10usize {
      let c = Arc::clone(&client);
      tasks.push(tokio::spawn(async move {
        let err = c
          .send_request(
            Request::post(&format!("https://h/order/{i}"))
              .unwrap()
              .with_body("x"),
          )
          .await
          .unwrap_err();
        assert_eq!(
          err.error().retry_class(),
          RetryClass::IdleClosed,
          "unmarked POST #{i} on dead idle H2 must report IdleClosed, got {:?}",
          err.error()
        );
      }));
    }
    for _ in 0..32 {
      settle().await;
      if seen_reqs.load(Ordering::SeqCst) == 10 {
        break;
      }
    }
    assert_eq!(seen_reqs.load(Ordering::SeqCst), 10);

    let tx = kill_first.lock().unwrap().take().unwrap();
    let _ = tx.send(());

    for task in tasks {
      task.await.unwrap();
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
  }
}

#[tokio::test(start_paused = true)]
async fn a_refused_stream_waits() {
  // 1. Server announces 100 concurrent streams, refuses any stream above 50 simultaneous active
  //    streams with REFUSED_STREAM, and takes 1 s per accepted stream. 300 concurrent requests ->
  //    every one is served, and NONE is refused twice.
  {
    let refused_counts = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
    let refused_c = Arc::clone(&refused_counts);

    let connector = SimConnector::new(move |_origin, _alpn| {
      let refused = Arc::clone(&refused_c);
      Box::pin(async move {
        let (c, srv) = link(9000, Plan::new());
        tokio::spawn(async move {
          let mut server =
            H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(100));
          let mut in_flight: VecDeque<(tokio::time::Instant, StreamId, String)> = VecDeque::new();
          loop {
            let next_due = in_flight.front().map(|(at, _, _)| *at);
            tokio::select! {
              _ = async {
                match next_due {
                  Some(at) => tokio::time::sleep_until(at).await,
                  None => pending::<()>().await,
                }
              } => {
                let now = tokio::time::Instant::now();
                while in_flight.front().is_some_and(|(at, _, _)| *at <= now) {
                  if let Some((_, sid, path)) = in_flight.pop_front() {
                    let _ = server.send_response(sid, 200, &[], path.into_bytes(), None);
                  }
                }
                let _ = server.flush().await;
              }
              events = server.next_events() => {
                if events.is_empty() { break; }
                for ev in events {
                  if let PeerEvent::StreamEnded(sid) = ev {
                    let path = server
                      .stream(sid)
                      .and_then(|s| s.path())
                      .unwrap_or("/")
                      .to_owned();
                    if in_flight.len() >= 50 {
                      *refused.lock().unwrap().entry(path).or_insert(0) += 1;
                      let _ = server.reset_stream(sid, H2Error::RefusedStream);
                    } else {
                      in_flight.push_back((
                        tokio::time::Instant::now() + Duration::from_secs(1),
                        sid,
                        path,
                      ));
                    }
                  }
                }
                let _ = server.flush().await;
              }
            }
          }
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });

    let opts =
      plain_options().with_h2(fulmar_h2::Options::client().with_max_concurrent_streams(100));
    let (client, dials) = make_client(connector, opts);
    let client = Arc::new(client);

    let mut tasks = Vec::with_capacity(300);
    for i in 0..300usize {
      let c = Arc::clone(&client);
      tasks.push(tokio::spawn(async move {
        let path = format!("/r/{i}");
        let resp = c
          .send_request(Request::get(&format!("https://h{path}")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
      }));
    }
    for task in tasks {
      task.await.unwrap();
    }

    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let refused = refused_counts.lock().unwrap();
    assert!(
      !refused.is_empty(),
      "server should have refused streams above 50"
    );
    for (path, count) in refused.iter() {
      assert!(
        *count <= 1,
        "request `{path}` was refused {count} times (must be <= 1)"
      );
    }
  }

  // 2. When a retry carrying `after_refusal` also fails and returns the request to the caller,
  //    `after_refusal` MUST be cleared before the request leaves `send_request`.
  {
    let connector = SimConnector::new(move |_origin, _alpn| {
      Box::pin(async move {
        let (c, srv) = link(9100, Plan::new());
        tokio::spawn(async move {
          let mut server = H2Server::new(srv);
          server
            .run_script(|peer, ev| {
              if let PeerEvent::StreamEnded(sid) = ev {
                let _ = peer.reset_stream(sid, H2Error::RefusedStream);
              }
              ScriptControl::Continue
            })
            .await;
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });

    let (client, _dials) = make_client(connector, plain_options());
    let send_err = client
      .send_request(
        Request::post("https://h/always-refused")
          .unwrap()
          .with_body("x"),
      )
      .await
      .unwrap_err();
    assert_eq!(send_err.error().kind(), ErrorKind::Reset);
    let (_, returned) = send_err.into_parts();
    let req = returned.expect("refused request must come back");
    assert!(
      !req.options().after_refusal(),
      "after_refusal mark must be cleared before returning request to caller"
    );
  }
}

#[derive(Clone, Copy, Debug)]
enum H2Fault {
  Close,
  Reset,
  Stall,
}

#[tokio::test(start_paused = true)]
async fn an_order_goes_out_once() {
  let opts = plain_options().with_timeouts(
    Timeouts::client()
      .with_write(Some(Duration::from_secs(2)))
      .with_response_head(Some(Duration::from_secs(2)))
      .with_body(Some(Duration::from_secs(2))),
  );

  // Measure exact baseline wire byte counts on new and reused H2 connections so we cut at every
  // octet k of the POST request (Side::Left) and of its answer (Side::Right).
  async fn measure_spans(opts: &ClientOptions, reused: bool) -> (usize, usize, usize, usize) {
    let (c, srv) = link(10_000, Plan::new());
    let c_trace = c.trace();
    let s_trace = srv.trace();
    let _srv = spawn_h2_echo_server(srv, 16);
    let slot = Arc::new(Mutex::new(Some(c)));
    let connector = SimConnector::new(move |_origin, _alpn| {
      let end = slot.lock().unwrap().take();
      Box::pin(async move {
        let end = end.ok_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed))?;
        Ok(boxed_with_version(end, Some(Version::H2)))
      })
    });
    let (client, _) = make_client(connector, opts.clone());
    if reused {
      let w = client
        .send_request(Request::get("https://h/w").unwrap())
        .await
        .unwrap();
      assert_eq!(w.into_body().collect(64).await.unwrap(), b"/w");
    }
    let tx_before = c_trace.sent().len();
    let rx_before = s_trace.sent().len();
    let p = client
      .send_request(Request::post("https://h/o").unwrap().with_body("order=1"))
      .await
      .unwrap();
    assert_eq!(p.into_body().collect(64).await.unwrap(), b"/o");
    let tx_after = c_trace.sent().len();
    let rx_after = s_trace.sent().len();
    (tx_before, tx_after, rx_before, rx_after)
  }

  for reused in [false, true] {
    let (tx_before, tx_after, rx_before, rx_after) = measure_spans(&opts, reused).await;
    let tx_span = tx_after.saturating_sub(tx_before);
    let rx_span = rx_after.saturating_sub(rx_before);
    assert!(tx_span > 0 && rx_span > 0);

    for side in [Side::Left, Side::Right] {
      let (base, span) = match side {
        Side::Left => (tx_before, tx_span),
        Side::Right => (rx_before, rx_span),
      };
      for fault in [H2Fault::Close, H2Fault::Reset, H2Fault::Stall] {
        for k in 0..=span {
          let at = (base + k) as u64;
          let plan = match fault {
            H2Fault::Close => Plan::new().with_close(side, at),
            H2Fault::Reset => Plan::new().with_reset(side, at),
            H2Fault::Stall => Plan::new().with_stall(side, at, Duration::from_secs(60)),
          };

          let seen_orders = Arc::new(AtomicUsize::new(0));
          let (c1, s1) = link(10_100 + k as u64, plan);
          let seen1 = Arc::clone(&seen_orders);
          let srv1 = tokio::spawn(async move {
            let mut server = H2Server::new(s1);
            server
              .run_script(|peer, ev| {
                if let PeerEvent::StreamEnded(sid) = ev {
                  let path = peer.stream(sid).and_then(|s| s.path()).unwrap_or("/");
                  if path == "/o" {
                    seen1.fetch_add(1, Ordering::SeqCst);
                  }
                  let _ = peer.send_response(sid, 200, &[], path.as_bytes().to_vec(), None);
                }
                ScriptControl::Continue
              })
              .await;
          });

          let (c2, s2) = link(10_200 + k as u64, Plan::new());
          let seen2 = Arc::clone(&seen_orders);
          let srv2 = tokio::spawn(async move {
            let mut server = H2Server::new(s2);
            server
              .run_script(|peer, ev| {
                if let PeerEvent::StreamEnded(sid) = ev {
                  let path = peer.stream(sid).and_then(|s| s.path()).unwrap_or("/");
                  if path == "/o" {
                    seen2.fetch_add(1, Ordering::SeqCst);
                  }
                  let _ = peer.send_response(sid, 200, &[], path.as_bytes().to_vec(), None);
                }
                ScriptControl::Continue
              })
              .await;
          });

          let ends = Arc::new(Mutex::new(VecDeque::from([c1, c2])));
          let connector = SimConnector::new(move |_origin, _alpn| {
            let end = ends.lock().unwrap().pop_front();
            Box::pin(async move {
              let end =
                end.ok_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed))?;
              Ok(boxed_with_version(end, Some(Version::H2)))
            })
          });
          let (client, _) = make_client(connector, opts.clone());

          if reused
            && let Ok(warm) = client
              .send_request(Request::get("https://h/w").unwrap())
              .await
          {
            let _ = warm.into_body().collect(64).await;
          }

          let post = Request::post("https://h/o").unwrap().with_body("order=1");
          if let Ok(resp) = client.send_request(post).await {
            let _ = resp.into_body().collect(64).await;
          }
          drop(client);
          settle().await;
          srv1.abort();
          srv2.abort();

          let count = seen_orders.load(Ordering::SeqCst);
          assert!(
            count <= 1,
            "unmarked POST seen {count} times over H2 (reused={reused}, side={side:?}, fault={fault:?}, k={k})"
          );
        }
      }
    }
  }
}

#[tokio::test(start_paused = true)]
async fn total_covers_everything() {
  let limit = Duration::from_millis(10_000);
  let long = Some(Duration::from_secs(60));
  let base_timeouts = Timeouts::client()
    .with_resolve(long)
    .with_connect(long)
    .with_tls(long)
    .with_pool_wait(long)
    .with_write(long)
    .with_response_head(long)
    .with_body(long)
    .with_total(Some(limit));

  // 1. Waiting for somebody else's dial (`WaitsFor::Dial`) -> Timeout(Total) + Unprocessed at 10 s.
  {
    let connector = SimConnector::new(move |_origin, _alpn| Box::pin(pending()));
    let (client, _) = make_client(connector, plain_options().with_timeouts(base_timeouts));
    let client = Arc::new(client);

    let c1 = Arc::clone(&client);
    let first = tokio::spawn(async move {
      let _ = c1.send_request(Request::get("https://h/1").unwrap()).await;
    });
    tokio::task::yield_now().await;

    let start = LazyTimer::<TokioRuntime>::now();
    let err = client
      .send_request(Request::get("https://h/2").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
    first.abort();
  }

  // 2. Waiting for a free stream on an H2 connection, WITH a per-request `with_total_timeout`:
  //    proves the request's own `total_timeout` does NOT restart after a 4 s dial delay!
  {
    let connector = SimConnector::new(move |_origin, _alpn| {
      Box::pin(async move {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let (c, srv) = link(11_001, Plan::new());
        tokio::spawn(async move {
          let mut server =
            H2Server::with_limits(srv, H2Limits::for_server().with_max_concurrent_streams(1));
          // Never answer stream 1 so request 2 stays queued waiting for a free stream.
          server.run_script(|_, _| ScriptControl::Continue).await;
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });
    let no_client_total = base_timeouts.with_total(None);
    let (client, _) = make_client(connector, plain_options().with_timeouts(no_client_total));
    let client = Arc::new(client);

    let c1 = Arc::clone(&client);
    let holder = tokio::spawn(async move {
      let _ = c1
        .send_request(Request::get("https://h/hold").unwrap())
        .await;
    });
    tokio::task::yield_now().await;

    let start = LazyTimer::<TokioRuntime>::now();
    let req2 = Request::get("https://h/queued")
      .unwrap()
      .with_total_timeout(limit);
    let err = client.send_request(req2).await.unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit,
      "per-request total_timeout must include dial wait + stream queue wait without restarting"
    );
    holder.abort();
  }

  // 3. Waiting for send flow-control window -> Timeout(Total) at exact 10 s.
  {
    let connector = SimConnector::new(move |_origin, _alpn| {
      Box::pin(async move {
        let (c, srv) = link(11_002, Plan::new());
        tokio::spawn(async move {
          let limits = H2Limits::for_server()
            .with_initial_window_size(16_384)
            .unwrap();
          let mut server = H2Server::with_limits(srv, limits);
          server.set_auto_release(false);
          server.run_script(|_, _| ScriptControl::Continue).await;
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });
    let (client, _) = make_client(connector, plain_options().with_timeouts(base_timeouts));

    let start = LazyTimer::<TokioRuntime>::now();
    let big = vec![b'x'; 128 * 1024];
    let err = client
      .send_request(Request::post("https://h/window").unwrap().with_body(big))
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }

  // 4. Waiting on the response body -> Timeout(Total) at exact 10 s.
  {
    let connector = SimConnector::new(move |_origin, _alpn| {
      Box::pin(async move {
        let (c, srv) = link(11_003, Plan::new());
        tokio::spawn(async move {
          let mut server = H2Server::new(srv);
          server
            .run_script(|peer, ev| {
              if let PeerEvent::StreamEnded(sid) = ev {
                let _ = peer.send_response_head(sid, 200, &[], false);
                peer.push_data(sid, b"partial".to_vec(), false);
              }
              ScriptControl::Continue
            })
            .await;
        });
        Ok(boxed_with_version(c, Some(Version::H2)))
      })
    });
    let (client, _) = make_client(connector, plain_options().with_timeouts(base_timeouts));

    let start = LazyTimer::<TokioRuntime>::now();
    let resp = client
      .send_request(Request::get("https://h/body").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }
}

#[tokio::test(start_paused = true)]
async fn a_drop_at_every_pending() {
  let payload = "x".repeat(512);
  let mut reached_done = false;
  let mut body_drops_tested = 0usize;

  for drop_after in 0..1000usize {
    let plan = Plan::new()
      .with_cuts()
      .with_delays(Duration::from_millis(1)..Duration::from_millis(5));
    let (c, srv) = link(12_000 + drop_after as u64, plan);
    let body_reply = payload.clone();
    let srv_handle = tokio::spawn(async move {
      let mut server = H2Server::new(srv);
      server
        .run_script(|peer, ev| {
          if let PeerEvent::StreamEnded(sid) = ev {
            let _ = peer.send_response(sid, 200, &[], body_reply.as_bytes().to_vec(), None);
          }
          ScriptControl::Continue
        })
        .await;
    });

    let slot = Arc::new(Mutex::new(Some(c)));
    let connector = SimConnector::new(move |_origin, _alpn| {
      let end = slot.lock().unwrap().take();
      Box::pin(async move {
        let end = end.ok_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed))?;
        Ok(boxed_with_version(end, Some(Version::H2)))
      })
    });
    let (client, _) = make_client(connector, plain_options());

    let mut pending_seen = 0usize;
    let outcome = {
      let mut fut = std::pin::pin!(client.send_request(Request::get("https://h/drop").unwrap()));
      poll_fn(|cx| match fut.as_mut().poll(cx) {
        Poll::Ready(res) => Poll::Ready(Some(res)),
        Poll::Pending => {
          if pending_seen == drop_after {
            Poll::Ready(None)
          } else {
            pending_seen += 1;
            Poll::Pending
          }
        }
      })
      .await
    };

    if let Some(Ok(resp)) = outcome {
      let mut body = resp.into_body();
      let mut body_pending = 0usize;
      let target = body_drops_tested;
      let completed = poll_fn(|cx| match body.poll_data(cx) {
        Poll::Ready(None) => Poll::Ready(true),
        Poll::Ready(Some(_)) => {
          cx.waker().wake_by_ref();
          Poll::Pending
        }
        Poll::Pending => {
          if body_pending == target {
            Poll::Ready(false)
          } else {
            body_pending += 1;
            Poll::Pending
          }
        }
      })
      .await;
      drop(body);
      body_drops_tested += 1;
      if completed {
        reached_done = true;
      }
    }

    settle().await;
    let stats = client.stats();
    assert_eq!(stats.dialing(), 0, "dialing leaked at {drop_after}");
    assert_eq!(stats.busy(), 0, "busy leaked at {drop_after}");
    assert_eq!(stats.waiting(), 0, "waiting leaked at {drop_after}");
    assert_eq!(stats.draining(), 0, "draining leaked at {drop_after}");

    drop(client);
    srv_handle.abort();
    if reached_done {
      break;
    }
  }
  assert!(reached_done, "H2 exchange and body must complete");
}

struct VecAcceptInner {
  queue: VecDeque<(Incoming<TokioNet>, SocketAddr)>,
  waker: Option<Waker>,
}

struct VecAccept {
  inner: Arc<Mutex<VecAcceptInner>>,
}

impl VecAccept {
  fn new() -> Self {
    Self {
      inner: Arc::new(Mutex::new(VecAcceptInner {
        queue: VecDeque::new(),
        waker: None,
      })),
    }
  }

  fn push(&self, stream: NetStream<TokioTcp>) {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43_000);
    let waker = {
      let mut g = self.inner.lock().unwrap();
      g.queue.push_back((Incoming::Boxed(stream), addr));
      g.waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
}

impl Clone for VecAccept {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
    }
  }
}

impl AcceptSource<TokioNet> for VecAccept {
  async fn accept_next(&mut self) -> io::Result<(Incoming<TokioNet>, SocketAddr)> {
    poll_fn(|cx| {
      let mut g = self.inner.lock().unwrap();
      if let Some(item) = g.queue.pop_front() {
        return Poll::Ready(Ok(item));
      }
      g.waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await
  }
}

#[tokio::test(start_paused = true)]
async fn the_same_limits_over_both() {
  // Deliberately configure `fulmar_h2::Options` with permissive limits and timeouts, then verify
  // that `ClientOptions` and `ServerOptions` replace them so H1 and H2 enforce the exact same
  // limits (`max_body_bytes`, `max_head_bytes`, `body`, `total`).
  let huge_h2_client = fulmar_h2::Options::client()
    .with_limits(
      Limits::client()
        .with_max_body_bytes(Some(100 * 1024 * 1024))
        .with_max_head_bytes(1024 * 1024),
    )
    .with_timeouts(
      Timeouts::client()
        .with_body(Some(Duration::from_secs(3600)))
        .with_total(Some(Duration::from_secs(3600))),
    );
  let huge_h2_server = fulmar_h2::Options::server()
    .with_limits(
      Limits::server()
        .with_max_body_bytes(Some(100 * 1024 * 1024))
        .with_max_head_bytes(1024 * 1024),
    )
    .with_timeouts(Timeouts::server().with_body(Some(Duration::from_secs(3600))));

  // Server enforces `max_head_bytes` down to 1 KiB identically on HTTP/1.1 and HTTP/2.
  let server_limits = Limits::server()
    .with_max_body_bytes(Some(64))
    .with_max_head_bytes(1024);
  let server_timeouts = Timeouts::server().with_body(Some(Duration::from_secs(2)));

  for version in [Version::Http11, Version::H2] {
    let accept = VecAccept::new();
    let srv_opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
      .unwrap()
      .with_h2(huge_h2_server.clone())
      .unwrap()
      .with_limits(server_limits)
      .with_timeouts(server_timeouts);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let handler = |exchange: Exchange<TokioNet>| async move {
      let (req, resp) = exchange.into_parts();
      let path = req.head().path().to_owned();
      if path == "/big-resp-body" {
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body(vec![b'a'; 128]))
          .await;
      } else if path == "/big-resp-head" {
        let big_val = "v".repeat(17 * 1024);
        let _ = resp
          .respond(
            Response::new(StatusCode::OK)
              .with_field("x-big", big_val)
              .unwrap(),
          )
          .await;
      } else if path == "/slow-resp-body" {
        if let Ok(mut writer) = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
        {
          let _ = writer.send(fulmar_proto::Bytes::from(b"hi".to_vec())).await;
          let _keep = writer;
          pending::<()>().await;
        }
      } else if path == "/hang" {
        let _keep = resp;
        pending::<()>().await;
      } else {
        match req.into_body().collect(1024).await {
          Ok(b) => {
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body(b))
              .await;
          }
          Err(err) => {
            let status = match err.kind() {
              ErrorKind::Refused(Limit::Body) => StatusCode::CONTENT_TOO_LARGE,
              ErrorKind::Timeout(_) => StatusCode::REQUEST_TIMEOUT,
              _ => StatusCode::BAD_REQUEST,
            };
            let _ = resp.respond(Response::new(status)).await;
          }
        }
      }
    };

    let srv = tokio::spawn(serve_with(
      accept.clone(),
      ServeOptions::new(srv_opts),
      handler,
      async move {
        let _ = stop_rx.await;
      },
    ));

    let seed = Arc::new(AtomicUsize::new(13_000));
    let accept_c = accept.clone();
    let connector = SimConnector::new(move |_origin, _alpn| {
      let s = seed.fetch_add(1, Ordering::SeqCst) as u64;
      let acc = accept_c.clone();
      Box::pin(async move {
        let (c, srv_end) = link(s, Plan::new());
        acc.push(NetStream::<TokioTcp>::boxed(
          srv_end,
          ConnectInfo::new(None),
        ));
        Ok(boxed_with_version(c, None))
      })
    });

    let client_opts = plain_options()
      .with_versions(&[version])
      .with_h2_prior_knowledge(version == Version::H2)
      .with_h2(huge_h2_client.clone())
      .with_limits(
        Limits::client()
          .with_max_body_bytes(Some(64))
          .with_max_head_bytes(16 * 1024),
      )
      .with_timeouts(
        Timeouts::client()
          .with_body(Some(Duration::from_secs(2)))
          .with_total(Some(Duration::from_secs(5))),
      );
    let (client, _) = make_client(connector, client_opts);

    // 1. Server max_body_bytes -> 413.
    let resp = client
      .send_request(
        Request::post("http://h/upload")
          .unwrap()
          .with_body(vec![b'b'; 128]),
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::CONTENT_TOO_LARGE, "{version:?}");

    // 2. Server max_head_bytes (1 KiB) -> 431 at 0 ms.
    let t_head = tokio::time::Instant::now();
    let req_big_head = Request::get("http://h/head")
      .unwrap()
      .with_field("x-big", "h".repeat(2 * 1024))
      .unwrap();
    let resp = client.send_request(req_big_head).await.unwrap();
    assert_eq!(
      resp.status(),
      StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
      "{version:?}"
    );
    assert_eq!(t_head.elapsed(), Duration::ZERO, "{version:?}");

    // 3. Server body timeout -> 408.
    let (mut tx, body) = Body::channel(1024);
    let _ = tx.send(fulmar_proto::Bytes::from(b"a".to_vec())).await;
    let resp = client
      .send_request(Request::post("http://h/slow-up").unwrap().with_body(body))
      .await
      .unwrap();
    drop(tx);
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT, "{version:?}");

    // 4. Client max_body_bytes -> Refused(Body) (rejected at head for known Content-Length or
    //    while collecting the body).
    let err = match client
      .send_request(Request::get("http://h/big-resp-body").unwrap())
      .await
    {
      Ok(resp) => resp.into_body().collect(1024).await.unwrap_err(),
      Err(err) => err.into_parts().0,
    };
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body), "{version:?}");

    // 5. Client max_head_bytes -> Refused(Head).
    let err = client
      .send_request(Request::get("http://h/big-resp-head").unwrap())
      .await
      .unwrap_err();
    assert_eq!(
      err.error().kind(),
      ErrorKind::Refused(Limit::Head),
      "{version:?}"
    );

    // 6. Client body timeout -> Timeout(Body).
    let resp = client
      .send_request(Request::get("http://h/slow-resp-body").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body), "{version:?}");

    // 7. Client total timeout -> Timeout(Total).
    let err = client
      .send_request(Request::get("http://h/hang").unwrap())
      .await
      .unwrap_err();
    assert_eq!(
      err.error().kind(),
      ErrorKind::Timeout(Phase::Total),
      "{version:?}"
    );

    drop(client);
    let _ = stop_tx.send(());
    tokio::time::advance(Duration::from_secs(60)).await;
    let _ = srv.await.unwrap();
  }
}

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[tokio::test]
async fn http2_through_a_proxy() {
  use agnostic_net::TcpListener as _;
  use fulmar_net::{ProxyOptions, TlsClient, TlsServer};
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

  #[cfg(feature = "tls-aws-lc-rs")]
  let provider: CryptoProvider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  let provider: CryptoProvider = fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "proxy-h2-ca");
  let ca_key = KeyPair::generate().unwrap();
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let leaf_params =
    CertificateParams::new(["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
  let leaf_key = KeyPair::generate().unwrap();
  let leaf_cert: CertificateDer<'static> =
    leaf_params.signed_by(&leaf_key, &issuer).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());
  let mut roots = RootCertStore::empty();
  roots.add(issuer.der().clone()).unwrap();

  let provider = Arc::new(provider);
  let client_cfg = ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
    .with_root_certificates(roots)
    .with_no_client_auth()
    .unwrap();
  let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
    .unwrap();

  let tls_client = TlsClient::from_config(Arc::new(client_cfg));
  let tls_server = TlsServer::from_config(server_cfg, &[Version::H2, Version::Http11]).unwrap();

  // Hand-rolled CONNECT proxy over loopback TCP recording CONNECT heads and tunnel bytes.
  let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let connect_lines = Arc::new(Mutex::new(Vec::<String>::new()));
  let tunnel_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
  let refuse_407 = Arc::new(AtomicBool::new(false));

  let lines_p = Arc::clone(&connect_lines);
  let bytes_p = Arc::clone(&tunnel_bytes);
  let refuse_p = Arc::clone(&refuse_407);
  let proxy_task = tokio::spawn(async move {
    loop {
      let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let lines = Arc::clone(&lines_p);
      let bytes = Arc::clone(&bytes_p);
      let refuse = Arc::clone(&refuse_p);
      tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let head_end = loop {
          if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
          }
          let Ok(n) = client_sock.read(&mut tmp).await else {
            return;
          };
          if n == 0 {
            return;
          }
          buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let first_line = head.lines().next().unwrap_or("").to_owned();
        lines.lock().unwrap().push(first_line.clone());
        let trailing = buf.split_off(head_end);

        if refuse.load(Ordering::SeqCst) {
          let _ = client_sock
            .write_all(
              b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                proxy-authenticate: Basic realm=\"test\"\r\n\
                content-length: 0\r\n\r\n",
            )
            .await;
          return;
        }

        let target = first_line.split_whitespace().nth(1).unwrap_or("");
        let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
          return;
        };
        let _ = client_sock
          .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
          .await;
        if !trailing.is_empty() {
          bytes.lock().unwrap().extend_from_slice(&trailing);
          let _ = upstream.write_all(&trailing).await;
        }

        let (mut cr, mut cw) = client_sock.into_split();
        let (mut ur, mut uw) = upstream.into_split();
        let bytes_up = Arc::clone(&bytes);
        let c2u = tokio::spawn(async move {
          let mut b = [0u8; 4096];
          loop {
            match cr.read(&mut b).await {
              Ok(0) | Err(_) => break,
              Ok(n) => {
                bytes_up.lock().unwrap().extend_from_slice(&b[..n]);
                if uw.write_all(&b[..n]).await.is_err() {
                  break;
                }
              }
            }
          }
        });
        let u2c = tokio::spawn(async move {
          let mut b = [0u8; 4096];
          loop {
            match ur.read(&mut b).await {
              Ok(0) | Err(_) => break,
              Ok(n) => {
                if cw.write_all(&b[..n]).await.is_err() {
                  break;
                }
              }
            }
          }
        });
        let _ = c2u.await;
        let _ = u2c.await;
      });
    }
  });

  // 1. HTTPS + HTTP/2 through CONNECT proxy: proxy sees one CONNECT and no plaintext secret.
  {
    let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from((
      Ipv4Addr::LOCALHOST,
      0,
    )))
    .await
    .unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let srv_opts =
      ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server.clone())).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(crate::serve::<TokioNet, _, _, _>(
      listener,
      ServeOptions::new(srv_opts),
      |ex: Exchange<TokioNet>| async move {
        let (req, resp) = ex.into_parts();
        let path = req.head().path().to_owned();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body(path))
          .await;
      },
      async move {
        let _ = stop_rx.await;
      },
    ));

    let proxy = ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap();
    let handle = crate::tokio::ClientHandle::new(
      plain_options().with_dial(
        DialOptions::new()
          .with_tls(tls_client.clone())
          .with_proxy(proxy),
      ),
    )
    .unwrap();

    for i in 0..3usize {
      let url = format!("https://127.0.0.1:{}/secret-path-{i}", origin_addr.port());
      let resp = handle
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.info().and_then(|i| i.version()), Some(Version::H2));
      assert_eq!(
        resp.into_body().collect(64).await.unwrap(),
        format!("/secret-path-{i}").as_bytes()
      );
    }

    let lines = connect_lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "proxy must see one CONNECT: {lines:?}");
    assert!(lines[0].starts_with("CONNECT 127.0.0.1:"));
    let raw_tun = tunnel_bytes.lock().unwrap().clone();
    assert!(
      !raw_tun
        .windows(b"secret-path".len())
        .any(|w| w == b"secret-path"),
      "tunnel bytes through proxy must be TLS-encrypted"
    );

    drop(handle);
    let _ = stop_tx.send(());
    assert_eq!(srv.await.unwrap(), 0);
  }

  // 2. Proxy returns 407 -> `ProxyRefused` carrying the 407 response head.
  {
    refuse_407.store(true, Ordering::SeqCst);
    let proxy = ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap();
    let handle = crate::tokio::ClientHandle::new(
      plain_options().with_dial(
        DialOptions::new()
          .with_tls(tls_client.clone())
          .with_proxy(proxy),
      ),
    )
    .unwrap();
    let err = handle
      .send_request(Request::get("https://127.0.0.1:4444/auth").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::ProxyRefused);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    let head = err.error().head().expect("407 head attached");
    assert_eq!(head.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    refuse_407.store(false, Ordering::SeqCst);
  }

  // 3. Prior knowledge to an `http://` origin with a proxy: opens a CONNECT tunnel (never
  //    forward-proxy `GET http://...`) and runs HTTP/2 inside it.
  {
    connect_lines.lock().unwrap().clear();
    let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from((
      Ipv4Addr::LOCALHOST,
      0,
    )))
    .await
    .unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let srv_opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(crate::serve::<TokioNet, _, _, _>(
      listener,
      ServeOptions::new(srv_opts),
      |ex: Exchange<TokioNet>| async move {
        let (req, resp) = ex.into_parts();
        let path = req.head().path().to_owned();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body(path))
          .await;
      },
      async move {
        let _ = stop_rx.await;
      },
    ));

    let proxy = ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap();
    let handle = crate::tokio::ClientHandle::new(
      plain_options()
        .with_h2_prior_knowledge(true)
        .with_dial(DialOptions::new().with_proxy(proxy)),
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{}/h2c-proxy", origin_addr.port());
    let resp = handle
      .send_request(Request::get(&url).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.info().and_then(|i| i.version()), Some(Version::H2));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"/h2c-proxy");

    let lines = connect_lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert!(
      lines[0].starts_with("CONNECT 127.0.0.1:"),
      "prior-knowledge http origin through proxy must use CONNECT, got {:?}",
      lines[0]
    );

    drop(handle);
    let _ = stop_tx.send(());
    assert_eq!(srv.await.unwrap(), 0);
  }

  // 4. Link ends inside the FIRST TLS application-data record of a request AFTER a CONNECT
  //    exchange already went out on the underlying stream -> `RetryClass::Unprocessed`!
  {
    use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

    struct CutAfterTls {
      inner: End,
      budget: Arc<Mutex<Option<usize>>>,
      eof_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    }

    impl AsyncRead for CutAfterTls {
      fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
      }
    }

    impl AsyncWrite for CutAfterTls {
      fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let allowed = {
          let guard = self.budget.lock().unwrap();
          match *guard {
            None => buf.len(),
            Some(0) => {
              drop(guard);
              if let Some(tx) = self.eof_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              return Poll::Pending;
            }
            Some(rem) => buf.len().min(rem),
          }
        };
        match Pin::new(&mut self.inner).poll_write(cx, &buf[..allowed]) {
          Poll::Ready(Ok(n)) => {
            let mut hit_zero = false;
            {
              let mut guard = self.budget.lock().unwrap();
              if let Some(rem) = guard.as_mut() {
                *rem = rem.saturating_sub(n);
                hit_zero = *rem == 0;
              }
            }
            if hit_zero && let Some(tx) = self.eof_tx.lock().unwrap().take() {
              let _ = tx.send(());
            }
            Poll::Ready(Ok(n))
          }
          other => other,
        }
      }

      fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
      }

      fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
      }
    }

    let (c_end, mut s_end) = link(14_000, Plan::new());
    let budget = Arc::new(Mutex::new(None::<usize>));
    let (eof_tx, mut eof_rx) = oneshot::channel::<()>();
    let gated = CutAfterTls {
      inner: c_end,
      budget: Arc::clone(&budget),
      eof_tx: Arc::new(Mutex::new(Some(eof_tx))),
    };

    // Simulated proxy + TLS server on the right side of the link.
    let srv_tls = tls_server.clone();
    let srv_task = tokio::spawn(async move {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
          break;
        }
        let n = s_end.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      assert!(String::from_utf8_lossy(&buf).starts_with("CONNECT localhost:443 HTTP/1.1\r\n"));
      s_end
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
      s_end.flush().await.unwrap();

      let mut tls = srv_tls
        .accept(NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None)))
        .await
        .unwrap();
      let mut plain = Vec::new();
      loop {
        tokio::select! {
          _ = &mut eof_rx => break,
          res = tls.read(&mut tmp) => match res {
            Ok(0) | Err(_) => break,
            Ok(n) => plain.extend_from_slice(&tmp[..n]),
          },
        }
      }
      plain
    });

    let gated_slot = Arc::new(Mutex::new(Some(gated)));
    let tls_c = tls_client.clone();
    let budget_c = Arc::clone(&budget);
    let connector = SimConnector::new(move |_origin, alpn| {
      let end = gated_slot.lock().unwrap().take();
      let tls_c = tls_c.clone();
      let budget_c = Arc::clone(&budget_c);
      Box::pin(async move {
        let end = end.ok_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed))?;
        let mut plain = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
        // Perform the real HTTP CONNECT exchange on `plain` BEFORE wrapping it in TLS so
        // `plain.progress()` advances by the CONNECT request's bytes.
        let connect_req = b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n";
        let mut written = 0usize;
        poll_fn(|cx| {
          while written < connect_req.len() {
            match plain.poll_write(cx, &[io::IoSlice::new(&connect_req[written..])]) {
              Poll::Pending => return Poll::Pending,
              Poll::Ready(Ok(n)) => written += n,
              Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
          }
          plain.poll_flush(cx)
        })
        .await?;
        poll_fn(|cx| {
          loop {
            if let Some(pos) = plain.filled().windows(4).position(|w| w == b"\r\n\r\n") {
              plain.consume(pos + 4);
              return Poll::Ready(Ok::<(), Error>(()));
            }
            match plain.poll_fill(cx, 1024) {
              Poll::Pending => return Poll::Pending,
              Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)));
              }
              Poll::Ready(Ok(_)) => {}
              Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
          }
        })
        .await?;
        assert!(plain.progress().exposed() >= connect_req.len() as u64);

        let tls = tls_c.connect(plain, "localhost", &alpn).await?;
        // Arm cut after 10 ciphertext bytes of the FIRST post-handshake TLS record.
        *budget_c.lock().unwrap() = Some(10);
        Ok(tls)
      })
    });

    let (client, _dials) = make_client(connector, plain_options());
    let req = Request::post("https://localhost/order")
      .unwrap()
      .with_retry(false)
      .with_body("order-via-proxy");
    let send_err = client.send_request(req).await.unwrap_err();
    assert_eq!(
      send_err.error().retry_class(),
      RetryClass::Unprocessed,
      "cut inside first TLS record behind CONNECT must stay Unprocessed, got {:?}",
      send_err.error()
    );
    assert!(send_err.into_parts().1.is_some());

    let decrypted = srv_task.await.unwrap();
    assert!(
      decrypted.is_empty(),
      "server decrypted {} bytes from a cut TLS record",
      decrypted.len()
    );
  }

  proxy_task.abort();
}
