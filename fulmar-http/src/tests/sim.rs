//! Client behavior tests over `http-sim` and custom [`Wire`] implementations on tokio's paused
//! clock.

use crate::{
  Body, ClientOptions, ConnectInfo, Error, ErrorKind, Fields, Origin, Phase, PoolLimits, Request,
  Response, RetryClass, SendError, StatusCode, Timeouts, Version, client::Client, wire::Wire,
};
use agnostic_lite::tokio::TokioRuntime;
use fulmar_h1::{ClientOptions as H1ClientOptions, H1Connection};
use fulmar_net::{
  Change, ClientPool, Established, Home, LazyTimer, Lease, NetStream, Protocol, SharedConnection,
};
use fulmar_proto::pool::Shared;
use futures_util::future::poll_fn;
use http_sim::{End, Plan, Script, Side, Trace};
use std::{
  collections::VecDeque,
  future::{Future, pending},
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll},
  time::{Duration, Instant},
};

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = <TokioNet as agnostic_net::Net>::TcpStream;

/// Handler invoked when a [`SimShared`] connection receives a request in [`Wire::exchange`].
type SharedExchangeFn = Arc<
  dyn Fn(
      Request,
      Option<Instant>,
    ) -> Pin<Box<dyn Future<Output = Result<Response, SendError>> + Send>>
    + Send
    + Sync,
>;

/// Factory invoked on each [`Protocol::connect`] call in [`SimWire`].
type ConnectFactory = Box<
  dyn FnMut(
      Origin,
      Version,
    ) -> Pin<Box<dyn Future<Output = Result<Established<SimWire>, Error>> + Send>>
    + Send,
>;

#[derive(Clone)]
struct SimShared {
  version: Version,
  open: Arc<AtomicBool>,
  exchange: SharedExchangeFn,
}

impl Shared for SimShared {
  fn version(&self) -> Version {
    self.version
  }

  fn is_open(&self) -> bool {
    self.open.load(Ordering::SeqCst)
  }

  fn free_streams(&self) -> usize {
    16
  }

  fn queued(&self) -> usize {
    0
  }
}

impl SharedConnection for SimShared {
  fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
    Poll::Pending
  }
}

/// Test [`Wire`] implementation whose connections come from a queue of scripted factories.
struct SimWire {
  only_exclusive: bool,
  dials: Arc<AtomicUsize>,
  seen_at_most: Arc<Mutex<Vec<Version>>>,
  queue: Mutex<VecDeque<ConnectFactory>>,
}

impl SimWire {
  fn new(only_exclusive: bool) -> Self {
    Self {
      only_exclusive,
      dials: Arc::new(AtomicUsize::new(0)),
      seen_at_most: Arc::new(Mutex::new(Vec::new())),
      queue: Mutex::new(VecDeque::new()),
    }
  }

  fn push(&self, factory: ConnectFactory) {
    self.queue.lock().unwrap().push_back(factory);
  }

  fn push_h1(&self, end: End, h1_opts: H1ClientOptions) {
    let mut slot = Some(end);
    self.push(Box::new(move |_origin, _at_most| {
      let end = slot.take().expect("factory used once");
      let opts = h1_opts.clone();
      Box::pin(async move {
        let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
        Ok(Established::Exclusive(H1Connection::new(stream, &opts)))
      })
    }));
  }

  fn push_error(&self, err: Error) {
    self.push(Box::new(move |_origin, _at_most| {
      let err = err.clone();
      Box::pin(async move { Err(err) })
    }));
  }
}

impl Protocol for SimWire {
  type Exclusive = H1Connection<TokioNet, Home<Self>>;
  type Shared = SimShared;

  fn connect(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    self.dials.fetch_add(1, Ordering::SeqCst);
    self.seen_at_most.lock().unwrap().push(at_most);
    let factory = self.queue.lock().unwrap().pop_front();
    match factory {
      Some(mut factory) => factory(to.clone(), at_most),
      None => Box::pin(async { Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed)) }),
    }
  }

  fn only_exclusive(&self, _to: &Origin) -> bool {
    self.only_exclusive
  }
}

impl Wire for SimWire {
  type Runtime = TokioRuntime;

  async fn exchange(
    lease: Lease<Self>,
    request: Request,
    total: Option<Instant>,
  ) -> Result<Response, SendError> {
    match lease {
      Lease::Exclusive { connection, home } => connection.send_request(home, request, total).await,
      Lease::Shared { connection, .. } => (connection.exchange)(request, total).await,
    }
  }
}

fn make_sim_client(wire: SimWire, options: ClientOptions) -> (Client<SimWire>, Arc<AtomicUsize>) {
  let dials = Arc::clone(&wire.dials);
  let split = options.validate_and_split().unwrap();
  let pool = ClientPool::new(wire, split.pool, &split.timeouts);
  (Client::new(pool, split.config), dials)
}

fn h1_opts(options: &ClientOptions) -> H1ClientOptions {
  H1ClientOptions::new()
    .with_limits(*options.limits())
    .with_timeouts(*options.timeouts())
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

fn ok_response(body: &str) -> Vec<u8> {
  format!(
    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

/// Fault injected into an `http-sim` link for `an_order_goes_out_once`.
#[derive(Clone, Copy, Debug)]
enum FaultKind {
  Close,
  Reset,
  Stall,
}

/// Fault armed on an `End` after a warm-up exchange completes, used for `k == 0` on reused
/// connections so the fault never fires before the warm-up exchange finishes.
const ARM_PASS: u8 = 0;
const ARM_WRITE_CLOSE: u8 = 1;
const ARM_WRITE_RESET: u8 = 2;
const ARM_WRITE_STALL: u8 = 3;
const ARM_READ_RESET: u8 = 4;

struct ArmedEnd {
  inner: End,
  mode: Arc<std::sync::atomic::AtomicU8>,
}

impl futures_util::AsyncRead for ArmedEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<std::io::Result<usize>> {
    match self.mode.load(Ordering::SeqCst) {
      ARM_WRITE_RESET | ARM_READ_RESET => Poll::Ready(Err(std::io::Error::from(
        std::io::ErrorKind::ConnectionReset,
      ))),
      _ => Pin::new(&mut self.inner).poll_read(cx, buf),
    }
  }
}

impl futures_util::AsyncWrite for ArmedEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    match self.mode.load(Ordering::SeqCst) {
      ARM_WRITE_CLOSE => Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))),
      ARM_WRITE_RESET => Poll::Ready(Err(std::io::Error::from(
        std::io::ErrorKind::ConnectionReset,
      ))),
      ARM_WRITE_STALL => Poll::Pending,
      _ => Pin::new(&mut self.inner).poll_write(cx, buf),
    }
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    match self.mode.load(Ordering::SeqCst) {
      ARM_WRITE_CLOSE => Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))),
      ARM_WRITE_RESET => Poll::Ready(Err(std::io::Error::from(
        std::io::ErrorKind::ConnectionReset,
      ))),
      ARM_WRITE_STALL => Poll::Pending,
      _ => Pin::new(&mut self.inner).poll_flush(cx),
    }
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

#[tokio::test(start_paused = true)]
async fn an_order_goes_out_once() {
  let opts = plain_options().with_timeouts(
    Timeouts::client()
      .with_write(Some(Duration::from_secs(2)))
      .with_response_head(Some(Duration::from_secs(2)))
      .with_body(Some(Duration::from_secs(2))),
  );

  // Exact wire sizes of warm-up GET, unmarked POST, and 200 answers.
  let warmup_req = b"GET /w HTTP/1.1\r\nhost: h\r\n\r\n";
  let warmup_ans = ok_response("w");
  let order_req = b"POST /o HTTP/1.1\r\nhost: h\r\ncontent-length: 7\r\n\r\norder=1";
  let order_ans = ok_response("ok");

  for reused in [false, true] {
    for side in [Side::Left, Side::Right] {
      let max_k = match side {
        Side::Left => order_req.len(),
        Side::Right => order_ans.len(),
      };
      let prefix_len = match (reused, side) {
        (false, _) => 0usize,
        (true, Side::Left) => warmup_req.len(),
        (true, Side::Right) => warmup_ans.len(),
      };

      for fault in [FaultKind::Close, FaultKind::Reset, FaultKind::Stall] {
        for k in 0..=max_k {
          // On a reused connection, `k == 0` must fire right AFTER the warm-up exchange
          // completes rather than cutting off the warm-up exchange itself.
          let arm_after_warmup = reused && k == 0;
          let plan = if arm_after_warmup {
            Plan::new()
          } else {
            let at = (prefix_len + k) as u64;
            match fault {
              FaultKind::Close => Plan::new().with_close(side, at),
              FaultKind::Reset => Plan::new().with_reset(side, at),
              FaultKind::Stall => Plan::new().with_stall(side, at, Duration::from_secs(60)),
            }
          };

          let (c1, s1) = http_sim::link(1, plan);
          let trace1 = c1.trace();
          let mut script1 = Script::new(s1);
          if reused {
            script1 = script1.answer(warmup_ans.clone());
          }
          if arm_after_warmup && side == Side::Right {
            match fault {
              FaultKind::Close => script1 = script1.then_close(),
              FaultKind::Stall => {}
              FaultKind::Reset => script1 = script1.answer(order_ans.clone()),
            }
          } else {
            script1 = script1.answer(order_ans.clone());
          }
          let srv1 = tokio::spawn(script1.run());

          // Second connection in case the client attempts a retry.
          let (c2, s2) = http_sim::link(2, Plan::new());
          let trace2 = c2.trace();
          let srv2 = tokio::spawn(Script::new(s2).answer(order_ans.clone()).run());

          let wire = SimWire::new(true);
          let arm_mode = Arc::new(std::sync::atomic::AtomicU8::new(ARM_PASS));
          if arm_after_warmup {
            let mode_cl = Arc::clone(&arm_mode);
            let h1 = h1_opts(&opts);
            let mut slot = Some(c1);
            wire.push(Box::new(move |_origin, _at_most| {
              let end = slot.take().expect("factory used once");
              let armed = ArmedEnd {
                inner: end,
                mode: Arc::clone(&mode_cl),
              };
              let opts = h1.clone();
              Box::pin(async move {
                let stream = NetStream::<TokioTcp>::boxed(armed, ConnectInfo::new(None));
                Ok(Established::Exclusive(H1Connection::new(stream, &opts)))
              })
            }));
          } else {
            wire.push_h1(c1, h1_opts(&opts));
          }
          wire.push_h1(c2, h1_opts(&opts));
          let (client, _dials) = make_sim_client(wire, opts.clone());

          if reused {
            let warm = client
              .send_request(Request::get("http://h/w").unwrap())
              .await
              .unwrap();
            assert_eq!(warm.into_body().collect(64).await.unwrap(), b"w");
            if arm_after_warmup {
              let next_mode = match (side, fault) {
                (Side::Left, FaultKind::Close) => ARM_WRITE_CLOSE,
                (Side::Left, FaultKind::Reset) => ARM_WRITE_RESET,
                (Side::Left, FaultKind::Stall) => ARM_WRITE_STALL,
                (Side::Right, FaultKind::Reset) => ARM_READ_RESET,
                (Side::Right, FaultKind::Close | FaultKind::Stall) => ARM_PASS,
              };
              arm_mode.store(next_mode, Ordering::SeqCst);
            }
          }

          let post = Request::post("http://h/o").unwrap().with_body("order=1");
          if let Ok(resp) = client.send_request(post).await {
            let _ = resp.into_body().collect(64).await;
          }
          drop(client);

          let sent1 = trace1.sent();
          let sent2 = trace2.sent();
          let post_on_1 = if reused {
            sent1.get(warmup_req.len()..).unwrap_or(&[])
          } else {
            sent1.as_slice()
          };
          let post_on_2 = sent2.as_slice();

          let connections_with_order_bytes =
            usize::from(!post_on_1.is_empty()) + usize::from(!post_on_2.is_empty());
          assert!(
            connections_with_order_bytes <= 1,
            "unmarked POST sent bytes on {connections_with_order_bytes} connections \
             (reused={reused}, side={side:?}, fault={fault:?}, k={k}, \
             on1={}, on2={})",
            post_on_1.len(),
            post_on_2.len()
          );

          // Also verify what the servers actually parsed never contains the order twice.
          let mut parsed_orders = 0usize;
          let r1 = srv1.await.unwrap();
          for req in r1 {
            if req.starts_with(b"POST /o") {
              parsed_orders += 1;
            }
          }
          let r2 = srv2.await.unwrap();
          for req in r2 {
            if req.starts_with(b"POST /o") {
              parsed_orders += 1;
            }
          }
          assert!(
            parsed_orders <= 1,
            "servers observed {parsed_orders} copies of unmarked POST \
             (reused={reused}, side={side:?}, fault={fault:?}, k={k})"
          );
        }
      }
    }
  }
}

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
mod tls_sim {
  use super::*;
  use fulmar_net::{InputEnd, TlsClient, TlsServer};
  use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
  use std::{io, task::Waker};

  struct GateState {
    /// `None`: pass through (handshake). `Some(left)`: allow `left` more bytes then stall.
    budget: Option<usize>,
    /// Once true, count every byte written afterwards (must stay 0 after abort).
    aborted_check: bool,
    bytes_after_stall: usize,
    close_called_after_stall: bool,
    waker: Option<Waker>,
  }

  /// Wrapper over `http_sim::End` that lets a test arm a mid-record write stall right after the
  /// TLS handshake finishes, then later unstall the link to verify no trailing bytes or alerts
  /// leave after `abort`.
  struct GatedEnd {
    inner: End,
    state: Arc<Mutex<GateState>>,
  }

  impl GatedEnd {
    fn new(inner: End) -> (Self, Arc<Mutex<GateState>>) {
      let state = Arc::new(Mutex::new(GateState {
        budget: None,
        aborted_check: false,
        bytes_after_stall: 0,
        close_called_after_stall: false,
        waker: None,
      }));
      (
        Self {
          inner,
          state: Arc::clone(&state),
        },
        state,
      )
    }
  }

  impl AsyncRead for GatedEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for GatedEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let allowed = {
        let mut st = self.state.lock().unwrap();
        if st.aborted_check {
          st.bytes_after_stall += buf.len();
        }
        match st.budget {
          None => buf.len(),
          Some(0) => {
            st.waker = Some(cx.waker().clone());
            return Poll::Pending;
          }
          Some(rem) => buf.len().min(rem),
        }
      };
      match Pin::new(&mut self.inner).poll_write(cx, &buf[..allowed]) {
        Poll::Ready(Ok(n)) => {
          let mut st = self.state.lock().unwrap();
          if let Some(rem) = &mut st.budget {
            *rem = rem.saturating_sub(n);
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
      {
        let mut st = self.state.lock().unwrap();
        if st.budget.is_some() || st.aborted_check {
          st.close_called_after_stall = true;
        }
      }
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

  // Either or both crypto providers may be enabled, which `vec!` cannot express.
  #[allow(clippy::vec_init_then_push)]
  fn enabled_providers() -> Vec<fulmar_tls::rustls::crypto::CryptoProvider> {
    let mut providers = Vec::new();
    #[cfg(feature = "tls-ring")]
    providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    #[cfg(feature = "tls-aws-lc-rs")]
    providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
    providers
  }

  fn make_tls_pair(provider: fulmar_tls::rustls::crypto::CryptoProvider) -> (TlsClient, TlsServer) {
    use fulmar_tls::{
      SystemClock,
      rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::Identity,
        pki_types::{CertificateDer, PrivateKeyDer},
      },
    };
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "sim-ca");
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
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
      .unwrap();

    (
      TlsClient::from_config(Arc::new(client_cfg)),
      TlsServer::from_config(server_cfg, &[Version::Http11]).unwrap(),
    )
  }

  #[tokio::test(start_paused = true)]
  async fn a_stuck_record_never_arrives() {
    for provider in enabled_providers() {
      let (tls_client, tls_server) = make_tls_pair(provider);
      let opts =
        plain_options().with_timeouts(Timeouts::client().with_write(Some(Duration::from_secs(2))));
      let conn_opts = h1_opts(&opts);

      // Connection 1: stalls after 10 bytes of the first application-data TLS record.
      let (c1, s1) = http_sim::link(10, Plan::new());
      let (gated_c1, gate1) = GatedEnd::new(c1);
      let srv1_tls = tls_server.clone();
      let srv1 = tokio::spawn(async move {
        let mut stream = srv1_tls
          .accept(NetStream::<TokioTcp>::boxed(s1, ConnectInfo::new(None)))
          .await
          .unwrap();
        let mut received = Vec::new();
        let _ = stream.read_to_end(&mut received).await;
        (received, stream.input_end())
      });

      // Connection 2: clean link that receives the caller's retry once.
      let (c2, s2) = http_sim::link(11, Plan::new());
      let srv2_tls = tls_server.clone();
      let srv2 = tokio::spawn(async move {
        let mut stream = srv2_tls
          .accept(NetStream::<TokioTcp>::boxed(s2, ConnectInfo::new(None)))
          .await
          .unwrap();
        let mut buf = vec![0u8; 4096];
        let mut received = Vec::new();
        while !received.ends_with(b"order-body-77") {
          let n = stream.read(&mut buf).await.unwrap();
          assert!(n > 0, "unexpected EOF on server 2");
          received.extend_from_slice(&buf[..n]);
        }
        stream.write_all(&ok_response("placed")).await.unwrap();
        stream.flush().await.unwrap();
        received
      });

      let wire = SimWire::new(true);
      {
        let tls_c = tls_client.clone();
        let gate_ref = Arc::clone(&gate1);
        let co = conn_opts.clone();
        let mut slot = Some(gated_c1);
        wire.push(Box::new(move |_origin, _at_most| {
          let end = slot.take().unwrap();
          let tls_c = tls_c.clone();
          let gate_ref = Arc::clone(&gate_ref);
          let co = co.clone();
          Box::pin(async move {
            let plain = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
            let tls = tls_c
              .connect(plain, "localhost", &[Version::Http11])
              .await?;
            // Arm the mid-record stall right after the TLS handshake completes.
            gate_ref.lock().unwrap().budget = Some(10);
            Ok(Established::Exclusive(H1Connection::new(tls, &co)))
          })
        }));
      }
      {
        let tls_c = tls_client;
        let co = conn_opts;
        let mut slot = Some(c2);
        wire.push(Box::new(move |_origin, _at_most| {
          let end = slot.take().unwrap();
          let tls_c = tls_c.clone();
          let co = co.clone();
          Box::pin(async move {
            let plain = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
            let tls = tls_c
              .connect(plain, "localhost", &[Version::Http11])
              .await?;
            Ok(Established::Exclusive(H1Connection::new(tls, &co)))
          })
        }));
      }

      let (client, _dials) = make_sim_client(wire, opts);
      let req = Request::post("https://localhost/order")
        .unwrap()
        .with_body("order-body-77");

      let send_err = client.send_request(req).await.unwrap_err();
      assert_eq!(send_err.error().kind(), ErrorKind::Timeout(Phase::Write));
      assert_eq!(send_err.error().retry_class(), RetryClass::Unprocessed);
      let (_, returned) = send_err.into_parts();
      let returned_req = *returned.expect("unprocessed order must come back");

      // Unstall the link: the connection was aborted, so nothing more may reach server 1.
      {
        let mut st = gate1.lock().unwrap();
        st.aborted_check = true;
        st.budget = None;
        if let Some(waker) = st.waker.take() {
          waker.wake();
        }
      }
      let (srv1_plain, srv1_end) = srv1.await.unwrap();
      assert!(
        srv1_plain.is_empty(),
        "peer decrypted {} bytes from a stuck record",
        srv1_plain.len()
      );
      assert_ne!(
        srv1_end,
        Some(InputEnd::Clean),
        "abort must not send a close_notify alert"
      );
      {
        let st = gate1.lock().unwrap();
        assert_eq!(st.bytes_after_stall, 0);
        assert!(!st.close_called_after_stall);
      }

      // Now the caller repeats the order once and it arrives cleanly on server 2.
      let resp = client.send_request(returned_req).await.unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"placed");
      let srv2_plain = srv2.await.unwrap();
      assert!(srv2_plain.ends_with(b"order-body-77"));
    }
  }
}

#[tokio::test(start_paused = true)]
async fn a_stale_connection_costs_nothing() {
  let opts = plain_options();
  let warm_req = b"GET /warm HTTP/1.1\r\nhost: h\r\n\r\n";

  // Cases 1 & 2: server closes right behind the warm-up answer (immediately, and with a 5 ms
  // delay so the FIN arrives while the client is already writing request 2).
  for delayed in [false, true] {
    let plan = if delayed {
      Plan::new().with_delays(Duration::from_millis(5)..Duration::from_millis(6))
    } else {
      Plan::new()
    };
    let (c1, s1) = http_sim::link(19, plan);
    let _srv1 = tokio::spawn(Script::new(s1).answer(ok_response("1")).then_close().run());

    let (c2, s2) = http_sim::link(21, Plan::new());
    let _srv2 = tokio::spawn(Script::new(s2).answer(ok_response("2")).run());

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    wire.push_h1(c2, h1_opts(&opts));
    let (client, dials) = make_sim_client(wire, opts.clone());

    let r1 = client
      .send_request(Request::get("http://h/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"1");

    let r2 = client
      .send_request(Request::get("http://h/second").unwrap())
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"2");
    assert_eq!(dials.load(Ordering::SeqCst), 2);
  }

  // Cases 3–5: server closes after the client has written 1, 5, or all bytes of request 2.
  for close_offset in [1usize, 5, warm_req.len()] {
    let close_at = (warm_req.len() + close_offset) as u64;
    let (c1, s1) = http_sim::link(20, Plan::new().with_close(Side::Left, close_at));
    let _srv1 = tokio::spawn(Script::new(s1).answer(ok_response("1")).run());

    // Connection 2 is fresh and answers request 2.
    let (c2, s2) = http_sim::link(21, Plan::new());
    let _srv2 = tokio::spawn(Script::new(s2).answer(ok_response("2")).run());

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    wire.push_h1(c2, h1_opts(&opts));
    let (client, dials) = make_sim_client(wire, opts.clone());

    let r1 = client
      .send_request(Request::get("http://h/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"1");

    let r2 = client
      .send_request(Request::get("http://h/second").unwrap())
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"2");
    assert_eq!(dials.load(Ordering::SeqCst), 2);
  }
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_somebody_else_has_used() {
  // One connection place: request 2 enters checkout BEFORE request 1 finishes using connection 1.
  // When request 1 parks connection 1, request 2 receives it (`home.is_reused() == true`).
  // The server then closes connection 1 as request 2 writes.
  // A GET retries on a fresh connection; an unmarked POST is reported as `IdleClosed`.
  let opts = plain_options().with_pool(PoolLimits::default().with_max_connections_per_origin(1));

  // Part 1: GET is repeated on a fresh connection when connection 1 closes mid-request-2.
  {
    let req1_bytes = b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\n";
    let (c1, s1) = http_sim::link(
      30,
      Plan::new()
        .with_delays(Duration::from_millis(20)..Duration::from_millis(21))
        .with_close(Side::Left, (req1_bytes.len() + 1) as u64),
    );
    let _srv1 = tokio::spawn(Script::new(s1).answer(ok_response("first")).run());

    let (c2, s2) = http_sim::link(31, Plan::new());
    let _srv2 = tokio::spawn(Script::new(s2).answer(ok_response("fresh")).run());

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    wire.push_h1(c2, h1_opts(&opts));
    let (client, dials) = make_sim_client(wire, opts.clone());
    let client = Arc::new(client);

    let c_a = Arc::clone(&client);
    let t1 = tokio::spawn(async move {
      let r = c_a
        .send_request(Request::get("http://h/1").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"first");
    });

    // Yield until request 1 owns the one place, then start request 2 so it waits in the pool.
    tokio::task::yield_now().await;
    let c_b = Arc::clone(&client);
    let t2 = tokio::spawn(async move {
      let r = c_b
        .send_request(Request::get("http://h/2").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });

    t1.await.unwrap();
    let body2 = t2.await.unwrap();
    assert_eq!(body2, b"fresh");
    assert_eq!(dials.load(Ordering::SeqCst), 2);
  }

  // Part 2: unmarked POST is NOT repeated and reports `IdleClosed`.
  {
    let req1_bytes = b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\n";
    // Close right after byte 1 of request 2 so request 2 writes into the reused connection and
    // hits EOF before any answer byte arrives -> `IdleClosed`.
    let (c1, s1) = http_sim::link(
      32,
      Plan::new()
        .with_delays(Duration::from_millis(20)..Duration::from_millis(21))
        .with_close(Side::Left, (req1_bytes.len() + 1) as u64),
    );
    let _srv1 = tokio::spawn(Script::new(s1).answer(ok_response("first")).run());

    let (c2, s2) = http_sim::link(33, Plan::new());
    let _srv2 = tokio::spawn(Script::new(s2).answer(ok_response("must-not-run")).run());

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    wire.push_h1(c2, h1_opts(&opts));
    let (client, dials) = make_sim_client(wire, opts);
    let client = Arc::new(client);

    let c_a = Arc::clone(&client);
    let t1 = tokio::spawn(async move {
      let r = c_a
        .send_request(Request::get("http://h/1").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"first");
    });

    tokio::task::yield_now().await;
    let c_b = Arc::clone(&client);
    let t2 = tokio::spawn(async move {
      c_b
        .send_request(Request::post("http://h/order").unwrap().with_body("x"))
        .await
    });

    t1.await.unwrap();
    let err = t2.await.unwrap().unwrap_err();
    assert_eq!(
      err.error().retry_class(),
      RetryClass::IdleClosed,
      "unmarked POST on connection used by earlier request must report IdleClosed, got {:?}",
      err.error()
    );
    assert_eq!(
      dials.load(Ordering::SeqCst),
      1,
      "unmarked POST must not trigger a retry dial"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn an_older_version_is_tried() {
  let opts = plain_options();

  // Case 1: Shared H2 connection returns `OtherVersion` with `RetryClass::Unknown`.
  // GET retries over HTTP/1.1; unmarked POST is reported; marked POST retries over HTTP/1.1.
  {
    let shared = SimShared {
      version: Version::H2,
      open: Arc::new(AtomicBool::new(true)),
      exchange: Arc::new(|req, _total| {
        Box::pin(async move {
          Err(SendError::new(
            Error::new(ErrorKind::OtherVersion, RetryClass::Unknown),
            Some(Box::new(req)),
          ))
        })
      }),
    };

    let (c1, s1) = http_sim::link(40, Plan::new());
    let _srv1 = tokio::spawn(
      Script::new(s1)
        .answer(ok_response("h1-get"))
        .answer(ok_response("h1-marked-post"))
        .run(),
    );

    let wire = SimWire::new(false);
    let seen_at_most = Arc::clone(&wire.seen_at_most);
    let h1_opt = h1_opts(&opts);
    let h1_slot = Arc::new(Mutex::new(Some(c1)));
    for _ in 0..4 {
      let sh = shared.clone();
      let slot = Arc::clone(&h1_slot);
      let co = h1_opt.clone();
      wire.push(Box::new(move |_origin, at_most| {
        let sh = sh.clone();
        let slot = Arc::clone(&slot);
        let co = co.clone();
        Box::pin(async move {
          if at_most >= Version::H2 {
            Ok(Established::Shared(sh))
          } else {
            let end = slot.lock().unwrap().take().expect("one h1 fallback");
            let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
            Ok(Established::Exclusive(H1Connection::new(stream, &co)))
          }
        })
      }));
    }

    let (client, _dials) = make_sim_client(wire, opts.clone());

    // GET falls back to HTTP/1.1.
    let resp = client
      .send_request(Request::get("https://h/a").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"h1-get");

    // Unmarked POST is NOT retried when class is `Unknown`.
    let err = client
      .send_request(Request::post("https://h/b").unwrap().with_body("order"))
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::OtherVersion);
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert!(err.into_parts().1.is_some());

    // Idempotent POST falls back to HTTP/1.1 (reusing the parked HTTP/1.1 connection).
    let resp = client
      .send_request(
        Request::post("https://h/c")
          .unwrap()
          .with_idempotent(true)
          .with_body("idem"),
      )
      .await
      .unwrap();
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"h1-marked-post"
    );

    assert!(seen_at_most.lock().unwrap().contains(&Version::Http11));
  }

  // Case 2: Shared H2 connection returns `OtherVersion` with `RetryClass::Unprocessed`.
  // Both GET and unmarked POST retry over HTTP/1.1.
  {
    let shared = SimShared {
      version: Version::H2,
      open: Arc::new(AtomicBool::new(true)),
      exchange: Arc::new(|req, _total| {
        Box::pin(async move {
          Err(SendError::new(
            Error::new(ErrorKind::OtherVersion, RetryClass::Unprocessed),
            Some(Box::new(req)),
          ))
        })
      }),
    };

    let (c1, s1) = http_sim::link(41, Plan::new());
    let _srv1 = tokio::spawn(
      Script::new(s1)
        .answer(ok_response("h1-get-2"))
        .answer(ok_response("h1-post-2"))
        .run(),
    );

    let wire = SimWire::new(false);
    let h1_opt = h1_opts(&opts);
    let h1_slot = Arc::new(Mutex::new(Some(c1)));
    for _ in 0..4 {
      let sh = shared.clone();
      let slot = Arc::clone(&h1_slot);
      let co = h1_opt.clone();
      wire.push(Box::new(move |_origin, at_most| {
        let sh = sh.clone();
        let slot = Arc::clone(&slot);
        let co = co.clone();
        Box::pin(async move {
          if at_most >= Version::H2 {
            Ok(Established::Shared(sh))
          } else {
            let end = slot.lock().unwrap().take().expect("one h1 fallback");
            let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
            Ok(Established::Exclusive(H1Connection::new(stream, &co)))
          }
        })
      }));
    }

    let (client, _dials) = make_sim_client(wire, opts);

    let r1 = client
      .send_request(Request::get("https://h/a").unwrap())
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"h1-get-2");

    let r2 = client
      .send_request(Request::post("https://h/b").unwrap().with_body("unmarked"))
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"h1-post-2");
  }
}

#[tokio::test(start_paused = true)]
async fn what_must_not_be_repeated() {
  let opts = plain_options();

  // Connect-phase failures (`Resolve`, `Connect`, `Tls`, `ProxyRefused`, dial timeouts):
  // each fails after exactly one dial.
  for kind in [
    ErrorKind::Resolve,
    ErrorKind::Connect,
    ErrorKind::Tls,
    ErrorKind::ProxyRefused,
    ErrorKind::Timeout(Phase::Resolve),
    ErrorKind::Timeout(Phase::Connect),
    ErrorKind::Timeout(Phase::Tls),
    ErrorKind::Timeout(Phase::Proxy),
  ] {
    let wire = SimWire::new(true);
    wire.push_error(Error::new(kind, RetryClass::Unprocessed));
    wire.push_error(Error::new(ErrorKind::Internal, RetryClass::Unknown));
    let (client, dials) = make_sim_client(wire, opts.clone());

    let err = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), kind);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(dials.load(Ordering::SeqCst), 1, "must not retry {kind:?}");
  }

  // Full pool (`PoolFull`): 0 extra dials.
  {
    let pool_opts = plain_options().with_pool(
      PoolLimits::default()
        .with_max_connections_per_origin(1)
        .with_max_waiters_per_origin(0),
    );
    let wire = SimWire::new(true);
    wire.push(Box::new(|_origin, _at_most| Box::pin(pending())));
    let (client, dials) = make_sim_client(wire, pool_opts);
    let client = Arc::new(client);

    let c1 = Arc::clone(&client);
    let holder =
      tokio::spawn(async move { c1.send_request(Request::get("http://h/1").unwrap()).await });
    tokio::task::yield_now().await;

    let err = client
      .send_request(Request::get("http://h/2").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::PoolFull);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    holder.abort();
  }

  // `Timeout(PoolWait)`: one pool wait, no retry.
  {
    let pool_opts = plain_options()
      .with_pool(PoolLimits::default().with_max_connections_per_origin(1))
      .with_timeouts(Timeouts::client().with_pool_wait(Some(Duration::from_secs(2))));
    let wire = SimWire::new(true);
    wire.push(Box::new(|_origin, _at_most| Box::pin(pending())));
    let (client, dials) = make_sim_client(wire, pool_opts);
    let client = Arc::new(client);

    let c1 = Arc::clone(&client);
    let holder =
      tokio::spawn(async move { c1.send_request(Request::get("http://h/1").unwrap()).await });
    tokio::task::yield_now().await;

    let start = LazyTimer::<TokioRuntime>::now();
    let err = client
      .send_request(Request::get("http://h/2").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::PoolWait));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      Duration::from_secs(2)
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    holder.abort();
  }

  // Exchange timeouts (`Write`, `ResponseHead`, `Total`), even on a reused connection: no retry.
  for phase in [Phase::Write, Phase::ResponseHead, Phase::Total] {
    let timeouts = match phase {
      Phase::Write => Timeouts::client().with_write(Some(Duration::from_secs(2))),
      Phase::ResponseHead => Timeouts::client().with_response_head(Some(Duration::from_secs(2))),
      Phase::Total => Timeouts::client().with_total(Some(Duration::from_secs(2))),
      _ => unreachable!(),
    };
    let topts = plain_options().with_timeouts(timeouts);
    let warm_req = b"GET /w HTTP/1.1\r\nhost: h\r\n\r\n";
    let plan = match phase {
      Phase::Write => {
        Plan::new().with_stall(Side::Left, warm_req.len() as u64, Duration::from_secs(60))
      }
      Phase::ResponseHead | Phase::Total => Plan::new(),
      _ => unreachable!(),
    };

    let (c1, s1) = http_sim::link(50, plan);
    let _srv1 = tokio::spawn(Script::new(s1).answer(ok_response("w")).run());
    let (c2, s2) = http_sim::link(51, Plan::new());
    let _srv2 = tokio::spawn(Script::new(s2).answer(ok_response("no")).run());

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&topts));
    wire.push_h1(c2, h1_opts(&topts));
    let (client, dials) = make_sim_client(wire, topts);

    let w = client
      .send_request(Request::get("http://h/w").unwrap())
      .await
      .unwrap();
    assert_eq!(w.into_body().collect(64).await.unwrap(), b"w");

    let err = client
      .send_request(Request::get("http://h/stall").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(phase));
    assert_eq!(dials.load(Ordering::SeqCst), 1, "must not retry {phase:?}");
  }
}

#[tokio::test(start_paused = true)]
async fn one_repeat_and_no_more() {
  let opts = plain_options();
  let warm_req = b"GET /w HTTP/1.1\r\nhost: h\r\n\r\n";

  // Connection 1 answers warm-up, then dies as soon as request 2 writes.
  let (c1, s1) = http_sim::link(
    60,
    Plan::new().with_close(Side::Left, (warm_req.len() + 1) as u64),
  );
  let _srv1 = tokio::spawn(Script::new(s1).answer(ok_response("w")).run());

  // Connection 2 also closes at once; connection 3 must never be dialled.
  let (c2, s2) = http_sim::link(61, Plan::new().with_close(Side::Left, 1));
  let _srv2 = tokio::spawn(Script::new(s2).run());

  let (c3, s3) = http_sim::link(62, Plan::new());
  let _srv3 = tokio::spawn(Script::new(s3).answer(ok_response("never")).run());

  let wire = SimWire::new(true);
  wire.push_h1(c1, h1_opts(&opts));
  wire.push_h1(c2, h1_opts(&opts));
  wire.push_h1(c3, h1_opts(&opts));
  let (client, dials) = make_sim_client(wire, opts);

  let warm = client
    .send_request(Request::get("http://h/w").unwrap())
    .await
    .unwrap();
  assert_eq!(warm.into_body().collect(64).await.unwrap(), b"w");
  assert_eq!(dials.load(Ordering::SeqCst), 1);

  let err = client
    .send_request(Request::get("http://h/again").unwrap())
    .await
    .unwrap_err();
  assert!(matches!(
    err.error().kind(),
    ErrorKind::Closed | ErrorKind::Io
  ));
  assert_eq!(
    dials.load(Ordering::SeqCst),
    2,
    "exactly one repeat dial and no more"
  );
}

#[tokio::test(start_paused = true)]
async fn no_retry_means_none() {
  let opts = plain_options();

  // Every retryable row of the table refuses to retry when `with_retry(false)` is set.
  let cases = [
    // Row 1: reused + Closed + Unprocessed
    (Error::new(ErrorKind::Closed, RetryClass::Unprocessed), true),
    // Row 2: reused + Closed + IdleClosed (idempotent)
    (Error::new(ErrorKind::Closed, RetryClass::IdleClosed), true),
    // Row 3a: REFUSED_STREAM (Reset + Unprocessed + code)
    (
      Error::new(ErrorKind::Reset, RetryClass::Unprocessed).with_code(7),
      false,
    ),
    // Row 3b: GOAWAY (Closed + Unprocessed + code)
    (
      Error::new(ErrorKind::Closed, RetryClass::Unprocessed).with_code(0),
      false,
    ),
    // Row 4: OtherVersion + Unprocessed
    (
      Error::new(ErrorKind::OtherVersion, RetryClass::Unprocessed),
      false,
    ),
    // Row 5: OtherVersion + Unknown (idempotent)
    (
      Error::new(ErrorKind::OtherVersion, RetryClass::Unknown),
      true,
    ),
  ];

  for (err, idempotent) in cases {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_cl = Arc::clone(&attempts);
    let err_cl = err.clone();
    let shared = SimShared {
      version: Version::H2,
      open: Arc::new(AtomicBool::new(true)),
      exchange: Arc::new(move |req, _total| {
        attempts_cl.fetch_add(1, Ordering::SeqCst);
        let err = err_cl.clone();
        Box::pin(async move { Err(SendError::new(err, Some(Box::new(req)))) })
      }),
    };

    let wire = SimWire::new(false);
    wire.push(Box::new(move |_origin, _at_most| {
      let sh = shared.clone();
      Box::pin(async move { Ok(Established::Shared(sh)) })
    }));
    let (client, _dials) = make_sim_client(wire, opts.clone());

    let req = Request::get("https://h/")
      .unwrap()
      .with_idempotent(idempotent)
      .with_retry(false);
    let got = client.send_request(req).await.unwrap_err();
    assert_eq!(got.error().kind(), err.kind());
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
  }

  // Also verify stream-refusal sets `after_refusal` when retries ARE enabled.
  {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_cl = Arc::clone(&seen);
    let shared = SimShared {
      version: Version::H2,
      open: Arc::new(AtomicBool::new(true)),
      exchange: Arc::new(move |req, _total| {
        let mut guard = seen_cl.lock().unwrap();
        guard.push(req.options().after_refusal());
        let first = guard.len() == 1;
        drop(guard);
        Box::pin(async move {
          if first {
            Err(SendError::new(
              Error::new(ErrorKind::Reset, RetryClass::Unprocessed).with_code(7),
              Some(Box::new(req)),
            ))
          } else {
            Ok(Response::new(StatusCode::OK).with_body("retried"))
          }
        })
      }),
    };
    let wire = SimWire::new(false);
    wire.push(Box::new(move |_origin, _at_most| {
      let sh = shared.clone();
      Box::pin(async move { Ok(Established::Shared(sh)) })
    }));
    let (client, _dials) = make_sim_client(wire, opts.clone());
    let resp = client
      .send_request(Request::post("https://h/").unwrap().with_body("x"))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(seen.lock().unwrap().as_slice(), &[false, true]);
  }

  // 417 Expectation Failed is NOT retried when `with_retry(false)` is set.
  {
    let (c1, s1) = http_sim::link(70, Plan::new());
    let trace1 = c1.trace();
    let _srv = tokio::spawn(
      Script::new(s1)
        .answer_after(
          1,
          b"HTTP/1.1 417 Expectation Failed\r\ncontent-length: 3\r\n\r\n417".to_vec(),
        )
        .run(),
    );
    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    let (client, dials) = make_sim_client(wire, opts);

    let req = Request::post("http://h/upload")
      .unwrap()
      .with_expect_continue(true)
      .with_retry(false)
      .with_body("payload");
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::EXPECTATION_FAILED);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"417");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let sent = String::from_utf8_lossy(&trace1.sent()).into_owned();
    assert_eq!(sent.matches("POST /upload").count(), 1);
  }
}

#[tokio::test(start_paused = true)]
async fn a_417_goes_again_without_expect() {
  let opts = plain_options();

  // Part 1: known body retries once without `expect: 100-continue`.
  {
    let (c1, s1) = http_sim::link(80, Plan::new());
    let trace1 = c1.trace();
    let _srv1 = tokio::spawn(
      Script::new(s1)
        .answer_after(
          1,
          b"HTTP/1.1 417 Expectation Failed\r\ncontent-length: 6\r\n\r\nno-100".to_vec(),
        )
        .run(),
    );

    let (c2, s2) = http_sim::link(81, Plan::new());
    let trace2 = c2.trace();
    let srv2 = tokio::spawn(Script::new(s2).answer(ok_response("accepted")).run());

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    wire.push_h1(c2, h1_opts(&opts));
    let (client, _dials) = make_sim_client(wire, opts.clone());

    let req = Request::post("http://h/upload")
      .unwrap()
      .with_expect_continue(true)
      .with_body("hello-world");
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"accepted");
    drop(client);

    let sent1 = String::from_utf8_lossy(&trace1.sent()).to_ascii_lowercase();
    assert!(sent1.contains("expect: 100-continue"));

    let sent2_bytes = trace2.sent();
    let sent2 = String::from_utf8_lossy(&sent2_bytes).to_ascii_lowercase();
    assert!(!sent2.contains("expect:"));
    assert!(sent2_bytes.ends_with(b"hello-world"));
    let _ = srv2.await.unwrap();
  }

  // Part 2: streamed body cannot be cloned -> 417 is returned as the answer.
  {
    let (c1, s1) = http_sim::link(82, Plan::new());
    let _srv1 = tokio::spawn(
      Script::new(s1)
        .answer_after(
          1,
          b"HTTP/1.1 417 Expectation Failed\r\ncontent-length: 6\r\n\r\nstream".to_vec(),
        )
        .run(),
    );

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    let (client, dials) = make_sim_client(wire, opts.clone());

    let (_tx, body) = Body::channel(64);
    let req = Request::post("http://h/stream")
      .unwrap()
      .with_expect_continue(true)
      .with_body(body);
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::EXPECTATION_FAILED);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"stream");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
  }

  // Part 3: empty body never sends Expect: 100-continue -> 417 is NOT retried (with or without
  // redirects enabled).
  for redirects in [0u32, 3u32] {
    let (c1, s1) = http_sim::link(83 + u64::from(redirects), Plan::new());
    let trace1 = c1.trace();
    let _srv1 = tokio::spawn(
      Script::new(s1)
        .answer(b"HTTP/1.1 417 Expectation Failed\r\ncontent-length: 5\r\n\r\nempty".to_vec())
        .run(),
    );

    let wire = SimWire::new(true);
    wire.push_h1(c1, h1_opts(&opts));
    let (client, dials) = make_sim_client(wire, opts.clone().with_redirects(redirects));

    let req = Request::post("http://h/empty")
      .unwrap()
      .with_expect_continue(true);
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::EXPECTATION_FAILED);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"empty");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let sent = String::from_utf8_lossy(&trace1.sent()).to_ascii_lowercase();
    assert!(
      !sent.contains("expect:"),
      "empty POST must not emit expect header: {sent:?}"
    );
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

  // 1. Waiting for a place in the pool -> Unprocessed at 10,000 ms.
  {
    let opts = plain_options()
      .with_pool(PoolLimits::default().with_max_connections_per_origin(1))
      .with_timeouts(base_timeouts);
    let wire = SimWire::new(true);
    wire.push(Box::new(|_, _| Box::pin(pending())));
    let (client, _) = make_sim_client(wire, opts);
    let client = Arc::new(client);

    let c1 = Arc::clone(&client);
    let holder =
      tokio::spawn(async move { c1.send_request(Request::get("http://h/1").unwrap()).await });
    tokio::task::yield_now().await;

    let start = LazyTimer::<TokioRuntime>::now();
    let err = client
      .send_request(Request::get("http://h/2").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
    holder.abort();
  }

  // 2. Resolving (through real `Dialer` with hanging `Resolve`) -> Unprocessed at 10,000 ms.
  {
    struct HangingResolver;
    impl crate::Resolve for HangingResolver {
      fn resolve(
        &self,
        _host: &str,
        _port: u16,
      ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<std::net::SocketAddr>>> + Send>> {
        Box::pin(pending())
      }
    }

    let handle = crate::tokio::ClientHandle::new(
      plain_options()
        .with_timeouts(base_timeouts)
        .with_dial(crate::DialOptions::new().with_resolver(Arc::new(HangingResolver))),
    )
    .unwrap();
    let start = LazyTimer::<TokioRuntime>::now();
    let err = handle
      .send_request(Request::get("http://hanging.example/").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }

  // 3. Dialling (Wire::connect pending) -> Unprocessed at 10,000 ms.
  {
    let opts = plain_options().with_timeouts(base_timeouts);
    let wire = SimWire::new(true);
    wire.push(Box::new(|_, _| Box::pin(pending())));
    let (client, _) = make_sim_client(wire, opts);

    let start = LazyTimer::<TokioRuntime>::now();
    let err = client
      .send_request(Request::get("http://h/dial").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }

  // 4. Shaking hands (TLS handshake hanging on silent server) -> Unprocessed at 10,000 ms.
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  {
    let opts = plain_options().with_timeouts(base_timeouts);
    let (c, _s_silent) = http_sim::link(90, Plan::new());
    let tls_client = fulmar_net::TlsClient::default_roots().unwrap();
    let wire = SimWire::new(true);
    let co = h1_opts(&opts);
    let mut slot = Some(c);
    wire.push(Box::new(move |_, _| {
      let end = slot.take().unwrap();
      let tls_client = tls_client.clone();
      let co = co.clone();
      Box::pin(async move {
        let plain = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
        let tls = tls_client
          .connect(plain, "example.com", &[Version::Http11])
          .await?;
        Ok(Established::Exclusive(H1Connection::new(tls, &co)))
      })
    }));
    let (client, _) = make_sim_client(wire, opts);

    let start = LazyTimer::<TokioRuntime>::now();
    let err = client
      .send_request(Request::get("https://example.com/").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }

  // 5. Sending (stalls after byte 1 of the request) -> Unknown at 10,000 ms.
  {
    let opts = plain_options().with_timeouts(base_timeouts);
    let (c, s) = http_sim::link(
      91,
      Plan::new().with_stall(Side::Left, 1, Duration::from_secs(60)),
    );
    let _srv = tokio::spawn(Script::new(s).answer(ok_response("late")).run());
    let wire = SimWire::new(true);
    wire.push_h1(c, h1_opts(&opts));
    let (client, _) = make_sim_client(wire, opts);

    let start = LazyTimer::<TokioRuntime>::now();
    let err = client
      .send_request(Request::post("http://h/send").unwrap().with_body("payload"))
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }

  // 6. Waiting for response head (server stays silent) -> Unknown at 10,000 ms.
  {
    let opts = plain_options().with_timeouts(base_timeouts);
    let (c, s) = http_sim::link(92, Plan::new());
    let _srv = tokio::spawn(Script::new(s).run());
    let wire = SimWire::new(true);
    wire.push_h1(c, h1_opts(&opts));
    let (client, _) = make_sim_client(wire, opts);

    let start = LazyTimer::<TokioRuntime>::now();
    let err = client
      .send_request(Request::get("http://h/wait").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }

  // 7. Reading the response body (partial body then stall) -> Unknown at 10,000 ms.
  {
    let opts = plain_options().with_timeouts(base_timeouts);
    let (c, s) = http_sim::link(93, Plan::new());
    let _srv = tokio::spawn(
      Script::new(s)
        .answer(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial".to_vec())
        .run(),
    );
    let wire = SimWire::new(true);
    wire.push_h1(c, h1_opts(&opts));
    let (client, _) = make_sim_client(wire, opts);

    let start = LazyTimer::<TokioRuntime>::now();
    let resp = client
      .send_request(Request::get("http://h/body").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }

  // 8. Decoding a partial gzip body -> Unknown at 10,000 ms.
  #[cfg(feature = "decompress")]
  {
    let opts = ClientOptions::new()
      .with_decompress(true)
      .with_timeouts(base_timeouts);
    // Valid 10-byte gzip header followed by incomplete body, while Content-Length promises 100 bytes.
    let mut partial =
      b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 100\r\n\r\n".to_vec();
    partial.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
    let (c, s) = http_sim::link(94, Plan::new());
    let _srv = tokio::spawn(Script::new(s).answer(partial).run());
    let wire = SimWire::new(true);
    wire.push_h1(c, h1_opts(&opts));
    let (client, _) = make_sim_client(wire, opts);

    let start = LazyTimer::<TokioRuntime>::now();
    let resp = client
      .send_request(Request::get("http://h/decode").unwrap())
      .await
      .unwrap();
    let err = resp.into_body().collect(1024).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_eq!(
      LazyTimer::<TokioRuntime>::now().duration_since(start),
      limit
    );
  }
}

#[tokio::test(start_paused = true)]
async fn a_drop_at_every_pending() {
  let opts = plain_options();
  let answer = ok_response(&"x".repeat(512));

  // Drop `send_request` at every Pending poll until it completes, then drop the response body
  // at every Pending poll until it completes as well.
  let mut reached_done = false;
  let mut body_drops_tested = 0usize;
  for drop_after in 0..1000usize {
    let plan = Plan::new()
      .with_cuts()
      .with_delays(Duration::from_millis(1)..Duration::from_millis(5));
    let (c, s) = http_sim::link(100 + drop_after as u64, plan);
    let _srv = tokio::spawn(Script::new(s).answer(answer.clone()).run());

    let wire = SimWire::new(true);
    wire.push_h1(c, h1_opts(&opts));
    let (client, _) = make_sim_client(wire, opts.clone());

    let mut pending_seen = 0usize;
    let outcome = {
      let mut fut = std::pin::pin!(client.send_request(Request::get("http://h/drop").unwrap()));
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
      let target_body_pending = body_drops_tested;
      let body_completed = poll_fn(|cx| match body.poll_data(cx) {
        Poll::Ready(None) => Poll::Ready(true),
        Poll::Ready(Some(_)) => {
          cx.waker().wake_by_ref();
          Poll::Pending
        }
        Poll::Pending => {
          if body_pending == target_body_pending {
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
      if body_completed {
        reached_done = true;
      }
    }

    tokio::task::yield_now().await;
    let stats = client.stats();
    assert_eq!(
      stats.dialing(),
      0,
      "dialing leaked at drop_after={drop_after}"
    );
    assert_eq!(stats.busy(), 0, "busy leaked at drop_after={drop_after}");
    assert_eq!(
      stats.waiting(),
      0,
      "waiting leaked at drop_after={drop_after}"
    );
    assert_eq!(stats.shared(), 0);
    assert_eq!(stats.draining(), 0);
    if reached_done {
      break;
    }
  }
  assert!(reached_done, "exchange and body must eventually complete");
}

#[tokio::test(start_paused = true)]
async fn what_goes_out_is_what_was_given() {
  // Helper running one request over `SimWire` and returning the exact wire bytes sent.
  async fn wire_bytes(options: ClientOptions, request: Request) -> Vec<u8> {
    let (c, s) = http_sim::link(120, Plan::new());
    let trace = c.trace();
    let _srv = tokio::spawn(Script::new(s).answer(ok_response("")).run());
    let wire = SimWire::new(true);
    wire.push_h1(c, h1_opts(&options));
    let (client, _) = make_sim_client(wire, options);
    let resp = client.send_request(request).await.unwrap();
    let _ = resp.into_body().collect(64).await.unwrap();
    trace.sent()
  }

  let mut defaults = Fields::new();
  defaults.append("x-key", "k").unwrap();
  defaults.mark_sensitive("x-key").unwrap();
  defaults.append("accept", "*/*").unwrap();

  let client_a = {
    let opts = ClientOptions::new()
      .with_default_fields(defaults)
      .with_user_agent("a/1")
      .unwrap();
    #[cfg(feature = "decompress")]
    let opts = opts.with_decompress(true);
    opts
  };

  let ae = if cfg!(feature = "decompress") {
    "accept-encoding: gzip, deflate\r\n"
  } else {
    ""
  };

  // Row 1
  let got = wire_bytes(
    client_a.clone(),
    Request::get("http://h:81/p?q")
      .unwrap()
      .with_field("x-b", "2")
      .unwrap()
      .with_field("x-a", "1")
      .unwrap(),
  )
  .await;
  let expected = format!(
    "GET /p?q HTTP/1.1\r\nhost: h:81\r\nx-b: 2\r\nx-a: 1\r\nx-key: k\r\naccept: */*\r\nuser-agent: a/1\r\n{ae}\r\n"
  );
  assert_eq!(String::from_utf8(got).unwrap(), expected);

  // Row 2
  let got = wire_bytes(
    client_a.clone(),
    Request::post("http://h/")
      .unwrap()
      .with_field("accept", "x")
      .unwrap()
      .with_field("user-agent", "mine")
      .unwrap()
      .with_body("{}"),
  )
  .await;
  let expected = format!(
    "POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\naccept: x\r\nuser-agent: mine\r\nx-key: k\r\n{ae}\r\n{{}}"
  );
  assert_eq!(String::from_utf8(got).unwrap(), expected);

  // Row 3: `range` suppresses `accept-encoding`.
  let got = wire_bytes(
    client_a.clone(),
    Request::get("http://h/")
      .unwrap()
      .with_field("range", "bytes=0-1")
      .unwrap(),
  )
  .await;
  let expected = "GET / HTTP/1.1\r\nhost: h\r\nrange: bytes=0-1\r\nx-key: k\r\naccept: */*\r\nuser-agent: a/1\r\n\r\n";
  assert_eq!(String::from_utf8(got).unwrap(), expected);

  // Row 4: caller `host` stays in place.
  let got = wire_bytes(
    client_a.clone(),
    Request::delete("http://h/")
      .unwrap()
      .with_field("host", "other")
      .unwrap(),
  )
  .await;
  let expected = format!(
    "DELETE / HTTP/1.1\r\nhost: other\r\nx-key: k\r\naccept: */*\r\nuser-agent: a/1\r\n{ae}\r\n"
  );
  assert_eq!(String::from_utf8(got).unwrap(), expected);

  // Rows 5 and 6: two default lines of one name both go out when caller sets none, and neither
  // goes out when caller sets one.
  let mut dup_defaults = Fields::new();
  dup_defaults.append("x-t", "1").unwrap();
  dup_defaults.append("x-t", "2").unwrap();
  let client_b = plain_options().with_default_fields(dup_defaults);

  let got = wire_bytes(client_b.clone(), Request::get("http://h/").unwrap()).await;
  assert_eq!(
    String::from_utf8(got).unwrap(),
    "GET / HTTP/1.1\r\nhost: h\r\nx-t: 1\r\nx-t: 2\r\n\r\n"
  );

  let got = wire_bytes(
    client_b,
    Request::get("http://h/")
      .unwrap()
      .with_field("x-t", "3")
      .unwrap(),
  )
  .await;
  assert_eq!(
    String::from_utf8(got).unwrap(),
    "GET / HTTP/1.1\r\nhost: h\r\nx-t: 3\r\n\r\n"
  );

  // Sensitive marks are preserved on the added default fields, and a retry sends the exact same
  // bytes without duplicating defaults.
  {
    let err_wire = SimWire::new(true);
    err_wire.push_error(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
    let (client, _) = make_sim_client(err_wire, client_a.clone());
    let send_err = client
      .send_request(Request::get("http://h/").unwrap())
      .await
      .unwrap_err();
    let returned = send_err.into_parts().1.unwrap();
    let x_key = returned
      .head()
      .fields()
      .iter()
      .find(|f| f.name() == "x-key")
      .expect("default x-key added");
    assert!(
      x_key.is_sensitive(),
      "sensitive mark must be kept on default field"
    );

    // On a retry, the exact same wire bytes go out on attempt 2.
    let req_wire = format!(
      "GET /r HTTP/1.1\r\nhost: h\r\nx-key: k\r\naccept: */*\r\nuser-agent: a/1\r\n{ae}\r\n"
    );
    let warm_wire = format!(
      "GET /w HTTP/1.1\r\nhost: h\r\nx-key: k\r\naccept: */*\r\nuser-agent: a/1\r\n{ae}\r\n"
    );
    let (c1, s1) = http_sim::link(
      121,
      Plan::new().with_close(Side::Left, (warm_wire.len() + 1) as u64),
    );
    let _srv1 = tokio::spawn(Script::new(s1).answer(ok_response("w")).run());
    let (c2, s2) = http_sim::link(122, Plan::new());
    let trace2: Trace = c2.trace();
    let _srv2 = tokio::spawn(Script::new(s2).answer(ok_response("r")).run());

    let retry_wire = SimWire::new(true);
    retry_wire.push_h1(c1, h1_opts(&client_a));
    retry_wire.push_h1(c2, h1_opts(&client_a));
    let (retry_client, _) = make_sim_client(retry_wire, client_a);

    let r1 = retry_client
      .send_request(Request::get("http://h/w").unwrap())
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"w");

    let r2 = retry_client
      .send_request(Request::get("http://h/r").unwrap())
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"r");
    assert_eq!(String::from_utf8(trace2.sent()).unwrap(), req_wire);
  }
}

#[tokio::test(start_paused = true)]
async fn failed_retry_keeps_worse_retry_class() {
  let opts = plain_options();
  let (c1, s1) = http_sim::link(130, Plan::new());
  let srv1 = tokio::spawn(
    Script::new(s1)
      .answer(ok_response("w"))
      .answer(Vec::new())
      .then_close()
      .run(),
  );

  // Only one server connection is queued; the retry dial fails with Connect / Unprocessed.
  let wire = SimWire::new(true);
  wire.push_h1(c1, h1_opts(&opts));
  let (client, dials) = make_sim_client(wire, opts);

  let r1 = client
    .send_request(Request::get("http://h/w").unwrap())
    .await
    .unwrap();
  assert_eq!(r1.into_body().collect(64).await.unwrap(), b"w");
  assert_eq!(client.stats().idle(), 1);

  let req = Request::post("http://h/order")
    .unwrap()
    .with_body("payload")
    .with_idempotent(true);
  let send_err = client.send_request(req).await.unwrap_err();
  assert_eq!(dials.load(Ordering::SeqCst), 2);
  assert_eq!(send_err.error().kind(), ErrorKind::Connect);
  assert_eq!(
    send_err.error().retry_class(),
    RetryClass::IdleClosed,
    "failed retry must keep the worse retry class from the first attempt"
  );
  assert!(send_err.into_parts().1.is_some());

  let received = srv1.await.unwrap();
  assert_eq!(received.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn returned_requests_clear_after_refusal() {
  let opts = plain_options();

  // 1. After a stream-refusal retry sets `after_refusal = true` and attempt 1 also fails, the
  // request returned to the caller must have `after_refusal() == false`.
  {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_cl = Arc::clone(&seen);
    let shared = SimShared {
      version: Version::H2,
      open: Arc::new(AtomicBool::new(true)),
      exchange: Arc::new(move |req, _total| {
        let mut guard = seen_cl.lock().unwrap();
        guard.push(req.options().after_refusal());
        drop(guard);
        Box::pin(async move {
          Err(SendError::new(
            Error::new(ErrorKind::Reset, RetryClass::Unprocessed).with_code(7),
            Some(Box::new(req)),
          ))
        })
      }),
    };
    let wire = SimWire::new(false);
    wire.push(Box::new(move |_origin, _at_most| {
      let sh = shared.clone();
      Box::pin(async move { Ok(Established::Shared(sh)) })
    }));
    let (client, _dials) = make_sim_client(wire, opts.clone());
    let send_err = client
      .send_request(Request::post("https://h/").unwrap().with_body("x"))
      .await
      .unwrap_err();
    assert_eq!(seen.lock().unwrap().as_slice(), &[false, true]);
    let returned = send_err.into_parts().1.expect("request returned");
    assert!(!returned.options().after_refusal());
  }

  // 2. A request that fails during initial checkout also has `after_refusal() == false`.
  {
    let wire = SimWire::new(true);
    wire.push_error(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
    let (client, _dials) = make_sim_client(wire, opts);
    let mut req = Request::get("http://h/").unwrap();
    req.options_mut().set_after_refusal(true);
    let send_err = client.send_request(req).await.unwrap_err();
    assert_eq!(send_err.error().kind(), ErrorKind::Connect);
    let returned = send_err.into_parts().1.expect("request returned");
    assert!(!returned.options().after_refusal());
  }
}
