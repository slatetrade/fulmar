//! Runtime abstraction (`tokio` and `smol`), stop signals, and self-signed loopback TLS setup.

use agnostic_net::{Net, TcpListener as _, TcpStream as _};
use fulmar_http::{TlsClient, TlsServer, Version};
use fulmar_tls::{
  SystemClock,
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer},
  },
};
use futures_util::future::{Either, select};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use std::{
  future::Future,
  net::{Ipv4Addr, SocketAddr},
  pin::{Pin, pin},
  sync::{Arc, Mutex},
  task::{Context, Poll, Waker},
  time::Duration,
};

pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Join handle abstracting `tokio::task::JoinHandle` and `smol::Task`.
pub(crate) enum TaskHandle<T> {
  Tokio(tokio::task::JoinHandle<T>),
  Smol(smol::Task<T>),
}

impl<T: Send + 'static> TaskHandle<T> {
  pub(crate) async fn join(self) -> Result<T, String> {
    match self {
      Self::Tokio(h) => h.await.map_err(|e| format!("task join error: {e}")),
      Self::Smol(t) => Ok(t.await),
    }
  }
}

/// Async runtime abstraction supporting `tokio` (default) and `smol` (`--runtime smol`).
pub(crate) trait SoakRuntime: Send + Sync + 'static {
  type Net: Net;
  const NAME: &'static str;

  fn block_on<F: Future>(fut: F) -> F::Output;

  fn spawn<F, T>(fut: F) -> TaskHandle<T>
  where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static;

  fn sleep(dur: Duration) -> BoxFuture<()>;

  fn timeout<F, T>(dur: Duration, fut: F) -> BoxFuture<Option<T>>
  where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static;
}

pub(crate) struct TokioRt;

impl SoakRuntime for TokioRt {
  type Net = agnostic_net::tokio::Net;
  const NAME: &'static str = "tokio";

  fn block_on<F: Future>(fut: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_multi_thread()
      .enable_all()
      .build()
      .expect("build tokio multi-thread runtime");
    rt.block_on(fut)
  }

  fn spawn<F, T>(fut: F) -> TaskHandle<T>
  where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
  {
    TaskHandle::Tokio(tokio::spawn(fut))
  }

  fn sleep(dur: Duration) -> BoxFuture<()> {
    Box::pin(tokio::time::sleep(dur))
  }

  fn timeout<F, T>(dur: Duration, fut: F) -> BoxFuture<Option<T>>
  where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
  {
    Box::pin(async move { tokio::time::timeout(dur, fut).await.ok() })
  }
}

pub(crate) struct SmolRt;

impl SoakRuntime for SmolRt {
  type Net = agnostic_net::smol::Net;
  const NAME: &'static str = "smol";

  fn block_on<F: Future>(fut: F) -> F::Output {
    smol::block_on(fut)
  }

  fn spawn<F, T>(fut: F) -> TaskHandle<T>
  where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
  {
    TaskHandle::Smol(smol::spawn(fut))
  }

  fn sleep(dur: Duration) -> BoxFuture<()> {
    Box::pin(async move {
      let _ = smol::Timer::after(dur).await;
    })
  }

  fn timeout<F, T>(dur: Duration, fut: F) -> BoxFuture<Option<T>>
  where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
  {
    Box::pin(async move {
      smol::future::or(async move { Some(fut.await) }, async move {
        let _ = smol::Timer::after(dur).await;
        None
      })
      .await
    })
  }
}

/// Multi-waiter runtime-agnostic stop signal.
#[derive(Clone)]
pub(crate) struct StopSignal {
  inner: Arc<Mutex<(bool, Vec<Waker>)>>,
}

impl StopSignal {
  pub(crate) fn new() -> Self {
    Self {
      inner: Arc::new(Mutex::new((false, Vec::new()))),
    }
  }

  pub(crate) fn is_triggered(&self) -> bool {
    self.inner.lock().map(|g| g.0).unwrap_or(true)
  }

  pub(crate) fn trigger(&self) {
    let wakers = {
      let Ok(mut guard) = self.inner.lock() else {
        return;
      };
      if guard.0 {
        return;
      }
      guard.0 = true;
      std::mem::take(&mut guard.1)
    };
    for w in wakers {
      w.wake();
    }
  }

  pub(crate) async fn wait(&self) {
    std::future::poll_fn(|cx: &mut Context<'_>| {
      let Ok(mut guard) = self.inner.lock() else {
        return Poll::Ready(());
      };
      if guard.0 {
        return Poll::Ready(());
      }
      guard.1.push(cx.waker().clone());
      Poll::Pending
    })
    .await;
  }
}

/// Awaits `fut` up to `dur` without requiring `fut: 'static`.
pub(crate) async fn timeout_local<R: SoakRuntime, F: Future>(
  dur: Duration,
  fut: F,
) -> Option<F::Output> {
  let sleep = R::sleep(dur);
  match select(pin!(fut), pin!(sleep)).await {
    Either::Left((out, _)) => Some(out),
    Either::Right(((), _)) => None,
  }
}

/// Awaits `fut` until either `stop` triggers or `dur` elapses.
pub(crate) async fn race_stop_or_timeout<R: SoakRuntime, F: Future>(
  stop: &StopSignal,
  dur: Duration,
  fut: F,
) -> Option<F::Output> {
  let wait_stop = stop.wait();
  let sleep = R::sleep(dur);
  let cancel = async move {
    let _ = select(pin!(wait_stop), pin!(sleep)).await;
  };
  match select(pin!(fut), pin!(cancel)).await {
    Either::Left((out, _)) => Some(out),
    Either::Right(((), _)) => None,
  }
}

/// Primes the runtime's I/O reactor and timer wheel once before capturing the baseline open-FD
/// count so global reactor FDs (such as `async-io` epoll/eventfd on `smol`) are counted in the
/// baseline rather than reported as leaked sockets.
pub(crate) async fn prime_runtime_reactor<R: SoakRuntime>() -> Result<(), String> {
  let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .map_err(|e| format!("prime bind: {e}"))?;
  let addr = listener
    .local_addr()
    .map_err(|e| format!("prime local_addr: {e}"))?;
  let accept_task = R::spawn(async move { listener.accept().await });
  let client = <R::Net as Net>::TcpStream::connect(addr)
    .await
    .map_err(|e| format!("prime connect: {e}"))?;
  let accepted = accept_task
    .join()
    .await?
    .map_err(|e| format!("prime accept: {e}"))?;
  drop(client);
  drop(accepted);
  R::sleep(Duration::from_millis(50)).await;
  Ok(())
}

/// Builds a self-signed loopback TLS client/server pair advertising HTTP/2 and HTTP/1.1 via ALPN.
pub(crate) fn build_tls_pair() -> Result<(TlsClient, TlsServer), String> {
  let provider = Arc::new(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);

  let mut ca_params =
    CertificateParams::new(Vec::<String>::new()).map_err(|e| format!("ca params: {e}"))?;
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "fulmar-soak-ca");
  let ca_key = KeyPair::generate().map_err(|e| format!("ca key: {e}"))?;
  let issuer =
    CertifiedIssuer::self_signed(ca_params, ca_key).map_err(|e| format!("ca self_signed: {e}"))?;

  let leaf_params = CertificateParams::new(["localhost".to_owned(), "127.0.0.1".to_owned()])
    .map_err(|e| format!("leaf params: {e}"))?;
  let leaf_key = KeyPair::generate().map_err(|e| format!("leaf key: {e}"))?;
  let leaf_cert: CertificateDer<'static> = leaf_params
    .signed_by(&leaf_key, &issuer)
    .map_err(|e| format!("leaf sign: {e}"))?
    .into();
  let identity =
    Arc::new(Identity::from_cert_chain(vec![leaf_cert]).map_err(|e| format!("tls identity: {e}"))?);

  let mut roots = RootCertStore::empty();
  roots
    .add(issuer.der().clone())
    .map_err(|e| format!("root add: {e}"))?;

  let client_cfg = ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
    .with_root_certificates(roots)
    .with_no_client_auth()
    .map_err(|e| format!("client tls config: {e}"))?;
  let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
    .map_err(|e| format!("server tls config: {e}"))?;

  let tls_client = TlsClient::from_config(Arc::new(client_cfg));
  let tls_server = TlsServer::from_config(server_cfg, &[Version::H2, Version::Http11])
    .map_err(|e| format!("server alpn config: {e}"))?;
  Ok((tls_client, tls_server))
}
