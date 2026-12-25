//! OpenSSL at the other end, over loopback.
//!
//! It needs OpenSSL's program, so it runs only when it is asked for:
//!
//! ```sh
//! cargo test -p fulmar-net --all-features against_openssl -- --ignored
//! ```

use super::*;
use crate::{
  Acceptor, AcceptorOptions, DialOptions, Dialer, InputEnd, Origin, tls::testing::providers,
};
use agnostic_net::{TcpListener as _, tokio::Net};
use std::{
  env, fs,
  io::{Read, Write},
  net::{SocketAddr, TcpListener},
  path::{Path, PathBuf},
  process::{self, Child, Command, Stdio},
  sync::mpsc,
  thread,
};

type Tcp = <Net as agnostic_net::Net>::TcpStream;

/// How many bytes go each way.
const LEN: usize = 100_000;

/// OpenSSL's program. What it gets on its `stdin` goes out, and what comes in is on its `stdout`.
struct Program {
  child: Child,
  heard: mpsc::Receiver<Vec<u8>>,
}

impl Program {
  fn start(command: &mut Command) -> Self {
    let mut child = command
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::null())
      .spawn()
      .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (tell, heard) = mpsc::channel();
    thread::spawn(move || {
      stdin.write_all(&data(1, LEN)).unwrap();
      let mut heard = vec![0; LEN];
      stdout.read_exact(&mut heard).unwrap();
      tell.send(heard).unwrap();
      // Until its end the program keeps its input, whose end would be the connection's.
      let _ = stdout.read_to_end(&mut Vec::new());
      drop(stdin);
    });
    Self { child, heard }
  }

  /// `openssl s_server`, for one client.
  fn server(option: &str, port: u16, certificate: &Path, key: &Path) -> Self {
    Self::start(
      Command::new("openssl")
        .args(["s_server", "-quiet", "-naccept", "1", option])
        .args(["-accept", &format!("127.0.0.1:{port}")])
        .args(["-certform", "DER", "-cert"])
        .arg(certificate)
        .args(["-keyform", "DER", "-key"])
        .arg(key),
    )
  }

  /// `openssl s_client`, which trusts `roots`.
  fn client(option: &str, server: SocketAddr, roots: &Path) -> Self {
    Self::start(
      Command::new("openssl")
        .args(["s_client", "-quiet", "-verify_return_error", option])
        .args(["-connect", &server.to_string(), "-CAfile"])
        .arg(roots),
    )
  }
}

impl Drop for Program {
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

/// Says and hears 100 KB at the same time. Then we close in good order, or the program is killed.
async fn talk(mut stream: NetStream<Tcp>, mut program: Program, version: TlsVersion, closes: bool) {
  assert_eq!(stream.info().tls().unwrap().version(), version);
  let (ours, theirs) = (data(2, LEN), data(1, LEN));
  let mut left = &ours[..];
  let mut got = 0;
  poll_fn(|cx| {
    while !left.is_empty()
      && let Poll::Ready(taken) = stream.poll_write(cx, &[IoSlice::new(left)])
    {
      left = &left[taken.unwrap()..];
    }
    let is_out = left.is_empty() && stream.poll_flush(cx).is_ready();
    while got < LEN
      && let Poll::Ready(new) = stream.poll_fill(cx, usize::MAX)
    {
      let new = new.unwrap();
      assert_ne!(new, 0, "it ends after {got} bytes");
      assert!(stream.filled() == &theirs[got..got + new]);
      stream.consume(new);
      got += new;
    }
    if is_out && got == LEN {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  })
  .await;
  let heard = program.heard.recv_timeout(Duration::from_secs(20));
  assert!(heard.unwrap() == ours);

  let end = if closes {
    poll_fn(|cx| stream.poll_shutdown(cx)).await.unwrap();
    InputEnd::Clean
  } else {
    program.child.kill().unwrap();
    InputEnd::Truncated
  };
  let last = poll_fn(|cx| stream.poll_fill(cx, usize::MAX)).await;
  assert_eq!(last.unwrap(), 0);
  assert_eq!(stream.input_end(), Some(end));
}

/// Our client dials the program, which needs a moment before it listens.
async fn dial(client: TlsClient, port: u16) -> NetStream<Tcp> {
  let dialer = Dialer::<Net>::new(DialOptions::new().with_tls(client)).unwrap();
  let origin = Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap();
  for _ in 0..200 {
    match dialer.dial(&origin, &[]).await {
      Ok(stream) => return stream,
      Err(error) => assert_eq!(error.kind(), ErrorKind::Connect),
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
  }
  panic!("nobody listens on {port}");
}

fn file(name: &str, content: &[u8]) -> PathBuf {
  let file = env::temp_dir().join(format!("fulmar-net-{}-{name}", process::id()));
  fs::write(&file, content).unwrap();
  file
}

#[tokio::test]
#[ignore = "needs OpenSSL's program"]
async fn against_openssl() {
  let authority = Authority::new("fulmar's tests");
  let certified = authority.issue("127.0.0.1");
  let Identity::X509(chain) = &*certified.0 else {
    panic!("not a certificate");
  };
  let certificate = file("certificate.der", &chain.end_entity);
  let key = file("key.der", certified.1.secret_der());
  let roots = file("roots.pem", authority.pem().as_bytes());

  let versions = [
    ("-tls1_2", TlsVersion::Tls12),
    ("-tls1_3", TlsVersion::Tls13),
  ];
  for provider in providers() {
    for (option, version) in versions {
      for closes in [true, false] {
        // The program does not say which port it has, so it gets one that was free.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let server = Program::server(option, port, &certificate, &key);
        let client = TlsClient::from_config(Arc::new(trusting(&provider, &authority)));
        talk(dial(client, port).await, server, version, closes).await;

        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener = <Net as agnostic_net::Net>::TcpListener::bind(any).await;
        let listener = listener.unwrap();
        let client = Program::client(option, listener.local_addr().unwrap(), &roots);
        let config = showing(&provider, authority.issue("127.0.0.1"));
        let server = TlsServer::from_config(config, &[]).unwrap();
        let options = AcceptorOptions::new().with_tls(server);
        let acceptor = Acceptor::<Net>::new(options).unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(tcp).await.unwrap();
        talk(stream, client, version, closes).await;
      }
    }
  }
  for file in [certificate, key, roots] {
    fs::remove_file(file).unwrap();
  }
}
