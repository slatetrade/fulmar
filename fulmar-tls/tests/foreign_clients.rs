//! OpenSSL's `s_client` and curl against a server on `RecordIo`, over a socket.
//!
//! They need both programs, so they run only when they are asked for:
//!
//! ```sh
//! cargo test -p fulmar-tls --features tls-ring --test foreign_clients -- --ignored
//! ```
#![cfg(all(feature = "std", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]

#[path = "common/authority.rs"]
mod authority;

#[cfg(feature = "tls-aws-lc-rs")]
use fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
#[cfg(not(feature = "tls-aws-lc-rs"))]
use fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

use authority::Authority;
use fulmar_tls::{
  Eof, RecordIo, RxEvent, VecRx,
  rustls::{ServerConfig, enums::ApplicationProtocol},
};
use std::{
  fs,
  io::Write,
  net::{TcpListener, TcpStream},
  path::PathBuf,
  process::{Command, Stdio},
  sync::Arc,
  thread,
  time::Duration,
};

/// Answers one request on `socket` with the version of TLS that carried it and
/// the name that it was sent to, and closes in good order.
fn serve(mut socket: TcpStream, config: &Arc<ServerConfig>) {
  let limit = Some(Duration::from_secs(20));
  socket.set_read_timeout(limit).unwrap();
  socket.set_write_timeout(limit).unwrap();
  let mut io = RecordIo::server(config).unwrap();
  let mut rx = VecRx::new();
  let mut out = Vec::new();
  loop {
    let event = io.process(&mut rx, &mut out);
    if let Ok(RxEvent::Plaintext) = event {
      let request = io.plaintext_mut(&mut rx);
      if request.ends_with(b"\r\n\r\n") {
        let len = request.len();
        io.consume(&mut rx, len).unwrap();
        let tls = io.as_tls().unwrap();
        let version = tls.outputs().protocol_version().unwrap();
        let body = format!("{version:?} to {}\n", tls.server_name().unwrap());
        let head = format!(
          "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
          body.len()
        );
        let _ = io
          .seal(&[head.as_bytes(), body.as_bytes()], &mut out)
          .unwrap();
        io.send_close_notify(&mut out).unwrap();
      }
    }
    // Whatever happened, what `out` gained goes out first.
    socket.write_all(&out).unwrap();
    out.clear();
    match event.unwrap() {
      RxEvent::NeedInput(_) | RxEvent::PeerClosed => {
        // The other side may be gone as soon as it has read our close.
        if rx.fill_from(&mut socket).is_err() {
          return;
        }
      }
      RxEvent::Eof(end) => {
        assert_ne!(end, Eof::MidHandshake);
        return;
      }
      _ => {}
    }
  }
}

/// Starts a server for one connection. Returns its port, and the file with the
/// certificate of its authority.
fn start(name: &str) -> (u16, PathBuf, thread::JoinHandle<()>) {
  let authority = Authority::new("fulmar's tests");
  let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.pem"));
  fs::write(&file, authority.pem()).unwrap();

  let (identity, key) = authority.issue("localhost");
  let mut config = ServerConfig::builder(Arc::new(DEFAULT_PROVIDER))
    .with_no_client_auth()
    .with_single_cert(identity, key)
    .unwrap();
  config.alpn_protocols = vec![ApplicationProtocol::from(b"http/1.1")];
  let config = Arc::new(config);

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let port = listener.local_addr().unwrap().port();
  let server = thread::spawn(move || serve(listener.accept().unwrap().0, &config));
  (port, file, server)
}

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n";

#[test]
#[ignore = "needs OpenSSL's program"]
fn openssl_s_client() {
  for (option, version) in [("-tls1_2", "TLSv1_2"), ("-tls1_3", "TLSv1_3")] {
    let (port, authority, server) = start(&format!("openssl{option}"));
    let mut client = Command::new("openssl")
      .args(["s_client", "-quiet", "-verify_return_error", option])
      .args(["-servername", "localhost", "-verify_hostname", "localhost"])
      .args(["-connect", &format!("127.0.0.1:{port}"), "-CAfile"])
      .arg(authority)
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()
      .unwrap();
    client.stdin.take().unwrap().write_all(REQUEST).unwrap();
    let output = client.wait_with_output().unwrap();
    let answer = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    let expected = format!("{version} to localhost\n");
    assert!(answer.ends_with(&expected), "{answer}\n{errors}");
    server.join().unwrap();
  }
}

#[test]
#[ignore = "needs curl"]
fn curl() {
  for (option, version) in [("1.2", "TLSv1_2"), ("1.3", "TLSv1_3")] {
    let (port, authority, server) = start(&format!("curl-{option}"));
    let output = Command::new("curl")
      .args(["--silent", "--show-error", "--fail", "--max-time", "20"])
      .arg(format!("--tlsv{option}"))
      .args(["--tls-max", option])
      .args(["--resolve", &format!("localhost:{port}:127.0.0.1")])
      .arg("--cacert")
      .arg(authority)
      .arg(format!("https://localhost:{port}/"))
      .output()
      .unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    let answer = String::from_utf8_lossy(&output.stdout);
    assert_eq!(answer, format!("{version} to localhost\n"), "{errors}");
    server.join().unwrap();
  }
}
