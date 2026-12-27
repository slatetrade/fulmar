#![cfg(feature = "tokio")]

use fulmar_h1::{ConnectInfo, NetStream, ServerConnection, ServerOptions};
use fulmar_proto::{Body, BodyLength, BodySource, Bytes, Error, Response, StatusCode};
use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
use http_sim::{Plan, link};
use std::{
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll},
};

type TokioNet = agnostic_net::tokio::Net;

struct PendingSource {
  polls: Arc<AtomicUsize>,
  abandoned: Arc<AtomicUsize>,
}

impl BodySource for PendingSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    self.polls.fetch_add(1, Ordering::SeqCst);
    Poll::Pending
  }

  fn length(&self) -> BodyLength {
    BodyLength::Exact(5_000_000_000)
  }

  fn abandon(self: Box<Self>) {
    self.abandoned.fetch_add(1, Ordering::SeqCst);
  }
}

#[tokio::test(start_paused = true)]
async fn a_head_leaves_the_source_alone() {
  for (method, status, expected) in [
    ("HEAD", StatusCode::OK, "200"),
    ("GET", StatusCode::NO_CONTENT, "204"),
    ("GET", StatusCode::NOT_MODIFIED, "304"),
  ] {
    let (mut client, server) = link(72_000 + u64::from(status.code()), Plan::new());
    let stream = NetStream::boxed(server, ConnectInfo::new(None));
    let mut connection = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
    let polls = Arc::new(AtomicUsize::new(0));
    let abandoned = Arc::new(AtomicUsize::new(0));
    let body = Body::from_source(Box::new(PendingSource {
      polls: Arc::clone(&polls),
      abandoned: Arc::clone(&abandoned),
    }));
    let response = Response::new(status);
    let response = if method == "HEAD" {
      response.with_field("content-length", "5000000000").unwrap()
    } else {
      response
    }
    .with_body(body);

    let serve = async {
      let exchange = connection.next_request().await.unwrap().unwrap();
      let (_, responder) = exchange.into_parts();
      responder.respond(response).await.unwrap();
      assert_eq!(
        polls.load(Ordering::SeqCst),
        0,
        "{method} {expected} polled its source"
      );
      assert_eq!(
        abandoned.load(Ordering::SeqCst),
        1,
        "{method} {expected} must abandon its source once"
      );
      assert!(connection.next_request().await.unwrap().is_none());
    };
    let call = async move {
      let request = format!("{method} / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
      client.write_all(request.as_bytes()).await.unwrap();
      client.flush().await.unwrap();
      let mut wire = Vec::new();
      client.read_to_end(&mut wire).await.unwrap();
      let end = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
      let head = String::from_utf8_lossy(&wire[..end]).to_ascii_lowercase();
      assert!(head.starts_with(&format!("http/1.1 {expected} ")), "{head}");
      assert_eq!(wire.len(), end, "{method} {expected} sent a body");
      if method == "HEAD" {
        assert!(head.contains("content-length: 5000000000\r\n"), "{head}");
      }
      drop(client);
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      tokio::join!(serve, call);
    })
    .await
    .expect("omitted response must complete");
  }
}
