use super::*;
use crate::testing::counting_waker;
use std::sync::atomic::Ordering;

#[test]
fn a_watch_has_one_waker() {
  let watch = Watch::new();
  let stable = watch.waker().clone();
  assert!(watch.waker().will_wake(&stable));

  let (w1, c1) = counting_waker();
  let (w2, c2) = counting_waker();

  watch.register(&w1);
  assert!(watch.waker().will_wake(&stable));
  watch.waker().wake_by_ref();
  assert_eq!(c1.load(Ordering::SeqCst), 1);
  assert_eq!(c2.load(Ordering::SeqCst), 0);

  watch.register(&w2);
  assert!(watch.waker().will_wake(&stable));
  watch.waker().wake_by_ref();
  assert_eq!(c1.load(Ordering::SeqCst), 1);
  assert_eq!(c2.load(Ordering::SeqCst), 1);

  watch.clear();
  assert!(watch.waker().will_wake(&stable));
  watch.waker().wake_by_ref();
  assert_eq!(c1.load(Ordering::SeqCst), 1);
  assert_eq!(c2.load(Ordering::SeqCst), 1);

  let _ = format!("{watch:?}");
}

#[cfg(feature = "smol")]
#[test]
fn a_second_party_wakes_nobody() {
  use futures_util::{AsyncRead, AsyncWriteExt};
  use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
  };

  smol::block_on(async {
    let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (mut client, (mut server, _)) =
      futures_util::future::try_join(smol::net::TcpStream::connect(addr), listener.accept())
        .await
        .unwrap();

    let watch = Watch::new();
    let (w1, c1) = counting_waker();
    let (w2, c2) = counting_waker();
    let mut buf = [0u8; 8];

    // Party 1 polls the socket through the watch and parks.
    watch.register(&w1);
    let mut cx = Context::from_waker(watch.waker());
    assert!(matches!(
      AsyncRead::poll_read(Pin::new(&mut client), &mut cx, &mut buf),
      Poll::Pending
    ));
    assert_eq!(c1.load(Ordering::SeqCst), 0);

    // Party 2 takes over the same watch and polls the same socket.
    // Because the socket sees the exact same waker, party 1 is not woken.
    watch.register(&w2);
    let mut cx = Context::from_waker(watch.waker());
    assert!(matches!(
      AsyncRead::poll_read(Pin::new(&mut client), &mut cx, &mut buf),
      Poll::Pending
    ));
    assert_eq!(c1.load(Ordering::SeqCst), 0);
    assert_eq!(c2.load(Ordering::SeqCst), 0);

    // When the peer finally sends data, party 2 is woken and party 1 still is not.
    server.write_all(b"ok").await.unwrap();
    server.flush().await.unwrap();
    for _ in 0..100 {
      if c2.load(Ordering::SeqCst) > 0 {
        break;
      }
      smol::Timer::after(Duration::from_millis(5)).await;
    }
    assert_eq!(c1.load(Ordering::SeqCst), 0);
    assert!(c2.load(Ordering::SeqCst) >= 1);
  });
}
