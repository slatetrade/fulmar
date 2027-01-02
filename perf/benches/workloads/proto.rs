//! W11: fulmar-proto's heads, as a driver and the application behind it have them.
//!
//! All rows have the browser's navigation `GET` of W1, whose target has 36 bytes and which has 14
//! field lines. A row's `n` is how many heads it builds or looks at.
//!
//! - `proto_head_lent` feeds the parts of the head into one [`HeadBuilder`], as a protocol core gives
//!   them, and lends the head. The builder keeps its memory from one head to the next.
//! - `proto_target_look` asks a head for its authority, its path and its query. They lie in it as
//!   bytes, and each call shows that its part is UTF-8.
//! - `proto_field_look` asks a head for three of its fields by name: the first line, the seventh and
//!   the last.

use std::{
  hint::black_box,
  pin::pin,
  task::{Context, Poll, Waker},
};

use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, DirectRead, Error, HeadBuilder, RequestHead, Version,
};

use super::Region;

const GET: &str = include_str!("../../fixtures/h1/get_browser.http");

/// The parts of the fixture: its target and its lines.
fn parts() -> (&'static str, Vec<(&'static str, &'static str)>) {
  let mut lines = GET.lines();
  let start = lines.next().expect("the fixture has a request line");
  let target = start
    .split(' ')
    .nth(1)
    .expect("the request line has a target");
  let fields = lines.map_while(|line| line.split_once(": ")).collect();
  (target, fields)
}

fn lend<'a>(
  builder: &'a mut HeadBuilder,
  target: &str,
  fields: &[(&str, &str)],
) -> &'a RequestHead {
  builder.clear();
  builder.method(b"GET");
  builder.scheme(b"https");
  builder.path(target.as_bytes());
  builder.authority(b"www.example.com");
  for (name, value) in fields {
    builder.field(name.as_bytes(), value.as_bytes(), false);
  }
  builder.request().expect("the fixture is a whole head")
}

pub(super) fn head_lent(n: usize, region: &mut Region<'_>) {
  let (target, fields) = parts();
  assert_eq!(fields.len(), 14, "the fixture has 14 field lines");
  let mut builder = HeadBuilder::new(Version::Http11);
  assert_eq!(lend(&mut builder, target, &fields).fields().len(), 14);
  region(&mut || {
    for _ in 0..n {
      black_box(lend(&mut builder, black_box(target), black_box(&fields)));
    }
  });
}

pub(super) fn target_look(n: usize, region: &mut Region<'_>) {
  let (target, fields) = parts();
  let mut builder = HeadBuilder::new(Version::Http11);
  let head = lend(&mut builder, target, &fields);
  assert_eq!(head.authority(), "www.example.com");
  assert_eq!(
    (head.path(), head.query()),
    ("/search", Some("q=sans-io+http&source=hp"))
  );
  region(&mut || {
    for _ in 0..n {
      let head = black_box(head);
      black_box(head.authority());
      black_box(head.path());
      black_box(head.query());
    }
  });
}

pub(super) fn field_look(n: usize, region: &mut Region<'_>) {
  let (target, fields) = parts();
  let mut builder = HeadBuilder::new(Version::Http11);
  let fields = lend(&mut builder, target, &fields).fields();
  let names = ["host", "user-agent", "accept-language"];
  assert!(names.iter().all(|name| fields.contains(name)));
  region(&mut || {
    for _ in 0..n {
      let fields = black_box(fields);
      for name in names {
        black_box(fields.get(black_box(name)));
      }
    }
  });
}

const COLLECT_LEN: usize = 500_000;
const COLLECT_PIECE: usize = 16 * 1024;
static COLLECT_BLOCK: [u8; COLLECT_PIECE] = [b'a'; COLLECT_PIECE];

struct CollectSource {
  remaining: usize,
  direct: bool,
}

impl BodySource for CollectSource {
  fn poll_data(&mut self, _: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let len = self.remaining.min(COLLECT_PIECE);
    self.remaining -= len;
    let chunk = Bytes::try_from_static(COLLECT_BLOCK.get(..len).unwrap_or(&[])).unwrap();
    Poll::Ready(Some(Ok(chunk)))
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    self.direct.then_some(self)
  }

  fn length(&self) -> BodyLength {
    BodyLength::Exact(self.remaining as u64)
  }
}

impl DirectRead for CollectSource {
  fn poll_read(&mut self, _: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    if self.remaining == 0 {
      return Poll::Ready(Ok(0));
    }
    let len = self.remaining.min(COLLECT_PIECE).min(into.len());
    into[..len].copy_from_slice(&COLLECT_BLOCK[..len]);
    self.remaining -= len;
    Poll::Ready(Ok(len))
  }
}

fn collect_500k(direct: bool) -> usize {
  let body = Body::from_source(Box::new(CollectSource {
    remaining: COLLECT_LEN,
    direct,
  }));
  let mut future = pin!(body.collect(COLLECT_LEN));
  let mut cx = Context::from_waker(Waker::noop());
  match future.as_mut().poll(&mut cx) {
    Poll::Ready(Ok(all)) => all.len(),
    _ => panic!("collect_500k failed"),
  }
}

pub(super) fn collect_500k_direct(n: usize, region: &mut Region<'_>) {
  assert_eq!(collect_500k(true), COLLECT_LEN);
  region(&mut || {
    let mut sum = 0usize;
    for _ in 0..n {
      sum += black_box(collect_500k(true));
    }
    black_box(sum);
  });
}

pub(super) fn collect_500k_chunks(n: usize, region: &mut Region<'_>) {
  assert_eq!(collect_500k(false), COLLECT_LEN);
  region(&mut || {
    let mut sum = 0usize;
    for _ in 0..n {
      sum += black_box(collect_500k(false));
    }
    black_box(sum);
  });
}
