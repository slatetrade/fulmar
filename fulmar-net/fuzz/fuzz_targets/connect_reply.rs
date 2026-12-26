//! Fuzz: arbitrary proxy response bytes fed to the CONNECT handshake under arbitrary cuts.
//!
//! Verifies panic-freedom, `RetryClass::Unprocessed` on every error, chunk-cut invariance, and
//! that `Reply::Open` occurs only after a valid `2xx` HTTP/1.x status line.
#![no_main]

use fulmar_net::{
  __fuzz_connect::{Connect, Reply},
  ErrorKind, Origin,
};
use fulmar_proto::RetryClass;
use libfuzzer_sys::{
  arbitrary::{Result, Unstructured},
  fuzz_target,
};

fuzz_target!(|data: &[u8]| {
  let _ = run(&mut Unstructured::new(data));
});

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
  Open(usize, Vec<u8>),
  Err(ErrorKind, Option<u16>),
}

fn assert_2xx_head(head: &[u8]) {
  assert!(
    head.starts_with(b"HTTP/1.0 ") || head.starts_with(b"HTTP/1.1 "),
    "Open head did not start with HTTP/1.x: {head:?}"
  );
  assert!(
    head.ends_with(b"\r\n\r\n"),
    "Open head did not end with CRLFCRLF"
  );
  let code = &head[9..12];
  assert_eq!(code[0], b'2', "Open after non-2xx status: {code:?}");
  assert!(code[1].is_ascii_digit() && code[2].is_ascii_digit());
}

fn drive_with_cuts(origin: &Origin, auth: Option<&[u8]>, wire: &[u8], cuts: &[usize]) -> Outcome {
  let mut req = Vec::new();
  let mut conn = Connect::request(origin, auth, &mut req).unwrap();
  let mut buf = Vec::new();
  let mut offset = 0usize;
  let mut cut_idx = 0usize;
  let mut total_consumed = 0usize;
  let mut interims = 0usize;

  loop {
    loop {
      match conn.answer(&buf) {
        Ok(Reply::Need) => break,
        Ok(Reply::Interim(n)) => {
          assert!(n > 0 && n <= buf.len());
          let head = &buf[..n];
          assert!(head.starts_with(b"HTTP/1.0 1") || head.starts_with(b"HTTP/1.1 1"));
          buf.drain(..n);
          total_consumed += n;
          interims += 1;
          assert!(interims <= 16);
        }
        Ok(Reply::Open(n)) => {
          assert!(n > 0 && n <= buf.len());
          assert_2xx_head(&buf[..n]);
          buf.drain(..n);
          total_consumed += n;
          // Append the unread suffix so leftover comparison is invariant to chunk boundaries.
          buf.extend_from_slice(&wire[offset..]);
          // Calling answer again after Open never panics and never re-opens.
          let again = conn.answer(b"HTTP/1.1 200 OK\r\n\r\n").unwrap_err();
          assert_eq!(again.retry_class(), RetryClass::Unprocessed);
          return Outcome::Open(total_consumed, buf);
        }
        Err(err) => {
          assert_eq!(err.retry_class(), RetryClass::Unprocessed);
          let status = err.head().map(|h| h.status().code());
          if err.kind() == ErrorKind::ProxyRefused {
            let code = status.expect("ProxyRefused must carry a head");
            assert!(!(200..=299).contains(&code));
          }
          return Outcome::Err(err.kind(), status);
        }
      }
    }

    if offset >= wire.len() {
      let err = conn.eof();
      assert_eq!(err.kind(), ErrorKind::Closed);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      return Outcome::Err(err.kind(), None);
    }

    let step = cuts.get(cut_idx).copied().unwrap_or(1).max(1);
    cut_idx = (cut_idx + 1) % cuts.len().max(1);
    let end = (offset + step).min(wire.len());
    buf.extend_from_slice(&wire[offset..end]);
    offset = end;
  }
}

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let origins = ["https://e.org", "http://127.0.0.1:80", "https://[::1]:8443"];
  let origin = Origin::parse(u.choose(&origins)?).unwrap();
  let auth = if u.arbitrary()? {
    Some(b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==".as_slice())
  } else {
    None
  };

  let cut_count = u.int_in_range(1..=16)?;
  let mut cuts = Vec::with_capacity(cut_count);
  for _ in 0..cut_count {
    cuts.push(u.int_in_range(1..=64)?);
  }
  let wire: Vec<u8> = u.arbitrary()?;

  let chunked = drive_with_cuts(&origin, auth, &wire, &cuts);
  let whole = drive_with_cuts(&origin, auth, &wire, &[wire.len().max(1)]);
  assert_eq!(chunked, whole);
  Ok(())
}
