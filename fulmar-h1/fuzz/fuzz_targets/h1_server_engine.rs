//! Fuzz target for `fulmar_h1::engine::ServerConnection`.
//!
//! Drives arbitrary inbound byte cuts, EOF signals, send progress, transport
//! failures, discarded bytes, timeouts, body reads/pauses/abandons, interims,
//! responses, upgrades, and shutdowns, verifying panic-freedom, consumption
//! bounds, level consistency, and the `random_calls_never_hang` liveness
//! property.
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use fulmar_h1::engine::{Close, FieldList, InputFor, ResponseStart, ServerConnection, ServerEvent};
use fulmar_proto::{BodyLength, ErrorKind, InputEnd, Limits, Phase, StatusCode, Timeouts, Wait};
use libfuzzer_sys::fuzz_target;
use std::time::{Duration, Instant};

const DATE: &[u8; 29] = b"Sun, 06 Nov 1994 08:49:37 GMT";

#[derive(Arbitrary, Debug)]
struct FuzzConfig {
  max_body: Option<u16>,
  max_drain: u16,
  max_interim: u8,
  request_head_ms: u16,
  idle_ms: u16,
  body_ms: u16,
  write_ms: u16,
  linger_ms: u16,
}

#[derive(Arbitrary, Debug)]
enum FuzzOp {
  FeedBytes {
    canned: Option<u8>,
    raw_len: u8,
    cut: u8,
  },
  HandleEof {
    clean: bool,
  },
  HandleSent {
    sent: u16,
    left: u16,
  },
  HandleFailed,
  HandleDiscarded {
    bytes: u32,
  },
  HandleTimeout {
    delta_ms: u16,
  },
  WantBody,
  BodyPaused,
  AbandonBody,
  SetLimit {
    wait_idx: u8,
    ms: u16,
  },
  SetMaxBody {
    bytes: Option<u16>,
  },
  Inform {
    status_idx: u8,
    buf_len: u8,
  },
  Respond {
    status_idx: u8,
    body_mode: u8,
    trailers: bool,
    close: bool,
    with_date: bool,
    buf_len: u8,
  },
  FrameData {
    len: u16,
    buf_len: u8,
  },
  Finish {
    with_trailer: bool,
    buf_len: u8,
  },
  GiveUp,
  Upgrade {
    succeed: bool,
    buf_len: u8,
  },
  BeginShutdown,
  Transmit {
    buf_len: u8,
  },
}

fn canned_slice(idx: u8) -> &'static [u8] {
  match idx % 14 {
    0 => b"",
    1 => b"GET / HTTP/1.1\r\nhost: h\r\n\r\n",
    2 => b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
    3 => b"POST /c HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello",
    4 => b"POST /e HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\nping",
    5 => b"POST /k HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n",
    6 => b"GET /10 HTTP/1.0\r\n\r\n",
    7 => b"GET /10k HTTP/1.0\r\nconnection: keep-alive\r\n\r\n",
    8 => b"HEAD /h HTTP/1.1\r\nhost: h\r\n\r\n",
    9 => b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: ws\r\n\r\n",
    10 => b"GET / HTTP/2.0\r\nhost: h\r\n\r\n",
    11 => b"ZZ\r\n",
    12 => b"\r\n\r\n",
    _ => b"GET /partial",
  }
}

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  let Ok(cfg) = FuzzConfig::arbitrary(&mut u) else {
    return;
  };

  let limits = Limits::server()
    .with_max_body_bytes(cfg.max_body.map(u64::from))
    .with_max_drain_bytes(u64::from(cfg.max_drain % 256))
    .with_max_interim(u32::from(cfg.max_interim % 8));
  let timeouts = Timeouts::server()
    .with_request_head(Some(Duration::from_millis(
      u64::from(cfg.request_head_ms) + 1,
    )))
    .with_idle(Some(Duration::from_millis(u64::from(cfg.idle_ms) + 1)))
    .with_body(Some(Duration::from_millis(u64::from(cfg.body_ms) + 1)))
    .with_write(Some(Duration::from_millis(u64::from(cfg.write_ms) + 1)))
    .with_linger(Some(Duration::from_millis(u64::from(cfg.linger_ms) + 1)));

  let mut now = Instant::now();
  let mut conn = ServerConnection::new(&limits, &timeouts, now);
  let mut rx_buf: Vec<u8> = Vec::new();
  let mut out_buf = [0u8; 512];

  let mut in_open = false;
  let mut tx_open = false;
  let mut handed_over = false;

  for _ in 0..80 {
    let Ok(op) = FuzzOp::arbitrary(&mut u) else {
      break;
    };

    match op {
      FuzzOp::FeedBytes {
        canned,
        raw_len,
        cut,
      } => {
        if let Some(idx) = canned {
          let bytes = canned_slice(idx);
          let take = usize::from(cut).min(bytes.len());
          rx_buf.extend_from_slice(&bytes[..take]);
        } else {
          let want = usize::from(raw_len % 64);
          if let Ok(raw) = u.bytes(want) {
            rx_buf.extend_from_slice(raw);
          }
        }
        let offer_len = if rx_buf.is_empty() {
          0
        } else {
          (usize::from(cut) % rx_buf.len()) + 1
        };
        match conn.handle(now, &rx_buf[..offer_len]) {
          Ok(step) => {
            let consumed = step.consumed();
            assert!(consumed <= offer_len);
            if matches!(step.into_event(), Some(ServerEvent::Request(_))) {
              in_open = true;
              tx_open = true;
            }
            rx_buf.drain(..consumed);
          }
          Err(fault) => {
            if fault.kind() == ErrorKind::Closed || conn.closing().is_some() {
              in_open = false;
              tx_open = false;
            }
          }
        }
      }
      FuzzOp::HandleEof { clean } => {
        conn.handle_eof(
          now,
          if clean {
            InputEnd::Clean
          } else {
            InputEnd::Truncated
          },
        );
      }
      FuzzOp::HandleSent { sent, left } => {
        conn.handle_sent(now, usize::from(sent), usize::from(left));
      }
      FuzzOp::HandleFailed => {
        conn.handle_failed(now);
        in_open = false;
        tx_open = false;
      }
      FuzzOp::HandleDiscarded { bytes } => {
        conn.handle_discarded(bytes as usize);
      }
      FuzzOp::HandleTimeout { delta_ms } => {
        now += Duration::from_millis(u64::from(delta_ms));
        if let Some(phase) = conn.handle_timeout(now)
          && !matches!(phase, Phase::Body)
        {
          in_open = false;
          tx_open = false;
        }
      }
      FuzzOp::WantBody => conn.want_body(now),
      FuzzOp::BodyPaused => conn.body_paused(),
      FuzzOp::AbandonBody => conn.abandon_body(now),
      FuzzOp::SetLimit { wait_idx, ms } => {
        let wait = match wait_idx % 3 {
          0 => Wait::Body,
          1 => Wait::Write,
          _ => Wait::ResponseHead,
        };
        conn.set_limit_for(now, wait, Some(Duration::from_millis(u64::from(ms) + 1)));
      }
      FuzzOp::SetMaxBody { bytes } => {
        conn.set_max_body(bytes.map(u64::from));
      }
      FuzzOp::Inform {
        status_idx,
        buf_len,
      } => {
        let code = match status_idx % 4 {
          0 => StatusCode::CONTINUE,
          1 => StatusCode::SWITCHING_PROTOCOLS,
          2 => StatusCode::EARLY_HINTS,
          _ => StatusCode::OK,
        };
        let slice = &mut out_buf[..usize::from(buf_len)];
        let _ = conn.inform(now, code, FieldList::default(), slice);
      }
      FuzzOp::Respond {
        status_idx,
        body_mode,
        trailers,
        close,
        with_date,
        buf_len,
      } => {
        let status = match status_idx % 6 {
          0 => StatusCode::OK,
          1 => StatusCode::NO_CONTENT,
          2 => StatusCode::NOT_MODIFIED,
          3 => StatusCode::BAD_REQUEST,
          4 => StatusCode::CONTENT_TOO_LARGE,
          _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = match body_mode % 3 {
          0 => BodyLength::Exact(0),
          1 => BodyLength::Exact(5),
          _ => BodyLength::Unknown,
        };
        let fields: &[(&str, &[u8])] = if close {
          &[("connection", b"close")]
        } else {
          &[]
        };
        let mut start = ResponseStart::new(status)
          .with_body(body)
          .with_trailers(trailers)
          .with_fields(FieldList::from(fields));
        if with_date {
          start = start.with_date(Some(DATE));
        }
        let slice = &mut out_buf[..usize::from(buf_len)];
        if conn.respond(now, start, slice).is_ok() && !conn.takes_body() {
          tx_open = false;
        }
      }
      FuzzOp::FrameData { len, buf_len } => {
        let slice = &mut out_buf[..usize::from(buf_len)];
        let _ = conn.frame_data(u64::from(len % 32), slice);
      }
      FuzzOp::Finish {
        with_trailer,
        buf_len,
      } => {
        let tr: &[(&str, &[u8])] = if with_trailer {
          &[("x-end", b"1")]
        } else {
          &[]
        };
        let slice = &mut out_buf[..usize::from(buf_len)];
        if conn.finish(now, FieldList::from(tr), slice).is_ok() {
          tx_open = false;
        }
      }
      FuzzOp::GiveUp => {
        if in_open && tx_open {
          in_open = false;
          tx_open = false;
        }
        conn.give_up(now);
      }
      FuzzOp::Upgrade { succeed, buf_len } => {
        let slice = &mut out_buf[..usize::from(buf_len)];
        let res = conn.upgrade(|mut tunnel| {
          if succeed {
            let hdrs: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"ws")];
            tunnel.accept(hdrs, slice).map_err(|_| ())
          } else {
            Err(())
          }
        });
        if res.is_ok() {
          handed_over = true;
          in_open = false;
          tx_open = false;
        }
      }
      FuzzOp::BeginShutdown => conn.begin_shutdown(now),
      FuzzOp::Transmit { buf_len } => {
        let slice = &mut out_buf[..usize::from(buf_len)];
        let _ = conn.transmit(now, Some(DATE), slice);
      }
    }

    // Check invariants after every call.
    if conn.readable_directly().is_some() {
      assert!(conn.wants_read());
      assert_eq!(conn.input_for(), InputFor::Body);
    }
    if handed_over {
      assert_eq!(conn.input_for(), InputFor::Nobody);
      assert!(!conn.wants_read());
      assert_eq!(conn.closing(), None);
      assert_eq!(conn.deadline(), None);
    }
    if matches!(conn.closing(), Some(Close::Abort)) {
      assert_eq!(conn.input_for(), InputFor::Nobody);
      assert!(!conn.wants_read());
      assert_eq!(conn.deadline(), None);
    }
    let waits_for_app = (in_open && tx_open) || conn.input_for() == InputFor::Body;
    assert!(
      conn.wants_read()
        || conn.owes_output()
        || waits_for_app
        || conn.deadline().is_some()
        || conn.closing().is_some()
        || handed_over
    );
  }
});
