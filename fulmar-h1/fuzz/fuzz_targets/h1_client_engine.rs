//! Fuzz target for `fulmar_h1::engine::ClientConnection`.
//!
//! Drives arbitrary request shapes, arbitrary inbound byte cuts, EOF signals,
//! send progress, transport failures, limit updates, and timeouts, verifying
//! panic-freedom, consumption bounds, retry-class monotonicity, and progress
//! invariants.
#![no_main]

use fulmar_h1::engine::{ClientConnection, ClientEvent, FieldList, RequestStart, Target};
use fulmar_proto::{BodyLength, ErrorKind, InputEnd, Limits, Phase, RetryClass, Timeouts, Wait};
use libfuzzer_sys::{
  arbitrary::{Arbitrary, Unstructured},
  fuzz_target,
};
use std::time::{Duration, Instant};

#[derive(Arbitrary, Debug)]
struct FuzzConfig {
  max_body: Option<u16>,
  max_interim: u8,
  write_ms: Option<u16>,
  continue_ms: Option<u16>,
  response_head_ms: Option<u16>,
  body_ms: Option<u16>,
}

#[derive(Arbitrary, Debug)]
enum FuzzOp {
  SendRequest {
    method_idx: u8,
    body_mode: u8,
    trailers: bool,
    expect_continue: bool,
    upgrade: bool,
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
    exposed: bool,
  },
  HandleFailed {
    exposed: bool,
  },
  HandleTimeout {
    delta_ms: u16,
  },
  WantBody,
  BodyPaused,
  SetLimit {
    wait_idx: u8,
    ms: Option<u16>,
  },
  SetMaxBody {
    bytes: Option<u16>,
  },
}

fn class_rank(class: RetryClass) -> u8 {
  match class {
    RetryClass::Unprocessed => 0,
    RetryClass::IdleClosed => 1,
    RetryClass::Unknown => 2,
  }
}

fn canned_slice(idx: u8) -> &'static [u8] {
  match idx % 12 {
    0 => b"",
    1 => b"HTTP/1.1 100 Continue\r\n\r\n",
    2 => b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n",
    3 => b"HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n",
    4 => b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ws\r\n\r\nleft",
    5 => b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd",
    6 => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    7 => b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi",
    8 => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-T: 1\r\n\r\n",
    9 => b"HTTP/1.1 200 OK\r\n\r\nraw",
    10 => b"\r\n",
    _ => b"\r",
  }
}

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  let Ok(cfg) = FuzzConfig::arbitrary(&mut u) else {
    return;
  };

  let limits = Limits::client()
    .with_max_body_bytes(cfg.max_body.map(u64::from))
    .with_max_interim(u32::from(cfg.max_interim % 8));
  let timeouts = Timeouts::client()
    .with_write(
      cfg
        .write_ms
        .map(|ms| Duration::from_millis(u64::from(ms) + 1)),
    )
    .with_continue_wait(
      cfg
        .continue_ms
        .map(|ms| Duration::from_millis(u64::from(ms) + 1)),
    )
    .with_response_head(
      cfg
        .response_head_ms
        .map(|ms| Duration::from_millis(u64::from(ms) + 1)),
    )
    .with_body(
      cfg
        .body_ms
        .map(|ms| Duration::from_millis(u64::from(ms) + 1)),
    );

  let mut conn = ClientConnection::new(&limits, &timeouts);
  let mut now = Instant::now();
  let mut rx_buf: Vec<u8> = Vec::new();
  let mut out_buf = [0u8; 256];

  let mut failed_kind: Option<ErrorKind> = None;
  let mut failed_rank: Option<u8> = None;
  let mut over = false;
  let mut output_waiting = false;
  let mut in_receiving = false;
  let mut reader_waiting = false;
  let mut eof_noted = false;

  for _ in 0..64 {
    let Ok(op) = FuzzOp::arbitrary(&mut u) else {
      break;
    };

    match op {
      FuzzOp::SendRequest {
        method_idx,
        body_mode,
        trailers,
        expect_continue,
        upgrade,
        buf_len,
      } => {
        let method = match method_idx % 5 {
          0 => "GET",
          1 => "HEAD",
          2 => "POST",
          3 => "PUT",
          _ => "DELETE",
        };
        let body = match body_mode % 3 {
          0 => BodyLength::Exact(0),
          1 => BodyLength::Exact(8),
          _ => BodyLength::Unknown,
        };
        let mut start = RequestStart::new(
          method,
          Target::Origin {
            path_and_query: "/f",
          },
        )
        .with_host("example.com")
        .with_body(body)
        .with_trailers(trailers)
        .with_expect_continue(expect_continue);
        if upgrade {
          start = start.with_upgrade("ws");
        }
        let slice = &mut out_buf[..usize::from(buf_len)];
        if conn.send_request(now, start, slice).is_ok() {
          output_waiting = true;
          in_receiving = false;
          reader_waiting = false;
          eof_noted = false;
        }
      }
      FuzzOp::FrameData { len, buf_len } => {
        let slice = &mut out_buf[..usize::from(buf_len)];
        if let Ok(framing) = conn.frame_data(u64::from(len % 32), slice)
          && (len % 32 > 0 || framing.prefix > 0)
        {
          output_waiting = true;
        }
      }
      FuzzOp::Finish {
        with_trailer,
        buf_len,
      } => {
        let slice = &mut out_buf[..usize::from(buf_len)];
        let tr: &[(&str, &[u8])] = if with_trailer {
          &[("X-End", b"1")]
        } else {
          &[]
        };
        if let Ok(written) = conn.finish(now, FieldList::from(tr), slice)
          && written > 0
        {
          output_waiting = true;
        }
      }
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
            let ev = step.into_event();
            if eof_noted && offer_len == rx_buf.len() {
              assert!(ev.is_some() || consumed > 0);
            }
            match ev {
              Some(ClientEvent::Response(_)) => {
                in_receiving = true;
                reader_waiting = false;
                if !conn.may_send_body() && conn.deadline().is_none() {
                  output_waiting = false;
                }
              }
              Some(ClientEvent::Data(bytes)) => {
                assert!(consumed >= bytes.len());
                let framing = consumed - bytes.len();
                assert_eq!(bytes, &rx_buf[framing..consumed]);
              }
              Some(ClientEvent::End) => {
                in_receiving = false;
                reader_waiting = false;
                output_waiting = false;
                eof_noted = false;
                if !conn.is_reusable() {
                  over = true;
                }
              }
              Some(ClientEvent::Switched(_)) => {
                in_receiving = false;
                reader_waiting = false;
                output_waiting = false;
                over = true;
              }
              _ => {}
            }
            rx_buf.drain(..consumed);
          }
          Err(fault) => {
            if let Some(prev) = failed_kind {
              assert_eq!(fault.kind(), prev);
            } else if !over {
              failed_kind = Some(fault.kind());
            }
            in_receiving = false;
            reader_waiting = false;
            output_waiting = false;
            over = true;
          }
        }
      }
      FuzzOp::HandleEof { clean } => {
        let was_ready = conn.is_reusable();
        let end = if clean {
          InputEnd::Clean
        } else {
          InputEnd::Truncated
        };
        conn.handle_eof(now, end);
        if was_ready {
          failed_kind.get_or_insert(ErrorKind::Closed);
          over = true;
        } else if !over {
          eof_noted = true;
        }
      }
      FuzzOp::HandleSent {
        sent,
        left,
        exposed,
      } => {
        conn.handle_sent(now, usize::from(sent), usize::from(left), exposed);
        if !over && !conn.is_reusable() {
          if left == 0 {
            output_waiting = false;
          } else {
            output_waiting = true;
          }
        }
      }
      FuzzOp::HandleFailed { exposed } => {
        conn.handle_failed(now, exposed);
        if !over {
          failed_kind.get_or_insert(ErrorKind::Io);
        }
        in_receiving = false;
        reader_waiting = false;
        output_waiting = false;
        over = true;
      }
      FuzzOp::HandleTimeout { delta_ms } => {
        now += Duration::from_millis(u64::from(delta_ms));
        if let Some(phase) = conn.handle_timeout(now)
          && !matches!(phase, Phase::Continue)
        {
          failed_kind.get_or_insert(ErrorKind::Timeout(phase));
          in_receiving = false;
          reader_waiting = false;
          output_waiting = false;
          over = true;
        }
      }
      FuzzOp::WantBody => {
        conn.want_body(now);
        if in_receiving {
          reader_waiting = true;
        }
      }
      FuzzOp::BodyPaused => {
        conn.body_paused();
        if in_receiving {
          reader_waiting = false;
        }
      }
      FuzzOp::SetLimit { wait_idx, ms } => {
        let wait = match wait_idx % 3 {
          0 => Wait::ResponseHead,
          1 => Wait::Body,
          _ => Wait::Write,
        };
        conn.set_limit_for(
          now,
          wait,
          ms.map(|v| Duration::from_millis(u64::from(v) + 1)),
        );
      }
      FuzzOp::SetMaxBody { bytes } => {
        conn.set_max_body(bytes.map(u64::from));
      }
    }

    if in_receiving
      && reader_waiting
      && !conn.wants_read()
      && !eof_noted
      && !over
      && rx_buf.is_empty()
    {
      match conn.handle(now, &[]) {
        Ok(step) => {
          let ev = step.into_event();
          assert!(ev.is_some());
          if matches!(ev, Some(ClientEvent::End)) {
            in_receiving = false;
            reader_waiting = false;
            output_waiting = false;
            if !conn.is_reusable() {
              over = true;
            }
          }
        }
        Err(fault) => {
          if let Some(prev) = failed_kind {
            assert_eq!(fault.kind(), prev);
          } else {
            failed_kind = Some(fault.kind());
          }
          in_receiving = false;
          reader_waiting = false;
          output_waiting = false;
          over = true;
        }
      }
    }

    // Check invariants after every call.
    if conn.readable_directly().is_some() {
      assert!(conn.wants_read());
    }
    if over {
      assert!(!conn.wants_read());
      assert_eq!(conn.deadline(), None);
      assert!(!conn.is_reusable());
      assert!(!conn.may_send_body());
      assert_eq!(conn.readable_directly(), None);
    }
    if failed_kind.is_some() {
      let rank = class_rank(conn.retry_class());
      if let Some(prev) = failed_rank {
        assert!(rank >= prev);
      }
      failed_rank = Some(rank);
    }
    assert!(
      conn.wants_read()
        || conn.may_send_body()
        || output_waiting
        || in_receiving
        || eof_noted
        || conn.deadline().is_some()
        || conn.is_reusable()
        || over
    );
  }
});
