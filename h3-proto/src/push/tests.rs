use super::*;
use crate::limits::MAX_PUSHES;

fn fp_for(pairs: &[(&str, &str)]) -> FieldFingerprint {
  let mut fp = FieldFingerprint::new();
  for &(k, v) in pairs {
    fp.update(k, v.as_bytes());
  }
  fp
}

#[test]
fn max_push_id_monotonicity_and_bounds() {
  let mut t = PushTracker::new(MAX_PUSHES);
  assert_eq!(t.local_max_push_id(), None);
  assert_eq!(t.peer_max_push_id(), None);
  assert_eq!(t.client_goaway_id(), Some(0));

  t.set_local_max_push_id(0).unwrap();
  assert_eq!(t.local_max_push_id(), Some(0));
  t.set_local_max_push_id(5).unwrap();
  assert_eq!(t.local_max_push_id(), Some(5));
  assert_eq!(t.set_local_max_push_id(4), Err(H3Error::IdError));
  assert_eq!(
    t.set_local_max_push_id(varint::MAX + 1),
    Err(H3Error::IdError)
  );
  // Advertising beyond the guaranteed unretired tracking window is rejected locally.
  assert_eq!(
    t.set_local_max_push_id(MAX_PUSHES as u64),
    Err(H3Error::ExcessiveLoad)
  );

  assert_eq!(t.accept_peer_max_push_id(3), Ok(true));
  assert_eq!(t.accept_peer_max_push_id(3), Ok(false));
  assert_eq!(t.accept_peer_max_push_id(10), Ok(true));
  assert_eq!(t.accept_peer_max_push_id(9), Err(H3Error::IdError));
}

#[test]
fn promise_consistency_duplicate_stream_rejection_and_cancel() {
  let mut t = PushTracker::new(MAX_PUSHES);
  let fp1 = fp_for(&[(":method", "GET"), (":path", "/a.css")]);
  let fp2 = fp_for(&[(":method", "GET"), (":path", "/b.css")]);

  // Disabled push rejects everything with IdError.
  assert_eq!(t.record_client_promise(0, fp1), Err(H3Error::IdError));
  assert_eq!(
    t.record_client_push_stream(0, StreamId::new(3), true),
    Err(H3Error::IdError)
  );
  assert_eq!(
    t.mark_cancelled(true, 0, false, false),
    Err(H3Error::IdError)
  );

  t.set_local_max_push_id(4).unwrap();
  assert_eq!(t.record_client_promise(5, fp1), Err(H3Error::IdError));

  // First promise + identical duplicate succeed; mismatched duplicate fails with GeneralProtocol.
  assert_eq!(
    t.record_client_promise(0, fp1),
    Ok(PromiseOutcome::Accepted)
  );
  assert_eq!(t.client_goaway_id(), Some(1));
  assert_eq!(
    t.record_client_promise(0, fp1),
    Ok(PromiseOutcome::Accepted)
  );
  assert_eq!(
    t.record_client_promise(0, fp2),
    Err(H3Error::GeneralProtocol)
  );

  // Opening push stream binds stream<->push_id; second push stream for same push_id fails.
  assert_eq!(
    t.record_client_push_stream(0, StreamId::new(15), true),
    Ok(PushStreamOutcome::Opened)
  );
  assert_eq!(t.push_id_of(StreamId::new(15)), Some(0));
  assert_eq!(t.stream_of(0), Some(StreamId::new(15)));
  assert_eq!(
    t.record_client_push_stream(0, StreamId::new(19), true),
    Err(H3Error::IdError)
  );

  // Cancelling returns bound stream, marks cancelled, and compacts push 0 once done.
  assert_eq!(
    t.mark_cancelled(true, 0, false, true),
    Ok(CancelOutcome {
      bound_stream: Some(StreamId::new(15)),
      newly_cancelled: true,
    })
  );
  assert_eq!(t.retired_below(), 1);
  assert_eq!(t.stream_of(0), None);
  // Duplicate push stream for retired push 0 still fails with IdError.
  assert_eq!(
    t.record_client_push_stream(0, StreamId::new(27), true),
    Err(H3Error::IdError)
  );

  // Reordered server CANCEL_PUSH for push 1 (before any push stream) frees slot 1
  // for credit replenishment while still accepting ONE late push stream as
  // AlreadyCancelled and rejecting a SECOND duplicate push stream as H3_ID_ERROR!
  assert_eq!(
    t.mark_cancelled(true, 1, false, false),
    Ok(CancelOutcome {
      bound_stream: None,
      newly_cancelled: true,
    })
  );
  assert_eq!(t.retired_below(), 2);
  assert_eq!(
    t.record_client_push_stream(1, StreamId::new(23), true),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );
  assert_eq!(
    t.record_client_push_stream(1, StreamId::new(31), true),
    Err(H3Error::IdError)
  );
}

#[test]
fn retired_compaction_fin_before_promise_and_credit_renewal_after_cancel() {
  let mut client = PushTracker::new(MAX_PUSHES);
  let mut server = PushTracker::new(MAX_PUSHES);
  let fp = fp_for(&[(":method", "GET"), (":path", "/seq")]);
  let req = StreamId::new(0);
  let total = (MAX_PUSHES as u64) + 20;
  assert_eq!(server.accept_peer_max_push_id(total), Ok(true));

  // Push 0 and Push 1 on server: promise, transmit, stream/cancel, and retire
  // so server.retired_below advances alongside client.retired_below.
  server.queue_server_promise(req, 0, fp, false).unwrap();
  server.ack_queued_promise(req);
  assert_eq!(
    server.record_server_push_stream(0, StreamId::new(3)),
    Ok(PushStreamOutcome::Opened)
  );
  assert!(server.finish_stream_binding(false, StreamId::new(3)));
  assert_eq!(server.retired_below(), 1);
  server.queue_server_promise(req, 1, fp, false).unwrap();
  server.ack_queued_promise(req);
  assert_eq!(
    server.mark_cancelled(false, 1, true, false),
    Ok(CancelOutcome {
      bound_stream: None,
      newly_cancelled: true,
    })
  );
  assert_eq!(server.retired_below(), 2);

  // Push 0 on client: stream arrives and FINishes BEFORE its first PUSH_PROMISE!
  // The ID retires immediately when its stream finishes (promised or
  // not), and a delayed PUSH_PROMISE arriving later is still delivered without
  // the digest comparison.
  client
    .set_local_max_push_id((MAX_PUSHES as u64) - 1)
    .unwrap();
  assert_eq!(
    client.record_client_push_stream(0, StreamId::new(3), true),
    Ok(PushStreamOutcome::Opened)
  );
  assert!(client.finish_stream_binding(true, StreamId::new(3)));
  assert_eq!(
    client.retired_below(),
    1,
    "completed push stream must retire immediately even without a promise"
  );
  assert_eq!(
    client.record_client_promise(0, fp),
    Ok(PromiseOutcome::Accepted)
  );
  assert_eq!(client.retired_below(), 1);

  // Push 1 on client: promised and cancelled WITHOUT stream creation -> still advances retired_below!
  assert_eq!(
    client.record_client_promise(1, fp),
    Ok(PromiseOutcome::Accepted)
  );
  assert_eq!(
    client.mark_cancelled(true, 1, false, false),
    Ok(CancelOutcome {
      bound_stream: None,
      newly_cancelled: true,
    })
  );
  assert_eq!(client.retired_below(), 2);

  // Continue through > MAX_PUSHES sequential pushes on both client and server.
  for i in 2..total {
    let window_top = client.retired_below() + (MAX_PUSHES as u64) - 1;
    client.set_local_max_push_id(window_top).unwrap();
    let sid = StreamId::new(3 + i * 4);
    server.queue_server_promise(req, i, fp, false).unwrap();
    server.ack_queued_promise(req);
    assert_eq!(
      server.record_server_push_stream(i, sid),
      Ok(PushStreamOutcome::Opened)
    );
    assert!(server.finish_stream_binding(false, sid));
    assert!(server.was_promised_on_wire(i));

    assert_eq!(
      client.record_client_promise(i, fp),
      Ok(PromiseOutcome::Accepted)
    );
    assert_eq!(
      client.record_client_push_stream(i, sid, true),
      Ok(PushStreamOutcome::Opened)
    );
    assert!(client.finish_stream_binding(true, sid));
    assert_eq!(client.retired_below(), i + 1);
    assert_eq!(
      client.record_client_push_stream(i, StreamId::new(sid.get() + 4000), true),
      Err(H3Error::IdError)
    );
  }
}

#[test]
fn range_coalesced_cancels_queued_max_push_id_and_cancel_before_rollback() {
  let fp = fp_for(&[(":method", "GET"), (":path", "/r3")]);
  let req = StreamId::new(0);

  // A queued MAX_PUSH_ID does not grant inbound credit until acked on wire.
  let mut c = PushTracker::new(MAX_PUSHES);
  c.queue_local_max_push_id(5).unwrap();
  assert_eq!(c.queued_local_max_push_id(), Some(5));
  assert_eq!(c.local_max_push_id(), None);
  assert_eq!(c.record_client_promise(0, fp), Err(H3Error::IdError));
  assert_eq!(
    c.record_client_push_stream(0, StreamId::new(3), true),
    Err(H3Error::IdError)
  );
  c.ack_queued_max_push_id();
  assert_eq!(c.local_max_push_id(), Some(5));
  assert_eq!(c.record_client_promise(0, fp), Ok(PromiseOutcome::Accepted));

  // 350 consecutive no-stream server cancellations renew credit indefinitely
  // via coalesced ranges, accepting 1st late 0x01 and rejecting 2nd as H3_ID_ERROR.
  let mut c2 = PushTracker::new(MAX_PUSHES);
  c2.set_local_max_push_id((MAX_PUSHES as u64) - 1).unwrap();
  for i in 0..350u64 {
    let window_top = c2.retired_below() + (MAX_PUSHES as u64) - 1;
    c2.set_local_max_push_id(window_top).unwrap();
    assert_eq!(
      c2.record_client_promise(i, fp),
      Ok(PromiseOutcome::Accepted)
    );
    assert_eq!(
      c2.mark_cancelled(true, i, false, false),
      Ok(CancelOutcome {
        bound_stream: None,
        newly_cancelled: true,
      })
    );
    assert_eq!(c2.retired_below(), i + 1);
  }
  // Split the single coalesced range (0..=349) at 175.
  assert_eq!(
    c2.record_client_push_stream(175, StreamId::new(3003), true),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );
  assert_eq!(
    c2.record_client_push_stream(175, StreamId::new(3007), true),
    Err(H3Error::IdError)
  );
  assert_eq!(
    c2.record_client_push_stream(174, StreamId::new(3011), true),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );
  assert_eq!(
    c2.record_client_push_stream(176, StreamId::new(3015), true),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );

  // Cancelling a queued server promise before request rollback retires cleanly.
  let mut s = PushTracker::new(MAX_PUSHES);
  assert_eq!(s.accept_peer_max_push_id(10), Ok(true));
  s.queue_server_promise(req, 0, fp, false).unwrap();
  assert_eq!(
    s.mark_cancelled(false, 0, false, true),
    Ok(CancelOutcome {
      bound_stream: None,
      newly_cancelled: true,
    })
  );
  assert!(s.purge_queued_promise(req).is_some());
  assert_eq!(s.retired_below(), 1);

  // Resetting an unstarted push stream before parent request rollback frees slot,
  // and the withdrawn last promise spends Push ID 1: it is cancelled, a CANCEL_PUSH is
  // queued, and push credit moves past it.
  assert!(!s.has_pending_cancel_push());
  s.queue_server_promise(req, 1, fp, false).unwrap();
  assert_eq!(
    s.record_server_push_stream(1, StreamId::new(15)),
    Ok(PushStreamOutcome::Opened)
  );
  assert!(s.finish_stream_binding_with_preamble(false, StreamId::new(15), true));
  assert!(s.purge_queued_promise(req).is_some());
  assert!(!s.is_promised(1));
  assert!(s.has_pending_cancel_push());
  assert_eq!(s.retired_below(), 2);
  // Push ID 1 is spent and cannot be promised again; the next ID can.
  assert_eq!(
    s.queue_server_promise(req, 1, fp, false),
    Err(H3Error::IdError)
  );
  s.queue_server_promise(req, 2, fp, false).unwrap();
  assert_eq!(
    s.record_server_push_stream(2, StreamId::new(19)),
    Ok(PushStreamOutcome::Opened)
  );
}

#[test]
fn alternating_cancels_forget_oldest_run_and_refuse_late_stream() {
  // Cancel every odd push ID
  // (non-consecutive runs) while even push IDs complete normally, well past
  // more than is remembered (600 pushes -> 300 disjoint cancelled runs).
  let mut t = PushTracker::new(MAX_PUSHES);
  t.set_local_max_push_id((MAX_PUSHES as u64) - 1).unwrap();
  for p in 0..600u64 {
    if p > t.local_max_push_id().unwrap() {
      let next_max = (t.retired_below() + (MAX_PUSHES as u64) - 1).min(599);
      t.set_local_max_push_id(next_max).unwrap();
    }
    let fp = fp_for(&[(":method", "GET"), (":path", "/alt")]);
    assert_eq!(t.record_client_promise(p, fp), Ok(PromiseOutcome::Accepted));
    if p % 2 == 1 {
      assert!(t.mark_cancelled(true, p, false, true).is_ok());
    } else {
      let sid = StreamId::new(15 + 4 * p);
      assert_eq!(
        t.record_client_push_stream(p, sid, true),
        Ok(PushStreamOutcome::Opened)
      );
      assert!(t.finish_stream_binding(true, sid));
    }
  }
  assert_eq!(t.retired_below(), 600);
  // Oldest cancelled run (push_id 1) was evicted when the list filled: a late
  // stream for push_id 1 is refused cleanly (AlreadyCancelled), not IdError.
  assert_eq!(
    t.record_client_push_stream(1, StreamId::new(9003), true),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );
  // Recent surviving cancelled run (push_id 599) accepts one late stream then rejects a second.
  assert_eq!(
    t.record_client_push_stream(599, StreamId::new(9007), true),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );
  assert_eq!(
    t.record_client_push_stream(599, StreamId::new(9011), true),
    Err(H3Error::IdError)
  );
}

#[test]
fn schedule_with_lost_promises_and_server_cancel_on_lost_header_retires_all() {
  // A deterministic schedule over 40 seeds with 15% lost promises (client reset
  // request stream) and 15% lost stream headers (server reset push stream -> also
  // sends CANCEL_PUSH).
  let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
  let mut next_u64 = || {
    state = state
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(1);
    state
  };
  let fp_base = fp_for(&[(":method", "GET"), (":path", "/port")]);

  #[derive(Clone, Copy)]
  enum InFlight {
    Promise(u64),
    Stream(u64, StreamId),
    Cancel(u64),
  }

  for _seed in 0..40usize {
    let mut t = PushTracker::new(MAX_PUSHES);
    let init_max = next_u64() % 21;
    t.set_local_max_push_id(init_max).unwrap();
    let mut next_pid = 0u64;
    let mut promised = std::vec::Vec::new();
    let mut opened = std::vec::Vec::new();
    let mut cancelled = std::vec::Vec::new();
    let mut live: std::vec::Vec<(StreamId, u64)> = std::vec::Vec::new();
    let mut flight: std::vec::Vec<InFlight> = std::vec::Vec::new();
    let mut sid_seq = 0u64;

    let steps = 40 + (next_u64() % 140) as usize;
    for _ in 0..steps {
      let k = (next_u64() % 100) as usize;
      if k < 25 {
        let p = if (next_u64() % 100) < 80 && next_pid <= t.local_max_push_id().unwrap() {
          let p = next_pid;
          next_pid += 1;
          promised.push(p);
          p
        } else if !promised.is_empty() {
          promised[(next_u64() as usize) % promised.len()]
        } else {
          continue;
        };
        // 15% chance promise is lost (request stream reset by client).
        if (next_u64() % 100) < 15 {
          continue;
        }
        flight.push(InFlight::Promise(p));
      } else if k < 45 {
        let cands: std::vec::Vec<u64> = promised
          .iter()
          .copied()
          .filter(|p| !opened.contains(p) && !cancelled.contains(p))
          .collect();
        if let Some(&p) = cands.get((next_u64() as usize) % cands.len().max(1)) {
          opened.push(p);
          sid_seq += 1;
          let sid = StreamId::new(15 + 4 * sid_seq);
          // 15% chance push stream header is lost to server RESET_STREAM:
          // the server also sends CANCEL_PUSH(p).
          if (next_u64() % 100) < 15 {
            cancelled.push(p);
            flight.push(InFlight::Cancel(p));
            continue;
          }
          flight.push(InFlight::Stream(p, sid));
        }
      } else if k < 52 {
        let cands: std::vec::Vec<u64> = promised
          .iter()
          .copied()
          .filter(|p| !cancelled.contains(p))
          .collect();
        if let Some(&p) = cands.get((next_u64() as usize) % cands.len().max(1)) {
          cancelled.push(p);
          flight.push(InFlight::Cancel(p));
        }
      } else if k < 85 && !flight.is_empty() {
        let idx = (next_u64() as usize) % flight.len();
        match flight.remove(idx) {
          InFlight::Promise(p) => {
            let _ = t.record_client_promise(p, fp_base).unwrap();
          }
          InFlight::Stream(p, sid) => {
            if t.record_client_push_stream(p, sid, true).unwrap() == PushStreamOutcome::Opened {
              live.push((sid, p));
            }
          }
          InFlight::Cancel(p) => {
            let out = t.mark_cancelled(true, p, false, false).unwrap();
            if let Some(bound) = out.bound_stream {
              live.retain(|&(s, _)| s != bound);
            }
          }
        }
      } else if k < 92 && !live.is_empty() {
        let idx = (next_u64() as usize) % live.len();
        let (sid, _) = live.remove(idx);
        assert!(t.finish_stream_binding(true, sid));
      } else {
        let cur = t.local_max_push_id().unwrap();
        let _ = t.set_local_max_push_id(cur + (next_u64() % 6));
      }
    }

    // Settle all unstarted promises via server CANCEL_PUSH, drain flight & live streams.
    for &p in &promised {
      if !opened.contains(&p) && !cancelled.contains(&p) {
        cancelled.push(p);
        flight.push(InFlight::Cancel(p));
      }
    }
    for ev in flight {
      match ev {
        InFlight::Promise(p) => {
          let _ = t.record_client_promise(p, fp_base).unwrap();
        }
        InFlight::Stream(p, sid) => {
          if t.record_client_push_stream(p, sid, true).unwrap() == PushStreamOutcome::Opened {
            live.push((sid, p));
          }
        }
        InFlight::Cancel(p) => {
          let out = t.mark_cancelled(true, p, false, false).unwrap();
          if let Some(bound) = out.bound_stream {
            live.retain(|&(s, _)| s != bound);
          }
        }
      }
    }
    for (sid, _) in live {
      assert!(t.finish_stream_binding(true, sid));
    }
    assert_eq!(
      t.retired_below(),
      next_pid,
      "every push ID must retire even when promises or stream headers are lost"
    );
  }
}
