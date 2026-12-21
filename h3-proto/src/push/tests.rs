use super::*;

fn fp_for(pairs: &[(&str, &str)]) -> FieldFingerprint {
  let mut fp = FieldFingerprint::new();
  for &(k, v) in pairs {
    fp.update(k, v);
  }
  fp
}

#[test]
fn max_push_id_monotonicity_and_bounds() {
  let mut t = PushTracker::new();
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
    t.set_local_max_push_id(MAX_TRACKED_PUSHES as u64),
    Err(H3Error::ExcessiveLoad)
  );

  assert_eq!(t.accept_peer_max_push_id(3), Ok(true));
  assert_eq!(t.accept_peer_max_push_id(3), Ok(false));
  assert_eq!(t.accept_peer_max_push_id(10), Ok(true));
  assert_eq!(t.accept_peer_max_push_id(9), Err(H3Error::IdError));
}

#[test]
fn promise_consistency_duplicate_stream_rejection_and_cancel() {
  let mut t = PushTracker::new();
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
  let mut client = PushTracker::new();
  let mut server = PushTracker::new();
  let fp = fp_for(&[(":method", "GET"), (":path", "/seq")]);
  let req = StreamId::new(0);
  let total = (MAX_TRACKED_PUSHES as u64) + 20;
  assert_eq!(server.accept_peer_max_push_id(total), Ok(true));

  // Push 0 and Push 1 on server: promise, transmit, stream/cancel, and retire
  // so server.retired_below advances alongside client.retired_below.
  server.queue_server_promise(req, 0, fp).unwrap();
  server.ack_queued_promise(req);
  assert_eq!(
    server.record_server_push_stream(0, StreamId::new(3)),
    Ok(PushStreamOutcome::Opened)
  );
  assert!(server.finish_stream_binding(false, StreamId::new(3)));
  assert_eq!(server.retired_below(), 1);
  server.queue_server_promise(req, 1, fp).unwrap();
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
  // Must NOT retire early and must still deliver PUSH_PROMISE(0) when it arrives.
  client
    .set_local_max_push_id((MAX_TRACKED_PUSHES as u64) - 1)
    .unwrap();
  assert_eq!(
    client.record_client_push_stream(0, StreamId::new(3), true),
    Ok(PushStreamOutcome::Opened)
  );
  assert!(client.finish_stream_binding(true, StreamId::new(3)));
  assert_eq!(
    client.retired_below(),
    0,
    "must not retire before first promise"
  );
  assert_eq!(
    client.record_client_promise(0, fp),
    Ok(PromiseOutcome::Accepted)
  );
  assert_eq!(
    client.retired_below(),
    1,
    "retires immediately once delayed first promise is delivered"
  );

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

  // Continue through > MAX_TRACKED_PUSHES sequential pushes on both client and server.
  for i in 2..total {
    let window_top = client.retired_below() + (MAX_TRACKED_PUSHES as u64) - 1;
    client.set_local_max_push_id(window_top).unwrap();
    let sid = StreamId::new(3 + i * 4);
    server.queue_server_promise(req, i, fp).unwrap();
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
fn r3_range_coalesced_cancels_queued_max_push_id_and_cancel_before_rollback() {
  let fp = fp_for(&[(":method", "GET"), (":path", "/r3")]);
  let req = StreamId::new(0);

  // R3-6: queued MAX_PUSH_ID does not grant inbound credit until acked on wire.
  let mut c = PushTracker::new();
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

  // R3-5: 350 consecutive no-stream server cancellations renew credit indefinitely
  // via coalesced ranges, accepting 1st late 0x01 and rejecting 2nd as H3_ID_ERROR.
  let mut c2 = PushTracker::new();
  c2.set_local_max_push_id((MAX_TRACKED_PUSHES as u64) - 1)
    .unwrap();
  for i in 0..350u64 {
    let window_top = c2.retired_below() + (MAX_TRACKED_PUSHES as u64) - 1;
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

  // R3-4a: cancelling a queued server promise before request rollback retires cleanly.
  let mut s = PushTracker::new();
  assert_eq!(s.accept_peer_max_push_id(10), Ok(true));
  s.queue_server_promise(req, 0, fp).unwrap();
  assert_eq!(
    s.mark_cancelled(false, 0, false, true),
    Ok(CancelOutcome {
      bound_stream: None,
      newly_cancelled: true,
    })
  );
  assert!(s.purge_queued_promise(req).is_some());
  assert_eq!(s.retired_below(), 1);

  // R3-4b: resetting an unstarted push stream before parent request rollback frees slot.
  s.queue_server_promise(req, 1, fp).unwrap();
  assert_eq!(
    s.record_server_push_stream(1, StreamId::new(15)),
    Ok(PushStreamOutcome::Opened)
  );
  assert!(s.finish_stream_binding_with_preamble(false, StreamId::new(15), true));
  assert!(s.purge_queued_promise(req).is_some());
  assert!(!s.is_promised(1));
  assert!(!s.is_stream_opened(1));
  // Push ID 1 can be cleanly re-promised and opened now.
  s.queue_server_promise(req, 1, fp).unwrap();
  assert_eq!(
    s.record_server_push_stream(1, StreamId::new(19)),
    Ok(PushStreamOutcome::Opened)
  );
}
