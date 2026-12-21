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
  assert_eq!(t.record_promise(true, 0, fp1), Err(H3Error::IdError));
  assert_eq!(
    t.record_push_stream(true, 0, StreamId::new(3)),
    Err(H3Error::IdError)
  );
  assert_eq!(t.mark_cancelled(true, 0, false), Err(H3Error::IdError));

  t.set_local_max_push_id(4).unwrap();
  assert_eq!(t.record_promise(true, 5, fp1), Err(H3Error::IdError));

  // First promise + identical duplicate succeed; mismatched duplicate fails with GeneralProtocol.
  assert_eq!(t.record_promise(true, 0, fp1), Ok(PromiseOutcome::Accepted));
  assert_eq!(t.client_goaway_id(), Some(1));
  assert_eq!(t.record_promise(true, 0, fp1), Ok(PromiseOutcome::Accepted));
  assert_eq!(
    t.record_promise(true, 0, fp2),
    Err(H3Error::GeneralProtocol)
  );

  // Opening push stream binds stream<->push_id; second push stream for same push_id fails.
  assert_eq!(
    t.record_push_stream(true, 0, StreamId::new(15)),
    Ok(PushStreamOutcome::Opened)
  );
  assert_eq!(t.push_id_of(StreamId::new(15)), Some(0));
  assert_eq!(t.stream_of(0), Some(StreamId::new(15)));
  assert_eq!(
    t.record_push_stream(true, 0, StreamId::new(19)),
    Err(H3Error::IdError)
  );

  // Cancelling returns bound stream, marks cancelled, and compacts push 0 once done.
  assert_eq!(
    t.mark_cancelled(true, 0, true),
    Ok(CancelOutcome {
      bound_stream: Some(StreamId::new(15)),
      newly_cancelled: true,
    })
  );
  assert_eq!(t.retired_below(), 1);
  assert_eq!(t.stream_of(0), None);
  // Duplicate push stream for retired push 0 still fails with IdError.
  assert_eq!(
    t.record_push_stream(true, 0, StreamId::new(27)),
    Err(H3Error::IdError)
  );

  // Reordered server CANCEL_PUSH for push 1 (not yet promised) succeeds on client;
  // late push stream for push 1 returns AlreadyCancelled and then compacts push 1.
  assert_eq!(
    t.mark_cancelled(true, 1, false),
    Ok(CancelOutcome {
      bound_stream: None,
      newly_cancelled: true,
    })
  );
  assert_eq!(
    t.record_push_stream(true, 1, StreamId::new(23)),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );
  assert_eq!(t.retired_below(), 2);
  assert_eq!(t.client_goaway_id(), Some(2));
}

#[test]
fn retired_compaction_supports_unlimited_sequential_pushes() {
  let mut client = PushTracker::new();
  let mut server = PushTracker::new();
  let fp = fp_for(&[(":method", "GET"), (":path", "/seq")]);
  let total = (MAX_TRACKED_PUSHES as u64) + 20;
  assert_eq!(server.accept_peer_max_push_id(total), Ok(true));

  for i in 0..total {
    let window_top = client.retired_below() + (MAX_TRACKED_PUSHES as u64) - 1;
    client.set_local_max_push_id(window_top).unwrap();
    let sid = StreamId::new(3 + i * 4);
    assert_eq!(
      server.record_promise(false, i, fp),
      Ok(PromiseOutcome::Accepted)
    );
    assert_eq!(
      server.record_push_stream(false, i, sid),
      Ok(PushStreamOutcome::Opened)
    );
    assert!(server.finish_stream_binding(false, sid));
    assert_eq!(server.retired_below(), i + 1);
    assert!(server.was_promised(i));

    assert_eq!(
      client.record_promise(true, i, fp),
      Ok(PromiseOutcome::Accepted)
    );
    assert_eq!(
      client.record_push_stream(true, i, sid),
      Ok(PushStreamOutcome::Opened)
    );
    assert!(client.finish_stream_binding(true, sid));
    assert_eq!(client.retired_below(), i + 1);
    // Duplicate push stream on retired ID stays H3_ID_ERROR.
    assert_eq!(
      client.record_push_stream(true, i, StreamId::new(sid.get() + 4000)),
      Err(H3Error::IdError)
    );
  }
}
