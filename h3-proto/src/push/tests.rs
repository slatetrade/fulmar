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
  assert_eq!(t.mark_cancelled(true, 0), Err(H3Error::IdError));

  t.set_local_max_push_id(4).unwrap();
  assert_eq!(t.record_promise(true, 5, fp1), Err(H3Error::IdError));

  // First promise + identical duplicate succeed; mismatched duplicate fails with GeneralProtocolError.
  assert_eq!(t.record_promise(true, 0, fp1), Ok(PromiseOutcome::Accepted));
  assert_eq!(t.client_goaway_id(), Some(1));
  assert_eq!(t.record_promise(true, 0, fp1), Ok(PromiseOutcome::Accepted));
  assert_eq!(
    t.record_promise(true, 0, fp2),
    Err(H3Error::GeneralProtocolError)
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

  // Cancelling returns bound stream and marks cancelled.
  assert_eq!(t.mark_cancelled(true, 0), Ok(Some(StreamId::new(15))));
  assert!(t.is_cancelled(0));
  assert_eq!(t.stream_of(0), None);

  // Push stream arriving after cancel returns AlreadyCancelled.
  assert_eq!(t.mark_cancelled(true, 1), Ok(None));
  assert_eq!(
    t.record_push_stream(true, 1, StreamId::new(23)),
    Ok(PushStreamOutcome::AlreadyCancelled)
  );
  assert_eq!(t.client_goaway_id(), Some(2));
}
