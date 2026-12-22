use super::*;
use std::vec;

#[test]
fn a_cut_shortens_and_never_lengthens() {
  let mut out = vec![1, 2, 3, 4];
  cut(&mut out, 9);
  assert_eq!(out, [1, 2, 3, 4]);
  cut(&mut out, 4);
  assert_eq!(out, [1, 2, 3, 4]);
  cut(&mut out, 1);
  assert_eq!(out, [1]);
  cut(&mut out, 0);
  assert!(out.is_empty());
}

/// The errors that rustls returns before it has touched the send path. Any other
/// may stand for a record that was counted and not sent.
#[test]
fn the_refusals_of_the_sending_side() {
  let refusals = [
    Error::HandshakeNotComplete,
    Error::ApiMisuse(ApiMisuse::WriteBeforeHandshakeComplete),
    Error::ApiMisuse(ApiMisuse::WriteAfterSendPathClosed),
  ];
  for error in refusals {
    assert!(is_refusal(&error));
  }
  let failures = [
    Error::EncryptError,
    Error::DecryptError,
    Error::ApiMisuse(ApiMisuse::NonceArraySizeMismatch {
      expected: 12,
      actual: 8,
    }),
  ];
  for error in failures {
    assert!(!is_refusal(&error));
  }
}

#[test]
fn a_list_of_protocols_counts_its_lengths() {
  let refused = |ids: &[&[u8]]| match check_alpn(ids.iter().copied()) {
    Ok(()) => None,
    Err(RecordIoError::InvalidAlpn(alpn)) => Some((alpn.index(), alpn.len())),
    Err(error) => panic!("{error}"),
  };
  assert_eq!(refused(&[]), None);
  assert_eq!(refused(&[b"h2", b"http/1.1"]), None);
  assert_eq!(refused(&[b"h2", b""]), Some((1, 0)));

  // 512 ids of one byte take 1024 bytes, and one more is too many.
  let ids = vec![&b"x"[..]; 512];
  assert_eq!(refused(&ids), None);
  let ids = vec![&b"x"[..]; 513];
  assert_eq!(refused(&ids), Some((512, 1)));
}

#[test]
fn a_seal_stops_at_what_a_vec_can_hold() {
  let most = isize::MAX.unsigned_abs();
  // The payload of a record, what the suite takes of it, and what a full record
  // carries and takes on the wire: by default, with the smallest records that
  // rustls makes, and when the suite takes more than there is.
  for (fragment, overhead, full, record) in [
    (16_384, 24, 16_360, 16_389),
    (27, 24, 3, 32),
    (27, 40, 1, 46),
  ] {
    assert_eq!(full_record(fragment, overhead), full);
    let room = |len, plaintext_len| has_room(len, plaintext_len, fragment, overhead);
    assert!(room(0, 0));
    assert!(room(most, 0));
    assert!(room(most - record, full));
    assert!(!room(most - record + 1, full));
    assert!(room(most - 2 * record, full + 1));
    assert!(!room(most - 2 * record + 1, full + 1));
    assert!(!room(0, most));
    assert!(!room(0, usize::MAX));
    assert!(!room(usize::MAX, usize::MAX));
  }
}
