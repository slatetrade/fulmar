use super::*;

#[test]
fn a_body_knows_its_length() {
  let of = |body: Body| (body.length(), body.is_end());
  assert_eq!(of(Body::empty()), (BodyLength::Exact(0), true));
  assert_eq!(of(Body::default()), (BodyLength::Exact(0), true));
  assert_eq!(of(Body::full(vec![7u8; 3])), (BodyLength::Exact(3), false));

  let mut trailers = Fields::new();
  trailers.append("x-checksum", "1").unwrap();
  let body = Body::full_with_trailers(Bytes::copy_from_slice(b"ab"), trailers);
  assert_eq!(of(body), (BodyLength::Exact(2), false));
}

#[test]
fn bytes_are_taken_as_they_are() {
  let bytes = Bytes::from(vec![7u8; 100]);
  let vec = vec![7; 100];
  let string = "7".repeat(100);
  let text: &'static str = "abc";
  let slice: &'static [u8] = b"abc";
  for (start, body) in [
    (bytes.as_ptr(), Body::from(bytes.clone())),
    (vec.as_ptr(), Body::from(vec)),
    (string.as_ptr(), Body::from(string)),
    (text.as_ptr(), Body::from(text)),
    (slice.as_ptr(), Body::from(slice)),
  ] {
    assert_eq!(body.data.as_ptr(), start);
    assert_eq!(body.try_clone().unwrap().data.as_ptr(), start);
  }
}

#[cfg(feature = "bytes")]
#[test]
fn bytes_of_the_other_kind_come_and_go_as_they_are() {
  let theirs = bytes::Bytes::from(vec![7u8; 100]);
  let body = Body::from(theirs.slice(1..));
  assert_eq!(body.length(), BodyLength::Exact(99));
  assert_eq!(body.data.as_ptr(), theirs[1..].as_ptr());
  let back = bytes::Bytes::from(body.data);
  assert_eq!(back, theirs[1..]);
  assert_eq!(back.as_ptr(), theirs[1..].as_ptr());

  let ours = Bytes::from(vec![7u8; 100]);
  let start = ours.as_ptr();
  assert_eq!(bytes::Bytes::from(ours).as_ptr(), start);
  assert!(Body::from(bytes::Bytes::new()).is_end());
}
