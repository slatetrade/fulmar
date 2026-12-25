use super::*;

#[test]
fn a_body_knows_its_length() {
  let of = |body: Body| (body.length(), body.is_end());
  assert_eq!(of(Body::empty()), (BodyLength::Exact(0), true));
  assert_eq!(of(Body::default()), (BodyLength::Exact(0), true));
  assert_eq!(of(Body::full("abc")), (BodyLength::Exact(3), false));

  let mut trailers = Fields::new();
  trailers.append("x-checksum", "1").unwrap();
  let body = Body::full_with_trailers(Bytes::from_static(b"ab"), trailers);
  assert_eq!(of(body), (BodyLength::Exact(2), false));
}

#[test]
fn bytes_are_taken_as_they_are() {
  let bytes = Bytes::from(vec![7; 100]);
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
