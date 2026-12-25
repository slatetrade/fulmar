use super::*;

#[test]
fn every_phrase_has_a_constant() {
  let mut listed = CODES.iter();
  for code in 0..=1_200 {
    let phrase = reason_phrase(code);
    if !phrase.is_empty() {
      let (status, number, text) = listed.next().unwrap();
      assert_eq!((status.code(), *number, *text), (code, code, phrase));
      assert_eq!(status.reason(), phrase);
    }
  }
  assert!(listed.next().is_none());
}

#[test]
fn a_status_has_three_digits() {
  for code in [0, 99, 1_000, u16::MAX] {
    assert_eq!(StatusCode::new(code), None);
  }
  for code in [100, 299, 999] {
    assert_eq!(StatusCode::new(code).unwrap().code(), code);
  }
}

#[test]
fn the_first_digit_is_the_class() {
  for code in 100..=999 {
    let status = StatusCode::new(code).unwrap();
    let classes = [
      status.is_informational(),
      status.is_success(),
      status.is_redirection(),
      status.is_client_error(),
      status.is_server_error(),
    ];
    let first = usize::from(code / 100);
    for (class, says) in (1..).zip(classes) {
      assert_eq!(says, class == first, "{code}");
    }
  }
}

#[test]
fn a_status_prints_its_phrase() {
  assert_eq!(StatusCode::NOT_FOUND.to_string(), "404 Not Found");
  assert_eq!(StatusCode::new(299).unwrap().to_string(), "299");
  assert_eq!(format!("{:?}", StatusCode::OK), "StatusCode(200)");
}
