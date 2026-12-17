use super::*;

#[test]
fn classify_status_partitions_every_u16() {
  let table = [
    (0..=99, StatusClass::Invalid),
    (100..=199, StatusClass::Informational),
    (200..=299, StatusClass::Successful),
    (300..=399, StatusClass::Redirection),
    (400..=499, StatusClass::ClientError),
    (500..=599, StatusClass::ServerError),
    (600..=u16::MAX, StatusClass::Invalid),
  ];

  let mut covered = 0u32;
  for (range, expected) in table {
    for status in range {
      assert_eq!(classify_status(status), expected, "status {status}");
      covered += 1;
    }
  }
  assert_eq!(covered, u32::from(u16::MAX) + 1);
}
