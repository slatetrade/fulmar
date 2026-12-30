use super::*;

#[test]
fn empty_and_max_len_cids() {
  assert!(ConnectionId::EMPTY.is_empty());
  assert_eq!(ConnectionId::EMPTY.len(), 0);
  assert_eq!(ConnectionId::EMPTY.as_bytes(), &[]);
  assert_eq!(ConnectionId::default(), ConnectionId::EMPTY);

  let zero = ConnectionId::from_slice(&[]).unwrap();
  assert_eq!(zero, ConnectionId::EMPTY);

  let twenty = [0xabu8; MAX_CID_LEN];
  let max = ConnectionId::from_slice(&twenty).unwrap();
  assert_eq!(max.len(), MAX_CID_LEN);
  assert!(!max.is_empty());
  assert_eq!(max.as_bytes(), &twenty);
  assert_eq!(max, twenty.as_slice());

  let too_long = [0u8; MAX_CID_LEN + 1];
  let err = ConnectionId::from_slice(&too_long).unwrap_err();
  assert_eq!(err.len(), MAX_CID_LEN + 1);
  assert!(!err.is_empty());
}

#[test]
fn debug_formats_hex() {
  let cid = ConnectionId::from_slice(&[0x83, 0x94, 0xc8, 0xf0]).unwrap();
  assert_eq!(std::format!("{cid:?}"), "ConnectionId(8394c8f0)");
  assert_eq!(std::format!("{:?}", ConnectionId::EMPTY), "ConnectionId()");
}
