use super::*;

#[test]
fn the_defaults_are_the_tables() {
  let facts = |limits: Limits| {
    (
      (limits.max_head_bytes(), limits.max_fields()),
      limits.max_body_bytes(),
      (limits.max_decoded_bytes(), limits.max_expansion()),
      limits.max_interim(),
      (limits.max_drain_bytes(), limits.send_high_water()),
    )
  };
  assert_eq!(
    facts(Limits::client()),
    ((65_536, 256), None, (None, Some(100)), 16, (65_536, 65_536))
  );
  assert_eq!(
    facts(Limits::server()),
    (
      (16_384, 100),
      Some(1_048_576),
      (None, Some(100)),
      8,
      (65_536, 65_536)
    )
  );
}

#[test]
fn each_setter_sets_its_own_limit() {
  let limits = Limits::client()
    .with_max_head_bytes(1)
    .with_max_fields(2)
    .with_max_body_bytes(Some(3))
    .with_max_decoded_bytes(Some(4))
    .with_max_expansion(Some(5))
    .with_max_interim(6)
    .with_max_drain_bytes(7)
    .with_send_high_water(8);
  assert_eq!((limits.max_head_bytes(), limits.max_fields()), (1, 2));
  assert_eq!(limits.max_body_bytes(), Some(3));
  assert_eq!(limits.max_decoded_bytes(), Some(4));
  assert_eq!(limits.max_expansion(), Some(5));
  assert_eq!(limits.max_interim(), 6);
  assert_eq!((limits.max_drain_bytes(), limits.send_high_water()), (7, 8));
}
