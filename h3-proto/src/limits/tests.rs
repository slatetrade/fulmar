use super::*;

#[test]
fn a_number_that_cannot_be_is_the_nearest_that_can() {
  let least = Limits::new()
    .with_max_field_section(0, 0)
    .with_max_streams(0)
    .with_max_held_heads(0)
    .with_max_events(0)
    .with_max_aborts(0);
  assert_eq!(
    (
      least.max_field_section_bytes(),
      least.max_field_section_lines(),
      least.max_streams(),
      least.max_held_heads(),
      least.max_events(),
      least.max_aborts()
    ),
    (1_024, 16, 1, 1, 1, 4)
  );
  let most = Limits::new()
    .with_max_field_section(usize::MAX, usize::MAX)
    .with_qpack(usize::MAX, u64::MAX, usize::MAX)
    .with_max_streams(u32::MAX)
    .with_max_pushes(usize::MAX);
  assert_eq!(
    (
      most.max_field_section_bytes(),
      most.max_field_section_lines(),
      most.qpack_table(),
      most.qpack_blocked(),
      most.qpack_encoder(),
      most.max_streams(),
      most.max_pushes()
    ),
    (1_048_576, 4_096, 65_536, 256, 65_536, u32::MAX, 64)
  );
  let within = Limits::new()
    .with_max_field_section(16_384, 100)
    .with_qpack(4_096, 16, 0)
    .with_max_streams(1_000)
    .with_max_pushes(10)
    .with_max_events(1_000)
    .with_max_aborts(64);
  assert_eq!(
    (
      within.max_field_section_bytes(),
      within.max_field_section_lines(),
      within.qpack_table(),
      within.qpack_blocked(),
      within.qpack_encoder(),
      within.max_streams(),
      within.max_pushes(),
      within.max_events(),
      within.max_aborts()
    ),
    (16_384, 100, 4_096, 16, 0, 1_000, 10, 1_000, 64)
  );
  // RFC 9114 §6.1: "at least 100 request streams SHOULD be permitted at a time".
  assert_eq!(Limits::new().max_streams(), 100);
  assert_eq!(Limits::new().max_held_heads(), 16);
  assert_eq!(Limits::new().max_pushes(), 0, "push is asked for");
  assert_ne!(within, Limits::new());
  assert_eq!(Limits::default(), Limits::new());
}

#[test]
fn streams_that_wait_for_the_table_leave_a_buffer() {
  let limits = Limits::new;
  let pairs = [
    (limits().with_qpack(4_096, 16, 0), 17),
    (limits().with_qpack(4_096, 4, 0).with_max_held_heads(4), 5),
    (limits().with_max_held_heads(4).with_qpack(4_096, 4, 0), 5),
    (limits().with_qpack(4_096, 3, 0).with_max_held_heads(4), 4),
    // Without a table nobody waits for it.
    (limits().with_qpack(0, 16, 0), 16),
  ];
  for (limits, heads) in pairs {
    assert_eq!(limits.max_held_heads(), heads, "{limits:?}");
  }
}
