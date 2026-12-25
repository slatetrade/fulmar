use super::*;

/// Every timeout in seconds, in the order of the struct.
fn all(timeouts: Timeouts) -> [Option<u64>; 14] {
  [
    timeouts.resolve(),
    timeouts.connect(),
    timeouts.proxy(),
    timeouts.tls(),
    timeouts.pool_wait(),
    timeouts.request_head(),
    timeouts.continue_wait(),
    timeouts.response_head(),
    timeouts.body(),
    timeouts.write(),
    timeouts.idle(),
    timeouts.linger(),
    timeouts.drain(),
    timeouts.total(),
  ]
  .map(|limit| limit.map(|limit| limit.as_secs()))
}

#[test]
fn the_defaults_are_the_tables() {
  let with_idle = |idle| {
    let table = [5, 10, 10, 10, 30, 30, 1, 60, 30, 30, idle, 5, 30, 0];
    table.map(|seconds| (seconds != 0).then_some(seconds))
  };
  assert_eq!(all(Timeouts::client()), with_idle(30));
  assert_eq!(all(Timeouts::server()), with_idle(75));
}

#[test]
fn each_setter_sets_its_own_wait() {
  let timeouts = Timeouts::client()
    .with_resolve(seconds(1))
    .with_connect(seconds(2))
    .with_proxy(seconds(3))
    .with_tls(seconds(4))
    .with_pool_wait(seconds(5))
    .with_request_head(seconds(6))
    .with_continue_wait(seconds(7))
    .with_response_head(seconds(8))
    .with_body(seconds(9))
    .with_write(seconds(10))
    .with_idle(None)
    .with_linger(seconds(12))
    .with_drain(seconds(13))
    .with_total(seconds(14));
  let expected: [Option<u64>; 14] = std::array::from_fn(|at| (at != 10).then_some(at as u64 + 1));
  assert_eq!(all(timeouts), expected);
}
