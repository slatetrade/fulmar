//! Unit tests for `Known` Alt-Svc memory, failure backoff, server refusal, and eviction.

use crate::known::Known;
use fulmar_proto::{Fields, Origin, Version};
use std::time::{Duration, Instant};

fn origin(uri: &str) -> Origin {
  Origin::parse(uri).unwrap()
}

fn fields(pairs: &[(&str, &str)]) -> Fields {
  let mut f = Fields::new();
  for &(name, value) in pairs {
    f.append(name, value).unwrap();
  }
  f
}

fn secs(s: u64) -> Duration {
  Duration::from_secs(s)
}

#[test]
fn a_year_is_a_week() {
  let known = Known::new(Vec::new());
  let to = origin("https://one.example");
  let t0 = Instant::now();

  // ma=31536000 (1 year) is capped at 7 days.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=31536000"#)]),
    t0,
  );
  let week = 7 * 86_400;
  assert_eq!(
    known.place(&to, t0 + secs(week - 1)).map(|t| t.port),
    Some(8443)
  );
  assert!(known.place(&to, t0 + secs(week)).is_none());

  // ma=0 clears what was known.
  known.learn(&to, &fields(&[("alt-svc", r#"h3=":8443"; ma=0"#)]), t0);
  assert!(known.place(&to, t0).is_none());

  // No ma defaults to 86,400 s.
  known.learn(&to, &fields(&[("alt-svc", r#"h3=":8443""#)]), t0);
  assert_eq!(
    known.place(&to, t0 + secs(86_399)).map(|t| t.port),
    Some(8443)
  );
  assert!(known.place(&to, t0 + secs(86_400)).is_none());

  // Age below ma reduces lifetime.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=1000"#), ("age", "400")]),
    t0,
  );
  assert_eq!(known.place(&to, t0 + secs(599)).map(|t| t.port), Some(8443));
  assert!(known.place(&to, t0 + secs(600)).is_none());

  // Age equal to or above ma clears what was known.
  known.learn(&to, &fields(&[("alt-svc", r#"h3=":8443"; ma=1000"#)]), t0);
  assert!(known.place(&to, t0).is_some());
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=1000"#), ("age", "1000")]),
    t0,
  );
  assert!(known.place(&to, t0).is_none());
  known.learn(&to, &fields(&[("alt-svc", r#"h3=":8443"; ma=1000"#)]), t0);
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=1000"#), ("age", "1500")]),
    t0,
  );
  assert!(known.place(&to, t0).is_none());

  // An Age that is not a number counts as 0.
  for bad_age in ["nope", "-10", "12s", ""] {
    known.learn(
      &to,
      &fields(&[("alt-svc", r#"h3=":8443"; ma=500"#), ("age", bad_age)]),
      t0,
    );
    assert_eq!(
      known.place(&to, t0 + secs(499)).map(|t| t.port),
      Some(8443),
      "bad age {bad_age:?}"
    );
    assert!(
      known.place(&to, t0 + secs(500)).is_none(),
      "bad age {bad_age:?}"
    );
  }
}

#[test]
fn a_list_and_what_stays_of_it() {
  let known = Known::new(Vec::new());
  let to = origin("https://one.example");
  let t0 = Instant::now();

  known.learn(&to, &fields(&[("alt-svc", r#"h3=":443"; ma=1000"#)]), t0);
  assert_eq!(known.place(&to, t0).map(|t| t.port), Some(443));

  // Error first: what was known stays untouched.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"???, h3=":8443"; ma=1000"#)]),
    t0 + secs(10),
  );
  assert_eq!(known.place(&to, t0 + secs(10)).map(|t| t.port), Some(443));
  assert_eq!(known.expires_at(&to), Some(t0 + secs(1000)));

  // Error behind an h3: what came before counts.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=1000, ???"#)]),
    t0,
  );
  assert_eq!(known.place(&to, t0).map(|t| t.port), Some(8443));

  // clear in front takes away what was known.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"clear, h3=":9443"; ma=1000"#)]),
    t0,
  );
  assert!(known.place(&to, t0).is_none());

  // clear behind takes away what was known, including entries in the same response.
  known.learn(&to, &fields(&[("alt-svc", r#"h3=":443"; ma=1000"#)]), t0);
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":9443"; ma=1000, clear"#)]),
    t0,
  );
  assert!(known.place(&to, t0).is_none());

  // h3-29, h2, and another host do not fit and take away what was known.
  for line in [
    r#"h3-29=":8443"; ma=1000"#,
    r#"h2=":8443"; ma=1000"#,
    r#"h3="other.example:8443"; ma=1000"#,
  ] {
    known.learn(&to, &fields(&[("alt-svc", r#"h3=":443"; ma=1000"#)]), t0);
    assert!(known.place(&to, t0).is_some());
    known.learn(&to, &fields(&[("alt-svc", line)]), t0);
    assert!(known.place(&to, t0).is_none(), "line {line:?} must clear");
  }

  // Same host in other case fits.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3="ONE.EXAMPLE:8443"; ma=1000"#)]),
    t0,
  );
  assert_eq!(known.place(&to, t0).map(|t| t.port), Some(8443));

  // Two that fit: the first is taken.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":7443"; ma=1000, h3=":9443"; ma=1000"#)]),
    t0,
  );
  assert_eq!(known.place(&to, t0).map(|t| t.port), Some(7443));

  // Empty line leaves what was known and does not move its expiry.
  known.learn(&to, &fields(&[("alt-svc", "")]), t0 + secs(50));
  assert_eq!(known.place(&to, t0 + secs(50)).map(|t| t.port), Some(7443));
  assert_eq!(known.expires_at(&to), Some(t0 + secs(1000)));

  // Empty line behind a line that was too long to keep (> 256 bytes) must NOT match an empty
  // kept-line sentinel or extend expiry.
  let long = format!(r#"h3=":6443"; ma=100; pad="{}""#, "a".repeat(300));
  assert!(long.len() > 256);
  known.learn(&to, &fields(&[("alt-svc", &long)]), t0);
  assert_eq!(known.place(&to, t0).map(|t| t.port), Some(6443));
  assert_eq!(known.kept_line(&to), None);
  assert_eq!(known.expires_at(&to), Some(t0 + secs(100)));

  known.learn(&to, &fields(&[("alt-svc", "")]), t0 + secs(60));
  assert_eq!(known.expires_at(&to), Some(t0 + secs(100)));
  assert!(known.place(&to, t0 + secs(100)).is_none());
}

#[test]
fn the_same_line_again() {
  let known = Known::new(Vec::new());
  let to = origin("https://one.example");
  let t0 = Instant::now();

  let line = r#"h3=":8443"; ma=100; persist=1"#;
  known.learn(&to, &fields(&[("alt-svc", line)]), t0);
  assert_eq!(known.kept_line(&to).as_deref(), Some(line.as_bytes()));
  assert_eq!(known.expires_at(&to), Some(t0 + secs(100)));

  // Same single line again moves `until` only.
  known.learn(&to, &fields(&[("alt-svc", line)]), t0 + secs(40));
  assert_eq!(known.place(&to, t0 + secs(40)).map(|t| t.port), Some(8443));
  assert_eq!(known.expires_at(&to), Some(t0 + secs(140)));

  // Same single line again with Age >= ma expires immediately.
  known.learn(
    &to,
    &fields(&[("alt-svc", line), ("age", "100")]),
    t0 + secs(50),
  );
  assert_eq!(known.expires_at(&to), Some(t0 + secs(50)));
  assert!(known.place(&to, t0 + secs(50)).is_none());

  // Same line alongside a second Alt-Svc header is read (not short-circuited by fast path).
  known.learn(&to, &fields(&[("alt-svc", line)]), t0);
  known.learn(
    &to,
    &fields(&[("alt-svc", line), ("alt-svc", "clear")]),
    t0 + secs(10),
  );
  assert!(known.place(&to, t0 + secs(10)).is_none());

  // Two-line Alt-Svc with a match on the second line is read and does not keep `line`.
  known.learn(
    &to,
    &fields(&[
      ("alt-svc", r#"h2=":443""#),
      ("alt-svc", r#"h3=":9443"; ma=200"#),
    ]),
    t0,
  );
  assert_eq!(known.place(&to, t0).map(|t| t.port), Some(9443));
  assert_eq!(known.kept_line(&to), None);
}

#[test]
fn broken_for_longer_each_time() {
  let known = Known::new(Vec::new());
  let to = origin("https://one.example");
  let t0 = Instant::now();
  let net = known.network();

  known.learn(&to, &fields(&[("alt-svc", r#"h3=":8443"; ma=604800"#)]), t0);

  let schedule = [
    300u64, 600, 1_200, 2_400, 4_800, 9_600, 19_200, 38_400, 76_800, 153_600, 172_800, 172_800,
  ];
  let mut now = t0;
  for (idx, &backoff) in schedule.iter().enumerate() {
    // Re-learn with fresh 7-day lifetime so Alt-Svc itself does not expire during the schedule.
    known.learn(
      &to,
      &fields(&[("alt-svc", r#"h3=":8443"; ma=604800"#)]),
      now,
    );
    known.failed(&to, now, net, 8443);
    assert!(known.place(&to, now).is_none(), "step {idx}");
    assert_eq!(known.highest(&to, now), Version::H2, "step {idx}");

    // Ten failures while already broken count once and do not extend backoff.
    for extra in 1..=10u64 {
      known.failed(&to, now + secs(extra), net, 8443);
    }

    // Naming a new port while broken changes nothing until the backoff expires.
    let next_port = 8444 + idx as u16;
    let alt = format!(r#"h3=":{next_port}"; ma=604800"#);
    known.learn(&to, &fields(&[("alt-svc", &alt)]), now + secs(10));
    assert!(
      known.place(&to, now + secs(backoff - 1)).is_none(),
      "step {idx}"
    );
    assert_eq!(
      known.highest(&to, now + secs(backoff - 1)),
      Version::H2,
      "step {idx}"
    );

    now += secs(backoff);
    assert_eq!(
      known.place(&to, now).map(|t| t.port),
      Some(next_port),
      "step {idx}"
    );
    assert_eq!(known.highest(&to, now), Version::H3, "step {idx}");
  }

  // A real answer resets backoff to 300 s.
  let current_port = known.place(&to, now).unwrap().port;
  known.worked(&to, net);
  known.failed(&to, now, net, current_port);
  assert!(known.place(&to, now + secs(299)).is_none());
  assert!(known.place(&to, now + secs(300)).is_some());

  // network_changed clears failure backoff immediately and keeps persist=1 places.
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=604800; persist=1"#)]),
    now,
  );
  known.failed(&to, now, net, 8443);
  assert!(known.place(&to, now).is_none());
  known.network_changed();
  assert_eq!(known.place(&to, now).map(|t| t.port), Some(8443));
  assert_eq!(known.highest(&to, now), Version::H3);

  // A failure from the old network generation teaches nothing behind network_changed.
  known.failed(&to, now, net, 8443);
  assert_eq!(known.place(&to, now).map(|t| t.port), Some(8443));

  // A failure or refusal from an old port does not block a newly advertised port.
  let fresh = origin("https://port-move.example");
  let net2 = known.network();
  known.learn(
    &fresh,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=604800"#)]),
    now,
  );
  known.learn(
    &fresh,
    &fields(&[("alt-svc", r#"h3=":9443"; ma=604800"#)]),
    now + secs(1),
  );
  known.failed(&fresh, now + secs(2), net2, 8443);
  assert_eq!(
    known.place(&fresh, now + secs(2)).map(|t| t.port),
    Some(9443),
    "failure of stale port 8443 must not block port 9443"
  );
  known.refused(&fresh, now + secs(2), 8443, true);
  assert_eq!(
    known.place(&fresh, now + secs(2)).map(|t| t.port),
    Some(9443),
    "refusal of stale port 8443 must not clear or block port 9443"
  );
  // Failure of the current port 9443 DOES block it.
  known.failed(&fresh, now + secs(3), net2, 9443);
  assert!(known.place(&fresh, now + secs(3)).is_none());

  // Beyond 64 consecutive failures, the backoff stays capped at 2 days and never overflows to 0.
  let long = origin("https://many-failures.example");
  let net3 = known.network();
  let mut t = now;
  for step in 0..70u32 {
    known.learn(
      &long,
      &fields(&[("alt-svc", r#"h3=":8443"; ma=604800"#)]),
      t,
    );
    known.failed(&long, t, net3, 8443);
    let expected = (300u64 << step.min(10)).min(2 * 86_400);
    assert!(
      known.place(&long, t + secs(expected - 1)).is_none(),
      "step {step} must stay blocked for {expected}s"
    );
    t += secs(expected);
    assert_eq!(known.place(&long, t).map(|p| p.port), Some(8443));
  }
}

#[test]
fn the_servers_own_word() {
  let known = Known::new(Vec::new());
  let to = origin("https://one.example");
  let t0 = Instant::now();
  let two_days = 2 * 86_400;

  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=604800; persist=1"#)]),
    t0,
  );
  assert_eq!(known.place(&to, t0).map(|t| t.port), Some(8443));

  // Server refuses HTTP/3 (OtherVersion): 2 days at once, keeps place.
  known.refused(&to, t0, 8443, false);
  assert!(known.place(&to, t0).is_none());
  assert_eq!(known.highest(&to, t0), Version::H2);

  // An answer behind it, network_changed, another port, and a new line change nothing.
  known.worked(&to, known.network());
  known.network_changed();
  known.learn(
    &to,
    &fields(&[("alt-svc", r#"h3=":9443"; ma=604800; persist=1"#)]),
    t0 + secs(10),
  );
  assert!(known.place(&to, t0 + secs(two_days - 1)).is_none());
  assert_eq!(known.highest(&to, t0 + secs(two_days - 1)), Version::H2);

  // Behind the 2 days the place is there again.
  assert_eq!(
    known.place(&to, t0 + secs(two_days)).map(|t| t.port),
    Some(9443)
  );
  assert_eq!(known.highest(&to, t0 + secs(two_days)), Version::H3);

  // A 421 on a learned alternative removes the learned place (RFC 7838 §6) AND refuses for 2 days,
  // so it does NOT come back after 2 days unless re-advertised.
  known.refused(&to, t0 + secs(two_days), 9443, true);
  assert!(known.place(&to, t0 + secs(two_days)).is_none());
  assert_eq!(known.highest(&to, t0 + secs(two_days)), Version::H2);
  assert!(
    known.place(&to, t0 + secs(2 * two_days)).is_none(),
    "421 must remove the learned place so it stays gone after two days"
  );
  assert_eq!(known.highest(&to, t0 + secs(2 * two_days)), Version::H3);

  // A 421 on a pinned origin keeps its pinned place behind the 2-day refusal.
  let pinned = origin("https://pinned-421.example");
  let known_pinned = Known::new(vec![pinned.clone()]);
  known_pinned.refused(&pinned, t0, 443, true);
  assert!(
    known_pinned
      .place(&pinned, t0 + secs(two_days - 1))
      .is_none()
  );
  assert_eq!(
    known_pinned
      .place(&pinned, t0 + secs(two_days))
      .map(|t| t.port),
    Some(443)
  );

  // An entry that has gone (evicted) is made again by `refused`.
  let gone = origin("https://gone.example");
  assert!(!known.has_entry(&gone));
  known.refused(&gone, t0, 8443, false);
  assert!(known.has_entry(&gone));
  assert_eq!(known.highest(&gone, t0), Version::H2);
  known.learn(
    &gone,
    &fields(&[("alt-svc", r#"h3=":8443"; ma=604800"#)]),
    t0 + secs(1),
  );
  assert!(known.place(&gone, t0 + secs(two_days - 1)).is_none());
  assert_eq!(
    known.place(&gone, t0 + secs(two_days)).map(|t| t.port),
    Some(8443)
  );
}

#[test]
fn the_memory_is_bounded() {
  let pinned: Vec<Origin> = (0..10)
    .map(|i| origin(&format!("https://pinned-{i}.example")))
    .collect();
  let known = Known::new(pinned.clone());
  let t0 = Instant::now();
  let alt = fields(&[("alt-svc", r#"h3=":8443"; ma=604800"#)]);

  // Insert 1,000 learned origins; touch origin 0 right before eviction starts so it stays while
  // origin 1 (asked for longest ago) is evicted first.
  let learned: Vec<Origin> = (0..1_000)
    .map(|i| origin(&format!("https://learned-{i}.example")))
    .collect();
  for o in &learned[..256] {
    known.learn(o, &alt, t0);
  }
  assert_eq!(known.len(), 266);
  // Touch learned[0] so learned[1] becomes the least recently used.
  assert!(known.place(&learned[0], t0).is_some());
  known.learn(&learned[256], &alt, t0);
  assert_eq!(known.len(), 266);
  assert!(
    known.has_entry(&learned[0]),
    "recently asked origin must stay"
  );
  assert!(
    !known.has_entry(&learned[1]),
    "oldest unasked origin must be evicted first"
  );

  // Insert the rest through 1,000.
  for o in &learned[257..] {
    known.learn(o, &alt, t0);
  }
  assert_eq!(known.len(), 266);

  // All 10 `with_http3_at` origins stay beside the 256 learned origins and ignore `learn`.
  for o in &pinned {
    assert!(known.has_entry(o), "pinned {o} must stay");
    let target = known.place(o, t0).unwrap();
    assert_eq!(target.port, 443);
    assert!(!target.is_alternative);
  }

  // The last 256 learned origins remain; the earlier 744 were evicted.
  for o in &learned[..744] {
    assert!(!known.has_entry(o), "evicted {o} must be gone");
  }
  for o in &learned[744..] {
    assert!(known.has_entry(o), "recent {o} must remain");
  }
}

#[test]
fn still_same_place_rejects_clear_and_new_port() {
  let known = Known::new(Vec::new());
  let to = origin("https://one.example");
  let t0 = Instant::now();

  known.learn(&to, &fields(&[("alt-svc", r#"h3=":8443"; ma=3600"#)]), t0);
  let target = known.place(&to, t0).unwrap();
  assert!(known.still_same_place(&to, t0, target));

  // Changing to a different port invalidates the old target.
  known.learn(&to, &fields(&[("alt-svc", r#"h3=":9443"; ma=3600"#)]), t0);
  assert!(!known.still_same_place(&to, t0, target));
  let target2 = known.place(&to, t0).unwrap();
  assert!(known.still_same_place(&to, t0, target2));

  // `clear` invalidates the active target.
  known.learn(&to, &fields(&[("alt-svc", "clear")]), t0);
  assert!(!known.still_same_place(&to, t0, target2));
}
