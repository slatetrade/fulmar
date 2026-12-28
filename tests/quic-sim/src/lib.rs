//! A deterministic, socket-free datagram network for testing QUIC endpoints.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::{
  cmp::Reverse,
  collections::{BinaryHeap, HashMap},
  net::{IpAddr, SocketAddr},
  ops::Range,
  time::{Duration, Instant},
};

/// A network for datagrams, without sockets, with a clock of its own. The same seed and the same
/// calls give the same run.
pub struct SimNet {
  rng: SplitMix64,
  start: Instant,
  now: Instant,
  plan: Plan,
  plans: HashMap<(SocketAddr, SocketAddr), Plan>,
  /// Maps a host's internal address to its current external address.
  internal_to_external: HashMap<SocketAddr, SocketAddr>,
  /// Maps a live external address back to the host's internal address.
  external_to_internal: HashMap<SocketAddr, SocketAddr>,
  /// Addresses that were replaced by a newer mapping and now drop inbound datagrams.
  forgotten: HashMap<SocketAddr, ()>,
  queue: BinaryHeap<Reverse<Packet>>,
  seq: u64,
  sent: u64,
  lost: u64,
  delivered: u64,
  fingerprint: u64,
}

impl SimNet {
  /// Creates a new simulated network with `seed` and initial clock `start`.
  pub fn new(seed: u64, start: Instant) -> Self {
    Self {
      rng: SplitMix64(seed),
      start,
      now: start,
      plan: Plan::new(),
      plans: HashMap::new(),
      internal_to_external: HashMap::new(),
      external_to_internal: HashMap::new(),
      forgotten: HashMap::new(),
      queue: BinaryHeap::new(),
      seq: 0,
      sent: 0,
      lost: 0,
      delivered: 0,
      fingerprint: 0xcbf2_9ce4_8422_2325,
    }
  }

  /// Current simulated time.
  pub fn now(&self) -> Instant {
    self.now
  }

  /// Sets the default impairment plan for all directions.
  pub fn set_plan(&mut self, plan: Plan) {
    self.plan = plan;
  }

  /// Sets an impairment plan for datagrams travelling from `from` to `to`.
  pub fn set_plan_between(&mut self, from: SocketAddr, to: SocketAddr, plan: Plan) {
    self.plans.insert((from, to), plan);
  }

  /// Sends one datagram, or several of `segment` octets with a last one that may be shorter, as
  /// one send with GSO.
  pub fn send(
    &mut self,
    from: SocketAddr,
    to: SocketAddr,
    ecn: u8,
    segment: Option<usize>,
    data: &[u8],
  ) {
    if data.is_empty() {
      return;
    }
    let stride = match segment {
      Some(s) if s > 0 && s < data.len() => s,
      _ => data.len(),
    };
    for chunk in data.chunks(stride) {
      self.send_one(from, to, ecn, chunk);
    }
  }

  /// `old` is seen as `new` from now on, as behind a NAT that has forgotten it. What is sent to
  /// `new` reaches it; what is sent to `old` is lost.
  pub fn move_address(&mut self, old: SocketAddr, new: SocketAddr) {
    // Find the original host address if `old` is itself an already-mapped external address.
    let internal = self.external_to_internal.remove(&old).unwrap_or(old);
    if let Some(prev_ext) = self.internal_to_external.insert(internal, new) {
      self.external_to_internal.remove(&prev_ext);
      self.forgotten.insert(prev_ext, ());
    }
    self.forgotten.insert(old, ());
    self.forgotten.remove(&new);
    self.external_to_internal.insert(new, internal);
  }

  /// When the next datagram arrives. `None` if nothing is in flight.
  pub fn next(&self) -> Option<Instant> {
    self.queue.peek().map(|Reverse(p)| p.arrive_at)
  }

  /// Advances the clock to `at` (never backwards) and returns everything that arrived by then, in
  /// arrival order.
  pub fn advance(&mut self, at: Instant) -> Vec<Arrival> {
    if at > self.now {
      self.now = at;
    }
    let mut ready = Vec::new();
    while let Some(Reverse(top)) = self.queue.peek() {
      if top.arrive_at > self.now {
        break;
      }
      if let Some(Reverse(pkt)) = self.queue.pop() {
        self.delivered = self.delivered.saturating_add(1);
        self.mix_packet(&pkt);
        ready.push(pkt);
      }
    }

    let mut out = Vec::with_capacity(ready.len());
    let mut i = 0;
    while i < ready.len() {
      let first = &ready[i];
      let gro = first.gro.max(1);
      if gro <= 1 {
        out.push(Arrival {
          to: first.to,
          from: first.from,
          ecn: first.ecn,
          stride: None,
          data: first.data.clone(),
        });
        i += 1;
        continue;
      }

      let seg_len = first.data.len();
      let mut joined = first.data.clone();
      let mut count = 1usize;
      while count < gro && i + count < ready.len() {
        let next = &ready[i + count];
        if next.arrive_at != first.arrive_at
          || next.from != first.from
          || next.to != first.to
          || next.ecn != first.ecn
          || next.gro != first.gro
        {
          break;
        }
        if next.data.len() == seg_len {
          joined.extend_from_slice(&next.data);
          count += 1;
        } else if next.data.len() < seg_len && !next.data.is_empty() {
          joined.extend_from_slice(&next.data);
          count += 1;
          break;
        } else {
          break;
        }
      }

      let stride = if count > 1 { Some(seg_len) } else { None };
      out.push(Arrival {
        to: first.to,
        from: first.from,
        ecn: first.ecn,
        stride,
        data: joined,
      });
      i += count;
    }

    out
  }

  /// Totals and content/timing fingerprint for everything seen so far.
  pub fn report(&self) -> Report {
    Report {
      sent: self.sent,
      lost: self.lost,
      delivered: self.delivered,
      fingerprint: self.fingerprint,
    }
  }

  fn send_one(&mut self, from: SocketAddr, to: SocketAddr, ecn: u8, data: &[u8]) {
    self.sent = self.sent.saturating_add(1);

    let seen_from = self
      .internal_to_external
      .get(&from)
      .copied()
      .unwrap_or(from);

    if self.forgotten.contains_key(&to) {
      self.lost = self.lost.saturating_add(1);
      return;
    }
    let delivered_to = self.external_to_internal.get(&to).copied().unwrap_or(to);

    let plan = self
      .plans
      .get(&(seen_from, to))
      .or_else(|| self.plans.get(&(from, to)))
      .or_else(|| self.plans.get(&(from, delivered_to)))
      .unwrap_or(&self.plan)
      .clone();

    if plan.down || data.len() > plan.mtu || self.rng.chance(plan.loss) {
      self.lost = self.lost.saturating_add(1);
      return;
    }

    let mut pkt_ecn = ecn & 0b11;
    if (pkt_ecn == 0b01 || pkt_ecn == 0b10) && self.rng.chance(plan.ecn_marks) {
      pkt_ecn = 0b11;
    }

    let mut payload = data.to_vec();
    if !payload.is_empty() && self.rng.chance(plan.flipped_bits) {
      let byte_idx = (self.rng.next_u64() as usize) % payload.len();
      let bit_idx = (self.rng.next_u64() & 7) as u8;
      payload[byte_idx] ^= 1u8 << bit_idx;
    }

    let delay = self.sample_delay(&plan.delay);
    let seq = self.next_seq();
    self.queue.push(Reverse(Packet {
      arrive_at: self.now + delay,
      seq,
      from: seen_from,
      to: delivered_to,
      ecn: pkt_ecn,
      gro: plan.gro,
      data: payload.clone(),
    }));

    if self.rng.chance(plan.copies) {
      let dup_delay = self.sample_delay(&plan.delay);
      let dup_seq = self.next_seq();
      self.queue.push(Reverse(Packet {
        arrive_at: self.now + dup_delay,
        seq: dup_seq,
        from: seen_from,
        to: delivered_to,
        ecn: pkt_ecn,
        gro: plan.gro,
        data: payload,
      }));
    }
  }

  fn sample_delay(&mut self, range: &Range<Duration>) -> Duration {
    if range.start >= range.end {
      return range.start;
    }
    let span = range.end.saturating_sub(range.start);
    let nanos = span.as_nanos();
    if nanos == 0 {
      return range.start;
    }
    let offset = (u128::from(self.rng.next_u64()) % nanos) as u64;
    range.start + Duration::from_nanos(offset)
  }

  fn next_seq(&mut self) -> u64 {
    let seq = self.seq;
    self.seq = self.seq.wrapping_add(1);
    seq
  }

  fn mix_packet(&mut self, pkt: &Packet) {
    let elapsed = pkt
      .arrive_at
      .saturating_duration_since(self.start)
      .as_nanos();
    self.mix_bytes(&elapsed.to_le_bytes());
    self.mix_addr(pkt.from);
    self.mix_addr(pkt.to);
    self.mix_bytes(&[pkt.ecn]);
    self.mix_bytes(&(pkt.data.len() as u64).to_le_bytes());
    self.mix_bytes(&pkt.data);
  }

  fn mix_addr(&mut self, addr: SocketAddr) {
    match addr.ip() {
      IpAddr::V4(v4) => {
        self.mix_bytes(&[4]);
        self.mix_bytes(&v4.octets());
      }
      IpAddr::V6(v6) => {
        self.mix_bytes(&[6]);
        self.mix_bytes(&v6.octets());
      }
    }
    self.mix_bytes(&addr.port().to_le_bytes());
  }

  fn mix_bytes(&mut self, bytes: &[u8]) {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    for &b in bytes {
      self.fingerprint ^= u64::from(b);
      self.fingerprint = self.fingerprint.wrapping_mul(PRIME);
    }
  }
}

/// One received datagram, or a GRO batch of datagrams of equal length (with an optional shorter
/// trailing datagram).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrival {
  to: SocketAddr,
  from: SocketAddr,
  ecn: u8,
  stride: Option<usize>,
  data: Vec<u8>,
}

impl Arrival {
  /// Destination socket address.
  pub fn to(&self) -> SocketAddr {
    self.to
  }

  /// Source socket address as seen by the recipient.
  pub fn from(&self) -> SocketAddr {
    self.from
  }

  /// Two-bit ECN codepoint.
  pub fn ecn(&self) -> u8 {
    self.ecn
  }

  /// Segment length when multiple datagrams were coalesced via GRO.
  pub fn stride(&self) -> Option<usize> {
    self.stride
  }

  /// Datagram payload bytes.
  pub fn data(&self) -> &[u8] {
    &self.data
  }
}

/// Network impairment and batching parameters.
///
/// Without overrides: 10 ms one-way delay, in order, nothing lost, MTU of 1,472 octets, and each
/// datagram delivered individually.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
  delay: Range<Duration>,
  loss: u16,
  copies: u16,
  flipped_bits: u16,
  ecn_marks: u16,
  mtu: usize,
  gro: usize,
  down: bool,
}

impl Default for Plan {
  fn default() -> Self {
    Self::new()
  }
}

impl Plan {
  /// Default lossless 10 ms plan with an MTU of 1,472 and no GRO coalescing.
  pub fn new() -> Self {
    let ten_ms = Duration::from_millis(10);
    Self {
      delay: ten_ms..ten_ms,
      loss: 0,
      copies: 0,
      flipped_bits: 0,
      ecn_marks: 0,
      mtu: 1_472,
      gro: 1,
      down: false,
    }
  }

  /// Sets the uniform one-way delay range.
  #[must_use]
  pub fn with_delay(mut self, delay: Range<Duration>) -> Self {
    self.delay = delay;
    self
  }

  /// Sets the drop probability in parts per thousand (`0..=1000`).
  #[must_use]
  pub fn with_loss(mut self, per_mille: u16) -> Self {
    self.loss = per_mille;
    self
  }

  /// Sets the duplication probability in parts per thousand (`0..=1000`).
  #[must_use]
  pub fn with_copies(mut self, per_mille: u16) -> Self {
    self.copies = per_mille;
    self
  }

  /// Sets the single-bit corruption probability in parts per thousand (`0..=1000`).
  #[must_use]
  pub fn with_flipped_bits(mut self, per_mille: u16) -> Self {
    self.flipped_bits = per_mille;
    self
  }

  /// Sets the probability in parts per thousand (`0..=1000`) that an ECT codepoint is marked CE.
  #[must_use]
  pub fn with_ecn_marks(mut self, per_mille: u16) -> Self {
    self.ecn_marks = per_mille;
    self
  }

  /// Sets the path MTU in octets. Datagrams strictly longer than `mtu` are lost.
  #[must_use]
  pub fn with_mtu(mut self, mtu: usize) -> Self {
    self.mtu = mtu;
    self
  }

  /// Sets the maximum number of datagrams coalesced into one [`Arrival`].
  #[must_use]
  pub fn with_gro(mut self, max_batch: usize) -> Self {
    self.gro = max_batch;
    self
  }

  /// Drops every datagram when `down` is `true`.
  #[must_use]
  pub fn with_down(mut self, down: bool) -> Self {
    self.down = down;
    self
  }
}

/// Summary statistics and deterministic run fingerprint from [`SimNet::report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
  sent: u64,
  lost: u64,
  delivered: u64,
  fingerprint: u64,
}

impl Report {
  /// Number of individual datagrams passed to [`SimNet::send`].
  pub const fn sent(&self) -> u64 {
    self.sent
  }

  /// Number of datagrams dropped due to loss, MTU, forgotten address, or link down.
  pub const fn lost(&self) -> u64 {
    self.lost
  }

  /// Number of datagrams delivered by [`SimNet::advance`] (including duplicates).
  pub const fn delivered(&self) -> u64 {
    self.delivered
  }

  /// Hash over every delivered datagram's bytes, endpoints, ECN bits, and arrival timestamp.
  pub const fn fingerprint(&self) -> u64 {
    self.fingerprint
  }
}

#[derive(Eq, PartialEq)]
struct Packet {
  arrive_at: Instant,
  seq: u64,
  from: SocketAddr,
  to: SocketAddr,
  ecn: u8,
  gro: usize,
  data: Vec<u8>,
}

impl Ord for Packet {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    (self.arrive_at, self.seq).cmp(&(other.arrive_at, other.seq))
  }
}

impl PartialOrd for Packet {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

struct SplitMix64(u64);

impl SplitMix64 {
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn chance(&mut self, per_mille: u16) -> bool {
    per_mille > 0 && (self.next_u64() % 1_000) < u64::from(per_mille)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
  }

  #[test]
  fn default_plan_arrives_in_order_after_10ms() {
    let start = Instant::now();
    let mut net = SimNet::new(1, start);
    let a = addr("192.0.2.1:1000");
    let b = addr("192.0.2.2:2000");
    for n in 0u8..10 {
      net.send(a, b, 0b10, None, &[n; 12]);
    }
    assert_eq!(net.next(), Some(start + Duration::from_millis(10)));
    assert!(net.advance(start + Duration::from_millis(9)).is_empty());
    let got = net.advance(start + Duration::from_millis(10));
    assert_eq!(got.len(), 10);
    for (idx, arrival) in got.iter().enumerate() {
      assert_eq!(arrival.from(), a);
      assert_eq!(arrival.to(), b);
      assert_eq!(arrival.ecn(), 0b10);
      assert_eq!(arrival.stride(), None);
      assert_eq!(arrival.data(), &[idx as u8; 12]);
    }
    let report = net.report();
    assert_eq!(
      (report.sent(), report.lost(), report.delivered()),
      (10, 0, 10)
    );
  }

  #[test]
  fn same_seed_same_fingerprint_and_other_seed_differs() {
    let start = Instant::now();
    let run = |seed| {
      let mut net = SimNet::new(seed, start);
      net.set_plan(
        Plan::new()
          .with_delay(Duration::from_millis(5)..Duration::from_millis(80))
          .with_loss(150)
          .with_copies(50)
          .with_flipped_bits(20)
          .with_ecn_marks(200),
      );
      let a = addr("192.0.2.1:1000");
      let b = addr("192.0.2.2:2000");
      for n in 0u16..200 {
        net.send(a, b, 0b10, None, &n.to_be_bytes());
      }
      while let Some(at) = net.next() {
        let _ = net.advance(at);
      }
      net.report().fingerprint()
    };
    assert_eq!(run(42), run(42));
    assert_ne!(run(42), run(43));
  }

  #[test]
  fn loss_200_per_mille_within_expected_band() {
    let start = Instant::now();
    let mut net = SimNet::new(7, start);
    net.set_plan(Plan::new().with_loss(200));
    let a = addr("192.0.2.1:1000");
    let b = addr("192.0.2.2:2000");
    for _ in 0..10_000 {
      net.send(a, b, 0, None, b"hello");
    }
    let _ = net.advance(start + Duration::from_secs(1));
    let report = net.report();
    assert_eq!(report.sent(), 10_000);
    assert!(
      (1_850..=2_150).contains(&report.lost()),
      "lost = {}",
      report.lost()
    );
    assert_eq!(report.lost() + report.delivered(), 10_000);
  }

  #[test]
  fn gro_joins_same_length_and_sender_and_shorter_ends_run() {
    let start = Instant::now();
    let mut net = SimNet::new(9, start);
    net.set_plan(Plan::new().with_gro(8));
    let a = addr("192.0.2.1:1000");
    let c = addr("192.0.2.3:3000");
    let b = addr("192.0.2.2:2000");

    // 3 datagrams of 100 bytes from `a`, then a 40-byte shorter one that ends the run,
    // then another 100-byte one from `a`, then one from `c`.
    net.send(a, b, 0, None, &[1; 100]);
    net.send(a, b, 0, None, &[2; 100]);
    net.send(a, b, 0, None, &[3; 100]);
    net.send(a, b, 0, None, &[4; 40]);
    net.send(a, b, 0, None, &[5; 100]);
    net.send(c, b, 0, None, &[6; 100]);

    let got = net.advance(start + Duration::from_millis(10));
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].from(), a);
    assert_eq!(got[0].stride(), Some(100));
    assert_eq!(got[0].data().len(), 340);
    assert_eq!(got[1].from(), a);
    assert_eq!(got[1].stride(), None);
    assert_eq!(got[1].data(), &[5; 100]);
    assert_eq!(got[2].from(), c);
    assert_eq!(got[2].stride(), None);
    assert_eq!(got[2].data(), &[6; 100]);

    // 10 identical datagrams from `a` split into a batch of 8 and a batch of 2.
    for n in 0u8..10 {
      net.send(a, b, 0, None, &[n; 64]);
    }
    let got2 = net.advance(start + Duration::from_millis(20));
    assert_eq!(got2.len(), 2);
    assert_eq!(got2[0].stride(), Some(64));
    assert_eq!(got2[0].data().len(), 8 * 64);
    assert_eq!(got2[1].stride(), Some(64));
    assert_eq!(got2[1].data().len(), 2 * 64);
  }

  #[test]
  fn mtu_drops_1473_and_delivers_1472() {
    let start = Instant::now();
    let mut net = SimNet::new(11, start);
    let a = addr("192.0.2.1:1000");
    let b = addr("192.0.2.2:2000");
    net.send(a, b, 0, None, &[0xaa; 1_473]);
    net.send(a, b, 0, None, &[0xbb; 1_472]);
    let got = net.advance(start + Duration::from_millis(10));
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].data().len(), 1_472);
    assert_eq!(net.report().lost(), 1);
    assert_eq!(net.report().delivered(), 1);
  }

  #[test]
  fn move_address_rebinds_and_drops_old() {
    let start = Instant::now();
    let mut net = SimNet::new(13, start);
    let old = addr("192.0.2.1:1000");
    let new = addr("192.0.2.1:2000");
    let server = addr("192.0.2.2:443");

    net.move_address(old, new);

    // Outbound from `old` appears as coming from `new`.
    net.send(old, server, 0, None, b"hi");
    // Inbound to `old` is lost; inbound to `new` reaches `old`.
    net.send(server, old, 0, None, b"lost");
    net.send(server, new, 0, None, b"reached");

    let got = net.advance(start + Duration::from_millis(10));
    assert_eq!(got.len(), 2);
    assert_eq!(
      (got[0].from(), got[0].to(), got[0].data()),
      (new, server, &b"hi"[..])
    );
    assert_eq!(
      (got[1].from(), got[1].to(), got[1].data()),
      (server, old, &b"reached"[..])
    );
    assert_eq!(net.report().lost(), 1);
    assert_eq!(net.report().delivered(), 2);
  }

  #[test]
  fn plan_between_and_gso_split() {
    let start = Instant::now();
    let mut net = SimNet::new(17, start);
    let a = addr("192.0.2.1:1000");
    let b = addr("192.0.2.2:2000");
    net.set_plan_between(a, b, Plan::new().with_down(true));
    net.send(a, b, 0, Some(10), &[0u8; 25]);
    net.send(b, a, 0b10, Some(10), &[1u8; 25]);
    let got = net.advance(start + Duration::from_millis(10));
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].data().len(), 10);
    assert_eq!(got[1].data().len(), 10);
    assert_eq!(got[2].data().len(), 5);
    assert_eq!(net.report().sent(), 6);
    assert_eq!(net.report().lost(), 3);
    assert_eq!(net.report().delivered(), 3);
  }
}
