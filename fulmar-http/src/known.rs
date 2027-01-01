//! What this client knows about HTTP/3 at each origin: advertised alternatives, failure backoff,
//! server refusals, and network generations (RFC 7838).

use fulmar_proto::{Fields, Origin, Version};
use http_semantics::alt_svc::{AltSvc, alt_svc};
use std::{
  collections::HashMap,
  sync::{Mutex, MutexGuard, PoisonError},
  time::{Duration, Instant},
};

const WEEK: Duration = Duration::from_secs(7 * 86_400);
/// Lines longer than this are read again each time.
const LINE: usize = 256;
const MAX_ORIGINS: usize = 256;
const TWO_DAYS: u64 = 2 * 86_400;
const BESIDE_GAP: Duration = Duration::from_secs(60);

/// An HTTP/3 dial target resolved from [`Known`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
  pub(crate) port: u16,
  /// `true` when learned from `Alt-Svc` (and thus carries `alt-used`); `false` for `with_http3_at`.
  pub(crate) is_alternative: bool,
  pub(crate) network: u32,
}

/// Per-origin HTTP/3 knowledge guarded by a single mutex.
pub(crate) struct Known(Mutex<Entries>);

struct Entries {
  map: HashMap<Origin, Entry>,
  learned: usize,
  clock: u64,
  network: u32,
}

impl Entries {
  fn get_mut(&mut self, to: &Origin) -> Option<&mut Entry> {
    self.map.get_mut(to)
  }

  fn insert_and_make_room(&mut self, to: Origin, mut entry: Entry) {
    self.clock = self.clock.saturating_add(1);
    entry.used = self.clock;
    if !self.map.contains_key(&to) && !entry.is_pinned() {
      while self.learned >= MAX_ORIGINS {
        let Some(victim) = self
          .map
          .iter()
          .filter(|(_, e)| !e.is_pinned())
          .min_by_key(|(_, e)| e.used)
          .map(|(o, _)| o.clone())
        else {
          break;
        };
        if self.map.remove(&victim).is_some() {
          self.learned = self.learned.saturating_sub(1);
        }
      }
      self.learned = self.learned.saturating_add(1);
    }
    self.map.insert(to, entry);
  }
}

/// The port that has failed last, how often in a row, and until when it is left alone. It stays
/// when that time is over: the next failure of the same port counts on.
#[derive(Clone, Copy)]
struct Broken {
  port: u16,
  failures: u32,
  until: Instant,
}

/// The server has said itself that it does not want HTTP/3 at this port.
#[derive(Clone, Copy)]
struct Refused {
  port: u16,
  until: Instant,
}

#[derive(Default)]
struct Entry {
  /// Where HTTP/3 is. `None`: nobody says so any more. What has failed is still known then.
  place: Option<Place>,
  broken: Option<Broken>,
  refused: Option<Refused>,
  /// When an attempt has last begun beside a request.
  tried: Option<Instant>,
  /// Whether the last dial attempt to this origin ended without bringing a connection.
  dropped: bool,
  /// For the one that goes first.
  used: u64,
}

impl Entry {
  fn at(place: Place) -> Self {
    Self {
      place: Some(place),
      ..Self::default()
    }
  }

  const fn is_pinned(&self) -> bool {
    matches!(self.place, Some(Place { said: None, .. }))
  }

  /// Whether HTTP/3 at `port` is left alone. `None`: nobody names a port any more, and then each
  /// mark counts.
  fn is_blocked(&self, port: Option<u16>, now: Instant) -> bool {
    let holds = |marked: u16, until: Instant| now < until && port.is_none_or(|port| port == marked);
    self.broken.is_some_and(|b| holds(b.port, b.until))
      || self.refused.is_some_and(|r| holds(r.port, r.until))
  }
}

struct Place {
  port: u16,
  /// `None`: from `with_http3_at`. It has no end, and no answer changes it.
  said: Option<Said>,
}

struct Said {
  until: Instant,
  max_age: u64,
  persist: bool,
  /// The line itself, if it came alone and is short. The same line again only moves `until`.
  line: Option<Box<[u8]>>,
}

fn until(now: Instant, max_age: u64, age: u64) -> Option<Instant> {
  let left = Duration::from_secs(max_age.saturating_sub(age)).min(WEEK);
  if left.is_zero() {
    None
  } else {
    now.checked_add(left)
  }
}

/// Parses an RFC 9111 `Age` (`delta-seconds`) header value, saturating at `u64::MAX`.
fn seconds(value: Option<&[u8]>) -> Option<u64> {
  let bytes = value?.trim_ascii();
  (!bytes.is_empty())
    .then_some(bytes)?
    .iter()
    .try_fold(0u64, |acc, &b| {
      b.is_ascii_digit().then(|| {
        acc
          .saturating_mul(10)
          .saturating_add(u64::from(b.saturating_sub(b'0')))
      })
    })
}

impl Known {
  pub(crate) fn new(origins: Vec<Origin>) -> Self {
    let map = origins
      .into_iter()
      .map(|to| {
        let port = to.port();
        (to, Entry::at(Place { port, said: None }))
      })
      .collect();
    Self(Mutex::new(Entries {
      map,
      learned: 0,
      clock: 0,
      network: 0,
    }))
  }

  fn lock(&self) -> MutexGuard<'_, Entries> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// An answer of `to` has come. The caller has seen to rule 1.
  pub(crate) fn learn(&self, to: &Origin, fields: &Fields, now: Instant) {
    let mut lines = fields.get_all("alt-svc");
    let Some(first) = lines.next() else { return };
    let alone = lines.next().is_none();
    let age = seconds(fields.get("age")).unwrap_or(0);
    let mut entries = self.lock();
    match entries.get_mut(to).and_then(|entry| entry.place.as_mut()) {
      Some(Place { said: None, .. }) => return,
      Some(Place {
        said: Some(said), ..
      }) if alone && said.line.as_deref() == Some(first) => {
        said.until = until(now, said.max_age, age).unwrap_or(now);
        return;
      }
      _ => {}
    }
    if fields
      .get_all("alt-svc")
      .any(|line| line.trim_ascii() == b"clear")
    {
      if let Some(entry) = entries.get_mut(to) {
        entry.place = None;
      }
      return;
    }
    let (mut found, mut any, mut fitting) = (None, false, 0usize);
    for member in alt_svc(fields.get_all("alt-svc")) {
      match member {
        Ok(AltSvc::Service(service)) => {
          any = true;
          if service.protocol() == b"h3" && service.is_at(to.host()) {
            fitting = fitting.saturating_add(1);
            if found.is_none() && service.max_age() > age {
              found = Some(service);
            }
          }
        }
        Ok(AltSvc::Clear) => {
          (found, any) = (None, true);
          break;
        }
        Err(_) => break,
      }
    }
    if !any {
      return;
    }
    let place = found.and_then(|service| {
      Some(Place {
        port: service.port(),
        said: Some(Said {
          until: until(now, service.max_age(), age)?,
          max_age: service.max_age(),
          persist: service.persist(),
          line: (alone && fitting == 1 && first.len() <= LINE).then(|| first.into()),
        }),
      })
    });
    match entries.get_mut(to) {
      Some(entry) => entry.place = place,
      None => {
        if let Some(place) = place {
          entries.insert_and_make_room(to.clone(), Entry::at(place));
        }
      }
    }
  }

  pub(crate) fn lookup(&self, to: &Origin, now: Instant, beside: bool) -> Option<Target> {
    let mut entries = self.lock();
    let Entries {
      map,
      clock,
      network,
      ..
    } = &mut *entries;
    let entry = map.get_mut(to)?;
    *clock = clock.saturating_add(1);
    entry.used = *clock;
    let place = entry.place.as_ref()?;
    if entry.is_blocked(Some(place.port), now) {
      return None;
    }
    if place.said.as_ref().is_some_and(|s| now >= s.until) {
      return None;
    }
    if beside
      && (place.said.is_none()
        || entry
          .tried
          .is_some_and(|t| now.saturating_duration_since(t) < BESIDE_GAP))
    {
      return None;
    }
    Some(Target {
      port: place.port,
      is_alternative: place.said.is_some(),
      network: *network,
    })
  }

  pub(crate) fn note_tried(&self, to: &Origin, now: Instant, network: u32) {
    let mut entries = self.lock();
    if entries.network == network
      && let Some(entry) = entries.get_mut(to)
    {
      entry.tried = Some(now);
    }
  }

  pub(crate) fn failed(&self, to: &Origin, now: Instant, network: u32, port: u16) {
    let mut entries = self.lock();
    if entries.network != network {
      return;
    }
    let Some(entry) = entries.get_mut(to) else {
      return;
    };
    let failures = match entry.broken {
      Some(b) if b.port == port && now < b.until => return,
      Some(b) if b.port == port => b.failures,
      _ => 0,
    };
    let secs = (300u64 << failures.min(10)).min(TWO_DAYS);
    entry.broken = now
      .checked_add(Duration::from_secs(secs))
      .map(|until| Broken {
        port,
        failures: failures.saturating_add(1),
        until,
      });
  }

  pub(crate) fn refused(&self, to: &Origin, now: Instant, port: u16, forget: bool) {
    let mut entries = self.lock();
    let refused = now
      .checked_add(Duration::from_secs(TWO_DAYS))
      .map(|until| Refused { port, until });
    match entries.get_mut(to) {
      Some(entry) => {
        entry.refused = refused;
        if forget && matches!(entry.place, Some(Place { port: p, said: Some(_) }) if p == port) {
          entry.place = None;
        }
      }
      None => entries.insert_and_make_room(
        to.clone(),
        Entry {
          refused,
          ..Entry::default()
        },
      ),
    }
  }

  pub(crate) fn worked(&self, to: &Origin, network: u32, port: u16) {
    let mut entries = self.lock();
    if entries.network == network
      && let Some(entry) = entries.get_mut(to)
      && entry.broken.is_some_and(|b| b.port == port)
    {
      entry.broken = None;
    }
  }

  pub(crate) fn highest(&self, to: &Origin, now: Instant, speaks: bool) -> Version {
    let entries = self.lock();
    let Some(entry) = entries.map.get(to) else {
      return if speaks { Version::H3 } else { Version::H2 };
    };
    if !speaks && !entry.is_pinned() {
      return Version::H2;
    }
    if entry.is_blocked(entry.place.as_ref().map(|p| p.port), now) {
      Version::H2
    } else {
      Version::H3
    }
  }

  /// Returns whether `Known` still names the exact same active, unblocked `target` for `to`.
  pub(crate) fn still_same_place(&self, to: &Origin, now: Instant, target: Target) -> bool {
    let entries = self.lock();
    if entries.network != target.network {
      return false;
    }
    let Some(entry) = entries.map.get(to) else {
      return false;
    };
    let Some(place) = entry.place.as_ref() else {
      return false;
    };
    if entry.is_blocked(Some(place.port), now) {
      return false;
    }
    if place.said.as_ref().is_some_and(|s| now >= s.until) {
      return false;
    }
    place.port == target.port && place.said.is_some() == target.is_alternative
  }

  #[cfg(test)]
  pub(crate) fn is_blocked(&self, to: &Origin, port: Option<u16>, now: Instant) -> bool {
    self
      .lock()
      .map
      .get(to)
      .is_some_and(|e| e.is_blocked(port, now))
  }

  #[cfg(test)]
  pub(crate) fn network(&self) -> u32 {
    self.lock().network
  }

  pub(crate) fn has_start(&self, to: &Origin) -> bool {
    !self.lock().map.get(to).is_some_and(|entry| entry.dropped)
  }

  pub(crate) fn note_attempt(&self, to: &Origin, ready: bool, network: u32) {
    let mut entries = self.lock();
    if entries.network == network
      && let Some(entry) = entries.get_mut(to)
    {
      entry.dropped = !ready;
    }
  }

  /// Clears failure backoffs, beside-request throttles, and non-persistent alternatives; preserves
  /// server refusals and `with_http3_at` origins (RFC 7838 §2.2).
  pub(crate) fn network_changed(&self) {
    let mut entries = self.lock();
    entries.network = entries.network.wrapping_add(1);
    for entry in entries.map.values_mut() {
      entry.broken = None;
      entry.tried = None;
      entry.dropped = false;
      if matches!(entry.place, Some(Place { said: Some(ref s), .. }) if !s.persist) {
        entry.place = None;
      }
    }
  }

  #[cfg(test)]
  pub(crate) fn place(&self, to: &Origin, now: Instant) -> Option<Target> {
    self.lookup(to, now, false)
  }

  #[cfg(test)]
  pub(crate) fn len(&self) -> usize {
    self.lock().map.len()
  }

  #[cfg(test)]
  pub(crate) fn has_entry(&self, to: &Origin) -> bool {
    self.lock().map.contains_key(to)
  }

  #[cfg(test)]
  pub(crate) fn kept_line(&self, to: &Origin) -> Option<Box<[u8]>> {
    match self.lock().map.get(to)?.place.as_ref()? {
      Place { said: Some(s), .. } => s.line.clone(),
      _ => None,
    }
  }

  #[cfg(test)]
  pub(crate) fn expires_at(&self, to: &Origin) -> Option<Instant> {
    match self.lock().map.get(to)?.place.as_ref()? {
      Place { said: Some(s), .. } => Some(s.until),
      _ => None,
    }
  }
}
