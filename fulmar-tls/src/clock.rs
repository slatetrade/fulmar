//! The clock that rustls asks for the time.

use rustls::{pki_types::UnixTime, time_provider::TimeProvider};
use std::time::{SystemTime, UNIX_EPOCH};

/// The clock of every configuration that this crate builds: the system's.
///
/// When that stands before 1970, the handshake fails with rustls's
/// `FailedToGetCurrentTime`. The clock that rustls takes by default panics. It needs
/// no crypto provider, so a configuration over one of your own can have it too.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl TimeProvider for SystemClock {
  fn current_time(&self) -> Option<UnixTime> {
    unix_time(SystemTime::now())
  }
}

fn unix_time(now: SystemTime) -> Option<UnixTime> {
  let since = now.duration_since(UNIX_EPOCH).ok()?;
  Some(UnixTime::since_unix_epoch(since))
}

#[cfg(test)]
mod tests;
