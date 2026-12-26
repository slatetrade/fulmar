//! Encoding and decoding of the `grpc-timeout` header value.

use std::time::Duration;

const MAX_VALUE: u128 = 99_999_999;

/// Encodes `duration` as a `grpc-timeout` value (`1..=8` ASCII digits followed by a unit).
pub fn format_timeout(duration: Duration) -> String {
  let nanos = duration.as_nanos();
  if nanos == 0 {
    return "0n".to_owned();
  }
  if nanos.is_multiple_of(1_000_000) && duration.as_millis() <= MAX_VALUE {
    return format!("{}m", duration.as_millis());
  }
  if nanos <= MAX_VALUE {
    return format!("{nanos}n");
  }
  let micros = duration.as_micros();
  if micros <= MAX_VALUE {
    return format!("{micros}u");
  }
  let millis = duration.as_millis();
  if millis <= MAX_VALUE {
    return format!("{millis}m");
  }
  let secs = u128::from(duration.as_secs());
  if secs <= MAX_VALUE {
    return format!("{secs}S");
  }
  let mins = secs / 60;
  if mins <= MAX_VALUE {
    return format!("{mins}M");
  }
  let hours = (secs / 3600).min(MAX_VALUE);
  format!("{hours}H")
}

/// Parses a `grpc-timeout` field value (`H`, `M`, `S`, `m`, `u`, `n`).
pub fn parse_timeout(raw: &[u8]) -> Result<Duration, String> {
  if raw.len() < 2 || raw.len() > 9 {
    return Err(format!("invalid grpc-timeout length {}", raw.len()));
  }
  let (&unit, digits) = raw
    .split_last()
    .ok_or_else(|| "empty grpc-timeout".to_owned())?;
  if !digits.iter().all(u8::is_ascii_digit) {
    return Err("non-digit byte in grpc-timeout".to_owned());
  }
  let text = std::str::from_utf8(digits).map_err(|_| "non-UTF8 grpc-timeout".to_owned())?;
  let value = text
    .parse::<u64>()
    .map_err(|_| format!("invalid grpc-timeout digits: {text}"))?;

  match unit {
    b'H' => Ok(Duration::from_secs(value.saturating_mul(3600))),
    b'M' => Ok(Duration::from_secs(value.saturating_mul(60))),
    b'S' => Ok(Duration::from_secs(value)),
    b'm' => Ok(Duration::from_millis(value)),
    b'u' => Ok(Duration::from_micros(value)),
    b'n' => Ok(Duration::from_nanos(value)),
    _ => Err(format!("unknown grpc-timeout unit 0x{unit:02x}")),
  }
}
