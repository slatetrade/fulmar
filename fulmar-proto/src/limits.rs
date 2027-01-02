//! How much a peer may send, and how much is held for it.

/// The limits of a connection and its exchanges, the same for every version.
///
/// [`client`](Self::client) and [`server`](Self::server) have the defaults. Each limit has an
/// outcome with a name when it is reached, and none is passed in silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
  max_head_bytes: usize,
  max_fields: usize,
  max_body_bytes: Option<u64>,
  max_decoded_bytes: Option<u64>,
  max_expansion: Option<u32>,
  max_interim: u32,
  max_drain_bytes: u64,
  send_high_water: usize,
}

impl Limits {
  /// The defaults of a client. There is no limit for a body, because a long download is no
  /// failure, and whoever reads it as a stream bounds what is held in memory.
  pub const fn client() -> Self {
    Self {
      max_head_bytes: 64 * 1024,
      max_fields: 256,
      max_body_bytes: None,
      max_decoded_bytes: None,
      max_expansion: Some(100),
      max_interim: 16,
      max_drain_bytes: 64 * 1024,
      send_high_water: 64 * 1024,
    }
  }

  /// The defaults of a server.
  pub const fn server() -> Self {
    Self {
      max_head_bytes: 16 * 1024,
      max_fields: 100,
      max_body_bytes: Some(1024 * 1024),
      max_decoded_bytes: None,
      max_expansion: Some(100),
      max_interim: 8,
      max_drain_bytes: 64 * 1024,
      send_high_water: 64 * 1024,
    }
  }

  settings! {
    /// The bytes of a head. By default 64 KiB on a client and 16 KiB on a server.
    /// Over HTTP/1.1, heads are never larger than 16 KiB, and a client goes by that limit alone.
    max_head_bytes, with_max_head_bytes: usize;

    /// The lines of a head. By default 256 on a client and 100 on a server.
    /// Over HTTP/1.1, heads are never larger than 64 lines, and a client goes by that limit alone.
    max_fields, with_max_fields: usize;

    /// The bytes of a body, as they are received. `None`: no limit. That is the default of a
    /// client, and 1 MiB is that of a server. Over HTTP/1.1, a chunked body without a limit is
    /// still refused once its framing costs 64 KiB more than its data accounts for.
    max_body_bytes, with_max_body_bytes: Option<u64>;

    /// The bytes of a body after decoding, on a client. `None`: no limit, and the default.
    max_decoded_bytes, with_max_decoded_bytes: Option<u64>;

    /// How many bytes may come out of each one that was received, when a client decodes a body.
    /// It counts after the first 64 KiB. `None`: no limit. The default is 100.
    max_expansion, with_max_expansion: Option<u32>;

    /// How many answers with a 1xx status may come before the final one: 16 are received by
    /// default, and 8 are sent.
    max_interim, with_max_interim: u32;

    /// The bytes of an unread body that are thrown away to keep a connection. If more are left,
    /// the connection closes. The default is 64 KiB.
    max_drain_bytes, with_max_drain_bytes: u64;

    /// The bytes that may wait to be sent before whoever produces them has to wait. The default is
    /// 64 KiB.
    send_high_water, with_send_high_water: usize;
  }
}

#[cfg(test)]
mod tests;
