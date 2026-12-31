//! QUIC connection resource bounds and congestion-controller selection
//! ([`Limits`]).

#[cfg(any(feature = "alloc", feature = "std"))]
use crate::block::Reserved;

/// Default cap on Application Data packets tracked in flight (`8_192`).
pub const DEFAULT_MAX_PACKETS_IN_FLIGHT: usize = 8_192;

/// Default cap on live data items (`16_384` for octets, plus as many again for
/// control items).
pub const DEFAULT_MAX_ITEMS: usize = 16_384;

/// Fixed upper bound on packets tracked in flight in Initial or Handshake.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const HANDSHAKE_MAX_PACKETS: usize = 64;

/// Fixed upper bound on items tracked in Initial or Handshake.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const HANDSHAKE_MAX_ITEMS: usize = 256;

/// Size in octets of one tracked packet record in `recovery`.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const PACKET_RECORD_BYTES: usize = 24;

/// Upper bound in octets of a single tracked item (`Copy`, at most 16 octets).
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const MAX_ITEM_BYTES: usize = 16;

/// Congestion-control algorithm selected for a connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum CongestionAlgorithm {
  /// CUBIC (RFC 9438), the default.
  #[default]
  Cubic,
  /// NewReno (RFC 9002 Appendix B).
  NewReno,
}

/// Resource limits and congestion-control configuration for a QUIC connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Limits {
  max_packets_in_flight: usize,
  max_items: usize,
  congestion: CongestionAlgorithm,
}

impl Default for Limits {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl Limits {
  /// Creates default limits (`8_192` packets in flight, `16_384` data items,
  /// CUBIC congestion control).
  #[inline]
  pub const fn new() -> Self {
    Self {
      max_packets_in_flight: DEFAULT_MAX_PACKETS_IN_FLIGHT,
      max_items: DEFAULT_MAX_ITEMS,
      congestion: CongestionAlgorithm::Cubic,
    }
  }

  /// Sets the maximum number of Application Data packets tracked in flight.
  #[must_use]
  #[inline]
  pub const fn with_max_packets_in_flight(mut self, max: usize) -> Self {
    self.max_packets_in_flight = max;
    self
  }

  /// Sets the maximum number of live data items (`items` rings in Application
  /// Data reserve twice this count so control items never compete with data).
  #[must_use]
  #[inline]
  pub const fn with_max_items(mut self, max: usize) -> Self {
    self.max_items = max;
    self
  }

  /// Selects the congestion-control algorithm (CUBIC by default).
  #[must_use]
  #[inline]
  pub const fn with_congestion(mut self, congestion: CongestionAlgorithm) -> Self {
    self.congestion = congestion;
    self
  }

  /// Returns the cap on Application Data packets tracked in flight.
  #[inline]
  pub const fn max_packets_in_flight(&self) -> usize {
    self.max_packets_in_flight
  }

  /// Returns the cap on live data items.
  #[inline]
  pub const fn max_items(&self) -> usize {
    self.max_items
  }

  /// Returns the selected congestion-control algorithm.
  #[inline]
  pub const fn congestion(&self) -> CongestionAlgorithm {
    self.congestion
  }

  /// Packet-ring capacity for Initial or Handshake (at most 64).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn handshake_packet_cap(&self) -> usize {
    if self.max_packets_in_flight < HANDSHAKE_MAX_PACKETS {
      self.max_packets_in_flight
    } else {
      HANDSHAKE_MAX_PACKETS
    }
  }

  /// Item-ring capacity for Initial or Handshake (at most 256).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn handshake_item_cap(&self) -> usize {
    let double = self.data_item_cap();
    if double < HANDSHAKE_MAX_ITEMS {
      double
    } else {
      HANDSHAKE_MAX_ITEMS
    }
  }

  /// Item-ring capacity for Application Data (`2 * max_items`, saturating).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn data_item_cap(&self) -> usize {
    self.max_items.saturating_mul(2)
  }

  /// Returns the memory reservation for recovery rings holding item type `T`.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn recovery_memory<T>(&self) -> Reserved {
    let hs_pkts = self.handshake_packet_cap();
    let hs_items = self.handshake_item_cap();
    let data_pkts = self.max_packets_in_flight;
    let data_items = self.data_item_cap();
    Reserved::NOTHING
      .and::<[u8; PACKET_RECORD_BYTES]>(hs_pkts)
      .and::<T>(hs_items)
      .and::<[u8; PACKET_RECORD_BYTES]>(hs_pkts)
      .and::<T>(hs_items)
      .and::<[u8; PACKET_RECORD_BYTES]>(data_pkts)
      .and::<T>(data_items)
  }

  /// Returns the upper bound on heap memory required under these limits.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "alloc", feature = "std"))))]
  #[inline]
  pub const fn max_memory(&self) -> Reserved {
    self.recovery_memory::<[u8; MAX_ITEM_BYTES]>()
  }
}

#[cfg(test)]
mod tests;
