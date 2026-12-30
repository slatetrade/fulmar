//! Link-time panic-freedom verification for `quic-proto` public functions.
//!
//! The crate's panic-freedom is enforced statically by the clippy lint wall
//! (`unwrap_used`, `indexing_slicing`, `arithmetic_side_effects`, and siblings)
//! in `lib.rs`, and proved at link time here by wrapping every public entry
//! point in [`no_panic::no_panic`] shims compiled in release with fat LTO.
//!
//! Every call site wraps every argument in [`core::hint::black_box`] (with
//! slices passed as slices rather than arrays) and consumes the return value
//! directly in an assertion or `black_box`.
//!
//! [`the_link_proof_is_not_vacuous`] is the permanent control: under
//! `test-no-panic-lie`, `shim_lie` introduces a reachable panic and building
//! this test in release with fat LTO must fail to link naming `shim_lie`.
#![cfg(feature = "test-no-panic")]

macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::{
  hint::black_box,
  net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
  time::Duration,
};

use quic_proto::{
  AckRange, BufferTooSmallDetail, CongestionAlgorithm, ConnectionCloseFrame, ConnectionId,
  CryptoFrame, DataBlockedFrame, DatagramFrame, EcnCounts, EncodedPacketNumber, EndpointRole,
  Frame, InitialHeader, Limits, LongHeader, LongHeaderKind, MaxDataFrame, MaxStreamDataFrame,
  MaxStreamsFrame, NewConnectionIdFrame, NewTokenFrame, PacketNumberLen, PacketType,
  PathChallengeFrame, PathResponseFrame, PreferredAddress, ProtectedPacket, ResetStreamFrame,
  RetireConnectionIdFrame, RetryHeader, ShortHeader, StopSendingFrame, StreamDataBlockedFrame,
  StreamDir, StreamFrame, StreamsBlockedFrame, Time, TransportError, TransportParameters,
  TruncatedDetail, VERSION_1, VersionNegotiationHeader,
  frame::{ack_encoded_len, decode_frame, decode_payload, encode_ack},
  no_panic_internals::{
    NoPanicRecovery, received_insert_and_write, recovery_handle_ack, recovery_handle_deadline,
    recovery_lifecycle_ops, recovery_sent,
  },
  packet::{decode_datagram, decode_packet, decode_unprotected_long, decode_unprotected_short},
  packet_number, transport_params, varint,
};

// ── varint & error codes ─────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `varint::len_of`, `varint::encode`, and `varint::decode`.
  fn shim_varint(val: u64, input: &[u8], out: &mut [u8]) -> usize {
    let mut acc = varint::len_of(val);
    match varint::encode(val, out) {
      Ok(n) => acc = acc.wrapping_add(n),
      Err(e) => {
        if let varint::VarintError::Buffer(d) = e {
          acc = acc.wrapping_add(d.needed()).wrapping_add(d.have());
        }
      }
    }
    match varint::decode(input) {
      Ok((n, v)) => acc.wrapping_add(n).wrapping_add(v as usize),
      Err(varint::VarintError::Truncated(t)) => acc.wrapping_add(t.needed()),
      Err(_) => acc,
    }
  }
}

no_panic_shim! {
  /// Shim over `TransportError`, `BufferTooSmallDetail`, and `TruncatedDetail`.
  fn shim_error_codes(code: u64, needed: usize, have: usize) -> usize {
    let b = BufferTooSmallDetail::new(needed, have);
    let t = TruncatedDetail::new(needed);
    let mut acc = b.needed().wrapping_add(b.have()).wrapping_add(t.needed());
    if let Some(err) = TransportError::from_code(code) {
      acc = acc
        .wrapping_add(err.code() as usize)
        .wrapping_add(usize::from(err.crypto_alert().unwrap_or(0)))
        .wrapping_add(err.as_str().len())
        .wrapping_add(err.description().len());
    }
    acc
  }
}

#[test]
fn varint_and_errors_are_panic_free() {
  let mut out = [0u8; 8];
  let mut small = [0u8; 1];
  assert!(
    shim_varint(
      black_box(15_293u64),
      black_box([0x7b, 0xbd].as_slice()),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_varint(
      black_box(u64::MAX),
      black_box([0xc0, 0x00].as_slice()),
      black_box(small.as_mut_slice()),
    ) > 0
  );
  assert!(shim_error_codes(black_box(0x07), black_box(8), black_box(4)) > 0);
  assert!(shim_error_codes(black_box(0x012a), black_box(1), black_box(0)) > 0);
  assert!(shim_error_codes(black_box(0xffff), black_box(2), black_box(1)) > 0);
}

// ── connection IDs & packet numbers ──────────────────────────────────────────

no_panic_shim! {
  /// Shim over `ConnectionId` construction and accessors.
  fn shim_cid(bytes: &[u8]) -> usize {
    match ConnectionId::from_slice(bytes) {
      Ok(cid) => cid
        .len()
        .wrapping_add(usize::from(cid.is_empty()))
        .wrapping_add(cid.as_bytes().len()),
      Err(err) => err.len().wrapping_add(usize::from(err.is_empty())),
    }
  }
}

no_panic_shim! {
  /// Shim over `packet_number::encode`, `EncodedPacketNumber::encode_bytes`, and `packet_number::decode`.
  fn shim_packet_number(
    full_pn: u64,
    largest_acked: Option<u64>,
    truncated_pn: u32,
    wire_bits: u8,
    out: &mut [u8],
  ) -> u64 {
    let mut acc = 0u64;
    if let Ok(enc) = packet_number::encode(full_pn, largest_acked) {
      acc = acc
        .wrapping_add(u64::from(enc.value()))
        .wrapping_add(enc.byte_len() as u64)
        .wrapping_add(u64::from(enc.len().wire_bits()))
        .wrapping_add(u64::from(enc.len().bit_len()))
        .wrapping_add(u64::from(enc.len().mask()));
      if let Ok(n) = enc.encode_bytes(out) {
        acc = acc.wrapping_add(n as u64);
      }
    }
    let len = PacketNumberLen::from_wire_bits(wire_bits);
    let decoded = packet_number::decode(largest_acked, truncated_pn, len);
    acc.wrapping_add(decoded)
  }
}

#[test]
fn cid_and_packet_number_are_panic_free() {
  assert!(shim_cid(black_box([1, 2, 3, 4].as_slice())) > 0);
  assert!(shim_cid(black_box([0u8; 25].as_slice())) > 0);

  let mut buf = [0u8; 4];
  let mut tiny = [0u8; 1];
  assert!(
    shim_packet_number(
      black_box(0xac_5c02),
      black_box(Some(0xab_e8b3)),
      black_box(0x9b32),
      black_box(1),
      black_box(buf.as_mut_slice()),
    ) > 0
  );
  assert_eq!(
    shim_packet_number(
      black_box(u64::MAX),
      black_box(None),
      black_box(0),
      black_box(0),
      black_box(tiny.as_mut_slice()),
    ),
    0
  );
}

// ── packet headers (Step 1, Step 2, DatagramIter, encoders) ──────────────────

no_panic_shim! {
  /// Shim over `decode_packet`, `decode_datagram`, `ProtectedPacket::decode_unprotected`,
  /// `decode_unprotected_long`, and `decode_unprotected_short`.
  fn shim_packet_decode(datagram: &[u8], local_cid_len: usize) -> usize {
    let mut acc = 0usize;
    if let Ok((consumed, pkt)) = decode_packet(datagram, local_cid_len) {
      acc = acc
        .wrapping_add(consumed)
        .wrapping_add(pkt.raw().len())
        .wrapping_add(usize::from(pkt.first_byte()))
        .wrapping_add(usize::from(pkt.fixed_bit()))
        .wrapping_add(pkt.version().unwrap_or(0) as usize)
        .wrapping_add(pkt.protected_offset().unwrap_or(0))
        .wrapping_add(pkt.hp_sample().map_or(0, |s| usize::from(s[0])));
      if let Ok(u) = pkt.decode_unprotected(pkt.raw()) {
        acc = acc
          .wrapping_add(usize::from(u.fixed_bit()))
          .wrapping_add(usize::from(u.reserved_bits()))
          .wrapping_add(usize::from(u.spin_bit().unwrap_or(false)))
          .wrapping_add(usize::from(u.key_phase().unwrap_or(false)))
          .wrapping_add(u.pn_len().as_usize())
          .wrapping_add(u.truncated_pn() as usize)
          .wrapping_add(u.payload_offset())
          .wrapping_add(u.payload().len());
      }
      match pkt {
        ProtectedPacket::Initial(p) => {
          acc = acc
            .wrapping_add(p.token().len())
            .wrapping_add(p.header_prefix().len())
            .wrapping_add(p.protected_part().len())
            .wrapping_add(p.payload_length());
        }
        ProtectedPacket::ZeroRtt(p) | ProtectedPacket::Handshake(p) => {
          acc = acc
            .wrapping_add(p.header_prefix().len())
            .wrapping_add(p.protected_part().len())
            .wrapping_add(p.payload_length());
        }
        ProtectedPacket::Short(p) => {
          acc = acc
            .wrapping_add(usize::from(p.spin_bit()))
            .wrapping_add(p.header_prefix().len())
            .wrapping_add(p.protected_part().len());
        }
        ProtectedPacket::Retry(p) => {
          acc = acc
            .wrapping_add(usize::from(p.unused_bits()))
            .wrapping_add(p.token().len())
            .wrapping_add(p.without_tag().len())
            .wrapping_add(usize::from(p.integrity_tag()[0]));
        }
        ProtectedPacket::VersionNegotiation(p) => {
          acc = acc
            .wrapping_add(usize::from(p.unused_bits()))
            .wrapping_add(p.dcid().len())
            .wrapping_add(p.scid().len());
          for v in p.supported_versions() {
            acc = acc.wrapping_add(v as usize);
          }
        }
        ProtectedPacket::UnknownVersion(p) => {
          acc = acc
            .wrapping_add(p.dcid().len())
            .wrapping_add(p.scid().len())
            .wrapping_add(p.payload().len());
        }
      }
    }
    let mut iter = decode_datagram(datagram, local_cid_len);
    for item in &mut iter {
      match item {
        Ok(p) => acc = acc.wrapping_add(p.raw().len()),
        Err(_) => acc = acc.wrapping_add(1),
      }
    }
    acc = acc.wrapping_add(iter.remaining().len());
    if let Ok(u) = decode_unprotected_long(0xc0, datagram, 1) {
      acc = acc.wrapping_add(u.payload().len());
    }
    if let Ok(u) = decode_unprotected_short(0x40, datagram, 1) {
      acc = acc.wrapping_add(u.payload().len());
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over `InitialHeader`, `LongHeader`, `ShortHeader`, `RetryHeader`,
  /// and `VersionNegotiationHeader` encoders.
  fn shim_packet_encode(
    dcid_bytes: &[u8],
    scid_bytes: &[u8],
    token: &[u8],
    versions: &[u32],
    out: &mut [u8],
  ) -> usize {
    let dcid = ConnectionId::from_slice(dcid_bytes).unwrap_or(ConnectionId::EMPTY);
    let scid = ConnectionId::from_slice(scid_bytes).unwrap_or(ConnectionId::EMPTY);
    let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x0102);
    let mut acc = 0usize;

    let init = InitialHeader::new(dcid, scid, token, 16, pn)
      .with_fixed_bit(true)
      .with_reserved_bits(0);
    if let Ok(w) = init.encode(out) {
      acc = acc.wrapping_add(w.len()).wrapping_add(w.pn_offset());
    }
    let long = LongHeader::new(LongHeaderKind::Handshake, dcid, scid, 16, pn)
      .with_fixed_bit(true)
      .with_reserved_bits(0);
    if let Ok(w) = long.encode(out) {
      acc = acc.wrapping_add(w.len()).wrapping_add(usize::from(w.is_empty()));
    }
    let short = ShortHeader::new(dcid, true, false, pn)
      .with_fixed_bit(true)
      .with_reserved_bits(0);
    if let Ok(w) = short.encode(out) {
      acc = acc.wrapping_add(w.len());
    }
    let retry = RetryHeader::new(dcid, scid, token, [0x55; 16])
      .with_unused_bits(0x0a)
      .with_fixed_bit(true);
    if let Ok(n) = retry.encode(out) {
      acc = acc.wrapping_add(n);
    }
    let vn = VersionNegotiationHeader::new(dcid_bytes, scid_bytes, versions)
      .with_unused_bits(0x40);
    if let Ok(n) = vn.encode(out) {
      acc = acc.wrapping_add(n);
    }
    acc
  }
}

#[test]
fn packet_codecs_are_panic_free() {
  let mut out = [0u8; 128];
  let mut tiny = [0u8; 4];
  let versions = [VERSION_1];
  assert!(
    shim_packet_encode(
      black_box([1, 2, 3, 4].as_slice()),
      black_box([5, 6].as_slice()),
      black_box(b"tok".as_slice()),
      black_box(versions.as_slice()),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert_eq!(
    shim_packet_encode(
      black_box([1, 2, 3, 4].as_slice()),
      black_box([5, 6].as_slice()),
      black_box(b"tok".as_slice()),
      black_box(versions.as_slice()),
      black_box(tiny.as_mut_slice()),
    ),
    0
  );
  assert!(shim_packet_decode(black_box(out.as_slice()), black_box(4)) > 0);
  assert!(shim_packet_decode(black_box([0x40, 1, 2, 3, 4, 5].as_slice()), black_box(4)) > 0);
  assert_eq!(
    shim_packet_decode(black_box([].as_slice()), black_box(0)),
    0
  );
}

// ── frames (decode, payload iterator, ACK ranges, encode, helpers) ───────────

no_panic_shim! {
  /// Shim over `decode_payload`, `decode_frame`, `AckFrame::ranges`,
  /// `Frame::allowed_in`, `Frame::is_ack_eliciting`, `Frame::is_probing`,
  /// `Frame::encoded_len`, and `Frame::encode`.
  fn shim_frame_decode_and_reencode(payload: &[u8], pt: PacketType, out: &mut [u8]) -> usize {
    let mut acc = 0usize;
    match decode_payload(payload) {
      Ok(mut iter) => {
        for item in &mut iter {
          match item {
            Ok(frame) => {
              acc = acc
                .wrapping_add(usize::from(frame.allowed_in(pt)))
                .wrapping_add(usize::from(frame.is_ack_eliciting()))
                .wrapping_add(usize::from(frame.is_probing()));
              if let Frame::Ack(ack) = frame {
                for r in ack.ranges() {
                  acc = acc
                    .wrapping_add(r.smallest() as usize)
                    .wrapping_add(r.largest() as usize);
                }
              }
              if let Ok(len) = frame.encoded_len() {
                acc = acc.wrapping_add(len);
              }
              if let Ok(n) = frame.encode(out) {
                acc = acc.wrapping_add(n);
              }
            }
            Err(err) => {
              acc = acc.wrapping_add(err.to_transport().map_or(1, |e| e.code() as usize));
            }
          }
        }
        acc = acc.wrapping_add(iter.remaining().len());
      }
      Err(err) => {
        acc = acc.wrapping_add(err.to_transport().map_or(1, |e| e.code() as usize));
      }
    }
    if let Ok((n, _)) = decode_frame(payload) {
      acc = acc.wrapping_add(n);
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over `ack_encoded_len`, `encode_ack`, `StreamFrame::max_data_len`,
  /// `CryptoFrame::max_data_len`, and frame constructors.
  fn shim_frame_encode_helpers(
    val: u64,
    room: usize,
    data: &[u8],
    out: &mut [u8],
  ) -> usize {
    let mut acc = 0usize;
    acc = acc.wrapping_add(StreamFrame::max_data_len(val, val, true, room).unwrap_or(0));
    acc = acc.wrapping_add(StreamFrame::max_data_len(val, val, false, room).unwrap_or(0));
    acc = acc.wrapping_add(CryptoFrame::max_data_len(val, room).unwrap_or(0));

    if let (Ok(r1), Ok(r2)) = (AckRange::new(10, 12), AckRange::new(2, 5)) {
      let ranges = [r1, r2];
      let ecn = EcnCounts::new(1, 2, 3).ok();
      if let Ok(len) = ack_encoded_len(val, &ranges, ecn) {
        acc = acc.wrapping_add(len);
      }
      if let Ok(n) = encode_ack(val, &ranges, ecn, out) {
        acc = acc.wrapping_add(n);
      }
    }

    let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap_or(ConnectionId::EMPTY);
    if let Ok(f) = ResetStreamFrame::new(val, 1, 2) {
      acc = acc.wrapping_add(Frame::ResetStream(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StopSendingFrame::new(val, 1) {
      acc = acc.wrapping_add(Frame::StopSending(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = CryptoFrame::new(val, data) {
      acc = acc.wrapping_add(Frame::Crypto(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = NewTokenFrame::new(data) {
      acc = acc.wrapping_add(Frame::NewToken(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamFrame::new(val, 0, data, true) {
      acc = acc.wrapping_add(Frame::Stream(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamFrame::without_length(val, 4, data, false) {
      acc = acc.wrapping_add(Frame::Stream(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = MaxDataFrame::new(val) {
      acc = acc.wrapping_add(Frame::MaxData(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = MaxStreamDataFrame::new(val, val) {
      acc = acc.wrapping_add(Frame::MaxStreamData(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = MaxStreamsFrame::new(StreamDir::Bidi, val) {
      acc = acc.wrapping_add(Frame::MaxStreams(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = DataBlockedFrame::new(val) {
      acc = acc.wrapping_add(Frame::DataBlocked(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamDataBlockedFrame::new(val, val) {
      acc = acc.wrapping_add(Frame::StreamDataBlocked(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamsBlockedFrame::new(StreamDir::Uni, val) {
      acc = acc.wrapping_add(Frame::StreamsBlocked(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = NewConnectionIdFrame::new(val, 0, cid, [0xaa; 16]) {
      acc = acc.wrapping_add(Frame::NewConnectionId(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = RetireConnectionIdFrame::new(val) {
      acc = acc.wrapping_add(Frame::RetireConnectionId(f).encode(out).unwrap_or(0));
    }
    acc = acc.wrapping_add(Frame::PathChallenge(PathChallengeFrame::new([1; 8])).encode(out).unwrap_or(0));
    acc = acc.wrapping_add(Frame::PathResponse(PathResponseFrame::new([2; 8])).encode(out).unwrap_or(0));
    if let Ok(f) = ConnectionCloseFrame::transport(0x0a, 0x06, data) {
      acc = acc
        .wrapping_add(usize::from(f.transport_error().is_some()))
        .wrapping_add(usize::from(f.reason_str().is_some()))
        .wrapping_add(Frame::ConnectionClose(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = ConnectionCloseFrame::application(0x42, data) {
      acc = acc.wrapping_add(Frame::ConnectionClose(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = DatagramFrame::new(data) {
      acc = acc.wrapping_add(Frame::Datagram(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = DatagramFrame::without_length(data) {
      acc = acc.wrapping_add(Frame::Datagram(f).encode(out).unwrap_or(0));
    }
    acc
  }
}

#[test]
fn frame_codecs_are_panic_free() {
  let mut out = [0u8; 256];
  let mut tiny = [0u8; 2];
  // PADDING + PING + ACK + STREAM
  let payload = [
    0x00, 0x00, 0x01, 0x02, 0x05, 0x00, 0x00, 0x02, 0x0a, 0x04, 0x02, 0x61, 0x62,
  ];
  assert!(
    shim_frame_decode_and_reencode(
      black_box(payload.as_slice()),
      black_box(PacketType::OneRtt),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_frame_decode_and_reencode(
      black_box([].as_slice()),
      black_box(PacketType::Initial),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_frame_encode_helpers(
      black_box(16),
      black_box(1200),
      black_box(b"hello".as_slice()),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_frame_encode_helpers(
      black_box(u64::MAX),
      black_box(0),
      black_box([].as_slice()),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
}

// ── transport parameters ─────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `transport_params::decode`, `transport_params::encode`,
  /// `transport_params::encoded_len`, `transport_params::is_reserved_id`,
  /// `PreferredAddress::new`, and `TransportParameters` builders.
  fn shim_transport_params(
    input: &[u8],
    role: EndpointRole,
    seed: u64,
    out: &mut [u8],
  ) -> usize {
    let mut acc = usize::from(transport_params::is_reserved_id(seed));
    match transport_params::decode(input, role) {
      Ok(tp) => {
        acc = acc
          .wrapping_add(tp.max_idle_timeout() as usize)
          .wrapping_add(tp.max_udp_payload_size() as usize)
          .wrapping_add(tp.initial_max_data() as usize)
          .wrapping_add(usize::from(tp.ack_delay_exponent()))
          .wrapping_add(usize::from(tp.max_ack_delay()))
          .wrapping_add(usize::from(tp.disable_active_migration()))
          .wrapping_add(tp.active_connection_id_limit() as usize)
          .wrapping_add(tp.max_datagram_frame_size().unwrap_or(0) as usize);
        if let Ok(len) = transport_params::encoded_len(&tp, role, seed) {
          acc = acc.wrapping_add(len);
        }
        match transport_params::encode(&tp, role, seed, out) {
          Ok(n) => acc = acc.wrapping_add(n),
          Err(e) => {
            acc = acc.wrapping_add(e.to_transport().map_or(1, |t| t.code() as usize));
          }
        }
      }
      Err(err) => {
        acc = acc.wrapping_add(err.to_transport().map_or(1, |t| t.code() as usize));
      }
    }
    let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap_or(ConnectionId::EMPTY);
    if let Ok(pref) = PreferredAddress::new(
      SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
      SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0),
      cid,
      [0x33; 16],
    ) {
      acc = acc
        .wrapping_add(usize::from(pref.ipv4().port()))
        .wrapping_add(usize::from(pref.ipv6().port()))
        .wrapping_add(pref.cid().len())
        .wrapping_add(usize::from(pref.stateless_reset_token()[0]));
      let built = TransportParameters::new()
        .with_original_destination_connection_id(Some(cid))
        .with_stateless_reset_token(Some([0x11; 16]))
        .with_disable_active_migration(true)
        .with_preferred_address(Some(pref))
        .with_initial_source_connection_id(Some(cid))
        .with_retry_source_connection_id(Some(cid));
      if let Ok(built) = built
        .with_max_idle_timeout(seed)
        .and_then(|p| p.with_max_udp_payload_size(seed))
        .and_then(|p| p.with_initial_max_data(seed))
        .and_then(|p| p.with_initial_max_stream_data_bidi_local(seed))
        .and_then(|p| p.with_initial_max_stream_data_bidi_remote(seed))
        .and_then(|p| p.with_initial_max_stream_data_uni(seed))
        .and_then(|p| p.with_initial_max_streams_bidi(seed))
        .and_then(|p| p.with_initial_max_streams_uni(seed))
        .and_then(|p| p.with_ack_delay_exponent((seed & 0xff) as u8))
        .and_then(|p| p.with_max_ack_delay((seed & 0xffff) as u16))
        .and_then(|p| p.with_active_connection_id_limit(seed))
        .and_then(|p| p.with_max_datagram_frame_size(Some(seed)))
      {
        acc = acc.wrapping_add(built.initial_max_data() as usize);
      }
    }
    acc
  }
}

#[test]
fn transport_params_are_panic_free() {
  let mut wire = [0u8; 256];
  let mut out = [0u8; 256];
  let mut tiny = [0u8; 2];
  let tp = TransportParameters::new()
    .with_max_idle_timeout(30_000)
    .unwrap()
    .with_initial_max_data(65_536)
    .unwrap()
    .with_disable_active_migration(true)
    .with_max_datagram_frame_size(Some(65_535))
    .unwrap();
  let n = transport_params::encode(&tp, EndpointRole::Client, 99, &mut wire).unwrap();

  assert!(
    shim_transport_params(
      black_box(&wire[..n]),
      black_box(EndpointRole::Client),
      black_box(99),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_transport_params(
      black_box([0x01, 0x01, 0x05, 0x01, 0x01, 0x05].as_slice()),
      black_box(EndpointRole::Server),
      black_box(27),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
}

// ── time, limits, received & recovery ────────────────────────────────────────

no_panic_shim! {
  /// Shim over `Time` and `Limits` public methods.
  fn shim_time_and_limits(ns0: u64, ns1: u64, add_ms: u64, max_pkts: usize, max_items: usize) -> u64 {
    let t0 = Time::from_nanos(ns0);
    let t1 = Time::from_nanos(ns1);
    let shifted = t0.saturating_add(Duration::from_millis(add_ms));
    let elapsed = shifted.since(t1);
    let limits = Limits::new()
      .with_max_packets_in_flight(max_pkts)
      .with_max_items(max_items)
      .with_congestion(if (ns0 & 1) == 0 {
        CongestionAlgorithm::Cubic
      } else {
        CongestionAlgorithm::NewReno
      });
    let mem = limits.max_memory();
    shifted
      .as_nanos()
      .wrapping_add(elapsed.as_nanos() as u64)
      .wrapping_add(limits.max_packets_in_flight() as u64)
      .wrapping_add(limits.max_items() as u64)
      .wrapping_add(mem.octets() as u64)
      .wrapping_add(mem.pieces() as u64)
  }
}

no_panic_shim! {
  /// Shim over `Received::is_new`, `insert`, `should_ack`, `ack_deadline`, `write`, and `ack_acked`.
  fn shim_received_insert_and_write(
    space: u8,
    now_ns: u64,
    pn0: u64,
    pn1: u64,
    eliciting: bool,
    ecn: u8,
    room: usize,
    out: &mut [u8],
  ) -> usize {
    received_insert_and_write(space, now_ns, pn0, pn1, eliciting, ecn, room, out)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::sent`.
  fn shim_recovery_sent(
    rec: &mut NoPanicRecovery,
    now_ns: u64,
    space: u8,
    size: u16,
    eliciting: bool,
    padded: bool,
    ecn: bool,
    path_probe: bool,
  ) -> u64 {
    recovery_sent(rec, now_ns, space, size, eliciting, padded, ecn, path_probe)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::handle_ack`.
  fn shim_recovery_handle_ack(
    rec: &mut NoPanicRecovery,
    now_ns: u64,
    space: u8,
    ack_wire: &[u8],
    delay_ns: u64,
    confirmed: bool,
  ) -> u64 {
    recovery_handle_ack(rec, now_ns, space, ack_wire, delay_ns, confirmed)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::deadline` and `Recovery::handle_deadline`.
  fn shim_recovery_handle_deadline(
    rec: &mut NoPanicRecovery,
    now_ns: u64,
    client: bool,
    confirmed: bool,
    keys: [bool; 3],
    has_waiting: bool,
    may_send: bool,
  ) -> u64 {
    recovery_handle_deadline(rec, now_ns, client, confirmed, keys, has_waiting, may_send)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::set_datagram`, `set_peer_max_ack_delay`, `idle`, `skip_next`, `discard`, `retry`, and `new_path`.
  fn shim_recovery_lifecycle(
    rec: &mut NoPanicRecovery,
    space: u8,
    datagram: u64,
    delay_ms: u64,
    mode: u8,
  ) -> u64 {
    recovery_lifecycle_ops(rec, space, datagram, delay_ms, mode)
  }
}

#[test]
fn recovery_and_received_are_panic_free() {
  assert!(
    shim_time_and_limits(
      black_box(1_000_000),
      black_box(500_000),
      black_box(25),
      black_box(64),
      black_box(128),
    ) > 0
  );

  let mut out = [0u8; 64];
  let mut tiny = [0u8; 2];
  assert!(
    shim_received_insert_and_write(
      black_box(2),
      black_box(10_000_000),
      black_box(0),
      black_box(1),
      black_box(true),
      black_box(1),
      black_box(64),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_received_insert_and_write(
      black_box(0),
      black_box(u64::MAX),
      black_box(u64::MAX),
      black_box(0),
      black_box(false),
      black_box(3),
      black_box(2),
      black_box(tiny.as_mut_slice()),
    ) < usize::MAX
  );

  let limits = Limits::new()
    .with_max_packets_in_flight(16)
    .with_max_items(32);
  let mut rec = NoPanicRecovery::new(true, limits).expect("reserve");
  assert!(rec.push_item(2, 1));
  assert!(
    shim_recovery_sent(
      black_box(&mut rec),
      black_box(10_000_000),
      black_box(2),
      black_box(1_200),
      black_box(true),
      black_box(false),
      black_box(true),
      black_box(false),
    ) > 0
  );
  assert!(
    shim_recovery_sent(
      black_box(&mut rec),
      black_box(20_000_000),
      black_box(2),
      black_box(40),
      black_box(false),
      black_box(false),
      black_box(false),
      black_box(false),
    ) > 0
  );

  let range = AckRange::new(0, 0).expect("range");
  let ecn = EcnCounts::new(1, 0, 0).ok();
  let mut ack_buf = [0u8; 32];
  let ack_len = encode_ack(0, &[range], ecn, &mut ack_buf).expect("encode ack");
  assert!(
    shim_recovery_handle_ack(
      black_box(&mut rec),
      black_box(40_000_000),
      black_box(2),
      black_box(&ack_buf[..ack_len]),
      black_box(1_000_000),
      black_box(true),
    ) > 0
  );
  assert!(
    shim_recovery_handle_deadline(
      black_box(&mut rec),
      black_box(2_000_000_000),
      black_box(true),
      black_box(false),
      black_box([true, true, true]),
      black_box(true),
      black_box(true),
    ) > 0
  );
  assert!(
    shim_recovery_lifecycle(
      black_box(&mut rec),
      black_box(2),
      black_box(1_452),
      black_box(25),
      black_box(0),
    ) > 0
  );
}

// ── the lie-check: this file's own guard against going vacuous ────────────────
#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// A shim with a reachable panic, fed the same way the real ones are.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

/// Building this test with `--features test-no-panic-lie --release` must fail to link.
#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x".as_slice())), b'x');
}
