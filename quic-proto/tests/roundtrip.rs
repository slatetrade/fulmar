//! Property round-trip tests: write -> read -> write produces identical octets
//! across packet headers, packet numbers, frames, and transport parameters.

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use proptest::prelude::*;

use quic_proto::{
  AckRange, ConnectionCloseFrame, ConnectionId, CryptoFrame, DataBlockedFrame, DatagramFrame,
  EcnCounts, EncodedPacketNumber, EndpointRole, Frame, InitialHeader, LongHeader, LongHeaderKind,
  MAX_PACKET_NUMBER, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
  NewConnectionIdFrame, NewTokenFrame, PacketNumberLen, PathChallengeFrame, PathResponseFrame,
  PreferredAddress, ProtectedPacket, ResetStreamFrame, RetireConnectionIdFrame, RetryHeader,
  ShortHeader, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
  StreamsBlockedFrame, TransportParameters, VersionNegotiationHeader,
  frame::{decode_frame, encode_ack},
  packet::decode_packet,
  packet_number, transport_params, varint,
};

fn arb_varint() -> impl Strategy<Value = u64> {
  prop_oneof![
    0u64..=63,
    64u64..=16_383,
    16_384u64..=1_073_741_823,
    1_073_741_824u64..=varint::MAX,
  ]
}

fn arb_cid() -> impl Strategy<Value = ConnectionId> {
  proptest::collection::vec(any::<u8>(), 0..=20).prop_map(|v| ConnectionId::from_slice(&v).unwrap())
}

fn arb_nonempty_cid() -> impl Strategy<Value = ConnectionId> {
  proptest::collection::vec(any::<u8>(), 1..=20).prop_map(|v| ConnectionId::from_slice(&v).unwrap())
}

fn arb_pn() -> impl Strategy<Value = EncodedPacketNumber> {
  (0u8..4, any::<u32>())
    .prop_map(|(bits, val)| EncodedPacketNumber::new(PacketNumberLen::from_wire_bits(bits), val))
}

fn arb_stream_dir() -> impl Strategy<Value = StreamDir> {
  prop_oneof![Just(StreamDir::Bidi), Just(StreamDir::Uni)]
}

fn arb_preferred_address() -> impl Strategy<Value = PreferredAddress> {
  (
    any::<[u8; 4]>(),
    any::<u16>(),
    any::<[u8; 16]>(),
    any::<u16>(),
    arb_nonempty_cid(),
    any::<[u8; 16]>(),
  )
    .prop_map(|(v4, p4, v6, p6, cid, tok)| {
      PreferredAddress::new(
        SocketAddrV4::new(Ipv4Addr::from(v4), p4),
        SocketAddrV6::new(Ipv6Addr::from(v6), p6, 0, 0),
        cid,
        tok,
      )
      .unwrap()
    })
}

proptest! {
  #[test]
  fn packet_number_encode_decode_roundtrip(
    largest_acked in prop::option::of(0u64..=(MAX_PACKET_NUMBER - 4096)),
    delta in 1u64..=10_000_000u64,
  ) {
    let full_pn = match largest_acked {
      None => delta.min(100_000),
      Some(acked) => acked.saturating_add(delta).min(MAX_PACKET_NUMBER),
    };
    let enc = packet_number::encode(full_pn, largest_acked).unwrap();
    let decoded = packet_number::decode(largest_acked, enc.value(), enc.len());
    prop_assert_eq!(decoded, full_pn);
  }

  #[test]
  fn initial_header_write_read_write(
    dcid in arb_cid(),
    scid in arb_cid(),
    token in proptest::collection::vec(any::<u8>(), 0..=48),
    payload_len in 16usize..=1200,
    pn in arb_pn(),
    fixed in any::<bool>(),
    reserved in 0u8..4,
  ) {
    let hdr = InitialHeader::new(dcid, scid, &token, payload_len, pn)
      .with_fixed_bit(fixed)
      .with_reserved_bits(reserved);
    let mut pkt = vec![0xabu8; hdr.encoded_len().unwrap() + payload_len];
    let w1 = hdr.encode(&mut pkt).unwrap();
    let wire1 = pkt[..w1.len()].to_vec();

    let (consumed, parsed) = decode_packet(&pkt, 0).unwrap();
    prop_assert_eq!(consumed, pkt.len());
    let ProtectedPacket::Initial(init) = parsed else {
      prop_assert!(false, "expected Initial");
      unreachable!();
    };
    let unprot = parsed.decode_unprotected(&pkt).unwrap();

    let mut wire2 = vec![0u8; w1.len()];
    let w2 = InitialHeader::new(
      init.dcid(),
      init.scid(),
      init.token(),
      unprot.payload().len(),
      EncodedPacketNumber::new(unprot.pn_len(), unprot.truncated_pn()),
    )
    .with_fixed_bit(unprot.fixed_bit())
    .with_reserved_bits(unprot.reserved_bits())
    .encode(&mut wire2)
    .unwrap();
    prop_assert_eq!(w2, w1);
    prop_assert_eq!(wire2, wire1);
  }

  #[test]
  fn long_header_write_read_write(
    is_handshake in any::<bool>(),
    dcid in arb_cid(),
    scid in arb_cid(),
    payload_len in 16usize..=1200,
    pn in arb_pn(),
    fixed in any::<bool>(),
    reserved in 0u8..4,
  ) {
    let kind = if is_handshake {
      LongHeaderKind::Handshake
    } else {
      LongHeaderKind::ZeroRtt
    };
    let hdr = LongHeader::new(kind, dcid, scid, payload_len, pn)
      .with_fixed_bit(fixed)
      .with_reserved_bits(reserved);
    let mut pkt = vec![0xcdu8; hdr.encoded_len().unwrap() + payload_len];
    let w1 = hdr.encode(&mut pkt).unwrap();
    let wire1 = pkt[..w1.len()].to_vec();

    let (consumed, parsed) = decode_packet(&pkt, 0).unwrap();
    prop_assert_eq!(consumed, pkt.len());
    let (p_kind, p_long) = match parsed {
      ProtectedPacket::ZeroRtt(l) => (LongHeaderKind::ZeroRtt, l),
      ProtectedPacket::Handshake(l) => (LongHeaderKind::Handshake, l),
      other => {
        prop_assert!(false, "unexpected packet: {other:?}");
        unreachable!();
      }
    };
    prop_assert_eq!(p_kind, kind);
    let unprot = parsed.decode_unprotected(&pkt).unwrap();

    let mut wire2 = vec![0u8; w1.len()];
    let w2 = LongHeader::new(
      p_kind,
      p_long.dcid(),
      p_long.scid(),
      unprot.payload().len(),
      EncodedPacketNumber::new(unprot.pn_len(), unprot.truncated_pn()),
    )
    .with_fixed_bit(unprot.fixed_bit())
    .with_reserved_bits(unprot.reserved_bits())
    .encode(&mut wire2)
    .unwrap();
    prop_assert_eq!(w2, w1);
    prop_assert_eq!(wire2, wire1);
  }

  #[test]
  fn short_header_write_read_write(
    dcid in arb_cid(),
    spin in any::<bool>(),
    key_phase in any::<bool>(),
    pn in arb_pn(),
    fixed in any::<bool>(),
    reserved in 0u8..4,
  ) {
    let hdr = ShortHeader::new(dcid, spin, key_phase, pn)
      .with_fixed_bit(fixed)
      .with_reserved_bits(reserved);
    let mut pkt = vec![0xefu8; hdr.encoded_len() + 16];
    let w1 = hdr.encode(&mut pkt).unwrap();
    let wire1 = pkt[..w1.len()].to_vec();

    let (_, parsed) = decode_packet(&pkt, dcid.len()).unwrap();
    let ProtectedPacket::Short(s) = parsed else {
      prop_assert!(false, "expected Short");
      unreachable!();
    };
    let unprot = parsed.decode_unprotected(&pkt).unwrap();

    let mut wire2 = vec![0u8; w1.len()];
    let w2 = ShortHeader::new(
      s.dcid(),
      unprot.spin_bit().unwrap(),
      unprot.key_phase().unwrap(),
      EncodedPacketNumber::new(unprot.pn_len(), unprot.truncated_pn()),
    )
    .with_fixed_bit(unprot.fixed_bit())
    .with_reserved_bits(unprot.reserved_bits())
    .encode(&mut wire2)
    .unwrap();
    prop_assert_eq!(w2, w1);
    prop_assert_eq!(wire2, wire1);
  }

  #[test]
  fn retry_and_vn_write_read_write(
    dcid in arb_cid(),
    scid in arb_cid(),
    token in proptest::collection::vec(any::<u8>(), 1..=64),
    tag in any::<[u8; 16]>(),
    unused in 0u8..16,
    fixed in any::<bool>(),
    vn_dcid in proptest::collection::vec(any::<u8>(), 0..=40),
    vn_scid in proptest::collection::vec(any::<u8>(), 0..=40),
    versions in proptest::collection::vec(any::<u32>(), 1..=8),
    vn_unused in 0u8..128,
  ) {
    let rh = RetryHeader::new(dcid, scid, &token, tag)
      .with_unused_bits(unused)
      .with_fixed_bit(fixed);
    let mut r1 = vec![0u8; rh.encoded_len().unwrap()];
    let rn1 = rh.encode(&mut r1).unwrap();
    let (_, ProtectedPacket::Retry(rp)) = decode_packet(&r1[..rn1], 0).unwrap() else {
      prop_assert!(false, "expected Retry");
      unreachable!();
    };
    let mut r2 = vec![0u8; rn1];
    let rn2 = RetryHeader::new(rp.dcid(), rp.scid(), rp.token(), *rp.integrity_tag())
      .with_unused_bits(rp.unused_bits())
      .with_fixed_bit(rp.fixed_bit())
      .encode(&mut r2)
      .unwrap();
    prop_assert_eq!(&r1[..rn1], &r2[..rn2]);

    let vh = VersionNegotiationHeader::new(&vn_dcid, &vn_scid, &versions)
      .with_unused_bits(vn_unused);
    let mut v1 = vec![0u8; vh.encoded_len().unwrap()];
    let vn1 = vh.encode(&mut v1).unwrap();
    let (_, ProtectedPacket::VersionNegotiation(vp)) = decode_packet(&v1[..vn1], 0).unwrap() else {
      prop_assert!(false, "expected VN");
      unreachable!();
    };
    let decoded_versions: Vec<u32> = vp.supported_versions().collect();
    let mut v2 = vec![0u8; vn1];
    let vn2 = VersionNegotiationHeader::new(vp.dcid(), vp.scid(), &decoded_versions)
      .with_unused_bits(vp.unused_bits())
      .encode(&mut v2)
      .unwrap();
    prop_assert_eq!(&v1[..vn1], &v2[..vn2]);
  }

  #[test]
  fn ack_frame_write_read_write(
    ack_delay in arb_varint(),
    // Build ascending non-overlapping ranges then reverse to descending.
    steps in proptest::collection::vec((0u64..=500, 0u64..=500), 1..=16),
    ecn in prop::option::of((arb_varint(), arb_varint(), arb_varint())),
  ) {
    let mut ranges = Vec::with_capacity(steps.len());
    let mut cursor = 0u64;
    for (idx, (gap, span)) in steps.into_iter().enumerate() {
      let smallest = if idx == 0 {
        gap
      } else {
        cursor + gap + 2
      };
      let largest = smallest + span;
      ranges.push(AckRange::new(smallest, largest).unwrap());
      cursor = largest;
    }
    ranges.reverse();
    let ecn = ecn.map(|(a, b, c)| EcnCounts::new(a, b, c).unwrap());

    let mut wire1 = [0u8; 512];
    let n1 = encode_ack(ack_delay, &ranges, ecn, &mut wire1).unwrap();
    let (consumed, frame) = decode_frame(&wire1[..n1]).unwrap();
    prop_assert_eq!(consumed, n1);
    let Frame::Ack(ack) = frame else {
      prop_assert!(false, "expected ACK");
      unreachable!();
    };
    let decoded_ranges: Vec<AckRange> = ack.ranges().collect();
    prop_assert_eq!(decoded_ranges, ranges);
    prop_assert_eq!(ack.ecn(), ecn);

    let mut wire2 = [0u8; 512];
    let n2 = frame.encode(&mut wire2).unwrap();
    prop_assert_eq!(&wire1[..n1], &wire2[..n2]);
  }

  #[test]
  fn non_ack_frames_write_read_write(
    v1 in arb_varint(),
    v2 in arb_varint(),
    v3 in arb_varint(),
    dir in arb_stream_dir(),
    fin in any::<bool>(),
    has_len in any::<bool>(),
    bytes in proptest::collection::vec(any::<u8>(), 0..=48),
    nonempty in proptest::collection::vec(any::<u8>(), 1..=48),
    cid in arb_nonempty_cid(),
    tok16 in any::<[u8; 16]>(),
    path8 in any::<[u8; 8]>(),
  ) {
    let stream_limit = v1.min(MAX_STREAMS_LIMIT);
    let safe_offset = v2.min(varint::MAX - bytes.len() as u64);
    let (seq, retire) = if v1 >= v2 { (v1, v2) } else { (v2, v1) };

    let frames = vec![
      Frame::Padding(nonempty.len()),
      Frame::Ping,
      Frame::ResetStream(ResetStreamFrame::new(v1, v2, v3).unwrap()),
      Frame::StopSending(StopSendingFrame::new(v1, v2).unwrap()),
      Frame::Crypto(CryptoFrame::new(safe_offset, &bytes).unwrap()),
      Frame::NewToken(NewTokenFrame::new(&nonempty).unwrap()),
      Frame::Stream(StreamFrame::new(v1, safe_offset, &bytes, fin).unwrap().with_length(has_len)),
      Frame::MaxData(MaxDataFrame::new(v1).unwrap()),
      Frame::MaxStreamData(MaxStreamDataFrame::new(v1, v2).unwrap()),
      Frame::MaxStreams(MaxStreamsFrame::new(dir, stream_limit).unwrap()),
      Frame::DataBlocked(DataBlockedFrame::new(v1).unwrap()),
      Frame::StreamDataBlocked(StreamDataBlockedFrame::new(v1, v2).unwrap()),
      Frame::StreamsBlocked(StreamsBlockedFrame::new(dir, stream_limit).unwrap()),
      Frame::NewConnectionId(NewConnectionIdFrame::new(seq, retire, cid, tok16).unwrap()),
      Frame::RetireConnectionId(RetireConnectionIdFrame::new(v1).unwrap()),
      Frame::PathChallenge(PathChallengeFrame::new(path8)),
      Frame::PathResponse(PathResponseFrame::new(path8)),
      Frame::ConnectionClose(ConnectionCloseFrame::transport(v1, v2, &bytes).unwrap()),
      Frame::ConnectionClose(ConnectionCloseFrame::application(v1, &bytes).unwrap()),
      Frame::HandshakeDone,
      Frame::Datagram(DatagramFrame::new(&bytes).unwrap().with_length(has_len)),
    ];

    for frame in frames {
      let mut wire1 = [0u8; 256];
      let n1 = frame.encode(&mut wire1).unwrap();
      let (consumed, decoded) = decode_frame(&wire1[..n1]).unwrap();
      prop_assert_eq!(consumed, n1);
      prop_assert_eq!(decoded, frame);
      let mut wire2 = [0u8; 256];
      let n2 = decoded.encode(&mut wire2).unwrap();
      prop_assert_eq!(&wire1[..n1], &wire2[..n2]);
    }
  }

  #[test]
  fn transport_params_write_read_write(
    is_server in any::<bool>(),
    seed in any::<u64>(),
    orig_dcid in prop::option::of(arb_cid()),
    idle in arb_varint(),
    reset_tok in prop::option::of(any::<[u8; 16]>()),
    max_udp in 1200u64..=65_535,
    max_data in arb_varint(),
    sd_bl in arb_varint(),
    sd_br in arb_varint(),
    sd_u in arb_varint(),
    sb in 0u64..=MAX_STREAMS_LIMIT,
    su in 0u64..=MAX_STREAMS_LIMIT,
    ade in 0u8..=20,
    mad in 0u16..=16_383,
    disable_mig in any::<bool>(),
    pref in prop::option::of(arb_preferred_address()),
    cid_lim in 2u64..=100,
    init_scid in prop::option::of(arb_nonempty_cid()),
    retry_scid in prop::option::of(arb_cid()),
    max_dgram in prop::option::of(arb_varint()),
  ) {
    let role = if is_server {
      EndpointRole::Server
    } else {
      EndpointRole::Client
    };
    let mut tp = TransportParameters::new()
      .with_max_idle_timeout(idle).unwrap()
      .with_max_udp_payload_size(max_udp).unwrap()
      .with_initial_max_data(max_data).unwrap()
      .with_initial_max_stream_data_bidi_local(sd_bl).unwrap()
      .with_initial_max_stream_data_bidi_remote(sd_br).unwrap()
      .with_initial_max_stream_data_uni(sd_u).unwrap()
      .with_initial_max_streams_bidi(sb).unwrap()
      .with_initial_max_streams_uni(su).unwrap()
      .with_ack_delay_exponent(ade).unwrap()
      .with_max_ack_delay(mad).unwrap()
      .with_disable_active_migration(disable_mig)
      .with_active_connection_id_limit(cid_lim).unwrap()
      .with_initial_source_connection_id(init_scid)
      .with_max_datagram_frame_size(max_dgram).unwrap();

    if is_server {
      tp = tp
        .with_original_destination_connection_id(orig_dcid)
        .with_stateless_reset_token(reset_tok)
        .with_preferred_address(pref)
        .with_retry_source_connection_id(retry_scid);
    }

    let mut wire1 = [0u8; 512];
    let n1 = transport_params::encode(&tp, role, seed, &mut wire1).unwrap();
    let decoded = transport_params::decode(&wire1[..n1], role).unwrap();
    prop_assert_eq!(decoded, tp);

    let mut wire2 = [0u8; 512];
    let n2 = transport_params::encode(&decoded, role, seed, &mut wire2).unwrap();
    prop_assert_eq!(&wire1[..n1], &wire2[..n2]);
  }
}
