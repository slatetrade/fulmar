use super::*;
use crate::packet_number::{EncodedPacketNumber, PacketNumberLen};

#[test]
fn coalesced_datagram_yields_all_packets_and_stops_on_damage() {
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let scid = ConnectionId::from_slice(&[5, 6]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 7);

  let mut datagram = std::vec::Vec::new();

  // Packet 1: Initial with 4-byte dummy payload.
  let init_hdr = InitialHeader::new(dcid, scid, b"tok", 4, pn);
  let mut buf = [0u8; 64];
  let w1 = init_hdr.encode(&mut buf).unwrap();
  datagram.extend_from_slice(&buf[..w1.len()]);
  datagram.extend_from_slice(&[0xaa; 4]);

  // Packet 2: Handshake with 3-byte dummy payload.
  let hs_hdr = LongHeader::new(LongHeaderKind::Handshake, dcid, scid, 3, pn);
  let w2 = hs_hdr.encode(&mut buf).unwrap();
  datagram.extend_from_slice(&buf[..w2.len()]);
  datagram.extend_from_slice(&[0xbb; 3]);

  // Packet 3: Short header with 5-byte dummy payload.
  let sh_hdr = ShortHeader::new(
    dcid,
    true,
    true,
    EncodedPacketNumber::new(PacketNumberLen::One, 9),
  );
  let w3 = sh_hdr.encode(&mut buf).unwrap();
  datagram.extend_from_slice(&buf[..w3.len()]);
  datagram.extend_from_slice(&[0xcc; 5]);

  let mut iter = decode_datagram(&datagram, dcid.len());
  let p1 = iter.next().unwrap().unwrap();
  assert!(p1.is_initial());
  let p2 = iter.next().unwrap().unwrap();
  assert!(p2.is_handshake());
  let p3 = iter.next().unwrap().unwrap();
  assert!(p3.is_short());
  assert!(iter.next().is_none());
  assert!(iter.next().is_none());

  // Now truncate the second packet inside the datagram.
  let damaged_len = w1.len() + 4 + 3;
  let mut damaged = decode_datagram(&datagram[..damaged_len], dcid.len());
  assert!(damaged.next().unwrap().is_ok());
  assert!(damaged.next().unwrap().is_err());
  assert!(damaged.next().is_none());
  assert!(damaged.remaining().is_empty());
}

#[test]
fn version_negotiation_allows_255_byte_cids() {
  let dcid = [0x11u8; 255];
  let scid = [0x22u8; 255];
  let versions = [VERSION_1, 0x1a2a_3a4a];
  let hdr = VersionNegotiationHeader::new(&dcid, &scid, &versions).with_unused_bits(0x55);
  let mut buf = [0u8; 600];
  let n = hdr.encode(&mut buf).unwrap();
  let (consumed, pkt) = decode_packet(&buf[..n], 0).unwrap();
  assert_eq!(consumed, n);
  let ProtectedPacket::VersionNegotiation(vn) = pkt else {
    panic!("expected VersionNegotiation");
  };
  assert_eq!(vn.unused_bits(), 0x55);
  assert_eq!(vn.dcid(), &dcid);
  assert_eq!(vn.scid(), &scid);
  let got: std::vec::Vec<u32> = vn.supported_versions().collect();
  assert_eq!(got, versions);
}

#[test]
fn v1_rejects_cid_over_20_bytes_and_preserves_fixed_and_reserved_bits() {
  let dcid = ConnectionId::from_slice(&[9u8; 8]).unwrap();
  let scid = ConnectionId::from_slice(&[8u8; 4]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::One, 0x2a);
  let hdr = LongHeader::new(LongHeaderKind::ZeroRtt, dcid, scid, 2, pn)
    .with_fixed_bit(false)
    .with_reserved_bits(0b11);
  let mut buf = [0u8; 64];
  let w = hdr.encode(&mut buf).unwrap();
  buf[w.len()] = 0x01;
  buf[w.len() + 1] = 0x00;

  let (_, pkt) = decode_packet(&buf[..w.len() + 2], 8).unwrap();
  assert!(!pkt.fixed_bit());
  let unprot = pkt.decode_unprotected(&buf[..w.len() + 2]).unwrap();
  assert!(!unprot.fixed_bit());
  assert_eq!(unprot.reserved_bits(), 0b11);
  assert_eq!(unprot.pn_len(), PacketNumberLen::One);
  assert_eq!(unprot.truncated_pn(), 0x2a);
  assert_eq!(unprot.payload(), &[0x01, 0x00]);

  // Corrupt DCID length to 21 in a v1 packet -> CidTooLong.
  let mut bad = [0u8; 64];
  bad[0] = 0xc0;
  bad[1..5].copy_from_slice(&VERSION_1.to_be_bytes());
  bad[5] = 21;
  assert!(matches!(
    decode_packet(&bad, 0),
    Err(PacketError::CidTooLong(e)) if e.len() == 21
  ));
}

#[test]
fn buffer_too_small_writes_nothing() {
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234);
  let hdr = ShortHeader::new(dcid, false, true, pn);
  let needed = hdr.encoded_len();
  let mut out = [0xeeu8; 32];
  let err = hdr.encode(&mut out[..needed - 1]).unwrap_err();
  assert_eq!(
    err,
    PacketError::Buffer(BufferTooSmallDetail::new(needed, needed - 1))
  );
  assert!(out.iter().all(|&b| b == 0xee));
}
