//! Differential oracle testing `quic-proto` against `s2n-quic-core` in both
//! directions (ours decoded by theirs, theirs decoded by ours) across packets,
//! packet numbers, frames, and transport parameters.

use core::{
  net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
  ops::RangeInclusive,
};

use s2n_codec::{DecoderBuffer, DecoderBufferMut, DecoderValue, DecoderValueMut, EncoderValue};
use s2n_quic_core::{
  connection::id::{ConnectionInfo, InitialId, LocalId, UnboundedId, Validator},
  crypto::{
    HandshakeHeaderKey, InitialHeaderKey, OneRttHeaderKey, ZeroRttHeaderKey,
    header_crypto::{HeaderKey, HeaderProtectionMask},
  },
  frame::{self as s2n_frame, Frame as S2nFrame, FrameMut as S2nFrameMut, ack::AckRanges},
  inet::{SocketAddress as S2nSocketAddr, SocketAddressV4 as S2nV4, SocketAddressV6 as S2nV6},
  packet::{
    KeyPhase as S2nKeyPhase, ProtectedPacket as S2nProtectedPacket,
    handshake::Handshake as S2nHandshake,
    initial::Initial as S2nInitial,
    number::PacketNumberSpace as S2nSpace,
    retry::Retry as S2nRetry,
    short::{Short as S2nShort, SpinBit as S2nSpinBit},
    version_negotiation::VersionNegotiation as S2nVn,
    zero_rtt::ZeroRtt as S2nZeroRtt,
  },
  stateless_reset::Token as S2nResetToken,
  stream::StreamType as S2nStreamType,
  transport::parameters::{
    AckDelayExponent, ActiveConnectionIdLimit, ClientTransportParameters, InitialMaxData,
    InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni,
    InitialMaxStreamsBidi, InitialMaxStreamsUni, InitialSourceConnectionId, MaxAckDelay,
    MaxDatagramFrameSize, MaxIdleTimeout, MaxUdpPayloadSize, MigrationSupport,
    OriginalDestinationConnectionId, PreferredAddress as S2nPreferredAddress,
    RetrySourceConnectionId, ServerTransportParameters,
  },
  varint::VarInt as S2nVarInt,
};

use quic_proto::{
  AckRange, ConnectionCloseFrame, ConnectionId, CryptoFrame, DataBlockedFrame, DatagramFrame,
  EcnCounts, EncodedPacketNumber, EndpointRole, Frame, InitialHeader, LongHeader, LongHeaderKind,
  MAX_PACKET_NUMBER, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
  NewConnectionIdFrame, NewTokenFrame, PacketNumberLen, PathChallengeFrame, PathResponseFrame,
  PreferredAddress, ProtectedPacket, ResetStreamFrame, RetireConnectionIdFrame, RetryHeader,
  ShortHeader, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
  StreamsBlockedFrame, TransportParameters, VERSION_1, VersionNegotiationHeader,
  frame::{decode_frame, encode_ack},
  packet::{decode_datagram, decode_packet},
  packet_number, transport_params, varint,
};

// ── Deterministic PRNG & Oracle Helpers ──────────────────────────────────────

struct Rng(u64);

impl Rng {
  fn new(seed: u64) -> Self {
    Self(seed)
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn range(&mut self, upper: usize) -> usize {
    (self.next_u64() as usize) % upper
  }

  fn bool(&mut self) -> bool {
    (self.next_u64() & 1) != 0
  }

  fn varint(&mut self) -> u64 {
    match self.next_u64() & 3 {
      0 => self.next_u64() & 0x3f,
      1 => self.next_u64() & 0x3fff,
      2 => self.next_u64() & 0x3fff_ffff,
      _ => self.next_u64() & varint::MAX,
    }
  }

  fn bytes(&mut self, len: usize) -> Vec<u8> {
    (0..len).map(|_| self.next_u64() as u8).collect()
  }

  fn bytes_in(&mut self, min_len: usize, span: usize) -> Vec<u8> {
    let len = min_len + self.range(span);
    self.bytes(len)
  }

  fn cid(&mut self, min_len: usize, max_len: usize) -> ConnectionId {
    let len = min_len + self.range(max_len - min_len + 1);
    let raw = self.bytes(len);
    ConnectionId::from_slice(&raw).unwrap()
  }

  fn array<const N: usize>(&mut self) -> [u8; N] {
    let mut out = [0u8; N];
    for slot in &mut out {
      *slot = self.next_u64() as u8;
    }
    out
  }
}

struct FixedLenValidator(usize);

impl Validator for FixedLenValidator {
  fn validate(&self, _info: &ConnectionInfo<'_>, buffer: &[u8]) -> Option<usize> {
    (buffer.len() >= self.0).then_some(self.0)
  }
}

struct ZeroHeaderKey;

impl HeaderKey for ZeroHeaderKey {
  fn opening_header_protection_mask(&self, _ciphertext_sample: &[u8]) -> HeaderProtectionMask {
    [0u8; 5]
  }

  fn opening_sample_len(&self) -> usize {
    16
  }

  fn sealing_header_protection_mask(&self, _ciphertext_sample: &[u8]) -> HeaderProtectionMask {
    [0u8; 5]
  }

  fn sealing_sample_len(&self) -> usize {
    16
  }
}

impl InitialHeaderKey for ZeroHeaderKey {}
impl HandshakeHeaderKey for ZeroHeaderKey {}
impl ZeroRttHeaderKey for ZeroHeaderKey {}
impl OneRttHeaderKey for ZeroHeaderKey {}

#[derive(Debug)]
struct SliceAckRanges<'a>(&'a [RangeInclusive<S2nVarInt>]);

impl<'a> AckRanges for SliceAckRanges<'a> {
  type Iter = core::iter::Cloned<core::slice::Iter<'a, RangeInclusive<S2nVarInt>>>;

  fn ack_ranges(&self) -> Self::Iter {
    self.0.iter().cloned()
  }
}

fn s2n_varint(v: u64) -> S2nVarInt {
  S2nVarInt::new(v).expect("valid varint")
}

fn dummy_conn_info() -> (S2nSocketAddr, ()) {
  let addr: S2nSocketAddr = SocketAddr::from(([127, 0, 0, 1], 443)).into();
  (addr, ())
}

// ── 1. Packet Numbers Differential ───────────────────────────────────────────

#[test]
fn packet_number_differential() {
  let mut rng = Rng::new(0x1111_2222_3333_4444);
  let space = S2nSpace::ApplicationData;

  for _ in 0..500 {
    let largest = rng.next_u64() & (MAX_PACKET_NUMBER >> 1);
    let delta = 1 + (rng.next_u64() % 1_000_000);
    let full = (largest + delta).min(MAX_PACKET_NUMBER);

    let our_enc = packet_number::encode(full, Some(largest)).unwrap();
    let s2n_largest = space.new_packet_number(s2n_varint(largest));
    let s2n_full = space.new_packet_number(s2n_varint(full));
    let s2n_trunc = s2n_full.truncate(s2n_largest).unwrap();

    // Both encodings MUST decode back to `full` under both decoders.
    assert_eq!(
      packet_number::decode(Some(largest), our_enc.value(), our_enc.len()),
      full
    );
    assert_eq!(s2n_trunc.expand(s2n_largest).as_u64(), full);

    // Cross-decode: decode s2n's truncated PN bytes using our decoder.
    let s2n_bytes = s2n_trunc.encode_to_vec();
    let s2n_len = PacketNumberLen::from_wire_bits((s2n_bytes.len() - 1) as u8);
    let mut padded = [0u8; 4];
    padded[4 - s2n_bytes.len()..].copy_from_slice(&s2n_bytes);
    let s2n_val = u32::from_be_bytes(padded);
    assert_eq!(packet_number::decode(Some(largest), s2n_val, s2n_len), full);

    // Cross-decode: decode our truncated PN bytes using s2n's decoder.
    let mut our_bytes = [0u8; 4];
    let n = our_enc.encode_bytes(&mut our_bytes).unwrap();
    let tag_bits = our_enc.len().wire_bits();
    let s2n_pn_len = space.new_packet_number_len(tag_bits);
    let (decoded_trunc, rem) = s2n_pn_len
      .decode_truncated_packet_number(DecoderBuffer::new(&our_bytes[..n]))
      .unwrap();
    assert!(rem.is_empty());
    assert_eq!(decoded_trunc.expand(s2n_largest).as_u64(), full);
  }
}

// ── 2. Packets Differential (Ours -> Theirs & Theirs -> Ours) ────────────────

#[test]
fn packets_ours_decoded_by_theirs() {
  let mut rng = Rng::new(0xaaaa_bbbb_cccc_dddd);
  let (addr, ()) = dummy_conn_info();
  let info = ConnectionInfo::new(&addr);

  for i in 0..200 {
    let dcid = rng.cid(0, 20);
    let scid = rng.cid(0, 20);
    let payload = rng.bytes_in(24, 64);
    let largest = rng.next_u64() & 0xffff;
    let pn_val = largest + 1 + (rng.next_u64() % 100);
    let enc_pn = packet_number::encode(pn_val, Some(largest)).unwrap();

    match i % 6 {
      // Initial
      0 => {
        let token = rng.bytes_in(0, 32);
        let hdr = InitialHeader::new(dcid, scid, &token, payload.len(), enc_pn);
        let mut wire = vec![0u8; hdr.encoded_len().unwrap() + payload.len()];
        let w = hdr.encode(&mut wire).unwrap();
        wire[w.len()..].copy_from_slice(&payload);

        let validator = FixedLenValidator(dcid.len());
        let (pkt, rem) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut wire), &info, &validator)
            .expect("s2n decode Initial");
        assert!(rem.is_empty());
        let S2nProtectedPacket::Initial(init) = pkt else {
          panic!("expected s2n Initial");
        };
        assert_eq!(init.version, VERSION_1);
        assert_eq!(init.destination_connection_id(), dcid.as_bytes());
        assert_eq!(init.source_connection_id(), scid.as_bytes());
        assert_eq!(init.token(), token.as_slice());
        let s2n_largest = S2nSpace::Initial.new_packet_number(s2n_varint(largest));
        let unprot = init.unprotect(&ZeroHeaderKey, s2n_largest).unwrap();
        assert_eq!(unprot.packet_number.as_u64(), pn_val);
      }
      // Handshake
      1 => {
        let hdr = LongHeader::new(LongHeaderKind::Handshake, dcid, scid, payload.len(), enc_pn);
        let mut wire = vec![0u8; hdr.encoded_len().unwrap() + payload.len()];
        let w = hdr.encode(&mut wire).unwrap();
        wire[w.len()..].copy_from_slice(&payload);

        let validator = FixedLenValidator(dcid.len());
        let (pkt, rem) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut wire), &info, &validator)
            .expect("s2n decode Handshake");
        assert!(rem.is_empty());
        let S2nProtectedPacket::Handshake(hs) = pkt else {
          panic!("expected s2n Handshake");
        };
        assert_eq!(hs.version, VERSION_1);
        assert_eq!(hs.destination_connection_id(), dcid.as_bytes());
        assert_eq!(hs.source_connection_id(), scid.as_bytes());
        let s2n_largest = S2nSpace::Handshake.new_packet_number(s2n_varint(largest));
        let unprot = hs.unprotect(&ZeroHeaderKey, s2n_largest).unwrap();
        assert_eq!(unprot.packet_number.as_u64(), pn_val);
      }
      // 0-RTT
      2 => {
        let hdr = LongHeader::new(LongHeaderKind::ZeroRtt, dcid, scid, payload.len(), enc_pn);
        let mut wire = vec![0u8; hdr.encoded_len().unwrap() + payload.len()];
        let w = hdr.encode(&mut wire).unwrap();
        wire[w.len()..].copy_from_slice(&payload);

        let validator = FixedLenValidator(dcid.len());
        let (pkt, rem) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut wire), &info, &validator)
            .expect("s2n decode ZeroRtt");
        assert!(rem.is_empty());
        let S2nProtectedPacket::ZeroRtt(z) = pkt else {
          panic!("expected s2n ZeroRtt");
        };
        assert_eq!(z.version, VERSION_1);
        assert_eq!(z.destination_connection_id(), dcid.as_bytes());
        assert_eq!(z.source_connection_id(), scid.as_bytes());
        let s2n_largest = S2nSpace::ApplicationData.new_packet_number(s2n_varint(largest));
        let unprot = z.unprotect(&ZeroHeaderKey, s2n_largest).unwrap();
        assert_eq!(unprot.packet_number.as_u64(), pn_val);
      }
      // Short (1-RTT)
      3 => {
        let spin = rng.bool();
        let kp = rng.bool();
        let hdr = ShortHeader::new(dcid, spin, kp, enc_pn);
        let mut wire = vec![0u8; hdr.encoded_len() + payload.len()];
        let w = hdr.encode(&mut wire).unwrap();
        wire[w.len()..].copy_from_slice(&payload);

        let validator = FixedLenValidator(dcid.len());
        let (pkt, rem) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut wire), &info, &validator)
            .expect("s2n decode Short");
        assert!(rem.is_empty());
        let S2nProtectedPacket::Short(short) = pkt else {
          panic!("expected s2n Short");
        };
        assert_eq!(short.destination_connection_id(), dcid.as_bytes());
        let s2n_largest = S2nSpace::ApplicationData.new_packet_number(s2n_varint(largest));
        let unprot = short.unprotect(&ZeroHeaderKey, s2n_largest).unwrap();
        assert_eq!(unprot.packet_number.as_u64(), pn_val);
        assert_eq!(unprot.key_phase() == S2nKeyPhase::One, kp);
        assert_eq!(unprot.spin_bit == S2nSpinBit::One, spin);
      }
      // Retry
      4 => {
        let token = rng.bytes_in(1, 32);
        let tag = rng.array::<16>();
        let unused = (rng.next_u64() & 0x0f) as u8;
        let hdr = RetryHeader::new(dcid, scid, &token, tag).with_unused_bits(unused);
        let mut wire = vec![0u8; hdr.encoded_len().unwrap()];
        hdr.encode(&mut wire).unwrap();

        let validator = FixedLenValidator(dcid.len());
        let (pkt, rem) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut wire), &info, &validator)
            .expect("s2n decode Retry");
        assert!(rem.is_empty());
        let S2nProtectedPacket::Retry(retry) = pkt else {
          panic!("expected s2n Retry");
        };
        assert_eq!(retry.version, VERSION_1);
        assert_eq!(retry.destination_connection_id(), dcid.as_bytes());
        assert_eq!(retry.source_connection_id(), scid.as_bytes());
        assert_eq!(retry.retry_token(), token.as_slice());
        assert_eq!(retry.retry_integrity_tag, &tag);
      }
      // Version Negotiation (s2n-quic-core caps VN CID lengths at 20 octets;
      // CIDs > 20 octets are verified in `document_rfc_settled_discrepancies`).
      _ => {
        let vn_dcid = rng.bytes_in(0, 21);
        let vn_scid = rng.bytes_in(0, 21);
        let vcount = 1 + rng.range(6);
        let versions: Vec<u32> = (0..vcount)
          .map(|_| {
            let v = rng.next_u64() as u32;
            if v == 0 { VERSION_1 } else { v }
          })
          .collect();
        let hdr = VersionNegotiationHeader::new(&vn_dcid, &vn_scid, &versions);
        let mut wire = vec![0u8; hdr.encoded_len().unwrap()];
        hdr.encode(&mut wire).unwrap();

        let validator = FixedLenValidator(0);
        let (pkt, rem) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut wire), &info, &validator)
            .expect("s2n decode VN");
        assert!(rem.is_empty());
        let S2nProtectedPacket::VersionNegotiation(vn) = pkt else {
          panic!("expected s2n VN");
        };
        assert_eq!(vn.destination_connection_id(), vn_dcid.as_slice());
        assert_eq!(vn.source_connection_id(), vn_scid.as_slice());
        assert_eq!(vn.iter().collect::<Vec<_>>(), versions);
      }
    }
  }
}

#[test]
fn packets_theirs_decoded_by_ours() {
  let mut rng = Rng::new(0x5555_6666_7777_8888);

  for i in 0..200 {
    let dcid = rng.bytes_in(0, 21);
    let scid = rng.bytes_in(0, 21);
    let payload = rng.bytes_in(24, 64);
    let largest = rng.next_u64() & 0xffff;
    let pn_val = largest + 1 + (rng.next_u64() % 100);

    match i % 6 {
      0 => {
        let token = rng.bytes_in(0, 32);
        let s2n_largest = S2nSpace::Initial.new_packet_number(s2n_varint(largest));
        let s2n_pn = S2nSpace::Initial
          .new_packet_number(s2n_varint(pn_val))
          .truncate(s2n_largest)
          .unwrap();
        let wire = S2nInitial {
          version: VERSION_1,
          destination_connection_id: dcid.as_slice(),
          source_connection_id: scid.as_slice(),
          token: token.as_slice(),
          packet_number: s2n_pn,
          payload: payload.as_slice(),
        }
        .encode_to_vec();

        let (consumed, pkt) = decode_packet(&wire, dcid.len()).expect("our decode Initial");
        assert_eq!(consumed, wire.len());
        let ProtectedPacket::Initial(init) = pkt else {
          panic!("expected our Initial");
        };
        assert_eq!(init.dcid().as_bytes(), dcid.as_slice());
        assert_eq!(init.scid().as_bytes(), scid.as_slice());
        assert_eq!(init.token(), token.as_slice());
        let unprot = pkt.decode_unprotected(&wire).unwrap();
        assert_eq!(
          packet_number::decode(Some(largest), unprot.truncated_pn(), unprot.pn_len()),
          pn_val
        );
        assert_eq!(unprot.payload(), payload.as_slice());
      }
      1 => {
        let s2n_largest = S2nSpace::Handshake.new_packet_number(s2n_varint(largest));
        let s2n_pn = S2nSpace::Handshake
          .new_packet_number(s2n_varint(pn_val))
          .truncate(s2n_largest)
          .unwrap();
        let wire = S2nHandshake {
          version: VERSION_1,
          destination_connection_id: dcid.as_slice(),
          source_connection_id: scid.as_slice(),
          packet_number: s2n_pn,
          payload: payload.as_slice(),
        }
        .encode_to_vec();

        let (consumed, pkt) = decode_packet(&wire, dcid.len()).expect("our decode Handshake");
        assert_eq!(consumed, wire.len());
        let ProtectedPacket::Handshake(hs) = pkt else {
          panic!("expected our Handshake");
        };
        assert_eq!(hs.dcid().as_bytes(), dcid.as_slice());
        assert_eq!(hs.scid().as_bytes(), scid.as_slice());
        let unprot = pkt.decode_unprotected(&wire).unwrap();
        assert_eq!(
          packet_number::decode(Some(largest), unprot.truncated_pn(), unprot.pn_len()),
          pn_val
        );
        assert_eq!(unprot.payload(), payload.as_slice());
      }
      2 => {
        let s2n_largest = S2nSpace::ApplicationData.new_packet_number(s2n_varint(largest));
        let s2n_pn = S2nSpace::ApplicationData
          .new_packet_number(s2n_varint(pn_val))
          .truncate(s2n_largest)
          .unwrap();
        let wire = S2nZeroRtt {
          version: VERSION_1,
          destination_connection_id: dcid.as_slice(),
          source_connection_id: scid.as_slice(),
          packet_number: s2n_pn,
          payload: payload.as_slice(),
        }
        .encode_to_vec();

        let (consumed, pkt) = decode_packet(&wire, dcid.len()).expect("our decode ZeroRtt");
        assert_eq!(consumed, wire.len());
        let ProtectedPacket::ZeroRtt(z) = pkt else {
          panic!("expected our ZeroRtt");
        };
        assert_eq!(z.dcid().as_bytes(), dcid.as_slice());
        assert_eq!(z.scid().as_bytes(), scid.as_slice());
        let unprot = pkt.decode_unprotected(&wire).unwrap();
        assert_eq!(
          packet_number::decode(Some(largest), unprot.truncated_pn(), unprot.pn_len()),
          pn_val
        );
        assert_eq!(unprot.payload(), payload.as_slice());
      }
      3 => {
        let spin = rng.bool();
        let kp = rng.bool();
        let s2n_largest = S2nSpace::ApplicationData.new_packet_number(s2n_varint(largest));
        let s2n_pn = S2nSpace::ApplicationData
          .new_packet_number(s2n_varint(pn_val))
          .truncate(s2n_largest)
          .unwrap();
        let wire = S2nShort {
          spin_bit: if spin {
            S2nSpinBit::One
          } else {
            S2nSpinBit::Zero
          },
          key_phase: if kp {
            S2nKeyPhase::One
          } else {
            S2nKeyPhase::Zero
          },
          destination_connection_id: dcid.as_slice(),
          packet_number: s2n_pn,
          payload: payload.as_slice(),
        }
        .encode_to_vec();

        let (consumed, pkt) = decode_packet(&wire, dcid.len()).expect("our decode Short");
        assert_eq!(consumed, wire.len());
        let ProtectedPacket::Short(short) = pkt else {
          panic!("expected our Short");
        };
        assert_eq!(short.dcid().as_bytes(), dcid.as_slice());
        let unprot = pkt.decode_unprotected(&wire).unwrap();
        assert_eq!(unprot.spin_bit(), Some(spin));
        assert_eq!(unprot.key_phase(), Some(kp));
        assert_eq!(
          packet_number::decode(Some(largest), unprot.truncated_pn(), unprot.pn_len()),
          pn_val
        );
        assert_eq!(unprot.payload(), payload.as_slice());
      }
      4 => {
        let token = rng.bytes_in(1, 32);
        let tag = rng.array::<16>();
        let wire = S2nRetry {
          tag: 0xf0 | ((rng.next_u64() & 0x0f) as u8),
          version: VERSION_1,
          destination_connection_id: dcid.as_slice(),
          source_connection_id: scid.as_slice(),
          retry_token: token.as_slice(),
          retry_integrity_tag: &tag,
        }
        .encode_to_vec();

        let (consumed, pkt) = decode_packet(&wire, 0).expect("our decode Retry");
        assert_eq!(consumed, wire.len());
        let ProtectedPacket::Retry(retry) = pkt else {
          panic!("expected our Retry");
        };
        assert_eq!(retry.dcid().as_bytes(), dcid.as_slice());
        assert_eq!(retry.scid().as_bytes(), scid.as_slice());
        assert_eq!(retry.token(), token.as_slice());
        assert_eq!(retry.integrity_tag(), &tag);
      }
      _ => {
        let vn_dcid = rng.bytes_in(0, 40);
        let vn_scid = rng.bytes_in(0, 40);
        let vcount = 1 + rng.range(6);
        let versions: Vec<u32> = (0..vcount)
          .map(|_| {
            let v = rng.next_u64() as u32;
            if v == 0 { VERSION_1 } else { v }
          })
          .collect();
        let mut ver_bytes = Vec::with_capacity(versions.len() * 4);
        for v in &versions {
          ver_bytes.extend_from_slice(&v.to_be_bytes());
        }
        let wire = S2nVn {
          tag: 0xc0 | ((rng.next_u64() & 0x3f) as u8),
          destination_connection_id: vn_dcid.as_slice(),
          source_connection_id: vn_scid.as_slice(),
          supported_versions: ver_bytes.as_slice(),
        }
        .encode_to_vec();

        let (consumed, pkt) = decode_packet(&wire, 0).expect("our decode VN");
        assert_eq!(consumed, wire.len());
        let ProtectedPacket::VersionNegotiation(vn) = pkt else {
          panic!("expected our VN");
        };
        assert_eq!(vn.dcid(), vn_dcid.as_slice());
        assert_eq!(vn.scid(), vn_scid.as_slice());
        assert_eq!(vn.supported_versions().collect::<Vec<_>>(), versions);
      }
    }
  }

  // Coalesced datagram (Initial + Handshake + Short) decoded identically by both.
  let (addr, ()) = dummy_conn_info();
  let info = ConnectionInfo::new(&addr);
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let payload = [0xaa; 24];
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 7);
  let mut dgram = Vec::new();
  for hdr_bytes in [
    {
      let h = InitialHeader::new(cid, cid, b"t", payload.len(), pn);
      let mut b = vec![0u8; h.encoded_len().unwrap() + payload.len()];
      let w = h.encode(&mut b).unwrap();
      b[w.len()..].copy_from_slice(&payload);
      b
    },
    {
      let h = LongHeader::new(LongHeaderKind::Handshake, cid, cid, payload.len(), pn);
      let mut b = vec![0u8; h.encoded_len().unwrap() + payload.len()];
      let w = h.encode(&mut b).unwrap();
      b[w.len()..].copy_from_slice(&payload);
      b
    },
    {
      let h = ShortHeader::new(cid, false, false, pn);
      let mut b = vec![0u8; h.encoded_len() + payload.len()];
      let w = h.encode(&mut b).unwrap();
      b[w.len()..].copy_from_slice(&payload);
      b
    },
  ] {
    dgram.extend_from_slice(&hdr_bytes);
  }
  let our_pkts: Vec<_> = decode_datagram(&dgram, 4).map(|r| r.unwrap()).collect();
  assert_eq!(our_pkts.len(), 3);
  let mut dgram_mut = dgram.clone();
  let mut buf = DecoderBufferMut::new(&mut dgram_mut);
  let validator = FixedLenValidator(4);
  let mut s2n_count = 0usize;
  while !buf.is_empty() {
    let (_pkt, rest) = S2nProtectedPacket::decode(buf, &info, &validator).unwrap();
    buf = rest;
    s2n_count += 1;
  }
  assert_eq!(s2n_count, 3);
}

// ── 3. Frames Differential (Ours -> Theirs, Theirs -> Ours, Random Bytes) ────

fn assert_frames_match(ours: &Frame<'_>, theirs: &S2nFrameMut<'_>) {
  match (ours, theirs) {
    (Frame::Padding(n), S2nFrame::Padding(p)) => assert_eq!(*n, p.length),
    (Frame::Ping, S2nFrame::Ping(_)) => {}
    (Frame::Ack(a), S2nFrame::Ack(b)) => {
      assert_eq!(a.ack_delay(), b.ack_delay.as_u64());
      let our_ranges: Vec<(u64, u64)> = a.ranges().map(|r| (r.smallest(), r.largest())).collect();
      let their_ranges: Vec<(u64, u64)> = b
        .ack_ranges
        .ack_ranges()
        .map(|r| (r.start().as_u64(), r.end().as_u64()))
        .collect();
      assert_eq!(our_ranges, their_ranges);
      let their_ecn = b.ecn_counts.map(|e| {
        EcnCounts::new(
          e.ect_0_count.as_u64(),
          e.ect_1_count.as_u64(),
          e.ce_count.as_u64(),
        )
        .unwrap()
      });
      assert_eq!(a.ecn(), their_ecn);
    }
    (Frame::ResetStream(a), S2nFrame::ResetStream(b)) => {
      assert_eq!(a.stream_id(), b.stream_id.as_u64());
      assert_eq!(a.error_code(), b.application_error_code.as_u64());
      assert_eq!(a.final_size(), b.final_size.as_u64());
    }
    (Frame::StopSending(a), S2nFrame::StopSending(b)) => {
      assert_eq!(a.stream_id(), b.stream_id.as_u64());
      assert_eq!(a.error_code(), b.application_error_code.as_u64());
    }
    (Frame::Crypto(a), S2nFrame::Crypto(b)) => {
      assert_eq!(a.offset(), b.offset.as_u64());
      assert_eq!(a.data(), b.data.as_less_safe_slice());
    }
    (Frame::NewToken(a), S2nFrame::NewToken(b)) => {
      assert_eq!(a.token(), b.token);
    }
    (Frame::Stream(a), S2nFrame::Stream(b)) => {
      assert_eq!(a.stream_id(), b.stream_id.as_u64());
      assert_eq!(a.offset(), b.offset.as_u64());
      assert_eq!(a.fin(), b.is_fin);
      assert_eq!(a.has_length(), !b.is_last_frame);
      assert_eq!(a.data(), b.data.as_less_safe_slice());
    }
    (Frame::MaxData(a), S2nFrame::MaxData(b)) => {
      assert_eq!(a.max_data(), b.maximum_data.as_u64());
    }
    (Frame::MaxStreamData(a), S2nFrame::MaxStreamData(b)) => {
      assert_eq!(a.stream_id(), b.stream_id.as_u64());
      assert_eq!(a.max_stream_data(), b.maximum_stream_data.as_u64());
    }
    (Frame::MaxStreams(a), S2nFrame::MaxStreams(b)) => {
      assert_eq!(
        a.dir() == StreamDir::Bidi,
        b.stream_type == S2nStreamType::Bidirectional
      );
      assert_eq!(a.max_streams(), b.maximum_streams.as_u64());
    }
    (Frame::DataBlocked(a), S2nFrame::DataBlocked(b)) => {
      assert_eq!(a.max_data(), b.data_limit.as_u64());
    }
    (Frame::StreamDataBlocked(a), S2nFrame::StreamDataBlocked(b)) => {
      assert_eq!(a.stream_id(), b.stream_id.as_u64());
      assert_eq!(a.max_stream_data(), b.stream_data_limit.as_u64());
    }
    (Frame::StreamsBlocked(a), S2nFrame::StreamsBlocked(b)) => {
      assert_eq!(
        a.dir() == StreamDir::Bidi,
        b.stream_type == S2nStreamType::Bidirectional
      );
      assert_eq!(a.max_streams(), b.stream_limit.as_u64());
    }
    (Frame::NewConnectionId(a), S2nFrame::NewConnectionId(b)) => {
      assert_eq!(a.sequence_number(), b.sequence_number.as_u64());
      assert_eq!(a.retire_prior_to(), b.retire_prior_to.as_u64());
      assert_eq!(a.cid().as_bytes(), b.connection_id);
      assert_eq!(a.stateless_reset_token(), b.stateless_reset_token);
    }
    (Frame::RetireConnectionId(a), S2nFrame::RetireConnectionId(b)) => {
      assert_eq!(a.sequence_number(), b.sequence_number.as_u64());
    }
    (Frame::PathChallenge(a), S2nFrame::PathChallenge(b)) => {
      assert_eq!(a.data(), b.data);
    }
    (Frame::PathResponse(a), S2nFrame::PathResponse(b)) => {
      assert_eq!(a.data(), b.data);
    }
    (Frame::ConnectionClose(a), S2nFrame::ConnectionClose(b)) => {
      assert_eq!(a.error_code(), b.error_code.as_u64());
      assert_eq!(a.frame_type(), b.frame_type.map(S2nVarInt::as_u64));
      assert_eq!(a.reason(), b.reason.unwrap_or(&[]));
    }
    (Frame::HandshakeDone, S2nFrame::HandshakeDone(_)) => {}
    (Frame::Datagram(a), S2nFrame::Datagram(b)) => {
      assert_eq!(a.has_length(), !b.is_last_frame);
      assert_eq!(a.data(), b.data.as_less_safe_slice());
    }
    (l, r) => panic!("frame mismatch:\n  ours:   {l:?}\n  theirs: {r:?}"),
  }
}

#[test]
fn frames_ours_decoded_by_theirs() {
  let mut rng = Rng::new(0xdead_beef_cafe_babe);
  let mut buf = [0u8; 512];

  for _ in 0..100 {
    let v1 = rng.varint();
    let v2 = rng.varint();
    let v3 = rng.varint();
    let dir = if rng.bool() {
      StreamDir::Bidi
    } else {
      StreamDir::Uni
    };
    let fin = rng.bool();
    let has_len = rng.bool();
    let data = rng.bytes_in(0, 48);
    let nonempty = rng.bytes_in(1, 48);
    let cid = rng.cid(1, 20);
    let tok16 = rng.array::<16>();
    let path8 = rng.array::<8>();
    let slim = v1.min(MAX_STREAMS_LIMIT);
    let safe_off = v2.min(varint::MAX - data.len() as u64);
    let (seq, retire) = if v1 >= v2 { (v1, v2) } else { (v2, v1) };

    // Multi-range ACK
    let mut ranges = Vec::new();
    let mut cur = 0u64;
    let rcount = 1 + rng.range(10);
    for idx in 0..rcount {
      let gap = rng.next_u64() % 200;
      let span = rng.next_u64() % 200;
      let smallest = if idx == 0 { gap } else { cur + gap + 2 };
      let largest = smallest + span;
      ranges.push(AckRange::new(smallest, largest).unwrap());
      cur = largest;
    }
    ranges.reverse();
    let ecn = rng
      .bool()
      .then(|| EcnCounts::new(rng.varint(), rng.varint(), rng.varint()).unwrap());
    let mut ack_wire = [0u8; 256];
    let ack_len = encode_ack(v1, &ranges, ecn, &mut ack_wire).unwrap();
    let (_, ack_frame) = decode_frame(&ack_wire[..ack_len]).unwrap();

    // Use UTF-8 diagnostic strings here; raw non-UTF-8 bytes are checked in
    // `document_rfc_settled_discrepancies`.
    let reason_ascii: Vec<u8> = (0..rng.range(24)).map(|k| b'a' + (k % 26) as u8).collect();

    let frames = vec![
      Frame::Padding(1 + rng.range(16)),
      Frame::Ping,
      ack_frame,
      Frame::ResetStream(ResetStreamFrame::new(v1, v2, v3).unwrap()),
      Frame::StopSending(StopSendingFrame::new(v1, v2).unwrap()),
      Frame::Crypto(CryptoFrame::new(safe_off, &data).unwrap()),
      Frame::NewToken(NewTokenFrame::new(&nonempty).unwrap()),
      Frame::Stream(
        StreamFrame::new(v1, safe_off, &data, fin)
          .unwrap()
          .with_length(has_len),
      ),
      Frame::MaxData(MaxDataFrame::new(v1).unwrap()),
      Frame::MaxStreamData(MaxStreamDataFrame::new(v1, v2).unwrap()),
      Frame::MaxStreams(MaxStreamsFrame::new(dir, slim).unwrap()),
      Frame::DataBlocked(DataBlockedFrame::new(v1).unwrap()),
      Frame::StreamDataBlocked(StreamDataBlockedFrame::new(v1, v2).unwrap()),
      Frame::StreamsBlocked(StreamsBlockedFrame::new(dir, slim).unwrap()),
      Frame::NewConnectionId(NewConnectionIdFrame::new(seq, retire, cid, tok16).unwrap()),
      Frame::RetireConnectionId(RetireConnectionIdFrame::new(v1).unwrap()),
      Frame::PathChallenge(PathChallengeFrame::new(path8)),
      Frame::PathResponse(PathResponseFrame::new(path8)),
      Frame::ConnectionClose(ConnectionCloseFrame::transport(v1, v2, &reason_ascii).unwrap()),
      Frame::ConnectionClose(ConnectionCloseFrame::application(v1, &reason_ascii).unwrap()),
      Frame::HandshakeDone,
      Frame::Datagram(DatagramFrame::new(&data).unwrap().with_length(has_len)),
    ];

    for frame in frames {
      let n = frame.encode(&mut buf).unwrap();
      let mut wire = buf[..n].to_vec();
      let (theirs, rem) = S2nFrameMut::decode_mut(DecoderBufferMut::new(&mut wire))
        .unwrap_or_else(|e| panic!("s2n refused our frame {frame:?}: {e:?}"));
      assert!(rem.is_empty(), "s2n left trailing bytes for {frame:?}");
      assert_frames_match(&frame, &theirs);
    }
  }
}

#[test]
fn frames_theirs_decoded_by_ours() {
  let mut rng = Rng::new(0x1357_2468_9ace_bdf0);

  for _ in 0..100 {
    let v1 = rng.varint();
    let v2 = rng.varint();
    let v3 = rng.varint();
    let stype = if rng.bool() {
      S2nStreamType::Bidirectional
    } else {
      S2nStreamType::Unidirectional
    };
    let data = rng.bytes_in(0, 48);
    let nonempty = rng.bytes_in(1, 48);
    let cid = rng.bytes_in(1, 20);
    let tok16 = rng.array::<16>();
    let path8 = rng.array::<8>();
    let slim = v1.min(MAX_STREAMS_LIMIT);
    let safe_off = v2.min(varint::MAX - data.len() as u64);
    let (seq, retire) = if v1 >= v2 { (v1, v2) } else { (v2, v1) };

    let mut ranges = Vec::new();
    let mut cur = 0u64;
    let rcount = 1 + rng.range(10);
    for idx in 0..rcount {
      let gap = rng.next_u64() % 200;
      let span = rng.next_u64() % 200;
      let smallest = if idx == 0 { gap } else { cur + gap + 2 };
      let largest = smallest + span;
      ranges.push(s2n_varint(smallest)..=s2n_varint(largest));
      cur = largest;
    }
    ranges.reverse();
    let ecn = rng.bool().then(|| s2n_frame::ack::EcnCounts {
      ect_0_count: s2n_varint(rng.varint()),
      ect_1_count: s2n_varint(rng.varint()),
      ce_count: s2n_varint(rng.varint()),
    });
    let reason: Vec<u8> = (0..rng.range(24)).map(|k| b'a' + (k % 26) as u8).collect();

    let s2n_frames: Vec<S2nFrame<'_, SliceAckRanges<'_>, &[u8]>> = vec![
      S2nFrame::Padding(s2n_frame::Padding {
        length: 1 + rng.range(16),
      }),
      S2nFrame::Ping(s2n_frame::Ping),
      S2nFrame::Ack(s2n_frame::Ack {
        ack_delay: s2n_varint(v1),
        ack_ranges: SliceAckRanges(&ranges),
        ecn_counts: ecn,
      }),
      S2nFrame::ResetStream(s2n_frame::ResetStream {
        stream_id: s2n_varint(v1),
        application_error_code: s2n_varint(v2),
        final_size: s2n_varint(v3),
      }),
      S2nFrame::StopSending(s2n_frame::StopSending {
        stream_id: s2n_varint(v1),
        application_error_code: s2n_varint(v2),
      }),
      S2nFrame::Crypto(s2n_frame::Crypto {
        offset: s2n_varint(safe_off),
        data: data.as_slice(),
      }),
      S2nFrame::NewToken(s2n_frame::NewToken {
        token: nonempty.as_slice(),
      }),
      S2nFrame::Stream(s2n_frame::Stream {
        stream_id: s2n_varint(v1),
        offset: s2n_varint(safe_off),
        is_last_frame: rng.bool(),
        is_fin: rng.bool(),
        data: data.as_slice(),
      }),
      S2nFrame::MaxData(s2n_frame::MaxData {
        maximum_data: s2n_varint(v1),
      }),
      S2nFrame::MaxStreamData(s2n_frame::MaxStreamData {
        stream_id: s2n_varint(v1),
        maximum_stream_data: s2n_varint(v2),
      }),
      S2nFrame::MaxStreams(s2n_frame::MaxStreams {
        stream_type: stype,
        maximum_streams: s2n_varint(slim),
      }),
      S2nFrame::DataBlocked(s2n_frame::DataBlocked {
        data_limit: s2n_varint(v1),
      }),
      S2nFrame::StreamDataBlocked(s2n_frame::StreamDataBlocked {
        stream_id: s2n_varint(v1),
        stream_data_limit: s2n_varint(v2),
      }),
      S2nFrame::StreamsBlocked(s2n_frame::StreamsBlocked {
        stream_type: stype,
        stream_limit: s2n_varint(slim),
      }),
      S2nFrame::NewConnectionId(s2n_frame::NewConnectionId {
        sequence_number: s2n_varint(seq),
        retire_prior_to: s2n_varint(retire),
        connection_id: cid.as_slice(),
        stateless_reset_token: &tok16,
      }),
      S2nFrame::RetireConnectionId(s2n_frame::RetireConnectionId {
        sequence_number: s2n_varint(v1),
      }),
      S2nFrame::PathChallenge(s2n_frame::PathChallenge { data: &path8 }),
      S2nFrame::PathResponse(s2n_frame::PathResponse { data: &path8 }),
      S2nFrame::ConnectionClose(s2n_frame::ConnectionClose {
        error_code: s2n_varint(v1),
        frame_type: Some(s2n_varint(v2)),
        reason: Some(reason.as_slice()),
      }),
      S2nFrame::ConnectionClose(s2n_frame::ConnectionClose {
        error_code: s2n_varint(v1),
        frame_type: None,
        reason: Some(reason.as_slice()),
      }),
      S2nFrame::HandshakeDone(s2n_frame::HandshakeDone),
      S2nFrame::Datagram(s2n_frame::Datagram {
        is_last_frame: rng.bool(),
        data: data.as_slice(),
      }),
    ];

    for sf in s2n_frames {
      let wire = sf.encode_to_vec();
      let (consumed, ours) = decode_frame(&wire)
        .unwrap_or_else(|e| panic!("we refused s2n frame {sf:?} ({wire:02x?}): {e:?}"));
      assert_eq!(consumed, wire.len());
      let mut wire_mut = wire.clone();
      let (theirs, rem) = S2nFrameMut::decode_mut(DecoderBufferMut::new(&mut wire_mut)).unwrap();
      assert!(rem.is_empty());
      assert_frames_match(&ours, &theirs);
    }
  }
}

#[test]
fn frames_random_bytes_differential() {
  let mut rng = Rng::new(0x0102_0304_0506_0708);
  let mut both_ok = 0usize;
  let mut both_err = 0usize;
  let mut ours_ok_theirs_err = 0usize;
  let mut theirs_ok_ours_err = 0usize;

  for _ in 0..2000 {
    let len = 1 + rng.range(24);
    let mut raw = rng.bytes(len);
    // Bias leading byte into frame type space 0x00..=0x35 half the time.
    if rng.bool() {
      raw[0] = (rng.next_u64() % 0x36) as u8;
    }
    let ours = decode_frame(&raw);
    let mut raw_mut = raw.clone();
    let theirs = S2nFrameMut::decode_mut(DecoderBufferMut::new(&mut raw_mut));

    match (ours, theirs) {
      (Ok((consumed, of)), Ok((tf, rem))) => {
        both_ok += 1;
        assert_eq!(
          raw.len() - consumed,
          rem.len(),
          "consumed mismatch on {raw:02x?}"
        );
        assert_frames_match(&of, &tf);
      }
      (Err(_), Err(_)) => {
        both_err += 1;
      }
      (Ok((_, of)), Err(e)) => {
        ours_ok_theirs_err += 1;
        // Classify known RFC-settled differences:
        // (1) CONNECTION_CLOSE with non-UTF-8 reason phrase: RFC 9000 §19.19
        //     says reason phrase SHOULD be UTF-8, not MUST; we accept raw bytes.
        // (2) STREAM / CRYPTO with offset + len == 2^62 - 1 or other edge cases
        //     will surface clearly here if s2n differs.
        let known = matches!(of, Frame::ConnectionClose(c) if c.reason_str().is_none());
        assert!(
          known,
          "unexpected discrepancy: ours accepted {of:?} on {raw:02x?}, s2n rejected with {e:?}"
        );
      }
      (Err(e), Ok((tf, _))) => {
        theirs_ok_ours_err += 1;
        // Classify known RFC-settled differences:
        // (1) s2n-quic-core accepts empty NEW_TOKEN frames in wire decode;
        //     RFC 9000 §19.7 mandates FRAME_ENCODING_ERROR for empty tokens.
        // (2) s2n-quic-core decodes private DC extension frames
        //     (DcStatelessResetTokens, MtuProbingComplete); RFC 9000 §12.4
        //     classifies unnegotiated frame types as FRAME_ENCODING_ERROR.
        let known = matches!(
          &tf,
          S2nFrame::NewToken(nt) if nt.token.is_empty()
        ) || matches!(
          &tf,
          S2nFrame::DcStatelessResetTokens(_) | S2nFrame::MtuProbingComplete(_)
        );
        assert!(
          known,
          "unexpected discrepancy: s2n accepted {tf:?} on {raw:02x?}, ours rejected with {e:?}"
        );
      }
    }
  }
  assert!(both_ok > 0 && both_err > 0);
  let _ = (ours_ok_theirs_err, theirs_ok_ours_err);
}

// ── 4. Transport Parameters Differential (Ours -> Theirs & Theirs -> Ours) ───

fn assert_client_tp_match(ours: &TransportParameters, theirs: &ClientTransportParameters) {
  assert_eq!(ours.max_idle_timeout(), theirs.max_idle_timeout.as_u64());
  assert_eq!(
    ours.max_udp_payload_size(),
    theirs.max_udp_payload_size.as_u64()
  );
  assert_eq!(ours.initial_max_data(), theirs.initial_max_data.as_u64());
  assert_eq!(
    ours.initial_max_stream_data_bidi_local(),
    theirs.initial_max_stream_data_bidi_local.as_u64()
  );
  assert_eq!(
    ours.initial_max_stream_data_bidi_remote(),
    theirs.initial_max_stream_data_bidi_remote.as_u64()
  );
  assert_eq!(
    ours.initial_max_stream_data_uni(),
    theirs.initial_max_stream_data_uni.as_u64()
  );
  assert_eq!(
    ours.initial_max_streams_bidi(),
    theirs.initial_max_streams_bidi.as_u64()
  );
  assert_eq!(
    ours.initial_max_streams_uni(),
    theirs.initial_max_streams_uni.as_u64()
  );
  assert_eq!(ours.ack_delay_exponent(), theirs.ack_delay_exponent.as_u8());
  assert_eq!(
    u64::from(ours.max_ack_delay()),
    theirs.max_ack_delay.as_u64()
  );
  assert_eq!(
    ours.disable_active_migration(),
    theirs.migration_support == MigrationSupport::Disabled
  );
  assert_eq!(
    ours.active_connection_id_limit(),
    theirs.active_connection_id_limit.as_u64()
  );
  assert_eq!(
    ours
      .initial_source_connection_id()
      .map(|c| c.as_bytes().to_vec()),
    theirs
      .initial_source_connection_id
      .as_ref()
      .map(|c| c.as_bytes().to_vec())
  );
  assert_eq!(
    ours.max_datagram_frame_size().unwrap_or(0),
    theirs.max_datagram_frame_size.as_u64()
  );
}

fn assert_server_tp_match(ours: &TransportParameters, theirs: &ServerTransportParameters) {
  assert_eq!(ours.max_idle_timeout(), theirs.max_idle_timeout.as_u64());
  assert_eq!(
    ours.max_udp_payload_size(),
    theirs.max_udp_payload_size.as_u64()
  );
  assert_eq!(ours.initial_max_data(), theirs.initial_max_data.as_u64());
  assert_eq!(
    ours.initial_max_stream_data_bidi_local(),
    theirs.initial_max_stream_data_bidi_local.as_u64()
  );
  assert_eq!(
    ours.initial_max_stream_data_bidi_remote(),
    theirs.initial_max_stream_data_bidi_remote.as_u64()
  );
  assert_eq!(
    ours.initial_max_stream_data_uni(),
    theirs.initial_max_stream_data_uni.as_u64()
  );
  assert_eq!(
    ours.initial_max_streams_bidi(),
    theirs.initial_max_streams_bidi.as_u64()
  );
  assert_eq!(
    ours.initial_max_streams_uni(),
    theirs.initial_max_streams_uni.as_u64()
  );
  assert_eq!(ours.ack_delay_exponent(), theirs.ack_delay_exponent.as_u8());
  assert_eq!(
    u64::from(ours.max_ack_delay()),
    theirs.max_ack_delay.as_u64()
  );
  assert_eq!(
    ours.disable_active_migration(),
    theirs.migration_support == MigrationSupport::Disabled
  );
  assert_eq!(
    ours.active_connection_id_limit(),
    theirs.active_connection_id_limit.as_u64()
  );
  assert_eq!(
    ours
      .initial_source_connection_id()
      .map(|c| c.as_bytes().to_vec()),
    theirs
      .initial_source_connection_id
      .as_ref()
      .map(|c| c.as_bytes().to_vec())
  );
  assert_eq!(
    ours
      .original_destination_connection_id()
      .map(|c| c.as_bytes().to_vec()),
    theirs
      .original_destination_connection_id
      .as_ref()
      .map(|c| c.as_bytes().to_vec())
  );
  assert_eq!(
    ours
      .retry_source_connection_id()
      .map(|c| c.as_bytes().to_vec()),
    theirs
      .retry_source_connection_id
      .as_ref()
      .map(|c| c.as_bytes().to_vec())
  );
  assert_eq!(
    ours.stateless_reset_token().copied(),
    theirs.stateless_reset_token.map(S2nResetToken::into_inner)
  );
  assert_eq!(
    ours.max_datagram_frame_size().unwrap_or(0),
    theirs.max_datagram_frame_size.as_u64()
  );
  match (ours.preferred_address(), theirs.preferred_address.as_ref()) {
    (None, None) => {}
    (Some(a), Some(b)) => {
      assert_eq!(a.cid().as_bytes(), b.connection_id.as_bytes());
      assert_eq!(
        a.stateless_reset_token(),
        &b.stateless_reset_token.into_inner()
      );
      let our_v4 =
        (*a.ipv4().ip() != Ipv4Addr::UNSPECIFIED || a.ipv4().port() != 0).then_some(a.ipv4());
      let their_v4 = b.ipv4_address.map(|s| {
        let bytes = s.as_bytes();
        SocketAddrV4::new(
          Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]),
          s.port(),
        )
      });
      assert_eq!(our_v4, their_v4);
      let our_v6 =
        (*a.ipv6().ip() != Ipv6Addr::UNSPECIFIED || a.ipv6().port() != 0).then_some(a.ipv6());
      let their_v6 = b.ipv6_address.map(|s| {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&s.as_bytes()[..16]);
        SocketAddrV6::new(Ipv6Addr::from(octets), s.port(), 0, 0)
      });
      assert_eq!(our_v6, their_v6);
    }
    (l, r) => panic!("preferred_address mismatch: ours={l:?} theirs={r:?}"),
  }
}

#[test]
fn transport_params_ours_decoded_by_theirs() {
  let mut rng = Rng::new(0xfeed_face_0123_4567);
  let mut wire = [0u8; 512];

  for _ in 0..100 {
    // Note: s2n-quic-core enforces `max_udp_payload_size <= 65527` and
    // `original_destination_connection_id.len() >= 8` (InitialId min len per RFC 9000 §7.2);
    // both boundaries are tested explicitly in `transport_params_discrepancies`.
    let max_udp = 1200 + (rng.next_u64() % (65_527 - 1200 + 1));
    let cid_lim = 2 + (rng.next_u64() % 64);
    let ade = (rng.next_u64() % 21) as u8;
    let mad = (rng.next_u64() % 16_384) as u16;
    let seed = rng.next_u64();

    let mut client_tp = TransportParameters::new()
      .with_max_idle_timeout(rng.varint())
      .unwrap()
      .with_max_udp_payload_size(max_udp)
      .unwrap()
      .with_initial_max_data(rng.varint())
      .unwrap()
      .with_initial_max_stream_data_bidi_local(rng.varint())
      .unwrap()
      .with_initial_max_stream_data_bidi_remote(rng.varint())
      .unwrap()
      .with_initial_max_stream_data_uni(rng.varint())
      .unwrap()
      .with_initial_max_streams_bidi(rng.varint().min(MAX_STREAMS_LIMIT))
      .unwrap()
      .with_initial_max_streams_uni(rng.varint().min(MAX_STREAMS_LIMIT))
      .unwrap()
      .with_ack_delay_exponent(ade)
      .unwrap()
      .with_max_ack_delay(mad)
      .unwrap()
      .with_disable_active_migration(rng.bool())
      .with_active_connection_id_limit(cid_lim)
      .unwrap()
      .with_initial_source_connection_id(rng.bool().then(|| rng.cid(1, 20)))
      .with_max_datagram_frame_size(rng.bool().then(|| rng.varint()))
      .unwrap();

    let n = transport_params::encode(&client_tp, EndpointRole::Client, seed, &mut wire).unwrap();
    let (theirs, rem) =
      ClientTransportParameters::decode(DecoderBuffer::new(&wire[..n])).expect("s2n client TP");
    assert!(rem.is_empty());
    assert_client_tp_match(&client_tp, &theirs);

    // Server role with server-only parameters.
    let pref = rng.bool().then(|| {
      let v4 = SocketAddrV4::new(
        Ipv4Addr::from(rng.array::<4>()),
        1 + (rng.next_u64() as u16 % 60_000),
      );
      let v6 = SocketAddrV6::new(
        Ipv6Addr::from(rng.array::<16>()),
        1 + (rng.next_u64() as u16 % 60_000),
        0,
        0,
      );
      PreferredAddress::new(v4, v6, rng.cid(1, 20), rng.array::<16>()).unwrap()
    });
    client_tp = client_tp
      .with_original_destination_connection_id(rng.bool().then(|| rng.cid(8, 20)))
      .with_stateless_reset_token(rng.bool().then(|| rng.array::<16>()))
      .with_preferred_address(pref)
      .with_retry_source_connection_id(rng.bool().then(|| rng.cid(LocalId::MIN_LEN, 20)));

    let n = transport_params::encode(&client_tp, EndpointRole::Server, seed, &mut wire).unwrap();
    let (theirs, rem) =
      ServerTransportParameters::decode(DecoderBuffer::new(&wire[..n])).expect("s2n server TP");
    assert!(rem.is_empty());
    assert_server_tp_match(&client_tp, &theirs);
  }
}

#[test]
fn transport_params_theirs_decoded_by_ours() {
  let mut rng = Rng::new(0x9988_7766_5544_3322);

  for _ in 0..100 {
    let ctp = ClientTransportParameters {
      max_idle_timeout: MaxIdleTimeout::new(s2n_varint(rng.varint())).unwrap(),
      max_udp_payload_size: MaxUdpPayloadSize::new(s2n_varint(
        1200 + rng.next_u64() % (65_527 - 1200 + 1),
      ))
      .unwrap(),
      initial_max_data: InitialMaxData::new(s2n_varint(rng.varint())).unwrap(),
      initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(s2n_varint(
        rng.varint(),
      ))
      .unwrap(),
      initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(s2n_varint(
        rng.varint(),
      ))
      .unwrap(),
      initial_max_stream_data_uni: InitialMaxStreamDataUni::new(s2n_varint(rng.varint())).unwrap(),
      initial_max_streams_bidi: InitialMaxStreamsBidi::new(s2n_varint(
        rng.varint().min(MAX_STREAMS_LIMIT),
      ))
      .unwrap(),
      initial_max_streams_uni: InitialMaxStreamsUni::new(s2n_varint(
        rng.varint().min(MAX_STREAMS_LIMIT),
      ))
      .unwrap(),
      ack_delay_exponent: AckDelayExponent::new((rng.next_u64() % 21) as u8).unwrap(),
      max_ack_delay: MaxAckDelay::new(s2n_varint(rng.next_u64() % 16_384)).unwrap(),
      migration_support: if rng.bool() {
        MigrationSupport::Disabled
      } else {
        MigrationSupport::Enabled
      },
      active_connection_id_limit: ActiveConnectionIdLimit::new(s2n_varint(2 + rng.next_u64() % 64))
        .unwrap(),
      initial_source_connection_id: rng.bool().then(|| {
        let bytes = rng.bytes_in(1, 20);
        InitialSourceConnectionId::new(UnboundedId::try_from_bytes(&bytes).unwrap()).unwrap()
      }),
      max_datagram_frame_size: MaxDatagramFrameSize::new(s2n_varint(rng.varint())).unwrap(),
      ..Default::default()
    };

    let wire = ctp.encode_to_vec();
    let ours = transport_params::decode(&wire, EndpointRole::Client).expect("our client TP");
    assert_client_tp_match(&ours, &ctp);

    // Server role
    let stp = ServerTransportParameters {
      max_idle_timeout: ctp.max_idle_timeout,
      max_udp_payload_size: ctp.max_udp_payload_size,
      initial_max_data: ctp.initial_max_data,
      initial_max_stream_data_bidi_local: ctp.initial_max_stream_data_bidi_local,
      initial_max_stream_data_bidi_remote: ctp.initial_max_stream_data_bidi_remote,
      initial_max_stream_data_uni: ctp.initial_max_stream_data_uni,
      initial_max_streams_bidi: ctp.initial_max_streams_bidi,
      initial_max_streams_uni: ctp.initial_max_streams_uni,
      ack_delay_exponent: ctp.ack_delay_exponent,
      max_ack_delay: ctp.max_ack_delay,
      migration_support: ctp.migration_support,
      active_connection_id_limit: ctp.active_connection_id_limit,
      initial_source_connection_id: ctp.initial_source_connection_id,
      max_datagram_frame_size: ctp.max_datagram_frame_size,
      original_destination_connection_id: rng.bool().then(|| {
        let bytes = rng.bytes_in(8, 13);
        OriginalDestinationConnectionId::new(InitialId::try_from_bytes(&bytes).unwrap()).unwrap()
      }),
      stateless_reset_token: rng.bool().then(|| S2nResetToken::from(rng.array::<16>())),
      retry_source_connection_id: rng.bool().then(|| {
        let bytes = rng.bytes_in(LocalId::MIN_LEN, 21 - LocalId::MIN_LEN);
        RetrySourceConnectionId::new(LocalId::try_from_bytes(&bytes).unwrap()).unwrap()
      }),
      preferred_address: rng.bool().then(|| {
        let v4 = SocketAddrV4::new(
          Ipv4Addr::from(rng.array::<4>()),
          1 + (rng.next_u64() as u16 % 60_000),
        );
        let v6 = SocketAddrV6::new(
          Ipv6Addr::from(rng.array::<16>()),
          1 + (rng.next_u64() as u16 % 60_000),
          0,
          0,
        );
        let cid_bytes = rng.bytes_in(1, 20);
        S2nPreferredAddress {
          ipv4_address: Some(S2nV4::from(v4)),
          ipv6_address: Some(S2nV6::from(v6)),
          connection_id: UnboundedId::try_from_bytes(&cid_bytes).unwrap(),
          stateless_reset_token: S2nResetToken::from(rng.array::<16>()),
        }
      }),
      ..Default::default()
    };

    let wire = stp.encode_to_vec();
    let ours = transport_params::decode(&wire, EndpointRole::Server).expect("our server TP");
    assert_server_tp_match(&ours, &stp);
  }
}

// ── 5. Explicit RFC-Settled Discrepancy Verification ─────────────────────────

#[test]
fn transport_params_structured_random_differential() {
  let mut rng = Rng::new(0x3141_5926_5358_9793);
  let mut both_ok = 0usize;
  let mut both_err = 0usize;

  for i in 0..400 {
    let role = if (i & 1) == 0 {
      EndpointRole::Client
    } else {
      EndpointRole::Server
    };
    let count = rng.range(6);
    let mut wire = Vec::new();
    let mut has_dup_unknown = false;
    let mut has_oversize_udp = false;
    let mut has_short_odcid = false;
    let mut has_short_rscid = false;
    let mut has_pref = false;
    let mut has_zero_iscid = false;
    let mut seen_unknown = Vec::new();

    for _ in 0..count {
      let id: u64 = match rng.range(5) {
        // Known RFC 9000 §18.2 IDs 0x00..=0x10
        0..=2 => rng.range(17) as u64,
        // RFC 9221 max_datagram_frame_size (0x20)
        3 => 0x20,
        // RFC 9000 §18.1 reserved ID (31 * N + 27)
        _ => {
          let n = rng.next_u64() % 8;
          31 * n + 27
        }
      };

      let value: Vec<u8> = match id {
        0x00 => {
          let v = rng.bytes_in(0, 21);
          if v.len() < 8 {
            has_short_odcid = true;
          }
          v
        }
        0x0f => {
          let v = rng.bytes_in(0, 21);
          if v.is_empty() {
            has_zero_iscid = true;
          }
          v
        }
        0x10 => {
          let v = rng.bytes_in(0, 21);
          if v.len() < LocalId::MIN_LEN {
            has_short_rscid = true;
          }
          v
        }
        0x02 => rng.bytes_in(15, 3),
        0x03 => {
          let v = if rng.bool() {
            1200 + (rng.next_u64() % 70_000)
          } else {
            rng.next_u64() % 1300
          };
          if v > 65_527 {
            has_oversize_udp = true;
          }
          let mut b = [0u8; 8];
          let n = varint::encode(v, &mut b).unwrap();
          b[..n].to_vec()
        }
        0x0c => {
          if rng.bool() {
            Vec::new()
          } else {
            vec![0]
          }
        }
        0x0d => {
          has_pref = true;
          let cid_len = 1 + rng.range(20);
          let mut v = Vec::with_capacity(41 + cid_len);
          v.extend_from_slice(&[192, 0, 2, 1]);
          v.extend_from_slice(&443u16.to_be_bytes());
          v.extend_from_slice(&[0u8; 18]);
          v.push(cid_len as u8);
          v.extend_from_slice(&rng.bytes(cid_len));
          v.extend_from_slice(&rng.array::<16>());
          v
        }
        0x01 | 0x04..=0x0b | 0x0e | 0x20 => {
          let val = rng.varint();
          let mut b = [0u8; 8];
          let n = varint::encode(val, &mut b).unwrap();
          b[..n].to_vec()
        }
        _ => {
          if seen_unknown.contains(&id) {
            has_dup_unknown = true;
          } else {
            seen_unknown.push(id);
          }
          rng.bytes_in(0, 8)
        }
      };

      let mut hdr = [0u8; 16];
      let n1 = varint::encode(id, &mut hdr).unwrap();
      let n2 = varint::encode(value.len() as u64, &mut hdr[n1..]).unwrap();
      wire.extend_from_slice(&hdr[..n1 + n2]);
      wire.extend_from_slice(&value);
    }

    let ours = transport_params::decode(&wire, role);
    match role {
      EndpointRole::Client => {
        let theirs = ClientTransportParameters::decode(DecoderBuffer::new(&wire));
        match (ours, theirs) {
          (Ok(o), Ok((t, rem))) => {
            assert!(rem.is_empty());
            both_ok += 1;
            assert_client_tp_match(&o, &t);
          }
          (Err(_), Err(_)) => {
            both_err += 1;
          }
          (Ok(o), Err(e)) => {
            assert!(
              has_oversize_udp,
              "unexpected client TP discrepancy: ours={o:?}, s2n err={e:?}, wire={wire:02x?}"
            );
          }
          (Err(e), Ok((t, _))) => {
            assert!(
              has_dup_unknown,
              "unexpected client TP discrepancy: ours err={e:?}, s2n={t:?}, wire={wire:02x?}"
            );
          }
        }
      }
      EndpointRole::Server => {
        let theirs = ServerTransportParameters::decode(DecoderBuffer::new(&wire));
        match (ours, theirs) {
          (Ok(o), Ok((t, rem))) => {
            assert!(rem.is_empty());
            both_ok += 1;
            assert_server_tp_match(&o, &t);
          }
          (Err(_), Err(_)) => {
            both_err += 1;
          }
          (Ok(o), Err(e)) => {
            assert!(
              has_oversize_udp || has_short_odcid || has_short_rscid,
              "unexpected server TP discrepancy: ours={o:?}, s2n err={e:?}, wire={wire:02x?}"
            );
          }
          (Err(e), Ok((t, _))) => {
            assert!(
              has_dup_unknown || (has_pref && has_zero_iscid),
              "unexpected server TP discrepancy: ours err={e:?}, s2n={t:?}, wire={wire:02x?}"
            );
          }
        }
      }
    }
  }

  assert!(both_ok > 0 && both_err > 0);
}

#[test]
fn document_rfc_settled_discrepancies() {
  // Discrepancy 1: NEW_TOKEN with empty token.
  // RFC 9000 §19.7 mandates FRAME_ENCODING_ERROR for an empty Token field.
  // quic-proto rejects; s2n-quic-core accepts in wire decode.
  let empty_new_token = [0x07, 0x00];
  assert!(decode_frame(&empty_new_token).is_err());
  let mut tmp = empty_new_token;
  let (s2n_nt, rem) =
    S2nFrameMut::decode_mut(DecoderBufferMut::new(&mut tmp)).expect("s2n accepts empty NEW_TOKEN");
  assert!(rem.is_empty());
  assert!(matches!(s2n_nt, S2nFrame::NewToken(nt) if nt.token.is_empty()));

  // Discrepancy 2: Version Negotiation CID length > 20 octets.
  // RFC 8999 §6 and RFC 9000 §17.2.1 define 8-bit CID length fields (0..=255)
  // and state that version-specific CID length rules must not apply to VN.
  // quic-proto accepts up to 255 octets; s2n-quic-core rejects > 20 octets.
  let vn_dcid = [0x11u8; 25];
  let vn_scid = [0x22u8; 25];
  let vn_hdr = VersionNegotiationHeader::new(&vn_dcid, &vn_scid, &[VERSION_1]);
  let mut vn_wire = vec![0u8; vn_hdr.encoded_len().unwrap()];
  vn_hdr.encode(&mut vn_wire).unwrap();
  let (consumed, pkt) = decode_packet(&vn_wire, 0).expect("quic-proto accepts 25-byte VN CIDs");
  assert_eq!(consumed, vn_wire.len());
  assert!(matches!(pkt, ProtectedPacket::VersionNegotiation(_)));
  let (addr, ()) = dummy_conn_info();
  let info = ConnectionInfo::new(&addr);
  let validator = FixedLenValidator(0);
  assert!(
    S2nProtectedPacket::decode(DecoderBufferMut::new(&mut vn_wire), &info, &validator).is_err(),
    "s2n rejects VN CIDs longer than 20 octets"
  );

  // Discrepancy 3: retry_source_connection_id shorter than 4 octets (0..=3).
  // RFC 9000 §17.2 and §18.2 permit Source Connection IDs of 0..=20 octets.
  // quic-proto accepts 0..=20; s2n-quic-core parses into LocalId (MIN_LEN = 4).
  for rscid in [&[][..], &[0xaa, 0xbb, 0xcc][..]] {
    let mut wire = vec![0x10, rscid.len() as u8];
    wire.extend_from_slice(rscid);
    let parsed = transport_params::decode(&wire, EndpointRole::Server)
      .expect("quic-proto accepts short RSCID");
    assert_eq!(
      parsed.retry_source_connection_id().unwrap().as_bytes(),
      rscid
    );
    assert!(
      ServerTransportParameters::decode(DecoderBuffer::new(&wire)).is_err(),
      "s2n rejects retry_source_connection_id of len {}",
      rscid.len()
    );
  }

  // Discrepancy 4: original_destination_connection_id shorter than 8 octets.
  // RFC 9000 §18.2 defines the parameter as a connection ID (0..=20 octets) and
  // defers authentication against the client's first Initial DCID (§7.2 >= 8)
  // to §7.3. quic-proto accepts 0..=20 in the wire codec; s2n-quic-core parses
  // into InitialId (MIN_LEN = 8) and rejects at decode time.
  let short_odcid = [0x00, 0x04, 1, 2, 3, 4];
  let parsed = transport_params::decode(&short_odcid, EndpointRole::Server)
    .expect("quic-proto accepts 4-byte ODCID at wire layer");
  assert_eq!(
    parsed
      .original_destination_connection_id()
      .unwrap()
      .as_bytes(),
    &[1, 2, 3, 4]
  );
  assert!(
    ServerTransportParameters::decode(DecoderBuffer::new(&short_odcid)).is_err(),
    "s2n rejects ODCID shorter than 8 octets"
  );

  // Discrepancy 5: Duplicate unknown transport parameter.
  // RFC 9000 §7.4 states endpoints must not duplicate any parameter and should
  // treat duplicates as TRANSPORT_PARAMETER_ERROR.
  let dup_unknown_tp = [0x1b, 0x00, 0x1b, 0x00];
  assert!(transport_params::decode(&dup_unknown_tp, EndpointRole::Client).is_err());
  assert!(
    ClientTransportParameters::decode(DecoderBuffer::new(&dup_unknown_tp)).is_ok(),
    "s2n skips duplicate unknown transport parameters without error"
  );

  // Discrepancy 6: max_udp_payload_size > 65527.
  // RFC 9000 §18.2 sets default 65527 and specifies only that values below 1200
  // are invalid; it defines no rejection ceiling above 65527.
  let big_udp = [0x03, 0x04, 0x80, 0x01, 0x00, 0x00]; // 65536
  assert_eq!(
    transport_params::decode(&big_udp, EndpointRole::Client)
      .unwrap()
      .max_udp_payload_size(),
    65_536
  );
  assert!(
    ClientTransportParameters::decode(DecoderBuffer::new(&big_udp)).is_err(),
    "s2n caps max_udp_payload_size at 65527"
  );

  // Discrepancy 7: Server preferred_address with zero-length initial_source_connection_id.
  // RFC 9000 §18.2 forbids a server with a zero-length connection ID from
  // advertising a preferred_address (TRANSPORT_PARAMETER_ERROR).
  let mut pref_and_zero_scid = vec![0x0d, 42];
  pref_and_zero_scid.extend_from_slice(&[192, 0, 2, 1]);
  pref_and_zero_scid.extend_from_slice(&443u16.to_be_bytes());
  pref_and_zero_scid.extend_from_slice(&[0u8; 18]);
  pref_and_zero_scid.push(1);
  pref_and_zero_scid.push(0xaa);
  pref_and_zero_scid.extend_from_slice(&[0xbb; 16]);
  pref_and_zero_scid.extend_from_slice(&[0x0f, 0x00]);
  assert!(transport_params::decode(&pref_and_zero_scid, EndpointRole::Server).is_err());
  assert!(
    ServerTransportParameters::decode(DecoderBuffer::new(&pref_and_zero_scid)).is_ok(),
    "s2n defers preferred_address + zero-length ISCID check past wire decode"
  );

  // Non-UTF-8 CONNECTION_CLOSE reason phrase (RFC 9000 §19.19 SHOULD be UTF-8).
  // Verify quic-proto accepts arbitrary bytes and check s2n behavior.
  let non_utf8_close = [0x1c, 0x00, 0x00, 0x02, 0xff, 0xfe];
  let (_, f) = decode_frame(&non_utf8_close).expect("quic-proto accepts non-UTF-8 reason");
  assert!(
    matches!(f, Frame::ConnectionClose(c) if c.reason() == [0xff, 0xfe] && c.reason_str().is_none())
  );
  let mut tmp = non_utf8_close;
  assert!(
    S2nFrameMut::decode_mut(DecoderBufferMut::new(&mut tmp)).is_ok(),
    "s2n also accepts non-UTF-8 CONNECTION_CLOSE reason bytes"
  );
}
