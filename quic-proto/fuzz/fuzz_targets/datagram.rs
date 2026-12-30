//! Fuzz target: coalesced QUIC datagram decoding, Step-2 unprotection, and
//! re-encoding of every successfully decoded packet header.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quic_proto::{
  EncodedPacketNumber, InitialHeader, LongHeader, LongHeaderKind, MAX_CID_LEN, ProtectedPacket,
  RetryHeader, ShortHeader, VersionNegotiationHeader, packet::decode_datagram,
};

fuzz_target!(|data: &[u8]| {
  let Some((&sel, datagram)) = data.split_first() else {
    return;
  };
  let local_cid_len = usize::from(sel) % (MAX_CID_LEN + 1);

  for item in decode_datagram(datagram, local_cid_len) {
    let Ok(pkt) = item else {
      break;
    };
    let _ = pkt.hp_sample();
    let _ = pkt.fixed_bit();
    let _ = pkt.version();

    match pkt {
      ProtectedPacket::Initial(init) => {
        if let Ok(unprot) = pkt.decode_unprotected(init.raw()) {
          let hdr = InitialHeader::new(
            init.dcid(),
            init.scid(),
            init.token(),
            unprot.payload().len(),
            EncodedPacketNumber::new(unprot.pn_len(), unprot.truncated_pn()),
          )
          .with_fixed_bit(unprot.fixed_bit())
          .with_reserved_bits(unprot.reserved_bits());
          let needed = hdr
            .encoded_len()
            .expect("decoded Initial header must be encodable");
          let mut buf = vec![0u8; needed];
          let w = hdr.encode(&mut buf).expect("re-encode Initial header");
          assert_eq!(w.len(), needed);
        }
      }
      ProtectedPacket::ZeroRtt(long) | ProtectedPacket::Handshake(long) => {
        let kind = if pkt.is_zero_rtt() {
          LongHeaderKind::ZeroRtt
        } else {
          LongHeaderKind::Handshake
        };
        if let Ok(unprot) = pkt.decode_unprotected(long.raw()) {
          let hdr = LongHeader::new(
            kind,
            long.dcid(),
            long.scid(),
            unprot.payload().len(),
            EncodedPacketNumber::new(unprot.pn_len(), unprot.truncated_pn()),
          )
          .with_fixed_bit(unprot.fixed_bit())
          .with_reserved_bits(unprot.reserved_bits());
          let needed = hdr
            .encoded_len()
            .expect("decoded Long header must be encodable");
          let mut buf = vec![0u8; needed];
          let w = hdr.encode(&mut buf).expect("re-encode Long header");
          assert_eq!(w.len(), needed);
        }
      }
      ProtectedPacket::Short(short) => {
        if let Ok(unprot) = pkt.decode_unprotected(short.raw()) {
          let hdr = ShortHeader::new(
            short.dcid(),
            unprot.spin_bit().unwrap(),
            unprot.key_phase().unwrap(),
            EncodedPacketNumber::new(unprot.pn_len(), unprot.truncated_pn()),
          )
          .with_fixed_bit(unprot.fixed_bit())
          .with_reserved_bits(unprot.reserved_bits());
          let needed = hdr.encoded_len();
          let mut buf = vec![0u8; needed];
          let w = hdr.encode(&mut buf).expect("re-encode Short header");
          assert_eq!(w.len(), needed);
          assert_eq!(&buf[..w.len()], &short.raw()[..w.len()]);
        }
      }
      ProtectedPacket::Retry(retry) => {
        let hdr = RetryHeader::new(
          retry.dcid(),
          retry.scid(),
          retry.token(),
          *retry.integrity_tag(),
        )
        .with_unused_bits(retry.unused_bits())
        .with_fixed_bit(retry.fixed_bit());
        let needed = hdr.encoded_len().expect("decoded Retry must be encodable");
        let mut buf = vec![0u8; needed];
        let n = hdr.encode(&mut buf).expect("re-encode Retry");
        assert_eq!(&buf[..n], retry.raw());
      }
      ProtectedPacket::VersionNegotiation(vn) => {
        let versions: Vec<u32> = vn.supported_versions().collect();
        let hdr = VersionNegotiationHeader::new(vn.dcid(), vn.scid(), &versions)
          .with_unused_bits(vn.unused_bits());
        let needed = hdr.encoded_len().expect("decoded VN must be encodable");
        let mut buf = vec![0u8; needed];
        let n = hdr.encode(&mut buf).expect("re-encode VN");
        assert_eq!(&buf[..n], vn.raw());
      }
      ProtectedPacket::UnknownVersion(_) => {}
    }
  }
});
