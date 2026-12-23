//! Test-only: formats a value into a fixed buffer, and says whether a marker
//! shows in what it printed.
//!
//! The `Debug` redaction tests share it. It allocates nothing, so they run on
//! the bare `no_std` tier with the rest of the crate's tests, where there is no
//! `String` to format into.

use core::fmt::{Debug, Write};

/// What one rendering may hold. A pretty-printed connection is a little over a
/// kilobyte, and a pretty-printed byte slice costs about nine bytes a byte.
const CAPACITY: usize = 8192;

/// A value's rendering, written into a fixed buffer.
pub(crate) struct Rendered {
  bytes: [u8; CAPACITY],
  len: usize,
}

impl Rendered {
  /// `args`, formatted. A rendering that outgrows the buffer panics, which a
  /// test reads as a fixture that is too large.
  pub(crate) fn new(args: core::fmt::Arguments<'_>) -> Self {
    let mut out = Self {
      bytes: [0; CAPACITY],
      len: 0,
    };
    core::fmt::write(&mut out, args).expect("the rendering fits the fixed buffer");
    out
  }

  /// `value`'s compact `Debug`.
  pub(crate) fn debug<T: Debug + ?Sized>(value: &T) -> Self {
    Self::new(format_args!("{value:?}"))
  }

  /// The rendering as text.
  pub(crate) fn as_str(&self) -> &str {
    core::str::from_utf8(&self.bytes[..self.len]).expect("a rendering is UTF-8")
  }

  /// This rendering with its whitespace removed. A decimal list is found in it
  /// whether `{:?}` wrote the list on one line or `{:#?}` wrote one element to a
  /// line.
  fn squeezed(&self) -> Self {
    let mut out = Self {
      bytes: [0; CAPACITY],
      len: 0,
    };
    for ch in self.as_str().chars().filter(|ch| !ch.is_whitespace()) {
      out
        .write_char(ch)
        .expect("a rendering without its whitespace fits the buffer it fit in");
    }
    out
  }
}

impl Write for Rendered {
  fn write_str(&mut self, s: &str) -> core::fmt::Result {
    let end = self.len + s.len();
    self
      .bytes
      .get_mut(self.len..end)
      .ok_or(core::fmt::Error)?
      .copy_from_slice(s.as_bytes());
    self.len = end;
    Ok(())
  }
}

/// Whether `value`'s compact or pretty `Debug` shows `marker`: as the text, or
/// as the decimal list a derived `Debug` of the marker's bytes prints
/// (`[72, 79, ...]`).
pub(crate) fn shows<T: Debug + ?Sized>(value: &T, marker: &str) -> bool {
  let list = Rendered::debug(marker.as_bytes()).squeezed();
  let list = list.as_str().trim_start_matches('[').trim_end_matches(']');
  let renderings = [
    Rendered::debug(value),
    Rendered::new(format_args!("{value:#?}")),
  ];
  renderings
    .iter()
    .any(|shown| shown.as_str().contains(marker) || shown.squeezed().as_str().contains(list))
}

/// Whether `needle` occurs in `haystack`. `needle` is never empty.
pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
  haystack
    .windows(needle.len())
    .any(|window| window == needle)
}

/// The whole redaction check, for one value and the input its markers came
/// from.
///
/// For each marker: the input holds it, so the marker is there to be found; a
/// derived `Debug` of the input would show it, so this check can see it when it
/// is there; and `value`'s `Debug`, compact and pretty, does not show it.
#[track_caller]
pub(crate) fn assert_withholds_all<T: Debug + ?Sized>(value: &T, input: &[u8], markers: &[&str]) {
  for &marker in markers {
    assert!(
      contains(input, marker.as_bytes()),
      "{marker} is not in the input"
    );
    assert!(
      shows(input, marker),
      "{marker} is in the input and the check cannot see it"
    );
    assert!(
      !shows(value, marker),
      "{marker} is in the Debug output: {value:?}"
    );
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    BareBuffers, BareConnection, BareHpackBuffers, BareRxBuffers, BareTxBuffers, Client,
    DEFAULT_MAX_FRAME_SIZE, DataItem, Event, Flags, GoAwayItem, H2Error, HeaderField,
    HeaderFieldItem, InboundItem, Limits, PingEvent, RawFrame, StreamId, StreamSlot, Transmit,
    frame::{
      ContinuationFrame, DataFrame, GoAwayFrame, HeadersFrame, PingFrame, PriorityUpdateFrame,
      PushPromiseFrame, SettingsFrame, UnknownFrame,
    },
    hpack::{Decoder, DynamicTable, Encoder, EntryMeta, IndexingPolicy},
  };

  // The check has to be able to fail. It sees a marker printed as text, printed
  // as the decimal list a derived `Debug` of its bytes writes, and printed in the
  // pretty form alone as either; and it does not see one that is not there.
  #[test]
  fn the_probe_sees_a_marker_in_either_spelling_and_in_either_mode() {
    struct PrettyText;

    impl Debug for PrettyText {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if f.alternate() { "MARKER-1" } else { "fine" })
      }
    }

    struct PrettyList;

    impl Debug for PrettyList {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
          Debug::fmt(b"MARKER-1".as_slice(), f)
        } else {
          f.write_str("fine")
        }
      }
    }

    assert!(shows("xx MARKER-1 xx", "MARKER-1"));
    assert!(shows(b"xx MARKER-1 xx".as_slice(), "MARKER-1"));
    assert!(shows(&PrettyText, "MARKER-1"));
    assert!(shows(&PrettyList, "MARKER-1"));
    assert!(!shows("something else", "MARKER-1"));
    assert!(!shows(&[1u8, 2, 3], "MARKER-1"));
  }

  #[test]
  fn debug_redaction_covers_all_public_hpack_frame_and_event_types() {
    let sid1 = StreamId::new(1).expect("sid1");
    let sid2 = StreamId::new(2).expect("sid2");

    // HPACK HeaderField, DynamicTable, Encoder, Decoder.
    let name = b"x-secret-name";
    let val = b"Bearer TOPSECRET-TOKEN-99";
    let hf = HeaderField::never_indexed(name, val);
    assert_withholds_all(&hf, name, &["x-secret-name"]);
    assert_withholds_all(&hf, val, &["TOPSECRET-TOKEN-99"]);

    let mut tbl_bytes = [0u8; 512];
    let mut tbl_meta = [EntryMeta::default(); 16];
    let mut table = DynamicTable::from_buffers(512, &mut tbl_bytes, &mut tbl_meta).expect("table");
    table.insert(name, val).expect("insert");
    assert_withholds_all(&table, name, &["x-secret-name"]);
    assert_withholds_all(&table, val, &["TOPSECRET-TOKEN-99"]);

    let mut enc_bytes = [0u8; 512];
    let mut enc_meta = [EntryMeta::default(); 16];
    let mut enc = Encoder::from_buffers(512, &mut enc_bytes, &mut enc_meta).expect("enc");
    let mut block = [0u8; 128];
    let n = enc
      .encode_field(name, val, IndexingPolicy::Index, &mut block)
      .expect("encode");
    assert_withholds_all(&enc, name, &["x-secret-name"]);
    assert_withholds_all(&enc, val, &["TOPSECRET-TOKEN-99"]);

    let mut dec_bytes = [0u8; 4096];
    let mut dec_meta = [EntryMeta::default(); 128];
    let mut dec = Decoder::from_buffers(4096, &mut dec_bytes, &mut dec_meta).expect("dec");
    let mut scratch = [0u8; 256];
    let mut saw_field = false;
    dec
      .decode_into(&block[..n], &mut scratch, |f| {
        assert_withholds_all(&f, val, &["TOPSECRET-TOKEN-99"]);
        let item = HeaderFieldItem::new(sid1, f);
        assert_withholds_all(&item, val, &["TOPSECRET-TOKEN-99"]);
        let inbound = InboundItem::HeaderField(item);
        assert_withholds_all(&inbound, val, &["TOPSECRET-TOKEN-99"]);
        saw_field = true;
      })
      .expect("decode");
    assert!(saw_field);
    assert_withholds_all(&dec, name, &["x-secret-name"]);
    assert_withholds_all(&dec, val, &["TOPSECRET-TOKEN-99"]);

    // Frame types & RawFrame.
    let secret = b"PAYLOAD-SECRET-42";
    let df = DataFrame::new(sid1, secret, true).expect("df");
    assert_withholds_all(&df, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&RawFrame::Data(df), secret, &["PAYLOAD-SECRET-42"]);

    let hfr = HeadersFrame::new(sid1, secret, false, true).expect("hf");
    assert_withholds_all(&hfr, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&RawFrame::Headers(hfr), secret, &["PAYLOAD-SECRET-42"]);

    let raw_settings = b"SECR01";
    let sf = SettingsFrame::new(raw_settings).expect("sf");
    assert_withholds_all(&sf, raw_settings, &["SECR01"]);
    assert_withholds_all(&sf.params(), raw_settings, &["SECR01"]);
    assert_withholds_all(&RawFrame::Settings(sf), raw_settings, &["SECR01"]);

    let pp = PushPromiseFrame::new(sid1, sid2, secret, true).expect("pp");
    assert_withholds_all(&pp, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&RawFrame::PushPromise(pp), secret, &["PAYLOAD-SECRET-42"]);

    let ping_bytes = *b"NONCE-99";
    let pf = PingFrame::new(ping_bytes, false);
    assert_withholds_all(&pf, &ping_bytes, &["NONCE-99"]);
    assert_withholds_all(&RawFrame::Ping(pf), &ping_bytes, &["NONCE-99"]);

    let ga = GoAwayFrame::new(sid1, H2Error::NoError, secret).expect("ga");
    assert_withholds_all(&ga, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&RawFrame::GoAway(ga), secret, &["PAYLOAD-SECRET-42"]);

    let cf = ContinuationFrame::new(sid1, secret, true).expect("cf");
    assert_withholds_all(&cf, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&RawFrame::Continuation(cf), secret, &["PAYLOAD-SECRET-42"]);

    let puv = b"u=1, x=\"PRIOSEC\"";
    let pu = PriorityUpdateFrame::new(sid1, puv).expect("pu");
    assert_withholds_all(&pu, puv, &["PRIOSEC"]);
    assert_withholds_all(&RawFrame::PriorityUpdate(pu), puv, &["PRIOSEC"]);

    let uf = UnknownFrame::new(0xfe, Flags::EMPTY, sid1, secret).expect("uf");
    assert_withholds_all(&uf, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&RawFrame::Unknown(uf), secret, &["PAYLOAD-SECRET-42"]);

    // Event & InboundItem & Transmit.
    let pe = PingEvent::new(ping_bytes, true);
    assert_withholds_all(&pe, &ping_bytes, &["NONCE-99"]);
    assert_withholds_all(&Event::Ping(pe), &ping_bytes, &["NONCE-99"]);

    let di = DataItem::new(sid1, secret, true);
    assert_withholds_all(&di, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&InboundItem::Data(di), secret, &["PAYLOAD-SECRET-42"]);

    let gi = GoAwayItem::new(sid1, H2Error::NoError, secret);
    assert_withholds_all(&gi, secret, &["PAYLOAD-SECRET-42"]);
    assert_withholds_all(&InboundItem::GoAway(gi), secret, &["PAYLOAD-SECRET-42"]);

    let tx = Transmit::new(secret);
    assert_withholds_all(&tx, secret, &["PAYLOAD-SECRET-42"]);
  }

  #[test]
  fn debug_redaction_covers_bare_buffers_and_connection() {
    let mut rx_frame = [0u8; DEFAULT_MAX_FRAME_SIZE as usize];
    let mut cont = [0u8; 512];
    let mut hpack_rx = [0u8; 4096];
    let mut tx_buf = [0u8; 1024];
    let mut tx_hpack = [0u8; 512];
    let mut dec_bytes = [0u8; 4096];
    let mut dec_meta = [EntryMeta::default(); 128];
    let mut enc_bytes = [0u8; 512];
    let mut enc_meta = [EntryMeta::default(); 16];
    let mut streams = [StreamSlot::EMPTY; 2];

    let marker = b"CONN-SECRET-88";
    rx_frame[..marker.len()].copy_from_slice(marker);
    cont[..marker.len()].copy_from_slice(marker);
    hpack_rx[..marker.len()].copy_from_slice(marker);
    tx_buf[..marker.len()].copy_from_slice(marker);
    tx_hpack[..marker.len()].copy_from_slice(marker);
    dec_bytes[..marker.len()].copy_from_slice(marker);
    enc_bytes[..marker.len()].copy_from_slice(marker);

    let rx = BareRxBuffers::new(&mut rx_frame, &mut cont, &mut hpack_rx);
    assert_withholds_all(&rx, marker, &["CONN-SECRET-88"]);
    let tx = BareTxBuffers::new(&mut tx_buf, &mut tx_hpack);
    assert_withholds_all(&tx, marker, &["CONN-SECRET-88"]);
    let hpack = BareHpackBuffers::new(&mut dec_bytes, &mut dec_meta, &mut enc_bytes, &mut enc_meta);
    assert_withholds_all(&hpack, marker, &["CONN-SECRET-88"]);
    let bufs = BareBuffers::new(rx, tx, hpack, &mut streams);
    assert_withholds_all(&bufs, marker, &["CONN-SECRET-88"]);

    let limits = Limits::for_client()
      .with_header_table_size(0)
      .with_encoder_table_size(512)
      .with_max_concurrent_streams(2)
      .with_max_header_list_size(512);
    let mut conn = BareConnection::<Client>::with_buffers(limits, bufs).expect("bare conn");
    conn.start().expect("start");
    conn
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "secret-host.example"),
          (":path", "/private?token=SECRET-QUERY"),
          ("authorization", "Bearer CONN-SECRET-88"),
          ("cookie", "sid=COOKIE-MARKER-77"),
        ],
        true,
      )
      .expect("send_request");

    assert_withholds_all(&conn, b"CONN-SECRET-88", &["CONN-SECRET-88"]);
    assert_withholds_all(&conn, b"SECRET-QUERY", &["SECRET-QUERY"]);
    assert_withholds_all(&conn, b"COOKIE-MARKER-77", &["COOKIE-MARKER-77"]);
    assert_withholds_all(&conn, b"secret-host.example", &["secret-host.example"]);

    // Also verify a Server connection with a seeded StreamSlot does not leak.
    let slot = StreamSlot::EMPTY;
    let dbg_slot = Rendered::debug(&slot);
    assert!(dbg_slot.as_str().contains("StreamSlot"));
    assert!(dbg_slot.as_str().contains("occupied: false"));

    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      let mut srv = crate::HeapConnection::<crate::Server>::new(Limits::for_server());
      srv.start().expect("srv start");
      let mut cli = crate::HeapConnection::<Client>::new(Limits::for_client());
      cli.start().expect("cli start");
      let sid = cli
        .send_request(
          &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "secret-heap.example"),
            (":path", "/secret-path"),
            ("cookie", "HEAP-COOKIE-55"),
          ],
          false,
        )
        .expect("req");
      let _ = cli.send_data(sid, b"HEAP-BODY-66", true).expect("data");
      assert_withholds_all(&cli, b"HEAP-COOKIE-55", &["HEAP-COOKIE-55"]);
      assert_withholds_all(&cli, b"HEAP-BODY-66", &["HEAP-BODY-66"]);
      assert_withholds_all(&cli, b"secret-heap.example", &["secret-heap.example"]);
      assert_withholds_all(&srv, b"HEAP-BODY-66", &["HEAP-BODY-66"]);
    }
  }
}
