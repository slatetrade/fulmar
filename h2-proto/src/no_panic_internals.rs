//! Leaf-path forwarders for `tests/no_panic.rs`. Gated behind
//! `test-no-panic`, doc-hidden, and exempt from semver.

use crate::{
  continuation::{AssemblyOutput, ContinuationAssembler},
  error::{FrameError, H2Error},
  flow::{RecvWindow, SendWindow},
  frame::{self, ContinuationFrame, FrameHeader, HeadersFrame, PrioritySpec, RawFrame, Settings},
  hpack::{self, Decoder, DynamicTable, Encoder, EntryMeta, IndexingPolicy, Tag},
  priority::{MAX_ENCODED_LEN, MAX_OVERRIDE_ENCODED_LEN, Priority, PriorityOverride},
  stream::{ConcurrencyTracker, StreamEntry, StreamIdTracker},
  stream_id::StreamId,
  stream_store::{Cursor, Place, Places, Slot},
  validate::{
    HeaderValidator, MessageKind, ValidationConfig, ignores_content_length_for_status,
    status_is_2xx, status_is_interim,
  },
};

/// Forwards to [`StreamId`] construction and parity/stepping helpers.
#[inline]
pub fn stream_id_ops(raw: u32) -> u32 {
  let wire = StreamId::from_wire(raw);
  let checked = StreamId::new(raw).map_or(0, StreamId::get);
  let next = wire.next().map_or(0, StreamId::get);
  let flags = u32::from(wire.is_zero())
    .wrapping_add(u32::from(wire.is_client_initiated()))
    .wrapping_add(u32::from(wire.is_server_initiated()));
  wire
    .get()
    .wrapping_add(checked)
    .wrapping_add(next)
    .wrapping_add(flags)
}

/// Forwards to [`frame::decode_header`].
#[inline]
pub fn frame_decode_header(input: &[u8]) -> Result<FrameHeader, FrameError> {
  frame::decode_header(input)
}

/// Forwards to [`frame::encode_header`].
#[inline]
pub fn frame_encode_header(header: FrameHeader, out: &mut [u8]) -> Result<usize, FrameError> {
  frame::encode_header(header, out)
}

/// Forwards to [`frame::decode_frame`].
#[inline]
pub fn frame_decode(
  input: &[u8],
  max_frame_size: u32,
) -> Result<(usize, RawFrame<'_>), FrameError> {
  frame::decode_frame(input, max_frame_size)
}

/// Forwards to [`Settings::decode_payload`], [`Settings::encoded_len`],
/// [`Settings::encode_payload`], [`frame::encode_settings`],
/// [`frame::encode_settings_params`], and [`frame::encode_frame`] on
/// [`RawFrame::Settings`].
#[inline]
pub fn settings_roundtrip(payload: &[u8], out: &mut [u8]) -> Result<usize, FrameError> {
  let settings = Settings::decode_payload(payload)?;
  let n1 = settings.encoded_len();
  let n2 = settings.encode_payload(out)?;
  let n3 = frame::encode_settings(&settings, out).unwrap_or(0);
  let sample = [crate::frame::Setting::new(
    crate::frame::SETTING_MAX_FRAME_SIZE,
    settings.max_frame_size(),
  )];
  let n4 = frame::encode_settings_params(&sample, out).unwrap_or(0);
  let n5 = frame::SettingsFrame::new(payload)
    .and_then(|raw| frame::encode_frame(&RawFrame::Settings(raw), out))
    .unwrap_or(0);
  Ok(
    n1.wrapping_add(n2)
      .wrapping_add(n3)
      .wrapping_add(n4)
      .wrapping_add(n5),
  )
}

/// Forwards to outbound frame encoders for DATA, HEADERS, RST_STREAM, SETTINGS,
/// PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION, and PRIORITY_UPDATE.
#[inline]
pub fn frame_encode_variants(
  stream_id: StreamId,
  payload: &[u8],
  opaque: &[u8; 8],
  increment: u32,
  code: u32,
  out: &mut [u8],
) -> usize {
  let err = H2Error::from_code(code);
  let promised = StreamId::from_wire(increment);
  let mut sum = frame::encode_data(stream_id, payload, true, out).unwrap_or(0);
  sum = sum.wrapping_add(
    frame::encode_headers(
      stream_id,
      payload,
      false,
      true,
      Some(PrioritySpec::new(true, stream_id, 16)),
      out,
    )
    .unwrap_or(0),
  );
  sum = sum.wrapping_add(frame::encode_rst_stream(stream_id, err, out).unwrap_or(0));
  sum = sum.wrapping_add(frame::encode_settings_ack(out).unwrap_or(0));
  sum = sum
    .wrapping_add(frame::encode_push_promise(stream_id, promised, payload, true, out).unwrap_or(0));
  sum = sum.wrapping_add(frame::encode_ping(opaque, true, out).unwrap_or(0));
  sum = sum.wrapping_add(frame::encode_goaway(stream_id, err, payload, out).unwrap_or(0));
  sum = sum.wrapping_add(frame::encode_window_update(stream_id, increment, out).unwrap_or(0));
  sum = sum.wrapping_add(frame::encode_continuation(stream_id, payload, true, out).unwrap_or(0));
  sum = sum.wrapping_add(frame::encode_priority_update(stream_id, payload, out).unwrap_or(0));
  sum
}

/// Forwards to [`hpack::int::encoded_len`], [`hpack::int::encode`], and
/// [`hpack::int::decode`].
#[inline]
pub fn hpack_int_roundtrip(
  input: &[u8],
  prefix_bits: u32,
  value: u64,
  flags: u8,
  out: &mut [u8],
) -> usize {
  let n0 = hpack::int::encoded_len(value, prefix_bits).unwrap_or(0);
  let n1 = hpack::int::encode(value, prefix_bits, flags, out).unwrap_or(0);
  let n2 = hpack::int::decode(input, prefix_bits).map_or(0, |(c, v)| {
    c.wrapping_add(usize::try_from(v & 0xff).unwrap_or(0))
  });
  n0.wrapping_add(n1).wrapping_add(n2)
}

/// Forwards to [`hpack::huffman::encoded_len`], [`hpack::huffman::encode`],
/// and [`hpack::huffman::decode`].
#[inline]
pub fn hpack_huffman_roundtrip(input: &[u8], encoded: &[u8], out: &mut [u8]) -> usize {
  let n0 = hpack::huffman::encoded_len(input);
  let n1 = hpack::huffman::encode(input, out).unwrap_or(0);
  let n2 = hpack::huffman::decode(encoded, out).unwrap_or(0);
  n0.wrapping_add(n1).wrapping_add(n2)
}

/// Forwards to [`hpack::static_table::entry`],
/// [`hpack::static_table::find_name_value`], and
/// [`hpack::static_table::find_name`].
#[inline]
pub fn hpack_static_lookup(index: usize, name: &[u8], value: &[u8]) -> usize {
  let n0 = hpack::static_table::entry(index).map_or(0, |(n, v)| n.len().wrapping_add(v.len()));
  let n1 = hpack::static_table::find_name_value(name, value).unwrap_or(0);
  let n2 = hpack::static_table::find_name(name).unwrap_or(0);
  n0.wrapping_add(n1).wrapping_add(n2)
}

/// Forwards to bare [`DynamicTable::from_buffers`], [`DynamicTable::insert`],
/// [`DynamicTable::get_hpack`], and [`DynamicTable::set_max_size`].
#[inline(always)]
pub fn hpack_dynamic_table_bare(
  max_size: u32,
  name: &[u8],
  value: &[u8],
  table_bytes: &mut [u8],
  table_meta: &mut [EntryMeta],
) -> usize {
  let Ok(mut table) = DynamicTable::from_buffers(max_size, table_bytes, table_meta) else {
    return 0;
  };
  let _ = table.insert(name, value);
  let got = table
    .get_hpack(62)
    .map_or(0, |(n, v)| n.len().wrapping_add(v.len()));
  let _ = table.set_max_size(max_size.wrapping_shr(1));
  got.wrapping_add(table.len()).wrapping_add(table.size())
}

/// Forwards to bare [`Encoder::from_buffers`] and [`Encoder::encode_field`], for a field at
/// `position` of its head.
#[inline(always)]
pub fn hpack_encode_field_bare(
  max_size: u32,
  position: u8,
  name: &[u8],
  value: &[u8],
  table_bytes: &mut [u8],
  table_meta: &mut [EntryMeta],
  out: &mut [u8],
) -> usize {
  let Ok(mut enc) = Encoder::from_buffers(max_size, table_bytes, table_meta) else {
    return 0;
  };
  enc.set_position(position);
  enc
    .encode_field(name, value, IndexingPolicy::Auto, out)
    .unwrap_or(0)
}

/// Forwards to bare [`Decoder::from_buffers`] and [`Decoder::decode_into`].
#[inline(always)]
pub fn hpack_decode_into_bare(
  max_size: u32,
  block: &[u8],
  table_bytes: &mut [u8],
  table_meta: &mut [EntryMeta],
  scratch: &mut [u8],
) -> usize {
  let Ok(mut dec) = Decoder::from_buffers(max_size, table_bytes, table_meta) else {
    return 0;
  };
  let mut total = 0usize;
  let status_tag = match dec.decode_into(block, scratch, |f| {
    total = total
      .wrapping_add(f.name().len())
      .wrapping_add(f.value().len())
      .wrapping_add(usize::from(f.never_index()));
  }) {
    Ok(_) => 1usize,
    Err(_) => 0usize,
  };
  total.wrapping_add(status_tag)
}

/// Forwards to bare `ContinuationAssembler` multi-frame reassembly and
/// contiguity enforcement.
#[inline]
pub fn continuation_bare_roundtrip(
  stream_id_raw: u32,
  frag1: &[u8],
  frag2: &[u8],
  buf: &mut [u8],
) -> usize {
  let sid = StreamId::from_wire(stream_id_raw);
  let mut asm = ContinuationAssembler::from_buffer(buf);
  let Ok(h) = HeadersFrame::new(sid, frag1, true, false) else {
    return 0;
  };
  if asm.push_headers(&h).is_err() {
    return 0;
  }
  let Ok(c) = ContinuationFrame::new(sid, frag2, true) else {
    return 0;
  };
  match asm.push_continuation(&c) {
    Ok(AssemblyOutput::Complete(blk)) => blk.block().len(),
    _ => 0,
  }
}

/// Forwards to `HeaderValidator` streaming observation, finalization, and
/// status helper predicates.
#[inline]
pub fn validate_fields_roundtrip(
  kind_code: u8,
  enable_connect: bool,
  fields: &[(&[u8], &[u8])],
) -> usize {
  let kind = match kind_code {
    0 => MessageKind::Request,
    1 => MessageKind::Response,
    2 => MessageKind::Interim,
    3 => MessageKind::ResponseAny,
    _ => MessageKind::Trailers,
  };
  let cfg = ValidationConfig::new().with_enable_connect_protocol(enable_connect);
  let mut validator = HeaderValidator::new(kind, cfg);
  let mut aux = 0usize;
  for &(name, value) in fields {
    let _ = validator.observe(name, value, Tag::NONE);
    if status_is_interim(value).is_some() {
      aux = aux.wrapping_add(1);
    }
    if status_is_2xx(value) {
      aux = aux.wrapping_add(2);
    }
  }
  match validator.finish() {
    Ok(meta) => {
      let cl = meta.content_length().unwrap_or(0);
      let b = usize::from(meta.is_bodiless_response(false)).wrapping_add(usize::from(
        ignores_content_length_for_status(
          meta.status_code().unwrap_or(200),
          meta.method_head(),
          meta.is_any_connect(),
        ),
      ));
      aux
        .wrapping_add(b)
        .wrapping_add(usize::try_from(cl & 0xff).unwrap_or(0))
        .wrapping_add(1)
    }
    Err(_) => aux,
  }
}

/// Forwards to `SendWindow` and `RecvWindow` checked flow-control
/// arithmetic.
#[inline]
pub fn flow_window_ops(initial: u32, consume: u32, update: u32, new_initial: u32) -> i64 {
  let mut sw = SendWindow::new(initial).unwrap_or_default();
  let _ = sw.consume(consume);
  let _ = sw.apply_settings_delta(initial, new_initial);
  let _ = sw.apply_window_update(update);

  let mut rw = RecvWindow::new(initial).unwrap_or_default();
  let _ = rw.receive(consume);
  if rw.charge(update, true).is_ok() {
    rw.pass_over(update);
  }
  let _ = rw.discard(update);
  let _ = rw.release(consume);
  let inc = rw.take_window_update(1).unwrap_or(0);
  let _ = rw.apply_local_settings_delta(initial, new_initial);

  sw.size()
    .wrapping_add(rw.available())
    .wrapping_add(i64::from(inc))
}

/// Forwards to `StreamIdTracker`, `ConcurrencyTracker`, `StreamEntry`,
/// and the places of a stream store over two arrays.
#[inline]
pub fn stream_fsm_ops(is_client: bool, peer_id_raw: u32, data_len: u32, wu_inc: u32) -> u32 {
  let mut ids = StreamIdTracker::new(is_client);
  let local_id = ids.peek_next_local().unwrap_or(StreamId::ZERO);
  let _ = ids.commit_local_open(local_id);
  let peer_id = StreamId::from_wire(peer_id_raw);
  let _ = ids.accept_peer_open(peer_id);
  let _ = ids.classify_absent(peer_id);

  let mut conc = ConcurrencyTracker::new(16, 16);
  let _ = conc.check_local_open();

  let mut slots = [Slot::default(); 2];
  let mut list = [Place::default(); 2];
  let mut cursor = Cursor::new();
  let mut places = Places {
    slots: &mut slots,
    list: &mut list,
    cursor: &mut cursor,
  };
  if let Ok(entry) = StreamEntry::new_idle(false, 65_535, 65_535) {
    let _ = places.insert(local_id, entry);
    let _ = places.insert(peer_id, entry);
    let _ = places.remove(peer_id);
  }
  if let Some(entry) = places.into_mut(local_id) {
    let before = entry.state();
    let mut v = HeaderValidator::for_kind(MessageKind::Request);
    let _ = v.observe(b":method", b"POST", Tag::NONE);
    let _ = v.observe(b":scheme", b"https", Tag::NONE);
    let _ = v.observe(b":path", b"/", Tag::NONE);
    if let Ok(meta) = v.finish() {
      let _ = entry.on_send_headers(true, meta, false);
    }
    let _ = entry.on_recv_window_update(wu_inc);
    let _ = entry.on_recv_data(is_client, data_len, wu_inc, wu_inc == 0);
    let _ = entry.on_send_data(true, data_len, data_len, true);
    conc.record_transition(entry.initiated_by_peer(), before, entry.state());
  }
  local_id
    .get()
    .wrapping_add(conc.local_active())
    .wrapping_add(u32::try_from(cursor.live()).unwrap_or(0))
}

/// Forwards to RFC 9218 [`Priority`] and [`PriorityOverride`] parsing and
/// canonical wire formatting.
#[inline]
pub fn priority_ops(input: &[u8], urgency: u8, incremental: bool) -> usize {
  let parsed = Priority::parse(input).unwrap_or_default();
  let lenient = Priority::parse_lenient(input);
  let mut buf = [0u8; MAX_ENCODED_LEN];
  let n1 = parsed.format_into(&mut buf).unwrap_or(0);
  let mut ov_buf = [0u8; MAX_OVERRIDE_ENCODED_LEN];
  let ov = PriorityOverride::new()
    .with_urgency(urgency)
    .unwrap_or_default()
    .with_incremental(incremental);
  let merged = ov.apply_to(lenient);
  let n2 = ov.format_into(&mut ov_buf).unwrap_or(0);
  n1.wrapping_add(n2)
    .wrapping_add(usize::from(merged.urgency()))
}
