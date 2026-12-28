//! Fuzz target: HPACK decoding and encoder/decoder dynamic-table state held
//! against a plain `VecDeque` reference table — identical decoded fields,
//! identical dynamic-table contents, and identical refusals on arbitrary bytes.
#![no_main]

use std::collections::VecDeque;

use h2_proto::{
  DEFAULT_HEADER_TABLE_SIZE, DecodeStatus, HpackError, HuffmanMode, IndexingPolicy,
  hpack::{
    Decoder, ENTRY_OVERHEAD, Encoder, EntryMeta, huffman, int, max_entries_for_size, static_table,
  },
};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

const OVERRUN_FACTOR: usize = 4;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum ErrKind {
  Buffer,
  Truncated,
  BadInteger,
  HuffmanPadding,
  HuffmanEos,
  InvalidIndex,
  InvalidTableSizeUpdate,
  TableCapacityExceeded,
  EncoderInvalidated,
  DecoderInvalidated,
  HeaderListOverrun,
}

fn err_kind(err: HpackError) -> ErrKind {
  match err {
    HpackError::Buffer(_) => ErrKind::Buffer,
    HpackError::Truncated(_) => ErrKind::Truncated,
    HpackError::BadInteger => ErrKind::BadInteger,
    HpackError::HuffmanPadding => ErrKind::HuffmanPadding,
    HpackError::HuffmanEos => ErrKind::HuffmanEos,
    HpackError::InvalidIndex => ErrKind::InvalidIndex,
    HpackError::InvalidTableSizeUpdate => ErrKind::InvalidTableSizeUpdate,
    HpackError::TableCapacityExceeded => ErrKind::TableCapacityExceeded,
    HpackError::EncoderInvalidated => ErrKind::EncoderInvalidated,
    HpackError::DecoderInvalidated => ErrKind::DecoderInvalidated,
    HpackError::HeaderListOverrun => ErrKind::HeaderListOverrun,
    _ => panic!("unexpected HpackError variant: {err:?}"),
  }
}

/// Plain RFC 7541 reference decoder backed by a `VecDeque<(Vec<u8>, Vec<u8>)>`.
struct PlainDecoder {
  entries: VecDeque<(Vec<u8>, Vec<u8>)>,
  size: usize,
  max_size: usize,
  wire_table_size: u32,
  protocol_max_size: u32,
  pending_min_table_size: Option<u32>,
  max_header_list_size: Option<usize>,
  invalidated: bool,
}

impl PlainDecoder {
  fn new(protocol_max_size: u32, max_header_list_size: Option<usize>) -> Self {
    Self {
      entries: VecDeque::new(),
      size: 0,
      max_size: protocol_max_size.min(DEFAULT_HEADER_TABLE_SIZE) as usize,
      wire_table_size: DEFAULT_HEADER_TABLE_SIZE,
      protocol_max_size,
      pending_min_table_size: (protocol_max_size < DEFAULT_HEADER_TABLE_SIZE)
        .then_some(protocol_max_size),
      max_header_list_size,
      invalidated: false,
    }
  }

  fn set_protocol_max_size(&mut self, new_max: u32) -> Result<(), ErrKind> {
    if self.invalidated {
      return Err(ErrKind::DecoderInvalidated);
    }
    if usize::try_from(new_max).is_err() {
      return Err(ErrKind::TableCapacityExceeded);
    }
    if new_max < self.wire_table_size {
      self.pending_min_table_size = Some(
        self
          .pending_min_table_size
          .map_or(new_max, |prev| prev.min(new_max)),
      );
    }
    self.protocol_max_size = new_max;
    Ok(())
  }

  fn evict_to(&mut self, target: usize) {
    while self.size > target {
      let Some((n, v)) = self.entries.pop_back() else {
        self.size = 0;
        break;
      };
      self.size -= n.len() + v.len() + ENTRY_OVERHEAD;
    }
  }

  fn set_table_max(&mut self, new_max: usize) {
    self.max_size = new_max;
    self.evict_to(new_max);
  }

  fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
    let Some(entry_size) = name
      .len()
      .checked_add(value.len())
      .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
    else {
      self.entries.clear();
      self.size = 0;
      return;
    };
    if entry_size > self.max_size {
      self.entries.clear();
      self.size = 0;
      return;
    }
    self.evict_to(self.max_size - entry_size);
    self.entries.push_front((name, value));
    self.size += entry_size;
  }

  fn lookup(&self, idx: usize) -> Result<(&[u8], &[u8]), ErrKind> {
    if idx == 0 {
      return Err(ErrKind::InvalidIndex);
    }
    if idx <= static_table::STATIC_TABLE_LEN {
      return static_table::entry(idx).ok_or(ErrKind::InvalidIndex);
    }
    let dyn_idx = idx - static_table::STATIC_TABLE_LEN - 1;
    self
      .entries
      .get(dyn_idx)
      .map(|(n, v)| (n.as_slice(), v.as_slice()))
      .ok_or(ErrKind::InvalidIndex)
  }

  fn parse_wire_string<'a>(rest: &mut &'a [u8]) -> Result<(bool, &'a [u8]), ErrKind> {
    let &first = rest.first().ok_or(ErrKind::Truncated)?;
    let is_huff = (first & 0x80) != 0;
    let (int_len, str_len_u64) = int::decode(rest, 7).map_err(err_kind)?;
    let str_len = usize::try_from(str_len_u64).map_err(|_| ErrKind::BadInteger)?;
    let total = int_len.checked_add(str_len).ok_or(ErrKind::BadInteger)?;
    if rest.len() < total {
      return Err(ErrKind::Truncated);
    }
    let raw = &rest[int_len..total];
    *rest = &rest[total..];
    Ok((is_huff, raw))
  }

  fn decode_str_bytes(is_huff: bool, raw: &[u8]) -> Result<Vec<u8>, ErrKind> {
    if !is_huff {
      return Ok(raw.to_vec());
    }
    let len = h2_proto::semantics::huffman::decoded_len(raw).map_err(|err| match err {
      h2_proto::semantics::huffman::HuffmanError::Eos => ErrKind::HuffmanEos,
      _ => ErrKind::HuffmanPadding,
    })?;
    let mut out = vec![0u8; len];
    let n = huffman::decode(raw, &mut out).map_err(err_kind)?;
    assert_eq!(n, len);
    Ok(out)
  }

  fn decode(
    &mut self,
    block: &[u8],
  ) -> Result<(DecodeStatus, Vec<(Vec<u8>, Vec<u8>, bool)>), ErrKind> {
    if self.invalidated {
      return Err(ErrKind::DecoderInvalidated);
    }
    let res = self.decode_inner(block);
    if res.is_err() {
      self.invalidated = true;
    }
    res
  }

  fn decode_inner(
    &mut self,
    mut rest: &[u8],
  ) -> Result<(DecodeStatus, Vec<(Vec<u8>, Vec<u8>, bool)>), ErrKind> {
    let mut seen_field = false;
    let mut list_size = 0usize;
    let mut overflowed = false;
    let overrun_cap = self
      .max_header_list_size
      .map(|l| l.saturating_mul(OVERRUN_FACTOR));
    let mut out = Vec::new();

    while let Some(&first) = rest.first() {
      if (first & 0x80) != 0 {
        if self.pending_min_table_size.is_some() {
          return Err(ErrKind::InvalidTableSizeUpdate);
        }
        seen_field = true;
        let (consumed, idx_u64) = int::decode(rest, 7).map_err(err_kind)?;
        rest = &rest[consumed..];
        let idx = usize::try_from(idx_u64).map_err(|_| ErrKind::InvalidIndex)?;
        let (name, value) = self.lookup(idx)?;
        let field_sz = name
          .len()
          .checked_add(value.len())
          .and_then(|s| s.checked_add(ENTRY_OVERHEAD));
        if self.max_header_list_size.is_some_and(|cap| {
          field_sz
            .and_then(|f| list_size.checked_add(f))
            .is_none_or(|t| t > cap)
        }) {
          overflowed = true;
        }
        list_size = list_size
          .saturating_add(name.len())
          .saturating_add(value.len())
          .saturating_add(ENTRY_OVERHEAD);
        if overrun_cap.is_some_and(|cap| list_size > cap) {
          return Err(ErrKind::HeaderListOverrun);
        }
        if !overflowed {
          out.push((name.to_vec(), value.to_vec(), false));
        }
      } else if (first & 0xe0) == 0x20 {
        if seen_field {
          return Err(ErrKind::InvalidTableSizeUpdate);
        }
        let (consumed, new_size_u64) = int::decode(rest, 5).map_err(err_kind)?;
        rest = &rest[consumed..];
        if new_size_u64 > u64::from(self.protocol_max_size) {
          return Err(ErrKind::InvalidTableSizeUpdate);
        }
        let new_size = u32::try_from(new_size_u64).map_err(|_| ErrKind::InvalidTableSizeUpdate)?;
        if let Some(req) = self.pending_min_table_size
          && new_size > req
        {
          return Err(ErrKind::InvalidTableSizeUpdate);
        }
        self.set_table_max(new_size as usize);
        self.wire_table_size = new_size;
        self.pending_min_table_size = None;
      } else {
        if self.pending_min_table_size.is_some() {
          return Err(ErrKind::InvalidTableSizeUpdate);
        }
        seen_field = true;
        let (prefix, index_it, never_index) = if (first & 0xc0) == 0x40 {
          (6u32, true, false)
        } else if (first & 0xf0) == 0x10 {
          (4u32, false, true)
        } else {
          (4u32, false, false)
        };
        let (consumed, name_idx_u64) = int::decode(rest, prefix).map_err(err_kind)?;
        rest = &rest[consumed..];

        let name = if name_idx_u64 == 0 {
          let (huff, raw) = Self::parse_wire_string(&mut rest)?;
          Self::decode_str_bytes(huff, raw)?
        } else {
          let idx = usize::try_from(name_idx_u64).map_err(|_| ErrKind::InvalidIndex)?;
          self.lookup(idx)?.0.to_vec()
        };
        let (val_huff, raw_val) = Self::parse_wire_string(&mut rest)?;
        let value = Self::decode_str_bytes(val_huff, raw_val)?;

        let field_sz = name
          .len()
          .checked_add(value.len())
          .and_then(|s| s.checked_add(ENTRY_OVERHEAD));
        if self.max_header_list_size.is_some_and(|cap| {
          field_sz
            .and_then(|f| list_size.checked_add(f))
            .is_none_or(|t| t > cap)
        }) {
          overflowed = true;
        }
        list_size = list_size
          .saturating_add(name.len())
          .saturating_add(value.len())
          .saturating_add(ENTRY_OVERHEAD);
        if overrun_cap.is_some_and(|cap| list_size > cap) {
          return Err(ErrKind::HeaderListOverrun);
        }
        if !overflowed {
          out.push((name.clone(), value.clone(), never_index));
        }
        if index_it {
          self.insert(name, value);
        }
      }
    }

    if self.pending_min_table_size.is_some() {
      return Err(ErrKind::InvalidTableSizeUpdate);
    }
    let status = if overflowed {
      DecodeStatus::HeaderListTooLarge(list_size)
    } else {
      DecodeStatus::Complete
    };
    Ok((status, out))
  }
}

fn assert_tables_match(dec: &Decoder<'_>, plain: &PlainDecoder) {
  let dt = dec.dynamic_table();
  assert_eq!(dt.len(), plain.entries.len(), "dynamic table len mismatch");
  assert_eq!(dt.size(), plain.size, "dynamic table size mismatch");
  assert_eq!(
    dt.max_size() as usize,
    plain.max_size,
    "dynamic table max_size mismatch"
  );
  for (i, (en, ev)) in plain.entries.iter().enumerate() {
    assert_eq!(
      dt.get(i),
      Some((en.as_slice(), ev.as_slice())),
      "dynamic table entry {i} mismatch"
    );
  }
  assert_eq!(dt.get(plain.entries.len()), None);
}

fn compare_decode(
  dec: &mut Decoder<'_>,
  plain: &mut PlainDecoder,
  wire: &[u8],
) -> Option<Vec<(Vec<u8>, Vec<u8>, bool)>> {
  let mut got_fields = Vec::new();
  let got = dec.decode(wire, |hf| {
    got_fields.push((hf.name().to_vec(), hf.value().to_vec(), hf.never_index()));
  });
  let exp = plain.decode(wire);

  match (got, exp) {
    (Ok(gs), Ok((es, exp_fields))) => {
      assert_eq!(gs, es, "DecodeStatus mismatch");
      assert_eq!(got_fields, exp_fields, "decoded fields mismatch");
      assert_tables_match(dec, plain);
      Some(got_fields)
    }
    (Err(ge), Err(ee)) => {
      assert_eq!(err_kind(ge), ee, "refusal kind mismatch: {ge:?} vs {ee:?}");
      assert!(dec.is_invalidated());
      assert!(plain.invalidated);
      None
    }
    (g, e) => panic!("accept/refuse mismatch: got={g:?} exp={e:?}"),
  }
}

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);

  // 1) Direct arbitrary wire block against a default decoder & bare slice decoder.
  {
    let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE).with_max_header_list_size(Some(2_048));
    let mut plain = PlainDecoder::new(DEFAULT_HEADER_TABLE_SIZE, Some(2_048));
    compare_decode(&mut dec, &mut plain, data);

    let mut tbytes = [0u8; 256];
    let mut tmeta = [EntryMeta::default(); max_entries_for_size(256)];
    let mut scratch = [0u8; 4_096];
    let mut bare =
      Decoder::from_buffers(256, &mut tbytes, &mut tmeta).expect("256-byte bare buffers");
    bare.set_max_header_list_size(Some(256));
    let mut bare_plain = PlainDecoder::new(256, Some(256));
    let mut bare_fields = Vec::new();
    let got = bare.decode_into(data, &mut scratch, |hf| {
      bare_fields.push((hf.name().to_vec(), hf.value().to_vec(), hf.never_index()));
    });
    let exp = bare_plain.decode(data);
    match (got, exp) {
      (Ok(gs), Ok((es, exp_fields))) => {
        assert_eq!(gs, es);
        assert_eq!(bare_fields, exp_fields);
        assert_tables_match(&bare, &bare_plain);
      }
      (Err(HpackError::Buffer(_)), _) => {
        // Fixed scratch can refuse a field that a growable heap decoder accepts.
        assert!(bare.is_invalidated());
      }
      (Err(ge), Err(ee)) => {
        assert_eq!(err_kind(ge), ee);
        assert!(bare.is_invalidated());
      }
      (g, e) => panic!("bare decoder accept/refuse mismatch: got={g:?} exp={e:?}"),
    }
  }

  // 2) Multi-block arbitrary stream with protocol table-size changes.
  let sizes: [u32; 5] = [0, 64, 256, 1_024, 4_096];
  let init_size = sizes[usize::from(u.arbitrary::<u8>().unwrap_or(4)) % sizes.len()];
  let list_cap = match u.arbitrary::<u8>().unwrap_or(0) % 4 {
    0 => None,
    1 => Some(64),
    2 => Some(512),
    _ => Some(4_096),
  };

  let mut dec = Decoder::new(init_size).with_max_header_list_size(list_cap);
  let mut plain = PlainDecoder::new(init_size, list_cap);

  for _ in 0..16 {
    let Ok(op) = u.int_in_range(0u8..=3) else {
      break;
    };
    match op {
      0 | 1 => {
        let len = u.int_in_range(0usize..=128).unwrap_or(0);
        let Ok(block) = u.bytes(len) else {
          break;
        };
        compare_decode(&mut dec, &mut plain, block);
        if dec.is_invalidated() {
          compare_decode(&mut dec, &mut plain, &[0x82]);
          break;
        }
      }
      2 => {
        let new_max = sizes[usize::from(u.arbitrary::<u8>().unwrap_or(0)) % sizes.len()];
        let g = dec.set_protocol_max_size(new_max).map_err(err_kind);
        let e = plain.set_protocol_max_size(new_max);
        assert_eq!(g, e);
      }
      _ => {
        // Also compare an encoder-generated valid block through both decoders.
        break;
      }
    }
  }

  // 3) Indexed Encoder (Auto/Index/Without/Never + Huffman + resizes) -> both decoders.
  let enc_size = sizes[usize::from(u.arbitrary::<u8>().unwrap_or(4)) % sizes.len()];
  let huff = match u.arbitrary::<u8>().unwrap_or(0) % 3 {
    0 => HuffmanMode::Auto,
    1 => HuffmanMode::Never,
    _ => HuffmanMode::Always,
  };
  let mut enc = Encoder::new(enc_size).with_huffman_mode(huff);
  let mut dec2 = Decoder::new(DEFAULT_HEADER_TABLE_SIZE).with_max_header_list_size(None);
  let mut plain2 = PlainDecoder::new(DEFAULT_HEADER_TABLE_SIZE, None);

  let names: [&[u8]; 10] = [
    b":method",
    b":path",
    b":authority",
    b"authorization",
    b"cookie",
    b"etag",
    b"last-modified",
    b"accept",
    b"x-dyn-a",
    b"x-dyn-b",
  ];
  let mut wire = Vec::new();
  for _ in 0..12 {
    let Ok(action) = u.int_in_range(0u8..=4) else {
      break;
    };
    if action == 4 {
      let sz = sizes[usize::from(u.arbitrary::<u8>().unwrap_or(0)) % sizes.len()];
      enc.set_peer_max_table_size(sz).expect("enc peer resize");
      dec2.set_protocol_max_size(sz).expect("dec2 resize");
      plain2.set_protocol_max_size(sz).expect("plain2 resize");
      continue;
    }
    let count = u.int_in_range(1usize..=8).unwrap_or(1);
    let mut expected = Vec::with_capacity(count);
    wire.clear();
    for _ in 0..count {
      let name = if u.arbitrary::<bool>().unwrap_or(true) {
        names[usize::from(u.arbitrary::<u8>().unwrap_or(0)) % names.len()].to_vec()
      } else {
        let nlen = u.int_in_range(0usize..=24).unwrap_or(0);
        u.bytes(nlen).unwrap_or(&[]).to_vec()
      };
      let vlen = u.int_in_range(0usize..=64).unwrap_or(0);
      let val = u.bytes(vlen).unwrap_or(&[]).to_vec();
      let pol = match u.arbitrary::<u8>().unwrap_or(0) % 4 {
        0 => IndexingPolicy::Auto,
        1 => IndexingPolicy::Index,
        2 => IndexingPolicy::WithoutIndexing,
        _ => IndexingPolicy::NeverIndex,
      };
      enc
        .encode_field_vec(&name, &val, pol, &mut wire)
        .expect("encode_field_vec");
      expected.push((name, val));
    }
    let decoded =
      compare_decode(&mut dec2, &mut plain2, &wire).expect("encoder output must decode cleanly");
    let decoded_pairs: Vec<(Vec<u8>, Vec<u8>)> =
      decoded.into_iter().map(|(n, v, _)| (n, v)).collect();
    assert_eq!(
      decoded_pairs, expected,
      "encoder/decoder roundtrip mismatch"
    );
    assert_eq!(enc.dynamic_table().len(), dec2.dynamic_table().len());
    assert_eq!(enc.dynamic_table().size(), dec2.dynamic_table().size());
    for (i, (en, ev)) in plain2.entries.iter().enumerate() {
      assert_eq!(
        enc.dynamic_table().get(i),
        Some((en.as_slice(), ev.as_slice()))
      );
    }
  }
});
