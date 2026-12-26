//! Raw C FFI wrappers for `nghttp3` (`nghttp3-sys`) and `ls-qpack` (`ls-qpack-rs-sys`).
//!
//! In timing mode (`track_alloc == false`), `nghttp3` uses its default native
//! allocator (`nghttp3_mem_default()`) so zero wrapper overhead enters timing.
//! In allocation-measurement mode (`track_alloc == true`), `nghttp3` receives
//! a custom `nghttp3_mem` with a 16-byte size header so C heap traffic is
//! accounted into `bench_common`'s counters alongside Rust allocations.
//! `ls-qpack` uses standard C `malloc`/`free` with no custom allocator hook.

use std::ffi::c_void;
use std::ptr;

use bench_common::h2_h3::{FieldListOracle, verify_fields};
use bench_common::{record_external_alloc, record_external_free, record_external_realloc};
use libc::{c_int, size_t};
use ls_qpack_rs_sys as lsq;
use nghttp3_sys as ng3;

// ============================================================================
// Tracked C allocator for nghttp3 (used only in _alloc binary)
// ============================================================================

const HDR_SIZE: usize = 16;

unsafe extern "C" fn tracked_malloc(size: size_t, _user_data: *mut c_void) -> *mut c_void {
  let Some(total) = size.checked_add(HDR_SIZE) else {
    return ptr::null_mut();
  };
  let raw = unsafe { libc::malloc(total) } as *mut u8;
  if raw.is_null() {
    return ptr::null_mut();
  }
  unsafe {
    *(raw as *mut usize) = size;
  }
  record_external_alloc(size);
  unsafe { raw.add(HDR_SIZE) as *mut c_void }
}

unsafe extern "C" fn tracked_calloc(
  nmemb: size_t,
  size: size_t,
  _user_data: *mut c_void,
) -> *mut c_void {
  let Some(bytes) = nmemb.checked_mul(size) else {
    return ptr::null_mut();
  };
  let Some(total) = bytes.checked_add(HDR_SIZE) else {
    return ptr::null_mut();
  };
  let raw = unsafe { libc::calloc(1, total) } as *mut u8;
  if raw.is_null() {
    return ptr::null_mut();
  }
  unsafe {
    *(raw as *mut usize) = bytes;
  }
  record_external_alloc(bytes);
  unsafe { raw.add(HDR_SIZE) as *mut c_void }
}

unsafe extern "C" fn tracked_realloc(
  ptr_in: *mut c_void,
  size: size_t,
  _user_data: *mut c_void,
) -> *mut c_void {
  if ptr_in.is_null() {
    return unsafe { tracked_malloc(size, _user_data) };
  }
  let old_raw = unsafe { (ptr_in as *mut u8).sub(HDR_SIZE) };
  let old_size = unsafe { *(old_raw as *mut usize) };
  if size == 0 {
    record_external_free(old_size);
    unsafe { libc::free(old_raw as *mut c_void) };
    return ptr::null_mut();
  }
  let Some(total) = size.checked_add(HDR_SIZE) else {
    return ptr::null_mut();
  };
  let new_raw = unsafe { libc::realloc(old_raw as *mut c_void, total) } as *mut u8;
  if new_raw.is_null() {
    return ptr::null_mut();
  }
  unsafe {
    *(new_raw as *mut usize) = size;
  }
  record_external_realloc(old_size, size);
  unsafe { new_raw.add(HDR_SIZE) as *mut c_void }
}

unsafe extern "C" fn tracked_free(ptr_in: *mut c_void, _user_data: *mut c_void) {
  if ptr_in.is_null() {
    return;
  }
  let raw = unsafe { (ptr_in as *mut u8).sub(HDR_SIZE) };
  let old_size = unsafe { *(raw as *mut usize) };
  record_external_free(old_size);
  unsafe { libc::free(raw as *mut c_void) };
}

struct SyncNg3Mem(ng3::nghttp3_mem);
// SAFETY: `TRACKED_NG3_MEM` contains only immutable function pointers and a null `user_data`.
unsafe impl Sync for SyncNg3Mem {}

static TRACKED_NG3_MEM: SyncNg3Mem = SyncNg3Mem(ng3::nghttp3_mem {
  user_data: ptr::null_mut(),
  malloc: Some(tracked_malloc),
  free: Some(tracked_free),
  calloc: Some(tracked_calloc),
  realloc: Some(tracked_realloc),
});

#[inline]
pub fn ng3_mem(track_alloc: bool) -> *const ng3::nghttp3_mem {
  if track_alloc {
    &TRACKED_NG3_MEM.0
  } else {
    unsafe { ng3::nghttp3_mem_default() }
  }
}

/// Owned `nghttp3_nv` array with pinned backing storage.
/// `nvs` is kept private so Rust 2021+ closures cannot disjointly capture it
/// and drop `_storage` prematurely.
pub struct Ng3Headers {
  _storage: Vec<(Vec<u8>, Vec<u8>)>,
  nvs: Vec<ng3::nghttp3_nv>,
}

impl Ng3Headers {
  pub fn from_oracle(oracle: &FieldListOracle) -> Self {
    let storage: Vec<(Vec<u8>, Vec<u8>)> = oracle
      .fields
      .iter()
      .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
      .collect();
    let nvs = storage
      .iter()
      .map(|(n, v)| ng3::nghttp3_nv {
        name: n.as_ptr(),
        value: v.as_ptr(),
        namelen: n.len(),
        valuelen: v.len(),
        flags: (ng3::NGHTTP3_NV_FLAG_NO_COPY_NAME | ng3::NGHTTP3_NV_FLAG_NO_COPY_VALUE) as u8,
      })
      .collect();
    Self {
      _storage: storage,
      nvs,
    }
  }

  #[inline]
  pub fn as_slice(&self) -> &[ng3::nghttp3_nv] {
    &self.nvs
  }
}

// ============================================================================
// nghttp3 standalone QPACK decoder & encoder
// ============================================================================

pub struct Ng3QpackDecoder {
  dec: *mut ng3::nghttp3_qpack_decoder,
  sctx: *mut ng3::nghttp3_qpack_stream_context,
}

impl Ng3QpackDecoder {
  pub fn new(hard_max_cap: usize, max_blocked: usize, track_alloc: bool) -> Self {
    let mem = ng3_mem(track_alloc);
    let mut dec = ptr::null_mut();
    let rv = unsafe { ng3::nghttp3_qpack_decoder_new(&mut dec, hard_max_cap, max_blocked, mem) };
    assert_eq!(rv, 0, "nghttp3_qpack_decoder_new failed: {rv}");
    let mut sctx = ptr::null_mut();
    let rv = unsafe { ng3::nghttp3_qpack_stream_context_new(&mut sctx, 0, mem) };
    assert_eq!(rv, 0, "nghttp3_qpack_stream_context_new failed: {rv}");
    Self { dec, sctx }
  }

  #[inline]
  pub fn read_encoder(&mut self, data: &[u8]) {
    if data.is_empty() {
      return;
    }
    let rv =
      unsafe { ng3::nghttp3_qpack_decoder_read_encoder(self.dec, data.as_ptr(), data.len()) };
    assert_eq!(
      rv as usize,
      data.len(),
      "nghttp3_qpack_decoder_read_encoder failed: {rv}"
    );
  }

  #[inline]
  pub fn decode_block<F>(&mut self, block: &[u8], mut on_field: F)
  where
    F: FnMut(&[u8], &[u8]),
  {
    unsafe { ng3::nghttp3_qpack_stream_context_reset(self.sctx) };
    let mut off = 0usize;
    let mut nv = ng3::nghttp3_qpack_nv {
      name: ptr::null_mut(),
      value: ptr::null_mut(),
      token: -1,
      flags: 0,
    };
    loop {
      let mut flags = 0u8;
      let nread = unsafe {
        ng3::nghttp3_qpack_decoder_read_request(
          self.dec,
          self.sctx,
          &mut nv,
          &mut flags,
          block.as_ptr().add(off),
          block.len() - off,
          1,
        )
      };
      assert!(
        nread >= 0,
        "nghttp3_qpack_decoder_read_request failed: {nread}"
      );
      off += nread as usize;
      if (flags & (ng3::NGHTTP3_QPACK_DECODE_FLAG_EMIT as u8)) != 0 {
        let name_v = unsafe { ng3::nghttp3_rcbuf_get_buf(nv.name) };
        let val_v = unsafe { ng3::nghttp3_rcbuf_get_buf(nv.value) };
        let name = if name_v.len == 0 {
          &[][..]
        } else {
          unsafe { std::slice::from_raw_parts(name_v.base, name_v.len) }
        };
        let val = if val_v.len == 0 {
          &[][..]
        } else {
          unsafe { std::slice::from_raw_parts(val_v.base, val_v.len) }
        };
        on_field(name, val);
        unsafe {
          ng3::nghttp3_rcbuf_decref(nv.name);
          ng3::nghttp3_rcbuf_decref(nv.value);
        }
      }
      if (flags & (ng3::NGHTTP3_QPACK_DECODE_FLAG_FINAL as u8)) != 0 {
        break;
      }
      assert_eq!(
        flags & (ng3::NGHTTP3_QPACK_DECODE_FLAG_BLOCKED as u8),
        0,
        "nghttp3 QPACK decoder unexpectedly blocked"
      );
    }
  }

  #[inline]
  pub fn write_decoder_stream(&mut self, out: &mut [u8]) -> usize {
    let need = unsafe { ng3::nghttp3_qpack_decoder_get_decoder_streamlen2(self.dec) };
    if need == 0 {
      return 0;
    }
    assert!(need <= out.len(), "nghttp3 decoder stream buffer too small");
    let mut dbuf = ng3::nghttp3_buf {
      begin: out.as_mut_ptr(),
      pos: out.as_mut_ptr(),
      last: out.as_mut_ptr(),
      end: unsafe { out.as_mut_ptr().add(out.len()) },
    };
    unsafe { ng3::nghttp3_qpack_decoder_write_decoder(self.dec, &mut dbuf) };
    unsafe { dbuf.last.offset_from(dbuf.pos) as usize }
  }
}

impl Drop for Ng3QpackDecoder {
  fn drop(&mut self) {
    unsafe {
      ng3::nghttp3_qpack_stream_context_del(self.sctx);
      ng3::nghttp3_qpack_decoder_del(self.dec);
    }
  }
}

pub struct Ng3QpackEncoder {
  enc: *mut ng3::nghttp3_qpack_encoder,
  mem: *const ng3::nghttp3_mem,
  pub pbuf: ng3::nghttp3_buf,
  pub rbuf: ng3::nghttp3_buf,
  pub ebuf: ng3::nghttp3_buf,
}

impl Ng3QpackEncoder {
  pub fn new(max_cap: usize, max_blocked: usize, track_alloc: bool) -> Self {
    let mem = ng3_mem(track_alloc);
    let mut enc = ptr::null_mut();
    let rv = unsafe { ng3::nghttp3_qpack_encoder_new(&mut enc, max_cap, mem) };
    assert_eq!(rv, 0, "nghttp3_qpack_encoder_new failed: {rv}");
    if max_cap > 0 {
      unsafe {
        ng3::nghttp3_qpack_encoder_set_max_dtable_capacity(enc, max_cap);
        ng3::nghttp3_qpack_encoder_set_max_blocked_streams(enc, max_blocked);
      }
    }
    let mut pbuf = ng3::nghttp3_buf {
      begin: ptr::null_mut(),
      end: ptr::null_mut(),
      pos: ptr::null_mut(),
      last: ptr::null_mut(),
    };
    let mut rbuf = pbuf;
    let mut ebuf = pbuf;
    unsafe {
      ng3::nghttp3_buf_init(&mut pbuf);
      ng3::nghttp3_buf_init(&mut rbuf);
      ng3::nghttp3_buf_init(&mut ebuf);
    }
    Self {
      enc,
      mem,
      pbuf,
      rbuf,
      ebuf,
    }
  }

  #[inline]
  pub fn encode(&mut self, stream_id: i64, nvs: &[ng3::nghttp3_nv]) {
    unsafe {
      ng3::nghttp3_buf_reset(&mut self.pbuf);
      ng3::nghttp3_buf_reset(&mut self.rbuf);
      ng3::nghttp3_buf_reset(&mut self.ebuf);
      let rv = ng3::nghttp3_qpack_encoder_encode(
        self.enc,
        &mut self.pbuf,
        &mut self.rbuf,
        &mut self.ebuf,
        stream_id,
        nvs.as_ptr(),
        nvs.len(),
      );
      assert_eq!(rv, 0, "nghttp3_qpack_encoder_encode failed: {rv}");
    }
  }

  #[inline]
  pub fn prefix_slice(&self) -> &[u8] {
    let len = unsafe { ng3::nghttp3_buf_len(&self.pbuf) };
    if len == 0 {
      &[]
    } else {
      unsafe { std::slice::from_raw_parts(self.pbuf.pos, len) }
    }
  }

  #[inline]
  pub fn block_slice(&self) -> &[u8] {
    let len = unsafe { ng3::nghttp3_buf_len(&self.rbuf) };
    if len == 0 {
      &[]
    } else {
      unsafe { std::slice::from_raw_parts(self.rbuf.pos, len) }
    }
  }

  #[inline]
  pub fn enc_stream_slice(&self) -> &[u8] {
    let len = unsafe { ng3::nghttp3_buf_len(&self.ebuf) };
    if len == 0 {
      &[]
    } else {
      unsafe { std::slice::from_raw_parts(self.ebuf.pos, len) }
    }
  }

  #[inline]
  pub fn read_decoder(&mut self, data: &[u8]) {
    if data.is_empty() {
      return;
    }
    let rv =
      unsafe { ng3::nghttp3_qpack_encoder_read_decoder(self.enc, data.as_ptr(), data.len()) };
    assert_eq!(
      rv as usize,
      data.len(),
      "nghttp3_qpack_encoder_read_decoder failed: {rv}"
    );
  }
}

impl Drop for Ng3QpackEncoder {
  fn drop(&mut self) {
    unsafe {
      ng3::nghttp3_buf_free(&mut self.pbuf, self.mem);
      ng3::nghttp3_buf_free(&mut self.rbuf, self.mem);
      ng3::nghttp3_buf_free(&mut self.ebuf, self.mem);
      ng3::nghttp3_qpack_encoder_del(self.enc);
    }
  }
}

// ============================================================================
// ls-qpack direct C FFI decoder & encoder (ls-qpack-rs-sys)
// ============================================================================

struct LsqDecCtx {
  xhdr: lsq::lsxpack_header,
  buf: Vec<u8>,
  acc: u64,
  count: usize,
  record: bool,
  recorded: Vec<(Vec<u8>, Vec<u8>)>,
}

unsafe extern "C" fn lsq_dhi_unblocked(_hblock_ctx: *mut c_void) {}

unsafe extern "C" fn lsq_dhi_prepare_decode(
  hblock_ctx: *mut c_void,
  header: *mut lsq::lsxpack_header,
  space: size_t,
) -> *mut lsq::lsxpack_header {
  let ctx = unsafe { &mut *(hblock_ctx as *mut LsqDecCtx) };
  if space > ctx.buf.len() || space > u16::MAX as usize {
    return ptr::null_mut();
  }
  if header.is_null() {
    ctx.xhdr = lsq::lsxpack_header::default();
  }
  ctx.xhdr.buf = ctx.buf.as_mut_ptr().cast();
  ctx.xhdr.name_offset = 0;
  ctx.xhdr.val_len = (ctx.buf.len().min(u16::MAX as usize)) as u16;
  &mut ctx.xhdr
}

unsafe extern "C" fn lsq_dhi_process_header(
  hblock_ctx: *mut c_void,
  header: *mut lsq::lsxpack_header,
) -> c_int {
  let ctx = unsafe { &mut *(hblock_ctx as *mut LsqDecCtx) };
  let h = unsafe { &*header };
  let name_start = h.name_offset as usize;
  let name_len = h.name_len as usize;
  let val_start = h.val_offset as usize;
  let val_len = h.val_len as usize;
  let name = &ctx.buf[name_start..name_start + name_len];
  let val = &ctx.buf[val_start..val_start + val_len];
  ctx.count += 1;
  ctx.acc = ctx
    .acc
    .wrapping_add((name_len as u64).wrapping_add(val_len as u64));
  if ctx.record {
    ctx.recorded.push((name.to_vec(), val.to_vec()));
  }
  0
}

static LSQ_HSET_IF: lsq::lsqpack_dec_hset_if = lsq::lsqpack_dec_hset_if {
  dhi_unblocked: Some(lsq_dhi_unblocked),
  dhi_prepare_decode: Some(lsq_dhi_prepare_decode),
  dhi_process_header: Some(lsq_dhi_process_header),
};

pub struct LsqDecoder {
  dec: Box<lsq::lsqpack_dec>,
  ctx: Box<LsqDecCtx>,
  ack_buf: [u8; 16],
}

impl LsqDecoder {
  pub fn new(dyn_table_size: u32, max_risked_streams: u32) -> Self {
    let mut dec = Box::new(lsq::lsqpack_dec::default());
    unsafe {
      lsq::lsqpack_dec_init(
        &mut *dec,
        ptr::null_mut(),
        dyn_table_size,
        max_risked_streams,
        &LSQ_HSET_IF,
        0,
      );
    }
    let ctx = Box::new(LsqDecCtx {
      xhdr: lsq::lsxpack_header::default(),
      buf: vec![0u8; 65_535],
      acc: 0,
      count: 0,
      record: false,
      recorded: Vec::new(),
    });
    Self {
      dec,
      ctx,
      ack_buf: [0u8; 16],
    }
  }

  #[inline]
  pub fn feed_encoder(&mut self, data: &[u8]) {
    if data.is_empty() {
      return;
    }
    let rv = unsafe { lsq::lsqpack_dec_enc_in(&mut *self.dec, data.as_ptr(), data.len()) };
    assert_eq!(rv, 0, "lsqpack_dec_enc_in failed: {rv}");
  }

  /// Decodes a complete header block and returns `(acc, ack_len)`.
  #[inline]
  pub fn decode_block(&mut self, stream_id: u64, block: &[u8], record: bool) -> (u64, usize) {
    self.ctx.acc = 0;
    self.ctx.count = 0;
    self.ctx.record = record;
    if record {
      self.ctx.recorded.clear();
    }
    let mut ptr_in = block.as_ptr();
    let mut ack_len = self.ack_buf.len();
    let ctx_ptr: *mut LsqDecCtx = &mut *self.ctx;
    let status = unsafe {
      lsq::lsqpack_dec_header_in(
        &mut *self.dec,
        ctx_ptr as *mut c_void,
        stream_id,
        block.len(),
        &mut ptr_in,
        block.len(),
        self.ack_buf.as_mut_ptr(),
        &mut ack_len,
      )
    };
    assert_eq!(
      status,
      lsq::lsqpack_read_header_status_LQRHS_DONE,
      "lsqpack_dec_header_in status: {status}"
    );
    (self.ctx.acc, ack_len)
  }

  #[inline]
  pub fn ack_bytes(&self, len: usize) -> &[u8] {
    &self.ack_buf[..len]
  }

  #[inline]
  pub fn write_ici(&mut self, out: &mut [u8]) -> usize {
    if unsafe { lsq::lsqpack_dec_ici_pending(&*self.dec) } == 0 {
      return 0;
    }
    let n = unsafe { lsq::lsqpack_dec_write_ici(&mut *self.dec, out.as_mut_ptr(), out.len()) };
    assert!(n >= 0, "lsqpack_dec_write_ici failed: {n}");
    n as usize
  }

  pub fn take_recorded(&mut self) -> Vec<(Vec<u8>, Vec<u8>)> {
    std::mem::take(&mut self.ctx.recorded)
  }
}

impl Drop for LsqDecoder {
  fn drop(&mut self) {
    unsafe { lsq::lsqpack_dec_cleanup(&mut *self.dec) };
  }
}

/// Pre-packed `lsxpack_header` input block backed by a single contiguous byte buffer.
/// `hdrs` is kept private so Rust 2021+ closures cannot disjointly capture it
/// and drop `_buf` prematurely.
pub struct LsqHeaders {
  _buf: Vec<u8>,
  hdrs: Vec<lsq::lsxpack_header>,
}

impl LsqHeaders {
  pub fn from_oracle(oracle: &FieldListOracle) -> Self {
    let total: usize = oracle.fields.iter().map(|(n, v)| n.len() + v.len()).sum();
    let mut buf = Vec::with_capacity(total);
    let mut hdrs = Vec::with_capacity(oracle.fields.len());
    for (n, v) in &oracle.fields {
      let name_off = buf.len();
      buf.extend_from_slice(n.as_bytes());
      let val_off = buf.len();
      buf.extend_from_slice(v.as_bytes());
      hdrs.push(lsq::lsxpack_header {
        buf: ptr::null_mut(),
        name_offset: name_off as i32,
        val_offset: val_off as i32,
        name_len: n.len() as u16,
        val_len: v.len() as u16,
        ..Default::default()
      });
    }
    let base = buf.as_mut_ptr().cast();
    for h in &mut hdrs {
      h.buf = base;
    }
    Self { _buf: buf, hdrs }
  }

  #[inline]
  pub fn as_slice(&self) -> &[lsq::lsxpack_header] {
    &self.hdrs
  }
}

pub struct LsqEncoder {
  enc: Box<lsq::lsqpack_enc>,
  pub enc_buf: Vec<u8>,
  pub hdr_buf: Vec<u8>,
  pub out_block: Vec<u8>,
  pub sdtc: Vec<u8>,
}

impl LsqEncoder {
  pub fn new(max_table_size: u32, dyn_table_size: u32, max_risked_streams: u32) -> Self {
    let mut enc = Box::new(lsq::lsqpack_enc::default());
    let mut sdtc_raw = [0u8; 16];
    let mut sdtc_len = sdtc_raw.len();
    unsafe {
      lsq::lsqpack_enc_preinit(&mut *enc, ptr::null_mut());
      if dyn_table_size > 0 || max_table_size > 0 {
        let rv = lsq::lsqpack_enc_init(
          &mut *enc,
          ptr::null_mut(),
          max_table_size,
          dyn_table_size,
          max_risked_streams,
          lsq::lsqpack_enc_opts_LSQPACK_ENC_OPT_STAGE_2,
          sdtc_raw.as_mut_ptr(),
          &mut sdtc_len,
        );
        assert_eq!(rv, 0, "lsqpack_enc_init failed: {rv}");
      } else {
        sdtc_len = 0;
      }
    }
    Self {
      enc,
      enc_buf: vec![0u8; 16_384],
      hdr_buf: vec![0u8; 16_384],
      out_block: Vec::with_capacity(16_384),
      sdtc: sdtc_raw[..sdtc_len].to_vec(),
    }
  }

  /// Encodes one header block; returns `(header_block_len, enc_stream_len)`.
  /// The complete header block (prefix + encoded lines) is placed in `self.out_block`.
  #[inline]
  pub fn encode_block(
    &mut self,
    stream_id: u64,
    seqno: u32,
    hdrs: &[lsq::lsxpack_header],
  ) -> (usize, usize) {
    let rv = unsafe { lsq::lsqpack_enc_start_header(&mut *self.enc, stream_id, seqno) };
    assert_eq!(rv, 0, "lsqpack_enc_start_header failed: {rv}");
    let mut enc_off = 0usize;
    let mut hdr_off = 0usize;
    for h in hdrs {
      let mut enc_sz = self.enc_buf.len() - enc_off;
      let mut hdr_sz = self.hdr_buf.len() - hdr_off;
      let status = unsafe {
        lsq::lsqpack_enc_encode(
          &mut *self.enc,
          self.enc_buf.as_mut_ptr().add(enc_off),
          &mut enc_sz,
          self.hdr_buf.as_mut_ptr().add(hdr_off),
          &mut hdr_sz,
          h,
          0,
        )
      };
      assert_eq!(
        status,
        lsq::lsqpack_enc_status_LQES_OK,
        "lsqpack_enc_encode failed: {status}"
      );
      enc_off += enc_sz;
      hdr_off += hdr_sz;
    }
    let mut prefix = [0u8; 32];
    let plen = unsafe {
      lsq::lsqpack_enc_end_header(
        &mut *self.enc,
        prefix.as_mut_ptr(),
        prefix.len(),
        ptr::null_mut(),
      )
    };
    assert!(plen > 0, "lsqpack_enc_end_header failed: {plen}");
    let plen = plen as usize;
    self.out_block.clear();
    self.out_block.extend_from_slice(&prefix[..plen]);
    self.out_block.extend_from_slice(&self.hdr_buf[..hdr_off]);
    (self.out_block.len(), enc_off)
  }

  #[inline]
  pub fn feed_decoder(&mut self, data: &[u8]) {
    if data.is_empty() {
      return;
    }
    let rv = unsafe { lsq::lsqpack_enc_decoder_in(&mut *self.enc, data.as_ptr(), data.len()) };
    assert_eq!(rv, 0, "lsqpack_enc_decoder_in failed: {rv}");
  }
}

impl Drop for LsqEncoder {
  fn drop(&mut self) {
    unsafe { lsq::lsqpack_enc_cleanup(&mut *self.enc) };
  }
}

// ============================================================================
// nghttp3_conn (HTTP/3 connection state machine for 7c, 7d, 7e)
// ============================================================================

#[derive(Default)]
pub struct Ng3PeerState {
  pub headers_acc: u64,
  pub body_bytes: usize,
  pub body_acc: u64,
  pub end_headers_count: usize,
  pub end_stream_count: usize,
  pub record: bool,
  pub recorded_headers: Vec<(Vec<u8>, Vec<u8>)>,
  pub recorded_body: Vec<u8>,
  pub resp_body_ptr: *const u8,
  pub resp_body_len: usize,
}

unsafe extern "C" fn ng3_recv_header_cb(
  _conn: *mut ng3::nghttp3_conn,
  _stream_id: i64,
  _token: i32,
  name: *mut ng3::nghttp3_rcbuf,
  value: *mut ng3::nghttp3_rcbuf,
  _flags: u8,
  conn_user_data: *mut c_void,
  _stream_user_data: *mut c_void,
) -> c_int {
  let st = unsafe { &mut *(conn_user_data as *mut Ng3PeerState) };
  let nv = unsafe { ng3::nghttp3_rcbuf_get_buf(name) };
  let vv = unsafe { ng3::nghttp3_rcbuf_get_buf(value) };
  let nb = if nv.len == 0 {
    &[][..]
  } else {
    unsafe { std::slice::from_raw_parts(nv.base, nv.len) }
  };
  let vb = if vv.len == 0 {
    &[][..]
  } else {
    unsafe { std::slice::from_raw_parts(vv.base, vv.len) }
  };
  st.headers_acc = st
    .headers_acc
    .wrapping_add((nb.len() as u64).wrapping_add(vb.len() as u64));
  if st.record {
    st.recorded_headers.push((nb.to_vec(), vb.to_vec()));
  }
  0
}

unsafe extern "C" fn ng3_end_headers_cb(
  _conn: *mut ng3::nghttp3_conn,
  _stream_id: i64,
  _fin: c_int,
  conn_user_data: *mut c_void,
  _stream_user_data: *mut c_void,
) -> c_int {
  let st = unsafe { &mut *(conn_user_data as *mut Ng3PeerState) };
  st.end_headers_count += 1;
  0
}

unsafe extern "C" fn ng3_recv_data_cb(
  _conn: *mut ng3::nghttp3_conn,
  _stream_id: i64,
  data: *const u8,
  datalen: size_t,
  conn_user_data: *mut c_void,
  _stream_user_data: *mut c_void,
) -> c_int {
  let st = unsafe { &mut *(conn_user_data as *mut Ng3PeerState) };
  st.body_bytes += datalen;
  if datalen > 0 {
    let slice = unsafe { std::slice::from_raw_parts(data, datalen) };
    st.body_acc = st
      .body_acc
      .wrapping_add(slice[0] as u64)
      .wrapping_add(datalen as u64);
    if st.record {
      st.recorded_body.extend_from_slice(slice);
    }
  }
  0
}

unsafe extern "C" fn ng3_end_stream_cb(
  _conn: *mut ng3::nghttp3_conn,
  _stream_id: i64,
  conn_user_data: *mut c_void,
  _stream_user_data: *mut c_void,
) -> c_int {
  let st = unsafe { &mut *(conn_user_data as *mut Ng3PeerState) };
  st.end_stream_count += 1;
  0
}

unsafe extern "C" fn ng3_read_body_cb(
  _conn: *mut ng3::nghttp3_conn,
  _stream_id: i64,
  vec: *mut ng3::nghttp3_vec,
  veccnt: size_t,
  pflags: *mut u32,
  conn_user_data: *mut c_void,
  _stream_user_data: *mut c_void,
) -> ng3::nghttp3_ssize {
  let st = unsafe { &*(conn_user_data as *const Ng3PeerState) };
  unsafe {
    *pflags |= ng3::NGHTTP3_DATA_FLAG_EOF;
  }
  if st.resp_body_len == 0 || veccnt == 0 {
    return 0;
  }
  unsafe {
    (*vec).base = st.resp_body_ptr as *mut u8;
    (*vec).len = st.resp_body_len;
  }
  1
}

fn make_ng3_callbacks() -> ng3::nghttp3_callbacks {
  let mut cbs: ng3::nghttp3_callbacks = unsafe { std::mem::zeroed() };
  cbs.recv_header = Some(ng3_recv_header_cb);
  cbs.end_headers = Some(ng3_end_headers_cb);
  cbs.recv_data = Some(ng3_recv_data_cb);
  cbs.end_stream = Some(ng3_end_stream_cb);
  cbs
}

pub struct Ng3ConnPair {
  pub client: *mut ng3::nghttp3_conn,
  pub server: *mut ng3::nghttp3_conn,
  pub client_state: Box<Ng3PeerState>,
  pub server_state: Box<Ng3PeerState>,
  next_stream_id: i64,
}

impl Ng3ConnPair {
  pub fn new(qpack_cap: usize, qpack_blocked: usize, track_alloc: bool) -> Self {
    let mem = ng3_mem(track_alloc);
    let cbs = make_ng3_callbacks();
    let mut settings: ng3::nghttp3_settings = unsafe { std::mem::zeroed() };
    unsafe {
      ng3::nghttp3_settings_default_versioned(
        ng3::NGHTTP3_SETTINGS_VERSION as c_int,
        &mut settings,
      );
    }
    settings.qpack_max_dtable_capacity = qpack_cap;
    settings.qpack_encoder_max_dtable_capacity = qpack_cap;
    settings.qpack_blocked_streams = qpack_blocked;

    let mut client_state = Box::new(Ng3PeerState::default());
    let mut server_state = Box::new(Ng3PeerState::default());
    let mut client = ptr::null_mut();
    let mut server = ptr::null_mut();
    let rv = unsafe {
      ng3::nghttp3_conn_client_new_versioned(
        &mut client,
        ng3::NGHTTP3_CALLBACKS_VERSION as c_int,
        &cbs,
        ng3::NGHTTP3_SETTINGS_VERSION as c_int,
        &settings,
        mem,
        (&mut *client_state as *mut Ng3PeerState).cast(),
      )
    };
    assert_eq!(rv, 0, "nghttp3_conn_client_new failed: {rv}");

    let rv = unsafe {
      ng3::nghttp3_conn_server_new_versioned(
        &mut server,
        ng3::NGHTTP3_CALLBACKS_VERSION as c_int,
        &cbs,
        ng3::NGHTTP3_SETTINGS_VERSION as c_int,
        &settings,
        mem,
        (&mut *server_state as *mut Ng3PeerState).cast(),
      )
    };
    assert_eq!(rv, 0, "nghttp3_conn_server_new failed: {rv}");

    unsafe {
      assert_eq!(ng3::nghttp3_conn_bind_control_stream(client, 2), 0);
      assert_eq!(ng3::nghttp3_conn_bind_qpack_streams(client, 6, 10), 0);
      assert_eq!(ng3::nghttp3_conn_bind_control_stream(server, 3), 0);
      assert_eq!(ng3::nghttp3_conn_bind_qpack_streams(server, 7, 11), 0);
      ng3::nghttp3_conn_set_max_client_streams_bidi(server, 1u64 << 50);
    }

    let mut pair = Self {
      client,
      server,
      client_state,
      server_state,
      next_stream_id: 0,
    };
    pair.pump_both();
    pair
  }

  #[inline]
  pub fn pump_one(sender: *mut ng3::nghttp3_conn, receiver: *mut ng3::nghttp3_conn) -> bool {
    let mut vecs = [ng3::nghttp3_vec {
      base: ptr::null_mut(),
      len: 0,
    }; 8];
    let mut moved = false;
    loop {
      let mut sid: i64 = -1;
      let mut fin: c_int = 0;
      let nvec = unsafe {
        ng3::nghttp3_conn_writev_stream(sender, &mut sid, &mut fin, vecs.as_mut_ptr(), vecs.len())
      };
      assert!(nvec >= 0, "nghttp3_conn_writev_stream failed: {nvec}");
      if sid == -1 {
        break;
      }
      moved = true;
      let nvec = nvec as usize;
      let mut total = 0usize;
      if nvec == 0 {
        if fin != 0 {
          let r = unsafe { ng3::nghttp3_conn_read_stream(receiver, sid, ptr::null(), 0, 1) };
          assert!(r >= 0, "nghttp3_conn_read_stream(fin) failed: {r}");
        }
      } else {
        for (i, v) in vecs.iter().take(nvec).enumerate() {
          total += v.len;
          let is_fin = if fin != 0 && i + 1 == nvec { 1 } else { 0 };
          let r = unsafe { ng3::nghttp3_conn_read_stream(receiver, sid, v.base, v.len, is_fin) };
          assert!(r >= 0, "nghttp3_conn_read_stream failed: {r}");
        }
      }
      let rv = unsafe { ng3::nghttp3_conn_add_write_offset(sender, sid, total) };
      assert_eq!(rv, 0, "nghttp3_conn_add_write_offset failed: {rv}");
      if total > 0 {
        let rv = unsafe { ng3::nghttp3_conn_add_ack_offset(sender, sid, total as u64) };
        assert_eq!(rv, 0, "nghttp3_conn_add_ack_offset failed: {rv}");
      }
    }
    moved
  }

  #[inline]
  pub fn pump_both(&mut self) {
    loop {
      let a = Self::pump_one(self.client, self.server);
      let b = Self::pump_one(self.server, self.client);
      if !a && !b {
        break;
      }
    }
  }

  #[inline]
  pub fn exchange(
    &mut self,
    req_nvs: &[ng3::nghttp3_nv],
    resp_nvs: &[ng3::nghttp3_nv],
    resp_body: Option<&[u8]>,
    record: bool,
  ) -> u64 {
    let sid = self.next_stream_id;
    self.next_stream_id += 4;
    self.client_state.record = record;
    self.server_state.record = record;
    if record {
      self.client_state.recorded_headers.clear();
      self.client_state.recorded_body.clear();
      self.server_state.recorded_headers.clear();
      self.server_state.recorded_body.clear();
    }
    self.client_state.headers_acc = 0;
    self.client_state.body_bytes = 0;
    self.client_state.body_acc = 0;
    self.server_state.headers_acc = 0;
    self.server_state.body_bytes = 0;
    self.server_state.body_acc = 0;

    let rv = unsafe {
      ng3::nghttp3_conn_submit_request(
        self.client,
        sid,
        req_nvs.as_ptr(),
        req_nvs.len(),
        ptr::null(),
        ptr::null_mut(),
      )
    };
    assert_eq!(rv, 0, "nghttp3_conn_submit_request failed: {rv}");
    self.pump_both();

    let dr = ng3::nghttp3_data_reader {
      read_data: Some(ng3_read_body_cb),
    };
    let dr_ptr = match resp_body {
      Some(b) => {
        self.server_state.resp_body_ptr = b.as_ptr();
        self.server_state.resp_body_len = b.len();
        &dr as *const ng3::nghttp3_data_reader
      }
      None => {
        self.server_state.resp_body_ptr = ptr::null();
        self.server_state.resp_body_len = 0;
        ptr::null()
      }
    };
    let rv = unsafe {
      ng3::nghttp3_conn_submit_response(self.server, sid, resp_nvs.as_ptr(), resp_nvs.len(), dr_ptr)
    };
    assert_eq!(rv, 0, "nghttp3_conn_submit_response failed: {rv}");
    self.pump_both();

    // Retire the completed bidirectional stream on both sides (mirrors ngtcp2 stream close).
    unsafe {
      let _ = ng3::nghttp3_conn_close_stream(self.client, sid, ng3::NGHTTP3_H3_NO_ERROR as u64);
      let _ = ng3::nghttp3_conn_close_stream(self.server, sid, ng3::NGHTTP3_H3_NO_ERROR as u64);
    }

    self
      .server_state
      .headers_acc
      .wrapping_add(self.client_state.headers_acc)
      .wrapping_add(self.client_state.body_acc)
  }

  /// Feeds one raw HTTP/3 request stream sliced into `chunk_size`-byte pieces onto a fresh
  /// stream ID on the server connection, verifying all headers and body bytes.
  #[inline]
  pub fn feed_server_stream_chunks(&mut self, wire: &[u8], chunk_size: usize, record: bool) -> u64 {
    let sid = self.next_stream_id;
    self.next_stream_id += 4;
    self.server_state.record = record;
    if record {
      self.server_state.recorded_headers.clear();
      self.server_state.recorded_body.clear();
    }
    self.server_state.headers_acc = 0;
    self.server_state.body_bytes = 0;
    self.server_state.body_acc = 0;

    let mut off = 0usize;
    while off < wire.len() {
      let end = (off + chunk_size).min(wire.len());
      let is_fin = if end == wire.len() { 1 } else { 0 };
      let chunk = &wire[off..end];
      let r = unsafe {
        ng3::nghttp3_conn_read_stream(self.server, sid, chunk.as_ptr(), chunk.len(), is_fin)
      };
      assert!(r >= 0, "nghttp3_conn_read_stream failed: {r}");
      off = end;
    }
    unsafe {
      let _ = ng3::nghttp3_conn_close_stream(self.server, sid, ng3::NGHTTP3_H3_NO_ERROR as u64);
    }
    self
      .server_state
      .headers_acc
      .wrapping_add(self.server_state.body_acc)
  }
}

impl Drop for Ng3ConnPair {
  fn drop(&mut self) {
    unsafe {
      ng3::nghttp3_conn_del(self.client);
      ng3::nghttp3_conn_del(self.server);
    }
  }
}

pub fn verify_recorded(
  recorded: &[(Vec<u8>, Vec<u8>)],
  oracle: &FieldListOracle,
) -> Result<(), String> {
  verify_fields(
    oracle,
    recorded.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
  )
}
