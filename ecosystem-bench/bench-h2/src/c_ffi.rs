//! C FFI wrappers for `nghttp2` (`libnghttp2-sys`) and optional `ls-hpack`
//! (`LSHPACK_DIR`), with exact C allocation accounting when running `_alloc`.

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::ptr;

use bench_common::h2_h3::FieldListOracle;
use libnghttp2_sys as ng;

/// 16-byte alignment header prepended to C allocations only in `_alloc` mode
/// so `free` and `realloc` can report exact requested byte counts to
/// `bench_common::CountingAlloc`.
const HDR_SIZE: usize = 16;

unsafe extern "C" fn tracked_malloc(size: usize, _user: *mut c_void) -> *mut c_void {
  let Some(total) = size.checked_add(HDR_SIZE) else {
    return ptr::null_mut();
  };
  // SAFETY: `libc::malloc` returns a pointer aligned to at least `max_align_t` (16 on 64-bit).
  let raw = unsafe { libc::malloc(total) } as *mut u8;
  if raw.is_null() {
    return ptr::null_mut();
  }
  // SAFETY: `raw` has at least `HDR_SIZE` bytes reserved for the size prefix.
  unsafe {
    *(raw as *mut usize) = size;
  }
  bench_common::record_external_alloc(size);
  // SAFETY: Advancing by `HDR_SIZE` stays within the allocated block and preserves 16-byte align.
  unsafe { raw.add(HDR_SIZE) as *mut c_void }
}

unsafe extern "C" fn tracked_free(ptr_in: *mut c_void, _user: *mut c_void) {
  if ptr_in.is_null() {
    return;
  }
  // SAFETY: Pointer was allocated by `tracked_malloc` / `tracked_calloc` / `tracked_realloc`.
  let raw = unsafe { (ptr_in as *mut u8).sub(HDR_SIZE) };
  // SAFETY: Size header written at allocation time.
  let old_size = unsafe { *(raw as *const usize) };
  bench_common::record_external_free(old_size);
  // SAFETY: `raw` is the base pointer returned by `libc::malloc`/`calloc`/`realloc`.
  unsafe { libc::free(raw as *mut c_void) };
}

unsafe extern "C" fn tracked_calloc(nmemb: usize, size: usize, _user: *mut c_void) -> *mut c_void {
  let Some(req) = nmemb.checked_mul(size) else {
    return ptr::null_mut();
  };
  let Some(total) = req.checked_add(HDR_SIZE) else {
    return ptr::null_mut();
  };
  // SAFETY: `libc::calloc` zeroes `total` bytes.
  let raw = unsafe { libc::calloc(1, total) } as *mut u8;
  if raw.is_null() {
    return ptr::null_mut();
  }
  // SAFETY: `raw` holds the 16-byte header.
  unsafe {
    *(raw as *mut usize) = req;
  }
  bench_common::record_external_alloc(req);
  // SAFETY: Advancing by `HDR_SIZE` yields the zeroed user region.
  unsafe { raw.add(HDR_SIZE) as *mut c_void }
}

unsafe extern "C" fn tracked_realloc(
  ptr_in: *mut c_void,
  new_size: usize,
  user: *mut c_void,
) -> *mut c_void {
  if ptr_in.is_null() {
    // SAFETY: Delegates to `tracked_malloc`.
    return unsafe { tracked_malloc(new_size, user) };
  }
  if new_size == 0 {
    // SAFETY: Delegates to `tracked_free`.
    unsafe { tracked_free(ptr_in, user) };
    return ptr::null_mut();
  }
  let Some(total) = new_size.checked_add(HDR_SIZE) else {
    return ptr::null_mut();
  };
  // SAFETY: Pointer came from our tracked allocator.
  let old_raw = unsafe { (ptr_in as *mut u8).sub(HDR_SIZE) };
  // SAFETY: Header stores previous requested byte count.
  let old_size = unsafe { *(old_raw as *const usize) };
  // SAFETY: `old_raw` was obtained from libc allocator.
  let new_raw = unsafe { libc::realloc(old_raw as *mut c_void, total) } as *mut u8;
  if new_raw.is_null() {
    return ptr::null_mut();
  }
  // SAFETY: Write updated size header.
  unsafe {
    *(new_raw as *mut usize) = new_size;
  }
  bench_common::record_external_realloc(old_size, new_size);
  // SAFETY: Advance past header.
  unsafe { new_raw.add(HDR_SIZE) as *mut c_void }
}

struct SyncNg2Mem(UnsafeCell<ng::nghttp2_mem>);
// SAFETY: `TRACKED_NG2_MEM` holds only immutable function pointers and a null user_data;
// nghttp2 takes `*mut nghttp2_mem` by signature and never mutates the vtable.
unsafe impl Sync for SyncNg2Mem {}

static TRACKED_NG2_MEM: SyncNg2Mem = SyncNg2Mem(UnsafeCell::new(ng::nghttp2_mem {
  mem_user_data: ptr::null_mut(),
  malloc: Some(tracked_malloc),
  free: Some(tracked_free),
  calloc: Some(tracked_calloc),
  realloc: Some(tracked_realloc),
}));

/// Returns a `'static` pointer to the tracked `nghttp2_mem` table.
/// `nghttp2_hd_inflate_new2` and `nghttp2_hd_deflate_new2` retain this pointer
/// directly in `ctx.mem` for the lifetime of the inflater/deflater.
pub fn nghttp2_mem_ptr() -> *mut ng::nghttp2_mem {
  TRACKED_NG2_MEM.0.get()
}

/// Converts a `FieldListOracle` into `nghttp2_nv` descriptors borrowing directly
/// from `oracle` with `NGHTTP2_NV_FLAG_NO_COPY_NAME | NGHTTP2_NV_FLAG_NO_COPY_VALUE`.
pub fn to_nghttp2_nvs(oracle: &FieldListOracle) -> Vec<ng::nghttp2_nv> {
  let flags = (ng::NGHTTP2_NV_FLAG_NO_COPY_NAME | ng::NGHTTP2_NV_FLAG_NO_COPY_VALUE) as u8;
  oracle
    .fields
    .iter()
    .map(|(n, v)| ng::nghttp2_nv {
      name: n.as_ptr() as *mut u8,
      value: v.as_ptr() as *mut u8,
      namelen: n.len(),
      valuelen: v.len(),
      flags,
    })
    .collect()
}

/// Owned `nghttp2_nv` array with stable backing storage so timed loops avoid
/// per-iteration Rust descriptor allocation. `nvs` stays private so closures
/// cannot disjointly drop `_storage`.
pub struct Ng2Headers {
  _storage: Vec<(Vec<u8>, Vec<u8>)>,
  nvs: Vec<ng::nghttp2_nv>,
}

impl Ng2Headers {
  pub fn from_oracle(oracle: &FieldListOracle) -> Self {
    let flags = (ng::NGHTTP2_NV_FLAG_NO_COPY_NAME | ng::NGHTTP2_NV_FLAG_NO_COPY_VALUE) as u8;
    let storage: Vec<(Vec<u8>, Vec<u8>)> = oracle
      .fields
      .iter()
      .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
      .collect();
    let nvs = storage
      .iter()
      .map(|(n, v)| ng::nghttp2_nv {
        name: n.as_ptr() as *mut u8,
        value: v.as_ptr() as *mut u8,
        namelen: n.len(),
        valuelen: v.len(),
        flags,
      })
      .collect();
    Self {
      _storage: storage,
      nvs,
    }
  }

  #[inline]
  pub fn as_slice(&self) -> &[ng::nghttp2_nv] {
    &self.nvs
  }
}

/// Owned wrapper around `nghttp2_hd_inflater`.
pub struct NgInflater {
  raw: *mut ng::nghttp2_hd_inflater,
}

impl NgInflater {
  pub fn new(track_allocs: bool) -> Self {
    let mut raw = ptr::null_mut();
    let rc = if track_allocs {
      // SAFETY: `raw` is a valid out-pointer and `nghttp2_mem_ptr()` lives for `'static`.
      unsafe { ng::nghttp2_hd_inflate_new2(&mut raw, nghttp2_mem_ptr()) }
    } else {
      // SAFETY: `raw` is a valid out-pointer.
      unsafe { ng::nghttp2_hd_inflate_new(&mut raw) }
    };
    assert_eq!(rc, 0, "nghttp2_hd_inflate_new failed: {rc}");
    Self { raw }
  }

  #[inline]
  pub fn inflate_block<F>(&mut self, block: &[u8], mut on_field: F) -> Result<(), String>
  where
    F: FnMut(&[u8], &[u8]),
  {
    let mut ptr_in = block.as_ptr();
    let mut rem = block.len();
    loop {
      let mut nv = ng::nghttp2_nv {
        name: ptr::null_mut(),
        value: ptr::null_mut(),
        namelen: 0,
        valuelen: 0,
        flags: 0,
      };
      let mut flags: libc::c_int = 0;
      // SAFETY: `self.raw` is valid and `ptr_in..ptr_in+rem` lies within `block`.
      let rv = unsafe { ng::nghttp2_hd_inflate_hd3(self.raw, &mut nv, &mut flags, ptr_in, rem, 1) };
      if rv < 0 {
        return Err(format!("nghttp2_hd_inflate_hd3 failed: {rv}"));
      }
      let consumed = rv as usize;
      // SAFETY: `consumed <= rem` per nghttp2 contract.
      ptr_in = unsafe { ptr_in.add(consumed) };
      rem -= consumed;
      if (flags as u32 & ng::NGHTTP2_HD_INFLATE_EMIT) != 0 {
        // SAFETY: `nv.name`/`nv.value` are valid for `namelen`/`valuelen` until next inflate call.
        let name = if nv.namelen == 0 {
          &[][..]
        } else {
          unsafe { std::slice::from_raw_parts(nv.name, nv.namelen) }
        };
        let value = if nv.valuelen == 0 {
          &[][..]
        } else {
          unsafe { std::slice::from_raw_parts(nv.value, nv.valuelen) }
        };
        on_field(name, value);
      }
      if (flags as u32 & ng::NGHTTP2_HD_INFLATE_FINAL) != 0 {
        // SAFETY: Completes the header block per nghttp2 docs.
        unsafe { ng::nghttp2_hd_inflate_end_headers(self.raw) };
        break;
      }
      if (flags as u32 & ng::NGHTTP2_HD_INFLATE_EMIT) == 0 && rem == 0 {
        return Err(String::from(
          "nghttp2_hd_inflate_hd3 truncated without FINAL",
        ));
      }
    }
    Ok(())
  }
}

impl Drop for NgInflater {
  fn drop(&mut self) {
    // SAFETY: `self.raw` was initialized by `nghttp2_hd_inflate_new*`.
    unsafe { ng::nghttp2_hd_inflate_del(self.raw) };
  }
}

/// Owned wrapper around `nghttp2_hd_deflater`.
pub struct NgDeflater {
  raw: *mut ng::nghttp2_hd_deflater,
}

impl NgDeflater {
  pub fn new(max_table_size: usize, track_allocs: bool) -> Self {
    let mut raw = ptr::null_mut();
    let rc = if track_allocs {
      // SAFETY: `raw` is a valid out-pointer and `nghttp2_mem_ptr()` lives for `'static`.
      unsafe { ng::nghttp2_hd_deflate_new2(&mut raw, max_table_size, nghttp2_mem_ptr()) }
    } else {
      // SAFETY: `raw` is a valid out-pointer.
      unsafe { ng::nghttp2_hd_deflate_new(&mut raw, max_table_size) }
    };
    assert_eq!(rc, 0, "nghttp2_hd_deflate_new failed: {rc}");
    Self { raw }
  }

  #[inline]
  pub fn reset_table(&mut self, max_table_size: usize) {
    // SAFETY: Valid deflater handle.
    unsafe {
      let rc0 = ng::nghttp2_hd_deflate_change_table_size(self.raw, 0);
      assert_eq!(rc0, 0);
      let rc1 = ng::nghttp2_hd_deflate_change_table_size(self.raw, max_table_size);
      assert_eq!(rc1, 0);
    }
  }

  #[inline]
  pub fn change_table_size(&mut self, max_table_size: usize) {
    // SAFETY: Valid deflater handle.
    let rc = unsafe { ng::nghttp2_hd_deflate_change_table_size(self.raw, max_table_size) };
    assert_eq!(rc, 0, "nghttp2_hd_deflate_change_table_size failed: {rc}");
  }

  #[inline]
  pub fn deflate_pairs(
    &mut self,
    fields: &[(&[u8], &[u8])],
    no_index_cookie: bool,
    dst: &mut [u8],
  ) -> Result<usize, String> {
    let base_flags = (ng::NGHTTP2_NV_FLAG_NO_COPY_NAME | ng::NGHTTP2_NV_FLAG_NO_COPY_VALUE) as u8;
    let no_idx = ng::NGHTTP2_NV_FLAG_NO_INDEX as u8;
    let nvs: Vec<ng::nghttp2_nv> = fields
      .iter()
      .map(|(n, v)| {
        let flags = if no_index_cookie && *n == b"cookie" {
          base_flags | no_idx
        } else {
          base_flags
        };
        ng::nghttp2_nv {
          name: n.as_ptr() as *mut u8,
          value: v.as_ptr() as *mut u8,
          namelen: n.len(),
          valuelen: v.len(),
          flags,
        }
      })
      .collect();
    self.deflate_block(&nvs, dst)
  }

  #[inline]
  pub fn deflate_block(&mut self, nvs: &[ng::nghttp2_nv], dst: &mut [u8]) -> Result<usize, String> {
    // SAFETY: `self.raw`, `dst`, and `nvs` are valid.
    let rv = unsafe {
      ng::nghttp2_hd_deflate_hd2(
        self.raw,
        dst.as_mut_ptr(),
        dst.len(),
        nvs.as_ptr(),
        nvs.len(),
      )
    };
    if rv < 0 {
      return Err(format!("nghttp2_hd_deflate_hd2 failed: {rv}"));
    }
    Ok(rv as usize)
  }
}

impl Drop for NgDeflater {
  fn drop(&mut self) {
    // SAFETY: `self.raw` was created by `nghttp2_hd_deflate_new*`.
    unsafe { ng::nghttp2_hd_deflate_del(self.raw) };
  }
}

#[cfg(has_ls_hpack)]
pub mod ls_hpack {
  use super::*;

  #[repr(C)]
  struct LshpackDecWrap {
    _unused: [u8; 0],
  }

  #[repr(C)]
  struct LshpackEncWrap {
    _unused: [u8; 0],
  }

  type FieldCb = unsafe extern "C" fn(
    ctx: *mut c_void,
    name: *const u8,
    name_len: usize,
    val: *const u8,
    val_len: usize,
  );

  unsafe extern "C" {
    fn lshpack_shim_dec_new(
      alloc_ctx: *mut c_void,
      alloc_fn: Option<unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void>,
      free_fn: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    ) -> *mut LshpackDecWrap;
    fn lshpack_shim_dec_free(w: *mut LshpackDecWrap);
    fn lshpack_shim_dec_decode_block(
      w: *mut LshpackDecWrap,
      src: *const u8,
      src_len: usize,
      scratch: *mut libc::c_char,
      scratch_len: usize,
      cb: FieldCb,
      cb_ctx: *mut c_void,
    ) -> libc::c_int;

    fn lshpack_shim_enc_new(
      alloc_ctx: *mut c_void,
      alloc_fn: Option<unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void>,
      free_fn: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    ) -> *mut LshpackEncWrap;
    fn lshpack_shim_enc_free(w: *mut LshpackEncWrap);
    fn lshpack_shim_enc_reset(w: *mut LshpackEncWrap, max_cap: libc::c_uint);
    fn lshpack_shim_enc_encode_block(
      w: *mut LshpackEncWrap,
      buf: *const libc::c_char,
      name_offsets: *const usize,
      name_lens: *const usize,
      val_offsets: *const usize,
      val_lens: *const usize,
      count: usize,
      dst: *mut u8,
      dst_cap: usize,
    ) -> isize;
  }

  unsafe extern "C" fn ls_malloc(ctx: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: Delegates to `tracked_malloc`.
    unsafe { tracked_malloc(size, ctx) }
  }

  unsafe extern "C" fn ls_free(ctx: *mut c_void, ptr_in: *mut c_void) {
    // SAFETY: Delegates to `tracked_free`.
    unsafe { tracked_free(ptr_in, ctx) }
  }

  pub struct LsHpackDecoder {
    raw: *mut LshpackDecWrap,
  }

  impl LsHpackDecoder {
    pub fn new(track_allocs: bool) -> Self {
      let raw = if track_allocs {
        // SAFETY: Valid callbacks.
        unsafe { lshpack_shim_dec_new(ptr::null_mut(), Some(ls_malloc), Some(ls_free)) }
      } else {
        // SAFETY: NULL allocator uses default malloc/free.
        unsafe { lshpack_shim_dec_new(ptr::null_mut(), None, None) }
      };
      assert!(!raw.is_null(), "lshpack_shim_dec_new failed");
      Self { raw }
    }

    #[inline]
    pub fn decode_block<F>(
      &mut self,
      block: &[u8],
      scratch: &mut [u8],
      mut on_field: F,
    ) -> Result<(), String>
    where
      F: FnMut(&[u8], &[u8]),
    {
      unsafe extern "C" fn trampoline<F: FnMut(&[u8], &[u8])>(
        ctx: *mut c_void,
        name: *const u8,
        name_len: usize,
        val: *const u8,
        val_len: usize,
      ) {
        // SAFETY: `ctx` points to our `on_field` closure for the duration of `decode_block`.
        let cb = unsafe { &mut *(ctx as *mut F) };
        // SAFETY: `name` and `val` are valid slices inside `scratch`.
        let n = if name_len == 0 {
          &[][..]
        } else {
          unsafe { std::slice::from_raw_parts(name, name_len) }
        };
        let v = if val_len == 0 {
          &[][..]
        } else {
          unsafe { std::slice::from_raw_parts(val, val_len) }
        };
        cb(n, v);
      }

      // SAFETY: `self.raw`, `block`, and `scratch` are valid for the call.
      let rc = unsafe {
        lshpack_shim_dec_decode_block(
          self.raw,
          block.as_ptr(),
          block.len(),
          scratch.as_mut_ptr() as *mut libc::c_char,
          scratch.len(),
          trampoline::<F>,
          (&mut on_field as *mut F).cast(),
        )
      };
      if rc != 0 {
        return Err(format!("lshpack_dec_decode failed: {rc}"));
      }
      Ok(())
    }
  }

  impl Drop for LsHpackDecoder {
    fn drop(&mut self) {
      // SAFETY: Created by `lshpack_shim_dec_new`.
      unsafe { lshpack_shim_dec_free(self.raw) };
    }
  }

  /// Contiguous name+value backing buffer with offset arrays for `lsxpack_header_set_offset2`.
  pub struct LsHpackBlockInput {
    buf: Vec<u8>,
    name_offsets: Vec<usize>,
    name_lens: Vec<usize>,
    val_offsets: Vec<usize>,
    val_lens: Vec<usize>,
  }

  impl LsHpackBlockInput {
    pub fn from_oracle(oracle: &FieldListOracle) -> Self {
      let mut buf = Vec::with_capacity(oracle.raw_bytes);
      let mut name_offsets = Vec::with_capacity(oracle.count);
      let mut name_lens = Vec::with_capacity(oracle.count);
      let mut val_offsets = Vec::with_capacity(oracle.count);
      let mut val_lens = Vec::with_capacity(oracle.count);
      for (n, v) in &oracle.fields {
        name_offsets.push(buf.len());
        name_lens.push(n.len());
        buf.extend_from_slice(n.as_bytes());
        val_offsets.push(buf.len());
        val_lens.push(v.len());
        buf.extend_from_slice(v.as_bytes());
      }
      Self {
        buf,
        name_offsets,
        name_lens,
        val_offsets,
        val_lens,
      }
    }
  }

  pub struct LsHpackEncoder {
    raw: *mut LshpackEncWrap,
  }

  impl LsHpackEncoder {
    pub fn new(track_allocs: bool) -> Self {
      let raw = if track_allocs {
        // SAFETY: Valid callbacks.
        unsafe { lshpack_shim_enc_new(ptr::null_mut(), Some(ls_malloc), Some(ls_free)) }
      } else {
        // SAFETY: NULL allocator uses default malloc/free.
        unsafe { lshpack_shim_enc_new(ptr::null_mut(), None, None) }
      };
      assert!(!raw.is_null(), "lshpack_shim_enc_new failed");
      Self { raw }
    }

    #[inline]
    pub fn reset(&mut self, max_cap: u32) {
      // SAFETY: Valid encoder handle.
      unsafe { lshpack_shim_enc_reset(self.raw, max_cap as libc::c_uint) };
    }

    #[inline]
    pub fn encode_block(
      &mut self,
      input: &LsHpackBlockInput,
      dst: &mut [u8],
    ) -> Result<usize, String> {
      // SAFETY: All slices have matching length `input.name_offsets.len()` and offsets inside `buf`.
      let rv = unsafe {
        lshpack_shim_enc_encode_block(
          self.raw,
          input.buf.as_ptr() as *const libc::c_char,
          input.name_offsets.as_ptr(),
          input.name_lens.as_ptr(),
          input.val_offsets.as_ptr(),
          input.val_lens.as_ptr(),
          input.name_offsets.len(),
          dst.as_mut_ptr(),
          dst.len(),
        )
      };
      if rv < 0 {
        return Err(format!("lshpack_enc_encode failed: {rv}"));
      }
      Ok(rv as usize)
    }
  }

  impl Drop for LsHpackEncoder {
    fn drop(&mut self) {
      // SAFETY: Created by `lshpack_shim_enc_new`.
      unsafe { lshpack_shim_enc_free(self.raw) };
    }
  }
}
