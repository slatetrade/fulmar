//! Suite 4: HTTP semantics benchmarks (`http-semantics` vs `mime`, `mediatype`,
//! `httpdate`, and `multer`).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::str::FromStr;
use std::task::{Context, Poll, Waker};

use bench_common::fixtures::{
  ACCEPT_SRC, CONTENT_TYPE_SRC, FNV_OFFSET, HTTP_DATES, LONG_VALUE_SRC, MULTIPART_BOUNDARY,
  MultipartFixture, fixture_lines, fnv1a_ascii_lower, fnv1a_byte, fnv1a_bytes,
};
use bench_common::{BenchCase, CaseMeta};
use bytes::Bytes;
use futures_core::Stream;
use http_semantics::{
  date,
  grammar::{self, ParamValue},
  media, multipart,
};

pub fn crate_versions() -> BTreeMap<&'static str, &'static str> {
  let mut m = BTreeMap::new();
  m.insert("http-semantics", "workspace (std+memspan)");
  m.insert("mime", "0.3.18");
  m.insert("mediatype", "0.23.0");
  m.insert("httpdate", "1.0.4");
  m.insert("multer", "3.1.0");
  m
}

fn strip_outer_quotes(s: &str) -> &str {
  s.strip_prefix('"')
    .and_then(|rest| rest.strip_suffix('"'))
    .unwrap_or(s)
}

fn parse_q_thousandths(raw: &str) -> Result<u16, String> {
  let bytes = raw.as_bytes();
  let (&first, rest) = bytes
    .split_first()
    .ok_or_else(|| format!("empty q `{raw}`"))?;
  let one = match first {
    b'0' => false,
    b'1' => true,
    _ => return Err(format!("bad q `{raw}`")),
  };
  let digits = match rest.split_first() {
    None => return Ok(if one { 1000 } else { 0 }),
    Some((&b'.', d)) => d,
    Some(_) => return Err(format!("bad q `{raw}`")),
  };
  if digits.len() > 3 {
    return Err(format!("bad q `{raw}`"));
  }
  if one {
    if digits.iter().all(|&b| b == b'0') {
      return Ok(1000);
    }
    return Err(format!("bad q `{raw}`"));
  }
  let mut thousandths: u16 = 0;
  let scales = [100u16, 10, 1];
  for (&d, &scale) in digits.iter().zip(scales.iter()) {
    if !d.is_ascii_digit() {
      return Err(format!("bad q `{raw}`"));
    }
    thousandths += u16::from(d - b'0') * scale;
  }
  Ok(thousandths)
}

fn hash_media_type(
  mut h: u64,
  ty: &str,
  subty: &str,
  suffix: Option<&str>,
  params: impl Iterator<Item = (String, String)>,
) -> u64 {
  h = fnv1a_ascii_lower(h, ty.as_bytes());
  h = fnv1a_byte(h, b'/');
  h = fnv1a_ascii_lower(h, subty.as_bytes());
  if let Some(suf) = suffix {
    h = fnv1a_byte(h, b'+');
    h = fnv1a_ascii_lower(h, suf.as_bytes());
  }
  for (k, v) in params {
    h = fnv1a_byte(h, b';');
    h = fnv1a_ascii_lower(h, k.as_bytes());
    h = fnv1a_byte(h, b'=');
    if k.eq_ignore_ascii_case("charset") {
      h = fnv1a_ascii_lower(h, v.as_bytes());
    } else {
      h = fnv1a_bytes(h, v.as_bytes());
    }
  }
  fnv1a_byte(h, b'\n')
}

fn content_type_oracle(lines: &[&'static str]) -> Result<u64, String> {
  let mut h = FNV_OFFSET;
  for &line in lines {
    let mt = media::media_type(line.as_bytes())
      .map_err(|e| format!("http-semantics media_type failed on `{line}`: {e:?}"))?;
    let mut params = Vec::new();
    for p in mt.params() {
      let (k, v) = p.map_err(|e| format!("http-semantics param failed: {e:?}"))?;
      let name = std::str::from_utf8(k).unwrap_or_default().to_string();
      let val = match v {
        ParamValue::Token(b) | ParamValue::Quoted(b) => {
          std::str::from_utf8(b).unwrap_or_default().to_string()
        }
        _ => String::new(),
      };
      params.push((name, val));
    }
    h = hash_media_type(h, mt.ty(), mt.subtype(), None, params.into_iter());
  }
  Ok(h)
}

fn suite_4a() -> Vec<BenchCase> {
  let lines = fixture_lines(CONTENT_TYPE_SRC);
  let input_bytes: usize = lines.iter().map(|s| s.len()).sum();
  let expected_hash = content_type_oracle(&lines).expect("valid content_type fixture");
  let byte_lines: Vec<&'static [u8]> = lines.iter().map(|s| s.as_bytes()).collect();
  let mut out = Vec::new();

  // http-semantics::media::media_type
  {
    let l_check = lines.clone();
    let b_run = byte_lines;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4a_content_type",
        workload_label: "4a. Content-Type (16 vals, 509 B)",
        operation_group: "media_type",
        contender_id: "fulmar",
        input_bytes,
        implementation: "http-semantics::media::media_type",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "checks type, subtype and parameters; borrows the input",
      },
      check: Box::new(move || {
        let got = content_type_oracle(&l_check)?;
        if got != expected_hash {
          return Err(format!("hash {got:#x} != {expected_hash:#x}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for &val in black_box(b_run.as_slice()) {
          let mt = media::media_type(val).expect("media_type");
          acc = acc.wrapping_add(mt.ty().len() as u64 + mt.subtype().len() as u64);
          for p in mt.params() {
            let (k, v) = p.expect("param");
            let vlen = match v {
              ParamValue::Token(b) | ParamValue::Quoted(b) => b.len(),
              _ => 0,
            };
            acc = acc.wrapping_add(k.len() as u64 + vlen as u64);
          }
        }
        acc
      }),
    });
  }

  // mime::Mime::from_str
  {
    let l_check = lines.clone();
    let l_run = lines.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4a_content_type",
        workload_label: "4a. Content-Type (16 vals, 509 B)",
        operation_group: "media_type_owned",
        contender_id: "mime",
        input_bytes,
        implementation: "mime::Mime::from_str",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "checks the grammar; owns a lowercased copy",
      },
      check: Box::new(move || {
        let mut h = FNV_OFFSET;
        for &line in &l_check {
          let m =
            mime::Mime::from_str(line).map_err(|e| format!("mime failed on `{line}`: {e}"))?;
          let params = m
            .params()
            .map(|(k, v)| (k.as_str().to_string(), v.as_str().to_string()));
          h = hash_media_type(
            h,
            m.type_().as_str(),
            m.subtype().as_str(),
            m.suffix().map(|s| s.as_str()),
            params,
          );
        }
        if h != expected_hash {
          return Err(format!("mime hash {h:#x} != {expected_hash:#x}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for &line in black_box(l_run.as_slice()) {
          let m = mime::Mime::from_str(line).expect("mime");
          acc = acc.wrapping_add(
            m.type_().as_str().len() as u64
              + m.subtype().as_str().len() as u64
              + m.suffix().map_or(0, |s| s.as_str().len()) as u64,
          );
          for (k, v) in m.params() {
            acc = acc.wrapping_add(k.as_str().len() as u64 + v.as_str().len() as u64);
          }
        }
        acc
      }),
    });
  }

  // mediatype::MediaType::parse
  {
    let l_check = lines.clone();
    let l_run = lines;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4a_content_type",
        workload_label: "4a. Content-Type (16 vals, 509 B)",
        operation_group: "media_type_alloc",
        contender_id: "mediatype",
        input_bytes,
        implementation: "mediatype::MediaType::parse",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "checks the grammar; allocates a list of parameters",
      },
      check: Box::new(move || {
        let mut h = FNV_OFFSET;
        for &line in &l_check {
          let m = mediatype::MediaType::parse(line)
            .map_err(|e| format!("mediatype failed on `{line}`: {e:?}"))?;
          let params = m.params.iter().map(|(k, v)| {
            (
              k.as_str().to_string(),
              strip_outer_quotes(v.as_str()).to_string(),
            )
          });
          h = hash_media_type(
            h,
            m.ty.as_str(),
            m.subty.as_str(),
            m.suffix.map(|s| s.as_str()),
            params,
          );
        }
        if h != expected_hash {
          return Err(format!("mediatype hash {h:#x} != {expected_hash:#x}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for &line in black_box(l_run.as_slice()) {
          let m = mediatype::MediaType::parse(line).expect("mediatype");
          acc = acc.wrapping_add(
            m.ty.as_str().len() as u64
              + m.subty.as_str().len() as u64
              + m.suffix.map_or(0, |s| s.as_str().len()) as u64,
          );
          for (k, v) in m.params.iter() {
            let val = strip_outer_quotes(v.as_str());
            acc = acc.wrapping_add(k.as_str().len() as u64 + val.len() as u64);
          }
        }
        acc
      }),
    });
  }

  out
}

fn accept_oracle(joined: &str) -> Result<(usize, u64), String> {
  let mut count = 0usize;
  let mut h = FNV_OFFSET;
  for range in media::accept([joined.as_bytes()]) {
    let r = range.map_err(|e| format!("http-semantics accept failed: {e:?}"))?;
    count += 1;
    let ty = r.ty().unwrap_or("*");
    let sub = r.subtype().unwrap_or("*");
    let q = r.weight().thousandths();
    let mut params = Vec::new();
    for p in r.params() {
      let (k, v) = p.map_err(|e| format!("http-semantics accept param failed: {e:?}"))?;
      let name = std::str::from_utf8(k).unwrap_or_default().to_string();
      let val = match v {
        ParamValue::Token(b) | ParamValue::Quoted(b) => {
          std::str::from_utf8(b).unwrap_or_default().to_string()
        }
        _ => String::new(),
      };
      params.push((name, val));
    }
    h = hash_media_type(h, ty, sub, None, params.into_iter());
    h = fnv1a_bytes(h, &q.to_le_bytes());
  }
  Ok((count, h))
}

fn suite_4b() -> Vec<BenchCase> {
  let lines = fixture_lines(ACCEPT_SRC);
  let joined = lines.join(", ");
  let input_bytes = joined.len();
  let (expected_count, expected_hash) = accept_oracle(&joined).expect("valid accept fixture");
  let mut out = Vec::new();

  // http-semantics::media::accept
  {
    let j_check = joined.clone();
    let j_run = joined.as_bytes().to_vec();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4b_accept",
        workload_label: "4b. Accept (16 ranges, 420 B)",
        operation_group: "accept_list",
        contender_id: "fulmar",
        input_bytes,
        implementation: "http-semantics::media::accept",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "checks each range and reads its weight; borrows the input",
      },
      check: Box::new(move || {
        let (c, h) = accept_oracle(&j_check)?;
        if c != expected_count || h != expected_hash {
          return Err(format!(
            "mismatch {c}/{expected_count} {h:#x}/{expected_hash:#x}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for range in media::accept([black_box(j_run.as_slice())]) {
          let r = range.expect("accept range");
          acc = acc.wrapping_add(
            r.ty().map_or(1, str::len) as u64
              + r.subtype().map_or(1, str::len) as u64
              + u64::from(r.weight().thousandths()),
          );
          for p in r.params() {
            let (k, v) = p.expect("accept param");
            let vlen = match v {
              ParamValue::Token(b) | ParamValue::Quoted(b) => b.len(),
              _ => 0,
            };
            acc = acc.wrapping_add(k.len() as u64 + vlen as u64);
          }
        }
        acc
      }),
    });
  }

  // mediatype::MediaTypeList
  {
    let j_check = joined.clone();
    let j_run = joined;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4b_accept",
        workload_label: "4b. Accept (16 ranges, 420 B)",
        operation_group: "accept_list_alloc",
        contender_id: "mediatype",
        input_bytes,
        implementation: "mediatype::MediaTypeList",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "checks each range, allocates its parameters; the harness reads the weight",
      },
      check: Box::new(move || {
        let mut count = 0usize;
        let mut h = FNV_OFFSET;
        for item in mediatype::MediaTypeList::new(&j_check) {
          let m = item.map_err(|e| format!("mediatype list failed: {e:?}"))?;
          count += 1;
          let mut q_thousandths: u16 = 1000;
          let mut params = Vec::new();
          for (k, v) in m.params.iter() {
            let ks = k.as_str();
            let vs = strip_outer_quotes(v.as_str());
            if ks.eq_ignore_ascii_case("q") {
              q_thousandths = parse_q_thousandths(vs)?;
            } else {
              params.push((ks.to_string(), vs.to_string()));
            }
          }
          h = hash_media_type(
            h,
            m.ty.as_str(),
            m.subty.as_str(),
            m.suffix.map(|s| s.as_str()),
            params.into_iter(),
          );
          h = fnv1a_bytes(h, &q_thousandths.to_le_bytes());
        }
        if count != expected_count || h != expected_hash {
          return Err(format!(
            "mediatype accept mismatch {count}/{expected_count} {h:#x}/{expected_hash:#x}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for item in mediatype::MediaTypeList::new(black_box(j_run.as_str())) {
          let m = item.expect("mediatype list");
          let mut q_thousandths: u16 = 1000;
          let mut param_acc = 0u64;
          for (k, v) in m.params.iter() {
            let ks = k.as_str();
            let vs = strip_outer_quotes(v.as_str());
            if ks.eq_ignore_ascii_case("q") {
              q_thousandths = parse_q_thousandths(vs).expect("q value");
            } else {
              param_acc = param_acc.wrapping_add(ks.len() as u64 + vs.len() as u64);
            }
          }
          acc = acc.wrapping_add(
            m.ty.as_str().len() as u64
              + m.subty.as_str().len() as u64
              + m.suffix.map_or(0, |s| s.as_str().len()) as u64
              + u64::from(q_thousandths)
              + param_acc,
          );
        }
        acc
      }),
    });
  }

  out
}

fn suite_4c() -> Vec<BenchCase> {
  let input_bytes: usize = HTTP_DATES.iter().map(|(s, _)| s.len()).sum();
  let mut out = Vec::new();

  // http-semantics::date
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite4",
      workload_id: "4c_http_date",
      workload_label: "4c. HTTP-Date (8 timestamps)",
      operation_group: "http_date",
      contender_id: "fulmar",
      input_bytes,
      implementation: "http-semantics::date",
      is_fulmar: true,
      fulmar_variant: "default",
      is_reference_floor: false,
      scope_note: "the three date forms of RFC 9110",
    },
    check: Box::new(|| {
      let mut buf = [0u8; 32];
      for &(input, expected) in HTTP_DATES {
        let parsed = date::parse_http_date(input.as_bytes())
          .map_err(|e| format!("http-semantics date parse failed on `{input}`: {e:?}"))?;
        let n = date::format_imf_fixdate(&parsed, &mut buf)
          .map_err(|e| format!("http-semantics date fmt failed: {e:?}"))?;
        if &buf[..n] != expected.as_bytes() {
          return Err(format!(
            "date mismatch on `{input}`: `{}` != `{expected}`",
            String::from_utf8_lossy(&buf[..n])
          ));
        }
      }
      Ok(())
    }),
    run: Box::new(|| {
      let mut buf = [0u8; 32];
      let mut acc = 0u64;
      for &(input, _) in black_box(HTTP_DATES) {
        let parsed = date::parse_http_date(input.as_bytes()).expect("parse_http_date");
        let n = date::format_imf_fixdate(&parsed, &mut buf).expect("format_imf_fixdate");
        let formatted = black_box(&buf[..n]);
        acc = acc.wrapping_add(formatted.len() as u64);
      }
      acc
    }),
  });

  // httpdate::HttpDate (FromStr + Display into reused buffer, zero alloc)
  {
    let mut buf = String::with_capacity(64);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4c_http_date",
        workload_label: "4c. HTTP-Date (8 timestamps)",
        operation_group: "http_date",
        contender_id: "httpdate",
        input_bytes,
        implementation: "httpdate::HttpDate (FromStr + Display)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "the three date forms; reused output buffer",
      },
      check: Box::new(|| {
        let mut b = String::with_capacity(64);
        for &(input, expected) in HTTP_DATES {
          let dt = httpdate::HttpDate::from_str(input)
            .map_err(|e| format!("HttpDate parse failed on `{input}`: {e}"))?;
          b.clear();
          write!(&mut b, "{dt}").map_err(|e| format!("HttpDate fmt failed: {e}"))?;
          if b != expected {
            return Err(format!(
              "httpdate::HttpDate mismatch on `{input}`: `{b}` != `{expected}`"
            ));
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut acc = 0u64;
        for &(input, _) in black_box(HTTP_DATES) {
          let dt = httpdate::HttpDate::from_str(input).expect("HttpDate parse");
          buf.clear();
          write!(&mut buf, "{dt}").expect("HttpDate fmt");
          let bytes = black_box(buf.as_bytes());
          acc = acc.wrapping_add(bytes.len() as u64);
        }
        acc
      }),
    });
  }

  // httpdate convenience API (SystemTime + String alloc)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite4",
      workload_id: "4c_http_date",
      workload_label: "4c. HTTP-Date (8 timestamps)",
      operation_group: "http_date_owned",
      contender_id: "httpdate",
      input_bytes,
      implementation: "httpdate (parse_http_date + fmt_http_date)",
      is_fulmar: false,
      fulmar_variant: "",
      is_reference_floor: false,
      scope_note: "the crate's two functions; a new String each time",
    },
    check: Box::new(|| {
      for &(input, expected) in HTTP_DATES {
        let ts = httpdate::parse_http_date(input)
          .map_err(|e| format!("httpdate parse failed on `{input}`: {e}"))?;
        let formatted = httpdate::fmt_http_date(ts);
        if formatted != expected {
          return Err(format!(
            "httpdate mismatch on `{input}`: `{formatted}` != `{expected}`"
          ));
        }
      }
      Ok(())
    }),
    run: Box::new(|| {
      let mut acc = 0u64;
      for &(input, _) in black_box(HTTP_DATES) {
        let ts = httpdate::parse_http_date(input).expect("httpdate parse");
        let formatted = httpdate::fmt_http_date(ts);
        let bytes = black_box(formatted.as_bytes());
        acc = acc.wrapping_add(bytes.len() as u64);
      }
      acc
    }),
  });

  out
}

struct OneChunkStream(Option<Bytes>);

impl Stream for OneChunkStream {
  type Item = Result<Bytes, Infallible>;

  fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    Poll::Ready(self.0.take().map(Ok))
  }
}

fn suite_4d() -> Vec<BenchCase> {
  let fixture = MultipartFixture::build(65_536);
  let input_bytes = fixture.expected_len;
  let exp_len = fixture.expected_len;
  let exp_hash = fixture.payload_hash;
  let mut out = Vec::new();

  // http-semantics::multipart::Framer
  {
    let body_check = fixture.body.clone();
    let body_run = fixture.body.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4d_multipart",
        workload_label: "4d. multipart/form-data (64 KiB bin)",
        operation_group: "multipart_framing",
        contender_id: "fulmar",
        input_bytes,
        implementation: "http-semantics::multipart::Framer",
        is_fulmar: true,
        fulmar_variant: "default",
        is_reference_floor: false,
        scope_note: "frames the parts, borrowing; head lines are read on demand",
      },
      check: Box::new(move || {
        let mut framer = multipart::Framer::new(MULTIPART_BOUNDARY, 1024)
          .map_err(|e| format!("framer new failed: {e:?}"))?;
        let mut events = framer.feed(&body_check);
        let mut len = 0usize;
        let mut hash = FNV_OFFSET;
        let mut saw_part_head = false;
        let mut ended = false;
        while let Some(ev) = events.next() {
          match ev.map_err(|e| format!("framer err: {e:?}"))? {
            multipart::Event::PartStart(head) => {
              let cd = head
                .header(b"content-disposition")
                .ok_or_else(|| String::from("missing Content-Disposition part header"))?;
              let ct = head
                .header(b"content-type")
                .ok_or_else(|| String::from("missing Content-Type part header"))?;
              if !cd.windows(6).any(|w| w == b"upload")
                || !ct.windows(24).any(|w| w == b"application/octet-stream")
              {
                return Err(String::from("part header metadata mismatch"));
              }
              saw_part_head = true;
            }
            multipart::Event::Data(d) => {
              len += d.len();
              hash = fnv1a_bytes(hash, d);
            }
            multipart::Event::End => ended = true,
            _ => {}
          }
        }
        if !saw_part_head || !ended || len != exp_len || hash != exp_hash {
          return Err(format!(
            "multipart mismatch head={saw_part_head} ended={ended} len={len}/{exp_len} hash={hash:#x}/{exp_hash:#x}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut framer = multipart::Framer::new(MULTIPART_BOUNDARY, 1024).expect("framer");
        let mut events = framer.feed(black_box(body_run.as_slice()));
        let mut total = 0u64;
        while let Some(ev) = events.next() {
          match ev.expect("multipart event") {
            multipart::Event::PartStart(head) => {
              total = total.wrapping_add(black_box(head.len()) as u64);
            }
            multipart::Event::Data(d) => {
              let chunk = black_box(d);
              total = total.wrapping_add(chunk.len() as u64);
            }
            multipart::Event::End => break,
            _ => {}
          }
        }
        total
      }),
    });
  }

  // multer::Multipart (noop-waker poll)
  {
    let body_bytes_check = Bytes::from(fixture.body.clone());
    let body_bytes_run = Bytes::from(fixture.body);
    let boundary_str = std::str::from_utf8(MULTIPART_BOUNDARY).expect("utf8 boundary");
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite4",
        workload_id: "4d_multipart",
        workload_label: "4d. multipart/form-data (64 KiB bin)",
        operation_group: "multipart_parsed",
        contender_id: "multer",
        input_bytes,
        implementation: "multer::Multipart (noop-waker poll)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "async; builds a HeaderMap for each part",
      },
      check: Box::new(move || {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut mp =
          multer::Multipart::new(OneChunkStream(Some(body_bytes_check.clone())), boundary_str);
        let mut len = 0usize;
        let mut hash = FNV_OFFSET;
        let mut saw_part_meta = false;
        loop {
          let mut fut = std::pin::pin!(mp.next_field());
          let mut field = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(Some(f))) => f,
            Poll::Ready(Ok(None)) => break,
            other => return Err(format!("multer next_field unexpected: {other:?}")),
          };
          if field.name() != Some("upload") || field.file_name() != Some("capture.bin") {
            return Err(format!(
              "multer part metadata mismatch name={:?} file_name={:?}",
              field.name(),
              field.file_name()
            ));
          }
          saw_part_meta = true;
          loop {
            let mut cfut = std::pin::pin!(field.chunk());
            match cfut.as_mut().poll(&mut cx) {
              Poll::Ready(Ok(Some(chunk))) => {
                len += chunk.len();
                hash = fnv1a_bytes(hash, &chunk);
              }
              Poll::Ready(Ok(None)) => break,
              other => return Err(format!("multer chunk unexpected: {other:?}")),
            }
          }
        }
        if !saw_part_meta || len != exp_len || hash != exp_hash {
          return Err(format!(
            "multer mismatch meta={saw_part_meta} len={len}/{exp_len} hash={hash:#x}/{exp_hash:#x}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut mp = multer::Multipart::new(
          OneChunkStream(Some(black_box(body_bytes_run.clone()))),
          boundary_str,
        );
        let mut total = 0u64;
        loop {
          let mut fut = std::pin::pin!(mp.next_field());
          let mut field = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(Some(f))) => f,
            Poll::Ready(Ok(None)) => break,
            other => panic!("multer next_field: {other:?}"),
          };
          loop {
            let mut cfut = std::pin::pin!(field.chunk());
            match cfut.as_mut().poll(&mut cx) {
              Poll::Ready(Ok(Some(chunk))) => {
                let slice = black_box(chunk.as_ref());
                total = total.wrapping_add(slice.len() as u64);
              }
              Poll::Ready(Ok(None)) => break,
              other => panic!("multer chunk: {other:?}"),
            }
          }
        }
        total
      }),
    });
  }

  out
}

fn suite_4e() -> Vec<BenchCase> {
  let value = LONG_VALUE_SRC.trim_ascii_end();
  let input_bytes = value.len();
  vec![BenchCase {
    meta: CaseMeta {
      suite_id: "suite4",
      workload_id: "4e_validate_field_value",
      workload_label: "4e. validate_field_value (4 KiB Cookie)",
      operation_group: "field_value_validate",
      contender_id: "fulmar",
      input_bytes,
      implementation: "http-semantics::grammar::validate_field_value",
      is_fulmar: true,
      fulmar_variant: "default",
      is_reference_floor: false,
      scope_note: "checks every byte of a field value",
    },
    check: Box::new(move || {
      grammar::validate_field_value(value)
        .map_err(|e| format!("validate_field_value failed: {e:?}"))
    }),
    run: Box::new(move || u64::from(grammar::validate_field_value(black_box(value)).is_ok())),
  }]
}

pub fn build_cases() -> Vec<BenchCase> {
  let mut cases = Vec::new();
  cases.extend(suite_4a());
  cases.extend(suite_4b());
  cases.extend(suite_4c());
  cases.extend(suite_4d());
  cases.extend(suite_4e());
  cases
}
