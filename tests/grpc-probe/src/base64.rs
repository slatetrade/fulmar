//! Standard Base64 encoding/decoding for gRPC `-bin` metadata and PEM blocks.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` using standard Base64 without `=` padding (the gRPC `-bin` format).
pub fn encode_no_pad(input: &[u8]) -> String {
  let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
  let mut chunks = input.chunks_exact(3);
  for chunk in &mut chunks {
    let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
    out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
    out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
    out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
    out.push(ALPHABET[(n & 0x3F) as usize] as char);
  }
  match chunks.remainder() {
    [] => {}
    [a] => {
      let n = u32::from(*a) << 16;
      out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
      out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
    }
    [a, b] => {
      let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
      out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
      out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
      out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
    }
    _ => {}
  }
  out
}

/// Decodes standard Base64, ignoring ASCII whitespace and accepting optional `=` padding.
pub fn decode(input: &[u8]) -> Result<Vec<u8>, String> {
  let mut vals = Vec::with_capacity(input.len());
  let mut seen_pad = false;
  for &byte in input {
    if byte.is_ascii_whitespace() {
      continue;
    }
    if byte == b'=' {
      seen_pad = true;
      continue;
    }
    if seen_pad {
      return Err("unexpected data after base64 padding".to_owned());
    }
    let v = match byte {
      b'A'..=b'Z' => byte - b'A',
      b'a'..=b'z' => byte - b'a' + 26,
      b'0'..=b'9' => byte - b'0' + 52,
      b'+' => 62,
      b'/' => 63,
      _ => return Err(format!("invalid base64 byte 0x{byte:02x}")),
    };
    vals.push(v);
  }

  let rem = vals.len() % 4;
  if rem == 1 {
    return Err("invalid base64 length".to_owned());
  }

  let mut out = Vec::with_capacity((vals.len() / 4) * 3 + rem.saturating_sub(1));
  let mut chunks = vals.chunks_exact(4);
  for chunk in &mut chunks {
    let n = (u32::from(chunk[0]) << 18)
      | (u32::from(chunk[1]) << 12)
      | (u32::from(chunk[2]) << 6)
      | u32::from(chunk[3]);
    out.push(((n >> 16) & 0xFF) as u8);
    out.push(((n >> 8) & 0xFF) as u8);
    out.push((n & 0xFF) as u8);
  }
  match chunks.remainder() {
    [] => {}
    [a, b] => {
      let n = (u32::from(*a) << 18) | (u32::from(*b) << 12);
      out.push(((n >> 16) & 0xFF) as u8);
    }
    [a, b, c] => {
      let n = (u32::from(*a) << 18) | (u32::from(*b) << 12) | (u32::from(*c) << 6);
      out.push(((n >> 16) & 0xFF) as u8);
      out.push(((n >> 8) & 0xFF) as u8);
    }
    _ => {}
  }
  Ok(out)
}

/// Extracts and Base64-decodes every PEM block matching `label` (for example `"CERTIFICATE"`).
pub fn parse_pem_blocks(pem: &str, label: &str) -> Result<Vec<Vec<u8>>, String> {
  let begin = format!("-----BEGIN {label}-----");
  let end = format!("-----END {label}-----");
  let mut blocks = Vec::new();
  let mut inside = false;
  let mut body = String::new();

  for line in pem.lines() {
    let trimmed = line.trim();
    if !inside {
      if trimmed == begin {
        inside = true;
        body.clear();
      }
    } else if trimmed == end {
      blocks.push(decode(body.as_bytes())?);
      inside = false;
    } else {
      body.push_str(trimmed);
    }
  }
  if inside {
    return Err(format!("unterminated PEM block for {label}"));
  }
  Ok(blocks)
}
