//! Hand-rolled protobuf wire codec for the subset of `grpc.testing` messages used by the
//! interoperability suite: varints and length-delimited fields only.

/// `grpc.testing.Payload`: `body = 2`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Payload {
  pub body: Vec<u8>,
}

/// `grpc.testing.EchoStatus`: `code = 1`, `message = 2`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EchoStatus {
  pub code: i32,
  pub message: String,
}

/// `grpc.testing.SimpleRequest`: `response_size = 2`, `payload = 3`, `response_status = 7`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimpleRequest {
  pub response_size: i32,
  pub payload: Option<Payload>,
  pub response_status: Option<EchoStatus>,
}

/// `grpc.testing.SimpleResponse`: `payload = 1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimpleResponse {
  pub payload: Option<Payload>,
}

/// `grpc.testing.StreamingInputCallRequest`: `payload = 1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamingInputCallRequest {
  pub payload: Option<Payload>,
}

/// `grpc.testing.StreamingInputCallResponse`: `aggregated_payload_size = 1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamingInputCallResponse {
  pub aggregated_payload_size: i32,
}

/// `grpc.testing.ResponseParameters`: `size = 1`, `interval_us = 2`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResponseParameters {
  pub size: i32,
  pub interval_us: i32,
}

/// `grpc.testing.StreamingOutputCallRequest`:
/// `response_parameters = 2`, `payload = 3`, `response_status = 7`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamingOutputCallRequest {
  pub response_parameters: Vec<ResponseParameters>,
  pub payload: Option<Payload>,
  pub response_status: Option<EchoStatus>,
}

/// `grpc.testing.StreamingOutputCallResponse`: `payload = 1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamingOutputCallResponse {
  pub payload: Option<Payload>,
}

fn put_varint(mut v: u64, out: &mut Vec<u8>) {
  while v >= 0x80 {
    out.push((v as u8) | 0x80);
    v >>= 7;
  }
  out.push(v as u8);
}

fn put_varint_field(field: u32, val: u64, out: &mut Vec<u8>) {
  put_varint(u64::from(field) << 3, out);
  put_varint(val, out);
}

fn put_bytes_field(field: u32, data: &[u8], out: &mut Vec<u8>) {
  put_varint((u64::from(field) << 3) | 2, out);
  put_varint(data.len() as u64, out);
  out.extend_from_slice(data);
}

fn take_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
  let mut val = 0u64;
  let mut shift = 0u32;
  loop {
    let byte = *buf
      .get(*pos)
      .ok_or_else(|| "truncated protobuf varint".to_owned())?;
    *pos += 1;
    if shift >= 64 {
      return Err("protobuf varint overflow".to_owned());
    }
    val |= u64::from(byte & 0x7F) << shift;
    if byte < 0x80 {
      return Ok(val);
    }
    shift += 7;
  }
}

fn take_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
  let len = usize::try_from(take_varint(buf, pos)?)
    .map_err(|_| "protobuf length exceeds usize".to_owned())?;
  let end = pos
    .checked_add(len)
    .ok_or_else(|| "protobuf slice overflow".to_owned())?;
  let slice = buf
    .get(*pos..end)
    .ok_or_else(|| "truncated protobuf length-delimited field".to_owned())?;
  *pos = end;
  Ok(slice)
}

fn skip_field(wire_type: u64, buf: &[u8], pos: &mut usize) -> Result<(), String> {
  match wire_type {
    0 => {
      let _ = take_varint(buf, pos)?;
      Ok(())
    }
    1 => {
      let end = pos
        .checked_add(8)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| "truncated protobuf 64-bit field".to_owned())?;
      *pos = end;
      Ok(())
    }
    2 => {
      let _ = take_bytes(buf, pos)?;
      Ok(())
    }
    5 => {
      let end = pos
        .checked_add(4)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| "truncated protobuf 32-bit field".to_owned())?;
      *pos = end;
      Ok(())
    }
    _ => Err(format!("unsupported protobuf wire type {wire_type}")),
  }
}

fn expect_wire(actual: u64, expected: u64) -> Result<(), String> {
  if actual != expected {
    return Err(format!(
      "unexpected protobuf wire type {actual}, expected {expected}"
    ));
  }
  Ok(())
}

impl Payload {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(self.body.len() + 8);
    if !self.body.is_empty() {
      put_bytes_field(2, &self.body, &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (2, wt) => {
          expect_wire(wt, 2)?;
          out.body = take_bytes(buf, &mut pos)?.to_vec();
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl EchoStatus {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(self.message.len() + 16);
    if self.code != 0 {
      put_varint_field(1, self.code as u64, &mut out);
    }
    if !self.message.is_empty() {
      put_bytes_field(2, self.message.as_bytes(), &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (1, wt) => {
          expect_wire(wt, 0)?;
          out.code = take_varint(buf, &mut pos)? as i32;
        }
        (2, wt) => {
          expect_wire(wt, 2)?;
          let bytes = take_bytes(buf, &mut pos)?;
          out.message = String::from_utf8(bytes.to_vec())
            .map_err(|_| "EchoStatus.message is not valid UTF-8".to_owned())?;
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl SimpleRequest {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::new();
    if self.response_size != 0 {
      put_varint_field(2, self.response_size as u64, &mut out);
    }
    if let Some(payload) = &self.payload {
      put_bytes_field(3, &payload.encode(), &mut out);
    }
    if let Some(status) = &self.response_status {
      put_bytes_field(7, &status.encode(), &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (2, wt) => {
          expect_wire(wt, 0)?;
          out.response_size = take_varint(buf, &mut pos)? as i32;
        }
        (3, wt) => {
          expect_wire(wt, 2)?;
          out.payload = Some(Payload::decode(take_bytes(buf, &mut pos)?)?);
        }
        (7, wt) => {
          expect_wire(wt, 2)?;
          out.response_status = Some(EchoStatus::decode(take_bytes(buf, &mut pos)?)?);
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl SimpleResponse {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(payload) = &self.payload {
      put_bytes_field(1, &payload.encode(), &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (1, wt) => {
          expect_wire(wt, 2)?;
          out.payload = Some(Payload::decode(take_bytes(buf, &mut pos)?)?);
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl StreamingInputCallRequest {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(payload) = &self.payload {
      put_bytes_field(1, &payload.encode(), &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (1, wt) => {
          expect_wire(wt, 2)?;
          out.payload = Some(Payload::decode(take_bytes(buf, &mut pos)?)?);
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl StreamingInputCallResponse {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::new();
    if self.aggregated_payload_size != 0 {
      put_varint_field(1, self.aggregated_payload_size as u64, &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (1, wt) => {
          expect_wire(wt, 0)?;
          out.aggregated_payload_size = take_varint(buf, &mut pos)? as i32;
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl ResponseParameters {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::new();
    if self.size != 0 {
      put_varint_field(1, self.size as u64, &mut out);
    }
    if self.interval_us != 0 {
      put_varint_field(2, self.interval_us as u64, &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (1, wt) => {
          expect_wire(wt, 0)?;
          out.size = take_varint(buf, &mut pos)? as i32;
        }
        (2, wt) => {
          expect_wire(wt, 0)?;
          out.interval_us = take_varint(buf, &mut pos)? as i32;
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl StreamingOutputCallRequest {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::new();
    for param in &self.response_parameters {
      put_bytes_field(2, &param.encode(), &mut out);
    }
    if let Some(payload) = &self.payload {
      put_bytes_field(3, &payload.encode(), &mut out);
    }
    if let Some(status) = &self.response_status {
      put_bytes_field(7, &status.encode(), &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (2, wt) => {
          expect_wire(wt, 2)?;
          out
            .response_parameters
            .push(ResponseParameters::decode(take_bytes(buf, &mut pos)?)?);
        }
        (3, wt) => {
          expect_wire(wt, 2)?;
          out.payload = Some(Payload::decode(take_bytes(buf, &mut pos)?)?);
        }
        (7, wt) => {
          expect_wire(wt, 2)?;
          out.response_status = Some(EchoStatus::decode(take_bytes(buf, &mut pos)?)?);
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}

impl StreamingOutputCallResponse {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(payload) = &self.payload {
      put_bytes_field(1, &payload.encode(), &mut out);
    }
    out
  }

  pub fn decode(buf: &[u8]) -> Result<Self, String> {
    let mut out = Self::default();
    let mut pos = 0;
    while pos < buf.len() {
      let tag = take_varint(buf, &mut pos)?;
      match (tag >> 3, tag & 7) {
        (1, wt) => {
          expect_wire(wt, 2)?;
          out.payload = Some(Payload::decode(take_bytes(buf, &mut pos)?)?);
        }
        (_, wt) => skip_field(wt, buf, &mut pos)?,
      }
    }
    Ok(out)
  }
}
