use std::vec::Vec;

use serde::{Deserialize, de::IgnoredAny};

use super::{Inbound, Message, judge, refusal::Refusal};
use crate::{Limits, RawStr};

#[derive(Default)]
pub(crate) struct RawErrorObject<'a> {
  pub(crate) code: Option<&'a str>,
  pub(crate) message: Option<&'a str>,
  pub(crate) data: Option<&'a str>,
  pub(crate) repeated_code: bool,
  pub(crate) repeated_message: bool,
  pub(crate) repeated_data: bool,
  pub(crate) unknown_seen: bool,
}

pub(crate) enum RawErrorSpan<'a> {
  Object(RawErrorObject<'a>),
  NonObject(&'a str),
}

impl RawErrorSpan<'_> {
  pub(crate) fn is_null(&self) -> bool {
    matches!(self, Self::NonObject("null"))
  }
}

#[derive(Default)]
pub(crate) struct RawEnvelope<'a> {
  pub(crate) jsonrpc: Option<&'a str>,
  pub(crate) id: Option<&'a str>,
  pub(crate) method: Option<&'a str>,
  pub(crate) params: Option<&'a str>,
  pub(crate) result: Option<&'a str>,
  pub(crate) error: Option<RawErrorSpan<'a>>,
  pub(crate) repeated_jsonrpc: bool,
  pub(crate) repeated_id: bool,
  pub(crate) repeated_method: bool,
  pub(crate) repeated_params: bool,
  pub(crate) repeated_result: bool,
  pub(crate) repeated_error: bool,
  pub(crate) unknown_seen: bool,
}

pub(crate) fn walk_frame<'a>(bytes: &'a [u8], limits: &Limits) -> Result<Inbound<'a>, Refusal> {
  if bytes
    .iter()
    .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
  {
    return Err(Refusal::Empty);
  }
  if bytes.starts_with(b"\xEF\xBB\xBF") {
    return Err(Refusal::NotJson { line: 1, column: 1 });
  }
  let s = match core::str::from_utf8(bytes) {
    Ok(s) => s,
    Err(err) => {
      let (line, column) = line_col(bytes, err.valid_up_to());
      return Err(Refusal::NotJson { line, column });
    }
  };

  let pos = skip_ws(s, 0);
  match peek_byte(s, pos) {
    Some(b'{') => {
      let (end, env) = walk_object(s, pos)?;
      let tail = skip_ws(s, end);
      if tail != s.len() {
        return Err(Refusal::TrailingBytes);
      }
      judge::judge_object(env, limits).map(Inbound::Single)
    }
    Some(b'[') => {
      let (end, total_count, messages) = walk_array(s, pos, limits)?;
      let tail = skip_ws(s, end);
      if tail != s.len() {
        return Err(Refusal::TrailingBytes);
      }
      if total_count == 0 {
        return Err(Refusal::EmptyBatch);
      }
      if total_count > limits.max_batch() {
        return Err(Refusal::BatchTooLong {
          max: limits.max_batch(),
        });
      }
      Ok(Inbound::Batch(messages))
    }
    _ => {
      let mut de = serde_json::Deserializer::from_str(s);
      match IgnoredAny::deserialize(&mut de) {
        Ok(_) => match de.end() {
          Ok(()) => Err(Refusal::TopLevelScalar),
          Err(_) => Err(Refusal::TrailingBytes),
        },
        Err(err) => Err(Refusal::NotJson {
          line: err.line(),
          column: err.column(),
        }),
      }
    }
  }
}

fn walk_array<'a>(
  s: &'a str,
  open_bracket_pos: usize,
  limits: &Limits,
) -> Result<(usize, usize, Vec<Message<'a>>), Refusal> {
  let max_batch = limits.max_batch();
  let mut pos = skip_ws(s, open_bracket_pos.saturating_add(1));
  if peek_byte(s, pos) == Some(b']') {
    return Ok((pos.saturating_add(1), 0, Vec::new()));
  }

  let mut messages = Vec::with_capacity(max_batch.min(16));
  let mut count: usize = 0;

  loop {
    let end = if count < max_batch {
      if peek_byte(s, pos) == Some(b'{') {
        let (end, env) = walk_object(s, pos)?;
        let msg = match judge::judge_object(env, limits) {
          Ok(msg) => msg,
          Err(refusal) => Message::Invalid(refusal),
        };
        crate::push_bounded(&mut messages, msg, max_batch);
        end
      } else {
        let end = skip_value(s, pos)?;
        crate::push_bounded(
          &mut messages,
          Message::Invalid(Refusal::NotAnObject),
          max_batch,
        );
        end
      }
    } else {
      skip_value(s, pos)?
    };
    count = count.saturating_add(1);
    pos = skip_ws(s, end);
    match peek_byte(s, pos) {
      Some(b',') => {
        pos = skip_ws(s, pos.saturating_add(1));
      }
      Some(b']') => return Ok((pos.saturating_add(1), count, messages)),
      _ => return Err(not_json_at(s, pos)),
    }
  }
}

fn walk_object<'a>(s: &'a str, open_brace_pos: usize) -> Result<(usize, RawEnvelope<'a>), Refusal> {
  let mut pos = skip_ws(s, open_brace_pos.saturating_add(1));
  let mut env = RawEnvelope::default();
  if peek_byte(s, pos) == Some(b'}') {
    return Ok((pos.saturating_add(1), env));
  }

  loop {
    let (key, value_pos) = read_member_key_and_colon(s, pos)?;
    pos = value_pos;

    let end = if key.eq_str("jsonrpc") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if env.jsonrpc.is_some() {
        env.repeated_jsonrpc = true;
      } else {
        env.jsonrpc = Some(span);
      }
      end
    } else if key.eq_str("id") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if env.id.is_some() {
        env.repeated_id = true;
      } else {
        env.id = Some(span);
      }
      end
    } else if key.eq_str("method") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if env.method.is_some() {
        env.repeated_method = true;
      } else {
        env.method = Some(span);
      }
      end
    } else if key.eq_str("params") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if env.params.is_some() {
        env.repeated_params = true;
      } else {
        env.params = Some(span);
      }
      end
    } else if key.eq_str("result") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if env.result.is_some() {
        env.repeated_result = true;
      } else {
        env.result = Some(span);
      }
      end
    } else if key.eq_str("error") {
      if env.error.is_some() {
        env.repeated_error = true;
        skip_value(s, pos)?
      } else if peek_byte(s, pos) == Some(b'{') {
        let (end, err_obj) = walk_error_object(s, pos)?;
        env.error = Some(RawErrorSpan::Object(err_obj));
        end
      } else {
        let end = skip_value(s, pos)?;
        let span = slice_span(s, pos, end)?;
        env.error = Some(RawErrorSpan::NonObject(span));
        end
      }
    } else {
      env.unknown_seen = true;
      skip_value(s, pos)?
    };

    pos = skip_ws(s, end);
    match peek_byte(s, pos) {
      Some(b',') => {
        pos = skip_ws(s, pos.saturating_add(1));
      }
      Some(b'}') => return Ok((pos.saturating_add(1), env)),
      _ => return Err(not_json_at(s, pos)),
    }
  }
}

fn walk_error_object<'a>(
  s: &'a str,
  open_brace_pos: usize,
) -> Result<(usize, RawErrorObject<'a>), Refusal> {
  let mut pos = skip_ws(s, open_brace_pos.saturating_add(1));
  let mut err_obj = RawErrorObject::default();
  if peek_byte(s, pos) == Some(b'}') {
    return Ok((pos.saturating_add(1), err_obj));
  }

  loop {
    let (key, value_pos) = read_member_key_and_colon(s, pos)?;
    pos = value_pos;

    let end = if key.eq_str("code") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if err_obj.code.is_some() {
        err_obj.repeated_code = true;
      } else {
        err_obj.code = Some(span);
      }
      end
    } else if key.eq_str("message") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if err_obj.message.is_some() {
        err_obj.repeated_message = true;
      } else {
        err_obj.message = Some(span);
      }
      end
    } else if key.eq_str("data") {
      let end = skip_value(s, pos)?;
      let span = slice_span(s, pos, end)?;
      if err_obj.data.is_some() {
        err_obj.repeated_data = true;
      } else {
        err_obj.data = Some(span);
      }
      end
    } else {
      err_obj.unknown_seen = true;
      skip_value(s, pos)?
    };

    pos = skip_ws(s, end);
    match peek_byte(s, pos) {
      Some(b',') => {
        pos = skip_ws(s, pos.saturating_add(1));
      }
      Some(b'}') => return Ok((pos.saturating_add(1), err_obj)),
      _ => return Err(not_json_at(s, pos)),
    }
  }
}

fn read_member_key_and_colon<'a>(s: &'a str, pos: usize) -> Result<(RawStr<'a>, usize), Refusal> {
  if peek_byte(s, pos) != Some(b'"') {
    return Err(not_json_at(s, pos));
  }
  let key_end = skip_value(s, pos)?;
  let key_inner = slice_span(s, pos.saturating_add(1), key_end.saturating_sub(1))?;
  let colon_pos = skip_ws(s, key_end);
  if peek_byte(s, colon_pos) != Some(b':') {
    return Err(not_json_at(s, colon_pos));
  }
  let value_pos = skip_ws(s, colon_pos.saturating_add(1));
  Ok((RawStr::from_escaped(key_inner), value_pos))
}

fn skip_value(s: &str, pos: usize) -> Result<usize, Refusal> {
  let Some(rest) = s.get(pos..) else {
    return Err(not_json_at(s, s.len()));
  };
  let mut stream = serde_json::Deserializer::from_str(rest).into_iter::<IgnoredAny>();
  match stream.next() {
    Some(Ok(_)) => Ok(pos.saturating_add(stream.byte_offset())),
    Some(Err(err)) => {
      let (pos_line, pos_col) = line_col(s.as_bytes(), pos);
      let line = err.line().saturating_add(pos_line).saturating_sub(1);
      let column = if err.line() <= 1 {
        err.column().saturating_add(pos_col).saturating_sub(1)
      } else {
        err.column()
      };
      Err(Refusal::NotJson { line, column })
    }
    None => Err(not_json_at(s, s.len())),
  }
}

fn slice_span(s: &str, start: usize, end: usize) -> Result<&str, Refusal> {
  s.get(start..end).ok_or_else(|| not_json_at(s, start))
}

fn skip_ws(s: &str, mut pos: usize) -> usize {
  let bytes = s.as_bytes();
  while let Some(&byte) = bytes.get(pos) {
    if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
      pos = pos.saturating_add(1);
    } else {
      break;
    }
  }
  pos
}

fn peek_byte(s: &str, pos: usize) -> Option<u8> {
  s.as_bytes().get(pos).copied()
}

fn line_col(bytes: &[u8], offset: usize) -> (usize, usize) {
  let prefix = bytes.get(..offset).unwrap_or(bytes);
  let line = prefix
    .iter()
    .filter(|&&byte| byte == b'\n')
    .count()
    .saturating_add(1);
  let column = match prefix.iter().rposition(|&byte| byte == b'\n') {
    Some(last_lf) => offset.saturating_sub(last_lf),
    None => offset.saturating_add(1),
  };
  (line, column)
}

fn not_json_at(s: &str, offset: usize) -> Refusal {
  let clamped = offset.min(s.len());
  let (line, column) = line_col(s.as_bytes(), clamped);
  Refusal::NotJson { line, column }
}
