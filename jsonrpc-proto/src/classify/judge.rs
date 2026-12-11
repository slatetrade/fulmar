use super::{
  Message, Outcome,
  error_object::ErrorObject,
  refusal::{Member, Refusal},
  walk::{RawElement, RawEnvelope, RawErrorObject, RawErrorSpan},
};
use crate::{ErrorCode, Id, IdNumber, Limits, RawJson, RawStr};

pub(crate) fn judge_element<'a>(elem: RawElement<'a>, limits: &Limits) -> Message<'a> {
  match elem {
    RawElement::NotAnObject => Message::Invalid(Refusal::NotAnObject),
    RawElement::Object(env) => match judge_object(env, limits) {
      Ok(msg) => msg,
      Err(refusal) => Message::Invalid(refusal),
    },
  }
}

pub(crate) fn judge_object<'a>(
  env: RawEnvelope<'a>,
  limits: &Limits,
) -> Result<Message<'a>, Refusal> {
  if env.repeated_jsonrpc {
    return Err(Refusal::RepeatedMember(Member::Jsonrpc));
  }
  if env.repeated_id {
    return Err(Refusal::RepeatedMember(Member::Id));
  }
  if env.repeated_method {
    return Err(Refusal::RepeatedMember(Member::Method));
  }
  if env.repeated_params {
    return Err(Refusal::RepeatedMember(Member::Params));
  }
  if env.repeated_result {
    return Err(Refusal::RepeatedMember(Member::Result));
  }
  if env.repeated_error {
    return Err(Refusal::RepeatedMember(Member::Error));
  }

  if limits.reject_unknown_members() && env.unknown_seen {
    return Err(Refusal::UnknownMember);
  }

  let Some(version_span) = env.jsonrpc else {
    return Err(Refusal::MissingVersion);
  };
  let Some(version_raw) = unquote_string_span(version_span) else {
    return Err(Refusal::WrongVersion);
  };
  if !version_raw.eq_str("2.0") {
    return Err(Refusal::WrongVersion);
  }

  let id = match env.id {
    Some(id_span) => Some(parse_id(id_span)?),
    None => None,
  };

  if let Some(method_span) = env.method {
    if env.result.is_some() || env.error.is_some() {
      return Err(Refusal::MethodWithOutcome);
    }
    let Some(method) = unquote_string_span(method_span) else {
      return Err(Refusal::MethodNotString);
    };
    let params = match env.params {
      Some(params_span) => {
        if !matches!(params_span.as_bytes().first(), Some(b'[' | b'{')) {
          return Err(Refusal::ParamsNotStructured);
        }
        Some(RawJson::from_span(params_span))
      }
      None => None,
    };
    return Ok(match id {
      Some(id) => Message::Request { id, method, params },
      None => Message::Notification { method, params },
    });
  }

  let outcome = select_outcome(env.result, env.error)?;
  let Some(id) = id else {
    return Err(Refusal::ResponseWithoutId);
  };

  let outcome = match outcome {
    SelectedOutcome::Result(result_span) => Outcome::Result(RawJson::from_span(result_span)),
    SelectedOutcome::Error(err_span) => Outcome::Error(judge_error_object(err_span, limits)?),
  };

  Ok(Message::Response { id, outcome })
}

enum SelectedOutcome<'a> {
  Result(&'a str),
  Error(RawErrorSpan<'a>),
}

fn select_outcome<'a>(
  result: Option<&'a str>,
  error: Option<RawErrorSpan<'a>>,
) -> Result<SelectedOutcome<'a>, Refusal> {
  match (result, error) {
    (None, None) => Err(Refusal::NoMethodNoOutcome),
    (Some(res), None) => Ok(SelectedOutcome::Result(res)),
    (None, Some(err)) => Ok(SelectedOutcome::Error(err)),
    (Some(res), Some(err)) => {
      if err.is_null() {
        Ok(SelectedOutcome::Result(res))
      } else if res == "null" {
        Ok(SelectedOutcome::Error(err))
      } else {
        Err(Refusal::ResultAndError)
      }
    }
  }
}

fn judge_error_object<'a>(
  err_span: RawErrorSpan<'a>,
  limits: &Limits,
) -> Result<ErrorObject<'a>, Refusal> {
  let RawErrorSpan::Object(err_obj) = err_span else {
    return Err(Refusal::ErrorNotObject);
  };
  judge_error_fields(err_obj, limits)
}

fn judge_error_fields<'a>(
  err_obj: RawErrorObject<'a>,
  limits: &Limits,
) -> Result<ErrorObject<'a>, Refusal> {
  if err_obj.repeated_code {
    return Err(Refusal::RepeatedMember(Member::Code));
  }
  if err_obj.repeated_message {
    return Err(Refusal::RepeatedMember(Member::Message));
  }
  if err_obj.repeated_data {
    return Err(Refusal::RepeatedMember(Member::Data));
  }

  if limits.reject_unknown_members() && err_obj.unknown_seen {
    return Err(Refusal::UnknownMember);
  }

  let Some(code_span) = err_obj.code else {
    return Err(Refusal::ErrorCodeMissing);
  };
  let Some(code) = parse_error_code(code_span) else {
    return Err(Refusal::ErrorCodeNotInteger);
  };

  let Some(msg_span) = err_obj.message else {
    return Err(Refusal::ErrorMessageMissing);
  };
  let Some(message) = unquote_string_span(msg_span) else {
    return Err(Refusal::ErrorMessageNotString);
  };

  let data = err_obj.data.map(RawJson::from_span);
  Ok(ErrorObject::new(code, message, data))
}

fn parse_id(span: &str) -> Result<Id<'_>, Refusal> {
  match span.as_bytes().first() {
    Some(b'"') => unquote_string_span(span)
      .map(Id::Str)
      .ok_or(Refusal::IdWrongType),
    Some(b'-' | b'0'..=b'9') => Ok(Id::Number(IdNumber::from_token(span))),
    Some(b'n') => Ok(Id::Null),
    _ => Err(Refusal::IdWrongType),
  }
}

fn unquote_string_span(span: &str) -> Option<RawStr<'_>> {
  let bytes = span.as_bytes();
  if bytes.first() == Some(&b'"') && bytes.last() == Some(&b'"') && span.len() >= 2 {
    span
      .get(1..span.len().saturating_sub(1))
      .map(RawStr::from_escaped)
  } else {
    None
  }
}

fn parse_error_code(token: &str) -> Option<ErrorCode> {
  let bytes = token.as_bytes();
  let (negative, digits) = match bytes {
    [b'-', rest @ ..] => (true, rest),
    _ => (false, bytes),
  };
  match digits {
    [b'0'] => Some(ErrorCode::new(0)),
    [first @ b'1'..=b'9', rest @ ..] => {
      let first_digit = i64::from(first.saturating_sub(b'0'));
      let mut acc = if negative {
        0i64.checked_sub(first_digit)?
      } else {
        first_digit
      };
      for &byte in rest {
        if !byte.is_ascii_digit() {
          return None;
        }
        let digit = i64::from(byte.saturating_sub(b'0'));
        acc = acc.checked_mul(10)?;
        acc = if negative {
          acc.checked_sub(digit)?
        } else {
          acc.checked_add(digit)?
        };
      }
      Some(ErrorCode::new(acc))
    }
    _ => None,
  }
}
