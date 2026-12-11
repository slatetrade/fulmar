use std::fmt;

use jsonrpc_proto::serde::Deserialize;
use jsonrpc_proto::serde::de::{
  self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use jsonrpc_proto::{
  BatchReplyError, CallError, Correlated, ErrorObject, Id, Inbound, JsonCodec, Limits, Member,
  Message, Outcome, RawJson, Refusal, Reply, RpcMethod, Ticket,
};
use serde_json::{Map, Number, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Summary {
  Skip,
  Refused(RefusalSummary),
  Single(MessageSummary),
  Batch(Vec<MessageSummary>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalSummary {
  Empty,
  NotJson,
  TrailingBytes,
  TopLevelScalar,
  EmptyBatch,
  BatchTooLong { max: usize },
  NotAnObject,
  RepeatedMember(&'static str),
  UnknownMember,
  MissingVersion,
  WrongVersion,
  IdWrongType,
  MethodWithOutcome,
  MethodNotString,
  ParamsNotStructured,
  NoMethodNoOutcome,
  ResultAndError,
  ResponseWithoutId,
  ErrorNotObject,
  ErrorCodeMissing,
  ErrorCodeNotInteger,
  ErrorMessageMissing,
  ErrorMessageNotString,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdSummary {
  Null,
  Number {
    as_u64: Option<u64>,
    normalized: String,
  },
  Str(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutcomeSummary {
  Result(Value),
  Error {
    code: i64,
    message: String,
    data: Option<Value>,
  },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageSummary {
  Response {
    id: IdSummary,
    outcome: OutcomeSummary,
  },
  Notification {
    method: String,
    params: Option<Value>,
  },
  Request {
    id: IdSummary,
    method: String,
    params: Option<Value>,
  },
  Invalid(RefusalSummary),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrelationSummary {
  Skip,
  Err(BatchReplyErrorSummary),
  Ok {
    slots: Vec<SlotSummary>,
    uncorrelated: Vec<i64>,
    unexpected: Vec<MessageKind>,
  },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchReplyErrorSummary {
  Empty,
  Refused(RefusalSummary),
  Rejected(i64),
  NotABatch,
  EmptyArray,
  TooManyElements { max: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotSummary {
  Missing { duplicated: bool },
  Result { duplicated: bool },
  Error { code: i64, duplicated: bool },
  DecodeError { duplicated: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
  Response,
  Notification,
  Request,
  Invalid(RefusalSummary),
}

const fn is_json_ws(byte: u8) -> bool {
  matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

const fn is_json_ws_char(ch: char) -> bool {
  matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn contains_private_token_after_ascii_u00_escapes(s: &str) -> bool {
  let bytes = s.as_bytes();
  let mut expanded = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if i + 1 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'\\' {
      expanded.push(b'\\');
      expanded.push(b'\\');
      i += 2;
      continue;
    }
    if i + 5 < bytes.len()
      && bytes[i] == b'\\'
      && bytes[i + 1] == b'u'
      && bytes[i + 2] == b'0'
      && bytes[i + 3] == b'0'
      && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 4]), hex_val(bytes[i + 5]))
    {
      let ch = (hi << 4) | lo;
      if ch < 0x80 {
        expanded.push(ch);
        i += 6;
        continue;
      }
    }
    expanded.push(bytes[i]);
    i += 1;
  }
  let needle = b"$serde_json::private::";
  expanded.windows(needle.len()).any(|w| w == needle)
}

fn is_serde_json_skip_error(err: &serde_json::Error) -> bool {
  let msg = err.to_string();
  msg.starts_with("recursion limit exceeded")
    || msg.starts_with("lone leading surrogate in hex escape")
    || msg.starts_with("unexpected end of hex escape")
}

struct ObjectKeysSeed;

impl<'de> DeserializeSeed<'de> for ObjectKeysSeed {
  type Value = Vec<String>;

  fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    struct KeysVisitor;

    impl<'de> Visitor<'de> for KeysVisitor {
      type Value = Vec<String>;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
      }

      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut keys = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
          keys.push(key);
          map.next_value::<IgnoredAny>()?;
        }
        Ok(keys)
      }
    }

    deserializer.deserialize_map(KeysVisitor)
  }
}

struct ElementKeysSeed<'a>(&'a Value);

impl<'de> DeserializeSeed<'de> for ElementKeysSeed<'_> {
  type Value = Option<Vec<String>>;

  fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    if self.0.is_object() {
      ObjectKeysSeed.deserialize(deserializer).map(Some)
    } else {
      IgnoredAny::deserialize(deserializer).map(|_| None)
    }
  }
}

struct BatchKeysSeed<'a>(&'a [Value]);

impl<'de> DeserializeSeed<'de> for BatchKeysSeed<'_> {
  type Value = Vec<Option<Vec<String>>>;

  fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    struct BatchVisitor<'a>(&'a [Value]);

    impl<'de> Visitor<'de> for BatchVisitor<'_> {
      type Value = Vec<Option<Vec<String>>>;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON array")
      }

      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::with_capacity(self.0.len());
        let mut idx = 0;
        while let Some(elem) = self.0.get(idx) {
          let Some(keys) = seq.next_element_seed(ElementKeysSeed(elem))? else {
            return Err(de::Error::custom("unexpected early end of batch"));
          };
          out.push(keys);
          idx += 1;
        }
        Ok(out)
      }
    }

    deserializer.deserialize_seq(BatchVisitor(self.0))
  }
}

struct ErrorMemberKeysSeed;

impl<'de> DeserializeSeed<'de> for ErrorMemberKeysSeed {
  type Value = Option<Vec<String>>;

  fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    struct OuterVisitor;

    impl<'de> Visitor<'de> for OuterVisitor {
      type Value = Option<Vec<String>>;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object with a single error object member")
      }

      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = None;
        while let Some(key) = map.next_key::<String>()? {
          if key == "error" {
            let keys = map.next_value_seed(ObjectKeysSeed)?;
            found = Some(keys);
          } else {
            map.next_value::<IgnoredAny>()?;
          }
        }
        Ok(found)
      }
    }

    deserializer.deserialize_map(OuterVisitor)
  }
}

struct BatchErrorKeysSeed<'a>(&'a [bool]);

impl<'de> DeserializeSeed<'de> for BatchErrorKeysSeed<'_> {
  type Value = Vec<Option<Vec<String>>>;

  fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    struct BatchVisitor<'a>(&'a [bool]);

    impl<'de> Visitor<'de> for BatchVisitor<'_> {
      type Value = Vec<Option<Vec<String>>>;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON array")
      }

      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::with_capacity(self.0.len());
        let mut idx = 0;
        while let Some(&need_error) = self.0.get(idx) {
          let err_keys = if need_error {
            match seq.next_element_seed(ErrorMemberKeysSeed)? {
              Some(inner) => inner,
              None => return Err(de::Error::custom("unexpected early end of batch")),
            }
          } else {
            match seq.next_element::<IgnoredAny>()? {
              Some(_) => None,
              None => return Err(de::Error::custom("unexpected early end of batch")),
            }
          };
          out.push(err_keys);
          idx += 1;
        }
        Ok(out)
      }
    }

    deserializer.deserialize_seq(BatchVisitor(self.0))
  }
}

fn should_scan_error_keys(val: &Value, keys: &[String]) -> bool {
  keys.iter().filter(|k| k.as_str() == "error").count() == 1
    && val.get("error").is_some_and(Value::is_object)
}

fn key_count(keys: &[String], name: &str) -> usize {
  keys.iter().filter(|k| k.as_str() == name).count()
}

fn judge_ref_error_object(
  err_obj: &Map<String, Value>,
  keys: &[String],
  limits: &Limits,
) -> Result<OutcomeSummary, RefusalSummary> {
  for member in ["code", "message", "data"] {
    if key_count(keys, member) > 1 {
      return Err(RefusalSummary::RepeatedMember(member));
    }
  }
  if limits.reject_unknown_members()
    && keys
      .iter()
      .any(|k| !matches!(k.as_str(), "code" | "message" | "data"))
  {
    return Err(RefusalSummary::UnknownMember);
  }

  let Some(code_val) = err_obj.get("code") else {
    return Err(RefusalSummary::ErrorCodeMissing);
  };
  let Value::Number(num) = code_val else {
    return Err(RefusalSummary::ErrorCodeNotInteger);
  };
  let Ok(code) = num.to_string().parse::<i64>() else {
    return Err(RefusalSummary::ErrorCodeNotInteger);
  };

  let Some(msg_val) = err_obj.get("message") else {
    return Err(RefusalSummary::ErrorMessageMissing);
  };
  let Value::String(message) = msg_val else {
    return Err(RefusalSummary::ErrorMessageNotString);
  };

  let data = err_obj.get("data").cloned();
  Ok(OutcomeSummary::Error {
    code,
    message: message.clone(),
    data,
  })
}

fn judge_ref_object(
  obj: &Map<String, Value>,
  keys: &[String],
  error_keys: Option<&[String]>,
  limits: &Limits,
) -> Result<MessageSummary, RefusalSummary> {
  for member in ["jsonrpc", "id", "method", "params", "result", "error"] {
    if key_count(keys, member) > 1 {
      return Err(RefusalSummary::RepeatedMember(member));
    }
  }
  if limits.reject_unknown_members()
    && keys.iter().any(|k| {
      !matches!(
        k.as_str(),
        "jsonrpc" | "id" | "method" | "params" | "result" | "error"
      )
    })
  {
    return Err(RefusalSummary::UnknownMember);
  }

  let Some(ver_val) = obj.get("jsonrpc") else {
    return Err(RefusalSummary::MissingVersion);
  };
  if ver_val.as_str() != Some("2.0") {
    return Err(RefusalSummary::WrongVersion);
  }

  let id = match obj.get("id") {
    None => None,
    Some(Value::Null) => Some(IdSummary::Null),
    Some(Value::Number(num)) => Some(IdSummary::Number {
      as_u64: num.as_u64(),
      normalized: num.to_string(),
    }),
    Some(Value::String(s)) => Some(IdSummary::Str(s.clone())),
    Some(_) => return Err(RefusalSummary::IdWrongType),
  };

  if let Some(method_val) = obj.get("method") {
    if obj.contains_key("result") || obj.contains_key("error") {
      return Err(RefusalSummary::MethodWithOutcome);
    }
    let Value::String(method) = method_val else {
      return Err(RefusalSummary::MethodNotString);
    };
    let params = match obj.get("params") {
      None => None,
      Some(p) if p.is_array() || p.is_object() => Some(p.clone()),
      Some(_) => return Err(RefusalSummary::ParamsNotStructured),
    };
    return Ok(match id {
      Some(id) => MessageSummary::Request {
        id,
        method: method.clone(),
        params,
      },
      None => MessageSummary::Notification {
        method: method.clone(),
        params,
      },
    });
  }

  let selected_outcome = match (obj.get("result"), obj.get("error")) {
    (None, None) => return Err(RefusalSummary::NoMethodNoOutcome),
    (Some(res), None) => Ok(res),
    (None, Some(err)) => Err(err),
    (Some(res), Some(err)) => {
      if err.is_null() {
        Ok(res)
      } else if res.is_null() {
        Err(err)
      } else {
        return Err(RefusalSummary::ResultAndError);
      }
    }
  };

  let Some(id) = id else {
    return Err(RefusalSummary::ResponseWithoutId);
  };

  let outcome = match selected_outcome {
    Ok(res) => OutcomeSummary::Result(res.clone()),
    Err(err_val) => {
      let Value::Object(err_obj) = err_val else {
        return Err(RefusalSummary::ErrorNotObject);
      };
      let ekeys = error_keys.expect("error_keys populated when error is unique object");
      judge_ref_error_object(err_obj, ekeys, limits)?
    }
  };

  Ok(MessageSummary::Response { id, outcome })
}

pub fn reference_classify(bytes: &[u8], limits: &Limits) -> Summary {
  if bytes.iter().copied().all(is_json_ws) {
    return Summary::Refused(RefusalSummary::Empty);
  }
  if bytes.starts_with(b"\xEF\xBB\xBF") {
    return Summary::Refused(RefusalSummary::NotJson);
  }
  let Ok(s) = std::str::from_utf8(bytes) else {
    return Summary::Refused(RefusalSummary::NotJson);
  };
  if contains_private_token_after_ascii_u00_escapes(s) {
    return Summary::Skip;
  }

  let mut de = serde_json::Deserializer::from_slice(bytes);
  let val = match Value::deserialize(&mut de) {
    Ok(val) => val,
    Err(err) => {
      return if is_serde_json_skip_error(&err) {
        Summary::Skip
      } else {
        Summary::Refused(RefusalSummary::NotJson)
      };
    }
  };
  if de.end().is_err() {
    return Summary::Refused(RefusalSummary::TrailingBytes);
  }

  match &val {
    Value::Object(obj) => {
      let mut key_de = serde_json::Deserializer::from_slice(bytes);
      let keys = ObjectKeysSeed
        .deserialize(&mut key_de)
        .expect("object keys pass succeeds on valid Value::Object");
      let error_keys = if should_scan_error_keys(&val, &keys) {
        let mut err_de = serde_json::Deserializer::from_slice(bytes);
        ErrorMemberKeysSeed
          .deserialize(&mut err_de)
          .expect("error keys pass succeeds on valid error object")
      } else {
        None
      };
      match judge_ref_object(obj, &keys, error_keys.as_deref(), limits) {
        Ok(msg) => Summary::Single(msg),
        Err(refusal) => Summary::Refused(refusal),
      }
    }
    Value::Array(items) => {
      if items.is_empty() {
        return Summary::Refused(RefusalSummary::EmptyBatch);
      }
      if items.len() > limits.max_batch() {
        return Summary::Refused(RefusalSummary::BatchTooLong {
          max: limits.max_batch(),
        });
      }
      let mut key_de = serde_json::Deserializer::from_slice(bytes);
      let elem_keys = BatchKeysSeed(items)
        .deserialize(&mut key_de)
        .expect("batch keys pass succeeds on valid Value::Array");
      let need_error: Vec<bool> = items
        .iter()
        .zip(elem_keys.iter())
        .map(|(item, ks)| {
          ks.as_deref()
            .is_some_and(|k| should_scan_error_keys(item, k))
        })
        .collect();
      let error_keys_list = if need_error.iter().any(|&b| b) {
        let mut err_de = serde_json::Deserializer::from_slice(bytes);
        BatchErrorKeysSeed(&need_error)
          .deserialize(&mut err_de)
          .expect("batch error keys pass succeeds")
      } else {
        vec![None; items.len()]
      };

      let mut msgs = Vec::with_capacity(items.len());
      for ((item, ks), ekeys) in items
        .iter()
        .zip(elem_keys.iter())
        .zip(error_keys_list.iter())
      {
        let msg = match (item, ks) {
          (Value::Object(obj), Some(keys)) => {
            match judge_ref_object(obj, keys, ekeys.as_deref(), limits) {
              Ok(m) => m,
              Err(r) => MessageSummary::Invalid(r),
            }
          }
          _ => MessageSummary::Invalid(RefusalSummary::NotAnObject),
        };
        msgs.push(msg);
      }
      Summary::Batch(msgs)
    }
    _ => Summary::Refused(RefusalSummary::TopLevelScalar),
  }
}

fn summarize_member(member: Member) -> &'static str {
  match member {
    Member::Jsonrpc => "jsonrpc",
    Member::Id => "id",
    Member::Method => "method",
    Member::Params => "params",
    Member::Result => "result",
    Member::Error => "error",
    Member::Code => "code",
    Member::Message => "message",
    Member::Data => "data",
    _ => "unknown",
  }
}

pub fn summarize_refusal(refusal: &Refusal) -> RefusalSummary {
  match refusal {
    Refusal::Empty => RefusalSummary::Empty,
    Refusal::NotJson { .. } => RefusalSummary::NotJson,
    Refusal::TrailingBytes => RefusalSummary::TrailingBytes,
    Refusal::TopLevelScalar => RefusalSummary::TopLevelScalar,
    Refusal::EmptyBatch => RefusalSummary::EmptyBatch,
    Refusal::BatchTooLong { max } => RefusalSummary::BatchTooLong { max: *max },
    Refusal::NotAnObject => RefusalSummary::NotAnObject,
    Refusal::RepeatedMember(m) => RefusalSummary::RepeatedMember(summarize_member(*m)),
    Refusal::UnknownMember => RefusalSummary::UnknownMember,
    Refusal::MissingVersion => RefusalSummary::MissingVersion,
    Refusal::WrongVersion => RefusalSummary::WrongVersion,
    Refusal::IdWrongType => RefusalSummary::IdWrongType,
    Refusal::MethodWithOutcome => RefusalSummary::MethodWithOutcome,
    Refusal::MethodNotString => RefusalSummary::MethodNotString,
    Refusal::ParamsNotStructured => RefusalSummary::ParamsNotStructured,
    Refusal::NoMethodNoOutcome => RefusalSummary::NoMethodNoOutcome,
    Refusal::ResultAndError => RefusalSummary::ResultAndError,
    Refusal::ResponseWithoutId => RefusalSummary::ResponseWithoutId,
    Refusal::ErrorNotObject => RefusalSummary::ErrorNotObject,
    Refusal::ErrorCodeMissing => RefusalSummary::ErrorCodeMissing,
    Refusal::ErrorCodeNotInteger => RefusalSummary::ErrorCodeNotInteger,
    Refusal::ErrorMessageMissing => RefusalSummary::ErrorMessageMissing,
    Refusal::ErrorMessageNotString => RefusalSummary::ErrorMessageNotString,
    _ => RefusalSummary::NotJson,
  }
}

fn summarize_id(id: Id<'_>) -> IdSummary {
  match id {
    Id::Null => IdSummary::Null,
    Id::Number(num) => IdSummary::Number {
      as_u64: num.as_u64(),
      normalized: num
        .as_str()
        .parse::<Number>()
        .expect("classifier-validated number token parses")
        .to_string(),
    },
    Id::Str(raw) => IdSummary::Str(raw.to_str_lossy().into_owned()),
  }
}

fn parse_trimmed_raw_json(raw: RawJson<'_>) -> Value {
  let s = raw.as_str();
  assert!(
    !s.starts_with(is_json_ws_char),
    "RawJson span starts with whitespace: {s:?}"
  );
  assert!(
    !s.ends_with(is_json_ws_char),
    "RawJson span ends with whitespace: {s:?}"
  );
  serde_json::from_str::<Value>(s).expect("RawJson span parses as serde_json::Value")
}

fn summarize_error_object(err: ErrorObject<'_>) -> OutcomeSummary {
  OutcomeSummary::Error {
    code: err.code().get(),
    message: err.message().to_str_lossy().into_owned(),
    data: err.data().map(parse_trimmed_raw_json),
  }
}

fn summarize_message(msg: &Message<'_>) -> MessageSummary {
  match msg {
    Message::Response { id, outcome } => MessageSummary::Response {
      id: summarize_id(*id),
      outcome: match outcome {
        Outcome::Result(raw) => OutcomeSummary::Result(parse_trimmed_raw_json(*raw)),
        Outcome::Error(err) => summarize_error_object(*err),
      },
    },
    Message::Notification { method, params } => MessageSummary::Notification {
      method: method.to_str_lossy().into_owned(),
      params: params.map(parse_trimmed_raw_json),
    },
    Message::Request { id, method, params } => MessageSummary::Request {
      id: summarize_id(*id),
      method: method.to_str_lossy().into_owned(),
      params: params.map(parse_trimmed_raw_json),
    },
    Message::Invalid(refusal) => MessageSummary::Invalid(summarize_refusal(refusal)),
    _ => panic!("unknown Message variant"),
  }
}

pub fn summarize(result: &Result<Inbound<'_>, Refusal>) -> Summary {
  match result {
    Err(refusal) => Summary::Refused(summarize_refusal(refusal)),
    Ok(Inbound::Single(msg)) => Summary::Single(summarize_message(msg)),
    Ok(Inbound::Batch(msgs)) => Summary::Batch(msgs.iter().map(summarize_message).collect()),
    Ok(_) => panic!("unknown Inbound variant"),
  }
}

fn summarize_message_kind(msg: &Message<'_>) -> MessageKind {
  match msg {
    Message::Response { .. } => MessageKind::Response,
    Message::Notification { .. } => MessageKind::Notification,
    Message::Request { .. } => MessageKind::Request,
    Message::Invalid(refusal) => MessageKind::Invalid(summarize_refusal(refusal)),
    _ => panic!("unknown Message variant"),
  }
}

pub fn summarize_correlation<M: RpcMethod, C: JsonCodec>(
  result: &Result<Correlated<'_>, BatchReplyError<'_>>,
  tickets: Vec<Ticket<M>>,
) -> CorrelationSummary {
  let corr = match result {
    Err(err) => {
      let summary = match err {
        BatchReplyError::Empty => BatchReplyErrorSummary::Empty,
        BatchReplyError::Refused(refusal) => {
          BatchReplyErrorSummary::Refused(summarize_refusal(refusal))
        }
        BatchReplyError::Rejected(error) => BatchReplyErrorSummary::Rejected(error.code().get()),
        BatchReplyError::NotABatch => BatchReplyErrorSummary::NotABatch,
        BatchReplyError::EmptyArray => BatchReplyErrorSummary::EmptyArray,
        BatchReplyError::TooManyElements { max } => {
          BatchReplyErrorSummary::TooManyElements { max: *max }
        }
        _ => panic!("unknown BatchReplyError variant"),
      };
      return CorrelationSummary::Err(summary);
    }
    Ok(corr) => corr,
  };

  let mut slots = Vec::with_capacity(tickets.len());
  for ticket in tickets {
    let duplicated = corr.is_duplicated(&ticket);
    let slot = match corr.take::<M, C>(ticket) {
      Ok(Reply::Result(_)) => SlotSummary::Result { duplicated },
      Ok(Reply::Error { error, .. }) => SlotSummary::Error {
        code: error.code().get(),
        duplicated,
      },
      Err(CallError::Missing) => SlotSummary::Missing { duplicated },
      Err(CallError::Decode(_)) => SlotSummary::DecodeError { duplicated },
      Err(_) => panic!("unexpected CallError variant"),
    };
    slots.push(slot);
  }

  let uncorrelated = corr
    .uncorrelated()
    .iter()
    .map(|err| err.code().get())
    .collect();
  let unexpected = corr
    .unexpected()
    .iter()
    .map(summarize_message_kind)
    .collect();
  CorrelationSummary::Ok {
    slots,
    uncorrelated,
    unexpected,
  }
}

pub fn reference_correlate(
  calls: &[u64],
  items: usize,
  body: &[u8],
  limits: &Limits,
) -> CorrelationSummary {
  let bounded = limits.with_max_batch(items);
  let msgs = match reference_classify(body, &bounded) {
    Summary::Skip => return CorrelationSummary::Skip,
    Summary::Refused(RefusalSummary::Empty) => {
      return if calls.is_empty() {
        CorrelationSummary::Ok {
          slots: Vec::new(),
          uncorrelated: Vec::new(),
          unexpected: Vec::new(),
        }
      } else {
        CorrelationSummary::Err(BatchReplyErrorSummary::Empty)
      };
    }
    Summary::Refused(RefusalSummary::BatchTooLong { max }) => {
      return CorrelationSummary::Err(BatchReplyErrorSummary::TooManyElements { max });
    }
    Summary::Refused(RefusalSummary::EmptyBatch) => {
      return CorrelationSummary::Err(BatchReplyErrorSummary::EmptyArray);
    }
    Summary::Refused(other) => {
      return CorrelationSummary::Err(BatchReplyErrorSummary::Refused(other));
    }
    Summary::Single(MessageSummary::Response {
      outcome: OutcomeSummary::Error { code, .. },
      ..
    }) => return CorrelationSummary::Err(BatchReplyErrorSummary::Rejected(code)),
    Summary::Single(_) => return CorrelationSummary::Err(BatchReplyErrorSummary::NotABatch),
    Summary::Batch(msgs) => msgs,
  };

  let mut slots = vec![SlotSummary::Missing { duplicated: false }; calls.len()];
  let mut uncorrelated = Vec::new();
  let mut unexpected = Vec::new();

  for msg in msgs {
    match msg {
      MessageSummary::Response { id, outcome } => {
        if let IdSummary::Number {
          as_u64: Some(num), ..
        } = id
          && let Ok(idx) = calls.binary_search(&num)
        {
          match &mut slots[idx] {
            slot @ SlotSummary::Missing { .. } => {
              let duplicated = matches!(*slot, SlotSummary::Missing { duplicated: true });
              *slot = match outcome {
                OutcomeSummary::Result(_) => SlotSummary::Result { duplicated },
                OutcomeSummary::Error { code, .. } => SlotSummary::Error { code, duplicated },
              };
            }
            SlotSummary::Result { duplicated }
            | SlotSummary::Error { duplicated, .. }
            | SlotSummary::DecodeError { duplicated } => *duplicated = true,
          }
          continue;
        }
        if matches!(id, IdSummary::Null)
          && let OutcomeSummary::Error { code, .. } = outcome
        {
          uncorrelated.push(code);
          continue;
        }
        unexpected.push(MessageKind::Response);
      }
      MessageSummary::Notification { .. } => unexpected.push(MessageKind::Notification),
      MessageSummary::Request { .. } => unexpected.push(MessageKind::Request),
      MessageSummary::Invalid(r) => unexpected.push(MessageKind::Invalid(r)),
    }
  }

  CorrelationSummary::Ok {
    slots,
    uncorrelated,
    unexpected,
  }
}
