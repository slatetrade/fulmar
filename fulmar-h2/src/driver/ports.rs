//! Per-stream port table for the HTTP/2 owner driver.
//!
//! Each live stream occupies the slot at its [`StreamKey::index`]. Callbacks from the
//! engine mutate the port table while the engine itself is borrowed, and record any
//! follow-up calls (`consumed`, `reset`) for the owner to apply once the engine call
//! returns.

use crate::{
  Reason,
  engine::{Client, Engine, Inbound, Stage, StreamKey, slot::GATE_CANCELLED},
};
use fulmar_proto::{
  Body, Bytes, ConnectInfo, Error, ErrorKind, Fields, Limit, Phase, Request, RequestHead,
  RequestOptions, Response, ResponseHead, RetryClass, SendError,
  mux::{Reply, Sharing},
};
use std::{
  mem,
  sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
  },
  task::Waker,
  time::Instant,
};

/// Upper bound on an inline-gathered response body until streaming bodies arrive.
const MAX_GATHERED_BODY: usize = 1024 * 1024;

/// Maximum initial capacity pre-reserved from a peer's `content-length` header.
const INITIAL_GATHER_CAP: usize = 64 * 1024;

/// Answer delivered through a caller's [`Reply`].
pub(crate) type Answer = Result<Response, SendError>;

/// Reassembles a known [`Body`] from its bytes and optional trailers without copying.
pub(crate) fn known_body(data: Bytes, trailers: Option<Fields>) -> Body {
  match trailers {
    Some(fields) => Body::full_with_trailers(data, fields),
    None if data.is_empty() => Body::empty(),
    None => Body::full(data),
  }
}

/// Parses a `content-length` field value as a base-10 unsigned 64-bit integer.
fn parse_content_length(value: Option<&[u8]>) -> Option<u64> {
  let text = std::str::from_utf8(value?).ok()?;
  text.parse::<u64>().ok()
}

/// State held by the owner for one live client exchange.
pub(crate) struct Port<S: Sharing> {
  key: StreamKey,
  reply: S::Ref<Reply<Answer, S>>,
  gate: Arc<AtomicU8>,
  body: Bytes,
  trailers: Option<Fields>,
  options: RequestOptions,
  is_head: bool,
  head: Option<ResponseHead>,
  gathered: Vec<u8>,
  received_in_call: usize,
  ready: Option<Answer>,
  in_ready: bool,
  in_consumed: bool,
  needs_reset: bool,
}

impl<S: Sharing> Port<S> {
  /// Creates a port for a newly accepted request.
  pub(crate) fn new(
    key: StreamKey,
    reply: S::Ref<Reply<Answer, S>>,
    gate: Arc<AtomicU8>,
    body: Bytes,
    trailers: Option<Fields>,
    options: RequestOptions,
    is_head: bool,
  ) -> Self {
    Self {
      key,
      reply,
      gate,
      body,
      trailers,
      options,
      is_head,
      head: None,
      gathered: Vec::new(),
      received_in_call: 0,
      ready: None,
      in_ready: false,
      in_consumed: false,
      needs_reset: false,
    }
  }

  /// Stream key associated with this port.
  #[inline]
  pub(crate) const fn key(&self) -> StreamKey {
    self.key
  }

  /// Resolves this port's reply immediately with `err` (and `head` if unprocessed) and pushes any waker.
  pub(crate) fn fail_immediately(
    self,
    err: Error,
    head: Option<RequestHead>,
    wake: &mut Vec<Waker>,
  ) {
    let answer = self.ready.unwrap_or_else(|| {
      let returned = head.map(|head| {
        Box::new(Request::from_parts(
          head,
          known_body(self.body, self.trailers),
          self.options,
        ))
      });
      Err(SendError::new(err, returned))
    });
    if let Some(waker) = self.reply.put(answer) {
      wake.push(waker);
    }
  }

  /// Stores the final answer for this port and marks its key for hand-over.
  fn set_ready(&mut self, answer: Answer, ready_keys: &mut Vec<StreamKey>) {
    self.ready = Some(answer);
    if !self.in_ready {
      self.in_ready = true;
      ready_keys.push(self.key);
    }
  }
}

/// Slot-indexed collection of live client ports beside the engine.
pub(crate) struct Ports<S: Sharing> {
  slots: Vec<Option<Port<S>>>,
  live: usize,
  ready_keys: Vec<StreamKey>,
  consumed_keys: Vec<StreamKey>,
  reset_keys: Vec<StreamKey>,
}

impl<S: Sharing> Ports<S> {
  /// Creates an empty port table with no heap allocation.
  pub(crate) const fn new() -> Self {
    Self {
      slots: Vec::new(),
      live: 0,
      ready_keys: Vec::new(),
      consumed_keys: Vec::new(),
      reset_keys: Vec::new(),
    }
  }

  /// Number of live ports currently held.
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.live
  }

  /// Returns `true` when no port is live.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.live == 0
  }

  /// Returns `true` if any live, non-canceled port still awaits a complete answer or error.
  pub(crate) fn has_unfinished(&self) -> bool {
    self
      .slots
      .iter()
      .flatten()
      .any(|port| port.ready.is_none() && port.gate.load(Ordering::Acquire) != GATE_CANCELLED)
  }

  /// Inserts `port` at `key.index()`.
  pub(crate) fn insert(&mut self, key: StreamKey, port: Port<S>) {
    let Ok(idx) = usize::try_from(key.index()) else {
      return;
    };
    if idx >= self.slots.len() {
      self.slots.resize_with(idx.saturating_add(1), || None);
    }
    if let Some(slot) = self.slots.get_mut(idx) {
      if slot.is_none() {
        self.live = self.live.saturating_add(1);
      }
      *slot = Some(port);
    }
  }

  /// Removes and returns the port matching `key`, shrinking backing storage when the last port goes.
  pub(crate) fn remove(&mut self, key: StreamKey) -> Option<Port<S>> {
    let idx = usize::try_from(key.index()).ok()?;
    let slot = self.slots.get_mut(idx)?;
    if slot.as_ref().is_some_and(|port| port.key == key) {
      let port = slot.take();
      self.live = self.live.saturating_sub(1);
      if self.live == 0 {
        self.shrink();
      }
      port
    } else {
      None
    }
  }

  /// Removes and returns the port whose reply matches `reply` by pointer identity.
  pub(crate) fn remove_by_reply(&mut self, reply: &S::Ref<Reply<Answer, S>>) -> Option<Port<S>> {
    let target: *const Reply<Answer, S> = &**reply;
    let mut found = None;
    for slot in &mut self.slots {
      if slot
        .as_ref()
        .is_some_and(|port| std::ptr::eq(&*port.reply, target))
      {
        found = slot.take();
        break;
      }
    }
    if found.is_some() {
      self.live = self.live.saturating_sub(1);
      if self.live == 0 {
        self.shrink();
      }
    }
    found
  }

  /// Handles one inbound item emitted by the engine for a client stream.
  pub(crate) fn on_item(&mut self, item: Inbound<'_>, info: &Arc<ConnectInfo>) {
    match item {
      Inbound::Interim(mut resp) => {
        let status = resp.head().map(|head| head.status().code());
        fulmar_trace::trace!(
          slot = resp.key().index(),
          status = ?status,
          "received interim response"
        );
      }
      Inbound::Response(mut resp) => {
        let key = resp.key();
        let is_end = resp.is_end();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.ready.is_some() || port.needs_reset {
          return;
        }
        let Some(head) = resp.take_head() else {
          let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
          port.set_ready(Err(SendError::new(err, None)), &mut self.ready_keys);
          return;
        };

        // Once a final response head arrives, the engine has dropped the request head too.
        port.body = Bytes::new();
        port.trailers = None;

        if is_end {
          let response = Response::from_parts(head, Body::empty(), Some(Arc::clone(info)));
          port.set_ready(Ok(response), &mut self.ready_keys);
          return;
        }

        let announced_len = parse_content_length(head.fields().get("content-length"));
        if !port.is_head && announced_len.is_some_and(|len| len > MAX_GATHERED_BODY as u64) {
          port.needs_reset = true;
          let err =
            Error::new(ErrorKind::Refused(Limit::Body), RetryClass::Unknown).with_head(head);
          port.set_ready(Err(SendError::new(err, None)), &mut self.ready_keys);
          self.reset_keys.push(key);
          return;
        }

        if let Some(len) = announced_len {
          let cap = usize::try_from(len)
            .unwrap_or(INITIAL_GATHER_CAP)
            .min(INITIAL_GATHER_CAP);
          if cap > 0 {
            let _ = port.gathered.try_reserve(cap);
          }
        }
        port.head = Some(head);
      }
      Inbound::Data(data) => {
        let key = data.key();
        let is_end = data.is_end();
        let payload = data.payload();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.ready.is_some() || port.needs_reset {
          return;
        }

        let new_len = port.gathered.len().saturating_add(payload.len());
        if new_len > MAX_GATHERED_BODY {
          port.gathered.clear();
          port.gathered.shrink_to_fit();
          let head = port.head.take();
          port.received_in_call = 0;
          port.needs_reset = true;
          let mut err = Error::new(ErrorKind::Refused(Limit::Body), RetryClass::Unknown);
          if let Some(head) = head {
            err = err.with_head(head);
          }
          port.set_ready(Err(SendError::new(err, None)), &mut self.ready_keys);
          self.reset_keys.push(key);
          return;
        }

        if !payload.is_empty() {
          port.gathered.extend_from_slice(payload);
          port.received_in_call = port.received_in_call.saturating_add(payload.len());
          if !port.in_consumed {
            port.in_consumed = true;
            self.consumed_keys.push(key);
          }
        }

        if is_end {
          let gathered = mem::take(&mut port.gathered);
          if let Some(head) = port.head.take() {
            let body = if gathered.is_empty() {
              Body::empty()
            } else {
              Body::full(Bytes::from(gathered))
            };
            let response = Response::from_parts(head, body, Some(Arc::clone(info)));
            port.set_ready(Ok(response), &mut self.ready_keys);
          } else {
            let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
            port.set_ready(Err(SendError::new(err, None)), &mut self.ready_keys);
          }
        }
      }
      Inbound::Trailers(mut trailers) => {
        let key = trailers.key();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.ready.is_some() || port.needs_reset {
          return;
        }
        let gathered = mem::take(&mut port.gathered);
        let fields = trailers.take_fields();
        if let Some(head) = port.head.take() {
          let body = match fields {
            Some(fields) => Body::full_with_trailers(Bytes::from(gathered), fields),
            None if gathered.is_empty() => Body::empty(),
            None => Body::full(Bytes::from(gathered)),
          };
          let response = Response::from_parts(head, body, Some(Arc::clone(info)));
          port.set_ready(Ok(response), &mut self.ready_keys);
        } else {
          let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
          port.set_ready(Err(SendError::new(err, None)), &mut self.ready_keys);
        }
      }
      Inbound::BodyLate(key) => {
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.ready.is_some() || port.needs_reset {
          return;
        }
        port.gathered.clear();
        port.gathered.shrink_to_fit();
        let head = port.head.take();
        port.received_in_call = 0;
        port.needs_reset = true;
        let mut err = Error::new(ErrorKind::Timeout(Phase::Body), RetryClass::Unknown);
        if let Some(head) = head {
          err = err.with_head(head);
        }
        port.set_ready(Err(SendError::new(err, None)), &mut self.ready_keys);
        self.reset_keys.push(key);
      }
      Inbound::Stopped(key) => {
        fulmar_trace::trace!(slot = key.index(), "peer stopped request upload");
      }
      Inbound::Failed(mut failure) => {
        let key = failure.key();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        // A complete response (or an earlier failure already recorded on this port) takes precedence.
        // For example, when an upload fails to write behind a complete 413 response, `receive_end`
        // may emit `Failed` for the incomplete send half after the full response has already arrived.
        if port.ready.is_some() {
          port.needs_reset = false;
          return;
        }
        let returned = failure.take_head().map(|head| {
          let body = known_body(mem::take(&mut port.body), port.trailers.take());
          let options = mem::take(&mut port.options);
          Box::new(Request::from_parts(head, body, options))
        });
        let mut error = Error::from(failure);
        if let Some(head) = port.head.take() {
          error = error.with_head(head);
        }
        port.gathered.clear();
        port.gathered.shrink_to_fit();
        port.received_in_call = 0;
        port.needs_reset = false;
        port.set_ready(Err(SendError::new(error, returned)), &mut self.ready_keys);
      }
    }
  }

  /// Applies credit (`consumed`) and local `CANCEL` resets noted during the last engine call.
  pub(crate) fn apply_notes(&mut self, now: Instant, engine: &mut Engine<Client, Bytes>) {
    let mut consumed = mem::take(&mut self.consumed_keys);
    for key in consumed.drain(..) {
      let amount = match self.get_mut(key) {
        Some(port) => {
          port.in_consumed = false;
          if port.needs_reset {
            port.received_in_call = 0;
            0
          } else {
            mem::take(&mut port.received_in_call)
          }
        }
        None => 0,
      };
      if amount > 0 {
        engine.consumed(now, key, amount, true);
        if engine.stage() == Stage::Closed {
          break;
        }
      }
    }
    self.consumed_keys = consumed;

    let mut resets = mem::take(&mut self.reset_keys);
    for key in resets.drain(..) {
      let should_reset = match self.get_mut(key) {
        Some(port) => mem::take(&mut port.needs_reset),
        None => false,
      };
      if should_reset {
        if engine.stage() == Stage::Closed {
          break;
        }
        engine.reset(now, key, Reason::Cancel);
      }
    }
    self.reset_keys = resets;
  }

  /// Delivers every ready answer to its [`Reply`], collects wakers, and releases each finished stream.
  pub(crate) fn hand_over(
    &mut self,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool {
    if self.ready_keys.is_empty() {
      return false;
    }
    let mut handed_over = false;
    let mut keys = mem::take(&mut self.ready_keys);
    for key in keys.drain(..) {
      let Some(port) = self.remove(key) else {
        continue;
      };
      let answer = port.ready.unwrap_or_else(|| {
        Err(SendError::new(
          Error::new(ErrorKind::Internal, RetryClass::Unknown),
          None,
        ))
      });
      if let Some(waker) = port.reply.put(answer) {
        wake.push(waker);
      }
      engine.release(now, port.key);
      handed_over = true;
    }
    if self.live > 0 {
      self.ready_keys = keys;
    }
    handed_over
  }

  /// Answers every remaining port during owner shutdown (`finish`) and frees all table memory.
  pub(crate) fn finish_all(&mut self, panicking: bool, wake: &mut Vec<Waker>) {
    for slot in &mut self.slots {
      let Some(port) = slot.take() else {
        continue;
      };
      let answer = if panicking {
        Err(SendError::new(
          Error::new(ErrorKind::Internal, RetryClass::Unknown),
          None,
        ))
      } else {
        port.ready.unwrap_or_else(|| {
          Err(SendError::new(
            Error::new(ErrorKind::Internal, RetryClass::Unknown),
            None,
          ))
        })
      };
      if let Some(waker) = port.reply.put(answer) {
        wake.push(waker);
      }
    }
    self.live = 0;
    self.shrink();
  }

  fn slot_mut(slots: &mut [Option<Port<S>>], key: StreamKey) -> Option<&mut Port<S>> {
    let idx = usize::try_from(key.index()).ok()?;
    slots.get_mut(idx)?.as_mut().filter(|port| port.key == key)
  }

  fn get_mut(&mut self, key: StreamKey) -> Option<&mut Port<S>> {
    Self::slot_mut(&mut self.slots, key)
  }

  fn shrink(&mut self) {
    self.slots.clear();
    self.slots.shrink_to_fit();
    self.ready_keys.clear();
    self.ready_keys.shrink_to_fit();
    self.consumed_keys.clear();
    self.consumed_keys.shrink_to_fit();
    self.reset_keys.clear();
    self.reset_keys.shrink_to_fit();
  }
}
