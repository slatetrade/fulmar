use core::{fmt, marker::PhantomData};
use std::vec::Vec;

use crate::{
  DecodeError, EncodeError, ErrorObject, Id, IdAllocator, Inbound, JsonCodec, Limits, Message,
  Outcome, Refusal, Reply, RpcMethod, classify, encode,
};

const fn is_json_whitespace(byte: u8) -> bool {
  matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Builds a JSON-RPC 2.0 batch request array and prepares a [`Correlator`] for
/// matching its replies.
pub struct BatchBuilder<C> {
  buf: Vec<u8>,
  item_count: usize,
  call_ids: Vec<u64>,
  max_batch: usize,
  idempotent: bool,
  marker: PhantomData<fn() -> C>,
}

impl<C> fmt::Debug for BatchBuilder<C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BatchBuilder")
      .field("items", &self.item_count)
      .field("calls", &self.call_ids.len())
      .field("buf_len", &self.buf.len())
      .finish()
  }
}

/// Handle identifying one call pushed into a [`BatchBuilder`].
#[must_use]
pub struct Ticket<M> {
  index: usize,
  id: u64,
  marker: PhantomData<fn() -> M>,
}

impl<M> Ticket<M> {
  /// Returns the outbound numeric request id assigned to this call.
  #[must_use]
  #[inline]
  pub const fn id(&self) -> u64 {
    self.id
  }
}

impl<M> fmt::Debug for Ticket<M> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Ticket")
      .field("index", &self.index)
      .field("id", &self.id)
      .finish()
  }
}

/// Errors returned while adding items to or finishing a [`BatchBuilder`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BatchError {
  /// Adding another item would exceed `Limits::max_batch`.
  #[error("batch exceeds maximum of {max} items")]
  TooMany {
    /// Configured `max_batch` limit.
    max: usize,
  },
  /// The request id allocator yielded no more ids.
  #[error("request id allocator exhausted")]
  IdsExhausted,
  /// A call received an id that was not strictly greater than the previous
  /// call's id.
  #[error("request ids pushed to batch must be strictly increasing")]
  IdsOutOfOrder,
  /// Attempted to finish a batch with zero items.
  #[error("cannot finish an empty batch")]
  Empty,
  /// Encoding an item's parameters failed.
  #[error("{0}")]
  Encode(#[from] EncodeError),
}

impl<C: JsonCodec> BatchBuilder<C> {
  /// Creates a new batch builder bounded by `limits.max_batch()`.
  #[must_use]
  pub fn new(limits: &Limits) -> Self {
    Self {
      buf: Vec::new(),
      item_count: 0,
      call_ids: Vec::new(),
      max_batch: limits.max_batch(),
      idempotent: true,
      marker: PhantomData,
    }
  }

  /// Appends a request call for method `M`, returning its correlation [`Ticket`].
  ///
  /// Checks `max_batch` before drawing an id from `ids`, verifies strictly
  /// increasing call ids, and restores the internal buffer on encoding failure.
  ///
  /// Outbound encoding imposes no nesting depth bound and recurses as deep as
  /// the `params` value the caller built; peer-originated values are bounded at
  /// decode.
  pub fn push<M: RpcMethod>(
    &mut self,
    ids: &mut IdAllocator,
    params: &M::Params,
  ) -> Result<Ticket<M>, BatchError> {
    if self.item_count >= self.max_batch {
      return Err(BatchError::TooMany {
        max: self.max_batch,
      });
    }

    let id = ids.next().ok_or(BatchError::IdsExhausted)?;
    if self
      .call_ids
      .last()
      .is_some_and(|&last_id| id <= last_id)
    {
      return Err(BatchError::IdsOutOfOrder);
    }

    self.append_item::<M>(Some(id), params)?;
    let index = self.call_ids.len();
    crate::push_bounded(&mut self.call_ids, id, self.max_batch);
    Ok(Ticket {
      index,
      id,
      marker: PhantomData,
    })
  }

  /// Appends a notification for method `M`.
  ///
  /// Outbound encoding imposes no nesting depth bound and recurses as deep as
  /// the `params` value the caller built; peer-originated values are bounded at
  /// decode.
  pub fn push_notification<M: RpcMethod>(
    &mut self,
    params: &M::Params,
  ) -> Result<(), BatchError> {
    if self.item_count >= self.max_batch {
      return Err(BatchError::TooMany {
        max: self.max_batch,
      });
    }
    self.append_item::<M>(None, params)
  }

  /// Returns `true` when empty or when every pushed item has
  /// `M::IS_IDEMPOTENT == true`.
  #[must_use]
  pub const fn is_idempotent(&self) -> bool {
    self.idempotent
  }

  /// Closes the JSON array into `out` (swapping buffers when `out` is empty)
  /// and returns a [`Correlator`] for matching its responses.
  pub fn finish(mut self, out: &mut Vec<u8>) -> Result<Correlator, BatchError> {
    if self.item_count == 0 {
      return Err(BatchError::Empty);
    }
    self.buf.push(b']');
    if out.is_empty() {
      core::mem::swap(out, &mut self.buf);
    } else {
      out.extend_from_slice(&self.buf);
    }
    Ok(Correlator {
      call_ids: self.call_ids,
      item_count: self.item_count,
    })
  }

  fn append_item<M: RpcMethod>(
    &mut self,
    id: Option<u64>,
    params: &M::Params,
  ) -> Result<(), BatchError> {
    let before = self.buf.len();
    self.buf.push(if self.item_count == 0 { b'[' } else { b',' });
    if let Err(err) = encode::encode_envelope::<M, C>(id, params, &mut self.buf) {
      self.buf.truncate(before);
      return Err(BatchError::Encode(err));
    }
    self.item_count = self.item_count.saturating_add(1);
    self.idempotent &= M::IS_IDEMPOTENT;
    Ok(())
  }
}

/// Correlates an inbound batch response frame against the calls sent by a
/// [`BatchBuilder`].
#[derive(Debug)]
pub struct Correlator {
  call_ids: Vec<u64>,
  item_count: usize,
}

#[derive(Clone, Copy)]
struct Slot<'a> {
  id: u64,
  outcome: Option<Outcome<'a>>,
  duplicated: bool,
}

/// Correlated batch responses ready for typed extraction per [`Ticket`].
pub struct Correlated<'a> {
  slots: Vec<Slot<'a>>,
  uncorrelated: Vec<ErrorObject<'a>>,
  unexpected: Vec<Message<'a>>,
}

impl fmt::Debug for Correlated<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let received = self.slots.iter().filter(|s| s.outcome.is_some()).count();
    let duplicated = self.slots.iter().filter(|s| s.duplicated).count();
    f.debug_struct("Correlated")
      .field("calls", &self.slots.len())
      .field("received", &received)
      .field("duplicated", &duplicated)
      .field("uncorrelated", &self.uncorrelated.len())
      .field("unexpected", &self.unexpected.len())
      .finish()
  }
}

/// Errors returned by [`Correlated::take`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CallError {
  /// The correlated batch frame contained no response for this call's id.
  #[error("batch reply omitted a response for this call")]
  Missing,
  /// Decoding the response's `result` value into `M::Output` failed.
  #[error("failed to decode batch call result: {0}")]
  Decode(#[from] DecodeError),
  /// The provided ticket did not originate from this batch's builder.
  #[error("ticket does not belong to this batch")]
  ForeignTicket,
}

/// Errors returned by [`Correlator::correlate`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BatchReplyError<'a> {
  /// Reply body was empty or whitespace-only when at least one call expected a
  /// response.
  #[error("empty JSON-RPC batch reply body")]
  Empty,
  /// Reply body failed JSON or envelope classification.
  #[error("invalid JSON-RPC batch reply: {0}")]
  Refused(#[source] Refusal),
  /// Server returned a single top-level error response rejecting the batch.
  #[error("server rejected batch: {0}")]
  Rejected(ErrorObject<'a>),
  /// Reply classified as a single non-error message instead of a batch array.
  #[error("expected JSON-RPC batch array, got single message")]
  NotABatch,
  /// Server returned an empty `[]` batch array.
  #[error("server returned an empty batch array")]
  EmptyArray,
  /// Reply array contained more elements than items sent in the batch.
  #[error("batch reply exceeds sent count of {max} elements")]
  TooManyElements {
    /// Number of items sent in the request batch.
    max: usize,
  },
}

impl Correlator {
  /// Validates and correlates an inbound reply frame against this batch.
  pub fn correlate<'a>(
    &self,
    body: &'a [u8],
    limits: &Limits,
  ) -> Result<Correlated<'a>, BatchReplyError<'a>> {
    if body.iter().copied().all(is_json_whitespace) {
      if self.call_ids.is_empty() {
        return Ok(Correlated {
          slots: Vec::new(),
          uncorrelated: Vec::new(),
          unexpected: Vec::new(),
        });
      }
      return Err(BatchReplyError::Empty);
    }

    let bounded = limits.with_max_batch(self.item_count);
    let inbound = match classify(body, &bounded) {
      Ok(inbound) => inbound,
      Err(Refusal::Empty) => {
        return if self.call_ids.is_empty() {
          Ok(Correlated {
            slots: Vec::new(),
            uncorrelated: Vec::new(),
            unexpected: Vec::new(),
          })
        } else {
          Err(BatchReplyError::Empty)
        };
      }
      Err(Refusal::BatchTooLong { max }) => return Err(BatchReplyError::TooManyElements { max }),
      Err(Refusal::EmptyBatch) => return Err(BatchReplyError::EmptyArray),
      Err(other) => return Err(BatchReplyError::Refused(other)),
    };

    let messages = match inbound {
      Inbound::Single(Message::Response {
        outcome: Outcome::Error(error),
        ..
      }) => return Err(BatchReplyError::Rejected(error)),
      Inbound::Single(_) => return Err(BatchReplyError::NotABatch),
      Inbound::Batch(messages) => messages,
    };

    let inbound_len = messages.len();
    let mut slots: Vec<Slot<'a>> = self
      .call_ids
      .iter()
      .map(|&id| Slot {
        id,
        outcome: None,
        duplicated: false,
      })
      .collect();
    let mut uncorrelated = Vec::new();
    let mut unexpected = Vec::new();

    for msg in messages {
      match msg {
        Message::Response { id, outcome } => {
          if let Some(num) = id.as_u64()
            && let Ok(idx) = self.call_ids.binary_search(&num)
          {
            if let Some(slot) = slots.get_mut(idx) {
              if slot.outcome.is_some() {
                slot.duplicated = true;
              } else {
                slot.outcome = Some(outcome);
              }
            }
            continue;
          } else if matches!(id, Id::Null)
            && let Outcome::Error(err) = outcome
          {
            crate::push_bounded(&mut uncorrelated, err, inbound_len);
            continue;
          }
          crate::push_bounded(
            &mut unexpected,
            Message::Response { id, outcome },
            inbound_len,
          );
        }
        other => crate::push_bounded(&mut unexpected, other, inbound_len),
      }
    }

    Ok(Correlated {
      slots,
      uncorrelated,
      unexpected,
    })
  }
}

impl<'a> Correlated<'a> {
  /// Extracts and decodes the outcome for `ticket`.
  ///
  /// Ask [`is_duplicated`](Self::is_duplicated) first if duplicate detection
  /// matters: `take` consumes `ticket` and returns a duplicated slot's first
  /// outcome.
  pub fn take<M: RpcMethod, C: JsonCodec>(
    &self,
    ticket: Ticket<M>,
  ) -> Result<Reply<'a, M::Output>, CallError> {
    let Some(slot) = self.slots.get(ticket.index) else {
      return Err(CallError::ForeignTicket);
    };
    if slot.id != ticket.id {
      return Err(CallError::ForeignTicket);
    }
    let Some(outcome) = slot.outcome else {
      return Err(CallError::Missing);
    };
    match outcome {
      Outcome::Result(raw) => raw
        .decode::<M::Output, C>()
        .map(Reply::Result)
        .map_err(CallError::Decode),
      Outcome::Error(error) => Ok(Reply::Error {
        error,
        correlated: true,
      }),
    }
  }

  /// Returns `true` when the reply held more than one response carrying
  /// `ticket`'s id.
  ///
  /// Ask this before calling [`take`](Self::take), which consumes `ticket`.
  #[must_use]
  pub fn is_duplicated<M>(&self, ticket: &Ticket<M>) -> bool {
    self
      .slots
      .get(ticket.index)
      .is_some_and(|slot| slot.id == ticket.id && slot.duplicated)
  }

  /// Error responses received with `"id": null`.
  #[must_use]
  pub fn uncorrelated(&self) -> &[ErrorObject<'a>] {
    &self.uncorrelated
  }

  /// Elements that did not correlate to any call or null-id error (unknown
  /// or non-canonical response ids, null-id results, requests, notifications,
  /// or invalid elements).
  #[must_use]
  pub fn unexpected(&self) -> &[Message<'a>] {
    &self.unexpected
  }
}

#[cfg(test)]
mod tests;
