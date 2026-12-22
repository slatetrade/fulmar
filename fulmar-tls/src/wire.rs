//! TLS records seen from outside: the header, and where the next record begins
//! (RFC 9846 section 5.1, RFC 5246 section 6.2).
//!
//! Everything here is arithmetic over a slice.

/// The length of a record header: type, version and length.
const HEADER: usize = 5;

/// The largest payload that a header may announce (RFC 5246 section 6.2.3).
const MAX_PAYLOAD: usize = 16_384 + 2_048;

/// The type of a record that carries an alert. Under TLS 1.3 only an alert that
/// is not encrypted shows it.
const ALERT: u8 = 21;

/// What some bytes begin with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Front<'a> {
  /// A whole record.
  Whole(Record<'a>),
  /// The beginning of a record, or nothing at all. The record reaches this far
  /// at least, and exactly this far once its header is complete.
  Partial(usize),
  /// No record header.
  Foreign,
}

/// A whole record, and what comes after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Record<'a> {
  kind: u8,
  payload: usize,
  rest: &'a [u8],
}

/// Reads the record at the front of `bytes`.
#[inline]
pub(crate) fn front(bytes: &[u8]) -> Front<'_> {
  let &[kind, major, _, high, low, ref body @ ..] = bytes else {
    let possible = match *bytes {
      [] => true,
      [kind] => is_kind(kind),
      [kind, major, ..] => is_kind(kind) && major == 3,
    };
    return if possible {
      Front::Partial(HEADER)
    } else {
      Front::Foreign
    };
  };
  let payload = usize::from(u16::from_be_bytes([high, low]));
  if !is_kind(kind) || major != 3 || payload > MAX_PAYLOAD {
    return Front::Foreign;
  }
  match body.split_at_checked(payload) {
    Some((_, rest)) => Front::Whole(Record {
      kind,
      payload,
      rest,
    }),
    None => Front::Partial(HEADER.saturating_add(payload)),
  }
}

/// Whether `kind` is a content type: change_cipher_spec, alert, handshake,
/// application_data or heartbeat.
#[inline]
const fn is_kind(kind: u8) -> bool {
  matches!(kind, 20..=24)
}

/// Whether `bytes` are whole records and nothing else.
#[inline]
pub(crate) fn is_whole(mut bytes: &[u8]) -> bool {
  while let Front::Whole(record) = front(bytes) {
    bytes = record.rest;
  }
  bytes.is_empty()
}

/// How many of the bytes that a failed call of the sending side appended may
/// stay in the output.
///
/// The whole records at their front may, for the peer can open them. What
/// follows them is the record that failed: it may hold the plaintext, and goes.
///
/// When all of it is whole records, the last one goes too. A provider may have
/// filled it with plaintext to its full length before it failed, and then the
/// header alone cannot tell it from a sealed one. If it was sealed after all,
/// one record is lost on a connection that can send no more, and none of it has
/// been sent.
///
/// `closes` says that the call may end with a close_notify of rustls's own, as a
/// `seal` does when a key of TLS 1.2 is used up. Such an alert is sealed, and
/// stays. The records before it have to stay with it: the peer counts records to
/// open the next one, so it can open the alert only after all of them.
#[inline]
pub(crate) fn sealed_prefix(appended: &[u8], closes: bool) -> usize {
  let mut rest = appended;
  let mut whole = 0;
  let mut without_last = 0;
  loop {
    let Front::Whole(record) = front(rest) else {
      return if rest.is_empty() { without_last } else { whole };
    };
    // The rest is a suffix of `appended`, so this is the record's end.
    let end = appended.len().saturating_sub(record.rest.len());
    without_last = if closes && record.kind == ALERT {
      end
    } else {
      whole
    };
    whole = end;
    rest = record.rest;
  }
}

/// What the whole records at the front of some sealed bytes come to.
///
/// [`RecordIo::plaintext_in`](crate::RecordIo::plaintext_in) answers with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WholeRecords {
  plaintext: usize,
  wire_len: usize,
}

impl WholeRecords {
  /// Bytes that are not sealed. Each can be read by itself.
  #[inline]
  pub(crate) const fn unsealed(len: usize) -> Self {
    Self {
      plaintext: len,
      wire_len: len,
    }
  }

  /// The most application data that the records can carry.
  ///
  /// It is never less than what the peer can have read out of them.
  #[inline]
  pub const fn plaintext(&self) -> usize {
    self.plaintext
  }

  /// How many bytes the records take on the wire. The next record begins there.
  #[inline]
  pub const fn wire_len(&self) -> usize {
    self.wire_len
  }
}

/// Walks the whole records at the front of `sealed`, each of which spends
/// `overhead` bytes of its payload on something else than plaintext.
///
/// The plaintext is never too small. Every kind of record counts as application
/// data, and bytes that are no record count in full. A record that is not
/// complete counts nothing, because nobody can open it.
#[inline]
pub(crate) fn plaintext_in(sealed: &[u8], overhead: usize) -> WholeRecords {
  let mut rest = sealed;
  let mut plaintext = 0usize;
  while let Front::Whole(record) = front(rest) {
    plaintext = plaintext.saturating_add(record.payload.saturating_sub(overhead));
    rest = record.rest;
  }
  if front(rest) == Front::Foreign {
    plaintext = plaintext.saturating_add(rest.len());
  }
  WholeRecords {
    plaintext,
    wire_len: sealed.len().saturating_sub(rest.len()),
  }
}

#[cfg(test)]
mod tests;
