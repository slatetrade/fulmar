//! Sans-I/O HTTP `CONNECT` tunnel handshake (RFC 9110 §9.3.6).
//!
//! Holds no socket, clock, or runtime so both async and blocking clients can drive the same
//! state machine over their own buffers.

use fulmar_proto::{
  Error, ErrorKind, HeadBuilder, InvalidRequestKind, Limit, Origin, ResponseHead, RetryClass,
  StatusCode, Version,
};
use h1_proto::{Client, ClientTunnelOutcome, Connection, H1Error, Headers, Tunnel};
use std::fmt;

/// Maximum number of interim (`1xx`) response heads accepted before a final answer.
const MAX_INTERIM: u8 = 16;

/// Outcome of one [`Connect::answer`] step over the bytes buffered so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
  /// The response head has not all arrived; read more bytes and call [`Connect::answer`] again.
  Need,
  /// One `1xx` interim head of `usize` bytes was consumed; drop those bytes and call again.
  Interim(usize),
  /// A `2xx` response of `usize` bytes established the tunnel; drop those bytes and treat any
  /// remaining bytes as tunnel data.
  Open(usize),
}

/// Outbound headers for a `CONNECT` request: `host` and optional `proxy-authorization`.
struct ConnectHeaders<'a> {
  host: &'a str,
  authorization: Option<&'a [u8]>,
}

impl Headers for ConnectHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), h1_proto::Error> {
    f("host", self.host.as_bytes());
    if let Some(auth) = self.authorization {
      f("proxy-authorization", auth);
    }
    Ok(())
  }
}

/// Sans-I/O `CONNECT` tunnel handshake state machine.
pub struct Connect {
  core: Connection<Client, Tunnel>,
  interim_count: u8,
  done: bool,
}

impl fmt::Debug for Connect {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Connect")
      .field("interim_count", &self.interim_count)
      .field("done", &self.done)
      .finish()
  }
}

impl Connect {
  /// Encodes the `CONNECT` request for `to` into `out` and starts the handshake.
  ///
  /// Writes `CONNECT host:port HTTP/1.1`, `host: host:port`, and `proxy-authorization` when
  /// `authorization` is `Some` (RFC 9110 §9.3.6). An IPv6 literal host is enclosed in brackets.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidMessage`] with [`RetryClass::Unprocessed`] if the authority or
  /// authorization value cannot be encoded as a valid HTTP/1.1 `CONNECT` request.
  pub fn request(
    to: &Origin,
    authorization: Option<&[u8]>,
    out: &mut Vec<u8>,
  ) -> Result<Self, Error> {
    let host_port = if to.host().contains(':') {
      format!("[{}]:{}", to.host(), to.port())
    } else {
      format!("{}:{}", to.host(), to.port())
    };
    let mut core = Connection::<Client, Tunnel>::new();
    let headers = ConnectHeaders {
      host: &host_port,
      authorization,
    };

    let start = out.len();
    let estimate = 64usize
      .saturating_add(host_port.len().saturating_mul(2))
      .saturating_add(authorization.map_or(0, <[u8]>::len));
    out.resize(start.saturating_add(estimate), 0);

    let first = {
      let dst = out.get_mut(start..).unwrap_or_default();
      core.open_connect(&host_port, &headers, dst)
    };
    let written = match first {
      Ok(n) => n,
      Err(h1_proto::Error::BufferTooSmall { need, .. }) => {
        out.resize(start.saturating_add(need), 0);
        let dst = out.get_mut(start..).unwrap_or_default();
        match core.open_connect(&host_port, &headers, dst) {
          Ok(n) => n,
          Err(_) => {
            out.truncate(start);
            return Err(Error::new(
              ErrorKind::InvalidMessage,
              RetryClass::Unprocessed,
            ));
          }
        }
      }
      Err(_) => {
        out.truncate(start);
        return Err(Error::new(
          ErrorKind::InvalidMessage,
          RetryClass::Unprocessed,
        ));
      }
    };

    out.truncate(start.saturating_add(written));
    Ok(Self {
      core,
      interim_count: 0,
      done: false,
    })
  }

  /// Inspects all buffered bytes received from the proxy so far.
  ///
  /// - [`Reply::Need`]: read more bytes and call again with the whole buffer.
  /// - [`Reply::Interim`]: drop the reported byte count and call again.
  /// - [`Reply::Open`]: drop the reported byte count; any remaining bytes belong to the tunnel.
  ///
  /// # Errors
  ///
  /// Every error carries [`RetryClass::Unprocessed`]:
  /// - [`ErrorKind::ProxyRefused`] with [`Error::head`] for any non-`2xx` final answer (such as
  ///   `407` with `Proxy-Authenticate` or `403`).
  /// - [`ErrorKind::Refused`] with [`Limit::Head`] if a response head exceeds 16 KiB or the
  ///   header-count cap.
  /// - [`ErrorKind::Protocol`] for malformed wire bytes, a `101` response, a `2xx` carrying
  ///   `Connection: close`, or more than 16 interim heads.
  pub fn answer(&mut self, input: &[u8]) -> Result<Reply, Error> {
    if self.done {
      return Err(Error::new(ErrorKind::Protocol, RetryClass::Unprocessed));
    }
    match self.core.handle_response(input) {
      Ok(ClientTunnelOutcome::NeedMore) => Ok(Reply::Need),
      Ok(ClientTunnelOutcome::Interim { leftover, .. }) => {
        self.interim_count = self.interim_count.saturating_add(1);
        if self.interim_count > MAX_INTERIM {
          self.done = true;
          return Err(Error::new(ErrorKind::Protocol, RetryClass::Unprocessed));
        }
        let consumed = input.len().saturating_sub(leftover.len());
        Ok(Reply::Interim(consumed))
      }
      Ok(ClientTunnelOutcome::Tunneled { leftover, .. }) => {
        self.done = true;
        let consumed = input.len().saturating_sub(leftover.len());
        Ok(Reply::Open(consumed))
      }
      Ok(ClientTunnelOutcome::Refused { head, status, .. }) => {
        self.done = true;
        let Some(code) = StatusCode::new(status.code) else {
          return Err(Error::new(ErrorKind::Protocol, RetryClass::Unprocessed));
        };
        let version = match status.version {
          h1_proto::Version::Http10 => Version::Http10,
          h1_proto::Version::Http11 => Version::Http11,
        };
        let response_head = build_response_head(version, code, head.headers())
          .map_err(|kind| Error::new(kind, RetryClass::Unprocessed))?;
        Err(Error::new(ErrorKind::ProxyRefused, RetryClass::Unprocessed).with_head(response_head))
      }
      Ok(_) => {
        self.done = true;
        Err(Error::new(ErrorKind::Protocol, RetryClass::Unprocessed))
      }
      Err(err) => {
        self.done = true;
        Err(map_h1_error(&err))
      }
    }
  }

  /// Reports that the proxy closed its write side before completing a final answer.
  pub fn eof(&mut self) -> Error {
    self.done = true;
    let _ = self.core.handle_eof();
    Error::new(ErrorKind::Closed, RetryClass::Unprocessed)
  }
}

fn map_h1_error(err: &h1_proto::Error) -> Error {
  let kind = match err {
    h1_proto::Error::Protocol(
      H1Error::HeadTooLarge(_) | H1Error::RequestLineTooLong(_) | H1Error::TooManyHeaders(_),
    ) => ErrorKind::Refused(Limit::Head),
    _ => ErrorKind::Protocol,
  };
  Error::new(kind, RetryClass::Unprocessed)
}

fn build_response_head<'a>(
  version: Version,
  status: StatusCode,
  fields: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
) -> Result<ResponseHead, ErrorKind> {
  let mut bytes = 0usize;
  let mut count = 0usize;
  for (name, value) in fields.clone() {
    bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
    count = count.saturating_add(1);
  }
  let mut builder = HeadBuilder::new(version).with_capacity(bytes, count);
  let code = status.code();
  let hundreds = u8::try_from(code.checked_div(100).unwrap_or(0)).unwrap_or(0);
  let tens = u8::try_from(
    code
      .checked_div(10)
      .and_then(|v| v.checked_rem(10))
      .unwrap_or(0),
  )
  .unwrap_or(0);
  let ones = u8::try_from(code.checked_rem(10).unwrap_or(0)).unwrap_or(0);
  let status_buf = [
    b'0'.wrapping_add(hundreds),
    b'0'.wrapping_add(tens),
    b'0'.wrapping_add(ones),
  ];
  builder.status(&status_buf);
  for (name, value) in fields {
    builder.field(name.as_bytes(), value, false);
  }
  builder.take_response().map_err(|err| match err.kind() {
    InvalidRequestKind::NoMemory => ErrorKind::Refused(Limit::Head),
    _ => ErrorKind::Protocol,
  })
}
