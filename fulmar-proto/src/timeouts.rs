//! How long each wait may take.

use std::time::Duration;

/// The limits for every wait of an exchange, the same for every version. `None`: no limit.
///
/// [`client`](Self::client) and [`server`](Self::server) have the defaults, and they differ in
/// [`idle`](Self::idle) alone. A driver looks at the waits that it has. When one is over, the
/// result is [`ErrorKind::Timeout`](crate::ErrorKind::Timeout), unless something else is said here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
  resolve: Option<Duration>,
  connect: Option<Duration>,
  proxy: Option<Duration>,
  tls: Option<Duration>,
  pool_wait: Option<Duration>,
  request_head: Option<Duration>,
  continue_wait: Option<Duration>,
  response_head: Option<Duration>,
  body: Option<Duration>,
  write: Option<Duration>,
  idle: Option<Duration>,
  linger: Option<Duration>,
  drain: Option<Duration>,
  total: Option<Duration>,
}

const fn seconds(seconds: u64) -> Option<Duration> {
  Some(Duration::from_secs(seconds))
}

impl Timeouts {
  /// The defaults of a client. It gives an idle connection up before a server would, so that it
  /// seldom sends a request into one that is just being closed.
  pub const fn client() -> Self {
    Self::defaults(30)
  }

  /// The defaults of a server.
  pub const fn server() -> Self {
    Self::defaults(75)
  }

  const fn defaults(idle: u64) -> Self {
    Self {
      resolve: seconds(5),
      connect: seconds(10),
      proxy: seconds(10),
      tls: seconds(10),
      pool_wait: seconds(30),
      request_head: seconds(30),
      continue_wait: seconds(1),
      response_head: seconds(60),
      body: seconds(30),
      write: seconds(30),
      idle: seconds(idle),
      linger: seconds(5),
      drain: seconds(30),
      total: None,
    }
  }

  settings! {
    /// From the lookup of a host to its addresses: 5 s.
    resolve, with_resolve: Option<Duration>;

    /// From the first attempt to a connection: 10 s.
    connect, with_connect: Option<Duration>;

    /// From a CONNECT to the proxy's answer: 10 s.
    proxy, with_proxy: Option<Duration>;

    /// From a connection to the end of the TLS handshake, on either side: 10 s.
    tls, with_tls: Option<Duration>;

    /// While a request waits for a connection: 30 s. On an HTTP/2 connection whose open streams
    /// live long (such as tunnels or long-lived streams), a request retrying after a refusal waits
    /// for an open stream to finish and may reach this limit even while the peer has capacity.
    pool_wait, with_pool_wait: Option<Duration>;

    /// From the first byte of a head, or from the beginning of a connection, to the head's end:
    /// 30 s. A server answers 408 then.
    request_head, with_request_head: Option<Duration>;

    /// While a client that asked for a 100 holds the body back: 1 s. Then it sends the body, which
    /// RFC 9110 §10.1.1 allows.
    continue_wait, with_continue_wait: Option<Duration>;

    /// From the end of the request to the final head of the answer: 60 s. A client whose server
    /// takes longer on purpose changes this one.
    response_head, with_response_head: Option<Duration>;

    /// While somebody waits for the next bytes of a body: 30 s.
    body, with_body: Option<Duration>;

    /// While the peer takes nothing of what is to be sent: 30 s.
    write, with_write: Option<Duration>;

    /// Between two exchanges on a connection: 30 s on a client, 75 s on a server. The connection
    /// closes then, and that is no error.
    idle, with_idle: Option<Duration>;

    /// While a server or client that has closed its side waits for the peer to do the same: 5 s.
    /// The connection closes then, and that is no error. Setting this to `None` waits without a
    /// time limit by the caller's own choice.
    linger, with_linger: Option<Duration>;

    /// From the beginning of a shutdown to the end of the last exchange: 30 s. What is left is cut
    /// off then.
    drain, with_drain: Option<Duration>;

    /// The whole exchange, from the call to the end of the answer's body. It is off by default,
    /// because a long download is no failure.
    total, with_total: Option<Duration>;
  }
}

#[cfg(test)]
mod tests;
