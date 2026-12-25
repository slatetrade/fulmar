//! The status code.

use http_semantics::status::reason_phrase;
use std::fmt;

/// The status code of an answer, 100 to 999.
///
/// A code without a constant is as good as any other: its first digit says what kind of answer it
/// is (RFC 9110 §15).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode(u16);

impl StatusCode {
  /// The status with this code. `None` below 100 and above 999.
  pub const fn new(code: u16) -> Option<Self> {
    match code {
      100..=999 => Some(Self(code)),
      _ => None,
    }
  }

  /// The code as a number.
  pub const fn code(self) -> u16 {
    self.0
  }

  /// The reason phrase that goes with the code, or `""` if it has none.
  pub const fn reason(self) -> &'static str {
    reason_phrase(self.0)
  }

  /// 1xx: the final answer is still to come.
  pub const fn is_informational(self) -> bool {
    matches!(self.0, 100..=199)
  }

  /// 2xx.
  pub const fn is_success(self) -> bool {
    matches!(self.0, 200..=299)
  }

  /// 3xx.
  pub const fn is_redirection(self) -> bool {
    matches!(self.0, 300..=399)
  }

  /// 4xx.
  pub const fn is_client_error(self) -> bool {
    matches!(self.0, 400..=499)
  }

  /// 5xx.
  pub const fn is_server_error(self) -> bool {
    matches!(self.0, 500..=599)
  }
}

/// A constant for each code that has a phrase, and a list of them for the tests.
macro_rules! codes {
  ($($name:ident = $code:literal $phrase:literal,)+) => {
    impl StatusCode {
      $(
        #[doc = concat!($code, " ", $phrase, ".")]
        pub const $name: Self = Self($code);
      )+
    }

    #[cfg(test)]
    const CODES: &[(StatusCode, u16, &str)] = &[$((StatusCode::$name, $code, $phrase),)+];
  };
}

codes! {
  CONTINUE = 100 "Continue",
  SWITCHING_PROTOCOLS = 101 "Switching Protocols",
  EARLY_HINTS = 103 "Early Hints",
  OK = 200 "OK",
  CREATED = 201 "Created",
  ACCEPTED = 202 "Accepted",
  NON_AUTHORITATIVE_INFORMATION = 203 "Non-Authoritative Information",
  NO_CONTENT = 204 "No Content",
  RESET_CONTENT = 205 "Reset Content",
  PARTIAL_CONTENT = 206 "Partial Content",
  MULTIPLE_CHOICES = 300 "Multiple Choices",
  MOVED_PERMANENTLY = 301 "Moved Permanently",
  FOUND = 302 "Found",
  SEE_OTHER = 303 "See Other",
  NOT_MODIFIED = 304 "Not Modified",
  USE_PROXY = 305 "Use Proxy",
  TEMPORARY_REDIRECT = 307 "Temporary Redirect",
  PERMANENT_REDIRECT = 308 "Permanent Redirect",
  BAD_REQUEST = 400 "Bad Request",
  UNAUTHORIZED = 401 "Unauthorized",
  PAYMENT_REQUIRED = 402 "Payment Required",
  FORBIDDEN = 403 "Forbidden",
  NOT_FOUND = 404 "Not Found",
  METHOD_NOT_ALLOWED = 405 "Method Not Allowed",
  NOT_ACCEPTABLE = 406 "Not Acceptable",
  PROXY_AUTHENTICATION_REQUIRED = 407 "Proxy Authentication Required",
  REQUEST_TIMEOUT = 408 "Request Timeout",
  CONFLICT = 409 "Conflict",
  GONE = 410 "Gone",
  LENGTH_REQUIRED = 411 "Length Required",
  PRECONDITION_FAILED = 412 "Precondition Failed",
  CONTENT_TOO_LARGE = 413 "Content Too Large",
  URI_TOO_LONG = 414 "URI Too Long",
  UNSUPPORTED_MEDIA_TYPE = 415 "Unsupported Media Type",
  RANGE_NOT_SATISFIABLE = 416 "Range Not Satisfiable",
  EXPECTATION_FAILED = 417 "Expectation Failed",
  MISDIRECTED_REQUEST = 421 "Misdirected Request",
  UNPROCESSABLE_CONTENT = 422 "Unprocessable Content",
  TOO_EARLY = 425 "Too Early",
  UPGRADE_REQUIRED = 426 "Upgrade Required",
  PRECONDITION_REQUIRED = 428 "Precondition Required",
  TOO_MANY_REQUESTS = 429 "Too Many Requests",
  REQUEST_HEADER_FIELDS_TOO_LARGE = 431 "Request Header Fields Too Large",
  INTERNAL_SERVER_ERROR = 500 "Internal Server Error",
  NOT_IMPLEMENTED = 501 "Not Implemented",
  BAD_GATEWAY = 502 "Bad Gateway",
  SERVICE_UNAVAILABLE = 503 "Service Unavailable",
  GATEWAY_TIMEOUT = 504 "Gateway Timeout",
  HTTP_VERSION_NOT_SUPPORTED = 505 "HTTP Version Not Supported",
  NETWORK_AUTHENTICATION_REQUIRED = 511 "Network Authentication Required",
}

impl fmt::Display for StatusCode {
  /// The code, and behind it the phrase if there is one: `404 Not Found`, `299`.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self.reason() {
      "" => write!(f, "{}", self.0),
      reason => write!(f, "{} {reason}", self.0),
    }
  }
}

impl fmt::Debug for StatusCode {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("StatusCode").field(&self.0).finish()
  }
}

#[cfg(test)]
mod tests;
