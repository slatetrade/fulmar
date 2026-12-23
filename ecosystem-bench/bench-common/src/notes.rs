//! What each parser checks and what it leaves out, as the report's Notes column prints it.

pub const FULMAR_REQUEST: &str = "checks grammar, target form, framing and one valid Host";
pub const FULMAR_RESPONSE: &str = "checks grammar and framing";
pub const FULMAR_CONNECTION_REQUEST: &str =
  "a new connection for each head; checks grammar, target form, framing and one valid Host";
pub const FULMAR_CONNECTION_RESPONSE: &str =
  "a new client that writes `GET /` first; checks grammar and framing";

pub const VERILITH_REQUEST: &str = "checks grammar, framing and that there is one Host";
pub const VERILITH_RESPONSE: &str = "checks grammar and framing";
pub const THHP: &str = "checks byte classes; takes a bare LF; no framing or Host rule";
pub const HTTPARSE: &str =
  "checks byte classes; takes a bare LF; no target grammar, framing or Host rule";
pub const SIMOOM_REQUEST: &str = "strict RFC 9112: grammar, target form, framing and Host";
pub const SIMOOM_RESPONSE: &str = "strict RFC 9112: grammar and framing";
pub const PICO: &str = "C, SSE4.2 on x86-64; takes a bare LF and obs-fold; no framing or Host rule";
pub const HTTPCODEC: &str = "no framing or Host rule; copies the head into owned storage";
pub const TRILLIUM: &str = "async transport, connection set-up and a header map";
