//! The General-mode send side: the calls a driver writes a message with, and
//! the half of the keep-alive gate they discharge.
//!
//! Encode into the CALLER's slice. Every call here takes an `out` and returns
//! how many of its bytes it wrote, so a message is framed without this core
//! owning a buffer to frame it in — the same no-alloc contract the receive side
//! keeps by lending the driver's own bytes back as items. The one exception is
//! [`send_body_framing`](Connection::send_body_framing), for a body the caller
//! sends itself: it writes the framing prefix alone, so what it returns is a
//! [`PayloadFraming`] that gives the prefix's length and the suffix, and the
//! payload never passes through `out`. What a heap tier would add is a queue in
//! front of these calls, not a different encoding path; see the "Sending"
//! section of the module doc in `crate::connection` for why PR1 ships the slice
//! path on every tier.
//!
//! NOTHING MOVES UNTIL THE BYTES ARE WRITTEN. Each call validates the state, then
//! the arguments, then encodes — and only an encode that succeeded advances the
//! exchange. A short buffer or a refused element therefore leaves the connection
//! exactly where it was, and the caller retries with a bigger slice or a
//! corrected message; there is no half-sent head to unsend (RFC 9112 §2.1 makes
//! a message one thing, and §11.1 is what a partial one becomes). The exception
//! is again `send_body_framing`: it counts the payload octets as sent when it
//! returns, before the caller has put them on the wire, because this core never
//! sees them. A call that fails still leaves the connection where it was; what a
//! successful one cannot know is whether the caller then sent all `n`, which is
//! why the caller that cannot must close the transport and not call
//! `finish_body`.
//!
//! THE HEAD AND THE BODY MUST STATE THE SAME MESSAGE. A `BodyPlan` says what
//! this core is about to write; the framing fields in the caller's head are what
//! the peer will read. When those disagree the peer delimits the message
//! somewhere the sender did not — which is RFC 9112 §11.1 response splitting and
//! §11.2 request smuggling, self-inflicted rather than attacker-supplied — so
//! the combination is refused before a byte is encoded (`check_framing`). The
//! one place the two are allowed to differ is where §6.3 items 1-2 say the
//! recipient IGNORES the fields: a response to HEAD, a 304, a 2xx to CONNECT.
//!
//! WHAT THIS CORE READS, THIS CORE WRITES. A request that `validate_request`
//! would refuse is one this end has no business putting on a connection: the
//! peer's recipient — or an intermediary behind it — applies those same rules,
//! and a message refused there after being written here is at best a wasted
//! round trip and at worst two recipients disagreeing about what was asked
//! (§11.2). So the message-level request rules are enforced on the way out, out
//! of `crate::validate`'s own predicates rather than a second copy of them.
//!
//! Every rule `validate_request` applies, and where it lands on the send side:
//!
//! | RFC 9112 rule | Outbound |
//! |---|---|
//! | §3.2.3/§3.2.4 target-method pairing | ENFORCED — `validate::target_method_fault`, the receive side's own predicate, over `open_request`'s method and target arguments. Tunnel's `open_upgrade` enforces a STRICTER form rule (`SWITCH_TARGET_FORM`) and `open_connect` writes the pair by construction |
//! | §3.2 `Host` present on 1.1 | ENFORCED — [`requires_host`] over the `declared` walk, on all three request paths |
//! | §3.2 exactly one `Host` LINE | ENFORCED — same walk counts the lines |
//! | §3.2 `Host` value valid or empty | ENFORCED — same walk, through `validate::host_value_is_valid` over the OWS-trimmed value, which is what the recipient reads |
//! | §6.1 `Transfer-Encoding` on an HTTP/1.0 request | STRUCTURALLY IMPOSSIBLE — `head::encode` writes `HTTP/1.1` on every request this core sends (RFC 9112 §2.3 makes the version a sender's own) |
//! | §6.3 item 3 both framing fields | STRUCTURALLY IMPOSSIBLE — every [`BodyPlan`] arm of `check_framing` refuses the pair, under three different constants; there is no plan that admits both |
//! | §6.3 item 4 a `chunked` that frames nothing | ENFORCED, and more strictly than the receive side: only `Codings::Chunked` describes what this core writes, so `gzip, chunked` — which a recipient tolerates — is refused here |
//! | §6.1 a coding this core cannot decode | ENFORCED by the same check: a sender knows what it applied, and this core applies one coding |
//! | §6.3 items 5-6 `Content-Length` readable and agreed | ENFORCED, and by the SENDER rule: RFC 9110 §8.6 admits one field line with one `1*DIGIT` value, so item 5's identical-list exception — a recipient's excuse — is not reused here ([`LENGTH_IS_ONE_VALUE`]) |
//! | §6.3 item 7 no framing field means no body | ENFORCED — `BodyPlan::None` is what such a head means, and `CloseDelimited` is refused on a request |
//! | RFC 9110 §7.8/§10.1.1 HTTP/1.0 MUST-ignores | NOT APPLICABLE — receive-side readings of a peer's 1.0 message, and this core writes none |
//! | `head::scan`'s `MAX_HEAD_BYTES` / `MAX_HEADERS` | DELIBERATELY DELEGATED — those bound work a PEER can ask of us; an outbound head is bounded by the caller's own buffer, and refusing to write one a peer would accept would be a rule no RFC has (`head::encode`'s "NO SIZE CAP") |
//! | Which authority the `Host` names | DELIBERATELY DELEGATED — only the caller holds the target URI ([`REQUEST_NEEDS_HOST`]) |
//! | RFC 9110 §7.8 "A sender of Upgrade MUST also send an `Upgrade` connection option in the Connection header field" | SPLIT, and stated as a RULE rather than as a list, so a path added later is classified by construction instead of by someone remembering this row. **ENFORCED** where writing the field ARMS a switch on this connection; **REFUSED** where a switch could not be answered at all; **DELIBERATELY DELEGATED** at EVERY OTHER head-encoding send path, where the field arms nothing — no 101 arrives because of it and no state machine here moves — and where §7.8 gives a server its own reasons to state it (a 426 "MUST send an Upgrade header field to indicate the acceptable protocols"; any other response "MAY send an Upgrade header field … to advertise" support). Membership today: ARMING is `open_request`'s offer branch ([`OFFER_NEEDS_BOTH_HALVES`]), Tunnel's `open_upgrade`, and Tunnel's `accept` on its 101 branch; REFUSING is `open_connect` (`tunnel::CONNECT_INDICATES_NO_PROTOCOL`); DELEGATED is the remaining six — General's `send_interim`, `send_response` and `send_error_response`, and Tunnel's own `send_interim`, `accept` on its CONNECT-2xx branch, and `reject`. Tunnel has its OWN `send_interim`, distinct from General's same-named one, so counting these paths by name alone undercounts them |
//! | RFC 9112 §7.4 and RFC 9110 §10.1.4 — a `TE` names no `chunked`, and travels with the `TE` connection option | ENFORCED on all three request paths — `open_request`, and Tunnel's `open_upgrade` and `open_connect` — by the one routine [`te_sender_rules`], over the `declared` walk, by name ([`TE_FIELD_NAMES_NO_CHUNKED`], [`TE_FIELD_NEEDS_TE_OPTION`]), in that order, and ahead of the `Host` and `Expect` rules on each path: §7.4 states the first rule over a client and §10.1.4 the second over a sender of the field, so neither exempts a handshake. The value itself is read as RFC 9110 lets a SENDER write it ([`SenderTe`]) and refused on every path, as every field that walk reads is held to its own grammar: §5.6.1.1's empty elements, a value that is no `#t-codings`, and by name the four rules a sender owes beyond that production — `trailers` bare ([`TE_TRAILERS_STANDS_ALONE`]), no `BWS` around a parameter's `=` ([`TE_PARAMETER_HAS_NO_BWS`]), and a weight that is a `qvalue` ([`TE_WEIGHT_IS_A_QVALUE`]) behind every parameter of its coding ([`TE_WEIGHT_COMES_LAST`]). A trailer section states no `TE` at all, which `body::encode`'s forbidden set refuses |
//!
//! What is left after that table is which fields a message ought to carry, and
//! that is not this module's: `crate::head::encode` checks the grammar of each
//! element, and on the way out a caller's head is its own — apart from the
//! framing agreement above, the request rules in the table, and the single
//! `Connection: close` that `send_error_response` is required to state.

use crate::{
  body::encode::{CHUNK_TERMINATOR, encode_chunk_header, encode_last_chunk_and_trailers},
  connection::{
    CONNECT, Client, Connection, Exchange, FAILED, General, Lifecycle, RecvState, Role,
    SWITCHING_PROTOCOLS, SendBody, SendState, Server, body_refused, discharge_expect,
    discharge_other_expect, mint, signal_close,
    tunnel::{CONTINUE, OFFER_NEEDS_BOTH_HALVES, TAKEOVER_STATES_NO_CLOSE},
    writable,
  },
  error::Error,
  grammar::{
    Expectations, ListShape, eq_ignore_ascii, is_protocol_list, is_token, sender_list_shape,
    trim_ows,
  },
  head::{
    Headers, Target, Version,
    encode::{
      FieldDigest, HeaderSlice, PreparedSlice, encode_request_head, encode_request_head_slice,
      encode_status_head, encode_status_head_slice, validate_outbound_field_scan,
    },
  },
  validate::{CodingList, Codings, host_value_is_valid, parse_content_length, target_method_fault},
};
use http_semantics::te::{SenderTe, TeError};

/// What the caller intends to send for a message body.
///
/// The framing decision (RFC 9112 §6.3) stated by the sender rather than read
/// off a head: it is what this core counts a counted body down against, and what
/// makes each [`send_body`](Connection::send_body) a chunk. The head must
/// ANNOUNCE the same thing — see the module doc — and a plan that its head
/// contradicts is refused.
///
/// Three of the four plans are self-delimiting: the peer frames the message
/// without the connection ending, so another exchange may follow it. The fourth,
/// [`CloseDelimited`](Self::CloseDelimited), is item 8's — it is framed BY the
/// close, so choosing it is also a statement about the connection's life, and
/// this core takes that statement rather than leaving it to the caller.
///
/// Deliberately NOT `#[non_exhaustive]`, unlike [`Item`](crate::Item) and the
/// tunnel outcomes: §6.3's decision list closes the ways an HTTP/1.1 message can
/// be delimited, and these four are all of them a SENDER can choose between. A
/// fifth would be a change to HTTP/1.1 rather than to this crate, so a consumer
/// may match them exhaustively.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum BodyPlan {
  /// No body at all: the message ends at the empty line that closed its head
  /// (§6.3 item 7 for a request, item 1 for a bodiless status or a response to
  /// HEAD, and a `Content-Length: 0` response otherwise).
  None,
  /// Exactly this many octets follow the head (§6.3 item 6). The head must
  /// announce the same number, and [`send_body`](Connection::send_body) counts
  /// them down.
  ContentLength(u64),
  /// The chunked transfer coding delimits the body (§6.3 item 4, §7.1): each
  /// [`send_body`](Connection::send_body) is one chunk, and
  /// [`finish_body`](Connection::finish_body) writes the last chunk and the
  /// §7.1.2 trailer section.
  Chunked,
  /// The body ends when the CONNECTION does (§6.3 item 8): the head declares
  /// NEITHER framing field, [`send_body`](Connection::send_body) writes the
  /// octets raw, and the connection closes behind the message.
  ///
  /// RESPONSES ONLY. §6.3's note is explicit: "Request messages are never
  /// close-delimited … with the absence of both implying the request ends
  /// immediately after the header section", so
  /// [`open_request`](Connection::open_request) refuses this plan — a client
  /// that wants no body is asking for [`None`](Self::None).
  ///
  /// It FORCES the close, which is why it is not merely a fourth framing. §9.3:
  /// "In order to remain persistent, all messages on a connection need to have a
  /// self-defined message length (i.e., one not defined by closure of the
  /// connection)" — so a connection that re-armed behind such a message would
  /// leave the peer with no way to tell where it ended. The close is signalled
  /// when the head goes out, so a driver knows before it writes an octet, and
  /// taken when [`finish_body`](Connection::finish_body) ends the message.
  ///
  /// A last resort rather than a default: §6.3 warns that "there is no way to
  /// distinguish a successfully completed, close-delimited response message from
  /// a partially received message interrupted by network failure", so a sender
  /// "SHOULD generate encoding or length-delimited messages whenever possible".
  /// What it is FOR is stated outright: "The close-delimiting feature exists
  /// primarily for backwards compatibility with HTTP/1.0", which is exactly the
  /// peer §6.1 forbids sending a `Transfer-Encoding` to.
  CloseDelimited,
}

/// The `trailers` argument for a chunked body that ends with no trailer section
/// — RFC 9112 §7.1's ordinary `last-chunk CRLF`.
///
/// [`finish_body`](Connection::finish_body) is generic over the caller's
/// [`Headers`] supplier, so a bare `None` leaves that type for the compiler to
/// guess and it cannot. This names one:
///
/// ```text
/// connection.finish_body(NO_TRAILERS, &mut out)?;
/// ```
pub const NO_TRAILERS: Option<&'static [(&'static str, &'static [u8])]> = None;

/// The empty trailer section a `None` stands for, once
/// [`finish_body`](Connection::finish_body) has decided there is one to write.
const NO_TRAILER_FIELDS: &[(&str, &[u8])] = &[];

/// The framing around `n` payload octets that the caller sends itself, as
/// [`send_body_framing`](Connection::send_body_framing) answers it.
///
/// The caller puts on the wire, in order: `out[..prefix]`, exactly `n` payload
/// octets, then `suffix` — `out` and `n` being what it handed that call.
///
/// Either part can be empty. On a chunked body the prefix is the
/// `chunk-size CRLF` line that opens the chunk and the suffix is the CRLF that
/// closes it (RFC 9112 §7.1). A counted body and a close-delimited one put
/// nothing around their octets, so both parts are empty there — as they are on
/// every plan when `n` is zero.
///
/// Its fields are public and it is deliberately not `#[non_exhaustive]`, like
/// [`BodyPlan`]: a payload's framing is the bytes before it and the bytes after
/// it, so a caller may build one and match it whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadFraming {
  /// How many bytes at the start of `out` the call wrote: the bytes that go on
  /// the wire before the payload.
  pub prefix: usize,
  /// The bytes that go on the wire after the payload.
  pub suffix: &'static [u8],
}

/// The framing of octets that nothing frames: what every plan answers for zero
/// octets, and what a counted or a close-delimited body answers for any.
const UNFRAMED: PayloadFraming = PayloadFraming {
  prefix: 0,
  suffix: &[],
};

/// RFC 9112 §6.3 item 1: the one method whose response is bodiless whatever its
/// head says.
const HEAD: &str = "HEAD";

/// RFC 9110 §7.6.1 `Connection`, and RFC 9112 §9.6's `close` option.
const CONNECTION: &str = "Connection";

/// The `upgrade` connection option, as a token to look for in a caller's
/// `Connection` list.
const UPGRADE_OPTION: &str = "upgrade";

/// The `TE` connection option RFC 9110 §10.1.4 requires beside the field, as a
/// token to look for in a caller's `Connection` list.
const TE_OPTION: &str = "te";

/// The value of the `close` connection option, as this core writes it.
const CLOSE: &[u8] = b"close";

/// The same option as a token to look for in a caller's list (RFC 9112 §9.6).
const CLOSE_OPTION: &str = "close";

/// A client holds ONE exchange of its own in flight (RFC 9112 §9.3.2 — this end
/// does not pipeline its requests), so a second open before the first is
/// answered has no exchange to belong to.
const ONE_REQUEST_AT_A_TIME: &str = "a request is already outstanding";

/// RFC 9112 §9.2: an exchange completed and the offer that completed it has not
/// been read back to its end, so the connection may still be holding bytes that
/// arrived BEFORE this request would be written.
///
/// Opening over them would have them parsed as this request's response, which is
/// exactly what §9.2 forbids: a client that receives data on a connection with no
/// outstanding request "MUST NOT consider that data to be a valid response". The
/// idle path already diagnoses such bytes; the barrier is what keeps them ON that
/// path instead of letting a new exchange adopt them.
///
/// The cure is one more pump pass: offer the rest of the previous read and pull
/// to `Ok(None)`. Only the pump can lift this, because only the pump sees the
/// buffer — the same rule the EOF path is built on.
pub(super) const UNREAD_TAIL: &str = "the previous offer has not been read back";

/// The read side has ended (a reported EOF), so no response to a new request
/// could ever arrive.
///
/// Named apart from [`UNREAD_TAIL`] on purpose: the two ask the driver for
/// completely different things. That one says "finish reading first"; this one
/// says the connection can never answer, and the driver should stop.
pub(super) const READ_SIDE_ENDED: &str = "the connection can no longer receive a response";

/// RFC 9112 §2.2 with §9.2: a lone CR at an idle client's cursor is undecided
/// until its next byte arrives, and it sits in FRONT of whatever the peer sends
/// next. Opening a request over it would put a bare CR at the head of the
/// response parse; the driver resolves it first (`wants_read()` says so).
const UNDECIDED_CR: &str = "an undecided CR is pending at the read cursor";

/// Nothing is owed in this direction: a server with no request parsed, or one
/// whose final response has already gone out.
const NO_RESPONSE_OWED: &str = "no response is owed on this connection";

/// The single error response is owed only by a connection that failed, and only
/// once.
const NO_ERROR_OWED: &str = "no error response is owed on this connection";

/// RFC 9110 §15.2: a 1xx is informational and the exchange goes on, so it is
/// never the response that ends one.
const INTERIM_NOT_FINAL: &str = "a 1xx response is interim, not final";

/// The single owed answer is the answer to a message this connection COULD NOT
/// FRAME, so a phase whose whole meaning is "a rejection is owed" has no success
/// class to state.
///
/// The same rule the Tunnel side applies at [`reject`](Connection::reject)'s
/// `RejectionOwed` arm, and it is stated identically in both places on purpose:
/// one connection cannot both have latched on the wire and be answering 2xx to
/// what it latched on. A 3xx stays legal — a redirect IS a rejection of the
/// request as put — and so does any other non-1xx, non-2xx status, since RFC
/// 9112 §4 makes the code a bare three-digit and this core does not police
/// semantics it was not given.
///
/// `pub(super)` so the sibling test module can pin WHICH refusal a code earns
/// rather than merely that one happened.
pub(super) const NO_SUCCESS_TO_STATE: &str = "an error response states no 2xx";

/// RFC 9110 §15.2.2: a 101 ends HTTP framing on the connection, and a General
/// SERVER has nothing to replace it with — its route into the next protocol is
/// the `into_tunnel` edge, taken before the answer is written rather than by
/// writing one.
///
/// SCOPED TO THE SENDER, and the scope is what makes the claim true. A General
/// CLIENT does now carry exactly this switch, as
/// [`Item::Switched`](crate::Item::Switched), when its operator permitted the
/// §7.8 offer that invited it — so "General mode cannot switch" is not what this
/// states. What it states is that the two calls it guards, `send_interim` and
/// `send_response`, may not WRITE one; both exist only on
/// `Connection<Server, General>`, so those are its only reachable sites.
const SWITCHING_NEEDS_TUNNEL: &str = "101 requires a Tunnel-mode connection";

/// RFC 9110 §9.3.6: the same, for the request that would provoke one.
/// Caller-side here, unlike the wire-side refusal the inbound path makes of a
/// CONNECT it RECEIVES.
const CONNECT_NEEDS_TUNNEL: &str = "CONNECT requires a Tunnel-mode connection";

/// RFC 9110 §7.8's other takeover, refused for exactly the reason CONNECT is —
/// unless the operator has permitted this connection to make the offer.
///
/// A request carrying an `Upgrade` field invites the `101` that RFC 9110
/// §15.2.2 makes the end of HTTP framing on the connection — and General mode's
/// own receive path condemns a 101 that answers no offer this connection made,
/// because §7.8 makes switching to a protocol "not indicated by the client" a
/// server MUST NOT and an unpermitted connection indicates none. So an
/// unpermitted General connection that sent such a field would have opened an
/// exchange its own continuation forbids: the best case is a server that
/// declines and answers ordinarily, the worst is one that accepts and a
/// connection this end then fails on the answer it asked for.
///
/// THE FIELD, not both of §7.8's halves. What a server may act on is the
/// indication §7.8 defines — "the corresponding request's Upgrade header field"
/// — so gating this permission on the `upgrade` connection option beside it
/// would let a request that omitted the option carry the invitation past the
/// operator's ceiling. The option is required too, by
/// [`OFFER_NEEDS_BOTH_HALVES`], and required is a different thing from asked.
///
/// Refused before encoding, like CONNECT, whenever the permission is absent —
/// and it is the PERMISSION that lifts the refusal, not the mode. A permitted
/// offer opens an exchange whose 101 the receive path accepts, as
/// [`Item::Switched`](crate::Item::Switched). `Connection<_, Tunnel>` is still
/// where a handshake is BUILT from scratch, which is a different thing from
/// carrying one that arrived on an ordinary exchange.
pub(super) const UPGRADE_NEEDS_TUNNEL: &str = "an upgrade offer requires a Tunnel-mode connection";

/// A DEVIATION this core chooses, and it is recorded as one because RFC 9110
/// §7.8 permits the message it refuses.
///
/// §7.8 contemplates a 101 arriving while the request body is still going out,
/// and says what a client does about it: "A client cannot begin using an
/// upgraded protocol on the connection until it has completely sent the request
/// message (i.e., the client can't change the protocol it is sending in the
/// middle of a message)." The body is finished in the OLD protocol and the new
/// one begins after it — and the answer is still owed, since "the server still
/// has an outstanding request to satisfy after the protocol has been changed".
/// A bodied offering request is conforming, and this crate will not write one.
///
/// WHY IT WILL NOT is architectural rather than normative. This core parks at
/// the 101 and hands the transport to the caller — [`Item::Switched`] is the
/// last thing the connection produces and every send call refuses after it — so
/// there is no send side left to finish a body through once the switch has been
/// yielded, and no way to pump the rest of the request across it. Refusing at
/// `open_request` is the one place that can decline the shape before a byte of
/// it is on the wire; nothing in the response path could repair it later,
/// because by then the bytes belong to whichever protocol answered.
///
/// §7.8 obliges a client to nothing here, so declining is conforming — it is a
/// restriction this end places on its OWN sends, refused caller-side, and the
/// same restriction the crate already keeps on both ends of Tunnel's handshake:
/// `open_upgrade` requires a bodiless request and the server's `classify`
/// requires a bodiless one to recognize a handshake at all. A design that ever
/// keeps writing across the switch is the design that may lift this.
///
/// [`Item::Switched`]: crate::Item::Switched
pub(super) const OFFER_HAS_NO_CONTENT: &str = "a request offering an upgrade carries no content";

/// RFC 9112 §3.2: "A client MUST send a Host header field in all HTTP/1.1
/// request messages." Unconditional, and every request this core writes states
/// `HTTP/1.1` — so the rule binds every outbound request path, General and
/// Tunnel (RFC 9110 §9.3.6's CONNECT included; §3.2.3 gives it an
/// authority-form target, not an exemption from §3.2).
///
/// PRESENCE is what THIS constant is about; §3.2's other two `Host` MUSTs are
/// [`ONE_HOST_LINE`] and [`HOST_NOT_AUTHORITY`], and [`requires_host`] applies
/// all three. §3.2 also requires an EMPTY `Host` when the target authority is
/// undefined, so an empty value satisfies presence and is not treated as
/// absence.
///
/// Which authority the value NAMES stays the caller's — only it holds the target
/// URI.
pub(super) const REQUEST_NEEDS_HOST: &str = "an HTTP/1.1 request states its Host";

/// RFC 9112 §3.2's second `Host` MUST, which is scoped to "any request message"
/// rather than to an HTTP/1.1 one: a server responds 400 to a request "that
/// contains more than one Host header field line".
///
/// Enforced on the way out for the reason the module doc gives: a second line is
/// a second authority the recipient may route on, and the two need not agree —
/// which is §11.2's primitive with the sender on this side of it.
pub(super) const ONE_HOST_LINE: &str = "a request states exactly one Host field line";

// gate-exempt: validate::host_value_is_valid — names the RECEIVE-side
// predicate this constant's message is the SEND-side counterpart of; the
// constant is a string, and does not call the predicate itself.
/// RFC 9112 §3.2's third: a `Host` "with an invalid field value" is the same
/// 400, and the same unqualified scope.
///
/// Checked against the value the RECIPIENT will read — OWS-trimmed, since
/// RFC 9110 §5.5 makes the whitespace no part of the value — through
/// `validate::host_value_is_valid`, the predicate the receive side applies to a
/// peer's. An EMPTY value passes: §3.2 requires exactly that when the target
/// URI's authority is undefined.
pub(super) const HOST_NOT_AUTHORITY: &str = "the Host field value is not an authority";

/// RFC 9112 §6.3 item 1: a response to HEAD, a 1xx, a 204, a 304, and a 2xx to
/// CONNECT are "always terminated by the first empty line after the header
/// fields" — so there is no body to plan.
const BODILESS_TAKES_NO_BODY: &str = "this status can carry no body";

/// RFC 9112 §6.1 and RFC 9110 §8.6 both spell this MUST NOT for a 1xx and a 204:
/// neither framing field belongs in a message that cannot be framed.
pub(super) const BODILESS_STATUS_FRAMING: &str = "a 1xx or 204 carries no framing field";

/// RFC 9112 §6.2 states it as an unconditional sender rule: "A sender MUST NOT
/// send a Content-Length header field in any message that contains a
/// Transfer-Encoding header field". §6.3 item 3 is what a recipient of one
/// does: a message carrying both fields is the smuggling primitive itself
/// (§11.2), and this core will not write one at ANY status, item 1's
/// recipient-ignores rule included.
///
/// `pub(super)` so the sibling test module can pin WHICH refusal a head earns
/// rather than merely that one happened.
pub(super) const BOTH_FRAMINGS: &str = "Content-Length and Transfer-Encoding disagree";

/// A `Transfer-Encoding` tells the peer to read the body as a transfer coding
/// this core is not about to write (RFC 9112 §6.3 item 4): the framing bytes it
/// would look for are payload, and the message never ends where it says.
pub(super) const TE_WITHOUT_CHUNKED: &str =
  "Transfer-Encoding announces a body the plan does not send";

/// The head announces a length this core is not about to write.
pub(super) const LENGTH_DISAGREES: &str = "Content-Length disagrees with the body plan";

/// RFC 9110 §5.6.1.1: "In any production that uses the list construct, a sender
/// MUST NOT generate empty list elements."
///
/// The sender-versus-recipient asymmetry, generalised to every list field this
/// reduction reads. A recipient MUST ignore empty elements (§5.6.1.2) and
/// this core does; that tolerance is about what it ACCEPTS and says nothing
/// about what it may emit. `Connection: ,close` and `Transfer-Encoding: ,chunked`
/// are lists this core reads and will not write.
pub(super) const SENDER_LIST_EMPTY_ELEMENT: &str = "a list field states no empty element";
/// Every field this core interprets is written in its own grammar — see
/// [`declared`].
pub(super) const FIELD_STATES_ITS_GRAMMAR: &str = "an interpreted field states its own grammar";
/// RFC 9110 §10.1.1: a `100-continue` expectation goes on a request that HAS
/// content.
pub(super) const CONTINUE_NEEDS_CONTENT: &str = "100-continue states a request with content";

/// RFC 9112 §7.4: "A client MUST NOT send the chunked transfer coding name in
/// TE; chunked is always acceptable for HTTP/1.1 recipients."
///
/// A coding NAME: the token a member of the list opens with, compared without
/// regard to case like every coding name RFC 9112 §7 defines. A `chunked`
/// standing inside a parameter value is no member's name, and `gzip;p=chunked`
/// names `gzip` alone. The members are found by [`SenderTe`], the send side's
/// reading of the field, so a comma inside a quoted parameter value cannot open
/// one, and RFC 9110 §5.2's join cannot cut one in two.
///
/// `pub(super)` so the sibling test module can pin WHICH refusal a request earns
/// rather than merely that one happened.
pub(super) const TE_FIELD_NAMES_NO_CHUNKED: &str =
  "a TE field does not name the chunked transfer coding";

/// RFC 9110 §10.1.4: "A sender of TE MUST also send a `TE` connection option
/// within the Connection header field (Section 7.6.1) to inform intermediaries
/// not to forward this field."
///
/// RFC 9112 §7.4 states the same MUST, and its reason: "Since the TE header
/// field only applies to the immediate connection". It binds every `TE`, the
/// EMPTY one included — §7.4 prints `TE:` among its examples of TE use, and
/// gives that value a meaning of its own: "If the TE field value is empty or if
/// no TE field is present, the only acceptable transfer coding is chunked."
/// Which send paths apply it is the module doc's table's to say.
///
/// `pub(super)` for the same reason.
pub(super) const TE_FIELD_NEEDS_TE_OPTION: &str = "a TE field is sent with Connection: TE";

/// RFC 9110 §10.1.4: "The TE field value is a list of members, with each member
/// (aside from `trailers`) consisting of a transfer coding name token with an
/// optional weight indicating the client's relative preference for that
/// transfer coding (Section 12.4.2) and optional parameters for that transfer
/// coding."
///
/// So `trailers` is the one member that is no transfer coding, and it takes
/// neither a weight nor a parameter: `trailers;q=0.5` and `trailers;level=1` are
/// refused. Spelled out because the production alone would derive `trailers`
/// as a `transfer-coding` like any other token. Refused on every path, as every
/// rule of a field's own grammar is — see [`te_refusal`].
///
/// `pub(super)` for the same reason.
pub(super) const TE_TRAILERS_STANDS_ALONE: &str =
  "a TE trailers member takes no parameter or weight";

// gate-exempt: mode = fast — a counterexample the TE parameter production does not admit from a sender, not RFC 9110 grammar
/// RFC 9110 §5.6.3: "A sender MUST NOT generate BWS in messages." §10.1.4
/// writes `BWS` on both sides of a `transfer-parameter`'s `=`, so a sender
/// writes whitespace on neither: `mode = fast`, `mode= fast` and `mode =fast`
/// are refused, though a recipient takes each of them for `mode=fast`.
///
/// `pub(super)` for the same reason.
pub(super) const TE_PARAMETER_HAS_NO_BWS: &str = "a TE parameter has no whitespace around its =";

/// RFC 9110 §12.4.2: "A sender of qvalue MUST NOT generate more than three
/// digits after the decimal point." The weight's own production is the rest of
/// the rule: a `q` — §12.4.2 names it without regard to case, so `Q=` is the
/// same weight — whose value is a `qvalue` from 0 through 1 and never a
/// quoted-string. So `q=0.1234`, `q=1.5` and `q="0.5"` are refused, and
/// `Q=0.5` is written.
///
/// `pub(super)` for the same reason.
pub(super) const TE_WEIGHT_IS_A_QVALUE: &str = "a TE weight is a qvalue of at most three decimals";

/// RFC 9110 §10.1.4 writes the member as `transfer-coding [ weight ]`, so the
/// weight follows every parameter of its coding: `deflate;level=1;q=0.5` is
/// written, and `deflate;q=0.5;level=1` is refused. In the second, one
/// recipient takes the `q` for the weight and another, holding to the
/// production, for an ordinary `transfer-parameter`.
///
/// `pub(super)` for the same reason.
pub(super) const TE_WEIGHT_COMES_LAST: &str = "a TE weight follows every parameter of its coding";

/// RFC 9110 §8.6: `Content-Length = 1*DIGIT`. One field line, one decimal value,
/// and nothing else.
///
/// RFC 9112 §6.3 item 5's identical-list exception is a RECIPIENT rule — it
/// exists so a recipient handed `42, 42` by a broken intermediary can still frame
/// the message. A sender has no such excuse: §8.6's production admits exactly one
/// value, so this core writes one field line carrying one number and refuses
/// every other spelling, repeated lines included.
pub(super) const LENGTH_IS_ONE_VALUE: &str = "Content-Length is one line with one 1*DIGIT value";

/// A chunked body whose head does not say so is one the peer frames by RFC 9112
/// §6.3 item 8 instead — it would read the chunk framing as payload and never
/// find the message's end.
pub(super) const CHUNKED_UNANNOUNCED: &str = "a chunked body needs a Transfer-Encoding field";

/// The `Transfer-Encoding` is there but names something other than the one coding
/// this core applies (RFC 9112 §7.1 `chunked`, alone, final, and unparameterized)
/// — so the octets it announces are not the octets that will follow.
///
/// `pub(super)` so the sibling test module can pin WHICH refusal a list earns
/// rather than merely that one happened.
pub(super) const CHUNKED_DECLARATION: &str =
  "Transfer-Encoding does not declare a lone chunked coding";

/// RFC 9112 §6.3 item 8: a response with no framing field at all ends when the
/// connection does, which is not a message a connection that stays open can
/// send — [`BodyPlan::CloseDelimited`] is how one says that deliberately.
pub(super) const UNFRAMED_RESPONSE: &str = "a response with a body plan needs a framing field";

/// RFC 9112 §6.3 item 8 is the list's "otherwise": the ABSENCE of both framing
/// fields is what declares it, so either field beside a close-delimited body
/// would have the peer ending the message where this core is not.
///
/// `pub(super)` so the sibling test module can pin WHICH refusal a head earns
/// rather than merely that one happened.
pub(super) const CLOSE_DELIMITED_IS_UNFRAMED: &str =
  "a close-delimited body carries no framing field";

/// RFC 9112 §6.3's note under item 8: a request is never close-delimited,
/// because with neither framing field it ends at its head (item 7).
///
/// `pub(super)` for the same reason.
pub(super) const REQUEST_IS_NEVER_CLOSE_DELIMITED: &str = "a request is never close-delimited";

/// RFC 9112 §6.1: "A server MUST NOT send a response containing
/// Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or
/// later minor revisions)."
///
/// `pub(super)` for the same reason.
pub(super) const TE_NEEDS_HTTP_11: &str = "Transfer-Encoding requires an HTTP/1.1 request";

/// RFC 9110 §15.2: "Since HTTP/1.0 did not define any 1xx status codes, a server
/// MUST NOT send a 1xx response to an HTTP/1.0 client."
///
/// `pub(super)` for the same reason.
pub(super) const INTERIM_NEEDS_HTTP_11: &str = "a 1xx response requires an HTTP/1.1 request";

/// Nothing to write a body for: the head that would frame it has not gone out,
/// or it framed no body (`BodyPlan::None`).
pub(super) const NO_BODY_IN_FLIGHT: &str = "no message body is in flight";

/// The peer ended the exchange while this end was still writing its request
/// body, so RFC 9112 §9.6 released it from sending the rest ("cease sending")
/// and §9.5 makes the response it already gave the end of the exchange.
///
/// Distinct from [`NO_BODY_IN_FLIGHT`] on purpose: there was a body, and the
/// caller is not confused about its own state. What changed is on the wire, and
/// this says so rather than reporting a silent success or a state the caller
/// would have to guess the cause of.
pub(super) const EXCHANGE_ENDED_BY_PEER: &str =
  "the peer ended the exchange before this body was sent";

/// RFC 9112 §6.3 item 6: the body is exactly as long as the head said, so an
/// octet past the count belongs to the next message (§11.1).
pub(super) const OVER_SEND: &str = "body exceeds the declared Content-Length";

/// The same rule from the other end: a counted body that stops short leaves the
/// peer waiting for octets that never come, and item 6 makes it treat the
/// message as incomplete.
pub(super) const BODY_INCOMPLETE: &str = "body is shorter than the declared Content-Length";

/// RFC 9112 §7.1.2 gives the trailer section to the chunked coding: neither a
/// counted body nor a close-delimited one has a place to put one.
pub(super) const UNCHUNKED_HAS_NO_TRAILERS: &str = "only a chunked body carries trailers";

/// RFC 9110 §5.3: repeated field lines are ONE comma-separated list, so a
/// caller's `Connection` line and the `close` this path must send would be a
/// single field saying two things about the connection.
const CALLER_STATED_CONNECTION: &str = "send_error_response states Connection itself";

/// What [`Connection::send_interim`] tells a caller that asked it for a final
/// status instead.
const NOT_INTERIM: &str = "only a 1xx response is interim";

/// RFC 9112 §9.6 binds the `close` connection option to the response CARRYING
/// it: a sender "MUST initiate closure of the connection … after it sends the
/// response containing the close connection option". A 1xx is a response message
/// (RFC 9110 §15.2), so an interim that states `close` commits this end to
/// closing immediately — before the final response the exchange still owes.
///
/// That is not what this call is. `send_interim` is the informational path:
/// §15.2 makes an interim response one that does NOT end the exchange, and
/// §10.1.1 requires a final status to follow. A caller stating the option here
/// is asking for two contradictory things at once, and this core will not guess
/// which — it refuses before encoding rather than emitting a head and then
/// tearing the connection down under the response still owed.
///
/// A server that means to close says so on the FINAL response (`send_response`,
/// which takes the option and drains behind it) or calls
/// [`close`](Connection::close). Both are unchanged.
///
/// `pub(super)` so the Tunnel side states the identical rule with the identical
/// words — its `send_interim` is the same call for the same reason.
pub(super) const INTERIM_STATES_NO_CLOSE: &str = "an interim response states no Connection: close";

/// RFC 9112 §9.3: "A server MUST read the entire request message body or close
/// the connection after sending its response; otherwise, the remaining data on
/// a persistent connection would be misinterpreted as the next request." The
/// core has taken the close branch on the driver's behalf — that is what a
/// limit MEANS — and RFC 9110 §10.1.1 makes stating it a SHOULD: "A server that
/// responds with a final status code before reading the entire request content
/// SHOULD indicate whether it intends to close the connection … or continue
/// reading the request content." So the response has to say so on the wire, or
/// the peer is told this connection is persistent when it is not.
///
/// Either spelling satisfies it: the `close` connection option, or RFC 9112
/// §6.3 item 8's close-delimited framing, which says the same thing without a
/// field. The implicit form is accepted deliberately, though the explicit one
/// is better — §9.6's "A sender SHOULD send a Connection header field …
/// containing the "close" connection option when it intends to close a
/// connection" — because a mid-send peer learns the implicit form only at EOF.
pub(super) const REFUSED_BODY_NEEDS_CLOSE: &str =
  "a response to a refused body must state the `close` connection option";

/// A refused exchange owes exactly ONE final answer, on a connection that is
/// closing behind it, so there is nothing an interim response can be
/// informational ABOUT.
///
/// Scoped to `100 (Continue)` for the reason it exists: RFC 9110 §10.1.1 makes
/// a 100 an invitation to send content, and this end has already declined to
/// read this message's. That argument does NOT cover `103 (Early Hints)` (RFC
/// 8297), which invites nothing — what refuses a 103 here is the one-answer
/// rule above rather than the invitation.
pub(super) const REFUSED_BODY_TAKES_NO_INTERIM: &str = "no interim response after a refused body";

/// A CLIENT whose inbound response has been refused has nothing left to write,
/// and the request body still going out is the thing to stop.
///
/// RFC 9112 §9.3: "Likewise, a client MUST read the entire response message body
/// if it intends to reuse the same connection for a subsequent request."
/// Reading the whole response is exactly what a refusal declines, so this
/// connection cannot be reused — and §9.5 adds that "A client, server, or proxy
/// MAY close the transport connection at any time". The remaining octets
/// therefore serve no exchange that can complete, and every one of them is work
/// the peer is made to read for an answer this end has already declined.
///
/// NOT §9.5's "If the client sees a response that indicates the server does not
/// wish to receive the message body and is closing the connection, the client
/// SHOULD immediately cease transmitting the body and close its side of the
/// connection" — that sentence governs a client reacting to a SERVER's refusal
/// of the client's request body, and no such response exists here. The
/// behaviour is the same; the authority is not.
///
/// A SERVER is the other way round and is deliberately NOT gated: the body it
/// is sending is the ANSWER — a 413 carrying its explanation — not the message
/// that was refused. See [`body_refused`]'s table.
pub(super) const REFUSED_RESPONSE_ENDS_THE_REQUEST: &str =
  "a refused response leaves this request body no exchange to complete";

/// The send state a head with this plan leaves behind.
///
/// [`BodyPlan::None`] completes the send side at the head — the message IS the
/// head — while a plan with octets in it leaves the body owed until
/// [`finish_body`](Connection::finish_body) closes it. That difference is what
/// RFC 9112 §9.3.2's re-arm gate waits on.
const fn started(plan: BodyPlan) -> SendState {
  match plan {
    BodyPlan::None => SendState::Idle,
    BodyPlan::ContentLength(expected) => SendState::Sending(SendBody::Counted(expected)),
    BodyPlan::Chunked => SendState::Sending(SendBody::Chunked),
    BodyPlan::CloseDelimited => SendState::Sending(SendBody::ToClose),
  }
}

impl Connection<Client, General> {
  /// Encodes a request head into `out` and opens the exchange it belongs to,
  /// returning the bytes written.
  ///
  /// Callable only between exchanges: RFC 9112 §9.3.2 associates a response with
  /// its request BY ORDER, and this end keeps one request of its own outstanding
  /// (a queue of them is a storage decision the task that needs it makes), so a
  /// second open while one is in flight is [`Error::InvalidState`].
  ///
  /// So is one made while the connection may still be holding bytes from an
  /// earlier read. RFC 9112 §9.2 makes data that arrives with no request
  /// outstanding something a client "MUST NOT consider to be a valid response",
  /// and a request opened over such a tail would have exactly that data parsed as
  /// ITS response — bytes that arrived before it was written. Two refusals cover
  /// it, and they ask the driver for different things:
  ///
  /// - `UNREAD_TAIL` — an exchange completed and the offer that completed it
  ///   has not been read back to its end. Offer the rest and pull to `Ok(None)`;
  ///   the pump either reaches the boundary cleanly or diagnoses the tail. Only
  ///   the pump can lift this, because only the pump sees the buffer.
  /// - `UNDECIDED_CR` — the same situation narrowed to one byte: a lone CR
  ///   (§2.2) whose LF has not arrived. [`wants_read`](Connection::wants_read)
  ///   is already asking for the byte that settles it.
  ///
  /// And `READ_SIDE_ENDED` once an EOF has been reported: no response could
  /// ever arrive, so there is nothing to open.
  ///
  /// CONNECT is always REFUSED, because General mode has nothing to become and
  /// its own receive path says so: RFC 9110 §9.3.6 makes everything after the
  /// 2xx opaque octets, which is an exchange this connection's own
  /// continuation forbids.
  ///
  /// A request stating both halves of a §7.8 upgrade offer is refused the same
  /// way (§15.2.2 makes the 101 that answers it the end of HTTP framing, and a
  /// 101 answering an offer this connection never made is one its receive path
  /// condemns) UNLESS the operator has permitted this connection to make the
  /// offer. A permitted offer must still be bodiless: RFC 9110 §7.8 lets a 101
  /// answer only a completely sent request, so `body` must be
  /// [`BodyPlan::None`] wherever `headers` states one — and the 101 that answers
  /// it arrives as [`Item::Switched`](crate::Item::Switched), after which this
  /// connection is spent.
  ///
  /// Takeover-by-construction lives in `Connection<Client, Tunnel>`. Every
  /// refusal here is caller-side ([`Error::InvalidState`]) rather than a
  /// protocol error, because the request is this end's own.
  ///
  /// `body` must agree with the framing fields in `headers` — see the module
  /// doc. A request with neither framing field has NO body (§6.3 item 7 and the
  /// note under item 8: a request is never close-delimited), which is exactly
  /// [`BodyPlan::None`]; [`BodyPlan::CloseDelimited`] is therefore REFUSED here,
  /// since no server would read a request that way.
  ///
  /// `method` and `target` must PAIR, under RFC 9112 §3.2.3 and §3.2.4: the
  /// authority-form belongs to CONNECT (refused above for its own reason) and
  /// the asterisk-form to a server-wide OPTIONS, so `GET *` is
  /// [`Error::InvalidState`] rather than a request this core writes and its own
  /// server half then answers 400.
  ///
  /// `headers` must satisfy all three of §3.2's `Host` MUSTs — exactly one field
  /// line, whose value is a valid authority or EMPTY — or the call is
  /// [`Error::InvalidState`] and writes nothing. An empty value is the field
  /// §3.2 requires when the target authority is undefined, so it passes; the
  /// value is read OWS-trimmed, because that is what the recipient reads. What
  /// stays the caller's is which authority the value NAMES, since only it holds
  /// the target URI.
  ///
  /// Those are the receive side's own rules, asked with the receive side's own
  /// predicates: what this core reads, this core writes, and the module doc
  /// tabulates every `validate_request` rule against where it lands here.
  ///
  /// A `TE` in `headers` is held to rules with no receive-side twin, since the
  /// receive side never reads the field. It must name no `chunked` coding, and
  /// must travel with the `TE` connection option in `Connection` — RFC 9112
  /// §7.4's two sender MUSTs, the second RFC 9110 §10.1.4's as well — or the
  /// call is [`Error::InvalidState`] and writes nothing. An empty `TE` is a `TE`
  /// too, and owes the option. Its value must also be one RFC 9110 lets a
  /// SENDER write: `trailers` with nothing behind it, no whitespace around a
  /// parameter's `=`, and a weight that is a `qvalue` of at most three decimals
  /// behind every parameter of its coding.
  ///
  /// The head is then validated element by element (`crate::head::encode`): the
  /// method as a §9.1 token, the target against its own form's grammar, every
  /// field line against §5. Nothing is escaped or trimmed to fit, and a short
  /// `out` reports the exact size the whole head needs and writes nothing.
  pub fn open_request<H: Headers + ?Sized>(
    &mut self,
    method: &str,
    target: &Target<'_>,
    headers: &H,
    body: BodyPlan,
    out: &mut [u8],
  ) -> Result<usize, Error> {
    // RFC 9110 §7.8's switch, first, so the reason names it. The switch RETAINS
    // the exchange — §7.8 leaves the server with "an outstanding request to
    // satisfy after the protocol has been changed" — so the gate below would
    // otherwise answer `ONE_REQUEST_AT_A_TIME`: true about the exchange, and
    // silent about the only thing the caller can act on, which is that this
    // transport is another protocol's now and no request will ever go out on it.
    self.live_general_phase()?;
    self.sendable()?;
    // Between messages is the whole condition, stated as the three facts that
    // make it: nothing being received, nothing outstanding, nothing owed.
    if !matches!(self.recv, RecvState::Idle)
      || self.exchange.is_some()
      || !matches!(self.send, SendState::Idle)
    {
      return Err(Error::InvalidState(ONE_REQUEST_AT_A_TIME));
    }
    // The read side is gone: nothing this request asked for could come back.
    // Checked ahead of the rest because it is the terminal one — no amount of
    // reading or correcting makes this connection usable again.
    if self.read_closed {
      return Err(Error::InvalidState(READ_SIDE_ENDED));
    }
    if self.pending_cr {
      return Err(Error::InvalidState(UNDECIDED_CR));
    }
    // RFC 9112 §9.2's barrier. `pending_cr` above is the special case of it the
    // connection can name precisely; this is the general one.
    if self.tail_unresolved {
      return Err(Error::InvalidState(UNREAD_TAIL));
    }
    if method == CONNECT {
      return Err(Error::InvalidState(CONNECT_NEEDS_TUNNEL));
    }

    // RFC 9112 §3.2.3/§3.2.4, asked with the receive side's own predicate: a
    // `GET *` or an authority-form target under any other method is a request
    // this core's own server half answers 400, and writing one would spend the
    // round trip to be told so. CONNECT is diagnosed above, so what this catches
    // here is every OTHER method reaching for CONNECT's target form.
    if let Some(what) = target_method_fault(method, target) {
      return Err(Error::InvalidState(what));
    }
    let prepared = prepare(headers)?;
    let declared = &prepared.declared;
    // RFC 9110 §7.8's INDICATION, which is the `Upgrade` field and nothing
    // beside it: "A server MUST NOT switch to a protocol that was not indicated
    // by the client in the corresponding request's Upgrade header field." The
    // `upgrade` connection option is §7.8's separate sender MUST, and asking for
    // it HERE — inside the predicate — would make every rule below skippable by
    // omitting it, while a server acting on the field alone would be acting on a
    // real indication. So the field alone opens the branch, and the option is
    // one of the things the branch then REQUIRES.
    let offering = declared.indicates_a_protocol();
    // An offer this connection cannot see through is an exchange it must not
    // open — General's own receive path condemns the 101 that answers it —
    // unless the operator has said this connection may see one through. Asked
    // FIRST of the three, because it is the most fundamental: a driver that was
    // never permitted to offer learns that, rather than being told how to spell
    // an offer it may not make at all.
    if offering && !self.opportunistic_upgrade {
      return Err(Error::InvalidState(UPGRADE_NEEDS_TUNNEL));
    }
    // §7.8's other half, kept as a REQUIREMENT rather than spent as a branch
    // condition: "A sender of Upgrade MUST also send an `Upgrade` connection
    // option in the Connection header field (Section 7.6.1) to inform
    // intermediaries not to forward this field." An `Upgrade` an intermediary
    // forwards is the hazard the MUST names, and this is the same refusal
    // Tunnel's `open_upgrade` makes of the same omission — one rule, one
    // constant, both of this crate's offering send paths.
    if offering && !declared.connection_upgrade {
      return Err(Error::InvalidState(OFFER_NEEDS_BOTH_HALVES));
    }
    // The one-takeover-no-close invariant, originate corner — see
    // `tunnel::TunnelPhase::Switched`, which states it once for every site.
    // RFC 9112 §9.6 makes this end close after the message carrying the option,
    // so offering a switch beside it asks a server for a 101 this connection's
    // own receive path refuses (`SWITCH_AFTER_CLOSE`). Ahead of the bodiless rule
    // because this one is the RFC's contradiction and that one is this crate's
    // own restriction.
    if offering && declared.close {
      return Err(Error::InvalidState(TAKEOVER_STATES_NO_CLOSE));
    }
    // A DEVIATION this core chooses, not a rule §7.8 states — see
    // [`OFFER_HAS_NO_CONTENT`]. §7.8 contemplates a 101 answering a request
    // whose body is still going out and tells the client to finish it in the old
    // protocol; this core parks at the 101 and hands the transport over, so it
    // has no way to keep pumping one. Tunnel declines the same thing at
    // `open_upgrade` and `classify`.
    if offering && !matches!(body, BodyPlan::None) {
      return Err(Error::InvalidState(OFFER_HAS_NO_CONTENT));
    }
    // RFC 9112 §7.4's two sender MUSTs on `TE`, the second of them RFC 9110
    // §10.1.4's as well: read off the same walk the §7.8 gates above read, and
    // refused by name the way `OFFER_NEEDS_BOTH_HALVES` is — by the one routine
    // Tunnel's two request paths apply as well, so the three cannot come to
    // disagree about the rules or their order.
    te_sender_rules(declared)?;
    requires_host(declared)?;
    continue_needs_content(declared, !matches!(body, BodyPlan::None))?;
    // RFC 9112 §§6.1, 6.3: once a response on this connection advertised
    // HTTP/1.0, the client knows the server may not understand transfer
    // codings and MUST NOT send `Transfer-Encoding` or `chunked`.
    if self.peer_http_10 && (declared.transfer_encoding > 0 || matches!(body, BodyPlan::Chunked)) {
      return Err(Error::InvalidState(TE_NEEDS_HTTP_11));
    }
    check_framing(body, declared, true)?;

    let written = encode_prepared_request_head(method, target, headers, &prepared, out)?;
    // Committed: the head is in the caller's buffer, so the exchange it opened
    // exists from here on.
    if declared.close {
      signal_close(&mut self.lifecycle);
    }
    // A new request opens a new idle period, so the §9.2 stray-CRLF allowance
    // starts over: what it bounds is how long a peer may keep a connection with
    // NOTHING outstanding alive on empty lines alone.
    self.idle_crlfs = 0;
    self.exchange = Some(Exchange {
      id: mint(&mut self.next_exchange),
      // RFC 9112 §6.3 items 1-2, recorded now because the RESPONSE cannot be
      // read for them.
      method_head: method == HEAD,
      connect: false,
      // What `head::encode` just wrote: this core states RFC 9112 §2.3's
      // `HTTP/1.1` on every request it sends.
      version: Version::Http11,
      // The 100 `Exchange::expect_unanswered` tracks is owed by whichever end
      // ANSWERS this request — a `Connection<Client, General>` has no
      // `send_interim`/`send_response` to owe it through, so the fact never
      // applies here.
      expect_unanswered: false,
      // What the response path reads to decide whether a 101 may be accepted.
      // RFC 9110 §7.8: "A server MUST NOT switch to a protocol that was not
      // indicated by the client in the corresponding request's Upgrade header
      // field." Permission is not indication — a permitting connection that
      // sent no offer must still refuse the 101 — so the recorded fact is the
      // INDICATION this request made, on §7.8's own definition of one, which is
      // the same predicate the three gates above were asked with. A request that
      // reaches here indicating a protocol also stated the connection option and
      // carries no content, because those gates refused it otherwise.
      upgrade_offered: offering,
      // A dead value, and the line above is NOT what makes it a safe one: a
      // permitted offer records `true` there beside this zero. What makes it
      // safe is the ROLE. The only readers of `Exchange::head_digest` are
      // `offered_switch` and `head_is_current`, both on `impl Connection<Server,
      // General>`, and the role is a type parameter — so no exchange a CLIENT
      // built can reach either. A client-side reader added later is a change to
      // that rule and has to hash the head here rather than inherit this zero.
      // See `Exchange::head_digest` for why the field has no absent spelling.
      head_digest: 0,
      // The RESPONSE this request will draw has not been read, let alone
      // refused. Set by `connection::refuse` and never cleared.
      body_refused: false,
    });
    self.send = started(body);
    Ok(written)
  }
}

#[cfg(test)]
impl Connection<Client, General> {
  /// Whether the exchange this connection currently holds recorded a §7.8
  /// offer — the fact the response path's 101 gate reads.
  ///
  /// Test-only rather than a public accessor, the way
  /// `opportunistic_upgrade_allowed_for_test` is: nothing outside this crate
  /// reads `Exchange::upgrade_offered` yet, and code inside `connection` that
  /// comes to read it can reach the private field directly.
  pub(crate) fn exchange_upgrade_offered_for_test(&self) -> bool {
    self
      .exchange
      .as_ref()
      .is_some_and(|exchange| exchange.upgrade_offered)
  }
}

impl Connection<Server, General> {
  /// Encodes an interim (1xx) response head into `out`, returning the bytes
  /// written.
  ///
  /// RFC 9110 §15.2 lets any number of them precede the final response, and none
  /// of them ends the exchange: the connection is left exactly where it was, so
  /// the final response is still owed afterwards. Callable only while a request
  /// is being answered — before its final response has gone out, since there is
  /// nothing informational to say about an exchange that is over.
  ///
  /// A `100 Continue` is what a request carrying `Expect: 100-continue` (RFC
  /// 9110 §10.1.1) asks for, and the ask reaches the driver as
  /// [`Item::ExpectContinue`](crate::Item::ExpectContinue). Whether to send one,
  /// to send a final status instead, or to say nothing is the driver's policy —
  /// §15.2.1 requires a client to parse an interim response it did not ask for,
  /// so this core does not make the expectation a precondition. What it does
  /// enforce is §6.1 and RFC 9110 §8.6 — a 1xx carries no framing field — and
  /// RFC 9112 §9.6: an interim may not state `Connection: close`, because the
  /// option binds to the response CARRYING it and this call is the one that does
  /// not end the exchange. See `INTERIM_STATES_NO_CLOSE`.
  ///
  /// An HTTP/1.0 request is answered with NO interim response at all, and §15.2
  /// is explicit about it: "Since HTTP/1.0 did not define any 1xx status codes, a
  /// server MUST NOT send a 1xx response to an HTTP/1.0 client", so the call is
  /// [`Error::InvalidState`] whatever the code. Nothing in such a request can
  /// have asked for one either — §10.1.1 makes a server ignore its expectation,
  /// so no [`Item::ExpectContinue`](crate::Item::ExpectContinue) is ever raised
  /// for it.
  ///
  /// `101` is REFUSED: RFC 9110 §15.2.2 makes everything after it another
  /// protocol's, which a General connection cannot become. It lives
  /// in `Connection<Server, Tunnel>`.
  ///
  /// The reason-phrase is empty; RFC 9112 §4 makes the SP before it mandatory
  /// "even when the reason-phrase is absent", so the line reads
  /// `HTTP/1.1 100 CRLF`.
  pub fn send_interim<H: Headers + ?Sized>(
    &mut self,
    code: u16,
    headers: &H,
    out: &mut [u8],
  ) -> Result<usize, Error> {
    self.sendable()?;
    let (Some(exchange), SendState::Owed) = (self.exchange, self.send) else {
      return Err(Error::InvalidState(NO_RESPONSE_OWED));
    };
    // BOTH windows, through the one reader: a driver that stopped at
    // `Item::Head` and dropped the iterator has not run the pump step that
    // resolves a head refusal, and this is the call it would make next.
    if body_refused(&self.recv, &self.exchange) {
      return Err(Error::InvalidState(REFUSED_BODY_TAKES_NO_INTERIM));
    }
    if code == SWITCHING_PROTOCOLS {
      return Err(Error::InvalidState(SWITCHING_NEEDS_TUNNEL));
    }
    // RFC 9110 §15.2: "Since HTTP/1.0 did not define any 1xx status codes, a
    // server MUST NOT send a 1xx response to an HTTP/1.0 client" — such a client
    // has no way to read the interim head as anything but the final response,
    // and would take the real one for the body of it.
    if matches!(exchange.version, Version::Http10) {
      return Err(Error::InvalidState(INTERIM_NEEDS_HTTP_11));
    }
    if !matches!(code, 100..=199) {
      return Err(Error::InvalidState(NOT_INTERIM));
    }
    let prepared = prepare(headers)?;
    let declared = &prepared.declared;
    if declared.transfer_encoding > 0 || declared.content_length_lines > 0 {
      return Err(Error::InvalidState(BODILESS_STATUS_FRAMING));
    }
    // Refused, not emitted-then-closed: see `INTERIM_STATES_NO_CLOSE`.
    if declared.close {
      return Err(Error::InvalidState(INTERIM_STATES_NO_CLOSE));
    }
    let written = encode_prepared_status_head(code, b"", headers, &prepared, out)?;
    // Committed. Neither the exchange NOR the connection moves — an interim
    // response is a fact about a message still being answered, and the one field
    // that would have moved the connection is refused above — but a `100` is the
    // answer RFC 9110 §10.1.1's expectation was waiting for, so it stops being
    // owed HERE, whether or not the driver ever pulled the item that states it.
    if code == CONTINUE {
      discharge_expect(&mut self.recv);
      // The durable copy on `Exchange` is discharged alongside the transient
      // one: see `Exchange::expect_unanswered`'s own doc for why a second
      // writer is needed here.
      if let Some(exchange) = self.exchange.as_mut() {
        exchange.expect_unanswered = false;
      }
    }
    Ok(written)
  }

  /// Encodes the final response head into `out` and starts the body `body`
  /// declares, returning the bytes written.
  ///
  /// The framing is decided by `body` AND by the request this answers, in RFC
  /// 9112 §6.3's order of precedence rather than by reading the head back:
  ///
  /// - A response to HEAD, a 204, a 304, and a 2xx to CONNECT are terminated by
  ///   the empty line that ends the head — item 1's four "regardless of the
  ///   header fields present in the message", and the CONNECT 2xx under item 2's
  ///   own MUST-ignore — so `body` MUST be [`BodyPlan::None`]. Their framing
  ///   fields are the caller's to state, since the recipient ignores them — a
  ///   HEAD response may carry the `Content-Length` of the body a GET would have
  ///   received.
  /// - A 1xx is not a final response at all: it goes through
  ///   [`send_interim`](Self::send_interim), and `101` is refused outright.
  /// - Otherwise the head must announce what `body` will write: a
  ///   `Content-Length` equal to the plan's, or a `Transfer-Encoding` for a
  ///   chunked one, and never both (item 3). A response carrying neither field
  ///   is close-delimited (item 8), which a connection that stays open cannot
  ///   send — so [`BodyPlan::None`] on a status that CAN have a body needs
  ///   `Content-Length: 0`, and a caller that MEANS item 8 says so with
  ///   [`BodyPlan::CloseDelimited`], which ends the connection behind the
  ///   message.
  ///
  /// The version of the REQUEST decides one thing on top of that list. §6.1: "A
  /// server MUST NOT send a response containing Transfer-Encoding unless the
  /// corresponding request indicates HTTP/1.1 (or later minor revisions)" — so
  /// against an HTTP/1.0 request both [`BodyPlan::Chunked`] and any
  /// `Transfer-Encoding` in `headers` are [`Error::InvalidState`], whatever the
  /// status. Such a peer takes a counted body or a close-delimited one.
  ///
  /// Not callable from a failed connection: the one answer such a connection may
  /// still send is [`send_error_response`](Self::send_error_response)'s.
  ///
  /// A bodiless response completes the send side, which is the other half of the
  /// keep-alive re-arm gate (§9.3.2): with the request through as well, the
  /// connection re-arms here and the bytes of the next one become readable.
  pub fn send_response<H: Headers + ?Sized>(
    &mut self,
    code: u16,
    reason: &[u8],
    headers: &H,
    body: BodyPlan,
    out: &mut [u8],
  ) -> Result<usize, Error> {
    self.sendable()?;
    let (Some(exchange), SendState::Owed) = (self.exchange, self.send) else {
      return Err(Error::InvalidState(NO_RESPONSE_OWED));
    };
    if code == SWITCHING_PROTOCOLS {
      return Err(Error::InvalidState(SWITCHING_NEEDS_TUNNEL));
    }
    if matches!(code, 100..=199) {
      return Err(Error::InvalidState(INTERIM_NOT_FINAL));
    }
    let prepared = prepare(headers)?;
    let declared = &prepared.declared;
    check_response_framing(
      code,
      body,
      &exchange,
      declared,
      // Both windows, for the reason `send_interim`'s own gate reads both: this
      // is the call the recommended pump shape makes while the refusal still
      // lives in the decoder, and it is the one that SPENDS the single answer.
      body_refused(&self.recv, &self.exchange),
    )?;

    let written = encode_prepared_status_head(code, reason, headers, &prepared, out)?;
    // Committed: the head is written, so the message it framed is under way.
    //
    // RFC 9110 §15.2 puts every informational response BEFORE the final one, so
    // an expectation still outstanding here can never be answered: the exchange
    // has had its answer. Cancelled rather than left, because a stale ask
    // surfaces as an `ExpectContinue` item behind a final response, and a driver
    // that acted on it would write a 1xx §15.2 forbids.
    discharge_expect(&mut self.recv);
    // The 417 case is answered by this response too, whatever its status: it
    // is the exchange's one final answer, and an `ExpectOther` item behind it
    // would tell the driver of a choice it no longer has.
    discharge_other_expect(&mut self.recv);
    // Same discharge, on the durable copy `Exchange` carries: see
    // `Exchange::expect_unanswered`'s own doc.
    if let Some(exchange) = self.exchange.as_mut() {
      exchange.expect_unanswered = false;
    }
    // RFC 9112 §9.6 next, so that a response which states `close` drains the
    // connection in this same call rather than re-arming it: a sender of the
    // option "MUST initiate a close of the connection after it sends the
    // response", and a driver that wrote the field means it.
    //
    // A close-delimited body says the same thing without a field: §6.3 item 8
    // makes the CLOSE the delimiter, so the message has no end until the
    // connection has one (§9.3 — a persistent connection needs messages with a
    // self-defined length). Announced HERE rather than at
    // [`finish_body`](Self::finish_body) so that a driver knows the connection
    // is ending before it writes the first body octet.
    if states_close(declared, body) {
      signal_close(&mut self.lifecycle);
    }
    self.send = started(body);
    // A bodiless response is complete here, which may be the second of the two
    // directions §9.3.2 gates re-arm on.
    self.settle();
    Ok(written)
  }

  /// Encodes the ONE response a failed connection may still send — bodiless,
  /// carrying `Connection: close` — and forces the connection into draining,
  /// returning the bytes written.
  ///
  /// RFC 9112 §6.3 items 4-5 and §6.1 taken literally: a server that cannot
  /// frame what it received "MUST respond with a 400 (Bad Request) status code
  /// and then close the connection". Typically called with
  /// the latched error's
  /// [`suggested_status`](crate::Error::suggested_status), whose code is the one
  /// this core would advise for that violation.
  ///
  /// The `close` connection option (RFC 9110 §7.6.1, RFC 9112 §9.6) is
  /// INJECTED — a response that did not state it would leave the peer expecting
  /// the connection to survive a message this core has already stopped parsing.
  /// A caller that states a `Connection` field of its own is REFUSED rather than
  /// having a second one appended: RFC 9110 §5.3 makes repeated field lines one
  /// comma-separated list, so the two would become a single field saying two
  /// things about the connection. The refusal costs nothing — it writes no
  /// bytes and does not spend the single answer, so the caller retries without
  /// the field.
  ///
  /// The message needs no `Content-Length`: it is close-delimited by the close
  /// it forces (§6.3 item 8), which is what [`BodyPlan::CloseDelimited`] states
  /// deliberately and this path arrives at by necessity — a connection that
  /// cannot frame what it received has no second message to keep self-delimiting
  /// for. What it may not do is ANNOUNCE a body — a
  /// `Content-Length` past zero, or any `Transfer-Encoding` — since the one
  /// answer the peer is going to get would then read as incomplete when the
  /// connection closes behind it (item 6).
  ///
  /// A 1xx is REFUSED — an interim response answers nothing, and this path has
  /// no second call to leave the real answer owed in — and so is the whole 2xx
  /// class, which is the same rule Tunnel's [`reject`](Connection::reject)
  /// applies while a rejection is owed: a phase whose whole meaning is "a
  /// rejection is owed" has no success class to state, and the message being
  /// answered is one this connection could not frame. A 3xx is legal, because a
  /// redirect IS a refusal of the request as it was put.
  ///
  /// EXACTLY ONCE, and only from a failed connection. Afterwards the connection
  /// is draining: [`transport`](Connection::transport) reads
  /// [`Transport::Ending`](crate::Transport::Ending), no further inbound byte is
  /// processed (§9.6), and every send call — this one included — is
  /// [`Error::InvalidState`].
  pub fn send_error_response<H: Headers + ?Sized>(
    &mut self,
    code: u16,
    reason: &[u8],
    headers: &H,
    out: &mut [u8],
  ) -> Result<usize, Error> {
    let (Lifecycle::Failed, SendState::ErrorOwed) = (self.lifecycle, self.send) else {
      return Err(Error::InvalidState(NO_ERROR_OWED));
    };
    // An interim response answers nothing and would leave this one owed, which
    // is a state this path has no second call to leave.
    if matches!(code, 100..=199) {
      return Err(Error::InvalidState(INTERIM_NOT_FINAL));
    }
    // And the whole 2xx class, for the reason the Tunnel side spells out at its
    // own rejection site: a phase whose whole meaning is "a rejection is owed"
    // has no success class to state. A 3xx is not caught — a redirect is a valid way to
    // refuse the request as it was put.
    if matches!(code, 200..=299) {
      return Err(Error::InvalidState(NO_SUCCESS_TO_STATE));
    }
    // The message this path writes is bodiless, so its head may not announce a
    // body: a `Content-Length` past zero would leave the peer treating the one
    // answer it is going to get as incomplete when the connection closes behind
    // it (RFC 9112 §6.3 item 6), and a `Transfer-Encoding` would frame a chunked
    // body that never comes.
    let declared = declared(headers)?;
    if declared.transfer_encoding > 0 || announces_octets(&declared) {
      return Err(Error::InvalidState(BODILESS_TAKES_NO_BODY));
    }
    // The section the encoder walks is the caller's PLUS the injected option, so
    // the digest it is held to is the reduction's with that same pair folded on
    // the end — the order `WithClose` writes them in. Anything else would refuse
    // every error response, and dropping the check here would leave this one path
    // able to write a section nothing had validated.
    let mut expect = declared.digest;
    expect.mix(CONNECTION.as_bytes(), CLOSE);
    let written = encode_status_head(code, reason, &WithClose { inner: headers }, expect, out)?;

    // Committed, and terminal: §6.1's MUST-close, taken the moment the answer is
    // in the caller's buffer.
    self.send = SendState::Idle;
    self.lifecycle = Lifecycle::Draining;
    // Nothing is in flight on a connection that has answered its last message.
    // Said here rather than left to rot: a stale receive state would let
    // `handle_eof` diagnose the truncation of a message this connection has
    // already stopped parsing.
    self.recv = RecvState::Idle;
    self.exchange = None;
    self.watermark = 0;
    self.pending_cr = false;
    Ok(written)
  }
}

// `Role`-bounded, and this is the one place on the send side where the role is
// a rule rather than a type-state label: a refused body stops a CLIENT's request
// body and must not stop a SERVER's response body, because the two are writing
// opposite things (see `REFUSED_RESPONSE_ENDS_THE_REQUEST`). `send_body`,
// `send_body_framing` and `finish_body` turn on `lifecycle` and `send` for
// everything else, and the bound reaches them through `body_sendable`, which is
// the single gate.
impl<Ro: Role> Connection<Ro, General> {
  /// The lifecycle gate for a BODY write, which differs from [`sendable`] in one
  /// place and for one reason.
  ///
  /// An abandoned body (RFC 9112 §9.6 — the peer ended the exchange and released
  /// this end from "sending") also drove the connection to draining, so the
  /// generic gate ([`writable`]) would answer "draining". That is true and
  /// useless: it describes the connection rather than what happened to THIS
  /// message, and a caller holding half an upload wants the second. So the
  /// specific reason is checked ahead of it.
  ///
  /// A latched violation still outranks both: the connection has already handed
  /// its one error back, and nothing after it is anything else.
  ///
  /// # And it consults the refusal reader, on a client
  ///
  /// A CLIENT writing a request body whose response has already been refused is
  /// writing into an exchange that cannot complete, so the write stops here —
  /// see [`REFUSED_RESPONSE_ENDS_THE_REQUEST`]. A SERVER is not gated: the body
  /// it is writing is the ANSWER to the refused message, and stopping it would
  /// destroy the 413 the refusal exists to make representable.
  ///
  /// Checked AHEAD of the abandoned-body reason, so the SPECIFIC reason wins
  /// wherever the refusal is still readable — including on a head that both
  /// stated `close` (which abandons a client's body) and declared content past
  /// the ceiling, where both facts are true and this one is the one the driver
  /// can act on.
  ///
  /// Once the pump RESOLVES a client refusal the fact is no longer readable
  /// here at all: [`refuse`](crate::connection::refuse) settles the connection,
  /// which clears the exchange that held the flag, and releases the send side
  /// for exactly the reason above. So the write is still refused past that
  /// point, by the abandoned-body branch below, and no octet reaches the wire
  /// in either window. What differs is only which reason is quoted.
  ///
  /// # And it is where every body call meets the §7.8 phase
  ///
  /// A connection that switched protocols has no body to write into: the
  /// transport is the next protocol's. The body calls consult the phase HERE
  /// rather than each for itself, which is the same argument this function is
  /// built on — one gate, one answer, whichever body call asks. It has to come
  /// first, because a parked connection's `send` is not `Sending`: left to the
  /// states, the body calls would answer `NO_BODY_IN_FLIGHT`, which is true of
  /// the message and says nothing about the connection. Inert on a SERVER,
  /// which has no route to the phase in General mode.
  ///
  /// [`sendable`]: Connection::sendable
  fn body_sendable(&self) -> Result<(), Error> {
    self.live_general_phase()?;
    if matches!(self.lifecycle, Lifecycle::Failed) {
      return Err(Error::InvalidState(FAILED));
    }
    if Ro::IS_CLIENT && body_refused(&self.recv, &self.exchange) {
      return Err(Error::InvalidState(REFUSED_RESPONSE_ENDS_THE_REQUEST));
    }
    if matches!(self.send, SendState::Abandoned) {
      return Err(Error::InvalidState(EXCHANGE_ENDED_BY_PEER));
    }
    self.sendable()
  }

  /// Writes body octets under the plan the head declared, returning the bytes
  /// written to `out`.
  ///
  /// `data` is COPIED into `out`, framed as the plan requires: a counted body
  /// (RFC 9112 §6.3 item 6) writes the octets and counts them down, a chunked
  /// one (§7.1) wraps each call in its own `chunk-size CRLF chunk-data CRLF`,
  /// and a close-delimited one (item 8) writes them unframed — nothing in the
  /// stream delimits that body, so there is nothing to add around it. The caller
  /// therefore hands the transport one contiguous slice per call rather than
  /// having to interleave framing with payload itself. A caller that would
  /// rather not pay that copy — a file going out by sendfile, or a buffer the
  /// transport has registered — frames the same body with
  /// [`send_body_framing`](Self::send_body_framing), which writes only what goes
  /// around the octets and leaves the octets to the caller.
  ///
  /// A chunk is written whole or not at all: a destination that fits the size
  /// line but not the octets behind it reports the exact `need` and writes
  /// nothing, because a truncated chunk delimits the body somewhere the sender
  /// did not.
  ///
  /// An EMPTY `data` writes nothing and reports 0. §7.1 spells `last-chunk` as
  /// `1*("0")`, so a zero-size chunk header IS the end of the body — emitting one
  /// mid-body would end the message and leave the rest to be read as the next one
  /// (§11.2, self-inflicted). The one legitimate `0` line comes from
  /// [`finish_body`](Self::finish_body).
  ///
  /// Over-sending a counted body is [`Error::InvalidState`] and writes nothing:
  /// the octets past the count are the next message's as far as the peer is
  /// concerned (§11.1).
  pub fn send_body(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    self.body_sendable()?;
    let SendState::Sending(sending) = self.send else {
      return Err(Error::InvalidState(NO_BODY_IN_FLIGHT));
    };
    if data.is_empty() {
      return Ok(0);
    }

    let (written, left) = match sending {
      SendBody::Counted(remaining) => {
        // A body longer than `u64` cannot be counted by a field that is a
        // decimal number of octets, so an unrepresentable length is an
        // over-send like any other rather than a wrapped count.
        let Some(left) = u64::try_from(data.len())
          .ok()
          .and_then(|sent| remaining.checked_sub(sent))
        else {
          return Err(Error::InvalidState(OVER_SEND));
        };
        let Some(written) = put(out, 0, data) else {
          return Err(Error::BufferTooSmall {
            need: data.len(),
            have: out.len(),
          });
        };
        (written, SendBody::Counted(left))
      }
      SendBody::Chunked => {
        // The line states a `u64`, and a `usize` is at most 64 bits on every
        // target Rust supports, so this cannot fail. Answered rather than
        // unwrapped, as a codec may not panic on any input, and answered the
        // way `head::encode` answers a size it cannot represent: a `need` of
        // `usize::MAX`, which no buffer meets, so nothing is written.
        let Ok(size) = u64::try_from(data.len()) else {
          return Err(Error::BufferTooSmall {
            need: usize::MAX,
            have: out.len(),
          });
        };
        // Sized before anything is written, out of the encoder that writes the
        // line: a second rendering of the same number here is exactly the drift
        // `head::encode`'s two passes exist to prevent.
        let need = chunk_size_line(size)?
          .saturating_add(data.len())
          .saturating_add(CHUNK_TERMINATOR.len());
        if need > out.len() {
          return Err(Error::BufferTooSmall {
            need,
            have: out.len(),
          });
        }
        let at = encode_chunk_header(size, out)?;
        let Some(at) = put(out, at, data).and_then(|at| put(out, at, CHUNK_TERMINATOR)) else {
          // Unreachable: `need` was measured from the same three pieces and
          // checked against `out` above. Answered rather than asserted, since a
          // codec may not panic on any input.
          return Err(Error::BufferTooSmall {
            need,
            have: out.len(),
          });
        };
        (at, SendBody::Chunked)
      }
      // RFC 9112 §6.3 item 8: nothing in the stream delimits this body, so the
      // octets go out exactly as they were handed over — no count to keep, no
      // framing to interleave, and no length this write could exceed. The
      // message is over when the connection is.
      SendBody::ToClose => {
        let Some(written) = put(out, 0, data) else {
          return Err(Error::BufferTooSmall {
            need: data.len(),
            have: out.len(),
          });
        };
        (written, SendBody::ToClose)
      }
    };
    self.send = SendState::Sending(left);
    Ok(written)
  }

  /// Frames `n` payload octets that the CALLER sends itself — by sendfile,
  /// `writev`, or a registered buffer — and counts them as sent. Writes only
  /// the framing prefix into `out`.
  ///
  /// The zero-copy form of [`send_body`](Self::send_body), with the same
  /// framing: what `send_body(data, out)` writes is exactly `out[..prefix]`,
  /// then `data`, then `suffix`, from `send_body_framing(data.len(), out)`. A
  /// counted body (RFC 9112 §6.3 item 6) puts nothing around its octets and
  /// counts them down, a chunked one (§7.1) opens a chunk with its
  /// `chunk-size CRLF` line and closes it with a CRLF, and a close-delimited
  /// one (item 8) puts nothing around them. [`PayloadFraming`] gives the order
  /// they go on the wire in.
  ///
  /// `out` has to hold the prefix and nothing more: the payload never passes
  /// through it, and no byte of `out` past the prefix is touched. A prefix that
  /// does not fit is [`Error::BufferTooSmall`] with the prefix's exact length as
  /// its `need`, and writes nothing.
  ///
  /// The refusals are `send_body`'s, in its order: the connection's state
  /// first, then `n`. Zero octets are framed by nothing on every plan — an
  /// empty prefix and an empty suffix, exactly as `send_body` answers an empty
  /// `data` — so this call never writes a zero-size chunk line, which §7.1
  /// spells as the `last-chunk` that ENDS a body; the one such line comes from
  /// [`finish_body`](Self::finish_body). Over-sending a counted body is
  /// [`Error::InvalidState`], since the octets past the count are the next
  /// message's as far as the peer is concerned (§11.1). A call that fails
  /// writes nothing and counts nothing, so a short `out` can be retried with a
  /// longer one.
  ///
  /// # The payload is the caller's to send
  ///
  /// Before any other output from this connection, the caller sends
  /// `out[..prefix]`, then exactly `n` octets, then `suffix`. A caller that
  /// cannot supply all `n` — a sendfile that meets the end of its file early —
  /// must close the transport and must not call `finish_body`: this core has
  /// counted those octets as sent and cannot tell that they were not. That is
  /// documented rather than enforced, as is every other byte the caller moves.
  pub fn send_body_framing(&mut self, n: u64, out: &mut [u8]) -> Result<PayloadFraming, Error> {
    self.body_sendable()?;
    let SendState::Sending(sending) = self.send else {
      return Err(Error::InvalidState(NO_BODY_IN_FLIGHT));
    };
    // Where `send_body` answers an empty `data`, and for the same reason: on a
    // chunked body the line for zero octets is the `last-chunk`, which would
    // end the body (§7.1, §11.2).
    if n == 0 {
      return Ok(UNFRAMED);
    }

    let (framing, left) = match sending {
      // RFC 9112 §6.3 item 6: octets past the count are refused before anything
      // moves, and the rest are counted down with nothing around them.
      SendBody::Counted(remaining) => {
        let Some(left) = remaining.checked_sub(n) else {
          return Err(Error::InvalidState(OVER_SEND));
        };
        (UNFRAMED, SendBody::Counted(left))
      }
      // §7.1: the line that opens the chunk is the whole prefix. The encoder
      // writes it whole, or reports its exact length and writes nothing — so a
      // short `out` is measured against the line alone, never against the
      // payload the caller is keeping.
      SendBody::Chunked => {
        let prefix = encode_chunk_header(n, out)?;
        (
          PayloadFraming {
            prefix,
            suffix: CHUNK_TERMINATOR,
          },
          SendBody::Chunked,
        )
      }
      // Item 8: nothing in the stream delimits this body, so nothing goes around
      // its octets and there is no count for them to exceed.
      SendBody::ToClose => (UNFRAMED, SendBody::ToClose),
    };
    self.send = SendState::Sending(left);
    Ok(framing)
  }

  /// Ends the message body, returning the bytes written to `out`.
  ///
  /// For a chunked body this is RFC 9112 §7.1's `last-chunk` and the §7.1.2
  /// trailer section that may follow it — `0 CRLF CRLF` with no trailers, which
  /// is what [`NO_TRAILERS`] asks for. For a counted body there is nothing to
  /// write: the body ended at its last octet, so the call writes 0 bytes and
  /// only CHECKS that every octet the head announced has been sent. One that
  /// stopped short is [`Error::InvalidState`] rather than a message the peer
  /// will treat as incomplete (§6.3 item 6). A close-delimited body (item 8)
  /// writes nothing either, and has nothing to check: it is however many octets
  /// went out, and the close behind it is the end. Trailers are refused on both
  /// — §7.1.2 gives the trailer section to the chunked coding alone.
  ///
  /// EIGHT field names are refused in `trailers` whatever the message is:
  /// `Content-Length`, `Transfer-Encoding`, `Host`, `Connection`, `Upgrade`,
  /// `Expect`, `TE` and `Trailer` (ASCII-case-insensitively) — the fields this
  /// core interprets itself, and the one that announces the section. RFC 9110
  /// §6.5.1 makes generating a trailer field a sender MUST NOT "unless the
  /// sender knows the corresponding header field name's definition permits the
  /// field to be sent in trailers", naming framing and routing fields among the
  /// ones whose evaluation must precede the content — and a framing field in a
  /// trailer section would state a second, contradictory delimitation of a
  /// message this core has already framed by the chunked coding. The list is
  /// deliberately NARROW: which other definitions permit a trailer is a registry
  /// question for the layer that knows what the message is, so every other name
  /// is passed through with its syntax checked and nothing more.
  ///
  /// This is the send side's completion point, and the other half of RFC 9112
  /// §9.3.2's re-arm gate: with the inbound side of the exchange through as
  /// well, the connection re-arms here — or drains, if keep-alive is over, which
  /// for a close-delimited body it always is.
  pub fn finish_body<H: Headers + ?Sized>(
    &mut self,
    trailers: Option<&H>,
    out: &mut [u8],
  ) -> Result<usize, Error> {
    self.body_sendable()?;
    let SendState::Sending(sending) = self.send else {
      return Err(Error::InvalidState(NO_BODY_IN_FLIGHT));
    };

    let written = match sending {
      // Two framings with nothing left to write, for two reasons. A counted body
      // (RFC 9112 §6.3 item 6) ended at its last octet, and the count reaching
      // zero is the proof; a close-delimited one (item 8) has no count that
      // could come up short, because it is however many octets went out and the
      // CLOSE is what ends it. Either way what this call does is end the SEND
      // side — which for item 8 is what lets the connection take the close its
      // head committed to.
      SendBody::Counted(0) | SendBody::ToClose => {
        if trailers.is_some() {
          return Err(Error::InvalidState(UNCHUNKED_HAS_NO_TRAILERS));
        }
        0
      }
      SendBody::Counted(_) => return Err(Error::InvalidState(BODY_INCOMPLETE)),
      SendBody::Chunked => match trailers {
        Some(trailers) => encode_last_chunk_and_trailers(trailers, out)?,
        None => encode_last_chunk_and_trailers(NO_TRAILER_FIELDS, out)?,
      },
    };

    // Committed: the message is complete in the caller's buffer.
    self.send = SendState::Idle;
    self.settle();
    Ok(written)
  }
}

// Neither `Role` nor `Mode`: `sendable` reads only `lifecycle`, which every
// `Connection<Ro, Mo>` carries whatever the two are filled with.
impl<Ro, Mo> Connection<Ro, Mo> {
  /// Whether the connection is in a state that can still send anything at all.
  ///
  /// The lifecycle gate every send call opens with, so a failed or drained
  /// connection answers the same way whatever was asked of it. The single error
  /// response is the one exception and checks the latch itself.
  ///
  /// The rule itself is [`writable`]'s, not this method's: the receive side's
  /// [`Items::limit_body`] gates on the identical fact, and one implementation
  /// with two callers is what keeps the two answers in lock-step.
  ///
  /// [`Items::limit_body`]: crate::Items::limit_body
  fn sendable(&self) -> Result<(), Error> {
    writable(self.lifecycle)
  }
}

/// What a caller's field section says about the body under it.
///
/// Gathered in ONE walk of the supplier, ahead of the two the encoder makes, so
/// the rules below read a section already reduced to the few facts they need:
/// how it frames its body, how it routes (RFC 9112 §3.2's `Host`), whether it
/// offers RFC 9110 §7.8's protocol switch, whether its `TE` keeps RFC 9112
/// §7.4's two sender rules, and whether it ends the connection.
///
/// ONE walk is a correctness property, not an economy. Every outbound decision
/// is taken from this single traversal and the traversal is SIGNED
/// ([`Declared::digest`]), so no decision can describe a different section than
/// the one the encoder goes on to write — which is also why the §7.8 offer is
/// reduced here rather than by a second walk in `connection::tunnel`.
///
/// `pub(super)` because these questions are not General's alone: every message
/// `connection::tunnel` writes is its head, and it asks THIS reduction rather
/// than walking the section with rules of its own.
pub(super) struct Declared {
  /// How many `Transfer-Encoding` field lines the section carries — whether the
  /// head says a transfer coding is there at all, which is a different question
  /// from what the list says.
  pub(super) transfer_encoding: usize,
  /// The coding list those lines fold into (RFC 9110 §5.2), classified by the
  /// receive side's own rules. A caller states the codings it applied; this core
  /// applies exactly one, so the two have to be the same one.
  codings: CodingList,
  /// How many `Content-Length` field lines the section carries.
  pub(super) content_length_lines: usize,
  /// The single length they all agree on (RFC 9112 §6.3 item 5's exception, and
  /// RFC 9110 §5.3's folding of repeated lines into one list). `None` when there
  /// is no such field.
  length: Option<u64>,
  /// The section states `Content-Length` more than once, or with anything other
  /// than one `1*DIGIT` value (RFC 9110 §8.6) — see [`LENGTH_IS_ONE_VALUE`].
  length_not_single: bool,
  /// Some list field carries an empty element, which RFC 9110 §5.6.1.1 forbids a
  /// SENDER to generate — see [`SENDER_LIST_EMPTY_ELEMENT`].
  list_fault: bool,
  /// How many `Host` field lines (RFC 9110 §7.2) the section carries. RFC 9112
  /// §3.2 makes one a client MUST on every HTTP/1.1 request and makes more than
  /// one a 400 at the recipient, so the COUNT is what both rules are about.
  ///
  /// Observed in the walk that is already happening rather than in one of its
  /// own: the encoder's two passes come after this reduction, so a request that
  /// owes a `Host` is refused before a byte of it is measured.
  host_lines: usize,
  /// Some `Host` line's value is not the authority-or-empty §3.2 requires,
  /// measured over the OWS-trimmed value the recipient will read.
  ///
  /// A fact about ANY of the lines rather than the first: with more than one the
  /// section is refused anyway, and folding this way means the reduction never
  /// has to decide which line the recipient would have believed.
  host_invalid: bool,
  /// The head states the `close` connection option (RFC 9110 §7.6.1, RFC 9112
  /// §9.6), so this message is the last one on the connection.
  ///
  /// Read on the way OUT for the same reason the receive path reads it on the
  /// way in: §9.6 makes a sender of the option one that "MUST initiate a close
  /// of the connection after it sends the response", so a connection that
  /// re-armed behind such a message would go on processing requests the peer has
  /// already stopped expecting answers to.
  ///
  /// `pub(super)` because Tunnel mode asks the same question of its own interim
  /// path: RFC 9112 §9.6's option binds to the response carrying it, so neither
  /// mode may write one on a head that does not end the exchange.
  pub(super) close: bool,
  /// The section states the `upgrade` connection option (RFC 9110 §7.6.1).
  connection_upgrade: bool,
  /// The section carries an `Upgrade` field line (RFC 9110 §7.8).
  upgrade_field: bool,
  /// The section states the `TE` connection option (RFC 9110 §7.6.1), which
  /// §10.1.4 requires beside a `TE` field.
  connection_te: bool,
  /// The section carries a `TE` field line (RFC 9110 §10.1.4), the empty one
  /// included.
  te_field: bool,
  /// Those lines' COMBINED value, read by [`SenderTe`] as RFC 9110 §10.1.4 lets
  /// a sender write it. Not by the [`CodingList`] walk `Transfer-Encoding` is
  /// folded with: that is a recipient's reading of `transfer-coding`, and it
  /// admits the `BWS` around an `=`, a parameter on `trailers` and a weight of
  /// any length that no sender may write.
  ///
  /// Held to that reading and to §5.6.1.1's empty elements on every path, as
  /// every field this reduction reads is held to its grammar. RFC 9112 §7.4's
  /// two sender MUSTs are [`te_sender_rules`]'s to apply, on every path that
  /// writes a request.
  te: SenderTe,
  /// RFC 9110 §10.1.1's `Expect`, accumulated across the section's field lines
  /// rather than checked one line at a time.
  ///
  // gate-exempt: ext = value — a counterexample the field's production does not admit, not RFC 9110 grammar
  /// §5.2 makes those lines ONE value, so a legal `quoted-string` argument may
  /// span the join — and the per-line check this replaces refused one, while
  /// accepting `ext = value` and `ext;flag`, which the field's production does
  /// not admit. The SAME parser the receive side folds with, asked different
  /// questions: §5.6.1.1's no-empty-elements and a flat refusal of what does not
  /// parse.
  expect: Expectations,
  /// Some field this core INTERPRETS does not parse as its own grammar — see
  /// [`FIELD_STATES_ITS_GRAMMAR`].
  ///
  /// One flag for every such field rather than one per field, because the
  /// consequence is the same for all of them and stating it once is what keeps a
  /// field from being added with the check quietly left out.
  grammar_fault: bool,
  /// The signature of the section this reduction READ, in order.
  ///
  /// The bridge between this walk and the encoder's two: every decision above is
  /// made here, and the encoder refuses to write a section whose digest is not
  /// this one. [`Headers`] requires `for_each` to be idempotent, and this is what
  /// makes the requirement enforced rather than trusted — a byte COUNT would not,
  /// since a supplier can substitute `Content-Length: 6` for `Content-Length: 5`
  /// without changing one.
  pub(super) digest: FieldDigest,
}

impl Declared {
  /// Whether the section states BOTH halves of RFC 9110 §7.8's offer — the
  /// `upgrade` connection option, and an `Upgrade` field naming at least one
  /// well-formed protocol.
  ///
  /// The send-side twin of `tunnel::names_a_protocol`, over the same grammar
  /// (`grammar::is_protocol_list`) and out of the reduction's own walk.
  ///
  /// No malformed-value term: a section whose `Upgrade` does not parse never
  /// reaches this question, because [`declared`] refuses it.
  ///
  /// ASKED AS A REFUSAL, at both of its call sites (`open_upgrade` and
  /// `accept`): a section that fails it is refused rather than routed past
  /// the rules an offer carries. That is what keeps the conjunction honest, and
  /// it is why a send path that BRANCHES on the offer asks
  /// [`indicates_a_protocol`](Self::indicates_a_protocol) instead.
  pub(super) const fn offers_a_protocol(&self) -> bool {
    self.connection_upgrade && self.upgrade_field
  }

  /// Whether the section INDICATES a protocol in RFC 9110 §7.8's own sense: it
  /// carries an `Upgrade` field, which then names at least one well-formed
  /// protocol.
  ///
  /// The `upgrade` connection option is NOT part of this question, and the
  /// distinction is load-bearing. §7.8 writes the server's prohibition over the
  /// field alone — "A server MUST NOT switch to a protocol that was not
  /// indicated by the client in the corresponding request's Upgrade header
  /// field." — while "A sender of Upgrade MUST also send an `Upgrade`
  /// connection option in the Connection header field (Section 7.6.1) to inform
  /// intermediaries not to forward this field" is a separate obligation, on the
  /// SENDER, with its own stated purpose.
  ///
  /// So this is the predicate a send path BRANCHES on, and
  /// [`offers_a_protocol`](Self::offers_a_protocol) is not: a conformance
  /// requirement used as a branch condition stops applying exactly where it is
  /// violated, so a section stating the field without the option would skip
  /// every rule inside the branch — while a server that switched on it would be
  /// switching on a genuine indication rather than breaking the MUST NOT above.
  ///
  /// No empty-value term: [`declared`] refuses an `Upgrade` line that names no
  /// protocol ([`FIELD_STATES_ITS_GRAMMAR`]), so a section that reaches this
  /// question carrying the field carries a non-empty one.
  pub(super) const fn indicates_a_protocol(&self) -> bool {
    self.upgrade_field
  }

  /// Whether the section asks RFC 9110 §10.1.1's `100-continue`.
  pub(super) const fn expects_continue(&self) -> bool {
    self.expect.expects_continue()
  }
}

impl Declared {
  /// Constructs an empty reduction state before walking a header section.
  #[inline]
  const fn new() -> Self {
    Self {
      transfer_encoding: 0,
      codings: CodingList::new(),
      content_length_lines: 0,
      length: None,
      length_not_single: false,
      list_fault: false,
      host_lines: 0,
      host_invalid: false,
      close: false,
      connection_upgrade: false,
      upgrade_field: false,
      connection_te: false,
      te_field: false,
      te: SenderTe::new(),
      expect: Expectations::new(),
      grammar_fault: false,
      digest: FieldDigest::new(),
    }
  }

  /// Records what one interpreted field's value is as a list, in RFC 9110
  /// §5.6.1.1's terms.
  ///
  /// Only the two fields whose grammar admits no §5.6.4 quoted-string come
  /// here — `Connection` and `Upgrade`, both `token`-built — which is what lets
  /// [`sender_list_shape`] read their commas raw and answer the emptiness
  /// question over every boundary the value has. `Transfer-Encoding`, `TE` and
  /// `Expect` carry parameters whose value may be a quoted-string, and so answer
  /// §5.6.1.1 from their own accumulators instead, over the COMBINED value; all
  /// three are folded in below.
  fn note_shape(&mut self, value: &[u8]) {
    match sender_list_shape(value) {
      ListShape::Sendable => {}
      ListShape::EmptyElement => self.list_fault = true,
    }
  }
}

/// A reduced caller field section plus, for immutable slice-backed suppliers,
/// the pre-validated slice metadata that lets the encoder skip digesting and a
/// second validation pass.
pub(super) struct Prepared<'h> {
  /// Semantic facts reduced from the field section.
  pub(super) declared: Declared,
  /// Pre-validated slice state when the supplier is a built-in slice.
  slice: Option<PreparedSlice<'h>>,
}

/// Folds one `Connection` field line into `declared` in a single pass: checks
/// §5.6.1.1 empty elements, validates every member as a bare token, and derives
/// `close` / `upgrade` / `te` only if the whole line parses cleanly.
#[cold]
#[inline(never)]
fn reduce_connection(declared: &mut Declared, value: &[u8]) {
  let mut named = false;
  let mut valid = true;
  let mut close = false;
  let mut upgrade = false;
  let mut te = false;
  for segment in value.split(|&b| b == b',') {
    let item = trim_ows(segment);
    if item.is_empty() {
      declared.list_fault = true;
      continue;
    }
    if !is_token(item) {
      valid = false;
      continue;
    }
    named = true;
    match item.len() {
      2 if eq_ignore_ascii(item, TE_OPTION) => te = true,
      5 if eq_ignore_ascii(item, CLOSE_OPTION) => close = true,
      7 if eq_ignore_ascii(item, UPGRADE_OPTION) => upgrade = true,
      _ => {}
    }
  }
  if valid && named {
    declared.close |= close;
    declared.connection_upgrade |= upgrade;
    declared.connection_te |= te;
  } else {
    declared.grammar_fault = true;
  }
}

/// The seven outbound key field names dispatched by byte length in `prepare`
/// and `reduce_key_field_cold`.
const OUTBOUND_KEY_FIELDS: &[&str] = &[
  "te",
  "host",
  "expect",
  "upgrade",
  "connection",
  "content-length",
  "transfer-encoding",
];

#[inline]
const fn matches_outbound_key_field_len(len: usize) -> bool {
  matches!(len, 2 | 4 | 6 | 7 | 10 | 14 | 17)
}

const _: () = {
  let mut rest = OUTBOUND_KEY_FIELDS;
  while let [name, tail @ ..] = rest {
    let len_i = name.len();
    assert!(matches_outbound_key_field_len(len_i));
    let mut inner = tail;
    while let [other, other_tail @ ..] = inner {
      assert!(len_i != other.len());
      inner = other_tail;
    }
    rest = tail;
  }
};

/// Outlined handler for a matched key field other than the single-token
/// `Connection: close` / `Connection: keep-alive` fast path, keeping the
/// enclosing SIMD validation loop shrink-wrapped and free of vector spills.
#[cold]
#[inline(never)]
fn reduce_key_field_cold(declared: &mut Declared, name_len: usize, value: &[u8]) {
  match name_len {
    2 => {
      // RFC 9110 §10.1.4, accumulated for the same reason: a quoted parameter
      // value may span §5.2's join, so which members the list names is a
      // question about the COMBINED value.
      declared.te_field = true;
      declared.te.push(value);
    }
    4 => {
      declared.host_lines = declared.host_lines.saturating_add(1);
      // Against the value the RECIPIENT reads: RFC 9110 §5.5 makes the OWS
      // around a field value no part of it, and `head::encode` writes a caller's
      // value verbatim — so trimming here is what makes this the same question
      // the peer's `check_host` will ask, rather than a stricter one that would
      // refuse a request the peer accepts.
      declared.host_invalid |= !host_value_is_valid(trim_ows(value));
    }
    6 => {
      // Accumulated, not decided: both the grammar verdict and §5.6.1.1's shape
      // are questions about the COMBINED value, and they are asked after the
      // walk.
      declared.expect.push(value);
    }
    7 => {
      // RFC 9110 §7.8, folded the same way: a section stating `Upgrade` twice
      // states it, and one malformed line names no protocol however many other
      // lines are well formed.
      declared.upgrade_field = true;
      declared.grammar_fault |= !is_protocol_list(value);
      declared.note_shape(value);
    }
    14 => {
      declared.content_length_lines = declared.content_length_lines.saturating_add(1);
      // §8.6's production, exactly: ONE value, no list at all. Item 5's
      // identical-list exception is the RECIPIENT's, and reusing it here is what
      // let this core emit `Content-Length: 5,`.
      match parse_content_length(trim_ows(value)) {
        Ok(length) if declared.length.is_none() => declared.length = Some(length),
        // A second line, agreeing or not: §8.6 admits one.
        Ok(_) | Err(_) => declared.length_not_single = true,
      }
    }
    17 => {
      declared.transfer_encoding = declared.transfer_encoding.saturating_add(1);
      declared.codings.push(value);
    }
    _ => {}
  }
}

/// Folds one outbound `(name, value)` field line into `declared`, dispatching
/// by field-name length first since all seven interpreted header names have
/// distinct lengths (2, 4, 6, 7, 10, 14, 17).
#[inline]
fn reduce_field(declared: &mut Declared, name: &[u8], value: &[u8]) {
  use crate::head::swar;
  match name.len() {
    2 if swar::eq_ascii_te(name) => reduce_key_field_cold(declared, 2, value),
    4 if swar::eq_ascii_host(name) => reduce_key_field_cold(declared, 4, value),
    6 if swar::eq_ascii_expect(name) => reduce_key_field_cold(declared, 6, value),
    7 if swar::eq_ascii_upgrade(name) => reduce_key_field_cold(declared, 7, value),
    10 if swar::eq_ascii_connection(name) => {
      // PARSE, then derive — never the reverse. §7.6.1's `connection-option` is
      // a bare token, so exact `close` and `keep-alive` single-token values
      // resolve inline while all other values go through `reduce_connection`.
      match value.len() {
        5 if swar::eq_ascii_close(value) => declared.close = true,
        10 if swar::eq_ascii_keep_alive(value) => {}
        _ => reduce_connection(declared, value),
      }
    }
    14 if swar::eq_ascii_content_length(name) => reduce_key_field_cold(declared, 14, value),
    17 if swar::eq_ascii_transfer_encoding(name) => reduce_key_field_cold(declared, 17, value),
    _ => {}
  }
}

/// Applies the post-walk list, grammar, `TE`, and `Content-Length` verdicts
/// shared by [`declared`] and [`prepare`].
#[inline]
fn finalize_declared(declared: &mut Declared) -> Result<(), Error> {
  // The fields with a `quoted-string` in their grammar answer §5.6.1.1 from the
  // ACCUMULATOR rather than line by line, for the same reason they answer the
  // grammar there: an element boundary is a fact about §5.2's combined value,
  // and a line that merely continues an open string has none. For `TE` the
  // question is `stray_comma` rather than `empty_element`, because its empty
  // VALUE is one RFC 9112 §7.4 prints, which `SenderTe::stray_comma`'s own doc
  // argues.
  declared.list_fault |= declared.codings.empty_element()
    || declared.expect.empty_element()
    || declared.te.stray_comma();
  // Both faults are messages this core will not put on the wire, and both are
  // refused HERE — the one reduction every outbound path goes through — rather
  // than by each of them remembering to ask. Shape before members: an EMPTY
  // element has its own §5.6.1.1 rule and its own diagnosis, and a value that is
  // nothing but one would otherwise be reported as a grammar it never reached.
  if declared.list_fault {
    return Err(Error::InvalidState(SENDER_LIST_EMPTY_ELEMENT));
  }
  // A field this core interprets and cannot parse is refused HERE — the one
  // reduction every outbound path goes through — rather than wherever its
  // meaning happens to be consulted. `Transfer-Encoding` is why the distinction
  // matters: its list is READ only by the chunked framing arm, so a section
  // whose framing is decided elsewhere (a HEAD request, a 304, a body-less
  // status) would otherwise carry an unparseable one onto the wire, where the
  // recipient takes §6.3 item 4 ¶2's close-delimitation and the connection's
  // framing stops being something both ends agree on.
  if declared.grammar_fault || !declared.codings.parsed() || declared.expect.grammar_fault() {
    return Err(Error::InvalidState(FIELD_STATES_ITS_GRAMMAR));
  }
  // `TE` held to what a SENDER may write, refused here on every path for the
  // reason above. A value that is no `#t-codings` at all shares that refusal;
  // the rules RFC 9110 adds for a sender each have a name of their own.
  if let Some(fault) = declared.te.fault() {
    return Err(Error::InvalidState(te_refusal(fault)));
  }
  // Either fault is a message this core will not put on the wire, so it is
  // refused HERE — the one reduction every outbound path goes through — rather
  // than by each of them remembering to ask.
  if declared.length_not_single || (declared.content_length_lines > 0 && declared.length.is_none())
  {
    return Err(Error::InvalidState(LENGTH_IS_ONE_VALUE));
  }
  Ok(())
}

/// Reduces a caller's field section to what it says about the message.
pub(super) fn declared<H: Headers + ?Sized>(headers: &H) -> Result<Declared, Error> {
  let mut declared = Declared::new();
  headers.for_each(&mut |name, value| {
    let name = name.as_bytes();
    // Signed FIRST and unconditionally, so the digest covers the whole section
    // rather than the fields this reduction happens to care about: what the
    // encoder writes is every pair, and what may drift is every pair.
    declared.digest.mix(name, value);
    reduce_field(&mut declared, name, value);
  })?;
  finalize_declared(&mut declared)?;
  Ok(declared)
}

/// Reduces a caller's field section and, when backed by an immutable slice,
/// fuses field grammar validation and wire-length measurement into the same
/// pass without computing a cross-pass digest.
#[inline]
pub(super) fn prepare<H: Headers + ?Sized>(headers: &H) -> Result<Prepared<'_>, Error> {
  let mut declared = Declared::new();
  let slice = if let Some(slice) = headers.__as_slice(crate::head::SliceSeal(())) {
    struct PrepareSlice<'a, 'd> {
      slice: HeaderSlice<'a>,
      declared: &'d mut Declared,
    }

    struct PrepareOut<'a> {
      prepared: PreparedSlice<'a>,
      host_first: Option<&'a [u8]>,
      cl_first: Option<&'a [u8]>,
    }

    impl<'a> crate::head::swar::WithScan for PrepareSlice<'a, '_> {
      type Output = PrepareOut<'a>;

      #[inline(always)]
      fn call<S: crate::head::swar::Scan>(self, scan: S) -> PrepareOut<'a> {
        use crate::head::swar;
        let mut fault = None;
        let mut fields_len = 0usize;
        let mut host_first: Option<&'a [u8]> = None;
        let mut cl_first: Option<&'a [u8]> = None;
        let declared = self.declared;
        self.slice.for_each_pair(|name, value| {
          let name_bytes = name.as_bytes();
          if fault.is_none()
            && let Err(detail) = validate_outbound_field_scan(scan, name_bytes, value)
          {
            fault = Some(detail);
          }
          fields_len = fields_len
            .saturating_add(name_bytes.len())
            .saturating_add(value.len());
          // Record `Host` and `Content-Length` inline and defer their value
          // validation until after the SIMD region exits, keeping the common
          // request/response loops completely free of out-of-line cold calls
          // and vector register spills.
          match name_bytes.len() {
            2 if swar::eq_ascii_te(name_bytes) => reduce_key_field_cold(declared, 2, value),
            4 if swar::eq_ascii_host(name_bytes) => {
              declared.host_lines = declared.host_lines.saturating_add(1);
              if declared.host_lines == 1 {
                host_first = Some(value);
              }
            }
            6 if swar::eq_ascii_expect(name_bytes) => reduce_key_field_cold(declared, 6, value),
            7 if swar::eq_ascii_upgrade(name_bytes) => reduce_key_field_cold(declared, 7, value),
            10 if swar::eq_ascii_connection(name_bytes) => match value.len() {
              5 if swar::eq_ascii_close(value) => declared.close = true,
              10 if swar::eq_ascii_keep_alive(value) => {}
              _ => reduce_connection(declared, value),
            },
            14 if swar::eq_ascii_content_length(name_bytes) => {
              declared.content_length_lines = declared.content_length_lines.saturating_add(1);
              if declared.content_length_lines == 1 {
                cl_first = Some(value);
              } else {
                declared.length_not_single = true;
              }
            }
            17 if swar::eq_ascii_transfer_encoding(name_bytes) => {
              reduce_key_field_cold(declared, 17, value);
            }
            _ => {}
          }
        });
        // Each field line adds `: ` (2 B) and `\r\n` (2 B) = 4 B of framing.
        fields_len = fields_len.saturating_add(self.slice.count().saturating_mul(4));
        PrepareOut {
          prepared: PreparedSlice {
            slice: self.slice,
            fault,
            fields_len,
          },
          host_first,
          cl_first,
        }
      }
    }

    let out = if slice.count() <= 2 {
      crate::head::swar::dispatch_baseline(PrepareSlice {
        slice,
        declared: &mut declared,
      })
    } else {
      crate::head::swar::dispatch(PrepareSlice {
        slice,
        declared: &mut declared,
      })
    };
    if declared.host_lines == 1
      && let Some(host_val) = out.host_first
    {
      declared.host_invalid = !host_value_is_valid(crate::head::swar::trim_ows_fast(host_val));
    }
    if declared.content_length_lines == 1
      && let Some(cl_val) = out.cl_first
    {
      match parse_content_length(crate::head::swar::trim_ows_fast(cl_val)) {
        Ok(length) => declared.length = Some(length),
        Err(_) => declared.length_not_single = true,
      }
    }
    Some(out.prepared)
  } else {
    headers.for_each(&mut |name, value| {
      let name = name.as_bytes();
      declared.digest.mix(name, value);
      reduce_field(&mut declared, name, value);
    })?;
    None
  };
  finalize_declared(&mut declared)?;
  Ok(Prepared { declared, slice })
}

/// Encodes a request head from `prepared`, taking the single-pass slice path
/// when available and falling back to digested two-pass encoding otherwise.
#[inline]
pub(super) fn encode_prepared_request_head<H: Headers + ?Sized>(
  method: &str,
  target: &Target<'_>,
  headers: &H,
  prepared: &Prepared<'_>,
  out: &mut [u8],
) -> Result<usize, Error> {
  match prepared.slice {
    Some(slice) => encode_request_head_slice(method, target, slice, out),
    None => encode_request_head(method, target, headers, prepared.declared.digest, out),
  }
}

/// Encodes a response head from `prepared`, taking the single-pass slice path
/// when available and falling back to digested two-pass encoding otherwise.
#[inline]
pub(super) fn encode_prepared_status_head<H: Headers + ?Sized>(
  code: u16,
  reason: &[u8],
  headers: &H,
  prepared: &Prepared<'_>,
  out: &mut [u8],
) -> Result<usize, Error> {
  match prepared.slice {
    Some(slice) => encode_status_head_slice(code, reason, slice, out),
    None => encode_status_head(code, reason, headers, prepared.declared.digest, out),
  }
}

/// RFC 9110 §10.1.1's sender rule, applied to a section already reduced: "A
/// client MUST NOT generate a 100-continue expectation in a request that does
/// not include content."
///
/// Shared by every outbound request path for the same reason [`requires_host`]
/// is — all three write requests, so all three owe the rule. The two Tunnel
/// paths pass `false`: RFC 9110 §9.3.6 gives CONNECT no content and this core's
/// upgrade request carries none either, so on those paths the expectation asks
/// for a `100 Continue` that nothing would follow.
///
/// A rule about the BARE expectation, because that is the only one §10.1.1
/// defines — `declared` never records a parameterised member as one.
pub(super) fn continue_needs_content(declared: &Declared, has_content: bool) -> Result<(), Error> {
  if declared.expects_continue() && !has_content {
    return Err(Error::InvalidState(CONTINUE_NEEDS_CONTENT));
  }
  Ok(())
}

/// RFC 9112 §7.4's two sender MUSTs on `TE`, the second of them RFC 9110
/// §10.1.4's as well, applied to a section already reduced. Each constant's own
/// doc quotes the sentence it refuses under.
///
/// Shared by every outbound request path for the same reason [`requires_host`]
/// is — all three write requests, so all three owe both rules — and neither
/// Tunnel path is exempt. §7.4 states the first over a client and §10.1.4 the
/// second over a sender of the field, and neither names a method or a mode: the
/// `TE` an upgrade offer or a CONNECT carries reaches the next hop as any
/// request's does, and an intermediary forwarding it is the hazard the option
/// exists to prevent.
///
/// The member first: a `TE` naming `chunked` is wrong whatever travels beside
/// it, while the connection option is a fact about the `Connection` field beside
/// it. And every path applies the two ahead of [`requires_host`] and
/// [`continue_needs_content`], so of the rules the three paths share, a section
/// breaking several is told the same one first on each.
pub(super) fn te_sender_rules(declared: &Declared) -> Result<(), Error> {
  if declared.te.names_chunked() {
    return Err(Error::InvalidState(TE_FIELD_NAMES_NO_CHUNKED));
  }
  if declared.te_field && !declared.connection_te {
    return Err(Error::InvalidState(TE_FIELD_NEEDS_TE_OPTION));
  }
  Ok(())
}

/// The refusal a `TE` value earns, named for the rule it breaks.
///
/// A value that is no `#t-codings` at all shares [`FIELD_STATES_ITS_GRAMMAR`]
/// with every other field the `declared` walk interprets. The four rules RFC
/// 9110 holds a sender to beyond that production each have a name of their
/// own. [`TeError`] is `#[non_exhaustive]`, so a fault a later `http-semantics`
/// adds lands on the shared name: still a refusal, since a value this core
/// cannot show a sender may write is one it does not write.
const fn te_refusal(fault: TeError) -> &'static str {
  match fault {
    TeError::BadWhitespace => TE_PARAMETER_HAS_NO_BWS,
    TeError::TrailersNotBare => TE_TRAILERS_STANDS_ALONE,
    TeError::NotAQvalue => TE_WEIGHT_IS_A_QVALUE,
    TeError::WeightNotLast => TE_WEIGHT_COMES_LAST,
    _ => FIELD_STATES_ITS_GRAMMAR,
  }
}

/// ALL THREE of RFC 9112 §3.2's `Host` MUSTs, applied to a section already
/// reduced.
///
/// Shared by every outbound request path rather than restated in each: General's
/// [`open_request`](Connection::open_request) and Tunnel's `open_upgrade` /
/// `open_connect` all write `HTTP/1.1` requests, so all three owe the same
/// field under the same three rules.
///
// gate-exempt: validate::host_value_is_valid — names where the value question
// was already answered; this function only reads the resulting
// `declared.host_invalid` flag, it does not call the predicate itself.
/// The rules are the receive side's, in the order §3.2 states them and with the
/// scopes it gives them — a MISSING `Host` is a fault of "any HTTP/1.1 request
/// message" and the other two of "any request message". Every request this core
/// writes is an HTTP/1.1 one, so all three bind here unconditionally, and the
/// value question goes through `validate::host_value_is_valid` rather than
/// through a second reading of the grammar.
pub(super) fn requires_host(declared: &Declared) -> Result<(), Error> {
  match declared.host_lines {
    0 => Err(Error::InvalidState(REQUEST_NEEDS_HOST)),
    1 if declared.host_invalid => Err(Error::InvalidState(HOST_NOT_AUTHORITY)),
    1 => Ok(()),
    _ => Err(Error::InvalidState(ONE_HOST_LINE)),
  }
}

/// Whether a head announces octets after it — a `Content-Length` that is not
/// zero, which is the only thing a message with no body may still carry
/// (RFC 9110 §8.6 makes `Content-Length: 0` the way to say "no body").
pub(super) fn announces_octets(declared: &Declared) -> bool {
  !matches!(declared.length, None | Some(0))
}

/// Whether a response head and its body plan state that the connection ends.
///
/// TWO spellings of one fact, and this is the only place they are read as one:
/// RFC 9112 §9.6's `close` connection option, and §6.3 item 8's close-delimited
/// framing, which §9.3 makes non-persistent by construction ("all messages on a
/// connection need to have a self-defined message length"). Factored out so the
/// gate that REQUIRES the statement and the call that acts on it cannot come to
/// disagree about what counts as making it.
fn states_close(declared: &Declared, plan: BodyPlan) -> bool {
  declared.close || matches!(plan, BodyPlan::CloseDelimited)
}

/// Checks that a RESPONSE head and the body plan under it frame the same
/// message, in RFC 9112 §6.3's order of precedence — and, before any of that,
/// that a response to a body this end REFUSED states the close it implies.
fn check_response_framing(
  code: u16,
  plan: BodyPlan,
  exchange: &Exchange,
  declared: &Declared,
  refused: bool,
) -> Result<(), Error> {
  // Ahead of every framing rule, because it is not one: a body this end refused
  // to read leaves the connection non-persistent whatever the status, so the
  // response has to say so. See `REFUSED_BODY_NEEDS_CLOSE`. The parameter is
  // what makes the arity force any future final-response encoder to supply it,
  // and `states_close` is the ONE reader of what "states close" means, shared
  // with the call that actually signals it.
  if refused && !states_close(declared, plan) {
    return Err(Error::InvalidState(REFUSED_BODY_NEEDS_CLOSE));
  }
  // RFC 9112 §6.1, ahead of §6.3's list because it is not a question about where
  // this body ends: "A server MUST NOT send a response containing
  // Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or
  // later minor revisions)". The coding was added in 1.1, and §6.1 states the
  // assumption behind the rule — an implementation "advertising only HTTP/1.0
  // support will not understand how to process transfer-encoded content", so it
  // would read the chunk framing as content and the message would never end
  // where this core said it did.
  //
  // The MUST NOT names the FIELD, so the head is refused even where items 1-2
  // make the recipient ignore it (a 304's fields describe a representation), and
  // the PLAN is refused with it: a chunked body under a head that could not have
  // announced one is the same message by another route. What a 1.0 peer CAN be
  // answered with is item 6's counted body or item 8's close-delimited one.
  if matches!(exchange.version, Version::Http10)
    && (declared.transfer_encoding > 0 || matches!(plan, BodyPlan::Chunked))
  {
    return Err(Error::InvalidState(TE_NEEDS_HTTP_11));
  }
  // Items 1-2, before any framing field is consulted — the same order the
  // receive side applies them in, for the same reason: reading the fields first
  // and applying the status rule afterwards is how a body nobody expects gets
  // attributed to the next message (§11.1).
  let bodiless = exchange.method_head
    || matches!(code, 100..=199 | 204 | 304)
    // General mode never opens a CONNECT exchange — both ends refuse one — so
    // this arm states item 2's rule rather than serving it.
    || (exchange.connect && matches!(code, 200..=299));
  if bodiless {
    if !matches!(plan, BodyPlan::None) {
      return Err(Error::InvalidState(BODILESS_TAKES_NO_BODY));
    }
    // RFC 9112 §6.1 and RFC 9110 §8.6 name 1xx and 204 specifically: a server
    // MUST NOT send either framing field there. For a HEAD response or a 304 the
    // fields describe the body a different request would have received, and item
    // 1 makes the recipient ignore them — so they are the caller's to state.
    if matches!(code, 100..=199 | 204)
      && (declared.transfer_encoding > 0 || declared.content_length_lines > 0)
    {
      return Err(Error::InvalidState(BODILESS_STATUS_FRAMING));
    }
    // Item 1 lets the RECIPIENT ignore these fields; it does not license the
    // SENDER to write anything into them. Two sender rules bind whatever the
    // status is, and both are unconditional:
    //
    // - RFC 9112 §6.2: "A sender MUST NOT send a Content-Length header field in
    //   any message that contains a Transfer-Encoding header field." *Any*
    //   message — item 1 carves out no exception, and the pair is the §11.2
    //   smuggling primitive whether or not this end means a body by it.
    // - RFC 9110 §8.6 spells `Content-Length = 1*DIGIT`, so a length this core
    //   cannot read as one agreed value is one two recipients may read
    //   differently — the same reason `check_framing` refuses it below.
    //
    // What stays legal is item 1's own case: a SINGLE well-formed
    // `Content-Length` on a HEAD response or a 304, which is exactly the field
    // describing the body a GET would have received.
    if declared.transfer_encoding > 0 && declared.content_length_lines > 0 {
      return Err(Error::InvalidState(BOTH_FRAMINGS));
    }
    return Ok(());
  }
  check_framing(plan, declared, false)
}

/// Checks that a head's framing fields announce the body its sender is about to
/// write.
///
/// `request` selects the rules the two directions do not share, and both of them
/// are RFC 9112 §6.3's split over the same absence. With neither framing field a
/// REQUEST has no body (item 7, and the note under item 8 that a request is
/// never close-delimited), so [`BodyPlan::None`] is what that head means and
/// [`BodyPlan::CloseDelimited`] is a message no server would read; a RESPONSE
/// with neither is delimited by the connection closing (item 8), which a
/// connection that stays open is not about to do — so a response either says
/// what it is sending or says it is item 8's.
fn check_framing(plan: BodyPlan, declared: &Declared, request: bool) -> Result<(), Error> {
  match plan {
    BodyPlan::Chunked => {
      if declared.transfer_encoding == 0 {
        return Err(Error::InvalidState(CHUNKED_UNANNOUNCED));
      }
      // §6.3 item 3: the recipient would resolve the disagreement by ignoring
      // the length, and a recipient BEHIND it might not.
      if declared.content_length_lines > 0 {
        return Err(Error::InvalidState(BOTH_FRAMINGS));
      }
      // What the list SAYS, not merely that there is one — and read more
      // strictly than the receive side reads a peer's. A recipient tolerates
      // `gzip, chunked` because item 4 ¶1 still tells it where the body ends
      // (`Codings::ChunkedUndecodable`); a SENDER that wrote it would be naming a
      // coding it never applied, and this core applies exactly one. So only a
      // lone, final, unparameterized `chunked` — `Codings::Chunked` — describes
      // the octets `send_body` is about to write; anything else would have the
      // peer decoding chunk framing as gzip, or reading the framing as payload
      // and never finding the message's end (§11.1, §11.2).
      if !matches!(declared.codings.verdict(), Codings::Chunked) {
        return Err(Error::InvalidState(CHUNKED_DECLARATION));
      }
    }
    BodyPlan::ContentLength(expected) => {
      if declared.transfer_encoding > 0 {
        return Err(Error::InvalidState(if declared.content_length_lines > 0 {
          BOTH_FRAMINGS
        } else {
          TE_WITHOUT_CHUNKED
        }));
      }
      if declared.length != Some(expected) {
        return Err(Error::InvalidState(if declared.length.is_none() {
          UNFRAMED_RESPONSE
        } else {
          LENGTH_DISAGREES
        }));
      }
    }
    BodyPlan::CloseDelimited => {
      // The note under item 8: with neither field a REQUEST ends at its head
      // (item 7), so a close-delimited one is a message no recipient reads that
      // way — and this end could not deliver it either, since the close would
      // have to come before the response it is waiting for.
      if request {
        return Err(Error::InvalidState(REQUEST_IS_NEVER_CLOSE_DELIMITED));
      }
      // Item 8 is the list's "otherwise", so the ABSENCE of both fields is the
      // declaration and there is nothing to require. Either field would frame
      // the message somewhere the close is not — at a count this core never
      // writes down to, or by a coding it is not applying — and the peer would
      // end it there (§11.1).
      if declared.transfer_encoding > 0 || declared.content_length_lines > 0 {
        return Err(Error::InvalidState(CLOSE_DELIMITED_IS_UNFRAMED));
      }
    }
    BodyPlan::None => {
      if declared.transfer_encoding > 0 {
        return Err(Error::InvalidState(TE_WITHOUT_CHUNKED));
      }
      match declared.length {
        Some(0) => {}
        // Item 7: a request with no framing field at all has no body, which is
        // exactly what this plan says.
        None if request => {}
        None => return Err(Error::InvalidState(UNFRAMED_RESPONSE)),
        Some(_) => return Err(Error::InvalidState(LENGTH_DISAGREES)),
      }
    }
  }
  Ok(())
}

/// The exact size of the `chunk-size CRLF` line for `size` octets.
///
/// Asked of the encoder that writes the line rather than computed a second time
/// here: a zero-length destination cannot take a byte, so `two_pass`'s sizing
/// pass answers with the exact `need` and nothing moves. A length calculation
/// kept in step with a writer by hand is the drift `head::encode` is built to
/// rule out, and this keeps that property while letting a whole chunk be sized
/// before any part of it is written.
fn chunk_size_line(size: u64) -> Result<usize, Error> {
  match encode_chunk_header(size, &mut []) {
    // A chunk line is never empty, so the sizing pass is always what answers.
    Ok(written) => Ok(written),
    Err(Error::BufferTooSmall { need, .. }) => Ok(need),
    Err(other) => Err(other),
  }
}

/// Copies `bytes` into `out` at `at`, returning where the next write goes.
/// `None` when they do not fit, in which case nothing was written.
fn put(out: &mut [u8], at: usize, bytes: &[u8]) -> Option<usize> {
  let end = at.checked_add(bytes.len())?;
  let destination = out.get_mut(at..end)?;
  if destination.len() != bytes.len() {
    return None;
  }
  destination.copy_from_slice(bytes);
  Some(end)
}

/// A caller's field section with the `close` connection option after it.
///
/// The injection is done as a [`Headers`] supplier rather than by writing bytes
/// after the head: the option has to be INSIDE the field
/// section, and going through the same encoder is what keeps it validated,
/// measured, and written exactly like every other field.
///
/// `H` carries no [`Headers`] bound here: the representation is one reference,
/// which needs nothing of the supplier. The bound belongs to the impl below,
/// which is what walks it. `?Sized` is a different matter and stays — it is
/// structural, since the supplier being wrapped is the unsized slice
/// `[(&str, &[u8])]`.
struct WithClose<'h, H: ?Sized> {
  /// The caller's own section, written first.
  inner: &'h H,
}

impl<H: Headers + ?Sized> Headers for WithClose<'_, H> {
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), Error> {
    let mut theirs = false;
    self.inner.for_each(&mut |name, value| {
      theirs |= eq_ignore_ascii(name.as_bytes(), CONNECTION);
      f(name, value);
    })?;
    // Refused rather than folded — see `CALLER_STATED_CONNECTION`. The fault is
    // found in the encoder's SIZING pass, which runs before any byte is written,
    // so the caller's buffer is untouched.
    if theirs {
      return Err(Error::InvalidState(CALLER_STATED_CONNECTION));
    }
    f(CONNECTION, CLOSE);
    Ok(())
  }
}
