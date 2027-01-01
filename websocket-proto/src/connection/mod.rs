//! The transport-blind WebSocket connection state machine (RFC 6455 §5–§8).
//!
//! One [`Connection`] serves any reliable byte stream — an HTTP/1.1-upgraded
//! TCP socket, an HTTP/2 stream (RFC 8441), or an HTTP/3 stream (RFC 9220) —
//! because those transports change only the opening handshake. Construct it
//! from the handshake's [`Negotiated`] plus a
//! [`ConnectionConfig`] and a [`role::Role`] value.
//!
//! Receive: feed transport bytes to [`Connection::handle`]; the returned
//! [`Events`] cursor is a lending iterator whose
//! events borrow the cursor and are valid only until the next `next()` call.
//! Uncompressed payloads are
//! unmasked **in place** and the chunks point straight into the input —
//! receive state is O(1) in message size (the inflate path under the
//! `deflate` feature is the one exception: it inflates each frame run into a
//! buffer that the next run clears, so it holds one run's output at a time, and
//! `max_message_size` caps what a message inflates to in all).
//! Send: the `encode_*` methods serialize straight into your buffer (clients
//! mask on the copy with a fresh key per frame); only protocol-generated
//! frames (pong echoes, close) are queued internally and drained via
//! [`Connection::poll_transmit`].
//!
//! Protocol violations are not `Err`s: the machine queues the prescribed
//! close frame, becomes terminal, and yields a final
//! `Closed` event with `clean == false`; keep draining
//! [`Connection::poll_transmit`] and then drop the transport.
//!
//! [`role::Role`]: crate::connection::role::Role
//! [`Events`]: crate::connection::Events

mod events;
mod recv;
pub mod role;
mod send;

pub use events::{
  CloseReceived, Closed, ControlPayload, Event, MessageKind, MessageStart, TextChunk,
};
pub use recv::{Events, HandleError};
pub use send::{EncodeError, EncodedHeader, FragmentKind, HeadroomTooSmallDetail};

use crate::{negotiation::Negotiated, time::Instant};
use role::Role;

/// Connection limits and behavior knobs.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ConnectionConfig {
  max_frame_payload: u64,
  max_message_size: u64,
  /// Optional keepalive ping interval. `None` disables keepalive.
  keepalive: Option<core::time::Duration>,
  /// Close-handshake timeout (default 10 s).
  close_timeout: core::time::Duration,
}

impl Default for ConnectionConfig {
  fn default() -> Self {
    Self {
      max_frame_payload: 16 * 1024 * 1024,
      max_message_size: 64 * 1024 * 1024,
      keepalive: None,
      close_timeout: core::time::Duration::from_secs(10),
    }
  }
}

impl ConnectionConfig {
  /// The defaults: 16 MiB frames, 64 MiB messages, no keepalive, 10 s close timeout.
  pub fn new() -> Self {
    Self::default()
  }

  /// Caps a single frame's payload length (exceeding ⇒ close 1009).
  #[must_use]
  pub const fn with_max_frame_payload(mut self, max: u64) -> Self {
    self.max_frame_payload = max;
    self
  }

  /// Caps a whole message's accumulated size (exceeding ⇒ close 1009).
  #[must_use]
  pub const fn with_max_message_size(mut self, max: u64) -> Self {
    self.max_message_size = max;
    self
  }

  /// Sets the keepalive ping interval (`None` disables keepalive).
  #[must_use]
  pub const fn with_keepalive(mut self, interval: Option<core::time::Duration>) -> Self {
    self.keepalive = interval;
    self
  }

  /// Sets the close-handshake timeout.
  #[must_use]
  pub const fn with_close_timeout(mut self, timeout: core::time::Duration) -> Self {
    self.close_timeout = timeout;
    self
  }

  /// The frame-payload cap.
  #[inline(always)]
  pub const fn max_frame_payload(&self) -> u64 {
    self.max_frame_payload
  }

  /// The message-size cap.
  #[inline(always)]
  pub const fn max_message_size(&self) -> u64 {
    self.max_message_size
  }

  /// The keepalive interval, if configured.
  #[inline(always)]
  pub const fn keepalive(&self) -> Option<core::time::Duration> {
    self.keepalive
  }

  /// The close-handshake timeout.
  #[inline(always)]
  pub const fn close_timeout(&self) -> core::time::Duration {
    self.close_timeout
  }
}

/// The WebSocket connection state machine. `I` is the caller's monotonic
/// clock; `Ro` is the [`role`] (client or server), fixed at the type level.
///
/// `Debug` prints the lifecycle, the frame and message states with their
/// lengths, counts and flags, and whether a close deadline is armed. It prints
/// no buffer, no masking key, no carried character and no payload: they are
/// the peer's bytes.
pub struct Connection<I, Ro> {
  pub(crate) role: Ro,
  pub(crate) config: ConnectionConfig,
  #[cfg(feature = "deflate")]
  pub(crate) deflate: Option<crate::negotiation::DeflateParams>,
  pub(crate) recv: recv::RecvState,
  pub(crate) send: send::SendState,
  pub(crate) lifecycle: Lifecycle,
  /// Deadline after which `handle_timeout` declares the close unclean
  /// (armed when the close frame drains in `poll_transmit`).
  pub(crate) close_deadline: Option<I>,
  /// Next instant at which a keepalive ping should be sent.
  pub(crate) next_keepalive: Option<I>,
  /// The latest instant any of the FOUR `now`-taking entry points has been
  /// given — `handle`, `observe`, `poll_transmit`, `handle_timeout` — over
  /// three refusal sites, because `handle` and `observe` are two names for one
  /// `feed` and share its check. See [`Connection::accept_now`] for what it is
  /// compared against and why it is an `I` rather than an `Option<I>`.
  pub(crate) last_now: I,
  pub(crate) _clock: core::marker::PhantomData<I>,
}

impl<I, Ro: core::fmt::Debug> core::fmt::Debug for Connection<I, Ro> {
  /// The role through its own `Debug`, the lifecycle, the frame and message
  /// states with their lengths, how many control bytes and owed pongs are held,
  /// the send flags and whether a close deadline is armed; never a buffer, a
  /// masking key, a carried character or a payload.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    // Exhaustive, with no `..`: a field added to `Connection`, `RecvState` or
    // `SendState` does not compile here until it is printed or this impl says
    // why it is not.
    let Self {
      role,
      config: _,
      #[cfg(feature = "deflate")]
        deflate: _,
      recv,
      send,
      lifecycle,
      close_deadline,
      next_keepalive: _,
      last_now: _,
      _clock: _,
    } = self;
    let recv::RecvState {
      frame,
      message,
      utf8: _,
      text_carry: _,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        pong_overflow: _,
      control_buf: _,
      control_len,
      #[cfg(feature = "deflate")]
        inflate: _,
      #[cfg(feature = "deflate")]
        inflate_poisoned: _,
    } = recv;
    let send::SendState {
      message: _,
      pending_close,
      pending_pong,
      pongs_before_close: _,
      close_sent,
      queued_code: _,
      pending_ping,
      #[cfg(feature = "deflate")]
        deflate: _,
    } = send;
    f.debug_struct("Connection")
      .field("role", role)
      .field("lifecycle", lifecycle)
      .field("frame", &recv::FrameDebug(frame))
      .field("message", message)
      .field("control_len", control_len)
      .field("pong_queue_len", &recv.queued_pongs())
      .field("pending_close", &pending_close.is_some())
      .field("pending_pong", &pending_pong.is_some())
      .field("pending_ping", pending_ping)
      .field("close_sent", close_sent)
      .field("close_deadline_set", &close_deadline.is_some())
      .finish_non_exhaustive()
  }
}

/// What [`Connection::handle_timeout`] refuses.
///
/// It had no error type before the monotonicity check: every other outcome of
/// a timeout tick is an ordinary `Option<Closed>`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum TimeoutError {
  /// `now` is earlier than an instant this connection has already been given.
  /// See [`Connection::handle_timeout`].
  #[error("`now` is earlier than an instant this connection has already been given")]
  ClockWentBackwards,
}

/// The clock the budget below is taken over: a `u64` nanosecond counter, which
/// is the shape a thread-per-core driver keeps anyway (an `io_uring` timeout is
/// a `__kernel_timespec`, not an opaque handle). Taking the bound over a clock
/// THIS crate defines is the whole point of the newtype — the size of
/// [`std::time::Instant`] is the platform's business and differs between
/// targets, so a budget written against it would move underneath this crate
/// without anything here changing, and would not exist at all on the bare tier
/// where the assertion matters most.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Nanos(u64);

impl Instant for Nanos {
  fn checked_add_duration(self, dur: core::time::Duration) -> Option<Self> {
    u64::try_from(dur.as_nanos())
      .ok()
      .and_then(|nanos| self.0.checked_add(nanos))
      .map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
    self
      .0
      .checked_sub(earlier.0)
      .map(core::time::Duration::from_nanos)
  }
}

/// `size_of::<Connection<Nanos, Server>>()` as MEASURED, per storage tier.
///
/// A driver that keeps one `Connection` per accepted socket — a thread-per-core
/// `io_uring` server with a preallocated slab, say — multiplies this number by
/// its connection count and pays it as resident memory before a single byte
/// arrives. That makes the size a published property of the crate rather than
/// an implementation detail, and a published property with no gate is one that
/// drifts. This is the gate, and it is `const`, so it is evaluated by every
/// `cargo check` on every tier and every target rather than by a test somebody
/// has to run.
///
/// The value is the measurement and NOT a round number above it. A budget with
/// slack in it only fails once the struct has already grown past what anyone
/// measured, which is exactly the growth it exists to report; a budget equal to
/// the measurement fails on the first byte and names the field that added it.
/// Widening it is therefore a deliberate edit with a new measurement beside it,
/// which is the review this number should get.
///
/// Measured 2026-09-04 on aarch64-apple-darwin (64-bit `usize`), with a probe
/// binary outside the workspace that depends on this crate by path and prints
/// `core::mem::size_of::<Connection<Nanos, Server>>()`:
///
/// ```text
/// cargo run --quiet --no-default-features          # 536 at 8c222ec → 544
/// cargo run --quiet --features std                 # 568 at 8c222ec → 576
/// cargo run --quiet --features alloc               # 568 at 8c222ec → 576
/// cargo run --quiet --features no-atomic           # 568 at 8c222ec → 576
/// cargo run --quiet --features alloc,deflate       # 592 at 8c222ec → 600
/// ```
///
/// The last column includes `SendState::pongs_before_close`, the `u8` that
/// makes the two outbound slots drain in queue-time order. MEASURED, because
/// the guess would have been wrong in both directions: it costs **nothing** on
/// the bare and heap tiers, where it lands in existing padding, and **8 bytes**
/// with `deflate`, where it does not.
///
/// **Net +8 bytes on the bare and heap tiers, +8 with `deflate`** — `last_now`
/// on the first two, and `last_now` plus the queue-order byte on the third,
/// where padding stops absorbing them. On the bare tier every one of them is
/// `last_now` — the monotonicity
/// check's stored instant, an `I` rather than an `Option<I>` precisely so it is
/// eight and not sixteen (see [`accept_now`](Connection::accept_now)). With
/// `deflate` even that lands in existing padding and the number does not move.
///
/// Observation ([`Connection::observe`]) added two `bool`s to this struct's
/// interior — `MessageState::InMessage::skipped` and, under `deflate`,
/// `RecvState::inflate_poisoned` — and **re-measured at 544 / 576 / 600, all
/// three unmoved**: both land in padding the enum and the struct already had.
/// Re-measured rather than assumed, with the same probe, because that is the
/// only way this doc's numbers stay measurements. The mode itself is a cursor
/// field and is not in this struct at all.
///
/// An earlier revision of this work was 128 bytes smaller, by merging
/// `SendState`'s close slot and `RecvState`'s pong slot into one tagged slot.
/// **That merge was a conformance defect and is reverted**: RFC 6455 §5.5.2
/// (line 2042 of `.rfc-cache/rfc6455.txt`) owes a Pong until a Close is
/// RECEIVED, so the machine has to hold a queued close and an owed pong at the
/// same time, and one slot cannot. The two buffers are back where `8c222ec` had
/// them. A smaller `Connection` does not license a nonconformance — the
/// derivation is on [`poll_transmit`](Connection::poll_transmit).
///
/// The budget caught the `last_now` growth rather than a reviewer: adding the
/// field reddened `cargo check` with `error[E0080]: evaluation panicked` before
/// a test was written, which is the gate working.
///
/// # What this bound does NOT say
///
/// It is taken at ONE instantiation: `Connection<Nanos, Server>` — an 8-byte
/// `Copy + Ord` clock and a zero-sized role. It is **not** a bound on
/// `Connection<I, Ro>` for a caller's own `I` and `Ro`, and it cannot be: the
/// struct holds three `I`-shaped fields (`close_deadline` and `next_keepalive`
/// as `Option<I>`, `last_now` as `I`) plus the role by value, so a caller
/// substituting a wider instant or a `Client<R>` whose `R` carries an RNG pays
/// for them on top and this assertion says nothing about it.
///
/// MEASURED rather than reasoned, because the reasoning was wrong the first
/// time: with a 16-byte clock newtype the bare tier is **568**, not the 448 a
/// field-by-field count predicted. The two `Option<I>` and the `I` grow by 8
/// each, and none of the 24 lands in padding.
///
/// The three tiers are three numbers because they are three structs: the heap
/// tiers add `RecvState::pong_overflow` (a `VecDeque`, 32 bytes), and `deflate`
/// adds the two boxed codec handles and the negotiated parameters on top. A
/// 32-bit target (`thumbv6m-none-eabi`) lands strictly under every one of them —
/// `control_len` and the `VecDeque`'s three fields are `usize` — so `<=` is the
/// right comparison and the bare-tier check still bites where it is checked.
#[cfg(not(any(
  feature = "alloc",
  feature = "std",
  feature = "no-atomic",
  feature = "deflate"
)))]
const CONNECTION_SIZE_BUDGET: usize = 544;

#[cfg(all(
  not(feature = "deflate"),
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
const CONNECTION_SIZE_BUDGET: usize = 576;

#[cfg(feature = "deflate")]
const CONNECTION_SIZE_BUDGET: usize = 600;

const _: () =
  assert!(core::mem::size_of::<Connection<Nanos, role::Server>>() <= CONNECTION_SIZE_BUDGET);

/// Connection lifecycle (close handshake per RFC 6455 §7).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Lifecycle {
  /// Open for data both ways.
  Open,
  /// We sent (queued) a close; awaiting the peer's echo.
  CloseSent,
  /// Terminal: close exchange finished (the peer's close makes the
  /// connection terminal at once — the echo is queued for `poll_transmit`)
  /// or the connection failed.
  Terminal,
}

/// Access to the role. It needs no bound on `I` or `Ro`, so it is as generic as
/// the struct: [`role::Server`] is a unit role and has nothing to reach through
/// it, and [`role::Client`] is the one with state, the RNG.
impl<I, Ro> Connection<I, Ro> {
  /// The role this connection was built with.
  pub const fn role(&self) -> &Ro {
    &self.role
  }

  /// The role, mutably. For a client it reaches the RNG that draws the mask
  /// keys, through [`Client::rng_mut`](role::Client::rng_mut), whose doc says
  /// what sharing that stream requires.
  pub fn role_mut(&mut self) -> &mut Ro {
    &mut self.role
  }

  /// Ends the connection and gives its role back.
  ///
  /// **Output still queued is discarded**: a Close, a Pong owed to the peer or
  /// a keepalive Ping that has not left yet goes with the rest of the
  /// connection's state. Drain [`poll_transmit`](Connection::poll_transmit)
  /// first, until it returns `Ok(None)`, and write what it hands back.
  ///
  /// A client's role carries its RNG, still at the point the last mask key left
  /// it, so [`Client::into_rng`](role::Client::into_rng) of the returned role
  /// continues the same stream.
  pub fn into_role(self) -> Ro {
    self.role
  }
}

impl<I, Ro> Connection<I, Ro>
where
  I: Instant,
  Ro: Role,
{
  /// Builds a connection from a completed handshake. `now` seeds keepalive
  /// timer if configured.
  ///
  /// Bounded on [`Role`] deliberately (like `HashMap::with_hasher`): the
  /// constructor establishes what a valid connection role is, and because all
  /// fields of `Connection` are crate-private, keeping the bound here lets
  /// role-independent methods below drop `Ro: Role` without exposing a way for
  /// external crates to construct a connection with a foreign marker.
  pub fn new(negotiated: &Negotiated, config: ConnectionConfig, role: Ro, now: I) -> Self {
    let next_keepalive = config.keepalive.and_then(|d| now.checked_add_duration(d));
    #[cfg(not(feature = "deflate"))]
    let _ = negotiated;
    Self {
      role,
      config,
      #[cfg(feature = "deflate")]
      deflate: negotiated.deflate(),
      recv: recv::RecvState::new(),
      send: send::SendState::new(),
      lifecycle: Lifecycle::Open,
      close_deadline: None,
      next_keepalive,
      last_now: now,
      _clock: core::marker::PhantomData,
    }
  }
}

impl<I, Ro> Connection<I, Ro>
where
  I: Instant,
{
  /// True once the connection is terminal (cleanly closed or failed):
  /// `handle` refuses further input and the transport can be dropped after
  /// a final [`poll_transmit`](Connection::poll_transmit) drain.
  pub const fn is_terminal(&self) -> bool {
    matches!(self.lifecycle, Lifecycle::Terminal)
  }

  /// True once this endpoint's Close frame has been handed to
  /// [`poll_transmit`](Connection::poll_transmit)'s caller.
  ///
  /// It says the Close LEFT this crate, not that it reached the wire — that
  /// second fact belongs to whoever owns the transport, and only that owner
  /// can know it. The distinction is why this is public: a driver that
  /// coalesces `poll_transmit` output into wire batches has to know which
  /// batch the Close is in, and the alternative — reading its own "a close is
  /// owed" flag — labels the NEXT batch too, because that flag is still set
  /// while the Close sits unflushed. §5.5.1 (line 2023 of
  /// `.rfc-cache/rfc6455.txt`) is what makes a wrong answer a protocol
  /// violation rather than a bookkeeping slip: after both sending and
  /// receiving a Close the connection is closed and nothing more may go out,
  /// so a batch mislabelled as the one carrying the Close is a frame written
  /// past the completed handshake.
  ///
  /// Compare [`is_terminal`](Connection::is_terminal), which answers about the
  /// close EXCHANGE: this flips when OUR Close drains, that flips when the
  /// peer's Close arrives (or the connection fails). Both true is the
  /// completed handshake; this one alone is `CloseSent` with the frame
  /// drained.
  pub const fn close_sent(&self) -> bool {
    self.send.close_sent
  }

  /// Returns the next deadline the caller must arrange to fire
  /// [`handle_timeout`](Connection::handle_timeout) at. Returns `None` when
  /// no timers are armed. It takes no `now`, so it never refuses.
  ///
  /// **The deadline it returns may be OLDER than the last instant this
  /// connection was given**, and that is not a bug in either method: a deadline
  /// is armed from the `now` of the call that armed it, while `last_now`
  /// advances on every `handle` / `observe` / `poll_transmit` /
  /// `handle_timeout`. A keepalive armed at `t+5` is already stale once a
  /// `poll_transmit(t+20)` has gone by.
  ///
  /// So this value is a *when to wake up*, not a *what to pass*. Arrange the
  /// timer for it, and then call `handle_timeout` with a **fresh** reading of
  /// your clock. Handing this value straight back is a rewind, and
  /// `handle_timeout` refuses it with
  /// [`TimeoutError::ClockWentBackwards`].
  pub fn poll_timeout(&self) -> Option<I> {
    let keepalive = if matches!(self.lifecycle, Lifecycle::Open) {
      self.next_keepalive
    } else {
      None
    };
    let close = if matches!(self.lifecycle, Lifecycle::CloseSent) {
      self.close_deadline
    } else {
      None
    };
    match (keepalive, close) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (Some(a), None) => Some(a),
      (None, Some(b)) => Some(b),
      (None, None) => None,
    }
  }

  /// Accepts `now` as this connection's current instant, recording it, or
  /// answers `false` because it is EARLIER than one already seen.
  ///
  /// This is the crate's whole monotonicity check, in one place, and three
  /// things about it are deliberate.
  ///
  /// **Equal is accepted.** Only a strictly earlier instant is refused. A
  /// driver that reads its clock once per wakeup and hands the same instant to
  /// `handle`, `observe`, `poll_transmit` and `handle_timeout` in one batch is
  /// the shape this crate is written for, and every call in that batch must
  /// succeed.
  ///
  /// **It RETURNS by default — and panics under `assert-contracts` — with the
  /// decision in one flag rather than three call sites.** FOUR entry points
  /// take a `now` and three sites refuse one: `handle` and `observe` are two
  /// names for one `feed`, so they share a single check, and
  /// `poll_transmit` and `handle_timeout` have their own. All three refusals go through
  /// [`contract_violation`](crate::contract::contract_violation), which hands
  /// the error back — or, under the `assert-contracts` feature, panics naming
  /// this contract. A clock that goes backwards is a bug in the caller's
  /// timekeeping, and whether that should kill the process or be logged and
  /// retried is the driver's; the crate's job is to make the fact reachable
  /// instead of absorbing it, which is what it did before this check —
  /// `handle(now)` with a rewound `now` simply made deadlines fire late and
  /// said nothing. Note the asymmetry that module is built on: a caller's bug
  /// may panic under a flag; a PEER's bytes never may, on any flag.
  ///
  /// **The stored instant is an `I`, not an `Option<I>`.** There is no "no
  /// clock yet" state to represent: [`Connection::new`] already takes a `now`
  /// and seeds this from it, so the first call after construction compares
  /// against a real instant. An `Option` would encode a case that cannot occur
  /// and cost eight more bytes on every connection — on a crate whose size is a
  /// `const` assertion, that is not free.
  ///
  /// Refusal touches nothing: the comparison runs before the store, so a
  /// refused call leaves the connection byte-identical and is retryable with a
  /// correct instant.
  fn accept_now(&mut self, now: I) -> bool {
    if now < self.last_now {
      return false;
    }
    self.last_now = now;
    true
  }

  /// Advances the timer state to `now`. Returns `Ok(Some(Closed))` when the
  /// close-handshake timeout fires; `Ok(None)` when nothing fired or a
  /// keepalive ping was queued (drain
  /// [`poll_transmit`](Connection::poll_transmit)).
  ///
  /// # Errors
  ///
  /// [`TimeoutError::ClockWentBackwards`] when `now` is EARLIER than an instant
  /// already handed to this connection through this method,
  /// [`handle`](Connection::handle), [`observe`](Connection::observe) or
  /// [`poll_transmit`](Connection::poll_transmit) — the four entry points that
  /// take a `now`. An equal instant is fine.
  /// The refusal leaves the connection untouched, so the call can be retried
  /// with a correct instant. The rule — and the `assert-contracts` exception,
  /// under which this refusal panics rather than returning — is on
  /// [`crate::time::Instant`].
  ///
  /// Pass a FRESH `now`, not the deadline
  /// [`poll_timeout`](Connection::poll_timeout) handed you: that deadline can
  /// already be older than the last instant this connection was given, and
  /// feeding it back is a rewind this method refuses.
  pub fn handle_timeout(&mut self, now: I) -> Result<Option<Closed>, TimeoutError> {
    if !self.accept_now(now) {
      return Err(crate::contract::contract_violation(
        TimeoutError::ClockWentBackwards,
        crate::contract::CLOCK_IS_MONOTONIC,
      ));
    }
    // Close deadline check (only in CloseSent).
    if matches!(self.lifecycle, Lifecycle::CloseSent)
      && let Some(deadline) = self.close_deadline
      && now >= deadline
    {
      self.lifecycle = Lifecycle::Terminal;
      let code = self
        .send
        .queued_code
        .unwrap_or(crate::frame::CloseCode::Normal);
      return Ok(Some(Closed::new(code, false)));
    }
    // Keepalive check (only in Open).
    if matches!(self.lifecycle, Lifecycle::Open)
      && let Some(deadline) = self.next_keepalive
      && now >= deadline
    {
      self.send.pending_ping = true;
      // Re-arm.
      if let Some(interval) = self.config.keepalive {
        self.next_keepalive = now.checked_add_duration(interval);
      }
    }
    Ok(None)
  }
}

#[cfg(all(test, feature = "std"))]
pub(crate) mod tests {
  use super::{
    Connection, ConnectionConfig,
    events::{Event, MessageKind},
    role::{Client, Role, Server},
  };
  use crate::{
    frame::{FrameHeader, Opcode, mask as apply_mask},
    negotiation::Negotiated,
    time::testing::TestInstant,
  };

  /// Owned summary of one event — shared by recv and property tests.
  #[derive(Debug, PartialEq, Eq, Clone)]
  pub(crate) enum Ev {
    Start(MessageKind, bool),
    /// A `MessageStart` whose [`MessageStart::skipped`](super::MessageStart::skipped)
    /// is set. A SEPARATE variant rather than a third field, so that every
    /// existing expectation written as `Ev::Start(..)` also asserts the start
    /// was NOT skipped — a start that becomes skipped stops matching.
    SkippedStart(MessageKind, bool),
    /// [`Event::MessageAbandoned`](super::Event::MessageAbandoned).
    Abandoned,
    Text(String),
    Bin(Vec<u8>),
    End,
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    CloseRecv(u16, String),
    Closed(u16, bool),
  }

  /// Feeds `bytes` into `conn` through [`Connection::handle`] and collects
  /// every event as owned `Ev`s.
  pub(crate) fn drain(conn: &mut Connection<TestInstant, Server>, bytes: &[u8]) -> Vec<Ev> {
    let mut data = bytes.to_vec();
    let events = conn.handle(TestInstant(0), &mut data).unwrap();
    collect(events)
  }

  /// The same through [`Connection::observe`], the observation entry point.
  pub(crate) fn drain_observed(
    conn: &mut Connection<TestInstant, Server>,
    bytes: &[u8],
  ) -> Vec<Ev> {
    let mut data = bytes.to_vec();
    let events = conn.observe(TestInstant(0), &mut data).unwrap();
    collect(events)
  }

  fn collect(mut events: super::Events<'_, '_, TestInstant, Server>) -> Vec<Ev> {
    let mut out = Vec::new();
    while let Some(e) = events.next() {
      out.push(match e {
        Event::MessageStart(s) => {
          if s.skipped() {
            Ev::SkippedStart(s.kind(), s.compressed())
          } else {
            Ev::Start(s.kind(), s.compressed())
          }
        }
        Event::TextChunk(t) => Ev::Text(format!("{}{}", t.prefix(), t.body())),
        Event::BinaryChunk(b) => Ev::Bin(b.to_vec()),
        Event::MessageEnd => Ev::End,
        Event::MessageAbandoned => Ev::Abandoned,
        Event::Ping(p) => Ev::Ping(p.as_slice().to_vec()),
        Event::Pong(p) => Ev::Pong(p.as_slice().to_vec()),
        Event::CloseReceived(c) => Ev::CloseRecv(c.code().as_u16(), c.reason().to_string()),
        Event::Closed(c) => Ev::Closed(c.code().as_u16(), c.clean()),
      });
    }
    out
  }

  /// Folds adjacent Text/Bin chunks produced by split delivery.
  pub(crate) fn fold_events(events: Vec<Ev>) -> Vec<Ev> {
    let mut out: Vec<Ev> = Vec::new();
    for e in events {
      match (out.last_mut(), e) {
        (Some(Ev::Text(acc)), Ev::Text(t)) => acc.push_str(&t),
        (Some(Ev::Bin(acc)), Ev::Bin(b)) => acc.extend_from_slice(&b),
        (_, e) => out.push(e),
      }
    }
    out
  }

  /// A fresh server-role connection for testing.
  pub(crate) fn server() -> Connection<TestInstant, Server> {
    Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      TestInstant(0),
    )
  }

  /// Builds one masked frame (client→server direction) into a `Vec`.
  pub(crate) fn masked_frame(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
    masked_frame_payload(opcode, fin, payload)
  }

  /// Builds one masked frame with the given payload bytes.
  pub(crate) fn masked_frame_payload(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
    const KEY: [u8; 4] = [0x37, 0xFA, 0x21, 0x3D];
    let header = FrameHeader::new(opcode, u64::try_from(payload.len()).unwrap_or(u64::MAX))
      .with_fin(fin)
      .with_mask(Some(KEY));
    let mut out = vec![0u8; header.header_len() + payload.len()];
    let n = header.encode(&mut out).unwrap();
    out[n..].copy_from_slice(payload);
    apply_mask(&mut out[n..], KEY, 0);
    out
  }

  /// Builds one UNMASKED frame (server→client direction) into a `Vec`.
  pub(crate) fn unmasked_frame(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
    let header =
      FrameHeader::new(opcode, u64::try_from(payload.len()).unwrap_or(u64::MAX)).with_fin(fin);
    let mut out = vec![0u8; header.header_len() + payload.len()];
    let n = header.encode(&mut out).unwrap();
    out[n..].copy_from_slice(payload);
    out
  }

  /// A fresh client-role connection for testing. Its RNG, `CountingRng`, has no
  /// `Debug` impl.
  pub(crate) fn client() -> Connection<TestInstant, Client<CountingRng>> {
    Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Client::new(CountingRng(0)),
      TestInstant(0),
    )
  }

  /// Deterministic RngCore: fills with a repeating counter.
  pub(crate) struct CountingRng(pub(crate) u8);

  impl rand_core::TryRng for CountingRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
      let mut b = [0u8; 4];
      self.try_fill_bytes(&mut b)?;
      Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
      let mut b = [0u8; 8];
      self.try_fill_bytes(&mut b)?;
      Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
      for d in dest {
        *d = self.0;
        self.0 = self.0.wrapping_add(1);
      }
      Ok(())
    }
  }

  #[test]
  fn roles_declare_masking_direction() {
    const { assert!(!<Client<CountingRng> as Role>::EXPECT_MASKED_INBOUND) };
    const { assert!(<Server as Role>::EXPECT_MASKED_INBOUND) };

    let mut client = Client::new(CountingRng(0));
    assert_eq!(client.next_mask(), Some([0, 1, 2, 3]));
    assert_eq!(client.next_mask(), Some([4, 5, 6, 7]));
    assert_eq!(Server::new().next_mask(), None);
  }

  #[test]
  fn config_builders_and_defaults() {
    let c = ConnectionConfig::default();
    assert_eq!(c.max_frame_payload(), 16 * 1024 * 1024);
    assert_eq!(c.max_message_size(), 64 * 1024 * 1024);
    let c = ConnectionConfig::new()
      .with_max_frame_payload(10)
      .with_max_message_size(20);
    assert_eq!(c.max_frame_payload(), 10);
    assert_eq!(c.max_message_size(), 20);
  }

  #[test]
  fn connection_constructs_from_negotiated() {
    let conn: Connection<TestInstant, Server> = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      TestInstant(0),
    );
    assert!(!conn.is_terminal());
  }

  #[test]
  fn keepalive_pings_on_inbound_silence() {
    use core::time::Duration;
    let config = ConnectionConfig::new().with_keepalive(Some(Duration::from_secs(5)));
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));

    // Armed from construction.
    assert_eq!(conn.poll_timeout(), Some(TestInstant(5_000_000)));
    // Not yet due: nothing happens.
    assert!(
      conn
        .handle_timeout(TestInstant(4_999_999))
        .expect("a monotonic instant")
        .is_none()
    );
    let mut out = [0u8; 16];
    // This drain used to be spelled `TestInstant(0)` — a REWIND, since the tick
    // above already handed the connection 4_999_999. It was incidental rather
    // than deliberate: what the line asserts is that nothing is queued yet, and
    // no instant it could be given changes that. Spelled at the same instant the
    // tick used, it says the same thing and keeps the clock monotone.
    assert!(
      conn
        .poll_transmit(TestInstant(4_999_999), &mut out)
        .unwrap()
        .is_none()
    );
    // Due: queues an empty ping and re-arms.
    assert!(
      conn
        .handle_timeout(TestInstant(5_000_000))
        .expect("a monotonic instant")
        .is_none()
    );
    let n = conn
      .poll_transmit(TestInstant(5_000_000), &mut out)
      .unwrap()
      .unwrap();
    assert_eq!(&out[..n], &[0x89, 0x00]);
    assert_eq!(conn.poll_timeout(), Some(TestInstant(10_000_000)));

    // Inbound traffic re-arms.
    let mut ping = crate::connection::tests::masked_frame(crate::frame::Opcode::Ping, true, b"x");
    {
      let mut ev = conn.handle(TestInstant(7_000_000), &mut ping).unwrap();
      while ev.next().is_some() {}
    }
    assert_eq!(conn.poll_timeout(), Some(TestInstant(12_000_000)));
  }

  /// Exclusion (#14): `handle` and `observe` re-arm the keepalive timer only
  /// on NON-EMPTY input; feeding an empty slice must leave `next_keepalive`
  /// unchanged so idle polls cannot postpone keepalive indefinitely.
  #[test]
  fn empty_input_does_not_rearm_keepalive() {
    use core::time::Duration;
    let config = ConnectionConfig::new().with_keepalive(Some(Duration::from_secs(5)));
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));
    assert_eq!(conn.poll_timeout(), Some(TestInstant(5_000_000)));

    let mut empty = [];
    {
      let mut ev = conn.handle(TestInstant(3_000_000), &mut empty).unwrap();
      assert!(ev.next().is_none());
    }
    assert_eq!(
      conn.poll_timeout(),
      Some(TestInstant(5_000_000)),
      "empty handle must not re-arm keepalive"
    );

    {
      let mut ev = conn.observe(TestInstant(4_000_000), &mut empty).unwrap();
      assert!(ev.next().is_none());
    }
    assert_eq!(
      conn.poll_timeout(),
      Some(TestInstant(5_000_000)),
      "empty observe must not re-arm keepalive"
    );

    // At the original 5 s deadline, keepalive still fires on time.
    assert!(
      conn
        .handle_timeout(TestInstant(5_000_000))
        .unwrap()
        .is_none()
    );
    let mut out = [0u8; 16];
    let n = conn
      .poll_transmit(TestInstant(5_000_000), &mut out)
      .unwrap()
      .expect("keepalive ping fires at the original deadline");
    assert_eq!(&out[..n], &[0x89, 0x00]);
  }

  /// Exclusion (#14): `handle_timeout` arms keepalive pings only in
  /// `Lifecycle::Open` — firing past the keepalive deadline in `CloseSent`
  /// or `Terminal` must neither queue a ping nor return `Closed` early.
  #[test]
  fn handle_timeout_does_not_queue_keepalive_in_close_sent_or_terminal() {
    use core::time::Duration;
    let config = ConnectionConfig::new()
      .with_keepalive(Some(Duration::from_secs(1)))
      .with_close_timeout(Duration::from_secs(5));
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));
    conn.close(crate::frame::CloseCode::Normal, "").unwrap();
    let mut out = [0u8; 16];
    let _ = conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .expect("close drains");
    assert_eq!(conn.poll_timeout(), Some(TestInstant(5_000_000)));

    // Past the 1 s keepalive, before the 5 s close deadline: no ping queued.
    assert!(
      conn
        .handle_timeout(TestInstant(2_000_000))
        .unwrap()
        .is_none()
    );
    assert!(
      conn
        .poll_transmit(TestInstant(2_000_000), &mut out)
        .unwrap()
        .is_none()
    );

    // Peer echoes close -> Terminal; later timeout ticks do nothing.
    let mut payload = [0u8; 4];
    let pn = crate::frame::encode_close_payload(crate::frame::CloseCode::Normal, "", &mut payload)
      .unwrap();
    let mut echo = masked_frame_payload(crate::frame::Opcode::Close, true, &payload[..pn]);
    {
      let mut ev = conn.handle(TestInstant(2_500_000), &mut echo).unwrap();
      while ev.next().is_some() {}
    }
    assert!(conn.is_terminal());
    assert_eq!(conn.poll_timeout(), None);
    assert!(
      conn
        .handle_timeout(TestInstant(10_000_000))
        .unwrap()
        .is_none()
    );
    assert!(
      conn
        .poll_transmit(TestInstant(10_000_000), &mut out)
        .unwrap()
        .is_none()
    );
  }

  /// Every field of `conn`, rendered as the derived `Debug` of its parts renders
  /// it: the buffers, the keys and the instants that `Connection`'s own `Debug`
  /// withholds included. That `Debug` prints counts and flags, so a comparison
  /// over it would miss a refusal that changed a payload or a deadline; this is
  /// what makes the comparison byte-for-byte. Exhaustive, so a field added to
  /// `Connection` does not compile here until it is rendered.
  #[cfg(not(feature = "assert-contracts"))]
  fn snapshot<I: core::fmt::Debug, Ro: core::fmt::Debug>(conn: &Connection<I, Ro>) -> String {
    let Connection {
      role,
      config,
      #[cfg(feature = "deflate")]
      deflate,
      recv,
      send,
      lifecycle,
      close_deadline,
      next_keepalive,
      last_now,
      _clock: _,
    } = conn;
    #[allow(unused_mut)]
    let mut out = format!(
      "{role:?} {config:?} {recv:?} {send:?} {lifecycle:?} {close_deadline:?} \
       {next_keepalive:?} {last_now:?}"
    );
    #[cfg(feature = "deflate")]
    out.push_str(&format!(" {deflate:?}"));
    out
  }

  /// The monotonicity contract, at all FOUR entry points that take a `now`.
  ///
  /// Four entry points over three refusal sites: `handle` and `observe` are
  /// two names for one `feed` and share its check, so `observe` is exercised
  /// here rather than assumed to inherit it — a later edit could give it a
  /// body of its own.
  ///
  /// The state comparison is a `snapshot` taken before and after, which is
  /// the cheapest thing that is actually BYTE-identical rather than
  /// spot-checked: it covers the lifecycle, both deadlines, the outbound
  /// control slot, the frame and message cursors and the recorded instant at
  /// once, so a refusal that quietly advanced any one of them reds here. A
  /// handful of `assert_eq!`s on the fields somebody thought to name would not.
  #[cfg(not(feature = "assert-contracts"))]
  #[test]
  fn a_rewound_now_is_refused_everywhere_and_changes_nothing() {
    use super::{EncodeError, HandleError, TimeoutError};
    use crate::frame::Opcode;

    let mut conn: Connection<TestInstant, Server> = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      TestInstant(1_000),
    );

    // Give it state worth leaving alone: a received ping owes a pong, which
    // sits in the outbound control slot.
    let mut ping = masked_frame(Opcode::Ping, true, b"abc");
    {
      let mut ev = conn.handle(TestInstant(2_000), &mut ping).expect("forward");
      while ev.next().is_some() {}
    }

    let before = snapshot(&conn);
    let mut out = [0u8; 32];
    let mut more = masked_frame(Opcode::Ping, true, b"xyz");
    let more_before = more.clone();

    // `handle`: refused, and `data` is not read.
    assert!(matches!(
      conn.handle(TestInstant(1_999), &mut more),
      Err(HandleError::ClockWentBackwards)
    ));
    assert_eq!(more, more_before, "a refused handle unmasks nothing");
    assert_eq!(snapshot(&conn), before);

    // `poll_transmit`: refused, and nothing is written or dequeued — the pong
    // is still owed.
    assert!(matches!(
      conn.poll_transmit(TestInstant(1_999), &mut out),
      Err(EncodeError::ClockWentBackwards)
    ));
    assert_eq!(out, [0u8; 32], "a refused drain writes nothing");
    assert_eq!(snapshot(&conn), before);

    // `handle_timeout`: refused, no timer moves.
    assert!(matches!(
      conn.handle_timeout(TestInstant(1_999)),
      Err(TimeoutError::ClockWentBackwards)
    ));
    assert_eq!(snapshot(&conn), before);

    // `observe`: the fourth entry point, sharing `handle`'s refusal site.
    assert!(matches!(
      conn.observe(TestInstant(1_999), &mut more),
      Err(HandleError::ClockWentBackwards)
    ));
    assert_eq!(more, more_before, "a refused observe reads nothing either");
    assert_eq!(snapshot(&conn), before);

    // EQUAL is accepted at all four, which is the shape a driver that reads
    // its clock once per wakeup and fans it across a batch depends on.
    assert!(conn.handle_timeout(TestInstant(2_000)).is_ok());
    {
      let mut ev = conn
        .observe(TestInstant(2_000), &mut more)
        .expect("an equal instant is not a rewind for `observe` either");
      while ev.next().is_some() {}
    }
    let mut more = masked_frame(Opcode::Ping, true, b"xyz");
    {
      let mut ev = conn
        .handle(TestInstant(2_000), &mut more)
        .expect("an equal instant is not a rewind");
      while ev.next().is_some() {}
    }
    let n = conn
      .poll_transmit(TestInstant(2_000), &mut out)
      .expect("an equal instant is not a rewind")
      .expect("the pong the refused drain left owed");
    assert_eq!(out[0], 0x8A, "and it is still a pong");
    let _ = n;
  }

  /// The instant [`Connection::new`] was given is the first floor: the very
  /// first `now`-taking call is compared against it. That is why the recorded
  /// instant is an `I` rather than an `Option<I>` — there is no "no clock yet"
  /// state, so there is no first call that skips the check.
  #[cfg(not(feature = "assert-contracts"))]
  #[test]
  fn the_constructing_instant_is_the_first_floor() {
    use super::EncodeError;

    let mut conn: Connection<TestInstant, Server> = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      TestInstant(5_000),
    );
    let mut out = [0u8; 8];
    assert!(matches!(
      conn.poll_transmit(TestInstant(4_999), &mut out),
      Err(EncodeError::ClockWentBackwards)
    ));
    // At it, and past it.
    assert!(conn.poll_transmit(TestInstant(5_000), &mut out).is_ok());
    assert!(conn.handle_timeout(TestInstant(9_999)).is_ok());
  }

  /// The same contract under `assert-contracts`, at each of the four entry
  /// points, one panic per test because a `should_panic` test can only witness
  /// the first.
  ///
  /// These are the mirrors of the two tests above, which are gated OFF under
  /// the feature: with it on there is no returned `Err` to inspect and no
  /// surviving state to compare, because the process is going down. Splitting
  /// them is what lets `cargo test --all-features` and `cargo hack
  /// --each-feature` run a crate whose behaviour the flag genuinely changes.
  ///
  /// `expected` matches the CONTRACT's own words rather than "panicked", so a
  /// panic that arrived from somewhere else — a bounds check, an unwrap in a
  /// helper — does not pass for this one.
  #[cfg(feature = "assert-contracts")]
  mod assert_contracts {
    use super::*;
    use crate::frame::Opcode;

    fn at(now: u64) -> Connection<TestInstant, Server> {
      Connection::new(
        &Negotiated::none(),
        ConnectionConfig::default(),
        Server::new(),
        TestInstant(now),
      )
    }

    #[test]
    #[should_panic(expected = "`now` must not go backwards")]
    fn handle_panics_on_a_rewound_now() {
      let mut conn = at(1_000);
      let mut frame = masked_frame(Opcode::Ping, true, b"x");
      let _ = conn.handle(TestInstant(999), &mut frame);
    }

    #[test]
    #[should_panic(expected = "`now` must not go backwards")]
    fn observe_panics_on_a_rewound_now() {
      let mut conn = at(1_000);
      let mut frame = masked_frame(Opcode::Ping, true, b"x");
      let _ = conn.observe(TestInstant(999), &mut frame);
    }

    #[test]
    #[should_panic(expected = "`now` must not go backwards")]
    fn poll_transmit_panics_on_a_rewound_now() {
      let mut conn = at(1_000);
      let mut out = [0u8; 16];
      let _ = conn.poll_transmit(TestInstant(999), &mut out);
    }

    #[test]
    #[should_panic(expected = "`now` must not go backwards")]
    fn handle_timeout_panics_on_a_rewound_now() {
      let mut conn = at(1_000);
      let _ = conn.handle_timeout(TestInstant(999));
    }

    /// And the feature does NOT turn every refusal into a panic: an equal
    /// instant is still accepted, so a driver batching one clock read across
    /// several calls does not trip it.
    #[test]
    fn an_equal_now_still_does_not_panic() {
      let mut conn = at(1_000);
      let mut out = [0u8; 16];
      assert!(conn.handle_timeout(TestInstant(1_000)).is_ok());
      assert!(conn.poll_transmit(TestInstant(1_000), &mut out).is_ok());
      let mut frame = masked_frame(Opcode::Ping, true, b"x");
      assert!(conn.observe(TestInstant(1_000), &mut frame).is_ok());
    }
  }

  #[test]
  fn close_timeout_fires_unclean() {
    use core::time::Duration;
    let config = ConnectionConfig::new().with_close_timeout(Duration::from_secs(3));
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));

    conn.close(crate::frame::CloseCode::GoingAway, "").unwrap();
    // Deadline arms when the frame DRAINS, not at close().
    assert_eq!(conn.poll_timeout(), None);
    let mut out = [0u8; 16];
    conn
      .poll_transmit(TestInstant(1_000_000), &mut out)
      .unwrap()
      .unwrap();
    assert_eq!(conn.poll_timeout(), Some(TestInstant(4_000_000)));

    // Keepalive does not surface in CloseSent.
    // (Even if a keepalive config is present, only close deadline appears.)
    let config2 = ConnectionConfig::new()
      .with_keepalive(Some(Duration::from_secs(1)))
      .with_close_timeout(Duration::from_secs(3));
    let mut conn2: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config2, Server::new(), TestInstant(0));
    conn2.close(crate::frame::CloseCode::GoingAway, "").unwrap();
    conn2
      .poll_transmit(TestInstant(1_000_000), &mut out)
      .unwrap()
      .unwrap();
    // Only the close deadline, not the keepalive.
    assert_eq!(conn2.poll_timeout(), Some(TestInstant(4_000_000)));

    // Peer never answers: terminal, unclean, our code.
    let closed = conn
      .handle_timeout(TestInstant(4_000_000))
      .expect("a monotonic instant")
      .expect("the close deadline fires");
    assert_eq!(closed.code(), crate::frame::CloseCode::GoingAway);
    assert!(!closed.clean());
    assert!(conn.is_terminal());
  }

  #[test]
  fn peer_echo_clears_the_close_deadline() {
    use core::time::Duration;
    let config = ConnectionConfig::new().with_close_timeout(Duration::from_secs(3));
    let mut conn: Connection<TestInstant, Server> =
      Connection::new(&Negotiated::none(), config, Server::new(), TestInstant(0));
    conn.close(crate::frame::CloseCode::Normal, "").unwrap();
    let mut out = [0u8; 16];
    conn
      .poll_transmit(TestInstant(0), &mut out)
      .unwrap()
      .unwrap();
    assert!(conn.poll_timeout().is_some());

    let mut payload = [0u8; 4];
    let n = crate::frame::encode_close_payload(crate::frame::CloseCode::Normal, "", &mut payload)
      .unwrap();
    let mut echo = crate::connection::tests::masked_frame_payload(
      crate::frame::Opcode::Close,
      true,
      &payload[..n],
    );
    {
      let mut ev = conn.handle(TestInstant(1_000_000), &mut echo).unwrap();
      // CloseReceived + Closed{clean: true}.
      assert!(matches!(
        ev.next(),
        Some(crate::connection::Event::CloseReceived(_))
      ));
      assert!(matches!(ev.next(), Some(crate::connection::Event::Closed(c)) if c.clean()));
      assert!(ev.next().is_none());
    }
    assert!(conn.is_terminal());
    assert_eq!(conn.poll_timeout(), None);
  }

  /// The masking key `masked_frame_payload` signs its frames with.
  const WIRE_KEY: [u8; 4] = [0x37, 0xFA, 0x21, 0x3D];

  // A connection prints its state as names, counts and flags, and none of what
  // the peer sent: not the header bytes held so far, not the masking key, not a
  // carried character, not a control payload, owed or queued, and not a close
  // reason. Each state below is one the derived `Debug` printed bytes in, and
  // each has its control: the test-only derived `Debug` of the receive or send
  // state shows the marker, so a pass is not a finder that finds nothing.
  #[test]
  fn connection_debug_prints_names_counts_and_flags_and_no_peer_bytes() {
    use crate::{
      debug_probe::{shows, shows_bytes},
      frame::{CloseCode, Opcode},
    };

    // Idle: the whole line, which names every field the impl prints.
    let conn = server();
    assert_eq!(
      format!("{conn:?}"),
      "Connection { role: Server, lifecycle: Open, frame: Header { len: 0, .. }, \
       message: Idle, control_len: 0, pong_queue_len: 0, pending_close: false, \
       pending_pong: false, pending_ping: false, close_sent: false, \
       close_deadline_set: false, .. }"
    );
    // A client's role prints as its name alone, over an RNG with no `Debug`.
    assert!(
      format!("{:?}", client()).starts_with("Connection { role: Client { .. }, lifecycle: Open, ")
    );

    // A header cut off inside the masking key: what is held is the peer's.
    let mut conn = server();
    let wire = masked_frame(Opcode::Text, true, b"TEXT-MARKER");
    assert!(drain(&mut conn, &wire[..3]).is_empty());
    assert!(
      shows_bytes(&conn.recv, &wire[..3]),
      "the control: the staged header is in the state"
    );
    assert!(!shows_bytes(&conn, &wire[..3]));
    assert!(format!("{conn:?}").contains("frame: Header { len: 3, .. }"));

    // A payload cut off: five of its eleven bytes arrived and were delivered.
    drain(&mut conn, &wire[3..11]);
    let debug = format!("{conn:?}");
    assert!(
      debug.contains("frame: DataPayload { remaining: 6, offset: 5, fin: true, masked: true, .. }"),
      "{debug}"
    );
    assert!(
      debug.contains(
        "message: InMessage { kind: Text, compressed: false, received: 5, skipped: false }"
      ),
      "{debug}"
    );
    assert!(
      shows_bytes(&conn.recv, &WIRE_KEY),
      "the control: the key is in the state"
    );
    assert!(!shows_bytes(&conn, &WIRE_KEY));

    // A character cut off between two calls: its first two bytes are carried.
    let mut conn = server();
    let wire = masked_frame(Opcode::Text, false, "A\u{20AC}".as_bytes());
    drain(&mut conn, &wire[..wire.len() - 1]);
    let carried = &"\u{20AC}".as_bytes()[..2];
    assert!(
      shows_bytes(&conn.recv, carried),
      "the control: the carry is in the state"
    );
    assert!(!shows_bytes(&conn, carried));

    // A control payload cut off: six of a ping's eleven bytes are held.
    let mut conn = server();
    let wire = masked_frame(Opcode::Ping, true, b"PING-MARKER");
    drain(&mut conn, &wire[..12]);
    let debug = format!("{conn:?}");
    assert!(
      debug.contains(
        "frame: ControlPayload { opcode: Ping, remaining: 5, offset: 6, masked: true, .. }"
      ),
      "{debug}"
    );
    assert!(debug.contains("control_len: 6, "), "{debug}");
    assert!(
      shows(&conn.recv, "PING-M"),
      "the control: the payload is in the state"
    );
    assert!(!shows(&conn, "PING-M"));

    // Two pings in: the first echo waits in the send slot, the second behind it.
    let mut conn = server();
    let mut wire = masked_frame(Opcode::Ping, true, b"PING-ONE");
    wire.extend(masked_frame(Opcode::Ping, true, b"PING-TWO"));
    drain(&mut conn, &wire);
    let debug = format!("{conn:?}");
    assert!(
      debug.contains(
        "control_len: 0, pong_queue_len: 1, pending_close: false, pending_pong: true, \
         pending_ping: false, close_sent: false, close_deadline_set: false, .. }"
      ),
      "{debug}"
    );
    assert!(
      shows(&conn.send, "PING-ONE"),
      "the control: the slot holds it"
    );
    assert!(
      shows(&conn.recv, "PING-TWO"),
      "the control: the queue holds it"
    );
    assert!(!shows(&conn, "PING-ONE"));
    assert!(!shows(&conn, "PING-TWO"));

    // A close queued with a reason, then drained: the deadline is armed.
    let mut conn = server();
    conn.close(CloseCode::Normal, "CLOSE-MARKER").unwrap();
    let debug = format!("{conn:?}");
    assert!(debug.contains("lifecycle: CloseSent, "), "{debug}");
    assert!(
      debug.contains(
        "pending_close: true, pending_pong: false, pending_ping: false, close_sent: false, \
         close_deadline_set: false, .. }"
      ),
      "{debug}"
    );
    assert!(
      shows(&conn.send, "CLOSE-MARKER"),
      "the control: the queued close holds the reason"
    );
    assert!(!shows(&conn, "CLOSE-MARKER"));
    let mut out = [0u8; 32];
    assert!(
      conn
        .poll_transmit(TestInstant(0), &mut out)
        .unwrap()
        .is_some()
    );
    let debug = format!("{conn:?}");
    assert!(
      debug.ends_with("close_sent: true, close_deadline_set: true, .. }"),
      "{debug}"
    );
  }

  // An event prints its variant and the lengths of what it carries, and none of
  // the payload: not text, not binary, not a ping's or a pong's, and not a close
  // reason. The wire is a client's view of a server, so it is unmasked and the
  // markers sit in it as written; the check finds them there, and in a derived
  // `Debug` of it, before it asks that the events print none.
  #[test]
  fn event_debug_prints_lengths_and_no_payload_bytes() {
    use crate::{
      debug_probe::assert_withholds_all,
      frame::{CloseCode, Opcode, encode_close_payload},
    };

    const MARKERS: [&str; 5] = [
      "TEXT-MARKER",
      "BINARY-MARKER",
      "PING-MARKER",
      "PONG-MARKER",
      "REASON-MARKER",
    ];
    let mut close = [0u8; 125];
    let n = encode_close_payload(CloseCode::Normal, "REASON-MARKER", &mut close).unwrap();
    let mut wire = unmasked_frame(Opcode::Text, true, b"TEXT-MARKER");
    wire.extend(unmasked_frame(Opcode::Binary, true, b"BINARY-MARKER"));
    wire.extend(unmasked_frame(Opcode::Ping, true, b"PING-MARKER"));
    wire.extend(unmasked_frame(Opcode::Pong, true, b"PONG-MARKER"));
    wire.extend(unmasked_frame(Opcode::Close, true, &close[..n]));
    let input = wire.clone();

    let mut conn = client();
    let mut events = conn.handle(TestInstant(0), &mut wire).unwrap();
    let mut seen = Vec::new();
    while let Some(event) = events.next() {
      assert_withholds_all(&event, &input, &MARKERS);
      seen.push(format!("{event:?}"));
    }
    assert_eq!(
      seen,
      [
        "MessageStart(MessageStart { kind: Text, compressed: false, skipped: false })",
        "TextChunk(TextChunk { len: 11, .. })",
        "MessageEnd",
        "MessageStart(MessageStart { kind: Binary, compressed: false, skipped: false })",
        "BinaryChunk { len: 13, .. }",
        "MessageEnd",
        "Ping(ControlPayload { len: 11, .. })",
        "Pong(ControlPayload { len: 11, .. })",
        "CloseReceived(CloseReceived { code: Normal, reason_len: 13, .. })",
        "Closed(Closed { code: Normal, clean: true })",
      ]
    );
  }

  // A text chunk that completes a character split across two calls counts the
  // carried bytes with the body: the length is of the run the caller reads, not
  // of the part of it this call brought.
  #[test]
  fn a_text_chunk_counts_the_character_carried_from_the_last_call() {
    use crate::frame::Opcode;

    let whole = unmasked_frame(Opcode::Text, true, "A\u{20AC}B".as_bytes());
    let (first, second) = whole.split_at(2 + 3);
    let mut conn = client();
    let mut lens = Vec::new();
    for part in [first, second] {
      let mut bytes = part.to_vec();
      let mut events = conn.handle(TestInstant(0), &mut bytes).unwrap();
      while let Some(event) = events.next() {
        if let Event::TextChunk(chunk) = event {
          let len = chunk.prefix().len() + chunk.body().len();
          assert_eq!(
            format!("{event:?}"),
            format!("TextChunk(TextChunk {{ len: {len}, .. }})")
          );
          lens.push((chunk.prefix().to_owned(), len));
        }
      }
    }
    // "A" is whole in the first call; the second finishes the euro sign, three
    // bytes, and brings the "B".
    assert_eq!(lens, [(String::new(), 1), ("\u{20AC}".to_owned(), 4)]);
  }

  mod properties {
    use super::*;
    use crate::connection::role::Client;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Op {
      Text(String),
      Binary(Vec<u8>),
      FragText(Vec<String>),
      Ping(Vec<u8>),
    }

    fn op_strategy() -> impl Strategy<Value = Op> {
      prop_oneof![
        ".{0,64}".prop_map(Op::Text),
        proptest::collection::vec(any::<u8>(), 0..64).prop_map(Op::Binary),
        proptest::collection::vec(".{0,16}", 1..4).prop_map(Op::FragText),
        proptest::collection::vec(any::<u8>(), 0..32).prop_map(Op::Ping),
      ]
    }

    fn encode_script(ops: &[Op]) -> Vec<u8> {
      use crate::connection::send::FragmentKind;
      let mut conn: Connection<TestInstant, Client<CountingRng>> = Connection::new(
        &Negotiated::none(),
        ConnectionConfig::default(),
        Client::new(CountingRng(7)),
        TestInstant(0),
      );
      let mut wire = Vec::new();
      let mut buf = vec![0u8; 1 << 12];
      for op in ops {
        match op {
          Op::Text(s) => {
            let n = conn.encode_text(s, &mut buf).unwrap();
            wire.extend_from_slice(&buf[..n]);
          }
          Op::Binary(b) => {
            let n = conn.encode_binary(b, &mut buf).unwrap();
            wire.extend_from_slice(&buf[..n]);
          }
          Op::FragText(parts) => {
            for (i, part) in parts.iter().enumerate() {
              let kind = if i == 0 {
                FragmentKind::TextStart
              } else {
                FragmentKind::Continue
              };
              let fin = i == parts.len() - 1;
              let n = conn
                .encode_fragment(kind, fin, part.as_bytes(), &mut buf)
                .unwrap();
              wire.extend_from_slice(&buf[..n]);
            }
          }
          Op::Ping(p) => {
            let p = &p[..p.len().min(125)];
            let n = conn.encode_ping(p, &mut buf).unwrap();
            wire.extend_from_slice(&buf[..n]);
          }
        }
      }
      wire
    }

    fn run(srv: &mut Connection<TestInstant, Server>, pieces: &[&[u8]]) -> Vec<Ev> {
      let mut out = Vec::new();
      for piece in pieces {
        out.extend(drain(srv, piece));
      }
      fold_events(out)
    }

    proptest! {
      #[test]
      fn split_anywhere_is_invariant(
        ops in proptest::collection::vec(op_strategy(), 0..6),
        cuts in proptest::collection::vec(any::<u16>(), 0..6),
      ) {
        let wire = encode_script(&ops);

        let mut reference = server();
        let expected = run(&mut reference, &[&wire]);

        let mut points: Vec<usize> =
          cuts.iter().map(|&c| usize::from(c) % (wire.len() + 1)).collect();
        points.sort_unstable();
        points.dedup();
        let mut pieces: Vec<&[u8]> = Vec::new();
        let mut start = 0;
        for &p in &points {
          pieces.push(&wire[start..p]);
          start = p;
        }
        pieces.push(&wire[start..]);

        let mut split_conn = server();
        let got = run(&mut split_conn, &pieces);
        prop_assert_eq!(got, expected);

        // And the content matches the script.
        let mut expected_content: Vec<Ev> = Vec::new();
        for op in &ops {
          match op {
            Op::Text(s) => {
              expected_content.push(Ev::Start(MessageKind::Text, false));
              if !s.is_empty() {
                expected_content.push(Ev::Text(s.clone()));
              }
              expected_content.push(Ev::End);
            }
            Op::FragText(parts) => {
              expected_content.push(Ev::Start(MessageKind::Text, false));
              let joined: String = parts.concat();
              if !joined.is_empty() {
                expected_content.push(Ev::Text(joined));
              }
              expected_content.push(Ev::End);
            }
            Op::Binary(b) => {
              expected_content.push(Ev::Start(MessageKind::Binary, false));
              if !b.is_empty() {
                expected_content.push(Ev::Bin(b.clone()));
              }
              expected_content.push(Ev::End);
            }
            Op::Ping(p) => {
              expected_content.push(Ev::Ping(p[..p.len().min(125)].to_vec()));
            }
          }
        }
        prop_assert_eq!(run(&mut server(), &[&wire]), expected_content);
      }
    }
  }
}

/// The role accessors, on a client and a server connection. Plain `core` code on
/// fixed buffers, so these run on every tier.
#[cfg(test)]
mod role_access_tests {
  use super::{
    Connection, ConnectionConfig, Nanos,
    role::{Client, Server, tests::Counter},
  };
  use crate::negotiation::Negotiated;
  use rand_core::Rng as _;

  /// A client connection on a seeded RNG that starts at `seed`.
  fn client(seed: u8) -> Connection<Nanos, Client<Counter>> {
    Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Client::new(Counter(seed)),
      Nanos(0),
    )
  }

  /// The connection draws mask keys by sending frames, and
  /// `into_role().into_rng()` continues the SAME stream: its next draw is the
  /// next draw of an identical RNG advanced by the same count.
  ///
  /// The count, by arithmetic and not by a run of the test. One frame is one
  /// `Client::next_mask`, which is one `fill_bytes` of a `[u8; 4]`, and
  /// `Counter` advances by the length it fills. Two frames are 2 x 4 = 8 bytes,
  /// so the stream stands at 8 and the next draw is bytes 8..12. A second mask
  /// draw per frame would leave it at 2 x 2 x 4 = 16, and the draw would be
  /// bytes 16..20.
  #[test]
  fn into_role_into_rng_continues_the_stream_the_frames_drew_from() {
    let mut conn = client(0);
    let mut out = [0u8; 16];
    conn.encode_text("a", &mut out).unwrap();
    conn.encode_text("b", &mut out).unwrap();
    // Drain first, as `into_role`'s doc says. Nothing is queued, so this is
    // `None`, and it draws no mask key: only a frame written does.
    assert_eq!(conn.poll_transmit(Nanos(0), &mut out).unwrap(), None);

    let mut rng = conn.into_role().into_rng();
    let mut next = [0u8; 4];
    rng.fill_bytes(&mut next);

    let mut reference = Counter(0);
    let mut advanced = [0u8; 8];
    reference.fill_bytes(&mut advanced);
    let mut expected = [0u8; 4];
    reference.fill_bytes(&mut expected);
    assert_eq!(next, expected);
  }

  /// `role_mut` reaches the RNG the connection draws its mask keys from: a draw
  /// through it advances that stream, so the next frame's key is the one after.
  #[test]
  fn role_mut_shares_the_stream_with_the_next_frame() {
    let mut conn = client(0);
    let mut out = [0u8; 16];
    // A masked frame of a one-byte payload is 2 header bytes, then the key.
    conn.encode_text("a", &mut out).unwrap();
    assert_eq!(&out[2..6], &[0u8, 1, 2, 3]);

    let mut taken = [0u8; 4];
    conn.role_mut().rng_mut().fill_bytes(&mut taken);
    assert_eq!(taken, [4, 5, 6, 7]);
    let _: &Client<Counter> = conn.role();

    conn.encode_text("b", &mut out).unwrap();
    assert_eq!(&out[2..6], &[8u8, 9, 10, 11]);
  }

  /// Nothing changes for `Server`: the accessors are generic and a unit role
  /// comes back out.
  #[test]
  fn a_server_connection_gives_its_unit_role_back() {
    let mut conn: Connection<Nanos, Server> = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::default(),
      Server::new(),
      Nanos(0),
    );
    let _: &Server = conn.role();
    let _: &mut Server = conn.role_mut();
    let _: Server = conn.into_role();
  }

  /// Compile-time proof (#12): methods that never inspect `Role` must not
  /// carry a `Ro: Role` bound, so generic wrappers and callers stay free of
  /// it. `NotARole` does not implement `Role`, so this compiles only while
  /// none of these methods requires it.
  #[test]
  fn role_free_methods_compile_without_role_bound() {
    struct NotARole;

    fn exercise(
      conn: Option<&mut Connection<Nanos, NotARole>>,
      owned: Option<Connection<Nanos, NotARole>>,
    ) {
      if let Some(c) = conn {
        let _: &NotARole = c.role();
        let _: &mut NotARole = c.role_mut();
        let _: bool = c.is_terminal();
        let _: bool = c.close_sent();
        let _: Option<Nanos> = c.poll_timeout();
        let _ = c.handle_timeout(Nanos(0));
        let _ = c.close(crate::frame::CloseCode::Normal, "");
      }
      if let Some(c) = owned {
        let _: NotARole = c.into_role();
      }
    }

    exercise(None, None);
  }

  #[test]
  fn connection_config_close_timeout_reflects_default_and_builder() {
    let default_cfg = ConnectionConfig::new();
    assert_eq!(
      default_cfg.close_timeout(),
      core::time::Duration::from_secs(10)
    );
    let custom = default_cfg.with_close_timeout(core::time::Duration::from_millis(250));
    assert_eq!(
      custom.close_timeout(),
      core::time::Duration::from_millis(250)
    );
    let zero = custom.with_close_timeout(core::time::Duration::ZERO);
    assert_eq!(zero.close_timeout(), core::time::Duration::ZERO);
  }
}
