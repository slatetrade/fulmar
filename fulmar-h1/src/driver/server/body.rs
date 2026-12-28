//! Request [`BodySource`] and [`DirectRead`] implementation for the HTTP/1.1 server driver.

use crate::{
  driver::{
    server::core::{BodyState, Clock, Link, Party, PumpGoal, PumpOutcome, Turn},
    sync,
  },
  engine::ServerEvent,
};
use fulmar_proto::{
  BodyLength, BodySource, Bytes, DirectRead, Error, ErrorKind, Fields, RetryClass,
};
use std::{
  sync::Arc,
  task::{Context, Poll},
};

/// Server-side request body source implementing [`BodySource`] and [`DirectRead`].
///
/// Shares the connection [`Link`] as the `Reader` party. On its first poll,
/// before registering any waker in the reader slot, it checks under the lock
/// whether its exchange is still the current one and has not been detached.
pub(super) struct ServerBodySource<T: agnostic_net::TcpStream, C: Clock> {
  link: Arc<Link<T, C>>,
  exchange_no: u64,
  begun: bool,
  to_come: BodyLength,
  trailers: Option<Fields>,
  failed: Option<Error>,
  finished: bool,
}

impl<T: agnostic_net::TcpStream, C: Clock> ServerBodySource<T, C> {
  pub(super) fn new(link: Arc<Link<T, C>>, exchange_no: u64, length: BodyLength) -> Self {
    Self {
      link,
      exchange_no,
      begun: false,
      to_come: length,
      trailers: None,
      failed: None,
      finished: false,
    }
  }

  /// Checks under the lock before the first read whether this exchange is still
  /// current and marks `body_begun = true`, without touching the reader waker
  /// slot if the body has already been detached or superseded.
  ///
  /// The engine is told under the same lock. If a response were completed in between, the engine
  /// would drain a body for which a reader waits.
  fn ensure_begun(&mut self) -> Result<(), Error> {
    if self.begun {
      return Ok(());
    }

    #[cfg(fulmar_loom)]
    if self.link.faults.blind_first_read {
      self.begun = true;
      return Ok(());
    }

    let check = {
      let mut core = sync::lock(&self.link.core);
      if core.exchange_no != self.exchange_no
        || matches!(core.body_state, BodyState::Detached | BodyState::None)
        || core.turn == Turn::Gone
      {
        Err(Error::new(ErrorKind::Closed, RetryClass::Unknown))
      } else if core.body_state == BodyState::Failed && (core.lent == 0 || core.io.is_none()) {
        Err(
          core
            .body_error
            .clone()
            .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
        )
      } else if core.closed && (core.lent == 0 || core.io.is_none()) {
        Err(
          core
            .body_error
            .clone()
            .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
        )
      } else {
        core.body_begun = true;
        let now = core.now_monotonic();
        core.engine.want_body(now);
        Ok(())
      }
    };

    match check {
      Ok(()) => {
        self.begun = true;
        Ok(())
      }
      Err(err) => {
        self.failed = Some(err.clone());
        Err(err)
      }
    }
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> BodySource for ServerBodySource<T, C> {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if let Some(err) = &self.failed {
      return Poll::Ready(Some(Err(err.clone())));
    }
    if self.finished {
      return Poll::Ready(None);
    }
    if let Err(err) = self.ensure_begun() {
      return Poll::Ready(Some(Err(err)));
    }

    let exchange_no = self.exchange_no;
    let to_come = &mut self.to_come;
    #[cfg(fulmar_loom)]
    let faults = self.link.faults;

    let outcome = self.link.poll_party(Party::Reader, cx, |core, waker| {
      let (out, drop_io, wake_self) = core.pump(
        Party::Reader,
        waker,
        PumpGoal::BodyBytes {
          exchange_no,
          to_come,
        },
        #[cfg(fulmar_loom)]
        faults,
      );
      let ready = match out {
        PumpOutcome::Pending => None,
        PumpOutcome::BodyEnd => {
          let trailers = if core.exchange_no == exchange_no {
            core.body_trailers.take().map(|boxed| *boxed)
          } else {
            None
          };
          Some((PumpOutcome::BodyEnd, trailers))
        }
        other => Some((other, None)),
      };
      (ready, drop_io, wake_self)
    });

    match outcome {
      Poll::Pending => Poll::Pending,
      Poll::Ready((PumpOutcome::BodyBytes(bytes), _)) => Poll::Ready(Some(Ok(bytes))),
      Poll::Ready((PumpOutcome::BodyEnd, trailers)) => {
        self.finished = true;
        self.to_come = BodyLength::Exact(0);
        if trailers.is_some() {
          self.trailers = trailers;
        }
        Poll::Ready(None)
      }
      Poll::Ready((PumpOutcome::BodyErr(err), _)) => {
        self.failed = Some(err.clone());
        Poll::Ready(Some(Err(err)))
      }
      Poll::Ready(_) => {
        let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
        self.failed = Some(err.clone());
        Poll::Ready(Some(Err(err)))
      }
    }
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    Some(self)
  }

  fn length(&self) -> BodyLength {
    self.to_come
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(self: Box<Self>) {
    // The reader already took its waker out and settled turn on `BodyEnd`.
  }

  fn abandon(self: Box<Self>) {
    let exchange_no = self.exchange_no;
    let began = self.begun;
    let to_come = self.to_come;

    self.link.drop_party(Party::Reader, |core| {
      // Only touch `Core` and `fan.reader` if our exchange is still active.
      // A body that was already detached must not clear the next exchange's slot.
      if core.exchange_no != exchange_no
        || matches!(core.body_state, BodyState::Detached | BodyState::None)
      {
        return (false, false, None);
      }
      // Consume any lent bytes first so the receive window stays aligned with
      // `h1-proto` before draining or reading the next pipelined request.
      let had_lent = core.lent > 0;
      core.consume_lent();
      if core.body_state == BodyState::Comes {
        let now = core.now_monotonic();
        let mut ended = false;
        if had_lent || to_come == BodyLength::Exact(0) {
          // If the final body bytes were already parsed into `h1-proto` (e.g.
          // held in `lent` or read directly), harvest `End` without touching
          // any following pipelined request bytes in the window.
          core.engine.want_body(now);
          match core.engine.handle(now, &[]) {
            Ok(step) if matches!(step.into_event(), Some(ServerEvent::End)) => {
              core.body_state = BodyState::Ended;
              ended = true;
            }
            Ok(_) => {}
            Err(fault) => {
              let err = Error::from(fault);
              core.record_conn_error(err.clone());
              core.fail_active_body(err);
              core.rare = core.rare.wrapping_add(1);
              ended = true;
            }
          }
        }
        if !ended {
          core.body_state = BodyState::Abandoned;
          core.engine.abandon_body(now);
        }
      }
      (true, began, None)
    });
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> DirectRead for ServerBodySource<T, C> {
  fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    if into.is_empty() {
      return Poll::Ready(Ok(0));
    }
    if let Some(err) = &self.failed {
      return Poll::Ready(Err(err.clone()));
    }
    if self.finished {
      return Poll::Ready(Ok(0));
    }
    if let Err(err) = self.ensure_begun() {
      return Poll::Ready(Err(err));
    }

    let exchange_no = self.exchange_no;
    let to_come = &mut self.to_come;
    #[cfg(fulmar_loom)]
    let faults = self.link.faults;

    let outcome = self.link.poll_party(Party::Reader, cx, |core, waker| {
      let (out, drop_io, wake_self) = core.pump(
        Party::Reader,
        waker,
        PumpGoal::BodyDirect {
          exchange_no,
          into,
          to_come,
        },
        #[cfg(fulmar_loom)]
        faults,
      );
      let ready = match out {
        PumpOutcome::Pending => None,
        PumpOutcome::BodyEnd => {
          let trailers = if core.exchange_no == exchange_no {
            core.body_trailers.take().map(|boxed| *boxed)
          } else {
            None
          };
          Some((PumpOutcome::BodyEnd, trailers))
        }
        other => Some((other, None)),
      };
      (ready, drop_io, wake_self)
    });

    match outcome {
      Poll::Pending => Poll::Pending,
      Poll::Ready((PumpOutcome::BodyDirect(n), _)) => Poll::Ready(Ok(n)),
      Poll::Ready((PumpOutcome::BodyEnd, trailers)) => {
        self.finished = true;
        self.to_come = BodyLength::Exact(0);
        if trailers.is_some() {
          self.trailers = trailers;
        }
        Poll::Ready(Ok(0))
      }
      Poll::Ready((PumpOutcome::BodyErr(err), _)) => {
        self.failed = Some(err.clone());
        Poll::Ready(Err(err))
      }
      Poll::Ready(_) => {
        let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
        self.failed = Some(err.clone());
        Poll::Ready(Err(err))
      }
    }
  }
}
