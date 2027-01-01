//! Async drivers for the h1 opening handshake over the poll-based duplex.

use agnostic_lite::{LocalRuntimeLite as _, RuntimeLite};
use fulmar_trace::debug;
use futures_util::{AsyncReadExt, AsyncWriteExt};
use rand::SeedableRng as _;
use smol_str::SmolStr;
#[cfg(test)]
use websocket_proto::h1_proto::MAX_HEAD_BYTES;
use websocket_proto::{
  h1_proto::OwnedHead,
  handshake::{
    ExtraHeaders,
    h1::{ClientOptions as ProtoClientOptions, *},
  },
  negotiation::Negotiated,
};

use crate::{
  Duplex, RequestSummary,
  error::{AcceptError, ConnectError},
  options::{AcceptOptions, ClientOptions},
};

pub(crate) struct ClientOutcome {
  pub(crate) negotiated: Negotiated,
  pub(crate) head: OwnedHead,
  pub(crate) leftover: Vec<u8>,
}
pub(crate) struct ServerOutcome {
  pub(crate) negotiated: Negotiated,
  pub(crate) leftover: Vec<u8>,
  pub(crate) summary: RequestSummary,
}
pub(crate) struct PendingRequest {
  pub(crate) handshake: ServerExchange,
  pub(crate) summary: RequestSummary,
  pub(crate) buffered: Vec<u8>,
}

impl core::fmt::Debug for PendingRequest {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("PendingRequest")
      .field("handshake", &self.handshake)
      .field("summary", &self.summary)
      .field("buffered_len", &self.buffered.len())
      .finish_non_exhaustive()
  }
}

const READ_CHUNK: usize = 4096;

fn eof() -> std::io::Error {
  std::io::Error::from(std::io::ErrorKind::UnexpectedEof)
}

async fn read<S: Duplex>(s: &mut S, b: &mut [u8]) -> std::io::Result<usize> {
  match s.read(b).await? {
    0 => Err(eof()),
    n => Ok(n),
  }
}

async fn flush<S: Duplex>(s: &mut S, b: &[u8]) -> std::io::Result<usize> {
  s.write_all(b).await?;
  s.flush().await?;
  Ok(b.len())
}

pub(crate) async fn drive_client<R: RuntimeLite, S: Duplex>(
  mut stream: S,
  host: &str,
  path_and_query: &str,
  options: &ClientOptions,
) -> Result<(S, ClientOutcome), ConnectError> {
  let subs: Vec<&str> = options.subprotocols.iter().map(SmolStr::as_str).collect();
  let extras: Vec<(&str, &str)> = options
    .extra_headers
    .iter()
    .map(|(n, v)| (n.as_str(), v.as_str()))
    .collect();
  #[allow(unused_mut)]
  let mut popts = ProtoClientOptions::new(host, path_and_query)
    .with_subprotocols(&subs)
    .with_extra_headers(extras.as_slice());
  #[cfg(feature = "deflate")]
  if let Some(offer) = options.deflate {
    popts = popts.with_deflate(offer);
  }
  let mut seed = [0u8; 32];
  R::fill_random(&mut seed).map_err(std::io::Error::from)?;
  let mut rng = rand::rngs::StdRng::from_seed(seed);
  let mut ex = ClientExchange::new(popts, &mut rng)?;
  let n = flush(&mut stream, ex.output()).await?;
  ex.wrote(n);
  let mut buf = vec![0u8; READ_CHUNK];
  loop {
    let n = read(&mut stream, &mut buf).await?;
    let step = match ex.handle(buf.get(..n).unwrap_or(&[])) {
      Ok(step) => step,
      Err(ClientExchangeError::Handshake(e)) => return Err(e.into()),
      Err(ClientExchangeError::TooManyInterimResponses { limit }) => {
        return Err(ConnectError::TooManyInterimResponses { limit });
      }
    };
    match step {
      ClientStep::NeedMore => {}
      ClientStep::Complete {
        negotiated,
        head,
        leftover,
      } => {
        debug!(leftover = leftover.len(), "client handshake complete");
        return Ok((
          stream,
          ClientOutcome {
            negotiated,
            head,
            leftover,
          },
        ));
      }
      ClientStep::Refused { status, head } => {
        return Err(ConnectError::Rejected {
          status,
          head: Box::new(head),
        });
      }
    }
  }
}

pub(crate) async fn drive_server_request<S: Duplex>(
  stream: &mut S,
  options: &AcceptOptions,
) -> Result<PendingRequest, AcceptError> {
  let mut ex = ServerExchange::new();
  let mut buf = vec![0u8; READ_CHUNK];
  loop {
    let n = read(stream, &mut buf).await?;
    let err = match ex.handle(buf.get(..n).unwrap_or(&[])) {
      Ok(ServerProgress::NeedMore) => continue,
      Ok(ServerProgress::Upgrade(mut pending)) => {
        let view = pending.request();
        let summary = RequestSummary::from_view(&view);
        pending.validate_accept(&options.answer_to(&view))?;
        let buffered = ex.take_leftover();
        return Ok(PendingRequest {
          handshake: ex,
          summary,
          buffered,
        });
      }
      Ok(ServerProgress::Closed) => return Err(eof().into()),
      Ok(_) => ServerHandshakeError::NotAnUpgrade,
      Err(e) => e,
    };
    let status = ex.refuse(&err);
    let answered = status.is_some() && flush(stream, ex.output()).await.is_ok();
    debug!(status, answered, cause = %err, "upgrade refused");
    return Err(err.into());
  }
}

pub(crate) async fn finish_accept<S: Duplex>(
  mut stream: S,
  mut handshake: ServerExchange,
  summary: RequestSummary,
  buffered: Vec<u8>,
  options: &AcceptOptions,
) -> Result<(S, ServerOutcome), AcceptError> {
  let extras: Vec<(&str, &str)> = options
    .extra_headers
    .iter()
    .map(|(n, v)| (n.as_str(), v.as_str()))
    .collect();
  let negotiated = handshake.accept(&ExtraHeaders::from(extras.as_slice()))?;
  let n = flush(&mut stream, handshake.output()).await?;
  handshake.wrote(n);
  debug!(
    path_len = summary.path.len(),
    leftover = buffered.len(),
    "server handshake complete"
  );
  Ok((
    stream,
    ServerOutcome {
      negotiated,
      leftover: buffered,
      summary,
    },
  ))
}

pub(crate) async fn finish_reject<S: Duplex>(
  stream: &mut S,
  mut handshake: ServerExchange,
  status: u16,
  reason: &str,
) -> Result<(), AcceptError> {
  handshake.reject(&Rejection::new(status, reason))?;
  let n = flush(stream, handshake.output()).await?;
  handshake.wrote(n);
  debug!(status, "upgrade rejected");
  Ok(())
}

#[cfg(test)]
mod tests;
