#![forbid(unsafe_code)]

use curl::{
  easy::Easy2,
  multi::{Easy2Handle, Multi, MultiWaker},
};
use sockets_client_common::{Config, Protocol};
use sockets_client_curl::{Collector, easy, validate_response};
use std::{collections::HashMap, sync::mpsc, thread, time::Duration};
use tokio::sync::oneshot;

type Reply = oneshot::Sender<Result<(), String>>;
type Pending = HashMap<usize, (Easy2Handle<Collector>, Reply)>;

fn drive(
  config: Config,
  requests: mpsc::Receiver<Reply>,
  ready: mpsc::Sender<Result<MultiWaker, String>>,
) -> Result<(), String> {
  let mut multi = Multi::new();
  let connections = if config.protocol == Protocol::H2 {
    1
  } else {
    config.concurrency
  };
  let setup = (|| -> Result<(), String> {
    multi.pipelining(false, true).map_err(|e| e.to_string())?;
    multi
      .set_max_host_connections(connections)
      .map_err(|e| e.to_string())?;
    multi
      .set_max_total_connections(connections)
      .map_err(|e| e.to_string())?;
    multi
      .set_max_connects(connections)
      .map_err(|e| e.to_string())?;
    multi
      .set_max_concurrent_streams(config.concurrency.max(100))
      .map_err(|e| e.to_string())?;
    Ok(())
  })();
  if let Err(error) = setup {
    let _ = ready.send(Err(error.clone()));
    return Err(error);
  }
  ready.send(Ok(multi.waker())).map_err(|e| e.to_string())?;
  let mut active = Pending::new();
  let mut idle = Vec::<Easy2<Collector>>::new();
  let mut next_token = 0usize;
  let mut disconnected = false;
  loop {
    loop {
      let reply = match requests.try_recv() {
        Ok(reply) => reply,
        Err(mpsc::TryRecvError::Empty) => break,
        Err(mpsc::TryRecvError::Disconnected) => {
          disconnected = true;
          break;
        }
      };
      let mut handle = match idle.pop() {
        Some(handle) => handle,
        None => match easy(&config) {
          Ok(handle) => handle,
          Err(error) => {
            let _ = reply.send(Err(error));
            continue;
          }
        },
      };
      handle.get_mut().clear();
      let mut handle = match multi.add2(handle) {
        Ok(handle) => handle,
        Err(error) => {
          let _ = reply.send(Err(error.to_string()));
          continue;
        }
      };
      let token = next_token;
      next_token = next_token.wrapping_add(1);
      if let Err(error) = handle.set_token(token) {
        let _ = reply.send(Err(error.to_string()));
        continue;
      }
      active.insert(token, (handle, reply));
    }
    multi.perform().map_err(|e| e.to_string())?;
    let mut finished = Vec::new();
    multi.messages(|message| {
      if let Ok(token) = message.token() {
        if let Some((handle, _)) = active.get(&token) {
          if let Some(result) = message.result_for2(handle) {
            finished.push((token, result.map_err(|e| e.to_string())));
          }
        }
      }
    });
    for (token, result) in finished {
      let (handle, reply) = active.remove(&token).expect("finished curl transfer");
      let easy = multi.remove2(handle).map_err(|e| e.to_string())?;
      let result = result.and_then(|()| validate_response(&easy, config.protocol));
      let _ = reply.send(result);
      idle.push(easy);
    }
    if disconnected && active.is_empty() {
      break;
    }
    multi
      .poll(&mut [], Duration::from_secs(10))
      .map_err(|e| e.to_string())?;
  }
  Ok(())
}

fn run() -> Result<(), String> {
  let config = Config::parse()?;
  let version = curl::Version::get();
  eprintln!(
    "libcurl {} TLS {:?}",
    version.version(),
    version.ssl_version()
  );
  let (tx, rx) = mpsc::channel();
  let (ready_tx, ready_rx) = mpsc::channel();
  let actor_config = config.clone();
  let actor = thread::spawn(move || drive(actor_config, rx, ready_tx));
  let waker = ready_rx.recv().map_err(|e| e.to_string())??;
  let request_tx = tx.clone();
  let request_waker = waker.clone();
  let result = sockets_client_common::run(config, move || {
    let tx = request_tx.clone();
    let waker = request_waker.clone();
    async move {
      let (reply, result) = oneshot::channel();
      tx.send(reply).map_err(|e| e.to_string())?;
      waker.wakeup().map_err(|e| e.to_string())?;
      result.await.map_err(|e| e.to_string())?
    }
  });
  drop(tx);
  let _ = waker.wakeup();
  let actor_result = actor.join().map_err(|_| "curl driver panicked")?;
  result?;
  actor_result
}

fn main() {
  if let Err(error) = run() {
    eprintln!("{error}");
    std::process::exit(1);
  }
}
