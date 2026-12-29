#![forbid(unsafe_code)]

use curl::easy::Easy2;
use sockets_client_common::{Config, Protocol};
use sockets_client_curl::{Collector, easy, validate_response};
use std::{cell::RefCell, sync::Arc};

thread_local! { static HANDLE: RefCell<Option<Easy2<Collector>>> = const { RefCell::new(None) }; }

fn run() -> Result<(), String> {
  let config = Config::parse()?;
  if config.protocol == Protocol::H2 && config.concurrency > 1 {
    return Err(
      "libcurl easy cannot multiplex concurrent requests on one HTTP/2 connection".into(),
    );
  }
  let target = Arc::new(config.clone());
  let version = curl::Version::get();
  eprintln!(
    "libcurl {} TLS {:?}",
    version.version(),
    version.ssl_version()
  );
  sockets_client_common::run_blocking(config, move || {
    HANDLE.with(|slot| {
      let mut slot = slot.borrow_mut();
      if slot.is_none() {
        *slot = Some(easy(&target)?);
      }
      let handle = slot.as_mut().expect("curl handle");
      handle.get_mut().clear();
      handle.perform().map_err(|e| e.to_string())?;
      validate_response(handle, target.protocol)
    })
  })
}

fn main() {
  if let Err(error) = run() {
    eprintln!("{error}");
    std::process::exit(1);
  }
}
