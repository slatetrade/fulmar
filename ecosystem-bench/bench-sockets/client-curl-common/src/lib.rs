#![forbid(unsafe_code)]

use curl::easy::{Easy2, Handler, HttpVersion, SslVersion, WriteError};
use sockets_client_common::{Config, Method, Protocol, validate};
use std::time::Duration;

#[derive(Default)]
pub struct Collector {
  body: Vec<u8>,
  h1: bool,
  h2: bool,
}

impl Collector {
  pub fn clear(&mut self) {
    self.body.clear();
    self.h1 = false;
    self.h2 = false;
  }
}

impl Handler for Collector {
  fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
    if self.body.len() + data.len() > 4096 {
      return Ok(0);
    }
    self.body.extend_from_slice(data);
    Ok(data.len())
  }

  fn header(&mut self, data: &[u8]) -> bool {
    if data.starts_with(b"HTTP/") {
      self.h1 = data.starts_with(b"HTTP/1.1 ");
      self.h2 = data.starts_with(b"HTTP/2 ");
    }
    true
  }
}

pub fn easy(config: &Config) -> Result<Easy2<Collector>, String> {
  let mut easy = Easy2::new(Collector::default());
  easy.url(&config.url).map_err(|e| e.to_string())?;
  easy.proxy("").map_err(|e| e.to_string())?;
  easy.tcp_nodelay(true).map_err(|e| e.to_string())?;
  easy
    .timeout(Duration::from_secs(30))
    .map_err(|e| e.to_string())?;
  easy
    .http_version(match config.protocol {
      Protocol::H1 => HttpVersion::V11,
      Protocol::H2 => HttpVersion::V2PriorKnowledge,
    })
    .map_err(|e| e.to_string())?;
  easy.pipewait(true).map_err(|e| e.to_string())?;
  if let Some(ca) = &config.ca {
    easy.cainfo(ca).map_err(|e| e.to_string())?;
    easy
      .ssl_min_max_version(SslVersion::Tlsv13, SslVersion::Tlsv13)
      .map_err(|e| e.to_string())?;
    easy.ssl_sessionid_cache(false).map_err(|e| e.to_string())?;
  }
  match config.method {
    Method::Get => easy.get(true).map_err(|e| e.to_string())?,
    Method::Post => {
      easy.post(true).map_err(|e| e.to_string())?;
      easy
        .post_fields_copy(&[b'a'; 200])
        .map_err(|e| e.to_string())?;
    }
  }
  Ok(easy)
}

pub fn validate_response(easy: &Easy2<Collector>, protocol: Protocol) -> Result<(), String> {
  let status = easy.response_code().map_err(|e| e.to_string())? as u16;
  let content_type = easy.content_type_bytes().map_err(|e| e.to_string())?;
  let data = easy.get_ref();
  let version_ok = match protocol {
    Protocol::H1 => data.h1,
    Protocol::H2 => data.h2,
  };
  validate(status, version_ok, content_type, &data.body)
}
