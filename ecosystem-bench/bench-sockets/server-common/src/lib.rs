#![forbid(unsafe_code)]

use std::{env, error::Error, net::SocketAddr, path::PathBuf};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub const UP_LEN: usize = 500_000;
pub const UP_16M_LEN: usize = 16 * 1024 * 1024;
pub const LONG_LEN: usize = 256 * 1024 * 1024;
pub static SMALL: [u8; 400] = [b'a'; 400];
pub static DOWN: [u8; 500_000] = [b'a'; 500_000];
pub static ZERO_CHUNK: [u8; 16 * 1024] = [0; 16 * 1024];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
  H1,
  H2,
}

pub struct Config {
  pub addr: SocketAddr,
  pub protocol: Protocol,
  pub tls: Option<(PathBuf, PathBuf)>,
}

pub fn arguments() -> Result<Config> {
  let args: Vec<_> = env::args_os().skip(1).collect();
  if args.len() != 4 {
    return Err("usage: server PORT h1|h2 CERT KEY (use - - for plaintext)".into());
  }
  let port: u16 = args[0].to_str().ok_or("invalid port")?.parse()?;
  let protocol = match args[1].to_str() {
    Some("h1") => Protocol::H1,
    Some("h2") => Protocol::H2,
    _ => return Err("protocol must be h1 or h2".into()),
  };
  let cert = PathBuf::from(&args[2]);
  let key = PathBuf::from(&args[3]);
  let tls = match (cert.as_os_str() == "-", key.as_os_str() == "-") {
    (true, true) => None,
    (false, false) => Some((cert, key)),
    _ => return Err("certificate and key must both be paths or both be -".into()),
  };
  Ok(Config {
    addr: SocketAddr::from(([127, 0, 0, 1], port)),
    protocol,
    tls,
  })
}

#[cfg(feature = "count")]
#[global_allocator]
static ALLOCATOR: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

/// Starts the allocation-count control channel in counting builds.
#[cfg(feature = "count")]
pub fn start_counter() {
  std::thread::spawn(|| {
    use std::io::{Read, Write};
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let mut command = [0; 6];
    while input.read_exact(&mut command).is_ok() {
      if &command != b"count\n" {
        break;
      }
      let stats = ALLOCATOR.stats();
      let allocations = stats.allocations.saturating_add(stats.reallocations);
      if writeln!(output, "COUNT {allocations}").is_err() || output.flush().is_err() {
        break;
      }
    }
  });
}

#[cfg(not(feature = "count"))]
#[inline]
pub fn start_counter() {}
