//! CLI entry point for `grpc-probe`:
//! - `grpc-probe server <address> [<certificate> <key>]`
//! - `grpc-probe client <uri> <case> [<certificate>]`
//! - `grpc-probe certificate <certificate> <key>`

#![forbid(unsafe_code)]

use std::{
  env,
  net::SocketAddr,
  path::{Path, PathBuf},
  process::ExitCode,
};

#[tokio::main]
async fn main() -> ExitCode {
  match run().await {
    Ok(()) => ExitCode::SUCCESS,
    Err(err) => {
      eprintln!("grpc-probe: {err}");
      ExitCode::FAILURE
    }
  }
}

async fn run() -> Result<(), String> {
  let args: Vec<String> = env::args().skip(1).collect();
  match args.as_slice() {
    [cmd, addr_str] if cmd == "server" => {
      let addr: SocketAddr = addr_str
        .parse()
        .map_err(|err| format!("invalid address {addr_str}: {err}"))?;
      grpc_probe::server::run_server(addr, None).await
    }
    [cmd, addr_str, cert, key] if cmd == "server" => {
      let addr: SocketAddr = addr_str
        .parse()
        .map_err(|err| format!("invalid address {addr_str}: {err}"))?;
      grpc_probe::server::run_server(addr, Some((PathBuf::from(cert), PathBuf::from(key)))).await
    }
    [cmd, uri, case] if cmd == "client" => grpc_probe::client::run_case(uri, case, None).await,
    [cmd, uri, case, cert] if cmd == "client" => {
      grpc_probe::client::run_case(uri, case, Some(Path::new(cert))).await
    }
    [cmd, cert, key] if cmd == "certificate" => {
      grpc_probe::tls::generate_certificate(Path::new(cert), Path::new(key))
    }
    _ => Err(
      "usage:\n  grpc-probe server <address> [<certificate> <key>]\n  grpc-probe client <uri> <case> [<certificate>]\n  grpc-probe certificate <certificate> <key>"
        .to_owned(),
    ),
  }
}
