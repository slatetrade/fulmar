#![cfg(feature = "smol")]

//! Smol runtime integration tests for the `fulmar-h2` client and server drivers over loopback.

mod common;

use std::future::Future;

type SmolNet = agnostic_net::smol::Net;

#[derive(Clone)]
struct SmolSpawner;

impl common::TaskSpawner for SmolSpawner {
  fn spawn_bg<F: Future<Output = ()> + Send + 'static>(&self, fut: F) {
    smol::spawn(fut).detach();
  }
}

#[test]
fn a_thousand_requests() {
  smol::block_on(common::run_thousand_over_loopback::<SmolNet, _, _>(
    smol::spawn,
  ));
}

#[test]
fn against_hyper() {
  smol::block_on(common::run_against_hyper::<SmolNet, _, _>(smol::spawn));
}

#[test]
fn both_ways_at_once() {
  smol::block_on(common::run_both_ways_at_once_loopback::<SmolNet, _, _>(
    smol::spawn,
  ));
}

#[test]
fn server_a_thousand_exchanges_plain() {
  smol::block_on(common::run_server_thousand_loopback::<SmolNet, _>(
    SmolSpawner,
    false,
  ));
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[test]
fn server_a_thousand_exchanges_tls() {
  smol::block_on(common::run_server_thousand_loopback::<SmolNet, _>(
    SmolSpawner,
    true,
  ));
}

#[test]
fn server_against_hypers_client_plain() {
  smol::block_on(common::run_server_against_hyper_client::<SmolNet, _>(
    SmolSpawner,
    false,
  ));
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[test]
fn server_against_hypers_client_tls() {
  smol::block_on(common::run_server_against_hyper_client::<SmolNet, _>(
    SmolSpawner,
    true,
  ));
}

#[test]
fn an_echo() {
  smol::block_on(common::run_an_echo_loopback::<SmolNet, _>(SmolSpawner));
}

#[cfg(feature = "websocket")]
#[test]
fn a_host_of_its_own() {
  smol::block_on(common::run_a_host_of_its_own_loopback::<SmolNet, _>(
    SmolSpawner,
  ));
}

#[cfg(feature = "websocket")]
#[test]
fn websocket_both_roles() {
  smol::block_on(common::run_websocket_both_roles_loopback::<SmolNet, _>(
    SmolSpawner,
  ));
}

#[test]
fn against_hyper_tunnels() {
  smol::block_on(common::run_against_hyper_tunnels::<SmolNet, _>(SmolSpawner));
}
