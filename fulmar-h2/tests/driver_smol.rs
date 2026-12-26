#![cfg(feature = "smol")]

//! Smol runtime integration tests for the `fulmar-h2` client driver over loopback.

mod common;

type SmolNet = agnostic_net::smol::Net;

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
