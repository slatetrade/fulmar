#![cfg(feature = "smol")]

//! Smol runtime socket tests (`https` and `prior_knowledge`) for `fulmar_h2::H2` and
//! `fulmar_net::ClientPool`.

mod pooled_common;

type SmolNet = agnostic_net::smol::Net;

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[test]
fn https() {
  smol::block_on(pooled_common::run_https_socket_test::<SmolNet>());
}

#[test]
fn prior_knowledge() {
  smol::block_on(pooled_common::run_prior_knowledge_socket_test::<SmolNet>());
}
