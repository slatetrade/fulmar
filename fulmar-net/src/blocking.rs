//! Blocking byte streams and dialer over [`std::net::TcpStream`], without an async runtime.

mod dial;
mod stream;
#[cfg(test)]
mod tests;

pub use dial::{Dialer, Forward};
pub use stream::NetStream;
