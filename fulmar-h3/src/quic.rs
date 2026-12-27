//! What lies between quinn-proto and the rest of this crate.

pub(crate) mod tls;

pub(crate) use bytes::{Bytes as QuicBytes, BytesMut as QuicBuffer};
#[cfg(feature = "test-harness")]
pub(crate) use quinn_proto::crypto;
#[cfg(test)]
pub(crate) use quinn_proto::{
  ApplicationClose, ConnectionClose, Dir, StreamEvent, StreamId, TransportError, TransportErrorCode,
};
pub(crate) use quinn_proto::{
  ClientConfig as QuicClientConfig, ConnectError, Connection, ConnectionError, ConnectionHandle,
  ConnectionId, ConnectionIdGenerator, DatagramEvent, EcnCodepoint, Endpoint, EndpointConfig,
  EndpointEvent, Event as QuicEvent, IdleTimeout, Incoming, InvalidCid,
  RandomConnectionIdGenerator, ServerConfig as QuicServerConfig, Transmit as QuicTransmit,
  TransportConfig, VarInt,
};
