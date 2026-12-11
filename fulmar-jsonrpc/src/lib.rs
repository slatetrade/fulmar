#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]

pub use jsonrpc_proto as proto;
pub use jsonrpc_proto::{ErrorCode, ErrorCodeKind, IdAllocator, RpcMethod};
