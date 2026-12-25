//! What threads share state with: the standard library's types, or those of `loom` in a model.

#[cfg(fulmar_loom)]
pub(crate) use loom::sync::{Arc, Mutex, atomic::AtomicBool};
#[cfg(not(fulmar_loom))]
pub(crate) use std::sync::{Arc, Mutex, atomic::AtomicBool};
