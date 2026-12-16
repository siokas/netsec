//! Loopback forwarding DNS resolver. The forwarder is OS-free (sockets only);
//! `sysdns` talks to macOS's SystemConfiguration dynamic store.

#![deny(unsafe_code)]

mod forward;
mod policy;
pub mod sysdns;

pub use forward::{ForwardConfig, Forwarder, QueryRecord};
pub use policy::{Decision, Policy};
