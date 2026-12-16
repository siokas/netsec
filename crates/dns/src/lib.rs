//! Loopback forwarding DNS resolver. OS-free: sockets only.

mod forward;
mod policy;

pub use forward::{ForwardConfig, Forwarder, QueryRecord};
pub use policy::{Decision, Policy};
