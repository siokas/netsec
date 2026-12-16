//! Local network device discovery, port scanning and read-only service inspection.

// The crate manifest allows unsafe code; only the route module (Task 2) opts in
// with `#[allow(unsafe_code)]`. Everything else stays denied.
#![deny(unsafe_code)]

pub mod ports;
pub mod target;

pub use ports::TOP_100;
pub use target::{
    Attached, IfaceKind, Ipv4Net, Ipv4NetError, TargetError, iface_allowed, is_private,
    validate_target,
};
