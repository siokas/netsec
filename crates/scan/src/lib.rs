//! Local network device discovery, port scanning and read-only service inspection.

pub mod ports;
pub mod target;

pub use ports::TOP_100;
pub use target::{
    Attached, IfaceKind, Ipv4Net, Ipv4NetError, TargetError, iface_allowed, is_private,
    validate_target,
};
