//! Local network device discovery, port scanning and read-only service inspection.

// The crate manifest allows unsafe code; only the route module (Task 2) opts in
// with `#[allow(unsafe_code)]`. Everything else stays denied.
#![deny(unsafe_code)]

pub mod arp;
pub mod attached;
pub mod connect;
pub mod error;
pub mod job;
pub mod names;
pub mod ports;
pub mod probe;
pub mod risk;
// The only module with `unsafe` (sysctl / if_nametoindex / getifaddrs FFI); each block has a SAFETY comment.
#[allow(unsafe_code)]
pub mod route;
pub mod target;

pub use attached::{attached_networks, from_devices};
pub use connect::{Limits, PortState, scan_ports};
pub use error::ScanError;
pub use job::{
    Accept, DIFFERENT_NETWORK, DnsServers, Env, HostResult, JobConfig, JobEvent, JobOutcome,
    JobStatus, Phase, PortSet, Profile, SystemEnv, run, run_expecting,
};
pub use names::{Names, os_guess, resolve_names};
pub use ports::TOP_100;
pub use risk::{Risk, Severity, risks};
pub use route::{default_gateway, iface_mac, parse_route_dump};
pub use target::{
    Attached, IfaceKind, Ipv4Net, Ipv4NetError, TargetError, iface_allowed, is_private,
    validate_target,
};
