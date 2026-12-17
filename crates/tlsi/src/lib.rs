//! TLS inspection: local CA and per-host leaf certificates, HTTP/1.1
//! exchange observer and store, and the loopback CONNECT proxy.
#![deny(unsafe_code)]

pub mod body;
pub mod ca;
pub mod decide;
pub mod error;
pub mod http1;
pub mod proxy;
pub mod store;
pub mod upstream;

pub use body::{Preview, preview};
pub use ca::{LeafCache, LocalCa};
pub use decide::{ClientInfo, ClientResolver, Decision, PinSet, Policy, TunnelReason, decide};
pub use error::TlsiError;
pub use http1::{Exchange, ExchangeState, Http1Observer};
pub use proxy::{Proxy, ProxyDeps, ProxyEvent, RESOLVE_TIMEOUT};
pub use store::{ExchangeFilter, ExchangeStore};
pub use upstream::{UpstreamTls, reject_own_ca, upstream_client_config, upstream_verifier};
