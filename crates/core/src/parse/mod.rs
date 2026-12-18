//! Packet parsing. Everything here borrows from the capture buffer; the only
//! allocations are in [`tls`] and [`dns`], once per handshake or DNS answer.

pub mod dns;
pub mod ja4;
pub mod link;
pub mod packet;
pub mod tls;

pub use link::DiscoveryProto;
pub use packet::{ArpInfo, L4, Net, ParseError, ParsedPacket, TcpFlags, parse_packet};
