//! OS-independent core of netsec: packet parsing, flow tracking and analysis.
//!
//! Data path: a [`source::PacketSource`] (one per capture backend) writes into a
//! preallocated [`pool`]; the single analysis thread drains it through
//! [`pipeline::Pipeline`], which parses packets, updates the [`flow`] table and
//! feeds the registered [`analyzer::Analyzer`]s. Nothing here allocates per packet.

pub mod analyzer;
pub mod flow;
pub mod names;
pub mod net;
pub mod parse;
pub mod pipeline;
pub mod pool;
pub mod rules;
pub mod source;
pub mod time;
pub mod verdict;

pub use time::Timestamp;
