//! IPC protocol between `netsecd` and its clients.
//!
//! Wire format: every frame is a big-endian `u32` length followed by that many
//! payload bytes (see [`frame`]). The payload encoding is negotiated in the
//! `hello`/`welcome` handshake; protocol v1 only defines `"json"`.

pub mod fixtures;
pub mod frame;
pub mod v1;

/// Highest protocol version this crate speaks.
pub const PROTOCOL_VERSION: u32 = 1;

/// Payload encodings this crate can produce/consume.
pub const ENCODINGS: &[&str] = &["json"];
