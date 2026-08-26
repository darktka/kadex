//! The KDX network layer: logging in, staying connected, and what is said.
//!
//! Sits on `kdx-proto`, which does the cipher and the framing. Written from
//! `protocol.md` and ported from `impl/kdx/`; see `rust/README.md` for the
//! rules the port follows.

pub mod account;
pub mod conn;
pub mod files;
pub mod folder;
pub mod handshake;
pub mod messages;
pub mod news;
pub mod settings;
pub mod tracker;
