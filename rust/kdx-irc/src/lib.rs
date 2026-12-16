//! The IRC bridge: a KDX room in a channel, and a channel in a KDX room.
//!
//! Two programs and one protocol layer.
//!
//! * **`kdxrelay`** is a bot. It logs in to a KDX server as an ordinary user
//!   and to an IRC network as an ordinary client, and repeats each side to the
//!   other. `docs/IRC-RELAY.md` is its manual.
//! * **`kdxirc`** is an IRC *server* that speaks KDX out the back, so any IRC
//!   client is a full KDX user. `docs/IRC-GATEWAY.md` is its manual.
//!
//! # Why this exists at all
//!
//! It is a feature the original had, from the other side: a KDX chat room's
//! settings carry *Make IRC Gateway* — *"allows a KDX chat room to become a
//! gateway/portal to an IRC chat room"* — implemented in the KDX **server**.
//! Neither of these is that. Both are ordinary clients of a stock vendor
//! server, which is what lets them work against a server nobody here runs.
//!
//! Ported from `impl/kdxrelay.py` and `impl/kdxirc.py`.
//!
//! # No third-party crates, and the one thing that needed an answer
//!
//! TLS. `std` has none, and writing one is not a thing to do beside a chat
//! bridge. The answer is this port's established one — `kdx-gui` spawns the
//! desktop's own clipboard helper rather than linking `arboard`, and pipes PCM
//! to `paplay` rather than linking `cpal` — so a TLS connection here is
//! `openssl s_client`, a program every Unix already has, with the system's own
//! trust store behind it. [`wire`] is that, and says the rest.

pub mod gateway;
pub mod irc;
pub mod link;
pub mod log;
pub mod names;
pub mod wire;
