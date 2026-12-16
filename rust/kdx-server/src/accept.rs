//! Accepting a connection: **this server's policy**, over `kdx_net::accept`.
//!
//! The responder itself — the four messages of §4.1a, the two rules that decide
//! whether a vendor client logs in, and the socket driver that runs them — moved
//! to [`kdx_net::accept`] when the client grew a DCC listener and a voice
//! listener (§8.1, §9.2). §8.2 is why there is one of it and not two:
//! `impl/kdx/dcc.py` has *two* responder paths, and "fixing one and testing
//! through the other is how the demanded-position rule appeared to still be
//! broken after it had been found".
//!
//! What is left here is what a **server** has and a client does not:
//!
//! * [`Gate`], a cap on handshakes running at once. A handshake spends a
//!   thread, a socket and thirty seconds on behalf of someone who has not
//!   authenticated, and both Python accept loops spawn one per connection with
//!   no cap at all.
//! * The entropy warning: one stamped line in the operator's log, once per
//!   process, when the challenge nonces came off the clock. A client answering
//!   one DCC call has no such log and nobody reading it, which is why
//!   `kdx_net::accept::Limits` takes a hook and this file is what fills it in.
//! * [`accept`], which is [`kdx_net::accept::accept_with`] with those limits.
//!
//! Everything else is a re-export, so every call site in this crate is
//! unchanged.

// Re-exports are not "uses" to a binary crate's dead-code pass.
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kdx_net::conn::Trace;
use std::net::TcpStream;

// Re-exported so every call site in this crate keeps its old spelling. A
// re-export is not a "use" to a binary crate's dead-code pass, which is why
// both of these need saying.
#[allow(unused_imports)]
pub use kdx_net::accept::{
    accept_with, read_opener, read_opener_with, responder, same_login, Accepted, AcceptError,
    Credentials, Identity, Limits, OsRandom, Role, HANDSHAKE_DEADLINE, HANDSHAKE_READ_TIMEOUT,
};
#[allow(unused_imports)]
pub use responder::{
    build_challenge, build_nonce, build_refusal, challenge_nonce, check_magics,
    check_token_subtype, demanded_pos, nonce_words, opener_field_len, opener_rest_len,
    parse_opener, verify_token, Opener, OpenerError, OpenerShape, TokenReject, NONCE_CLOCK_SKEW,
    NONCE_LEN, NONCE_TAG, OPENER_MAX, REFUSAL_LEN, SERVER_CHALLENGE_VERSION, STORY_POSITIONS,
};

/// How many handshakes a listener will run at once, by default.
///
/// Policy, not a recovered constant: both Python accept loops spawn a thread
/// per connection with no cap at all. A handshake is where a server does
/// unbounded work on behalf of someone who has not authenticated, so the cap
/// belongs next to it — see [`Gate`].
pub const DEFAULT_MAX_IN_FLIGHT: usize = 64;

/// What `kadexd` looks up a key with. Named here so the trait object in
/// `main.rs` keeps its old spelling.
pub use kdx_net::accept::KeyLookup;

/// Run one handshake with **this server's** limits.
///
/// The only difference from [`kdx_net::accept::accept`] is the entropy hook:
/// when the challenge nonce came off the clock rather than out of
/// `/dev/urandom`, an operator's log should say so once, and only a server has
/// an operator's log.
pub fn accept(
    stream: TcpStream,
    role: Role,
    lookup: &dyn KeyLookup,
    trace: Option<&mut Trace>,
) -> Result<Accepted, AcceptError> {
    accept_with(stream, role, lookup, trace, server_limits())
}

/// [`Limits::default`] plus the log line.
pub fn server_limits() -> Limits {
    Limits {
        on_degraded_entropy: Some(warn_entropy_degraded),
        ..Limits::default()
    }
}

/// Set by whichever handshake first drew off the fallback.
static ENTROPY_WARNED: AtomicBool = AtomicBool::new(false);

/// Say, once, that the challenges this process sends are not coming from the
/// OS.
///
/// **Said, not enforced.** Refusing the connection was the other option and it
/// is the wrong one: `/dev/urandom` is missing on a *platform*, not on a
/// connection, so refusing would turn one absent file into a server that
/// answers nobody — and it would do it silently too, since §4.4 gives every
/// refusal the same four messages and the same 44 bytes. `session.rs` already
/// refuses each *login* that reaches it, because a transfer key is a credential
/// rather than a nonce (§7.4) and a guessable one is worse than no session; the
/// responder paths that never reach a session — DCC, voice, tracker (§8.1,
/// §9.2, §7.9a) — are the ones this line is really for.
///
/// Once per process and not once per handshake, which would be a log flood any
/// peer could turn on by connecting. `swap` is a read-modify-write, so exactly
/// one of any number of concurrent handshakes sees `false`; `Relaxed` because
/// the flag orders nothing but itself, the same ordering [`Gate`] uses for the
/// same reason.
fn warn_entropy_degraded() {
    if ENTROPY_WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    // `crate::warn` rather than a bare `eprintln!`: the operator's log is one
    // stamped line per event, and a line that does not match the others is a
    // line their tooling drops.
    crate::warn(
        "/dev/urandom could not be read: this process's challenge nonces come from a hash \
         of the clock, which is guessable, so a login token captured from this server can \
         be replayed against it. Logins that reach the session layer are refused as well, \
         because a transfer key must not be guessable. Said once per process.",
    );
}

// --- admission -------------------------------------------------------------

/// A cap on handshakes running at once.
///
/// The listen loop is not this module's job, but the unbounded work is: a
/// handshake spends a thread, a socket and 30 seconds on behalf of someone
/// who has not authenticated, and both Python accept loops spawn one per
/// connection with no cap at all. Over the cap, close the socket immediately
/// without reading — a refusal is a message, and a peer we will not talk to
/// does not get one.
///
/// [`Gate::new`] is `const` so that the gate can be a `static`: a [`Slot`]
/// borrows its gate, and only a `'static` one can be moved into the thread
/// whose lifetime it is meant to bound.
///
/// ```ignore
/// static GATE: Gate = Gate::new(DEFAULT_MAX_IN_FLIGHT);
///
/// for stream in listener.incoming().flatten() {
///     match GATE.enter() {
///         // The slot moves into the thread and frees itself when the
///         // handshake ends, panic or not.
///         Some(slot) => { thread::spawn(move || { let _slot = slot; serve(stream) }); }
///         // Over the cap: close without reading. A refusal is a message,
///         // and a peer we will not talk to does not get one.
///         None => drop(stream),
///     }
/// }
/// ```
pub struct Gate {
    in_flight: AtomicUsize,
    cap: usize,
}

impl Gate {
    pub const fn new(cap: usize) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            cap,
        }
    }

    /// A slot, or `None` if the cap is reached. The slot frees itself when it
    /// is dropped, including on a panic, so a handshake that dies cannot leak
    /// one.
    ///
    /// A compare-and-swap loop rather than `fetch_update`: the workspace pins
    /// `rust-version = "1.75"` and the convenience forms that replaced it
    /// (`try_update`) arrived in 1.85, which `clippy::incompatible_msrv` is
    /// right to refuse.
    pub fn enter(&self) -> Option<Slot<'_>> {
        let mut n = self.in_flight.load(Ordering::Relaxed);
        loop {
            if n >= self.cap {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                n,
                n + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Slot { gate: self }),
                Err(actual) => n = actual,
            }
        }
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    pub fn cap(&self) -> usize {
        self.cap
    }
}

/// One in-flight handshake's place in a [`Gate`].
pub struct Slot<'a> {
    gate: &'a Gate,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.gate.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

// --- tests -----------------------------------------------------------------
//
// The golden transcript below was produced by driving `kdxsrv.handshake.run`
// with a scripted peer, and every line of it reproduces from the Python. The
// Python is checked against the vendor's own binaries in both directions, so
// agreeing with it is not agreeing with ourselves.
//
// The accept's story position is checked by reading the bytes off the wire,
// never by asking our own client whether it was satisfied: our client checks
// the accept's subtype byte and nothing else, which is exactly how this rule
// stayed hidden while two clean-room peers agreed with each other.

// --- tests -----------------------------------------------------------------
//
// The responder's own tests went to `kdx-net` with it. What is here is what is
// here: the admission gate, which is this file's whole reason for existing
// separately from the driver.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_caps_handshakes_and_frees_on_drop() {
        let gate = Gate::new(2);
        let a = gate.enter().expect("the first slot");
        let b = gate.enter().expect("the second slot");
        assert_eq!(gate.in_flight(), 2);
        assert!(gate.enter().is_none());
        drop(a);
        assert_eq!(gate.in_flight(), 1);
        let c = gate.enter().expect("a freed slot");
        assert!(gate.enter().is_none());
        drop((b, c));
        assert_eq!(gate.in_flight(), 0);
        assert_eq!(gate.cap(), 2);
    }

}
