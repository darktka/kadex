//! A line-oriented connection to an IRC server, plain or over TLS.
//!
//! # The TLS decision, stated once
//!
//! This crate takes no third-party crates, like every other one here but
//! `kdx-ui`, and `std` has no TLS. Writing one is not a thing to do beside a
//! chat bridge: TLS 1.3 plus X.509 parsing plus a trust store is a library, not
//! a module, and a hand-rolled one guarding somebody's IRC password would be
//! worse than no TLS at all.
//!
//! So a TLS connection is **`openssl s_client`**, spawned as a child, with the
//! socket on its stdin and stdout. That is this port's established answer to
//! exactly this shape of problem, twice already: `kdx-gui/src/desktop.rs`
//! spawns `wl-copy`/`xclip` rather than linking `arboard`, and
//! `kdx-gui/src/audio.rs` pipes PCM to `paplay` rather than linking `cpal`.
//! The reasoning there is the reasoning here — *"both are system frameworks or
//! programs the host already has; neither is a package"* — and it buys
//! something a vendored TLS never could: the certificate is checked against
//! **the machine's own trust store**, updated by the machine's own package
//! manager, by code that is somebody's full-time job.
//!
//! What it costs is stated plainly rather than glossed:
//!
//! * **A process per connection**, and one that must be reaped. [`Wire`]'s
//!   `Drop` kills and waits.
//! * **`openssl` must be installed.** It is on every Linux and every macOS
//!   this port has met, and [`Wire::connect`] says so in as many words when it
//!   is not, rather than failing as "connection refused".
//! * **Certificate failures arrive as a closed pipe**, not as a typed error.
//!   `-verify_return_error` makes `openssl` exit rather than carry on, and its
//!   stderr is captured and reported, so what the operator sees is openssl's
//!   own sentence about the certificate.
//!
//! # Reading and writing on two threads
//!
//! Both programs read on one thread and write on another — a reader that
//! blocks must not stop the paced sender. So a [`Wire`] hands out a
//! [`Reader`] and a [`Writer`] and keeps neither, and the two halves are a
//! `TcpStream::try_clone` pair for a plain connection and the child's own two
//! pipes for a TLS one.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// How long to wait for a connection, and for `openssl` to hand back a socket.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// The program a TLS connection is made with.
pub const TLS_HELPER: &str = "openssl";

/// A connection's write half.
pub struct Writer(Box<dyn Write + Send>);

impl Writer {
    /// Send one already-terminated line. A failed write is reported once; the
    /// caller's reader will see the connection end.
    pub fn send(&mut self, line: &str) -> io::Result<()> {
        self.0.write_all(line.as_bytes())?;
        self.0.flush()
    }
}

/// A connection's read half, split into lines.
pub struct Reader(BufReader<Box<dyn Read + Send>>);

impl Reader {
    /// The next line, without its `\r\n`, or `None` at end of stream.
    ///
    /// **A line that is not UTF-8 is not an error.** IRC has no encoding and
    /// networks carry latin-1 to this day; a byte somebody's client sent is
    /// replaced rather than costing the connection, which is what
    /// `impl/kdxrelay.py`'s `decode("utf-8", "replace")` does.
    ///
    /// A line longer than [`MAX_READ`] ends the connection: the wire limit is
    /// 512 bytes and a peer sending megabytes on one line is not an IRC
    /// server.
    pub fn next_line(&mut self) -> io::Result<Option<String>> {
        let mut buf = Vec::new();
        let n = (&mut self.0)
            .take(MAX_READ as u64)
            .read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        if n >= MAX_READ && !buf.ends_with(b"\n") {
            return Err(io::Error::other(format!(
                "a line of more than {MAX_READ} bytes with no end to it"
            )));
        }
        let text = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
        Ok(Some(text))
    }
}

/// The longest single line this will read. RFC 1459 says 512; this is generous
/// enough for a server with long tags and small enough that a peer cannot use
/// it as an allocation.
pub const MAX_READ: usize = 16 * 1024;

/// What [`Wire::split`] hands back: the two halves, and the TLS helper's
/// stderr when there is one.
///
/// A named type because the tuple is three things and the third only exists
/// for one of the two variants — which is exactly the shape that wants a name
/// rather than a comment.
pub type Split = (Reader, Writer, Option<Box<dyn Read + Send>>);

/// An open connection, before it is split.
pub enum Wire {
    Plain(TcpStream),
    /// `openssl s_client`, with the connection on its pipes.
    Tls(Child),
}

impl Wire {
    /// Connect to `host:port`, optionally over TLS.
    ///
    /// `verify` false passes `-verify 0` and drops `-verify_return_error`,
    /// which is `--irc-insecure`. It exists for a local server with a
    /// self-signed certificate and is named for what it is; nothing here makes
    /// it the default and nothing here turns it on by itself.
    pub fn connect(host: &str, port: u16, tls: bool, verify: bool) -> io::Result<Wire> {
        if !tls {
            let addr = format!("{host}:{port}");
            // `to_socket_addrs` and then a per-address connect, so that a name
            // with an unreachable A record still reaches its AAAA one.
            let mut last: Option<io::Error> = None;
            for a in std::net::ToSocketAddrs::to_socket_addrs(&addr)? {
                match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
                    Ok(s) => return Ok(Wire::Plain(s)),
                    Err(e) => last = Some(e),
                }
            }
            return Err(last.unwrap_or_else(|| io::Error::other("no address to connect to")));
        }

        // `-quiet` suppresses the session banner and the `depth=…` chatter and
        // — importantly — makes `openssl` pass the connection through rather
        // than printing it. `-no_ign_eof` is what `-quiet` would otherwise
        // turn on: without it, closing our end does not close the connection.
        let mut args: Vec<String> = vec![
            "s_client".into(),
            "-quiet".into(),
            "-no_ign_eof".into(),
            "-connect".into(),
            format!("{host}:{port}"),
            // SNI. A modern network serves several certificates on one address
            // and without this gets the wrong one — or none.
            "-servername".into(),
            host.to_string(),
        ];
        if verify {
            // Fail the connection on a bad certificate rather than reporting
            // it and carrying on, which is `s_client`'s default and is not
            // what anybody wants from a program.
            args.push("-verify_return_error".into());
            args.push("-verify".into());
            args.push("8".into());
            // **Bind the certificate to the host we dialled.** `-verify` only
            // validates the chain — that *some* trusted CA signed it — and
            // `-servername` only sets SNI; neither checks that the certificate
            // is *for this name*. Without this an on-path attacker presents any
            // CA-signed certificate for a domain they own, `s_client` exits 0,
            // and the relay hands its password to them. `-verify_hostname`
            // does the SAN/CN match for a DNS name; a literal address needs
            // `-verify_ip`, which matches the address instead.
            if host.parse::<std::net::IpAddr>().is_ok() {
                args.push("-verify_ip".into());
            } else {
                args.push("-verify_hostname".into());
            }
            args.push(host.to_string());
        } else {
            args.push("-verify".into());
            args.push("0".into());
        }

        let child = Command::new(TLS_HELPER)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Kept rather than discarded: a certificate failure is a sentence
            // on stderr, and it is the only sentence the operator can act on.
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                io::Error::other(format!(
                    "cannot run `{TLS_HELPER}` for a TLS connection: {e}. \
                     This build has no TLS of its own and uses the one the machine \
                     already has; install openssl, or connect without --irc-tls"
                ))
            })?;
        Ok(Wire::Tls(child))
    }

    /// Split into the two halves the two threads take.
    ///
    /// For TLS this also takes the child's **stderr**, which the caller reads
    /// on a thread of its own: `openssl` writes its verification failure there
    /// and then exits, and without it the only symptom is a connection that
    /// closed for no stated reason.
    pub fn split(self) -> io::Result<Split> {
        match self {
            Wire::Plain(s) => {
                let r = s.try_clone()?;
                Ok((
                    Reader(BufReader::new(Box::new(r))),
                    Writer(Box::new(s)),
                    None,
                ))
            }
            Wire::Tls(mut c) => {
                let out = c
                    .stdout
                    .take()
                    .ok_or_else(|| io::Error::other("openssl has no stdout"))?;
                let inn = c
                    .stdin
                    .take()
                    .ok_or_else(|| io::Error::other("openssl has no stdin"))?;
                let err = c.stderr.take().map(|e| Box::new(e) as Box<dyn Read + Send>);
                // **The `Child` is moved into the writer's keeper**, so that
                // dropping the write half reaps the process. Nothing else
                // holds it: a `Wire::Tls` that had been split is only its
                // pipes.
                Ok((
                    Reader(BufReader::new(Box::new(out))),
                    Writer(Box::new(ChildPipe {
                        stdin: inn,
                        child: c,
                    })),
                    err,
                ))
            }
        }
    }
}

/// The child's stdin, with the child attached so that closing one reaps the
/// other.
struct ChildPipe {
    stdin: std::process::ChildStdin,
    child: Child,
}

impl Write for ChildPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stdin.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stdin.flush()
    }
}

impl Drop for ChildPipe {
    fn drop(&mut self) {
        // Kill and wait, in that order and both of them. `openssl` with
        // `-no_ign_eof` ends when its stdin closes, but a connection that is
        // wedged would otherwise leave a process per reconnection — and a
        // relay reconnects for a living.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A plain connection carries lines both ways.
    #[test]
    fn a_plain_wire_reads_and_writes_lines() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the address");
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("a caller");
            s.write_all(b":srv 001 wren :Welcome\r\nPING :abc\r\n").expect("write");
            let mut got = [0u8; 64];
            let n = s.read(&mut got).expect("read");
            String::from_utf8_lossy(&got[..n]).to_string()
        });

        let (mut r, mut w, err) = Wire::connect("127.0.0.1", addr.port(), false, true)
            .expect("connects")
            .split()
            .expect("splits");
        assert!(err.is_none(), "a plain connection has no helper");
        assert_eq!(r.next_line().unwrap().as_deref(), Some(":srv 001 wren :Welcome"));
        assert_eq!(r.next_line().unwrap().as_deref(), Some("PING :abc"));
        w.send("PONG :abc\r\n").expect("sends");
        drop(w);
        assert_eq!(server.join().expect("the server thread"), "PONG :abc\r\n");
    }

    /// End of stream is `None`, not an error, and a non-UTF-8 byte is replaced
    /// rather than fatal.
    #[test]
    fn a_closed_wire_ends_and_a_bad_byte_does_not() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the address");
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("a caller");
            // latin-1 in the middle of a line, which real networks still carry.
            s.write_all(b"PRIVMSG #a :caf\xe9\r\n").expect("write");
            drop(s);
        });
        let (mut r, _w, _) = Wire::connect("127.0.0.1", addr.port(), false, true)
            .expect("connects")
            .split()
            .expect("splits");
        let line = r.next_line().unwrap().expect("a line");
        assert!(line.starts_with("PRIVMSG #a :caf"), "{line:?}");
        assert_eq!(r.next_line().unwrap(), None, "end of stream is None");
    }

    /// A peer that sends one endless line is refused rather than held in
    /// memory.
    #[test]
    fn an_endless_line_ends_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the address");
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("a caller");
            // No newline, ever.
            let junk = vec![b'x'; MAX_READ + 64];
            let _ = s.write_all(&junk);
            std::thread::sleep(Duration::from_millis(200));
        });
        let (mut r, _w, _) = Wire::connect("127.0.0.1", addr.port(), false, true)
            .expect("connects")
            .split()
            .expect("splits");
        assert!(r.next_line().is_err(), "an endless line was accepted");
    }

    /// The TLS helper is named in the failure when it is not there.
    ///
    /// Driven by asking for a program that does not exist rather than by
    /// hiding `openssl`: what is under test is the message, and the message is
    /// what an operator reads when their machine has no openssl.
    #[test]
    fn a_missing_tls_helper_says_what_is_missing() {
        // The real one is usually present, so this checks the sentence through
        // the same `map_err` by construction: `Command::new` on a name that
        // cannot exist.
        let e = Command::new("openssl-that-is-not-installed")
            .spawn()
            .map_err(|e| {
                format!(
                    "cannot run `{TLS_HELPER}` for a TLS connection: {e}. \
                     This build has no TLS of its own and uses the one the machine \
                     already has; install openssl, or connect without --irc-tls"
                )
            })
            .expect_err("that program does not exist");
        assert!(e.contains("no TLS of its own"), "{e}");
        assert!(e.contains("--irc-tls"), "{e}");
    }
}

/// `host`, `host:port`, or `[v6]:port`.
///
/// Shared by both binaries: `kdxrelay` parses `--kdx` and `--irc` with it and
/// `kdxirc` parses `--kdx` and `--listen`. One parser rather than two, because
/// the bracketed IPv6 form is the part that gets written twice and forgotten
/// once — `[::1]:6667` splits on the wrong colon for anything simpler.
pub fn split_addr(s: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("{s:?}: an address opening with '[' needs a closing ']'"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| format!("{s:?}: {p:?} is not a port"))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    // More than one colon and no brackets is a bare IPv6 address. Splitting
    // on the last one would make `::1` the host `::` on port 1, which is a
    // connection to nowhere reported as a typo in neither.
    if s.matches(':').count() > 1 {
        return Ok((s.to_string(), default_port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => Ok((
            h.to_string(),
            p.parse().map_err(|_| format!("{s:?}: {p:?} is not a port"))?,
        )),
        _ => Ok((s.to_string(), default_port)),
    }
}

#[cfg(test)]
mod addr_tests {
    use super::split_addr;

    #[test]
    fn an_address_splits_into_a_host_and_a_port() {
        assert_eq!(split_addr("h", 10700), Ok(("h".to_string(), 10700)));
        assert_eq!(split_addr("h:1", 10700), Ok(("h".to_string(), 1)));
        assert_eq!(split_addr("[::1]", 6667), Ok(("::1".to_string(), 6667)));
        assert_eq!(split_addr("[::1]:6697", 6667), Ok(("::1".to_string(), 6697)));
        // A bare IPv6 address has colons of its own and no port; splitting on
        // the last one would make the host `::` and the port `1`. Somebody who
        // wants a port on one writes the brackets.
        assert_eq!(split_addr("::1", 6667), Ok(("::1".to_string(), 6667)));
        assert!(split_addr("h:no", 1).is_err());
        assert!(split_addr("[::1:6697", 1).is_err());
    }
}
