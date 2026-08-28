//! Asking the router to open the DCC port, the way the original client does.
//!
//! A port of `impl/kdx/upnp.py`. KDX's peer-to-peer half — DCC, and so voice
//! (§9) and any direct connection — needs an **inbound** port, which behind a
//! home router means a forwarding rule. The original client offers to make that
//! rule itself ("Configure UPnP Router for DCC", with a "UPnP Journal" window to
//! see what happened), and this is the same feature.
//!
//! # This is not KDX's protocol, and it is not anybody's secret
//!
//! Written against the published UPnP Internet Gateway Device standard. Nothing
//! here was recovered from a binary and nothing here is in `protocol.md`; the
//! clean-room boundary does not apply, because there is nothing on the far side
//! of it. What *is* KDX's is the reason: [`crate::dcc`] cannot be reached from
//! outside a NAT without it.
//!
//! # Why it is in `kdx-net`
//!
//! It is `std` only — no framework, no crate — so a binary that never calls it
//! pays nothing, and **both** programs have a use for it: a client needs its DCC
//! port reachable and a server needs its listening port reachable. Putting it in
//! `kdx-gui` would have made the second impossible.
//!
//! # Two deliberate differences from the original
//!
//! * It also accepts **WANPPPConnection**, which is what routers on a PPPoE line
//!   expose instead of WANIPConnection, and which the original ignores.
//! * It **removes** the mapping when the client exits, and asks for a lease, so
//!   a laptop that comes and goes does not leave rules behind on the router for
//!   ever. The original leaves them.
//!
//! # No HTTP client and no XML parser
//!
//! There is neither in `std` and there is not going to be a crate for either, so
//! this carries the smallest version of each that does the job: [`get`] and
//! `post` speak enough HTTP/1.1 to fetch a description and send a SOAP body, and [`service_in`]
//! scans the description for one element rather than building a tree. Both are
//! narrow on purpose and both say so where they stop.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The SSDP multicast group and port, from the standard.
pub const SSDP_ADDR: &str = "239.255.255.250";
pub const SSDP_PORT: u16 = 1900;

/// The two services that can carry a port mapping.
///
/// The original client asks for the first only; a router on a PPPoE line
/// answers to the second.
pub const SERVICES: [&str; 2] = [
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

/// What the rule is called on the router's own screen.
pub const DESCRIPTION: &str = "KDX DCC";

/// How long a mapping is asked for, in seconds.
///
/// **Zero means "until it is removed"**, which is what the standard says and
/// what most routers do; some refuse a zero lease and some quietly cap it. This
/// asks for zero *and* deletes on the way out, because neither on its own is
/// reliable and the pair costs nothing.
pub const LEASE_SECONDS: u32 = 0;

/// What happened, in order — the original client shows exactly this.
///
/// Kept because every failure here is somebody else's: a router that does not
/// answer, answers with something else, or refuses the mapping. A line of "it
/// did not work" helps nobody.
#[derive(Default, Debug, Clone)]
pub struct Journal {
    lines: Vec<String>,
}

impl Journal {
    pub fn new() -> Journal {
        Journal::default()
    }

    /// Add a line, stamped.
    pub fn say(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.lines.push(format!("{}  {text}", clock()));
    }

    /// Add a line that is **already** stamped.
    ///
    /// For folding one journal into another: a worker keeps its own while it
    /// works — [`say`] takes `&mut self`, and holding a shared lock for the
    /// length of a network search would freeze whatever is displaying it — and
    /// hands the lines over at the end. Re-stamping them there would date every
    /// line to the moment the search finished, which is exactly the information
    /// a journal is read for.
    ///
    /// [`say`]: Journal::say
    pub fn push_line(&mut self, line: String) {
        self.lines.push(line);
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }
}

/// `HH:MM:SS`, for a journal line.
///
/// Local time is not available without a crate and is not worth one here: these
/// lines are read next to each other, so what matters is the interval between
/// them and not the wall clock. UTC is said outright rather than left to be
/// assumed.
fn clock() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    format!("{h:02}:{m:02}:{s:02}Z")
}

// -----------------------------------------------------------------------------
// Discovery
// -----------------------------------------------------------------------------

/// M-SEARCH for a gateway; returns the `LOCATION` urls that answered.
///
/// `to` overrides where the search is sent, **which is how this is tested
/// without a router on the network** — the Python says the same thing about its
/// own parameter, and it is the only reason either exists.
pub fn discover(timeout: Duration, retries: usize, to: Option<SocketAddr>, j: &mut Journal) -> Vec<String> {
    let target = match to {
        Some(a) => a,
        None => match (SSDP_ADDR, SSDP_PORT).to_socket_addrs().ok().and_then(|mut a| a.next()) {
            Some(a) => a,
            None => {
                j.say("Could not resolve the SSDP address.");
                return Vec::new();
            }
        },
    };
    // **Pin the multicast egress interface by binding to the LAN address.**
    // `std` exposes no `IP_MULTICAST_IF`, so which NIC the M-SEARCH leaves is
    // otherwise the kernel's choice — and on a machine with a VPN (Tailscale),
    // Docker bridges or a co-hosted server, it leaves the wrong one and the
    // router never hears it. Binding to the address that *routes toward* the
    // SSDP group forces the search out that interface. The loopback test (a
    // named `to`) keeps `0.0.0.0`, since it must reach 127.0.0.1.
    let bind_ip = match to {
        Some(_) => "0.0.0.0".to_string(),
        None => local_ip_towards(SSDP_ADDR).unwrap_or_else(|e| {
            j.say(format!(
                "Could not tell which interface reaches the router ({e}); searching on all."
            ));
            "0.0.0.0".to_string()
        }),
    };
    let sock = match UdpSocket::bind((bind_ip.as_str(), 0)) {
        Ok(s) => s,
        Err(e) => {
            j.say(format!("Could not open a socket to search with: {e}"));
            return Vec::new();
        }
    };
    if let Ok(local) = sock.local_addr() {
        j.say(format!("Searching from {local}."));
    }
    // Two hops: a home network is one, and a second costs nothing and covers a
    // router behind a bridge.
    let _ = sock.set_multicast_ttl_v4(2);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));

    let mut found: Vec<String> = Vec::new();
    for _ in 0..retries.max(1) {
        for service in SERVICES {
            let msg = format!(
                "M-SEARCH * HTTP/1.1\r\n\
                 HOST: {}:{}\r\n\
                 MAN: \"ssdp:discover\"\r\n\
                 MX: 1\r\n\
                 ST: {service}\r\n\r\n",
                target.ip(),
                target.port()
            );
            if let Err(e) = sock.send_to(msg.as_bytes(), target) {
                j.say(format!("Could not send discover packet: {e}"));
                return found;
            }
        }
        j.say("Sent discover packet.");
        let end = Instant::now() + timeout;
        let mut buf = [0u8; 4096];
        while Instant::now() < end {
            let n = match sock.recv_from(&mut buf) {
                Ok((n, _)) => n,
                // A timeout is the ordinary case: nothing has answered *yet*.
                Err(_) => continue,
            };
            // Latin-1: an SSDP header is ASCII, and a router that sends
            // something else must not stop the search.
            let head: String = buf[..n].iter().map(|&b| b as char).collect();
            match header(&head, "LOCATION") {
                None => j.say("Received incompatible discover reply."),
                // **One line per ROUTER, not per reply.** Two M-SEARCHes go
                // out, one per service in `SERVICES`, and a gateway that
                // offers both answers both — so the journal used to read
                // "Received good discover reply." twice for a single router,
                // which is what somebody looking at it would take for two.
                // The picture is what showed it.
                Some(loc) if found.contains(&loc) => {}
                Some(loc) => {
                    j.say("Received good discover reply.");
                    found.push(loc);
                }
            }
        }
        if !found.is_empty() {
            break;
        }
    }
    if found.is_empty() {
        // Not the final verdict — a router that does not announce over SSDP may
        // still serve its description at the gateway, which `map_port` tries
        // next. The "forward it yourself" advice waits until that fails too.
        j.say("No reply to the SSDP search.");
    }
    found
}

/// One header's value out of an HTTP-shaped block, case-insensitively.
pub fn header(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(name) {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

// -----------------------------------------------------------------------------
// The smallest HTTP that will do
// -----------------------------------------------------------------------------

/// A response: the status line's code, and the body.
pub struct Response {
    pub status: u16,
    pub body: String,
}

/// GET one URL.
///
/// **What it does not do**, said here rather than discovered: no redirects, no
/// HTTPS, no keep-alive, no authentication. A UPnP gateway is a device on the
/// local network that answers plain HTTP on a port it advertised, and every one
/// of those would be a way for this to be bigger without being more useful.
/// Chunked bodies *are* decoded, because routers send them and the alternative
/// is XML with chunk lengths sprinkled through it.
pub fn get(url: &str, timeout: Duration) -> Result<Response, String> {
    let (host, port, path) = split_url(url)?;
    let mut sock = dial(&host, port, timeout)?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    read_response(&mut sock)
}

/// Connect, with both timeouts set. Shared by the two verbs so neither can
/// forget one: a router that accepts a connection and then says nothing would
/// otherwise park a thread for ever.
fn dial(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("{host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host}:{port}: no address"))?;
    let sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("{addr}: {e}"))?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    Ok(sock)
}

/// A POST with a body, which is what SOAP needs.
fn post(url: &str, headers: &str, body: &str, timeout: Duration) -> Result<Response, String> {
    let (host, port, path) = split_url(url)?;
    let mut sock = dial(&host, port, timeout)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\
         {headers}\r\n{body}",
        body.len()
    );
    sock.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    read_response(&mut sock)
}

fn read_response(sock: &mut TcpStream) -> Result<Response, String> {
    // To EOF, because every request above says `Connection: close`. Bounded, so
    // a device that streams for ever cannot fill this process's memory: a
    // gateway description is a few kilobytes.
    const MAX: usize = 512 * 1024;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX {
                    return Err("the device sent more than half a megabyte".to_string());
                }
            }
            Err(e) => {
                // A read timeout with something already in hand is a device
                // that did not close; what it sent is still worth having.
                if raw.is_empty() {
                    return Err(e.to_string());
                }
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "no end of headers".to_string())?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "no status line".to_string())?;
    let body = if header(head, "Transfer-Encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        dechunk(body)
    } else {
        body.to_string()
    };
    Ok(Response { status, body })
}

/// Undo `Transfer-Encoding: chunked`.
///
/// Sizes are hex, one per line, terminated by a zero-length chunk. A malformed
/// stream stops the walk rather than guessing: half a description is better
/// diagnosed as "no port-mapping service" than as a parse error somewhere else.
fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        // A chunk size may carry `;extensions` after it.
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].trim_start_matches("\r\n");
    }
    out
}

/// `scheme://host[:port]/path` into its three useful parts.
fn split_url(url: &str) -> Result<(String, u16, String), String> {
    let after = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| format!("{url}: not a url"))?;
    let (authority, path) = match after.find('/') {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, "/"),
    };
    // Userinfo is not a thing a gateway sends and is dropped rather than
    // mis-parsed as a host.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match authority.rsplit_once(':') {
        // An IPv6 literal has colons of its own; `[::1]:80` splits correctly
        // here and a bare `[::1]` does not split at all.
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (
            h.to_string(),
            p.parse().map_err(|_| format!("{url}: {p:?} is not a port"))?,
        ),
        _ => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return Err(format!("{url}: no host"));
    }
    Ok((host.trim_matches(['[', ']']).to_string(), port, path.to_string()))
}

/// Resolve a possibly-relative URL against the description's location.
pub fn join_url(base: &str, target: &str) -> String {
    if target.contains("://") {
        return target.to_string();
    }
    let Ok((host, port, base_path)) = split_url(base) else {
        return target.to_string();
    };
    let scheme = base.split_once("://").map(|(s, _)| s).unwrap_or("http");
    let host_part = if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    };
    if target.starts_with('/') {
        return format!("{scheme}://{host_part}{target}");
    }
    let dir = match base_path.rfind('/') {
        Some(i) => &base_path[..=i],
        None => "/",
    };
    format!("{scheme}://{host_part}{dir}{target}")
}

// -----------------------------------------------------------------------------
// The description, without an XML parser
// -----------------------------------------------------------------------------

/// The text of the first `<tag>` in `xml`, namespace prefix and all ignored.
fn element(xml: &str, tag: &str) -> Option<String> {
    let mut at = 0usize;
    while let Some(i) = xml[at..].find('<') {
        let start = at + i + 1;
        let end = xml[start..].find('>')? + start;
        let name = xml[start..end].trim();
        // `</close>` and `<?xml?>` and `<!-- -->` are not openings.
        if !name.starts_with('/') && !name.starts_with('?') && !name.starts_with('!') {
            let bare = name
                .split_whitespace()
                .next()
                .unwrap_or(name)
                .rsplit(':')
                .next()
                .unwrap_or(name);
            if bare.eq_ignore_ascii_case(tag) && !name.ends_with('/') {
                let body_start = end + 1;
                let close = xml[body_start..].find("</")? + body_start;
                return Some(xml[body_start..close].trim().to_string());
            }
        }
        at = end + 1;
    }
    None
}

/// The `controlURL` of the first `<service>` whose `serviceType` is one of
/// [`SERVICES`].
///
/// **A scan and not a tree.** A device description is a handful of nested
/// elements and the only question asked of it is this one; a parser would be a
/// dependency, and writing one would be writing a dependency. The scan is
/// namespace-blind, which is what makes it work against routers that prefix
/// their tags and ones that do not.
pub fn service_in(xml: &str) -> Option<(String, String)> {
    let mut at = 0usize;
    while let Some(i) = xml[at..].find("<service>") {
        let start = at + i;
        let end = match xml[start..].find("</service>") {
            Some(e) => start + e,
            None => break,
        };
        let block = &xml[start..end];
        let stype = element(block, "serviceType").unwrap_or_default();
        if let Some(known) = SERVICES.iter().find(|s| **s == stype) {
            if let Some(url) = element(block, "controlURL") {
                if !url.is_empty() {
                    return Some((url, (*known).to_string()));
                }
            }
        }
        at = end + "</service>".len();
    }
    None
}

/// Fetch a gateway's description; returns its control URL and service type.
pub fn describe(location: &str, timeout: Duration, j: &mut Journal) -> Option<(String, String)> {
    j.say(format!("Connecting to router at {location}..."));
    let res = match get(location, timeout) {
        Ok(r) => r,
        Err(e) => {
            j.say(format!("Router did not send its description: {e}"));
            return None;
        }
    };
    match service_in(&res.body) {
        Some((url, service)) => Some((join_url(location, &url), service)),
        None => {
            j.say("The router answered, but has no port-mapping service.");
            None
        }
    }
}

// -----------------------------------------------------------------------------
// SOAP
// -----------------------------------------------------------------------------

/// One SOAP call to the gateway; the response body, or `None`.
pub fn soap(
    control_url: &str,
    service: &str,
    action: &str,
    args: &[(&str, &str)],
    timeout: Duration,
    j: &mut Journal,
) -> Option<String> {
    let inner: String = args
        .iter()
        .map(|(k, v)| format!("<{k}>{}</{k}>", escape(v)))
        .collect();
    let envelope = format!(
        "<?xml version=\"1.0\"?>\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\n\
         <s:Body><u:{action} xmlns:u=\"{service}\">{inner}</u:{action}></s:Body>\n\
         </s:Envelope>\n"
    );
    let headers = format!(
        "Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPACTION: \"{service}#{action}\"\r\n"
    );
    match post(control_url, &headers, &envelope, timeout) {
        Ok(r) if (200..300).contains(&r.status) => Some(r.body),
        Ok(r) => {
            // A refusal comes back as HTTP 500 with a UPnP error code inside,
            // which is worth showing: **718 means somebody else already has
            // that port**, and that is a thing a person can act on.
            let detail = match element(&r.body, "errorCode") {
                Some(code) => match element(&r.body, "errorDescription") {
                    Some(desc) => format!(" (UPnP error {code}: {desc})"),
                    None => format!(" (UPnP error {code})"),
                },
                None => String::new(),
            };
            j.say(format!("{action} failed: HTTP {}{detail}", r.status));
            None
        }
        Err(e) => {
            j.say(format!("{action} failed: {e}"));
            None
        }
    }
}

/// The five characters that cannot appear raw in XML text.
///
/// A port number and a protocol cannot contain any of them, but the
/// **description** can: it is a string this client chooses and a caller could
/// pass anything, and an unescaped `&` would produce a body the router rejects
/// with no useful reason.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

// -----------------------------------------------------------------------------
// The mapping
// -----------------------------------------------------------------------------

/// A port the router is forwarding to us, and how to give it back.
pub struct Mapping {
    pub control_url: String,
    pub service: String,
    pub port: u16,
    pub protocol: String,
    /// The address of ours the router sees, which is what it forwards to.
    pub internal_ip: String,
}

impl Mapping {
    /// What the world sees this machine as.
    pub fn external_ip(&self, timeout: Duration, j: &mut Journal) -> Option<String> {
        let body = soap(
            &self.control_url,
            &self.service,
            "GetExternalIPAddress",
            &[],
            timeout,
            j,
        )?;
        element(&body, "NewExternalIPAddress")
    }

    /// Take the rule away again — **the original client leaves it behind.**
    pub fn remove(&self, timeout: Duration, j: &mut Journal) -> bool {
        let port = self.port.to_string();
        let ok = soap(
            &self.control_url,
            &self.service,
            "DeletePortMapping",
            &[
                ("NewRemoteHost", ""),
                ("NewExternalPort", &port),
                ("NewProtocol", &self.protocol),
            ],
            timeout,
            j,
        )
        .is_some();
        j.say(if ok {
            format!("Removed the mapping for port {}.", self.port)
        } else {
            format!("Could not remove the mapping for port {}.", self.port)
        });
        ok
    }
}

/// Which of our addresses the router sees.
///
/// A UDP socket that is "connected" sends nothing, but the kernel picks the
/// route and therefore the source address — which is the one the gateway will
/// be told to forward to. Asking the machine for "its" address instead gives
/// whichever interface happens to be first, and on a laptop with a VPN up that
/// is the wrong one.
fn local_ip_towards(host: &str) -> Result<String, String> {
    let addr = (host, 80u16)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("{host}: no address"))?;
    let sock = UdpSocket::bind(("0.0.0.0", 0)).map_err(|e| e.to_string())?;
    sock.connect(addr).map_err(|e| e.to_string())?;
    match sock.local_addr().map_err(|e| e.to_string())?.ip() {
        IpAddr::V4(v4) => Ok(v4.to_string()),
        IpAddr::V6(v6) => Ok(v6.to_string()),
    }
}

/// How long each step gets.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub discover: Duration,
    pub http: Duration,
    pub retries: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            discover: Duration::from_millis(1500),
            http: Duration::from_secs(6),
            retries: 2,
        }
    }
}

/// Find a gateway and ask it to forward `port` to this machine.
///
/// Well-known IGD description locations, `(port, path)`, tried against the
/// default gateway when SSDP is silent.
///
/// Some routers — an AVM FritzBox notably — serve their UPnP IGD over HTTP and
/// accept port mappings, but do **not** answer an SSDP `M-SEARCH` unless a
/// "transmit status information over UPnP" box is ticked. Going straight to the
/// description then still works. These are where common routers publish it.
const IGD_PATHS: &[(u16, &str)] = &[
    (49000, "/igddesc.xml"),  // AVM FritzBox
    (49000, "/rootDesc.xml"),
    (5000, "/rootDesc.xml"), // MiniUPnPd — OpenWrt, pfSense, and many others
    (49152, "/rootDesc.xml"),
    (49152, "/gatedesc.xml"),
    (49152, "/IGD.xml"),
    (1900, "/igd.xml"),
    (80, "/rootDesc.xml"),
];

/// The likely default-gateway addresses.
///
/// `std` cannot read the routing table without a crate, so this guesses from
/// the LAN address the search would have gone out on: home routers sit at `.1`,
/// a few ISP gateways at `.254`.
fn gateway_guesses() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(local) = local_ip_towards(SSDP_ADDR) {
        if let Some((prefix, _)) = local.rsplit_once('.') {
            out.push(format!("{prefix}.1"));
            out.push(format!("{prefix}.254"));
        }
    }
    out
}

/// Probe the gateway's well-known IGD locations directly, for a router that
/// serves the description but does not announce it over SSDP. Returns the URLs
/// that answered with a device description — what [`describe`] then wants.
///
/// A short per-URL timeout, because most of these ports are closed and reset at
/// once; only a filtered one waits, and the list is short.
fn gateway_locations(j: &mut Journal) -> Vec<String> {
    let probe = Duration::from_millis(1200);
    for gw in gateway_guesses() {
        for (port, path) in IGD_PATHS {
            let url = format!("http://{gw}:{port}{path}");
            if let Ok(res) = get(&url, probe) {
                if res.status == 200 && res.body.contains("schemas-upnp-org:device") {
                    j.say(format!(
                        "Found a router description at {url} (it does not answer SSDP)."
                    ));
                    // The first working description is enough: the port maps
                    // there. Returning now skips probing the rest of the list,
                    // where a filtered port would sit out its whole timeout.
                    return vec![url];
                }
            }
        }
    }
    j.say("No router description at the usual gateway addresses either.");
    Vec::new()
}

/// `to` overrides where the search is sent; see [`discover`].
pub fn map_port(
    port: u16,
    description: &str,
    limits: Limits,
    to: Option<SocketAddr>,
    j: &mut Journal,
) -> Option<Mapping> {
    let mut locations = discover(limits.discover, limits.retries, to, j);
    // SSDP found nothing. On a real network (not the loopback test), a router
    // may still be there and simply not announcing — try its description
    // directly at the gateway before giving up.
    if locations.is_empty() && to.is_none() {
        locations = gateway_locations(j);
    }
    for location in locations {
        let Some((control_url, service)) = describe(&location, limits.http, j) else {
            continue;
        };
        let host = split_url(&control_url)
            .or_else(|_| split_url(&location))
            .map(|(h, _, _)| h)
            .unwrap_or_default();
        let internal = match local_ip_towards(&host) {
            Ok(ip) => ip,
            Err(e) => {
                j.say(format!("Cannot tell which of our addresses the router sees: {e}"));
                continue;
            }
        };
        j.say(format!("Requesting {internal}:{port} be mapped..."));
        let p = port.to_string();
        let lease = LEASE_SECONDS.to_string();
        let body = soap(
            &control_url,
            &service,
            "AddPortMapping",
            &[
                ("NewRemoteHost", ""),
                ("NewExternalPort", &p),
                ("NewProtocol", "TCP"),
                ("NewInternalPort", &p),
                ("NewInternalClient", &internal),
                ("NewEnabled", "1"),
                ("NewPortMappingDescription", description),
                ("NewLeaseDuration", &lease),
            ],
            limits.http,
            j,
        );
        if body.is_none() {
            continue;
        }
        j.say("Received reply, all done.");
        return Some(Mapping {
            control_url,
            service,
            port,
            protocol: "TCP".to_string(),
            internal_ip: internal,
        });
    }
    // Neither the search nor the gateway description got us a mapping.
    j.say(
        "The router did not map the port; it may not exist or may have UPnP \
         switched off. You will have to forward the port yourself.",
    );
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_is_found_whatever_its_case() {
        let head = "HTTP/1.1 200 OK\r\nlocation: http://10.0.0.1:5000/desc.xml\r\nST: x\r\n";
        assert_eq!(
            header(head, "LOCATION").as_deref(),
            Some("http://10.0.0.1:5000/desc.xml")
        );
        assert_eq!(header(head, "location"), header(head, "Location"));
        assert_eq!(header(head, "nothing"), None);
        // A header with an empty value is not a value.
        assert_eq!(header("X:   \r\n", "X"), None);
    }

    #[test]
    fn a_url_comes_apart_into_host_port_and_path() {
        assert_eq!(
            split_url("http://10.0.0.1:5000/desc.xml").unwrap(),
            ("10.0.0.1".into(), 5000, "/desc.xml".into())
        );
        // No port is 80, and no path is `/`.
        assert_eq!(
            split_url("http://router.local").unwrap(),
            ("router.local".into(), 80, "/".into())
        );
        // IPv6, which has colons that are not a port separator.
        assert_eq!(
            split_url("http://[fe80::1]:5000/x").unwrap(),
            ("fe80::1".into(), 5000, "/x".into())
        );
        assert_eq!(
            split_url("http://[fe80::1]/x").unwrap(),
            ("fe80::1".into(), 80, "/x".into())
        );
        assert!(split_url("not a url").is_err());
        assert!(split_url("http://host:notaport/").is_err());
        assert!(split_url("http:///path").is_err());
    }

    #[test]
    fn a_control_url_is_resolved_against_the_description() {
        let base = "http://10.0.0.1:5000/desc/gate.xml";
        // Absolute wins outright.
        assert_eq!(
            join_url(base, "http://other:1/ctl"),
            "http://other:1/ctl"
        );
        // Rooted is host plus path.
        assert_eq!(join_url(base, "/ctl"), "http://10.0.0.1:5000/ctl");
        // Relative is the description's own directory.
        assert_eq!(join_url(base, "ctl"), "http://10.0.0.1:5000/desc/ctl");
        // Port 80 is not repeated back.
        assert_eq!(join_url("http://r/desc.xml", "/ctl"), "http://r/ctl");
    }

    /// A real gateway description, cut down to the shape that matters.
    const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
    <controlURL>/ignore/me</controlURL>
   </service>
  </serviceList>
  <deviceList><device>
   <serviceList>
    <service>
     <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
     <controlURL>/ctl/IPConn</controlURL>
    </service>
   </serviceList>
  </device></deviceList>
 </device>
</root>"#;

    #[test]
    fn the_port_mapping_service_is_found_past_the_ones_that_are_not() {
        let (url, service) = service_in(DESC).expect("a mapping service");
        assert_eq!(url, "/ctl/IPConn");
        assert_eq!(service, SERVICES[0]);
    }

    /// A PPPoE router offers the other service, and the original ignores it.
    #[test]
    fn a_pppoe_router_is_accepted_too() {
        let xml = DESC.replace("WANIPConnection", "WANPPPConnection");
        let (url, service) = service_in(&xml).expect("a mapping service");
        assert_eq!(url, "/ctl/IPConn");
        assert_eq!(service, SERVICES[1]);
    }

    #[test]
    fn a_description_with_no_mapping_service_finds_nothing() {
        let xml = DESC.replace("WANIPConnection:1", "SomethingElse:1");
        assert_eq!(service_in(&xml), None);
        assert_eq!(service_in(""), None);
        assert_eq!(service_in("<service></service>"), None);
        // Truncated part-way through must not loop or panic.
        assert_eq!(service_in("<service><serviceType>x"), None);
    }

    /// Namespace prefixes on every tag, which some routers send.
    #[test]
    fn prefixed_tags_are_read_the_same_way() {
        let xml = "<service><n:serviceType>urn:schemas-upnp-org:service:WANIPConnection:1\
                   </n:serviceType><n:controlURL>/c</n:controlURL></service>";
        assert_eq!(
            service_in(xml),
            Some(("/c".to_string(), SERVICES[0].to_string()))
        );
    }

    #[test]
    fn chunked_bodies_are_put_back_together() {
        assert_eq!(dechunk("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"), "Wikipedia");
        // An extension after the size is allowed and ignored.
        assert_eq!(dechunk("4;foo=bar\r\nWiki\r\n0\r\n\r\n"), "Wiki");
        // Malformed stops rather than guessing.
        assert_eq!(dechunk("zz\r\nWiki\r\n"), "");
        assert_eq!(dechunk("9\r\nshort\r\n"), "");
    }

    #[test]
    fn xml_text_is_escaped_so_a_body_cannot_be_broken() {
        assert_eq!(escape("KDX & DCC"), "KDX &amp; DCC");
        assert_eq!(escape("<a>\"'"), "&lt;a&gt;&quot;&apos;");
        assert_eq!(escape("plain"), "plain");
    }

    #[test]
    fn a_journal_stamps_every_line_and_keeps_the_order() {
        let mut j = Journal::new();
        assert!(j.is_empty());
        j.say("first");
        j.say("second");
        assert_eq!(j.lines().len(), 2);
        assert!(j.lines()[0].ends_with("first"));
        assert!(j.lines()[1].ends_with("second"));
        // `HH:MM:SSZ  text`
        assert!(j.lines()[0].len() > "first".len() + 9);
    }

    /// Discovery against a stub that answers on loopback.
    ///
    /// `to` exists for exactly this: no multicast, no router, no network beyond
    /// this machine.
    #[test]
    fn discovery_reads_the_location_out_of_a_reply() {
        let responder = UdpSocket::bind(("127.0.0.1", 0)).expect("bind");
        let addr = responder.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            for _ in 0..2 {
                let Ok((n, who)) = responder.recv_from(&mut buf) else {
                    return;
                };
                let asked = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(asked.starts_with("M-SEARCH * HTTP/1.1"), "{asked}");
                assert!(asked.contains("MAN: \"ssdp:discover\""));
                let _ = responder.send_to(
                    b"HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:1/desc.xml\r\n\r\n",
                    who,
                );
            }
        });
        let mut j = Journal::new();
        let found = discover(Duration::from_millis(600), 1, Some(addr), &mut j);
        assert_eq!(found, vec!["http://127.0.0.1:1/desc.xml"]);
        // Two services are asked for, so a router that answers both is listed
        // once — the reply is deduplicated on the LOCATION.
        assert!(j.lines().iter().any(|l| l.contains("good discover reply")));
    }

    /// A search that nobody answers says so, in the words the original uses.
    #[test]
    fn a_silent_network_is_reported_rather_than_hung() {
        // A bound socket that never replies.
        let quiet = UdpSocket::bind(("127.0.0.1", 0)).expect("bind");
        let addr = quiet.local_addr().unwrap();
        let mut j = Journal::new();
        let found = discover(Duration::from_millis(200), 1, Some(addr), &mut j);
        assert!(found.is_empty());
        assert!(
            j.lines().iter().any(|l| l.contains("No reply to the SSDP search")),
            "{:?}",
            j.lines()
        );
    }
}
