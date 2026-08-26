//! `map_port` end to end, against a gateway that only exists in this test.
//!
//! The unit tests in `upnp.rs` take the pieces apart — a header, a URL, a
//! chunked body, a description. This puts them back together: a stub that
//! answers **SSDP on UDP** and then **HTTP on TCP**, exactly as a router does,
//! and `map_port` walks the whole road to a mapping and back off it again.
//!
//! There is no router on this machine and there must not need to be. `discover`
//! takes a `to` for that reason and the Python's does too — *"which is how this
//! is tested without a router on the network"*.
//!
//! # What it is really checking
//!
//! * **The SOAP body the router receives.** A gateway rejects a malformed
//!   envelope with a 500 and a code, and this asserts on the bytes rather than
//!   on whether some router happened to accept them: the action, the service in
//!   the `SOAPACTION` header, and every one of `AddPortMapping`'s eight
//!   arguments in the order the standard gives them.
//! * **That a refusal is read.** 718 is "somebody else already has that port" —
//!   the one failure a person can act on — and it arrives as an HTTP **500**
//!   with the code buried in the body, so a client that only looked at the
//!   status would say "it failed" and nothing more.
//! * **That the rule is given back.** The original client leaves its mappings
//!   behind; this one deletes them, and that is only true if `remove` sends a
//!   `DeletePortMapping` the router understands.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Duration;

use kdx_net::upnp::{self, Journal, Limits};

/// What the stub gateway was asked, so a test can look at it.
#[derive(Debug, Clone)]
struct Asked {
    action: String,
    soap_action: String,
    body: String,
}

/// A router that is not there: SSDP on one socket, HTTP on another.
struct Gateway {
    ssdp: SocketAddr,
    asked: Receiver<Asked>,
}

/// The description a real gateway sends, cut to the shape that matters.
const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
    <controlURL>/ctl/IPConn</controlURL>
   </service>
  </serviceList>
 </device>
</root>"#;

impl Gateway {
    /// `add_status` is what the gateway answers `AddPortMapping` with: 200 for
    /// a router that agrees, 500 for one that refuses.
    fn start(add_status: u16, add_body: &'static str) -> Gateway {
        let http = TcpListener::bind(("127.0.0.1", 0)).expect("bind http");
        let http_port = http.local_addr().unwrap().port();
        let ssdp = UdpSocket::bind(("127.0.0.1", 0)).expect("bind ssdp");
        let ssdp_addr = ssdp.local_addr().unwrap();
        let (tx, asked) = channel();

        // SSDP: answer every M-SEARCH with our HTTP location.
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, who)) = ssdp.recv_from(&mut buf) {
                if !String::from_utf8_lossy(&buf[..n]).starts_with("M-SEARCH") {
                    continue;
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{http_port}/desc.xml\r\n\r\n"
                );
                let _ = ssdp.send_to(reply.as_bytes(), who);
            }
        });

        // HTTP: the description, then whatever SOAP arrives.
        std::thread::spawn(move || {
            for stream in http.incoming().flatten() {
                let tx: Sender<Asked> = tx.clone();
                std::thread::spawn(move || serve(stream, add_status, add_body, tx));
            }
        });

        Gateway {
            ssdp: ssdp_addr,
            asked,
        }
    }

    fn next(&self) -> Asked {
        self.asked
            .recv_timeout(Duration::from_secs(10))
            .expect("the gateway was not asked anything")
    }
}

fn serve(mut sock: std::net::TcpStream, add_status: u16, add_body: &str, tx: Sender<Asked>) {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    // Read until the headers are in and then, for a POST, until the body is.
    loop {
        let Ok(n) = sock.read(&mut buf) else { return };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let want: usize = upnp::header(head, "Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if body.len() >= want {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));

    let reply = if head.starts_with("GET") {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{DESC}",
            DESC.len()
        )
    } else {
        let soap_action = upnp::header(head, "SOAPACTION").unwrap_or_default();
        let action = soap_action
            .trim_matches('"')
            .rsplit('#')
            .next()
            .unwrap_or("")
            .to_string();
        let _ = tx.send(Asked {
            action: action.clone(),
            soap_action: soap_action.clone(),
            body: body.to_string(),
        });
        let (status, payload) = match action.as_str() {
            "AddPortMapping" => (add_status, add_body.to_string()),
            "DeletePortMapping" => (
                200,
                "<?xml version=\"1.0\"?><s:Envelope><s:Body>\
                 <u:DeletePortMappingResponse/></s:Body></s:Envelope>"
                    .to_string(),
            ),
            "GetExternalIPAddress" => (
                200,
                "<?xml version=\"1.0\"?><s:Envelope><s:Body>\
                 <u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.7\
                 </NewExternalIPAddress></u:GetExternalIPAddressResponse>\
                 </s:Body></s:Envelope>"
                    .to_string(),
            ),
            _ => (500, String::new()),
        };
        let phrase = if status == 200 { "OK" } else { "Internal Server Error" };
        format!(
            "HTTP/1.1 {status} {phrase}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    };
    let _ = sock.write_all(reply.as_bytes());
    let _ = sock.flush();
}

fn limits() -> Limits {
    Limits {
        discover: Duration::from_millis(800),
        http: Duration::from_secs(5),
        retries: 1,
    }
}

/// One argument out of a SOAP body.
fn arg(body: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(body[start..end].to_string())
}

// =============================================================================

/// A router that agrees: discovery, description, AddPortMapping, and the exact
/// body it received.
#[test]
fn a_port_is_mapped_and_the_router_gets_the_right_soap() {
    const OK: &str = "<?xml version=\"1.0\"?><s:Envelope><s:Body>\
                      <u:AddPortMappingResponse/></s:Body></s:Envelope>";
    let gw = Gateway::start(200, OK);
    let mut j = Journal::new();
    let mapping = upnp::map_port(10600, "KDX DCC", limits(), Some(gw.ssdp), &mut j)
        .expect("the router agreed, so there should be a mapping");

    assert_eq!(mapping.port, 10600);
    assert_eq!(mapping.protocol, "TCP");
    // The address the router sees, which is the whole point of asking the
    // kernel rather than the machine: on loopback it is loopback.
    assert_eq!(mapping.internal_ip, "127.0.0.1");
    assert!(mapping.control_url.ends_with("/ctl/IPConn"), "{}", mapping.control_url);
    assert_eq!(mapping.service, upnp::SERVICES[0]);

    // What the router was actually sent.
    let asked = gw.next();
    assert_eq!(asked.action, "AddPortMapping");
    assert_eq!(
        asked.soap_action,
        format!("\"{}#AddPortMapping\"", upnp::SERVICES[0]),
        "the SOAPACTION header names the service and the action"
    );
    assert_eq!(arg(&asked.body, "NewExternalPort").as_deref(), Some("10600"));
    assert_eq!(arg(&asked.body, "NewInternalPort").as_deref(), Some("10600"));
    assert_eq!(arg(&asked.body, "NewProtocol").as_deref(), Some("TCP"));
    assert_eq!(arg(&asked.body, "NewInternalClient").as_deref(), Some("127.0.0.1"));
    assert_eq!(arg(&asked.body, "NewEnabled").as_deref(), Some("1"));
    assert_eq!(
        arg(&asked.body, "NewPortMappingDescription").as_deref(),
        Some("KDX DCC")
    );
    assert_eq!(arg(&asked.body, "NewLeaseDuration").as_deref(), Some("0"));
    // Empty, and present: the standard wants the element even when it says
    // nothing, and a router will refuse a body that leaves it out.
    assert!(asked.body.contains("<NewRemoteHost></NewRemoteHost>"));
    // The envelope a gateway will accept.
    assert!(asked.body.contains("s:Envelope"), "{}", asked.body);
    assert!(asked.body.contains(upnp::SERVICES[0]));

    // The journal reads like the original's, in order.
    let lines = j.lines().join("\n");
    assert!(lines.contains("Sent discover packet."), "{lines}");
    assert!(lines.contains("Received good discover reply."), "{lines}");
    assert!(lines.contains("Requesting 127.0.0.1:10600 be mapped..."), "{lines}");
    assert!(lines.contains("Received reply, all done."), "{lines}");

    // And the external address, which is the other thing a person wants to see.
    assert_eq!(
        mapping.external_ip(Duration::from_secs(5), &mut j).as_deref(),
        Some("203.0.113.7")
    );
    assert_eq!(gw.next().action, "GetExternalIPAddress");

    // **The rule is given back.** The original client leaves it behind.
    assert!(mapping.remove(Duration::from_secs(5), &mut j));
    let asked = gw.next();
    assert_eq!(asked.action, "DeletePortMapping");
    assert_eq!(arg(&asked.body, "NewExternalPort").as_deref(), Some("10600"));
    assert!(j.lines().last().unwrap().contains("Removed the mapping for port 10600."));
}

/// A router that refuses: HTTP 500 with a UPnP code, which is the shape a
/// refusal actually takes.
#[test]
fn a_refusal_is_read_out_of_the_five_hundred() {
    // 718 — ConflictInMappingEntry. The one a person can do something about.
    const BUSY: &str = "<?xml version=\"1.0\"?><s:Envelope><s:Body><s:Fault><detail>\
                        <UPnPError><errorCode>718</errorCode>\
                        <errorDescription>ConflictInMappingEntry</errorDescription>\
                        </UPnPError></detail></s:Fault></s:Body></s:Envelope>";
    let gw = Gateway::start(500, BUSY);
    let mut j = Journal::new();
    let mapping = upnp::map_port(10600, "KDX DCC", limits(), Some(gw.ssdp), &mut j);
    assert!(mapping.is_none(), "a refused mapping is not a mapping");
    assert_eq!(gw.next().action, "AddPortMapping");

    let lines = j.lines().join("\n");
    assert!(
        lines.contains("UPnP error 718"),
        "the code is what makes this actionable: {lines}"
    );
    assert!(
        lines.contains("ConflictInMappingEntry"),
        "and the router's own words: {lines}"
    );
}

/// No router at all: it says so, in the original's words, and does not hang.
#[test]
fn no_router_is_reported_rather_than_waited_on() {
    let quiet = UdpSocket::bind(("127.0.0.1", 0)).expect("bind");
    let addr = quiet.local_addr().unwrap();
    let mut j = Journal::new();
    let started = std::time::Instant::now();
    let mapping = upnp::map_port(10600, "KDX DCC", limits(), Some(addr), &mut j);
    assert!(mapping.is_none());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "it waited {:?}",
        started.elapsed()
    );
    assert!(
        j.lines().iter().any(|l| l.contains("Router failed to reply")),
        "{:?}",
        j.lines()
    );
    assert!(
        j.lines().iter().any(|l| l.contains("forward the port yourself")),
        "and it says what to do instead"
    );
}

/// A device that answers SSDP but is not a gateway.
#[test]
fn a_device_with_no_mapping_service_is_passed_over() {
    // The same stub, but its description offers a service nobody can map with.
    let http = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = http.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in http.incoming().flatten() {
            let body = DESC.replace("WANIPConnection:1", "Layer3Forwarding:1");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    let ssdp = UdpSocket::bind(("127.0.0.1", 0)).expect("bind");
    let addr = ssdp.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((_, who)) = ssdp.recv_from(&mut buf) {
            let reply =
                format!("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{port}/d.xml\r\n\r\n");
            let _ = ssdp.send_to(reply.as_bytes(), who);
        }
    });

    let mut j = Journal::new();
    assert!(upnp::map_port(10600, "KDX DCC", limits(), Some(addr), &mut j).is_none());
    assert!(
        j.lines()
            .iter()
            .any(|l| l.contains("no port-mapping service")),
        "{:?}",
        j.lines()
    );
}
