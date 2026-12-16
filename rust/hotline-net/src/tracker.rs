//! Asking a tracker for its listing, and telling one about a server
//! (`docs/hotline-protocol.md` §11). Both are one exchange and no session.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use hotline_proto::tracker::{
    check_tracker_hello, decode_batch_header, Registration, TrackerEntry, BATCH_HEADER_LEN, CLIENT_HELLO,
    LISTING_PORT, REGISTER_PORT,
};

use crate::Error;

pub use hotline_proto::tracker::{LISTING_PORT as DEFAULT_PORT, REGISTER_PORT as DEFAULT_REGISTER_PORT};

/// How long to wait for the tracker's hello and each batch.
pub const TIMEOUT: Duration = Duration::from_secs(15);

/// A listing cannot be longer than this many servers; a header claiming
/// more is a broken tracker, not a big one.
pub const MAX_SERVERS: usize = 10_000;

/// Connect, say hello, and read the whole listing across its batches
/// (§11.1). `addr` is the tracker's listing port, [`LISTING_PORT`] by
/// default.
pub fn listing<A: ToSocketAddrs>(addr: A) -> Result<Vec<TrackerEntry>, Error> {
    let mut last = None;
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, TIMEOUT) {
            Ok(s) => return read_listing(s),
            Err(e) => last = Some(e),
        }
    }
    Err(Error::Io(last.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "the address resolved to nothing")
    })))
}

fn read_listing(mut s: TcpStream) -> Result<Vec<TrackerEntry>, Error> {
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    s.write_all(&CLIENT_HELLO)?;
    let mut hello = [0u8; 6];
    s.read_exact(&mut hello)?;
    check_tracker_hello(&hello).map_err(|_| Error::Protocol("not a Hotline tracker (no HTRK back)".to_string()))?;
    read_batches(&mut s)
}

/// The batches after the hello, from any reader — a socket, or bytes.
pub fn read_batches<R: Read>(r: &mut R) -> Result<Vec<TrackerEntry>, Error> {
    let mut hb = [0u8; BATCH_HEADER_LEN];
    r.read_exact(&mut hb)?;
    let first = decode_batch_header(&hb);
    let total = first.server_count as usize;
    if total > MAX_SERVERS {
        return Err(Error::Protocol(format!("a listing of {total} servers is not one")));
    }
    let mut out = Vec::with_capacity(total);
    let mut in_batch = first.batch_size as usize;
    while out.len() < total {
        if in_batch == 0 {
            // The next batch's header.
            r.read_exact(&mut hb)?;
            in_batch = decode_batch_header(&hb).batch_size as usize;
            if in_batch == 0 {
                return Err(Error::Protocol(format!(
                    "the tracker promised {total} servers and stopped at {}",
                    out.len()
                )));
            }
        }
        // A record has no length prefix: read the fixed head, the name's
        // length, the name, the description's length, the description.
        let mut head = [0u8; TrackerEntry::HEAD + 1];
        r.read_exact(&mut head)?;
        let name_len = head[TrackerEntry::HEAD] as usize;
        let mut rest = vec![0u8; name_len + 1];
        r.read_exact(&mut rest)?;
        let desc_len = rest[name_len] as usize;
        let mut desc = vec![0u8; desc_len];
        r.read_exact(&mut desc)?;
        let mut bytes = Vec::with_capacity(head.len() + rest.len() + desc.len());
        bytes.extend_from_slice(&head);
        bytes.extend_from_slice(&rest);
        bytes.extend_from_slice(&desc);
        let (entry, _) = TrackerEntry::decode(&bytes)?;
        out.push(entry);
        in_batch -= 1;
    }
    Ok(out)
}

/// Tell a tracker about a server: one datagram to its registration port
/// (§11.2). What a server does every few minutes; here for a client that
/// wants to list itself, and for the tests.
pub fn register<A: ToSocketAddrs>(tracker: A, reg: &Registration) -> Result<(), Error> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_write_timeout(Some(TIMEOUT))?;
    let addr = tracker
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "the tracker resolved to nothing"))?;
    sock.send_to(&reg.encode(), addr)?;
    Ok(())
}

/// The listing port of `host:port`'s tracker as a string, for a caller
/// holding a host name.
pub fn listing_addr(host: &str, port: Option<u16>) -> String {
    format!("{host}:{}", port.unwrap_or(LISTING_PORT))
}

/// The registration port beside a listing port: 5499 beside 5498, and
/// one more than any other.
pub fn register_port(listing_port: u16) -> u16 {
    if listing_port == LISTING_PORT {
        REGISTER_PORT
    } else {
        listing_port.wrapping_add(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hotline_proto::tracker::{encode_batch_header, BatchHeader};
    use std::net::Ipv4Addr;

    fn entry(n: u8) -> TrackerEntry {
        TrackerEntry {
            address: Ipv4Addr::new(10, 0, 0, n),
            port: 5500,
            users: n as u16,
            tls_port: 0,
            name: format!("server {n}").into_bytes(),
            description: Vec::new(),
        }
    }

    /// §11.1: 106 servers as 97 + 9, read across the two headers.
    #[test]
    fn batches_are_read_until_the_count_is_met() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_batch_header(&BatchHeader { message_type: 1, data_size: 0, server_count: 106, batch_size: 97 }));
        for n in 0..97u8 {
            wire.extend_from_slice(&entry(n).encode());
        }
        wire.extend_from_slice(&encode_batch_header(&BatchHeader { message_type: 1, data_size: 0, server_count: 106, batch_size: 9 }));
        for n in 97..106u8 {
            wire.extend_from_slice(&entry(n).encode());
        }
        let mut r = &wire[..];
        let got = read_batches(&mut r).unwrap();
        assert_eq!(got.len(), 106);
        assert_eq!(got[0], entry(0));
        assert_eq!(got[105], entry(105));
        assert!(r.is_empty());
        // An empty listing is a header and nothing else.
        let empty = encode_batch_header(&BatchHeader { message_type: 1, data_size: 0, server_count: 0, batch_size: 0 });
        assert!(read_batches(&mut &empty[..]).unwrap().is_empty());
        // A tracker that promises more than it sends is an error, not a hang.
        let mut short = Vec::new();
        short.extend_from_slice(&encode_batch_header(&BatchHeader { message_type: 1, data_size: 0, server_count: 2, batch_size: 1 }));
        short.extend_from_slice(&entry(1).encode());
        assert!(read_batches(&mut &short[..]).is_err());
    }

    /// The whole exchange over a loopback socket, hello included.
    #[test]
    fn a_listing_over_a_socket() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut hello = [0u8; 6];
            s.read_exact(&mut hello).unwrap();
            assert_eq!(hello, CLIENT_HELLO);
            s.write_all(b"HTRK\x00\x01").unwrap();
            s.write_all(&encode_batch_header(&BatchHeader { message_type: 1, data_size: 0, server_count: 2, batch_size: 2 })).unwrap();
            s.write_all(&entry(1).encode()).unwrap();
            s.write_all(&entry(2).encode()).unwrap();
        });
        let got = listing(addr).unwrap();
        assert_eq!(got, vec![entry(1), entry(2)]);
        server.join().unwrap();
    }

    /// A registration arrives as the datagram it was.
    #[test]
    fn a_registration_arrives_whole() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let reg = Registration {
            port: 5500,
            users: 1,
            tls_port: 0,
            pass_id: 7,
            name: b"kdx".to_vec(),
            description: b"d".to_vec(),
            password: Vec::new(),
        };
        register(addr, &reg).unwrap();
        let mut buf = [0u8; 512];
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(Registration::decode(&buf[..n]).unwrap(), reg);
        assert_eq!(register_port(5498), 5499);
        assert_eq!(register_port(6000), 6001);
    }
}
