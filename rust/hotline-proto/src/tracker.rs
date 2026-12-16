//! A tracker's listing and a server's registration (`docs/hotline-protocol.md`
//! §11). Byte layout only; `hotline-net::tracker` asks and tells.

use std::net::Ipv4Addr;

use crate::DecodeError;

/// The tracker's TCP port for listings, and the UDP port registrations go to.
pub const LISTING_PORT: u16 = 5498;
pub const REGISTER_PORT: u16 = 5499;

/// What a client writes first: `HTRK`, version 1.
pub const CLIENT_HELLO: [u8; 6] = [b'H', b'T', b'R', b'K', 0, 1];

/// The six bytes the tracker answers with. `Ok(version)`.
pub fn check_tracker_hello(b: &[u8; 6]) -> Result<u16, DecodeError> {
    if &b[..4] != b"HTRK" {
        return Err(DecodeError::IsReply(b[0]));
    }
    Ok(u16::from_be_bytes([b[4], b[5]]))
}

/// A batch header (§11.1): the whole listing's count and this batch's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchHeader {
    pub message_type: u16,
    pub data_size: u16,
    pub server_count: u16,
    pub batch_size: u16,
}

pub const BATCH_HEADER_LEN: usize = 8;

pub fn decode_batch_header(b: &[u8; BATCH_HEADER_LEN]) -> BatchHeader {
    BatchHeader {
        message_type: u16::from_be_bytes([b[0], b[1]]),
        data_size: u16::from_be_bytes([b[2], b[3]]),
        server_count: u16::from_be_bytes([b[4], b[5]]),
        batch_size: u16::from_be_bytes([b[6], b[7]]),
    }
}

pub fn encode_batch_header(h: &BatchHeader) -> [u8; BATCH_HEADER_LEN] {
    let mut out = [0u8; BATCH_HEADER_LEN];
    out[0..2].copy_from_slice(&h.message_type.to_be_bytes());
    out[2..4].copy_from_slice(&h.data_size.to_be_bytes());
    out[4..6].copy_from_slice(&h.server_count.to_be_bytes());
    out[6..8].copy_from_slice(&h.batch_size.to_be_bytes());
    out
}

/// One server in a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerEntry {
    pub address: Ipv4Addr,
    pub port: u16,
    /// As last registered: a snapshot, minutes stale.
    pub users: u16,
    pub tls_port: u16,
    pub name: Vec<u8>,
    pub description: Vec<u8>,
}

impl TrackerEntry {
    /// The fixed part before the name.
    pub const HEAD: usize = 10;

    /// Decode one record at the start of `b`; returns it and how many bytes
    /// it took, since records are back to back with no length prefix.
    pub fn decode(b: &[u8]) -> Result<(TrackerEntry, usize), DecodeError> {
        if b.len() < Self::HEAD + 1 {
            return Err(DecodeError::Short(b.len()));
        }
        let name_len = b[Self::HEAD] as usize;
        let mut at = Self::HEAD + 1;
        if b.len() < at + name_len + 1 {
            return Err(DecodeError::FieldShort { index: 0, at });
        }
        let name = b[at..at + name_len].to_vec();
        at += name_len;
        let desc_len = b[at] as usize;
        at += 1;
        if b.len() < at + desc_len {
            return Err(DecodeError::FieldShort { index: 1, at });
        }
        let description = b[at..at + desc_len].to_vec();
        at += desc_len;
        Ok((
            TrackerEntry {
                address: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                port: u16::from_be_bytes([b[4], b[5]]),
                users: u16::from_be_bytes([b[6], b[7]]),
                tls_port: u16::from_be_bytes([b[8], b[9]]),
                name,
                description,
            },
            at,
        ))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEAD + 2 + self.name.len() + self.description.len());
        out.extend_from_slice(&self.address.octets());
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.users.to_be_bytes());
        out.extend_from_slice(&self.tls_port.to_be_bytes());
        out.push(self.name.len().min(255) as u8);
        out.extend_from_slice(&self.name[..self.name.len().min(255)]);
        out.push(self.description.len().min(255) as u8);
        out.extend_from_slice(&self.description[..self.description.len().min(255)]);
        out
    }

    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn description(&self) -> String {
        String::from_utf8_lossy(&self.description).into_owned()
    }
}

/// What a server tells a tracker (§11.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub port: u16,
    pub users: u16,
    pub tls_port: u16,
    /// Random per server run; the tracker keys on it.
    pub pass_id: u32,
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    /// The tracker's password, if it wants one; empty otherwise.
    pub password: Vec<u8>,
}

impl Registration {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.users.to_be_bytes());
        out.extend_from_slice(&self.tls_port.to_be_bytes());
        out.extend_from_slice(&self.pass_id.to_be_bytes());
        for s in [&self.name, &self.description, &self.password] {
            out.push(s.len().min(255) as u8);
            out.extend_from_slice(&s[..s.len().min(255)]);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Registration, DecodeError> {
        if b.len() < 13 {
            return Err(DecodeError::Short(b.len()));
        }
        if u16::from_be_bytes([b[0], b[1]]) != 1 {
            return Err(DecodeError::IsReply(b[1]));
        }
        let mut at = 12;
        let mut strings = Vec::with_capacity(3);
        for n in 0..3 {
            if b.len() < at + 1 {
                return Err(DecodeError::FieldShort { index: n, at });
            }
            let len = b[at] as usize;
            at += 1;
            if b.len() < at + len {
                return Err(DecodeError::FieldShort { index: n, at });
            }
            strings.push(b[at..at + len].to_vec());
            at += len;
        }
        if at != b.len() {
            return Err(DecodeError::Trailing(b.len() - at));
        }
        let password = strings.pop().unwrap();
        let description = strings.pop().unwrap();
        let name = strings.pop().unwrap();
        Ok(Registration {
            port: u16::from_be_bytes([b[2], b[3]]),
            users: u16::from_be_bytes([b[4], b[5]]),
            tls_port: u16::from_be_bytes([b[6], b[7]]),
            pass_id: u32::from_be_bytes(b[8..12].try_into().unwrap()),
            name,
            description,
            password,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hellos() {
        assert_eq!(&CLIENT_HELLO, b"HTRK\x00\x01");
        assert_eq!(check_tracker_hello(b"HTRK\x00\x01"), Ok(1));
        assert!(check_tracker_hello(b"TRTP\x00\x00").is_err());
    }

    /// §11.1, byte for byte.
    #[test]
    fn a_listing_entry_and_header_round_trip() {
        let e = TrackerEntry {
            address: Ipv4Addr::new(10, 0, 0, 7),
            port: 5500,
            users: 3,
            tls_port: 0,
            name: b"The Board".to_vec(),
            description: b"chat and files".to_vec(),
        };
        let b = e.encode();
        assert_eq!(&b[..10], &[10, 0, 0, 7, 0x15, 0x7c, 0, 3, 0, 0]);
        assert_eq!(b[10], 9);
        let (back, used) = TrackerEntry::decode(&b).unwrap();
        assert_eq!(back, e);
        assert_eq!(used, b.len());
        // Two back to back: the first's length is what finds the second.
        let mut two = b.clone();
        two.extend_from_slice(&b);
        let (_, used) = TrackerEntry::decode(&two).unwrap();
        assert_eq!(TrackerEntry::decode(&two[used..]).unwrap().0, e);
        assert!(matches!(TrackerEntry::decode(&b[..12]), Err(DecodeError::FieldShort { .. })));

        let h = BatchHeader { message_type: 1, data_size: 100, server_count: 106, batch_size: 97 };
        assert_eq!(decode_batch_header(&encode_batch_header(&h)), h);
    }

    /// §11.2.
    #[test]
    fn a_registration_round_trips() {
        let r = Registration {
            port: 5500,
            users: 2,
            tls_port: 0,
            pass_id: 0xdead_beef,
            name: b"kdx".to_vec(),
            description: b"a test".to_vec(),
            password: Vec::new(),
        };
        let b = r.encode();
        assert_eq!(&b[..2], &[0, 1]);
        assert_eq!(&b[8..12], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(Registration::decode(&b).unwrap(), r);
        assert!(Registration::decode(&b[..b.len() - 1]).is_err());
    }
}
