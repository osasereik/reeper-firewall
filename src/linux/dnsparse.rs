//! Minimal DNS reply parser: question name plus every A/AAAA answer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn read_name(msg: &[u8], mut pos: usize, depth: u8) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some((labels.join("."), pos + 1));
        }
        if len & 0xC0 == 0xC0 {
            if depth > 5 {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize;
            let (rest, _) = read_name(msg, ptr, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            return Some((labels.join("."), pos + 2));
        }
        let end = pos + 1 + len;
        labels.push(String::from_utf8_lossy(msg.get(pos + 1..end)?).into_owned());
        pos = end;
    }
}

/// (query name, address) for each A/AAAA record in a DNS response.
pub fn answers(msg: &[u8]) -> Vec<(String, IpAddr)> {
    let mut out = Vec::new();
    if msg.len() < 12 || msg[2] & 0x80 == 0 {
        return out; // not a response
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    let mut qname = String::new();
    for i in 0..qd {
        let Some((n, p)) = read_name(msg, pos, 0) else {
            return out;
        };
        if i == 0 {
            qname = n.to_lowercase();
        }
        pos = p + 4;
    }
    if qname.is_empty() {
        return out;
    }
    for _ in 0..an {
        let Some((_, p)) = read_name(msg, pos, 0) else {
            break;
        };
        if p + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[p], msg[p + 1]]);
        let rdlen = u16::from_be_bytes([msg[p + 8], msg[p + 9]]) as usize;
        let data = p + 10;
        let Some(rd) = msg.get(data..data + rdlen) else {
            break;
        };
        match (rtype, rdlen) {
            (1, 4) => out.push((
                qname.clone(),
                IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            )),
            (28, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(rd);
                out.push((qname.clone(), IpAddr::V6(Ipv6Addr::from(b))));
            }
            _ => {}
        }
        pos = data + rdlen;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_record_with_compression() {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        m.extend([7]);
        m.extend(b"example");
        m.extend([3]);
        m.extend(b"com");
        m.extend([0, 0, 1, 0, 1]);
        m.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let a = answers(&m);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, "example.com");
        assert_eq!(a[0].1, "93.184.216.34".parse::<IpAddr>().unwrap());
    }
}
