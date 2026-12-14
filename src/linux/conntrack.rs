//! Connection-tracking table with byte counters (needs nf_conntrack_acct=1).
//! Read from /proc/net/nf_conntrack, or from `conntrack -L` when the kernel
//! was built without the procfs view.

use std::net::{IpAddr, SocketAddr};

use super::procfs::Proto;

#[derive(Clone, Debug)]
pub struct Flow {
    pub proto: Proto,
    pub v6: bool,
    pub orig_src: SocketAddr,
    pub orig_dst: SocketAddr,
    pub orig_bytes: u64,
    pub reply_bytes: u64,
    pub mark: u32,
}

impl Flow {
    /// Stable identity of the flow across polls.
    pub fn key(&self) -> (Proto, SocketAddr, SocketAddr) {
        (self.proto, self.orig_src, self.orig_dst)
    }
}

pub fn parse_line(line: &str) -> Option<Flow> {
    let mut it = line.split_whitespace();
    let fam = it.next()?;
    let v6 = fam == "ipv6";
    let _famnum = it.next()?;
    let proto = match it.next()? {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return None,
    };
    let mut src: [Option<IpAddr>; 2] = [None, None];
    let mut dst: [Option<IpAddr>; 2] = [None, None];
    let mut sport: [u16; 2] = [0, 0];
    let mut dport: [u16; 2] = [0, 0];
    let mut bytes: [u64; 2] = [0, 0];
    let (mut si, mut di, mut spi, mut dpi, mut bi) = (0, 0, 0, 0, 0);
    let mut mark = 0u32;
    for tok in it {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "src" if si < 2 => {
                src[si] = v.parse().ok();
                si += 1;
            }
            "dst" if di < 2 => {
                dst[di] = v.parse().ok();
                di += 1;
            }
            "sport" if spi < 2 => {
                sport[spi] = v.parse().unwrap_or(0);
                spi += 1;
            }
            "dport" if dpi < 2 => {
                dport[dpi] = v.parse().unwrap_or(0);
                dpi += 1;
            }
            "bytes" if bi < 2 => {
                bytes[bi] = v.parse().unwrap_or(0);
                bi += 1;
            }
            "mark" => mark = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    Some(Flow {
        proto,
        v6,
        orig_src: SocketAddr::new(src[0]?, sport[0]),
        orig_dst: SocketAddr::new(dst[0]?, dport[0]),
        orig_bytes: bytes[0],
        reply_bytes: bytes[1],
        mark,
    })
}

/// Turn on per-flow byte accounting (idempotent).
pub fn enable_accounting() -> Result<(), String> {
    let p = "/proc/sys/net/netfilter/nf_conntrack_acct";
    if !std::path::Path::new(p).exists() {
        let _ = crate::util::run_quiet("modprobe", &["nf_conntrack"]);
    }
    std::fs::write(p, "1\n").map_err(|e| format!("cannot enable conntrack accounting: {e}"))
}

pub fn read_flows() -> Result<Vec<Flow>, String> {
    let text = match std::fs::read_to_string("/proc/net/nf_conntrack") {
        Ok(t) => t,
        Err(_) => crate::util::run_quiet("conntrack", &["-L", "-o", "extended"])
            .map_err(|e| format!("no /proc/net/nf_conntrack and {e}"))?,
    };
    Ok(text.lines().filter_map(parse_line).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_conntrack_line() {
        let l = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.5 dst=1.2.3.4 sport=5555 dport=443 packets=10 bytes=1000 src=1.2.3.4 dst=192.168.1.5 sport=443 dport=5555 packets=8 bytes=800 [ASSURED] mark=257 zone=0 use=2";
        let f = parse_line(l).unwrap();
        assert_eq!(f.proto, Proto::Tcp);
        assert_eq!(f.orig_src, "192.168.1.5:5555".parse().unwrap());
        assert_eq!(f.orig_dst, "1.2.3.4:443".parse().unwrap());
        assert_eq!((f.orig_bytes, f.reply_bytes, f.mark), (1000, 800, 257));
        let u = "ipv6     10 udp      17 29 src=fe80::1 dst=ff02::fb sport=5353 dport=5353 packets=1 bytes=90 [UNREPLIED] src=ff02::fb dst=fe80::1 sport=5353 dport=5353 packets=0 bytes=0 mark=0 zone=0 use=2";
        let f = parse_line(u).unwrap();
        assert!(f.v6);
        assert_eq!(f.reply_bytes, 0);
    }
}
