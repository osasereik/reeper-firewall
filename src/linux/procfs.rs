//! Socket table from /proc/net and socket-inode -> PID mapping from /proc/<pid>/fd.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

pub const TCP_LISTEN: u8 = 0x0A;

#[derive(Clone, Debug)]
pub struct Socket {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u8,
    pub inode: u64,
}

impl Socket {
    pub fn state_label(&self) -> &'static str {
        if self.proto == Proto::Udp {
            return "UDP";
        }
        match self.state {
            0x01 => "ESTABLISHED",
            0x02 => "SYN_SENT",
            0x03 => "SYN_RCVD",
            0x04 => "FIN_WAIT1",
            0x05 => "FIN_WAIT2",
            0x06 => "TIME_WAIT",
            0x07 => "CLOSED",
            0x08 => "CLOSE_WAIT",
            0x09 => "LAST_ACK",
            0x0A => "LISTEN",
            0x0B => "CLOSING",
            0x0C => "SYN_RCVD",
            _ => "?",
        }
    }
}

/// Strip the IPv4-mapped prefix so dual-stack sockets compare equal to v4 packets.
pub fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

fn parse_addr(s: &str) -> Option<SocketAddr> {
    let (hex, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match hex.len() {
        8 => {
            let w = u32::from_str_radix(hex, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(w.to_ne_bytes()))
        }
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn read_table(path: &str, proto: Proto, out: &mut Vec<Socket>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    for line in text.lines().skip(1) {
        let mut it = line.split_whitespace();
        let _sl = it.next();
        let (Some(local), Some(remote), Some(st)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        // tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
        let _ = it.next();
        let _ = it.next();
        let _ = it.next();
        let _uid = it.next();
        let _ = it.next();
        let inode = it.next().and_then(|u| u.parse().ok()).unwrap_or(0);
        let (Some(local), Some(remote)) = (parse_addr(local), parse_addr(remote)) else {
            continue;
        };
        let state = u8::from_str_radix(st, 16).unwrap_or(0);
        out.push(Socket {
            proto,
            local,
            remote,
            state,
            inode,
        });
    }
}

/// Every TCP and UDP socket on the system.
pub fn read_sockets() -> Vec<Socket> {
    let mut v = Vec::with_capacity(512);
    read_table("/proc/net/tcp", Proto::Tcp, &mut v);
    read_table("/proc/net/tcp6", Proto::Tcp, &mut v);
    read_table("/proc/net/udp", Proto::Udp, &mut v);
    read_table("/proc/net/udp6", Proto::Udp, &mut v);
    v
}

/// Find the socket a packet belongs to. Exact 4-tuple first, then a bound /
/// listening socket on the local port (any remote), then a wildcard local address.
pub fn find_socket<'a>(
    sockets: &'a [Socket],
    proto: Proto,
    local: SocketAddr,
    remote: SocketAddr,
) -> Option<&'a Socket> {
    let lip = canon(local.ip());
    let rip = canon(remote.ip());
    let mut port_match: Option<&Socket> = None;
    let mut wild_match: Option<&Socket> = None;
    for s in sockets.iter().filter(|s| s.proto == proto) {
        if s.local.port() != local.port() {
            continue;
        }
        let slip = canon(s.local.ip());
        if slip == lip {
            if canon(s.remote.ip()) == rip && s.remote.port() == remote.port() {
                return Some(s);
            }
            if s.remote.ip().is_unspecified() || s.remote.port() == 0 {
                port_match.get_or_insert(s);
            }
        } else if slip.is_unspecified() && s.remote.port() == 0 {
            wild_match.get_or_insert(s);
        }
    }
    port_match.or(wild_match)
}

/// Socket inode -> owning PID, rebuilt by walking /proc/<pid>/fd when an
/// unknown inode shows up (rate-limited: that walk costs tens of ms).
pub struct Owners {
    map: HashMap<u64, u32>,
    last_scan: Instant,
}

impl Owners {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            last_scan: Instant::now() - Duration::from_secs(10),
        }
    }

    pub fn pid_of(&self, inode: u64) -> Option<u32> {
        if inode == 0 {
            return None;
        }
        self.map.get(&inode).copied()
    }

    /// Owner of one socket, rescanning when it is unknown. Unlike `refresh`
    /// this keeps every other entry: the map is shared with the monitor and
    /// the other queue thread, and trimming it to one inode here would leave
    /// the next new connection without an owner (and so without a verdict).
    pub fn lookup(&mut self, inode: u64) -> Option<u32> {
        if inode == 0 {
            return None;
        }
        if !self.map.contains_key(&inode) && self.last_scan.elapsed() > Duration::from_millis(40) {
            self.rescan();
        }
        self.map.get(&inode).copied()
    }

    /// Make sure the given inodes are mapped when possible; drop stale ones.
    /// Pass the whole socket table: anything not listed is forgotten.
    pub fn refresh(&mut self, inodes: impl Iterator<Item = u64>) {
        let wanted: HashSet<u64> = inodes.filter(|i| *i != 0).collect();
        let missing = wanted.iter().any(|i| !self.map.contains_key(i));
        if missing && self.last_scan.elapsed() > Duration::from_millis(40) {
            self.rescan();
        }
        self.map.retain(|i, _| wanted.contains(i));
    }

    pub fn rescan(&mut self) {
        self.last_scan = Instant::now();
        let mut map = HashMap::with_capacity(self.map.len().max(64));
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return;
        };
        for p in procs.flatten() {
            let name = p.file_name();
            let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(target) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let t = target.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Ok(ino) = rest.trim_end_matches(']').parse::<u64>() {
                        map.insert(ino, pid);
                    }
                }
            }
        }
        self.map = map;
    }
}

static OWNERS: OnceLock<Mutex<Owners>> = OnceLock::new();

/// Process-wide inode -> PID cache shared by the queue handler and the monitor.
pub fn owners() -> &'static Mutex<Owners> {
    OWNERS.get_or_init(|| Mutex::new(Owners::new()))
}

/// Up and usable network interfaces worth shaping (physical, wifi, VPN tunnels).
pub fn interfaces() -> Vec<String> {
    let mut v = Vec::new();
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else {
        return v;
    };
    for e in dir.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "lo"
            || [
                "reeper", "ifb", "veth", "docker", "br-", "virbr", "vnet", "cni", "flannel",
            ]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        let oper = std::fs::read_to_string(e.path().join("operstate")).unwrap_or_default();
        if oper.trim() == "down" {
            continue;
        }
        v.push(name);
    }
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_keeps_other_owners() {
        let mut o = Owners::new();
        o.last_scan = Instant::now(); // no rescan: only the map is under test
        o.map.insert(11, 100);
        o.map.insert(22, 200);
        assert_eq!(o.lookup(11), Some(100));
        assert_eq!(o.lookup(22), Some(200));
        assert_eq!(o.lookup(0), None);
    }

    #[test]
    fn parses_proc_addresses() {
        let a = parse_addr("0100007F:0035").unwrap();
        assert_eq!(a, "127.0.0.1:53".parse().unwrap());
        let b = parse_addr("00000000000000000000000001000000:1F90").unwrap();
        assert_eq!(b, "[::1]:8080".parse().unwrap());
    }
}
