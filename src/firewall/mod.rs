//! Blocking engine. The UI talks to one `Firewall` type with the same methods
//! on every platform:
//!
//! * Windows: Windows Filtering Platform filters (`windows.rs`), persistent.
//! * Linux: an nftables table plus a packet queue that asks Reeper which
//!   program owns each new connection (`linux.rs`).

use std::net::IpAddr;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Firewall;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Firewall;

/// A rule found in the engine that belongs to us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Installed {
    App(String),
    Lockdown,
    /// Address or CIDR typed by the user.
    Ip(String),
    /// Address learned for a blocked domain.
    DomainIp {
        domain: String,
        ip: String,
    },
}

/// A connection the firewall refused. Windows reads these from the
/// filtering engine's event log (every product's drops, flagged `ours` when
/// one of Reeper's filters did it); Linux records its own queue verdicts.
#[derive(Clone, Debug)]
pub struct Dropped {
    /// Executable path, "" when unknown.
    pub path: String,
    pub remote: Option<std::net::SocketAddr>,
    pub local_port: u16,
    /// IP protocol number (6 TCP, 17 UDP).
    pub proto: u8,
    pub inbound: bool,
    pub ours: bool,
}

#[cfg(target_os = "linux")]
static DROPS: parking_lot::Mutex<Vec<Dropped>> = parking_lot::Mutex::new(Vec::new());

/// Linux queue threads call this for every packet they drop.
#[cfg(target_os = "linux")]
pub fn note_drop(d: Dropped) {
    let mut v = DROPS.lock();
    if v.len() < 1000 {
        v.push(d);
    }
}

#[cfg(target_os = "linux")]
pub fn take_drops() -> Vec<Dropped> {
    std::mem::take(&mut *DROPS.lock())
}

/// A remote-address target: single IP or CIDR range.
#[derive(Clone, Debug)]
pub struct Target {
    pub ip: IpAddr,
    pub prefix: Option<u8>,
}

impl Target {
    /// Accepts "1.2.3.4", "1.2.3.0/24", "2001:db8::1", "2001:db8::/32".
    pub fn parse(s: &str) -> Option<Target> {
        let s = s.trim();
        let (ip, prefix) = match s.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().ok()?, Some(p.parse::<u8>().ok()?)),
            None => (s.parse::<IpAddr>().ok()?, None),
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if let Some(p) = prefix {
            if p > max {
                return None;
            }
        }
        Some(Target {
            ip,
            prefix: prefix.filter(|p| *p < max),
        })
    }

    pub fn canonical(&self) -> String {
        match self.prefix {
            Some(p) => format!("{}/{p}", self.ip),
            None => self.ip.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        assert_eq!(Target::parse("1.2.3.4").unwrap().canonical(), "1.2.3.4");
        assert_eq!(Target::parse("1.2.3.4/32").unwrap().canonical(), "1.2.3.4");
        assert_eq!(
            Target::parse("10.0.0.0/8").unwrap().canonical(),
            "10.0.0.0/8"
        );
        assert_eq!(
            Target::parse("2001:db8::1").unwrap().canonical(),
            "2001:db8::1"
        );
        assert_eq!(
            Target::parse("2001:db8::/32").unwrap().canonical(),
            "2001:db8::/32"
        );
        assert!(Target::parse("1.2.3.4/33").is_none());
        assert!(Target::parse("example.com").is_none());
    }
}
