//! Netfilter queue handlers. The kernel hands over the first packet of each
//! new connection; Reeper finds the socket in /proc, the socket's owner, and
//! answers accept (optionally with a mark for shaping) or drop.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use nfq::{Message, Queue, Verdict};

use super::engine::engine;
use super::nft::{Q_DNS, Q_IN, Q_OUT};
use super::procfs::{self, Proto, Socket};
use crate::monitor::procs::ProcCache;
use crate::monitor::NetEvent;

static STARTED: OnceLock<Result<(), String>> = OnceLock::new();

/// Bind the three queues (once per process). Fails if the netlink socket
/// cannot be opened, which usually means missing root or a locked-down kernel.
pub fn start() -> Result<(), String> {
    STARTED
        .get_or_init(|| {
            for num in [Q_OUT, Q_IN, Q_DNS] {
                let mut q =
                    Queue::open().map_err(|e| format!("cannot open netfilter queue: {e}"))?;
                q.bind(num)
                    .map_err(|e| format!("cannot bind netfilter queue {num}: {e}"))?;
                let _ = q.set_fail_open(num, true);
                let _ = q.set_copy_range(num, if num == Q_DNS { 4096 } else { 128 });
                let _ = q.set_queue_max_len(num, 4096);
                std::thread::Builder::new()
                    .name(format!("reeper-queue-{num}"))
                    .spawn(move || run(q, num))
                    .map_err(|e| format!("cannot start queue thread: {e}"))?;
            }
            Ok(())
        })
        .clone()
}

struct Packet {
    proto: Proto,
    src: SocketAddr,
    dst: SocketAddr,
    /// Offset of the transport payload (for DNS parsing).
    payload: usize,
}

fn parse(buf: &[u8]) -> Option<Packet> {
    let version = buf.first()? >> 4;
    let (proto_num, src, dst, l4) = match version {
        4 => {
            let ihl = (buf[0] & 0x0F) as usize * 4;
            if buf.len() < ihl + 4 || ihl < 20 {
                return None;
            }
            let s = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
            let d = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
            (buf[9], s, d, ihl)
        }
        6 => {
            if buf.len() < 44 {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&buf[8..24]);
            d.copy_from_slice(&buf[24..40]);
            (
                buf[6],
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                40,
            )
        }
        _ => return None,
    };
    let proto = match proto_num {
        6 => Proto::Tcp,
        17 => Proto::Udp,
        _ => return None,
    };
    let sport = u16::from_be_bytes([buf[l4], buf[l4 + 1]]);
    let dport = u16::from_be_bytes([buf[l4 + 2], buf[l4 + 3]]);
    let payload = if proto == Proto::Tcp {
        l4 + ((buf.get(l4 + 12)? >> 4) as usize) * 4
    } else {
        l4 + 8
    };
    Some(Packet {
        proto,
        src: SocketAddr::new(src, sport),
        dst: SocketAddr::new(dst, dport),
        payload,
    })
}

struct Ctx {
    sockets: Vec<Socket>,
    read_at: Instant,
    procs: ProcCache,
}

impl Ctx {
    fn refresh(&mut self, force: bool) {
        if force || self.read_at.elapsed() > Duration::from_millis(15) {
            self.sockets = procfs::read_sockets();
            self.read_at = Instant::now();
        }
    }

    /// Executable path owning the socket a packet belongs to, if known.
    fn owner(&mut self, proto: Proto, local: SocketAddr, remote: SocketAddr) -> Option<String> {
        self.refresh(false);
        let mut inode = procfs::find_socket(&self.sockets, proto, local, remote).map(|s| s.inode);
        if inode.is_none() {
            // The socket may be newer than our snapshot.
            self.refresh(true);
            inode = procfs::find_socket(&self.sockets, proto, local, remote).map(|s| s.inode);
        }
        let inode = inode?;
        let pid = {
            let mut o = procfs::owners().lock();
            o.refresh(std::iter::once(inode));
            o.pid_of(inode)
        }?;
        let ident = self.procs.get(pid);
        if ident.path.is_empty() {
            None
        } else {
            Some(ident.path.clone())
        }
    }
}

fn run(mut q: Queue, num: u16) {
    let mut ctx = Ctx {
        sockets: Vec::new(),
        read_at: Instant::now() - Duration::from_secs(1),
        procs: ProcCache::new(Duration::from_secs(20)),
    };
    loop {
        let mut msg = match q.recv() {
            Ok(m) => m,
            Err(e) => {
                // ENOBUFS when the kernel dropped notifications: carry on.
                if e.raw_os_error() == Some(libc::ENOBUFS) {
                    continue;
                }
                log::warn!("queue {num} stopped: {e}");
                return;
            }
        };
        handle(&mut msg, num, &mut ctx);
        let _ = q.verdict(msg);
    }
}

fn handle(msg: &mut Message, num: u16, ctx: &mut Ctx) {
    msg.set_verdict(Verdict::Accept);
    let Some(pkt) = parse(msg.get_payload()) else {
        if engine().lock().lockdown {
            msg.set_verdict(Verdict::Drop);
        }
        return;
    };

    if num == Q_DNS {
        if let Some(data) = msg.get_payload().get(pkt.payload..) {
            let answers = super::dnsparse::answers(data);
            if !answers.is_empty() {
                let tx = engine().lock().dns_tx.clone();
                if let Some(tx) = tx {
                    for (name, ip) in answers {
                        let _ = tx.send(NetEvent::Dns { ip, name });
                    }
                }
            }
        }
        return;
    }

    let (local, remote) = if num == Q_OUT {
        (pkt.src, pkt.dst)
    } else {
        (pkt.dst, pkt.src)
    };
    let path = ctx.owner(pkt.proto, local, remote);
    let e = engine().lock();
    let dropped = |path: &str| crate::firewall::Dropped {
        path: path.to_string(),
        remote: Some(remote),
        local_port: local.port(),
        proto: if pkt.proto == Proto::Tcp { 6 } else { 17 },
        inbound: num != Q_OUT,
        ours: true,
    };
    if e.lockdown {
        msg.set_verdict(Verdict::Drop);
        crate::firewall::note_drop(dropped(path.as_deref().unwrap_or("")));
        return;
    }
    if let Some(p) = path {
        if e.blocked_apps.contains(&p) {
            msg.set_verdict(Verdict::Drop);
            crate::firewall::note_drop(dropped(&p));
            return;
        }
        if let Some(m) = e.marks.get(&p) {
            msg.set_nfmark(*m);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_tcp_header() {
        let mut b = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        b.extend([0x1F, 0x90, 0x01, 0xBB]); // ports 8080 -> 443
        b.extend([0; 8]);
        b.extend([0x50, 0x02, 0, 0, 0, 0, 0, 0]); // data offset 5
        let p = parse(&b).unwrap();
        assert_eq!(p.proto, Proto::Tcp);
        assert_eq!(p.src, "10.0.0.2:8080".parse().unwrap());
        assert_eq!(p.dst, "1.1.1.1:443".parse().unwrap());
        assert_eq!(p.payload, 40);
    }
}
