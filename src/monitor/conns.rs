//! Live TCP/UDP connection table with owning PIDs.
//!
//! Windows: GetExtendedTcpTable / GetExtendedUdpTable. Linux: /proc/net/{tcp,udp}{,6}
//! joined with the socket inodes found under /proc/<pid>/fd.

use std::net::SocketAddr;

/// A raw connection row, before process identity is attached.
#[derive(Clone, Debug)]
pub struct RawConn {
    pub pid: u32,
    pub tcp: bool,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: &'static str,
}

#[cfg(target_os = "linux")]
pub use linux::snapshot;
#[cfg(windows)]
pub use windows::snapshot;

#[cfg(windows)]
mod windows {
    use super::RawConn;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    fn fetch_table(af: u16, tcp: bool) -> Vec<u32> {
        // u32-backed buffer keeps the rows 4-byte aligned.
        let mut buf: Vec<u32> = Vec::new();
        for _ in 0..8 {
            let mut size = (buf.len() * 4) as u32;
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr() as *mut core::ffi::c_void
            };
            let r = unsafe {
                if tcp {
                    GetExtendedTcpTable(ptr, &mut size, 0, af as u32, TCP_TABLE_OWNER_PID_ALL, 0)
                } else {
                    GetExtendedUdpTable(ptr, &mut size, 0, af as u32, UDP_TABLE_OWNER_PID, 0)
                }
            };
            if r == NO_ERROR && !buf.is_empty() {
                return buf;
            }
            if r == ERROR_INSUFFICIENT_BUFFER || (r == NO_ERROR && buf.is_empty()) {
                let want = (size as usize / 4) + 1024;
                buf.resize(want, 0);
                continue;
            }
            return Vec::new();
        }
        Vec::new()
    }

    /// Rows start right after the leading `dwNumEntries` u32.
    unsafe fn rows<T>(buf: &[u32]) -> &[T] {
        if buf.is_empty() {
            return &[];
        }
        let n = buf[0] as usize;
        let avail = (buf.len() - 1) * 4 / std::mem::size_of::<T>();
        let n = n.min(avail);
        std::slice::from_raw_parts(buf.as_ptr().add(1) as *const T, n)
    }

    fn port(p: u32) -> u16 {
        u16::from_be(p as u16)
    }

    fn tcp_state(s: u32) -> &'static str {
        match s {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "?",
        }
    }

    pub fn snapshot() -> Vec<RawConn> {
        let mut out = Vec::with_capacity(256);

        let t4 = fetch_table(AF_INET, true);
        for r in unsafe { rows::<MIB_TCPROW_OWNER_PID>(&t4) } {
            let local = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
                port(r.dwLocalPort),
            );
            let remote = if r.dwState == 2 {
                None
            } else {
                Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())),
                    port(r.dwRemotePort),
                ))
            };
            out.push(RawConn {
                pid: r.dwOwningPid,
                tcp: true,
                local,
                remote,
                state: tcp_state(r.dwState),
            });
        }

        let t6 = fetch_table(AF_INET6, true);
        for r in unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&t6) } {
            let local = SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                port(r.dwLocalPort),
            );
            let remote = if r.dwState == 2 {
                None
            } else {
                Some(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                    port(r.dwRemotePort),
                ))
            };
            out.push(RawConn {
                pid: r.dwOwningPid,
                tcp: true,
                local,
                remote,
                state: tcp_state(r.dwState),
            });
        }

        let u4 = fetch_table(AF_INET, false);
        for r in unsafe { rows::<MIB_UDPROW_OWNER_PID>(&u4) } {
            out.push(RawConn {
                pid: r.dwOwningPid,
                tcp: false,
                local: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
                    port(r.dwLocalPort),
                ),
                remote: None,
                state: "UDP",
            });
        }

        let u6 = fetch_table(AF_INET6, false);
        for r in unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&u6) } {
            out.push(RawConn {
                pid: r.dwOwningPid,
                tcp: false,
                local: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                    port(r.dwLocalPort),
                ),
                remote: None,
                state: "UDP",
            });
        }

        out
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::RawConn;
    use crate::linux::procfs::{self, Proto};

    pub fn snapshot() -> Vec<RawConn> {
        let sockets = procfs::read_sockets();
        let owners = procfs::owners();
        let mut map = owners.lock();
        map.refresh(sockets.iter().map(|s| s.inode));
        sockets
            .iter()
            .map(|s| RawConn {
                pid: map.pid_of(s.inode).unwrap_or(0),
                tcp: s.proto == Proto::Tcp,
                local: s.local,
                remote: if s.proto == Proto::Tcp && s.state != procfs::TCP_LISTEN {
                    Some(s.remote)
                } else {
                    None
                },
                state: s.state_label(),
            })
            .collect()
    }
}
