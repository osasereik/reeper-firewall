//! Acting on connections that already exist: kill them (new blocks) or
//! re-mark them (new speed limits), since the queue only sees new ones.

use std::net::SocketAddr;

use super::conntrack::{self, Flow};
use super::engine::has_tool;
use super::procfs::{self, Owners, Proto, Socket};
use crate::util::run_quiet;

#[derive(Clone, Copy, Debug)]
pub struct FlowOwner {
    pub pid: u32,
    /// True when this machine opened the connection (local side = original source).
    pub local_is_orig: bool,
}

/// Which process owns a conntrack flow, by matching its tuple to a local socket.
pub fn owner_of(flow: &Flow, sockets: &[Socket], owners: &Owners) -> Option<FlowOwner> {
    let sock = |local: SocketAddr, remote: SocketAddr| {
        procfs::find_socket(sockets, flow.proto, local, remote).and_then(|s| owners.pid_of(s.inode))
    };
    if let Some(pid) = sock(flow.orig_src, flow.orig_dst) {
        return Some(FlowOwner {
            pid,
            local_is_orig: true,
        });
    }
    sock(flow.orig_dst, flow.orig_src).map(|pid| FlowOwner {
        pid,
        local_is_orig: false,
    })
}

fn family(flow: &Flow) -> &'static str {
    if flow.v6 {
        "ipv6"
    } else {
        "ipv4"
    }
}

fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// Terminate a flow: close the TCP socket (`ss -K`) and forget the conntrack
/// entry so the next packet counts as new and is judged by the queue.
pub fn kill(flow: &Flow, local_is_orig: bool) {
    let (local, remote) = if local_is_orig {
        (flow.orig_src, flow.orig_dst)
    } else {
        (flow.orig_dst, flow.orig_src)
    };
    if flow.proto == Proto::Tcp {
        let _ = run_quiet(
            "ss",
            &[
                "-K",
                "-tn",
                "src",
                &local.to_string(),
                "dst",
                &remote.to_string(),
            ],
        );
    }
    if has_tool("conntrack") {
        let _ = run_quiet(
            "conntrack",
            &[
                "-D",
                "-f",
                family(flow),
                "-p",
                proto_name(flow.proto),
                "-s",
                &flow.orig_src.ip().to_string(),
                "--sport",
                &flow.orig_src.port().to_string(),
                "-d",
                &flow.orig_dst.ip().to_string(),
                "--dport",
                &flow.orig_dst.port().to_string(),
            ],
        );
    }
}

/// Change the connection mark of an existing flow (needs conntrack-tools).
pub fn set_mark(flow: &Flow, mark: u32) -> bool {
    if !has_tool("conntrack") {
        return false;
    }
    run_quiet(
        "conntrack",
        &[
            "-U",
            "-f",
            family(flow),
            "-p",
            proto_name(flow.proto),
            "-s",
            &flow.orig_src.ip().to_string(),
            "--sport",
            &flow.orig_src.port().to_string(),
            "-d",
            &flow.orig_dst.ip().to_string(),
            "--dport",
            &flow.orig_dst.port().to_string(),
            "--mark",
            &mark.to_string(),
        ],
    )
    .is_ok()
}

/// Kill every current connection of a program (called when it gets blocked).
pub fn kill_app_now(path: &str) {
    let Ok(flows) = conntrack::read_flows() else {
        return;
    };
    let sockets = procfs::read_sockets();
    let mut owners = procfs::owners().lock();
    owners.refresh(sockets.iter().map(|s| s.inode));
    let mut procs = crate::monitor::procs::ProcCache::new(std::time::Duration::from_secs(5));
    for f in &flows {
        if let Some(o) = owner_of(f, &sockets, &owners) {
            if procs.get(o.pid).path == path {
                kill(f, o.local_is_orig);
            }
        }
    }
}

/// Kill every connection of every program (lockdown).
pub fn kill_all_now() {
    let Ok(flows) = conntrack::read_flows() else {
        return;
    };
    for f in &flows {
        let lo = f.orig_src.ip().is_loopback() || f.orig_dst.ip().is_loopback();
        if !lo {
            kill(f, true);
        }
    }
}
