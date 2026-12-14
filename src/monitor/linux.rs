//! Linux capture backend: per-flow byte counters from conntrack, attributed
//! to programs through the socket table. Also the place where blocks and
//! speed limits are applied to connections that already existed.
//!
//! DNS answers arrive separately from the packet queue (`crate::linux::queue`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::procs::ProcCache;
use super::NetEvent;
use crate::linux::conntrack;
use crate::linux::enforce;
use crate::linux::engine::{engine, has_tool};
use crate::linux::procfs::{self, Proto};
use crate::state::ProcIdent;

struct Known {
    orig_bytes: u64,
    reply_bytes: u64,
    owner: Option<enforce::FlowOwner>,
    ident: Option<Arc<ProcIdent>>,
    /// How many polls we still retry the owner lookup for.
    retries: u8,
    killed: bool,
    seen: u64,
}

pub fn stop() {}

pub fn start(tx: Sender<NetEvent>) -> Result<(), String> {
    if !crate::util::is_admin() {
        return Err("needs root: start Reeper through pkexec (the default) or sudo -E".into());
    }
    conntrack::enable_accounting()?;
    conntrack::read_flows()?;
    engine().lock().dns_tx = Some(tx.clone());
    std::thread::Builder::new()
        .name("reeper-flows".into())
        .spawn(move || run(tx))
        .map_err(|e| format!("cannot start flow thread: {e}"))?;
    Ok(())
}

fn run(tx: Sender<NetEvent>) {
    let mut known: HashMap<(Proto, SocketAddr, SocketAddr), Known> = HashMap::new();
    let mut procs = ProcCache::new(Duration::from_secs(60));
    let mut round: u64 = 0;
    let conntrack_tool = has_tool("conntrack");
    loop {
        std::thread::sleep(Duration::from_millis(1000));
        round += 1;
        let started = Instant::now();
        let Ok(flows) = conntrack::read_flows() else {
            continue;
        };
        let sockets = procfs::read_sockets();
        let (blocked, lockdown, marks) = {
            let e = engine().lock();
            (e.blocked_apps.clone(), e.lockdown, e.marks.clone())
        };
        let mut owners = procfs::owners().lock();
        owners.refresh(sockets.iter().map(|s| s.inode));

        for f in &flows {
            if f.orig_src.ip().is_loopback() && f.orig_dst.ip().is_loopback() {
                continue;
            }
            let key = f.key();
            let k = known.entry(key).or_insert_with(|| Known {
                orig_bytes: 0,
                reply_bytes: 0,
                owner: None,
                ident: None,
                retries: 3,
                killed: false,
                seen: round,
            });
            k.seen = round;
            if k.owner.is_none() && k.retries > 0 {
                k.retries -= 1;
                k.owner = enforce::owner_of(f, &sockets, &owners);
                if let Some(o) = k.owner {
                    k.ident = Some(procs.get(o.pid));
                }
            }
            let ident = k.ident.clone().unwrap_or_else(|| procs.get(0));
            let local_is_orig = k.owner.map(|o| o.local_is_orig).unwrap_or(true);

            // Byte deltas since the last poll (counters only grow).
            let d_orig = f.orig_bytes.saturating_sub(k.orig_bytes);
            let d_reply = f.reply_bytes.saturating_sub(k.reply_bytes);
            k.orig_bytes = f.orig_bytes;
            k.reply_bytes = f.reply_bytes;
            let (up, down) = if local_is_orig {
                (d_orig, d_reply)
            } else {
                (d_reply, d_orig)
            };
            let (local, remote) = if local_is_orig {
                (f.orig_src.ip(), f.orig_dst.ip())
            } else {
                (f.orig_dst.ip(), f.orig_src.ip())
            };
            if up > 0 {
                let _ = tx.send(NetEvent::Traffic {
                    proc: ident.clone(),
                    bytes: up,
                    outbound: true,
                    daddr: remote,
                    saddr: local,
                });
            }
            if down > 0 {
                let _ = tx.send(NetEvent::Traffic {
                    proc: ident.clone(),
                    bytes: down,
                    outbound: false,
                    daddr: local,
                    saddr: remote,
                });
            }

            // Enforcement on flows that predate a rule.
            if let Some(o) = k.owner {
                let path = &ident.path;
                let must_die = lockdown || (!path.is_empty() && blocked.contains(path));
                if must_die {
                    if !k.killed {
                        enforce::kill(f, o.local_is_orig);
                        k.killed = true;
                    }
                } else if conntrack_tool {
                    let want = marks.get(path).copied().unwrap_or(0);
                    if f.mark != want && (want != 0 || f.mark >= 0x100) {
                        enforce::set_mark(f, want);
                    }
                }
            }
        }
        known.retain(|_, k| round - k.seen < 3);
        drop(owners);
        if started.elapsed() > Duration::from_millis(500) {
            log::debug!("flow poll took {:?}", started.elapsed());
        }
    }
}
