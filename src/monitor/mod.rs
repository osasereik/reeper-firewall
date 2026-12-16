//! Monitor threads: connection polling, per-app traffic accounting, reverse DNS.
//!
//! The poll loop is shared. Traffic accounting comes from a platform capture
//! backend: ETW on Windows (`windows.rs`), conntrack accounting plus parsed
//! DNS replies on Linux (`linux.rs`).

pub mod conns;
pub mod dns;
pub mod procs;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as capture;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as capture;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::state::{AppInfo, Conn, EtwStatus, NewApp, ProcIdent, Proto, RemoteInfo, Shared};
use crate::util::is_public_ip;

/// What the capture backend reports.
pub enum NetEvent {
    Traffic {
        proc: Arc<ProcIdent>,
        bytes: u64,
        outbound: bool,
        daddr: IpAddr,
        saddr: IpAddr,
    },
    Dns {
        ip: IpAddr,
        name: String,
    },
}

/// Spawn all monitoring threads. Returns immediately.
pub fn start(shared: Shared) {
    let (tx, rx) = channel::<NetEvent>();

    // Capture is only possible when elevated; try anyway and record the outcome.
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("reeper-capture".into())
            .spawn(move || match capture::start(tx) {
                Ok(()) => shared.lock().etw_status = EtwStatus::Running,
                Err(e) => {
                    let mut s = shared.lock();
                    s.etw_status = EtwStatus::Failed;
                    s.etw_error = e;
                }
            })
            .expect("spawn capture thread");
    }

    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("reeper-network".into())
            .spawn(move || loop {
                let name = crate::network::current();
                shared.lock().network = name;
                std::thread::sleep(Duration::from_secs(10));
            })
            .expect("spawn network thread");
    }

    std::thread::Builder::new()
        .name("reeper-poll".into())
        .spawn(move || poll_loop(shared, rx))
        .expect("spawn poll thread");
}

/// Stop the capture backend (call on exit so nothing is left running).
pub fn stop() {
    capture::stop();
}

fn poll_loop(shared: Shared, rx: Receiver<NetEvent>) {
    let resolver = dns::start();
    let mut procs = procs::ProcCache::new(Duration::from_secs(60));
    let mut pending_dns: HashSet<IpAddr> = HashSet::new();
    // Programs seen talking to a remote address at least once in this run.
    let mut seen: HashSet<String> = HashSet::new();
    let mut last_tick = Instant::now();
    let mut last_flush = Instant::now();
    let tick = Duration::from_millis(1000);

    loop {
        std::thread::sleep(tick);
        let now = Instant::now();
        let dt = now.duration_since(last_tick).as_secs_f64().max(0.001);
        last_tick = now;

        // 1. Connection table (no lock held while calling into Windows).
        let raw = conns::snapshot();
        let mut alive: HashSet<u32> = HashSet::with_capacity(raw.len());
        for c in &raw {
            alive.insert(c.pid);
        }
        procs.retain_pids(&alive);
        let mut conns: Vec<Conn> = Vec::with_capacity(raw.len());
        let mut local_ips: HashSet<IpAddr> = HashSet::new();
        let mut pid_ident = HashMap::new();
        let mut first_seen: Vec<(Arc<ProcIdent>, String)> = Vec::new();
        for c in &raw {
            let ident = procs.get(c.pid);
            pid_ident.insert(c.pid, ident.clone());
            if !c.local.ip().is_unspecified() {
                local_ips.insert(c.local.ip());
            }
            if let Some(r) = c.remote {
                if !r.ip().is_loopback()
                    && !r.ip().is_unspecified()
                    && !ident.path.is_empty()
                    && ident.key != "system"
                    && seen.insert(ident.key.clone())
                {
                    first_seen.push((ident.clone(), r.to_string()));
                }
            }
            conns.push(Conn {
                pid: c.pid,
                app_key: ident.key.clone(),
                proto: if c.tcp { Proto::Tcp } else { Proto::Udp },
                local: c.local,
                remote: c.remote,
                state: c.state.to_string(),
            });
        }

        // 2. Drain ETW events.
        let mut events: Vec<NetEvent> = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(e) => events.push(e),
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }

        // 3. Resolver results.
        let mut resolved: Vec<(IpAddr, Option<String>)> = Vec::new();
        while let Ok(r) = resolver.rx.try_recv() {
            resolved.push(r);
        }

        let mut want_dns: Vec<IpAddr> = Vec::new();
        {
            let mut s = shared.lock();
            let s = &mut *s;

            // Daily rollover.
            let today = crate::util::today();
            if today != s.today {
                s.usage.save();
                s.today = today;
                s.today_down = 0;
                s.today_up = 0;
                for a in s.apps.values_mut() {
                    a.today_down = 0;
                    a.today_up = 0;
                }
            }

            for (ip, name) in resolved {
                pending_dns.remove(&ip);
                if let Some(n) = name {
                    s.dns.entry(ip).or_insert(n);
                }
            }

            s.local_ips = local_ips;
            s.events_seen += events.len() as u64;

            // Apply traffic events.
            let mut host_acc: HashMap<String, (u64, u64)> = HashMap::new();
            for ev in events {
                match ev {
                    NetEvent::Traffic {
                        proc,
                        bytes,
                        outbound,
                        daddr,
                        saddr,
                    } => {
                        let app = s
                            .apps
                            .entry(proc.key.clone())
                            .or_insert_with(|| AppInfo::new(&proc));
                        if outbound {
                            app.acc_up += bytes;
                        } else {
                            app.acc_down += bytes;
                        }
                        app.last_seen = now;
                        let remote =
                            if s.local_ips.contains(&daddr) && !s.local_ips.contains(&saddr) {
                                saddr
                            } else {
                                daddr
                            };
                        if !remote.is_loopback() && !remote.is_unspecified() {
                            if outbound
                                && !proc.path.is_empty()
                                && proc.key != "system"
                                && seen.insert(proc.key.clone())
                            {
                                first_seen.push((proc.clone(), remote.to_string()));
                            }
                            let host = match s.dns.get(&remote) {
                                Some(h) => h.clone(),
                                None => remote.to_string(),
                            };
                            let e = host_acc.entry(host).or_insert((0, 0));
                            if outbound {
                                e.1 += bytes;
                            } else {
                                e.0 += bytes;
                            }
                            let r = s.remotes.entry(remote).or_insert_with(|| RemoteInfo {
                                ip: remote,
                                down: 0,
                                up: 0,
                                apps: Default::default(),
                                last_seen: now,
                            });
                            if outbound {
                                r.up += bytes;
                            } else {
                                r.down += bytes;
                            }
                            r.last_seen = now;
                            if r.apps.len() < 16 {
                                r.apps.insert(proc.name.clone());
                            }
                        }
                    }
                    NetEvent::Dns { ip, name } => {
                        if s.lists.matches(&name) {
                            s.list_hits_total += 1;
                            if s.list_hits.len() < 500 || s.list_hits.contains_key(&name) {
                                *s.list_hits.entry(name.clone()).or_insert(0) += 1;
                            }
                        }
                        if let Some(d) = s
                            .blocked_domains
                            .iter()
                            .find(|d| crate::domains::matches(&name, d))
                            .cloned()
                        {
                            if !s.blocked_ips.contains(&ip)
                                && !s.domain_hits.iter().any(|(_, i)| *i == ip)
                                && s.domain_hits.len() < 256
                            {
                                s.domain_hits.push((d, ip));
                            }
                        }
                        s.dns.insert(ip, name);
                    }
                }
            }

            // Programs reaching the network for the first time: the engine
            // decides whether to ask, alert or just remember them.
            for (ident, remote) in first_seen {
                if s.known.contains(&ident.key)
                    || s.blocked.contains(&ident.key)
                    || s.new_apps.iter().any(|n| n.path.eq_ignore_ascii_case(&ident.path))
                    || s.new_apps.len() >= 64
                {
                    continue;
                }
                s.new_apps.push(NewApp {
                    path: ident.path.clone(),
                    name: ident.name.clone(),
                    remote,
                });
            }

            // Attach PIDs / connection counts to apps.
            for a in s.apps.values_mut() {
                a.pids.clear();
                a.conns = 0;
            }
            for (pid, ident) in &pid_ident {
                let app = s
                    .apps
                    .entry(ident.key.clone())
                    .or_insert_with(|| AppInfo::new(ident));
                app.pids.insert(*pid);
                app.last_seen = now;
            }
            for c in &conns {
                if let Some(a) = s.apps.get_mut(&c.app_key) {
                    a.conns += 1;
                }
            }
            s.conns = conns;

            // Rates, totals, usage.
            let mut total_down = 0.0;
            let mut total_up = 0.0;
            let mut tick_down = 0u64;
            let mut tick_up = 0u64;
            let today = s.today.clone();
            let mut usage_updates: Vec<(String, String, String, u64, u64)> = Vec::new();
            for a in s.apps.values_mut() {
                let d = std::mem::take(&mut a.acc_down);
                let u = std::mem::take(&mut a.acc_up);
                a.down_rate = d as f64 / dt;
                a.up_rate = u as f64 / dt;
                total_down += a.down_rate;
                total_up += a.up_rate;
                if d > 0 || u > 0 {
                    a.session_down += d;
                    a.session_up += u;
                    tick_down += d;
                    tick_up += u;
                    usage_updates.push((a.key.clone(), a.name.clone(), a.path.clone(), d, u));
                }
            }
            for (key, name, path, d, u) in usage_updates {
                let (td, tu) = s.usage.add(&today, &key, &name, &path, d, u);
                if let Some(a) = s.apps.get_mut(&key) {
                    a.today_down = td;
                    a.today_up = tu;
                }
            }
            for (host, (d, u)) in host_acc {
                s.usage.add_host(&today, &host, d, u);
            }
            s.total_down_rate = total_down;
            s.total_up_rate = total_up;
            s.session_down += tick_down;
            s.session_up += tick_up;
            s.today_down += tick_down;
            s.today_up += tick_up;
            if s.history.len() >= 120 {
                s.history.pop_front();
            }
            s.history.push_back((total_down as f32, total_up as f32));

            // Keep the remotes map bounded.
            if s.remotes.len() > 3000 {
                let mut v: Vec<(IpAddr, Instant)> =
                    s.remotes.iter().map(|(k, r)| (*k, r.last_seen)).collect();
                v.sort_by_key(|(_, t)| *t);
                for (k, _) in v.into_iter().take(s.remotes.len() - 2000) {
                    s.remotes.remove(&k);
                }
            }
            // Drop apps that have been idle for a long time and carry no usage today.
            s.apps.retain(|_, a| {
                a.active()
                    || a.today_down + a.today_up > 0
                    || now.duration_since(a.last_seen) < Duration::from_secs(600)
            });

            // Which IPs still need a name?
            if pending_dns.len() < 64 {
                let mut cands: Vec<IpAddr> = s
                    .conns
                    .iter()
                    .filter_map(|c| c.remote.map(|r| r.ip()))
                    .chain(s.remotes.keys().copied())
                    .filter(|ip| {
                        is_public_ip(ip) && !s.dns.contains_key(ip) && !pending_dns.contains(ip)
                    })
                    .collect();
                cands.sort();
                cands.dedup();
                for ip in cands.into_iter().take(64 - pending_dns.len()) {
                    pending_dns.insert(ip);
                    want_dns.push(ip);
                }
            }

            if now.duration_since(last_flush) > Duration::from_secs(30) {
                s.usage.prune(400);
                s.usage.save();
                last_flush = now;
            }
        }

        for ip in want_dns {
            let _ = resolver.tx.send(ip);
        }
    }
}
