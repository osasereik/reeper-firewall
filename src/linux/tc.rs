//! Traffic shaping with `tc`: an HTB tree per interface for uploads and one
//! on an IFB device (fed by ingress redirect) for downloads. Programs are
//! told apart by the connection mark that `queue.rs` assigns.
//!
//! Layout on every shaped device:
//!   1:   htb root, default class 1:10
//!   1:1  the whole-PC cap (or "unlimited")
//!   1:10 default child for unmarked traffic
//!   1:<mark> one child per limited program, picked by `fw` filter on the mark

use std::collections::HashMap;
use std::sync::OnceLock;

use parking_lot::Mutex;

use super::engine::engine;
use super::procfs::interfaces;
use crate::util::run_quiet;

const IFB: &str = "reeper0";
const UNLIMITED: &str = "40gbit";

#[derive(Default, Clone)]
pub struct Limits {
    /// path -> (up, down) bytes per second, 0 = none
    pub apps: HashMap<String, (u64, u64)>,
    pub global_up: Option<u64>,
    pub global_down: Option<u64>,
}

impl Limits {
    fn any(&self) -> bool {
        self.global_up.is_some()
            || self.global_down.is_some()
            || self.apps.values().any(|(u, d)| *u > 0 || *d > 0)
    }
    fn any_down(&self) -> bool {
        self.global_down.is_some() || self.apps.values().any(|(_, d)| *d > 0)
    }
}

struct Shared {
    limits: Limits,
    /// Interfaces the current tc configuration was applied to.
    applied_on: Vec<String>,
}

static STATE: OnceLock<Mutex<Shared>> = OnceLock::new();

fn state() -> &'static Mutex<Shared> {
    STATE.get_or_init(|| {
        Mutex::new(Shared {
            limits: Limits::default(),
            applied_on: Vec::new(),
        })
    })
}

pub fn set_app_up(path: &str, bps: u64) {
    let mut s = state().lock();
    let e = s.limits.apps.entry(path.to_string()).or_insert((0, 0));
    e.0 = bps;
    if *e == (0, 0) {
        s.limits.apps.remove(path);
    }
}

pub fn set_app_down(path: &str, bps: u64) {
    let mut s = state().lock();
    let e = s.limits.apps.entry(path.to_string()).or_insert((0, 0));
    e.1 = bps;
    if *e == (0, 0) {
        s.limits.apps.remove(path);
    }
}

pub fn set_global_up(bps: Option<u64>) {
    state().lock().limits.global_up = bps.filter(|b| *b > 0);
}

pub fn set_global_down(bps: Option<u64>) {
    state().lock().limits.global_down = bps.filter(|b| *b > 0);
}

pub fn clear() {
    state().lock().limits = Limits::default();
}

pub fn limits() -> Limits {
    state().lock().limits.clone()
}

pub fn any_limits() -> bool {
    state().lock().limits.any()
}

/// True when interfaces appeared or vanished since the last apply.
pub fn interfaces_changed() -> bool {
    let now = interfaces();
    state().lock().applied_on != now
}

fn rate(bps: u64) -> String {
    format!("{}bit", bps.saturating_mul(8).max(8))
}

fn tc(args: &[&str]) -> Result<(), String> {
    run_quiet("tc", args).map(|_| ())
}

fn tc_quiet(args: &[&str]) {
    let _ = run_quiet("tc", args);
}

/// Build the HTB tree on one device for the given direction.
fn build_tree(dev: &str, global: Option<u64>, per_app: &[(u32, u64)]) -> Result<(), String> {
    tc(&[
        "qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", "10",
    ])?;
    let g = global.map(rate).unwrap_or_else(|| UNLIMITED.to_string());
    tc(&[
        "class", "add", "dev", dev, "parent", "1:", "classid", "1:1", "htb", "rate", &g, "ceil", &g,
    ])?;
    tc(&[
        "class", "add", "dev", dev, "parent", "1:1", "classid", "1:10", "htb", "rate", &g, "ceil",
        &g,
    ])?;
    for (mark, bps) in per_app {
        let class = format!("1:{mark:x}");
        let r = rate(*bps);
        let handle = format!("0x{mark:x}");
        tc(&[
            "class", "add", "dev", dev, "parent", "1:1", "classid", &class, "htb", "rate", &r,
            "ceil", &r,
        ])?;
        tc(&[
            "filter", "add", "dev", dev, "parent", "1:", "protocol", "all", "prio", "1", "handle",
            &handle, "fw", "flowid", &class,
        ])?;
    }
    Ok(())
}

/// Re-create the whole shaping configuration from the current limits.
pub fn apply() -> Result<(), String> {
    let limits = limits();
    let ifaces = interfaces();

    // Hand out marks for limited programs; drop marks of programs with none.
    let (ups, downs) = {
        let mut e = engine().lock();
        let mut ups: Vec<(u32, u64)> = Vec::new();
        let mut downs: Vec<(u32, u64)> = Vec::new();
        for (path, (u, d)) in &limits.apps {
            let m = e.mark_for(path);
            if *u > 0 {
                ups.push((m, *u));
            }
            if *d > 0 {
                downs.push((m, *d));
            }
        }
        e.marks.retain(|p, _| limits.apps.contains_key(p));
        (ups, downs)
    };

    // Tear everything down first (old interfaces included).
    let old = std::mem::take(&mut state().lock().applied_on);
    for dev in old.iter().chain(ifaces.iter()) {
        tc_quiet(&["qdisc", "del", "dev", dev, "root"]);
        tc_quiet(&["qdisc", "del", "dev", dev, "ingress"]);
    }
    tc_quiet(&["qdisc", "del", "dev", IFB, "root"]);

    if !limits.any() {
        let _ = run_quiet("ip", &["link", "del", IFB]);
        return Ok(());
    }

    let mut first_err: Option<String> = None;
    for dev in &ifaces {
        if let Err(e) = build_tree(dev, limits.global_up, &ups) {
            first_err.get_or_insert(e);
        }
    }

    if limits.any_down() {
        let _ = run_quiet("modprobe", &["ifb"]);
        let _ = run_quiet("ip", &["link", "add", IFB, "type", "ifb"]);
        run_quiet("ip", &["link", "set", IFB, "up"])
            .map_err(|e| format!("cannot bring up {IFB}: {e}"))?;
        if let Err(e) = build_tree(IFB, limits.global_down, &downs) {
            first_err.get_or_insert(e);
        }
        for dev in &ifaces {
            let r =
                tc(&["qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"]).and_then(|_| {
                    tc(&[
                        "filter", "add", "dev", dev, "parent", "ffff:", "protocol", "all", "prio",
                        "1", "matchall", "action", "connmark", "action", "mirred", "egress",
                        "redirect", "dev", IFB,
                    ])
                });
            if let Err(e) = r {
                first_err.get_or_insert(e);
            }
        }
    } else {
        let _ = run_quiet("ip", &["link", "del", IFB]);
    }

    state().lock().applied_on = ifaces;
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
