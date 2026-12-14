//! Upload limits on Linux: `tc` HTB classes (see `crate::linux::tc`).

use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use super::Outcome;
use crate::linux::tc;
use crate::store::Limit;

pub struct Shaper {
    tx: Sender<Outcome>,
    rx: Receiver<Outcome>,
    pending: usize,
}

impl Default for Shaper {
    fn default() -> Self {
        Self::new()
    }
}

impl Shaper {
    pub fn new() -> Self {
        let (tx, rx) = channel();
        Self { tx, rx, pending: 0 }
    }

    pub fn pending(&self) -> usize {
        self.pending
    }

    pub fn poll(&mut self) -> Vec<Outcome> {
        let mut v = Vec::new();
        while let Ok(o) = self.rx.try_recv() {
            self.pending = self.pending.saturating_sub(1);
            v.push(o);
        }
        v
    }

    fn spawn(&mut self, job: impl FnOnce() + Send + 'static, on_ok: Outcome) {
        self.pending += 1;
        let tx = self.tx.clone();
        thread::spawn(move || {
            job();
            let out = match tc::apply() {
                Ok(()) => on_ok,
                Err(e) => Outcome::Error(friendly(e)),
            };
            let _ = tx.send(out);
        });
    }

    pub fn set_limit(&mut self, path: &str, name: &str, up_bytes_per_sec: u64) {
        let p = path.to_string();
        self.spawn(
            move || tc::set_app_up(&p, up_bytes_per_sec),
            Outcome::LimitSet {
                path: path.to_string(),
                name: name.to_string(),
                up_bytes_per_sec,
            },
        );
    }

    pub fn clear_limit(&mut self, path: &str) {
        let p = path.to_string();
        self.spawn(
            move || tc::set_app_up(&p, 0),
            Outcome::LimitCleared {
                path: path.to_string(),
            },
        );
    }

    pub fn set_global(&mut self, up_bytes_per_sec: Option<u64>) {
        self.spawn(
            move || tc::set_global_up(up_bytes_per_sec),
            Outcome::GlobalSet(up_bytes_per_sec),
        );
    }

    /// Re-create every saved limit (run once at startup, as root).
    pub fn reconcile(&mut self, limits: &[Limit], global: Option<u64>) {
        if limits.iter().all(|l| l.up_bytes_per_sec == 0) && global.is_none() {
            return;
        }
        let limits: Vec<(String, u64)> = limits
            .iter()
            .filter(|l| l.up_bytes_per_sec > 0)
            .map(|l| (l.path.clone(), l.up_bytes_per_sec))
            .collect();
        self.spawn(
            move || {
                for (p, b) in &limits {
                    tc::set_app_up(p, *b);
                }
                tc::set_global_up(global);
            },
            Outcome::Reconciled,
        );
    }

    /// Drop every upload limit (download limits are cleared by the throttle).
    pub fn remove_all(&mut self) {
        self.spawn(
            || {
                let l = tc::limits();
                for p in l.apps.keys() {
                    tc::set_app_up(p, 0);
                }
                tc::set_global_up(None);
            },
            Outcome::AllRemoved,
        );
    }
}

fn friendly(e: String) -> String {
    if e.contains("could not start tc") || e.contains("could not start ip") {
        "the tc / ip commands are missing (sudo dnf install iproute iproute-tc)".to_string()
    } else if e.contains("Operation not permitted") || e.contains("Permission denied") {
        "speed limits need Reeper to run as root".to_string()
    } else {
        e
    }
}
