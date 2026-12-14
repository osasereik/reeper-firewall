//! Download (inbound) speed limiter.
//!
//! Windows has no user-mode API to shape inbound traffic, so this is a
//! token-bucket "pulsed block": every 100 ms the bytes each limited program
//! received (from ETW) are charged against its budget. While a program is
//! over budget, its inbound packets are dropped by a temporary WFP filter;
//! TCP senders back off and the average rate settles near the limit. It is
//! coarser than the QoS upload cap, and bursty protocols suffer more.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::firewall::Firewall;

/// Bytes received per app key since the last tick, fed by the ETW callback.
static INBOUND: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

/// Called from the ETW thread for every inbound event.
pub fn note_inbound(app_key: &str, bytes: u64) {
    let mut g = INBOUND.lock();
    if let Some(m) = g.as_mut() {
        *m.entry(app_key.to_string()).or_insert(0) += bytes;
    }
}

#[derive(Default)]
struct Config {
    /// lower-cased path -> bytes per second
    apps: HashMap<String, (String, u64)>,
    global: Option<u64>,
    generation: u64,
}

struct Bucket {
    credit: f64,
    blocking: bool,
}

#[derive(Default)]
struct Status {
    error: Option<String>,
    /// Keys currently being held back.
    active: Vec<String>,
}

#[derive(Clone)]
pub struct Throttle {
    cfg: Arc<Mutex<Config>>,
    status: Arc<Mutex<Status>>,
}

impl Throttle {
    /// Start the limiter thread. It opens its own dynamic WFP session, so
    /// every filter it adds disappears when the process exits.
    pub fn start() -> Throttle {
        *INBOUND.lock() = Some(HashMap::new());
        let t = Throttle {
            cfg: Arc::new(Mutex::new(Config::default())),
            status: Arc::new(Mutex::new(Status::default())),
        };
        let th = t.clone();
        std::thread::Builder::new()
            .name("reeper-throttle".into())
            .spawn(move || run(th))
            .expect("spawn throttle thread");
        t
    }

    /// Set (or clear with 0) the download cap for a program.
    pub fn set_app(&self, path: &str, down_bytes_per_sec: u64) {
        let mut c = self.cfg.lock();
        let key = path.to_lowercase();
        if down_bytes_per_sec == 0 {
            c.apps.remove(&key);
        } else {
            c.apps.insert(key, (path.to_string(), down_bytes_per_sec));
        }
        c.generation += 1;
    }

    pub fn set_global(&self, down_bytes_per_sec: Option<u64>) {
        let mut c = self.cfg.lock();
        c.global = down_bytes_per_sec.filter(|b| *b > 0);
        c.generation += 1;
    }

    pub fn clear_all(&self) {
        let mut c = self.cfg.lock();
        c.apps.clear();
        c.global = None;
        c.generation += 1;
    }

    pub fn error(&self) -> Option<String> {
        self.status.lock().error.clone()
    }

    /// App keys whose inbound traffic is being held back right now.
    pub fn active(&self) -> Vec<String> {
        self.status.lock().active.clone()
    }
}

const TICK: Duration = Duration::from_millis(100);
/// How much a program may burst above its average: one second's worth.
const BURST_SECS: f64 = 1.0;

fn run(t: Throttle) {
    let mut fw: Option<Firewall> = None;
    let mut buckets: HashMap<String, Bucket> = HashMap::new();
    let mut global = Bucket {
        credit: 0.0,
        blocking: false,
    };
    let mut seen_gen = u64::MAX;
    let mut last = Instant::now();

    loop {
        std::thread::sleep(TICK);
        let now = Instant::now();
        let dt = now.duration_since(last).as_secs_f64();
        last = now;

        // Snapshot config and inbound counters.
        let (apps, global_limit, generation) = {
            let c = t.cfg.lock();
            (c.apps.clone(), c.global, c.generation)
        };
        let inbound: HashMap<String, u64> = {
            let mut g = INBOUND.lock();
            match g.as_mut() {
                Some(m) => std::mem::take(m),
                None => HashMap::new(),
            }
        };

        if apps.is_empty() && global_limit.is_none() {
            // Nothing to do: release everything and idle.
            if generation != seen_gen {
                seen_gen = generation;
                if let Some(f) = &fw {
                    for (k, b) in buckets.iter_mut() {
                        if b.blocking {
                            let _ = f.throttle_app(k, false);
                        }
                    }
                    if global.blocking {
                        let _ = f.throttle_all(false);
                    }
                }
                buckets.clear();
                global = Bucket {
                    credit: 0.0,
                    blocking: false,
                };
                t.status.lock().active.clear();
            }
            continue;
        }

        // Lazily open the engine (needs admin).
        if fw.is_none() {
            match Firewall::open_dynamic() {
                Ok(f) => {
                    fw = Some(f);
                    t.status.lock().error = None;
                }
                Err(e) => {
                    t.status.lock().error = Some(format!("Download limits unavailable: {e}"));
                    continue;
                }
            }
        }
        let f = fw.as_ref().unwrap();

        if generation != seen_gen {
            seen_gen = generation;
            // Release programs whose limit was removed.
            let stale: Vec<String> = buckets
                .keys()
                .filter(|k| !apps.contains_key(*k))
                .cloned()
                .collect();
            for k in stale {
                if let Some(b) = buckets.remove(&k) {
                    if b.blocking {
                        let _ = f.throttle_app(&k, false);
                    }
                }
            }
            if global_limit.is_none() && global.blocking {
                let _ = f.throttle_all(false);
                global.blocking = false;
            }
        }

        let mut err: Option<String> = None;
        let mut total_in: u64 = 0;
        for v in inbound.values() {
            total_in += *v;
        }

        for (key, (path, bps)) in &apps {
            let b = buckets.entry(key.clone()).or_insert(Bucket {
                credit: *bps as f64 * BURST_SECS,
                blocking: false,
            });
            let cap = *bps as f64 * BURST_SECS;
            b.credit = (b.credit + *bps as f64 * dt).min(cap);
            b.credit -= inbound.get(key).copied().unwrap_or(0) as f64;
            // Do not let debt grow without bound, or a burst would block for ages.
            b.credit = b.credit.max(-cap);
            let want = b.credit < 0.0;
            if want != b.blocking {
                match f.throttle_app(path, want) {
                    Ok(()) => b.blocking = want,
                    Err(e) => err = Some(e),
                }
            }
        }

        if let Some(bps) = global_limit {
            let cap = bps as f64 * BURST_SECS;
            global.credit = (global.credit + bps as f64 * dt).min(cap);
            global.credit -= total_in as f64;
            global.credit = global.credit.max(-cap);
            let want = global.credit < 0.0;
            if want != global.blocking {
                match f.throttle_all(want) {
                    Ok(()) => global.blocking = want,
                    Err(e) => err = Some(e),
                }
            }
        }

        let mut st = t.status.lock();
        st.error = err.map(|e| format!("Download limit: {e}"));
        st.active = buckets
            .iter()
            .filter(|(_, b)| b.blocking)
            .map(|(k, _)| k.clone())
            .collect();
        if global.blocking {
            st.active.push("*".to_string());
        }
    }
}
