//! Download limits on Linux: HTB on an IFB device, see `crate::linux::tc`.
//! Also keeps the tc configuration in step with interfaces coming and going.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

use crate::linux::tc;

#[derive(Clone)]
pub struct Throttle {
    error: Arc<Mutex<Option<String>>>,
}

impl Throttle {
    pub fn start() -> Throttle {
        let t = Throttle {
            error: Arc::new(Mutex::new(None)),
        };
        let th = t.clone();
        std::thread::Builder::new()
            .name("reeper-tc".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(5));
                if crate::util::is_admin() && tc::any_limits() && tc::interfaces_changed() {
                    th.apply();
                }
            })
            .expect("spawn tc thread");
        t
    }

    fn apply(&self) {
        let r = if crate::util::is_admin() {
            tc::apply()
        } else {
            Err("download limits need Reeper to run as root".into())
        };
        *self.error.lock() = r.err().map(|e| format!("Download limit: {e}"));
    }

    fn spawn_apply(&self, job: impl FnOnce() + Send + 'static) {
        let t = self.clone();
        std::thread::spawn(move || {
            job();
            t.apply();
        });
    }

    /// Set (or clear with 0) the download cap for a program.
    pub fn set_app(&self, path: &str, down_bytes_per_sec: u64) {
        let p = path.to_string();
        self.spawn_apply(move || tc::set_app_down(&p, down_bytes_per_sec));
    }

    pub fn set_global(&self, down_bytes_per_sec: Option<u64>) {
        self.spawn_apply(move || tc::set_global_down(down_bytes_per_sec));
    }

    pub fn clear_all(&self) {
        self.spawn_apply(tc::clear);
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().clone()
    }

    /// tc shapes continuously; there is no "held back right now" state.
    pub fn active(&self) -> Vec<String> {
        Vec::new()
    }
}
