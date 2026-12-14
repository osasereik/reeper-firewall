//! Shared state of the Linux engine: what is blocked, which programs carry a
//! packet mark (for shaping), and where DNS answers go.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::Sender;
use std::sync::OnceLock;

use parking_lot::Mutex;

use crate::monitor::NetEvent;

/// First mark value handed to a limited program; marks are 0x100.. so they
/// never collide with 0 (unmarked) or small marks other tools use.
const FIRST_MARK: u32 = 0x100;

#[derive(Default)]
pub struct Engine {
    /// Executable paths that may not open connections.
    pub blocked_apps: HashSet<String>,
    pub lockdown: bool,
    /// Addresses / ranges typed by the user (canonical text).
    pub user_ips: Vec<String>,
    /// (domain, address) learned for blocked domains.
    pub domain_ips: Vec<(String, String)>,
    /// Executable path -> packet mark, for programs with a speed limit.
    pub marks: HashMap<String, u32>,
    next_mark: u32,
    /// Where the queue thread sends parsed DNS answers.
    pub dns_tx: Option<Sender<NetEvent>>,
    /// Whether the nft table is in place (queue rules exist).
    pub table_applied: bool,
}

impl Engine {
    pub fn mark_for(&mut self, path: &str) -> u32 {
        if let Some(m) = self.marks.get(path) {
            return *m;
        }
        if self.next_mark < FIRST_MARK {
            self.next_mark = FIRST_MARK;
        }
        let m = self.next_mark;
        self.next_mark += 1;
        self.marks.insert(path.to_string(), m);
        m
    }

    pub fn all_ips(&self) -> impl Iterator<Item = &str> {
        self.user_ips
            .iter()
            .map(String::as_str)
            .chain(self.domain_ips.iter().map(|(_, ip)| ip.as_str()))
    }
}

static ENGINE: OnceLock<Mutex<Engine>> = OnceLock::new();

pub fn engine() -> &'static Mutex<Engine> {
    ENGINE.get_or_init(|| Mutex::new(Engine::default()))
}

pub fn has_tool(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .chain(["/usr/sbin".into(), "/sbin".into()])
                .any(|d| d.join(name).is_file())
        })
        .unwrap_or(false)
}
