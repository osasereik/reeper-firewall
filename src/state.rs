//! Shared application state between the monitor threads and the UI.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::store::{Rules, UsageDb};

/// `Instant` on the wire: seconds since it happened, so a snapshot taken by
/// the service still reads correctly in the window.
mod ago {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::time::{Duration, Instant};

    pub fn serialize<S: Serializer>(t: &Instant, s: S) -> Result<S::Ok, S::Error> {
        t.elapsed().as_secs_f64().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Instant, D::Error> {
        let secs = f64::deserialize(d)?;
        let now = Instant::now();
        Ok(now
            .checked_sub(Duration::from_secs_f64(secs.max(0.0)))
            .unwrap_or(now))
    }
}

/// A short status message for the person using the window.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notice {
    pub seq: u64,
    pub msg: String,
    pub is_err: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// Identity of a process, keyed by its executable path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcIdent {
    /// Lower-cased full path (or `system` / `pid:N` for special cases).
    pub key: String,
    /// Display name (exe file name).
    pub name: String,
    /// Full path as reported by Windows ("" if unknown).
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Conn {
    pub pid: u32,
    pub app_key: String,
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppInfo {
    pub key: String,
    pub name: String,
    pub path: String,
    pub pids: BTreeSet<u32>,
    pub conns: usize,
    pub down_rate: f64,
    pub up_rate: f64,
    pub session_down: u64,
    pub session_up: u64,
    pub today_down: u64,
    pub today_up: u64,
    #[serde(with = "ago")]
    pub last_seen: Instant,
    /// Bytes accumulated since the last tick (drained by the poller).
    pub acc_down: u64,
    pub acc_up: u64,
}

impl AppInfo {
    pub fn new(ident: &ProcIdent) -> Self {
        Self {
            key: ident.key.clone(),
            name: ident.name.clone(),
            path: ident.path.clone(),
            pids: BTreeSet::new(),
            conns: 0,
            down_rate: 0.0,
            up_rate: 0.0,
            session_down: 0,
            session_up: 0,
            today_down: 0,
            today_up: 0,
            last_seen: Instant::now(),
            acc_down: 0,
            acc_up: 0,
        }
    }

    pub fn active(&self) -> bool {
        !self.pids.is_empty() || self.down_rate > 0.0 || self.up_rate > 0.0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteInfo {
    pub ip: IpAddr,
    pub down: u64,
    pub up: u64,
    pub apps: BTreeSet<String>,
    #[serde(with = "ago")]
    pub last_seen: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum EtwStatus {
    Starting,
    Running,
    Failed,
}

/// Everything the window shows. In the normal (local) mode the monitor and
/// engine threads write it directly; with the background service it is
/// serialized over a pipe once a second.
#[derive(Serialize, Deserialize)]
pub struct State {
    pub apps: HashMap<String, AppInfo>,
    pub conns: Vec<Conn>,
    pub remotes: HashMap<IpAddr, RemoteInfo>,
    /// IP -> host name learned from DNS client events or reverse lookups.
    pub dns: HashMap<IpAddr, String>,
    pub local_ips: HashSet<IpAddr>,
    /// Lower-cased paths of apps currently blocked by the firewall.
    pub blocked: HashSet<String>,
    pub lockdown: bool,
    /// Blocked addresses (direct rules and those learned for blocked domains), for display.
    pub blocked_ips: HashSet<IpAddr>,
    /// Blocked domain names (lower-case); the monitor watches DNS answers for them.
    pub blocked_domains: Vec<String>,
    /// (domain, ip) pairs the monitor saw resolved for a blocked domain; the UI thread installs filters.
    pub domain_hits: Vec<(String, IpAddr)>,
    /// App keys whose downloads are being held back right now.
    pub throttled: HashSet<String>,

    pub total_down_rate: f64,
    pub total_up_rate: f64,
    pub session_down: u64,
    pub session_up: u64,
    pub today_down: u64,
    pub today_up: u64,
    /// Last 120 seconds of (down, up) rates for the sparkline.
    pub history: VecDeque<(f32, f32)>,

    pub is_admin: bool,
    pub etw_status: EtwStatus,
    pub etw_error: String,
    pub events_seen: u64,
    /// Not part of the snapshot: fetched separately because it is large.
    #[serde(skip)]
    pub usage: UsageDb,
    pub today: String,

    /// The engine's view of the saved rules, published after every change.
    pub rules: Rules,
    pub fw_ok: bool,
    pub fw_error: String,
    pub shaper_pending: usize,
    pub throttle_error: Option<String>,
    /// Recent messages from the engine (ring of the last few), with sequence numbers.
    pub notices: VecDeque<Notice>,
    pub notice_seq: u64,
    /// Set when this state comes from the background service.
    pub service_pid: Option<u32>,
    /// Window side: why the last service call failed, if it did.
    #[serde(skip)]
    #[cfg_attr(not(windows), allow(dead_code))]
    pub service_error: Option<String>,
}

pub type Shared = Arc<Mutex<State>>;

impl State {
    pub fn new(usage: UsageDb) -> Shared {
        let today = crate::util::today();
        let mut apps = HashMap::new();
        let mut today_down = 0;
        let mut today_up = 0;
        if let Some(day) = usage.days.get(&today) {
            for (key, u) in day {
                let ident = ProcIdent {
                    key: key.clone(),
                    name: u.name.clone(),
                    path: u.path.clone(),
                };
                let mut info = AppInfo::new(&ident);
                info.today_down = u.down;
                info.today_up = u.up;
                info.last_seen = Instant::now() - std::time::Duration::from_secs(3600);
                today_down += u.down;
                today_up += u.up;
                apps.insert(key.clone(), info);
            }
        }
        Arc::new(Mutex::new(State {
            apps,
            conns: Vec::new(),
            remotes: HashMap::new(),
            dns: HashMap::new(),
            local_ips: HashSet::new(),
            blocked: HashSet::new(),
            lockdown: false,
            blocked_ips: HashSet::new(),
            blocked_domains: Vec::new(),
            domain_hits: Vec::new(),
            throttled: HashSet::new(),
            total_down_rate: 0.0,
            total_up_rate: 0.0,
            session_down: 0,
            session_up: 0,
            today_down,
            today_up,
            history: VecDeque::with_capacity(120),
            is_admin: crate::util::is_admin(),
            etw_status: EtwStatus::Starting,
            etw_error: String::new(),
            events_seen: 0,
            usage,
            today,
            rules: Rules::default(),
            fw_ok: false,
            fw_error: String::new(),
            shaper_pending: 0,
            throttle_error: None,
            notices: VecDeque::new(),
            notice_seq: 0,
            service_pid: None,
            service_error: None,
        }))
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn push_notice(&mut self, msg: String, is_err: bool) {
        self.notice_seq += 1;
        self.notices.push_back(Notice {
            seq: self.notice_seq,
            msg,
            is_err,
        });
        while self.notices.len() > 32 {
            self.notices.pop_front();
        }
    }

    pub fn host_for(&self, ip: &IpAddr) -> Option<&str> {
        self.dns.get(ip).map(|s| s.as_str())
    }
}
