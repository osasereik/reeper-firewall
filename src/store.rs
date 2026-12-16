//! On-disk persistence: firewall rules and daily usage.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Set once by the background service so its data lives system-wide
/// (`%ProgramData%\Reeper`) rather than in a user profile.
static DATA_DIR_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

#[cfg_attr(not(windows), allow(dead_code))]
pub fn set_data_dir(dir: PathBuf) {
    let _ = std::fs::create_dir_all(&dir);
    let _ = DATA_DIR_OVERRIDE.set(dir);
}

/// Where the Windows service keeps rules and usage.
#[cfg(windows)]
pub fn service_data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Reeper")
}

/// The signed-in user's own data folder (used when no service runs).
#[cfg(windows)]
pub fn user_data_dir() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("Reeper");
    if !dir.exists() {
        let _ = std::fs::create_dir_all(&dir);
        // Carry over data saved under the app's previous name.
        let old = base.join("HyNetFlex");
        for f in ["rules.json", "usage.json"] {
            let _ = std::fs::copy(old.join(f), dir.join(f));
        }
    }
    dir
}

#[cfg(windows)]
fn data_dir() -> PathBuf {
    if let Some(d) = DATA_DIR_OVERRIDE.get() {
        return d.clone();
    }
    if let Some(d) = env_data_dir() {
        return d;
    }
    user_data_dir()
}

/// `REEPER_DATA_DIR`: keep rules and usage somewhere else (testing).
fn env_data_dir() -> Option<PathBuf> {
    let d = PathBuf::from(std::env::var_os("REEPER_DATA_DIR")?);
    let _ = std::fs::create_dir_all(&d);
    Some(d)
}

/// Linux: the root instance (the one that can enforce anything) keeps its
/// data system-wide in /var/lib/reeper; a plain user run uses XDG data.
#[cfg(not(windows))]
fn data_dir() -> PathBuf {
    if let Some(d) = DATA_DIR_OVERRIDE.get() {
        return d.clone();
    }
    if let Some(d) = env_data_dir() {
        return d;
    }
    let dir = if crate::util::is_admin() {
        PathBuf::from("/var/lib/reeper")
    } else {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("reeper")
    };
    if !dir.exists() {
        let _ = std::fs::create_dir_all(&dir);
    }
    dir
}

pub fn rules_path() -> PathBuf {
    data_dir().join("rules.json")
}

pub fn usage_path() -> PathBuf {
    data_dir().join("usage.json")
}

/// Marker a second launch leaves for the running instance ("show yourself").
pub fn raise_path() -> PathBuf {
    data_dir().join("raise")
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn data_file(name: &str) -> PathBuf {
    data_dir().join(name)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub path: String,
    pub name: String,
    /// Why it is blocked: "" = by hand; "ask" = held until the user decides;
    /// "session" = until Reeper restarts; "profile:<name>" or
    /// "schedule:<name>" = applied automatically while that is active.
    #[serde(default)]
    pub source: String,
}

impl Rule {
    pub fn new(path: &str, name: &str) -> Rule {
        Rule {
            path: path.to_string(),
            name: name.to_string(),
            source: String::new(),
        }
    }

    /// Set by a profile or schedule rather than by hand.
    pub fn is_dynamic(&self) -> bool {
        self.source.starts_with("profile:") || self.source.starts_with("schedule:")
    }

    /// Goes away when Reeper restarts (block-once and held programs).
    pub fn is_temporary(&self) -> bool {
        self.source == "ask" || self.source == "session"
    }
}

/// A program the user has allowed (or that Reeper adopted as already in use).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct KnownApp {
    pub path: String,
    pub name: String,
    #[serde(default)]
    pub first_seen: String,
}

/// Rules that apply only on certain networks.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Profile {
    pub name: String,
    /// Network names (Wi-Fi SSID or adapter name) this profile is for; "*"
    /// matches any network. Empty: only chosen by hand.
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub lockdown: bool,
    /// Programs blocked while the profile is active: (path, name).
    #[serde(default)]
    pub block: Vec<(String, String)>,
    /// PC-wide caps that replace the normal ones while active (bytes/s).
    #[serde(default)]
    pub up_limit: Option<u64>,
    #[serde(default)]
    pub down_limit: Option<u64>,
    /// Daily data cap in bytes while active (metered connections).
    #[serde(default)]
    pub daily_cap: Option<u64>,
}

impl Profile {
    /// Does this profile apply on `network`? Names compare case-insensitively.
    pub fn matches(&self, network: &str) -> bool {
        if network.is_empty() {
            return false;
        }
        self.networks.iter().any(|n| {
            let n = n.trim();
            n == "*" || n.eq_ignore_ascii_case(network.trim())
        })
    }
}

fn yes() -> bool {
    true
}

/// A time window on chosen days during which programs are blocked.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Monday first.
    #[serde(default)]
    pub days: [bool; 7],
    /// Minutes since midnight. `end <= start` runs past midnight.
    #[serde(default)]
    pub start: u16,
    #[serde(default)]
    pub end: u16,
    #[serde(default)]
    pub lockdown: bool,
    #[serde(default)]
    pub block: Vec<(String, String)>,
}

impl Default for Schedule {
    fn default() -> Self {
        Schedule {
            name: String::new(),
            enabled: true,
            days: [true, true, true, true, true, false, false],
            start: 9 * 60,
            end: 17 * 60,
            lockdown: false,
            block: Vec::new(),
        }
    }
}

/// A subscribed domain block list (ads, trackers, malware).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Blocklist {
    pub name: String,
    pub url: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Write its domains to the hosts file (otherwise only counted).
    #[serde(default = "yes")]
    pub hosts: bool,
    /// Unix time of the last successful download, 0 = never.
    #[serde(default)]
    pub fetched: u64,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub error: String,
}

/// Which events become alerts.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlertPrefs {
    /// A program connects for the first time.
    #[serde(default = "yes")]
    pub new_app: bool,
    /// A blocked program keeps trying.
    #[serde(default = "yes")]
    pub blocked: bool,
    /// Someone tried to connect in and was dropped.
    #[serde(default)]
    pub inbound: bool,
    /// A data cap was reached.
    #[serde(default = "yes")]
    pub cap: bool,
}

impl Default for AlertPrefs {
    fn default() -> Self {
        AlertPrefs {
            new_app: true,
            blocked: true,
            inbound: false,
            cap: true,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Limit {
    pub path: String,
    pub name: String,
    /// Upload cap in bytes per second (0 = none).
    #[serde(default)]
    pub up_bytes_per_sec: u64,
    /// Download cap in bytes per second (0 = none).
    #[serde(default)]
    pub down_bytes_per_sec: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IpRule {
    /// Address or CIDR range, canonical form.
    pub target: String,
    /// Where it came from (host name, app) for display.
    #[serde(default)]
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DomainRule {
    pub domain: String,
    /// Addresses blocked for it so far.
    #[serde(default)]
    pub ips: Vec<String>,
    /// Whether the hosts-file entry was written.
    #[serde(default)]
    pub hosts: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Rules {
    #[serde(default)]
    pub blocked: Vec<Rule>,
    #[serde(default)]
    pub lockdown: bool,
    /// Per-program upload limits (Windows QoS policies).
    #[serde(default)]
    pub limits: Vec<Limit>,
    /// Upload cap for the whole PC, bytes per second.
    #[serde(default)]
    pub global_up_limit: Option<u64>,
    #[serde(default)]
    pub global_down_limit: Option<u64>,
    #[serde(default)]
    pub blocked_ips: Vec<IpRule>,
    #[serde(default)]
    pub blocked_domains: Vec<DomainRule>,
    /// Start at sign-in with full rights (scheduled task / autostart entry).
    #[serde(default)]
    pub autostart: bool,
    /// Closing the window minimizes it instead of quitting.
    #[serde(default)]
    pub keep_running: bool,
    /// Hold programs never seen before until the user decides.
    #[serde(default)]
    pub ask_mode: bool,
    /// Ask about programs that ship with the operating system too.
    #[serde(default)]
    pub ask_system: bool,
    /// Programs allowed to connect (decided by the user or adopted).
    #[serde(default)]
    pub known: Vec<KnownApp>,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    /// Profile picked by hand; `None` = choose by network.
    #[serde(default)]
    pub profile_override: Option<String>,
    #[serde(default)]
    pub schedules: Vec<Schedule>,
    #[serde(default)]
    pub blocklists: Vec<Blocklist>,
    /// Most list domains written to the hosts file.
    #[serde(default = "default_hosts_cap")]
    pub hosts_cap: usize,
    #[serde(default)]
    pub alerts: AlertPrefs,
    /// Data caps in bytes.
    #[serde(default)]
    pub daily_cap: Option<u64>,
    #[serde(default)]
    pub monthly_cap: Option<u64>,
    /// Turn lockdown on when a cap is reached.
    #[serde(default)]
    pub cap_lockdown: bool,
    /// Only administrators may talk to the service.
    #[serde(default)]
    pub admin_only: bool,
    /// Show the tray icon (Windows).
    #[serde(default = "yes")]
    pub tray: bool,
}

fn default_hosts_cap() -> usize {
    60_000
}

impl Default for Rules {
    fn default() -> Self {
        serde_json::from_str("{}").expect("empty rules")
    }
}

impl Rules {
    pub fn load() -> Self {
        std::fs::read_to_string(rules_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(rules_path(), s);
        }
    }

    pub fn contains(&self, path: &str) -> bool {
        let p = path.to_lowercase();
        self.blocked.iter().any(|r| r.path.to_lowercase() == p)
    }

    pub fn add(&mut self, path: &str, name: &str) {
        self.add_with(path, name, "");
    }

    pub fn add_with(&mut self, path: &str, name: &str, source: &str) {
        if !self.contains(path) {
            let mut r = Rule::new(path, name);
            r.source = source.to_string();
            self.blocked.push(r);
        }
    }

    pub fn rule_mut(&mut self, path: &str) -> Option<&mut Rule> {
        let p = path.to_lowercase();
        self.blocked.iter_mut().find(|r| r.path.to_lowercase() == p)
    }

    pub fn source_of(&self, path: &str) -> Option<&str> {
        let p = path.to_lowercase();
        self.blocked
            .iter()
            .find(|r| r.path.to_lowercase() == p)
            .map(|r| r.source.as_str())
    }

    pub fn is_known(&self, path: &str) -> bool {
        let p = path.to_lowercase();
        self.known.iter().any(|k| k.path.to_lowercase() == p)
    }

    pub fn add_known(&mut self, path: &str, name: &str) -> bool {
        if path.is_empty() || self.is_known(path) {
            return false;
        }
        self.known.push(KnownApp {
            path: path.to_string(),
            name: name.to_string(),
            first_seen: crate::util::now_string(),
        });
        true
    }

    pub fn forget(&mut self, path: &str) {
        let p = path.to_lowercase();
        self.known.retain(|k| k.path.to_lowercase() != p);
    }

    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    pub fn upsert_profile(&mut self, p: Profile) {
        match self.profiles.iter_mut().find(|x| x.name == p.name) {
            Some(x) => *x = p,
            None => self.profiles.push(p),
        }
    }

    pub fn upsert_schedule(&mut self, s: Schedule) {
        match self.schedules.iter_mut().find(|x| x.name == s.name) {
            Some(x) => *x = s,
            None => self.schedules.push(s),
        }
    }

    pub fn upsert_blocklist(&mut self, b: Blocklist) {
        match self.blocklists.iter_mut().find(|x| x.name == b.name) {
            Some(x) => {
                // Keep what was downloaded unless the address changed.
                if x.url != b.url {
                    x.fetched = 0;
                    x.count = 0;
                    x.error.clear();
                }
                x.url = b.url;
                x.enabled = b.enabled;
                x.hosts = b.hosts;
            }
            None => self.blocklists.push(b),
        }
    }

    pub fn remove(&mut self, path: &str) {
        let p = path.to_lowercase();
        self.blocked.retain(|r| r.path.to_lowercase() != p);
    }

    /// (upload, download) caps in bytes/s, 0 = none.
    pub fn limit_for(&self, path: &str) -> Option<(u64, u64)> {
        let p = path.to_lowercase();
        self.limits
            .iter()
            .find(|l| l.path.to_lowercase() == p)
            .map(|l| (l.up_bytes_per_sec, l.down_bytes_per_sec))
    }

    fn limit_entry(&mut self, path: &str, name: &str) -> &mut Limit {
        let p = path.to_lowercase();
        let idx = match self.limits.iter().position(|l| l.path.to_lowercase() == p) {
            Some(i) => i,
            None => {
                self.limits.push(Limit {
                    path: path.to_string(),
                    name: name.to_string(),
                    up_bytes_per_sec: 0,
                    down_bytes_per_sec: 0,
                });
                self.limits.len() - 1
            }
        };
        &mut self.limits[idx]
    }

    pub fn set_up_limit(&mut self, path: &str, name: &str, bytes_per_sec: u64) {
        self.limit_entry(path, name).up_bytes_per_sec = bytes_per_sec;
        self.limits
            .retain(|l| l.up_bytes_per_sec > 0 || l.down_bytes_per_sec > 0);
    }

    pub fn set_down_limit(&mut self, path: &str, name: &str, bytes_per_sec: u64) {
        self.limit_entry(path, name).down_bytes_per_sec = bytes_per_sec;
        self.limits
            .retain(|l| l.up_bytes_per_sec > 0 || l.down_bytes_per_sec > 0);
    }

    pub fn has_ip(&self, target: &str) -> bool {
        self.blocked_ips
            .iter()
            .any(|r| r.target.eq_ignore_ascii_case(target))
    }

    pub fn add_ip(&mut self, target: &str, note: &str) {
        if !self.has_ip(target) {
            self.blocked_ips.push(IpRule {
                target: target.to_string(),
                note: note.to_string(),
            });
        }
    }

    pub fn remove_ip(&mut self, target: &str) {
        self.blocked_ips
            .retain(|r| !r.target.eq_ignore_ascii_case(target));
    }

    pub fn domain_mut(&mut self, domain: &str) -> Option<&mut DomainRule> {
        self.blocked_domains.iter_mut().find(|d| d.domain == domain)
    }

    pub fn has_domain(&self, domain: &str) -> bool {
        self.blocked_domains.iter().any(|d| d.domain == domain)
    }

    pub fn remove_domain(&mut self, domain: &str) {
        self.blocked_domains.retain(|d| d.domain != domain);
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AppUsage {
    pub name: String,
    pub path: String,
    pub down: u64,
    pub up: u64,
}

/// One app's usage summed over a range of days.
#[derive(Clone, Debug, Default)]
pub struct RangeAppUsage {
    pub key: String,
    pub name: String,
    pub path: String,
    pub down: u64,
    pub up: u64,
    /// Days in the range on which the app had traffic.
    pub days: u32,
}

/// Totals for one day.
#[derive(Clone, Debug)]
pub struct DayTotals {
    pub day: String,
    pub down: u64,
    pub up: u64,
    pub apps: usize,
}

/// Bytes exchanged with one remote host.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct HostUsage {
    pub down: u64,
    pub up: u64,
}

/// One destination summed over a range of days.
#[derive(Clone, Debug, Default)]
pub struct RangeHostUsage {
    pub host: String,
    pub down: u64,
    pub up: u64,
    pub days: u32,
}

/// Hosts kept per day (the biggest ones; the rest are folded into "other").
const HOSTS_PER_DAY: usize = 300;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct UsageDb {
    /// day (YYYY-MM-DD) -> app key -> usage
    #[serde(default)]
    pub days: BTreeMap<String, BTreeMap<String, AppUsage>>,
    /// day -> host name or address -> usage
    #[serde(default)]
    pub hosts: BTreeMap<String, BTreeMap<String, HostUsage>>,
}

impl UsageDb {
    pub fn load() -> Self {
        std::fs::read_to_string(usage_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        if let Ok(s) = serde_json::to_string(self) {
            let _ = std::fs::write(usage_path(), s);
        }
    }

    pub fn add(
        &mut self,
        day: &str,
        key: &str,
        name: &str,
        path: &str,
        down: u64,
        up: u64,
    ) -> (u64, u64) {
        let entry = self
            .days
            .entry(day.to_string())
            .or_default()
            .entry(key.to_string())
            .or_insert_with(|| AppUsage {
                name: name.to_string(),
                path: path.to_string(),
                down: 0,
                up: 0,
            });
        entry.down += down;
        entry.up += up;
        (entry.down, entry.up)
    }

    pub fn add_host(&mut self, day: &str, host: &str, down: u64, up: u64) {
        let e = self
            .hosts
            .entry(day.to_string())
            .or_default()
            .entry(host.to_string())
            .or_default();
        e.down += down;
        e.up += up;
    }

    /// Per-destination usage summed over the range, unsorted.
    pub fn range_hosts(&self, from: &str, to: &str) -> Vec<RangeHostUsage> {
        use std::ops::Bound::Included;
        let (from, to) = if from <= to { (from, to) } else { (to, from) };
        let mut acc: BTreeMap<&str, RangeHostUsage> = BTreeMap::new();
        for (_, hosts) in self.hosts.range::<str, _>((Included(from), Included(to))) {
            for (h, u) in hosts {
                let e = acc.entry(h.as_str()).or_insert_with(|| RangeHostUsage {
                    host: h.clone(),
                    ..Default::default()
                });
                e.down += u.down;
                e.up += u.up;
                e.days += 1;
            }
        }
        acc.into_values().collect()
    }

    /// Keep each day's host table small: the biggest entries stay, the rest
    /// are summed into "(other)".
    pub fn trim_hosts(&mut self) {
        for m in self.hosts.values_mut() {
            if m.len() <= HOSTS_PER_DAY {
                continue;
            }
            let mut v: Vec<(String, HostUsage)> = std::mem::take(m).into_iter().collect();
            v.sort_by_key(|(_, u)| std::cmp::Reverse(u.down + u.up));
            let mut other = HostUsage::default();
            for (i, (h, u)) in v.into_iter().enumerate() {
                if i < HOSTS_PER_DAY {
                    m.insert(h, u);
                } else {
                    other.down += u.down;
                    other.up += u.up;
                }
            }
            if let Some(o) = m.get_mut("(other)") {
                o.down += other.down;
                o.up += other.up;
            } else if other.down + other.up > 0 {
                m.insert("(other)".into(), other);
            }
        }
    }

    /// Earliest day with any data.
    pub fn first_day(&self) -> Option<&str> {
        self.days.keys().next().map(String::as_str)
    }

    /// Days with data inside the inclusive `from..=to` range (either order).
    fn in_range<'a>(
        &'a self,
        from: &str,
        to: &str,
    ) -> std::collections::btree_map::Range<'a, String, BTreeMap<String, AppUsage>> {
        use std::ops::Bound::Included;
        let (from, to) = if from <= to { (from, to) } else { (to, from) };
        self.days.range::<str, _>((Included(from), Included(to)))
    }

    /// Bytes received and sent over the range.
    pub fn range_totals(&self, from: &str, to: &str) -> (u64, u64) {
        self.in_range(from, to)
            .flat_map(|(_, m)| m.values())
            .fold((0, 0), |a, u| (a.0 + u.down, a.1 + u.up))
    }

    /// Per-app usage summed over the range, unsorted.
    pub fn range_apps(&self, from: &str, to: &str) -> Vec<RangeAppUsage> {
        let mut acc: BTreeMap<&str, RangeAppUsage> = BTreeMap::new();
        for (_, apps) in self.in_range(from, to) {
            for (key, u) in apps {
                let e = acc.entry(key.as_str()).or_insert_with(|| RangeAppUsage {
                    key: key.clone(),
                    name: u.name.clone(),
                    path: u.path.clone(),
                    down: 0,
                    up: 0,
                    days: 0,
                });
                e.down += u.down;
                e.up += u.up;
                e.days += 1;
                // Prefer the most recent name/path the app was seen under.
                e.name = u.name.clone();
                e.path = u.path.clone();
            }
        }
        acc.into_values().collect()
    }

    /// Totals for each day with data in the range, oldest first.
    pub fn range_days(&self, from: &str, to: &str) -> Vec<DayTotals> {
        self.in_range(from, to)
            .map(|(day, m)| {
                let (down, up) = m.values().fold((0, 0), |a, u| (a.0 + u.down, a.1 + u.up));
                DayTotals {
                    day: day.clone(),
                    down,
                    up,
                    apps: m.len(),
                }
            })
            .collect()
    }

    /// One app's usage on each day it was seen in the range, oldest first.
    pub fn app_days(&self, from: &str, to: &str, key: &str) -> Vec<(String, u64, u64)> {
        self.in_range(from, to)
            .filter_map(|(day, m)| m.get(key).map(|u| (day.clone(), u.down, u.up)))
            .collect()
    }

    /// Drop days older than `keep_days`.
    pub fn prune(&mut self, keep_days: usize) {
        while self.days.len() > keep_days {
            let first = self.days.keys().next().cloned();
            if let Some(k) = first {
                self.days.remove(&k);
            } else {
                break;
            }
        }
        while self.hosts.len() > keep_days {
            let first = self.hosts.keys().next().cloned();
            if let Some(k) = first {
                self.hosts.remove(&k);
            } else {
                break;
            }
        }
        self.trim_hosts();
    }
}

/// Alert history on disk (the last few hundred).
pub fn alerts_path() -> PathBuf {
    data_dir().join("alerts.json")
}

pub fn load_alerts() -> std::collections::VecDeque<crate::state::Alert> {
    std::fs::read_to_string(alerts_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_alerts(alerts: &std::collections::VecDeque<crate::state::Alert>) {
    if let Ok(s) = serde_json::to_string(alerts) {
        let _ = std::fs::write(alerts_path(), s);
    }
}

/// Folder for downloaded block lists.
pub fn lists_dir() -> PathBuf {
    let d = data_dir().join("lists");
    let _ = std::fs::create_dir_all(&d);
    d
}

#[cfg(test)]
mod usage_tests {
    use super::*;

    fn db() -> UsageDb {
        let mut db = UsageDb::default();
        db.add("2026-12-13", "a", "A", "/a", 10, 1);
        db.add("2026-12-14", "a", "A", "/a", 20, 2);
        db.add("2026-12-14", "b", "B", "/b", 5, 5);
        db.add("2026-12-16", "a", "A2", "/a2", 40, 4);
        db
    }

    #[test]
    fn range_sums_and_counts_days() {
        let db = db();
        assert_eq!(db.range_totals("2026-12-13", "2026-12-14"), (35, 8));
        assert_eq!(db.range_totals("2026-12-14", "2026-12-13"), (35, 8));
        assert_eq!(db.range_totals("2026-12-15", "2026-12-15"), (0, 0));
        assert_eq!(db.first_day(), Some("2026-12-13"));

        let apps = db.range_apps("2026-12-01", "2026-12-31");
        let a = apps.iter().find(|x| x.key == "a").unwrap();
        assert_eq!((a.down, a.up, a.days), (70, 7, 3));
        assert_eq!(a.name, "A2");
        let b = apps.iter().find(|x| x.key == "b").unwrap();
        assert_eq!((b.down, b.up, b.days), (5, 5, 1));

        let days = db.range_days("2026-12-13", "2026-12-16");
        assert_eq!(days.len(), 3);
        assert_eq!((days[1].day.as_str(), days[1].down, days[1].apps), ("2026-12-14", 25, 2));

        let ad = db.app_days("2026-12-13", "2026-12-16", "a");
        assert_eq!(ad.len(), 3);
        assert_eq!(ad[2], ("2026-12-16".to_string(), 40, 4));
    }

    #[test]
    fn hosts_sum_and_trim() {
        let mut db = UsageDb::default();
        db.add_host("2026-12-14", "a.example", 10, 1);
        db.add_host("2026-12-15", "a.example", 5, 5);
        db.add_host("2026-12-15", "b.example", 1, 1);
        let v = db.range_hosts("2026-12-14", "2026-12-15");
        let a = v.iter().find(|h| h.host == "a.example").unwrap();
        assert_eq!((a.down, a.up, a.days), (15, 6, 2));
        for i in 0..(HOSTS_PER_DAY + 10) {
            db.add_host("2026-12-16", &format!("h{i}"), (i as u64) + 1, 0);
        }
        db.trim_hosts();
        let day = &db.hosts["2026-12-16"];
        assert_eq!(day.len(), HOSTS_PER_DAY + 1);
        assert!(day.contains_key("(other)"));
        assert!(day.contains_key(&format!("h{}", HOSTS_PER_DAY + 9)));
    }

    #[test]
    fn rules_defaults_and_known() {
        let mut r = Rules::default();
        assert!(r.tray);
        assert_eq!(r.hosts_cap, 60_000);
        assert!(r.alerts.new_app);
        assert!(r.add_known("C:\\x.exe", "x.exe"));
        assert!(!r.add_known("c:\\X.EXE", "x.exe"));
        assert!(r.is_known("C:\\X.exe"));
        r.forget("c:\\x.exe");
        assert!(!r.is_known("C:\\x.exe"));
        r.add_with("/p", "p", "ask");
        assert_eq!(r.source_of("/p"), Some("ask"));
        assert!(r.blocked[0].is_temporary());
    }
}
