//! On-disk persistence: firewall rules and daily usage.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
fn data_dir() -> PathBuf {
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

/// Linux: the root instance (the one that can enforce anything) keeps its
/// data system-wide in /var/lib/reeper; a plain user run uses XDG data.
#[cfg(not(windows))]
fn data_dir() -> PathBuf {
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

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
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
        if !self.contains(path) {
            self.blocked.push(Rule {
                path: path.to_string(),
                name: name.to_string(),
            });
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

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct UsageDb {
    /// day (YYYY-MM-DD) -> app key -> usage
    #[serde(default)]
    pub days: BTreeMap<String, BTreeMap<String, AppUsage>>,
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

    pub fn day_totals(&self, day: &str) -> (u64, u64) {
        self.days
            .get(day)
            .map(|d| d.values().fold((0, 0), |a, u| (a.0 + u.down, a.1 + u.up)))
            .unwrap_or((0, 0))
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
    }
}
