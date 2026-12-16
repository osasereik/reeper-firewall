//! The enforcement core: firewall rules, speed limits, domain blocks, Ask
//! mode, alerts, profiles, schedules, data caps, block lists and the saved
//! rules file. One `Engine` runs either inside the window (local mode) or
//! inside the background service, which the window then talks to over a
//! pipe. The UI never touches the firewall directly.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::firewall::{Dropped, Firewall, Installed, Target};
use crate::shaper::{Outcome, Shaper};
use crate::state::{AlertKind, DropEvent, ListSet, Pending, Shared};
use crate::store::{AlertPrefs, Blocklist, DomainRule, Profile, Rules, Schedule};
use crate::throttle::Throttle;
use crate::util::{app_key, file_name_of, fmt_bytes, fmt_limit, fmt_limits};

/// What to do with a program Ask mode is holding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Allow,
    AllowOnce,
    Block,
    BlockOnce,
}

/// Something the user asked for. Serializable so the window can send it to
/// the service. A few variants are handled by the window itself (quitting,
/// file pickers, the startup registration) and reach the engine only to
/// record a setting.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Action {
    SetAutostart(bool),
    SetKeepRunning(bool),
    Quit,
    Block(String, String),
    Unblock(String),
    /// Block several programs at once: (path, name) pairs.
    BlockMany(Vec<(String, String)>),
    UnblockMany(Vec<String>),
    Lockdown(bool),
    RemoveAll,
    PickAndBlock,
    /// Set caps (upload, download in bytes/s; 0 = none) on several programs: (path, name) pairs.
    SetLimit(Vec<(String, String)>, u64, u64),
    ClearLimit(String),
    /// PC-wide upload cap.
    SetGlobalLimit(Option<u64>),
    /// PC-wide download cap.
    SetGlobalDownLimit(Option<u64>),
    /// Text typed by the user: an address, a range or a domain.
    BlockTyped(String),
    /// (address or CIDR, note for display)
    BlockIp(String, String),
    UnblockIp(String),
    BlockDomain(String),
    UnblockDomain(String),
    /// The monitor saw `ip` resolved for blocked `domain`.
    DomainHit(String, IpAddr),
    /// Install or remove the background service (window-side).
    InstallService,
    UninstallService,
    /// Save the usage table as CSV (window-side).
    ExportUsage,

    SetAskMode(bool),
    SetAskSystem(bool),
    /// Answer for a program Ask mode is holding (path, decision).
    Decide(String, Decision),
    /// Mark a program as allowed without waiting for it to connect.
    Trust(String, String),
    /// Drop a program from the allowed list (Ask mode will ask again).
    Forget(String),
    SetAlerts(AlertPrefs),
    /// Daily cap, monthly cap (bytes), lockdown when reached.
    SetCaps(Option<u64>, Option<u64>, bool),
    ClearAlerts,
    ClearDrops,
    UpsertProfile(Profile),
    RemoveProfile(String),
    /// Pick a profile by hand (`None` = by network).
    SelectProfile(Option<String>),
    UpsertSchedule(Schedule),
    RemoveSchedule(String),
    UpsertBlocklist(Blocklist),
    RemoveBlocklist(String),
    /// Download every enabled list now.
    FetchLists,
    SetHostsCap(usize),
    SetAdminOnly(bool),
    SetTray(bool),
}

impl Action {
    /// True for actions the window must handle itself (they need the desktop
    /// session, a dialog, or the user's own account).
    pub fn is_ui_only(&self) -> bool {
        matches!(
            self,
            Action::Quit
                | Action::PickAndBlock
                | Action::InstallService
                | Action::UninstallService
                | Action::ExportUsage
        )
    }
}

/// Outcome text for the status bar.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notice {
    pub msg: String,
    pub is_err: bool,
}

fn ok(msg: impl Into<String>) -> Notice {
    Notice {
        msg: msg.into(),
        is_err: false,
    }
}

fn err(msg: impl Into<String>) -> Notice {
    Notice {
        msg: msg.into(),
        is_err: true,
    }
}

/// Ports whose inbound drops are background noise on every LAN.
const NOISY_PORTS: [u16; 8] = [137, 138, 1900, 3702, 5353, 5355, 67, 68];

pub struct Engine {
    fw: Option<Firewall>,
    fw_error: String,
    shaper: Shaper,
    throttle: Throttle,
    rules: Rules,
    shared: Shared,
    started: Instant,
    own_exe: String,
    /// Allowed until restart (Ask mode "allow once"), lower-cased paths.
    session_known: HashSet<String>,

    // What automation last applied, so changes are applied once.
    eff_lockdown: bool,
    eff_up: Option<u64>,
    eff_down: Option<u64>,
    /// A profile is overriding the PC-wide upload / download limit.
    up_override: bool,
    down_override: bool,
    last_profile: String,
    last_sched: Vec<String>,
    last_network: String,
    last_auto: Instant,
    /// "daily:2026-12-16" or "monthly:2026-12" once alerted.
    cap_alerted: String,

    last_drop_alert: HashMap<String, Instant>,
    list_tx: Sender<crate::lists::Fetched>,
    list_rx: Receiver<crate::lists::Fetched>,
    list_fetching: HashSet<String>,
    last_lists: Instant,
    alerts_dirty: bool,
    last_alert_save: Instant,
}

impl Engine {
    /// Open the firewall, load the saved rules, reconcile them with what is
    /// really installed, and re-create saved speed limits.
    pub fn start(shared: Shared) -> Engine {
        let mut rules = Rules::load();
        let mut fw_error = String::new();
        let fw = match Firewall::open() {
            Ok(fw) => Some(fw),
            Err(e) => {
                fw_error = e;
                None
            }
        };
        let (list_tx, list_rx) = channel();
        let own_exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut engine = Engine {
            fw,
            fw_error,
            shaper: Shaper::new(),
            throttle: Throttle::start(),
            rules: Rules::default(),
            shared,
            started: Instant::now(),
            own_exe,
            session_known: HashSet::new(),
            eff_lockdown: false,
            eff_up: None,
            eff_down: None,
            up_override: false,
            down_override: false,
            last_profile: String::new(),
            last_sched: Vec::new(),
            last_network: String::new(),
            last_auto: Instant::now() - Duration::from_secs(60),
            cap_alerted: String::new(),
            last_drop_alert: HashMap::new(),
            list_tx,
            list_rx,
            list_fetching: HashSet::new(),
            last_lists: Instant::now() - Duration::from_secs(60),
            alerts_dirty: false,
            last_alert_save: Instant::now(),
        };

        // Holds and block-once rules do not survive a restart.
        let temporary: Vec<String> = rules
            .blocked
            .iter()
            .filter(|r| r.is_temporary())
            .map(|r| r.path.clone())
            .collect();
        for p in &temporary {
            rules.remove(p);
        }

        let mut installed_lockdown = false;
        if let Some(fw) = &engine.fw {
            for p in &temporary {
                let _ = fw.unblock_app(p);
            }
            match fw.list() {
                Ok(listed) => {
                    // Adopt anything in the engine that rules.json does not know about.
                    for l in &listed {
                        match l {
                            Installed::Lockdown => installed_lockdown = true,
                            Installed::App(p) => {
                                if !rules.contains(p) {
                                    let name = file_name_of(p);
                                    rules.add(p, &name);
                                }
                            }
                            Installed::Ip(t) => rules.add_ip(t, ""),
                            Installed::DomainIp { domain, ip } => match rules.domain_mut(domain) {
                                Some(d) => {
                                    if !d.ips.contains(ip) {
                                        d.ips.push(ip.clone());
                                    }
                                }
                                None => rules.blocked_domains.push(DomainRule {
                                    domain: domain.clone(),
                                    ips: vec![ip.clone()],
                                    hosts: false,
                                }),
                            },
                        }
                    }
                    // Re-apply saved rules (adds are idempotent, and this
                    // extends older blocks to the transport layers).
                    for r in rules.blocked.clone() {
                        if let Err(e) = fw.block_app(&r.path) {
                            log::warn!("could not re-apply block for {}: {e}", r.path);
                        }
                    }
                    for r in rules.blocked_ips.clone() {
                        if !listed.contains(&Installed::Ip(r.target.clone())) {
                            if let Err(e) = fw.block_ip(&r.target) {
                                log::warn!("could not re-apply block for {}: {e}", r.target);
                            }
                        }
                    }
                    for d in rules.blocked_domains.clone() {
                        for ip in &d.ips {
                            let want = Installed::DomainIp {
                                domain: d.domain.clone(),
                                ip: ip.clone(),
                            };
                            if !listed.contains(&want) {
                                if let Ok(a) = ip.parse::<IpAddr>() {
                                    if let Err(e) = fw.block_domain_ip(&d.domain, a) {
                                        log::warn!(
                                            "could not re-apply block for {}: {e}",
                                            d.domain
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) => log::warn!("filter enumeration failed: {e}"),
            }
        }
        engine.eff_lockdown = installed_lockdown;
        // Reeper itself is always allowed.
        if !engine.own_exe.is_empty() {
            let exe = engine.own_exe.clone();
            rules.add_known(&exe, "reeper");
        }
        rules.save();
        {
            let mut s = engine.shared.lock();
            s.blocked = rules.blocked.iter().map(|r| app_key(&r.path)).collect();
            s.lockdown = installed_lockdown;
            s.lockdown_source = if installed_lockdown {
                "by hand".into()
            } else {
                String::new()
            };
            s.known = rules.known.iter().map(|k| app_key(&k.path)).collect();
            s.alerts = crate::store::load_alerts();
            s.alert_seq = s.alerts.iter().map(|a| a.seq).max().unwrap_or(0);
        }
        // Re-create saved speed limits (need admin; fail quietly otherwise).
        if engine.fw.is_some() {
            engine.shaper.reconcile(&rules.limits, rules.global_up_limit);
            for l in &rules.limits {
                if l.down_bytes_per_sec > 0 {
                    engine.throttle.set_app(&l.path, l.down_bytes_per_sec);
                }
            }
            engine.throttle.set_global(rules.global_down_limit);
        }
        engine.eff_up = rules.global_up_limit;
        engine.eff_down = rules.global_down_limit;
        crate::ipc::set_admin_only(rules.admin_only);
        engine.rules = rules;
        engine.sync_blocklists();
        engine.rebuild_lists();
        let mut out = Vec::new();
        engine.automation(&mut out, true);
        engine.publish();
        engine
    }

    /// Copy the rules and engine health into the shared state for the window.
    fn publish(&self) {
        let mut s = self.shared.lock();
        s.rules = self.rules.clone();
        s.fw_ok = self.fw.is_some();
        s.fw_error = self.fw_error.clone();
        s.shaper_pending = self.shaper.pending();
        s.throttle_error = self.throttle.error();
        s.admin_only = self.rules.admin_only;
    }

    /// Keep the monitor's view of blocked addresses/domains in step with the rules.
    fn sync_blocklists(&self) {
        let mut s = self.shared.lock();
        s.blocked_ips = self
            .rules
            .blocked_ips
            .iter()
            .filter_map(|r| r.target.parse::<IpAddr>().ok())
            .chain(
                self.rules
                    .blocked_domains
                    .iter()
                    .flat_map(|d| d.ips.iter().filter_map(|i| i.parse::<IpAddr>().ok())),
            )
            .collect();
        s.blocked_domains = self
            .rules
            .blocked_domains
            .iter()
            .map(|d| d.domain.clone())
            .collect();
    }

    fn alert(
        &mut self,
        kind: AlertKind,
        title: impl Into<String>,
        body: impl Into<String>,
        path: &str,
    ) {
        self.shared
            .lock()
            .push_alert(kind, title.into(), body.into(), path.to_string());
        self.alerts_dirty = true;
    }

    /// Periodic work: results of background shaping, addresses newly seen
    /// for blocked domains, the download limiter's state, programs seen for
    /// the first time, dropped connections, automation and list downloads.
    /// Call about twice a second.
    pub fn tick(&mut self) -> Vec<Notice> {
        let mut out = Vec::new();
        for o in self.shaper.poll() {
            self.handle_outcome(o, &mut out);
        }
        let (hits, new_apps, network) = {
            let mut s = self.shared.lock();
            s.throttled = self.throttle.active().into_iter().collect();
            (
                std::mem::take(&mut s.domain_hits),
                std::mem::take(&mut s.new_apps),
                s.network.clone(),
            )
        };
        for (d, ip) in hits {
            out.extend(self.apply(Action::DomainHit(d, ip)));
        }
        if !new_apps.is_empty() {
            self.handle_new_apps(new_apps);
        }
        self.handle_drops();
        if network != self.last_network || self.last_auto.elapsed() > Duration::from_secs(15) {
            self.automation(&mut out, false);
        }
        self.lists_tick();
        if self.alerts_dirty && self.last_alert_save.elapsed() > Duration::from_secs(5) {
            crate::store::save_alerts(&self.shared.lock().alerts);
            self.alerts_dirty = false;
            self.last_alert_save = Instant::now();
        }
        self.publish();
        out
    }

    /// Flush what must survive a stop; drop holds and block-once rules.
    pub fn shutdown(&mut self) {
        let temporary: Vec<String> = self
            .rules
            .blocked
            .iter()
            .filter(|r| r.is_temporary())
            .map(|r| r.path.clone())
            .collect();
        for p in temporary {
            let _ = self.unblock_one(&p);
        }
        self.rules.save();
        let s = self.shared.lock();
        s.usage.save();
        crate::store::save_alerts(&s.alerts);
    }

    fn handle_outcome(&mut self, o: Outcome, out: &mut Vec<Notice>) {
        match o {
            Outcome::LimitSet {
                path,
                name,
                up_bytes_per_sec,
            } => {
                self.rules.set_up_limit(&path, &name, up_bytes_per_sec);
                self.rules.save();
                out.push(ok(format!(
                    "Upload limit for {name}: {}",
                    fmt_limit(up_bytes_per_sec)
                )));
            }
            Outcome::LimitCleared { path } => {
                self.rules.set_up_limit(&path, "", 0);
                self.rules.save();
                out.push(ok(format!(
                    "Upload limit removed for {}",
                    file_name_of(&path)
                )));
            }
            Outcome::GlobalSet(b) => {
                if !self.up_override {
                    self.rules.global_up_limit = b;
                    self.rules.save();
                }
                match b {
                    Some(b) => out.push(ok(format!("PC-wide upload limit: {}", fmt_limit(b)))),
                    None => out.push(ok("PC-wide upload limit removed")),
                }
            }
            Outcome::Reconciled | Outcome::AllRemoved => {}
            Outcome::Error(e) => out.push(err(e)),
        }
    }

    fn fw_unavailable(&self) -> Notice {
        err(format!("Firewall unavailable: {}", self.fw_error))
    }

    fn block_one(&mut self, path: &str, name: &str, source: &str) -> Result<(), String> {
        if path.is_empty() {
            return Err(format!(
                "{name} has no executable path and cannot be blocked."
            ));
        }
        let fw = self
            .fw
            .as_ref()
            .ok_or_else(|| format!("Firewall unavailable: {}", self.fw_error))?;
        fw.block_app(path)?;
        self.rules.add_with(path, name, source);
        self.shared.lock().blocked.insert(app_key(path));
        Ok(())
    }

    fn unblock_one(&mut self, path: &str) -> Result<(), String> {
        let fw = self
            .fw
            .as_ref()
            .ok_or_else(|| format!("Firewall unavailable: {}", self.fw_error))?;
        fw.unblock_app(path)?;
        self.rules.remove(path);
        self.shared.lock().blocked.remove(&app_key(path));
        Ok(())
    }

    // ------------------------------------------------------------ Ask mode

    fn is_allowed(&self, path: &str) -> bool {
        let key = app_key(path);
        self.rules.is_known(path)
            || self.session_known.contains(&key)
            || (!self.own_exe.is_empty() && key == app_key(&self.own_exe))
    }

    fn mark_known(&mut self, path: &str, name: &str, permanent: bool) {
        let key = app_key(path);
        if permanent {
            self.rules.add_known(path, name);
        } else {
            self.session_known.insert(key.clone());
        }
        self.shared.lock().known.insert(key);
    }

    /// Programs the monitor saw reach the network for the first time.
    fn handle_new_apps(&mut self, apps: Vec<crate::state::NewApp>) {
        let mut changed = false;
        let quiet = self.started.elapsed() < Duration::from_secs(5);
        for n in apps {
            if n.path.is_empty() || self.is_allowed(&n.path) || self.rules.contains(&n.path) {
                let key = app_key(&n.path);
                self.shared.lock().known.insert(key);
                continue;
            }
            let hold = self.rules.ask_mode
                && self.fw.is_some()
                && (self.rules.ask_system || !crate::util::is_system_path(&n.path));
            if hold {
                match self.block_one(&n.path, &n.name, "ask") {
                    Ok(()) => {
                        changed = true;
                        {
                            let mut s = self.shared.lock();
                            match s
                                .pending
                                .iter_mut()
                                .find(|p| p.path.eq_ignore_ascii_case(&n.path))
                            {
                                Some(p) => p.attempts += 1,
                                None => s.pending.push(Pending {
                                    path: n.path.clone(),
                                    name: n.name.clone(),
                                    remote: n.remote.clone(),
                                    since: crate::util::now_string(),
                                    attempts: 1,
                                }),
                            }
                        }
                        self.alert(
                            AlertKind::Pending,
                            format!("{} wants to connect", n.name),
                            format!(
                                "Held until you decide. First destination: {}\n{}",
                                n.remote, n.path
                            ),
                            &n.path,
                        );
                    }
                    Err(e) => {
                        self.alert(
                            AlertKind::Info,
                            format!("Could not hold {}", n.name),
                            e,
                            &n.path,
                        );
                    }
                }
            } else {
                self.mark_known(&n.path, &n.name, true);
                changed = true;
                if self.rules.alerts.new_app && !quiet {
                    self.alert(
                        AlertKind::NewApp,
                        format!("New program: {}", n.name),
                        format!("Connected to {}\n{}", n.remote, n.path),
                        &n.path,
                    );
                }
            }
        }
        if changed {
            self.rules.save();
        }
    }

    fn decide(&mut self, path: &str, d: Decision, out: &mut Vec<Notice>) {
        let name = {
            let mut s = self.shared.lock();
            let name = s
                .pending
                .iter()
                .find(|p| p.path.eq_ignore_ascii_case(path))
                .map(|p| p.name.clone())
                .unwrap_or_else(|| file_name_of(path));
            s.pending.retain(|p| !p.path.eq_ignore_ascii_case(path));
            name
        };
        let held = self.rules.source_of(path) == Some("ask");
        match d {
            Decision::Allow | Decision::AllowOnce => {
                if held {
                    if let Err(e) = self.unblock_one(path) {
                        out.push(err(e));
                        return;
                    }
                }
                self.mark_known(path, &name, d == Decision::Allow);
                out.push(ok(if d == Decision::Allow {
                    format!("Allowed {name}")
                } else {
                    format!("Allowed {name} until Reeper restarts")
                }));
            }
            Decision::Block | Decision::BlockOnce => {
                let source = if d == Decision::Block { "" } else { "session" };
                if held {
                    if let Some(r) = self.rules.rule_mut(path) {
                        r.source = source.to_string();
                    }
                } else if let Err(e) = self.block_one(path, &name, source) {
                    out.push(err(e));
                    return;
                }
                out.push(ok(if d == Decision::Block {
                    format!("Blocked {name}")
                } else {
                    format!("Blocked {name} until Reeper restarts")
                }));
            }
        }
        self.rules.save();
    }

    // -------------------------------------------------------- drop events

    fn handle_drops(&mut self) {
        let drops: Vec<Dropped> = match &self.fw {
            Some(fw) => fw.drops(),
            None => return,
        };
        if drops.is_empty() {
            return;
        }
        let prefs = self.rules.alerts;
        let now = Instant::now();
        self.last_drop_alert
            .retain(|_, t| now.duration_since(*t) < Duration::from_secs(600));
        for d in drops {
            let noisy = d.inbound
                && (NOISY_PORTS.contains(&d.local_port)
                    || d.remote
                        .map_or(true, |r| r.ip().is_multicast() || r.ip().is_unspecified()));
            if noisy {
                continue;
            }
            let name = if d.path.is_empty() {
                String::new()
            } else {
                file_name_of(&d.path)
            };
            let remote = d.remote.map(|r| r.to_string()).unwrap_or_default();
            let proto = match d.proto {
                6 => "TCP".to_string(),
                17 => "UDP".to_string(),
                1 | 58 => "ICMP".to_string(),
                0 => String::new(),
                n => n.to_string(),
            };
            let ev = DropEvent {
                time: crate::util::now_string(),
                path: d.path.clone(),
                name: name.clone(),
                remote: remote.clone(),
                local_port: d.local_port,
                proto,
                inbound: d.inbound,
                ours: d.ours,
            };
            self.shared.lock().push_drop(ev);

            if !d.inbound && d.ours && !d.path.is_empty() && prefs.blocked {
                if self.rules.source_of(&d.path) == Some("ask") {
                    continue; // already announced as pending
                }
                let key = format!("out:{}", app_key(&d.path));
                if !self.last_drop_alert.contains_key(&key) {
                    self.last_drop_alert.insert(key, now);
                    let host = self.host_of(&remote);
                    self.alert(
                        AlertKind::Blocked,
                        format!("Blocked: {name} tried to connect"),
                        format!("Destination {host}\n{}", d.path),
                        &d.path,
                    );
                }
            } else if d.inbound && prefs.inbound && !remote.is_empty() {
                let ip = d.remote.map(|r| r.ip().to_string()).unwrap_or_default();
                let key = format!("in:{ip}");
                if !self.last_drop_alert.contains_key(&key) {
                    self.last_drop_alert.insert(key, now);
                    let who = if name.is_empty() {
                        String::new()
                    } else {
                        format!(" ({name} was listening)")
                    };
                    self.alert(
                        AlertKind::Inbound,
                        format!("Inbound attempt from {ip} blocked"),
                        format!("Port {}{who}", d.local_port),
                        &d.path,
                    );
                }
            }
        }
    }

    /// "host (ip:port)" when a name is known for the address.
    fn host_of(&self, remote: &str) -> String {
        let Some((ip, _)) = remote.rsplit_once(':') else {
            return remote.to_string();
        };
        let ip = ip.trim_matches(['[', ']']);
        let name = ip
            .parse::<IpAddr>()
            .ok()
            .and_then(|a| self.shared.lock().dns.get(&a).cloned());
        match name {
            Some(h) => format!("{h} ({remote})"),
            None => remote.to_string(),
        }
    }

    // ------------------------------------------- profiles, schedules, caps

    fn active_profile(&self, network: &str) -> Option<Profile> {
        if let Some(n) = &self.rules.profile_override {
            if let Some(p) = self.rules.profile(n) {
                return Some(p.clone());
            }
        }
        self.rules
            .profiles
            .iter()
            .find(|p| p.matches(network))
            .cloned()
    }

    /// Apply whatever the network, the clock and the data caps call for.
    fn automation(&mut self, out: &mut Vec<Notice>, quiet: bool) {
        self.last_auto = Instant::now();
        let now = crate::util::now_local();
        let network = self.shared.lock().network.clone();
        let profile = self.active_profile(&network);
        let pname = profile.as_ref().map(|p| p.name.clone()).unwrap_or_default();
        let active: Vec<Schedule> = self
            .rules
            .schedules
            .iter()
            .filter(|s| crate::sched::active(s, now.weekday, now.minutes()))
            .cloned()
            .collect();
        let sched_names: Vec<String> = active.iter().map(|s| s.name.clone()).collect();

        // Blocks that profiles and schedules want right now.
        let mut desired: HashMap<String, (String, String, String)> = HashMap::new();
        if let Some(p) = &profile {
            for (path, name) in &p.block {
                desired.insert(
                    app_key(path),
                    (path.clone(), name.clone(), format!("profile:{}", p.name)),
                );
            }
        }
        for s in &active {
            for (path, name) in &s.block {
                desired.entry(app_key(path)).or_insert((
                    path.clone(),
                    name.clone(),
                    format!("schedule:{}", s.name),
                ));
            }
        }
        let mut changed = false;
        for r in self.rules.blocked.clone() {
            let key = app_key(&r.path);
            if r.is_dynamic() {
                match desired.remove(&key) {
                    None => {
                        if let Err(e) = self.unblock_one(&r.path) {
                            log::warn!("automation unblock {}: {e}", r.path);
                        }
                        changed = true;
                    }
                    Some((_, _, src)) => {
                        if src != r.source {
                            if let Some(m) = self.rules.rule_mut(&r.path) {
                                m.source = src;
                            }
                            changed = true;
                        }
                    }
                }
            } else {
                desired.remove(&key);
            }
        }
        for (_, (path, name, src)) in desired {
            match self.block_one(&path, &name, &src) {
                Ok(()) => changed = true,
                Err(e) => log::warn!("automation block {path}: {e}"),
            }
        }

        // Data caps.
        let cap_hit = self.update_caps(profile.as_ref(), &now);

        // Lockdown: by hand, by profile, by schedule, or by a cap.
        let (want, source) = if self.rules.lockdown {
            (true, "by hand".to_string())
        } else if profile.as_ref().map_or(false, |p| p.lockdown) {
            (true, format!("profile {pname}"))
        } else if let Some(s) = active.iter().find(|s| s.lockdown) {
            (true, format!("schedule {}", s.name))
        } else if cap_hit.is_some() && self.rules.cap_lockdown {
            (true, "data cap".to_string())
        } else {
            (false, String::new())
        };
        if want != self.eff_lockdown {
            match self.fw.as_ref().map(|fw| fw.set_lockdown(want)) {
                Some(Ok(())) => {
                    self.eff_lockdown = want;
                    if source != "by hand" && !quiet {
                        if want {
                            self.alert(
                                AlertKind::Info,
                                "Lockdown turned on",
                                format!(
                                    "Because of {source}: all new outbound connections are blocked."
                                ),
                                "",
                            );
                        } else {
                            self.alert(AlertKind::Info, "Lockdown turned off", "", "");
                        }
                    }
                }
                Some(Err(e)) => out.push(err(format!("Lockdown ({source}): {e}"))),
                None => {}
            }
        }
        {
            let mut s = self.shared.lock();
            s.lockdown = self.eff_lockdown;
            s.lockdown_source = if self.eff_lockdown {
                source.clone()
            } else {
                String::new()
            };
            s.profile = pname.clone();
            s.schedules_active = sched_names.clone();
        }

        // PC-wide limits: the profile's while it is active, otherwise the saved ones.
        let want_up = profile
            .as_ref()
            .and_then(|p| p.up_limit)
            .or(self.rules.global_up_limit);
        let want_down = profile
            .as_ref()
            .and_then(|p| p.down_limit)
            .or(self.rules.global_down_limit);
        self.up_override = profile.as_ref().map_or(false, |p| p.up_limit.is_some());
        self.down_override = profile.as_ref().map_or(false, |p| p.down_limit.is_some());
        if self.fw.is_some() {
            if want_up != self.eff_up {
                self.shaper.set_global(want_up);
                self.eff_up = want_up;
            }
            if want_down != self.eff_down {
                self.throttle.set_global(want_down);
                self.eff_down = want_down;
            }
        }

        if !quiet {
            if pname != self.last_profile {
                let title = if pname.is_empty() {
                    "No profile active".to_string()
                } else {
                    format!("Profile '{pname}' active")
                };
                let body = if network.is_empty() {
                    "Network unknown".to_string()
                } else {
                    format!("Network: {network}")
                };
                self.alert(AlertKind::Info, title, body, "");
            }
            for s in &sched_names {
                if !self.last_sched.contains(s) {
                    self.alert(AlertKind::Info, format!("Schedule '{s}' started"), "", "");
                }
            }
            for s in &self.last_sched.clone() {
                if !sched_names.contains(s) {
                    self.alert(AlertKind::Info, format!("Schedule '{s}' ended"), "", "");
                }
            }
        }
        self.last_profile = pname;
        self.last_sched = sched_names;
        self.last_network = network;
        if changed {
            self.rules.save();
        }
    }

    fn update_caps(
        &mut self,
        profile: Option<&Profile>,
        now: &crate::util::LocalTime,
    ) -> Option<String> {
        let today = now.date();
        let month = now.month_start();
        let daily_cap = profile.and_then(|p| p.daily_cap).or(self.rules.daily_cap);
        let monthly_cap = self.rules.monthly_cap;
        let (daily_used, monthly_used) = {
            let s = self.shared.lock();
            let (d, u) = s.usage.range_totals(&today, &today);
            let (md, mu) = s.usage.range_totals(&month, &today);
            (d + u, md + mu)
        };
        let hit = if daily_cap.map_or(false, |c| daily_used >= c) {
            Some("daily".to_string())
        } else if monthly_cap.map_or(false, |c| monthly_used >= c) {
            Some("monthly".to_string())
        } else {
            None
        };
        {
            let mut s = self.shared.lock();
            s.caps = crate::state::CapStatus {
                daily_used,
                daily_cap,
                monthly_used,
                monthly_cap,
                hit: hit.clone(),
            };
        }
        if let Some(h) = &hit {
            let key = if h == "daily" {
                format!("daily:{today}")
            } else {
                format!("monthly:{}", &month[..7])
            };
            if self.cap_alerted != key {
                self.cap_alerted = key;
                if self.rules.alerts.cap {
                    let (used, cap) = if h == "daily" {
                        (daily_used, daily_cap.unwrap_or(0))
                    } else {
                        (monthly_used, monthly_cap.unwrap_or(0))
                    };
                    let extra = if self.rules.cap_lockdown {
                        " Lockdown is on until the cap resets or you turn it off."
                    } else {
                        ""
                    };
                    self.alert(
                        AlertKind::Cap,
                        format!(
                            "{} data cap reached",
                            if h == "daily" { "Daily" } else { "Monthly" }
                        ),
                        format!("Used {} of {}.{extra}", fmt_bytes(used), fmt_bytes(cap)),
                        "",
                    );
                }
            }
        }
        hit
    }

    // ---------------------------------------------------------- block lists

    fn lists_tick(&mut self) {
        let mut got = Vec::new();
        while let Ok(f) = self.list_rx.try_recv() {
            got.push(f);
        }
        for f in got {
            self.apply_fetched(f);
        }
        if self.last_lists.elapsed() < Duration::from_secs(60) {
            return;
        }
        self.last_lists = Instant::now();
        let now = crate::util::epoch_secs();
        let due: Vec<(String, String)> = self
            .rules
            .blocklists
            .iter()
            .filter(|b| b.enabled && (b.fetched == 0 || now.saturating_sub(b.fetched) > 86_400))
            .map(|b| (b.name.clone(), b.url.clone()))
            .collect();
        for (name, url) in due {
            self.spawn_fetch(name, url);
        }
    }

    fn spawn_fetch(&mut self, name: String, url: String) {
        if !self.list_fetching.insert(name.clone()) {
            return;
        }
        let tx = self.list_tx.clone();
        std::thread::Builder::new()
            .name("reeper-list".into())
            .spawn(move || {
                let _ = tx.send(crate::lists::fetch(&name, &url));
            })
            .ok();
    }

    fn apply_fetched(&mut self, f: crate::lists::Fetched) {
        self.list_fetching.remove(&f.name);
        let Some(b) = self.rules.blocklists.iter_mut().find(|b| b.name == f.name) else {
            return;
        };
        match f.error {
            Some(e) => {
                b.error = e.clone();
                // Try again in an hour rather than hammering the server.
                b.fetched = crate::util::epoch_secs()
                    .saturating_sub(86_400 - 3_600)
                    .max(1);
                self.rules.save();
                self.alert(
                    AlertKind::Info,
                    format!("Block list '{}' could not be downloaded", f.name),
                    e,
                    "",
                );
            }
            None => {
                crate::lists::save_cache(&f.name, &f.domains);
                b.fetched = crate::util::epoch_secs();
                b.count = f.domains.len();
                b.error.clear();
                self.rules.save();
                let n = f.domains.len();
                self.rebuild_lists();
                self.alert(
                    AlertKind::Info,
                    format!("Block list '{}' updated", f.name),
                    format!("{n} domains"),
                    "",
                );
            }
        }
    }

    /// Rebuild the in-memory list set and the hosts-file section from the
    /// cached downloads of every enabled list.
    fn rebuild_lists(&mut self) {
        let mut all: HashSet<String> = HashSet::new();
        let mut hosts: HashSet<String> = HashSet::new();
        for b in &self.rules.blocklists {
            if !b.enabled {
                continue;
            }
            for d in crate::lists::load_cached(&b.name) {
                if b.hosts {
                    hosts.insert(d.clone());
                }
                all.insert(d);
            }
        }
        self.shared.lock().lists = Arc::new(ListSet { exact: all });
        if self.fw.is_some() {
            let mut v: Vec<String> = hosts.into_iter().collect();
            v.sort();
            if let Err(e) = crate::lists::write_hosts(&v, self.rules.hosts_cap) {
                log::warn!("hosts file (lists): {e}");
            }
        }
    }

    // ------------------------------------------------------------- actions

    /// Carry out `action` and report what happened.
    pub fn apply(&mut self, action: Action) -> Vec<Notice> {
        let mut out = Vec::new();
        self.apply_into(action, &mut out);
        self.publish();
        out
    }

    fn apply_into(&mut self, action: Action, out: &mut Vec<Notice>) {
        match action {
            Action::Block(path, name) => match self.block_one(&path, &name, "") {
                Ok(()) => {
                    self.rules.save();
                    self.shared
                        .lock()
                        .pending
                        .retain(|p| !p.path.eq_ignore_ascii_case(&path));
                    out.push(ok(format!("Blocked {name}")));
                }
                Err(e) => out.push(err(e)),
            },
            Action::Unblock(path) => match self.unblock_one(&path) {
                Ok(()) => {
                    self.rules.save();
                    out.push(ok(format!("Unblocked {}", file_name_of(&path))));
                }
                Err(e) => out.push(err(e)),
            },
            Action::BlockMany(items) => {
                let mut n = 0;
                let mut first_err = None;
                for (path, name) in &items {
                    match self.block_one(path, name, "") {
                        Ok(()) => n += 1,
                        Err(e) => {
                            first_err.get_or_insert(e);
                        }
                    }
                }
                self.rules.save();
                match first_err {
                    None => out.push(ok(format!("Blocked {n} program(s)"))),
                    Some(e) => out.push(err(format!("Blocked {n} of {}: {e}", items.len()))),
                }
            }
            Action::UnblockMany(paths) => {
                let mut n = 0;
                let mut first_err = None;
                for path in &paths {
                    match self.unblock_one(path) {
                        Ok(()) => n += 1,
                        Err(e) => {
                            first_err.get_or_insert(e);
                        }
                    }
                }
                self.rules.save();
                match first_err {
                    None => out.push(ok(format!("Allowed {n} program(s)"))),
                    Some(e) => out.push(err(format!("Allowed {n} of {}: {e}", paths.len()))),
                }
            }
            Action::SetLimit(items, up, down) => {
                let mut n = 0;
                for (path, name) in items {
                    if path.is_empty() {
                        out.push(err(format!(
                            "{name} has no executable path and cannot be limited."
                        )));
                        continue;
                    }
                    let (cur_up, cur_down) = self.rules.limit_for(&path).unwrap_or((0, 0));
                    if up != cur_up {
                        if up == 0 {
                            self.shaper.clear_limit(&path);
                        } else {
                            self.shaper.set_limit(&path, &name, up);
                        }
                    }
                    if down != cur_down {
                        self.throttle.set_app(&path, down);
                        self.rules.set_down_limit(&path, &name, down);
                    }
                    n += 1;
                }
                self.rules.save();
                if n > 0 {
                    let what = if up == 0 && down == 0 {
                        "Removing limits".to_string()
                    } else {
                        format!("Applying {} to", fmt_limits(up, down))
                    };
                    out.push(ok(format!("{what} {n} program(s)")));
                }
            }
            Action::ClearLimit(path) => {
                let (cur_up, cur_down) = self.rules.limit_for(&path).unwrap_or((0, 0));
                if cur_up > 0 {
                    self.shaper.clear_limit(&path);
                }
                if cur_down > 0 {
                    self.throttle.set_app(&path, 0);
                    self.rules.set_down_limit(&path, "", 0);
                    self.rules.save();
                }
                out.push(ok("Removing speed limit…"));
            }
            Action::SetGlobalLimit(b) => {
                if b == Some(0) {
                    out.push(err(
                        "Enter a limit above zero (or remove the limit instead).",
                    ));
                    return;
                }
                if self.up_override {
                    self.rules.global_up_limit = b;
                    self.rules.save();
                    out.push(ok(format!(
                        "Saved; profile '{}' sets its own upload limit while it is active.",
                        self.last_profile
                    )));
                    return;
                }
                self.shaper.set_global(b);
                self.eff_up = b;
                out.push(ok("Applying PC-wide upload limit…"));
            }
            Action::SetGlobalDownLimit(b) => {
                if b == Some(0) {
                    out.push(err(
                        "Enter a limit above zero (or remove the limit instead).",
                    ));
                    return;
                }
                self.rules.global_down_limit = b;
                self.rules.save();
                if self.down_override {
                    out.push(ok(format!(
                        "Saved; profile '{}' sets its own download limit while it is active.",
                        self.last_profile
                    )));
                    return;
                }
                self.throttle.set_global(b);
                self.eff_down = b;
                match b {
                    Some(b) => out.push(ok(format!("PC-wide download limit: {}", fmt_limit(b)))),
                    None => out.push(ok("PC-wide download limit removed")),
                }
            }
            Action::BlockTyped(text) => {
                let text = text.trim().to_string();
                if let Some(t) = Target::parse(&text) {
                    self.apply_into(Action::BlockIp(t.canonical(), String::new()), out);
                } else if let Some(d) = crate::domains::normalise(&text) {
                    self.apply_into(Action::BlockDomain(d), out);
                } else if !text.is_empty() {
                    out.push(err(format!(
                        "'{text}' is not an IP address, a CIDR range or a domain name."
                    )));
                }
            }
            Action::BlockIp(target, note) => {
                let Some(fw) = &self.fw else {
                    out.push(self.fw_unavailable());
                    return;
                };
                if self.rules.has_ip(&target) {
                    out.push(ok(format!("{target} is already blocked.")));
                    return;
                }
                match fw.block_ip(&target) {
                    Ok(()) => {
                        self.rules.add_ip(&target, &note);
                        self.rules.save();
                        self.sync_blocklists();
                        out.push(ok(format!("Blocked {target}")));
                    }
                    Err(e) => out.push(err(e)),
                }
            }
            Action::UnblockIp(target) => {
                let Some(fw) = &self.fw else {
                    out.push(self.fw_unavailable());
                    return;
                };
                match fw.unblock_ip(&target) {
                    Ok(()) => {
                        self.rules.remove_ip(&target);
                        self.rules.save();
                        self.sync_blocklists();
                        out.push(ok(format!("Unblocked {target}")));
                    }
                    Err(e) => out.push(err(e)),
                }
            }
            Action::BlockDomain(domain) => {
                let Some(fw) = &self.fw else {
                    out.push(self.fw_unavailable());
                    return;
                };
                if self.rules.has_domain(&domain) {
                    out.push(ok(format!("{domain} is already blocked.")));
                    return;
                }
                let ips = crate::domains::resolve(&domain);
                let mut blocked: Vec<String> = Vec::new();
                let mut first_err: Option<String> = None;
                for ip in &ips {
                    match fw.block_domain_ip(&domain, *ip) {
                        Ok(()) => blocked.push(ip.to_string()),
                        Err(e) => {
                            first_err.get_or_insert(e);
                        }
                    }
                }
                let hosts = match crate::domains::hosts_add(&domain) {
                    Ok(()) => true,
                    Err(e) => {
                        log::warn!("hosts file: {e}");
                        first_err.get_or_insert(format!("hosts file not updated ({e})"));
                        false
                    }
                };
                let n = blocked.len();
                self.rules.blocked_domains.push(DomainRule {
                    domain: domain.clone(),
                    ips: blocked,
                    hosts,
                });
                self.rules.save();
                self.sync_blocklists();
                match first_err {
                    None => out.push(ok(format!(
                        "Blocked {domain}: {n} address(es) now, more as they are resolved."
                    ))),
                    Some(e) => out.push(err(format!(
                        "Blocked {domain} ({n} addresses) with a problem: {e}"
                    ))),
                }
            }
            Action::UnblockDomain(domain) => {
                let Some(fw) = &self.fw else {
                    out.push(self.fw_unavailable());
                    return;
                };
                let mut first_err: Option<String> = None;
                if let Some(d) = self.rules.domain_mut(&domain) {
                    for ip in d.ips.clone() {
                        if let Err(e) = fw.unblock_domain_ip(&domain, &ip) {
                            first_err.get_or_insert(e);
                        }
                    }
                }
                if let Err(e) = crate::domains::hosts_remove(&domain) {
                    first_err.get_or_insert(e);
                }
                self.rules.remove_domain(&domain);
                self.rules.save();
                self.sync_blocklists();
                match first_err {
                    None => out.push(ok(format!("Unblocked {domain}"))),
                    Some(e) => out.push(err(format!("Unblocked {domain} with a problem: {e}"))),
                }
            }
            Action::DomainHit(domain, ip) => {
                let Some(fw) = &self.fw else {
                    return;
                };
                if fw.block_domain_ip(&domain, ip).is_ok() {
                    if let Some(d) = self.rules.domain_mut(&domain) {
                        let s = ip.to_string();
                        if !d.ips.contains(&s) {
                            d.ips.push(s);
                        }
                    }
                    self.rules.save();
                    self.sync_blocklists();
                }
            }
            Action::Lockdown(on) => {
                if self.fw.is_none() {
                    out.push(self.fw_unavailable());
                    return;
                }
                self.rules.lockdown = on;
                self.rules.save();
                self.automation(out, true);
                if on && self.eff_lockdown {
                    out.push(err(
                        "Lockdown enabled: all new outbound connections are blocked.",
                    ));
                } else if !on && self.eff_lockdown {
                    let src = self.shared.lock().lockdown_source.clone();
                    out.push(err(format!("Lockdown stays on because of {src}.")));
                } else if !on {
                    out.push(ok("Lockdown disabled."));
                }
            }
            Action::RemoveAll => {
                let Some(fw) = &self.fw else {
                    out.push(self.fw_unavailable());
                    return;
                };
                self.shaper.remove_all();
                self.throttle.clear_all();
                for d in &self.rules.blocked_domains {
                    let _ = crate::domains::hosts_remove(&d.domain);
                }
                match fw.remove_all() {
                    Ok(()) => {
                        self.rules.blocked.clear();
                        self.rules.lockdown = false;
                        self.rules.limits.clear();
                        self.rules.global_up_limit = None;
                        self.rules.global_down_limit = None;
                        self.rules.blocked_ips.clear();
                        self.rules.blocked_domains.clear();
                        self.rules.save();
                        self.eff_lockdown = false;
                        self.eff_up = None;
                        self.eff_down = None;
                        {
                            let mut s = self.shared.lock();
                            s.blocked.clear();
                            s.lockdown = false;
                            s.lockdown_source.clear();
                            s.blocked_ips.clear();
                            s.blocked_domains.clear();
                            s.domain_hits.clear();
                            s.pending.clear();
                        }
                        out.push(ok("All Reeper firewall rules removed."));
                        self.automation(out, true);
                    }
                    Err(e) => out.push(err(e)),
                }
            }
            Action::SetAutostart(on) => {
                // The window has already registered/unregistered the startup
                // entry; the engine only records the setting.
                self.rules.autostart = on;
                if on && !self.rules.keep_running {
                    self.rules.keep_running = true;
                }
                self.rules.save();
            }
            Action::SetKeepRunning(on) => {
                self.rules.keep_running = on;
                self.rules.save();
            }

            Action::SetAskMode(on) => {
                self.rules.ask_mode = on;
                if on {
                    // Everything already in use is allowed; only newcomers get asked.
                    let apps: Vec<(String, String)> = self
                        .shared
                        .lock()
                        .apps
                        .values()
                        .filter(|a| !a.path.is_empty() && a.key != "system")
                        .map(|a| (a.path.clone(), a.name.clone()))
                        .collect();
                    let mut n = 0;
                    for (path, name) in apps {
                        if !self.rules.contains(&path) && self.rules.add_known(&path, &name) {
                            n += 1;
                        }
                    }
                    self.shared.lock().known =
                        self.rules.known.iter().map(|k| app_key(&k.path)).collect();
                    self.rules.save();
                    if self.fw.is_none() {
                        out.push(err(format!(
                            "Ask mode is on, but programs cannot be held: {}",
                            self.fw_error
                        )));
                    } else {
                        out.push(ok(format!(
                            "Ask mode on. {n} program(s) already in use were allowed."
                        )));
                    }
                } else {
                    // Release anything still waiting.
                    let held: Vec<String> = self
                        .rules
                        .blocked
                        .iter()
                        .filter(|r| r.source == "ask")
                        .map(|r| r.path.clone())
                        .collect();
                    for p in held {
                        let _ = self.unblock_one(&p);
                    }
                    self.shared.lock().pending.clear();
                    self.rules.save();
                    out.push(ok("Ask mode off."));
                }
            }
            Action::SetAskSystem(on) => {
                self.rules.ask_system = on;
                self.rules.save();
            }
            Action::Decide(path, d) => self.decide(&path, d, out),
            Action::Trust(path, name) => {
                if self.rules.contains(&path) {
                    if let Err(e) = self.unblock_one(&path) {
                        out.push(err(e));
                        return;
                    }
                }
                self.shared
                    .lock()
                    .pending
                    .retain(|p| !p.path.eq_ignore_ascii_case(&path));
                self.mark_known(&path, &name, true);
                self.rules.save();
                out.push(ok(format!("{name} is allowed.")));
            }
            Action::Forget(path) => {
                self.rules.forget(&path);
                self.session_known.remove(&app_key(&path));
                self.shared.lock().known.remove(&app_key(&path));
                self.rules.save();
                out.push(ok(format!(
                    "Forgot {}: Ask mode will ask again next time it connects.",
                    file_name_of(&path)
                )));
            }
            Action::SetAlerts(p) => {
                self.rules.alerts = p;
                self.rules.save();
            }
            Action::SetCaps(daily, monthly, lockdown) => {
                self.rules.daily_cap = daily.filter(|c| *c > 0);
                self.rules.monthly_cap = monthly.filter(|c| *c > 0);
                self.rules.cap_lockdown = lockdown;
                self.rules.save();
                self.cap_alerted.clear();
                self.automation(out, true);
                out.push(ok("Data caps saved."));
            }
            Action::ClearAlerts => {
                let mut s = self.shared.lock();
                s.alerts.clear();
                crate::store::save_alerts(&s.alerts);
            }
            Action::ClearDrops => {
                let mut s = self.shared.lock();
                s.drops.clear();
                s.drops_total = 0;
            }
            Action::UpsertProfile(p) => {
                if p.name.trim().is_empty() {
                    out.push(err("A profile needs a name."));
                    return;
                }
                self.rules.upsert_profile(p);
                self.rules.save();
                self.automation(out, true);
                out.push(ok("Profile saved."));
            }
            Action::RemoveProfile(name) => {
                self.rules.profiles.retain(|p| p.name != name);
                if self.rules.profile_override.as_deref() == Some(name.as_str()) {
                    self.rules.profile_override = None;
                }
                self.rules.save();
                self.automation(out, true);
                out.push(ok(format!("Profile '{name}' removed.")));
            }
            Action::SelectProfile(name) => {
                self.rules.profile_override = name;
                self.rules.save();
                self.automation(out, true);
            }
            Action::UpsertSchedule(s) => {
                if s.name.trim().is_empty() {
                    out.push(err("A schedule needs a name."));
                    return;
                }
                self.rules.upsert_schedule(s);
                self.rules.save();
                self.automation(out, true);
                out.push(ok("Schedule saved."));
            }
            Action::RemoveSchedule(name) => {
                self.rules.schedules.retain(|s| s.name != name);
                self.rules.save();
                self.automation(out, true);
                out.push(ok(format!("Schedule '{name}' removed.")));
            }
            Action::UpsertBlocklist(b) => {
                if b.name.trim().is_empty() || b.url.trim().is_empty() {
                    out.push(err("A list needs a name and an address."));
                    return;
                }
                let (name, url, enabled) = (b.name.clone(), b.url.clone(), b.enabled);
                self.rules.upsert_blocklist(b);
                self.rules.save();
                self.rebuild_lists();
                let fetched = self
                    .rules
                    .blocklists
                    .iter()
                    .find(|x| x.name == name)
                    .map_or(0, |x| x.fetched);
                if enabled && fetched == 0 {
                    self.spawn_fetch(name.clone(), url);
                    out.push(ok(format!("Downloading '{name}'…")));
                } else {
                    out.push(ok(format!("List '{name}' saved.")));
                }
            }
            Action::RemoveBlocklist(name) => {
                self.rules.blocklists.retain(|b| b.name != name);
                crate::lists::remove_cache(&name);
                self.rules.save();
                self.rebuild_lists();
                out.push(ok(format!("List '{name}' removed.")));
            }
            Action::FetchLists => {
                let lists: Vec<(String, String)> = self
                    .rules
                    .blocklists
                    .iter()
                    .filter(|b| b.enabled)
                    .map(|b| (b.name.clone(), b.url.clone()))
                    .collect();
                let n = lists.len();
                for (name, url) in lists {
                    self.spawn_fetch(name, url);
                }
                out.push(ok(format!("Downloading {n} list(s)…")));
            }
            Action::SetHostsCap(n) => {
                self.rules.hosts_cap = n.max(1000);
                self.rules.save();
                self.rebuild_lists();
            }
            Action::SetAdminOnly(on) => {
                self.rules.admin_only = on;
                self.rules.save();
                crate::ipc::set_admin_only(on);
                out.push(ok(if on {
                    "Only administrators can change rules now (takes effect for new connections)."
                } else {
                    "Any signed-in user can change rules."
                }));
            }
            Action::SetTray(on) => {
                self.rules.tray = on;
                self.rules.save();
            }
            Action::Quit
            | Action::PickAndBlock
            | Action::InstallService
            | Action::UninstallService
            | Action::ExportUsage => {
                // Window-side actions; nothing to do here.
            }
        }
    }
}

/// Run `tick` twice a second on a background thread, publishing notices into
/// the shared state. Returns a flag that stops the thread.
pub fn spawn_ticker(shared: Shared, engine: Arc<Mutex<Engine>>) -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    std::thread::Builder::new()
        .name("reeper-engine".into())
        .spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(500));
                let notices = engine.lock().tick();
                if !notices.is_empty() {
                    let mut s = shared.lock();
                    for n in notices {
                        s.push_notice(n.msg, n.is_err);
                    }
                }
            }
        })
        .expect("spawn engine thread");
    stop
}
