//! The enforcement core: firewall rules, speed limits, domain blocks and the
//! saved rules file. One `Engine` runs either inside the window (local mode)
//! or inside the background service, which the window then talks to over a
//! pipe. The UI never touches the firewall directly.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::firewall::{Firewall, Installed, Target};
use crate::shaper::{Outcome, Shaper};
use crate::state::Shared;
use crate::store::{DomainRule, Rules};
use crate::throttle::Throttle;
use crate::util::{file_name_of, fmt_limit, fmt_limits};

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
    /// Install or remove the Windows background service (window-side).
    InstallService,
    UninstallService,
}

impl Action {
    /// True for actions the window must handle itself (they need the desktop
    /// session, a dialog, or the user's own account).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn is_ui_only(&self) -> bool {
        matches!(
            self,
            Action::Quit | Action::PickAndBlock | Action::InstallService | Action::UninstallService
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

pub struct Engine {
    fw: Option<Firewall>,
    fw_error: String,
    shaper: Shaper,
    throttle: Throttle,
    rules: Rules,
    shared: Shared,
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
        let mut engine = Engine {
            fw,
            fw_error,
            shaper: Shaper::new(),
            throttle: Throttle::start(),
            rules: Rules::default(),
            shared,
        };

        if let Some(fw) = &engine.fw {
            match fw.list() {
                Ok(listed) => {
                    let mut lockdown = false;
                    // Adopt anything in the engine that rules.json does not know about.
                    for l in &listed {
                        match l {
                            Installed::Lockdown => lockdown = true,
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
                    // Re-apply saved rules that are missing from the engine.
                    for r in rules.blocked.clone() {
                        let present = listed.iter().any(
                            |l| matches!(l, Installed::App(p) if p.eq_ignore_ascii_case(&r.path)),
                        );
                        if !present {
                            if let Err(e) = fw.block_app(&r.path) {
                                log::warn!("could not re-apply block for {}: {e}", r.path);
                            }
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
                    if rules.lockdown && !lockdown && fw.set_lockdown(true).is_ok() {
                        lockdown = true;
                    }
                    rules.lockdown = lockdown;
                }
                Err(e) => log::warn!("filter enumeration failed: {e}"),
            }
        }
        rules.save();
        {
            let mut s = engine.shared.lock();
            s.blocked = rules
                .blocked
                .iter()
                .map(|r| crate::util::app_key(&r.path))
                .collect();
            s.lockdown = rules.lockdown;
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
        engine.rules = rules;
        engine.sync_blocklists();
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

    /// Periodic work: results of background shaping, addresses newly seen
    /// for blocked domains, and the download limiter's state. Call about
    /// once a second.
    pub fn tick(&mut self) -> Vec<Notice> {
        let mut out = Vec::new();
        for o in self.shaper.poll() {
            self.handle_outcome(o, &mut out);
        }
        let hits: Vec<(String, IpAddr)> = {
            let mut s = self.shared.lock();
            s.throttled = self.throttle.active().into_iter().collect();
            std::mem::take(&mut s.domain_hits)
        };
        for (d, ip) in hits {
            out.extend(self.apply(Action::DomainHit(d, ip)));
        }
        self.publish();
        out
    }

    /// Flush what must survive a stop.
    pub fn shutdown(&mut self) {
        self.rules.save();
        self.shared.lock().usage.save();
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
                self.rules.global_up_limit = b;
                self.rules.save();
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

    fn block_one(&mut self, path: &str, name: &str) -> Result<(), String> {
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
        self.rules.add(path, name);
        self.shared
            .lock()
            .blocked
            .insert(crate::util::app_key(path));
        Ok(())
    }

    fn unblock_one(&mut self, path: &str) -> Result<(), String> {
        let fw = self
            .fw
            .as_ref()
            .ok_or_else(|| format!("Firewall unavailable: {}", self.fw_error))?;
        fw.unblock_app(path)?;
        self.rules.remove(path);
        self.shared
            .lock()
            .blocked
            .remove(&crate::util::app_key(path));
        Ok(())
    }

    /// Carry out `action` and report what happened.
    pub fn apply(&mut self, action: Action) -> Vec<Notice> {
        let mut out = Vec::new();
        self.apply_into(action, &mut out);
        self.publish();
        out
    }

    fn apply_into(&mut self, action: Action, out: &mut Vec<Notice>) {
        match action {
            Action::Block(path, name) => match self.block_one(&path, &name) {
                Ok(()) => {
                    self.rules.save();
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
                    match self.block_one(path, name) {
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
                self.shaper.set_global(b);
                out.push(ok("Applying PC-wide upload limit…"));
            }
            Action::SetGlobalDownLimit(b) => {
                if b == Some(0) {
                    out.push(err(
                        "Enter a limit above zero (or remove the limit instead).",
                    ));
                    return;
                }
                self.throttle.set_global(b);
                self.rules.global_down_limit = b;
                self.rules.save();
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
                let Some(fw) = &self.fw else {
                    out.push(self.fw_unavailable());
                    return;
                };
                match fw.set_lockdown(on) {
                    Ok(()) => {
                        self.rules.lockdown = on;
                        self.rules.save();
                        self.shared.lock().lockdown = on;
                        if on {
                            out.push(err(
                                "Lockdown enabled: all new outbound connections are blocked.",
                            ));
                        } else {
                            out.push(ok("Lockdown disabled."));
                        }
                    }
                    Err(e) => out.push(err(e)),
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
                        let keep = (self.rules.autostart, self.rules.keep_running);
                        self.rules = Rules::default();
                        self.rules.autostart = keep.0;
                        self.rules.keep_running = keep.1;
                        self.rules.save();
                        {
                            let mut s = self.shared.lock();
                            s.blocked.clear();
                            s.lockdown = false;
                            s.blocked_ips.clear();
                            s.blocked_domains.clear();
                            s.domain_hits.clear();
                        }
                        out.push(ok("All Reeper firewall rules removed."));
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
            Action::Quit | Action::PickAndBlock | Action::InstallService | Action::UninstallService => {
                // Window-side actions; nothing to do here.
            }
        }
    }
}
