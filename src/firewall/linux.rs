//! Linux blocking engine: nftables table plus the packet queue in `crate::linux`.

use std::net::IpAddr;

use super::{Installed, Target};
use crate::linux::{enforce, engine::engine, nft, queue};

pub struct Firewall;

impl Firewall {
    pub fn open() -> Result<Self, String> {
        if !crate::util::is_admin() {
            return Err("Reeper is not running as root".into());
        }
        if !nft::available() {
            return Err("the nft command is missing (sudo dnf install nftables)".into());
        }
        {
            let mut e = engine().lock();
            nft::apply(&mut e)?;
        }
        queue::start()?;
        Ok(Firewall)
    }

    fn reapply(&self) -> Result<(), String> {
        let mut e = engine().lock();
        nft::apply(&mut e)
    }

    pub fn block_app(&self, path: &str) -> Result<(), String> {
        {
            let mut e = engine().lock();
            e.blocked_apps.insert(path.to_string());
            if !e.table_applied {
                nft::apply(&mut e)?;
            }
        }
        enforce::kill_app_now(path);
        Ok(())
    }

    pub fn unblock_app(&self, path: &str) -> Result<(), String> {
        engine().lock().blocked_apps.remove(path);
        Ok(())
    }

    pub fn set_lockdown(&self, on: bool) -> Result<(), String> {
        {
            let mut e = engine().lock();
            e.lockdown = on;
            nft::apply(&mut e)?;
        }
        if on {
            enforce::kill_all_now();
        }
        Ok(())
    }

    pub fn block_ip(&self, target: &str) -> Result<(), String> {
        let t = Target::parse(target).ok_or_else(|| format!("not an address: {target}"))?;
        let c = t.canonical();
        let mut e = engine().lock();
        if !e.user_ips.contains(&c) {
            e.user_ips.push(c);
        }
        nft::apply(&mut e)
    }

    pub fn unblock_ip(&self, target: &str) -> Result<(), String> {
        let c = Target::parse(target)
            .map(|t| t.canonical())
            .unwrap_or_else(|| target.to_string());
        let mut e = engine().lock();
        e.user_ips.retain(|x| *x != c);
        nft::apply(&mut e)
    }

    pub fn block_domain_ip(&self, domain: &str, ip: IpAddr) -> Result<(), String> {
        let pair = (domain.to_string(), ip.to_string());
        let mut e = engine().lock();
        if !e.domain_ips.contains(&pair) {
            e.domain_ips.push(pair);
        }
        nft::apply(&mut e)
    }

    pub fn unblock_domain_ip(&self, domain: &str, ip: &str) -> Result<(), String> {
        let mut e = engine().lock();
        e.domain_ips.retain(|(d, i)| !(d == domain && i == ip));
        nft::apply(&mut e)
    }

    /// What this process has installed. Nothing survives a restart on Linux,
    /// so the UI re-applies its saved rules after opening the engine.
    pub fn list(&self) -> Result<Vec<Installed>, String> {
        let e = engine().lock();
        let mut v: Vec<Installed> = e
            .blocked_apps
            .iter()
            .map(|p| Installed::App(p.clone()))
            .collect();
        if e.lockdown {
            v.push(Installed::Lockdown);
        }
        v.extend(e.user_ips.iter().map(|t| Installed::Ip(t.clone())));
        v.extend(e.domain_ips.iter().map(|(d, i)| Installed::DomainIp {
            domain: d.clone(),
            ip: i.clone(),
        }));
        Ok(v)
    }

    /// Connections refused since the last call.
    pub fn drops(&self) -> Vec<super::Dropped> {
        super::take_drops()
    }

    pub fn remove_all(&self) -> Result<(), String> {
        let mut e = engine().lock();
        e.blocked_apps.clear();
        e.lockdown = false;
        e.user_ips.clear();
        e.domain_ips.clear();
        nft::apply(&mut e)?;
        drop(e);
        let _ = self.reapply();
        Ok(())
    }
}
