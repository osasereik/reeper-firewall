//! Blocking with the Windows Filtering Platform (user-mode API, no driver).
//! Block rules are persistent filters so they survive reboots until removed;
//! throttle filters live in a dynamic session and vanish with the process.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr::{null, null_mut};

use parking_lot::Mutex;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FILETIME, FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use super::{Dropped, Installed, Target};
use crate::util::to_wide;

// Fixed identifiers for this application's WFP objects.
const PROVIDER_KEY: GUID = GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1a01);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1a02);
const LOCKDOWN_KEYS: [GUID; 2] = [
    GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1b01),
    GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1b02),
];
/// Unconditional inbound drop used by the PC-wide download limiter.
const GLOBAL_THROTTLE_KEYS: [GUID; 2] = [
    GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1c01),
    GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1c02),
];
/// `data1` of every generated filter key, so we can recognise our own filters.
const APP_FILTER_TAG: u32 = 0x4859_4e46; // "HYNF": legacy tag, kept so existing filter keys stay stable

/// A program block covers new connections (the ALE layers) and, so that
/// connections already open die too, the packets of existing flows (the
/// transport layers).
const LAYERS: [(GUID, &str); 8] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "outbound IPv4"),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "outbound IPv6"),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "inbound IPv4"),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "inbound IPv6"),
    (FWPM_LAYER_OUTBOUND_TRANSPORT_V4, "existing outbound IPv4"),
    (FWPM_LAYER_OUTBOUND_TRANSPORT_V6, "existing outbound IPv6"),
    (FWPM_LAYER_INBOUND_TRANSPORT_V4, "existing inbound IPv4"),
    (FWPM_LAYER_INBOUND_TRANSPORT_V6, "existing inbound IPv6"),
];
/// Layer indices used in filter keys: 0..8 app blocks, 10/11 app throttles,
/// 20..24 remote-address blocks.
const THROTTLE_LAYER_BASE: usize = 10;
const ADDR_LAYER_BASE: usize = 20;

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Deterministic filter key for (subject, layer index), so adds are idempotent
/// and removal does not need stored ids.
fn filter_key(subject: &str, layer: usize) -> GUID {
    let h = fnv1a(subject);
    GUID {
        data1: APP_FILTER_TAG,
        data2: layer as u16,
        data3: (h >> 48) as u16,
        data4: (h & 0x0000_ffff_ffff_ffff).to_be_bytes(),
    }
}

fn err(what: &str, code: u32) -> String {
    let hint = match code {
        0x80320009 => " (already exists)",
        0x80320003 => " (filter not found)",
        0x80320005 => " (provider not found)",
        0x80320007 => " (sublayer not found)",
        0x8032000D => " (condition not supported at this layer)",
        0x80320017 => " (access denied - run as administrator)",
        0x80070005 => " (access denied - run as administrator)",
        0x80070002 => " (file not found)",
        0x800706D9 => " (Base Filtering Engine service is not running)",
        _ => "",
    };
    format!("{what} failed: 0x{code:08X}{hint}")
}

pub struct Firewall {
    engine: HANDLE,
    /// Where the next drop-event poll starts.
    events_from: Mutex<FILETIME>,
    /// filter id -> installed by Reeper?
    filter_owner: Mutex<HashMap<u64, bool>>,
    /// "\device\harddiskvolume3" -> "C:" for turning app ids into paths.
    volumes: Mutex<(Vec<(String, String)>, std::time::Instant)>,
}

unsafe impl Send for Firewall {}
unsafe impl Sync for Firewall {}

impl Firewall {
    pub fn open() -> Result<Self, String> {
        Self::open_with(0)
    }

    /// Session whose filters are removed automatically when it closes.
    pub fn open_dynamic() -> Result<Self, String> {
        Self::open_with(FWPM_SESSION_FLAG_DYNAMIC)
    }

    fn open_with(flags: u32) -> Result<Self, String> {
        let name = to_wide("Reeper");
        let desc = to_wide("Reeper firewall session");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_ptr() as *mut u16;
        session.displayData.description = desc.as_ptr() as *mut u16;
        session.flags = flags;
        session.txnWaitTimeoutInMSec = 5000;
        let mut engine: HANDLE = null_mut();
        let r =
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) };
        if r != 0 {
            return Err(err("FwpmEngineOpen0", r));
        }
        let mut now = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        unsafe { windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime(&mut now) };
        let fw = Firewall {
            engine,
            events_from: Mutex::new(now),
            filter_owner: Mutex::new(HashMap::new()),
            volumes: Mutex::new((Vec::new(), std::time::Instant::now() - std::time::Duration::from_secs(3600))),
        };
        fw.ensure_provider()?;
        fw.ensure_sublayer()?;
        if flags == 0 {
            // Ask the engine to keep a log of dropped connections (see `drops`).
            let v = FWP_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_VALUE0_0 { uint32: 1 },
            };
            let r = unsafe { FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &v) };
            if r != 0 {
                log::warn!("{}", err("FwpmEngineSetOption0(collect net events)", r));
            }
        }
        Ok(fw)
    }

    fn ensure_provider(&self) -> Result<(), String> {
        let name = to_wide("Reeper");
        let desc = to_wide("Reeper application firewall");
        let mut p: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        p.providerKey = PROVIDER_KEY;
        p.displayData.name = name.as_ptr() as *mut u16;
        p.displayData.description = desc.as_ptr() as *mut u16;
        p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        let r = unsafe { FwpmProviderAdd0(self.engine, &p, null_mut()) };
        if r == 0 || r == FWP_E_ALREADY_EXISTS as u32 {
            Ok(())
        } else {
            Err(err("FwpmProviderAdd0", r))
        }
    }

    fn ensure_sublayer(&self) -> Result<(), String> {
        let name = to_wide("Reeper rules");
        let desc = to_wide("Block rules managed by Reeper");
        let mut provider_key = PROVIDER_KEY;
        let mut s: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        s.subLayerKey = SUBLAYER_KEY;
        s.displayData.name = name.as_ptr() as *mut u16;
        s.displayData.description = desc.as_ptr() as *mut u16;
        s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        s.providerKey = &mut provider_key;
        s.weight = 0xFFFF;
        let r = unsafe { FwpmSubLayerAdd0(self.engine, &s, null_mut()) };
        if r == 0 || r == FWP_E_ALREADY_EXISTS as u32 {
            Ok(())
        } else {
            Err(err("FwpmSubLayerAdd0", r))
        }
    }

    fn add_filter(
        &self,
        key: GUID,
        layer: GUID,
        name: &str,
        desc: &str,
        cond: Option<&mut FWPM_FILTER_CONDITION0>,
        persistent: bool,
    ) -> Result<(), String> {
        let wname = to_wide(name);
        let wdesc = to_wide(desc);
        let mut provider_key = PROVIDER_KEY;
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.filterKey = key;
        f.displayData.name = wname.as_ptr() as *mut u16;
        f.displayData.description = wdesc.as_ptr() as *mut u16;
        f.flags = if persistent {
            FWPM_FILTER_FLAG_PERSISTENT
        } else {
            0
        };
        f.providerKey = &mut provider_key;
        f.layerKey = layer;
        f.subLayerKey = SUBLAYER_KEY;
        f.weight.r#type = FWP_EMPTY;
        f.action.r#type = FWP_ACTION_BLOCK;
        match cond {
            Some(c) => {
                f.numFilterConditions = 1;
                f.filterCondition = c;
            }
            None => {
                f.numFilterConditions = 0;
                f.filterCondition = null_mut();
            }
        }
        let mut id: u64 = 0;
        let r = unsafe { FwpmFilterAdd0(self.engine, &f, null_mut(), &mut id) };
        if r == 0 || r == FWP_E_ALREADY_EXISTS as u32 {
            Ok(())
        } else {
            Err(err("FwpmFilterAdd0", r))
        }
    }

    fn delete_filter(&self, key: &GUID) -> Result<(), String> {
        let r = unsafe { FwpmFilterDeleteByKey0(self.engine, key) };
        if r == 0 || r == FWP_E_FILTER_NOT_FOUND as u32 {
            Ok(())
        } else {
            Err(err("FwpmFilterDeleteByKey0", r))
        }
    }

    /// Run `f` with the WFP application id of `path`.
    fn with_app_id<T>(
        &self,
        path: &str,
        f: impl FnOnce(*mut FWP_BYTE_BLOB) -> Result<T, String>,
    ) -> Result<T, String> {
        let wpath = to_wide(path);
        let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
        let r = unsafe { FwpmGetAppIdFromFileName0(wpath.as_ptr(), &mut app_id) };
        if r != 0 {
            return Err(err("FwpmGetAppIdFromFileName0", r));
        }
        let out = f(app_id);
        unsafe {
            FwpmFreeMemory0(&mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut core::ffi::c_void)
        };
        out
    }

    /// Block all inbound and outbound traffic for the executable at `path`.
    pub fn block_app(&self, path: &str) -> Result<(), String> {
        let app_key = path.to_lowercase();
        let short = crate::util::file_name_of(path);
        let result = self.with_app_id(path, |app_id| {
            for (i, (layer, label)) in LAYERS.iter().enumerate() {
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                cond.conditionValue.Anonymous.byteBlob = app_id;
                let name = format!("Reeper: block {short} ({label})");
                self.add_filter(
                    filter_key(&app_key, i),
                    *layer,
                    &name,
                    path,
                    Some(&mut cond),
                    true,
                )?;
            }
            Ok(())
        });
        if result.is_err() {
            let _ = self.unblock_app(path);
        }
        result
    }

    /// Remove the block for `path`. Works even if the file no longer exists.
    pub fn unblock_app(&self, path: &str) -> Result<(), String> {
        let app_key = path.to_lowercase();
        let mut result = Ok(());
        for i in 0..LAYERS.len() {
            if let Err(e) = self.delete_filter(&filter_key(&app_key, i)) {
                result = Err(e);
            }
        }
        result
    }

    /// Temporarily drop every inbound packet for `path` (download limiter).
    /// Non-persistent: tied to this session.
    pub fn throttle_app(&self, path: &str, on: bool) -> Result<(), String> {
        let app_key = path.to_lowercase();
        let layers = [
            FWPM_LAYER_INBOUND_TRANSPORT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V6,
        ];
        if !on {
            let mut result = Ok(());
            for i in 0..layers.len() {
                if let Err(e) = self.delete_filter(&filter_key(&app_key, THROTTLE_LAYER_BASE + i)) {
                    result = Err(e);
                }
            }
            return result;
        }
        let short = crate::util::file_name_of(path);
        let result = self.with_app_id(path, |app_id| {
            for (i, layer) in layers.iter().enumerate() {
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                cond.conditionValue.Anonymous.byteBlob = app_id;
                let name = format!("Reeper: download limit {short}");
                self.add_filter(
                    filter_key(&app_key, THROTTLE_LAYER_BASE + i),
                    *layer,
                    &name,
                    "THROTTLE",
                    Some(&mut cond),
                    false,
                )?;
            }
            Ok(())
        });
        if result.is_err() {
            let _ = self.throttle_app(path, false);
        }
        result
    }

    /// Temporarily drop every inbound packet on the machine (PC-wide download limiter).
    pub fn throttle_all(&self, on: bool) -> Result<(), String> {
        let layers = [
            FWPM_LAYER_INBOUND_TRANSPORT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V6,
        ];
        for (i, layer) in layers.iter().enumerate() {
            if on {
                self.add_filter(
                    GLOBAL_THROTTLE_KEYS[i],
                    *layer,
                    "Reeper: PC-wide download limit",
                    "THROTTLE",
                    None,
                    false,
                )?;
            } else {
                self.delete_filter(&GLOBAL_THROTTLE_KEYS[i])?;
            }
        }
        Ok(())
    }

    /// Kill switch: block every new outbound connection from this machine.
    pub fn set_lockdown(&self, on: bool) -> Result<(), String> {
        if on {
            self.add_filter(
                LOCKDOWN_KEYS[0],
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                "Reeper: lockdown (outbound IPv4)",
                "LOCKDOWN",
                None,
                true,
            )?;
            self.add_filter(
                LOCKDOWN_KEYS[1],
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                "Reeper: lockdown (outbound IPv6)",
                "LOCKDOWN",
                None,
                true,
            )
        } else {
            self.delete_filter(&LOCKDOWN_KEYS[0])?;
            self.delete_filter(&LOCKDOWN_KEYS[1])
        }
    }

    /// Block connections to and from a remote address or range. `desc` is the
    /// tag stored in the filter so it can be recognised later ("ip:..." or
    /// "domain:<name>|<ip>").
    fn block_target(
        &self,
        t: &Target,
        subject: &str,
        desc: &str,
        label: &str,
    ) -> Result<(), String> {
        let mut v4mask = FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 };
        let mut v6arr = FWP_BYTE_ARRAY16 {
            byteArray16: [0; 16],
        };
        let mut v6mask = FWP_V6_ADDR_AND_MASK {
            addr: [0; 16],
            prefixLength: 0,
        };
        let layers: [(GUID, &str); 2] = match t.ip {
            IpAddr::V4(_) => [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "outbound"),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "inbound"),
            ],
            IpAddr::V6(_) => [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "outbound"),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "inbound"),
            ],
        };
        let result = (|| {
            for (i, (layer, dir)) in layers.iter().enumerate() {
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                cond.matchType = FWP_MATCH_EQUAL;
                match (t.ip, t.prefix) {
                    (IpAddr::V4(a), None) => {
                        cond.conditionValue.r#type = FWP_UINT32;
                        cond.conditionValue.Anonymous.uint32 = u32::from_be_bytes(a.octets());
                    }
                    (IpAddr::V4(a), Some(p)) => {
                        let mask = if p == 0 {
                            0
                        } else {
                            u32::MAX << (32 - p as u32)
                        };
                        v4mask = FWP_V4_ADDR_AND_MASK {
                            addr: u32::from_be_bytes(a.octets()) & mask,
                            mask,
                        };
                        cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
                        cond.conditionValue.Anonymous.v4AddrMask = &mut v4mask;
                    }
                    (IpAddr::V6(a), None) => {
                        v6arr = FWP_BYTE_ARRAY16 {
                            byteArray16: a.octets(),
                        };
                        cond.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                        cond.conditionValue.Anonymous.byteArray16 = &mut v6arr;
                    }
                    (IpAddr::V6(a), Some(p)) => {
                        v6mask = FWP_V6_ADDR_AND_MASK {
                            addr: a.octets(),
                            prefixLength: p,
                        };
                        cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
                        cond.conditionValue.Anonymous.v6AddrMask = &mut v6mask;
                    }
                }
                let name = format!("Reeper: block {label} ({dir})");
                self.add_filter(
                    filter_key(subject, ADDR_LAYER_BASE + i),
                    *layer,
                    &name,
                    desc,
                    Some(&mut cond),
                    true,
                )?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = self.unblock_subject(subject);
        }
        result
    }

    fn unblock_subject(&self, subject: &str) -> Result<(), String> {
        let mut result = Ok(());
        for i in 0..2 {
            if let Err(e) = self.delete_filter(&filter_key(subject, ADDR_LAYER_BASE + i)) {
                result = Err(e);
            }
        }
        result
    }

    /// Block an address or CIDR range typed by the user.
    pub fn block_ip(&self, target: &str) -> Result<(), String> {
        let t = Target::parse(target)
            .ok_or_else(|| format!("'{target}' is not an IP address or CIDR range"))?;
        let c = t.canonical();
        self.block_target(&t, &format!("ip:{c}"), &format!("ip:{c}"), &c)
    }

    pub fn unblock_ip(&self, target: &str) -> Result<(), String> {
        let c = Target::parse(target)
            .map(|t| t.canonical())
            .unwrap_or_else(|| target.to_string());
        self.unblock_subject(&format!("ip:{c}"))
    }

    /// Block one address learned for a blocked domain.
    pub fn block_domain_ip(&self, domain: &str, ip: IpAddr) -> Result<(), String> {
        let d = domain.to_lowercase();
        let t = Target { ip, prefix: None };
        let subject = format!("domain:{d}|{ip}");
        self.block_target(&t, &subject, &subject, &format!("{d} [{ip}]"))
    }

    pub fn unblock_domain_ip(&self, domain: &str, ip: &str) -> Result<(), String> {
        let d = domain.to_lowercase();
        self.unblock_subject(&format!("domain:{d}|{ip}"))
    }

    /// Enumerate the rules this app has installed (source of truth on startup).
    pub fn list(&self) -> Result<Vec<Installed>, String> {
        let mut out: Vec<Installed> = Vec::new();
        let mut eh: HANDLE = null_mut();
        let r = unsafe { FwpmFilterCreateEnumHandle0(self.engine, null(), &mut eh) };
        if r != 0 {
            return Err(err("FwpmFilterCreateEnumHandle0", r));
        }
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut n: u32 = 0;
            let r = unsafe { FwpmFilterEnum0(self.engine, eh, 256, &mut entries, &mut n) };
            if r != 0 || n == 0 || entries.is_null() {
                if !entries.is_null() {
                    unsafe {
                        FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void)
                    };
                }
                break;
            }
            for i in 0..n as usize {
                let f = unsafe { &**entries.add(i) };
                if f.providerKey.is_null() || !guid_eq(unsafe { &*f.providerKey }, &PROVIDER_KEY) {
                    continue;
                }
                let item = if LOCKDOWN_KEYS.iter().any(|k| guid_eq(k, &f.filterKey)) {
                    Installed::Lockdown
                } else if f.filterKey.data1 == APP_FILTER_TAG {
                    let desc = pwstr_to_string(f.displayData.description);
                    if desc.is_empty() || desc == "THROTTLE" {
                        continue;
                    }
                    if let Some(ip) = desc.strip_prefix("ip:") {
                        Installed::Ip(ip.to_string())
                    } else if let Some(rest) = desc.strip_prefix("domain:") {
                        match rest.split_once('|') {
                            Some((d, ip)) => Installed::DomainIp {
                                domain: d.to_string(),
                                ip: ip.to_string(),
                            },
                            None => continue,
                        }
                    } else {
                        Installed::App(desc)
                    }
                } else {
                    continue;
                };
                let dup = out.iter().any(|x| match (x, &item) {
                    (Installed::App(a), Installed::App(b)) => a.eq_ignore_ascii_case(b),
                    (a, b) => a == b,
                });
                if !dup {
                    out.push(item);
                }
            }
            unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
        }
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, eh) };
        Ok(out)
    }

    /// Remove every persistent rule installed by this app.
    pub fn remove_all(&self) -> Result<(), String> {
        for l in self.list()? {
            match l {
                Installed::Lockdown => self.set_lockdown(false)?,
                Installed::App(p) => self.unblock_app(&p)?,
                Installed::Ip(t) => self.unblock_ip(&t)?,
                Installed::DomainIp { domain, ip } => self.unblock_domain_ip(&domain, &ip)?,
            }
        }
        Ok(())
    }
}

impl Firewall {
    /// Was filter `id` installed by Reeper? Cached, since drop events repeat ids.
    fn is_ours(&self, id: u64) -> bool {
        if let Some(v) = self.filter_owner.lock().get(&id) {
            return *v;
        }
        let mut f: *mut FWPM_FILTER0 = null_mut();
        let r = unsafe { FwpmFilterGetById0(self.engine, id, &mut f) };
        let ours = r == 0
            && !f.is_null()
            && unsafe {
                let f = &*f;
                !f.providerKey.is_null() && guid_eq(&*f.providerKey, &PROVIDER_KEY)
            };
        if !f.is_null() {
            unsafe { FwpmFreeMemory0(&mut f as *mut _ as *mut *mut core::ffi::c_void) };
        }
        let mut cache = self.filter_owner.lock();
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(id, ours);
        ours
    }

    /// Turn an app id ("\device\harddiskvolume3\dir\x.exe") into "C:\dir\x.exe".
    fn dos_path(&self, device_path: &str) -> String {
        let mut v = self.volumes.lock();
        if v.1.elapsed() > std::time::Duration::from_secs(300) {
            use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
            let mut map = Vec::new();
            for letter in b'A'..=b'Z' {
                let drive = format!("{}:", letter as char);
                let wdrive = to_wide(&drive);
                let mut buf = vec![0u16; 512];
                let n = unsafe { QueryDosDeviceW(wdrive.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
                if n > 0 {
                    let s = String::from_utf16_lossy(&buf[..n as usize]);
                    let target = s.split('\0').next().unwrap_or("").to_lowercase();
                    if !target.is_empty() {
                        map.push((target, drive));
                    }
                }
            }
            *v = (map, std::time::Instant::now());
        }
        let lower = device_path.to_lowercase();
        for (dev, drive) in &v.0 {
            if let Some(rest) = lower.strip_prefix(dev.as_str()) {
                if rest.starts_with('\\') {
                    return format!("{drive}{rest}");
                }
            }
        }
        device_path.to_string()
    }

    /// Connections dropped since the last call (by any filter; `ours` says
    /// whether a Reeper rule did it). Needs the event log turned on in `open`.
    pub fn drops(&self) -> Vec<Dropped> {
        let mut out = Vec::new();
        let mut now = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        unsafe { windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime(&mut now) };
        let start = *self.events_from.lock();
        let tmpl = FWPM_NET_EVENT_ENUM_TEMPLATE0 {
            startTime: start,
            endTime: now,
            numFilterConditions: 0,
            filterCondition: null_mut(),
        };
        let mut eh: HANDLE = null_mut();
        if unsafe { FwpmNetEventCreateEnumHandle0(self.engine, &tmpl, &mut eh) } != 0 {
            return out;
        }
        loop {
            let mut entries: *mut *mut FWPM_NET_EVENT1 = null_mut();
            let mut n: u32 = 0;
            let r = unsafe { FwpmNetEventEnum1(self.engine, eh, 256, &mut entries, &mut n) };
            if r != 0 || n == 0 || entries.is_null() {
                if !entries.is_null() {
                    unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
                }
                break;
            }
            for i in 0..n as usize {
                let ev = unsafe { &**entries.add(i) };
                if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
                    continue;
                }
                let cd = unsafe { ev.Anonymous.classifyDrop };
                if cd.is_null() {
                    continue;
                }
                let cd = unsafe { &*cd };
                let h = &ev.header;
                if cd.isLoopback != 0 {
                    continue;
                }
                let path = if h.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0 && !h.appId.data.is_null() {
                    let bytes = unsafe { std::slice::from_raw_parts(h.appId.data, h.appId.size as usize) };
                    let units: Vec<u16> = bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|u| *u != 0)
                        .collect();
                    self.dos_path(&String::from_utf16_lossy(&units))
                } else {
                    String::new()
                };
                let v6 = h.flags & FWPM_NET_EVENT_FLAG_IP_VERSION_SET != 0 && h.ipVersion == FWP_IP_VERSION_V6;
                let remote = if h.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET != 0 {
                    let ip = if v6 {
                        IpAddr::V6(Ipv6Addr::from(unsafe { h.Anonymous2.remoteAddrV6.byteArray16 }))
                    } else {
                        IpAddr::V4(Ipv4Addr::from(unsafe { h.Anonymous2.remoteAddrV4 }))
                    };
                    let port = if h.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET != 0 { h.remotePort } else { 0 };
                    Some(SocketAddr::new(ip, port))
                } else {
                    None
                };
                let local_port = if h.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET != 0 { h.localPort } else { 0 };
                let proto = if h.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET != 0 { h.ipProtocol } else { 0 };
                out.push(Dropped {
                    path,
                    remote,
                    local_port,
                    proto,
                    inbound: cd.msFwpDirection == FWP_DIRECTION_INBOUND as u32,
                    ours: self.is_ours(cd.filterId),
                });
            }
            unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
        }
        unsafe { FwpmNetEventDestroyEnumHandle0(self.engine, eh) };
        // Next time start just after this poll (the template range is inclusive).
        let mut next = now;
        next.dwLowDateTime = next.dwLowDateTime.wrapping_add(1);
        if next.dwLowDateTime == 0 {
            next.dwHighDateTime += 1;
        }
        *self.events_from.lock() = next;
        out
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            unsafe { FwpmEngineClose0(self.engine) };
        }
    }
}

fn pwstr_to_string(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}
