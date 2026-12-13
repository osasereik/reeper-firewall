//! Per-application blocking using the Windows Filtering Platform (user-mode API,
//! no driver). Filters are persistent so blocks survive reboots until removed.

use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use crate::util::to_wide;

// Fixed identifiers for this application's WFP objects.
const PROVIDER_KEY: GUID = GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1a01);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1a02);
const LOCKDOWN_KEYS: [GUID; 2] = [
    GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1b01),
    GUID::from_u128(0x6b1a8e34_8f0d_4a3e_9c4e_0d2c9a7f1b02),
];
/// `data1` of every per-app filter key, so we can recognise our own filters.
const APP_FILTER_TAG: u32 = 0x4859_4e46; // "HYNF": legacy tag, kept so existing filter keys stay stable

const LAYERS: [(GUID, &str); 4] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "outbound IPv4"),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "outbound IPv6"),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "inbound IPv4"),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "inbound IPv6"),
];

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

/// Deterministic filter key for (app path, layer index), so adds are idempotent
/// and removal does not need stored ids.
fn filter_key(app_key: &str, layer: usize) -> GUID {
    let h = fnv1a(app_key);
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
}

unsafe impl Send for Firewall {}

#[derive(Clone, Debug)]
pub struct Listed {
    pub path: String,
    pub lockdown: bool,
}

impl Firewall {
    pub fn open() -> Result<Self, String> {
        let name = to_wide("Reeper");
        let desc = to_wide("Reeper firewall session");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_ptr() as *mut u16;
        session.displayData.description = desc.as_ptr() as *mut u16;
        session.txnWaitTimeoutInMSec = 5000;
        let mut engine: HANDLE = null_mut();
        let r =
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) };
        if r != 0 {
            return Err(err("FwpmEngineOpen0", r));
        }
        let fw = Firewall { engine };
        fw.ensure_provider()?;
        fw.ensure_sublayer()?;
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
        let desc = to_wide("Per-application block rules managed by Reeper");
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
    ) -> Result<(), String> {
        let wname = to_wide(name);
        let wdesc = to_wide(desc);
        let mut provider_key = PROVIDER_KEY;
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.filterKey = key;
        f.displayData.name = wname.as_ptr() as *mut u16;
        f.displayData.description = wdesc.as_ptr() as *mut u16;
        f.flags = FWPM_FILTER_FLAG_PERSISTENT;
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

    /// Block all inbound and outbound traffic for the executable at `path`.
    pub fn block_app(&self, path: &str) -> Result<(), String> {
        let wpath = to_wide(path);
        let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
        let r = unsafe { FwpmGetAppIdFromFileName0(wpath.as_ptr(), &mut app_id) };
        if r != 0 {
            return Err(err("FwpmGetAppIdFromFileName0", r));
        }
        let app_key = path.to_lowercase();
        let short = crate::util::file_name_of(path);
        let mut result = Ok(());
        for (i, (layer, label)) in LAYERS.iter().enumerate() {
            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.Anonymous.byteBlob = app_id;
            let name = format!("Reeper: block {short} ({label})");
            if let Err(e) = self.add_filter(
                filter_key(&app_key, i),
                *layer,
                &name,
                path,
                Some(&mut cond),
            ) {
                result = Err(e);
                break;
            }
        }
        unsafe {
            FwpmFreeMemory0(&mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut core::ffi::c_void)
        };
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

    /// Kill switch: block every new outbound connection from this machine.
    pub fn set_lockdown(&self, on: bool) -> Result<(), String> {
        if on {
            self.add_filter(
                LOCKDOWN_KEYS[0],
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                "Reeper: lockdown (outbound IPv4)",
                "LOCKDOWN",
                None,
            )?;
            self.add_filter(
                LOCKDOWN_KEYS[1],
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                "Reeper: lockdown (outbound IPv6)",
                "LOCKDOWN",
                None,
            )
        } else {
            self.delete_filter(&LOCKDOWN_KEYS[0])?;
            self.delete_filter(&LOCKDOWN_KEYS[1])
        }
    }

    /// Enumerate the filters this app has installed (source of truth on startup).
    pub fn list(&self) -> Result<Vec<Listed>, String> {
        let mut out: Vec<Listed> = Vec::new();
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
                let lockdown = LOCKDOWN_KEYS.iter().any(|k| guid_eq(k, &f.filterKey));
                if !lockdown && f.filterKey.data1 != APP_FILTER_TAG {
                    continue;
                }
                let path = pwstr_to_string(f.displayData.description);
                if lockdown {
                    if !out.iter().any(|l| l.lockdown) {
                        out.push(Listed {
                            path: String::new(),
                            lockdown: true,
                        });
                    }
                } else if !path.is_empty()
                    && !out.iter().any(|l| l.path.eq_ignore_ascii_case(&path))
                {
                    out.push(Listed {
                        path,
                        lockdown: false,
                    });
                }
            }
            unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
        }
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, eh) };
        Ok(out)
    }

    /// Remove every filter installed by this app.
    pub fn remove_all(&self) -> Result<(), String> {
        for l in self.list()? {
            if l.lockdown {
                self.set_lockdown(false)?;
            } else {
                self.unblock_app(&l.path)?;
            }
        }
        Ok(())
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
