//! PID -> executable path resolution with a small cache.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::state::ProcIdent;

#[cfg(windows)]
pub fn image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 || pid == 4 {
        return None;
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(h) };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Linux: `/proc/<pid>/exe`. Binaries replaced while running show up with a
/// " (deleted)" suffix, which is stripped so rules still match.
#[cfg(target_os = "linux")]
pub fn image_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let p = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let s = p.to_string_lossy().into_owned();
    let s = s.strip_suffix(" (deleted)").unwrap_or(&s).to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn ident_for(pid: u32) -> ProcIdent {
    match pid {
        0 => ProcIdent {
            key: "pid:0".into(),
            name: if cfg!(windows) {
                "System (idle / unknown)".into()
            } else {
                "Kernel / forwarded / unknown".into()
            },
            path: String::new(),
        },
        4 if cfg!(windows) => ProcIdent {
            key: "system".into(),
            name: "System (kernel)".into(),
            path: "System".into(),
        },
        _ => match image_path(pid) {
            Some(path) => ProcIdent {
                key: crate::util::app_key(&path),
                name: crate::util::file_name_of(&path),
                path,
            },
            None => ProcIdent {
                key: format!("pid:{pid}"),
                name: format!("Unknown (PID {pid})"),
                path: String::new(),
            },
        },
    }
}

/// Cache of process identities. Entries expire so PID reuse is handled.
pub struct ProcCache {
    map: HashMap<u32, (Arc<ProcIdent>, Instant)>,
    ttl: Duration,
}

impl ProcCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            map: HashMap::new(),
            ttl,
        }
    }

    pub fn get(&mut self, pid: u32) -> Arc<ProcIdent> {
        let now = Instant::now();
        if let Some((ident, at)) = self.map.get(&pid) {
            if now.duration_since(*at) < self.ttl {
                return ident.clone();
            }
        }
        let ident = Arc::new(ident_for(pid));
        self.map.insert(pid, (ident.clone(), now));
        if self.map.len() > 4096 {
            self.map
                .retain(|_, (_, at)| now.duration_since(*at) < self.ttl);
        }
        ident
    }

    /// Forget PIDs no longer alive (call with the set of PIDs from the connection table).
    pub fn retain_pids(&mut self, alive: &std::collections::HashSet<u32>) {
        let now = Instant::now();
        self.map.retain(|pid, (_, at)| {
            alive.contains(pid) || now.duration_since(*at) < Duration::from_secs(10)
        });
    }
}
