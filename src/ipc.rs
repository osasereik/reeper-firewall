//! Window <-> service link on Windows: a named pipe carrying one JSON
//! request and one JSON response per connection, each prefixed by its
//! length. The service answers from the `Engine` and the shared `State`.
//!
//! The pipe accepts the interactive user, administrators and SYSTEM, so the
//! window can run without elevation once the service is installed.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::engine::{Action, Engine, Notice};
use crate::state::{Shared, State};
use crate::store::UsageDb;

pub const PIPE: &str = r"\\.\pipe\ReeperFirewall";
const MAX_MSG: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub enum Request {
    Hello,
    Snapshot,
    Usage,
    Apply(Action),
}

#[derive(Deserialize)]
pub enum Response {
    Hello {
        pid: u32,
        #[allow(dead_code)]
        version: String,
    },
    Snapshot(State),
    Usage(UsageDb),
    Applied(Vec<Notice>),
    Error(String),
}

/// Server-side twin of `Response` that borrows the state instead of cloning it.
#[derive(Serialize)]
enum Reply<'a> {
    Hello { pid: u32, version: String },
    Snapshot(&'a State),
    Usage(&'a UsageDb),
    Applied(Vec<Notice>),
    Error(String),
}

fn write_msg<W: Write, T: Serialize>(w: &mut W, v: &T) -> io::Result<()> {
    let body = serde_json::to_vec(v)?;
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

fn read_msg<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_MSG {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

// ---------------------------------------------------------------- client

/// One round trip to the service.
pub fn call(req: &Request) -> Result<Response, String> {
    let mut last = String::new();
    for attempt in 0..5 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(PIPE)
        {
            Ok(mut f) => {
                write_msg(&mut f, req).map_err(|e| format!("service write: {e}"))?;
                return read_msg(&mut f).map_err(|e| format!("service read: {e}"));
            }
            Err(e) => {
                last = e.to_string();
                // ERROR_PIPE_BUSY (231): every instance is mid-handshake; retry shortly.
                if e.raw_os_error() == Some(231) && attempt < 4 {
                    std::thread::sleep(Duration::from_millis(40));
                    continue;
                }
                break;
            }
        }
    }
    Err(format!("service not reachable: {last}"))
}

/// Process id of a running service, if one answers.
pub fn hello() -> Option<u32> {
    match call(&Request::Hello) {
        Ok(Response::Hello { pid, .. }) => Some(pid),
        _ => None,
    }
}

pub fn apply(action: Action) -> Result<Vec<Notice>, String> {
    match call(&Request::Apply(action))? {
        Response::Applied(n) => Ok(n),
        Response::Error(e) => Err(e),
        _ => Err("unexpected reply from service".into()),
    }
}

/// Keep `shared` in step with the service: a snapshot every second and the
/// usage table every few seconds while `want_usage` is set. Runs forever.
pub fn poll_loop(shared: Shared, want_usage: Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::Ordering;
    let mut last_usage: Option<std::time::Instant> = None;
    loop {
        match call(&Request::Snapshot) {
            Ok(Response::Snapshot(mut snap)) => {
                let mut s = shared.lock();
                snap.usage = std::mem::take(&mut s.usage);
                snap.service_error = None;
                *s = snap;
            }
            Ok(_) => {}
            Err(e) => {
                shared.lock().service_error = Some(e);
            }
        }
        let due = last_usage.map_or(true, |t| t.elapsed() > Duration::from_secs(3));
        if want_usage.load(Ordering::Relaxed) && due {
            if let Ok(Response::Usage(db)) = call(&Request::Usage) {
                shared.lock().usage = db;
            }
            last_usage = Some(std::time::Instant::now());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

// ---------------------------------------------------------------- server

/// Accept connections forever, answering each on its own thread.
pub fn serve(shared: Shared, engine: Arc<Mutex<Engine>>) {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;

    let name = crate::util::to_wide(PIPE);
    let sd = match security_descriptor() {
        Ok(sd) => sd,
        Err(e) => {
            log::error!("pipe security descriptor: {e}");
            return;
        }
    };
    loop {
        let sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                1 << 20,
                1 << 16,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            log::error!("CreateNamedPipe failed: {}", unsafe { GetLastError() });
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
        if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(h) };
            continue;
        }
        let file = unsafe { File::from_raw_handle(h as _) };
        let shared = shared.clone();
        let engine = engine.clone();
        std::thread::Builder::new()
            .name("reeper-ipc".into())
            .spawn(move || handle(file, shared, engine))
            .ok();
    }
}

fn handle(mut f: File, shared: Shared, engine: Arc<Mutex<Engine>>) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;
    use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;

    let req: Request = match read_msg(&mut f) {
        Ok(r) => r,
        Err(e) => {
            log::debug!("bad request: {e}");
            return;
        }
    };
    let result = match req {
        Request::Hello => write_msg(
            &mut f,
            &Reply::Hello {
                pid: std::process::id(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        ),
        Request::Snapshot => {
            let s = shared.lock();
            write_msg(&mut f, &Reply::Snapshot(&s))
        }
        Request::Usage => {
            let s = shared.lock();
            write_msg(&mut f, &Reply::Usage(&s.usage))
        }
        Request::Apply(a) => {
            if a.is_ui_only() {
                write_msg(&mut f, &Reply::Error("not a service action".into()))
            } else {
                let notices = engine.lock().apply(a);
                write_msg(&mut f, &Reply::Applied(notices))
            }
        }
    };
    if let Err(e) = result {
        log::debug!("reply failed: {e}");
    }
    unsafe {
        FlushFileBuffers(f.as_raw_handle() as _);
        DisconnectNamedPipe(f.as_raw_handle() as _);
    }
}

/// Owned security descriptor from SDDL (freed with LocalFree).
struct Sd(*mut core::ffi::c_void);
unsafe impl Send for Sd {}
impl Drop for Sd {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0 as _) };
    }
}

fn security_descriptor() -> Result<Sd, String> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    // SYSTEM and Administrators: everything; the interactive user: read + write.
    let sddl = crate::util::to_wide("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(format!("error {}", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        }));
    }
    Ok(Sd(sd))
}
