//! One running instance at a time. A second launch asks the first to bring
//! its window back (it may be minimized in the background) and exits.

use std::time::{Duration, Instant};

/// Try to become the one instance. Returns false if another Reeper is running.
pub fn acquire() -> bool {
    platform::acquire()
}

/// Give the lock up (before handing over to an elevated child).
pub fn release() {
    platform::release();
}

pub fn request_raise() {
    let _ = std::fs::write(crate::store::raise_path(), b"1");
}

/// True once if another launch asked us to come to the front. Cheap enough to
/// call every frame: it only touches the disk once a second.
pub fn take_raise_request(last: &mut Instant) -> bool {
    if last.elapsed() < Duration::from_secs(1) {
        return false;
    }
    *last = Instant::now();
    let p = crate::store::raise_path();
    if p.exists() {
        let _ = std::fs::remove_file(&p);
        true
    } else {
        false
    }
}

#[cfg(target_os = "linux")]
pub use platform::acquire_launcher;

#[cfg(windows)]
mod platform {
    use parking_lot::Mutex;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    static HELD: Mutex<Option<usize>> = Mutex::new(None);

    pub fn acquire() -> bool {
        // Development aid: let a second (view-only) window open next to a
        // running instance, for checking UI changes without stopping it.
        if std::env::var_os("REEPER_ALLOW_SECOND_INSTANCE").is_some() {
            return true;
        }
        // "Global" so elevated and non-elevated launches see the same mutex.
        let name = crate::util::to_wide("Global\\ReeperFirewallSingleInstance");
        let h: HANDLE = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if h.is_null() {
            return true; // cannot tell; do not refuse to start
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(h) };
            return false;
        }
        *HELD.lock() = Some(h as usize);
        true
    }

    pub fn release() {
        if let Some(h) = HELD.lock().take() {
            unsafe { CloseHandle(h as HANDLE) };
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::fs::File;
    use std::os::fd::AsRawFd;

    use parking_lot::Mutex;

    static HELD: Mutex<Option<File>> = Mutex::new(None);
    static LAUNCHER: Mutex<Option<File>> = Mutex::new(None);

    /// World-readable so a plain-user launch can see the root instance's lock
    /// (flock works on a read-only descriptor).
    fn lock(path: &str, slot: &Mutex<Option<File>>) -> bool {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .or_else(|_| File::open(path));
        let Ok(f) = f else {
            return true;
        };
        let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if r != 0 {
            return false;
        }
        *slot.lock() = Some(f);
        true
    }

    pub fn acquire() -> bool {
        lock("/tmp/reeper.lock", &HELD)
    }

    pub fn release() {
        HELD.lock().take();
    }

    /// Only one `--autostart` launcher loop per machine.
    pub fn acquire_launcher() -> bool {
        lock("/tmp/reeper-launcher.lock", &LAUNCHER)
    }
}
