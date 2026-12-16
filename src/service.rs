//! The background service: runs the engine and monitor with full rights from
//! boot, before anyone signs in and before the network is up, and keeps
//! going when the window is closed. The window talks to it through `ipc`.
//!
//! Windows: a service under the service manager, started automatically after
//! the Base Filtering Engine and restarted if it crashes. Linux: a systemd
//! unit (`reeper.service`) with `Restart=always`. Installing needs
//! administrator / root rights.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

#[cfg(windows)]
pub const NAME: &str = "ReeperFirewall";

static STOP: AtomicBool = AtomicBool::new(false);

pub use platform::{install, run, status, uninstall};

/// What the service manager says about us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    NotInstalled,
    Stopped,
    Starting,
    Running(u32),
    Stopping,
    Unknown(String),
}

impl Status {
    pub fn label(&self) -> String {
        match self {
            Status::NotInstalled => "not installed".into(),
            Status::Stopped => "installed but stopped".into(),
            Status::Starting => "starting".into(),
            Status::Running(pid) => format!("running (pid {pid})"),
            Status::Stopping => "stopping".into(),
            Status::Unknown(e) => format!("unknown ({e})"),
        }
    }
}

/// Run the service's work in the foreground (no service manager), with
/// data in the normal folder: for development and for checking the window's
/// service mode. Ctrl+C stops it.
pub fn run_console() {
    println!("Reeper engine running in console mode; press Ctrl+C to stop.");
    platform::catch_stop_signal();
    service_body();
}

/// The service proper: monitor, engine, the pipe, until told to stop.
fn service_body() {
    let usage = crate::store::UsageDb::load();
    let shared = crate::state::State::new(usage);
    shared.lock().service_pid = Some(std::process::id());
    crate::monitor::start(shared.clone());
    let engine = Arc::new(Mutex::new(crate::engine::Engine::start(shared.clone())));
    {
        let shared = shared.clone();
        let engine = engine.clone();
        std::thread::Builder::new()
            .name("reeper-pipe".into())
            .spawn(move || crate::ipc::serve(shared, engine))
            .expect("spawn pipe thread");
    }
    let ticker = crate::engine::spawn_ticker(shared.clone(), engine.clone());
    platform::report_running();
    log::info!("Reeper service running");
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
    }
    ticker.store(true, Ordering::SeqCst);
    engine.lock().shutdown();
    crate::monitor::stop();
    log::info!("Reeper service stopped");
}

/// Copy rules, usage, alerts and lists between two data folders.
#[cfg_attr(not(windows), allow(dead_code))]
fn copy_data(from: &std::path::Path, to: &std::path::Path, overwrite: bool) {
    let _ = std::fs::create_dir_all(to);
    for f in ["rules.json", "usage.json", "alerts.json"] {
        let dst = to.join(f);
        if overwrite || !dst.exists() {
            let _ = std::fs::copy(from.join(f), dst);
        }
    }
    if let Ok(rd) = std::fs::read_dir(from.join("lists")) {
        let _ = std::fs::create_dir_all(to.join("lists"));
        for e in rd.flatten() {
            let dst = to.join("lists").join(e.file_name());
            if overwrite || !dst.exists() {
                let _ = std::fs::copy(e.path(), dst);
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::sync::atomic::AtomicPtr;

    use windows_sys::core::PWSTR;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    };
    use windows_sys::Win32::System::Services::*;

    use crate::util::to_wide;

    const DISPLAY: &str = "Reeper Firewall";
    const DESCRIPTION: &str =
        "Reeper Firewall and Traffic Management: enforces program, address and domain blocks, speed limits, schedules and block lists, and records per-app data usage from boot.";

    static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

    fn exe_command() -> Result<String, String> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find own path: {e}"))?;
        Ok(format!("\"{}\" --service", exe.to_string_lossy()))
    }

    fn last_error(what: &str) -> String {
        format!("{what} failed (error {})", unsafe { GetLastError() })
    }

    pub fn catch_stop_signal() {}

    // ------------------------------------------------------------ running

    /// Entry point for `reeper --service`: hands control to the service manager.
    pub fn run() -> Result<(), String> {
        crate::store::set_data_dir(crate::store::service_data_dir());
        let mut name = to_wide(NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            return Err(last_error("StartServiceCtrlDispatcher"));
        }
        Ok(())
    }

    fn set_status(state: u32, accepted: u32, wait_hint_ms: u32) {
        let h = STATUS.load(Ordering::SeqCst);
        if h.is_null() {
            return;
        }
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint_ms,
        };
        unsafe { SetServiceStatus(h, &st) };
    }

    pub fn report_running() {
        set_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN,
            0,
        );
    }

    unsafe extern "system" fn handler(
        control: u32,
        _event: u32,
        _data: *mut core::ffi::c_void,
        _ctx: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
                set_status(SERVICE_STOP_PENDING, 0, 10_000);
                STOP.store(true, Ordering::SeqCst);
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let name = to_wide(NAME);
        let h = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null());
        if h.is_null() {
            return;
        }
        STATUS.store(h, Ordering::SeqCst);
        set_status(SERVICE_START_PENDING, 0, 10_000);
        // Never let a panic take the firewall down silently.
        let r = std::panic::catch_unwind(service_body);
        if let Err(e) = r {
            log::error!("service panicked: {e:?}");
        }
        set_status(SERVICE_STOPPED, 0, 0);
    }

    // ------------------------------------------------------------ control

    struct ScHandle(SC_HANDLE);
    impl Drop for ScHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseServiceHandle(self.0) };
            }
        }
    }

    fn open_manager(access: u32) -> Result<ScHandle, String> {
        let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
        if h.is_null() {
            return Err(last_error("OpenSCManager"));
        }
        Ok(ScHandle(h))
    }

    fn open_service(mgr: &ScHandle, access: u32) -> Result<Option<ScHandle>, String> {
        let name = to_wide(NAME);
        let h = unsafe { OpenServiceW(mgr.0, name.as_ptr(), access) };
        if h.is_null() {
            let e = unsafe { GetLastError() };
            if e == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(None);
            }
            return Err(format!("OpenService failed (error {e})"));
        }
        Ok(Some(ScHandle(h)))
    }

    fn query(svc: &ScHandle) -> Result<SERVICE_STATUS_PROCESS, String> {
        let mut st: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed = 0u32;
        let ok = unsafe {
            QueryServiceStatusEx(
                svc.0,
                SC_STATUS_PROCESS_INFO,
                &mut st as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(last_error("QueryServiceStatusEx"));
        }
        Ok(st)
    }

    /// Works without elevation.
    pub fn status() -> Status {
        let mgr = match open_manager(SC_MANAGER_CONNECT) {
            Ok(m) => m,
            Err(e) => return Status::Unknown(e),
        };
        let svc = match open_service(&mgr, SERVICE_QUERY_STATUS) {
            Ok(Some(s)) => s,
            Ok(None) => return Status::NotInstalled,
            Err(e) => return Status::Unknown(e),
        };
        match query(&svc) {
            Ok(st) => match st.dwCurrentState {
                SERVICE_RUNNING => Status::Running(st.dwProcessId),
                SERVICE_START_PENDING => Status::Starting,
                SERVICE_STOP_PENDING => Status::Stopping,
                SERVICE_STOPPED => Status::Stopped,
                _ => Status::Starting,
            },
            Err(e) => Status::Unknown(e),
        }
    }

    /// Register the service (or point an existing registration at this
    /// executable), configure it, start it. Needs administrator rights.
    pub fn install() -> Result<(), String> {
        copy_data(
            &crate::store::user_data_dir(),
            &crate::store::service_data_dir(),
            false,
        );
        let mgr = open_manager(SC_MANAGER_ALL_ACCESS)?;
        let name = to_wide(NAME);
        let display = to_wide(DISPLAY);
        let cmd = to_wide(&exe_command()?);
        // Double-null-terminated list: wait for the filtering engine.
        let mut deps: Vec<u16> = "BFE".encode_utf16().collect();
        deps.extend_from_slice(&[0, 0]);

        let h = unsafe {
            CreateServiceW(
                mgr.0,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                cmd.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                deps.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        let svc = if h.is_null() {
            if unsafe { GetLastError() } != ERROR_SERVICE_EXISTS {
                return Err(last_error("CreateService"));
            }
            let svc = open_service(&mgr, SERVICE_ALL_ACCESS)?.ok_or("service vanished")?;
            let ok = unsafe {
                ChangeServiceConfigW(
                    svc.0,
                    SERVICE_NO_CHANGE,
                    SERVICE_AUTO_START,
                    SERVICE_NO_CHANGE,
                    cmd.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    deps.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    display.as_ptr(),
                )
            };
            if ok == 0 {
                return Err(last_error("ChangeServiceConfig"));
            }
            svc
        } else {
            ScHandle(h)
        };

        let mut desc = to_wide(DESCRIPTION);
        let d = SERVICE_DESCRIPTIONW {
            lpDescription: desc.as_mut_ptr(),
        };
        unsafe {
            ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, &d as *const _ as *const _)
        };

        // Restart 5 s after a crash, as often as needed; counter resets daily.
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
        ];
        let fa = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                &fa as *const _ as *const _,
            )
        };
        let flag: i32 = 1; // restart even on a clean non-zero exit
        unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                &flag as *const _ as *const _,
            )
        };
        let pre = SERVICE_PRESHUTDOWN_INFO {
            dwPreshutdownTimeout: 10_000,
        };
        unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_PRESHUTDOWN_INFO,
                &pre as *const _ as *const _,
            )
        };

        match query(&svc)?.dwCurrentState {
            SERVICE_RUNNING | SERVICE_START_PENDING => Ok(()),
            _ => {
                if unsafe { StartServiceW(svc.0, 0, std::ptr::null()) } == 0 {
                    return Err(last_error("StartService"));
                }
                wait_for(&svc, SERVICE_RUNNING, 20)
            }
        }
    }

    fn wait_for(svc: &ScHandle, state: u32, secs: u32) -> Result<(), String> {
        for _ in 0..secs * 4 {
            if query(svc)?.dwCurrentState == state {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err("the service did not reach the expected state in time".into())
    }

    /// Stop and unregister the service; the user's folder gets the latest data.
    pub fn uninstall() -> Result<(), String> {
        let mgr = open_manager(SC_MANAGER_ALL_ACCESS)?;
        let Some(svc) = open_service(&mgr, SERVICE_ALL_ACCESS)? else {
            return Ok(());
        };
        if query(&svc)?.dwCurrentState != SERVICE_STOPPED {
            let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) };
            wait_for(&svc, SERVICE_STOPPED, 20)?;
        }
        if unsafe { DeleteService(svc.0) } == 0 {
            return Err(last_error("DeleteService"));
        }
        copy_data(
            &crate::store::service_data_dir(),
            &crate::store::user_data_dir(),
            true,
        );
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;
    use crate::util::run_quiet;

    const UNIT: &str = "/etc/systemd/system/reeper.service";
    const DATA: &str = "/var/lib/reeper";

    extern "C" fn on_signal(_sig: libc::c_int) {
        STOP.store(true, Ordering::SeqCst);
    }

    /// SIGTERM / SIGINT ask the service loop to stop.
    pub fn catch_stop_signal() {
        unsafe {
            let handler: extern "C" fn(libc::c_int) = on_signal;
            libc::signal(libc::SIGTERM, handler as usize as libc::sighandler_t);
            libc::signal(libc::SIGINT, handler as usize as libc::sighandler_t);
        }
    }

    pub fn report_running() {}

    /// Entry point for `reeper --service` (what the systemd unit runs).
    pub fn run() -> Result<(), String> {
        if !crate::util::is_admin() {
            return Err("the service must run as root".into());
        }
        crate::store::set_data_dir(std::path::PathBuf::from(DATA));
        catch_stop_signal();
        service_body();
        Ok(())
    }

    pub fn status() -> Status {
        let out = match run_quiet(
            "systemctl",
            &["show", "reeper", "-p", "LoadState", "-p", "ActiveState", "-p", "MainPID"],
        ) {
            Ok(o) => o,
            Err(e) => return Status::Unknown(e),
        };
        let mut load = "";
        let mut active = "";
        let mut pid = 0u32;
        for l in out.lines() {
            if let Some(v) = l.strip_prefix("LoadState=") {
                load = v.trim();
            } else if let Some(v) = l.strip_prefix("ActiveState=") {
                active = v.trim();
            } else if let Some(v) = l.strip_prefix("MainPID=") {
                pid = v.trim().parse().unwrap_or(0);
            }
        }
        if load == "not-found" || load.is_empty() {
            return Status::NotInstalled;
        }
        match active {
            "active" => Status::Running(pid),
            "activating" | "reloading" => Status::Starting,
            "deactivating" => Status::Stopping,
            _ => Status::Stopped,
        }
    }

    /// Write the unit, enable it and start it. Needs root.
    pub fn install() -> Result<(), String> {
        if !crate::util::is_admin() {
            return Err("run as root to install the service".into());
        }
        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot find own path: {e}"))?
            .to_string_lossy()
            .into_owned();
        let unit = format!(
            "[Unit]\nDescription=Reeper Firewall and Traffic Management\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n\n[Service]\nType=simple\nExecStart={exe} --service\nRestart=always\nRestartSec=5\nKillSignal=SIGTERM\nTimeoutStopSec=15\n\n[Install]\nWantedBy=multi-user.target\n"
        );
        std::fs::write(UNIT, unit).map_err(|e| format!("cannot write {UNIT}: {e}"))?;
        let _ = std::fs::create_dir_all(DATA);
        run_quiet("systemctl", &["daemon-reload"])?;
        run_quiet("systemctl", &["enable", "--now", "reeper"])?;
        Ok(())
    }

    pub fn uninstall() -> Result<(), String> {
        if !crate::util::is_admin() {
            return Err("run as root to remove the service".into());
        }
        let _ = run_quiet("systemctl", &["disable", "--now", "reeper"]);
        let _ = std::fs::remove_file(UNIT);
        let _ = run_quiet("systemctl", &["daemon-reload"]);
        let _ = std::fs::remove_file(crate::ipc::SOCKET);
        Ok(())
    }
}
