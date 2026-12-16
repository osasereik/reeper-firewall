//! Small helpers: byte formatting, date, privilege check and relaunch,
//! plus the few words of UI text that differ between Windows and Linux.

use std::process::Command;

pub fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn fmt_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec < 1.0 {
        "0 B/s".to_string()
    } else {
        format!("{}/s", fmt_bytes(bytes_per_sec as u64))
    }
}

/// Human-readable cap, e.g. "500 KB/s".
pub fn fmt_limit(b: u64) -> String {
    fmt_rate(b as f64)
}

/// Both caps in one short string, e.g. "↑500 KB/s ↓2 MB/s".
pub fn fmt_limits(up: u64, down: u64) -> String {
    let mut parts = Vec::new();
    if up > 0 {
        parts.push(format!("↑{}", fmt_limit(up)));
    }
    if down > 0 {
        parts.push(format!("↓{}", fmt_limit(down)));
    }
    parts.join(" ")
}

pub fn fmt_ago(secs: u64) -> String {
    if secs < 5 {
        "now".into()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else {
        format!("{}h ago", secs / 3600)
    }
}

/// Key under which a program is tracked: its path, lower-cased on Windows
/// (case-insensitive file system) and as-is on Linux.
pub fn app_key(path: &str) -> String {
    if cfg!(windows) {
        path.to_lowercase()
    } else {
        path.to_string()
    }
}

/// A command that runs without flashing a console window.
pub fn hidden_command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

/// Run a command to completion. Returns stdout, or the first error line on failure.
#[cfg_attr(windows, allow(dead_code))]
pub fn run_quiet(program: &str, args: &[&str]) -> Result<String, String> {
    let out = hidden_command(program)
        .args(args)
        .output()
        .map_err(|e| format!("could not start {program}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let msg = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("unknown error");
    Err(format!(
        "{program} {}: {msg}",
        args.first().copied().unwrap_or("")
    ))
}

/// Local wall-clock time, enough for schedules and time stamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    /// 1 = Monday … 7 = Sunday.
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl LocalTime {
    pub fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// `YYYY-MM-DD HH:MM:SS`.
    pub fn stamp(&self) -> String {
        format!(
            "{} {:02}:{:02}:{:02}",
            self.date(),
            self.hour,
            self.minute,
            self.second
        )
    }

    /// Minutes since midnight.
    pub fn minutes(&self) -> u16 {
        self.hour as u16 * 60 + self.minute as u16
    }

    /// First day of this month, `YYYY-MM-01`.
    pub fn month_start(&self) -> String {
        format!("{:04}-{:02}-01", self.year, self.month)
    }
}

/// `YYYY-MM-DD HH:MM:SS` for logs and alerts.
pub fn now_string() -> String {
    now_local().stamp()
}

/// Seconds since the Unix epoch.
pub fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `HH:MM` from minutes since midnight.
pub fn fmt_hm(minutes: u16) -> String {
    format!("{:02}:{:02}", (minutes / 60) % 24, minutes % 60)
}

/// True for programs that ship with the operating system.
pub fn is_system_path(path: &str) -> bool {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let p = path.to_lowercase();
        p.starts_with(&root.to_lowercase())
    }
    #[cfg(not(windows))]
    {
        path.starts_with("/usr/lib/systemd")
            || path.starts_with("/usr/libexec")
            || path.starts_with("/usr/sbin")
    }
}

/// Reeper's icon as RGBA pixels (a shield with a bar), used for the window
/// and the tray. Drawn by hand so no image files or crates are needed.
pub fn icon_rgba(size: u32) -> Vec<u8> {
    let n = size as i32;
    let mut px = vec![0u8; (size * size * 4) as usize];
    let cx = (n - 1) as f32 / 2.0;
    for y in 0..n {
        for x in 0..n {
            let fx = x as f32;
            let fy = y as f32;
            // Shield: a rounded top, straight sides, a point at the bottom.
            let half_w = if fy < n as f32 * 0.55 {
                n as f32 * 0.44
            } else {
                n as f32 * 0.44 * (1.0 - (fy - n as f32 * 0.55) / (n as f32 * 0.45)).max(0.0)
            };
            let top = n as f32 * 0.06;
            let inside = fy >= top && fy < n as f32 * 0.98 && (fx - cx).abs() <= half_w;
            if !inside {
                continue;
            }
            let edge = (fx - cx).abs() > half_w - n as f32 * 0.08 || fy < top + n as f32 * 0.08;
            let band = fy > n as f32 * 0.42 && fy < n as f32 * 0.58 && (fx - cx).abs() < half_w - n as f32 * 0.12;
            let (r, g, b) = if edge {
                (30, 110, 70)
            } else if band {
                (240, 190, 60)
            } else {
                (70, 190, 120)
            };
            let i = ((y * n + x) * 4) as usize;
            px[i] = r;
            px[i + 1] = g;
            px[i + 2] = b;
            px[i + 3] = 255;
        }
    }
    px
}

/// Show a desktop notification outside the window (Linux: notify-send;
/// Windows uses the tray balloon instead, see `tray`).
#[cfg(not(windows))]
pub fn desktop_notify(title: &str, body: &str) {
    let _ = hidden_command("notify-send")
        .args(["-a", "Reeper", "-i", "security-high", title, body])
        .spawn();
}

/// UI wording that depends on the platform.
pub mod text {
    #[cfg(windows)]
    pub const ADMIN: &str = "Administrator";
    #[cfg(not(windows))]
    pub const ADMIN: &str = "Root";
    #[cfg(windows)]
    pub const ADMIN_LC: &str = "administrator";
    #[cfg(not(windows))]
    pub const ADMIN_LC: &str = "root";

    #[cfg(windows)]
    pub const NOT_ELEVATED: &str = "Not elevated: blocking and usage need admin";
    #[cfg(not(windows))]
    pub const NOT_ELEVATED: &str = "Not root: blocking and usage need root (pkexec)";

    #[cfg(windows)]
    pub const ADDRESS_NOTE: &str = "An address block stops every program talking to that IP or range (e.g. 203.0.113.0/24). A domain block resolves the name now, blocks those addresses, adds a hosts-file entry, and keeps blocking any new address Windows resolves for the domain or its subdomains.";
    #[cfg(not(windows))]
    pub const ADDRESS_NOTE: &str = "An address block stops every program talking to that IP or range (e.g. 203.0.113.0/24). A domain block resolves the name now, blocks those addresses, adds an /etc/hosts entry, and keeps blocking any new address a DNS reply carries for the domain or its subdomains.";

    #[cfg(windows)]
    pub const PROGRAM_NOTE: &str = "Blocked programs cannot open any inbound or outbound connection. Rules live in the Windows Filtering Platform and survive reboots.";
    #[cfg(not(windows))]
    pub const PROGRAM_NOTE: &str = "Blocked programs cannot open any inbound or outbound connection. Reeper checks every new connection through a netfilter queue, so program blocks apply only while Reeper runs; address blocks and lockdown stay in nftables until reboot.";

    #[cfg(windows)]
    pub const LIMITS_NOTE: &str = "Upload caps use Windows policy-based QoS. Download caps hold back a program's incoming packets whenever it runs over budget, which keeps the average near the limit but is less smooth. Limits persist until removed here.";
    #[cfg(not(windows))]
    pub const LIMITS_NOTE: &str = "Upload and download caps are tc HTB classes picked by connection mark; downloads are shaped on an IFB device. Existing connections are re-marked within a second when conntrack-tools is installed. Reeper re-applies limits each time it starts.";

    #[cfg(windows)]
    pub const SERVICE_NOTE: &str = "The background service runs as SYSTEM from the moment Windows boots, before any sign-in and before the network comes up, and keeps enforcing rules, speed limits and usage accounting when this window is closed. Windows restarts it if it crashes. With the service installed this window needs no administrator prompt.";
    #[cfg(not(windows))]
    pub const SERVICE_NOTE: &str = "The background service is a systemd unit that runs as root from early boot, before the network comes up, and keeps enforcing rules, speed limits and usage accounting when this window is closed. systemd restarts it if it crashes. With the service installed this window needs no root prompt.";

    #[cfg(windows)]
    pub const AUTOSTART_NOTE: &str = "Without the service, startup uses a scheduled task that runs at sign-in with administrator rights (no UAC prompt) and restarts Reeper if it crashes. With the service, it is a plain per-user startup entry that opens the window. Launching Reeper while it is already running brings the existing window back.";
    #[cfg(not(windows))]
    pub const AUTOSTART_NOTE: &str = "Startup adds a desktop autostart entry plus a polkit policy so Reeper can start as root without a password prompt; the launcher restarts it if it crashes. Launching Reeper while it is already running brings the existing window back.";

    pub const ASK_NOTE: &str = "With Ask mode on, a program Reeper has never seen before is blocked the moment it first reaches the network (within about a second; its very first packets may get through), and you are asked whether to allow or block it, once or permanently. Programs you already use are allowed when you switch it on.";
    pub const ALERTS_NOTE: &str = "Alerts appear on the Alerts tab and, on Windows, as tray notifications when the window is hidden.";
    pub const CAPS_NOTE: &str = "Caps compare the bytes Reeper has counted today or this month against the limit. When one is reached you get an alert, and optionally Reeper turns lockdown on until the next day or month (or until you turn it off).";
    pub const PROFILES_NOTE: &str = "A profile applies while you are on one of its networks (Wi-Fi name or adapter name): extra program blocks, lockdown, PC-wide speed limits and a daily data cap. Leave the network list empty for a profile you only pick by hand.";
    pub const SCHEDULES_NOTE: &str = "A schedule blocks programs (or turns lockdown on) during a time window on chosen days. End times earlier than the start run past midnight.";
    pub const LISTS_NOTE: &str = "Subscribed lists are downloaded daily and their domains are written to the hosts file, so every program using the system resolver gets no answer for them. Programs with their own DNS over HTTPS (some browsers) bypass this; the Destinations tab still shows them.";
    pub const HARDEN_NOTE: &str = "By default anyone signed in to this PC can change rules through the Reeper window. With this on, only administrators can: the window asks for elevation before it connects.";
    #[cfg(windows)]
    pub const TRAY_NOTE: &str = "With the tray icon on, closing the window hides it to the tray (while Keep running is on) and the icon's tooltip shows live speeds. Right-click it for lockdown, Ask mode and Quit.";
    pub const INBOUND_NOTE: &str = "Programs listening on a port can accept connections from outside. \"Reachable from network\" means the socket is bound to every address or to a LAN address; whether anyone can actually reach it also depends on your router and Windows Firewall.";

    #[cfg(windows)]
    pub const UP_DIALOG_NOTE: &str = "Upload caps use Windows policy-based QoS and are precise.";
    #[cfg(not(windows))]
    pub const UP_DIALOG_NOTE: &str =
        "Upload caps are enforced by the kernel traffic shaper (tc) and are precise.";

    #[cfg(windows)]
    pub const DOWN_DIALOG_NOTE: &str = "Download caps work by briefly holding back the program's incoming packets whenever it exceeds its budget, so the sender slows down. The average lands near the limit but is less smooth; video calls and games may stutter under a tight cap.";
    #[cfg(not(windows))]
    pub const DOWN_DIALOG_NOTE: &str = "Download caps shape incoming packets on an IFB device, so the sender slows down through normal TCP flow control. Bursty UDP traffic can still exceed the cap briefly.";
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};

    /// Null-terminated UTF-16 buffer for Win32 calls.
    pub fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Local date as `YYYY-MM-DD`.
    pub fn today() -> String {
        let mut st = unsafe { std::mem::zeroed() };
        unsafe { GetLocalTime(&mut st) };
        let st: windows_sys::Win32::Foundation::SYSTEMTIME = st;
        format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay)
    }

    pub fn is_admin() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    pub fn now_local() -> super::LocalTime {
        let mut st = unsafe { std::mem::zeroed() };
        unsafe { GetLocalTime(&mut st) };
        let st: windows_sys::Win32::Foundation::SYSTEMTIME = st;
        super::LocalTime {
            year: st.wYear,
            month: st.wMonth as u8,
            day: st.wDay as u8,
            weekday: if st.wDayOfWeek == 0 { 7 } else { st.wDayOfWeek as u8 },
            hour: st.wHour as u8,
            minute: st.wMinute as u8,
            second: st.wSecond as u8,
        }
    }

    /// Run this executable elevated with `args`, wait for it, and return its
    /// exit code. `Err` when the UAC prompt was declined or the launch failed.
    pub fn run_elevated_wait(args: &[&str]) -> Result<u32, String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, WaitForSingleObject, INFINITE,
        };
        use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS};
        let exe = std::env::current_exe().map_err(|e| format!("cannot find own path: {e}"))?;
        let verb = to_wide("runas");
        let file = to_wide(&exe.to_string_lossy());
        let params = to_wide(&args.join(" "));
        let mut info: windows_sys::Win32::UI::Shell::SHELLEXECUTEINFOW =
            unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of_val(&info) as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = 0; // SW_HIDE
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 || info.hProcess.is_null() {
            return Err("the administrator prompt was declined".into());
        }
        unsafe { WaitForSingleObject(info.hProcess, INFINITE) };
        let mut code: u32 = 1;
        unsafe {
            GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hProcess);
        }
        Ok(code)
    }

    /// Re-launch this executable through UAC ("runas"). Returns true if the new
    /// elevated process was started, false if the user declined or it failed.
    pub fn relaunch_elevated(extra_args: &[&str]) -> bool {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => return false,
        };
        let verb = to_wide("runas");
        let file = to_wide(&exe.to_string_lossy());
        let params = to_wide(&extra_args.join(" "));
        let r = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        (r as usize) > 32
    }
}

#[cfg(target_os = "linux")]
mod platform {
    /// Local date as `YYYY-MM-DD`.
    pub fn today() -> String {
        let now = unsafe { libc::time(std::ptr::null_mut()) };
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        unsafe { libc::localtime_r(&now, &mut tm) };
        format!(
            "{:04}-{:02}-{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday
        )
    }

    pub fn is_admin() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    pub fn now_local() -> super::LocalTime {
        let now = unsafe { libc::time(std::ptr::null_mut()) };
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        unsafe { libc::localtime_r(&now, &mut tm) };
        super::LocalTime {
            year: (tm.tm_year + 1900) as u16,
            month: (tm.tm_mon + 1) as u8,
            day: tm.tm_mday as u8,
            weekday: if tm.tm_wday == 0 { 7 } else { tm.tm_wday as u8 },
            hour: tm.tm_hour as u8,
            minute: tm.tm_min as u8,
            second: tm.tm_sec as u8,
        }
    }

    /// Run this executable as root through pkexec with `args`, wait, and
    /// return its exit code. `Err` when the prompt was dismissed or refused.
    pub fn run_elevated_wait(args: &[&str]) -> Result<u32, String> {
        match relaunch_elevated_status(args) {
            None => Err("pkexec is not available".into()),
            Some(126) | Some(127) => Err("the authentication prompt was declined".into()),
            Some(code) => Ok(code as u32),
        }
    }

    /// Environment a root instance needs to open a window on the user's session.
    pub fn session_env() -> Vec<(String, String)> {
        [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "XDG_SESSION_TYPE",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_CURRENT_DESKTOP",
            "LANG",
        ]
        .iter()
        .filter_map(|v| std::env::var(v).ok().map(|val| (v.to_string(), val)))
        .collect()
    }

    /// Run this executable as root through `pkexec` and wait for it. The
    /// display environment travels as `--env` arguments (pkexec scrubs the
    /// environment) and is applied by `main` before the window opens.
    /// Returns the exit code: 126 = prompt dismissed, 127 = not authorised.
    pub fn relaunch_elevated_status(extra_args: &[&str]) -> Option<i32> {
        let exe = std::env::current_exe().ok()?;
        let mut cmd = std::process::Command::new("pkexec");
        cmd.arg(exe);
        for (k, v) in session_env() {
            cmd.arg("--env").arg(format!("{k}={v}"));
        }
        cmd.args(extra_args);
        cmd.status().ok().and_then(|s| s.code())
    }

    /// Returns false only when the prompt was dismissed or refused, so the
    /// caller can fall back to view-only.
    pub fn relaunch_elevated(extra_args: &[&str]) -> bool {
        !matches!(
            relaunch_elevated_status(extra_args),
            None | Some(126) | Some(127)
        )
    }
}

pub use platform::*;

/// True for addresses worth a reverse-DNS lookup / showing as "where traffic goes".
pub fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64/10
        }
        std::net::IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

pub fn file_name_of(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string())
}
