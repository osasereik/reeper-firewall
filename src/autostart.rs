//! Start Reeper at sign-in with full rights, and bring it back after a crash.
//!
//! Windows: a scheduled task (logon trigger, highest run level, restart on
//! failure), so there is no UAC prompt at sign-in.
//! Linux: a desktop autostart entry that runs `reeper --autostart`, a small
//! launcher that starts the root instance through pkexec and restarts it if
//! it dies; a polkit policy lets the active user do that without a password.

pub use platform::{disable, enable};
#[cfg(windows)]
pub use platform::{disable_user, enable_user};

/// Linux has no service mode yet; the per-user variants fall back to the
/// normal autostart entry.
#[cfg(not(windows))]
pub fn enable_user() -> Result<(), String> {
    enable()
}

#[cfg(not(windows))]
pub fn disable_user() -> Result<(), String> {
    disable()
}

#[cfg(windows)]
mod platform {
    use crate::util::run_quiet;

    const TASK: &str = "Reeper Firewall";

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    fn task_xml(exe: &str, user: &str) -> String {
        let exe = xml_escape(exe);
        let user = xml_escape(user);
        format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts Reeper Firewall and Traffic Management at sign-in and keeps it running.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--minimized</Arguments>
    </Exec>
  </Actions>
</Task>
"#
        )
    }

    pub fn enable() -> Result<(), String> {
        // Only one kind of startup entry at a time.
        let _ = remove_user_entry();
        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot find own path: {e}"))?
            .to_string_lossy()
            .into_owned();
        let domain = std::env::var("USERDOMAIN")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| ".".into());
        let user = std::env::var("USERNAME").map_err(|_| "cannot tell the user name")?;
        let xml = task_xml(&exe, &format!("{domain}\\{user}"));
        // schtasks wants Unicode XML: UTF-16LE with a byte-order mark.
        let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
        for u in xml.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let path = crate::store::data_file("autostart-task.xml");
        std::fs::write(&path, bytes).map_err(|e| format!("cannot write task file: {e}"))?;
        run_quiet(
            "schtasks",
            &[
                "/Create",
                "/TN",
                TASK,
                "/XML",
                &path.to_string_lossy(),
                "/F",
            ],
        )
        .map(|_| ())
        .map_err(|e| {
            if e.contains("Access is denied") {
                "Access is denied: run Reeper as administrator to change startup.".to_string()
            } else {
                e
            }
        })
    }

    pub fn disable() -> Result<(), String> {
        match run_quiet("schtasks", &["/Delete", "/TN", TASK, "/F"]) {
            Ok(_) => Ok(()),
            Err(e) if e.contains("cannot find") || e.contains("does not exist") => Ok(()),
            Err(e) => Err(e),
        }
    }

    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

    /// Per-user startup entry, no administrator rights needed: opens the
    /// window at sign-in while the background service does the real work.
    pub fn enable_user() -> Result<(), String> {
        // Only one kind of startup entry at a time (may fail without admin).
        let _ = disable();
        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot find own path: {e}"))?
            .to_string_lossy()
            .into_owned();
        run_quiet(
            "reg",
            &[
                "add",
                RUN_KEY,
                "/v",
                "Reeper",
                "/t",
                "REG_SZ",
                "/d",
                &format!("\"{exe}\" --minimized"),
                "/f",
            ],
        )
        .map(|_| ())
    }

    fn remove_user_entry() -> Result<(), String> {
        match run_quiet("reg", &["delete", RUN_KEY, "/v", "Reeper", "/f"]) {
            Ok(_) => Ok(()),
            Err(e) if e.to_lowercase().contains("unable to find") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn disable_user() -> Result<(), String> {
        remove_user_entry()?;
        // Best effort: an elevated task left over from before the service.
        let _ = disable();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::CStr;
    use std::path::{Path, PathBuf};

    const POLICY: &str = "/usr/share/polkit-1/actions/com.reeper.firewall.policy";

    /// The desktop user Reeper was started for: the one behind pkexec / sudo
    /// when running as root, otherwise the current user.
    fn desktop_user() -> Result<(u32, u32, PathBuf), String> {
        let uid: u32 = std::env::var("PKEXEC_UID")
            .or_else(|_| std::env::var("SUDO_UID"))
            .ok()
            .and_then(|u| u.parse().ok())
            .unwrap_or_else(|| unsafe { libc::getuid() });
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buf = vec![0u8; 16384];
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let r = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut out,
            )
        };
        if r != 0 || out.is_null() {
            return Err(format!("cannot look up user {uid}"));
        }
        let home = unsafe { CStr::from_ptr(pwd.pw_dir) }
            .to_string_lossy()
            .into_owned();
        Ok((uid, pwd.pw_gid, PathBuf::from(home)))
    }

    fn chown(p: &Path, uid: u32, gid: u32) {
        if let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) {
            unsafe { libc::chown(c.as_ptr(), uid, gid) };
        }
    }

    fn desktop_file(home: &Path) -> PathBuf {
        home.join(".config")
            .join("autostart")
            .join("reeper.desktop")
    }

    fn policy_xml(exe: &str) -> String {
        let exe = exe.replace('&', "&amp;").replace('<', "&lt;");
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Reeper</vendor>
  <action id="com.reeper.firewall.run">
    <description>Run Reeper Firewall and Traffic Management</description>
    <message>Authentication is required to run Reeper with root rights</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>yes</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{exe}</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
"#
        )
    }

    pub fn enable() -> Result<(), String> {
        if !crate::util::is_admin() {
            return Err("run Reeper as root to change startup".into());
        }
        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot find own path: {e}"))?
            .to_string_lossy()
            .into_owned();
        let (uid, gid, home) = desktop_user()?;
        std::fs::write(POLICY, policy_xml(&exe))
            .map_err(|e| format!("cannot write polkit policy: {e}"))?;
        let desktop = desktop_file(&home);
        let dir = desktop.parent().unwrap();
        let config = dir.parent().unwrap();
        let had_config = config.exists();
        let had_dir = dir.exists();
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        if !had_config {
            chown(config, uid, gid);
        }
        if !had_dir {
            chown(dir, uid, gid);
        }
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=Reeper Firewall and Traffic Management\nComment=Firewall, traffic monitor and speed limits\nExec={exe} --autostart\nIcon=security-high\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
        );
        std::fs::write(&desktop, entry)
            .map_err(|e| format!("cannot write autostart entry: {e}"))?;
        chown(&desktop, uid, gid);
        Ok(())
    }

    pub fn disable() -> Result<(), String> {
        let (_, _, home) = desktop_user()?;
        let _ = std::fs::remove_file(desktop_file(&home));
        if Path::new(POLICY).exists() {
            std::fs::remove_file(POLICY)
                .map_err(|e| format!("cannot remove polkit policy: {e}"))?;
        }
        Ok(())
    }
}
