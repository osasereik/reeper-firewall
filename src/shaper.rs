//! Upload speed limits, implemented with Windows policy-based QoS.
//!
//! Windows can rate-limit *outbound* traffic per program without a kernel
//! driver through the QoS Packet Scheduler. Policies are managed with the
//! built-in `NetQos` PowerShell module, which we drive from a hidden
//! PowerShell process on a background thread so the UI never stalls.
//! Download (inbound) throttling is not possible from user mode.

use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use crate::store::Limit;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const GLOBAL_POLICY: &str = "Reeper-global";

/// Result of a background QoS operation, consumed by the UI thread.
pub enum Outcome {
    LimitSet {
        path: String,
        name: String,
        up_bytes_per_sec: u64,
    },
    LimitCleared {
        path: String,
    },
    GlobalSet(Option<u64>),
    Reconciled,
    AllRemoved,
    Error(String),
}

pub struct Shaper {
    tx: Sender<Outcome>,
    rx: Receiver<Outcome>,
    pending: usize,
}

impl Default for Shaper {
    fn default() -> Self {
        Self::new()
    }
}

impl Shaper {
    pub fn new() -> Self {
        let (tx, rx) = channel();
        Self { tx, rx, pending: 0 }
    }

    /// Number of operations still running in the background.
    pub fn pending(&self) -> usize {
        self.pending
    }

    /// Drain finished operations.
    pub fn poll(&mut self) -> Vec<Outcome> {
        let mut v = Vec::new();
        while let Ok(o) = self.rx.try_recv() {
            self.pending = self.pending.saturating_sub(1);
            v.push(o);
        }
        v
    }

    fn spawn(&mut self, script: String, on_ok: Outcome) {
        self.pending += 1;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let out = match run_ps(&script) {
                Ok(()) => on_ok,
                Err(e) => Outcome::Error(e),
            };
            let _ = tx.send(out);
        });
    }

    pub fn set_limit(&mut self, path: &str, name: &str, up_bytes_per_sec: u64) {
        let script = format!("{}\n{}", PRELUDE, set_script(path, up_bytes_per_sec));
        self.spawn(
            wrap(&script),
            Outcome::LimitSet {
                path: path.to_string(),
                name: name.to_string(),
                up_bytes_per_sec,
            },
        );
    }

    pub fn clear_limit(&mut self, path: &str) {
        let script = format!("{}\n{}", PRELUDE, remove_script(&policy_name(path)));
        self.spawn(
            wrap(&script),
            Outcome::LimitCleared {
                path: path.to_string(),
            },
        );
    }

    pub fn set_global(&mut self, up_bytes_per_sec: Option<u64>) {
        let body = match up_bytes_per_sec {
            Some(b) => format!(
                "{}\nNew-NetQosPolicy -Name '{GLOBAL_POLICY}' -Default -ThrottleRateActionBitsPerSecond {} -Confirm:$false | Out-Null",
                remove_script(GLOBAL_POLICY),
                b.saturating_mul(8).max(8)
            ),
            None => remove_script(GLOBAL_POLICY),
        };
        let script = format!("{PRELUDE}\n{body}");
        self.spawn(wrap(&script), Outcome::GlobalSet(up_bytes_per_sec));
    }

    /// Re-create every saved policy (run once at startup, when elevated).
    pub fn reconcile(&mut self, limits: &[Limit], global: Option<u64>) {
        if limits.is_empty() && global.is_none() {
            return;
        }
        let mut script = String::from(PRELUDE);
        for l in limits.iter().filter(|l| l.up_bytes_per_sec > 0) {
            script.push('\n');
            script.push_str(&set_script(&l.path, l.up_bytes_per_sec));
        }
        if let Some(b) = global {
            script.push('\n');
            script.push_str(&remove_script(GLOBAL_POLICY));
            script.push_str(&format!(
                "\nNew-NetQosPolicy -Name '{GLOBAL_POLICY}' -Default -ThrottleRateActionBitsPerSecond {} -Confirm:$false | Out-Null",
                b.saturating_mul(8).max(8)
            ));
        }
        self.spawn(wrap(&script), Outcome::Reconciled);
    }

    /// Delete every Reeper QoS policy.
    pub fn remove_all(&mut self) {
        let script = format!(
            "{PRELUDE}\nGet-NetQosPolicy -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like 'Reeper*' -or $_.Name -like 'HyNetFlex*' }} | Remove-NetQosPolicy -Confirm:$false"
        );
        self.spawn(wrap(&script), Outcome::AllRemoved);
    }
}

const PRELUDE: &str = "$ErrorActionPreference = 'Stop'\nImport-Module NetQos -ErrorAction Stop";

fn wrap(body: &str) -> String {
    format!(
        "try {{\n{body}\n}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}\nexit 0"
    )
}

fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// Stable policy name for a program path: readable prefix plus a hash so two
/// programs with the same file name do not collide.
pub fn policy_name(path: &str) -> String {
    let lower = path.to_lowercase();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in lower.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let file = crate::util::file_name_of(path);
    let file: String = file
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .take(40)
        .collect();
    format!("Reeper-{file}-{:08x}", (h >> 32) as u32 ^ h as u32)
}

fn remove_script(name: &str) -> String {
    format!(
        "Remove-NetQosPolicy -Name '{}' -Confirm:$false -ErrorAction SilentlyContinue",
        ps_quote(name)
    )
}

fn set_script(path: &str, up_bytes_per_sec: u64) -> String {
    let name = policy_name(path);
    let bits = up_bytes_per_sec.saturating_mul(8).max(8);
    format!(
        "{}\nNew-NetQosPolicy -Name '{}' -AppPathNameMatchCondition '{}' -ThrottleRateActionBitsPerSecond {bits} -Confirm:$false | Out-Null",
        remove_script(&name),
        ps_quote(&name),
        ps_quote(path)
    )
}

fn run_ps(script: &str) -> Result<(), String> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("could not start PowerShell: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let msg = stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("unknown error")
        .to_string();
    let msg = if msg.contains("Access is denied") || msg.contains("not available to the client") {
        "Access is denied: speed limits need Reeper to run as administrator.".to_string()
    } else {
        msg
    };
    Err(format!("QoS policy failed: {msg}"))
}
