//! Upload speed limits. Windows uses policy-based QoS (`windows.rs`); Linux
//! uses `tc` HTB classes selected by packet marks (`linux.rs`). Both run their
//! work on background threads and report back through `Outcome`.

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Shaper;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Shaper;

/// Result of a background shaping operation, consumed by the UI thread.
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
