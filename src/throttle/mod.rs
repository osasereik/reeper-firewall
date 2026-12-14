//! Download speed limits. Windows has no inbound shaper, so `windows.rs`
//! pulses a WFP block from a token bucket fed by ETW. Linux shapes ingress
//! properly with `tc` on an IFB device (`linux.rs`).

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{note_inbound, Throttle};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Throttle;
