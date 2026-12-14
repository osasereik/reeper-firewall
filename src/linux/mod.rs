//! Linux engine: nftables rules, a netfilter packet queue that asks Reeper
//! who owns each new connection, conntrack accounting for per-program byte
//! counts, and `tc` traffic shaping keyed by connection marks.
//!
//! Everything here needs root. The modules share one `Engine` state.

pub mod conntrack;
pub mod dnsparse;
pub mod enforce;
pub mod engine;
pub mod nft;
pub mod procfs;
pub mod queue;
pub mod tc;
