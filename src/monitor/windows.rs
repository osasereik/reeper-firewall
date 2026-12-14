//! Per-process traffic accounting using ETW (Microsoft-Windows-Kernel-Network)
//! plus host-name learning from Microsoft-Windows-DNS-Client events.
//!
//! Requires administrator rights. No driver is installed.

use std::net::IpAddr;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::trace::{stop_trace_by_name, UserTrace};
use ferrisetw::{EventRecord, SchemaLocator};
use parking_lot::Mutex;

use super::procs::ProcCache;
use super::NetEvent;

pub const TRACE_NAME: &str = "Reeper-Network";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";

// Kernel-Network event ids: TCPv4 send/recv, TCPv6 send/recv, UDPv4 send/recv, UDPv6 send/recv.
const EV_SEND: [u16; 4] = [10, 26, 42, 58];
const EV_RECV: [u16; 4] = [11, 27, 43, 59];
const EV_DNS_RESULT: u16 = 3008;

static TRACE: OnceLock<Mutex<Option<UserTrace>>> = OnceLock::new();

/// Stop the ETW session so no orphan session is left running.
pub fn stop() {
    if let Some(m) = TRACE.get() {
        if let Some(t) = m.lock().take() {
            let _ = t.stop();
        }
    }
    let _ = stop_trace_by_name(TRACE_NAME);
}

pub fn start(tx: Sender<NetEvent>) -> Result<(), String> {
    // A previous crashed run may have left the session behind.
    let _ = stop_trace_by_name(TRACE_NAME);

    let cache = Arc::new(Mutex::new(ProcCache::new(Duration::from_secs(20))));
    let tx_net = tx.clone();
    let net = Provider::by_guid(KERNEL_NETWORK)
        .add_filter(EventFilter::ByEventIds(
            EV_SEND.iter().chain(EV_RECV.iter()).copied().collect(),
        ))
        .add_callback(move |rec: &EventRecord, loc: &SchemaLocator| {
            let id = rec.event_id();
            let outbound = if EV_SEND.contains(&id) {
                true
            } else if EV_RECV.contains(&id) {
                false
            } else {
                return;
            };
            let schema = match loc.event_schema(rec) {
                Ok(s) => s,
                Err(_) => return,
            };
            let p = Parser::create(rec, &schema);
            let pid: u32 = p.try_parse("PID").unwrap_or(0);
            let size: u32 = p.try_parse("size").unwrap_or(0);
            if size == 0 {
                return;
            }
            let daddr: IpAddr = match p.try_parse("daddr") {
                Ok(a) => a,
                Err(_) => return,
            };
            let saddr: IpAddr = p.try_parse("saddr").unwrap_or(daddr);
            let proc = cache.lock().get(pid);
            if !outbound {
                crate::throttle::note_inbound(&proc.key, size as u64);
            }
            let _ = tx_net.send(NetEvent::Traffic {
                proc,
                bytes: size as u64,
                outbound,
                daddr,
                saddr,
            });
        })
        .build();

    let tx_dns = tx;
    let dns = Provider::by_guid(DNS_CLIENT)
        .add_filter(EventFilter::ByEventIds(vec![EV_DNS_RESULT]))
        .add_callback(move |rec: &EventRecord, loc: &SchemaLocator| {
            if rec.event_id() != EV_DNS_RESULT {
                return;
            }
            let schema = match loc.event_schema(rec) {
                Ok(s) => s,
                Err(_) => return,
            };
            let p = Parser::create(rec, &schema);
            let name: String = match p.try_parse("QueryName") {
                Ok(n) => n,
                Err(_) => return,
            };
            let results: String = p.try_parse("QueryResults").unwrap_or_default();
            let name = name.trim_end_matches('.').to_string();
            if name.is_empty() {
                return;
            }
            for tok in results.split(';') {
                let t = tok.trim();
                if t.is_empty() || t.starts_with("type:") {
                    continue;
                }
                let t = t.strip_prefix("::ffff:").unwrap_or(t);
                if let Ok(ip) = t.parse::<IpAddr>() {
                    let _ = tx_dns.send(NetEvent::Dns {
                        ip,
                        name: name.clone(),
                    });
                }
            }
        })
        .build();

    let trace = UserTrace::new()
        .named(TRACE_NAME.to_string())
        .enable(net)
        .enable(dns)
        .start_and_process()
        .map_err(|e| format!("{e:?}"))?;
    let _ = TRACE.set(Mutex::new(Some(trace)));
    Ok(())
}
