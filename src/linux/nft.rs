//! nftables ruleset for Reeper. One table, replaced atomically on every change.
//!
//! * `output` / `input`: blocked addresses are rejected / dropped in the
//!   kernel; every other *new* connection goes to a netfilter queue where
//!   `queue.rs` decides by owning program. `bypass` means the packet is
//!   accepted when Reeper is not listening, so a crash never cuts the network.
//! * DNS replies (UDP source port 53) are copied to a third queue so host
//!   names can be learned and blocked domains enforced.
//! * `markout` / `markin`: the mark the queue put on the first packet is saved
//!   on the conntrack entry and restored on later packets, so `tc` can shape
//!   whole connections.

use super::engine::Engine;
use crate::firewall::Target;

pub const TABLE: &str = "inet reeper";
pub const Q_OUT: u16 = 7;
pub const Q_IN: u16 = 8;
pub const Q_DNS: u16 = 9;

pub fn available() -> bool {
    super::engine::has_tool("nft")
}

fn ruleset(e: &Engine) -> String {
    let mut v4: Vec<String> = Vec::new();
    let mut v6: Vec<String> = Vec::new();
    for ip in e.all_ips() {
        if let Some(t) = Target::parse(ip) {
            let s = t.canonical();
            if t.ip.is_ipv4() {
                if !v4.contains(&s) {
                    v4.push(s);
                }
            } else if !v6.contains(&s) {
                v6.push(s);
            }
        }
    }
    let elements = |v: &[String]| {
        if v.is_empty() {
            String::new()
        } else {
            format!("        elements = {{ {} }}\n", v.join(", "))
        }
    };
    let lockdown = if e.lockdown {
        "        ct state new drop\n"
    } else {
        ""
    };
    format!(
        "table {TABLE} {{}}
delete table {TABLE}
table {TABLE} {{
    set blocked4 {{
        type ipv4_addr
        flags interval
        auto-merge
{e4}    }}
    set blocked6 {{
        type ipv6_addr
        flags interval
        auto-merge
{e6}    }}
    chain output {{
        type filter hook output priority filter - 10; policy accept;
        ip daddr @blocked4 reject
        ip6 daddr @blocked6 reject
        oifname \"lo\" accept
{lockdown}        ct state new queue num {Q_OUT} bypass
    }}
    chain input {{
        type filter hook input priority filter - 10; policy accept;
        udp sport 53 queue num {Q_DNS} bypass
        ip saddr @blocked4 drop
        ip6 saddr @blocked6 drop
        iifname \"lo\" accept
{lockdown}        ct state new queue num {Q_IN} bypass
    }}
    chain markout {{
        type filter hook output priority filter - 5; policy accept;
        ct state new meta mark != 0 ct mark set meta mark
        ct mark != 0 meta mark set ct mark
    }}
    chain markin {{
        type filter hook input priority filter - 5; policy accept;
        ct state new meta mark != 0 ct mark set meta mark
    }}
}}
",
        e4 = elements(&v4),
        e6 = elements(&v6),
    )
}

/// Load the ruleset for the given state (atomic replace).
pub fn apply(e: &mut Engine) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;
    let text = ruleset(e);
    let mut child = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("could not start nft: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(text.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|err| format!("nft failed: {err}"))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        let first = msg
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("unknown error");
        return Err(format!("nft rejected the ruleset: {first}"));
    }
    e.table_applied = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_lists_blocked_addresses() {
        let mut e = Engine::default();
        e.user_ips.push("203.0.113.0/24".into());
        e.domain_ips
            .push(("example.com".into(), "2001:db8::1".into()));
        e.lockdown = true;
        let r = ruleset(&e);
        assert!(r.contains("elements = { 203.0.113.0/24 }"));
        assert!(r.contains("elements = { 2001:db8::1 }"));
        assert_eq!(r.matches("ct state new drop").count(), 2);
        assert!(r.contains("queue num 7 bypass"));
    }
}
