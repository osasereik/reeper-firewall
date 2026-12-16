//! Subscribed domain block lists: download (with curl, which both Windows
//! and Linux ship), parse hosts / plain / adblock formats, cache on disk and
//! write a marked section into the hosts file.

use std::collections::HashSet;
use std::path::PathBuf;

/// Lists offered in the UI: (name, URL).
pub const PRESETS: [(&str, &str); 4] = [
    (
        "StevenBlack unified (ads + malware)",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    ),
    (
        "HaGeZi Pro mini (ads, tracking, malware)",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/pro.mini.txt",
    ),
    (
        "URLhaus malware sites",
        "https://urlhaus.abuse.ch/downloads/hostfile/",
    ),
    ("OISD small", "https://small.oisd.nl/"),
];

/// Download a list and parse it. Runs on a worker thread.
pub struct Fetched {
    pub name: String,
    pub domains: Vec<String>,
    pub error: Option<String>,
}

fn slug(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    s.trim_matches('-').to_string()
}

pub fn cache_path(name: &str) -> PathBuf {
    crate::store::lists_dir().join(format!("{}.txt", slug(name)))
}

pub fn load_cached(name: &str) -> Vec<String> {
    std::fs::read_to_string(cache_path(name))
        .map(|s| s.lines().map(|l| l.to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

pub fn save_cache(name: &str, domains: &[String]) {
    let _ = std::fs::write(cache_path(name), domains.join("\n"));
}

pub fn remove_cache(name: &str) {
    let _ = std::fs::remove_file(cache_path(name));
}

/// Names that hosts files carry but that must never be blocked.
fn skip(d: &str) -> bool {
    matches!(
        d,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
            | "0.0.0.0"
    ) || !d.contains('.')
}

fn valid(d: &str) -> bool {
    !d.is_empty()
        && d.len() < 254
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        && !d.starts_with('.')
        && !d.ends_with('.')
        && d.parse::<std::net::IpAddr>().is_err()
}

/// Accepts "0.0.0.0 host", "127.0.0.1 host", plain "host" and "||host^".
pub fn parse(text: &str) -> Vec<String> {
    let mut set: HashSet<String> = HashSet::new();
    for raw in text.lines() {
        let line = raw.split(['#', '!']).next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') || line.starts_with('@') {
            continue;
        }
        let mut cand: Vec<&str> = Vec::new();
        if let Some(rest) = line.strip_prefix("||") {
            cand.push(rest.split(['^', '/', '$']).next().unwrap_or(""));
        } else {
            let mut parts = line.split_whitespace();
            let first = parts.next().unwrap_or("");
            if first.parse::<std::net::IpAddr>().is_ok() {
                // hosts format: the rest are names
                cand.extend(parts);
            } else {
                let first = first.strip_prefix("*.").unwrap_or(first);
                if !first.contains('/') && !first.contains('*') {
                    cand.push(first);
                }
            }
        }
        for c in cand {
            let d = c.trim().trim_start_matches("*.").to_lowercase();
            if valid(&d) && !skip(&d) {
                set.insert(d);
            }
        }
    }
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort();
    v
}

pub fn fetch(name: &str, url: &str) -> Fetched {
    let tmp = crate::store::lists_dir().join(format!("{}.download", slug(name)));
    let _ = std::fs::remove_file(&tmp);
    let r = crate::util::hidden_command("curl")
        .args([
            "-L",
            "-sS",
            "--fail",
            "--max-time",
            "120",
            "-A",
            "Reeper-Firewall",
            "-o",
            &tmp.to_string_lossy(),
            url,
        ])
        .output();
    let out = match r {
        Ok(o) => o,
        Err(e) => {
            return Fetched {
                name: name.into(),
                domains: Vec::new(),
                error: Some(format!("curl could not start: {e}")),
            }
        }
    };
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        let msg = msg.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("download failed");
        let _ = std::fs::remove_file(&tmp);
        return Fetched {
            name: name.into(),
            domains: Vec::new(),
            error: Some(msg.to_string()),
        };
    }
    let text = std::fs::read_to_string(&tmp).unwrap_or_default();
    let _ = std::fs::remove_file(&tmp);
    let domains = parse(&text);
    if domains.is_empty() {
        return Fetched {
            name: name.into(),
            domains,
            error: Some("the file contained no domain names".into()),
        };
    }
    Fetched {
        name: name.into(),
        domains,
        error: None,
    }
}

const BEGIN: &str = "# Reeper lists begin";
const END: &str = "# Reeper lists end";
#[cfg(windows)]
const EOL: &str = "\r\n";
#[cfg(not(windows))]
const EOL: &str = "\n";

/// Replace the list section of the hosts file with `domains` (at most `cap`).
/// Returns how many were written.
pub fn write_hosts(domains: &[String], cap: usize) -> Result<usize, String> {
    let path = crate::domains::hosts_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read hosts file: {e}"))?;
    let mut kept: Vec<&str> = Vec::new();
    let mut inside = false;
    for l in text.lines() {
        let t = l.trim();
        if t == BEGIN {
            inside = true;
            continue;
        }
        if t == END {
            inside = false;
            continue;
        }
        if !inside {
            kept.push(l);
        }
    }
    let n = domains.len().min(cap);
    let mut out = kept.join(EOL);
    if !out.is_empty() && !out.ends_with(EOL) {
        out.push_str(EOL);
    }
    if n > 0 {
        out.push_str(BEGIN);
        out.push_str(EOL);
        for d in &domains[..n] {
            out.push_str("0.0.0.0 ");
            out.push_str(d);
            out.push_str(EOL);
        }
        out.push_str(END);
        out.push_str(EOL);
    }
    if out != text {
        std::fs::write(&path, out).map_err(|e| format!("cannot write hosts file: {e}"))?;
        crate::domains::flush_dns();
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_formats() {
        let v = parse(
            "# comment\n127.0.0.1 localhost\n0.0.0.0 Ads.Example.com # trailing\n0.0.0.0 a.b.c d.e.f\n||tracker.net^\ntracker.net\nplain.example\n*.wild.example\n[Adblock Plus]\n!ab comment\n192.168.0.1\n",
        );
        assert_eq!(
            v,
            vec![
                "a.b.c",
                "ads.example.com",
                "d.e.f",
                "plain.example",
                "tracker.net",
                "wild.example"
            ]
        );
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("StevenBlack unified (ads + malware)"), "stevenblack-unified--ads---malware");
    }
}
