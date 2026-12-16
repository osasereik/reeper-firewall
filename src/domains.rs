//! Domain blocking helpers: name lookup, hosts-file entries, DNS cache flush.

use std::net::IpAddr;
use std::path::PathBuf;

const TAG: &str = "# Reeper";
#[cfg(windows)]
const EOL: &str = "\r\n";
#[cfg(not(windows))]
const EOL: &str = "\n";

/// Normalise what the user typed: lower-case, no scheme, path, port or trailing dot.
pub fn normalise(input: &str) -> Option<String> {
    let s = input.trim().to_lowercase();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(&s);
    let s = s.split(['/', '?', '#']).next().unwrap_or("");
    let s = s.rsplit('@').next().unwrap_or("");
    let s = s
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .trim_start_matches("*.");
    if s.is_empty()
        || !s.contains('.')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        || s.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    Some(s.to_string())
}

/// `name` is `domain` itself or one of its subdomains.
pub fn matches(name: &str, domain: &str) -> bool {
    let n = name.to_lowercase();
    n == domain || n.ends_with(&format!(".{domain}"))
}

pub fn resolve(domain: &str) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = dns_lookup::lookup_host(domain)
        .map(|it| it.into_iter().collect())
        .unwrap_or_default();
    if !domain.starts_with("www.") {
        if let Ok(it) = dns_lookup::lookup_host(&format!("www.{domain}")) {
            v.extend(it);
        }
    }
    v.sort();
    v.dedup();
    v.retain(|ip| !ip.is_loopback() && !ip.is_unspecified());
    v
}

#[cfg(windows)]
pub fn hosts_path() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

#[cfg(not(windows))]
pub fn hosts_path() -> PathBuf {
    PathBuf::from("/etc/hosts")
}

fn names_for(domain: &str) -> Vec<String> {
    if domain.starts_with("www.") {
        vec![domain.to_string()]
    } else {
        vec![domain.to_string(), format!("www.{domain}")]
    }
}

/// Point the domain (and www.) at 0.0.0.0 in the hosts file.
pub fn hosts_add(domain: &str) -> Result<(), String> {
    let path = hosts_path();
    let mut text =
        std::fs::read_to_string(&path).map_err(|e| format!("cannot read hosts file: {e}"))?;
    if !text.ends_with('\n') && !text.is_empty() {
        text.push_str(EOL);
    }
    let mut changed = false;
    for n in names_for(domain) {
        let line = format!("0.0.0.0 {n} {TAG}");
        if !text.lines().any(|l| l.trim() == line) {
            text.push_str(&line);
            text.push_str(EOL);
            changed = true;
        }
    }
    if changed {
        std::fs::write(&path, text).map_err(|e| format!("cannot write hosts file: {e}"))?;
        flush_dns();
    }
    Ok(())
}

/// Remove this app's hosts entries for the domain.
pub fn hosts_remove(domain: &str) -> Result<(), String> {
    let path = hosts_path();
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("cannot read hosts file: {e}"))?;
    let names = names_for(domain);
    let keep: Vec<&str> = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            !(t.ends_with(TAG)
                && names
                    .iter()
                    .any(|n| t.split_whitespace().nth(1) == Some(n.as_str())))
        })
        .collect();
    if keep.len() != text.lines().count() {
        let mut out = keep.join(EOL);
        out.push_str(EOL);
        std::fs::write(&path, out).map_err(|e| format!("cannot write hosts file: {e}"))?;
        flush_dns();
    }
    Ok(())
}

pub fn flush_dns() {
    #[cfg(windows)]
    let _ = crate::util::hidden_command("ipconfig")
        .arg("/flushdns")
        .output();
    #[cfg(not(windows))]
    let _ = crate::util::hidden_command("resolvectl")
        .arg("flush-caches")
        .output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_user_input() {
        assert_eq!(normalise("Example.COM."), Some("example.com".into()));
        assert_eq!(
            normalise("https://www.Example.com/path?q=1"),
            Some("www.example.com".into())
        );
        assert_eq!(normalise("*.tracker.net:443"), Some("tracker.net".into()));
        assert_eq!(normalise("1.2.3.4"), None);
        assert_eq!(normalise("localhost"), None);
        assert_eq!(normalise("bad domain.com"), None);
    }

    #[test]
    fn subdomain_matching() {
        assert!(matches("cdn.example.com", "example.com"));
        assert!(matches("EXAMPLE.com", "example.com"));
        assert!(!matches("notexample.com", "example.com"));
    }
}
