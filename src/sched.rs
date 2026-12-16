//! Time-based rules: is a schedule active right now?

use crate::store::Schedule;

/// `weekday` is 1 = Monday … 7 = Sunday; `minutes` since midnight.
pub fn active(s: &Schedule, weekday: u8, minutes: u16) -> bool {
    if !s.enabled || s.start == s.end {
        return false;
    }
    let today = s.days.get((weekday as usize).saturating_sub(1)).copied().unwrap_or(false);
    if s.start < s.end {
        return today && minutes >= s.start && minutes < s.end;
    }
    // Runs past midnight: tonight's part, or the tail of yesterday's.
    let yesterday_idx = if weekday <= 1 { 6 } else { weekday as usize - 2 };
    let yesterday = s.days.get(yesterday_idx).copied().unwrap_or(false);
    (today && minutes >= s.start) || (yesterday && minutes < s.end)
}

/// Short text like "Mon–Fri 09:00–17:00".
pub fn describe(s: &Schedule) -> String {
    const NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days: Vec<&str> = NAMES
        .iter()
        .zip(s.days.iter())
        .filter(|(_, on)| **on)
        .map(|(n, _)| *n)
        .collect();
    let days = if days.len() == 7 {
        "every day".to_string()
    } else if days.is_empty() {
        "no days".to_string()
    } else if s.days[..5].iter().all(|d| *d) && !s.days[5] && !s.days[6] {
        "Mon–Fri".to_string()
    } else if !s.days[..5].iter().any(|d| *d) && s.days[5] && s.days[6] {
        "Sat–Sun".to_string()
    } else {
        days.join(", ")
    };
    format!(
        "{days} {}–{}{}",
        crate::util::fmt_hm(s.start),
        crate::util::fmt_hm(s.end),
        if s.end <= s.start { " (next day)" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(days: [bool; 7], start: u16, end: u16) -> Schedule {
        Schedule {
            name: "t".into(),
            enabled: true,
            days,
            start,
            end,
            lockdown: false,
            block: Vec::new(),
        }
    }

    #[test]
    fn daytime_window() {
        let s = sched([true, true, true, true, true, false, false], 9 * 60, 17 * 60);
        assert!(active(&s, 1, 9 * 60));
        assert!(active(&s, 5, 16 * 60 + 59));
        assert!(!active(&s, 5, 17 * 60));
        assert!(!active(&s, 6, 12 * 60));
        assert!(!active(&s, 1, 8 * 60 + 59));
    }

    #[test]
    fn overnight_window() {
        // Friday 22:00 to 06:00 next morning.
        let s = sched([false, false, false, false, true, false, false], 22 * 60, 6 * 60);
        assert!(active(&s, 5, 23 * 60));
        assert!(active(&s, 6, 5 * 60));
        assert!(!active(&s, 6, 6 * 60));
        assert!(!active(&s, 5, 21 * 60));
        assert!(!active(&s, 7, 1 * 60));
        // Sunday night wraps into Monday.
        let s = sched([false, false, false, false, false, false, true], 23 * 60, 60);
        assert!(active(&s, 1, 30));
        assert!(!active(&s, 1, 61));
    }

    #[test]
    fn disabled_or_empty() {
        let mut s = sched([true; 7], 60, 60);
        assert!(!active(&s, 1, 60));
        s.end = 120;
        assert!(active(&s, 1, 60));
        s.enabled = false;
        assert!(!active(&s, 1, 60));
        assert_eq!(describe(&s), "every day 01:00–02:00");
    }
}
