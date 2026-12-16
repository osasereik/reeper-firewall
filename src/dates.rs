//! Calendar ranges for the Usage tab: presets such as "this week" and a
//! custom from/to pair, on local calendar days (`YYYY-MM-DD`, the same keys
//! the usage store uses). Weeks run Monday to Sunday.

use jiff::civil::Date;
use jiff::ToSpan;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Period {
    Today,
    Yesterday,
    ThisWeek,
    LastWeek,
    Last7Days,
    ThisMonth,
    LastMonth,
    Last30Days,
    AllTime,
    Custom,
}

impl Period {
    pub const ALL: [Period; 10] = [
        Period::Today,
        Period::Yesterday,
        Period::ThisWeek,
        Period::LastWeek,
        Period::Last7Days,
        Period::ThisMonth,
        Period::LastMonth,
        Period::Last30Days,
        Period::AllTime,
        Period::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Period::Today => "Today",
            Period::Yesterday => "Yesterday",
            Period::ThisWeek => "This week",
            Period::LastWeek => "Last week",
            Period::Last7Days => "Last 7 days",
            Period::ThisMonth => "This month",
            Period::LastMonth => "Last month",
            Period::Last30Days => "Last 30 days",
            Period::AllTime => "All time",
            Period::Custom => "Custom",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Period::ThisWeek => "Monday up to today",
            Period::LastWeek => "Previous Monday to Sunday",
            Period::Last7Days => "Today and the 6 days before it",
            Period::ThisMonth => "The 1st up to today",
            Period::LastMonth => "The whole previous calendar month",
            Period::Last30Days => "Today and the 29 days before it",
            Period::AllTime => "From the first recorded day",
            Period::Custom => "Pick the first and last day yourself",
            _ => "",
        }
    }
}

/// Today's local date, taken from the same clock the usage store keys days by.
pub fn today() -> Date {
    parse(&crate::util::today()).unwrap_or(Date::constant(2000, 1, 1))
}

pub fn parse(s: &str) -> Option<Date> {
    s.parse().ok()
}

fn back(d: Date, days: i64) -> Date {
    d.checked_sub(days.days()).unwrap_or(d)
}

/// The inclusive day range `period` stands for. `custom` is the user's own
/// pair (used for `Custom`, either order); `first_recorded` is the earliest
/// day with data (used for `AllTime`).
pub fn resolve(
    period: Period,
    today: Date,
    custom: (Date, Date),
    first_recorded: Option<Date>,
) -> (Date, Date) {
    match period {
        Period::Today => (today, today),
        Period::Yesterday => {
            let y = back(today, 1);
            (y, y)
        }
        Period::ThisWeek => {
            let monday = back(today, today.weekday().to_monday_zero_offset() as i64);
            (monday, today)
        }
        Period::LastWeek => {
            let monday = back(today, today.weekday().to_monday_zero_offset() as i64 + 7);
            let sunday = monday.checked_add(6.days()).unwrap_or(monday);
            (monday, sunday)
        }
        Period::Last7Days => (back(today, 6), today),
        Period::ThisMonth => (today.first_of_month(), today),
        Period::LastMonth => {
            let last = back(today.first_of_month(), 1);
            (last.first_of_month(), last)
        }
        Period::Last30Days => (back(today, 29), today),
        Period::AllTime => (first_recorded.unwrap_or(today).min(today), today),
        Period::Custom => {
            let (a, b) = custom;
            if a <= b {
                (a, b)
            } else {
                (b, a)
            }
        }
    }
}

/// Number of calendar days in the inclusive range.
pub fn day_count(from: Date, to: Date) -> i64 {
    to.since(from).map(|s| s.get_days() as i64).unwrap_or(0) + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Date {
        parse(s).unwrap()
    }

    #[test]
    fn presets_on_a_wednesday() {
        // 2026-12-16 is a Wednesday.
        let today = d("2026-12-16");
        let c = (today, today);
        let r = |p| resolve(p, today, c, Some(d("2026-12-13")));
        assert_eq!(r(Period::Today), (today, today));
        assert_eq!(r(Period::Yesterday), (d("2026-12-15"), d("2026-12-15")));
        assert_eq!(r(Period::ThisWeek), (d("2026-12-14"), today));
        assert_eq!(r(Period::LastWeek), (d("2026-12-07"), d("2026-12-13")));
        assert_eq!(r(Period::Last7Days), (d("2026-12-10"), today));
        assert_eq!(r(Period::ThisMonth), (d("2026-12-01"), today));
        assert_eq!(r(Period::LastMonth), (d("2026-11-01"), d("2026-11-30")));
        assert_eq!(r(Period::Last30Days), (d("2026-11-17"), today));
        assert_eq!(r(Period::AllTime), (d("2026-12-13"), today));
    }

    #[test]
    fn month_and_week_edges() {
        // 2027-01-04 is a Monday and in the first week of the year.
        let today = d("2027-01-04");
        let r = |p| resolve(p, today, (today, today), None);
        assert_eq!(r(Period::ThisWeek), (today, today));
        assert_eq!(r(Period::LastWeek), (d("2026-12-28"), d("2027-01-03")));
        assert_eq!(r(Period::LastMonth), (d("2026-12-01"), d("2026-12-31")));
        assert_eq!(r(Period::AllTime), (today, today));
    }

    #[test]
    fn custom_is_normalised_and_counted() {
        let today = d("2026-12-16");
        let (a, b) = resolve(
            Period::Custom,
            today,
            (d("2026-12-20"), d("2026-12-10")),
            None,
        );
        assert_eq!((a, b), (d("2026-12-10"), d("2026-12-20")));
        assert_eq!(day_count(a, b), 11);
        assert_eq!(day_count(today, today), 1);
    }
}
