//! Dates, for a clock that is set by hand.

use alloc::{format, string::String};

/// Days since 1970 of a date in the calendar of today.
fn days(year: i64, month: i64, day: i64) -> i64 {
    // A year that starts in March has its odd day at the end.
    let year = if month <= 2 { year - 1 } else { year };
    let (age, of_age) = (year.div_euclid(400), year.rem_euclid(400));
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    age * 146_097 + of_age * 365 + of_age / 4 - of_age / 100 + of_year - 719_468
}

/// Day, month and year of a number of days since 1970.
fn calendar(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let (age, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let of_age = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let of_year = day - (365 * of_age + of_age / 4 - of_age / 100);
    let month = (5 * of_year + 2) / 153;
    let year = age * 400 + of_age + i64::from(month >= 10);
    (of_year - (153 * month + 2) / 5 + 1, if month < 10 { month + 3 } else { month - 9 }, year)
}

fn number(text: &str) -> Option<i64> {
    text.parse().ok()
}

/// DDMMYYYY to days since 1970.
pub fn date(text: &str) -> Option<u64> {
    let (day, month, year) = (number(text.get(..2)?)?, number(text.get(2..4)?)?, number(text.get(4..8)?)?);
    let days = (2025..2100).contains(&year).then(|| days(year, month, day))?;
    // A day that is not in the month comes back as another one.
    (calendar(days) == (day, month, year)).then_some(days as u64)
}

/// HHMM to seconds since midnight.
pub fn clock(text: &str) -> Option<u64> {
    let (hours, minutes) = (number(text.get(..2)?)?, number(text.get(2..4)?)?);
    (hours < 24 && minutes < 60).then_some((hours * 3600 + minutes * 60) as u64)
}

/// "29-12-2026" and "18:05", `zone` quarters of an hour from UTC.
pub fn show(unix: u64, zone: i8) -> (String, String) {
    let here = unix as i64 + i64::from(zone) * 900;
    let (day, month, year) = calendar(here.div_euclid(86_400));
    let of_day = here.rem_euclid(86_400);
    (format!("{day:02}-{month:02}-{year}"), format!("{:02}:{:02}", of_day / 3600, of_day / 60 % 60))
}
