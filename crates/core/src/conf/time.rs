//! RFC 3339 in UTC, which is how a time stands in a file.

const DAY: u64 = 86_400;

/// Days since 1970 of a date of the Gregorian calendar (Howard Hinnant's algorithm).
fn days(year: u64, month: u64, day: u64) -> Option<u64> {
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year / 400;
    let of_era = year % 400;
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let of_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    (era * 146_097 + of_days).checked_sub(719_468)
}

fn date(since_1970: u64) -> (u64, u64, u64) {
    let z = since_1970 + 719_468;
    let era = z / 146_097;
    let of_era = z % 146_097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    (era * 400 + year_of_era + u64::from(month <= 2), month, day)
}

/// `2026-12-25T14:20:00Z`; a time beyond the year 9999 stays a number.
pub(crate) fn write(at: u64) -> String {
    let (year, month, day) = date(at / DAY);
    if year > 9999 {
        return at.to_string();
    }
    let rest = at % DAY;
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The form above, or unix seconds as a person or a script may write them.
pub(crate) fn read(text: &str) -> Option<u64> {
    if let Ok(at) = text.parse() {
        return Some(at);
    }
    let number = |from: usize, len: usize| -> Option<u64> {
        let part = text.get(from..from + len)?;
        part.bytes().all(|b| b.is_ascii_digit()).then_some(())?;
        part.parse().ok()
    };
    let shaped = text.len() == 20
        && [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ]
        .iter()
        .all(|&(at, byte)| text.as_bytes().get(at) == Some(&byte));
    shaped.then_some(())?;
    let (year, month, day) = (number(0, 4)?, number(5, 2)?, number(8, 2)?);
    let (hour, minute, second) = (number(11, 2)?, number(14, 2)?, number(17, 2)?);
    let valid = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 61;
    valid.then_some(())?;
    Some(days(year, month, day)? * DAY + hour * 3600 + minute * 60 + second)
}
