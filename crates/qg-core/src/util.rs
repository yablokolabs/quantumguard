use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

/// Repository-relative slash-separated path. Parent components are retained
/// so callers can detect escapes rather than silently normalizing them.
pub fn path_to_slash(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            Component::ParentDir => Some("..".to_string()),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn now_iso8601() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    format_iso8601(seconds)
}

pub fn format_iso8601(epoch_seconds: u64) -> String {
    let days = (epoch_seconds / 86_400) as i64;
    let rem = epoch_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// Howard Hinnant's civil calendar algorithm, days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

/// Heuristic for files that are not usefully treated as UTF-8 source/config.
pub fn looks_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8_192)];
    if sample.contains(&0) {
        return true;
    }
    let control = sample
        .iter()
        .filter(|byte| (**byte < 0x09) || (**byte > 0x0d && **byte < 0x20))
        .count();
    !sample.is_empty() && control.saturating_mul(100) / sample.len() > 10
}

pub fn percentile_label(score: u8) -> &'static str {
    match score {
        0..=24 => "early",
        25..=49 => "developing",
        50..=74 => "progressing",
        _ => "advanced",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_epoch_and_known_dates() {
        assert_eq!(format_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_iso8601(86_400), "1970-01-02T00:00:00Z");
        assert_eq!(format_iso8601(1_709_251_200), "2024-03-01T00:00:00Z");
        assert!(now_iso8601().ends_with('Z'));
    }

    #[test]
    fn path_normalization_never_hides_parent_components() {
        assert_eq!(path_to_slash(Path::new("src/app.py")), "src/app.py");
        assert_eq!(
            path_to_slash(Path::new("./src/../secret.py")),
            "src/../secret.py"
        );
    }

    #[test]
    fn detects_binary_content() {
        assert!(looks_binary(b"abc\0def"));
        assert!(!looks_binary(b"hello world\n"));
        assert!(!looks_binary(b""));
    }
}
