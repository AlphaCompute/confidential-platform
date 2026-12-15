use std::time::SystemTime;

pub(crate) fn captured_at(text: &[u8]) -> SystemTime {
    chrono::DateTime::parse_from_rfc3339(std::str::from_utf8(text).unwrap().trim())
        .unwrap()
        .into()
}
