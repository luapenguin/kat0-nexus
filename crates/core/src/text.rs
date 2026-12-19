// SPDX-License-Identifier: AGPL-3.0-only

//! Byte-bounded text helpers.

/// Returns the longest UTF-8 prefix that fits within `max_bytes`.
#[must_use]
pub fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(input.len());
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

#[cfg(test)]
mod tests {
    use super::truncate_utf8;

    #[test]
    fn truncate_respects_byte_budget_and_character_boundaries() {
        for (limit, prefix) in [
            (0, ""),
            (2, "a"),
            (3, "aé"),
            (6, "aé"),
            (7, "aé🚀"),
            (32, "aé🚀z"),
        ] {
            assert_eq!(truncate_utf8("aé🚀z", limit), prefix);
        }
    }
}
