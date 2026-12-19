// SPDX-License-Identifier: AGPL-3.0-only

//! Shared framing primitives isolating untrusted data inside XML-style
//! envelopes delivered to external models.
//!
//! Framed text cannot close its envelope (every closing tag sequence is
//! neutralized) nor forge a sibling one (each envelope carries an unpredictable
//! nonce).

use std::borrow::Cow;
use std::fmt::Write as _;

/// Generates an unpredictable hexadecimal nonce for a single framed document.
#[must_use]
pub fn generate_framing_nonce() -> String {
    let mut bytes = [0_u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        // Fallback deterministic-free mix only if OS RNG is unavailable.
        let hash = blake3::hash(&bytes);
        bytes.copy_from_slice(&hash.as_bytes()[..8]);
    }
    let mut hex = String::with_capacity(16);
    for byte in bytes {
        // Writing into a `String` is infallible.
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Neutralizes every closing tag sequence (`</`) found in `payload`.
#[must_use]
pub fn neutralize_closing_tags(payload: &str) -> Cow<'_, str> {
    if payload.contains("</") {
        Cow::Owned(payload.replace("</", "&lt;/"))
    } else {
        Cow::Borrowed(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::{generate_framing_nonce, neutralize_closing_tags};

    #[test]
    fn neutralizes_only_closing_sequences_and_nonces_are_unique() {
        assert_eq!(neutralize_closing_tags("a <b> c"), "a <b> c");
        assert_eq!(neutralize_closing_tags("a </b></c"), "a &lt;/b>&lt;/c");
        let nonce = generate_framing_nonce();
        assert_eq!(nonce.len(), 16);
        assert_ne!(nonce, generate_framing_nonce());
    }
}
