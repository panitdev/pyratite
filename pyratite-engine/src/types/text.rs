//! Rules for names that people read: display names and OAuth client names.

use url::Url;

use super::ValidationError;

/// The most characters a display name may have. Full legal names in any
/// script fit with room to spare, a default taken from a username (64) does
/// too, and at most 800 bytes reach each session and ID token.
pub const MAX_DISPLAY_NAME_CHARS: usize = 200;

/// Whether `text` has characters that are invisible or reorder what is
/// around them: control characters, line separators, bidirectional controls
/// and zero-width characters.
///
/// Right-to-left scripts need no such controls to display. Zero-width joiners
/// are allowed where scripts and emoji use them, which is after a character
/// outside ASCII, and tag characters in the flag sequences built from them.
pub(crate) fn has_misleading_characters(text: &str) -> bool {
    const BLACK_FLAG: char = '\u{1F3F4}';
    let is_joiner = |c| matches!(c, '\u{200C}' | '\u{200D}');
    let is_tag = |c| matches!(c, '\u{E0020}'..='\u{E007F}');
    let mut previous = '\0';
    for c in text.chars() {
        let allowed = match c {
            _ if is_joiner(c) => !previous.is_ascii() && !is_joiner(previous),
            _ if is_tag(c) => previous == BLACK_FLAG || is_tag(previous),
            // Soft hyphen, Hangul fillers, zero-width space, bidirectional
            // marks, line and paragraph separators, embeddings, overrides,
            // word joiner, isolates, byte order mark, annotations.
            '\u{00AD}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{180E}' | '\u{200B}'
            | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}'
            | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0001}' => false,
            _ => !c.is_control(),
        };
        if !allowed {
            return true;
        }
        previous = c;
    }
    false
}

/// Checks a display name about to be stored. It may be empty: sign-up forms
/// that ask for no name send an empty one.
pub(crate) fn validate_display_name(name: &str) -> Result<(), ValidationError> {
    let message = if name.chars().count() > MAX_DISPLAY_NAME_CHARS {
        format!("must be at most {MAX_DISPLAY_NAME_CHARS} characters")
    } else if has_misleading_characters(name) {
        "must not contain control, bidirectional or zero-width characters".into()
    } else {
        return Ok(());
    };
    Err(ValidationError::Field { field: "display_name", message })
}

/// Checks an avatar URL about to be stored.
pub(crate) fn validate_avatar_url(url: &Url) -> Result<(), ValidationError> {
    if matches!(url.scheme(), "http" | "https") {
        return Ok(());
    }
    Err(ValidationError::Field {
        field: "avatar_url",
        message: "must be an http(s) URL".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_any_script_are_accepted() {
        for name in [
            "",
            "Zoë O'Brien-Smith, Jr.",
            "최건",
            "محمد بن عبد الله",
            "דָּוִד בֶּן־גּוּרִיּוֹן",
            // A zero-width non-joiner inside a Persian name.
            "علی\u{200C}رضا",
            "ක්\u{200D}රිස්ටි",
            "प्रिया शर्मा",
            "Nguye\u{0302}\u{0303}n",
            "Dev 👩\u{200D}💻",
            "Pride 🏳\u{FE0F}\u{200D}🌈",
            "👨\u{200D}👩\u{200D}👧\u{200D}👦",
            "🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
            &"가".repeat(MAX_DISPLAY_NAME_CHARS),
        ] {
            assert!(validate_display_name(name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn invisible_and_reordering_characters_are_refused() {
        for c in [
            '\0', '\t', '\n', '\u{7F}', '\u{85}', '\u{AD}', '\u{61C}', '\u{200B}', '\u{200C}',
            '\u{200D}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{202A}', '\u{202E}', '\u{2060}',
            '\u{2066}', '\u{2069}', '\u{3164}', '\u{FEFF}', '\u{E0067}',
        ] {
            for name in [format!("Al{c}ice"), format!("{c}Alice")] {
                assert!(validate_display_name(&name).is_err(), "{name:?}");
            }
        }
        assert!(validate_display_name("👩\u{200D}\u{200D}💻").is_err());
        assert!(validate_display_name(&"x".repeat(MAX_DISPLAY_NAME_CHARS + 1)).is_err());
    }
}
