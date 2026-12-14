use crate::ValueError;

/// Fixed-capacity validated text. Stores the original bytes; no allocation.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
struct Bounded<const N: usize> {
    bytes: [u8; N],
    len: u16,
}

impl<const N: usize> Bounded<N> {
    fn new(text: &[u8]) -> Result<Self, ValueError> {
        if text.is_empty() {
            return Err(ValueError::Invalid);
        }
        Self::new_or_empty(text)
    }

    fn new_or_empty(text: &[u8]) -> Result<Self, ValueError> {
        if text.len() > N {
            return Err(ValueError::Invalid);
        }
        let mut bytes = [0u8; N];
        bytes[..text.len()].copy_from_slice(text);
        Ok(Self {
            bytes,
            len: text.len() as u16,
        })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    fn as_str(&self) -> &str {
        // Every constructor validates UTF-8 (or ASCII) before storing.
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }
}

/// `profileId`: 1–64 ASCII letters, digits, `.`, `_` or `-`.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct ProfileId(Bounded<64>);

impl ProfileId {
    /// # Errors
    /// [`ValueError::Invalid`] outside `[A-Za-z0-9._-]{1,64}`.
    pub fn new(text: &str) -> Result<Self, ValueError> {
        if !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(ValueError::Invalid);
        }
        Bounded::new(text.as_bytes()).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// A protocol or SDK version label: 1–64 ASCII letters, digits, `.`, `_`, `+` or `-`.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct VersionLabel(Bounded<64>);

impl VersionLabel {
    /// # Errors
    /// [`ValueError::Invalid`] outside `[A-Za-z0-9._+-]{1,64}`.
    pub fn new(text: &str) -> Result<Self, ValueError> {
        if !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        {
            return Err(ValueError::Invalid);
        }
        Bounded::new(text.as_bytes()).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Host display text (`displayName`, `slotLabel`): 0–64 UTF-8 bytes, same character rules
/// as labels. Empty text is kept as given.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct DisplayText(Bounded<64>);

impl DisplayText {
    /// # Errors
    /// [`ValueError::Invalid`] when longer than 64 bytes or containing a forbidden character.
    pub fn new(text: &str) -> Result<Self, ValueError> {
        check_display_text(text)?;
        Bounded::new_or_empty(text.as_bytes()).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// A setting or model label: 1–64 UTF-8 bytes without `Cc` or bidi format controls.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct SettingLabel(Bounded<64>);

impl SettingLabel {
    /// # Errors
    /// [`ValueError::Invalid`] when empty, longer than 64 bytes, or containing a forbidden character.
    pub fn new(text: &str) -> Result<Self, ValueError> {
        check_display_text(text)?;
        Bounded::new(text.as_bytes()).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// The upstream model ID inside a binding: 1–256 UTF-8 bytes, same character rules as labels.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct ProviderModelId(Bounded<256>);

impl ProviderModelId {
    /// # Errors
    /// [`ValueError::Invalid`] when empty, longer than 256 bytes, or containing a forbidden character.
    pub fn new(text: &str) -> Result<Self, ValueError> {
        check_display_text(text)?;
        Bounded::new(text.as_bytes()).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// An opaque page cursor returned by the host: 1–256 visible ASCII bytes (`0x21..=0x7e`).
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct SettingsCursor(Bounded<256>);

impl SettingsCursor {
    /// # Errors
    /// [`ValueError::Invalid`] outside `[!-~]{1,256}`.
    pub fn new(text: &str) -> Result<Self, ValueError> {
        if !text.bytes().all(|b| matches!(b, b'!'..=b'~')) {
            return Err(ValueError::Invalid);
        }
        Bounded::new(text.as_bytes()).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

fn check_display_text(text: &str) -> Result<(), ValueError> {
    let forbidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    };
    if text.chars().any(forbidden) {
        return Err(ValueError::Invalid);
    }
    Ok(())
}

macro_rules! debug_as_text {
    ($($t:ty),*) => {$(
        impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Debug::fmt(self.as_str(), f)
            }
        }
    )*};
}

debug_as_text!(
    ProfileId,
    VersionLabel,
    DisplayText,
    SettingLabel,
    ProviderModelId
);

impl core::fmt::Debug for SettingsCursor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Cursors are opaque host state; show only the length.
        write!(f, "SettingsCursor(len={})", self.0.len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_bounds() {
        assert!(ProfileId::new("a").is_ok());
        assert!(ProfileId::new("default.v1_x-Y").is_ok());
        assert!(ProfileId::new(&"p".repeat(64)).is_ok());
        for bad in ["", "a b", "a+b", "é", "a/b"] {
            assert_eq!(ProfileId::new(bad), Err(ValueError::Invalid), "{bad:?}");
        }
        assert_eq!(ProfileId::new(&"p".repeat(65)), Err(ValueError::Invalid));
    }

    #[test]
    fn label_counts_utf8_bytes_and_refuses_controls_and_bidi() {
        assert!(SettingLabel::new(&"界".repeat(21)).is_ok()); // 63 bytes
        assert_eq!(
            SettingLabel::new(&"界".repeat(22)), // 66 bytes
            Err(ValueError::Invalid)
        );
        assert!(SettingLabel::new("A \u{200D} \u{2028} \"q\" \\").is_ok());
        for bad in [
            "",
            "a\u{0}",
            "a\n",
            "a\u{7f}",
            "a\u{85}",
            "a\u{061C}",
            "a\u{200E}",
            "a\u{202E}",
            "a\u{2069}",
        ] {
            assert_eq!(SettingLabel::new(bad), Err(ValueError::Invalid), "{bad:?}");
        }
        assert!(ProviderModelId::new(&"m".repeat(256)).is_ok());
        assert_eq!(
            ProviderModelId::new(&"m".repeat(257)),
            Err(ValueError::Invalid)
        );
    }

    #[test]
    fn version_and_display_text() {
        assert!(VersionLabel::new("1.2.3+build-4_x").is_ok());
        assert!(VersionLabel::new("").is_err());
        assert!(VersionLabel::new("1 2").is_err());
        assert_eq!(DisplayText::new("").map(|t| t.as_str().len()), Ok(0));
        assert!(DisplayText::new(&"界".repeat(21)).is_ok());
        assert!(DisplayText::new(&"界".repeat(22)).is_err());
        assert!(DisplayText::new("a\u{2066}").is_err());
    }

    #[test]
    fn cursor_is_visible_ascii_and_debug_hides_it() {
        assert!(SettingsCursor::new("!~").is_ok());
        for bad in ["", "a b", "a\u{7f}", "é"] {
            assert_eq!(
                SettingsCursor::new(bad),
                Err(ValueError::Invalid),
                "{bad:?}"
            );
        }
        let c = SettingsCursor::new("opaque-host-state").unwrap();
        assert_eq!(format!("{c:?}"), "SettingsCursor(len=17)");
    }
}
