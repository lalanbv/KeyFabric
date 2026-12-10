use core::fmt;

use crate::NexusError;
use crate::limits::{MAX_ASCII_LABEL_LEN, MAX_DISPLAY_LABEL_BYTES, MAX_PROVIDER_MODEL_ID_BYTES};

fn validate_ascii_label(input: &str, allow_plus: bool) -> Result<(), NexusError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ASCII_LABEL_LEN {
        return Err(NexusError::InvalidArgument);
    }
    if bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || (allow_plus && b == b'+')
    }) {
        Ok(())
    } else {
        Err(NexusError::InvalidArgument)
    }
}

fn is_forbidden_display_char(ch: char) -> bool {
    // Unicode General Category `Cc` plus explicit bidirectional format controls
    // (`Contracts/0/settings.md` & `Contracts/0/slot-snapshot.md`).
    // U+200D and U+2028 are intentionally outside the forbidden list.
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn validate_utf8_text(input: &str, max_bytes: usize, allow_empty: bool) -> Result<(), NexusError> {
    if (!allow_empty && input.is_empty()) || input.len() > max_bytes {
        return Err(NexusError::InvalidArgument);
    }
    if input.chars().any(is_forbidden_display_char) {
        return Err(NexusError::InvalidArgument);
    }
    Ok(())
}

macro_rules! define_ascii_label {
    ($(#[$meta:meta])* $name:ident, allow_plus = $plus:expr) => {
        $(#[$meta])*
        #[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validates and constructs this ASCII label.
            pub fn new(value: impl Into<String>) -> Result<Self, NexusError> {
                let value = value.into();
                validate_ascii_label(&value, $plus)?;
                Ok(Self(value))
            }

            /// Returns the validated string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }
    };
}

define_ascii_label!(
    /// Restricted ASCII application identifier (`1..=64` bytes).
    ApplicationId,
    allow_plus = false
);

define_ascii_label!(
    /// Restricted ASCII profile identifier (`1..=64` bytes).
    ProfileId,
    allow_plus = false
);

define_ascii_label!(
    /// Restricted ASCII provider identifier (`1..=64` bytes).
    ProviderId,
    allow_plus = false
);

define_ascii_label!(
    /// Restricted ASCII endpoint display tag (`1..=64` bytes).
    EndpointId,
    allow_plus = false
);

define_ascii_label!(
    /// Restricted ASCII version label (`1..=64` bytes, permits `+`).
    VersionLabel,
    allow_plus = true
);

define_ascii_label!(
    /// Opaque restricted ASCII reference to a host application's legacy `Existing` entry (`1..=64` bytes).
    ///
    /// Never carries credentials or mirrored keys (`14-existing-app-integration.md` §2).
    ExistingEntryId,
    allow_plus = false
);

/// Non-empty UTF-8 display label for settings and models (`1..=64` bytes).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DisplayLabel(String);

impl DisplayLabel {
    /// Validates and constructs a non-empty display label.
    pub fn new(value: impl Into<String>) -> Result<Self, NexusError> {
        let value = value.into();
        validate_utf8_text(&value, MAX_DISPLAY_LABEL_BYTES, false)?;
        Ok(Self(value))
    }

    /// Returns the validated UTF-8 slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DisplayLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for DisplayLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DisplayLabel({:?})", self.0)
    }
}

/// Optional slot display label (`0..=64` UTF-8 bytes, matching `slotLabel` in `GetSlot`).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SlotLabel(String);

impl SlotLabel {
    /// Validates and constructs a slot display label (empty string allowed).
    pub fn new(value: impl Into<String>) -> Result<Self, NexusError> {
        let value = value.into();
        validate_utf8_text(&value, MAX_DISPLAY_LABEL_BYTES, true)?;
        Ok(Self(value))
    }

    /// Returns the validated UTF-8 slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SlotLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for SlotLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SlotLabel({:?})", self.0)
    }
}

/// Non-empty provider model identifier (`1..=256` UTF-8 bytes, never treated as a URL).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ProviderModelId(String);

impl ProviderModelId {
    /// Validates and constructs a provider model identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, NexusError> {
        let value = value.into();
        validate_utf8_text(&value, MAX_PROVIDER_MODEL_ID_BYTES, false)?;
        Ok(Self(value))
    }

    /// Returns the validated model identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ProviderModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProviderModelId({:?})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_version_labels_enforce_allowed_sets() {
        assert!(ApplicationId::new("app.nexus_01-local").is_ok());
        assert_eq!(ApplicationId::new(""), Err(NexusError::InvalidArgument));
        assert_eq!(
            ApplicationId::new("bad+plus"),
            Err(NexusError::InvalidArgument)
        );
        assert!(VersionLabel::new("1.0.0+build.42").is_ok());
        assert_eq!(
            ProfileId::new("a".repeat(MAX_ASCII_LABEL_LEN + 1)),
            Err(NexusError::InvalidArgument)
        );
    }

    #[test]
    fn display_labels_reject_cc_and_bidi_while_keeping_zwj_and_line_sep() {
        assert!(DisplayLabel::new("Primary \u{200D} Model\u{2028}Line").is_ok());
        assert_eq!(DisplayLabel::new(""), Err(NexusError::InvalidArgument));
        assert_eq!(
            DisplayLabel::new("bad\nnewline"),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            DisplayLabel::new("bidi\u{202E}spoof"),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            DisplayLabel::new("x".repeat(MAX_DISPLAY_LABEL_BYTES + 1)),
            Err(NexusError::InvalidArgument)
        );
        assert!(SlotLabel::new("").is_ok());
    }

    #[test]
    fn provider_model_id_enforces_256_byte_utf8_bound() {
        assert!(ProviderModelId::new("gpt-4.1-mini").is_ok());
        assert_eq!(
            ProviderModelId::new("m".repeat(MAX_PROVIDER_MODEL_ID_BYTES + 1)),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            ProviderModelId::new("bad\u{0000}id"),
            Err(NexusError::InvalidArgument)
        );
    }
}
