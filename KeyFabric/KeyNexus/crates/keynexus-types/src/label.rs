use core::fmt;
use std::sync::Arc;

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
        define_ascii_label!($(#[$meta])* $name, allow_plus = $plus, storage = String);
    };
    ($(#[$meta:meta])* $name:ident, allow_plus = $plus:expr, storage = $storage:ty) => {
        $(#[$meta])*
        #[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name($storage);

        impl $name {
            /// Validates and constructs this ASCII label.
            pub fn new(value: impl Into<String>) -> Result<Self, NexusError> {
                let value = value.into();
                validate_ascii_label(&value, $plus)?;
                Ok(Self(<$storage>::from(value)))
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

// 外部快照逐次重算状态和权限。仅共享其中经过校验的不可变文字，保留原构造和按值比较语义。
define_ascii_label!(
    /// Restricted ASCII application identifier (`1..=64` bytes).
    ApplicationId,
    allow_plus = false, storage = Arc<str>
);

define_ascii_label!(
    /// Restricted ASCII profile identifier (`1..=64` bytes).
    /// <summary>配置标识在绑定目标、分页和审计记录间共享不可变文本，克隆时只增加引用计数。</summary>
    ProfileId,
    allow_plus = false, storage = Arc<str>
);

define_ascii_label!(
    /// Restricted ASCII provider identifier (`1..=64` bytes).
    ProviderId,
    allow_plus = false, storage = Arc<str>
);

define_ascii_label!(
    /// Restricted ASCII endpoint display tag (`1..=64` bytes).
    EndpointId,
    allow_plus = false, storage = Arc<str>
);

define_ascii_label!(
    /// Restricted ASCII version label (`1..=64` bytes, permits `+`).
    VersionLabel,
    allow_plus = true, storage = Arc<str>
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
pub struct DisplayLabel(Arc<str>);

impl DisplayLabel {
    /// Validates and constructs a non-empty display label.
    pub fn new(value: impl Into<String>) -> Result<Self, NexusError> {
        let value = value.into();
        validate_utf8_text(&value, MAX_DISPLAY_LABEL_BYTES, false)?;
        Ok(Self(value.into()))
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
pub struct SlotLabel(Arc<str>);

impl SlotLabel {
    /// Validates and constructs a slot display label (empty string allowed).
    pub fn new(value: impl Into<String>) -> Result<Self, NexusError> {
        let value = value.into();
        validate_utf8_text(&value, MAX_DISPLAY_LABEL_BYTES, true)?;
        Ok(Self(value.into()))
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

    /// <summary>与原有字符串按内容比较哈希，不依赖进程间稳定的散列值。</summary>
    fn text_hash(value: &(impl std::hash::Hash + ?Sized)) -> u64 {
        use std::hash::{DefaultHasher, Hasher};
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    /// <summary>独立构造、复制与原件释放后仍按原文本比较和输出，覆盖字节上限与可空槽名。</summary>
    #[test]
    fn snapshot_labels_preserve_text_order_hash_and_format() {
        macro_rules! check_label {
            ($ty:ident, $text:expr, $later:expr) => {{
                let text: &str = $text;
                let original = $ty::new(text).unwrap();
                let copy = original.clone();
                assert!(Arc::ptr_eq(&original.0, &copy.0));
                drop(original);
                assert_eq!(copy, $ty::new(text.to_owned()).unwrap());
                assert!(copy < $ty::new($later).unwrap());
                assert_eq!(text_hash(&copy), text_hash(text));
                assert_eq!(copy.as_str(), text);
                assert_eq!(copy.to_string(), text);
                assert_eq!(
                    format!("{copy:?}"),
                    format!("{}({text:?})", stringify!($ty))
                );
            }};
        }
        let ascii = "a".repeat(MAX_ASCII_LABEL_LEN);
        let utf8 = "测".repeat(21) + "a";
        assert_eq!(utf8.len(), MAX_DISPLAY_LABEL_BYTES);
        check_label!(ApplicationId, &ascii, "b");
        check_label!(ProviderId, "p.1", "p.2");
        check_label!(EndpointId, "a-b", "b");
        check_label!(VersionLabel, "1+build", "2");
        check_label!(DisplayLabel, &utf8, "界");
        check_label!(SlotLabel, "", "a");
        check_label!(SlotLabel, &utf8, "界");
        assert_eq!(SlotLabel::new(utf8 + "b"), Err(NexusError::InvalidArgument));
    }

    /// <summary>共享存储不影响独立构造的标识之间的值比较、排序及文本输出。</summary>
    #[test]
    fn profile_id_shares_immutable_text_and_preserves_value_semantics() {
        let id = ProfileId::new("work-1").unwrap();
        let copy = id.clone();
        assert!(std::sync::Arc::ptr_eq(&id.0, &copy.0));
        drop(id);
        assert_eq!(copy, ProfileId::new(String::from("work-1")).unwrap());
        assert!(copy < ProfileId::new("work-2").unwrap());
        assert_eq!(copy.to_string(), "work-1");
        assert_eq!(format!("{copy:?}"), "ProfileId(\"work-1\")");
    }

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
