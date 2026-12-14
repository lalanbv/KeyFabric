use core::num::NonZeroU64;

use crate::{Id16, ProfileId, ValueError};

/// Connection-local request `id`: any non-zero `u64`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RequestId(NonZeroU64);

/// Write sequence number within one grant: any non-zero `u64`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Seq(NonZeroU64);

macro_rules! nonzero {
    ($($t:ident),*) => {$(
        impl $t {
            /// # Errors
            /// [`ValueError::OutOfRange`] for zero.
            pub const fn new(value: u64) -> Result<Self, ValueError> {
                match NonZeroU64::new(value) {
                    Some(v) => Ok(Self(v)),
                    None => Err(ValueError::OutOfRange),
                }
            }

            #[must_use]
            pub const fn get(self) -> u64 {
                self.0.get()
            }
        }
    )*};
}

nonzero!(RequestId, Seq);

/// Slot control version used as `ifRev`: any `u64`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Rev(pub u64);

/// Setting object version (`ifSettingRev`): `0..=u64::MAX - 1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SettingRev(u64);

impl SettingRev {
    /// # Errors
    /// [`ValueError::OutOfRange`] for `u64::MAX`.
    pub const fn new(value: u64) -> Result<Self, ValueError> {
        if value == u64::MAX {
            return Err(ValueError::OutOfRange);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Credential version (`expectedCredentialRev`): `1..=u64::MAX - 1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CredentialRev(NonZeroU64);

impl CredentialRev {
    /// # Errors
    /// [`ValueError::OutOfRange`] for zero or `u64::MAX`.
    pub const fn new(value: u64) -> Result<Self, ValueError> {
        if value == u64::MAX {
            return Err(ValueError::OutOfRange);
        }
        match NonZeroU64::new(value) {
            Some(v) => Ok(Self(v)),
            None => Err(ValueError::OutOfRange),
        }
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Lease time-to-live in milliseconds: `1_000..=900_000`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LeaseTtl(u32);

impl LeaseTtl {
    pub const MIN_MS: u32 = 1_000;
    pub const MAX_MS: u32 = 900_000;

    /// # Errors
    /// [`ValueError::OutOfRange`] outside `1_000..=900_000`.
    pub const fn from_millis(ms: u32) -> Result<Self, ValueError> {
        if ms < Self::MIN_MS || ms > Self::MAX_MS {
            return Err(ValueError::OutOfRange);
        }
        Ok(Self(ms))
    }

    #[must_use]
    pub const fn as_millis(self) -> u32 {
        self.0
    }
}

/// Page size for settings and model listings: `1..=16`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PageLimit(u8);

impl PageLimit {
    pub const MAX: u8 = 16;

    /// # Errors
    /// [`ValueError::OutOfRange`] outside `1..=16`.
    pub const fn new(limit: u8) -> Result<Self, ValueError> {
        if limit == 0 || limit > Self::MAX {
            return Err(ValueError::OutOfRange);
        }
        Ok(Self(limit))
    }

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// `Acquire` mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AcquireMode {
    /// Only when no lease is active.
    Unleased,
    /// Replace another grant's lease after the user confirmed it against the latest snapshot.
    Replace,
}

impl AcquireMode {
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Unleased => "unleased",
            Self::Replace => "replace",
        }
    }
}

/// One model operation a setting may declare.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ModelOperation {
    OpenAiResponses,
    OpenAiChatCompletions,
    AnthropicMessages,
    GeminiGenerateContent,
    GeminiEmbedContent,
}

impl ModelOperation {
    pub const ALL: [Self; 5] = [
        Self::OpenAiResponses,
        Self::OpenAiChatCompletions,
        Self::AnthropicMessages,
        Self::GeminiGenerateContent,
        Self::GeminiEmbedContent,
    ];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::OpenAiResponses => "openai.responses",
            Self::OpenAiChatCompletions => "openai.chat_completions",
            Self::AnthropicMessages => "anthropic.messages",
            Self::GeminiGenerateContent => "gemini.generate_content",
            Self::GeminiEmbedContent => "gemini.embed_content",
        }
    }

    const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// A non-empty set of [`ModelOperation`]s. Iterates in contract tag order.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct ModelOperations(u8);

impl ModelOperations {
    /// # Errors
    /// [`ValueError::Invalid`] for an empty list or a repeated operation.
    pub fn new(operations: &[ModelOperation]) -> Result<Self, ValueError> {
        let mut bits = 0u8;
        for op in operations {
            if bits & op.bit() != 0 {
                return Err(ValueError::Invalid);
            }
            bits |= op.bit();
        }
        if bits == 0 {
            return Err(ValueError::Invalid);
        }
        Ok(Self(bits))
    }

    #[must_use]
    pub fn contains(self, op: ModelOperation) -> bool {
        self.0 & op.bit() != 0
    }

    pub fn iter(self) -> impl Iterator<Item = ModelOperation> {
        ModelOperation::ALL
            .into_iter()
            .filter(move |op| self.contains(*op))
    }
}

impl core::fmt::Debug for ModelOperations {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// The exact slot a session talks to and the grant it uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Target {
    pub instance_id: Id16,
    pub epoch: Id16,
    pub profile_id: ProfileId,
    pub slot_id: Id16,
    pub grant_id: Id16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_follow_the_contract() {
        assert!(Seq::new(0).is_err());
        assert_eq!(Seq::new(u64::MAX).map(Seq::get), Ok(u64::MAX));
        assert!(RequestId::new(0).is_err());
        assert!(SettingRev::new(0).is_ok());
        assert!(SettingRev::new(u64::MAX).is_err());
        assert!(SettingRev::new(u64::MAX - 1).is_ok());
        assert!(CredentialRev::new(0).is_err());
        assert!(CredentialRev::new(u64::MAX).is_err());
        assert!(CredentialRev::new(u64::MAX - 1).is_ok());
        assert!(LeaseTtl::from_millis(999).is_err());
        assert!(LeaseTtl::from_millis(1_000).is_ok());
        assert!(LeaseTtl::from_millis(900_000).is_ok());
        assert!(LeaseTtl::from_millis(900_001).is_err());
        assert!(PageLimit::new(0).is_err());
        assert!(PageLimit::new(16).is_ok());
        assert!(PageLimit::new(17).is_err());
    }

    #[test]
    fn operations_are_a_non_empty_set_in_tag_order() {
        use ModelOperation::*;
        assert!(ModelOperations::new(&[]).is_err());
        assert!(ModelOperations::new(&[AnthropicMessages, AnthropicMessages]).is_err());
        let set = ModelOperations::new(&[GeminiEmbedContent, OpenAiResponses]).unwrap();
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            [OpenAiResponses, GeminiEmbedContent]
        );
        assert_eq!(
            ModelOperations::new(&ModelOperation::ALL)
                .unwrap()
                .iter()
                .count(),
            5
        );
    }
}
