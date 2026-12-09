use std::collections::HashSet;

use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use crate::{Id16, Positive, Rejection, Version, parse};

use super::{Present, object, string_enum};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Target {
    instance_id: Id16,
    epoch: Id16,
    profile_id: String,
    slot_id: Id16,
}

impl Target {
    pub(super) fn decode(raw: &RawValue) -> Result<Self, Rejection> {
        let target: Self = object(raw)?;
        if !valid_label(&target.profile_id, false) {
            return Err(Rejection::BadRequest);
        }
        Ok(target)
    }
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
enum State {
    Blocked,
    Baseline,
    Leased,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Relation {
    #[serde(rename = "self")]
    Holder,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Snapshot<'frame> {
    instance_id: Id16,
    epoch: Id16,
    profile_id: String,
    slot_id: Id16,
    application_id: String,
    #[serde(deserialize_with = "nullable")]
    display_name: Option<String>,
    #[serde(deserialize_with = "nullable")]
    application_version: Option<String>,
    #[serde(deserialize_with = "nullable")]
    keynexus_sdk_version: Option<String>,
    #[serde(deserialize_with = "nullable")]
    slot_label: Option<String>,
    provider_id: String,
    endpoint_id: String,
    auth_mode: String,
    #[serde(deserialize_with = "string_enum")]
    state: State,
    rev: Version,
    policy_rev: Version,
    #[serde(deserialize_with = "nullable")]
    credential_rev: Option<Positive>,
    #[serde(deserialize_with = "nullable")]
    last_admitted_credential_rev: Option<Positive>,
    capabilities: Vec<String>,
    #[serde(rename = "externalWritesAllowed")]
    _external_writes_allowed: bool,
    #[serde(borrow)]
    lease: &'frame RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Lease<'frame> {
    #[serde(deserialize_with = "string_enum")]
    relation: Relation,
    #[serde(borrow, default)]
    lease_id: Present<'frame>,
    #[serde(borrow)]
    remaining_ms: &'frame RawValue,
}

// Force the field to be present even when its value is null.
pub(super) fn nullable<'frame, D: Deserializer<'frame>, T: Deserialize<'frame>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(deserializer)
}

pub(super) fn validate(raw: &RawValue, expected: &Target) -> Result<(), Rejection> {
    let snapshot: Snapshot<'_> = object(raw)?;
    if !snapshot.matches(expected)
        || snapshot.auth_mode != "api-key"
        || !snapshot.has_valid_labels()
        || !snapshot.has_valid_revisions()
        || !valid_capabilities(&snapshot.capabilities)
    {
        return Err(Rejection::BadRequest);
    }
    validate_lease(snapshot.lease, snapshot.state == State::Leased)
}

impl Snapshot<'_> {
    fn matches(&self, target: &Target) -> bool {
        self.instance_id.0 == target.instance_id.0
            && self.epoch.0 == target.epoch.0
            && self.profile_id == target.profile_id
            && self.slot_id.0 == target.slot_id.0
    }

    fn has_valid_labels(&self) -> bool {
        [&self.application_id, &self.provider_id, &self.endpoint_id]
            .into_iter()
            .all(|label| valid_label(label, false))
            && [&self.application_version, &self.keynexus_sdk_version]
                .into_iter()
                .flatten()
                .all(|version| valid_label(version, true))
            && [&self.display_name, &self.slot_label]
                .into_iter()
                .flatten()
                .all(|label| valid_display(label))
    }

    fn has_valid_revisions(&self) -> bool {
        let current = self.credential_rev.as_ref().map(|rev| rev.0.get());
        let last = self
            .last_admitted_credential_rev
            .as_ref()
            .map(|rev| rev.0.get());
        self.rev.0 < u64::MAX
            && self.policy_rev.0 <= self.rev.0
            && current.is_none() == (self.state == State::Blocked)
            && current.is_none_or(|rev| rev <= self.rev.0)
            && last.is_none_or(|rev| rev <= current.unwrap_or(self.rev.0))
    }
}

pub(super) fn valid_label(label: &str, allow_plus: bool) -> bool {
    (1..=64).contains(&label.len())
        && label.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-')
                || (allow_plus && byte == b'+')
        })
}

fn valid_display(label: &str) -> bool {
    label.len() <= 64
        && !label.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
}

fn valid_capabilities(capabilities: &[String]) -> bool {
    let unique: HashSet<_> = capabilities.iter().map(String::as_str).collect();
    unique.len() == capabilities.len()
        && unique.iter().all(|capability| {
            matches!(
                *capability,
                "inspect" | "write" | "renew" | "get_key" | "preview_config" | "edit_own_settings"
            )
        })
        && unique.contains("inspect")
        && (!unique.contains("renew") || unique.contains("write"))
        && (!unique.contains("edit_own_settings") || unique.contains("preview_config"))
}

fn validate_lease(raw: &RawValue, leased: bool) -> Result<(), Rejection> {
    if !leased {
        return if raw.get() == "null" {
            Ok(())
        } else {
            Err(Rejection::BadRequest)
        };
    }
    let lease: Lease<'_> = object(raw)?;
    let millis = lease.remaining_ms.get();
    if !millis.bytes().all(|byte| byte.is_ascii_digit()) || parse::<u32>(millis)? > 900_000 {
        return Err(Rejection::BadRequest);
    }
    match (lease.relation, lease.lease_id.0) {
        (Relation::Holder, Some(id)) => {
            parse::<Id16>(id.get())?;
            Ok(())
        }
        (Relation::Other, None) => Ok(()),
        _ => Err(Rejection::BadRequest),
    }
}
