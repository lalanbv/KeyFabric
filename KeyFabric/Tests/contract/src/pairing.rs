//! Offline shape and association checking for the pairing material vectors.

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer};

use crate::{Id16, Rejection, decode_json_object, parse, settings_request::valid_settings_text};

pub const REVISION: &str = "pairing-materials-1";
pub const MAX_REGISTRY_BYTES: usize = 2_048;
pub const MAX_MATERIAL_BYTES: usize = 8_192;

#[derive(Debug, Eq, PartialEq)]
pub enum PairingRejection {
    InvalidMaterial(Rejection),
    Forbidden,
}

impl From<Rejection> for PairingRejection {
    fn from(rejection: Rejection) -> Self {
        Self::InvalidMaterial(rejection)
    }
}

impl PairingRejection {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidMaterial(rejection) => rejection.code(),
            Self::Forbidden => "FORBIDDEN",
        }
    }
}

#[derive(Default)]
pub struct Documents<'input> {
    pub registry: Option<&'input [u8]>,
    pub locator: Option<&'input [u8]>,
    pub offer: Option<&'input [u8]>,
    pub approval: Option<&'input [u8]>,
    pub binding: Option<&'input [u8]>,
}

#[derive(Deserialize)]
#[serde(try_from = "u8")]
struct VersionZero;

impl TryFrom<u8> for VersionZero {
    type Error = &'static str;

    fn try_from(version: u8) -> Result<Self, Self::Error> {
        if version == 0 {
            Ok(Self)
        } else {
            Err("unsupported material version")
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Registry {
    #[serde(rename = "versions")]
    _versions: [VersionZero; 1],
    instance_id: Id16,
    #[serde(rename = "epoch")]
    _epoch: Id16,
    #[serde(default, deserialize_with = "present")]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Locator {
    #[serde(rename = "versions")]
    _versions: [VersionZero; 1],
    instance_id: Id16,
    epoch: Id16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Offer {
    #[serde(rename = "version")]
    _version: VersionZero,
    offer_id: Id16,
    instance_id: Id16,
    epoch: Id16,
    client_ca_der: String,
    client_leaf_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Approval {
    #[serde(rename = "version")]
    _version: VersionZero,
    offer_id: Id16,
    instance_id: Id16,
    epoch: Id16,
    profile_id: String,
    slot_id: Id16,
    grant_id: Id16,
    capabilities: Vec<String>,
    grant_ttl_ms: u32,
    server_ca_der: String,
    server_leaf_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Binding {
    #[serde(rename = "version")]
    _version: VersionZero,
    offer_id: Id16,
    instance_id: Id16,
    epoch: Id16,
    profile_id: String,
    slot_id: Id16,
    grant_id: Id16,
    #[serde(rename = "bindingId")]
    _binding_id: Id16,
    audience: String,
    base_url: String,
    dialect: String,
    #[serde(deserialize_with = "required_nullable")]
    api_version: Option<String>,
    auth_scheme: String,
    #[serde(deserialize_with = "required_nullable")]
    scope: Option<String>,
    tls_boundary: String,
    #[serde(rename = "settingId", default, deserialize_with = "present")]
    _setting_id: Option<Id16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExpectedTarget {
    instance_id: Id16,
    epoch: Id16,
    profile_id: String,
    slot_id: Id16,
}

fn required_nullable<'input, D, T>(input: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'input>,
    T: Deserialize<'input>,
{
    Option::deserialize(input)
}

fn present<'input, D, T>(input: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'input>,
    T: Deserialize<'input>,
{
    T::deserialize(input).map(Some)
}

fn material<'input, T: Deserialize<'input>>(
    body: Option<&'input [u8]>,
    maximum: usize,
) -> Result<Option<T>, Rejection> {
    body.map(|body| {
        if body.len() > maximum {
            return Err(Rejection::LimitExceeded);
        }
        parse(decode_json_object(body)?)
    })
    .transpose()
}

fn valid_identifier(text: &str, allow_plus: bool) -> bool {
    (1..=64).contains(&text.len())
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-')
                || (allow_plus && byte == b'+')
        })
}

fn valid_certificate(ca: &str, fingerprint: &str) -> bool {
    // The fixture validates the public material's encoding. TLS validates the certificate.
    URL_SAFE_NO_PAD
        .decode(ca)
        .is_ok_and(|bytes| (1..=4_096).contains(&bytes.len()))
        && fingerprint.len() == 64
        && fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_capabilities(capabilities: &[String]) -> bool {
    let present: HashSet<_> = capabilities.iter().map(String::as_str).collect();
    present.len() == capabilities.len()
        && present.iter().all(|capability| {
            matches!(
                *capability,
                "inspect" | "write" | "renew" | "get_key" | "preview_config" | "edit_own_settings"
            )
        })
        && (!present.contains("write") || present.contains("inspect"))
        && (!present.contains("renew") || present.contains("write"))
        && (!present.contains("preview_config") || present.contains("inspect"))
        && (!present.contains("edit_own_settings") || present.contains("preview_config"))
}

fn valid_base_url(base_url: &str) -> bool {
    (9..=1_024).contains(&base_url.len())
        && base_url
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
        && base_url
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'?' | b'#' | b'\\' | b'@'))
}

impl Registry {
    fn validate(&self, name: &str) -> Result<(), Rejection> {
        let expected = format!("{}.json", hex::encode(self.instance_id.0));
        let label_valid = self
            .label
            .as_deref()
            .is_none_or(|label| label.is_empty() || valid_settings_text(label, 64));
        if name == expected && label_valid {
            Ok(())
        } else {
            Err(Rejection::BadRequest)
        }
    }
}

impl Approval {
    fn valid(&self) -> bool {
        valid_identifier(&self.profile_id, false)
            && valid_capabilities(&self.capabilities)
            && (1_000..=3_600_000).contains(&self.grant_ttl_ms)
            && valid_certificate(&self.server_ca_der, &self.server_leaf_sha256)
    }

    fn needs_binding(&self) -> bool {
        self.capabilities
            .iter()
            .any(|capability| matches!(capability.as_str(), "write" | "get_key"))
    }
}

impl Binding {
    fn valid(&self) -> bool {
        valid_identifier(&self.profile_id, false)
            && valid_identifier(&self.dialect, false)
            && valid_settings_text(&self.audience, 128)
            && valid_base_url(&self.base_url)
            && matches!(
                self.auth_scheme.as_str(),
                "bearer" | "x-api-key" | "x-goog-api-key"
            )
            && matches!(
                self.tls_boundary.as_str(),
                "direct" | "proxy-tunnel" | "approved-termination"
            )
            && self
                .api_version
                .as_deref()
                .is_none_or(|version| valid_identifier(version, true))
            && self
                .scope
                .as_deref()
                .is_none_or(|scope| valid_settings_text(scope, 128))
    }

    fn matches_approval(&self, approval: &Approval) -> bool {
        self.offer_id.0 == approval.offer_id.0
            && self.profile_id == approval.profile_id
            && self.slot_id.0 == approval.slot_id.0
            && self.grant_id.0 == approval.grant_id.0
    }
}

fn runtime(instance: &Id16, epoch: &Id16) -> ([u8; 16], [u8; 16]) {
    (instance.0, epoch.0)
}

fn matches_association(
    expected: Option<&ExpectedTarget>,
    locator: Option<&Locator>,
    offer: Option<&Offer>,
    approval: Option<&Approval>,
    binding: Option<&Binding>,
) -> bool {
    let identities = [
        expected.map(|item| runtime(&item.instance_id, &item.epoch)),
        locator.map(|item| runtime(&item.instance_id, &item.epoch)),
        offer.map(|item| runtime(&item.instance_id, &item.epoch)),
        approval.map(|item| runtime(&item.instance_id, &item.epoch)),
        binding.map(|item| runtime(&item.instance_id, &item.epoch)),
    ];
    let mut identities = identities.into_iter().flatten();
    if let Some(first) = identities.next() {
        if identities.any(|identity| identity != first) {
            return false;
        }
    }

    if let Some(expected) = expected {
        let selected = (expected.profile_id.as_str(), expected.slot_id.0);
        if approval.is_some_and(|item| (item.profile_id.as_str(), item.slot_id.0) != selected)
            || binding.is_some_and(|item| (item.profile_id.as_str(), item.slot_id.0) != selected)
        {
            return false;
        }
    }
    if let Some(offer) = offer {
        if approval.is_some_and(|item| item.offer_id.0 != offer.offer_id.0)
            || binding.is_some_and(|item| item.offer_id.0 != offer.offer_id.0)
        {
            return false;
        }
    }
    if let Some(approval) = approval {
        return match binding {
            Some(binding) => binding.matches_approval(approval),
            None => !approval.needs_binding(),
        };
    }
    true
}

pub fn evaluate(
    documents: Documents<'_>,
    registry_name: Option<&str>,
    expected_target: Option<&ExpectedTarget>,
) -> Result<(), PairingRejection> {
    let registry: Option<Registry> = material(documents.registry, MAX_REGISTRY_BYTES)?;
    let locator: Option<Locator> = material(documents.locator, MAX_MATERIAL_BYTES)?;
    let offer: Option<Offer> = material(documents.offer, MAX_MATERIAL_BYTES)?;
    let approval: Option<Approval> = material(documents.approval, MAX_MATERIAL_BYTES)?;
    let binding: Option<Binding> = material(documents.binding, MAX_MATERIAL_BYTES)?;

    match (&registry, registry_name) {
        (Some(registry), Some(name)) => registry.validate(name)?,
        (None, None) => {}
        _ => return Err(Rejection::BadRequest.into()),
    }
    if expected_target.is_some_and(|target| !valid_identifier(&target.profile_id, false))
        || offer.as_ref().is_some_and(|offer| {
            !valid_certificate(&offer.client_ca_der, &offer.client_leaf_sha256)
        })
        || approval.as_ref().is_some_and(|approval| !approval.valid())
        || binding.as_ref().is_some_and(|binding| !binding.valid())
    {
        return Err(Rejection::BadRequest.into());
    }
    if !matches_association(
        expected_target,
        locator.as_ref(),
        offer.as_ref(),
        approval.as_ref(),
        binding.as_ref(),
    ) {
        return Err(PairingRejection::Forbidden);
    }
    Ok(())
}
