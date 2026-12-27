//! What differs between providers. Everything else is shared by all of them.

use keynexus_types::limits::MAX_CATALOG_PAGE_ITEMS;
use keynexus_types::{
    AllowedOperations, CanonicalDestination, CatalogModelItem, DisplayLabel, OperationKind,
    ProbeResultCode, ProviderModelId, UpstreamPageToken,
};

use crate::json::Malformed;
use crate::{anthropic, openai};

pub(crate) trait Dialect: Sync {
    /// Header that carries the key, and what stands before the key in it.
    fn auth_header(&self) -> (&'static str, &'static str);

    /// Further headers of every request.
    fn headers(&self) -> &'static [(&'static str, &'static str)];

    /// Path of the model list, relative to the base URL.
    fn list_path(&self) -> &'static str;

    /// Query for one page of at most `limit` models, starting with `?`.
    fn list_query(&self, limit: usize, after: Option<&UpstreamPageToken>) -> String;

    /// Whether the model list at this address is known to refuse requests without a valid key.
    ///
    /// Compatible services may serve the list to anyone, or accept any key, and then a `200`
    /// proves nothing about the key.
    fn list_requires_key(&self, destination: &CanonicalDestination) -> bool;

    fn parse_models(&self, body: &[u8]) -> Result<ModelPage, Malformed>;

    /// Path and body of one minimal, fixed, non-streaming request.
    fn inference(&self, operation: OperationKind, model: &ProviderModelId) -> (String, String);

    /// Checks that a `200` body is a finished answer to `operation`. The answer is dropped.
    fn check_inference(&self, operation: OperationKind, body: &[u8]) -> Result<(), Malformed>;

    /// The result if a `403` or `404` to an inference request names the model as the reason.
    fn blames_model(&self, status: u16, body: &[u8]) -> Option<ProbeResultCode>;
}

/// The dialect an operation belongs to, or `None` where it is not known yet.
pub(crate) fn of(operation: OperationKind) -> Option<&'static dyn Dialect> {
    match operation {
        OperationKind::OpenAiResponses | OperationKind::OpenAiChatCompletions => {
            Some(&openai::OpenAi)
        }
        OperationKind::AnthropicMessages => Some(&anthropic::Anthropic),
        OperationKind::GeminiGenerateContent | OperationKind::GeminiEmbedContent => None,
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct ModelPage {
    pub(crate) items: Vec<CatalogModelItem>,
    pub(crate) next: Option<UpstreamPageToken>,
    /// Something of this page or after it is missing and cannot be fetched.
    pub(crate) truncated: bool,
}

impl ModelPage {
    /// Adds a model. The lists say nothing reliable about operations, so none is claimed.
    pub(crate) fn push(&mut self, id: String, label: Option<String>) {
        match ProviderModelId::new(id) {
            Ok(id) if self.items.len() < MAX_CATALOG_PAGE_ITEMS => {
                // A label that does not fit is left out rather than cut.
                let label = label.and_then(|label| DisplayLabel::new(label).ok());
                let none = AllowedOperations::empty();
                self.items.push(CatalogModelItem::new(id, label, none));
            }
            // Over the page limit, or an identifier the host does not accept.
            _ => self.truncated = true,
        }
    }

    /// Records that more models follow. Without a usable token they cannot be asked for.
    pub(crate) fn continue_after(&mut self, token: Option<&str>) {
        self.next = token.and_then(|token| UpstreamPageToken::new(token).ok());
        self.truncated |= self.next.is_none();
    }
}

/// Appends `text` as the value of a query parameter.
pub(crate) fn push_query_value(query: &mut String, text: &str) {
    for &byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            query.push(byte as char);
        } else {
            query.push_str(&format!("%{byte:02X}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_keeps_what_fits_and_says_so() {
        let mut page = ModelPage::default();
        for i in 0..MAX_CATALOG_PAGE_ITEMS {
            page.push(format!("m{i}"), None);
        }
        assert!(!page.truncated);
        page.push("one more".into(), None);
        assert_eq!((page.items.len(), page.truncated), (256, true));

        for id in ["", "a\0b", &"x".repeat(257)] {
            let mut page = ModelPage::default();
            page.push(id.into(), None);
            page.push("ok".into(), Some("x".repeat(65)));
            page.push("ok2".into(), Some("Label".into()));
            assert_eq!((page.items.len(), page.truncated), (2, true));
            assert_eq!(page.items[0].display_label, None);
            assert_eq!(
                page.items[1].display_label.as_ref().unwrap().as_str(),
                "Label"
            );
        }
    }

    #[test]
    fn a_page_without_a_usable_token_is_partial() {
        for (token, usable) in [
            (Some("m"), true),
            (None, false),
            (Some(""), false),
            (Some("https://x"), false),
        ] {
            let mut page = ModelPage::default();
            page.continue_after(token);
            assert_eq!((page.next.is_some(), page.truncated), (usable, !usable));
        }
    }

    #[test]
    fn a_query_value_is_data_not_syntax() {
        let mut query = String::new();
        push_query_value(&mut query, "a&limit=1/ü#%2f");
        assert_eq!(query, "a%26limit%3D1%2F%C3%BC%23%252f");
    }
}
