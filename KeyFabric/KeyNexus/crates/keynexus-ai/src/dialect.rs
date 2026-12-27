//! What differs between providers. Everything else is shared by all of them.

use keynexus_types::limits::MAX_CATALOG_PAGE_ITEMS;
use keynexus_types::{
    AllowedOperations, CanonicalDestination, CatalogModelItem, DisplayLabel, OperationKind,
    ProbeResultCode, ProviderModelId, UpstreamPageToken,
};

use crate::json::Malformed;
use crate::{anthropic, gemini, openai};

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

    /// <summary>默认方言只把模型放入正文。将模型放入路径的方言另行核查资源名。</summary>
    fn valid_model(&self, _model: &ProviderModelId) -> bool {
        true
    }

    /// Path and body of one minimal, fixed, non-streaming request.
    fn inference(&self, operation: OperationKind, model: &ProviderModelId) -> (String, String);

    /// Checks that a `200` body is a finished answer to `operation`. The answer is dropped.
    fn check_inference(&self, operation: OperationKind, body: &[u8]) -> Result<(), Malformed>;

    /// The result where the body of a refusal says more than its status. Asked for any `400`,
    /// and for a `403` or `404` to an inference request.
    fn explain(&self, status: u16, body: &[u8]) -> Option<ProbeResultCode>;
}

/// The dialect an operation belongs to.
pub(crate) fn of(operation: OperationKind) -> &'static dyn Dialect {
    match operation {
        OperationKind::OpenAiResponses | OperationKind::OpenAiChatCompletions => &openai::OpenAi,
        OperationKind::AnthropicMessages => &anthropic::Anthropic,
        OperationKind::GeminiGenerateContent | OperationKind::GeminiEmbedContent => &gemini::Gemini,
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
    /// Adds a model. `operations` are the ones the list itself names, if it does that.
    pub(crate) fn push(
        &mut self,
        id: String,
        label: Option<String>,
        operations: AllowedOperations,
    ) {
        match ProviderModelId::new(id) {
            Ok(id) if self.items.len() < MAX_CATALOG_PAGE_ITEMS => {
                // A label that does not fit is left out rather than cut.
                let label = label.and_then(|label| DisplayLabel::new(label).ok());
                self.items
                    .push(CatalogModelItem::new(id, label, operations));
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
            // 逐字节写入两个大写十六进制位，避免每个转义都分配格式化字符串。
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            query.push('%');
            query.push(HEX[(byte >> 4) as usize] as char);
            query.push(HEX[(byte & 15) as usize] as char);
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
            page.push(format!("m{i}"), None, AllowedOperations::empty());
        }
        assert!(!page.truncated);
        page.push("one more".into(), None, AllowedOperations::empty());
        assert_eq!((page.items.len(), page.truncated), (256, true));

        for id in ["", "a\0b", &"x".repeat(257)] {
            let mut page = ModelPage::default();
            page.push(id.into(), None, AllowedOperations::empty());
            page.push(
                "ok".into(),
                Some("x".repeat(65)),
                AllowedOperations::empty(),
            );
            page.push(
                "ok2".into(),
                Some("Label".into()),
                AllowedOperations::empty(),
            );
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

    /// <summary>禁止合并两组同名回答或提示反馈，即使其中一组为空也不能作成功证据。</summary>
    #[test]
    fn repeated_answer_containers_are_not_evidence() {
        for body in [
            r#"{"candidates":[{"finishReason":"STOP"}],"candidates":[]}"#,
            r#"{"candidates":[],"candida\u0074es":[{"finishReason":"STOP"}]}"#,
            r#"{"promptFeedback":{},"promptFeedback":{"blockReason":"SAFETY"}}"#,
        ] {
            assert_eq!(
                gemini::Gemini
                    .check_inference(OperationKind::GeminiGenerateContent, body.as_bytes()),
                Err(Malformed),
                "{body}"
            );
        }
    }

    /// <summary>只允许同一份错误提供分类依据，重复或拆开的对象沿用通用状态码。</summary>
    #[test]
    fn repeated_error_containers_do_not_classify_a_refusal() {
        let answers = [
            openai::OpenAi.explain(404, br#"{"error":{},"error":{"code":"model_not_found"}}"#),
            anthropic::Anthropic.explain(404, br#"{"type":"error","error":{"type":"not_found_error"},"error":{}}"#),
            gemini::Gemini.explain(400, br#"{"error":{"status":"INVALID_ARGUMENT"},"error":{"details":[{"reason":"API_KEY_INVALID"}]}}"#),
            gemini::Gemini.explain(400, br#"{"error":{"status":"INVALID_ARGUMENT","details":[],"details":[{"reason":"API_KEY_INVALID"}]}}"#),
        ];
        assert_eq!(answers, [None; 4]);
    }

    /// <summary>用于鉴别方言的标记即使不是其他厂商的列表，也只能出现一次。</summary>
    #[test]
    fn ambiguous_list_marker_is_not_an_anthropic_catalog() {
        assert_eq!(
            anthropic::Anthropic
                .parse_models(br#"{"object":"x","object":"y","data":[],"has_more":false}"#),
            Err(Malformed)
        );
    }
}
