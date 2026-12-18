/// <summary>匹配完整合成标记的文本或十进制字节序列。最后一个字节之后可以有轮换后缀。</summary>
pub(super) fn contains_marker(rendered: &str, marker: &str) -> bool {
    assert!(!marker.is_empty());
    let bytes = format!("{:?}", marker.as_bytes());
    let prefix = format!("{}, ", bytes.trim_end_matches(']'));
    rendered.contains(marker) || rendered.contains(&bytes) || rendered.contains(&prefix)
}
