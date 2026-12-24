//! 槽准入量测的预期值只取自夹具，避免用被测结果反推预期。

use keynexus_types::{AdmissionRecord, HostRunId, NexusError, SlotId};

/// <summary>根据已知写入次序、目标和输入长度构造独立的成功预期。</summary>
pub(super) fn expected(
    host_run_id: HostRunId,
    slot_id: SlotId,
    credential_rev: u64,
    len: usize,
) -> AdmissionRecord {
    AdmissionRecord {
        host_run_id,
        slot_id,
        credential_rev,
        len,
    }
}

/// <summary>只比较公开的记录和清理前的输出长度，失败时不格式化输出内容。</summary>
pub(super) fn check(
    actual: Result<AdmissionRecord, NexusError>,
    written: usize,
    expected: Result<AdmissionRecord, NexusError>,
) {
    match expected {
        Ok(record) => {
            assert!(actual == Ok(record), "准入成功记录不符");
            assert_eq!(written, record.len, "准入输出长度不符");
        }
        Err(error) => {
            rejected(actual.err(), written, error);
        }
    }
}

/// <summary>拒绝必须同时满足精确错误码与空输出，不能只判断返回了某种错误。</summary>
pub(super) fn rejected(actual: Option<NexusError>, written: usize, expected: NexusError) {
    assert_eq!(actual, Some(expected), "准入拒绝原因不符");
    assert_eq!(written, 0, "拒绝后输出非空");
}
