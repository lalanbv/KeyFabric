//! KeyNexus C ABI (KF-18). Not implemented yet.
//!
//! 当前仅在编译期核对受管尝试将依赖的宿主签名。没有对外导出、运行期注册或认证操作。

use keynexus_core::AuthBuffer;
use keynexus_host::{
    DialedConnectionEvidence, LocalNexusRuntime, PreparedAttempt, VerifiedConnection,
};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{AdmissionRecord, EgressNetworkPolicy, NexusError, ProfileId};

/// <summary>准备阶段返回持有宿主登记的单次尝试。后续查验和准入只借用它。</summary>
const _: fn(&LocalNexusRuntime, &ProfileId) -> Result<PreparedAttempt, NexusError> =
    LocalNexusRuntime::prepare_selected_dispatch;

/// <summary>核验入口必须同时接收实际连接证据和出网策略。</summary>
const _: fn(
    &PreparedAttempt,
    &DialedConnectionEvidence,
    &EgressNetworkPolicy,
) -> Result<VerifiedConnection, NexusError> = VerifiedConnection::verify_with_egress_policy;

/// <summary>准入只将认证数据写入有界缓冲，结果记录不转移尝试所有权。</summary>
const _: fn(
    &LocalNexusRuntime,
    &PreparedAttempt,
    &VerifiedConnection,
    &mut AuthBuffer<MAX_API_KEY_LEN>,
) -> Result<AdmissionRecord, NexusError> = LocalNexusRuntime::admit_prepared_auth_record_into;

/// <summary>取消通过借用标记尝试，保留后续清理所需的登记。</summary>
const _: fn(&PreparedAttempt) = PreparedAttempt::cancel;

/// <summary>结束时消耗尝试所有权，释放登记与名额。</summary>
const _: fn(PreparedAttempt) = PreparedAttempt::finish;
