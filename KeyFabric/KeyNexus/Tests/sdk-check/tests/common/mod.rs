//! 多个测试共用的连接证据。

use keynexus_host::DialedConnectionEvidence;
use keynexus_types::{CanonicalDestination, TlsBoundary};

/// 直连公网地址、证书已验证的新连接。配合 `EgressNetworkPolicy::public_direct` 使用。
pub fn direct_evidence(
    destination: &CanonicalDestination,
    server_name: &str,
) -> DialedConnectionEvidence {
    DialedConnectionEvidence {
        dialed_destination: destination.clone(),
        resolved_ip: "93.184.216.34".parse().unwrap(),
        verified_tls_server_name: server_name.to_owned(),
        tls_chain_verified: true,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: false,
        pool_policy_epoch: 0,
        current_policy_epoch: 0,
    }
}
