//! 无套接字的测试夹具。真实 HTTPS 交接须另从已连接的套接字取证。

use keynexus_host::DialedConnectionEvidence;
use keynexus_types::{CanonicalDestination, TlsBoundary};

/// <summary>模拟新建直连。拨号目标和证书名各自来自测试输入，策略由测试独立指定。</summary>
pub fn synthetic_direct(
    destination: &CanonicalDestination,
    server_name: &str,
) -> DialedConnectionEvidence {
    let resolved_ip = match destination.host() {
        "localhost" | "127.0.0.1" => std::net::Ipv4Addr::LOCALHOST.into(),
        _ => [93, 184, 216, 34].into(),
    };
    DialedConnectionEvidence {
        dialed_destination: destination.clone(),
        resolved_ip,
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
