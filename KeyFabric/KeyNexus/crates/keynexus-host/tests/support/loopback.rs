//! 真实回环 HTTPS 夹具的直连证据。

use std::net::{SocketAddr, TcpStream};

use keynexus_host::DialedConnectionEvidence;
use keynexus_types::{CanonicalDestination, NexusError, TlsBoundary};

/// <summary>握手后核对实际对端、监听地址和拨号端口。仅凭相同的证书名不能区分两个回环上游。</summary>
pub fn evidence(
    socket: &TcpStream,
    listener: SocketAddr,
    destination: &CanonicalDestination,
    server_name: &str,
    tls_chain_verified: bool,
) -> Result<DialedConnectionEvidence, NexusError> {
    let peer = socket
        .peer_addr()
        .map_err(|_| NexusError::DestinationMismatch)?;
    if !peer.ip().is_loopback() || peer != listener || peer.port() != destination.port() {
        return Err(NexusError::DestinationMismatch);
    }
    Ok(DialedConnectionEvidence {
        dialed_destination: destination.clone(),
        resolved_ip: peer.ip(),
        verified_tls_server_name: server_name.to_owned(),
        tls_chain_verified,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: false,
        pool_policy_epoch: 0,
        current_policy_epoch: 0,
    })
}
