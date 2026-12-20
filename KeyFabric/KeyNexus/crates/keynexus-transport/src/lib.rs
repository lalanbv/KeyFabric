#![deny(unsafe_code)]

//! <summary>宿主本机传输的可选接线入口。默认构建不引入控制运行期，也不打开端点。</summary>
//! <remarks>平台适配器负责监听、对端核验、TLS 与实际读写。宿主统一判定分帧、连接时限和派发。</remarks>
#![cfg_attr(
    feature = "control",
    doc = r#"
开启 `control` 后，传输调用方只依赖本模块即可交回已核验的对端。实际核验由平台完成。

```
use keynexus_transport::{NexusError, VerifiedPeerIdentity, WireConnection};

fn on_verified_peer(
    connection: &mut WireConnection,
    peer: VerifiedPeerIdentity,
) -> Result<u64, NexusError> {
    connection.finish_handshake(peer)?;
    connection.remaining_ms()
}
```
"#
)]

// The TLS layer has no platform code; without an endpoint to use it on, only tests need it.
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
mod accept;
#[cfg(any(all(windows, feature = "control"), test))]
mod acl;
#[cfg(all(feature = "control", any(windows, target_os = "linux", test)))]
mod der;
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
mod endpoint;
#[cfg(all(feature = "control", any(windows, target_os = "linux", test)))]
mod identity;
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
mod serve;
#[cfg(all(feature = "control", any(windows, target_os = "linux", test)))]
mod stream;
#[cfg(all(feature = "control", any(windows, target_os = "linux", test)))]
mod tls;

#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
pub use accept::{AcceptError, ConnectionError, SecureConnection, TlsAcceptor};
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
pub use endpoint::{EndpointError, Incoming, Listener, Publication, RunDirectory};
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
pub use identity::{IdentityError, ServerIdentity};
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
pub use serve::ServeError;
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
pub use tls::ClientRoots;

#[cfg(feature = "control")]
pub use keynexus_host::ControlRuntime;
#[cfg(feature = "control")]
pub use keynexus_host::wire::{
    FrameReadAccumulator, SecretWireFrameBuffer, WireConnection, WireDispatchAction, WirePhase,
};
#[cfg(feature = "control")]
pub use keynexus_types::{CertFingerprint, ControlRuntimeId, NexusError, VerifiedPeerIdentity};
