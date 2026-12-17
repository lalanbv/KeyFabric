#![forbid(unsafe_code)]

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

#[cfg(feature = "control")]
pub use keynexus_host::ControlRuntime;
#[cfg(feature = "control")]
pub use keynexus_host::wire::{
    FrameReadAccumulator, SecretWireFrameBuffer, WireConnection, WireDispatchAction, WirePhase,
};
#[cfg(feature = "control")]
pub use keynexus_types::{CertFingerprint, ControlRuntimeId, NexusError, VerifiedPeerIdentity};
