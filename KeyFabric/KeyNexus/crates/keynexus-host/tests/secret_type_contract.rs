#![forbid(unsafe_code)]

use std::fmt::{Debug, Display};
use std::mem::needs_drop;

use keynexus_core::{AuthBuffer, EpochMacKey, RevealBuffer, SecretBuffer, SecretInput};
#[cfg(feature = "control")]
use keynexus_core::{ExternalWriteCommand, PreparedExternalKeyRead};
#[cfg(feature = "control")]
use keynexus_host::wire::{
    FrameReadAccumulator, SecretWireFrameBuffer, WireConnection, WireDispatchAction,
    WireMethodRequest, WireRequest,
};

/// <summary>每项约束独立推导标记。没有该特性时只有通用实现，新增特性后两个实现均匹配，编译必须失败。</summary>
macro_rules! forbid_trait {
    ($subject:ty, $forbidden:path) => {{
        trait Select<Marker> {
            /// <summary>仅要求编译器唯一选中实现，不读取或构造被测值。</summary>
            fn check() {}
        }
        struct WithTrait;
        impl<Subject> Select<()> for Subject {}
        impl<Subject: $forbidden> Select<WithTrait> for Subject {}
        <$subject as Select<_>>::check();
    }};
}

/// <summary>不能将多个特性合并为联合约束，否则仅新增其中一项时不会失败。</summary>
macro_rules! secret_type {
    ($subject:ty) => {{
        forbid_trait!($subject, Clone);
        forbid_trait!($subject, Debug);
        forbid_trait!($subject, Display);
    }};
}

/// <summary>只对持有者要求析构逻辑；借用输入的源存储由调用方清理。</summary>
macro_rules! owned_secret {
    ($subject:ty) => {{
        secret_type!($subject);
        assert!(needs_drop::<$subject>(), stringify!($subject));
    }};
}

/// <summary>不依赖外控特性；同时覆盖默认容量和较小的调用方缓冲。</summary>
#[test]
fn local_secret_types_remain_restricted() {
    secret_type!(SecretInput<'static>);
    owned_secret!(SecretBuffer);
    owned_secret!(AuthBuffer);
    owned_secret!(AuthBuffer<8>);
    owned_secret!(RevealBuffer);
    owned_secret!(RevealBuffer<8>);
    owned_secret!(EpochMacKey);
}

/// <summary>同时检查外控帧与包裹它的请求和交付对象，避免外层类型独立引入便捷复制或格式化。</summary>
#[cfg(feature = "control")]
#[test]
fn control_secret_types_remain_restricted() {
    owned_secret!(ExternalWriteCommand);
    owned_secret!(PreparedExternalKeyRead);
    owned_secret!(FrameReadAccumulator);
    owned_secret!(SecretWireFrameBuffer);
    owned_secret!(WireMethodRequest);
    owned_secret!(WireRequest);
    owned_secret!(WireDispatchAction);
    owned_secret!(WireConnection);
}
