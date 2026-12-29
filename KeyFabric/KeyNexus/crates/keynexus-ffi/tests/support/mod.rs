//! A host with two settings, driven through the C functions only.

#![allow(dead_code)]

use core::mem::{MaybeUninit, size_of};
use core::ptr::{null, null_mut};

use keynexus_ffi::*;

pub const KEY: &[u8] = b"kf-synthetic-a";
pub const PEER: [u8; 4] = [93, 184, 216, 34];

pub fn text(value: &str) -> kf_text64_t {
    let mut bytes = [0; 64];
    bytes[..value.len()].copy_from_slice(value.as_bytes());
    kf_text64_t {
        len: value.len() as u8,
        bytes,
    }
}

pub fn long_text(value: &str) -> kf_text256_t {
    let mut bytes = [0; 256];
    bytes[..value.len()].copy_from_slice(value.as_bytes());
    kf_text256_t {
        len: value.len() as u16,
        bytes,
    }
}

pub fn view(bytes: &[u8]) -> kf_bytes_view_t {
    kf_bytes_view_t {
        ptr: bytes.as_ptr(),
        len: bytes.len(),
    }
}

pub const NO_VIEW: kf_bytes_view_t = kf_bytes_view_t {
    ptr: null(),
    len: 0,
};

/// Only for the structures of the ABI: integers, raw pointers and byte arrays.
pub fn garbage<T: Copy>() -> T {
    let mut value = MaybeUninit::<T>::uninit();
    // SAFETY: every bit pattern is valid, see above.
    unsafe {
        value.as_mut_ptr().write_bytes(0xaa, 1);
        value.assume_init()
    }
}

/// A structure with its header filled in and garbage behind it.
#[macro_export]
macro_rules! sized {
    ($type:ident) => {{
        let mut value: $type = $crate::support::garbage();
        value.size = core::mem::size_of::<$type>() as u32;
        value.version = KF_STRUCT_VERSION;
        value
    }};
}

pub fn setting(base_url: &str, seed: u8) -> kf_local_setting_t {
    kf_local_setting_t {
        size: size_of::<kf_local_setting_t>() as u32,
        version: KF_STRUCT_VERSION,
        operations: KF_OP_OPENAI_RESPONSES | KF_OP_OPENAI_CHAT_COMPLETIONS,
        reserved: 0,
        binding_id: kf_id16_t { bytes: [seed; 16] },
        base_url: view(base_url.as_bytes()),
        provider_id: text("openai"),
        endpoint_id: text("primary"),
        label: text("Synthetic"),
        reserved_tail: [0; 5],
    }
}

pub fn model(id: &str, enabled: bool) -> kf_model_spec_t {
    kf_model_spec_t {
        operations: KF_OP_OPENAI_RESPONSES,
        enabled: enabled.into(),
        reserved: 0,
        provider_model_id: long_text(id),
        label: text("Model"),
        reserved_tail: [0; 3],
    }
}

/// The identifiers of one registered setting.
#[derive(Clone, Copy, Default)]
pub struct Ids {
    pub setting: kf_id16_t,
    pub slot: kf_id16_t,
    /// An enabled and a disabled model.
    pub models: [kf_id16_t; 2],
}

pub const URLS: [&str; 2] = [
    "https://a.example.invalid/v1",
    "https://b.example.invalid/v1",
];

pub fn builder() -> *mut kf_nexus_builder_t {
    let mut builder = null_mut();
    // SAFETY: valid pointers.
    unsafe {
        assert_eq!(
            kf_nexus_builder_create(&text("ffi-test"), &mut builder),
            KF_OK
        );
        let add = kf_nexus_builder_add_profile(builder, &text("main"), &text("Main"));
        assert_eq!(add, KF_OK);
    }
    builder
}

pub fn add_setting(builder: *mut kf_nexus_builder_t, new: &kf_local_setting_t) -> (u32, Ids) {
    let mut ids = Ids::default();
    let models = [model("fast", true), model("slow", false)];
    // SAFETY: valid pointers and matching lengths.
    let status = unsafe {
        kf_nexus_builder_add_setting(
            builder,
            &text("main"),
            new,
            models.as_ptr(),
            models.len(),
            &mut ids.setting,
            &mut ids.slot,
            ids.models.as_mut_ptr(),
        )
    };
    (status, ids)
}

/// Stops and frees everything at the end, also after a failed assertion.
pub struct Host {
    pub nexus: *mut kf_nexus_t,
    pub settings: [Ids; 2],
    pub admins: [*mut kf_local_admin_t; 2],
}

// SAFETY: every function of the library may be called from any thread.
unsafe impl Sync for Host {}

impl Host {
    /// No key and no selection yet.
    pub fn new() -> Self {
        let mut builder = builder();
        let settings = [0, 1].map(|n| {
            let (status, ids) = add_setting(builder, &setting(URLS[n], n as u8 + 1));
            assert_eq!(status, KF_OK);
            ids
        });
        let mut nexus = null_mut();
        let mut admins = [null_mut(); 2];
        // SAFETY: valid pointers and living handles.
        unsafe {
            assert_eq!(kf_nexus_start(builder, &mut nexus), KF_OK);
            assert_eq!(kf_nexus_builder_release(&mut builder), KF_OK);
            for (admin, ids) in admins.iter_mut().zip(&settings) {
                assert_eq!(kf_local_admin_open(nexus, &ids.slot, admin), KF_OK);
            }
        }
        Self {
            nexus,
            settings,
            admins,
        }
    }

    /// The first setting has [`KEY`] at rev 1 and is selected at selection rev 1.
    pub fn ready() -> Self {
        let host = Self::new();
        assert_eq!(host.set_key(0, 0, KEY), (KF_OK, 1));
        assert_eq!(host.select(0, 0, 0, KF_OP_OPENAI_RESPONSES), (KF_OK, 1));
        host
    }

    pub fn set_key(&self, nth: usize, if_rev: u64, key: &[u8]) -> (u32, u64) {
        let mut rev = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_local_set_key(self.admins[nth], if_rev, view(key), &mut rev) };
        (status, rev)
    }

    pub fn block(&self, nth: usize) -> (u32, u64) {
        let mut rev = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_local_block_and_disarm(self.admins[nth], &mut rev) };
        (status, rev)
    }

    pub fn slot(&self, nth: usize) -> kf_local_slot_t {
        let mut slot = sized!(kf_local_slot_t);
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_local_slot_snapshot(self.admins[nth], &mut slot) };
        assert_eq!(status, KF_OK);
        slot
    }

    pub fn select(&self, nth: usize, model: usize, expected: u64, operation: u32) -> (u32, u64) {
        let ids = &self.settings[nth];
        let mut rev = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            kf_nexus_select(
                self.nexus,
                &text("main"),
                expected,
                &ids.setting,
                &ids.models[model],
                operation,
                &mut rev,
            )
        };
        (status, rev)
    }

    pub fn prepare(&self) -> Result<Attempt, u32> {
        let mut attempt = null_mut();
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_attempt_prepare(self.nexus, &text("main"), &mut attempt) };
        assert_eq!(attempt.is_null(), status != KF_OK);
        if status == KF_OK {
            Ok(Attempt(attempt))
        } else {
            Err(status)
        }
    }

    pub fn stop(&self, timeout_ms: u32) -> u32 {
        // SAFETY: living handle.
        unsafe { kf_nexus_stop(self.nexus, timeout_ms) }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        // SAFETY: living handles or null, and valid owners.
        unsafe {
            for admin in &mut self.admins {
                kf_local_admin_release(admin);
            }
            if !self.nexus.is_null() {
                self.stop(1_000);
            }
            let destroyed = kf_nexus_destroy(&mut self.nexus);
            assert!(std::thread::panicking() || destroyed == KF_OK);
        }
    }
}

/// Finished on drop.
pub struct Attempt(pub *mut kf_attempt_t);

// SAFETY: every function of the library may be called from any thread.
unsafe impl Sync for Attempt {}

/// A buffer filled with old bytes, and what a call left in it.
pub struct Memory(pub Vec<u8>);

impl Memory {
    pub fn dirty() -> Self {
        Self(vec![0x5a; KF_MAX_KEY_BYTES as usize])
    }

    pub fn auth(&mut self) -> kf_auth_buffer_t {
        kf_auth_buffer_t {
            ptr: self.0.as_mut_ptr(),
            capacity: self.0.len(),
            len: 12,
        }
    }

    pub fn reveal(&mut self) -> kf_reveal_buffer_t {
        kf_reveal_buffer_t {
            ptr: self.0.as_mut_ptr(),
            capacity: self.0.len(),
            len: 12,
        }
    }

    /// The key, after checking that nothing else is left behind it.
    pub fn key(&self, len: usize) -> &[u8] {
        let (key, rest) = self.0.split_at(len);
        assert!(rest.iter().all(|&byte| byte == 0));
        key
    }
}

impl Attempt {
    pub fn info(&self) -> kf_attempt_info_t {
        let mut info = sized!(kf_attempt_info_t);
        // SAFETY: living handle and valid pointers.
        assert_eq!(unsafe { kf_attempt_info(self.0, &mut info) }, KF_OK);
        info
    }

    pub fn cancel(&self) {
        // SAFETY: living handle.
        assert_eq!(unsafe { kf_attempt_cancel(self.0) }, KF_OK);
    }

    /// The status, the revision and the key. After an error all are empty.
    pub fn admit(
        &self,
        connection: &kf_connection_evidence_t,
        policy: &kf_egress_policy_t,
    ) -> (u32, u64, Vec<u8>) {
        let mut memory = Memory::dirty();
        let mut buffer = memory.auth();
        let mut admission = kf_admission_t { credential_rev: 77 };
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            kf_attempt_admit_auth(self.0, connection, policy, &mut buffer, &mut admission)
        };
        let key = memory.key(buffer.len).to_vec();
        if status != KF_OK {
            assert!(key.is_empty());
            assert_eq!(admission.credential_rev, 0);
        }
        (status, admission.credential_rev, key)
    }

    /// On the connection that the first setting needs.
    pub fn send(&self) -> (u32, u64, Vec<u8>) {
        self.admit(&connection(), &public())
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        // SAFETY: a living handle or null, and a valid owner.
        let finished = unsafe { kf_attempt_finish(&mut self.0) };
        assert!(std::thread::panicking() || finished == KF_OK);
    }
}

pub fn connection() -> kf_connection_evidence_t {
    let mut peer_ip = [0; 16];
    peer_ip[..4].copy_from_slice(&PEER);
    kf_connection_evidence_t {
        size: size_of::<kf_connection_evidence_t>() as u32,
        version: KF_STRUCT_VERSION,
        tls_boundary: KF_TLS_DIRECT,
        tls_chain_verified: 1,
        followed_redirect: 0,
        reused_from_pool: 0,
        peer_ip_len: 4,
        peer_ip,
        pool_policy_epoch: 0,
        current_policy_epoch: 0,
        dialed_base_url: view(URLS[0].as_bytes()),
        tls_server_name: view(b"a.example.invalid"),
        proxy_authority: NO_VIEW,
    }
}

/// Public addresses, without a proxy.
pub fn public() -> kf_egress_policy_t {
    kf_egress_policy_t {
        size: size_of::<kf_egress_policy_t>() as u32,
        version: KF_STRUCT_VERSION,
        tls_boundary: KF_TLS_DIRECT,
        allow_loopback: 0,
        allow_private_network: 0,
        allow_link_local: 0,
        allow_cgnat: 0,
        approved_proxy_authority: NO_VIEW,
    }
}
