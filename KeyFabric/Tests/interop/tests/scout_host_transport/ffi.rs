//! `keyscout-ffi` 的 C 函数经真实端点对真实宿主的对照（KF-18）。
//!
//! 只用 `keyscout.h` 中的函数与结构，不经 `ScoutSession`。预期取自
//! [C ABI](../../../../Docs/12-rust-sdk.md) §4 与头文件，宿主状态由宿主一侧的公开入口核对。

use std::mem::size_of;
use std::ptr::{null, null_mut};

use keyscout_ffi::*;

use super::*;

/// 预置好 `size` 与 `version` 的输出结构。
macro_rules! sized {
    ($type:ident) => {{
        let mut value: $type = blank();
        value.size = size_of::<$type>() as u32;
        value.version = KF_STRUCT_VERSION;
        value
    }};
}

/// 只用于 ABI 结构，它们只含整数与字节数组。
fn blank<T: Copy>() -> T {
    // SAFETY: 全零对这些类型有效。
    unsafe { std::mem::zeroed() }
}

fn view(bytes: &[u8]) -> kf_bytes_view_t {
    kf_bytes_view_t {
        ptr: bytes.as_ptr(),
        len: bytes.len(),
    }
}

fn text(value: &str) -> kf_text64_t {
    let mut bytes = [0; 64];
    bytes[..value.len()].copy_from_slice(value.as_bytes());
    kf_text64_t {
        len: value.len().try_into().unwrap(),
        bytes,
    }
}

/// 拥有全部句柄，场景中途失败时也按次序释放。
struct Controller {
    scout: *mut kf_scout_t,
    session: *mut kf_target_session_t,
}

impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: 句柄有效或为空，且没有其他使用者。
        unsafe {
            kf_scout_stop(self.scout, 10_000);
            kf_target_session_release(&mut self.session);
            let destroyed = kf_scout_destroy(&mut self.scout);
            if !std::thread::panicking() {
                assert_eq!(destroyed, KF_OK);
                assert!(self.scout.is_null() && self.session.is_null());
            }
        }
    }
}

impl Controller {
    /// 发现、配对，直到得到会话。提议与批准都经 C 缓冲交换。
    fn pair(served: &Served) -> (Self, GrantId) {
        let mut this = Self {
            scout: null_mut(),
            session: null_mut(),
        };
        let id = served.control.control_runtime_id();
        let locator =
            encode_directed_target_json(&served.control.directed_target().unwrap()).unwrap();
        let mut target = kf_trusted_target_t {
            slot_id: kf_id16_t {
                bytes: *served.host.slot_id.as_bytes(),
            },
            profile_id: text(served.host.profile_id.as_str()),
            ..blank()
        };
        // SAFETY: 全部指针有效，容量与缓冲一致。
        unsafe {
            assert_eq!(kf_scout_create(null(), &mut this.scout), KF_OK);
            let decoded = kf_directed_target_decode(
                view(&locator),
                &mut target.instance_id,
                &mut target.epoch,
            );
            assert_eq!(decoded, KF_OK);
            assert_eq!(target.instance_id.bytes, *id.instance_id.as_bytes());
            assert_eq!(target.epoch.bytes, *id.epoch.as_bytes());

            let mut pairing = null_mut();
            assert_eq!(kf_pairing_begin(this.scout, &target, &mut pairing), KF_OK);
            let mut offer = [0; KF_MAX_MATERIAL_BYTES as usize];
            let mut len = 0;
            assert_eq!(
                kf_pairing_offer(pairing, offer.as_mut_ptr(), offer.len(), &mut len),
                KF_OK
            );
            let (approval, binding, grant) = served.approve(&offer[..len]);
            let binding = view(&binding);
            assert_eq!(
                kf_pairing_complete(pairing, view(&approval), &binding, &mut this.session),
                KF_OK
            );
            assert_eq!(kf_pairing_release(&mut pairing), KF_OK);
            (this, grant)
        }
    }

    fn slot(&self) -> kf_slot_snapshot_t {
        let mut slot = sized!(kf_slot_snapshot_t);
        // SAFETY: 指针有效。
        let status = unsafe { kf_scout_get_slot(self.session, &mut slot) };
        assert_eq!(status, KF_OK);
        slot
    }

    fn acquire(&self, if_rev: u64, key: &[u8]) -> (kf_status_t, kf_write_report_t) {
        let mut report = sized!(kf_write_report_t);
        // SAFETY: 指针有效。
        let status = unsafe {
            kf_scout_acquire(
                self.session,
                if_rev,
                KF_ACQUIRE_UNLEASED,
                60_000,
                view(key),
                &mut report,
            )
        };
        (status, report)
    }

    fn state(&self) -> kf_session_state_t {
        let mut state = sized!(kf_session_state_t);
        // SAFETY: 指针有效。
        let status = unsafe { kf_target_session_state(self.session, &mut state) };
        assert_eq!(status, KF_OK);
        state
    }

    fn binding(&self, field: u32) -> Result<String, kf_status_t> {
        let mut buffer = [0; KF_MAX_MATERIAL_BYTES as usize];
        let mut len = 0;
        // SAFETY: 指针有效，容量与缓冲一致。
        let status = unsafe {
            kf_target_session_binding_text(
                self.session,
                field,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut len,
            )
        };
        match status {
            KF_OK => Ok(String::from_utf8(buffer[..len].to_vec()).unwrap()),
            status => Err(status),
        }
    }
}

/// 宿主批准一次取钥，返回对应的 C 句柄。
fn approve_read(served: &Served, grant: GrantId, slot: &kf_slot_snapshot_t) -> Look {
    let token = served
        .control
        .approve_key_read(
            &served.host.profile_id,
            served.host.slot_id,
            grant,
            slot.policy_rev,
            slot.credential_rev,
        )
        .unwrap();
    let read_id = kf_id16_t {
        bytes: *token.read_id.as_bytes(),
    };
    let mut approval = null_mut();
    // SAFETY: 指针有效。
    let status =
        unsafe { kf_key_read_approval_create(&read_id, slot.credential_rev, 5_000, &mut approval) };
    assert_eq!(status, KF_OK);
    Look(approval)
}

struct Look(*mut kf_key_read_approval_t);

impl Look {
    /// 取一次，返回状态与交付的字节。
    fn at(&self, controller: &Controller) -> (kf_status_t, Vec<u8>) {
        let mut memory = [0x5a; KF_MAX_KEY_BYTES as usize];
        let mut buffer = kf_reveal_buffer_t {
            ptr: memory.as_mut_ptr(),
            capacity: memory.len(),
            len: 7,
        };
        // SAFETY: 指针有效，容量与缓冲一致。
        let status = unsafe { kf_scout_get_key_into(controller.session, self.0, &mut buffer) };
        let len = buffer.len;
        assert!(memory[len..].iter().all(|byte| *byte == 0));
        (status, memory[..len].to_vec())
    }

    fn cancel(&self) -> u8 {
        let mut cancelled = 9;
        // SAFETY: 指针有效。
        let status = unsafe { kf_key_read_approval_cancel(self.0, &mut cancelled) };
        assert_eq!(status, KF_OK);
        cancelled
    }
}

impl Drop for Look {
    fn drop(&mut self) {
        // SAFETY: 句柄有效，且没有其他使用者。
        let status = unsafe { kf_key_read_approval_release(&mut self.0) };
        assert!(std::thread::panicking() || status == KF_OK);
    }
}

pub fn a_c_caller_manages_one_setting(run: &RunDirectory) {
    let served = Served::start(run);
    let published = run
        .publish(&served.control.discovery_candidate().unwrap())
        .unwrap();
    let (c, grant) = Controller::pair(&served);
    let id = served.control.control_runtime_id();
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();

    // 发现：容量不足时只给出所需数量。本用户可能还有别的登记，只找自己的一份。
    let mut items = vec![blank::<kf_candidate_t>(); KF_MAX_CANDIDATES as usize];
    let (mut count, mut partial) = (0, 9);
    // SAFETY: 指针有效，容量与缓冲一致。
    unsafe {
        let few = kf_scout_discover(c.scout, null_mut(), 0, &mut count, &mut partial);
        assert_eq!(few, KF_BUFFER_TOO_SMALL);
        assert!(count >= 1);
        let all = kf_scout_discover(
            c.scout,
            items.as_mut_ptr(),
            items.len(),
            &mut count,
            &mut partial,
        );
        assert_eq!((all, partial), (KF_OK, 0));
    }
    let own = items[..count]
        .iter()
        .find(|item| item.instance_id.bytes == *id.instance_id.as_bytes())
        .expect("应能发现");
    assert_eq!(own.epoch.bytes, *id.epoch.as_bytes());
    assert_eq!((own.has_label, own.label), (1, text("Interop Host")));
    published.withdraw().unwrap();

    // 授权与绑定说明。
    let mut info = sized!(kf_session_info_t);
    // SAFETY: 指针有效。
    assert_eq!(
        unsafe { kf_target_session_info(c.session, &mut info) },
        KF_OK
    );
    assert_eq!(
        info.capabilities,
        KF_CAP_INSPECT | KF_CAP_WRITE | KF_CAP_RENEW | KF_CAP_GET_KEY
    );
    assert_eq!(
        (info.has_binding, info.grant_id.bytes),
        (1, *grant.as_bytes())
    );
    assert_eq!(
        c.binding(KF_BINDING_BASE_URL).as_deref(),
        Ok("https://api.example.invalid/v1")
    );
    assert_eq!(
        c.binding(KF_BINDING_AUDIENCE).as_deref(),
        Ok("api.example.invalid")
    );
    assert_eq!(c.binding(KF_BINDING_DIALECT).as_deref(), Ok("openai"));
    assert_eq!(c.binding(KF_BINDING_AUTH_SCHEME).as_deref(), Ok("bearer"));
    assert_eq!(c.binding(KF_BINDING_TLS_BOUNDARY).as_deref(), Ok("direct"));
    assert_eq!(c.binding(KF_BINDING_API_VERSION), Err(KF_NOT_FOUND));
    assert_eq!(c.binding(KF_BINDING_SCOPE), Err(KF_NOT_FOUND));
    assert_eq!(c.binding(0), Err(KF_INVALID_ARGUMENT));

    // 外部写入尚未开启：宿主明确拒绝（`UNAVAILABLE`），没有受理。
    let before = c.slot();
    assert_eq!(
        (before.state, before.lease),
        (KF_SLOT_BLOCKED, KF_LEASE_NONE)
    );
    assert_eq!(
        (before.credential_rev, before.external_writes_allowed),
        (0, 0)
    );
    assert_eq!(before.present & KF_HAS_SLOT_LABEL, KF_HAS_SLOT_LABEL);
    assert_eq!(before.slot_label, text("Synthetic Slot"));
    assert_eq!(before.profile_id, text(served.host.profile_id.as_str()));
    let (status, report) = c.acquire(before.rev, KEY);
    assert_eq!((status, report.kind), (KF_UNAVAILABLE, KF_WRITE_REFUSED));
    assert_eq!(report.host_error, KF_HOST_UNAVAILABLE);

    admin.allow_external(before.rev).unwrap();
    let rev = c.slot().rev;
    let (status, report) = c.acquire(rev - 1, KEY);
    assert_eq!((status, report.kind), (KF_CONFLICT, KF_WRITE_SETTLED));
    assert_eq!(report.outcome, KF_OUTCOME_CONFLICT);
    let (status, report) = c.acquire(rev, KEY);
    assert_eq!((status, report.outcome), (KF_OK, KF_OUTCOME_ACQUIRED));
    let lease = report.lease_id;
    let slot = c.slot();
    assert_eq!((slot.rev, slot.lease), (report.rev, KF_LEASE_OWN));
    assert_eq!((slot.state, slot.lease_id), (KF_SLOT_LEASED, lease));
    assert!((1..=60_000).contains(&slot.lease_remaining_ms));

    // 取钥：批准一次，交付一次。批准句柄也只能用一次。
    let look = approve_read(&served, grant, &slot);
    let (status, key) = look.at(&c);
    assert_eq!(status, KF_OK);
    assert!(key == KEY, "交付的 key 与写入不符");
    assert_eq!(look.cancel(), 0, "已经结束");
    let (status, key) = look.at(&c);
    assert_eq!((status, key.len()), (KF_CANCELLED, 0));
    // 先取消的那一次不发请求，批准仍留在宿主。
    let look = approve_read(&served, grant, &slot);
    assert_eq!(look.cancel(), 1);
    assert_eq!(look.at(&c), (KF_CANCELLED, Vec::new()));

    // 换钥、续期、释放。
    let mut report = sized!(kf_write_report_t);
    // SAFETY: 指针有效。
    unsafe {
        let rotated = kf_scout_rotate(
            c.session,
            slot.rev,
            &lease,
            view(b"kf-synthetic-2"),
            &mut report,
        );
        assert_eq!((rotated, report.outcome), (KF_OK, KF_OUTCOME_REVISED));
        assert!(c.slot().credential_rev > slot.credential_rev);
        let renewed = kf_scout_renew(c.session, report.rev, &lease, 120_000, &mut report);
        assert_eq!((renewed, report.outcome), (KF_OK, KF_OUTCOME_REVISED));
        assert!(c.slot().lease_remaining_ms > 60_000);
        let released = kf_scout_release_lease(c.session, report.rev, &lease, &mut report);
        assert_eq!((released, report.outcome), (KF_OK, KF_OUTCOME_REVISED));
    }
    let slot = c.slot();
    assert_eq!((slot.rev, slot.lease), (report.rev, KF_LEASE_NONE));
    assert_eq!(slot.credential_rev, 0);

    // 撤销之后，宿主拒绝或直接断开。
    admin.remove_grant(grant).unwrap();
    let mut slot = sized!(kf_slot_snapshot_t);
    // SAFETY: 指针有效。
    let status = unsafe { kf_scout_get_slot(c.session, &mut slot) };
    assert!(matches!(status, KF_FORBIDDEN | KF_UNAVAILABLE), "{status}");
    assert_eq!(slot.rev, 0);
}

/// 宿主执行了写入，应答没有送达。C 调用方得到未知结果，恢复后得到原结果，不会写第二次。
pub fn a_c_caller_recovers_an_unknown_write(run: &RunDirectory) {
    let served = Served::start(run);
    let (c, _) = Controller::pair(&served);
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();
    admin.allow_external(admin.snapshot().unwrap().rev).unwrap();
    let rev = admin.snapshot().unwrap().rev;

    // 下一条连接的第二个应答（绑定之后的写入）不发，随即断开。
    *served.hold.lock().unwrap() = Some(mpsc::channel().1);
    let (status, report) = c.acquire(rev, KEY);
    assert_eq!((status, report.kind), (KF_UNKNOWN_RESULT, KF_WRITE_UNKNOWN));
    assert_eq!((report.seq, report.outcome), (1, KF_OUTCOME_NONE));
    let written = admin.snapshot().unwrap().rev;
    assert_eq!(written, rev + 1);

    let state = c.state();
    assert_eq!((state.state, state.seq), (KF_STATE_UNKNOWN, 1));
    assert_eq!((state.has_recovery, state.window_open), (1, 1));
    assert_eq!(state.input_retained, 1);
    // 未决期间不接受新写入。
    let (status, blocked) = c.acquire(written, KEY);
    assert_eq!(
        (status, blocked.kind),
        (KF_WRITE_BLOCKED, KF_WRITE_NOT_SENT)
    );

    let mut report = sized!(kf_write_report_t);
    // SAFETY: 指针有效。
    let status = unsafe { kf_scout_recover(c.session, 1, &mut report) };
    assert_eq!((status, report.kind), (KF_OK, KF_WRITE_SETTLED));
    assert_eq!((report.seq, report.rev), (1, written));
    assert_eq!(report.outcome, KF_OUTCOME_ACQUIRED);
    let state = c.state();
    assert_eq!((state.state, state.seq), (KF_STATE_READY, 2));
    assert_eq!(state.has_recovery, 0);
    let slot = c.slot();
    assert_eq!((slot.rev, slot.lease_id), (written, report.lease_id));
}

/// 供另一线程使用的句柄。头文件允许任意线程调用。
#[derive(Clone, Copy)]
struct Anywhere<T>(*mut T);

// SAFETY: 句柄在作用域线程结束之后才释放。
unsafe impl<T> Send for Anywhere<T> {}
unsafe impl<T> Sync for Anywhere<T> {}

impl<T> Anywhere<T> {
    fn get(&self) -> *mut T {
        self.0
    }
}

/// 取钥等待应答时由另一线程取消，之后宿主断开。等待期间，同一会话的其他调用得到 `KF_BUSY`，相关句柄与
/// 运行期都不能释放。
pub fn a_c_caller_cancels_a_waiting_read(run: &RunDirectory) {
    let served = Served::start(run);
    let ((writer, _), (reader, grant)) = (Controller::pair(&served), Controller::pair(&served));
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();
    admin.allow_external(admin.snapshot().unwrap().rev).unwrap();
    let (status, _) = writer.acquire(admin.snapshot().unwrap().rev, KEY);
    assert_eq!(status, KF_OK);
    let look = approve_read(&served, grant, &writer.slot());

    // 读取方的第一条连接：绑定照常应答，取钥停在交付之前。
    let (release, held) = mpsc::channel::<()>();
    *served.hold.lock().unwrap() = Some(held);
    let (session, approval) = (Anywhere(reader.session), Anywhere(look.0));
    let (status, key) = std::thread::scope(|scope| {
        let waiting = scope.spawn(move || {
            let mut memory = [0x5a; KF_MAX_KEY_BYTES as usize];
            let mut buffer = kf_reveal_buffer_t {
                ptr: memory.as_mut_ptr(),
                capacity: memory.len(),
                len: 7,
            };
            // SAFETY: 句柄与缓冲在调用期间有效。
            let status =
                unsafe { kf_scout_get_key_into(session.get(), approval.get(), &mut buffer) };
            assert!(memory.iter().all(|byte| *byte == 0));
            (status, buffer.len)
        });
        // 写入方没有在途请求，所以这一个就是取钥。
        served.until("取钥没有到达宿主", |now| {
            now.in_flight_bound_requests == 1
        });
        let mut state = sized!(kf_session_state_t);
        let (mut own, mut same, mut scout) = (reader.session, look.0, reader.scout);
        // SAFETY: 句柄有效；返回 `KF_BUSY` 时没有释放任何东西。
        unsafe {
            assert_eq!(kf_target_session_state(own, &mut state), KF_BUSY);
            assert_eq!(kf_target_session_release(&mut own), KF_BUSY);
            assert_eq!(kf_key_read_approval_release(&mut same), KF_BUSY);
            assert_eq!(kf_scout_destroy(&mut scout), KF_BUSY);
        }
        assert_eq!(look.cancel(), 1);
        // 取消不打断等待。宿主这时断开，调用随即返回。
        drop(release);
        waiting.join().unwrap()
    });
    assert_eq!((status, key), (KF_UNAVAILABLE, 0));
    // 会话仍可使用，凭证没有变化。
    assert_eq!(reader.slot().credential_rev, writer.slot().credential_rev);
}
