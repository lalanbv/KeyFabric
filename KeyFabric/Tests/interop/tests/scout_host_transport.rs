//! KeyScout 与 KeyNexus 经真实端点的对照（KF-12）：真实的命名管道或 Unix socket、同用户核验、
//! TLS 1.3 与双方证书核对，宿主一侧是真实的 `ControlRuntime`。两侧在同一进程的不同线程中运行。
//!
//! 配对材料全部经双方公开的编解码函数交换。`start_control` 目前要求先给证书、后生成实例 ID，
//! 所以批准材料中的两项服务端证书字段由测试在编码前换成为该实例生成的证书；控制方的根证书由
//! 测试记录。这两处等 A 线补齐接口后改为直接取用（#58）。
//!
//! 会在本用户的运行目录中短暂发布一份合成登记，结束时撤下，并删除由本测试新建的空目录。
//! 只用合成 key；不打印帧。

#![cfg(any(windows, target_os = "linux"))]

#[path = "support/nexus_host.rs"]
mod nexus_host;
#[path = "support/scout_controller.rs"]
mod scout_controller;

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use keynexus_host::wire::{
    decode_pairing_offer_json, encode_binding_confirmation_json, encode_pairing_approval_json,
};
use keynexus_host::{BindingDisclosureSpec, ControlRuntime};
use keynexus_transport::{
    AcceptError, ConnectionError, EndpointError, Listener, RunDirectory, ServeError,
    ServerIdentity, TlsAcceptor,
};
use keynexus_types::{
    AuthScheme, CertFingerprint, GrantCapabilities, GrantId, OwnerId, ProviderId, ShutdownDeadline,
    TlsBoundary,
};
use keyscout_core::{
    ApiKeyRef, Connection, FrameBuffer, KeyReadApproval, KeyReply, LeaseView, Outcome, PairedGrant,
    PendingOffer, ReadIntent, Reply, RevealBuffer, RuntimeId, SlotSnapshot, TargetSession,
    TrustedTarget, WriteIntent, WriteState,
};
use keyscout_transport::{
    ClientIdentity, ExchangeError, FrameConnection, LocalError, OpenError, SecureStream, discover,
    open,
};
use keyscout_types::{AcquireMode, ErrorCode, Id16, LeaseTtl, ProfileId, Rev};
use nexus_host::{Host, start_host};
use scout_controller::{ScoutClock, seq};

const KEY: &[u8] = br#"kf-endpoint-"synthetic\key"#;
const LIMIT: Duration = Duration::from_secs(20);

type Roots = Arc<Mutex<HashMap<CertFingerprint, Vec<u8>>>>;

/// 一个正在监听的宿主。
struct Served {
    host: Arc<Host>,
    identity: ServerIdentity,
    roots: Roots,
    /// 每条已结束连接的结果。
    ended: Arc<Mutex<Vec<Result<(), ServeError>>>>,
    stop: Arc<AtomicBool>,
    listening: Option<JoinHandle<()>>,
}

impl Served {
    fn start(run: &RunDirectory) -> Self {
        let host = Arc::new(start_host());
        // 批准把 rev 推进；外部写入在首次配对之后开启。
        let runtime = host.control.control_runtime_id();
        let identity = ServerIdentity::generate(&runtime.instance_id).unwrap();
        let roots = Roots::default();
        let known = Arc::clone(&roots);
        let clients =
            Arc::new(move |leaf: &CertFingerprint| known.lock().unwrap().get(leaf).cloned());
        let acceptor = TlsAcceptor::new(runtime, &identity, clients).unwrap();
        let mut listener = Listener::bind(run, &runtime.instance_id).unwrap();
        let ended = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let listening = {
            let (control, ended, stop) =
                (host.control.clone(), Arc::clone(&ended), Arc::clone(&stop));
            std::thread::spawn(move || listen(&mut listener, &acceptor, &control, &ended, &stop))
        };
        Self {
            host,
            identity,
            roots,
            ended,
            stop,
            listening: Some(listening),
        }
    }

    fn close_listener(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(listening) = self.listening.take() {
            listening.join().unwrap();
        }
    }

    /// 完整配对一次，返回控制方导入的结果与它自己的身份。
    fn pair(&self) -> (PairedGrant, ClientIdentity, GrantId) {
        static SEED: AtomicU8 = AtomicU8::new(1);
        let seed = SEED.fetch_add(1, Ordering::Relaxed);
        let identity = ClientIdentity::generate().unwrap();
        let id = self.host.control.control_runtime_id();
        let target = TrustedTarget {
            runtime: RuntimeId {
                instance_id: Id16::from_bytes(*id.instance_id.as_bytes()),
                epoch: Id16::from_bytes(*id.epoch.as_bytes()),
            },
            profile_id: ProfileId::new(self.host.profile_id.as_str()).unwrap(),
            slot_id: Id16::from_bytes(*self.host.slot_id.as_bytes()),
        };
        let offer = PendingOffer::new(target, Id16::from_bytes([seed; 16]), identity.pin().clone());
        let read = decode_pairing_offer_json(&offer.encode()).unwrap();
        let (leaf, root) = (read.client_leaf_sha256, read.client_ca_der.clone());

        let disclosure = BindingDisclosureSpec {
            audience: "api.example.invalid".to_owned(),
            dialect: ProviderId::new("openai").unwrap(),
            api_version: None,
            auth_scheme: AuthScheme::Bearer,
            scope: None,
            tls_boundary: TlsBoundary::Direct,
        };
        let capabilities = GrantCapabilities {
            inspect: true,
            write: true,
            renew: true,
            get_key: true,
            preview_config: false,
            edit_own_settings: false,
        };
        let (control, profile, slot) =
            (&self.host.control, &self.host.profile_id, self.host.slot_id);
        let pending = control
            .import_pairing_offer(profile, slot, read, capabilities, 600_000, Some(disclosure))
            .unwrap();
        let owner = OwnerId::from_bytes([seed; 16]);
        let (_, mut material) = control
            .approve_grant_with_owner(&pending, Some(owner))
            .unwrap();
        self.roots.lock().unwrap().insert(leaf, root);
        material.approval.server_ca_der = self.identity.ca_der().to_vec();
        material.approval.server_leaf_sha256 = self.identity.leaf_sha256();
        let approval = encode_pairing_approval_json(&material.approval).unwrap();
        let binding = material.binding_confirmation.as_ref().unwrap();
        let binding = encode_binding_confirmation_json(binding).unwrap();
        let grant = offer.import(&approval, Some(&binding)).unwrap();
        (grant, identity, material.approval.grant_id)
    }

    fn last_end(&self, count: usize) -> Result<(), ServeError> {
        let start = Instant::now();
        loop {
            let ended = self.ended.lock().unwrap();
            if ended.len() >= count {
                return ended[count - 1];
            }
            drop(ended);
            assert!(start.elapsed() < LIMIT, "宿主没有结束连接");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.close_listener();
    }
}

fn listen(
    listener: &mut Listener,
    acceptor: &TlsAcceptor,
    control: &ControlRuntime,
    ended: &Mutex<Vec<Result<(), ServeError>>>,
    stop: &AtomicBool,
) {
    std::thread::scope(|scope| {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept(Duration::from_millis(50)) {
                Ok(client) => {
                    scope.spawn(move || {
                        let result = acceptor.serve(control, client);
                        ended.lock().unwrap().push(result);
                    });
                }
                Err(EndpointError::TimedOut) => {}
                Err(error) => panic!("{error:?}"),
            }
        }
    });
}

/// 控制方：会话加上一条真实连接。
struct Scout {
    grant: PairedGrant,
    identity: ClientIdentity,
    session: TargetSession,
    out: FrameBuffer,
    link: Option<(Connection, FrameConnection<SecureStream>)>,
}

impl Scout {
    fn new((grant, identity, _): (PairedGrant, ClientIdentity, GrantId)) -> Self {
        Self {
            session: TargetSession::new(grant.target, ScoutClock::at(100_000)),
            grant,
            identity,
            out: FrameBuffer::new(),
            link: None,
        }
    }

    fn exchange(&mut self) -> Result<Reply, ExchangeError> {
        let (conn, stream) = self.link.as_mut().unwrap();
        let error = match stream.exchange(self.out.as_bytes(), LIMIT) {
            Ok(frame) => return Ok(self.session.receive(*conn, &frame).unwrap()),
            Err(error) => error,
        };
        self.session.connection_lost(*conn);
        self.link = None;
        Err(error)
    }

    /// 打开连接并发出 `BindTarget`。
    fn bind(&mut self) -> Result<Reply, ExchangeError> {
        let stream = open(&self.grant, &self.identity, LIMIT).unwrap();
        let conn = self.session.connect().unwrap();
        self.link = Some((conn, stream));
        self.session.bind(conn, &mut self.out).unwrap();
        self.exchange()
    }

    /// 主动断开。
    fn hang_up(&mut self) {
        if let Some((conn, _)) = self.link.take() {
            self.session.connection_lost(conn);
        }
    }

    fn conn(&self) -> Connection {
        self.link.as_ref().unwrap().0
    }

    fn read_slot(&mut self) -> Result<Reply, ExchangeError> {
        let conn = self.conn();
        self.session
            .read(conn, ReadIntent::GetSlot, &mut self.out)
            .unwrap();
        self.exchange()
    }

    fn slot(&mut self) -> Box<SlotSnapshot> {
        match self.read_slot() {
            Ok(Reply::Slot(slot)) => slot,
            other => panic!("GetSlot 应得快照，实得 {other:?}"),
        }
    }

    fn acquire(&mut self, if_rev: u64) -> Outcome {
        let conn = self.conn();
        let intent = WriteIntent::Acquire {
            if_rev: Rev(if_rev),
            mode: AcquireMode::Unleased,
            ttl: LeaseTtl::from_millis(60_000).unwrap(),
            api_key: ApiKeyRef::new(KEY).unwrap(),
        };
        self.session.write(conn, intent, &mut self.out).unwrap();
        match self.exchange() {
            Ok(Reply::Settled { outcome, .. }) => outcome,
            other => panic!("写入应有结果，实得 {other:?}"),
        }
    }
}

/// 测试新建的运行目录，用完删掉。已有的目录与任何非空目录都不动。
struct Cleanup(Vec<std::path::PathBuf>);

impl Cleanup {
    #[cfg(windows)]
    fn new() -> Self {
        let base = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        let fabric = base.join("KeyFabric");
        if fabric.exists() {
            return Self(Vec::new());
        }
        Self(vec![fabric])
    }

    /// 子进程使用自己的临时运行目录，由父进程整体删除。
    #[cfg(target_os = "linux")]
    fn new() -> Self {
        Self(Vec::new())
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        fn remove_empty(dir: &std::path::Path) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    remove_empty(&entry.path());
                }
            }
            // 非空时失败，目录保留。
            let _ = std::fs::remove_dir(dir);
        }
        for dir in &self.0 {
            remove_empty(dir);
        }
    }
}

#[cfg(windows)]
#[test]
fn keyscout_and_keynexus_meet_at_the_real_endpoint() {
    everything();
}

/// 运行目录由环境变量给出，所以在另一进程里跑，不改本进程的环境。
#[cfg(target_os = "linux")]
#[test]
fn keyscout_and_keynexus_meet_at_the_real_endpoint() {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().join(format!("kf12-{}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "inner", "--ignored", "--nocapture"])
        .env("XDG_RUNTIME_DIR", &dir)
        .status();
    let left = std::fs::read_dir(dir.join("keyfabric/sock")).map(Iterator::count);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(status.unwrap().success());
    assert_eq!(left.unwrap(), 0, "端点没有清理");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "由 keyscout_and_keynexus_meet_at_the_real_endpoint 在另一进程中运行"]
fn inner() {
    everything();
}

fn everything() {
    let _cleanup = Cleanup::new();
    let run = RunDirectory::open().unwrap();
    registration_comes_and_goes(&run);
    two_controllers_work_side_by_side(&run);
    everyone_gets_a_turn(&run);
    nobody_else_gets_in(&run);
    the_host_ends_what_it_no_longer_allows(&run);
    println!("KeyScout over the real endpoint vs KeyNexus control runtime: 5/5 scenes");
}

fn registration_comes_and_goes(run: &RunDirectory) {
    let served = Served::start(run);
    let id = served.host.control.control_runtime_id();
    let listed = || {
        discover().unwrap().candidates.into_iter().find(|c| {
            c.runtime.instance_id.as_bytes() == id.instance_id.as_bytes()
                && c.runtime.epoch.as_bytes() == id.epoch.as_bytes()
        })
    };
    assert!(listed().is_none());
    let candidate = served.host.control.discovery_candidate().unwrap();
    let published = run.publish(&candidate).unwrap();
    let label = listed().expect("应能发现").label.unwrap();
    assert_eq!(label.as_str(), "Interop Host");
    published.withdraw().unwrap();
    assert!(listed().is_none());
}

fn two_controllers_work_side_by_side(run: &RunDirectory) {
    let served = Served::start(run);
    let (first, second) = (served.pair(), served.pair());
    let first_grant = first.2;
    let (mut a, mut b) = (Scout::new(first), Scout::new(second));
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();
    // 两次批准各推进一次 rev。
    admin.allow_external(2).unwrap();

    assert!(matches!(a.bind(), Ok(Reply::Bound)));
    assert!(matches!(b.bind(), Ok(Reply::Bound)));
    let rev = a.slot().rev;
    assert_eq!(b.slot().rev, rev);
    let Outcome::Acquired { rev: written, .. } = a.acquire(rev) else {
        panic!("先到的写入应被受理");
    };
    // 另一方仍按旧 rev 写入。
    assert!(matches!(b.acquire(rev), Outcome::Conflict));
    let (mine, theirs) = (a.slot(), b.slot());
    assert_eq!((mine.rev, theirs.rev), (written, written));
    assert!(matches!(mine.lease, Some(LeaseView::Own { .. })));
    assert!(matches!(theirs.lease, Some(LeaseView::Other { .. })));

    // 受控取钥：一次批准交付一次。
    let credential_rev = mine.credential_rev.unwrap();
    let token = served
        .host
        .control
        .approve_key_read(
            &served.host.profile_id,
            served.host.slot_id,
            first_grant,
            mine.policy_rev,
            credential_rev.get(),
        )
        .unwrap();
    let approval = KeyReadApproval {
        read_id: Id16::from_bytes(*token.read_id.as_bytes()),
        expected_credential_rev: credential_rev,
    };
    let mut reveal = RevealBuffer::new();
    let conn = a.conn();
    let view = NonZeroU32::new(5_000).unwrap();
    a.session
        .get_key(conn, approval, view, &mut reveal, &mut a.out)
        .unwrap();
    let stream = &mut a.link.as_mut().unwrap().1;
    let mut frame = stream.exchange(a.out.as_bytes(), LIMIT).unwrap();
    let reply = a.session.receive_key(conn, &mut frame, &mut reveal);
    assert!(matches!(reply, Ok(KeyReply::Delivered { .. })));
    assert!(reveal.as_bytes() == KEY, "交付的 key 与写入不符");
    drop(frame);

    // KeyScout 直接断开，不发 TLS 关闭通知；宿主据此结束连接。重连沿用原序号。
    a.hang_up();
    assert_eq!(
        served.last_end(1),
        Err(ServeError::Connection(ConnectionError::Lost))
    );
    assert!(matches!(a.bind(), Ok(Reply::Bound)));
    assert_eq!(a.session.write_state(), WriteState::Ready { next: seq(2) });
    assert_eq!(a.slot().rev, written);

    // 十轮交错请求，两条连接互不阻塞。
    for _ in 0..10 {
        assert_eq!((a.slot().rev, b.slot().rev), (written, written));
    }
}

/// 每个 slot 最多 8 个有效 grant：全部同时绑定并连续请求，没有一条连接因为别人在先而中断。
fn everyone_gets_a_turn(run: &RunDirectory) {
    const ROUNDS: usize = 300;
    let served = Served::start(run);
    let scouts: Vec<_> = (0..8).map(|_| Scout::new(served.pair())).collect();
    let start = std::sync::Barrier::new(scouts.len());
    std::thread::scope(|scope| {
        for mut scout in scouts {
            let start = &start;
            scope.spawn(move || {
                // 握手与等待绑定只有 4 个名额，抢不到时稍后再来。
                let begun = Instant::now();
                while !try_bind(&mut scout) {
                    assert!(begun.elapsed() < LIMIT, "始终没有名额");
                    std::thread::sleep(Duration::from_millis(5));
                }
                start.wait();
                for _ in 0..ROUNDS {
                    assert_eq!(scout.slot().rev, 8);
                }
            });
        }
    });
}

/// 名额用尽时宿主直接关闭连接，不作答。
fn try_bind(scout: &mut Scout) -> bool {
    let Ok(stream) = open(&scout.grant, &scout.identity, LIMIT) else {
        return false;
    };
    let conn = scout.session.connect().unwrap();
    scout.link = Some((conn, stream));
    scout.session.bind(conn, &mut scout.out).unwrap();
    matches!(scout.exchange(), Ok(Reply::Bound))
}

fn nobody_else_gets_in(run: &RunDirectory) {
    let mut served = Served::start(run);
    let paired = served.pair();

    // 同一端点，但控制方期望另一份宿主证书。
    let mut other = paired.0.clone();
    let impostor = ServerIdentity::generate(&served.host.target.instance_id).unwrap();
    other.server =
        keyscout_core::CertificatePin::new(impostor.ca_der(), *impostor.leaf_sha256().as_bytes())
            .unwrap();
    assert_eq!(
        open(&other, &paired.1, LIMIT).err(),
        Some(OpenError::HostNotVerified)
    );
    assert!(matches!(served.last_end(1), Err(ServeError::Accept(_))));

    // 材料都对，但用的不是提议中的客户端身份。
    let grant = paired.0.clone();
    let mut stranger = Scout::new((grant.clone(), ClientIdentity::generate().unwrap(), paired.2));
    assert_eq!(stranger.bind().err(), Some(ExchangeError::Lost));
    assert_eq!(
        served.last_end(2),
        Err(ServeError::Accept(AcceptError::ClientNotVerified))
    );

    // 正确的身份不受前两次影响。
    let mut scout = Scout::new(paired);
    assert!(matches!(scout.bind(), Ok(Reply::Bound)));
    drop(scout);

    served.close_listener();
    let identity = ClientIdentity::generate().unwrap();
    assert_eq!(
        open(&grant, &identity, LIMIT).err(),
        Some(OpenError::Local(LocalError::NotFound))
    );
}

fn the_host_ends_what_it_no_longer_allows(run: &RunDirectory) {
    let mut served = Served::start(run);
    let (revoked, idle, kept) = (served.pair(), served.pair(), served.pair());
    let (leaf, grant) = (*revoked.1.pin().leaf_sha256(), revoked.2);
    let mut scouts = [Scout::new(revoked), Scout::new(idle), Scout::new(kept)];
    for scout in &mut scouts {
        assert!(matches!(scout.bind(), Ok(Reply::Bound)));
    }
    let [revoked, idle, kept] = &mut scouts;

    // 撤权：已有连接的下一次请求被拒，新连接止于握手。
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();
    admin.remove_grant(grant).unwrap();
    served
        .roots
        .lock()
        .unwrap()
        .remove(&CertFingerprint::from_bytes(leaf));
    match revoked.read_slot() {
        Ok(Reply::Refused(ErrorCode::Forbidden)) | Err(ExchangeError::Lost) => {}
        other => panic!("撤权后不应得到 {other:?}"),
    }
    revoked.hang_up();
    assert_eq!(revoked.bind().err(), Some(ExchangeError::Lost));

    // 宿主时钟越过 30 秒空闲期：连接由宿主关闭，grant 仍有效，可以重连。
    let _ = kept.slot();
    served.host.clock.advance(30_000);
    let start = Instant::now();
    assert_eq!(idle.read_slot().err(), Some(ExchangeError::Lost));
    assert!(start.elapsed() < LIMIT / 2);
    assert!(matches!(idle.bind(), Ok(Reply::Bound)));

    // 停机：空闲连接不拖住排空。
    let start = Instant::now();
    served
        .host
        .runtime
        .stop(ShutdownDeadline::from_millis(5_000))
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(idle.read_slot().err(), Some(ExchangeError::Lost));
    served.close_listener();
}
