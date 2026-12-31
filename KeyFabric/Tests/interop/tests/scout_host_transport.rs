//! KeyScout 与 KeyNexus 经真实端点的对照（KF-12）：真实的命名管道或 Unix socket、同用户核验、
//! TLS 1.3 与双方证书核对，宿主一侧是真实的 `ControlRuntime`。
//! 最后三个场景的宿主在另一个进程里，其余场景中两侧在同一进程的不同线程里运行。
//!
//! 配对材料全部经双方公开的编解码函数交换，测试不改动其中任何字段。宿主证书在
//! `start_control_with_identity` 的回调中按预留的实例生成；控制方的根证书在每次握手时经
//! `ControlRuntime::client_ca_der` 向宿主查询。
//!
//! 会在本用户的运行目录中短暂发布一份合成登记，结束时撤下，并删除由本测试新建的空目录。
//! 只用合成 key；不打印帧。

#![cfg(any(windows, target_os = "linux"))]

#[path = "scout_host_transport/ffi.rs"]
mod ffi;
#[path = "support/nexus_host.rs"]
mod nexus_host;
#[path = "support/scout_controller.rs"]
mod scout_controller;
#[path = "scout_host_transport/settings.rs"]
mod settings;

use std::io::{BufRead, BufReader, Read, Write};
use std::num::NonZeroU32;
use std::panic::AssertUnwindSafe;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use keynexus_host::wire::{
    MAX_WIRE_FRAME_BYTES, WireDispatchAction, WirePhase, decode_pairing_offer_json,
    encode_binding_confirmation_json, encode_directed_target_json, encode_pairing_approval_json,
};
use keynexus_host::{BindingDisclosureSpec, ControlRuntime};
use keynexus_transport::{
    AcceptError, ConnectionError, EndpointError, Incoming, Listener, RunDirectory, ServeError,
    ServerIdentity, TlsAcceptor,
};
use keynexus_types::{
    ApprovedGrantMaterial, AuthScheme, CertFingerprint, ControlResourceWatermarks,
    ControlRuntimeId, GrantCapabilities, GrantId, NexusError, OfferId, OwnerId, PairingOffer,
    ProviderId, RuntimeLifecycleState, ShutdownDeadline, SlotAccessPolicy, SlotId, TlsBoundary,
};
use keyscout_core::{
    ApiKeyRef, Connection, FrameBuffer, KeyReadApproval, KeyReply, LeaseView, Outcome, PairedGrant,
    PendingOffer, ReadIntent, Reply, Request, RevealBuffer, RuntimeId, SessionError, SlotSnapshot,
    TargetSession, TrustedTarget, WriteIntent, WriteState, decode_directed_target, encode_request,
};
use keyscout_transport::{
    BatchCancel, BatchItem, BatchOutcome, ClientIdentity, ExchangeError, FrameConnection,
    KeyCancel, LocalError, OpenError, Recovered, ScoutBuilder, ScoutError, ScoutSession,
    SecureStream, WriteReport, discover, open,
};
use keyscout_types::{AcquireMode, ErrorCode, Id16, LeaseTtl, ProfileId, RequestId, Rev, Target};
use nexus_host::{Host, open_control, prepare_host, prepare_host_with};
use scout_controller::{ScoutClock, seq};

const KEY: &[u8] = br#"kf-endpoint-"synthetic\key"#;
const LIMIT: Duration = Duration::from_secs(20);

/// 除设置方法外的全部能力。
const ALL_BUT_SETTINGS: GrantCapabilities = GrantCapabilities {
    inspect: true,
    write: true,
    renew: true,
    get_key: true,
    preview_config: false,
    edit_own_settings: false,
};

/// 一个正在监听的宿主。
struct Served {
    host: Arc<Host>,
    /// 本次端点所属的控制期。
    control: ControlRuntime,
    /// 每条已结束连接的结果。
    ended: Arc<Mutex<Vec<Result<(), ServeError>>>>,
    stop: Arc<AtomicBool>,
    /// 放进去之后，下一条接入的连接由 [`serve_holding`] 接待，扣住它的第二个应答。
    hold: Hold,
    /// 端点至今接入的连接数，不论之后能否完成握手。
    accepted: Arc<AtomicU64>,
    listening: Option<JoinHandle<()>>,
}

/// 等待放开被扣住的应答的一方。放开或发送方消失时，扣住的连接不发应答就关闭。
type Hold = Arc<Mutex<Option<mpsc::Receiver<()>>>>;

impl Served {
    fn start(run: &RunDirectory) -> Self {
        // 批准把 rev 推进；外部写入在首次配对之后开启。
        let (host, identity) = prepare_host(issue);
        let control = host.control.clone();
        Self::listen(run, Arc::new(host), control, &identity)
    }

    /// 同一宿主停止上一个控制期之后，再开启一个。
    fn again(run: &RunDirectory, host: &Arc<Host>) -> Self {
        let (control, identity) = open_control(&host.runtime, &host.clock, issue);
        Self::listen(run, Arc::clone(host), control, &identity)
    }

    fn listen(
        run: &RunDirectory,
        host: Arc<Host>,
        control: ControlRuntime,
        identity: &ServerIdentity,
    ) -> Self {
        let runtime = control.control_runtime_id();
        let source = control.clone();
        let clients = Arc::new(move |leaf: &CertFingerprint| source.client_ca_der(leaf));
        let acceptor = TlsAcceptor::new(runtime, identity, clients).unwrap();
        let mut listener = Listener::bind(run, &runtime.instance_id).unwrap();
        control.mark_listener_ready(runtime).unwrap();
        let ended = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let hold = Hold::default();
        let accepted = Arc::new(AtomicU64::new(0));
        let listening = {
            let (control, ended, stop) = (control.clone(), Arc::clone(&ended), Arc::clone(&stop));
            let (hold, accepted) = (Arc::clone(&hold), Arc::clone(&accepted));
            std::thread::spawn(move || {
                listen(
                    &mut listener,
                    &acceptor,
                    &control,
                    &ended,
                    &stop,
                    (&hold, &accepted),
                );
            })
        };
        Self {
            host,
            control,
            ended,
            stop,
            hold,
            accepted,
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
        let (offer, identity) = propose(self.trusted(self.host.slot_id));
        let (approval, binding, grant_id) = self.approve(&offer.encode());
        let grant = offer.import(&approval, Some(&binding)).unwrap();
        (grant, identity, grant_id)
    }

    /// 用户在可信界面选定的 slot。
    fn trusted(&self, slot: SlotId) -> TrustedTarget {
        let id = self.control.control_runtime_id();
        TrustedTarget {
            runtime: RuntimeId {
                instance_id: Id16::from_bytes(*id.instance_id.as_bytes()),
                epoch: Id16::from_bytes(*id.epoch.as_bytes()),
            },
            profile_id: ProfileId::new(self.host.profile_id.as_str()).unwrap(),
            slot_id: Id16::from_bytes(*slot.as_bytes()),
        }
    }

    /// 宿主一侧：读入提议并批准，返回批准与绑定说明两份材料。
    fn approve(&self, offer: &[u8]) -> (Vec<u8>, Vec<u8>, GrantId) {
        self.approve_on(self.host.slot_id, offer)
    }

    fn approve_on(&self, slot: SlotId, offer: &[u8]) -> (Vec<u8>, Vec<u8>, GrantId) {
        self.try_approve_on(slot, offer, ALL_BUT_SETTINGS).unwrap()
    }

    /// 宿主可能拒绝批准：策略已关闭配对、不允许拟授予的取钥，或提议属于别的控制期。
    fn try_approve_on(
        &self,
        slot: SlotId,
        offer: &[u8],
        capabilities: GrantCapabilities,
    ) -> Result<(Vec<u8>, Vec<u8>, GrantId), NexusError> {
        let read = decode_pairing_offer_json(offer).unwrap();
        let material = self.try_grant(slot, read, capabilities)?;
        let binding = material.binding_confirmation.as_ref().unwrap();
        Ok((
            encode_pairing_approval_json(&material.approval).unwrap(),
            encode_binding_confirmation_json(binding).unwrap(),
            material.approval.grant_id,
        ))
    }

    /// 宿主一侧：导入已读出的提议并批准。
    fn grant(&self, slot: SlotId, read: PairingOffer) -> ApprovedGrantMaterial {
        self.try_grant(slot, read, ALL_BUT_SETTINGS).unwrap()
    }

    fn try_grant(
        &self,
        slot: SlotId,
        read: PairingOffer,
        capabilities: GrantCapabilities,
    ) -> Result<ApprovedGrantMaterial, NexusError> {
        let owner = OwnerId::from_bytes(*read.offer_id.as_bytes());
        self.try_grant_with(slot, read, owner, capabilities)
    }

    fn try_grant_with(
        &self,
        slot: SlotId,
        read: PairingOffer,
        owner: OwnerId,
        capabilities: GrantCapabilities,
    ) -> Result<ApprovedGrantMaterial, NexusError> {
        let disclosure = BindingDisclosureSpec {
            audience: "api.example.invalid".to_owned(),
            dialect: ProviderId::new("openai").unwrap(),
            api_version: None,
            auth_scheme: AuthScheme::Bearer,
            scope: None,
            tls_boundary: TlsBoundary::Direct,
        };
        let (control, profile) = (&self.control, &self.host.profile_id);
        let pending = control.import_pairing_offer(
            profile,
            slot,
            read,
            capabilities,
            600_000,
            Some(disclosure),
        )?;
        let (_, material) = control.approve_grant_with_owner(&pending, Some(owner))?;
        Ok(material)
    }

    /// 等到宿主的计数符合条件。
    fn until(&self, what: &str, done: impl Fn(&ControlResourceWatermarks) -> bool) {
        let start = Instant::now();
        while !done(&self.control.resource_watermarks().unwrap()) {
            assert!(start.elapsed() < LIMIT, "{what}");
            std::thread::sleep(Duration::from_millis(2));
        }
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
    /// 监听线程要等每条连接结束。宿主时钟不会自己前进，所以先让宿主放弃这些连接：场景中途
    /// 失败时，测试一侧未必已经断开。
    fn drop(&mut self) {
        self.control.request_stop();
        self.close_listener();
    }
}

/// 在另一线程里连续请求，直到被拒、断线或要求停下。场景中途失败时也会停下并回收线程。
struct Requests {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<u32>>,
}

impl Requests {
    fn start(mut scout: Scout) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let (first, ready) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::spawn(move || {
            let (start, mut answered) = (Instant::now(), 0);
            while !stopped.load(Ordering::SeqCst) && start.elapsed() < LIMIT {
                match scout.read_slot() {
                    Ok(Reply::Slot(_)) => {
                        answered += 1;
                        if answered == 1 {
                            let _ = first.send(());
                        }
                    }
                    Ok(Reply::Refused(_)) | Err(ExchangeError::Lost) => break,
                    other => panic!("停机时不应得到 {other:?}"),
                }
            }
            answered
        });
        // 先交给清理守卫，再等待首个成功应答。超时或断线也要回收工作线程。
        let requests = Self {
            stop,
            thread: Some(thread),
        };
        ready.recv_timeout(LIMIT).expect("连续请求没有收到首次应答");
        requests
    }

    /// 等请求自己结束，返回得到应答的次数。
    fn ended(mut self) -> u32 {
        self.thread.take().unwrap().join().unwrap()
    }
}

impl Drop for Requests {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// 按宿主预留的实例生成证书。
fn issue(id: ControlRuntimeId) -> (Vec<u8>, CertFingerprint, ServerIdentity) {
    let identity = ServerIdentity::generate(&id.instance_id).unwrap();
    (identity.ca_der().to_vec(), identity.leaf_sha256(), identity)
}

fn listen(
    listener: &mut Listener,
    acceptor: &TlsAcceptor,
    control: &ControlRuntime,
    ended: &Mutex<Vec<Result<(), ServeError>>>,
    stop: &AtomicBool,
    (hold, accepted): (&Mutex<Option<mpsc::Receiver<()>>>, &AtomicU64),
) {
    std::thread::scope(|scope| {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept(Duration::from_millis(50)) {
                Ok(client) => {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let release = hold.lock().unwrap().take();
                    scope.spawn(move || {
                        let result = match release {
                            Some(release) => serve_holding(acceptor, control, client, &release),
                            None => acceptor.serve(control, client),
                        };
                        ended.lock().unwrap().push(result);
                    });
                }
                Err(EndpointError::TimedOut) => {}
                Err(error) => panic!("{error:?}"),
            }
        }
    });
}

/// 与 `TlsAcceptor::serve` 步骤相同，经同样公开的 `WireConnection` 驱动，只是第二个应答扣住
/// 不发：派发返回时宿主已受理并执行了这次请求，应答却没有离开宿主。报告 `held` 后等
/// `release`，读完这条连接上余下的内容，报告总共收到了哪些请求，然后不发这个应答就关闭连接。
/// 析构顺序同 `serve`：缓冲、连接，最后是宿主登记。
fn serve_holding(
    acceptor: &TlsAcceptor,
    control: &ControlRuntime,
    client: Incoming,
    release: &mpsc::Receiver<()>,
) -> Result<(), ServeError> {
    fn time_left(wire: &mut keynexus_host::wire::WireConnection) -> Result<Duration, NexusError> {
        Ok(Duration::from_millis(wire.remaining_ms()?.max(1)))
    }
    let mut wire = control.accept_wire_connection()?;
    let left = time_left(&mut wire)?;
    let mut link = acceptor.accept(client, left)?;
    wire.finish_handshake(link.peer())?;
    let (mut input, mut filled, mut sent) = (vec![0; MAX_WIRE_FRAME_BYTES], 0, 0);
    let mut received = Received::default();
    loop {
        match wire.phase() {
            WirePhase::Reading => {
                if filled == 0 {
                    let wait = time_left(&mut wire)?.min(Duration::from_millis(100));
                    match link.read_within(&mut input, wait) {
                        Ok(0) => return Ok(()),
                        Ok(len) => {
                            received.push(&input[..len]);
                            filled = len;
                        }
                        Err(ConnectionError::TimedOut) => continue,
                        Err(error) => return Err(error.into()),
                    }
                }
                let used = wire.receive(&input[..filled])?;
                input.copy_within(used..filled, 0);
                filled -= used;
            }
            WirePhase::Ready => match wire.dispatch() {
                Ok(WireDispatchAction::SendFrame(frame)) if sent == 1 => {
                    drop(frame);
                    println!("\n{MARK}held");
                    let _ = release.recv();
                    // 控制方还在等应答。连续安静 200 毫秒，才认为它没有再发。
                    while let Ok(len @ 1..) =
                        link.read_within(&mut input, Duration::from_millis(200))
                    {
                        received.push(&input[..len]);
                    }
                    println!(
                        "\n{MARK}received {} {}",
                        received.partial.len(),
                        received.methods.join(" ")
                    );
                    return Ok(());
                }
                Ok(WireDispatchAction::SendFrame(frame)) => {
                    link.write_all_within(&frame, time_left(&mut wire)?)?;
                    wire.finish_write()?;
                    sent += 1;
                }
                // 取钥停在交付之前，直到放开；不交付就关闭连接。
                Ok(prepared @ WireDispatchAction::PreparedGetKey { .. }) if sent == 1 => {
                    let _ = release.recv();
                    drop(prepared);
                    return Ok(());
                }
                // 绑定和写入不该让宿主关闭连接。
                Ok(_) => return Err(NexusError::Unavailable.into()),
                Err(NexusError::Busy) if wire.phase() == WirePhase::Ready => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => return Err(error.into()),
            },
            WirePhase::Closed => return Ok(()),
            WirePhase::Handshake | WirePhase::Writing => {
                return Err(NexusError::Unavailable.into());
            }
        }
    }
}

/// 宿主在一条连接上解密得到的全部字节，由测试按契约的 4 字节大端长度前缀自行拆帧，
/// 不经 KeyNexus 的解码器。只记方法名。
#[derive(Default)]
struct Received {
    /// 尚不足一帧的字节。
    partial: Vec<u8>,
    methods: Vec<String>,
}

impl Received {
    fn push(&mut self, bytes: &[u8]) {
        self.partial.extend_from_slice(bytes);
        while let Some(prefix) = self.partial.first_chunk::<4>() {
            let end = 4 + u32::from_be_bytes(*prefix) as usize;
            let Some(body) = self.partial.get(4..end) else {
                return;
            };
            let request: serde_json::Value = serde_json::from_slice(body).unwrap();
            self.methods
                .push(request["method"].as_str().unwrap().to_owned());
            self.partial.drain(..end);
        }
    }
}

/// 控制方一侧：新身份与新提议。
fn propose(target: TrustedTarget) -> (PendingOffer, ClientIdentity) {
    static SEED: AtomicU8 = AtomicU8::new(1);
    let seed = SEED.fetch_add(1, Ordering::Relaxed);
    let identity = ClientIdentity::generate().unwrap();
    let offer = PendingOffer::new(target, Id16::from_bytes([seed; 16]), identity.pin().clone());
    (offer, identity)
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
        Self::with(grant, identity)
    }

    fn with(grant: PairedGrant, identity: ClientIdentity) -> Self {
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

/// 子进程输出中属于协议的行。测试框架自己的输出没有这个前缀。
const MARK: &str = "KFHOST ";

/// 独立进程中的宿主。从标准输入读命令：`offer <十六进制>` 批准一份提议，`revoke` 撤销最近一次
/// 批准，`hold` 让下一条连接的第二个应答扣住不发，`release` 放开它（报告收到的请求，不发应答就
/// 关闭连接），`status` 报告宿主自己看到的 `rev`、`credentialRev` 与接入过的连接数，`policy` 换成
/// 只开启所列开关的私有策略，`read` 为最近一次批准的控制方批准一次取钥，并给出 `readId` 与
/// `credentialRev`，`reopen` 停止控制期后再开启一个并给出新的定向材料，`quit` 正常停机。
///
/// [`MODE`] 为 `private` 时唯一的 slot 从一开始就是私有的，宿主不发布登记，只给出定向材料。这时
/// `offer` 的授权不含取钥，`offer-key` 则连同取钥一起批准，应被拒绝。`offer-settings` 比 `offer` 多出
/// 两项设置能力。
#[test]
#[ignore = "由 a_host_process_comes_and_goes 在另一进程中运行"]
fn host_process() {
    let run = RunDirectory::open().unwrap();
    let mut served = Served::start(&run);
    let private = std::env::var(MODE).as_deref() == Ok("private");
    if private {
        set_private_policy(&served, &["pair", "inspect", "write"]);
    }
    // 没有公有可发现的 slot 时，宿主给不出登记内容。
    let candidate = served.control.discovery_candidate();
    assert_eq!(candidate.is_none(), private);
    let published = candidate.map(|candidate| run.publish(&candidate).unwrap());
    let introduce = |served: &Served| {
        let locator = served.control.directed_target().unwrap();
        println!(
            "\n{MARK}{} {} {}",
            hex::encode(encode_directed_target_json(&locator).unwrap()),
            served.host.profile_id.as_str(),
            hex::encode(served.host.slot_id.as_bytes())
        );
    };
    introduce(&served);
    let (mut latest, mut release) = (None, None);
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let admin = served
            .host
            .runtime
            .local_admin(served.host.slot_id)
            .unwrap();
        match line.as_str() {
            "revoke" => {
                admin.remove_grant(latest.take().unwrap()).unwrap();
                println!("\n{MARK}revoked");
                continue;
            }
            "hold" => {
                let (send, receive) = mpsc::channel();
                *served.hold.lock().unwrap() = Some(receive);
                release = Some(send);
                println!("\n{MARK}holding");
                continue;
            }
            "release" => {
                // 由接待这条连接的线程报告。
                drop(release.take().unwrap());
                continue;
            }
            "status" => {
                let slot = admin.snapshot().unwrap();
                let credential = slot
                    .credential_rev
                    .map_or("none".to_owned(), |r| r.to_string());
                let accepted = served.accepted.load(Ordering::SeqCst);
                println!("\n{MARK}{} {credential} {accepted}", slot.rev);
                continue;
            }
            "read" => {
                let slot = admin.snapshot().unwrap();
                let token = served
                    .control
                    .approve_key_read(
                        &served.host.profile_id,
                        served.host.slot_id,
                        latest.unwrap(),
                        slot.policy_rev,
                        slot.credential_rev.unwrap(),
                    )
                    .unwrap();
                println!(
                    "\n{MARK}{} {}",
                    hex::encode(token.read_id.as_bytes()),
                    slot.credential_rev.unwrap()
                );
                continue;
            }
            "reopen" => {
                let limit = ShutdownDeadline::from_millis(5_000);
                served.host.runtime.stop_control(limit).unwrap();
                served.close_listener();
                let host = Arc::clone(&served.host);
                served = Served::again(&run, &host);
                assert_eq!(served.control.discovery_candidate().is_none(), private);
                introduce(&served);
                continue;
            }
            _ => {}
        }
        if let Some(open) = line.strip_prefix("policy") {
            let open: Vec<_> = open.split_whitespace().collect();
            set_private_policy(&served, &open);
            assert!(served.control.discovery_candidate().is_none());
            println!("\n{MARK}changed");
            continue;
        }
        let (offer, get_key, settings) = match line.split_once(' ') {
            Some(("offer", offer)) => (offer, !private, false),
            Some(("offer-key", offer)) => (offer, true, false),
            Some(("offer-settings", offer)) => (offer, !private, true),
            _ => break,
        };
        let capabilities = GrantCapabilities {
            get_key,
            preview_config: settings,
            edit_own_settings: settings,
            ..ALL_BUT_SETTINGS
        };
        let offer = hex::decode(offer).unwrap();
        let (approval, binding, grant) =
            match served.try_approve_on(served.host.slot_id, &offer, capabilities) {
                Ok(approved) => approved,
                Err(error) => {
                    println!("\n{MARK}refused {error:?}");
                    continue;
                }
            };
        latest = Some(grant);
        admin.allow_external(admin.snapshot().unwrap().rev).unwrap();
        println!("\n{MARK}{} {}", hex::encode(approval), hex::encode(binding));
    }
    // 仍扣着的连接先放开，停机才不会等它。
    drop(release);
    if let Some(published) = published {
        published.withdraw().unwrap();
    }
    let limit = ShutdownDeadline::from_millis(5_000);
    served.host.runtime.stop(limit).unwrap();
    served.close_listener();
    println!("\n{MARK}stopped");
}

/// 把 slot 换成私有策略，只开启 `open` 列出的开关。私有策略不能开启发现与取钥。
fn set_private_policy(served: &Served, open: &[&str]) {
    let policy = SlotAccessPolicy {
        pair: open.contains(&"pair"),
        inspect: open.contains(&"inspect"),
        write_credential: open.contains(&"write"),
        ..SlotAccessPolicy::private()
    };
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();
    let rev = admin.snapshot().unwrap().rev;
    admin.set_access_policy(rev, policy).unwrap();
}

/// 子进程的行为，经环境变量交给它。
const MODE: &str = "KFHOST_MODE";

/// 替身宿主，按 [`MODE`] 给出一种结局，用来核对回收：`exit` 一言不发就退出，`invalid` 给出
/// 无效的首行，`silent` 一直不说话，`echo` 逐行回应直到 `quit`。不自行退出的几种在两分钟后
/// 才结束，回收若失效也不会一直留着。
#[test]
#[ignore = "由 a_host_child_is_always_reclaimed 在另一进程中运行"]
fn stand_in_host_process() {
    fn hold() {
        std::thread::sleep(Duration::from_secs(120));
    }
    match std::env::var(MODE).unwrap().as_str() {
        "exit" => {}
        "invalid" => {
            println!("\n{MARK}invalid");
            hold();
        }
        "unreadable" => {
            let mut output = std::io::stdout().lock();
            output.write_all(b"\n\xff\n").unwrap();
            output.flush().unwrap();
            hold();
        }
        "silent" => hold(),
        "echo" => {
            println!("\n{MARK}ready");
            for line in std::io::stdin().lines() {
                let line = line.unwrap();
                if line == "quit" {
                    println!("\n{MARK}stopped");
                    return;
                }
                println!("\n{MARK}{line}");
            }
        }
        mode => panic!("未知的替身行为 {mode}"),
    }
}

/// 子进程收回时留下的记录，供测试核对。
#[derive(Clone, Copy, Debug, Default)]
struct Reclaimed {
    status: Option<ExitStatus>,
    reader_ended: bool,
}

/// 子进程从创建起就由它回收：无论正常结束、被主动终止还是中途失败，析构时都先结束子进程、
/// 收取退出状态，再等读输出的线程结束。子进程结束后输出随之关闭，所以这一等也有尽头。
struct Reaped {
    child: Child,
    reader: Option<JoinHandle<()>>,
    record: Arc<Mutex<Reclaimed>>,
}

impl Drop for Reaped {
    fn drop(&mut self) {
        // 可能正在展开，所以这里不再报错，原来的失败照旧传出。
        let _ = self.child.kill();
        let status = self.child.wait().ok();
        let reader_ended = self
            .reader
            .take()
            .is_none_or(|reader| reader.join().is_ok());
        if let Ok(mut record) = self.record.lock() {
            *record = Reclaimed {
                status,
                reader_ended,
            };
        }
    }
}

/// 本测试创建的子进程。读它的回应、等它退出都有时限。
struct HostChild {
    input: ChildStdin,
    lines: mpsc::Receiver<Result<String, std::io::ErrorKind>>,
    /// 最后析构：先关上标准输入，再结束和收回子进程。
    reaped: Reaped,
}

impl HostChild {
    fn spawn(test: &str, mode: &str) -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env(MODE, mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // 回收责任先于其他一切建立。
        let mut reaped = Reaped {
            child,
            reader: None,
            record: Arc::default(),
        };
        let input = reaped.child.stdin.take().unwrap();
        let output = reaped.child.stdout.take().unwrap();
        let (send, lines) = mpsc::channel();
        reaped.reader = Some(std::thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                let line = match line {
                    Ok(line) => line,
                    Err(error) => {
                        // 只传错误类别。子进程此时可能还活着，不能当成正常的流结束。
                        let _ = send.send(Err(error.kind()));
                        break;
                    }
                };
                if let Some(words) = line.strip_prefix(MARK)
                    && send.send(Ok(words.to_owned())).is_err()
                {
                    break;
                }
            }
        }));
        Self {
            input,
            lines,
            reaped,
        }
    }

    fn send(&mut self, line: &str) {
        writeln!(self.input, "{line}").unwrap();
    }

    fn next_words(&self, limit: Duration) -> Vec<String> {
        // 已排队的回应即使剩余预算为零也能被取出，按实际观察时间复查截止点。
        let start = Instant::now();
        let line = match self.lines.recv_timeout(limit) {
            Ok(line) if start.elapsed() < limit => line,
            Ok(_) | Err(RecvTimeoutError::Timeout) => panic!("宿主进程在时限内没有回应"),
            Err(RecvTimeoutError::Disconnected) => panic!("宿主进程提前结束"),
        };
        let line = line.unwrap_or_else(|kind| panic!("宿主输出读取失败（{kind:?}）"));
        line.split(' ').map(str::to_owned).collect()
    }

    /// 等子进程自己退出。到时限仍未退出就算失败，由析构结束它。
    fn exit_within(&mut self, limit: Duration) -> ExitStatus {
        let end = Instant::now() + limit;
        loop {
            // try_wait 也可能在父进程被延迟调度后才返回。以观察到结果的时间判定，
            // 不能把超时后才读到的退出状态当成按时完成，也不能睡过剩余预算。
            let status = self.reaped.child.try_wait().unwrap();
            let left = end.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "宿主进程没有在时限内退出");
            if let Some(status) = status {
                return status;
            }
            std::thread::sleep(left.min(Duration::from_millis(10)));
        }
    }

    fn kill(&mut self) -> ExitStatus {
        self.reaped.child.kill().unwrap();
        self.reaped.child.wait().unwrap()
    }

    fn record(&self) -> Arc<Mutex<Reclaimed>> {
        Arc::clone(&self.reaped.record)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostStatus {
    rev: u64,
    credential_rev: Option<u64>,
    /// 端点接入过的连接数。
    accepted: u64,
}

struct HostProcess {
    child: HostChild,
    target: TrustedTarget,
}

impl HostProcess {
    fn start() -> Self {
        Self::from_child(HostChild::spawn("host_process", "host"))
    }

    /// 唯一的 slot 是私有的，宿主从不发布登记。
    fn start_private() -> Self {
        Self::from_child(HostChild::spawn("host_process", "private"))
    }

    /// 子进程已有人回收，首行缺失或有误时照样收回。
    fn from_child(child: HostChild) -> Self {
        let target = Self::introduced(&child);
        Self { child, target }
    }

    /// 宿主经可信渠道交来的定向材料，加上用户选定的配置与 slot。
    fn introduced(child: &HostChild) -> TrustedTarget {
        let words = child.next_words(LIMIT);
        let [locator, profile, slot] = &words[..] else {
            panic!("宿主没有给出定向材料");
        };
        let slot: [u8; 16] = hex::decode(slot).unwrap().try_into().unwrap();
        TrustedTarget {
            runtime: decode_directed_target(&hex::decode(locator).unwrap()).unwrap(),
            profile_id: ProfileId::new(profile).unwrap(),
            slot_id: Id16::from_bytes(slot),
        }
    }

    /// 只保留私有策略中列出的开关。
    fn only_allow(&mut self, open: &str) {
        self.child.send(&format!("policy {open}"));
        assert_eq!(self.child.next_words(LIMIT), ["changed"]);
    }

    /// 向 `target` 提议一次，宿主以 `command` 批准时须拒绝。
    fn refuses(
        &mut self,
        runtime: &keyscout_transport::Scout,
        command: &str,
        target: TrustedTarget,
    ) {
        let pairing = runtime.begin_pairing(target).unwrap();
        let offer = pairing.public_offer().unwrap();
        self.child
            .send(&format!("{command} {}", hex::encode(offer)));
        // 不直接比较：批准若意外成功，应答里是材料，不能打印出来。
        let words = self.child.next_words(LIMIT);
        assert!(words == ["refused", "Forbidden"], "宿主没有按预期拒绝");
    }

    /// 宿主批准一份提议，交回批准与绑定确认。
    fn approve(&mut self, offer: &[u8]) -> [Vec<u8>; 2] {
        self.child.send(&format!("offer {}", hex::encode(offer)));
        let words = self.child.next_words(LIMIT);
        assert_ne!(words[0], "refused", "宿主拒绝批准：{}", words[1]);
        [&words[0], &words[1]].map(|text| hex::decode(text).unwrap())
    }

    fn pair(&mut self) -> Scout {
        let (offer, identity) = propose(self.target);
        let [approval, binding] = self.approve(&offer.encode());
        Scout::with(offer.import(&approval, Some(&binding)).unwrap(), identity)
    }

    /// 经 KeyScout 的运行期配对，得到使用方实际拿到的会话。
    fn pair_session(&mut self, runtime: &keyscout_transport::Scout) -> ScoutSession {
        let pairing = runtime.begin_pairing(self.target).unwrap();
        let [approval, binding] = self.approve(&pairing.public_offer().unwrap());
        pairing.complete(&approval, Some(&binding)).unwrap()
    }

    /// 宿主自己看到的状态，不经控制方。
    fn status(&mut self) -> HostStatus {
        self.child.send("status");
        let words = self.child.next_words(LIMIT);
        let [rev, credential_rev, accepted] = &words[..] else {
            panic!("宿主状态的格式不对");
        };
        HostStatus {
            rev: rev.parse().unwrap(),
            credential_rev: credential_rev.parse().ok(),
            accepted: accepted.parse().unwrap(),
        }
    }

    fn is_listed(&self) -> bool {
        let found = discover().unwrap().candidates;
        found.iter().any(|c| c.runtime == self.target.runtime)
    }

    fn file_name(&self) -> String {
        hex::encode(self.target.runtime.instance_id.as_bytes())
    }
}

/// <summary>已就绪的结果也不能越过截止点。零预算固定边界，不依赖系统调度精度。</summary>
#[test]
fn expired_waits_reject_even_ready_results() {
    let mut child = HostChild::spawn("stand_in_host_process", "echo");
    let record = child.record();
    child.send("quit");
    assert!(child.exit_within(LIMIT).success());
    // 先读到第一行，再等读线程收完最后一行。此时退出状态和应答都已就绪。
    assert_eq!(child.next_words(LIMIT), ["ready"]);
    child.reaped.reader.take().unwrap().join().unwrap();
    let exit = std::panic::catch_unwind(AssertUnwindSafe(|| child.exit_within(Duration::ZERO)));
    assert_eq!(
        exit.unwrap_err().downcast_ref::<&str>(),
        Some(&"宿主进程没有在时限内退出")
    );
    let reply = std::panic::catch_unwind(AssertUnwindSafe(|| child.next_words(Duration::ZERO)));
    assert_eq!(
        reply.unwrap_err().downcast_ref::<&str>(),
        Some(&"宿主进程在时限内没有回应")
    );
    drop(child);
    let reclaimed = *record.lock().unwrap();
    assert!(reclaimed.status.unwrap().success() && reclaimed.reader_ended);
}

/// 子进程从创建起就有人回收（#157）：一言不发就退出、首行无效、一直沉默、正常退出和被强制
/// 结束，每一种都收取了退出状态，读输出的线程也已结束。等待都有时限，原来的失败照旧传出。
#[test]
fn a_host_child_is_always_reclaimed() {
    const SHORT: Duration = Duration::from_millis(500);
    fn record(child: &HostChild) -> impl FnOnce() -> Reclaimed + use<> {
        let record = child.record();
        move || *record.lock().unwrap()
    }
    fn fails(mode: &str, step: impl FnOnce(HostChild)) -> (String, Reclaimed, Duration) {
        let child = HostChild::spawn("stand_in_host_process", mode);
        let reclaimed = record(&child);
        let start = Instant::now();
        let failure = std::panic::catch_unwind(AssertUnwindSafe(|| step(child))).unwrap_err();
        let message = failure
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
            .or_else(|| failure.downcast_ref::<String>().cloned())
            .unwrap();
        (message, reclaimed(), start.elapsed())
    }

    let (message, reclaimed, _) = fails("exit", |child| {
        child.next_words(LIMIT);
    });
    assert_eq!(message, "宿主进程提前结束");
    assert!(reclaimed.status.unwrap().success() && reclaimed.reader_ended);

    let (message, reclaimed, _) = fails("invalid", |child| {
        HostProcess::from_child(child);
    });
    assert_eq!(message, "宿主没有给出定向材料");
    assert!(!reclaimed.status.unwrap().success() && reclaimed.reader_ended);

    let (message, reclaimed, _) = fails("unreadable", |child| {
        child.next_words(LIMIT);
    });
    assert_eq!(message, "宿主输出读取失败（InvalidData）");
    assert!(!reclaimed.status.unwrap().success() && reclaimed.reader_ended);

    let (message, reclaimed, took) = fails("silent", |child| {
        child.next_words(SHORT);
    });
    assert_eq!(message, "宿主进程在时限内没有回应");
    assert!(!reclaimed.status.unwrap().success() && reclaimed.reader_ended);
    assert!(took >= SHORT && took < LIMIT / 2);

    let (message, reclaimed, took) = fails("silent", |mut child| {
        child.exit_within(SHORT);
    });
    assert_eq!(message, "宿主进程没有在时限内退出");
    assert!(!reclaimed.status.unwrap().success() && reclaimed.reader_ended);
    assert!(took >= SHORT && took < LIMIT / 2);

    let mut child = HostChild::spawn("stand_in_host_process", "echo");
    let reclaimed = record(&child);
    assert_eq!(child.next_words(LIMIT), ["ready"]);
    child.send("synthetic");
    assert_eq!(child.next_words(LIMIT), ["synthetic"]);
    child.send("quit");
    assert_eq!(child.next_words(LIMIT), ["stopped"]);
    assert!(child.exit_within(LIMIT).success());
    drop(child);
    let reclaimed = reclaimed();
    assert!(reclaimed.status.unwrap().success() && reclaimed.reader_ended);

    let mut child = HostChild::spawn("stand_in_host_process", "echo");
    let reclaimed = record(&child);
    assert_eq!(child.next_words(LIMIT), ["ready"]);
    assert!(!child.kill().success());
    drop(child);
    let reclaimed = reclaimed();
    assert!(!reclaimed.status.unwrap().success() && reclaimed.reader_ended);
}

/// 崩溃的宿主留下的文件。SDK 有意不清理，由测试自己删除。
struct Residue(String);

impl Residue {
    fn files(&self) -> Vec<std::path::PathBuf> {
        fn walk(dir: &std::path::Path, stem: &str, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    walk(&path, stem, found);
                } else if path.file_stem().is_some_and(|name| name == stem) {
                    found.push(path);
                }
            }
        }
        let base = if cfg!(windows) {
            std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("KeyFabric")
        } else {
            std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap()).join("keyfabric")
        };
        let mut found = Vec::new();
        walk(&base, &self.0, &mut found);
        found
    }
}

impl Drop for Residue {
    fn drop(&mut self) {
        for file in self.files() {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// 宿主在另一个进程里：正常使用、突然崩溃、换一个新宿主、正常停机。
fn a_host_process_comes_and_goes() {
    let mut first = HostProcess::start();
    let residue = Residue(first.file_name());
    assert!(first.is_listed());
    let mut scout = first.pair();
    assert!(matches!(scout.bind(), Ok(Reply::Bound)));
    let rev = scout.slot().rev;
    assert!(matches!(scout.acquire(rev), Outcome::Acquired { .. }));
    let rev = scout.slot().rev;

    // 确认宿主已退出后，在既有连接上尝试写入失败；控制方保守记录为结果未知。
    first.child.kill();
    let conn = scout.conn();
    let release = WriteIntent::Release {
        if_rev: Rev(rev),
        lease_id: Id16::from_bytes([1; 16]),
    };
    scout.session.write(conn, release, &mut scout.out).unwrap();
    assert_eq!(scout.exchange().err(), Some(ExchangeError::Lost));
    assert_eq!(
        scout.session.write_state(),
        WriteState::Unknown { seq: seq(2) }
    );

    // 登记文件留了下来，仍会被列为候选，但端点没有人。
    assert!(first.is_listed());
    assert!(!residue.files().is_empty());
    let again = open(&scout.grant, &scout.identity, LIMIT);
    assert_eq!(again.err(), Some(OpenError::Local(LocalError::NotFound)));

    // 新宿主是另一个实例。旧授权不随之恢复，旧的外部值也不在了。
    let mut second = HostProcess::start();
    assert_ne!(second.target.runtime, first.target.runtime);
    assert!(first.is_listed() && second.is_listed());
    assert!(open(&scout.grant, &scout.identity, LIMIT).is_err());
    let mut fresh = second.pair();
    assert!(matches!(fresh.bind(), Ok(Reply::Bound)));
    assert_eq!(fresh.slot().credential_rev, None);

    // 撤权：旧连接的下一次请求被拒，同一身份重连止于握手。重新配对后可用。
    second.child.send("revoke");
    assert_eq!(second.child.next_words(LIMIT), ["revoked"]);
    refused_after_revocation(&mut fresh, || {});
    let mut fresh = second.pair();
    assert!(matches!(fresh.bind(), Ok(Reply::Bound)));

    // 正常停机：撤下自己的登记，不碰别人留下的；连接由宿主结束。
    second.child.send("quit");
    assert_eq!(second.child.next_words(LIMIT), ["stopped"]);
    assert!(second.child.exit_within(LIMIT).success());
    assert_eq!(fresh.read_slot().err(), Some(ExchangeError::Lost));
    assert!(first.is_listed() && !second.is_listed());
    assert!(Residue(second.file_name()).files().is_empty());
    drop(residue);
    assert!(!first.is_listed());
}

/// 宿主已收到并执行写入、控制方没拿到应答（#188）。控制方是使用方实际拿到的
/// `ScoutSession`，重连与重发都由它自己决定。宿主进程把这次写入的应答扣住不发；是否受理并
/// 执行由宿主自己的快照核对，收到过几次写入由宿主端点另行拆帧记账，都不从控制方的错误倒推。
/// 同一宿主还在时，按恢复合同查询得原回执；宿主换了新实例，新实例不能证明旧写入的结果。
fn a_write_in_flight_stays_unknown() {
    let runtime = ScoutBuilder::new(ScoutClock::at(100_000)).build().unwrap();
    let unknown = WriteState::Unknown { seq: seq(1) };

    // 同一宿主仍在：放开后，连接不带应答就关闭。
    let mut host = HostProcess::start();
    let session = host.pair_session(&runtime);
    let applied = unanswered_acquire(&mut host, &session, |host| {
        host.child.send("release");
        // 整条连接上只有一次绑定、一次写入，没有多余的字节。
        assert_eq!(
            host.child.next_words(LIMIT),
            ["received", "0", "BindTarget", "Acquire"]
        );
    });
    assert_eq!(session.write_state(), Ok(unknown));
    // 新写入被挡在连接之前。宿主没有接到新连接，也只执行过这一次。
    assert!(matches!(
        session.write(acquire(applied.rev)),
        Err(ScoutError::Session(SessionError::WriteBlocked(_)))
    ));
    assert_eq!(host.status(), applied);

    // 恢复由使用方发起：在一条新连接上查询原 seq，得到宿主当时的回执，不再执行第二次。
    let Ok(Recovered::Settled {
        seq: settled,
        outcome: Outcome::Acquired { rev, .. },
    }) = session.recover(true)
    else {
        panic!("查询应得原 Acquire 的回执");
    };
    assert_eq!((settled, rev), (seq(1), applied.rev));
    assert_eq!(
        session.write_state(),
        Ok(WriteState::Ready { next: seq(2) })
    );
    let once_more = HostStatus {
        accepted: applied.accepted + 1,
        ..applied
    };
    assert_eq!(host.status(), once_more);
    host.child.send("quit");
    assert_eq!(host.child.next_words(LIMIT), ["stopped"]);
    assert!(host.child.exit_within(LIMIT).success());

    // 宿主扣着应答时被结束：控制方同样记为结果未知。
    let mut first = HostProcess::start();
    let residue = Residue(first.file_name());
    let session = first.pair_session(&runtime);
    unanswered_acquire(&mut first, &session, |host| {
        host.child.kill();
    });
    assert_eq!(session.write_state(), Ok(unknown));

    // 换了新宿主：旧授权只属于已结束的实例，连不上，恢复无从进行，结果仍是未知。
    let mut second = HostProcess::start();
    assert_ne!(second.target.runtime, first.target.runtime);
    assert_eq!(
        session.recover(true),
        Err(ScoutError::Open(OpenError::Local(LocalError::NotFound)))
    );
    assert_eq!(session.write_state(), Ok(unknown));
    // 新实例没有接到旧会话的连接，也没有旧的外部值。这只说明新实例本身，不是旧写入的结果。
    let untouched = second.status();
    assert_eq!((untouched.credential_rev, untouched.accepted), (None, 0));
    let fresh = second.pair_session(&runtime);
    assert_eq!(fresh.get_slot().unwrap().credential_rev, None);
    assert_eq!(session.write_state(), Ok(unknown));
    second.child.send("quit");
    assert_eq!(second.child.next_words(LIMIT), ["stopped"]);
    assert!(second.child.exit_within(LIMIT).success());
    drop(residue);
    assert!(!first.is_listed());
}

/// 私有 slot 的完整双进程流程（#58）：宿主从不发布登记，控制方只凭宿主交来的定向材料配对。
/// 配对与查询由各自的开关决定，带取钥的授权批不下来；换控制期后旧材料与旧授权都不能再用。
fn a_private_slot_is_reached_only_by_directed_material() {
    let runtime = ScoutBuilder::new(ScoutClock::at(100_000)).build().unwrap();
    let mut host = HostProcess::start_private();
    assert!(!host.is_listed());
    // 私有 slot 不接受取钥。同样的提议去掉取钥就能批准，可见拒绝只因为它。
    host.refuses(&runtime, "offer-key", host.target);
    let session = host.pair_session(&runtime);
    let slot = session.get_slot().unwrap();
    assert_eq!(slot.credential_rev, None);
    let Ok(WriteReport::Settled {
        outcome: Outcome::Acquired { rev, .. },
        ..
    }) = session.write(acquire(slot.rev))
    else {
        panic!("私有 slot 开启写入后应受理");
    };
    let applied = host.status();
    assert_eq!((applied.rev, applied.accepted), (rev, 1));

    // 控制方照样请求取钥，宿主拒绝，缓冲保持为空。
    let mut reveal = RevealBuffer::new();
    let approval = KeyReadApproval {
        read_id: Id16::from_bytes([9; 16]),
        expected_credential_rev: session.get_slot().unwrap().credential_rev.unwrap(),
    };
    let view = NonZeroU32::new(5_000).unwrap();
    assert_eq!(
        session.get_key_into(approval, view, &KeyCancel::new(), &mut reveal),
        Err(ScoutError::Refused(ErrorCode::Forbidden))
    );
    assert!(reveal.as_bytes().is_empty());

    // 关闭配对只挡新的提议，已有授权照常查询。
    let forbidden = Some(ScoutError::Refused(ErrorCode::Forbidden));
    host.only_allow("inspect write");
    host.refuses(&runtime, "offer", host.target);
    assert!(session.get_slot().is_ok());
    // 关闭查询立即生效，恢复后仍在原来的连接上继续，不必重新配对。
    host.only_allow("pair");
    assert_eq!(session.get_slot().err(), forbidden);
    host.only_allow("pair inspect write");
    assert!(session.get_slot().is_ok());
    assert_eq!(host.status().accepted, 1);
    assert!(!host.is_listed());

    // 撤权后，已有连接的下一次请求被拒，它写入的外部值随之清除。
    assert!(host.status().credential_rev.is_some());
    host.child.send("revoke");
    assert_eq!(host.child.next_words(LIMIT), ["revoked"]);
    assert_eq!(session.get_slot().err(), forbidden);
    assert_eq!(host.status().credential_rev, None);
    let kept = host.pair_session(&runtime);
    assert!(kept.get_slot().is_ok());

    // 换一个控制期：仍不发布登记，旧材料、旧授权都失效，要靠新的定向材料。
    // 先记下旧实例的文件名，停机后新旧两个实例都要核对。
    let (old, old_files) = (host.target, Residue(host.file_name()));
    host.child.send("reopen");
    host.target = HostProcess::introduced(&host.child);
    assert_ne!(host.target.runtime.instance_id, old.runtime.instance_id);
    assert_ne!(host.target.runtime.epoch, old.runtime.epoch);
    assert!(!host.is_listed());
    assert!(kept.get_slot().is_err());
    assert_eq!(
        kept.get_slot().err(),
        Some(ScoutError::Open(OpenError::Local(LocalError::NotFound)))
    );
    host.refuses(&runtime, "offer", old);
    let fresh = host.pair_session(&runtime);
    assert_eq!(fresh.get_slot().unwrap().credential_rev, None);
    host.child.send("quit");
    assert_eq!(host.child.next_words(LIMIT), ["stopped"]);
    assert!(host.child.exit_within(LIMIT).success());
    let new_files = Residue(host.file_name());
    assert_ne!(old_files.0, new_files.0);
    assert!(old_files.files().is_empty() && new_files.files().is_empty());
}

fn acquire(if_rev: u64) -> WriteIntent<'static> {
    WriteIntent::Acquire {
        if_rev: Rev(if_rev),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: ApiKeyRef::new(KEY).unwrap(),
    }
}

/// 会话在第一条连接上绑定（应答照常送达）后写入一次。宿主报告扣住应答时，控制方仍在等；
/// 先由宿主自己的快照确认已执行，再由 `end` 放开或结束宿主。写入须报告为结果未知。
/// 返回宿主执行这次写入后的状态。
fn unanswered_acquire(
    host: &mut HostProcess,
    session: &ScoutSession,
    end: impl FnOnce(&mut HostProcess),
) -> HostStatus {
    let before = host.status();
    assert_eq!((before.credential_rev, before.accepted), (None, 0));
    host.child.send("hold");
    assert_eq!(host.child.next_words(LIMIT), ["holding"]);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| session.write(acquire(before.rev)));
        assert_eq!(host.child.next_words(LIMIT), ["held"]);
        let applied = host.status();
        assert_eq!((applied.rev, applied.accepted), (before.rev + 1, 1));
        assert!(applied.credential_rev.is_some(), "宿主应已执行这次写入");
        assert!(!waiting.is_finished(), "应答被扣住时控制方不该已有结果");
        end(host);
        assert_eq!(
            waiting.join().unwrap(),
            Ok(WriteReport::Unknown { seq: seq(1) })
        );
        applied
    })
}

fn everything() {
    let _cleanup = Cleanup::new();
    let run = RunDirectory::open().unwrap();
    let scenes: [fn(&RunDirectory); 15] = [
        registration_comes_and_goes,
        two_controllers_work_side_by_side,
        everyone_gets_a_turn,
        nobody_else_gets_in,
        the_host_ends_what_it_no_longer_allows,
        stopping_midway_gives_everything_back,
        one_runtime_manages_three_settings,
        settings::controllers_share_and_copy_settings,
        settings::one_batch_makes_several_settings,
        ffi::a_c_caller_manages_one_setting,
        ffi::a_c_caller_recovers_an_unknown_write,
        ffi::a_c_caller_cancels_a_waiting_read,
        ffi::a_c_caller_edits_its_own_settings,
        ffi::a_c_caller_runs_batches,
        ffi::a_c_caller_cancels_a_batch,
    ];
    for scene in scenes {
        scene(&run);
    }
    a_faulted_clock_ends_only_the_control_epoch(&run);
    a_scene_that_fails_midway_still_ends(&run);
    // 只保留整组通过的读数。每轮创建独立宿主，同时验证本轮的宿主能重开。
    let mut stop_ns = [0_u128; 8];
    let mut drained_ns = [0_u128; 8];
    for (stop, drained) in stop_ns.iter_mut().zip(&mut drained_ns) {
        (*stop, *drained) = stopping_while_a_reply_is_stuck(&run);
    }
    drop(run);
    a_host_process_comes_and_goes();
    a_write_in_flight_stays_unknown();
    a_private_slot_is_reached_only_by_directed_material();
    // 直接写标准输出，让默认捕获成功用例输出的平台也保留这两组非秘密数值。
    writeln!(
        std::io::stdout().lock(),
        "\nKF176 stop_ns={stop_ns:?} drained_ns={drained_ns:?}\n\
         KeyScout over the real endpoint vs KeyNexus control runtime: \
         {} scenes in one process, 3 with the host in another process, \
         plus a clock fault, failure cleanup and {} stalled reply stops",
        scenes.len(),
        stop_ns.len()
    )
    .unwrap();
}

fn registration_comes_and_goes(run: &RunDirectory) {
    let served = Served::start(run);
    let id = served.control.control_runtime_id();
    let listed = || {
        discover().unwrap().candidates.into_iter().find(|c| {
            c.runtime.instance_id.as_bytes() == id.instance_id.as_bytes()
                && c.runtime.epoch.as_bytes() == id.epoch.as_bytes()
        })
    };
    assert!(listed().is_none());
    let candidate = served.control.discovery_candidate().unwrap();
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
    let grant = revoked.2;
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
    refused_after_revocation(revoked, || {
        // 等旧连接的结束记录落定，第二条才一定对应本次重连。
        let _ = served.last_end(1);
    });
    assert_eq!(
        served.last_end(2),
        Err(ServeError::Accept(AcceptError::ClientNotVerified)),
        "应止于握手"
    );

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

/// 撤权后，已有连接的下一次请求被拒，同一身份也不能再连上。
/// <summary>单进程用例在重连前等旧连接完成登记，跨进程用例只核对客户端结果。</summary>
fn refused_after_revocation(scout: &mut Scout, before_reconnect: impl FnOnce()) {
    match scout.read_slot() {
        Ok(Reply::Refused(ErrorCode::Forbidden)) | Err(ExchangeError::Lost) => {}
        other => panic!("撤权后不应得到 {other:?}"),
    }
    scout.hang_up();
    before_reconnect();
    assert_eq!(scout.bind().err(), Some(ExchangeError::Lost));
}

/// 只连到端点，不开始握手。
#[cfg(windows)]
fn touch(id: &Id16) -> std::fs::File {
    let start = Instant::now();
    loop {
        let name = keyscout_transport::pipe_name(id);
        match std::fs::File::options().read(true).write(true).open(name) {
            Ok(pipe) => return pipe,
            // 上一个实例刚被占用，宿主还没有补上新的。
            Err(_) if start.elapsed() < LIMIT => std::thread::sleep(Duration::from_millis(1)),
            Err(error) => panic!("{error}"),
        }
    }
}

#[cfg(target_os = "linux")]
fn touch(id: &Id16) -> std::os::unix::net::UnixStream {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let base = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    let path = keyscout_transport::socket_path(
        base.join("keyfabric").as_os_str().as_bytes(),
        id,
        keyscout_transport::SUN_PATH_CAPACITY_LINUX,
    )
    .unwrap();
    std::os::unix::net::UnixStream::connect(std::ffi::OsString::from_vec(path)).unwrap()
}

/// 停止前分别建立静默、只发握手头、握手后未绑定、绑定后空闲及连续请求的连接。
/// 只确认客户端写出记录头且至少一次请求成功，宿主读取进度和停止瞬间是否有在途请求未观测。
/// 名额、登记和授权全部归还；旧身份不再有效；同一宿主随即可以开启新的控制期。
fn stopping_midway_gives_everything_back(run: &RunDirectory) {
    let mut served = Served::start(run);
    let (idle, busy, unbound) = (served.pair(), served.pair(), served.pair());
    let instance = idle.0.target.instance_id;
    let leaf = CertFingerprint::from_bytes(*idle.1.pin().leaf_sha256());
    assert!(served.control.client_ca_der(&leaf).is_some());
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();
    admin.allow_external(3).unwrap();
    let (mut idle, mut busy) = (Scout::new(idle), Scout::new(busy));
    assert!(matches!(idle.bind(), Ok(Reply::Bound)));
    assert!(matches!(busy.bind(), Ok(Reply::Bound)));
    let rev = idle.slot().rev;
    assert!(matches!(idle.acquire(rev), Outcome::Acquired { .. }));

    let requests = Requests::start(busy);
    let _unbound = open(&unbound.0, &unbound.1, LIMIT).unwrap();
    // 握手最多等 2 秒，所以这两条最后才连上，随后立即停止。
    let _silent = touch(&instance);
    let mut partial = touch(&instance);
    // TLS 记录头，正文始终不来。
    partial.write_all(&[0x16, 3, 1, 0, 200]).unwrap();
    served.until("各阶段的连接没有就位", |now| {
        (now.prebind_connections.in_use, now.bound_connections.in_use) == (3, 2)
    });

    let start = Instant::now();
    let stopped = served
        .host
        .runtime
        .stop_control(ShutdownDeadline::from_millis(5_000));
    let took = start.elapsed();
    stopped.unwrap();
    assert!(took < Duration::from_secs(1), "停止用了 {took:?}");

    let _ = served.last_end(5);
    // 四条没有在途请求的连接都由宿主结束，原因是宿主给出的，不是等到超时。
    let ended = served.ended.lock().unwrap().clone();
    let by_host = |end: &&Result<(), ServeError>| {
        matches!(end, Err(ServeError::Host(NexusError::Unavailable)))
    };
    assert!(ended.iter().filter(by_host).count() >= 4, "{ended:?}");
    assert!(requests.ended() > 0);
    assert_eq!(idle.read_slot().err(), Some(ExchangeError::Lost));
    let left = served.control.resource_watermarks().unwrap();
    assert_eq!(left.control_registrations, 0);
    assert_eq!(left.prebind_connections.in_use, 0);
    assert_eq!(left.bound_connections.in_use, 0);
    assert_eq!(left.in_flight_bound_requests, 0);
    assert_eq!(left.grants.in_use, 0);
    assert_eq!(served.host.runtime.active_registrations(), 0);
    assert!(served.control.client_ca_der(&leaf).is_none());

    // 端点还在监听，但已停止的控制期不再接待任何人。
    assert!(!try_bind(&mut idle));
    served.close_listener();

    let next = Served::again(run, &served.host);
    assert_ne!(
        next.control.control_runtime_id().instance_id,
        served.control.control_runtime_id().instance_id
    );
    assert!(next.control.client_ca_der(&leaf).is_none());
    let mut fresh = Scout::new(next.pair());
    assert!(matches!(fresh.bind(), Ok(Reply::Bound)));
    assert_eq!(fresh.slot().credential_rev, None, "外部值没有留下");
}

/// 控制时钟失信（#195）：没有人请求停止，也没有新请求到来，宿主在下一次自行取时发现失信，
/// 就结束已有连接并让这一控制期退场。时钟恢复后旧控制期不复活。宿主本身继续服务，可以再开启
/// 新的控制期。
fn a_faulted_clock_ends_only_the_control_epoch(run: &RunDirectory) {
    let mut served = Served::start(run);
    let (writer, reader) = (served.pair(), served.pair());
    let leaf = CertFingerprint::from_bytes(*writer.1.pin().leaf_sha256());
    let admin = served
        .host
        .runtime
        .local_admin(served.host.slot_id)
        .unwrap();
    admin.allow_external(admin.snapshot().unwrap().rev).unwrap();
    // 两条都等到绑定应答，此后宿主只在等下一次请求。
    let (mut writer, mut reader) = (Scout::new(writer), Scout::new(reader));
    assert!(matches!(writer.bind(), Ok(Reply::Bound)));
    assert!(matches!(reader.bind(), Ok(Reply::Bound)));
    let rev = writer.slot().rev;
    assert!(matches!(writer.acquire(rev), Outcome::Acquired { .. }));
    assert!(served.ended.lock().unwrap().is_empty());

    let start = Instant::now();
    served.host.clock.set_faulted(true);
    let _ = served.last_end(2);
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "退场用了 {took:?}");
    // 结束原因由宿主给出，不是对端断开或等到超时。先发现的一条报告失信，另一条可能只看到停止。
    let ended = served.ended.lock().unwrap().clone();
    let by_host = |end: &Result<(), ServeError>| {
        matches!(
            end,
            Err(ServeError::Host(
                NexusError::ClockFault | NexusError::Unavailable
            ))
        )
    };
    assert!(ended.iter().all(by_host), "{ended:?}");
    assert!(ended.contains(&Err(ServeError::Host(NexusError::ClockFault))));
    for scout in [&mut writer, &mut reader] {
        assert_eq!(scout.read_slot().err(), Some(ExchangeError::Lost));
    }
    assert!(served.control.is_clock_faulted());
    assert_ne!(
        served.control.lifecycle_state(),
        RuntimeLifecycleState::Serving
    );

    // 宿主自己不受影响。时钟恢复后，旧控制期仍不接待任何人。
    let serving = || served.host.runtime.lifecycle_state() == RuntimeLifecycleState::Serving;
    assert!(serving() && admin.snapshot().is_ok());
    served.host.clock.set_faulted(false);
    assert!(!try_bind(&mut writer));
    assert!(served.control.is_clock_faulted());

    let limit = ShutdownDeadline::from_millis(5_000);
    served.host.runtime.stop_control(limit).unwrap();
    let left = served.control.resource_watermarks().unwrap();
    assert_eq!(left.control_registrations, 0);
    assert_eq!(left.prebind_connections.in_use, 0);
    assert_eq!(left.bound_connections.in_use, 0);
    assert_eq!(left.grants.in_use, 0);
    assert_eq!(served.host.runtime.active_registrations(), 0);
    assert!(served.control.client_ca_der(&leaf).is_none());
    assert!(serving());
    served.close_listener();

    let next = Served::again(run, &served.host);
    assert!(!next.control.is_clock_faulted());
    assert_eq!(
        open(&writer.grant, &writer.identity, LIMIT).err(),
        Some(OpenError::Local(LocalError::NotFound))
    );
    let mut fresh = Scout::new(next.pair());
    assert!(matches!(fresh.bind(), Ok(Reply::Bound)));
    assert_eq!(fresh.slot().credential_rev, None, "外部值没有留下");
}

/// 一个 `Scout` 管理同一宿主的三条配置（零个、一个、两个模型）：逐条配对，一批写入中有一项冲突，
/// 各自取钥，撤销其中一份授权，最后整体停止。停止不撤销宿主上的授权与外部值。
fn one_runtime_manages_three_settings(run: &RunDirectory) {
    let (host, identity) = prepare_host_with(&[0, 1, 2], issue);
    let control = host.control.clone();
    let served = Served::listen(run, Arc::new(host), control, &identity);
    let slots = served.host.slot_ids.clone();
    let admin = |slot| served.host.runtime.local_admin(slot).unwrap();
    let scout = ScoutBuilder::new(ScoutClock::at(100_000)).build().unwrap();

    let offers: Vec<_> = slots
        .iter()
        .map(|&slot| scout.begin_pairing(served.trusted(slot)).unwrap())
        .collect();
    let mut grants = Vec::new();
    let sessions: Vec<_> = offers
        .iter()
        .zip(&slots)
        .map(|(offer, &slot)| {
            let (approval, binding, grant) =
                served.approve_on(slot, &offer.public_offer().unwrap());
            grants.push(grant);
            admin(slot).allow_external(1).unwrap();
            offer.complete(&approval, Some(&binding)).unwrap()
        })
        .collect();

    // 第二项用的是过时的 rev。
    let keys = [0, 1, 2].map(|nth| format!("kf-batch-synthetic-{nth}"));
    let items: Vec<_> = sessions
        .iter()
        .zip(&keys)
        .zip([2, 1, 2])
        .map(|((session, key), if_rev)| BatchItem {
            session,
            intent: WriteIntent::Acquire {
                if_rev: Rev(if_rev),
                mode: AcquireMode::Unleased,
                ttl: LeaseTtl::from_millis(60_000).unwrap(),
                api_key: ApiKeyRef::new(key.as_bytes()).unwrap(),
            },
        })
        .collect();
    let results = scout.run_batch(&items, 3, &BatchCancel::new()).unwrap();
    for (nth, result) in results.iter().enumerate() {
        assert_eq!(result.target, *sessions[nth].target());
        match result.outcome {
            BatchOutcome::Settled {
                seq: used,
                outcome: Outcome::Acquired { rev: 3, .. },
            } if nth != 1 => assert_eq!(used, seq(1)),
            BatchOutcome::Settled {
                seq: used,
                outcome: Outcome::Conflict,
            } if nth == 1 => assert_eq!(used, seq(1)),
            other => panic!("第 {nth} 项不应得到 {other:?}"),
        }
    }
    let revs: Vec<_> = sessions.iter().map(|s| s.get_slot().unwrap().rev).collect();
    assert_eq!(revs, [3, 2, 3]);

    // 每个会话只取到自己写入的值。
    let mut reveal = RevealBuffer::new();
    for nth in [0, 2] {
        let slot = sessions[nth].get_slot().unwrap();
        let credential_rev = slot.credential_rev.unwrap();
        let token = served
            .control
            .approve_key_read(
                &served.host.profile_id,
                slots[nth],
                grants[nth],
                slot.policy_rev,
                credential_rev.get(),
            )
            .unwrap();
        let approval = KeyReadApproval {
            read_id: Id16::from_bytes(*token.read_id.as_bytes()),
            expected_credential_rev: credential_rev,
        };
        let view = NonZeroU32::new(5_000).unwrap();
        sessions[nth]
            .get_key_into(approval, view, &KeyCancel::new(), &mut reveal)
            .unwrap();
        assert!(
            reveal.as_bytes() == keys[nth].as_bytes(),
            "第 {nth} 项的 key 不符"
        );
    }
    reveal.clear();

    // 撤销一份授权，只影响它自己。
    admin(slots[0]).remove_grant(grants[0]).unwrap();
    assert!(matches!(
        sessions[0].get_slot(),
        Err(ScoutError::Refused(ErrorCode::Forbidden) | ScoutError::Exchange(_))
    ));
    assert_eq!(sessions[1].get_slot().unwrap().rev, 2);
    assert_eq!(sessions[2].get_slot().unwrap().rev, 3);

    let unfinished = scout.begin_pairing(served.trusted(slots[0])).unwrap();
    scout.stop(LIMIT).unwrap();
    assert_eq!(unfinished.public_offer(), Err(ScoutError::OfferGone));
    for session in &sessions {
        assert_eq!(session.get_slot().err(), Some(ScoutError::Stopping));
    }
    served.until("停止后仍有连接", |now| {
        now.bound_connections.in_use == 0
    });
    let left = admin(slots[2]).snapshot().unwrap();
    assert_eq!((left.rev, left.credential_rev), (3, Some(3)));
    assert_eq!(
        served.control.resource_watermarks().unwrap().grants.in_use,
        2
    );
}

/// 不经 KeyScout 的控制方：rustls 的普通客户端，用合成证书走宿主的配对流程。只用来做
/// KeyScout 不会做的事：接连发请求而不读应答。
struct RawController {
    root: rcgen::Certificate,
    leaf: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl RawController {
    fn new() -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(DnType::CommonName, "synthetic root");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_key = KeyPair::generate().unwrap();
        let root = p.self_signed(&root_key).unwrap();
        let mut p = CertificateParams::default();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let leaf = p.signed_by(&key, &root, &root_key).unwrap();
        Self { root, leaf, key }
    }

    /// 经宿主批准后，请求要带的目标，以及按批准材料信任宿主的客户端设置。
    #[allow(
        deprecated,
        reason = "与两侧 SDK 相同：ring 没有后量子密钥交换，这条连接不离开本机"
    )]
    fn pair(&self, served: &Served, seed: u8) -> (Target, Arc<rustls::ClientConfig>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use sha2::{Digest, Sha256};
        let id = served.control.control_runtime_id();
        let offer = PairingOffer {
            offer_id: OfferId::from_bytes([seed; 16]),
            instance_id: id.instance_id,
            epoch: id.epoch,
            client_ca_der: self.root.der().to_vec(),
            client_leaf_sha256: CertFingerprint::from_bytes(Sha256::digest(self.leaf.der()).into()),
        };
        let approval = served.grant(served.host.slot_id, offer).approval;
        let trusted = served.trusted(served.host.slot_id);
        let target = Target {
            instance_id: trusted.runtime.instance_id,
            epoch: trusted.runtime.epoch,
            profile_id: trusted.profile_id,
            slot_id: trusted.slot_id,
            grant_id: Id16::from_bytes(*approval.grant_id.as_bytes()),
        };
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(approval.server_ca_der))
            .unwrap();
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()));
        let signer = rustls::crypto::ring::sign::any_ecdsa_type(&der).unwrap();
        let key = rustls::sign::CertifiedKey::new(vec![self.leaf.der().clone()], signer);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)));
        config.alpn_protocols = vec![b"keyfabric/0".to_vec()];
        (target, Arc::new(config))
    }
}

/// <summary>持有连续写入线程，直到正常收取结果或异常清理结束。</summary>
struct Flood<'a> {
    control: &'a ControlRuntime,
    thread: Option<JoinHandle<bool>>,
}

impl Flood<'_> {
    /// <summary>正常停机后传出绑定结果与线程故障。</summary>
    fn ended(mut self) -> bool {
        self.thread.take().unwrap().join().unwrap()
    }
}

impl Drop for Flood<'_> {
    /// <summary>先使阻塞写入能够结束，再等线程退出。展开中保留场景原来的失败。</summary>
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.control.request_stop();
            let _ = thread.join();
        }
    }
}

/// 在另一线程里绑定，然后接连发 `GetSlot`，从不读应答。宿主写不出应答后不再读请求，这一侧
/// 的写随之停住，直到宿主关闭连接。`sent` 记录已送出的 `GetSlot` 数；线程返回绑定是否得到
/// 应答。
fn flood(
    control: &ControlRuntime,
    target: Target,
    config: Arc<rustls::ClientConfig>,
    sent: Arc<AtomicU64>,
) -> Flood<'_> {
    let thread = std::thread::spawn(move || {
        let mut socket = touch(&target.instance_id);
        let name = format!("kf-{}.invalid", hex::encode(target.instance_id.as_bytes()));
        let name = rustls::pki_types::ServerName::try_from(name).unwrap();
        let mut tls = rustls::ClientConnection::new(config, name).unwrap();
        let mut stream = rustls::Stream::new(&mut tls, &mut socket);
        let mut out = FrameBuffer::new();
        let id = |n| RequestId::new(n).unwrap();
        encode_request(id(1), &target, &Request::BindTarget, &mut out).unwrap();
        if stream.write_all(out.as_bytes()).is_err() {
            return false;
        }
        let mut prefix = [0; 4];
        let bound = stream.read_exact(&mut prefix).is_ok() && {
            let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut body).is_ok()
        };
        for n in 2..=1_000_000 {
            encode_request(id(n), &target, &Request::GetSlot, &mut out).unwrap();
            if stream.write_all(out.as_bytes()).is_err() {
                break;
            }
            sent.fetch_add(1, Ordering::SeqCst);
        }
        bound
    });
    Flood {
        control,
        thread: Some(thread),
    }
}

/// <summary>从发起停止起，分别计到停止返回和确认线程、资源全数归还，单位为纳秒。</summary>
/// 控制方不读应答、宿主的写回卡住时停止控制期（#176）。宿主在下一次询问时放弃这次写入，
/// 停止不用等到写入期限；名额、登记与授权全部归还，同一宿主随即可以开启新的控制期。
fn stopping_while_a_reply_is_stuck(run: &RunDirectory) -> (u128, u128) {
    let mut served = Served::start(run);
    let (target, config) = RawController::new().pair(&served, 0x71);
    let sent = Arc::new(AtomicU64::new(0));
    let flooding = flood(&served.control, target, config, Arc::clone(&sent));
    // 送出的请求停止增长：宿主在写一个对方不读的应答，不再读后面的请求。宿主给这次写入的
    // 期限约 2 秒，所以 200 毫秒后就停止。
    let (start, mut since, mut seen) = (Instant::now(), Instant::now(), 0);
    loop {
        assert!(
            !flooding.thread.as_ref().unwrap().is_finished(),
            "连接提前结束"
        );
        assert!(start.elapsed() < LIMIT, "宿主的写回没有卡住");
        let now = sent.load(Ordering::SeqCst);
        if now == 0 || now != seen {
            (since, seen) = (Instant::now(), now);
        } else if since.elapsed() >= Duration::from_millis(200) {
            // 在决定采样的这一轮也检查连接。若读水位期间又有进展，重新观察停滞。
            let before = served.control.resource_watermarks().unwrap();
            assert_eq!(before.bound_connections.in_use, 1);
            if sent.load(Ordering::SeqCst) == seen {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let start = Instant::now();
    let stopped = served
        .host
        .runtime
        .stop_control(ShutdownDeadline::from_millis(5_000));
    let took = start.elapsed();
    stopped.unwrap();
    assert!(took < Duration::from_secs(1), "停止用了 {took:?}");
    let end = served.last_end(1);
    assert!(matches!(end, Err(ServeError::Host(_))), "{end:?}");
    assert!(flooding.ended(), "绑定没有得到应答");
    let left = served.control.resource_watermarks().unwrap();
    assert_eq!(left.control_registrations, 0);
    assert_eq!(left.prebind_connections.in_use, 0);
    assert_eq!(left.bound_connections.in_use, 0);
    assert_eq!(left.in_flight_bound_requests, 0);
    assert_eq!(left.grants.in_use, 0);
    assert_eq!(served.host.runtime.active_registrations(), 0);
    served.close_listener();
    let drained = start.elapsed();

    let next = Served::again(run, &served.host);
    assert_ne!(
        next.control.control_runtime_id().instance_id,
        served.control.control_runtime_id().instance_id
    );
    let mut scout = Scout::new(next.pair());
    assert!(matches!(scout.bind(), Ok(Reply::Bound)));
    (took.as_nanos(), drained.as_nanos())
}

/// 场景在连续请求已经开始、宿主还没有停止时失败：清理仍须结束，不留下线程。
fn a_scene_that_fails_midway_still_ends(run: &RunDirectory) {
    let (finished, finish) = std::sync::mpsc::channel::<()>();
    // 清理若挂住，`catch_unwind` 不会返回，只能由另一线程终止测试。
    let watchdog = std::thread::spawn(move || {
        if finish.recv_timeout(LIMIT) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            eprintln!("失败的场景没有清理完");
            std::process::exit(101);
        }
    });
    let control = std::cell::OnceCell::new();
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let served = Served::start(run);
        let _ = control.set(served.control.clone());
        let paired = served.pair();
        let instance = paired.0.target.instance_id;
        let mut busy = Scout::new(paired);
        assert!(matches!(busy.bind(), Ok(Reply::Bound)));
        let _requests = Requests::start(busy);
        let _silent = touch(&instance);
        served.until("连接没有就位", |now| {
            now.prebind_connections.in_use == 1
        });
        // 不经过 panic 钩子，输出里不出现误导人的失败信息。
        std::panic::resume_unwind(Box::new("midway"));
    }));
    assert_eq!(failed.unwrap_err().downcast_ref(), Some(&"midway"));
    let left = control.get().unwrap().resource_watermarks().unwrap();
    assert_eq!(left.control_registrations, 0);
    assert_eq!(left.prebind_connections.in_use, 0);
    assert_eq!(left.bound_connections.in_use, 0);
    // 单独验证不读应答的线程。宿主在捕获异常后仍由本作用域持有，不能依赖其析构收尾。
    let served = Served::start(run);
    let (target, config) = RawController::new().pair(&served, 0x71);
    let sent = Arc::new(AtomicU64::new(0));
    let failed = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _flooding = flood(&served.control, target, config, Arc::clone(&sent));
        served.until("连续写入没有开始", |_| {
            sent.load(Ordering::SeqCst) > 0
        });
        std::panic::resume_unwind(Box::new("midway during flood"));
    }));
    assert_eq!(
        failed.unwrap_err().downcast_ref(),
        Some(&"midway during flood")
    );
    assert_eq!(Arc::strong_count(&sent), 1, "连续写入线程未回收");
    drop(served);
    drop(finished);
    watchdog.join().unwrap();
}
