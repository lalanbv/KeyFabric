# I7 · 宿主端点、对端身份与控制 TLS

本页说明 `keynexus-transport` 在 Windows 与 Linux 上的实现、复跑方法和未验证范围（KF-12，B 线）。分帧、时限、轮次与授权由宿主的 `WireConnection` 判定，见 [宿主传输交接](i7-wire-plugin-and-feature-checks.md#kf-12-宿主传输交接)。规则来自 [本机协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md) §1、§2 与 [配对与平台约束](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/05-security.md#配对与平台约束)。

只有开启 `control` 特性并在 Windows 或 Linux 上构建时，才提供下列接口。其他系统不提供。

## 用法

```rust
let run = RunDirectory::open()?;                          // 建立并核对本用户的运行目录
let (control, identity) = host.start_control_with_identity(|id| {
    // 每个控制期一份，名称含宿主预留的实例 ID
    let identity = ServerIdentity::generate(&id.instance_id).map_err(|_| NexusError::Unavailable)?;
    let config = ControlStartConfig {
        clock,
        server_ca_der: identity.ca_der().to_vec(),
        server_leaf_sha256: identity.leaf_sha256(),
        registry_label: None,
    };
    Ok((config, identity))
})?;
let id = control.control_runtime_id();
let source = control.clone();
let client_roots = Arc::new(move |leaf: &CertFingerprint| source.client_ca_der(leaf)); // 每次握手都查询
let acceptor = TlsAcceptor::new(id, &identity, client_roots)?;
let mut listener = Listener::bind(&run, &id.instance_id)?;
control.mark_listener_ready(id)?;
let published = control.discovery_candidate().map(|c| run.publish(&c)).transpose()?;

while serving() {
    match listener.accept(Duration::from_millis(100)) {
        // 每条连接一个线程；结束时缓冲、连接和宿主登记已依次清理
        Ok(client) => spawn(|| acceptor.serve(&control, client)),
        Err(EndpointError::TimedOut) => {}
        Err(error) => return Err(error),
    }
}
```

两处宿主接口的约定见 [宿主身份与握手信任根](i2-control-checks.md#kf-12-宿主身份与握手信任根)。标记就绪之前的任何一步失败，都要关闭已建立的端点并停止该控制期。

## 行为

- **运行目录。** 缺少的目录会新建，已有的逐级按句柄核对，不跟随链接或 junction。不合格时返回 `NotPrivate`，不修复、不删除。
  - Windows：每级都写明受保护的访问控制列表，只含当前用户，不继承上级权限。`KeyFabric` 与 `run` 若已存在，允许其他主体只读。使用期间目录不能被改名或替换。
  - Linux：各级为 `0700`，归当前用户。未设置 `$XDG_RUNTIME_DIR` 时返回 `Unsupported`，不改用临时目录。
- **登记文件。** 先写临时文件，再以不覆盖的方式换成正式名称，读取方看不到半份内容。撤下时只删除本进程写的那个文件，同名的其他文件不动。崩溃后文件会留下，控制方只把它当作无人应答的候选。
- **监听。** 名称已被占用时返回 `AlreadyExists`，不接管、不删除。
  - Windows：管道只授权给本登录会话，可读写、可增加实例，不能改权限；拒绝远程客户端。
  - Linux：绑定后先设为 `0600` 并回读确认，再开始监听，在此之前连接一律被拒。路径超过 `sun_path` 时在绑定前拒绝。不修改进程的 `umask`。
- **对端身份。** 在处理客户端的任何数据之前核对。Linux 用 `SO_PEERCRED`。Windows 须先读到一个字节，系统才给出客户端令牌；核对用户与登录会话后，这个字节原样交给 TLS。核对在单独的线程中进行，万一恢复身份失败，不影响其他工作。客户端不允许被识别时拒绝。
- **TLS。** 只用 TLS 1.3，ALPN 须为 `keyfabric/0`，不发会话票据，不接受 0-RTT。客户端证书须是已配对的叶证书，再以它自己的根核对签名链、有效期与客户端用途，并证明持有私钥。被拒的客户端只会看到连接结束。
- **证书。** 每个控制期新建根证书、叶证书和私钥，根私钥签完即弃，叶私钥没有导出接口。有效期为创建前 1 天至创建后 365 天；控制期更长时须重启控制。
- **一条连接。** `serve` 先向宿主预留名额，再读取任何数据。握手期间与空闲时每 100 毫秒询问一次宿主，已经等过的时间计入这 100 毫秒；握手的期限随宿主给出的剩余时间缩短，不会延长。写应答时同样每 100 毫秒询问一次，写整帧的期限也只缩短、不延长。所以停机不会被空闲、不发数据、缓慢发送或不读取应答的连接拖住。宿主停止或不再给时间后，连接在下一次询问时关闭，结果取宿主给出的原因。这一帧可能已发出一部分，不会重新加密或重发，控制方只能当作结果未知。Windows 上一次写入跨过各次询问持续进行，不再等待时才取消，因为取消的写入可能已交出部分字节却不报告字节数。若询问宿主时发生异常展开，先取消在途操作并等它结束，再交还缓冲区。宿主已经拒绝时，末次写入即使并发完成也保留首次拒绝原因，不能重新取得预算。100 毫秒是复查间隔，实际退出还需计入调度和操作系统回收耗时。未轮到时保留原帧，1 毫秒后再试。取钥应答在发送前一刻才经宿主复核取得，发送后清零。
- **清零。** 收发缓冲用过即清零。rustls 0.23 会把每条解密后的记录另存一份到自己的堆缓冲，释放时不清零，也没有接口可清理，因此 `Acquire` 与 `Rotate` 中的 Key 可能在已释放的内存中留下残留。

`unsafe` 只出现在 `endpoint/windows.rs`、`endpoint/linux.rs` 和 Windows 测试中，每处都写明安全条件。crate 的其余部分仍禁止。

## 复跑

在 `KeyFabric/KeyNexus` 或独立镜像根目录：

```bash
cargo test --manifest-path Cargo.toml --locked -p keynexus-transport --features control
```

在主库根目录，与 KeyScout 对照：

```bash
cargo test --manifest-path KeyFabric/Tests/interop/Cargo.toml --locked --test scout_host_transport -- --nocapture
```

对照使用上述真实接口，不改动配对材料，也不另存信任根。它包含宿主在另一个进程中运行、被强制结束和正常停机，撤权后以同一身份重连，以及在连接处于不同阶段时停止控制期。它会在本用户真实的运行目录中短暂发布一份合成登记，结束时撤下，并删除由它新建的空目录。构建需要 C 编译器，因为依赖 `ring`。

## 未验证

- 真实的另一账户、另一登录会话、提升权限的宿主。测试以改动过的身份代替。
- 真实的平台时钟、挂起与休眠；对照使用手动时钟。因此两进程对照还不是 I2 的完整验收。
- 长时间运行、满负载下的时延与资源占用。
- 宿主写应答期间停止控制期（[#176](https://github.com/lalanbv/KeyFabric/issues/176)）只在测试中覆盖，未经实机长跑。除了端点与 TLS 层的测试，真实端点对照里有一个不读应答的控制方：它让 `serve` 的写回卡住，再停止控制期，核对停止不等写入期限、登记归零、同一宿主可以重开。该对照与宿主在同一进程，控制方是 rustls 的普通客户端，不是 KeyScout。
