# KeyScout 应用 API

以下是控制器 SDK 草案。运行期入口 `ScoutBuilder`、`Scout`、`Pairing`、`ScoutSession` 与批次已实现，用法与名称以下文“运行期当前实现”为准，本节开头的示例仍是草案。其余已实现的有 `keyscout_core::encode_request`、`keyscout_core::ResponseDecoder`（含 `Pending`、`RevealBuffer`）、不含 I/O 的 `keyscout_core::TargetSession`（序号、唯一待决写、按 `write-recovery-2` 的未知写恢复、快照与 `GetKey` 交付，见下文“当前实现”）、配对材料核对（`PendingOffer` 等，见下文“配对材料当前实现”）、`keyscout-transport` 的登记扫描、端点打开与收发帧（见下文“传输当前实现”）与 `keyscout-types` 中的取值类型。

```rust
let scout = ScoutBuilder::new().runtime_limits(limits).build()?;
let discovery = scout.discover()?;
let candidate = trusted_ui.select_candidate(&discovery)?;
let pairing = scout.begin_pairing(candidate)?;
let approval = trusted_ui.exchange_and_confirm(pairing.public_offer())?;
let mut session = pairing.complete(approval)?;

let snapshot = session.get_slot()?;
let committed = session.acquire(AcquireRequest {
    if_rev: snapshot.rev,
    mode: AcquireMode::Unleased,
    ttl: LeaseTtl::seconds(60),
    secret: SecretInput::from_bytes(new_key),
})?;
```

`discover` 只返回有界 `InstanceCandidate` 列表；私有目标走可信宿主交付的定向材料。核对包括实际认证绑定的批准、双向认证并 `BindTarget` 后返回 `TargetSession`。示例用于外写已开启且无活动 lease 的入口；替换他人的 lease 用 `AcquireMode::Replace`，以最新快照和用户确认提交。SDK 分开处理「未受理」「已受理的终局理由」和「结果未知」，后者按原序号查询，不另发新写。释放使用最新快照与本会话的现存 lease，不因历史 `committed.lease_id` 即认为仍持有；释放不撤权。

`TargetSession::get_key_into(approval, &mut RevealBuffer)` 仅能用宿主当次批准，超时后不自动重试或把秘密保存在会话快照。异步 UI 必须能取消该次查看，并在实际显示前比对当前查看操作；不把密码交给无代际的回调。设置列表/预览、复制和改自己的对象分别检查目标能力和对象 ACL；`share`/`reuse` 的扩大授权由宿主确认。[取钥合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md#4-getkey) · [设置所有权](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md#多-keyscout-共享与独立编辑)

每个 `TargetSession` 独立拥有：

- `TargetHandle`、`grantId`、本次配对的独立身份、服务端证书绑定和权限位；
- SDK 内部的 `seq` 发号器、唯一待决写入、最近的快照与重连状态；
- 固定容量的请求和响应缓冲区；仅在有界的未决期内保留重试所需的秘密输入，放弃时清理且不得继续发新写掩盖未知结果；
- 独立的连接状态和提交结果；当前凭证是否曾准入按快照判断，不用连接状态或写入回执代替。

多个 session 不共享这些资源。即使面向同一 slot，客户端缓存和 `seq` 也各自独立；它们观察同一个服务端 `rev`，不是每个会话维护自己的目标版本。`BatchController` 如需批量操作，只是有界调度器，每项以一个 `TargetSession` 提交，不实现跨目标事务、全局回滚或共用秘密缓冲区。

## `TargetSession` 当前实现

`TargetSession` 本身不做 I/O。调用方建立传输连接，经 `connect` 取得连接句柄；会话把下一条请求编码进 `FrameBuffer`，调用方发送后把唯一的应答帧交回 `receive`。已实现的规则：

- 每条连接先 `bind`，同一时刻只有一项未完成请求；请求 `id` 每连接从 1 起，用到 `u64::MAX` 后须重连。连接句柄在进程内唯一，旧连接或其他会话的应答返回 `StaleConnection`，不改状态。
- 序号从 1 起，凭证写与设置写共用。宿主决定（含 `complete` 中的 `CONFLICT`）后推进；未受理的顶层拒绝不占序号，下一写沿用同一序号。重连只重置请求 `id`。
- 写帧交给调用方即视为可能已发出。断线、关闭或应答无法验证时转为“结果未知”，新写保持阻断；新快照和重连都不能解除，只有下面的恢复能结算。新写收到 `SEQ_GAP`、`SEQ_REUSE` 或 `OUTCOME_EXPIRED` 说明会话的序号记录与宿主不符，同样阻断新写，交可信宿主核实。
- 缓存最近一次核对通过的快照；本会话的写受理或转为未知后丢弃。同一 epoch 内 `rev` 不回退：快照的 `rev` 低于已见快照或凭证回执时按无法验证处理并断开连接。
- `close` 后不再发请求，迟到应答只丢弃；未知写仍保持未知，宿主上的 grant 与 lease 不受影响。

未知写的恢复按 [`write-recovery-2`](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/write-recovery.md) 实现：

- **时钟。** 调用方在创建会话时提供 `RecoveryClock`。它须在休眠期间继续计时，读不到时返回 `None`。读数不可用或倒退时，自动恢复关闭。
- **窗口。** 从写帧编码时起算 `RECOVERY_WINDOW_MS`（10 000 ms）。写入时同时保留原写输入：Key 放在会话自己的固定缓冲里，交出、放弃、窗口关闭或会话关闭时清零。
- **到期清理。** 会话没有后台计时器。即使还在等待原写应答或连接空闲，调用方也须在截止点调用 `recovery()`。原写在途时它仍返回 `None`，但会核对窗口并清理到期输入。断线、重连、恢复绑定和普通读取也会核对窗口。关窗后时钟恢复或回退都不能重开本次窗口；原写的有效应答仍可结算，普通读取不受影响。
- **查询额度。** 每个窗口最多 `MAX_RECOVERY_QUERIES`（3）次尝试。写处于未知状态时，每次在新连接上 `bind` 就算一次尝试，绑定被拒或断线也扣额；每次尝试只能 `query` 一次。重连、迟到应答都不补额度，也不延长窗口。
- **最后一次尝试。** `queries_left` 为零表示不能再启动尝试，不会中断当前查询或它允许的一次重发。若仍未结算，最后一次尝试结束且不能再重发时，或查询被拒为 `FORBIDDEN` 时，`window_open` 立即变为 `false`，后续轮询不再读取时钟。
- **重发。** 只有当前连接上一条应答是 `notSeen`、输入仍在且窗口未到期时，`resend` 才能把原输入原样再发一次（同 `seq`、新请求 `id`），中间不能夹其他请求。查询用完连接的最后一个 `id` 时，`notSeen` 不提供重发机会。若最后一次查询后改发读请求，读请求成功编码时就清除已无法重发的输入。重发即交出输入，每个写最多一次。
- **决定。** 查询或重发得到 `complete`（含 `CONFLICT`）即结算。`outcomeExpired` 使原序号算作已用，之后须读到新快照，并调用 `confirm_new_intent` 确认新意图，才能用下一序号。`notSeen` 保持未知。重发被拒保持未知，在剩余额度内仍可再查询。查询得 `FORBIDDEN` 即失去查询权。
- **结束。** 额度用尽、窗口到期或失去查询权后，清除输入，未知写一直阻断本会话，交可信宿主核实。窗口到期后到达的应答只返回 `WindowClosed`，不作决定。`abandon_input` 撤掉重发资格，但不影响查询。会话关闭后 `confirm_new_intent` 返回 `false`，不改变已记录的写入状态。

取钥按 [`get-key.md`](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/get-key.md) 实现。它是独立的单次读取，不占写序号，不改快照，未知写期间也可进行，但不会解除写阻断：

```rust
let mut reveal = RevealBuffer::new();
let view = session.get_key(conn, approval, timeout_ms, &mut reveal, &mut out)?; // approval 来自宿主当次批准
transport.send(out.as_bytes())?;
let reply = session.receive_key(conn, &mut frame, &mut reveal)?; // frame 总会清零
if matches!(reply, KeyReply::Delivered { view: shown, .. } if shown == current_view) {
    trusted_ui.show(reveal.as_bytes());
}
reveal.clear(); // 关闭查看时
```

- **发起。** `get_key` 先清空 `RevealBuffer`，即使随后被拒也一样。缓冲固定为 4 096 字节，所以没有短缓冲的情形，也不会暴露 Key 长度。
- **时限。** 与恢复共用 `RecoveryClock`。`timeout_ms` 最长按 `MAX_KEY_VIEW_MS`（30 000 ms，宿主批准的最长有效期）计。读不到时钟时返回 `ClockUnavailable`，不发请求。
- **取消。** 关闭或切换查看视图时调用 `cancel_key(view)`。返回 `true` 表示取消先于交付，迟到应答只清理；返回 `false` 表示查看已经结束，若已交付，由调用方清空缓冲。`KeyView` 在进程内唯一，旧视图的句柄不能取消新的查看。
- **交付。** `receive_key` 核对连接、请求 `id` 与凭证版本，解码后再读一次时钟，查看仍有效且未到期才交付。否则返回 `Cancelled`、`Expired` 或 `Invalid`，缓冲为空。无论结果如何，应答帧都会清零；唯一例外是连接正在等别的应答时，返回 `NoKeyView` 并保留原帧，应改交 `receive`。反过来，等待取钥应答时把帧交给 `receive` 会返回 `KeyReplyExpected`，不改状态。
- **之后。** 取消或到期后，连接收完迟到应答仍可使用；应答无法核对时断开连接。会话不重试，断线、取消或到期后再看，须取得新批准。宿主拒绝为 `BUSY` 或 `LIMIT_EXCEEDED` 时批准未消费，可由用户在有效期内再次发起。

## 配对材料当前实现

按 [`pairing-materials-1`](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/pairing.md) 实现，不含 I/O，也不读写文件：

```rust
let candidate = decode_registry(file_name, &registry_bytes)?; // 只作候选
let runtime = decode_directed_target(&locator_bytes)?;         // 可信宿主交付
let target = TrustedTarget { runtime, profile_id, slot_id };   // 用户在可信界面选定
let offer = PendingOffer::new(target, offer_id, CertificatePin::new(&client_ca_der, client_leaf_sha256)?);
let offer_bytes = offer.encode();                              // 交可信宿主导入
let paired = offer.import(&approval_bytes, binding_bytes.as_deref())?;
let session = TargetSession::new(paired.target, clock);
```

- **登记只是候选。** `decode_registry` 核对文件名须为 `instanceId` 的 32 位小写十六进制加 `.json`，标签按纯文本规则检查。它不参与任何信任判断，登记与定向材料的 epoch 不同也不影响导入。
- **可信目标。** `TrustedTarget` 由定向材料的 `(instanceId, epoch)` 与用户选定的 profile、slot 组成。另一份定向材料可用 `check_locator` 核对，指向别的实例或 epoch 时返回 `FORBIDDEN`。
- **提议。** `offerId` 由调用方用 CSPRNG 生成且不重复。根证书只检查 1 至 4 096 字节；是否为合规 X.509 CA，留给信任导入和握手判断。存下的提议可用 `PendingOffer::restore` 载入，提议的实例或 epoch 与可信目标不同时返回 `FORBIDDEN`。
- **导入。** 两份材料先各自解码，超限为 `LIMIT_EXCEEDED`，不合规为 `BAD_REQUEST`。之后才核对关联：批准须与可信目标的实例、epoch、profile、slot 以及当前提议的 `offerId` 一致；绑定说明须与批准的上述各项及 `grantId` 一致。批准含 `write` 或 `get_key` 时必须有绑定说明。不一致或缺少时为 `FORBIDDEN`。绑定说明须经可信渠道取得，`import` 只核对它与批准是否对应。
- **结果。** 导入得到 `PairedGrant`：会话目标 `Target`、能力、期限、服务端证书固定值（根证书与 leaf 的 SHA-256，供握手使用），以及绑定说明。导入成功后由调用方丢弃提议；失败时提议保留，可改用正确的材料再导入。错误不带材料内容，证书的 `Debug` 只显示长度。

提议的保管与过期清理由下文的 `Scout` 负责，只在内存中，不提供持久保存。

## 传输当前实现

`keyscout-transport` 能扫描登记、核验端点与对端用户、以 TLS 1.3 连接已配对的宿主，并收发帧。支持 Windows 与 Linux，其他系统不提供 `discover`、`ClientIdentity` 和 `open`。已在测试中经真实端点与另一进程里的 KeyNexus 控制运行期对照，**尚未完成平台验收**：

```rust
let found = discover()?;                   // 只作候选；found.partial 表示达到扫描上限

let identity = ClientIdentity::generate()?; // 每份提议一个
let pending = PendingOffer::new(target, offer_id, identity.pin().clone());
// 宿主批准后：
let grant = pending.import(&approval, binding.as_deref())?;

let mut link = open(&grant, &identity, timeout)?; // 端点、同用户、TLS 与证书都核对过
match link.exchange(out.as_bytes(), timeout) {
    Ok(frame) => handle(session.receive(conn, &frame)?), // GetKey 应答改交 receive_key
    Err(_) => session.connection_lost(conn),             // 在途写转为“结果未知”
}
```

- **临时身份。** 每次 `generate` 新建一张根证书、一张客户端证书和各自的私钥（ECDSA P-256），有效期为创建前后各 24 小时。根证书的私钥签完即弃；客户端私钥只在本进程内，没有导出接口。应与对应的 `PendingOffer` 一起保存，只用于批准该提议的 grant。
- **`open`。** 唯一的连接入口，依次完成打开端点、核验同用户、TLS 握手，`timeout` 覆盖全程。返回错误时没有发送过任何请求。`HostNotVerified` 表示端点后面不是已配对的宿主，须重新配对，不能换一份固定值重试。
- **宿主证书。** 只信任批准中的专用根证书，不使用系统根。叶证书的 SHA-256 须等于批准中的值，且签名链、有效期、服务端用途和名称 `kf-<32 位小写十六进制实例 ID>.invalid` 都合格；宿主还须证明持有对应私钥。根证书本身须是 CA 证书，否则返回 `UnusableRoot`，不发送任何数据。根证书自身的有效期不单独核对。
- **协议。** 只用 TLS 1.3，ALPN 须协商为 `keyfabric/0`，否则返回 `WrongProtocol`。不使用会话恢复和 0-RTT，每条连接都完整握手。
- **客户端被拒。** TLS 1.3 中，宿主在客户端完成握手之后才核对客户端证书，所以 `open` 成功不代表宿主接受了本身份；被拒时首次收发返回 `Lost`。首个请求固定为不含秘密的 `BindTarget`。
- **登记扫描。** 目录为 Windows 的 `%LOCALAPPDATA%\KeyFabric\run\<登录 SID>\registry`（位置向系统查询，不取环境变量）或 Linux 的 `$XDG_RUNTIME_DIR/keyfabric/registry`。目录不存在返回空结果；目录不合格返回 `NotPrivate`，不读取其中内容。每轮最多看 256 个目录项，超出时 `partial` 为真。名称、权限、大小或内容不合格的文件直接忽略，不删除。
- **目录核验。** 逐级打开目录本身，不跟随符号链接、junction 或其他重解析点，再按句柄核对。Linux 各级须归当前用户，且组和其他用户没有任何权限；未设置 `$XDG_RUNTIME_DIR` 时返回 `Unsupported`，不改用临时目录。Windows 各级的属主须是当前用户、SYSTEM 或 Administrators；除这三者和本登录会话外，其他主体对 `KeyFabric`、`run` 最多可读，对 `<登录 SID>`、`registry` 和登记文件不得有任何权限。没有访问控制列表，或出现无法判断的条目，都按不合格处理。
- **打开端点。** 只用可信的 `instanceId`，`timeout` 覆盖等待空闲连接的时间；没有宿主在监听时立即返回 `NotFound`。Windows 以读和写数据的权限打开管道，不请求通用写权限，并把模拟级别限制为“仅识别”：宿主能看到是谁连接，但不能以其身份行事。Linux 先核对 `sock` 目录和 socket 文件（`0600`、归当前用户），再连接。
- **对端核验。** 返回之前完成，期间不发送任何数据。Windows 核对管道对象的属主与访问控制列表，再核对服务进程令牌的用户和登录会话；Linux 核对 `SO_PEERCRED` 的用户。不符或查不到时返回 `WrongPeer` 或 `NotPrivate`。**通过只说明对端是同一用户的程序，不说明它就是已配对的宿主**，后者由 TLS 证书判断。因此单独的端点不对外提供，只能经 `open` 取得连接。
- **端点名称。** 只由可信的 `instanceId` 推导：Windows 为 `\\.\pipe\keyfabric-<32 位小写十六进制>`，Linux 为运行目录下的 `sock/<同上>.sock`。Linux 路径按原始字节数加结尾 NUL 核对 `sun_path` 容量，超长即拒绝，不截断、不改名。能连上端点不代表对端可信。
- **一次收发。** `exchange` 发送一个完整的请求帧，再读取一个应答帧。先收满 4 字节长度前缀并核对 `1..16384`，合格才读正文；拆包可以跨多次读取，也不会多读下一帧的字节。请求本身不是完整的一帧时返回 `InvalidRequest`，什么都不发送，连接不变。
- **时限。** `timeout` 覆盖整次收发，对端逐字节拖延也不会延长。它只约束本次等待，不是恢复时钟，也不说明宿主是否已受理。
- **失败。** 流出错、提前结束、超时、长度越界，或流的实现中断（panic）时，都丢弃流并保持关闭，之后的调用返回 `Closed`。调用方须报告 `connection_lost`，未知写按上文恢复；传输层不重连，也不重发。
- **清理。** 应答放在固定缓冲里，`ReplyFrame` 释放、收发失败或中断时清零。调用方若遗忘了 `ReplyFrame`（如 `mem::forget`），残留内容在下一次收发、`close` 或连接释放时清零。错误值不带流的原始错误文本。TLS 的收发缓冲与未读明文由本库掌管，用过即清零。**有一处例外：** rustls 0.23 会把每条解密后的记录另存一份到自己的堆缓冲，释放时不清零，也没有接口可以清理；`GetKey` 应答因此可能在已释放的内存中留下残留，直到该内存被重用。自行实现 `TimedStream` 时，须清理自己用过的副本。

## 运行期当前实现

`keyscout-transport` 的 `Scout` 统一保管待批准的提议，管理多个会话的连接，并提供整体停止和有界批次。它没有后台线程，所有工作都在调用方的线程上完成：

```rust
let scout = ScoutBuilder::new(clock).runtime_limits(limits).build()?; // clock 是上文的 RecoveryClock

let pairing = scout.begin_pairing(target)?;          // target 由用户在可信界面选定
let offer = pairing.public_offer()?;                 // 交可信宿主
let session = pairing.complete(&approval, binding.as_deref())?;

let slot = session.get_slot()?;                      // 需要时自动连接并绑定
match session.write(intent)? {                       // 返回 Err 表示什么都没发出
    WriteReport::Settled { outcome, .. } => show(outcome),
    WriteReport::Refused { code, .. } => explain(code),
    WriteReport::Unknown { .. } => resolve(session.recover(still_wanted)?),
}

scout.stop(Duration::from_secs(10))?;
```

- **提议。** `begin_pairing` 每次新建 `offerId` 与客户端身份，两者只在内存中。同一 slot 同时只能有一份待批准的提议，再次发起返回 `OfferPending`；放弃 `Pairing` 即丢弃提议。材料有误时提议保留，期限不变；导入成功后立即用掉。
- **新增设置。** 宿主批准时才建立的 slot 用 `begin_pairing_new_slot(runtime)` 提议，同一实例可以同时有多份待批准。批准后调用 `complete_new_slot(target, approval, binding)`，`target` 须由可信宿主渠道随材料一起告知，不能从批准中读出，否则核对就失去意义。两种提议不能混用导入函数，用错时返回 `Forbidden`，提议保留。
- **提议期限。** 默认 10 分钟，最长 1 小时，按调用方提供的时钟计。到期、时钟读不到或倒退时丢弃提议，须重新发起。这是控制方本地的保管期限，与宿主 60 秒的确认窗口无关。
- **会话。** 每个 `ScoutSession` 独占自己的连接、序号与缓冲，同一时刻只执行一个调用，期间的其他调用返回 `Busy`。连接空闲满 20 秒或建立满 45 秒后，下次使用前会换新的，以免写入撞上宿主的 30 秒空闲或 60 秒总时限而变成“结果未知”。
- **写入与恢复。** 写入不自动重发。`recover(still_wanted)` 每条在断线后新绑定的连接只能查询一次。普通读取若已建立可用的新连接，就沿用该次绑定的查询额度，剩余额度为零也不会打断最后一次查询。被阻断的新写入不发起重连；宿主尚未见到原写且意图仍有效时，原样重发一次。`still_wanted` 为假时清除原输入，只查询。次数与时间窗口沿用上文的恢复规则。
- **取钥。** `get_key_into` 先清空缓冲，任何错误之后缓冲都为空。建立连接、绑定和取钥共用从调用入口起算的等待预算，取查看时限、30 秒和 `exchange_timeout` 中的最小值。每次查看使用一个新的 `KeyCancel`，可从其他线程取消；取消、会话关闭或整体停止先于交付时，应答只清理、不交付。
- **清理。** 没有后台计时，调用方应定期调用 `tidy`：丢弃到期的提议，清除恢复窗口已关闭的原写输入，断开快要超时的空闲连接。清理与停止在会话表锁内一次扫描，最多保留 128 个会话引用，释放表锁后才逐个处理。快照与停止期限本身不需要堆分配。每个运行期共用 16 个固定等待槽，线程初始化后，登记、通知及退出不为等待表申请堆空间。满员的调用方在原时限内让出执行权并复查，不能把满员当作停止完成。线程首次初始化、外部时钟及传输实现的分配另计。
- **停止。** `stop` 先拒绝一切新调用并丢弃全部提议，等待应答的读取和取钥在约 100 毫秒内中断；已发出的写入会等到应答，正在建立的连接、宿主迟迟不接收的请求也会等到结束，最长为 `exchange_timeout`（默认 5 秒，上限 10 秒）。全部调用结束后再关闭每个会话并清除原写输入；`tidy` 或状态查询正占用某个会话时也会等它结束，同样计入时限。时限从调用 `stop` 时起算，各步共用，等待其他线程读取提议或会话的时间也计入；没有需要等待的工作时，零时限也能成功；一旦需要等待，超过时限才结束的工作按超时报告，再次调用即可确认已停止。返回成功即表示所有连接已断开、原写输入已清除。超时返回 `StopTimedOut`，仍保持停止状态，尚未清退的提议也不再对外交付，可以再次等待。停止不撤销宿主上的授权与 lease，未知写保持未知。
- **发送失败。** 请求发送超时或失败后，这条连接不再使用，同一内容不会在其上重发。写入转为“未知”，按恢复规则处理。
- **单独关闭。** `ScoutSession::close` 不等待，只影响这一个会话；正在执行的写入仍会收完应答。
- **批次。** `run_batch` 以最多 4 个线程执行至多 32 项写入，一个 slot 只能出现一次，即使授权不同也不行。数量超限时不逐项检查，直接拒绝。每项返回目标、`ifRev` 和“已决定、被拒、未知、未尝试”之一，不含 Key。取消或停止只阻止尚未开始的项，不回滚、不重试；未知项经各自的会话恢复。整批登记保留到线程全部回收、结果整理完成。
- **数量上限。** 默认并且最多 32 份提议、128 个会话。

## C ABI 当前实现

`keyscout-ffi` 把上文的 `Scout` 包装成 C 函数，生成动态库与静态库。头文件 [keyscout.h](../crates/keyscout-ffi/include/keyscout.h) 手写，是调用方的依据，每个函数的状态与释放规则都写在其中。支持 Windows x64 与 Linux x64。**ABI 未冻结**，任何构建都可能改变，先比较 `kf_scout_abi_version()`。CI 在这两个平台上用一个 Go 程序经动态库对照（[Tests/go-scout](https://github.com/lalanbv/KeyFabric/tree/main/KeyFabric/Tests/go-scout)），其他语言尚未验证。

```c
kf_scout_create(NULL, &scout);
kf_pairing_begin(scout, &target, &pairing);
kf_pairing_offer(pairing, offer, sizeof offer, &len);              /* 交可信宿主 */
kf_pairing_complete(pairing, approval, &binding, &session);
kf_pairing_release(&pairing);

kf_scout_get_slot(session, &slot);
if (kf_scout_acquire(session, slot.rev, KF_ACQUIRE_UNLEASED, 60000, key, &report) == KF_UNKNOWN_RESULT)
    kf_scout_recover(session, still_wanted, &report);

kf_scout_stop(scout, 10000);                                       /* KF_BUSY：再次等待 */
kf_target_session_release(&session);
kf_scout_destroy(&scout);
```

- **范围。** 已有发现、定向材料解码、配对、快照、四种凭证写入、恢复、取钥、设置方法、批次、停止与销毁。
- **句柄。** 运行期、配对、会话、一次取钥批准和一个批次各有不透明句柄。释放函数接收句柄变量的地址，成功后置空，重复释放空变量不出错。有调用正在执行，或运行期未停止、尚有配对与会话未释放时，返回 `KF_BUSY`，不释放任何东西。
- **内存。** 结构只含整数与字节数组，批次的一项另含会话句柄与借用的输入。布局在头文件与 Rust 两侧用同一组数字核对。文本、材料与 Key 都写入调用方的缓冲，库不返回需要释放的内存。
- **时钟。** 内置单调且计入睡眠的系统时钟，不由调用方提供：Windows 为 `QueryInterruptTimePrecise`，Linux 为 `CLOCK_BOOTTIME`。
- **新增设置。** `kf_pairing_begin_new_slot` 与 `kf_pairing_complete_new_slot` 对应上文的同名入口。导入之后 `kf_session_info_t` 的 `setting_id` 就是新设置。
- **取钥。** 每次批准建一个句柄，只能用一次，可从其他线程取消。缓冲不足 4096 字节时不发请求。任何错误之后缓冲都为空。
- **设置。** 分页读取设置与模型，单页条数取数组容量，至多 16。游标是定长结构，可以同时作输入与输出，出错后为空。创建、复制和五种修改各有一个函数，与凭证写入共用序号、报告和恢复，也共用宿主的结果保留额度：宿主返回 `KF_BUSY` 时该次写入未被受理。
- **取消。** 取消只保证不交付，不打断等待。调用仍在收到应答、断线或到达时限后返回。
- **批次。** `kf_scout_run_batch` 对应 `run_batch`，每项是一个定长结构，十一种写入都可以放进同一批，未用到的成员不检查。返回 `KF_OK` 只表示每项都有结果，须逐项看状态。任何一项的输入不合规时整批拒绝，一项也不发送。需要取消时另建 `kf_batch_t`，每批一个。调用期间会另起至多 4 个线程，返回前全部结束。
- **panic。** 不越过边界。之后该运行期拒绝新调用，仍可停止、释放和销毁。以 `panic=abort` 构建时进程直接结束。

同一 Scout 可用本地 `ManagedApplication` 汇总一个已验证运行实例的多个目标。`ConfigDraft` 和每条 `PairingOffer` 交可信宿主逐项审批；只有对应批准已核对并完成认证，才将该 `TargetSession` 加入管理视图。凭证写针对明确绑定的会话，模型写同时携带该会话所管理的 `settingId` 和 `ifSettingRev`。关闭分组只是释放这些会话，不自动撤销其他控制方或宿主选择。[多配置流程](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/17-multi-config-catalog.md#3-从新增到可用)

若宿主同时装载两个 SDK，各用独立运行句柄、配对身份和秘密缓冲区；KeyNexus 本地管理句柄不能用于 KeyScout 目标会话，也不把入站 Key 用作出站默认值。两个运行期可分别停用，同进程不视为隔离沙箱。[双角色设计](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/14-existing-app-integration.md#5-同一个产品可同时做宿主和控制器)

## 控制器插件

外部控制器优先使用进程外 `keyscout-transport`，其次才是同进程受信 C ABI。插件 manifest 最少包含：

```text
pluginId, publisherId, pluginVersion
wireVersions, sdkVersions
platforms, architectures
requestedCapabilities: inspect | write | renew | preview_config | edit_own_settings | get_key
dataPlaneDeclaration: none | external
```

manifest 仅声明请求能力，不能允许明文读取。用户另行批准具体身份及 slot；`get_key` 仍需当次批准。无历史密钥、修改活动目的地或代理流量的扩展权限。校验制品签名；未知版本、能力和不匹配 publisher 拒绝加载。同进程插件必须受信，C ABI 不是沙箱。

进程外插件通过 `keyfabric/0` 做认证控制，不共享 KeyNexus 的地址空间、秘密缓冲区或锁。控制器崩溃不影响其他 grant；如果它仍是当前持有者，宿主可撤销其 grant，或由 lease 到期停止使用该值。其他获准方可在此之前显式替换，不依赖进程断开的顺序。

## KeyScout 会话与运行期

```text
Scout:   Created -> Running -> Draining -> Stopped
目标:    Candidate -> Pairing -> Paired -> Closing -> Closed
```

发现不会阻塞其他目标。已经配对的会话允许重连，也可能有独立的待决操作。请求关闭一个会话时禁止新登记和交付许可；已开始的交付只在原查看操作仍有效、期限未过时完成。最终封闭后再无本地交付许可，已登记的迟到响应只清理；关闭会话不撤销宿主上的 grant 或 lease，也不证明待决写未提交。关闭整个 Scout 使用同样的门控和排空顺序覆盖全部会话。动态库可卸载前还须注销回调并确认无在途调用，不能在加载器回调或最终器中等待卸载。无法保证安全卸载的平台在该进程存续期保持库驻留。
