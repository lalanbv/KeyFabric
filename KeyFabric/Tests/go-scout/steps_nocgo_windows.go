//go:build !cgo

package main

import "unsafe"

const finished = "Go 控制器不经 cgo 完成配对、未知写恢复、取钥、取消、撤销与停止"

func run(h *host) {
	c := &client{library: openLibrary()}
	version := status(c.find("kf_scout_abi_version").Call())
	check(version == abiVersion, "动态库是另一个版本")
	first := h.words(3)
	expectStatus("创建", status(c.find("kf_scout_create").Call(0,
		uintptr(unsafe.Pointer(&c.scout)))), statusOK)
	c.pair(h, unhex(first[0]), first[1], unhex(first[2]))

	// 宿主扣住应答。阻塞的调用占用自己的系统线程，不妨碍本 goroutine 继续调用。
	before := number(h.ask("status", 3)[0])
	h.ask("hold", 1)
	type result struct {
		status uint32
		report *writeReport
	}
	written := make(chan result, 1)
	go func() {
		got, report := c.acquire(before)
		written <- result{got, report}
	}()
	check(h.words(1)[0] == "held", "应答没有被扣住")
	got, _ := c.slot()
	expectStatus("写入期间读取", got, statusBusy)
	h.ask("release", 4)
	unknown := <-written
	expectStatus("应答丢失", unknown.status, statusUnknownResult)
	check(unknown.report.kind == writeUnknown, "报告应为未知")

	report := newWriteReport()
	expectStatus("恢复", status(c.find("kf_scout_recover").Call(c.session, 1,
		uintptr(unsafe.Pointer(report)))), statusOK)
	check(report.outcome == outcomeAcquired && report.rev == before+1, "恢复得到别的结果")
	got, slot := c.slot()
	expectStatus("快照", got, statusOK)
	check(slot.rev == before+1 && slot.lease == leaseOwn, "写入应恰好生效一次")
	check(slot.leaseID == report.leaseID, "lease 不符")
	got, stale := c.acquire(before)
	expectStatus("过时的版本", got, statusConflict)
	check(stale.kind == writeSettled, "冲突应由宿主判定")

	// 容量不足时不发请求，同一批准仍可使用一次。
	approval := c.approve(h)
	got, _ = c.look(approval, maxKeyBytes-1)
	expectStatus("容量不足", got, statusBufferTooSmall)
	got, same := c.look(approval, maxKeyBytes)
	expectStatus("取钥", got, statusOK)
	check(same, "交付的 Key 与写入不符")
	expectStatus("释放批准", c.release("kf_key_read_approval_release", &approval), statusOK)
	approval = c.approve(h)
	check(c.cancel(approval), "取消应当生效")
	got, _ = c.look(approval, maxKeyBytes)
	expectStatus("取消后取钥", got, statusCancelled)
	expectStatus("释放批准", c.release("kf_key_read_approval_release", &approval), statusOK)

	report = newWriteReport()
	expectStatus("释放 lease", status(c.find("kf_scout_release_lease").Call(c.session,
		uintptr(slot.rev), uintptr(unsafe.Pointer(&slot.leaseID)),
		uintptr(unsafe.Pointer(report)))), statusOK)
	h.ask("revoke", 1)
	got, _ = c.slot()
	check(got == statusForbidden || got == statusUnavailable, "撤销后状态为 %d", got)

	expectStatus("未停止时销毁", c.release("kf_scout_destroy", &c.scout), statusBusy)
	expectStatus("停止", status(c.find("kf_scout_stop").Call(c.scout, 10000)), statusOK)
	got, _ = c.slot()
	expectStatus("停止后读取", got, statusStopped)
	expectStatus("释放会话", c.release("kf_target_session_release", &c.session), statusOK)
	expectStatus("销毁", c.release("kf_scout_destroy", &c.scout), statusOK)
	check(c.session == 0 && c.scout == 0, "释放后句柄应为空")

	check(h.ask("quit", 1)[0] == "stopped", "宿主没有正常停机")
	check(h.command.Wait() == nil, "宿主退出异常")
}
