package main

/*
#include "keyscout.h"
*/
import "C"

const finished = "Go 控制器经 C ABI 完成配对、设置编辑、未知写恢复、取钥、取消、撤销与停止"

// renewInBatch 以只有一项的批次续期，返回新的 rev。取消过的批次不再发送。
func (c *controller) renewInBatch(slot C.kf_slot_snapshot_t) C.uint64_t {
	var batch *C.kf_batch_t
	expect("批次句柄", C.kf_batch_create(&batch), C.KF_OK)
	item := C.kf_batch_item_t{
		session:  c.session,
		if_rev:   slot.rev,
		write:    C.KF_BATCH_RENEW,
		ttl_ms:   120000,
		lease_id: slot.lease_id,
	}
	var done, skipped C.kf_batch_result_t
	expect("批次", C.kf_scout_run_batch(c.scout, batch, &item, 1, 1, &done), C.KF_OK)
	expect("批次中的续期", done.status, C.KF_OK)
	check(done.report.outcome == C.KF_OUTCOME_REVISED, "续期得到别的结果")
	status, now := c.slot()
	expect("快照", status, C.KF_OK)
	check(now.rev == done.report.rev && now.lease_remaining_ms > 60000, "续期没有生效")

	item.if_rev = now.rev
	expect("取消批次", C.kf_batch_cancel(batch), C.KF_OK)
	expect("已取消的批次", C.kf_scout_run_batch(c.scout, batch, &item, 1, 1, &skipped), C.KF_OK)
	expect("没有开始的一项", skipped.status, C.KF_CANCELLED)
	check(skipped.report.kind == C.KF_WRITE_NOT_SENT, "取消后不应发送")
	status, after := c.slot()
	expect("快照", status, C.KF_OK)
	check(after.rev == now.rev, "取消后 slot 不应改变")
	expect("释放批次", C.kf_batch_release(&batch), C.KF_OK)
	check(batch == nil, "释放后句柄应为空")
	return now.rev
}

func run(h *host) {
	check(C.kf_scout_abi_version() == C.KF_SCOUT_ABI_VERSION, "头文件与动态库不是同一版本")
	first := h.words(3)
	locator, profile, slotID := unhex(first[0]), first[1], unhex(first[2])
	var c controller
	expect("创建", C.kf_scout_create(nil, &c.scout), C.KF_OK)

	// 同一运行期先后有两个会话。前一个只管设置，释放后宿主仍保留它的授权与草稿。
	editor := controller{scout: c.scout}
	editor.pair(h, "offer-settings", locator, profile, slotID)
	draft := editor.editSettings()
	expect("释放设置会话", C.kf_target_session_release(&editor.session), C.KF_OK)
	c.pair(h, "offer", locator, profile, slotID)

	// 宿主执行了写入，但扣住应答。等待期间由本 goroutine 查询，得到 KF_BUSY。
	before := C.uint64_t(number(h.ask("status", 3)[0]))
	h.ask("hold", 1)
	type result struct {
		status C.kf_status_t
		report C.kf_write_report_t
	}
	written := make(chan result, 1)
	go func() {
		status, report := c.acquire(before)
		written <- result{status, report}
	}()
	check(h.words(1)[0] == "held", "应答没有被扣住")
	status, _ := c.state()
	expect("写入期间查询", status, C.KF_BUSY)
	busy := c.session
	expect("写入期间释放", C.kf_target_session_release(&busy), C.KF_BUSY)
	check(busy == c.session, "KF_BUSY 不应改动句柄")
	received := h.ask("release", 4)
	check(received[2] == "BindTarget" && received[3] == "Acquire", "宿主收到了别的请求")
	unknown := <-written
	expect("应答丢失", unknown.status, C.KF_UNKNOWN_RESULT)
	check(unknown.report.kind == C.KF_WRITE_UNKNOWN, "报告应为未知")
	status, state := c.state()
	expect("未知状态", status, C.KF_OK)
	check(state.state == C.KF_STATE_UNKNOWN && state.has_recovery == 1, "会话应处于未知")

	report := newReport()
	expect("恢复", C.kf_scout_recover(c.session, 1, &report), C.KF_OK)
	check(report.outcome == C.KF_OUTCOME_ACQUIRED && report.rev == before+1, "恢复得到别的结果")
	status, slot := c.slot()
	expect("快照", status, C.KF_OK)
	check(slot.rev == before+1 && slot.lease == C.KF_LEASE_OWN, "写入应恰好生效一次")
	check(slot.lease_id == report.lease_id, "lease 不符")

	status, stale := c.acquire(before)
	expect("过时的版本", status, C.KF_CONFLICT)
	check(stale.kind == C.KF_WRITE_SETTLED, "冲突应由宿主判定")

	// 批准一次，交付一次；先取消的不交付。
	approval := approve(h)
	status, same := c.look(approval)
	expect("取钥", status, C.KF_OK)
	check(same, "交付的 Key 与写入不符")
	check(!cancel(approval), "已交付，取消应当太迟")
	expect("释放批准", C.kf_key_read_approval_release(&approval), C.KF_OK)
	approval = approve(h)
	check(cancel(approval), "取消应当生效")
	status, same = c.look(approval)
	expect("取消后取钥", status, C.KF_CANCELLED)
	check(!same, "取消后不应交付")
	expect("释放批准", C.kf_key_read_approval_release(&approval), C.KF_OK)

	c.refuseSettings(draft)

	renewed := c.renewInBatch(slot)
	report = newReport()
	expect("释放 lease", C.kf_scout_release_lease(c.session, renewed, &slot.lease_id, &report), C.KF_OK)
	h.ask("revoke", 1)
	status, _ = c.slot()
	check(status == C.KF_FORBIDDEN || status == C.KF_UNAVAILABLE, "撤销后状态为 %d", uint32(status))

	expect("未停止时销毁", C.kf_scout_destroy(&c.scout), C.KF_BUSY)
	expect("停止", C.kf_scout_stop(c.scout, 10000), C.KF_OK)
	status, _ = c.slot()
	expect("停止后读取", status, C.KF_STOPPED)
	expect("会话未释放时销毁", C.kf_scout_destroy(&c.scout), C.KF_BUSY)
	expect("释放会话", C.kf_target_session_release(&c.session), C.KF_OK)
	expect("销毁", C.kf_scout_destroy(&c.scout), C.KF_OK)
	check(c.session == nil && c.scout == nil, "释放后句柄应为空")
	expect("重复销毁", C.kf_scout_destroy(&c.scout), C.KF_OK)

	check(h.ask("quit", 1)[0] == "stopped", "宿主没有正常停机")
	check(h.command.Wait() == nil, "宿主退出异常")
}
