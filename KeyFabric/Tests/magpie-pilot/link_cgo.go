package main

/*
#include "keyscout.h"
*/
import "C"

// link 是一个控制器运行期和它的一个会话。
type link struct {
	controller
}

func connect(h *host, target []string) *link {
	check(C.kf_scout_abi_version() == C.KF_SCOUT_ABI_VERSION, "头文件与动态库不是同一版本")
	l := &link{}
	expect("创建", C.kf_scout_create(nil, &l.scout), C.KF_OK)
	l.pair(h, "offer", unhex(target[0]), target[1], unhex(target[2]))
	return l
}

func (l *link) rev() uint64 {
	status, slot := l.slot()
	expect("快照", status, C.KF_OK)
	return uint64(slot.rev)
}

func (l *link) write(rev uint64) {
	status, report := l.acquire(C.uint64_t(rev))
	expect("写入", status, C.KF_OK)
	check(report.outcome == C.KF_OUTCOME_ACQUIRED && uint64(report.rev) == rev+1, "写入结果不符")
}

// matches 请宿主批准取钥，比较宿主持有的 Key 与选定的 Key。
func (l *link) matches(h *host) bool {
	approval := approve(h)
	status, same := l.look(approval)
	expect("取钥", status, C.KF_OK)
	expect("释放批准", C.kf_key_read_approval_release(&approval), C.KF_OK)
	return same
}

func (l *link) giveBack() {
	status, slot := l.slot()
	expect("快照", status, C.KF_OK)
	report := newReport()
	expect("释放 lease", C.kf_scout_release_lease(l.session, slot.rev, &slot.lease_id, &report), C.KF_OK)
}

// shutOut 报告读取与写入是否都因授权失效而被拒。冲突说明授权仍然有效。
func (l *link) shutOut(rev uint64) bool {
	read, _ := l.slot()
	write, _ := l.acquire(C.uint64_t(rev))
	return (read == C.KF_FORBIDDEN || read == C.KF_UNAVAILABLE) &&
		write != C.KF_OK && write != C.KF_CONFLICT
}

func (l *link) close() {
	expect("停止", C.kf_scout_stop(l.scout, 10000), C.KF_OK)
	expect("释放会话", C.kf_target_session_release(&l.session), C.KF_OK)
	expect("销毁", C.kf_scout_destroy(&l.scout), C.KF_OK)
}
