//go:build !cgo

package main

import "unsafe"

// link 是一个控制器运行期和它的一个会话。
type link struct {
	client
}

func connect(h *host, target []string) *link {
	l := &link{client{library: openLibrary()}}
	check(status(l.find("kf_scout_abi_version").Call()) == abiVersion, "动态库是另一个版本")
	expectStatus("创建", status(l.find("kf_scout_create").Call(0,
		uintptr(unsafe.Pointer(&l.scout)))), statusOK)
	l.pair(h, unhex(target[0]), target[1], unhex(target[2]))
	return l
}

func (l *link) rev() uint64 {
	got, slot := l.slot()
	expectStatus("快照", got, statusOK)
	return slot.rev
}

func (l *link) write(rev uint64) {
	got, report := l.acquire(rev)
	expectStatus("写入", got, statusOK)
	check(report.outcome == outcomeAcquired && report.rev == rev+1, "写入结果不符")
}

// matches 请宿主批准取钥，比较宿主持有的 Key 与选定的 Key。
func (l *link) matches(h *host) bool {
	approval := l.approve(h)
	got, same := l.look(approval, maxKeyBytes)
	expectStatus("取钥", got, statusOK)
	expectStatus("释放批准", l.release("kf_key_read_approval_release", &approval), statusOK)
	return same
}

func (l *link) giveBack() {
	got, slot := l.slot()
	expectStatus("快照", got, statusOK)
	report := newWriteReport()
	expectStatus("释放 lease", status(l.find("kf_scout_release_lease").Call(l.session,
		uintptr(slot.rev), uintptr(unsafe.Pointer(&slot.leaseID)),
		uintptr(unsafe.Pointer(report)))), statusOK)
}

// shutOut 报告读取与写入是否都因授权失效而被拒。冲突说明授权仍然有效。
func (l *link) shutOut(rev uint64) bool {
	read, _ := l.slot()
	write, _ := l.acquire(rev)
	return (read == statusForbidden || read == statusUnavailable) &&
		write != statusOK && write != statusConflict
}

func (l *link) close() {
	expectStatus("停止", status(l.find("kf_scout_stop").Call(l.scout, 10000)), statusOK)
	expectStatus("释放会话", l.release("kf_target_session_release", &l.session), statusOK)
	expectStatus("销毁", l.release("kf_scout_destroy", &l.scout), statusOK)
}
