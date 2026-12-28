//go:build !cgo

package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// 不经 cgo 时没有编译器按头文件核对。下面的数值与布局抄自 keyscout.h，大小由编译期断言，
// 版本在运行时核对。指针只在各次调用期间借出，Proc.Call 保证实参中的对象存活且不移动。

const finished = "Go 控制器不经 cgo 完成配对、未知写恢复、取钥、取消、撤销与停止"

const (
	abiVersion    = 0
	structVersion = 1
	maxKeyBytes   = 4096

	statusOK             = 0
	statusForbidden      = 2
	statusConflict       = 3
	statusBusy           = 4
	statusUnknownResult  = 5
	statusUnavailable    = 6
	statusBufferTooSmall = 7
	statusStopped        = 9
	statusCancelled      = 10

	acquireUnleased = 1
	leaseOwn        = 1
	writeSettled    = 1
	writeUnknown    = 3
	outcomeAcquired = 2
)

type id16 [16]byte

type text64 struct {
	len   uint8
	bytes [64]byte
}

type bytesView struct {
	ptr *byte
	len uintptr
}

type revealBuffer struct {
	ptr      *byte
	capacity uintptr
	len      uintptr
}

type trustedTarget struct {
	instance id16
	epoch    id16
	slot     id16
	profile  text64
}

type slotSnapshot struct {
	size                      uint32
	version                   uint32
	rev                       uint64
	policyRev                 uint64
	credentialRev             uint64
	lastAdmittedCredentialRev uint64
	state                     uint32
	capabilities              uint32
	lease                     uint32
	leaseRemainingMs          uint32
	present                   uint32
	externalWritesAllowed     uint8
	reserved                  [3]uint8
	leaseID                   id16
	instance                  id16
	epoch                     id16
	slot                      id16
	texts                     [8]text64
}

type writeReport struct {
	size       uint32
	version    uint32
	kind       uint32
	outcome    uint32
	hostError  uint32
	reserved   uint32
	seq        uint64
	rev        uint64
	leaseID    id16
	settingID  id16
	modelEntry id16
}

// 大小不符时无法编译。
var (
	_ [16]byte  = [unsafe.Sizeof(bytesView{})]byte{}
	_ [24]byte  = [unsafe.Sizeof(revealBuffer{})]byte{}
	_ [113]byte = [unsafe.Sizeof(trustedTarget{})]byte{}
	_ [648]byte = [unsafe.Sizeof(slotSnapshot{})]byte{}
	_ [64]byte  = [unsafe.Offsetof(slotSnapshot{}.leaseID)]byte{}
	_ [88]byte  = [unsafe.Sizeof(writeReport{})]byte{}
	_ [40]byte  = [unsafe.Offsetof(writeReport{}.leaseID)]byte{}
)

// library 只按绝对路径装载动态库，不使用搜索路径。
type library struct {
	dll *syscall.DLL
}

func openLibrary() library {
	program, err := os.Executable()
	check(err == nil, "程序位置：%v", err)
	dll, err := syscall.LoadDLL(filepath.Join(filepath.Dir(program), "keyscout_ffi.dll"))
	check(err == nil, "动态库没有装载：%v", err)
	return library{dll}
}

func (l library) find(name string) *syscall.Proc {
	proc, err := l.dll.FindProc(name)
	check(err == nil, "动态库没有 %s", name)
	return proc
}

// status 取出 kf_status_t。它是 32 位，寄存器的高位没有意义。
func status(result, _ uintptr, _ error) uint32 {
	return uint32(result)
}

func expectStatus(step string, got, want uint32) {
	check(got == want, "%s：状态 %d，应为 %d", step, got, want)
}

func view(raw []byte) *bytesView {
	return &bytesView{&raw[0], uintptr(len(raw))}
}

func toID(raw []byte) id16 {
	check(len(raw) == len(id16{}), "ID 长度为 %d", len(raw))
	return id16(raw)
}

// client 是一个运行期和它的一个会话。
type client struct {
	library
	scout   uintptr
	session uintptr
}

func (c *client) pair(h *host, locator []byte, profile string, slot []byte) {
	target := &trustedTarget{slot: toID(slot)}
	target.profile.len = uint8(copy(target.profile.bytes[:], profile))
	// Windows x64 上，按值传递的 16 字节结构实际传的是副本的地址。
	expectStatus("定向材料", status(c.find("kf_directed_target_decode").Call(
		uintptr(unsafe.Pointer(view(locator))),
		uintptr(unsafe.Pointer(&target.instance)),
		uintptr(unsafe.Pointer(&target.epoch)))), statusOK)

	var pairing, size uintptr
	expectStatus("提议", status(c.find("kf_pairing_begin").Call(c.scout,
		uintptr(unsafe.Pointer(target)), uintptr(unsafe.Pointer(&pairing)))), statusOK)
	contents := c.find("kf_pairing_offer")
	expectStatus("提议长度", status(contents.Call(pairing, 0, 0,
		uintptr(unsafe.Pointer(&size)))), statusBufferTooSmall)
	offer := make([]byte, size)
	expectStatus("提议内容", status(contents.Call(pairing, uintptr(unsafe.Pointer(&offer[0])),
		size, uintptr(unsafe.Pointer(&size)))), statusOK)

	answer := h.ask("offer "+hex.EncodeToString(offer), 2)
	expectStatus("导入批准", status(c.find("kf_pairing_complete").Call(pairing,
		uintptr(unsafe.Pointer(view(unhex(answer[0])))),
		uintptr(unsafe.Pointer(view(unhex(answer[1])))),
		uintptr(unsafe.Pointer(&c.session)))), statusOK)
	expectStatus("释放配对", c.release("kf_pairing_release", &pairing), statusOK)
	check(pairing == 0, "释放后句柄应为空")
}

// release 适用于所有只接收句柄地址的函数。
func (c *client) release(name string, owner *uintptr) uint32 {
	return status(c.find(name).Call(uintptr(unsafe.Pointer(owner))))
}

func (c *client) slot() (uint32, *slotSnapshot) {
	slot := &slotSnapshot{version: structVersion}
	slot.size = uint32(unsafe.Sizeof(*slot))
	got := status(c.find("kf_scout_get_slot").Call(c.session, uintptr(unsafe.Pointer(slot))))
	return got, slot
}

func newWriteReport() *writeReport {
	report := &writeReport{version: structVersion}
	report.size = uint32(unsafe.Sizeof(*report))
	return report
}

func (c *client) acquire(rev uint64) (uint32, *writeReport) {
	report := newWriteReport()
	key := bytes.Clone(syntheticKey)
	defer clear(key)
	got := status(c.find("kf_scout_acquire").Call(c.session, uintptr(rev), acquireUnleased, 60000,
		uintptr(unsafe.Pointer(view(key))), uintptr(unsafe.Pointer(report))))
	return got, report
}

func (c *client) approve(h *host) uintptr {
	words := h.ask("read", 2)
	read := toID(unhex(words[0]))
	var approval uintptr
	expectStatus("批准句柄", status(c.find("kf_key_read_approval_create").Call(
		uintptr(unsafe.Pointer(&read)), uintptr(number(words[1])), 5000,
		uintptr(unsafe.Pointer(&approval)))), statusOK)
	return approval
}

func (c *client) cancel(approval uintptr) bool {
	var cancelled uint8
	expectStatus("取消", status(c.find("kf_key_read_approval_cancel").Call(approval,
		uintptr(unsafe.Pointer(&cancelled)))), statusOK)
	return cancelled == 1
}

// look 取一次 Key，报告状态以及交付的是否正是写入的值。
func (c *client) look(approval uintptr, capacity int) (uint32, bool) {
	memory := bytes.Repeat([]byte{0xa5}, capacity)
	buffer := &revealBuffer{&memory[0], uintptr(capacity), 0}
	got := status(c.find("kf_scout_get_key_into").Call(c.session, approval,
		uintptr(unsafe.Pointer(buffer))))
	check(buffer.len <= uintptr(capacity), "长度超出容量")
	same := bytes.Equal(memory[:buffer.len], syntheticKey)
	if got != statusOK {
		check(buffer.len == 0 && isZero(memory), "出错后缓冲应为空")
	}
	// 没有返回值，返回寄存器的内容不用看。
	_, _, _ = c.find("kf_reveal_buffer_clear").Call(uintptr(unsafe.Pointer(buffer)))
	check(buffer.len == 0 && isZero(memory), "缓冲没有清空")
	return got, same
}

func isZero(memory []byte) bool {
	return bytes.Count(memory, []byte{0}) == len(memory)
}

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
