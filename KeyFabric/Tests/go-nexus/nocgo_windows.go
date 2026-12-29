//go:build !cgo

package main

import (
	"net"
	"path/filepath"
	"syscall"
	"unsafe"
)

// 不经 cgo 时没有编译器按头文件核对。下面的数值与布局抄自 keynexus.h，大小由编译期断言，
// 版本在运行时核对。指针只在各次调用期间借出，Proc.Call 保证实参中的对象存活且不移动。

const finished = "Go 宿主不经 cgo 完成发送、拒绝、换 Key、取消、急停与停止"

const (
	abiVersion    = 0
	structVersion = 1
	maxKeyBytes   = 4096
	maxURLBytes   = 2048

	operationResponses = 1
	tlsDirect          = 1

	statusOK          = 0
	statusConflict    = 3
	statusBusy        = 4
	statusStopped     = 9
	statusCancelled   = 10
	statusNotFound    = 13
	statusNotVerified = 12
)

type id16 [16]byte

type text64 struct {
	len   uint8
	bytes [64]byte
}

type text256 struct {
	len   uint16
	bytes [256]byte
}

type bytesView struct {
	ptr *byte
	len uintptr
}

type authBuffer struct {
	ptr      *byte
	capacity uintptr
	len      uintptr
}

type localSetting struct {
	size         uint32
	version      uint32
	operations   uint32
	reserved     uint32
	bindingID    id16
	baseURL      bytesView
	providerID   text64
	endpointID   text64
	label        text64
	reservedTail [5]uint8
}

type modelSpec struct {
	operations      uint32
	enabled         uint8
	reserved        uint8
	providerModelID text256
	label           text64
	reservedTail    [3]uint8
}

type connectionEvidence struct {
	size               uint32
	version            uint32
	tlsBoundary        uint32
	tlsChainVerified   uint8
	followedRedirect   uint8
	reusedFromPool     uint8
	peerIPLen          uint8
	peerIP             [16]uint8
	poolPolicyEpoch    uint64
	currentPolicyEpoch uint64
	dialedBaseURL      bytesView
	tlsServerName      bytesView
	proxyAuthority     bytesView
}

type egressPolicy struct {
	size                   uint32
	version                uint32
	tlsBoundary            uint32
	allowLoopback          uint8
	allowPrivateNetwork    uint8
	allowLinkLocal         uint8
	allowCGNAT             uint8
	approvedProxyAuthority bytesView
}

// 大小不符时无法编译。
var (
	_ [16]byte  = [unsafe.Sizeof(bytesView{})]byte{}
	_ [24]byte  = [unsafe.Sizeof(authBuffer{})]byte{}
	_ [248]byte = [unsafe.Sizeof(localSetting{})]byte{}
	_ [32]byte  = [unsafe.Offsetof(localSetting{}.baseURL)]byte{}
	_ [332]byte = [unsafe.Sizeof(modelSpec{})]byte{}
	_ [6]byte   = [unsafe.Offsetof(modelSpec{}.providerModelID)]byte{}
	_ [96]byte  = [unsafe.Sizeof(connectionEvidence{})]byte{}
	_ [48]byte  = [unsafe.Offsetof(connectionEvidence{}.dialedBaseURL)]byte{}
	_ [32]byte  = [unsafe.Sizeof(egressPolicy{})]byte{}
)

func view(raw []byte) bytesView {
	if len(raw) == 0 {
		return bytesView{}
	}
	return bytesView{&raw[0], uintptr(len(raw))}
}

func text(value string) *text64 {
	out := &text64{}
	check(len(value) <= len(out.bytes), "文本过长")
	out.len = uint8(copy(out.bytes[:], value))
	return out
}

func flag(value bool) uint8 {
	if value {
		return 1
	}
	return 0
}

// library 是一个运行期和它的一个 slot 的管理句柄。动态库只按绝对路径装载。
type library struct {
	dll   *syscall.DLL
	nexus uintptr
	admin uintptr
}

func openLibrary(directory string) *library {
	dll, err := syscall.LoadDLL(filepath.Join(directory, "keynexus_ffi.dll"))
	check(err == nil, "动态库没有装载：%v", err)
	return &library{dll: dll}
}

func (l *library) find(name string) *syscall.Proc {
	proc, err := l.dll.FindProc(name)
	check(err == nil, "动态库没有 %s", name)
	return proc
}

// status 取出 kf_status_t。它是 32 位，寄存器的高位没有意义。
func status(result, _ uintptr, _ error) uint32 {
	return uint32(result)
}

func (l *library) version() uint32 {
	return status(l.find("kf_nexus_abi_version").Call())
}

// start 登记一个设置和一个模型，启动运行期并选择它们。
func (l *library) start(baseURL string) {
	application, profile, label := text("go-nexus"), text(profileID), text("Go")
	var builder uintptr
	expect("登记", status(l.find("kf_nexus_builder_create").Call(
		uintptr(unsafe.Pointer(application)), uintptr(unsafe.Pointer(&builder)))), statusOK)
	expect("登记配置", status(l.find("kf_nexus_builder_add_profile").Call(builder,
		uintptr(unsafe.Pointer(profile)), uintptr(unsafe.Pointer(label)))), statusOK)

	setting := &localSetting{version: structVersion, operations: operationResponses}
	setting.size = uint32(unsafe.Sizeof(*setting))
	setting.bindingID[0] = 1
	setting.baseURL = view([]byte(baseURL))
	setting.providerID = *text("openai")
	setting.endpointID = *text("loopback")
	setting.label = *label
	model := &modelSpec{operations: operationResponses, enabled: 1, label: *label}
	model.providerModelID.len = uint16(copy(model.providerModelID.bytes[:], "m"))
	var settingID, slotID, modelID id16
	expect("登记设置", status(l.find("kf_nexus_builder_add_setting").Call(builder,
		uintptr(unsafe.Pointer(profile)), uintptr(unsafe.Pointer(setting)),
		uintptr(unsafe.Pointer(model)), 1, uintptr(unsafe.Pointer(&settingID)),
		uintptr(unsafe.Pointer(&slotID)), uintptr(unsafe.Pointer(&modelID)))), statusOK)

	expect("启动", status(l.find("kf_nexus_start").Call(builder,
		uintptr(unsafe.Pointer(&l.nexus)))), statusOK)
	expect("释放登记", l.release("kf_nexus_builder_release", &builder), statusOK)
	expect("管理句柄", status(l.find("kf_local_admin_open").Call(l.nexus,
		uintptr(unsafe.Pointer(&slotID)), uintptr(unsafe.Pointer(&l.admin)))), statusOK)
	var rev uint64
	expect("选择", status(l.find("kf_nexus_select").Call(l.nexus,
		uintptr(unsafe.Pointer(profile)), 0, uintptr(unsafe.Pointer(&settingID)),
		uintptr(unsafe.Pointer(&modelID)), operationResponses,
		uintptr(unsafe.Pointer(&rev)))), statusOK)
}

// release 适用于所有只接收句柄地址的函数。
func (l *library) release(name string, owner *uintptr) uint32 {
	return status(l.find(name).Call(uintptr(unsafe.Pointer(owner))))
}

func (l *library) setKey(rev uint64, key []byte) (uint32, uint64) {
	// Windows x64 上，按值传递的 16 字节结构实际传的是副本的地址。
	borrowed := view(key)
	var next uint64
	got := status(l.find("kf_local_set_key").Call(l.admin, uintptr(rev),
		uintptr(unsafe.Pointer(&borrowed)), uintptr(unsafe.Pointer(&next))))
	return got, next
}

func (l *library) block() (uint32, uint64) {
	var rev uint64
	got := status(l.find("kf_local_block_and_disarm").Call(l.admin,
		uintptr(unsafe.Pointer(&rev))))
	return got, rev
}

func (l *library) stop(milliseconds uint32) uint32 {
	return status(l.find("kf_nexus_stop").Call(l.nexus, uintptr(milliseconds)))
}

func (l *library) releaseAdmin() uint32 {
	return l.release("kf_local_admin_release", &l.admin)
}

func (l *library) destroy() uint32 {
	return l.release("kf_nexus_destroy", &l.nexus)
}

func (l *library) released() bool {
	return l.nexus == 0 && l.admin == 0
}

type attempt struct {
	library *library
	handle  uintptr
}

func (l *library) prepare() (*attempt, uint32) {
	a := &attempt{library: l}
	got := status(l.find("kf_attempt_prepare").Call(l.nexus,
		uintptr(unsafe.Pointer(text(profileID))), uintptr(unsafe.Pointer(&a.handle))))
	return a, got
}

func (a *attempt) baseURL() string {
	memory := make([]byte, maxURLBytes)
	var size uintptr
	expect("地址", status(a.library.find("kf_attempt_base_url").Call(a.handle,
		uintptr(unsafe.Pointer(&memory[0])), maxURLBytes,
		uintptr(unsafe.Pointer(&size)))), statusOK)
	return string(memory[:size])
}

func (a *attempt) admit(seen evidence, allowLoopback bool, use func(key []byte)) uint32 {
	connection := &connectionEvidence{version: structVersion, tlsBoundary: tlsDirect}
	connection.size = uint32(unsafe.Sizeof(*connection))
	connection.tlsChainVerified = flag(seen.verified)
	peer := seen.peer.To4()
	check(len(peer) == net.IPv4len, "对端应为 IPv4 地址")
	connection.peerIPLen = uint8(copy(connection.peerIP[:], peer))
	connection.dialedBaseURL = view([]byte(seen.dialed))
	connection.tlsServerName = view([]byte(seen.serverName))
	policy := &egressPolicy{version: structVersion, tlsBoundary: tlsDirect}
	policy.size = uint32(unsafe.Sizeof(*policy))
	policy.allowLoopback = flag(allowLoopback)

	memory := make([]byte, maxKeyBytes)
	for at := range memory {
		memory[at] = 0xa5
	}
	buffer := &authBuffer{&memory[0], maxKeyBytes, 0}
	var credentialRev uint64
	got := status(a.library.find("kf_attempt_admit_auth").Call(a.handle,
		uintptr(unsafe.Pointer(connection)), uintptr(unsafe.Pointer(policy)),
		uintptr(unsafe.Pointer(buffer)), uintptr(unsafe.Pointer(&credentialRev))))
	delivered(got, memory, int(buffer.len), use)
	check((credentialRev != 0) == (got == statusOK), "凭证版本不符")
	// 没有返回值，返回寄存器的内容不用看。
	_, _, _ = a.library.find("kf_auth_buffer_clear").Call(uintptr(unsafe.Pointer(buffer)))
	check(buffer.len == 0 && isZero(memory), "缓冲没有清空")
	return got
}

func (a *attempt) cancel() uint32 {
	return status(a.library.find("kf_attempt_cancel").Call(a.handle))
}

func (a *attempt) finish() uint32 {
	return a.library.release("kf_attempt_finish", &a.handle)
}
