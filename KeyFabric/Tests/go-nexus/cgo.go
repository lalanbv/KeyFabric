package main

/*
#cgo CFLAGS: -Wall -Werror
#cgo LDFLAGS: -lkeynexus_ffi
#include <stdlib.h>
#include "keynexus.h"
*/
import "C"

import (
	"net"
	"unsafe"
)

const finished = "Go 宿主经 C ABI 完成发送、拒绝、换 Key、取消、急停与停止"

const (
	abiVersion        = C.KF_NEXUS_ABI_VERSION
	statusOK          = C.KF_OK
	statusConflict    = C.KF_CONFLICT
	statusBusy        = C.KF_BUSY
	statusStopped     = C.KF_STOPPED
	statusCancelled   = C.KF_CANCELLED
	statusNotFound    = C.KF_NOT_FOUND
	statusNotVerified = C.KF_NOT_VERIFIED
)

// borrow 把字节放进 C 内存，调用方用 free 归还。
func borrow(raw []byte) C.kf_bytes_view_t {
	return C.kf_bytes_view_t{ptr: (*C.uint8_t)(C.CBytes(raw)), len: C.size_t(len(raw))}
}

func free(view C.kf_bytes_view_t) {
	C.free(unsafe.Pointer(view.ptr))
}

func text(value string) C.kf_text64_t {
	var out C.kf_text64_t
	check(len(value) <= len(out.bytes), "文本过长")
	out.len = C.uint8_t(len(value))
	for at := 0; at < len(value); at++ {
		out.bytes[at] = C.uint8_t(value[at])
	}
	return out
}

func flag(value bool) C.uint8_t {
	if value {
		return 1
	}
	return 0
}

// library 是一个运行期和它的一个 slot 的管理句柄。动态库由链接器装载。
type library struct {
	nexus *C.kf_nexus_t
	admin *C.kf_local_admin_t
}

func openLibrary(string) *library {
	return &library{}
}

func (l *library) version() uint32 {
	return uint32(C.kf_nexus_abi_version())
}

// start 登记一个设置和一个模型，启动运行期并选择它们。
func (l *library) start(baseURL string) {
	application, profile, label := text("go-nexus"), text(profileID), text("Go")
	var builder *C.kf_nexus_builder_t
	expect("登记", uint32(C.kf_nexus_builder_create(&application, &builder)), statusOK)
	expect("登记配置", uint32(C.kf_nexus_builder_add_profile(builder, &profile, &label)), statusOK)

	var setting C.kf_local_setting_t
	setting.size = C.uint32_t(unsafe.Sizeof(setting))
	setting.version = C.KF_STRUCT_VERSION
	setting.operations = C.KF_OP_OPENAI_RESPONSES
	setting.binding_id.bytes[0] = 1
	setting.base_url = borrow([]byte(baseURL))
	defer free(setting.base_url)
	setting.provider_id = text("openai")
	setting.endpoint_id = text("loopback")
	setting.label = label
	var model C.kf_model_spec_t
	model.operations = C.KF_OP_OPENAI_RESPONSES
	model.enabled = 1
	model.provider_model_id.len = 1
	model.provider_model_id.bytes[0] = 'm'
	model.label = label
	var settingID, slotID, modelID C.kf_id16_t
	expect("登记设置", uint32(C.kf_nexus_builder_add_setting(builder, &profile, &setting,
		&model, 1, &settingID, &slotID, &modelID)), statusOK)

	expect("启动", uint32(C.kf_nexus_start(builder, &l.nexus)), statusOK)
	expect("释放登记", uint32(C.kf_nexus_builder_release(&builder)), statusOK)
	expect("管理句柄", uint32(C.kf_local_admin_open(l.nexus, &slotID, &l.admin)), statusOK)
	var rev C.uint64_t
	expect("选择", uint32(C.kf_nexus_select(l.nexus, &profile, 0, &settingID, &modelID,
		C.KF_OP_OPENAI_RESPONSES, &rev)), statusOK)
}

func (l *library) setKey(rev uint64, key []byte) (uint32, uint64) {
	view := borrow(key)
	defer free(view)
	var next C.uint64_t
	status := C.kf_local_set_key(l.admin, C.uint64_t(rev), view, &next)
	return uint32(status), uint64(next)
}

func (l *library) block() (uint32, uint64) {
	var rev C.uint64_t
	status := C.kf_local_block_and_disarm(l.admin, &rev)
	return uint32(status), uint64(rev)
}

func (l *library) stop(milliseconds uint32) uint32 {
	return uint32(C.kf_nexus_stop(l.nexus, C.uint32_t(milliseconds)))
}

func (l *library) releaseAdmin() uint32 {
	return uint32(C.kf_local_admin_release(&l.admin))
}

func (l *library) destroy() uint32 {
	return uint32(C.kf_nexus_destroy(&l.nexus))
}

func (l *library) released() bool {
	return l.nexus == nil && l.admin == nil
}

type attempt struct {
	handle *C.kf_attempt_t
}

func (l *library) prepare() (*attempt, uint32) {
	profile := text(profileID)
	a := &attempt{}
	status := C.kf_attempt_prepare(l.nexus, &profile, &a.handle)
	return a, uint32(status)
}

func (a *attempt) baseURL() string {
	var memory [C.KF_MAX_URL_BYTES]byte
	var size C.size_t
	expect("地址", uint32(C.kf_attempt_base_url(a.handle, (*C.uint8_t)(&memory[0]),
		C.KF_MAX_URL_BYTES, &size)), statusOK)
	return string(memory[:size])
}

func (a *attempt) admit(seen evidence, allowLoopback bool, use func(key []byte)) uint32 {
	var connection C.kf_connection_evidence_t
	connection.size = C.uint32_t(unsafe.Sizeof(connection))
	connection.version = C.KF_STRUCT_VERSION
	connection.tls_boundary = C.KF_TLS_DIRECT
	connection.tls_chain_verified = flag(seen.verified)
	peer := seen.peer.To4()
	check(len(peer) == net.IPv4len, "对端应为 IPv4 地址")
	connection.peer_ip_len = net.IPv4len
	for at, value := range peer {
		connection.peer_ip[at] = C.uint8_t(value)
	}
	connection.dialed_base_url = borrow([]byte(seen.dialed))
	defer free(connection.dialed_base_url)
	connection.tls_server_name = borrow([]byte(seen.serverName))
	defer free(connection.tls_server_name)
	var policy C.kf_egress_policy_t
	policy.size = C.uint32_t(unsafe.Sizeof(policy))
	policy.version = C.KF_STRUCT_VERSION
	policy.tls_boundary = C.KF_TLS_DIRECT
	policy.allow_loopback = flag(allowLoopback)

	// Key 放在 C 内存里，Go 运行时不会移动或复制它。
	raw := C.malloc(C.KF_MAX_KEY_BYTES)
	defer C.free(raw)
	memory := unsafe.Slice((*byte)(raw), C.KF_MAX_KEY_BYTES)
	for at := range memory {
		memory[at] = 0xa5
	}
	buffer := C.kf_auth_buffer_t{ptr: (*C.uint8_t)(raw), capacity: C.KF_MAX_KEY_BYTES}
	var admission C.kf_admission_t
	status := uint32(C.kf_attempt_admit_auth(a.handle, &connection, &policy, &buffer, &admission))
	delivered(status, memory, int(buffer.len), use)
	check((admission.credential_rev != 0) == (status == statusOK), "凭证版本不符")
	C.kf_auth_buffer_clear(&buffer)
	check(buffer.len == 0 && isZero(memory), "缓冲没有清空")
	return status
}

func (a *attempt) cancel() uint32 {
	return uint32(C.kf_attempt_cancel(a.handle))
}

func (a *attempt) finish() uint32 {
	return uint32(C.kf_attempt_finish(&a.handle))
}
