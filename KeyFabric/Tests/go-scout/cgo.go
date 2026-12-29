package main

/*
#cgo CFLAGS: -Wall -Werror
#cgo LDFLAGS: -lkeyscout_ffi
#include <stdlib.h>
#include <string.h>
#include "keyscout.h"
*/
import "C"

import (
	"bytes"
	"encoding/hex"
	"unsafe"
)

func expect(step string, got C.kf_status_t, want C.kf_status_t) {
	check(got == want, "%s：状态 %d，应为 %d", step, uint32(got), uint32(want))
}

// borrow 把字节放进 C 内存，调用方用 free 归还。
func borrow(raw []byte) C.kf_bytes_view_t {
	return C.kf_bytes_view_t{ptr: (*C.uint8_t)(C.CBytes(raw)), len: C.size_t(len(raw))}
}

func free(view C.kf_bytes_view_t) {
	C.free(unsafe.Pointer(view.ptr))
}

func id(raw []byte) C.kf_id16_t {
	var out C.kf_id16_t
	check(len(raw) == len(out.bytes), "ID 长度为 %d", len(raw))
	for at, value := range raw {
		out.bytes[at] = C.uint8_t(value)
	}
	return out
}

type controller struct {
	scout   *C.kf_scout_t
	session *C.kf_target_session_t
}

// pair 以宿主命令 command 换取批准，建立会话。
func (c *controller) pair(h *host, command string, locator []byte, profile string, slot []byte) {
	target := C.kf_trusted_target_t{slot_id: id(slot)}
	target.profile_id.len = C.uint8_t(len(profile))
	for at := 0; at < len(profile); at++ {
		target.profile_id.bytes[at] = C.uint8_t(profile[at])
	}
	view := borrow(locator)
	defer free(view)
	expect("定向材料", C.kf_directed_target_decode(view, &target.instance_id, &target.epoch), C.KF_OK)

	var pairing *C.kf_pairing_t
	expect("提议", C.kf_pairing_begin(c.scout, &target, &pairing), C.KF_OK)
	var size C.size_t
	expect("提议长度", C.kf_pairing_offer(pairing, nil, 0, &size), C.KF_BUFFER_TOO_SMALL)
	offer := make([]byte, int(size))
	expect("提议内容", C.kf_pairing_offer(pairing, (*C.uint8_t)(&offer[0]), size, &size), C.KF_OK)

	answer := h.ask(command+" "+hex.EncodeToString(offer), 2)
	approval := borrow(unhex(answer[0]))
	defer free(approval)
	// 指向视图的指针要求视图本身也在 C 内存里。
	binding := (*C.kf_bytes_view_t)(C.malloc(C.size_t(unsafe.Sizeof(C.kf_bytes_view_t{}))))
	defer C.free(unsafe.Pointer(binding))
	*binding = borrow(unhex(answer[1]))
	defer free(*binding)
	expect("导入批准", C.kf_pairing_complete(pairing, approval, binding, &c.session), C.KF_OK)
	expect("释放配对", C.kf_pairing_release(&pairing), C.KF_OK)
	check(pairing == nil, "释放后句柄应为空")
}

func (c *controller) slot() (C.kf_status_t, C.kf_slot_snapshot_t) {
	var slot C.kf_slot_snapshot_t
	slot.size = C.uint32_t(unsafe.Sizeof(slot))
	slot.version = C.KF_STRUCT_VERSION
	status := C.kf_scout_get_slot(c.session, &slot)
	return status, slot
}

func newReport() C.kf_write_report_t {
	var report C.kf_write_report_t
	report.size = C.uint32_t(unsafe.Sizeof(report))
	report.version = C.KF_STRUCT_VERSION
	return report
}

func (c *controller) acquire(rev C.uint64_t) (C.kf_status_t, C.kf_write_report_t) {
	report := newReport()
	key := borrow(syntheticKey)
	defer free(key)
	defer C.memset(unsafe.Pointer(key.ptr), 0, key.len)
	status := C.kf_scout_acquire(c.session, rev, C.KF_ACQUIRE_UNLEASED, 60000, key, &report)
	return status, report
}

func (c *controller) state() (C.kf_status_t, C.kf_session_state_t) {
	var state C.kf_session_state_t
	state.size = C.uint32_t(unsafe.Sizeof(state))
	state.version = C.KF_STRUCT_VERSION
	status := C.kf_target_session_state(c.session, &state)
	return status, state
}

// approve 请宿主批准一次取钥。
func approve(h *host) *C.kf_key_read_approval_t {
	words := h.ask("read", 2)
	read := id(unhex(words[0]))
	var approval *C.kf_key_read_approval_t
	expect("批准句柄", C.kf_key_read_approval_create(&read, C.uint64_t(number(words[1])), 5000, &approval), C.KF_OK)
	return approval
}

// look 取一次 Key，报告状态以及交付的是否正是写入的值。Key 只放在 C 内存里。
func (c *controller) look(approval *C.kf_key_read_approval_t) (C.kf_status_t, bool) {
	buffer := (*C.kf_reveal_buffer_t)(C.calloc(1, C.size_t(unsafe.Sizeof(C.kf_reveal_buffer_t{}))))
	defer C.free(unsafe.Pointer(buffer))
	buffer.ptr = (*C.uint8_t)(C.calloc(1, C.KF_MAX_KEY_BYTES))
	defer C.free(unsafe.Pointer(buffer.ptr))
	buffer.capacity = C.KF_MAX_KEY_BYTES
	status := C.kf_scout_get_key_into(c.session, approval, buffer)
	memory := unsafe.Slice((*byte)(unsafe.Pointer(buffer.ptr)), C.KF_MAX_KEY_BYTES)
	same := bytes.Equal(memory[:int(buffer.len)], syntheticKey)
	C.kf_reveal_buffer_clear(buffer)
	check(buffer.len == 0 && bytes.Count(memory, []byte{0}) == len(memory), "缓冲没有清空")
	return status, same
}

func cancel(approval *C.kf_key_read_approval_t) bool {
	var cancelled C.uint8_t
	expect("取消", C.kf_key_read_approval_cancel(approval, &cancelled), C.KF_OK)
	return cancelled == 1
}
