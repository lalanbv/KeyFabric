// Go 控制器经 keyscout.h 与动态库管理另一进程里的 KeyNexus 宿主（KF-18）。
//
// 只用合成 Key 与 ID。输出只含步骤名称和状态码，不含材料、帧或 Key。
// 由 run.py 构建依赖并启动。唯一的参数是宿主测试程序的路径。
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
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

const (
	mark  = "KFHOST "
	limit = 20 * time.Second
	total = 60 * time.Second
)

var syntheticKey = []byte("kf-go-synthetic")

// failure 由 check 抛出，main 负责结束宿主进程。
type failure string

func check(ok bool, format string, args ...any) {
	if !ok {
		panic(failure(fmt.Sprintf(format, args...)))
	}
}

func expect(step string, got C.kf_status_t, want C.kf_status_t) {
	check(got == want, "%s：状态 %d，应为 %d", step, uint32(got), uint32(want))
}

// host 是另一进程里的宿主。每次等待都有时限。
type host struct {
	command *exec.Cmd
	input   io.WriteCloser
	lines   chan string
}

func startHost(path string) *host {
	command := exec.Command(path, "--exact", "host_process", "--ignored", "--nocapture")
	command.Env = append(os.Environ(), "KFHOST_MODE=")
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	check(err == nil, "宿主输入：%v", err)
	output, err := command.StdoutPipe()
	check(err == nil, "宿主输出：%v", err)
	check(command.Start() == nil, "宿主没有启动")
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(output)
		scanner.Buffer(nil, 1<<20)
		for scanner.Scan() {
			if words, ok := strings.CutPrefix(scanner.Text(), mark); ok {
				lines <- words
			}
		}
	}()
	return &host{command, input, lines}
}

func (h *host) send(line string) {
	_, err := io.WriteString(h.input, line+"\n")
	check(err == nil, "宿主不再读取命令")
}

func (h *host) words(count int) []string {
	select {
	case line, ok := <-h.lines:
		check(ok, "宿主提前结束")
		words := strings.Split(line, " ")
		check(len(words) == count, "宿主的回应有 %d 段，应为 %d", len(words), count)
		return words
	case <-time.After(limit):
		panic(failure("宿主在时限内没有回应"))
	}
}

func (h *host) ask(line string, count int) []string {
	h.send(line)
	return h.words(count)
}

func unhex(text string) []byte {
	raw, err := hex.DecodeString(text)
	check(err == nil, "宿主给出的不是十六进制")
	return raw
}

func number(text string) C.uint64_t {
	value, err := strconv.ParseUint(text, 10, 64)
	check(err == nil, "宿主给出的不是整数")
	return C.uint64_t(value)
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
	expect("批准句柄", C.kf_key_read_approval_create(&read, number(words[1]), 5000, &approval), C.KF_OK)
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
	before := number(h.ask("status", 3)[0])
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

	report = newReport()
	expect("释放 lease", C.kf_scout_release_lease(c.session, slot.rev, &slot.lease_id, &report), C.KF_OK)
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

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "用法：go-scout <宿主测试程序>")
		os.Exit(2)
	}
	var h *host
	stop := func() {
		if h != nil && h.command.ProcessState == nil {
			_ = h.command.Process.Kill()
		}
	}
	time.AfterFunc(total, func() {
		fmt.Fprintln(os.Stderr, "Go 对照超时")
		stop()
		os.Exit(1)
	})
	defer func() {
		if reason := recover(); reason != nil {
			fmt.Fprintf(os.Stderr, "Go 对照失败：%v\n", reason)
			stop()
			os.Exit(1)
		}
	}()
	h = startHost(os.Args[1])
	run(h)
	fmt.Println("Go 控制器经 C ABI 完成配对、设置编辑、未知写恢复、取钥、取消、撤销与停止")
}
