package main

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

// startScout 在同一进程里另外装载 keyscout-ffi，启动一个控制器运行期，返回它的停止方法。
//
// 两个动态库都导出 kf_reveal_buffer_clear，因此各按自己的模块句柄取函数。
func startScout(directory string) func() {
	open := func(name string) *syscall.DLL {
		dll, err := syscall.LoadDLL(filepath.Join(directory, name))
		check(err == nil, "%s 没有装载：%v", name, err)
		return dll
	}
	find := func(dll *syscall.DLL, name string) *syscall.Proc {
		proc, err := dll.FindProc(name)
		check(err == nil, "%s 没有 %s", dll.Name, name)
		return proc
	}
	scout, nexus := open("keyscout_ffi.dll"), open("keynexus_ffi.dll")
	shared := "kf_reveal_buffer_clear"
	check(find(scout, shared).Addr() != find(nexus, shared).Addr(), "两个库的函数应各自独立")
	for _, dll := range []*syscall.DLL{scout, nexus} {
		memory := []byte{1, 2, 3, 4}
		buffer := &struct {
			ptr           *byte
			capacity, len uintptr
		}{&memory[0], 4, 4}
		_, _, _ = find(dll, shared).Call(uintptr(unsafe.Pointer(buffer)))
		check(buffer.len == 0 && isZero(memory), "%s 没有清空缓冲", dll.Name)
	}

	var runtime uintptr
	call := func(name string, arguments ...uintptr) uint32 {
		result, _, _ := find(scout, name).Call(arguments...)
		return uint32(result)
	}
	// 句柄变量在闭包里，逃逸到堆上，地址不变。
	owner := uintptr(unsafe.Pointer(&runtime))
	expect("创建控制器", call("kf_scout_create", 0, owner), statusOK)
	return func() {
		expect("停止控制器", call("kf_scout_stop", runtime, 10000), statusOK)
		expect("销毁控制器", call("kf_scout_destroy", owner), statusOK)
		check(runtime == 0, "释放后句柄应为空")
	}
}
