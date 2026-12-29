package main

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>
#include "keynexus.h"
#include "keyscout.h"

// 两个动态库都导出 kf_reveal_buffer_clear。keynexus-ffi 由链接器装载，keyscout-ffi 只按
// 句柄取函数，不进入全局符号表。
static inline void *kf_test_open(const char *path) {
	return dlopen(path, RTLD_NOW | RTLD_LOCAL);
}

static inline int kf_test_clears(void *scout) {
	__typeof__(&kf_reveal_buffer_clear) clears[2] = {
		&kf_reveal_buffer_clear, dlsym(scout, "kf_reveal_buffer_clear")};
	if (clears[1] == NULL || clears[0] == clears[1])
		return 0;
	for (int nth = 0; nth < 2; nth++) {
		uint8_t memory[4] = {1, 2, 3, 4};
		kf_reveal_buffer_t buffer = {memory, 4, 4};
		clears[nth](&buffer);
		if (buffer.len != 0 || memory[0] || memory[1] || memory[2] || memory[3])
			return 0;
	}
	return 1;
}

static inline kf_status_t kf_test_create(void *scout, kf_scout_t **out) {
	__typeof__(&kf_scout_create) create = dlsym(scout, "kf_scout_create");
	return create == NULL ? KF_UNAVAILABLE : create(NULL, out);
}

static inline kf_status_t kf_test_end(void *scout, kf_scout_t **owner) {
	__typeof__(&kf_scout_stop) stop = dlsym(scout, "kf_scout_stop");
	__typeof__(&kf_scout_destroy) destroy = dlsym(scout, "kf_scout_destroy");
	if (stop == NULL || destroy == NULL)
		return KF_UNAVAILABLE;
	kf_status_t status = stop(*owner, 10000);
	return status == KF_OK ? destroy(owner) : status;
}
*/
import "C"

import (
	"path/filepath"
	"unsafe"
)

// startScout 在同一进程里另外装载 keyscout-ffi，启动一个控制器运行期，返回它的停止方法。
func startScout(directory string) func() {
	path := C.CString(filepath.Join(directory, "libkeyscout_ffi.so"))
	defer C.free(unsafe.Pointer(path))
	library := C.kf_test_open(path)
	check(library != nil, "keyscout-ffi 没有装载")
	check(C.kf_test_clears(library) == 1, "两个库的清空函数应各自独立")
	var runtime *C.kf_scout_t
	expect("创建控制器", uint32(C.kf_test_create(library, &runtime)), statusOK)
	return func() {
		expect("停止控制器", uint32(C.kf_test_end(library, &runtime)), statusOK)
		check(runtime == nil, "释放后句柄应为空")
	}
}
