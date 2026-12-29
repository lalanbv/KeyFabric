// Go 宿主经动态库使用 KeyNexus 的本地模式，向本机的 HTTPS 服务发送请求（KF-18）。
//
// 只用合成 Key、证书与名称，不访问外部网络。输出只含步骤名称和状态码，不含 Key。
// 由 run.py 构建并启动，两个 SDK 的动态库与本程序在同一目录。
//
// 开启 cgo 时使用 cgo.go，由编译器按 keynexus.h 核对。关闭 cgo 时使用 nocgo_windows.go，
// 它自行声明布局并装载动态库。两者提供同样的方法，步骤只写在这里。
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	profileID = "main"
	limit     = 10 * time.Second
	total     = 60 * time.Second
)

var (
	firstKey  = []byte("kf-go-synthetic-1")
	secondKey = []byte("kf-go-synthetic-2")
)

// failure 由 check 抛出，main 负责报告。check 只在主 goroutine 使用。
type failure string

func check(ok bool, format string, args ...any) {
	if !ok {
		panic(failure(fmt.Sprintf(format, args...)))
	}
}

func expect(step string, got, want uint32) {
	check(got == want, "%s：状态 %d，应为 %d", step, got, want)
}

func isZero(memory []byte) bool {
	return bytes.Count(memory, []byte{0}) == len(memory)
}

// evidence 是从一条已建立的连接上读到的事实，不取自配置。
type evidence struct {
	verified   bool
	peer       net.IP
	dialed     string
	serverName string
}

// delivered 核对一次准入之后的缓冲。成功时才把 Key 借给 use，调用方随后清空缓冲。
func delivered(status uint32, memory []byte, size int, use func(key []byte)) {
	check(size <= len(memory), "长度超出容量")
	check(isZero(memory[size:]), "Key 之后应为空")
	if status == statusOK {
		use(memory[:size])
	} else {
		check(size == 0, "出错后缓冲应为空")
	}
}

// connection 是一条到服务的 TLS 连接。
type connection struct {
	*tls.Conn
	base *url.URL
}

// dial 连接服务并验证证书。名称不经 DNS，直接连到本机的端口。
func dial(s *server, base string) connection {
	target, err := url.Parse(base)
	check(err == nil, "地址：%v", err)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: limit}, "tcp", s.address,
		&tls.Config{RootCAs: s.roots, ServerName: target.Hostname(), MinVersion: tls.VersionTLS12})
	check(err == nil, "连接：%v", err)
	check(conn.SetDeadline(time.Now().Add(limit)) == nil, "连接时限")
	return connection{conn, target}
}

func (c connection) evidence() evidence {
	state := c.ConnectionState()
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	check(ok, "对端不是 TCP 地址")
	return evidence{len(state.VerifiedChains) > 0, peer.IP, c.base.String(), state.ServerName}
}

// send 写出一个请求。Key 只经过一块预留的内存，写完即清空，不转成字符串。
func (c connection) send(key []byte) {
	request := make([]byte, 0, 1024+len(key))
	request = fmt.Appendf(request, "POST %s/responses HTTP/1.1\r\nHost: %s\r\n"+
		"Content-Length: 2\r\nAuthorization: Bearer ", c.base.Path, c.base.Host)
	request = append(request, key...)
	request = append(request, "\r\n\r\n{}"...)
	_, err := c.Write(request)
	clear(request)
	check(err == nil, "发送：%v", err)
}

// receive 读完应答并关闭连接。
func (c connection) receive() {
	defer c.Close()
	response, err := http.ReadResponse(bufio.NewReader(c), nil)
	check(err == nil, "应答：%v", err)
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	check(err == nil && response.StatusCode == http.StatusOK, "应答状态 %d", response.StatusCode)
}

func prepared(l *library) *attempt {
	a, status := l.prepare()
	expect("准备", status, statusOK)
	return a
}

// complete 用一次尝试发送一个请求。
func complete(l *library, s *server) {
	a := prepared(l)
	c := dial(s, a.baseURL())
	expect("准入", a.admit(c.evidence(), true, c.send), statusOK)
	c.receive()
	expect("完成", a.finish(), statusOK)
}

// refused 在一条真实连接上请求准入，被拒后不发送任何内容。
func refused(step string, a *attempt, s *server, base string, allowLoopback bool, want uint32) {
	c := dial(s, base)
	defer c.Close()
	got := a.admit(c.evidence(), allowLoopback, func([]byte) {
		check(false, "%s：不应交付 Key", step)
	})
	expect(step, got, want)
}

func run(l *library, s *server, directory string) {
	expect("ABI 版本", l.version(), abiVersion)
	stopScout := startScout(directory)
	approved := s.url(approvedName)
	l.start(approved)
	status, rev := l.setKey(0, firstKey)
	expect("自设 Key", status, statusOK)

	complete(l, s)
	// 控制器运行期单独结束，不影响宿主。
	stopScout()

	a := prepared(l)
	check(a.baseURL() == approved, "批准的地址不符")
	refused("策略不允许本机地址", a, s, approved, false, statusNotVerified)
	refused("另一个地址", a, s, s.url(otherName), true, statusNotVerified)
	expect("完成", a.finish(), statusOK)

	old := prepared(l)
	status, rev = l.setKey(rev, secondKey)
	expect("换 Key", status, statusOK)
	refused("换 Key 前的尝试", old, s, approved, true, statusConflict)
	expect("完成", old.finish(), statusOK)
	complete(l, s)

	cancelled := prepared(l)
	result := make(chan uint32, 1)
	go func() { result <- cancelled.cancel() }()
	expect("取消", <-result, statusOK)
	refused("取消后的尝试", cancelled, s, approved, true, statusCancelled)
	expect("完成", cancelled.finish(), statusOK)

	blocked := prepared(l)
	status, rev = l.block()
	expect("急停", status, statusOK)
	refused("急停后的尝试", blocked, s, approved, true, statusNotFound)
	expect("完成", blocked.finish(), statusOK)
	status, _ = l.setKey(rev, secondKey)
	expect("重新自设", status, statusOK)

	// 应答还没有读完，停止须等待这次尝试。
	last := prepared(l)
	c := dial(s, last.baseURL())
	expect("准入", last.admit(c.evidence(), true, c.send), statusOK)
	expect("未完成时停止", l.stop(0), statusBusy)
	_, status = l.prepare()
	expect("停止期间准备", status, statusStopped)
	go func() { result <- l.stop(uint32(limit.Milliseconds())) }()
	c.receive()
	expect("完成", last.finish(), statusOK)
	expect("停止", <-result, statusOK)

	expect("管理句柄未释放时销毁", l.destroy(), statusBusy)
	expect("释放管理句柄", l.releaseAdmin(), statusOK)
	expect("销毁", l.destroy(), statusOK)
	check(l.released(), "释放后句柄应为空")

	want := []string{string(firstKey), string(secondKey), string(secondKey)}
	check(slices.Equal(s.received(), want), "服务收到的请求不符")
}

func main() {
	time.AfterFunc(total, func() {
		fmt.Fprintln(os.Stderr, "Go 对照超时")
		os.Exit(1)
	})
	defer func() {
		if reason := recover(); reason != nil {
			fmt.Fprintf(os.Stderr, "Go 对照失败：%v\n", reason)
			os.Exit(1)
		}
	}()
	program, err := os.Executable()
	check(err == nil, "程序位置：%v", err)
	directory := filepath.Dir(program)
	run(openLibrary(directory), startServer(), directory)
	fmt.Println(finished)
}
