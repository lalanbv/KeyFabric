// Go 控制器经动态库管理另一进程里的 KeyNexus 宿主（KF-18）。
//
// 只用合成 Key 与 ID。输出只含步骤名称和状态码，不含材料、帧或 Key。
// 由 run.py 构建依赖并启动。唯一的参数是宿主测试程序的路径。
//
// 开启 cgo 时使用 cgo.go 与 settings.go，由编译器按 keyscout.h 核对。关闭 cgo 时使用
// nocgo_windows.go，它自行声明布局并装载动态库。两者各有一个 run，在 steps_*.go 中。
// magpie-pilot 复用除 steps_*.go 与 settings.go 以外的文件。
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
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

func number(text string) uint64 {
	value, err := strconv.ParseUint(text, 10, 64)
	check(err == nil, "宿主给出的不是整数")
	return value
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
	fmt.Println(finished)
}
