package main

import (
	"os"

	// 与 magpie 本体相同：先收紧动态库的查找范围。
	_ "github.com/yetone/magpie/internal/dllguard"
	"github.com/yetone/magpie/internal/provider"
)

// 试点把用户在 magpie 中选定的一把 Key 交给一个 KeyNexus 宿主。
//
// 由 run.py 放进固定提交的 magpie 源码树，与 go-scout 的 main.go 和绑定一起编译。提供方的 ID 与
// Key 的指纹代表用户的选择，由环境变量传入。Key 本身只从 magpie 自己的函数读取。

const finished = "magpie 试点完成写入、核对、释放、退出与撤销"

// chosenKey 只认用户指明的指纹。没有这把 Key 时不改用其他 Key。
func chosenKey(id, fingerprint string) ([]byte, bool) {
	key, err := provider.KeyOf(id, fingerprint)
	if err != nil || key == "" {
		return nil, false
	}
	return []byte(key), true
}

func run(h *host) {
	id, fingerprint := os.Getenv("KFPILOT_PROVIDER"), os.Getenv("KFPILOT_KEY")
	_, found := chosenKey(id, "")
	check(!found, "没有选择时不应得到 Key")
	_, found = chosenKey(id, "0000000000")
	check(!found, "未知的指纹不应得到 Key")
	_, found = chosenKey("kf-unknown", fingerprint)
	check(!found, "未知的提供方不应得到 Key")
	key, found := chosenKey(id, fingerprint)
	check(found, "magpie 没有这把 Key")
	p, err := provider.Find(id)
	check(err == nil, "magpie 没有这个提供方")
	keys := p.KeyList()
	check(len(keys) == 2 && keys[0].ID != fingerprint && keys[1].ID == fingerprint,
		"应选中排在后面的 Key")

	// go-scout 的绑定写入并核对这个值。
	syntheticKey = key
	target := h.words(3)
	first := connect(h, target)
	first.write(first.rev())
	check(first.matches(h), "宿主收到的不是选定的 Key")
	first.giveBack()

	// 再写一次，不释放就退出。授权与已写入的 Key 都还在，退出不等于撤销。
	first.write(first.rev())
	held := h.ask("status", 3)
	first.close()
	left := h.ask("status", 3)
	check(held[1] != "none" && left[0] == held[0] && left[1] == held[1], "退出改变了宿主的状态")

	// 批准配对会推进版本，不改动 Key。
	second := connect(h, target)
	paired := h.ask("status", 3)
	check(paired[1] == held[1], "重新配对改动了 Key")
	check(second.rev() == number(paired[0]), "控制器读到的版本与宿主不符")
	h.ask("revoke", 1)
	revoked := h.ask("status", 3)
	check(second.shutOut(number(revoked[0])), "撤销后仍可读写")
	last := h.ask("status", 3)
	check(last[0] == revoked[0] && last[1] == revoked[1], "撤销后的写入生效了")
	second.close()

	check(h.ask("quit", 1)[0] == "stopped", "宿主没有正常停机")
	check(h.command.Wait() == nil, "宿主退出异常")
}
