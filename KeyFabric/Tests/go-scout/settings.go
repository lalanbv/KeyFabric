package main

/*
#include "keyscout.h"
*/
import "C"

import "unsafe"

// 宿主为每个授权保留 8 条写入结果，满后要等保留期结束。本文件恰好写 8 次，所以单独配对。

type write = func(report *C.kf_write_report_t) C.kf_status_t

func text64(text C.kf_text64_t) string {
	return C.GoStringN((*C.char)(unsafe.Pointer(&text.bytes[0])), C.int(text.len))
}

func text256(text C.kf_text256_t) string {
	return C.GoStringN((*C.char)(unsafe.Pointer(&text.bytes[0])), C.int(text.len))
}

// created 要求写入得到新的草稿，返回它的 ID。
func created(step string, call write) C.kf_id16_t {
	report := newReport()
	expect(step, call(&report), C.KF_OK)
	check(report.outcome == C.KF_OUTCOME_SETTING_CREATED, "%s：没有新草稿", step)
	return report.setting_id
}

// edited 要求修改成功，设置恰好升到 rev，返回涉及的模型条目。
func edited(step string, setting C.kf_id16_t, rev C.uint64_t, call write) C.kf_id16_t {
	report := newReport()
	expect(step, call(&report), C.KF_OK)
	check(report.outcome == C.KF_OUTCOME_SETTING_UPDATED, "%s：没有修改", step)
	check(report.setting_id == setting && report.rev == rev, "%s：设置或版本不符", step)
	return report.model_entry_id
}

func (c *controller) preview(setting C.kf_id16_t) (C.kf_status_t, C.kf_setting_view_t) {
	var view C.kf_setting_view_t
	status := C.kf_scout_preview_config(c.session, &setting, &view)
	return status, view
}

// settings 每页取一条，读完整个列表。游标同时作输入与输出。
func (c *controller) settings() []C.kf_setting_view_t {
	var all []C.kf_setting_view_t
	var cursor C.kf_text256_t
	for {
		var page [1]C.kf_setting_view_t
		var count C.size_t
		status := C.kf_scout_list_settings(c.session, &cursor, &page[0], 1, &count, &cursor)
		expect("设置列表", status, C.KF_OK)
		check(count <= 1 && len(all) < C.KF_MAX_PAGE_ITEMS, "设置列表没有结束")
		all = append(all, page[:int(count)]...)
		if cursor.len == 0 {
			return all
		}
	}
}

// models 一次取完一条设置的模型。
func (c *controller) models(setting C.kf_id16_t) []C.kf_model_view_t {
	var page [C.KF_MAX_PAGE_ITEMS]C.kf_model_view_t
	var count C.size_t
	var next C.kf_text256_t
	status := C.kf_scout_list_setting_models(c.session, &setting, nil, &page[0],
		C.size_t(len(page)), &count, &next)
	expect("模型列表", status, C.KF_OK)
	check(next.len == 0 && int(count) <= len(page), "模型应在一页内")
	return page[:int(count)]
}

// editSettings 依次使用全部设置方法，返回草稿的 ID。
func (c *controller) editSettings() C.kf_id16_t {
	status, slot := c.slot()
	expect("设置前的快照", status, C.KF_OK)
	wanted := C.uint32_t(C.KF_CAP_PREVIEW_CONFIG | C.KF_CAP_EDIT_OWN_SETTINGS)
	check(slot.capabilities&wanted == wanted, "授权不含设置方法")
	check(len(c.settings()) == 0, "起初不应看到任何设置")

	const operations = C.KF_OP_OPENAI_RESPONSES | C.KF_OP_OPENAI_CHAT_COMPLETIONS
	words := func(text string) C.kf_bytes_view_t { return borrow([]byte(text)) }
	first, model, renamed := words("草稿"), words("vendor/model"), words("改名")
	defer free(first)
	defer free(model)
	defer free(renamed)

	draft := created("创建设置", func(out *C.kf_write_report_t) C.kf_status_t {
		return C.kf_scout_create_setting(c.session, slot.rev, first, out)
	})
	status, view := c.preview(draft)
	expect("预览", status, C.KF_OK)
	check(view.setting_id == draft && text64(view.label) == "草稿", "预览的不是新草稿")
	check(view.setting_rev == 0 && view.owner == C.KF_OWNER_SELF, "草稿的版本或归属不符")
	check(view.has_binding == 0 && view.credential_relation == C.KF_CREDENTIAL_NONE,
		"草稿不应带绑定或凭证")

	entry := edited("增加模型", draft, 1, func(out *C.kf_write_report_t) C.kf_status_t {
		return C.kf_scout_add_model(c.session, slot.rev, &draft, 0, model, first, operations, out)
	})
	models := c.models(draft)
	check(len(models) == 1 && models[0].model_entry_id == entry, "应恰有新增的模型")
	check(text256(models[0].provider_model_id) == "vendor/model", "模型名称不符")
	check(models[0].operations == operations, "模型的操作不符")
	check(models[0].catalog_evidence == C.KF_CATALOG_UNVERIFIED, "新模型不应有目录证据")

	enabled := 1 - models[0].enabled
	edited("重命名模型", draft, 2, func(out *C.kf_write_report_t) C.kf_status_t {
		return C.kf_scout_rename_model(c.session, slot.rev, &draft, 1, &entry, renamed, out)
	})
	edited("启停模型", draft, 3, func(out *C.kf_write_report_t) C.kf_status_t {
		return C.kf_scout_set_model_enabled(c.session, slot.rev, &draft, 2, &entry, enabled, out)
	})
	models = c.models(draft)
	check(len(models) == 1 && text64(models[0].label) == "改名", "模型没有改名")
	check(models[0].enabled == enabled, "模型没有启停")

	// 副本带走模型定义，条目另编。之后修改原件不影响副本。
	twin := created("复制设置", func(out *C.kf_write_report_t) C.kf_status_t {
		return C.kf_scout_copy_setting(c.session, slot.rev, &draft, 3, first, out)
	})
	edited("删除模型", draft, 4, func(out *C.kf_write_report_t) C.kf_status_t {
		return C.kf_scout_remove_model(c.session, slot.rev, &draft, 3, &entry, out)
	})
	check(twin != draft && len(c.models(draft)) == 0, "原件应没有模型")
	models = c.models(twin)
	check(len(models) == 1 && models[0].model_entry_id != entry, "副本应有另编的模型")
	check(text256(models[0].provider_model_id) == "vendor/model", "副本的模型不符")

	rename := func(out *C.kf_write_report_t) C.kf_status_t {
		return C.kf_scout_rename_setting(c.session, slot.rev, &draft, 4, renamed, out)
	}
	edited("重命名设置", draft, 5, rename)
	report := newReport()
	expect("过时的设置版本", rename(&report), C.KF_CONFLICT)
	check(report.kind == C.KF_WRITE_SETTLED, "冲突应由宿主判定")

	labels := map[C.kf_id16_t]string{}
	for _, view := range c.settings() {
		labels[view.setting_id] = text64(view.label)
	}
	check(len(labels) == 2 && labels[draft] == "改名" && labels[twin] == "草稿", "列表不符")
	status, after := c.slot()
	expect("设置后的快照", status, C.KF_OK)
	check(after.rev == slot.rev, "设置写入不应改变 slot 的版本")
	return draft
}

// refuseSettings 核对授权不含设置方法的会话既看不到，也写不了。
func (c *controller) refuseSettings(setting C.kf_id16_t) {
	status, view := c.preview(setting)
	expect("无权预览", status, C.KF_FORBIDDEN)
	check(view == C.kf_setting_view_t{}, "出错后输出应为空")
	status, slot := c.slot()
	expect("无权修改前的快照", status, C.KF_OK)
	label := borrow([]byte("无权"))
	defer free(label)
	report := newReport()
	status = C.kf_scout_create_setting(c.session, slot.rev, label, &report)
	expect("无权创建", status, C.KF_FORBIDDEN)
	check(report.kind == C.KF_WRITE_REFUSED, "应由宿主拒绝")
}
