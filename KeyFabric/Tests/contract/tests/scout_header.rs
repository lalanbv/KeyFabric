//! 从公共契约一侧独立编译发布头。仅验证 64 位 C 布局，不要求本机能运行控制器。

#![cfg(target_pointer_width = "64")]

use std::path::Path;
use std::process::Command;

/// <summary>让 C 编译器检查字段、限定符、所有者指针和完整函数类型，不执行或链接控制器。</summary>
#[test]
fn shared_scout_c11_contract_compiles() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Tools/check_scout_contract.c");
    let result = Command::new("gcc")
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-fsyntax-only",
        ])
        .arg(source)
        .output()
        .expect("公共 C 契约检查需要可执行的 gcc 兼容编译器");
    assert!(
        result.status.success(),
        "公共 C 契约与控制器头不符或编译失败（{}）\n{}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
