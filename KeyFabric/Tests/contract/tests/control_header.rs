//! <summary>按两种调用语言独立核对宿主控制与控制器新槽配对的候选声明。</summary>

#![cfg(target_pointer_width = "64")]

use std::path::Path;
use std::process::Command;

/// <summary>两种语言共用一套预期。显式指定语言，避免按 .c 后缀把两次检查都编译成 C。</summary>
fn compile(language: &str, standard: &str) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Tools/check_control_contract.c");
    let mut compiler = Command::new("gcc");
    compiler.args(["-x", language, standard]);
    if language == "c" {
        // C11 的空参数表没有给出原型，不能把它视为已核对全部形参。
        compiler.arg("-Wstrict-prototypes");
    }
    let output = compiler
        .args(["-Wall", "-Wextra", "-Werror", "-pedantic", "-fsyntax-only"])
        .arg(source)
        .output()
        .expect("公共控制契约检查需要可执行的 gcc 兼容编译器");
    assert!(
        output.status.success(),
        "{standard} 控制契约编译失败（{}）\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// <summary>按 C11 的兼容类型及严格函数原型规则检查。</summary>
#[test]
fn control_contract_c11() {
    compile("c", "-std=c11");
}

/// <summary>按 C++17 的精确类型规则检查同一组声明。</summary>
#[test]
fn control_contract_cpp17() {
    compile("c++", "-std=c++17");
}
