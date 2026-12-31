//! 两个 SDK 的 C 头文件并用（12 号文档 §4“共用声明与状态码”）。
//!
//! 两个 SDK 各自独立发布，共用部分只能各抄一份，因此须在主库逐字核对，并按两种包含顺序、
//! 单头与重复包含分别编译。只编译声明，不装载动态库。

#![cfg(target_pointer_width = "64")]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const NEXUS: &str = include_str!("../../../KeyNexus/crates/keynexus-ffi/include/keynexus.h");
const CONTROL: &str =
    include_str!("../../../KeyNexus/crates/keynexus-ffi/include/keynexus_control.h");
const SCOUT: &str = include_str!("../../../KeyScout/crates/keyscout-ffi/include/keyscout.h");

/// 从保护宏到其结束处的公共声明，换行统一为 LF。
fn shared(header: &str) -> String {
    let header = header.replace("\r\n", "\n");
    let begin = "#ifndef KF_COMMON_0\n#define KF_COMMON_0\n";
    let end = "#endif /* KF_COMMON_0 */\n";
    assert_eq!(header.matches(begin).count(), 1);
    assert_eq!(header.matches(end).count(), 1);
    let from = header.find(begin).unwrap();
    let to = header.find(end).unwrap() + end.len();
    header[from..to].to_owned()
}

#[test]
fn the_shared_part_is_the_same_word_for_word() {
    let part = shared(NEXUS);
    assert!(part == shared(SCOUT), "两个头文件的公共声明不一致");
    // 12 号文档列为公共的状态码与类型都在其中，两侧均不得在块外另行定义。
    for name in [
        "kf_status_t;",
        "KF_OK = 0,",
        "KF_CLOCK_UNAVAILABLE = 16",
        "} kf_bytes_view_t;",
        "} kf_reveal_buffer_t;",
        "} kf_text64_t;",
    ] {
        assert_eq!(part.matches(name).count(), 1, "{name}");
        for header in [NEXUS, SCOUT] {
            assert_eq!(header.matches(name).count(), 1, "{name}");
        }
        // 对外管理的头文件包含宿主头文件，不另抄一份。
        assert_eq!(CONTROL.matches(name).count(), 0, "{name}");
    }
}

/// 严格编译一段源文件。`language` 为 gcc 的 `-x` 参数。
fn compile(language: &str, standard: &str, source: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut gcc = Command::new("gcc")
        .args(["-x", language, standard])
        .args(["-Wall", "-Wextra", "-Werror", "-pedantic", "-fsyntax-only"])
        .arg("-I")
        .arg(root.join("KeyNexus/crates/keynexus-ffi/include"))
        .arg("-I")
        .arg(root.join("KeyScout/crates/keyscout-ffi/include"))
        .arg("-")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("头文件检查需要可执行的 gcc 兼容编译器");
    let mut input = gcc.stdin.take().unwrap();
    input.write_all(source.as_bytes()).unwrap();
    drop(input);
    let result = gcc.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{standard} 编译失败：\n{source}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn the_headers_compile_alone_twice_and_in_either_order() {
    let nexus = "#include \"keynexus.h\"\n";
    let scout = "#include \"keyscout.h\"\n";
    let control = "#include \"keynexus_control.h\"\n";
    // 引用各自的函数，确认声明没有被对方的保护宏挡掉。
    let use_nexus = "kf_status_t (*use_nexus)(kf_attempt_t **) = &kf_attempt_finish;\n";
    let use_scout = "kf_status_t (*use_scout)(kf_scout_t **) = &kf_scout_destroy;\n";
    let use_control = "kf_status_t (*use_control)(kf_control_t **) = &kf_control_release;\n";
    let sources = [
        format!("{nexus}{nexus}{use_nexus}"),
        format!("{scout}{scout}{use_scout}"),
        format!("{nexus}{scout}{use_nexus}{use_scout}"),
        format!("{scout}{nexus}{use_nexus}{use_scout}"),
        format!("{control}{control}{use_nexus}{use_control}"),
        format!("{nexus}{control}{scout}{use_nexus}{use_scout}{use_control}"),
        format!("{scout}{control}{nexus}{use_nexus}{use_scout}{use_control}"),
    ];
    for source in &sources {
        compile("c", "-std=c11", source);
        compile("c++", "-std=c++17", source);
    }
}

/// 12 号文档 §4 列出的宿主函数，按完整类型核对。
#[test]
fn the_documented_host_functions_have_their_types() {
    let types = [
        (
            "kf_attempt_prepare",
            "kf_nexus_t *, const kf_text64_t *, kf_attempt_t **",
        ),
        (
            "kf_attempt_admit_auth",
            "kf_attempt_t *, const kf_connection_evidence_t *, const kf_egress_policy_t *, \
             kf_auth_buffer_t *, kf_admission_t *",
        ),
        ("kf_attempt_cancel", "kf_attempt_t *"),
        ("kf_attempt_finish", "kf_attempt_t **"),
        (
            "kf_local_get_key_into",
            "kf_local_admin_t *, uint64_t, kf_reveal_buffer_t *",
        ),
        ("kf_nexus_stop", "kf_nexus_t *, uint32_t"),
        ("kf_nexus_destroy", "kf_nexus_t **"),
    ];
    let mut source = String::from("#include \"keynexus.h\"\n");
    for (name, parameters) in types {
        source += &format!(
            "_Static_assert(_Generic(&{name}, kf_status_t (*)({parameters}): 1, default: 0), \
             \"{name}\");\n"
        );
    }
    source += "_Static_assert(_Generic(&kf_auth_buffer_clear, \
               void (*)(kf_auth_buffer_t *): 1, default: 0), \"kf_auth_buffer_clear\");\n";
    compile("c", "-std=c11", &source);
}
