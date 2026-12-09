//! 运行目录探针。合同见 05-security.md：Local AppData 的 `KeyFabric/run/<logon-sid>`。
//! 为避免改动真实 Local AppData，探针在 %TEMP% 下建立同构的临时树并在结束时删除。

use crate::report::Report;
use crate::win::{self, SecurityDescriptor};

fn has_broad(sddl: &str) -> bool {
    [";WD)", ";AN)", ";AU)", ";BU)", ";IU)"]
        .iter()
        .any(|p| sddl.contains(p))
}

pub fn run(r: &mut Report) {
    r.section("运行目录：%LOCALAPPDATA%\\KeyFabric\\run\\<logon-sid> 的 ACL");
    let me = match win::current_identity() {
        Ok(id) => id,
        Err(e) => return r.fail("rundir.identity", format!("{e}")),
    };
    let Some(logon) = me.logon_sid.clone() else {
        return r.fail("rundir.identity", "没有登录 SID");
    };

    match std::env::var("LOCALAPPDATA") {
        Ok(lad) => match win::path_dacl_sddl(&lad) {
            Ok(d) => r.info(
                "localappdata.dacl",
                format!(
                    "{lad}: {d}{}",
                    if has_broad(&d) {
                        "（含宽泛主体）"
                    } else {
                        ""
                    }
                ),
            ),
            Err(e) => r.info("localappdata.dacl", format!("{lad}: 读取失败 {e}")),
        },
        Err(_) => r.fail("localappdata", "未设置 LOCALAPPDATA"),
    }

    // Windows 可以将当前用户 SID 规范化为 SDDL 别名（例如 LA）。
    // 使用同一个安全描述符创建目录并生成期望回读值。
    let sddl = format!("D:P(A;OICI;FA;;;{})", me.user_sid);
    let sd = match SecurityDescriptor::from_sddl(&sddl) {
        Ok(sd) => sd,
        Err(e) => return r.fail("rundir.dacl.expected", format!("{e}")),
    };
    let expected_dacl = match sd.dacl_sddl() {
        Ok(dacl) => dacl,
        Err(e) => return r.fail("rundir.dacl.expected", format!("{e}")),
    };

    let tag: String = win::random_bytes::<8>()
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
        .unwrap_or_default();
    let base = std::env::temp_dir().join(format!("kf06-probe-{tag}"));
    let run_parent = base.join("KeyFabric").join("run");
    if let Err(e) = std::fs::create_dir_all(&run_parent) {
        return r.fail("rundir.parent", format!("{}: {e}", run_parent.display()));
    }
    let dir = run_parent.join(&logon);
    let dir_s = dir.to_string_lossy().to_string();
    match win::create_dir(&dir_s, &sd) {
        Ok(()) => {
            r.pass("rundir.create", format!("{dir_s}（显式 {sddl}）"));
            match win::path_dacl_sddl(&dir_s) {
                Ok(d) => r.check(
                    "rundir.dacl.readback",
                    d == expected_dacl && d.starts_with("D:P") && !has_broad(&d),
                    format!("{d}（规范化后应与当前用户 DACL {expected_dacl} 完全一致）"),
                ),
                Err(e) => r.fail("rundir.dacl.readback", format!("{e}")),
            }
            let _ = win::remove_dir(&dir_s);
        }
        Err(e) => r.fail("rundir.create", format!("{dir_s}: {e}")),
    }
    let _ = std::fs::remove_dir_all(&base);
    r.manual(
        "rundir.reparse",
        "合同要求以受信目录句柄打开登记文件、拒绝 junction/符号链接/重解析点；待 KF-12 实际实现时验证",
    );
}
