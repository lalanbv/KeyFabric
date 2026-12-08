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
    // 受保护 DACL：仅当前用户完全控制，子对象继承。
    let sddl = format!("D:P(A;OICI;FA;;;{})", me.user_sid);
    let result = SecurityDescriptor::from_sddl(&sddl).and_then(|sd| win::create_dir(&dir_s, &sd));
    match result {
        Ok(()) => {
            r.pass("rundir.create", format!("{dir_s}（显式 {sddl}）"));
            match win::path_dacl_sddl(&dir_s) {
                Ok(d) => r.check(
                    "rundir.dacl.readback",
                    d.starts_with("D:P") && d.contains(&me.user_sid) && !has_broad(&d),
                    format!("{d}（受保护、不继承父目录、无宽泛主体）"),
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
