//! 运行目录探针。合同见 05-security.md：Local AppData 的 `KeyFabric/run/<logon-sid>`。
//! 为避免改动真实 Local AppData，探针在 %TEMP% 下建立同构的临时树并在结束时删除。

use std::path::Path;

use crate::lower_hex;
use crate::report::Report;
use crate::scratch::ScratchDir;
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

    match std::env::var_os("LOCALAPPDATA") {
        Some(lad) => {
            let lad = Path::new(&lad);
            match win::path_dacl_sddl(lad) {
                Ok(d) => r.info(
                    "localappdata.dacl",
                    format!(
                        "{}: {d}{}",
                        lad.display(),
                        if has_broad(&d) {
                            "（含宽泛主体）"
                        } else {
                            ""
                        }
                    ),
                ),
                Err(e) => r.info(
                    "localappdata.dacl",
                    format!("{}: 读取失败 {e}", lad.display()),
                ),
            }
        }
        None => r.fail("localappdata", "未设置 LOCALAPPDATA"),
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

    let tag = match win::random_bytes::<8>() {
        Ok(bytes) => lower_hex(&bytes),
        Err(error) => return r.fail("rundir.random", format!("BCryptGenRandom 失败：{error:#x}")),
    };
    let base = std::env::temp_dir().join(format!("kf06-probe-{tag}"));
    let scratch = match ScratchDir::create(base) {
        Ok(scratch) => scratch,
        Err(error) => return r.fail("rundir.scratch", format!("临时目录创建失败：{error}")),
    };
    let run_parent = scratch.path().join("KeyFabric").join("run");
    if let Err(e) = std::fs::create_dir_all(&run_parent) {
        r.fail("rundir.parent", format!("{}: {e}", run_parent.display()));
        return scratch.finish(r, "rundir.cleanup");
    }
    let dir = run_parent.join(&logon);
    match win::create_dir(&dir, &sd) {
        Ok(()) => {
            r.pass("rundir.create", format!("{}（显式 {sddl}）", dir.display()));
            match win::path_dacl_sddl(&dir) {
                Ok(d) => r.check(
                    "rundir.dacl.readback",
                    d == expected_dacl && d.starts_with("D:P") && !has_broad(&d),
                    format!("{d}（规范化后应与当前用户 DACL {expected_dacl} 完全一致）"),
                ),
                Err(e) => r.fail("rundir.dacl.readback", format!("{e}")),
            }
        }
        Err(e) => r.fail("rundir.create", format!("{}: {e}", dir.display())),
    }
    scratch.finish(r, "rundir.cleanup");
    r.manual(
        "rundir.reparse",
        "合同要求以受信目录句柄打开登记文件、拒绝 junction/符号链接/重解析点；待 KF-12 实际实现时验证",
    );
}
