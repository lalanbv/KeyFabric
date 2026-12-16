//! KF-16 受控本地工具：只在独立临时文件中追加合成数值，按原轮结算。

use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::PathBuf;

use keynexus_types::{
    ConversationTargetMode, NexusError, ShutdownDeadline, ToolActionOutcome, TurnState,
};

use super::setup_two_model_runtime;

/// <summary>测试侧保留独占文件句柄。上游只能传入数字，不能指定文件名或操作。</summary>
struct LocalTool {
    file: File,
    path: PathBuf,
}

impl LocalTool {
    /// <summary>每个场景只创建自己的临时文件，不覆盖或清理其他测试的输出。</summary>
    fn new() -> Self {
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let name = format!("kf16-tool-{:032x}", u128::from_le_bytes(nonce));
        let path = std::env::temp_dir().join(name);
        let file = File::create_new(&path).unwrap();
        Self { file, path }
    }

    /// <summary>执行一次追加，用文件实际长度和回读值作为结果，不从请求拼出假回执。</summary>
    fn execute(&mut self, value: u8) -> String {
        self.file.seek(std::io::SeekFrom::End(0)).unwrap();
        self.file.write_all(&[value]).unwrap();
        self.file.rewind().unwrap();
        let mut records = Vec::new();
        self.file.read_to_end(&mut records).unwrap();
        format!("record-{}-{}", records.len(), records.last().unwrap())
    }
}

impl Drop for LocalTool {
    /// <summary>断言失败时也尝试移除本次创建的文件。</summary>
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// <summary>实际写入后只回报一次，重复结算不得再次执行工具或提交历史。</summary>
#[test]
fn one_local_effect_survives_duplicate_settlement_without_reexecution() {
    let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap().turn_id;
    let before = runtime.active_registrations();
    let action = runtime.register_turn_tool_action(id, turn).unwrap();
    let mut tool = LocalTool::new();
    let path = tool.path.clone();
    assert_eq!(tool.execute(37), "record-1-37");
    assert_eq!(runtime.active_registrations(), before + 1);
    assert_eq!(
        runtime.complete_conversation_turn(id, turn),
        Err(NexusError::Busy)
    );
    let report = || runtime.settle_turn_tool_action(id, turn, action, ToolActionOutcome::Succeeded);
    assert_eq!(report(), Ok(TurnState::Active { turn_id: turn }));
    assert_eq!(report(), Err(NexusError::Conflict));
    assert_eq!(runtime.active_registrations(), before);
    assert_eq!(runtime.complete_conversation_turn(id, turn), Ok(1));
    assert_eq!(report(), Err(NexusError::Forbidden));
    assert_eq!(fs::read(&path).unwrap(), [37]);
    drop(tool);
    assert!(!path.try_exists().unwrap());
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
