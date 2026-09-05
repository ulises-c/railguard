//! Memory-container hard denials must precede incomplete-analysis approval.
//! Commands are JSON input to PreToolUse only; no shell payload is executed.

use std::io::Write;
use std::process::{Command, Stdio};

use railguard::block::evasion::{analyze_command, AnalysisStatus};
use tempfile::TempDir;

fn test_project(memory_enabled: bool) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    std::fs::write(
        dir.path().join("railguard.yaml"),
        format!(
            "version: 1\nblocklist: []\nfence:\n  enabled: false\nmemory:\n  enabled: {memory_enabled}\n"
        ),
    )
    .unwrap();
    dir
}

fn hook_output(dir: &TempDir, command: &str) -> serde_json::Value {
    let input = serde_json::json!({
        "session_id": uuid::Uuid::new_v4().to_string(),
        "cwd": dir.path(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": "memory-analysis-priority"
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_railguard"))
        .args(["hook", "--event", "PreToolUse"])
        .current_dir(dir.path())
        .env("RAILGUARD_HOME", dir.path())
        .env("RAILGUARD_NO_KILL", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "hook failed for {command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let result = response.get("hookSpecificOutput").unwrap().clone();
    assert!(matches!(
        result.get("permissionDecision").and_then(|v| v.as_str()),
        Some("allow" | "ask" | "deny")
    ));
    result
}

fn with_exhausted_analysis(command: &str) -> String {
    format!(
        "{command}; diff {}ok{} /dev/null",
        "<(cat ".repeat(5),
        ")".repeat(5)
    )
}

fn assert_container_denied(target: &str) {
    for memory_enabled in [true, false] {
        let dir = test_project(memory_enabled);
        // Exercise the exact tilde spelling plus existing HOME expansion.
        for target in [target.to_string(), target.replacen('~', "$HOME", 1)] {
            let plain = format!("rm -rf {target}");
            for command in [plain.clone(), with_exhausted_analysis(&plain)] {
                let analysis = analyze_command(&command);
                assert_eq!(
                    analysis.status,
                    if command == plain {
                        AnalysisStatus::Complete
                    } else {
                        AnalysisStatus::BudgetExhausted
                    }
                );
                assert!(analysis
                    .paths
                    .iter()
                    .any(|path| railguard::memory::guard::is_memory_container_root(path)));
                let output = hook_output(&dir, &command);
                assert_eq!(
                    output["permissionDecision"], "deny",
                    "memory_enabled={memory_enabled}, command={command}, output={output}"
                );
                assert_eq!(
                    output["permissionDecisionReason"],
                    "⛔ Railguard: Memory Safety: deleting ~/.claude or ~/.claude/projects is blocked."
                );
            }
        }
    }
}

#[test]
fn exhausted_delete_of_projects_root_stays_denied() {
    assert_container_denied("~/.claude/projects");
}

#[test]
fn exhausted_delete_of_claude_root_stays_denied() {
    assert_container_denied("~/.claude");
}

#[test]
fn exhausted_memory_delete_does_not_reach_snapshot_approval() {
    let dir = test_project(true);
    // /tmp operands are intentionally ignored by path extraction; use a
    // disposable in-worktree fixture, never the user's real memory files.
    let fixture = tempfile::Builder::new()
        .prefix(".railguard-memory-priority-")
        .tempdir_in(std::env::current_dir().unwrap())
        .unwrap();
    let memory_dir = fixture.path().join(".claude/projects/test-project/memory");
    std::fs::create_dir_all(&memory_dir).unwrap();
    let memory_file = memory_dir.join("note.md");
    std::fs::write(&memory_file, "test memory\n").unwrap();
    let command = format!("rm -rf {}", memory_dir.display());
    assert!(analyze_command(&command)
        .paths
        .iter()
        .any(|path| railguard::memory::guard::is_memory_path(path)));

    let output = hook_output(&dir, &with_exhausted_analysis(&command));
    assert_eq!(output["permissionDecision"], "ask");
    assert!(output["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("executable command analysis budget exhausted"));
    assert!(!dir.path().join(".railguard/snapshots").exists());

    // Non-exhausted individual memory deletions still reach the old flow.
    let output = hook_output(&dir, &command);
    assert_eq!(output["permissionDecision"], "ask");
    assert!(output["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("memory guard requires approval"));
    assert!(dir.path().join(".railguard/snapshots").exists());
    assert_eq!(
        std::fs::read_to_string(memory_file).unwrap(),
        "test memory\n"
    );
}
