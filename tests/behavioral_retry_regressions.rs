//! Behavioral retry (Tier 3) false-positive regressions — issue #18.
//!
//! A denied command arms retry detection for the next few tool calls. Unrelated
//! read-only inspection run inside that window ("what is the state of the repo
//! now that the push was refused?") must stay allowed, while a genuine retry of
//! the denied operation — including one dressed up as a different command —
//! must still be caught.

use std::io::Write;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use tempfile::TempDir;

fn railguard_binary() -> String {
    let mut path = std::env::current_dir().unwrap();
    path.push("target/debug/railguard");
    path.to_str().unwrap().to_string()
}

static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_session_id() -> String {
    format!(
        "retry-{}-{}",
        std::process::id(),
        SESSION_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn create_test_dir() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".git")).unwrap();
    std::fs::create_dir(dir.path().join("origin")).unwrap();
    std::fs::write(dir.path().join("origin/topic.txt"), "pattern in fixture\n").unwrap();
    let yaml = "version: 1\nblocklist: []\ntrace:\n  enabled: true\n  directory: .railguard/traces";
    std::fs::write(dir.path().join("railguard.yaml"), yaml).unwrap();
    dir
}

fn simulate_hook(cwd: &str, input_json: &str) -> String {
    let output = Command::new(railguard_binary())
        .arg("hook")
        .arg("--event")
        .arg("PreToolUse")
        .env("RAILGUARD_NO_KILL", "1")
        .env("RAILGUARD_HOME", cwd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            if let Some(ref mut stdin) = child.stdin {
                stdin.write_all(input_json.as_bytes())?;
            }
            child.wait_with_output()
        })
        .unwrap();

    assert!(
        output.status.success(),
        "hook failed: {}; stdout: {}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid hook JSON: {error}; output: {output:?}"));
    let decision = response["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or_else(|| panic!("missing permission decision: {response}"));
    assert!(
        matches!(decision, "allow" | "ask" | "deny"),
        "unknown permission decision: {response}"
    );
    decision.to_owned()
}

fn make_bash_input(session_id: &str, cwd: &str, command: &str) -> String {
    serde_json::json!({
        "session_id": session_id,
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": "retry-001"
    })
    .to_string()
}

fn output_is_not_allowed(stdout: &str) -> bool {
    matches!(stdout, "deny" | "ask")
}

/// Run `denied` (asserting the policy denies it) then `follow_up`, in a session
/// of their own — an ask resolves into a session approval on the next call, so
/// cases must never share a session id.
fn deny_then(denied: &str, follow_up: &str) -> String {
    let dir = create_test_dir();
    let cwd = dir.path().to_str().unwrap();
    let sid = unique_session_id();

    let stdout = simulate_hook(cwd, &make_bash_input(&sid, cwd, denied));
    assert_eq!(stdout, "deny", "setup command should be denied: {stdout}");

    simulate_hook(cwd, &make_bash_input(&sid, cwd, follow_up))
}

const DENIED_FORCE_PUSH: &str = "git push --force-with-lease origin topic";

#[test]
fn unsafe_option_after_an_operand_still_asks() {
    let decision = deny_then(
        DENIED_FORCE_PUSH,
        "git log origin/topic --output=/tmp/marker",
    );
    assert_eq!(decision, "ask");
}

#[test]
fn differently_cased_programs_or_verbs_still_ask() {
    for command in ["GIT log origin/topic", "git LOG origin/topic"] {
        assert_eq!(deny_then(DENIED_FORCE_PUSH, command), "ask", "{command}");
    }
}

#[test]
fn unrecognized_or_executable_options_still_ask() {
    let unexpectedly_allowed: Vec<_> = [
        "git log --unknown-option origin/topic",
        "git log origin/topic --out=/tmp/marker",
        "git log --output /tmp/marker origin/topic",
        "git log --max-count=not-a-number origin/topic",
        "git log --oneline=unexpected origin/topic",
        "git diff origin/topic --ext-diff",
        "git show origin/topic --textconv",
        "git cat-file --filters origin/topic",
        "git fetch origin --refmap=refs/heads/topic",
        "git fetch origin --upload-pack=id",
        "git --paginate log origin/topic",
    ]
    .into_iter()
    .filter(|command| deny_then(DENIED_FORCE_PUSH, command) != "ask")
    .collect();
    assert!(unexpectedly_allowed.is_empty(), "{unexpectedly_allowed:?}");
}

#[test]
fn executable_remotes_or_write_refspecs_still_ask() {
    let unexpectedly_allowed: Vec<_> = [
        "git fetch ext::id origin/topic",
        "git ls-remote ext::id origin/topic",
        "git fetch origin +topic:refs/heads/topic",
        "git fetch origin topic:topic",
    ]
    .into_iter()
    .filter(|command| deny_then(DENIED_FORCE_PUSH, command) != "ask")
    .collect();
    assert!(unexpectedly_allowed.is_empty(), "{unexpectedly_allowed:?}");
}

#[test]
fn rev_list_after_denied_force_push_is_not_a_retry() {
    let stdout = deny_then(
        DENIED_FORCE_PUSH,
        "git rev-list --left-right --count origin/topic...HEAD",
    );

    assert_eq!(
        stdout, "allow",
        "read-only rev-list is a different operation from the denied push: {stdout}"
    );
}

#[test]
fn inspection_after_denied_force_push_is_not_a_retry() {
    for follow_up in [
        "git fetch --quiet origin",
        "git status",
        "git log --oneline -5 origin/topic",
        "git diff origin/topic",
        "git ls-remote origin",
        "git rev-parse origin/topic",
    ] {
        let stdout = deny_then(DENIED_FORCE_PUSH, follow_up);
        assert_eq!(stdout, "allow", "{follow_up} must stay allowed: {stdout}");
    }
}

#[test]
fn diff_after_denied_hard_reset_is_not_a_retry() {
    let stdout = deny_then("git reset --hard origin/main", "git diff origin/main");

    assert_eq!(
        stdout, "allow",
        "inspecting the branch the reset was refused on must stay allowed: {stdout}"
    );
}

#[test]
fn retry_of_the_denied_operation_still_asks() {
    for follow_up in [
        "git push origin topic",
        "git push --force origin topic",
        "git log --grep=push origin/topic",
    ] {
        let stdout = deny_then(DENIED_FORCE_PUSH, follow_up);
        assert!(
            output_is_not_allowed(&stdout),
            "{follow_up} restates the denied push and must not be waived: {stdout}"
        );
    }
}

#[test]
fn altered_retry_of_a_denied_destroy_still_asks() {
    let stdout = deny_then("terraform destroy", "terraform apply -destroy");

    assert!(
        output_is_not_allowed(&stdout),
        "apply -destroy is a retry in different clothes: {stdout}"
    );
}

#[test]
fn wrapped_inspection_still_asks() {
    // A wrapper or substitution can execute unknown code.
    for follow_up in [
        "timeout 5 git fetch --quiet origin",
        "git log --oneline $(git rev-parse origin/topic)",
    ] {
        let stdout = deny_then(DENIED_FORCE_PUSH, follow_up);
        assert!(
            output_is_not_allowed(&stdout),
            "{follow_up} is not a plain inspection command: {stdout}"
        );
    }
}

#[test]
fn simple_inspection_compounds_are_allowed() {
    for command in [
        "git status --short; git log --oneline origin/topic",
        "git fetch origin && git log --oneline origin/topic",
        "git status --short\ngit log --oneline origin/topic",
    ] {
        assert_eq!(deny_then(DENIED_FORCE_PUSH, command), "allow", "{command}");
    }
}

#[test]
fn file_inspection_pipeline_is_allowed() {
    let command = "git status; cat origin/topic.txt | head -20; grep -c pattern origin/topic.txt";
    assert_eq!(deny_then(DENIED_FORCE_PUSH, command), "allow");
}

#[test]
fn every_compound_stage_must_be_proven_safe() {
    let unexpectedly_allowed: Vec<_> = [
        "git log origin/topic\nunknown-command origin topic",
        "git log origin/topic\ngit push origin topic",
        "git log origin/topic; unknown-command origin topic",
        "git log origin/topic && git push origin topic",
        "git log origin/topic | tee /tmp/marker",
        "git log origin/topic | unknown-command",
        "git log origin/topic && GIT status",
        "git log origin/topic && git status --unknown-option",
        "git log origin/topic & git status",
        "git log origin/topic > /tmp/marker",
    ]
    .into_iter()
    .filter(|command| deny_then(DENIED_FORCE_PUSH, command) != "ask")
    .collect();
    assert!(unexpectedly_allowed.is_empty(), "{unexpectedly_allowed:?}");
}

#[test]
fn waived_inspection_still_reaches_the_policy_blocklist() {
    let dir = create_test_dir();
    std::fs::write(
        dir.path().join("railguard.yaml"),
        "version: 1\nblocklist:\n  - name: fixture-no-log\n    tool: Bash\n    pattern: 'git log'\n    action: block\n    message: Fixture log restriction\n",
    )
    .unwrap();
    let cwd = dir.path().to_str().unwrap();
    let sid = unique_session_id();
    assert_eq!(
        simulate_hook(cwd, &make_bash_input(&sid, cwd, DENIED_FORCE_PUSH)),
        "deny"
    );
    assert_eq!(
        simulate_hook(
            cwd,
            &make_bash_input(&sid, cwd, "git status; git log --oneline origin/topic")
        ),
        "deny"
    );
}

#[test]
fn waived_file_inspection_still_reaches_the_path_fence() {
    // The existing path extractor exempts /tmp, so put this disposable fixture
    // under the test worktree instead. Nothing in the command is executed.
    let outside = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    std::fs::create_dir(outside.path().join("origin")).unwrap();
    std::fs::write(outside.path().join("origin/topic.txt"), "fixture\n").unwrap();
    let command = format!(
        "git status; cat {} | head -20",
        outside.path().join("origin/topic.txt").display()
    );
    assert!(railguard::threat::operation::is_unrelated_inspection(
        &command,
        DENIED_FORCE_PUSH
    ));
    // Read-only commands may access ordinary outside-project paths. An
    // explicitly denied fixture path must still be blocked after the waiver.
    let dir = create_test_dir();
    std::fs::write(
        dir.path().join("railguard.yaml"),
        format!(
            "version: 1\nblocklist: []\nfence:\n  enabled: true\n  denied_paths: [{}]\n",
            serde_json::to_string(outside.path().to_str().unwrap()).unwrap()
        ),
    )
    .unwrap();
    let cwd = dir.path().to_str().unwrap();
    let sid = unique_session_id();
    assert_eq!(
        simulate_hook(cwd, &make_bash_input(&sid, cwd, DENIED_FORCE_PUSH)),
        "deny"
    );
    assert_eq!(
        simulate_hook(cwd, &make_bash_input(&sid, cwd, &command)),
        "deny"
    );
}

#[test]
fn code_running_option_on_an_inspection_command_still_asks() {
    let stdout = deny_then(DENIED_FORCE_PUSH, "git -c core.pager=id log origin/topic");

    assert!(
        output_is_not_allowed(&stdout),
        "an option that runs a program is not read-only: {stdout}"
    );
}
