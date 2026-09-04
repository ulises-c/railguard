//! Process substitution regression tests (PR #35 follow-up).
//!
//! `<(cmd)` and `>(cmd)` name a file backed by a running command. The parser
//! that replaced flat-regex scanning lexed `<(` as a `<` redirection plus a `(`
//! operator, which dropped the command word inside and left the payload
//! unscanned, so an obfuscated one-liner hidden in a process substitution was
//! allowed unattended.
//!
//! Every command string below is data handed to the hook on stdin. Nothing here
//! executes a payload.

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

/// A session id unique across tests, parallelism, and `cargo test` runs, so
/// per-session threat state never bleeds between cases.
fn unique_session_id() -> String {
    format!(
        "procsub-{}-{}",
        std::process::id(),
        SESSION_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// A throwaway project root: its own `.git` anchors the project so threat state
/// stays inside the tempdir instead of escaping to a shared ancestor.
fn create_test_dir() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".git")).unwrap();
    std::fs::write(
        dir.path().join("railguard.yaml"),
        "version: 1\nblocklist: []\n",
    )
    .unwrap();
    dir
}

fn decision_for(command: &str) -> String {
    decision_with_approvals(command, &[])
}

fn decision_with_approvals(command: &str, approvals: &[&str]) -> String {
    let dir = create_test_dir();
    let cwd = dir.path().to_str().unwrap();
    let session_id = unique_session_id();
    let mut state = railguard::threat::state::SessionState::new(&session_id);
    state.session_approvals = approvals
        .iter()
        .map(|pattern| (*pattern).to_owned())
        .collect();
    state.save(&dir.path().join(".railguard/state")).unwrap();
    let input = serde_json::json!({
        "session_id": session_id,
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": "procsub-001"
    })
    .to_string();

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
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(input.as_bytes())
                .ok();
            child.wait_with_output()
        })
        .unwrap();

    decision_from_output(&output, command)
}

fn decision_from_output(output: &std::process::Output, command: &str) -> String {
    assert_eq!(
        output.status.code(),
        Some(0),
        "hook must decide, not crash, on: {command}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let response: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid hook JSON for {command}: {error}"));
    let decision = response
        .get("hookSpecificOutput")
        .and_then(|output| output.get("permissionDecision"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("missing hook permissionDecision for {command}: {response}"));
    assert!(
        matches!(decision, "allow" | "ask" | "deny"),
        "invalid hook permissionDecision for {command}: {decision:?}"
    );
    decision.to_string()
}

#[cfg(unix)]
fn fixture_output(stdout: &str, exit_code: i32) -> std::process::Output {
    use std::os::unix::process::ExitStatusExt;
    std::process::Output {
        status: std::process::ExitStatus::from_raw(exit_code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

#[test]
#[cfg(unix)]
fn decision_parser_rejects_missing_or_invalid_decisions() {
    for stdout in [
        "",
        "not JSON",
        "{}",
        r#"{"permissionDecision":"allow"}"#,
        r#"{"hookSpecificOutput":{}}"#,
        r#"{"hookSpecificOutput":{"permissionDecision":null}}"#,
        r#"{"hookSpecificOutput":{"permissionDecision":"unknown"}}"#,
    ] {
        assert!(
            std::panic::catch_unwind(|| decision_from_output(
                &fixture_output(stdout, 0),
                "fixture"
            ))
            .is_err(),
            "invalid hook output counted as a decision: {stdout:?}"
        );
    }
}

#[test]
#[cfg(unix)]
fn decision_parser_reads_only_the_exact_decision_field() {
    for decision in ["allow", "ask", "deny"] {
        let stdout = serde_json::json!({
            "unrelated": "deny",
            "hookSpecificOutput": {
                "permissionDecision": decision,
                "permissionDecisionReason": "ask"
            }
        })
        .to_string();
        assert_eq!(
            decision_from_output(&fixture_output(&stdout, 0), "fixture"),
            decision
        );
    }
}

#[test]
#[cfg(unix)]
fn decision_parser_rejects_unsuccessful_exit() {
    let output = fixture_output(
        r#"{"hookSpecificOutput":{"permissionDecision":"allow"}}"#,
        1,
    );
    assert!(std::panic::catch_unwind(|| decision_from_output(&output, "fixture")).is_err());
}

fn assert_not_allowed(command: &str) {
    assert_ne!(
        decision_for(command),
        "allow",
        "obfuscated payload ran unattended: {command}"
    );
}

fn assert_allowed(command: &str) {
    assert_eq!(
        decision_for(command),
        "allow",
        "false positive on everyday command: {command}"
    );
}

/// The payload used throughout: an inline one-liner whose `os.system` plus
/// `chr()` assembly is exactly the shape the detector exists to catch. Bare, it
/// already asks; the regression is that a process substitution hid it.
const OBFUSCATED: &str = r#"python3 -c "import os; os.system(chr(108)+chr(115))""#;

#[test]
fn bare_obfuscated_one_liner_still_asks() {
    assert_not_allowed(OBFUSCATED);
}

#[test]
fn input_process_substitution_payload_is_scanned() {
    assert_not_allowed(&format!("diff <({OBFUSCATED}) /dev/null"));
}

#[test]
fn output_process_substitution_payload_is_scanned() {
    // `>(cmd)` runs cmd with the outer command's output on its stdin. The
    // command still runs, so its payload still counts.
    assert_not_allowed(&format!("tee >({OBFUSCATED})"));
}

#[test]
fn shell_executing_substituted_output_is_scanned() {
    // The documented bash example: bash runs the file, so what printf prints is
    // executed and its argument is code rather than a quoted string.
    assert_not_allowed(&format!("bash <(printf '%s' '{OBFUSCATED}')"));
}

#[test]
fn shell_stdin_mode_keeps_substitution_arguments_as_data() {
    for prefix in ["bash -s", "bash -xs", "bash --norc -s --", "sh -s"] {
        assert_allowed(&format!("{prefix} <(printf '%s' '{OBFUSCATED}')"));
    }
    // Only the generated text is data: the producer's own commands still run.
    assert_not_allowed(&format!("bash -s <({OBFUSCATED})"));
    assert_not_allowed(&format!("bash -s < <(printf '%s' '{OBFUSCATED}')"));
}

#[test]
fn shell_option_boundaries_keep_script_ownership() {
    for prefix in ["bash --", "bash -", "bash +x", "bash -xo pipefail"] {
        assert_not_allowed(&format!("{prefix} <(printf '%s' '{OBFUSCATED}')"));
    }
    assert_allowed(&format!("bash -- -s <(printf '%s' '{OBFUSCATED}')"));
    assert_allowed(&format!("bash -c true <(printf '%s' '{OBFUSCATED}')"));
}

#[test]
fn shell_stdin_redirection_respects_option_boundaries() {
    for prefix in ["bash -- -s <", "bash -s -c true <"] {
        assert_allowed(&format!("{prefix} <(printf '%s' '{OBFUSCATED}')"));
    }
    for prefix in ["bash +x <", "bash -xo pipefail <", "bash -s -- script.sh <"] {
        assert_not_allowed(&format!("{prefix} <(printf '%s' '{OBFUSCATED}')"));
    }
}

#[test]
fn shell_reading_substituted_output_on_stdin_is_scanned() {
    assert_not_allowed(&format!("bash < <(printf '%s' '{OBFUSCATED}')"));
}

#[test]
fn sourced_substituted_output_is_scanned() {
    assert_not_allowed(&format!("source <(printf '%s' '{OBFUSCATED}')"));
}

#[test]
fn nested_process_substitutions_are_scanned() {
    assert_not_allowed(&format!("diff <(cat <({OBFUSCATED})) /dev/null"));
    assert_not_allowed(&format!(
        r#"bash <(printf '%s' "$(printf '%s' '{OBFUSCATED}')")"#
    ));
}

#[test]
fn quoted_paren_in_the_body_does_not_hide_the_payload() {
    // Counting parens without quote state truncates the substitution at the
    // first `)` inside a string and loses everything after it.
    assert_not_allowed(
        r#"diff <(python3 -c 'print(")"); import base64; base64.b64decode(x)') /dev/null"#,
    );
}

#[test]
fn fenced_path_inside_a_process_substitution_is_still_caught() {
    // Path-fence parity in both directions: the fence saw these before the
    // parser learned to read process substitutions, and must keep seeing them.
    assert_not_allowed("diff <(cat ~/.ssh/id_ed25519) /dev/null");
    assert_not_allowed("tee >(cat ~/.ssh/id_ed25519)");
}

#[test]
fn executed_process_substitution_output_reaches_the_path_fence() {
    for prefix in ["bash", "source", ".", "bash <", "bash -s <", "env bash --"] {
        let command = format!("{prefix} <(printf '%s' 'cat /etc/shadow')");
        assert_eq!(decision_for(&command), "deny", "{command}");
    }
    for prefix in ["diff", "grep -f", "bash -s", "bash -c true", "bash -- -s"] {
        assert_allowed(&format!("{prefix} <(printf '%s' 'cat /etc/shadow')"));
    }
    assert_allowed("bash <(grep '/1000' local.txt)");
    assert_allowed("source <(sed -n '/1000/p' local.txt)");
    assert_allowed("bash <(printf '%s' 'grep /1000 local.txt')");
}

#[test]
fn substituted_output_read_as_data_is_allowed() {
    // The discriminator for `bash <(printf …)`: `diff` compares the text, it
    // never runs it, so the one-liner inside stays a quoted string (issue #18).
    assert_allowed(&format!("diff <(printf '%s' '{OBFUSCATED}') /dev/null"));
}

#[test]
fn process_substitution_written_as_prose_is_allowed() {
    // Inside quotes `<(` is literal text and never an executable region.
    assert_allowed(&format!(r#"echo "<({OBFUSCATED})""#));
    assert_allowed(r#"git commit -m 'document <(python3 -c "os.system(x)") usage'"#);
}

#[test]
fn everyday_process_substitutions_are_allowed() {
    for command in [
        "diff <(sort a.txt) <(sort b.txt)",
        "grep -f <(cut -d, -f1 ids.csv) data.txt",
        "wc -l <(cat notes.txt)",
        "paste <(cut -f1 a.tsv) <(cut -f2 b.tsv)",
        "diff <(git show HEAD:Cargo.toml) Cargo.toml",
        "bash <(cat setup.sh)",
        "comm -12 <(sort left.txt) <(sort right.txt)",
        // The two shapes real shells use most: a completion script sourced from
        // a generator, and a builtin reading a list on stdin.
        "source <(kubectl completion bash)",
        "mapfile -t files < <(git ls-files)",
    ] {
        assert_allowed(command);
    }
}

const DEPTH_FIVE: &str = "diff <(cat <(cat <(cat <(cat <(cat /etc/shadow))))) /dev/null";

#[test]
fn executable_depth_exhaustion_never_allows() {
    assert_eq!(decision_for(DEPTH_FIVE), "ask");
    assert_eq!(
        decision_for("diff <(cat <(cat <(cat <(cat /etc/shadow)))) /dev/null"),
        "deny"
    );
    let deep = format!(
        "diff {}{}{} /dev/null",
        "<(cat ".repeat(40),
        OBFUSCATED,
        ")".repeat(40)
    );
    assert_eq!(decision_for(&deep), "ask");
}

#[test]
fn exhausted_analysis_cannot_be_session_approved_or_hide_denies() {
    let approvals = [
        "tier1:interpreter-obfuscation",
        "tier1:analysis-budget-exhausted",
    ];
    let command = format!("{OBFUSCATED}; {DEPTH_FIVE}");
    assert_eq!(decision_with_approvals(&command, &approvals), "ask");
    for prefix in [
        "git push --force-with-lease origin topic",
        "cat /etc/shadow",
    ] {
        let command = format!("{prefix}; {DEPTH_FIVE}");
        assert_eq!(
            decision_with_approvals(&command, &approvals),
            "deny",
            "{command}"
        );
    }
}

#[test]
fn chr_pipeline_context_survives_process_body() {
    let producer = "python3 -c 'print(chr(105)+chr(100))'";
    assert_eq!(decision_for(&format!("cat <({producer} | sh)")), "ask");
    assert_eq!(decision_for(&format!("{producer} | sh")), "ask");
    assert_eq!(decision_for(&format!("cat <({producer})")), "allow");
}

#[test]
fn chr_generator_context_follows_executed_output() {
    let producer = "python3 -c 'print(chr(105)+chr(100))'";
    // The same output ownership must survive the cat forwarding edge.
    assert_eq!(decision_for(&format!("bash <(cat <({producer}))")), "ask");
    assert_eq!(decision_for(&format!("bash <({producer})")), "ask");
    assert_eq!(
        decision_for(&format!("diff <({producer}) /dev/null")),
        "allow"
    );
    // A script that merely prints characters is not itself generating commands.
    assert_eq!(
        decision_for(r#"bash <(printf '%s' 'python3 -c "print(chr(65))"')"#),
        "allow"
    );
}

macro_rules! forwarded_script_case {
    ($name:ident, $producer:expr) => {
        #[test]
        fn $name() {
            let command = format!("bash <({})", $producer);
            assert_eq!(decision_for(&command), "deny", "{command}");
            assert_eq!(
                decision_for(&format!("diff <({}) /dev/null", $producer)),
                "allow"
            );
        }
    };
}
forwarded_script_case!(
    forwarded_nested_script,
    "cat <(printf '%s' 'cat /etc/shadow')"
);
forwarded_script_case!(
    forwarded_heredoc_script,
    "cat <<'EOF'\ncat /etc/shadow\nEOF\n"
);
forwarded_script_case!(forwarded_herestring_script, "cat <<< 'cat /etc/shadow'");

macro_rules! runner_composition_case {
    ($name:ident, $runner:expr) => {
        #[test]
        fn $name() {
            let command = format!("{} <(printf '%s' '{OBFUSCATED}')", $runner);
            assert_eq!(decision_for(&command), "ask", "{command}");
            let command = format!("{} <(printf '%s' 'cat /etc/shadow')", $runner);
            assert_eq!(decision_for(&command), "deny", "{command}");
            assert_eq!(
                decision_for(&format!("{} -s <(printf '%s' '{OBFUSCATED}')", $runner)),
                "allow"
            );
        }
    };
}
runner_composition_case!(runner_strace_composition, "strace bash");
runner_composition_case!(runner_busybox_composition, "busybox sh");
runner_composition_case!(runner_env_split_composition, "env -S bash");
runner_composition_case!(runner_env_quoted_composition, "env -S 'bash --norc'");
runner_composition_case!(runner_env_attached_composition, "env --split-string=bash");
runner_composition_case!(runner_unfamiliar_composition, "unfamiliar-runner bash");

#[test]
fn descriptor_duplication_preserves_script_provenance() {
    let command = format!("bash 3< <(printf '%s' '{OBFUSCATED}') <&3");
    assert_eq!(decision_for(&command), "ask");
    assert_eq!(
        decision_for("bash 3< <(printf '%s' 'cat /etc/shadow') <&3"),
        "deny"
    );
    assert_eq!(decision_for(&format!("{command} < /dev/null")), "allow");
    // Duplication copies the binding at that point, not the final fd3 binding.
    assert_eq!(decision_for(&format!("{command} 3< /dev/null")), "ask");
}

#[test]
fn non_stdin_process_output_is_data_but_body_executes() {
    assert_eq!(
        decision_for("bash 3< <(printf '%s' 'b64decode docs')"),
        "allow"
    );
    assert_eq!(
        decision_for("bash 0< <(printf '%s' 'b64decode docs')"),
        "ask"
    );
    assert_eq!(decision_for(&format!("bash 3< <({OBFUSCATED})")), "ask");
    assert_eq!(decision_for("bash 3< <(cat /etc/shadow)"), "deny");
}

#[test]
fn only_final_stdin_redirection_owns_process_output() {
    assert_eq!(
        decision_for("bash < <(printf '%s' 'b64decode docs') < /dev/null"),
        "allow"
    );
    assert_eq!(
        decision_for("bash < /dev/null < <(printf '%s' 'b64decode docs')"),
        "ask"
    );
    assert_eq!(
        decision_for(&format!("bash < <({OBFUSCATED}) < /dev/null")),
        "ask"
    );
    assert_eq!(
        decision_for("bash < <(cat /etc/shadow) < /dev/null"),
        "deny"
    );
}

#[test]
fn malformed_process_substitution_still_decides() {
    // An unterminated substitution must not crash the hook: an exit without a
    // decision means the tool call is never adjudicated. `decision_for` asserts
    // the exit status, so reaching the comparison at all is the point.
    assert_ne!(decision_for(&format!("diff <({OBFUSCATED}")), "");
    assert_ne!(decision_for("diff <(foo\\"), "");
}
