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
    let dir = create_test_dir();
    let cwd = dir.path().to_str().unwrap();
    let input = serde_json::json!({
        "session_id": unique_session_id(),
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

    assert_eq!(
        output.status.code(),
        Some(0),
        "hook must decide, not crash, on: {command}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if stdout.contains("\"deny\"") {
        "deny".to_string()
    } else if stdout.contains("\"ask\"") {
        "ask".to_string()
    } else {
        "allow".to_string()
    }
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

#[test]
fn malformed_process_substitution_still_decides() {
    // An unterminated substitution must not crash the hook: an exit without a
    // decision means the tool call is never adjudicated. `decision_for` asserts
    // the exit status, so reaching the comparison at all is the point.
    assert_ne!(decision_for(&format!("diff <({OBFUSCATED}")), "");
    assert_ne!(decision_for("diff <(foo\\"), "");
}
