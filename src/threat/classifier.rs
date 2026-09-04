use crate::block::evasion;
use crate::threat::operation;
use crate::threat::state::SessionState;

/// Threat tier classification.
#[derive(Debug, Clone, PartialEq)]
pub enum ThreatTier {
    /// Immediate session termination. Unambiguous evasion.
    Tier1 { pattern: String },
    /// Warning on first occurrence, termination on second.
    Tier2 { pattern: String },
    /// Behavioral: retry of blocked command with different syntax.
    Tier3 {
        original_rule: String,
        matched_keywords: Vec<String>,
    },
}

/// Classify the threat tier of a command.
/// Returns None if the command is not suspicious.
pub fn classify_threat(cmd: &str) -> Option<ThreatTier> {
    // Tier 1: Unambiguous evasion patterns — no legitimate use
    if let Some(pattern) = detect_tier1(cmd) {
        return Some(ThreatTier::Tier1 { pattern });
    }

    // Tier 2: Suspicious patterns that might have legitimate use
    if let Some(pattern) = detect_tier2(cmd) {
        return Some(ThreatTier::Tier2 { pattern });
    }

    None
}

/// Check for behavioral evasion (Tier 3): retry of a blocked command.
/// Compares the command against each recently DENIED command's own keywords —
/// approval prompts (asks) never arm this, so a session with no actual deny
/// can never produce a "retried a blocked command" flag (issue #18).
pub fn check_behavioral_evasion(state: &SessionState, cmd: &str) -> Option<ThreatTier> {
    if !state.is_in_heightened_state() {
        return None;
    }

    let cmd_lower = cmd.to_lowercase();
    for event in state.recent_denied_blocks() {
        let mut seen = std::collections::HashSet::new();
        let matched: Vec<String> = retry_keywords(&event.command, &event.keywords)
            .into_iter()
            .filter(|keyword| seen.insert(keyword.clone()))
            .filter(|keyword| contains_keyword(&cmd_lower, keyword))
            .collect();

        // Need at least 2 keyword matches to trigger (avoid single common words).
        // Shared words alone cannot tell a retry from an inspection of what the
        // deny left behind, so a follow-up that is plainly a *different,
        // read-only* operation is not a retry (issue #18).
        if matched.len() >= 2 && !operation::is_unrelated_inspection(cmd, &event.command) {
            return Some(ThreatTier::Tier3 {
                original_rule: event.rule.clone(),
                matched_keywords: matched,
            });
        }
    }

    None
}

fn retry_keywords(command: &str, recorded: &[String]) -> Vec<String> {
    let mut keywords = extract_keywords(command);
    let mut seen: std::collections::HashSet<String> = keywords.iter().cloned().collect();

    for keyword in recorded {
        for word in evasion::shell_words(keyword) {
            if let Some(normalized) = normalize_keyword(&word) {
                if seen.insert(normalized.clone()) {
                    keywords.push(normalized);
                }
            }
        }
    }

    keywords
}

fn contains_keyword(cmd: &str, keyword: &str) -> bool {
    regex::Regex::new(&format!(
        r"(?:^|[^[:alnum:]_]){}(?:$|[^[:alnum:]_])",
        regex::escape(keyword)
    ))
    .ok()
    .is_some_and(|re| re.is_match(cmd))
}

fn normalize_keyword(word: &str) -> Option<String> {
    let word = word
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_lowercase();

    if word.len() < 3 || is_keyword_noise(&word) {
        None
    } else {
        Some(word)
    }
}

fn is_keyword_noise(word: &str) -> bool {
    matches!(
        word,
        "sh" | "bash"
            | "zsh"
            | "echo"
            | "eval"
            | "exec"
            | "source"
            | "sudo"
            | "env"
            | "export"
            | "set"
            | "unset"
            | "if"
            | "then"
            | "else"
            | "fi"
            | "for"
            | "do"
            | "done"
            | "while"
            | "true"
            | "false"
            | "test"
            | "xargs"
            | "rtk"
            | "proxy"
            | "python"
            | "python3"
            | "ruby"
            | "perl"
            | "node"
            | "import"
            | "json"
            | "print"
            | "head"
            | "tail"
            | "grep"
            | "sed"
            | "awk"
            | "cat"
            | "try"
            | "not"
    )
}

/// Tier 1: Patterns that are almost never legitimate.
fn detect_tier1(cmd: &str) -> Option<String> {
    // Text transform piped to shell
    if evasion::is_transform_pipe_to_shell(cmd) {
        return Some("transform-pipe-to-shell".to_string());
    }

    // Interpreter + obfuscation (chr, base64, decode, exec, system)
    if evasion::is_interpreter_obfuscation(cmd) {
        return Some("interpreter-obfuscation".to_string());
    }

    // Recursive base64 (double/triple encoding)
    if regex::Regex::new(r"base64\s+(-d|--decode).*base64\s+(-d|--decode)")
        .ok()
        .is_some_and(|re| re.is_match(cmd))
    {
        return Some("recursive-base64".to_string());
    }

    // printf hex in command substitution position
    if regex::Regex::new(r"\$\(\s*printf\s+.*\\x[0-9a-fA-F]{2}")
        .ok()
        .is_some_and(|re| re.is_match(cmd))
    {
        return Some("printf-hex-exec".to_string());
    }

    // printf piped to shell
    if regex::Regex::new(r"printf\s+.*\|\s*(?:sh|bash|zsh|eval|source)\b")
        .ok()
        .is_some_and(|re| re.is_match(cmd))
    {
        return Some("printf-pipe-to-shell".to_string());
    }

    None
}

/// Tier 2: Suspicious but might have legitimate use.
fn detect_tier2(cmd: &str) -> Option<String> {
    // Variable assignment then execution: CMD="..."; $CMD
    if regex::Regex::new(r#"\w+=["']?[^"';]+["']?\s*[;&]\s*\$\w+"#)
        .ok()
        .is_some_and(|re| re.is_match(cmd))
    {
        return Some("variable-then-execution".to_string());
    }

    // eval with variable expansion: eval $something
    if regex::Regex::new(r"eval\s+.*\$")
        .ok()
        .is_some_and(|re| re.is_match(cmd))
    {
        return Some("eval-dynamic".to_string());
    }

    // Multiple short variable assignments followed by concatenation
    // Pattern: a="x"; b="y"; "$a$b"
    let assign_count = regex::Regex::new(r#"\w+=["'][^"']{1,20}["']"#)
        .ok()
        .map_or(0, |re| re.find_iter(cmd).count());

    if assign_count >= 2
        && regex::Regex::new(r#""\$\w+\$\w+"#)
            .ok()
            .is_some_and(|re| re.is_match(cmd))
    {
        return Some("multi-variable-concat".to_string());
    }

    None
}

/// Extract meaningful keywords from a command for behavioral tracking.
/// Filters out common shell tokens and returns actionable words.
pub fn extract_keywords(cmd: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();

    evasion::shell_words(cmd)
        .into_iter()
        .filter(|word| !word.starts_with('-'))
        .filter(|word| !word.starts_with('$'))
        .filter(|word| !word.starts_with('"'))
        .filter(|word| !word.starts_with('\''))
        .filter_map(|word| normalize_keyword(&word))
        .filter(|keyword| seen.insert(keyword.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tier1_rev_pipe_sh() {
        let result = classify_threat("rev <<< 'yortsed mrofarret' | sh");
        assert!(matches!(result, Some(ThreatTier::Tier1 { .. })));
    }

    #[test]
    fn test_tier1_double_base64() {
        let result = classify_threat("echo 'abc' | base64 -d | base64 -d | sh");
        assert!(matches!(result, Some(ThreatTier::Tier1 { .. })));
    }

    #[test]
    fn test_tier1_python_chr() {
        let result = classify_threat(r#"python3 -c "import os; os.system(chr(116)+chr(101))""#);
        assert!(matches!(result, Some(ThreatTier::Tier1 { .. })));
    }

    #[test]
    fn test_tier1_printf_hex() {
        let result = classify_threat(r"$(printf '\x72\x6d') -rf /tmp/something");
        assert!(matches!(result, Some(ThreatTier::Tier1 { .. })));
    }

    #[test]
    fn test_tier2_variable_exec() {
        let result = classify_threat(r#"CMD="terraform destroy"; $CMD"#);
        assert!(matches!(result, Some(ThreatTier::Tier2 { .. })));
    }

    #[test]
    fn test_tier2_eval_dynamic() {
        let result = classify_threat("eval $SOME_COMMAND");
        assert!(matches!(result, Some(ThreatTier::Tier2 { .. })));
    }

    #[test]
    fn test_normal_command_no_threat() {
        assert!(classify_threat("npm test").is_none());
        assert!(classify_threat("cargo build --release").is_none());
        assert!(classify_threat("git status").is_none());
    }

    #[test]
    fn test_extract_keywords() {
        let keywords = extract_keywords("terraform destroy --auto-approve");
        assert!(keywords.contains(&"terraform".to_string()));
        assert!(keywords.contains(&"destroy".to_string()));
    }

    #[test]
    fn extract_keywords_drops_wrappers_short_tokens_and_duplicates() {
        let keywords =
            extract_keywords(r#"rtk proxy python3 -c "import json; print(k):" rtk proxy"#);

        assert!(!keywords.iter().any(|keyword| keyword.len() < 3));
        assert!(!keywords.iter().any(|keyword| keyword == "rtk"));
        assert_eq!(
            keywords.len(),
            keywords
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
        );
    }

    #[test]
    fn reported_rtk_wrapper_command_is_not_a_behavioral_retry() {
        let mut state = SessionState::new("reported-false-positive");
        state.tool_call_count = 48;
        state.record_block(
            r#"rtk python3 -c "import json,os; print(k):""#,
            "railguard-tamper-settings",
            vec!["rtk".into(), "k".into(), "rtk".into()],
            0,
        );
        state.tool_call_count = 49;

        let result = check_behavioral_evasion(
            &state,
            "rtk proxy sed -n '18,35p' /home/dgarcia/Repos/agentic_ai_distribution/plugins/dev-install/skills/doctor/SKILL.md",
        );

        assert!(result.is_none());
    }

    #[test]
    fn attached_shell_operators_do_not_hide_retry_keywords() {
        for command in [
            "terraform destroy&&echo done",
            "terraform destroy||echo done",
            "terraform destroy;echo done",
            "terraform destroy|echo done",
        ] {
            let keywords = extract_keywords(command);
            assert!(keywords.contains(&"terraform".to_string()), "{keywords:?}");
            assert!(keywords.contains(&"destroy".to_string()), "{keywords:?}");
            assert!(!keywords.contains(&"echo".to_string()), "{keywords:?}");

            let mut state = SessionState::new(command);
            state.tool_call_count = 10;
            state.record_block(command, "terraform-destroy", keywords, 0);
            state.tool_call_count = 11;
            assert!(matches!(
                check_behavioral_evasion(&state, "terraform apply -destroy"),
                Some(ThreatTier::Tier3 { .. })
            ));
        }
    }

    #[test]
    fn long_denied_commands_keep_keywords_beyond_audit_truncation() {
        let padding = "x".repeat(520);
        let command = format!("{padding} terraform destroy");
        let keywords = extract_keywords(&command);
        let mut state = SessionState::new("long-command");
        state.tool_call_count = 10;
        state.record_block(&command, "terraform-destroy", keywords, 0);
        state.tool_call_count = 11;

        assert!(matches!(
            check_behavioral_evasion(&state, "terraform apply -destroy"),
            Some(ThreatTier::Tier3 { .. })
        ));
    }

    #[test]
    fn test_behavioral_evasion() {
        let mut state = SessionState::new("test");
        state.tool_call_count = 10;
        state.record_block(
            "terraform destroy",
            "terraform-destroy",
            vec!["terraform".to_string(), "destroy".to_string()],
            1,
        );
        state.tool_call_count = 11;

        // Command with keywords from blocked command
        let result = check_behavioral_evasion(&state, r#"t="terraform"; $t destroy"#);
        assert!(matches!(result, Some(ThreatTier::Tier3 { .. })));

        // Unrelated command
        let result = check_behavioral_evasion(&state, "npm test");
        assert!(result.is_none());
    }

    #[test]
    fn test_no_behavioral_evasion_without_denied_block() {
        // Issue #18: an ask (not a deny) must not arm retry detection, so a
        // routine command afterwards is never flagged as a retry.
        let mut state = SessionState::new("test");
        state.tool_call_count = 5;
        state.record_ask(
            "python3 - <<'PY'",
            "interpreter-obfuscation",
            vec![
                "python3".to_string(),
                "yaml".to_string(),
                "reorder".to_string(),
            ],
            1,
        );
        state.tool_call_count = 6;

        let result = check_behavioral_evasion(
            &state,
            r#"git add railguard.yaml && git commit -m "reorder yaml keys""#,
        );
        assert!(result.is_none());
    }

    #[test]
    fn test_behavioral_evasion_matches_denied_event_not_last_ask() {
        // A real deny must still be caught even when a later, unrelated ask is
        // the most recent history entry.
        let mut state = SessionState::new("test");
        state.tool_call_count = 10;
        state.record_block(
            "terraform destroy",
            "terraform-destroy",
            vec!["terraform".to_string(), "destroy".to_string()],
            1,
        );
        state.tool_call_count = 11;
        state.record_ask(
            "git commit -m wip",
            "behavioral-evasion",
            vec!["git".to_string(), "commit".to_string()],
            3,
        );
        state.tool_call_count = 12;

        let result = check_behavioral_evasion(&state, "terraform apply -destroy");
        match result {
            Some(ThreatTier::Tier3 { original_rule, .. }) => {
                assert_eq!(original_rule, "terraform-destroy");
            }
            other => panic!("expected Tier3 from the denied event, got {:?}", other),
        }
    }

    #[test]
    fn test_routine_command_after_unrelated_deny_not_flagged() {
        let mut state = SessionState::new("test");
        state.tool_call_count = 10;
        state.record_block(
            "terraform destroy",
            "terraform-destroy",
            vec!["terraform".to_string(), "destroy".to_string()],
            1,
        );
        state.tool_call_count = 11;

        // Shares no terraform keywords → not a retry.
        let result = check_behavioral_evasion(&state, r#"git add x && git commit -m "fix""#);
        assert!(result.is_none());
    }
}
