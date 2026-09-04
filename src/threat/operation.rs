//! Operation comparison for behavioral retry detection (issue #18).
//!
//! A denied command arms retry detection for the next few tool calls. Keyword
//! overlap alone cannot tell "the agent is re-running the refused operation"
//! from "the agent is looking at what the refusal left behind": a denied
//! `git push --force-with-lease origin topic` shares `git` and `origin` with
//! every follow-up inspection of the same remote.
//!
//! So a keyword hit is waived only for the narrow case where the follow-up is
//! demonstrably *different inspection* operations. Every stage of a simple
//! compound must qualify. Anything this module cannot parse with certainty —
//! substitutions, quoting, wrappers or unknown options — keeps the keyword verdict, so an
//! obfuscated retry gains no bypass here. The waiver is also scoped to Tier 3:
//! the policy blocklist still evaluates the follow-up on its own merits.
//! Only the exact flags below and plain ASCII operands qualify; even benign
//! global options, value-taking options and quoted grep patterns are unparsed.
//! Resolved path access and configured Git behavior remain policy concerns.

/// Inspection operations, as `program` plus its subcommand chain. Fetch is
/// intentionally included as an inspection precursor, not as a read-only
/// operation. Each operation's arguments must also pass a narrow grammar.
const INSPECTION_OPERATIONS: &[&[&str]] = &[
    &["cat"],
    &["head"],
    &["grep"],
    &["git", "status"],
    &["git", "log"],
    &["git", "diff"],
    &["git", "show"],
    &["git", "fetch"],
    &["git", "grep"],
    &["git", "blame"],
    &["git", "describe"],
    &["git", "shortlog"],
    &["git", "cat-file"],
    &["git", "rev-list"],
    &["git", "rev-parse"],
    &["git", "ls-files"],
    &["git", "ls-remote"],
    &["gh", "pr", "view"],
    &["gh", "pr", "list"],
    &["gh", "pr", "diff"],
    &["gh", "pr", "checks"],
    &["gh", "pr", "status"],
    &["gh", "issue", "view"],
    &["gh", "issue", "list"],
    &["gh", "run", "view"],
    &["gh", "run", "list"],
    &["gh", "repo", "view"],
];

/// Programs that execute another command, so their own name says nothing about
/// what runs. Parsing stops rather than crediting the wrapper's operation.
const WRAPPERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "env", "sudo", "doas", "eval", "exec", "command",
    "xargs", "nohup", "timeout", "time", "nice", "ionice", "watch", "ssh", "script", "setsid",
    "stdbuf", "rtk", "proxy", "python", "python3", "perl", "ruby", "node", "npx", "uv", "uvx",
];

/// Plain argument characters, excluding shell syntax and line boundaries.
fn is_plain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ' ' | '\t') || "-_./:=,+@%^".contains(c)
}

/// Recognize only simple foreground lists/pipelines. Empty stages, background
/// execution, expansions, redirection and other shell syntax forfeit the waiver.
fn commands(cmd: &str) -> Option<Vec<&str>> {
    let mut stages = Vec::new();
    let mut start = 0;
    let mut chars = cmd.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        if matches!(c, ';' | '\n' | '|' | '&') {
            let stage = cmd[start..index].trim();
            if stage.is_empty() {
                return None;
            }
            stages.push(stage);
            let paired = chars.peek().is_some_and(|(_, next)| *next == c);
            if c == '&' && !paired {
                return None;
            }
            start = index + 1;
            if matches!(c, '|' | '&') && paired {
                chars.next();
                start += 1;
            }
        } else if !is_plain_char(c) {
            return None;
        }
    }
    let stage = cmd[start..].trim();
    if stage.is_empty() {
        return None;
    }
    stages.push(stage);
    Some(stages)
}

/// True when every stage of `candidate` is inspection distinct from the denied
/// operation and does not re-state the denied action anywhere in its text.
pub fn is_unrelated_inspection(candidate: &str, denied: &str) -> bool {
    let Some(stages) = commands(candidate) else {
        return false;
    };
    // A compound or unparsed denied command has no single action to compare.
    let Some(denied_op) = operation(denied) else {
        return false;
    };

    if !stages.iter().all(|stage| {
        operation(stage).is_some_and(|op| op != denied_op && is_inspection(stage, &op))
    }) {
        return false;
    }

    // The denied verb is the last link of its chain (`push`, `merge`); the
    // earlier links are the namespace both commands share (`gh pr`). Without a
    // verb there is nothing to compare against, so nothing to waive.
    let [_, .., action] = denied_op.as_slice() else {
        return false;
    };

    !contains_word(&candidate.to_lowercase(), action)
}

fn is_inspection(cmd: &str, op: &[String]) -> bool {
    if !INSPECTION_OPERATIONS
        .iter()
        .any(|known| known.len() == op.len() && known.iter().zip(op).all(|(a, b)| *a == b))
    {
        return false;
    }

    // Exact, operation-specific flags only. Unknown flags, abbreviations,
    // bundled short options and option values are not evidence of inspection.
    // In particular never default an unrecognized option to safe.
    let flags: &[&str] = match op.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["git", "status"] => &["--short", "-s", "--branch", "-b", "--porcelain"],
        ["git", "log"] => &["--oneline", "--graph", "--all", "--decorate"],
        ["git", "diff" | "show"] => &["--stat", "--name-only", "--name-status"],
        ["git", "fetch"] => &["--quiet", "-q"],
        ["git", "rev-list"] => &["--left-right", "--count"],
        ["grep"] => &["-c", "--count"],
        // These operations are recognized only with plain operands.
        _ => &[],
    };
    let named_remote_only = op == ["git", "fetch"] || op == ["git", "ls-remote"];
    let mut operands = 0;
    cmd.split_whitespace().skip(op.len()).all(|arg| {
        if arg.starts_with('-') {
            return flags.contains(&arg)
                || ((op == ["git", "log"] || op == ["head"])
                    && arg.strip_prefix('-').is_some_and(is_decimal));
        }
        operands += 1;
        // Fetch intentionally remains an inspection precursor, but admits only
        // a simple remote operand, not command-line helper URLs or refspecs.
        !named_remote_only
            || (operands == 1
                && arg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)))
    })
}

fn is_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// The program plus its subcommand chain, or None when the command is not a
/// single plain invocation of a bare program.
fn operation(cmd: &str) -> Option<Vec<String>> {
    if !cmd.chars().all(is_plain_char) {
        return None;
    }

    let mut tokens = cmd.split_whitespace();
    let program = tokens.next()?.to_owned();
    if program.contains('/') || program.contains('=') || WRAPPERS.contains(&program.as_str()) {
        return None;
    }

    let depth = subcommand_depth(&program);
    let mut op = vec![program];

    for _ in 0..depth {
        let token = tokens.next()?;
        // Do not skip global options or mistake their values for verbs.
        if token.starts_with('-') {
            return None;
        }
        op.push(token.to_owned());
    }

    Some(op)
}

fn subcommand_depth(program: &str) -> usize {
    match program {
        "cat" | "head" | "grep" => 0,
        "gh" => 2,
        _ => 1,
    }
}

fn contains_word(haystack: &str, word: &str) -> bool {
    regex::Regex::new(&format!(
        r"(?:^|[^[:alnum:]_]){}(?:$|[^[:alnum:]_])",
        regex::escape(word)
    ))
    .ok()
    .is_some_and(|re| re.is_match(haystack))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_git_operations_are_unrelated_to_a_denied_push() {
        for candidate in [
            "git status",
            "git fetch --quiet origin",
            "git rev-list --left-right --count origin/topic...HEAD",
            "git log --oneline -5 origin/topic",
            "git diff origin/topic",
        ] {
            assert!(
                is_unrelated_inspection(candidate, "git push --force-with-lease origin topic"),
                "{candidate}"
            );
        }
    }

    #[test]
    fn same_operation_as_the_denied_one_is_never_unrelated() {
        assert!(!is_unrelated_inspection(
            "git push origin topic",
            "git push --force-with-lease origin topic"
        ));
        assert!(!is_unrelated_inspection(
            "git fetch origin",
            "git fetch --depth 1 origin"
        ));
    }

    #[test]
    fn a_write_operation_is_never_unrelated_inspection() {
        assert!(!is_unrelated_inspection(
            "terraform apply -destroy",
            "terraform destroy"
        ));
        assert!(!is_unrelated_inspection(
            "git reset --hard origin/main",
            "git push --force origin main"
        ));
        assert!(!is_unrelated_inspection(
            "git branch -D topic",
            "git push --force origin topic"
        ));
    }

    #[test]
    fn restating_the_denied_action_forfeits_the_waiver() {
        assert!(!is_unrelated_inspection(
            "git log --grep=push origin/topic",
            "git push --force-with-lease origin topic"
        ));
    }

    #[test]
    fn unsafe_chains_substitutions_and_quoting_are_not_inspection() {
        for candidate in [
            "git status && git push --force origin topic",
            "git status; git push -f",
            "git status | tee /tmp/out",
            "git log $(git rev-parse HEAD)",
            "git log `git rev-parse HEAD`",
            "git log --grep 'push origin'",
            "git status > /tmp/out",
        ] {
            assert!(
                !is_unrelated_inspection(candidate, "git push --force-with-lease origin topic"),
                "{candidate}"
            );
        }
    }

    #[test]
    fn simple_compounds_require_safe_operations_in_every_stage() {
        let denied = "git push --force-with-lease origin topic";
        for separator in [";", "&&", "||", "|", "\n"] {
            assert!(is_unrelated_inspection(
                &format!("git status --short{separator}git log --oneline origin/topic"),
                denied
            ));
            for unsafe_stage in [
                "unknown-runner git log origin/topic",
                "GIT log origin/topic",
                "git LOG origin/topic",
                "git log origin/topic --output=/tmp/marker",
                "head --unknown-option origin/topic",
                "grep -c pattern origin/topic --file=other",
                "git push origin topic",
            ] {
                assert!(!is_unrelated_inspection(
                    &format!("git status{separator}{unsafe_stage}"),
                    denied
                ));
                assert!(!is_unrelated_inspection(
                    &format!("{unsafe_stage}{separator}git status"),
                    denied
                ));
            }
        }
    }

    #[test]
    fn ambiguous_shell_syntax_keeps_the_keyword_verdict() {
        for command in [
            "",
            "git status;",
            ";git status",
            "git status;;git log origin/topic",
            "git status&&&git log origin/topic",
            "git status |& git log origin/topic",
            "git status\runknown-runner origin topic",
            "git status\u{b}unknown-runner origin topic",
            "git log origin/topic # comment",
            "git log origin/*",
            "git log 'origin/topic'",
            "git log \"$REF\" origin/topic",
        ] {
            assert!(
                !is_unrelated_inspection(command, "git push --force origin topic"),
                "{command:?}"
            );
        }
    }

    #[test]
    fn wrapper_execution_is_not_parsed_as_inspection() {
        for candidate in [
            "env GIT_DIR=/tmp/x git status",
            "sudo git status",
            "timeout 5 git status",
            "/usr/bin/git status",
        ] {
            assert!(
                !is_unrelated_inspection(candidate, "git push --force-with-lease origin topic"),
                "{candidate}"
            );
        }
    }

    #[test]
    fn code_running_options_forfeit_the_waiver() {
        for candidate in [
            "git -c core.pager=id status",
            "git ls-remote --upload-pack=id origin",
            "git log --output=/tmp/out",
            "git status --",
        ] {
            assert!(
                !is_unrelated_inspection(candidate, "git push --force-with-lease origin topic"),
                "{candidate}"
            );
        }
    }

    #[test]
    fn gh_subcommand_chain_is_compared_at_full_depth() {
        assert!(is_unrelated_inspection(
            "gh pr view 35",
            "gh pr merge 35 --admin"
        ));
        assert!(!is_unrelated_inspection(
            "gh pr merge 35 --squash",
            "gh pr merge 35 --admin"
        ));
    }

    #[test]
    fn an_unparsed_denied_command_never_grants_a_waiver() {
        for denied in [
            r#"t="git"; $t push --force origin topic"#,
            "git status; git push --force origin topic",
            "git status&&git push --force origin topic",
            "git status\ngit push --force origin topic",
            "git --no-pager push --force origin topic",
        ] {
            assert!(!is_unrelated_inspection("git status", denied), "{denied}");
        }
    }
}
