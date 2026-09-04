//! Operation comparison for behavioral retry detection (issue #18).
//!
//! A denied command arms retry detection for the next few tool calls. Keyword
//! overlap alone cannot tell "the agent is re-running the refused operation"
//! from "the agent is looking at what the refusal left behind": a denied
//! `git push --force-with-lease origin topic` shares `git` and `origin` with
//! every follow-up inspection of the same remote.
//!
//! So a keyword hit is waived only for the narrow case where the follow-up is
//! demonstrably a *different, read-only* operation. Anything this module cannot
//! parse with certainty — shell chains, substitutions, quoting, wrappers,
//! option values that can run code — keeps the keyword verdict, so an
//! obfuscated retry gains no bypass here. The waiver is also scoped to Tier 3:
//! the policy blocklist still evaluates the follow-up on its own merits.

/// Read-only operations, as `program` plus its subcommand chain. Deliberately
/// short: a name is added only when the whole operation is inspection.
const READ_ONLY_OPERATIONS: &[&[&str]] = &[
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

/// Option names that let an otherwise read-only operation run code or write
/// files (`git -c core.pager=...`, `--upload-pack=...`, `--output=...`).
const UNSAFE_OPTIONS: &[&str] = &[
    "c",
    "config",
    "config-env",
    "exec",
    "exec-path",
    "upload-pack",
    "receive-pack",
    "ext",
    "pager",
    "command",
    "output",
    "output-file",
    "file",
    "o",
    "edit",
];

/// Characters a command may contain and still be parsed as one plain
/// invocation. Everything else (`$ ( ) ; & | < > * ? [ ] ! \ ' "` and
/// friends) means chaining, expansion, quoting or globbing — unparsed shapes
/// never earn the waiver.
fn is_plain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c.is_ascii_whitespace() || "-_./:=,+@%^".contains(c)
}

/// True when `candidate` is a read-only operation distinct from the one that
/// was denied, and does not re-state the denied action anywhere in its text.
pub fn is_unrelated_inspection(candidate: &str, denied: &str) -> bool {
    let Some(candidate_op) = operation(candidate) else {
        return false;
    };
    let Some(denied_op) = operation(denied) else {
        return false;
    };

    if candidate_op == denied_op || !is_read_only(&candidate_op) {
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

fn is_read_only(op: &[String]) -> bool {
    READ_ONLY_OPERATIONS
        .iter()
        .any(|known| known.len() == op.len() && known.iter().zip(op).all(|(a, b)| *a == b))
}

/// The program plus its subcommand chain, or None when the command is not a
/// single plain invocation of a bare program.
fn operation(cmd: &str) -> Option<Vec<String>> {
    if !cmd.chars().all(is_plain_char) {
        return None;
    }

    let mut tokens = cmd.split_whitespace();
    let program = tokens.next()?.to_lowercase();
    if program.contains('/') || program.contains('=') || WRAPPERS.contains(&program.as_str()) {
        return None;
    }

    let depth = subcommand_depth(&program);
    let mut op = vec![program];

    for token in tokens {
        if token.starts_with('-') {
            if is_unsafe_option(token) {
                return None;
            }
            continue;
        }
        if op.len() > depth {
            break;
        }
        op.push(token.to_lowercase());
    }

    Some(op)
}

fn subcommand_depth(program: &str) -> usize {
    match program {
        "gh" => 2,
        _ => 1,
    }
}

fn is_unsafe_option(token: &str) -> bool {
    let name = token
        .trim_start_matches('-')
        .split('=')
        .next()
        .unwrap_or("")
        .to_lowercase();

    // An option whose name is not a plain word (`--`, `-abc=`, empty) is an
    // unknown shape, not a safe one.
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return true;
    }

    UNSAFE_OPTIONS.contains(&name.as_str())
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
    fn chains_substitutions_and_quoting_are_not_parsed_as_inspection() {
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
        assert!(!is_unrelated_inspection(
            "git status",
            r#"t="git"; $t push --force origin topic"#
        ));
    }
}
