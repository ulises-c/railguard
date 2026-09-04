//! Direct library regressions. Command text is never executed.
use railguard::block::evasion;
use std::time::{Duration, Instant};

#[test]
fn sibling_ownership_lookup_is_linear() {
    evasion::is_interpreter_obfuscation("bash <(printf keyword)");
    for n in [32_000, 64_000] {
        let command = "bash <(printf keyword); ".repeat(n);
        let start = Instant::now();
        assert!(!evasion::is_interpreter_obfuscation(&command));
        let elapsed = start.elapsed();
        eprintln!(
            "ownership n={n} bytes={} elapsed={elapsed:?}",
            command.len()
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "ownership budget: {elapsed:?}"
        );
    }
}
