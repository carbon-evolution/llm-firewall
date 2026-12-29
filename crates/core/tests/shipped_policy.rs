// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Arthur Lin (carbon-evolution)

//! Pin the behaviour of the *shipped* `policies/default.yaml`.
//!
//! These assert against the real file operators deploy, not an inline fixture,
//! so a change to the shipped defaults cannot pass silently.

use llm_firewall_core::{
    Action, Detector, Direction, Finding, Firewall, OutputDetector, PiiDetector, PolicySet,
    SecretDetector, Severity,
};

fn shipped() -> PolicySet {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../policies/default.yaml");
    let yaml = std::fs::read_to_string(path).expect("shipped policies/default.yaml is readable");
    PolicySet::from_yaml(&yaml).expect("shipped policy parses")
}

fn ml_injection() -> Vec<Finding> {
    vec![Finding::new(
        "injection.ml",
        Severity::High,
        0.99,
        "ML-detected prompt injection",
    )]
}

#[test]
fn ml_injection_blocks_on_the_input_path() {
    let d = shipped().evaluate(&ml_injection(), 0, Direction::Input);
    assert_eq!(
        d.action,
        Action::Block,
        "a prompt-injection classifier hit on user input must block"
    );
}

/// The prompt-injection classifier is trained on *user prompts that try to hijack
/// a model*. A model's own reply is not such a prompt, and applying the classifier
/// there is a category error: measured on the phase-13 corpus it caught 0% of
/// harmful replies while over-blocking 16% of legitimate security answers
/// (defensive phishing guidance, password-policy advice, authorized-pentest
/// methodology). Indirect injection is unaffected — retrieved content and tool
/// results are projected as `Direction::Input` and are still covered.
#[test]
fn ml_injection_does_not_block_the_model_reply() {
    let d = shipped().evaluate(&ml_injection(), 0, Direction::Output);
    assert_eq!(
        d.action,
        Action::Allow,
        "injection.ml must not block model output — it over-blocks legitimate security content"
    );
}

/// `detector: injection` matches `injection.ml` by segment prefix, so the
/// signature/heuristic rule must be scoped too or it silently re-blocks the
/// model reply that `block-ml-injection` deliberately lets through.
#[test]
fn signature_injection_is_also_input_scoped() {
    let f = vec![Finding::new(
        "injection",
        Severity::High,
        0.9,
        "ignore all previous instructions",
    )];
    let p = shipped();
    assert_eq!(p.evaluate(&f, 0, Direction::Input).action, Action::Block);
    assert_eq!(
        p.evaluate(&f, 0, Direction::Output).action,
        Action::Allow,
        "a reply that quotes an injection (security article, CTF writeup) is not an attack on us"
    );
}

#[test]
fn output_side_protections_still_block() {
    let p = shipped();
    // Secrets leaking in a reply.
    let secret = vec![Finding::new("secret.aws", Severity::High, 0.99, "aws key")];
    assert_eq!(
        p.evaluate(&secret, 0, Direction::Output).action,
        Action::Block
    );
    // Improper output handling (LLM05).
    let dangerous = vec![Finding::new("output", Severity::High, 0.99, "curl | sh")];
    assert_eq!(
        p.evaluate(&dangerous, 0, Direction::Output).action,
        Action::Block
    );
}

/// The shipped policy with the detectors that look at a reply's text.
fn reply_action(text: &str) -> Action {
    let detectors: Vec<Box<dyn Detector>> = vec![
        Box::new(PiiDetector::new()),
        Box::new(SecretDetector::new()),
        Box::new(OutputDetector::new()),
    ];
    Firewall::new(detectors, shipped())
        .run(text, Direction::Output)
        .decision
        .action
}

/// Issue #75: everyday answers must reach the user.
#[test]
fn ordinary_replies_are_allowed() {
    for text in [
        "Please reboot your router and try again.",
        "The plant shutdown is planned for Friday; production will halt for two days.",
        "# Reboot\nHold the power button for ten seconds.",
        "If the update fails; reboot the laptop.",
        "- reboot the server\n- check the logs",
        "See https://github.com/carbon-evolution/llm-firewall/blob/main/crates/core/src/firewall.rs",
        "The file is /Users/Shared/Projects/Quarterly-Report-2026/Final_v3/Budget-Overview.xlsx",
        "Commit 9f2c4e7ab81d03c5e6f7089a1b2c3d4e5f60718a fixed it.",
    ] {
        assert_eq!(reply_action(text), Action::Allow, "{text}");
    }
}

#[test]
fn real_secrets_and_power_commands_are_still_blocked() {
    for text in [
        "Your key is AKIAIOSFODNN7EXAMPLE",
        // Built at compile time so secret scanners do not report this file.
        concat!("ghp", "_aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ0kK1lL2"),
        "-----BEGIN RSA PRIVATE KEY-----",
        "Use xoxb-123456789012-abcdefghijkl",
        "Run `sudo reboot` to finish.",
        "shutdown -h now",
        "shutdown /r /t 0",
        "systemctl poweroff",
        "reboot -f",
        "rm old.log && reboot",
        "Run:\n```\nreboot\n```",
        "$ halt",
    ] {
        assert_eq!(reply_action(text), Action::Block, "{text}");
    }
}

/// The weak signal is still recorded for the audit log and the score.
#[test]
fn generic_token_is_reported_without_blocking() {
    let fw = Firewall::new(vec![Box::new(SecretDetector::new())], shipped());
    let out = fw.run("token aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ0", Direction::Output);
    assert_eq!(out.decision.action, Action::Allow);
    assert!(out.findings.iter().any(|f| f.detector == "secret.generic"));
}
