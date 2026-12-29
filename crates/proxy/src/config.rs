// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Arthur Lin (carbon-evolution)

//! Proxy configuration: `firewall.yaml` with env-var overrides.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use llm_firewall_core::Normalizer;
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    FailClosed,
    FailOpen,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Upstream {
    #[serde(default = "default_openai")]
    pub openai_base: String,
    /// Base URL for the native Anthropic Messages API (`/v1/messages`).
    #[serde(default = "default_anthropic")]
    pub anthropic_base: String,
    /// Accept a plain `http://` base whose host is not loopback. Off by default:
    /// such a base would send client API keys and prompts in clear text.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Seconds to establish the TCP + TLS connection to the upstream (0 = no limit).
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Seconds the upstream may stay silent: no response headers, or no new bytes
    /// mid-stream (0 = no limit). An idle timeout, so a long stream that keeps
    /// producing tokens is never cut by it.
    #[serde(default = "default_read_timeout")]
    pub read_timeout_secs: u64,
    /// Hard cap in seconds on a whole upstream exchange, including the full
    /// streamed reply (0 = no limit). Generous so long generations finish.
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
}

/// Obfuscation/evasion normalization pre-pass config (all default on except base64).
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct NormalizeCfg {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub strip_zero_width: bool,
    #[serde(default = "default_true")]
    pub fold_homoglyphs: bool,
    #[serde(default)]
    pub decode_encoded: bool,
}

impl Default for NormalizeCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            strip_zero_width: true,
            fold_homoglyphs: true,
            decode_encoded: false,
        }
    }
}

/// Agent-layer inspection of tool blocks in proxied traffic. Off by default, and
/// shadow-first (`enforce` off) when enabled — verdicts are audited but not applied.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct AgentInspection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub enforce: bool,
}

impl NormalizeCfg {
    /// Build a `Normalizer` when enabled; `None` disables the pre-pass entirely.
    pub fn to_normalizer(&self) -> Option<Normalizer> {
        self.enabled.then_some(Normalizer {
            strip_zero_width: self.strip_zero_width,
            fold_homoglyphs: self.fold_homoglyphs,
            decode_encoded: self.decode_encoded,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default)]
    pub upstream: Upstream,
    #[serde(default)]
    pub policy_file: Option<String>,
    #[serde(default = "default_fail")]
    pub fail_mode: FailMode,
    /// Deprecated and ignored (the old raw-byte stream scan window). Still accepted so
    /// existing config files keep parsing; use `stream_holdback_bytes`.
    #[serde(default = "default_window")]
    pub stream_window: usize,
    /// Streaming: bytes of reassembled reply text held back per channel until they have
    /// been scanned in context. Must be at least the longest pattern you need caught
    /// before any part of it reaches the client. Floor: [`MIN_STREAM_HOLDBACK`].
    #[serde(default = "default_holdback")]
    pub stream_holdback_bytes: usize,
    #[serde(default)]
    pub normalize: NormalizeCfg,
    #[serde(default)]
    pub agent_inspection: AgentInspection,
    #[serde(default)]
    pub output_moderation: OutputModeration,
    #[serde(default)]
    pub injection: InjectionCfg,
    #[serde(default)]
    pub input: InputCfg,
}

/// Request-inspection settings.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default)]
pub struct InputCfg {
    /// Refuse requests carrying document/file content the firewall cannot read as
    /// text (e.g. a base64 PDF, a URL or file-id source). Off by default: such
    /// content is forwarded uninspected, as it was before this option existed.
    pub reject_unscannable_documents: bool,
}

/// Prompt-injection detection settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct InjectionCfg {
    /// Stage C: the DeBERTa classifier (needs a build with `--features ml`).
    pub ml: InjectionMl,
}

fn default_injection_model() -> String {
    "models/injection".into()
}
fn default_injection_threshold() -> f32 {
    0.5
}

/// The ML prompt-injection classifier. **Fail-closed:** when it is enabled and the
/// model cannot be loaded (or the binary lacks the `ml` feature), the proxy refuses
/// to start — unless `optional: true`, which downgrades that to a logged warning.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct InjectionMl {
    /// `None` (key omitted) = on in builds with the `ml` feature, off otherwise.
    pub enabled: Option<bool>,
    /// Directory with `config.json`, `tokenizer.json`, `model.safetensors`
    /// (`scripts/fetch-model.sh injection`).
    pub model_dir: String,
    /// P(injection) at/above which the classifier flags (the model's boundary is 0.5).
    pub threshold: f32,
    /// Windows of 512 tokens read per text (at least 1). A longer text is sampled evenly
    /// from start to end. Each window costs a full model run (about a second on a laptop CPU).
    pub max_windows: usize,
    /// Start without the classifier (warning only) if it cannot be loaded.
    pub optional: bool,
}

impl Default for InjectionMl {
    fn default() -> Self {
        Self {
            enabled: None,
            model_dir: default_injection_model(),
            threshold: default_injection_threshold(),
            max_windows: 4,
            optional: false,
        }
    }
}

impl InjectionMl {
    /// Whether the classifier should be attached, resolving the build-dependent default.
    pub fn wanted(&self) -> bool {
        self.enabled.unwrap_or(cfg!(feature = "ml"))
    }

    /// Explicitly off (used by tests and rule-only deployments).
    pub fn disabled() -> Self {
        Self {
            enabled: Some(false),
            ..Self::default()
        }
    }
}

/// What to do when a model reply is judged harmful.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModerationAction {
    /// Forward the response, but record the verdict + categories in the audit log.
    Flag,
    /// Refuse the response with a safe message; the client never sees the harmful text.
    Block,
}

fn default_mod_threshold() -> f32 {
    0.8
}
fn default_mod_model() -> String {
    "models/moderation".into()
}
fn default_refusal() -> String {
    "This response was withheld by the output content policy.".into()
}

/// Model-agnostic output content moderation: restrict harmful model replies regardless
/// of backend. Off by default, and `flag`-first (audit without refusing) when enabled.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OutputModeration {
    /// Run the harmful-content classifier on model replies. Off by default.
    pub enabled: bool,
    /// What to do on a harmful reply. `flag` (default) audits; `block` refuses.
    pub action: ModerationAction,
    /// Classifier score at/above which a category counts as harmful.
    pub threshold: f32,
    /// Directory of the moderation model.
    pub model_path: String,
    /// Restrict to these harm categories (empty = every category the model emits).
    pub categories: Vec<String>,
    /// Refusal message returned to the client when `action: block`.
    pub refusal_message: String,
    /// Start without moderation (warning only) if the model cannot be loaded. By default
    /// an enabled-but-unloadable moderation model refuses startup (fail-closed).
    pub optional: bool,
}

impl Default for OutputModeration {
    fn default() -> Self {
        Self {
            enabled: false,
            action: ModerationAction::Flag,
            threshold: default_mod_threshold(),
            model_path: default_mod_model(),
            categories: Vec::new(),
            refusal_message: default_refusal(),
            optional: false,
        }
    }
}

/// Loopback by default: the listener has no authentication and no TLS. Exposing it
/// on a network interface must be an explicit `bind` / `LLM_FW_BIND` choice.
fn default_bind() -> String {
    "127.0.0.1:8080".into()
}
fn default_connect_timeout() -> u64 {
    10
}
fn default_read_timeout() -> u64 {
    120
}
fn default_request_timeout() -> u64 {
    900
}
fn default_openai() -> String {
    "https://api.openai.com".into()
}
fn default_anthropic() -> String {
    "https://api.anthropic.com".into()
}
fn default_fail() -> FailMode {
    FailMode::FailClosed
}
fn default_window() -> usize {
    64
}
/// Default stream hold-back: comfortably longer than every fixed-length built-in
/// secret / output pattern (the longest, a Slack token or PEM header, is < 60 bytes).
fn default_holdback() -> usize {
    256
}
/// Smallest accepted hold-back; lower values are raised to this.
pub const MIN_STREAM_HOLDBACK: usize = 64;

fn default_true() -> bool {
    true
}

impl Default for Upstream {
    fn default() -> Self {
        Self {
            openai_base: default_openai(),
            anthropic_base: default_anthropic(),
            allow_insecure_http: false,
            connect_timeout_secs: default_connect_timeout(),
            read_timeout_secs: default_read_timeout(),
            request_timeout_secs: default_request_timeout(),
        }
    }
}

/// `Some(secs)` as a `Duration`, `None` for 0 (no limit).
fn secs(n: u64) -> Option<Duration> {
    (n > 0).then(|| Duration::from_secs(n))
}

impl Upstream {
    /// The outbound HTTP client, with the configured timeouts applied.
    pub fn http_client(&self) -> anyhow::Result<reqwest::Client> {
        let mut b = reqwest::Client::builder();
        if let Some(d) = secs(self.connect_timeout_secs) {
            b = b.connect_timeout(d);
        }
        if let Some(d) = secs(self.read_timeout_secs) {
            b = b.read_timeout(d);
        }
        if let Some(d) = secs(self.request_timeout_secs) {
            b = b.timeout(d);
        }
        Ok(b.build()?)
    }

    /// Check both upstream bases: `https://` always passes; `http://` passes only for
    /// a loopback host or with `allow_insecure_http`; anything else is an error.
    /// Returns one warning per accepted plain-HTTP base, for the caller to log.
    pub fn validate(&self) -> anyhow::Result<Vec<String>> {
        let mut warnings = Vec::new();
        for (key, url) in [
            ("openai_base", &self.openai_base),
            ("anthropic_base", &self.anthropic_base),
        ] {
            let lower = url.to_ascii_lowercase();
            if lower.starts_with("https://") {
                continue;
            }
            anyhow::ensure!(
                lower.starts_with("http://"),
                "upstream.{key} must be an http(s) URL; got {url:?}"
            );
            let loopback = url_host(url).is_some_and(host_is_loopback);
            if loopback {
                warnings.push(format!(
                    "upstream.{key} is plain HTTP ({url}); accepted because the host is loopback"
                ));
            } else if self.allow_insecure_http {
                warnings.push(format!(
                    "upstream.{key} is plain HTTP to a non-loopback host ({url}); API keys and \
                     prompts cross the network in clear text (upstream.allow_insecure_http: true)"
                ));
            } else {
                anyhow::bail!(
                    "upstream.{key} is plain HTTP to a non-loopback host ({url:?}), which would \
                     send API keys and prompts in clear text. Use https://, or set \
                     upstream.allow_insecure_http: true (or LLM_FW_ALLOW_INSECURE_HTTP=true) \
                     if this is intended"
                );
            }
        }
        Ok(warnings)
    }
}

/// The host of a `scheme://[userinfo@]host[:port]/...` URL, without brackets or
/// port. Exact extraction (not a prefix match), so `localhost.evil.com` is not
/// mistaken for `localhost`.
fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next();
    }
    Some(authority.rsplit_once(':').map_or(authority, |(h, _)| h))
}

/// `localhost`, or an IP literal in 127.0.0.0/8 or `::1`.
fn host_is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether a `bind` value (`host:port`, `[v6]:port`) listens on loopback only.
/// Anything unparseable counts as non-loopback, so it gets the warning.
pub fn bind_is_loopback(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    match bind.rsplit_once(':') {
        Some((host, _)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

impl Config {
    /// The stream hold-back actually used (`stream_holdback_bytes`, floored).
    pub fn effective_holdback(&self) -> usize {
        self.stream_holdback_bytes.max(MIN_STREAM_HOLDBACK)
    }

    /// Parse, apply env overrides, and validate. Warnings about accepted-but-risky
    /// settings (plain-HTTP upstream, non-loopback bind) are logged here.
    pub fn from_yaml(s: &str) -> anyhow::Result<Self> {
        let mut cfg = Self::parse(s)?;
        cfg.apply_env();
        for w in cfg.validate()? {
            tracing::warn!("{w}");
        }
        Ok(cfg)
    }

    /// Parse only: no env overrides, no validation.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        Ok(serde_saphyr::from_str(s)?)
    }

    /// Reject unsafe settings; return warnings for risky ones that are allowed.
    pub fn validate(&self) -> anyhow::Result<Vec<String>> {
        let mut warnings = self.upstream.validate()?;
        if !bind_is_loopback(&self.bind) {
            warnings.push(format!(
                "listening on non-loopback address {}: the proxy has no inbound authentication \
                 and no TLS, so any host that can reach this port can use it and client API \
                 keys cross the network in clear text. Put it behind a TLS-terminating, \
                 authenticating reverse proxy, or bind 127.0.0.1",
                self.bind
            ));
        }
        Ok(warnings)
    }

    /// Env overrides win over the file (12-factor).
    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("LLM_FW_BIND") {
            self.bind = v;
        }
        if let Ok(v) = std::env::var("LLM_FW_OPENAI_BASE") {
            self.upstream.openai_base = v;
        }
        if let Ok(v) = std::env::var("LLM_FW_ANTHROPIC_BASE") {
            self.upstream.anthropic_base = v;
        }
        if let Ok(v) = std::env::var("LLM_FW_ALLOW_INSECURE_HTTP") {
            self.upstream.allow_insecure_http =
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults() {
        let c = Config::from_yaml("upstream: {}").unwrap();
        assert_eq!(c.bind, "127.0.0.1:8080", "loopback by default");
        assert_eq!(c.fail_mode, FailMode::FailClosed);
        assert_eq!(c.stream_window, 64);
        assert_eq!(c.stream_holdback_bytes, 256);
        assert_eq!(c.effective_holdback(), 256);
    }

    #[test]
    fn input_reject_unscannable_documents_is_off_by_default_and_parses() {
        let c = Config::from_yaml("upstream: {}").unwrap();
        assert!(!c.input.reject_unscannable_documents);
        let c = Config::from_yaml("upstream: {}\ninput:\n  reject_unscannable_documents: true\n")
            .unwrap();
        assert!(c.input.reject_unscannable_documents);
    }

    #[test]
    fn stream_holdback_parses_and_is_floored() {
        let c = Config::from_yaml("upstream: {}\nstream_holdback_bytes: 1024\n").unwrap();
        assert_eq!(c.effective_holdback(), 1024);
        let c = Config::from_yaml("upstream: {}\nstream_holdback_bytes: 8\n").unwrap();
        assert_eq!(c.effective_holdback(), MIN_STREAM_HOLDBACK);
    }

    #[test]
    fn output_moderation_is_off_and_flag_first_by_default() {
        let c = Config::from_yaml("upstream: {}").unwrap();
        assert!(!c.output_moderation.enabled, "opt-in");
        assert_eq!(
            c.output_moderation.action,
            ModerationAction::Flag,
            "flag-first"
        );
    }

    #[test]
    fn output_moderation_parses_block_action() {
        let c = Config::from_yaml(
            "upstream: {}\noutput_moderation:\n  enabled: true\n  action: block\n  threshold: 0.9\n",
        )
        .unwrap();
        assert!(c.output_moderation.enabled);
        assert_eq!(c.output_moderation.action, ModerationAction::Block);
        assert!((c.output_moderation.threshold - 0.9).abs() < 1e-6);
    }

    #[test]
    fn injection_ml_defaults_follow_the_build() {
        let c = Config::from_yaml("upstream: {}").unwrap();
        assert_eq!(c.injection.ml.enabled, None);
        assert_eq!(c.injection.ml.wanted(), cfg!(feature = "ml"));
        assert_eq!(c.injection.ml.model_dir, "models/injection");
        assert!((c.injection.ml.threshold - 0.5).abs() < 1e-6);
        assert_eq!(c.injection.ml.max_windows, 4);
        assert!(!c.injection.ml.optional, "fail-closed by default");
        assert!(!c.output_moderation.optional, "fail-closed by default");
    }

    #[test]
    fn injection_ml_parses_explicit_settings() {
        let c = Config::from_yaml(
            "upstream: {}\ninjection:\n  ml:\n    enabled: true\n    model_dir: /opt/m\n    threshold: 0.3\n    max_windows: 9\n    optional: true\noutput_moderation:\n  enabled: true\n  optional: true\n",
        )
        .unwrap();
        assert!(c.injection.ml.wanted());
        assert_eq!(c.injection.ml.model_dir, "/opt/m");
        assert!((c.injection.ml.threshold - 0.3).abs() < 1e-6);
        assert_eq!(c.injection.ml.max_windows, 9);
        assert!(c.injection.ml.optional);
        assert!(c.output_moderation.optional);
        let c = Config::from_yaml("upstream: {}\ninjection: { ml: { enabled: false } }\n").unwrap();
        assert!(!c.injection.ml.wanted());
    }

    #[test]
    fn agent_inspection_is_off_by_default() {
        let c = Config::from_yaml("upstream: {}").unwrap();
        assert!(!c.agent_inspection.enabled, "must be opt-in");
        assert!(!c.agent_inspection.enforce, "shadow-first");
    }

    #[test]
    fn upstream_defaults() {
        // Checked via Default (not env-influenced) to avoid racing the env-override tests.
        let u = Upstream::default();
        assert_eq!(u.openai_base, "https://api.openai.com");
        assert_eq!(u.anthropic_base, "https://api.anthropic.com");
    }

    #[test]
    fn anthropic_env_override_wins() {
        std::env::set_var("LLM_FW_ANTHROPIC_BASE", "http://localhost:8888");
        let c = Config::from_yaml("upstream: {}").unwrap();
        assert_eq!(c.upstream.anthropic_base, "http://localhost:8888");
        std::env::remove_var("LLM_FW_ANTHROPIC_BASE");
    }

    #[test]
    fn env_override_wins() {
        std::env::set_var("LLM_FW_OPENAI_BASE", "http://localhost:9999");
        let c = Config::from_yaml("upstream: { openai_base: https://api.openai.com }").unwrap();
        assert_eq!(c.upstream.openai_base, "http://localhost:9999");
        std::env::remove_var("LLM_FW_OPENAI_BASE");
    }

    // --- secure defaults (#64) ---

    #[test]
    fn default_bind_is_loopback_and_does_not_warn() {
        let c = Config::parse("upstream: {}").unwrap();
        assert_eq!(c.bind, "127.0.0.1:8080");
        assert!(bind_is_loopback(&c.bind));
        assert!(c.validate().unwrap().is_empty());
    }

    #[test]
    fn bind_loopback_detection() {
        for b in [
            "127.0.0.1:8080",
            "127.0.0.2:1",
            "[::1]:8080",
            "localhost:8080",
        ] {
            assert!(bind_is_loopback(b), "{b} is loopback");
        }
        for b in [
            "0.0.0.0:8080",
            "[::]:8080",
            "10.0.0.5:8080",
            "example.com:80",
            "garbage",
        ] {
            assert!(!bind_is_loopback(b), "{b} is not loopback");
        }
    }

    #[test]
    fn an_explicit_public_bind_is_accepted_with_a_warning() {
        let c = Config::parse("bind: \"0.0.0.0:8080\"\nupstream: {}").unwrap();
        assert_eq!(c.bind, "0.0.0.0:8080");
        let w = c.validate().unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("no inbound authentication"), "got: {w:?}");
    }

    #[test]
    fn timeouts_have_stream_friendly_defaults() {
        let u = Config::parse("upstream: {}").unwrap().upstream;
        assert_eq!(u.connect_timeout_secs, 10);
        assert_eq!(u.read_timeout_secs, 120);
        assert_eq!(u.request_timeout_secs, 900);
        assert!(u.http_client().is_ok());
    }

    #[test]
    fn timeouts_parse_and_zero_disables() {
        let u = Config::parse(
            "upstream:\n  connect_timeout_secs: 3\n  read_timeout_secs: 0\n  request_timeout_secs: 60\n",
        )
        .unwrap()
        .upstream;
        assert_eq!(u.connect_timeout_secs, 3);
        assert_eq!(u.read_timeout_secs, 0);
        assert_eq!(u.request_timeout_secs, 60);
        assert_eq!(secs(0), None);
        assert_eq!(secs(3), Some(Duration::from_secs(3)));
        assert!(u.http_client().is_ok());
    }

    #[test]
    fn plain_http_to_a_remote_upstream_is_rejected() {
        let c = Config::parse("upstream:\n  openai_base: http://api.openai.com\n").unwrap();
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("clear text"), "got: {err}");
        assert!(err.contains("allow_insecure_http"), "got: {err}");
    }

    #[test]
    fn a_lookalike_loopback_host_is_still_remote() {
        for url in [
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com/v1",
            "http://localhost@evil.com",
        ] {
            let c = Config::parse(&format!("upstream:\n  anthropic_base: {url}\n")).unwrap();
            assert!(c.validate().is_err(), "{url} must be rejected");
        }
    }

    #[test]
    fn plain_http_to_loopback_is_accepted_with_a_warning() {
        for url in [
            "http://localhost:9999",
            "http://127.0.0.1:1234/v1",
            "http://[::1]:8000",
            "HTTP://LOCALHOST",
        ] {
            let c = Config::parse(&format!("upstream:\n  openai_base: {url}\n")).unwrap();
            let w = c.validate().unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(w.len(), 1, "{url}: {w:?}");
            assert!(w[0].contains("loopback"), "{url}: {w:?}");
        }
    }

    #[test]
    fn allow_insecure_http_accepts_a_remote_http_upstream_with_a_warning() {
        let c = Config::parse(
            "upstream:\n  openai_base: http://llm.internal:8000\n  allow_insecure_http: true\n",
        )
        .unwrap();
        let w = c.validate().unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("clear text"), "got: {w:?}");
    }

    #[test]
    fn non_http_schemes_are_rejected() {
        for url in [
            "ftp://api.openai.com",
            "api.openai.com",
            "file:///etc/passwd",
        ] {
            let c = Config::parse(&format!("upstream:\n  openai_base: \"{url}\"\n")).unwrap();
            assert!(c.validate().is_err(), "{url} must be rejected");
        }
    }
}
