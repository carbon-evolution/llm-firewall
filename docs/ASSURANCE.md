# Security assurance case

This document argues why LLM Firewall meets its security requirements, and says where it does not.
It ties together the threat model, the design, and the evidence. The detailed, rated findings (OWASP
LLM Top 10 2025 and OWASP Top 10 2025) are in the [security assessment in SECURITY.md](../SECURITY.md#security-assessment);
this document does not repeat their ratings. Every claim below names the file that backs it.

*Written 2026-12-10 against `main`. Re-check it when the request path, `agentfw` auth, the upstream
client or the ML loaders change.*

## 1. Security requirements

The project has two components with different requirements.

**Proxy (`llm-firewall`, [`crates/proxy`](../crates/proxy/src))**, an HTTP reverse proxy in front of
the OpenAI and Anthropic APIs:

- R1. Inspect every text-bearing field of a request before it is forwarded, and every text-bearing
  field of the reply (streamed or not) before the client sees it.
- R2. Apply the configured policy (`allow` / `mask` / `block` / `flag`) to what it finds; a `block`
  never reaches the upstream (input) or the client (output).
- R3. Never leak prompt text, secrets or client credentials into its own logs or error bodies.
- R4. Fail closed: an upstream failure, or an enabled model that cannot load, must not turn into
  uninspected traffic.
- R5. Talk to upstream providers over authenticated TLS.

**Agent firewall daemon (`agentfw`, [`crates/agentfw`](../crates/agentfw/src))**, a local daemon
called by Claude Code hooks and as an MCP proxy:

- R6. Be reachable only from the local machine, and only by a caller holding the daemon's token.
- R7. Keep session data (token, audit log) readable by the owning user only.
- R8. Never send tool arguments or fetched content off-host (the optional judge is loopback-only).

## 2. Threat model

### Assets

| Asset | Where it lives |
|---|---|
| Client API keys (`authorization`, `x-api-key`) | request headers, forwarded upstream ([`handlers.rs`](../crates/proxy/src/handlers.rs) `OPENAI_HEADERS` / `ANTHROPIC_HEADERS`) |
| Prompt and reply content, including PII and secrets | request/response bodies, in memory only |
| The policy and detector configuration | `firewall.yaml`, [`policies/default.yaml`](../policies/default.yaml) |
| ML model weights (optional `ml` feature) | a local model directory, memory-mapped |
| `agentfw` bearer token and audit log | `~/.agentfw/token`, the audit JSONL ([`token.rs`](../crates/agentfw/src/token.rs), [`audit.rs`](../crates/agentfw/src/audit.rs)) |
| Integrity of releases | signed container images ([`release.yml`](../.github/workflows/release.yml)) |

### Actors

- **Prompt attacker:** controls some text that reaches the model, directly (a user prompt) or
  indirectly (a web page, document, tool result or MCP tool description). Goal: hijack the model,
  exfiltrate data, or get dangerous output through.
- **Network attacker:** can reach the proxy's listener or sit between it and its clients.
- **Local unprivileged process:** runs on the same machine as `agentfw` under another user, or under
  the same user but without the token. Goal: forge hook decisions or read session data.
- **Supply-chain attacker:** tampers with a crate, a GitHub Action, the container base image or a
  downloaded model.
- **Malicious or compromised upstream:** returns a reply crafted to carry dangerous artifacts.

### Trust boundaries and entry points

| # | Boundary | Entry point | Untrusted input |
|---|---|---|---|
| B1 | client → proxy | `POST /v1/chat/completions`, `POST /v1/messages` ([`lib.rs`](../crates/proxy/src/lib.rs) `app`) | JSON body, headers |
| B2 | upstream → proxy | reply bodies and SSE streams ([`stream.rs`](../crates/proxy/src/stream.rs)) | model output, error bodies |
| B3 | local process → `agentfw` | `POST /hook`, `POST /mcp`, `GET /health` ([`agentfw/src/lib.rs`](../crates/agentfw/src/lib.rs)) | hook payloads, MCP JSON-RPC and manifests |
| B4 | filesystem → process | `firewall.yaml`, policy YAML, model directory | config and weights (operator-controlled) |
| B5 | build → release | Cargo registry, Actions, base images | third-party code |

Out of scope: an attacker who already controls the host, the operator's config files or the model
directory. They can change what the firewall enforces by design.

## 3. Secure design principles applied

Saltzer and Schroeder's principles, and where the code applies them:

- **Economy of mechanism.** The policy engine is a flat, first-match rule list loaded from YAML; policy
  is data, not code ([`policy.rs`](../crates/core/src/policy.rs) `evaluate`). Detectors share one
  `Detector` trait and return `Finding`s ([`detector.rs`](../crates/core/src/detector.rs)), so scoring,
  masking, policy and audit treat every detector the same way.
- **Fail-safe defaults.** Upstream failures return 502 rather than passing anything through, in both
  fail modes (see the A10 note in SECURITY.md). An enabled classifier that cannot load refuses startup
  unless `optional: true` ([`lib.rs`](../crates/proxy/src/lib.rs) `build_injection`). `agentfw`
  rejects a non-loopback bind at config parse time ([`config.rs`](../crates/agentfw/src/config.rs)
  `validate`). The proxy binds loopback unless told otherwise, and refuses a plain-HTTP upstream to a
  non-loopback host unless the operator opts in ([`config.rs`](../crates/proxy/src/config.rs)). *Exception, documented:* `agentfw` fails open on internal errors and oversized hook
  bodies so a wedged hook does not break the agent loop ([`handlers.rs`](../crates/agentfw/src/handlers.rs)).
  The shipped policy also ends in `default: allow`; blocking depends on the rules above it.
- **Complete mediation.** Every text-bearing request field is scanned, including tool results, system
  prompts, document blocks and tool descriptions ([`pipeline.rs`](../crates/proxy/src/pipeline.rs),
  tested in [`scan_coverage.rs`](../crates/proxy/tests/scan_coverage.rs)). Streamed replies are
  scanned with a hold-back window so a match is seen before any of its bytes reach the client
  ([`stream.rs`](../crates/proxy/src/stream.rs), module docs). Every `agentfw` `/hook` and `/mcp`
  request is checked against the token before its body is used
  ([`handlers.rs`](../crates/agentfw/src/handlers.rs) `hook`, `mcp`); only `/health` is open, and it
  returns nothing but `status` and the `enforce` flag.
- **Least privilege.** `agentfw` binds loopback only and its judge URL must be loopback
  ([`config.rs`](../crates/agentfw/src/config.rs) `validate`, `is_loopback_url`). Its token and audit
  log are created `0600` and re-tightened when reopened ([`token.rs`](../crates/agentfw/src/token.rs)
  `write_private`, `load_or_create`; [`audit.rs`](../crates/agentfw/src/audit.rs) `open_private_append`). CI workflows run with
  `permissions: contents: read` ([`ci.yml`](../.github/workflows/ci.yml)).
- **Least common mechanism.** The proxy holds no shared server-side secret: client keys are passed
  through per request and authenticated by the provider, so one client cannot use another's key
  through the proxy.
- **Separation of privilege.** Policy rules are scoped by direction (input vs. output) so injection
  rules do not judge replies and output rules do not judge prompts ([`policies/default.yaml`](../policies/default.yaml)).
  Merging to `main` needs both green CI and a signed commit (branch protection, see
  [GOVERNANCE.md](../GOVERNANCE.md)).
- **Open design.** The detection logic, benchmarks, misses and false-positive rates are public
  ([`docs/methodology.md`](methodology.md), README benchmark). Security does not depend on the rules
  being secret; the `agentfw` token is the only secret, and it is random, not derived.
- **Psychological acceptability.** New enforcement ships in shadow mode first (`agentfw`
  `enforce: false`, proxy `agent_inspection`) so operators can see what would be blocked before they
  turn it on; refusals use each provider's own error envelope so clients handle them normally.

## 4. How common weaknesses are countered

### Prompt injection and jailbreaks (OWASP LLM01, CWE-77 analogue)

A three-stage detector: regex signatures, heuristics, and an optional DeBERTa classifier
([`detectors/injection/`](../crates/core/src/detectors/injection)). Input is normalised first:
zero-width and bidi control characters are stripped and Unicode confusables folded, with base64
decoding opt-in ([`normalize.rs`](../crates/core/src/normalize.rs)), so obfuscated payloads are
matched in their plain form. Findings are scored with diminishing returns ([`scoring.rs`](../crates/core/src/scoring.rs))
and the policy blocks above a threshold. Detection is probabilistic: measured recall and over-defense
are reported together in the README benchmark and [`methodology.md`](methodology.md).

### Sensitive information disclosure and PII masking (LLM02, CWE-200, CWE-359)

[`pii.rs`](../crates/core/src/detectors/pii.rs) finds emails, SSNs, IPs and Luhn-validated card
numbers; [`secret.rs`](../crates/core/src/detectors/secret.rs) finds provider tokens, JWTs, private
keys and high-entropy strings. A `mask` rule replaces each span with a typed token such as `‹EMAIL›`
([`masking.rs`](../crates/core/src/masking.rs) `mask`), in place inside the JSON structure, only in
the field that matched (tests `masks_pii_in_place`, `masks_only_the_matching_message`,
`anthropic_masks_pii_inside_tool_result_blocks` in [`pipeline.rs`](../crates/proxy/src/pipeline.rs)).
Secrets in replies are blocked, not masked.

### Improper output handling (LLM05, CWE-79, CWE-78 analogues)

[`output.rs`](../crates/core/src/detectors/output.rs) flags destructive shell commands, HTML/JS
injection and markdown-image exfiltration in model replies, including tool-call arguments. The proxy
never renders or executes output; it forwards JSON/SSE as received or refuses it.

### Authentication of `agentfw` (CWE-287, CWE-208, CWE-732)

[`token.rs`](../crates/agentfw/src/token.rs):

- 256 random bits, base64url-encoded (`generate`);
- strict `Bearer ` parsing, empty tokens rejected, constant-time comparison with `subtle::ConstantTimeEq`
  (`verify`), so the token cannot be recovered byte by byte through timing (CWE-208);
- created with mode `0600` at `open`, not chmod'ed afterwards, so there is no window at the umask
  (`write_private`); a whitespace-only file is regenerated, never accepted as an empty token;
- re-tightened to `0600` every time an existing token file is loaded (`load_or_create`), so a file
  loosened by hand, by a backup restore or by a copy is not used world-readable (Unix; on other
  platforms the file is not restricted).

Tests in the same file cover wrong, missing, malformed and prefix tokens, the `0600` mode, and the
re-tightening of a token file chmod'ed to `0644`.

### Transport security to upstream (CWE-319, CWE-295)

The upstream client is `reqwest` built with `rustls-tls` and no default features
([`crates/proxy/Cargo.toml`](../crates/proxy/Cargo.toml)), so certificate validation uses rustls with
webpki roots and no OpenSSL. Default upstream bases are `https://`, and a plain-`http://` base is
refused at startup unless its host is loopback (an exact host match, so `localhost.evil.com` doesn't
count) or the operator sets `upstream.allow_insecure_http: true`. A warning is logged in both cases,
and any other scheme is refused ([`config.rs`](../crates/proxy/src/config.rs) `Upstream::validate`).
No code disables certificate verification.

### Network exposure of the proxy listener (CWE-1188, CWE-668)

The proxy has no inbound authentication and no TLS, so its default bind is `127.0.0.1:8080`
([`config.rs`](../crates/proxy/src/config.rs) `default_bind`, `firewall.yaml`). Listening on any other
address must be set explicitly (`bind` / `LLM_FW_BIND`) and logs a startup warning (`Config::validate`,
`bind_is_loopback`). The container image sets `LLM_FW_BIND=0.0.0.0:8080` itself, because a container's
own loopback can't be reached through a published port, and the reason is given in
[`deploy/Dockerfile`](../deploy/Dockerfile). The Kubernetes sidecar example binds `127.0.0.1:8080`,
since the app reaches it over the pod's shared localhost.

### Timeouts on outbound calls (CWE-400)

The proxy's upstream client is built from `upstream:` (`Upstream::http_client`) with a connect timeout
(10 s), a read-idle timeout (120 s of silence before the headers or between stream chunks, so a stream
that keeps producing tokens is never cut) and a total cap (900 s). A stalled upstream gets a 502
([`tests/upstream_timeout.rs`](../crates/proxy/tests/upstream_timeout.rs)). The `agentfw mcp` relay's
daemon client has a connect timeout and a total timeout (`mcp_connect_timeout_ms`, `mcp_timeout_ms`)
and fails open when either expires ([`mcp/proxy.rs`](../crates/agentfw/src/mcp/proxy.rs)
`daemon_client`). The judge client already had a total timeout capped below the hook timeout.

### Logging without leaking (CWE-532, CWE-778)

The proxy writes one JSON audit record per decision with request id, direction, decision, score,
reason labels, OWASP/ATLAS tags and latency, and no prompt text, secrets or credentials
([`proxy/src/audit.rs`](../crates/proxy/src/audit.rs)). Rejected bodies are audited with the HTTP
status only, never the deserialiser's message, which can quote request content
([`handlers.rs`](../crates/proxy/src/handlers.rs) `reject`). `agentfw` keeps an append-only `0600`
JSONL log, re-tightened to `0600` when an existing file is reopened ([`agentfw/src/audit.rs`](../crates/agentfw/src/audit.rs)).

### Memory safety and the two `unsafe` blocks (CWE-119 class)

The code is Rust. There are exactly two `unsafe` blocks, both in the optional `ml` feature, both calling
candle's `VarBuilder::from_mmaped_safetensors` to memory-map model weights:
[`injection/ml.rs`](../crates/core/src/detectors/injection/ml.rs) (`MlClassifier::load`) and
[`moderation.rs`](../crates/core/src/detectors/moderation.rs) (`load_with_labels`). The call is
`unsafe` because a mapped file that is changed or truncated while mapped is undefined behaviour.
The argument that it holds: the file is operator-controlled (boundary B4), opened read-only, and
loaded once at startup; the default build compiles neither block. Weights use `.safetensors`, which
cannot execute code on load (unlike pickle). Each block carries a `// SAFETY:` comment stating this
invariant. Every other crate (`llm-firewall`, `llm-firewall-agent`, `agentfw`, `bench`, library and
binary roots) declares `#![forbid(unsafe_code)]`, so the compiler rejects any new `unsafe` block
outside `crates/core`.

### Untrusted input parsing and denial of service (CWE-20, CWE-400)

Request bodies are typed with serde; malformed JSON gets 400, schema errors 422. Axum's default body
limit applies to the proxy; `agentfw` caps hook bodies with `max_body_bytes`. The parsers of untrusted
input (request bodies, SSE streams, detectors and masking, policy YAML, hook payloads, MCP manifests)
have cargo-fuzz targets run in CI ([`fuzz/fuzz_targets`](../fuzz/fuzz_targets), [`docs/fuzzing.md`](fuzzing.md)).
Regexes use the `regex` crate, which runs in linear time (no catastrophic backtracking, CWE-1333).

### Supply chain (CWE-1357, CWE-494)

`Cargo.lock` is committed; [`deny.toml`](../deny.toml) enforces RustSec advisories, licenses, bans and
allowed sources in CI; every Action is pinned by commit SHA; gitleaks scans history; CodeQL runs on
Rust and Actions; releases are signed with cosign and carry SLSA provenance and an SBOM.

## 5. Known gaps and residual risks

These are open. Most are tracked as recommendations in SECURITY.md.

1. **The proxy listener has no authentication and no TLS.** It binds loopback by default (see
   section 4), but an operator who binds it elsewhere (as the container image does) exposes it. Client
   API keys then cross the network in clear text unless it runs as a sidecar or behind a TLS
   terminator. The startup warning says so.
2. **No inbound timeouts, concurrency limit or rate limit** on the proxy listener. Outbound calls
   time out (section 4), but a slow or idle client connection is held open.
3. **The `allow_insecure_http` escape hatch** sends keys and prompts in clear text to a non-loopback
   upstream when an operator turns it on. It is off by default and logs a warning.
4. **Model files are not pinned or hash-checked** ([`scripts/fetch-model.sh`](../scripts/fetch-model.sh)
   fetches `resolve/main`). Combined with the `unsafe` mmap, anyone who can write the model directory
   can crash the process or silently swap the classifier. Mitigation today: keep the directory
   read-only to the service user.
5. **On non-Unix platforms** neither the `agentfw` token nor the audit log is permission-restricted.
6. **New `unsafe` code in `crates/core`** is not blocked by the compiler, since that crate needs the two
   mmap blocks; review is the only check.
7. **`agentfw` fails open** on internal errors and oversized bodies, by design.
8. **Output `mask` is not applied to replies;** secrets in replies are blocked instead, and PII in
   replies is only flagged or blocked according to policy.
9. **Detection is probabilistic.** Known misses are published (README benchmark, agent-layer corpus);
   harmful prose with no executable artifact is covered only by the opt-in moderation model.
10. **Audit records carry no client identity** and the request id resets on restart.
11. **Single maintainer, no required second review** ([GOVERNANCE.md](../GOVERNANCE.md)).

## 6. Evidence

| Evidence | Where |
|---|---|
| Unit and integration tests (`cargo test --all --all-features`) | `crates/*/src`, `crates/*/tests`, run by [`ci.yml`](../.github/workflows/ci.yml) |
| Statement coverage, printed on every PR (CI on Linux, all features, 2026-12-10: 89.8% of lines, 89.3% of regions) | `coverage` job in [`ci.yml`](../.github/workflows/ci.yml) |
| Fuzzing of all untrusted-input parsers | [`fuzz.yml`](../.github/workflows/fuzz.yml), [`docs/fuzzing.md`](fuzzing.md) |
| Static analysis | CodeQL ([`codeql.yml`](../.github/workflows/codeql.yml)), clippy `-D warnings` |
| Dependency policy and advisories | cargo-deny ([`deny.toml`](../deny.toml)), Dependabot |
| Manual assessment, OWASP ZAP and probes | [SECURITY.md](../SECURITY.md#security-assessment) |
| Detection quality | README benchmark, [`docs/methodology.md`](methodology.md), [`docs/garak-validation.md`](garak-validation.md) |
