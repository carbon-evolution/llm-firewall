# Contributing

Thanks for your interest in the LLM Firewall!

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md). How decisions
are made, the maintainer and contributor roles, and how to become a maintainer are in
[GOVERNANCE.md](GOVERNANCE.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md); the security design is argued in [docs/ASSURANCE.md](docs/ASSURANCE.md).

## Development

```bash
# build + test the whole workspace
cargo test --all

# lint + format (both are enforced in CI)
cargo clippy --all-targets -- -D warnings
cargo fmt --all

# optional ML stage (pulls candle; needs a fetched model)
./scripts/fetch-model.sh injection
cargo test -p llm-firewall-core --features ml -- --ignored
```

## Fuzzing

Parsers of untrusted input (request bodies, SSE streams, detectors and masking, policy YAML, agentfw
hook payloads and MCP manifests) have cargo-fuzz targets in `fuzz/`. They run on nightly:

```bash
cargo install cargo-fuzz --locked
cd fuzz && mkdir -p corpus-work/detectors
cargo +nightly fuzz run detectors corpus-work/detectors corpus/detectors -- -dict=llm-firewall.dict -max_total_time=120
```

See [docs/fuzzing.md](docs/fuzzing.md) for the targets and how to reproduce a crash.

## Ground rules

- **Both build modes must stay green:** default (regex + heuristics) *and* `--features ml`.
- `cargo clippy -D warnings` and `cargo fmt --check` must pass.
- New detectors live in `crates/core/src/detectors/`, are unit-tested in isolation, and return
  `Finding`s (never bare bools) so scoring, masking, policy, and the audit log all work.
- Tag findings with their OWASP/MITRE mapping via `crates/core/src/taxonomy.rs` when applicable.
- Keep the benchmark honest: report **malicious accuracy AND over-defense FPR** together
  (see `docs/methodology.md`).

## Pull requests

- Open an issue first for a non-trivial change, and reference it in the PR (`Fixes #N`).
- CI must pass, including the `coverage` job, which prints statement coverage (`cargo llvm-cov`;
  run `cargo llvm-cov --workspace --all-features --summary-only` locally).
- Commits to `main` must be signed.
- Keep PRs focused. Describe the change and how you verified it.
- Include tests for new behavior.
- Commits are squashed or merged as-is; keep messages clear.
