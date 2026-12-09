# Governance

This document says who runs the project, how decisions are made, and what happens if the maintainer
becomes unavailable. It describes how the project actually works today.

## Model: single maintainer

LLM Firewall has **one maintainer**: Arthur Lin (GitHub [`carbon-evolution`](https://github.com/carbon-evolution)).
The maintainer owns the repository and has the final say on what is merged and released.

## Roles and responsibilities

| Role | Who | Responsibilities |
|---|---|---|
| **Maintainer** | Arthur Lin (`carbon-evolution`) | Sets direction; triages issues; reviews and merges pull requests; handles private security and conduct reports ([SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)); cuts and signs releases; administers the repository, CI and its secrets. |
| **Contributor** | Anyone who opens an issue or pull request | Follows [CONTRIBUTING.md](CONTRIBUTING.md) and the code of conduct; describes changes and how they were tested; adds tests for new behaviour; reports vulnerabilities privately, never in public issues. |

## How decisions are made

1. **Issues first.** A non-trivial change starts as an issue that says what is wrong, the evidence,
   and when it is done. Design discussion happens there, in public.
2. **Pull requests into `main` only.** Nobody pushes to `main` directly, including the maintainer.
   Every change, from any author, lands through a pull request.
3. **CI must pass.** Branch protection on `main` requires the required checks (tests, clippy
   `-D warnings`, `cargo fmt`, cargo-deny, gitleaks, CodeQL) to be green before a merge.
4. **Signed commits.** `main` requires verified commit signatures.
5. **The maintainer decides.** For a contributor's pull request the maintainer submits a review
   (approve or request changes) before merging. Disagreements are settled in the issue or pull request
   thread; the maintainer makes the final call and records the reason there.

Security fixes may be prepared in a private security advisory and disclosed when released, as
described in [SECURITY.md](SECURITY.md).

## Becoming a maintainer

A contributor can be invited to become a maintainer after a sustained record of good-quality merged
pull requests and reviews, familiarity with the security model ([docs/ASSURANCE.md](docs/ASSURANCE.md)),
and agreement to this governance and the code of conduct. The maintainer proposes it in a public
issue; a new maintainer gets write access, must use two-factor authentication and signed commits, and
is added to this file.

## Access continuity

Today the **bus factor is 1**. The `carbon-evolution` GitHub account is the single point of control
for the repository, its settings, branch protection, Actions secrets, the GHCR container package and
release signing (releases are signed keylessly with Sigstore through the repository's GitHub Actions
identity, so no long-lived signing key has to be handed over).

If the maintainer becomes unavailable, nobody else can currently merge, release or change settings.
The code itself remains available to everyone under the Apache-2.0 license, so the project can always
be forked and continued.

What would change this:

- a **second maintainer** with admin (or at least maintain) rights on the repository, so the project
  can continue if either person is unavailable;
- documented recovery for the account (two-factor recovery codes held securely, and a named
  successor) so access is not lost with one device or one person;
- once there are two maintainers, required reviews on `main` so every change is seen by a second
  person.

Until then, these remain open items in the README's OpenSSF silver/gold table.
