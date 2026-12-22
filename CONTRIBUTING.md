# Contributing to navia-didcomm

Thank you for helping. The code is under the Apache License 2.0 (`LICENSE`). Open an issue before a large change. Do not report security problems in a public issue; follow the `SECURITY.md` of this repository. By contributing you accept the contributor licence agreement at the end of this page.

## Workspace

This repository holds two crates that share one version: `navia-didcomm` (the DIDComm v2 library, in the root) and `navia-messaging` (the messaging and storage layer, in `navia-messaging/`). `cargo test --workspace` runs both.

## Commit messages

Write a short imperative subject line (for example "Pad packed plaintexts to a size ladder"), and a body that says why when the reason is not obvious. There is no commit-message format to follow and no tool checks one. Commits need no sign-off line; the contributor licence agreement is accepted with the `CLA` check of your first pull request. Commit messages carry no tool-attribution trailers; the `Hygiene` check fails a pull request that has them.

## Pull requests

1. Open an issue first for a large change.
2. Branch from `main` and open a pull request against it. `main` takes changes only through pull requests.
3. Format with `cargo fmt --all` and fix every warning of `cargo clippy --workspace --all-features -- -D warnings`.
4. Run `cargo test --workspace --all-features`. A change to the wire format, the key handling or the storage layer needs a test that fails without it.
5. Describe a change that breaks the public API in the pull request, and list it in `CHANGELOG.md`.

The checks of a pull request (`.github/workflows/pr-validation.yml`) run on GitHub-hosted runners and use no secret: formatting, clippy, tests, `cargo audit`, and `Hygiene` (gitleaks, files that must not be tracked, commit-message lines). A first-time contributor's workflows wait for a maintainer's approval.

## Releases

Releases are made by a maintainer by hand. There is no automatic versioning.

1. In one pull request, set the same new `version` in the root `Cargo.toml` and in `navia-messaging/Cargo.toml`, refresh `Cargo.lock`, and add a `## [X.Y.Z] (date)` section to `CHANGELOG.md`. Follow [Semantic Versioning](https://semver.org/): a breaking change of the public API or of the wire format raises the major version.
2. Merge it. The `Tag Release` workflow (`.github/workflows/tag-release.yml`) runs on the push to `main`. When tag `vX.Y.Z` does not exist yet and both crates carry that version, it creates the tag and a GitHub release whose notes are that version's `CHANGELOG.md` section. The job waits for the approval of a maintainer in the `release` environment, and it runs only in `nyxchat-co/navia-didcomm`, never in a fork.
3. The crates are not published to a registry. Other Nyx projects depend on the tag as a git dependency (`git = "https://github.com/nyxchat-co/navia-didcomm", tag = "vX.Y.Z"`).

A tag is never moved or deleted. A mistake is fixed with a new version.

## Contributor licence agreement

Nyx Chat ("we") publishes this library under the Apache License 2.0 and may also distribute it under other licences. For that we need your agreement to the terms below before we merge a contribution.

By submitting a contribution (a pull request, a patch, or any other work you send us for inclusion), you agree that:

1. **You keep your copyright.** This agreement does not transfer ownership of your contribution.
2. **Copyright licence.** You grant us and everyone who receives the software from us a perpetual, worldwide, non-exclusive, royalty-free, irrevocable licence to use, copy, modify, publicly display, publicly perform, sublicense and distribute your contribution and derivative works of it, under the Apache License 2.0 or any other licence we choose, including a proprietary one, subject to point 6.
3. **Patent licence.** You grant us and everyone who receives the software from us a perpetual, worldwide, non-exclusive, royalty-free, irrevocable patent licence to make, have made, use, sell, offer to sell, import and otherwise transfer your contribution, where the patent claims are necessarily infringed by your contribution alone or together with the software. If you start patent litigation claiming that the software or a contribution infringes a patent, the patent licences you granted end on the day you start it.
4. **Your right to contribute.** The contribution is your own original work, or you have the right to submit it under these terms. If your employer or a client has rights in it, you have their permission. You tell us about any third-party code or licence in the contribution when you submit it.
5. **No warranty, no obligation.** You provide the contribution as is. We may decline, change or remove any contribution.
6. **Always open.** Whatever other licence we distribute your contribution under, we keep it available to everyone under an open source licence approved by the Open Source Initiative (OSI), at least the licence this project is published under today. We will not make your contribution available only under a proprietary licence.

You accept these terms once, with the CLA check. When you open your first pull request, a bot comments on it and asks you to reply with the sentence "I agree to the contributor licence agreement in CONTRIBUTING.md". The bot records your GitHub username, your GitHub user id and the pull request number in `signatures/cla.json` on the `cla-signatures` branch of this repository, and the `CLA` check turns green. The agreement then covers all your later contributions. The check must pass before we merge. If you contribute for a company, the person who signs must be allowed to bind it.
