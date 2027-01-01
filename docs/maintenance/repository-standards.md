# Repository tooling and governance

This repository follows the same GitHub-native pattern as the other public
products: locked uv/Python tooling, Ruff, pytest, SHA-pinned Actions, hosted
runners, public-content checks, independent exact-head App review, and a
trusted default-branch merge policy. It has no Forgejo mirror or private
build dependency.

## Maintainer and contribution model

The maintainer is [mikomiel](https://github.com/mikomiel). Product backlog is
in GitHub Issues; the active OpenSpec change owns its implementation tasks.
Use the bug and feature forms. Maintainer response is best effort, with no
promised review deadline. AI-assisted contributions need a responsible
submitter who understands and can reproduce the change.

The label vocabulary is bug, enhancement, documentation, dependencies,
good first issue, help wanted, question, wontfix, invalid and duplicate.
Only mark a good first issue when someone can actually mentor its contributor.
No automatic stale-issue closer is installed.

## Review and merge

Required checks are `checks`, `checks-python-3.11`, `build`, `previous-release`,
`public-content`, `dependency-review`, `go` and `review`, all bound to GitHub Actions. Main requires strict current-base checks and keeps admin
enforcement, conversation resolution and force-push/deletion protection.
The native approval count is zero: the required `review` status enforces
exact-head independent approval instead of requesting a second native approval.
The configured independent reviewer is the Gandalf App. Trusted
`merge-guard review` and `merge-guard merge` workflows read their policy from
the default branch and re-read immutable refs, complete CI, reviews and changed
paths. They never execute PR-head code with a write token. Review events are
only a signal to re-read metadata, not proof of approval.

The repository variable `MERGE_GUARD_ACTIVE` acts as the emergency kill-switch:
it stays `true` while `merge-guard review`, `merge-guard merge` and
`merge-guard advance` are active. Setting it to any other value pauses all three.
Only the maintainer changes the variable. `.github/merge-guard.toml` owns the merge policy. Every
approval, also one from a maintainer, must end with the line
`Reviewed-Head: <full head SHA>` and must not be edited later. A new head needs
a new approval, and so does a change of the base branch, with one exception. A person
merges every pull request from a fork, whatever it changes.

The exception (`allow_clean_refresh` in `.github/merge-guard.toml`) is a pull request
that only got the newer `main`. An earlier approval of the configured reviewer stays
valid for the new head when Git proves both of these:

- each commit after the approved head is a merge of `main`;
- the changes of the pull request against `main` are still the approved ones, file by
  file. If `main` changed one of these files, a new approval is necessary.

The required checks run again on the new head in each case. An approval of a maintainer
is always only for the head that it names.

After each merge run, `merge-guard advance` updates one approved pull request of
this repository that is behind `main`, so that its checks run again. It never
merges. It uses the token of a separate GitHub App from the environment
`merge-guard-advance`, which only `main` can use.

An automated merge writes the squash commit from the title and the description
of the pull request. Messages of the branch commits do not go into it, and
`Co-authored-by` lines are left out. Release-please reads that commit, so put a
footer such as `BREAKING CHANGE:` at the start of a line in the description. A
merge by a person uses the text from the repository settings.

Only root README/CHANGELOG, direct `docs/*.md`, `docs/images/approval-page.png`,
the named OpenSpec change documents, `tests/schemas/*.sql` and `tests/vectors/*.json`
can be ordinary. All executable broker code, `mcp-server/`, `examples/`,
executable tests, scripts, `skills/`, dependencies, `Containerfile`, workflows,
licences, agent instructions and every unknown path are sensitive. The automated
merge workflow never merges them. A person merges them, unless the delegation
below applies. A rename does not remove sensitivity from its old path. This page
is in a subdirectory of `docs/`, so it is sensitive itself: the automated
workflow cannot change the rules that bind it.

The repository owner can delegate the merge of sensitive paths to one maintainer
agent session. That session is not the author of the change. It merges only when
all of these are true:

- the independent App approval names exactly the current head;
- all required checks are green on that head;
- the base is current;
- the session read the complete diff.

It uses a squash merge that is bound to the head SHA. It does not use `--auto`
or `--admin` and does not change branch protection.

These always stay with a person:

- release pull requests;
- `.github/` and the rules of merge, review and CI (`.github/merge-guard.toml`);
- the packaging and release rules;
- the scanner policy (`.gitleaks.toml`, `scripts/check_estate_identifiers.py`);
- the agent instructions (`AGENTS.md` and each file that loads it);
- licences and every unknown path;
- each publication, security advisory and deployment.

An authoring agent never manually merges, enables a standing auto-merge order
or weakens protection. The repository owner retains GitHub administrative
control, but changing these rules is an explicit maintainer decision, not an
automation recovery path.

## Completed bootstrap

The initial scaffold contained read-only CI. The maintainer human-merged
[PR #1](https://github.com/mikomiel/privilege-broker/pull/1) on 2026-11-12 as
`e76d6054b1b6980697fb5b6cf8c9418074c2c08b`, after green exact-head CI and
[Gandalf approval](https://github.com/mikomiel/privilege-broker/pull/1#pullrequestreview-5881218517).
The reviewed source head was `db3157720f2148a78fce6d1c0f45a168037b44f1`.
Its proposed writer workflows were not used to approve their own installation.

The App approval did not satisfy the scaffold's native-review count. The
maintainer authorized a one-time bootstrap exception for PR #1 after verifying
that existing approval and CI; no second review was requested. This historical
exception is not a recovery path for later PRs.

After merge, the trusted publisher's
[successful run](https://github.com/mikomiel/privilege-broker/actions/runs/43309803906)
wrote a `review` status as GitHub Actions. An unreviewed new PR remained
`pending`, rather than inheriting PR #1's approval. Protection then added the
Actions-bound `review` context while retaining native approval count zero.
Missing App coverage or CI evidence still blocks merge; an authoring agent
does not weaken these protections.

## Security and supply chain

[SECURITY.md](../../SECURITY.md) owns private reporting and runtime boundaries.
Dependabot groups uv, Go module and Actions updates with bounded PR counts, and
refreshes the digest that pins the base image in `Containerfile`. Dependency
review rejects newly introduced high/critical vulnerabilities. The workflow
`go-vulnerabilities.yml` runs `govulncheck` after a change of `mcp-server/` on
`main`, once a week and on demand. It is not a pull request check: the merge policy
refuses every red check, and the scan needs an external database. For the same
reason `image-vulnerabilities.yml` scans the image of `main` for both platforms
once a week, after a change of its dependencies and on demand. It fails on a
high-severity vulnerability that has a fix. CodeQL uses
GitHub's repository-managed default setup, not a private self-hosted runner.
Gitleaks and the private-identifier scanner inspect trees, history and commit
messages before public push and in CI. CI uses the reusable scan workflow of
[merge-guard](https://github.com/mikomiel/merge-guard), pinned by commit. The
required check `public-content` fails when that scan has any result other than
success. [CONTRIBUTING.md](../../CONTRIBUTING.md#public-content-check-before-every-push)
has the local commands.

Optional community features, a second administrator, coverage quotas and
artifact publication are not installed merely to improve a score. There is
no acceptance claim for a hardware passkey or a browser other than Chromium. The
workflow `browser-pages.yml` runs the pages in headless Chromium with virtual passkeys
on each pull request that changes them. Playwright is only a tool of that workflow:
it is not in the lockfile, the wheel or the image.
[The release process](../releases.md) describes how a maintainer authorizes the
GitHub Release and the verified container image published from its tag.
