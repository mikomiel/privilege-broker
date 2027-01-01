# Contributing

## Your first pull request

For a typo in the documentation, no issue is necessary. Fork the repository, fix
the typo and open a pull request. CI runs the checks.

For each other change:

1. Find an [open issue](https://github.com/mikomiel/privilege-broker/issues), or
   open one. Say in the issue that you work on it. Report a vulnerability through
   the private route in [SECURITY.md](SECURITY.md), not in an issue.
2. Set up. You need Git, uv, Python 3.11 or newer, the OpenSSH client tools
   (`ssh-keygen`), `openssl` and, for the tests, `jq`. Fork the repository, clone your fork, make a branch and run:

   ```sh
   uv sync --frozen
   ```

3. Change one thing, with its tests and documentation. Then run:

   ```sh
   uv run ruff check .
   uv run python -m pytest -q
   ```

4. Open a pull request to `main`. Write the title as a
   [Conventional Commit](https://www.conventionalcommits.org/), for example
   `docs: explain the policy file`. Fill in the template and link the issue.

Do not put secrets, private addresses or real host names into files or commit
messages. A check reads the whole history; see
[the public-content check](#public-content-check-before-every-push).

### What happens to a pull request from a fork

- The pull request checks run with read access to the repository and use no
  repository secret. They are CI, the dependency review and the image build. A
  change of the updater or of a page can start more checks.
- The workflow files define no approval step for these checks. GitHub settings,
  which are not in this repository, can hold a run until the maintainer approves
  it.
- The checks `checks`, `checks-python-3.11`, `build`, `previous-release`,
  `public-content`, `dependency-review`, `go` and `review` are required. Your
  branch must be up to date with `main`.
- `review` stays pending until the exact head commit is approved. A requested
  change blocks it. After each push, a new approval is necessary. The one
  exception is an update that
  [only merges `main`](docs/maintenance/repository-standards.md#review-and-merge).
- The automation merges a pull request only when every changed file is a
  non-executable ordinary path on the allowlist in `.github/merge-guard.toml`,
  the branch is not from a fork and the configured reviewer approved it. A
  person merges every other change, so also
  every pull request from a fork. For code and tests, the maintainer can
  delegate the merge to an agent session that did not write the change. Workflows,
  the review and release rules, licences, unknown paths and the other entries of
  the [list of reserved changes](docs/maintenance/repository-standards.md#review-and-merge)
  always stay with a person.
- An automated merge can make the commit from the title and the description of
  the pull request. It then leaves out the messages of your commits and
  `Co-authored-by` lines.

[Repository tooling and governance](docs/maintenance/repository-standards.md#review-and-merge)
owns these rules.

## Rules for every change

Read [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md) first. The project
accepts focused changes to the documented PVE and UniFi providers and
their approval interfaces.

### Changes and checks

Use GitHub Issues as the repository work queue. Open or reuse a GitHub issue
before starting repository work, including work covered by an active OpenSpec
change. A typo fix in the documentation needs no issue. Keep technical design,
acceptance criteria and source evidence in OpenSpec. Link each unfinished OpenSpec task to its issue. Do not duplicate the
product backlog in another tracker.

Link every PR to the issues it addresses; a typo fix has none. If the PR fully
resolves an issue, put `Closes #<issue-number>` in the PR description. If the PR contributes only
part of the work or is related to an issue, use `Refs #<issue-number>` instead.
Do not use a closing reference when the issue has unmet acceptance criteria.
Preserve generated PR content when adding links to automated PRs.

For vulnerability reports, use the private route in [SECURITY.md](SECURITY.md).
Do not publish exploit details or private deployment data in public issues.

Keep one decision per PR and one writer per branch/worktree. Tests and the
documentation for a behaviour change belong in the same PR.

```sh
uv sync --frozen
uv run ruff check .
uv run python -m pytest -q
uv run python examples/pve_authorization.py
uv build
uv run python scripts/check_estate_identifiers.py
git diff --check
```

For a faster local loop, run the tests on four workers. CI runs the complete
suite with `-n auto`, one worker for each processor of the runner. So a test must
not depend on another test or on the order.

```sh
uv run python -m pytest -q -n 4
```

For a change in `mcp-server/`, also run the Go checks there. `go.mod` names the
toolchain. `go test -race` needs a C compiler:

```sh
cd mcp-server
gofmt -l .
go mod tidy -diff
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/privilege-broker-mcp
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

The last command reads the public Go vulnerability database, which can be
unavailable. CI does not run it on pull requests.

Ruff configuration has one owner, `ruff.toml`. The locked toolchain follows
the other public Python projects: uv, Ruff, pytest and a wheel build.
Tests use temporary state, synthetic identities and no private services.
Install the OpenSSH client tools (`ssh-keygen`) for the real local certificate
tests, and `jq` for the tests of the release notes step. WebAuthn tests use generated software-authenticator keys and the real
verification library; they do not prove physical user presence or browser
compatibility. For a change of a page, also run the flows `scripts/browser_*_flow.py`
in Chromium; the start of each file has the command, and CI runs them too.
No test contacts PVE or a notification provider.
Assert refusals as well as success; prove a regression test rejects the
contrary behaviour. Mock destructive external effects, not the boundary the
test claims to prove.

## Public-content check before every push

Install Gitleaks 8.30.1 from its official release and verify the archive
checksum. CI runs the shared scan of
[merge-guard](https://github.com/mikomiel/merge-guard), pinned by commit in
`.github/workflows/ci.yml`. The shared scan pins the same Gitleaks version.
Run from this repository with a clean, committed task branch. The parentheses
start a subshell, so a failure does not close your terminal:

```sh
(
  set -euo pipefail
  gitleaks git --config .gitleaks.toml --redact --no-banner --log-opts='--all' .
  git ls-tree --name-only -r -z HEAD | while IFS= read -r -d '' file; do
    git show "HEAD:$file"
    printf '\n'
  done | gitleaks stdin --config .gitleaks.toml --redact --no-banner
  git log --all --format=%B | gitleaks stdin --config .gitleaks.toml --redact --no-banner
  git log --all --format= --patch | uv run python scripts/check_estate_identifiers.py --stdin
  git log --all --format=%B | uv run python scripts/check_estate_identifiers.py --stdin
)
```

Each Gitleaks command prints how much it scanned, and that size must be
plausible. The tracked-file scan reads the whole tree, more than a megabyte. A
few hundred bytes means that the loop did not read the files, and then
"no leaks found" proves nothing.

The shared scan is wider than these commands. It also reads every blob of the
history, tag texts and author names, and it ignores `gitleaks:allow` comments.
Only for the blobs does it use `.gitleaks.toml`, and on a pull request it takes
that file from the base commit. Do not add a `.gitleaksignore` file: the scan
then fails.

Keep deployment-specific forbidden-name patterns in a local, git-ignored
`.estate-identifiers` file, one regular expression per line. The scanner
reports rule names and locations, never matching text. A scan after push
cannot undo disclosure.

## Review and merge

Push a task branch and open a PR to `main`. Required CI and independent
approval must identify the exact current head. The configured reviewer is
the Gandalf GitHub App; missing coverage blocks merge. Correct findings in
the same PR, then obtain fresh checks and review after every head change.
After an update that
[only merges `main`](docs/maintenance/repository-standards.md#review-and-merge), the
approval stays valid and only the checks run again.

[Repository tooling and governance](docs/maintenance/repository-standards.md) owns the
sensitive-path policy, trusted automation and protected-main bootstrap
transition. Authoring agents never merge manually or weaken protection.
Workflows use SHA-pinned GitHub-owned or verified Marketplace actions;
PR-head code never runs with a write token or deployment credentials.

The maintainer responds on a best-effort basis, without a guaranteed deadline.
AI assistance is welcome only when a responsible submitter understands the
diff and can reproduce its behaviour. Participation follows
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Licence and releases

Copyright belongs to the project copyright holders.
Contributions are accepted under AGPL-3.0-only. Confirm that you have the right
to submit them. Release-please owns the version, the changelog, the tag and the
GitHub Release; merging a release pull request publishes them and the container
image. See [the release process](docs/releases.md). Deployment remains a separate
maintainer decision.
