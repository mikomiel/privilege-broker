# Releases

privilege-broker uses SemVer and Conventional Commits. Version 0.x can include
breaking changes, which must be identified in release notes. Version `0.0.0`
was the source bootstrap marker and was never a supported release. The
[upgrade page](upgrading.md) has the steps and the changes from 0.7.0 on.

Each release keeps the
[supported versions of the components](upgrading.md#supported-versions-of-the-components).
The CI job `previous-release` checks this rule. It finds the previous release in
`CHANGELOG.md` and the version of the source, downloads its files and verifies their
attestation. To run it on a Linux amd64 host with `gh` 2.68 or newer:

```sh
uv run python scripts/previous_release.py /tmp/previous
PRIVILEGE_BROKER_PREVIOUS=/tmp/previous uv run python -m pytest -q tests/test_previous_release.py
```

The CI job `release-trial` updates the newest public release to the source of the pull
request, on amd64 and arm64, with a database that the public release wrote. It runs for each
change of the package, the image or the sample files of the updater, so also for a release PR.
It fails if the update or the return loses data. See
[the trial](updater.md#trial-on-a-disposable-host).

Release-please is the single owner of version and changelog updates. It uses
`release-please-config.json` and `.release-please-manifest.json` to propose
one release PR after release-relevant conventional commits. That PR bumps
`pyproject.toml`, the manifest and the project's own version in `uv.lock`;
`checks` runs `uv lock --check`, so a release PR that skipped the lock fails
instead of leaving `main` stale. Ordinary feature PRs do not hand-edit the
changelog or bump versions.

The repository uses squash merges so each pull request adds one conventional
commit. Older changelog sections can repeat a change when both the topic
commit and the merge commit had the same subject. Keep those generated sections
as published.

The workflow references the repository Actions secret
`RELEASE_PLEASE_TOKEN`. The maintainer provisions it with repository-scoped
Contents and Pull requests write access; its value is never read or printed
by development tools. Its PRs must run normal required CI and independent
review. Version metadata remains a sensitive, human-merge path.

Merging a release PR authorizes publication for that commit. On its next run,
release-please creates the `vX.Y.Z` tag and a draft GitHub Release with the
changelog section. It then changes the pull request label from
`autorelease: pending` to `autorelease: tagged`.

The version tag starts the [release workflow](../.github/workflows/release.yml).
It uses the shared release actions of
[merge-guard](https://github.com/mikomiel/merge-guard), pinned to one commit.

- The tag must be exactly `vMAJOR.MINOR.PATCH`. Its commit must be on `main`,
  and its version must match `.release-please-manifest.json` and
  `pyproject.toml` at that commit.
- The image is `ghcr.io/mikomiel/privilege-broker:X.Y.Z` for `linux/amd64` and
  `linux/arm64`, with an SBOM and a provenance attestation. `latest` goes only
  to the highest release of `main`.
- The image gets its tag only after it is attested and both platforms can be
  pulled without an account.
- The notes of the GitHub Release end with the image reference and its digest,
  `ghcr.io/mikomiel/privilege-broker:X.Y.Z@sha256:...`. The workflow reads the
  digest from the version tag, verifies that the attestation names this tag and
  commit, and writes it into the draft before publication. Compare it with a
  second source, for example the attestation check below.
- The GitHub Release is published last. It holds the wheel, the sdist, the wheel
  archives, the MCP server and `SHA256SUMS`, all with a provenance attestation. The project does
  not publish to a package index.
- `privilege-broker-wheels_X.Y.Z_linux_ARCH.zip`, for `amd64` and `arm64`, holds
  the released wheel and the wheels of its base dependencies, at the versions in
  `uv.lock`, for CPython 3.11 to 3.14 with glibc 2.17 or newer. A host installs
  from it without a package index, as
  [the node guide](node-installation.md#install) shows. Releases up to 0.13.0 do
  not have it.
- `privilege-broker-mcp_X.Y.Z_OS_ARCH.tar.gz` holds the MCP server for `linux` or
  `darwin` on `amd64` or `arm64`, with the licenses of the code in it.

To verify a downloaded file, for example the wheel, run:

```sh
gh release download vX.Y.Z --repo mikomiel/privilege-broker --pattern '*.whl'
gh attestation verify privilege_broker-X.Y.Z-py3-none-any.whl \
    --repo mikomiel/privilege-broker \
    --signer-workflow mikomiel/privilege-broker/.github/workflows/release.yml \
    --source-ref refs/tags/vX.Y.Z
```

To verify that this repository built the image, run:

```sh
gh attestation verify oci://ghcr.io/mikomiel/privilege-broker:X.Y.Z --repo mikomiel/privilege-broker
```

Releases that were published before these steps do not have all of these files.

Pin deployments to the verified digest. Deployment remains a separate
maintainer decision.

## Test a changed page before a release

The workflow [`browser-pages.yml`](../.github/workflows/browser-pages.yml) runs only
Chromium with virtual passkeys. Before you merge a release PR that changes a page, a
page script, the security headers or the passkey ceremony, do these steps on a test
deployment of that commit:

1. In Safari and in Firefox, enroll or register a passkey, sign in, approve one
   request, deny one request and open the history. Do this for each provider that
   you use.
2. Do step 1 on one phone. Make sure that you can read the complete change and use
   both decision buttons.
3. Do step 1 one time with a real passkey, for example a security key or the
   passkey of a phone.
4. In each browser, make sure that the console shows no error.
5. Write the browsers, the devices and the results in the release PR.

## Continue a failed release

Run the failed jobs again:

```sh
gh run rerun <run-id> --failed
```

When that run is gone, start a new one on the same tag:

```sh
gh workflow run release.yml --ref vX.Y.Z
```

A second run does not build an image version that the registry already has. It
builds the files again and replaces the files of a draft. The build is
reproducible, so for a published release the run only checks that the files are
equal. When the code is wrong, release the next version.

## Registry retention and deprecation

The repository maintainer administers `ghcr.io/mikomiel/privilege-broker` and
owns these rules.

- Released version tags and their digests are kept indefinitely. There is no
  scheduled garbage collection.
- Never run an "untagged versions" cleanup. The per-platform manifests and the
  attestations of a release can appear as untagged.
- A version tag is never moved or rebuilt. `latest` follows the highest release
  of `main`. Old `sha-*` tags stay.
- To replace a broken release, publish the next patch version. Edit the GitHub
  Release notes of the broken version so that they start with a deprecation line
  that names the digest and the replacement. For a security defect, also
  publish a GitHub security advisory with the affected versions.
- Delete a package version only when keeping the image is itself the harm, such
  as a published secret or a legal requirement, and say so in the release notes.
  GitHub does not delete a public package version with more than 5,000
  downloads without its support, so rotate a published secret first.

## Release-please labels and tags

Never restore `skip-github-release: true`. It disables the only step that
flips that label, and the guard against a second release PR reads the label
rather than the tag, so a merged release PR that stays pending blocks every
later run with "There are untagged, merged release PRs outstanding". Without
a tag release-please cannot tell which commits are new: it falls back to the
whole history instead of the range since the last version.

Tags never move: a ruleset blocks moving and deleting `v*` tags. A release
identifies the source and compatibility changes it contains. Network operators
must offer the corresponding AGPL source of the version they run.
