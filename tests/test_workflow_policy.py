"""Workflow and merge-policy invariants.

A SHA-pinned action or a required check is only useful if a later edit cannot
silently unpin it. These tests read the committed workflow files and the policy
module, so a change to either fails here before it reaches the default branch.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

from privilege_broker import updater

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
DEFAULT_BRANCH = "${{ github.event.repository.default_branch }}"
DEFAULT_RUNNER = "ubuntu-24.04"
PINNED_ACTION = re.compile(r"^[^@]+@[0-9a-f]{40}$")
LOCAL_RELEASE = "./.github/workflows/release-please.yml"
# GitHub does not redirect `uses:` after a repository rename, but it redirects a checkout. So the gate checks out the
# engine, and it works before and after the rename. The other workflows change directly after the rename.
LOCAL_ENGINE = "./.exactmerge"
SHARED_SCAN = "mikomiel/merge-guard/.github/workflows/reusable-public-content.yml"
FORK_SCAN = "mikomiel/merge-guard/.github/workflows/fork-scan.yml"
EXACTMERGE_WORKFLOWS = ("exactmerge-review.yml", "exactmerge-merge.yml", "exactmerge-advance.yml")


def workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def triggers(document: dict) -> dict:
    # PyYAML resolves the YAML 1.1 boolean spelling of ``on`` to True.
    value = document.get("on", document.get(True))
    assert isinstance(value, dict), "a workflow must declare a mapping of triggers"
    return value


def test_the_exactmerge_kill_switch_guards_every_workflow() -> None:
    """Each ExactMerge job requires EXACTMERGE_ACTIVE == 'true' as a kill-switch."""
    assert workflow("exactmerge-review.yml")["jobs"]["gate"]["if"] == "vars.EXACTMERGE_ACTIVE == 'true'"
    assert workflow("exactmerge-merge.yml")["jobs"]["merge"]["if"] == (
        "vars.EXACTMERGE_ACTIVE == 'true' && "
        "(github.event_name != 'workflow_run' || github.event.workflow_run.event != 'schedule')"
    )
    assert workflow("exactmerge-advance.yml")["jobs"]["advance"]["if"] == (
        "vars.EXACTMERGE_ACTIVE == 'true' && "
        "(github.event_name != 'workflow_run' || github.event.workflow_run.conclusion != 'skipped')"
    )


def engine_commit(checkout: dict, execute: dict) -> str:
    """Return the commit of the ExactMerge checkout that the next step runs."""
    assert checkout["uses"].startswith("actions/checkout@") and PINNED_ACTION.match(checkout["uses"])
    settings = dict(checkout["with"])
    commit = settings.pop("ref")
    assert re.fullmatch(r"[0-9a-f]{40}", commit)
    assert settings == {"repository": "mikomiel/merge-guard", "path": ".exactmerge", "persist-credentials": False}
    assert execute["uses"] == LOCAL_ENGINE
    return commit


@pytest.mark.parametrize(
    ("name", "job_id", "mode", "sources", "cron", "permission"),
    [
        (
            "exactmerge-review.yml",
            "gate",
            "review",
            ["CI", "dependency-review", "Container image", "review relay"],
            "7 * * * *",
            {"contents": "read", "pull-requests": "read", "checks": "read", "statuses": "write"},
        ),
        (
            "exactmerge-merge.yml",
            "merge",
            "merge",
            ["exactmerge review"],
            "17,47 * * * *",
            {
                "contents": "write",
                "pull-requests": "write",
                "issues": "write",
                "checks": "read",
                "actions": "read",
                "statuses": "read",
            },
        ),
    ],
)
def test_exactmerge_runs_only_from_the_default_branch_and_a_full_pin(
    name: str, job_id: str, mode: str, sources: list, cron: str, permission: dict
) -> None:
    document = workflow(name)
    declared = triggers(document)
    assert sorted(declared) == ["schedule", "workflow_run"]
    assert declared["workflow_run"] == {"workflows": sources, "types": ["completed"]}
    assert declared["schedule"] == [{"cron": cron}]
    assert document["permissions"] == permission
    assert document["concurrency"]["cancel-in-progress"] is False
    assert sorted(document["jobs"]) == sorted({job_id} | ({"release"} if mode == "merge" else set()))
    job = document["jobs"][job_id]
    assert set(document) - {True, "on"} == {"name", "permissions", "concurrency", "jobs"}
    assert set(job) == {"if", "runs-on", "timeout-minutes", "steps"} | ({"outputs"} if mode == "merge" else set())
    assert job["runs-on"] == DEFAULT_RUNNER
    assert job["timeout-minutes"] <= 10
    checkout, engine, execute = job["steps"]
    assert PINNED_ACTION.match(checkout["uses"])
    assert checkout["with"] == {"ref": DEFAULT_BRANCH, "persist-credentials": False}
    assert engine_commit(engine, execute)
    assert execute["with"] == {"mode": mode, "token": "${{ github.token }}"}


def test_the_advance_workflow_keeps_the_app_key_away_from_pull_requests() -> None:
    document = workflow("exactmerge-advance.yml")
    assert triggers(document) == {
        "workflow_run": {"workflows": ["exactmerge merge"], "types": ["completed"]},
        "schedule": [{"cron": "37 * * * *"}],
    }
    assert document["permissions"] == {"contents": "read"}
    assert document["concurrency"]["cancel-in-progress"] is False
    (job,) = document["jobs"].values()
    assert set(job) == {"if", "runs-on", "timeout-minutes", "environment", "steps"}
    # Only the default branch can use this environment, which holds the key.
    assert job["environment"] == {"name": "exactmerge-advance", "deployment": False}
    checkout, token, engine, execute = job["steps"]
    assert engine_commit(engine, execute)
    assert checkout["with"] == {"ref": DEFAULT_BRANCH, "persist-credentials": False}
    assert PINNED_ACTION.match(token["uses"])
    assert token["with"] == {
        "client-id": "${{ vars.ADVANCE_APP_CLIENT_ID }}",
        "private-key": "${{ secrets.ADVANCE_APP_PRIVATE_KEY }}",
        "permission-contents": "write",
        "permission-pull-requests": "write",
        "permission-actions": "read",
        "permission-checks": "read",
        "permission-issues": "read",
        "permission-statuses": "read",
    }
    assert execute["with"] == {"mode": "advance", "token": "${{ steps.app-token.outputs.token }}"}


def test_the_exactmerge_workflows_run_one_commit() -> None:
    """They must apply the same rules. The commit itself is not written here."""
    jobs = [next(iter(workflow(name)["jobs"].values())) for name in EXACTMERGE_WORKFLOWS]
    assert len({engine_commit(*job["steps"][-2:]) for job in jobs}) == 1


def test_every_workflow_that_wakes_exactmerge_exists() -> None:
    names = {workflow(path.name)["name"] for path in WORKFLOWS.glob("*.yml")}
    for name in EXACTMERGE_WORKFLOWS:
        assert set(triggers(workflow(name))["workflow_run"]["workflows"]) <= names


def test_the_exactmerge_policy_is_exactly_the_intended_one() -> None:
    """The whole file, so that no value, path or new field changes without this test."""
    with (ROOT / ".github" / "exactmerge.toml").open("rb") as source:
        assert tomllib.load(source) == {
            "repository": {"name": "mikomiel/privilege-broker", "base_branch": "main", "forge": "github"},
            "review": {
                "reviewer_id": 351676210,
                "reviewer_login": "ecomwizards-gandalf[bot]",
                "reviewer_type": "Bot",
                "require_app_approval": False,
                "required_checks": [
                    "checks",
                    "checks-python-3.11",
                    "build",
                    "previous-release",
                    "public-content",
                    "dependency-review",
                    "go",
                ],
                "gate_context": "review",
                "review_workflow": "exactmerge-review.yml",
                "merge_workflow": "exactmerge-merge.yml",
                "carry_unchanged_diff": False,
                "require_reviewed_head": True,
                "allow_clean_refresh": True,
                "human_approval_below": "write",
            },
            "paths": {
                "ordinary": [
                    "README.md",
                    "CHANGELOG.md",
                    "docs/*.md",
                    "docs/images/approval-page.png",
                    "openspec/changes/*/proposal.md",
                    "openspec/changes/*/design.md",
                    "openspec/changes/*/tasks.md",
                    "openspec/changes/*/.openspec.yaml",
                    "openspec/changes/*/specs/*/spec.md",
                    "tests/schemas/*.sql",
                    "tests/vectors/*.json",
                ],
                "dependency_update_exemption": False,
            },
            "advance": {"enabled": True, "include_sensitive": True},
        }


def test_the_exactmerge_release_call_needs_a_landed_merge() -> None:
    release = workflow("exactmerge-merge.yml")["jobs"]["release"]
    assert release == {
        "needs": "merge",
        "if": "needs.merge.outputs.merged == 'true'",
        "uses": "./.github/workflows/release-please.yml",
        "secrets": "inherit",
        "permissions": {"contents": "write", "pull-requests": "write"},
    }


def test_the_review_relay_holds_no_permission_and_wakes_on_a_new_base() -> None:
    document = workflow("review-relay.yml")
    assert document["name"] == "review relay"
    assert triggers(document) == {
        "pull_request": {
            "branches": ["main"],
            "types": [
                "opened",
                "reopened",
                "synchronize",
                "ready_for_review",
                "converted_to_draft",
                "closed",
                "edited",
            ],
        },
        "pull_request_review": {"types": ["submitted", "edited", "dismissed"]},
    }
    assert document["permissions"] == {}
    (job,) = document["jobs"].values()
    assert "permissions" not in job
    assert job["if"] == (
        "github.event_name != 'pull_request' || github.event.action != 'edited' || github.event.changes.base"
    )
    assert job["steps"] == [{"run": 'echo "Pull request or review event received"'}]


@pytest.mark.parametrize("name", ["checks", "checks-python-3-11"])
def test_both_test_jobs_run_the_complete_suite_in_parallel_with_a_margin(name: str) -> None:
    """One process needed up to 15 minutes, so a slow runner reached the limit of the job."""
    job = workflow("ci.yml")["jobs"][name]
    tests = [step for step in job["steps"] if "pytest" in step.get("run", "")]
    # The exact step: no path or marker that leaves tests out, no `if` and no `continue-on-error`.
    assert [step["run"] for step in tests] == ["uv run python -m pytest -q -n auto"]
    assert set(tests[0]) == {"name", "run"}
    assert job["timeout-minutes"] == 25


def test_validation_ci_is_read_only_and_runs_the_declared_checks() -> None:
    document = workflow("ci.yml")
    assert document["permissions"] == {"contents": "read"}
    jobs = document["jobs"]
    assert jobs["checks"]["name"] == "checks"
    assert jobs["public-content"]["name"] == "public-content"
    for job in jobs.values():
        assert job.get("permissions") is None
    commands = [step["run"] for step in jobs["checks"]["steps"] if "run" in step]
    assert "uv run ruff check ." in commands
    assert "uv sync --frozen" in commands
    checkout = next(step for step in jobs["checks"]["steps"] if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False
    # The exact keys: no `secrets`, no `if` and no `continue-on-error` on the scan.
    assert jobs["shared-scan"] == {
        "uses": jobs["shared-scan"]["uses"],
        "with": {"check-identifiers": True, "blob-config": ".gitleaks.toml"},
    }
    assert jobs["shared-scan"]["uses"].startswith(f"{SHARED_SCAN}@")
    # Without `always()` a failed scan skips the required job, and GitHub accepts a skipped job.
    assert jobs["public-content"] == {
        "name": "public-content",
        "needs": "shared-scan",
        "if": "always()",
        "runs-on": DEFAULT_RUNNER,
        "timeout-minutes": 5,
        "steps": [
            {
                "name": "Require the shared scan to succeed",
                "env": {"SCAN_RESULT": "${{ needs.shared-scan.result }}"},
                "run": 'test "$SCAN_RESULT" = success',
            }
        ],
    }


def reusable_workflow_is_allowed(uses: str) -> bool:
    """A workflow of this repository is addressed by path: it runs the default-branch file the
    caller already trusts. The two workflows of another repository need a full commit SHA."""
    name, _, commit = uses.partition("@")
    return uses == LOCAL_RELEASE or (name in (SHARED_SCAN, FORK_SCAN)
                                     and re.fullmatch("[0-9a-f]{40}", commit) is not None)


@pytest.mark.parametrize(
    "uses",
    [
        f"{SHARED_SCAN}@v0.17.0",
        f"{SHARED_SCAN}@main",
        f"{SHARED_SCAN}@{'a' * 39}",
        f"{SHARED_SCAN}@{'a' * 40}\n",
        SHARED_SCAN,
        f"{FORK_SCAN}@main",
        f"mikomiel/merge-guard/.github/workflows/other.yml@{'a' * 40}",
        f"example/exactmerge/.github/workflows/reusable-public-content.yml@{'a' * 40}",
        "./.github/workflows/other.yml",
    ],
)
def test_another_reusable_workflow_reference_is_refused(uses: str) -> None:
    assert reusable_workflow_is_allowed(f"{SHARED_SCAN}@{'a' * 40}")
    assert reusable_workflow_is_allowed(f"{FORK_SCAN}@{'a' * 40}")
    assert not reusable_workflow_is_allowed(uses)


def test_every_action_reference_is_sha_pinned() -> None:
    for path in sorted(WORKFLOWS.glob("*.yml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job in document["jobs"].values():
            if "uses" in job:
                assert reusable_workflow_is_allowed(job["uses"]), f"{path.name}: {job['uses']}"
            for step in job.get("steps", ()):
                if step.get("uses") == LOCAL_ENGINE:
                    assert path.name in EXACTMERGE_WORKFLOWS
                elif "uses" in step:
                    assert PINNED_ACTION.match(step["uses"]), f"{path.name}: unpinned {step['uses']}"


JOB_ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")


def test_every_workflow_job_identifier_is_valid_for_actions() -> None:
    """A job key is an Actions identifier: letters, digits, ``_`` and ``-``.

    A period is not allowed. GitHub rejects the whole workflow file, so the
    required jobs in the same file stop reporting; a version such as ``3.11``
    in a job key is exactly the shape this catches.
    """

    for path in sorted(WORKFLOWS.glob("*.yml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job_id in document["jobs"]:
            assert JOB_ID.fullmatch(job_id), f"{path.name}: invalid job identifier {job_id!r}"


def _matches_ordinary(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        return path == prefix or path.startswith(prefix + "/")
    path_parts = path.split("/")
    pat_parts = pattern.split("/")
    return len(path_parts) == len(pat_parts) and all(
        fnmatch.fnmatchcase(part, pat) for part, pat in zip(path_parts, pat_parts, strict=True)
    )


def test_exactmerge_ordinary_patterns_exclude_sensitive_paths() -> None:
    with (ROOT / ".github" / "exactmerge.toml").open("rb") as source:
        ordinary = tomllib.load(source)["paths"]["ordinary"]
    sensitive_paths = (
        "docs/maintenance/repository-standards.md",
        "docs/nested/policy.md",
        "docs/execute.py",
        "tests/schemas/test_evil.py",
        "tests/schemas/run.sh",
        "tests/vectors/test_evil.py",
        "tests/vectors/run.sh",
        "privilege_broker/core/signing.py",
        "privilege_broker/pve/authorization.py",
        "privilege_broker/unifi.py",
        "privilege_broker/__init__.py",
        "mcp-server/cmd/privilege-broker-mcp/main.go",
        "examples/demo.py",
        "tests/test_pve_authorization.py",
        "tests/test_workflow_policy.py",
        "tests/conftest.py",
        "tests/node/Containerfile",
        "tests/node/check.py",
        "scripts/check_estate_identifiers.py",
        ".github/exactmerge.toml",
        ".github/workflows/ci.yml",
        "pyproject.toml",
        "uv.lock",
        "LICENSE",
        "AGENTS.md",
    )
    for path in sensitive_paths:
        assert not any(_matches_ordinary(path, pattern) for pattern in ordinary), path


def test_release_please_is_called_or_pushed_and_never_observes_a_completion() -> None:
    """The push trigger alone never fires for an ExactMerge GITHUB_TOKEN merge."""
    document = workflow("release-please.yml")
    declared = triggers(document)
    assert declared["push"]["branches"] == ["main"]
    assert "workflow_call" in declared
    assert "workflow_dispatch" in declared
    assert "workflow_run" not in declared
    assert document["permissions"] == {"contents": "read"}
    job = document["jobs"]["release-please"]
    assert "if" not in job
    assert job["runs-on"] == DEFAULT_RUNNER
    assert job["timeout-minutes"] <= 10
    (step,) = job["steps"]
    assert PINNED_ACTION.match(step["uses"])
    assert step["uses"].startswith("googleapis/release-please-action@")
    assert step["with"] == {
        "token": "${{ secrets.RELEASE_PLEASE_TOKEN }}",
        "config-file": "release-please-config.json",
        "manifest-file": ".release-please-manifest.json",
    }
    assert document["concurrency"] == {"group": "release-please", "cancel-in-progress": False}


def test_release_please_publishes_its_own_tag_and_release() -> None:
    """A merged release PR stays pending unless release-please itself tags it.

    ``skip-github-release`` disables the release creation that flips
    ``autorelease: pending`` to ``autorelease: tagged``, and the guard against a
    second release PR reads the label, not the tag. Restoring that input wedges
    the stream: release PR #2 merged on 2026-11-14 and every later run aborted
    with "There are untagged, merged release PRs outstanding" while the
    repository held no tag and no GitHub Release. Removing the tag step again
    has to fail here instead of silently stopping future release PRs.
    """
    document = workflow("release-please.yml")
    (step,) = document["jobs"]["release-please"]["steps"]
    assert "skip-github-release" not in step["with"]


def test_release_metadata_is_never_auto_merged() -> None:
    with (ROOT / ".github" / "exactmerge.toml").open("rb") as source:
        ordinary = tomllib.load(source)["paths"]["ordinary"]
    for path in ("release-please-config.json", ".release-please-manifest.json"):
        assert not any(_matches_ordinary(path, pattern) for pattern in ordinary), path


def test_release_please_updates_the_lockfile_project_version() -> None:
    """release-please bumps pyproject.toml; the lock's root version needs the same bump.

    A release pull request that skipped ``uv.lock`` would leave ``main`` stale
    while ``uv sync --frozen`` kept CI green. This pins the extra-files entry
    that prevents it; if release-please stops matching the jsonpath, the lock
    check in ``checks`` fails the release pull request instead of merging it.
    """
    config = json.loads((ROOT / "release-please-config.json").read_text(encoding="utf-8"))
    (entry,) = config["packages"]["."]["extra-files"]
    assert entry == {
        "type": "toml",
        "path": "uv.lock",
        "jsonpath": "$.package[?(@.name.value=='privilege-broker')].version",
    }


def test_checks_asserts_the_lockfile_is_current() -> None:
    """The check is the backstop for the extra-files entry, so it must stay in ``checks``.

    Removing the step breaks the singleton unpacking. These assertions also
    keep it fail-closed: a later ``if``, ``continue-on-error`` or an
    intervening ``uv run`` (which can relock an environment) would turn the
    guard into a no-op or repair the lock before it is checked.
    """
    steps = workflow("ci.yml")["jobs"]["checks"]["steps"]
    (step,) = [item for item in steps if item.get("run") == "uv lock --check"]
    assert step["name"] == "Lockfile is current"
    assert "if" not in step
    assert "continue-on-error" not in step
    runs = [item.get("run") for item in steps]
    sync = runs.index("uv sync --frozen")
    assert runs.index("uv lock --check") == sync + 1


RELEASE_ACTION = "mikomiel/merge-guard/actions/release-"


def release_step(job: str) -> dict:
    (step,) = [step for step in workflow("release.yml")["jobs"][job]["steps"] if "uses" in step]
    return step


def test_release_starts_only_from_a_version_tag_or_a_manual_run() -> None:
    assert triggers(workflow("release.yml")) == {"push": {"tags": ["v*.*.*"]}, "workflow_dispatch": None}


def test_release_uses_only_the_shared_actions_at_one_commit() -> None:
    names = ("verify", "image", "python", "finalize")
    assert set(workflow("release.yml")["jobs"]) == {*names, "wheels", "mcp-server"}
    used = [release_step(job)["uses"] for job in names]
    assert all(PINNED_ACTION.match(uses) for uses in used)
    assert [uses.split("@")[0] for uses in used] == [RELEASE_ACTION + name for name in names]
    build = workflow("release.yml")["jobs"]["mcp-server"]["steps"][2]["uses"]
    assert build.split("@")[0] == RELEASE_ACTION + "go"
    assert len({uses.split("@")[1] for uses in (*used, build)}) == 1


def test_release_publishes_the_github_release_last_and_uses_no_package_index() -> None:
    """A job condition such as ``always()`` would publish after a failed job."""
    jobs = workflow("release.yml")["jobs"]
    assert all("if" not in job for job in jobs.values())
    assert jobs["image"]["needs"] == "verify"
    assert release_step("image")["with"] == {
        "image": "ghcr.io/mikomiel/privilege-broker",
        "file": "Containerfile",
    }
    assert jobs["python"]["needs"] == "verify"
    assert release_step("python")["with"] == {"command": "privilege-broker-worker --help"}
    assert jobs["mcp-server"]["needs"] == "verify"
    assert jobs["finalize"]["needs"] == ["verify", "image", "python", "wheels", "mcp-server"]
    assert release_step("finalize")["with"] == {"files": "true"}


def test_release_jobs_hold_only_their_grant_and_own_code_runs_without_one() -> None:
    document = workflow("release.yml")
    assert document["permissions"] == {}
    assert {name: job["permissions"] for name, job in document["jobs"].items()} == {
        "verify": {"contents": "read"},
        "image": {"contents": "read", "packages": "write", "id-token": "write", "attestations": "write"},
        "python": {"contents": "read"},
        "wheels": {"contents": "read"},
        "mcp-server": {"contents": "read"},
        "finalize": {"contents": "write", "id-token": "write", "attestations": "write"},
    }
    for name, job in document["jobs"].items():
        assert "secrets" not in job
        assert name in ("wheels", "mcp-server", "finalize") or all("run" not in step for step in job["steps"])
    # The one inline script with a write grant. It runs no checkout, so no code of the repository.
    notes, publish = document["jobs"]["finalize"]["steps"]
    assert set(notes) == {"name", "shell", "env", "run"}
    assert notes["env"] == {
        "GH_TOKEN": "${{ github.token }}",
        "IMAGE": "ghcr.io/mikomiel/privilege-broker",
        "VERSION": "${{ needs.verify.outputs.version }}",
    }
    assert "${{" not in notes["run"]
    assert publish["uses"].startswith(RELEASE_ACTION + "finalize@")
    assert "secrets." not in (WORKFLOWS / "release.yml").read_text(encoding="utf-8")


IMAGE_DIGEST = "sha256:" + "a" * 64
FAKE_TOOLS = {
    "docker": 'printf "%s\\n" "$DIGEST"',
    "gh": """case "$*" in
  "attestation verify "*) exit "$ATTESTATION" ;;
  "api --paginate "*) jq -r "$5" "$STATE/releases.json" ;;
  "api --method PATCH "*)
    cat > "$STATE/patch.json"
    jq -s '.[0] + .[1]' "$STATE/release.json" "$STATE/patch.json" > "$STATE/new.json"
    mv "$STATE/new.json" "$STATE/release.json" ;;
  *) cat "$STATE/release.json" ;;
esac""",
}


def write_notes(state: Path, release: dict, *, digest: str = IMAGE_DIGEST, attestation: int = 0, ids: tuple = (7,)):
    """Run the notes step of release.yml against a fake registry and a fake GitHub."""
    for name, script in FAKE_TOOLS.items():
        (state / name).write_text(f"#!/bin/sh\n{script}\n", encoding="utf-8")
        (state / name).chmod(0o755)
    listed = [{"id": number, "tag_name": "v1.2.3"} for number in ids]
    (state / "releases.json").write_text(json.dumps([*listed, {"id": 1, "tag_name": "v1.2.2"}]), encoding="utf-8")
    (state / "release.json").write_text(json.dumps(release), encoding="utf-8")
    script = workflow("release.yml")["jobs"]["finalize"]["steps"][0]["run"]
    env = {
        "PATH": f"{state}{os.pathsep}{os.environ['PATH']}", "STATE": str(state), "DIGEST": digest,
        "ATTESTATION": str(attestation), "IMAGE": "ghcr.io/mikomiel/privilege-broker", "VERSION": "1.2.3",
        "GITHUB_REPOSITORY": "mikomiel/privilege-broker", "GITHUB_REF": "refs/tags/v1.2.3",
        "GITHUB_REF_NAME": "v1.2.3", "GITHUB_SHA": "b" * 40,
    }
    # The options that Actions uses for ``shell: bash``.
    command = ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script]
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    return result, json.loads((state / "release.json").read_text(encoding="utf-8"))


def test_the_release_notes_get_one_digest_block_and_keep_their_text(tmp_path) -> None:
    text = "## 1.2.3\n\n### Features\n\n* a change"
    result, first = write_notes(tmp_path, {"draft": True, "tag_name": "v1.2.3", "body": text})
    assert result.returncode == 0, result.stdout + result.stderr
    reference = f"ghcr.io/mikomiel/privilege-broker:1.2.3@{IMAGE_DIGEST}"
    block = f"<!-- image-digest -->\nContainer image:\n\n```\n{reference}\n```\n<!-- /image-digest -->"
    assert first["body"] == f"{text}\n\n{block}"
    assert json.loads((tmp_path / "patch.json").read_text(encoding="utf-8"))["tag_name"] == "v1.2.3"
    result, second = write_notes(tmp_path, {**first, "body": first["body"].replace("a" * 64, "c" * 64)})
    assert result.returncode == 0, result.stdout + result.stderr
    assert second["body"] == first["body"]


@pytest.mark.parametrize(
    "text",
    [
        "* **<!-- image-digest -->:** a change\n* another change",
        "* **<!-- image-digest -->:** a change\n* **<!-- image-digest -->:** another change",
        "* **<!-- image-digest -->:** a change\n* drop <!-- /image-digest -->\n* another change",
    ],
    ids=["once", "twice", "both markers"],
)
def test_the_release_notes_keep_marker_text_of_the_changelog(tmp_path, text: str) -> None:
    reference = f"ghcr.io/mikomiel/privilege-broker:1.2.3@{IMAGE_DIGEST}"
    block = f"<!-- image-digest -->\nContainer image:\n\n```\n{reference}\n```\n<!-- /image-digest -->"
    release = {"draft": True, "tag_name": "v1.2.3", "body": text}
    for _ in ("first run", "rerun"):
        result, release = write_notes(tmp_path, release)
        assert result.returncode == 0, result.stdout + result.stderr
        assert release["body"] == f"{text}\n\n{block}"


def test_a_rerun_replaces_the_block_in_notes_with_crlf(tmp_path) -> None:
    result, first = write_notes(tmp_path, {"draft": True, "tag_name": "v1.2.3", "body": "one\ntwo"})
    assert result.returncode == 0, result.stdout + result.stderr
    returned = first["body"].replace("\n", "\r\n") + "\r\n"
    result, second = write_notes(tmp_path, {**first, "body": returned})
    assert result.returncode == 0, result.stdout + result.stderr
    assert second["body"] == "one\r\ntwo" + first["body"].removeprefix("one\ntwo")


def test_the_release_notes_of_a_published_release_stay(tmp_path) -> None:
    release = {"draft": False, "tag_name": "v1.2.3", "body": "edited by hand"}
    result, after = write_notes(tmp_path, release)
    assert result.returncode == 0, result.stdout + result.stderr
    assert after == release
    assert not (tmp_path / "patch.json").exists()


@pytest.mark.parametrize(
    "case",
    [
        {"digest": ""},
        {"digest": "sha256:" + "a" * 63},
        {"digest": f"{IMAGE_DIGEST}\nmore"},
        {"attestation": 1},
        {"ids": ()},
        {"ids": (7, 8)},
    ],
)
def test_the_release_notes_step_fails_closed(tmp_path, case: dict) -> None:
    result, _ = write_notes(tmp_path, {"draft": True, "tag_name": "v1.2.3", "body": ""}, **case)
    assert result.returncode == 1
    assert "release_notes_refused" in result.stdout
    assert not (tmp_path / "patch.json").exists()


def test_the_container_workflow_only_smoke_tests_pull_requests() -> None:
    document = workflow("container.yml")
    assert sorted(triggers(document)) == ["pull_request"]
    assert document["permissions"] == {"contents": "read"}
    assert list(document["jobs"]) == ["smoke"]
    assert "permissions" not in document["jobs"]["smoke"]


def test_the_image_test_closes_restarts_and_opens_the_service() -> None:
    steps = {step.get("name"): step for step in workflow("container.yml")["jobs"]["smoke"]["steps"]}
    script = steps["A file next to the database closes the service, also after a restart"]["run"]
    order = ["touch /smoke/closed", "expect '503 service_closed'", "docker restart broker",
             "expect '503 service_closed'", "rm /smoke/closed", "expect '200 None'"]
    assert re.findall("|".join(map(re.escape, dict.fromkeys(order))), script) == order


def test_the_attestation_check_uses_the_updater_with_a_pinned_tool_and_no_token() -> None:
    document = workflow("updater-attestation.yml")
    declared = triggers(document)
    assert sorted(declared) == ["pull_request", "schedule", "workflow_dispatch"]
    # Every other pull request must not depend on the registry and the trust root.
    assert declared["pull_request"] == {
        "paths": ["privilege_broker/updater.py", ".github/workflows/updater-attestation.yml"]
    }
    assert document["permissions"] == {"contents": "read"}
    (job,) = document["jobs"].values()
    assert not {"permissions", "env", "continue-on-error"} & set(job)
    checkout, install, check = job["steps"]
    assert checkout["with"]["persist-credentials"] is False
    assert "sha256sum --check" in install["run"]
    assert install["run"].rstrip().endswith(updater._COSIGN)
    assert check["run"].count("updater.verify_attestation(") == 2
    assert "secrets." not in str(job) and "github.token" not in str(job)


def test_each_change_that_can_break_an_update_starts_the_release_trial() -> None:
    document = workflow("release-trial.yml")
    paths = set(triggers(document)["pull_request"]["paths"])
    # A release pull request changes pyproject.toml and uv.lock.
    assert paths >= {"privilege_broker/**", "Containerfile", "pyproject.toml", "uv.lock", "examples/updater/**"}
    assert paths >= {"scripts/release_trial.sh", "scripts/updater_trial.sh", ".github/workflows/release-trial.yml"}
    assert document["permissions"] == {"contents": "read"}
    assert set(document["jobs"]) == {"newest-release", "release-trial"}
    # Only this job has a token, and it has no checkout, so it never runs the source of a pull request.
    find, upload = document["jobs"]["newest-release"]["steps"]
    assert find["env"] == {"GH_TOKEN": "${{ github.token }}"} and "uses" not in find
    assert upload["uses"].startswith("actions/upload-artifact@") and PINNED_ACTION.match(upload["uses"])
    # The files are at the top level of the artifact, and a second attempt of the run replaces them.
    assert upload["with"]["path"] == "attestations/*.json" and upload["with"]["overwrite"] is True
    job = document["jobs"]["release-trial"]
    assert job["needs"] == "newest-release"
    assert job["strategy"]["matrix"] == workflow("container.yml")["jobs"]["smoke"]["strategy"]["matrix"]
    assert not {"permissions", "env", "if", "continue-on-error"} & set(job)
    checkout, download, trial, _ = job["steps"]
    assert PINNED_ACTION.match(checkout["uses"]) and checkout["with"]["persist-credentials"] is False
    assert download["uses"].startswith("actions/download-artifact@") and PINNED_ACTION.match(download["uses"])
    assert trial["run"].replace("\\\n", "").split() == [
        "sudo", 'PRIVILEGE_BROKER_PREVIOUS_VERSION="$VERSION"',
        'PRIVILEGE_BROKER_PREVIOUS_ATTESTATIONS="$RUNNER_TEMP/attestations"',
        "scripts/release_trial.sh", "--this-host-is-disposable",
    ]  # fmt: skip
    assert trial["env"] == {"VERSION": "${{ needs.newest-release.outputs.version }}"}
    assert not {"if", "continue-on-error"} & set(trial)
    assert "secrets." not in str(job) and "github.token" not in str(job)


def test_both_published_platforms_are_built_on_their_own_hardware() -> None:
    for file, name in (("container.yml", "smoke"), ("image-vulnerabilities.yml", "image-vulnerabilities")):
        job = workflow(file)["jobs"][name]
        assert job["strategy"]["matrix"]["include"] == [
            {"arch": "amd64", "runner": "ubuntu-24.04"},
            {"arch": "arm64", "runner": "ubuntu-24.04-arm"},
        ]
        assert job["runs-on"] == "${{ matrix.runner }}"
        assert all(PINNED_ACTION.match(step["uses"]) for step in job["steps"] if "uses" in step)
        build = next(step for step in job["steps"] if "build-push-action" in step.get("uses", ""))
        assert build["with"]["platforms"] == "linux/${{ matrix.arch }}"
        assert build["with"]["push"] is False


def test_the_base_image_is_pinned_by_one_digest() -> None:
    images = re.findall(r"^FROM (\S+)", (ROOT / "Containerfile").read_text(encoding="utf-8"), re.MULTILINE)
    assert len(images) == 2
    assert len(set(images)) == 1
    assert re.fullmatch(r"python:3\.\d+-slim@sha256:[0-9a-f]{64}", images[0])


def test_the_image_scan_is_never_a_pull_request_check() -> None:
    """A new advisory must not fail a pull request that changed nothing."""
    scans = [path.name for path in WORKFLOWS.glob("*.yml") if "scan-action" in path.read_text(encoding="utf-8")]
    assert scans == ["image-vulnerabilities.yml"]
    document = workflow("image-vulnerabilities.yml")
    declared = triggers(document)
    assert sorted(declared) == ["push", "schedule", "workflow_dispatch"]
    assert declared["push"] == {"branches": ["main"], "paths": ["Containerfile", "pyproject.toml", "uv.lock"]}
    assert document["permissions"] == {"contents": "read"}
    (job,) = document["jobs"].values()
    assert "permissions" not in job
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert "continue-on-error" not in job
    scan = job["steps"][-1]
    assert not {"if", "continue-on-error"} & set(scan)
    assert scan["with"]["only-fixed"] is True
    assert scan["with"]["severity-cutoff"] == "high"


def test_release_please_leaves_a_tagged_draft_for_the_release_workflow() -> None:
    """Without the forced tag a draft release has no tag, so nothing starts ``release.yml``."""
    config = json.loads((ROOT / "release-please-config.json").read_text(encoding="utf-8"))
    assert config["draft"] is True
    assert config["force-tag-creation"] is True
    assert config["include-component-in-tag"] is False


def test_the_go_jobs_use_the_toolchain_of_the_module_and_pinned_tools() -> None:
    cache_action = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
    cache_key = "${{ runner.os }}-go-${{ hashFiles('mcp-server/go.sum') }}"
    cache_path = "~/go/pkg/mod\n~/.cache/go-build\n"
    jobs = {}
    for name, file in (("go", "ci.yml"), ("go-vulnerabilities", "go-vulnerabilities.yml")):
        job = workflow(file)["jobs"][name]
        assert "continue-on-error" not in job
        if name == "go":
            restore = [step for step in job["steps"] if step.get("uses") == f"actions/cache/restore@{cache_action}"]
            save = [step for step in job["steps"] if step.get("uses") == f"actions/cache/save@{cache_action}"]
            assert len(restore) == 1 and len(save) == 1
            assert restore[0].get("id") == "go-cache"
            assert "if" not in restore[0] and restore[0].get("continue-on-error") is True
            assert restore[0]["with"] == {
                "path": cache_path,
                "key": cache_key,
                "restore-keys": "${{ runner.os }}-go-\n",
            }
            assert save[0].get("if") == (
                "github.event_name == 'push' && github.ref == 'refs/heads/main'"
                " && steps.go-cache.outputs.cache-hit != 'true'"
            )
            assert save[0].get("continue-on-error") is True
            assert save[0]["with"] == {"path": cache_path, "key": cache_key}
            other_steps = [step for step in job["steps"] if step not in (restore[0], save[0])]
            assert not any("if" in step or "continue-on-error" in step for step in other_steps)
        else:
            assert not any("if" in step or "continue-on-error" in step for step in job["steps"])
        setup = next(step for step in job["steps"] if "setup-go" in step.get("uses", ""))
        assert PINNED_ACTION.match(setup["uses"])
        assert setup["with"] == {"go-version-file": "mcp-server/go.mod", "cache": False}
        jobs[name] = job
    (check,) = (step for step in jobs["go"]["steps"] if "/go-check@" in step.get("uses", ""))
    assert PINNED_ACTION.match(check["uses"])
    assert check["with"] == {"working-directory": "mcp-server"}
    # The shared actions never download another toolchain. This job runs `go` itself.
    assert jobs["go-vulnerabilities"]["env"] == {"GOTOOLCHAIN": "local"}
    scan = jobs["go-vulnerabilities"]["steps"][-1]["run"]
    assert re.search(r"govulncheck@v\d+\.\d+\.\d+ \./\.\.\.", scan)
    assert re.search(r"^toolchain go1\.\d+\.\d+$", (ROOT / "mcp-server/go.mod").read_text(), re.MULTILINE)


def test_the_vulnerability_scan_is_never_a_pull_request_check() -> None:
    """The merge policy refuses every red check, and the scan needs an external database."""
    scans = [path.name for path in WORKFLOWS.glob("*.yml") if "govulncheck" in path.read_text(encoding="utf-8")]
    assert scans == ["go-vulnerabilities.yml"]
    document = workflow("go-vulnerabilities.yml")
    declared = triggers(document)
    assert sorted(declared) == ["push", "schedule", "workflow_dispatch"]
    assert declared["push"] == {"branches": ["main"], "paths": ["mcp-server/**"]}
    assert document["permissions"] == {"contents": "read"}
    (job,) = document["jobs"].values()
    assert "permissions" not in job
    # A manual run on the branch of a pull request would add its result there.
    assert job["if"] == "github.ref == 'refs/heads/main'"


def test_ci_and_the_release_build_the_mcp_server_in_the_same_way() -> None:
    steps = workflow("ci.yml")["jobs"]["go"]["steps"]
    (trial,) = (step for step in steps if "/release-go@" in step.get("uses", ""))
    ci = "\n".join(step.get("run", "") for step in steps)
    # An empty value skips the end-to-end tests without a failure.
    assert re.search(r'PRIVILEGE_BROKER_MCP="\$RUNNER_TEMP/[\w./-]+/privilege-broker-mcp"', ci)
    assert "tests/test_mcp_server.py" in ci
    checkout, setup, build, upload = workflow("release.yml")["jobs"]["mcp-server"]["steps"]
    assert checkout["with"] == {"persist-credentials": False, "ref": "${{ github.sha }}"}
    assert setup["with"] == {"go-version-file": "mcp-server/go.mod", "cache": False}
    assert build["uses"] == trial["uses"]
    assert trial["with"] == build["with"] | {"version": "0.0.0"}
    assert build["with"]["version"] == "${{ needs.verify.outputs.version }}"
    # The program shows this variable to the MCP client. The tag does not version its module.
    assert build["with"]["version-variable"] == "main.version"
    # The finalize action attaches and attests each artifact with this prefix.
    assert upload["with"]["name"].startswith("release-")
    assert upload["with"]["if-no-files-found"] == "error"


def test_the_wheel_archives_hold_the_released_wheel_and_go_into_the_release() -> None:
    jobs = workflow("release.yml")["jobs"]
    assert jobs["wheels"]["needs"] == ["verify", "python"]
    checkout, _, _, download, build, upload = jobs["wheels"]["steps"]
    assert checkout["with"] == {"persist-credentials": False, "ref": "${{ github.sha }}"}
    # The name of the artifact of the shared python action. A build here would give a second wheel.
    assert download["with"] == {"name": "release-python", "path": "${{ runner.temp }}/package"}
    assert "scripts/build_wheel_archives.py" in build["run"] and '"$RUNNER_TEMP"/package/*.whl' in build["run"]
    assert not any("uv build" in step.get("run", "") for step in jobs["wheels"]["steps"])
    # The finalize action attaches and attests each artifact with this prefix.
    assert upload["with"]["name"].startswith("release-")
    assert upload["with"]["path"] == "${{ runner.temp }}/wheels/*.zip"
    assert upload["with"]["if-no-files-found"] == "error"


def test_ci_installs_the_wheel_archive_without_an_index_on_every_supported_python() -> None:
    job = workflow("ci.yml")["jobs"]["wheel-archive"]
    assert job["strategy"]["matrix"] == {"runner": [DEFAULT_RUNNER, "ubuntu-24.04-arm"]}
    assert "if" not in job
    setup = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/setup-python@"))
    build, install = [step["run"] for step in job["steps"] if "run" in step][1:]
    versions = re.search(r"for python in ([0-9. ]+);", install).group(1).split()
    script = (ROOT / "scripts" / "build_wheel_archives.py").read_text(encoding="utf-8")
    supported = re.findall(r'"(3\.\d+)"', re.search(r"^PYTHONS = (.*)$", script, re.MULTILINE).group(1))
    assert versions == supported == sorted(setup["with"]["python-version"].split())
    assert "scripts/build_wheel_archives.py" in build
    assert "--no-index --find-links wheels" in install
    for command in ("privilege-broker-worker", "privilege-broker-dispatcher"):
        assert f'"venv-$python/bin/{command}" --help' in install


def test_ci_runs_the_version_rule_with_the_downloaded_previous_release() -> None:
    job = workflow("ci.yml")["jobs"]["previous-release"]
    assert "if" not in job and "continue-on-error" not in job
    assert not any("if" in step or "continue-on-error" in step for step in job["steps"])
    download, run = job["steps"][-2:]
    assert download["run"] == 'uv run python scripts/previous_release.py "$RUNNER_TEMP/previous"'
    assert download["env"] == {"GH_TOKEN": "${{ github.token }}"}
    # Without the variable the test is skipped without a failure.
    assert 'PRIVILEGE_BROKER_PREVIOUS="$RUNNER_TEMP/previous"' in run["run"]
    assert "tests/test_previous_release.py" in run["run"]


def test_dependabot_covers_every_package_ecosystem() -> None:
    updates = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())["updates"]
    assert {(entry["package-ecosystem"], entry["directory"]) for entry in updates} == {
        ("github-actions", "/"),
        ("uv", "/"),
        ("gomod", "/mcp-server"),
        ("docker", "/"),
    }


def test_the_scanner_exception_admits_only_one_go_checksum_line() -> None:
    config = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    (exception,) = config["allowlists"]
    assert set(exception) == {"description", "targetRules", "regexTarget", "regexes"}
    assert (exception["targetRules"], exception["regexTarget"]) == (["generic-api-key"], "line")
    (expression,) = exception["regexes"]
    checksum = "h1:" + "aB3+/" * 8 + "xyz="
    line = f"golang.org/x/oauth2 v0.35.0 {checksum}"
    assert re.search(expression, line)
    assert re.search(expression, line.replace(" h1:", "/go.mod h1:"))
    for other in (
        f"{line} api_key = {checksum}",
        f"api_key = {checksum} {line}",
        line.replace("oauth2", "oauth3"),
        line.replace("golang.org", "golang-org"),
        line.replace("golang.org", "example.test/golang.org"),
        line.replace("xyz=", "xyzw="),
        line.replace("v0.35.0", "token"),
    ):
        assert not re.search(expression, other), other


def test_browser_flows_use_one_playwright_version_that_the_product_does_not_have() -> None:
    texts = [(WORKFLOWS / "browser-pages.yml").read_text(encoding="utf-8")]
    texts += [path.read_text(encoding="utf-8") for path in sorted((ROOT / "scripts").glob("browser_*_flow.py"))]
    versions = [re.findall(r"playwright==([0-9.]+)", text) for text in texts]
    assert len(texts) == 3 and all(versions)
    assert len({version for found in versions for version in found}) == 1
    for name in ("pyproject.toml", "uv.lock", "Containerfile"):
        assert "playwright" not in (ROOT / name).read_text(encoding="utf-8").lower()


def test_the_browser_workflow_runs_for_each_file_that_makes_a_page() -> None:
    paths = triggers(workflow("browser-pages.yml"))["pull_request"]["paths"]
    package = ROOT / "privilege_broker"
    sources = [
        path.relative_to(ROOT).as_posix()
        for path in package.rglob("*")
        if path.suffix in {".html", ".css", ".js"}
        or (path.suffix == ".py" and re.search(r"html_page\(|raise CeremonyError", path.read_text(encoding="utf-8")))
    ]
    assert len(sources) > 8
    for source in sources:
        assert any(source == path or source.startswith(path.removesuffix("**")) for path in paths), source
