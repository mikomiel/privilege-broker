"""Command that compares the effective PVE policy of the broker with the one of a dispatcher.

It reads the two files with ``load_policy``, makes no network call and writes no file.
It does not prove what a node has loaded. ``docs/configuration.md`` describes the output
and the status codes.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from .common import Policy, PolicyError, load_policy

_SIDES = ("broker", "dispatcher")
_DIFFERENT = 1
_FAILED = 2
_DESCRIPTION = (
    "Compare the PVE policy file of the broker with the one of a dispatcher. "
    "The command compares files only. It does not prove what a node has loaded."
)
_STATUS = (
    "Exit status: 0, the same effect. 1, a difference. A different schema version is a difference, "
    "also when all grants are the same: read the lines 'mutation grants' and 'read grants'. "
    "Then examine each other line (denied targets, host units, limits). "
    "2, a file that cannot be read or is not valid, or wrong use."
)


def _load(side: str, path: Path) -> Policy:
    """Load one file. The message of a failure names the side and never the path."""
    try:
        return load_policy(path)
    except PolicyError as exc:
        cause = exc.__cause__
        if cause is None:
            reason = str(exc)
        else:
            reason = f"the policy file is unreadable: {getattr(cause, 'strerror', None) or cause}"
    except RecursionError:
        reason = "the policy file is nested too deeply"
    raise PolicyError(f"{side}: {reason}")


def _grants(policy: dict[str, Any], section: str) -> set[tuple[str, str, int]]:
    # Not each action name has a guest kind, for example backup.verify, so the tuple keeps the kind.
    return {(action, kind, i) for kind in ("ct", "vm") for action, ids in policy[section][kind].items() for i in ids}


def _only_in_one(label: str, broker: set[Any], dispatcher: set[Any]) -> list[str]:
    """Return one line for each side and action, kind or host unit that the other side does not have."""
    lines = []
    for side, only in zip(_SIDES, (broker - dispatcher, dispatcher - broker)):
        grouped: dict[str, list[str]] = {}
        for item in sorted(only):
            name, numbers = (item[0], [str(item[-1])]) if isinstance(item, tuple) else (item, [])
            grouped.setdefault(name, []).extend(numbers)
        lines += [f"{label} only in {side}: {name} {', '.join(ids)}".rstrip() for name, ids in grouped.items()]
    return lines


def compare(broker: Policy, dispatcher: Policy) -> tuple[list[str], bool]:
    """Return the lines of the report, and whether the two policies differ."""
    first, second = broker.to_canonical_dict(), dispatcher.to_canonical_dict()
    lines = []
    if first["version"] != second["version"]:
        lines.append(f"schema version: broker {first['version']}, dispatcher {second['version']}")
    for label, section in (("mutation", "mutations"), ("read", "reads")):
        found = _only_in_one(f"{label} grant", _grants(first, section), _grants(second, section))
        lines += [f"{label} grants: {'different' if found else 'same'}", *found]
    denied = [{(kind, i) for kind, ids in policy["denied_targets"].items() for i in ids} for policy in (first, second)]
    lines += _only_in_one("denied target", *denied)
    lines += _only_in_one("host unit", *(set(policy["reads"]["host_units"]) for policy in (first, second)))
    for key in sorted(first["limits"].keys() | second["limits"].keys()):
        values = [policy["limits"].get(key, "not set") for policy in (first, second)]
        if values[0] != values[1]:
            lines.append(f"limit {key}: broker {values[0]}, dispatcher {values[1]}")
    return lines, first != second


def main(argv: list[str] | None = None) -> int:
    """Return 0 for the same effect, 1 for a difference, 2 when the command cannot compare."""
    parser = argparse.ArgumentParser(prog="privilege-broker-pve-policy", description=_DESCRIPTION, epilog=_STATUS)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser(
        "compare", help="compare two policy files", description=_DESCRIPTION, epilog=_STATUS
    )
    command.add_argument("broker_policy", type=Path, metavar="BROKER_POLICY", help="the policy file of the broker")
    command.add_argument(
        "dispatcher_policy", type=Path, metavar="DISPATCHER_POLICY", help="the policy file of a dispatcher"
    )
    options = parser.parse_args(argv)
    try:
        broker = _load("broker", options.broker_policy)
        dispatcher = _load("dispatcher", options.dispatcher_policy)
    except PolicyError as exc:
        print(f"privilege-broker-pve-policy: {exc}", file=sys.stderr)
        return _FAILED
    lines, different = compare(broker, dispatcher)
    print("compared files only; this does not prove what a node has loaded", *lines, sep="\n")
    return _DIFFERENT if different else 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())
