"""A private file gives its secret only from the open regular file that no other account can use."""

from __future__ import annotations

import os
import struct
import threading

import pytest

from privilege_broker.core.private_file import read_private_file

SECRET = "synthetic-secret"


def _write(path, content: bytes = SECRET.encode() + b"\n", mode: int = 0o600):
    path.write_bytes(content)
    path.chmod(mode)
    return path


@pytest.mark.parametrize("mode", [0o400, 0o600])
@pytest.mark.parametrize(
    ("end", "kept"), [("", ""), ("\n", ""), ("\r\n", ""), ("\n\n", "\n"), ("\n\r\n", "\n"), ("\r", "\r"), (" ", " ")]
)
def test_one_line_end_is_removed(tmp_path, mode, end, kept) -> None:
    assert read_private_file(str(_write(tmp_path / "secret", (SECRET + end).encode(), mode))) == SECRET + kept


def test_a_chain_of_links_as_in_a_kubernetes_volume_is_followed(tmp_path) -> None:
    (tmp_path / "..version").mkdir()
    _write(tmp_path / "..version" / "secret", mode=0o400)
    (tmp_path / "..data").symlink_to("..version")
    (tmp_path / "secret").symlink_to("..data/secret")
    assert read_private_file(str(tmp_path / "secret")) == SECRET


@pytest.mark.parametrize("mode", [0o640, 0o440, 0o604, 0o620, 0o602, 0o610, 0o601])
def test_access_for_group_or_others_is_refused_also_behind_a_link(tmp_path, mode) -> None:
    _write(tmp_path / "secret-name", mode=mode)
    (tmp_path / "link").symlink_to("secret-name")
    for name in ("secret-name", "link"):
        with pytest.raises(ValueError, match="group or others") as error:
            read_private_file(str(tmp_path / name))
        assert SECRET not in str(error.value) and name not in str(error.value)


@pytest.mark.parametrize("kind", ["fifo", "device", "directory"])
@pytest.mark.parametrize("linked", [False, True])
def test_something_else_than_a_regular_file_is_refused_at_once(tmp_path, kind, linked) -> None:
    path = tmp_path / "other"
    if kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "directory":
        path.mkdir(0o700)
    path = "/dev/null" if kind == "device" else path
    if linked:
        (tmp_path / "link").symlink_to(path)
        path = tmp_path / "link"
    errors = []

    def read() -> None:
        try:
            read_private_file(str(path))
        except (OSError, ValueError) as error:
            errors.append(error)

    thread = threading.Thread(target=read, daemon=True)  # A read that blocks must not stop the tests.
    thread.start()
    thread.join(5)
    assert len(errors) == 1


@pytest.mark.parametrize(
    ("owner", "mode", "accepted"),
    [
        ("own", 0o400, True), ("own", 0o600, True), ("root", 0o400, True), ("root", 0o600, False),
        ("root", 0o440, False), ("other", 0o400, False), ("other", 0o600, False),
    ],
)  # fmt: skip
def test_only_this_account_and_root_can_own_the_file(tmp_path, monkeypatch, owner, mode, accepted) -> None:
    path = str(_write(tmp_path / "secret", mode=mode))
    original, own = os.fstat, 12345
    user = {"own": own, "root": 0, "other": own + 1}[owner]
    monkeypatch.setattr(os, "geteuid", lambda: own)
    # The fifth member of the result is the owner.
    monkeypatch.setattr(os, "fstat", lambda fd: os.stat_result((*original(fd)[:4], user, *original(fd)[5:])))
    if accepted:
        assert read_private_file(path) == SECRET
    else:
        with pytest.raises(ValueError, match="the file must belong|group or others"):
            read_private_file(path)


NO_NAME = 0xFFFFFFFF
ACL = [(1, 4, NO_NAME), (2, 4, 12345), (4, 0, NO_NAME), (16, 4, NO_NAME), (32, 0, NO_NAME)]


@pytest.mark.parametrize(
    ("owner", "entries", "accepted"),
    [
        (0, ACL, True),
        (54321, ACL, False),
        (0, [*ACL[:1], (2, 4, 54321), *ACL[2:]], False),
        (0, [*ACL[:2], (2, 4, 54321), *ACL[2:]], False),
        (0, [*ACL[:2], (4, 4, NO_NAME), *ACL[3:]], False),
        (0, [*ACL[:3], (8, 4, 54321), *ACL[3:]], False),
        (0, [*ACL[:4], (32, 4, NO_NAME)], False),
    ],
    ids=["systemd", "another owner", "another account", "two accounts", "group", "named group", "others"],
)
def test_a_credential_of_systemd_is_only_for_this_account(tmp_path, monkeypatch, owner, entries, accepted) -> None:
    """The form of ``LoadCredential`` with ``User=``: root has the file, and an ACL permits one account to read."""
    path, original = _write(tmp_path / "secret", mode=0o400), os.fstat
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    try:
        os.setxattr(path, "system.posix_acl_access", acl)
    except OSError as error:
        pytest.skip(f"the file system has no ACL: {error.strerror}")
    assert path.stat().st_mode & 0o770 == 0o440
    monkeypatch.setattr(os, "geteuid", lambda: 12345)
    monkeypatch.setattr(os, "fstat", lambda fd: os.stat_result((*original(fd)[:4], owner, *original(fd)[5:])))
    if accepted:
        assert read_private_file(str(path)) == SECRET
    else:
        with pytest.raises(ValueError, match="group or others"):
            read_private_file(str(path))


def test_a_change_between_the_check_and_the_read_has_no_effect(tmp_path, monkeypatch) -> None:
    path, original = _write(tmp_path / "secret"), os.fstat

    def replace_after_check(descriptor):
        state = original(descriptor)
        _write(tmp_path / "new", b"replaced", 0o644).replace(path)
        return state

    monkeypatch.setattr(os, "fstat", replace_after_check)
    assert read_private_file(str(path)) == SECRET


def test_a_file_that_grows_after_the_check_is_refused(tmp_path, monkeypatch) -> None:
    path, original = _write(tmp_path / "secret", b"x" * 4096), os.fstat
    assert len(read_private_file(str(path))) == 4096

    def grow(descriptor):
        state = original(descriptor)
        with path.open("ab") as file:
            file.write(b"x")
        return state

    monkeypatch.setattr(os, "fstat", grow)
    with pytest.raises(ValueError, match="more than 4096 bytes"):
        read_private_file(str(path))
