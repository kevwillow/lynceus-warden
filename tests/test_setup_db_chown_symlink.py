"""--system setup must not follow a symlink planted among the DB files.

Setup runs as root and gives the database and SQLite's files beside it to
``lynceus:lynceus`` 0640. That directory is owned by the lynceus user, and
``is_file``/``os.chown``/``os.chmod`` all follow symlinks, so the daemon
account could plant ``lynceus.db-wal -> /etc/shadow`` and have root hand it the
file. Cold review 2026-12-12.
"""

from __future__ import annotations

import grp
import os
import pwd
import stat
from types import SimpleNamespace

import pytest

from lynceus.setup import core


@pytest.fixture
def as_current_user(monkeypatch):
    me = SimpleNamespace(pw_uid=os.getuid())
    my_group = SimpleNamespace(gr_gid=os.getgid())
    monkeypatch.setattr(pwd, "getpwnam", lambda name: me)
    monkeypatch.setattr(grp, "getgrnam", lambda name: my_group)
    monkeypatch.setattr(core, "_frontend_is_windows", lambda: False)
    monkeypatch.setattr(core, "_frontend_is_macos", lambda: False)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_planted_symlink_is_not_followed(tmp_path, as_current_user):
    data = tmp_path / "lib"
    data.mkdir()
    victim = tmp_path / "shadow"
    victim.write_text("secret")
    victim.chmod(0o604)
    db = data / "lynceus.db"
    db.write_text("")
    db.chmod(0o666)
    (data / "lynceus.db-wal").symlink_to(victim)

    chowned = core._chown_db_files(db)

    assert stat.S_IMODE(victim.stat().st_mode) == 0o604, "root followed the symlink"
    assert chowned == [str(db)]
    assert stat.S_IMODE(db.stat().st_mode) == 0o640


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("err", ["EACCES", "ENXIO"])
def test_an_open_failure_other_than_a_symlink_is_raised(
    tmp_path, as_current_user, monkeypatch, err
):
    """Only a symlink (ELOOP) or a file that vanished is skipped. Swallowing
    every OSError reported success while the real DB stayed root-owned and
    unreadable by the service. Codex review, 2026-12-13."""
    import errno

    data = tmp_path / "lib"
    data.mkdir()
    db = data / "lynceus.db"
    db.write_text("")
    real_open = os.open

    code = getattr(errno, err)

    def _fail(path, flags, *args):
        # ENXIO is skipped only for a real socket; on a regular file it is a
        # failure like any other.
        if str(path) == str(db):
            raise OSError(code, os.strerror(code), str(path))
        return real_open(path, flags, *args)

    monkeypatch.setattr(core.os, "open", _fail)
    with pytest.raises(OSError):
        core._chown_db_files(db)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_file_that_vanishes_after_enxio_is_skipped(tmp_path, as_current_user, monkeypatch):
    """The `lstat` that tells a socket from a file can race a delete."""
    import errno

    data = tmp_path / "lib"
    data.mkdir()
    db = data / "lynceus.db"
    db.write_text("")
    gone = data / "lynceus.db-shm"
    gone.write_text("")
    real_open, real_lstat = os.open, os.lstat

    def _open(path, flags, *args):
        if str(path) == str(gone):
            raise OSError(errno.ENXIO, os.strerror(errno.ENXIO), str(path))
        return real_open(path, flags, *args)

    def _lstat(path, *a, **kw):
        if str(path) == str(gone):
            raise FileNotFoundError(errno.ENOENT, "gone", str(path))
        return real_lstat(path, *a, **kw)

    monkeypatch.setattr(core.os, "open", _open)
    monkeypatch.setattr(core.os, "lstat", _lstat)
    assert core._chown_db_files(db) == [str(db)]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_only_the_database_and_its_own_files_change_owner(tmp_path, as_current_user):
    """A moved database can share its folder, and the start of its name, with
    the operator's own files. Its name can hold glob characters too."""
    db = tmp_path / "mine[1].db"
    own = [db, *(tmp_path / f"mine[1].db{end}" for end in ("-journal", "-shm", "-wal"))]
    others = [tmp_path / n for n in ("mine[1].db.bak", "mine[1].db-allow.yaml", "mine1.db")]
    for path in (*own, *others):
        path.write_text("")
        path.chmod(0o666)

    assert sorted(core._chown_db_files(db)) == sorted(map(str, own))
    assert {stat.S_IMODE(p.stat().st_mode) for p in others} == {0o666}
