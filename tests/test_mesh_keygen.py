"""Tests for the mesh key generation CLI and key-file validation."""

from __future__ import annotations

import base64
import os
import stat
import threading

import pytest

from lynceus.cli import mesh_keygen


def test_keygen_writes_private_key_without_printing_it(tmp_path, capsys):
    output = tmp_path / "mesh-node.key"

    assert mesh_keygen.main(["o1", "--out", str(output)]) == 0

    key = output.read_bytes()
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert len(key) == 32
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert key.hex() not in combined
    assert key.hex().upper() not in combined
    assert base64.b64encode(key).decode("ascii") not in combined
    assert base64.urlsafe_b64encode(key).decode("ascii") not in combined
    assert str(output) in captured.out
    assert "o1.key" in captured.out
    assert "ssh <collector>" in captured.out


def test_keygen_prints_system_install_ownership_step(tmp_path, capsys):
    output = tmp_path / "mesh-node.key"

    assert mesh_keygen.main(["o1", "--out", str(output)]) == 0

    out = capsys.readouterr().out
    assert f"sudo chown root:lynceus {output} && sudo chmod 640 {output}" in out
    assert "User=lynceus" in out
    assert f"sudo cat {output} | ssh <collector> 'umask 077; cat > o1.key'" in out
    assert "sudo install -D -m 640 -o root -g lynceus o1.key /etc/lynceus/mesh-keys/o1.key" in out


def test_keygen_refuses_overwrite_without_force(tmp_path, capsys):
    output = tmp_path / "mesh-node.key"
    original = b"z" * 32
    output.write_bytes(original)

    assert mesh_keygen.main(["o1", "--out", str(output)]) == 1

    assert output.read_bytes() == original
    assert "--force" in capsys.readouterr().err


def test_keygen_force_replaces_existing_key(tmp_path):
    output = tmp_path / "mesh-node.key"
    output.write_bytes(b"z" * 32)
    output.chmod(0o644)

    assert mesh_keygen.main(["o1", "--out", str(output), "--force"]) == 0

    assert len(output.read_bytes()) == 32
    assert output.read_bytes() != b"z" * 32
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mesh-node.key"]


def test_keygen_force_writes_private_temp_in_same_dir_then_replaces(tmp_path, monkeypatch):
    output = tmp_path / "mesh-node.key"
    output.write_bytes(b"z" * 32)
    seen = []
    real_replace = os.replace

    def spy_replace(src, dst):
        src_path = os.fspath(src)
        seen.append(
            (
                os.path.dirname(src_path),
                os.fspath(dst),
                stat.S_IMODE(os.stat(src_path).st_mode),
                os.path.getsize(src_path),
                output.read_bytes(),
            )
        )
        return real_replace(src, dst)

    monkeypatch.setattr(mesh_keygen.os, "replace", spy_replace)

    assert mesh_keygen.main(["o1", "--out", str(output), "--force"]) == 0

    assert seen == [(str(tmp_path), str(output), 0o600, 32, b"z" * 32)]


@pytest.mark.parametrize("failing", ["write", "fsync"])
def test_keygen_force_failure_keeps_old_key(tmp_path, monkeypatch, capsys, failing):
    output = tmp_path / "mesh-node.key"
    original = b"z" * 32
    output.write_bytes(original)

    def boom(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(mesh_keygen.os, failing, boom)

    assert mesh_keygen.main(["o1", "--out", str(output), "--force"]) == 1

    assert output.read_bytes() == original
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mesh-node.key"]
    assert "cannot write" in capsys.readouterr().err


def test_keygen_force_dir_fsync_failure_reports_the_new_key(tmp_path, monkeypatch, capsys):
    """After the rename the old key is gone: say so, print next steps, exit 0."""
    output = tmp_path / "mesh-node.key"
    original = b"z" * 32
    output.write_bytes(original)

    def boom(_directory):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(mesh_keygen, "_fsync_dir", boom)

    assert mesh_keygen.main(["o1", "--out", str(output), "--force"]) == 0

    assert output.read_bytes() != original
    captured = capsys.readouterr()
    assert "was written" in captured.err
    assert "sync" in captured.err
    assert "cannot write" not in captured.err
    assert "Next steps:" in captured.out


@pytest.mark.parametrize(
    "node_id",
    ["", "UPPER", "with_underscore", "space here", "x" * 17, "o1.example", "o1\n", "../x"],
)
def test_keygen_rejects_bad_node_ids(node_id, tmp_path):
    with pytest.raises(SystemExit) as exc_info:
        mesh_keygen.main([node_id, "--out", str(tmp_path / "key")])

    assert exc_info.value.code == 2
    assert not (tmp_path / "key").exists()


# --- load_key ---------------------------------------------------------------


def _key_file(tmp_path, data=bytes(range(32)), mode=0o600):
    path = tmp_path / "mesh.key"
    path.write_bytes(data)
    path.chmod(mode)
    return path


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o400, 0o440])
def test_load_key_accepts_private_modes(tmp_path, mode):
    assert mesh_keygen.load_key(_key_file(tmp_path, mode=mode)) == bytes(range(32))


@pytest.mark.parametrize("mode", [0o644, 0o660, 0o666, 0o604, 0o620, 0o602])
def test_load_key_rejects_overbroad_modes(tmp_path, mode):
    with pytest.raises(ValueError, match="chmod 640"):
        mesh_keygen.load_key(_key_file(tmp_path, mode=mode))


@pytest.mark.parametrize("size", [0, 5, 31, 33, 4096])
def test_load_key_rejects_wrong_length(tmp_path, size):
    with pytest.raises(ValueError, match="32 bytes"):
        mesh_keygen.load_key(_key_file(tmp_path, data=b"k" * size))


def test_load_key_reads_at_most_33_bytes(tmp_path, monkeypatch):
    path = _key_file(tmp_path, data=b"k" * 1_000_000)
    requested = []
    real_read = os.read

    def spy_read(fd, n):
        requested.append(n)
        return real_read(fd, n)

    monkeypatch.setattr(mesh_keygen.os, "read", spy_read)

    with pytest.raises(ValueError, match="32 bytes"):
        mesh_keygen.load_key(path)
    assert requested and sum(requested) <= 33


def test_load_key_rejects_symlink(tmp_path):
    target = _key_file(tmp_path)
    link = tmp_path / "link.key"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="symlink"):
        mesh_keygen.load_key(link)


def test_load_key_rejects_fifo_without_hanging(tmp_path):
    fifo = tmp_path / "mesh.key"
    os.mkfifo(fifo, 0o600)
    outcome = {}

    def attempt():
        try:
            mesh_keygen.load_key(fifo)
        except BaseException as exc:  # noqa: BLE001 - recorded and asserted below
            outcome["exc"] = exc
        else:
            outcome["exc"] = None

    worker = threading.Thread(target=attempt, daemon=True)
    worker.start()
    worker.join(timeout=5)
    if worker.is_alive():
        # Unblock the stuck open() so the daemon thread can exit, then fail.
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        os.close(fd)
        pytest.fail("load_key blocked on a FIFO")
    assert isinstance(outcome["exc"], ValueError)
    assert "regular file" in str(outcome["exc"])


def test_load_key_rejects_directory(tmp_path):
    directory = tmp_path / "mesh.key"
    directory.mkdir(mode=0o700)

    with pytest.raises(ValueError, match="regular file"):
        mesh_keygen.load_key(directory)


def test_load_key_rejects_foreign_owner(tmp_path, monkeypatch):
    path = _key_file(tmp_path)
    if os.geteuid() == 0:
        os.chown(path, 4242, -1)
    else:
        real_uid = os.geteuid()
        monkeypatch.setattr(mesh_keygen.os, "geteuid", lambda: real_uid + 1)

    with pytest.raises(ValueError, match="owned by"):
        mesh_keygen.load_key(path)


def test_load_key_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        mesh_keygen.load_key(tmp_path / "missing.key")


@pytest.mark.parametrize("failing", ["write", "fsync"])
def test_keygen_failed_new_write_leaves_no_partial_key(tmp_path, monkeypatch, failing):
    output = tmp_path / "mesh-node.key"

    def boom(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(mesh_keygen.os, failing, boom)

    assert mesh_keygen.main(["o1", "--out", str(output)]) == 1
    assert list(tmp_path.iterdir()) == []
