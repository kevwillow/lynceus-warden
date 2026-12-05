"""Tests for the mesh key generation CLI and key-file validation."""

from __future__ import annotations

import base64
import stat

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
    assert base64.b64encode(key).decode("ascii") not in combined
    assert str(output) in captured.out
    assert "o1.key" in captured.out
    assert "scp" in captured.out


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

    assert mesh_keygen.main(["o1", "--out", str(output), "--force"]) == 0

    assert len(output.read_bytes()) == 32
    assert output.read_bytes() != b"z" * 32
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "node_id",
    ["", "UPPER", "with_underscore", "space here", "x" * 17, "o1.example"],
)
def test_keygen_rejects_bad_node_ids(node_id, tmp_path):
    with pytest.raises(SystemExit) as exc_info:
        mesh_keygen.main([node_id, "--out", str(tmp_path / "key")])

    assert exc_info.value.code == 2
    assert not (tmp_path / "key").exists()


@pytest.mark.parametrize("mode", [0o600, 0o640])
def test_load_key_accepts_private_modes(tmp_path, mode):
    path = tmp_path / "mesh.key"
    path.write_bytes(bytes(range(32)))
    path.chmod(mode)

    assert mesh_keygen.load_key(path) == bytes(range(32))


@pytest.mark.parametrize("mode", [0o644, 0o666])
def test_load_key_rejects_overbroad_modes(tmp_path, mode):
    path = tmp_path / "mesh.key"
    path.write_bytes(bytes(range(32)))
    path.chmod(mode)

    with pytest.raises(ValueError, match="chmod 640"):
        mesh_keygen.load_key(path)


def test_load_key_rejects_wrong_length(tmp_path):
    path = tmp_path / "mesh.key"
    path.write_bytes(b"short")
    path.chmod(0o600)

    with pytest.raises(ValueError, match="32 bytes"):
        mesh_keygen.load_key(path)


def test_load_key_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        mesh_keygen.load_key(tmp_path / "missing.key")
