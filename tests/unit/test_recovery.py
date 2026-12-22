from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.state_store import BackupIndex, StateStore
from sandboxspec.domain.errors import BackupError


def _tar(path: Path, entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(path, "w:gz") as handle:
        for info, data in entries:
            if data is not None:
                info.size = len(data)
                handle.addfile(info, io.BytesIO(data))
            else:
                handle.addfile(info)
    return path


def _file(name: str, data: bytes = b"hello") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    return info, data


def test_valid_archive_passes(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "ok.tar.gz", [_file("workspace/a.txt")])
    members = ArchiveStore().validate_archive(archive, max_uncompressed_gib=1)
    assert members[0].name == "workspace/a.txt"


def test_archive_root_entry_is_allowed(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "root.tar.gz", [(tarfile.TarInfo("."), b"")])
    members = ArchiveStore().validate_archive(archive, max_uncompressed_gib=1)
    assert members[0].name == "."


@pytest.mark.parametrize("name", ["../evil", "/etc/passwd", "workspace/../../evil"])
def test_traversal_and_absolute_entries_rejected(tmp_path: Path, name: str) -> None:
    archive = _tar(tmp_path / "bad.tar.gz", [_file(name)])
    with pytest.raises(BackupError):
        ArchiveStore().validate_archive(archive, max_uncompressed_gib=1)


def test_symlink_escape_rejected(tmp_path: Path) -> None:
    info = tarfile.TarInfo("link")
    info.type = tarfile.SYMTYPE
    info.linkname = "/etc/passwd"
    archive = _tar(tmp_path / "link.tar.gz", [(info, None)])
    with pytest.raises(BackupError, match="link escapes"):
        ArchiveStore().validate_archive(archive, max_uncompressed_gib=1)


def test_special_file_rejected(tmp_path: Path) -> None:
    info = tarfile.TarInfo("pipe")
    info.type = tarfile.FIFOTYPE
    archive = _tar(tmp_path / "fifo.tar.gz", [(info, None)])
    with pytest.raises(BackupError, match="special file"):
        ArchiveStore().validate_archive(archive, max_uncompressed_gib=1)


def test_manifest_hash_mismatch_rejected(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "backup.tar.gz", [_file("a.txt")])
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = {
        "schema_version": 1,
        "backup_id": "demo-1",
        "project": "demo-api",
        "complete": True,
        "archive": {"path": "backup.tar.gz", "sha256": digest},
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert ArchiveStore().validate_backup(tmp_path, max_uncompressed_gib=1)["backup_id"] == "demo-1"
    manifest["archive"]["sha256"] = "0" * 64
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BackupError, match="checksum"):
        ArchiveStore().validate_backup(tmp_path, max_uncompressed_gib=1)


def test_backup_index_prune_keeps_newest(tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    index = BackupIndex(state)
    for number, created in enumerate(["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"]):
        directory = state.path("backups", f"demo-{number}")
        directory.mkdir(parents=True)
        (directory / "backup.tar.gz").write_bytes(b"x")
        (directory / "manifest.json").write_text("{}", encoding="utf-8")
        index.add(
            {
                "backup_id": f"demo-{number}",
                "project": "demo-api",
                "path": str(directory),
                "created_at": created,
                "complete": True,
            }
        )
    removed = index.prune(retention_count=1)
    assert removed == ["demo-0"]
    assert [entry["backup_id"] for entry in index.load()] == ["demo-1"]
