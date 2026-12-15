import json
from unittest.mock import patch
from uuid import uuid4

import pytest

from osint.processing.persistence import read_manifest, read_resource, write_manifest, write_resource
from test_p18_orchestrator import collection, run


def test_resource_create_only_and_roundtrip(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    path = root / "file"
    path.write_text("data", encoding="utf-8")
    output = tmp_path / "output"
    result = run([collection(path)], (root, output))
    resource = result.resources[0]
    target = output / "resources" / f"{resource.resource_id}.json"
    before = target.read_bytes()
    with pytest.raises(FileExistsError):
        write_resource(output, resource)
    assert target.read_bytes() == before
    assert read_resource(output, resource.resource_id).to_dict() == resource.to_dict()
    assert not list(target.parent.glob(".processing-*.tmp"))


def test_atomic_publish_failure_cleans_temp(tmp_path):
    batch = str(uuid4())
    output = tmp_path / "output"
    with patch("osint.processing.persistence.os.link", side_effect=PermissionError("denied")):
        with pytest.raises(PermissionError):
            write_manifest(output, batch, {"batch_id": batch})
    folder = output / "runs" / batch
    assert not (folder / "manifest.json").exists()
    assert not list(folder.glob(".processing-*.tmp"))


def test_manifest_create_only_and_validate_identity(tmp_path):
    batch = str(uuid4())
    manifest = {"batch_id": batch, "resource_ids": []}
    path = write_manifest(tmp_path, batch, manifest)
    with pytest.raises(FileExistsError):
        write_manifest(tmp_path, batch, manifest)
    assert read_manifest(tmp_path, batch) == manifest
    path.write_text(json.dumps({"batch_id": str(uuid4())}), encoding="utf-8")
    with pytest.raises(ValueError, match="batch_id"):
        read_manifest(tmp_path, batch)


@pytest.mark.parametrize("identifier", ["../escape", "", "abc"])
def test_rejects_non_uuid_paths(tmp_path, identifier):
    with pytest.raises(ValueError):
        read_resource(tmp_path, identifier)
