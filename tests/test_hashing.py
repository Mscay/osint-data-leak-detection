import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unicodedata

import pytest

from osint.input_adapter import CollectionInputAdapter
import osint.processing.hashing as hashing
from osint.processing.hashing import HashingError, hash_file_sha256
from osint.processing.models import HashInfo, ProcessedResource


@pytest.fixture
def storage(tmp_path):
    root = tmp_path / "output" / "collected"
    root.mkdir(parents=True)
    return root


def hash_file(path, root, base):
    return hash_file_sha256(path, storage_dir=root, base_dir=base)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        "Tiếng Việt\n".encode("utf-8"),
        b"\x00\xff\xfe\x80binary",
        b"x" * (1024 * 1024 - 1),
        b"x" * (1024 * 1024),
        b"x" * (1024 * 1024 + 1),
        b"x" * (3 * 1024 * 1024 + 31),
    ],
)
def test_hashes_exact_file_bytes(storage, tmp_path, content):
    path = storage / "file"
    path.write_bytes(content)
    result = hash_file(path, storage, tmp_path)
    assert result.algorithm == "sha256"
    assert result.value == hashlib.sha256(content).hexdigest()
    assert len(result.value) == 64
    assert result.value == result.value.lower()
    assert path.read_bytes() == content
    assert HashInfo.from_dict(json.loads(result.to_json())) == result


def test_byte_identity_not_normalized(storage, tmp_path):
    inputs = [
        "ế\n".encode(),
        "e\u0302\u0301\n".encode(),
        "ế\r\n".encode(),
        "ế\n".encode(),
        "Ế\n".encode(),
    ]
    assert unicodedata.normalize("NFC", inputs[0].decode()) == unicodedata.normalize(
        "NFC", inputs[1].decode()
    )
    results = []
    for index, content in enumerate(inputs):
        path = storage / str(index)
        path.write_bytes(content)
        results.append(hash_file(path, storage, tmp_path).value)
        assert results[-1] == hashlib.sha256(content).hexdigest()
    assert results[0] == results[3]
    assert len({results[0], results[1], results[2], results[4]}) == 4


def test_one_byte_change_has_different_digest(storage, tmp_path):
    results = []
    for index, content in enumerate((b"abcdef", b"abcdeg")):
        path = storage / str(index)
        path.write_bytes(content)
        result = hash_file(path, storage, tmp_path)
        assert result.value == hashlib.sha256(content).hexdigest()
        results.append(result.value)
    assert results[0] != results[1]


def test_output_fits_processed_resource(storage, tmp_path):
    path = storage / "file"
    path.write_bytes(b"payload")
    result = hash_file(path, storage, tmp_path)
    data = {
        "schema_version": "1.0",
        "resource_id": "2f1c1d57-3c22-4efb-8ec2-4e51b063c095",
        "source": dict.fromkeys(
            ("source_url", "final_url", "discovery_input", "discovered_from",
             "discovery_method", "collection_run_id", "collected_at")
        ),
        "file": {
            "file_name": "file", "file_path": str(path), "file_type": "txt",
            "mime_type": "text/plain", "file_size": 7, "http_status": 200,
        },
        "hash": result.to_dict(),
        "deduplication": {"status": "skipped", "is_duplicate": None, "duplicate_of": None},
        "processing_provenance": {"extraction_reused": False, "reused_from_resource_id": None},
        "metadata": {"http": {}, "document": {}, "normalized": {}},
        "raw_extraction": None,
        "content": {"units": []},
        "status": {
            "processing": "success", "extraction": "skipped",
            "started_at": None, "completed_at": None,
        },
        "errors": [],
    }
    resource = ProcessedResource.from_dict(data)
    assert resource.hash == result
    assert ProcessedResource.from_json(resource.to_json()).hash == result


def test_relative_paths_use_collection_base(storage, tmp_path, monkeypatch):
    path = storage / "file"
    path.write_bytes(b"content")
    monkeypatch.chdir(storage)
    result = hash_file(
        path.relative_to(tmp_path), storage.relative_to(tmp_path), tmp_path
    )
    assert result.value == hashlib.sha256(b"content").hexdigest()
    assert hash_file(path, storage, tmp_path) == result


def test_adapter_eligible_path_is_rechecked(storage, tmp_path):
    path = storage / "file"
    path.write_bytes(b"payload")
    relative = str(path.relative_to(tmp_path))
    record = {
        "source_url": "https://example.test/file", "discovered_from": None,
        "discovery_method": "seed", "final_url": "https://example.test/file",
        "collected_at": "2026-10-31T10:37:01+00:00", "http_status": 200,
        "content_type": "text/plain", "content_length": 7, "file_size": 7,
        "resource_type": "txt", "file_name": "file", "storage_path": relative,
        "robots_status": "allowed", "robots_disallowed": False,
        "scope_status": "internal", "crawl_status": "fetched", "depth": 0,
        "collection_status": "success", "error": None,
    }
    summary = dict.fromkeys(
        ("candidates", "downloads_attempted", "requests_sent", "bytes_collected",
         "succeeded", "failed", "skipped", "too_large", "redirect_rejected"), 0
    )
    output = {
        "target_url": "https://example.test/", "collected_at": record["collected_at"],
        "discovery_input": "output/discovery_results.json", "summary": summary,
        "resources": [record],
    }
    adapter = CollectionInputAdapter(storage.relative_to(tmp_path), base_dir=tmp_path)
    resource = adapter.adapt(output).eligible_resources[0]
    assert resource.data["storage_path"] == relative
    assert hash_file(relative, adapter.storage_dir, adapter.base_dir).value == hashlib.sha256(
        b"payload"
    ).hexdigest()
    path.unlink()
    with pytest.raises(HashingError) as error:
        hash_file(relative, adapter.storage_dir, adapter.base_dir)
    assert error.value.code == "HASH_FILE_NOT_FOUND"


@pytest.mark.parametrize("kind", ["outside", "traversal", "sibling_prefix"])
def test_outside_storage_rejected(storage, tmp_path, kind):
    outside = tmp_path / "outside"
    if kind == "sibling_prefix":
        outside = storage.parent / "collected-other" / "file"
        outside.parent.mkdir()
    outside.write_bytes(b"outside")
    path = outside
    if kind == "traversal":
        path = storage / ".." / ".." / ".." / "outside"
    with pytest.raises(HashingError) as error:
        hash_file(path, storage, tmp_path)
    assert error.value.code == "HASH_OUTSIDE_STORAGE_ROOT"


def test_outside_symlink_rejected(storage, tmp_path):
    outside = tmp_path / "outside"
    outside.write_bytes(b"outside")
    link = storage / "link"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("This environment does not permit creating symlinks")
    with pytest.raises(HashingError) as error:
        hash_file(link, storage, tmp_path)
    assert error.value.code == "HASH_OUTSIDE_STORAGE_ROOT"


@pytest.mark.parametrize(
    ("path_kind", "code"),
    [
        ("missing", "HASH_FILE_NOT_FOUND"),
        ("directory", "HASH_NOT_REGULAR_FILE"),
        ("missing_root", "HASH_INVALID_PATH"),
        ("file_root", "HASH_INVALID_PATH"),
        ("relative_base", "HASH_INVALID_PATH"),
        ("nul_path", "HASH_INVALID_PATH"),
        ("empty_path", "HASH_INVALID_PATH"),
    ],
)
def test_invalid_paths(storage, tmp_path, path_kind, code):
    path = storage / "file"
    path.write_bytes(b"x")
    root = storage
    base = tmp_path
    if path_kind == "missing":
        path = storage / "missing"
    elif path_kind == "directory":
        path = storage
    elif path_kind == "missing_root":
        root = tmp_path / "missing"
    elif path_kind == "file_root":
        root = path
    elif path_kind == "relative_base":
        base = Path("relative")
    elif path_kind == "nul_path":
        path = "bad\x00path"
    else:
        path = ""
    with pytest.raises(HashingError) as error:
        hash_file(path, root, base)
    assert error.value.code == code


def test_permission_error_is_chained(storage, tmp_path, monkeypatch):
    path = storage / "file"
    path.write_bytes(b"content")
    original_open = Path.open

    def denied(self, *args, **kwargs):
        if self == path:
            raise PermissionError("denied")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied)
    with pytest.raises(HashingError) as error:
        hash_file(path, storage, tmp_path)
    assert error.value.code == "HASH_ACCESS_DENIED"
    assert isinstance(error.value.__cause__, PermissionError)


class ReadingProxy:
    def __init__(self, source, action):
        self.source = source
        self.action = action
        self.read_sizes = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.source.close()

    def fileno(self):
        return self.source.fileno()

    def read(self, size):
        self.read_sizes.append(size)
        data = self.source.read(size)
        self.action(self, data)
        return data


def monitor_open(monkeypatch, path, action):
    original_open = Path.open
    proxies = []

    def monitored(self, *args, **kwargs):
        source = original_open(self, *args, **kwargs)
        if self == path:
            proxy = ReadingProxy(source, action)
            proxies.append(proxy)
            return proxy
        return source

    monkeypatch.setattr(Path, "open", monitored)
    return proxies


@pytest.mark.parametrize("mutation", ["truncate", "append"])
def test_mutation_during_read_rejected(storage, tmp_path, monkeypatch, mutation):
    path = storage / "file"
    path.write_bytes(b"abcdefghij")
    monkeypatch.setattr(hashing, "_CHUNK_SIZE", 4)

    def mutate(proxy, data):
        if len(proxy.read_sizes) == 1:
            with open(path, "wb" if mutation == "truncate" else "ab") as writer:
                writer.write(b"z")

    proxies = monitor_open(monkeypatch, path, mutate)
    with pytest.raises(HashingError) as error:
        hash_file(path, storage, tmp_path)
    assert error.value.code == "HASH_FILE_CHANGED"
    assert proxies[0].source.closed


def test_metadata_change_is_detected(storage, tmp_path, monkeypatch):
    path = storage / "file"
    path.write_bytes(b"content")
    original = os.fstat
    count = 0

    def altered(fd):
        nonlocal count
        result = original(fd)
        count += 1
        if count == 2:
            return SimpleNamespace(
                st_size=result.st_size, st_mtime_ns=result.st_mtime_ns + 1,
                st_dev=result.st_dev, st_ino=result.st_ino, st_mode=result.st_mode,
            )
        return result

    monkeypatch.setattr(hashing.os, "fstat", altered)
    with pytest.raises(HashingError) as error:
        hash_file(path, storage, tmp_path)
    assert error.value.code == "HASH_FILE_CHANGED"


def test_path_replacement_is_detected(storage, tmp_path, monkeypatch):
    path = storage / "file"
    path.write_bytes(b"content")
    original = Path.stat
    target_calls = 0

    def changed(self, *args, **kwargs):
        nonlocal target_calls
        result = original(self, *args, **kwargs)
        if self == path:
            target_calls += 1
            if target_calls == 2:
                return SimpleNamespace(
                    st_size=result.st_size, st_mtime_ns=result.st_mtime_ns,
                    st_dev=result.st_dev, st_ino=result.st_ino + 1,
                    st_mode=result.st_mode,
                )
        return result

    monkeypatch.setattr(Path, "stat", changed)
    with pytest.raises(HashingError) as error:
        hash_file(path, storage, tmp_path)
    assert error.value.code == "HASH_FILE_CHANGED"


def test_path_disappearing_after_read_is_changed(storage, tmp_path, monkeypatch):
    path = storage / "file"
    path.write_bytes(b"content")
    original = Path.resolve

    def disappeared(self, *args, **kwargs):
        if self == path and kwargs.get("strict"):
            raise FileNotFoundError("file disappeared")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", disappeared)
    with pytest.raises(HashingError) as error:
        hash_file(path, storage, tmp_path)
    assert error.value.code == "HASH_FILE_CHANGED"
    assert isinstance(error.value.__cause__, FileNotFoundError)


def test_read_failure_closes_file_and_returns_no_digest(storage, tmp_path, monkeypatch):
    path = storage / "file"
    path.write_bytes(b"abcdefghij")
    monkeypatch.setattr(hashing, "_CHUNK_SIZE", 4)

    def fail(proxy, data):
        if len(proxy.read_sizes) == 2:
            raise OSError("read failure")

    proxies = monitor_open(monkeypatch, path, fail)
    with pytest.raises(HashingError) as error:
        hash_file(path, storage, tmp_path)
    assert error.value.code == "HASH_READ_FAILED"
    assert isinstance(error.value.__cause__, OSError)
    assert proxies[0].source.closed


@pytest.mark.parametrize("chunk_size", [1, 4, 1024, 1024 * 1024])
def test_chunked_reads_and_closure(storage, tmp_path, monkeypatch, chunk_size):
    path = storage / "file"
    content = b"some bytes across multiple chunks"
    path.write_bytes(content)
    monkeypatch.setattr(hashing, "_CHUNK_SIZE", chunk_size)
    proxies = monitor_open(monkeypatch, path, lambda proxy, data: None)

    def reject_read_bytes(self):
        raise AssertionError("read_bytes must not be used by hashing")

    monkeypatch.setattr(Path, "read_bytes", reject_read_bytes)
    result = hash_file(path, storage, tmp_path)
    assert result.value == hashlib.sha256(content).hexdigest()
    assert proxies[0].source.closed
    assert all(size == chunk_size for size in proxies[0].read_sizes)
