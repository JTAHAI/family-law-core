import os

import pytest

from family_law_core.security.durable_io import DurableIOError, read_bounded_regular_file


def test_small_reads_allocate_at_most_the_observed_size_plus_one(monkeypatch, tmp_path):
    path = tmp_path / "fictional.json"
    sample = b'{"fictional": true}'
    path.write_bytes(sample)
    read = os.read

    def restricted_read(descriptor, count):
        if count > len(sample) + 1:
            raise MemoryError("synthetic allocation limit")
        return read(descriptor, count)

    monkeypatch.setattr(os, "read", restricted_read)
    assert read_bounded_regular_file(path, max_bytes=1024 * 1024) == sample


def test_file_growth_during_the_read_is_rejected(monkeypatch, tmp_path):
    path = tmp_path / "fictional.json"
    path.write_bytes(b"candidate")
    read = os.read

    def read_after_growth(descriptor, count):
        with path.open("ab") as stream:
            stream.write(b" appended")
        return read(descriptor, count)

    monkeypatch.setattr(os, "read", read_after_growth)
    with pytest.raises(DurableIOError, match="file_size_changed"):
        read_bounded_regular_file(path, max_bytes=1024 * 1024)
