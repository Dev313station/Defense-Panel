import os
from pathlib import Path

from app.collectors.tail import Tailer


def test_reads_only_new_complete_lines(tmp_path: Path):
    p = tmp_path / "log.json"
    p.write_text('{"a":1}\n{"a":2}\n{"partial', encoding="utf-8")
    t = Tailer(p)
    assert list(t.read_new()) == ['{"a":1}', '{"a":2}']
    with p.open("a", encoding="utf-8") as fh:
        fh.write(':2}\n{"a":3}\n')
    assert list(t.read_new()) == ['{"partial:2}', '{"a":3}']
    assert list(t.read_new()) == []


def test_missing_file_then_appears(tmp_path: Path):
    p = tmp_path / "later.log"
    t = Tailer(p)
    assert list(t.read_new()) == []
    p.write_text("line1\n", encoding="utf-8")
    assert list(t.read_new()) == ["line1"]


def test_rotation_resets_offset(tmp_path: Path):
    p = tmp_path / "rot.log"
    p.write_text("old1\nold2\n", encoding="utf-8")
    t = Tailer(p)
    assert list(t.read_new()) == ["old1", "old2"]
    p.rename(tmp_path / "rot.log.1")
    p.write_text("new1\n", encoding="utf-8")
    assert list(t.read_new()) == ["new1"]


def test_truncation_resets(tmp_path: Path):
    p = tmp_path / "t.log"
    p.write_text("aaaa\nbbbb\n", encoding="utf-8")
    t = Tailer(p)
    list(t.read_new())
    p.write_text("c\n", encoding="utf-8")  # same inode, smaller size
    assert list(t.read_new()) == ["c"]


def test_invalid_utf8_does_not_raise(tmp_path: Path):
    p = tmp_path / "bin.log"
    p.write_bytes(b"ok line\n\xff\xfe broken\n")
    t = Tailer(p)
    lines = list(t.read_new())
    assert lines[0] == "ok line" and len(lines) == 2
