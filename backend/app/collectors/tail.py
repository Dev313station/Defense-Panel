"""Incremental file tailer that survives rotation, truncation and partial lines."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator


class Tailer:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._inode: int | None = None
        self._offset = 0
        self._pending = b""

    def read_new(self, max_bytes: int = 2 * 1024 * 1024) -> Iterator[str]:
        """Yield complete new lines. Malformed bytes are replaced, never raised."""
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        if self._inode != st.st_ino or st.st_size < self._offset:
            # first read, rotation (new inode) or truncation
            self._inode = st.st_ino
            self._offset = 0
            self._pending = b""
        if st.st_size <= self._offset:
            return
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self._offset)
                chunk = fh.read(min(max_bytes, st.st_size - self._offset))
        except OSError:
            return
        self._offset += len(chunk)
        data = self._pending + chunk
        parts = data.split(b"\n")
        self._pending = parts.pop() if parts else b""
        if len(self._pending) > 1_000_000:  # runaway line guard
            self._pending = b""
        for raw in parts:
            line = raw.decode("utf-8", "replace").strip()
            if line:
                yield line
