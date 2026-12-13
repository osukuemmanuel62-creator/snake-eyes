"""Evidence file storage (standard library only, no Django).

Rules this module enforces:

* Evidence lives under one private root directory that is never served by the web
  server. Files get random server-side names (32 hex characters); the uploader's file
  name is never used as a path.
* The original is written once, hashed while it is written, then made read-only.
  It is never opened for writing again and never overwritten.
* Analysis runs on a temporary *working copy*, which is deleted afterwards.
* Names are validated before every filesystem access (no path traversal) and files are
  opened without following symbolic links where the platform supports it.
* Nothing here executes, imports or extracts uploaded content.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

CHUNK = 1024 * 1024
_NAME_RE = re.compile(r"^[0-9a-f]{32}$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class UploadTooLarge(Exception):
    """The upload exceeded the configured size limit."""


class StoredFileMissing(Exception):
    """The stored file no longer exists or is not a regular file."""


@dataclass(frozen=True)
class StoredFile:
    stored_name: str
    size: int
    sha256: str
    md5: str


class EvidenceStore:
    def __init__(self, root: str | os.PathLike):
        self.root = Path(root)
        self.originals = self.root / "originals"
        self.incoming = self.root / "incoming"
        self.work = self.root / "work"
        for directory in (self.root, self.originals, self.incoming, self.work):
            directory.mkdir(parents=True, exist_ok=True)
            try:
                directory.chmod(0o700)  # only the server's user may enter
            except OSError:
                pass

    # ---- path safety ---------------------------------------------------
    def path_for(self, stored_name: str) -> Path:
        if not isinstance(stored_name, str) or not _NAME_RE.match(stored_name):
            raise ValueError("Invalid stored file name.")
        path = self.originals / stored_name[:2] / stored_name
        root = os.path.realpath(self.originals)
        if os.path.commonpath([root, os.path.realpath(path.parent)]) != root:
            raise ValueError("Stored path escapes the evidence root.")
        return path

    def exists(self, stored_name: str) -> bool:
        path = self.path_for(stored_name)
        return path.is_file() and not path.is_symlink()

    def _open_read(self, stored_name: str):
        path = self.path_for(stored_name)
        try:
            fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
        except (FileNotFoundError, NotADirectoryError):
            raise StoredFileMissing(stored_name) from None
        except OSError:
            raise StoredFileMissing(stored_name) from None
        return os.fdopen(fd, "rb")

    def open_original(self, stored_name: str):
        """Open the original read-only (for download). The caller must close it."""
        return self._open_read(stored_name)

    # ---- writing -------------------------------------------------------
    def save(self, chunks: Iterable[bytes], max_bytes: int) -> StoredFile:
        """Stream ``chunks`` to a new private file, hashing while writing.

        The file is written to ``incoming/`` first and moved into place only when
        complete, so a failed or oversized upload never leaves a partial original.
        """
        stored_name = uuid.uuid4().hex
        partial = self.incoming / f"{stored_name}.part"
        sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
        size = 0
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                for chunk in chunks:
                    size += len(chunk)
                    if size > max_bytes:
                        raise UploadTooLarge(f"Upload exceeds the {max_bytes}-byte limit.")
                    sha.update(chunk)
                    md5.update(chunk)
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            final = self.path_for(stored_name)
            final.parent.mkdir(parents=True, exist_ok=True)
            try:
                final.parent.chmod(0o700)
            except OSError:
                pass
            os.replace(partial, final)
            final.chmod(0o440)  # read-only: the original must never change
        except BaseException:
            try:
                partial.unlink()
            except FileNotFoundError:
                pass
            raise
        return StoredFile(stored_name, size, sha.hexdigest(), md5.hexdigest())

    def discard(self, stored_name: str) -> None:
        """Remove a stored file. Only used to roll back an upload that failed midway."""
        path = self.path_for(stored_name)
        try:
            path.chmod(0o600)
            path.unlink()
        except FileNotFoundError:
            pass

    # ---- reading / hashing ---------------------------------------------
    def hash_original(self, stored_name: str) -> tuple[str, str, int]:
        """Return (sha256, md5, size) by re-reading the stored file."""
        sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
        size = 0
        with self._open_read(stored_name) as handle:
            while True:
                block = handle.read(CHUNK)
                if not block:
                    break
                size += len(block)
                sha.update(block)
                md5.update(block)
        return sha.hexdigest(), md5.hexdigest(), size

    def stat_original(self, stored_name: str) -> os.stat_result:
        with self._open_read(stored_name) as handle:
            return os.fstat(handle.fileno())

    @contextmanager
    def working_copy(self, stored_name: str) -> Iterator[Path]:
        """Yield a private temporary copy for analysis; it is deleted afterwards."""
        directory = self.work / uuid.uuid4().hex
        directory.mkdir(mode=0o700)
        copy = directory / "copy.bin"
        try:
            with self._open_read(stored_name) as source:
                fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as target:
                    shutil.copyfileobj(source, target, CHUNK)
            yield copy
        finally:
            shutil.rmtree(directory, ignore_errors=True)
