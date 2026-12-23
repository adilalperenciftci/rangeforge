"""Dataset abstraction: a catalog of labelled sample files that can be fetched
into the local cache and replayed through the ingest pipeline."""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path

import httpx
from pydantic import BaseModel, ConfigDict

from rangeforge.paths import data_dir
from rangeforge.schema.events import NormalizedEvent


class DatasetEntry(BaseModel):
    """One sample file inside a dataset."""

    model_config = ConfigDict(frozen=True)

    dataset: str
    path: str
    """Path inside the upstream repository."""
    url: str
    tactic: str | None = None
    techniques: tuple[str, ...] = ()
    """ATT&CK technique ids, e.g. ``T1003.001``."""
    size: int | None = None
    sha256: str | None = None

    @property
    def local_name(self) -> str:
        digest = hashlib.sha1(self.path.encode(), usedforsecurity=False).hexdigest()[:8]
        return f"{digest}_{Path(self.path).name}"

    def local_path(self, cache: Path | None = None) -> Path:
        return (cache or data_dir() / "raw") / self.dataset / self.local_name

    @property
    def labels(self) -> tuple[str, ...]:
        return self.techniques


class DatasetSource(ABC):
    """A remote dataset we know how to enumerate, fetch and replay."""

    name: str

    def __init__(self, cache: Path | None = None) -> None:
        self.cache = cache or data_dir() / "raw"

    @abstractmethod
    def entries(self) -> list[DatasetEntry]: ...

    @abstractmethod
    def replay(self, entry: DatasetEntry) -> Iterator[NormalizedEvent]: ...

    def is_cached(self, entry: DatasetEntry) -> bool:
        return _verified(entry, entry.local_path(self.cache))

    def fetch(self, entry: DatasetEntry, *, client: httpx.Client | None = None) -> Path:
        size, sha256 = entry.size, entry.sha256
        if size is None or sha256 is None:
            raise ValueError(f"{entry.path}: missing pinned size or SHA-256")
        target = entry.local_path(self.cache)
        if _verified(entry, target):
            return target
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".part")
        own = client is None
        client = client or httpx.Client(timeout=60, follow_redirects=True)
        try:
            with client.stream("GET", entry.url) as resp:
                resp.raise_for_status()
                with tmp.open("wb") as fh:
                    for chunk in resp.iter_bytes():
                        fh.write(chunk)
            if not _verified(entry, tmp):
                raise ValueError(f"{entry.path}: size or SHA-256 mismatch")
            tmp.replace(target)
        finally:
            tmp.unlink(missing_ok=True)
            if own:
                client.close()
        return target

    def fetch_all(self, entries: list[DatasetEntry] | None = None) -> list[Path]:
        entries = entries if entries is not None else self.entries()
        with httpx.Client(timeout=60, follow_redirects=True) as client:
            return [self.fetch(e, client=client) for e in entries]


def _verified(entry: DatasetEntry, path: Path) -> bool:
    if entry.size is None or entry.sha256 is None:
        return False
    if not path.is_file() or path.stat().st_size != entry.size:
        return False
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1_048_576), b""):
            digest.update(chunk)
    return digest.hexdigest() == entry.sha256
