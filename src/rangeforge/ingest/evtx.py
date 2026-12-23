"""EVTX file ingestion using the Rust-backed ``evtx`` parser."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import orjson
from evtx import PyEvtxParser

from rangeforge.ingest.windows import normalize_windows_record
from rangeforge.schema.events import NormalizedEvent


def iter_evtx_records(path: Path) -> Iterator[dict[str, Any]]:
    size = path.stat().st_size
    if size < 0x11000 or (size - 0x1000) % 0x10000:
        raise ValueError(f"{path.name}: truncated EVTX file ({size} bytes)")
    parser = PyEvtxParser(str(path))
    for index, record in enumerate(parser.records_json(), start=1):
        payload = record.get("data") if isinstance(record, dict) else None
        if not payload:
            raise ValueError(f"{path.name}: EVTX record {index} has no data")
        try:
            yield orjson.loads(payload)
        except orjson.JSONDecodeError as exc:
            raise ValueError(f"{path.name}: EVTX record {index} has invalid JSON") from exc


def iter_evtx(
    path: Path,
    *,
    labels: tuple[str, ...] = (),
    source_file: str | None = None,
) -> Iterator[NormalizedEvent]:
    """Yield normalized events from an ``.evtx`` file, in file order."""
    name = source_file or path.name
    for record in iter_evtx_records(path):
        yield normalize_windows_record(record, source_file=name, labels=labels)
