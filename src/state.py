#!/usr/bin/python3
"""
Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: state.py
Description: State file of DAF: processed datasets, windows and the evidence of every IP.
"""

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Union

from ip import IP, IPCollection

logger = logging.getLogger("State")

FORMAT = 2


class StateError(ValueError):
    """Raised when the state file cannot be used for the requested run."""


def file_sha256(path: Union[str, Path]) -> str:
    """Return the SHA-256 of a file."""

    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(8 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class DAFState:
    """Everything DAF needs to evaluate again or to continue with new data.

    Attributes
    ----------
    datasets : list
        Processed datasets, ``{"sha256", "file", "added"}``. A dataset with a listed
        hash is refused, delete its entry to process it again.
    windowing : dict or None
        Windowing the evidence was collected with.
    windows : list
        Keys of the processed windows.
    ips : IPCollection
        IPs with their evidence.
    """

    def __init__(self, windowing: Optional[dict] = None) -> None:
        """Create an empty state."""

        self.datasets = []
        self.windowing = windowing
        self.windows = []
        self.ips = IPCollection()

    def check_windowing(self, windowing: Optional[dict]) -> None:
        """Refuse to continue with a different windowing than the state was created with.

        Raises
        ------
        StateError
            If the windowing differs.
        """

        if windowing != self.windowing:
            raise StateError(
                f"State was created with windowing {self.windowing}, the configuration has {windowing}"
            )

    def has_dataset(self, sha256: str) -> bool:
        """Return whether a dataset with this hash was already processed."""

        return any(entry["sha256"] == sha256 for entry in self.datasets)

    def add_dataset(self, sha256: str, path: Union[str, Path]) -> None:
        """Record a processed dataset."""

        self.datasets.append(
            {
                "sha256": sha256,
                "file": Path(path).name,
                "added": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
        )

    def add_windows(self, keys: List[str]) -> None:
        """Record processed windows."""

        known = set(self.windows)
        self.windows.extend(key for key in keys if key not in known)
        self.windows.sort()

    def add_ips(self, addresses: List[str]) -> int:
        """Add IPs that are not in the state yet, return how many were added."""

        added = 0
        for address in addresses:
            if self.ips.add(IP(address)):
                added += 1
        return added

    def save(self, path: Union[str, Path]) -> None:
        """Write the state. A temporary file is renamed, so a crash cannot corrupt it."""

        path = Path(path)
        data = {
            "format": FORMAT,
            "datasets": self.datasets,
            "windowing": self.windowing,
            "windows": self.windows,
            "ips": [ip.export() for ip in self.ips],
        }
        temporary = path.with_name(path.name + ".tmp")
        with open(temporary, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=1)
        os.replace(temporary, path)
        logger.info(f"State saved to {path}")

    @classmethod
    def load(cls, path: Union[str, Path]) -> "DAFState":
        """Read a state file.

        Raises
        ------
        StateError
            If the file is missing or has an unsupported format.
        """

        path = Path(path)
        if not path.is_file():
            raise StateError(f"State file {path} does not exist")
        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file)
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise StateError(f"State file {path} has an unsupported format, create it again")

        state = cls(data.get("windowing"))
        state.datasets = data.get("datasets", [])
        state.windows = data.get("windows", [])
        state.ips.extend(IP.load(item) for item in data.get("ips", []))
        return state


__all__ = ["DAFState", "StateError", "file_sha256"]
