#!/usr/bin/python3
"""
Author(s): Filip Chodura <chodufil@cvut.cz>

Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: windows.py
Description: Time windows of flow datasets.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

import pandas as pd

from config import ConfigError, Configurable, Requirement

# Key of the flow evidence collected without windowing
ALL_DATA = "all"

# Column with parsed UTC timestamps, added to the flows when a module needs them
TIME_COLUMN = "_daf_time"


def parse_duration(value: object) -> pd.Timedelta:
    """Parse a positive duration. Numbers are seconds, strings use pandas syntax (``15min``).

    Raises
    ------
    ValueError
        If the value is not a positive duration.
    """

    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            duration = pd.Timedelta(seconds=value)
        else:
            duration = pd.Timedelta(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"Invalid time window size: {value!r}") from error
    if pd.isna(duration) or duration <= pd.Timedelta(0):
        raise ValueError("Time window size must be greater than zero")
    return duration


def parse_timestamps(values: pd.Series, name: str) -> pd.Series:
    """Parse a timestamp column as UTC.

    Raises
    ------
    ValueError
        If a timestamp is missing or invalid.
    """

    timestamps = pd.to_datetime(values, errors="raise", utc=True)
    if timestamps.isna().any():
        raise ValueError(f"Timestamp column {name!r} contains missing values")
    return timestamps


def assign_time_buckets(flows: pd.DataFrame, *, timestamp_field: str, size: object) -> Tuple[pd.Series, pd.Series]:
    """Return the parsed timestamps and the clock-aligned bucket start of every flow.

    Raises
    ------
    KeyError
        If the timestamp column is missing.
    """

    if timestamp_field not in flows.columns:
        raise KeyError(f"Timestamp column {timestamp_field!r} is missing")
    timestamps = parse_timestamps(flows[timestamp_field], timestamp_field)
    return timestamps, timestamps.dt.floor(parse_duration(size))


def window_key(start: pd.Timestamp) -> str:
    """Return the key of a window in the state file."""

    return start.isoformat()


@dataclass(frozen=True)
class Piece:
    """Time span covered by the flows passed to one collection (a window or the whole dataset)."""

    start: pd.Timestamp
    end: pd.Timestamp


class WindowConfig(Configurable):
    """Configuration of time windows, the ``daf.windowing`` section.

    Flow evidence is collected and stored per window. A window already present in the
    state is not processed again.
    """

    REQUIREMENTS = (
        Requirement("enabled", bool),
        Requirement("size", (int, float, str), required_if={"enabled": True}),
    )

    def __init__(self, config: dict) -> None:
        """Check the windowing configuration.

        Raises
        ------
        ConfigError
            If the windowing configuration is invalid.
        """

        section = config["daf"].get("windowing") or {"enabled": False}
        self.section = self.check_config(section, "daf.windowing")
        if not self.enabled:
            return
        if section.get("type", "time") != "time":
            raise ConfigError("daf.windowing.type: only time windows are supported")
        if not config["daf"].get("timestamp_field"):
            raise ConfigError("daf.timestamp_field: required by windowing")
        try:
            self.duration = parse_duration(self.section["size"])
        except ValueError as error:
            raise ConfigError(f"daf.windowing.size: {error}") from error

    @property
    def enabled(self) -> bool:
        """Return whether windowing is enabled."""

        return self.section["enabled"]

    def describe(self):
        """Return the windowing stored in the state file, None without windowing."""

        return {"size": str(self.section["size"])} if self.enabled else None


__all__ = [
    "ALL_DATA",
    "Piece",
    "TIME_COLUMN",
    "WindowConfig",
    "assign_time_buckets",
    "parse_duration",
    "parse_timestamps",
    "window_key",
]
