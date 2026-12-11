#!/usr/bin/python3
"""
Author(s): Filip Chodura <chodufil@cvut.cz>

Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: core.py
Description: Base classes of DAF annotator and detector modules.
"""

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from config import ConfigError, Configurable
from ip import IP
from windows import Piece


class DAFModule(Configurable, ABC):
    """Base class of every DAF annotator and detector.

    Every module works in two steps:

    1. **collect**: the expensive part (reading flows, network lookups). It returns
       *evidence*, JSON-compatible data stored per IP in the state file.
    2. **evaluate**: turns the evidence of one IP into annotations and multi-device
       flags with the current configuration. It runs for every IP in every run.

    Modules derive from :class:`IPAnnotator` or :class:`FlowAnnotator`.

    The configuration is declared by ``REQUIREMENTS`` (keys of the module section)
    and ``DAF_REQUIREMENTS`` (keys of the ``daf`` section), see :mod:`config`.

    Attributes
    ----------
    kind : str
        ``"ip"`` or ``"flow"``.
    name : str
        Name of the configuration section, the key of the module evidence and of its
        annotation.
    description : str
        Label used in logs.
    config : dict
        Checked module configuration section.
    daf_config : dict
        Checked ``daf`` configuration section.
    full_config : dict
        Complete DAF configuration.
    """

    kind: str = ""
    name: str = ""
    description: str = ""
    DAF_REQUIREMENTS: tuple = ()

    def __init__(self, config: dict) -> None:
        """Check the module configuration.

        Raises
        ------
        TypeError
            If the subclass does not define ``name``.
        ConfigError
            If a configuration requirement is not met.
        """

        if not self.name:
            raise TypeError(f"{type(self).__name__} must define the class attribute 'name'")

        self.logger = logging.getLogger(self.label)
        if self.name not in config:
            self.logger.error(f"Configuration section '{self.name}' not found")
            raise ConfigError(f"{self.name}: configuration section not found")

        self.full_config = config
        self.config = self.check_config(config[self.name], self.name)
        self.daf_config = self.check_config(config["daf"], "daf", "DAF_REQUIREMENTS")
        self._is_set_up = False

    @property
    def label(self) -> str:
        """Return the label used in log messages."""

        return self.description or self.name

    def setup(self) -> None:
        """Load databases and other resources. Called once before first use."""

    def ensure_setup(self) -> None:
        """Call :meth:`setup` if it was not called yet."""

        if not self._is_set_up:
            self.setup()
            self._is_set_up = True

    def annotation_names(self) -> List[str]:
        """Return the names under which the module stores annotations."""

        return [self.name]

    @abstractmethod
    def evaluate(self, ip: IP, evidence: Any) -> None:
        """Annotate one IP from its evidence.

        Parameters
        ----------
        ip : IP
            IP object, modified in place.
        evidence : Any
            Evidence of this module for the IP, None if there is none.
        """


class IPAnnotator(DAFModule):
    """Base class of modules that need only the IP address (Shodan, reverse DNS, ...).

    Their evidence is collected once per IP and never merged.

    Attributes
    ----------
    collects : bool
        False for modules that need no collection (e.g. hand annotation rules).
    """

    kind = "ip"
    collects = True

    def collect(self, addresses: List[str]) -> Dict[str, Any]:
        """Collect evidence of IP addresses.

        The default implementation calls :meth:`lookup` for every address.

        Parameters
        ----------
        addresses : list
            IP address strings.

        Returns
        -------
        dict
            Evidence keyed by IP address string. Failed lookups are left out, so they
            are tried again in a later run.
        """

        self.ensure_setup()
        results = {}
        total = len(addresses)
        step = max(1, total // 10)
        for count, address in enumerate(addresses, start=1):
            evidence = self.lookup(address)
            if evidence is not None:
                results[address] = evidence
            if count % step == 0 or count == total:
                self.logger.info(f"    -- {self.label} ... {count}/{total}")
        return results

    def lookup(self, address: str) -> Optional[Any]:
        """Collect the evidence of one IP address, None if the lookup failed."""

        raise NotImplementedError


class IPSource(ABC):
    """Mixin of modules that add IP addresses of their own input (e.g. an Nmap report)."""

    @abstractmethod
    def provide_ips(self) -> Tuple[str, List[str]]:
        """Return the name of the source and its IP address strings."""


class FlowAnnotator(DAFModule):
    """Base class of modules deriving evidence from flows (SNI, User-Agent, MAC, NAT).

    Evidence is collected from one window (or the whole dataset) at once, keyed by IP.
    Evidence of several windows or datasets is combined by :meth:`merge`.
    """

    kind = "flow"
    needs_time = False

    def required_columns(self) -> Tuple[str, ...]:
        """Return the flow columns the module needs."""

        return ()

    def columns(self, header: List[str]) -> List[str]:
        """Return the columns to load for the module.

        Raises
        ------
        KeyError
            If a required column is missing in the dataset.
        """

        missing = [column for column in self.required_columns() if column not in header]
        if missing:
            self.logger.error(f"Columns not found in the dataset: {', '.join(missing)}")
            raise KeyError(f"{self.name}:: columns not found in the dataset: {', '.join(missing)}")
        return list(self.required_columns())

    @abstractmethod
    def collect(self, flows: pd.DataFrame, piece: Optional[Piece] = None) -> Dict[str, Any]:
        """Collect evidence of all source IPs of the flows.

        Parameters
        ----------
        flows : pd.DataFrame
            Flows of one window or of the whole dataset.
        piece : Piece, optional
            Time span of the flows, given when the dataset has timestamps.

        Returns
        -------
        dict
            Evidence keyed by IP address string.
        """

    def merge(self, old: Any, new: Any) -> Any:
        """Combine evidence of the same IP. The default is an ordered union of lists."""

        return ordered_union(old, new)


class Detector(FlowAnnotator):
    """Base class of flow-based detectors of multi-device IP addresses (e.g. NAT).

    Attributes
    ----------
    evidence_label : str
        Label of the evidence stored in ``ip.multi_device``.
    """

    evidence_label: str = ""

    def flag(self, ip: IP, details: Any) -> None:
        """Flag the IP as a possible multi-device, with the details as evidence."""

        ip.multi_device.append([self.evidence_label or self.name, details])


def ordered_union(old: list, new: list) -> list:
    """Return the items of both lists without duplicates, in first-seen order."""

    seen = {_hashable(item) for item in old}
    result = list(old)
    for item in new:
        key = _hashable(item)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def _hashable(item: Any) -> Any:
    """Return a hashable form of a JSON value (lists become tuples)."""

    return tuple(_hashable(value) for value in item) if isinstance(item, list) else item


__all__ = ["DAFModule", "Detector", "FlowAnnotator", "IPAnnotator", "IPSource", "ordered_union"]
