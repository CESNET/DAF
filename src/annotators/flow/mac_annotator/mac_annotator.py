#!/usr/bin/python3
"""
Author(s): Matej Hulák <hulak@cesnet.cz>

Copyright: (C) 2025 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: mac_annotator.py
Description: Provides MAC address-based device annotation using OUI database.
"""

import csv
import logging
from pathlib import Path
from typing import Optional

import pandas as pd

from config import Requirement
from core import FlowAnnotator, ordered_union
from ip import Annotation

logger = logging.getLogger("MAC Annotator")


class OUIDatabase:
    """Database mapping MAC address OUIs to vendors and operating system families.

    Attributes
    ----------
    os_db : dict
        OUI mapped to ``{"vendor": ..., "os": ...}``.
    """

    def __init__(self, db_file: str) -> None:
        """Load the database.

        Parameters
        ----------
        db_file : str
            Path to the CSV database with ``OUI, vendor, OS family`` rows.

        Raises
        ------
        FileNotFoundError
            If the database file does not exist.
        ValueError
            If the database cannot be loaded.
        """

        self.os_db = None

        db_path = Path(db_file)
        if not db_path.exists():
            logger.error(f"MAC_annotator:: database file {db_path} does not exist")
            raise FileNotFoundError(
                "MAC_annotator:: Path to db_file does not exist: {}".format(db_path)
            )

        with db_path.open("r", encoding="utf-8") as file:
            csv_reader = csv.reader(file)
            self.os_db = {row[0]: {"vendor": row[1], "os": row[2]} for row in csv_reader}

        if self.os_db is None:
            logger.error("Unable to load database")
            raise ValueError("MAC_annotator:: Unable to load database")

    def get_os(self, oui: str) -> Optional[str]:
        """Return the OS family of an OUI.

        Parameters
        ----------
        oui : str
            OUI to get OS for.

        Returns
        -------
        str or None
            OS family for given OUI.
        """

        if oui in self.os_db:
            return self.os_db[oui]["os"]

        return None

    def annotation_for(self, mac: str) -> list:
        """Return the annotation fields of a MAC address.

        Parameters
        ----------
        mac : str
            MAC address.

        Returns
        -------
        list
            Group, class and OS family.
        """

        group = _class = family = None

        if len(mac) > 8:
            mac = mac[:8]

        family = self.get_os(mac)

        if family == "android":
            group = "end-device"
            _class = "mobile"

        if family == "macos":
            group = "end-device"

        return [group, _class, family]


class MACAnnotator(FlowAnnotator):
    """Annotate IP addresses by the vendor (OUI) of their MAC addresses.

    Evidence is the list of distinct MAC addresses of the IP. If ``daf.dst_ip_field``
    and ``dst_mac_field`` are set, MACs of flows destined to the IP are added too. An IP
    with more than one MAC is flagged as a possible multi-device.

    Attributes
    ----------
    oui_database : OUIDatabase
        Database mapping OUIs to vendors and operating systems.
    """

    name = "mac_annotator"
    description = "MAC annotation"
    REQUIREMENTS = (
        Requirement("db_file", str),
        Requirement("src_mac_field", str),
        Requirement("dst_mac_field", str, required=False),
    )
    DAF_REQUIREMENTS = (Requirement("dst_ip_field", str, default=None), Requirement("src_ip_field", str))

    @property
    def uses_dst(self) -> bool:
        """Return whether MACs of destination flows are used."""

        return self.daf_config["dst_ip_field"] is not None and "dst_mac_field" in self.config

    def required_columns(self) -> tuple:
        """Return the MAC columns (and the destination IP column if used)."""

        columns = (self.config["src_mac_field"],)
        if self.uses_dst:
            columns += (self.daf_config["dst_ip_field"], self.config["dst_mac_field"])
        return columns

    def setup(self) -> None:
        """Load the OUI database."""

        self.oui_database = OUIDatabase(self.config["db_file"])
        if self.daf_config["dst_ip_field"] is not None and "dst_mac_field" not in self.config:
            logger.warning("'dst_ip_field' is set but 'dst_mac_field' is missing, destination MACs are not used")

    @staticmethod
    def macs_by_ip(flows: pd.DataFrame, ip_field: str, mac_field: str) -> dict:
        """Return the distinct MACs of every IP, in the order of the flows."""

        pairs = flows.loc[flows[mac_field].notna(), [ip_field, mac_field]].drop_duplicates()
        result = {}
        for key, mac in zip(pairs[ip_field].astype(str).tolist(), pairs[mac_field].tolist()):
            result.setdefault(key, []).append(mac)
        return result

    def collect(self, flows: pd.DataFrame, piece=None) -> dict:
        """Collect the distinct MACs of every IP."""

        result = self.macs_by_ip(flows, self.daf_config["src_ip_field"], self.config["src_mac_field"])
        if self.uses_dst:
            dst_macs = self.macs_by_ip(flows, self.daf_config["dst_ip_field"], self.config["dst_mac_field"])
            for key, macs in dst_macs.items():
                result[key] = ordered_union(result.get(key, []), macs)
        return result

    def evaluate(self, ip, evidence) -> None:
        """Annotate by the single MAC, or flag the IP if it has more of them."""

        if not evidence:
            return
        if len(evidence) > 1:
            ip.multi_device.append(["MAC", evidence])
            return
        group, _class, os_family = self.oui_database.annotation_for(evidence[0])
        ip.add_annotation(self.name, Annotation(group, _class, os_family, None, None))
