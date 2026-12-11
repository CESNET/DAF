#!/usr/bin/python3
"""
Author(s): Matej Hulák <hulak@cesnet.cz>

Copyright: (C) 2025 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: sni_annotator.py
Description: SNI annotator module used to annotate IP addresses with SNI-based metadata.
"""

import csv
import logging
from collections import Counter
from pathlib import Path

import pandas as pd

from config import Requirement
from core import FlowAnnotator, ordered_union
from ip import Annotation

logger = logging.getLogger("SNI Annotator")


class SNIDatabase:
    """SNI Annotator class.

    Attributes
    ----------
    os_db : dict[dict[str, str]]
        Dictionary with SNI as key and OS family and group as values.
    """

    def __init__(self, db_path: str) -> None:
        """SNI Annotator constructor.

        Parameters
        ----------
        db_path : str
            Path to database file.

        Raises
        ------
        FileNotFoundError
            If the database file does not exist.
        ValueError
            If the database could not be loaded.
        """
        self.os_db = None

        db_path = Path(db_path)
        if not db_path.exists():
            logger.error(f"Database file {db_path} does not exist")
            raise FileNotFoundError("SNI_annotator:: Path to db_file does not exist")

        with db_path.open("r", encoding="utf-8") as file:
            csv_reader = csv.reader(file)
            self.os_db = {}

            header = next(csv_reader, None)
            if header != ["url", "uri", "os_family"]:
                logger.error(
                    f"Invalid database header: {header}, expected ['url', 'uri', 'os_family']"
                )
                raise ValueError("SNI_annotator:: Invalid database header")

            for i, row in enumerate(csv_reader):
                if len(row) < 3:
                    logger.warning(f"Skipping malformed row {i}: {row}")
                    continue
                self.os_db[row[0]] = {"path": row[1], "os": row[2]}

        if not self.os_db:
            logger.error("Unable to load database or database is empty")
            raise ValueError("SNI_annotator:: Unable to load database")

    def get_os(self, data: list) -> list:
        """Get OS family and group for given SNI.
        TODO: Upgrade strip, add class group...

        Parameters
        ----------
        data : list
            List with host and uri to classify.

        Returns
        -------
        list
            List with OS family and group.
        """

        os_family = os_type = group = _class = None
        host, uri = data
        if not isinstance(uri, str):  # missing URIs are read as NaN
            uri = None

        host = host.strip()
        os = self.os_db.get(host, None)

        # Check if None or specific path necessary for classification
        if os is None or (os["path"] != "*" and (uri is None or os["path"] not in uri)):
            return [None, None, None, None]

        os = os["os"]

        if os == "windows":
            os_family = "windows"
            os_type = "windows"
        if os == "macos":
            os_family = "macos"
            os_type = "macos"
            group = "end-device"
        if os == "android":
            os_family = "android"
            os_type = "android"
            group = "end-device"
            _class = "mobile"
        if os == "linux":  # a Linux name shared by more distributions, no type
            os_family = "linux"
        if os in ["ubuntu", "mint"]:
            os_family = "linux"
            os_type = "ubuntu"
        if os == "debian":
            os_family = "linux"
            os_type = "debian"
        if os == "fedora":
            os_family = "linux"
            os_type = "fedora"
        if os == "opensuse":
            os_family = "linux"
            os_type = "opensuse"
        if os in ["archlinux", "manjaro"]:
            os_family = "linux"
            os_type = "arch linux"

        return [os_family, os_type, group, _class]


class SNIAnnotator(FlowAnnotator):
    """Annotate IP addresses by server names (TLS/QUIC SNI, HTTP host, DNS) in their flows.

    Every configured field produces its own annotation named ``sni_annotator_<field>``.

    Attributes
    ----------
    sni_db : SNIDatabase
        Database mapping server names to operating systems.
    fields : list
        ``[host_field, uri_field]`` pairs present in the dataset.
    """

    name = "sni_annotator"
    description = "SNI Annotation"
    REQUIREMENTS = (Requirement("db_file", str), Requirement("fields", list))
    DAF_REQUIREMENTS = (Requirement("min_annotation_count", int), Requirement("src_ip_field", str))

    @staticmethod
    def most_common(lst: list) -> str:
        """Return the most common element, None for an empty list or a tie."""

        counter = Counter(lst).most_common(2)
        if not counter or (len(counter) == 2 and counter[0][1] == counter[1][1]):
            return None
        return counter[0][0]

    @staticmethod
    def field_label(host: str) -> str:
        """Return the label of a host field, e.g. ``TLS_SNI`` for ``string TLS_SNI``."""

        return host.split(" ")[-1]

    def annotation_names(self) -> list:
        """Return one annotation name per configured field."""

        names = []
        for field in self.config["fields"]:
            host = field[0] if isinstance(field, list) else field
            names.append(f"{self.name}_{self.field_label(host)}")
        return names

    @staticmethod
    def annotation_from_server_names(data: list, sin_database: SNIDatabase, min_annotation_count: int) -> list:
        """Return the annotation of the [host, uri] pairs of one IP.

        Parameters
        ----------
        data : list
            Distinct [host, uri] pairs of the IP.
        sin_database : SNIDatabase
            Database of server names.
        min_annotation_count : int
            Minimal number of pairs of the most common OS needed for a label.

        Returns
        -------
        list
            Group, class, OS family, OS type, OS version and the multi-device evidence.
        """

        os_family = []
        os_type = []
        groups = []
        classes = []
        multi_flag = []

        for hosturi in data:
            t_family, t_type, t_group, t_class = sin_database.get_os(hosturi)
            if t_family is not None:
                os_family.append(t_family)
            if t_type is not None:
                os_type.append(t_type)
            if t_group is not None:
                groups.append(t_group)
            if t_class is not None:
                classes.append(t_class)

        if len(set(os_family)) > 1:
            multi_flag.append(list(set(os_family)))

        if len(os_family) > 0 and Counter(os_family).most_common()[0][1] < min_annotation_count:
            return [None, None, None, None, None, multi_flag]

        return [
            SNIAnnotator.most_common(groups),
            SNIAnnotator.most_common(classes),
            SNIAnnotator.most_common(os_family),
            SNIAnnotator.most_common(os_type),
            None,
            multi_flag,
        ]

    def setup(self) -> None:
        """Load the SNI database."""

        self.sni_db = SNIDatabase(self.config["db_file"])

    def columns(self, header: list) -> list:
        """Select the configured fields present in the dataset.

        Missing host fields are skipped, a missing URI field is replaced by None.
        """

        self.fields = []
        for field in self.config["fields"]:
            host, uri = field if isinstance(field, list) and len(field) == 2 else (field, None)
            if host not in header:
                logger.error(f"Field {host} not found in the dataset, skipping")
                continue
            if uri is not None and uri not in header:
                logger.error(f"Field {uri} not found in the dataset, setting to None")
                uri = None
            self.fields.append([host, uri])
        if not self.fields:
            logger.error("None of the configured fields is in the dataset, nothing to annotate")
        return [column for pair in self.fields for column in pair if column is not None]

    @staticmethod
    def server_names_by_ip(flows: pd.DataFrame, src_ip_field: str, host_field: str, uri_field) -> dict:
        """Return the distinct [host, uri] pairs of every source IP."""

        columns = [src_ip_field, host_field] + ([uri_field] if uri_field is not None else [])
        pairs = flows.loc[flows[host_field].notna(), columns]
        if uri_field is not None:
            pairs = pairs.replace({uri_field: {"": None}})
        pairs = pairs.drop_duplicates()

        if uri_field is not None:
            rows = pairs[[host_field, uri_field]].values.tolist()
        else:
            rows = [[value, None] for value in pairs[host_field].tolist()]
        result = {}
        for key, row in zip(pairs[src_ip_field].astype(str).tolist(), rows):
            if not isinstance(row[1], str):  # missing URIs are read as NaN
                row[1] = None
            result.setdefault(key, []).append(row)
        return result

    def collect(self, flows: pd.DataFrame, piece=None) -> dict:
        """Collect the distinct [host, uri] pairs of every IP, per field."""

        result = {}
        for host, uri in self.fields:
            label = self.field_label(host)
            for key, pairs in self.server_names_by_ip(flows, self.daf_config["src_ip_field"], host, uri).items():
                result.setdefault(key, {})[label] = pairs
        return result

    def merge(self, old: dict, new: dict) -> dict:
        """Merge the pairs of every field."""

        merged = dict(old)
        for label, pairs in new.items():
            merged[label] = ordered_union(merged.get(label, []), pairs)
        return merged

    def evaluate(self, ip, evidence) -> None:
        """Annotate the IP by the server names of every field."""

        for label, pairs in (evidence or {}).items():
            (
                group,
                _class,
                os_family,
                os_type,
                os_version,
                multi_flag,
            ) = self.annotation_from_server_names(pairs, self.sni_db, self.daf_config["min_annotation_count"])
            if multi_flag:
                ip.multi_device.append([label, multi_flag])
            ip.add_annotation(f"{self.name}_{label}", Annotation(group, _class, os_family, os_type, os_version))
