#!/usr/bin/python3
"""
Author(s): Matej Hulák <hulak@cesnet.cz>

Copyright: (C) 2025 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: ip.py
Description: Defines the IP class for representing and annotating IP addresses,
including methods for merging annotations, exporting/importing data, and handling annotation conflicts.
"""

import ipaddress
import logging
from collections import Counter
from typing import Any, Iterable, Iterator, Optional, TypeVar

from annotation import Annotation

TIP = TypeVar("TIP", bound="IP")

logger = logging.getLogger("IP")

# Label of multi-device evidence created when annotators disagree
MERGE_FAIL_LABEL = "IP:merge_annotation_fail"


class IP:
    """One IP address with its evidence and evaluated annotations.

    Attributes
    ----------
    ip_addr : ipaddress.IPv4Address or ipaddress.IPv6Address
        The IP address.
    evidence : dict
        Evidence of the modules, the only part read back from the state file. Flow
        modules store ``{window_key: evidence}``, IP modules store the evidence itself.
    final_annotation : Annotation
        Merged annotation of all modules.
    annotations : dict
        Annotation of every module.
    data : dict
        Details of the evaluation (e.g. detector results), recomputed in every run.
    hand_miss : list
        Cases where the hand annotation differs from the merged annotation.
    one_miss : list
        Cases where the merge was aborted by one different tag.
    multi_device : list
        ``[label, evidence]`` of every module that flagged the IP as a possible
        multi-device (NAT).
    """

    def __init__(self: TIP, ip_addr: str) -> None:
        """Create an IP without evidence."""

        self.ip_addr = ipaddress.ip_address(ip_addr)
        self.evidence = {}
        self.reset_results()

    def reset_results(self: TIP) -> None:
        """Clear the evaluated annotations before a new evaluation."""

        self.final_annotation = Annotation()
        self.annotations = {}
        self.data = {}
        self.hand_miss = []
        self.one_miss = []
        self.multi_device = []

    def __eq__(self: TIP, other: Any) -> bool:
        """Compare by IP address, also with an address object."""

        if isinstance(other, IP):
            return self.ip_addr == other.ip_addr
        return self.ip_addr == other

    def add_annotation(self: TIP, annotator_name: str, annotation: Annotation) -> None:
        """Add an annotation to the IP.

        Parameters
        ----------
        self : TIP
            The current instance of the IP.
        annotator_name : str
            The name of the annotator who created the annotation.
        annotation : Annotation
            The annotation to be added.
        """

        if annotator_name in self.annotations:
            logger.warning(f"Duplicate annotation added to IP, source: {annotator_name}")
        self.annotations[annotator_name] = annotation

    def add_data(self: TIP, annotator_name: str, data: Any) -> None:
        """Add data to the IP.

        This method adds data to the IP object. If the annotator name already exists in the IP's data,
        a warning message is logged.

        Parameters
        ----------
        self : TIP
            The IP object.
        annotator_name : str
            The name of the annotator.
        data : Any
            The data to be added.
        """

        if annotator_name in self.data:
            logger.warning(f"Duplicate data added to IP, source: {annotator_name}")
        self.data[annotator_name] = data

    def perform_annotation(self: TIP, min_annotators_count: int) -> None:
        """Perform annotation by merging annotations and updating final annotation.

        This method merges the annotations from different annotators and updates the final annotation
        based on the merged values. If a hand annotator is present, its values will be used for the
        final annotation.

        Parameters
        ----------
        self : TIP
            The instance of the TIP class.
        min_annotators_count : int
            The minimum number of annotators required for merging annotations.
        """

        # Reset results of a previous call, e.g. when a loaded IP is annotated again
        self.hand_miss = []
        self.one_miss = []
        self.multi_device = [
            evidence
            for evidence in self.multi_device
            if not (isinstance(evidence, list) and evidence and evidence[0] == MERGE_FAIL_LABEL)
        ]

        # Merge annotations
        # Only different OS families mean more devices, other conflicts just leave the field empty
        group = self.merge_annotation(
            [x.group for x in self.annotations.values()], min_annotators_count, False
        )
        _class = self.merge_annotation(
            [x._class for x in self.annotations.values()], min_annotators_count, False
        )
        os_family = self.merge_annotation(
            [x.os_family for x in self.annotations.values()], min_annotators_count
        )
        os_type = self.merge_annotation(
            [x.os_type for x in self.annotations.values()], min_annotators_count, False
        )
        os_version = self.merge_annotation(
            [x.os_version for x in self.annotations.values()],
            min_annotators_count,
            False,
        )

        self.final_annotation.set_annotation(group, _class, os_family, os_type, os_version)

        # If hand annotator is present, use its values
        if "hand_annotator" in self.annotations:
            for attr_name in ["group", "_class", "os_family", "os_type", "os_version"]:
                hand_value = getattr(self.annotations["hand_annotator"], attr_name, None)
                final_value = getattr(self.final_annotation, attr_name, None)

                if hand_value and hand_value != final_value:
                    self.hand_miss.append([attr_name, hand_value, final_value])
                    setattr(self.final_annotation, attr_name, hand_value)

    def merge_annotation(
        self: TIP,
        tags: list,
        min_annotators_count: int,
        nat_check: bool = True,
    ) -> str:
        """Merge the annotations based on the given tags and minimum annotators count.
        The function takes in multiple annotation parameters and returns a merged
        annotation if there is only one non-null value, otherwise it returns an empty string.

        Parameters
        ----------
        self : TIP
            The instance of the TIP class.
        tags : list
            The list of tags representing the annotations.
        min_annotators_count : int
            The minimum number of annotators required for a tag to be considered valid.
        nat_check : bool, optional
            A flag indicating whether to perform NAT check (default is True).

        Returns
        -------
        str
            The merged annotation tag.
        """

        # Filter None or empty tags
        tags = [tag for tag in tags if tag]
        count = Counter(tags).most_common()

        if len(count) == 0:
            return ""
        # Only one tag with count higher than minimum
        if len(count) == 1 and count[0][1] >= min_annotators_count:
            return count[0][0]
        # most tags are same(count higher than minimum), one is wrong
        if len(count) == 2 and count[0][1] >= min_annotators_count and count[-1][1] == 1:
            self.one_miss.append(count)
            return ""

        if nat_check and len(count) > 1:
            self.multi_device.append([MERGE_FAIL_LABEL, tags])

        return ""

    def ret_annotation(self: TIP) -> list:
        """Return the final annotation.

        Parameters
        ----------
        self : TIP
            The current instance of the TIP class.

        Returns
        -------
        list
            The annotation.

        """
        return self.final_annotation.ret_annotation()

    def export(self) -> dict:
        """Return the IP as a JSON-compatible dictionary."""

        return {
            "ip_addr": str(self.ip_addr),
            "final_annotation": self.final_annotation.export(),
            "annotations": {key: value.export() for key, value in self.annotations.items()},
            "multi_device": self.multi_device,
            "one_miss": self.one_miss,
            "hand_miss": self.hand_miss,
            "data": self.data,
            "evidence": self.evidence,
        }

    @classmethod
    def load(cls, data: dict) -> TIP:
        """Create an IP from an exported dictionary. Only the evidence is read back."""

        loaded_ip = cls(data["ip_addr"])
        loaded_ip.evidence = data.get("evidence", {})
        return loaded_ip


class IPCollection:
    """Ordered collection of IP objects without duplicate addresses.

    When an address is added more than once, the first object is kept, so e.g. saved
    reannotation objects win over newly created ones.

    Attributes
    ----------
    ips : dict
        IP objects keyed by IP address string, in insertion order.
    """

    def __init__(self, *ip_lists: Iterable) -> None:
        """Create the collection from lists of IP objects.

        Parameters
        ----------
        *ip_lists : Iterable
            Ordered iterables of :class:`IP` objects.
        """

        self.ips = {}
        for ip_list in ip_lists:
            self.extend(ip_list)

    def add(self, ip: IP) -> bool:
        """Add an IP object unless its address is already present.

        Parameters
        ----------
        ip : IP
            IP object.

        Returns
        -------
        bool
            True if the object was added.
        """

        key = str(ip.ip_addr)
        if key in self.ips:
            return False
        self.ips[key] = ip
        return True

    def extend(self, ip_list: Iterable) -> None:
        """Add IP objects whose addresses are not present yet.

        Parameters
        ----------
        ip_list : Iterable
            IP objects.
        """

        for ip in ip_list:
            self.add(ip)

    def keys(self) -> set:
        """Return the IP address strings of the collection."""

        return set(self.ips)

    def __contains__(self, ip_addr: object) -> bool:
        """Return whether an address (string or IP object) is in the collection."""

        return str(ip_addr.ip_addr if isinstance(ip_addr, IP) else ip_addr) in self.ips

    def get(self, ip_addr: str) -> Optional[IP]:
        """Return the IP object of an address string, None if it is missing."""

        return self.ips.get(ip_addr)

    def __iter__(self) -> Iterator[IP]:
        """Iterate over the IP objects in insertion order."""

        return iter(self.ips.values())

    def __len__(self) -> int:
        """Return the number of IP objects."""

        return len(self.ips)

    def to_list(self) -> list:
        """Return the IP objects as a list."""

        return list(self.ips.values())


__all__ = ["IP", "IPCollection", "MERGE_FAIL_LABEL"]
