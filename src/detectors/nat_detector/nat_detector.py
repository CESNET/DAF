#!/usr/bin/python3
"""
Author(s): Matej Hulák <hulak@cesnet.cz>

Copyright: (C) 2025 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: nat_detector.py
Description: Detect NAT devices with a trained machine-learning model.
"""

import logging
from pathlib import Path
from typing import Any

import pandas as pd

from config import ConfigError, Requirement
from core import Detector
from detectors.common import ProbabilityClassifier
from windows import TIME_COLUMN, parse_duration

logger = logging.getLogger("NAT detector")


class NATClassifier(ProbabilityClassifier[pd.DataFrame, pd.Series]):
    """Aggregate and classify all source-flow rows belonging to one IP."""

    def __init__(
        self,
        model: Any,
        aggregation: dict[str, tuple[str, str]],
        *,
        positive_label: Any = 1,
        threshold: float = 0.5,
    ) -> None:
        self.model = model
        self.aggregation = aggregation
        self.positive_label = positive_label
        super().__init__(threshold)

    @property
    def feature_names(self) -> tuple[str, ...]:
        """Return model feature names in their aggregation order."""

        return tuple(self.aggregation)

    @property
    def required_columns(self) -> tuple[str, ...]:
        """Return the raw flow columns required by the aggregation."""

        return tuple(dict.fromkeys(column for column, _ in self.aggregation.values()))

    def aggregate(self, flows: pd.DataFrame) -> pd.Series:
        """Aggregate one IP's flows into one model feature row."""

        features = flows.groupby(lambda _: 0).agg(**self.aggregation).iloc[0]
        features.name = None
        return features

    def predict_probability(self, features: pd.Series) -> float:
        """Predict the positive-class probability for one feature row."""

        probabilities = self.model.predict_proba(features.to_frame().T)[0]
        positive_index = list(self.model.classes_).index(self.positive_label)
        return float(probabilities[positive_index])


def _load_classifier(config: dict) -> NATClassifier:
    """Create the configured NAT classifier."""

    if "nat_detector" not in config or "model_path" not in config["nat_detector"]:
        logger.error("NAT detector model_path not found in configuration file")
        raise RuntimeError("NAT Detector:: Configuration or model_path not found")

    try:
        import joblib
    except ImportError as error:
        raise RuntimeError(
            "Loading a NAT classifier requires the nat_detector dependencies"
        ) from error

    detector_config = config["nat_detector"]
    model_path = Path(detector_config["model_path"]).expanduser()
    classifier = joblib.load(model_path)
    classifier_type = type(classifier)
    if (
        classifier_type.__module__ != NATClassifier.__module__
        or classifier_type.__qualname__ != NATClassifier.__qualname__
    ):
        raise TypeError("NAT model file must contain a NATClassifier")

    if "threshold" in detector_config:
        classifier.threshold = detector_config["threshold"]
    return classifier


def _load_feature_mapping(classifier: NATClassifier, config: dict) -> dict[str, str]:
    """Map the model's canonical raw fields to input dataset columns."""

    configured_mapping = config["nat_detector"].get("feature_mapping", {})
    if not isinstance(configured_mapping, dict):
        raise TypeError("NAT detector feature_mapping must be a mapping")

    unknown_fields = set(configured_mapping).difference(classifier.required_columns)
    if unknown_fields:
        unknown = ", ".join(sorted(unknown_fields))
        raise ValueError(f"NAT detector feature_mapping contains unknown fields: {unknown}")

    invalid_fields = [
        field
        for field, column in configured_mapping.items()
        if not isinstance(column, str) or not column
    ]
    if invalid_fields:
        invalid = ", ".join(sorted(invalid_fields))
        raise ValueError(f"NAT detector feature_mapping requires column names for: {invalid}")

    return {field: configured_mapping.get(field, field) for field in classifier.required_columns}


def _map_flow_columns(flows: pd.DataFrame, feature_mapping: dict[str, str]) -> pd.DataFrame:
    """Expose configured dataset columns under their canonical model names."""

    missing_columns = [column for column in feature_mapping.values() if column not in flows.columns]
    if missing_columns:
        missing = ", ".join(dict.fromkeys(missing_columns))
        raise KeyError(f"NAT detector input is missing mapped columns: {missing}")

    if all(field == column for field, column in feature_mapping.items()):
        return flows

    mapped_flows = flows.copy()
    for field, column in feature_mapping.items():
        mapped_flows[field] = flows[column]
    return mapped_flows


def to_ranges(values) -> list:
    """Compress sorted integers to ``[start, end]`` ranges."""

    ranges = []
    for value in values:
        if ranges and value == ranges[-1][1] + 1:
            ranges[-1][1] = value
        else:
            ranges.append([value, value])
    return ranges


def from_ranges(ranges: list) -> set:
    """Expand ``[start, end]`` ranges to a set of integers."""

    return {value for start, end in ranges for value in range(start, end + 1)}


class NATDetector(Detector):
    """Detect NAT devices with a trained model or by unique TTL values and source ports.

    - With ``model_path``: the flows of every piece (window or dataset) are split into
      parts of ``part_size`` (15 min, the training window) starting at the first flow of
      the piece. Incomplete parts are skipped. The probability of every part is stored,
      the IP is flagged if any part reaches ``threshold``.
    - Without it: the sets of TTL values (``field``) and source ports are stored, the IP
      is flagged if it has at least ``min_unique_ttl`` TTLs and ``min_unique_src_ports``
      ports. Zero values are ignored.
    """

    name = "nat_detector"
    description = "NAT detection"
    evidence_label = "NAT_detector"
    REQUIREMENTS = (
        Requirement("model_path", str, default=None),
        Requirement("threshold", (int, float), required=False, minimum=0, maximum=1),
        Requirement("part_size", (int, float, str), default="15min"),
        Requirement("field", str, required_if={"model_path": None}),
        Requirement("min_unique_ttl", int, default=5, minimum=0),
        Requirement("min_unique_src_ports", int, default=500, minimum=0),
    )
    DAF_REQUIREMENTS = (
        Requirement("src_port_field", str),
        Requirement("src_ip_field", str),
        Requirement("timestamp_field", str, default=None),
    )
    classifier = None
    feature_mapping = None

    def __init__(self, config: dict) -> None:
        """Check that the model has timestamps to split the flows into parts."""

        super().__init__(config)
        if self.config["model_path"] is not None and not self.daf_config["timestamp_field"]:
            raise ConfigError("daf.timestamp_field: required by the NAT detector model")
        self.part = parse_duration(self.config["part_size"])
        self._warned = False

    @property
    def needs_time(self) -> bool:
        """Return whether the flows must have parsed timestamps."""

        return self.config["model_path"] is not None

    @property
    def model_name(self) -> str:
        """Return the file name of the model."""

        return Path(self.config["model_path"]).name

    def setup(self) -> None:
        """Load the classifier and its feature mapping if ``model_path`` is configured."""

        if self.config["model_path"] is not None:
            self.classifier = _load_classifier(self.full_config)
            self.feature_mapping = _load_feature_mapping(self.classifier, self.full_config)

    def required_columns(self) -> tuple:
        """Return the mapped model columns, or the TTL and source port columns."""

        if self.config["model_path"] is not None:
            self.ensure_setup()
            return tuple(dict.fromkeys(self.feature_mapping.values()))
        return (self.config["field"], self.daf_config["src_port_field"])

    def collect(self, flows: pd.DataFrame, piece=None) -> dict:
        """Collect the part probabilities (model) or the TTL and port sets (heuristic)."""

        if self.classifier is not None:
            return self.collect_parts(flows, piece)

        src = self.daf_config["src_ip_field"]
        result = {}
        for column, key in ((self.config["field"], "ttl"), (self.daf_config["src_port_field"], "src_ports")):
            pairs = flows.loc[flows[column].notna() & (flows[column] != 0), [src, column]].drop_duplicates()
            for address, values in pairs.groupby(pairs[src].astype(str))[column]:
                result.setdefault(address, {"ttl": [], "src_ports": []})[key] = sorted(values.astype(int).tolist())
        for evidence in result.values():
            evidence["src_ports"] = to_ranges(evidence["src_ports"])
        return result

    def collect_parts(self, flows: pd.DataFrame, piece) -> dict:
        """Classify every complete part of the piece for every source IP."""

        if piece is None or flows.empty:
            return {}
        offsets = (flows[TIME_COLUMN] - piece.start) // self.part
        complete = piece.start + (offsets + 1) * self.part <= piece.end
        flows = flows[complete]
        if flows.empty:
            return {}

        src = self.daf_config["src_ip_field"]
        mapped = _map_flow_columns(flows, self.feature_mapping)
        groups = mapped.groupby([mapped[src].astype(str), offsets[complete].astype(int)])
        features = groups.agg(**self.classifier.aggregation)[list(self.classifier.feature_names)]
        positive = list(self.classifier.model.classes_).index(self.classifier.positive_label)
        probabilities = self.classifier.model.predict_proba(features)[:, positive]

        result = {}
        for (address, offset), probability in zip(features.index, probabilities):
            start = (piece.start + int(offset) * self.part).isoformat()
            evidence = result.setdefault(address, {"model": self.model_name, "parts": []})
            evidence["parts"].append([start, round(float(probability), 6)])
        return result

    def merge(self, old: dict, new: dict) -> dict:
        """Merge part probabilities, or TTL and port sets."""

        if "parts" in old:
            known = {start for start, _ in old["parts"]}
            parts = old["parts"] + [part for part in new.get("parts", []) if part[0] not in known]
            return {"model": old["model"], "parts": sorted(parts)}
        return {
            "ttl": sorted(set(old["ttl"]) | set(new.get("ttl", []))),
            "src_ports": to_ranges(sorted(from_ranges(old["src_ports"]) | from_ranges(new.get("src_ports", [])))),
        }

    def warn_once(self, message: str) -> None:
        """Log a warning about the evidence only once per run."""

        if not self._warned:
            self.logger.warning(message)
            self._warned = True

    def evaluate(self, ip, evidence) -> None:
        """Flag the IP if a part reaches the threshold, or if it has enough TTLs and ports."""

        if not evidence:
            return
        if ("parts" in evidence) != (self.classifier is not None):
            self.warn_once("Evidence was collected in the other mode (model / heuristic), it is not evaluated")
            return

        if self.classifier is not None:
            if evidence["model"] != self.model_name:
                self.warn_once(f"Evidence was collected with model {evidence['model']}, not {self.model_name}")
            threshold = self.classifier.threshold
            detected = [part for part in evidence["parts"] if part[1] >= threshold]
            result = {
                "detected": bool(detected),
                "parts": len(evidence["parts"]),
                "max_probability": max(probability for _, probability in evidence["parts"]),
                "threshold": threshold,
            }
            ip.add_data(self.name, result)
            if detected:
                self.flag(ip, {"model": evidence["model"], "threshold": threshold, "parts": detected})
            return

        unique_ttl_values = len(evidence["ttl"])
        unique_src_ports = len(from_ranges(evidence["src_ports"]))
        result = {
            "detected": unique_ttl_values >= self.config["min_unique_ttl"]
            and unique_src_ports >= self.config["min_unique_src_ports"],
            "unique_ttl_values": unique_ttl_values,
            "unique_src_ports": unique_src_ports,
        }
        ip.add_data(self.name, result)
        if result["detected"]:
            self.flag(ip, result)
