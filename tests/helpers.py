"""Helpers shared by the DAF unit tests."""

import importlib
from pathlib import Path

import pandas as pd

from ip import IP

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
ANNOTATORS = SRC / "annotators"
DETECTORS = SRC / "detectors"


def daf_config(**sections) -> dict:
    """Return a minimal DAF configuration extended by enabled module sections."""

    config = {
        "daf": {
            "ip_ranges": "ALL",
            "src_ip_field": "SRC_IP",
            "dst_ip_field": None,
            "src_port_field": "SRC_PORT",
            "dst_port_field": "DST_PORT",
            "annotators_path": str(ANNOTATORS),
            "detectors_path": str(DETECTORS),
            "os_taxonomy_path": str(ROOT / "taxonomies" / "os_taxonomy.json"),
            "device_taxonomy_path": str(ROOT / "taxonomies" / "dev_taxonomy.json"),
            "min_annotation_count": 1,
            "min_annotators_count": 1,
            "export_full_annotation": True,
            "threads": False,
            "data_export": True,
            "progress_print": False,
        }
    }
    for name, section in sections.items():
        config[name] = {"enabled": True, "path": "auto", **section}
    return config


def flows_of(ip: str, rows: int = 1, **columns) -> pd.DataFrame:
    """Return ``rows`` flows of one source IP with the given columns."""

    data = {"SRC_IP": [ip] * rows}
    for name, value in columns.items():
        data[name] = value if isinstance(value, list) else [value] * rows
    return pd.DataFrame(data)


def ips(*addresses: str) -> list:
    """Return new IP objects."""

    return [IP(address) for address in addresses]


def module(path: Path):
    """Import a shipped module file under the name DAF uses, e.g. ``annotators.x.x``."""

    return importlib.import_module(".".join(path.relative_to(SRC).with_suffix("").parts))


def evaluate(annotator, evidence: dict, *addresses: str) -> dict:
    """Evaluate the evidence of the given (or all evidence) IPs, return IP objects by address."""

    annotator.ensure_setup()
    result = {}
    for address in addresses or evidence:
        ip = IP(address)
        annotator.evaluate(ip, evidence.get(address))
        result[address] = ip
    return result


def run_flows(annotator, flows: pd.DataFrame, piece=None) -> dict:
    """Collect evidence of a flow module and evaluate it, return IP objects by address."""

    annotator.ensure_setup()
    annotator.columns(list(flows.columns))
    return evaluate(annotator, annotator.collect(flows, piece))
