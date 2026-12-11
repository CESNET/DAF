"""Tests of the NAT detector."""

import pandas as pd

from helpers import DETECTORS, daf_config, evaluate, flows_of, module, run_flows
from windows import TIME_COLUMN, Piece

nat = module(DETECTORS / "nat_detector" / "nat_detector.py")
MODEL = DETECTORS / "nat_detector" / "final_models" / "decision_tree" / "nat_decision_tree_depth_8.joblib"
START = pd.Timestamp("2026-01-01T10:00:00Z")


def heuristic(min_unique_ttl=2, min_unique_src_ports=3):
    section = {"field": "TTL", "min_unique_ttl": min_unique_ttl, "min_unique_src_ports": min_unique_src_ports}
    return nat.NATDetector(daf_config(nat_detector=section))


def test_heuristic():
    flows = pd.concat(
        [
            flows_of("10.0.0.1", rows=3, TTL=64, SRC_PORT=[1, 2, 3]),
            flows_of("10.0.0.2", rows=3, TTL=[64, 128, 128], SRC_PORT=[1, 2, 3]),
        ]
    )

    result = run_flows(heuristic(), flows)

    assert result["10.0.0.1"].data["nat_detector"]["detected"] is False
    assert result["10.0.0.2"].data["nat_detector"]["detected"] is True
    assert result["10.0.0.2"].multi_device[0][0] == "NAT_detector"


def test_counts_distinct_ttl_values():
    """TTL values with equal frequencies are still counted as distinct values."""

    flows = flows_of("10.0.0.3", rows=4, TTL=[64, 128, 64, 128], SRC_PORT=[1, 2, 3, 4])

    ip = run_flows(heuristic(min_unique_src_ports=2), flows)["10.0.0.3"]

    assert ip.data["nat_detector"]["unique_ttl_values"] == 2
    assert ip.data["nat_detector"]["detected"] is True


def test_heuristic_evidence_is_merged():
    detector = heuristic()
    first = detector.collect(flows_of("10.0.0.1", rows=3, TTL=[64, 0, 64], SRC_PORT=[1000, 1001, 0]))
    second = detector.collect(flows_of("10.0.0.1", rows=2, TTL=[128, 64], SRC_PORT=[1001, 1002]))

    merged = detector.merge(first["10.0.0.1"], second["10.0.0.1"])

    # zero values are ignored, ports are stored as ranges
    assert first["10.0.0.1"] == {"ttl": [64], "src_ports": [[1000, 1001]]}
    assert merged == {"ttl": [64, 128], "src_ports": [[1000, 1002]]}
    assert evaluate(detector, {"10.0.0.1": merged})["10.0.0.1"].data["nat_detector"]["detected"] is True


def model_detector(threshold=0.5):
    config = daf_config(nat_detector={"model_path": str(MODEL), "threshold": threshold})
    config["daf"]["timestamp_field"] = "TIME_FIRST"
    return nat.NATDetector(config)


def model_flows(first_minute, last_minute):
    """One flow per minute of one IP, with the columns of the model."""

    minutes = range(first_minute, last_minute + 1)
    flows = pd.DataFrame(
        {
            "SRC_IP": "10.0.0.1",
            "SRC_PORT": [40000 + minute for minute in minutes],
            "DST_PORT": 443,
            "TCP_SYN_SIZE": 60,
            "TCP_WIN": 64240,
            "IP_TTL": 64,
            "BYTES": 1000,
            "BYTES_REV": 5000,
            "PACKETS": 10,
            "PACKETS_REV": 12,
        }
    )
    flows[TIME_COLUMN] = [START + pd.Timedelta(minutes=minute) for minute in minutes]
    return flows


def part_starts(evidence):
    return [start[11:16] for start, _ in evidence["10.0.0.1"]["parts"]]


def test_model_parts_start_at_the_first_flow():
    detector = model_detector()
    detector.ensure_setup()
    flows = model_flows(7, 59)

    evidence = detector.collect(flows, Piece(flows[TIME_COLUMN].min(), START + pd.Timedelta(hours=1)))

    # 10:52-11:07 is not complete inside the window, so it is skipped
    assert part_starts(evidence) == ["10:07", "10:22", "10:37"]


def test_model_full_window_has_four_parts():
    detector = model_detector()
    detector.ensure_setup()

    evidence = detector.collect(model_flows(0, 59), Piece(START, START + pd.Timedelta(hours=1)))

    assert part_starts(evidence) == ["10:00", "10:15", "10:30", "10:45"]


def test_model_threshold_is_applied_at_evaluation():
    detector = model_detector(threshold=0.5)
    evidence = {"10.0.0.1": {"model": MODEL.name, "parts": [["a", 0.3], ["b", 0.7]]}}

    flagged = evaluate(detector, evidence)["10.0.0.1"]
    strict = evaluate(model_detector(threshold=0.8), evidence)["10.0.0.1"]

    assert flagged.multi_device == [["NAT_detector", {"model": MODEL.name, "threshold": 0.5, "parts": [["b", 0.7]]}]]
    assert strict.multi_device == []
    assert strict.data["nat_detector"]["max_probability"] == 0.7


def test_evidence_of_the_other_mode_is_not_evaluated():
    evidence = {"10.0.0.1": {"ttl": [64, 128], "src_ports": [[1, 9]]}}

    ip = evaluate(model_detector(), evidence)["10.0.0.1"]

    assert ip.multi_device == [] and "nat_detector" not in ip.data
