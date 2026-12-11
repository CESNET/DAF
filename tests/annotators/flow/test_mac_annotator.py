"""Tests of the MAC annotator."""

import pandas as pd

from helpers import ANNOTATORS, ROOT, daf_config, flows_of, module, run_flows

mac = module(ANNOTATORS / "flow" / "mac_annotator" / "mac_annotator.py")
DB = ROOT / "dbs" / "mac_annotator-vendor_os_db.csv"


def test_mac_annotator():
    annotator = mac.MACAnnotator(daf_config(mac_annotator={"db_file": str(DB), "src_mac_field": "SRC_MAC"}))
    flows = pd.concat(
        [
            flows_of("10.0.0.1", SRC_MAC="00:05:02:11:22:33"),
            flows_of("10.0.0.2", rows=2, SRC_MAC=["00:05:02:00:00:01", "00:10:FA:00:00:02"]),
        ]
    )

    result = run_flows(annotator, flows)

    assert result["10.0.0.1"].annotations["mac_annotator"].os_family == "macos"
    # two different MAC addresses behind one IP
    assert result["10.0.0.2"].multi_device == [["MAC", ["00:05:02:00:00:01", "00:10:FA:00:00:02"]]]


def test_same_mac_as_source_and_destination_is_one_device():
    config = daf_config(
        mac_annotator={"db_file": str(DB), "src_mac_field": "SRC_MAC", "dst_mac_field": "DST_MAC"}
    )
    config["daf"]["dst_ip_field"] = "DST_IP"
    flows = pd.DataFrame(
        {
            "SRC_IP": ["10.0.0.1", "10.0.0.9"],
            "DST_IP": ["10.0.0.9", "10.0.0.1"],
            "SRC_MAC": ["00:05:02:11:22:33", "00:10:FA:00:00:02"],
            "DST_MAC": ["00:10:FA:00:00:02", "00:05:02:11:22:33"],
        }
    )

    result = run_flows(mac.MACAnnotator(config), flows)

    assert result["10.0.0.1"].multi_device == []
    assert result["10.0.0.1"].annotations["mac_annotator"].os_family == "macos"
