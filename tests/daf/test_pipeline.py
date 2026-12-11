"""Tests of the annotation pipeline: collection, state and evaluation."""

import argparse
import json
from collections import Counter

import pandas as pd
import pytest

from annotation import Annotation
from core import Detector, FlowAnnotator, IPAnnotator, IPSource, ordered_union
from daf import DAFApplication
from helpers import daf_config
from state import StateError
from windows import TIME_COLUMN

START = pd.Timestamp("2026-01-01T10:00:00Z")
WINDOWING = {"enabled": True, "size": "15min"}


class LookupAnnotator(IPAnnotator):
    """IP module recording its lookups, ``failing`` addresses fail."""

    name = "lookup_annotator"
    failing = ()

    def setup(self):
        self.calls = []

    def lookup(self, address):
        self.calls.append(address)
        return None if address in self.failing else {"group": "end-device"}

    def evaluate(self, ip, evidence):
        if evidence:
            ip.add_annotation(self.name, Annotation(evidence["group"], None, None, None, None))


class SourceAnnotator(LookupAnnotator, IPSource):
    """IP source adding an IP that is not in the dataset, like the Nmap annotator."""

    name = "source_annotator"

    def provide_ips(self):
        return "source", ["192.0.2.1"]


class OSAnnotator(FlowAnnotator):
    """Flow module like SNI: distinct [os, host] pairs, label needs min_annotation_count."""

    name = "os_annotator"

    def setup(self):
        self.collected = 0

    def required_columns(self):
        return ("OS", "HOST")

    def collect(self, flows, piece=None):
        self.collected += 1
        pairs = flows[["SRC_IP", "OS", "HOST"]].drop_duplicates()
        result = {}
        for address, os_family, host in pairs.itertuples(index=False):
            result.setdefault(address, []).append([os_family, host])
        return result

    def evaluate(self, ip, evidence):
        counts = Counter(os_family for os_family, _ in evidence or [])
        if len(counts) > 1:
            ip.multi_device.append(["OS", sorted(counts)])
        elif counts and max(counts.values()) >= self.daf_config["min_annotation_count"]:
            ip.add_annotation(self.name, Annotation(None, None, next(iter(counts)), None, None))


class FlagDetector(Detector):
    """Detector flagging IPs with a NAT flow, evidence are the flagged minutes."""

    name = "flag_detector"
    needs_time = True

    def required_columns(self):
        return ("NAT",)

    def collect(self, flows, piece=None):
        flagged = flows[flows["NAT"]]
        result = {}
        for address, time in zip(flagged["SRC_IP"], flagged[TIME_COLUMN]):
            result.setdefault(address, []).append(time.strftime("%H:%M"))
        return result

    def merge(self, old, new):
        return ordered_union(old, new)

    def evaluate(self, ip, evidence):
        if evidence:
            self.flag(ip, evidence)


def write_flows(path, rows):
    """Write flows given as (minute, ip, os, host, nat) tuples."""

    pd.DataFrame(
        [
            {
                "TIME_FIRST": (START + pd.Timedelta(minutes=minute)).isoformat(),
                "SRC_IP": ip,
                "SRC_PORT": 1000,
                "DST_PORT": 443,
                "OS": os_family,
                "HOST": host,
                "NAT": nat,
            }
            for minute, ip, os_family, host, nat in rows
        ]
    ).to_csv(path, index=False)
    return path


ROWS = [
    (0, "10.0.0.1", "linux", "a", False),
    (1, "10.0.0.1", "linux", "b", False),
    (2, "10.0.0.2", "windows", "c", False),
    (20, "10.0.0.2", "windows", "d", False),
    (21, "10.0.0.3", "linux", "e", True),
    (40, "10.0.0.3", "windows", "f", False),
    (41, "10.0.0.1", "linux", "g", False),
]


def make_config(**daf):
    config = daf_config(lookup_annotator={}, os_annotator={}, flag_detector={})
    config["daf"].update({"timestamp_field": "TIME_FIRST", "min_annotation_count": 2, **daf})
    return config


def modules_for(config, *extra):
    return [LookupAnnotator(config), OSAnnotator(config), FlagDetector(config), *extra]


def run_daf(config, modules, dataset=None, reannotation=None, **options):
    arg = argparse.Namespace(
        dataset=None if dataset is None else str(dataset),
        reannotation=None if reannotation is None else str(reannotation),
        d=",",
        logfile=False,
        ip_annotators=options.get("ip_annotators", False),
        ip_only=options.get("ip_only", False),
    )
    app = DAFApplication(arg, config, modules)
    app.load()
    for module in modules:
        module.ensure_setup()
    app.create_runner().run()
    return modules


def annotation_list(path):
    return pd.read_csv(path, dtype=str).sort_values("ip_address").reset_index(drop=True)


def test_annotate_dataset(tmp_path):
    dataset = write_flows(tmp_path / "flows.csv", ROWS)
    config = make_config()

    modules = run_daf(config, modules_for(config), dataset)

    result = annotation_list(tmp_path / "flows_ip_annotation_list.csv").set_index("ip_address")
    assert result.loc["10.0.0.1", "final_annotation_os_family"] == "linux"
    assert result.loc["10.0.0.3", "possible_NAT"] == "True"
    assert modules[0].calls == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    flows = pd.read_csv(tmp_path / "flows_annotated.csv")
    assert len(flows) == len(ROWS)
    # flows of a possible NAT IP are marked
    nat = flows.groupby("SRC_IP")["possible_NAT"].all()
    assert nat["10.0.0.3"] and not nat["10.0.0.1"]


def test_who_flagged_the_ip_is_kept(tmp_path):
    dataset = write_flows(tmp_path / "flows.csv", ROWS)
    config = make_config()

    run_daf(config, modules_for(config), dataset)

    state = json.loads((tmp_path / "flows_ip_data.json").read_text())
    flags = {ip["ip_addr"]: ip["multi_device"] for ip in state["ips"]}
    assert flags["10.0.0.3"] == [["OS", ["linux", "windows"]], ["flag_detector", ["10:21"]]]


def test_reannotation_without_dataset_uses_the_current_config(tmp_path):
    dataset = write_flows(tmp_path / "flows.csv", ROWS)
    run_daf(make_config(), modules_for(make_config()), dataset)

    # 10.0.0.1 has 3 linux hosts, 10.0.0.2 only 2 windows hosts
    config = make_config(min_annotation_count=3)
    modules = run_daf(config, modules_for(config), reannotation=tmp_path / "flows_ip_data.json")

    result = annotation_list(tmp_path / "flows_ip_data_ip_annotation_list_reannotation.csv").set_index("ip_address")
    assert result.loc["10.0.0.1", "os_annotator_os_family"] == "linux"
    assert pd.isna(result.loc["10.0.0.2", "os_annotator_os_family"])
    assert modules[0].calls == [] and modules[1].collected == 0


def test_same_dataset_is_refused(tmp_path):
    dataset = write_flows(tmp_path / "flows.csv", ROWS)
    config = make_config()
    run_daf(config, modules_for(config), dataset)

    with pytest.raises(StateError, match="already processed"):
        run_daf(config, modules_for(config), dataset, tmp_path / "flows_ip_data.json")


@pytest.mark.parametrize("windowing", [None, WINDOWING])
def test_split_dataset_equals_one_run(tmp_path, windowing):
    config = make_config(windowing=windowing) if windowing else make_config()
    whole = write_flows(tmp_path / "whole.csv", ROWS)
    first = write_flows(tmp_path / "first.csv", ROWS[:3])
    second = write_flows(tmp_path / "second.csv", ROWS[3:])

    run_daf(config, modules_for(config), whole)
    run_daf(config, modules_for(config), first)
    run_daf(config, modules_for(config), second, tmp_path / "first_ip_data.json", ip_annotators=True)

    expected = annotation_list(tmp_path / "whole_ip_annotation_list.csv")
    assert annotation_list(tmp_path / "second_ip_annotation_list_reannotation.csv").equals(expected)


def test_windowing_gives_the_same_result(tmp_path):
    plain = write_flows(tmp_path / "plain.csv", ROWS)
    windowed = write_flows(tmp_path / "windowed.csv", ROWS)

    run_daf(make_config(), modules_for(make_config()), plain)
    config = make_config(windowing=WINDOWING)
    run_daf(config, modules_for(config), windowed)

    state = json.loads((tmp_path / "windowed_ip_data.json").read_text())
    assert len(state["windows"]) == 3
    assert annotation_list(tmp_path / "windowed_ip_annotation_list.csv").equals(
        annotation_list(tmp_path / "plain_ip_annotation_list.csv")
    )


def test_windows_already_in_the_state_are_skipped(tmp_path):
    config = make_config(windowing=WINDOWING)
    run_daf(config, modules_for(config), write_flows(tmp_path / "first.csv", ROWS[:2]))

    # 10:02 is in the 10:00 window, which is already in the state
    overlap = [(2, "10.0.0.1", "windows", "x", False), (20, "10.0.0.1", "linux", "y", False)]
    run_daf(config, modules_for(config), write_flows(tmp_path / "overlap.csv", overlap), tmp_path / "first_ip_data.json")

    state = json.loads((tmp_path / "first_ip_data.json").read_text())
    evidence = state["ips"][0]["evidence"]["os_annotator"]
    assert sorted(evidence) == ["2026-01-01T10:00:00+00:00", "2026-01-01T10:15:00+00:00"]
    assert ["windows", "x"] not in evidence["2026-01-01T10:00:00+00:00"]


def test_windowing_must_match_the_state(tmp_path):
    run_daf(make_config(), modules_for(make_config()), write_flows(tmp_path / "first.csv", ROWS[:2]))
    config = make_config(windowing=WINDOWING)

    with pytest.raises(StateError, match="windowing"):
        run_daf(
            config, modules_for(config), write_flows(tmp_path / "second.csv", ROWS[2:]), tmp_path / "first_ip_data.json"
        )


def test_ip_annotators_run_only_for_new_ips_when_asked(tmp_path):
    config = make_config()
    run_daf(config, modules_for(config), write_flows(tmp_path / "first.csv", ROWS[:2]))
    state = tmp_path / "first_ip_data.json"

    later = run_daf(config, modules_for(config), write_flows(tmp_path / "second.csv", ROWS[2:4]), state)
    asked = run_daf(
        config, modules_for(config), write_flows(tmp_path / "third.csv", ROWS[4:]), state, ip_annotators=True
    )

    assert later[0].calls == []
    assert asked[0].calls == ["10.0.0.2", "10.0.0.3"]


def test_failed_lookups_are_tried_again(tmp_path):
    config = make_config()
    first = LookupAnnotator(config)
    first.failing = ("10.0.0.2",)
    run_daf(config, [first, OSAnnotator(config), FlagDetector(config)], write_flows(tmp_path / "flows.csv", ROWS))

    again = run_daf(config, modules_for(config), reannotation=tmp_path / "flows_ip_data.json", ip_annotators=True)

    assert again[0].calls == ["10.0.0.2"]


def test_ip_only_mode_prepares_ip_data(tmp_path):
    config = make_config()
    capture = write_flows(tmp_path / "capture.csv", ROWS)
    state_path = tmp_path / "capture_ip_data.json"

    ip_only = run_daf(config, modules_for(config), capture, ip_only=True)
    state = json.loads(state_path.read_text())
    real = run_daf(config, modules_for(config), capture, state_path)

    assert ip_only[0].calls == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert ip_only[1].collected == 0
    assert state["datasets"] == [] and all(set(ip["evidence"]) == {"lookup_annotator"} for ip in state["ips"])
    assert real[0].calls == [] and real[1].collected == 1
    result = annotation_list(tmp_path / "capture_ip_annotation_list_reannotation.csv")
    assert result["lookup_annotator_group"].notna().all()


def test_ip_source_ips_are_kept_in_windowed_reannotation(tmp_path):
    config = daf_config(source_annotator={}, os_annotator={})
    config["daf"].update(timestamp_field="TIME_FIRST", windowing=WINDOWING)
    run_daf(config, [SourceAnnotator(config), OSAnnotator(config)], write_flows(tmp_path / "flows.csv", ROWS[:2]))

    modules = [SourceAnnotator(config), OSAnnotator(config)]
    run_daf(config, modules, write_flows(tmp_path / "new.csv", ROWS[2:4]), tmp_path / "flows_ip_data.json")

    assert modules[0].calls == []
    result = annotation_list(tmp_path / "new_ip_annotation_list_reannotation.csv")
    assert result["ip_address"].tolist() == ["10.0.0.1", "10.0.0.2", "192.0.2.1"]


def test_old_state_format_is_refused(tmp_path):
    old = tmp_path / "old.json"
    old.write_text(json.dumps([{"ip_addr": "10.0.0.1"}]))

    with pytest.raises(StateError, match="format"):
        run_daf(make_config(), modules_for(make_config()), reannotation=old)


def test_ip_both_source_and_destination(tmp_path):
    dataset = write_flows(tmp_path / "flows.csv", ROWS[:3])
    flows = pd.read_csv(dataset)
    flows["DST_IP"] = ["10.0.0.2", "10.0.0.1", "10.0.0.9"]
    flows.to_csv(dataset, index=False)
    config = make_config(dst_ip_field="DST_IP")

    modules = run_daf(config, modules_for(config), dataset)

    assert modules[0].calls == ["10.0.0.1", "10.0.0.2", "10.0.0.9"]
    assert annotation_list(tmp_path / "flows_ip_annotation_list.csv")["ip_address"].tolist() == [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.9",
    ]
