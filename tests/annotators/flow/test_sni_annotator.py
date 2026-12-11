"""Tests of the SNI annotator."""

import pandas as pd

from helpers import ANNOTATORS, ROOT, daf_config, module, run_flows

sni = module(ANNOTATORS / "flow" / "sni_annotator" / "sni_annotator.py")
DB = ROOT / "dbs" / "sni_annotator-os_database.csv"


def annotator(min_annotation_count=1):
    config = daf_config(sni_annotator={"db_file": str(DB), "fields": ["TLS_SNI"]})
    config["daf"]["min_annotation_count"] = min_annotation_count
    return sni.SNIAnnotator(config)


def hosts_of(os_name: str) -> list:
    """Return server names of one OS from the database."""

    database = pd.read_csv(DB)
    return database.loc[(database["os_family"] == os_name) & (database["uri"] == "*"), "url"].tolist()


def test_distinct_names_are_evidence():
    ubuntu = hosts_of("ubuntu")[:2]
    flows = pd.DataFrame({"SRC_IP": "10.0.0.1", "TLS_SNI": [ubuntu[0], ubuntu[0], ubuntu[1]]})

    module_ = annotator(min_annotation_count=2)
    module_.columns(list(flows.columns))
    evidence = module_.collect(flows)
    result = run_flows(module_, flows)

    assert evidence["10.0.0.1"] == {"TLS_SNI": [[ubuntu[0], None], [ubuntu[1], None]]}
    assert result["10.0.0.1"].annotations["sni_annotator_TLS_SNI"].os_type == "ubuntu"


def test_tie_gives_no_value():
    flows = pd.DataFrame({"SRC_IP": "10.0.0.1", "TLS_SNI": [hosts_of("ubuntu")[0], hosts_of("debian")[0]]})

    annotation = run_flows(annotator(), flows)["10.0.0.1"].annotations["sni_annotator_TLS_SNI"]

    # one Ubuntu and one Debian name: the family is sure, the type is not
    assert annotation.os_family == "linux"
    assert annotation.os_type is None


def test_linux_name_gives_family_without_type():
    database = sni.SNIDatabase(str(DB))

    assert database.get_os(["mirrors.fedoraproject.org", None])[:2] == ["linux", None]
