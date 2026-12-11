"""Tests of the hostname annotator without network access."""

import socket

from helpers import ANNOTATORS, ROOT, daf_config, evaluate, module

hostname = module(ANNOTATORS / "ip" / "hostname_annotator" / "hostname_annotator.py")
DBS = ROOT / "dbs"


def annotator(monkeypatch, tmp_path, answers):
    """Hostname annotator whose DNS returns a name or raises an error code by IP."""
    # full-match.csv holds real hostnames and is not in git
    full_db = tmp_path / "full-match.csv"
    full_db.write_text("hostname,group,class,os-family,os-type,os-version\n")

    def fake_getnameinfo(address, flags):
        assert flags & socket.NI_NAMEREQD
        answer = answers[address[0]]
        if isinstance(answer, int):
            raise socket.gaierror(answer, "error")
        return answer, "0"

    monkeypatch.setattr(hostname.socket, "getnameinfo", fake_getnameinfo)
    section = {
        "full_db": str(full_db),
        "sequences_db": str(DBS / "sequences.csv"),
        "subsequences_db": str(DBS / "subsequences.csv"),
        "timeout": 0,
    }
    return hostname.HostnameAnnotator(daf_config(hostname_annotator=section))


def test_lookup(monkeypatch, tmp_path):
    answers = {"10.0.0.1": "pc1.example.org", "10.0.0.2": socket.EAI_NONAME, "10.0.0.3": socket.EAI_AGAIN}

    evidence = annotator(monkeypatch, tmp_path, answers).collect(list(answers))

    # no name is stored, a failed lookup is not stored, so it is tried again later
    assert evidence == {"10.0.0.1": {"hostname": "pc1.example.org"}, "10.0.0.2": {"hostname": None}}


def test_hostname_is_exported(monkeypatch, tmp_path):
    dns = annotator(monkeypatch, tmp_path, {})

    ip = evaluate(dns, {"10.0.0.1": {"hostname": "pc1.example.org"}})["10.0.0.1"]

    assert ip.data["hostname_annotator"] == "pc1.example.org"


def test_rules(monkeypatch, tmp_path):
    module_ = annotator(monkeypatch, tmp_path, {})
    module_.ensure_setup()
    rules = module_.rules

    def label(name):
        annotation = rules.annotation_for(name)
        return annotation.ret_annotation()[:4] if annotation else None

    assert label("pc-debian.example.cz") == ["end-device", "workstation", "linux", "debian"]
    assert label("test-centos8.vm.example.cz") == [None, None, "linux", "centos"]
    assert label("upsy-nas.example.cz") == ["server", "nas", None, None]
    assert label("dns-r1.sin.example.cz") == ["server", "dns", None, None]
    for name in ("guacamole.vm.example.cz", "ldap-dev.example.cz", "mdnasimbhuiyan_laptop.example.cz", "cl54-ji-telc.example.cz"):
        assert label(name) is None, name
