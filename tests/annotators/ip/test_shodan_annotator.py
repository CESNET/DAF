"""Tests of the Shodan annotator without network access."""

import requests

from helpers import ANNOTATORS, daf_config, evaluate, module

shodan = module(ANNOTATORS / "ip" / "shodan_annotator" / "shodan_annotator.py")


class Response:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self.data = data

    def json(self):
        return self.data


def annotator(tmp_path, monkeypatch, responses):
    """Shodan annotator whose requests return ``responses`` by URL prefix."""

    key = tmp_path / "key.txt"
    key.write_text("secret\n")

    def fake_get(url, timeout):
        for prefix, response in responses.items():
            if url.startswith(prefix):
                if isinstance(response, list):
                    response = response.pop(0)
                if isinstance(response, Exception):
                    raise response
                return response
        raise AssertionError(url)

    monkeypatch.setattr(shodan.requests, "get", fake_get)
    section = {
        "shodan_api_key_file": str(key),
        "shodan_idb_url": "idb/",
        "shodan_api_url": "api/",
        "base_wait_time": 0,
        "max_timeouts": 1,
        "api_interval": 0,
    }
    return shodan.ShodanAnnotator(daf_config(shodan_annotator=section))


def test_known_ip_is_annotated(tmp_path, monkeypatch):
    module_ = annotator(
        tmp_path, monkeypatch, {"idb/": Response(200), "api/": Response(200, {"os": "Windows 10", "ports": [445]})}
    )

    evidence = module_.collect(["192.0.2.1"])
    ip = evaluate(module_, evidence)["192.0.2.1"]

    assert evidence == {"192.0.2.1": {"os": "Windows 10", "ports": [445]}}
    assert ip.annotations["shodan_annotator"].os_family == "windows"


def test_unknown_ip_is_saved_as_no_data(tmp_path, monkeypatch):
    module_ = annotator(tmp_path, monkeypatch, {"idb/": Response(404)})

    evidence = module_.collect(["192.0.2.1"])

    assert evidence == {"192.0.2.1": {"os": None, "ports": None}}
    assert not evaluate(module_, evidence)["192.0.2.1"].annotations


def test_failed_requests_are_not_saved(tmp_path, monkeypatch):
    errors = annotator(tmp_path, monkeypatch, {"idb/": requests.ConnectionError("down")})
    timeouts = annotator(tmp_path, monkeypatch, {"idb/": requests.Timeout()})

    assert errors.collect(["192.0.2.1"]) == {}
    assert timeouts.collect(["192.0.2.1"]) == {}


def test_unknown_port_gives_no_group():
    assert shodan.ShodanClient.to_annotation(None, [79]) == (None, None, None, None, None)
    assert shodan.ShodanClient.to_annotation(None, [79, 443])[:2] == ("server", "web")


def test_bgp_on_kubernetes_node_is_not_a_router():
    assert shodan.ShodanClient.to_annotation(None, [161, 179])[:2] == ("net-device", "core router")
    assert shodan.ShodanClient.to_annotation(None, [22, 179, 10250])[:2] == (None, None)
    assert shodan.ShodanClient.to_annotation(None, [179, 443, 10250])[:2] == ("server", "web")


def test_unknown_os_type_keeps_family():
    annotation = shodan.Annotation(*shodan.ShodanClient.to_annotation("Linux", [22]))

    assert annotation.ret_annotation() == [None, None, "linux", None, None]


def test_rate_limit_is_retried(tmp_path, monkeypatch):
    responses = {"idb/": Response(200), "api/": [Response(429), Response(200, {"os": None, "ports": [22]})]}
    module_ = annotator(tmp_path, monkeypatch, responses)

    assert module_.collect(["192.0.2.1"]) == {"192.0.2.1": {"os": None, "ports": [22]}}
