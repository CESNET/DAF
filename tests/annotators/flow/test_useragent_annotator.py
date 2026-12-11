"""Tests of the useragent annotator."""

from annotators.flow.useragent_annotator.useragent_annotator import UserAgentClassifier


def test_taxonomy_family():
    assert UserAgentClassifier.taxonomy_family("Debian") == "linux"
    assert UserAgentClassifier.taxonomy_family("Linux") == "linux"
    assert UserAgentClassifier.taxonomy_family("Windows 10") == "windows"
    assert UserAgentClassifier.taxonomy_family("Java") is None


class Agent:
    def __init__(self, os, tags=None):
        self.os = os
        self.mine_os = None
        self.tags = tags or {}


def test_same_family_is_not_nat():
    agents = {"a": Agent("Debian"), "b": Agent("Linux")}

    *annotation, multi_flag = UserAgentClassifier.annotation_from_useragents(agents, 1)

    assert multi_flag == []


def test_different_families_are_nat():
    agents = {"a": Agent("Debian"), "b": Agent("Windows 10")}

    *annotation, multi_flag = UserAgentClassifier.annotation_from_useragents(agents, 1)

    assert multi_flag


def test_computer_is_end_device():
    agents = {"a": Agent("Windows 10", {"operating_system": "Windows 10", "hardware_type": "computer"})}

    group, _class, *_ = UserAgentClassifier.annotation_from_useragents(agents, 1)

    assert (group, _class) == ("end-device", "workstation")

