"""Tests of merging the annotations of one IP."""

from annotation import Annotation
from ip import IP, MERGE_FAIL_LABEL


def test_conflicting_annotators():
    ip = IP("10.0.0.1")
    for name, os_family in [("a", "windows"), ("b", "windows"), ("c", "linux"), ("d", "linux")]:
        ip.add_annotation(name, Annotation(None, None, os_family, None, None))

    ip.perform_annotation(min_annotators_count=1)

    assert ip.final_annotation.os_family is None
    assert ip.multi_device[0][0] == MERGE_FAIL_LABEL


def test_group_conflict_is_not_nat():
    ip = IP("10.0.0.2")
    for name, group in [("a", "server"), ("b", "server"), ("c", "end-device"), ("d", "end-device")]:
        ip.add_annotation(name, Annotation(group, None, None, None, None))

    ip.perform_annotation(min_annotators_count=1)

    assert ip.final_annotation.group is None
    assert ip.multi_device == []


def test_os_type_conflict_is_not_nat():
    ip = IP("10.0.0.3")
    for name, os_type in [("a", "debian"), ("b", "debian"), ("c", "ubuntu"), ("d", "ubuntu")]:
        ip.add_annotation(name, Annotation(None, None, "linux", os_type, None))

    ip.perform_annotation(min_annotators_count=1)

    assert ip.final_annotation.os_family == "linux"
    assert ip.final_annotation.os_type is None
    assert ip.multi_device == []


def test_valid_part_of_annotation_is_kept():
    annotation = Annotation("end-device", "wifi", "linux", "linux", "5.4")

    assert annotation.ret_annotation() == ["end-device", None, "linux", None, None]
    assert Annotation("nat", "nat", "nolinux", None, None).is_empty()
