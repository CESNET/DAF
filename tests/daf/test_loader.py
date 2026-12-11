"""Tests of module discovery and import."""

import os

from helpers import ANNOTATORS, DETECTORS, daf_config

from loader import ModuleLoader

MODULE = """
from core import IPAnnotator
from .{helper} import VALUE


class Fake(IPAnnotator):
    name = "{name}"
    value = VALUE

    def evaluate(self, ip, evidence):
        pass
"""


def write_module(folder, name):
    """Write a module package with a relative import inside it."""

    folder.mkdir(parents=True)
    (folder / "__init__.py").write_text("")
    (folder / f"{name}_helper.py").write_text(f"VALUE = '{name}'\n")
    (folder / f"{name}.py").write_text(MODULE.format(helper=f"{name}_helper", name=name))
    return folder / f"{name}.py"


def test_absolute_module_paths(tmp_path):
    write_module(tmp_path / "mods" / "ip" / "abs_annotator", "abs_annotator")
    custom = write_module(tmp_path / "elsewhere" / "custom_annotator", "custom_annotator")
    config = daf_config(abs_annotator={}, custom_annotator={"path": str(custom)})
    config["daf"]["annotators_path"] = str(tmp_path / "mods")

    modules = {module.name: module for module in ModuleLoader(config).load()}

    assert modules["abs_annotator"].value == "abs_annotator"
    assert modules["custom_annotator"].value == "custom_annotator"


def test_relative_module_paths_keep_module_names(monkeypatch):
    """The NAT model is unpickled by the module name, so it must stay the same."""

    monkeypatch.chdir(DETECTORS.parent)
    config = daf_config(nat_detector={"field": "TTL"})
    config["daf"]["annotators_path"] = "./" + os.path.relpath(ANNOTATORS)
    config["daf"]["detectors_path"] = "./" + os.path.relpath(DETECTORS)

    (detector,) = ModuleLoader(config).load()

    assert type(detector).__module__ == "detectors.nat_detector.nat_detector"
