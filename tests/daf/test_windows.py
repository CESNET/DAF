"""Tests of the window configuration."""

import pandas as pd
import pytest

from config import ConfigError
from helpers import daf_config
from windows import WindowConfig, parse_duration


def windowing(**section):
    config = daf_config()
    config["daf"]["timestamp_field"] = "TIME_FIRST"
    config["daf"]["windowing"] = section
    return config


def test_parse_duration():
    assert parse_duration("15min") == pd.Timedelta(minutes=15)
    assert parse_duration(90) == pd.Timedelta(seconds=90)
    with pytest.raises(ValueError):
        parse_duration("0s")


def test_window_config():
    assert WindowConfig(windowing(enabled=True, size="1h")).describe() == {"size": "1h"}
    assert WindowConfig(daf_config()).describe() is None


@pytest.mark.parametrize(
    ("section", "match"),
    [
        ({"enabled": True}, "size"),
        ({"enabled": True, "size": "1h", "type": "rows"}, "only time windows"),
        ({"enabled": True, "size": "soon"}, "size"),
    ],
)
def test_invalid_window_config(section, match):
    with pytest.raises(ConfigError, match=match):
        WindowConfig(windowing(**section))


def test_windowing_needs_timestamps():
    config = daf_config()
    config["daf"]["windowing"] = {"enabled": True, "size": "1h"}

    with pytest.raises(ConfigError, match="timestamp_field"):
        WindowConfig(config)
