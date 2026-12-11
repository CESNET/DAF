#!/usr/bin/python3
"""
Author(s): Matej Hulák <hulak@cesnet.cz>

Copyright: (C) 2025 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: shodan_annotator.py
Description: Shodan annotator module used to annotate IP addresses with Shodan-based metadata.
"""

import logging
import time
from pathlib import Path
from typing import Optional

import requests

from config import Requirement
from core import IPAnnotator
from ip import Annotation

logger = logging.getLogger("Shodan Annotator")
logging.getLogger("urllib3").setLevel(logging.WARNING)


class ShodanClient:
    """Client of the Shodan InternetDB and host APIs.

    Requests that time out are retried with an exponential backoff of
    ``base_wait_time * 2 ** (n - 1)`` seconds, at most ``max_timeouts`` times.

    Attributes
    ----------
    config : dict
        Configuration of the Shodan annotator.
    """

    def __init__(self, config: dict) -> None:
        """Initialize the client.

        Parameters
        ----------
        config : dict
            Configuration of the Shodan annotator.
        """

        self.config = config
        self.last_api_request = 0.0

    def get(self, url: str) -> Optional[requests.Response]:
        """GET a URL, retrying timeouts and rate limits (429) with a growing wait. None if the request failed."""

        timeouts = 0
        while True:
            try:
                resp = requests.get(url, timeout=self.config["http_request_timeout"])
                if resp.status_code != 429:
                    return resp
            except requests.ConnectionError as error:
                logger.error(f"Shodan connection error: {error}")
                return None
            except requests.Timeout:
                pass
            # maybe a rate limiter blocked us, wait 10, 20, 40, ... seconds
            timeouts += 1
            if timeouts > self.config["max_timeouts"]:
                return None
            time.sleep(self.config["base_wait_time"] * 2 ** (timeouts - 1))

    def get_api(self, url: str) -> Optional[requests.Response]:
        """GET a URL of the main API, at most one request per ``api_interval`` seconds."""

        wait = self.last_api_request + self.config["api_interval"] - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last_api_request = time.monotonic()
        return self.get(url)

    def query(self, ip: str) -> Optional[dict]:
        """Return the OS and open ports Shodan knows about an IP.

        Returns
        -------
        dict or None
            ``{"os", "ports"}`` (both None if Shodan has no data), or None if a request
            failed and the IP should be tried again later.

        Raises
        ------
        FileNotFoundError
            If the API key file does not exist.
        RuntimeError
            If the API key is refused.
        """

        # The free InternetDB tells whether Shodan knows the IP at all.
        resp = self.get(f"{self.config['shodan_idb_url']}{ip}")
        if resp is None:
            return None
        if resp.status_code == 404:
            return {"os": None, "ports": None}
        if resp.status_code != 200:
            logger.warning(f"Shodan InternetDB answered {resp.status_code} for {ip}, tried again later")
            return None

        key_file = Path(self.config["shodan_api_key_file"])
        if not key_file.exists():
            logger.error(f"Shodan API key file {key_file} does not exist")
            raise FileNotFoundError(f"Shodan Annotator, path to API key file does not exist: {key_file}")
        api_key = key_file.read_text().strip()

        resp = self.get_api(f"{self.config['shodan_api_url']}{ip}?key={api_key}")
        if resp is None:
            return None
        if resp.status_code == 401:
            logger.error("Shodan unauthorized. Check your API key.")
            raise RuntimeError("Shodan Annotator:: Shodan unauthorized. Check your API key.")
        if resp.status_code == 404:
            return {"os": None, "ports": None}
        if resp.status_code != 200:
            logger.warning(f"Shodan API answered {resp.status_code} for {ip}, tried again later")
            return None
        data = resp.json()
        return {"os": data.get("os"), "ports": data.get("ports")}

    @staticmethod
    def to_annotation(os, ports):
        """
        Processes operating system and port information from Shodan data to generate annotation metadata.

        Parameters
        ----------
        os : str or None
            The operating system string as detected by Shodan, or None if not available.
        ports : list of int
            List of open port numbers detected on the host.

        Returns
        -------
        group : str or None
            The general group classification of the device (e.g., 'server', 'end-device', 'net-device'), or None if undetermined.
        _class : str or None
            The specific class of the device (e.g., 'web server', 'mobile', 'core router'), or None if undetermined.
        os_family : str or None
            The family of the operating system (e.g., 'windows', 'linux', 'macos', 'unix', 'other-unix-like'), or None if undetermined.
        os_type : str or None
            The type or name of the operating system, possibly normalized or adjusted, or None if undetermined.
        os_version : str or None
            The version string of the operating system, if detected, or None otherwise.
        """

        group = _class = os_family = os_type = os_version = None
        if os is not None:

            def num_there(s):
                return any(i.isdigit() for i in s)

            tmp = os.lower()
            if num_there(tmp) is True:
                os_version = tmp
                _ = ""
                for i in tmp.split():
                    if num_there(i) is True:
                        break
                    _ += i
                    _ += " "
                os_type = _[:-1]
            else:
                os_type = tmp
            if os_type.startswith("windows"):
                os_family = "windows"
            elif os_type.startswith("mac"):
                os_family = "macos"
            elif os_type.startswith("unix") or "bsd" in os_type:
                os_family = "unix"
            else:
                os_family = "linux"

        if os_type == "synology diskstation manager (dsm)":
            group = "server"
            _class = "data"
        elif os_type == "ios":
            if len(ports) > 0:
                # SSH will be opened always on router
                os_family = "other-unix-like"
                os_type = "cisco ios"
                group = "net-device"
                _class = "core router"
            else:
                os_family = "macos"
                os_type = "ios"
                group = "end-device"
                _class = "mobile"
        elif os_type == "android":
            group = "end-device"
            _class = "mobile"
        else:
            if len(ports) > 0:
                # Only known service ports give a group, other open ports say nothing
                # (e.g. a workstation with port 79 open is not a server)
                group = "server"
                # First handle other ports and at the end handle web ports
                if 53 in ports:
                    _class = "dns"
                elif 67 in ports:
                    _class = "dhcp"
                elif 123 in ports:
                    _class = "ntp"
                elif set([179, 264]) & set(ports) and 10250 not in ports:
                    # BGP on a Kubernetes node (kubelet 10250) is Calico, not a router
                    group = "net-device"
                    _class = "core router"
                elif set([25, 110, 587, 993, 995]) & set(ports):
                    _class = "mail"
                elif 1701 in ports:
                    _class = "vpn"
                elif set([80, 443, 8080, 8443]) & set(ports):
                    _class = "web"
                else:
                    group = None
            else:
                if group is None and os_family is not None:
                    group = "end-device"
                    _class = "workstation"

        return group, _class, os_family, os_type, os_version


class ShodanAnnotator(IPAnnotator):
    """Annotate IP addresses with OS and open port information from Shodan.

    Attributes
    ----------
    client : ShodanClient
        Client of the Shodan APIs.
    """

    name = "shodan_annotator"
    description = "Shodan annotation"
    REQUIREMENTS = (
        Requirement("shodan_api_key_file", str),
        Requirement("shodan_idb_url", str),
        Requirement("shodan_api_url", str),
        Requirement("base_wait_time", (int, float), default=10, minimum=0),
        Requirement("http_request_timeout", (int, float), default=5, minimum=0),
        Requirement("max_timeouts", int, default=5, minimum=0),
        Requirement("api_interval", (int, float), default=1, minimum=0),
    )

    def setup(self) -> None:
        """Create the Shodan client."""

        self.client = ShodanClient(self.config)

    def lookup(self, address: str) -> Optional[dict]:
        """Query Shodan for one IP address."""

        return self.client.query(address)

    def evaluate(self, ip, evidence) -> None:
        """Annotate the IP by the OS and open ports from Shodan."""

        if not evidence or (evidence["os"] is None and not evidence["ports"]):
            return
        ip.add_annotation(self.name, Annotation(*ShodanClient.to_annotation(evidence["os"], evidence["ports"] or [])))
