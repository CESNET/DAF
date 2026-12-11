# Shodan Annotator

**Module:** `ShodanAnnotator` in `shodan_annotator.py`, an IP-based annotator (`IPAnnotator`). It needs only the IP address and in windowed processing runs once per IP, so Shodan is queried only once.

This module provides annotation functionality using the Shodan API. It first checks whether data is available for a given IP address using Shodan's InternetDB API, which has less strict rate limits and is suitable for high-volume queries. If relevant data is found, the module then retrieves detailed information from the main Shodan API, which may include operating system details of connected devices.

## Parameters

- `shodan_api_key_file` (str): Path to the file containing the Shodan API key.
- `shodan_api_url` (str): Base URL for the Shodan API (default: `https://api.shodan.io/shodan/host/`).
- `shodan_idb_url` (str): Base URL for the Shodan InternetDB API (default: `https://internetdb.shodan.io/`).
- `http_request_timeout` (int): Timeout for HTTP requests in seconds (default: `5`).
- `max_timeouts` (int): Maximum number of allowed HTTP request timeouts before aborting (default: `5`).
- `base_wait_time` (int): Base wait time in seconds between retries (default: `10`).
- `api_interval` (float): Minimal time in seconds between two requests of the main API (default: `1`, the Shodan API limit is about one request per second). A rate limit answer (HTTP 429) is retried like a timeout.

## Annotation rules

The OS comes from the `os` field of Shodan. The device group and class come from the open ports:

| Open port | Group | Class |
|---|---|---|
| 53 | server | dns |
| 67 | server | dhcp |
| 123 | server | ntp |
| 179, 264 | net-device | core router (not with 10250, a Kubernetes node with Calico BGP) |
| 25, 110, 587, 993, 995 | server | mail |
| 1701 | server | vpn |
| 80, 443, 8080, 8443 | server | web |

The first matching row is used. **Other open ports give no group.** Shodan sees open ports on
workstations too (e.g. only port 79), so an unknown port is not enough to call the IP a server.

Special cases: Synology DSM is `server` / `data`, Android is `end-device` / `mobile`. iOS with open
ports is a Cisco router (`net-device` / `core router`), without ports an iPhone (`end-device` /
`mobile`). An OS without any open port is `end-device` / `workstation`.
