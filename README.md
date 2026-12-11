# Device Annotation Framework (DAF)

DAF is a modular Python framework for **annotating network flow datasets** with device-specific metadata based on IP or MAC addresses. 
It supports parallel annotators, detectors, configurable thresholds, logging, and dataset and annotation data export.

DAF performs both **initial annotation** and **reannotation** using saved JSON state. Final annotations are derived by voting and merging outputs from multiple annotators.

## Features

- Modular, class-based annotator and detector architecture
- IP-based and flow-based annotators
- Parallel or sequential annotator execution
- Annotation merging and conflict handling
- Evidence saved per IP, evaluated again with any configuration
- Adding new data to a previous result (reannotation), optional time windows
- IP-based data collected during long captures (`--ip-only`)
- Per-IP metadata and annotation logs
- Full dataset output with appended annotations
- Detailed annotation statistics
- JSON state of all evidence

## Installation

Install with `pip`:

```sh
python3 -m venv .venv
source .venv/bin/activate

pip install -U pip
pip install -e .        # install in editable mode
```

Alternatively, using `uv`:

```sh
uv sync
```

### Requirements

- Python 3.9+
- `pandas`, `pyyaml`, and `requests`  
- Annotator modules (in `./annotators` or specified path)  

## Quick Start

This framework includes example configuration and dataset files, allowing you to get started quickly.

For real annotation tasks, make sure to provide your own annotator databases and update the configuration file accordingly.

Example usage, run from the `src` directory:

```sh
./daf.py --config ../examples/basic/daf_config_example.yml --dataset ../examples/basic/example_dataset.csv --logfile ../examples/basic/daf_example.log
```

Output files are saved next to the selected dataset. A timestamped example with
1-hour windows and the ML NAT detector is available under `examples/windowing`.

## Outputs

- `*_annotated.csv`: Dataset with appended annotations and `possible_NAT` of the source IP  
- `*_ip_annotation_list.csv`: Final (and optionally per-annotator) annotation of every IP  
- `*_ip_data.json`: State of the run: evidence of every IP, see [Reannotation](#reannotation)  
- Logs to console or file  
- Printed annotation statistics  

## Arguments

- `--config` (required): Path to YAML configuration file  
- `--dataset`: Path to CSV dataset with flow records  
- `--logfile`: `True` (console, default), a filename (file logging), or `False` (disable logging)  
- `-d`: CSV delimiter. Default: ','  
- `--reannotation`: State JSON of a previous run, see [Reannotation](#reannotation). IP-based annotators (Shodan, Nmap, Hostname, ...) are not run  
- `--ip-annotators`: With `--reannotation`, run IP-based annotators too, only for IPs that have no data from them yet  
- `--ip-only`: Only run IP-based annotators on the IPs of `--dataset` and save the state  

An enabled annotator may also supply its own input (an `IPSource`, e.g. the Nmap
annotator). DAF can therefore run without a dataset; with both, DAF annotates the union
of their IPs.

## Configuration

The configuration file uses YAML format. Each module, including `daf.py`, has its own configuration section. The path to a module can be set manually or as `auto` if the module is located in the `annotators_path` or `detectors_path` directories. If a module is present in one of these directories but lacks a configuration section, a warning will be issued.

Example:

```yaml
daf:
  ip_ranges: ...
  src_ip_field: ...
  ...

nat_detector:
  enabled: True
  path: auto
  model_path: ./detectors/nat_detector/final_models/decision_tree/nat_decision_tree_depth_8.joblib
  threshold: 0.5
  feature_mapping:
    SRC_IP: SRC_IP
    SRC_PORT: SRC_PORT
    DST_PORT: DST_PORT
    TCP_SYN_SIZE: TCP_SYN_SIZE
    TCP_WIN: TCP_WIN
    IP_TTL: IP_TTL
    BYTES: BYTES
    BYTES_REV: BYTES_REV
    PACKETS: PACKETS
    PACKETS_REV: PACKETS_REV

hand_annotator:
  ...
```

### DAF Module Configuration Fields

- **`daf`**
  - `ip_ranges`: IP filtering strategy (`"ALL"` or path to a CSV with IP addresses and networks)  
  - `src_ip_field`, `dst_ip_field`: Field names for source/destination IP  
  - `src_port_field`, `dst_port_field`: Field names for source/destination port  
  - `timestamp_field`: Timestamp column, needed by windowing and the NAT detector model  
  - `annotators_path`: Folder with annotator modules (relative or absolute path)  
  - `detectors_path`: Folder with detector modules (relative or absolute path)  
  - `os_taxonomy_path`, `device_taxonomy_path`: Paths to the taxonomies  
  - `min_annotation_count`: Minimum consistent samples per label  
  - `min_annotators_count`: Minimum agreeing annotators to accept label  
  - `threads`: Run IP-based annotators in background threads  
  - `export_full_annotation`: Include all fields in output dataset  
  - `data_export`: Save the state JSON  
  - `windowing`: Optional time windows, see [Windowing](#windowing)  

- **`module`**
  - `enabled`: `True` / `False`  
  - `path`: `/.../module.py` or `auto`

For `nat_detector`, `feature_mapping` maps the canonical raw fields stored in
the model to columns in the input dataset.

## How It Works

Every module works in two steps:

1. **Collect** (expensive): read the flows or ask the network (Shodan, DNS, Nmap). The
   result is the *evidence* of every IP, saved in the state JSON.
2. **Evaluate** (cheap): turn the evidence into annotations and multi-device flags with
   the current configuration (thresholds, databases, rules).

A run:

1. **Input**: CSV flow records, an annotator-owned source such as an Nmap XML report, or
   both. Dataset IPs are selected from the source (and optionally destination) IP column
   and filtered by `ip_ranges`. Only the columns the enabled modules need are loaded.
2. **Collection**: IP-based annotators run in the background (first run,
   `--ip-annotators`, `--ip-only`), flow-based modules collect evidence of the dataset.
3. **Evaluation**: every IP of the state is evaluated, then the annotations are merged
   (`min_annotators_count`).
4. **Output**: annotation list, annotated dataset and the state JSON.

## Architecture

DAF is object oriented. The entry point `daf.py` (`main()`) parses the arguments, sets
up logging, loads the configuration with `ConfigLoader` and runs a `DAFApplication`
created with it. The application loads the taxonomies and the modules and starts the
annotation process:

| File | Classes |
| --- | --- |
| `daf.py` | `DAFApplication` (loads modules, starts the runner), `main()` |
| `config.py` | `ConfigLoader`, `Requirement`, `Configurable`, `ConfigError` |
| `core.py` | `DAFModule`, `IPAnnotator`, `FlowAnnotator`, `Detector`, `IPSource` (module base classes) |
| `loader.py` | `ModuleLoader` (module discovery, import and initialization) |
| `pipeline.py` | `DAFRunner` (collection, evaluation, output), `IPEvidenceCollector` (background IP collection) |
| `state.py` | `DAFState` (state JSON: datasets, windows, evidence), `file_sha256` |
| `windows.py` | `WindowConfig`, `Piece`, time helpers |
| `ip_ranges.py` | `IPSelector` (dataset IPs filtered by `ip_ranges`) |
| `ip.py`, `annotation.py` | `IP`, `IPCollection`, `Annotation` |
| `output.py`, `stats.py` | `OutputPaths`, `AnnotationListExporter`, `DatasetAnnotator`, `AnnotationStatistics` |
| `taxonomy_checker.py` | `TaxonomyChecker` |

### Configuration requirements

The configuration stays a plain dictionary, but every class declares the keys it reads
as `Requirement` objects and checks them when it is created (`Configurable`):

```python
REQUIREMENTS = (
    Requirement("db_file", str, path="file"),              # required, file must exist
    Requirement("timeout", (int, float), default=5, minimum=0),
    Requirement("mode", str, default="passive", choices=("passive", "active")),
    Requirement("xml_file", str, required_if={"mode": "passive"}),
)
```

Missing keys get their defaults, invalid values stop DAF at startup with a message
such as `hand_annotator.db: file does not exist: rules.csv`. The framework classes
declare their keys of the `daf` section in the same way, e.g. `IPSelector` requires
`src_ip_field` and `ip_ranges`, `ModuleLoader` the module directories and
`WindowConfig` the `daf.windowing` section.

### Module kinds

Every annotator and detector is a class derived from one of the module kinds in
`core.py`:

| Base class | Evidence | Collected | Modules |
| --- | --- | --- | --- |
| `IPAnnotator` | lookup result of the IP | **once** per IP | `hand_annotator`, `hostname_annotator`, `shodan_annotator`, `nmap_annotator` |
| `FlowAnnotator` | from the flows of the IP | from **every dataset** (and window) | `sni_annotator`, `useragent_annotator`, `mac_annotator` |
| `Detector` | from the flows of the IP | from **every dataset** (and window) | `nat_detector` |

Modules are placed in folders by their kind:

```
src/annotators/ip/      hand_annotator, hostname_annotator, shodan_annotator, ...
src/annotators/flow/    sni_annotator, useragent_annotator, mac_annotator
src/detectors/          nat_detector (detectors are flow-based)
```

Flow evidence of several datasets or windows is combined by the module (`merge`, a
union for most modules), so a dataset split into parts gives the same result as one run.
A detector does not create an annotation, it adds `[label, evidence]` to
`IP.multi_device`. A module may also be an `IPSource` (mixin) providing IP addresses
from its own input, which are added to the dataset IPs.

## Annotation Taxonomy

### Device Type

| `group` | `_class` |
| ----------- | ----------- |
| `server`  | web server, mail server, dns server, dhcp server, ntp server, syslog server, vpn server, honeypot, data server, git server, metacentrum, bot, authentication server, smtp server, proxy server, multipurpose server, development server |
| `net-device`  | core router, wifi router, firewall |
| `end-device`  | workstation, mobile, tablet, wifi client, printer, voip, ups, payment terminal, ip camera, tv, smartwearable |

### Operating Systems

| `os-family` | `os-type` |
| ----------- | ----------- |
| `windows`  | windows, server |
| `macos`  | macos, ios, ipados |
| `linux`  | debian, fedora, cisco ios, chrome os, oracle, ... |
| `unix`  | freebsd |
| `android`  | android |

## Final Annotation Logic

- A tag is accepted if it appears at least `min_annotation_count` times.
- If more than one tag is found, no annotation is assigned. If two tags are found and one meets `min_annotation_count` while the other appears only once, conflict is logged as `one_miss`.
- If `hand_annotator` is present, it overrides other values. Discrepancies are tracked in `hand_miss`.
- Multi-device detection or NAT is flagged via `multi_device` (`possible_NAT` in the annotation list), with the module and its evidence.
- Only a conflict of the OS family between annotators flags the IP as a possible NAT. A conflict of the group, class, OS type or OS version just leaves that field empty.
- Every annotation keeps only the part that is in the taxonomy: an unknown OS type drops the type and version and keeps the family, an unknown class keeps the group. An unknown family or group drops that part.
- Inside SNI and User-Agent annotators, a tie of the most common values gives no value.

## Windowing

Flow evidence can be stored per time window:

```yaml
daf:
  timestamp_field: TIME_FIRST
  windowing:
    enabled: true
    size: 1h              # pandas duration or seconds
```

- Windows are aligned to the clock (`1h` windows start at full hours), the input does
  not need to be sorted.
- Evidence of all windows is combined before evaluation, so the result is the same as
  without windowing. Nothing is lost in small windows.
- A window already in the state is skipped (with a warning) when new data is added, so
  overlapping files cannot count data twice.
- A state created with windowing must be continued with the same windowing.

The NAT detector model always splits its input (a window, or the whole dataset) into
15-minute parts starting at the first flow, its training window. Incomplete parts are
skipped and the IP is flagged if any part reaches `threshold`.

## Annotators

Currently implemented:

- `sni_annotator`
- `shodan_annotator`
- `useragent_annotator`
- `mac_annotator`
- `hostname_annotator`
- `hand_annotator`
- `nmap_annotator`
- `nat_detector` (TTL and source port heuristic)

### Adding a New Module

A module is a file named `<name>_annotator.py` or `<name>_detector.py` placed in its own
folder in `annotators_path` (in `ip/` or `flow/` by its kind) or `detectors_path`. The file defines a class derived from
`IPAnnotator`, `FlowAnnotator` or `Detector` whose `name` matches the configuration
section:

```python
from annotation import Annotation
from config import Requirement
from core import FlowAnnotator


class ExampleAnnotator(FlowAnnotator):
    """Annotate IPs that use only the TTL 128 as Windows devices."""

    name = "example_annotator"          # configuration section and annotation key
    description = "example annotation"  # label of progress logs
    REQUIREMENTS = (Requirement("field", str),)               # keys of the module section
    DAF_REQUIREMENTS = (Requirement("src_ip_field", str),)    # keys of the daf section

    def required_columns(self) -> tuple:
        return (self.config["field"],)

    def collect(self, flows, piece=None) -> dict:
        """Evidence of every source IP: its distinct TTL values."""

        pairs = flows[[self.daf_config["src_ip_field"], self.config["field"]]].drop_duplicates()
        result = {}
        for address, ttl in pairs.itertuples(index=False):
            result.setdefault(str(address), []).append(int(ttl))
        return result

    def evaluate(self, ip, evidence) -> None:
        """Annotate one IP from its evidence (merged over all data)."""

        if evidence == [128]:
            ip.add_annotation(self.name, Annotation(None, None, "windows", "windows", None))
```

Evidence must be JSON-compatible. The default `merge` is an ordered union of lists;
override it for other evidence. An IP-based annotator implements `lookup(address)`
(return None if the lookup failed, so it is tried again later) and `evaluate`.

Enable the module in the config:

```yaml
example_annotator:
    enabled: True
    path: auto
    field: "TTL"
```

The path to a module can be set manually or as `auto` if the module is located in the `annotators_path` or `detectors_path` directories.

### Nmap Annotator

The Nmap annotator maps the service and OS evidence of an Nmap XML report to the DAF
taxonomies. In the passive mode (default) it imports a completed report. In the
active mode (`mode: active`) DAF runs Nmap itself on the annotated IPs and the
configured `targets`. Like the other IP-based annotators, it collects only for IPs
without Nmap evidence, and the report is read only when it collects:

```sh
python daf.py --config ../examples/nmap/daf_config_nmap_active.yml
```

For the passive mode, generate a baseline report with:

```sh
sudo nmap -sS -sV -O -n -T3 --top-ports 1000 \
  -oX nmap_scan.xml 192.168.10.10
```

For a CIDR subnet, use a target such as `192.168.10.0/24`. See `examples/nmap/`
for executable examples covering hosts, CIDRs and exclusions, deep TCP scans, selected
TCP/UDP services, IPv6, and dry runs.

Run the included standalone example from `src/`:

```sh
python daf.py --config ../examples/nmap/daf_config_nmap.yml
```

Mappings live in `dbs/nmap_annotator-rules.csv`. Generic evidence intentionally stays
partial: generic Linux does not imply a distribution, and generic router does not imply
`core router`. See the [module README](src/annotators/ip/nmap_annotator/README.md).

## Reannotation

The state JSON (`*_ip_data.json`) holds the evidence of every IP, the processed
datasets (SHA-256) and windows. `--reannotation` updates it in place:

```sh
# evaluate again with the current configuration, nothing is collected
python3 daf.py --config daf_config.yml --reannotation dataset_ip_data.json

# add new data: flow evidence of all its IPs (old and new) is added
python3 daf.py --config daf_config.yml --reannotation dataset_ip_data.json --dataset new_flows.csv

# also run IP-based annotators for IPs without their data
python3 daf.py --config daf_config.yml --reannotation dataset_ip_data.json --dataset new_flows.csv --ip-annotators
```

- IP-based annotators run only on the first run (no state), with `--ip-annotators` or
  `--ip-only`, and only for IPs without their data. Otherwise IPs without it are
  reported in a warning.
- A dataset whose hash is in the state is refused. Delete its entry from `datasets` to
  process it again.
- Failed lookups (e.g. Shodan timeouts) are not saved and are tried again with
  `--ip-annotators`.

### IP data during a long capture

Shodan or reverse DNS answers can change while a long capture runs. Run DAF with
`--ip-only` on the data captured so far, e.g. every hour:

```sh
python3 daf.py --config daf_config.yml --dataset capture_part1.csv --ip-only
python3 daf.py --config daf_config.yml --dataset capture_part2.csv --ip-only --reannotation capture_part1_ip_data.json
```

It only collects IP-based data for new IPs and saves the state. After the capture, add
the whole capture to the same state; the saved IP data is reused:

```sh
python3 daf.py --config daf_config.yml --dataset capture.csv --reannotation capture_part1_ip_data.json
```

### Use Cases

1. **Configuration tuning**: evaluate again with different thresholds or databases without collecting anything.
2. **Large datasets**: split the data into files and add them one by one, the result is the same as one run.
3. **Time-sensitive annotations**: collect `hostname_annotator` and `shodan_annotator` data during the capture with `--ip-only`.

## Printed Statistics

After annotation, DAF prints a summary:

- **Total IPs**: Count of processed IP addresses.
- **Successfully annotated IPs**: IPs with a non-empty final annotation.
- **Flows**: labelled flows of IPs without possible NAT, flows of possible NAT IPs and flows without a label.
- **Missing/incomplete annotations**:  
    - No consensus among annotators  
    - Conflicting labels or insufficient support  
- **Per-tag distribution**: Count of IPs per OS family, type, class, group.
- **Per-annotator statistics**:  
    - Number of annotations per module  
    - Tag frequency per annotator  
- **Special conditions**:  
    - `multi_device`: IPs with more devices, e.g. conflicting OS families (possible NAT)  
    - `hand_miss`: IPs where hand annotator override the result  
    - `one_miss`: Valid label discarded due to one conflicting outlier

These statistics help debug and improve annotator performance.

## Disclaimer

While DAF is designed to support both IP and MAC address-based annotation, **full MAC address support is not yet implemented**.  
Currently, using MAC addresses requires:

1. ip.py
Line 69: self.ip_addr = ipaddress.ip_address(ip_addr) -> self.ip_addr = ip_addr
2. Disable `shodan_annotator` and `hostname_annotator`
3. Insert SRC_MAC field name into configuration field `src_ip_field`

 
Improved and official MAC support is planned for a future release.


## Tests

Unit tests use `pytest` and run from the repository root. They are organized by the
tested part: `tests/daf` (framework), `tests/annotators` and `tests/detectors`.

```sh
pip install pytest
python -m pytest
```

## License

BSD-3-Clause  
(C) 2025 CESNET, z.s.p.o.
