#!/usr/bin/python3
"""
Author(s): Filip Chodura <chodufil@cvut.cz>

Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

File: pipeline.py
Description: Annotation process of DAF: collects evidence, evaluates it and exports results.
"""

import argparse
import logging
import time
import traceback
from functools import reduce
from threading import Thread
from typing import List, Optional

import pandas as pd

from config import Configurable, Requirement
from core import IPSource
from ip_ranges import IPSelector
from output import AnnotationListExporter, DatasetAnnotator, OutputPaths
from state import DAFState, StateError, file_sha256
from stats import AnnotationStatistics
from windows import ALL_DATA, TIME_COLUMN, Piece, WindowConfig, parse_timestamps, window_key

logger = logging.getLogger("DAF")


class IPEvidenceCollector(Thread):
    """Collection of IP-based evidence, run in the background next to flow collection.

    Attributes
    ----------
    jobs : list
        ``(module, addresses)`` to collect.
    results : dict
        Evidence keyed by module name, then by address.
    errors : list
        ``(module name, traceback)`` of failed modules.
    """

    def __init__(self, jobs: list, parallel: bool) -> None:
        """Prepare the collection, ``parallel`` runs every module in its own thread."""

        super().__init__(daemon=True)
        self.jobs = jobs
        self.parallel = parallel
        self.results = {}
        self.errors = []

    def collect(self, module, addresses: List[str]) -> None:
        """Collect the evidence of one module."""

        try:
            start = time.time()
            logger.info(f"  -- {module.name}: collecting {len(addresses)} IPs ...")
            self.results[module.name] = module.collect(addresses)
            logger.info(f"  -- {module.name}: collected in {time.time() - start:.0f} s")
        except Exception:  # pylint: disable=broad-except
            self.errors.append((module.name, traceback.format_exc()))

    def run(self) -> None:
        """Collect all jobs, in parallel threads if configured."""

        if not self.parallel:
            for module, addresses in self.jobs:
                self.collect(module, addresses)
            return
        threads = [Thread(target=self.collect, args=job) for job in self.jobs]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()


class DAFRunner(Configurable):
    """One DAF run.

    1. Load the state (``--reannotation``) or start a new one.
    2. Collect IP-based evidence (first run, ``--ip-annotators``, ``--ip-only``) in the
       background, and flow evidence from the dataset.
    3. Evaluate every IP of the state with the current configuration.
    4. Write the annotation list, the annotated dataset and the state.

    Attributes
    ----------
    modules : list
        Enabled modules.
    windowing : WindowConfig
        Time windows of the flow evidence.
    ip_only : bool
        Only collect IP-based evidence and save the state.
    collect_ip : bool
        Whether IP-based modules collect evidence for IPs without it.
    """

    REQUIREMENTS = (
        Requirement("min_annotation_count", int, minimum=0),
        Requirement("min_annotators_count", int, minimum=0),
        Requirement("threads", bool),
        Requirement("data_export", bool),
        Requirement("src_ip_field", str),
        Requirement("timestamp_field", str, default=None),
    )

    def __init__(self, arg: argparse.Namespace, config: dict, modules: list) -> None:
        """Check the configuration and initialize the run."""

        self.arg = arg
        self.config = config
        self.daf_config = self.check_config(config["daf"], "daf")
        self.modules = modules
        self.ip_modules = [module for module in modules if module.kind == "ip"]
        self.flow_modules = [module for module in modules if module.kind == "flow"]
        self.windowing = WindowConfig(config)
        self.selector = IPSelector(config)
        self.paths = OutputPaths(arg)
        self.exporter = AnnotationListExporter(config, arg.d)
        self.statistics = AnnotationStatistics(config)
        self.ip_only = bool(getattr(arg, "ip_only", False))
        self.collect_ip = arg.reannotation is None or self.ip_only or bool(getattr(arg, "ip_annotators", False))

    @property
    def src_ip_field(self) -> str:
        """Return the name of the source IP column."""

        return self.daf_config["src_ip_field"]

    @property
    def needs_time(self) -> bool:
        """Return whether the flows need parsed timestamps."""

        if self.ip_only:
            return False
        return self.windowing.enabled or any(module.needs_time for module in self.flow_modules)

    def run(self) -> None:
        """Run DAF."""

        state = self.load_state()

        flows = None
        dataset_hash = None
        if self.arg.dataset is not None:
            if not self.ip_only:
                dataset_hash = self.check_dataset(state)
            flows = self.load_flows()
            addresses = [str(ip.ip_addr) for ip in self.selector.select(flows)]
            logger.info(f"  -- {len(addresses)} IPs in the dataset, {state.add_ips(addresses)} new")

        collection = self.start_ip_collection(state)

        if flows is not None and not self.ip_only:
            self.collect_flows(state, flows)
            state.add_dataset(dataset_hash, self.arg.dataset)
        del flows

        if collection is not None:
            self.finish_ip_collection(state, collection)
        self.report_missing_evidence(state)

        if self.ip_only:
            state.save(self.paths.state)
            return

        self.evaluate(state)
        self.export(state)

    def load_state(self) -> DAFState:
        """Load the state of ``--reannotation`` or create a new one.

        Raises
        ------
        StateError
            If the state was created with a different windowing.
        """

        windowing = self.windowing.describe()
        if self.arg.reannotation is None:
            return DAFState(windowing)

        logger.info(f"Loading state from {self.arg.reannotation} ...")
        state = DAFState.load(self.arg.reannotation)
        if state.datasets or state.windows:
            state.check_windowing(windowing)
        else:
            state.windowing = windowing
        logger.info(f"  -- {len(state.ips)} IPs, {len(state.datasets)} datasets")
        return state

    def check_dataset(self, state: DAFState) -> str:
        """Return the hash of the dataset, refuse a dataset that was already processed.

        Raises
        ------
        StateError
            If the dataset hash is in the state.
        """

        logger.info("Computing the dataset hash ...")
        digest = file_sha256(self.arg.dataset)
        if state.has_dataset(digest):
            raise StateError(
                f"Dataset {self.arg.dataset} was already processed (sha256 {digest}). "
                "Delete its entry from 'datasets' in the state file to process it again."
            )
        return digest

    def load_flows(self) -> pd.DataFrame:
        """Load the columns the run needs.

        Raises
        ------
        KeyError
            If a needed column is missing.
        """

        header = list(pd.read_csv(self.arg.dataset, delimiter=self.arg.d, nrows=0).columns)
        ip_columns = [self.src_ip_field]
        if self.selector.dst_ip_field is not None:
            ip_columns.append(self.selector.dst_ip_field)
        columns = list(ip_columns)
        if not self.ip_only:
            for module in self.flow_modules:
                columns += module.columns(header)
        timestamp_field = self.daf_config["timestamp_field"]
        if self.needs_time:
            columns.append(timestamp_field)
        columns = list(dict.fromkeys(columns))
        missing = [column for column in columns if column not in header]
        if missing:
            raise KeyError(f"DAF:: columns not found in the dataset: {', '.join(missing)}")

        logger.info(f"Loading {len(columns)} columns of {self.arg.dataset} ...")
        flows = pd.read_csv(
            self.arg.dataset,
            delimiter=self.arg.d,
            usecols=columns,
            dtype={column: str for column in ip_columns},
            low_memory=False,
        )
        if self.needs_time:
            flows[TIME_COLUMN] = parse_timestamps(flows[timestamp_field], timestamp_field)
        logger.info(f"  -- {len(flows)} flows loaded")
        return flows

    def start_ip_collection(self, state: DAFState) -> Optional[IPEvidenceCollector]:
        """Start collecting IP-based evidence of IPs that have none, if allowed."""

        if not self.collect_ip:
            return None
        for module in self.ip_modules:
            if module.collects and isinstance(module, IPSource):
                source, addresses = module.provide_ips()
                logger.info(f"  -- {module.name} provided {len(addresses)} IPs from {source}")
                state.add_ips(addresses)
                if self.paths.output_source is None:
                    self.paths.output_source = source

        jobs = []
        for module in self.ip_modules:
            if not module.collects:
                continue
            module.ensure_setup()
            addresses = [str(ip.ip_addr) for ip in state.ips if module.name not in ip.evidence]
            if addresses:
                jobs.append((module, addresses))
        if not jobs:
            return None
        collection = IPEvidenceCollector(jobs, self.daf_config["threads"])
        if self.daf_config["threads"]:
            collection.start()
        else:
            collection.run()
        return collection

    @staticmethod
    def finish_ip_collection(state: DAFState, collection: IPEvidenceCollector) -> None:
        """Wait for the IP-based collection and store its evidence.

        Raises
        ------
        RuntimeError
            If a module failed.
        """

        if collection.is_alive():
            logger.info("Waiting for IP-based annotators ...")
        if collection.ident is not None:
            collection.join()
        for name, message in collection.errors:
            logger.error(f"Module: {name}\n{message}")
        if collection.errors:
            raise RuntimeError("Some modules failed. Exiting annotation process.")

        for module, addresses in collection.jobs:
            results = collection.results.get(module.name, {})
            for address, evidence in results.items():
                ip = state.ips.get(address)
                if ip is not None:
                    ip.evidence[module.name] = evidence
            failed = len(addresses) - len(results)
            if failed:
                logger.warning(f"  -- {module.name}: {failed} IPs without data, try again with --ip-annotators")

    def report_missing_evidence(self, state: DAFState) -> None:
        """Warn about IPs that have no IP-based evidence."""

        if self.collect_ip:
            return
        for module in self.ip_modules:
            if not module.collects:
                continue
            missing = sum(1 for ip in state.ips if module.name not in ip.evidence)
            if missing:
                logger.warning(
                    f"  -- {module.name}: {missing} of {len(state.ips)} IPs have no data, "
                    "use --ip-annotators to collect it"
                )

    def collect_flows(self, state: DAFState, flows: pd.DataFrame) -> None:
        """Collect flow evidence of the dataset, per window if windowing is enabled."""

        for module in self.flow_modules:
            module.ensure_setup()
        timed = TIME_COLUMN in flows.columns and not flows.empty
        first = flows[TIME_COLUMN].min() if timed else None
        last = flows[TIME_COLUMN].max() if timed else None

        if not self.windowing.enabled:
            piece = Piece(first, last) if timed else None
            self.collect_piece(state, flows, ALL_DATA, piece)
            return

        duration = self.windowing.duration
        new_windows = []
        skipped = []
        for start, part in flows.groupby(flows[TIME_COLUMN].dt.floor(duration), sort=True):
            key = window_key(start)
            if key in state.windows:
                skipped.append(key)
                continue
            logger.info(f"  -- window {key} ({len(part)} flows)")
            self.collect_piece(state, part, key, Piece(max(start, first), min(start + duration, last)))
            new_windows.append(key)
        state.add_windows(new_windows)
        if skipped:
            logger.warning(f"  -- {len(skipped)} windows already in the state were skipped: {', '.join(skipped)}")

    def collect_piece(self, state: DAFState, flows: pd.DataFrame, key: str, piece: Optional[Piece]) -> None:
        """Collect evidence of all flow modules from one window (or the whole dataset)."""

        for module in self.flow_modules:
            start = time.time()
            results = module.collect(flows, piece)
            stored = 0
            for address, evidence in results.items():
                ip = state.ips.get(address)
                if ip is None:  # outside of the annotated IP ranges
                    continue
                slot = ip.evidence.setdefault(module.name, {})
                slot[key] = module.merge(slot[key], evidence) if key in slot else evidence
                stored += 1
            logger.info(f"    -- {module.name}: {stored} IPs ({time.time() - start:.1f} s)")

    def module_evidence(self, ip, module):
        """Return the evidence of a module for one IP, flow evidence merged over windows."""

        evidence = ip.evidence.get(module.name)
        if module.kind == "flow" and evidence:
            return reduce(module.merge, evidence.values())
        return evidence

    def evaluate(self, state: DAFState) -> None:
        """Evaluate the evidence of every IP with the current configuration."""

        logger.info("Evaluating ...")
        for module in self.modules:
            module.ensure_setup()
        for ip in state.ips:
            ip.reset_results()
            for module in self.modules:
                module.evaluate(ip, self.module_evidence(ip, module))
            ip.perform_annotation(self.daf_config["min_annotators_count"])

    def export(self, state: DAFState) -> None:
        """Write the annotation list, the annotated dataset, the state and the statistics."""

        ip_addresses = state.ips.to_list()
        self.exporter.write(ip_addresses, self.paths.annotation_list)
        flow_stats = None
        if self.arg.dataset is not None:
            flow_stats = DatasetAnnotator(ip_addresses, self.src_ip_field).write_chunks(
                self.arg.dataset, self.arg.d, self.paths.annotated_dataset
            )
        if self.daf_config["data_export"]:
            state.save(self.paths.state)
        self.statistics.log(ip_addresses, flow_stats=flow_stats)


__all__ = ["DAFRunner"]
