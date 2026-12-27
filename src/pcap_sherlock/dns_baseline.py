"""Profile DNS features in labelled reference captures without changing detection."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from decimal import Decimal
from inspect import signature
from math import floor
from pathlib import Path
from statistics import mean, median, pstdev
from typing import Iterable

from pcap_sherlock.capture import CaptureData, load_capture
from pcap_sherlock.detectors.dns_tunneling import (
    _candidate_for_query,
    get_registrable_domain,
    _shannon_entropy,
    detect_dns_tunneling,
)


def _detector_defaults() -> dict[str, int | float]:
    """Read the live detector defaults so the profile cannot silently drift."""

    parameters = signature(detect_dns_tunneling).parameters
    return {
        "minimum_unique_labels": int(parameters["min_unique_labels"].default),
        "window_seconds": float(parameters["window_seconds"].default),
        "minimum_label_length": int(
            parameters["minimum_label_length"].default
        ),
        "minimum_entropy_bits_per_character": float(
            parameters["minimum_entropy"].default
        ),
    }


def _percentile(sorted_values: list[float], fraction: float) -> float:
    """Return a linearly interpolated percentile from an already sorted list."""

    position = (len(sorted_values) - 1) * fraction
    lower = floor(position)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = position - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def _distribution(values: Iterable[int | float]) -> dict[str, int | float | None]:
    """Summarize a numeric distribution with deterministic percentile rules."""

    sorted_values = sorted(float(value) for value in values)
    if not sorted_values:
        return {
            "count": 0,
            "min": None,
            "mean": None,
            "p50": None,
            "p90": None,
            "p95": None,
            "p99": None,
            "max": None,
        }

    return {
        "count": len(sorted_values),
        "min": round(sorted_values[0], 4),
        "mean": round(mean(sorted_values), 4),
        "p50": round(_percentile(sorted_values, 0.50), 4),
        "p90": round(_percentile(sorted_values, 0.90), 4),
        "p95": round(_percentile(sorted_values, 0.95), 4),
        "p99": round(_percentile(sorted_values, 0.99), 4),
        "max": round(sorted_values[-1], 4),
    }


def _best_group_window(
    source_ip: str,
    registrable_domain: str,
    candidates: list,
    window_seconds: float,
) -> dict:
    """Profile the same best sliding window used by the detector.

    Unlike the detector, this function also returns a best window when it is
    below the detection threshold. That makes near-misses measurable.
    """

    ordered = sorted(
        candidates,
        key=lambda item: (item.query.timestamp, item.query.query_name),
    )
    window = Decimal(str(window_seconds))
    active_labels: Counter[str] = Counter()
    left = 0
    best: tuple[int, Decimal, int, int] | None = None

    for right, candidate in enumerate(ordered):
        timestamp = candidate.query.timestamp
        active_labels[candidate.label] += 1

        while timestamp - ordered[left].query.timestamp > window:
            old_label = ordered[left].label
            active_labels[old_label] -= 1
            if active_labels[old_label] == 0:
                del active_labels[old_label]
            left += 1

        unique_count = len(active_labels)
        duration = timestamp - ordered[left].query.timestamp
        if (
            best is None
            or unique_count > best[0]
            or (unique_count == best[0] and duration < best[1])
        ):
            best = (unique_count, duration, left, right)

    if best is None:
        raise ValueError("Cannot profile an empty candidate group")

    unique_count, duration, best_left, best_right = best
    selected = ordered[best_left:best_right + 1]
    intervals_ms = [
        float(
            (current.query.timestamp - previous.query.timestamp)
            * Decimal(1000)
        )
        for previous, current in zip(selected, selected[1:])
    ]
    average_interval = mean(intervals_ms) if intervals_ms else None

    return {
        "source_ip": source_ip,
        "registrable_domain": registrable_domain,
        "candidate_query_count": len(selected),
        "unique_label_count": unique_count,
        "duration_seconds": round(float(duration), 4),
        "queries_per_second": (
            round(len(selected) / float(duration), 4)
            if duration > 0
            else None
        ),
        "median_inter_query_interval_ms": (
            round(median(intervals_ms), 4) if intervals_ms else None
        ),
        "inter_query_interval_cv": (
            round(pstdev(intervals_ms) / average_interval, 4)
            if average_interval is not None and average_interval > 0
            else None
        ),
        "first_seen": selected[0].query.packet_time,
        "last_seen": selected[-1].query.packet_time,
    }


def analyze_dns_baseline(capture: CaptureData, name: str) -> dict:
    """Summarize DNS labels and per-client/domain candidate bursts."""

    thresholds = _detector_defaults()
    minimum_label_length = int(thresholds["minimum_label_length"])
    minimum_entropy = float(
        thresholds["minimum_entropy_bits_per_character"]
    )
    window_seconds = float(thresholds["window_seconds"])
    minimum_unique_labels = int(thresholds["minimum_unique_labels"])

    all_label_lengths: list[int] = []
    all_label_entropies: list[float] = []
    candidate_label_lengths: list[int] = []
    candidate_label_entropies: list[float] = []
    candidate_labels: set[str] = set()
    groups: dict[tuple[str, str], list] = defaultdict(list)
    candidate_query_count = 0

    for query in capture.dns_queries:
        labels = query.query_name.rstrip(".").lower().split(".")
        if len(labels) >= 3:
            # Match the detector's eligible label positions: everything before
            # the final two labels, which are retained as the queried suffix.
            for label in labels[:-2]:
                if label:
                    all_label_lengths.append(len(label))
                    all_label_entropies.append(_shannon_entropy(label))

        candidate = _candidate_for_query(
            query,
            minimum_label_length,
            minimum_entropy,
        )
        if candidate is None:
            continue

        domain = (
            get_get_registrable_domain(query.query_name)
            or candidate.domain_suffix
        )
        groups[(query.source_ip, domain)].append(candidate)
        candidate_query_count += 1
        candidate_labels.add(candidate.label)
        candidate_label_lengths.append(len(candidate.label))
        candidate_label_entropies.append(candidate.entropy)

    group_windows = [
        _best_group_window(source_ip, domain, candidates, window_seconds)
        for (source_ip, domain), candidates in sorted(groups.items())
    ]
    group_windows.sort(
        key=lambda item: (
            -item["unique_label_count"],
            item["duration_seconds"],
            item["source_ip"],
            item["registrable_domain"],
        )
    )

    unique_counts = [
        item["unique_label_count"] for item in group_windows
    ]
    candidate_queries_per_window = [
        item["candidate_query_count"] for item in group_windows
    ]
    query_rates = [
        item["queries_per_second"]
        for item in group_windows
        if item["queries_per_second"] is not None
    ]
    median_intervals = [
        item["median_inter_query_interval_ms"]
        for item in group_windows
        if item["median_inter_query_interval_ms"] is not None
    ]
    interval_cvs = [
        item["inter_query_interval_cv"]
        for item in group_windows
        if item["inter_query_interval_cv"] is not None
    ]

    findings = detect_dns_tunneling(capture)
    groups_meeting_threshold = sum(
        count >= minimum_unique_labels for count in unique_counts
    )
    if groups_meeting_threshold != len(findings):
        raise RuntimeError(
            "DNS baseline window selection disagrees with detector findings"
        )

    largest_burst = group_windows[0] if group_windows else None
    return {
        "name": name,
        "packet_count": capture.packet_count,
        "dns_query_count": len(capture.dns_queries),
        "eligible_subdomain_label_count": len(all_label_lengths),
        "eligible_subdomain_labels": {
            "length_characters": _distribution(all_label_lengths),
            "shannon_entropy_bits_per_character": _distribution(
                all_label_entropies
            ),
        },
        "candidate_query_count": candidate_query_count,
        "distinct_candidate_label_count": len(candidate_labels),
        "candidate_labels": {
            "length_characters": _distribution(candidate_label_lengths),
            "shannon_entropy_bits_per_character": _distribution(
                candidate_label_entropies
            ),
        },
        "candidate_bursts": {
            "window_seconds": window_seconds,
            "source_domain_group_count": len(group_windows),
            "groups_reaching_detection_threshold": groups_meeting_threshold,
            "groups_one_below_detection_threshold": sum(
                count == minimum_unique_labels - 1
                for count in unique_counts
            ),
            "maximum_unique_labels_in_any_group_window": (
                max(unique_counts) if unique_counts else 0
            ),
            "unique_labels_per_group_window": _distribution(unique_counts),
            "candidate_queries_per_group_window": _distribution(
                candidate_queries_per_window
            ),
            "queries_per_second_in_group_windows": _distribution(query_rates),
            "median_inter_query_interval_ms": _distribution(
                median_intervals
            ),
            "inter_query_interval_cv": _distribution(interval_cvs),
            "largest_burst": largest_burst,
            "top_group_windows": group_windows[:10],
        },
        "detector_findings": len(findings),
    }


def _parse_capture_argument(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition("=")
    if not separator or not name.strip() or not path.strip():
        raise argparse.ArgumentTypeError(
            "capture must use NAME=PATH with both values non-empty"
        )
    return name.strip(), Path(path.strip())


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point used by the DNS reference-capture workflow."""

    parser = argparse.ArgumentParser(
        description=(
            "Profile benign DNS label and burst features against the live "
            "PCAP-Sherlock DNS tunnelling heuristic."
        )
    )
    parser.add_argument(
        "--capture",
        action="append",
        type=_parse_capture_argument,
        required=True,
        metavar="NAME=PATH",
        help="Reference capture to profile; may be supplied more than once.",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Path for the JSON baseline report.",
    )
    args = parser.parse_args(argv)

    output_path = args.output.expanduser()
    capture_specs = [
        (name, path.expanduser()) for name, path in args.capture
    ]
    output_resolved = output_path.resolve()
    for _, capture_path in capture_specs:
        if output_resolved == capture_path.resolve():
            parser.error("output path must not overwrite an input capture")

    profiles = []
    for name, capture_path in capture_specs:
        capture = load_capture(capture_path)
        profile = analyze_dns_baseline(capture, name)
        profiles.append(profile)
        burst = profile["candidate_bursts"]
        print(
            f"{name}: {profile['dns_query_count']} DNS questions, "
            f"{profile['eligible_subdomain_label_count']} eligible labels, "
            f"{profile['candidate_query_count']} candidate queries; "
            f"largest 60-second burst has "
            f"{burst['maximum_unique_labels_in_any_group_window']} unique "
            f"labels (trigger: {_detector_defaults()['minimum_unique_labels']})."
        )

    report = {
        "schema_version": 1,
        "detector_thresholds": _detector_defaults(),
        "methodology": {
            "label_scope": (
                "For names with at least three labels, profile each non-empty "
                "label before the final two labels."
            ),
            "candidate_scope": (
                "Use the same first qualifying label, minimum length, and "
                "Shannon entropy checks as the DNS tunnelling detector."
            ),
            "grouping": (
                "Group candidate queries by source IP and PSL-derived "
                "registrable domain, using the detector's observed-suffix "
                "fallback when the PSL has no match."
            ),
            "burst_selection": (
                "Within each group, select the sliding window with the most "
                "distinct candidate labels; ties choose the shorter duration. "
                "Windows below the detection threshold are retained to show "
                "near-misses."
            ),
            "timing_metrics": (
                "Query rates and intervals are calculated from candidate "
                "queries in each group's selected window, not from all DNS "
                "traffic."
            ),
        },
        "captures": profiles,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    print(f"DNS feature baseline written to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
