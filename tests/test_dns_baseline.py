"""Tests for the DNS reference-capture feature profiler."""

import hashlib
from decimal import Decimal
from pathlib import Path

import pytest

from pcap_sherlock.capture import CaptureData, DNSQuery
from pcap_sherlock.detectors.dns_tunneling import _shannon_entropy
from pcap_sherlock.dns_baseline import analyze_dns_baseline


def _high_entropy_label(index: int) -> str:
    for attempt in range(100):
        label = hashlib.sha256(
            f"dns-baseline-test-{index}-{attempt}".encode()
        ).hexdigest()[:24]
        if _shannon_entropy(label) >= 3.5:
            return label
    raise AssertionError("Unable to generate a qualifying test label")


def _query(
    name: str,
    timestamp: str,
    *,
    source_ip: str = "192.0.2.10",
    packet_id: int = 1,
) -> DNSQuery:
    return DNSQuery(
        source_ip=source_ip,
        destination_ip="198.51.100.53",
        query_name=name,
        query_type=1,
        timestamp=Decimal(timestamp),
        packet_time=f"2026-01-01T00:00:{packet_id:02d}+00:00",
        transaction_id=packet_id,
    )


def _capture(queries: list[DNSQuery]) -> CaptureData:
    return CaptureData(
        path=Path("synthetic-dns.pcap"),
        packet_count=len(queries),
        protocol_counts={},
        source_ips={},
        destination_ips={},
        source_ports={},
        destination_ports={},
        conversations={},
        tcp_probes=(),
        udp_probes=(),
        dns_queries=tuple(queries),
        icmp_packets=(),
    )


def test_profiles_labels_and_candidate_burst_using_detector_thresholds():
    queries = [
        _query(
            f"{_high_entropy_label(index)}.example.com",
            str(Decimal(index) / Decimal(10)),
            packet_id=index + 1,
        )
        for index in range(8)
    ]
    # These labels are included in the eligible-label distribution but do not
    # satisfy the candidate length/entropy checks.
    queries.extend(
        [
            _query("www.example.com", "2.0", packet_id=20),
            _query(f"{'a' * 24}.example.com", "2.1", packet_id=21),
        ]
    )

    profile = analyze_dns_baseline(_capture(queries), "synthetic-benign")

    assert profile["dns_query_count"] == 10
    assert profile["eligible_subdomain_label_count"] == 10
    assert profile["eligible_subdomain_labels"]["length_characters"]["min"] == 3
    assert profile["eligible_subdomain_labels"]["length_characters"]["max"] == 24
    assert profile["candidate_query_count"] == 8
    assert profile["distinct_candidate_label_count"] == 8
    assert profile["candidate_labels"]["length_characters"]["count"] == 8
    assert profile["detector_findings"] == 1

    bursts = profile["candidate_bursts"]
    assert bursts["groups_one_below_detection_threshold"] == 0
    assert bursts["source_domain_group_count"] == 1
    assert bursts["groups_reaching_detection_threshold"] == 1
    assert bursts["maximum_unique_labels_in_any_group_window"] == 8

    largest = bursts["largest_burst"]
    assert largest["source_ip"] == "192.0.2.10"
    assert largest["registrable_domain"] == "example.com"
    assert largest["candidate_query_count"] == 8
    assert largest["unique_label_count"] == 8
    assert largest["duration_seconds"] == pytest.approx(0.7)
    assert largest["queries_per_second"] == pytest.approx(8 / 0.7, abs=0.001)
    assert largest["median_inter_query_interval_ms"] == pytest.approx(100.0)
    assert largest["inter_query_interval_cv"] == pytest.approx(0.0)


def test_candidate_bursts_are_separated_by_client():
    queries = []
    for source_index, source_ip in enumerate(("192.0.2.10", "192.0.2.11")):
        for offset in range(4):
            index = source_index * 4 + offset
            queries.append(
                _query(
                    f"{_high_entropy_label(index)}.example.com",
                    str(Decimal(offset) / Decimal(10)),
                    source_ip=source_ip,
                    packet_id=index + 1,
                )
            )

    profile = analyze_dns_baseline(_capture(queries), "split-clients")

    bursts = profile["candidate_bursts"]
    assert bursts["source_domain_group_count"] == 2
    assert bursts["maximum_unique_labels_in_any_group_window"] == 4
    assert bursts["groups_reaching_detection_threshold"] == 0
    assert profile["detector_findings"] == 0


def test_candidate_burst_window_is_limited_to_detector_window():
    queries = [
        _query(
            f"{_high_entropy_label(index)}.example.com",
            str(index * 10),
            packet_id=index + 1,
        )
        for index in range(8)
    ]

    profile = analyze_dns_baseline(_capture(queries), "spread-out-queries")

    bursts = profile["candidate_bursts"]
    assert bursts["window_seconds"] == 60.0
    assert bursts["maximum_unique_labels_in_any_group_window"] == 7
    assert bursts["groups_one_below_detection_threshold"] == 1
    assert bursts["groups_reaching_detection_threshold"] == 0
    assert profile["detector_findings"] == 0
