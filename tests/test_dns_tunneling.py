"""Tests for heuristic DNS tunnelling detection."""

import hashlib
import json
import socket
import struct
import sys
from collections import Counter
from math import log2

import pytest

from pcap_sherlock.capture import load_capture
from pcap_sherlock.detectors.dns_tunneling import detect_dns_tunneling
from pcap_sherlock.cli import main, _format_dns_query_types


def build_dns_frame(
    query_name,
    timestamp_us,
    *,
    response=False,
    source_ip="192.0.2.10",
    destination_ip="198.51.100.53",
    packet_id=1,
    response_code=0,
    answer_ip=None,
    recursion_desired=True,
    authoritative=False,
):
    labels = query_name.rstrip(".").split(".")
    encoded_name = b"".join(
        bytes([len(label.encode("ascii"))]) + label.encode("ascii")
        for label in labels
    ) + b"\x00"

    flags = (
        (0x8000 | 0x0080 if response else 0)
        | (0x0100 if recursion_desired else 0)
        | (0x0400 if response and authoritative else 0)
        | (response_code if response else 0)
    )
    answer_section = b""
    answer_count = 0
    if response and answer_ip is not None:
        answer_section = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton(answer_ip)
        )
        answer_count = 1
    dns = (
        struct.pack("!HHHHHH", packet_id, flags, 1, answer_count, 0, 0)
        + encoded_name
        + struct.pack("!HH", 1, 1)
        + answer_section
    )

    source_port, destination_port = (53, 53000) if response else (53000, 53)
    udp = struct.pack(
        "!HHHH",
        source_port,
        destination_port,
        8 + len(dns),
        0,
    ) + dns

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp),
        packet_id,
        0x4000,
        64,
        17,
        0,
        socket.inet_aton(source_ip),
        socket.inet_aton(destination_ip),
    )

    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    return timestamp_us, ethernet + ip_header + udp


def write_capture(tmp_path, packets, filename="dns-test.pcap"):
    global_header = struct.pack(
        "<IHHIIII",
        0xA1B2C3D4,
        2,
        4,
        0,
        0,
        65535,
        1,
    )

    records = []
    for timestamp_us, packet in packets:
        seconds, microseconds = divmod(timestamp_us, 1_000_000)
        record_header = struct.pack(
            "<IIII",
            1700000000 + seconds,
            microseconds,
            len(packet),
            len(packet),
        )
        records.append(record_header + packet)

    path = tmp_path / filename
    path.write_bytes(global_header + b"".join(records))
    return path


def encoded_label(index, length=32):
    for attempt in range(100):
        value = hashlib.sha256(
            f"pcap-sherlock-dns-{index}-{attempt}".encode()
        ).hexdigest()[:length]
        counts = Counter(value)
        entropy = -sum(
            (count / len(value)) * log2(count / len(value))
            for count in counts.values()
        )
        if entropy >= 3.6:
            return value

    raise AssertionError("Unable to generate a high-entropy test label")


def tunnel_queries(count=8, spacing_us=100_000):
    return [
        build_dns_frame(
            f"{encoded_label(index)}.example.com",
            index * spacing_us,
            packet_id=index + 1,
        )
        for index in range(count)
    ]


def test_capture_collects_dns_questions(tmp_path):
    capture_path = write_capture(
        tmp_path,
        [
            build_dns_frame(
                "www.example.com",
                0,
                recursion_desired=False,
            )
        ],
    )

    capture = load_capture(capture_path)

    assert len(capture.dns_queries) == 1
    query = capture.dns_queries[0]
    assert query.source_ip == "192.0.2.10"
    assert query.destination_ip == "198.51.100.53"
    assert query.query_name == "www.example.com"
    assert query.query_type == 1
    assert query.recursion_desired is False


def test_capture_retains_dns_response_metadata_not_as_queries(tmp_path):
    capture_path = write_capture(
        tmp_path,
        [
            build_dns_frame(
                "www.example.com",
                0,
                response=True,
                source_ip="198.51.100.53",
                destination_ip="192.0.2.10",
                packet_id=77,
                response_code=3,
                authoritative=True,
            )
        ],
    )

    capture = load_capture(capture_path)

    assert capture.dns_queries == ()
    assert len(capture.dns_responses) == 1
    response = capture.dns_responses[0]
    assert response.source_ip == "198.51.100.53"
    assert response.destination_ip == "192.0.2.10"
    assert response.transaction_id == 77
    assert response.query_name == "www.example.com"
    assert response.query_type == 1
    assert response.response_code == 3
    assert response.answer_count == 0
    assert response.authoritative is True


def test_detects_burst_of_distinct_high_entropy_subdomains(tmp_path):
    capture = load_capture(
        write_capture(tmp_path, tunnel_queries())
    )

    findings = detect_dns_tunneling(capture)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.source_ip == "192.0.2.10"
    assert finding.registrable_domain == "example.com"
    assert finding.unique_label_count == 8
    assert finding.query_count == 8
    assert finding.duration_seconds == pytest.approx(0.7)
    assert finding.average_label_entropy > 3.5
    assert finding.max_label_length == 32
    assert len(finding.sample_queries) == 5
    assert finding.resolver_ips == ("198.51.100.53",)


def test_finding_reports_query_timing_and_label_length_profile(tmp_path):
    timestamps = [0, 100_000, 300_000, 600_000, 1_000_000, 1_500_000, 2_100_000, 2_800_000]
    lengths = [24, 26, 28, 30, 32, 34, 36, 38]
    packets = [
        build_dns_frame(
            f"{encoded_label(index, length)}.example.com",
            timestamp,
            packet_id=index + 1,
        )
        for index, (timestamp, length) in enumerate(zip(timestamps, lengths))
    ]
    capture = load_capture(write_capture(tmp_path, packets))

    findings = detect_dns_tunneling(capture)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.queries_per_second == pytest.approx(8 / 2.8, abs=0.001)
    assert finding.median_inter_query_interval_ms == pytest.approx(400.0)
    assert finding.inter_query_interval_cv == pytest.approx(0.5)
    assert finding.minimum_label_length == 24
    assert finding.average_label_length == pytest.approx(31.0)
    assert finding.max_label_length == 38


def test_correlates_dns_responses_by_transaction_and_question(tmp_path):
    packets = []
    for index, (timestamp, query_packet) in enumerate(tunnel_queries()):
        packets.append((timestamp, query_packet))
        response_id = index + 1 if index % 2 == 0 else index + 101
        response_code = 3 if index in (2, 6) else 0
        answer_ip = "203.0.113.53" if response_code == 0 else None
        packets.append(
            build_dns_frame(
                f"{encoded_label(index)}.example.com",
                timestamp + 50_000,
                response=True,
                source_ip="198.51.100.53",
                destination_ip="192.0.2.10",
                packet_id=response_id,
                response_code=response_code,
                answer_ip=answer_ip,
            )
        )

    capture = load_capture(write_capture(tmp_path, packets))
    findings = detect_dns_tunneling(capture)

    assert len(findings) == 1
    finding = findings[0]
    assert len(capture.dns_responses) == 8
    assert finding.matched_response_count == 4
    assert finding.response_match_ratio == pytest.approx(0.5)
    assert finding.response_code_counts == ((0, 2), (3, 2))
    assert finding.average_response_answer_count == pytest.approx(0.5)
    assert finding.median_response_latency_ms == pytest.approx(50.0)


def test_does_not_flag_a_single_long_high_entropy_query(tmp_path):
    capture = load_capture(
        write_capture(tmp_path, tunnel_queries(count=1))
    )

    assert detect_dns_tunneling(capture) == ()


def test_does_not_flag_repeated_identical_labels(tmp_path):
    label = encoded_label(1)
    packets = [
        build_dns_frame(
            f"{label}.example.com",
            index * 100_000,
            packet_id=index + 1,
        )
        for index in range(12)
    ]
    capture = load_capture(write_capture(tmp_path, packets))

    assert detect_dns_tunneling(capture) == ()


def test_does_not_flag_low_entropy_labels(tmp_path):
    packets = [
        build_dns_frame(
            f"{chr(97 + index)}{'a' * 31}.example.com",
            index * 100_000,
            packet_id=index + 1,
        )
        for index in range(8)
    ]
    capture = load_capture(write_capture(tmp_path, packets))

    assert detect_dns_tunneling(capture) == ()


def test_respects_detection_window(tmp_path):
    capture = load_capture(
        write_capture(
            tmp_path,
            tunnel_queries(count=8, spacing_us=10_000_000),
        )
    )

    assert detect_dns_tunneling(
        capture,
        window_seconds=30,
    ) == ()


def test_groups_findings_by_client_and_registrable_domain(tmp_path):
    packets = tunnel_queries()
    packets.extend(
        build_dns_frame(
            f"{encoded_label(index + 20)}.other.example.net",
            index * 100_000,
            source_ip="192.0.2.11",
            packet_id=index + 30,
        )
        for index in range(8)
    )
    capture = load_capture(write_capture(tmp_path, packets))

    findings = detect_dns_tunneling(capture)

    assert len(findings) == 2
    assert {
        (item.source_ip, item.registrable_domain)
        for item in findings
    } == {
        ("192.0.2.10", "example.com"),
        ("192.0.2.11", "example.net"),
    }


def test_groups_changing_subdomain_depth_under_registrable_domain(tmp_path):
    packets = [
        build_dns_frame(
            f"{encoded_label(index)}.node-{index}.region.example.com",
            index * 100_000,
            packet_id=index + 1,
        )
        for index in range(8)
    ]
    capture = load_capture(write_capture(tmp_path, packets))

    findings = detect_dns_tunneling(capture)

    assert len(findings) == 1
    assert findings[0].registrable_domain == "example.com"
    assert findings[0].unique_label_count == 8


def test_uses_public_suffix_list_for_multilabel_suffixes(tmp_path):
    packets = [
        build_dns_frame(
            f"{encoded_label(index)}.tenant.example.co.uk",
            index * 100_000,
            packet_id=index + 1,
        )
        for index in range(8)
    ]
    capture = load_capture(write_capture(tmp_path, packets))

    findings = detect_dns_tunneling(capture)

    assert len(findings) == 1
    assert findings[0].registrable_domain == "example.co.uk"


def test_does_not_merge_distinct_private_suffix_tenants(tmp_path):
    packets = []
    for tenant_index, tenant in enumerate(("alpha", "beta")):
        for label_index in range(4):
            index = tenant_index * 4 + label_index
            packets.append(
                build_dns_frame(
                    f"{encoded_label(index)}.{tenant}.github.io",
                    index * 100_000,
                    packet_id=index + 1,
                )
            )

    capture = load_capture(write_capture(tmp_path, packets))

    # github.io is a private PSL suffix. Its individual tenants must stay
    # separate rather than being merged into a single github.io group.
    assert detect_dns_tunneling(capture) == ()

def test_formats_dns_query_types_with_names_and_numeric_codes():
    assert _format_dns_query_types((1, 10, 999)) == (
        "A (1), NULL (experimental) (10), TYPE999 (999)"
    )

def test_cli_prints_and_serializes_dns_finding(
    monkeypatch, capsys, tmp_path
):
    capture_path = write_capture(tmp_path, tunnel_queries())
    report_path = tmp_path / "dns-report.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(capture_path),
            "--json-report",
            str(report_path),
        ],
    )

    main()

    output = capsys.readouterr().out
    assert "Potential DNS tunnelling-like activity" in output
    assert "Unique long labels:    8" in output
    assert "example.com" in output
    assert "Query types:           A (1)" in output
    assert "Query rate:" in output
    assert "Label length min/avg/max:" in output
    assert "DNS responses matched:" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["findings"]["count"] == 1
    finding = report["findings"]["items"][0]
    assert finding["type"] == "dns_tunneling_heuristic"
    assert finding["source_ip"] == "192.0.2.10"
    assert finding["registrable_domain"] == "example.com"
    assert report["report_schema_version"] == "1.6"
    assert finding["unique_label_count"] == 8
    assert len(finding["sample_queries"]) == 5


@pytest.mark.parametrize(
    "kwargs",
    [
        {"min_unique_labels": 1},
        {"min_unique_labels": True},
        {"window_seconds": 0},
        {"window_seconds": float("inf")},
        {"minimum_label_length": 0},
        {"minimum_entropy": 9},
        {"minimum_entropy": True},
    ],
)
def test_rejects_invalid_detection_parameters(tmp_path, kwargs):
    capture = load_capture(
        write_capture(tmp_path, tunnel_queries(count=1))
    )

    with pytest.raises(ValueError):
        detect_dns_tunneling(capture, **kwargs)
